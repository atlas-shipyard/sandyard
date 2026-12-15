//! The connection between the launcher and the supervisor, and the private terminal of a run.
//!
//! One connection carries everything: the lock of the yard, the input, the output, the size of
//! the terminal, and the reason for the end. Each message has one byte for its kind, four bytes
//! for its length, and its content.
//!
//! The command gets one end of a new terminal or of three pipes, and never the terminal of the
//! owner. The supervisor carries the bytes in a thread of its own ([`Pump`]), so a launcher that
//! hangs never holds up the supervisor itself.

use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::folders::{ensure_private_dir, pinned};
use crate::types::{
    CheckedDir, EndReason, NonoAuditStatus, Refusal, RefusalKind, RunEnd, RunMode, RunOutcome,
    SandyardResult, SupervisorMessage,
};
use crate::yards::YardLock;

/// The most that one message with input or output carries, and the point at which a side stops
/// reading until the other one has taken something.
const CHUNK: usize = 64 * 1024;
/// In an unattended run, the supervisor lets go of a launcher that has taken nothing for so many
/// seconds while output waits. A connection that was cut leaves such a launcher behind, until the
/// system notices the cut after a quarter of an hour, and meanwhile the command would stand still.
/// A static, so that a test can wait for a shorter time. Nothing else changes it.
pub static LET_GO_SECS: AtomicU64 = AtomicU64::new(120);
/// How often a launcher says that somebody still takes the output.
const SIGN_OF_LIFE: Duration = Duration::from_secs(1);
/// The launcher shows so much at a time, so that it notices also a slow reader.
const PIECE: usize = 1024;
/// So much output can wait until the start is over. What the owner hears about the copy comes before
/// that, and the supervisor must never stand still with it.
const EARLY: usize = 1024 * 1024;
/// The most that the reason for the end may need, with its hints.
const LONGEST_MESSAGE: usize = 1024 * 1024;
/// How long the launcher waits for the supervisor at the start.
const MEETING: Duration = Duration::from_secs(30);
/// How long the supervisor waits for the lock. The launcher comes at once when it sees the socket.
/// If it is dead, the rest of 30 seconds is for the end of the service and for the cleanup.
const LOCK_TIME: Duration = Duration::from_secs(20);
/// How long one program may take to show that it is the launcher.
const INTRODUCTION: Duration = Duration::from_secs(5);
/// How long the launcher may take for the rest of the output after the yard has ended. Longer is
/// not possible: until then the run holds its lock and its part of the shared memory, and systemd
/// gives a stopped run 15 seconds in all.
pub(crate) const LAST_OUTPUT: Duration = Duration::from_secs(10);

fn failed(what: &str) -> impl Fn(io::Error) -> Refusal {
    move |e| broken(format!("Could not {what}: {e}."))
}

fn broken(reason: impl Into<String>) -> Refusal {
    Refusal::new(RefusalKind::InternalError, reason)
}

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    /// From the launcher: the size of its terminal, and the lock as an attached open file.
    Lock,
    /// From the supervisor: it has the lock. The content says whether the run has a terminal.
    Taken,
    Input,
    InputEnd,
    Size,
    Output,
    ErrorOutput,
    /// A [`SupervisorMessage`] as JSON.
    Message,
    /// From the launcher: somebody has taken a part of the output since the last time.
    Took,
}

const KINDS: [Kind; 9] = [
    Kind::Lock,
    Kind::Taken,
    Kind::Input,
    Kind::InputEnd,
    Kind::Size,
    Kind::Output,
    Kind::ErrorOutput,
    Kind::Message,
    Kind::Took,
];
const HEADER: usize = 5;

fn frame(kind: Kind, content: &[u8]) -> Vec<u8> {
    let mut all = vec![kind as u8];
    all.extend((content.len() as u32).to_be_bytes());
    all.extend(content);
    all
}

/// Refuses an unknown or a much too long message before anything of it is kept.
fn header(head: [u8; HEADER]) -> SandyardResult<(Kind, usize)> {
    let [kind, length @ ..] = head;
    let length = u32::from_be_bytes(length) as usize;
    let Some(&kind) = KINDS.get(kind as usize) else {
        return Err(broken("The connection carried an unknown message."));
    };
    let limit = match kind {
        Kind::Message => LONGEST_MESSAGE,
        Kind::Input | Kind::Output | Kind::ErrorOutput => CHUNK,
        Kind::Lock | Kind::Taken | Kind::InputEnd | Kind::Size | Kind::Took => SIZE_BYTES,
    };
    if length > limit {
        return Err(broken("The connection carried a message that is too long."));
    }
    Ok((kind, length))
}

/// What has arrived and is not yet a whole message.
#[derive(Debug, Default)]
struct Incoming(Vec<u8>);

impl Incoming {
    fn next(&mut self) -> SandyardResult<Option<(Kind, Vec<u8>)>> {
        let Some((&head, rest)) = self.0.split_first_chunk() else {
            return Ok(None);
        };
        let (kind, length) = header(head)?;
        if rest.len() < length {
            return Ok(None);
        }
        let content = rest[..length].to_vec();
        self.0.drain(..HEADER + length);
        Ok(Some((kind, content)))
    }
}

/// Writes one framed [`SupervisorMessage`] to the supervisor-to-launcher control stream.
pub fn write_supervisor_message(
    writer: &mut impl Write,
    msg: &SupervisorMessage,
) -> SandyardResult<()> {
    let content = serde_json::to_vec(msg).map_err(|e| broken(e.to_string()))?;
    let all = frame(Kind::Message, &content);
    header(*all.first_chunk().expect("a frame has a header"))?;
    writer.write_all(&all).map_err(failed("send a message"))
}

fn parse(kind: Kind, content: &[u8]) -> SandyardResult<SupervisorMessage> {
    (kind == Kind::Message)
        .then_some(content)
        .and_then(|content| serde_json::from_slice(content).ok())
        .ok_or_else(|| broken("The supervisor sent a message that cannot be read."))
}

// ---------------------------------------------------------------------------
// Open files, sizes and waiting
// ---------------------------------------------------------------------------

pub(crate) fn check(result: libc::c_int) -> io::Result<libc::c_int> {
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(result)
}

/// Sends `data` together with open files.
pub(crate) fn send_files(socket: &UnixStream, data: &[u8], files: &[BorrowedFd]) -> io::Result<()> {
    let numbers: Vec<RawFd> = files.iter().map(AsRawFd::as_raw_fd).collect();
    let bytes = size_of_val(numbers.as_slice());
    let mut part = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    };
    // SAFETY: plain arithmetic.
    let space = unsafe { libc::CMSG_SPACE(bytes as u32) } as usize;
    let mut control = vec![0usize; space.div_ceil(size_of::<usize>())];
    // SAFETY: `control` is aligned and has room for one header with all numbers. The kernel only
    // reads `data` and `control`, and both outlive the call.
    let sent = unsafe {
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_iov = &raw mut part;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = space;
        let head = libc::CMSG_FIRSTHDR(&raw const message);
        (*head).cmsg_level = libc::SOL_SOCKET;
        (*head).cmsg_type = libc::SCM_RIGHTS;
        (*head).cmsg_len = libc::CMSG_LEN(bytes as u32) as usize;
        ptr::copy_nonoverlapping(numbers.as_ptr().cast(), libc::CMSG_DATA(head), bytes);
        libc::sendmsg(socket.as_raw_fd(), &raw const message, libc::MSG_NOSIGNAL)
    };
    match sent {
        -1 => Err(io::Error::last_os_error()),
        n if n as usize == data.len() => Ok(()),
        _ => Err(ErrorKind::WriteZero.into()),
    }
}

/// Receives at most `data.len()` bytes and exactly `N` open files.
pub(crate) fn receive_files<const N: usize>(
    socket: &UnixStream,
    data: &mut [u8],
) -> io::Result<(usize, [OwnedFd; N])> {
    let mut part = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: data.len(),
    };
    let mut control = [0usize; 16];
    let mut files = Vec::new();
    // SAFETY: both buffers are live and have the sizes that are given. The kernel puts only new
    // descriptors into the message, and each is taken exactly once.
    let (length, flags) = unsafe {
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_iov = &raw mut part;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = size_of_val(&control);
        let flags = libc::MSG_CMSG_CLOEXEC;
        let length = libc::recvmsg(socket.as_raw_fd(), &raw mut message, flags);
        if length < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut head = libc::CMSG_FIRSTHDR(&raw const message);
        while !head.is_null() {
            if ((*head).cmsg_level, (*head).cmsg_type) == (libc::SOL_SOCKET, libc::SCM_RIGHTS) {
                let bytes = (*head).cmsg_len - libc::CMSG_LEN(0) as usize;
                let first = libc::CMSG_DATA(head).cast::<RawFd>();
                for i in 0..bytes / size_of::<RawFd>() {
                    files.push(OwnedFd::from_raw_fd(first.add(i).read_unaligned()));
                }
            }
            head = libc::CMSG_NXTHDR(&raw const message, head);
        }
        (length as usize, message.msg_flags)
    };
    let files = files.try_into();
    match files {
        Ok(files) if flags & libc::MSG_CTRUNC == 0 => Ok((length, files)),
        _ => Err(io::Error::other("the number of open files is wrong")),
    }
}

/// Only programs of the owner may take part.
fn check_owner(socket: &UnixStream) -> SandyardResult<()> {
    // SAFETY: the structure holds only numbers, for which zero is a valid value.
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
    let mut size = size_of_val(&peer) as libc::socklen_t;
    // SAFETY: `peer` and `size` are live, and `size` is the size of `peer`.
    check(unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut peer).cast(),
            &raw mut size,
        )
    })
    .map_err(failed("see who is connected"))?;
    // SAFETY: takes nothing and cannot fail.
    if peer.uid != unsafe { libc::geteuid() } {
        return Err(broken("A program of another user tried to connect."));
    }
    Ok(())
}

const SIZE_BYTES: usize = size_of::<libc::winsize>();

/// The size of a terminal, or zeros for anything else.
fn size_of_terminal(terminal: &impl AsFd) -> [u8; SIZE_BYTES] {
    let mut size = [0; SIZE_BYTES];
    // SAFETY: `size` is live and as large as the structure, which holds four numbers.
    unsafe {
        libc::ioctl(
            terminal.as_fd().as_raw_fd(),
            libc::TIOCGWINSZ,
            size.as_mut_ptr(),
        )
    };
    size
}

fn resize(terminal: &impl AsFd, size: &[u8]) -> SandyardResult<()> {
    let size: &[u8; SIZE_BYTES] = size
        .try_into()
        .map_err(|_| broken("The size of the terminal cannot be read."))?;
    // SAFETY: `size` is live and as large as the structure, which holds four numbers.
    check(unsafe {
        libc::ioctl(
            terminal.as_fd().as_raw_fd(),
            libc::TIOCSWINSZ,
            size.as_ptr(),
        )
    })
    .map(drop)
    .map_err(failed("change the size of the terminal"))
}

/// A new terminal: the outer end for the supervisor and the inner end for the command.
fn private_terminal() -> io::Result<(File, File)> {
    let flags = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
    // SAFETY: each call takes plain numbers or a live structure. Both descriptors are new and
    // get their only owner at once.
    unsafe {
        let outer = File::from_raw_fd(check(libc::posix_openpt(flags))?);
        check(libc::unlockpt(outer.as_raw_fd()))?;
        let inner = check(libc::ioctl(outer.as_raw_fd(), libc::TIOCGPTPEER, flags))?;
        let inner = File::from_raw_fd(inner);
        // With this, Backspace deletes a whole letter and not one byte of it.
        let mut modes: libc::termios = std::mem::zeroed();
        check(libc::tcgetattr(inner.as_raw_fd(), &raw mut modes))?;
        modes.c_iflag |= libc::IUTF8;
        check(libc::tcsetattr(
            inner.as_raw_fd(),
            libc::TCSANOW,
            &raw const modes,
        ))?;
        Ok((outer, inner))
    }
}

/// Reading and writing then never wait. This is for ends that only the supervisor has.
fn never_wait(file: File) -> io::Result<File> {
    // SAFETY: takes plain numbers.
    check(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) })?;
    Ok(file)
}

/// One line for `poll`. Without a file or an event it stands for nothing.
pub(crate) fn watch(file: Option<&impl AsFd>, events: libc::c_short) -> libc::pollfd {
    libc::pollfd {
        fd: file.map_or(-1, |f| f.as_fd().as_raw_fd()),
        events,
        revents: 0,
    }
}

/// Waits for one of the files. With `mask`, these signals are the blocked ones meanwhile.
pub(crate) fn wait(
    files: &mut [libc::pollfd],
    limit: Option<Duration>,
    mask: Option<&libc::sigset_t>,
) -> SandyardResult<()> {
    let limit = limit.map(|limit| libc::timespec {
        tv_sec: limit.as_secs() as libc::time_t,
        tv_nsec: limit.subsec_nanos().into(),
    });
    let limit = limit.as_ref().map_or(ptr::null(), ptr::from_ref);
    let mask = mask.map_or(ptr::null(), ptr::from_ref);
    // SAFETY: the list has the length that is given, and everything outlives the call.
    let got = unsafe { libc::ppoll(files.as_mut_ptr(), files.len() as _, limit, mask) };
    match check(got) {
        Err(e) if e.kind() == ErrorKind::Interrupted => {
            files.iter_mut().for_each(|f| f.revents = 0);
            Ok(())
        }
        result => result.map(drop).map_err(failed("wait")),
    }
}

fn later(e: &io::Error) -> bool {
    matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted)
}

/// Writes what goes without waiting, and takes it out of `waiting`.
fn pass_on(mut to: impl Write, waiting: &mut Vec<u8>) -> io::Result<()> {
    match to.write(waiting) {
        Ok(n) => {
            waiting.drain(..n);
            Ok(())
        }
        Err(e) if later(&e) => Ok(()),
        Err(e) => Err(e),
    }
}

// ---------------------------------------------------------------------------
// The supervisor's side
// ---------------------------------------------------------------------------

/// Supervisor-side I/O and control channel attached to one run's Unix socket.
///
/// **Whoever shows output of the yard to the owner's terminal must pass it through an
/// [`OutputFilter`] (F82).** `run` does this in [`connect_launcher_channel`]. `attach`, `exec`,
/// `shell` and the replay buffer must each make their own filter for each stream they show, and
/// never share one: a replay can start or end inside of a sequence, so it needs a new filter
/// first and a [`OutputFilter::finish`] at its end, before live output goes on with the filter
/// of that stream. The bytes that this session and the [`Pump`] carry are raw, because the
/// replay buffer keeps what the yard printed, and the filter belongs to the one who shows them.
///
/// The supervisor must receive and verify the [`YardLock`] via [`Self::receive_yard_lock`]
/// before starting any yard work, and retain that lock until teardown finishes.
#[derive(Debug)]
pub struct TerminalSession {
    mode: RunMode,
    /// Only until the launcher has come.
    door: Option<(UnixListener, PathBuf, CheckedDir)>,
    child: Option<(OwnedFd, OwnedFd, OwnedFd)>,
    /// Waits here until the launcher has come, and then moves into its thread.
    pump: Option<Pump>,
    thread: Option<JoinHandle<SandyardResult<()>>>,
    orders: Option<(Sender<Order>, io::PipeWriter)>,
    gone: io::PipeReader,
}

impl TerminalSession {
    pub fn mode(&self) -> RunMode {
        self.mode
    }

    /// For the supervisor's `poll(2)`: becomes readable when the launcher is gone, and never
    /// before.
    pub fn poll_fd(&self) -> BorrowedFd<'_> {
        self.gone.as_fd()
    }

    /// Waits for the launcher and takes the lock at `lock_path` from it, then starts to carry
    /// the input and the output.
    ///
    /// The first program of the owner that brings this lock is the launcher. From then on
    /// nobody else can connect.
    pub fn receive_yard_lock(&mut self, lock_path: &Path) -> SandyardResult<YardLock> {
        let (Some((door, socket, _dir)), Some(mut pump)) = (self.door.take(), self.pump.take())
        else {
            return Err(broken("The launcher has already been here."));
        };
        let end = Instant::now() + LOCK_TIME;
        let mut last = broken("The launcher did not come.");
        let (launcher, size, lock) = loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                let _ = fs::remove_file(&socket);
                return Err(last);
            }
            let mut files = [watch(Some(&door), libc::POLLIN)];
            wait(&mut files, Some(left), None)?;
            if files[0].revents == 0 {
                continue;
            }
            let (launcher, _) = door.accept().map_err(failed("accept the launcher"))?;
            match welcome(&launcher, lock_path) {
                Ok((size, lock)) => break (launcher, size, lock),
                Err(e) => last = e,
            }
        };
        let _ = fs::remove_file(&socket);
        if pump.held.is_some() {
            resize(&pump.outputs[0].1, &size)?;
        }
        let answer = frame(Kind::Taken, &[pump.held.is_some().into()]);
        (&launcher)
            .write_all(&answer)
            .and_then(|()| launcher.set_nonblocking(true))
            .map_err(failed("answer the launcher"))?;
        pump.launcher = Some(launcher);
        let thread = thread::Builder::new().spawn(move || pump.run());
        self.thread = Some(thread.map_err(failed("make a thread for the input and the output"))?);
        Ok(lock)
    }

    /// Returns the `(stdin, stdout, stderr)` descriptors to attach to the child process
    /// (inner end of a private PTY for interactive runs, or ordinary pipes when non-TTY).
    pub fn child_stdio(&mut self) -> SandyardResult<(OwnedFd, OwnedFd, OwnedFd)> {
        self.child
            .take()
            .ok_or_else(|| broken("The command already has its input and output."))
    }

    /// Waits until the launcher has taken the rest of the output, but not longer than
    /// [`rest_until`] says. Then it lets go of the launcher, and [`Self::has_let_go`] says so.
    /// `ended` is when the end of the yard began, and by now everything in it must have ended. Only
    /// the last message can follow.
    pub(crate) fn finish_output(&mut self, ended: Instant) -> SandyardResult<()> {
        let gone = || broken("The output of the yard did not come to its end.");
        let (orders, bell) = self.orders.as_mut().ok_or_else(gone)?;
        let (done, all_done) = channel();
        orders.send(Order::Rest(ended, done)).map_err(|_| gone())?;
        bell.write_all(b".").map_err(failed("wake the thread"))?;
        // Otherwise the output would never come to its end.
        self.child = None;
        // After the launcher, only a few bytes in a pipe are left to drop.
        let limit = LAST_OUTPUT + Duration::from_secs(1);
        all_done.recv_timeout(limit).map_err(|_| gone())
    }

    /// Sends a [`SupervisorMessage`] (`Ready`, `Refused`, or `Ended`) back to the launcher.
    ///
    /// Nothing of the command is shown before `Ready`. `Refused` and `Ended` are the last
    /// message: they follow the whole output, so everything in the yard must have ended before.
    /// Then this function waits until the launcher has taken everything, but not longer than
    /// 10 seconds.
    pub fn send_message(&mut self, msg: &SupervisorMessage) -> SandyardResult<()> {
        let mut all = Vec::new();
        write_supervisor_message(&mut all, msg)?;
        let gone = || broken("Nothing can be sent to the launcher any more.");
        let (orders, mut bell) = self.orders.take().ok_or_else(gone)?;
        let last = !matches!(msg, SupervisorMessage::Ready);
        let order = if last { Order::Last } else { Order::Ready };
        orders.send(order(all)).map_err(|_| gone())?;
        let woken = bell.write_all(b".").map_err(failed("wake the thread"));
        // After the last message, the thread may have ended before the bell. Then its result counts.
        if !last {
            woken?;
            self.orders = Some((orders, bell));
            return Ok(());
        }
        // Otherwise the output would never come to its end.
        self.child = None;
        let thread = self.thread.take().ok_or_else(gone)?;
        thread.join().map_err(|_| gone())?
    }

    /// Returns true if the launcher/owner terminal disconnected.
    pub fn client_disconnected(&self) -> SandyardResult<bool> {
        let mut files = [watch(Some(&self.gone), libc::POLLIN)];
        wait(&mut files, Some(Duration::ZERO), None)?;
        Ok(files[0].revents != 0)
    }

    /// Returns true once, after the launcher of an unattended run was let go because it did not
    /// take the output: for [`LET_GO_SECS`] during the run, or in time at its end.
    pub fn has_let_go(&mut self) -> SandyardResult<bool> {
        let mut files = [watch(Some(&self.gone), libc::POLLIN)];
        wait(&mut files, Some(Duration::ZERO), None)?;
        // Without the mark, the closed pipe is only at its end.
        let marked = files[0].revents & libc::POLLIN != 0;
        Ok(marked && self.gone.read(&mut [0]).is_ok_and(|n| n == 1))
    }
}

impl Drop for TerminalSession {
    fn drop(&mut self) {
        if let Some((_, socket, _dir)) = &self.door {
            let _ = fs::remove_file(socket);
        }
    }
}

/// Checks that this is the launcher of this run.
fn welcome(launcher: &UnixStream, lock_path: &Path) -> SandyardResult<(Vec<u8>, YardLock)> {
    check_owner(launcher)?;
    launcher
        .set_read_timeout(Some(INTRODUCTION))
        .map_err(failed("wait for the launcher"))?;
    let mut data = [0; HEADER + SIZE_BYTES];
    let (length, [lock]) =
        receive_files(launcher, &mut data).map_err(failed("receive the lock"))?;
    let first = Incoming(data[..length].to_vec()).next()?;
    let Some((Kind::Lock, size)) = first else {
        return Err(broken("The launcher did not begin with the lock."));
    };
    let lock = YardLock::from_received_fd(lock, lock_path.to_owned())?;
    Ok((size, lock))
}

/// Creates the supervisor-side runtime socket and private PTY (or pipes when `has_tty` is false).
///
/// `has_tty` is right only when the input, the output and the error output of the launcher are
/// all the owner's terminal. With one terminal, the output and the error output are one stream.
pub fn create_supervisor_io(
    socket_path: &Path,
    mode: RunMode,
    has_tty: bool,
) -> SandyardResult<TerminalSession> {
    let name = socket_path.file_name().zip(socket_path.parent());
    let (name, dir) = name.ok_or_else(|| broken("The socket of the run has no name."))?;
    let dir = ensure_private_dir(dir)?;
    // Through the open folder, because the whole path may be too long for a socket.
    let socket = dir.fd_path().join(name);
    let door = UnixListener::bind(&socket).map_err(failed("open the socket of the run"))?;

    let (gone, here) = io::pipe().map_err(failed("make a pipe"))?;
    let (bell, ring) = io::pipe().map_err(failed("make a pipe"))?;
    let (orders, inbox) = channel();
    let mut session = TerminalSession {
        mode,
        door: Some((door, socket, dir)),
        child: None,
        pump: None,
        thread: None,
        orders: Some((orders, ring)),
        gone,
    };
    let files = if has_tty { terminal() } else { pipes() };
    let (child, input, outputs, held) = files.map_err(failed("make the input and the output"))?;
    session.child = Some(child);
    session.pump = Some(Pump {
        orders: Some((inbox, bell)),
        launcher: None,
        here: Some(here),
        incoming: Incoming::default(),
        to_launcher: Vec::new(),
        input: Some(input),
        input_ended: false,
        to_command: Vec::new(),
        outputs,
        held,
        ready: false,
        early: Vec::new(),
        rest: None,
        last: None,
        over: false,
        end: None,
        patience: (mode == RunMode::Unattended)
            .then(|| Duration::from_secs(LET_GO_SECS.load(Ordering::Relaxed))),
        waiting: None,
    });
    Ok(session)
}

type Files = (
    (OwnedFd, OwnedFd, OwnedFd),
    File,
    Vec<(Kind, File)>,
    Option<OwnedFd>,
);

fn terminal() -> io::Result<Files> {
    let (outer, inner) = private_terminal()?;
    let outer = never_wait(outer)?;
    let copy = || inner.try_clone().map(OwnedFd::from);
    let child = (copy()?, copy()?, copy()?);
    let outputs = vec![(Kind::Output, outer.try_clone()?)];
    Ok((child, outer, outputs, Some(inner.into())))
}

fn pipes() -> io::Result<Files> {
    let (stdin, input) = io::pipe()?;
    let (output, stdout) = io::pipe()?;
    let (errors, stderr) = io::pipe()?;
    let ours = |fd: OwnedFd| never_wait(fd.into());
    let outputs = vec![
        (Kind::Output, ours(output.into())?),
        (Kind::ErrorOutput, ours(errors.into())?),
    ];
    let child = (stdin.into(), stdout.into(), stderr.into());
    Ok((child, ours(input.into())?, outputs, None))
}

#[derive(Debug)]
enum Order {
    Ready(Vec<u8>),
    /// The yard has ended, and nothing follows its output. The time is when its end began. The
    /// answer comes when all of the output is taken or dropped.
    Rest(Instant, Sender<()>),
    Last(Vec<u8>),
}

/// Carries the bytes between the launcher and the command. The bytes are raw: whoever shows them
/// to the owner filters them first with an [`OutputFilter`] of its own (see [`TerminalSession`]). It never waits for one side while
/// the other one has something to do, and it keeps only a little of what one side sends when the
/// other does not read.
#[derive(Debug)]
struct Pump {
    orders: Option<(Receiver<Order>, io::PipeReader)>,
    /// `None` when the launcher is gone. Its output is then read and dropped.
    launcher: Option<UnixStream>,
    /// Closing this tells the supervisor that the launcher is gone.
    here: Option<io::PipeWriter>,
    incoming: Incoming,
    to_launcher: Vec<u8>,
    input: Option<File>,
    input_ended: bool,
    to_command: Vec<u8>,
    outputs: Vec<(Kind, File)>,
    /// The inner end of the terminal. As long as it is open, the terminal does not end, also
    /// when the command closes its own for a moment.
    held: Option<OwnedFd>,
    ready: bool,
    /// The output from before the launcher may have it, at most [`EARLY`].
    early: Vec<u8>,
    rest: Option<Sender<()>>,
    last: Option<Vec<u8>>,
    /// The last message was ordered.
    over: bool,
    /// After the yard has ended: until when the launcher may take what is left.
    end: Option<Instant>,
    /// Only in an unattended run: how long the launcher may take nothing while output waits.
    patience: Option<Duration>,
    /// Since when output waits and the launcher has taken nothing.
    waiting: Option<Instant>,
}

/// Until when the launcher may take the rest of the output. Only the launcher's own delay counts:
/// `waiting` is since when it has taken nothing although output waits. Between the end of the yard
/// and `now`, the supervisor has tidied up, and a launcher that reads does not pay for that.
fn rest_until(waiting: Option<Instant>, ended: Instant, now: Instant) -> Instant {
    waiting.map_or(now, |since| since.max(ended)) + LAST_OUTPUT
}

impl Pump {
    fn run(mut self) -> SandyardResult<()> {
        let mut buffer = vec![0; CHUNK];
        loop {
            if !self.take_orders() {
                return Ok(());
            }
            if self.outputs.is_empty()
                && self.to_launcher.is_empty()
                && let Some(rest) = self.rest.take()
            {
                let _ = rest.send(());
            }
            if self.outputs.is_empty()
                && let Some(last) = self.last.take()
            {
                self.say(&last);
            }
            if self.over && self.last.is_none() && self.to_launcher.is_empty() {
                return Ok(());
            }
            let rest_waits = self.rest.is_some() && self.launcher.is_some();
            let left = self
                .end
                .filter(|_| rest_waits || self.over)
                .map(|e| e.saturating_duration_since(Instant::now()));
            if left.is_some_and(|left| left.is_zero()) {
                if rest_waits {
                    self.let_go();
                    continue;
                }
                return Err(broken(
                    "The launcher did not take the rest of the output in time.",
                ));
            }
            let patience = self.patience_left();
            if patience.is_some_and(|left| left.is_zero()) {
                self.let_go();
                continue;
            }
            let limit = left.into_iter().chain(patience).min();
            self.carry(&mut buffer, limit)?;
        }
    }

    /// How long the launcher may still take nothing. `None` when nothing waits for it, and when the
    /// supervisor could not hear it, because the command does not read its own input. At the end
    /// of a run, the shorter time of [`LAST_OUTPUT`] counts instead.
    fn patience_left(&mut self) -> Option<Duration> {
        let waits = self.launcher.is_some()
            && !self.to_launcher.is_empty()
            && self.to_command.len() < CHUNK
            && self.end.is_none();
        if !waits {
            self.waiting = None;
            return None;
        }
        let since = self.waiting.get_or_insert_with(Instant::now);
        Some(self.patience?.saturating_sub(since.elapsed()))
    }

    /// Goes on as if the launcher were gone, and leaves a mark for the log.
    fn let_go(&mut self) {
        if let Some(here) = &mut self.here {
            let _ = here.write_all(b".");
        }
        self.launcher_gone();
    }

    /// Returns false when the supervisor has dropped the session without a last message.
    fn take_orders(&mut self) -> bool {
        while let Some((inbox, _)) = &self.orders {
            match inbox.try_recv() {
                Ok(Order::Ready(message)) => {
                    self.say(&message);
                    self.begin();
                }
                Ok(Order::Rest(ended, done)) => {
                    self.held = None;
                    self.begin();
                    self.rest = Some(done);
                    self.end = Some(rest_until(self.waiting, ended, Instant::now()));
                }
                Ok(Order::Last(message)) => {
                    self.held = None;
                    self.begin();
                    self.last = Some(message);
                    self.over = true;
                    // After `Rest`, only this message is left.
                    let least = Instant::now() + Duration::from_secs(1);
                    let end = self.end.map(|end| end.max(least));
                    self.end = end.or_else(|| Some(Instant::now() + LAST_OUTPUT));
                }
                Err(TryRecvError::Empty) => return true,
                Err(TryRecvError::Disconnected) => self.orders = None,
            }
        }
        self.over
    }

    /// From here on the launcher gets the output, and first what has waited.
    fn begin(&mut self) {
        self.ready = true;
        let early = std::mem::take(&mut self.early);
        self.say(&early);
    }

    fn carry(&mut self, buffer: &mut [u8], limit: Option<Duration>) -> SandyardResult<()> {
        let mut talk = 0;
        if self.to_command.len() < CHUNK {
            talk |= libc::POLLIN;
        }
        if !self.to_launcher.is_empty() {
            talk |= libc::POLLOUT;
        }
        let input = self.input.as_ref().filter(|_| !self.to_command.is_empty());
        let hear = match self.ready {
            true => self.to_launcher.len() < CHUNK,
            false => self.early.len() < EARLY,
        };
        let output = |i: usize| self.outputs.get(i).map(|(_, f)| f).filter(|_| hear);
        let mut files = [
            watch(self.orders.as_ref().map(|(_, bell)| bell), libc::POLLIN),
            watch(self.launcher.as_ref(), talk),
            watch(input, libc::POLLOUT),
            watch(output(0), libc::POLLIN),
            watch(output(1), libc::POLLIN),
        ];
        wait(&mut files, limit, None)?;
        let [bell, launcher, input, outputs @ ..] = files.map(|f| f.revents);

        if bell != 0
            && let Some((_, bell)) = &mut self.orders
        {
            let _ = bell.read(&mut [0; 64]);
        }
        // From the last to the first, because one that has ended is taken out of the list.
        let ended = |i: usize, all: &mut Self| all.outputs.remove(i);
        for i in (0..outputs.len()).rev().filter(|i| outputs[*i] != 0) {
            let (kind, file) = &mut self.outputs[i];
            match file.read(buffer) {
                // The outer end of a terminal gives an error instead of an end.
                Ok(0) => drop(ended(i, self)),
                Err(e) if !later(&e) => drop(ended(i, self)),
                Err(_) => (),
                Ok(n) => {
                    let message = frame(*kind, &buffer[..n]);
                    match self.ready {
                        true => self.say(&message),
                        false => self.early.extend(message),
                    }
                }
            }
        }
        if launcher & libc::POLLOUT != 0 && !self.to_launcher.is_empty() {
            let to = self.launcher.as_ref().expect("poll named it");
            let before = self.to_launcher.len();
            if pass_on(to, &mut self.to_launcher).is_err() {
                self.launcher_gone();
            } else if self.to_launcher.len() < before {
                self.waiting = None;
            }
        }
        if launcher & !libc::POLLOUT != 0 && !self.listen(buffer, launcher) {
            self.launcher_gone();
        }
        if input != 0 {
            self.feed();
        }
        if self.input_ended && self.to_command.is_empty() && self.held.is_none() {
            self.input = None;
        }
        Ok(())
    }

    fn say(&mut self, message: &[u8]) {
        if self.launcher.is_some() {
            self.to_launcher.extend(message);
        }
    }

    fn feed(&mut self) {
        let ok = match &self.input {
            Some(input) => pass_on(input, &mut self.to_command).is_ok(),
            None => false,
        };
        if !ok {
            // The command has closed its input. It may go on without it.
            self.input = None;
            self.to_command.clear();
        }
    }

    /// Returns false when the launcher is gone or has sent something that cannot be right. That
    /// ends the connection. Whether the yard ends too is the decision of the supervisor.
    fn listen(&mut self, buffer: &mut [u8], events: libc::c_short) -> bool {
        let Some(launcher) = &mut self.launcher else {
            return true;
        };
        if events & libc::POLLIN == 0 {
            return false;
        }
        match launcher.read(buffer) {
            Ok(0) => return false,
            Ok(n) => self.incoming.0.extend(&buffer[..n]),
            Err(e) => return later(&e),
        }
        loop {
            match self.incoming.next() {
                Ok(None) => return true,
                Ok(Some((Kind::Input, bytes))) if !self.input_ended => {
                    if self.input.is_some() {
                        self.to_command.extend(bytes);
                    }
                }
                Ok(Some((Kind::InputEnd, _))) => self.input_ended = true,
                Ok(Some((Kind::Took, _))) => self.waiting = None,
                // It can also come after the last message, when nothing is left to resize.
                Ok(Some((Kind::Size, size))) => {
                    if self.held.is_some()
                        && let Some(terminal) = &self.input
                        && resize(terminal, &size).is_err()
                    {
                        return false;
                    }
                }
                _ => return false,
            }
        }
    }

    fn launcher_gone(&mut self) {
        self.launcher = None;
        self.here = None;
        self.to_launcher.clear();
        self.input_ended = true;
    }
}

// ---------------------------------------------------------------------------
// The launcher's side
// ---------------------------------------------------------------------------

/// The launcher's end of the connection, after the supervisor has taken the lock.
#[derive(Debug)]
pub struct LauncherChannel {
    socket: UnixStream,
    has_tty: bool,
}

/// Transfers ownership of `yard_lock` to the supervisor over `socket_path` via `SCM_RIGHTS`,
/// waits for the supervisor's acknowledgement, and drops the launcher's descriptor without
/// calling `flock(LOCK_UN)` so the service alone holds the lock until cleanup completes.
pub fn handoff_yard_lock(
    socket_path: &Path,
    yard_lock: YardLock,
) -> SandyardResult<LauncherChannel> {
    let no_answer = "reach the supervisor of the yard";
    let socket = meet(socket_path).map_err(failed(no_answer))?;
    check_owner(&socket)?;
    let first = frame(Kind::Lock, &size_of_terminal(&io::stdout()));
    send_files(&socket, &first, &[yard_lock.as_fd()]).map_err(failed("hand over the lock"))?;
    let mut answer = [0; HEADER + 1];
    socket
        .set_read_timeout(Some(MEETING))
        .and_then(|()| (&socket).read_exact(&mut answer))
        .map_err(failed(no_answer))?;
    match Incoming(answer.to_vec()).next()? {
        Some((Kind::Taken, has_tty)) => Ok(LauncherChannel {
            socket,
            has_tty: has_tty == [1],
        }),
        _ => Err(broken("The supervisor did not take the lock.")),
    }
}

/// The service may need a moment until it has made the socket.
fn meet(socket_path: &Path) -> io::Result<UnixStream> {
    let end = Instant::now() + MEETING;
    let name = socket_path.file_name().unwrap_or_default();
    let dir = socket_path.parent().unwrap_or(Path::new("/"));
    loop {
        // Through the open folder, because the whole path may be too long for a socket.
        let socket = File::open(dir).and_then(|d| UnixStream::connect(pinned(&d).join(name)));
        match socket {
            Err(e)
                if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused)
                    && Instant::now() < end =>
            {
                thread::sleep(Duration::from_millis(5));
            }
            result => return result,
        }
    }
}

/// Connects the launcher's terminal (with `SIGWINCH` and raw-mode restore) or stdio pipes
/// to the supervisor after lock handoff has already transferred ownership, returning the final
/// [`RunOutcome`] sent over the control channel.
///
/// `started` is called once, when the command has started. Nothing of the command is shown before,
/// and the terminal is still the ordinary one. It is never called when the start is refused or the
/// command does not exist.
pub fn connect_launcher_channel(
    channel: LauncherChannel,
    started: impl FnOnce(),
) -> SandyardResult<RunOutcome> {
    let mut started = Some(started);
    let LauncherChannel {
        mut socket,
        has_tty,
    } = channel;
    let setup = failed("prepare the connection");
    socket.set_nonblocking(true).map_err(&setup)?;
    let own = |fd: BorrowedFd| fd.try_clone_to_owned().map(File::from).map_err(&setup);
    let mut input = own(io::stdin().as_fd())?;
    let mut output = own(io::stdout().as_fd())?;
    let mut errors = own(io::stderr().as_fd())?;

    let mut buffer = vec![0; CHUNK];
    // Nothing that a yard prints reaches the terminal of the owner without these (F82).
    let (mut clean_output, mut clean_errors) = (OutputFilter::new(), OutputFilter::new());
    let mut incoming = Incoming::default();
    let mut to_supervisor = Vec::new();
    // Only between `Ready` and the end. Until then, Ctrl-C still ends the launcher.
    let mut owners_terminal: Option<OwnersTerminal> = None;
    let mut ready = false;
    let mut reading = false;
    let mut told = Instant::now();
    loop {
        let mask = owners_terminal.as_ref().map(|t| &t.old_mask);
        // Below, a signal arrives only when no file is ready, and during nonstop output one
        // always is. Here it arrives in every round.
        wait(&mut [], Some(Duration::ZERO), mask)?;
        if mask.is_some() && RESIZED.swap(false, Ordering::Relaxed) {
            to_supervisor.extend(frame(Kind::Size, &size_of_terminal(&output)));
        }
        let talk = if to_supervisor.is_empty() {
            libc::POLLIN
        } else {
            libc::POLLIN | libc::POLLOUT
        };
        let input_now = (reading && to_supervisor.is_empty()).then_some(&input);
        let mut files = [watch(Some(&socket), talk), watch(input_now, libc::POLLIN)];
        wait(&mut files, None, mask)?;

        if files[1].revents != 0 {
            match input.read(&mut buffer) {
                Err(e) if later(&e) => (),
                Ok(0) | Err(_) if has_tty => return Ok(cut(EndReason::TerminalClosed)),
                Ok(0) | Err(_) => {
                    reading = false;
                    to_supervisor.extend(frame(Kind::InputEnd, &[]));
                }
                Ok(n) => to_supervisor.extend(frame(Kind::Input, &buffer[..n])),
            }
        }
        if files[0].revents & libc::POLLOUT != 0 && pass_on(&socket, &mut to_supervisor).is_err() {
            // The last output and the reason for the end may still wait to be read.
            to_supervisor.clear();
            reading = false;
        }
        if files[0].revents & !libc::POLLOUT == 0 {
            continue;
        }
        match socket.read(&mut buffer) {
            Err(e) if later(&e) => continue,
            Ok(0) | Err(_) => return lost(ready),
            Ok(n) => incoming.0.extend(&buffer[..n]),
        }
        let mut took = || {
            if told.elapsed() >= SIGN_OF_LIFE {
                told = Instant::now();
                to_supervisor.extend(frame(Kind::Took, &[]));
                // If this goes wrong, the next round finds out.
                let _ = pass_on(&socket, &mut to_supervisor);
            }
        };
        loop {
            let shown = match incoming.next() {
                Ok(None) => break,
                Ok(Some((Kind::Output, bytes))) => {
                    show(&mut output, &clean_output.filter(&bytes), &mut took)
                }
                Ok(Some((Kind::ErrorOutput, bytes))) => {
                    show(&mut errors, &clean_errors.filter(&bytes), &mut took)
                }
                Ok(Some((kind, content))) => match parse(kind, &content) {
                    Ok(SupervisorMessage::Refused { refusal }) => {
                        return Ok(RunOutcome::Refused(refusal));
                    }
                    Ok(SupervisorMessage::Ended { end }) => return Ok(RunOutcome::Finished(end)),
                    Ok(SupervisorMessage::Ready) => {
                        if let Some(started) = started.take() {
                            started();
                        }
                        ready = true;
                        reading = true;
                        // The command runs, so a terminal that is gone by now is a closed one
                        // and no refusal.
                        let taken = has_tty.then(OwnersTerminal::take).transpose();
                        taken.map(|terminal| owners_terminal = terminal)
                    }
                    Err(_) => return lost(ready),
                },
                Err(_) => return lost(ready),
            };
            if shown.is_err() {
                return Ok(cut(EndReason::TerminalClosed));
            }
        }
    }
}

/// The connection broke. Before `Ready`, the command has not run.
fn lost(ready: bool) -> SandyardResult<RunOutcome> {
    if ready {
        return Ok(cut(EndReason::SupervisorError));
    }
    Err(broken(
        "The supervisor of the yard ended before the command started, and gave no reason.",
    ))
}

fn cut(reason: EndReason) -> RunOutcome {
    RunOutcome::Finished(RunEnd {
        reason,
        exit_code: None,
        signal: None,
        nono_audit: NonoAuditStatus::Unavailable {
            detail: "The connection to the yard ended before the yard.".to_owned(),
        },
        log_path: None,
        blocked_hints: Vec::new(),
    })
}

/// Writes everything, also when another program has told the terminal never to wait. Calls `took`
/// after each piece.
fn show(to: &mut File, mut bytes: &[u8], took: &mut impl FnMut()) -> SandyardResult<()> {
    while !bytes.is_empty() {
        match to.write(&bytes[..bytes.len().min(PIECE)]) {
            Ok(n) => {
                bytes = &bytes[n..];
                took();
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => (),
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                wait(&mut [watch(Some(to), libc::POLLOUT)], None, None)?;
            }
            Err(e) => return Err(failed("show the output")(e)),
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The output filter (F82)
// ---------------------------------------------------------------------------

/// The longest sequence of parameters that is held back to be judged. A longer one is dropped.
const LONGEST_HELD: usize = 256;

/// Modes of the terminal that a yard may switch with `CSI ? … h` and `CSI ? … l`. Every other
/// mode, and every mode without the question mark (one of them locks the keyboard), is dropped.
const MODES_PASSED: [u32; 20] = [
    1, 6, 7, 9, 12, 25, 47, 66, 1000, 1002, 1003, 1004, 1005, 1006, 1015, 1047, 1048, 1049, 2004,
    2026,
];

/// Controls that move the cursor, change the colour or edit the screen. No one of them makes
/// the terminal answer or reach outside.
const CSI_PASSED: &[u8] = b"mABCDEFGHfd`aeIZJKLMPX@STrsu";

/// Escape sequences of one more byte: cursor save and restore, keypad mode, line feeds, reset.
const ESCAPE_PASSED: &[u8] = b"78=>DEHMc";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Part {
    Ground,
    Escape,
    /// After `ESC` and a byte like `(` or `#`.
    Choice,
    Csi,
    /// A string that the yard may fill with anything: OSC, DCS, APC, PM, SOS and the title of
    /// Screen. Only `osc` ends with `BEL`.
    Text {
        osc: bool,
    },
    TextEscape,
}

/// Keeps everything out of a yard's output that could steer the terminal of the owner: it drops
/// every string sequence (so clipboard writes with OSC 52, titles, colour changes and hyperlinks
/// with OSC, and also DCS, APC, PM and SOS), every query, in 7-bit and 8-bit form, with `BEL`,
/// `ESC \` and `ST` as end. Colour (SGR), cursor movement and editing of the screen pass.
///
/// What it lets through is a short list. Every other byte sequence that begins with `ESC` or a
/// C1 control is dropped whole. So the output holds an `ESC` only at the start of a sequence that
/// is on the list, and holds no C1 control at all. The state lives between calls, so a sequence
/// that arrives in pieces, down to one byte at a time, is dropped like one that arrives whole. A
/// sequence that does not end is dropped without end, as the terminal would take it: the memory
/// stays small. Use one filter for each stream of output.
///
/// Letters of UTF-8 are held back until they are complete, and come out only when they are valid
/// (shortest form, no surrogate, nothing above U+10FFFF). A byte that breaks a letter, or ends
/// the output inside of one, gives U+FFFD, and the byte itself is handled as the start of
/// something new. So a byte `80` to `9F` never comes out, alone or as a part of a letter. Known
/// limit: a terminal that is not in UTF-8 mode shows the letters of other languages wrongly.
#[derive(Debug)]
pub struct OutputFilter {
    part: Part,
    held: Vec<u8>,
    spoiled: bool,
    more: u8,
    /// A letter of UTF-8 in progress, held back until it is complete and valid: the bytes of it,
    /// how many are still to come, and the range that the next one must be in.
    letter: [u8; 4],
    letter_len: usize,
    letter_need: u8,
    next_range: (u8, u8),
    /// The lead byte of the letter that is in progress inside a string.
    lead: u8,
    dropped: u64,
}

impl Default for OutputFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl OutputFilter {
    pub fn new() -> Self {
        Self {
            part: Part::Ground,
            held: Vec::new(),
            spoiled: false,
            more: 0,
            letter: [0; 4],
            letter_len: 0,
            letter_need: 0,
            next_range: (0x80, 0xBF),
            lead: 0,
            dropped: 0,
        }
    }

    /// How much memory the filter holds for a sequence in progress. It has a fixed bound.
    pub fn held_capacity(&self) -> usize {
        self.held.capacity()
    }

    /// How many sequences and controls were dropped so far.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// The bytes that may be shown for these bytes of output.
    pub fn filter(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(bytes.len());
        self.filter_into(bytes, &mut out);
        out
    }

    pub fn filter_into(&mut self, bytes: &[u8], out: &mut Vec<u8>) {
        for &b in bytes {
            self.step(b, out);
        }
    }

    /// The output ends. Only a letter that was held back comes out; a sequence never does.
    pub fn finish(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.letter_need > 0 {
            out.extend(REPLACEMENT);
        }
        self.part = Part::Ground;
        self.held.clear();
        self.spoiled = false;
        self.more = 0;
        self.lead = 0;
        self.letter_len = 0;
        self.letter_need = 0;
        out
    }

    fn drop_one(&mut self) {
        self.dropped += 1;
    }

    fn begin(&mut self, part: Part) {
        self.part = part;
        self.held.clear();
        self.spoiled = false;
    }

    /// The first byte of a C1 control, which is the same as `ESC` and a letter.
    fn control(&mut self, b: u8) {
        match b {
            0x9B => self.begin(Part::Csi),
            0x9D => self.begin(Part::Text { osc: true }),
            0x90 | 0x98 | 0x9E | 0x9F => self.begin(Part::Text { osc: false }),
            _ => self.drop_one(),
        }
    }

    fn step(&mut self, b: u8, out: &mut Vec<u8>) {
        loop {
            match self.part {
                Part::Ground => {
                    if self.letter_need > 0 {
                        let (low, high) = self.next_range;
                        if (low..=high).contains(&b) {
                            self.letter[self.letter_len] = b;
                            self.letter_len += 1;
                            self.letter_need -= 1;
                            self.next_range = (0x80, 0xBF);
                            if self.letter_need == 0 {
                                let len = std::mem::take(&mut self.letter_len);
                                // `C2 80` to `C2 9F` is a control in UTF-8.
                                match self.letter[0] == 0xC2 && b < 0xA0 {
                                    true => self.control(b),
                                    false => out.extend(&self.letter[..len]),
                                }
                            }
                            return;
                        }
                        // Not a letter. A terminal shows a sign for it and goes on with this
                        // byte, and so does this.
                        out.extend(REPLACEMENT);
                        self.letter_need = 0;
                        self.letter_len = 0;
                    }
                    match b {
                        0x1B => self.begin(Part::Escape),
                        // The terminal could answer with a text of the owner's setting.
                        0x05 => self.drop_one(),
                        // A control, or the middle of a letter that does not exist.
                        0x80..=0x9F => self.control(b),
                        0xC2..=0xF4 => {
                            self.letter[0] = b;
                            self.letter_len = 1;
                            self.letter_need = more_bytes(b);
                            // The second byte has a narrower range after these leads, so no
                            // longer form and no surrogate gets through.
                            self.next_range = match b {
                                0xE0 => (0xA0, 0xBF),
                                0xED => (0x80, 0x9F),
                                0xF0 => (0x90, 0xBF),
                                0xF4 => (0x80, 0x8F),
                                _ => (0x80, 0xBF),
                            };
                        }
                        _ => out.push(b),
                    }
                    return;
                }
                Part::Escape | Part::Choice | Part::Csi => {
                    // The terminal runs these at once and goes on with the sequence.
                    match b {
                        0x18 | 0x1A => {
                            self.drop_one();
                            self.part = Part::Ground;
                            return;
                        }
                        0x1B => {
                            self.drop_one();
                            self.begin(Part::Escape);
                            return;
                        }
                        0x05 | 0x7F => return,
                        0x00..=0x1F => {
                            out.push(b);
                            return;
                        }
                        0x80..=0xFF => {
                            self.drop_one();
                            self.part = Part::Ground;
                            continue;
                        }
                        _ => (),
                    }
                    match self.part {
                        Part::Escape => self.after_escape(b, out),
                        Part::Choice => self.after_choice(b, out),
                        _ => self.in_csi(b, out),
                    }
                    return;
                }
                Part::Text { osc } => {
                    if self.more > 0 {
                        if (0x80..=0xBF).contains(&b) {
                            self.more -= 1;
                            // `C2 9C` is the string terminator in UTF-8.
                            if b == 0x9C && self.lead == 0xC2 {
                                self.end_text();
                            }
                            return;
                        }
                        self.more = 0;
                    }
                    match b {
                        0x1B => self.part = Part::TextEscape,
                        0x07 if osc => self.end_text(),
                        0x18 | 0x1A | 0x9C => self.end_text(),
                        0xC2..=0xF4 => {
                            self.lead = b;
                            self.more = more_bytes(b);
                        }
                        _ => (),
                    }
                    return;
                }
                Part::TextEscape => {
                    if b == b'\\' {
                        self.end_text();
                        return;
                    }
                    // The string is cut off, and what follows is a new sequence.
                    self.drop_one();
                    self.begin(Part::Escape);
                }
            }
        }
    }

    fn end_text(&mut self) {
        self.drop_one();
        self.part = Part::Ground;
        self.more = 0;
    }

    fn after_escape(&mut self, b: u8, out: &mut Vec<u8>) {
        match b {
            b'[' => self.begin(Part::Csi),
            b']' => self.begin(Part::Text { osc: true }),
            // DCS, APC, PM, SOS and the title of Screen.
            b'P' | b'_' | b'^' | b'X' | b'k' => self.begin(Part::Text { osc: false }),
            0x20..=0x2F => {
                self.begin(Part::Choice);
                self.held.push(b);
            }
            _ if ESCAPE_PASSED.contains(&b) => {
                out.extend([0x1B, b]);
                self.part = Part::Ground;
            }
            _ => {
                self.drop_one();
                self.part = Part::Ground;
            }
        }
    }

    fn after_choice(&mut self, b: u8, out: &mut Vec<u8>) {
        if (0x20..=0x2F).contains(&b) {
            match self.held.len() < LONGEST_HELD {
                true => self.held.push(b),
                false => self.spoiled = true,
            }
            return;
        }
        // The choice of a character set and the test pattern of a line, nothing else.
        let good = !self.spoiled
            && match self.held.as_slice() {
                b"(" | b")" | b"*" | b"+" => true,
                b"#" => (b'3'..=b'8').contains(&b),
                _ => false,
            };
        match good {
            true => {
                out.push(0x1B);
                out.extend(&self.held);
                out.push(b);
            }
            false => self.drop_one(),
        }
        self.part = Part::Ground;
    }

    fn in_csi(&mut self, b: u8, out: &mut Vec<u8>) {
        match b {
            0x20..=0x3F => {
                // A parameter after an intermediate, or a marker that is not the first byte, is
                // judged by `csi_passes`, which lets only the known shapes through.
                match self.held.len() < LONGEST_HELD {
                    true => self.held.push(b),
                    false => self.spoiled = true,
                }
            }
            _ => {
                match !self.spoiled && csi_passes(&self.held, b) {
                    true => {
                        out.extend([0x1B, b'[']);
                        out.extend(&self.held);
                        out.push(b);
                    }
                    false => self.drop_one(),
                }
                self.part = Part::Ground;
            }
        }
    }
}

/// What a terminal shows for a byte that is not a letter of UTF-8: U+FFFD.
const REPLACEMENT: [u8; 3] = [0xEF, 0xBF, 0xBD];

/// How many bytes follow this lead byte of a letter.
fn more_bytes(lead: u8) -> u8 {
    match lead {
        0xC2..=0xDF => 1,
        0xE0..=0xEF => 2,
        _ => 3,
    }
}

fn digits(text: &[u8]) -> bool {
    text.iter()
        .all(|c| c.is_ascii_digit() || *c == b';' || *c == b':')
}

/// Whether the control with these bytes between `CSI` and its last byte may pass.
fn csi_passes(held: &[u8], last: u8) -> bool {
    if let Some((b'?', rest)) = held.split_first() {
        let known = |p: &[u8]| {
            std::str::from_utf8(p)
                .ok()
                .and_then(|p| p.parse::<u32>().ok())
                .is_some_and(|mode| MODES_PASSED.contains(&mode))
        };
        return (last == b'h' || last == b'l') && rest.split(|c| *c == b';').all(known);
    }
    let end = held
        .iter()
        .position(|c| (0x20..=0x2F).contains(c))
        .unwrap_or(held.len());
    let (params, inter) = held.split_at(end);
    if !digits(params) {
        return false;
    }
    match inter {
        // The shape of the cursor.
        b" " => last == b'q',
        b"" => CSI_PASSED.contains(&last),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// The owner's terminal
// ---------------------------------------------------------------------------

/// What an agent may have switched on and a killed one leaves behind. First, anything that was
/// cut off is cancelled. The cursor is stored before each step that would move it. The last steps
/// bring back the colours of the terminal, the ordinary letters and their ordinary look.
const RESET_SCREEN: &[u8] = b"\x18\x1b7\x1b[?1049l\x1b7\x1b[?6l\x1b[r\x1b8\
    \x1b[?2026l\x1b[?1l\x1b>\x1b[?7h\x1b[?25h\x1b[?2004l\x1b[?1004l\
    \x1b[?5l\x1b[4l\x1b[?9l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?1015l\
    \x1b[=0u\x1b[>4;0m\x1b]104\x1b\\\x1b]110\x1b\\\x1b]111\x1b\\\x1b]112\x1b\\\
    \x1b(B\x0f\x1b[0m";

struct Modes {
    before: libc::termios,
    raw: libc::termios,
}

// For the signal handler, which can reach nothing else. Not null while the terminal is raw.
static MODES: AtomicPtr<Modes> = AtomicPtr::new(ptr::null_mut());
static RESIZED: AtomicBool = AtomicBool::new(false);

const SIGNALS: [libc::c_int; 7] = [
    libc::SIGHUP,
    libc::SIGINT,
    libc::SIGQUIT,
    libc::SIGTERM,
    libc::SIGTSTP,
    libc::SIGCONT,
    libc::SIGWINCH,
];

/// The owner's terminal passes on every key. Dropping this value gives the old terminal back,
/// and so do `SIGHUP`, `SIGINT`, `SIGQUIT`, `SIGTERM` and `SIGTSTP`. Any other signal that ends or
/// stops the launcher leaves the terminal as it is.
struct OwnersTerminal {
    old_mask: libc::sigset_t,
    old_actions: Vec<(libc::c_int, libc::sigaction)>,
}

impl OwnersTerminal {
    fn take() -> SandyardResult<Self> {
        let setup = failed("prepare the terminal");
        // SAFETY: the structures hold only numbers, for which zero is a valid value. All of them
        // are live during their calls. The handler uses only what is made for handlers.
        unsafe {
            let mut before: libc::termios = std::mem::zeroed();
            check(libc::tcgetattr(0, &raw mut before)).map_err(&setup)?;
            let mut raw = before;
            libc::cfmakeraw(&raw mut raw);
            raw.c_cc[libc::VMIN] = 1;
            raw.c_cc[libc::VTIME] = 0;
            // Never freed, because a signal can come at any time.
            MODES.store(
                Box::leak(Box::new(Modes { before, raw })),
                Ordering::Release,
            );
            // These two arrive only while the launcher waits, so none is missed before.
            let mut later: libc::sigset_t = std::mem::zeroed();
            libc::sigaddset(&raw mut later, libc::SIGWINCH);
            libc::sigaddset(&raw mut later, libc::SIGCONT);
            let mut old_mask = std::mem::zeroed();
            libc::pthread_sigmask(libc::SIG_BLOCK, &raw const later, &raw mut old_mask);
            let mut this = Self {
                old_mask,
                old_actions: Vec::new(),
            };
            for signal in SIGNALS {
                let mut action: libc::sigaction = std::mem::zeroed();
                let mut old: libc::sigaction = std::mem::zeroed();
                check(libc::sigaction(signal, ptr::null(), &raw mut old)).map_err(&setup)?;
                // For example after `nohup`.
                if old.sa_sigaction == libc::SIG_IGN && signal != libc::SIGWINCH {
                    continue;
                }
                action.sa_sigaction = on_signal as *const () as libc::sighandler_t;
                libc::sigfillset(&raw mut action.sa_mask);
                check(libc::sigaction(signal, &raw const action, ptr::null_mut()))
                    .map_err(&setup)?;
                this.old_actions.push((signal, old));
            }
            RESIZED.store(true, Ordering::Relaxed);
            check(libc::tcsetattr(0, libc::TCSANOW, &raw const raw)).map_err(&setup)?;
            Ok(this)
        }
    }
}

impl Drop for OwnersTerminal {
    fn drop(&mut self) {
        give_back();
        MODES.store(ptr::null_mut(), Ordering::Release);
        // SAFETY: gives back exactly what `take` has read.
        unsafe {
            for (signal, old) in &self.old_actions {
                libc::sigaction(*signal, old, ptr::null_mut());
            }
            libc::pthread_sigmask(libc::SIG_SETMASK, &raw const self.old_mask, ptr::null_mut());
        }
    }
}

/// Ctrl-C does not end this program any more, until it ends by itself. [`was_interrupted`] tells
/// about it. Threads and programs that start later are the same.
pub(crate) fn hold_interrupts() {
    // SAFETY: the set is live, and `interrupt` has filled it.
    unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &interrupt(), ptr::null_mut()) };
}

pub(crate) fn was_interrupted() -> bool {
    let now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: both structures are live, and nobody wants to know more about the signal.
    unsafe { libc::sigtimedwait(&interrupt(), ptr::null_mut(), &now) == libc::SIGINT }
}

fn interrupt() -> libc::sigset_t {
    // SAFETY: the structure holds only numbers, and an empty one is valid.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigaddset(&raw mut set, libc::SIGINT);
        set
    }
}

/// Runs in the middle of anything, so it may use only functions that are made for that.
extern "C" fn on_signal(signal: libc::c_int) {
    // SAFETY: all of these may be used in a handler, and `errno` is this thread's own.
    unsafe {
        let errno = *libc::__errno_location();
        match signal {
            libc::SIGWINCH => RESIZED.store(true, Ordering::Relaxed),
            libc::SIGCONT => {
                if let Some(modes) = MODES.load(Ordering::Acquire).as_ref()
                    && in_front()
                {
                    libc::tcsetattr(0, libc::TCSANOW, &raw const modes.raw);
                }
                RESIZED.store(true, Ordering::Relaxed);
            }
            libc::SIGTSTP => {
                give_back();
                libc::raise(libc::SIGSTOP);
            }
            _ => {
                give_back();
                libc::signal(signal, libc::SIG_DFL);
                // It waits until this handler has returned, and ends the launcher then.
                libc::raise(signal);
            }
        }
        *libc::__errno_location() = errno;
    }
}

/// While another program has the terminal, for example the shell, nothing may be changed.
fn in_front() -> bool {
    // SAFETY: both take plain numbers and may be used in a signal handler.
    let front = unsafe { libc::tcgetpgrp(0) };
    front < 0 || front == unsafe { libc::getpgrp() }
}

/// Also called by the signal handler, so it uses only functions that are made for that.
fn give_back() {
    // SAFETY: the value is never freed or changed.
    let Some(modes) = (unsafe { MODES.load(Ordering::Acquire).as_ref() }) else {
        return;
    };
    if !in_front() {
        return;
    }
    // SAFETY: the calls take plain numbers and live values.
    unsafe {
        // What the owner typed or pasted for the agent must not become a command for the shell.
        libc::tcflush(0, libc::TCIFLUSH);
        libc::tcsetattr(0, libc::TCSANOW, &raw const modes.before);
        let mut output = libc::pollfd {
            fd: 1,
            events: libc::POLLOUT,
            revents: 0,
        };
        // A terminal that takes nothing must not hold up the end.
        if libc::poll(&raw mut output, 1, 100) == 1 {
            libc::write(1, RESET_SCREEN.as_ptr().cast(), RESET_SCREEN.len());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::yards::try_lock_yard;

    #[test]
    fn messages_arrive_whole_in_any_pieces() {
        let all = [frame(Kind::Input, b"one"), frame(Kind::InputEnd, b"")].concat();
        let mut incoming = Incoming::default();
        let mut got = Vec::new();
        for byte in all {
            incoming.0.push(byte);
            got.extend(incoming.next().unwrap());
        }
        let want = [(Kind::Input, b"one".to_vec()), (Kind::InputEnd, vec![])];
        assert_eq!(got, want);
    }

    #[test]
    fn a_much_too_long_message_is_refused_by_its_header() {
        for (kind, limit) in [
            (Kind::Lock, 8),
            (Kind::Size, 8),
            (Kind::Input, CHUNK),
            (Kind::Output, CHUNK),
            (Kind::Message, LONGEST_MESSAGE),
        ] {
            let head = |length: usize| {
                let [a, b, c, d] = (length as u32).to_be_bytes();
                header([kind as u8, a, b, c, d])
            };
            assert_eq!(head(limit).unwrap(), (kind, limit));
            assert!(head(limit + 1).is_err(), "{kind:?}");
        }
        assert!(header([KINDS.len() as u8, 0, 0, 0, 0]).is_err());
    }

    /// A connection to a launcher that does nothing by itself.
    fn connected() -> (
        TerminalSession,
        LauncherChannel,
        YardLock,
        tempfile::TempDir,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let yard = dir.path().join("yard");
        ensure_private_dir(&yard).unwrap();
        let socket = dir.path().join("run/socket");
        let mut session = create_supervisor_io(&socket, RunMode::Interactive, true).unwrap();
        let lock = try_lock_yard(&yard).unwrap();
        let launcher = thread::spawn(move || handoff_yard_lock(&socket, lock).unwrap());
        let lock = session.receive_yard_lock(&yard.join(".lock")).unwrap();
        (session, launcher.join().unwrap(), lock, dir)
    }

    /// The supervisor may need long for its own work between the end of the yard and the rest of the
    /// output. A launcher that reads does not lose anything then, and one that takes nothing gets
    /// no second time.
    #[test]
    fn only_the_delay_of_the_launcher_counts_at_the_end() {
        let ended = Instant::now();
        let at = |secs| ended + Duration::from_secs(secs);
        assert_eq!(rest_until(None, ended, at(60)), at(70));
        assert_eq!(rest_until(Some(at(59)), ended, at(60)), at(69));
        assert_eq!(rest_until(Some(at(1)), ended, at(60)), at(11));
        // What it did not take before counts for the longer time during the run.
        assert_eq!(rest_until(Some(ended), at(30), at(31)), at(40));

        let (mut session, mut launcher, _lock, _dir) = connected();
        let (_, stdout, _) = session.child_stdio().unwrap();
        session.send_message(&SupervisorMessage::Ready).unwrap();
        let reader = thread::spawn(move || {
            let mut all = Incoming::default();
            launcher.socket.read_to_end(&mut all.0).unwrap();
            let mut output = 0;
            while let Some((kind, content)) = all.next().unwrap() {
                output += if kind == Kind::Output {
                    content.len()
                } else {
                    0
                };
            }
            output
        });
        let written = write_up_to(1 << 20, stdout, Duration::from_secs(10));
        let long_ago = Instant::now().checked_sub(LAST_OUTPUT * 2).unwrap();
        session.finish_output(long_ago).unwrap();
        assert!(!session.has_let_go().unwrap());
        session.send_message(&broken_run()).unwrap();
        assert_eq!((written, reader.join().unwrap()), (1 << 20, 1 << 20));
    }

    /// Writes so many bytes, or fewer when nobody makes room for more within the time.
    fn write_up_to(most: usize, to: OwnedFd, patience: Duration) -> usize {
        let mut to = never_wait(to.into()).unwrap();
        let mut written = 0;
        while written < most {
            let mut files = [watch(Some(&to), libc::POLLOUT)];
            wait(&mut files, Some(patience), None).unwrap();
            if files[0].revents == 0 {
                break;
            }
            match to.write(&vec![b'x'; CHUNK.min(most - written)]) {
                Err(e) if later(&e) => (),
                result => written += result.unwrap(),
            }
        }
        written
    }

    /// The owner's window is then gone, and the command goes on until the supervisor ends it.
    #[test]
    fn a_broken_message_ends_the_connection_and_not_the_command() {
        let broken = [
            vec![99, 0, 0, 0, 0],
            vec![Kind::Input as u8, 255, 255, 255, 255],
            frame(Kind::Size, b"short"),
            frame(Kind::Lock, &[0; SIZE_BYTES]),
            frame(Kind::Message, b"{}"),
        ];
        for message in broken {
            let (mut session, mut launcher, _lock, _dir) = connected();
            let (_, stdout, _) = session.child_stdio().unwrap();
            session.send_message(&SupervisorMessage::Ready).unwrap();
            assert!(!session.client_disconnected().unwrap());

            launcher.socket.write_all(&message).unwrap();
            let mut gone = [watch(Some(&session.gone), libc::POLLIN)];
            wait(&mut gone, Some(Duration::from_secs(10)), None).unwrap();
            assert!(session.client_disconnected().unwrap(), "{message:?}");
            // Far more than the terminal keeps, so somebody still reads it.
            let written = write_up_to(1 << 18, stdout, Duration::from_secs(10));
            assert_eq!(written, 1 << 18, "nobody reads the output any more");
            session.send_message(&broken_run()).unwrap();
        }
    }

    /// The owner changes the window while the last output still waits for the launcher.
    #[test]
    fn a_new_size_after_the_last_message_loses_nothing() {
        let (mut session, mut launcher, _lock, _dir) = connected();
        let (_, stdout, _) = session.child_stdio().unwrap();
        session.send_message(&SupervisorMessage::Ready).unwrap();
        let written = write_up_to(usize::MAX, stdout, Duration::from_millis(500));
        let supervisor = thread::spawn(move || session.send_message(&broken_run()));
        // The supervisor must have seen the last message before the size.
        thread::sleep(Duration::from_millis(500));
        let size = frame(Kind::Size, &[0; SIZE_BYTES]);
        launcher.socket.write_all(&size).unwrap();

        let mut all = Incoming::default();
        launcher.socket.read_to_end(&mut all.0).unwrap();
        let (mut output, mut messages) = (0, Vec::new());
        while let Some((kind, content)) = all.next().unwrap() {
            match kind {
                Kind::Output => output += content.len(),
                _ => messages.push(parse(kind, &content).unwrap()),
            }
        }
        assert_eq!((output, all.0.len()), (written, 0));
        assert_eq!(messages, [SupervisorMessage::Ready, broken_run()]);
        supervisor.join().unwrap().unwrap();
    }

    fn broken_run() -> SupervisorMessage {
        SupervisorMessage::Refused {
            refusal: broken("planted"),
        }
    }

    #[test]
    fn a_supervisor_message_survives_the_way() {
        let mut incoming = Incoming::default();
        write_supervisor_message(&mut incoming.0, &broken_run()).unwrap();
        let (kind, content) = incoming.next().unwrap().unwrap();
        assert_eq!(parse(kind, &content).unwrap(), broken_run());
        parse(Kind::Output, &content).unwrap_err();
    }
}
