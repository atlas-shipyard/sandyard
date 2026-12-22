//! The connection between the launcher and the supervisor, and the private terminal of a run.
//!
//! One connection carries everything: the lock of the yard, the input, the output, the size of
//! the terminal, and the reason for the end. Each message has one byte for its kind, four bytes
//! for its length, and its content.
//!
//! The command gets one end of a new terminal or of three pipes, and never the terminal of the
//! owner. The supervisor carries the bytes in a thread of its own ([`Pump`]), so a launcher that
//! hangs never holds up the supervisor itself.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::attach::{DetachDetector, DetachKeys, ReplayBuffer};
use crate::folders::{ensure_private_dir, optional_anchor, pinned, private};
use crate::types::{
    CheckedDir, EndReason, NonoAuditStatus, PublishSpec, Refusal, RefusalKind, RunEnd, RunMode,
    RunOutcome, SandyardResult, SupervisorMessage,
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
/// For the end message of an `exec` whose outputs something else still holds.
const LAST_WORD: Duration = Duration::from_secs(2);
/// The most that a pipe can hold (`fs.pipe-max-size`, which a program without rights cannot
/// pass). All that a command wrote before it exited is in its pipes within so much.
const PIPE_MOST: usize = 1024 * 1024;
/// Maximum time a post-handoff connection on `RUN.sock` may take to send its request frame.
const POST_ACCEPT_TIMEOUT: Duration = Duration::from_secs(2);
/// Maximum time a departing terminal socket is kept open while flushing the remainder of a
/// half-sent frame plus `Detached` or `TakenOver`.
const CLOSING_CLIENT_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum concurrent unfinished post-handoff connections held on `RUN.sock`.
const MAX_PENDING_POST_CLIENTS: usize = 16;
/// Maximum unacknowledged input bytes a paced launcher keeps in flight to the supervisor
/// (`< CHUNK`, so `Pump::to_command` never hits `CHUNK` and `Pump` always polls for `Kind::Detach`).
const INPUT_WINDOW: usize = 32 * 1024;
/// Minimum drained input bytes before `Pump` sends an incremental `Kind::InputCredit` frame while
/// more input still waits in `to_command`. Fast readers still coalesce each `feed()` write into a
/// single frame.
const INPUT_CREDIT_STEP: usize = 1024;
/// How long a detachable TTY launcher waits with zero input credit and no fresh `InputCredit`
/// frame before resuming `stdin` reads so the detach keys remain reachable. Bytes read while
/// stalled are kept in [`MAX_STALL_BUFFER`] and delivered in order once credit returns.
const INPUT_STALL_TIMEOUT: Duration = Duration::from_secs(2);
/// Maximum unread input bytes kept locally in a detachable TTY launcher during a stall so pauses
/// and slow readers never lose pasted input while `stdin` stays polled for the detach keys.
const MAX_STALL_BUFFER: usize = 4 * 1024 * 1024;

fn stall_buffer_full_notice(secs: u64, bytes: usize) -> String {
    let unit = if bytes == 1 { "byte" } else { "bytes" };
    format!(
        "\r\nsandyard: more than 4 MiB of input is waiting because the program has not read it for {secs} s; {bytes} {unit} were dropped.\r\n"
    )
}

fn dropped_on_detach_notice(bytes: usize) -> String {
    let unit = if bytes == 1 { "byte" } else { "bytes" };
    format!(
        "\r\nsandyard: {bytes} {unit} of unread input were dropped because the program had not read it.\r\n"
    )
}

fn resumed_reading_notice(reading: bool, credit: usize, dropped: &mut usize) -> Option<String> {
    if !reading || credit == 0 || *dropped == 0 {
        return None;
    }
    let bytes = std::mem::take(dropped);
    let unit = if bytes == 1 { "byte" } else { "bytes" };
    Some(format!(
        "\r\nsandyard: the program resumed reading ({bytes} {unit} of unread input were dropped).\r\n"
    ))
}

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
    /// From a post-handoff caller on `RUN.sock`: a [`RunSocketRequest`] or attach request as JSON.
    Request,
    /// From the supervisor on an `OpenPort` connection: `127.0.0.1:port` is open, raw bytes follow.
    PortOpened,
    /// From the launcher: the owner pressed the detach key; leave the run alive.
    Detach,
    /// From the supervisor: detach is recorded and the launcher may exit cleanly.
    Detached,
    /// From the supervisor to the previous terminal: another `attach` took over this session.
    TakenOver,
    /// From the supervisor to an attaching terminal: raw replay stdout bytes (filtered by viewer).
    ReplayOutput,
    /// From the supervisor to an attaching terminal: raw replay stderr bytes (filtered by viewer).
    ReplayErrorOutput,
    /// From the supervisor to an attaching terminal: end of the replay snapshot; live output follows.
    ReplayEnd,
    /// From the supervisor to a detachable TTY launcher: number of additional input bytes (`u32`,
    /// big-endian) the supervisor has room to accept without stalling `Kind::Detach`.
    InputCredit,
}

const KINDS: [Kind; 18] = [
    Kind::Lock,
    Kind::Taken,
    Kind::Input,
    Kind::InputEnd,
    Kind::Size,
    Kind::Output,
    Kind::ErrorOutput,
    Kind::Message,
    Kind::Took,
    Kind::Request,
    Kind::PortOpened,
    Kind::Detach,
    Kind::Detached,
    Kind::TakenOver,
    Kind::ReplayOutput,
    Kind::ReplayErrorOutput,
    Kind::ReplayEnd,
    Kind::InputCredit,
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
    if kind == Kind::Request && length == 0 {
        return Err(broken("The connection carried an empty request."));
    }
    let limit = match kind {
        Kind::Message => LONGEST_MESSAGE,
        Kind::Input
        | Kind::Output
        | Kind::ErrorOutput
        | Kind::Request
        | Kind::ReplayOutput
        | Kind::ReplayErrorOutput => CHUNK,
        Kind::Lock | Kind::Taken | Kind::InputEnd | Kind::Size | Kind::Took => SIZE_BYTES,
        Kind::InputCredit => 4,
        Kind::PortOpened | Kind::Detach | Kind::Detached | Kind::TakenOver | Kind::ReplayEnd => 0,
    };
    if length > limit {
        return Err(broken("The connection carried a message that is too long."));
    }
    Ok((kind, length))
}

/// Post-handoff request accepted on `RUN.sock` once the initial lock handoff has completed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum RunSocketRequest {
    /// Run `command` directly in the yard as a child of the starter in its own session.
    OpenExec {
        command: Vec<String>,
        has_tty: bool,
        #[serde(default)]
        size: Vec<u8>,
        #[serde(default)]
        shell: bool,
    },
    /// Connect to `127.0.0.1:port` on the yard's loopback interface.
    OpenPort { port: u16 },
    /// Listen on `127.0.0.1` on the host and forward accepted connections to `spec.yard_port` on
    /// the yard's loopback interface.
    Publish { spec: PublishSpec },
    /// Close a published `127.0.0.1` listener of this run and cut its open channels.
    Unpublish { spec: PublishSpec },
}

/// Wire-level post-handoff request accepted on `RUN.sock`. `OpenExec`, `OpenPort`, `Publish`,
/// and `Unpublish` are forwarded to the supervisor as [`RunSocketRequest`]; `Attach` is handled
/// directly by [`Pump`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum PostClientRequest {
    OpenExec {
        command: Vec<String>,
        has_tty: bool,
        #[serde(default)]
        size: Vec<u8>,
        #[serde(default)]
        shell: bool,
    },
    OpenPort {
        port: u16,
    },
    Publish {
        spec: PublishSpec,
    },
    Unpublish {
        spec: PublishSpec,
    },
    Attach {
        has_tty: bool,
        #[serde(default)]
        size: Vec<u8>,
        #[serde(default)]
        paced: bool,
    },
}

fn validate_post_client_request(req: &PostClientRequest) -> SandyardResult<()> {
    match req {
        PostClientRequest::OpenExec {
            command,
            has_tty,
            size,
            shell,
        } => validate_run_socket_request(&RunSocketRequest::OpenExec {
            command: command.clone(),
            has_tty: *has_tty,
            size: size.clone(),
            shell: *shell,
        }),
        PostClientRequest::OpenPort { port } => {
            validate_run_socket_request(&RunSocketRequest::OpenPort { port: *port })
        }
        PostClientRequest::Publish { spec } => {
            validate_run_socket_request(&RunSocketRequest::Publish { spec: *spec })
        }
        PostClientRequest::Unpublish { spec } => {
            validate_run_socket_request(&RunSocketRequest::Unpublish { spec: *spec })
        }
        PostClientRequest::Attach { size, .. } => {
            if !size.is_empty() && size.len() != SIZE_BYTES {
                return Err(broken("The terminal size of the request is invalid."));
            }
            Ok(())
        }
    }
}

fn validate_run_socket_request(req: &RunSocketRequest) -> SandyardResult<()> {
    match req {
        RunSocketRequest::OpenExec { command, size, .. } => {
            if !size.is_empty() && size.len() != SIZE_BYTES {
                return Err(broken("The terminal size of the request is invalid."));
            }
            let words: Vec<OsString> = command.iter().map(OsString::from).collect();
            crate::frames::encode_exec_command(&words).map(drop)
        }
        RunSocketRequest::OpenPort { port } => {
            if *port == 0 {
                return Err(broken("Port 0 cannot be opened."));
            }
            Ok(())
        }
        RunSocketRequest::Publish { spec } | RunSocketRequest::Unpublish { spec } => {
            if spec.yard_port == 0 || spec.host_port == Some(0) {
                return Err(broken("Port 0 cannot be published."));
            }
            Ok(())
        }
    }
}

/// Validated post-handoff connection handed from [`TerminalSession`] to the supervisor.
#[derive(Debug)]
pub struct AcceptedRunRequest {
    pub stream: UnixStream,
    pub request: RunSocketRequest,
}

/// Hook for a bounded raw-byte replay buffer attached to the main session's output streams.
///
/// Receives raw bytes before any terminal [`OutputFilter`] runs, so a re-attaching viewer can
/// filter its replay snapshot with a fresh [`OutputFilter`] of its own.
pub trait ReplayTap: Send + std::fmt::Debug {
    fn record_output(&mut self, is_stderr: bool, raw_bytes: &[u8]);
}

/// Lifecycle events emitted by [`TerminalSession`] when a viewer attaches or detaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEvent {
    Attached,
    Detached,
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

/// Advances `rem` (bytes still unsent in a partially-sent frame at the front of `buf`, or `0`
/// when `buf` starts on a frame boundary) past `consumed` bytes about to be drained from `buf`.
fn advance_frame_boundary(buf: &[u8], mut rem: usize, mut consumed: usize) -> usize {
    let mut pos = 0;
    while consumed > 0 {
        if rem == 0 {
            if buf.len().saturating_sub(pos) < HEADER {
                debug_assert!(false, "to_launcher must only hold complete frames");
                return 0;
            }
            let len = u32::from_be_bytes(
                buf[pos + 1..pos + HEADER]
                    .try_into()
                    .expect("checked HEADER bytes"),
            ) as usize;
            rem = HEADER + len;
        }
        let step = consumed.min(rem);
        pos += step;
        rem -= step;
        consumed -= step;
    }
    rem
}

/// Like [`pass_on`], while keeping `frame_rem` aligned with the partially-sent head frame.
fn pass_on_tracked(
    mut to: impl Write,
    waiting: &mut Vec<u8>,
    frame_rem: &mut usize,
) -> io::Result<()> {
    match to.write(waiting) {
        Ok(n) => {
            *frame_rem = advance_frame_boundary(waiting, *frame_rem, n);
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
/// [`OutputFilter`] (F82).** `run` does this in [`connect_launcher_channel`]. `attach`, `exec`
/// and `shell` must each make their own filter for each stream they show, and never share one
/// across sessions. Within a single `attach` session, the replayed bytes and the live bytes that
/// follow are one continuous stream, so each stream keeps one [`OutputFilter`] across `ReplayEnd`
/// (without calling [`OutputFilter::finish`] there, which would break a UTF-8 character split at
/// the moment of attach) and calls `finish` only when the stream ends. The bytes that this session
/// and the [`Pump`] carry are raw, because the replay buffer keeps what the yard printed, and the
/// filter belongs to the one who shows them.
///
/// The supervisor must receive and verify the [`YardLock`] via [`Self::receive_yard_lock`]
/// before starting any yard work, and retain that lock until teardown finishes.
#[derive(Debug)]
pub struct TerminalSession {
    mode: RunMode,
    /// Only until the launcher has come; then moved into [`Pump`] so `RUN.sock` stays open.
    door: Option<UnixListener>,
    socket_place: Option<(CheckedDir, OsString)>,
    child: Option<(OwnedFd, OwnedFd, OwnedFd)>,
    /// Waits here until the launcher has come, and then moves into its thread.
    pump: Option<Pump>,
    thread: Option<JoinHandle<SandyardResult<()>>>,
    orders: Option<(Sender<Order>, io::PipeWriter)>,
    gone: io::PipeReader,
    requests_rx: Receiver<AcceptedRunRequest>,
    requests_wake: io::PipeReader,
    session_events_tx: Sender<SessionEvent>,
    session_events_rx: Receiver<SessionEvent>,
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

    /// For the supervisor's `poll(2)`: becomes readable when a post-handoff request arrives on
    /// `RUN.sock`.
    pub fn request_poll_fd(&self) -> BorrowedFd<'_> {
        self.requests_wake.as_fd()
    }

    /// Installs a raw-output replay buffer hook on this session before live output begins.
    ///
    /// If output has already been buffered in `early` after the lock handoff and before `Ready`,
    /// those buffered chunks are replayed into `tap` in exact arrival order so no byte is missed.
    pub fn set_replay_tap(&mut self, tap: Box<dyn ReplayTap>) -> SandyardResult<()> {
        if let Some(pump) = &mut self.pump {
            pump.replay = Some(tap);
            return Ok(());
        }
        let gone = || broken("The session can no longer take a replay hook.");
        let (orders, bell) = self.orders.as_mut().ok_or_else(gone)?;
        let (reply_tx, reply_rx) = channel();
        orders
            .send(Order::SetReplay(tap, reply_tx))
            .map_err(|_| gone())?;
        bell.write_all(b".").map_err(failed("wake the thread"))?;
        reply_rx.recv_timeout(INTRODUCTION).map_err(|_| gone())?
    }

    /// Enables forwarding of validated post-handoff `open exec` and `open port` requests on
    /// `RUN.sock` once the yard's command is running.
    pub fn enable_requests(&mut self) -> SandyardResult<()> {
        let gone = || broken("The session can no longer accept requests.");
        let (orders, bell) = self.orders.as_mut().ok_or_else(gone)?;
        orders.send(Order::EnableRequests).map_err(|_| gone())?;
        bell.write_all(b".").map_err(failed("wake the thread"))
    }

    /// Closes the post-handoff `RUN.sock` listener and unlinks its socket entry.
    pub fn close_listener(&mut self) {
        drop(self.close_door());
        self.unlink_socket();
    }

    /// Lets nobody in any more, and never waits for a disk: the socket entry stays, and whoever
    /// comes to it is refused by the kernel. A request that is in already waits in
    /// [`Self::try_recv_request`]. After the answer, or when there is no door any more and the
    /// answer never comes, nobody and nothing else gets in.
    pub(crate) fn close_door(&mut self) -> Receiver<()> {
        let (closed, answer) = channel();
        if let Some((orders, bell)) = &mut self.orders
            && orders.send(Order::CloseDoor(closed)).is_ok()
        {
            let _ = bell.write_all(b".");
        }
        answer
    }

    /// Non-blockingly pops the next validated post-handoff request accepted on `RUN.sock`.
    pub fn try_recv_request(&mut self) -> Option<AcceptedRunRequest> {
        let mut scratch = [0u8; 64];
        while let Ok(1..) = self.requests_wake.read(&mut scratch) {}
        self.requests_rx.try_recv().ok()
    }

    /// Records an attach or detach lifecycle event for the supervisor's audit log.
    pub fn record_session_event(&self, event: SessionEvent) {
        let _ = self.session_events_tx.send(event);
    }

    /// Non-blockingly drains any attach/detach session lifecycle events.
    pub fn drain_session_events(&mut self) -> Vec<SessionEvent> {
        self.session_events_rx.try_iter().collect()
    }

    fn unlink_socket(&mut self) {
        if let Some((dir, name)) = self.socket_place.take() {
            let _ = fs::remove_file(dir.fd_path().join(name));
        }
    }

    /// Waits for the launcher and takes the lock at `lock_path` from it, then starts to carry
    /// the input and the output while keeping `RUN.sock` open for post-handoff requests.
    ///
    /// The first program of the owner that brings this lock is the launcher. Any second lock
    /// handoff over `RUN.sock` is refused without taking the lock or answering.
    pub fn receive_yard_lock(&mut self, lock_path: &Path) -> SandyardResult<YardLock> {
        let (Some(door), Some(mut pump)) = (self.door.take(), self.pump.take()) else {
            return Err(broken("The launcher has already been here."));
        };
        let end = Instant::now() + LOCK_TIME;
        let mut last = broken("The launcher did not come.");
        let (launcher, size, lock) = loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                self.unlink_socket();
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
        door.set_nonblocking(true)
            .map_err(failed("keep the socket of the run open"))?;
        if pump.held.is_some() {
            resize(&pump.outputs[0].1, &size)?;
        }
        let answer = frame(Kind::Taken, &[pump.held.is_some().into()]);
        (&launcher)
            .write_all(&answer)
            .and_then(|()| launcher.set_nonblocking(true))
            .map_err(failed("answer the launcher"))?;
        pump.launcher = Some(launcher);
        pump.door = Some(door);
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
        self.unlink_socket();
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
        if last {
            self.unlink_socket();
        }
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
        self.unlink_socket();
        // Drop any still-held child descriptors and listener before joining the I/O thread so an
        // early return or panic without `send_message` can never wait on its own open pipe ends.
        self.child = None;
        self.door = None;
        self.orders = None;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Checks that this is the launcher of this run.
fn welcome(launcher: &UnixStream, lock_path: &Path) -> SandyardResult<(Vec<u8>, YardLock)> {
    crate::control::check_peer_owner(launcher)?;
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
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))
        .map_err(failed("lock the permissions of the run socket"))?;

    let (gone, here) = io::pipe().map_err(failed("make a pipe"))?;
    let (bell, ring) = io::pipe().map_err(failed("make a pipe"))?;
    let (requests_wake, requests_ring) = io::pipe().map_err(failed("make a pipe"))?;
    for fd in [requests_wake.as_raw_fd(), requests_ring.as_raw_fd()] {
        // SAFETY: `fd` is an open pipe descriptor and `F_SETFL` takes a plain integer flag.
        check(unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) })
            .map_err(failed("configure a pipe"))?;
    }
    let (orders, inbox) = channel();
    let (requests_tx, requests_rx) = channel();
    let (session_events_tx, session_events_rx) = channel();
    let pump_events_tx = session_events_tx.clone();
    let mut session = TerminalSession {
        mode,
        door: Some(door),
        socket_place: Some((dir, name.to_os_string())),
        child: None,
        pump: None,
        thread: None,
        orders: Some((orders, ring)),
        gone,
        requests_rx,
        requests_wake,
        session_events_tx,
        session_events_rx,
    };
    let files = if has_tty { terminal() } else { pipes() };
    let (child, input, outputs, held) = files.map_err(failed("make the input and the output"))?;
    session.child = Some(child);
    session.pump = Some(Pump {
        mode,
        detached_mode: mode == RunMode::Unattended,
        orders: Some((inbox, bell)),
        door: None,
        pending_clients: Vec::new(),
        closing_clients: Vec::new(),
        requests_enabled: false,
        requests_tx,
        requests_ring,
        session_events_tx: pump_events_tx,
        replay_buffer: ReplayBuffer::with_default_capacity(),
        replay: None,
        launcher: None,
        here: Some(here),
        incoming: Incoming::default(),
        to_launcher: Vec::new(),
        to_launcher_rem: 0,
        input: Some(input),
        input_ended: false,
        to_command: Vec::new(),
        input_credit_pending: 0,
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
    EnableRequests,
    CloseDoor(Sender<()>),
    SetReplay(Box<dyn ReplayTap>, Sender<SandyardResult<()>>),
}

#[derive(Debug)]
struct PendingPostClient {
    stream: UnixStream,
    buf: Vec<u8>,
    accepted_at: Instant,
}

#[derive(Debug)]
struct ClosingClient {
    stream: UnixStream,
    buf: Vec<u8>,
    deadline: Instant,
}

enum PostClientStep {
    Waiting,
    DropClient,
    Ready(PostClientRequest),
}

/// Carries the bytes between the launcher and the command. The bytes are raw: whoever shows them
/// to the owner filters them first with an [`OutputFilter`] of its own (see [`TerminalSession`]). It never waits for one side while
/// the other one has something to do, and it keeps only a little of what one side sends when the
/// other does not read.
#[derive(Debug)]
struct Pump {
    mode: RunMode,
    /// True for unattended runs and for interactive runs after a detach or attach takeover, so
    /// leaving or losing the terminal no longer ends the yard.
    detached_mode: bool,
    orders: Option<(Receiver<Order>, io::PipeReader)>,
    door: Option<UnixListener>,
    pending_clients: Vec<PendingPostClient>,
    closing_clients: Vec<ClosingClient>,
    requests_enabled: bool,
    requests_tx: Sender<AcceptedRunRequest>,
    requests_ring: io::PipeWriter,
    session_events_tx: Sender<SessionEvent>,
    /// Bounded 256 KiB raw-byte replay buffer kept for `sandyard attach` (F83).
    replay_buffer: ReplayBuffer,
    replay: Option<Box<dyn ReplayTap>>,
    /// `None` when the launcher is gone. Its output is then read and dropped.
    launcher: Option<UnixStream>,
    /// Closing this tells the supervisor that the launcher is gone.
    here: Option<io::PipeWriter>,
    incoming: Incoming,
    to_launcher: Vec<u8>,
    /// Unsent bytes remaining in a partially-sent frame at the front of `to_launcher`, or `0`
    /// when `to_launcher` starts on a frame boundary.
    to_launcher_rem: usize,
    input: Option<File>,
    input_ended: bool,
    to_command: Vec<u8>,
    /// Drained or ignored input bytes not yet returned to the current launcher via `InputCredit`.
    input_credit_pending: usize,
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
    /// Only in an unattended or detached run: how long a viewer may take nothing while output waits.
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
            let limit = left
                .into_iter()
                .chain(patience)
                .chain(self.pending_timeout())
                .chain(self.closing_timeout())
                .min();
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

    /// Goes on as if the launcher were gone, and leaves a mark for the log in unattended mode.
    fn let_go(&mut self) {
        if self.mode == RunMode::Unattended {
            if let Some(here) = &mut self.here {
                let _ = here.write_all(b".");
            }
            self.here = None;
            if self.held.is_none() {
                self.input_ended = true;
            }
        }
        self.launcher = None;
        self.to_launcher.clear();
        self.to_launcher_rem = 0;
        self.input_credit_pending = 0;
        self.incoming = Incoming::default();
        self.waiting = None;
    }

    /// Returns false when the supervisor has dropped the session without a last message.
    fn take_orders(&mut self) -> bool {
        while let Some((inbox, _)) = &self.orders {
            match inbox.try_recv() {
                Ok(Order::Ready(message)) => {
                    self.say(&message);
                    self.begin();
                    let initial = INPUT_WINDOW.saturating_sub(self.to_command.len());
                    self.send_input_credit(initial);
                }
                Ok(Order::Rest(ended, done)) => {
                    self.shut_door();
                    self.poll_closing_clients();
                    self.closing_clients.clear();
                    self.requests_enabled = false;
                    self.held = None;
                    self.input_credit_pending = 0;
                    self.begin();
                    self.rest = Some(done);
                    self.end = Some(rest_until(self.waiting, ended, Instant::now()));
                }
                Ok(Order::Last(message)) => {
                    self.shut_door();
                    self.poll_closing_clients();
                    self.closing_clients.clear();
                    self.requests_enabled = false;
                    self.held = None;
                    self.input_credit_pending = 0;
                    self.begin();
                    self.last = Some(message);
                    self.over = true;
                    // After `Rest`, only this message is left.
                    let least = Instant::now() + Duration::from_secs(1);
                    let end = self.end.map(|end| end.max(least));
                    self.end = end.or_else(|| Some(Instant::now() + LAST_OUTPUT));
                }
                Ok(Order::EnableRequests) => {
                    if !self.over && self.rest.is_none() {
                        self.requests_enabled = true;
                    }
                }
                Ok(Order::CloseDoor(closed)) => {
                    self.shut_door();
                    let _ = closed.send(());
                }
                Ok(Order::SetReplay(mut tap, reply)) => {
                    if self.ready {
                        let _ = reply.send(Err(broken(
                            "The replay hook must be installed before live output begins.",
                        )));
                    } else {
                        let mut early_frames = Incoming(self.early.clone());
                        while let Ok(Some((kind, bytes))) = early_frames.next() {
                            if matches!(kind, Kind::Output | Kind::ErrorOutput) {
                                tap.record_output(kind == Kind::ErrorOutput, &bytes);
                            }
                        }
                        self.replay = Some(tap);
                        let _ = reply.send(Ok(()));
                    }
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

    fn pending_timeout(&self) -> Option<Duration> {
        self.pending_clients
            .iter()
            .map(|c| POST_ACCEPT_TIMEOUT.saturating_sub(c.accepted_at.elapsed()))
            .min()
    }

    fn closing_timeout(&self) -> Option<Duration> {
        self.closing_clients
            .iter()
            .map(|c| c.deadline.saturating_duration_since(Instant::now()))
            .min()
    }

    fn queue_closing(&mut self, stream: UnixStream, mut data: Vec<u8>) {
        if pass_on(&stream, &mut data).is_err() || data.is_empty() {
            return;
        }
        if self.closing_clients.len() >= MAX_PENDING_POST_CLIENTS {
            self.closing_clients.remove(0);
        }
        self.closing_clients.push(ClosingClient {
            stream,
            buf: data,
            deadline: Instant::now() + CLOSING_CLIENT_TIMEOUT,
        });
    }

    fn poll_closing_clients(&mut self) {
        let now = Instant::now();
        let mut idx = 0;
        while idx < self.closing_clients.len() {
            let client = &mut self.closing_clients[idx];
            let failed_or_done = pass_on(&client.stream, &mut client.buf).is_err()
                || client.buf.is_empty()
                || now >= client.deadline;
            if failed_or_done {
                self.closing_clients.remove(idx);
            } else {
                idx += 1;
            }
        }
    }

    /// Whoever has come and has not been heard yet is told that the yard has stopped. A closed
    /// connection would look like another version of Sandyard.
    fn shut_door(&mut self) {
        self.requests_enabled = false;
        if let Some(door) = &self.door {
            // SAFETY: takes plain numbers. From here on the kernel lets nobody into the queue.
            unsafe { libc::shutdown(door.as_raw_fd(), libc::SHUT_RDWR) };
        }
        self.accept_post_clients();
        self.door = None;
        for client in self.pending_clients.drain(..) {
            let refusal = Refusal::new(RefusalKind::YardStopped, "The yard is no longer running.");
            write_refusal_best_effort(&client.stream.into(), refusal);
        }
    }

    fn accept_post_clients(&mut self) {
        let Some(door) = &self.door else {
            return;
        };
        loop {
            match door.accept() {
                Ok((stream, _)) => {
                    if crate::control::check_peer_owner(&stream).is_err() {
                        continue;
                    }
                    if stream.set_nonblocking(true).is_err() {
                        continue;
                    }
                    if self.pending_clients.len() >= MAX_PENDING_POST_CLIENTS {
                        self.pending_clients.remove(0);
                    }
                    self.pending_clients.push(PendingPostClient {
                        stream,
                        buf: Vec::new(),
                        accepted_at: Instant::now(),
                    });
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    }

    fn poll_post_clients(&mut self) {
        let mut idx = 0;
        while idx < self.pending_clients.len() {
            match step_post_client(&mut self.pending_clients[idx]) {
                PostClientStep::Waiting => idx += 1,
                PostClientStep::DropClient => {
                    self.pending_clients.remove(idx);
                }
                PostClientStep::Ready(request) => {
                    let client = self.pending_clients.remove(idx);
                    self.dispatch_post_request(client.stream, request);
                }
            }
        }
    }

    fn dispatch_post_request(&mut self, stream: UnixStream, request: PostClientRequest) {
        if !self.requests_enabled || self.over || self.rest.is_some() {
            let refusal = Refusal::new(
                RefusalKind::YardStopped,
                "The yard is not accepting new sessions.",
            );
            write_refusal_best_effort(&stream.into(), refusal);
            return;
        }
        let forwarded = match request {
            PostClientRequest::Attach { size, paced, .. } => {
                if !paced {
                    let refusal = Refusal::with_code(
                        RefusalKind::InvalidCommand,
                        "version-mismatch",
                        "This attach client does not match the running yard's Sandyard version. Restart the yard or attach with the matching binary.",
                    );
                    write_refusal_best_effort(&stream.into(), refusal);
                    return;
                }
                self.handle_attach(stream, &size);
                return;
            }
            PostClientRequest::OpenExec {
                command,
                has_tty,
                size,
                shell,
            } => RunSocketRequest::OpenExec {
                command,
                has_tty,
                size,
                shell,
            },
            PostClientRequest::OpenPort { port } => RunSocketRequest::OpenPort { port },
            PostClientRequest::Publish { spec } => RunSocketRequest::Publish { spec },
            PostClientRequest::Unpublish { spec } => RunSocketRequest::Unpublish { spec },
        };
        match self.requests_tx.send(AcceptedRunRequest {
            stream,
            request: forwarded,
        }) {
            Ok(()) => {
                let _ = self.requests_ring.write(b".");
            }
            Err(err) => {
                let refusal =
                    Refusal::new(RefusalKind::YardStopped, "The yard is no longer running.");
                write_refusal_best_effort(&err.0.stream.into(), refusal);
            }
        }
    }

    /// Keeps only the unsent tail of an already-started frame (if any) and discards all whole
    /// later frames queued for the departing launcher.
    fn take_partial_frame_and_clear(&mut self) -> Vec<u8> {
        let keep = self.to_launcher_rem.min(self.to_launcher.len());
        let rest = self.to_launcher[..keep].to_vec();
        self.to_launcher.clear();
        self.to_launcher_rem = 0;
        rest
    }

    fn handle_attach(&mut self, stream: UnixStream, size: &[u8]) {
        if let Some(old) = self.launcher.take() {
            let mut closing = self.take_partial_frame_and_clear();
            closing.extend(frame(Kind::TakenOver, &[]));
            self.incoming = Incoming::default();
            self.waiting = None;
            self.queue_closing(old, closing);
        }
        self.detached_mode = true;
        if self.patience.is_none() {
            self.patience = Some(Duration::from_secs(LET_GO_SECS.load(Ordering::Relaxed)));
        }
        if self.held.is_some()
            && size.len() == SIZE_BYTES
            && let Some(terminal) = self
                .input
                .as_ref()
                .or_else(|| self.outputs.first().map(|(_, f)| f))
        {
            let _ = resize(terminal, size);
        }
        self.to_launcher.clear();
        self.to_launcher_rem = 0;
        self.to_launcher
            .extend(frame(Kind::Taken, &[self.held.is_some().into()]));
        let mut ready_msg = Vec::new();
        if write_supervisor_message(&mut ready_msg, &SupervisorMessage::Ready).is_ok() {
            self.to_launcher.extend(ready_msg);
        }
        let initial_credit = INPUT_WINDOW.saturating_sub(self.to_command.len());
        self.to_launcher.extend(frame(
            Kind::InputCredit,
            &(initial_credit as u32).to_be_bytes(),
        ));
        self.input_credit_pending = 0;
        for (is_stderr, chunk) in self.replay_buffer.snapshot_chunked(CHUNK) {
            let kind = if is_stderr {
                Kind::ReplayErrorOutput
            } else {
                Kind::ReplayOutput
            };
            self.to_launcher.extend(frame(kind, &chunk));
        }
        self.to_launcher.extend(frame(Kind::ReplayEnd, &[]));
        if self.held.is_some() {
            self.input_ended = false;
        }
        self.incoming = Incoming::default();
        self.waiting = None;
        self.launcher = Some(stream);
        let _ = self.session_events_tx.send(SessionEvent::Attached);
        let _ = self.requests_ring.write(b".");
    }

    fn detach_current(&mut self) {
        self.detached_mode = true;
        if self.patience.is_none() {
            self.patience = Some(Duration::from_secs(LET_GO_SECS.load(Ordering::Relaxed)));
        }
        let mut closing = self.take_partial_frame_and_clear();
        closing.extend(frame(Kind::Detached, &[]));
        self.input_credit_pending = 0;
        self.incoming = Incoming::default();
        self.waiting = None;
        let _ = self.session_events_tx.send(SessionEvent::Detached);
        let _ = self.requests_ring.write(b".");
        if let Some(old) = self.launcher.take() {
            self.queue_closing(old, closing);
        }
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
        let mut files =
            Vec::with_capacity(6 + self.pending_clients.len() + self.closing_clients.len());
        files.extend([
            watch(self.orders.as_ref().map(|(_, bell)| bell), libc::POLLIN),
            watch(self.launcher.as_ref(), talk),
            watch(input, libc::POLLOUT),
            watch(output(0), libc::POLLIN),
            watch(output(1), libc::POLLIN),
            watch(self.door.as_ref(), libc::POLLIN),
        ]);
        let pending_start = files.len();
        for client in &self.pending_clients {
            files.push(watch(Some(&client.stream), libc::POLLIN));
        }
        let closing_start = files.len();
        for client in &self.closing_clients {
            files.push(watch(Some(&client.stream), libc::POLLOUT));
        }
        wait(&mut files, limit, None)?;
        let bell = files[0].revents;
        let launcher = files[1].revents;
        let input = files[2].revents;
        let outputs = [files[3].revents, files[4].revents];
        let door_ready = files[5].revents != 0;
        let post_ready = door_ready
            || files[pending_start..closing_start]
                .iter()
                .any(|f| f.revents != 0)
            || self.pending_timeout().is_some_and(|d| d.is_zero());
        let closing_ready = files[closing_start..].iter().any(|f| f.revents != 0)
            || self.closing_timeout().is_some_and(|d| d.is_zero());

        if bell != 0
            && let Some((_, bell)) = &mut self.orders
        {
            let _ = bell.read(&mut [0; 64]);
        }
        if door_ready {
            self.accept_post_clients();
        }
        if post_ready {
            self.poll_post_clients();
        }
        if closing_ready {
            self.poll_closing_clients();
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
                    let message_kind = *kind;
                    let is_stderr = message_kind == Kind::ErrorOutput;
                    self.replay_buffer.record_output(is_stderr, &buffer[..n]);
                    if let Some(replay) = &mut self.replay {
                        replay.record_output(is_stderr, &buffer[..n]);
                    }
                    let message = frame(message_kind, &buffer[..n]);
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
            if pass_on_tracked(to, &mut self.to_launcher, &mut self.to_launcher_rem).is_err() {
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

    fn send_input_credit(&mut self, bytes: usize) {
        if bytes > 0 && self.launcher.is_some() && !self.over && self.rest.is_none() {
            let grant = bytes.min(INPUT_WINDOW) as u32;
            self.say(&frame(Kind::InputCredit, &grant.to_be_bytes()));
        }
    }

    fn credit_input(&mut self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        self.input_credit_pending = self.input_credit_pending.saturating_add(bytes);
        if self.input_credit_pending >= INPUT_CREDIT_STEP || self.to_command.is_empty() {
            let grant = std::mem::take(&mut self.input_credit_pending);
            self.send_input_credit(grant);
        }
    }

    fn feed(&mut self) {
        let before = self.to_command.len();
        let ok = match &self.input {
            Some(input) => pass_on(input, &mut self.to_command).is_ok(),
            None => false,
        };
        if ok {
            self.credit_input(before.saturating_sub(self.to_command.len()));
        } else {
            // The command has closed its input. It may go on without it.
            self.input = None;
            self.to_command.clear();
            self.credit_input(before);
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
                Ok(Some((Kind::Input, bytes))) => {
                    if !self.input_ended && self.input.is_some() {
                        self.to_command.extend(bytes);
                    } else {
                        self.credit_input(bytes.len());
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
                Ok(Some((Kind::Detach, _))) => {
                    self.detach_current();
                    return true;
                }
                _ => return false,
            }
        }
    }

    fn launcher_gone(&mut self) {
        self.launcher = None;
        self.to_launcher.clear();
        self.to_launcher_rem = 0;
        self.input_credit_pending = 0;
        self.incoming = Incoming::default();
        self.waiting = None;
        if !self.detached_mode {
            self.here = None;
            self.input_ended = true;
        } else if self.mode == RunMode::Unattended {
            self.here = None;
            if self.held.is_none() {
                self.input_ended = true;
            }
        }
    }
}

fn step_post_client(client: &mut PendingPostClient) -> PostClientStep {
    let mut scratch = [0u8; 4096];
    loop {
        if let Some(&head) = client.buf.first_chunk::<HEADER>() {
            let Ok((Kind::Request, length)) = header(head) else {
                return PostClientStep::DropClient;
            };
            let total = HEADER + length;
            if client.buf.len() > total {
                return PostClientStep::DropClient;
            }
            if client.buf.len() == total {
                let Ok(req) =
                    serde_json::from_slice::<PostClientRequest>(&client.buf[HEADER..total])
                else {
                    return PostClientStep::DropClient;
                };
                if validate_post_client_request(&req).is_err() {
                    return PostClientStep::DropClient;
                }
                return PostClientStep::Ready(req);
            }
        }
        let needed = if let Some(&head) = client.buf.first_chunk::<HEADER>() {
            match header(head) {
                Ok((Kind::Request, length)) => HEADER + length,
                _ => return PostClientStep::DropClient,
            }
        } else {
            HEADER + CHUNK
        };
        let to_read = (needed - client.buf.len()).min(scratch.len());
        match crate::frames::recv_bytes_and_fds(client.stream.as_raw_fd(), &mut scratch[..to_read])
        {
            Ok((_, fds)) if !fds.is_empty() => return PostClientStep::DropClient,
            Ok((0, _)) => return PostClientStep::DropClient,
            Ok((n, _)) => client.buf.extend_from_slice(&scratch[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                return if client.accepted_at.elapsed() >= POST_ACCEPT_TIMEOUT {
                    PostClientStep::DropClient
                } else {
                    PostClientStep::Waiting
                };
            }
            Err(_) => return PostClientStep::DropClient,
        }
    }
}

pub(crate) fn write_port_opened(stream: &OwnedFd) -> io::Result<()> {
    let bytes = frame(Kind::PortOpened, &[]);
    // SAFETY: `stream` is an open socket descriptor and `bytes` is a live 5-byte slice.
    let rc = unsafe {
        libc::send(
            stream.as_raw_fd(),
            bytes.as_ptr().cast(),
            bytes.len(),
            libc::MSG_NOSIGNAL,
        )
    };
    if rc == bytes.len() as isize {
        Ok(())
    } else if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Err(ErrorKind::WriteZero.into())
    }
}

pub(crate) fn write_refusal_best_effort(stream: &OwnedFd, refusal: Refusal) {
    let mut bytes = Vec::new();
    if write_supervisor_message(&mut bytes, &SupervisorMessage::Refused { refusal }).is_ok() {
        // SAFETY: `stream` is an open socket descriptor and `bytes` is a live slice.
        let _ = unsafe {
            libc::send(
                stream.as_raw_fd(),
                bytes.as_ptr().cast(),
                bytes.len(),
                libc::MSG_NOSIGNAL,
            )
        };
    }
}

/// Non-blocking supervisor-side I/O relay for one `OpenExec` channel, driven inside the
/// supervisor's main `ppoll` loop without spawning extra threads.
pub(crate) struct ExecRelay {
    client: Option<UnixStream>,
    has_tty: bool,
    incoming: Incoming,
    to_client: Vec<u8>,
    input: Option<File>,
    input_ended: bool,
    to_child: Vec<u8>,
    outputs: Vec<(Kind, File)>,
    held: Option<OwnedFd>,
    ready: bool,
    early: Vec<u8>,
    exit_code: Option<i32>,
    finish_deadline: Option<Instant>,
    sent_last: bool,
}

impl ExecRelay {
    pub(crate) fn new(
        client: UnixStream,
        has_tty: bool,
        size: &[u8],
    ) -> SandyardResult<(Self, (OwnedFd, OwnedFd, OwnedFd))> {
        client
            .set_nonblocking(true)
            .map_err(failed("configure exec connection"))?;
        let files = if has_tty { terminal() } else { pipes() };
        let (child, input, outputs, held) =
            files.map_err(failed("prepare input and output for exec"))?;
        if held.is_some() && size.len() == SIZE_BYTES {
            resize(&outputs[0].1, size)?;
        }
        Ok((
            Self {
                client: Some(client),
                has_tty,
                incoming: Incoming::default(),
                to_client: Vec::new(),
                input: Some(input),
                input_ended: false,
                to_child: Vec::new(),
                outputs,
                held,
                ready: false,
                early: Vec::new(),
                exit_code: None,
                finish_deadline: None,
                sent_last: false,
            },
            child,
        ))
    }

    pub(crate) fn mark_opened(&mut self) {
        if self.ready || self.sent_last {
            return;
        }
        self.ready = true;
        let mut ready_msg = Vec::new();
        if write_supervisor_message(&mut ready_msg, &SupervisorMessage::Ready).is_ok()
            && self.client.is_some()
        {
            self.to_client.extend(ready_msg);
        }
        let early = std::mem::take(&mut self.early);
        if self.client.is_some() {
            self.to_client.extend(early);
        }
    }

    pub(crate) fn mark_open_failed(&mut self, errno: i32) {
        self.held = None;
        self.input = None;
        self.outputs.clear();
        self.early.clear();
        let message = if errno == libc::ETIMEDOUT {
            "The yard did not confirm the start in time. The command may have run.".to_owned()
        } else {
            format!(
                "Could not start the command in the yard: {}.",
                io::Error::from_raw_os_error(errno)
            )
        };
        let refusal = Refusal::with_code(
            RefusalKind::InternalError,
            format!("errno-{errno}"),
            message,
        );
        let mut msg = Vec::new();
        if write_supervisor_message(&mut msg, &SupervisorMessage::Refused { refusal }).is_ok()
            && self.client.is_some()
        {
            self.to_client.extend(msg);
        }
        self.sent_last = true;
        self.finish_deadline = Some(Instant::now() + Duration::from_secs(2));
    }

    pub(crate) fn mark_exited(&mut self, code: i32) {
        self.held = None;
        self.input = None;
        self.to_child.clear();
        if !self.ready {
            self.mark_opened();
        }
        self.exit_code = Some(code);
        self.finish_deadline = Some(Instant::now() + LAST_OUTPUT);
    }

    /// The starter has said the exit code of this command.
    pub(crate) fn has_exited(&self) -> bool {
        self.exit_code.is_some()
    }

    /// The yard has ended: its processes are gone, or were given up. Each of these commands that
    /// had exited gets what still lies in its pipes and then its code. All of them together take at
    /// most [`LAST_WORD`], so a launcher that does not read, or is stopped, costs that time once. A
    /// program given up may still write, so each pipe gives at most what it could hold.
    pub(crate) fn end_with_yard(relays: impl IntoIterator<Item = Self>) {
        let deadline = Instant::now() + LAST_WORD;
        let mut buffer = [0u8; 16 * 1024];
        let mut open: Vec<Self> = relays.into_iter().filter(Self::has_exited).collect();
        for relay in &mut open {
            for (kind, file) in &mut relay.outputs {
                let mut taken = 0;
                while taken < PIPE_MOST
                    && let Ok(n @ 1..) = file.read(&mut buffer)
                {
                    taken += n;
                    if relay.client.is_some() {
                        relay.to_client.extend(frame(*kind, &buffer[..n]));
                    }
                }
            }
            relay.outputs.clear();
            relay.finish_deadline = Some(deadline);
        }
        open.retain_mut(|relay| !relay.drive(&[]));
        let mut files = Vec::with_capacity(open.len() * 4);
        while !open.is_empty() {
            let left = deadline.saturating_duration_since(Instant::now());
            files.clear();
            for relay in &open {
                relay.push_poll_fds(&mut files);
            }
            if left.is_zero() || wait(&mut files, Some(left), None).is_err() {
                return;
            }
            let mut polled = files.chunks(4);
            open.retain_mut(|relay| !relay.drive(polled.next().unwrap_or_default()));
        }
    }

    pub(crate) fn next_timeout(&self) -> Option<Duration> {
        self.finish_deadline
            .map(|d| d.saturating_duration_since(Instant::now()))
    }

    pub(crate) fn push_poll_fds(&self, files: &mut Vec<libc::pollfd>) -> usize {
        let start = files.len();
        let mut talk = 0;
        if self.to_child.len() < CHUNK && !self.sent_last {
            talk |= libc::POLLIN;
        }
        if !self.to_client.is_empty() {
            talk |= libc::POLLOUT;
        }
        let input = self.input.as_ref().filter(|_| !self.to_child.is_empty());
        let hear = if self.ready {
            self.client.is_none() || self.to_client.len() < CHUNK
        } else {
            self.early.len() < EARLY
        };
        let output = |i: usize| self.outputs.get(i).map(|(_, f)| f).filter(|_| hear);
        files.extend([
            watch(self.client.as_ref(), talk),
            watch(input, libc::POLLOUT),
            watch(output(0), libc::POLLIN),
            watch(output(1), libc::POLLIN),
        ]);
        start
    }

    /// Advances non-blocking I/O and returns `true` when this relay has finished completely.
    pub(crate) fn drive(&mut self, polled: &[libc::pollfd]) -> bool {
        let mut buffer = [0u8; 16 * 1024];
        if polled.len() == 4 {
            let client_ev = polled[0].revents;
            let input_ev = polled[1].revents;
            let out_evs = [polled[2].revents, polled[3].revents];

            for i in (0..out_evs.len()).rev().filter(|i| out_evs[*i] != 0) {
                if i >= self.outputs.len() {
                    continue;
                }
                let (kind, file) = &mut self.outputs[i];
                match file.read(&mut buffer) {
                    Ok(0) => {
                        self.outputs.remove(i);
                    }
                    Err(e) if !later(&e) => {
                        self.outputs.remove(i);
                    }
                    Err(_) => (),
                    Ok(n) => {
                        let msg = frame(*kind, &buffer[..n]);
                        if self.ready {
                            if self.client.is_some() {
                                self.to_client.extend(msg);
                            }
                        } else {
                            self.early.extend(msg);
                        }
                    }
                }
            }

            if client_ev & libc::POLLOUT != 0
                && !self.to_client.is_empty()
                && let Some(client) = &self.client
                && pass_on(client, &mut self.to_client).is_err()
            {
                self.drop_client();
            }

            if client_ev & !libc::POLLOUT != 0 && !self.listen_client(&mut buffer, client_ev) {
                self.drop_client();
            }

            if input_ev != 0 {
                let ok = match &self.input {
                    Some(input) => pass_on(input, &mut self.to_child).is_ok(),
                    None => false,
                };
                if !ok {
                    self.input = None;
                    self.to_child.clear();
                }
            }
        }

        if self.input_ended && self.to_child.is_empty() && self.held.is_none() {
            self.input = None;
        }

        // A program that the command has left behind can hold an output open for good. When the
        // owner has taken all that was read and nothing more waits, all that the command itself
        // wrote has arrived, so its code still follows.
        if !self.sent_last
            && self.exit_code.is_some()
            && self.finish_deadline.is_some_and(|d| Instant::now() >= d)
            && self.to_client.is_empty()
            && (self.outputs.iter_mut()).all(|(_, file)| !matches!(file.read(&mut buffer), Ok(1..)))
        {
            self.outputs.clear();
            self.finish_deadline = Some(Instant::now() + LAST_WORD);
        }

        if let Some(code) = self.exit_code
            && self.outputs.is_empty()
            && !self.sent_last
        {
            let end = RunEnd {
                reason: EndReason::CommandExited,
                exit_code: Some(code),
                signal: None,
                nono_audit: NonoAuditStatus::Intact,
                log_path: None,
                blocked_hints: Vec::new(),
            };
            let mut msg = Vec::new();
            if write_supervisor_message(&mut msg, &SupervisorMessage::Ended { end }).is_ok()
                && self.client.is_some()
            {
                self.to_client.extend(msg);
            }
            self.sent_last = true;
        }

        if !self.to_client.is_empty()
            && let Some(client) = &self.client
            && pass_on(client, &mut self.to_client).is_err()
        {
            self.drop_client();
        }

        if self.finish_deadline.is_some_and(|d| Instant::now() >= d) {
            self.drop_client();
            self.outputs.clear();
        }

        (self.sent_last && (self.to_client.is_empty() || self.client.is_none()))
            || (self.exit_code.is_some() && self.client.is_none() && self.outputs.is_empty())
    }

    fn listen_client(&mut self, buffer: &mut [u8], events: libc::c_short) -> bool {
        let Some(client) = &self.client else {
            return true;
        };
        if events & libc::POLLIN == 0 {
            return false;
        }
        match crate::frames::recv_bytes_and_fds(client.as_raw_fd(), buffer) {
            Ok((_, fds)) if !fds.is_empty() => return false,
            Ok((0, _)) => return false,
            Ok((n, _)) => self.incoming.0.extend(&buffer[..n]),
            Err(e) => return later(&e),
        }
        loop {
            match self.incoming.next() {
                Ok(None) => return true,
                Ok(Some((Kind::Input, bytes))) if !self.input_ended => {
                    if self.input.is_some() {
                        self.to_child.extend(bytes);
                    }
                }
                Ok(Some((Kind::InputEnd, _))) => self.input_ended = true,
                Ok(Some((Kind::Took, _))) => (),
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

    fn drop_client(&mut self) {
        self.client = None;
        self.to_client.clear();
        self.input_ended = true;
        if self.has_tty {
            // Closing the master PTY end delivers SIGHUP to the interactive child's session.
            self.held = None;
            self.input = None;
            self.outputs.clear();
        }
    }
}

// ---------------------------------------------------------------------------
// The launcher's side
// ---------------------------------------------------------------------------

/// The launcher's end of the connection, after the supervisor has taken the lock or accepted an
/// attach/exec session.
#[derive(Debug)]
pub struct LauncherChannel {
    socket: UnixStream,
    has_tty: bool,
    yard_has_tty: bool,
    paced: bool,
}

/// Outcome of driving a detachable launcher or `attach` terminal channel.
#[derive(Debug, PartialEq, Eq)]
pub enum ChannelOutcome {
    /// The run ended normally, stopped, or was refused before starting.
    Outcome(RunOutcome),
    /// The owner pressed the detach key; the run continues without this terminal.
    Detached,
    /// Another `sandyard attach` took over this session; the run continues without this terminal.
    TakenOver,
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
        Some((Kind::Taken, has_tty)) => {
            let tty = has_tty == [1];
            Ok(LauncherChannel {
                socket,
                has_tty: tty,
                yard_has_tty: tty,
                paced: true,
            })
        }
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
    match connect_launcher_channel_inner(channel, None, started)? {
        ChannelOutcome::Outcome(outcome) => Ok(outcome),
        ChannelOutcome::Detached | ChannelOutcome::TakenOver => Ok(cut(EndReason::TerminalClosed)),
    }
}

/// Like [`connect_launcher_channel`], but intercepts `detach_keys` from the owner's terminal
/// (only when `has_tty` is true and only on bytes read from host `stdin`) and distinguishes a
/// clean detach or session takeover from a run end.
pub fn connect_launcher_channel_detachable(
    channel: LauncherChannel,
    detach_keys: &DetachKeys,
    started: impl FnOnce(),
) -> SandyardResult<ChannelOutcome> {
    connect_launcher_channel_inner(channel, Some(detach_keys), started)
}

fn connect_launcher_channel_inner(
    channel: LauncherChannel,
    detach_keys: Option<&DetachKeys>,
    started: impl FnOnce(),
) -> SandyardResult<ChannelOutcome> {
    let mut started = Some(started);
    let LauncherChannel {
        mut socket,
        has_tty,
        yard_has_tty,
        paced,
    } = channel;
    let setup = failed("prepare the connection");
    socket.set_nonblocking(true).map_err(&setup)?;
    let own = |fd: BorrowedFd| fd.try_clone_to_owned().map(File::from).map_err(&setup);
    let mut input = own(io::stdin().as_fd())?;
    let mut output = own(io::stdout().as_fd())?;
    let mut errors = own(io::stderr().as_fd())?;

    let mut buffer = vec![0; CHUNK];
    // Nothing that a yard prints reaches the terminal of the owner without these (F82). Replay
    // and live output are one continuous stream, so one filter per stream carries across
    // `ReplayEnd` without calling `finish()` there (which would split a UTF-8 character across
    // the boundary).
    let (mut clean_output, mut clean_errors) = (OutputFilter::new(), OutputFilter::new());
    let mut detector = has_tty
        .then(|| detach_keys.cloned().map(DetachDetector::new))
        .flatten();
    let mut detaching: Option<Instant> = None;
    let mut incoming = Incoming::default();
    let mut to_supervisor = Vec::new();
    // Bounded FIFO queue for bytes read during a stall (up to `MAX_STALL_BUFFER`), plus at most
    // the 1-byte overshoot when `DetachDetector` flushes a held prefix right as `input_credit`
    // hits zero. Stays empty (0 capacity) whenever the program keeps up.
    let mut pending_input: VecDeque<u8> = VecDeque::new();
    let mut input_credit: usize = 0;
    let mut stalled_since: Option<Instant> = None;
    let mut dropped_bytes: usize = 0;
    let mut warned_input_stuck = false;
    // Only between `Ready` and the end. Until then, Ctrl-C still ends the launcher.
    let mut owners_terminal: Option<OwnersTerminal> = None;
    let mut ready = false;
    let mut reading = false;
    let mut told = Instant::now();
    loop {
        if let Some(deadline) = detaching
            && Instant::now() >= deadline
        {
            return lost(ready).map(ChannelOutcome::Outcome);
        }
        if paced && detaching.is_none() {
            if let Some(notice) = resumed_reading_notice(reading, input_credit, &mut dropped_bytes)
            {
                let _ = show(&mut errors, notice.as_bytes(), &mut || {});
                warned_input_stuck = false;
            }
            flush_pending_input(&mut pending_input, &mut input_credit, &mut to_supervisor);
            if pending_input.is_empty() && pending_input.capacity() > CHUNK {
                pending_input.shrink_to(0);
            }
            if ready && reading && detector.is_some() {
                if input_credit == 0 || !pending_input.is_empty() {
                    stalled_since.get_or_insert_with(Instant::now);
                } else {
                    stalled_since = None;
                }
            }
        }
        let mask = owners_terminal.as_ref().map(|t| &t.old_mask);
        // Below, a signal arrives only when no file is ready, and during nonstop output one
        // always is. Here it arrives in every round.
        wait(&mut [], Some(Duration::ZERO), mask)?;
        if detaching.is_none() && mask.is_some() && RESIZED.swap(false, Ordering::Relaxed) {
            to_supervisor.extend(frame(Kind::Size, &size_of_terminal(&output)));
        }
        let talk = if to_supervisor.is_empty() {
            libc::POLLIN
        } else {
            libc::POLLIN | libc::POLLOUT
        };
        // Paced channels stop polling stdin while out of credit so the terminal or pipe
        // backpressures pastes without buffering locally. Only after a detachable TTY has seen
        // zero credit for `INPUT_STALL_TIMEOUT` does it resume polling stdin to watch for the
        // detach keys, keeping typed/pasted bytes in `pending_input` (up to `MAX_STALL_BUFFER`)
        // to deliver in order once credit returns, and dropping only if that buffer fills.
        let drain_for_detach = paced
            && detector.is_some()
            && detaching.is_none()
            && reading
            && stalled_since.is_some_and(|t| t.elapsed() >= INPUT_STALL_TIMEOUT);
        let can_read_input = detaching.is_none()
            && reading
            && if paced {
                (input_credit > 0 && pending_input.is_empty() && to_supervisor.is_empty())
                    || drain_for_detach
            } else {
                to_supervisor.is_empty()
            };
        let input_now = can_read_input.then_some(&input);
        let mut files = [watch(Some(&socket), talk), watch(input_now, libc::POLLIN)];
        let detach_limit = detaching.map(|d| d.saturating_duration_since(Instant::now()));
        let stall_limit = stalled_since
            .filter(|_| detector.is_some() && detaching.is_none() && reading && !drain_for_detach)
            .map(|t| INPUT_STALL_TIMEOUT.saturating_sub(t.elapsed()));
        let limit = match (detach_limit, stall_limit) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        wait(&mut files, limit, mask)?;

        if files[1].revents != 0 {
            let max_read = if paced && !drain_for_detach {
                CHUNK.min(input_credit)
            } else {
                CHUNK
            };
            match input.read(&mut buffer[..max_read]) {
                Err(e) if later(&e) => (),
                Ok(0) | Err(_) if has_tty => {
                    return Ok(ChannelOutcome::Outcome(cut(EndReason::TerminalClosed)));
                }
                Ok(0) | Err(_) => {
                    reading = false;
                    to_supervisor.extend(frame(Kind::InputEnd, &[]));
                }
                Ok(n) => {
                    if let Some(terminal) = &mut owners_terminal {
                        terminal.paste.record(n, max_read, Instant::now());
                    }
                    if let Some(det) = &mut detector {
                        let (forward, detached) = det.feed(&buffer[..n]);
                        if !forward.is_empty() {
                            if paced && drain_for_detach {
                                let room = MAX_STALL_BUFFER.saturating_sub(pending_input.len());
                                let keep = forward.len().min(room);
                                pending_input.extend(&forward[..keep]);
                                let overflow = forward.len() - keep;
                                if overflow > 0 {
                                    dropped_bytes = dropped_bytes.saturating_add(overflow);
                                    if !warned_input_stuck {
                                        warned_input_stuck = true;
                                        let secs = stalled_since
                                            .map_or(INPUT_STALL_TIMEOUT.as_secs(), |t| {
                                                t.elapsed().as_secs()
                                            });
                                        let notice = stall_buffer_full_notice(secs, dropped_bytes);
                                        let _ = show(&mut errors, notice.as_bytes(), &mut || {});
                                    }
                                }
                            } else if paced {
                                let send = forward.len().min(input_credit);
                                if send > 0 {
                                    to_supervisor.extend(frame(Kind::Input, &forward[..send]));
                                    input_credit -= send;
                                }
                                if send < forward.len() {
                                    pending_input.extend(&forward[send..]);
                                }
                            } else {
                                to_supervisor.extend(frame(Kind::Input, &forward));
                            }
                        }
                        if detached {
                            if paced {
                                flush_pending_input(
                                    &mut pending_input,
                                    &mut input_credit,
                                    &mut to_supervisor,
                                );
                                let total = dropped_bytes.saturating_add(pending_input.len());
                                pending_input.clear();
                                pending_input.shrink_to(0);
                                dropped_bytes = 0;
                                if total > 0 {
                                    let notice = dropped_on_detach_notice(total);
                                    let _ = show(&mut errors, notice.as_bytes(), &mut || {});
                                }
                            }
                            to_supervisor.extend(frame(Kind::Detach, &[]));
                            reading = false;
                            detaching = Some(Instant::now() + INTRODUCTION);
                        }
                    } else {
                        to_supervisor.extend(frame(Kind::Input, &buffer[..n]));
                        if paced {
                            input_credit = input_credit.saturating_sub(n);
                        }
                    }
                }
            }
        }
        if files[0].revents & libc::POLLOUT != 0 && pass_on(&socket, &mut to_supervisor).is_err() {
            // The last output, `Detached`, `TakenOver`, or the reason for the end may still wait
            // to be read. Preserve any locally buffered count so `Kind::TakenOver` still reports it.
            if paced {
                dropped_bytes = dropped_bytes.saturating_add(pending_input.len());
            }
            to_supervisor.clear();
            pending_input.clear();
            pending_input.shrink_to(0);
            reading = false;
        }
        if files[0].revents & !libc::POLLOUT == 0 {
            continue;
        }
        match socket.read(&mut buffer) {
            Err(e) if later(&e) => continue,
            Ok(0) | Err(_) => return lost(ready).map(ChannelOutcome::Outcome),
            Ok(n) => incoming.0.extend(&buffer[..n]),
        }
        let mut took = || {
            if detaching.is_none() && told.elapsed() >= SIGN_OF_LIFE {
                told = Instant::now();
                to_supervisor.extend(frame(Kind::Took, &[]));
                // If this goes wrong, the next round finds out.
                let _ = pass_on(&socket, &mut to_supervisor);
            }
        };
        loop {
            let shown = match incoming.next() {
                Ok(None) => break,
                Ok(Some((Kind::Detached, _))) => {
                    if detaching.is_some() {
                        return Ok(ChannelOutcome::Detached);
                    }
                    return lost(ready).map(ChannelOutcome::Outcome);
                }
                Ok(Some((Kind::TakenOver, _))) => {
                    if paced {
                        let drained = owners_terminal.as_mut().map_or(0, OwnersTerminal::drain);
                        let total = dropped_bytes
                            .saturating_add(pending_input.len())
                            .saturating_add(drained);
                        if total > 0 {
                            let notice = dropped_on_detach_notice(total);
                            let _ = show(&mut errors, notice.as_bytes(), &mut || {});
                        }
                    }
                    return Ok(ChannelOutcome::TakenOver);
                }
                Ok(Some((Kind::InputCredit, bytes))) => {
                    if paced
                        && detaching.is_none()
                        && let Ok(raw) = <[u8; 4]>::try_from(bytes.as_slice())
                    {
                        let grant = u32::from_be_bytes(raw) as usize;
                        input_credit = input_credit.saturating_add(grant).min(INPUT_WINDOW);
                        if grant > 0 {
                            stalled_since = None;
                        }
                    }
                    Ok(())
                }
                Ok(Some((
                    Kind::ReplayOutput
                    | Kind::ReplayErrorOutput
                    | Kind::ReplayEnd
                    | Kind::Output
                    | Kind::ErrorOutput,
                    _,
                ))) if detaching.is_some() => Ok(()),
                Ok(Some((Kind::ReplayOutput | Kind::Output, bytes))) => {
                    show(&mut output, &clean_output.filter(&bytes), &mut took)
                }
                Ok(Some((Kind::ReplayErrorOutput | Kind::ErrorOutput, bytes))) => {
                    show(&mut errors, &clean_errors.filter(&bytes), &mut took)
                }
                Ok(Some((Kind::ReplayEnd, _))) => Ok(()),
                Ok(Some((kind, content))) => match parse(kind, &content) {
                    Ok(SupervisorMessage::Refused { refusal }) => {
                        return Ok(ChannelOutcome::Outcome(RunOutcome::Refused(refusal)));
                    }
                    Ok(SupervisorMessage::Ended { end }) => {
                        if detaching.is_none() {
                            let _ = show(&mut output, &clean_output.finish(), &mut took);
                            let _ = show(&mut errors, &clean_errors.finish(), &mut took);
                        }
                        return Ok(ChannelOutcome::Outcome(RunOutcome::Finished(end)));
                    }
                    Ok(SupervisorMessage::Ready) => {
                        if let Some(started) = started.take() {
                            started();
                        }
                        ready = true;
                        reading = true;
                        // The command runs, so a terminal that is gone by now is a closed one
                        // and no refusal.
                        let taken = has_tty
                            .then(|| OwnersTerminal::take_for(!yard_has_tty))
                            .transpose();
                        taken.map(|terminal| owners_terminal = terminal)
                    }
                    Err(_) => return lost(ready).map(ChannelOutcome::Outcome),
                },
                Err(_) => return lost(ready).map(ChannelOutcome::Outcome),
            };
            if shown.is_err() {
                return Ok(ChannelOutcome::Outcome(cut(EndReason::TerminalClosed)));
            }
        }
    }
}

/// Moves as many locally buffered input bytes as `credit` allows into `to_supervisor`, keeping
/// `Pump::to_command` strictly below `CHUNK` so control frames such as `Kind::Detach` never stall.
fn flush_pending_input(
    pending: &mut VecDeque<u8>,
    credit: &mut usize,
    to_supervisor: &mut Vec<u8>,
) {
    while *credit > 0 && !pending.is_empty() && to_supervisor.len() < CHUNK {
        let (first, _) = pending.as_slices();
        let take = (*credit).min(first.len()).min(CHUNK);
        to_supervisor.extend(frame(Kind::Input, &first[..take]));
        pending.drain(..take);
        *credit -= take;
    }
}

/// The connection broke. Before `Ready`, the start was not confirmed yet, though the command may
/// already have run.
fn lost(ready: bool) -> SandyardResult<RunOutcome> {
    if ready {
        return Ok(cut(EndReason::SupervisorError));
    }
    Err(broken(
        "The yard ended before it confirmed the start. The command may have run.",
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

fn connect_existing_run_socket(socket_path: &Path) -> SandyardResult<UnixStream> {
    let name = socket_path
        .file_name()
        .ok_or_else(|| broken("The socket of the run has no name."))?;
    let dir_path = socket_path.parent().unwrap_or(Path::new("/"));
    let Some(dir) = optional_anchor(dir_path)? else {
        return Err(Refusal::new(
            RefusalKind::YardStopped,
            "The yard is not running.",
        ));
    };
    private(&dir)?;
    let opened = UnixStream::connect(pinned(&dir).join(name));
    let socket = match opened {
        Ok(socket) => socket,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) => {
            return Err(Refusal::new(
                RefusalKind::YardStopped,
                "The yard is not running.",
            ));
        }
        Err(e) => return Err(failed("reach the supervisor of the yard")(e)),
    };
    crate::control::check_peer_owner(&socket)?;
    Ok(socket)
}

/// Opens a post-handoff `attach` session on `RUN.sock` of a running yard, taking over from any
/// currently attached terminal and returning a [`LauncherChannel`] carrying replay and live output.
pub fn open_attach_session(socket_path: &Path, has_tty: bool) -> SandyardResult<LauncherChannel> {
    let req = PostClientRequest::Attach {
        has_tty,
        size: if has_tty {
            size_of_terminal(&io::stdout()).to_vec()
        } else {
            Vec::new()
        },
        paced: true,
    };
    validate_post_client_request(&req)?;
    let mut socket = connect_existing_run_socket(socket_path)?;
    let payload = serde_json::to_vec(&req).map_err(|e| broken(e.to_string()))?;
    socket
        .set_write_timeout(Some(MEETING))
        .and_then(|()| socket.write_all(&frame(Kind::Request, &payload)))
        .map_err(failed("send attach request"))?;
    socket
        .set_read_timeout(Some(MEETING))
        .map_err(failed("wait for attach reply"))?;
    let mut head = [0u8; HEADER];
    if let Err(e) = socket.read_exact(&mut head) {
        return Err(
            if matches!(
                e.kind(),
                ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
            ) {
                Refusal::with_code(
                    RefusalKind::InvalidCommand,
                    "version-mismatch",
                    "The yard refused the attach request. If the yard was started by an older Sandyard version, restart it or attach with the matching binary.",
                )
            } else {
                failed("receive attach reply")(e)
            },
        );
    }
    let (kind, length) = header(head)?;
    match kind {
        Kind::Taken if length == 1 => {
            let mut flag = [0u8; 1];
            socket
                .read_exact(&mut flag)
                .map_err(failed("receive attach handshake"))?;
            let _ = socket.set_read_timeout(None);
            let _ = socket.set_write_timeout(None);
            Ok(LauncherChannel {
                socket,
                has_tty,
                yard_has_tty: flag[0] == 1,
                paced: true,
            })
        }
        Kind::Message => {
            let mut body = vec![0u8; length];
            socket
                .read_exact(&mut body)
                .map_err(failed("receive attach refusal"))?;
            match parse(kind, &body)? {
                SupervisorMessage::Refused { refusal } => Err(refusal),
                _ => Err(broken("The supervisor sent an unexpected attach reply.")),
            }
        }
        _ => Err(broken("The supervisor sent an unexpected attach frame.")),
    }
}

/// Opens a post-handoff `open exec` session on `RUN.sock` of a running yard, returning a
/// [`LauncherChannel`] that can be driven with [`connect_launcher_channel`] or
/// [`run_exec_collect`].
pub fn open_exec_session(
    socket_path: &Path,
    command: &[String],
    has_tty: bool,
    shell: bool,
) -> SandyardResult<LauncherChannel> {
    let req = RunSocketRequest::OpenExec {
        command: command.to_vec(),
        has_tty,
        size: if has_tty {
            size_of_terminal(&io::stdout()).to_vec()
        } else {
            Vec::new()
        },
        shell,
    };
    validate_run_socket_request(&req)?;
    let mut socket = connect_existing_run_socket(socket_path)?;
    let payload = serde_json::to_vec(&req).map_err(|e| broken(e.to_string()))?;
    socket
        .write_all(&frame(Kind::Request, &payload))
        .map_err(failed("send exec request"))?;
    Ok(LauncherChannel {
        socket,
        has_tty,
        yard_has_tty: has_tty,
        paced: false,
    })
}

/// Drives an [`open_exec_session`] channel to completion without touching the caller's own
/// terminal, passing `stdin_data` after `Ready` and returning `(end, filtered_stdout, filtered_stderr)`.
pub fn run_exec_collect(
    channel: LauncherChannel,
    stdin_data: &[u8],
) -> SandyardResult<(RunEnd, Vec<u8>, Vec<u8>)> {
    let mut socket = channel.socket;
    socket
        .set_nonblocking(true)
        .map_err(failed("prepare exec connection"))?;
    let (mut clean_out, mut clean_err) = (OutputFilter::new(), OutputFilter::new());
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let mut incoming = Incoming::default();
    let mut outbound = Vec::new();
    let mut sent_input = false;
    let mut ready = false;
    let mut buf = vec![0u8; CHUNK];

    loop {
        if ready && !sent_input {
            for piece in stdin_data.chunks(CHUNK) {
                outbound.extend(frame(Kind::Input, piece));
            }
            outbound.extend(frame(Kind::InputEnd, &[]));
            sent_input = true;
        }
        let events = if outbound.is_empty() {
            libc::POLLIN
        } else {
            libc::POLLIN | libc::POLLOUT
        };
        let mut pfds = [watch(Some(&socket), events)];
        wait(&mut pfds, Some(MEETING), None)?;
        if pfds[0].revents == 0 {
            return Err(broken("Timed out waiting for exec session."));
        }
        if pfds[0].revents & libc::POLLOUT != 0 && pass_on(&socket, &mut outbound).is_err() {
            outbound.clear();
        }
        if pfds[0].revents & !libc::POLLOUT == 0 {
            continue;
        }
        match socket.read(&mut buf) {
            Err(e) if later(&e) => continue,
            Ok(0) => {
                let message = if ready {
                    "The connection to the yard closed before the command finished."
                } else {
                    "The yard ended before it confirmed the start. The command may have run."
                };
                return Err(Refusal::new(RefusalKind::YardStopped, message));
            }
            Err(e) => return Err(failed("read from exec connection")(e)),
            Ok(n) => incoming.0.extend_from_slice(&buf[..n]),
        }
        while let Some((kind, content)) = incoming.next()? {
            match kind {
                Kind::Output => clean_out.filter_into(&content, &mut stdout),
                Kind::ErrorOutput => clean_err.filter_into(&content, &mut stderr),
                _ => match parse(kind, &content)? {
                    SupervisorMessage::Ready => ready = true,
                    SupervisorMessage::Refused { refusal } => return Err(refusal),
                    SupervisorMessage::Ended { end } => {
                        stdout.extend(clean_out.finish());
                        stderr.extend(clean_err.finish());
                        return Ok((end, stdout, stderr));
                    }
                },
            }
        }
    }
}

/// Connects to `127.0.0.1:port` on a running yard's loopback interface over `RUN.sock`, returning
/// a bidirectional [`UnixStream`] once the starter confirms the port is open inside the yard.
pub fn open_port_stream(socket_path: &Path, port: u16) -> SandyardResult<UnixStream> {
    let req = RunSocketRequest::OpenPort { port };
    validate_run_socket_request(&req)?;
    let mut socket = connect_existing_run_socket(socket_path)?;
    let payload = serde_json::to_vec(&req).map_err(|e| broken(e.to_string()))?;
    socket
        .set_write_timeout(Some(MEETING))
        .and_then(|()| socket.write_all(&frame(Kind::Request, &payload)))
        .map_err(failed("send port request"))?;
    socket
        .set_read_timeout(Some(MEETING))
        .map_err(failed("wait for port reply"))?;
    let mut head = [0u8; HEADER];
    if let Err(e) = socket.read_exact(&mut head) {
        return Err(if e.kind() == ErrorKind::UnexpectedEof {
            Refusal::new(RefusalKind::YardStopped, "The yard refused the connection.")
        } else {
            failed("receive port reply")(e)
        });
    }
    let (kind, length) = header(head)?;
    match kind {
        Kind::PortOpened => {
            let _ = socket.set_read_timeout(None);
            let _ = socket.set_write_timeout(None);
            Ok(socket)
        }
        Kind::Message => {
            let mut body = vec![0u8; length];
            socket
                .read_exact(&mut body)
                .map_err(failed("receive port refusal"))?;
            match parse(kind, &body)? {
                SupervisorMessage::Refused { refusal } => Err(refusal),
                _ => Err(broken("The supervisor sent an unexpected port reply.")),
            }
        }
        _ => Err(broken("The supervisor sent an unexpected port frame.")),
    }
}

pub(crate) fn write_run_reply(stream: &OwnedFd, payload: &[u8]) {
    let bytes = frame(Kind::Output, payload);
    // SAFETY: `stream` is an open socket descriptor and `bytes` is a live slice.
    let _ = unsafe {
        libc::send(
            stream.as_raw_fd(),
            bytes.as_ptr().cast(),
            bytes.len(),
            libc::MSG_NOSIGNAL,
        )
    };
}

/// Sends a validated one-shot post-handoff request on a connected, peer-verified `RUN.sock`
/// stream and returns the supervisor's reply payload, or its [`Refusal`] when refused or stopped.
pub(crate) fn call_run_socket(
    mut socket: UnixStream,
    req: &RunSocketRequest,
    timeout: Duration,
) -> SandyardResult<Vec<u8>> {
    validate_run_socket_request(req)?;
    let payload = serde_json::to_vec(req).map_err(|e| broken(e.to_string()))?;
    socket
        .set_write_timeout(Some(timeout))
        .and_then(|()| socket.write_all(&frame(Kind::Request, &payload)))
        .map_err(failed("send request to the yard"))?;
    socket
        .set_read_timeout(Some(timeout))
        .map_err(failed("wait for reply from the yard"))?;
    let mut head = [0u8; HEADER];
    if let Err(e) = socket.read_exact(&mut head) {
        return Err(
            if matches!(
                e.kind(),
                ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
            ) {
                Refusal::new(RefusalKind::YardStopped, "The yard refused the connection.")
            } else {
                failed("receive reply from the yard")(e)
            },
        );
    }
    let (kind, length) = header(head)?;
    let mut body = vec![0u8; length];
    socket
        .read_exact(&mut body)
        .map_err(failed("receive reply body from the yard"))?;
    match kind {
        Kind::Output => Ok(body),
        Kind::Message => match parse(kind, &body)? {
            SupervisorMessage::Refused { refusal } => Err(refusal),
            _ => Err(broken("The supervisor sent an unexpected reply.")),
        },
        _ => Err(broken("The supervisor sent an unexpected reply frame.")),
    }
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

#[derive(Default)]
struct PasteActivity {
    last_input: Option<Instant>,
}

impl PasteActivity {
    fn record(&mut self, n: usize, cap: usize, now: Instant) {
        // Keys, arrows and short terminal replies fit in 64 bytes, but credit can split a larger paste.
        const SHORT_INPUT: usize = 64;
        if n > SHORT_INPUT || n == cap {
            self.last_input = Some(now);
        }
    }

    fn recent(&self, now: Instant) -> bool {
        self.last_input
            .is_some_and(|last| now.duration_since(last) < Duration::from_millis(300))
    }
}

/// The owner's terminal passes on every key. Dropping this value gives the old terminal back,
/// and so do `SIGHUP`, `SIGINT`, `SIGQUIT`, `SIGTERM` and `SIGTSTP`. Any other signal that ends or
/// stops the launcher leaves the terminal as it is.
struct OwnersTerminal {
    paste: PasteActivity,
    drain_on_exit: Option<libc::termios>,
    old_mask: libc::sigset_t,
    old_actions: Vec<(libc::c_int, libc::sigaction)>,
}

impl OwnersTerminal {
    fn take_for(keep_opost: bool) -> SandyardResult<Self> {
        let setup = failed("prepare the terminal");
        // SAFETY: the structures hold only numbers, for which zero is a valid value. All of them
        // are live during their calls. The handler uses only what is made for handlers.
        unsafe {
            let mut before: libc::termios = std::mem::zeroed();
            check(libc::tcgetattr(0, &raw mut before)).map_err(&setup)?;
            let mut raw = before;
            libc::cfmakeraw(&raw mut raw);
            if keep_opost {
                raw.c_oflag = before.c_oflag;
            }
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
                paste: PasteActivity::default(),
                drain_on_exit: None,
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
            this.drain_on_exit = Some(raw);
            Ok(this)
        }
    }

    // A paste can still be blocked on the terminal even after tcflush frees space.
    // Takeover needs the count before Drop. Other exits drain here through Drop.
    fn drain(&mut self) -> usize {
        let Some(mut raw) = self.drain_on_exit.take() else {
            return 0;
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        const QUIET: Duration = Duration::from_millis(100);
        // A gap between chunks can leave the terminal empty at the first poll.
        let mut idle = Instant::now();
        if self.paste.recent(idle) {
            idle += QUIET;
        }
        let mut total = 0usize;
        let mut buffer = [0u8; 4096];
        let mut poll = [watch(Some(&io::stdin()), libc::POLLIN)];
        while Instant::now() < deadline && in_front() {
            let timeout = idle.min(deadline).saturating_duration_since(Instant::now());
            if wait(&mut poll, Some(timeout), None).is_err() {
                break;
            }
            if poll[0].revents & libc::POLLIN == 0 {
                if poll[0].revents != 0 || Instant::now() >= idle {
                    break;
                }
                continue;
            }
            if !in_front() {
                break;
            }
            if total == 0 {
                // VMIN=0 prevents a read from blocking if readiness changes. O_NONBLOCK
                // would also affect the shell's copy of the file description.
                raw.c_cc[libc::VMIN] = 0;
                // SAFETY: raw is live and contains the terminal settings from take_for.
                if unsafe { libc::tcsetattr(0, libc::TCSANOW, &raw const raw) } != 0 {
                    break;
                }
            }
            // SAFETY: the writable buffer lives for the call and has the given size.
            let n = unsafe { libc::read(0, buffer.as_mut_ptr().cast(), buffer.len()) };
            if n <= 0 {
                break;
            }
            total = total.saturating_add(n as usize);
            idle = Instant::now() + QUIET;
        }
        total
    }
}

impl Drop for OwnersTerminal {
    fn drop(&mut self) {
        self.drain();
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
    fn only_large_or_credit_limited_reads_start_the_paste_wait() {
        let mut paste = PasteActivity::default();
        let start = Instant::now();
        for n in [1, 2, 3, b"exit\r".len(), 64] {
            paste.record(n, CHUNK, start);
            assert!(!paste.recent(start));
        }
        for (n, cap) in [(65, CHUNK), (4096, CHUNK), (8, 8)] {
            let mut paste = PasteActivity::default();
            paste.record(n, cap, start);
            let later = start + Duration::from_millis(299);
            paste.record(1, CHUNK, later);
            assert!(paste.recent(later));
            assert!(!paste.recent(start + Duration::from_millis(300)));
        }
    }

    #[test]
    fn credit_after_failed_write_preserves_the_takeover_count() {
        let mut dropped = 123;
        assert_eq!(resumed_reading_notice(false, 4096, &mut dropped), None);
        assert_eq!(dropped, 123);
        assert!(
            resumed_reading_notice(true, 4096, &mut dropped)
                .unwrap()
                .contains("123 bytes")
        );
        assert_eq!(dropped, 0);
    }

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
            (Kind::InputCredit, 4),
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
        let (mut output, mut messages, mut saw_last) = (0, Vec::new(), false);
        while let Some((kind, content)) = all.next().unwrap() {
            match kind {
                Kind::Output => output += content.len(),
                Kind::InputCredit => assert!(!saw_last, "credit frame followed the last message"),
                _ => {
                    let msg = parse(kind, &content).unwrap();
                    saw_last = !matches!(msg, SupervisorMessage::Ready);
                    messages.push(msg);
                }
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

    #[test]
    fn replay_tap_records_raw_bytes_in_order() {
        use std::sync::{Arc, Mutex};

        type RecordedChunks = Vec<(bool, Vec<u8>)>;

        #[derive(Debug)]
        struct Capture(Arc<Mutex<RecordedChunks>>);
        impl ReplayTap for Capture {
            fn record_output(&mut self, is_stderr: bool, raw_bytes: &[u8]) {
                self.0.lock().unwrap().push((is_stderr, raw_bytes.to_vec()));
            }
        }

        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let yard = dir.path().join("yard");
        ensure_private_dir(&yard).unwrap();
        let socket = dir.path().join("run/socket");
        let mut session = create_supervisor_io(&socket, RunMode::Unattended, false).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        session
            .set_replay_tap(Box::new(Capture(seen.clone())))
            .unwrap();
        let lock = crate::yards::try_lock_yard(&yard).unwrap();
        let sock_copy = socket.clone();
        let launcher = thread::spawn(move || handoff_yard_lock(&sock_copy, lock).unwrap());
        let _held_lock = session.receive_yard_lock(&yard.join(".lock")).unwrap();
        let _launcher = launcher.join().unwrap();

        let (_stdin, stdout, stderr) = session.child_stdio().unwrap();
        File::from(stdout)
            .write_all(b"raw\x1b]52;c;cGF5bG9hZA==\x07out\n")
            .unwrap();
        File::from(stderr).write_all(b"err\n").unwrap();
        session.finish_output(Instant::now()).unwrap();
        session.send_message(&broken_run()).unwrap();

        let recorded = seen.lock().unwrap();
        let mut out_bytes = Vec::new();
        let mut err_bytes = Vec::new();
        for (is_err, chunk) in recorded.iter() {
            if *is_err {
                err_bytes.extend_from_slice(chunk);
            } else {
                out_bytes.extend_from_slice(chunk);
            }
        }
        assert_eq!(out_bytes, b"raw\x1b]52;c;cGF5bG9hZA==\x07out\n");
        assert_eq!(err_bytes, b"err\n");
    }

    #[test]
    fn post_handoff_exec_and_port_requests_require_enable_and_filter_output() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let yard = dir.path().join("yard");
        ensure_private_dir(&yard).unwrap();
        let socket = dir.path().join("run/socket");
        let mut session = create_supervisor_io(&socket, RunMode::Unattended, false).unwrap();
        let lock = crate::yards::try_lock_yard(&yard).unwrap();
        let sock_copy = socket.clone();
        let launcher = thread::spawn(move || handoff_yard_lock(&sock_copy, lock).unwrap());
        let _held_lock = session.receive_yard_lock(&yard.join(".lock")).unwrap();
        let _launcher = launcher.join().unwrap();

        // Before `enable_requests()`, post-handoff callers are refused with `YardStopped`.
        assert_eq!(
            open_port_stream(&socket, 3000).unwrap_err().kind,
            RefusalKind::YardStopped
        );

        session.enable_requests().unwrap();
        // Wait for the pump thread to process `EnableRequests`.
        let sock_exec = socket.clone();
        let exec_client = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let ch = open_exec_session(&sock_exec, &["echo".to_owned()], false, false).unwrap();
                match run_exec_collect(ch, b"hello\n") {
                    Err(e) if e.kind == RefusalKind::YardStopped && Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    other => return other.unwrap(),
                }
            }
        });

        let mut pfds = [watch(Some(&session.request_poll_fd()), libc::POLLIN)];
        wait(&mut pfds, Some(Duration::from_secs(5)), None).unwrap();
        let accepted = session.try_recv_request().expect("accepted exec request");
        match accepted.request {
            RunSocketRequest::OpenExec {
                command,
                has_tty,
                shell,
                ..
            } => {
                assert_eq!(command, vec!["echo".to_owned()]);
                assert!(!has_tty && !shell);
            }
            other => panic!("unexpected request: {other:?}"),
        }

        let (mut relay, (child_in, child_out, child_err)) =
            ExecRelay::new(accepted.stream, false, &[]).unwrap();
        relay.mark_opened();
        let child_worker = thread::spawn(move || {
            let mut got = Vec::new();
            File::from(child_in).read_to_end(&mut got).unwrap();
            assert_eq!(got, b"hello\n");
            // Emit an OSC 52 sequence to verify `run_exec_collect` filters untrusted output.
            File::from(child_out)
                .write_all(b"clean\x1b]52;c;ZXY=\x07\n")
                .unwrap();
            File::from(child_err)
                .write_all(b"warn\x1b]0;title\x07\n")
                .unwrap();
        });
        let mut child_done = false;
        while !exec_client.is_finished() {
            if child_worker.is_finished() && !child_done {
                relay.mark_exited(0);
                child_done = true;
            }
            let mut relay_fds = Vec::new();
            let start = relay.push_poll_fds(&mut relay_fds);
            wait(&mut relay_fds, Some(Duration::from_millis(20)), None).unwrap();
            if relay.drive(&relay_fds[start..start + 4]) {
                break;
            }
        }
        child_worker.join().unwrap();
        let (end, out, err) = exec_client.join().unwrap();
        assert_eq!(
            (end.reason, end.exit_code),
            (EndReason::CommandExited, Some(0))
        );
        assert_eq!(out, b"clean\n");
        assert_eq!(err, b"warn\n");

        session.close_listener();
        assert!(!socket.exists());
        assert_eq!(
            open_port_stream(&socket, 3000).unwrap_err().kind,
            RefusalKind::YardStopped
        );
    }

    #[test]
    fn replay_tap_captures_early_output_and_refuses_late_install_after_ready() {
        type TapLog = Vec<(bool, Vec<u8>)>;

        #[derive(Debug)]
        struct CollectTap(std::sync::Arc<std::sync::Mutex<TapLog>>);
        impl ReplayTap for CollectTap {
            fn record_output(&mut self, is_stderr: bool, raw_bytes: &[u8]) {
                self.0.lock().unwrap().push((is_stderr, raw_bytes.to_vec()));
            }
        }

        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let yard_dir = dir.path().join("yard");
        crate::folders::ensure_private_dir(&yard_dir).unwrap();
        let lock_path = yard_dir.join(".lock");
        let lock = crate::yards::try_lock_yard(&yard_dir).unwrap();
        let socket = dir.path().join("run/RUN.sock");

        let mut session = create_supervisor_io(&socket, RunMode::Unattended, false).unwrap();
        let (_child_in, child_out, _child_err) = session.child_stdio().unwrap();

        let sock_clone = socket.clone();
        let launcher_handle = thread::spawn(move || handoff_yard_lock(&sock_clone, lock).unwrap());
        let _held_lock = session.receive_yard_lock(&lock_path).unwrap();
        let _launcher = launcher_handle.join().unwrap();

        // Emit early output BEFORE installing the replay tap and BEFORE `Ready`.
        File::from(child_out).write_all(b"early-chunk\n").unwrap();
        thread::sleep(Duration::from_millis(30));

        let recorded = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        session
            .set_replay_tap(Box::new(CollectTap(recorded.clone())))
            .unwrap();
        assert_eq!(
            *recorded.lock().unwrap(),
            vec![(false, b"early-chunk\n".to_vec())]
        );

        session.record_session_event(SessionEvent::Attached);
        session.record_session_event(SessionEvent::Detached);
        assert_eq!(
            session.drain_session_events(),
            vec![SessionEvent::Attached, SessionEvent::Detached]
        );

        // Once `Ready` has flushed live output, installing a new replay tap is refused.
        session.send_message(&SupervisorMessage::Ready).unwrap();
        assert!(
            session
                .set_replay_tap(Box::new(CollectTap(recorded)))
                .is_err()
        );
    }

    #[test]
    fn dropping_session_without_last_message_never_blocks_on_child_stdio() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let yard_dir = dir.path().join("yard");
        crate::folders::ensure_private_dir(&yard_dir).unwrap();
        let lock_path = yard_dir.join(".lock");
        let lock = crate::yards::try_lock_yard(&yard_dir).unwrap();
        let socket = dir.path().join("run/RUN.sock");

        let mut session = create_supervisor_io(&socket, RunMode::Interactive, true).unwrap();
        let sock_clone = socket.clone();
        let launcher_handle = thread::spawn(move || handoff_yard_lock(&sock_clone, lock).unwrap());
        let _held_lock = session.receive_yard_lock(&lock_path).unwrap();
        let _launcher = launcher_handle.join().unwrap();

        // Drop `session` while `child` PTY descriptors are still inside `session` and without
        // calling `send_message`. `Drop` must finish immediately without hanging on `thread.join()`.
        let began = Instant::now();
        drop(session);
        assert!(began.elapsed() < Duration::from_secs(2));
        assert!(!socket.exists());
    }

    #[test]
    fn advance_frame_boundary_keeps_half_sent_frame_and_drops_whole_later_frames() {
        let f1 = frame(Kind::ReplayOutput, &[b'a'; 100]);
        let f2 = frame(Kind::ReplayOutput, &[b'b'; 50]);
        let f3 = frame(Kind::ReplayEnd, &[]);
        let mut buf = Vec::new();
        buf.extend_from_slice(&f1);
        buf.extend_from_slice(&f2);
        buf.extend_from_slice(&f3);

        // Partial write inside header of f1 (2 of 5 header bytes).
        let rem = advance_frame_boundary(&buf, 0, 2);
        assert_eq!(rem, f1.len() - 2);
        let mut sent = buf[..2].to_vec();
        buf.drain(..2);

        // Next write finishes f1 and writes 20 bytes into f2.
        let step = rem + 20;
        let rem = advance_frame_boundary(&buf, rem, step);
        assert_eq!(rem, f2.len() - 20);
        sent.extend_from_slice(&buf[..step]);
        buf.drain(..step);

        // Takeover now keeps only the remainder of f2, drops f3, and appends TakenOver.
        let mut closing = buf[..rem].to_vec();
        closing.extend(frame(Kind::TakenOver, &[]));
        sent.extend_from_slice(&closing);

        let mut parser = Incoming(sent);
        assert_eq!(
            parser.next().unwrap(),
            Some((Kind::ReplayOutput, vec![b'a'; 100]))
        );
        assert_eq!(
            parser.next().unwrap(),
            Some((Kind::ReplayOutput, vec![b'b'; 50]))
        );
        assert_eq!(parser.next().unwrap(), Some((Kind::TakenOver, vec![])));
        assert_eq!(parser.next().unwrap(), None);
    }

    /// One has sent half of its request, and one has only come.
    #[test]
    fn whoever_waits_at_the_door_hears_that_the_yard_has_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let yard = dir.path().join("yard");
        ensure_private_dir(&yard).unwrap();
        let socket = dir.path().join("run/socket");
        let mut session = create_supervisor_io(&socket, RunMode::Unattended, false).unwrap();
        let lock = try_lock_yard(&yard).unwrap();
        let place = socket.clone();
        let launcher = thread::spawn(move || handoff_yard_lock(&place, lock).unwrap());
        let _lock = session.receive_yard_lock(&yard.join(".lock")).unwrap();
        let _launcher = launcher.join().unwrap();
        session.enable_requests().unwrap();
        let clients: [_; 2] = std::array::from_fn(|_| UnixStream::connect(&socket).unwrap());
        (&clients[0]).write_all(&[Kind::Request as u8]).unwrap();
        let answer = session.close_door();
        answer.recv_timeout(Duration::from_secs(5)).unwrap();
        for mut client in clients {
            client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut head = [0u8; HEADER];
            client.read_exact(&mut head).unwrap();
            let (kind, length) = header(head).unwrap();
            let mut body = vec![0u8; length];
            client.read_exact(&mut body).unwrap();
            let SupervisorMessage::Refused { refusal } = parse(kind, &body).unwrap() else {
                panic!("no refusal");
            };
            assert_eq!(refusal.kind, RefusalKind::YardStopped);
        }
        let refusal = open_attach_session(&socket, false).unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::YardStopped);
    }

    /// An attach request omitting `paced: true` (for example from an older binary) is refused with
    /// a clear version-mismatch message and does not disconnect the current viewer.
    #[test]
    fn unpaced_attach_request_is_refused_with_version_mismatch_without_disrupting_viewer() {
        let dir = tempfile::tempdir().unwrap();
        let yard = dir.path().join("yard");
        ensure_private_dir(&yard).unwrap();
        let socket = dir.path().join("run/socket");
        let mut session = create_supervisor_io(&socket, RunMode::Interactive, true).unwrap();
        let lock = try_lock_yard(&yard).unwrap();
        let sock_copy = socket.clone();
        let launcher_handle = thread::spawn(move || handoff_yard_lock(&sock_copy, lock).unwrap());
        let _lock = session.receive_yard_lock(&yard.join(".lock")).unwrap();
        let _launcher = launcher_handle.join().unwrap();
        session.send_message(&SupervisorMessage::Ready).unwrap();
        session.enable_requests().unwrap();

        // Wait for the pump thread to process `EnableRequests`, matching the exec test above.
        let payload = br#"{"op":"attach","has_tty":true,"size":[0,24,0,80,0,0,0,0]}"#;
        let deadline = Instant::now() + Duration::from_secs(5);
        let refusal = loop {
            let mut old_client = UnixStream::connect(&socket).unwrap();
            old_client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            old_client
                .write_all(&frame(Kind::Request, payload))
                .unwrap();
            let mut head = [0u8; HEADER];
            old_client.read_exact(&mut head).unwrap();
            let (kind, len) = header(head).unwrap();
            let mut body = vec![0u8; len];
            old_client.read_exact(&mut body).unwrap();
            match parse(kind, &body).unwrap() {
                SupervisorMessage::Refused { refusal }
                    if refusal.kind == RefusalKind::YardStopped && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(10));
                }
                SupervisorMessage::Refused { refusal } => break refusal,
                other => panic!("expected Refused, got {other:?}"),
            }
        };
        assert_eq!(refusal.code, "version-mismatch", "{refusal:?}");
        assert!(
            refusal.message.contains("Sandyard version"),
            "expected version-mismatch refusal, got: {}",
            refusal.message
        );
        assert!(
            !session.client_disconnected().unwrap(),
            "refused unpaced attach must not disrupt the current viewer"
        );
        session.send_message(&broken_run()).unwrap();
    }

    /// A relay whose command wrote `earlier` (still waiting for the launcher) and `rest` (still in
    /// its pipe), and exited with 3; nothing has driven the relay since.
    fn exited(earlier: usize, rest: usize) -> (ExecRelay, LauncherChannel, File) {
        let (sup_sock, client_sock) = UnixStream::pair().unwrap();
        let (mut relay, (stdin, stdout, stderr)) = ExecRelay::new(sup_sock, false, &[]).unwrap();
        relay.mark_opened();
        assert!(!relay.drive(&[]));
        for chunk in vec![b'e'; earlier].chunks(CHUNK) {
            relay.to_client.extend(frame(Kind::Output, chunk));
        }
        let mut stdout = File::from(stdout);
        stdout.write_all(&vec![b'r'; rest]).unwrap();
        File::from(stderr).write_all(b"said\n").unwrap();
        drop(stdin);
        relay.mark_exited(3);
        let ch = LauncherChannel {
            socket: client_sock,
            has_tty: false,
            yard_has_tty: false,
            paced: false,
        };
        (relay, ch, stdout)
    }

    type Collected = SandyardResult<(RunEnd, Vec<u8>, Vec<u8>)>;

    fn collect(ch: LauncherChannel) -> JoinHandle<Collected> {
        thread::spawn(move || run_exec_collect(ch, b""))
    }

    #[test]
    fn a_command_that_has_exited_keeps_its_output_and_code_when_the_yard_ends() {
        // More than the socket takes at once, to a launcher that reads.
        let (relay, ch, stdout) = exited(1024 * 1024, 60 * 1024);
        drop(stdout);
        let launcher = collect(ch);
        let begin = Instant::now();
        ExecRelay::end_with_yard([relay]);
        assert!(begin.elapsed() < LAST_WORD, "{:?}", begin.elapsed());
        let (end, out, err) = launcher.join().unwrap().unwrap();
        let mut whole = vec![b'e'; 1024 * 1024];
        whole.extend(vec![b'r'; 60 * 1024]);
        assert_eq!(
            (end.reason, end.exit_code, out == whole, &*err),
            (EndReason::CommandExited, Some(3), true, &b"said\n"[..])
        );

        // One that still runs ends with the yard, without a code.
        let (sup_sock, client_sock) = UnixStream::pair().unwrap();
        let (mut relay, _stdio) = ExecRelay::new(sup_sock, false, &[]).unwrap();
        relay.mark_opened();
        assert!(!relay.drive(&[]));
        ExecRelay::end_with_yard([relay]);
        let ch = LauncherChannel {
            socket: client_sock,
            has_tty: false,
            yard_has_tty: false,
            paced: false,
        };
        let cut = run_exec_collect(ch, b"").unwrap_err();
        assert_eq!(
            (cut.kind, &*cut.message),
            (
                RefusalKind::YardStopped,
                "The connection to the yard closed before the command finished."
            )
        );
    }

    #[test]
    fn launchers_that_do_not_read_cost_the_end_of_the_yard_one_short_time() {
        let (first, _first_launcher, _) = exited(1024 * 1024, 0);
        let (second, _second_launcher, _) = exited(1024 * 1024, 0);
        let begin = Instant::now();
        ExecRelay::end_with_yard([first, second]);
        let took = begin.elapsed();
        assert!(took >= LAST_WORD && took < LAST_WORD * 7 / 4, "{took:?}");
    }

    #[test]
    fn a_program_left_behind_that_goes_on_writing_does_not_take_the_code() {
        let (mut relay, ch, _stdout) = exited(0, 0);
        // A file in place of the pipe: it never runs dry, however fast the relay reads.
        let mut endless = tempfile::tempfile().unwrap();
        endless.write_all(&vec![b'w'; 3 * PIPE_MOST]).unwrap();
        std::io::Seek::rewind(&mut endless).unwrap();
        relay.outputs[0].1 = endless;
        let launcher = collect(ch);
        let begin = Instant::now();
        ExecRelay::end_with_yard([relay]);
        assert!(begin.elapsed() < LAST_WORD, "{:?}", begin.elapsed());
        let (end, out, err) = launcher.join().unwrap().unwrap();
        assert_eq!(
            (end.reason, end.exit_code, &*err),
            (EndReason::CommandExited, Some(3), &b"said\n"[..])
        );
        assert_eq!(out.len(), PIPE_MOST);
    }

    #[test]
    fn exec_unconfirmed_start_messages_do_not_claim_command_never_ran() {
        let err = lost(false).unwrap_err();
        assert_eq!(
            err.message,
            "The yard ended before it confirmed the start. The command may have run."
        );

        let (sup_sock, client_sock) = UnixStream::pair().unwrap();
        let (mut relay, _stdio) = ExecRelay::new(sup_sock, false, &[]).unwrap();
        relay.mark_open_failed(libc::ETIMEDOUT);
        let _ = relay.drive(&[]);
        drop(relay);
        let ch = LauncherChannel {
            socket: client_sock,
            has_tty: false,
            yard_has_tty: false,
            paced: false,
        };
        let timeout_err = run_exec_collect(ch, b"").unwrap_err();
        assert_eq!(timeout_err.code, format!("errno-{}", libc::ETIMEDOUT));
        assert_eq!(
            timeout_err.message,
            "The yard did not confirm the start in time. The command may have run."
        );

        let (sup_sock, client_sock) = UnixStream::pair().unwrap();
        let (mut relay, _stdio) = ExecRelay::new(sup_sock, false, &[]).unwrap();
        relay.mark_open_failed(libc::EAGAIN);
        let _ = relay.drive(&[]);
        drop(relay);
        let ch = LauncherChannel {
            socket: client_sock,
            has_tty: false,
            yard_has_tty: false,
            paced: false,
        };
        let eagain_err = run_exec_collect(ch, b"").unwrap_err();
        assert_eq!(eagain_err.code, format!("errno-{}", libc::EAGAIN));
        assert!(
            eagain_err
                .message
                .starts_with("Could not start the command in the yard: "),
            "{eagain_err}"
        );

        let (sup_sock, client_sock) = UnixStream::pair().unwrap();
        drop(sup_sock);
        let ch = LauncherChannel {
            socket: client_sock,
            has_tty: false,
            yard_has_tty: false,
            paced: false,
        };
        let closed_before_ready = run_exec_collect(ch, b"").unwrap_err();
        assert_eq!(closed_before_ready.kind, RefusalKind::YardStopped);
        assert_eq!(
            closed_before_ready.message,
            "The yard ended before it confirmed the start. The command may have run."
        );
    }
}
