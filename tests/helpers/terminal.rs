//! A terminal, a launcher and a supervisor for tests.
//!
//! The launcher must be a process of its own, with one thread and with the terminal as its
//! input and output. So the test program starts itself again: see [`launcher_role`].
use sandyard::{folders::ensure_private_dir, terminal::*, types::*, yards::*};
use std::{
    env,
    fs::{self, File},
    io::{self, ErrorKind, Read, Write},
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
        unix::{net::UnixStream, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

const ROLE: &str = "SANDYARD_TEST_LAUNCHER";
/// Makes the launcher come later, as `sandyard attach` does.
pub const LATER: &str = "SANDYARD_TEST_ATTACH";
/// A start can take more than 20 s on a busy machine (debug `nono` checksums and 30 s start limits).
pub const PATIENCE: Duration = Duration::from_secs(60);

/// Repeats the question until the answer is yes. It never waits for ever.
pub fn until(what: &str, mut question: impl FnMut() -> bool) {
    let end = Instant::now() + PATIENCE;
    while !question() {
        assert!(Instant::now() < end, "waited in vain: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Reads once, for at most `limit` in all.
///
/// An interruption, for example at the end of a child of another test, says nothing about the
/// other side. So this reads again for the time that is left.
pub fn read_within(mut socket: &UnixStream, limit: Duration) -> io::Result<usize> {
    let end = Instant::now() + limit;
    loop {
        let left = end.saturating_duration_since(Instant::now());
        // A time limit of zero is refused.
        socket.set_read_timeout(Some(left.max(Duration::from_millis(1))))?;
        match socket.read(&mut [0; 8]) {
            Err(e) if e.kind() == ErrorKind::Interrupted && !left.is_zero() => {}
            result => return result,
        }
    }
}

/// Closes what the test program itself got from its caller. GitHub's runner leaves files open,
/// and the starter refuses each file that it was not given.
pub fn close_others(command: &mut Command) {
    let close = || {
        // SAFETY: takes plain numbers.
        unsafe { libc::close_range(3, libc::c_uint::MAX, libc::CLOSE_RANGE_CLOEXEC as i32) };
        Ok(())
    };
    // SAFETY: the function makes only one system call.
    unsafe { command.pre_exec(close) };
}

/// Kills a process that a failed test leaves behind.
pub struct Guard(pub Child);

impl Guard {
    pub fn signal(&self, signal: i32) {
        // SAFETY: the process is ours and nobody has waited for it, so the number is still its.
        assert_eq!(unsafe { libc::kill(self.0.id() as i32, signal) }, 0);
    }
    pub fn end(&mut self) -> ExitStatus {
        let mut status = None;
        until("the process ends", || {
            status = self.0.try_wait().unwrap();
            status.is_some()
        });
        status.unwrap()
    }
    pub fn stopped(&self) -> bool {
        let stat = fs::read_to_string(format!("/proc/{}/stat", self.0.id())).unwrap();
        stat.rsplit_once(") ").unwrap().1.starts_with('T')
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A terminal window. The test is the one who sits in front of it.
pub struct Window {
    outer: File,
    inner: File,
    seen: Vec<u8>,
    columns: Option<u16>,
    /// How often a launcher has asked for the width of a letter.
    pub asked: usize,
}

/// How a launcher asks the terminal whether it reads UTF-8.
const QUESTION: &[u8] = "\x1b7\r\x1b[20C\u{e7}\x1b[6n\r\x1b[20C  \x1b8".as_bytes();

impl Window {
    pub fn new(rows: u16, cols: u16) -> Self {
        let flags = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
        // SAFETY: takes plain numbers, and each new descriptor gets one owner.
        let (outer, inner) = unsafe {
            let outer = File::from_raw_fd(libc::posix_openpt(flags));
            assert_eq!(libc::unlockpt(outer.as_raw_fd()), 0);
            let inner = libc::ioctl(outer.as_raw_fd(), libc::TIOCGPTPEER, flags);
            assert!(inner > 2);
            (outer, File::from_raw_fd(inner))
        };
        let window = Self {
            outer,
            inner,
            seen: Vec::new(),
            columns: Some(1),
            asked: 0,
        };
        window.resize(rows, cols);
        window.reads_utf8(true);
        window
    }

    /// Whether this window says that it reads UTF-8, as terminal programs do.
    pub fn reads_utf8(&self, yes: bool) {
        // SAFETY: the structure holds only numbers, and it is live during both calls.
        unsafe {
            let mut modes: libc::termios = std::mem::zeroed();
            assert_eq!(libc::tcgetattr(self.inner.as_raw_fd(), &raw mut modes), 0);
            match yes {
                true => modes.c_iflag |= libc::IUTF8,
                false => modes.c_iflag &= !libc::IUTF8,
            }
            let done = libc::tcsetattr(self.inner.as_raw_fd(), libc::TCSANOW, &raw const modes);
            assert_eq!(done, 0);
        }
    }

    /// In how many columns this window shows `ç`: one if it reads UTF-8. With none it does not answer,
    /// as a terminal that knows no questions.
    #[allow(dead_code)]
    pub fn shows_in(&mut self, columns: Option<u16>) {
        self.columns = columns;
    }

    /// What this window answers.
    pub fn answer(columns: u16) -> String {
        format!("\x1b[7;{}R", 21 + columns)
    }

    /// The path of the terminal, such as `/dev/pts/5`.
    pub fn path(&self) -> PathBuf {
        fs::read_link(format!("/proc/self/fd/{}", self.inner.as_raw_fd())).unwrap()
    }

    pub fn resize(&self, rows: u16, cols: u16) {
        let size = [rows, cols, 0, 0];
        // SAFETY: `size` is live and has the layout of `winsize`.
        let done =
            unsafe { libc::ioctl(self.outer.as_raw_fd(), libc::TIOCSWINSZ, &raw const size) };
        assert_eq!(done, 0);
    }

    /// Everything that a program can set, for example whether typed letters are shown.
    pub fn modes(&self) -> (Vec<u32>, Vec<u8>) {
        // SAFETY: the structure holds only numbers, and it is live during the call.
        let modes = unsafe {
            let mut modes: libc::termios = std::mem::zeroed();
            assert_eq!(libc::tcgetattr(self.inner.as_raw_fd(), &raw mut modes), 0);
            modes
        };
        let flags = vec![modes.c_iflag, modes.c_oflag, modes.c_cflag, modes.c_lflag];
        (flags, modes.c_cc.to_vec())
    }

    pub fn is_raw(&self) -> bool {
        self.modes().0[3] & (libc::ICANON | libc::ECHO | libc::ISIG) == 0
    }

    pub fn type_in(&mut self, text: &str) {
        self.outer.write_all(text.as_bytes()).unwrap();
    }

    /// Writes `text` within `limit` using temporary non-blocking I/O, draining output with `look`
    /// between `POLLOUT` waits, and panics if the terminal stops accepting input instead of hanging.
    #[allow(dead_code)]
    pub fn type_in_within(&mut self, text: &str, limit: Duration) {
        let fd = self.outer.as_raw_fd();
        // SAFETY: `fd` is the live outer PTY descriptor owned by `self.outer`.
        let saved = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        assert!(
            saved >= 0,
            "F_GETFL failed: {}",
            std::io::Error::last_os_error()
        );
        struct Restore(std::os::fd::RawFd, libc::c_int);
        impl Drop for Restore {
            fn drop(&mut self) {
                // SAFETY: `self.0` stays open for the lifetime of `type_in_within`.
                unsafe {
                    libc::fcntl(self.0, libc::F_SETFL, self.1);
                }
            }
        }
        // SAFETY: `fd` is live and `saved | O_NONBLOCK` is a valid flag mask.
        assert_eq!(
            unsafe { libc::fcntl(fd, libc::F_SETFL, saved | libc::O_NONBLOCK) },
            0
        );
        let _restore = Restore(fd, saved);

        let deadline = Instant::now() + limit;
        let bytes = text.as_bytes();
        let mut offset = 0;
        while offset < bytes.len() {
            while self.look(0) {}
            match self.outer.write(&bytes[offset..]) {
                Ok(n) => offset += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    assert!(
                        !rem.is_zero(),
                        "timed out writing to terminal after {offset}/{} bytes",
                        bytes.len()
                    );
                    let mut pfd = libc::pollfd {
                        fd,
                        events: libc::POLLOUT | libc::POLLIN,
                        revents: 0,
                    };
                    let ms = rem.as_millis().min(200) as libc::c_int;
                    // SAFETY: `pfd` points to one live `pollfd` for `fd`.
                    let rc = unsafe { libc::poll(&raw mut pfd, 1, ms) };
                    assert!(rc >= 0, "poll failed: {}", std::io::Error::last_os_error());
                }
                Err(e) => panic!("write to terminal failed after {offset} bytes: {e}"),
            }
        }
    }

    /// Reads up to this text and returns everything before it.
    pub fn read_to(&mut self, text: &str) -> String {
        let text = text.as_bytes();
        let end = Instant::now() + PATIENCE;
        loop {
            if let Some(at) = self.seen.windows(text.len()).position(|w| w == text) {
                let rest = self.seen.split_off(at + text.len());
                let all = std::mem::replace(&mut self.seen, rest);
                return String::from_utf8_lossy(&all[..at]).into_owned();
            }
            let shown = self.seen.escape_ascii();
            let wanted = text.escape_ascii();
            assert!(Instant::now() < end, "{wanted} did not come, only: {shown}");
            self.look(100);
        }
    }

    /// Everything that was read and not returned yet.
    pub fn shown(&self) -> String {
        String::from_utf8_lossy(&self.seen).into_owned()
    }

    /// Reads what is there, after waiting at most so many milliseconds.
    pub fn look(&mut self, patience: i32) -> bool {
        let mut file = libc::pollfd {
            fd: self.outer.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `file` is one live entry.
        let found = unsafe { libc::poll(&raw mut file, 1, patience) } == 1;
        if found {
            let mut buffer = [0; 4096];
            let n = self.outer.read(&mut buffer).unwrap();
            // Only the end is new. A look at megabytes with each read would make this window slow.
            let from = self.seen.len().saturating_sub(QUESTION.len() - 1);
            self.seen.extend(&buffer[..n]);
            let question = |w: &[u8]| w == QUESTION;
            while let Some(at) = self.seen[from..].windows(QUESTION.len()).position(question) {
                self.seen.drain(from + at..from + at + QUESTION.len());
                self.asked += 1;
                if let Some(columns) = self.columns {
                    self.type_in(&Self::answer(columns));
                }
            }
        }
        found
    }

    /// How many bytes a program in this window could read now without anybody typing.
    pub fn waiting_input(&self) -> i32 {
        let mut count = 0;
        // SAFETY: `count` is live.
        let done = unsafe { libc::ioctl(self.inner.as_raw_fd(), libc::FIONREAD, &raw mut count) };
        assert_eq!(done, 0);
        count
    }

    pub fn forget_input(&self) {
        // SAFETY: takes plain numbers.
        unsafe { libc::tcflush(self.inner.as_raw_fd(), libc::TCIFLUSH) };
    }

    /// Starts a program in this window, as a terminal program of the owner does.
    pub fn start(&self, command: &mut Command) -> Guard {
        self.connect(command);
        Guard(own_terminal(command).spawn().unwrap())
    }

    /// The same, but the input, the output or the error output (0, 1 or 2) is no terminal.
    pub fn start_without(&self, command: &mut Command, part: usize) -> Guard {
        let mut others = [None, None, None];
        others[part] = Some(Stdio::null());
        self.start_with(command, others)
    }

    /// The same, but with these in place of the input, the output and the error output. The
    /// program is still in front of this window, as the command of a shell is whose input or
    /// output goes somewhere else.
    pub fn start_with(&self, command: &mut Command, others: [Option<Stdio>; 3]) -> Guard {
        self.connect(command);
        let window = others.iter().position(Option::is_none).unwrap();
        let [input, output, errors] = others;
        if let Some(file) = input {
            command.stdin(file);
        }
        if let Some(file) = output {
            command.stdout(file);
        }
        if let Some(file) = errors {
            command.stderr(file);
        }
        Guard(terminal_of(command, window as i32).spawn().unwrap())
    }

    /// One more way into this window, as a program has that was started somewhere else and writes
    /// here.
    pub fn door(&self) -> File {
        self.inner.try_clone().unwrap()
    }

    /// The locale fits the window, unless the test has chosen one.
    fn connect(&self, command: &mut Command) {
        if !command.get_envs().any(|(name, _)| name == "LC_ALL") {
            command.env("LC_ALL", "C.UTF-8");
        }
        let file = || Stdio::from(self.inner.try_clone().unwrap());
        command.stdin(file()).stdout(file()).stderr(file());
    }
}

/// Makes the input of the program its own terminal. The starter does this in a yard.
pub fn own_terminal(command: &mut Command) -> &mut Command {
    terminal_of(command, 0)
}

/// Makes this one of the three of the program its own terminal, with the program in front of it.
fn terminal_of(command: &mut Command, fd: libc::c_int) -> &mut Command {
    let take = move || {
        // SAFETY: both calls take plain numbers.
        if unsafe { libc::setsid() < 0 || libc::ioctl(fd, libc::TIOCSCTTY, 0) < 0 } {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    };
    // SAFETY: the function makes only two system calls.
    unsafe { command.pre_exec(take) }
}

/// The folders of one run, outside any yard.
pub struct Place {
    _dir: tempfile::TempDir,
    pub base: PathBuf,
}

impl Place {
    pub fn new() -> Self {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let base = dir.path().canonicalize().unwrap();
        ensure_private_dir(&base.join("yard")).unwrap();
        Self { _dir: dir, base }
    }
    pub fn yard(&self) -> PathBuf {
        self.base.join("yard")
    }
    pub fn lock(&self) -> PathBuf {
        self.yard().join(".lock")
    }
    /// Longer than a socket address may be, as it can be for an owner with a long name.
    pub fn socket(&self) -> PathBuf {
        self.base.join("run".repeat(40)).join("socket")
    }
    pub fn session(&self, has_tty: bool) -> TerminalSession {
        create_supervisor_io(&self.socket(), RunMode::Interactive, has_tty).unwrap()
    }
    /// The same program once more, as the launcher of this run.
    pub fn launcher(&self) -> Command {
        let mut command = Command::new(env::current_exe().unwrap());
        command.env(ROLE, &self.base);
        command
    }
    /// What the launcher was told about the end.
    pub fn outcome(&self) -> SandyardResult<RunOutcome> {
        let text = fs::read(self.base.join("outcome")).unwrap();
        serde_json::from_slice(&text).unwrap()
    }
}

/// What the launcher says when the command has started.
pub const START_MESSAGE: &str = "the command starts";

/// Becomes the launcher if this program was started as one. Each test file that needs it calls
/// this before `main`, because the test library starts threads.
pub fn launcher_role() {
    let Some(base) = env::var_os(ROLE) else {
        return;
    };
    // SAFETY: takes plain numbers. Rust does the same at the start of `main`.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
    // A panic must not leave a function that C has called: that would end in a crash.
    let done = std::panic::catch_unwind(|| launch(Path::new(&base)));
    std::process::exit(if done.is_ok() { 0 } else { 1 });
}

fn launch(base: &Path) {
    let socket = base.join("run".repeat(40)).join("socket");
    let channel = match env::var_os(LATER) {
        Some(_) => open_attach_session(&socket, true),
        None => try_lock_yard(&base.join("yard")).and_then(|lock| handoff_yard_lock(&socket, lock)),
    };
    let outcome = channel
        .and_then(|channel| connect_launcher_channel(channel, || eprintln!("{START_MESSAGE}")));
    fs::write(base.join("outcome"), serde_json::to_vec(&outcome).unwrap()).unwrap();
}

/// Starts a command with the input and output of the session, without a yard.
pub fn start_command(session: &mut TerminalSession, has_tty: bool, script: &str) -> Guard {
    let (stdin, stdout, stderr) = session.child_stdio().unwrap();
    let mut command = Command::new("/bin/sh");
    command.args(["-c", script]);
    command.stdin(stdin).stdout(stdout).stderr(stderr);
    if has_tty {
        own_terminal(&mut command);
    }
    Guard(command.spawn().unwrap())
}

pub fn ended(code: i32) -> SupervisorMessage {
    SupervisorMessage::Ended {
        end: RunEnd {
            reason: EndReason::CommandExited,
            memory_cause: None,
            memory_held: None,
            memory_unwritten: None,
            exit_code: Some(code),
            signal: None,
            nono_audit: NonoAuditStatus::Intact,
            log_path: None,
            blocked_hints: Vec::new(),
        },
    }
}

/// Sends one open file, as the launcher does with the lock.
pub fn send_file(to: &UnixStream, data: &[u8], file: &File) {
    send_files(to, data, [file.as_fd()]);
}

/// Sends open files with one message.
pub fn send_files<const N: usize>(to: &UnixStream, data: &[u8], files: [BorrowedFd; N]) {
    let numbers = files.map(|file| file.as_raw_fd());
    let size = size_of_val(&numbers) as u32;
    let mut part = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    };
    let mut control = [0usize; 8];
    // SAFETY: the buffers are live and aligned, and the size is checked before the numbers go in.
    unsafe {
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_iov = &raw mut part;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = libc::CMSG_SPACE(size) as usize;
        assert!(message.msg_controllen <= size_of_val(&control));
        let head = libc::CMSG_FIRSTHDR(&raw const message);
        (*head).cmsg_level = libc::SOL_SOCKET;
        (*head).cmsg_type = libc::SCM_RIGHTS;
        (*head).cmsg_len = libc::CMSG_LEN(size) as usize;
        libc::CMSG_DATA(head)
            .cast::<[i32; N]>()
            .write_unaligned(numbers);
        let sent = libc::sendmsg(to.as_raw_fd(), &raw const message, libc::MSG_NOSIGNAL);
        assert_eq!(sent, data.len() as isize);
    }
}

pub fn pipe() -> (File, OwnedFd) {
    let (read, write) = std::io::pipe().unwrap();
    (OwnedFd::from(read).into(), write.into())
}
