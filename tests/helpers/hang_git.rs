//! Leave one Git stopped so a test can end it, or do something first, while the rest of the tree
//! goes on.

use std::fs;
use std::io::{self, Read, Write};
use std::os::{
    fd::{AsRawFd, RawFd},
    unix::{net::UnixStream, process::CommandExt},
};
use std::process::{Child, Command};
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// So long the helper waits for the question, and once more for what comes after it. A test needs no
/// limit of its own. Many tests can run beside this one.
const LIMIT: Duration = Duration::from_secs(120);

/// Whether this process is Git asking exactly this question. With a path as the first word it is that
/// program instead.
fn asks(pid: i32, words: &[String]) -> bool {
    let Ok(cmd) = fs::read(format!("/proc/{pid}/cmdline")) else {
        return false;
    };
    let args: Vec<_> = cmd.split(|b| *b == 0).collect();
    let program = words.first().filter(|word| word.starts_with('/'));
    if args[0] != program.map_or("/usr/bin/git", |program| program).as_bytes() {
        return false;
    }
    words.iter().all(|word| args.contains(&word.as_bytes()))
}

enum Seen {
    Nothing,
    Gone,
    /// The signal, and above its eight bits the event of ptrace.
    Stopped(i32),
}

/// What happened to `pid` since the last look. `own` is the child of the test itself: the test waits
/// for its end, so it is only looked at. Collecting it here would leave the test without it. Ask
/// for ends and stops at once: the kernel also reports a traced stop to a question about ends only.
fn look(pid: i32, own: bool) -> Seen {
    let keep = if own { libc::WNOWAIT } else { 0 };
    let options = libc::WEXITED | libc::WSTOPPED | libc::WNOHANG | libc::__WALL | keep;
    // SAFETY: siginfo_t is a C structure for which zero is a valid initial value.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is live, and waitid writes only that.
    let asked = unsafe { libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, options) };
    // SAFETY: waitid fills these fields, or leaves them zero when there is nothing to say.
    let (who, status) = unsafe { (info.si_pid(), info.si_status()) };
    match (asked, who, info.si_code) {
        (0, 0, _) => Seen::Nothing,
        (0, _, libc::CLD_TRAPPED | libc::CLD_STOPPED) => Seen::Stopped(status),
        _ => Seen::Gone,
    }
}

/// The thread that follows a program. When it ends, the kernel kills everything that it still follows.
/// So nothing of a test that fails stays, also not a stopped Git.
pub struct Tracer {
    found: Receiver<i32>,
    go: Option<Sender<()>>,
    thread: Option<JoinHandle<String>>,
}

impl Tracer {
    /// Waits for the Git that asks. Nothing if the limit has passed or everything has ended before.
    pub fn found(&self) -> Option<i32> {
        self.found.recv().ok()
    }

    /// Lets the stopped Git go on.
    pub fn go(&self) {
        let _ = self.go.as_ref().unwrap().send(());
    }

    /// Whether everything that it followed has ended.
    pub fn is_finished(&self) -> bool {
        self.thread.as_ref().unwrap().is_finished()
    }

    /// Waits until everything has ended by itself.
    pub fn join(mut self) {
        self.thread.take().unwrap().join().unwrap();
    }

    /// Ends everything now, and says how far it came.
    pub fn end(mut self) -> String {
        self.go = None;
        self.thread.take().unwrap().join().unwrap()
    }
}

impl Drop for Tracer {
    fn drop(&mut self) {
        self.go = None;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Makes a call again that a signal has interrupted.
fn again(call: impl Fn() -> isize) -> isize {
    loop {
        let done = call();
        if done != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return done;
        }
    }
}

/// In the new process, before its program: waits until the tracer has it. ptrace takes one thread and
/// what that starts later, so a program that already runs could have a thread that nobody follows.
fn wait_for_the_tracer(own: RawFd, tracers: RawFd) -> io::Result<()> {
    // SAFETY: the number is open here, and both calls are allowed after a fork. Without its copy of
    // the other end, this process sees when the tracer is gone.
    let pid = unsafe {
        libc::close(tracers);
        libc::getpid().to_ne_bytes()
    };
    // SAFETY: `own` is open and `pid` is live. The call is allowed after a fork.
    let told = again(|| unsafe { libc::write(own, pid.as_ptr().cast(), pid.len()) });
    let mut byte = 0u8;
    let to = &raw mut byte;
    // SAFETY: `own` is open and `byte` has room for one byte. The call is allowed after a fork.
    if told == pid.len() as isize && again(|| unsafe { libc::read(own, to.cast(), 1) }) == 1 {
        return Ok(());
    }
    Err(io::Error::from_raw_os_error(libc::ESRCH))
}

/// Starts `command` and follows it and every process it starts. The Git that asks this one question
/// is left stopped, so that the test can end it or let it go on. Every other process goes on.
pub fn hang_git_asking(command: &mut Command, words: Vec<String>) -> (Child, Tracer) {
    hang_git_asking_impl(command, None, words)
}

/// Like [`hang_git_asking`], but ignores matches until a traced Git invocation has matched `after`.
#[allow(dead_code)]
pub fn hang_git_asking_after(
    command: &mut Command,
    after: Vec<String>,
    words: Vec<String>,
) -> (Child, Tracer) {
    hang_git_asking_impl(command, Some(after), words)
}

fn hang_git_asking_impl(
    command: &mut Command,
    after: Option<Vec<String>>,
    words: Vec<String>,
) -> (Child, Tracer) {
    let (tell, found) = channel();
    let (go, wait) = channel();
    let (mut tracer, new) = UnixStream::pair().unwrap();
    let (own, tracers) = (new.as_raw_fd(), tracer.as_raw_fd());
    // SAFETY: the function makes only calls that are allowed after a fork.
    unsafe { command.pre_exec(move || wait_for_the_tracer(own, tracers)) };
    let thread = thread::spawn(move || {
        let mut pid = [0; 4];
        tracer.read_exact(&mut pid).unwrap();
        let child = i32::from_ne_bytes(pid);
        let options = libc::PTRACE_O_EXITKILL
            | libc::PTRACE_O_TRACEFORK
            | libc::PTRACE_O_TRACEVFORK
            | libc::PTRACE_O_TRACECLONE
            | libc::PTRACE_O_TRACEEXEC;
        unsafe {
            // SAFETY: this process started `child`, and PTRACE_SEIZE takes only that pid and these options.
            assert_eq!(
                libc::ptrace(libc::PTRACE_SEIZE, child, 0, options),
                0,
                "ptrace"
            );
        }
        tracer.write_all(&[1]).unwrap();
        let mut watch = vec![child];
        let mut hung: Option<i32> = None;
        let mut seen_after = after.is_none();
        let mut asked = false;
        let (mut followed, mut last) = (1, String::from("no program"));
        let start = Instant::now();
        let mut end = start + LIMIT;
        while !watch.is_empty() && Instant::now() < end {
            match wait.try_recv() {
                Ok(()) => {
                    if let Some(pid) = hung.take() {
                        // SAFETY: `pid` is stopped under this tracer, and PTRACE_CONT takes no signal here.
                        unsafe { libc::ptrace(libc::PTRACE_CONT, pid, 0, 0) };
                    }
                }
                Err(TryRecvError::Empty) => {}
                // The test has failed or given up.
                Err(TryRecvError::Disconnected) => break,
            }
            let mut next = vec![];
            for pid in watch {
                let stopped = match look(pid, pid == child) {
                    Seen::Nothing => {
                        next.push(pid);
                        continue;
                    }
                    Seen::Gone => {
                        // Another process can get this number later.
                        hung = hung.filter(|hung| *hung != pid);
                        continue;
                    }
                    Seen::Stopped(stopped) => stopped,
                };
                let event = stopped >> 8;
                if matches!(
                    event,
                    libc::PTRACE_EVENT_FORK | libc::PTRACE_EVENT_VFORK | libc::PTRACE_EVENT_CLONE
                ) {
                    let mut grandson: libc::c_ulong = 0;
                    // SAFETY: `grandson` is live, and GETEVENTMSG writes one unsigned long there.
                    let told = unsafe {
                        libc::ptrace(libc::PTRACE_GETEVENTMSG, pid, 0, &raw mut grandson)
                    };
                    // It fails when `pid` was killed meanwhile.
                    if told == 0 {
                        next.push(grandson as i32);
                        followed += 1;
                    }
                }
                if event == libc::PTRACE_EVENT_EXEC {
                    let line = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
                    last = String::from_utf8_lossy(&line).replace('\0', " ");
                }
                if event == libc::PTRACE_EVENT_EXEC && !asked {
                    if !seen_after {
                        if let Some(first) = after.as_deref()
                            && asks(pid, first)
                        {
                            seen_after = true;
                        }
                    } else if asks(pid, &words) {
                        asked = true;
                        end = Instant::now() + LIMIT;
                        hung = Some(pid);
                        let _ = tell.send(pid);
                        next.push(pid);
                        continue;
                    }
                }
                if hung != Some(pid) {
                    // A stop without a ptrace event is a signal. GNU timeout waits for SIGCHLD,
                    // so that signal must go on. The tracer's own SIGTRAP stays swallowed.
                    // Every ptrace event, including EVENT_STOP of a new child, continues with 0.
                    let mut sig = 0;
                    if event == 0 {
                        let stop = stopped & 0xff;
                        if stop != libc::SIGTRAP {
                            sig = stop;
                        }
                    }
                    unsafe {
                        // SAFETY: `pid` is stopped under this tracer, and PTRACE_CONT takes the signal to deliver.
                        libc::ptrace(libc::PTRACE_CONT, pid, 0, sig);
                    }
                }
                next.push(pid);
            }
            watch = next;
            thread::sleep(Duration::from_millis(1));
        }
        format!(
            "after {:.1?}, {followed} processes and threads followed, {} still there, the last program: {last}",
            start.elapsed(),
            watch.len(),
        )
    });
    // Its end of the pair must live until the program runs.
    let child = command.spawn().unwrap();
    drop(new);
    let tracer = Tracer {
        found,
        go: Some(go),
        thread: Some(thread),
    };
    (child, tracer)
}
