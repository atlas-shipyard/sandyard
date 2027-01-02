//! The connection between the launcher and the supervisor, and the private terminal of a run.
//!
//! One connection carries everything: the lock of the yard, the input, the output, the size of
//! the terminal, and the reason for the end. Each message has one byte for its kind, four bytes
//! for its length, and its content.
//!
//! The command gets one end of a new terminal or of three pipes, and never the terminal of the
//! owner. The supervisor carries the bytes in a thread of its own ([`Pump`]), so a launcher that
//! hangs never holds up the supervisor itself.
//!
//! A delivery of the owner's commits has a [`SyncCall`] on the owner's side and a [`SyncSession`]
//! in the supervisor. Only [`SyncSession::confirm`] may give the yard the go-ahead for a delivery:
//! nothing else may call [`StarterLink::confirm_import`], because only there the owner's program is
//! looked at right before.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, ErrorKind, IsTerminal, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::sync::{Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::attach::{DetachDetector, DetachKeys, ReplayBuffer};
use crate::folders::{ensure_private_dir, optional_anchor, pinned, private};
use crate::printed::{self, Place};
use crate::run::texts::END_IS_BEING_WRITTEN;
use crate::starter::{ImportOutcome, StarterLink};
use crate::types::{
    AllowedServer, CheckedDir, DeliveryStatus, EndReason, NonoAuditStatus, ProjectIdentity,
    PublishSpec, Refusal, RefusalKind, RunEnd, RunId, RunMode, RunOutcome, SandyardResult,
    SupervisorMessage,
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
/// So long the end of a yard may stay without a word. Usually all of it is written before that.
const QUIET_END: Duration = Duration::from_secs(2);
/// How long the end of a yard waits for all launchers of `exec` together.
const LAST_WORD: Duration = Duration::from_secs(2);
/// What comes before the words of Sandyard on the owner's terminal during a run, so that what the
/// program has set does not hide or hold them back: the letters, colours and look as in
/// [`reset_text`], synchronized output and wrapping at the end of a line.
const OWN_LOOK: &str = "\x1b(B\x0f\x1b[0m\x1b[?2026l\x1b[?7h";
/// When the changed list of servers does not fit into [`Kind::Servers`].
const OLD_LIST: &str = "sandyard: the list of servers changed while this run started, and it is too \
    long to show again. The log of the run names what changed.";
/// What `exec` says after [`Kind::Cut`]. On a terminal it comes after the reset.
const OUTPUT_CUT: &str = "\nsandyard: nothing took the output of this command for 10 seconds after \
    it had ended, so any further output was dropped.\n";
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

fn unwritable_notice(why: &str) -> String {
    format!("\nsandyard: The output of the run cannot be written here. {why}\n")
}

fn dropped_on_detach_notice(bytes: usize) -> String {
    let unit = if bytes == 1 { "byte" } else { "bytes" };
    format!(
        "\r\nsandyard: {bytes} {unit} of unread input were dropped because the program had not read it.\r\n"
    )
}

/// The same when another terminal has taken over. Whether the program was reading is not known then.
fn dropped_on_takeover_notice(bytes: usize) -> String {
    let what = if bytes == 1 {
        "1 byte of unread input was".to_owned()
    } else {
        format!("{bytes} bytes of unread input were")
    };
    format!("\r\nsandyard: {what} dropped because another terminal has taken over.\r\n")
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

/// A notice of Sandyard during a run, with [`OWN_LOOK`] before it only on a terminal.
fn own_words(notice: &str, terminal: bool) -> String {
    match terminal {
        true => format!("{OWN_LOOK}{notice}"),
        false => notice.to_owned(),
    }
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
    /// From the supervisor to an `exec` launcher: nothing took the output for [`LAST_OUTPUT`]
    /// after the command had ended, so what was still in its pipes was dropped. The end follows.
    Cut,
    /// From the supervisor to a program that waits: the commit and local branch tips of the copy
    /// before the command begins (newline-separated, with `HEAD` first).
    StartCommit,
    /// From the supervisor to a program that waits: [`crate::siblings::Facts`] of the copy recorded
    /// under the yard lock before the command begins (binding copy identity even if the caller is
    /// later dropped for standing still).
    StartFacts,
    /// From the supervisor to a program that waits: [`crate::siblings::Facts`] of the copy recorded
    /// under the yard lock right after [`crate::yards::end_run`], binding the work query to that
    /// exact copy identity and state.
    StopFacts,
    /// From the supervisor right before `Ready`: `model off` already switched off the model server
    /// during the start.
    ModelOff,
    /// From the supervisor right before `Ready`: one-byte [`crate::socket_wall::SocketWall`] tag
    /// reporting the wall this start actually confirmed.
    SocketWall,
    /// From the launcher that a run belongs to: it cannot read the rest of the input. No `InputEnd`
    /// follows, because that would make the part that came before look like all of it.
    InputFailed,
    /// From the supervisor right before `Ready`: the servers that the yard reaches now, as JSON, when
    /// the list has changed since the launcher read it.
    Servers,
    /// A line from Sandyard itself, never from the command's pipes.
    TestNotice,
    /// From the launcher that a run belongs to: an output that is no terminal cannot be written, so
    /// the run is to stop.
    OutputFailed,
}

const KINDS: [Kind; 28] = [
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
    Kind::Cut,
    Kind::StartCommit,
    Kind::StartFacts,
    Kind::StopFacts,
    Kind::ModelOff,
    Kind::SocketWall,
    Kind::InputFailed,
    Kind::Servers,
    Kind::TestNotice,
    Kind::OutputFailed,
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
        | Kind::TestNotice
        | Kind::Request
        | Kind::ReplayOutput
        | Kind::ReplayErrorOutput => CHUNK,
        Kind::Lock | Kind::Taken | Kind::InputEnd | Kind::Size | Kind::Took => SIZE_BYTES,
        Kind::InputCredit => 4,
        Kind::SocketWall => 1,
        Kind::StartCommit | Kind::StartFacts | Kind::StopFacts | Kind::Servers => LONGEST_MESSAGE,
        Kind::PortOpened
        | Kind::Detach
        | Kind::Detached
        | Kind::TakenOver
        | Kind::ReplayEnd
        | Kind::Cut
        | Kind::ModelOff
        | Kind::InputFailed
        | Kind::OutputFailed => 0,
    };
    if length > limit {
        return Err(broken("The connection carried a message that is too long."));
    }
    Ok((kind, length))
}

/// A delivery report is never evidence for an offline review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncReply {
    pub status: DeliveryStatus,
    pub rewritten: bool,
}

/// What the owner is told before the first byte goes to the yard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncOffer {
    pub project_id: String,
    pub worktree_id: String,
    pub branch: String,
    pub previous_commit: String,
    pub tip_commit: String,
    pub bundle_bytes: u64,
    pub rewrite: Option<crate::sync::OfferRewrite>,
    pub secrets: Vec<String>,
}

/// What the supervisor says on the connection of one [`RunSocketRequest::Sync`]: each once, in
/// this order, with [`Self::Working`] between them. A [`SupervisorMessage::Refused`] can end it at
/// any point, and only that says that a delivery has failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "news", rename_all = "snake_case", deny_unknown_fields)]
pub enum SyncNews {
    /// The supervisor of this run has the request. It comes at once.
    Accepted { run: RunId },
    /// A sign of life. The owner sees nothing of it.
    Working,
    /// The commits are checked, and the transfer begins now.
    Offered { offer: SyncOffer },
    /// The delivery of this commit has ended.
    Ended {
        tip_commit: String,
        reply: SyncReply,
    },
}

/// Post-handoff request accepted on `RUN.sock` once the initial lock handoff has completed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum RunSocketRequest {
    Sync {
        project: ProjectIdentity,
        branch: String,
        /// For the commands in the supervisor's messages, and for nothing else.
        place: Place,
    },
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
    Sync {
        project: ProjectIdentity,
        branch: String,
        place: Place,
    },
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
        PostClientRequest::Sync { branch, .. } => crate::sync::validate_branch_name(branch),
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
        RunSocketRequest::Sync { branch, .. } => crate::sync::validate_branch_name(branch),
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
pub(crate) fn send_files(
    socket: &impl AsRawFd,
    data: &[u8],
    files: &[BorrowedFd],
) -> io::Result<()> {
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

/// Reads once from `socket` with `read`, for at most `limit` in all.
///
/// When a socket has a time limit, the kernel ends the wait with "interrupted" as soon as the process
/// was stopped or frozen for a moment, or a signal came to this thread. That can also be the end of a
/// child of another thread. It says nothing about the other side, so this waits for the rest of the
/// time. After the limit it looks once more, because the process may have stood still all that time.
/// Only when somebody has asked this program to end, see [`asked_to_end`], it stops at once, also when
/// that was just before the wait or when another thread got the signal.
pub(crate) fn read_in_time<T>(
    socket: &UnixStream,
    limit: Duration,
    mut read: impl FnMut() -> io::Result<T>,
) -> io::Result<T> {
    let end = Instant::now() + limit;
    let asked = END_ASKED.get().map(|(asked, _)| asked);
    loop {
        if asked_to_end().is_err() {
            return Err(ErrorKind::Interrupted.into());
        }
        let left = end.saturating_duration_since(Instant::now());
        let mut files = [
            watch(Some(socket), libc::POLLIN),
            watch(asked, libc::POLLIN),
        ];
        wait(&mut files, Some(left), None).map_err(|e| io::Error::other(e.message))?;
        if files[0].revents == 0 && !left.is_zero() {
            continue;
        }
        // Only for the case that there is nothing to read after all. A time limit of zero is refused.
        socket.set_read_timeout(Some(left.max(Duration::from_millis(1))))?;
        match read() {
            Err(e) if later(&e) && !left.is_zero() => {}
            Err(e) if later(&e) => return Err(ErrorKind::WouldBlock.into()),
            result => return result,
        }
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
pub(crate) fn private_terminal() -> io::Result<(File, File)> {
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

/// What a launcher sends when its own input has ended.
#[cfg(test)]
pub(crate) fn send_input_end(launcher: &UnixStream) {
    (&mut &*launcher)
        .write_all(&frame(Kind::InputEnd, &[]))
        .unwrap();
}

/// Whether anybody still has the other end of this pipe open for reading.
pub(crate) fn has_reader(pipe: &File) -> bool {
    let mut files = [watch(Some(pipe), 0)];
    wait(&mut files, Some(Duration::ZERO), None).is_ok() && files[0].revents & libc::POLLERR == 0
}

/// Waits for one of the files, for at most `limit` in all. [`wait`] also returns when a signal came
/// to this thread, for example at the end of a child of another thread. This goes on for the time
/// that is left, and after the limit it looks once more. Nothing here asks for Ctrl-C.
pub(crate) fn wait_in_time(files: &mut [libc::pollfd], limit: Duration) -> SandyardResult<()> {
    let end = Instant::now() + limit;
    loop {
        let left = end.saturating_duration_since(Instant::now());
        wait(files, Some(left), None)?;
        if left.is_zero() || files.iter().any(|f| f.revents != 0) {
            return Ok(());
        }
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
    /// As in [`create_supervisor_io`].
    has_tty: bool,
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

    /// Only for a run whose launcher brings a [`StopLine`], and before [`Self::receive_yard_lock`].
    pub(crate) fn watch_caller(&mut self, caller: Caller) {
        if let Some(pump) = &mut self.pump {
            pump.caller = Some(caller);
        }
    }

    /// Names this run for post-handoff refusal hints that print `--run ID`.
    pub(crate) fn set_run_id(&mut self, run_id: RunId) {
        if let Some(pump) = &mut self.pump {
            pump.run_id = Some(run_id);
        }
    }

    /// Tells the program that waits which commit and branch tips the copy has before the command begins.
    pub(crate) fn send_start_commit(&mut self, commit: &str) -> SandyardResult<()> {
        self.send_text(Kind::StartCommit, commit)
    }

    /// Keep the test's own stderr separate, even if it prints exactly this line.
    pub(crate) fn send_test_notice(&mut self, notice: &str) -> SandyardResult<()> {
        self.send_text(Kind::TestNotice, &format!("sandyard: {notice}\n"))
    }

    fn send_text(&mut self, kind: Kind, text: &str) -> SandyardResult<()> {
        let gone = || broken("Nothing can be sent to the launcher any more.");
        let (orders, bell) = self.orders.as_mut().ok_or_else(gone)?;
        let message = frame(kind, text.as_bytes());
        orders.send(Order::Say(message)).map_err(|_| gone())?;
        bell.write_all(b".").map_err(failed("wake the thread"))
    }

    /// Tells the program that waits the copy's [`crate::siblings::Facts`] recorded under the yard
    /// lock before the command begins.
    pub(crate) fn send_start_facts(
        &mut self,
        facts: &crate::siblings::Facts,
    ) -> SandyardResult<()> {
        let gone = || broken("Nothing can be sent to the launcher any more.");
        let bytes = serde_json::to_vec(facts)
            .map_err(|_| broken("Could not encode start facts for the launcher."))?;
        let (orders, bell) = self.orders.as_mut().ok_or_else(gone)?;
        let message = frame(Kind::StartFacts, &bytes);
        orders.send(Order::Say(message)).map_err(|_| gone())?;
        bell.write_all(b".").map_err(failed("wake the thread"))
    }

    /// Tells the program that waits the copy's [`crate::siblings::Facts`] recorded under the yard
    /// lock at the moment the run ended, so later work queries detect any copy swap or mutation.
    pub(crate) fn send_stop_facts(&mut self, facts: &crate::siblings::Facts) -> SandyardResult<()> {
        let gone = || broken("Nothing can be sent to the launcher any more.");
        let bytes = serde_json::to_vec(facts)
            .map_err(|_| broken("Could not encode stop facts for the launcher."))?;
        let (orders, bell) = self.orders.as_mut().ok_or_else(gone)?;
        let message = frame(Kind::StopFacts, &bytes);
        orders.send(Order::Say(message)).map_err(|_| gone())?;
        bell.write_all(b".").map_err(failed("wake the thread"))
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

    /// From here on this session ends the yard of an interactive run as soon as its launcher is
    /// gone, also while the supervisor waits, for example for the disk. The supervisor still does the
    /// rest of the end. A run that goes on without its terminal is left alone.
    pub(crate) fn end_with_terminal(&mut self, end: YardEnd) -> SandyardResult<()> {
        let gone = || broken("The session can no longer watch the terminal.");
        let (orders, bell) = self.orders.as_mut().ok_or_else(gone)?;
        let order = Order::EndWithTerminal(end);
        orders.send(order).map_err(|_| gone())?;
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

    /// [`Self::close_door`] for the thread that ends the yard while this one waits.
    ///
    /// Drop it before this session, whose thread goes on as long as somebody can give it orders.
    pub(crate) fn door_closer(&self) -> SandyardResult<impl FnOnce() + Send + use<>> {
        let gone = || broken("The session has no door any more.");
        let (orders, bell) = self.orders.as_ref().ok_or_else(gone)?;
        let (orders, mut bell) = (
            orders.clone(),
            bell.try_clone().map_err(failed("copy a pipe"))?,
        );
        Ok(move || {
            if orders.send(Order::CloseDoor(channel().0)).is_ok() {
                let _ = bell.write_all(b".");
            }
        })
    }

    /// Non-blockingly pops the next validated post-handoff request accepted on `RUN.sock`.
    pub fn try_recv_request(&mut self) -> Option<AcceptedRunRequest> {
        let mut scratch = [0u8; 64];
        while let Ok(1..) = self.requests_wake.read(&mut scratch) {}
        self.requests_rx
            .try_iter()
            .find(|accepted| match accepted.request {
                RunSocketRequest::Publish { .. } | RunSocketRequest::Unpublish { .. } => {
                    still_waits(&accepted.stream)
                }
                _ => true,
            })
    }

    /// Records an attach or detach lifecycle event for the supervisor's audit log.
    pub fn record_session_event(&self, event: SessionEvent) {
        let _ = self.session_events_tx.send(event);
    }

    /// Non-blockingly drains any attach/detach session lifecycle events.
    pub fn drain_session_events(&mut self) -> Vec<SessionEvent> {
        self.session_events_rx.try_iter().collect()
    }

    /// Only after the wall has ended. If the last message does not follow soon, the owner hears that
    /// only the end is missing. The thread says it, because the supervisor may be waiting for a disk.
    /// The socket entry goes now, so whoever finds none knows the same, see [`yard_has_stopped`].
    pub(crate) fn tell_stopped(&mut self) {
        if let Some((orders, bell)) = &mut self.orders
            && orders.send(Order::Stopped).is_ok()
        {
            let _ = bell.write_all(b".");
        }
        self.unlink_socket();
    }

    /// Nothing here removes the socket entry any more. The cleanup after the service does, when
    /// systemd has ended everything in it.
    pub(crate) fn leave_socket(&mut self) {
        self.socket_place = None;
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
        self.receive_locks(lock_path, None).map(|(lock, _)| lock)
    }

    /// The same for a test, whose launcher also brings the lock of the agent's yard at `agents`. A
    /// launcher that does not bring it does not count.
    pub(crate) fn receive_locks(
        &mut self,
        lock_path: &Path,
        agents: Option<&Path>,
    ) -> SandyardResult<(YardLock, Option<YardLock>)> {
        let (Some(door), Some(mut pump)) = (self.door.take(), self.pump.take()) else {
            return Err(broken("The launcher has already been here."));
        };
        let end = Instant::now() + LOCK_TIME;
        let mut last = broken("The launcher did not come.");
        let (launcher, size, locks, line) = loop {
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
            match welcome(&launcher, lock_path, agents, self.mode) {
                Ok((size, locks, line)) => break (launcher, size, locks, line),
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
        if let Some([stop, lost]) = line {
            pump.line = Some(stop);
            pump.report_lost_input = Some(lost);
        }
        pump.door = Some(door);
        let thread = thread::Builder::new().spawn(move || pump.run());
        self.thread = Some(thread.map_err(failed("make a thread for the input and the output"))?);
        Ok(locks)
    }

    /// Returns the `(stdin, stdout, stderr)` descriptors to attach to the child process
    /// (inner end of a private PTY for interactive runs, or ordinary pipes when non-TTY).
    pub fn child_stdio(&mut self) -> SandyardResult<(OwnedFd, OwnedFd, OwnedFd)> {
        self.child
            .take()
            .ok_or_else(|| broken("The command already has its input and output."))
    }

    /// Waits until the launcher has taken the rest of the output, but not longer than
    /// [`rest_until`] says. Then it lets go of the launcher, and [`Self::lost`] says so.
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
        self.send_with_notice(msg, "", None)
    }

    /// The launcher sees the notice on stderr after Ready and before any buffered command output.
    /// The state precedes `Ready` so the launcher's start message reports what this start really
    /// confirmed rather than deciding again.
    pub(crate) fn send_ready(&mut self, notice: &str, state: &ReadyState) -> SandyardResult<()> {
        self.send_with_notice(&SupervisorMessage::Ready, notice, Some(state))
    }

    fn send_with_notice(
        &mut self,
        msg: &SupervisorMessage,
        notice: &str,
        state: Option<&ReadyState>,
    ) -> SandyardResult<()> {
        let mut all = Vec::new();
        let mut list_is_old = false;
        if let Some(state) = state {
            if state.model_turned_off {
                all.extend(frame(Kind::ModelOff, &[]));
            }
            all.extend(frame(Kind::SocketWall, &[state.sockets.encode()]));
            if let Some(servers) = &state.servers {
                let list = serde_json::to_vec(servers).map_err(|e| broken(e.to_string()))?;
                list_is_old = list.len() > LONGEST_MESSAGE;
                if !list_is_old {
                    all.extend(frame(Kind::Servers, &list));
                }
            }
        }
        write_supervisor_message(&mut all, msg)?;
        if list_is_old {
            // The owner's terminal is raw then, and goes only down at the end of a line.
            let newline = if self.has_tty { "\r\n" } else { "\n" };
            let line = format!("{OLD_LIST}{newline}");
            all.extend(frame(Kind::ErrorOutput, line.as_bytes()));
        }
        for chunk in notice.as_bytes().chunks(CHUNK) {
            all.extend(frame(Kind::ErrorOutput, chunk));
        }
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

    /// What a run that goes on alone has lost since the last look.
    pub fn lost(&mut self) -> SandyardResult<Lost> {
        let mut files = [watch(Some(&self.gone), libc::POLLIN)];
        wait(&mut files, Some(Duration::ZERO), None)?;
        // Without a mark, the closed pipe is only at its end.
        if files[0].revents & libc::POLLIN == 0 {
            return Ok(Lost::default());
        }
        let mut marks = [0; 2];
        let marks = match self.gone.read(&mut marks) {
            Ok(size) => &marks[..size],
            Err(_) => &[],
        };
        Ok(Lost {
            output: marks.contains(&OUTPUT_LOST),
            input: marks.contains(&INPUT_LOST),
        })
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

/// See [`TerminalSession::lost`]. Each one is told once.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Lost {
    /// The launcher was let go because it did not take the output: for [`LET_GO_SECS`] during the
    /// run, or in time at its end.
    pub output: bool,
    /// The launcher went before it had sent the end of the input, and the command still read it. The
    /// command sees an ordinary end after the part that has come.
    pub input: bool,
}

/// The marks for [`Lost`] in the pipe to the supervisor.
const OUTPUT_LOST: u8 = b'o';
const INPUT_LOST: u8 = b'i';

/// [`END_IS_BEING_WRITTEN`] as a part of the error output of the command.
fn being_written(yard_has_tty: bool) -> String {
    // The command may have ended in the middle of a control sequence, and the filter of the launcher
    // would take the line for the rest of it. This start ends every sequence, and no filter shows it.
    let text = format!("\x1b\\{END_IS_BEING_WRITTEN}");
    match yard_has_tty {
        // The owner's terminal is raw then, and goes only down at the end of a line.
        true => text.replace('\n', "\r\n"),
        false => text,
    }
}

/// Whether the wall of a run that was there has ended, for a program that has lost its connection.
/// No answer means no.
pub(crate) fn yard_has_stopped(socket_path: &Path) -> bool {
    let entry = socket_path.symlink_metadata();
    entry.is_err_and(|e| e.kind() == ErrorKind::NotFound)
}

/// Whether the run of this socket lets nobody in any more, for a program that has lost its
/// connection. A run that ends closes its door before its wall, see [`yard_has_stopped`]. Any other
/// failure to reach it means no.
pub(crate) fn door_is_closed(socket_path: &Path) -> bool {
    connect_existing_run_socket(socket_path)
        .is_err_and(|refusal| refusal.kind == RefusalKind::YardStopped)
}

/// What the launcher sends first: the size of its terminal, its locks and its [`StopLine`].
type Welcomed = (Vec<u8>, (YardLock, Option<YardLock>), Option<[File; 2]>);

/// Checks that this is the launcher of this run.
fn welcome(
    launcher: &UnixStream,
    lock_path: &Path,
    agents: Option<&Path>,
    mode: RunMode,
) -> SandyardResult<Welcomed> {
    crate::control::check_peer_owner(launcher)?;
    let mut data = [0; HEADER + SIZE_BYTES];
    let (length, lock, line, other) = read_in_time(launcher, INTRODUCTION, || match mode {
        RunMode::Interactive | RunMode::Unattended => {
            receive_files(launcher, &mut data).map(|(length, [lock])| (length, lock, None, None))
        }
        RunMode::WaitedFor => {
            receive_files(launcher, &mut data).map(|(length, [lock, stop, lost])| {
                (length, lock, Some([stop, lost].map(File::from)), None)
            })
        }
        RunMode::Test => {
            receive_files(launcher, &mut data).map(|(length, [lock, stop, lost, other])| {
                (
                    length,
                    lock,
                    Some([stop, lost].map(File::from)),
                    Some(other),
                )
            })
        }
    })
    .map_err(failed("receive the lock"))?;
    let first = Incoming(data[..length].to_vec()).next()?;
    let Some((Kind::Lock, size)) = first else {
        return Err(broken("The launcher did not begin with the lock."));
    };
    let lock = YardLock::from_received_fd(lock, lock_path.to_owned())?;
    let other = match (other, agents) {
        (None, None) => None,
        (Some(other), Some(place)) => Some(YardLock::from_received_fd(other, place.to_owned())?),
        _ => return Err(broken("The launcher did not bring the locks of this run.")),
    };
    Ok((size, (lock, other), line))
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
        has_tty,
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
        run_id: None,
        detached_mode: mode.goes_on_alone(),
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
        end_yard: None,
        line: None,
        report_lost_input: None,
        caller: None,
        told_to_stop: false,
        command_may_run: false,
        incoming: Incoming::default(),
        to_launcher: Vec::new(),
        to_launcher_rem: 0,
        // Nobody has said that a test has an input, so it reads the end of one at once.
        input: (mode != RunMode::Test).then_some(input),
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
        speak_at: None,
        end: None,
        patience: mode
            .goes_on_alone()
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
    /// Goes to the launcher at once, also before `Ready`.
    Say(Vec<u8>),
    Ready(Vec<u8>),
    /// The yard has ended, and nothing follows its output. The time is when its end began. The
    /// answer comes when all of the output is taken or dropped.
    Rest(Instant, Sender<()>),
    Last(Vec<u8>),
    EnableRequests,
    CloseDoor(Sender<()>),
    /// The wall has ended, and the last message may take a while.
    Stopped,
    SetReplay(Box<dyn ReplayTap>, Sender<SandyardResult<()>>),
    /// The yard ends with the terminal of an interactive run, or when the program that waits for it
    /// says stop.
    EndWithTerminal(YardEnd),
}

/// Ends the yard at once, without the thread of the supervisor.
pub(crate) struct YardEnd(pub(crate) Box<dyn FnOnce(EndedBy) + Send>);

/// Why the thread of the terminal ends the yard.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum EndedBy {
    /// The terminal is gone, or the program that waits for the run says stop.
    Launcher,
    /// The rest of the input is lost, and the command still reads, or an output cannot be written.
    BrokenInput,
}

impl std::fmt::Debug for YardEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("YardEnd")
    }
}

/// What the supervisor does for the program that waits for its run. Both may be called while the
/// supervisor itself waits for a disk, so neither may do so.
pub(crate) struct Caller {
    /// Gives the order to stop as long as the command cannot run yet. After that [`YardEnd`] does.
    pub(crate) stop: Box<dyn FnOnce() + Send>,
    /// The program is dead and has not said stop.
    pub(crate) gone: Box<dyn FnOnce() + Send>,
}

impl std::fmt::Debug for Caller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Caller")
    }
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
    Ready(Box<PostClientRequest>),
}

/// Carries the bytes between the launcher and the command. The bytes are raw: whoever shows them
/// to the owner filters them first with an [`OutputFilter`] of its own (see [`TerminalSession`]). It never waits for one side while
/// the other one has something to do, and it keeps only a little of what one side sends when the
/// other does not read.
#[derive(Debug)]
struct Pump {
    mode: RunMode,
    run_id: Option<RunId>,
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
    /// Ends the yard when `here` closes with the terminal of an interactive run, or when the program
    /// that waits for the run says stop.
    end_yard: Option<YardEnd>,
    /// From the program that waits for the run. One letter says stop, and the end of the pipe without
    /// a letter says that this program is dead. It is not a part of the connection with the input and
    /// the output, because nobody reads that one while the command does not read its input, and a
    /// signal can come in the middle of a message. `None` after either.
    line: Option<File>,
    /// A separate pipe back to the waiter. The stop pipe has only one writer.
    report_lost_input: Option<File>,
    caller: Option<Caller>,
    told_to_stop: bool,
    /// From here on only `end_yard` may give the order to stop, and none is needed after the end.
    command_may_run: bool,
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
    /// After the wall has ended: when the owner hears that only the end is missing.
    speak_at: Option<Instant>,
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
                .chain(self.quiet_left())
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

    /// How long the end may still stay without a word. `None` when nothing has to be said, and when
    /// output still waits for the launcher, because that comes first.
    fn quiet_left(&self) -> Option<Duration> {
        self.speak_at
            .filter(|_| self.ready && !self.over && self.to_launcher.is_empty())
            .map(|at| at.saturating_duration_since(Instant::now()))
    }

    /// Goes on as if the launcher were gone, and leaves a mark for the log in unattended mode.
    fn let_go(&mut self) {
        if self.mode.goes_on_alone() {
            if self.mode == RunMode::WaitedFor
                && self.line.is_some()
                && self.end_yard.is_some()
                && self.end.is_none()
                && !self.input_ended
            {
                if let Some(mut here) = self.here.take() {
                    let _ = here.write_all(&[OUTPUT_LOST]);
                }
                // The waiter is alive but has not sent EOF. Warn it before closing the full
                // output connection, and stop an open reader before it can see a false EOF. So the
                // command gets no end after a part here, and nothing is said about a cut-off input.
                if let Some(mut lost) = self.report_lost_input.take() {
                    let _ = lost.write_all(b"i");
                }
                self.input_failed();
            } else {
                self.go_on_alone(true);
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
                Ok(Order::Say(message)) => self.say(&message),
                Ok(Order::Ready(message)) => {
                    self.say(&message);
                    self.begin();
                    if self.mode != RunMode::Test {
                        let initial = INPUT_WINDOW.saturating_sub(self.to_command.len());
                        self.send_input_credit(initial);
                    }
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
                Ok(Order::Stopped) => {
                    // The launcher may go now, and that is no reason for the end any more.
                    self.end_yard = None;
                    self.speak_at = Some(Instant::now() + QUIET_END);
                }
                Ok(Order::EndWithTerminal(end)) => {
                    self.end_yard = Some(end);
                    self.command_may_run = true;
                    // The launcher may have gone before this order came.
                    if self.told_to_stop || self.launcher.is_none() && !self.detached_mode {
                        self.end_with_terminal(EndedBy::Launcher);
                    }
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
        loop {
            self.accept_post_clients();
            if self.pending_clients.is_empty() {
                break;
            }
            for client in self.pending_clients.drain(..) {
                let refusal =
                    Refusal::new(RefusalKind::YardStopped, "The yard is no longer running.");
                write_refusal_best_effort(&client.stream.into(), refusal);
            }
        }
        self.door = None;
    }

    /// Lets in as many as there is room for. The others wait in the queue of the kernel until the
    /// next turn, so nobody is sent away before this side has read what they have sent.
    fn accept_post_clients(&mut self) {
        let Some(door) = &self.door else {
            return;
        };
        while self.pending_clients.len() < MAX_PENDING_POST_CLIENTS {
            match door.accept() {
                Ok((stream, _)) => {
                    if crate::control::check_peer_owner(&stream).is_err() {
                        continue;
                    }
                    if stream.set_nonblocking(true).is_err() {
                        continue;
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
                    self.dispatch_post_request(client.stream, *request);
                }
            }
        }
    }

    fn dispatch_post_request(&mut self, stream: UnixStream, request: PostClientRequest) {
        // `Ready` can come a moment after the requests are allowed, and it goes to whoever is the
        // launcher then. A viewer has had one already, and a second one would make it take its
        // terminal again and lose the modes to give back.
        let early = !self.ready && matches!(request, PostClientRequest::Attach { .. });
        // Whatever it is, also a kind of request that comes later.
        if self.mode == RunMode::Test {
            let refusal = crate::test::always_closed(self.run_id.as_ref());
            write_refusal_best_effort(&stream.into(), refusal);
            return;
        }
        if !self.requests_enabled || early || self.over || self.rest.is_some() {
            let refusal = Refusal::new(
                RefusalKind::YardStopped,
                "The yard is just starting or stopping.",
            )
            .with_hint(crate::yards::AGAIN_SOON);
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
                // It would lose the output and the end to the new viewer.
                if self.line.is_some() {
                    let hint = match &self.run_id {
                        Some(run) => format!(
                            "To look on: {}\nTo end the run: {}",
                            printed::log_follow_run(run),
                            printed::stop_run(run)
                        ),
                        None => "To look on: sandyard log --follow --run ID\n\
                                 To end the run: sandyard stop --run ID"
                            .into(),
                    };
                    let refusal = Refusal::with_code(
                        RefusalKind::YardRunning,
                        "waited-for",
                        "A program waits for the end of this run, and `attach` would take its place.",
                    )
                    .with_hint(hint);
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
            PostClientRequest::Sync {
                project,
                branch,
                place,
            } => RunSocketRequest::Sync {
                project,
                branch,
                place,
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
            Vec::with_capacity(7 + self.pending_clients.len() + self.closing_clients.len());
        files.extend([
            watch(self.orders.as_ref().map(|(_, bell)| bell), libc::POLLIN),
            watch(self.launcher.as_ref(), talk),
            watch(input, libc::POLLOUT),
            watch(output(0), libc::POLLIN),
            watch(output(1), libc::POLLIN),
            watch(self.door.as_ref(), libc::POLLIN),
            watch(self.line.as_ref(), libc::POLLIN),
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
        let line_ready = files[6].revents != 0;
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
        let no_room = door_ready && self.pending_clients.len() >= MAX_PENDING_POST_CLIENTS;
        if line_ready {
            self.hear_the_caller();
        }
        if door_ready {
            self.accept_post_clients();
        }
        // The old stream is still open while the new one gets its number, so the two differ.
        let heard = self.launcher.as_ref().map(AsRawFd::as_raw_fd);
        if post_ready {
            self.poll_post_clients();
        }
        // Somebody waits at the door, and all who were let in have still not sent their request.
        // The one who had the most time for it goes, and the next turn has a place.
        if no_room && self.pending_clients.len() >= MAX_PENDING_POST_CLIENTS {
            self.pending_clients.remove(0);
        }
        // What `poll` said about a launcher does not count for the one that has just replaced it.
        let launcher = match self.launcher.as_ref().map(AsRawFd::as_raw_fd) == heard {
            true => launcher,
            false => 0,
        };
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
        if outputs == [0, 0] && self.quiet_left().is_some_and(|left| left.is_zero()) {
            self.speak_at = None;
            if self.mode == RunMode::Test {
                self.say(&frame(Kind::TestNotice, END_IS_BEING_WRITTEN.as_bytes()));
            } else {
                // Ordinary error output, so a launcher of an older version shows it too.
                let text = being_written(self.held.is_some());
                self.say(&frame(Kind::ErrorOutput, text.as_bytes()));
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
        if self.mode == RunMode::Test {
            return;
        }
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
                    } else if self.mode != RunMode::Test {
                        self.credit_input(bytes.len());
                    }
                }
                Ok(Some((Kind::InputEnd, _))) => self.input_ended = true,
                Ok(Some((Kind::InputFailed, _))) => self.input_failed(),
                Ok(Some((Kind::OutputFailed, _))) => self.end_with_terminal(EndedBy::BrokenInput),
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
                // Once the yard has ended, nothing goes on that this launcher could leave. It gets
                // the last message, and shows none of the output before it.
                Ok(Some((Kind::Detach, _))) if self.end.is_some() => (),
                // Nobody can leave a test alone.
                Ok(Some((Kind::Detach, _))) if self.mode == RunMode::Test => return false,
                Ok(Some((Kind::Detach, _))) => {
                    self.detach_current();
                    return true;
                }
                _ => return false,
            }
        }
    }

    /// A letter counts also when the end of the pipe came right behind it, because a pipe gives both
    /// in this order.
    fn hear_the_caller(&mut self) {
        let Some(line) = &mut self.line else { return };
        match line.read(&mut [0]) {
            Err(e) if later(&e) => (),
            Ok(1..) => {
                self.line = None;
                self.stop_for_the_caller();
            }
            // Nobody would hear how a test ends.
            Ok(0) | Err(_) if self.mode == RunMode::Test => {
                self.line = None;
                self.stop_for_the_caller();
            }
            Ok(0) | Err(_) => {
                self.line = None;
                if let Some(caller) = self.caller.take() {
                    (caller.gone)();
                }
            }
        }
    }

    fn stop_for_the_caller(&mut self) {
        self.told_to_stop = true;
        match self.command_may_run {
            true => self.end_with_terminal(EndedBy::Launcher),
            false => {
                if let Some(caller) = self.caller.take() {
                    (caller.stop)();
                }
            }
        }
    }

    /// The supervisor may be waiting for the disk, and the yard must not work on until then.
    fn end_with_terminal(&mut self, by: EndedBy) {
        if let Some(YardEnd(end)) = self.end_yard.take() {
            end(by);
            self.shut_door();
        }
    }

    /// Whoever still reads would wait for a rest that never comes, so the yard ends. A command that has
    /// closed its input needs none of it and goes on. Only the current launcher is heard here: once
    /// another terminal has taken over, nobody reads the old connection any more.
    fn input_failed(&mut self) {
        if self.input.as_ref().is_some_and(has_reader) {
            self.end_with_terminal(EndedBy::BrokenInput);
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
            // The input stays open. An end that nobody has sent could let the command finish with a
            // part of it before the order to stop reaches it.
            match self.mode {
                RunMode::Test => self.stop_for_the_caller(),
                _ => self.end_with_terminal(EndedBy::Launcher),
            }
        } else if self.mode.goes_on_alone() {
            self.go_on_alone(false);
        }
    }

    /// Nobody sends the rest of the input any more, so a command without a terminal gets its end now.
    /// The marks for [`Lost`] go out before that, because the command can end at once.
    fn go_on_alone(&mut self, output_is_lost: bool) {
        let input_is_lost = self.held.is_none()
            && !self.input_ended
            && self.end.is_none()
            && self.input.as_ref().is_some_and(has_reader);
        let mut marks = Vec::new();
        marks.extend(input_is_lost.then_some(INPUT_LOST));
        marks.extend(output_is_lost.then_some(OUTPUT_LOST));
        if let Some(mut here) = self.here.take() {
            let _ = here.write_all(&marks);
        }
        if self.held.is_none() {
            self.input_ended = true;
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
                return PostClientStep::Ready(Box::new(req));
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
    /// After the end of the command: [`LAST_OUTPUT`] from the last bytes that the launcher took.
    /// Once the code is in `to_client`, there is none.
    finish_deadline: Option<Instant>,
    /// The last frame is in `to_client`.
    sent_last: bool,
    /// How much more each output may give, by [`output_index`]. Once the command has ended, all
    /// that it wrote is within [`PIPE_MOST`]; what comes after that is from a program it left.
    may_read: [usize; 2],
    /// [`LAST_OUTPUT`], or a shorter time in a test.
    patience: Duration,
}

/// The place of an output of `exec` in [`ExecRelay::may_read`].
fn output_index(kind: Kind) -> usize {
    usize::from(kind == Kind::ErrorOutput)
}

/// Whether bytes wait in `file`, without taking any of them.
fn has_bytes(file: &File) -> bool {
    let mut files = [watch(Some(file), libc::POLLIN)];
    wait(&mut files, Some(Duration::ZERO), None).is_ok() && files[0].revents & libc::POLLIN != 0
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
                may_read: [usize::MAX; 2],
                patience: LAST_OUTPUT,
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
        // A start that was not confirmed in time may still run its command, see
        // [`Self::into_input`].
        if self.has_tty {
            self.input = None;
        }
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
        self.finish_deadline = Some(Instant::now() + self.patience);
        self.may_read = [PIPE_MOST; 2];
    }

    /// The starter has said the exit code of this command.
    pub(crate) fn has_exited(&self) -> bool {
        self.exit_code.is_some()
    }

    /// The `exec` that asked for this command has gone, for example by Ctrl-C or a closed
    /// terminal, while the command still runs. Nobody can read its output or its code any more.
    pub(crate) fn owner_left(&self) -> bool {
        self.client.is_none() && self.exit_code.is_none() && !self.sent_last
    }

    /// The writing end of the input of a command that has not got all of it, also when its start
    /// failed or was not confirmed. Closing it would look like the end of the input, and the command
    /// could finish with a part of it. So it stays open until the command is gone. `None` after a real
    /// end, after the end of the command, and with a terminal, whose end is a hang-up.
    pub(crate) fn into_input(self) -> Option<File> {
        self.input.filter(|_| !self.has_tty)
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
                // Once nothing more may come, the read gives 0 and the output is closed.
                let may = &mut self.may_read[output_index(*kind)];
                let most = buffer.len().min(*may);
                match file.read(&mut buffer[..most]) {
                    Ok(0) => {
                        self.outputs.remove(i);
                    }
                    Err(e) if !later(&e) => {
                        self.outputs.remove(i);
                    }
                    Err(_) => (),
                    Ok(n) => {
                        *may -= n;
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

            if client_ev & libc::POLLOUT != 0 && !self.to_client.is_empty() {
                self.send();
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
        // owner has taken nothing for so long and nothing more waits in an output, all that the
        // command itself wrote has arrived here. When something still waits there and has no room
        // here, read it once more up to `may_read` before closing the outputs; only what still
        // waits beyond that limit is dropped, with a word about that.
        if !self.sent_last && self.exit_code.is_some() {
            // What came in just now may still go out at once.
            self.send();
            if self.client.is_none() {
                self.outputs.clear();
            } else if self.finish_deadline.is_some_and(|d| Instant::now() >= d) {
                if !self.outputs.iter().any(|(_, file)| has_bytes(file)) {
                    self.outputs.clear();
                } else if !self.to_client.is_empty() {
                    self.drain_outputs(&mut buffer);
                }
            }
        }

        if let Some(code) = self.exit_code
            && self.outputs.is_empty()
            && !self.sent_last
        {
            let end = RunEnd {
                reason: EndReason::CommandExited,
                memory_cause: None,
                memory_held: None,
                memory_unwritten: None,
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
            // What is left is little, and it waits for the reader as long as its launcher is
            // there. Only the end of the yard sets a limit again.
            self.sent_last = true;
            self.finish_deadline = None;
        }

        if !self.to_client.is_empty() {
            self.send();
        }

        if self.sent_last && self.finish_deadline.is_some_and(|d| Instant::now() >= d) {
            self.drop_client();
            self.outputs.clear();
        }

        (self.sent_last && (self.to_client.is_empty() || self.client.is_none()))
            || (self.exit_code.is_some() && self.client.is_none() && self.outputs.is_empty())
    }

    /// Reads what still waits in the pipes, up to [`ExecRelay::may_read`] for each output, before
    /// closing them. Stays silent only when every output is read to its end; if an output still
    /// has a writer or bytes past the limit, tells the launcher that output was cut.
    fn drain_outputs(&mut self, buffer: &mut [u8]) {
        let mut cut = false;
        for (kind, file) in &mut self.outputs {
            let may = &mut self.may_read[output_index(*kind)];
            let ended = loop {
                let most = buffer.len().min(*may);
                if most == 0 {
                    break match file.read(&mut [0]) {
                        Ok(0) => true,
                        Err(e) if !later(&e) => true,
                        _ => false,
                    };
                }
                match file.read(&mut buffer[..most]) {
                    Ok(0) => break true,
                    Ok(n) => {
                        *may -= n;
                        if self.client.is_some() {
                            self.to_client.extend(frame(*kind, &buffer[..n]));
                        }
                    }
                    Err(e) if !later(&e) => break true,
                    Err(_) => break false,
                }
            };
            if !ended {
                cut = true;
            }
        }
        if cut && self.client.is_some() {
            self.to_client.extend(frame(Kind::Cut, &[]));
        }
        self.outputs.clear();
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
                Ok(Some((Kind::Took, _))) => self.progress(),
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

    /// Writes what the launcher takes without waiting. Each piece that it takes after the end of
    /// the command gives it the whole time again. So does each [`Kind::Took`]: a socket says
    /// that it has room again only once it is three quarters empty.
    fn send(&mut self) {
        let Some(client) = &self.client else {
            return;
        };
        let before = self.to_client.len();
        if pass_on(client, &mut self.to_client).is_err() {
            self.drop_client();
        } else if self.to_client.len() < before {
            self.progress();
        }
    }

    /// The launcher has taken output: it wrote some, or said that somebody took it.
    fn progress(&mut self) {
        if let Some(deadline) = &mut self.finish_deadline {
            *deadline = Instant::now() + self.patience;
        }
    }

    fn drop_client(&mut self) {
        self.client = None;
        self.to_client.clear();
        // A command whose launcher is gone is stopped, see [`Self::owner_left`]. Until then its input
        // stays open, see [`Self::into_input`].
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
    hand_over(socket_path, &[&yard_lock], &[])
}

fn hand_over(
    socket_path: &Path,
    locks: &[&YardLock],
    pipes: &[BorrowedFd],
) -> SandyardResult<LauncherChannel> {
    let no_answer = "reach the supervisor of the yard";
    let socket = meet(socket_path).map_err(failed(no_answer))?;
    check_owner(&socket)?;
    let first = frame(Kind::Lock, &size_of_terminal(&io::stdout()));
    let mut files = vec![locks[0].as_fd()];
    files.extend_from_slice(pipes);
    files.extend(locks[1..].iter().map(AsFd::as_fd));
    send_files(&socket, &first, &files).map_err(failed("hand over the lock"))?;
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

/// The writing end of the pipe of the [`StopLine`], or -1. For the signal handler, which can reach
/// nothing else.
static STOP_LINE: AtomicI32 = AtomicI32::new(-1);

static STOP_ASKED: AtomicBool = AtomicBool::new(false);
/// How many times somebody has asked, so that a later wait can tell a new request from the one that
/// stopped the run.
static STOP_TIMES: AtomicU64 = AtomicU64::new(0);

/// While this value lives, Ctrl-C, `SIGQUIT`, `SIGTERM` and `SIGHUP` do not end this program. The
/// handler itself writes one letter for the supervisor into a pipe, so the order is out before
/// anything else can happen to this program, also a `SIGKILL`. Without a letter, the end of the pipe
/// tells the supervisor that this program is dead. So nobody else may ever hold the writing end:
/// programs that start later do not inherit it.
#[derive(Debug)]
pub struct StopLine {
    for_pump: Option<(io::PipeReader, io::PipeWriter)>,
    _say: io::PipeWriter,
    lost: io::PipeReader,
    old_actions: Vec<(libc::c_int, libc::sigaction)>,
}

impl StopLine {
    pub fn open() -> SandyardResult<Self> {
        let setup = failed("prepare for the order to stop");
        let (hear, say) = io::pipe().map_err(&setup)?;
        let (lost, warn) = io::pipe().map_err(&setup)?;
        // Neither the signal handler nor the check for a warning may wait.
        for fd in [say.as_fd(), lost.as_fd()] {
            // SAFETY: a new open pipe, and F_SETFL takes a plain number.
            check(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) })
                .map_err(&setup)?;
        }
        STOP_LINE.store(say.as_raw_fd(), Ordering::SeqCst);
        let mut line = Self {
            for_pump: Some((hear, warn)),
            _say: say,
            lost,
            old_actions: Vec::new(),
        };
        for signal in [libc::SIGINT, libc::SIGQUIT, libc::SIGTERM, libc::SIGHUP] {
            // SAFETY: the structures hold only numbers, for which zero is a valid value, and live
            // during the calls. The handler uses only what is made for handlers.
            unsafe {
                let mut old: libc::sigaction = std::mem::zeroed();
                check(libc::sigaction(signal, ptr::null(), &raw mut old)).map_err(&setup)?;
                // For example after `nohup`.
                if old.sa_sigaction == libc::SIG_IGN {
                    continue;
                }
                let mut action: libc::sigaction = std::mem::zeroed();
                action.sa_sigaction = on_stop as *const () as libc::sighandler_t;
                action.sa_flags = libc::SA_RESTART;
                check(libc::sigaction(signal, &raw const action, ptr::null_mut()))
                    .map_err(&setup)?;
                line.old_actions.push((signal, old));
            }
        }
        Ok(line)
    }

    /// The same as [`LateEnd::is_held`], for the same reason.
    pub(crate) fn is_held() -> bool {
        STOP_LINE.load(Ordering::SeqCst) != -1
    }

    /// Whether somebody has asked this program to stop.
    pub(crate) fn was_asked() -> bool {
        STOP_ASKED.load(Ordering::SeqCst)
    }

    /// How many times somebody has asked so far.
    pub(crate) fn times_asked() -> u64 {
        STOP_TIMES.load(Ordering::SeqCst)
    }

    /// The pump leaves one byte before closing the connection if it had to cut the input.
    pub(crate) fn input_lost(&mut self) -> bool {
        self.lost.read(&mut [0]).is_ok_and(|n| n == 1)
    }

    /// [`handoff_yard_lock`] together with the supervisor's ends of the two pipes.
    pub(crate) fn hand_over(
        &mut self,
        socket_path: &Path,
        yard_lock: YardLock,
    ) -> SandyardResult<LauncherChannel> {
        let (hear, warn) = self
            .for_pump
            .take()
            .ok_or_else(|| broken("The stop pipe was already handed over."))?;
        hand_over(socket_path, &[&yard_lock], &[hear.as_fd(), warn.as_fd()])
    }

    /// The same for a test, with the lock of the agent's yard. From here on the supervisor holds both, until
    /// nothing of the test runs any more. The launcher keeps the second one too, for the record of the end.
    pub fn hand_over_test(
        &mut self,
        socket_path: &Path,
        test: YardLock,
        agents: YardLock,
    ) -> SandyardResult<LauncherChannel> {
        let (hear, warn) = self
            .for_pump
            .take()
            .ok_or_else(|| broken("The stop pipe was already handed over."))?;
        hand_over(
            socket_path,
            &[&test, &agents],
            &[hear.as_fd(), warn.as_fd()],
        )
    }
}

impl Drop for StopLine {
    fn drop(&mut self) {
        for (signal, old) in &self.old_actions {
            // SAFETY: gives back exactly what `open` has read.
            unsafe { libc::sigaction(*signal, old, ptr::null_mut()) };
        }
        STOP_LINE.store(-1, Ordering::SeqCst);
    }
}

extern "C" fn on_stop(_: libc::c_int) {
    // SAFETY: both may be used in a handler, and `errno` is this thread's own. The pipe is open as
    // long as its number stands in `STOP_LINE`, and a wrong number would only give an error.
    unsafe {
        let errno = *libc::__errno_location();
        STOP_ASKED.store(true, Ordering::SeqCst);
        STOP_TIMES.fetch_add(1, Ordering::SeqCst);
        libc::write(STOP_LINE.load(Ordering::SeqCst), b"s".as_ptr().cast(), 1);
        *libc::__errno_location() = errno;
    }
}

/// Whether a read that failed says that there is an input and that it broke. An input that can only be
/// written, as GNU `nohup` gives, has nothing to read, so it counts as an empty one.
fn is_broken_input(e: &io::Error) -> bool {
    !later(e) && e.raw_os_error() != Some(libc::EBADF)
}

/// The input of a launcher broke. What the supervisor had sent until then is older and is heard first:
/// when the end of the run is in it, that end counts, and nothing went wrong.
struct BrokenInput {
    error: io::Error,
    /// So many of these bytes are not read yet.
    unread: usize,
}

impl BrokenInput {
    fn new(error: io::Error, socket: &UnixStream) -> Self {
        let mut unread: libc::c_int = 0;
        // SAFETY: the descriptor is open, and `unread` is the live number that FIONREAD writes. When
        // that goes wrong, it stays 0.
        unsafe { libc::ioctl(socket.as_raw_fd(), libc::FIONREAD, &raw mut unread) };
        Self {
            error,
            unread: usize::try_from(unread).unwrap_or(0),
        }
    }

    /// The error, once, when everything older has been heard.
    fn take_due(broken: &mut Option<Self>) -> Option<io::Error> {
        broken.take_if(|b| b.unread == 0).map(|b| b.error)
    }

    fn heard(broken: &mut Option<Self>, bytes: usize) {
        if let Some(broken) = broken {
            broken.unread = broken.unread.saturating_sub(bytes);
        }
    }
}

/// What a program hears that waits for a run, see [`wait_for_outcome`].
pub(crate) enum Heard<'a> {
    /// The input of this program could not be read before it heard of the end of the run. The command
    /// got no end of its input from here, and the supervisor knows of it.
    InputFailed,
    /// The commit and local branch tips of the copy before the command begins. Without this, nobody knows them.
    StartCommit(&'a str),
    /// The copy's verified state recorded under the yard lock before the command begins.
    StartFacts(Box<crate::siblings::Facts>),
    /// The copy's verified state recorded under the yard lock at the end of the run.
    StopFacts(Box<crate::siblings::Facts>),
    /// The command runs.
    Started,
    /// Raw bytes of the yard. Whoever shows them has to make them safe first.
    Output { is_error: bool, bytes: &'a [u8] },
}

/// Poll the inherited pipe even when reading through a separate nonblocking descriptor.
/// A FIFO opened after its last writer left need not report that writer's hang-up.
fn task_input(fd: BorrowedFd<'_>) -> io::Result<(File, Option<File>)> {
    let input = File::from(fd.try_clone_to_owned()?);
    if input.metadata()?.file_type().is_fifo() {
        // Another reader can take the last byte after poll. F_SETFL on a duplicate
        // would also change the caller's end of the pipe.
        // SAFETY: input is open and F_GETFL takes no further argument.
        let flags = check(unsafe { libc::fcntl(input.as_raw_fd(), libc::F_GETFL) })?;
        if flags & libc::O_ACCMODE == libc::O_WRONLY {
            return Ok((File::open("/dev/null")?, None));
        }
        if flags & libc::O_NONBLOCK == 0 {
            // The creator can pass us a readable pipe without permission to open it
            // again. In that case keep reading the inherited descriptor.
            let reader = File::options()
                .read(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(pinned(&input))
                .ok();
            return Ok((input, reader));
        }
    }
    Ok((input, None))
}

/// Gives the input of this program to the command, and everything that comes back to `hear`, until the
/// run has ended. Nothing reaches a terminal here, and no signal ends this.
pub(crate) fn wait_for_outcome(
    channel: LauncherChannel,
    hear: &mut dyn FnMut(Heard),
) -> SandyardResult<RunOutcome> {
    wait_for_events(channel, true, &mut |event| {
        if let WaitEvent::Message(event) = event {
            hear(event);
        }
    })
}

pub(crate) enum WaitEvent<'a> {
    /// Before each wait, with the connection to the supervisor. Whoever has no room for more output waits
    /// here, and nothing is read meanwhile.
    BeforeWait(&'a UnixStream),
    Message(Heard<'a>),
    Notice(&'a str),
}

/// The same for a test, which reads no standard input of its caller and can pause between pieces of
/// output.
pub(crate) fn wait_for_output(
    channel: LauncherChannel,
    receive: &mut dyn FnMut(WaitEvent),
) -> SandyardResult<RunOutcome> {
    wait_for_events(channel, false, receive)
}

fn wait_for_events(
    channel: LauncherChannel,
    read_input: bool,
    receive: &mut dyn FnMut(WaitEvent),
) -> SandyardResult<RunOutcome> {
    use WaitEvent::Message;
    let mut socket = channel.socket;
    let setup = failed("prepare the connection");
    socket.set_nonblocking(true).map_err(&setup)?;
    let input = if read_input {
        Some(task_input(io::stdin().as_fd()).map_err(&setup)?)
    } else {
        None
    };
    let mut buffer = vec![0; CHUNK];
    let mut incoming = Incoming::default();
    let mut to_supervisor = Vec::new();
    let (mut credit, mut ready, mut reading) = (0, false, false);
    let mut told = Instant::now();
    let mut broken_input = None;
    loop {
        if BrokenInput::take_due(&mut broken_input).is_some() {
            to_supervisor.extend(frame(Kind::InputFailed, &[]));
            receive(Message(Heard::InputFailed));
        }
        let talk = match to_supervisor.is_empty() {
            true => libc::POLLIN,
            false => libc::POLLIN | libc::POLLOUT,
        };
        let input_now = read_input && reading && credit > 0 && to_supervisor.is_empty();
        let input_fd = if input_now {
            input.as_ref().map(|(file, _)| file)
        } else {
            None
        };
        receive(WaitEvent::BeforeWait(&socket));
        let mut files = [watch(Some(&socket), talk), watch(input_fd, libc::POLLIN)];
        wait(&mut files, None, None)?;
        if files[1].revents != 0
            && let Some((file, separate)) = &input
        {
            let mut reader = separate.as_ref().unwrap_or(file);
            match reader.read(&mut buffer[..CHUNK.min(credit)]) {
                Err(e) if later(&e) => (),
                // An end of the input would make the part that came before look like all of it.
                Err(e) if is_broken_input(&e) => {
                    reading = false;
                    broken_input = Some(BrokenInput::new(e, &socket));
                }
                Ok(0) | Err(_) => {
                    reading = false;
                    to_supervisor.extend(frame(Kind::InputEnd, &[]));
                }
                Ok(n) => {
                    credit -= n;
                    to_supervisor.extend(frame(Kind::Input, &buffer[..n]));
                }
            }
        }
        if files[0].revents & libc::POLLOUT != 0 && pass_on(&socket, &mut to_supervisor).is_err() {
            // The reason for the end may still wait to be read.
            to_supervisor.clear();
            reading = false;
        }
        if files[0].revents & !libc::POLLOUT == 0 {
            continue;
        }
        match socket.read(&mut buffer) {
            Err(e) if later(&e) => continue,
            Ok(0) | Err(_) => return lost(ready),
            Ok(n) => {
                BrokenInput::heard(&mut broken_input, n);
                incoming.0.extend(&buffer[..n]);
            }
        }
        loop {
            match incoming.next() {
                Ok(None) => break,
                Ok(Some((Kind::StartCommit, commit))) => {
                    if let Ok(commit) = str::from_utf8(&commit) {
                        receive(Message(Heard::StartCommit(commit)));
                    }
                }
                Ok(Some((Kind::StartFacts, bytes))) => {
                    if let Ok(facts) = serde_json::from_slice::<crate::siblings::Facts>(&bytes) {
                        receive(Message(Heard::StartFacts(Box::new(facts))));
                    }
                }
                Ok(Some((Kind::StopFacts, bytes))) => {
                    if let Ok(facts) = serde_json::from_slice::<crate::siblings::Facts>(&bytes) {
                        receive(Message(Heard::StopFacts(Box::new(facts))));
                    }
                }
                Ok(Some((Kind::InputCredit, bytes))) => {
                    if read_input && let Ok(more) = <[u8; 4]>::try_from(bytes.as_slice()) {
                        credit = (credit + u32::from_be_bytes(more) as usize).min(INPUT_WINDOW);
                    }
                }
                Ok(Some((kind @ (Kind::Output | Kind::ErrorOutput), bytes))) => {
                    receive(Message(Heard::Output {
                        is_error: kind == Kind::ErrorOutput,
                        bytes: &bytes,
                    }));
                    if told.elapsed() >= SIGN_OF_LIFE {
                        told = Instant::now();
                        to_supervisor.extend(frame(Kind::Took, &[]));
                    }
                }
                Ok(Some((Kind::TestNotice, bytes))) => {
                    let Ok(text) = str::from_utf8(&bytes) else {
                        return lost(ready);
                    };
                    receive(WaitEvent::Notice(text));
                }
                Ok(Some((Kind::ModelOff | Kind::SocketWall | Kind::Servers, _))) => {}
                Ok(Some((kind, content))) => match parse(kind, &content) {
                    Ok(SupervisorMessage::Ready) => {
                        (ready, reading) = (true, read_input);
                        receive(Message(Heard::Started));
                    }
                    Ok(SupervisorMessage::Refused { refusal }) => {
                        return Ok(RunOutcome::Refused(refusal));
                    }
                    Ok(SupervisorMessage::Ended { end }) => return Ok(RunOutcome::Finished(end)),
                    Err(_) => return lost(ready),
                },
                Err(_) => return lost(ready),
            }
        }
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

/// State reported by the supervisor right when the yard becomes ready.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadyState {
    /// True if `sandyard model off` already switched off the model server before `Ready`.
    pub model_turned_off: bool,
    /// The socket-file wall this start actually confirmed.
    pub sockets: crate::socket_wall::SocketWall,
    /// The servers that the yard reaches directly, when the list has changed since the launcher read
    /// it.
    pub servers: Option<Vec<AllowedServer>>,
}

impl Default for ReadyState {
    fn default() -> Self {
        Self {
            model_turned_off: false,
            sockets: crate::socket_wall::SocketWall::Blocked(
                crate::socket_wall::WhyBlocked::NotTried,
            ),
            servers: None,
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
///
/// An input that cannot be read is an error. Without its launcher the command is stopped, and it never
/// hears of an end of its input.
pub fn connect_launcher_channel(
    channel: LauncherChannel,
    started: impl FnOnce(),
) -> SandyardResult<RunOutcome> {
    let stopped = |e: &io::Error| {
        Err(broken(format!(
            "Could not read the input of the command: {e}. The command was stopped, and it did not get \
             an end of its input."
        )))
    };
    match connect_and_tell(channel, None, |_| started(), stopped, || false)? {
        ChannelOutcome::Outcome(outcome) => Ok(outcome),
        ChannelOutcome::Detached | ChannelOutcome::TakenOver => Ok(cut(EndReason::TerminalClosed)),
    }
}

/// Like [`connect_launcher_channel`], but intercepts `detach_keys` from the owner's terminal
/// (only when `has_tty` is true and only on bytes read from host `stdin`) and distinguishes a
/// clean detach or session takeover from a run end.
///
/// `input_failed` is called once when an input that is no terminal cannot be read, unless the end of the
/// run or another terminal came before that. The command never hears of an end of its input from here
/// then. After `Ok` this shows the words and goes on until the run has ended.
///
/// `output_failed` is called once when an output that was no terminal at the start cannot be written,
/// for example on a full disk. When it says yes, the supervisor is asked to stop the run, if this is
/// still the launcher that it hears, and this goes on without that output until the run has ended.
/// Otherwise this lets go of the run, as when its terminal is closed.
pub fn connect_launcher_channel_detachable(
    channel: LauncherChannel,
    detach_keys: &DetachKeys,
    started: impl FnOnce(ReadyState),
    input_failed: impl FnMut(&io::Error) -> SandyardResult<AfterBrokenInput>,
    output_failed: impl FnMut() -> bool,
) -> SandyardResult<ChannelOutcome> {
    connect_and_tell(
        channel,
        Some(detach_keys),
        started,
        input_failed,
        output_failed,
    )
}

/// What a launcher does that goes on without its input.
pub struct AfterBrokenInput {
    pub words: String,
    /// The run belongs to this launcher, so the supervisor hears of it, and stops a command that still
    /// reads.
    pub tell_supervisor: bool,
}

/// Every launcher looks at its own terminal, so an `attach` from another one gets the filter that
/// fits there.
fn connect_and_tell(
    channel: LauncherChannel,
    detach_keys: Option<&DetachKeys>,
    started: impl FnOnce(ReadyState),
    input_failed: impl FnMut(&io::Error) -> SandyardResult<AfterBrokenInput>,
    output_failed: impl FnMut() -> bool,
) -> SandyardResult<ChannelOutcome> {
    let mut clean = [OutputFilter::new(), OutputFilter::new()];
    let outcome = connect_launcher_channel_inner(
        channel,
        detach_keys,
        started,
        input_failed,
        output_failed,
        &mut clean,
    );
    // The terminal is the owner's again.
    let replaced = || clean.iter().filter(|filter| filter.replaced);
    if replaced().next().is_some() {
        let note = match replaced().any(|filter| filter.only_ascii) {
            true => LETTERS_REPLACED,
            false => FIRST_LETTERS_REPLACED,
        };
        let _ = io::stderr().write_all(note.as_bytes());
    }
    outcome
}

fn connect_launcher_channel_inner(
    channel: LauncherChannel,
    detach_keys: Option<&DetachKeys>,
    started: impl FnOnce(ReadyState),
    mut input_failed: impl FnMut(&io::Error) -> SandyardResult<AfterBrokenInput>,
    mut output_failed: impl FnMut() -> bool,
    [clean_output, clean_errors]: &mut [OutputFilter; 2],
) -> SandyardResult<ChannelOutcome> {
    let mut started = Some(started);
    let mut model_turned_off = false;
    let mut servers = None;
    let mut sockets =
        crate::socket_wall::SocketWall::Blocked(crate::socket_wall::WhyBlocked::NotTried);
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
    let own = [1, 2].map(is_own_terminal);
    // Once, before the first write: a terminal that has hung up is no terminal any more.
    let terminals = [output.is_terminal(), errors.is_terminal()];
    LEFT_BEHIND.clear();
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
    let mut unsent = UnsentInput::default();
    let mut input_credit: usize = 0;
    let mut stalled_since: Option<Instant> = None;
    let mut dropped_bytes: usize = 0;
    let mut warned_input_stuck = false;
    // Only between `Ready` and the end. Until then, Ctrl-C still ends the launcher.
    let mut owners_terminal: Option<OwnersTerminal> = None;
    // The same time, when the yard has no terminal of its own.
    let mut _borrowed_screen: Option<BorrowedScreen> = None;
    let mut question = Question::default();
    let mut ready = false;
    let mut reading = false;
    let mut told = Instant::now();
    let mut output_cut = false;
    let mut broken_input = None;
    // An output that could not be written, while the run goes on to its end. It gets nothing more.
    let mut unwritable = [false; 2];
    loop {
        if let Some(e) = BrokenInput::take_due(&mut broken_input) {
            let after = input_failed(&e)?;
            let _ = show(
                &mut errors,
                own_words(&after.words, own[1]).as_bytes(),
                &mut || {},
            );
            if after.tell_supervisor {
                to_supervisor.extend(frame(Kind::InputFailed, &[]));
            }
        }
        if let Some(deadline) = detaching
            && Instant::now() >= deadline
        {
            return lost(ready).map(ChannelOutcome::Outcome);
        }
        if paced && detaching.is_none() {
            if let Some(notice) = resumed_reading_notice(reading, input_credit, &mut dropped_bytes)
            {
                let notice = own_words(&notice, own[1]);
                let _ = show(&mut errors, notice.as_bytes(), &mut || {});
                warned_input_stuck = false;
            }
            flush_pending_input(
                &mut pending_input,
                &mut input_credit,
                &mut to_supervisor,
                &mut unsent,
            );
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
        // Keys that came together with the answer of the terminal.
        let typed = can_read_input && !question.typed.is_empty();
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
        wait(
            &mut files,
            if typed { Some(Duration::ZERO) } else { limit },
            mask,
        )?;

        if files[1].revents != 0 || typed {
            let max_read = if paced && !drain_for_detach {
                CHUNK.min(input_credit)
            } else {
                CHUNK
            };
            let was_open = question.open;
            let got = question.read(&mut input, &mut buffer[..max_read]);
            if was_open && !question.open {
                // The answer came late, and it still counts.
                clean_output.fit(&output, &input, &question);
                clean_errors.fit(&errors, &input, &question);
            }
            match got {
                Err(e) if later(&e) => (),
                Ok(0) | Err(_) if has_tty => {
                    return Ok(ChannelOutcome::Outcome(cut(EndReason::TerminalClosed)));
                }
                // Only what came before has reached the command, and an end of input would make
                // that look like all of it.
                Err(e) if is_broken_input(&e) => {
                    reading = false;
                    broken_input = Some(BrokenInput::new(e, &socket));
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
                                        let notice = own_words(&notice, own[1]);
                                        let _ = show(&mut errors, notice.as_bytes(), &mut || {});
                                    }
                                }
                            } else if paced {
                                let send = forward.len().min(input_credit);
                                if send > 0 {
                                    unsent.queue(&mut to_supervisor, &forward[..send]);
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
                                    &mut unsent,
                                );
                                let total = dropped_bytes.saturating_add(pending_input.len());
                                pending_input.clear();
                                pending_input.shrink_to(0);
                                dropped_bytes = 0;
                                if total > 0 {
                                    let notice =
                                        own_words(&dropped_on_detach_notice(total), own[1]);
                                    let _ = show(&mut errors, notice.as_bytes(), &mut || {});
                                }
                            }
                            to_supervisor.extend(frame(Kind::Detach, &[]));
                            reading = false;
                            detaching = Some(Instant::now() + INTRODUCTION);
                        }
                    } else if paced {
                        unsent.queue(&mut to_supervisor, &buffer[..n]);
                        input_credit = input_credit.saturating_sub(n);
                    } else {
                        to_supervisor.extend(frame(Kind::Input, &buffer[..n]));
                    }
                }
            }
        }
        if files[0].revents & libc::POLLOUT != 0
            && unsent.send(&socket, &mut to_supervisor).is_err()
        {
            // The last output, `Detached`, `TakenOver`, or the reason for the end may still wait
            // to be read. Preserve any locally buffered count so `Kind::TakenOver` still reports it.
            if paced {
                dropped_bytes = dropped_bytes
                    .saturating_add(pending_input.len())
                    .saturating_add(unsent.len());
                unsent = UnsentInput::default();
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
            Ok(n) => {
                BrokenInput::heard(&mut broken_input, n);
                incoming.0.extend(&buffer[..n]);
            }
        }
        if question.gives_up() {
            clean_output.fit(&output, &input, &question);
            clean_errors.fit(&errors, &input, &question);
        }
        let mut asks_stop = false;
        let mut took = || {
            if detaching.is_none() && told.elapsed() >= SIGN_OF_LIFE {
                told = Instant::now();
                to_supervisor.extend(frame(Kind::Took, &[]));
                // If this goes wrong, the next round finds out.
                let _ = unsent.send(&socket, &mut to_supervisor);
            }
        };
        loop {
            let mut shown_on = None;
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
                            .saturating_add(unsent.len())
                            .saturating_add(
                                detector.as_ref().map_or(0, DetachDetector::pending_len),
                            )
                            .saturating_add(question.typed.len())
                            .saturating_add(drained);
                        // First back from the second screen, which would take the words with it.
                        drop(owners_terminal.take());
                        drop(_borrowed_screen.take());
                        if total > 0 {
                            let notice = dropped_on_takeover_notice(total);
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
                    let bytes = clean_output.filter(&bytes);
                    if own == [true; 2] {
                        clean_errors.screen = clean_output.screen;
                    }
                    shown_on = Some(0);
                    match unwritable[0] {
                        true => Ok(()),
                        false => noting(own[0], clean_output.screen, || {
                            show(&mut output, &bytes, &mut took)
                        }),
                    }
                }
                Ok(Some((
                    Kind::ReplayErrorOutput | Kind::ErrorOutput | Kind::TestNotice,
                    bytes,
                ))) => {
                    let bytes = clean_errors.filter(&bytes);
                    if own == [true; 2] {
                        clean_output.screen = clean_errors.screen;
                    }
                    shown_on = Some(1);
                    match unwritable[1] {
                        true => Ok(()),
                        false => noting(own[1], clean_errors.screen, || {
                            show(&mut errors, &bytes, &mut took)
                        }),
                    }
                }
                Ok(Some((Kind::ReplayEnd, _))) => Ok(()),
                // After a task loses its waiter, attach gets the copy facts meant for that
                // waiter. The ordinary end of the command still follows.
                Ok(Some((Kind::StopFacts, _))) if ready && paced && !yard_has_tty => Ok(()),
                Ok(Some((Kind::Cut, _))) => {
                    output_cut = true;
                    Ok(())
                }
                Ok(Some((Kind::ModelOff, _))) => {
                    model_turned_off = true;
                    Ok(())
                }
                Ok(Some((Kind::SocketWall, bytes))) => {
                    let [byte] = bytes.as_slice() else {
                        return Err(broken("The connection carried an invalid socket-wall tag."));
                    };
                    let Some(wall) = crate::socket_wall::SocketWall::decode(*byte) else {
                        return Err(broken("The connection carried an unknown socket-wall tag."));
                    };
                    sockets = wall;
                    Ok(())
                }
                Ok(Some((Kind::Servers, bytes))) => {
                    servers = Some(serde_json::from_slice(&bytes).map_err(|_| {
                        broken("The connection carried an invalid list of servers.")
                    })?);
                    Ok(())
                }
                Ok(Some((kind, content))) => match parse(kind, &content) {
                    Ok(SupervisorMessage::Refused { refusal }) => {
                        return Ok(ChannelOutcome::Outcome(RunOutcome::Refused(refusal)));
                    }
                    Ok(SupervisorMessage::Ended { end }) => {
                        if detaching.is_none() {
                            let _ = show(&mut output, &clean_output.finish(), &mut took);
                            let _ = show(&mut errors, &clean_errors.finish(), &mut took);
                        }
                        if output_cut {
                            // After the reset, which leaves the second screen and a scroll region
                            // and sets the look back, so that nothing of the program hides them.
                            drop(owners_terminal.take());
                            drop(_borrowed_screen.take());
                            let _ = show(&mut errors, OUTPUT_CUT.as_bytes(), &mut took);
                        }
                        return Ok(ChannelOutcome::Outcome(RunOutcome::Finished(end)));
                    }
                    Ok(SupervisorMessage::Ready) => {
                        if let Some(started) = started.take() {
                            started(ReadyState {
                                model_turned_off,
                                sockets,
                                servers: servers.take(),
                            });
                        }
                        ready = true;
                        reading = true;
                        // The command runs, so a terminal that is gone by now is a closed one
                        // and no refusal.
                        let taken = has_tty
                            .then(|| OwnersTerminal::take_for(!yard_has_tty))
                            .transpose();
                        _borrowed_screen = (!has_tty).then(|| BorrowedScreen);
                        taken.and_then(|terminal| {
                            owners_terminal = terminal;
                            if let Some(terminal) = &owners_terminal {
                                question.ask(&mut input, &mut output, &terminal.old_mask)?;
                            }
                            clean_output.fit(&output, &input, &question);
                            clean_errors.fit(&errors, &input, &question);
                            Ok(())
                        })
                    }
                    Err(_) => return lost(ready).map(ChannelOutcome::Outcome),
                },
                Err(_) => return lost(ready).map(ChannelOutcome::Outcome),
            };
            if let Err(e) = shown {
                // A terminal that takes nothing any more has been closed. Any other output, such as a
                // file on a full disk, is named. The words go only to the error output, and when that is
                // the one that failed, the exit code has to say it.
                let Some(i) = shown_on.filter(|&i| !terminals[i]) else {
                    return Ok(ChannelOutcome::Outcome(cut(EndReason::TerminalClosed)));
                };
                if i == 0 && !unwritable[1] {
                    let words = own_words(&unwritable_notice(&e.message), own[1]);
                    let _ = show(&mut errors, words.as_bytes(), &mut || {});
                }
                if !unwritable.contains(&true) {
                    if detaching.is_some() || !output_failed() {
                        return Ok(ChannelOutcome::Outcome(cut(EndReason::TerminalClosed)));
                    }
                    asks_stop = true;
                }
                unwritable[i] = true;
            }
        }
        if std::mem::take(&mut asks_stop) {
            // The supervisor hears it only from the launcher that the run has now.
            to_supervisor.extend(frame(Kind::OutputFailed, &[]));
            // If this goes wrong, the next round finds out.
            let _ = unsent.send(&socket, &mut to_supervisor);
        }
    }
}

/// The pump can read input only from a whole frame. Remember its end in the outgoing
/// buffer and its payload size, excluding headers and interleaved control messages.
#[derive(Default)]
struct UnsentInput(Vec<(usize, usize)>);

impl UnsentInput {
    fn queue(&mut self, outgoing: &mut Vec<u8>, bytes: &[u8]) {
        outgoing.extend(frame(Kind::Input, bytes));
        self.0.push((outgoing.len(), bytes.len()));
    }

    fn send(&mut self, to: impl Write, outgoing: &mut Vec<u8>) -> io::Result<()> {
        let before = outgoing.len();
        pass_on(to, outgoing)?;
        let sent = before - outgoing.len();
        self.0.retain_mut(|(end, _)| {
            *end = end.saturating_sub(sent);
            *end > 0
        });
        Ok(())
    }

    fn len(&self) -> usize {
        self.0.iter().map(|(_, size)| size).sum()
    }
}

/// Moves as many locally buffered input bytes as `credit` allows into `to_supervisor`, keeping
/// `Pump::to_command` strictly below `CHUNK` so control frames such as `Kind::Detach` never stall.
fn flush_pending_input(
    pending: &mut VecDeque<u8>,
    credit: &mut usize,
    to_supervisor: &mut Vec<u8>,
    unsent: &mut UnsentInput,
) {
    while *credit > 0 && !pending.is_empty() && to_supervisor.len() < CHUNK {
        let (first, _) = pending.as_slices();
        let take = (*credit).min(first.len()).min(CHUNK);
        unsent.queue(to_supervisor, &first[..take]);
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
        memory_cause: None,
        memory_held: None,
        memory_unwritten: None,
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

/// Shows something with `show`, and notes for [`reset_screen`] what it leaves behind on the terminal
/// of this program.
fn noting(
    own: bool,
    screen: Screen,
    show: impl FnOnce() -> SandyardResult<()>,
) -> SandyardResult<()> {
    match own {
        true => LEFT_BEHIND.note(screen, show),
        false => show(),
    }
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
    let payload = serde_json::to_vec(&req).map_err(|e| broken(e.to_string()))?;
    // The starter's length-prefixed words can fit even when their JSON encoding does not.
    if payload.len() > CHUNK {
        return Err(Refusal::new(
            RefusalKind::InvalidCommand,
            "The command is too long for one exec request.",
        ));
    }
    let mut socket = connect_existing_run_socket(socket_path)?;
    socket
        .set_write_timeout(Some(MEETING))
        .and_then(|()| socket.write_all(&frame(Kind::Request, &payload)))
        .and_then(|()| socket.set_write_timeout(None))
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
    let mut output_cut = false;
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
        wait_in_time(&mut pfds, MEETING)?;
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
            Err(e) if e.kind() != ErrorKind::ConnectionReset => {
                return Err(failed("read from exec connection")(e));
            }
            Ok(n @ 1..) => incoming.0.extend_from_slice(&buf[..n]),
            // The yard has closed the connection. Linux says `ConnectionReset` when the yard had
            // not read all input, and only after everything that the yard had sent.
            Ok(0) | Err(_) => {
                let message = if ready {
                    "The connection to the yard closed before the command finished."
                } else {
                    "The yard ended before it confirmed the start. The command may have run."
                };
                return Err(Refusal::new(RefusalKind::YardStopped, message));
            }
        }
        while let Some((kind, content)) = incoming.next()? {
            match kind {
                Kind::Output => clean_out.filter_into(&content, &mut stdout),
                Kind::ErrorOutput => clean_err.filter_into(&content, &mut stderr),
                Kind::Cut => output_cut = true,
                Kind::ModelOff | Kind::SocketWall | Kind::Servers => {}
                _ => match parse(kind, &content)? {
                    SupervisorMessage::Ready => ready = true,
                    SupervisorMessage::Refused { refusal } => return Err(refusal),
                    SupervisorMessage::Ended { end } => {
                        stdout.extend(clean_out.finish());
                        stderr.extend(clean_err.finish());
                        if output_cut {
                            stderr.extend(OUTPUT_CUT.as_bytes());
                        }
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
        return Err(
            if matches!(
                e.kind(),
                ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
            ) {
                Refusal::new(RefusalKind::YardStopped, "The yard refused the connection.")
            } else {
                failed("receive port reply")(e)
            },
        );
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

/// Whether the command behind a publish or unpublish request still waits for the answer. It sends
/// just one request and closes on timeout. On the nonblocking socket only WouldBlock means that it
/// is there.
pub(crate) fn still_waits(mut caller: &UnixStream) -> bool {
    matches!(caller.read(&mut [0]), Err(e) if e.kind() == ErrorKind::WouldBlock)
}

/// What the owner does when the answer about a port did not come.
const PORTS_UNCONFIRMED: &str = "The published ports may have changed, and a change that the yard has \
    taken can still be under way. Check them with `sandyard ls` before trying again. When the list \
    does not show the change, look once more after a few seconds.";

/// Sends a publish or unpublish request on a connected, peer-verified `RUN.sock`. Once sent,
/// a missing reply cannot tell us whether the supervisor had already begun the change.
pub(crate) fn call_run_socket(
    mut socket: UnixStream,
    req: &RunSocketRequest,
    timeout: Duration,
) -> SandyardResult<Vec<u8>> {
    validate_run_socket_request(req)?;
    let payload = serde_json::to_vec(req).map_err(|e| broken(e.to_string()))?;
    socket
        .set_write_timeout(Some(timeout))
        .and_then(|()| socket.set_read_timeout(Some(timeout)))
        .and_then(|()| socket.write_all(&frame(Kind::Request, &payload)))
        .map_err(failed("send request to the yard"))?;
    let unconfirmed = |e: Refusal| e.with_hint(PORTS_UNCONFIRMED);
    let lost = |e: io::Error| {
        unconfirmed(if e.kind() == ErrorKind::UnexpectedEof {
            broken("The reply from the yard ended early.")
        } else {
            failed("receive reply from the yard")(e)
        })
    };
    let mut head = [0u8; HEADER];
    socket.read_exact(&mut head).map_err(lost)?;
    let (kind, length) = header(head).map_err(unconfirmed)?;
    let mut body = vec![0u8; length];
    socket.read_exact(&mut body).map_err(lost)?;
    match kind {
        Kind::Output => Ok(body),
        Kind::Message => match parse(kind, &body).map_err(unconfirmed)? {
            SupervisorMessage::Refused { refusal } => Err(refusal),
            _ => Err(unconfirmed(broken(
                "The supervisor sent an unexpected reply.",
            ))),
        },
        _ => Err(unconfirmed(broken(
            "The supervisor sent an unexpected reply frame.",
        ))),
    }
}

// ---------------------------------------------------------------------------
// A delivery of the owner's commits
// ---------------------------------------------------------------------------

/// The longest news of a delivery, and the longest refusal in its place.
const LONGEST_NEWS: usize = 32 * 1024;
/// A refusal on this connection is shortened to so many letters in each of its texts.
const LONGEST_REASON: usize = 2000;

/// How long the supervisor may prepare a delivery. [`StarterLink`] limits the transfer.
pub const SYNC_PREPARE_TIME: Duration = Duration::from_secs(30 * 60);
/// How often [`SyncSession::check`] says that the supervisor still works.
const SYNC_SIGN_OF_LIFE: Duration = Duration::from_secs(10);

/// How long the owner's side waits in each step of one delivery. The steps are a little longer than
/// the supervisor's, so that its reason arrives first.
#[derive(Debug, Clone, Copy)]
pub struct SyncLimits {
    /// Until the supervisor has the request.
    pub answer: Duration,
    /// From there until the commits are checked and go to the yard.
    pub prepare: Duration,
    /// From there until the end.
    pub transfer: Duration,
    /// Without any news, once the supervisor has the request.
    pub silence: Duration,
}

impl SyncLimits {
    pub const OWNER: Self = Self {
        answer: MEETING,
        prepare: Duration::from_secs(31 * 60),
        transfer: Duration::from_secs(31 * 60),
        silence: Duration::from_secs(60),
    };
}

/// Why the owner's end of a delivery gets no more news.
#[derive(Debug)]
pub enum SyncFault {
    Refused(Refusal),
    /// The supervisor has closed the connection.
    Closed,
    /// Nothing came in time.
    Silent,
    /// Something came that is too long, out of order, twice, about another delivery or unreadable.
    Nonsense,
}

#[derive(Debug, Clone, PartialEq)]
enum SyncStep {
    Asked,
    Accepted,
    Offered { tip: String, rewritten: bool },
    Over,
}

/// The owner's end of one delivery. One connection carries one request to one run, and dropping
/// this closes it: the supervisor then cancels what it has not yet told the yard to publish.
#[derive(Debug)]
pub struct SyncCall {
    socket: UnixStream,
    incoming: Incoming,
    run: RunId,
    project: ProjectIdentity,
    branch: String,
    limits: SyncLimits,
    step: SyncStep,
}

impl SyncCall {
    /// Asks the supervisor of `run` for a delivery of `branch`. The request has the place of this
    /// thread for the commands in messages.
    pub fn open(
        socket_path: &Path,
        run: &RunId,
        project: ProjectIdentity,
        branch: String,
        limits: SyncLimits,
    ) -> SandyardResult<Self> {
        let request = RunSocketRequest::Sync {
            project: project.clone(),
            branch: branch.clone(),
            place: printed::place(),
        };
        validate_run_socket_request(&request)?;
        let payload = serde_json::to_vec(&request).map_err(|e| broken(e.to_string()))?;
        let all = frame(Kind::Request, &payload);
        header(*all.first_chunk().expect("a frame has a header"))?;
        let socket = connect_existing_run_socket(socket_path)?;
        Self::over(socket, &all, run, project, branch, limits)
    }

    fn over(
        mut socket: UnixStream,
        request: &[u8],
        run: &RunId,
        project: ProjectIdentity,
        branch: String,
        limits: SyncLimits,
    ) -> SandyardResult<Self> {
        let sent = socket
            .set_write_timeout(Some(limits.answer))
            .and_then(|()| socket.write_all(request));
        match sent {
            // What the supervisor said before it closed the connection can still be read.
            Err(e) if matches!(e.kind(), ErrorKind::BrokenPipe | ErrorKind::ConnectionReset) => (),
            sent => sent.map_err(failed("send the request to the yard"))?,
        }
        socket
            .set_nonblocking(true)
            .map_err(failed("prepare the connection to the yard"))?;
        Ok(Self {
            socket,
            incoming: Incoming::default(),
            run: run.clone(),
            project,
            branch,
            limits,
            step: SyncStep::Asked,
        })
    }

    /// The next news. After the end or a fault nothing more is read, so a second end changes
    /// nothing.
    pub fn next_news(&mut self) -> Result<SyncNews, SyncFault> {
        let limit = match self.step {
            SyncStep::Asked => self.limits.answer,
            SyncStep::Accepted => self.limits.prepare,
            SyncStep::Offered { .. } => self.limits.transfer,
            SyncStep::Over => return Err(SyncFault::Closed),
        };
        let until = Instant::now() + limit;
        loop {
            // A sign of life ends only the silence. It never makes the step longer.
            let quiet = match self.step {
                SyncStep::Asked => until,
                _ => until.min(Instant::now() + self.limits.silence),
            };
            let news = self
                .receive(quiet)
                .and_then(|(kind, content)| self.judge(kind, &content));
            match news {
                Ok(SyncNews::Working) => continue,
                Err(_) => self.step = SyncStep::Over,
                Ok(_) => (),
            }
            return news;
        }
    }

    /// One whole message. Single bytes that trickle in do not make the time longer.
    fn receive(&mut self, until: Instant) -> Result<(Kind, Vec<u8>), SyncFault> {
        let mut bytes = [0u8; 4096];
        loop {
            if let Some(&head) = self.incoming.0.first_chunk::<HEADER>() {
                let (_, length) = header(head).map_err(|_| SyncFault::Nonsense)?;
                if length > LONGEST_NEWS {
                    return Err(SyncFault::Nonsense);
                }
            }
            if let Some(message) = self.incoming.next().map_err(|_| SyncFault::Nonsense)? {
                return Ok(message);
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(SyncFault::Silent);
            }
            let mut files = [watch(Some(&self.socket), libc::POLLIN)];
            wait(&mut files, Some(left), None).map_err(SyncFault::Refused)?;
            match (&self.socket).read(&mut bytes) {
                Err(e) if later(&e) => (),
                Ok(0) | Err(_) => return Err(SyncFault::Closed),
                Ok(n) => self.incoming.0.extend_from_slice(&bytes[..n]),
            }
        }
    }

    /// Lets only the one message through that can come now, about this delivery.
    fn judge(&mut self, kind: Kind, content: &[u8]) -> Result<SyncNews, SyncFault> {
        if kind == Kind::Message {
            return Err(match parse(kind, content) {
                Ok(SupervisorMessage::Refused { refusal }) => SyncFault::Refused(refusal),
                _ => SyncFault::Nonsense,
            });
        }
        let news = match kind {
            Kind::Output => serde_json::from_slice(content).map_err(|_| SyncFault::Nonsense)?,
            _ => return Err(SyncFault::Nonsense),
        };
        self.step = match (&self.step, &news) {
            (step @ (SyncStep::Accepted | SyncStep::Offered { .. }), SyncNews::Working) => {
                step.clone()
            }
            (SyncStep::Asked, SyncNews::Accepted { run }) if *run == self.run => SyncStep::Accepted,
            (SyncStep::Accepted, SyncNews::Offered { offer })
                if offer.project_id == self.project.project_id
                    && offer.worktree_id == self.project.worktree_id
                    && offer.branch == self.branch
                    && crate::sync::is_commit_id(offer.previous_commit.as_bytes())
                    && crate::sync::is_commit_id(offer.tip_commit.as_bytes()) =>
            {
                SyncStep::Offered {
                    tip: offer.tip_commit.clone(),
                    rewritten: offer.rewrite.is_some(),
                }
            }
            (SyncStep::Offered { tip, rewritten }, SyncNews::Ended { tip_commit, reply })
                if tip == tip_commit
                    && *rewritten == reply.rewritten
                    && reply.status != DeliveryStatus::Failed =>
            {
                SyncStep::Over
            }
            _ => return Err(SyncFault::Nonsense),
        };
        Ok(news)
    }
}

/// The supervisor's end of one delivery, from an accepted [`RunSocketRequest::Sync`].
///
/// The order is [`Self::accept`], [`Self::offer`] before the first byte of the transfer, and
/// [`Self::confirm`] and [`Self::finish`] after it. [`Self::refuse`] can end it at any point. The
/// supervisor asks [`Self::check`] again and again meanwhile, at least every 30 seconds: that also
/// tells the owner's side that it still works. What it sends is so short that it never waits for
/// the owner's program.
#[derive(Debug)]
pub struct SyncSession {
    stream: UnixStream,
    branch: String,
    place: Place,
    prepared_by: Instant,
    last_news: Mutex<Instant>,
    offered: Option<(String, bool)>,
}

impl SyncSession {
    pub fn accept(
        stream: UnixStream,
        run: &RunId,
        branch: &str,
        place: Place,
        prepare: Duration,
    ) -> SandyardResult<Self> {
        let now = Instant::now();
        let session = Self {
            stream,
            branch: branch.to_owned(),
            place,
            prepared_by: now + prepare,
            last_news: Mutex::new(now),
            offered: None,
        };
        session.check()?;
        session
            .send(&SyncNews::Accepted { run: run.clone() })
            .map_err(|_| cancelled("takes no news"))?;
        Ok(session)
    }

    /// Runs whatever writes texts for this owner: the commands in them then name the project and the
    /// yard as this owner has given them, and not as the one who started the run. It counts for
    /// the calling thread, which has its own place again afterwards.
    pub fn in_place<T>(&self, text: impl FnOnce() -> T) -> T {
        printed::in_place(self.place.clone(), text)
    }

    /// Readable when the owner's program has ended. Then [`Self::check`] fails.
    pub fn poll_fd(&self) -> BorrowedFd<'_> {
        self.stream.as_fd()
    }

    /// Refuses when the owner's program has ended or has sent anything after its one request, and
    /// when the preparation takes too long.
    pub fn check(&self) -> SandyardResult<()> {
        let mut byte = 0u8;
        // SAFETY: the descriptor is open, and `byte` is live and one byte long.
        let got = unsafe {
            libc::recv(
                self.stream.as_raw_fd(),
                (&raw mut byte).cast(),
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        match check(got as libc::c_int) {
            Err(e) if later(&e) => (),
            Ok(1..) => {
                return Err(cancelled("sent more than its one request"));
            }
            _ => return Err(cancelled("has ended")),
        }
        if self.offered.is_none() && Instant::now() >= self.prepared_by {
            return Err(Refusal::new(
                RefusalKind::SyncFailed,
                "Your commits could not be prepared in time. Nothing was delivered.",
            ));
        }
        let last = *self.last_news.lock().unwrap_or_else(|e| e.into_inner());
        if last.elapsed() >= SYNC_SIGN_OF_LIFE {
            match self.send(&SyncNews::Working) {
                // The owner's program is stopped and has not read the last ones yet.
                Err(e) if later(&e) => (),
                sent => sent.map_err(|_| cancelled("takes no news"))?,
            }
        }
        Ok(())
    }

    /// Tells the owner what goes to the yard, with the warning of a rewritten branch. Without this
    /// nothing may be sent there.
    pub fn offer(&mut self, offer: SyncOffer) -> SandyardResult<()> {
        self.check()?;
        if self.offered.is_some() {
            return Err(broken("This delivery has already begun."));
        }
        let offered = (offer.tip_commit.clone(), offer.rewrite.is_some());
        self.send(&SyncNews::Offered { offer })
            .map_err(|_| cancelled("takes no news"))?;
        self.offered = Some(offered);
        Ok(())
    }

    /// The go-ahead for the yard to publish, after a last look at the owner's program. When that
    /// has ended, the delivery is cancelled instead.
    pub fn confirm(&self, starter: &mut StarterLink, channel: u32) -> SandyardResult<()> {
        let ready = self.check().and_then(|()| match self.offered {
            Some(_) => Ok(()),
            None => Err(broken("The owner has not heard of this delivery yet.")),
        });
        if let Err(refusal) = ready {
            starter.cancel_import(channel);
            return Err(refusal);
        }
        starter.confirm_import(channel)
    }

    /// The one end of the delivery, with what the starter has reported.
    pub fn finish(self, outcome: ImportOutcome) {
        let status = outcome.status();
        let refusal = match status {
            DeliveryStatus::Failed => self.in_place(|| outcome.refusal(&self.branch)),
            _ => None,
        };
        match (refusal, &self.offered) {
            (Some(refusal), _) => self.refuse(refusal),
            (None, Some((tip, rewritten))) => {
                let _ = self.send(&SyncNews::Ended {
                    tip_commit: tip.clone(),
                    reply: SyncReply {
                        status,
                        rewritten: *rewritten,
                    },
                });
            }
            (None, None) => self.refuse(broken("The delivery ended before it began.")),
        }
    }

    pub fn refuse(self, mut refusal: Refusal) {
        for text in std::iter::once(&mut refusal.message).chain(&mut refusal.hint) {
            *text = text.chars().take(LONGEST_REASON).collect();
        }
        write_refusal_best_effort(&self.stream.into(), refusal);
    }

    fn send(&self, news: &SyncNews) -> io::Result<()> {
        let content = serde_json::to_vec(news)?;
        if content.len() > LONGEST_NEWS {
            return Err(io::Error::other("the news is too long"));
        }
        let all = frame(Kind::Output, &content);
        // SAFETY: the descriptor is open, and `all` is live with the length that is given.
        let sent = unsafe {
            libc::send(
                self.stream.as_raw_fd(),
                all.as_ptr().cast(),
                all.len(),
                libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        if sent != all.len() as isize {
            return Err(ErrorKind::WriteZero.into());
        }
        *self.last_news.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
        Ok(())
    }
}

fn cancelled(why: &str) -> Refusal {
    Refusal::new(
        RefusalKind::SyncFailed,
        format!("The owner's `sandyard sync` {why}, so the delivery was cancelled."),
    )
}

// ---------------------------------------------------------------------------
// The output filter (F82)
// ---------------------------------------------------------------------------

/// What the owner reads at the end when [`OutputFilter::fit`] made letters into `?`.
const LETTERS_REPLACED: &str = "sandyard: This terminal does not read UTF-8, or it does not say so. \
     Letters outside ASCII came out as `?`. If it does read UTF-8, run `stty iutf8` and use a UTF-8 \
     locale.\n";
/// The same, when it turned out later that the terminal reads UTF-8.
const FIRST_LETTERS_REPLACED: &str = "sandyard: At first, this terminal did not say whether it reads \
     UTF-8. Until then, letters outside ASCII came out as `?`.\n";

/// Asks the terminal for the place of its cursor after `ç`. One that reads UTF-8 shows it in one
/// column, and one that reads single bytes in two. None of its two bytes is an 8-bit control. The
/// letter stands in column 21, because Shift and F3 send `ESC [ 1 ; 2 R`, which is also an answer. The
/// rest takes the letter away and puts the cursor back, so nothing depends on when the answer comes.
const QUESTION: &[u8] = "\x1b7\r\x1b[20C\u{e7}\x1b[6n\r\x1b[20C  \x1b8".as_bytes();
const COLUMNS_BEFORE: u16 = 20;
/// How long the owner waits at most for the first output, on a terminal that does not answer.
const ANSWER_TIME: Duration = Duration::from_secs(1);
/// How long a terminal that was asked counts as one without UTF-8 before its answer is there. A slow
/// line can take longer than `ANSWER_TIME`, and a replay is shown right after it. Then the signs count,
/// see [`says_utf8`].
const NO_ANSWER: Duration = Duration::from_secs(10);
/// How long the rest of an answer may take. A key such as Escape begins in the same way.
const REST_OF_ANSWER: Duration = Duration::from_millis(100);
/// `ESC [ 99999 ; 99999 R`
const LONGEST_ANSWER: usize = 14;

fn same_terminal(a: &File, b: &File) -> bool {
    let number = |file: &File| file.metadata().map(|m| m.rdev()).ok();
    a.is_terminal() && b.is_terminal() && number(a) == number(b)
}

/// The question to the terminal, and what the owner typed around the answer.
#[derive(Default)]
struct Question {
    /// The answer has not come yet. It can still come later, and never goes on to the yard.
    open: bool,
    /// While the answer is expected: the end of that, see [`NO_ANSWER`].
    expected: Option<Instant>,
    reads_utf8: Option<bool>,
    typed: Vec<u8>,
}

impl Question {
    /// Asks, and waits for a short time. Only the terminal that the owner types in can answer, and it
    /// needs the columns for it. During the wait, the signals of `mask` are the blocked ones.
    fn ask(
        &mut self,
        input: &mut File,
        output: &mut File,
        mask: &libc::sigset_t,
    ) -> SandyardResult<()> {
        let size = size_of_terminal(output);
        let columns = u16::from_ne_bytes([size[2], size[3]]);
        let narrow = (1..COLUMNS_BEFORE + 4).contains(&columns);
        if narrow || !in_front() || !same_terminal(input, output) {
            return Ok(());
        }
        show(output, QUESTION, &mut || {})?;
        self.open = true;
        self.expected = Some(Instant::now() + NO_ANSWER);
        let end = Instant::now() + ANSWER_TIME;
        // When the terminal is gone, the caller finds out at its own next read.
        while self.open
            && Instant::now() < end
            && self
                .take(input, end, Some(mask))
                .map_or_else(|e| later(&e), |n| n > 0)
        {}
        Ok(())
    }

    /// Whether the time for an answer has just run out. It is true only once.
    fn gives_up(&mut self) -> bool {
        self.expected
            .take_if(|end| Instant::now() >= *end)
            .is_some()
    }

    /// Waits at most until `end`, reads once, and takes the answer out.
    fn take(
        &mut self,
        input: &mut File,
        end: Instant,
        mask: Option<&libc::sigset_t>,
    ) -> io::Result<usize> {
        let mut files = [watch(Some(input), libc::POLLIN)];
        let left = end.saturating_duration_since(Instant::now());
        if wait(&mut files, Some(left), mask).is_err() || files[0].revents == 0 {
            return Err(ErrorKind::WouldBlock.into());
        }
        let mut buffer = [0; 4096];
        let n = input.read(&mut buffer)?;
        let from = self.typed.len().saturating_sub(LONGEST_ANSWER);
        self.typed.extend(&buffer[..n]);
        if let Some((answer, Some(column))) = find_answer(&self.typed[from..]) {
            self.typed.drain(from + answer.start..from + answer.end);
            self.reads_utf8 = Some(column == COLUMNS_BEFORE + 2);
            self.open = false;
            self.expected = None;
        }
        Ok(n)
    }

    /// Reads what the owner typed, in its order.
    fn read(&mut self, input: &mut File, buffer: &mut [u8]) -> io::Result<usize> {
        if self.typed.is_empty() {
            if !self.open {
                return input.read(buffer);
            }
            if self.take(input, Instant::now(), None)? == 0 {
                return Ok(0);
            }
        }
        let end = Instant::now() + REST_OF_ANSWER;
        while self.open
            && matches!(find_answer(&self.typed), Some((_, None)))
            && matches!(self.take(input, end, None), Ok(1..))
        {}
        let n = self.typed.len().min(buffer.len());
        buffer[..n].copy_from_slice(&self.typed[..n]);
        self.typed.drain(..n);
        // The answer alone is nothing that was typed.
        if n == 0 {
            Err(ErrorKind::WouldBlock.into())
        } else {
            Ok(n)
        }
    }
}

/// Where the answer stands, and its column. There is no column when only the beginning of an answer
/// stands at the end.
fn find_answer(bytes: &[u8]) -> Option<(std::ops::Range<usize>, Option<u16>)> {
    for (at, _) in bytes.iter().enumerate().filter(|(_, b)| **b == 0x1b) {
        let begun = Some((at..bytes.len(), None));
        let numbers = match &bytes[at + 1..] {
            [] => return begun,
            [b'[', numbers @ ..] => numbers,
            _ => continue,
        };
        let is_part = |b: &&u8| b.is_ascii_digit() || **b == b';';
        let length = numbers.iter().take_while(is_part).count();
        match numbers.get(length) {
            None if length < LONGEST_ANSWER - 2 => return begun,
            Some(b'R') => {}
            _ => continue,
        }
        let numbers = std::str::from_utf8(&numbers[..length]).unwrap_or_default();
        let column = numbers.split_once(';').and_then(|(_, c)| c.parse().ok());
        // Else it is a key, or the answer to a program that ran before.
        if column.is_some_and(|column: u16| column > COLUMNS_BEFORE) {
            return Some((at..at + length + 3, column));
        }
    }
    None
}

/// Whether this terminal says that it reads UTF-8, for one that cannot be asked or does not answer. It
/// must say so itself, and the locale too, because each sign alone is wrong at times: a window of GNU
/// Screen in the C locale takes over the flag of the terminal around it and still reads single bytes,
/// and a locale says nothing about a terminal at the other end of `ssh`.
fn says_utf8(terminal: &impl AsFd) -> bool {
    // SAFETY: the structure holds only numbers, for which zero is a valid value. It is live during
    // the call, and the descriptor is open.
    let flagged = unsafe {
        let mut modes: libc::termios = std::mem::zeroed();
        libc::tcgetattr(terminal.as_fd().as_raw_fd(), &raw mut modes) == 0
            && modes.c_iflag & libc::IUTF8 != 0
    };
    flagged && locale_is_utf8()
}

/// Asks the C library. The name of the locale is not enough: one that is not installed here, for
/// example from the computer at the other end of `ssh`, counts as the C locale.
fn locale_is_utf8() -> bool {
    static SAID: OnceLock<bool> = OnceLock::new();
    *SAID.get_or_init(|| {
        Command::new("/usr/bin/locale")
            .arg("charmap")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .is_ok_and(|said| said.status.success() && said.stdout == b"UTF-8\n")
    })
}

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

/// Escape sequences of one more byte: cursor save and restore, keypad mode, line feeds. The reset
/// `ESC c` erases the owner's scrollback on many terminals, so [`SOFT_RESET`] comes in its place.
const ESCAPE_PASSED: &[u8] = b"78=>DEHM";

/// What a terminal does for `ESC c`, without erasing the scrollback: the modes and the look as in
/// [`reset_text`], as far as the filter passes them, and an empty screen with the cursor at the top.
/// A program on the second screen leaves it first.
const SOFT_RESET: &[u8] = b"\x1b[?6l\x1b[r\x1b[?2026l\x1b[?1l\x1b>\x1b[?7h\x1b[?25h\x1b[?2004l\
    \x1b[?1004l\x1b[?9l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\
    \x1b[?1015l\x1b(B\x0f\x1b[0m\x1b[H\x1b[2J";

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
/// One thing comes out as something else, see [`Screen::switch`]: the two old switches to the second
/// screen come out as the new one, which stores the cursor.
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
/// something new. So does a byte that can be no part of a letter here: `A0` to `C1` and `F5` to
/// `FF`. A byte `80` to `9F` comes out only as a part of a letter.
///
/// A terminal that is not in UTF-8 mode reads single bytes and can take such a part for an 8-bit
/// control. For it, [`OutputFilter::fit`] makes this a filter that lets only ASCII out: each letter,
/// and each byte that is none, comes out as `?`.
#[derive(Clone, Debug)]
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
    screen: Screen,
    /// For a terminal that is not in UTF-8 mode.
    only_ascii: bool,
    /// `only_ascii` has taken something out.
    replaced: bool,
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
            screen: Screen::default(),
            only_ascii: false,
            replaced: false,
        }
    }

    /// For a terminal that is not in UTF-8 mode: nothing but ASCII comes out.
    pub fn only_ascii() -> Self {
        Self {
            only_ascii: true,
            ..Self::new()
        }
    }

    /// Fits the filter to what `output` leads to. The answer counts for the terminal that gave it, and
    /// a pipe or a file keeps the letters. While the answer is still expected, only ASCII comes out.
    fn fit(&mut self, output: &File, input: &File, question: &Question) {
        let expected = question.expected.map(|_| false);
        let answer = question.reads_utf8.or(expected);
        let answer = answer.filter(|_| same_terminal(input, output));
        self.only_ascii = output.is_terminal() && !answer.unwrap_or_else(|| says_utf8(output));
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
        self.screen.was_open = self.screen.open;
        for &b in bytes {
            self.step(b, out);
        }
    }

    /// Whether no sequence and no letter is cut here.
    fn is_clean(&self) -> bool {
        self.part == Part::Ground && self.letter_need == 0
    }

    /// Goes on over output that nobody sees.
    pub(crate) fn skip(&mut self, bytes: &[u8]) {
        let mut unseen = Vec::new();
        for &b in bytes {
            self.step(b, &mut unseen);
            unseen.clear();
        }
    }

    /// Goes on up to the first place in `bytes` where no sequence and no letter is cut, and says how
    /// many bytes that took: all of them when there is no such place.
    pub(crate) fn skip_to_clean(&mut self, bytes: &[u8]) -> usize {
        for (i, b) in bytes.iter().enumerate() {
            if self.is_clean() {
                return i;
            }
            self.skip(std::slice::from_ref(b));
        }
        bytes.len()
    }

    /// The bytes that bring a fresh filter into the same sequence or letter, without any output.
    pub(crate) fn opener(&self) -> Vec<u8> {
        match self.part {
            Part::Ground => self.letter[..self.letter_len].to_vec(),
            Part::Escape => b"\x1b".to_vec(),
            Part::Choice | Part::Csi => {
                let mut all = vec![0x1B];
                all.extend((self.part == Part::Csi).then_some(b'['));
                all.extend(&self.held);
                // One more than a filter holds.
                all.extend(self.spoiled.then_some(b' '));
                all
            }
            Part::Text { osc } => {
                let mut all = vec![0x1B, if osc { b']' } else { b'P' }];
                // Inside of a letter, `9C` is no end of the string.
                if self.more > 0 {
                    all.push(self.lead);
                    all.extend((self.more..more_bytes(self.lead)).map(|_| 0x80));
                }
                all
            }
            Part::TextEscape => b"\x1bP\x1b".to_vec(),
        }
    }

    /// The output ends. Only a letter that was held back comes out; a sequence never does.
    pub fn finish(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.letter_need > 0 {
            self.letter(&REPLACEMENT, &mut out);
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

    /// The bytes of one letter, or a byte that is none.
    fn letter(&mut self, bytes: &[u8], out: &mut Vec<u8>) {
        self.screen.byte(bytes[0]);
        match self.only_ascii && !bytes.is_ascii() {
            true => {
                self.replaced = true;
                out.push(b'?');
            }
            false => out.extend(bytes),
        }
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
                                let letter = self.letter;
                                // `C2 80` to `C2 9F` is a control in UTF-8.
                                match self.letter[0] == 0xC2 && b < 0xA0 {
                                    true => self.control(b),
                                    false => self.letter(&letter[..len], out),
                                }
                            }
                            return;
                        }
                        // Not a letter. A terminal shows a sign for it and goes on with this
                        // byte, and so does this.
                        self.letter(&REPLACEMENT, out);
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
                        // No letter begins with these, and none has them alone.
                        0xA0..=0xC1 | 0xF5..=0xFF => self.letter(&REPLACEMENT, out),
                        _ => self.letter(&[b], out),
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
                            self.screen.byte(b);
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
                self.screen.escape(b);
                out.extend([0x1B, b]);
                self.part = Part::Ground;
            }
            b'c' => {
                // A terminal leaves the second screen for it. Only from there, so that the first
                // screen of tmux gets no switch.
                if self.screen.second {
                    out.extend(b"\x1b[");
                    self.screen.switch(b"1049", false, out);
                    out.push(b'l');
                }
                self.screen.escape(b);
                out.extend(SOFT_RESET);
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
                if self.held == b"#" && b == b'8' {
                    self.screen.elsewhere();
                }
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
                        match self.held.split_first() {
                            Some((b'?', modes)) => self.screen.switch(modes, b == b'h', out),
                            _ => {
                                self.screen.csi(&self.held, b);
                                out.extend(&self.held);
                            }
                        }
                        out.push(b);
                    }
                    false => self.drop_one(),
                }
                self.part = Part::Ground;
            }
        }
    }
}

/// What stands in the line of the cursor.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
enum Line {
    /// Nothing, or something old: the cursor has just come into this line.
    #[default]
    New,
    Text,
    /// Text, and a return after it. The cursor stands on the first letter.
    Returned,
}

/// What the end of a run has to know about the screen after the output that went through a filter:
/// whether the reset would erase the last line of the command, and whether it has to leave the second
/// screen.
#[derive(Clone, Copy, Debug, Default)]
struct Screen {
    line: Line,
    /// `line` at the place that the first screen has stored.
    stored: Line,
    /// The second screen is shown. Nothing on it counts, because the reset leaves it.
    second: bool,
    /// The second screen may be shown. This is not `second`, because a wrong no would leave the
    /// owner on that screen. A terminal passes over a switch in a form that it does not take, and
    /// tmux stays there after `ESC c`. So only the plain switch, alone in its sequence, ends this.
    open: bool,
    /// `open` at any time during the last call of the filter, or before it.
    was_open: bool,
}

impl Screen {
    fn ends_in_return(&self) -> bool {
        let line = if self.second { self.stored } else { self.line };
        line == Line::Returned
    }

    /// The cursor has gone to another line.
    fn elsewhere(&mut self) {
        if !self.second {
            self.line = Line::New;
        }
    }

    /// A letter (its first byte is enough) or a control of one byte.
    fn byte(&mut self, b: u8) {
        match b {
            b'\n' | 0x0B | 0x0C => self.elsewhere(),
            _ if self.second => (),
            b'\r' if self.line == Line::Text => self.line = Line::Returned,
            0x20..=0x7E | 0x80..=0xFF => self.line = Line::Text,
            _ => (),
        }
    }

    /// One of [`ESCAPE_PASSED`], or `ESC c`.
    fn escape(&mut self, b: u8) {
        match b {
            b'c' => {
                (self.line, self.stored) = Default::default();
                self.second = false;
            }
            b'D' | b'E' | b'M' => self.elsewhere(),
            b'7' => self.store(),
            b'8' => self.restore(),
            _ => (),
        }
    }

    fn store(&mut self) {
        if !self.second {
            self.stored = self.line;
        }
    }

    fn restore(&mut self) {
        if !self.second {
            self.line = self.stored;
        }
    }

    /// One of [`CSI_PASSED`], or the shape of the cursor.
    fn csi(&mut self, params: &[u8], last: u8) {
        match (last, params) {
            (b's', _) => self.store(),
            (b'u', _) => self.restore(),
            // The colour, the shape, steps inside of the line, and changes of a part of it.
            (b'm' | b'q' | b'G' | b'`' | b'a' | b'C' | b'D' | b'I' | b'Z' | b'b', _)
            | (b'P' | b'X' | b'@', _) => (),
            // The line is empty now, so a line feed would only leave a gap.
            (b'J' | b'K', b"" | b"0") if self.line == Line::Returned => self.elsewhere(),
            (b'J' | b'K', b"2") => self.elsewhere(),
            (b'J' | b'K', _) => (),
            _ => self.elsewhere(),
        }
    }

    /// Writes these modes, which are all on the list, as they are to come out.
    ///
    /// The old switches 47 and 1047 do not store where the cursor stood on the first screen. After
    /// the end, it would be somewhere else there, and the reset would erase what stands below. So
    /// they come out as 1049, which stores the cursor and brings it back. It also empties the second
    /// screen, so a program that comes back to what it has left there with 47 finds nothing.
    ///
    /// A switch to the screen that is already shown does nothing, and stays as it is: 1049 would
    /// empty that screen or move the cursor.
    fn switch(&mut self, modes: &[u8], on: bool, out: &mut Vec<u8>) {
        out.push(b'?');
        for (at, mode) in modes.split(|c| *c == b';').enumerate() {
            if at > 0 {
                out.push(b';');
            }
            let number = ascii_number(mode);
            let number: u32 = number.unwrap_or(0);
            let mut comes_out = mode;
            match number {
                47 | 1047 if on != self.second => {
                    comes_out = b"1049";
                    self.second(on);
                }
                1049 => self.second(on),
                1048 if on => self.store(),
                1048 => self.restore(),
                // The cursor goes to the first line.
                6 => self.elsewhere(),
                _ => (),
            }
            out.extend(comes_out);
        }
        if !on && out.ends_with(b"\x1b[?1049") {
            self.open = false;
        }
    }

    /// Goes to the second screen or to the first one, as 1049 does.
    fn second(&mut self, on: bool) {
        if on {
            self.store();
            (self.open, self.was_open) = (true, true);
        }
        self.second = on;
        if !on {
            self.restore();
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

/// Parses a nonempty sequence of ASCII digits as a mode number.
fn ascii_number(text: &[u8]) -> Option<u32> {
    (!text.is_empty() && text.iter().all(u8::is_ascii_digit))
        .then(|| std::str::from_utf8(text).ok()?.parse().ok())
        .flatten()
}

/// Whether the control with these bytes between `CSI` and its last byte may pass.
fn csi_passes(held: &[u8], last: u8) -> bool {
    if let Some((b'?', rest)) = held.split_first() {
        let known = |p: &[u8]| ascii_number(p).is_some_and(|mode| MODES_PASSED.contains(&mode));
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
        // `CSI 3 J` erases the owner's scrollback.
        b"" if last == b'J' => matches!(params, b"" | b"0" | b"1" | b"2"),
        b"" => CSI_PASSED.contains(&last),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// The owner's terminal
// ---------------------------------------------------------------------------

/// What an agent may have switched on and a killed one leaves behind. First, anything that was
/// cut off is cancelled. The cursor is stored before each step that would move it. The next steps
/// bring back the colours of the terminal, the ordinary letters and their ordinary look.
///
/// The last step erases what stands below the cursor. A command can paint the screen and leave the
/// cursor high on it, and its lines would then stand around the words of Sandyard about the end, as
/// if they were a part of them. After an ordinary end nothing stands there. It comes after the
/// colours, because a terminal fills what it erases with the ground that is set.
///
/// Two steps are only there when they are needed, see [`LeftBehind`]. The first one leaves the second
/// screen. On the first screen, tmux would go to the place that the last switch has stored, and the
/// last step would erase what the command has printed since. The other one is a line feed for a line
/// that ends in a return: the cursor stands on its first letter.
macro_rules! reset_with {
    ($leave:literal, $down:literal) => {
        concat!(
            "\x18",
            $leave,
            "\x1b7\x1b[?6l\x1b[r\x1b8",
            "\x1b[?2026l\x1b[?1l\x1b>\x1b[?7h\x1b[?25h\x1b[?2004l\x1b[?1004l",
            "\x1b[?5l\x1b[4l\x1b[?9l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?1015l",
            "\x1b[=0u\x1b[>4;0m\x1b]104\x1b\\\x1b]110\x1b\\\x1b]111\x1b\\\x1b]112\x1b\\",
            "\x1b(B\x0f\x1b[0m",
            $down,
            "\x1b[J"
        )
        .as_bytes()
    };
}
/// Also called by the signal handler. It only chooses.
fn reset_text(leave: bool, down: bool) -> &'static [u8] {
    match (leave, down) {
        (false, false) => reset_with!("", ""),
        (false, true) => reset_with!("", "\n"),
        (true, false) => reset_with!("\x1b7\x1b[?1049l", ""),
        (true, true) => reset_with!("\x1b7\x1b[?1049l", "\n"),
    }
}

/// What the output has left behind on the terminal of this program, for [`reset_screen`] and so for
/// the signal handler, which only reads it.
struct LeftBehind {
    /// The last line ends in a return.
    returned: AtomicBool,
    /// The second screen may be shown.
    second: AtomicBool,
}

static LEFT_BEHIND: LeftBehind = LeftBehind::new();

impl LeftBehind {
    const fn new() -> Self {
        Self {
            returned: AtomicBool::new(false),
            second: AtomicBool::new(false),
        }
    }

    /// Calls `show`, which writes what has brought the filter to `screen`. A signal can come in
    /// between, and then a yes counts: it is there before the first byte, and a no comes after the
    /// last one. A yes too many costs an empty line, or in tmux what `1049l` does on the first
    /// screen. A no too many would cost the last line, or leave the owner on the second screen.
    fn note<T>(&self, screen: Screen, show: impl FnOnce() -> T) -> T {
        if screen.ends_in_return() {
            self.returned.store(true, Ordering::Relaxed);
        }
        if screen.was_open {
            self.second.store(true, Ordering::Relaxed);
        }
        let shown = show();
        self.returned
            .store(screen.ends_in_return(), Ordering::Relaxed);
        self.second.store(screen.open, Ordering::Relaxed);
        shown
    }

    fn reset(&self) -> &'static [u8] {
        let leave = self.second.load(Ordering::Relaxed);
        reset_text(leave, self.returned.load(Ordering::Relaxed))
    }

    fn clear(&self) {
        self.returned.store(false, Ordering::Relaxed);
        self.second.store(false, Ordering::Relaxed);
    }
}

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

/// How many [`LateEnd`] values live. One can be held inside another, as `prove` holds one and each of
/// its checks one of their own.
static LATE_END: AtomicUsize = AtomicUsize::new(0);
/// The signal that came while a [`LateEnd`] was held, or 0.
static ASKED_TO_END: AtomicI32 = AtomicI32::new(0);
/// Can be read from the moment when that signal came, because nobody takes the byte out. So a wait
/// that watches it misses no signal, whenever it came and whichever thread got it.
static END_ASKED: OnceLock<(io::PipeReader, io::PipeWriter)> = OnceLock::new();

/// While this value lives, Ctrl-C, `SIGTERM` and `SIGHUP` do not end this program at once, so that
/// it can first put away what it has started. The work in between looks at [`asked_to_end`], and
/// whoever has put everything away calls [`end_if_asked`]. A second signal ends the program at once.
/// Programs started meanwhile do not inherit this.
pub(crate) struct LateEnd;

/// The actions that the first [`LateEnd`] found, which the last one to go gives back, in whatever
/// order they go. Under this lock the count in [`LATE_END`] changes too.
static FIRST_ACTIONS: Mutex<Vec<(libc::c_int, libc::sigaction)>> = Mutex::new(Vec::new());

impl LateEnd {
    pub(crate) fn hold() -> Self {
        // Without it, a wait still looks at the mark before each round.
        if END_ASKED.get().is_none()
            && let Ok(pipe) = io::pipe()
        {
            let _ = END_ASKED.set(pipe);
        }
        let mut first = FIRST_ACTIONS.lock().unwrap_or_else(|e| e.into_inner());
        let mut old_actions = Vec::new();
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            // SAFETY: the structures hold only numbers, for which zero is a valid value, and live
            // during the calls. The handler uses only what is made for handlers.
            unsafe {
                let mut old: libc::sigaction = std::mem::zeroed();
                let known = libc::sigaction(signal, ptr::null(), &raw mut old) == 0;
                // For example after `nohup`.
                if !known || old.sa_sigaction == libc::SIG_IGN {
                    continue;
                }
                let mut action: libc::sigaction = std::mem::zeroed();
                action.sa_sigaction = on_early_end as *const () as libc::sighandler_t;
                action.sa_flags = libc::SA_RESTART;
                if libc::sigaction(signal, &raw const action, ptr::null_mut()) == 0 {
                    old_actions.push((signal, old));
                }
            }
        }
        if LATE_END.fetch_add(1, Ordering::SeqCst) == 0 {
            *first = old_actions;
        }
        Self
    }

    /// Whether one is held. A program that puts something away must then not hear the Ctrl-C of the
    /// terminal, which goes to the whole group of processes.
    pub(crate) fn is_held() -> bool {
        LATE_END.load(Ordering::SeqCst) > 0
    }
}

impl Drop for LateEnd {
    fn drop(&mut self) {
        let mut first = FIRST_ACTIONS.lock().unwrap_or_else(|e| e.into_inner());
        if LATE_END.fetch_sub(1, Ordering::SeqCst) == 1 {
            for (signal, old) in first.drain(..) {
                // SAFETY: gives back exactly what the first `hold` has read.
                unsafe { libc::sigaction(signal, &raw const old, ptr::null_mut()) };
            }
        }
    }
}

extern "C" fn on_early_end(signal: libc::c_int) {
    if ASKED_TO_END.swap(signal, Ordering::SeqCst) != 0 {
        // SAFETY: both may be used in a handler. The signal waits until this one has returned.
        unsafe {
            libc::signal(signal, libc::SIG_DFL);
            libc::raise(signal);
        }
    } else if let Some((_, asked)) = END_ASKED.get() {
        // SAFETY: `write` may be used in a handler, and one byte always fits into the empty pipe.
        // `errno` is this thread's own.
        unsafe {
            let errno = *libc::__errno_location();
            libc::write(asked.as_raw_fd(), b"!".as_ptr().cast(), 1);
            *libc::__errno_location() = errno;
        }
    }
}

/// An error once somebody has asked this program to end while a [`LateEnd`] was held. Nobody reads
/// it, because the program then ends in [`end_if_asked`].
pub(crate) fn asked_to_end() -> SandyardResult<()> {
    match ASKED_TO_END.load(Ordering::SeqCst) {
        0 => Ok(()),
        _ => Err(Refusal::new(RefusalKind::SetupFailed, "Interrupted.")),
    }
}

/// Ends this program by the signal that came in the meantime, as it would have without a
/// [`LateEnd`], so a shell or a script sees the same end.
pub(crate) fn end_if_asked() {
    let signal = ASKED_TO_END.load(Ordering::SeqCst);
    if signal != 0 {
        end_by(signal);
    }
}

fn end_by(signal: libc::c_int) {
    // SAFETY: takes plain numbers and a live set.
    unsafe {
        libc::signal(signal, libc::SIG_DFL);
        libc::raise(signal);
        // [`hold_interrupts`] may have held it back.
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &interrupt(), ptr::null_mut());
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

/// Whether this is the terminal of this program, which [`reset_screen`] would reset.
fn is_own_terminal(fd: libc::c_int) -> bool {
    // SAFETY: takes a plain number.
    unsafe { libc::tcgetpgrp(fd) > 0 }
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
    }
    reset_screen(1);
}

/// Writes the reset to a terminal, but only to the one of this program, and only while this
/// program is the one in front of it. The window of somebody else, where an output can point to,
/// is not ours to reset. And behind another program, the reset would leave the screen of that one
/// and erase below its cursor, or the terminal would stop this program at the write, before the
/// yard has ended.
///
/// The answer is for exactly this descriptor, and it is an error for a terminal that is not the
/// one of this program. The signal that stops a writer in the background is held back meanwhile,
/// so that a program that goes behind right after the question is not stopped here either.
///
/// Also called by the signal handler, so it uses only functions that are made for that. Returns
/// whether it wrote the reset.
fn reset_screen(fd: libc::c_int) -> bool {
    let mut done = false;
    let mut output = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: the calls take plain numbers and live values. The set of signals holds only
    // numbers, for which zero is a valid value, and is filled before it is used.
    unsafe {
        let mut held: libc::sigset_t = std::mem::zeroed();
        let mut before: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut held);
        libc::sigaddset(&raw mut held, libc::SIGTTOU);
        libc::pthread_sigmask(libc::SIG_BLOCK, &raw const held, &raw mut before);
        let front = libc::tcgetpgrp(fd);
        // A terminal that takes nothing must not hold up the end.
        if front > 0 && front == libc::getpgrp() && libc::poll(&raw mut output, 1, 100) == 1 {
            let reset = LEFT_BEHIND.reset();
            libc::write(fd, reset.as_ptr().cast(), reset.len());
            done = true;
        }
        libc::pthread_sigmask(libc::SIG_SETMASK, &raw const before, ptr::null_mut());
    }
    done
}

/// The screen of a launcher whose yard has no terminal of its own, because its input or one of its
/// outputs is none. An output that is a terminal still shows what the yard prints, and the filter
/// lets the same switches pass as with a terminal: another screen, a hidden cursor, hidden text.
/// So each such output gets the reset when this value ends: after the last byte of the yard, and
/// before the words of Sandyard about the end. Only the waiting line of the end,
/// [`END_IS_BEING_WRITTEN`], may come before the screen is given back. The settings of the terminal
/// were never changed.
///
/// Only the terminal of this launcher gets it, and only while the launcher is in front of it: see
/// [`reset_screen`]. A launcher in the background and the window of somebody else get nothing.
///
/// Ctrl-C ends such a launcher at once, and then nothing is reset.
struct BorrowedScreen;

impl Drop for BorrowedScreen {
    fn drop(&mut self) {
        // Anything else than a terminal is refused there.
        for fd in [1, 2] {
            // Both are the same screen, and after the first reset nothing is left behind there.
            if reset_screen(fd) {
                LEFT_BEHIND.clear();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_modes_require_ascii_digits() {
        for sequence in [b"?+1049".as_slice(), b"?+25;1049", b"?25;+1049"] {
            assert!(
                !csi_passes(sequence, b'h'),
                "{}",
                String::from_utf8_lossy(sequence)
            );
            assert!(
                !csi_passes(sequence, b'l'),
                "{}",
                String::from_utf8_lossy(sequence)
            );
        }
        for sequence in [b"?1049".as_slice(), b"?025;01049", b"?25;1049"] {
            assert!(csi_passes(sequence, b'h'));
            assert!(csi_passes(sequence, b'l'));
        }
    }

    #[test]
    fn split_signed_private_mode_does_not_change_screen_state() {
        for (first, second) in [
            (b"\x1b[?+".as_slice(), b"1049h".as_slice()),
            (b"\x1b[?25;".as_slice(), b"+1049h".as_slice()),
        ] {
            let mut filter = OutputFilter::new();
            filter.filter(first);
            let output = filter.filter(second);
            assert!(!String::from_utf8_lossy(&output).contains("1049h"));
            assert!(!filter.screen.second);
        }

        let mut filter = OutputFilter::new();
        assert_eq!(filter.filter(b"\x1b[?025;01049h"), b"\x1b[?025;01049h");
        assert!(filter.screen.second);
    }
    use crate::yards::try_lock_yard;

    /// A visitor whose request, with these bytes, waits to be read.
    fn visitor(buf: Vec<u8>) -> PostClientStep {
        let (stream, _peer) = UnixStream::pair().unwrap();
        stream.set_nonblocking(true).unwrap();
        step_post_client(&mut PendingPostClient {
            stream,
            accepted_at: Instant::now(),
            buf,
        })
    }

    fn sync_request(branch: &str) -> RunSocketRequest {
        RunSocketRequest::Sync {
            project: ProjectIdentity {
                project_id: "project".into(),
                grant_id: String::new(),
                project_name: "repo".into(),
                git_common_dir: "/repo/.git".into(),
                worktree_root: "/repo".into(),
                worktree_id: "tree".into(),
                invoked_in_subdir: None,
            },
            branch: branch.into(),
            place: Place::default(),
        }
    }

    #[test]
    fn exec_checks_the_size_of_the_serialized_request_before_connecting() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("missing/run.sock");
        let command = |arg: String| vec!["/usr/bin/true".to_owned(), arg];
        let request = RunSocketRequest::OpenExec {
            command: command(String::new()),
            has_tty: false,
            size: Vec::new(),
            shell: false,
        };
        let room = CHUNK - serde_json::to_vec(&request).unwrap().len();
        let attempt = |arg| open_exec_session(&socket, &command(arg), false, false).unwrap_err();
        // A request that fits exactly still reaches the socket lookup.
        assert_eq!(attempt("x".repeat(room)).kind, RefusalKind::YardStopped);
        for long in ["x".repeat(room + 1), "\"".repeat(room / 2 + 1)] {
            let refusal = attempt(long);
            assert_eq!(refusal.kind, RefusalKind::InvalidCommand);
            assert_eq!(
                refusal.message,
                "The command is too long for one exec request."
            );
        }
    }

    #[test]
    fn one_whole_request_for_a_delivery_passes_and_any_other_gets_no_answer() {
        let whole = |branch: &str| {
            let request = serde_json::to_vec(&sync_request(branch)).unwrap();
            frame(Kind::Request, &request)
        };
        let PostClientStep::Ready(request) = visitor(whole("main")) else {
            panic!("the request did not pass")
        };
        let PostClientRequest::Sync { branch, .. } = *request else {
            panic!("{request:?}")
        };
        assert_eq!(branch, "main");
        let mut too_long = whole("main");
        too_long[1..HEADER].copy_from_slice(&(CHUNK as u32 + 1).to_be_bytes());
        for bad in [
            frame(Kind::Request, br#"{"op":"unknown"}"#),
            frame(Kind::Request, br#"{"op":"sync","branch":"main"}"#),
            whole("../main"),
            whole("a\nb"),
            [whole("main"), whole("main")].concat(),
            too_long,
        ] {
            assert!(matches!(visitor(bad), PostClientStep::DropClient));
        }
    }

    const COMMIT: &str = "2222222222222222222222222222222222222222";

    fn small_offer() -> SyncOffer {
        SyncOffer {
            project_id: "project".into(),
            worktree_id: "tree".into(),
            branch: "main".into(),
            previous_commit: COMMIT.into(),
            tip_commit: COMMIT.into(),
            bundle_bytes: 1,
            rewrite: None,
            secrets: Vec::new(),
        }
    }

    fn small_session() -> (SyncSession, UnixStream) {
        let (stream, owner) = UnixStream::pair().unwrap();
        let run = RunId::new("run-1").unwrap();
        let place = Place::default();
        let session = SyncSession::accept(stream, &run, "main", place, SYNC_PREPARE_TIME).unwrap();
        (session, owner)
    }

    #[test]
    fn a_check_gives_a_sign_of_life_every_ten_seconds_until_the_end() {
        let (mut session, mut owner) = small_session();
        let quiet = |session: &SyncSession| {
            *session.last_news.lock().unwrap() -= SYNC_SIGN_OF_LIFE;
        };
        for _ in 0..3 {
            session.check().unwrap();
        }
        quiet(&session);
        for _ in 0..3 {
            session.check().unwrap();
        }
        quiet(&session);
        session.offer(small_offer()).unwrap();
        session.check().unwrap();
        quiet(&session);
        session.finish(ImportOutcome::Unknown);
        let mut incoming = Incoming::default();
        owner.read_to_end(&mut incoming.0).unwrap();
        let mut got = Vec::new();
        while let Some((_, content)) = incoming.next().unwrap() {
            got.push(match serde_json::from_slice(&content).unwrap() {
                SyncNews::Accepted { .. } => "accepted",
                SyncNews::Working => "working",
                SyncNews::Offered { .. } => "offered",
                SyncNews::Ended { .. } => "ended",
            });
        }
        // The offer looks at the owner's program first, so a sign of life may come before it.
        assert_eq!(got, ["accepted", "working", "working", "offered", "ended"]);
    }

    #[test]
    fn an_answer_is_still_read_when_the_supervisor_closed_before_it_took_the_request() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let text = "No.";
        let refusal = Refusal::new(RefusalKind::BranchMoved, text);
        write_refusal_best_effort(&theirs.into(), refusal);
        let RunSocketRequest::Sync {
            project, branch, ..
        } = sync_request("main")
        else {
            unreachable!()
        };
        let run = RunId::new("run-1").unwrap();
        let mut call =
            SyncCall::over(ours, b"request", &run, project, branch, SyncLimits::OWNER).unwrap();
        let Err(SyncFault::Refused(refusal)) = call.next_news() else {
            panic!("the answer is lost")
        };
        assert_eq!(refusal.message, text);
    }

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

    /// What a signal would write at the start and in the middle of showing each piece, and after it.
    /// A piece can go to the second screen and back, and then no moment before its end may say no.
    #[test]
    fn a_signal_in_the_middle_still_leaves_the_second_screen() {
        const LEAVE: &str = "\x1b[?1049l";
        let left = LeftBehind::new();
        let mut filter = OutputFilter::new();
        let leaves = || std::str::from_utf8(left.reset()).unwrap().contains(LEAVE);
        for (piece, before, during, after) in [
            ("text\r\n", false, false, false),
            ("\x1b[?1049h", false, true, true),
            ("painted", true, true, true),
            ("\x1b[?1049l", true, true, false),
            ("text\r\n", false, false, false),
            ("\x1b[?47hpainted\x1b[?47l", false, true, false),
            ("text\r\n", false, false, false),
            ("\x1b[?25;1047h", false, true, true),
            // The reset in its place leaves the second screen, as a terminal does.
            ("\x1bc", true, true, false),
            ("\x1b[?1049h", false, true, true),
            // A terminal may pass over each of these, or the filter drops it.
            ("\x1b[?+1049l", true, true, true),
            ("\x1b[?25;1049l", true, true, true),
            ("\x1b[?1049;1001l", true, true, true),
            ("\x1b[?1049l", true, true, false),
        ] {
            let what = piece.escape_debug();
            assert_eq!(leaves(), before, "before {what}");
            filter.filter(piece.as_bytes());
            left.note(filter.screen, || {
                assert_eq!(leaves(), during, "during {what}");
            });
            assert_eq!(leaves(), after, "after {what}");
        }
    }

    /// `reset` in a yard leaves the second screen, but sends no switch on the first one: tmux would
    /// take it there.
    #[test]
    fn the_reset_leaves_the_second_screen_only_from_there() {
        let mut filter = OutputFilter::new();
        let reset = String::from_utf8_lossy(SOFT_RESET);
        let first = filter.filter(b"\x1bc");
        assert_eq!(String::from_utf8_lossy(&first), reset);
        let second = filter.filter(b"\x1b[?1049hpainted\x1bc");
        assert_eq!(
            String::from_utf8_lossy(&second),
            format!("\x1b[?1049hpainted\x1b[?1049l{reset}")
        );
        assert!(!filter.screen.second && !filter.screen.open);
        // The old switch comes out as 1049, and the reset leaves that too.
        let old = filter.filter(b"\x1b[?47h\x1bc\x1bc");
        assert_eq!(
            String::from_utf8_lossy(&old),
            format!("\x1b[?1049h\x1b[?1049l{reset}{reset}")
        );
    }

    /// The program can set hidden letters, black on black, line drawing, synchronized output and no
    /// wrapping, and the filter passes that. Each word of Sandyard during a run on a terminal sets
    /// them back first, so what the program printed before cannot hide it. Elsewhere it is plain.
    #[test]
    fn what_the_program_printed_before_cannot_hide_the_words_of_sandyard() {
        let set = b"\x1b[8m\x1b[30;40m\x1b(0\x1b)0\x0e\x1b[?2026h\x1b[?7l";
        assert_eq!(OutputFilter::new().filter(set), set);
        let mut dropped = 5;
        for words in [
            stall_buffer_full_notice(2, 5),
            dropped_on_detach_notice(5),
            resumed_reading_notice(true, 1, &mut dropped).unwrap(),
        ] {
            let shown = own_words(&words, true);
            assert_eq!(
                shown,
                format!("\x1b(B\x0f\x1b[0m\x1b[?2026l\x1b[?7h{words}")
            );
            assert_eq!(own_words(&words, false), words);
            assert!(!words.contains('\x1b'), "{words:?}");
        }
        assert!(!OUTPUT_CUT.contains('\x1b'));
    }

    /// The launcher of [`an_output_that_cannot_be_written_is_named_and_the_run_is_stopped`] and the
    /// tests beside it. `case` says where its output or its error output goes. Its exit code is
    /// `100 * asked + 10 * calls + reason`: `asked` whether it asked the supervisor to stop, `calls`
    /// how often it called `output_failed`, and `reason` 1 for a closed terminal, 2 for a stop.
    fn unwritable_launcher(case: &str) -> ! {
        let place = |file: &str, fd: RawFd| {
            let file = File::options().write(true).open(file).unwrap();
            // SAFETY: both are open descriptors, and `fd` is 1 or 2 of this program.
            assert_eq!(unsafe { libc::dup2(file.as_raw_fd(), fd) }, fd);
        };
        // Only now: the test program writes its own lines there before.
        match case {
            "full output" => place("/dev/full", 1),
            "full errors" => place("/dev/full", 2),
            "null output" => place("/dev/null", 1),
            _ => (),
        }
        let (yard, socket) = UnixStream::pair().unwrap();
        let mut ready = Vec::new();
        write_supervisor_message(&mut ready, &SupervisorMessage::Ready).unwrap();
        (&yard).write_all(&ready).unwrap();
        let mut rest = Vec::new();
        rest.extend(frame(Kind::Output, b"first\n"));
        rest.extend(frame(Kind::ErrorOutput, b"said\n"));
        rest.extend(frame(Kind::Output, b"second\n"));
        let end = RunEnd {
            reason: EndReason::StoppedByOwner,
            memory_cause: None,
            memory_held: None,
            memory_unwritten: None,
            exit_code: None,
            signal: None,
            nono_audit: NonoAuditStatus::Intact,
            log_path: None,
            blocked_hints: Vec::new(),
        };
        let mut last = Vec::new();
        write_supervisor_message(&mut last, &SupervisorMessage::Ended { end }).unwrap();
        let (go, gone) = std::sync::mpsc::channel::<()>();
        let mut writer = yard.try_clone().unwrap();
        let hangs_up = case == "hung-up terminal";
        let feeder = std::thread::spawn(move || {
            // The rest comes after the start, and on a terminal only once it has hung up.
            gone.recv().unwrap();
            let end = Instant::now() + Duration::from_secs(10);
            while hangs_up && io::stdout().is_terminal() {
                assert!(Instant::now() < end, "the terminal has not hung up");
                std::thread::sleep(Duration::from_millis(10));
            }
            let _ = writer.write_all(&rest);
            // As the supervisor, which sends the end after the order to stop, if one comes.
            let patience = Some(Duration::from_millis(500));
            writer.set_read_timeout(patience).unwrap();
            let mut heard: Vec<u8> = Vec::new();
            let mut buffer = [0; 256];
            let asked = loop {
                if heard
                    .windows(HEADER)
                    .any(|w| w == frame(Kind::OutputFailed, &[]))
                {
                    break true;
                }
                match writer.read(&mut buffer) {
                    Ok(n @ 1..) => heard.extend(&buffer[..n]),
                    _ => break false,
                }
            };
            let _ = writer.write_all(&last);
            asked
        });
        let channel = LauncherChannel {
            socket,
            has_tty: false,
            yard_has_tty: false,
            paced: false,
        };
        let mut calls = 0;
        let started = |_: ReadyState| {
            // For the one who waits for the start. Not `eprint!`, which the test program takes.
            let _ = io::stderr().write_all(b"[started]");
            go.send(()).unwrap();
        };
        let no_input = |_: &io::Error| Err(broken("no input"));
        let outcome = connect_and_tell(channel, None, started, no_input, || {
            calls += 1;
            true
        });
        let asked = feeder.join().unwrap();
        let reason = match outcome {
            Ok(ChannelOutcome::Outcome(RunOutcome::Finished(end))) => end.reason,
            other => panic!("{other:?}"),
        };
        let reason = match reason {
            EndReason::TerminalClosed => 1,
            EndReason::StoppedByOwner => 2,
            _ => 3,
        };
        std::process::exit(100 * i32::from(asked) + 10 * calls + reason);
    }

    const UNWRITABLE: &str = "SANDYARD_TEST_UNWRITABLE";

    /// Starts [`unwritable_launcher`] and gives its exit code, its output and its error output.
    fn unwritable(case: &str, output: Option<File>) -> (i32, String, String) {
        let guard = crate::yards::FORK_GUARD.read().unwrap();
        let mut launcher = std::process::Command::new(std::env::current_exe().unwrap());
        launcher
            .args([
                "--exact",
                "terminal::tests::an_output_that_cannot_be_written_is_named_and_the_run_is_stopped",
            ])
            .env(UNWRITABLE, case)
            .stdin(std::process::Stdio::null())
            .stdout(output.map_or_else(std::process::Stdio::piped, Into::into))
            .stderr(std::process::Stdio::piped());
        let launcher = launcher.spawn().unwrap();
        drop(guard);
        let shown = launcher.wait_with_output().unwrap();
        let text = |bytes| String::from_utf8(bytes).unwrap();
        (
            shown.status.code().unwrap(),
            text(shown.stdout),
            text(shown.stderr),
        )
    }

    /// An output on a full disk is no closed terminal. The launcher names the error on the error
    /// output, asks the supervisor once to stop the run, and ends with the end that the supervisor
    /// sends. Its words say nothing about that end, which comes in the words of the end. The control:
    /// the same output where it can be written asks nothing.
    #[test]
    fn an_output_that_cannot_be_written_is_named_and_the_run_is_stopped() {
        if let Some(case) = std::env::var_os(UNWRITABLE) {
            unwritable_launcher(case.to_str().unwrap());
        }
        let words = "\nsandyard: The output of the run cannot be written here. Could not show the \
                     output: No space left on device (os error 28).\n";
        let (code, _, errors) = unwritable("full output", None);
        assert_eq!((code, &*errors), (112, &*format!("[started]{words}said\n")));
        let (code, _, errors) = unwritable("null output", None);
        assert_eq!((code, &*errors), (2, "[started]said\n"));
    }

    /// When the error output is the one that cannot be written, nothing of Sandyard goes into the
    /// output, which belongs to the command: the exit code has to say it.
    #[test]
    fn the_words_about_an_error_output_that_cannot_be_written_never_go_to_the_output() {
        let (code, output, _) = unwritable("full errors", None);
        assert_eq!(code, 112, "{output}");
        assert!(output.ends_with("first\nsecond\n"), "{output:?}");
        assert!(!output.contains("sandyard"), "{output:?}");
    }

    /// A terminal that hangs up without ending the launcher, as after `nohup`, is a closed terminal,
    /// although it is no terminal any more when the write fails. Then nothing asks to stop the run,
    /// which another terminal may have by now.
    #[test]
    fn a_terminal_that_has_hung_up_is_a_closed_one_and_stops_nothing() {
        let (outer, inner) = private_terminal().unwrap();
        let guard = crate::yards::FORK_GUARD.read().unwrap();
        let mut launcher = std::process::Command::new(std::env::current_exe().unwrap());
        launcher
            .args([
                "--exact",
                "terminal::tests::an_output_that_cannot_be_written_is_named_and_the_run_is_stopped",
            ])
            .env(UNWRITABLE, "hung-up terminal")
            .stdin(std::process::Stdio::null())
            .stdout(inner)
            .stderr(std::process::Stdio::piped());
        let mut launcher = launcher.spawn().unwrap();
        drop((guard, launcher.stdin.take()));
        // The control: until it hangs up, the window shows what the command writes.
        let mut errors = launcher.stderr.take().unwrap();
        let mut said = [0; 9];
        errors.read_exact(&mut said).unwrap();
        assert_eq!(&said, b"[started]");
        drop(outer);
        let mut rest = String::new();
        errors.read_to_string(&mut rest).unwrap();
        let code = launcher.wait().unwrap().code();
        assert_eq!(code, Some(1), "{rest}");
        assert!(!rest.contains("sandyard"), "{rest}");
    }

    /// The words about cut output go to an output that is not a terminal as plain text, after what
    /// the command wrote there.
    #[test]
    fn the_words_about_cut_output_are_plain_where_there_is_no_terminal() {
        const INNER: &str = "SANDYARD_TEST_CUT_WORDS";
        if std::env::var_os(INNER).is_some() {
            let (yard, socket) = UnixStream::pair().unwrap();
            let mut frames = Vec::new();
            write_supervisor_message(&mut frames, &SupervisorMessage::Ready).unwrap();
            frames.extend(frame(Kind::ErrorOutput, b"\x1b[8msaid\n"));
            frames.extend(frame(Kind::Cut, &[]));
            let end = RunEnd {
                reason: EndReason::CommandExited,
                memory_cause: None,
                memory_held: None,
                memory_unwritten: None,
                exit_code: Some(3),
                signal: None,
                nono_audit: NonoAuditStatus::Intact,
                log_path: None,
                blocked_hints: Vec::new(),
            };
            write_supervisor_message(&mut frames, &SupervisorMessage::Ended { end }).unwrap();
            (&yard).write_all(&frames).unwrap();
            let channel = LauncherChannel {
                socket,
                has_tty: false,
                yard_has_tty: false,
                paced: false,
            };
            let end = connect_launcher_channel(channel, || ()).unwrap();
            drop(yard);
            let RunOutcome::Finished(end) = end else {
                panic!("{end:?}")
            };
            std::process::exit(end.exit_code.unwrap());
        }
        let guard = crate::yards::FORK_GUARD.read().unwrap();
        let launcher = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "terminal::tests::the_words_about_cut_output_are_plain_where_there_is_no_terminal",
            ])
            .env(INNER, "1")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        drop(guard);
        let shown = launcher.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&shown.stderr);
        assert_eq!(shown.status.code(), Some(3), "{err}");
        assert_eq!(err, format!("\x1b[8msaid\n{OUTPUT_CUT}"));
        assert_eq!(err.matches('\x1b').count(), 1, "{err:?}");
    }

    /// On a terminal, the words about cut output come after the reset that leaves the second
    /// screen, so the owner still sees them on the first one. The control: the redirected case in
    /// [`the_words_about_cut_output_are_plain_where_there_is_no_terminal`].
    #[test]
    fn the_words_about_cut_output_come_after_the_terminal_is_given_back() {
        use std::os::unix::process::CommandExt;
        const INNER: &str = "SANDYARD_TEST_CUT_WORDS_ON_A_TERMINAL";
        if std::env::var_os(INNER).is_some() {
            let (yard, socket) = UnixStream::pair().unwrap();
            let mut frames = Vec::new();
            write_supervisor_message(&mut frames, &SupervisorMessage::Ready).unwrap();
            frames.extend(frame(Kind::Output, b"\x1b[?1049hsecond screen\r\n"));
            frames.extend(frame(Kind::Cut, &[]));
            let end = RunEnd {
                reason: EndReason::CommandExited,
                memory_cause: None,
                memory_held: None,
                memory_unwritten: None,
                exit_code: Some(3),
                signal: None,
                nono_audit: NonoAuditStatus::Intact,
                log_path: None,
                blocked_hints: Vec::new(),
            };
            write_supervisor_message(&mut frames, &SupervisorMessage::Ended { end }).unwrap();
            (&yard).write_all(&frames).unwrap();
            let channel = LauncherChannel {
                socket,
                has_tty: true,
                yard_has_tty: true,
                paced: false,
            };
            let end = connect_launcher_channel(channel, || ()).unwrap();
            drop(yard);
            let RunOutcome::Finished(end) = end else {
                panic!("{end:?}")
            };
            std::process::exit(end.exit_code.unwrap());
        }
        let (outer, inner) = private_terminal().unwrap();
        // So narrow that the launcher asks the terminal nothing.
        let size = [24u16, 10, 0, 0].map(u16::to_ne_bytes).concat();
        resize(&outer, &size).unwrap();
        let mut launcher = std::process::Command::new(std::env::current_exe().unwrap());
        launcher
            .args([
                "--exact",
                "terminal::tests::the_words_about_cut_output_come_after_the_terminal_is_given_back",
            ])
            .env(INNER, "1")
            .stdin(inner.try_clone().unwrap())
            .stdout(inner.try_clone().unwrap())
            .stderr(inner);
        // SAFETY: between fork and exec only calls that take plain numbers and are safe there.
        unsafe {
            launcher.pre_exec(|| {
                if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let guard = crate::yards::FORK_GUARD.read().unwrap();
        let mut child = launcher.spawn().unwrap();
        drop(guard);
        // The launcher has the only inner end now, so the outer one ends with it.
        drop(launcher);
        let reader = thread::spawn(move || {
            let mut outer = outer;
            let mut shown = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match outer.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => shown.extend_from_slice(&buf[..n]),
                    Err(e) if e.raw_os_error() == Some(libc::EIO) => break,
                    Err(e) => panic!("{e}"),
                }
            }
            shown
        });
        let status = child.wait().unwrap();
        let shown = reader.join().unwrap();
        let shown = String::from_utf8_lossy(&shown).replace("\r\n", "\n");
        assert_eq!(status.code(), Some(3), "{shown:?}");
        let open = shown.find("\x1b[?1049h").expect(&shown);
        let leave = shown.find("\x1b[?1049l").expect(&shown);
        let words = shown.find(OUTPUT_CUT).expect(&shown);
        assert!(open < leave && leave < words, "{shown:?}");
        assert_eq!(shown.matches(OUTPUT_CUT).count(), 1, "{shown:?}");
    }

    #[test]
    fn takeover_counts_only_input_frames_that_have_not_gone_through_whole() {
        let mut outgoing = frame(Kind::Took, &[]);
        let mut unsent = UnsentInput::default();
        unsent.queue(&mut outgoing, b"one");
        outgoing.extend(frame(Kind::Size, &[0; SIZE_BYTES]));
        unsent.queue(&mut outgoing, b"four");
        assert_eq!(unsent.len(), 7);
        // Write through the control message and all but the last byte of the first input.
        unsent
            .send(&mut [0; HEADER * 2 + 2][..], &mut outgoing)
            .unwrap();
        assert_eq!(unsent.len(), 7);
        unsent.send(&mut [0; 1][..], &mut outgoing).unwrap();
        assert_eq!(unsent.len(), 4);
        unsent.send(io::sink(), &mut outgoing).unwrap();
        assert_eq!(unsent.len(), 0);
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

    /// A stop of the process, or the end of a child of another thread, interrupts a wait with a time
    /// limit like the signal here. The launcher must not be sent away for it.
    #[test]
    fn an_interruption_does_not_send_the_launcher_away() {
        use std::os::unix::thread::JoinHandleExt;
        extern "C" fn nothing(_: libc::c_int) {}

        let dir = tempfile::tempdir().unwrap();
        let yard = dir.path().join("yard");
        ensure_private_dir(&yard).unwrap();
        let lock = try_lock_yard(&yard).unwrap();
        let (launcher, here) = UnixStream::pair().unwrap();
        let waiting =
            thread::spawn(move || welcome(&here, &yard.join(".lock"), None, RunMode::Interactive));
        let handler = nothing as extern "C" fn(libc::c_int) as libc::sighandler_t;
        // SAFETY: the handler does nothing, and the other test with this signal has the same one.
        assert_ne!(
            unsafe { libc::signal(libc::SIGUSR2, handler) },
            libc::SIG_ERR
        );
        for _ in 0..10 {
            thread::sleep(Duration::from_millis(50));
            // SAFETY: the thread is not joined yet, so its handle is valid, also when it has ended.
            let sent = unsafe { libc::pthread_kill(waiting.as_pthread_t(), libc::SIGUSR2) };
            assert_eq!(sent, 0);
        }
        let first = frame(Kind::Lock, &[7; SIZE_BYTES]);
        let sent = send_files(&launcher, &first, &[lock.as_fd()]);
        let (size, _lock, line) = waiting.join().unwrap().unwrap();
        assert!(line.is_none());
        sent.unwrap();
        assert_eq!(size, [7; SIZE_BYTES]);
    }

    /// The same for a wait for several files. It is no answer of the yard, and no time-out.
    #[test]
    fn an_interruption_is_not_taken_for_a_time_out() {
        use std::os::unix::thread::JoinHandleExt;
        extern "C" fn nothing(_: libc::c_int) {}
        let handler = nothing as extern "C" fn(libc::c_int) as libc::sighandler_t;
        // SAFETY: the handler does nothing, and the other test with this signal has the same one.
        assert_ne!(
            unsafe { libc::signal(libc::SIGUSR2, handler) },
            libc::SIG_ERR
        );
        let (mut yard, socket) = UnixStream::pair().unwrap();
        let channel = LauncherChannel {
            socket,
            has_tty: false,
            yard_has_tty: false,
            paced: false,
        };
        let collecting = thread::spawn(move || run_exec_collect(channel, b""));
        let begin = Instant::now();
        let waiting = thread::spawn(|| wait_in_time(&mut [], Duration::from_secs(1)));
        for _ in 0..1200 {
            thread::sleep(Duration::from_millis(50));
            for thread in [collecting.as_pthread_t(), waiting.as_pthread_t()] {
                // SAFETY: neither thread is joined yet, so both handles are valid.
                assert_eq!(unsafe { libc::pthread_kill(thread, libc::SIGUSR2) }, 0);
            }
            // The interruptions do not prolong the limit either.
            if waiting.is_finished() {
                break;
            }
        }
        assert!(waiting.is_finished(), "it waits for ever");
        waiting.join().unwrap().unwrap();
        assert!(begin.elapsed() >= Duration::from_secs(1));
        let refusal = Refusal::new(RefusalKind::YardStopped, "answer");
        write_supervisor_message(&mut yard, &SupervisorMessage::Refused { refusal }).unwrap();
        let heard = collecting.join().unwrap().unwrap_err();
        assert_eq!(heard.message, "answer");
    }

    /// Ctrl-C during the check of the system ends such a wait at once. The mark for it belongs to the
    /// whole process, so this test runs once more in a process of its own.
    #[test]
    fn ctrl_c_ends_a_wait_with_a_time_limit_at_once() {
        const INSIDE: &str = "SANDYARD_TEST_CTRL_C";
        if std::env::var_os(INSIDE).is_none() {
            let name = "terminal::tests::ctrl_c_ends_a_wait_with_a_time_limit_at_once";
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", name, "--nocapture"])
                .env(INSIDE, "1")
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&out.stdout);
            assert!(out.status.success(), "{out:?}");
            assert!(said.contains("Ctrl-C was heard"), "{said}");
            return;
        }
        // A shell starts its background jobs with Ctrl-C ignored, and `hold` leaves that as it is.
        // SAFETY: takes plain numbers, and nothing else in this process cares about the signal.
        unsafe { libc::signal(libc::SIGINT, libc::SIG_DFL) };
        let late = LateEnd::hold();
        let (_silent, here) = UnixStream::pair().unwrap();
        let begin = Instant::now();
        let long = Duration::from_secs(20);
        let (tell, told) = std::sync::mpsc::channel();
        let waiting = thread::spawn(move || {
            tell.send(fs::read_link("/proc/thread-self").unwrap())
                .unwrap();
            let first = read_in_time(&here, long, || (&here).read(&mut [0]));
            // The mark is there before this one begins.
            (first, read_in_time(&here, long, || (&here).read(&mut [0])))
        });
        // Until the thread sleeps in its wait.
        let stat = Path::new("/proc").join(told.recv().unwrap()).join("stat");
        while !fs::read_to_string(&stat).unwrap().contains(") S ") {
            thread::sleep(Duration::from_millis(1));
        }
        // To this thread and not to the one that waits, as the kernel can choose too.
        // SAFETY: takes a plain number. `late` handles the signal.
        assert_eq!(unsafe { libc::raise(libc::SIGINT) }, 0);
        let (first, second) = waiting.join().unwrap();
        drop(late);
        assert_eq!(first.unwrap_err().kind(), ErrorKind::Interrupted);
        assert_eq!(second.unwrap_err().kind(), ErrorKind::Interrupted);
        assert!(begin.elapsed() < long / 2, "{:?}", begin.elapsed());
        println!("Ctrl-C was heard");
    }

    /// A connection to a launcher that does nothing by itself.
    type Connected = (
        TerminalSession,
        LauncherChannel,
        YardLock,
        tempfile::TempDir,
    );

    fn connected() -> Connected {
        connected_with(true)
    }

    fn connected_with(has_tty: bool) -> Connected {
        let dir = tempfile::tempdir().unwrap();
        let yard = dir.path().join("yard");
        ensure_private_dir(&yard).unwrap();
        let socket = dir.path().join("run/socket");
        let mut session = create_supervisor_io(&socket, RunMode::Interactive, has_tty).unwrap();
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
        assert_eq!(session.lost().unwrap(), Lost::default());
        session.send_message(&broken_run()).unwrap();
        assert_eq!((written, reader.join().unwrap()), (1 << 20, 1 << 20));
    }

    /// Writes so many bytes, or fewer when nobody makes room for more within the time.
    fn write_up_to(most: usize, to: OwnedFd, patience: Duration) -> usize {
        let mut to = never_wait(to.into()).unwrap();
        let mut written = 0;
        while written < most {
            let mut files = [watch(Some(&to), libc::POLLOUT)];
            wait_in_time(&mut files, patience).unwrap();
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
            wait_in_time(&mut gone, Duration::from_secs(10)).unwrap();
            assert!(session.client_disconnected().unwrap(), "{message:?}");
            // Far more than the terminal keeps, so somebody still reads it.
            let written = write_up_to(1 << 18, stdout, Duration::from_secs(10));
            assert_eq!(written, 1 << 18, "nobody reads the output any more");
            session.send_message(&broken_run()).unwrap();
        }
    }

    #[test]
    fn the_ready_notice_precedes_even_the_first_output_of_the_command() {
        let (mut session, mut launcher, _lock, _dir) = connected();
        let (_, stdout, _) = session.child_stdio().unwrap();
        File::from(stdout).write_all(b"first").unwrap();
        session
            .send_ready(
                "notice\r\n",
                &ReadyState {
                    sockets: crate::socket_wall::SocketWall::Blocked(
                        crate::socket_wall::WhyBlocked::NotTried,
                    ),
                    ..ReadyState::default()
                },
            )
            .unwrap();
        session.send_message(&broken_run()).unwrap();

        let mut all = Incoming::default();
        launcher.socket.read_to_end(&mut all.0).unwrap();
        assert_eq!(
            all.next().unwrap(),
            Some((
                Kind::SocketWall,
                vec![
                    crate::socket_wall::SocketWall::Blocked(
                        crate::socket_wall::WhyBlocked::NotTried,
                    )
                    .encode()
                ],
            ))
        );
        let (kind, bytes) = all.next().unwrap().unwrap();
        assert_eq!(parse(kind, &bytes).unwrap(), SupervisorMessage::Ready);
        assert_eq!(
            all.next().unwrap(),
            Some((Kind::ErrorOutput, b"notice\r\n".to_vec()))
        );
        let mut output = Vec::new();
        while let Some((kind, bytes)) = all.next().unwrap() {
            if kind == Kind::Output {
                output.extend(bytes);
            }
        }
        assert_eq!(output, b"first");
    }

    #[test]
    fn send_ready_carries_model_turned_off_socket_wall_and_servers_before_ready() {
        let (mut session, mut launcher, _lock, _dir) = connected();
        let shop = AllowedServer {
            host: "shop.example".to_owned(),
            port: 443,
        };
        let state = ReadyState {
            model_turned_off: true,
            sockets: crate::socket_wall::SocketWall::OwnOnly,
            servers: Some(vec![shop.clone()]),
        };
        let _ = session.child_stdio().unwrap();
        session.send_ready("", &state).unwrap();
        session.send_message(&broken_run()).unwrap();

        let mut all = Incoming::default();
        launcher.socket.read_to_end(&mut all.0).unwrap();
        assert_eq!(all.next().unwrap(), Some((Kind::ModelOff, Vec::new())));
        assert_eq!(
            all.next().unwrap(),
            Some((
                Kind::SocketWall,
                vec![crate::socket_wall::SocketWall::OwnOnly.encode()],
            ))
        );
        let (kind, bytes) = all.next().unwrap().unwrap();
        assert_eq!(kind, Kind::Servers);
        let servers: Vec<AllowedServer> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(servers, [shop]);
        let (kind, bytes) = all.next().unwrap().unwrap();
        assert_eq!(parse(kind, &bytes).unwrap(), SupervisorMessage::Ready);
    }

    /// A list that no frame can carry must not end the start: the launcher would refuse the frame.
    #[test]
    fn a_much_too_long_list_of_servers_is_not_sent() {
        a_much_too_long_list(connected(), "\r\n");
    }

    /// Without a terminal the line ends as in a file, like every other line of the start.
    #[test]
    fn the_words_for_a_much_too_long_list_end_with_a_plain_newline_without_a_terminal() {
        a_much_too_long_list(connected_with(false), "\n");
    }

    fn a_much_too_long_list(connected: Connected, newline: &str) {
        let (mut session, mut launcher, _lock, _dir) = connected;
        let _ = session.child_stdio().unwrap();
        let long = AllowedServer {
            host: "x".repeat(LONGEST_MESSAGE),
            port: 443,
        };
        let state = ReadyState {
            servers: Some(vec![long]),
            ..ReadyState::default()
        };
        session.send_ready("", &state).unwrap();
        session.send_message(&broken_run()).unwrap();
        let mut all = Incoming::default();
        launcher.socket.read_to_end(&mut all.0).unwrap();
        let mut kinds = Vec::new();
        while let Some((kind, bytes)) = all.next().unwrap() {
            if kind == Kind::ErrorOutput {
                assert_eq!(
                    String::from_utf8(bytes).unwrap(),
                    format!("{OLD_LIST}{newline}")
                );
            }
            if kind != Kind::InputCredit {
                kinds.push(kind);
            }
        }
        let want = [
            Kind::SocketWall,
            Kind::Message,
            Kind::ErrorOutput,
            Kind::Message,
        ];
        assert_eq!(kinds, want);
    }

    /// The owner changes the window while the last output still waits for the launcher.
    #[test]
    fn a_new_size_after_the_last_message_loses_nothing() {
        let (mut session, mut launcher, _lock, _dir) = connected();
        let (_, stdout, _) = session.child_stdio().unwrap();
        session.send_message(&SupervisorMessage::Ready).unwrap();
        // Full only when nobody has made room for this long. A busy computer can keep the thread
        // that takes the output waiting for a moment. Then all that was written would fit into
        // the connection, the thread would end, and the size would find it closed.
        let written = write_up_to(usize::MAX, stdout, Duration::from_secs(5));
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
    fn queued_port_changes_require_a_caller_still_waiting() {
        // A process that another test starts would keep the closed socket open for a moment.
        let _guard = crate::yards::FORK_GUARD.write().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("run/socket");
        let mut session = create_supervisor_io(&path, RunMode::Unattended, false).unwrap();
        let spec = PublishSpec {
            host_port: None,
            yard_port: 3000,
        };
        for publish in [true, false] {
            let pump = session.pump.as_mut().unwrap();
            pump.requests_enabled = true;
            let mut queue = |publish| {
                let (stream, caller) = UnixStream::pair().unwrap();
                stream.set_nonblocking(true).unwrap();
                let request = if publish {
                    PostClientRequest::Publish { spec }
                } else {
                    PostClientRequest::Unpublish { spec }
                };
                pump.dispatch_post_request(stream, request);
                caller
            };
            let expired = queue(publish);
            let waiting = queue(!publish);
            // Both were accepted before the first command gave up and closed its socket.
            drop(expired);
            let next = session.try_recv_request().unwrap();
            let expected = if publish {
                RunSocketRequest::Unpublish { spec }
            } else {
                RunSocketRequest::Publish { spec }
            };
            assert_eq!(next.request, expected);
            assert!(session.try_recv_request().is_none());
            drop(waiting);
        }
    }

    #[test]
    fn a_lost_port_reply_tells_the_owner_to_check_before_trying_again() {
        let request = RunSocketRequest::Publish {
            spec: PublishSpec {
                host_port: None,
                yard_port: 3000,
            },
        };
        for timeout in [true, false] {
            let (caller, mut yard) = UnixStream::pair().unwrap();
            if !timeout {
                yard.shutdown(std::net::Shutdown::Write).unwrap();
            }
            let err = call_run_socket(caller, &request, Duration::from_millis(20)).unwrap_err();
            let mut sent = Vec::new();
            yard.read_to_end(&mut sent).unwrap();
            assert_eq!(
                sent,
                frame(Kind::Request, &serde_json::to_vec(&request).unwrap())
            );
            assert_eq!(err.kind, RefusalKind::InternalError, "{err}");
            if timeout {
                let cause = io::Error::from_raw_os_error(libc::EAGAIN);
                assert!(err.message.contains(&cause.to_string()), "{err}");
            } else {
                assert_eq!(err.message, "The reply from the yard ended early.");
            }
            assert_eq!(err.hint.as_deref(), Some(PORTS_UNCONFIRMED));
        }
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

        // Before `enable_requests()`, everybody hears that this yard needs no new start.
        let command = ["echo".to_owned()];
        let exec = open_exec_session(&socket, &command, false, false).unwrap();
        for refusal in [
            open_port_stream(&socket, 3000).unwrap_err(),
            open_attach_session(&socket, false).unwrap_err(),
            run_exec_collect(exec, b"").unwrap_err(),
        ] {
            assert_eq!(refusal.kind, RefusalKind::YardStopped);
            assert_eq!(refusal.message, "The yard is just starting or stopping.");
            let hint = refusal.hint.unwrap();
            assert!(hint.starts_with("Run the same command again in a moment."));
        }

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
        wait_in_time(&mut pfds, Duration::from_secs(5)).unwrap();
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
        let mut child_out = File::from(child_out);
        child_out.write_all(b"early-chunk\n").unwrap();
        // The thread has the output when nothing is left to read. It reads it before it looks at
        // its orders again. The minute only ends a hang.
        let end = Instant::now() + Duration::from_secs(60);
        loop {
            let mut left: libc::c_int = 0;
            // SAFETY: the descriptor is open, and `left` is the live number that FIONREAD writes.
            check(unsafe { libc::ioctl(child_out.as_raw_fd(), libc::FIONREAD, &raw mut left) })
                .unwrap();
            if left == 0 {
                break;
            }
            assert!(Instant::now() < end, "nobody took the early output");
            thread::sleep(Duration::from_millis(1));
        }
        drop(child_out);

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

    #[test]
    fn the_slow_end_notice_of_a_test_is_not_command_output() {
        let dir = tempfile::tempdir().unwrap();
        let (_session, mut pump, _client) = idle_pump(dir.path());
        pump.mode = RunMode::Test;
        pump.speak_at = Some(Instant::now());
        pump.carry(&mut vec![0; CHUNK], Some(Duration::ZERO))
            .unwrap();
        let mut sent = Incoming(pump.to_launcher);
        let (kind, bytes) = sent.next().unwrap().unwrap();
        assert_eq!(kind, Kind::TestNotice);
        assert_eq!(bytes, END_IS_BEING_WRITTEN.as_bytes());
        assert_eq!(sent.next().unwrap(), None);
    }

    /// Ordinary error output, which launchers of every version show. It never replaces the last
    /// message, and an end that comes soon needs no such word.
    #[test]
    fn a_long_end_is_told_once_and_after_the_output() {
        let quiet = QUIET_END.as_millis() as u64;
        for (has_tty, pause, told) in [(false, 0, 0), (false, quiet * 2, 1), (true, quiet * 2, 1)] {
            let dir = tempfile::tempdir().unwrap();
            let yard = dir.path().join("yard");
            ensure_private_dir(&yard).unwrap();
            let socket = dir.path().join("run/socket");
            let mode = RunMode::Interactive;
            let mut session = create_supervisor_io(&socket, mode, has_tty).unwrap();
            let lock = try_lock_yard(&yard).unwrap();
            let place = socket.clone();
            let launcher = thread::spawn(move || handoff_yard_lock(&place, lock).unwrap());
            let _lock = session.receive_yard_lock(&yard.join(".lock")).unwrap();
            let mut launcher = launcher.join().unwrap();
            session.send_message(&SupervisorMessage::Ready).unwrap();
            let (stdin, stdout, stderr) = session.child_stdio().unwrap();
            File::from(stdout).write_all(b"the answer").unwrap();
            drop((stdin, stderr));

            // The control: nobody has said yet that the wall has ended.
            thread::sleep(Duration::from_millis(pause));
            assert!(!yard_has_stopped(&socket));
            session.tell_stopped();
            assert!(yard_has_stopped(&socket));
            thread::sleep(Duration::from_millis(pause));
            session.send_message(&broken_run()).unwrap();

            let mut all = Incoming::default();
            launcher.socket.read_to_end(&mut all.0).unwrap();
            let mut seen = Vec::new();
            while let Some((kind, content)) = all.next().unwrap() {
                if kind != Kind::InputCredit {
                    seen.push((kind, content));
                }
            }
            let last = seen.pop().unwrap();
            assert_eq!(parse(last.0, &last.1).unwrap(), broken_run());
            let ready = seen.remove(0);
            assert_eq!(parse(ready.0, &ready.1).unwrap(), SupervisorMessage::Ready);
            let mut wanted = vec![(Kind::Output, b"the answer".to_vec())];
            wanted.extend(
                (0..told).map(|_| (Kind::ErrorOutput, being_written(has_tty).into_bytes())),
            );
            assert_eq!(seen, wanted, "terminal: {has_tty}, pause: {pause} ms");
        }
    }

    /// The command can have stopped anywhere, and the launcher filters its error output and the line
    /// as one stream.
    #[test]
    fn no_unfinished_sequence_swallows_the_line_about_the_end() {
        let starts: [&[u8]; 14] = [
            b"",
            b"\x1b",
            b"\x1b[",
            b"\x1b[38;5",
            b"\x1b(",
            b"\x1b]0;half a title",
            b"\x1b]0;half a title\x1b",
            b"\x1bPhalf",
            b"\x1bXhalf",
            b"\x1b_half",
            b"\x1b^half",
            b"\x9b1",
            b"\x9d0;half",
            b"\x1b]0;half a letter\xe2\x82",
        ];
        for has_tty in [false, true] {
            let line = match has_tty {
                true => END_IS_BEING_WRITTEN.replace('\n', "\r\n"),
                false => END_IS_BEING_WRITTEN.to_owned(),
            };
            for start in starts {
                let mut filter = OutputFilter::new();
                assert_eq!(filter.filter(start), b"", "{start:?}");
                let shown = filter.filter(being_written(has_tty).as_bytes());
                assert_eq!(String::from_utf8(shown).unwrap(), line, "{start:?}");
                assert_eq!(filter.filter(b"after"), b"after", "{start:?}");
            }
            // Half a letter gets its sign, as ever.
            let mut filter = OutputFilter::new();
            assert_eq!(filter.filter(b"\xe2\x82"), b"");
            let shown = filter.filter(being_written(has_tty).as_bytes());
            assert_eq!(String::from_utf8(shown).unwrap(), format!("\u{fffd}{line}"));
        }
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

    /// A pump outside of its thread, with the session that gives it orders and the other end of its
    /// launcher. The command has ended its output, and the launcher has got nothing yet.
    fn idle_pump(dir: &Path) -> (TerminalSession, Pump, UnixStream) {
        let socket = dir.join("run/socket");
        let mut session = create_supervisor_io(&socket, RunMode::Unattended, false).unwrap();
        let mut pump = session.pump.take().unwrap();
        let (launcher, client) = UnixStream::pair().unwrap();
        launcher.set_nonblocking(true).unwrap();
        pump.launcher = Some(launcher);
        pump.outputs.clear();
        pump.begin();
        (session, pump, client)
    }

    /// 1 MiB of output waits, far more than the socket takes at once, when the launcher asks to
    /// leave. After the end of the yard, with the last message ordered or not yet, that changes
    /// nothing: the last message still comes, after all of the output. The control is a yard that
    /// goes on: there the launcher hears that it has left, and the rest of the output stays away.
    #[test]
    fn a_launcher_that_leaves_after_the_end_still_gets_the_last_message() {
        for (rest, last) in [(false, true), (true, true), (false, false)] {
            let dir = tempfile::tempdir().unwrap();
            let (mut session, mut pump, mut client) = idle_pump(dir.path());
            for chunk in vec![b'o'; 1024 * 1024].chunks(CHUNK) {
                pump.say(&frame(Kind::Output, chunk));
            }
            client.write_all(&frame(Kind::Detach, &[])).unwrap();
            let mut message = Vec::new();
            write_supervisor_message(&mut message, &broken_run()).unwrap();
            let (orders, mut bell) = session.orders.take().unwrap();
            let (done, all_done) = channel();
            if rest {
                orders.send(Order::Rest(Instant::now(), done)).unwrap();
            } else if last {
                orders.send(Order::Last(message.clone())).unwrap();
            }
            // Nobody reads during the first round, so it hears the wish while output still waits.
            assert!(pump.take_orders());
            pump.carry(&mut vec![0; CHUNK], Some(Duration::from_secs(5)))
                .unwrap();
            let pump = thread::spawn(move || pump.run());
            let reader = thread::spawn(move || {
                let mut all = Incoming::default();
                let _ = client.read_to_end(&mut all.0);
                let mut kinds = Vec::new();
                while let Ok(Some((kind, content))) = all.next() {
                    kinds.push((kind, content.len()));
                }
                kinds
            });
            if rest {
                all_done.recv_timeout(LAST_OUTPUT * 2).unwrap();
                orders.send(Order::Last(message.clone())).unwrap();
                let _ = bell.write_all(b".");
            }
            let got = reader.join().unwrap();
            // The pump of a yard that goes on ends only now, without orders.
            drop((orders, bell));
            pump.join().unwrap().unwrap();
            let output: usize = (got.iter())
                .filter(|(kind, _)| *kind == Kind::Output)
                .map(|(_, length)| length)
                .sum();
            let end = got.last().unwrap().0;
            if last {
                assert_eq!((end, output), (Kind::Message, 1024 * 1024), "rest {rest}");
            } else {
                assert!(end == Kind::Detached && output < 1024 * 1024, "{end:?}");
            }
        }
    }

    /// The old launcher hangs up and a new one attaches before the pump wakes up once. While the
    /// command leaves a full piece of input unread, `poll` reports only the hang-up of the old one,
    /// without anything to read, and that must not end the connection of the new one.
    #[test]
    fn a_new_attach_survives_the_hang_up_of_the_old_launcher() {
        for unread in [0, CHUNK] {
            let dir = tempfile::tempdir().unwrap();
            let (mut session, mut pump, old) = idle_pump(dir.path());
            let door = session.door.take().unwrap();
            door.set_nonblocking(true).unwrap();
            pump.door = Some(door);
            pump.requests_enabled = true;
            pump.to_command.extend(vec![b'i'; unread]);
            let mut new = UnixStream::connect(dir.path().join("run/socket")).unwrap();
            let request = br#"{"op":"attach","has_tty":false,"size":[],"paced":true}"#;
            new.write_all(&frame(Kind::Request, request)).unwrap();
            drop(old);
            let mut buffer = vec![0; CHUNK];
            // The first round takes the new launcher, the second one answers it.
            for _ in 0..2 {
                pump.carry(&mut buffer, Some(Duration::from_secs(5)))
                    .unwrap();
                assert!(pump.launcher.is_some(), "{unread} bytes unread");
            }
            new.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut head = [0; HEADER];
            new.read_exact(&mut head).unwrap();
            assert_eq!(header(head).unwrap().0, Kind::Taken);
        }
    }

    /// The supervisor allows requests a moment before it says `Ready`. An attach in between hears that
    /// the yard is just starting, and one after it gets exactly one `Ready`. A second one would take
    /// the terminal of the owner twice and leave it raw at the end.
    #[test]
    fn an_attach_gets_one_ready_also_when_it_comes_before_the_one_of_the_start() {
        let dir = tempfile::tempdir().unwrap();
        let (mut session, mut pump, _launcher) = idle_pump(dir.path());
        pump.ready = false;
        let door = session.door.take().unwrap();
        door.set_nonblocking(true).unwrap();
        pump.door = Some(door);
        let turns = |pump: &mut Pump| {
            assert!(pump.take_orders());
            for _ in 0..3 {
                pump.carry(&mut vec![0; CHUNK], Some(Duration::from_millis(100)))
                    .unwrap();
            }
        };
        let attach = || {
            let mut new = UnixStream::connect(dir.path().join("run/socket")).unwrap();
            let request = br#"{"op":"attach","has_tty":true,"size":[],"paced":true}"#;
            new.write_all(&frame(Kind::Request, request)).unwrap();
            new
        };
        let messages = |stream: &UnixStream| {
            stream.set_nonblocking(true).unwrap();
            let mut all = Incoming::default();
            let _ = (&mut &*stream).read_to_end(&mut all.0);
            let mut messages = Vec::new();
            while let Some((kind, content)) = all.next().unwrap() {
                if kind == Kind::Message {
                    messages.push(parse(kind, &content).unwrap());
                }
            }
            messages
        };
        session.enable_requests().unwrap();
        turns(&mut pump);
        let early = attach();
        turns(&mut pump);
        session.send_message(&SupervisorMessage::Ready).unwrap();
        turns(&mut pump);
        let late = attach();
        turns(&mut pump);
        let answer = messages(&early);
        assert!(
            matches!(&answer[..], [SupervisorMessage::Refused { refusal }]
                if refusal.message == "The yard is just starting or stopping."),
            "{answer:?}"
        );
        let answer = messages(&late);
        assert!(
            matches!(answer[..], [SupervisorMessage::Ready]),
            "{answer:?}"
        );
    }

    /// More have come than there is room for, and only then does the pump get a turn, as after a
    /// pause of the computer. Everyone who has sent a request is heard. When nobody has sent one,
    /// the limit holds: the oldest go, and only as many stay as there is room for.
    #[test]
    fn more_requests_than_places_are_all_heard_and_silent_ones_still_make_room() {
        const MORE: usize = 2 * MAX_PENDING_POST_CLIENTS + 3;
        for silent in [0, MORE] {
            let dir = tempfile::tempdir().unwrap();
            let (mut session, mut pump, _launcher) = idle_pump(dir.path());
            let door = session.door.take().unwrap();
            door.set_nonblocking(true).unwrap();
            pump.door = Some(door);
            pump.requests_enabled = true;
            let (heard, requests) = channel();
            pump.requests_tx = heard;
            let come = || UnixStream::connect(dir.path().join("run/socket")).unwrap();
            let quiet: Vec<_> = (0..silent).map(|_| come()).collect();
            let port = |i: usize| 5000 + i as u16;
            let clients: Vec<_> = (0..MORE)
                .map(|i| {
                    let mut client = come();
                    let request = format!(r#"{{"op":"open_port","port":{}}}"#, port(i));
                    client
                        .write_all(&frame(Kind::Request, request.as_bytes()))
                        .unwrap();
                    client
                })
                .collect();
            let mut buffer = vec![0; CHUNK];
            // More turns than anybody needs. The last ones find nothing to do.
            for _ in 0..3 * MORE {
                pump.carry(&mut buffer, Some(Duration::from_millis(5)))
                    .unwrap();
                assert!(pump.pending_clients.len() <= MAX_PENDING_POST_CLIENTS);
            }
            let ports: Vec<_> = (requests.try_iter())
                .map(|accepted| match accepted.request {
                    RunSocketRequest::OpenPort { port } => port,
                    other => panic!("{other:?}"),
                })
                .collect();
            assert_eq!(ports, (0..MORE).map(port).collect::<Vec<_>>(), "{silent}");
            // The control: those who say nothing do not keep their place.
            let gone = |client: &UnixStream| {
                client.set_nonblocking(true).unwrap();
                matches!((&*client).read(&mut [0]), Ok(0))
            };
            let left = quiet.iter().filter(|client| !gone(client)).count();
            assert!(left <= MAX_PENDING_POST_CLIENTS, "{left} silent ones stay");
            drop(clients);
        }
    }

    type Calls = std::sync::Arc<Mutex<Vec<&'static str>>>;

    /// The same for a program that waits, with the writing end of its pipe, and with a list of what the
    /// supervisor was told.
    fn waited_pump(dir: &Path) -> (TerminalSession, Pump, UnixStream, io::PipeWriter, Calls) {
        let (session, mut pump, client) = idle_pump(dir);
        let (hear, say) = io::pipe().unwrap();
        let calls = Calls::default();
        let call = |name| {
            let calls = calls.clone();
            move || calls.lock().unwrap().push(name)
        };
        pump.mode = RunMode::WaitedFor;
        pump.line = Some(File::from(OwnedFd::from(hear)));
        pump.caller = Some(Caller {
            stop: Box::new(call("stop")),
            gone: Box::new(call("gone")),
        });
        (session, pump, client, say, calls)
    }

    /// One letter is an order to stop, and only a pipe that ends without one says that the program is
    /// dead. The connection with the input is full in each case, and nobody reads it.
    #[test]
    fn a_letter_says_stop_and_only_the_end_without_one_says_dead() {
        for (letters, hangs_up, runs, expected) in [
            (1, false, false, vec!["stop"]),
            (1, true, false, vec!["stop"]),
            (3, true, false, vec!["stop"]),
            (0, true, false, vec!["gone"]),
            (0, false, false, vec![]),
            (1, false, true, vec!["yard"]),
            (1, true, true, vec!["yard"]),
            (0, true, true, vec!["gone"]),
        ] {
            let what = format!("{letters} letters, hangs up: {hangs_up}, runs: {runs}");
            let dir = tempfile::tempdir().unwrap();
            let (mut session, mut pump, mut client, mut say, calls) = waited_pump(dir.path());
            let (orders, _bell) = session.orders.as_mut().unwrap();
            let yard = calls.clone();
            let end = YardEnd(Box::new(move |_| yard.lock().unwrap().push("yard")));
            if runs {
                orders.send(Order::EndWithTerminal(end)).unwrap();
            }
            pump.to_command.extend(vec![b'i'; CHUNK]);
            client.set_nonblocking(true).unwrap();
            let text = frame(Kind::Input, &[b'i'; CHUNK]);
            while client.write(&text).is_ok() {}

            say.write_all(&b"sss"[..letters]).unwrap();
            let say = (!hangs_up).then_some(say);
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut turns = 0;
            let mut seen_at = None;
            loop {
                assert!(pump.take_orders(), "{what}");
                pump.carry(&mut vec![0; CHUNK], Some(Duration::from_millis(50)))
                    .unwrap();
                turns += 1;
                if expected.is_empty() {
                    if turns >= 3 {
                        break;
                    }
                } else {
                    if seen_at.is_none() && !calls.lock().unwrap().is_empty() {
                        seen_at = Some(turns);
                    }
                    if seen_at.is_some_and(|at| turns >= at + 2) || Instant::now() >= deadline {
                        break;
                    }
                }
            }
            assert_eq!(*calls.lock().unwrap(), expected, "{what}");
            assert_eq!(pump.line.is_none(), !expected.is_empty(), "{what}");
            // The run itself goes on, and so does the connection.
            assert!(pump.launcher.is_some(), "{what}");
            drop(say);
        }
    }

    /// The order came during the start, and the supervisor has not taken it before the command could
    /// run. Then the yard ends at once.
    #[test]
    fn a_stop_during_the_start_also_ends_a_yard_that_begins_just_then() {
        let dir = tempfile::tempdir().unwrap();
        let (mut session, mut pump, _client, mut say, calls) = waited_pump(dir.path());
        say.write_all(b"s").unwrap();
        pump.hear_the_caller();
        assert_eq!(*calls.lock().unwrap(), ["stop"]);
        let yard = calls.clone();
        let end = YardEnd(Box::new(move |_| yard.lock().unwrap().push("yard")));
        let (orders, _bell) = session.orders.as_mut().unwrap();
        orders.send(Order::EndWithTerminal(end)).unwrap();
        assert!(pump.take_orders());
        assert_eq!(*calls.lock().unwrap(), ["stop", "yard"]);
    }

    /// A command that still reads would wait for ever, so the yard ends. One that has closed its input goes
    /// on, and so does every run that another terminal has taken over since. Nobody gets an end of input.
    #[test]
    fn a_broken_input_ends_the_yard_only_for_the_current_launcher_and_a_reader() {
        for (reads, taken_over, expected) in [
            (true, false, vec![EndedBy::BrokenInput]),
            (false, false, vec![]),
            (true, true, vec![]),
        ] {
            let what = format!("reads: {reads}, taken over: {taken_over}");
            let dir = tempfile::tempdir().unwrap();
            let (mut session, mut pump, mut old) = idle_pump(dir.path());
            let (command, input) = io::pipe().unwrap();
            let mut command = reads.then_some(command);
            pump.input = Some(File::from(OwnedFd::from(input)));
            pump.door = session.door.take();
            pump.door.as_ref().unwrap().set_nonblocking(true).unwrap();
            pump.requests_enabled = true;
            let ended = std::sync::Arc::new(Mutex::new(Vec::new()));
            let yard = ended.clone();
            let end = YardEnd(Box::new(move |by| yard.lock().unwrap().push(by)));
            let (orders, _bell) = session.orders.as_mut().unwrap();
            orders.send(Order::EndWithTerminal(end)).unwrap();
            assert!(pump.take_orders());

            let mut new = taken_over.then(|| {
                let mut new = UnixStream::connect(dir.path().join("run/socket")).unwrap();
                let request = br#"{"op":"attach","has_tty":false,"size":[],"paced":true}"#;
                new.write_all(&frame(Kind::Request, request)).unwrap();
                new
            });
            let turn = |pump: &mut Pump| {
                pump.carry(&mut vec![0; CHUNK], Some(Duration::from_millis(100)))
                    .unwrap();
            };
            if let Some(new) = &mut new {
                turn(&mut pump);
                turn(&mut pump);
                new.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut head = [0; HEADER];
                new.read_exact(&mut head).unwrap();
                assert_eq!(header(head).unwrap().0, Kind::Taken, "{what}");
            }
            // The old one may be closed already.
            let _ = old.write_all(&frame(Kind::InputFailed, &[]));
            for _ in 0..3 {
                turn(&mut pump);
            }
            assert_eq!(*ended.lock().unwrap(), expected, "{what}");
            assert!(pump.launcher.is_some() && !pump.input_ended, "{what}");
            assert_eq!(pump.end_yard.is_some(), expected.is_empty(), "{what}");
            // Whoever reads still waits, and gets what the new terminal sends.
            if let (Some(command), Some(new)) = (&mut command, &mut new) {
                new.write_all(&frame(Kind::Input, b"more")).unwrap();
                turn(&mut pump);
                turn(&mut pump);
                let mut got = [0; 4];
                command.read_exact(&mut got).unwrap();
                assert_eq!(&got, b"more");
            }
        }
    }

    #[test]
    fn a_write_only_pipe_is_empty_input_even_while_its_reader_is_open() {
        let (mut reader, mut writer) = io::pipe().unwrap();
        let (mut input, separate) = task_input(writer.as_fd()).unwrap();
        assert!(separate.is_none());
        let mut files = [watch(Some(&input), libc::POLLIN)];
        wait_in_time(&mut files, Duration::from_millis(100)).unwrap();
        assert_eq!(files[0].revents, libc::POLLIN);
        assert_eq!(input.read(&mut [0]).unwrap(), 0);
        writer.write_all(b"x").unwrap();
        let mut byte = [0];
        reader.read_exact(&mut byte).unwrap();
        assert_eq!(&byte, b"x");
    }

    /// Two waiters saw the same byte. The first took it between the second one's poll and read.
    #[test]
    fn a_second_waiter_does_not_block_on_a_shared_pipe() {
        let (mut first, mut writer) = io::pipe().unwrap();
        let flags = || {
            // SAFETY: first is an open pipe and F_GETFL takes no further argument.
            check(unsafe { libc::fcntl(first.as_raw_fd(), libc::F_GETFL) }).unwrap()
        };
        let before = flags();
        let (given, separate) = task_input(first.as_fd()).unwrap();
        let mut second = separate.unwrap();
        assert_eq!(flags(), before);
        writer.write_all(b"a").unwrap();
        let mut readers = [
            watch(Some(&first), libc::POLLIN),
            watch(Some(&given), libc::POLLIN),
        ];
        wait_in_time(&mut readers, Duration::from_secs(2)).unwrap();
        assert!(readers.iter().all(|r| r.revents == libc::POLLIN));
        first.read_exact(&mut [0]).unwrap();

        let (tx, rx) = channel();
        let reader = thread::spawn(move || {
            let result = second.read(&mut [0]).map_err(|e| e.kind());
            tx.send(result).unwrap();
            second
        });
        let result = rx.recv_timeout(Duration::from_secs(2));
        // Release even a broken reader before asserting, and prove that real data still passes.
        writer.write_all(b"b").unwrap();
        let mut second = reader.join().unwrap();
        assert_eq!(result, Ok(Err(ErrorKind::WouldBlock)));
        let mut byte = [0];
        second.read_exact(&mut byte).unwrap();
        assert_eq!(&byte, b"b");
        drop(writer);
        // A sibling test calling `fork` holds a copy of `writer` until `exec`, so a nonblocking
        // read right after `drop(writer)` can briefly return `WouldBlock` before EOF arrives.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match second.read(&mut byte) {
                Ok(n) => {
                    assert_eq!(n, 0);
                    break;
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    assert!(
                        !left.is_zero(),
                        "shared pipe did not reach EOF after writer closed"
                    );
                    let mut files = [watch(Some(&second), libc::POLLIN)];
                    wait_in_time(&mut files, left).unwrap();
                }
                Err(error) => panic!("unexpected read error after writer closed: {error}"),
            }
        }
    }

    /// The window of an interactive run closes while its command waits for more input. The order to
    /// stop needs a moment, and until then the command hears no end of its input. The control is a
    /// launcher that sends the end before it goes.
    #[test]
    fn a_launcher_that_goes_gives_the_command_of_its_run_no_end_of_input() {
        for sends_end in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let (mut session, mut pump, mut client) = idle_pump(dir.path());
            (pump.mode, pump.detached_mode) = (RunMode::Interactive, false);
            let (stdin, input) = io::pipe().unwrap();
            pump.input = Some(File::from(OwnedFd::from(input)));
            let ended = std::sync::Arc::new(Mutex::new(Vec::new()));
            let yard = ended.clone();
            let end = YardEnd(Box::new(move |by| yard.lock().unwrap().push(by)));
            let (orders, _bell) = session.orders.as_mut().unwrap();
            orders.send(Order::EndWithTerminal(end)).unwrap();
            assert!(pump.take_orders());
            if sends_end {
                client.write_all(&frame(Kind::InputEnd, &[])).unwrap();
            }
            drop(client);
            while pump.launcher.is_some() {
                pump.carry(&mut vec![0; CHUNK], Some(Duration::from_secs(5)))
                    .unwrap();
            }
            assert_eq!(*ended.lock().unwrap(), [EndedBy::Launcher], "{sends_end}");
            assert_eq!(pump.input.is_none(), sends_end);
            let mut files = [watch(Some(&stdin), libc::POLLIN)];
            let limit = if sends_end {
                Duration::from_secs(10)
            } else {
                Duration::ZERO
            };
            wait_in_time(&mut files, limit).unwrap();
            assert_eq!(files[0].revents & libc::POLLHUP != 0, sends_end);
        }
    }

    /// The launcher of a run that goes on alone is killed while the command still reads its input.
    /// The command gets an end after a part, so the supervisor hears that the rest is lost, and not
    /// later than the command. The controls are a launcher that has sent the end, a command that has
    /// closed its input, and a launcher that is let go because it takes no output.
    #[test]
    fn a_cut_off_input_is_told_and_only_then() {
        for (mode, sends_end, reads, hangs) in [
            (RunMode::Unattended, false, true, false),
            (RunMode::WaitedFor, false, true, false),
            (RunMode::Unattended, false, true, true),
            (RunMode::Unattended, true, true, false),
            (RunMode::Unattended, true, true, true),
            (RunMode::Unattended, false, false, false),
        ] {
            let what = format!("{mode:?}, end: {sends_end}, reads: {reads}, hangs: {hangs}");
            let dir = tempfile::tempdir().unwrap();
            let (mut session, mut pump, mut client) = idle_pump(dir.path());
            pump.mode = mode;
            let (stdin, input) = io::pipe().unwrap();
            let mut stdin = reads.then_some(stdin);
            pump.input = Some(File::from(OwnedFd::from(input)));
            client.write_all(&frame(Kind::Input, b"a part")).unwrap();
            if sends_end {
                client.write_all(&frame(Kind::InputEnd, &[])).unwrap();
            }
            let turn = |pump: &mut Pump| {
                pump.carry(&mut vec![0; CHUNK], Some(Duration::from_millis(100)))
                    .unwrap();
            };
            turn(&mut pump);
            assert_eq!(session.lost().unwrap(), Lost::default(), "{what}");
            if hangs {
                pump.let_go();
            } else {
                drop(client);
                while pump.launcher.is_some() {
                    turn(&mut pump);
                }
            }
            let lost = Lost {
                output: hangs,
                input: !sends_end && reads,
            };
            assert_eq!(session.lost().unwrap(), lost, "{what}");
            assert_eq!(session.lost().unwrap(), Lost::default(), "{what}: once");
            // The run goes on, and its command has the part and then an end.
            for _ in 0..3 {
                turn(&mut pump);
            }
            if let Some(stdin) = &mut stdin {
                let mut got = Vec::new();
                stdin.read_to_end(&mut got).unwrap();
                assert_eq!(got, b"a part", "{what}");
            }
        }
    }

    /// More waits than one look takes, and the end of the run can be the last of it.
    #[test]
    fn a_broken_input_counts_only_after_everything_that_waited() {
        let (mut supervisor, socket) = UnixStream::pair().unwrap();
        supervisor.write_all(&vec![b'o'; CHUNK + 10]).unwrap();
        let mut broken = Some(BrokenInput::new(ErrorKind::ConnectionReset.into(), &socket));
        // This one came later.
        supervisor.write_all(b"later").unwrap();
        assert!(BrokenInput::take_due(&mut broken).is_none());
        BrokenInput::heard(&mut broken, CHUNK);
        assert!(BrokenInput::take_due(&mut broken).is_none());
        BrokenInput::heard(&mut broken, 15);
        let error = BrokenInput::take_due(&mut broken).unwrap();
        assert_eq!(error.kind(), ErrorKind::ConnectionReset);
        assert!(BrokenInput::take_due(&mut broken).is_none());
        // Nothing waits, so nothing holds it back.
        let mut broken = Some(BrokenInput::new(error, &supervisor));
        assert!(BrokenInput::take_due(&mut broken).is_some());
    }

    /// `attach` would take the output and the end away from a program that waits. A dead one needs
    /// neither.
    #[test]
    fn attach_is_refused_only_while_a_program_waits() {
        for waits in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let (mut session, mut pump, _client, say, _calls) = waited_pump(dir.path());
            let run_id = RunId::new("20261228T142731-188-120d7164").unwrap();
            pump.run_id = Some(run_id);
            let door = session.door.take().unwrap();
            door.set_nonblocking(true).unwrap();
            pump.door = Some(door);
            pump.requests_enabled = true;
            let _say = waits.then_some(say);
            if !waits {
                pump.hear_the_caller();
            }
            let mut new = UnixStream::connect(dir.path().join("run/socket")).unwrap();
            let request = br#"{"op":"attach","has_tty":false,"size":[],"paced":true}"#;
            new.write_all(&frame(Kind::Request, request)).unwrap();
            let mut buffer = vec![0; CHUNK];
            for _ in 0..2 {
                pump.carry(&mut buffer, Some(Duration::from_secs(5)))
                    .unwrap();
            }
            new.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut head = [0; HEADER];
            new.read_exact(&mut head).unwrap();
            let (kind, length) = header(head).unwrap();
            if !waits {
                assert_eq!(kind, Kind::Taken);
                continue;
            }
            let mut body = vec![0; length];
            new.read_exact(&mut body).unwrap();
            let SupervisorMessage::Refused { refusal } = parse(kind, &body).unwrap() else {
                panic!("no refusal");
            };
            assert_eq!(refusal.code, "waited-for");
            assert_eq!(
                refusal.hint.as_deref(),
                Some(
                    "To look on: sandyard log --follow --run 20261228T142731-188-120d7164\n\
                     To end the run: sandyard stop --run 20261228T142731-188-120d7164"
                )
            );
            assert!(pump.launcher.is_some());
        }
    }

    /// Nobody joins in or opens something, whatever they ask for. The same door lets others in.
    #[test]
    fn a_test_refuses_every_request_whatever_it_is() {
        let run = RunId::new("20261228T142731-188-120d7164").unwrap();
        let requests = [
            r#"{"op":"attach","has_tty":false,"size":[],"paced":true}"#,
            r#"{"op":"open_exec","command":["sh"],"has_tty":false}"#,
            r#"{"op":"open_exec","command":["sh"],"has_tty":false,"shell":true}"#,
            r#"{"op":"open_port","port":8000}"#,
            r#"{"op":"publish","spec":{"host_port":null,"yard_port":8000}}"#,
            r#"{"op":"unpublish","spec":{"host_port":null,"yard_port":8000}}"#,
            r#"{"op":"sync","project":PROJECT,"branch":"main","place":PLACE}"#,
        ];
        let project = crate::yards::tests::record_project(Path::new("/p"));
        let project = serde_json::to_string(&project).unwrap();
        let place = serde_json::to_string(&Place::default()).unwrap();
        for mode in [RunMode::Test, RunMode::Unattended] {
            let dir = tempfile::tempdir().unwrap();
            let (mut session, mut pump, _client) = idle_pump(dir.path());
            (pump.mode, pump.run_id) = (mode, Some(run.clone()));
            let door = session.door.take().unwrap();
            door.set_nonblocking(true).unwrap();
            pump.door = Some(door);
            // Also when the supervisor lets requests in by mistake.
            pump.requests_enabled = true;
            for request in requests {
                let request = request.replace("PROJECT", &project);
                let request = request.replace("PLACE", &place);
                let mut new = UnixStream::connect(dir.path().join("run/socket")).unwrap();
                new.write_all(&frame(Kind::Request, request.as_bytes()))
                    .unwrap();
                for _ in 0..2 {
                    pump.carry(&mut vec![0; CHUNK], Some(Duration::from_millis(200)))
                        .unwrap();
                }
                let is_attach = request.contains("attach");
                let passed_on = session.try_recv_request().is_some();
                if mode != RunMode::Test {
                    assert_eq!(passed_on, !is_attach, "{request}");
                    continue;
                }
                assert!(!passed_on, "{request}");
                new.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut head = [0; HEADER];
                new.read_exact(&mut head).unwrap();
                let (kind, length) = header(head).unwrap();
                let mut body = vec![0; length];
                new.read_exact(&mut body).unwrap();
                let SupervisorMessage::Refused { refusal } = parse(kind, &body).unwrap() else {
                    panic!("no refusal of {request}");
                };
                assert_eq!(refusal.code, "closed-test", "{request}");
                let hint = format!("To end it: sandyard stop --run {run}");
                assert_eq!(refusal.hint, Some(hint));
            }
            // Only the last viewer of the ordinary run has taken it over.
            let nobody_came = session.drain_session_events().is_empty();
            assert_eq!(nobody_came, mode == RunMode::Test);
        }
    }

    /// A task goes on when its caller dies, and a test does not. Before the command may run the
    /// supervisor hears of it, and after that the yard ends at once.
    #[test]
    fn a_test_ends_with_its_caller_however_that_one_goes() {
        type Leave = fn(&mut Pump, &mut Option<UnixStream>, &mut Option<io::PipeWriter>);
        let ways: [(&str, Leave, &str); 4] = [
            (
                "a letter",
                |_, _, say| say.as_ref().unwrap().write_all(b"s").unwrap(),
                "stop",
            ),
            ("a dead caller", |_, _, say| *say = None, "gone"),
            ("a closed connection", |_, client, _| *client = None, ""),
            (
                "an order to detach",
                |_, client, _| {
                    let order = frame(Kind::Detach, &[]);
                    client.as_mut().unwrap().write_all(&order).unwrap();
                },
                "",
            ),
        ];
        for (way, leave, in_a_task) in ways {
            for (mode, runs) in [
                (RunMode::Test, false),
                (RunMode::Test, true),
                (RunMode::WaitedFor, false),
            ] {
                let dir = tempfile::tempdir().unwrap();
                let (_session, mut pump, client, say, calls) = waited_pump(dir.path());
                (pump.mode, pump.detached_mode) = (mode, mode.goes_on_alone());
                let (mut client, mut say) = (Some(client), Some(say));
                let ended = calls.clone();
                let end = YardEnd(Box::new(move |by| {
                    assert_eq!(by, EndedBy::Launcher);
                    ended.lock().unwrap().push("yard");
                }));
                (pump.command_may_run, pump.end_yard) = (runs, Some(end));
                leave(&mut pump, &mut client, &mut say);
                pump.carry(&mut vec![0; CHUNK], Some(Duration::from_secs(5)))
                    .unwrap();
                let expected = match (mode, runs) {
                    (RunMode::Test, true) => "yard",
                    (RunMode::Test, false) => "stop",
                    _ => in_a_task,
                };
                let calls = calls.lock().unwrap().join(" ");
                assert_eq!(calls, expected, "{way}, {mode:?}, {runs}");
            }
        }
    }

    /// The launcher of a test brings both locks and the pipe. One that forgets the lock of the yard does
    /// not count, and the next one with everything does. The command reads the end of its input at once.
    #[test]
    fn a_test_begins_only_with_the_lock_of_the_agents_yard() {
        let dir = tempfile::tempdir().unwrap();
        let [test, yard, other] = ["test", "yard", "other"].map(|name| {
            let place = dir.path().join(name);
            ensure_private_dir(&place).unwrap();
            place
        });
        let socket = dir.path().join("run/socket");
        let mut session = create_supervisor_io(&socket, RunMode::Test, false).unwrap();
        let place = socket.clone();
        let (own, agents) = (test.join(".lock"), yard.join(".lock"));
        let locks = [&test, &yard, &other].map(|place| try_lock_yard(place).unwrap());
        let launcher = thread::spawn(move || {
            let [test, yard, other] = &locks;
            let (hear, say) = io::pipe().unwrap();
            let (_lost, warn) = io::pipe().unwrap();
            let pipes = [hear.as_fd(), warn.as_fd()];
            hand_over(&place, &[test], &pipes).unwrap_err();
            // The lock of another yard.
            hand_over(&place, &[test, other], &pipes).unwrap_err();
            let channel = hand_over(&place, &[test, yard], &pipes).unwrap();
            (channel, say, _lost)
        });
        let (_lock, agent) = session.receive_locks(&own, Some(&agents)).unwrap();
        let _alive = launcher.join().unwrap();
        // The launcher has let go of its own handles, and the yard is still taken.
        assert!(try_lock_yard(&yard).is_err());
        crate::yards::tests::release(agent.unwrap());
        let (stdin, _out, _err) = session.child_stdio().unwrap();
        let mut files = [watch(Some(&stdin), libc::POLLIN)];
        wait(&mut files, Some(Duration::from_secs(5)), None).unwrap();
        assert_eq!(File::from(stdin).read(&mut [0; 1]).unwrap(), 0);
    }

    /// A test has no input, so the supervisor never grants input credit for it, neither at `Ready`
    /// nor after stray `Input` frames, while a waited-for task grants credit as its control.
    #[test]
    fn a_test_grants_no_input_credit_and_ignores_input() {
        for mode in [RunMode::Test, RunMode::WaitedFor] {
            let dir = tempfile::tempdir().unwrap();
            let [test, yard] = ["test", "yard"].map(|name| {
                let place = dir.path().join(name);
                ensure_private_dir(&place).unwrap();
                place
            });
            let socket = dir.path().join("run/socket");
            let mut session = create_supervisor_io(&socket, mode, false).unwrap();
            let place = socket.clone();
            let (own, agents) = (test.join(".lock"), yard.join(".lock"));
            let locks = [&test, &yard].map(|place| try_lock_yard(place).unwrap());
            let launcher = thread::spawn(move || {
                let [test, yard] = &locks;
                let (hear, say) = io::pipe().unwrap();
                let (_lost, warn) = io::pipe().unwrap();
                let pipes = [hear.as_fd(), warn.as_fd()];
                let channel = match mode {
                    RunMode::Test => hand_over(&place, &[test, yard], &pipes).unwrap(),
                    _ => hand_over(&place, &[test], &pipes).unwrap(),
                };
                (channel, say, _lost)
            });
            let (_lock, agent) = session
                .receive_locks(&own, (mode == RunMode::Test).then_some(&agents))
                .unwrap();
            let (mut channel, _say, _lost) = launcher.join().unwrap();
            if let Some(agent) = agent {
                crate::yards::tests::release(agent);
            }
            let (stdin, stdout, stderr) = session.child_stdio().unwrap();
            drop((stdin, stdout, stderr));

            session.send_message(&SupervisorMessage::Ready).unwrap();
            channel
                .socket
                .write_all(&frame(Kind::Input, b"ignored"))
                .unwrap();
            thread::sleep(Duration::from_millis(50));
            session.send_message(&broken_run()).unwrap();

            let mut all = Incoming::default();
            channel.socket.read_to_end(&mut all.0).unwrap();
            let mut credits = 0usize;
            while let Some((kind, _)) = all.next().unwrap() {
                if kind == Kind::InputCredit {
                    credits += 1;
                }
            }
            match mode {
                RunMode::Test => {
                    assert_eq!(credits, 0, "test mode must never grant input credit");
                }
                RunMode::WaitedFor => {
                    assert!(credits > 0, "control: waited-for task must grant credit");
                }
                _ => unreachable!(),
            }
        }
    }

    /// The whole way: the pipe goes along with the lock, the commit comes before the end, and the
    /// handler of a signal reaches the supervisor.
    #[test]
    fn a_program_that_waits_hears_the_commit_and_can_say_stop() {
        let dir = tempfile::tempdir().unwrap();
        let yard = dir.path().join("yard");
        ensure_private_dir(&yard).unwrap();
        let socket = dir.path().join("run/socket");
        let mut session = create_supervisor_io(&socket, RunMode::WaitedFor, false).unwrap();
        let (told, tell) = channel();
        let gone = told.clone();
        session.watch_caller(Caller {
            stop: Box::new(move || told.send("stop").unwrap()),
            gone: Box::new(move || gone.send("gone").unwrap()),
        });
        let lock = try_lock_yard(&yard).unwrap();
        let place = socket.clone();
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let launcher = thread::spawn(move || {
            let mut line = StopLine::open().unwrap();
            let channel = line.hand_over(&place, lock).unwrap();
            let mut heard = Vec::new();
            let outcome = wait_for_outcome(channel, &mut |one| {
                if let Heard::StartCommit(commit) = one {
                    heard.push(commit.to_owned());
                    on_stop(0);
                }
            });
            (heard, outcome.unwrap())
        });
        let _lock = session.receive_yard_lock(&yard.join(".lock")).unwrap();
        session.send_start_commit(commit).unwrap();
        let patience = Duration::from_secs(10);
        assert_eq!(tell.recv_timeout(patience).unwrap(), "stop");
        session.send_message(&broken_run()).unwrap();
        let (heard, outcome) = launcher.join().unwrap();
        assert_eq!(heard, [commit]);
        assert!(matches!(outcome, RunOutcome::Refused(_)), "{outcome:?}");
        // The launcher has closed its end behind the letter, and that is no second message.
        assert!(tell.recv_timeout(Duration::from_millis(100)).is_err());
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
        let (running, runs) = channel();
        let launcher = thread::spawn(move || {
            running.send(()).unwrap();
            run_exec_collect(ch, b"")
        });
        // The end of a yard waits only [`LAST_WORD`] for a launcher, and on a busy computer the
        // start of its thread alone can take that long.
        runs.recv().unwrap();
        launcher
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

    /// A launcher whose command wrote 60 KiB and exited with 3, after the yard has ended without
    /// reading the launcher's input. Closing a socket with unread bytes makes the other side read
    /// `ConnectionReset`, but only after everything that was sent to it.
    fn cut_with_unread_input() -> LauncherChannel {
        let (relay, ch, stdout) = exited(40 * 1024, 20 * 1024);
        drop(stdout);
        let input = frame(Kind::Input, b"unread");
        (&ch.socket).write_all(&input).unwrap();
        // All that is left fits into the socket, so the end of the yard reads no input any more.
        ExecRelay::end_with_yard([relay]);
        ch
    }

    #[test]
    fn a_yard_that_ends_with_unread_input_still_reads_as_closed() {
        let (end, out, err) = run_exec_collect(cut_with_unread_input(), b"").unwrap();
        assert_eq!(
            (end.reason, end.exit_code, out.len(), &*err),
            (EndReason::CommandExited, Some(3), 60 * 1024, &b"said\n"[..])
        );

        // One that still runs reads as closed, and not as a failure to read.
        let (sup_sock, client_sock) = UnixStream::pair().unwrap();
        let (mut relay, _stdio) = ExecRelay::new(sup_sock, false, &[]).unwrap();
        relay.mark_opened();
        assert!(!relay.drive(&[]));
        let input = frame(Kind::Input, b"unread");
        (&client_sock).write_all(&input).unwrap();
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
    fn exec_shows_all_output_of_a_yard_that_ends_with_unread_input() {
        const INNER: &str = "SANDYARD_TEST_UNREAD_INPUT";
        if std::env::var_os(INNER).is_some() {
            // The launcher writes to the output of its process, so it has a process of its own.
            let end = connect_launcher_channel(cut_with_unread_input(), || ()).unwrap();
            let RunOutcome::Finished(end) = end else {
                panic!("{end:?}")
            };
            assert_eq!(end.reason, EndReason::CommandExited);
            std::process::exit(end.exit_code.unwrap());
        }
        let guard = crate::yards::FORK_GUARD.read().unwrap();
        let launcher = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "terminal::tests::exec_shows_all_output_of_a_yard_that_ends_with_unread_input",
            ])
            .env(INNER, "1")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        drop(guard);
        let shown = launcher.wait_with_output().unwrap();
        let mut whole = vec![b'e'; 40 * 1024];
        whole.extend(vec![b'r'; 20 * 1024]);
        assert_eq!(
            (
                shown.status.code(),
                shown.stdout.ends_with(&whole),
                &*shown.stderr
            ),
            (Some(3), true, &b"said\n"[..])
        );
    }

    #[test]
    fn a_port_request_that_the_yard_never_read_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = dir.path().join("runtime");
        ensure_private_dir(&runtime).unwrap();
        let path = runtime.join("RUN.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let yard = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            let mut request = [watch(Some(&socket), libc::POLLIN)];
            wait_in_time(&mut request, Duration::from_secs(60)).unwrap();
        });
        let refused = open_port_stream(&path, 8080).unwrap_err();
        assert_eq!(
            (refused.kind, &*refused.message),
            (RefusalKind::YardStopped, "The yard refused the connection.")
        );
        yard.join().unwrap();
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

    /// The time without progress in these tests, instead of [`LAST_OUTPUT`].
    const PATIENCE: Duration = Duration::from_millis(200);

    /// Drives `relay` as the supervisor does until it is done, and says how long that took.
    fn drive_to_end(mut relay: ExecRelay, limit: Duration) -> Duration {
        let begin = Instant::now();
        loop {
            let mut files = Vec::new();
            relay.push_poll_fds(&mut files);
            let rest = relay.next_timeout().unwrap_or(PATIENCE);
            wait(&mut files, Some(rest.min(PATIENCE)), None).unwrap();
            if relay.drive(&files) {
                return begin.elapsed();
            }
            assert!(begin.elapsed() < limit, "the relay did not end");
        }
    }

    /// Passes on what comes from `from`, in small pieces and slowly, as a launcher does that shows
    /// output to a slow reader, and says as often as such a launcher that it took some. A launcher
    /// that is fast itself gets it.
    fn slow_reader(mut from: UnixStream, pause: Duration) -> (LauncherChannel, JoinHandle<()>) {
        let (mut to, client) = UnixStream::pair().unwrap();
        let reader = thread::spawn(move || {
            let mut piece = [0; PIECE];
            let mut told = Instant::now();
            while let Ok(n @ 1..) = from.read(&mut piece) {
                if to.write_all(&piece[..n]).is_err() {
                    return;
                }
                if told.elapsed() >= PATIENCE / 4 {
                    told = Instant::now();
                    let _ = from.write_all(&frame(Kind::Took, &[]));
                }
                thread::sleep(pause);
            }
        });
        let ch = LauncherChannel {
            socket: client,
            has_tty: false,
            yard_has_tty: false,
            paced: false,
        };
        (ch, reader)
    }

    /// The reader takes 572 KiB in pieces of 1 KiB, one each 2 ms, so it needs far more
    /// than the time without progress. What it takes counts as progress, so nothing is lost, the
    /// code comes, and nothing says that output was cut.
    #[test]
    fn a_slow_reader_of_exec_gets_all_output_and_the_code() {
        let (mut relay, ch, stdout) = exited(512 * 1024, 60 * 1024);
        relay.patience = PATIENCE;
        relay.finish_deadline = Some(Instant::now() + PATIENCE);
        drop(stdout);
        let (ch, reader) = slow_reader(ch.socket, Duration::from_millis(2));
        let launcher = collect(ch);
        let begin = Instant::now();
        drive_to_end(relay, Duration::from_secs(60));
        let (end, out, err) = launcher.join().unwrap().unwrap();
        reader.join().unwrap();
        let took = begin.elapsed();
        assert!(took > PATIENCE * 3, "the reader was not slow: {took:?}");
        let mut whole = vec![b'e'; 512 * 1024];
        whole.extend(vec![b'r'; 60 * 1024]);
        assert_eq!(
            (end.reason, end.exit_code, out.len(), out == whole),
            (EndReason::CommandExited, Some(3), whole.len(), true)
        );
        assert_eq!(String::from_utf8_lossy(&err), "said\n");
    }

    /// The reader stands still for longer than the time without progress, and then reads again.
    /// What still waits in the pipes up to [`PIPE_MOST`] on each output is taken before the pipes
    /// close, so the reader still gets all of it, the code, and no cut warning when every output
    /// reached its end. If an output has not reached its end (a silent program holding the pipe or
    /// output beyond [`PIPE_MOST`]), any further output is dropped with the code and the cut
    /// warning on standard error.
    #[test]
    fn a_reader_that_stands_still_gets_the_code_and_hears_that_output_was_cut() {
        for (stands, held, extra) in [
            (false, false, None),
            (true, false, None),
            (true, true, None),
            (true, false, Some(PIPE_MOST)),
            (true, false, Some(PIPE_MOST + 1)),
        ] {
            let (mut relay, ch, stdout) =
                exited(1024 * 1024, if extra.is_some() { 0 } else { 60 * 1024 });
            relay.patience = PATIENCE;
            relay.finish_deadline = Some(Instant::now() + PATIENCE);
            let _held = held.then_some(stdout);
            if let Some(len) = extra {
                let mut waiting = tempfile::tempfile().unwrap();
                waiting.write_all(&vec![b'w'; len]).unwrap();
                std::io::Seek::rewind(&mut waiting).unwrap();
                relay.outputs[0].1 = waiting;
            }
            let (go, wait_for_go) = channel();
            let launcher = thread::spawn(move || {
                wait_for_go.recv().unwrap();
                run_exec_collect(ch, b"")
            });
            if !stands {
                go.send(()).unwrap();
            }
            let begin = Instant::now();
            let mut relay = Some(relay);
            let mut closed_at = None;
            // Long after the pipes close, the buffered output and code are still there.
            while stands && closed_at.is_none_or(|at: Instant| at.elapsed() < PATIENCE * 3) {
                let r = relay.as_mut().unwrap();
                let mut files = Vec::new();
                r.push_poll_fds(&mut files);
                wait(&mut files, Some(Duration::from_millis(10)), None).unwrap();
                assert!(!r.drive(&files), "the relay ended without its last frames");
                if r.sent_last && closed_at.is_none() {
                    assert!(begin.elapsed() >= PATIENCE, "{:?}", begin.elapsed());
                    closed_at = Some(Instant::now());
                }
            }
            let _ = go.send(());
            drive_to_end(relay.take().unwrap(), Duration::from_secs(30));
            let (end, out, err) = launcher.join().unwrap().unwrap();
            assert_eq!(
                (end.reason, end.exit_code),
                (EndReason::CommandExited, Some(3))
            );
            let err = String::from_utf8_lossy(&err);
            let mut expected = vec![b'e'; 1024 * 1024];
            match extra {
                None => {
                    expected.extend(vec![b'r'; 60 * 1024]);
                    assert!(
                        out == expected,
                        "stands={stands} held={held}: {}",
                        out.len()
                    );
                    let want_err = if held {
                        format!("said\n{OUTPUT_CUT}")
                    } else {
                        "said\n".to_owned()
                    };
                    assert_eq!(err, want_err);
                }
                Some(len) if len <= PIPE_MOST => {
                    expected.extend(vec![b'w'; len]);
                    assert!(out == expected, "len={len}: {}", out.len());
                    assert_eq!(err, "said\n");
                }
                Some(len) => {
                    expected.extend(vec![b'w'; PIPE_MOST]);
                    assert!(out == expected, "len={len}: {}", out.len());
                    assert_eq!(err, format!("said\n{OUTPUT_CUT}"));
                }
            }
        }
    }

    /// A program left behind that goes on writing to a real pipe while the reader stands still
    /// past the time without progress must always hear that output was cut, even when the drain
    /// catches the pipe momentarily empty (`WouldBlock`) before [`PIPE_MOST`].
    #[test]
    fn a_writer_left_behind_while_the_reader_stands_still_always_says_output_was_cut() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering::Relaxed},
        };
        let patience = Duration::from_millis(20);
        for round in 0..20 {
            let (mut relay, ch, mut stdout) = exited(1024 * 1024, 0);
            relay.patience = patience;
            relay.finish_deadline = Some(Instant::now() + patience);
            let stop = Arc::new(AtomicBool::new(false));
            let stop_writer = Arc::clone(&stop);
            let paced = round % 2 == 1;
            let (wrote_tx, wrote_rx) = channel();
            let writer = thread::spawn(move || {
                // This test starts driving the relay only after the signal. One byte
                // fits in any empty pipe, but a 16 KiB piece can block until a read.
                stdout.write_all(b"w").unwrap();
                wrote_tx.send(()).unwrap();
                let piece = if paced {
                    vec![b'w'; 1024]
                } else {
                    vec![b'w'; 16 * 1024]
                };
                while !stop_writer.load(Relaxed) {
                    if paced {
                        thread::sleep(Duration::from_millis(1));
                    }
                    if stdout.write_all(&piece).is_err() {
                        break;
                    }
                }
            });
            wrote_rx.recv().unwrap();
            let (go, wait_for_go) = channel();
            let launcher = thread::spawn(move || {
                wait_for_go.recv().unwrap();
                run_exec_collect(ch, b"")
            });
            let deadline = Instant::now() + Duration::from_secs(10);
            while !relay.sent_last {
                assert!(
                    Instant::now() < deadline,
                    "round {round}: relay did not close"
                );
                let mut files = Vec::new();
                relay.push_poll_fds(&mut files);
                wait(&mut files, Some(Duration::from_millis(5)), None).unwrap();
                assert!(!relay.drive(&files), "round {round}: relay ended early");
            }
            stop.store(true, Relaxed);
            go.send(()).unwrap();
            drive_to_end(relay, Duration::from_secs(30));
            writer.join().unwrap();
            let (end, out, err) = launcher.join().unwrap().unwrap();
            assert_eq!(
                (end.reason, end.exit_code),
                (EndReason::CommandExited, Some(3)),
                "round {round}"
            );
            assert!(
                out.len() > 1024 * 1024 && out.len() <= 1024 * 1024 + PIPE_MOST,
                "round {round}: {}",
                out.len()
            );
            let err = String::from_utf8_lossy(&err);
            assert_eq!(err, format!("said\n{OUTPUT_CUT}"), "round {round}");
        }
    }

    /// A relay whose pipes are empty while output still waits for the launcher, which has taken
    /// nothing yet: 512 KiB, more than the socket holds. With `held`, a program that the command
    /// left behind keeps the output open.
    fn waiting_for_the_reader(held: bool) -> (ExecRelay, LauncherChannel, Option<File>) {
        let (mut relay, ch, stdout) = exited(512 * 1024, 0);
        relay.patience = PATIENCE;
        // Without a time limit, only the end of the pipe can close the output here.
        relay.finish_deadline = None;
        let stdout = held.then_some(stdout);
        let mut files = Vec::new();
        relay.outputs.retain(|(kind, _)| *kind == Kind::Output);
        relay.push_poll_fds(&mut files);
        files[2].revents = libc::POLLIN;
        // One round reads the pipe to its end. But a test beside this one that is just starting a
        // program holds a copy of the other end until that program runs, so the end can come later.
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            assert!(!relay.drive(&files));
            if held || relay.outputs.is_empty() {
                break;
            }
            assert!(Instant::now() < end, "the output does not end");
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(relay.outputs.is_empty(), !held);
        if held {
            relay.finish_deadline = Some(Instant::now() + PATIENCE);
        }
        assert!(!relay.to_client.is_empty());
        (relay, ch, stdout)
    }

    /// A launcher that goes away without an end of input gives none to the command either: the
    /// supervisor stops the command. The control is a launcher that sends the end before it goes.
    #[test]
    fn a_launcher_that_goes_gives_its_command_no_end_of_input() {
        for sends_end in [true, false] {
            let (sup_sock, client_sock) = UnixStream::pair().unwrap();
            let (mut relay, (stdin, _stdout, _stderr)) =
                ExecRelay::new(sup_sock, false, &[]).unwrap();
            if sends_end {
                (&client_sock)
                    .write_all(&frame(Kind::InputEnd, &[]))
                    .unwrap();
            }
            drop(client_sock);
            for _ in 0..100 {
                if relay.client.is_none() {
                    break;
                }
                let mut files = Vec::new();
                relay.push_poll_fds(&mut files);
                wait(&mut files, Some(Duration::from_secs(1)), None).unwrap();
                relay.drive(&files);
            }
            assert!(relay.owner_left(), "{sends_end}");
            // A test starting a program beside this one can hold another writer until exec.
            // Check the relay's own writer too, so that copy cannot hide an early close.
            assert_eq!(relay.input.is_none(), sends_end);
            let mut files = [watch(Some(&stdin), libc::POLLIN)];
            let limit = if sends_end {
                Duration::from_secs(10)
            } else {
                Duration::ZERO
            };
            wait_in_time(&mut files, limit).unwrap();
            assert_eq!(files[0].revents & libc::POLLHUP != 0, sends_end);
        }
    }

    /// A start that was not confirmed in time may still run its command, and `exec` says so. The
    /// command hears no end of its input, also when its launcher has sent one behind more than the
    /// pipe holds.
    #[test]
    fn an_unconfirmed_start_gives_its_command_no_end_of_input() {
        for sent in [0, 4 * CHUNK] {
            let (sup_sock, client) = UnixStream::pair().unwrap();
            let (mut relay, (stdin, _stdout, _stderr)) =
                ExecRelay::new(sup_sock, false, &[]).unwrap();
            if sent > 0 {
                relay.to_child = vec![b'i'; sent];
                relay.input_ended = true;
                let (mut fds, input) = (Vec::new(), libc::POLLOUT);
                relay.push_poll_fds(&mut fds);
                fds[1].revents = input;
                assert!(!relay.drive(&fds) && !relay.to_child.is_empty());
            }
            relay.mark_open_failed(libc::ETIMEDOUT);
            assert!(relay.drive(&[]), "the launcher has its answer");
            let input = relay.into_input();
            assert!(input.is_some(), "{sent}");
            let mut files = [watch(Some(&stdin), libc::POLLIN)];
            wait_in_time(&mut files, Duration::ZERO).unwrap();
            assert_eq!(files[0].revents & libc::POLLHUP, 0, "{sent}");
            drop(client);
        }
    }

    /// Drives `relay` for this long, as the supervisor does. It must not end.
    fn drive_for(relay: &mut ExecRelay, time: Duration) {
        let end = Instant::now() + time;
        while Instant::now() < end {
            let mut files = Vec::new();
            relay.push_poll_fds(&mut files);
            wait(&mut files, Some(PATIENCE / 20), None).unwrap();
            assert!(!relay.drive(&files), "the relay ended before its reader");
        }
    }

    /// The pipes are empty, but output still waits. A reader that goes on so slowly that the
    /// socket has no room for far longer than the time without progress, one that comes back just
    /// within that time, and one that comes back long after it: each gets all of the output and
    /// the code, and no word about a cut.
    #[test]
    fn output_that_has_left_the_pipes_waits_for_its_reader_with_the_code() {
        for held in [false, true] {
            for (stands, pause) in [
                (Duration::ZERO, Duration::from_millis(8)),
                (PATIENCE * 9 / 10, Duration::ZERO),
                (PATIENCE * 6, Duration::ZERO),
            ] {
                let (mut relay, ch, _stdout) = waiting_for_the_reader(held);
                drive_for(&mut relay, stands);
                let (ch, reader) = slow_reader(ch.socket, pause);
                let launcher = collect(ch);
                drive_to_end(relay, Duration::from_secs(60));
                let (end, out, err) = launcher.join().unwrap().unwrap();
                reader.join().unwrap();
                assert_eq!(
                    (end.reason, end.exit_code, out == vec![b'e'; 512 * 1024]),
                    (EndReason::CommandExited, Some(3), true),
                    "held {held}, stood for {stands:?}: {}",
                    out.len()
                );
                assert_eq!(String::from_utf8_lossy(&err), "", "{stands:?}");
            }
        }
    }

    /// What waits for a reader that never comes back costs no time and goes with its launcher.
    #[test]
    fn a_reader_that_stops_for_good_holds_the_relay_only_while_its_launcher_is_there() {
        let (mut relay, ch, _) = waiting_for_the_reader(false);
        drive_for(&mut relay, PATIENCE * 6);
        assert!(relay.sent_last && relay.next_timeout().is_none());
        drop(ch);
        let took = drive_to_end(relay, Duration::from_secs(30));
        assert!(took < Duration::from_secs(10), "{took:?}");
    }

    /// Bytes arrive in the pipe after the time without progress has passed. The check whether
    /// something waits takes nothing, so they still reach the launcher, and so does the code.
    #[test]
    fn the_check_for_waiting_output_takes_none_of_it() {
        let (mut relay, ch, mut stdout) = exited(0, 0);
        relay.patience = PATIENCE;
        relay.finish_deadline = Some(Instant::now());
        let launcher = collect(ch);
        stdout.write_all(b"late\n").unwrap();
        // Without a poll, nothing is read here but by the check.
        assert!(!relay.drive(&[]));
        drop(stdout);
        drive_to_end(relay, Duration::from_secs(30));
        let (end, out, err) = launcher.join().unwrap().unwrap();
        assert_eq!(
            (end.exit_code, &*out, &*err),
            (Some(3), &b"late\n"[..], &b"said\n"[..])
        );
    }

    /// A program that the command left behind holds the output, silent or writing without end.
    /// Neither holds `exec`: the code comes once the time without progress has passed, or once
    /// more has come than a pipe can hold.
    #[test]
    fn a_program_left_behind_does_not_hold_exec() {
        let (mut relay, ch, _silent) = exited(0, 0);
        relay.patience = PATIENCE;
        relay.finish_deadline = Some(Instant::now() + PATIENCE);
        let launcher = collect(ch);
        let took = drive_to_end(relay, Duration::from_secs(30));
        assert!(took < PATIENCE * 10, "{took:?}");
        let (end, out, _) = launcher.join().unwrap().unwrap();
        assert_eq!((end.exit_code, out.len()), (Some(3), 0));

        let (mut relay, ch, _stdout) = exited(0, 0);
        relay.patience = PATIENCE;
        relay.finish_deadline = Some(Instant::now() + PATIENCE);
        let mut endless = tempfile::tempfile().unwrap();
        endless.write_all(&vec![b'w'; 3 * PIPE_MOST]).unwrap();
        std::io::Seek::rewind(&mut endless).unwrap();
        relay.outputs[0].1 = endless;
        let launcher = collect(ch);
        drive_to_end(relay, Duration::from_secs(30));
        let (end, out, _) = launcher.join().unwrap().unwrap();
        assert_eq!((end.exit_code, out.len()), (Some(3), PIPE_MOST));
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

    /// A byte that can begin no letter of UTF-8 and is none itself comes out as U+FFFD, as a broken
    /// letter does, on a terminal, in a pipe and in a file alike. The comparison is the way of the
    /// standard library, which replaces each longest broken part once, over every sequence of up to
    /// four of these bytes, whole and one byte at a time. Bytes `80` to `9F` and `ESC` are left out:
    /// alone they are controls, which the filter drops.
    #[test]
    fn every_byte_that_is_no_letter_comes_out_as_a_sign() {
        let bytes = [
            b'a', 0xA0, 0xBF, 0xC0, 0xC1, 0xC2, 0xC3, 0xE0, 0xED, 0xEF, 0xF0, 0xF4, 0xF5, 0xFF,
        ];
        let mut inputs = vec![vec![]];
        for _ in 0..4 {
            let longer: Vec<Vec<u8>> = inputs
                .iter()
                .filter(|input| input.len() == inputs.last().unwrap().len())
                .flat_map(|input| {
                    bytes
                        .iter()
                        .map(move |b| [input.as_slice(), &[*b]].concat())
                })
                .collect();
            inputs.extend(longer);
        }
        assert_eq!(
            inputs.len(),
            1 + 14 + 14 * 14 + 14 * 14 * 14 + 14 * 14 * 14 * 14
        );
        for input in &inputs {
            let wanted = String::from_utf8_lossy(input).into_owned();
            let mut whole = OutputFilter::new();
            let mut out = whole.filter(input);
            out.extend(whole.finish());
            assert_eq!(out, wanted.as_bytes(), "{input:02x?}");
            let mut pieces = OutputFilter::new();
            let mut out = input
                .iter()
                .flat_map(|b| pieces.filter(&[*b]))
                .collect::<Vec<_>>();
            out.extend(pieces.finish());
            assert_eq!(out, wanted.as_bytes(), "in pieces: {input:02x?}");
        }
        // The control: a terminal that reads single bytes gets `?` for each of them.
        let mut ascii = OutputFilter::only_ascii();
        assert_eq!(ascii.filter(b"\xa0\xbf\xc0\xc1\xf5\xffa"), b"??????a");
    }

    /// An answer of the terminal that comes after its ten seconds never reaches the command as typed
    /// keys, also when it is cut right after its Escape or at any other place: a lone Escape still
    /// waits a moment for the rest while an answer can come. A key typed after it arrives.
    #[test]
    fn a_late_answer_cut_at_any_place_reaches_no_command() {
        let answer = b"\x1b[3;22R";
        for cut in 1..answer.len() {
            let (reader, mut writer) = io::pipe().unwrap();
            let mut reader = File::from(OwnedFd::from(reader));
            let mut question = Question {
                open: true,
                expected: Some(Instant::now() - Duration::from_secs(1)),
                reads_utf8: None,
                typed: Vec::new(),
            };
            assert!(question.gives_up());
            writer.write_all(&answer[..cut]).unwrap();
            let rest = answer[cut..].to_vec();
            let later = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(15));
                writer.write_all(&rest).unwrap();
                writer.write_all(b"x").unwrap();
                writer
            });
            let mut seen: Vec<u8> = Vec::new();
            let mut buffer = [0u8; 64];
            let end = Instant::now() + Duration::from_secs(5);
            while seen != b"x" && Instant::now() < end {
                match question.read(&mut reader, &mut buffer) {
                    Ok(n) => seen.extend(&buffer[..n]),
                    Err(e) => assert_eq!(e.kind(), ErrorKind::WouldBlock, "cut {cut}"),
                }
                if seen.len() > answer.len() {
                    break;
                }
            }
            drop(later.join().unwrap());
            assert_eq!(seen, b"x", "cut after {cut} bytes");
            assert!(!question.open, "cut {cut}");
        }
    }

    /// A [`LateEnd`] held inside another leaves it held when it goes, so the programs of systemd that
    /// the outer one starts after that still do not hear the Ctrl-C of the terminal. Its own process
    /// holds the signals, so the test runs itself again.
    #[test]
    fn a_late_end_inside_another_leaves_it_held() {
        const INNER: &str = "SANDYARD_TEST_NESTED_LATE_END";
        if std::env::var_os(INNER).is_none() {
            let name = "terminal::tests::a_late_end_inside_another_leaves_it_held";
            let _guard = crate::yards::FORK_GUARD.read().unwrap();
            let out = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", name, "--nocapture"])
                .env(INNER, "1")
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            assert!(String::from_utf8_lossy(&out.stdout).contains("held to the end"));
            return;
        }
        let handler = || {
            // SAFETY: the structure holds only numbers, and the call only reads the action.
            unsafe {
                let mut now: libc::sigaction = std::mem::zeroed();
                libc::sigaction(libc::SIGINT, ptr::null(), &raw mut now);
                now.sa_sigaction
            }
        };
        let before = handler();
        assert!(!LateEnd::is_held());
        let outer = LateEnd::hold();
        assert!(LateEnd::is_held());
        let held = handler();
        assert_ne!(held, before);
        for _ in 0..2 {
            let inner = LateEnd::hold();
            assert!(LateEnd::is_held());
            drop(inner);
            assert!(LateEnd::is_held());
            assert_eq!(handler(), held);
        }
        drop(outer);
        assert!(!LateEnd::is_held());
        assert_eq!(handler(), before);
        // The outer one can also go first.
        let outer = LateEnd::hold();
        let inner = LateEnd::hold();
        drop(outer);
        assert!(LateEnd::is_held());
        assert_eq!(handler(), held);
        drop(inner);
        assert!(!LateEnd::is_held());
        assert_eq!(handler(), before);
        println!("held to the end");
    }
}
