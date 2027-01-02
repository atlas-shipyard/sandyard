//! The starter in the yard and the supervisor's framed link to it.
//!
//! nono closes every open file above 2 before it starts a command. So the initial handshake goes
//! over the yard's error output, which is one end of a private connection to the supervisor:
//!
//! 1. The starter closes its memory (`PR_SET_DUMPABLE = 0`) at entry, and forbids itself and all
//!    that it starts every Unix socket that could reach a socket file ([`sockets`]).
//! 2. The supervisor sends two pipes through the initial connection: one for the starter's answer
//!    and one carrying the expected `(target, dev, ino, read_only)` list derived from
//!    [`MountPlan::mounts`]. Only the starter takes them.
//! 3. The starter compares its open files, its variables, and every descriptor-backed mount in the
//!    yard (opening each target from `/` with `openat2` without following symlinks, comparing
//!    `(st_dev, st_ino)`, and checking `ST_RDONLY` on read-only mounts) with what it expects, and
//!    writes `checked` into the answer pipe.
//!    Then it deletes the copy that nono has put of itself into the yard's `/tmp`.
//! 4. The supervisor opens the folder with nono's record, releases its [`MountPlan`] descriptors,
//!    and sends the real input and output of the agent together with one end of each of two
//!    dedicated `CLOEXEC` Unix sockets: one for frames, and one for the exit codes that the first
//!    did not take before the starter ended.
//! 5. The starter redirects its own descriptors 0, 1 and 2 to `/dev/null` (closing the initial
//!    connection and nono's own connection), writes `started`, forks the agent in its own session
//!    (`setsid` and `TIOCSCTTY` in the child, with every file above 2 closed), reports any
//!    `execve` or process-creation failure before closing the pipe, and stays in the yard as the
//!    parent carrying frames on the first of the two sockets.
//! 6. When the command ends by itself, the starter first passes on what programs of the yard have
//!    written to their open connections ([`pass_on_ports`]), then says the exit code and ends.
//!
//! When the pipe closes before `started` (or carries `refused` from a pre-exec failure), the
//! command cannot have run; once `started` has been read without `refused` or an `errno`, any
//! timeout, read error, or malformed answer ends the run fail-closed as `SupervisorError` with the
//! yard kept and `nono`'s record checked.
//!
//! What the post-mount comparison does not cover:
//! - in-place modifications to the bytes of an already-open writable single-link file (which keep
//!   the same `(st_dev, st_ino)`), and
//! - changes to unmounted files or folders below a mounted folder (such as inside a `tool_dirs` or
//!   `--read-only` directory, which keep the top-level directory's `(st_dev, st_ino)`).
//!
//! The offline yards (`src/offline.rs`) and the probe yards of `sandyard check` (`doorway::probe`
//! and `check::probe_yard`) do not run `internal-starter`: the offline layouts of the wall helper
//! have no place for the starter (and after `nono` accept any command for `offline` and `merge`), so
//! [`crate::nono_words::CLOSE`] closes `nono`'s own connection there, while the two probe yards use
//! the ordinary layout (which has a place for the starter) and leave it out because each runs only
//! one fixed command, `unshare` or `ls`. The `merge` yard runs Git on the duplicate with the settings
//! of the agent's copy, so filter commands from that copy run there. Leaving these yards out means
//! that on Ubuntu's `bubblewrap` nothing notices a swapped descriptor mount in them, that nothing but
//! `nono` keeps them from a socket file (they show no folder of the owner that can hold one but the
//! copy), and that in `duplicate` and `merge` the folder at `/work/shop` is writable.

use std::collections::HashMap;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, PipeReader, PipeWriter, Read, Write};
use std::mem::ManuallyDrop;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::escape::escape_untrusted;
use crate::folders::{anchor, child, error, euid, open_in_root, open_root_no_follow, pinned};
use crate::frames::{AGENT_CHANNEL, CHANNEL_WINDOW, Frame, FrameLink, MAX_FRAME_DATA, PortMux};
use crate::nono::{NONO_STATE, nono_environment};
use crate::printed::here;
use crate::socket_wall::SocketWall;
use crate::terminal::{check, receive_files, send_files, wait, watch};
use crate::types::{
    AgentStatus, DeliveryStatus, INSIDE_YARD_HOME, MountAccess, MountPlan, PresetSpec, Refusal,
    RefusalKind, SandyardResult, StarterRoleArgs,
};
use crate::wall::NONO_STATE_BYTES;

mod import;
mod sockets;
pub(crate) use import::import_locks;
pub use import::{DeliveredOver, ImportOutcome, ImportRequest};

const CHECKED: &[u8] = b"checked\n";
const STARTED: &[u8] = b"checked\nstarted\n";
/// Comes before [`CHECKED`] when the starter has put the layer of [`SocketWall::OwnOnly`] in place
/// and tried it.
const OWN_SOCKETS_HOLD: &[u8] = b"own-sockets\n";
const MOUNT_LIST_MAGIC: &[u8; 4] = b"SYMT";
const MAX_MOUNT_LIST_BYTES: usize = 1024 * 1024;
const MAX_MOUNT_ENTRIES: usize = 16_384;
const BAD_MOUNT_LIST: &str = "The list of mounts for the yard was incomplete or could not be read. Try starting the yard again.";
/// How much of the text from the helper, bubblewrap and nono is kept for a refusal.
const REASON: usize = 4096;
/// How long to wait for the rest of that text when the start has failed.
const LAST_WORDS: Duration = Duration::from_secs(2);
/// Bound on sending what is still queued on the link before the starter exits. The exit codes do
/// not need it: [`say_last_exits`] sends them where nothing else can be in their way.
const EXIT_FLUSH_TIME: Duration = Duration::from_secs(2);
/// How long the end of a yard may wait for the bytes of its published connections, see
/// [`pass_on_ports`].
const PASS_ON_TIME: Duration = Duration::from_secs(2);
/// And how long it waits while nothing moves, for example because a caller reads nothing.
const PASS_ON_STALL: Duration = Duration::from_millis(500);
/// The most that one connection still passes on: more than its two buffers in the kernel hold.
const PASS_ON_BYTES: usize = 16 * 1024 * 1024;
/// Supervisor-side bound on waiting for `Opened` / `OpenFailed` on a pending `open exec` or
/// `open port` request (for example if the agent stopped `internal-starter` with `SIGSTOP`).
const PENDING_OPEN_TIMEOUT: Duration = Duration::from_secs(6);
/// How many times in a row one turn of the supervisor fills its buffer from a starter that still
/// writes. Some frames cost a starter nothing and change nothing here, for example a second
/// `HalfClose`. So without this limit, a starter that sends them without a pause would keep the
/// supervisor reading for ever, and nobody would hear the order to stop, a `sandyard deny` or the
/// terminal. With it, the rest waits in the socket for the next turn, which begins at once.
const DRAIN_PASSES: usize = 1;

/// In the yard's home, so that large temporary files do not use up the memory of the yard.
const YARD_TMP: &str = "/home/yard/.tmp";
/// These two come from nono itself. The command does not get them.
const ONLY_FOR_NONO: [&str; 2] = ["BROWSER", "NONO_CAP_FILE"];
/// nono puts a folder with this beginning in front of `PATH`.
const NONO_PATH_ENTRY: &str = "/tmp/nono-browser-";
/// The place where nono makes that folder, always the yard's own.
const NONO_TMP: &str = "/tmp";
/// A whole copy of nono in that folder, about 34 MiB of the yard's memory. Its only use is to open an
/// address in a browser outside, which no yard may do.
const NONO_COPY: &str = "nono-open-url-helper";
/// The program beside it, which `BROWSER` names.
const NONO_BROWSER: &str = "nono-browser";
/// How nono tells the command about its proxy.
const PROXY_NAMES: [&str; 9] = [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "http_proxy",
    "https_proxy",
    "NO_PROXY",
    "no_proxy",
    "NONO_NO_PROXY",
    "NONO_PROXY_TOKEN",
    "NODE_USE_ENV_PROXY",
];

fn refused(reason: impl Into<String>) -> Refusal {
    Refusal::new(RefusalKind::InternalError, reason)
}

fn failed(what: &str) -> impl Fn(io::Error) -> Refusal {
    move |e| refused(format!("Could not {what}: {e}."))
}

// ---------------------------------------------------------------------------
// Variables
// ---------------------------------------------------------------------------

/// The variables of the command, with fixed values. Nothing comes from the owner's environment.
/// `routes` are the variables of the run's routes, from its plan, and `given` those of `-e`.
fn command_env(
    ca_bundle: &str,
    preset: Option<&PresetSpec>,
    routes: &[(String, String)],
    given: &[(String, String)],
) -> SandyardResult<Vec<(String, String)>> {
    let path = format!(
        "{}:/usr/local/bin:/usr/bin:/bin:{}",
        crate::conda::INSIDE_PIXI_DIR,
        crate::conda::INSIDE_PIXI_BIN,
    );
    let [pixi_home, pixi_cache] = crate::conda::pixi_environment();
    let base = [
        ("PATH", path.as_str()),
        ("HOME", INSIDE_YARD_HOME),
        ("USER", "yard"),
        ("LOGNAME", "yard"),
        ("SHELL", "/bin/bash"),
        ("TERM", "xterm-256color"),
        ("LANG", "C.UTF-8"),
        ("TMPDIR", YARD_TMP),
        ("SSL_CERT_FILE", ca_bundle),
        ("GIT_SSL_CAINFO", ca_bundle),
        // Git first asks a proxy without the password. nono answers that with 407 and closes the
        // connection without saying so, and Git gives up: "Proxy CONNECT aborted". With this, Git
        // gives the password at once. The yard's `.gitconfig` says the same, for a Git without this
        // variable; this is for a yard whose `.gitconfig` somebody else wrote.
        ("GIT_HTTP_PROXY_AUTHMETHOD", "basic"),
        ("CURL_CA_BUNDLE", ca_bundle),
        pixi_home,
        pixi_cache,
    ];
    let mut env: Vec<(String, String)> = Vec::new();
    let extra = preset.map_or(&[][..], |p| &p.extra_env);
    let base = base.map(|(name, value)| (name.to_owned(), value.to_owned()));
    for (name, value) in base.iter().chain(extra) {
        let taken = env.iter().any(|(other, _)| other == name)
            || PROXY_NAMES.contains(&name.as_str())
            || ONLY_FOR_NONO.contains(&name.as_str());
        if taken {
            return Err(refused(format!("The preset may not set {name}.")));
        }
        env.push((name.clone(), value.clone()));
    }
    for (name, value) in routes {
        let plain = |b: u8| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_';
        let taken = env.iter().any(|(other, _)| other == name)
            || PROXY_NAMES.contains(&name.as_str())
            || ONLY_FOR_NONO.contains(&name.as_str());
        if taken || name.is_empty() || !name.bytes().all(plain) || value.contains('\0') {
            return Err(refused(format!("A route may not set {name}.")));
        }
        env.push((name.clone(), value.clone()));
    }
    for (name, value) in given {
        // The yard's own variables stay as they are, and `-e` cannot take one of them over.
        // Without regard to case, as the launcher compares the names.
        let same = |other: &str| other.eq_ignore_ascii_case(name);
        let taken = env.iter().any(|(other, _)| same(other))
            || PROXY_NAMES.into_iter().any(same)
            || ONLY_FOR_NONO.into_iter().any(same)
            || nono_environment().iter().any(|(own, _)| same(own));
        if taken {
            let shown = escape_untrusted(name.as_bytes(), 64);
            let reason = format!("The variable {shown} cannot be given with -e: the yard sets it.");
            return Err(Refusal::new(RefusalKind::InvalidCommand, reason));
        }
        env.push((name.clone(), value.clone()));
    }
    Ok(env)
}

/// The names that a yard sets itself, which `-e` can never give: the ones of every command,
/// the proxy of nono and the two of nono alone. The names of a preset and of routes come on
/// top, and [`command_env`] refuses those when it sees one of them.
pub fn own_names() -> Vec<String> {
    let base = command_env("", None, &[], &[]).unwrap_or_default();
    let nono = nono_environment().map(|(name, _)| name.to_owned());
    let names = base.into_iter().map(|(name, _)| name).chain(nono);
    names
        .chain(PROXY_NAMES.map(str::to_owned))
        .chain(ONLY_FOR_NONO.map(str::to_owned))
        .collect()
}

/// Returns the exact list of environment variable names allowed inside the yard.
///
/// nono's profile and the starter both need this list.
pub fn expected_env_names(
    preset: Option<&PresetSpec>,
    offline: bool,
) -> SandyardResult<Vec<String>> {
    plan_env_names(preset, offline, &[])
}

/// The list of a run's plan: [`expected_env_names`] and the variables of its routes. The
/// launcher prints it, nono lets exactly these through, and the starter refuses anything else.
pub fn plan_env_names(
    preset: Option<&PresetSpec>,
    offline: bool,
    routes: &[(String, String)],
) -> SandyardResult<Vec<String>> {
    plan_env_names_with(preset, offline, routes, &[])
}

/// [`plan_env_names`] with the variables of `-e`.
pub fn plan_env_names_with(
    preset: Option<&PresetSpec>,
    offline: bool,
    routes: &[(String, String)],
    given: &[(String, String)],
) -> SandyardResult<Vec<String>> {
    let env = command_env("", preset, routes, given)?;
    let proxy = PROXY_NAMES.iter().filter(|_| !offline);
    let names = env.into_iter().map(|(name, _)| name);
    Ok(names.chain(proxy.map(|n| n.to_string())).collect())
}

/// Builds the clean environment passed into the yard (no inherited host secrets).
///
/// nono starts with it, so `HOME`, `TMPDIR` and the folders for its state are nono's own. With
/// the yard's `TMPDIR`, nono would leave a large copy of itself in the agent's home. The starter
/// gives the command its own two values. nono adds the variables of its proxy itself.
pub fn build_clean_env(
    ca_bundle: &Path,
    preset: Option<&PresetSpec>,
    offline: bool,
) -> SandyardResult<Vec<(String, String)>> {
    build_plan_env(ca_bundle, preset, offline, &[])
}

/// [`build_clean_env`] with the variables of the run's routes, from its plan.
pub fn build_plan_env(
    ca_bundle: &Path,
    preset: Option<&PresetSpec>,
    offline: bool,
    routes: &[(String, String)],
) -> SandyardResult<Vec<(String, String)>> {
    build_plan_env_with(ca_bundle, preset, offline, routes, &[])
}

/// [`build_plan_env`] with the variables of `-e`.
pub fn build_plan_env_with(
    ca_bundle: &Path,
    preset: Option<&PresetSpec>,
    _offline: bool,
    routes: &[(String, String)],
    given: &[(String, String)],
) -> SandyardResult<Vec<(String, String)>> {
    let ca_bundle = ca_bundle
        .to_str()
        .ok_or_else(|| refused("The path of the certificates is not plain text."))?;
    let mut env = command_env(ca_bundle, preset, routes, given)?;
    let own = nono_environment();
    env.retain(|(name, _)| own.iter().all(|(own, _)| name != own));
    env.extend(own.map(|(name, value)| (name.to_owned(), value.to_owned())));
    Ok(env)
}

// ---------------------------------------------------------------------------
// The supervisor's side
// ---------------------------------------------------------------------------

/// How the start of the command ended when nothing was refused before `started`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandStart {
    Running,
    /// The command does not exist or cannot be run. The owner has seen the reason in the
    /// output, and the yard ends by itself with the exit code 127 or 126.
    NotStarted {
        errno: i32,
    },
    /// `started` was read, so the command may have run, and then the pipe did not close cleanly
    /// with a valid outcome (for example, the starter was stopped before closing `ready`, or sent
    /// malformed data). The supervisor keeps the yard, ends the run fail-closed as
    /// `SupervisorError`, and checks `nono`'s audit record.
    FailedAfterStarted(Refusal),
}

/// Events observed on the supervisor's framed link to the running starter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StarterEvent {
    /// An `open exec` or `open port` channel was opened in the yard.
    Opened { channel: u32 },
    /// An `open exec` or `open port` channel failed with `errno`.
    OpenFailed { channel: u32, errno: i32 },
    /// An `open exec` child (`channel != 0`) exited with `code`.
    ExecExited { channel: u32, code: i32 },
    /// The main command (`channel == 0`) exited with `code`.
    AgentExited { code: i32 },
}

/// How far the one outstanding delivery to the yard has come, see [`StarterLink::start_import`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportProgress {
    /// The yard reports that everything is checked. Nothing is published before
    /// [`StarterLink::confirm_import`].
    Ready { channel: u32 },
    Finished {
        channel: u32,
        outcome: ImportOutcome,
    },
}

/// An import that takes nothing for this long while it should is given up.
const IMPORT_STALL_TIME: Duration = Duration::from_secs(60);
/// The whole delivery, with the check in the yard and the supervisor's own last checks.
const IMPORT_TIME: Duration = Duration::from_secs(30 * 60);
/// More of a bundle goes into the queue of the link only below this. Ports and commands wait
/// behind at most two frames of it, and the queue stays below the mark at which ports pause.
const IMPORT_LOW_WATER: usize = MAX_FRAME_DATA;
/// What an import process gets to end by itself after its connection has closed.
const IMPORT_END_TIME: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImportStep {
    Opening,
    Sending,
    /// The yard has the whole bundle and checks it.
    Checking,
    Ready {
        told: bool,
    },
    Committing,
}

struct ImportTrack {
    channel: u32,
    step: ImportStep,
    bundle: Box<dyn Read + Send>,
    left: u64,
    window: usize,
    stalled_at: Instant,
    ends_at: Instant,
}

impl ImportTrack {
    /// When this step has taken too long.
    fn deadline(&self) -> Instant {
        match self.step {
            ImportStep::Checking | ImportStep::Ready { .. } => self.ends_at,
            _ => self.ends_at.min(self.stalled_at),
        }
    }

    fn can_send(&self) -> bool {
        self.step == ImportStep::Sending && self.window > 0
    }
}

pub type PortOpenHook = Box<dyn FnOnce(&OwnedFd, Result<(), i32>) -> io::Result<()> + Send>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExecTrack {
    Opening {
        deadline: Instant,
    },
    Running,
    /// Cancelled or timed out by the supervisor; any late `Opened`, `OpenFailed`, or `Exit` from
    /// the starter is absorbed until the terminal frame retires the channel.
    Abandoned,
}

struct PendingPort {
    stream: OwnedFd,
    hook: Option<PortOpenHook>,
    deadline: Instant,
}

impl PendingPort {
    /// The connection did not open in the yard. Its hook says so in its own way. Without one, as for
    /// a published port, the caller gets a reset, as from a port on which nobody listens, and no
    /// clean end that looks like an empty answer.
    fn never_opened(self, errno: i32) {
        match self.hook {
            Some(hook) => {
                let _ = hook(&self.stream, Err(errno));
            }
            None => crate::frames::reset_socket(&self.stream),
        }
    }
}

/// The supervisor's persistent framed link to the starter after the initial handshake.
pub struct StarterLink {
    link: FrameLink,
    /// See [`say_last_exits`]. It is read once, when `link` is at its end.
    last_exits: Option<FrameLink>,
    ports: PortMux,
    next_channel: u32,
    pending_execs: HashMap<u32, ExecTrack>,
    pending_ports: HashMap<u32, PendingPort>,
    open_timeout: Duration,
    import: Option<ImportTrack>,
    import_end: Option<(u32, ImportOutcome)>,
    import_limits: (Duration, Duration),
    agent_exit: Option<(i32, AgentStatus)>,
    broken_reason: Option<String>,
    ended_without_code: bool,
    /// [`DRAIN_PASSES`], or another number in a test.
    drain_passes: usize,
    /// What [`Self::look`] has read and nobody has taken yet.
    unheard: Vec<StarterEvent>,
}

impl std::fmt::Debug for StarterLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StarterLink")
            .field("next_channel", &self.next_channel)
            .field("open_ports", &self.ports.len())
            .field("pending_execs", &self.pending_execs.len())
            .field("pending_ports", &self.pending_ports.len())
            .field("open_timeout", &self.open_timeout)
            .field("import", &self.import.as_ref().map(|i| (i.channel, i.step)))
            .field("agent_exit", &self.agent_exit)
            .field("broken_reason", &self.broken_reason)
            .finish()
    }
}

impl StarterLink {
    pub fn new(socket: UnixStream) -> SandyardResult<Self> {
        Ok(Self {
            link: FrameLink::new(socket)?,
            last_exits: None,
            ports: PortMux::new(),
            next_channel: 1,
            pending_execs: HashMap::new(),
            pending_ports: HashMap::new(),
            open_timeout: PENDING_OPEN_TIMEOUT,
            import: None,
            import_end: None,
            import_limits: (IMPORT_STALL_TIME, IMPORT_TIME),
            agent_exit: None,
            broken_reason: None,
            ended_without_code: false,
            drain_passes: DRAIN_PASSES,
            unheard: Vec::new(),
        })
    }

    /// The same, with the connection for the last exit codes.
    fn with_last_exits(socket: UnixStream, last_exits: UnixStream) -> SandyardResult<Self> {
        Ok(Self {
            last_exits: Some(FrameLink::new(last_exits)?),
            ..Self::new(socket)?
        })
    }

    /// See [`FrameLink::set_read_cap`].
    #[cfg(test)]
    pub(crate) fn set_read_cap(&mut self, bytes: usize) {
        self.link.set_read_cap(bytes);
    }

    /// Overrides the supervisor-side pending-open deadline for subsequent `open exec` and
    /// `open port` requests.
    pub fn set_open_timeout(&mut self, timeout: Duration) {
        self.open_timeout = timeout;
    }

    /// Unread bytes currently buffered in `channel`'s local receive queue, if active.
    pub fn port_buffered_bytes(&self, channel: u32) -> Option<usize> {
        self.ports.buffered_recv_bytes(channel)
    }

    /// True while `channel` is still pending open or actively connected on this link.
    pub fn has_live_channel(&self, channel: u32) -> bool {
        self.pending_ports.contains_key(&channel)
            || self.ports.has_channel(channel)
            || self
                .pending_execs
                .get(&channel)
                .is_some_and(|state| *state != ExecTrack::Abandoned)
    }

    /// The reported cause, unknown if execution failed or the protocol broke.
    pub fn agent_status(&self) -> Option<AgentStatus> {
        self.agent_exit.map(|(_, status)| {
            if self.broken_reason.is_some() {
                AgentStatus::Unknown
            } else {
                status
            }
        })
    }

    /// Exit code reported by the starter for the main command, if an agent-exit frame arrived.
    pub fn agent_exit(&self) -> Option<i32> {
        self.agent_exit.map(|(code, _)| code)
    }

    /// Set when the starter's link closed or broke before any agent-exit frame arrived.
    pub fn broken_reason(&self) -> Option<&str> {
        self.broken_reason.as_deref()
    }

    /// True when the link broke only because it closed, which the end of the starter also does, and
    /// not because of something that the starter sent.
    pub fn ended_without_code(&self) -> bool {
        self.ended_without_code
    }

    pub fn is_usable(&self) -> bool {
        self.agent_exit.is_none() && self.broken_reason.is_none() && !self.link.is_eof()
    }

    fn alloc_channel(&mut self) -> SandyardResult<u32> {
        for _ in 0..65_536 {
            let candidate = if self.next_channel == AGENT_CHANNEL {
                1
            } else {
                self.next_channel
            };
            self.next_channel = candidate.wrapping_add(1);
            if self.next_channel == AGENT_CHANNEL {
                self.next_channel = 1;
            }
            if !self.pending_execs.contains_key(&candidate)
                && !self.pending_ports.contains_key(&candidate)
                && !self.ports.is_in_use(candidate)
                && self.import.as_ref().is_none_or(|i| i.channel != candidate)
            {
                return Ok(candidate);
            }
        }
        Err(refused("Too many open starter channels."))
    }

    /// Sends `open exec` with outside-allocated `(stdin, stdout, stderr)` descriptors and returns
    /// the allocated channel number.
    pub fn open_exec(
        &mut self,
        command: &[OsString],
        (stdin, stdout, stderr): (OwnedFd, OwnedFd, OwnedFd),
    ) -> SandyardResult<u32> {
        if !self.is_usable() {
            return Err(Refusal::new(
                RefusalKind::YardStopped,
                "The yard is no longer running.",
            ));
        }
        let channel = self.alloc_channel()?;
        self.link.enqueue(Frame::OpenExec {
            channel,
            command: command.to_vec(),
            stdio: [stdin, stdout, stderr],
        })?;
        let deadline = Instant::now() + self.open_timeout;
        self.pending_execs
            .insert(channel, ExecTrack::Opening { deadline });
        let _ = self.link.flush();
        Ok(channel)
    }

    /// Sends `open port` for `127.0.0.1:port` inside the yard and attaches `stream` once opened.
    pub fn open_port(&mut self, port: u16, stream: OwnedFd) -> SandyardResult<u32> {
        self.open_port_with_hook(port, stream, None)
    }

    /// Sends `open port` with an optional hook called on `stream` before raw bytes are bridged
    /// (or with `Err(errno)` if connecting to `127.0.0.1:port` inside the yard failed).
    pub fn open_port_with_hook(
        &mut self,
        port: u16,
        stream: OwnedFd,
        hook: Option<PortOpenHook>,
    ) -> SandyardResult<u32> {
        if port == 0 {
            return Err(Refusal::new(
                RefusalKind::InvalidCommand,
                "Port 0 cannot be opened.",
            ));
        }
        if !self.is_usable() {
            return Err(Refusal::new(
                RefusalKind::YardStopped,
                "The yard is no longer running.",
            ));
        }
        let channel = self.alloc_channel()?;
        self.link.enqueue(Frame::OpenPort { channel, port })?;
        let deadline = Instant::now() + self.open_timeout;
        self.pending_ports.insert(
            channel,
            PendingPort {
                stream,
                hook,
                deadline,
            },
        );
        let _ = self.link.flush();
        Ok(channel)
    }

    /// Sends one bundle of the owner to the yard, where a process with the rights of the agent
    /// checks it. [`Self::drive`] moves the bytes, and [`Self::import_progress`] tells the rest.
    ///
    /// Only one delivery is outstanding. Another one is refused with [`RefusalKind::SyncBusy`]
    /// until the caller has read the end of the first.
    pub fn start_import(
        &mut self,
        request: &ImportRequest,
        bundle: impl Read + Send + 'static,
    ) -> SandyardResult<u32> {
        let sync = here("sandyard sync");
        if !self.is_usable() {
            let stopped = Refusal::new(RefusalKind::YardStopped, "The yard is no longer running.");
            return Err(stopped.with_hint(import::START_AGAIN));
        }
        if self.import.is_some() || self.import_end.is_some() {
            let busy = Refusal::new(
                RefusalKind::SyncBusy,
                "Another delivery of commits to this yard is still running.",
            );
            return Err(busy.with_hint(format!("Wait for its end, then run `{sync}` again.")));
        }
        let encoded = request.encode()?;
        let channel = self.alloc_channel()?;
        self.link.enqueue(Frame::OpenImport {
            channel,
            request: encoded,
        })?;
        let now = Instant::now();
        self.import = Some(ImportTrack {
            channel,
            step: ImportStep::Opening,
            bundle: Box::new(bundle),
            left: request.bundle_bytes,
            window: CHANNEL_WINDOW,
            stalled_at: now + self.import_limits.0,
            ends_at: now + self.import_limits.1,
        });
        let _ = self.link.flush();
        Ok(channel)
    }

    /// Overrides the time without progress and the whole time of later deliveries.
    pub fn set_import_limits(&mut self, stall: Duration, whole: Duration) {
        self.import_limits = (stall, whole);
    }

    /// The end of the outstanding delivery, if it has one that nobody has read yet.
    pub fn finished_import(&self) -> Option<ImportOutcome> {
        self.import_end.map(|(_, outcome)| outcome)
    }

    /// The next news of the outstanding delivery. Each is told once.
    pub fn import_progress(&mut self) -> Option<ImportProgress> {
        if let Some((channel, outcome)) = self.import_end.take() {
            return Some(ImportProgress::Finished { channel, outcome });
        }
        let import = self.import.as_mut()?;
        if import.step != (ImportStep::Ready { told: false }) {
            return None;
        }
        import.step = ImportStep::Ready { told: true };
        Some(ImportProgress::Ready {
            channel: import.channel,
        })
    }

    /// The last word of the supervisor, after its own checks: the yard may publish now. From here
    /// on a lost answer leaves the outcome unknown.
    pub fn confirm_import(&mut self, channel: u32) -> SandyardResult<()> {
        let Some(import) = self.import.as_mut().filter(|i| {
            i.channel == channel && matches!(i.step, ImportStep::Ready { .. }) && i.window > 0
        }) else {
            return Err(refused("No delivery of commits waits for a go-ahead."));
        };
        import.step = ImportStep::Committing;
        import.window -= 1;
        import.stalled_at = Instant::now() + self.import_limits.0;
        self.link.enqueue(Frame::Data {
            channel,
            data: vec![import::GO],
        })?;
        let _ = self.link.flush();
        Ok(())
    }

    /// Gives the outstanding delivery up. Its end, which [`Self::import_progress`] then tells, is
    /// [`ImportOutcome::Cancelled`], or unknown after the go-ahead.
    pub fn cancel_import(&mut self, channel: u32) {
        if self.import.as_ref().is_some_and(|i| i.channel == channel) {
            let _ = self.end_import(ImportOutcome::Cancelled, false);
            let _ = self.link.flush();
        }
    }

    /// Ends the outstanding delivery. `closed` says that the starter has let go of the channel.
    /// An outcome that only means "no answer" is unknown after the go-ahead.
    fn end_import(&mut self, outcome: ImportOutcome, closed: bool) -> SandyardResult<()> {
        let Some(import) = self.import.take() else {
            return Ok(());
        };
        let no_answer = matches!(
            outcome,
            ImportOutcome::Cancelled | ImportOutcome::TimedOut | ImportOutcome::Lost
        );
        let outcome = match import.step {
            ImportStep::Committing if no_answer => ImportOutcome::Unknown,
            _ => outcome,
        };
        self.import_end = Some((import.channel, outcome));
        if !closed {
            // What the starter has already sent on this channel is then dropped without an error.
            self.ports
                .close_aborted_open(import.channel, &mut self.link)?;
        }
        Ok(())
    }

    /// One frame on the channel of the outstanding delivery. What makes no sense while the channel
    /// is open ends only the delivery. Once both sides have closed the channel, a further frame on
    /// it breaks the link, as for a port. An honest starter never sends one.
    fn import_frame(&mut self, frame: Frame) -> SandyardResult<()> {
        let stall = self.import_limits.0;
        let Some(import) = self.import.as_mut() else {
            return Ok(());
        };
        let channel = import.channel;
        match (frame, import.step) {
            (Frame::Opened { .. }, ImportStep::Opening) => {
                import.step = ImportStep::Sending;
                import.stalled_at = Instant::now() + stall;
                return Ok(());
            }
            (Frame::OpenFailed { errno, .. }, ImportStep::Opening) => {
                let outcome = match errno {
                    libc::EBUSY => ImportOutcome::PreviousEnding,
                    _ => ImportOutcome::Failed,
                };
                return self.end_import(outcome, true);
            }
            (Frame::Window { credit, .. }, step) if step != ImportStep::Opening => {
                let window = import.window + credit as usize;
                if window <= CHANNEL_WINDOW {
                    import.window = window;
                    import.stalled_at = Instant::now() + stall;
                    return Ok(());
                }
            }
            (Frame::Data { data, .. }, step) if step != ImportStep::Opening => {
                if data == [import::READY] && step == ImportStep::Checking {
                    import.step = ImportStep::Ready { told: false };
                    return Ok(());
                }
                // Before the go-ahead, only a failure can be true.
                let answer = match data[..] {
                    [code] => ImportOutcome::from_code(code),
                    _ => None,
                };
                let answer = answer.filter(|answer| {
                    step == ImportStep::Committing || answer.status() == DeliveryStatus::Failed
                });
                if let Some(outcome) = answer {
                    return self.end_import(outcome, false);
                }
            }
            (Frame::HalfClose { .. }, _) => return self.end_import(ImportOutcome::Lost, false),
            (Frame::Close { .. }, _) => {
                self.end_import(ImportOutcome::Lost, true)?;
                return self.link.enqueue(Frame::Close { channel });
            }
            _ => (),
        }
        self.end_import(ImportOutcome::Lost, false)
    }

    /// Queues as much of the bundle as the window and the link take, and watches the time.
    fn drive_import(&mut self) -> SandyardResult<()> {
        let Some(import) = self.import.as_mut() else {
            return Ok(());
        };
        if Instant::now() >= import.deadline() {
            return self.end_import(ImportOutcome::TimedOut, false);
        }
        while import.can_send() && self.link.outbound_bytes() < IMPORT_LOW_WATER {
            let size = (MAX_FRAME_DATA as u64)
                .min(import.window as u64)
                .min(import.left) as usize;
            let mut data = vec![0u8; size];
            if import.bundle.read_exact(&mut data).is_err() {
                return self.end_import(ImportOutcome::DamagedBundle, false);
            }
            import.left -= size as u64;
            import.window -= size;
            if import.left == 0 {
                import.step = ImportStep::Checking;
            }
            let channel = import.channel;
            self.link.enqueue(Frame::Data { channel, data })?;
        }
        Ok(())
    }

    /// Closes an active or pending channel at once without losing track of frames still in flight.
    pub fn close_channel(&mut self, channel: u32) {
        if let Some(pending) = self.pending_ports.remove(&channel) {
            if pending.hook.is_none() {
                crate::frames::reset_socket(&pending.stream);
            }
            let _ = self.ports.close_aborted_open(channel, &mut self.link);
        } else if let Some(state) = self.pending_execs.get_mut(&channel) {
            if *state != ExecTrack::Abandoned {
                *state = ExecTrack::Abandoned;
                let _ = self.link.enqueue(Frame::Close { channel });
            }
        } else {
            self.ports.close_channel(channel, &mut self.link);
        }
        let _ = self.link.flush();
    }

    /// Appends `pollfd` entries for the framed link and every active port stream, returning a
    /// token used by [`Self::drive`].
    pub fn push_poll_fds(&mut self, fds: &mut Vec<libc::pollfd>) -> (usize, Vec<u32>) {
        let start = fds.len();
        let link_events = self.link.poll_events();
        // Once the starter closed the link after `Frame::Exit` and nothing waits to be written,
        // `poll_events()` is `0`; pass `-1` so an unmaskable `POLLHUP` cannot spin the supervisor
        // while it waits for the outer wall process to exit.
        fds.push(libc::pollfd {
            fd: if link_events == 0 {
                -1
            } else {
                self.link.as_fd().as_raw_fd()
            },
            events: link_events,
            revents: 0,
        });
        let watched = self.ports.push_poll_fds(fds, self.link.outbound_bytes());
        (start, watched)
    }

    pub fn next_timeout(&self) -> Option<Duration> {
        if self.link.hit_read_cap() {
            return Some(Duration::ZERO);
        }
        let now = Instant::now();
        let port_open_wait = self
            .pending_ports
            .values()
            .map(|p| p.deadline.saturating_duration_since(now))
            .min();
        let exec_open_wait = self
            .pending_execs
            .values()
            .filter_map(|state| match state {
                ExecTrack::Opening { deadline } => Some(deadline.saturating_duration_since(now)),
                ExecTrack::Running | ExecTrack::Abandoned => None,
            })
            .min();
        let import_wait = self.import.as_ref().map(|import| {
            if import.can_send() && self.link.outbound_bytes() < IMPORT_LOW_WATER {
                return Duration::ZERO;
            }
            import.deadline().saturating_duration_since(now)
        });
        [
            self.ports.next_timeout(),
            port_open_wait,
            exec_open_wait,
            import_wait,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Advances non-blocking I/O on the framed link and active port channels.
    pub fn drive(
        &mut self,
        watched: &[u32],
        polled: &[libc::pollfd],
    ) -> SandyardResult<Vec<StarterEvent>> {
        let driven = self.drive_inner(watched, polled);
        if driven.is_err() || !self.is_usable() {
            self.end_import(ImportOutcome::Lost, true)?;
        }
        match driven {
            Ok(events) => Ok(events),
            Err(err) => {
                if self.broken_reason.is_none() {
                    self.broken_reason = Some(err.message.clone());
                }
                Err(err)
            }
        }
    }

    /// Non-blockingly drains any frames already waiting on the starter link.
    pub fn poll_incoming(&mut self) -> SandyardResult<Vec<StarterEvent>> {
        self.drive(&[], &[])
    }

    /// The same for a delivery, which only wants to know how its import stands. The events are
    /// those of the `exec` beside it, and each comes only once. So they wait for
    /// [`Self::take_unheard`]. An error stays in [`Self::broken_reason`].
    pub(crate) fn look(&mut self) {
        if let Ok(events) = self.poll_incoming() {
            self.unheard.extend(events);
        }
    }

    /// What [`Self::look`] has read since the last call, in the order in which it came.
    pub(crate) fn take_unheard(&mut self) -> Vec<StarterEvent> {
        std::mem::take(&mut self.unheard)
    }

    fn record_agent_exit(
        &mut self,
        code: i32,
        status: AgentStatus,
    ) -> SandyardResult<StarterEvent> {
        if self.agent_exit.is_some() {
            return Err(refused("The starter sent a second exit frame."));
        }
        self.agent_exit = Some((code, status));
        Ok(StarterEvent::AgentExited { code })
    }

    fn handle_exit(&mut self, frame: Frame) -> SandyardResult<Option<StarterEvent>> {
        let (code, status) = match frame {
            Frame::Exit {
                channel: AGENT_CHANNEL,
                code,
            } => (code, AgentStatus::Exited(code)),
            Frame::AgentSignal(signal) => (128 + signal, AgentStatus::Signaled(signal)),
            Frame::AgentNotStarted(code) => (code, AgentStatus::Unknown),
            Frame::Exit { channel, code } => {
                let Some(state) = self.pending_execs.remove(&channel) else {
                    return Err(refused("The starter sent an exit for an unknown exec."));
                };
                let told = state != ExecTrack::Abandoned;
                return Ok(told.then_some(StarterEvent::ExecExited { channel, code }));
            }
            _ => return Err(refused("The starter sent something else than an exit.")),
        };
        self.record_agent_exit(code, status).map(Some)
    }

    /// Reads what [`say_last_exits`] has sent, once the link is at its end. Whatever the starter
    /// said, it said before that. So this never waits. Nothing there can have come over the link as
    /// well, so everything that does not fit is an error.
    fn hear_last_exits(&mut self, events: &mut Vec<StarterEvent>) -> SandyardResult<()> {
        let Some(mut exits) = self.last_exits.take() else {
            return Ok(());
        };
        let had_code = self.agent_exit.is_some();
        exits.read_available()?;
        while let Some(frame) = exits.next_frame()? {
            events.extend(self.handle_exit(frame)?);
            if had_code {
                return Err(refused("The starter sent an exit after its last one."));
            }
        }
        if exits.has_rest() {
            return Err(refused("The last exit codes of the starter are damaged."));
        }
        Ok(())
    }

    /// Reads what waits on the link and handles its frames. As long as the starter can still
    /// write, this fills the buffer at most [`DRAIN_PASSES`] times, see there. When the starter
    /// has closed its end, it reads to the end: nothing more can come then, and the exit code of
    /// the command, which is the last frame, must be known before anybody asks how the yard ended.
    fn drain_incoming(&mut self, events: &mut Vec<StarterEvent>) -> SandyardResult<()> {
        let mut passes = 0;
        loop {
            self.link.read_available()?;
            let capped = self.link.hit_read_cap();
            let mut drained_any = false;
            // What a starter was writing when it ended has no meaning any more. After the exit code
            // of the main command it sends nothing.
            while !(self.agent_exit.is_none() && self.link.is_cut_off())
                && let Some(frame) = self.link.next_frame()?
            {
                drained_any = true;
                if self
                    .import
                    .as_ref()
                    .is_some_and(|i| i.channel == frame.channel())
                {
                    self.import_frame(frame)?;
                    continue;
                }
                match frame {
                    Frame::Exit { .. } | Frame::AgentSignal(_) | Frame::AgentNotStarted(_) => {
                        events.extend(self.handle_exit(frame)?);
                    }
                    Frame::Opened { channel } => {
                        if let Some(pending) = self.pending_ports.remove(&channel) {
                            let hook_ok = match pending.hook {
                                Some(hook) => hook(&pending.stream, Ok(())).is_ok(),
                                None => true,
                            };
                            if hook_ok {
                                self.ports.insert_connected(channel, pending.stream)?;
                                events.push(StarterEvent::Opened { channel });
                            } else {
                                // The caller disconnected before `Opened`; record `channel` in the
                                // two-way close set so any banner `Data` or `HalfClose` already in
                                // flight from the yard service is discarded without breaking the link.
                                self.ports.close_aborted_open(channel, &mut self.link)?;
                            }
                        } else if self.ports.is_awaiting_close_ack(channel) {
                            // Pending port was cancelled or timed out before `Opened` arrived.
                        } else if let Some(state) = self.pending_execs.get_mut(&channel) {
                            match *state {
                                ExecTrack::Opening { .. } => {
                                    *state = ExecTrack::Running;
                                    events.push(StarterEvent::Opened { channel });
                                }
                                ExecTrack::Abandoned => (),
                                ExecTrack::Running => {
                                    return Err(refused(
                                        "The starter opened an exec channel twice.",
                                    ));
                                }
                            }
                        } else {
                            return Err(refused("The starter opened an unknown channel."));
                        }
                    }
                    Frame::OpenFailed { channel, errno } => {
                        if let Some(pending) = self.pending_ports.remove(&channel) {
                            pending.never_opened(errno);
                            events.push(StarterEvent::OpenFailed { channel, errno });
                        } else if self.ports.retire_open_failed(channel) {
                            // Cancelled or timed-out pending port retired by starter's `OpenFailed`.
                        } else if let Some(state) = self.pending_execs.remove(&channel) {
                            if state != ExecTrack::Abandoned {
                                events.push(StarterEvent::OpenFailed { channel, errno });
                            }
                        } else {
                            return Err(refused("The starter failed an unknown channel."));
                        }
                    }
                    Frame::Data { .. }
                    | Frame::Window { .. }
                    | Frame::HalfClose { .. }
                    | Frame::Close { .. } => {
                        self.ports.handle_frame(frame, &mut self.link)?;
                    }
                    Frame::OpenExec { .. } | Frame::OpenPort { .. } | Frame::OpenImport { .. } => {
                        return Err(refused(
                            "The starter sent a request that only the supervisor may send.",
                        ));
                    }
                }
            }
            if !capped || !drained_any {
                break;
            }
            passes += 1;
            if passes >= self.drain_passes && !self.link.peer_has_ended() {
                break;
            }
        }
        if self.link.is_eof() {
            // Only what is tolerated above is left. With the exit code it would be an error.
            self.link.forget_cut_off();
            self.hear_last_exits(events)?;
        }
        Ok(())
    }

    fn drive_inner(
        &mut self,
        watched: &[u32],
        polled: &[libc::pollfd],
    ) -> SandyardResult<Vec<StarterEvent>> {
        let mut events = Vec::new();
        let mut peer_write_closed = !self.link.flush_or_closed()?;
        self.drain_incoming(&mut events)?;
        if polled.len() > 1 {
            self.ports.drive(watched, &polled[1..], &mut self.link)?;
        }
        self.drive_import()?;

        let now = Instant::now();
        let expired_ports: Vec<u32> = self
            .pending_ports
            .iter()
            .filter_map(|(&ch, p)| (now >= p.deadline).then_some(ch))
            .collect();
        for channel in expired_ports {
            if let Some(pending) = self.pending_ports.remove(&channel) {
                pending.never_opened(libc::ETIMEDOUT);
                self.ports.close_aborted_open(channel, &mut self.link)?;
                events.push(StarterEvent::OpenFailed {
                    channel,
                    errno: libc::ETIMEDOUT,
                });
            }
        }
        let expired_execs: Vec<u32> = self
            .pending_execs
            .iter()
            .filter_map(|(&ch, state)| match state {
                ExecTrack::Opening { deadline } if now >= *deadline => Some(ch),
                _ => None,
            })
            .collect();
        for channel in expired_execs {
            if let Some(state) = self.pending_execs.get_mut(&channel) {
                *state = ExecTrack::Abandoned;
                self.link.enqueue(Frame::Close { channel })?;
                events.push(StarterEvent::OpenFailed {
                    channel,
                    errno: libc::ETIMEDOUT,
                });
            }
        }

        if !peer_write_closed {
            peer_write_closed = !self.link.flush_or_closed()?;
        }
        if peer_write_closed {
            // Starter already closed its socket: drain any waiting `Frame::Exit` first and drop
            // now-undeliverable control frames (e.g. `Window` or `Close`) rather than turning a
            // clean exit into `Broken pipe`. Still fail closed if no `Frame::Exit` arrived.
            self.drain_incoming(&mut events)?;
            self.link.discard_outbound();
        }
        if (self.link.is_eof() || peer_write_closed)
            && self.agent_exit.is_none()
            && self.broken_reason.is_none()
        {
            self.broken_reason = Some("The starter in the yard ended before the command.".into());
            self.ended_without_code = self.link.is_eof();
        }
        Ok(events)
    }
}

/// The supervisor's initial handshake link to the starter of one yard.
#[derive(Debug)]
pub struct StartLink {
    channel: UnixStream,
    yard_output: Option<OwnedFd>,
    ready: PipeReader,
    words: Vec<u8>,
    /// What the helper, bubblewrap and nono have written so far.
    text: Vec<u8>,
    /// Whether the profile of nono leaves sockets to the starter, which then has to confirm it.
    own_sockets: bool,
}

impl StartLink {
    /// Creates a handshake link expecting the caller's own `/` (for running `internal-starter`
    /// standalone outside a yard in tests). Yard starts must use [`Self::for_plan`]: inside a yard
    /// `/` is the yard's empty root directory, so accidentally using [`Self::new`] for a yard start
    /// fails closed at `/`.
    pub fn new() -> SandyardResult<Self> {
        let setup = failed("prepare the start of the yard");
        let root = open_root_no_follow().map_err(&setup)?;
        let meta = root.metadata().map_err(&setup)?;
        let read_only = is_read_only_mount(&root, Path::new("/"))?;
        Self::from_encoded_mounts(encode_mount_list(&[ExpectedMount {
            target: PathBuf::from("/"),
            dev: meta.dev(),
            ino: meta.ino(),
            read_only,
        }])?)
    }

    /// Creates a handshake link carrying the expected `(target, dev, ino, read_only)` list taken
    /// directly from `plan.mounts()`.
    ///
    /// The caller must keep `plan`'s descriptors open until [`Self::wait_until_checked`] returns so
    /// no expected `(dev, ino)` can be freed and reused before the starter checks the mounts.
    pub fn for_plan(plan: &MountPlan) -> SandyardResult<Self> {
        let list: Vec<ExpectedMount> = plan
            .mounts()
            .iter()
            .map(|m| ExpectedMount {
                target: m.target.clone(),
                dev: m.source.dev(),
                ino: m.source.ino(),
                read_only: m.access == MountAccess::ReadOnly,
            })
            .collect();
        Self::from_encoded_mounts(encode_mount_list(&list)?)
    }

    fn from_encoded_mounts(encoded: Vec<u8>) -> SandyardResult<Self> {
        let setup = failed("prepare the start of the yard");
        let (channel, yard_output) = UnixStream::pair().map_err(&setup)?;
        let (ready, ready_in) = io::pipe().map_err(&setup)?;
        let (mounts_out, mut mounts_in) = io::pipe().map_err(&setup)?;
        send_files(&channel, b"r", &[ready_in.as_fd(), mounts_out.as_fd()]).map_err(&setup)?;
        drop((ready_in, mounts_out));
        if encoded.len() <= libc::PIPE_BUF {
            mounts_in.write_all(&encoded).map_err(&setup)?;
            drop(mounts_in);
        } else {
            thread::Builder::new()
                .spawn(move || {
                    let _ = mounts_in.write_all(&encoded);
                })
                .map_err(&setup)?;
        }
        Ok(Self {
            channel,
            yard_output: Some(yard_output.into()),
            ready,
            words: Vec::new(),
            text: Vec::new(),
            own_sockets: false,
        })
    }

    /// Accepts only a starter that confirms `wall`. Without this call it is the one that refuses
    /// every socket file.
    pub fn expecting(self, wall: SocketWall) -> Self {
        Self {
            own_sockets: wall.is_own_only(),
            ..self
        }
    }

    /// The output and the error output of the yard. Its input must be `/dev/null`.
    ///
    /// The supervisor must not keep a copy, or it learns of a failed start only after the
    /// time limit.
    pub fn take_yard_output(&mut self) -> SandyardResult<OwnedFd> {
        self.yard_output
            .take()
            .ok_or_else(|| refused("The yard already has its output."))
    }

    /// Waits until the starter has found nothing wrong and has the expected wall for sockets.
    pub fn wait_until_checked(&mut self, limit: Duration) -> SandyardResult<()> {
        self.listen(limit, |words| {
            words.strip_prefix(OWN_SOCKETS_HOLD).unwrap_or(words) == CHECKED
        })?;
        let confirmed = self.words.starts_with(OWN_SOCKETS_HOLD);
        if confirmed != self.own_sockets {
            return Err(Refusal::new(
                RefusalKind::MissingProtection,
                "The starter and the profile of nono do not agree on what keeps the yard from \
                 local sockets.",
            ));
        }
        if confirmed {
            self.words.drain(..OWN_SOCKETS_HOLD.len());
        }
        Ok(())
    }

    /// Opens the folder with nono's record. It stays readable after the yard has ended.
    ///
    /// `wall_pid` is the process that the supervisor started and has not waited for: the
    /// helper, which has become bubblewrap. Call this after [`Self::wait_until_checked`], when
    /// the yard is complete, and before [`Self::start_command_framed`].
    pub fn open_record_folder(&self, wall_pid: u32) -> SandyardResult<OwnedFd> {
        let setup = failed("open the folder with nono's record");
        let child = only_child(wall_pid)?;
        let folder = File::options()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(format!("/proc/{child}/root{NONO_STATE}"))
            .map_err(&setup)?;
        // SAFETY: the structure holds only numbers, for which zero is a valid value.
        let mut found: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: the descriptor is open and `found` is live.
        check(unsafe { libc::fstatfs(folder.as_raw_fd(), &raw mut found) }).map_err(&setup)?;
        if !is_record_fs(&found) {
            return Err(refused(
                "The folder with nono's record is not the expected one.",
            ));
        }
        // The number could have been given to another program before the folder was opened.
        if only_child(wall_pid)? != child {
            return Err(refused("The first process of the yard has changed."));
        }
        Ok(folder.into())
    }

    /// Gives the starter the input and the output of the command, and lets it go on.
    pub fn start_command(
        self,
        stdio: (OwnedFd, OwnedFd, OwnedFd),
        limit: Duration,
    ) -> SandyardResult<CommandStart> {
        self.start_command_framed(stdio, limit)
            .map(|(start, _starter)| start)
    }

    /// Gives the starter the input and the output of the command together with two dedicated
    /// `CLOEXEC` Unix sockets, one for frames and one for the last exit codes, returning both
    /// [`CommandStart`] and [`StarterLink`].
    ///
    /// From here on, everything that nono writes is read and dropped in a thread, so that nono
    /// never waits. Its text can contain paths and links.
    pub fn start_command_framed(
        self,
        files: (OwnedFd, OwnedFd, OwnedFd),
        limit: Duration,
    ) -> SandyardResult<(CommandStart, StarterLink)> {
        self.start_command_proven(files, limit, &mut false)
    }

    /// The same. After an error, `never_ran` says whether it is certain that the command did not run.
    /// A starter that was too slow may have started it after the last look at its words.
    pub(crate) fn start_command_proven(
        mut self,
        (stdin, stdout, stderr): (OwnedFd, OwnedFd, OwnedFd),
        limit: Duration,
        never_ran: &mut bool,
    ) -> SandyardResult<(CommandStart, StarterLink)> {
        *never_ran = true;
        // The thread exists before the command, which could use up all processes.
        let (hand_over, rest) = mpsc::channel::<UnixStream>();
        let read_and_drop = move || match rest.recv() {
            Ok(mut channel) => io::copy(&mut channel, &mut io::sink()).map(drop),
            // The start was refused.
            Err(_) => Ok(()),
        };
        thread::Builder::new()
            .spawn(read_and_drop)
            .map_err(failed("make a thread for the output of nono"))?;

        let (supervisor_end, starter_end) =
            UnixStream::pair().map_err(failed("prepare the framed link to the starter"))?;
        let (last_exits, starter_exits) =
            UnixStream::pair().map_err(failed("prepare the link for the last exit codes"))?;
        let starter_link = StarterLink::with_last_exits(supervisor_end, last_exits)?;
        let files = [
            stdin.as_fd(),
            stdout.as_fd(),
            stderr.as_fd(),
            starter_end.as_fd(),
            starter_exits.as_fd(),
        ];
        *never_ran = false;
        // If the yard has just ended, the reason is found below.
        let _ = send_files(&self.channel, b"f", &files);
        drop((stdin, stdout, stderr, starter_end, starter_exits));
        let start = match self.listen(limit, |_| false) {
            Ok(()) => {
                let rest = self.words.strip_prefix(STARTED).unwrap_or_default();
                if let Some(reason) = rest.strip_prefix(b"refused\n") {
                    match str::from_utf8(reason)
                        .ok()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        Some(reason) => {
                            *never_ran = true;
                            return Err(refused(reason));
                        }
                        None => CommandStart::FailedAfterStarted(refused(
                            "The starter sent an unknown word.",
                        )),
                    }
                } else if rest.is_empty() {
                    CommandStart::Running
                } else if let Some(errno) = str::from_utf8(rest)
                    .ok()
                    .and_then(|n| n.trim().parse().ok())
                {
                    CommandStart::NotStarted { errno }
                } else {
                    CommandStart::FailedAfterStarted(refused("The starter sent an unknown word."))
                }
            }
            Err(error) if self.words.starts_with(STARTED) => {
                CommandStart::FailedAfterStarted(error)
            }
            Err(error) => return Err(error),
        };
        // It cannot fail, because the thread waits for exactly this.
        let _ = hand_over.send(self.channel);
        Ok((start, starter_link))
    }

    /// Reads until `enough`, or until the pipe closes after `started`. Everything else is a
    /// refusal, with the text that has come from the yard before `started`.
    fn listen(&mut self, limit: Duration, enough: fn(&[u8]) -> bool) -> SandyardResult<()> {
        let end = Instant::now() + limit;
        let mut buffer = [0; 1024];
        while !enough(&self.words) {
            let ready = match self.wait_for_both(end) {
                Ok(ready) => ready,
                Err(error) => {
                    self.drain_ready_nonblocking(&mut buffer);
                    return Err(error);
                }
            };
            if !ready {
                self.drain_ready_nonblocking(&mut buffer);
                if self.words.starts_with(STARTED) {
                    return Err(refused(
                        "The starter did not finish starting the command in time.",
                    ));
                }
                return Err(self.refusal("The command did not start in time."));
            }
            match self.ready.read(&mut buffer) {
                Ok(0) if self.words.starts_with(STARTED) => return Ok(()),
                Ok(0) => {
                    let last_words = Instant::now() + LAST_WORDS;
                    while self.wait_for_text(last_words)? {}
                    return Err(self.refusal("The yard ended before the command started."));
                }
                Ok(n) => {
                    let take = n.min(buffer.len() - self.words.len());
                    self.words.extend(&buffer[..take]);
                    if take < n {
                        return Err(refused("The starter sent too much."));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(failed("read from the starter")(e)),
            }
        }
        Ok(())
    }

    /// Drains any bytes already buffered in `self.ready` without blocking so a simultaneous write
    /// of `started` before a timeout or poll error is never missed.
    fn drain_ready_nonblocking(&mut self, buffer: &mut [u8; 1024]) {
        // SAFETY: `self.ready` is a valid open pipe descriptor and `F_GETFL`/`F_SETFL` take plain ints.
        let flags = unsafe { libc::fcntl(self.ready.as_raw_fd(), libc::F_GETFL) };
        if flags < 0 {
            return;
        }
        // SAFETY: same open descriptor, setting `O_NONBLOCK` temporarily.
        if unsafe {
            libc::fcntl(
                self.ready.as_raw_fd(),
                libc::F_SETFL,
                flags | libc::O_NONBLOCK,
            )
        } == 0
        {
            while self.words.len() < buffer.len() {
                match self.ready.read(buffer) {
                    Ok(0) => break,
                    Ok(n) => {
                        let take = n.min(buffer.len() - self.words.len());
                        self.words.extend(&buffer[..take]);
                        if take < n {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
            // SAFETY: restores the original descriptor flags.
            unsafe {
                libc::fcntl(self.ready.as_raw_fd(), libc::F_SETFL, flags);
            }
        }
    }

    /// Waits for the pipe and reads the text meanwhile. Returns false when the time is over.
    fn wait_for_both(&mut self, end: Instant) -> SandyardResult<bool> {
        let mut text = true;
        loop {
            crate::supervisor::check_start()?;
            let left = end.saturating_duration_since(Instant::now());
            let mut files = [
                watch(Some(&self.ready), libc::POLLIN),
                watch(text.then_some(&self.channel), libc::POLLIN),
            ];
            wait(&mut files, Some(left.min(Duration::from_millis(10))), None)?;
            if files[1].revents != 0 {
                text = self.read_text();
            }
            if files[0].revents != 0 {
                return Ok(true);
            }
            if left.is_zero() {
                return Ok(false);
            }
        }
    }

    /// Returns false at the end of the text or when the time is over.
    fn wait_for_text(&mut self, end: Instant) -> SandyardResult<bool> {
        crate::supervisor::check_start()?;
        let left = end.saturating_duration_since(Instant::now());
        let mut files = [watch(Some(&self.channel), libc::POLLIN)];
        wait(&mut files, Some(left.min(Duration::from_millis(10))), None)?;
        Ok(match files[0].revents {
            0 => !left.is_zero(),
            _ => self.read_text(),
        })
    }

    fn read_text(&mut self) -> bool {
        let mut buffer = [0; REASON];
        let Ok(n @ 1..) = self.channel.read(&mut buffer) else {
            return false;
        };
        let room = REASON - self.text.len();
        self.text.extend(&buffer[..n.min(room)]);
        true
    }

    /// The text is for the owner's eyes only and never goes into the log. [`Refusal`] escapes
    /// it when it is shown.
    fn refusal(&self, what: &str) -> Refusal {
        let text = String::from_utf8_lossy(&self.text);
        let refusal = RefusalKind::MissingProtection;
        Refusal::new(refusal, format!("{what}\n{}", text.trim()).trim_end())
    }
}

/// bubblewrap has exactly one child: the first process of the yard.
fn only_child(pid: u32) -> SandyardResult<u32> {
    let list = fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
        .map_err(failed("find the first process of the yard"))?;
    let mut children = list.split_whitespace().map(str::parse);
    match (children.next(), children.next()) {
        (Some(Ok(child)), None) => Ok(child),
        _ => Err(refused("The yard does not have exactly one first process.")),
    }
}

// ---------------------------------------------------------------------------
// The starter in the yard
// ---------------------------------------------------------------------------

static CHILD_BELL_FD: AtomicI32 = AtomicI32::new(-1);

struct ChildBell {
    hear: PipeReader,
    _ring: PipeWriter,
}

impl ChildBell {
    fn install() -> SandyardResult<Self> {
        let (hear, ring) = io::pipe().map_err(failed("prepare child wakeup pipe"))?;
        for fd in [hear.as_raw_fd(), ring.as_raw_fd()] {
            // SAFETY: `F_GETFL` and `F_SETFL` take plain integer arguments on open descriptors.
            unsafe {
                let flags = check(libc::fcntl(fd, libc::F_GETFL))
                    .map_err(failed("configure child wakeup pipe"))?;
                check(libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK))
                    .map_err(failed("configure child wakeup pipe"))?;
            }
        }
        CHILD_BELL_FD.store(ring.as_raw_fd(), Ordering::Release);
        // SAFETY: `action` holds only plain scalar fields for which zero is valid, is live during
        // `sigaction`, and `on_sigchld` uses only async-signal-safe `write` while preserving `errno`.
        let rc = unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = on_sigchld as *const () as libc::sighandler_t;
            action.sa_flags = libc::SA_RESTART | libc::SA_NOCLDSTOP;
            libc::sigaction(libc::SIGCHLD, &raw const action, std::ptr::null_mut())
        };
        check(rc).map_err(failed("watch child processes"))?;
        Ok(Self { hear, _ring: ring })
    }

    fn drain(&mut self) {
        let mut scratch = [0u8; 64];
        while let Ok(1..) = self.hear.read(&mut scratch) {}
    }
}

impl Drop for ChildBell {
    fn drop(&mut self) {
        CHILD_BELL_FD.store(-1, Ordering::Release);
    }
}

extern "C" fn on_sigchld(_: libc::c_int) {
    // SAFETY: `__errno_location` and `write` are async-signal-safe; an invalid `-1` fd is harmless.
    unsafe {
        let saved = *libc::__errno_location();
        let _ = libc::write(
            CHILD_BELL_FD.load(Ordering::Acquire),
            b"c".as_ptr().cast(),
            1,
        );
        *libc::__errno_location() = saved;
    }
}

fn ensure_above_stdio(fd: OwnedFd) -> SandyardResult<OwnedFd> {
    if fd.as_raw_fd() > 2 {
        return Ok(fd);
    }
    // SAFETY: `fd` is open and `F_DUPFD_CLOEXEC` duplicates to a fresh descriptor `>= 3`.
    let duped = check(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) })
        .map_err(failed("move descriptor above standard streams"))?;
    // SAFETY: `duped` is a newly created file descriptor owned solely here.
    Ok(unsafe { OwnedFd::from_raw_fd(duped) })
}

fn close_unlisted_fds(keep: &[RawFd]) -> SandyardResult<()> {
    let look = failed("look at the open files");
    let mut to_close = Vec::new();
    for entry in fs::read_dir("/proc/self/fd").map_err(&look)? {
        let name = entry.map_err(&look)?.file_name();
        let number: RawFd = name
            .to_str()
            .and_then(|n| n.parse().ok())
            .ok_or_else(|| refused("An open file has no number."))?;
        if number > 2 && !keep.contains(&number) {
            to_close.push(number);
        }
    }
    for number in to_close {
        // SAFETY: `F_GETFD` checks whether `number` was the `read_dir` handle just closed.
        if unsafe { libc::fcntl(number, libc::F_GETFD) } < 0 {
            continue;
        }
        // SAFETY: `number` is an open extra descriptor (such as nono's nameless socket) owned by
        // no Rust handle.
        check(unsafe { libc::close(number) }).map_err(failed("close an extra open file"))?;
    }
    Ok(())
}

enum SpawnOutcome {
    Running(Child),
    ExecFailed { errno: i32, exit_code: i32 },
}

fn spawn_child_in_own_session(
    command: &[OsString],
    env: &[(OsString, OsString)],
    (stdin, stdout, stderr): (OwnedFd, OwnedFd, OwnedFd),
) -> Result<SpawnOutcome, (i32, Refusal)> {
    let [program, arguments @ ..] = command else {
        return Err((libc::EINVAL, refused("There is no command to start.")));
    };
    let is_tty = [&stdin, &stdout, &stderr]
        .into_iter()
        .all(io::IsTerminal::is_terminal);
    let mut err_copy = File::from(stderr.try_clone().map_err(|e| {
        let errno = e.raw_os_error().unwrap_or(libc::EIO);
        (errno, failed("prepare command error output")(e))
    })?);
    let (mut pre_ok_r, pre_ok_w) = io::pipe().map_err(|e| {
        let errno = e.raw_os_error().unwrap_or(libc::EIO);
        (errno, failed("prepare child startup pipe")(e))
    })?;
    let pre_ok_fd = pre_ok_w.as_raw_fd();

    let mut child_cmd = Command::new(program);
    child_cmd
        .args(arguments)
        .env_clear()
        .envs(env.iter().cloned())
        .stdin(Stdio::from(stdin))
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr));

    // SAFETY: `pre_exec` runs in the single-threaded starter child right before `execve` and
    // calls only async-signal-safe syscalls (`signal`, `setsid`, `ioctl`, `close_range`, `write`).
    unsafe {
        child_cmd.pre_exec(move || {
            libc::signal(libc::SIGCHLD, libc::SIG_DFL);
            check(libc::setsid())?;
            if is_tty {
                check(libc::ioctl(0, libc::TIOCSCTTY, 0))?;
            }
            // Second-layer defense behind `O_CLOEXEC` and `close_unlisted_fds`: forces close-on-exec
            // on every descriptor above 2 right before `execve`, so even a future handle opened
            // without `O_CLOEXEC` in the starter can never leak into the agent or `open exec`.
            check(libc::close_range(
                3,
                libc::c_uint::MAX,
                libc::CLOSE_RANGE_CLOEXEC as libc::c_int,
            ))?;
            let _ = libc::write(pre_ok_fd, b"1".as_ptr().cast(), 1);
            Ok(())
        });
    }

    let spawned = child_cmd.spawn();
    drop(child_cmd);
    drop(pre_ok_w);

    match spawned {
        Ok(child) => {
            drop(err_copy);
            Ok(SpawnOutcome::Running(child))
        }
        Err(error) => {
            let errno = error.raw_os_error().unwrap_or(libc::EINVAL);
            let mut mark = [0u8; 1];
            let reached_exec = pre_ok_r.read(&mut mark).is_ok_and(|n| n == 1);
            if !reached_exec {
                drop(err_copy);
                return Err((errno, failed("prepare the child session")(error)));
            }
            let name = program.to_string_lossy();
            let _ = writeln!(err_copy, "sandyard: could not start {name:?}: {error}");
            drop(err_copy);
            let exit_code = if errno == libc::ENOENT { 127 } else { 126 };
            Ok(SpawnOutcome::ExecFailed { errno, exit_code })
        }
    }
}

fn status_exit_code(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        code
    } else if let Some(sig) = status.signal() {
        128 + sig
    } else {
        1
    }
}

/// The one process in the yard that stores commits of the owner in the copy. The starter only
/// passes bytes between it and the link, as for a port.
struct ImportProcess {
    channel: u32,
    child: Child,
    /// Set once its connection is closed, for example because the supervisor has cancelled.
    killed_at: Option<Instant>,
}

impl ImportProcess {
    /// Starts this program again, with an empty environment and nothing open but the connection.
    fn start(starter_exe: &CStr, request: &[u8], channel: u32) -> io::Result<(Self, UnixStream)> {
        let (mut ours, theirs) = UnixStream::pair()?;
        // The connection takes a whole request at once, or the import does not start.
        ours.set_nonblocking(true)?;
        ours.write_all(&(request.len() as u32).to_be_bytes())?;
        ours.write_all(request)?;
        let mut command = Command::new(OsStr::from_bytes(starter_exe.to_bytes()));
        command
            .args(["internal-starter", "--", import::INTERNAL_IMPORT_FLAG])
            .env_clear()
            // Sandyard does not start without one. Nothing here uses it.
            .env("HOME", "/nonexistent")
            .current_dir("/")
            .stdin(OwnedFd::from(theirs))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: `pre_exec` runs in the single-threaded starter child right before `execve` and
        // makes only system calls that take plain numbers.
        unsafe {
            command.pre_exec(|| {
                libc::signal(libc::SIGCHLD, libc::SIG_DFL);
                check(libc::setsid())?;
                check(libc::close_range(
                    3,
                    libc::c_uint::MAX,
                    libc::CLOSE_RANGE_CLOEXEC as libc::c_int,
                ))?;
                Ok(())
            });
        }
        let child = command.spawn()?;
        let process = Self {
            channel,
            child,
            killed_at: None,
        };
        Ok((process, ours))
    }

    /// Collects the process when it has ended. One without a connection has a few seconds to take
    /// its files back, and is then killed, so that a stopped one cannot block the next delivery.
    fn tend(this: &mut Option<Self>, connected: impl Fn(u32) -> bool) -> Option<Duration> {
        let process = this.as_mut()?;
        if !matches!(process.child.try_wait(), Ok(None)) {
            *this = None;
            return None;
        }
        if connected(process.channel) {
            return None;
        }
        let end = *process
            .killed_at
            .get_or_insert_with(|| Instant::now() + IMPORT_END_TIME);
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            // SAFETY: the process has a session of its own and is not collected yet, so `-pid` is
            // its group and no other.
            unsafe { libc::kill(-(process.child.id() as i32), libc::SIGKILL) };
            // The signal of its end wakes the loop.
            return None;
        }
        Some(left)
    }
}

/// Entry point for the hidden `internal-starter` role running inside `nono`.
///
/// The starter closes its memory (`PR_SET_DUMPABLE = 0`), checks its files and variables, forks
/// the agent in its own session while redirecting its own 0/1/2 to `/dev/null`, and stays as the
/// parent serving `open exec` and `open port` frames until the agent exits.
pub fn run_starter_role(args: &StarterRoleArgs) -> SandyardResult<i32> {
    run_starter_role_inner(args, || Ok(()), || ())
}

/// Test-build entry point with hooks directly before and after spawning the initial command.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn run_starter_role_with(
    args: &StarterRoleArgs,
    before_spawn: impl FnOnce() -> Result<(), (i32, Refusal)>,
    after_spawn: impl FnOnce(),
) -> SandyardResult<i32> {
    run_starter_role_inner(args, before_spawn, after_spawn)
}

fn run_starter_role_inner(
    args: &StarterRoleArgs,
    before_spawn: impl FnOnce() -> Result<(), (i32, Refusal)>,
    after_spawn: impl FnOnce(),
) -> SandyardResult<i32> {
    if args
        .command
        .first()
        .is_some_and(|w| w == crate::frames::INTERNAL_DIAL_FLAG)
    {
        if args.expected_env.is_empty()
            && !args.own_sockets
            && args.command.len() == 2
            && std::env::vars_os().next().is_none()
            && nameless_connection(3)
            && let Some(port) = args.command[1].to_str().and_then(|s| s.parse::<u16>().ok())
            && port > 0
        {
            crate::frames::run_execed_loopback_dialer(port);
        }
        return Err(refused("Invalid internal loopback dialer invocation."));
    }

    if args
        .command
        .first()
        .is_some_and(|w| w == import::INTERNAL_IMPORT_FLAG)
    {
        if args.expected_env.is_empty()
            && !args.own_sockets
            && args.command.len() == 1
            && std::env::vars_os().all(|(name, _)| name == "HOME")
            && nameless_connection(0)
        {
            return import::run_import_process();
        }
        return Err(refused("Invalid internal import invocation."));
    }

    // SAFETY: `PR_SET_DUMPABLE` takes plain integer arguments and dereferences no pointers.
    check(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) })
        .map_err(failed("close the memory of the starter"))?;
    // Before anything is started, so that the agent, every `exec` and every helper has it.
    sockets::keep_out(args.own_sockets).map_err(|e| {
        Refusal::new(
            RefusalKind::MissingProtection,
            format!("The starter could not keep the yard from local sockets: {e}"),
        )
    })?;

    let starter_exe = CString::new(
        std::env::current_exe()
            .map_err(failed("locate the starter program"))?
            .into_os_string()
            .into_vec(),
    )
    .map_err(|_| refused("The path of the starter contains a zero byte."))?;

    if args.command.is_empty() {
        return Err(refused("There is no command to start."));
    }
    check_files()?;
    let found: Vec<_> = std::env::vars_os().collect();
    let nono_folder = folder_of_nono_copy(&found);
    let env = checked_env(found, &args.expected_env)?;

    let lost = failed("reach the supervisor");
    // SAFETY: 2 is open, or the first use fails. `ManuallyDrop` leaves it open until redirected.
    let channel = ManuallyDrop::new(unsafe { UnixStream::from_raw_fd(2) });
    let (_, [ready, mounts]) = receive_files(&channel, &mut [0])
        .map_err(|_| Refusal::new(RefusalKind::MissingProtection, BAD_MOUNT_LIST))?;
    let ready = ensure_above_stdio(ready)?;
    let mounts = ensure_above_stdio(mounts)?;
    check_mounts(File::from(mounts))?;
    let mut ready = File::from(ready);
    if args.own_sockets {
        ready.write_all(OWN_SOCKETS_HOLD).map_err(&lost)?;
    }
    ready.write_all(CHECKED).map_err(&lost)?;

    // The supervisor has its own work now, and nothing of the agent runs in this yard yet. With the
    // copy still there, the yard only uses more memory, so that is no reason to refuse the start.
    if let Some(folder) = nono_folder {
        let _ = remove_nono_copy(Path::new(NONO_TMP), &folder);
    }

    let (_, [stdin, stdout, stderr, framed_fd, exits_fd]) =
        receive_files::<5>(&channel, &mut [0]).map_err(&lost)?;
    let stdin = ensure_above_stdio(stdin)?;
    let stdout = ensure_above_stdio(stdout)?;
    let stderr = ensure_above_stdio(stderr)?;
    let framed_fd = ensure_above_stdio(framed_fd)?;
    let exits_fd = ensure_above_stdio(exits_fd)?;

    let devnull = File::options()
        .read(true)
        .write(true)
        .custom_flags(libc::O_CLOEXEC)
        .open("/dev/null")
        .map_err(failed("open /dev/null"))?;
    let devnull = ensure_above_stdio(devnull.into())?;

    let mut bell = ChildBell::install()?;
    let frame_link = FrameLink::new(UnixStream::from(framed_fd))?;
    let last_exits = FrameLink::new(UnixStream::from(exits_fd))?;

    // Close nono's extra socket and any other descriptor besides the ones we still need.
    close_unlisted_fds(&[
        ready.as_raw_fd(),
        stdin.as_raw_fd(),
        stdout.as_raw_fd(),
        stderr.as_raw_fd(),
        frame_link.as_fd().as_raw_fd(),
        last_exits.as_fd().as_raw_fd(),
        devnull.as_raw_fd(),
        bell.hear.as_raw_fd(),
        bell._ring.as_raw_fd(),
    ])?;

    // Redirect the starter's own 0, 1 and 2 to `/dev/null`, closing its end of `StartLink`.
    for place in 0..=2 {
        // SAFETY: `devnull` is an open file (`>= 3`) and `place` is 0, 1 or 2.
        check(unsafe { libc::dup2(devnull.as_raw_fd(), place) })
            .map_err(failed("redirect the starter's own files"))?;
    }
    drop(devnull);
    let _ = channel;

    let mut link = Some(frame_link);
    let initial_cmd: Vec<OsString> = args.command.iter().map(OsString::from).collect();

    // Write `started` directly before spawning so a command that kills its starter at once cannot
    // close `ready` before `started` arrives and make the record say the command never ran. Keep
    // `ready` open until `spawn_child_in_own_session` returns so `ExecFailed` and pre-exec
    // failures still append their outcome before EOF.
    ready.write_all(&STARTED[CHECKED.len()..]).map_err(&lost)?;
    let spawned = before_spawn()
        .and_then(|()| spawn_child_in_own_session(&initial_cmd, &env, (stdin, stdout, stderr)));
    let mut agent = match spawned {
        Ok(SpawnOutcome::Running(child)) => {
            after_spawn();
            drop(ready);
            child
        }
        Ok(SpawnOutcome::ExecFailed { errno, exit_code }) => {
            let reply = format!("{errno}\n");
            let _ = ready.write_all(reply.as_bytes());
            drop(ready);
            if let Some(mut l) = link.take() {
                let _ = l.enqueue(Frame::AgentNotStarted(exit_code));
                let _ = l.flush_blocking(EXIT_FLUSH_TIME);
            }
            return Ok(exit_code);
        }
        Err((_, refusal)) => {
            let end = refusal.message.floor_char_boundary(512);
            let reply = format!("refused\n{}\n", &refusal.message[..end]);
            let _ = ready.write_all(reply.as_bytes());
            drop(ready);
            return Err(refusal);
        }
    };

    let mut exec_children: HashMap<u32, Child> = HashMap::new();
    let mut ports = PortMux::for_starter(starter_exe.clone());
    let mut import: Option<ImportProcess> = None;

    loop {
        bell.drain();
        ports.reap_finished_dialers();
        let import_wait = ImportProcess::tend(&mut import, |channel| ports.has_channel(channel));

        let (ended, finished_execs) = who_has_ended(&mut agent, &mut exec_children, || ())
            .map_err(failed("wait for the command"))?;
        if let Some(l) = &mut link {
            for (channel, code) in finished_execs {
                let _ = l.enqueue(Frame::Exit { channel, code });
            }
        }

        if let Some(status) = ended {
            let code = status_exit_code(status);
            if let Some(mut l) = link.take() {
                // An end by a signal must not get slower, so nothing is passed on then. Ctrl-C and
                // a kill for memory often end a command so, but not always: a shell or `npm` can
                // catch the signal and end with a code. Then the limits of `pass_on_ports` hold.
                if status.signal().is_none() {
                    let delivery = import.as_ref().map(|import| import.channel);
                    pass_on_ports(&mut l, &mut ports, delivery);
                }
                let frame = match status.signal() {
                    Some(signal) => Frame::AgentSignal(signal),
                    None => Frame::Exit {
                        channel: AGENT_CHANNEL,
                        code,
                    },
                };
                let _ = l.enqueue(frame);
                let _ = l.flush_blocking(EXIT_FLUSH_TIME);
                say_last_exits(last_exits, &l);
            }
            return Ok(code);
        }

        if let Some(l) = &mut link {
            let _ = l.flush();
            let mut pfds = Vec::with_capacity(2 + ports.len());
            pfds.push(watch(Some(&bell.hear), libc::POLLIN));
            pfds.push(libc::pollfd {
                fd: l.as_fd().as_raw_fd(),
                events: l.poll_events(),
                revents: 0,
            });
            let watched = ports.push_poll_fds(&mut pfds, l.outbound_bytes());
            let timeout = if l.hit_read_cap() {
                Some(Duration::ZERO)
            } else {
                [ports.next_timeout(), import_wait]
                    .into_iter()
                    .flatten()
                    .min()
            };
            wait(&mut pfds, timeout, None)?;

            let mut link_alive = l.flush().is_ok();
            while link_alive {
                if l.read_available().is_err() {
                    link_alive = false;
                    break;
                }
                let capped = l.hit_read_cap();
                let mut drained_any = false;
                while link_alive {
                    let next = match l.next_frame() {
                        Ok(Some(frame)) => {
                            drained_any = true;
                            frame
                        }
                        Ok(None) => break,
                        Err(_) => {
                            link_alive = false;
                            break;
                        }
                    };
                    let handled = match next {
                        Frame::OpenImport { channel, request } => open_import(
                            channel,
                            &request,
                            &starter_exe,
                            &exec_children,
                            &mut import,
                            &mut ports,
                            l,
                        ),
                        next => handle_starter_frame(next, &env, &mut exec_children, &mut ports, l),
                    };
                    if handled.is_err() {
                        link_alive = false;
                        break;
                    }
                }
                if !capped || !drained_any {
                    break;
                }
            }
            if link_alive && ports.drive(&watched, &pfds[2..], l).is_err() {
                link_alive = false;
            }
            if link_alive && l.flush().is_err() {
                link_alive = false;
            }
            if !link_alive || l.is_eof() {
                ports = PortMux::for_starter(starter_exe.clone());
                link = None;
            }
        } else {
            let mut pfds = [watch(Some(&bell.hear), libc::POLLIN)];
            wait(&mut pfds, import_wait, None)?;
        }
    }
}

/// The main command has ended by itself. What programs of the yard have already written to their
/// open connections still goes out, until the supervisor has handed it to the callers: it gives the
/// window back only then. Nothing new starts here, and every other frame is left aside. The
/// supervisor goes on as before, and when it ends the yard, this process is killed like everything
/// else. The connection `delivery` is left alone: a delivery that the end stops stays stopped.
fn pass_on_ports(link: &mut FrameLink, ports: &mut PortMux, delivery: Option<u32>) {
    let end = Instant::now() + PASS_ON_TIME;
    let mut moved = Instant::now();
    let mut taken = HashMap::new();
    loop {
        let Ok(step) = ports.pass_on(link, &mut taken, PASS_ON_BYTES, delivery) else {
            return;
        };
        let queued = link.outbound_bytes();
        if link.flush().is_err() {
            return;
        }
        if step.queued || link.outbound_bytes() < queued {
            moved = Instant::now();
        }
        if !step.waiting && !link.wants_write() {
            return;
        }
        let last = end.min(moved + PASS_ON_STALL);
        let left = last.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return;
        }
        let mut files = vec![libc::pollfd {
            fd: link.as_fd().as_raw_fd(),
            events: link.poll_events(),
            revents: 0,
        }];
        // While frames wait for the supervisor, more of them would only pile up.
        if !link.wants_write() {
            files.extend(step.readable.iter().map(|&fd| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            }));
        }
        if wait(&mut files, Some(left), None).is_err() || link.read_available().is_err() {
            return;
        }
        loop {
            match link.next_frame() {
                Ok(Some(frame @ (Frame::Window { channel, .. } | Frame::Close { channel })))
                    if Some(channel) != delivery && ports.has_channel(channel) =>
                {
                    if ports.handle_frame(frame, link).is_err() {
                        return;
                    }
                    moved = Instant::now();
                }
                Ok(Some(_)) => (),
                Ok(None) => break,
                Err(_) => return,
            }
        }
        if link.is_eof() {
            return;
        }
    }
}

/// The channels of second programs that have ended, each with its exit code.
type ExecExits = Vec<(u32, i32)>;

/// The end of the main command, and the codes of the second programs that have ended.
///
/// The end of the main command ends the yard, and after it nobody hears of a second program any more.
/// So it is asked first: whatever ended before it is then found in the same look. The other way
/// around, a second program could end between the two questions, and its code would be lost.
/// `between` stands there for a test.
fn who_has_ended(
    agent: &mut Child,
    execs: &mut HashMap<u32, Child>,
    between: impl FnOnce(),
) -> io::Result<(Option<ExitStatus>, ExecExits)> {
    let ended = agent.try_wait()?;
    between();
    let mut finished = Vec::new();
    execs.retain(|&channel, child| match child.try_wait() {
        Ok(Some(status)) => {
            finished.push((channel, status_exit_code(status)));
            false
        }
        Ok(None) => true,
        Err(_) => {
            finished.push((channel, 1));
            false
        }
    });
    Ok((ended, finished))
}

/// Says every exit code that `link` did not take, on a connection of its own. Data of ports and
/// imports can fill the link while the supervisor stands still, and the starter does not wait for
/// ever. Nothing has gone over `last_exits` before, so this never waits and the code of the main
/// command always fits. Nothing may go over `link` any more after this. The supervisor reads it when
/// the link is at its end, and so the order of the frames on the link still counts.
fn say_last_exits(mut last_exits: FrameLink, link: &FrameLink) {
    last_exits.repeat_unsent_exits(link);
    // An error means that the supervisor is gone.
    let _ = last_exits.flush();
}

fn open_import(
    channel: u32,
    request: &[u8],
    starter_exe: &CStr,
    exec_children: &HashMap<u32, Child>,
    import: &mut Option<ImportProcess>,
    ports: &mut PortMux,
    link: &mut FrameLink,
) -> SandyardResult<()> {
    if exec_children.contains_key(&channel) || ports.is_in_use(channel) {
        return Err(refused("Duplicate channel for open import."));
    }
    // The last one may just have ended.
    ImportProcess::tend(import, |channel| ports.has_channel(channel));
    if import.is_some() {
        let errno = libc::EBUSY;
        return link.enqueue(Frame::OpenFailed { channel, errno });
    }
    match ImportProcess::start(starter_exe, request, channel) {
        Ok((process, connection)) => {
            ports.insert_connected(channel, connection.into())?;
            *import = Some(process);
            link.enqueue(Frame::Opened { channel })
        }
        Err(e) => {
            let errno = e.raw_os_error().unwrap_or(libc::EIO);
            link.enqueue(Frame::OpenFailed { channel, errno })
        }
    }
}

fn handle_starter_frame(
    frame: Frame,
    env: &[(OsString, OsString)],
    exec_children: &mut HashMap<u32, Child>,
    ports: &mut PortMux,
    link: &mut FrameLink,
) -> SandyardResult<()> {
    match frame {
        Frame::OpenExec {
            channel,
            command,
            stdio: [stdin, stdout, stderr],
        } => {
            if channel == AGENT_CHANNEL
                || exec_children.contains_key(&channel)
                || ports.is_in_use(channel)
            {
                return Err(refused("Duplicate or reserved channel for open exec."));
            }
            match spawn_child_in_own_session(&command, env, (stdin, stdout, stderr)) {
                Ok(SpawnOutcome::Running(child)) => {
                    exec_children.insert(channel, child);
                    link.enqueue(Frame::Opened { channel })?;
                }
                Ok(SpawnOutcome::ExecFailed { exit_code, .. }) => {
                    link.enqueue(Frame::Opened { channel })?;
                    link.enqueue(Frame::Exit {
                        channel,
                        code: exit_code,
                    })?;
                }
                Err((errno, _)) => {
                    link.enqueue(Frame::OpenFailed { channel, errno })?;
                }
            }
        }
        Frame::OpenPort { channel, port } => {
            if channel == AGENT_CHANNEL
                || exec_children.contains_key(&channel)
                || ports.is_in_use(channel)
            {
                return Err(refused("Duplicate or reserved channel for open port."));
            }
            ports.connect_loopback(channel, port, link)?;
        }
        Frame::Close { channel } if exec_children.contains_key(&channel) => {
            if let Some(child) = exec_children.get(&channel) {
                // SAFETY: `child` was placed in its own session (`setsid`), so `-pid` is its own
                // process group inside the yard. Reaping happens non-blockingly via `try_wait()`
                // in the main loop so a traced child can never stall the starter, and `Frame::Exit`
                // retires the supervisor's channel tracking cleanly.
                unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
            }
        }
        Frame::Data { .. }
        | Frame::Window { .. }
        | Frame::HalfClose { .. }
        | Frame::Close { .. } => {
            ports.handle_frame(frame, link)?;
        }
        Frame::Opened { .. }
        | Frame::OpenFailed { .. }
        | Frame::OpenImport { .. }
        | Frame::Exit { .. }
        | Frame::AgentSignal(_)
        | Frame::AgentNotStarted(_) => {
            return Err(refused("Starter received an invalid frame direction."));
        }
    }
    Ok(())
}

/// Besides the input and the two outputs, only nono's own connection may be open.
fn check_files() -> SandyardResult<()> {
    let look = failed("look at the open files");
    let mut numbers = Vec::new();
    for entry in fs::read_dir("/proc/self/fd").map_err(&look)? {
        let name = entry.map_err(&look)?.file_name();
        let number: Option<RawFd> = name.to_str().and_then(|n| n.parse().ok());
        numbers.push(number.ok_or_else(|| refused("An open file has no number."))?);
    }
    let mut connections = 0;
    for number in numbers.into_iter().filter(|n| *n > 2) {
        // SAFETY: takes plain numbers.
        if unsafe { libc::fcntl(number, libc::F_GETFD) } < 0 {
            // It was the list itself.
            continue;
        }
        if !nameless_connection(number) || connections > 0 {
            return Err(Refusal::new(
                RefusalKind::MissingProtection,
                "A file that does not belong to the yard was open before the command started.",
            ));
        }
        connections += 1;
    }
    Ok(())
}

/// True for a local connection that was made as a pair, so that it leads to no path.
fn nameless_connection(number: RawFd) -> bool {
    let nameless = |ask: unsafe extern "C" fn(_, _, _) -> libc::c_int| {
        // SAFETY: the structure holds only numbers, for which zero is a valid value.
        let mut name: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        let mut length = size_of_val(&name) as libc::socklen_t;
        // SAFETY: `name` and `length` are live, and `length` is the size of `name`.
        let result = unsafe { ask(number, (&raw mut name).cast(), &raw mut length) };
        result == 0
            && libc::c_int::from(name.sun_family) == libc::AF_UNIX
            && length as usize == size_of::<libc::sa_family_t>()
    };
    nameless(libc::getsockname) && nameless(libc::getpeername)
}

/// The name of the folder below [`NONO_TMP`] with nono's copy of itself, from the one variable that
/// names it. `None` when nono made no copy, or when the value is not exactly as nono 0.83.0 writes it.
fn folder_of_nono_copy(found: &[(OsString, OsString)]) -> Option<String> {
    let mut named = found.iter().filter(|(name, _)| name == "BROWSER");
    let (Some((_, program)), None) = (named.next(), named.next()) else {
        return None;
    };
    let rest = program.to_str()?.strip_prefix(NONO_PATH_ENTRY)?;
    let random = rest.strip_suffix(NONO_BROWSER)?.strip_suffix('/')?;
    // So it is one name, and no way to another folder.
    let plain = !random.is_empty() && random.bytes().all(|b| b.is_ascii_alphanumeric());
    plain.then(|| format!("nono-browser-{random}"))
}

/// Empties and deletes nono's copy of itself in this folder below `tmp`. It follows no link and enters
/// no other file system, and it leaves alone what is not a file of this user with this one name.
///
/// Emptying gives the memory back also while somebody has the file open.
fn remove_nono_copy(tmp: &Path, folder: &str) -> SandyardResult<()> {
    let folder = child(&anchor(tmp)?, Path::new(folder)).map_err(error)?;
    let copy = child(&folder, Path::new(NONO_COPY)).map_err(error)?;
    let found = copy.metadata().map_err(error)?;
    if !found.is_file() || found.uid() != euid() || found.nlink() != 1 {
        return Err(refused(
            "The place of nono's copy of itself holds something else.",
        ));
    }
    let writable = File::options().write(true).open(pinned(&copy));
    writable.and_then(|f| f.set_len(0)).map_err(error)?;
    fs::remove_file(pinned(&folder).join(NONO_COPY)).map_err(error)
}

/// Compares the variables with the list and returns the ones of the command.
fn checked_env(
    mut found: Vec<(OsString, OsString)>,
    expected: &[String],
) -> SandyardResult<Vec<(OsString, OsString)>> {
    // Under Ubuntu's rule the system removes `TMPDIR` when nono starts. So it may be missing,
    // and its value is never used.
    found.retain(|(name, _)| name != "TMPDIR" && !ONLY_FOR_NONO.iter().any(|own| name == own));
    let mut names: Vec<_> = found.iter().map(|(name, _)| name.clone()).collect();
    let own_tmp = expected.iter().any(|name| name == "TMPDIR");
    let expected = expected.iter().filter(|name| *name != "TMPDIR");
    let mut expected: Vec<_> = expected.map(OsString::from).collect();
    names.sort();
    expected.sort();
    if names != expected {
        // Only names, because a value can be a secret.
        let differs = |a: &[OsString], b: &[OsString]| {
            let only_in_a = a.iter().filter(|name| !b.contains(name));
            let list: Vec<_> = only_in_a.map(|name| name.to_string_lossy()).collect();
            list.join(", ")
        };
        return Err(Refusal::new(
            RefusalKind::MissingProtection,
            format!(
                "The variables of the yard are not the expected ones. Not expected: [{}]. \
                 Missing: [{}].",
                differs(&names, &expected),
                differs(&expected, &names)
            ),
        ));
    }
    for (name, value) in &mut found {
        if name == "HOME" {
            *value = INSIDE_YARD_HOME.into();
        } else if name == "PATH" {
            let entries = std::env::split_paths(value)
                .filter(|dir| !dir.to_string_lossy().starts_with(NONO_PATH_ENTRY));
            *value = std::env::join_paths(entries)
                .map_err(|_| refused("The variable PATH cannot be read."))?;
        }
    }
    if own_tmp {
        found.push(("TMPDIR".into(), YARD_TMP.into()));
    }
    Ok(found)
}

fn is_record_fs(found: &libc::statfs) -> bool {
    let bytes = found.f_blocks.saturating_mul(found.f_bsize as u64);
    found.f_type == libc::TMPFS_MAGIC && bytes == NONO_STATE_BYTES
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExpectedMount {
    target: PathBuf,
    dev: u64,
    ino: u64,
    read_only: bool,
}

fn valid_mount_target(raw: &[u8]) -> Option<&Path> {
    if raw.len() > libc::PATH_MAX as usize || raw.contains(&0) {
        return None;
    }
    let rest = raw.strip_prefix(b"/")?;
    if !rest.is_empty()
        && !rest
            .split(|&b| b == b'/')
            .all(|part| !part.is_empty() && part != b"." && part != b"..")
    {
        return None;
    }
    Some(Path::new(OsStr::from_bytes(raw)))
}

fn encode_mount_list(mounts: &[ExpectedMount]) -> SandyardResult<Vec<u8>> {
    let bad = || Refusal::new(RefusalKind::MissingProtection, BAD_MOUNT_LIST);
    if mounts.is_empty()
        || mounts.len() > MAX_MOUNT_ENTRIES
        || !mounts.iter().any(|m| m.target == Path::new("/"))
    {
        return Err(bad());
    }
    let mut bytes = Vec::with_capacity(8 + mounts.len().saturating_mul(48));
    bytes.extend_from_slice(MOUNT_LIST_MAGIC);
    bytes.extend_from_slice(&(mounts.len() as u32).to_le_bytes());
    for mount in mounts {
        let raw = mount.target.as_os_str().as_bytes();
        if valid_mount_target(raw).is_none() {
            return Err(bad());
        }
        let len = u32::try_from(raw.len()).map_err(|_| bad())?;
        bytes.extend_from_slice(&mount.dev.to_le_bytes());
        bytes.extend_from_slice(&mount.ino.to_le_bytes());
        bytes.push(u8::from(mount.read_only));
        bytes.extend_from_slice(&len.to_le_bytes());
        bytes.extend_from_slice(raw);
        if bytes.len() > MAX_MOUNT_LIST_BYTES {
            return Err(bad());
        }
    }
    Ok(bytes)
}

fn decode_mount_list(bytes: &[u8]) -> SandyardResult<Vec<ExpectedMount>> {
    let bad = || Refusal::new(RefusalKind::MissingProtection, BAD_MOUNT_LIST);
    if bytes.len() < 8 || bytes.len() > MAX_MOUNT_LIST_BYTES || &bytes[..4] != MOUNT_LIST_MAGIC {
        return Err(bad());
    }
    let count = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
    if count == 0 || count > MAX_MOUNT_ENTRIES {
        return Err(bad());
    }
    let mut cursor = 8;
    let mut entries = Vec::with_capacity(count.min(256));
    let mut has_root = false;
    for _ in 0..count {
        let Some(head) = bytes.get(cursor..cursor + 21) else {
            return Err(bad());
        };
        cursor += 21;
        let dev = u64::from_le_bytes(head[0..8].try_into().unwrap());
        let ino = u64::from_le_bytes(head[8..16].try_into().unwrap());
        let read_only = match head[16] {
            0 => false,
            1 => true,
            _ => return Err(bad()),
        };
        let len = u32::from_le_bytes(head[17..21].try_into().unwrap()) as usize;
        let Some(raw) = bytes.get(cursor..cursor + len) else {
            return Err(bad());
        };
        cursor += len;
        let Some(target) = valid_mount_target(raw) else {
            return Err(bad());
        };
        if target == Path::new("/") {
            has_root = true;
        }
        entries.push(ExpectedMount {
            target: target.to_owned(),
            dev,
            ino,
            read_only,
        });
    }
    if cursor != bytes.len() || !has_root {
        return Err(bad());
    }
    Ok(entries)
}

fn shown_mount_place(target: &Path) -> String {
    format!(
        "\"{}\"",
        escape_untrusted(target.as_os_str().as_bytes(), 256)
    )
}

fn mount_open_refusal(target: &Path, err: &io::Error) -> Refusal {
    let shown = shown_mount_place(target);
    let message = if err.kind() == io::ErrorKind::NotFound {
        format!("The mount at {shown} is missing in the yard. Try starting the yard again.")
    } else {
        format!(
            "The mount at {shown} in the yard could not be checked ({err}). Try starting the yard \
             again."
        )
    };
    Refusal::new(RefusalKind::MissingProtection, message)
}

fn is_read_only_mount(file: &File, target: &Path) -> SandyardResult<bool> {
    let mut stat = std::mem::MaybeUninit::uninit();
    // SAFETY: `file` is an open `O_PATH` descriptor and `stat` is writable for one `statvfs`.
    if unsafe { libc::fstatvfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(mount_open_refusal(target, &io::Error::last_os_error()));
    }
    // SAFETY: `fstatvfs` returned 0, so `stat` is initialized.
    let stat = unsafe { stat.assume_init() };
    Ok(stat.f_flag & libc::ST_RDONLY != 0)
}

/// Reads the expected descriptor-mount list from `mounts` and verifies every mounted place in the
/// yard before `CHECKED` is sent and before any agent process spawns.
fn check_mounts(mounts: File) -> SandyardResult<()> {
    let bad = || Refusal::new(RefusalKind::MissingProtection, BAD_MOUNT_LIST);
    let mut bytes = Vec::new();
    mounts
        .take(MAX_MOUNT_LIST_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| bad())?;
    let entries = decode_mount_list(&bytes)?;
    let root = open_root_no_follow().map_err(|e| mount_open_refusal(Path::new("/"), &e))?;
    for entry in &entries {
        let opened;
        let handle = if entry.target == Path::new("/") {
            &root
        } else {
            opened = open_in_root(&root, &entry.target)
                .map_err(|e| mount_open_refusal(&entry.target, &e))?;
            &opened
        };
        let meta = handle
            .metadata()
            .map_err(|e| mount_open_refusal(&entry.target, &e))?;
        if (meta.dev(), meta.ino()) != (entry.dev, entry.ino) {
            let shown = shown_mount_place(&entry.target);
            return Err(Refusal::new(
                RefusalKind::MissingProtection,
                format!(
                    "The mount at {shown} in the yard does not match what Sandyard opened before \
                     the start. Try starting the yard again."
                ),
            ));
        }
        if entry.read_only && !is_read_only_mount(handle, &entry.target)? {
            let shown = shown_mount_place(&entry.target);
            return Err(Refusal::new(
                RefusalKind::MissingProtection,
                format!(
                    "The read-only mount at {shown} in the yard is writable. Try starting the yard \
                     again."
                ),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frames::{FrameKind, HEADER_BYTES};

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|n| n.to_string()).collect()
    }

    fn env(list: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
        list.iter().map(|(n, v)| (n.into(), v.into())).collect()
    }

    #[test]
    fn the_command_gets_its_own_home_and_path() {
        let found = env(&[
            ("HOME", "/run/nono-home"),
            ("PATH", "/tmp/nono-browser-1:/usr/bin:/bin"),
            ("BROWSER", "x"),
            ("NONO_CAP_FILE", "y"),
        ]);
        let want = env(&[
            ("HOME", "/home/yard"),
            ("PATH", "/usr/bin:/bin"),
            ("TMPDIR", "/home/yard/.tmp"),
        ]);
        // With Ubuntu's rule and without it.
        for more in [vec![], env(&[("TMPDIR", "/tmp")])] {
            let found = [found.clone(), more].concat();
            let got = checked_env(found, &names(&["PATH", "HOME", "TMPDIR"])).unwrap();
            assert_eq!(got, want);
        }
    }

    #[test]
    fn only_the_folder_that_nono_names_is_taken_for_the_one_with_its_copy() {
        let folder = |values: &[&str]| {
            let found: Vec<_> = values.iter().map(|value| ("BROWSER", *value)).collect();
            folder_of_nono_copy(&env(&found))
        };
        let real = "/tmp/nono-browser-aB3xY9/nono-browser";
        assert_eq!(folder(&[real]).as_deref(), Some("nono-browser-aB3xY9"));
        // nono made none, or somebody else has named one too.
        assert_eq!(folder(&[]), None);
        assert_eq!(folder(&[real, real]), None);
        for other in [
            "",
            "x",
            "/tmp/nono-browser",
            "/tmp/nono-browser-/nono-browser",
            "/tmp/nono-browser-aB3xY9",
            "/tmp/nono-browser-aB3xY9/",
            "/tmp/nono-browser-aB3xY9nono-browser",
            "/tmp/nono-browser-aB3xY9//nono-browser",
            "/tmp/nono-browser-aB3xY9/firefox",
            "/tmp/nono-browser-aB3xY9/nono-browser %s",
            "/tmp/nono-browser-aB3xY9/more/nono-browser",
            "/tmp/nono-browser-a/../../home/yard/nono-browser",
            "/tmp/nono-browser-../nono-browser",
            "/home/yard/nono-browser-aB3xY9/nono-browser",
            "tmp/nono-browser-aB3xY9/nono-browser",
            "nono-browser-aB3xY9/nono-browser",
        ] {
            assert_eq!(folder(&[other]), None, "{other}");
        }
    }

    /// Everything below this folder: a file with its text, a link with its target.
    fn tree(dir: &Path) -> Vec<(PathBuf, String)> {
        let mut all = Vec::new();
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let kind = path.symlink_metadata().unwrap().file_type();
            if kind.is_dir() {
                all.push((path.clone(), "a folder".to_owned()));
                all.extend(tree(&path));
            } else if kind.is_symlink() {
                let target = fs::read_link(&path).unwrap();
                all.push((path, format!("to {}", target.display())));
            } else {
                let text = fs::read_to_string(&path).unwrap();
                all.push((path, text));
            }
        }
        all.sort();
        all
    }

    const FOLDER: &str = "nono-browser-aB3xY9";

    #[test]
    fn the_copy_of_nono_is_emptied_and_deleted_and_nothing_beside_it() {
        let base = tempfile::tempdir().unwrap();
        let tmp = base.path().canonicalize().unwrap();
        for folder in [FOLDER, "nono-browser-other1", "nono-url-sock-aB3xY9"] {
            fs::create_dir(tmp.join(folder)).unwrap();
            for name in [NONO_COPY, NONO_BROWSER, "nono-open-url-helper2"] {
                fs::write(tmp.join(folder).join(name), "planted").unwrap();
            }
        }
        fs::write(tmp.join(NONO_COPY), "planted").unwrap();
        let copy = tmp.join(FOLDER).join(NONO_COPY);
        let mut wanted = tree(&tmp);
        wanted.retain(|(path, _)| *path != copy);
        // Somebody still has it open. Only an empty file gives its memory back then.
        let open = File::open(&copy).unwrap();
        assert_eq!(open.metadata().unwrap().len(), 7);

        remove_nono_copy(&tmp, FOLDER).unwrap();
        assert_eq!(open.metadata().unwrap().len(), 0);
        assert_eq!(tree(&tmp), wanted);
        // It is gone, so there is nothing to do.
        assert!(remove_nono_copy(&tmp, FOLDER).is_err());
        assert!(remove_nono_copy(&tmp, "nono-browser-missing").is_err());
        assert_eq!(tree(&tmp), wanted);
    }

    #[test]
    fn a_link_or_a_folder_in_the_place_of_the_copy_of_nono_is_left_alone() {
        use std::os::unix::fs::symlink;
        type Plant = fn(&Path, &Path);
        let plants: [(&str, Plant); 7] = [
            ("a link", |copy, victim| symlink(victim, copy).unwrap()),
            ("a link to nothing", |copy, _| {
                symlink("missing", copy).unwrap()
            }),
            ("a second name", |copy, victim| {
                fs::hard_link(victim, copy).unwrap()
            }),
            ("an empty folder", |copy, _| fs::create_dir(copy).unwrap()),
            ("a full folder", |copy, _| {
                fs::create_dir(copy).unwrap();
                fs::write(copy.join(NONO_COPY), "planted").unwrap();
            }),
            ("a link in the place of the folder", |copy, victim| {
                let folder = copy.parent().unwrap();
                fs::remove_dir(folder).unwrap();
                symlink(victim.parent().unwrap(), folder).unwrap();
            }),
            ("a file in the place of the folder", |copy, _| {
                let folder = copy.parent().unwrap();
                fs::remove_dir(folder).unwrap();
                fs::write(folder, "planted").unwrap();
            }),
        ];
        for (what, plant) in plants {
            let base = tempfile::tempdir().unwrap();
            let base = base.path().canonicalize().unwrap();
            let (tmp, outside) = (base.join("tmp"), base.join("outside"));
            fs::create_dir_all(tmp.join(FOLDER)).unwrap();
            fs::create_dir(&outside).unwrap();
            // The victim has the name of the copy, so that a followed link would reach it.
            let victim = outside.join(NONO_COPY);
            fs::write(&victim, "planted").unwrap();
            plant(&tmp.join(FOLDER).join(NONO_COPY), &victim);
            let before = tree(&base);
            assert!(remove_nono_copy(&tmp, FOLDER).is_err(), "{what}");
            assert_eq!(tree(&base), before, "{what}");
        }

        // A pipe must not make the start wait for a reader either.
        let base = tempfile::tempdir().unwrap();
        let tmp = base.path().canonicalize().unwrap();
        fs::create_dir(tmp.join(FOLDER)).unwrap();
        let pipe = tmp.join(FOLDER).join(NONO_COPY);
        let name = CString::new(pipe.as_os_str().as_bytes()).unwrap();
        // SAFETY: `name` ends with a zero byte and lives through the call.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(remove_nono_copy(&tmp, FOLDER).is_err());
        assert!(pipe.symlink_metadata().is_ok());
    }

    #[test]
    fn another_missing_or_double_variable_is_refused_by_name_only() {
        let check = |found: &[(&str, &str)]| {
            checked_env(env(found), &names(&["A", "B"]))
                .unwrap_err()
                .message
        };
        let more = check(&[("A", ""), ("B", ""), ("AWS_SECRET", "planted")]);
        assert!(more.contains("Not expected: [AWS_SECRET]"), "{more}");
        assert!(!more.contains("planted"), "{more}");
        assert!(check(&[("A", "")]).contains("Missing: [B]"));
        check(&[("A", ""), ("A", ""), ("B", "")]);
    }

    #[test]
    fn a_preset_cannot_replace_a_variable() {
        let mut preset = PresetSpec {
            kind: crate::types::PresetKind::Claude,
            display_name: String::new(),
            default_servers: Vec::new(),
            command: Vec::new(),
            protected_paths: Vec::new(),
            sign_in_rel_path: Default::default(),
            blocked_hint_instruction: String::new(),
            extra_env: vec![("EXTRA".to_owned(), "1".to_owned())],
        };
        let online = expected_env_names(Some(&preset), false).unwrap();
        let offline = expected_env_names(Some(&preset), true).unwrap();
        assert_eq!((online.len(), offline.len()), (24, 15));
        let env = build_clean_env(Path::new("/ca"), Some(&preset), false).unwrap();
        assert!(env.contains(&("EXTRA".to_owned(), "1".to_owned())));
        for name in ["PATH", "HTTPS_PROXY", "BROWSER"] {
            preset.extra_env = vec![(name.to_owned(), String::new())];
            assert!(expected_env_names(Some(&preset), false).is_err(), "{name}");
        }
    }

    /// `-e` adds its variables to the plan, and takes nothing over: not one of the yard's
    /// own, not one of the preset or of a route, and not one twice.
    #[test]
    fn the_variables_of_e_are_added_and_replace_nothing() {
        let given = |name: &str| vec![(name.to_owned(), "x".to_owned())];
        let plain = expected_env_names(None, false).unwrap();
        let planned = plan_env_names_with(None, false, &[], &given("RUST_LOG")).unwrap();
        assert_eq!(planned.len(), plain.len() + 1);
        assert!(planned.contains(&"RUST_LOG".to_owned()));
        let env = build_plan_env_with(Path::new("/ca"), None, false, &[], &given("RUST_LOG"));
        assert!(
            env.unwrap()
                .contains(&("RUST_LOG".to_owned(), "x".to_owned()))
        );
        for name in own_names() {
            let e = plan_env_names_with(None, false, &[], &given(&name)).unwrap_err();
            assert_eq!(e.kind, RefusalKind::InvalidCommand, "{name}");
            assert!(
                e.message.contains(&name) && !e.message.contains("x."),
                "{}",
                e.message
            );
        }
        let route = vec![("SANDYARD_TEST_ROUTE".to_owned(), "r".to_owned())];
        assert!(plan_env_names_with(None, false, &route, &given("SANDYARD_TEST_ROUTE")).is_err());
        let twice = [given("A_VAR"), given("A_VAR")].concat();
        assert!(plan_env_names_with(None, false, &[], &twice).is_err());
        // Also under another case, as the launcher compares them.
        for name in ["path", "Home", "Http_Proxy", "browser", "xdg_state_home"] {
            assert!(
                plan_env_names_with(None, false, &[], &given(name)).is_err(),
                "{name}"
            );
        }
        assert!(plan_env_names_with(None, false, &route, &given("Sandyard_Test_Route")).is_err());
        let cases = [given("A_VAR"), given("a_var")].concat();
        assert!(plan_env_names_with(None, false, &[], &cases).is_err());
        // The names of the yard include the ones that nono sets and the proxy.
        let own = own_names();
        for name in [
            "PATH",
            "PIXI_HOME",
            "PIXI_CACHE_DIR",
            "XDG_STATE_HOME",
            "HTTPS_PROXY",
            "BROWSER",
            "NONO_CAP_FILE",
        ] {
            assert!(own.contains(&name.to_owned()), "{name}");
        }
    }

    /// The plan of a run adds the variables of its routes. They are on the list that the
    /// starter expects, and a route can neither replace a variable nor add one twice.
    #[test]
    fn the_variables_of_the_routes_are_part_of_the_plan() {
        let route = |name: &str| vec![(name.to_owned(), "http://a.sandyard.internal/".to_owned())];
        let plain = expected_env_names(None, false).unwrap();
        let planned = plan_env_names(None, false, &route("SANDYARD_TEST_ROUTE")).unwrap();
        assert_eq!(planned.len(), plain.len() + 1);
        assert!(planned.contains(&"SANDYARD_TEST_ROUTE".to_owned()));
        let env = build_plan_env(Path::new("/ca"), None, false, &route("SANDYARD_TEST_ROUTE"));
        let wanted = (
            "SANDYARD_TEST_ROUTE".to_owned(),
            "http://a.sandyard.internal/".to_owned(),
        );
        assert!(env.as_ref().unwrap().contains(&wanted));
        let path_value = env
            .unwrap()
            .into_iter()
            .find_map(|(k, v)| (k == "PATH").then_some(v))
            .unwrap();
        assert_eq!(
            path_value,
            "/run/pixi:/usr/local/bin:/usr/bin:/bin:/home/yard/env/bin"
        );
        for name in ["PATH", "HTTP_PROXY", "NONO_CAP_FILE", "lower", "", "A=B"] {
            assert!(plan_env_names(None, false, &route(name)).is_err(), "{name}");
        }
        let twice = [route("SANDYARD_TEST_A"), route("SANDYARD_TEST_A")].concat();
        assert!(plan_env_names(None, false, &twice).is_err());
        // The starter takes exactly the plan: one variable more or less stops it.
        let mut found: Vec<(OsString, OsString)> =
            planned.iter().map(|n| (n.into(), "x".into())).collect();
        assert!(checked_env(found.clone(), &planned).is_ok());
        assert!(checked_env(found.clone(), &plain).is_err());
        found.push(("SANDYARD_OUTSIDE".into(), "planted".into()));
        let refused = checked_env(found, &planned).unwrap_err().message;
        assert!(
            refused.contains("Not expected: [SANDYARD_OUTSIDE]"),
            "{refused}"
        );
    }

    #[test]
    fn a_folder_on_another_file_system_is_refused() {
        // SAFETY: `libc::statfs` holds only plain numeric fields.
        let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
        fs.f_type = libc::TMPFS_MAGIC;
        fs.f_bsize = 4096;
        fs.f_blocks = NONO_STATE_BYTES / 4096;
        assert!(is_record_fs(&fs));

        // Same size, but another filesystem type must still be refused.
        let mut ext4 = fs;
        ext4.f_type = libc::EXT4_SUPER_MAGIC;
        assert!(!is_record_fs(&ext4));

        // Tmpfs with another size must also be refused.
        let mut smaller = fs;
        smaller.f_blocks = NONO_STATE_BYTES / 4096 / 2;
        assert!(!is_record_fs(&smaller));
    }

    /// A concurrent `fork` in another test thread (such as `SafeGit` in `supervisor::tests`) can
    /// briefly inherit a `CLOEXEC` copy of a peer socket until `execve` closes it. Wait for the
    /// kernel hangup (`POLLHUP` or `POLLERR`) without consuming buffered bytes before testing a
    /// single non-blocking `poll_incoming` pass after `drop`.
    fn wait_for_peer_hangup(fd: std::os::fd::BorrowedFd<'_>) {
        let until = Instant::now() + Duration::from_secs(3);
        let mut pfd = [watch(Some(&fd), 0)];
        while pfd[0].revents & (libc::POLLHUP | libc::POLLERR) == 0 {
            let left = until
                .checked_duration_since(Instant::now())
                .expect("peer socket hangup did not arrive");
            wait(&mut pfd, Some(left), None).unwrap();
        }
    }

    #[test]
    fn caller_hanging_up_before_opened_with_banner_in_flight_keeps_link_healthy() {
        let (sup_sock, starter_sock) = UnixStream::pair().unwrap();
        let mut starter = StarterLink::new(sup_sock).unwrap();
        let mut starter_end = FrameLink::new(starter_sock).unwrap();

        let (caller_end, sup_stream) = UnixStream::pair().unwrap();
        // The caller disconnects before `Opened` arrives, so `write_port_opened` fails with EPIPE.
        drop(caller_end);
        wait_for_peer_hangup(sup_stream.as_fd());

        let ch1 = starter
            .open_port_with_hook(
                2222,
                sup_stream.into(),
                Some(Box::new(|stream_fd, res| {
                    assert_eq!(res, Ok(()));
                    crate::terminal::write_port_opened(stream_fd)
                })),
            )
            .unwrap();

        starter_end.read_available().unwrap();
        assert!(matches!(
            starter_end.next_frame().unwrap(),
            Some(Frame::OpenPort {
                channel,
                port: 2222
            }) if channel == ch1
        ));

        // Meanwhile the yard's service connects and speaks first (banner + half-close) in flight.
        starter_end.enqueue(Frame::Opened { channel: ch1 }).unwrap();
        starter_end
            .enqueue(Frame::Data {
                channel: ch1,
                data: b"SSH-2.0-yard-banner\r\n".to_vec(),
            })
            .unwrap();
        starter_end
            .enqueue(Frame::HalfClose { channel: ch1 })
            .unwrap();
        starter_end.flush().unwrap();

        let events = starter.poll_incoming().unwrap();
        assert!(events.is_empty());
        assert!(starter.is_usable());
        assert_eq!(starter.broken_reason(), None);

        // Starter receives `Close` for ch1 and echoes its `Close` ack to finish retiring ch1.
        starter_end.read_available().unwrap();
        assert!(matches!(
            starter_end.next_frame().unwrap(),
            Some(Frame::Close { channel }) if channel == ch1
        ));
        starter_end.enqueue(Frame::Close { channel: ch1 }).unwrap();
        starter_end.flush().unwrap();
        starter.poll_incoming().unwrap();

        // A subsequent channel continues unaffected on the same `StarterLink`.
        let (mut ok_caller, ok_sup) = UnixStream::pair().unwrap();
        let ch2 = starter
            .open_port_with_hook(
                8080,
                ok_sup.into(),
                Some(Box::new(|stream_fd, res| {
                    assert_eq!(res, Ok(()));
                    crate::terminal::write_port_opened(stream_fd)
                })),
            )
            .unwrap();
        starter_end.read_available().unwrap();
        assert!(matches!(
            starter_end.next_frame().unwrap(),
            Some(Frame::OpenPort {
                channel,
                port: 8080
            }) if channel == ch2
        ));
        starter_end.enqueue(Frame::Opened { channel: ch2 }).unwrap();
        starter_end
            .enqueue(Frame::Data {
                channel: ch2,
                data: b"hello".to_vec(),
            })
            .unwrap();
        starter_end.flush().unwrap();

        let ev2 = starter.poll_incoming().unwrap();
        assert_eq!(ev2, vec![StarterEvent::Opened { channel: ch2 }]);
        let mut head_and_data = [0u8; 10];
        ok_caller.read_exact(&mut head_and_data).unwrap();
        assert_eq!(&head_and_data[5..], b"hello");
        assert!(starter.is_usable());
    }

    #[test]
    fn closing_pending_port_or_exec_with_frames_in_flight_keeps_link_healthy() {
        let (sup_sock, starter_sock) = UnixStream::pair().unwrap();
        let mut starter = StarterLink::new(sup_sock).unwrap();
        let mut starter_end = FrameLink::new(starter_sock).unwrap();

        let (_caller, sup_port) = UnixStream::pair().unwrap();
        let port_ch = starter.open_port(3000, sup_port.into()).unwrap();

        let (r0, _w0) = io::pipe().unwrap();
        let (_r1, w1) = io::pipe().unwrap();
        let (_r2, w2) = io::pipe().unwrap();
        let exec_ch = starter
            .open_exec(
                &[OsString::from("/bin/true")],
                (r0.into(), w1.into(), w2.into()),
            )
            .unwrap();

        starter_end.read_available().unwrap();
        while starter_end.next_frame().unwrap().is_some() {}

        // Cancel both while `Opened`, `Data`, and `Exit` are already on their way from the starter.
        starter.close_channel(port_ch);
        starter.close_channel(exec_ch);

        starter_end
            .enqueue(Frame::Opened { channel: port_ch })
            .unwrap();
        starter_end
            .enqueue(Frame::Data {
                channel: port_ch,
                data: b"late-bytes".to_vec(),
            })
            .unwrap();
        starter_end
            .enqueue(Frame::Close { channel: port_ch })
            .unwrap();
        starter_end
            .enqueue(Frame::Opened { channel: exec_ch })
            .unwrap();
        starter_end
            .enqueue(Frame::Exit {
                channel: exec_ch,
                code: 137,
            })
            .unwrap();
        starter_end.flush().unwrap();

        let events = starter.poll_incoming().unwrap();
        assert!(
            events.is_empty(),
            "abandoned channels must emit no events: {events:?}"
        );
        assert!(starter.is_usable());
        assert_eq!(starter.broken_reason(), None);
    }

    #[test]
    fn pending_open_port_and_exec_time_out_and_absorb_late_starter_frames() {
        let (sup_sock, starter_sock) = UnixStream::pair().unwrap();
        let mut starter = StarterLink::new(sup_sock).unwrap();
        starter.set_open_timeout(Duration::from_millis(40));
        let mut starter_end = FrameLink::new(starter_sock).unwrap();

        let hook_errno = std::sync::Arc::new(AtomicI32::new(0));
        let hook_errno_clone = hook_errno.clone();
        let (_caller, sup_port) = UnixStream::pair().unwrap();
        let port_ch = starter
            .open_port_with_hook(
                4000,
                sup_port.into(),
                Some(Box::new(move |_, res| {
                    if let Err(e) = res {
                        hook_errno_clone.store(e, Ordering::SeqCst);
                    }
                    Ok(())
                })),
            )
            .unwrap();

        let (r0, _w0) = io::pipe().unwrap();
        let (_r1, w1) = io::pipe().unwrap();
        let (_r2, w2) = io::pipe().unwrap();
        let exec_ch = starter
            .open_exec(
                &[OsString::from("/bin/true")],
                (r0.into(), w1.into(), w2.into()),
            )
            .unwrap();

        // Both end within the 40 ms. A busy computer may only look later.
        assert!(starter.next_timeout().unwrap() <= Duration::from_millis(40));
        let ends = [
            starter.pending_ports[&port_ch].deadline,
            match &starter.pending_execs[&exec_ch] {
                ExecTrack::Opening { deadline } => *deadline,
                _ => panic!("the exec is not opening"),
            },
        ];
        let now = Instant::now();
        for end in ends {
            assert!(end.saturating_duration_since(now) <= Duration::from_millis(40));
        }
        let last = ends.into_iter().max().unwrap();
        while Instant::now() < last {
            thread::sleep(last.saturating_duration_since(Instant::now()));
        }
        let events = starter.poll_incoming().unwrap();
        assert_eq!(events.len(), 2, "{events:?}");
        assert!(events.contains(&StarterEvent::OpenFailed {
            channel: port_ch,
            errno: libc::ETIMEDOUT,
        }));
        assert!(events.contains(&StarterEvent::OpenFailed {
            channel: exec_ch,
            errno: libc::ETIMEDOUT,
        }));
        assert_eq!(hook_errno.load(Ordering::SeqCst), libc::ETIMEDOUT);
        assert!(starter.is_usable());

        // When the stopped starter later resumes and sends late frames, the link stays intact.
        starter_end.read_available().unwrap();
        while starter_end.next_frame().unwrap().is_some() {}
        starter_end
            .enqueue(Frame::OpenFailed {
                channel: port_ch,
                errno: libc::ECONNREFUSED,
            })
            .unwrap();
        starter_end
            .enqueue(Frame::Opened { channel: exec_ch })
            .unwrap();
        starter_end
            .enqueue(Frame::Exit {
                channel: exec_ch,
                code: 0,
            })
            .unwrap();
        starter_end.flush().unwrap();

        let late_events = starter.poll_incoming().unwrap();
        assert!(late_events.is_empty());
        assert!(starter.is_usable());
        assert_eq!(starter.broken_reason(), None);
    }

    /// The second program ends, then the main command, and both between the two questions of one
    /// look. Whichever look finds the end of the main command must know the code of the other one.
    #[test]
    fn a_second_program_that_ends_before_the_main_command_keeps_its_code() {
        let waiting = |code: &str| {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", &format!("read line; exit {code}")]);
            command.stdin(std::process::Stdio::piped()).spawn().unwrap()
        };
        let (mut agent, mut exec) = (waiting("0"), waiting("7"));
        let inputs = [&mut exec, &mut agent].map(|child| (child.id(), child.stdin.take()));
        let mut execs = HashMap::from([(5, exec)]);
        let both_end = || {
            for (id, input) in inputs {
                drop(input);
                // Waits for the end and leaves the code for the look.
                // SAFETY: `end` is large enough and lives until the call is over.
                let waited = unsafe {
                    let mut end: libc::siginfo_t = std::mem::zeroed();
                    libc::waitid(libc::P_PID, id, &raw mut end, libc::WEXITED | libc::WNOWAIT)
                };
                assert_eq!(waited, 0, "{}", io::Error::last_os_error());
            }
        };
        let (mut ended, mut known) = who_has_ended(&mut agent, &mut execs, both_end).unwrap();
        while ended.is_none() {
            let (now, more) = who_has_ended(&mut agent, &mut execs, || ()).unwrap();
            ended = now;
            known.extend(more);
        }
        assert_eq!(known, [(5, 7)]);
        assert!(execs.is_empty());
    }

    #[test]
    fn the_last_exit_codes_count_only_once_the_link_has_closed_without_them() {
        for said in [true, false] {
            let (ours, theirs) = UnixStream::pair().unwrap();
            let (exits, last_exits) = UnixStream::pair().unwrap();
            let mut starter = StarterLink::with_last_exits(ours, exits).unwrap();
            let null = || OwnedFd::from(File::open("/dev/null").unwrap());
            let files = (null(), null(), null());
            let exec = starter.open_exec(&["true".into()], files).unwrap();

            // The starter could write only the beginning of its next frame.
            (&theirs).write_all(&[FrameKind::Data as u8, 0]).unwrap();
            let mut link = FrameLink::new(theirs).unwrap();
            let code = 3;
            for frame in [
                Frame::Close { channel: exec + 1 },
                Frame::Exit {
                    channel: exec,
                    code,
                },
                Frame::AgentSignal(9),
            ] {
                link.enqueue(frame).unwrap();
            }
            if said {
                say_last_exits(FrameLink::new(last_exits).unwrap(), &link);
            } else {
                drop(last_exits);
            }
            assert_eq!(starter.poll_incoming().unwrap(), []);
            assert_eq!(
                (starter.agent_exit(), starter.broken_reason()),
                (None, None)
            );

            link.hang_up();
            let events = starter.poll_incoming().unwrap();
            if said {
                let channel = exec;
                let agent = StarterEvent::AgentExited { code: 137 };
                assert_eq!(events, [agent, StarterEvent::ExecExited { channel, code }]);
                assert_eq!(starter.agent_status(), Some(AgentStatus::Signaled(9)));
                // What was cut off stays without meaning, also for the next look.
                assert_eq!(starter.poll_incoming().unwrap(), []);
                assert_eq!(starter.broken_reason(), None);
                assert!(!starter.ended_without_code());
            } else {
                assert!(starter.ended_without_code());
                assert_eq!(events, []);
                assert_eq!(starter.agent_exit(), None);
                assert_eq!(
                    starter.broken_reason(),
                    Some("The starter in the yard ended before the command.")
                );
            }
        }
    }

    /// The bytes of these frames.
    fn wire(frames: impl IntoIterator<Item = Frame>) -> Vec<u8> {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let mut link = FrameLink::new(ours).unwrap();
        for frame in frames {
            link.enqueue(frame).unwrap();
        }
        link.flush().unwrap();
        drop(link);
        let mut bytes = Vec::new();
        (&theirs).read_to_end(&mut bytes).unwrap();
        bytes
    }

    fn exit(channel: u32, code: i32) -> Frame {
        Frame::Exit { channel, code }
    }

    /// The link and the connection for the last exits, seen from the starter, and one exec.
    fn with_one_exec(open_timeout: Duration) -> (StarterLink, UnixStream, UnixStream, u32) {
        let (ours, link) = UnixStream::pair().unwrap();
        let (exits, last_exits) = UnixStream::pair().unwrap();
        let mut starter = StarterLink::with_last_exits(ours, exits).unwrap();
        starter.set_open_timeout(open_timeout);
        let null = || OwnedFd::from(File::open("/dev/null").unwrap());
        let files = (null(), null(), null());
        let exec = starter.open_exec(&["true".into()], files).unwrap();
        (starter, link, last_exits, exec)
    }

    /// Everything that the starter says wrong at its end is the reason of the end.
    #[test]
    fn a_wrong_word_at_the_end_of_the_starter_is_an_error() {
        const PARTIAL: &str = "The starter link ended inside a partial frame.";
        const DAMAGED: &str = "The last exit codes of the starter are damaged.";
        const UNKNOWN: &str = "The starter sent an exit for an unknown exec.";
        const FILES: &str = "The starter link attached descriptors to a frame that takes none.";
        const SECOND: &str = "The starter sent a second exit frame.";
        let agent = || exit(AGENT_CHANNEL, 0);
        let cut_data = [FrameKind::Data as u8, 0];
        // The frames and further bytes on the link, the same on the second connection, on which of
        // the two an open file comes along, and the reason.
        type Said = (Vec<Frame>, Vec<u8>);
        let none = || (Vec::new(), Vec::new());
        let exec = 1;
        let cases: Vec<(Said, Said, Option<bool>, &str)> = vec![
            // On the second connection.
            (
                none(),
                (vec![agent(), Frame::Close { channel: 9 }], vec![]),
                None,
                "The starter sent something else than an exit.",
            ),
            (none(), (vec![agent(), exit(9, 0)], vec![]), None, UNKNOWN),
            (
                none(),
                (vec![agent(), exit(exec, 3), exit(exec, 4)], vec![]),
                None,
                UNKNOWN,
            ),
            (none(), (vec![agent(), agent()], vec![]), None, SECOND),
            (none(), (vec![agent()], cut_data.into()), None, DAMAGED),
            (none(), (vec![agent()], vec![77]), None, DAMAGED),
            (none(), (vec![agent()], vec![]), Some(false), FILES),
            (none(), (vec![], vec![77]), Some(false), DAMAGED),
            // Against what the link has said.
            (
                (vec![agent()], vec![]),
                (vec![agent()], vec![]),
                None,
                SECOND,
            ),
            (
                (vec![agent()], vec![]),
                (vec![exit(exec, 3)], vec![]),
                None,
                "The starter sent an exit after its last one.",
            ),
            (
                (vec![exit(exec, 3)], vec![]),
                (vec![agent(), exit(exec, 4)], vec![]),
                None,
                UNKNOWN,
            ),
            // On the link.
            ((vec![agent()], cut_data.into()), none(), None, PARTIAL),
            ((vec![], vec![77]), (vec![agent()], vec![]), None, PARTIAL),
            (
                (vec![], vec![FrameKind::OpenPort as u8, 0]),
                (vec![agent()], vec![]),
                None,
                PARTIAL,
            ),
            (
                (vec![], cut_data.into()),
                (vec![agent()], vec![]),
                Some(true),
                PARTIAL,
            ),
        ];
        for (number, (link_says, exits_say, file_on_link, reason)) in cases.into_iter().enumerate()
        {
            let (mut starter, link, last_exits, channel) = with_one_exec(PENDING_OPEN_TIMEOUT);
            assert_eq!(channel, exec);
            for (socket, (frames, more), with_file) in [
                (&last_exits, exits_say, file_on_link == Some(false)),
                (&link, link_says, file_on_link == Some(true)),
            ] {
                let bytes = [wire(frames), more].concat();
                let null = File::open("/dev/null").unwrap();
                if with_file {
                    send_files(socket, &bytes, &[null.as_fd()]).unwrap();
                } else {
                    (&*socket).write_all(&bytes).unwrap();
                }
            }
            // The kernel closes the link first when a starter ends.
            link.shutdown(std::net::Shutdown::Both).unwrap();
            let said = starter.poll_incoming().map_err(|e| e.message);
            assert_eq!(said, Err(reason.to_owned()), "case {number}");
            assert_eq!(starter.broken_reason(), Some(reason), "case {number}");
            assert!(!starter.ended_without_code(), "case {number}");
            assert!(!matches!(
                starter.agent_status(),
                Some(AgentStatus::Exited(_))
            ));
        }
    }

    /// A starter that only takes nothing any more has not ended, and can still say something else.
    #[test]
    fn the_last_exit_codes_are_not_read_before_the_link_is_at_its_end() {
        let (mut starter, link, last_exits, _) = with_one_exec(PENDING_OPEN_TIMEOUT);
        let bytes = wire([exit(AGENT_CHANNEL, 0)]);
        (&last_exits).write_all(&bytes).unwrap();
        link.shutdown(std::net::Shutdown::Read).unwrap();
        starter
            .open_port(80, File::open("/dev/null").unwrap().into())
            .unwrap();
        assert_eq!(starter.poll_incoming().unwrap(), []);
        assert_eq!(starter.agent_exit(), None);
        assert!(starter.broken_reason().is_some());
        assert!(!starter.ended_without_code());
    }

    /// A small buffer, so that the socket of a test holds many of them.
    const SMALL_BUFFER: usize = 4096;

    /// The link with an exec that was given up, and `count` frames on it that the supervisor
    /// accepts for such an exec without an end and that change nothing: `Opened`.
    fn with_free_frames(count: usize) -> (StarterLink, UnixStream, UnixStream, Vec<u8>) {
        let (mut starter, link, last_exits, channel) = with_one_exec(PENDING_OPEN_TIMEOUT);
        starter.close_channel(channel);
        starter.link.set_read_cap(SMALL_BUFFER);
        let free = wire([Frame::Opened { channel }]);
        assert_eq!(free.len(), HEADER_BYTES);
        (starter, link, last_exits, free.repeat(count))
    }

    /// A starter that still writes gets one buffer in each turn, however much it has sent. Without
    /// the limit, the same turn reads everything, and a starter that goes on writing holds it for
    /// ever.
    #[test]
    fn one_turn_reads_one_buffer_from_a_starter_that_still_writes() {
        let count = 16 * SMALL_BUFFER / HEADER_BYTES;
        let all = (count * HEADER_BYTES) as u64;
        let one_turn = |passes: Option<usize>| {
            let (mut starter, link, last_exits, frames) = with_free_frames(count);
            if let Some(passes) = passes {
                starter.drain_passes = passes;
            }
            (&link).write_all(&frames).unwrap();
            let before = starter.link.parsed();
            assert_eq!(starter.poll_incoming().unwrap(), []);
            let read = starter.link.parsed() - before;
            (read, starter, link, last_exits)
        };
        // The control: this is what one turn read before there was a limit.
        let (read, ..) = one_turn(Some(usize::MAX));
        assert_eq!(read, all);

        let (read, mut starter, _link, _last_exits) = one_turn(None);
        let whole_frames = (SMALL_BUFFER - SMALL_BUFFER % HEADER_BYTES) as u64;
        assert_eq!(read, whole_frames, "one turn read more than one buffer");
        // Nothing is lost: the next turns take the rest.
        let mut turns = 1;
        while starter.link.parsed() < all {
            assert_eq!(starter.poll_incoming().unwrap(), []);
            turns += 1;
            assert!(turns <= 2 * all / whole_frames, "the rest is never read");
        }
        assert!(turns >= all / whole_frames);
        assert!(starter.is_usable());
    }

    /// When the starter has ended, nothing more can come, and the exit code of the command is
    /// the last frame. So one turn reads to the end then, also over many buffers.
    #[test]
    fn one_turn_reads_everything_from_a_starter_that_has_ended() {
        let count = 16 * SMALL_BUFFER / HEADER_BYTES;
        for ended in [false, true] {
            let (mut starter, link, last_exits, frames) = with_free_frames(count);
            let bytes = [frames, wire([exit(AGENT_CHANNEL, 7)])].concat();
            (&link).write_all(&bytes).unwrap();
            // A starter that ends closes both connections. A drop alone could come late: another
            // test thread that forks holds a copy for a moment, see `wait_for_peer_hangup`.
            if ended {
                for socket in [&link, &last_exits] {
                    socket.shutdown(std::net::Shutdown::Both).unwrap();
                }
            }
            let events = starter.poll_incoming().unwrap();
            if ended {
                assert_eq!(events, [StarterEvent::AgentExited { code: 7 }]);
                assert_eq!(starter.agent_exit(), Some(7));
                assert_eq!(starter.broken_reason(), None);
            } else {
                // The control: the code is far behind the first buffer.
                assert_eq!(events, []);
                assert_eq!(starter.agent_exit(), None);
            }
        }
    }

    /// The supervisor stood still for longer than an exec may take to open.
    #[test]
    fn a_last_exit_code_counts_before_the_time_of_its_exec_is_over() {
        let (mut starter, link, last_exits, channel) = with_one_exec(Duration::ZERO);
        let code = 3;
        let bytes = wire([exit(AGENT_CHANNEL, 7), exit(channel, code)]);
        (&last_exits).write_all(&bytes).unwrap();
        drop(last_exits);
        link.shutdown(std::net::Shutdown::Both).unwrap();
        let agent = StarterEvent::AgentExited { code: 7 };
        let events = starter.poll_incoming().unwrap();
        assert_eq!(events, [agent, StarterEvent::ExecExited { channel, code }]);
    }

    #[test]
    fn default_pending_open_timeout_is_six_seconds() {
        assert_eq!(
            StarterLink::new(UnixStream::pair().unwrap().0)
                .unwrap()
                .open_timeout,
            Duration::from_secs(6)
        );
    }

    #[test]
    fn outbound_frames_on_closed_link_after_agent_exit_preserve_exit_and_fail_closed_without_exit()
    {
        // Case 1a: starter sends `Data` (>= WINDOW_BATCH) + `HalfClose` + `Exit(0)` and exits;
        // supervisor reads them, enqueues `Frame::Window`, and flushes after the peer closed.
        let (sup_sock, starter_sock) = UnixStream::pair().unwrap();
        let mut starter = StarterLink::new(sup_sock).unwrap();
        let mut starter_end = FrameLink::new(starter_sock).unwrap();

        let (mut client, sup_port) = UnixStream::pair().unwrap();
        let port_ch = starter.open_port(3100, sup_port.into()).unwrap();
        starter.poll_incoming().unwrap();
        starter_end.read_available().unwrap();
        assert!(matches!(
            starter_end.next_frame().unwrap(),
            Some(Frame::OpenPort {
                channel,
                port: 3100
            }) if channel == port_ch
        ));

        starter_end
            .enqueue(Frame::Opened { channel: port_ch })
            .unwrap();
        starter_end.flush_blocking(Duration::from_secs(5)).unwrap();
        let opened = starter.poll_incoming().unwrap();
        assert_eq!(opened, vec![StarterEvent::Opened { channel: port_ch }]);

        let payload = vec![b'w'; 128 * 1024];
        for chunk in payload.chunks(crate::frames::MAX_FRAME_DATA) {
            starter_end
                .enqueue(Frame::Data {
                    channel: port_ch,
                    data: chunk.to_vec(),
                })
                .unwrap();
        }
        starter_end
            .enqueue(Frame::HalfClose { channel: port_ch })
            .unwrap();
        starter_end
            .enqueue(Frame::Exit {
                channel: AGENT_CHANNEL,
                code: 0,
            })
            .unwrap();
        starter_end.flush_blocking(Duration::from_secs(5)).unwrap();
        drop(starter_end);
        wait_for_peer_hangup(starter.link.as_fd());

        let events = starter.poll_incoming().unwrap();
        assert!(events.contains(&StarterEvent::AgentExited { code: 0 }));
        assert_eq!(starter.agent_exit(), Some(0));
        assert_eq!(starter.broken_reason(), None);

        let mut drained = Vec::new();
        client.read_to_end(&mut drained).unwrap();
        assert_eq!(drained, payload);

        // Case 1b: outbound `Frame::Close` was already queued BEFORE `poll_incoming()` even
        // read `Frame::Exit`, so the initial flush hits `Broken pipe` first.
        let (sup_sock1b, starter_sock1b) = UnixStream::pair().unwrap();
        let mut starter1b = StarterLink::new(sup_sock1b).unwrap();
        let mut starter_end1b = FrameLink::new(starter_sock1b).unwrap();
        let (_c1b, sup_port1b) = UnixStream::pair().unwrap();
        let ch1b = starter1b.open_port(3101, sup_port1b.into()).unwrap();
        starter1b.poll_incoming().unwrap();
        starter_end1b.read_available().unwrap();
        while starter_end1b.next_frame().unwrap().is_some() {}
        starter_end1b
            .enqueue(Frame::Opened { channel: ch1b })
            .unwrap();
        starter_end1b
            .flush_blocking(Duration::from_secs(5))
            .unwrap();
        starter1b.poll_incoming().unwrap();
        starter_end1b
            .enqueue(Frame::Exit {
                channel: AGENT_CHANNEL,
                code: 7,
            })
            .unwrap();
        starter_end1b
            .flush_blocking(Duration::from_secs(5))
            .unwrap();
        drop(starter_end1b);
        wait_for_peer_hangup(starter1b.link.as_fd());
        starter1b.close_channel(ch1b);
        let events1b = starter1b.poll_incoming().unwrap();
        assert!(events1b.contains(&StarterEvent::AgentExited { code: 7 }));
        assert_eq!(starter1b.agent_exit(), Some(7));
        assert_eq!(starter1b.broken_reason(), None);

        // Case 2: starter drops its link WITH an outbound frame queued and NO `Frame::Exit`. Must
        // still fail closed with `"The starter in the yard ended before the command."`.
        let (sup_sock2, starter_sock2) = UnixStream::pair().unwrap();
        let mut starter2 = StarterLink::new(sup_sock2).unwrap();
        let mut starter_end2 = FrameLink::new(starter_sock2).unwrap();
        let (_c2, sup_port2) = UnixStream::pair().unwrap();
        let ch2 = starter2.open_port(3102, sup_port2.into()).unwrap();
        starter2.poll_incoming().unwrap();
        starter_end2.read_available().unwrap();
        while starter_end2.next_frame().unwrap().is_some() {}
        drop(starter_end2);
        wait_for_peer_hangup(starter2.link.as_fd());
        starter2.close_channel(ch2);
        starter2.poll_incoming().unwrap();
        assert_eq!(starter2.agent_exit(), None);
        assert_eq!(starter2.agent_status(), None);
        assert_eq!(
            starter2.broken_reason(),
            Some("The starter in the yard ended before the command.")
        );

        // Case 1c: starter sends `Exit 7` and closes WITHOUT reading supervisor's queued
        // `OpenPort`, triggering `ConnectionReset` after the buffered `Exit` frame.
        let (sup_sock1c, starter_sock1c) = UnixStream::pair().unwrap();
        let mut starter1c = StarterLink::new(sup_sock1c).unwrap();
        let mut starter_end1c = FrameLink::new(starter_sock1c).unwrap();
        let (_c1c, sup_port1c) = UnixStream::pair().unwrap();
        let ch1c = starter1c.open_port(3103, sup_port1c.into()).unwrap();
        starter1c.poll_incoming().unwrap();
        starter_end1c
            .enqueue(Frame::Exit {
                channel: AGENT_CHANNEL,
                code: 7,
            })
            .unwrap();
        starter_end1c
            .flush_blocking(Duration::from_secs(5))
            .unwrap();
        drop(starter_end1c);
        wait_for_peer_hangup(starter1c.link.as_fd());
        // Queue one more outbound frame too so `flush_or_closed` also encounters a reset peer.
        starter1c.close_channel(ch1c);
        let events1c = starter1c.poll_incoming().unwrap();
        assert!(events1c.contains(&StarterEvent::AgentExited { code: 7 }));
        assert_eq!(starter1c.agent_exit(), Some(7));
        assert_eq!(starter1c.broken_reason(), None);

        // Case 2b: starter closes WITH unread `OpenPort` (`ConnectionReset`) and NO `Frame::Exit`;
        // must still fail closed with `"The starter in the yard ended before the command."`.
        let (sup_sock2b, starter_sock2b) = UnixStream::pair().unwrap();
        let mut starter2b = StarterLink::new(sup_sock2b).unwrap();
        let (_c2b, sup_port2b) = UnixStream::pair().unwrap();
        let _ch2b = starter2b.open_port(3104, sup_port2b.into()).unwrap();
        starter2b.poll_incoming().unwrap();
        drop(starter_sock2b);
        wait_for_peer_hangup(starter2b.link.as_fd());
        starter2b.poll_incoming().unwrap();
        assert_eq!(starter2b.agent_exit(), None);
        assert_eq!(
            starter2b.broken_reason(),
            Some("The starter in the yard ended before the command.")
        );
    }

    #[test]
    fn exec_exit_uses_the_four_byte_code_and_leaves_agent_running() {
        let (socket, mut peer) = UnixStream::pair().unwrap();
        let mut starter = StarterLink::new(socket).unwrap();
        starter.pending_execs.insert(1, ExecTrack::Running);
        peer.write_all(&[
            crate::frames::FrameKind::Exit as u8,
            0,
            0,
            0,
            1,
            0,
            0,
            0,
            4,
            0,
            0,
            0,
            137,
        ])
        .unwrap();
        assert_eq!(
            starter.poll_incoming().unwrap(),
            [StarterEvent::ExecExited {
                channel: 1,
                code: 137
            }]
        );
        assert_eq!(starter.agent_status(), None);
        assert_eq!(starter.agent_exit(), None);
        assert!(starter.is_usable());
    }

    #[test]
    fn closed_link_after_agent_exit_disarms_poll_fd() {
        let (sup_sock, starter_sock) = UnixStream::pair().unwrap();
        let mut starter = StarterLink::new(sup_sock).unwrap();
        let mut starter_end = FrameLink::new(starter_sock).unwrap();
        starter_end
            .enqueue(Frame::Exit {
                channel: AGENT_CHANNEL,
                code: 0,
            })
            .unwrap();
        starter_end.flush_blocking(Duration::from_secs(5)).unwrap();
        drop(starter_end);
        wait_for_peer_hangup(starter.link.as_fd());

        starter.poll_incoming().unwrap();
        assert_eq!(starter.agent_exit(), Some(0));
        assert_eq!(starter.broken_reason(), None);

        let mut pfds = Vec::new();
        let (start, _) = starter.push_poll_fds(&mut pfds);
        assert_eq!(pfds[start].fd, -1);
        assert_eq!(pfds[start].events, 0);
        // Polling with `fd == -1` must wait cleanly rather than returning immediately on POLLHUP.
        // `wait` also returns early when a signal of another test interrupts it, so try a few times.
        let waited = (0..5).any(|_| {
            let begin = Instant::now();
            wait(&mut pfds, Some(Duration::from_millis(25)), None).unwrap();
            assert_eq!(pfds[start].revents, 0);
            begin.elapsed() >= Duration::from_millis(15)
        });
        assert!(waited, "the parked link ended every wait at once");
    }

    #[test]
    fn mount_list_wire_codec_and_large_pipe_transfer() {
        let mounts = vec![
            ExpectedMount {
                target: PathBuf::from("/"),
                dev: 11,
                ino: 22,
                read_only: true,
            },
            ExpectedMount {
                target: PathBuf::from("/work/shop/.mcp.json"),
                dev: 33,
                ino: 44,
                read_only: false,
            },
        ];
        assert!(encode_mount_list(&[]).is_err());
        assert!(encode_mount_list(&mounts[1..]).is_err());
        assert!(decode_mount_list(b"SYMT\0\0\0\0").is_err());

        let encoded = encode_mount_list(&mounts).unwrap();
        assert_eq!(decode_mount_list(&encoded).unwrap(), mounts);
        for cut in 0..encoded.len() {
            let err = decode_mount_list(&encoded[..cut]).unwrap_err();
            assert_eq!(err.kind, RefusalKind::MissingProtection, "cut at {cut}");
            assert!(err.message.contains("Try starting the yard again."));
        }
        let mut with_trailing = encoded.clone();
        with_trailing.push(0);
        assert!(decode_mount_list(&with_trailing).is_err());
        let mut wrong_magic = encoded.clone();
        wrong_magic[0] = b'X';
        assert!(decode_mount_list(&wrong_magic).is_err());
        let mut wrong_flag = encoded;
        wrong_flag[8 + 16] = 2;
        assert!(decode_mount_list(&wrong_flag).is_err());

        for bad in [
            &b""[..],
            b"work/shop",
            b"//work/shop",
            b"/work/shop/",
            b"/work/./shop",
            b"/work/../shop",
            b"/work/\0shop",
        ] {
            assert!(valid_mount_target(bad).is_none(), "{bad:?}");
        }
        assert_eq!(valid_mount_target(b"/"), Some(Path::new("/")));
        assert_eq!(
            valid_mount_target(b"/var/ro/one"),
            Some(Path::new("/var/ro/one"))
        );

        // Larger than `PIPE_BUF` (and default 64 KiB pipe capacity) streams via writer thread.
        let mut large = vec![mounts[0].clone()];
        large.extend((0..2400u64).map(|i| ExpectedMount {
            target: PathBuf::from(format!("/var/ro/shared-folder-{i:04}")),
            dev: 10 + i,
            ino: 1000 + i,
            read_only: i % 2 == 0,
        }));
        let encoded_large = encode_mount_list(&large).unwrap();
        assert!(encoded_large.len() > 16 * libc::PIPE_BUF);
        let mut link = StartLink::from_encoded_mounts(encoded_large).unwrap();
        let (_, [_, mounts_out]) =
            receive_files(&link.take_yard_output().unwrap().into(), &mut [0]).unwrap();
        let mut bytes = Vec::new();
        File::from(mounts_out).read_to_end(&mut bytes).unwrap();
        assert_eq!(decode_mount_list(&bytes).unwrap(), large);
    }

    /// The supervisor goes on only when the starter confirms the wall for sockets of this start.
    #[test]
    fn the_starter_must_confirm_the_expected_wall_for_sockets() {
        use crate::socket_wall::WhyBlocked;
        let today = SocketWall::Blocked(WhyBlocked::NotTried);
        for (wall, words, reason) in [
            (today, "checked\n", None),
            (SocketWall::OwnOnly, "own-sockets\nchecked\n", None),
            (today, "own-sockets\nchecked\n", Some("do not agree")),
            (SocketWall::OwnOnly, "checked\n", Some("do not agree")),
            (SocketWall::OwnOnly, "own-sockets\n", Some("ended before")),
            (
                SocketWall::OwnOnly,
                "own-sockets\nown-sockets\nchecked\n",
                Some("ended before"),
            ),
            (
                SocketWall::OwnOnly,
                "checked\nown-sockets\n",
                Some("ended before"),
            ),
        ] {
            let mut link = StartLink::from_encoded_mounts(Vec::new())
                .unwrap()
                .expecting(wall);
            let output = link.take_yard_output().unwrap().into();
            let (_, [ready, _mounts]) = receive_files(&output, &mut [0]).unwrap();
            File::from(ready).write_all(words.as_bytes()).unwrap();
            drop(output);
            let end = link.wait_until_checked(Duration::from_secs(5));
            match reason {
                None => {
                    end.unwrap();
                    assert_eq!(link.words, CHECKED);
                }
                Some(reason) => assert!(end.unwrap_err().message.contains(reason), "{words:?}"),
            }
        }
    }

    #[test]
    fn for_plan_sends_every_descriptor_mount_of_a_real_plan() {
        use crate::folders::{ensure_private_dir, open_checked_dir, open_checked_file};
        use crate::types::{CheckedHandle, SandyardPaths, VerifiedMount, WallInputs};
        use crate::wall::{
            INSIDE_CA_BUNDLE, build_mount_plan_showing, open_root_dir, prepare_placeholders,
            protected_paths_for_run,
        };

        fs::create_dir_all("target").unwrap();
        let dir = tempfile::tempdir_in("target").unwrap();
        let base = &dir.path().canonicalize().unwrap();
        let root = base.join("root");
        fs::create_dir(&root).unwrap();
        for n in "dev etc home proc root run tmp usr var work".split(' ') {
            fs::create_dir(root.join(n)).unwrap();
        }
        for n in ["bin", "lib", "lib64", "sbin"] {
            std::os::unix::fs::symlink(Path::new("usr").join(n), root.join(n)).unwrap();
        }
        for n in ["copy", "copy/.git", "home", "tool", "ro-one"] {
            ensure_private_dir(&base.join(n)).unwrap();
        }
        for n in ["ca.crt", "profile.json", "nono", "pixi", "starter"] {
            fs::write(base.join(n), n).unwrap();
        }
        let open_dir = |n: &str| open_checked_dir(base, Path::new(n)).unwrap();
        let open_file = |n: &str| open_checked_file(base, Path::new(n), true).unwrap();
        let _outside_tool;
        let tool_dir = if ["/home", "/root", "/var", "/work"]
            .iter()
            .any(|p| base.starts_with(p))
        {
            open_dir("tool")
        } else {
            _outside_tool = tempfile::tempdir_in("/var/tmp").expect(
                "repository is outside /home, /root, /var and /work, and /var/tmp is unavailable \
                 for placing a test tool folder",
            );
            let tool_parent = _outside_tool.path().canonicalize().unwrap();
            ensure_private_dir(&tool_parent.join("tool")).unwrap();
            open_checked_dir(&tool_parent, Path::new("tool")).unwrap()
        };
        let (copy_dir, yard_home) = (open_dir("copy"), open_dir("home"));
        let protected = protected_paths_for_run(None).unwrap();
        let protected_mounts = prepare_placeholders(&copy_dir, &yard_home, &protected).unwrap();
        let run_files = Vec::from(
            [
                ("profile.json", "/run/profile.json"),
                ("nono", "/run/nono"),
                ("pixi", "/run/pixi"),
                ("starter", crate::nono_words::STARTER[0]),
            ]
            .map(|(f, t)| VerifiedMount {
                source: CheckedHandle::File(open_file(f)),
                target: PathBuf::from(t),
                access: MountAccess::ReadOnly,
            }),
        );
        let plan = build_mount_plan_showing(
            WallInputs {
                root: open_root_dir(&root).unwrap(),
                yard_home,
                copy_dir,
                ca_bundle: open_file("ca.crt"),
                run_files,
                tool_dirs: vec![tool_dir],
                protected_mounts,
                protected,
                paths: SandyardPaths::with_base(base),
                tmpfs_size_bytes: 16 << 20,
                env: vec![("PATH".into(), "/usr/bin:/bin".into())],
                inner_command: vec!["/bin/true".into()],
            },
            vec![open_dir("ro-one")],
        )
        .unwrap();

        let mut link = StartLink::for_plan(&plan).unwrap();
        let (_, [_, mounts_out]) =
            receive_files(&link.take_yard_output().unwrap().into(), &mut [0]).unwrap();
        let mut bytes = Vec::new();
        File::from(mounts_out).read_to_end(&mut bytes).unwrap();
        let decoded = decode_mount_list(&bytes).unwrap();

        let mut from_bwrap = Vec::new();
        for w in plan.bwrap_args().windows(3) {
            if w[0] == "--ro-bind-fd" || w[0] == "--bind-fd" {
                let fd: RawFd = w[1].to_str().unwrap().parse().unwrap();
                // SAFETY: `fd` is owned by `plan` and kept open by `ManuallyDrop`.
                let meta = ManuallyDrop::new(unsafe { File::from_raw_fd(fd) })
                    .metadata()
                    .unwrap();
                from_bwrap.push(ExpectedMount {
                    target: PathBuf::from(&w[2]),
                    dev: meta.dev(),
                    ino: meta.ino(),
                    read_only: w[0] == "--ro-bind-fd",
                });
            }
        }
        assert_eq!(decoded, from_bwrap);
        for req in [
            "/",
            INSIDE_CA_BUNDLE,
            "/run/profile.json",
            "/run/nono",
            "/run/pixi",
            crate::nono_words::STARTER[0],
        ] {
            assert!(decoded.iter().any(|m| m.target == Path::new(req)), "{req}");
        }
    }

    // The other end of the link in these tests is this test, so it can break every rule.

    const TIP: &str = "1111111111111111111111111111111111111111";

    fn import_request(bytes: u64) -> ImportRequest {
        ImportRequest {
            copy_dir: "/work/shop".into(),
            scratch_root: "/tmp".into(),
            branch: "main".into(),
            tip: TIP.into(),
            bundle_bytes: bytes,
            shallow_boundary: Vec::new(),
        }
    }

    fn import_pair(bytes: usize) -> (StarterLink, FrameLink, u32) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let mut starter = StarterLink::new(ours).unwrap();
        let mut yard = FrameLink::new(theirs).unwrap();
        let bundle = io::Cursor::new(vec![7u8; bytes]);
        let channel = starter
            .start_import(&import_request(bytes as u64), bundle)
            .unwrap();
        yard.read_available().unwrap();
        let Some(Frame::OpenImport {
            channel: asked,
            request,
        }) = yard.next_frame().unwrap()
        else {
            panic!("no request");
        };
        assert_eq!(asked, channel);
        let request: ImportRequest = serde_json::from_slice(&request).unwrap();
        assert_eq!(request, import_request(bytes as u64));
        (starter, yard, channel)
    }

    fn tell(yard: &mut FrameLink, starter: &mut StarterLink, frame: Frame) {
        yard.enqueue(frame).unwrap();
        yard.flush().unwrap();
        assert_eq!(starter.poll_incoming().unwrap(), []);
    }

    fn say(yard: &mut FrameLink, starter: &mut StarterLink, channel: u32, data: &[u8]) {
        let data = data.to_vec();
        tell(yard, starter, Frame::Data { channel, data });
    }

    fn all_frames(yard: &mut FrameLink) -> Vec<Frame> {
        yard.read_available().unwrap();
        std::iter::from_fn(|| yard.next_frame().unwrap()).collect()
    }

    fn import_end(starter: &mut StarterLink, channel: u32) -> ImportOutcome {
        match starter.import_progress() {
            Some(ImportProgress::Finished {
                channel: ended,
                outcome,
            }) if ended == channel => outcome,
            other => panic!("{other:?}"),
        }
    }

    const PUBLISHED: ImportOutcome = ImportOutcome::Reported(DeliveredOver::Nothing);

    #[test]
    fn a_bundle_waits_for_the_window_of_its_channel_and_the_go_ahead_for_the_supervisor() {
        let size = CHANNEL_WINDOW + 10;
        let (mut starter, mut yard, channel) = import_pair(size);
        // Nothing goes before the yard is ready for it.
        assert_eq!(starter.poll_incoming().unwrap(), []);
        assert!(all_frames(&mut yard).is_empty());
        tell(&mut yard, &mut starter, Frame::Opened { channel });
        let mut got = 0;
        let mut take = |starter: &mut StarterLink, yard: &mut FrameLink| {
            for _ in 0..20 {
                starter.poll_incoming().unwrap();
                for frame in all_frames(yard) {
                    let Frame::Data { data, .. } = frame else {
                        panic!("{frame:?}");
                    };
                    got += data.len();
                }
            }
            got
        };
        assert_eq!(take(&mut starter, &mut yard), CHANNEL_WINDOW);
        assert!(starter.next_timeout().unwrap() > Duration::ZERO);
        let credit = CHANNEL_WINDOW as u32;
        tell(&mut yard, &mut starter, Frame::Window { channel, credit });
        assert_eq!(take(&mut starter, &mut yard), size);

        assert!(starter.confirm_import(channel).is_err());
        say(&mut yard, &mut starter, channel, &[import::READY]);
        let ready = Some(ImportProgress::Ready { channel });
        assert_eq!(starter.import_progress(), ready);
        assert_eq!(starter.import_progress(), None);
        assert!(starter.confirm_import(channel + 1).is_err());
        starter.confirm_import(channel).unwrap();
        assert!(starter.confirm_import(channel).is_err());
        let sent = all_frames(&mut yard);
        assert!(
            matches!(&sent[..], [Frame::Data { data, .. }] if data[..] == [import::GO]),
            "{sent:?}"
        );
        say(&mut yard, &mut starter, channel, b"n");
        // The next one waits until the end of this one was read. Late answers change nothing.
        say(&mut yard, &mut starter, channel, b"f");
        let again = starter.start_import(&import_request(1), io::empty());
        assert_eq!(again.unwrap_err().kind, RefusalKind::SyncBusy);
        assert_eq!(import_end(&mut starter, channel), PUBLISHED);
        assert_eq!(starter.import_progress(), None);
        assert!(starter.is_usable());
        let next = starter.start_import(&import_request(1), io::empty());
        assert_ne!(next.unwrap(), channel);
    }

    /// Opened, with the whole small bundle on its way.
    fn sent_import() -> (StarterLink, FrameLink, u32) {
        let (mut starter, mut yard, channel) = import_pair(10);
        tell(&mut yard, &mut starter, Frame::Opened { channel });
        assert_eq!(all_frames(&mut yard).len(), 1);
        (starter, yard, channel)
    }

    #[test]
    fn a_yard_cannot_report_a_delivery_before_the_go_ahead_or_break_the_link_with_one() {
        // A success, an unknown end, no code at all, and two answers at once, all too early.
        for early in [&b"n"[..], b"?", b"!", b"Rn", b"ff"] {
            let (mut starter, mut yard, channel) = sent_import();
            say(&mut yard, &mut starter, channel, early);
            assert_eq!(import_end(&mut starter, channel), ImportOutcome::Lost);
            assert!(starter.is_usable(), "{early:?}");
        }
        // A true failure may come at any time.
        let (mut starter, mut yard, channel) = sent_import();
        say(&mut yard, &mut starter, channel, b"d");
        assert_eq!(import_end(&mut starter, channel), ImportOutcome::DiskFull);

        // More credit than the window, ready before the whole bundle, and a second "opened".
        let credit = 11;
        let (mut starter, mut yard, channel) = sent_import();
        tell(&mut yard, &mut starter, Frame::Window { channel, credit });
        assert_eq!(import_end(&mut starter, channel), ImportOutcome::Lost);
        let (mut starter, mut yard, channel) = import_pair(CHANNEL_WINDOW + 1);
        tell(&mut yard, &mut starter, Frame::Opened { channel });
        say(&mut yard, &mut starter, channel, &[import::READY]);
        assert_eq!(import_end(&mut starter, channel), ImportOutcome::Lost);
        let (mut starter, mut yard, channel) = sent_import();
        tell(&mut yard, &mut starter, Frame::Opened { channel });
        assert_eq!(import_end(&mut starter, channel), ImportOutcome::Lost);
        assert!(starter.is_usable());

        let (mut starter, mut yard, channel) = import_pair(10);
        let errno = libc::EBUSY;
        tell(
            &mut yard,
            &mut starter,
            Frame::OpenFailed { channel, errno },
        );
        let end = import_end(&mut starter, channel);
        assert_eq!(end, ImportOutcome::PreviousEnding);
        let refusal = end.refusal("main").unwrap();
        assert_eq!(refusal.kind, RefusalKind::SyncBusy);
        assert!(!refusal.message.contains("Git command"), "{refusal}");
    }

    #[test]
    fn without_an_answer_after_the_go_ahead_the_end_is_unknown_and_before_it_a_failure() {
        type End = fn(&mut StarterLink, FrameLink, u32);
        let ends: [(End, ImportOutcome); 4] = [
            (
                |starter, yard, _| {
                    yard.hang_up();
                    starter.poll_incoming().unwrap();
                },
                ImportOutcome::Lost,
            ),
            (
                |starter, mut yard, channel| {
                    tell(&mut yard, starter, Frame::HalfClose { channel });
                },
                ImportOutcome::Lost,
            ),
            (
                |starter, mut yard, channel| {
                    tell(&mut yard, starter, Frame::Close { channel });
                    // Both sides have closed, so the number is free again.
                    let sent = all_frames(&mut yard);
                    assert!(matches!(sent.last(), Some(Frame::Close { .. })), "{sent:?}");
                    assert!(!starter.ports.is_in_use(channel));
                },
                ImportOutcome::Lost,
            ),
            (
                |starter, _yard, channel| starter.cancel_import(channel),
                ImportOutcome::Cancelled,
            ),
        ];
        for (end, before) in ends {
            let (mut starter, yard, channel) = sent_import();
            end(&mut starter, yard, channel);
            assert_eq!(import_end(&mut starter, channel), before);

            let (mut starter, mut yard, channel) = sent_import();
            say(&mut yard, &mut starter, channel, &[import::READY]);
            starter.confirm_import(channel).unwrap();
            end(&mut starter, yard, channel);
            let unknown = import_end(&mut starter, channel);
            assert_eq!(unknown, ImportOutcome::Unknown);
            assert_eq!(unknown.status(), DeliveryStatus::Unknown);
        }
    }

    #[test]
    fn a_yard_that_takes_or_answers_nothing_is_given_up_after_the_limits() {
        let (stall, whole) = (Duration::from_millis(50), Duration::from_secs(60));
        let limited = |stall, whole| {
            let (ours, theirs) = UnixStream::pair().unwrap();
            let mut starter = StarterLink::new(ours).unwrap();
            starter.set_import_limits(stall, whole);
            let channel = starter
                .start_import(&import_request(10), io::repeat(1))
                .unwrap();
            (starter, FrameLink::new(theirs).unwrap(), channel)
        };
        let wait_for_end = |starter: &mut StarterLink, channel| {
            let end = Instant::now() + Duration::from_secs(20);
            loop {
                assert!(Instant::now() < end);
                assert!(starter.next_timeout().unwrap() <= Duration::from_secs(60));
                thread::sleep(
                    starter
                        .next_timeout()
                        .unwrap()
                        .min(Duration::from_millis(5)),
                );
                starter.poll_incoming().unwrap();
                if let Some(ImportProgress::Finished {
                    channel: c,
                    outcome,
                }) = starter.import_progress()
                {
                    assert_eq!(c, channel);
                    return outcome;
                }
            }
        };
        // It never opens the channel.
        let (mut starter, _yard, channel) = limited(stall, whole);
        assert_eq!(wait_for_end(&mut starter, channel), ImportOutcome::TimedOut);
        // The check may take longer than that, but not for ever.
        let (mut starter, mut yard, channel) = limited(stall, Duration::from_millis(300));
        let began = Instant::now();
        tell(&mut yard, &mut starter, Frame::Opened { channel });
        assert_eq!(wait_for_end(&mut starter, channel), ImportOutcome::TimedOut);
        assert!(began.elapsed() > stall * 3);
        // After the go-ahead, no answer within the time is an unknown end.
        let (mut starter, mut yard, channel) = limited(stall, whole);
        tell(&mut yard, &mut starter, Frame::Opened { channel });
        say(&mut yard, &mut starter, channel, &[import::READY]);
        starter.confirm_import(channel).unwrap();
        assert_eq!(wait_for_end(&mut starter, channel), ImportOutcome::Unknown);
        assert!(starter.is_usable());
    }

    #[test]
    fn a_delivery_to_a_stopped_yard_names_the_next_step() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let mut starter = StarterLink::new(ours).unwrap();
        FrameLink::new(theirs).unwrap().hang_up();
        starter.poll_incoming().unwrap();
        let refusal = starter
            .start_import(&import_request(1), io::empty())
            .unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::YardStopped);
        assert_eq!(refusal.hint.unwrap(), import::START_AGAIN);
    }

    #[test]
    fn a_bundle_that_ends_early_and_a_wrong_description_are_refused_outside() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let mut starter = StarterLink::new(ours).unwrap();
        let mut yard = FrameLink::new(theirs).unwrap();
        let wrong: [fn(&mut ImportRequest); 6] = [
            |r| r.branch = "../main".into(),
            |r| r.branch = "a/../../b".into(),
            |r| r.tip = "HEAD".into(),
            |r| r.bundle_bytes = 0,
            |r| r.bundle_bytes = u64::MAX,
            |r| r.shallow_boundary = vec![TIP.into(); 1001],
        ];
        for change in wrong {
            let mut request = import_request(10);
            change(&mut request);
            starter.start_import(&request, io::empty()).unwrap_err();
        }
        assert!(all_frames(&mut yard).is_empty());
        // The longest description that the owner's side can make fits.
        let mut longest = import_request(10);
        longest.shallow_boundary = vec![TIP.into(); 1000];
        let channel = starter.start_import(&longest, io::empty()).unwrap();
        tell(&mut yard, &mut starter, Frame::Opened { channel });
        let end = import_end(&mut starter, channel);
        assert_eq!(end, ImportOutcome::DamagedBundle);
    }

    #[test]
    fn every_end_but_a_reported_one_tells_the_owner_what_to_do() {
        for code in 0..=u8::MAX {
            let Some(outcome) = ImportOutcome::from_code(code) else {
                continue;
            };
            let refusal = outcome.refusal("main\x1b[2J");
            let reported = outcome.status() == DeliveryStatus::Reported;
            assert_eq!(refusal.is_none(), reported, "{outcome:?}");
            if let Some(refusal) = refusal {
                assert!(refusal.hint.is_some(), "{outcome:?}");
                assert!(!refusal.message.contains('\x1b'), "{outcome:?}");
            }
        }
        let hint = |outcome: ImportOutcome| outcome.refusal("main").unwrap().hint.unwrap();
        assert!(hint(ImportOutcome::MissingBoundary).contains("`git fetch --unshallow`"));
        assert!(hint(ImportOutcome::ForeignJournal).contains("`.git/sandyard-import`"));
        // Nobody tells this end whether the yard still runs, so it names both next steps.
        let lost = hint(ImportOutcome::Lost);
        assert!(
            lost.contains("sandyard sync`") && lost.contains(import::START_AGAIN),
            "{lost}"
        );
    }

    #[test]
    fn the_end_of_a_yard_waits_no_longer_than_the_page_says() {
        assert_eq!(
            (PASS_ON_TIME, PASS_ON_STALL, PASS_ON_BYTES),
            (Duration::from_secs(2), Duration::from_millis(500), 16 << 20)
        );
        let page = "It stops after 2 seconds, after 16 MiB for one connection, or when nothing moves for \
                    half a second";
        assert!(include_str!("../docs/limits.md").contains(page));
        // What is taken by then still goes out before the exit code, so both times count.
        assert_eq!(EXIT_FLUSH_TIME, Duration::from_secs(2));
        let whole = (PASS_ON_TIME + EXIT_FLUSH_TIME).as_secs();
        let page = format!(
            "What it has taken by then may need 2 seconds more to go out, so the yard can stay about \
             {whole} seconds after its command"
        );
        assert!(include_str!("../docs/limits.md").contains(&page), "{page}");
    }

    /// A connection to a published port whose server in the yard does not take it never opened. Its
    /// caller gets a reset, as from a port on which nobody listens, and no clean end that looks like
    /// an empty answer: when the yard refuses it, when it takes too long, and when the port is closed
    /// meanwhile. The control: a connection that the yard opened and that carried data ends cleanly.
    #[test]
    fn a_published_connection_that_never_opened_is_reset() {
        use std::net::{Ipv4Addr, TcpListener, TcpStream};
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let connect = || {
            let client = TcpStream::connect(address).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let (accepted, _) = listener.accept().unwrap();
            (client, OwnedFd::from(accepted))
        };
        let (sup_sock, starter_sock) = UnixStream::pair().unwrap();
        let mut starter = StarterLink::new(sup_sock).unwrap();
        let mut peer = FrameLink::new(starter_sock).unwrap();
        // The `Close` of a connection before it can come first.
        let asked = |peer: &mut FrameLink| loop {
            peer.read_available().unwrap();
            match peer.next_frame().unwrap() {
                Some(Frame::OpenPort {
                    channel,
                    port: 3000,
                }) => break channel,
                Some(Frame::Close { .. }) => (),
                other => panic!("{other:?}"),
            }
        };
        let reset = |mut client: TcpStream, how: &str| {
            let read = client.read(&mut [0; 16]);
            assert!(
                matches!(&read, Err(e) if e.kind() == io::ErrorKind::ConnectionReset),
                "{how}: {read:?}"
            );
        };

        let (client, stream) = connect();
        let channel = starter.open_port(3000, stream).unwrap();
        let channel = {
            assert_eq!(asked(&mut peer), channel);
            channel
        };
        let errno = libc::ECONNREFUSED;
        peer.enqueue(Frame::OpenFailed { channel, errno }).unwrap();
        peer.flush_blocking(Duration::from_secs(1)).unwrap();
        let events = starter.poll_incoming().unwrap();
        assert!(events.contains(&StarterEvent::OpenFailed { channel, errno }));
        reset(client, "refused");

        let (client, stream) = connect();
        let channel = starter.open_port(3000, stream).unwrap();
        assert_eq!(asked(&mut peer), channel);
        starter.close_channel(channel);
        reset(client, "closed meanwhile");

        starter.set_open_timeout(Duration::from_millis(20));
        let (client, stream) = connect();
        let channel = starter.open_port(3000, stream).unwrap();
        assert_eq!(asked(&mut peer), channel);
        std::thread::sleep(Duration::from_millis(40));
        let events = starter.poll_incoming().unwrap();
        let errno = libc::ETIMEDOUT;
        assert!(events.contains(&StarterEvent::OpenFailed { channel, errno }));
        reset(client, "too late");

        // The control.
        starter.set_open_timeout(Duration::from_secs(10));
        let (mut client, stream) = connect();
        let channel = starter.open_port(3000, stream).unwrap();
        assert_eq!(asked(&mut peer), channel);
        peer.enqueue(Frame::Opened { channel }).unwrap();
        peer.enqueue(Frame::Data {
            channel,
            data: b"answer".to_vec(),
        })
        .unwrap();
        peer.enqueue(Frame::HalfClose { channel }).unwrap();
        peer.flush_blocking(Duration::from_secs(1)).unwrap();
        let mut got: Vec<u8> = Vec::new();
        let end = Instant::now() + Duration::from_secs(5);
        client.set_nonblocking(true).unwrap();
        loop {
            let _ = starter.poll_incoming().unwrap();
            let _ = starter.drive(&[channel], &[]);
            let mut buffer = [0; 64];
            match client.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => got.extend(&buffer[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                Err(e) => panic!("{e}"),
            }
            assert!(Instant::now() < end, "{got:?}");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(got, b"answer");
    }
}
