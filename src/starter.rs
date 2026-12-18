//! The starter in the yard and the supervisor's framed link to it.
//!
//! nono closes every open file above 2 before it starts a command. So the initial handshake goes
//! over the yard's error output, which is one end of a private connection to the supervisor:
//!
//! 1. The starter closes its memory (`PR_SET_DUMPABLE = 0`) at entry.
//! 2. The supervisor sends two pipes through the initial connection: one for the starter's answer
//!    and one carrying the expected `(target, dev, ino, read_only)` list derived from
//!    [`MountPlan::mounts`]. Only the starter takes them.
//! 3. The starter compares its open files, its variables, and every descriptor-backed mount in the
//!    yard (opening each target from `/` with `openat2` without following symlinks, comparing
//!    `(st_dev, st_ino)`, and checking `ST_RDONLY` on read-only mounts) with what it expects, and
//!    writes `checked` into the answer pipe.
//! 4. The supervisor opens the folder with nono's record, releases its [`MountPlan`] descriptors,
//!    and sends the real input and output of the agent together with one end of a dedicated
//!    `CLOEXEC` Unix socket for frames.
//! 5. The starter redirects its own descriptors 0, 1 and 2 to `/dev/null` (closing the initial
//!    connection and nono's own connection), writes `started`, forks the agent in its own session
//!    (`setsid` and `TIOCSCTTY` in the child, with every file above 2 closed), reports any
//!    `execve` or process-creation failure before closing the pipe, and stays in the yard as the
//!    parent carrying frames on the dedicated socket.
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
//! have no place for the starter (and after `nono` accept any command for `offline` and `merge`),
//! while the two probe yards use the ordinary layout (which has a place for the starter) and leave
//! it out because each runs only one fixed command, `unshare` or `ls`. The `merge` yard runs Git
//! on the duplicate with the settings of the agent's copy, so filter commands from that copy run
//! there. Leaving these yards out means that on Ubuntu's `bubblewrap` nothing notices a swapped
//! descriptor mount in them, and in `duplicate` and `merge` the folder at `/work/shop` is writable.

use std::collections::HashMap;
use std::ffi::{CString, OsStr, OsString};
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
use crate::folders::{open_in_root, open_root_no_follow};
use crate::frames::{AGENT_CHANNEL, Frame, FrameLink, PortMux};
use crate::nono::{NONO_STATE, nono_environment};
use crate::terminal::{check, receive_files, send_files, wait, watch};
use crate::types::{
    INSIDE_YARD_HOME, MountAccess, MountPlan, PresetSpec, Refusal, RefusalKind, SandyardResult,
    StarterRoleArgs,
};
use crate::wall::NONO_STATE_BYTES;

const CHECKED: &[u8] = b"checked\n";
const STARTED: &[u8] = b"checked\nstarted\n";
const MOUNT_LIST_MAGIC: &[u8; 4] = b"SYMT";
const MAX_MOUNT_LIST_BYTES: usize = 1024 * 1024;
const MAX_MOUNT_ENTRIES: usize = 16_384;
const BAD_MOUNT_LIST: &str = "The list of mounts for the yard was incomplete or could not be read. Try starting the yard again.";
/// How much of the text from the helper, bubblewrap and nono is kept for a refusal.
const REASON: usize = 4096;
/// How long to wait for the rest of that text when the start has failed.
const LAST_WORDS: Duration = Duration::from_secs(2);
/// Bound on flushing the final agent-exit frame before the starter exits.
const EXIT_FLUSH_TIME: Duration = Duration::from_secs(2);
/// Supervisor-side bound on waiting for `Opened` / `OpenFailed` on a pending `open exec` or
/// `open port` request (for example if the agent stopped `internal-starter` with `SIGSTOP`).
const PENDING_OPEN_TIMEOUT: Duration = Duration::from_secs(6);

/// In the yard's home, so that large temporary files do not use up the memory of the yard.
const YARD_TMP: &str = "/home/yard/.tmp";
/// These two come from nono itself. The command does not get them.
const ONLY_FOR_NONO: [&str; 2] = ["BROWSER", "NONO_CAP_FILE"];
/// nono puts a folder with this beginning in front of `PATH`.
const NONO_PATH_ENTRY: &str = "/tmp/nono-browser-";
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

/// The supervisor's persistent framed link to the starter after the initial handshake.
pub struct StarterLink {
    link: FrameLink,
    ports: PortMux,
    next_channel: u32,
    pending_execs: HashMap<u32, ExecTrack>,
    pending_ports: HashMap<u32, PendingPort>,
    open_timeout: Duration,
    agent_exit: Option<i32>,
    broken_reason: Option<String>,
}

impl std::fmt::Debug for StarterLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StarterLink")
            .field("next_channel", &self.next_channel)
            .field("open_ports", &self.ports.len())
            .field("pending_execs", &self.pending_execs.len())
            .field("pending_ports", &self.pending_ports.len())
            .field("open_timeout", &self.open_timeout)
            .field("agent_exit", &self.agent_exit)
            .field("broken_reason", &self.broken_reason)
            .finish()
    }
}

impl StarterLink {
    pub fn new(socket: UnixStream) -> SandyardResult<Self> {
        Ok(Self {
            link: FrameLink::new(socket)?,
            ports: PortMux::new(),
            next_channel: 1,
            pending_execs: HashMap::new(),
            pending_ports: HashMap::new(),
            open_timeout: PENDING_OPEN_TIMEOUT,
            agent_exit: None,
            broken_reason: None,
        })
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

    /// Exit code reported by the starter for the main command, if an agent-exit frame arrived.
    pub fn agent_exit(&self) -> Option<i32> {
        self.agent_exit
    }

    /// Set when the starter's link closed or broke before any agent-exit frame arrived.
    pub fn broken_reason(&self) -> Option<&str> {
        self.broken_reason.as_deref()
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

    /// Closes an active or pending channel at once without losing track of frames still in flight.
    pub fn close_channel(&mut self, channel: u32) {
        if self.pending_ports.remove(&channel).is_some() {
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
        [self.ports.next_timeout(), port_open_wait, exec_open_wait]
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
        match self.drive_inner(watched, polled) {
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

    fn drain_incoming(&mut self, events: &mut Vec<StarterEvent>) -> SandyardResult<()> {
        loop {
            self.link.read_available()?;
            let capped = self.link.hit_read_cap();
            let mut drained_any = false;
            while let Some(frame) = self.link.next_frame()? {
                drained_any = true;
                match frame {
                    Frame::Exit {
                        channel: AGENT_CHANNEL,
                        code,
                    } => {
                        if self.agent_exit.replace(code).is_some() {
                            return Err(refused("The starter sent a second exit frame."));
                        }
                        events.push(StarterEvent::AgentExited { code });
                    }
                    Frame::Exit { channel, code } => {
                        let Some(state) = self.pending_execs.remove(&channel) else {
                            return Err(refused("The starter sent an exit for an unknown exec."));
                        };
                        if state != ExecTrack::Abandoned {
                            events.push(StarterEvent::ExecExited { channel, code });
                        }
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
                            if let Some(hook) = pending.hook {
                                let _ = hook(&pending.stream, Err(errno));
                            }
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
                    Frame::OpenExec { .. } | Frame::OpenPort { .. } => {
                        return Err(refused(
                            "The starter sent a request that only the supervisor may send.",
                        ));
                    }
                }
            }
            if !capped || !drained_any {
                break;
            }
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

        let now = Instant::now();
        let expired_ports: Vec<u32> = self
            .pending_ports
            .iter()
            .filter_map(|(&ch, p)| (now >= p.deadline).then_some(ch))
            .collect();
        for channel in expired_ports {
            if let Some(pending) = self.pending_ports.remove(&channel) {
                if let Some(hook) = pending.hook {
                    let _ = hook(&pending.stream, Err(libc::ETIMEDOUT));
                }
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
        })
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

    /// Waits until the starter has found nothing wrong.
    pub fn wait_until_checked(&mut self, limit: Duration) -> SandyardResult<()> {
        self.listen(limit, |words| words == CHECKED)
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

    /// Gives the starter the input and the output of the command together with a dedicated
    /// `CLOEXEC` Unix socket for frames, returning both [`CommandStart`] and [`StarterLink`].
    ///
    /// From here on, everything that nono writes is read and dropped in a thread, so that nono
    /// never waits. Its text can contain paths and links.
    pub fn start_command_framed(
        mut self,
        (stdin, stdout, stderr): (OwnedFd, OwnedFd, OwnedFd),
        limit: Duration,
    ) -> SandyardResult<(CommandStart, StarterLink)> {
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
        let starter_link = StarterLink::new(supervisor_end)?;
        let files = [
            stdin.as_fd(),
            stdout.as_fd(),
            stderr.as_fd(),
            starter_end.as_fd(),
        ];
        // If the yard has just ended, the reason is found below.
        let _ = send_files(&self.channel, b"f", &files);
        drop((stdin, stdout, stderr, starter_end));
        let start = match self.listen(limit, |_| false) {
            Ok(()) => {
                let rest = self.words.strip_prefix(STARTED).unwrap_or_default();
                if let Some(reason) = rest.strip_prefix(b"refused\n") {
                    match str::from_utf8(reason)
                        .ok()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        Some(reason) => return Err(refused(reason)),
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
            let left = end.saturating_duration_since(Instant::now());
            let mut files = [
                watch(Some(&self.ready), libc::POLLIN),
                watch(text.then_some(&self.channel), libc::POLLIN),
            ];
            wait(&mut files, Some(left), None)?;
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
        let left = end.saturating_duration_since(Instant::now());
        let mut files = [watch(Some(&self.channel), libc::POLLIN)];
        wait(&mut files, Some(left), None)?;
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

    // SAFETY: `PR_SET_DUMPABLE` takes plain integer arguments and dereferences no pointers.
    check(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) })
        .map_err(failed("close the memory of the starter"))?;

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
    let env = checked_env(std::env::vars_os().collect(), &args.expected_env)?;

    let lost = failed("reach the supervisor");
    // SAFETY: 2 is open, or the first use fails. `ManuallyDrop` leaves it open until redirected.
    let channel = ManuallyDrop::new(unsafe { UnixStream::from_raw_fd(2) });
    let (_, [ready, mounts]) = receive_files(&channel, &mut [0])
        .map_err(|_| Refusal::new(RefusalKind::MissingProtection, BAD_MOUNT_LIST))?;
    let ready = ensure_above_stdio(ready)?;
    let mounts = ensure_above_stdio(mounts)?;
    check_mounts(File::from(mounts))?;
    let mut ready = File::from(ready);
    ready.write_all(CHECKED).map_err(&lost)?;

    let (_, [stdin, stdout, stderr, framed_fd]) =
        receive_files::<4>(&channel, &mut [0]).map_err(&lost)?;
    let stdin = ensure_above_stdio(stdin)?;
    let stdout = ensure_above_stdio(stdout)?;
    let stderr = ensure_above_stdio(stderr)?;
    let framed_fd = ensure_above_stdio(framed_fd)?;

    let devnull = File::options()
        .read(true)
        .write(true)
        .custom_flags(libc::O_CLOEXEC)
        .open("/dev/null")
        .map_err(failed("open /dev/null"))?;
    let devnull = ensure_above_stdio(devnull.into())?;

    let mut bell = ChildBell::install()?;
    let frame_link = FrameLink::new(UnixStream::from(framed_fd))?;

    // Close nono's extra socket and any other descriptor besides the ones we still need.
    close_unlisted_fds(&[
        ready.as_raw_fd(),
        stdin.as_raw_fd(),
        stdout.as_raw_fd(),
        stderr.as_raw_fd(),
        frame_link.as_fd().as_raw_fd(),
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
                let _ = l.enqueue(Frame::Exit {
                    channel: AGENT_CHANNEL,
                    code: exit_code,
                });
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

    loop {
        bell.drain();
        ports.reap_finished_dialers();

        let mut finished_execs = Vec::new();
        exec_children.retain(|&channel, child| match child.try_wait() {
            Ok(Some(status)) => {
                finished_execs.push((channel, status_exit_code(status)));
                false
            }
            Ok(None) => true,
            Err(_) => {
                finished_execs.push((channel, 1));
                false
            }
        });
        if let Some(l) = &mut link {
            for (channel, code) in finished_execs {
                let _ = l.enqueue(Frame::Exit { channel, code });
            }
        }

        if let Some(status) = agent.try_wait().map_err(failed("wait for the command"))? {
            let code = status_exit_code(status);
            if let Some(mut l) = link.take() {
                let _ = l.enqueue(Frame::Exit {
                    channel: AGENT_CHANNEL,
                    code,
                });
                let _ = l.flush_blocking(EXIT_FLUSH_TIME);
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
                ports.next_timeout()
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
                    if handle_starter_frame(next, &env, &mut exec_children, &mut ports, l).is_err()
                    {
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
            wait(&mut pfds, None, None)?;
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
        Frame::Opened { .. } | Frame::OpenFailed { .. } | Frame::Exit { .. } => {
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
        assert_eq!((online.len(), offline.len()), (23, 14));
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

        assert!(starter.next_timeout().is_some());
        thread::sleep(Duration::from_millis(60));
        let events = starter.poll_incoming().unwrap();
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
}
