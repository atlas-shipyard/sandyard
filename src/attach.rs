//! Leaving a run and coming back: the 256 KiB replay buffer, the detach key (`Ctrl-\ d` by
//! default, changeable with `--detach-keys`), and `sandyard attach`.
//!
//! A detached interactive run continues like an unattended run and prints F43's logout warning
//! when lingering is off. Only one terminal is attached at a time: a second `sandyard attach`
//! takes over, telling the first terminal that it was taken by another terminal. All replayed and
//! live output goes through [`crate::terminal::OutputFilter`] (F82), and `attach` uses `RUN.sock`
//! with the same owner UID and user-namespace verification as `exec` (F84).

use std::collections::VecDeque;
use std::io::{self, IsTerminal, Write};
use std::path::Path;

use crate::printed;
use crate::run::{
    Dropped, Viewer, add_last_line, nobody_knows_the_end, search_end, texts, wait_for_the_end,
};
use crate::service::{forget_yard_service, run_cleanup_role, service_is_active, service_result};
use crate::supervisor::running;
use crate::terminal::{
    AfterBrokenInput, ChannelOutcome, OutputFilter, ReplayTap, connect_launcher_channel_detachable,
    open_attach_session,
};
use crate::types::{
    EndReason, ProjectIdentity, REFUSAL_EXIT_CODE, Refusal, RefusalKind, RunEnd, RunId, RunMode,
    RunOutcome, SandyardPaths, SandyardResult, YardId, YardLayout, escape_control_chars,
};
use crate::unattended::logout_warning_for_detached;
use crate::yards::{
    check_same_yard, find_open_yard, identify_project, name_in_commands, stopped_or_in_use,
};

/// Maximum raw output retained by the supervisor for replay on `sandyard attach` (256 KiB, F83).
pub const REPLAY_CAPACITY: usize = 256 * 1024;

/// Maximum number of keys in a `--detach-keys` sequence.
const MAX_DETACH_KEYS: usize = 8;

/// Chunk size used inside [`ReplayBuffer`] so front eviction stays O(1) amortized.
const BUFFER_PIECE: usize = 4096;

/// Message shown to a terminal when a second `sandyard attach` takes its session over.
pub(crate) const TAKEN_OVER_MESSAGE: &str = "\nThis session was taken by another terminal.\n";

/// Exit code returned by a displaced `sandyard run` or `sandyard attach` when another terminal
/// takes the session over while the run continues. Non-zero so a waiting script does not treat a
/// takeover as the command finishing with `0`.
pub(crate) const TAKEN_OVER_EXIT_CODE: i32 = REFUSAL_EXIT_CODE;

/// Message shown when the owner detaches from a running session.
pub(crate) fn detached_message(run: &RunId) -> String {
    let attach_cmd = printed::here("sandyard attach");
    format!(
        "\nDetached from run {run}. The run goes on.\n\
         To return: {attach_cmd}\n\
         To see the log: sandyard log --run {run}\n\
         To end it: sandyard stop --run {run}\n"
    )
}

fn tell(text: &str) {
    let _ = io::stderr().write_all(text.as_bytes());
}

// ---------------------------------------------------------------------------
// Bounded raw-byte replay buffer (256 KiB)
// ---------------------------------------------------------------------------

/// Bounded FIFO buffer storing the most recent [`REPLAY_CAPACITY`] raw output bytes from the
/// yard's stdout and stderr streams in arrival order.
///
/// Raw bytes are kept here so every attaching terminal filters the replay snapshot and the live
/// output that follows with one fresh [`OutputFilter`] per stream (F82). The buffer may have
/// dropped the beginning of a terminal string, of an escape sequence or of a letter whose rest it
/// still holds. A fresh filter would take that rest for ordinary output. So `gone` goes along with
/// what is dropped, and a snapshot leaves out the rest, up to the first byte where nothing is cut.
#[derive(Debug, Clone)]
pub struct ReplayBuffer {
    capacity: usize,
    total_bytes: usize,
    chunks: VecDeque<(bool, Vec<u8>)>,
    /// The filter of stdout and the one of stderr, after all that was dropped of each.
    gone: [OutputFilter; 2],
}

impl Default for ReplayBuffer {
    fn default() -> Self {
        Self::with_default_capacity()
    }
}

impl ReplayBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            total_bytes: 0,
            chunks: VecDeque::new(),
            gone: [OutputFilter::new(), OutputFilter::new()],
        }
    }

    pub fn with_default_capacity() -> Self {
        Self::new(REPLAY_CAPACITY)
    }

    pub fn len(&self) -> usize {
        self.total_bytes
    }

    pub fn is_empty(&self) -> bool {
        self.total_bytes == 0
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the buffered raw chunks in chronological arrival order, coalescing adjacent chunks
    /// from the same stream up to `max_chunk_len` bytes. Each stream begins at a clean place. One
    /// that has none ends with the few bytes that bring a fresh filter into what is cut there,
    /// so the live output that follows is judged as if nothing were missing.
    pub fn snapshot_chunked(&self, max_chunk_len: usize) -> Vec<(bool, Vec<u8>)> {
        let max_chunk_len = max_chunk_len.max(1);
        let mut out: Vec<(bool, Vec<u8>)> = Vec::new();
        let mut gone = self.gone.clone();
        for (is_stderr, data) in &self.chunks {
            let cut = gone[usize::from(*is_stderr)].skip_to_clean(data);
            for piece in data[cut..].chunks(max_chunk_len) {
                if let Some((last_err, last_buf)) = out.last_mut()
                    && *last_err == *is_stderr
                    && last_buf.len() + piece.len() <= max_chunk_len
                {
                    last_buf.extend_from_slice(piece);
                } else {
                    out.push((*is_stderr, piece.to_vec()));
                }
            }
        }
        for (is_stderr, filter) in [false, true].into_iter().zip(&gone) {
            let opener = filter.opener();
            out.extend(
                opener
                    .chunks(max_chunk_len)
                    .map(|p| (is_stderr, p.to_vec())),
            );
        }
        out
    }

    pub fn snapshot(&self) -> Vec<(bool, Vec<u8>)> {
        self.snapshot_chunked(64 * 1024)
    }

    fn evict_excess(&mut self) {
        while self.total_bytes > self.capacity {
            let excess = self.total_bytes - self.capacity;
            let Some((is_stderr, front)) = self.chunks.front_mut() else {
                self.total_bytes = 0;
                return;
            };
            let drop = front.len().min(excess);
            self.gone[usize::from(*is_stderr)].skip(&front[..drop]);
            front.drain(..drop);
            self.total_bytes -= drop;
            if front.is_empty() {
                self.chunks.pop_front();
            }
        }
    }
}

impl ReplayTap for ReplayBuffer {
    fn record_output(&mut self, is_stderr: bool, raw_bytes: &[u8]) {
        for piece in raw_bytes.chunks(BUFFER_PIECE) {
            if let Some((last_err, last_buf)) = self.chunks.back_mut()
                && *last_err == is_stderr
                && last_buf.len() + piece.len() <= BUFFER_PIECE
            {
                last_buf.extend_from_slice(piece);
            } else {
                self.chunks.push_back((is_stderr, piece.to_vec()));
            }
            self.total_bytes += piece.len();
        }
        self.evict_excess();
    }
}

// ---------------------------------------------------------------------------
// Detach key parsing and matching
// ---------------------------------------------------------------------------

/// Configured key sequence that detaches the owner's terminal from a running session.
///
/// The default is `Ctrl-\` followed by `d` (`[0x1C, b'd']`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetachKeys {
    bytes: Vec<u8>,
}

impl Default for DetachKeys {
    fn default() -> Self {
        Self {
            bytes: vec![0x1C, b'd'],
        }
    }
}

impl DetachKeys {
    pub fn parse_or_default(spec: Option<&str>) -> SandyardResult<Self> {
        match spec {
            Some(raw) => Self::parse(raw),
            None => Ok(Self::default()),
        }
    }

    /// Parses a detach-key specification such as `ctrl-\,d`, `Ctrl-\ d`, `ctrl-p,ctrl-q`, or
    /// `ctrl-p`.
    pub fn parse(spec: &str) -> SandyardResult<Self> {
        let invalid = |why: &str| {
            Refusal::new(
                RefusalKind::InvalidCommand,
                format!(
                    "Invalid `--detach-keys` value {:?}: {why}",
                    escape_control_chars(spec, false)
                ),
            )
            .with_hint(
                "Use comma- or space-separated keys such as `ctrl-\\,d`, `ctrl-p,ctrl-q`, or `ctrl-p`.",
            )
        };
        if spec.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return Err(invalid("control characters must be written as `ctrl-X`."));
        }
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err(invalid("at least one key is required."));
        }
        let tokens: Vec<&str> = if trimmed.contains(',') {
            trimmed.split(',').map(str::trim).collect()
        } else {
            trimmed.split_ascii_whitespace().collect()
        };
        if tokens.is_empty() || tokens.len() > MAX_DETACH_KEYS {
            return Err(invalid(&format!(
                "use between 1 and {MAX_DETACH_KEYS} keys."
            )));
        }
        let mut bytes = Vec::with_capacity(tokens.len());
        for token in tokens {
            let Some(byte) = parse_key_token(token) else {
                return Err(invalid(&format!(
                    "unknown key `{}`.",
                    escape_control_chars(token, false)
                )));
            };
            bytes.push(byte);
        }
        Ok(Self { bytes })
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

fn parse_key_token(token: &str) -> Option<u8> {
    if token.is_empty() || !token.is_ascii() {
        return None;
    }
    let ctrl_arg = if token.len() == 6 && token[..5].eq_ignore_ascii_case("ctrl-") {
        Some(token.as_bytes()[5])
    } else if token.len() == 2 && token.as_bytes()[0] == b'^' {
        Some(token.as_bytes()[1])
    } else {
        None
    };
    if let Some(ch) = ctrl_arg {
        return match ch {
            b'a'..=b'z' => Some(ch - b'a' + 1),
            b'A'..=b'Z' => Some(ch - b'A' + 1),
            b'@' => Some(0x00),
            b'[' => Some(0x1B),
            b'\\' => Some(0x1C),
            b']' => Some(0x1D),
            b'^' => Some(0x1E),
            b'_' => Some(0x1F),
            _ => None,
        };
    }
    if token.len() == 1 {
        let b = token.as_bytes()[0];
        if (0x21..=0x7E).contains(&b) {
            return Some(b);
        }
    }
    None
}

/// Stateful detector over bytes read strictly from the owner's terminal (`stdin`).
///
/// For the default `Ctrl-\ d` (or any multi-key sequence whose first two keys differ):
/// - `Ctrl-\` followed by `d` detaches without forwarding either byte.
/// - `Ctrl-\` twice forwards a single `Ctrl-\` to the agent.
/// - `Ctrl-\` followed by any other key forwards both bytes to the agent.
#[derive(Debug, Clone)]
pub struct DetachDetector {
    keys: DetachKeys,
    matched: usize,
}

impl DetachDetector {
    pub fn new(keys: DetachKeys) -> Self {
        Self { keys, matched: 0 }
    }

    pub fn has_pending(&self) -> bool {
        self.matched > 0
    }

    pub(crate) fn pending_len(&self) -> usize {
        self.matched
    }

    /// Consumes input bytes read from the owner's terminal. Returns `(bytes_to_forward, detached)`.
    /// Once `detached` is `true`, any remaining bytes in `input` after the detach sequence are not
    /// forwarded.
    pub fn feed(&mut self, input: &[u8]) -> (Vec<u8>, bool) {
        let mut out = Vec::with_capacity(input.len());
        let seq = &self.keys.bytes;
        for &b in input {
            if seq.len() == 1 {
                if b == seq[0] {
                    return (out, true);
                }
                out.push(b);
                continue;
            }
            if self.matched == 0 {
                if b == seq[0] {
                    self.matched = 1;
                } else {
                    out.push(b);
                }
            } else if b == seq[self.matched] {
                self.matched += 1;
                if self.matched == seq.len() {
                    self.matched = 0;
                    return (out, true);
                }
            } else if self.matched == 1 && b == seq[0] {
                // Escape-doubling: pressing the prefix key twice sends one copy to the agent.
                out.push(seq[0]);
                self.matched = 0;
            } else {
                // What stays held is the longest end of the held keys and this one that still
                // begins the sequence. Everything before it goes to the program.
                let held = self.matched;
                let keep = (1..=held)
                    .rev()
                    .find(|&k| seq[held + 1 - k..held] == seq[..k - 1] && seq[k - 1] == b)
                    .unwrap_or(0);
                match keep {
                    0 => {
                        out.extend_from_slice(&seq[..held]);
                        out.push(b);
                    }
                    _ => out.extend_from_slice(&seq[..held + 1 - keep]),
                }
                self.matched = keep;
            }
        }
        (out, false)
    }
}

// ---------------------------------------------------------------------------
// `sandyard attach` CLI command
// ---------------------------------------------------------------------------

/// Takes the session of the running yard of the place, and returns the exit code of the run when
/// it ends while attached.
pub fn run_attach_command(
    paths: &SandyardPaths,
    detach_keys: Option<&str>,
    project: Option<&Path>,
    yard: Option<&YardId>,
) -> SandyardResult<i32> {
    attach_with(paths, detach_keys, project, yard, running)
}

fn attach_with(
    paths: &SandyardPaths,
    detach_keys: Option<&str>,
    project: Option<&Path>,
    yard: Option<&YardId>,
    running: impl Fn(&Path) -> SandyardResult<Option<RunId>>,
) -> SandyardResult<i32> {
    let keys = DetachKeys::parse_or_default(detach_keys)?;
    let project_dir = project.unwrap_or(Path::new("."));
    let project_id = identify_project(project_dir)?;
    let (layout, folder) = find_open_yard(paths, &project_id, None, yard)?;
    name_in_commands(paths, &project_id, &layout.yard_id);
    let not_running = || {
        let stopped = Refusal::new(
            RefusalKind::YardStopped,
            format!("The yard {} is not running.", layout.yard_id),
        )
        .with_hint(format!(
            "Start a run first with `{}`.",
            printed::here("sandyard run ...")
        ));
        stopped_or_in_use(&layout, stopped)
    };
    let run_id = running(&layout.yard_dir)?.ok_or_else(not_running)?;
    // A new yard can have the same name. From here on the socket belongs to this run alone.
    check_same_yard(paths, &layout.yard_id, &folder)?;
    drop(folder);

    let has_tty =
        io::stdin().is_terminal() && io::stdout().is_terminal() && io::stderr().is_terminal();
    let channel =
        open_attach_session(&paths.run_socket_path(&run_id), has_tty).map_err(|refusal| {
            // A yard that is just starting has said so itself, with a hint.
            match refusal.kind == RefusalKind::YardStopped && refusal.hint.is_none() {
                true => not_running(),
                false => refusal,
            }
        })?;
    let mut input_failed = false;
    let connected = connect_launcher_channel_detachable(
        channel,
        &keys,
        |_| {},
        |e| {
            input_failed = true;
            // The run does not belong to this program, and another terminal can bring the rest.
            Ok(AfterBrokenInput {
                words: texts::input_failed(e),
                tell_supervisor: false,
            })
        },
        // Nor does the run end for this program alone.
        || false,
    )?;
    match connected {
        ChannelOutcome::Detached => {
            tell(&detached_message(&run_id));
            if let Some(warning) = logout_warning_for_detached() {
                tell(&texts::warning(&warning));
            }
            Ok(0)
        }
        ChannelOutcome::TakenOver => {
            tell(TAKEN_OVER_MESSAGE);
            if let Some(warning) = logout_warning_for_detached() {
                tell(&texts::warning(&warning));
            }
            Ok(TAKEN_OVER_EXIT_CODE)
        }
        ChannelOutcome::Outcome(RunOutcome::Refused(refusal)) => Err(refusal),
        ChannelOutcome::Outcome(RunOutcome::Finished(end)) => {
            let code = finish_attached(paths, &project_id, &layout, &run_id, end)?;
            // A script that saw a 0 would take the work on a part of its input for the whole work.
            Ok(match input_failed && code == 0 {
                true => REFUSAL_EXIT_CODE,
                false => code,
            })
        }
    }
}

fn finish_attached(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    layout: &YardLayout,
    run_id: &RunId,
    mut end: RunEnd,
) -> SandyardResult<i32> {
    // Closing our own terminal while attached leaves the detached run alive.
    if end.reason == EndReason::TerminalClosed && end.log_path.is_none() {
        return Ok(REFUSAL_EXIT_CODE);
    }

    // If the socket broke without a final message from the supervisor, check whether the run is
    // still alive (for example if the supervisor let go of a stalled viewer) before touching the
    // service. A service that is ending is not still alive: wait for its end below. A supervisor
    // that let go at the end writes that and the end into the log a moment later.
    let mut cut = None;
    if end.reason == EndReason::SupervisorError && end.log_path.is_none() {
        let found = search_end(paths, run_id, Viewer::Attached);
        // First of all: the supervisor still writes, also when systemd calls the service ending.
        if found.stopped && found.is_open() {
            tell(&texts::end_is_not_written(run_id, found.systemd_answers));
            return Ok(REFUSAL_EXIT_CODE);
        }
        if found.end.is_none()
            && service_result(run_id).is_err_and(|e| e.kind == RefusalKind::YardRunning)
            && service_is_active(run_id)
        {
            tell(&format!(
                "\nThe connection to run {run_id} closed, and the run goes on.\n\
                 To return: {}\n\
                 To end it: sandyard stop --run {run_id}\n",
                printed::here("sandyard attach")
            ));
            return Ok(REFUSAL_EXIT_CODE);
        }
        cut = found.dropped.map(Dropped::text);
        if let Some(logged) = found.end {
            end = logged;
            cut.get_or_insert_with(|| texts::end_was_not_told().to_owned());
        }
    }

    let service = wait_for_the_end(run_id);
    let unit_reason = service.as_ref().ok().copied().flatten();
    // Only for an end that the supervisor has not told with its log.
    let reason = match end.log_path {
        None => unit_reason.or_else(|| crate::service::logged_memory_death(paths, run_id)),
        Some(_) => None,
    };
    if let Some((reason, memory_cause)) = reason {
        end.reason = reason;
        end.memory_cause = memory_cause;
        end.memory_unwritten = crate::log::unwritten_in(&paths.run_log_path(run_id));
    }
    // Nothing is taken away from a service that still runs.
    match service {
        Err(e) if nobody_knows_the_end(&paths.run_log_path(run_id), &end, &e) => {
            tell(&texts::end_is_not_known(run_id));
            return Ok(REFUSAL_EXIT_CODE);
        }
        Err(e) => tell(&texts::warning(&texts::not_ended(run_id, &e.message))),
        Ok(_) => {
            // The run may have no launcher any more that would do this, and once the service is
            // forgotten nobody can ask for the reason.
            if end.log_path.is_none() {
                add_last_line(paths, run_id, reason);
            }
            for done in [forget_yard_service(run_id), run_cleanup_role(run_id)] {
                if let Err(e) = done {
                    tell(&texts::warning(&e.message));
                }
            }
        }
    }
    if let Some(cut) = &cut {
        tell(cut);
    }
    let log = crate::log::read_run_log(&paths.run_log_path(run_id));
    if log.is_ok_and(|log| texts::input_was_cut(&log.events)) {
        tell(&format!("\n{}\n", texts::INPUT_CUT));
    }
    let limits = (end.reason == EndReason::MemoryLimitExceeded)
        .then(|| {
            crate::log::read_run_log(&paths.run_log_path(run_id))
                .ok()
                .and_then(|log| {
                    log.events.into_iter().find_map(|event| match event {
                        crate::types::LogEvent::Start { limits, .. } => Some(limits),
                        _ => None,
                    })
                })
        })
        .flatten();
    // The log gives the yard's actual limit. Only the advice for a retry needs today's rules.
    let rules = limits
        .as_ref()
        .and_then(|_| crate::rules::load_rules_of_the_files(paths, None).ok());
    tell(&texts::end(
        run_id,
        RunMode::Interactive,
        &end,
        limits.as_ref(),
        rules.as_ref().and_then(texts::advice_limit),
        cut.is_some(),
    ));
    let nothing_to_show = matches!(
        end.reason,
        EndReason::StartRefused | EndReason::CommandNotStarted | EndReason::TerminalClosed
    );
    if !nothing_to_show {
        match crate::yards::check_run_copy(layout, Some(run_id)) {
            Ok(()) => crate::run::short_report(paths, project, &layout.yard_id),
            Err(e) if e.kind == RefusalKind::UnsupportedProject => {
                tell(&format!("{}\n", e.message))
            }
            Err(_) => tell("Sandyard cannot tell which worktree the run used.\n"),
        }
    }
    // A script that saw a 0 would take the shortened output for the whole one.
    if cut.is_some() {
        return Ok(REFUSAL_EXIT_CODE);
    }
    Ok(end
        .exit_code
        .unwrap_or_else(|| end.signal.map_or(REFUSAL_EXIT_CODE, |sig| 128 + sig)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attach_cannot_follow_a_reused_yard_name() {
        use std::fs;
        use std::io::{ErrorKind, Read};
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        let _guard = crate::yards::FORK_GUARD.write().unwrap();
        for named in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let paths = SandyardPaths::with_base(root.path());
            let project_a = root.path().join("project-a");
            let project_b = root.path().join("project-b");
            for project in [&project_a, &project_b] {
                fs::create_dir_all(project.join(".git/objects")).unwrap();
                fs::create_dir_all(project.join(".git/refs")).unwrap();
                fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
            }
            let id_a = identify_project(&project_a).unwrap();
            let id_b = identify_project(&project_b).unwrap();
            let demo = YardId::new("demo").unwrap();
            let (stage_a, lock_a) =
                crate::yards::acquire_yard(&paths, &id_a, None, Some(&demo)).unwrap();
            let layout = crate::yards::finalize_staging_yard(&stage_a).unwrap();
            crate::yards::tests::release(lock_a);
            crate::folders::ensure_private_dir(&paths.runtime_dir).unwrap();

            let run_a = RunId::new("run-a").unwrap();
            let run_b = RunId::new("run-b").unwrap();

            // Positive control: with the original folder unchanged, attach reaches run_a's socket.
            let socket_a = paths.run_socket_path(&run_a);
            let yard = named.then_some(&layout.yard_id);
            let original = crate::yards::tests::with_closing_door(&socket_a, || {
                attach_with(&paths, None, Some(&project_a), yard, |dir| {
                    assert_eq!(dir, layout.yard_dir);
                    Ok(Some(run_a.clone()))
                })
                .unwrap_err()
            });
            assert_eq!(original.kind, RefusalKind::YardStopped);

            // Replacement case: bind a live listener for project B's run, swap project A's yard
            // out for project B's yard of the same name during lookup, and verify attach refuses
            // without touching project B's socket.
            let socket_b = paths.run_socket_path(&run_b);
            let door_b = UnixListener::bind(&socket_b).unwrap();
            fs::set_permissions(&socket_b, fs::Permissions::from_mode(0o600)).unwrap();
            door_b.set_nonblocking(true).unwrap();
            let stop_b = Arc::new(AtomicBool::new(false));
            let touched_b = Arc::new(AtomicBool::new(false));
            let stop_flag = Arc::clone(&stop_b);
            let touched_flag = Arc::clone(&touched_b);
            let watch_b = std::thread::spawn(move || {
                while !stop_flag.load(Ordering::Relaxed) {
                    match door_b.accept() {
                        Ok((mut stream, _)) => {
                            touched_flag.store(true, Ordering::SeqCst);
                            let mut buf = [0u8; 1024];
                            let _ = stream.read(&mut buf);
                            crate::terminal::write_refusal_best_effort(
                                &stream.into(),
                                Refusal::new(
                                    RefusalKind::YardStopped,
                                    "The yard is no longer running.",
                                ),
                            );
                            break;
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
            });

            let refusal = attach_with(&paths, None, Some(&project_a), yard, |dir| {
                assert_eq!(dir, layout.yard_dir);
                fs::rename(dir, root.path().join("old-a")).unwrap();
                let (stage_b, lock_b) =
                    crate::yards::acquire_yard(&paths, &id_b, None, Some(&demo)).unwrap();
                let _ = crate::yards::finalize_staging_yard(&stage_b).unwrap();
                crate::yards::tests::release(lock_b);
                Ok(Some(run_b.clone()))
            })
            .unwrap_err();
            stop_b.store(true, Ordering::Relaxed);
            watch_b.join().unwrap();
            let _ = fs::remove_file(&socket_b);

            assert!(!touched_b.load(Ordering::SeqCst), "project B was touched");
            assert_eq!(refusal.kind, RefusalKind::InvalidCommand, "{refusal}");
            assert!(
                refusal
                    .message
                    .contains("was deleted while this command ran"),
                "{refusal}"
            );
        }
    }

    #[test]
    fn default_detach_keys_and_custom_specs_parse_and_reject_invalid() {
        assert_eq!(DetachKeys::default().bytes(), &[0x1C, b'd']);
        assert_eq!(
            DetachKeys::parse_or_default(None).unwrap().bytes(),
            &[0x1C, b'd']
        );
        assert_eq!(
            DetachKeys::parse("ctrl-\\,d").unwrap().bytes(),
            &[0x1C, b'd']
        );
        assert_eq!(
            DetachKeys::parse("Ctrl-\\ d").unwrap().bytes(),
            &[0x1C, b'd']
        );
        assert_eq!(
            DetachKeys::parse("ctrl-p,ctrl-q").unwrap().bytes(),
            &[0x10, 0x11]
        );
        assert_eq!(
            DetachKeys::parse("ctrl-p, ctrl-q").unwrap().bytes(),
            &[0x10, 0x11]
        );
        assert_eq!(DetachKeys::parse("ctrl-p").unwrap().bytes(), &[0x10]);
        assert_eq!(DetachKeys::parse("^],d").unwrap().bytes(), &[0x1D, b'd']);
        assert_eq!(DetachKeys::parse("ctrl-@").unwrap().bytes(), &[0x00]);
        assert_eq!(DetachKeys::parse("ctrl-[").unwrap().bytes(), &[0x1B]);
        assert_eq!(DetachKeys::parse("ctrl-^").unwrap().bytes(), &[0x1E]);
        assert_eq!(DetachKeys::parse("ctrl-_").unwrap().bytes(), &[0x1F]);

        for bad in [
            "",
            "   ",
            "ctrl-p,",
            ",d",
            "ctrl-p,,d",
            "ctrl-1",
            "ctrl-ab",
            "ctrlé",
            "alt-d",
            "\x1b[2J",
            "a,b,c,d,e,f,g,h,i",
        ] {
            let err = DetachKeys::parse(bad).unwrap_err();
            assert_eq!(err.kind, RefusalKind::InvalidCommand, "{bad:?}");
            assert!(!err.message.contains('\x1b'), "{err}");
        }
    }

    #[test]
    fn detach_detector_handles_default_doubling_passthrough_and_split_reads() {
        let mut d = DetachDetector::new(DetachKeys::default());

        // Ordinary input passes straight through.
        assert_eq!(d.feed(b"hello world"), (b"hello world".to_vec(), false));
        assert!(!d.has_pending());

        // Ctrl-\ twice sends one Ctrl-\ to the agent and resets.
        assert_eq!(d.feed(b"\x1c"), (vec![], false));
        assert!(d.has_pending());
        assert_eq!(d.feed(b"\x1c"), (vec![0x1c], false));
        assert!(!d.has_pending());
        assert_eq!(d.feed(b"d"), (b"d".to_vec(), false));

        // Ctrl-\ followed by another key sends both.
        assert_eq!(d.feed(b"\x1cx"), (b"\x1cx".to_vec(), false));
        assert!(!d.has_pending());

        // Ctrl-\ followed by d across two separate reads detaches without forwarding either.
        assert_eq!(d.feed(b"abc\x1c"), (b"abc".to_vec(), false));
        assert!(d.has_pending());
        assert_eq!(d.feed(b"dmore"), (vec![], true));
        assert!(!d.has_pending());

        // Single-key detach sequence.
        let mut single = DetachDetector::new(DetachKeys::parse("ctrl-p").unwrap());
        assert_eq!(single.feed(b"hi\x10bye"), (b"hi".to_vec(), true));

        // Same key twice configured explicitly as detach sequence detaches rather than doubling.
        let mut same_twice = DetachDetector::new(DetachKeys::parse("ctrl-p,ctrl-p").unwrap());
        assert_eq!(same_twice.feed(b"\x10\x10"), (vec![], true));
    }

    #[test]
    fn replay_buffer_enforces_256_kib_cap_and_preserves_order() {
        assert_eq!(REPLAY_CAPACITY, 256 * 1024);
        let mut buf = ReplayBuffer::with_default_capacity();
        // 30_000 * 12 bytes = 360_000 bytes > 256 KiB (262_144 bytes).
        for i in 0..30_000u32 {
            let line = format!("line-{i:06}\n");
            buf.record_output(false, line.as_bytes());
        }
        assert_eq!(buf.len(), REPLAY_CAPACITY);
        let joined: Vec<u8> = buf
            .snapshot()
            .into_iter()
            .flat_map(|(is_err, bytes)| {
                assert!(!is_err);
                bytes
            })
            .collect();
        assert_eq!(joined.len(), REPLAY_CAPACITY);
        let text = String::from_utf8(joined).unwrap();
        assert!(text.ends_with("line-029999\n"));
        assert!(!text.contains("line-000000\n"));
    }

    #[test]
    fn replay_buffer_edge_splits_never_pass_dangerous_sequences_or_fake_c1() {
        // 1. Split UTF-8 emoji at the eviction boundary must not leave a raw 0x9F APC byte that
        // swallows subsequent replay text.
        // Put F0 at exact eviction boundary: "AAA" (3) + "😀" (F0 9F 98 80) + "hello-after" (11) = 18.
        let mut buf = ReplayBuffer::new(14);
        let mut payload = b"AAA".to_vec();
        payload.extend_from_slice("😀".as_bytes()); // F0 9F 98 80
        payload.extend_from_slice(b"hello-after"); // 11 bytes; total = 18 -> evicts 4 bytes (AAA + F0)
        buf.record_output(false, &payload);
        let snap: Vec<u8> = buf.snapshot().into_iter().flat_map(|(_, b)| b).collect();
        let mut filter = OutputFilter::new();
        let mut shown = filter.filter(&snap);
        shown.extend(filter.finish());
        assert_eq!(shown, b"hello-after");

        // 2. UTF-8 OSC 52 (\u{9d}52;c;ZXZpbA==\u{9c}) split right after C2 at eviction edge is
        // still dropped completely by OutputFilter.
        let mut buf = ReplayBuffer::new(30);
        let mut osc = b"AAAAA".to_vec(); // 5
        osc.extend_from_slice("\u{9d}52;c;ZXZpbA==\u{9c}".as_bytes()); // C2 9D + 13 + C2 9C = 17
        osc.extend_from_slice(b"CLEAN-TAIL-123"); // 14; total = 36 -> evicts 6 (AAAAA + C2)
        buf.record_output(false, &osc);
        let snap: Vec<u8> = buf.snapshot().into_iter().flat_map(|(_, b)| b).collect();
        let mut filter = OutputFilter::new();
        let mut shown = filter.filter(&snap);
        shown.extend(filter.finish());
        assert_eq!(shown, b"CLEAN-TAIL-123");
    }

    #[test]
    fn replay_buffer_preserves_stdout_and_stderr_separation() {
        let mut buf = ReplayBuffer::new(1024);
        buf.record_output(false, b"out1");
        buf.record_output(true, b"err1");
        buf.record_output(false, b"out2");
        assert_eq!(
            buf.snapshot(),
            vec![
                (false, b"out1".to_vec()),
                (true, b"err1".to_vec()),
                (false, b"out2".to_vec()),
            ]
        );
    }

    fn filter_replay(buf: &ReplayBuffer) -> (Vec<u8>, Vec<u8>) {
        let (mut out_f, mut err_f) = (OutputFilter::new(), OutputFilter::new());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        for (is_stderr, chunk) in buf.snapshot() {
            if is_stderr {
                err_f.filter_into(&chunk, &mut err);
            } else {
                out_f.filter_into(&chunk, &mut out);
            }
        }
        out.extend(out_f.finish());
        err.extend(err_f.finish());
        (out, err)
    }

    #[test]
    fn replay_buffer_cut_inside_terminal_string_never_leaks_payload() {
        let cap = 64;
        let cases: &[(&str, &[u8], &[u8])] = &[
            ("OSC 7-bit BEL", b"\x1b]52;c;", b"\x07"),
            ("OSC 7-bit ST", b"\x1b]0;", b"\x1b\\"),
            ("OSC 8-bit", b"\x9d52;c;", b"\x9c"),
            ("OSC UTF-8", "\u{9d}52;c;".as_bytes(), "\u{9c}".as_bytes()),
            ("DCS 7-bit", b"\x1bP", b"\x1b\\"),
            ("DCS 8-bit", b"\x90", b"\x9c"),
            ("DCS UTF-8", "\u{90}".as_bytes(), "\u{9c}".as_bytes()),
            ("APC 7-bit", b"\x1b_", b"\x1b\\"),
            ("APC 8-bit", b"\x9f", b"\x9c"),
            ("APC UTF-8", "\u{9f}".as_bytes(), "\u{9c}".as_bytes()),
            ("PM 7-bit", b"\x1b^", b"\x1b\\"),
            ("PM 8-bit", b"\x9e", b"\x9c"),
            ("PM UTF-8", "\u{9e}".as_bytes(), "\u{9c}".as_bytes()),
            ("SOS 7-bit", b"\x1bX", b"\x1b\\"),
            ("SOS 8-bit", b"\x98", b"\x9c"),
            ("SOS UTF-8", "\u{98}".as_bytes(), "\u{9c}".as_bytes()),
            ("Screen title", b"\x1bk", b"\x1b\\"),
        ];

        for &(name, open, close) in cases {
            let mut raw = Vec::new();
            raw.extend_from_slice(open);
            raw.extend_from_slice(&[b'A'; 48]);
            raw.extend_from_slice(b"FORGED\r\n\x08OVERWRITE");
            raw.extend_from_slice(close);
            raw.extend_from_slice(b"CLEAN_AFTER\n");
            assert!(raw.len() > cap, "{name}: payload must force eviction");

            // Positive control: raw suffix cut inside the string leaks the forged text and
            // control bytes when fed to a fresh ground-state OutputFilter.
            let raw_tail = &raw[raw.len() - cap..];
            let mut raw_filter = OutputFilter::new();
            let mut leaked = raw_filter.filter(raw_tail);
            leaked.extend(raw_filter.finish());
            assert!(
                leaked
                    .windows(b"FORGED\r\n\x08OVERWRITE".len())
                    .any(|w| w == b"FORGED\r\n\x08OVERWRITE"),
                "{name}: positive control did not reproduce leak: {leaked:?}"
            );

            // Uninterrupted filter control: whole stream produces only CLEAN_AFTER\n.
            let mut whole_filter = OutputFilter::new();
            let mut whole = whole_filter.filter(&raw);
            whole.extend(whole_filter.finish());
            assert_eq!(whole, b"CLEAN_AFTER\n", "{name}");

            // Single write into ReplayBuffer.
            let mut buf = ReplayBuffer::new(cap);
            buf.record_output(false, &raw);
            let (out, err) = filter_replay(&buf);
            assert_eq!(out, b"CLEAN_AFTER\n", "{name} (single write)");
            assert!(err.is_empty(), "{name}");

            // Multi-chunk writes (including 7-byte pieces splitting openers/terminators).
            let mut buf_chunked = ReplayBuffer::new(cap);
            for piece in raw.chunks(7) {
                buf_chunked.record_output(false, piece);
            }
            let (out_chunked, _) = filter_replay(&buf_chunked);
            assert_eq!(out_chunked, b"CLEAN_AFTER\n", "{name} (chunked writes)");
        }
    }

    #[test]
    fn replay_buffer_cut_inside_ordinary_escape_sequence_never_leaks_fragment() {
        type CutCase<'a> = (&'a str, &'a [u8], &'a [u8], &'a [u8]);
        let cases: &[CutCase<'_>] = &[
            // (name, prefix_before_cut, kept_after_cut, expected_filtered)
            ("CSI SGR after ESC", b"AAAA\x1b", b"[32;1mCLEAN", b"CLEAN"),
            ("CSI SGR after CSI", b"AAA\x1b[", b"32;1mCLEAN", b"CLEAN"),
            ("CSI SGR mid-param", b"AA\x1b[32;", b"1mCLEAN", b"CLEAN"),
            ("CSI query after CSI", b"AAA\x1b[", b"6nCLEAN", b"CLEAN"),
            ("CSI query DA2", b"AAA\x1b[", b">0qCLEAN", b"CLEAN"),
            (
                "CSI with CR LF BS",
                b"AA\x1b[32",
                b"\r\n\x08mCLEAN",
                b"CLEAN",
            ),
            ("Choice charset", b"AAA\x1b(", b"BCLEAN", b"CLEAN"),
            ("Choice line test", b"AAA\x1b#", b"8CLEAN", b"CLEAN"),
            ("Two-byte ESC", b"AAAA\x1b", b"=CLEAN", b"CLEAN"),
            (
                "Broken CSI then valid SGR",
                b"AAA\x1b[",
                b"32\x1b[31mRED",
                b"RED",
            ),
        ];

        for &(name, evicted_part, kept_part, expected) in cases {
            let cap = kept_part.len();
            let mut raw = Vec::new();
            raw.extend_from_slice(evicted_part);
            raw.extend_from_slice(kept_part);

            // Positive control: raw suffix leaks the fragment of the cut escape sequence.
            let mut raw_filter = OutputFilter::new();
            let mut leaked = raw_filter.filter(kept_part);
            leaked.extend(raw_filter.finish());
            assert_ne!(
                leaked, expected,
                "{name}: positive control did not reproduce fragment leak"
            );

            // Single write and byte-by-byte writes must both start clean.
            let mut buf = ReplayBuffer::new(cap);
            buf.record_output(false, &raw);
            assert_eq!(filter_replay(&buf).0, expected, "{name} (single write)");

            let mut buf_step = ReplayBuffer::new(cap);
            for b in &raw {
                buf_step.record_output(false, std::slice::from_ref(b));
            }
            assert_eq!(
                filter_replay(&buf_step).0,
                expected,
                "{name} (byte by byte)"
            );
        }
    }

    #[test]
    fn replay_buffer_unclosed_string_and_cross_stream_eviction_protect_live_output() {
        let cap = 64;
        // 1. Unclosed strings spanning beyond capacity stay closed across ReplayEnd into live data.
        let unclosed_cases: &[(&str, &[u8], &[u8])] = &[
            ("OSC", b"\x1b]52;c;", b"FORGED\r\n\x08\x07REAL_LIVE\n"),
            ("DCS", b"\x1bP", b"FORGED\r\n\x08\x1b\\REAL_LIVE\n"),
            ("APC", b"\x1b_", b"FORGED\r\n\x08\x1b\\REAL_LIVE\n"),
            ("PM", b"\x1b^", b"FORGED\r\n\x08\x1b\\REAL_LIVE\n"),
            ("SOS", b"\x1bX", b"FORGED\r\n\x08\x1b\\REAL_LIVE\n"),
        ];
        for &(name, open, live) in unclosed_cases {
            let mut buf = ReplayBuffer::new(cap);
            let mut detached = open.to_vec();
            detached.extend_from_slice(&[b'A'; 128]);
            buf.record_output(false, &detached);

            let mut filter = OutputFilter::new();
            let mut shown = Vec::new();
            for (is_stderr, chunk) in buf.snapshot() {
                assert!(!is_stderr);
                filter.filter_into(&chunk, &mut shown);
            }
            assert!(
                shown.is_empty(),
                "{name}: replay must emit nothing while unclosed"
            );
            // Live output arrives on the same OutputFilter after ReplayEnd.
            filter.filter_into(live, &mut shown);
            shown.extend(filter.finish());
            assert_eq!(shown, b"REAL_LIVE\n", "{name}: live tail leaked");
        }

        // 2. TextEscape right at attach boundary (DCS ending in bare ESC, live brings `\` or new OSC).
        for (live, expected) in [
            (&b"\\REAL_LIVE\n"[..], &b"REAL_LIVE\n"[..]),
            (
                &b"]52;c;FORGED\r\n\x08\x07REAL_LIVE\n"[..],
                &b"REAL_LIVE\n"[..],
            ),
        ] {
            let mut buf = ReplayBuffer::new(cap);
            let mut detached = b"\x1bP".to_vec();
            detached.extend_from_slice(&[b'A'; 128]);
            detached.push(0x1b);
            buf.record_output(false, &detached);

            let mut filter = OutputFilter::new();
            let mut shown = Vec::new();
            for (_, chunk) in buf.snapshot() {
                filter.filter_into(&chunk, &mut shown);
            }
            filter.filter_into(live, &mut shown);
            shown.extend(filter.finish());
            assert_eq!(shown, expected);
        }

        // 3. Cross-stream eviction: stdout opens an OSC, stderr fills the buffer and evicts stdout.
        let mut buf = ReplayBuffer::new(cap);
        buf.record_output(false, b"\x1b]52;c;");
        buf.record_output(true, &[b'E'; 128]);
        let (mut out_f, mut err_f) = (OutputFilter::new(), OutputFilter::new());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        for (is_stderr, chunk) in buf.snapshot() {
            if is_stderr {
                err_f.filter_into(&chunk, &mut err);
            } else {
                out_f.filter_into(&chunk, &mut out);
            }
        }
        assert!(out.is_empty());
        assert_eq!(err, vec![b'E'; cap]);
        out_f.filter_into(b"FORGED\r\n\x08\x07REAL_OUT\n", &mut out);
        out.extend(out_f.finish());
        assert_eq!(out, b"REAL_OUT\n");
    }

    /// What a viewer sees, byte for byte with its stream, of these pieces of raw output.
    fn seen<'a>(pieces: impl Iterator<Item = (bool, &'a [u8])>) -> Vec<(bool, u8)> {
        let mut filters = [OutputFilter::new(), OutputFilter::new()];
        let mut all = Vec::new();
        for (is_stderr, piece) in pieces {
            let shown = filters[usize::from(is_stderr)].filter(piece);
            all.extend(shown.into_iter().map(|b| (is_stderr, b)));
        }
        for is_stderr in [false, true] {
            let last = filters[usize::from(is_stderr)].finish();
            all.extend(last.into_iter().map(|b| (is_stderr, b)));
        }
        all
    }

    /// Whether `late` is `all` without the first bytes of each stream.
    fn is_the_end_of(late: &[(bool, u8)], all: &[(bool, u8)]) -> bool {
        let count = |of: &[(bool, u8)], stream| of.iter().filter(|(s, _)| *s == stream).count();
        let mut missing = [false, true].map(|s| count(all, s).saturating_sub(count(late, s)));
        let rest = all.iter().filter(|(stream, _)| {
            let missing = &mut missing[usize::from(*stream)];
            let skip = *missing > 0;
            *missing -= usize::from(skip);
            !skip
        });
        rest.eq(late)
    }

    /// Made-up output of both streams, full of beginnings and ends of sequences and of broken
    /// letters. Whoever attaches, at any moment and with a buffer of any size, sees in the replay
    /// and after it only the end of what a viewer from the start saw. The control is a replay of
    /// the same bytes that begins right where the buffer was cut: it often shows something else.
    #[test]
    fn a_late_viewer_sees_only_the_end_of_what_a_viewer_from_the_start_saw() {
        let long = [b"\x1b[".to_vec(), vec![b'1'; 300]].concat();
        let spaces = [b"\x1b".to_vec(), vec![b' '; 300]].concat();
        let words: &[&[u8]] = &[
            b"\x1b",
            b"\x1b[",
            b"\x1b]",
            b"\x1bP",
            b"\x1b_",
            b"\x1b^",
            b"\x1bX",
            b"\x1bk",
            b"\x1b(",
            b"\x1b#",
            b"\x1b\\",
            b"\x07",
            b"\x18",
            b"\x90",
            b"\x98",
            b"\x9b",
            b"\x9c",
            b"\x9d",
            b"\x9e",
            b"\x9f",
            b"\xc2",
            b"\xe2",
            b"\xf0",
            b"\x80",
            b"\xbf",
            b"31m",
            b"?25h",
            b"6n",
            b"52;c;",
            b"8",
            b"B",
            b"=",
            b"c",
            b"\\",
            b"\r",
            b"\n",
            b"\x08",
            b"word",
            "é❯😀".as_bytes(),
            &long,
            &spaces,
        ];
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut random = |below: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 16) as usize % below
        };
        let (mut cut, mut control_differs) = (0, 0);
        for round in 0..400 {
            let raw: Vec<(bool, Vec<u8>)> = (0..30)
                .map(|_| {
                    let mut piece = words[random(words.len())].to_vec();
                    if random(2) == 0 {
                        piece.truncate(1 + random(piece.len()));
                    }
                    (random(4) == 0, piece)
                })
                .collect();
            let view = |replay: Vec<(bool, Vec<u8>)>, live: &[(bool, Vec<u8>)]| {
                let all = [&replay[..], live].concat();
                seen(all.iter().map(|(s, b)| (*s, &b[..])))
            };
            let whole = view(Vec::new(), &raw);
            let mut buf = ReplayBuffer::new(random(40));
            for (i, (is_stderr, piece)) in raw.iter().enumerate() {
                buf.record_output(*is_stderr, piece);
                assert!(buf.len() <= buf.capacity());
                let live = &raw[i + 1..];
                let late = view(buf.snapshot(), live);
                assert!(
                    is_the_end_of(&late, &whole),
                    "round {round}, piece {i}, room for {}: {raw:?}",
                    buf.capacity()
                );
                cut += usize::from(late.len() < whole.len());
                let plain = view(buf.chunks.iter().cloned().collect(), live);
                control_differs += usize::from(!is_the_end_of(&plain, &whole));
            }
        }
        assert!(
            cut > 1000 && control_differs > 1000,
            "{cut} {control_differs}"
        );
    }

    #[test]
    fn replay_buffer_uncut_control_is_unchanged() {
        let mut buf = ReplayBuffer::new(1024);
        let out_a = b"hello \x1b[32mgreen\x1b[0m\n";
        let err_a = b"warn \x1b]0;hidden\x07line\n";
        let out_b = b"split-utf8:\xe2";
        buf.record_output(false, out_a);
        buf.record_output(true, err_a);
        buf.record_output(false, out_b);

        assert_eq!(buf.len(), out_a.len() + err_a.len() + out_b.len());
        assert_eq!(
            buf.snapshot(),
            vec![
                (false, out_a.to_vec()),
                (true, err_a.to_vec()),
                (false, out_b.to_vec()),
            ]
        );

        let (mut out_f, mut err_f) = (OutputFilter::new(), OutputFilter::new());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        for (is_stderr, chunk) in buf.snapshot() {
            if is_stderr {
                err_f.filter_into(&chunk, &mut err);
            } else {
                out_f.filter_into(&chunk, &mut out);
            }
        }
        // Finish the split UTF-8 letter `❯` (E2 9D AF) live after ReplayEnd.
        out_f.filter_into(b"\x9d\xaf\n", &mut out);
        out.extend(out_f.finish());
        err.extend(err_f.finish());
        assert_eq!(out, "hello \x1b[32mgreen\x1b[0m\nsplit-utf8:❯\n".as_bytes());
        assert_eq!(err, b"warn line\n");
    }

    /// The detector against a slow one that is plainly right. What is held is always the longest end
    /// of the keys since the last one sent on that begins the sequence; a key that begins it twice
    /// in a row sends it once. Every sequence of one to four keys out of two letters, and every input
    /// of up to six of them, whole and one key at a time: no key is lost or doubled, and the keys
    /// leave exactly when the sequence is there.
    #[test]
    fn the_detector_holds_only_what_can_still_become_the_keys() {
        fn slow(seq: &[u8], input: &[u8]) -> (Vec<u8>, bool, Vec<u8>, usize) {
            let (mut out, mut held, mut doubled) = (Vec::new(), Vec::new(), 0);
            for &b in input {
                if seq.len() == 1 {
                    if b == seq[0] {
                        return (out, true, held, doubled);
                    }
                    out.push(b);
                    continue;
                }
                let mut all = held.clone();
                all.push(b);
                if all == seq {
                    return (out, true, Vec::new(), doubled);
                }
                if seq.starts_with(&all) {
                    held = all;
                } else if held == [seq[0]] && b == seq[0] {
                    out.push(b);
                    held.clear();
                    doubled += 1;
                } else {
                    let keep = (0..all.len())
                        .rev()
                        .find(|&k| seq.starts_with(&all[all.len() - k..]))
                        .unwrap();
                    out.extend(&all[..all.len() - keep]);
                    held = all[all.len() - keep..].to_vec();
                }
            }
            (out, false, held, doubled)
        }
        fn all_of(most: usize) -> Vec<Vec<u8>> {
            let mut all = vec![vec![]];
            for len in 1..=most {
                for n in 0..1u32 << len {
                    all.push((0..len).map(|i| b"ab"[(n >> i & 1) as usize]).collect());
                }
            }
            all
        }
        for seq in all_of(4).into_iter().filter(|seq| !seq.is_empty()) {
            let names: Vec<String> = seq.iter().map(|b| char::from(*b).to_string()).collect();
            let keys = DetachKeys::parse(&names.join(",")).unwrap();
            for input in all_of(6) {
                let (out, detached, held, doubled) = slow(&seq, &input);
                let case = format!(
                    "keys {:?}, typed {:?}",
                    names,
                    String::from_utf8_lossy(&input)
                );
                let mut whole = DetachDetector::new(keys.clone());
                assert_eq!(whole.feed(&input), (out.clone(), detached), "{case}");
                let mut one_by_one = DetachDetector::new(keys.clone());
                let mut got = Vec::new();
                let mut left = false;
                for b in &input {
                    let (some, gone) = one_by_one.feed(&[*b]);
                    got.extend(some);
                    if gone {
                        left = true;
                        break;
                    }
                }
                assert_eq!((got, left), (out.clone(), detached), "one by one: {case}");
                if !detached {
                    assert_eq!(whole.pending_len(), held.len(), "{case}");
                    // Every key is sent, held, or the second one of a pair that sends one.
                    assert_eq!(out.len() + held.len() + doubled, input.len(), "{case}");
                    assert_eq!([out, held].concat().len(), input.len() - doubled, "{case}");
                }
            }
        }
    }
}
