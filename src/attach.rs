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
use std::time::{Duration, Instant};

use crate::printed;
use crate::run::{Dropped, Viewer, search_log, texts};
use crate::service::{forget_yard_service, run_cleanup_role, service_result};
use crate::supervisor::running;
use crate::terminal::{
    ChannelOutcome, ReplayTap, connect_launcher_channel_detachable, open_attach_session,
};
use crate::types::{
    EndReason, ProjectIdentity, REFUSAL_EXIT_CODE, Refusal, RefusalKind, RunEnd, RunId, RunMode,
    RunOutcome, SandyardPaths, SandyardResult, YardId, escape_control_chars,
};
use crate::unattended::logout_warning_for_detached;
use crate::yards::{find_existing_yard, identify_project, name_in_commands};

/// Maximum raw output retained by the supervisor for replay on `sandyard attach` (256 KiB, F83).
pub const REPLAY_CAPACITY: usize = 256 * 1024;

/// Maximum number of keys in a `--detach-keys` sequence.
const MAX_DETACH_KEYS: usize = 8;

/// Chunk size used inside [`ReplayBuffer`] so front eviction stays O(1) amortized.
const BUFFER_PIECE: usize = 4096;

/// Wait time for an ended run's transient systemd unit to settle when a run finishes while
/// attached. Matches `run.rs::END_TIME`.
const END_TIME: Duration = Duration::from_secs(35);

/// How long the log may take to explain why the supervisor let go of this terminal. If the run goes
/// on, the owner waits this long to hear so.
const LET_GO_TIME: Duration = Duration::from_secs(3);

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
/// output that follows with one fresh [`crate::terminal::OutputFilter`] per stream (F82). When
/// eviction cuts inside a multi-byte non-control UTF-8 character, its orphaned continuation bytes
/// (up to 3) are trimmed so a split character can never masquerade as an 8-bit C1 control (such as
/// `0x9D` or `0x9F`).
#[derive(Debug, Clone)]
pub struct ReplayBuffer {
    capacity: usize,
    total_bytes: usize,
    chunks: VecDeque<(bool, Vec<u8>)>,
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
    /// from the same stream up to `max_chunk_len` bytes.
    pub fn snapshot_chunked(&self, max_chunk_len: usize) -> Vec<(bool, Vec<u8>)> {
        let max_chunk_len = max_chunk_len.max(1);
        let mut out: Vec<(bool, Vec<u8>)> = Vec::new();
        for (is_stderr, data) in &self.chunks {
            for piece in data.chunks(max_chunk_len) {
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
        out
    }

    pub fn snapshot(&self) -> Vec<(bool, Vec<u8>)> {
        self.snapshot_chunked(64 * 1024)
    }

    fn evict_excess(&mut self) {
        let mut last_evicted: Option<(bool, u8)> = None;
        while self.total_bytes > self.capacity {
            let excess = self.total_bytes - self.capacity;
            let Some((is_stderr, front)) = self.chunks.front_mut() else {
                self.total_bytes = 0;
                return;
            };
            let stream = *is_stderr;
            if front.len() <= excess {
                if let Some(&last) = front.last() {
                    last_evicted = Some((stream, last));
                }
                self.total_bytes -= front.len();
                self.chunks.pop_front();
            } else {
                last_evicted = Some((stream, front[excess - 1]));
                front.drain(..excess);
                self.total_bytes -= excess;
            }
        }
        if let Some((stream, evicted)) = last_evicted {
            self.trim_split_utf8_front(stream, evicted);
        }
    }

    fn trim_split_utf8_front(&mut self, evicted_stream: bool, last_evicted: u8) {
        let first_byte = match self.chunks.front() {
            Some((stream, buf)) if *stream == evicted_stream => buf.first().copied(),
            _ => None,
        };
        let Some(first_byte) = first_byte else {
            return;
        };
        // Only trim orphaned UTF-8 continuation bytes when eviction cut inside a multi-byte
        // UTF-8 character. Keep `0x80..=0x9F` immediately after `0xC2` so OutputFilter still sees
        // and drops the entire UTF-8 C1 control sequence (for example U+009D OSC 52).
        let split_utf8 = matches!(last_evicted, 0x80..=0xBF | 0xC3..=0xF4)
            || (last_evicted == 0xC2 && (0xA0..=0xBF).contains(&first_byte));
        if !split_utf8 {
            return;
        }
        let mut dropped = 0;
        while dropped < 3 {
            let Some((stream, front)) = self.chunks.front_mut() else {
                break;
            };
            if *stream != evicted_stream {
                break;
            }
            let mut take = 0;
            while dropped + take < 3 && front.get(take).is_some_and(|b| (0x80..=0xBF).contains(b)) {
                take += 1;
            }
            if take == 0 {
                break;
            }
            front.drain(..take);
            self.total_bytes -= take;
            dropped += take;
            if front.is_empty() {
                self.chunks.pop_front();
            }
        }
    }
}

impl ReplayTap for ReplayBuffer {
    fn record_output(&mut self, is_stderr: bool, raw_bytes: &[u8]) {
        if raw_bytes.is_empty() || self.capacity == 0 {
            return;
        }
        if raw_bytes.len() >= self.capacity {
            self.chunks.clear();
            self.total_bytes = 0;
            let drop = raw_bytes.len() - self.capacity;
            let last_evicted = drop.checked_sub(1).map(|i| raw_bytes[i]);
            for piece in raw_bytes[drop..].chunks(BUFFER_PIECE) {
                self.chunks.push_back((is_stderr, piece.to_vec()));
                self.total_bytes += piece.len();
            }
            if let Some(evicted) = last_evicted {
                self.trim_split_utf8_front(is_stderr, evicted);
            }
            return;
        }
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
    if token.is_empty() {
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
                out.extend_from_slice(&seq[..self.matched]);
                self.matched = 0;
                if b == seq[0] {
                    self.matched = 1;
                } else {
                    out.push(b);
                }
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
    let keys = DetachKeys::parse_or_default(detach_keys)?;
    let project_dir = project.unwrap_or(Path::new("."));
    let project_id = identify_project(project_dir)?;
    let layout = find_existing_yard(paths, &project_id, None, yard)?;
    name_in_commands(paths, &project_id, &layout.yard_id);
    let run_id = running(&layout.yard_dir)?.ok_or_else(|| {
        Refusal::new(
            RefusalKind::YardStopped,
            format!("The yard {} is not running.", layout.yard_id),
        )
        .with_hint(format!(
            "Start a run first with `{}`.",
            printed::here("sandyard run ...")
        ))
    })?;

    let has_tty =
        io::stdin().is_terminal() && io::stdout().is_terminal() && io::stderr().is_terminal();
    let channel = open_attach_session(&paths.run_socket_path(&run_id), has_tty)?;
    match connect_launcher_channel_detachable(channel, &keys, || {})? {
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
            finish_attached(paths, &project_id, &layout.yard_id, &run_id, end)
        }
    }
}

fn finish_attached(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: &YardId,
    run_id: &RunId,
    mut end: RunEnd,
) -> SandyardResult<i32> {
    // Closing our own terminal while attached leaves the detached run alive.
    if end.reason == EndReason::TerminalClosed && end.log_path.is_none() {
        return Ok(REFUSAL_EXIT_CODE);
    }

    // If the socket broke without a final message from the supervisor, check whether the run is
    // still alive (for example if the supervisor let go of a stalled viewer) before touching the
    // service. A supervisor that let go at the end writes that and the end into the log a moment
    // later.
    let mut cut = None;
    if end.reason == EndReason::SupervisorError && end.log_path.is_none() {
        let log = paths.run_log_path(run_id);
        let found = search_log(&log, Viewer::Attached, LET_GO_TIME, || {
            service_result(run_id).is_ok()
        });
        if found.end.is_none()
            && service_result(run_id).is_err_and(|e| e.kind == RefusalKind::YardRunning)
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

    let unit_reason = wait_for_service_end(run_id);
    if end.log_path.is_none()
        && let Some(reason) =
            unit_reason.or_else(|| crate::service::logged_memory_death(paths, run_id))
    {
        end.reason = reason;
    }
    for done in [forget_yard_service(run_id), run_cleanup_role(run_id)] {
        if let Err(e) = done {
            tell(&texts::warning(&e.message));
        }
    }
    if let Some(cut) = &cut {
        tell(cut);
    }
    tell(&texts::end(
        run_id,
        RunMode::Interactive,
        &end,
        cut.is_some(),
    ));
    let nothing_to_show = matches!(
        end.reason,
        EndReason::StartRefused | EndReason::CommandNotStarted | EndReason::TerminalClosed
    );
    if !nothing_to_show {
        crate::run::short_report(paths, project, yard);
    }
    // A script that saw a 0 would take the shortened output for the whole one.
    if cut.is_some() {
        return Ok(REFUSAL_EXIT_CODE);
    }
    Ok(end
        .exit_code
        .unwrap_or_else(|| end.signal.map_or(REFUSAL_EXIT_CODE, |sig| 128 + sig)))
}

fn wait_for_service_end(run_id: &RunId) -> Option<EndReason> {
    let deadline = Instant::now() + END_TIME;
    loop {
        match service_result(run_id) {
            Err(e) if e.kind == RefusalKind::YardRunning && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(Some(res)) => return res.reason,
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::terminal::OutputFilter;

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
}
