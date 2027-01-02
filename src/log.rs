//! The log of each run, and `sandyard log`.
//!
//! One file for each run, outside the yard, with one JSON object on each line: the start, every
//! decision about a connection, and the end.
//!
//! **Equal decisions within one minute share one line.** The line is written at once, and its
//! numbers are then changed in place. So nothing waits in memory, and a killed supervisor loses
//! nothing that it had recorded. The numbers stand at the end of the line and always have the
//! same width, so a line never grows.
//!
//! **No text from a yard gets into the file as it was.** Every text goes through
//! [`escape_untrusted`] first. A line that holds anything else was not written by this module,
//! and [`read_run_log`] reports it and does not believe it.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{self, File, Permissions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::escape::escape_untrusted;
use crate::folders::{ensure_private_dir, open_checked_dir, open_checked_file, optional_anchor};
use crate::hints::{Moment, hint_for_owner, hint_for_shown};
use crate::nono::ROUTE_ENDED_RULE;
use crate::service::{ServiceResult, service_result};
use crate::types::{
    AllowedServer, CheckedDir, CheckedFile, ClosedReason, ConnectionDecision,
    DEFAULT_LOG_MAX_BYTES, DEFAULT_LOG_NAME_MAX_CHARS, EndReason, EventSource, LogEvent,
    MemoryCause, ModelOutcome, NonoAuditStatus, Refusal, RefusalKind, RunId, SandyardPaths,
    SandyardResult, Timestamp, YardId, count, duration, shown_bytes,
};
use crate::yards::{
    find_yard_to_look_at, identify_project, is_in_use, name_in_commands, wait_lock,
};

/// Equal decisions share a line for this long.
const WINDOW_MS: u64 = 60_000;
/// Only the last line may use this space, and those about the first reason and a yard that stays.
const ROOM_FOR_THE_END: u64 = 4096;
/// For texts that do not come from a program in the yard.
const OTHER_TEXT_MAX_CHARS: usize = 300;
/// A file of 16 MiB can have as many broken lines as bytes.
const MAX_PROBLEMS: usize = 100;
/// What [`escape_untrusted`] may add to a text that it has shortened.
const MARK_CHARS: usize = 40;
const PAGE: u64 = 4096;

fn internal(reason: impl Into<String>) -> Refusal {
    Refusal::new(RefusalKind::InternalError, reason)
}

fn failed(what: &str) -> impl Fn(io::Error) -> Refusal {
    move |e| internal(format!("Could not {what}: {e}."))
}

// ---------------------------------------------------------------------------
// Writing
// ---------------------------------------------------------------------------

/// Stateful writer for a single run's JSONL log file outside the yard. It holds the lock of the
/// file as long as it lives, so that nobody else writes into the log of a run that still works.
#[derive(Debug)]
pub struct LogWriter {
    file: File,
    pub path: PathBuf,
    pub bytes_written: u64,
    /// The newest line of each decision. There are never more than lines in the file.
    lines: HashMap<String, Line>,
    /// The first line says that the run is a test.
    is_test: bool,
}

/// An event with the mark of a test. An older Sandyard reads the event and passes over the mark.
#[derive(serde::Serialize)]
struct OfTest<'a> {
    #[serde(flatten)]
    event: &'a LogEvent,
    test: bool,
}

/// Whether this first line of a log is of a test. Such a run is never the newest one of its yard: the
/// agent's yard does not know it.
pub(crate) fn is_of_a_test(line: &[u8]) -> bool {
    #[derive(serde::Deserialize)]
    struct Mark {
        #[serde(default)]
        test: bool,
    }
    serde_json::from_slice::<Mark>(line).is_ok_and(|mark| mark.test)
}

/// A test has a folder of its own from before its start until after its end.
fn has_a_test_folder(paths: &SandyardPaths, run_id: &RunId) -> SandyardResult<bool> {
    match paths.test_dir(run_id).symlink_metadata() {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(failed("look for the folder of a test")(e)),
    }
}

/// The numbers of one line, and where they stand in the file.
#[derive(Debug)]
struct Line {
    host: String,
    port: u16,
    time_ms: u64,
    at: u64,
    numbers: Numbers,
    /// Set when `allow` or `deny` changes this server so later decisions start a new line below
    /// that change while an already-open connection's end (`count == 0`) still adds its bytes.
    after_change: bool,
}

/// Bytes sent, bytes received, and the count.
type Numbers = [u64; 3];

/// The end of the line of a connection. Its length is always the same.
fn tail([sent, received, count]: Numbers) -> String {
    format!("\"bytes_sent\":{sent:>20},\"bytes_received\":{received:>20},\"count\":{count:>20}}}\n")
}

/// Creates and opens the `0600` JSONL log file for `run_id`. A log that exists is never changed.
pub fn open_run_log(paths: &SandyardPaths, run_id: &RunId) -> SandyardResult<LogWriter> {
    let is_test = has_a_test_folder(paths, run_id)?;
    let dir = ensure_private_dir(&paths.logs_dir)?;
    let path = paths.run_log_path(run_id);
    let name = path.file_name().unwrap_or_default();
    let mut new = File::options();
    new.write(true).create_new(true).mode(0o600);
    let open = || {
        let file = new.open(dir.fd_path().join(name))?;
        // The umask can take rights away.
        file.set_permissions(Permissions::from_mode(0o600))?;
        Ok(file)
    };
    let file = open().map_err(failed("make the log of this run"))?;
    wait_lock(&file, "the log")?;
    Ok(LogWriter {
        file,
        path,
        bytes_written: 0,
        lines: HashMap::new(),
        is_test,
    })
}

/// Records an event: a new line, or a larger count in the line of an equal decision.
///
/// An event with the count 0 is the end of a connection that has its line already. Its bytes are
/// added there. Nobody knows which one of several open connections to a server it was, so the
/// newest line of that server gets them, and the sum is right in any case.
///
/// The error [`RefusalKind::LogLimitExceeded`] means that there was no place for this event. The
/// yard must end then. The last line still has its place.
pub fn record_event(writer: &mut LogWriter, mut event: LogEvent) -> SandyardResult<()> {
    // Count by the whole server name, even when only its beginning fits on
    // the line. Never keep an unbounded string from the yard in the index.
    let full_host = match &event {
        LogEvent::Connection { host, .. }
        | LogEvent::ServerAllowed { host, .. }
        | LogEvent::ServerDenied { host, .. }
            if (DEFAULT_LOG_NAME_MAX_CHARS + 1..=254).contains(&host.len())
                && crate::rules::validate_server_target(&format!("{host}:443")).is_ok() =>
        {
            Some(host.clone())
        }
        _ => None,
    };
    for (text, max) in texts(&mut event) {
        *text = escape_untrusted(text.as_bytes(), max);
    }
    let LogEvent::Connection {
        time,
        source,
        host,
        port,
        decision,
        rule,
        address,
        bytes_sent,
        bytes_received,
        count,
    } = &event
    else {
        if let LogEvent::ServerAllowed { host, port, .. }
        | LogEvent::ServerDenied { host, port, .. } = &event
        {
            let name = full_host.as_ref().unwrap_or(host);
            // A program can spell the name in capitals or with a dot at its end, as the rules allow.
            let same = |seen: &str| {
                let bare = |name: &str| name.strip_suffix('.').unwrap_or(name).to_owned();
                bare(seen).eq_ignore_ascii_case(&bare(name))
            };
            for line in writer.lines.values_mut() {
                if same(&line.host) && line.port == *port {
                    line.after_change = true;
                }
            }
        }
        return writer.append(&event).map(drop);
    };
    // Who decided, why, and to which address belongs to a decision. The end of an allowed
    // connection carries another word in the place of the rule.
    let rule = if *decision == ConnectionDecision::Allowed {
        ""
    } else {
        rule
    };
    let host = full_host.as_ref().unwrap_or(host);
    let key = format!("{source:?} {decision:?} {port} {address:?} {rule:?} {host}");
    let (time_ms, numbers) = (time.unix_ms(), [*bytes_sent, *bytes_received, *count]);
    if let Some(line) = writer.lines.get_mut(&key)
        && (*count == 0 || (!line.after_change && time_ms.abs_diff(line.time_ms) < WINDOW_MS))
    {
        for (sum, more) in line.numbers.iter_mut().zip(numbers) {
            *sum = sum.saturating_add(more);
        }
        let text = tail(line.numbers);
        let written = writer.file.write_all_at(text.as_bytes(), line.at);
        return written.map_err(failed("write the log"));
    }
    let (line_host, line_port) = (host.clone(), *port);
    let at = writer.append(&event)?;
    let line = Line {
        host: line_host,
        port: line_port,
        time_ms,
        at,
        numbers,
        after_change: false,
    };
    writer.lines.insert(key, line);
    Ok(())
}

/// Says why the yard was ended, when the last line will only say that the log is not complete. It has
/// its place also in a full log.
pub(crate) fn note_first_reason(
    writer: &mut LogWriter,
    reason: EndReason,
    memory_cause: Option<MemoryCause>,
) -> SandyardResult<()> {
    let line = json_line(&LogEvent::Problem {
        time: Timestamp::now(),
        message: format!(
            "The first reason for the end: {}.",
            end_reason_with_cause(&reason, memory_cause)
        ),
    })?;
    writer.write(&line, DEFAULT_LOG_MAX_BYTES)
}

/// Adds the last line to the log of a run whose supervisor could not write it any more. Returns
/// false if the log has its last line already.
///
/// It writes once or not at all. So a log changes only when its last line is complete afterwards.
pub fn finish_run_log(
    paths: &SandyardPaths,
    run_id: &RunId,
    reason: EndReason,
    exit_code: Option<i32>,
) -> SandyardResult<bool> {
    finish_run_log_with_cause(paths, run_id, reason, None, None, exit_code)
}

/// Same as [`finish_run_log`], carrying `memory_cause` when `reason` is
/// [`EndReason::MemoryLimitExceeded`], and `memory_unwritten` when that cause is the yard's own limit.
pub(crate) fn finish_run_log_with_cause(
    paths: &SandyardPaths,
    run_id: &RunId,
    reason: EndReason,
    memory_cause: Option<MemoryCause>,
    memory_unwritten: Option<u64>,
    exit_code: Option<i32>,
) -> SandyardResult<bool> {
    let (mut writer, mut bytes) = open_again(paths, run_id)?;
    let ended = |events: &[LogEvent]| end_of(events).is_some();
    let mut events = read_events(&bytes).events;
    let mut missing = String::new();
    if !ended(&events) && !bytes.is_empty() && !bytes.ends_with(b"\n") {
        // The kill came in the middle of a line. The reader reports that one, and the last line
        // stands alone. Only if nothing but the end of the line was missing, the line counts.
        missing.push('\n');
        bytes.push(b'\n');
        events = read_events(&bytes).events;
    }
    has_start(&events, run_id)?;
    if !ended(&events) {
        let detail = "The supervisor of the yard was killed.".to_owned();
        let memory_cause = (reason == EndReason::MemoryLimitExceeded)
            .then_some(memory_cause)
            .flatten();
        let memory_unwritten =
            memory_unwritten.filter(|_| memory_cause == Some(MemoryCause::OwnLimit));
        missing += &json_line(&LogEvent::End {
            time: Timestamp::now(),
            reason,
            memory_cause,
            memory_unwritten,
            exit_code,
            nono_audit: NonoAuditStatus::Unavailable { detail },
        })?;
    }
    if missing.is_empty() {
        return Ok(false);
    }
    writer.write(&missing, DEFAULT_LOG_MAX_BYTES)?;
    Ok(true)
}

/// Says after the end of a run why its yard stays, in one line and only once. Returns false if the
/// log says it already. Without this line the yard stays all the same.
pub(crate) fn note_retained(
    paths: &SandyardPaths,
    run_id: &RunId,
    detail: &str,
) -> SandyardResult<bool> {
    let (mut writer, bytes) = open_again(paths, run_id)?;
    let log = read_events(&bytes);
    has_start(&log.events, run_id)?;
    let reason = end_of(&log.events).ok_or_else(|| internal("The log has no last line."))?;
    if matches!(log.events.last(), Some(LogEvent::Retained { .. })) {
        return Ok(false);
    }
    // The reader believes this line only directly below the last one.
    let last = bytes.split_inclusive(|b| *b == b'\n').next_back();
    let last = last.filter(|line| line.ends_with(b"\n")).and_then(believed);
    if !matches!(last, Some(LogEvent::End { .. })) {
        return Err(internal("Something stands after the last line of the log."));
    }
    let line = json_line(&LogEvent::Retained {
        time: Timestamp::now(),
        detail: escape_untrusted(detail.as_bytes(), OTHER_TEXT_MAX_CHARS),
        reason,
    })?;
    writer.write(&line, DEFAULT_LOG_MAX_BYTES)?;
    Ok(true)
}

/// The log of a run that has ended, and everything in it. Two commands may have found the same dead
/// run, and a run that still works has its writer, so this waits for the lock.
fn open_again(paths: &SandyardPaths, run_id: &RunId) -> SandyardResult<(LogWriter, Vec<u8>)> {
    let path = paths.run_log_path(run_id);
    let checked = open_log(&path)?;
    let mut file = File::options();
    let file = file.read(true).write(true).open(checked.fd_path());
    let file = file.map_err(failed("open the log"))?;
    wait_lock(&file, "the log")?;
    let mut bytes = Vec::new();
    (&file)
        .take(DEFAULT_LOG_MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(failed("read the log"))?;
    let bytes_written = bytes.len() as u64;
    if bytes_written > DEFAULT_LOG_MAX_BYTES {
        return Err(internal("The file is larger than any log."));
    }
    let writer = LogWriter {
        file,
        path,
        bytes_written,
        lines: HashMap::new(),
        is_test: false,
    };
    Ok((writer, bytes))
}

fn has_start(events: &[LogEvent], run_id: &RunId) -> SandyardResult<()> {
    match events.first() {
        Some(LogEvent::Start { run_id: id, .. }) if id == run_id => Ok(()),
        _ => Err(internal("The log of this run has no first line.")),
    }
}

/// How the run has ended, if the log says it. Only the line about a yard that stays can follow.
pub(crate) fn end_of(events: &[LogEvent]) -> Option<EndReason> {
    end_with_cause_of(events).map(|(reason, _)| reason)
}

/// How the run has ended and, for a memory end, why.
pub(crate) fn end_with_cause_of(events: &[LogEvent]) -> Option<(EndReason, Option<MemoryCause>)> {
    events.iter().rev().take(2).find_map(|event| match event {
        LogEvent::End {
            reason,
            memory_cause,
            ..
        } => Some((*reason, *memory_cause)),
        _ => None,
    })
}

/// How much file data of the yard was not on the disk yet at its end, if the last line of this log
/// says so. See [`LogEvent::End`].
pub(crate) fn unwritten_in(log: &Path) -> Option<u64> {
    let log = read_run_log(log).ok()?;
    log.events
        .iter()
        .rev()
        .take(2)
        .find_map(|event| match event {
            LogEvent::End {
                memory_unwritten, ..
            } => *memory_unwritten,
            _ => None,
        })
}

fn json_line(event: &impl serde::Serialize) -> SandyardResult<String> {
    let line = serde_json::to_string(event);
    let line = line.map_err(|_| internal("An event cannot be written into the log."))?;
    Ok(line + "\n")
}

impl LogWriter {
    /// Returns the place of the numbers in the new line.
    fn append(&mut self, event: &LogEvent) -> SandyardResult<u64> {
        let mut line = match event {
            LogEvent::Start { .. } if self.is_test => json_line(&OfTest { event, test: true })?,
            _ => json_line(event)?,
        };
        let mut limit = DEFAULT_LOG_MAX_BYTES - ROOM_FOR_THE_END;
        let mut at = 0;
        match event {
            LogEvent::Connection {
                bytes_sent,
                bytes_received,
                count,
                ..
            } => {
                let tail = tail([*bytes_sent, *bytes_received, *count]);
                // A quotation mark in a text has a backslash, so only the field itself matches.
                line.truncate(line.rfind("\"bytes_sent\":").unwrap_or(line.len()));
                at = self.bytes_written + line.len() as u64;
                // A kill can stop a write between two pages. So the numbers never lie on two,
                // and no reader ever finds half of an old and half of a new number.
                let left = PAGE - at % PAGE;
                if left < tail.len() as u64 {
                    line.extend((0..left).map(|_| ' '));
                    at += left;
                }
                line += &tail;
            }
            LogEvent::Start { .. }
            | LogEvent::Problem { .. }
            | LogEvent::ServerAllowed { .. }
            | LogEvent::ServerDenied { .. }
            | LogEvent::KeyUsed { .. }
            | LogEvent::KeyOutcomeUnknown { .. }
            | LogEvent::ModelUsed { .. }
            | LogEvent::ModelOff { .. }
            | LogEvent::Push { .. }
            | LogEvent::PullRequest { .. }
            | LogEvent::Access { .. }
            | LogEvent::Sync { .. }
            | LogEvent::Published { .. }
            | LogEvent::Unpublished { .. }
            | LogEvent::Exec { .. }
            | LogEvent::Attached { .. }
            | LogEvent::Detached { .. } => (),
            LogEvent::End { .. } => limit = DEFAULT_LOG_MAX_BYTES,
            // Its place is after the last line, see [`note_retained`].
            LogEvent::Retained { .. } => {
                return Err(internal("The run has not ended yet."));
            }
            // Nobody sends this event, because nothing reliable knows of blocked files. A path
            // must not get into the log by accident.
            LogEvent::FileBlock { .. } => {
                return Err(internal("The log has no place for files and paths."));
            }
        }
        self.write(&line, limit)?;
        Ok(at)
    }

    /// Writes all of the text or nothing.
    fn write(&mut self, text: &str, limit: u64) -> SandyardResult<()> {
        if self.bytes_written + text.len() as u64 > limit {
            return Err(Refusal::new(
                RefusalKind::LogLimitExceeded,
                format!(
                    "The log of this run has reached its limit of {} MiB, so later connections \
                     are missing in it.",
                    DEFAULT_LOG_MAX_BYTES >> 20
                ),
            ));
        }
        let written = self.file.write_all_at(text.as_bytes(), self.bytes_written);
        if let Err(e) = written {
            // Half a line must not stand before the last one.
            let _ = self.file.set_len(self.bytes_written);
            return Err(failed("write the log")(e));
        }
        self.bytes_written += text.len() as u64;
        Ok(())
    }
}

/// Every free text of an event, and how long it may be. The other fields can only hold numbers
/// and words that Sandyard knows.
fn texts(event: &mut LogEvent) -> Vec<(&mut String, usize)> {
    let other = |text| (text, OTHER_TEXT_MAX_CHARS);
    match event {
        LogEvent::Start {
            version,
            allowed_servers,
            rules_checksum,
            ..
        } => {
            let servers = allowed_servers.iter_mut().map(|s| &mut s.host);
            servers
                .chain([version, rules_checksum])
                .map(other)
                .collect()
        }
        LogEvent::Connection { host, rule, .. } => {
            let max = DEFAULT_LOG_NAME_MAX_CHARS;
            vec![(host, max), (rule, max)]
        }
        LogEvent::FileBlock { path, .. } => vec![other(path)],
        LogEvent::Problem { message, .. } => vec![other(message)],
        LogEvent::ServerAllowed { host, .. } | LogEvent::ServerDenied { host, .. } => {
            vec![(host, DEFAULT_LOG_NAME_MAX_CHARS)]
        }
        LogEvent::KeyUsed {
            key,
            host,
            path,
            reason,
            ..
        } => {
            let mut items = vec![other(key), (host, DEFAULT_LOG_NAME_MAX_CHARS), other(path)];
            items.extend(reason.iter_mut().map(other));
            items
        }
        LogEvent::KeyOutcomeUnknown {
            key,
            host,
            path,
            reason,
            ..
        } => vec![
            other(key),
            (host, DEFAULT_LOG_NAME_MAX_CHARS),
            other(path),
            other(reason),
        ],
        LogEvent::ModelUsed {
            server,
            path,
            reason,
            place,
            ..
        } => {
            let mut items = vec![other(server), other(path)];
            items.extend(reason.iter_mut().chain(place).map(other));
            items
        }
        LogEvent::ModelOff { server, .. } => vec![other(server)],
        // The commits, the reference and the reason come from the yard, so every one of them is a
        // text like any other.
        LogEvent::Push {
            repository,
            reference,
            old_commit,
            new_commit,
            reason,
            ..
        } => [repository, reference, old_commit, new_commit]
            .into_iter()
            .chain(reason.iter_mut())
            .map(other)
            .collect(),
        LogEvent::PullRequest {
            repository,
            branch,
            reason,
            ..
        } => [repository, branch]
            .into_iter()
            .chain(reason.iter_mut())
            .map(other)
            .collect(),
        LogEvent::Access {
            variables,
            routes,
            settings,
            ..
        } => variables
            .iter_mut()
            .chain(routes)
            .chain(settings.iter_mut())
            .map(other)
            .collect(),
        LogEvent::Retained { detail, .. } => vec![other(detail)],
        LogEvent::Sync { .. }
        | LogEvent::Published { .. }
        | LogEvent::Unpublished { .. }
        | LogEvent::Exec { .. }
        | LogEvent::Attached { .. }
        | LogEvent::Detached { .. } => Vec::new(),
        LogEvent::End { nono_audit, .. } => match nono_audit {
            NonoAuditStatus::Intact => Vec::new(),
            NonoAuditStatus::Tampered { detail }
            | NonoAuditStatus::Truncated { detail }
            | NonoAuditStatus::Unavailable { detail } => vec![other(detail)],
        },
    }
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

/// What a log file holds.
#[derive(Debug)]
pub struct RunLog {
    /// Only whole lines that this module can have written.
    pub events: Vec<LogEvent>,
    /// What was found instead of a line, in words for the owner. They never quote the file. After
    /// the first hundred, the last one only says how many more there are.
    pub problems: Vec<String>,
}

/// Reads all events of a log, also one that an older or a broken run left. It never fails because
/// of what the file holds: see [`RunLog::problems`].
pub fn read_run_log(log_path: &Path) -> SandyardResult<RunLog> {
    Ok(read_events(&read_start(
        log_path,
        DEFAULT_LOG_MAX_BYTES + 1,
    )?))
}

fn read_events(bytes: &[u8]) -> RunLog {
    let mut log = RunLog {
        events: Vec::new(),
        problems: Vec::new(),
    };
    if bytes.len() as u64 > DEFAULT_LOG_MAX_BYTES {
        let problem = "The file is larger than any log, so only its beginning was read.";
        log.problems.push(problem.to_owned());
    }
    let (mut ended, mut more) = (None, 0_u64);
    for (number, line) in (1..).zip(bytes.split_inclusive(|b| *b == b'\n')) {
        let problem = if !line.ends_with(b"\n") {
            "has no end, so it was not finished"
        } else if let Some((end, reason)) = ended {
            // Only whoever waits for the end can know whether a yard stays.
            match believed(line) {
                Some(event @ LogEvent::Retained { reason: again, .. })
                    if number == end + 1 && again == reason =>
                {
                    log.events.push(event);
                    continue;
                }
                _ => "stands after the end of the run, so it does not belong here",
            }
        } else {
            match believed(line) {
                // The first line, and no other, is the start.
                Some(event)
                    if matches!(event, LogEvent::Start { .. }) == (number == 1)
                        && !matches!(event, LogEvent::Retained { .. }) =>
                {
                    if let LogEvent::End { reason, .. } = event {
                        ended = Some((number, reason));
                    }
                    log.events.push(event);
                    continue;
                }
                Some(_) => "stands in the wrong place",
                None => "is damaged",
            }
        };
        if log.problems.len() < MAX_PROBLEMS {
            log.problems
                .push(format!("Line {number} {problem}. It is ignored."));
        } else {
            more += 1;
        }
    }
    if more > 0 {
        log.problems.push(more_ignored(more));
    }
    if bytes.is_empty() {
        log.problems.push("The file is empty.".to_owned());
    }
    log
}

fn open_log(path: &Path) -> SandyardResult<CheckedFile> {
    let (dir, name) = (path.parent(), path.file_name());
    let (Some(dir), Some(name)) = (dir, name) else {
        return Err(internal("This is no path of a log."));
    };
    open_checked_file(dir, name.as_ref(), true)
}

fn read_start(path: &Path, limit: u64) -> SandyardResult<Vec<u8>> {
    let file = open_log(path)?;
    let mut bytes = Vec::new();
    File::open(file.fd_path())
        .and_then(|file| file.take(limit).read_to_end(&mut bytes))
        .map_err(failed("read the log"))?;
    Ok(bytes)
}

/// The event of a line, if this module can have written it.
pub(crate) fn believed(line: &[u8]) -> Option<LogEvent> {
    let mut event = serde_json::from_slice(line).ok()?;
    if matches!(event, LogEvent::FileBlock { .. }) {
        return None;
    }
    if let LogEvent::Start {
        version,
        allowed_servers,
        limits,
        shared_cpu_quota_percent,
        ..
    } = &event
        && (version.is_empty()
            || allowed_servers.iter().any(|s| s.host.is_empty())
            || limits.cpu_quota_percent > crate::rules::MAX_CPU_QUOTA_PERCENT
            || shared_cpu_quota_percent.is_some_and(|q| q > crate::rules::MAX_CPU_QUOTA_PERCENT))
    {
        return None;
    }
    if matches!(
        event,
        LogEvent::End {
            reason,
            memory_cause: Some(_),
            ..
        } if reason != EndReason::MemoryLimitExceeded
    ) || matches!(
        event,
        LogEvent::End {
            memory_cause,
            memory_unwritten: Some(_),
            ..
        } if memory_cause != Some(MemoryCause::OwnLimit)
    ) {
        return None;
    }
    // A backslash and a quotation mark are what escaping itself has added.
    let escaped = |(text, max): (&mut String, usize)| {
        let rest = text.replace(['\\', '"'], "");
        text.chars().count() <= max + MARK_CHARS
            && escape_untrusted(rest.as_bytes(), usize::MAX) == rest
    };
    texts(&mut event).into_iter().all(escaped).then_some(event)
}

// ---------------------------------------------------------------------------
// `sandyard log`
// ---------------------------------------------------------------------------

/// Implements the `sandyard log` CLI command: the log of one run, or of the newest run of a yard.
pub fn run_log_command(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
    run_id: Option<&RunId>,
) -> SandyardResult<()> {
    let (log, strange) = summary(paths, project, yard, run_id)?;
    let mut text = match ended_without_a_last_line(paths, &log, run_id, service_result) {
        Some(log) => show_as(&log, true),
        None => show(&log),
    };
    if text.contains("  blocked  ")
        && let Some(line) = withheld_line()
    {
        text += &line;
    }
    if strange > 0 {
        text += &unbelieved_files(strange);
    }
    let mut out = io::stdout().lock();
    crate::printed::output(
        out.write_all(text.as_bytes()).and_then(|()| out.flush()),
        "the log",
    )
}

/// The log again, when it has no last line and its run has ended. No answer means that the run may go
/// on. A command that has the yard now, also a later run, counts as such a run.
fn ended_without_a_last_line(
    paths: &SandyardPaths,
    log: &RunLog,
    asked: Option<&RunId>,
    service: impl FnOnce(&RunId) -> SandyardResult<Option<ServiceResult>>,
) -> Option<RunLog> {
    if end_of(&log.events).is_some() {
        return None;
    }
    let Some(LogEvent::Start { run_id, yard, .. }) = log.events.first() else {
        return None;
    };
    if asked.is_some_and(|asked| asked != run_id) {
        return None;
    }
    // A run has had its yard since before its first line. The first one has it under this name until
    // the copy is complete, so in this order nothing is missed.
    let real = crate::yards::resolved(paths).ok()?;
    let first = real.yards_dir.join(format!(".tmp-{yard}"));
    for dir in [first, real.yard_dir(yard)] {
        if !matches!(is_in_use(&dir), Ok(false)) {
            return None;
        }
    }
    // After a killed supervisor, its service still writes the last line. When systemd does not
    // answer, nobody knows whether it does.
    if service(run_id).is_err() {
        return None;
    }
    // Whoever has written the end meanwhile did it before the yard was free.
    let log = read_run_log(&paths.run_log_path(run_id)).ok()?;
    end_of(&log.events).is_none().then_some(log)
}

pub(crate) fn summary(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
    run_id: Option<&RunId>,
) -> SandyardResult<(RunLog, usize)> {
    // A link that leads nowhere is no missing folder, whichever log is asked for.
    optional_anchor(&paths.logs_dir)?;
    let (path, strange) = match (run_id, yard) {
        (Some(run_id), _) => (paths.run_log_path(run_id), 0),
        (None, Some(yard)) => newest_log(paths, yard)?,
        (None, None) => {
            let project = identify_project(project.unwrap_or(Path::new(".")))?;
            newest_log(paths, &find_yard_to_look_at(paths, &project, None)?.yard_id)?
        }
    };
    if path.symlink_metadata().is_err() {
        return Err(missing_log(run_id));
    }
    let log = read_run_log(&path)?;
    // Only a start line of this very file proves whose run it is: a copy of another log names another run.
    let start = log.events.first().and_then(|event| match event {
        LogEvent::Start { yard, run_id, .. } if paths.run_log_path(run_id) == path => {
            Some((yard, run_id))
        }
        _ => None,
    });
    match start {
        Some((yard, run)) => name_the_yard(paths, project, yard, run)?,
        None => crate::printed::withhold(Some(NO_START)),
    }
    Ok((log, strange))
}

/// Why a log without its first line names no command for its yard.
pub(crate) const NO_START: &str = "the log does not say whose run it was";
/// Why `log --follow` names no command for a yard that has changed since its first check.
pub(crate) const OTHER_PROJECT: &str = "its yard belongs to another project now";

/// The commands that a log prints, such as `sandyard allow`, are for the yard of the log, and it
/// names them only when the project of that yard can be proven: the yard records this run as its
/// latest one, and its repository is still in its folder. So the log of an older run of the yard has
/// none. Outside that project they name it. A `--project` of
/// another project is refused, as by the other commands of a yard. Without proof the log stays
/// readable and names no such command, because it could change another project; see
/// [`withheld_line`].
pub(crate) fn name_the_yard(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: &YardId,
    run: &RunId,
) -> SandyardResult<()> {
    let (own, root) = match crate::yards::proven_project(paths, yard, run) {
        Ok(proven) => proven,
        Err(why) => {
            crate::printed::withhold(Some(why));
            return Ok(());
        }
    };
    crate::printed::withhold(None);
    let same = |there: &crate::types::ProjectIdentity| {
        there.project_id == own.project_id && there.grant_id == own.grant_id
    };
    match project.map(identify_project) {
        Some(Ok(given)) if same(&given) => name_in_commands(paths, &given, yard),
        // Moving to the folder would not help: the owner has named another one.
        Some(_) => {
            let folder = crate::escape::shell_name(root.as_os_str().as_encoded_bytes());
            let given = crate::escape::shell_name(project.unwrap().as_os_str().as_encoded_bytes());
            return Err(Refusal::new(
                RefusalKind::UnsafeFolder,
                format!(
                    "The yard {yard} belongs to the project in {folder}, and `--project {given}` names another one."
                ),
            )
            .with_hint(format!(
                "Leave out `--project`, or give `--project {folder}`."
            )));
        }
        None => {
            if !identify_project(Path::new(".")).is_ok_and(|here| same(&here)) {
                crate::printed::set_project(Some(&root));
            }
            name_in_commands(paths, &own, yard);
        }
    }
    Ok(())
}

/// What a log says in the place of the commands that it withholds.
pub(crate) fn withheld_line() -> Option<String> {
    crate::printed::withheld().map(|why| {
        format!(
            "No command to allow a blocked server is shown, because {why}. Such a command could change another project.\n"
        )
    })
}

fn more_ignored(more: u64) -> String {
    let noun = count(more, "line", "lines");
    let noun = noun
        .split_once(' ')
        .map(|(_, word)| word)
        .unwrap_or("lines");
    let verb = if more == 1 { "is" } else { "are" };
    format!("{more} more {noun} {verb} ignored as well.")
}

fn unbelieved_files(strange: usize) -> String {
    let (says, belongs) = match strange {
        1 => ("does not say", "it belongs"),
        _ => ("do not say", "they belong"),
    };
    format!(
        "Not believed: {} in the folder of the logs {says} whose run {belongs} to. \
         To see one: sandyard log --run NAME\n",
        count(strange as u64, "file", "files")
    )
}

/// The code of the refusal when there is no log to show.
pub(crate) const NO_LOG: &str = "no-log";

fn no_log(reason: &str) -> Refusal {
    Refusal::with_code(RefusalKind::InternalError, NO_LOG, reason)
}

fn missing_log(run_id: Option<&RunId>) -> Refusal {
    match run_id {
        Some(run_id) => no_log(&format!("There is no log of run {run_id}.")).with_hint(
            "Check the name in the start message. A stopped yard keeps its runs in the folder of the logs; `sandyard ls` shows a run name only while that yard runs. Without `--run`, `sandyard log` shows the last run of the yard.",
        ),
        None => no_log("There is no log of this run.")
            .with_hint("Without `--run`, `sandyard log` shows the last run of the yard."),
    }
}

/// At most this many task output files (`<RunId>.output`) stay in the logs folder. First value.
pub(crate) const MAX_TASK_OUTPUT_FILES: usize = 20;

/// Path of a task's captured agent output file, beside its JSONL log.
pub(crate) fn run_output_path(paths: &SandyardPaths, run_id: &RunId) -> PathBuf {
    paths.logs_dir.join(format!("{}.output", run_id.as_str()))
}

/// Matches the exact run ID format generated by Sandyard: `YYYYMMDDTHHMMSS-mmm-xxxxxxxx`
/// (UTC timestamp without separators, millisecond suffix, and 8 lowercase hex digits).
pub(crate) fn is_generated_run_id(id: &str) -> bool {
    let b = id.as_bytes();
    b.len() == 28
        && b[0..8].iter().all(u8::is_ascii_digit)
        && b[8] == b'T'
        && b[9..15].iter().all(u8::is_ascii_digit)
        && b[15] == b'-'
        && b[16..19].iter().all(u8::is_ascii_digit)
        && b[19] == b'-'
        && b[20..28]
            .iter()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
}

/// Returns the run ID if `name` inside `dir` is a regular file named `<RunId>.output` where
/// `<RunId>` has Sandyard's generated run-ID format AND a matching verified `<RunId>.jsonl` log
/// lies beside it in `dir`. Unrelated files, symlinks, directories, and `.output` files without
/// a matching run log return `None` so callers never remove them and `newest_log` still treats
/// them as unknown ("strange") entries.
pub(crate) fn task_output_run_id(dir: &CheckedDir, name: &OsStr) -> Option<RunId> {
    let text = name.to_str()?;
    let stem = text.strip_suffix(".output")?;
    if !is_generated_run_id(stem) {
        return None;
    }
    let run_id = RunId::new(stem).ok()?;
    let meta = fs::symlink_metadata(dir.fd_path().join(name)).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let log_path = dir.fd_path().join(format!("{stem}.jsonl"));
    let log_meta = fs::symlink_metadata(&log_path).ok()?;
    if !log_meta.file_type().is_file() {
        return None;
    }
    let mut first = Vec::new();
    File::open(&log_path)
        .and_then(|file| file.take(1 << 20).read_to_end(&mut first))
        .ok()?;
    let end = first.iter().position(|b| *b == b'\n')?;
    match believed(&first[..end]) {
        Some(LogEvent::Start { run_id: owner, .. }) if owner == run_id => Some(run_id),
        _ => None,
    }
}

/// Creates the task's output file (`0600`) before pruning under the same
/// directory lock. If there is no free inode, keep every older output. If
/// the lock is busy, the task can still write its file without pruning.
pub(crate) fn open_task_output_file(
    paths: &SandyardPaths,
    run_id: &RunId,
    warn: &mut impl Write,
) -> Option<File> {
    open_task_output_file_with(
        paths,
        run_id,
        MAX_TASK_OUTPUT_FILES,
        |id| is_run_active(paths, id),
        warn,
    )
}

const TASK_OUTPUT_LOCK_WAIT: std::time::Duration = std::time::Duration::from_millis(500);
const TASK_OUTPUT_LOCK_POLL: std::time::Duration = std::time::Duration::from_millis(10);

fn try_lock_bounded(file: &File, max_wait: std::time::Duration) -> bool {
    let deadline = std::time::Instant::now() + max_wait;
    loop {
        match file.try_lock() {
            Ok(()) => return true,
            Err(std::fs::TryLockError::WouldBlock) => {
                if std::time::Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(TASK_OUTPUT_LOCK_POLL);
            }
            Err(_) => return false,
        }
    }
}

fn open_task_output_file_with(
    paths: &SandyardPaths,
    run_id: &RunId,
    max_files: usize,
    is_active: impl Fn(&RunId) -> bool,
    warn: &mut impl Write,
) -> Option<File> {
    let dir = ensure_private_dir(&paths.logs_dir).ok()?;
    // `CheckedDir` is opened with `O_PATH`; re-open via `/proc/self/fd/N` to get a flockable fd.
    let dir_lock = File::open(dir.fd_path()).ok()?;
    let locked = try_lock_bounded(&dir_lock, TASK_OUTPUT_LOCK_WAIT);
    if !locked {
        let _ = writeln!(
            warn,
            "sandyard: warning: could not remove an old task output file."
        );
    }
    let path = run_output_path(paths, run_id);
    let name = path.file_name()?;
    let mut opts = File::options();
    opts.write(true).create_new(true).mode(0o600);
    let opened = opts.open(dir.fd_path().join(name)).and_then(|file| {
        file.set_permissions(Permissions::from_mode(0o600))?;
        Ok(file)
    });
    if locked && opened.is_ok() {
        // `ls --waiting` names the output of the last run of each copy, so it stays. There are only as
        // many of those as copies, and the file times would not say which one is new after the clock of
        // the computer has gone back.
        // When a note is missing or cannot be read, nobody knows which output is named, and nothing goes
        // this time.
        match crate::ls::last_runs_of_copies(paths) {
            Ok(named) => {
                let kept = |run: &RunId| is_active(run) || named.contains(run);
                prune_task_outputs_in_dir(&dir, run_id, max_files, kept, warn);
            }
            // What could not be read stays out of this line, see [`SKIPPED_CLEANUP`].
            Err(_) => {
                let _ = writeln!(warn, "{SKIPPED_CLEANUP}");
            }
        }
    }
    drop(dir_lock);
    opened.ok()
}

fn is_run_active(paths: &SandyardPaths, run_id: &RunId) -> bool {
    // Fail closed: if checking any live marker or lock returns an unexpected error (anything other
    // than `NotFound`), preserve the file rather than risking deletion of an active run's output.
    for marker in [
        paths.run_socket_path(run_id),
        paths.run_spec_path(run_id),
        paths.run_alone_path(run_id),
    ] {
        match marker.symlink_metadata() {
            Ok(_) => return true,
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => return true,
        }
    }
    let log_name = format!("{}.jsonl", run_id.as_str());
    match open_checked_file(&paths.logs_dir, Path::new(&log_name), true) {
        Ok(file) => match File::open(file.fd_path()) {
            Ok(opened) => match opened.try_lock_shared() {
                Ok(()) => {}
                Err(_) => return true,
            },
            Err(_) => return true,
        },
        Err(_) => return true,
    }
    matches!(
        service_result(run_id),
        Err(ref refusal) if refusal.kind == RefusalKind::YardRunning
    )
}

#[cfg(test)]
fn prune_task_outputs_with(
    paths: &SandyardPaths,
    keep_run: &RunId,
    max_files: usize,
    is_active: impl Fn(&RunId) -> bool,
    warn: &mut impl Write,
) {
    let Ok(dir) = ensure_private_dir(&paths.logs_dir) else {
        let _ = writeln!(
            warn,
            "sandyard: warning: could not remove an old task output file."
        );
        return;
    };
    let Ok(dir_lock) = File::open(dir.fd_path()) else {
        return;
    };
    let _ = dir_lock.lock();
    prune_task_outputs_in_dir(&dir, keep_run, max_files, is_active, warn);
    drop(dir_lock);
}

/// The one line when the old outputs were left, because a yard or the note of a copy could not be read, or
/// a copy is without its note. It names nothing of that yard: a task or a test can belong to another
/// project.
pub(crate) const SKIPPED_CLEANUP: &str = "sandyard: warning: Sandyard could not check all yards, so it kept old outputs. Check `sandyard ls` for details.";

fn prune_task_outputs_in_dir(
    dir: &CheckedDir,
    keep_run: &RunId,
    max_files: usize,
    is_active: impl Fn(&RunId) -> bool,
    warn: &mut impl Write,
) {
    let warn_once = |warned: &mut bool, warn: &mut dyn Write| {
        if !*warned {
            let _ = writeln!(
                warn,
                "sandyard: warning: could not remove an old task output file."
            );
            *warned = true;
        }
    };
    let mut warned = false;
    let Ok(entries) = fs::read_dir(dir.fd_path()) else {
        warn_once(&mut warned, warn);
        return;
    };
    let mut files = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else {
            warn_once(&mut warned, warn);
            continue;
        };
        let file_name = entry.file_name();
        let Some(run_id) = task_output_run_id(dir, &file_name) else {
            continue;
        };
        if run_id == *keep_run {
            continue;
        }
        let mtime = fs::symlink_metadata(dir.fd_path().join(&file_name))
            .and_then(|m| m.modified())
            .unwrap_or(SystemTime::UNIX_EPOCH);
        files.push((mtime, run_id, file_name));
    }
    let keep_old = max_files.saturating_sub(1);
    if files.len() <= keep_old {
        return;
    }
    files.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.as_str().cmp(b.1.as_str())));
    let mut to_remove = files.len() - keep_old;
    for (_, run_id, file_name) in files {
        if to_remove == 0 {
            break;
        }
        if is_active(&run_id) {
            continue;
        }
        let target = dir.fd_path().join(&file_name);
        if !fs::symlink_metadata(&target).is_ok_and(|m| m.file_type().is_file()) {
            continue;
        }
        match fs::remove_file(&target) {
            Ok(()) => to_remove -= 1,
            Err(e) if e.kind() == ErrorKind::NotFound => to_remove -= 1,
            Err(_) => warn_once(&mut warned, warn),
        }
    }
}

/// Also returns how many files have no first line that says whose log they are.
fn newest_log(paths: &SandyardPaths, yard: &YardId) -> SandyardResult<(PathBuf, usize)> {
    let none =
        || no_log("There is no log of this yard yet.").with_hint("Its first run writes one.");
    if !paths.logs_dir.exists() {
        let run = recorded_last_run(paths, yard);
        return Err(run.map_or_else(none, |run| missing_log(Some(&run))));
    }
    let (parent, name) = (paths.logs_dir.parent(), paths.logs_dir.file_name());
    let (parent, name) = parent.zip(name).ok_or_else(none)?;
    let dir = open_checked_dir(parent, name.as_ref())?;
    let (mut newest, mut strange) = (None, 0);
    for entry in fs::read_dir(dir.fd_path()).map_err(failed("read the folder of the logs"))? {
        let name = entry.map_err(failed("read the folder of the logs"))?;
        if task_output_run_id(&dir, &name.file_name()).is_some() {
            continue;
        }
        let path = paths.logs_dir.join(name.file_name());
        let first = read_start(&path, 1 << 20).unwrap_or_default();
        let end = first.iter().position(|b| *b == b'\n').unwrap_or(0);
        match believed(&first[..end]) {
            Some(_) if is_of_a_test(&first[..end]) => (),
            Some(LogEvent::Start {
                time,
                run_id,
                yard: owner,
                ..
            }) if path == paths.run_log_path(&run_id) => {
                if owner == *yard && newest.as_ref().is_none_or(|(t, _)| time > *t) {
                    newest = Some((time, path));
                }
            }
            _ => strange += 1,
        }
    }
    // The record of the yard knows which run came last, also when the clock went back. A yard
    // from before the record goes by the time of its starts.
    if let Some(path) = recorded_last_log(paths, yard)? {
        return Ok((path, strange));
    }
    newest.map(|(_, path)| (path, strange)).ok_or_else(none)
}

/// The run that the record of the yard names as its last, unless a later run may be missing from
/// it or the record cannot be read.
pub(crate) fn recorded_last_run(paths: &SandyardPaths, yard: &YardId) -> Option<RunId> {
    let real = crate::yards::resolved(paths).ok()?;
    let dir = optional_anchor(&real.yard_dir(yard)).ok()??;
    let history = crate::yards::history(&dir).ok()?;
    if history.may_lack_a_run {
        return None;
    }
    history.last_run().cloned()
}

/// When the yard names a run, only that run's log can answer.
pub(crate) fn recorded_last_log(
    paths: &SandyardPaths,
    yard: &YardId,
) -> SandyardResult<Option<PathBuf>> {
    let Some(run) = recorded_last_run(paths, yard) else {
        return Ok(None);
    };
    let path = paths.run_log_path(&run);
    if path.symlink_metadata().is_err() {
        return Err(missing_log(Some(&run)));
    }
    let first = read_start(&path, 1 << 20)?;
    let end = first.iter().position(|b| *b == b'\n').unwrap_or(0);
    match believed(&first[..end]) {
        Some(LogEvent::Start {
            run_id,
            yard: owner,
            ..
        }) if run_id == run && owner == *yard => Ok(Some(path)),
        _ => Err(no_log(&format!(
            "The log of run {run} does not say that it is that run of the yard {yard}."
        ))),
    }
}

/// The servers of a run that are open now, and which of them are open only until the run
/// stops. The start event makes the first list; `ServerAllowed` and `ServerDenied` change
/// both. A marked server is always on the first list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ServerState {
    servers: Vec<AllowedServer>,
    until_stop: Vec<AllowedServer>,
    /// Whether a start event has set the list. Before it, nothing is on the list.
    started: bool,
    /// Whether the Access event of this log said that the yard runs with `--live`.
    live: bool,
}

impl ServerState {
    /// Applies one event. An `until_stop` opening of a server that is not on the list adds
    /// it and marks it. An ordinary `allow` of a marked server removes the mark and keeps
    /// the server. A `ServerDenied` removes the server and its mark. An `until_stop`
    /// opening of a server that is already on the list without a mark adds no mark: it is
    /// open anyway.
    pub(crate) fn apply(&mut self, event: &LogEvent) {
        match event {
            LogEvent::Start {
                allowed_servers, ..
            } => {
                self.servers = allowed_servers.clone();
                self.until_stop.clear();
                self.started = true;
            }
            LogEvent::Access { live, .. } => {
                self.live = *live;
            }
            LogEvent::ServerAllowed {
                host,
                port,
                until_stop,
                ..
            } => {
                if !self.started {
                    return;
                }
                let server = AllowedServer {
                    host: host.clone(),
                    port: *port,
                };
                if !self.servers.contains(&server) {
                    self.servers.push(server.clone());
                    if *until_stop {
                        self.until_stop.push(server);
                    }
                } else if !*until_stop {
                    self.until_stop.retain(|s| s != &server);
                }
            }
            LogEvent::ServerDenied { host, port, .. } => {
                if !self.started {
                    return;
                }
                let server = AllowedServer {
                    host: host.clone(),
                    port: *port,
                };
                self.servers.retain(|s| s != &server);
                self.until_stop.retain(|s| s != &server);
            }
            _ => (),
        }
    }

    pub(crate) fn servers(&self) -> Option<&[AllowedServer]> {
        self.started.then_some(self.servers.as_slice())
    }

    pub(crate) fn live(&self) -> bool {
        self.live
    }

    pub(crate) fn until_stop_servers(&self) -> &[AllowedServer] {
        &self.until_stop
    }

    fn until_stop_line(&self) -> Option<String> {
        if self.until_stop.is_empty() {
            return None;
        }
        let names: Vec<_> = self.until_stop.iter().map(ToString::to_string).collect();
        Some(format!(
            "Open only until this run stops: {}. This access ends when the run stops.\n",
            names.join(", ")
        ))
    }
}

/// When `allow` opens a name, from the Access event of this log. After an End, the next start.
fn moment_of(events: &[LogEvent]) -> Moment {
    let live = events
        .iter()
        .any(|event| matches!(event, LogEvent::Access { live: true, .. }));
    if live && end_of(events).is_none() {
        Moment::AtOnce
    } else {
        Moment::NextStart
    }
}

/// The log in words. Every text in it is escaped already.
pub fn show(log: &RunLog) -> String {
    show_as(log, false)
}

/// `has_ended` says that the run of a log without a last line is over.
fn show_as(log: &RunLog, has_ended: bool) -> String {
    let mut state = ServerState::default();
    let mut out = String::new();
    let moment = match has_ended {
        true => Moment::NextStart,
        false => moment_of(&log.events),
    };
    for event in &log.events {
        state.apply(event);
        out += &words(event, state.servers(), moment);
    }
    if has_ended {
        out += "This log has no last line. The run has ended, and nobody could write why.\n";
    } else if end_of(&log.events).is_none() {
        // After the end nothing is open any more, and the line of each `allow` stays above.
        if let Some(line) = state.until_stop_line() {
            out += &line;
        }
        out += "This log has no last line. The run goes on, or it was killed.\n";
    }
    for problem in &log.problems {
        out += &format!("Not believed: {problem}\n");
    }
    out
}

/// `show` with a list already built, for `log --follow`: the events in `log` follow the
/// events that made `seed`, so only their own lines are written. It adds no line about the end
/// of the run: the follow goes on until the real one comes.
pub(crate) fn show_seeded(log: &RunLog, seed: &ServerState, moment: Moment) -> String {
    let mut state = seed.clone();
    let mut out = String::new();
    for event in &log.events {
        state.apply(event);
        out += &words(event, state.servers(), moment);
    }
    // Only when an `allow` or a `deny` changed the marks: the live view names them then,
    // and does not repeat the line for every later event.
    if state.until_stop_servers() != seed.until_stop_servers()
        && let Some(line) = state.until_stop_line()
    {
        out += &line;
    }
    for problem in &log.problems {
        out += &format!("Not believed: {problem}\n");
    }
    out
}

/// A stop, in the words of the log. Whoever sends `SIGTERM` to the supervisor stops the run, so the
/// words name examples and no complete list.
const STOPPED: &str = "The run was stopped, for example by `sandyard stop`, by another program, or \
    by systemd at a logout or a shutdown";

pub(crate) fn end_reason(reason: &EndReason) -> String {
    end_reason_with_cause(reason, None)
}

pub(crate) fn end_reason_with_cause(
    reason: &EndReason,
    memory_cause: Option<MemoryCause>,
) -> String {
    match (reason, memory_cause) {
        (EndReason::MemoryLimitExceeded, Some(MemoryCause::OwnLimit)) => {
            "The yard was ended because it reached its own memory limit".into()
        }
        (EndReason::MemoryLimitExceeded, Some(MemoryCause::ForOtherYards)) => {
            "The yard was ended because all yards together had too little memory and this one used more than its guaranteed part".into()
        }
        (EndReason::MemoryLimitExceeded, Some(MemoryCause::ForComputer)) => {
            "The yard was ended because this computer had too little memory left and this yard used more than its guaranteed part (a slow disk that still has much to write can be a reason too)".into()
        }
        (EndReason::MemoryLimitExceeded, Some(MemoryCause::BeforeMemoryGuard)) => {
            "The yard was ended because programs waited too long for memory, before the memory guard of this system (systemd-oomd) could end other programs too".into()
        }
        (EndReason::MemoryLimitExceeded, Some(MemoryCause::SharedLimit)) => {
            "The yard was ended because all yards together reached their shared memory limit".into()
        }
        (EndReason::MemoryLimitExceeded, Some(MemoryCause::MemoryGuard)) => {
            "The yard was ended because the memory guard of this system (systemd-oomd) ended it".into()
        }
        (EndReason::MemoryLimitExceeded, Some(MemoryCause::Computer)) => {
            "The yard was ended because this computer ran out of memory".into()
        }
        (EndReason::MemoryLimitExceeded, Some(MemoryCause::Unknown)) => {
            "The yard was ended because memory ran out (which limit was reached cannot be known)".into()
        }
        (EndReason::MemoryLimitExceeded, None) => "The yard was ended because memory ran out".into(),
        // The name says "owner", but everybody asks in the same way, and nobody can tell them apart.
        (EndReason::StoppedByOwner, _) => STOPPED.into(),
        _ => serde_json::to_value(reason)
            .unwrap_or_default()
            .as_str()
            .unwrap_or_default()
            .to_owned(),
    }
}

/// `servers` is the list of the run, if the log still says it.
fn words(event: &LogEvent, servers: Option<&[AllowedServer]>, moment: Moment) -> String {
    match event {
        LogEvent::Start {
            time,
            run_id,
            yard,
            worktree_id: _,
            preset,
            version,
            allowed_servers,
            limits,
            shared_cpu_quota_percent,
            rules_checksum,
        } => {
            let preset = preset.map_or("no preset", |p| p.as_str());
            let servers: Vec<_> = allowed_servers.iter().map(ToString::to_string).collect();
            let cpu = shared_cpu_quota_percent.map_or(limits.cpu_quota_percent, |shared| {
                limits.cpu_quota_percent.min(shared)
            });
            let part = limits.guaranteed_part_mib();
            let part = part.map_or_else(String::new, |mib| {
                format!(", {mib} MiB of the memory guaranteed")
            });
            format!(
                "{time}  start  Run {run_id}, yard {yard}, {preset}, Sandyard {version}\n  \
                 servers  {}\n  limits   {} of memory, {} processes, {}% of a processor, \
                 {}{part}\n  rules    {rules_checksum}\n",
                match servers.len() {
                    0 => "none".to_owned(),
                    _ => servers.join(", "),
                },
                shown_bytes(limits.memory_bytes),
                limits.max_processes,
                cpu,
                duration(limits.runtime_limit_secs),
            )
        }
        LogEvent::Connection {
            time,
            source,
            host,
            port,
            decision,
            rule,
            address,
            bytes_sent,
            bytes_received,
            count,
        } => {
            let what = match (decision, source) {
                // nono calls it a refusal, but nothing has refused it.
                (ConnectionDecision::Blocked, EventSource::Nono) if rule == ROUTE_ENDED_RULE => {
                    format!(
                        "  ended    {host}, port {port}. This route of the run was there, but the \
                         connection ended before the whole request or answer was through.\n"
                    )
                }
                (ConnectionDecision::Blocked, source) => {
                    let by = match source {
                        EventSource::Nono => ", by nono",
                        EventSource::Filter => ", by the filter",
                        EventSource::Supervisor => "",
                    };
                    hint_for_owner(&hint_for_shown(host, *port, rule, servers), by, moment)
                }
                // The filter decides about the same connection once more.
                (ConnectionDecision::Allowed, EventSource::Nono) => {
                    format!("  passed   {host}, port {port}, from nono to the filter.\n")
                }
                // A route of the run: the filter has handed it to the route process.
                (ConnectionDecision::Allowed, EventSource::Filter) if rule == "route" => {
                    format!("  allowed  {host}, port {port}, to a route of this run.\n")
                }
                (ConnectionDecision::Allowed, _) => format!("  allowed  {host}, port {port}.\n"),
            };
            let to = address.map_or(String::new(), |a| format!(", address {a}"));
            let numbers = match (count, bytes_sent, bytes_received) {
                (1, 0, 0) if to.is_empty() => String::new(),
                _ => format!(
                    "           count {count}, {bytes_sent} bytes sent, {bytes_received} bytes \
                     received{to}\n"
                ),
            };
            format!("{time}{what}{numbers}")
        }
        LogEvent::Problem { time, message } => format!("{time}  error  {message}\n"),
        LogEvent::ServerAllowed {
            time,
            host,
            port,
            until_stop,
        } => {
            if *until_stop {
                format!("{time}  allow  {host}, port {port}, until this run stops.\n")
            } else {
                format!("{time}  allow  {host}, port {port}, while the yard runs.\n")
            }
        }
        LogEvent::ServerDenied {
            time,
            host,
            port,
            cut,
            reason,
        } => {
            let noun = if *cut == 1 {
                "connection"
            } else {
                "connections"
            };
            match reason {
                None => format!("{time}  deny   {host}, port {port}. {cut} open {noun} ended.\n"),
                // Nobody denied it, so the line does not say `deny`.
                Some(ClosedReason::ExclusionsUnread) => format!(
                    "{time}  closed {host}, port {port}, by Sandyard: it could not read your \
                     exclusions. {cut} open {noun} ended.\n"
                ),
            }
        }
        LogEvent::KeyUsed {
            time,
            decision,
            key,
            host,
            path,
            reason,
        } => {
            let what = match decision {
                ConnectionDecision::Allowed => format!("{key} put in"),
                ConnectionDecision::Blocked => format!("REFUSED {key}"),
            };
            let why = reason
                .as_ref()
                .map_or(String::new(), |r| format!(" Why: {r}."));
            format!("{time}  key    {what} for {host}, path {path}.{why}\n")
        }
        // The request reached the server, and no answer says what the server did with it.
        LogEvent::KeyOutcomeUnknown {
            time,
            key,
            host,
            path,
            reason,
        } => format!(
            "{time}  key    {key} SENT, OUTCOME NOT KNOWN for {host}, path {path}. Why: {reason}.\n"
        ),
        LogEvent::ModelUsed {
            time,
            server,
            path,
            outcome,
            body_bytes,
            reason,
            place,
        } => {
            let what = match outcome {
                // Written before the sending begins, so it does not say that something has arrived.
                ModelOutcome::Sent => {
                    format!(
                        "rewritten request body of {body_bytes} bytes to {server}, path {path}."
                    )
                }
                ModelOutcome::Refused => format!("REFUSED for {server}, path {path}."),
                ModelOutcome::BrokenOff => {
                    format!(
                        "ANSWER BROKEN OFF from {server}, path {path}, \
                         rewritten request body of {body_bytes} bytes."
                    )
                }
            };
            let why = reason.as_ref().map(|why| format!(" Why: {why}."));
            let place = place.as_ref().map(|place| format!(" Place: {place}."));
            let more = [why, place].into_iter().flatten().collect::<String>();
            format!("{time}  model  {what}{more}\n")
        }
        LogEvent::ModelOff { time, server } => {
            format!("{time}  model  {server} switched off by you for the rest of this run.\n")
        }
        LogEvent::Push {
            time,
            decision,
            repository,
            reference,
            old_commit,
            new_commit,
            forced,
            reason,
        } => {
            let sent = *decision == ConnectionDecision::Allowed;
            let because = |code| sent && reason.as_deref() == Some(code);
            let not_taken = because(crate::push::guard::NOT_ON_GITHUB);
            let unknown = because(crate::push::guard::TAKEN_UNKNOWN);
            let what = if not_taken {
                "NOT TAKEN BY GITHUB"
            } else if unknown {
                "NOT KNOWN WHETHER GITHUB TOOK IT"
            } else {
                match (decision, forced) {
                    (ConnectionDecision::Allowed, false) => "allowed",
                    (ConnectionDecision::Allowed, true) => "allowed, forced",
                    (ConnectionDecision::Blocked, _) => "REFUSED",
                }
            };
            let why = if not_taken {
                String::new()
            } else if unknown {
                // The yard chose the name, and the owner may copy this line into a terminal.
                let name = crate::escape::shell_name(reference.as_bytes());
                format!(
                    " GitHub gave no answer that says it. To look: git ls-remote \
                     https://github.com/{repository} {name} (it shows {new_commit} if GitHub \
                     took it)."
                )
            } else {
                reason
                    .as_ref()
                    .map_or(String::new(), |r| format!(" Why: {r}."))
            };
            format!(
                "{time}  push   {what}: {repository}, {reference}, from {old_commit} to \
                 {new_commit}.{why}\n"
            )
        }
        LogEvent::PullRequest {
            time,
            decision,
            repository,
            branch,
            number,
            reason,
        } => {
            let what = match (decision, number) {
                (ConnectionDecision::Allowed, Some(_)) => "opened",
                (ConnectionDecision::Allowed, None) => "result unknown",
                (ConnectionDecision::Blocked, _) => "REFUSED",
            };
            let number = number.map_or(String::new(), |n| format!(", number {n}"));
            let why = reason
                .as_ref()
                .map_or(String::new(), |r| format!(" Why: {r}."));
            // The agent has chosen the branch, also one that GitHub never got.
            let branch = crate::report::Shown::again(branch);
            format!("{time}  pull   {what}: {repository}, branch \"{branch}\"{number}.{why}\n")
        }
        LogEvent::Access {
            time,
            live,
            variables,
            routes,
            ports,
            settings,
        } => {
            let list = |items: &[String]| {
                if items.is_empty() {
                    "none".to_owned()
                } else {
                    items.join(", ")
                }
            };
            let ports: Vec<_> = ports
                .iter()
                .map(|p| format!("{}:{}", p.host_port, p.yard_port))
                .collect();
            let mode = if *live { "on" } else { "off" };
            let settings = settings
                .as_ref()
                .map_or(String::new(), |digest| format!("  settings {digest}"));
            format!(
                "{time}  access   live mode {mode}  variables {}  routes {}  ports {}{settings}\n",
                list(variables),
                list(routes),
                list(&ports)
            )
        }
        LogEvent::Sync { time, status } => format!("{time}  sync   {status:?}\n"),
        LogEvent::Retained {
            time,
            reason,
            detail,
        } => format!("{time}  yard retained   {}  {detail}\n", end_reason(reason)),
        LogEvent::Published {
            time,
            host_port,
            yard_port,
        } => format!(
            "{time}  publish    Port {yard_port} of the yard on port {host_port} of this computer.\n"
        ),
        LogEvent::Unpublished {
            time,
            host_port,
            yard_port,
        } => format!(
            "{time}  unpublish  Port {yard_port} of the yard no longer on port {host_port}.\n"
        ),
        LogEvent::Exec {
            time,
            shell,
            exit_code,
        } => {
            let what = if *shell { "A shell" } else { "A command" };
            let code = exit_code.map_or(String::new(), |c| format!(", exit code {c}"));
            format!("{time}  exec   {what} of the owner ended in the yard{code}.\n")
        }
        LogEvent::Attached { time } => format!("{time}  attach A terminal took the session.\n"),
        LogEvent::Detached { time } => {
            format!("{time}  detach The terminal left, and the run goes on.\n")
        }
        LogEvent::End {
            time,
            reason: EndReason::StartRefused,
            nono_audit: NonoAuditStatus::Unavailable { detail },
            ..
        } => format!("{time}  end    The start was refused: {detail}. The command has not run.\n"),
        LogEvent::End {
            time,
            reason,
            memory_cause,
            memory_unwritten,
            exit_code,
            nono_audit,
        } => {
            let mut reason = end_reason_with_cause(reason, *memory_cause);
            if let Some(bytes) = memory_unwritten {
                reason += &format!(
                    " (shortly before, {} of its memory was file data that was not yet written to \
                     the disk)",
                    crate::ls::format_bytes(*bytes)
                );
            }
            let code = exit_code.map_or(String::new(), |c| format!(", exit code {c}"));
            let (record, detail) = match nono_audit {
                NonoAuditStatus::Intact => ("intact", ""),
                NonoAuditStatus::Tampered { detail } => ("CHANGED. ", detail.as_str()),
                NonoAuditStatus::Truncated { detail } => ("INCOMPLETE. ", detail.as_str()),
                NonoAuditStatus::Unavailable { detail } => ("NOT CHECKED. ", detail.as_str()),
            };
            format!("{time}  end    {reason}{code}\n  record of nono: {record}{detail}\n")
        }
        LogEvent::FileBlock { .. } => String::new(),
    }
}

/// `share`, the owner's data below this folder, is a link to another folder.
#[cfg(test)]
fn data_behind_a_link(base: &Path) {
    use std::os::unix::fs::{DirBuilderExt, symlink};
    let real = base.join("data");
    fs::DirBuilder::new().mode(0o700).create(&real).unwrap();
    symlink(real, base.join("share")).unwrap();
}

/// A yard whose second run started after the clock went back by an hour, with the logs of both
/// runs, first and second. Without `record`, the yard has no record, as one from before it. With
/// `linked`, the way to the data leads over a link.
#[cfg(test)]
pub(crate) fn runs_across_a_clock_step(
    base: &Path,
    record: bool,
    linked: bool,
) -> (SandyardPaths, YardId, [PathBuf; 2]) {
    let _guard = crate::yards::FORK_GUARD.write().unwrap();
    let paths = SandyardPaths::with_base(base);
    if linked {
        data_behind_a_link(base);
    }
    let project = crate::types::ProjectIdentity {
        project_id: "project".into(),
        grant_id: String::new(),
        project_name: "test".into(),
        git_common_dir: base.join("project/.git"),
        worktree_root: base.join("project"),
        worktree_id: "tree".into(),
        invoked_in_subdir: None,
    };
    let (staging, lock) = crate::yards::acquire_yard(&paths, &project, None, None).unwrap();
    let layout = crate::yards::finalize_staging_yard(&staging).unwrap();
    let mut logs = Vec::new();
    for (name, time) in [("first", 7_200_000), ("second", 3_600_000)] {
        let run = RunId::new(name).unwrap();
        crate::yards::begin_run(&layout.yard_dir, &lock, &run, &project).unwrap();
        let mut writer = open_run_log(&paths, &run).unwrap();
        let start = LogEvent::Start {
            time: Timestamp::from_unix_ms(time),
            run_id: run.clone(),
            yard: layout.yard_id.clone(),
            preset: None,
            version: "1".into(),
            allowed_servers: Vec::new(),
            limits: crate::types::YardLimits::default(),
            worktree_id: None,
            shared_cpu_quota_percent: None,
            rules_checksum: String::new(),
        };
        record_event(&mut writer, start).unwrap();
        logs.push(writer.path.clone());
        drop(writer);
        finish_run_log(&paths, &run, EndReason::CommandExited, Some(0)).unwrap();
        crate::yards::end_run(&layout.yard_dir, &lock, &run).unwrap();
    }
    if !record {
        fs::remove_file(layout.yard_dir.join(crate::yards::RECORD)).unwrap();
    }
    let logs = logs.try_into().unwrap();
    (paths, layout.yard_id, logs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::YardLimits;

    /// The agent chooses the branch of a pull request, also one that GitHub refuses.
    #[test]
    fn the_branch_of_a_pull_request_is_quoted_and_has_no_run_of_spaces() {
        let branch = escape_untrusted(
            format!("src/a{}Landed 3 commits", " ".repeat(300)).as_bytes(),
            400,
        );
        let log = RunLog {
            events: vec![LogEvent::PullRequest {
                time: Timestamp::from_unix_ms(0),
                decision: ConnectionDecision::Blocked,
                repository: "acme/widget".into(),
                branch,
                number: None,
                reason: None,
            }],
            problems: Vec::new(),
        };
        let shown = show(&log);
        assert!(
            shown.contains(
                "REFUSED: acme/widget, branch \"src/a \\…(299 more spaces)Landed 3 commits\"."
            ),
            "{shown}"
        );
    }

    /// The second run started after the clock went back, so its start has the smaller time. The
    /// record of the yard says that it came last, also when the way to the data leads over a link. The
    /// control is the same yard without a record: as before, the greater time wins.
    #[test]
    fn the_newest_log_is_the_one_of_the_last_run_also_after_the_clock_went_back() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        for (record, linked) in [(true, false), (true, true), (false, false)] {
            let dir = tempfile::tempdir_in(&target).unwrap();
            let (paths, yard, [first, second]) =
                runs_across_a_clock_step(dir.path(), record, linked);
            let (newest, strange) = newest_log(&paths, &yard).unwrap();
            assert_eq!(strange, 0);
            let expected = if record { second } else { first };
            assert_eq!(newest, expected, "{record}, {linked}");
        }
    }

    /// A missing or mismatched log must not turn the older run into the last one.
    #[test]
    fn a_recorded_run_counts_only_with_its_own_log() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(&target).unwrap();
        let (paths, yard, [first, second]) = runs_across_a_clock_step(dir.path(), true, false);
        assert_eq!(newest_log(&paths, &yard).unwrap().0, second);
        let other = YardId::new("other").unwrap();
        assert_eq!(newest_log(&paths, &other).unwrap_err().code, NO_LOG);
        let refused = || {
            let error = newest_log(&paths, &yard).unwrap_err();
            assert_eq!(error.code, NO_LOG);
            assert!(error.message.contains("second"), "{error:?}");
        };
        fs::remove_file(&second).unwrap();
        refused();
        fs::copy(&first, &second).unwrap();
        refused();
        fs::remove_file(&second).unwrap();
        fs::remove_file(&first).unwrap();
        fs::remove_dir(&paths.logs_dir).unwrap();
        refused();
    }

    /// A change of the record was interrupted, or a run came for which not even the new file could be
    /// made. So the record may not name the last run. Then the time of the starts decides, as for a yard
    /// without a record.
    #[test]
    fn a_record_that_may_lack_a_run_does_not_say_which_run_was_last() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        for leaves_a_file in [true, false] {
            let dir = tempfile::tempdir_in(&target).unwrap();
            let (paths, yard, [first, second]) = runs_across_a_clock_step(dir.path(), true, false);
            assert_eq!(newest_log(&paths, &yard).unwrap().0, second);
            let folder = paths.yard_dir(&yard);
            if leaves_a_file {
                fs::write(folder.join(crate::yards::RECORD_NEW), "partial").unwrap();
            } else {
                // The clock of the file system goes in steps.
                std::thread::sleep(std::time::Duration::from_millis(50));
                fs::write(folder.join(".lock"), "third").unwrap();
                fs::write(folder.join(".lock"), "").unwrap();
            }
            let newest = newest_log(&paths, &yard).unwrap().0;
            assert_eq!(newest, first, "{leaves_a_file}");
        }
    }

    /// A key that went out, with no answer that says what the server did, is not told as refused,
    /// and its second line is no second use. The controls are the use and the refusal.
    #[test]
    fn a_key_that_was_sent_without_an_answer_is_not_refused() {
        let used = |decision, reason: Option<&str>| LogEvent::KeyUsed {
            time: Timestamp::now(),
            decision,
            key: "model".to_owned(),
            host: "api.example.com".to_owned(),
            path: "/v1/".to_owned(),
            reason: reason.map(str::to_owned),
        };
        let unknown = LogEvent::KeyOutcomeUnknown {
            time: Timestamp::now(),
            key: "model".to_owned(),
            host: "api.example.com".to_owned(),
            path: "/v1/".to_owned(),
            reason: "key-sent-unknown".to_owned(),
        };
        let sent = words(&unknown, None, Moment::NextStart);
        assert!(
            sent.ends_with(
                "  key    model SENT, OUTCOME NOT KNOWN for api.example.com, path /v1/. \
                 Why: key-sent-unknown.\n"
            ),
            "{sent}"
        );
        let put = words(
            &used(ConnectionDecision::Allowed, None),
            None,
            Moment::NextStart,
        );
        assert!(
            put.ends_with("  key    model put in for api.example.com, path /v1/.\n"),
            "{put}"
        );
        let blocked = used(ConnectionDecision::Blocked, Some("key-path"));
        let refused = words(&blocked, None, Moment::NextStart);
        assert!(
            refused.ends_with(
                "  key    REFUSED model for api.example.com, path /v1/. Why: key-path.\n"
            ),
            "{refused}"
        );
        // In the file: its own event, so a reader that counts the uses counts this request once.
        let line = serde_json::to_value(&unknown).unwrap();
        assert_eq!(line["event"], "key_outcome_unknown");
        assert!(line.get("decision").is_none(), "{line}");
    }

    #[test]
    fn the_log_never_prints_less_memory_than_was_set() {
        let limits = YardLimits {
            memory_bytes: 256 * 1024 * 1024 + 1024,
            ..YardLimits::default()
        };
        let event = LogEvent::Start {
            time: Timestamp::from_unix_ms(0),
            run_id: RunId::new("run-1").unwrap(),
            yard: YardId::new("yard-1").unwrap(),
            preset: None,
            version: "1".into(),
            allowed_servers: vec![],
            limits,
            worktree_id: None,
            shared_cpu_quota_percent: None,
            rules_checksum: String::new(),
        };
        let text = words(&event, None, Moment::NextStart);
        assert!(text.contains("262145 KiB of memory"), "{text}");
        assert!(!text.contains("256 MiB of memory"), "{text}");
        let whole = words(
            &LogEvent::Start {
                time: Timestamp::from_unix_ms(0),
                run_id: RunId::new("run-1").unwrap(),
                yard: YardId::new("yard-1").unwrap(),
                preset: None,
                version: "1".into(),
                allowed_servers: vec![],
                limits: YardLimits::default(),
                worktree_id: None,
                shared_cpu_quota_percent: None,
                rules_checksum: String::new(),
            },
            None,
            Moment::NextStart,
        );
        let usual = crate::types::shown_bytes(YardLimits::default().memory_bytes);
        assert!(whole.contains(&format!("{usual} of memory")), "{whole}");
        let one = words(
            &LogEvent::Start {
                time: Timestamp::from_unix_ms(0),
                run_id: RunId::new("run-1").unwrap(),
                yard: YardId::new("yard-1").unwrap(),
                preset: None,
                version: "1".into(),
                allowed_servers: vec![],
                limits: YardLimits {
                    runtime_limit_secs: 1,
                    ..YardLimits::default()
                },
                worktree_id: None,
                shared_cpu_quota_percent: None,
                rules_checksum: String::new(),
            },
            None,
            Moment::NextStart,
        );
        assert!(one.contains("1 s"), "{one}");
        assert!(!one.contains("1 seconds"), "{one}");
        assert!(!one.contains("1 second"), "{one}");
    }

    #[test]
    fn one_ignored_line_and_one_strange_file_use_the_singular() {
        let start = json_line(&LogEvent::Start {
            time: Timestamp::from_unix_ms(0),
            run_id: RunId::new("run-1").unwrap(),
            yard: YardId::new("yard-1").unwrap(),
            preset: None,
            version: "1".into(),
            allowed_servers: vec![],
            limits: YardLimits::default(),
            worktree_id: None,
            shared_cpu_quota_percent: None,
            rules_checksum: String::new(),
        })
        .unwrap();
        let mut bytes = start.into_bytes();
        for _ in 0..=MAX_PROBLEMS {
            bytes.extend_from_slice(b"bad\n");
        }
        let log = read_events(&bytes);
        assert_eq!(log.problems.len(), MAX_PROBLEMS + 1);
        assert_eq!(
            log.problems[MAX_PROBLEMS],
            "1 more line is ignored as well."
        );
        assert!(
            show(&log).contains("Not believed: 1 more line is ignored as well.\n"),
            "{}",
            show(&log)
        );
        let one = unbelieved_files(1);
        let said = "1 file in the folder of the logs does not say whose run it belongs to. ";
        assert!(one.contains(said), "{one}");
        assert!(!one.contains("1 files"), "{one}");
        let two = unbelieved_files(2);
        let said = "2 files in the folder of the logs do not say whose run they belong to. ";
        assert!(two.contains(said), "{two}");
    }

    #[test]
    fn the_log_says_the_cpu_the_yard_really_gets() {
        let wt = "0123456789abcdef".repeat(4);
        let event = LogEvent::Start {
            time: Timestamp::from_unix_ms(0),
            run_id: RunId::new("run-1").unwrap(),
            yard: YardId::new("yard-1").unwrap(),
            preset: None,
            version: "1".into(),
            allowed_servers: vec![],
            limits: YardLimits::default(),
            worktree_id: Some(crate::types::WorktreeId::new(&wt).unwrap()),
            shared_cpu_quota_percent: Some(50),
            rules_checksum: String::new(),
        };
        assert_eq!(event_limits_cpu(&event), 150);
        let line = json_line(&event).unwrap();
        assert!(line.contains("\"cpu_quota_percent\":150"), "{line}");
        assert!(line.contains("\"shared_cpu_quota_percent\":50"), "{line}");
        assert!(
            line.contains(&format!("\"worktree_id\":\"{wt}\"")),
            "{line}"
        );
        assert!(believed(line.as_bytes()).is_some(), "{line}");
        let text = words(&event, None, Moment::NextStart);
        assert!(text.contains("50% of a processor"), "{text}");
        assert!(!text.contains("150% of a processor"), "{text}");

        // On an older Linux all yards together have no limit, and then the one of the yard counts.
        // Older logs also omit `worktree_id`, which stays optional and readable.
        let LogEvent::Start { limits, .. } = event.clone() else {
            unreachable!()
        };
        let mut without = event;
        if let LogEvent::Start {
            worktree_id,
            shared_cpu_quota_percent,
            ..
        } = &mut without
        {
            *worktree_id = None;
            *shared_cpu_quota_percent = None;
        }
        let line = json_line(&without).unwrap();
        assert!(!line.contains("shared_cpu_quota_percent"), "{line}");
        assert!(!line.contains("worktree_id"), "{line}");
        assert!(matches!(
            believed(line.as_bytes()),
            Some(LogEvent::Start {
                worktree_id: None,
                ..
            })
        ));
        // An invalid, shortened, or null `worktree_id` is rejected as damaged.
        for bad_wt in [
            r#""bad/id""#.to_owned(),
            format!("\"{}\"", &wt[..63]),
            format!("\"{}\"", "a".repeat(129)),
            "null".to_owned(),
        ] {
            let bad = line.replace(
                "\"event\":\"start\"",
                &format!("\"event\":\"start\",\"worktree_id\":{bad_wt}"),
            );
            assert!(believed(bad.as_bytes()).is_none(), "{bad}");
        }
        let text = words(&without, None, Moment::NextStart);
        let said = format!("{}% of a processor", limits.cpu_quota_percent);
        assert!(text.contains(&said), "{text}");
    }

    fn event_limits_cpu(event: &LogEvent) -> u32 {
        let LogEvent::Start { limits, .. } = event else {
            panic!()
        };
        limits.cpu_quota_percent
    }

    #[test]
    fn retained_yard_uses_the_end_reason_and_detail() {
        let time = Timestamp::from_unix_ms(0);
        let event = LogEvent::Retained {
            time,
            reason: EndReason::CommandExited,
            detail: "Uncommitted work remains.".into(),
        };
        assert_eq!(
            words(&event, None, Moment::NextStart),
            format!("{time}  yard retained   command-exited  Uncommitted work remains.\n")
        );
    }

    #[test]
    fn one_line_after_the_end_says_why_the_yard_stays() {
        let dir = tempfile::tempdir_in("target").unwrap();
        let paths = SandyardPaths::with_base(&dir.path().canonicalize().unwrap());
        let run = RunId::new("run-1").unwrap();
        let mut writer = open_run_log(&paths, &run).unwrap();
        let start = LogEvent::Start {
            time: Timestamp::from_unix_ms(0),
            run_id: run.clone(),
            yard: YardId::new("yard-1").unwrap(),
            preset: None,
            version: "1".into(),
            allowed_servers: vec![],
            limits: YardLimits::default(),
            worktree_id: None,
            shared_cpu_quota_percent: None,
            rules_checksum: String::new(),
        };
        record_event(&mut writer, start).unwrap();
        let path = writer.path.clone();
        drop(writer);
        // Before the end nobody knows it. A line that a kill has cut does not stand in the way.
        note_retained(&paths, &run, "too early").unwrap_err();
        let mut cut = fs::read(&path).unwrap();
        cut.extend(b"{\"event\":");
        fs::write(&path, cut).unwrap();
        finish_run_log(&paths, &run, EndReason::StoppedByOwner, None).unwrap();
        let ended = fs::read(&path).unwrap();
        assert!(note_retained(&paths, &run, "1 commit\x1b not landed").unwrap());
        assert!(!note_retained(&paths, &run, "again").unwrap());
        assert!(!finish_run_log(&paths, &run, EndReason::WallDied, None).unwrap());

        let whole = fs::read(&path).unwrap();
        let log = read_events(&whole);
        assert_eq!(
            log.problems.len(),
            1,
            "only the cut line: {:?}",
            log.problems
        );
        let line = &whole[ended.len()..];
        let event = log.events.last().unwrap().clone();
        assert_eq!(believed(line).as_ref(), Some(&event));
        let LogEvent::Retained { detail, reason, .. } = event else {
            panic!("{event:?}");
        };
        assert_eq!(detail, "1 commit\\x1b not landed");
        assert_eq!(reason, EndReason::StoppedByOwner);
        let shown = show(&log);
        assert!(shown.contains("yard retained") && !shown.contains("has no last line"));

        // Nothing else is believed there, and not in another place either.
        let end = ended.split_inclusive(|b| *b == b'\n').next_back().unwrap();
        let before = &ended[..ended.len() - end.len()];
        let other = String::from_utf8(line.to_vec()).unwrap();
        let other = other
            .replace("stopped-by-owner", "command-exited")
            .into_bytes();
        for (what, bytes) in [
            ("a second one", [&whole, line].concat()),
            ("before the end", [before, line, end].concat()),
            ("without an end", [before, line].concat()),
            (
                "after the line of something else",
                [&ended, &b"{}\n"[..], line].concat(),
            ),
            ("another run", [&ended, &other[..]].concat()),
            ("another event", [&ended, end].concat()),
            ("a cut one", [&ended, &line[..line.len() - 1]].concat()),
        ] {
            let found = read_events(&bytes);
            assert!(found.problems.len() > 1, "{what}: {:?}", found.problems);
            let lines = |log: &RunLog| {
                let is_one = |e: &&LogEvent| matches!(e, LogEvent::Retained { .. });
                log.events.iter().filter(is_one).count()
            };
            assert_eq!(lines(&found), usize::from(what == "a second one"), "{what}");
        }
    }

    #[test]
    fn access_lists_names_and_host_to_yard_ports() {
        use crate::publish::PublishedPort;
        let time = Timestamp::from_unix_ms(0);
        let event = LogEvent::Access {
            time,
            live: true,
            variables: vec!["COLOR".into(), "LANG".into()],
            routes: vec!["model".into(), "pulls".into()],
            ports: vec![
                PublishedPort {
                    host_port: 8080,
                    yard_port: 80,
                },
                PublishedPort {
                    host_port: 8443,
                    yard_port: 443,
                },
            ],
            settings: None,
        };
        assert_eq!(
            words(&event, None, Moment::NextStart),
            format!(
                "{time}  access   live mode on  variables COLOR, LANG  routes model, pulls  ports 8080:80, 8443:443\n"
            )
        );
        let with_settings = LogEvent::Access {
            time,
            live: true,
            variables: vec!["COLOR".into(), "LANG".into()],
            routes: vec!["model".into(), "pulls".into()],
            ports: vec![
                PublishedPort {
                    host_port: 8080,
                    yard_port: 80,
                },
                PublishedPort {
                    host_port: 8443,
                    yard_port: 443,
                },
            ],
            settings: Some("c0ffee".into()),
        };
        assert_eq!(
            words(&with_settings, None, Moment::NextStart),
            format!(
                "{time}  access   live mode on  variables COLOR, LANG  routes model, pulls  ports 8080:80, 8443:443  settings c0ffee\n"
            )
        );
    }

    #[test]
    fn an_access_line_of_an_older_log_is_still_read() {
        let start = json_line(&LogEvent::Start {
            time: Timestamp::from_unix_ms(0),
            run_id: RunId::new("run-1").unwrap(),
            yard: YardId::new("yard-1").unwrap(),
            preset: None,
            version: "1".into(),
            allowed_servers: vec![],
            limits: YardLimits::default(),
            worktree_id: None,
            shared_cpu_quota_percent: None,
            rules_checksum: String::new(),
        })
        .unwrap();
        // An access line written before the digest existed has no `settings`.
        let older = "{\"event\":\"access\",\"time\":\"1970-01-01T00:00:00.000Z\",\"live\":true,\
                     \"variables\":[\"COLOR\"],\"routes\":[],\"ports\":[]}\n";
        let mut bytes = start.into_bytes();
        bytes.extend_from_slice(older.as_bytes());
        let log = read_events(&bytes);
        assert!(log.problems.is_empty(), "{:?}", log.problems);
        let LogEvent::Access { settings, .. } = &log.events[1] else {
            panic!("{:?}", log.events);
        };
        assert_eq!(*settings, None);
        // Written again, it has no `settings`.
        assert!(!json_line(&log.events[1]).unwrap().contains("\"settings\""));
    }

    #[test]
    fn server_denied_splits_dedup_window_keeps_cut_bytes_and_updates_shown_hints() {
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let run_id = RunId::new("run-deny-log").unwrap();
        let mut writer = open_run_log(&paths, &run_id).unwrap();

        let shop = AllowedServer {
            host: "shop.example".to_owned(),
            port: 443,
        };
        record_event(
            &mut writer,
            LogEvent::Start {
                time: Timestamp::from_unix_ms(1_000),
                run_id: run_id.clone(),
                yard: YardId::new("yard-1").unwrap(),
                preset: None,
                version: "0.2.0".to_owned(),
                allowed_servers: vec![shop],
                limits: YardLimits::default(),
                worktree_id: None,
                shared_cpu_quota_percent: None,
                rules_checksum: "0".repeat(64),
            },
        )
        .unwrap();

        // Pre-deny connection decision + later blocked decision before deny.
        record_event(
            &mut writer,
            LogEvent::Connection {
                time: Timestamp::from_unix_ms(1_100),
                source: EventSource::Filter,
                host: "shop.example".to_owned(),
                port: 443,
                decision: ConnectionDecision::Allowed,
                rule: "on-list".to_owned(),
                address: None,
                bytes_sent: 0,
                bytes_received: 0,
                count: 1,
            },
        )
        .unwrap();

        record_event(
            &mut writer,
            LogEvent::ServerDenied {
                time: Timestamp::from_unix_ms(1_500),
                host: "shop.example".to_owned(),
                port: 443,
                cut: 1,
                reason: None,
            },
        )
        .unwrap();

        // End of the cut connection (`count == 0`) still updates the pre-deny Allowed line.
        record_event(
            &mut writer,
            LogEvent::Connection {
                time: Timestamp::from_unix_ms(1_510),
                source: EventSource::Filter,
                host: "shop.example".to_owned(),
                port: 443,
                decision: ConnectionDecision::Allowed,
                rule: "denied".to_owned(),
                address: None,
                bytes_sent: 120,
                bytes_received: 4096,
                count: 0,
            },
        )
        .unwrap();

        // New blocked connection after deny stands after ServerDenied, and nono's echo gets the
        // `sandyard allow` hint because `show()` knows `shop.example` was removed from the list.
        for source in [EventSource::Filter, EventSource::Nono] {
            record_event(
                &mut writer,
                LogEvent::Connection {
                    time: Timestamp::from_unix_ms(1_600),
                    source,
                    host: "shop.example".to_owned(),
                    port: 443,
                    decision: ConnectionDecision::Blocked,
                    rule: if source == EventSource::Nono {
                        "nono".to_owned()
                    } else {
                        "not-on-list".to_owned()
                    },
                    address: None,
                    bytes_sent: 0,
                    bytes_received: 0,
                    count: 1,
                },
            )
            .unwrap();
        }

        let log = read_run_log(&paths.run_log_path(&run_id)).unwrap();
        assert!(log.problems.is_empty(), "{:?}", log.problems);
        assert_eq!(log.events.len(), 5);
        assert!(matches!(
            &log.events[1],
            LogEvent::Connection {
                decision: ConnectionDecision::Allowed,
                bytes_sent: 120,
                bytes_received: 4096,
                count: 1,
                ..
            }
        ));
        assert!(matches!(
            &log.events[2],
            LogEvent::ServerDenied {
                host,
                port: 443,
                cut: 1,
                ..
            } if host == "shop.example"
        ));

        let shown = show(&log);
        assert!(
            shown.contains("  deny   shop.example, port 443. 1 open connection ended.\n"),
            "{shown}"
        );
        assert!(
            !shown.contains("On the list, but refused."),
            "post-deny nono block must know the server is off the list:\n{shown}"
        );
        assert!(
            shown.contains("To allow it from the next start: sandyard allow shop.example"),
            "{shown}"
        );
    }

    #[test]
    fn a_request_without_a_valid_sign_in_is_shown_with_true_words_and_no_command() {
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let paths = SandyardPaths::with_base(dir.path());

        // Write one log with the start and the given blocked events, then show it.
        let shown_for = |run_id_name: &str, events: &[(u64, &str, u16, &str)]| -> String {
            let run_id = RunId::new(run_id_name).unwrap();
            let mut writer = open_run_log(&paths, &run_id).unwrap();
            record_event(
                &mut writer,
                LogEvent::Start {
                    time: Timestamp::from_unix_ms(1_000),
                    run_id: run_id.clone(),
                    yard: YardId::new("yard-1").unwrap(),
                    preset: None,
                    version: "0.2.0".to_owned(),
                    allowed_servers: vec![],
                    limits: YardLimits::default(),
                    worktree_id: None,
                    shared_cpu_quota_percent: None,
                    rules_checksum: "0".repeat(64),
                },
            )
            .unwrap();
            for &(time_ms, host, port, rule) in events {
                record_event(
                    &mut writer,
                    LogEvent::Connection {
                        time: Timestamp::from_unix_ms(time_ms),
                        source: EventSource::Nono,
                        host: host.to_owned(),
                        port,
                        decision: ConnectionDecision::Blocked,
                        rule: rule.to_owned(),
                        address: None,
                        bytes_sent: 0,
                        bytes_received: 0,
                        count: 1,
                    },
                )
                .unwrap();
            }
            let log = read_run_log(&paths.run_log_path(&run_id)).unwrap();
            assert!(log.problems.is_empty(), "{:?}", log.problems);
            show(&log)
        };

        let sentence = "The request came without a valid sign-in for the yard's proxy. Most programs ask again \
             with it.";
        let shown = shown_for(
            "run-no-sign-in",
            &[
                (1_100, "git.sandyard.internal", 80, "no-sign-in"),
                (1_200, "shop.example", 443, "no-sign-in"),
            ],
        );
        for line in [
            format!("  blocked  git.sandyard.internal, port 80, by nono. {sentence}\n"),
            format!("  blocked  shop.example, port 443, by nono. {sentence}\n"),
        ] {
            assert!(shown.contains(&line), "{shown}");
        }
        // The command is on a line of its own below the sentence, so check the whole text.
        assert!(!shown.contains("sandyard allow"), "{shown}");
        assert!(!shown.contains("npm 9.2"), "{shown}");

        let npm = "The request came without a valid sign-in for the yard's proxy. Most programs ask again \
             with it. npm 9.2 from apt on Ubuntu 24.04 and Debian 13 may never send that sign-in. The \
             owner of this computer can repair it outside the yard with: sudo npm install -g npm@10";
        let shown = shown_for(
            "run-npm-sign-in",
            &[(1_100, "registry.npmjs.org", 443, "no-sign-in")],
        );
        assert!(
            shown.contains(&format!(
                "  blocked  registry.npmjs.org, port 443, by nono. {npm}\n"
            )),
            "{shown}"
        );
        assert!(!shown.contains("sandyard allow"), "{shown}");

        let shown = shown_for(
            "run-route-ended",
            &[
                (
                    1_100,
                    "model.sandyard.internal",
                    80,
                    "route-connection-ended",
                ),
                (1_200, "other.sandyard.internal", 80, "nono"),
            ],
        );
        for line in [
            "  ended    model.sandyard.internal, port 80. This route of the run was there, but the \
             connection ended before the whole request or answer was through.\n",
            "  blocked  other.sandyard.internal, port 80, by nono. No route of this run has this \
             name and port. Routes are not allowed with `sandyard allow`.\n",
        ] {
            assert!(shown.contains(line), "{shown}");
        }
        assert_eq!(shown.matches("  blocked  ").count(), 1, "{shown}");

        let shown = shown_for("run-not-on-list", &[(1_100, "shop.example", 443, "nono")]);
        assert!(
            shown.contains("  blocked  shop.example, port 443, by nono. Not on the list.\n"),
            "{shown}"
        );
        assert!(
            shown.contains("To allow it from the next start: sandyard allow shop.example"),
            "{shown}"
        );
    }

    #[test]
    fn generated_log_lines_round_trip_and_reject_partial_events() {
        use crate::generated::{Inputs, checked_json, plain};
        use crate::types::Timestamp;

        let mut inputs = Inputs::new();
        inputs.case("");
        assert_eq!(read_events(b"").problems, ["The file is empty."]);
        let too_late = "10000-01-01T00:00:00.000Z";
        inputs.case(too_late);
        let reason = Timestamp::parse_rfc3339(too_late).unwrap_err();
        assert!(reason.contains("timestamp must match"));
        let schema = serde_json::from_str(include_str!("../docs/schema/log.json")).unwrap();
        let validator = jsonschema::validator_for(&schema).unwrap();
        let start = start_event(vec![]);
        let first = json_line(&start).unwrap();
        for i in 0..256 {
            let time = match i {
                0 => Timestamp::from_unix_ms(0),
                1 => Timestamp::from_unix_ms(253_402_300_799_999),
                _ => inputs.time(),
            };
            let text = inputs.text();
            inputs.case((time, &text));
            let event = LogEvent::Problem {
                time,
                message: escape_untrusted(text.as_bytes(), OTHER_TEXT_MAX_CHARS),
            };
            let line = json_line(&event).unwrap();
            plain(line.strip_suffix('\n').unwrap());
            let wire = crate::json::to_line(&event).unwrap();
            let json = checked_json(&validator, &wire);
            assert_eq!(serde_json::from_value::<LogEvent>(json).unwrap(), event);

            let mut bytes = first.as_bytes().to_vec();
            bytes.extend_from_slice(line.as_bytes());
            let log = read_events(&bytes);
            assert!(log.problems.is_empty(), "{:?}", log.problems);
            assert_eq!(log.events, [start.clone(), event]);
            for line in show(&log).split('\n') {
                plain(line);
            }

            let cut = 1 + inputs.below(line.len() - 1);
            inputs.case((time, &text, cut));
            bytes.truncate(first.len() + cut);
            let log = read_events(&bytes);
            assert_eq!(log.events, std::slice::from_ref(&start));
            assert_eq!(
                log.problems,
                ["Line 2 has no end, so it was not finished. It is ignored."]
            );

            // A complete line with a broken JSON object is different from an unfinished write.
            let broken = format!("{{!{i}}}\n");
            inputs.case(&broken);
            let log = read_events((first.clone() + &broken).as_bytes());
            assert_eq!(log.events, std::slice::from_ref(&start));
            assert_eq!(log.problems, ["Line 2 is damaged. It is ignored."]);

            inputs.case((time, &text, "escape"));
            let bad = LogEvent::Problem {
                time,
                message: format!("{text}\x1b"),
            };
            let log = read_events((first.clone() + &json_line(&bad).unwrap()).as_bytes());
            assert_eq!(log.events, std::slice::from_ref(&start));
            assert_eq!(log.problems, ["Line 2 is damaged. It is ignored."]);
        }
    }

    #[test]
    fn generated_connection_counts_fit_the_same_log_space() {
        let mut inputs = crate::generated::Inputs::new();
        let width = tail([0; 3]).len();
        for i in 0..512 {
            let numbers = if i == 0 {
                [u64::MAX; 3]
            } else {
                std::array::from_fn(|_| inputs.number())
            };
            inputs.case(numbers);
            let fields = tail(numbers);
            assert_eq!(fields.len(), width);
            let data: serde_json::Value = serde_json::from_str(&format!("{{{fields}")).unwrap();
            assert_eq!(data["bytes_sent"], numbers[0]);
            assert_eq!(data["bytes_received"], numbers[1]);
            assert_eq!(data["count"], numbers[2]);
        }
    }

    fn start_event(servers: Vec<AllowedServer>) -> LogEvent {
        LogEvent::Start {
            time: Timestamp::from_unix_ms(0),
            run_id: RunId::new("run-1").unwrap(),
            yard: YardId::new("yard-1").unwrap(),
            preset: None,
            version: "1".into(),
            allowed_servers: servers,
            limits: YardLimits::default(),
            worktree_id: None,
            shared_cpu_quota_percent: None,
            rules_checksum: String::new(),
        }
    }

    fn allowed(host: &str, until_stop: bool) -> LogEvent {
        LogEvent::ServerAllowed {
            time: Timestamp::from_unix_ms(1),
            host: host.into(),
            port: 443,
            until_stop,
        }
    }

    fn denied(host: &str) -> LogEvent {
        LogEvent::ServerDenied {
            time: Timestamp::from_unix_ms(2),
            host: host.into(),
            port: 443,
            cut: 0,
            reason: None,
        }
    }

    fn server(host: &str) -> AllowedServer {
        AllowedServer {
            host: host.into(),
            port: 443,
        }
    }

    #[test]
    fn an_old_server_allowed_line_without_until_stop_reads_as_ordinary() {
        let start = json_line(&start_event(vec![])).unwrap();
        let older = "{\"event\":\"server_allowed\",\"time\":\"1970-01-01T00:00:00.001Z\",\
                     \"host\":\"shop.example\",\"port\":443}\n";
        let mut bytes = start.into_bytes();
        bytes.extend_from_slice(older.as_bytes());
        let log = read_events(&bytes);
        assert!(log.problems.is_empty(), "{:?}", log.problems);
        let LogEvent::ServerAllowed { until_stop, .. } = &log.events[1] else {
            panic!("{:?}", log.events);
        };
        assert!(!*until_stop);
        // Written again, it has no `until_stop`.
        assert_eq!(
            json_line(&log.events[1]).unwrap(),
            "{\"event\":\"server_allowed\",\"time\":\"1970-01-01T00:00:00.001Z\",\"host\":\"shop.example\",\"port\":443}\n"
        );
    }

    #[test]
    fn an_ordinary_server_allowed_writes_the_same_bytes_as_before() {
        assert_eq!(
            json_line(&allowed("shop.example", false)).unwrap(),
            "{\"event\":\"server_allowed\",\"time\":\"1970-01-01T00:00:00.001Z\",\"host\":\"shop.example\",\"port\":443}\n"
        );
        assert_eq!(
            json_line(&allowed("shop.example", true)).unwrap(),
            "{\"event\":\"server_allowed\",\"time\":\"1970-01-01T00:00:00.001Z\",\"host\":\"shop.example\",\"port\":443,\"until_stop\":true}\n"
        );
    }

    /// A server that Sandyard closed itself is not shown as a `deny`, and its line in the file
    /// says why. An ordinary `deny` writes the same bytes as before, and reads as one.
    #[test]
    fn a_closing_by_sandyard_itself_is_not_shown_as_a_deny() {
        let ordinary = "{\"event\":\"server_denied\",\"time\":\"1970-01-01T00:00:00.002Z\",\
                        \"host\":\"shop.example\",\"port\":443,\"cut\":0}\n";
        assert_eq!(json_line(&denied("shop.example")).unwrap(), ordinary);
        let mut by_sandyard = denied("shop.example");
        let LogEvent::ServerDenied { reason, cut, .. } = &mut by_sandyard else {
            unreachable!()
        };
        (*reason, *cut) = (Some(ClosedReason::ExclusionsUnread), 1);
        let line = json_line(&by_sandyard).unwrap();
        assert!(
            line.ends_with(",\"cut\":1,\"reason\":\"exclusions-unread\"}\n"),
            "{line}"
        );

        let mut bytes = json_line(&start_event(vec![])).unwrap().into_bytes();
        bytes.extend_from_slice(ordinary.as_bytes());
        bytes.extend_from_slice(line.as_bytes());
        let log = read_events(&bytes);
        assert!(log.problems.is_empty(), "{:?}", log.problems);
        assert_eq!(log.events[1..], [denied("shop.example"), by_sandyard]);
        let shown = show(&log);
        assert!(
            shown.contains("  deny   shop.example, port 443. 0 open connections ended.\n"),
            "{shown}"
        );
        assert!(
            shown.contains(
                "  closed shop.example, port 443, by Sandyard: it could not read your \
                 exclusions. 1 open connection ended.\n"
            ),
            "{shown}"
        );
        assert_eq!(shown.matches("  deny ").count(), 1, "{shown}");
    }

    #[test]
    fn the_four_rules_of_the_until_stop_mark() {
        let mut state = ServerState::default();
        state.apply(&start_event(vec![server("shop.example")]));
        assert_eq!(state.servers(), Some(&[server("shop.example")][..]));
        assert!(state.until_stop_servers().is_empty());

        // `until_stop: true` for a server that is not on the list: added and marked.
        state.apply(&allowed("extra.example", true));
        assert_eq!(
            state.servers(),
            Some(&[server("shop.example"), server("extra.example")][..])
        );
        assert_eq!(state.until_stop_servers(), &[server("extra.example")]);

        // An ordinary `allow` for a marked server: the mark goes, the server stays.
        state.apply(&allowed("extra.example", false));
        assert_eq!(
            state.servers(),
            Some(&[server("shop.example"), server("extra.example")][..])
        );
        assert!(state.until_stop_servers().is_empty());

        // `until_stop: true` for a server already on the list without a mark: no mark.
        state.apply(&allowed("shop.example", true));
        assert!(state.until_stop_servers().is_empty());

        // Marked again, then denied: the server and its mark go.
        state.apply(&allowed("other.example", true));
        assert_eq!(state.until_stop_servers(), &[server("other.example")]);
        state.apply(&denied("other.example"));
        assert_eq!(
            state.servers(),
            Some(&[server("shop.example"), server("extra.example")][..])
        );
        assert!(state.until_stop_servers().is_empty());

        // Denying a marked server that is also on the start list removes both.
        state.apply(&allowed("shop.example", true));
        assert!(state.until_stop_servers().is_empty());
        state.apply(&denied("shop.example"));
        assert_eq!(state.servers(), Some(&[server("extra.example")][..]));
    }

    #[test]
    fn the_summary_names_the_marked_servers_and_says_when_the_access_ends() {
        let log = RunLog {
            events: vec![
                start_event(vec![server("shop.example")]),
                allowed("extra.example", true),
            ],
            problems: Vec::new(),
        };
        let shown = show(&log);
        assert!(
            shown.contains(
                "1970-01-01T00:00:00.001Z  allow  extra.example, port 443, until this run stops.\n"
            ),
            "{shown}"
        );
        assert!(
            shown.contains(
                "Open only until this run stops: extra.example:443. This access ends when the run stops.\n"
            ),
            "{shown}"
        );
        // An ordinary `allow` keeps its words and names no marked server.
        let log = RunLog {
            events: vec![start_event(vec![]), allowed("extra.example", false)],
            problems: Vec::new(),
        };
        let shown = show(&log);
        assert!(
            shown.contains(
                "1970-01-01T00:00:00.001Z  allow  extra.example, port 443, while the yard runs.\n"
            ),
            "{shown}"
        );
        assert!(!shown.contains("Open only until this run stops"), "{shown}");
        // After the end nothing is open any more. The line of the `allow` itself stays.
        let mut ended = RunLog {
            events: vec![start_event(vec![]), allowed("extra.example", true)],
            problems: Vec::new(),
        };
        ended.events.push(LogEvent::End {
            time: Timestamp::from_unix_ms(2),
            reason: EndReason::CommandExited,
            memory_cause: None,
            memory_unwritten: None,
            exit_code: Some(0),
            nono_audit: NonoAuditStatus::Intact,
        });
        let shown = show(&ended);
        assert!(shown.contains("until this run stops.\n"), "{shown}");
        assert!(!shown.contains("Open only until this run stops"), "{shown}");
    }

    /// Whoever has the yard, also while its first copy is made, may still write the end. The way to
    /// the data leads over a link, as with a home on another disk.
    #[test]
    fn a_log_without_a_last_line_says_that_its_run_has_ended_when_nobody_has_the_yard() {
        const GOES_ON: &str = "This log has no last line. The run goes on, or it was killed.\n";
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let start = start_event(vec![]);
        let LogEvent::Start { run_id, yard, .. } = &start else {
            unreachable!()
        };
        let mut writer = open_run_log(&paths, run_id).unwrap();
        record_event(&mut writer, start.clone()).unwrap();
        record_event(&mut writer, allowed("extra.example", true)).unwrap();
        drop(writer);
        let log = read_run_log(&paths.run_log_path(run_id)).unwrap();
        let ended = |asked| ended_without_a_last_line(&paths, &log, asked, |_| Ok(None));

        data_behind_a_link(dir.path());
        let real = crate::yards::resolved(&paths).unwrap().yards_dir;
        assert_ne!(real, paths.yards_dir);
        ensure_private_dir(&real).unwrap();
        for name in [format!(".tmp-{yard}"), yard.to_string()] {
            let dir = real.join(name);
            ensure_private_dir(&dir).unwrap();
            let mut lock = File::options();
            lock.write(true).create_new(true).mode(0o600);
            let lock = lock.open(dir.join(".lock")).unwrap();
            assert!(ended(None).is_some());
            lock.lock().unwrap();
            assert!(ended(None).is_none(), "{dir:?}");
            lock.unlock().unwrap();
        }
        // The service still runs, or systemd does not answer.
        for kind in [RefusalKind::YardRunning, RefusalKind::LimitsNotEnforced] {
            let service = |_: &_| Err(Refusal::new(kind, "no end"));
            assert!(ended_without_a_last_line(&paths, &log, None, service).is_none());
        }
        let another = RunId::new("another").unwrap();
        assert!(ended(Some(&another)).is_none());

        let shown = show_as(&ended(Some(run_id)).unwrap(), true);
        let last = "This log has no last line. The run has ended, and nobody could write why.\n";
        assert!(shown.ends_with(last), "{shown}");
        assert!(!shown.contains("Open only until this run stops"), "{shown}");
        assert!(show(&log).ends_with(GOES_ON));

        // The end came after the first look at the log.
        finish_run_log(&paths, run_id, EndReason::StoppedByOwner, None).unwrap();
        assert!(ended(None).is_none());
    }

    #[test]
    fn a_live_log_without_an_end_says_allow_opens_the_name_at_once() {
        let access = |live| LogEvent::Access {
            time: Timestamp::from_unix_ms(1),
            live,
            variables: vec![],
            routes: vec![],
            ports: vec![],
            settings: None,
        };
        let blocked = LogEvent::Connection {
            time: Timestamp::from_unix_ms(2),
            source: EventSource::Filter,
            host: "shop.example".into(),
            port: 443,
            decision: ConnectionDecision::Blocked,
            rule: "not-on-list".into(),
            address: None,
            bytes_sent: 0,
            bytes_received: 0,
            count: 1,
        };
        let running = RunLog {
            events: vec![start_event(vec![]), access(true), blocked.clone()],
            problems: Vec::new(),
        };
        let shown = show(&running);
        assert!(
            shown.contains(
                "To allow it at once, while this --live yard runs: sandyard allow shop.example"
            ),
            "{shown}"
        );
        assert!(!shown.contains("from the next start"), "{shown}");

        let mut ended = running;
        ended.events.push(LogEvent::End {
            time: Timestamp::from_unix_ms(3),
            reason: EndReason::StoppedByOwner,
            memory_cause: None,
            memory_unwritten: None,
            exit_code: None,
            nono_audit: NonoAuditStatus::Intact,
        });
        let shown = show(&ended);
        assert!(
            shown.contains("To allow it from the next start: sandyard allow shop.example"),
            "{shown}"
        );
        assert!(
            !shown.contains("at once, while this --live yard runs"),
            "{shown}"
        );

        let ordinary = RunLog {
            events: vec![start_event(vec![]), access(false), blocked],
            problems: Vec::new(),
        };
        let shown = show(&ordinary);
        assert!(
            shown.contains("To allow it from the next start: sandyard allow shop.example"),
            "{shown}"
        );
    }

    #[test]
    fn memory_cause_is_backward_and_forward_compatible_with_0_4_logs() {
        // 1. A 0.4 log line has no `memory_cause` field -> parses cleanly with `None`.
        let v04 = r#"{"event":"end","time":"2026-12-15T01:02:03.000Z","reason":"memory-limit-exceeded","exit_code":null,"nono_audit":{"state":"intact"}}"#;
        let parsed = believed(v04.as_bytes()).expect("0.4 end event must parse");
        assert!(matches!(
            parsed,
            LogEvent::End {
                reason: EndReason::MemoryLimitExceeded,
                memory_cause: None,
                ..
            }
        ));
        let shown = show(&RunLog {
            events: vec![parsed],
            problems: Vec::new(),
        });
        assert!(
            shown.contains("  end    The yard was ended because memory ran out\n"),
            "{shown}"
        );

        // 2. A 0.5 end event with `memory_cause` still carries `memory-limit-exceeded` and is
        //    readable by a 0.4-shaped struct without `memory_cause`.
        #[derive(serde::Deserialize, PartialEq, Debug)]
        #[serde(tag = "event", rename_all = "snake_case")]
        enum V04Event {
            End {
                time: Timestamp,
                reason: EndReason,
                exit_code: Option<i32>,
                nono_audit: NonoAuditStatus,
            },
        }
        let v05 = LogEvent::End {
            time: Timestamp::from_unix_ms(9_000),
            reason: EndReason::MemoryLimitExceeded,
            memory_cause: Some(MemoryCause::ForOtherYards),
            memory_unwritten: None,
            exit_code: None,
            nono_audit: NonoAuditStatus::Intact,
        };
        let wire = serde_json::to_string(&v05).unwrap();
        assert!(
            wire.contains(r#""reason":"memory-limit-exceeded""#),
            "{wire}"
        );
        assert!(
            wire.contains(r#""memory_cause":"for-other-yards""#),
            "{wire}"
        );
        let read_by_04: V04Event = serde_json::from_str(&wire).unwrap();
        assert_eq!(
            read_by_04,
            V04Event::End {
                time: Timestamp::from_unix_ms(9_000),
                reason: EndReason::MemoryLimitExceeded,
                exit_code: None,
                nono_audit: NonoAuditStatus::Intact,
            }
        );

        // 3. Ordinary exits omit `memory_cause`, and a bogus `memory_cause` on a non-memory end is
        //    refused by `believed`.
        let ordinary = serde_json::to_string(&LogEvent::End {
            time: Timestamp::from_unix_ms(9_000),
            reason: EndReason::CommandExited,
            memory_cause: None,
            memory_unwritten: None,
            exit_code: Some(0),
            nono_audit: NonoAuditStatus::Intact,
        })
        .unwrap();
        assert!(!ordinary.contains("memory_cause"), "{ordinary}");
        let bogus = r#"{"event":"end","time":"2026-12-15T01:02:03.000Z","reason":"command-exited","memory_cause":"own-limit","exit_code":0,"nono_audit":{"state":"intact"}}"#;
        assert!(believed(bogus.as_bytes()).is_none());

        // 4. Every MemoryCause renders a distinct human line in `sandyard log`, and Unknown says
        //    "cannot be known".
        for (cause, needle) in [
            (MemoryCause::OwnLimit, "own memory limit"),
            (MemoryCause::ForOtherYards, "guaranteed part"),
            (MemoryCause::ForComputer, "computer had too little memory"),
            (
                MemoryCause::ForComputer,
                "a slow disk that still has much to write",
            ),
            (MemoryCause::BeforeMemoryGuard, "waited too long for memory"),
            (MemoryCause::SharedLimit, "shared memory limit"),
            (MemoryCause::MemoryGuard, "systemd-oomd"),
            (MemoryCause::Computer, "computer ran out of memory"),
            (MemoryCause::Unknown, "cannot be known"),
        ] {
            let line = end_reason_with_cause(&EndReason::MemoryLimitExceeded, Some(cause));
            assert!(line.contains(needle), "{cause:?}: {line}");
        }
    }

    #[test]
    fn a_log_names_unwritten_file_data_and_an_older_one_is_read_as_before() {
        let line = |cause: &str, more: &str| {
            format!(
                r#"{{"event":"end","time":"2026-12-15T01:02:03.000Z","reason":"memory-limit-exceeded","memory_cause":"{cause}"{more},"exit_code":null,"nono_audit":{{"state":"intact"}}}}"#
            )
        };
        let shown = |event: &LogEvent| {
            show(&RunLog {
                events: vec![event.clone()],
                problems: Vec::new(),
            })
        };
        // 1. A line of 0.7 has no such number, and keeps its words. It is also written as before.
        let old = line("own-limit", "");
        let parsed = believed(old.as_bytes()).expect("the end of 0.7 must parse");
        assert!(matches!(
            parsed,
            LogEvent::End {
                memory_cause: Some(MemoryCause::OwnLimit),
                memory_unwritten: None,
                ..
            }
        ));
        assert_eq!(json_line(&parsed).unwrap().trim_end(), old);
        let words = "  end    The yard was ended because it reached its own memory limit";
        assert!(shown(&parsed).contains(&format!("{words}\n")));
        // 2. With the number it comes back as it was written, and `sandyard log` says it.
        let new = line("own-limit", r#","memory_unwritten":503316480"#);
        let parsed = believed(new.as_bytes()).expect("the end of 0.8 must parse");
        assert_eq!(json_line(&parsed).unwrap().trim_end(), new);
        let text = shown(&parsed);
        let more = " (shortly before, 480.0 MiB of its memory was file data that was not yet written to the disk)\n";
        assert!(text.contains(&format!("{words}{more}")), "{text}");
        // 3. No other cause can have it, so nobody believes such a line.
        for cause in ["shared-limit", "computer", "unknown"] {
            assert!(believed(line(cause, "").as_bytes()).is_some(), "{cause}");
            let wrong = line(cause, r#","memory_unwritten":503316480"#);
            assert!(believed(wrong.as_bytes()).is_none(), "{cause}");
        }
    }

    #[test]
    fn the_last_line_of_a_killed_supervisor_keeps_unwritten_file_data() {
        use MemoryCause::{OwnLimit, SharedLimit};
        let dir = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(&dir.path().canonicalize().unwrap());
        let yard = YardId::new("yard-1").unwrap();
        for (n, cause, unwritten, kept) in [
            (1, OwnLimit, Some(5), Some(5)),
            (2, OwnLimit, None, None),
            (3, SharedLimit, Some(5), None),
        ] {
            let run = gen_run_id(n);
            drop(write_start_log(&paths, &run, &yard));
            let reason = EndReason::MemoryLimitExceeded;
            finish_run_log_with_cause(&paths, &run, reason, Some(cause), unwritten, None).unwrap();
            let log = paths.run_log_path(&run);
            let events = read_run_log(&log).unwrap().events;
            assert_eq!(end_with_cause_of(&events), Some((reason, Some(cause))));
            assert_eq!(unwritten_in(&log), kept, "{cause:?}");
        }
    }

    fn gen_run_id(n: u64) -> RunId {
        RunId::new(format!("20261226T0800{:02}-000-{n:08x}", n % 60)).unwrap()
    }

    fn write_start_log(paths: &SandyardPaths, run: &RunId, yard: &YardId) -> LogWriter {
        let mut writer = open_run_log(paths, run).unwrap();
        record_event(
            &mut writer,
            LogEvent::Start {
                time: Timestamp::from_unix_ms(1_000),
                run_id: run.clone(),
                yard: yard.clone(),
                preset: None,
                version: "0.6.0".into(),
                allowed_servers: vec![],
                limits: crate::types::YardLimits::default(),
                worktree_id: None,
                shared_cpu_quota_percent: None,
                rules_checksum: String::new(),
            },
        )
        .unwrap();
        writer
    }

    #[test]
    fn the_log_of_a_test_is_marked_and_never_the_newest_of_its_yard() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(&tmp.path().canonicalize().unwrap());
        let yard = YardId::new("yard-1").unwrap();
        let start = |run: &RunId, ms: u64| {
            let mut writer = open_run_log(&paths, run).unwrap();
            let LogEvent::Start { limits, .. } = start_event(vec![]) else {
                unreachable!()
            };
            let start = LogEvent::Start {
                time: Timestamp::from_unix_ms(ms),
                run_id: run.clone(),
                yard: yard.clone(),
                worktree_id: None,
                preset: None,
                version: "0.7.0".into(),
                allowed_servers: vec![],
                limits,
                shared_cpu_quota_percent: None,
                rules_checksum: String::new(),
            };
            record_event(&mut writer, start.clone()).unwrap();
            drop(writer);
            (start, fs::read_to_string(paths.run_log_path(run)).unwrap())
        };
        let (run, test) = (gen_run_id(1), gen_run_id(2));
        let (_, line) = start(&run, 1_000);
        assert!(!line.contains("\"test\""), "{line}");
        crate::folders::ensure_private_dir(&paths.test_dir(&test)).unwrap();
        let (event, line) = start(&test, 2_000);
        assert!(line.ends_with(",\"test\":true}\n"), "{line}");
        // 0.5 and 0.6 read it so, and a command that is asked for this run.
        assert_eq!(serde_json::from_str::<LogEvent>(&line).unwrap(), event);
        let log = read_run_log(&paths.run_log_path(&test)).unwrap();
        assert_eq!((log.events, log.problems), (vec![event], vec![]));

        let newest = [newest_log, crate::follow::newest_log].map(|newest| newest(&paths, &yard));
        for newest in newest {
            assert_eq!(newest.unwrap(), (paths.run_log_path(&run), 0));
        }
        // The mark alone makes the difference.
        let file = paths.run_log_path(&test);
        fs::write(&file, line.replace(",\"test\":true", "")).unwrap();
        for newest in [newest_log, crate::follow::newest_log] {
            assert_eq!(newest(&paths, &yard).unwrap(), (file.clone(), 0));
        }
        // The last line comes later, perhaps from a cleanup, and does not change the first one.
        fs::write(&file, &line).unwrap();
        assert!(finish_run_log(&paths, &test, EndReason::SupervisorError, None).unwrap());
        assert!(fs::read_to_string(&file).unwrap().starts_with(&line));
        assert_eq!(
            newest_log(&paths, &yard).unwrap().0,
            paths.run_log_path(&run)
        );
    }

    #[test]
    fn newest_log_skips_genuine_task_outputs_but_counts_unrelated_links_and_folders() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(tmp.path());
        let yard = YardId::new("yard-1").unwrap();
        let run = gen_run_id(1);
        drop(write_start_log(&paths, &run, &yard));

        // Regular `<generated-run-id>.output` with its matching `.jsonl` log is skipped.
        fs::write(run_output_path(&paths, &run), "agent output\n").unwrap();
        let (found, strange) = newest_log(&paths, &yard).unwrap();
        assert_eq!(found, paths.run_log_path(&run));
        assert_eq!(strange, 0);

        // Unrelated owner file `notes.output` is NOT skipped (counts as strange).
        fs::write(paths.logs_dir.join("notes.output"), "owner notes\n").unwrap();
        let (_, strange) = newest_log(&paths, &yard).unwrap();
        assert_eq!(strange, 1);

        // A generated-format `.output` without a matching `.jsonl` log stays strange too.
        let orphan = gen_run_id(2);
        fs::write(run_output_path(&paths, &orphan), "saved copy\n").unwrap();
        let (_, strange) = newest_log(&paths, &yard).unwrap();
        assert_eq!(strange, 2);

        // A symlink with `<generated-run-id>.output` stays strange.
        let target = tmp.path().join("outside");
        fs::write(&target, "secret").unwrap();
        let link_run = gen_run_id(3);
        drop(write_start_log(&paths, &link_run, &yard));
        symlink(&target, run_output_path(&paths, &link_run)).unwrap();
        let (_, strange) = newest_log(&paths, &yard).unwrap();
        assert_eq!(strange, 3);

        // A directory with `<generated-run-id>.output` stays strange too.
        let dir_run = gen_run_id(4);
        drop(write_start_log(&paths, &dir_run, &yard));
        fs::create_dir(run_output_path(&paths, &dir_run)).unwrap();
        let (_, strange) = newest_log(&paths, &yard).unwrap();
        assert_eq!(strange, 4);
    }

    #[test]
    fn a_failed_create_keeps_the_previous_task_output() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(tmp.path());
        let yard = YardId::new("yard-1").unwrap();
        let (old, new) = (gen_run_id(1), gen_run_id(2));
        drop(write_start_log(&paths, &old, &yard));
        drop(write_start_log(&paths, &new, &yard));
        let prior = run_output_path(&paths, &old);
        let next = run_output_path(&paths, &new);
        fs::write(&prior, b"saved").unwrap();
        let create = || open_task_output_file_with(&paths, &new, 1, |_| false, &mut Vec::new());
        fs::create_dir(&next).unwrap();
        assert!(create().is_none());
        assert_eq!(fs::read(&prior).unwrap(), b"saved");
        fs::remove_dir(&next).unwrap();
        assert!(create().is_some());
        assert!(next.is_file() && !prior.exists());
    }

    #[test]
    fn prune_task_outputs_keeps_twenty_skips_active_unrelated_saved_copies_and_serializes() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(tmp.path());
        ensure_private_dir(&paths.logs_dir).unwrap();
        let yard = YardId::new("yard-1").unwrap();

        // Plant 25 genuine `<generated>.output` files with matching `.jsonl` logs (1 oldest .. 25 newest).
        let base_time = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let mut active_guard = None;
        for i in 1..=25u64 {
            let run = gen_run_id(i);
            let writer = write_start_log(&paths, &run, &yard);
            if i == 1 {
                active_guard = Some(writer);
            } else {
                drop(writer);
            }
            let path = run_output_path(&paths, &run);
            let file = File::create(&path).unwrap();
            let mtime = base_time + std::time::Duration::from_secs(i * 10);
            file.set_modified(mtime).unwrap();
        }
        let active_run = gen_run_id(1);

        // Plant an unrelated owner file (`notes.output`) and a saved copy with a generated name
        // but NO matching `.jsonl` log, both older than all 25 runs: neither may be removed!
        let older = base_time - std::time::Duration::from_secs(3600);
        let notes = paths.logs_dir.join("notes.output");
        File::create(&notes).unwrap().set_modified(older).unwrap();
        let saved_copy = run_output_path(&paths, &gen_run_id(99));
        File::create(&saved_copy)
            .unwrap()
            .set_modified(older)
            .unwrap();

        // Plant a symlink and a directory with genuine run names + logs; neither may be removed.
        let outside = tmp.path().join("keep-me");
        fs::write(&outside, "important").unwrap();
        let link_run = gen_run_id(50);
        drop(write_start_log(&paths, &link_run, &yard));
        let link = run_output_path(&paths, &link_run);
        symlink(&outside, &link).unwrap();
        let dir_run = gen_run_id(51);
        drop(write_start_log(&paths, &dir_run, &yard));
        let folder = run_output_path(&paths, &dir_run);
        fs::create_dir(&folder).unwrap();

        let new_run = gen_run_id(26);
        drop(write_start_log(&paths, &new_run, &yard));
        let mut warn = Vec::new();
        let opened = open_task_output_file(&paths, &new_run, &mut warn);
        assert!(opened.is_some());
        assert!(warn.is_empty(), "{}", String::from_utf8_lossy(&warn));
        drop(opened);

        // active_run (1) + runs 8..=25 (18 newest) + new_run (26) = 20 genuine outputs kept.
        assert!(
            run_output_path(&paths, &active_run).exists(),
            "active run output was deleted"
        );
        for i in 2..=7 {
            assert!(
                !run_output_path(&paths, &gen_run_id(i)).exists(),
                "old run {i} should have been pruned"
            );
        }
        for i in 8..=26 {
            assert!(
                run_output_path(&paths, &gen_run_id(i)).exists(),
                "newer run {i} should have been kept"
            );
        }
        // Unrelated file, saved copy without log, symlink, its target, and directory are untouched.
        assert!(notes.is_file(), "unrelated notes.output was deleted");
        assert!(saved_copy.is_file(), "saved copy without log was deleted");
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(fs::read_to_string(&outside).unwrap(), "important");
        assert!(folder.is_dir());

        // Concurrent opens from 4 threads starting at 20 files serialize under the directory lock
        // so at most 20 genuine `.output` files remain after all threads finish.
        drop(active_guard);
        let mut handles = Vec::new();
        for n in 27..=30u64 {
            let run = gen_run_id(n);
            drop(write_start_log(&paths, &run, &yard));
            let paths = paths.clone();
            handles.push(std::thread::spawn(move || {
                let mut w = Vec::new();
                let f = open_task_output_file(&paths, &run, &mut w);
                assert!(f.is_some());
                assert!(w.is_empty(), "{}", String::from_utf8_lossy(&w));
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let dir = ensure_private_dir(&paths.logs_dir).unwrap();
        let genuine_count = fs::read_dir(dir.fd_path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| task_output_run_id(&dir, &e.file_name()).is_some())
            .count();
        assert!(
            genuine_count <= MAX_TASK_OUTPUT_FILES,
            "concurrent opens left {genuine_count} > {MAX_TASK_OUTPUT_FILES}"
        );
        assert!(notes.is_file());
        assert!(saved_copy.is_file());

        // When removal fails (read-only logs dir), it warns with a fixed sentence and does not fail.
        fs::set_permissions(&paths.logs_dir, Permissions::from_mode(0o500)).unwrap();
        let mut warn = Vec::new();
        let next_run = gen_run_id(31);
        prune_task_outputs_with(
            &paths,
            &next_run,
            MAX_TASK_OUTPUT_FILES,
            |_| false,
            &mut warn,
        );
        fs::set_permissions(&paths.logs_dir, Permissions::from_mode(0o700)).unwrap();
        let warn_text = String::from_utf8(warn).unwrap();
        assert!(
            warn_text.contains("could not remove an old task output file"),
            "{warn_text:?}"
        );
        assert!(
            !warn_text.contains(tmp.path().to_str().unwrap()),
            "{warn_text:?}"
        );

        // Held logs directory lock (paused caller A): B times out quickly, warns once, skips
        // pruning (existing files stay), and still opens its own output file.
        let holder = File::open(&paths.logs_dir).unwrap();
        holder.lock().unwrap();
        let count_before = fs::read_dir(&paths.logs_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| task_output_run_id(&dir, &e.file_name()).is_some())
            .count();
        let blocked_run = gen_run_id(32);
        drop(write_start_log(&paths, &blocked_run, &yard));
        let mut lock_warn = Vec::new();
        let started = std::time::Instant::now();
        let opened = open_task_output_file_with(
            &paths,
            &blocked_run,
            MAX_TASK_OUTPUT_FILES,
            |_| false,
            &mut lock_warn,
        );
        let took = started.elapsed();
        assert!(
            opened.is_some(),
            "must still open output file while lock is held"
        );
        assert!(took < std::time::Duration::from_secs(3), "took {took:?}");
        let lock_warn_text = String::from_utf8(lock_warn).unwrap();
        assert!(
            lock_warn_text.contains("could not remove an old task output file"),
            "{lock_warn_text:?}"
        );
        let count_after = fs::read_dir(&paths.logs_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| task_output_run_id(&dir, &e.file_name()).is_some())
            .count();
        assert_eq!(
            count_after,
            count_before + 1,
            "must skip pruning when lock is held"
        );
        drop(holder);
    }

    #[test]
    fn a_log_names_the_project_of_its_yard_in_the_allow_command() {
        let _guard = crate::yards::FORK_GUARD.write().unwrap();
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        fs::create_dir_all(&target).unwrap();
        let tmp = tempfile::tempdir_in(&target).unwrap();
        let base = tmp.path();
        let paths = SandyardPaths::with_base(base);
        let init_repo = |path: &Path| {
            fs::create_dir_all(path).unwrap();
            let git = |args: &[&str]| {
                let out = crate::handover::fixtures::limited_git()
                    .arg("-C")
                    .arg(path)
                    .args(args)
                    .output()
                    .unwrap();
                assert!(out.status.success(), "{out:?}");
            };
            git(&["init", "-q", "-b", "main"]);
            fs::write(path.join("README"), "hi\n").unwrap();
            git(&["add", "README"]);
            git(&[
                "-c",
                "user.name=a",
                "-c",
                "user.email=a@example.com",
                "commit",
                "-q",
                "-m",
                "init",
            ]);
        };
        let project_a = base.join("client-a/app");
        let project_b = base.join("client-b/app");
        init_repo(&project_a);
        init_repo(&project_b);

        let id_b = identify_project(&project_b).unwrap();
        let yard_b = YardId::new("claude-2").unwrap();
        let (stage, lock) = crate::yards::acquire_yard(&paths, &id_b, None, Some(&yard_b)).unwrap();
        let layout_b = crate::yards::finalize_staging_yard(&stage).unwrap();
        let run = RunId::new("run-b").unwrap();
        crate::yards::begin_run(&layout_b.yard_dir, &lock, &run, &id_b).unwrap();
        let mut writer = open_run_log(&paths, &run).unwrap();
        record_event(
            &mut writer,
            LogEvent::Start {
                // After this run the clock went back by an hour: no time of a file can say which yard is older.
                time: Timestamp::from_unix_ms(Timestamp::now().unix_ms() + 3_600_000),
                run_id: run.clone(),
                yard: yard_b.clone(),
                worktree_id: None,
                preset: None,
                version: "0.9.0".into(),
                allowed_servers: Vec::new(),
                limits: YardLimits::default(),
                shared_cpu_quota_percent: None,
                rules_checksum: String::new(),
            },
        )
        .unwrap();
        record_event(
            &mut writer,
            LogEvent::Connection {
                time: Timestamp::from_unix_ms(2_000),
                source: EventSource::Nono,
                host: "api.vendor.example".into(),
                port: 443,
                decision: ConnectionDecision::Blocked,
                rule: "nono".into(),
                address: None,
                bytes_sent: 0,
                bytes_received: 0,
                count: 1,
            },
        )
        .unwrap();
        drop(writer);
        finish_run_log(&paths, &run, EndReason::CommandExited, Some(0)).unwrap();
        crate::yards::end_run(&layout_b.yard_dir, &lock, &run).unwrap();
        drop(lock);
        drop(_guard);

        // The control: in its own project the log is shown.
        crate::printed::set(crate::printed::Place::default());
        crate::printed::set_project(Some(&project_b));
        let own = summary(&paths, Some(&project_b), Some(&yard_b), None).map(|(l, _)| show(&l));
        assert!(
            own.as_ref()
                .is_ok_and(|text| text.contains("sandyard allow api.vendor.example"))
        );

        // `--project` names another project, as with `diff`, `result` or `allow`: refused, for `--yard`
        // and `--run`, and also by `--follow`.
        for run_id in [None, Some(&run)] {
            crate::printed::set(crate::printed::Place::default());
            crate::printed::set_project(Some(&project_a));
            let refused = summary(&paths, Some(&project_a), Some(&yard_b), run_id).map(|_| ());
            let refused = refused.unwrap_err();
            let root = crate::escape::shell_name(project_b.as_os_str().as_encoded_bytes());
            let given = crate::escape::shell_name(project_a.as_os_str().as_encoded_bytes());
            assert_eq!(
                refused.message,
                format!(
                    "The yard claude-2 belongs to the project in {root}, and `--project {given}` names another one."
                )
            );
            // Moving to that folder would not help while `--project` names another one.
            let hint = format!("Leave out `--project`, or give `--project {root}`.");
            assert_eq!(refused.hint.as_deref(), Some(hint.as_str()));
            let yard = run_id.is_none().then_some(&yard_b);
            let followed =
                crate::follow::run_follow_command(&paths, Some(&project_a), yard, run_id, true);
            assert_eq!(followed.unwrap_err().message, refused.message);
        }

        // Without `--project`, in another project (the one of this test), the command names the project and
        // the yard. A folder that is no project takes the same way, but every folder here lies in one.
        crate::printed::set(crate::printed::Place::default());
        let (elsewhere, _) = summary(&paths, None, Some(&yard_b), None).unwrap();
        let elsewhere = show(&elsewhere);
        crate::printed::set(crate::printed::Place::default());
        let root = crate::escape::shell_name(project_b.as_os_str().as_encoded_bytes());
        // Its project has this one yard, so `--project` is enough.
        let wanted = format!("sandyard allow api.vendor.example --project {root}\n");
        assert!(elsewhere.contains(&wanted), "{elsewhere}");
        assert_eq!(withheld_line(), None);

        // Without proof of the project, the log stays readable, names no such command and says why: after the
        // project has moved, also with `--project` of another project, and after the yard is gone.
        let unproven = |project: Option<&Path>| {
            crate::printed::set(crate::printed::Place::default());
            crate::printed::set_project(project);
            let (log, _) = summary(&paths, project, None, Some(&run)).unwrap();
            let (text, why) = (show(&log), withheld_line());
            crate::printed::set(crate::printed::Place::default());
            assert!(text.contains("blocked  api.vendor.example"), "{text}");
            assert!(!text.contains("sandyard allow"), "{text}");
            why.unwrap()
        };
        let moved = base.join("client-b/moved");
        fs::rename(&project_b, &moved).unwrap();
        for project in [None, Some(project_a.as_path())] {
            let why = unproven(project);
            assert!(
                why.contains(
                    "because its project is no longer in the folder that the yard records"
                ),
                "{why}"
            );
        }
        fs::rename(&moved, &project_b).unwrap();
        fs::remove_dir_all(&layout_b.yard_dir).unwrap();
        assert!(unproven(None).contains("because its yard is gone or cannot be read"));
        // A new yard of that name in A is not the yard of the run, whatever the clock says: it records
        // only its own runs.
        let id_a = identify_project(&project_a).unwrap();
        let (stage, lock) = crate::yards::acquire_yard(&paths, &id_a, None, Some(&yard_b)).unwrap();
        let layout_a = crate::yards::finalize_staging_yard(&stage).unwrap();
        let own = RunId::new("run-a").unwrap();
        crate::yards::begin_run(&layout_a.yard_dir, &lock, &own, &id_a).unwrap();
        crate::yards::end_run(&layout_a.yard_dir, &lock, &own).unwrap();
        drop(lock);
        for project in [None, Some(project_a.as_path()), Some(project_b.as_path())] {
            let why = unproven(project);
            assert!(
                why.contains("its yard does not record this run as its latest one"),
                "{why}"
            );
        }
        // A copy of the log under the name of the run of that yard names another run, so it proves nothing.
        fs::copy(paths.run_log_path(&run), paths.run_log_path(&own)).unwrap();
        crate::printed::set(crate::printed::Place::default());
        let (log, _) = summary(&paths, None, None, Some(&own)).unwrap();
        let (text, why) = (show(&log), withheld_line());
        crate::printed::set(crate::printed::Place::default());
        assert!(!text.contains("sandyard allow"), "{text}");
        assert!(
            why.unwrap()
                .contains("the log does not say whose run it was")
        );
    }

    /// `--run` from another project (this repository), for a project with two yards: the printed command
    /// names the project and the yard of the run. The same words in the project itself would be refused
    /// without `--yard`. A folder that is no project takes the same way, but every folder here lies in one.
    #[test]
    fn a_log_by_its_run_names_the_project_and_the_yard_of_a_project_with_two_yards() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        fs::create_dir_all(&target).unwrap();
        let tmp = tempfile::tempdir_in(&target).unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let paths = SandyardPaths::with_base(&base);
        let project = base.join("proj-b");
        for dir in [".git/objects", ".git/refs"] {
            fs::create_dir_all(project.join(dir)).unwrap();
        }
        fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let identity = identify_project(&project).unwrap();
        let run = RunId::new("run-b1").unwrap();
        for name in ["b1", "b2"] {
            let id = YardId::new(name).unwrap();
            let (stage, lock) =
                crate::yards::acquire_yard(&paths, &identity, None, Some(&id)).unwrap();
            let layout = crate::yards::finalize_staging_yard(&stage).unwrap();
            if name == "b1" {
                crate::yards::begin_run(&layout.yard_dir, &lock, &run, &identity).unwrap();
                crate::yards::end_run(&layout.yard_dir, &lock, &run).unwrap();
            }
            drop(lock);
        }
        let mut writer = open_run_log(&paths, &run).unwrap();
        record_event(
            &mut writer,
            LogEvent::Start {
                time: Timestamp::now(),
                run_id: run.clone(),
                yard: YardId::new("b1").unwrap(),
                worktree_id: None,
                preset: None,
                version: "0.9.0".into(),
                allowed_servers: Vec::new(),
                limits: YardLimits::default(),
                shared_cpu_quota_percent: None,
                rules_checksum: String::new(),
            },
        )
        .unwrap();
        record_event(
            &mut writer,
            LogEvent::Connection {
                time: Timestamp::from_unix_ms(1_100),
                source: EventSource::Filter,
                host: "api.example.com".into(),
                port: 443,
                decision: ConnectionDecision::Blocked,
                rule: "not-on-list".into(),
                address: None,
                bytes_sent: 0,
                bytes_received: 0,
                count: 1,
            },
        )
        .unwrap();
        drop(writer);
        crate::printed::set(crate::printed::Place::default());
        let (log, _) = summary(&paths, None, None, Some(&run)).unwrap();
        let shown = show(&log);
        crate::printed::set(crate::printed::Place::default());
        let root = crate::escape::shell_name(project.as_os_str().as_encoded_bytes());
        let wanted = format!("sandyard allow api.example.com --project {root} --yard b1\n");
        assert!(shown.contains(&wanted), "{shown}");
    }

    /// A program can name a server in capitals or with a dot at its end, and the owner's `deny` or `allow`
    /// names it in small letters without the dot. The attempts after the change still begin a line of
    /// their own, so that `log --follow` shows them. The control: the same name as the change.
    #[test]
    fn a_change_of_a_server_splits_the_lines_also_in_another_spelling() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        fs::create_dir_all(&target).unwrap();
        let tmp = tempfile::tempdir_in(&target).unwrap();
        let paths = SandyardPaths::with_base(tmp.path());
        let lines = |run: &str, spelled: &str| {
            let run = RunId::new(run).unwrap();
            let mut writer = open_run_log(&paths, &run).unwrap();
            let yard = YardId::new("yard-1").unwrap();
            record_event(
                &mut writer,
                LogEvent::Start {
                    time: Timestamp::from_unix_ms(1_000),
                    run_id: run.clone(),
                    yard,
                    worktree_id: None,
                    preset: None,
                    version: "0.9.0".into(),
                    allowed_servers: Vec::new(),
                    limits: YardLimits::default(),
                    shared_cpu_quota_percent: None,
                    rules_checksum: String::new(),
                },
            )
            .unwrap();
            let attempt = |ms| LogEvent::Connection {
                time: Timestamp::from_unix_ms(ms),
                source: EventSource::Nono,
                host: spelled.into(),
                port: 443,
                decision: ConnectionDecision::Blocked,
                rule: "nono".into(),
                address: None,
                bytes_sent: 0,
                bytes_received: 0,
                count: 1,
            };
            record_event(&mut writer, attempt(1_100)).unwrap();
            let denied = LogEvent::ServerDenied {
                time: Timestamp::from_unix_ms(1_200),
                host: "api.example.com".into(),
                port: 443,
                cut: 0,
                reason: None,
            };
            record_event(&mut writer, denied).unwrap();
            record_event(&mut writer, attempt(1_300)).unwrap();
            drop(writer);
            let log = read_run_log(&paths.run_log_path(&run)).unwrap();
            assert!(log.problems.is_empty(), "{:?}", log.problems);
            log.events.len()
        };
        assert_eq!(lines("run-same", "api.example.com"), 4, "the control");
        assert_eq!(lines("run-capitals", "API.Example.COM"), 4);
        assert_eq!(lines("run-dot", "api.example.com."), 4);
        // Another server is no change of this one.
        assert_eq!(lines("run-other", "api.example.org"), 3);
    }

    /// The output of the last run of a copy, which `ls --waiting` names, is never removed to make room,
    /// also after the clock of the computer has gone back and that output has the earliest time. The others
    /// go oldest first, and their number stays at the target, also when many have a time in the future. The
    /// control: an output that no copy names goes by its time, as before.
    #[test]
    fn the_output_that_ls_names_stays_and_the_others_keep_to_the_target() {
        let case = crate::result::tests::Case::new();
        let paths = &case.paths;
        ensure_private_dir(&paths.logs_dir).unwrap();
        let yard = case.layout.yard_id.clone();
        let copy = case
            .layout
            .copy_dir
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let now = SystemTime::now();
        let hour = std::time::Duration::from_secs(3600);
        let output = |i: u64, mtime: SystemTime| {
            let run = gen_run_id(i);
            drop(write_start_log(paths, &run, &yard));
            let path = run_output_path(paths, &run);
            fs::write(&path, format!("output-{i}\n")).unwrap();
            File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(mtime)
                .unwrap();
        };
        // 60 outputs from before the clock went back, all in its future now.
        for i in 1..=60u64 {
            output(i, now + hour + std::time::Duration::from_secs(i));
        }
        // Then the last run of the copy, with the earliest time of all.
        let last = gen_run_id(61);
        crate::yards::begin_run(&case.layout.yard_dir, &case.lock, &last, &case.project).unwrap();
        crate::yards::note_copy(&case.layout.yard_dir, &case.lock, &copy).unwrap();
        crate::yards::end_run(&case.layout.yard_dir, &case.lock, &last).unwrap();
        output(61, now - hour);
        let meta = crate::yards::read_copy_metadata(&case.layout.copy_meta_file).unwrap();
        assert_eq!(meta.last_run.as_ref(), Some(&last));
        // And one more that no copy names, the control.
        output(62, now - hour - std::time::Duration::from_secs(1));

        let next = gen_run_id(63);
        drop(write_start_log(paths, &next, &yard));
        let mut warn = Vec::new();
        let opened =
            open_task_output_file_with(paths, &next, MAX_TASK_OUTPUT_FILES, |_| false, &mut warn);
        assert!(opened.is_some());
        assert!(warn.is_empty(), "{}", String::from_utf8_lossy(&warn));
        let there = |i| run_output_path(paths, &gen_run_id(i)).exists();
        assert!(there(61), "the output that ls --waiting names");
        assert!(there(63));
        assert!(!there(62), "the control goes by its time");
        let left = fs::read_dir(&paths.logs_dir)
            .unwrap()
            .filter(|entry| {
                entry
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".output")
            })
            .count();
        // The one that a copy names counts toward the target, as an active one does.
        assert_eq!(left, MAX_TASK_OUTPUT_FILES);
        assert!(there(60) && !there(1), "the others oldest first");
    }

    /// When a note of a copy cannot be read or is missing, or the one of a new copy waits for its place,
    /// nobody knows which output the list of waiting work names, so this time nothing is removed. The
    /// control: the same outputs with a readable note lose the oldest.
    #[test]
    fn no_output_goes_while_a_note_of_a_copy_cannot_be_read() {
        use std::os::unix::fs::PermissionsExt;
        for state in ["readable", "unreadable", "missing", "waiting"] {
            let case = crate::result::tests::Case::new();
            let paths = &case.paths;
            ensure_private_dir(&paths.logs_dir).unwrap();
            let yard = case.layout.yard_id.clone();
            for i in 1..=25u64 {
                let run = gen_run_id(i);
                drop(write_start_log(paths, &run, &yard));
                fs::write(run_output_path(paths, &run), format!("output-{i}\n")).unwrap();
            }
            let note = &case.layout.copy_meta_file;
            match state {
                "unreadable" => {
                    fs::set_permissions(note, fs::Permissions::from_mode(0o000)).unwrap()
                }
                "missing" => fs::remove_file(note).unwrap(),
                "waiting" => {
                    fs::copy(note, note.with_extension("swap-1.merged")).unwrap();
                }
                _ => {}
            }
            let next = gen_run_id(26);
            drop(write_start_log(paths, &next, &yard));
            let mut warn = Vec::new();
            let opened = open_task_output_file_with(
                paths,
                &next,
                MAX_TASK_OUTPUT_FILES,
                |_| false,
                &mut warn,
            );
            if state == "unreadable" {
                fs::set_permissions(note, fs::Permissions::from_mode(0o600)).unwrap();
            }
            assert!(opened.is_some(), "{state}");
            let left = (1..=26u64)
                .filter(|i| run_output_path(paths, &gen_run_id(*i)).exists())
                .count();
            let warned = String::from_utf8(warn).unwrap();
            let name = note.file_name().unwrap().to_str().unwrap();
            match state {
                "readable" => {
                    assert_eq!(left, MAX_TASK_OUTPUT_FILES, "the control");
                    assert!(warned.is_empty(), "{warned}");
                }
                _ => {
                    assert_eq!(left, 26, "{state}");
                    // One fixed line: no path, no name of a file and no error text of another yard.
                    let line = "sandyard: warning: Sandyard could not check all yards, so it kept old outputs. Check `sandyard ls` for details.\n";
                    assert_eq!(warned, line, "{state}");
                    assert!(!warned.contains(name) && !warned.contains('/'), "{warned}");
                }
            }
        }
    }
}
