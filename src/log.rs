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
use std::fs::{self, File, Permissions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::escape::escape_untrusted;
use crate::folders::{ensure_private_dir, open_checked_dir, open_checked_file};
use crate::hints::{hint_for_owner, hint_for_shown};
use crate::types::{
    AllowedServer, CheckedFile, ConnectionDecision, DEFAULT_LOG_MAX_BYTES,
    DEFAULT_LOG_NAME_MAX_CHARS, EndReason, EventSource, LogEvent, NonoAuditStatus, Refusal,
    RefusalKind, RunId, SandyardPaths, SandyardResult, Timestamp, YardId,
};
use crate::yards::{find_existing_yard, identify_project, name_in_commands, wait_lock};

/// Equal decisions share a line for this long.
const WINDOW_MS: u64 = 60_000;
/// Only the last line may use this space, and the one about the first reason.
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
            for line in writer.lines.values_mut() {
                if line.host == *host && line.port == *port {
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
pub(crate) fn note_first_reason(writer: &mut LogWriter, reason: EndReason) -> SandyardResult<()> {
    let line = json_line(&LogEvent::Problem {
        time: Timestamp::now(),
        message: format!("The first reason for the end: {}.", end_reason(&reason)),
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
    let path = paths.run_log_path(run_id);
    let checked = open_log(&path)?;
    let mut file = File::options();
    let file = file.read(true).write(true).open(checked.fd_path());
    let file = file.map_err(failed("open the log"))?;
    // Two commands may have found the same dead run, and a run that still works has its writer.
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
    let ended = |events: &[LogEvent]| matches!(events.last(), Some(LogEvent::End { .. }));
    let mut events = read_events(&bytes).events;
    let mut missing = String::new();
    if !ended(&events) && !bytes.is_empty() && !bytes.ends_with(b"\n") {
        // The kill came in the middle of a line. The reader reports that one, and the last line
        // stands alone. Only if nothing but the end of the line was missing, the line counts.
        missing.push('\n');
        bytes.push(b'\n');
        events = read_events(&bytes).events;
    }
    match events.first() {
        Some(LogEvent::Start { run_id: id, .. }) if id == run_id => (),
        _ => return Err(internal("The log of this run has no first line.")),
    }
    if !ended(&events) {
        let detail = "The supervisor of the yard was killed.".to_owned();
        missing += &json_line(&LogEvent::End {
            time: Timestamp::now(),
            reason,
            exit_code,
            nono_audit: NonoAuditStatus::Unavailable { detail },
        })?;
    }
    if missing.is_empty() {
        return Ok(false);
    }
    let mut writer = LogWriter {
        file,
        path,
        bytes_written,
        lines: HashMap::new(),
    };
    writer.write(&missing, DEFAULT_LOG_MAX_BYTES)?;
    Ok(true)
}

fn json_line(event: &LogEvent) -> SandyardResult<String> {
    let line = serde_json::to_string(event);
    let line = line.map_err(|_| internal("An event cannot be written into the log."))?;
    Ok(line + "\n")
}

impl LogWriter {
    /// Returns the place of the numbers in the new line.
    fn append(&mut self, event: &LogEvent) -> SandyardResult<u64> {
        let mut line = json_line(event)?;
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
            | LogEvent::Push { .. }
            | LogEvent::PullRequest { .. }
            | LogEvent::Published { .. }
            | LogEvent::Unpublished { .. }
            | LogEvent::Exec { .. }
            | LogEvent::Attached { .. }
            | LogEvent::Detached { .. } => (),
            LogEvent::End { .. } => limit = DEFAULT_LOG_MAX_BYTES,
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
        LogEvent::Published { .. }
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
    let (mut ended, mut more) = (false, 0_u64);
    for (number, line) in (1..).zip(bytes.split_inclusive(|b| *b == b'\n')) {
        let problem = if !line.ends_with(b"\n") {
            "has no end, so it was not finished"
        } else if ended {
            "stands after the end of the run, so it does not belong here"
        } else {
            match believed(line) {
                // The first line, and no other, is the start.
                Some(event) if matches!(event, LogEvent::Start { .. }) == (number == 1) => {
                    ended = matches!(event, LogEvent::End { .. });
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
        log.problems
            .push(format!("{more} more lines are ignored as well."));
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
fn believed(line: &[u8]) -> Option<LogEvent> {
    let mut event = serde_json::from_slice(line).ok()?;
    if matches!(event, LogEvent::FileBlock { .. }) {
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
    let (path, strange) = match (run_id, yard) {
        (Some(run_id), _) => (paths.run_log_path(run_id), 0),
        (None, Some(yard)) => newest_log(paths, yard)?,
        (None, None) => {
            let project = identify_project(project.unwrap_or(Path::new(".")))?;
            newest_log(
                paths,
                &find_existing_yard(paths, &project, None, None)?.yard_id,
            )?
        }
    };
    if path.symlink_metadata().is_err() {
        return Err(no_log("There is no log of this run.")
            .with_hint("Without `--run`, `sandyard log` shows the newest run of this project."));
    }
    let log = read_run_log(&path)?;
    let yard = log.events.iter().find_map(|event| match event {
        LogEvent::Start { yard, .. } => Some(yard),
        _ => None,
    });
    if let Some(yard) = yard
        && let Ok(project) = identify_project(project.unwrap_or(Path::new(".")))
    {
        name_in_commands(paths, &project, yard);
    }
    let mut text = show(&log);
    if strange > 0 {
        text += &format!(
            "Not believed: {strange} files in the folder of the logs do not say whose run they \
             belong to. To see one: sandyard log --run NAME\n"
        );
    }
    match io::stdout().lock().write_all(text.as_bytes()) {
        // The reader has seen enough, for example `head`.
        Err(e) if e.kind() == ErrorKind::BrokenPipe => Ok(()),
        shown => shown.map_err(failed("show the log")),
    }
}

fn no_log(reason: &str) -> Refusal {
    Refusal::with_code(RefusalKind::InternalError, "no-log", reason)
}

/// Also returns how many files have no first line that says whose log they are.
fn newest_log(paths: &SandyardPaths, yard: &YardId) -> SandyardResult<(PathBuf, usize)> {
    let none =
        || no_log("There is no log of this yard yet.").with_hint("Its first run writes one.");
    if !paths.logs_dir.exists() {
        return Err(none());
    }
    let (parent, name) = (paths.logs_dir.parent(), paths.logs_dir.file_name());
    let (parent, name) = parent.zip(name).ok_or_else(none)?;
    let dir = open_checked_dir(parent, name.as_ref())?;
    let (mut newest, mut strange) = (None, 0);
    for entry in fs::read_dir(dir.fd_path()).map_err(failed("read the folder of the logs"))? {
        let name = entry.map_err(failed("read the folder of the logs"))?;
        let path = paths.logs_dir.join(name.file_name());
        let first = read_start(&path, 1 << 20).unwrap_or_default();
        let end = first.iter().position(|b| *b == b'\n').unwrap_or(0);
        match believed(&first[..end]) {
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
    newest.map(|(_, path)| (path, strange)).ok_or_else(none)
}

/// The log in words. Every text in it is escaped already.
pub fn show(log: &RunLog) -> String {
    let mut servers: Option<Vec<AllowedServer>> = None;
    let mut out = String::new();
    for event in &log.events {
        match event {
            LogEvent::Start {
                allowed_servers, ..
            } => {
                servers = Some(allowed_servers.clone());
            }
            LogEvent::ServerAllowed { host, port, .. } => {
                if let Some(list) = &mut servers {
                    let added = AllowedServer {
                        host: host.clone(),
                        port: *port,
                    };
                    if !list.contains(&added) {
                        list.push(added);
                    }
                }
            }
            LogEvent::ServerDenied { host, port, .. } => {
                if let Some(list) = &mut servers {
                    list.retain(|s| !(s.host == *host && s.port == *port));
                }
            }
            _ => (),
        }
        out += &words(event, servers.as_deref());
    }
    if !matches!(log.events.last(), Some(LogEvent::End { .. })) {
        out += "This log has no last line. The run goes on, or it was killed.\n";
    }
    for problem in &log.problems {
        out += &format!("Not believed: {problem}\n");
    }
    out
}

fn end_reason(reason: &EndReason) -> String {
    match reason {
        EndReason::MemoryLimitExceeded => "The yard was ended because memory ran out".into(),
        _ => serde_json::to_value(reason)
            .unwrap_or_default()
            .as_str()
            .unwrap_or_default()
            .to_owned(),
    }
}

/// `servers` is the list of the run, if the log still says it.
fn words(event: &LogEvent, servers: Option<&[AllowedServer]>) -> String {
    match event {
        LogEvent::Start {
            time,
            run_id,
            yard,
            preset,
            version,
            allowed_servers,
            limits,
            rules_checksum,
        } => {
            let preset = preset.map_or("no preset", |p| p.as_str());
            let servers: Vec<_> = allowed_servers.iter().map(ToString::to_string).collect();
            format!(
                "{time}  start  Run {run_id}, yard {yard}, {preset}, Sandyard {version}\n  \
                 servers  {}\n  limits   {} MiB of memory, {} processes, {}% of a processor, \
                 {} seconds\n  rules    {rules_checksum}\n",
                match servers.len() {
                    0 => "none".to_owned(),
                    _ => servers.join(", "),
                },
                limits.memory_bytes >> 20,
                limits.max_processes,
                limits.cpu_quota_percent,
                limits.runtime_limit_secs,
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
                (ConnectionDecision::Blocked, source) => {
                    let by = match source {
                        EventSource::Nono => ", by nono",
                        EventSource::Filter => ", by the filter",
                        EventSource::Supervisor => "",
                    };
                    hint_for_owner(&hint_for_shown(host, *port, rule, servers), by)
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
        LogEvent::ServerAllowed { time, host, port } => {
            format!("{time}  allow  {host}, port {port}, while the yard runs.\n")
        }
        LogEvent::ServerDenied {
            time,
            host,
            port,
            cut,
        } => {
            let noun = if *cut == 1 {
                "connection"
            } else {
                "connections"
            };
            format!("{time}  deny   {host}, port {port}. {cut} open {noun} ended.\n")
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
            let not_taken = *decision == ConnectionDecision::Allowed
                && reason.as_deref() == Some(crate::push::guard::NOT_ON_GITHUB);
            let what = if not_taken {
                "NOT TAKEN BY GITHUB"
            } else {
                match (decision, forced) {
                    (ConnectionDecision::Allowed, false) => "allowed",
                    (ConnectionDecision::Allowed, true) => "allowed, forced",
                    (ConnectionDecision::Blocked, _) => "REFUSED",
                }
            };
            let why = if not_taken {
                String::new()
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
            format!("{time}  pull   {what}: {repository}, branch {branch}{number}.{why}\n")
        }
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
            exit_code,
            nono_audit,
        } => {
            // The same word as in the file, such as `command-exited`.
            let reason = end_reason(reason);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::YardLimits;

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
    fn a_request_without_the_proxy_sign_in_is_not_shown_as_blocked() {
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let run_id = RunId::new("run-no-sign-in").unwrap();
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
                rules_checksum: "0".repeat(64),
            },
        )
        .unwrap();

        let blocked = |time_ms, host: &str, port: u16, rule: &str| LogEvent::Connection {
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
        };
        record_event(
            &mut writer,
            blocked(1_100, "git.sandyard.internal", 80, "no-sign-in"),
        )
        .unwrap();
        record_event(
            &mut writer,
            blocked(1_200, "shop.example", 443, "no-sign-in"),
        )
        .unwrap();
        // The next line for the same server, with rule `nono`, keeps the old words.
        record_event(&mut writer, blocked(1_300, "shop.example", 443, "nono")).unwrap();

        let log = read_run_log(&paths.run_log_path(&run_id)).unwrap();
        assert!(log.problems.is_empty(), "{:?}", log.problems);
        let shown = show(&log);
        let sentence = "The request came without the sign-in of the yard's proxy. Most programs ask again \
             with it.";
        for line in [
            format!("  blocked  git.sandyard.internal, port 80, by nono. {sentence}\n"),
            format!("  blocked  shop.example, port 443, by nono. {sentence}\n"),
        ] {
            assert!(shown.contains(&line), "{shown}");
        }
        // Each of the two lines carries no command.
        for (host, port) in [("git.sandyard.internal", 80), ("shop.example", 443)] {
            let line = shown
                .lines()
                .find(|text| {
                    text.contains(&format!("{host}, port {port}")) && text.contains(sentence)
                })
                .unwrap();
            assert!(!line.contains("sandyard allow"), "{shown}");
        }
        assert!(
            shown.contains("  blocked  shop.example, port 443, by nono. Not on the list.\n"),
            "{shown}"
        );
        assert!(
            shown.contains("To allow it from the next start: sandyard allow shop.example"),
            "{shown}"
        );
    }
}
