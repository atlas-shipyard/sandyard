//! Facts-only JSON report and human-readable summary for `sandyard test`.
//!
//! Shares exit codes, limit kinds, verified log parsing, and run-end classification with
//! [`crate::task::report`]. In `--json` mode, nothing chosen by the yard (no file name, commit
//! message, branch name, server name, hidden folder name, or output file path) ever enters the
//! report. What was not looked at or could not be verified stays `None` (`null` in JSON) or
//! [`TestEnd::NotKnown`] — never `0` and never a success.

use std::collections::BTreeSet;
use std::fmt::Write as FmtWrite;
use std::io::Write;

use serde::{Deserialize, Serialize};

use super::copy::{Amount, LeftOut, TestCopy};
use super::from_base::{FromBase, Named};
use super::packages::{Skipped, Why};
use super::worth::{WARNING, Worth};
use crate::escape::escape_already_escaped;
use crate::hints::{MAX_HINTS, is_no_refusal};
use crate::report::{PER_KIND, Shown};
use crate::rules::validate_server_target;
use crate::task::report::{
    EXIT_COMMAND_FAILED, EXIT_EXITED_ZERO, EXIT_LIMIT, EXIT_NOT_KNOWN, EXIT_NOT_STARTED,
    EXIT_REPORT_WRITE_FAILED, EXIT_STOPPED, LimitKind, RunEndKind, StopSignal, VerifiedLogFacts,
    extract_run_end, missing_log_after_start, read_verified_log_with_events,
};
use crate::types::{
    ConnectionDecision, DEFAULT_LOG_NAME_MAX_CHARS, LogEvent, MemoryCause, Refusal, RunId,
    RunOutcome, SandyardPaths, SandyardResult, Timestamp, YardId,
};

const REPORT_WRITE_FAILED: &str = "sandyard: error: could not write the test report.";

/// The six words for how `sandyard test` ended. Never praises the result ("passed", "safe").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TestEnd {
    /// The command exited with status 0.
    ExitedZero,
    /// The command exited with a non-zero status or was ended by a signal.
    CommandFailed,
    /// The command never started.
    NotStarted,
    /// The test was stopped by the owner or by its caller.
    Stopped,
    /// The test ended because a resource or log limit was reached.
    Limit,
    /// The outcome could not be verified.
    NotKnown,
}

impl TestEnd {
    /// Fixed process exit code, shared with `sandyard task`.
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::ExitedZero => EXIT_EXITED_ZERO,
            Self::CommandFailed => EXIT_COMMAND_FAILED,
            Self::NotStarted => EXIT_NOT_STARTED,
            Self::Stopped => EXIT_STOPPED,
            Self::Limit => EXIT_LIMIT,
            Self::NotKnown => EXIT_NOT_KNOWN,
        }
    }

    pub(crate) fn from_run_end(kind: RunEndKind) -> Self {
        match kind {
            RunEndKind::ExitedZero => Self::ExitedZero,
            RunEndKind::CommandFailed => Self::CommandFailed,
            RunEndKind::NotStarted => Self::NotStarted,
            RunEndKind::Stopped => Self::Stopped,
            RunEndKind::Limit => Self::Limit,
            RunEndKind::NotKnown => Self::NotKnown,
        }
    }
}

/// Counts of files brought back from the owner's base commit (`--from-base`). Never holds names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FromBaseCounts {
    pub back: u64,
    pub replaced: u64,
    pub same: u64,
    pub gone: u64,
    pub packages: Amount,
}

impl From<&FromBase> for FromBaseCounts {
    fn from(fb: &FromBase) -> Self {
        Self {
            back: fb.back.count,
            replaced: fb.replaced.count,
            same: fb.same.count,
            gone: fb.gone.count,
            packages: fb.packages,
        }
    }
}

/// Facts-only report emitted on standard output as one versioned JSON line by `sandyard test --json`.
#[derive(Debug, Serialize)]
pub struct TestReport {
    pub yard: Option<YardId>,
    pub run: Option<RunId>,
    pub commit: Option<String>,
    pub base: Option<String>,
    pub end: TestEnd,
    pub limit: Option<LimitKind>,
    pub memory_cause: Option<MemoryCause>,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub started_at: Option<Timestamp>,
    pub ended_at: Option<Timestamp>,
    pub duration_ms: Option<u64>,
    pub blocked_connections: Option<u64>,
    pub blocked_connections_more: bool,
    pub left_out: Option<LeftOut>,
    pub from_base: Option<FromBaseCounts>,
    pub worth: Option<Worth>,
}

impl TestReport {
    /// Report for a start refused before any run began.
    pub fn not_started(yard: Option<YardId>, run: Option<RunId>) -> Self {
        Self {
            yard,
            run,
            commit: None,
            base: None,
            end: TestEnd::NotStarted,
            limit: None,
            memory_cause: None,
            exit_code: None,
            signal: None,
            started_at: None,
            ended_at: None,
            duration_ms: None,
            blocked_connections: None,
            blocked_connections_more: false,
            left_out: None,
            from_base: None,
            worth: None,
        }
    }

    /// Report for a test stopped before the service started (for example Ctrl-C during the copy).
    pub fn stopped_before_start(yard: Option<YardId>) -> Self {
        Self {
            end: TestEnd::Stopped,
            ..Self::not_started(yard, None)
        }
    }
}

/// Distinct blocked server names from this run's verified log, safely escaped and capped at
/// [`MAX_HINTS`]. Shown only to a person, never placed into JSON.
pub(crate) fn blocked_server_names(events: &[LogEvent]) -> (Vec<String>, usize) {
    let mut seen = BTreeSet::new();
    for event in events {
        let LogEvent::Connection {
            source,
            host,
            port,
            decision: ConnectionDecision::Blocked,
            rule,
            ..
        } = event
        else {
            continue;
        };
        if host.is_empty() || is_no_refusal(*source, rule) {
            continue;
        }
        let normalized = validate_server_target(&format!("{host}:443"))
            .map_or_else(|_| host.clone(), |server| server.host);
        let escaped = escape_already_escaped(&normalized, DEFAULT_LOG_NAME_MAX_CHARS);
        let label = match *port {
            443 => escaped,
            port => format!("{escaped}:{port}"),
        };
        seen.insert(label);
    }
    let total = seen.len();
    let shown: Vec<String> = seen.into_iter().take(MAX_HINTS).collect();
    let more = total.saturating_sub(shown.len());
    (shown, more)
}

/// Builds the final [`TestReport`] and the human-only blocked server list from the run's verified
/// log and copy facts.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_test_report(
    paths: &SandyardPaths,
    yard: Option<YardId>,
    run: Option<RunId>,
    copy: Option<&TestCopy>,
    worth: Option<Worth>,
    outcome: &SandyardResult<RunOutcome>,
    outcome_from_log: bool,
    was_asked: bool,
) -> (TestReport, Vec<String>, usize) {
    let (log_facts, events) = match (&run, &yard) {
        (Some(run_id), Some(yard_id)) => read_verified_log_with_events(paths, run_id, yard_id),
        _ => (VerifiedLogFacts::default(), Vec::new()),
    };
    let (blocked_servers, blocked_servers_more) = blocked_server_names(&events);
    let report = assemble_test_report(
        yard,
        run,
        copy,
        worth,
        outcome,
        outcome_from_log,
        was_asked,
        &log_facts,
    );
    (report, blocked_servers, blocked_servers_more)
}

/// Pure assembly function so every outcome combination can be verified directly in unit tests.
#[allow(clippy::too_many_arguments)]
pub(crate) fn assemble_test_report(
    yard: Option<YardId>,
    run: Option<RunId>,
    copy: Option<&TestCopy>,
    worth: Option<Worth>,
    outcome: &SandyardResult<RunOutcome>,
    outcome_from_log: bool,
    was_asked: bool,
    log: &VerifiedLogFacts,
) -> TestReport {
    let (kind, limit, memory_cause, exit_code, signal) = extract_run_end(
        outcome,
        outcome_from_log,
        was_asked,
        run.is_some(),
        false,
        log,
        StopSignal::Unavailable,
    );
    let end = TestEnd::from_run_end(kind);
    let duration_ms = match (log.started_at, log.ended_at) {
        (Some(start), Some(stop)) => stop.unix_ms().checked_sub(start.unix_ms()),
        _ => None,
    };
    let blocked_connections_more = log.blocked_connections_more
        || missing_log_after_start(run.is_some(), false, outcome, was_asked, kind, log);
    TestReport {
        yard,
        run,
        commit: copy.map(|c| c.commit.clone()),
        base: copy.map(|c| c.base.clone()),
        end,
        limit,
        memory_cause,
        exit_code,
        signal,
        started_at: log.started_at,
        ended_at: log.ended_at,
        duration_ms,
        blocked_connections: log.blocked_connections,
        blocked_connections_more,
        left_out: copy.map(|c| c.left_out),
        from_base: copy.and_then(|c| c.from_base.as_ref().map(FromBaseCounts::from)),
        worth,
    }
}

fn memory_cause_words(cause: MemoryCause) -> &'static str {
    match cause {
        MemoryCause::ForOtherYards => "shared memory limit across yards",
        MemoryCause::ForComputer => "the computer ran low on memory",
        MemoryCause::BeforeMemoryGuard => "memory pressure before the system memory guard acted",
        MemoryCause::OwnLimit => "the yard's own memory limit",
        MemoryCause::SharedLimit => "the shared memory limit",
        MemoryCause::MemoryGuard => "the system memory guard",
        MemoryCause::Computer => "the computer ran out of memory",
        MemoryCause::Unknown => "cause not known",
    }
}

/// How a test ended, as the end of a sentence. The review shows it again with the same words.
pub(crate) fn end_words(
    end: TestEnd,
    limit: Option<LimitKind>,
    memory_cause: Option<MemoryCause>,
    exit_code: Option<i32>,
    signal: Option<i32>,
) -> String {
    match end {
        TestEnd::ExitedZero => "the command ended with exit code 0".into(),
        TestEnd::CommandFailed => match (signal, exit_code) {
            (Some(signal), _) => format!("the command was ended by signal {signal}"),
            (None, Some(code)) => format!("the command ended with exit code {code}"),
            (None, None) => "the command failed (exact exit code or signal not known)".into(),
        },
        TestEnd::Limit => match limit {
            Some(LimitKind::Time) => "ended because the time limit was reached".into(),
            Some(LimitKind::Memory) => {
                let cause = memory_cause_words(memory_cause.unwrap_or(MemoryCause::Unknown));
                format!("ended because the memory limit was reached ({cause})")
            }
            Some(LimitKind::Disk) => "ended because the disk reserve was reached".into(),
            Some(LimitKind::Log) => "ended because the log limit was reached".into(),
            None => "ended because a limit was reached".into(),
        },
        TestEnd::Stopped => "stopped".into(),
        TestEnd::NotStarted => "the command did not start".into(),
        TestEnd::NotKnown => "the outcome is not known".into(),
    }
}

fn skipped_reason(why: Why) -> &'static str {
    match why {
        Why::Link => "it is or leads through a link",
        Why::NoFolder => "it is not a folder",
        Why::OtherDisk => "it lies on another disk",
    }
}

fn format_named(out: &mut String, label: &str, named: &Named) {
    if named.count == 0 {
        return;
    }
    let _ = writeln!(out, "  {label} ({}):", named.count);
    let shown = named.names.iter().take(PER_KIND);
    let more = named.count.saturating_sub(shown.len() as u64);
    for name in shown {
        let _ = writeln!(out, "    \"{}\"", Shown::again(name));
    }
    if more > 0 {
        let _ = writeln!(out, "    and {more} more");
    }
}

/// What the owner has named with `--from-base`, on one line. The review shows it again in the same way.
pub(crate) fn quoted(names: &[String], count: u64) -> String {
    let mut quoted: Vec<_> = (names.iter().take(PER_KIND))
        .map(|name| format!("\"{name}\""))
        .collect();
    let more = count.saturating_sub(quoted.len() as u64);
    if more > 0 {
        quoted.push(format!("and {more} more"));
    }
    quoted.join(", ")
}

fn format_from_base(out: &mut String, from_base: &FromBase) {
    let names = quoted(&from_base.paths, from_base.paths.len() as u64);
    let _ = writeln!(out, "From your base commit ({names}):");
    format_named(out, "Came back", &from_base.back);
    format_named(out, "Replaced", &from_base.replaced);
    format_named(out, "Taken away", &from_base.gone);
    if from_base.same.count > 0 {
        let _ = writeln!(out, "  Already the same ({})", from_base.same.count);
    }
    if from_base.packages.files > 0 {
        let _ = writeln!(
            out,
            "  Uncommitted files taken away: {} ({})",
            from_base.packages.files,
            crate::types::shown_bytes(from_base.packages.bytes)
        );
    }
}

/// Formats the human-readable report written without the test bar (`| `) after the test's own
/// output has finished.
pub(crate) fn format_human_report(
    report: &TestReport,
    from_base: Option<&FromBase>,
    skipped: &[Skipped],
    blocked_servers: &[String],
    blocked_servers_more: usize,
    refusal: Option<&Refusal>,
) -> String {
    let mut out = String::new();
    let header = match (&report.yard, &report.commit, &report.run) {
        (Some(yard), Some(commit), Some(run)) => {
            let short = &commit[..commit.len().min(12)];
            format!("Test finished (yard {yard}, commit {short}, run {run})")
        }
        (Some(yard), Some(commit), None) => {
            let short = &commit[..commit.len().min(12)];
            format!("Test finished (yard {yard}, commit {short})")
        }
        (Some(yard), None, Some(run)) => format!("Test finished (yard {yard}, run {run})"),
        (Some(yard), None, None) => format!("Test finished (yard {yard})"),
        (None, _, Some(run)) => format!("Test finished (run {run})"),
        (None, _, None) => "Test finished".to_owned(),
    };
    let end_line = match refusal {
        Some(refusal) if report.end == TestEnd::NotStarted => refusal.to_string(),
        _ => {
            let words = end_words(
                report.end,
                report.limit,
                report.memory_cause,
                report.exit_code,
                report.signal,
            );
            format!("{header}: {words}.")
        }
    };
    let _ = writeln!(out, "{end_line}");

    if !blocked_servers.is_empty() || report.blocked_connections.unwrap_or(0) > 0 {
        let count = report
            .blocked_connections
            .unwrap_or(blocked_servers.len() as u64);
        let noun = if count == 1 {
            "Blocked connection"
        } else {
            "Blocked connections"
        };
        if blocked_servers.is_empty() {
            let _ = writeln!(
                out,
                "{noun} ({count}). A test has no network access, and no switch opens a server for it."
            );
        } else {
            let quoted: Vec<String> = blocked_servers.iter().map(|s| format!("\"{s}\"")).collect();
            let more = if blocked_servers_more > 0 {
                format!(" and {blocked_servers_more} more")
            } else {
                String::new()
            };
            let _ = writeln!(
                out,
                "{noun} ({count}) to {}{more}. A test has no network access, and no switch opens a server for it.",
                quoted.join(", ")
            );
        }
        if report.blocked_connections_more
            && let Some(run) = &report.run
        {
            let _ = writeln!(
                out,
                "More connections may have been blocked. See `sandyard log --run {run}`."
            );
        }
    } else if report.blocked_connections_more
        && !matches!(report.end, TestEnd::NotStarted | TestEnd::Stopped)
        && let Some(run) = &report.run
    {
        let _ = writeln!(
            out,
            "The run log may be incomplete. See `sandyard log --run {run}`."
        );
    }

    if let Some(left_out) = report.left_out {
        let _ = writeln!(
            out,
            "Not in the test (in no commit): {} changed, {} new.",
            left_out.changed, left_out.new
        );
    }
    for skip in skipped {
        let _ = writeln!(
            out,
            "Package folder \"{}\" did not come along ({}).",
            skip.folder,
            skipped_reason(skip.why)
        );
    }

    if let Some(fb) = from_base {
        format_from_base(&mut out, fb);
    }

    if let Some(worth) = &report.worth {
        let _ = write!(out, "{worth}");
    } else if report.end != TestEnd::NotStarted {
        let _ = writeln!(out, "{WARNING}");
    }
    out
}

/// Strictly delivers one JSON report line to `stdout` and flushes it. Any write or flush error
/// (including a closed pipe) fails closed with [`EXIT_REPORT_WRITE_FAILED`], writes one fixed
/// line to `stderr`, and never retries or emits a second line.
pub(crate) fn deliver_json_report(
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    report: &TestReport,
) -> i32 {
    let Ok(line) = crate::json::to_line(report) else {
        let _ = writeln!(stderr, "{REPORT_WRITE_FAILED}");
        return EXIT_REPORT_WRITE_FAILED;
    };
    if stdout.write_all(line.as_bytes()).is_err() || stdout.flush().is_err() {
        let _ = writeln!(stderr, "{REPORT_WRITE_FAILED}");
        return EXIT_REPORT_WRITE_FAILED;
    }
    report.end.exit_code()
}

/// Writes and flushes the human report to `stderr`. A write error returns
/// [`EXIT_REPORT_WRITE_FAILED`].
pub(crate) fn deliver_human_report(stderr: &mut impl Write, text: &str, end: TestEnd) -> i32 {
    if stderr.write_all(text.as_bytes()).is_err() || stderr.flush().is_err() {
        return EXIT_REPORT_WRITE_FAILED;
    }
    end.exit_code()
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_name_from_the_base_is_quoted_and_has_no_run_of_spaces() {
        let name = crate::escape::escape_untrusted(
            format!("src/a{}Landed 3 commits", " ".repeat(300)).as_bytes(),
            400,
        );
        let mut out = String::new();
        let named = Named {
            count: 1,
            names: vec![name],
        };
        format_named(&mut out, "Taken away", &named);
        assert_eq!(
            out,
            "  Taken away (1):\n    \"src/a \\…(299 more spaces)Landed 3 commits\"\n"
        );
    }

    use super::*;
    use crate::test::copy::Hidden;
    use crate::types::{EndReason, EventSource, NonoAuditStatus, RefusalKind, RunEnd};
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    fn sample_copy() -> TestCopy {
        let base = "a".repeat(40);
        TestCopy {
            commit: "b".repeat(40),
            base: base.clone(),
            commits: 1,
            commits_elsewhere: 0,
            changed_ignores: Some(0),
            left_out: LeftOut { changed: 1, new: 2 },
            ignored: Default::default(),
            hidden: Hidden::default(),
            packages: vec![],
            skipped: vec![],
            from_base: None,
            facts: serde_json::from_value(serde_json::json!({
                "lock_text": "",
                "lock_changed": [0, 0],
                "copy_number": 1,
                "base_commit": base,
                "is_landing_open": false
            }))
            .unwrap(),
        }
    }

    fn run_end(reason: EndReason, exit_code: Option<i32>, signal: Option<i32>) -> RunOutcome {
        RunOutcome::Finished(RunEnd {
            reason,
            memory_cause: None,
            memory_held: None,
            memory_unwritten: None,
            exit_code,
            signal,
            nono_audit: NonoAuditStatus::Intact,
            log_path: Some(PathBuf::from("/tmp/log")),
            blocked_hints: vec![],
        })
    }

    #[test]
    fn six_end_words_share_task_exit_codes_and_never_say_passed() {
        let all = [
            (TestEnd::ExitedZero, "exited-zero", 0),
            (TestEnd::CommandFailed, "command-failed", 11),
            (TestEnd::NotStarted, "not-started", 12),
            (TestEnd::Stopped, "stopped", 13),
            (TestEnd::Limit, "limit", 14),
            (TestEnd::NotKnown, "not-known", 15),
        ];
        let mut codes = BTreeSet::new();
        for (end, word, code) in all {
            assert_eq!(serde_json::to_value(end).unwrap(), word);
            assert_eq!(end.exit_code(), code);
            assert!(codes.insert(code));
            assert!(!word.contains("pass") && !word.contains("safe"));
        }
    }

    #[test]
    fn not_known_never_becomes_zero() {
        let yard = Some(YardId::new("yard-1").unwrap());
        let run = Some(RunId::new("run-1").unwrap());
        let copy = sample_copy();
        for outcome in [
            Ok(run_end(EndReason::CommandExited, None, None)),
            Ok(run_end(EndReason::SupervisorError, None, None)),
            Ok(run_end(EndReason::WallDied, None, None)),
            Ok(run_end(EndReason::NonoDied, None, None)),
            Ok(run_end(EndReason::FilterDied, None, None)),
            Ok(run_end(EndReason::NonoRecordBroken, None, None)),
            Ok(run_end(EndReason::DiskReserveUnknown, None, None)),
            Err(Refusal::new(RefusalKind::InternalError, "lost")),
        ] {
            let worth = Worth::new(&copy, Some(&BTreeSet::new())).unwrap();
            let report = assemble_test_report(
                yard.clone(),
                run.clone(),
                Some(&copy),
                Some(worth),
                &outcome,
                false,
                false,
                &VerifiedLogFacts::default(),
            );
            assert_eq!(report.end, TestEnd::NotKnown, "{outcome:?}");
            assert_eq!(report.end.exit_code(), EXIT_NOT_KNOWN);
            assert_ne!(report.end.exit_code(), 0);
        }
    }

    #[test]
    fn blocked_servers_are_escaped_for_a_person_and_never_in_json() {
        let events = vec![
            LogEvent::Connection {
                time: Timestamp::from_unix_ms(1_000),
                source: EventSource::Filter,
                host: "example.com".into(),
                port: 443,
                decision: ConnectionDecision::Blocked,
                rule: "not-on-list".into(),
                count: 2,
                address: None,
                bytes_sent: 0,
                bytes_received: 0,
            },
            LogEvent::Connection {
                time: Timestamp::from_unix_ms(1_100),
                source: EventSource::Nono,
                host: "api.example.org".into(),
                port: 8443,
                decision: ConnectionDecision::Blocked,
                rule: "nono".into(),
                count: 1,
                address: None,
                bytes_sent: 0,
                bytes_received: 0,
            },
            LogEvent::Connection {
                time: Timestamp::from_unix_ms(1_200),
                source: EventSource::Filter,
                host: "bad\x1b[2J.example".into(),
                port: 443,
                decision: ConnectionDecision::Blocked,
                rule: "not-on-list".into(),
                count: 1,
                address: None,
                bytes_sent: 0,
                bytes_received: 0,
            },
            LogEvent::Connection {
                time: Timestamp::from_unix_ms(1_300),
                source: EventSource::Filter,
                host: r"logged\x1b[31m.example".into(),
                port: 443,
                decision: ConnectionDecision::Blocked,
                rule: "not-on-list".into(),
                count: 1,
                address: None,
                bytes_sent: 0,
                bytes_received: 0,
            },
        ];
        let (names, more) = blocked_server_names(&events);
        assert_eq!(more, 0);
        assert_eq!(
            names,
            vec![
                "api.example.org:8443".to_owned(),
                "bad\\x1b[2J.example".to_owned(),
                "example.com".to_owned(),
                "logged\\x1b[31m.example".to_owned(),
            ]
        );
        let copy = sample_copy();
        let worth = Worth::new(&copy, Some(&BTreeSet::new())).unwrap();
        let log = VerifiedLogFacts {
            started_at: Some(Timestamp::from_unix_ms(1_000)),
            ended_at: Some(Timestamp::from_unix_ms(2_000)),
            blocked_connections: Some(4),
            blocked_connections_more: false,
            ..VerifiedLogFacts::default()
        };
        let report = assemble_test_report(
            Some(YardId::new("yard-1").unwrap()),
            Some(RunId::new("run-1").unwrap()),
            Some(&copy),
            Some(worth),
            &Ok(run_end(EndReason::CommandExited, Some(1), None)),
            false,
            false,
            &log,
        );
        let json = crate::json::to_line(&report).unwrap();
        assert!(!json.contains("example.com"), "{json}");
        assert!(!json.contains("api.example.org"), "{json}");
        let human = format_human_report(&report, None, &[], &names, more, None);
        assert!(
            human.contains("Blocked connections (4) to "),
            "connection count must be labeled as connections, not servers: {human}"
        );
        assert!(!human.contains("Blocked servers (4)"), "{human}");
        assert!(human.contains("\"example.com\""), "{human}");
        assert!(human.contains("\"api.example.org:8443\""), "{human}");
        assert!(human.contains("A test has no network access"), "{human}");
        assert!(!human.contains('\x1b'), "{human}");

        // Multiple retries to a single server still say "Blocked connections (5) to ...".
        let mut five = report;
        five.blocked_connections = Some(5);
        let one_server = vec!["registry.npmjs.org".to_owned()];
        let five_human = format_human_report(&five, None, &[], &one_server, 0, None);
        assert!(
            five_human.contains("Blocked connections (5) to \"registry.npmjs.org\"."),
            "{five_human}"
        );
        assert!(!five_human.contains("Blocked servers"), "{five_human}");
    }

    #[test]
    fn test_report_matches_committed_schema_and_golden_file() {
        let schema_raw = include_str!("../../docs/schema/test.json");
        let schema_json: serde_json::Value = serde_json::from_str(schema_raw).unwrap();
        let validator = jsonschema::validator_for(&schema_json).unwrap();
        let golden = include_str!("../../docs/schema/test.golden.json");
        let copy = sample_copy();
        let mut paths = BTreeSet::new();
        paths.insert(PathBuf::from("tests/unit.rs"));
        paths.insert(PathBuf::from("Makefile"));
        let worth = Worth::new(&copy, Some(&paths)).unwrap();
        let report = TestReport {
            yard: Some(YardId::new("yard-1").unwrap()),
            run: Some(RunId::new("run-1").unwrap()),
            commit: Some(copy.commit.clone()),
            base: Some(copy.base.clone()),
            end: TestEnd::ExitedZero,
            limit: None,
            memory_cause: None,
            exit_code: Some(0),
            signal: None,
            started_at: Some(Timestamp::from_unix_ms(1_000)),
            ended_at: Some(Timestamp::from_unix_ms(4_500)),
            duration_ms: Some(3_500),
            blocked_connections: Some(1),
            blocked_connections_more: false,
            left_out: Some(LeftOut { changed: 1, new: 2 }),
            from_base: None,
            worth: Some(worth),
        };
        let line = crate::json::to_line(&report).unwrap();
        assert_eq!(line, golden);
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert!(validator.is_valid(&value), "{value}");
        // Neither file names nor warnings enter JSON.
        assert!(!line.contains("tests/unit.rs"), "{line}");
        assert!(!line.contains("Makefile"), "{line}");

        // Removing, renaming, or retyping any top-level field must fail the schema.
        let obj = value.as_object().unwrap();
        for key in obj.keys() {
            let mut removed = value.clone();
            let old = removed.as_object_mut().unwrap().remove(key).unwrap();
            assert!(!validator.is_valid(&removed), "removed {key}");
            removed
                .as_object_mut()
                .unwrap()
                .insert("renamed".into(), old);
            assert!(!validator.is_valid(&removed), "renamed {key}");
            let mut retyped = value.clone();
            retyped
                .as_object_mut()
                .unwrap()
                .insert(key.clone(), serde_json::json!(1.5));
            assert!(!validator.is_valid(&retyped), "retyped {key}");
        }

        // A report with `from_base` counts must validate, and removing/retyping any nested field
        // or adding a path/name field must fail the schema.
        let mut with_fb = report;
        with_fb.from_base = Some(FromBaseCounts {
            back: 1,
            replaced: 2,
            same: 3,
            gone: 4,
            packages: Amount {
                files: 5,
                bytes: 20_480,
            },
        });
        let fb_line = crate::json::to_line(&with_fb).unwrap();
        let fb_val: serde_json::Value = serde_json::from_str(&fb_line).unwrap();
        assert!(validator.is_valid(&fb_val), "{fb_val}");
        for key in ["back", "replaced", "same", "gone", "packages"] {
            let mut removed = fb_val.clone();
            removed["from_base"].as_object_mut().unwrap().remove(key);
            assert!(!validator.is_valid(&removed), "removed from_base.{key}");
            let mut retyped = fb_val.clone();
            retyped["from_base"][key] = serde_json::json!("bad");
            assert!(!validator.is_valid(&retyped), "retyped from_base.{key}");
        }
        let mut with_paths = fb_val.clone();
        with_paths["from_base"]["paths"] = serde_json::json!(["tests"]);
        assert!(!validator.is_valid(&with_paths), "extra from_base.paths");
        for key in ["files", "bytes"] {
            let mut removed = fb_val.clone();
            removed["from_base"]["packages"]
                .as_object_mut()
                .unwrap()
                .remove(key);
            assert!(
                !validator.is_valid(&removed),
                "removed from_base.packages.{key}"
            );
        }

        // A not-started report (with null copy/worth/from_base fields) must also validate.
        let not_started = TestReport::not_started(None, None);
        let ns_line = crate::json::to_line(&not_started).unwrap();
        let ns_val: serde_json::Value = serde_json::from_str(&ns_line).unwrap();
        assert!(validator.is_valid(&ns_val), "{ns_val}");
    }

    #[test]
    fn from_base_lists_show_twenty_names_and_count_every_file() {
        let paths: Vec<_> = (0..25).map(|n| format!("file-{n:02}")).collect();
        let list = Named {
            count: 87,
            names: paths.clone(),
        };
        let base = FromBase {
            paths,
            back: list.clone(),
            replaced: list.clone(),
            gone: list,
            ..FromBase::default()
        };
        let mut text = String::new();
        format_from_base(&mut text, &base);
        assert_eq!(text.matches("\"file-19\"").count(), 4, "{text}");
        assert!(!text.contains("file-20"), "{text}");
        assert!(text.contains("\"file-19\", and 5 more):"), "{text}");
        assert_eq!(text.matches("(87):").count(), 3);
        assert_eq!(text.matches("    and 67 more\n").count(), 3);
        assert_eq!(FromBaseCounts::from(&base).gone, 87);
    }

    #[test]
    fn from_base_human_report_names_files_safely_and_uses_base_warning() {
        let mut copy = sample_copy();
        copy.from_base = Some(FromBase {
            paths: vec!["Makefile".into(), "tests".into()],
            back: Named {
                count: 1,
                names: vec!["tests/data/a".into()],
            },
            replaced: Named {
                count: 3,
                names: vec!["Makefile".into(), "tests/run".into()],
            },
            same: Named {
                count: 2,
                names: vec!["tests/ok".into(), "tests/other".into()],
            },
            gone: Named {
                count: 1,
                names: vec![crate::escape::escape_untrusted(
                    b"tests/bad\x1b[2J\nname",
                    180,
                )],
            },
            packages: Amount {
                files: 4,
                bytes: 8_192,
            },
        });
        let worth = Worth::new(&copy, Some(&BTreeSet::new())).unwrap();
        let report = assemble_test_report(
            Some(YardId::new("yard-1").unwrap()),
            Some(RunId::new("run-1").unwrap()),
            Some(&copy),
            Some(worth),
            &Ok(run_end(EndReason::CommandExited, Some(2), None)),
            false,
            false,
            &VerifiedLogFacts::default(),
        );
        let json = crate::json::to_line(&report).unwrap();
        let val: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            val["from_base"],
            serde_json::json!({
                "back": 1,
                "replaced": 3,
                "same": 2,
                "gone": 1,
                "packages": { "files": 4, "bytes": 8192 }
            })
        );
        for forbidden in ["Makefile", "tests/data/a", "tests/run", "tests/bad"] {
            assert!(!json.contains(forbidden), "JSON leaked {forbidden}: {json}");
        }

        let human = format_human_report(&report, copy.from_base.as_ref(), &[], &[], 0, None);
        assert!(
            human.contains("From your base commit (\"Makefile\", \"tests\"):"),
            "{human}"
        );
        assert!(
            human.contains("  Came back (1):\n    \"tests/data/a\"\n"),
            "{human}"
        );
        assert!(
            human
                .contains("  Replaced (3):\n    \"Makefile\"\n    \"tests/run\"\n    and 1 more\n"),
            "{human}"
        );
        assert!(
            human.contains("  Taken away (1):\n    \"tests/bad\\x1b[2J\\nname\"\n"),
            "{human}"
        );
        assert!(human.contains("  Already the same (2)\n"), "{human}");
        assert!(
            human.contains("  Uncommitted files taken away: 4 ("),
            "{human}"
        );
        assert!(
            human.contains(
                "This is no proof that the work is right. These files came from your commit; the code, all other files and the installed packages can still be the agent's."
            ),
            "{human}"
        );
        assert!(
            !human.contains("The agent wrote this code and can have changed the tests."),
            "{human}"
        );
        assert!(!human.contains('\x1b'), "{human}");
    }
}
