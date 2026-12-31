//! The events that the log has for pushes, keys, published ports and sessions. Every text in them
//! can come from a yard, so every text must be escaped before it is written, and the line of an
//! event that holds an unescaped text is not believed when the log is read.

use sandyard::{log::*, types::*};
use serde_json::{Value, json};
use std::fs;

/// An escape code, a line break, a quotation mark, a backslash, a character that turns text round
/// and more characters than any text of the log may have.
fn hostile() -> String {
    format!("x\u{1b}[2J\n\"\\\u{202e}y{}", "z".repeat(400))
}

/// One of each new event, with the hostile text in every field that holds a text.
fn events() -> Vec<LogEvent> {
    let time = |ms| Timestamp::from_unix_ms(ms);
    let text = hostile;
    vec![
        LogEvent::ServerAllowed {
            time: time(1),
            host: text(),
            port: 443,
            until_stop: false,
        },
        LogEvent::ServerDenied {
            time: time(2),
            host: text(),
            port: 8443,
            cut: 3,
            reason: None,
        },
        LogEvent::KeyUsed {
            time: time(3),
            decision: ConnectionDecision::Allowed,
            key: text(),
            host: text(),
            path: text(),
            reason: None,
        },
        LogEvent::KeyUsed {
            time: time(4),
            decision: ConnectionDecision::Blocked,
            key: text(),
            host: text(),
            path: text(),
            reason: Some(text()),
        },
        LogEvent::KeyOutcomeUnknown {
            time: time(4),
            key: text(),
            host: text(),
            path: text(),
            reason: text(),
        },
        LogEvent::ModelUsed {
            time: time(4),
            server: text(),
            path: text(),
            outcome: ModelOutcome::Sent,
            body_bytes: 12,
            reason: None,
            place: None,
        },
        LogEvent::ModelUsed {
            time: time(4),
            server: text(),
            path: text(),
            outcome: ModelOutcome::Refused,
            body_bytes: 0,
            reason: Some(text()),
            place: Some(text()),
        },
        LogEvent::ModelUsed {
            time: time(4),
            server: text(),
            path: text(),
            outcome: ModelOutcome::BrokenOff,
            body_bytes: 34,
            reason: Some(text()),
            place: None,
        },
        LogEvent::Push {
            time: time(4),
            decision: ConnectionDecision::Allowed,
            repository: text(),
            reference: text(),
            old_commit: text(),
            new_commit: text(),
            forced: true,
            reason: None,
        },
        LogEvent::Push {
            time: time(5),
            decision: ConnectionDecision::Blocked,
            repository: text(),
            reference: text(),
            old_commit: text(),
            new_commit: text(),
            forced: false,
            reason: Some(text()),
        },
        LogEvent::PullRequest {
            time: time(6),
            decision: ConnectionDecision::Allowed,
            repository: text(),
            branch: text(),
            number: Some(7),
            reason: None,
        },
        LogEvent::PullRequest {
            time: time(7),
            decision: ConnectionDecision::Blocked,
            repository: text(),
            branch: text(),
            number: None,
            reason: Some(text()),
        },
        LogEvent::Published {
            time: time(8),
            host_port: 8080,
            yard_port: 3000,
        },
        LogEvent::Unpublished {
            time: time(9),
            host_port: 8080,
            yard_port: 3000,
        },
        LogEvent::Exec {
            time: time(10),
            shell: false,
            exit_code: Some(3),
        },
        LogEvent::Exec {
            time: time(11),
            shell: true,
            exit_code: None,
        },
        LogEvent::Attached { time: time(12) },
        LogEvent::Detached { time: time(13) },
        LogEvent::ModelOff {
            time: time(14),
            server: text(),
        },
    ]
}

/// The texts of a value, and where they stand. The words that Sandyard writes itself are left out.
fn texts(value: &Value, name: &str, out: &mut Vec<(String, String)>) {
    match value {
        Value::String(text) if !["event", "decision", "outcome", "time"].contains(&name) => {
            out.push((name.to_owned(), text.clone()));
        }
        Value::Object(fields) => fields.iter().for_each(|(n, v)| texts(v, n, out)),
        Value::Array(items) => items.iter().for_each(|v| texts(v, name, out)),
        _ => (),
    }
}

fn written(events: &[LogEvent]) -> (tempfile::TempDir, RunLog, String) {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let paths = SandyardPaths::with_base(&dir.path().canonicalize().unwrap());
    let run = RunId::new("run-1").unwrap();
    let mut log = open_run_log(&paths, &run).unwrap();
    let start = LogEvent::Start {
        time: Timestamp::from_unix_ms(0),
        run_id: run,
        yard: YardId::new("yard-1").unwrap(),
        preset: None,
        version: "0.1.0".to_owned(),
        allowed_servers: Vec::new(),
        limits: YardLimits::default(),
        worktree_id: None,
        shared_cpu_quota_percent: None,
        rules_checksum: "c0ffee".to_owned(),
    };
    record_event(&mut log, start).unwrap();
    for event in events {
        record_event(&mut log, event.clone()).unwrap();
    }
    let end = LogEvent::End {
        time: Timestamp::from_unix_ms(99),
        reason: EndReason::CommandExited,
        memory_cause: None,
        memory_unwritten: None,
        exit_code: Some(0),
        nono_audit: NonoAuditStatus::Intact,
    };
    record_event(&mut log, end).unwrap();
    let file = fs::read_to_string(&log.path).unwrap();
    let read = read_run_log(&log.path).unwrap();
    (dir, read, file)
}

#[test]
fn the_log_shows_the_memory_that_was_set() {
    let shown = |guaranteed_memory_bytes| {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let paths = SandyardPaths::with_base(&dir.path().canonicalize().unwrap());
        let run = RunId::new("run-1").unwrap();
        let mut log = open_run_log(&paths, &run).unwrap();
        let limits = YardLimits {
            memory_bytes: 256 * 1024 * 1024 + 1024,
            guaranteed_memory_bytes,
            ..YardLimits::default()
        };
        record_event(
            &mut log,
            LogEvent::Start {
                time: Timestamp::from_unix_ms(0),
                run_id: run,
                yard: YardId::new("yard-1").unwrap(),
                preset: None,
                version: "0.1.0".to_owned(),
                allowed_servers: Vec::new(),
                limits,
                worktree_id: None,
                shared_cpu_quota_percent: None,
                rules_checksum: "c0ffee".to_owned(),
            },
        )
        .unwrap();
        show(&read_run_log(&log.path).unwrap())
    };
    let text = shown(None);
    assert!(text.contains("262145 KiB of memory"), "{text}");
    assert!(!text.contains("256 MiB of memory"), "{text}");
    // A log of an earlier version names no guaranteed part, and nobody makes one up.
    assert!(!text.contains("guaranteed"), "{text}");
    let text = shown(Some(100 << 20));
    assert!(
        text.contains(", 12 h, 100 MiB of the memory guaranteed\n"),
        "{text}"
    );
}

/// The control: the text of a yard is dangerous as it is, so the test cannot pass by accident.
#[test]
fn the_hostile_text_is_dangerous_before_it_is_written() {
    let all = events();
    let mut found = Vec::new();
    for event in &all {
        texts(&serde_json::to_value(event).unwrap(), "", &mut found);
    }
    // One host, one host, three and four of the keys, four of a key without a known outcome,
    // two, four and three of the model servers, four and five of the pushes, two and three of the
    // pull requests, one of a model server that was switched off.
    assert_eq!(
        found.len(),
        1 + 1 + 3 + 4 + 4 + 2 + 4 + 3 + 4 + 5 + 2 + 3 + 1
    );
    for (name, text) in &found {
        assert_eq!(*text, hostile(), "{name}");
    }
    let line = serde_json::to_string(&all[2]).unwrap();
    assert!(line.contains("\\u001b"), "{line}");
    assert!(line.contains('\u{202e}'), "{line}");
}

#[test]
fn every_text_of_every_new_event_is_escaped_in_the_file() {
    let all = events();
    let (_dir, read, file) = written(&all);
    assert_eq!(read.problems, Vec::<String>::new());
    // The first line, the events, and the end.
    assert_eq!(read.events.len(), all.len() + 2);
    for line in file.lines() {
        assert!(line.chars().all(|c| !c.is_control()), "{line:?}");
        assert!(!line.contains('\u{202e}'), "{line:?}");
    }
    let shown = show(&read);
    assert!(
        !shown.contains('\u{1b}') && !shown.contains('\u{202e}'),
        "{shown:?}"
    );
    for (before, after) in all.iter().zip(&read.events[1..]) {
        let (mut was, mut now) = (Vec::new(), Vec::new());
        texts(&serde_json::to_value(before).unwrap(), "", &mut was);
        texts(&serde_json::to_value(after).unwrap(), "", &mut now);
        assert_eq!(was.len(), now.len(), "{before:?}");
        for ((name, original), (_, escaped)) in was.iter().zip(&now) {
            assert_ne!(
                original, escaped,
                "{name} of {before:?} was written as it came"
            );
            assert!(
                escaped.contains("\\u{202e}")
                    && escaped.contains("\\x1b")
                    && escaped.contains("more bytes"),
                "{name}: {escaped}"
            );
        }
    }
}

/// A line whose text was not escaped was not written by this module, so it is not believed.
#[test]
fn an_event_with_a_text_that_was_not_escaped_is_not_believed() {
    let (_dir, read, file) = written(&[]);
    assert!(read.problems.is_empty());
    let first = file.lines().next().unwrap().to_owned();
    let bad = LogEvent::KeyUsed {
        time: Timestamp::from_unix_ms(3),
        decision: ConnectionDecision::Allowed,
        key: hostile(),
        host: "h".to_owned(),
        path: "/".to_owned(),
        reason: None,
    };
    let forged = format!("{first}\n{}\n", serde_json::to_string(&bad).unwrap());
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let path = dir.path().join("forged.jsonl");
    fs::write(&path, forged).unwrap();
    let read = read_run_log(&path).unwrap();
    assert_eq!(read.events.len(), 1, "{:?}", read.events);
    assert!(
        read.problems[0].contains("Line 2 is damaged"),
        "{:?}",
        read.problems
    );
}

#[test]
fn the_new_events_are_told_in_words_and_keep_their_names_in_the_file() {
    let all: Vec<LogEvent> = events()
        .into_iter()
        .map(|mut event| {
            // Short texts, to read the words.
            match &mut event {
                LogEvent::KeyUsed {
                    key,
                    host,
                    path,
                    reason,
                    ..
                } => {
                    *key = "model".to_owned();
                    *host = "api.example.com".to_owned();
                    *path = "/v1/".to_owned();
                    if let Some(why) = reason {
                        *why = "wrong method".to_owned();
                    }
                }
                LogEvent::KeyOutcomeUnknown {
                    key,
                    host,
                    path,
                    reason,
                    ..
                } => {
                    *key = "model".to_owned();
                    *host = "api.example.com".to_owned();
                    *path = "/v1/".to_owned();
                    *reason = "key-sent-unknown".to_owned();
                }
                LogEvent::Push { repository, .. } => *repository = "o/r".to_owned(),
                LogEvent::ModelOff { server, .. } => *server = "home".to_owned(),
                _ => (),
            }
            event
        })
        .collect();
    let (_dir, read, file) = written(&all);
    let tags: Vec<&str> = file
        .lines()
        .skip(1)
        .map(|line| {
            line.split("\"event\":\"")
                .nth(1)
                .unwrap()
                .split('"')
                .next()
                .unwrap()
        })
        .collect();
    assert_eq!(
        tags,
        [
            "server_allowed",
            "server_denied",
            "key_used",
            "key_used",
            "key_outcome_unknown",
            "model_used",
            "model_used",
            "model_used",
            "push",
            "push",
            "pull_request",
            "pull_request",
            "published",
            "unpublished",
            "exec",
            "exec",
            "attached",
            "detached",
            "model_off",
            "end",
        ]
    );
    let shown = show(&read);
    for word in [
        "  allow  ",
        "  deny   ",
        "  key    ",
        "  model  ",
        "  push   ",
        "  pull   ",
        "  publish    ",
        "  unpublish  ",
        "  exec   ",
        "  attach ",
        "  detach ",
    ] {
        assert!(shown.contains(word), "{word:?} in {shown}");
    }
    // It is written before the sending, so it does not say that something was sent.
    assert!(
        shown.contains("  model  rewritten request body of 12 bytes to "),
        "{shown}"
    );
    // Another request may stand between its two lines, so this one has the size too.
    assert!(
        shown.contains(", rewritten request body of 34 bytes. Why: "),
        "{shown}"
    );
    assert!(
        shown.contains("model put in for api.example.com, path /v1/.\n"),
        "{shown}"
    );
    assert!(
        shown.contains("REFUSED model for api.example.com, path /v1/. Why: wrong method.\n"),
        "{shown}"
    );
    assert!(
        shown.contains(
            "model SENT, OUTCOME NOT KNOWN for api.example.com, path /v1/. Why: key-sent-unknown.\n"
        ),
        "{shown}"
    );
    assert!(
        shown.contains("  model  home switched off by you for the rest of this run.\n"),
        "{shown}"
    );
    assert!(shown.contains("allowed, forced: o/r"), "{shown}");
    assert!(shown.contains("REFUSED: o/r"), "{shown}");
    assert!(shown.contains("3 open connections ended"), "{shown}");
    assert!(
        shown.contains("A shell of the owner ended in the yard.\n"),
        "{shown}"
    );
    assert!(
        shown.contains("opened: ") && shown.contains("number 7"),
        "{shown}"
    );
}

fn log_schema() -> jsonschema::Validator {
    jsonschema::validator_for(
        &serde_json::from_str(include_str!("../docs/schema/log.json")).unwrap(),
    )
    .unwrap()
}

fn summary_schema() -> jsonschema::Validator {
    let log: Value = serde_json::from_str(include_str!("../docs/schema/log.json")).unwrap();
    let registry = jsonschema::Registry::new()
        .add("https://example.invalid/log.json", log)
        .unwrap()
        .prepare()
        .unwrap();
    jsonschema::options()
        .with_registry(&registry)
        .with_base_uri("https://example.invalid/summary.json")
        .build(&serde_json::from_str(include_str!("../docs/schema/summary.json")).unwrap())
        .unwrap()
}

fn allowed_event(until_stop: bool) -> LogEvent {
    LogEvent::ServerAllowed {
        time: Timestamp::from_unix_ms(1),
        host: "extra.example".into(),
        port: 443,
        until_stop,
    }
}

/// The follow JSON form of a marked and of an ordinary `allow`, checked against `log.json`.
#[test]
fn server_allowed_json_forms_match_the_log_schema() {
    let validator = log_schema();
    let marked = sandyard::json::to_line(&allowed_event(true)).unwrap();
    let marked_value: Value = serde_json::from_str(&marked).unwrap();
    assert_eq!(marked_value["until_stop"], Value::Bool(true));
    assert!(validator.is_valid(&marked_value), "{marked_value}");
    let ordinary = sandyard::json::to_line(&allowed_event(false)).unwrap();
    let ordinary_value: Value = serde_json::from_str(&ordinary).unwrap();
    assert!(
        !ordinary_value
            .as_object()
            .unwrap()
            .contains_key("until_stop")
    );
    assert!(validator.is_valid(&ordinary_value), "{ordinary_value}");
    let mut retyped = marked_value.clone();
    retyped["until_stop"] = json!("yes");
    assert!(!validator.is_valid(&retyped));
    let mut extra = marked_value;
    extra["extra"] = json!(1);
    assert!(!validator.is_valid(&extra));
}

/// The end at the yard's own limit with file data that was not written yet, and one of 0.7 without it.
#[test]
fn an_end_with_unwritten_file_data_matches_the_log_schema() {
    let validator = log_schema();
    let end = |memory_cause, memory_unwritten| {
        let end = LogEvent::End {
            time: Timestamp::from_unix_ms(1),
            reason: EndReason::MemoryLimitExceeded,
            memory_cause,
            memory_unwritten,
            exit_code: None,
            nono_audit: NonoAuditStatus::Intact,
        };
        serde_json::from_str::<Value>(&sandyard::json::to_line(&end).unwrap()).unwrap()
    };
    let with = end(Some(MemoryCause::OwnLimit), Some(5 << 20));
    assert_eq!(with["memory_unwritten"], json!(5 << 20));
    assert!(validator.is_valid(&with), "{with}");
    let without = end(Some(MemoryCause::OwnLimit), None);
    assert!(without.get("memory_unwritten").is_none(), "{without}");
    assert!(validator.is_valid(&without), "{without}");
    for cause in [Some(MemoryCause::SharedLimit), None] {
        assert!(validator.is_valid(&end(cause, None)), "{cause:?}");
        assert!(!validator.is_valid(&end(cause, Some(5))), "{cause:?}");
    }
    let mut retyped = with;
    retyped["memory_unwritten"] = json!("5");
    assert!(!validator.is_valid(&retyped));
}

/// The JSON form of a `deny` of the owner and of a closing by Sandyard itself, checked against
/// `log.json`: the first has no reason, the second has one that the schema knows.
#[test]
fn server_denied_json_forms_match_the_log_schema() {
    let validator = log_schema();
    let denied = |reason| LogEvent::ServerDenied {
        time: Timestamp::from_unix_ms(1),
        host: "extra.example".into(),
        port: 443,
        cut: 1,
        reason,
    };
    let ordinary: Value =
        serde_json::from_str(&sandyard::json::to_line(&denied(None)).unwrap()).unwrap();
    assert!(!ordinary.as_object().unwrap().contains_key("reason"));
    assert!(validator.is_valid(&ordinary), "{ordinary}");
    let by_sandyard = denied(Some(ClosedReason::ExclusionsUnread));
    let by_sandyard: Value =
        serde_json::from_str(&sandyard::json::to_line(&by_sandyard).unwrap()).unwrap();
    assert_eq!(by_sandyard["reason"], json!("exclusions-unread"));
    assert!(validator.is_valid(&by_sandyard), "{by_sandyard}");
    let mut unknown = by_sandyard;
    unknown["reason"] = json!("denied-by-nobody");
    assert!(!validator.is_valid(&unknown));
}

/// The second line about a key that went out has its own event, which the schema knows, and no
/// decision: a reader that counts the `key_used` lines counts the request once.
#[test]
fn a_key_outcome_unknown_line_matches_the_log_schema() {
    let validator = log_schema();
    let event = LogEvent::KeyOutcomeUnknown {
        time: Timestamp::from_unix_ms(1),
        key: "model".into(),
        host: "api.example.com".into(),
        path: "/v1/".into(),
        reason: "key-sent-unknown".into(),
    };
    let line: Value = serde_json::from_str(&sandyard::json::to_line(&event).unwrap()).unwrap();
    assert_eq!(line["event"], json!("key_outcome_unknown"));
    assert!(validator.is_valid(&line), "{line}");
    // The control: as a `key_used` line it would need a decision.
    let mut used = line.clone();
    used["event"] = json!("key_used");
    assert!(!validator.is_valid(&used));
}

/// Each outcome of a request to the model server, with what the schema knows of it.
#[test]
fn the_lines_about_a_model_server_match_the_log_schema() {
    let validator = log_schema();
    for (outcome, name, reason, place) in [
        (ModelOutcome::Sent, "sent", None, None),
        (
            ModelOutcome::Refused,
            "refused",
            Some("unknown-field"),
            Some("Body: tools"),
        ),
        (
            ModelOutcome::BrokenOff,
            "broken-off",
            Some("server-silent"),
            None,
        ),
    ] {
        let event = LogEvent::ModelUsed {
            time: Timestamp::from_unix_ms(1),
            server: "home".into(),
            path: "/v1/messages?beta=true".into(),
            outcome,
            body_bytes: 7,
            reason: reason.map(str::to_owned),
            place: place.map(str::to_owned),
        };
        let line = sandyard::json::to_line(&event).unwrap();
        let mut line: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(line["event"], json!("model_used"));
        assert_eq!(line["outcome"], json!(name));
        assert!(validator.is_valid(&line), "{line}");
        // The control: with anything more it is not.
        line["body"] = json!("x");
        assert!(!validator.is_valid(&line));
    }
}

/// `model off` has a line of its own, which names the server and nothing else.
#[test]
fn the_line_about_model_off_matches_the_log_schema() {
    let validator = log_schema();
    let event = LogEvent::ModelOff {
        time: Timestamp::from_unix_ms(1),
        server: "home".into(),
    };
    let line = sandyard::json::to_line(&event).unwrap();
    let mut line: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(line["event"], json!("model_off"));
    assert!(validator.is_valid(&line), "{line}");
    // The control: with anything more it is not.
    line["reason"] = json!("x");
    assert!(!validator.is_valid(&line));
}

/// A summary built from a real log, with a marked event and without the field, checked
/// against `summary.json` (whose events are `log.json`).
#[test]
fn summaries_with_and_without_the_until_stop_mark_match_the_summary_schema() {
    let validator = summary_schema();
    let summary = |events: &[LogEvent]| {
        let (_dir, read, _file) = written(events);
        let values: Vec<Value> = read
            .events
            .iter()
            .map(|event| {
                let mut value = serde_json::to_value(event).unwrap();
                value["schema_version"] = json!(1);
                value
            })
            .collect();
        json!({
            "schema_version": 1,
            "data": {
                "run_id": null, "yard": null, "preset": null, "start": null, "end": null,
                "reason": null, "exit_code": null, "events": values,
                "problems": [], "unbelieved_files": 0
            },
            "error": null
        })
    };
    let marked = summary(&[allowed_event(true)]);
    assert!(marked["data"]["events"][1]["until_stop"] == json!(true));
    assert!(validator.is_valid(&marked), "{marked}");
    let ordinary = summary(&[allowed_event(false)]);
    assert!(
        !ordinary["data"]["events"][1]
            .as_object()
            .unwrap()
            .contains_key("until_stop")
    );
    assert!(validator.is_valid(&ordinary), "{ordinary}");
}

#[test]
fn a_push_that_github_did_not_take_is_not_called_allowed() {
    let push = |forced, reason: Option<&str>| LogEvent::Push {
        time: Timestamp::from_unix_ms(1),
        decision: ConnectionDecision::Allowed,
        repository: "o/r".to_owned(),
        reference: "refs/heads/agent/yard-1/work".to_owned(),
        old_commit: "1".repeat(40),
        new_commit: "2".repeat(40),
        forced,
        reason: reason.map(str::to_owned),
    };
    let refused = Some(sandyard::push::guard::NOT_ON_GITHUB);
    let events = [push(false, refused), push(true, refused), push(false, None)];
    let (_dir, read, file) = written(&events);
    assert_eq!(file.matches("not-taken-by-github").count(), 2, "{file}");
    let shown = show(&read);
    assert_eq!(
        shown.matches("push   NOT TAKEN BY GITHUB: o/r").count(),
        2,
        "{shown}"
    );
    assert_eq!(shown.matches("push   allowed: o/r").count(), 1, "{shown}");
    assert!(!shown.contains("not-taken-by-github"), "{shown}");
}

/// Without an answer of GitHub that says it, nobody here knows what became of a push. The line says
/// that, and how to look, and a name that the yard chose is safe to copy into a terminal.
#[test]
fn a_push_without_an_answer_is_called_neither_taken_nor_not_taken() {
    let push = |reference: &str, reason: &str| LogEvent::Push {
        time: Timestamp::from_unix_ms(1),
        decision: ConnectionDecision::Allowed,
        repository: "o/r".to_owned(),
        reference: reference.to_owned(),
        old_commit: "1".repeat(40),
        new_commit: "2".repeat(40),
        forced: false,
        reason: Some(reason.to_owned()),
    };
    let unknown = sandyard::push::guard::TAKEN_UNKNOWN;
    let events = [
        push("refs/heads/agent/yard-1/work", unknown),
        push("refs/heads/agent/yard-1/$(touch${IFS}x);'", unknown),
        push(
            "refs/heads/agent/yard-1/known",
            sandyard::push::guard::NOT_ON_GITHUB,
        ),
    ];
    let (_dir, read, file) = written(&events);
    assert_eq!(file.matches(unknown).count(), 2, "{file}");
    let shown = show(&read);
    let (one, two) = ("1".repeat(40), "2".repeat(40));
    let line = format!(
        "push   NOT KNOWN WHETHER GITHUB TOOK IT: o/r, refs/heads/agent/yard-1/work, from {one} \
         to {two}. GitHub gave no answer that says it. To look: git ls-remote \
         https://github.com/o/r refs/heads/agent/yard-1/work (it shows {two} if GitHub took \
         it).\n"
    );
    assert!(shown.contains(&line), "{shown}");
    let quoted =
        r"git ls-remote https://github.com/o/r 'refs/heads/agent/yard-1/$(touch${IFS}x);'\'''";
    assert!(shown.contains(quoted), "{shown}");
    assert_eq!(shown.matches("NOT KNOWN WHETHER").count(), 2, "{shown}");
    // The control: what GitHub refused is still called that, and nothing here is called allowed.
    assert_eq!(shown.matches("push   NOT TAKEN BY GITHUB: o/r").count(), 1);
    assert!(
        !shown.contains("allowed") && !shown.contains(unknown),
        "{shown}"
    );
}
