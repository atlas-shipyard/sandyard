//! The events that the log has for pushes, keys, published ports and sessions. Every text in them
//! can come from a yard, so every text must be escaped before it is written, and the line of an
//! event that holds an unescaped text is not believed when the log is read.

use sandyard::{log::*, types::*};
use serde_json::Value;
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
        },
        LogEvent::ServerDenied {
            time: time(2),
            host: text(),
            port: 8443,
            cut: 3,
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
    ]
}

/// The texts of a value, and where they stand. The words that Sandyard writes itself are left out.
fn texts(value: &Value, name: &str, out: &mut Vec<(String, String)>) {
    match value {
        Value::String(text) if !["event", "decision", "time"].contains(&name) => {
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
        rules_checksum: "c0ffee".to_owned(),
    };
    record_event(&mut log, start).unwrap();
    for event in events {
        record_event(&mut log, event.clone()).unwrap();
    }
    let end = LogEvent::End {
        time: Timestamp::from_unix_ms(99),
        reason: EndReason::CommandExited,
        exit_code: Some(0),
        nono_audit: NonoAuditStatus::Intact,
    };
    record_event(&mut log, end).unwrap();
    let file = fs::read_to_string(&log.path).unwrap();
    let read = read_run_log(&log.path).unwrap();
    (dir, read, file)
}

/// The control: the text of a yard is dangerous as it is, so the test cannot pass by accident.
#[test]
fn the_hostile_text_is_dangerous_before_it_is_written() {
    let all = events();
    let mut found = Vec::new();
    for event in &all {
        texts(&serde_json::to_value(event).unwrap(), "", &mut found);
    }
    // One host, one host, three and four of the keys, four and five of the pushes, two and three
    // of the pull requests.
    assert_eq!(found.len(), 1 + 1 + 3 + 4 + 4 + 5 + 2 + 3);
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
                LogEvent::Push { repository, .. } => *repository = "o/r".to_owned(),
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
            "end",
        ]
    );
    let shown = show(&read);
    for word in [
        "  allow  ",
        "  deny   ",
        "  key    ",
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
    assert!(
        shown.contains("model put in for api.example.com, path /v1/.\n"),
        "{shown}"
    );
    assert!(
        shown.contains("REFUSED model for api.example.com, path /v1/. Why: wrong method.\n"),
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
