//! End-to-end tests for `sandyard log --follow` and `sandyard log --follow --json` (F48, F90).

mod helpers;

use helpers::{
    failpoints::*,
    owner::{Owner, property, unit, wait},
};
use sandyard::{
    log::{open_run_log, record_event},
    types::*,
};
use serde_json::Value;
use std::{
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, Write},
    os::unix::fs::symlink,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        helpers::failpoints::roles();
    }
    role
};

const LOG_SCHEMA: &str = include_str!("../docs/schema/log.json");

fn schema_validator() -> jsonschema::Validator {
    let schema: Value = serde_json::from_str(LOG_SCHEMA).unwrap();
    jsonschema::validator_for(&schema).unwrap()
}

fn start_event(run: &str, yard: &str, ms: u64) -> LogEvent {
    LogEvent::Start {
        time: Timestamp::from_unix_ms(ms),
        run_id: RunId::new(run).unwrap(),
        yard: YardId::new(yard).unwrap(),
        preset: None,
        version: "0.1.0".to_owned(),
        allowed_servers: vec![AllowedServer {
            host: "shop.example".to_owned(),
            port: 443,
        }],
        limits: YardLimits::default(),
        worktree_id: None,
        shared_cpu_quota_percent: None,
        rules_checksum: "c0ffee".to_owned(),
    }
}

fn connection_event(
    ms: u64,
    source: EventSource,
    host: &str,
    decision: ConnectionDecision,
    rule: &str,
) -> LogEvent {
    LogEvent::Connection {
        time: Timestamp::from_unix_ms(ms),
        source,
        host: host.to_owned(),
        port: 443,
        decision,
        rule: rule.to_owned(),
        address: (decision == ConnectionDecision::Allowed).then(|| "51.15.20.30".parse().unwrap()),
        bytes_sent: 0,
        bytes_received: 0,
        count: 1,
    }
}

fn end_event(ms: u64) -> LogEvent {
    LogEvent::End {
        time: Timestamp::from_unix_ms(ms),
        reason: EndReason::CommandExited,
        memory_cause: None,
        memory_unwritten: None,
        exit_code: Some(0),
        nono_audit: NonoAuditStatus::Intact,
    }
}

fn spawn_sandyard_log(base: &std::path::Path, state: &std::path::Path, args: &[&str]) -> Child {
    Command::new(env!("CARGO_BIN_EXE_sandyard"))
        .env_clear()
        .env("HOME", base)
        .env("XDG_STATE_HOME", state)
        .arg("log")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn spawn_line_reader(
    pipe: std::process::ChildStdout,
) -> (mpsc::Receiver<String>, thread::JoinHandle<()>) {
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let mut reader = BufReader::new(pipe);
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            let _ = tx.send(std::mem::take(&mut line));
        }
    });
    (rx, handle)
}

fn wait_for_line_matching(
    rx: &mpsc::Receiver<String>,
    collected: &mut Vec<String>,
    timeout: Duration,
    what: &str,
    mut pred: impl FnMut(&str) -> bool,
) -> String {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(found) = collected.iter().find(|l| pred(l)).cloned() {
            return found;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(
            !left.is_zero(),
            "timed out waiting for {what}: {collected:#?}"
        );
        match rx.recv_timeout(left) {
            Ok(line) => collected.push(line),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                panic!("timed out waiting for {what}: {collected:#?}");
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                panic!("stdout closed before {what}: {collected:#?}");
            }
        }
    }
}

fn assert_valid_json_event(line: &str, validator: &jsonschema::Validator) -> Value {
    assert_eq!(
        escape_control_chars(line.trim_end_matches('\n'), false),
        line.trim_end_matches('\n'),
        "unseen or control character leaked into JSON line: {line:?}"
    );
    let value: Value =
        serde_json::from_str(line).unwrap_or_else(|e| panic!("bad json {line:?}: {e}"));
    assert_eq!(value["schema_version"], 1);
    assert!(
        validator.is_valid(&value),
        "schema rejected {line}: {:?}",
        validator.iter_errors(&value).collect::<Vec<_>>()
    );
    value
}

#[test]
fn follow_emits_events_in_pieces_with_control_codes_and_cut_lines() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path().canonicalize().unwrap();
    let paths = SandyardPaths::with_base(&base);
    let state = paths.logs_dir.parent().unwrap().parent().unwrap();
    let run_id = RunId::new("run-live").unwrap();
    let validator = schema_validator();

    // Prepare the initial Start line, plus a second log used to craft exact serialized lines.
    let mut writer = open_run_log(&paths, &run_id).unwrap();
    record_event(&mut writer, start_event("run-live", "yard-1", 10)).unwrap();

    let mut scratch = open_run_log(&paths, &RunId::new("scratch").unwrap()).unwrap();
    record_event(&mut scratch, start_event("scratch", "yard-1", 10)).unwrap();
    let scratch_start = fs::read(&scratch.path).unwrap();
    record_event(
        &mut scratch,
        connection_event(
            20,
            EventSource::Filter,
            "shop.example",
            ConnectionDecision::Allowed,
            "on-list",
        ),
    )
    .unwrap();
    let with_allowed = fs::read(&scratch.path).unwrap();
    let allowed_line = with_allowed[scratch_start.len()..].to_vec();
    record_event(&mut scratch, end_event(50)).unwrap();
    let with_end = fs::read(&scratch.path).unwrap();
    let end_line = with_end[with_allowed.len()..].to_vec();
    drop(scratch);
    fs::remove_file(paths.run_log_path(&RunId::new("scratch").unwrap())).unwrap();

    // Spawn both `sandyard log --follow` and `sandyard log --follow --json`.
    let mut text_child = spawn_sandyard_log(&base, state, &["--follow", "--run", "run-live"]);
    let mut json_child =
        spawn_sandyard_log(&base, state, &["--follow", "--json", "--run", "run-live"]);

    let (text_rx, text_reader) = spawn_line_reader(text_child.stdout.take().unwrap());
    let (json_rx, json_reader) = spawn_line_reader(json_child.stdout.take().unwrap());
    let mut text_lines = Vec::new();
    let mut json_lines = Vec::new();

    wait_for_line_matching(
        &text_rx,
        &mut text_lines,
        Duration::from_secs(2),
        "start text",
        |l| l.contains("Run run-live, yard yard-1"),
    );
    let first_json = wait_for_line_matching(
        &json_rx,
        &mut json_lines,
        Duration::from_secs(2),
        "start json",
        |l| l.contains("\"start\""),
    );
    assert_valid_json_event(&first_json, &validator);

    // Append ONLY the first half of the allowed Connection line (no '\n').
    let half = allowed_line.len() / 2;
    let mut raw_appender = OpenOptions::new().append(true).open(&writer.path).unwrap();
    raw_appender.write_all(&allowed_line[..half]).unwrap();
    raw_appender.flush().unwrap();

    // Give follow multiple poll cycles and verify half a line is never printed.
    thread::sleep(Duration::from_millis(200));
    while let Ok(line) = text_rx.try_recv() {
        text_lines.push(line);
    }
    while let Ok(line) = json_rx.try_recv() {
        json_lines.push(line);
    }
    assert!(
        !text_lines
            .iter()
            .any(|l| l.contains("shop.example") && l.contains("allowed")),
        "half-line emitted in text: {text_lines:#?}"
    );
    assert_eq!(
        json_lines.len(),
        1,
        "half-line emitted in json: {json_lines:#?}"
    );

    // Finish the allowed Connection line. Both followers must emit it within 2 seconds.
    raw_appender.write_all(&allowed_line[half..]).unwrap();
    raw_appender.flush().unwrap();

    wait_for_line_matching(
        &text_rx,
        &mut text_lines,
        Duration::from_secs(2),
        "allowed text",
        |l| l.contains("  allowed  shop.example, port 443."),
    );
    let allowed_json = wait_for_line_matching(
        &json_rx,
        &mut json_lines,
        Duration::from_secs(2),
        "allowed json",
        |l| l.contains("\"shop.example\""),
    );
    assert_valid_json_event(&allowed_json, &validator);

    // Append a blocked name and a blocked name full of control codes via LogWriter.
    // Note: write directly past the partial line offset by resetting writer or writing new events
    // through a fresh JSON line? Wait: `writer` tracks `bytes_written`, which did not include the
    // raw-appended `allowed_line`. So serialize the next events and append them to `raw_appender`.
    let blocked_plain = connection_event(
        30,
        EventSource::Nono,
        "forbidden.example",
        ConnectionDecision::Blocked,
        "nono",
    );
    let blocked_ctrl = connection_event(
        40,
        EventSource::Nono,
        "ctrl\x1b[31m\n\r\u{202e}.example",
        ConnectionDecision::Blocked,
        "nono",
    );
    let denied_shop = LogEvent::ServerDenied {
        time: Timestamp::from_unix_ms(41),
        host: "shop.example".to_owned(),
        port: 443,
        cut: 1,
        reason: None,
    };
    let blocked_after_deny = connection_event(
        42,
        EventSource::Nono,
        "shop.example",
        ConnectionDecision::Blocked,
        "nono",
    );
    let allowed_extra = LogEvent::ServerAllowed {
        time: Timestamp::from_unix_ms(43),
        host: "extra.example".to_owned(),
        port: 443,
        until_stop: false,
    };
    let blocked_after_allow = connection_event(
        44,
        EventSource::Nono,
        "extra.example",
        ConnectionDecision::Blocked,
        "nono",
    );
    let mut helper = open_run_log(&paths, &RunId::new("helper").unwrap()).unwrap();
    record_event(&mut helper, start_event("helper", "yard-1", 10)).unwrap();
    let h0 = fs::read(&helper.path).unwrap().len();
    record_event(&mut helper, blocked_plain).unwrap();
    record_event(&mut helper, blocked_ctrl).unwrap();
    record_event(&mut helper, denied_shop).unwrap();
    record_event(&mut helper, blocked_after_deny).unwrap();
    record_event(&mut helper, allowed_extra).unwrap();
    record_event(&mut helper, blocked_after_allow).unwrap();
    let extra_lines = fs::read(&helper.path).unwrap()[h0..].to_vec();
    drop(helper);
    fs::remove_file(paths.run_log_path(&RunId::new("helper").unwrap())).unwrap();

    raw_appender.write_all(&extra_lines).unwrap();
    raw_appender.flush().unwrap();

    wait_for_line_matching(
        &text_rx,
        &mut text_lines,
        Duration::from_secs(2),
        "blocked text",
        // This folder has no yard `yard-1`, so no project of it is proven, and no command is shown.
        |l| l.contains("  blocked  forbidden.example, port 443"),
    );
    wait_for_line_matching(
        &text_rx,
        &mut text_lines,
        Duration::from_secs(2),
        "no command without a yard",
        |l| {
            l == "No command to allow a blocked server is shown, because its yard is gone or cannot be read. Such a command could change another project.\n"
        },
    );
    wait_for_line_matching(
        &text_rx,
        &mut text_lines,
        Duration::from_secs(2),
        "ctrl blocked text",
        |l| l.contains(r"ctrl\x1b[31m\n\r\u{202e}.example"),
    );
    wait_for_line_matching(
        &text_rx,
        &mut text_lines,
        Duration::from_secs(2),
        "post-deny shop hint text",
        |l| l.contains("  blocked  shop.example, port 443, by nono. Not on the list."),
    );
    wait_for_line_matching(
        &text_rx,
        &mut text_lines,
        Duration::from_secs(2),
        "post-allow extra text",
        |l| l.contains("On the list, but refused."),
    );
    let blocked_json = wait_for_line_matching(
        &json_rx,
        &mut json_lines,
        Duration::from_secs(2),
        "blocked json",
        |l| l.contains("forbidden.example"),
    );
    assert_valid_json_event(&blocked_json, &validator);
    let ctrl_json = wait_for_line_matching(
        &json_rx,
        &mut json_lines,
        Duration::from_secs(2),
        "ctrl json",
        |l| l.contains("ctrl"),
    );
    assert_valid_json_event(&ctrl_json, &validator);
    let deny_json = wait_for_line_matching(
        &json_rx,
        &mut json_lines,
        Duration::from_secs(2),
        "deny json",
        |l| l.contains("\"server_denied\"") && l.contains("\"shop.example\""),
    );
    assert_valid_json_event(&deny_json, &validator);
    let allow_json = wait_for_line_matching(
        &json_rx,
        &mut json_lines,
        Duration::from_secs(2),
        "allow json",
        |l| l.contains("\"server_allowed\"") && l.contains("\"extra.example\""),
    );
    assert_valid_json_event(&allow_json, &validator);

    // Append a damaged/cut line terminated by '\n', then End in two pieces.
    raw_appender
        .write_all(b"{\"event\":\"connection\",\"host\":\"cut-line\n")
        .unwrap();
    raw_appender.flush().unwrap();

    let end_half = end_line.len() / 2;
    raw_appender.write_all(&end_line[..end_half]).unwrap();
    raw_appender.flush().unwrap();
    thread::sleep(Duration::from_millis(80));
    let stop_sent = Instant::now();
    raw_appender.write_all(&end_line[end_half..]).unwrap();
    raw_appender.flush().unwrap();
    drop(raw_appender);
    drop(writer);

    // Both processes must exit 0 after the End record. The limit only ends a follow that never does,
    // because a busy computer can take seconds to give one its turn.
    let deadline = stop_sent + Duration::from_secs(20);
    let wait_exit = |child: &mut Child, name: &str| {
        while Instant::now() < deadline {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success(), "{name} failed with {status}");
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let _ = child.kill();
        panic!("{name} did not exit within 20 seconds after End");
    };
    wait_exit(&mut text_child, "text follow");
    wait_exit(&mut json_child, "json follow");

    text_reader.join().unwrap();
    json_reader.join().unwrap();
    while let Ok(line) = text_rx.try_recv() {
        text_lines.push(line);
    }
    while let Ok(line) = json_rx.try_recv() {
        json_lines.push(line);
    }

    let text_all = text_lines.concat();
    assert!(
        !text_all.contains('\x1b') && !text_all.contains('\u{202e}') && !text_all.contains('\r')
    );
    assert!(text_all.contains("Not believed: Line 9 is damaged. It is ignored.\n"));
    assert!(text_all.contains("  end    command-exited, exit code 0\n"));

    assert_eq!(json_lines.len(), 10, "{json_lines:#?}");
    for line in &json_lines {
        assert_valid_json_event(line, &validator);
    }
    assert_eq!(
        serde_json::from_str::<Value>(&json_lines[8]).unwrap()["event"],
        "notice"
    );
    assert!(json_lines[8].contains("Line 9 is damaged. It is ignored."));
    assert!(json_lines.last().unwrap().contains("\"end\""));

    let text_err = std::io::read_to_string(text_child.stderr.take().unwrap()).unwrap();
    let json_err = std::io::read_to_string(json_child.stderr.take().unwrap()).unwrap();
    assert_eq!(text_err, "");
    assert_eq!(json_err, "");
}

#[test]
fn follow_ends_at_the_end_and_the_whole_log_says_why_the_yard_stays() {
    let base = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = base.path().canonicalize().unwrap();
    let paths = SandyardPaths::with_base(&base);
    let run = RunId::new("run-1").unwrap();
    let mut writer = open_run_log(&paths, &run).unwrap();
    record_event(&mut writer, start_event("run-1", "yard-1", 1)).unwrap();
    record_event(&mut writer, end_event(2)).unwrap();
    drop(writer);
    let stays = LogEvent::Retained {
        time: Timestamp::from_unix_ms(3),
        reason: EndReason::CommandExited,
        detail: "1 commit is not landed".to_owned(),
    };
    let mut file = OpenOptions::new()
        .append(true)
        .open(paths.run_log_path(&run))
        .unwrap();
    writeln!(file, "{}", serde_json::to_string(&stays).unwrap()).unwrap();

    let log = |args: &[&str]| {
        // It has to end by itself.
        let out = Command::new("timeout")
            .args([
                "20",
                env!("CARGO_BIN_EXE_sandyard"),
                "log",
                "--run",
                "run-1",
            ])
            .args(args)
            .env("HOME", &base)
            .env("XDG_STATE_HOME", base.join("state"))
            .output()
            .unwrap();
        assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    let shown = log(&["--follow"]);
    assert!(shown.contains("command-exited"), "{shown}");
    assert!(
        !shown.contains("retained") && !shown.contains("wrong place"),
        "{shown}"
    );
    let validator = schema_validator();
    let shown = log(&["--follow", "--json"]);
    let kinds = shown
        .lines()
        .map(|line| assert_valid_json_event(line, &validator)["event"].clone());
    assert_eq!(kinds.collect::<Vec<_>>(), ["start", "end"]);

    let whole: Value = serde_json::from_str(&log(&["--json"])).unwrap();
    let whole = &whole["data"];
    assert_eq!(whole["problems"], serde_json::json!([]), "{whole}");
    let last = whole["events"].as_array().unwrap().last().unwrap();
    assert!(validator.is_valid(last), "{last}");
    assert_eq!(last["event"], "retained");
    assert_eq!(last["detail"], "1 commit is not landed");
}

#[test]
fn cli_accepts_log_follow_and_json() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path().canonicalize().unwrap();
    let paths = SandyardPaths::with_base(&base);
    let state = paths.logs_dir.parent().unwrap().parent().unwrap();
    let mut writer = open_run_log(&paths, &RunId::new("run-1").unwrap()).unwrap();
    record_event(
        &mut writer,
        start_event("run-1", "yard-1", 1_765_760_523_456),
    )
    .unwrap();
    record_event(&mut writer, end_event(1_765_760_523_457)).unwrap();
    drop(writer);
    let output = Command::new(env!("CARGO_BIN_EXE_sandyard"))
        .env_clear()
        .env("HOME", &base)
        .env("XDG_STATE_HOME", state)
        .args(["log", "--follow", "--json", "--run", "run-1"])
        .output()
        .unwrap();
    let out = String::from_utf8(output.stdout).unwrap();
    let err = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(0), "{err}{out}");
    assert!(out.contains("\"event\":\"start\""), "{out}");
}

#[test]
fn follow_selects_newest_yard_log_handles_broken_pipe_and_refuses_symlinks() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path().canonicalize().unwrap();
    let paths = SandyardPaths::with_base(&base);
    let state = paths.logs_dir.parent().unwrap().parent().unwrap();

    for (run, yard, ms) in [("a", "yard-1", 5), ("b", "yard-1", 9), ("c", "yard-2", 99)] {
        let mut log = open_run_log(&paths, &RunId::new(run).unwrap()).unwrap();
        record_event(&mut log, start_event(run, yard, ms)).unwrap();
        record_event(&mut log, end_event(ms + 1)).unwrap();
    }

    let out = Command::new(env!("CARGO_BIN_EXE_sandyard"))
        .env_clear()
        .env("HOME", &base)
        .env("XDG_STATE_HOME", state)
        .args(["log", "--follow", "--yard", "yard-1"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("Run b, yard yard-1"), "{stdout}");
    assert!(!stdout.contains("Run a,"), "{stdout}");

    // Missing run refuses with no-log.
    let missing = Command::new(env!("CARGO_BIN_EXE_sandyard"))
        .env_clear()
        .env("HOME", &base)
        .env("XDG_STATE_HOME", state)
        .args(["log", "--follow", "--run", "missing"])
        .output()
        .unwrap();
    assert!(!missing.status.success());
    assert_eq!(
        String::from_utf8(missing.stderr).unwrap(),
        "sandyard: refused: no-log\nThere is no log of run missing.\nCheck the name in the start message. A stopped yard keeps its runs in the folder of the logs; `sandyard ls` shows a run name only while that yard runs.\n"
    );

    // Symlinked log refuses without reading target.
    symlink(
        paths.run_log_path(&RunId::new("b").unwrap()),
        paths.run_log_path(&RunId::new("linked").unwrap()),
    )
    .unwrap();
    let linked = Command::new(env!("CARGO_BIN_EXE_sandyard"))
        .env_clear()
        .env("HOME", &base)
        .env("XDG_STATE_HOME", state)
        .args(["log", "--follow", "--run", "linked"])
        .output()
        .unwrap();
    assert!(!linked.status.success());
    assert!(linked.stdout.is_empty());
    let linked_err = String::from_utf8(linked.stderr).unwrap();
    assert!(
        linked_err.contains("refused: unsafe-folder"),
        "{linked_err}"
    );

    // BrokenPipe exits 0 immediately even without an End event.
    let mut ongoing = open_run_log(&paths, &RunId::new("ongoing").unwrap()).unwrap();
    record_event(&mut ongoing, start_event("ongoing", "yard-1", 100)).unwrap();
    let mut child = spawn_sandyard_log(&base, state, &["--follow", "--json", "--run", "ongoing"]);
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut first = String::new();
    reader.read_line(&mut first).unwrap();
    assert!(first.contains("\"start\""));
    drop(reader);
    // Write one more event so the child attempts to write into the closed pipe.
    record_event(
        &mut ongoing,
        connection_event(
            101,
            EventSource::Nono,
            "after-close.example",
            ConnectionDecision::Blocked,
            "nono",
        ),
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "{status}");
            break;
        }
        assert!(Instant::now() < deadline, "BrokenPipe child did not exit");
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn running_yard_follow_emits_allowed_and_blocked_events_within_two_seconds() {
    if !outside() {
        return;
    }
    let Some(lab) = Lab::new() else { return };

    let script = format!(
        "echo ready
         until [ -e go ]; do sleep 0.02; done
         curl -sk --max-time 10 https://shop.example/page >/dev/null || exit 8
         curl -sk --max-time 10 https://forbidden.example/ >/dev/null || true
         python3 -I -c \"{ASK}
ask('user:secret\\x1b[31m@ctrl.example')
ask('plain.example')\" || exit 9
         echo asked
         until [ -e denied ]; do sleep 0.02; done
         curl -sk --max-time 10 https://shop.example/page >/dev/null || true
         echo post_deny
         until [ -e done ]; do sleep 0.02; done
         exit 0"
    );
    let mut plan = lab.plan(&script);
    plan.servers = vec!["shop.example".to_owned()];
    let mut run = lab.start(&plan);
    run.says("ready");

    let yard_name = lab.yards()[0].clone();
    let yard_dir = lab.paths().yards_dir.join(&yard_name);
    let copy_dir = names(&yard_dir)
        .into_iter()
        .map(|name| yard_dir.join(name))
        .find(|path| path.join("file").exists())
        .unwrap();

    // Start both `log --follow --run ...` and `log --follow --json --yard ...` while running.
    let spawn_follow = |extra: &[&str]| {
        let mut cmd = lab.sandyard();
        cmd.arg("log").arg("--follow").args(extra);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        cmd.spawn().unwrap()
    };
    let mut text_follow = spawn_follow(&["--run", &run.name]);
    let mut json_follow = spawn_follow(&["--json", "--yard", &yard_name]);

    let (text_rx, text_reader) = spawn_line_reader(text_follow.stdout.take().unwrap());
    let (json_rx, json_reader) = spawn_line_reader(json_follow.stdout.take().unwrap());
    let mut text_lines = Vec::new();
    let mut json_lines = Vec::new();

    wait_for_line_matching(
        &text_rx,
        &mut text_lines,
        Duration::from_secs(2),
        "start text",
        |l| l.contains(&format!("Run {}", run.name)),
    );
    wait_for_line_matching(
        &json_rx,
        &mut json_lines,
        Duration::from_secs(2),
        "start json",
        |l| l.contains("\"start\""),
    );

    // Trigger the network requests inside the running yard.
    fs::write(copy_dir.join("go"), "").unwrap();
    run.says("asked");

    let validator = schema_validator();

    // All connections (allowed, blocked, control-code/user-info blocked) must appear within 2 seconds
    // while the yard is still running.
    wait_for_line_matching(
        &text_rx,
        &mut text_lines,
        Duration::from_secs(2),
        "allowed shop.example text",
        |l| l.contains("  allowed  shop.example, port 443."),
    );
    wait_for_line_matching(
        &text_rx,
        &mut text_lines,
        Duration::from_secs(2),
        "blocked forbidden.example text",
        |l| l.contains("sandyard allow forbidden.example"),
    );
    wait_for_line_matching(
        &text_rx,
        &mut text_lines,
        Duration::from_secs(2),
        "blocked plain.example text",
        |l| l.contains("sandyard allow plain.example"),
    );

    let allowed_j = wait_for_line_matching(
        &json_rx,
        &mut json_lines,
        Duration::from_secs(2),
        "allowed shop.example json",
        |l| l.contains("\"shop.example\"") && l.contains("\"filter\""),
    );
    assert_valid_json_event(&allowed_j, &validator);

    let forbidden_j = wait_for_line_matching(
        &json_rx,
        &mut json_lines,
        Duration::from_secs(2),
        "blocked forbidden.example json",
        |l| l.contains("\"forbidden.example\""),
    );
    assert_valid_json_event(&forbidden_j, &validator);

    let plain_j = wait_for_line_matching(
        &json_rx,
        &mut json_lines,
        Duration::from_secs(2),
        "blocked plain.example json",
        |l| l.contains("\"plain.example\""),
    );
    assert_valid_json_event(&plain_j, &validator);

    // Live-deny `shop.example` and verify both `server_denied` and the updated post-deny hint.
    let deny = lab
        .sandyard()
        .args(["deny", "shop.example"])
        .output()
        .unwrap();
    assert!(deny.status.success(), "{deny:?}");
    wait_for_line_matching(
        &text_rx,
        &mut text_lines,
        Duration::from_secs(2),
        "deny shop.example text",
        |l| l.contains("  deny   shop.example, port 443."),
    );
    let deny_j = wait_for_line_matching(
        &json_rx,
        &mut json_lines,
        Duration::from_secs(2),
        "deny shop.example json",
        |l| l.contains("\"server_denied\"") && l.contains("\"shop.example\""),
    );
    assert_valid_json_event(&deny_j, &validator);

    fs::write(copy_dir.join("denied"), "").unwrap();
    run.says("post_deny");
    wait_for_line_matching(
        &text_rx,
        &mut text_lines,
        Duration::from_secs(2),
        "post-deny shop.example allow hint",
        |l| l.contains("To allow it from the next start: sandyard allow shop.example"),
    );

    // Let the yard finish and verify both followers exit 0 within 2 seconds of stop.
    fs::write(copy_dir.join("done"), "").unwrap();
    let end = run.finished();
    assert_eq!(end.exit_code, Some(0), "{}", run.err());
    let stopped = Instant::now();

    let deadline = stopped + Duration::from_secs(2);
    for (child, name) in [
        (&mut text_follow, "text follow"),
        (&mut json_follow, "json follow"),
    ] {
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success(), "{name} exited with {status}");
                break;
            }
            assert!(
                Instant::now() < deadline,
                "{name} did not exit within 2s of yard stop"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    text_reader.join().unwrap();
    json_reader.join().unwrap();
    while let Ok(line) = text_rx.try_recv() {
        text_lines.push(line);
    }
    while let Ok(line) = json_rx.try_recv() {
        json_lines.push(line);
    }

    let text_all = text_lines.concat();
    assert!(
        text_all.contains("  end    command-exited, exit code 0\n"),
        "{text_all}"
    );
    assert!(!text_all.contains('\x1b') && !text_all.contains('\u{202e}'));
    assert!(!text_all.contains("secret"));
    let log_out = lab
        .sandyard()
        .args(["log", "--run", &run.name])
        .output()
        .unwrap();
    assert!(log_out.status.success(), "{log_out:?}");
    // `--follow` prints each connection line on open (often with `0 bytes sent, 0 bytes received`
    // before final counts are patched in place), so strip the numeric counters while comparing every
    // line, server list hint, and `deny` output byte-for-byte with `sandyard log`.
    let normalize_counts = |s: &str| -> String {
        s.lines()
            .map(|line| {
                if let Some(after_prefix) = line.strip_prefix("           count ")
                    && let Some((_, tail)) = after_prefix.split_once(" bytes received")
                {
                    format!("           count _, _ bytes sent, _ bytes received{tail}")
                } else {
                    line.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let log_text = String::from_utf8(log_out.stdout).unwrap();
    assert_eq!(normalize_counts(&text_all), normalize_counts(&log_text));

    for line in &json_lines {
        assert_valid_json_event(line, &validator);
    }
    assert!(
        json_lines.last().unwrap().contains("\"end\""),
        "{json_lines:#?}"
    );

    // Without `--run` or `--yard`, `log --follow` finds the project's yard and exits 0 at once.
    let project_follow = lab.sandyard().args(["log", "--follow"]).output().unwrap();
    assert!(project_follow.status.success(), "{project_follow:?}");
    let project_text = String::from_utf8(project_follow.stdout).unwrap();
    assert!(
        project_text.contains(&format!("Run {}", run.name)),
        "{project_text}"
    );
    assert!(project_text.contains("  end    command-exited, exit code 0\n"));
}

#[test]
fn follow_stops_on_deleted_or_replaced_log_shrink_long_line_and_raw_controls() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path().canonicalize().unwrap();
    let paths = SandyardPaths::with_base(&base);
    let state = paths.logs_dir.parent().unwrap().parent().unwrap();
    let validator = schema_validator();

    let wait_done = |child: &mut Child, name: &str| {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "{name} timed out");
            thread::sleep(Duration::from_millis(10));
        }
    };

    // 1. Deleted log exits non-zero with `no-log`.
    let mut del_writer = open_run_log(&paths, &RunId::new("deleted-run").unwrap()).unwrap();
    record_event(&mut del_writer, start_event("deleted-run", "yard-1", 10)).unwrap();
    let mut del_child = spawn_sandyard_log(&base, state, &["--follow", "--run", "deleted-run"]);
    let (del_rx, del_reader) = spawn_line_reader(del_child.stdout.take().unwrap());
    let mut del_lines = Vec::new();
    wait_for_line_matching(
        &del_rx,
        &mut del_lines,
        Duration::from_secs(2),
        "deleted start",
        |l| l.contains("Run deleted-run"),
    );
    fs::remove_file(&del_writer.path).unwrap();
    drop(del_writer);
    let status = wait_done(&mut del_child, "deleted log");
    assert!(!status.success(), "expected refusal on deleted log");
    del_reader.join().unwrap();
    let del_err = std::io::read_to_string(del_child.stderr.take().unwrap()).unwrap();
    assert!(del_err.contains("refused: no-log"), "{del_err}");
    assert!(del_err.contains("deleted while following"), "{del_err}");

    // 2. Replaced log (rename over path) exits non-zero with `unsafe-folder`.
    let mut rep_writer = open_run_log(&paths, &RunId::new("replaced-run").unwrap()).unwrap();
    record_event(&mut rep_writer, start_event("replaced-run", "yard-1", 10)).unwrap();
    let mut rep_child = spawn_sandyard_log(&base, state, &["--follow", "--run", "replaced-run"]);
    let (rep_rx, rep_reader) = spawn_line_reader(rep_child.stdout.take().unwrap());
    let mut rep_lines = Vec::new();
    wait_for_line_matching(
        &rep_rx,
        &mut rep_lines,
        Duration::from_secs(2),
        "replaced start",
        |l| l.contains("Run replaced-run"),
    );
    let replacement = paths.logs_dir.join("replacement.tmp");
    fs::write(&replacement, b"replacement\n").unwrap();
    fs::rename(&replacement, &rep_writer.path).unwrap();
    drop(rep_writer);
    let status = wait_done(&mut rep_child, "replaced log");
    assert!(!status.success(), "expected refusal on replaced log");
    rep_reader.join().unwrap();
    let rep_err = std::io::read_to_string(rep_child.stderr.take().unwrap()).unwrap();
    assert!(rep_err.contains("refused: unsafe-folder"), "{rep_err}");
    assert!(rep_err.contains("replaced while following"), "{rep_err}");

    // 3. Log shrink (`set_len` rewind) discards stale partial bytes and reads the replacement End.
    let mut shrink_writer = open_run_log(&paths, &RunId::new("shrink-run").unwrap()).unwrap();
    record_event(&mut shrink_writer, start_event("shrink-run", "yard-1", 10)).unwrap();
    let good_len = fs::metadata(&shrink_writer.path).unwrap().len();
    drop(shrink_writer);
    let shrink_path = paths.run_log_path(&RunId::new("shrink-run").unwrap());
    let mut appender = OpenOptions::new().append(true).open(&shrink_path).unwrap();
    appender
        .write_all(br#"{"event":"connection","host":"stale-half.example","p"#)
        .unwrap();
    appender.flush().unwrap();
    let mut shrink_child = spawn_sandyard_log(&base, state, &["--follow", "--run", "shrink-run"]);
    let (shrink_rx, shrink_reader) = spawn_line_reader(shrink_child.stdout.take().unwrap());
    let mut shrink_lines = Vec::new();
    wait_for_line_matching(
        &shrink_rx,
        &mut shrink_lines,
        Duration::from_secs(2),
        "shrink start",
        |l| l.contains("Run shrink-run"),
    );
    thread::sleep(Duration::from_millis(120));
    OpenOptions::new()
        .write(true)
        .open(&shrink_path)
        .unwrap()
        .set_len(good_len)
        .unwrap();
    thread::sleep(Duration::from_millis(120));
    let end_line = serde_json::to_string(&end_event(20)).unwrap() + "\n";
    appender.write_all(end_line.as_bytes()).unwrap();
    appender.flush().unwrap();
    drop(appender);
    let status = wait_done(&mut shrink_child, "shrink log");
    assert!(status.success(), "{status}");
    shrink_reader.join().unwrap();
    while let Ok(line) = shrink_rx.try_recv() {
        shrink_lines.push(line);
    }
    let shrink_out = shrink_lines.concat();
    assert!(!shrink_out.contains("Not believed:"), "{shrink_out}");
    assert!(!shrink_out.contains("stale-half"), "{shrink_out}");
    assert!(shrink_out.contains("  end    command-exited, exit code 0\n"));

    // 4. 2 MiB line without newline + raw control/bidi line rejected by `believed()`.
    let mut long_writer = open_run_log(&paths, &RunId::new("long-run").unwrap()).unwrap();
    record_event(&mut long_writer, start_event("long-run", "yard-1", 10)).unwrap();
    drop(long_writer);
    let long_path = paths.run_log_path(&RunId::new("long-run").unwrap());
    let mut long_file = OpenOptions::new().append(true).open(&long_path).unwrap();
    let big = vec![b'a'; 2 << 20];
    long_file.write_all(&big).unwrap();
    long_file.write_all(b"\n").unwrap();
    let raw_ctrl = serde_json::to_vec(&connection_event(
        15,
        EventSource::Nono,
        "evil\x1b]0;title\x07\u{0085}\u{202e}.example",
        ConnectionDecision::Blocked,
        "nono",
    ))
    .unwrap();
    long_file.write_all(&raw_ctrl).unwrap();
    long_file.write_all(b"\n").unwrap();
    long_file.write_all(end_line.as_bytes()).unwrap();
    long_file.flush().unwrap();
    drop(long_file);

    for json_mode in [false, true] {
        let began = Instant::now();
        let mut args = vec!["log", "--follow"];
        if json_mode {
            args.push("--json");
        }
        args.extend(["--run", "long-run"]);
        let out = Command::new(env!("CARGO_BIN_EXE_sandyard"))
            .env_clear()
            .env("HOME", &base)
            .env("XDG_STATE_HOME", state)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        assert!(
            began.elapsed() < Duration::from_secs(2),
            "2 MiB line took too long: {:?}",
            began.elapsed()
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(!stdout.contains("evil") && !stdout.contains('\x1b'));
        if json_mode {
            let lines: Vec<_> = stdout.lines().collect();
            assert_eq!(lines.len(), 4, "{stdout}");
            assert_eq!(
                serde_json::from_str::<Value>(lines[1]).unwrap()["event"],
                "notice"
            );
            assert!(lines[1].contains("Line 2 is too long. It is ignored."));
            assert_eq!(
                serde_json::from_str::<Value>(lines[2]).unwrap()["event"],
                "notice"
            );
            assert!(lines[2].contains("Line 3 is damaged. It is ignored."));
            for l in lines {
                assert_valid_json_event(l, &validator);
            }
        } else {
            assert!(stdout.contains("Not believed: Line 2 is too long. It is ignored.\n"));
            assert!(stdout.contains("Not believed: Line 3 is damaged. It is ignored.\n"));
            assert!(stdout.contains("  end    command-exited, exit code 0\n"));
        }
    }
}

#[test]
fn running_yard_follow_exits_cleanly_when_supervisor_is_killed_without_end_record() {
    if !outside() {
        return;
    }
    let Some(lab) = Lab::new() else { return };
    let mut run = lab.start(&lab.plan("echo ready; sleep 600"));
    run.says("ready");
    let yard_name = lab.yards()[0].clone();

    run.launcher.kill().unwrap();
    run.launcher.wait().unwrap();

    let mut text_follow = lab
        .sandyard()
        .args(["log", "--follow", "--run", &run.name])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut json_follow = lab
        .sandyard()
        .args(["log", "--follow", "--json", "--yard", &yard_name])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let (text_rx, text_reader) = spawn_line_reader(text_follow.stdout.take().unwrap());
    let (json_rx, json_reader) = spawn_line_reader(json_follow.stdout.take().unwrap());
    let mut text_lines = Vec::new();
    let mut json_lines = Vec::new();

    wait_for_line_matching(
        &text_rx,
        &mut text_lines,
        Duration::from_secs(2),
        "start text",
        |l| l.contains(&format!("Run {}", run.name)),
    );
    wait_for_line_matching(
        &json_rx,
        &mut json_lines,
        Duration::from_secs(2),
        "start json",
        |l| l.contains("\"start\""),
    );

    kill(run.process("internal-supervisor"));
    let deadline = Instant::now() + Duration::from_secs(5);
    for (child, name) in [
        (&mut text_follow, "text follow"),
        (&mut json_follow, "json follow"),
    ] {
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success(), "{name} exited with {status}");
                break;
            }
            assert!(
                Instant::now() < deadline,
                "{name} hung after supervisor SIGKILL"
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    text_reader.join().unwrap();
    json_reader.join().unwrap();
    while let Ok(line) = text_rx.try_recv() {
        text_lines.push(line);
    }
    while let Ok(line) = json_rx.try_recv() {
        json_lines.push(line);
    }
    let text_all = text_lines.concat();
    assert!(
        text_all.contains("ended without an end record"),
        "{text_all}"
    );
    let validator = schema_validator();
    for line in &json_lines {
        assert_valid_json_event(line, &validator);
    }
    assert_eq!(
        serde_json::from_str::<Value>(json_lines.last().unwrap()).unwrap()["event"],
        "notice"
    );
    assert!(
        json_lines
            .last()
            .unwrap()
            .contains("ended without an end record"),
        "{json_lines:#?}"
    );

    run.is_dead();
    assert_eq!(lab.clean_dead_runs(), 1);
    run.vanishes(&[]);
}

#[test]
fn running_yard_follow_waits_for_end_record_when_supervisor_is_killed_with_living_launcher() {
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };

    let out = owner.base.join("ready.out");
    let err = owner.base.join("ready.err");
    let mut command = owner.script("echo ready; sleep 600");
    command.stdout(fs::File::create(&out).unwrap());
    command.stderr(fs::File::create(&err).unwrap());
    let launcher = command.spawn().unwrap();
    until("the command runs", Duration::from_secs(60), || {
        fs::read_to_string(&out)
            .unwrap_or_default()
            .contains("ready")
    });
    let runs = owner.runs();
    assert_eq!(runs.len(), 1, "{runs:?}");
    let run_name = runs[0].clone();
    let yard_name = owner.yards()[0].clone();

    let mut text_follow = owner
        .sandyard()
        .args(["log", "--follow", "--run", &run_name])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut json_follow = owner
        .sandyard()
        .args(["log", "--follow", "--json", "--yard", &yard_name])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let (text_rx, text_reader) = spawn_line_reader(text_follow.stdout.take().unwrap());
    let (json_rx, json_reader) = spawn_line_reader(json_follow.stdout.take().unwrap());
    let mut text_lines = Vec::new();
    let mut json_lines = Vec::new();

    wait_for_line_matching(
        &text_rx,
        &mut text_lines,
        Duration::from_secs(2),
        "start text",
        |l| l.contains(&format!("Run {run_name}")),
    );
    wait_for_line_matching(
        &json_rx,
        &mut json_lines,
        Duration::from_secs(2),
        "start json",
        |l| l.contains("\"start\""),
    );

    // Kill only the supervisor while leaving the real launcher alive to settle and append End.
    let pid: i32 = property(&unit(&run_name), "MainPID").parse().unwrap();
    kill(pid);

    let deadline = Instant::now() + GONE;
    for (child, name) in [
        (&mut text_follow, "text follow"),
        (&mut json_follow, "json follow"),
    ] {
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success(), "{name} exited with {status}");
                break;
            }
            assert!(
                Instant::now() < deadline,
                "{name} hung after supervisor SIGKILL with living launcher"
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    let launcher_out = wait(launcher);
    assert_eq!(launcher_out.status.code(), Some(REFUSAL_EXIT_CODE));

    text_reader.join().unwrap();
    json_reader.join().unwrap();
    while let Ok(line) = text_rx.try_recv() {
        text_lines.push(line);
    }
    while let Ok(line) = json_rx.try_recv() {
        json_lines.push(line);
    }
    let text_all = text_lines.concat();
    assert!(
        !text_all.contains("ended without an end record"),
        "{text_all}"
    );
    assert!(
        text_all.contains("  end    supervisor-error\n"),
        "{text_all}"
    );
    let log_out = owner
        .sandyard()
        .args(["log", "--run", &run_name])
        .output()
        .unwrap();
    assert!(log_out.status.success(), "{log_out:?}");
    assert_eq!(text_all, String::from_utf8(log_out.stdout).unwrap());

    let validator = schema_validator();
    for line in &json_lines {
        assert_valid_json_event(line, &validator);
    }
    let last: Value = serde_json::from_str(json_lines.last().unwrap()).unwrap();
    assert_eq!(last["event"], "end");
    assert_eq!(last["reason"], "supervisor-error");

    owner.nothing_is_left();
}

#[test]
fn log_and_follow_agree_on_invalid_and_valid_worktree_ids() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path().canonicalize().unwrap();
    let state = base.join("state");
    let logs = state.join("sandyard/logs");
    fs::create_dir_all(&logs).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(state.join("sandyard"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&logs, fs::Permissions::from_mode(0o700)).unwrap();
    let validator = schema_validator();

    let end_line = serde_json::to_string(&end_event(2_000)).unwrap();
    let write_raw_log = |run_name: &str, wt_json: Option<&str>| {
        let mut start = serde_json::json!({
            "event": "start",
            "time": "2026-12-01T10:00:01.000Z",
            "run_id": run_name,
            "yard": "yard-1",
            "preset": null,
            "version": "0.7.0",
            "allowed_servers": [],
            "limits": YardLimits::default(),
            "rules_checksum": "0".repeat(64),
        });
        if let Some(raw) = wt_json {
            start["worktree_id"] = serde_json::from_str(raw).unwrap();
        }
        let path = logs.join(format!("{run_name}.jsonl"));
        fs::write(&path, format!("{start}\n{end_line}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    };

    let long_129 = format!("\"{}\"", "a".repeat(129));
    let short_63 = format!("\"{}\"", "a".repeat(63));
    let upper_64 = format!("\"{}\"", "A".repeat(64));
    for (run_name, wt_json) in [
        ("bad-slash", r#""bad/id""#),
        ("bad-129", long_129.as_str()),
        ("bad-63", short_63.as_str()),
        ("bad-upper", upper_64.as_str()),
        ("bad-null", "null"),
    ] {
        write_raw_log(run_name, Some(wt_json));
        let log_out = spawn_sandyard_log(&base, &state, &["--run", run_name, "--json"])
            .wait_with_output()
            .unwrap();
        assert!(log_out.status.success(), "{run_name}: {log_out:?}");
        let summary: Value = serde_json::from_slice(&log_out.stdout).unwrap();
        let events = summary["data"]["events"].as_array().unwrap();
        assert!(
            !events.iter().any(|e| e["event"] == "start"),
            "{run_name}: log --json accepted bad worktree_id: {summary}"
        );
        let problems = summary["data"]["problems"].as_array().unwrap();
        assert!(
            problems
                .iter()
                .any(|p| p.as_str().is_some_and(|s| s.contains("Line 1"))),
            "{run_name}: expected Line 1 problem: {summary}"
        );

        let follow_out =
            spawn_sandyard_log(&base, &state, &["--run", run_name, "--follow", "--json"])
                .wait_with_output()
                .unwrap();
        assert!(follow_out.status.success(), "{run_name}: {follow_out:?}");
        let stdout = String::from_utf8(follow_out.stdout).unwrap();
        let parsed: Vec<Value> = stdout
            .lines()
            .map(|line| assert_valid_json_event(line, &validator))
            .collect();
        assert!(
            !parsed.iter().any(|e| e["event"] == "start"),
            "{run_name}: log --follow --json emitted invalid start: {stdout}"
        );
        assert!(
            parsed.iter().any(|e| e["event"] == "end"),
            "{run_name}: expected end event: {stdout}"
        );
    }

    // Positive control: a full 64-hex worktree_id and an omitted worktree_id both succeed in
    // both readers and validate against `log.json`.
    let good_64 = format!("\"{}\"", "0123456789abcdef".repeat(4));
    for (run_name, wt_json) in [("good-64", Some(good_64.as_str())), ("good-omitted", None)] {
        write_raw_log(run_name, wt_json);
        let log_out = spawn_sandyard_log(&base, &state, &["--run", run_name, "--json"])
            .wait_with_output()
            .unwrap();
        assert!(log_out.status.success(), "{run_name}: {log_out:?}");
        let summary: Value = serde_json::from_slice(&log_out.stdout).unwrap();
        assert_eq!(
            summary["data"]["problems"],
            serde_json::json!([]),
            "{summary}"
        );
        assert_eq!(summary["data"]["events"][0]["event"], "start", "{summary}");

        let follow_out =
            spawn_sandyard_log(&base, &state, &["--run", run_name, "--follow", "--json"])
                .wait_with_output()
                .unwrap();
        assert!(follow_out.status.success(), "{run_name}: {follow_out:?}");
        let stdout = String::from_utf8(follow_out.stdout).unwrap();
        let parsed: Vec<Value> = stdout
            .lines()
            .map(|line| assert_valid_json_event(line, &validator))
            .collect();
        assert_eq!(parsed[0]["event"], "start", "{stdout}");
        assert_eq!(
            parsed[0].get("worktree_id").is_some(),
            wt_json.is_some(),
            "{stdout}"
        );
    }
}
