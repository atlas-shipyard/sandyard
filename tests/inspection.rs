//! Single-object inspection commands and the version-one wire contract.
use sandyard::{
    keys,
    types::{GrantedProject, KeyBinding, SandyardPaths, StoredKey},
};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Output},
};

fn schema(name: &str) -> jsonschema::Validator {
    let raw = fs::read(format!("docs/schema/{name}.json")).unwrap();
    let log: Value = serde_json::from_str(include_str!("../docs/schema/log.json")).unwrap();
    let registry = jsonschema::Registry::new()
        .add("https://example.invalid/log.json", log)
        .unwrap()
        .prepare()
        .unwrap();
    jsonschema::options()
        .with_registry(&registry)
        .with_base_uri("https://example.invalid/summary.json")
        .build(&serde_json::from_slice(&raw).unwrap())
        .unwrap()
}

fn object(name: &str, out: &Output) -> Value {
    let line = std::str::from_utf8(&out.stdout).unwrap();
    assert!(line.starts_with("{\"schema_version\":1,"), "{out:?}");
    assert_eq!(line.lines().count(), 1);
    assert!(!line.trim_end().contains(['\n', '\r', '\x1b', '\u{202e}']));
    let value: Value = serde_json::from_str(line).unwrap();
    assert!(schema(name).is_valid(&value), "{value}");
    assert_eq!(value["error"].is_null(), out.status.success());
    value
}

fn check_fields(schema: &jsonschema::Validator, root: &Value, path: &str) {
    let node = root.pointer(path).unwrap();
    if let Some(fields) = node.as_object() {
        for key in fields.keys() {
            let mut changed = root.clone();
            let map = changed.pointer_mut(path).unwrap().as_object_mut().unwrap();
            let old = map.remove(key).unwrap();
            assert!(!schema.is_valid(&changed), "removed {path}/{key}");
            changed.pointer_mut(path).unwrap()["renamed"] = old;
            assert!(!schema.is_valid(&changed), "renamed {path}/{key}");
            let mut changed = root.clone();
            changed.pointer_mut(path).unwrap()[key] = json!(1.5);
            assert!(!schema.is_valid(&changed), "retyped {path}/{key}");
            check_fields(schema, root, &format!("{path}/{key}"));
        }
    } else if let Some(items) = node.as_array() {
        for i in 0..items.len() {
            check_fields(schema, root, &format!("{path}/{i}"));
        }
    }
}

#[test]
fn version_one_requires_every_field() {
    for name in ["check", "keys", "summary", "preview", "result"] {
        let schema = schema(name);
        let line = fs::read_to_string(format!("docs/schema/{name}.golden.json")).unwrap();
        let mut root: Value = serde_json::from_str(&line).unwrap();
        assert!(schema.is_valid(&root));
        check_fields(&schema, &root, "");
        assert_eq!(
            root.as_object_mut().unwrap().remove("schema_version"),
            Some(json!(1))
        );
        assert_eq!(sandyard::json::to_line(&root).unwrap(), line);
    }
}

fn invoke(base: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sandyard"))
        .env_clear()
        .env("HOME", base)
        .env("XDG_CONFIG_HOME", base.join("config"))
        .env("XDG_DATA_HOME", base.join("share"))
        .env("XDG_STATE_HOME", base.join("state"))
        .env("XDG_RUNTIME_DIR", base.join("runtime"))
        .current_dir(base)
        .args(args)
        .output()
        .unwrap()
}

fn compare(base: &Path, name: &str, args: &[&str]) -> (Output, Value) {
    let plain = invoke(base, args);
    let mut args = args.to_vec();
    args.push("--json");
    let wire = invoke(base, &args);
    assert_eq!(plain.status, wire.status);
    assert_eq!(plain.stderr, wire.stderr);
    let value = object(name, &wire);
    if !plain.status.success() {
        let err = String::from_utf8_lossy(&plain.stderr);
        let code = value["error"]["code"].as_str().unwrap();
        assert!(err.contains(code), "{err} {value}");
    }
    (plain, value)
}

#[test]
fn refusals_keep_the_plain_diagnostic_and_exit_code() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = tmp.path();
    let paths = SandyardPaths::with_base(base);
    fs::create_dir_all(paths.config_file.parent().unwrap()).unwrap();
    fs::write(&paths.config_file, "[broken").unwrap();
    for (name, args) in [
        ("summary", &["log", "--run", "missing"][..]),
        ("preview", &["delete", "--dry-run", "--yard", "missing"]),
        ("result", &["result", "--yard", "missing"]),
        ("check", &["check"]),
    ] {
        let (plain, _) = compare(base, name, args);
        assert!(!plain.status.success());
    }
    assert!(invoke(base, &["delete", "--json"]).stdout.is_empty());
}

#[test]
fn assigned_and_legacy_keys_and_an_unreadable_record() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = tmp.path();
    let paths = SandyardPaths::with_base(base);
    drop(sandyard::upgrade::before(&paths, sandyard::upgrade::Operation::Credentials).unwrap());
    let binding = KeyBinding {
        name: "model".into(),
        host: "api.example.com".into(),
        port: 443,
        header: "x-api-key".into(),
        methods: vec!["POST".into()],
        paths: vec!["/v1/messages".into()],
    };
    keys::run_key_add_with(
        &paths,
        &binding,
        false,
        &mut &b"marker-left-123-marker-right\n"[..],
        &mut Vec::new(),
        &mut Vec::new(),
        Some(Path::new("/nonexistent/systemd-creds")),
    )
    .unwrap();
    let dir = keys::scoped_keys_dir_path(&paths).unwrap();
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let record = dir.join("other.json");
    let folder = base.join("a, b\"\n\x1b\u{202e}");
    let stored = StoredKey {
        binding: KeyBinding {
            name: "other".into(),
            ..binding
        },
        projects: Some(vec![GrantedProject {
            id: "a".repeat(64),
            folder,
            worktrees: Vec::new(),
        }]),
    };
    fs::write(&record, serde_json::to_vec(&stored).unwrap()).unwrap();
    fs::set_permissions(&record, fs::Permissions::from_mode(0o600)).unwrap();
    let (plain, value) = compare(base, "keys", &["key", "ls"]);
    let text = String::from_utf8(plain.stdout).unwrap();
    assert!(plain.status.success(), "{value}");
    let keys = &value["data"]["keys"];
    assert_eq!(keys[0]["unassigned"], true);
    assert_eq!(keys[0]["name"], "model");
    assert_eq!(keys[1]["unassigned"], false);
    assert_eq!(keys[1]["host"], "api.example.com");
    let project = keys[1]["projects"][0]["folder"].as_str().unwrap();
    assert!(project.ends_with("a, b\"\n\x1b\u{202e}") && text.contains("a, b"));
    assert_eq!(keys[1]["projects"][0]["state"], "gone");
    assert_eq!(keys[1]["state"], "missing-secret");
    assert_eq!(keys[0]["state"], "ready");
    assert_eq!(keys[0]["port"], 443);
    assert_eq!(keys[0]["methods"], json!(["POST"]));
    assert_eq!(keys[0]["paths"], json!(["/v1/messages"]));
    for part in ["marker-left", "marker-right"] {
        assert!(!value.to_string().contains(part) && !text.contains(part));
    }
    fs::write(record, "{").unwrap();
    assert!(!compare(base, "keys", &["key", "ls"]).0.status.success());
}

#[test]
fn missing_home_still_reports_each_inspection_refusal() {
    for (name, args) in [
        ("summary", &["log"][..]),
        ("preview", &["delete", "--dry-run"]),
        ("prune", &["prune"]),
        ("result", &["result"]),
        ("check", &["check"]),
        ("keys", &["key", "ls"]),
    ] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_sandyard"));
        cmd.env_clear().args(args);
        let plain = cmd.output().unwrap();
        let wire = cmd.arg("--json").output().unwrap();
        assert_eq!(plain.stderr, wire.stderr);
        assert_eq!(plain.status, wire.status);
        assert_eq!(
            object(name, &wire)["error"]["message"],
            "HOME is not set. Log in as your own user in a normal session, so that HOME is your home folder, then run the command again."
        );
    }
}

#[test]
fn malformed_prune_still_reports_usage_without_home() {
    for word in ["--unknown", "--yes", "--force"] {
        let out = Command::new(env!("CARGO_BIN_EXE_sandyard"))
            .env_clear()
            .args(["prune", "--json", word])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert_eq!(object("prune", &out)["error"]["code"], "invalid-command");
    }
}

#[test]
fn finished_log_keeps_decisions_and_final_counts() {
    use sandyard::{
        log::{open_run_log, record_event},
        types::*,
    };
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let paths = SandyardPaths::with_base(tmp.path());
    let run_id = RunId::new("run").unwrap();
    let mut log = open_run_log(&paths, &run_id).unwrap();
    let time = Timestamp::from_unix_ms(1);
    record_event(
        &mut log,
        LogEvent::Start {
            time,
            run_id,
            yard: YardId::new("yard").unwrap(),
            preset: Some(PresetKind::Claude),
            version: "0.2.0".into(),
            allowed_servers: vec![],
            limits: YardLimits::default(),
            worktree_id: None,
            shared_cpu_quota_percent: None,
            rules_checksum: "c0ffee".into(),
        },
    )
    .unwrap();
    let bad = sandyard::escape::escape_untrusted(b"bad\"\n\x1b\xff\xe2\x80\xae", 100);
    for (host, decision, source, rule, bytes_sent, bytes_received, count) in [
        (
            "shop.example",
            ConnectionDecision::Allowed,
            EventSource::Filter,
            "on-list",
            0,
            0,
            1,
        ),
        (
            "shop.example",
            ConnectionDecision::Allowed,
            EventSource::Filter,
            "closed",
            12,
            345,
            0,
        ),
        (
            &bad,
            ConnectionDecision::Blocked,
            EventSource::Nono,
            "nono",
            0,
            0,
            3,
        ),
    ] {
        record_event(
            &mut log,
            LogEvent::Connection {
                time,
                source,
                host: host.into(),
                port: 443,
                decision,
                rule: rule.into(),
                address: None,
                bytes_sent,
                bytes_received,
                count,
            },
        )
        .unwrap();
    }
    record_event(
        &mut log,
        LogEvent::End {
            time: Timestamp::from_unix_ms(9),
            reason: EndReason::CommandExited,
            memory_cause: None,
            memory_unwritten: None,
            exit_code: Some(42),
            nono_audit: NonoAuditStatus::Intact,
        },
    )
    .unwrap();
    drop(log);
    let (plain, value) = compare(tmp.path(), "summary", &["log", "--run", "run"]);
    let text = String::from_utf8(plain.stdout).unwrap();
    let data = &value["data"];
    assert_eq!(data["run_id"], "run");
    assert_eq!(data["yard"], "yard");
    assert_eq!(data["preset"], "claude");
    assert_eq!(data["reason"], "command-exited");
    assert_eq!(data["exit_code"], 42);
    assert_eq!(data["start"], data["events"][0]["time"]);
    assert_eq!(data["end"], data["events"][3]["time"]);
    assert_eq!(data["unbelieved_files"], 0);
    assert_eq!(data["problems"], json!([]));
    for (index, decision, rule, source, count, sent, received) in [
        (1, "allowed", "on-list", "filter", 1, 12, 345),
        (2, "blocked", "nono", "nono", 3, 0, 0),
    ] {
        let event = &data["events"][index];
        assert_eq!(event["decision"], decision);
        assert_eq!(event["source"], source);
        assert_eq!(event["rule"], rule);
        assert_eq!(event["count"], count);
        assert_eq!(event["bytes_sent"], sent);
        assert_eq!(event["bytes_received"], received);
        assert_eq!(event["port"], 443);
        assert!(
            text.contains(&format!(
                "count {count}, {sent} bytes sent, {received} bytes received"
            )),
            "{text}"
        );
    }
}

#[test]
fn a_full_output_device_cannot_hold_a_list_of_keys() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let args = ["key", "ls"];
    let plain = invoke(tmp.path(), &args);
    assert!(plain.status.success(), "{plain:?}");
    assert_eq!(plain.stdout, b"No keys.\n");
    let full = fs::File::options().write(true).open("/dev/full").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_sandyard"))
        .env_clear()
        .env("HOME", tmp.path())
        .args(args)
        .stdout(full)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let error = String::from_utf8(out.stderr).unwrap();
    assert!(error.contains("refused: output-failed"), "{error}");
}

#[test]
fn refusal_survives_a_full_output_device() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let args = ["log", "--run", "missing"];
    let plain = invoke(tmp.path(), &args);
    let wire = Command::new(env!("CARGO_BIN_EXE_sandyard"))
        .env_clear()
        .env("HOME", tmp.path())
        .args(args)
        .arg("--json")
        .stdout(
            fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap(),
        )
        .output()
        .unwrap();
    assert_eq!(plain.status.code(), Some(1), "{plain:?}");
    assert!(String::from_utf8_lossy(&plain.stderr).contains("no-log"));
    // The same refusal, and one line more says why there is no JSON.
    let said = String::from_utf8(wire.stderr).unwrap();
    let why = "Could not write the data: No space left on device (os error 28).\n";
    assert_eq!(said.matches(why).count(), 1, "{said}");
    assert_eq!(said.replace(why, "").as_bytes(), plain.stderr, "{said}");
    assert_eq!(wire.status, plain.status);
}

#[test]
fn memory_cause_validates_in_log_summary_and_0_4_logs_still_work() {
    use sandyard::{
        log::{open_run_log, record_event},
        types::*,
    };
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let paths = SandyardPaths::with_base(tmp.path());
    let log_schema = schema("log");

    for (index, cause) in [
        MemoryCause::ForOtherYards,
        MemoryCause::ForComputer,
        MemoryCause::OwnLimit,
        MemoryCause::SharedLimit,
        MemoryCause::MemoryGuard,
        MemoryCause::BeforeMemoryGuard,
        MemoryCause::Computer,
        MemoryCause::Unknown,
    ]
    .into_iter()
    .enumerate()
    {
        let run_name = format!("mem-{index}");
        let run_id = RunId::new(&run_name).unwrap();
        let mut log = open_run_log(&paths, &run_id).unwrap();
        record_event(
            &mut log,
            LogEvent::Start {
                time: Timestamp::from_unix_ms(1),
                run_id: run_id.clone(),
                yard: YardId::new("yard").unwrap(),
                preset: None,
                version: "0.5.0".into(),
                allowed_servers: vec![],
                limits: YardLimits::default(),
                worktree_id: None,
                shared_cpu_quota_percent: None,
                rules_checksum: "c0ffee".into(),
            },
        )
        .unwrap();
        record_event(
            &mut log,
            LogEvent::End {
                time: Timestamp::from_unix_ms(9),
                reason: EndReason::MemoryLimitExceeded,
                memory_cause: Some(cause),
                memory_unwritten: None,
                exit_code: None,
                nono_audit: NonoAuditStatus::Intact,
            },
        )
        .unwrap();
        drop(log);

        let (plain, value) = compare(tmp.path(), "summary", &["log", "--run", &run_name]);
        assert!(plain.status.success(), "{value}");
        let expected_cause = serde_json::to_value(cause).unwrap();
        assert_eq!(value["data"]["reason"], "memory-limit-exceeded");
        assert_eq!(value["data"]["memory_cause"], expected_cause);
        assert_eq!(value["data"]["events"][1]["memory_cause"], expected_cause);
        assert!(log_schema.is_valid(&value["data"]["events"][1]));
    }

    // 0.4 log without `memory_cause` still validates and omits `memory_cause` in summary.
    let v04_id = RunId::new("mem-v04").unwrap();
    let v04_path = paths.run_log_path(&v04_id);
    fs::write(
        &v04_path,
        concat!(
            r#"{"event":"start","time":"2026-12-15T01:00:00.000Z","run_id":"mem-v04","yard":"yard","preset":null,"version":"0.4.0","allowed_servers":[],"limits":{"memory_bytes":3221225472,"max_processes":256,"cpu_quota_percent":150,"runtime_limit_secs":43200,"tmpfs_size_bytes":134217728},"rules_checksum":"c0ffee"}"#,
            "\n",
            r#"{"event":"end","time":"2026-12-15T01:00:09.000Z","reason":"memory-limit-exceeded","exit_code":null,"nono_audit":{"state":"intact"}}"#,
            "\n",
        ),
    )
    .unwrap();
    let (plain, value) = compare(tmp.path(), "summary", &["log", "--run", "mem-v04"]);
    assert!(plain.status.success(), "{value}");
    assert_eq!(
        value["data"]["events"][0]["limits"]["memory_bytes"],
        3u64 << 30
    );
    assert!(String::from_utf8_lossy(&plain.stdout).contains("3 GiB of memory"));
    assert_eq!(value["data"]["reason"], "memory-limit-exceeded");
    assert!(value["data"].get("memory_cause").is_none());
    assert!(
        String::from_utf8_lossy(&plain.stdout)
            .contains("The yard was ended because memory ran out\n")
    );

    // Schema rejects `memory_cause` on non-memory ends.
    let mut bogus = value["data"]["events"][1].clone();
    bogus["reason"] = json!("command-exited");
    bogus["memory_cause"] = json!("own-limit");
    assert!(!log_schema.is_valid(&bogus));
}
