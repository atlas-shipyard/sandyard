//! Disabled commands and compatibility with released files.
use sandyard::{cli::run_with_args, types::*};

fn invoke(args: &str) -> (i32, String) {
    let dir = tempfile::tempdir_in("target").unwrap();
    let paths = SandyardPaths::with_base(dir.path());
    let mut out = Vec::new();
    let mut err = Vec::new();
    let status = run_with_args(
        std::iter::once("sandyard").chain(args.split_whitespace()),
        &paths,
        &mut out,
        &mut err,
    );
    assert!(out.is_empty(), "{args}");
    assert_eq!(dir.path().read_dir().unwrap().count(), 0, "{args}");
    (status, String::from_utf8(err).unwrap())
}

#[test]
fn contradictory_requests_name_the_conflict() {
    for args in [
        "run --live --no-live",
        "run -p 8080 --no-publish",
        "run --rm --yard dev",
        "run --rm --resolve",
    ] {
        let (code, text) = invoke(args);
        assert_eq!(code, REFUSAL_EXIT_CODE, "{args}: {text}");
        assert!(
            text.starts_with("sandyard: refused: invalid-command\n")
                && text.contains("cannot be used with"),
            "{args}: {text}"
        );
    }
    for args in ["delete --json", "run -p 0", "run --publish 1:2:3"] {
        assert_eq!(invoke(args).0, REFUSAL_EXIT_CODE, "{args}");
    }
}

#[test]
fn legacy_binding_has_no_grant() {
    let raw = r#"{"name":"model","host":"api.example","port":443,"header":"X-Key","methods":["POST"],"paths":["/chat"]}"#;
    let mut stored: StoredKey = serde_json::from_str(raw).unwrap();
    assert_eq!(
        stored.binding,
        serde_json::from_str::<KeyBinding>(raw).unwrap()
    );
    sandyard::keys::validate_key_binding(&stored.binding).unwrap();
    assert_eq!(stored.projects, None);
    stored.projects = Some(vec![]);
    let saved = serde_json::to_string(&stored).unwrap();
    assert_eq!(serde_json::from_str::<StoredKey>(&saved).unwrap(), stored);
}

#[test]
fn legacy_rules_keep_their_limits_and_servers() {
    let rules = sandyard::rules::parse_rules_toml(
        "allowed_servers = ['api.example:443']\n[limits]\nmemory = '512MiB'\nmax_processes = 64\n",
    )
    .unwrap();
    assert_eq!(rules.limits.memory_bytes, 512 * 1024 * 1024);
    assert_eq!(rules.limits.max_processes, 64);
    assert_eq!(rules.allowed_servers[0].host, "api.example");
}

#[test]
fn legacy_note_supplies_no_offer_or_new_review() {
    let meta: CopyMetadata = serde_json::from_str(
        r#"{
        "branch":"main","base_commit":"1111111111111111111111111111111111111111",
        "place":{"worktree":"/repo","git_dir":"/repo/.git","common_dir":"/repo/.git"},
        "reviewed_commit":null,"reviewed_base":null,"reviewed_branch":null,
        "places_left_behind":0,"landing_started":null,"given":[],"taken_over":[],"told":[],
        "uncommitted_excluded":[],"secret_warnings":[],"has_submodules":false,
        "has_git_lfs":false,"neutral_author":false
    }"#,
    )
    .unwrap();
    assert!(meta.offers.is_empty() && meta.review.is_none());
}

#[test]
fn legacy_start_has_no_project_access_or_cleanup() {
    let raw = r#"{
        "run_id":"run-1","paths":{"config_file":"/test/rules","yards_dir":"/test/yards",
        "reviews_dir":"/test/reviews","logs_dir":"/test/logs","runtime_dir":"/test/run"},
        "project":{"project_id":"p","project_name":"repo","git_common_dir":"/repo/.git",
        "worktree_root":"/repo","worktree_id":"w","invoked_in_subdir":null},
        "layout":{"yard_id":"dev","yard_dir":"/test/yards/dev","staging_dir":null,
        "yard_home":"/test/yards/dev/home","yard_rules_file":"/test/yards/dev/rules",
        "copy_dir":"/test/yards/dev/copy","copy_meta_file":"/test/yards/dev/note",
        "review_repo_dir":"/test/reviews/dev","is_first_start":false},
        "effective_rules":{"rules":{"allowed_servers":[],"own_addresses":[],"tool_dirs":[],
        "limits":{"memory_bytes":536870912,"max_processes":64,"cpu_quota_percent":100,
        "runtime_limit_secs":3600,"tmpfs_size_bytes":67108864},"disk_reserve_bytes":1073741824,
        "shared_memory_limit_bytes":null,"shared_cpu_quota_percent":null},
        "preset":null,"checksum_sha256":"0000000000000000000000000000000000000000000000000000000000000000"},
        "preset":null,"command":["true"],"mode":"interactive","has_tty":false,
        "socket_path":"/test/run/run-1.sock","resolve":false,"resolve_command":"sandyard run --resolve -- true",
        "live":false,"read_only":[],"env":[]
    }"#;
    let spec: SupervisorStartSpec = serde_json::from_str(raw).unwrap();
    assert_eq!(spec.access, StartAccess::default());
    assert!(
        !spec.access.rm && spec.access.publish.is_empty() && spec.access.project_servers.is_empty()
    );
}

#[test]
fn legacy_log_keeps_the_original_mapping() {
    let dir = tempfile::tempdir_in("target").unwrap();
    let path = dir.path().join("run-1.jsonl");
    let raw = r#"{"event":"start","time":"2026-12-14T12:00:00.000Z","run_id":"run-1","yard":"dev","preset":null,"version":"0.2.0","allowed_servers":[],"limits":{"memory_bytes":536870912,"max_processes":64,"cpu_quota_percent":100,"runtime_limit_secs":3600,"tmpfs_size_bytes":67108864},"rules_checksum":"0000000000000000000000000000000000000000000000000000000000000000"}
{"event":"published","time":"2026-12-14T12:00:01.000Z","host_port":8100,"yard_port":80}
{"event":"end","time":"2026-12-14T12:00:02.000Z","reason":"command-exited","exit_code":0,"nono_audit":{"state":"intact"}}
"#;
    std::fs::write(&path, raw).unwrap();
    let log = sandyard::log::read_run_log(&path).unwrap();
    assert!(log.problems.is_empty(), "{:?}", log.problems);
    assert!(matches!(
        log.events.as_slice(),
        [
            LogEvent::Start { .. },
            LogEvent::Published {
                host_port: 8100,
                yard_port: 80,
                ..
            },
            LogEvent::End {
                exit_code: Some(0),
                ..
            }
        ]
    ));
}

#[test]
fn legacy_request_has_no_new_run_switches() {
    let raw = r#"{"project_dir":"/repo","preset":null,"command":["true"],"yard":null,
        "unattended_flag":false,"overrides":{},"resolve":false,
        "resolve_command":"sandyard run --resolve -- true","live":false,
        "read_only":[],"env":[],"detach_keys":null}"#;
    let request: RunRequest = serde_json::from_str(raw).unwrap();
    assert_eq!(request.options, RunOptions::default());
}
