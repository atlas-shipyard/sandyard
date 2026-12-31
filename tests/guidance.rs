use sandyard::guidance::{Inventory, ReadOnlyFolder, Route, SyncedRef, ToolFolder, Variable};
use sandyard::publish::PublishedPort;
use sandyard::types::{
    AllowedServer, CheckedHandle, DeliveryStatus, KeyBinding, MountAccess, MountPlan, MountStep,
    Rules, Timestamp, VerifiedMount, YardLimits,
};
use serde_json::{Value, json};
use std::path::Path;

fn binding() -> KeyBinding {
    KeyBinding {
        name: "example-api".into(),
        host: "api.example.test".into(),
        port: 443,
        header: "Authorization".into(),
        methods: vec![],
        paths: vec![],
    }
}

fn tools(base: &Path) -> Vec<ToolFolder> {
    std::fs::create_dir(base.join("tools")).unwrap();
    std::fs::create_dir(base.join("other")).unwrap();
    let target = base.join("tools");
    let rules = Rules {
        tool_dirs: vec![target.clone()],
        ..Rules::default()
    };
    let plan = |source: &str, dest: &Path, access| {
        let dir = sandyard::folders::open_checked_dir(base, Path::new(source)).unwrap();
        let mount = VerifiedMount {
            source: CheckedHandle::Dir(dir),
            target: dest.to_owned(),
            access,
        };
        MountPlan::new(vec![MountStep::Bind(mount)], vec![])
    };
    let hidden = "tools\u{202e}";
    let hidden_path = base.join(hidden);
    std::fs::create_dir(&hidden_path).unwrap();
    let hidden_plan = plan(hidden, &hidden_path, MountAccess::ReadOnly);
    let hidden_rules = Rules {
        tool_dirs: vec![hidden_path],
        ..Rules::default()
    };
    assert!(ToolFolder::from_plan(&hidden_rules, &hidden_plan).is_none());
    for invalid in [
        MountPlan::new(vec![], vec![]),
        plan("tools", &target, MountAccess::ReadWrite),
        plan("tools", &base.join("other"), MountAccess::ReadOnly),
        plan("other", &target, MountAccess::ReadOnly),
    ] {
        assert!(ToolFolder::from_plan(&rules, &invalid).is_none());
    }
    let plan = plan("tools", &target, MountAccess::ReadOnly);
    assert!(
        ToolFolder::from_plan(&Rules::default(), &plan)
            .unwrap()
            .is_empty()
    );
    ToolFolder::from_plan(&rules, &plan).unwrap()
}

fn inventory() -> Inventory {
    Inventory {
        servers: (0..100)
            .map(|i| AllowedServer {
                host: format!("s{i}.example.test"),
                port: 443,
            })
            .collect(),
        until_stop_servers: vec![],
        live: true,
        next_start_pending: false,
        routes: vec![Route::from_binding(&binding()).unwrap()],
        variables: vec![Variable::from_pair(&("LANG".into(), "private-marker".into())).unwrap()],
        read_only_folders: vec![ReadOnlyFolder::from_place(Path::new("/var/ro/manual")).unwrap()],
        tool_folders: vec![],
        ports: vec![PublishedPort {
            host_port: 8080,
            yard_port: 3000,
        }],
        synced_ref: SyncedRef::new("refs/sandyard/yours/main"),
        last_sync_status: Some(DeliveryStatus::Reported),
        last_sync_time: Some(Timestamp::from_unix_ms(1_700_000_000_000)),
        push: true,
        pull_requests: true,
        model: false,
        socket_files: false,
        sockets_blocked_by_agent: false,
        limits: YardLimits {
            memory_bytes: 96 << 20,
            guaranteed_memory_bytes: None,
            max_processes: 32,
            cpu_quota_percent: 150,
            runtime_limit_secs: 600,
            tmpfs_size_bytes: 1 << 20,
        },
        disk_reserve_bytes: 2 << 20,
    }
}

fn schema() -> jsonschema::Validator {
    jsonschema::validator_for(
        &serde_json::from_str(include_str!("../docs/schema/yard.json")).unwrap(),
    )
    .unwrap()
}

#[test]
fn full_inventory_has_a_bounded_summary_and_matching_generation() {
    let mut state = inventory();
    let base = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    state.tool_folders = tools(base.path());
    let files = state.render(42).unwrap();
    let expected = include_str!("guidance/yard.json").trim_end().replace(
        r#""/opt/tools""#,
        &json!(base.path().join("tools")).to_string(),
    );
    assert_eq!(files.json, expected);
    let guide: Value = serde_json::from_str(&files.json).unwrap();
    let advice = guide["workarounds"].as_str().unwrap();
    for setting in [
        "BLACK_NUM_WORKERS=1",
        "DJANGO_TEST_PROCESSES=1",
        "NX_DAEMON=false",
        "NX_ISOLATE_PLUGINS=false",
        "PGHOST=127.0.0.1",
    ] {
        let option = format!("-e {setting}");
        assert!(advice.contains(&option), "{option}");
        assert!(include_str!("../docs/problems.md").contains(&option));
        sandyard::run::given_variables(&[setting.to_owned()]).unwrap();
    }
    for refused in ["NODE_OPTIONS=1", "PYTHONPATH=/tmp"] {
        assert!(
            sandyard::run::given_variables(&[refused.to_owned()]).is_err(),
            "{refused}"
        );
    }
    assert_eq!(guide["variables"], json!(["LANG"]));
    schema().validate(&guide).unwrap();
    assert!(files.text.len() <= 1024);
    assert_eq!(
        files.text,
        concat!(
            "Generation 42\n",
            "Live mode: true. Servers: 100. Published ports: 1. Key routes: 1. Push: true. Pull requests: true. Model: false. Changes pending for next start: false.\n",
            "Read /run/sandyard/blocked for blocked servers. Read /run/sandyard/yard.json for the full inventory.\n",
            "Socket files: They are blocked here. Use node --import tsx FILE.ts. Python 3.14 pools: set_start_method(\"spawn\") (tell owner). See yard.json for PostgreSQL, Black, Django, Nx and other tools.\n",
            "Reopen yard.txt and yard.json on each use. Retry if generations differ. Trust yard.json for that generation.\n",
            "Commit finished work on the current branch. Tell the owner which commits to review and what remains uncommitted.\n",
            "Last delivery of the owner's commits: reported, 2023-11-14T22:13:20.000Z, to refs/sandyard/yours/main. ",
            "Only the yard says so, nobody outside has checked it. If the ref is there, look at it, then merge or rebase it yourself.\n"
        )
    );
    state.servers.clear();
    state.ports.clear();
    state.live = false;
    state.next_start_pending = false;
    state.synced_ref = None;
    state.last_sync_status = None;
    state.last_sync_time = None;
    let files = state.render(u64::MAX).unwrap();
    let value: Value = serde_json::from_str(&files.json).unwrap();
    schema().validate(&value).unwrap();
    assert!(value["last_sync_status"].is_null());
    assert!(value["last_sync_time"].is_null());
    assert_eq!(
        files.text,
        concat!(
            "Generation 18446744073709551615\n",
            "Live mode: false. Servers: 0. Published ports: 0. Key routes: 1. Push: true. Pull requests: true. Model: false. Changes pending for next start: false.\n",
            "Read /run/sandyard/blocked for blocked servers. Read /run/sandyard/yard.json for the full inventory.\n",
            "Socket files: They are blocked here. Use node --import tsx FILE.ts. Python 3.14 pools: set_start_method(\"spawn\") (tell owner). See yard.json for PostgreSQL, Black, Django, Nx and other tools.\n",
            "Reopen yard.txt and yard.json on each use. Retry if generations differ. Trust yard.json for that generation.\n",
            "Commit finished work on the current branch. Tell the owner which commits to review and what remains uncommitted.\n"
        )
    );
    assert_eq!(value["generation"], u64::MAX);
    assert!(files.text.starts_with(&format!(
        "Generation {}\nLive mode: false. Servers: 0. Published ports: 0.",
        value["generation"]
    )));
    assert!(files.text.len() <= 1024);
}

#[test]
fn reject_unversioned_changes() {
    let schema = schema();
    let original: Value = serde_json::from_str(include_str!("guidance/yard.json")).unwrap();
    schema.validate(&original).unwrap();
    for path in ["", "/servers/0", "/ports/0", "/limits"] {
        let mut leaked = original.clone();
        leaked.pointer_mut(path).unwrap()["environment_values"] = json!(["private-marker"]);
        assert!(!schema.is_valid(&leaked), "{path}");
        for key in original.pointer(path).unwrap().as_object().unwrap().keys() {
            let mut changed = original.clone();
            changed
                .pointer_mut(path)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .remove(key);
            assert!(!schema.is_valid(&changed), "missing {path}/{key}");
            changed.pointer_mut(path).unwrap()[key] = json!({});
            assert!(!schema.is_valid(&changed), "retyped {path}/{key}");
        }
    }
    for (path, bad) in [
        ("/routes/0", json!(1)),
        ("/variables/0", json!(1)),
        ("/read_only_folders/0", json!(1)),
        ("/tool_folders/0", json!(1)),
        ("/schema_version", json!(2)),
        ("/last_sync_status", json!("done")),
        ("/last_sync_time", json!("yesterday")),
        ("/ports/0/host_port", json!(0)),
        ("/variables/0", json!("TOKEN=private-marker")),
        ("/routes/0", json!("bad/name")),
        ("/read_only_folders/0", json!("/private/source")),
        ("/tool_folders/0", json!("relative")),
        ("/synced_ref", json!("/run/private.sock")),
        ("/synced_ref", json!("refs/sandyard/yours/../other")),
    ] {
        let mut changed = original.clone();
        *changed.pointer_mut(path).unwrap() = bad;
        assert!(!schema.is_valid(&changed), "{path}");
    }
}

#[test]
fn sync_attempts_are_distinct_from_no_sync() {
    let mut state = inventory();
    for (status, word) in [
        (DeliveryStatus::Failed, "failed"),
        (DeliveryStatus::Unknown, "unknown"),
    ] {
        state.last_sync_status = Some(status);
        let value: Value = serde_json::from_str(&state.render(1).unwrap().json).unwrap();
        schema().validate(&value).unwrap();
        assert_eq!(value["last_sync_status"], word);
        let text = state.render(1).unwrap().text;
        let line = format!("Last delivery of the owner's commits: {word}, 2023-11-14T");
        assert!(text.contains(&line), "{text}");
    }
}

#[test]
fn a_failed_delivery_says_it_changed_nothing_and_the_owner_can_send_again() {
    let mut state = inventory();
    state.last_sync_status = Some(DeliveryStatus::Failed);
    let files = state.render(1).unwrap();
    assert!(files.text.len() <= 1024);
    assert!(
        files.text.contains(
            "Last delivery of the owner's commits: failed, 2023-11-14T22:13:20.000Z. It changed nothing in your copy. The owner can send again.\n"
        ),
        "{}",
        files.text
    );
}

#[test]
fn an_unknown_delivery_does_not_say_what_the_ref_holds() {
    let mut state = inventory();
    state.last_sync_status = Some(DeliveryStatus::Unknown);
    let files = state.render(1).unwrap();
    assert!(files.text.len() <= 1024);
    assert!(
        files.text.contains(
            "Last delivery of the owner's commits: unknown, 2023-11-14T22:13:20.000Z, to refs/sandyard/yours/main. It is not known whether it arrived: the ref can hold the new commits or older ones, or be missing. If it is there, look at it, then merge or rebase it yourself.\n"
        ),
        "{}",
        files.text
    );
}

#[test]
fn a_ref_whose_name_cannot_be_shown_is_named_as_such() {
    let mut state = inventory();
    state.synced_ref = None;
    let files = state.render(1).unwrap();
    assert!(files.text.len() <= 1024);
    assert!(
        files
            .text
            .contains(", to a ref below refs/sandyard/yours/ whose name cannot be shown. "),
        "{}",
        files.text
    );
    assert!(!files.text.contains("the synced_ref of yard.json"));
}

/// `yard.txt` has a limit, and a guide that cannot be written ends the run.
#[test]
fn a_long_or_hidden_name_of_a_branch_never_makes_the_summary_too_long() {
    let mut state = inventory();
    for part in ["b".repeat(200), "\u{202e}b".to_owned()] {
        let branch = [&*part, &part, &part, &part].join("/");
        state.synced_ref = SyncedRef::new(&format!("refs/sandyard/yours/{branch}"));
        let files = state.render(u64::MAX).unwrap();
        assert!(files.text.len() <= 1024);
        assert!(!files.text.contains(&branch), "{}", files.text);
        let hidden = part.starts_with('\u{202e}');
        if hidden {
            assert!(
                files
                    .text
                    .contains(", to a ref below refs/sandyard/yours/ whose name cannot be shown. "),
                "{}",
                files.text
            );
        } else {
            assert!(files.text.contains(", to the synced_ref of yard.json. "));
        }
        assert_eq!(files.json.contains(&branch), !hidden);
    }

    // Exercise the longest delivery notice together with the extra server count.
    state.last_sync_status = Some(DeliveryStatus::Unknown);
    state.until_stop_servers = state.servers.clone();
    state.synced_ref = None;
    let files = state.render(u64::MAX).unwrap();
    assert!(files.text.len() <= 1024);
    assert!(
        files
            .text
            .contains("100 servers close when this run stops.")
    );
    assert!(files.text.contains("whose name cannot be shown"));
}

#[test]
fn only_public_names_and_places() {
    assert!(Variable::from_pair(&("TOKEN=private-marker".into(), String::new())).is_none());
    for path in ["/private/source", "/var/ro/..", "/var/ro/a/b"] {
        assert!(ReadOnlyFolder::from_place(Path::new(path)).is_none());
    }
    for name in [
        "/run/private.sock",
        "refs/sandyard/yours/",
        "refs/sandyard/yours/../other",
    ] {
        assert!(SyncedRef::new(name).is_none());
    }
    let schema = schema();
    let original: Value = serde_json::from_str(include_str!("guidance/yard.json")).unwrap();
    let mut state = inventory();
    for mark in ['\u{9b}', '\u{7f}', '\u{202e}', '\u{2066}', '\n'] {
        let mut key = binding();
        key.name.push(mark);
        assert!(Route::from_binding(&key).is_none());
        assert!(SyncedRef::new(&format!("refs/sandyard/yours/a{mark}")).is_none());
        state.servers[0].host = format!("bad{mark}");
        assert_eq!(
            state.render(1).err().unwrap().kind(),
            std::io::ErrorKind::InvalidData
        );
        for path in [
            "/servers/0/host",
            "/routes/0",
            "/variables/0",
            "/read_only_folders/0",
            "/tool_folders/0",
            "/synced_ref",
        ] {
            let mut changed = original.clone();
            let field = changed.pointer_mut(path).unwrap();
            *field = json!(format!("{}{mark}", field.as_str().unwrap()));
            assert!(!schema.is_valid(&changed), "{path} {mark:?}");
        }
    }
}

#[test]
fn until_stop_servers_show_in_json_and_text_with_none_one_and_many() {
    let mut state = inventory();
    // None: the text is the text of a guide without marks, and the list is empty.
    let files = state.render(1).unwrap();
    schema()
        .validate(&serde_json::from_str(&files.json).unwrap())
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&files.json).unwrap()["until_stop_servers"],
        json!([])
    );
    assert!(
        !files.text.contains("closes when this run stops"),
        "{}",
        files.text
    );

    // One: the list holds it, and the text says so on its own line after the first line.
    state.until_stop_servers = vec![state.servers[0].clone()];
    let files = state.render(2).unwrap();
    schema()
        .validate(&serde_json::from_str(&files.json).unwrap())
        .unwrap();
    let value: Value = serde_json::from_str(&files.json).unwrap();
    assert_eq!(value["until_stop_servers"], json!([state.servers[0]]));
    assert_eq!(value["servers"].as_array().unwrap().len(), 100);
    let mut lines = files.text.lines();
    assert_eq!(lines.next(), Some("Generation 2"));
    assert!(lines.next().unwrap().starts_with("Live mode: "));
    assert_eq!(
        lines.next().unwrap(),
        "1 server closes when this run stops."
    );
    assert_eq!(
        lines.next().unwrap(),
        "Closes at stop: s0.example.test:443."
    );

    // Many: the count and the list keep the order of `servers`.
    state.until_stop_servers = state.servers[..3].to_vec();
    let files = state.render(3).unwrap();
    schema()
        .validate(&serde_json::from_str(&files.json).unwrap())
        .unwrap();
    let value: Value = serde_json::from_str(&files.json).unwrap();
    assert_eq!(value["until_stop_servers"], json!(state.servers[..3]));
    assert!(
        files.text.contains(
            "3 servers close when this run stops.\nCloses at stop: s0.example.test:443, s1.example.test:443, s2.example.test:443.\n"
        ),
        "{}",
        files.text
    );
    assert!(files.text.len() <= 1024);
}

#[test]
fn a_until_stop_server_with_a_name_that_cannot_be_shown_is_refused() {
    let mut state = inventory();
    state.until_stop_servers = vec![state.servers[0].clone()];
    state.until_stop_servers[0].host = "bad\u{202e}".into();
    assert_eq!(
        state.render(1).err().unwrap().kind(),
        std::io::ErrorKind::InvalidData
    );
    let schema = schema();
    let original: Value = serde_json::from_str(include_str!("guidance/yard.json")).unwrap();
    let mut changed = original.clone();
    *changed.pointer_mut("/until_stop_servers").unwrap() = json!([
        {"host": "bad\u{202e}", "port": 443}
    ]);
    assert!(!schema.is_valid(&changed));
}

#[test]
fn the_text_limit_holds_with_marks_and_the_longest_last_delivery() {
    let mut state = inventory();
    // The longest note: it is not known whether it arrived, and the ref has no name to show.
    state.last_sync_status = Some(DeliveryStatus::Unknown);
    state.synced_ref = None;
    state.live = false;
    state.push = false;
    state.pull_requests = false;
    for count in [1, 100] {
        state.until_stop_servers = state.servers[..count].to_vec();
        let files = state.render(u64::MAX).unwrap();
        assert!(files.text.len() <= 1024, "{}", files.text);
        assert!(
            files.text.contains(
                "unknown, 2023-11-14T22:13:20.000Z, to a ref below refs/sandyard/yours/ whose name cannot be shown. It is not known whether it arrived"
            ),
            "{}",
            files.text
        );
        let sentence = if count == 1 {
            "1 server closes when this run stops.\nCloses at stop: s0.example.test:443.\n"
        } else {
            "100 servers close when this run stops.\nSee until_stop_servers in yard.json.\n"
        };
        assert!(files.text.contains(sentence), "{}", files.text);
    }
}

#[test]
fn socket_advice_names_tested_versions_remaining_limits_and_untried_items() {
    let page = include_str!("../docs/problems.md");
    let files = inventory().render(1).unwrap();
    let guide: Value = serde_json::from_str(&files.json).unwrap();
    let advice = guide["workarounds"].as_str().unwrap();

    for (label, text) in [("docs/problems.md", page), ("yard.json", advice)] {
        for version in [
            "19.0", "26.12.0", "2.4.0", "9.0.2", "6.1.4", "24.2.1", "2.5.0", "3.4", "10.11.14",
            "4.23.16", "3.14.11", "24.24.0",
        ] {
            assert!(text.contains(version), "{label} missing version {version}");
        }
        for limit in [
            "--diff",
            "--jobs 0",
            "--jobs 1",
            "--parallel=2",
            "NX_DAEMON=false",
            "NX_ISOLATE_PLUGINS=false",
            "No known workaround",
            "could not create any Unix-domain sockets",
            "without telling the owner",
        ] {
            assert!(text.contains(limit), "{label} missing limit {limit}");
        }
        for untried in ["MySQL", "get_context(\"spawn\")", "not tried"] {
            assert!(
                text.contains(untried),
                "{label} missing untried notice {untried}"
            );
        }
    }

    for phrase in [
        "_socket.socket.__init__",
        "We did not try `multiprocessing.get_context(\"spawn\")` in a yard",
        "MySQL was not tried",
        "project configuration file was **not tried**",
        "Real Claude Code or Codex sessions, other agents' variables",
        "third-party Nx plugins, and other Nx commands were **not tried**",
        "Running plugins in the main process instead",
        "CLAUDECODE=1",
        "CODEX_THREAD_ID=t1",
        "set by hand",
        "black --workers 1 --check .",
        "TMUX_TMPDIR",
        "out-tmp",
        "initdb -D FOLDER --auth=trust",
        "only outside a yard",
    ] {
        assert!(page.contains(phrase), "docs/problems.md missing {phrase}");
    }
    assert!(!page.contains("ends in `forkserver.py`"));
    for phrase in [
        "MariaDB with a project config file and MySQL were not tried",
        "mariadb --no-defaults --protocol=tcp -h 127.0.0.1 -P PORT",
        "while --jobs 1, --jobs 2 and bare --jobs failed",
        "leave that choice to the project",
        "Real Claude Code or Codex sessions, other agents' variables",
        "third-party Nx plugins and other commands were not tried",
        "Running plugins in the main process instead",
        "CLAUDECODE=1",
        "CODEX_THREAD_ID=t1",
        "set by hand",
        "We did not try get_context(\"spawn\") in a yard",
        "only with --parallel without a number",
    ] {
        assert!(advice.contains(phrase), "yard.json missing {phrase}");
    }
}

#[test]
fn temporary_endpoint_is_named_beside_permanent_endpoint_and_matches_json() {
    let mut state = inventory();
    let permanent = AllowedServer {
        host: "permanent.example.test".into(),
        port: 443,
    };
    let temporary = AllowedServer {
        host: "temporary.example.test".into(),
        port: 8443,
    };
    state.servers = vec![permanent.clone(), temporary.clone()];
    state.until_stop_servers = vec![temporary.clone()];

    let files = state.render(7).unwrap();
    let value: Value = serde_json::from_str(&files.json).unwrap();
    schema().validate(&value).unwrap();
    assert_eq!(value["servers"], json!([permanent, temporary]));
    assert_eq!(value["until_stop_servers"], json!([temporary]));
    assert!(
        files.text.contains(
            "1 server closes when this run stops.\nCloses at stop: temporary.example.test:8443.\n"
        ),
        "{}",
        files.text
    );
    assert!(
        !files.text.contains("permanent.example.test"),
        "{}",
        files.text
    );
}

#[test]
fn yard_with_socket_files_says_they_work_and_omits_socket_workarounds() {
    let mut state = inventory();
    state.socket_files = true;
    let files = state.render(5).unwrap();
    let value: Value = serde_json::from_str(&files.json).unwrap();
    schema().validate(&value).unwrap();
    assert_eq!(value["socket_files"], json!(true));
    assert!(files.text.len() <= 1024, "{}", files.text);
    assert!(
        files.text.contains("Socket files work in yards here"),
        "{}",
        files.text
    );
    for forbidden in [
        "They are blocked here",
        "node --import tsx",
        "set_start_method",
        "PostgreSQL",
        "Black",
        "Django",
        "workarounds",
    ] {
        assert!(
            !files.text.contains(forbidden),
            "yard.txt leaked {forbidden}: {}",
            files.text
        );
    }
    let restrictions = value["restrictions"].as_str().unwrap();
    let workarounds = value["workarounds"].as_str().unwrap();
    assert!(
        restrictions.contains("Socket files work in yards here")
            && !restrictions.contains("named Unix sockets"),
        "{restrictions}"
    );
    assert!(
        workarounds.contains("Gradle does not work")
            && workarounds.contains("Socket files work in yards here"),
        "{workarounds}"
    );
    for forbidden in [
        "They are blocked here",
        "node --import tsx",
        "set_start_method",
        "BLACK_NUM_WORKERS",
        "DJANGO_TEST_PROCESSES",
        "NX_DAEMON",
        "PGHOST",
        "autoflake",
        "isort",
        "dmypy",
        "tmux",
        "MariaDB",
        "PostgreSQL",
    ] {
        assert!(
            !workarounds.contains(forbidden),
            "yard.json workarounds leaked {forbidden}: {workarounds}"
        );
    }
    // Control: with socket_files = false, both files report the block and carry F197 workarounds.
    state.socket_files = false;
    let blocked = state.render(6).unwrap();
    let blocked_value: Value = serde_json::from_str(&blocked.json).unwrap();
    schema().validate(&blocked_value).unwrap();
    assert_eq!(blocked_value["socket_files"], json!(false));
    assert!(
        blocked.text.contains("They are blocked here")
            && blocked.text.contains("node --import tsx")
            && blocked.text.contains("set_start_method"),
        "{}",
        blocked.text
    );
    assert!(
        blocked_value["workarounds"]
            .as_str()
            .unwrap()
            .contains("They are blocked here")
            && blocked_value["workarounds"]
                .as_str()
                .unwrap()
                .contains("BLACK_NUM_WORKERS=1"),
        "{blocked_value}"
    );
}

#[test]
fn omp_yard_guide_says_sockets_are_blocked_by_agent_beside_claude() {
    // OMP yard: sockets blocked because of the agent, with F197 workarounds intact.
    let mut omp = inventory();
    omp.socket_files = false;
    omp.sockets_blocked_by_agent = true;
    let omp_files = omp.render(10).unwrap();
    let omp_json: Value = serde_json::from_str(&omp_files.json).unwrap();
    schema().validate(&omp_json).unwrap();
    assert!(omp_files.text.len() <= 1024, "{}", omp_files.text);
    assert_eq!(omp_json["socket_files"], json!(false));
    assert!(
        omp_files
            .text
            .contains("Socket files: They are blocked here because this yard runs OMP."),
        "{}",
        omp_files.text
    );
    assert!(
        omp_files.text.contains("node --import tsx"),
        "{}",
        omp_files.text
    );
    assert!(
        omp_files
            .text
            .contains("See yard.json for PostgreSQL, Black, Django, Nx and other tools."),
        "{}",
        omp_files.text
    );
    assert!(
        omp_json["restrictions"]
            .as_str()
            .unwrap()
            .contains("blocked for OMP on every system"),
        "{omp_json}"
    );
    let omp_workarounds = omp_json["workarounds"].as_str().unwrap();
    assert!(
        omp_workarounds.contains("They are blocked here because this yard runs OMP")
            && omp_workarounds.contains("BLACK_NUM_WORKERS=1"),
        "{omp_workarounds}"
    );

    // Claude yard on an allowed system: sockets work, no OMP mention and no workarounds.
    let mut claude_own = inventory();
    claude_own.socket_files = true;
    claude_own.sockets_blocked_by_agent = false;
    let claude_files = claude_own.render(11).unwrap();
    let claude_json: Value = serde_json::from_str(&claude_files.json).unwrap();
    schema().validate(&claude_json).unwrap();
    assert_eq!(claude_json["socket_files"], json!(true));
    assert!(
        claude_files
            .text
            .contains("Socket files work in yards here")
            && !claude_files.text.contains("OMP")
            && !claude_files.text.contains("node --import tsx"),
        "{}",
        claude_files.text
    );
    assert!(
        !claude_json["workarounds"].as_str().unwrap().contains("OMP"),
        "{claude_json}"
    );

    // Claude yard on a blocked system: ordinary block wording, no OMP mention.
    let mut claude_blocked = inventory();
    claude_blocked.socket_files = false;
    claude_blocked.sockets_blocked_by_agent = false;
    let blocked_files = claude_blocked.render(12).unwrap();
    let blocked_json: Value = serde_json::from_str(&blocked_files.json).unwrap();
    assert!(
        blocked_files.text.contains("They are blocked here") && !blocked_files.text.contains("OMP"),
        "{}",
        blocked_files.text
    );
    assert!(
        !blocked_json["restrictions"]
            .as_str()
            .unwrap()
            .contains("OMP")
            && !blocked_json["workarounds"]
                .as_str()
                .unwrap()
                .contains("OMP"),
        "{blocked_json}"
    );
}

/// `land` moves only the branch as `diff` has shown it (tests/land.rs). The page says what the owner
/// hears, by the time of the change, and does not offer a revert before the owner has looked. A change after
/// Git landed can still end with `Landed`, so the page promises no warning there.
#[test]
fn the_page_about_a_moved_branch_follows_the_messages_of_land() {
    let page = include_str!("../docs/problems.md");
    let (_, section) = page
        .split_once("## Your branch moved while `sandyard land` ran\n")
        .unwrap();
    let section = section.split("\n## ").next().unwrap();
    for message in [
        "Nothing was changed in your project.",
        "Git stopped in the middle.",
        "You may see `Git has landed the commits, and right after that",
        "If you saw `Landed` instead",
        "`git log BRANCH`",
        "and not on your branch",
    ] {
        assert!(section.contains(message), "{message}: {section}");
    }
    assert!(!section.contains("can come back with the landing"));
    let look = section
        .find("before you take anything back")
        .expect(section);
    assert!(
        section.find("git revert").is_some_and(|at| at > look),
        "{section}"
    );
}
