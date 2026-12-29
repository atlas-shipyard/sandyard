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
    schema()
        .validate(&serde_json::from_str(&files.json).unwrap())
        .unwrap();
    assert!(files.text.len() <= 1024);
    assert_eq!(
        files.text,
        concat!(
            "Generation 42\n",
            "Live mode: true. Servers: 100. Published ports: 1. Key routes: 1. Push: true. Pull requests: true. Changes pending for next start: false.\n",
            "Read /run/sandyard/blocked for blocked servers. Read /run/sandyard/yard.json for the full inventory.\n",
            "Named Unix sockets are blocked. Run TypeScript with node --import tsx, not tsx. Python 3.14 pools need set_start_method(\"spawn\").\n",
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
            "Live mode: false. Servers: 0. Published ports: 0. Key routes: 1. Push: true. Pull requests: true. Changes pending for next start: false.\n",
            "Read /run/sandyard/blocked for blocked servers. Read /run/sandyard/yard.json for the full inventory.\n",
            "Named Unix sockets are blocked. Run TypeScript with node --import tsx, not tsx. Python 3.14 pools need set_start_method(\"spawn\").\n",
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

    // Many: the count and the list keep the order of `servers`.
    state.until_stop_servers = state.servers[..3].to_vec();
    let files = state.render(3).unwrap();
    schema()
        .validate(&serde_json::from_str(&files.json).unwrap())
        .unwrap();
    let value: Value = serde_json::from_str(&files.json).unwrap();
    assert_eq!(value["until_stop_servers"], json!(state.servers[..3]));
    assert!(
        files
            .text
            .contains("3 servers close when this run stops.\n"),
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
            "1 server closes when this run stops.\n"
        } else {
            "100 servers close when this run stops.\n"
        };
        assert!(files.text.contains(sentence), "{}", files.text);
    }
}
