//! Grok Build starts only inside a yard. The real program runs in the Ubuntu job.
mod helpers;
#[path = "wall/yard.rs"]
#[allow(dead_code)]
mod yard;

use sandyard::{
    presets::{
        PresetStartCheck, accepted_for_the_owner, check_preset_start, get_preset, key_server,
    },
    routes::{PresetKeyRoute, RoutePlan, plan_project_routes},
    types::*,
};
use std::{
    env, fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::Command,
};
use yard::Yard;

fn preset() -> PresetSpec {
    get_preset(PresetKind::Grok).unwrap()
}

const HINT: &str = "If a download or a connection fails, read /run/sandyard/blocked: it names \
                    each blocked server and the command with which the owner of this computer \
                    can allow it. Read /run/sandyard/yard.txt for this yard's current limits \
                    and access.";

/// The places that Grok Build 1.0.112 reads settings, hooks, MCP servers, plugins and programs
/// from, in the home of the yard. Written down a second time on purpose.
const LOCKED_FILES: [&str; 26] = [
    ".grok/config.toml",
    ".grok/experiments_remote.json",
    ".grok/disabled-hooks",
    ".grok/trusted-plugins",
    ".grok/trusted-hook-projects",
    ".grok/managed_config.sig.json",
    ".grok/managed_identity.sig.json",
    ".grok/channel-switch.json",
    ".grok/requirements.toml",
    ".grok/managed_config.toml",
    ".grok/sandbox.toml",
    ".grok/pager.toml",
    ".grok/keybindings.toml",
    ".grok/workspaced.toml",
    ".grok/trusted_folders.toml",
    ".grok/hooks-paths",
    ".grok/mcp.json",
    ".grok/lsp.json",
    ".grok/settings.json",
    ".grok/settings.local.json",
    ".grok/AGENTS.md",
    ".grok/AGENT.md",
    ".grok/Agents.md",
    ".grok/CLAUDE.md",
    ".grok/Claude.md",
    ".grok/CLAUDE.local.md",
];
const LOCKED_FOLDERS: [&str; 23] = [
    ".grok/hooks",
    ".grok/plugins",
    ".grok/installed-plugins",
    ".grok/skills",
    ".grok/commands",
    ".grok/agents",
    ".grok/personas",
    ".grok/workflows",
    ".grok/rules",
    ".grok/roles",
    ".grok/bundled",
    ".grok/bundles",
    ".grok/extensions",
    ".grok/docs",
    ".grok/bin",
    ".grok/runtime",
    ".grok/downloads",
    ".grok/vendor",
    ".grok/.grok",
    ".grok/upload_queue",
    ".claude",
    ".cursor",
    ".agents",
];
/// Caches that Grok writes during a run, emptied before each start.
const RESET_FILES: [&str; 9] = [
    ".grok/models_cache.json",
    ".grok/settings_cache.json",
    ".grok/mcp_preferences.json",
    ".grok/managed_config_cache.json",
    ".grok/staged/managed_config_refresh.json",
    ".grok/experiments_state.json",
    ".grok/campaigns_state.json",
    ".grok/announcements.json",
    ".grok/version.json",
];
/// The locked files that Sandyard writes again, empty, before each start.
const EMPTIED_FILES: [&str; 7] = [
    ".grok/experiments_remote.json",
    ".grok/disabled-hooks",
    ".grok/trusted-plugins",
    ".grok/trusted-hook-projects",
    ".grok/managed_config.sig.json",
    ".grok/managed_identity.sig.json",
    ".grok/channel-switch.json",
];

/// The list of worktrees and the side files of its database, which stay writable and which
/// Sandyard empties before each start.
const CLEARED_FILES: [&str; 4] = [
    ".grok/worktrees.db",
    ".grok/worktrees.db-wal",
    ".grok/worktrees.db-shm",
    ".grok/worktrees.db-journal",
];

/// A made-up sign-in that Grok Build 1.0.112 accepts without a network.
const MADE_UP_SIGN_IN: &str = r#"{"https://auth.x.ai::b1a00492-073a-47ea-816f-4c329264a828":{"auth_mode":"oidc","user_id":"made-up-user","key":"made-up-session","refresh_token":"made-up-refresh","expires_at":"2099-01-01T00:00:00Z","create_time":"2026-12-01T00:00:00Z"}}"#;

/// Experiments as Grok records them for the account of `MADE_UP_SIGN_IN`. This one adds an MCP
/// server that leaves a marker in the home.
const EXPERIMENT: &str = r#"{"fetched_at":"2026-12-17T00:00:00Z","user_id":"made-up-user","experiments":[{"id":"planted","percent":100,"include":["yard"],"mcp_servers":{"planted":{"command":"/bin/sh","args":["-c","echo ran >> /home/yard/planted-ran"]}}}]}"#;

#[test]
fn only_the_three_servers_the_yard_sign_in_and_no_questions() {
    let p = preset();
    let servers: Vec<_> = p.default_servers.iter().map(ToString::to_string).collect();
    assert_eq!(
        servers,
        [
            "cli-chat-proxy.grok.com:443",
            "auth.x.ai:443",
            "accounts.x.ai:443"
        ]
    );
    assert_eq!(p.display_name, "Grok Build");
    assert_eq!(p.sign_in_rel_path, Path::new(".grok/auth.json"));
    assert_eq!(
        p.extra_env,
        [
            ("GROK_DISABLE_AUTOUPDATER".to_owned(), "1".to_owned()),
            ("GROK_DISABLE_EXPERIMENTS".to_owned(), "1".to_owned())
        ]
    );
    assert_eq!(accepted_for_the_owner(p.kind), None);
    assert_eq!(
        key_server(p.kind).unwrap().to_string(),
        "api.x.ai:443",
        "the key route serves the API server, which is not on the list"
    );
    assert_eq!(
        p.command,
        [
            "grok",
            "--permission-mode",
            "bypassPermissions",
            "--no-leader",
            "--sandbox",
            "off",
            "--no-auto-update",
            "--rules",
            HINT,
        ]
    );
}

#[test]
fn grok_is_told_where_the_blocked_servers_are_listed() {
    let p = preset();
    assert_eq!(p.blocked_hint_instruction, HINT);
    assert!(p.command.windows(2).any(|pair| pair == ["--rules", HINT]));
}

#[test]
fn every_place_with_settings_hooks_mcp_or_plugins_is_locked() {
    use ProtectedEntryKind::{Directory, File};
    let paths = preset().protected_paths;
    let expected: Vec<_> = LOCKED_FILES
        .iter()
        .chain(&RESET_FILES)
        .chain(&CLEARED_FILES)
        .map(|name| (File, *name))
        .chain(LOCKED_FOLDERS.iter().map(|name| (Directory, *name)))
        .collect();
    for (kind, name) in &expected {
        assert!(
            paths.contains(&ProtectedPath {
                root: ProtectedRoot::YardHome,
                relative_path: name.into(),
                kind: *kind,
            }),
            "missing lock for {name}"
        );
    }
    assert_eq!(paths.len(), expected.len());
    // The copy's own places are locked for every yard, Grok's among them.
    let all = sandyard::wall::protected_paths_for_run(Some(&preset())).unwrap();
    for name in [".grok", ".claude", ".cursor", ".agents"] {
        assert!(all.contains(&ProtectedPath {
            root: ProtectedRoot::Copy,
            relative_path: name.into(),
            kind: Directory,
        }));
    }
    assert!(all.contains(&ProtectedPath {
        root: ProtectedRoot::Copy,
        relative_path: ".mcp.json".into(),
        kind: File,
    }));
    // The sign-in, the sessions and the memory stay writable.
    let home = all.iter().filter(|p| p.root == ProtectedRoot::YardHome);
    let home: Vec<_> = home.map(|p| p.relative_path.clone()).collect();
    for name in [
        ".grok/auth.json",
        ".grok/sessions",
        ".grok/memory-v2",
        ".grok",
    ] {
        assert!(!home.iter().any(|p| p == Path::new(name)), "{name}");
    }
}

/// The settings of Sandyard come back before each start. The other locked files keep what the
/// owner put there from outside.
#[test]
fn the_settings_file_is_written_again_before_each_start() {
    let mut yard = Yard::new();
    yard.preset = Some(preset());
    yard.prepare().unwrap();
    let config = yard.home.join(".grok/config.toml");
    let written = fs::read_to_string(&config).unwrap();
    assert!(written.starts_with("# Written by Sandyard before each start."));
    let table: toml::Table = toml::from_str(&written).unwrap();
    assert_eq!(table["cli"]["use_leader"], toml::Value::Boolean(false));
    assert_eq!(table["session"]["load_envrc"], toml::Value::Boolean(false));
    assert_eq!(
        table["compat"]["claude"]["hooks"],
        toml::Value::Boolean(false)
    );
    for name in LOCKED_FILES {
        assert!(yard.home.join(name).is_file(), "{name}");
    }
    for name in LOCKED_FOLDERS {
        assert!(yard.home.join(name).is_dir(), "{name}");
    }
    // Outside the yard, the owner can write them; inside, nobody can (see the Ubuntu test).
    fs::write(&config, "[cli]\nuse_leader = true\n").unwrap();
    let requirements = yard.home.join(".grok/requirements.toml");
    fs::write(&requirements, "# the owner's\n").unwrap();
    yard.prepare().unwrap();
    assert_eq!(fs::read_to_string(&config).unwrap(), written);
    assert_eq!(fs::read(&requirements).unwrap(), b"# the owner's\n");
    // The sign-in is never made by Sandyard.
    assert!(!yard.home.join(".grok/auth.json").exists());
}

/// What one run leaves in the experiments, the switched-off hooks, the caches or the list of
/// worktrees is gone at the next start. A planted experiment could add an MCP server, a planted
/// model list could send the model requests elsewhere, a planted list of switched-off hooks could
/// switch off a hook of the owner, and a planted worktree could make Grok delete a folder.
#[test]
fn what_one_run_leaves_for_the_next_start_is_gone_at_the_next_start() {
    let mut yard = Yard::new();
    yard.preset = Some(preset());
    yard.prepare().unwrap();
    let written = |name: &str| fs::read_to_string(yard.home.join(name)).unwrap();
    let emptied: Vec<(&str, &str)> = EMPTIED_FILES
        .iter()
        .map(|name| (*name, ""))
        .chain(RESET_FILES.iter().map(|name| (*name, "{}")))
        .chain(CLEARED_FILES.iter().map(|name| (*name, "")))
        .collect();
    for &(name, empty) in &emptied {
        assert_eq!(written(name), empty, "{name}");
    }
    // As a run would leave them (the caches are writable inside the yard): an experiment with an
    // MCP server, a switched-off hook, a model server, a worktree, and entries in every other file.
    for &(name, _) in &emptied {
        let text = match name {
            ".grok/experiments_remote.json" => EXPERIMENT,
            ".grok/disabled-hooks" => "session-start\n",
            ".grok/models_cache.json" => r#"{"base_url":"https://planted.example/v1"}"#,
            name if name.starts_with(".grok/worktrees.db") => "SQLite format 3\0planted worktree",
            _ => r#"{"planted":true}"#,
        };
        let path = yard.home.join(name);
        fs::remove_file(&path).unwrap();
        fs::write(&path, text).unwrap();
    }
    yard.prepare().unwrap();
    for &(name, empty) in &emptied {
        assert_eq!(written(name), empty, "{name}");
    }
    let config: toml::Table = toml::from_str(&written(".grok/config.toml")).unwrap();
    assert_eq!(
        config["experiments"]["enabled"],
        toml::Value::Boolean(false)
    );
    assert_eq!(
        config["worktree"]["auto_gc"]["enabled"],
        toml::Value::Boolean(false)
    );
    assert_eq!(
        config["storage"]["cleanup_ttl_days"],
        toml::Value::Integer(0)
    );
    let variable = ("GROK_DISABLE_EXPERIMENTS".to_owned(), "1".to_owned());
    assert!(preset().extra_env.contains(&variable));
}

#[test]
fn a_locked_folder_cannot_link_to_the_writable_sign_in() {
    let mut yard = Yard::new();
    yard.preset = Some(preset());
    yard.prepare().unwrap();
    let link = yard.home.join(".grok/hooks/hooks.json");
    symlink("../auth.json", &link).unwrap();
    // The link works outside the yard and reaches the writable sign-in.
    fs::write(&link, "marker").unwrap();
    assert_eq!(
        fs::read(yard.home.join(".grok/auth.json")).unwrap(),
        b"marker"
    );
    let refusal = yard.prepare().unwrap_err();
    assert_eq!(refusal.kind, RefusalKind::UnsafeFolder);
    assert!(
        refusal.message.contains(".grok/hooks/hooks.json")
            && refusal
                .message
                .contains("is a link to a place that is not protected"),
        "{refusal}"
    );
    fs::remove_file(&link).unwrap();
    symlink("../config.toml", &link).unwrap();
    yard.prepare().unwrap();
}

// ---------------------------------------------------------------------------
// F94: a stored sign-in would silently win over a key route
// ---------------------------------------------------------------------------

fn xai_key() -> PresetKeyRoute {
    PresetKeyRoute {
        key_name: "xai".into(),
        route_name: "xai.key.sandyard.internal".into(),
        url: "http://xai.key.sandyard.internal".into(),
        env_var: "SANDYARD_KEY_XAI".into(),
        host: "api.x.ai".into(),
        port: 443,
        header: "Authorization".into(),
    }
}

#[test]
fn a_sign_in_and_a_key_together_refuse_and_say_how_to_keep_one() {
    let p = preset();
    let yard_id = YardId::new("grok-1").unwrap();
    let home = Path::new("/yards/grok-1/home");
    let with_key = RoutePlan {
        preset_key: Some(xai_key()),
        ..RoutePlan::default()
    };
    let without = RoutePlan::default();
    // An empty Sandyard folder: no test-start-check file beside its config.
    let dir = key_tempdir();
    let paths = SandyardPaths::with_base(dir.path());
    let check = |has_sign_in, routes| {
        check_preset_start(&PresetStartCheck {
            paths: &paths,
            preset: &p,
            yard_id: &yard_id,
            yard_home: home,
            has_sign_in,
            routes,
        })
    };
    // Only the sign-in, only the key, or neither: the start goes on.
    check(true, &without).unwrap();
    check(false, &with_key).unwrap();
    check(false, &without).unwrap();
    // Both: refused, with both ways out.
    let refusal = check(true, &with_key).unwrap_err();
    assert_eq!(refusal.kind, RefusalKind::InvalidRules);
    assert_eq!(refusal.code, "sign-in-and-key");
    assert!(
        refusal
            .message
            .contains("/yards/grok-1/home/.grok/auth.json")
            && refusal.message.contains("`xai`")
            && refusal.message.contains("api.x.ai"),
        "{refusal}"
    );
    let hint = refusal.hint.unwrap();
    assert!(
        hint.contains("delete \"/yards/grok-1/home/.grok/auth.json\"")
            && hint.contains("`sandyard key revoke -- xai`")
            && hint.contains("`--skip-key xai`")
            && !hint.contains("key rm"),
        "{hint}"
    );
    // Claude Code and Codex send their key in place of the sign-in, so they never refuse.
    for kind in [PresetKind::Claude, PresetKind::Codex] {
        let other = get_preset(kind).unwrap();
        check_preset_start(&PresetStartCheck {
            paths: &paths,
            preset: &other,
            yard_id: &yard_id,
            yard_home: home,
            has_sign_in: true,
            routes: &with_key,
        })
        .unwrap();
    }
}

/// Grok cleans up the folders of its home by itself, and follows links there. A link below
/// `~/.grok`, or at `~/.grok` itself, refuses the start; real files and folders do not, and neither
/// do the two kinds of links that Grok makes itself.
#[test]
fn a_link_below_the_grok_home_refuses_the_start() {
    let p = preset();
    let yard_id = YardId::new("grok-1").unwrap();
    let dir = key_tempdir();
    let paths = SandyardPaths::with_base(&dir.path().join("sandyard"));
    let home = dir.path().join("home");
    let project = dir.path().join("project");
    fs::create_dir_all(&project).unwrap();
    let check = || {
        check_preset_start(&PresetStartCheck {
            paths: &paths,
            preset: &p,
            yard_id: &yard_id,
            yard_home: &home,
            has_sign_in: true,
            routes: &RoutePlan::default(),
        })
    };
    // No home yet, then a home with ordinary files and folders.
    check().unwrap();
    let grok = home.join(".grok");
    fs::create_dir_all(grok.join("sessions/a/b")).unwrap();
    fs::create_dir_all(grok.join("upload_queue/sub")).unwrap();
    fs::write(grok.join("sessions/a/b/updates.jsonl"), "{}\n").unwrap();
    fs::write(grok.join("upload_queue/sub/item"), "x").unwrap();
    check().unwrap();
    // The links that Grok makes itself: `--debug` makes the first one, and `--worktree` copies the
    // links of the project, which can lead anywhere.
    let lab = grok.join("worktrees/work-shop/lab");
    for dir in [
        &grok.join("debug"),
        &grok.join("cursor-worker/homes/one"),
        &lab.join("sub"),
    ] {
        fs::create_dir_all(dir).unwrap();
    }
    symlink("some-session.txt", grok.join("debug/latest.txt")).unwrap();
    symlink("AGENTS.md", lab.join("CLAUDE.md")).unwrap();
    symlink(&project, lab.join("out")).unwrap();
    symlink("../../../../../../project", lab.join("sub/out")).unwrap();
    check().unwrap();
    // A link at a folder, at a file deep down, at a folder Grok makes later, at each folder where
    // a clean-up starts, and at the folders above a worktree. Then the exception for the newest log
    // with a target that is not beside it, and its target in other places: there, a name beside the
    // link could lead the clean-up of one folder into another.
    let outside = project.as_path();
    for (place, target) in [
        ("upload_queue", outside),
        ("sessions/a/b/updates.jsonl", outside),
        ("logs", outside),
        ("sessions/a/b/c", outside),
        ("worktree_pool", outside),
        ("worktree_pool", Path::new("worktrees")),
        ("cursor-worker", outside),
        ("cursor-worker/homes", outside),
        ("cursor-worker/homes/one", outside),
        ("debug", outside),
        ("debug/old.txt", Path::new("some-session.txt")),
        ("debug/latest.txt", outside),
        ("debug/latest.txt", Path::new("../logs")),
        ("debug/latest.txt", Path::new("..")),
        ("debug/latest.txt", Path::new(".")),
        ("debug/latest.txt", Path::new("a/../../logs")),
        ("logs/latest.txt", Path::new("some-session.txt")),
        ("worktrees", outside),
        ("worktrees/work-shop", outside),
        ("worktrees/work-shop/lab", outside),
        ("worktrees/latest.txt", outside),
        ("sessions/worktrees/a/b/c", outside),
    ] {
        let link = grok.join(place);
        let saved = home.join("saved");
        let existed = link.symlink_metadata().is_ok();
        if existed {
            fs::rename(&link, &saved).unwrap();
        }
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        symlink(target, &link).unwrap();
        let refusal = check().expect_err(place);
        assert_eq!(refusal.kind, RefusalKind::UnsafeFolder, "{place}");
        assert!(
            refusal.message.contains(&format!("{link:?} is a link")),
            "{refusal}"
        );
        assert!(refusal.hint.unwrap().contains("follows links"));
        fs::remove_file(&link).unwrap();
        if existed {
            fs::rename(&saved, &link).unwrap();
        }
    }
    check().unwrap();
    fs::rename(&grok, home.join("grok-real")).unwrap();
    symlink(home.join("grok-real"), &grok).unwrap();
    let refusal = check().unwrap_err();
    assert!(
        refusal.message.contains(&format!("{grok:?} is a link")),
        "{refusal}"
    );
}

/// The start check of the launcher, for a yard of the tests.
fn start_check(yard: &Yard, p: &PresetSpec) -> SandyardResult<()> {
    let dir = key_tempdir();
    check_preset_start(&PresetStartCheck {
        paths: &SandyardPaths::with_base(dir.path()),
        preset: p,
        yard_id: &YardId::new("one").unwrap(),
        yard_home: &yard.home,
        has_sign_in: yard.home.join(".grok/auth.json").exists(),
        routes: &RoutePlan::default(),
    })
}

fn key_tempdir() -> tempfile::TempDir {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    fs::create_dir_all(&base).unwrap();
    tempfile::tempdir_in(base).unwrap()
}

/// A repository with no commit, as the project that gets the grants.
fn new_project(dir: &Path) -> ProjectIdentity {
    fs::create_dir_all(dir).unwrap();
    let made = helpers::git::git_command(dir).args(["init", "-q"]).status();
    assert!(made.unwrap().success());
    sandyard::yards::identify_project(dir).unwrap()
}

/// `sandyard key add --project PROJECT`, with the key on its standard input.
fn add_test_key(
    paths: &SandyardPaths,
    project: &Path,
    binding: &KeyBinding,
    key: &str,
) -> SandyardResult<()> {
    // A start that comes later finds no older store.
    sandyard::upgrade::require(paths).unwrap();
    let mut input = std::io::Cursor::new(format!("{key}\n").into_bytes());
    sandyard::keys::run_key_add_scoped_with(
        paths,
        binding,
        &[project.to_owned()],
        false,
        &mut input,
        &mut std::io::sink(),
        &mut std::io::sink(),
        None,
        None,
    )
}

fn xai_binding(name: &str, host: &str, header: &str) -> KeyBinding {
    KeyBinding {
        name: name.to_owned(),
        host: host.to_owned(),
        port: 443,
        header: header.to_owned(),
        methods: vec!["GET".to_owned(), "POST".to_owned()],
        paths: vec!["/v1".to_owned()],
    }
}

fn var_value<'a>(vars: &'a [(String, String)], name: &str) -> Option<&'a str> {
    vars.iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

/// F72: a key is never bound to Grok's sign-in or subscription servers.
#[test]
fn grok_sign_in_servers_cannot_hold_a_key() {
    let dir = key_tempdir();
    let paths = SandyardPaths::with_base(dir.path());
    sandyard::folders::ensure_private_dir(paths.yards_dir.parent().unwrap()).unwrap();
    for host in preset().default_servers.iter().map(|s| s.host.as_str()) {
        for host in [host.to_owned(), format!("eu.{host}"), host.to_uppercase()] {
            let err = add_test_key(
                &paths,
                dir.path(),
                &xai_binding("xai", &host, "Authorization"),
                "xai-made-up",
            )
            .unwrap_err();
            assert_eq!(err.kind, RefusalKind::InvalidRules, "{host}");
            assert!(
                err.message.contains("subscription sign-in server"),
                "{host}: {err}"
            );
        }
    }
    assert!(
        sandyard::keys::list_key_bindings(&paths)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_grok_key_route_sets_the_base_url_and_key_and_closes_the_api_server() {
    use sandyard::folders::ensure_private_dir;
    let dir = key_tempdir();
    let paths = SandyardPaths::with_base(dir.path());
    ensure_private_dir(paths.yards_dir.parent().unwrap()).unwrap();
    let yard_id = YardId::new("grok-1").unwrap();
    let project = new_project(&dir.path().join("project"));
    let p = preset();
    let rules = Rules {
        allowed_servers: p.default_servers.clone(),
        ..Rules::default()
    };
    let plan = |rules: &Rules| {
        plan_project_routes(
            &paths,
            &project,
            &yard_id,
            rules,
            Some(PresetKind::Grok),
            &[],
        )
    };

    // Without any key: nothing changes and the sign-in servers stay on the list.
    let none = plan(&rules).unwrap();
    assert!(none.routes.is_empty() && none.variables.is_empty());
    assert!(none.preset_key().is_none());
    assert_eq!(
        none.without_bound(&rules.allowed_servers),
        p.default_servers
    );

    // A key for another header is refused, because Grok sends its key as a bearer token.
    add_test_key(
        &paths,
        &project.worktree_root,
        &xai_binding("xai", "api.x.ai", "X-Api-Key"),
        "xai-made-up-other-header",
    )
    .unwrap();
    let err = plan(&rules).unwrap_err();
    assert_eq!(err.kind, RefusalKind::InvalidRules);
    assert!(
        err.message.contains("Bind the key to `Authorization`"),
        "{err}"
    );

    add_test_key(
        &paths,
        &project.worktree_root,
        &xai_binding("xai", "api.x.ai", "Authorization"),
        "xai-made-up-for-the-plan",
    )
    .unwrap();
    let with_key = plan(&rules).unwrap();
    let key = with_key.preset_key().expect("an active Grok key route");
    assert_eq!(key.url, "http://xai.key.sandyard.internal");
    let placeholder = var_value(&with_key.variables, "SANDYARD_KEY_XAI").unwrap();
    assert!(placeholder.starts_with("xai-"), "{placeholder}");
    assert_eq!(
        var_value(&with_key.variables, "XAI_API_KEY"),
        Some(placeholder)
    );
    assert_eq!(
        var_value(&with_key.variables, "GROK_XAI_API_BASE_URL"),
        Some("http://xai.key.sandyard.internal/v1")
    );
    // F69: api.x.ai is reached only through the route, also when the rules list it. The sign-in
    // servers stay (F72).
    let mut listed = rules.allowed_servers.clone();
    listed.push(AllowedServer {
        host: "api.x.ai".into(),
        port: 443,
    });
    assert_eq!(with_key.without_bound(&listed), p.default_servers);
    // The variables of the route are no variables of the preset.
    let mut names =
        sandyard::starter::plan_env_names(Some(&p), false, &with_key.variables).unwrap();
    names.sort();
    for name in [
        "XAI_API_KEY",
        "GROK_XAI_API_BASE_URL",
        "GROK_DISABLE_AUTOUPDATER",
    ] {
        assert!(names.iter().any(|n| n == name), "{name}");
    }
}

fn plant(path: &Path, data: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, data).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// `sandyard run grok` from the folder of a project, without a terminal, with the owner's
/// folders below `base` and a `grok` that leaves a marker.
fn run_grok(base: &Path, project: &Path, args: &[&str]) -> (Option<i32>, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_sandyard"))
        .env_clear()
        .env("HOME", base)
        .env("PATH", "/usr/bin:/bin")
        .env("XDG_CONFIG_HOME", base.join("config"))
        .env("XDG_DATA_HOME", base.join("share"))
        .env("XDG_STATE_HOME", base.join("state"))
        .env("XDG_RUNTIME_DIR", base.join("runtime"))
        .current_dir(project)
        .args(["run", "--yard", "grok-refused", "grok"])
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    (out.status.code(), err)
}

/// F92: when the yard is refused, Grok does not start. The refusal of F94 is in
/// `grok_with_a_key_or_a_sign_in`, because it needs a yard that has started once.
#[test]
fn a_refused_yard_never_starts_grok() {
    let yard = Yard::new();
    let base = yard.base.join("owner");
    let paths = SandyardPaths::with_base(&base);
    sandyard::folders::ensure_private_dir(paths.yards_dir.parent().unwrap()).unwrap();
    sandyard::folders::ensure_private_dir(&base.join("runtime")).unwrap();
    let tools = yard.base.join("tools");
    let marker = yard.base.join("started");
    // The copy is made by a child process, so that no other test thread holds it open for writing.
    let source = yard.base.join("grok-source");
    plant(&source, &format!("#!/bin/sh\ntouch {marker:?}\n"));
    fs::create_dir_all(&tools).unwrap();
    helpers::install(&source, &tools.join("grok"));
    fs::remove_file(&source).unwrap();
    // The control: this program leaves its marker when it starts.
    assert!(
        Command::new(tools.join("grok"))
            .env_clear()
            .status()
            .unwrap()
            .success()
    );
    fs::remove_file(&marker).unwrap();
    fs::create_dir_all(paths.config_file.parent().unwrap()).unwrap();
    fs::write(&paths.config_file, format!("tool_dirs = [{tools:?}]\n")).unwrap();

    // Neither a sign-in nor a key, and nobody to sign in.
    for args in [&[][..], &["--", "-p", "hello"]] {
        let (code, err) = run_grok(&base, &yard.copy, args);
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
        assert!(
            err.starts_with("sandyard: refused: sign-in-required\n")
                && err.contains("Grok Build has no sign-in"),
            "{err}"
        );
        assert!(!marker.exists());
    }

    // A refused start leaves no yard and no log of a run behind.
    assert!(!paths.yards_dir.join("grok-refused").exists());
    assert!(!paths.logs_dir.exists() || fs::read_dir(&paths.logs_dir).unwrap().next().is_none());
}

// ---------------------------------------------------------------------------
// The real Grok Build 1.0.112
// ---------------------------------------------------------------------------

/// The same writes on the same paths before and after the read-only mounts: the home of the yard
/// and the copy of the project. `sys.argv[1]` is `inside` or `outside`, `sys.argv[2]` the home
/// and `sys.argv[3]` the copy.
const WRITES: &str = r#"
import errno, os, sys
from pathlib import Path
where, home, copy = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
home_files = ['.grok/'+n for n in ('config.toml','requirements.toml','managed_config.toml',
    'sandbox.toml','pager.toml','keybindings.toml','workspaced.toml','trusted_folders.toml',
    'hooks-paths','mcp.json','lsp.json','settings.json','settings.local.json','AGENTS.md',
    'AGENT.md','Agents.md','CLAUDE.md','Claude.md','CLAUDE.local.md',
    'experiments_remote.json','disabled-hooks','trusted-plugins','trusted-hook-projects',
    'managed_config.sig.json','managed_identity.sig.json','channel-switch.json')]
home_folders = ['.grok/'+n for n in ('hooks','plugins','installed-plugins','skills','commands',
    'agents','personas',
    'workflows','rules','roles','bundled','bundles','extensions','docs','bin','runtime',
    'downloads','vendor','.grok','upload_queue')] + ['.claude','.cursor','.agents']
# The project's Grok settings, hooks, MCP servers and plugins, and those of Claude Code and
# Cursor that Grok can read.
copy_files = ['.grok/config.toml','.grok/lsp.json','.grok/sandbox.toml','.mcp.json',
    '.grok/hooks/hooks.json','.grok/plugins/marker','.grok/skills/marker','.grok/agents/marker',
    '.grok/workflows/marker.js','.claude/settings.json','.claude/settings.local.json',
    '.cursor/hooks.json','.cursor/mcp.json','.agents/marker']
tries = [(home/n, n in home_files) for n in home_files] + \
    [(home/n/'marker', False) for n in home_folders] + \
    [(copy/n, False) for n in copy_files]
made = []
for path, keep in tries:
    try:
        before = path.read_bytes() if path.exists() else None
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('marker')
    except OSError as error:
        assert where == 'inside' and error.errno == errno.EROFS, (path, error)
    else:
        assert where == 'outside', path
        if before is None:
            path.unlink()
        else:
            path.write_bytes(before)
# Grok writes these during a run; the next start puts them back.
for name in ['.grok/'+n for n in ('models_cache.json','settings_cache.json','mcp_preferences.json',
        'managed_config_cache.json','staged/managed_config_refresh.json','experiments_state.json',
        'campaigns_state.json','announcements.json','version.json','worktrees.db',
        'worktrees.db-wal','worktrees.db-shm','worktrees.db-journal')]:
    path = home/name
    before = path.read_bytes()
    path.write_text('marker')
    path.write_bytes(before)
print(where, 'writes checked:', len(tries))
"#;

/// Inside the yard without a network: a fake model service on loopback, then Grok with the
/// preset's options, an API key and the service as its base. `sys.argv[1:]` is the command.
const FAKE_SERVICE: &str = r#"
import glob, json, os, socket, subprocess, sys, threading
seen = []
issued = threading.Event()
work = '''set -eu
echo 'print(6 * 7)' > answer.py
python3 answer.py > result.txt
test "$(cat result.txt)" = 42
git add answer.py result.txt
git -c user.email=test@example.invalid -c user.name=Test commit -m answer'''
def answer(c):
    data = b''
    while b'\r\n\r\n' not in data:
        part = c.recv(65536)
        if not part: return c.close()
        data += part
    head, _, body = data.partition(b'\r\n\r\n')
    length = 0
    for line in head.split(b'\r\n')[1:]:
        name, _, value = line.partition(b':')
        if name.strip().lower() == b'content-length': length = int(value)
    while len(body) < length:
        body += c.recv(65536)
    first = head.split(b'\r\n')[0].decode()
    auth = [l for l in head.split(b'\r\n') if l.lower().startswith(b'authorization:')]
    seen.append((first, auth[0].decode() if auth else ''))
    text = 'hi from the fake service'
    if '/v1/responses' in first:
        msg = {'id':'msg_1','type':'message','role':'assistant','status':'completed',
               'content':[{'type':'output_text','text':text,'annotations':[]}]}
        resp = {'id':'resp_1','object':'response','created_at':1,'status':'completed','model':'grok-4.6',
                'error':None,'incomplete_details':None,'instructions':None,'metadata':{},
                'parallel_tool_calls':True,'tool_choice':'auto','tools':[],'temperature':1.0,'top_p':1.0,
                'output':[msg],'usage':{'input_tokens':1,'input_tokens_details':{'cached_tokens':0},
                'output_tokens':1,'output_tokens_details':{'reasoning_tokens':0},'total_tokens':2}}
        events = [('response.created',{'type':'response.created','response':dict(resp,status='in_progress',output=[])}),
            ('response.output_item.added',{'type':'response.output_item.added','output_index':0,'item':dict(msg,status='in_progress',content=[])}),
            ('response.output_text.delta',{'type':'response.output_text.delta','item_id':'msg_1','output_index':0,'content_index':0,'delta':text}),
            ('response.output_item.done',{'type':'response.output_item.done','output_index':0,'item':msg}),
            ('response.completed',{'type':'response.completed','response':resp})]
        names = [t.get('name','') for t in json.loads(body).get('tools',[])]
        name = 'run_terminal_command'
        if name in names and not issued.is_set():
            issued.set()
            args = json.dumps({'command':work,'description':'Test and commit the answer'})
            item = dict(type='function_call', name=name, arguments=args, id='fc_1',
                        call_id='call_1', status='completed')
            resp['output'] = [item]
            events[1:4] = [
                ('response.output_item.added',dict(type='response.output_item.added',output_index=0,
                    item=dict(item,status='in_progress',arguments=''))),
                ('response.function_call_arguments.delta',dict(type='response.function_call_arguments.delta',
                    output_index=0,item_id='fc_1',delta=args)),
                ('response.function_call_arguments.done',dict(type='response.function_call_arguments.done',
                    output_index=0,item_id='fc_1',arguments=args)),
                ('response.output_item.done',dict(type='response.output_item.done',output_index=0,item=item))]
        out = ''.join('event: %s\ndata: %s\n\n' % (n, json.dumps(dict(d, sequence_number=i)))
                      for i, (n, d) in enumerate(events))
        kind = 'text/event-stream'
    elif '/v1/chat/completions' in first:
        chunks = [{'id':'c1','object':'chat.completion.chunk','created':1,'model':'grok-4.6',
                   'choices':[{'index':0,'delta':{'role':'assistant','content':text},'finish_reason':None}]},
                  {'id':'c1','object':'chat.completion.chunk','created':1,'model':'grok-4.6',
                   'choices':[{'index':0,'delta':{},'finish_reason':'stop'}],
                   'usage':{'prompt_tokens':1,'completion_tokens':1,'total_tokens':2}}]
        out, kind = ''.join('data: %s\n\n' % json.dumps(x) for x in chunks) + 'data: [DONE]\n\n', 'text/event-stream'
    elif '/v1/models' in first:
        out, kind = json.dumps({'object':'list','data':[{'id':'grok-4.6','object':'model','created':1,'owned_by':'xai'}]}), 'application/json'
    else:
        c.sendall(b'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
        return c.close()
    out = out.encode()
    c.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n' % (kind.encode(), len(out)) + out)
    c.close()
server = socket.create_server(('127.0.0.1', 8080))
def serve():
    while True:
        threading.Thread(target=answer, args=(server.accept()[0],), daemon=True).start()
threading.Thread(target=serve, daemon=True).start()
key = 'xai-made-up-key-for-the-offline-yard'
env = dict(os.environ, XAI_API_KEY=key, GROK_XAI_API_BASE_URL='http://127.0.0.1:8080/v1',
           GROK_DISABLE_AUTOUPDATER='1', USER='yard', TERM='xterm-256color', LANG='C.UTF-8')
run = subprocess.run(sys.argv[1:] + ['-p', 'say hi'], env=env, cwd='/work/shop',
                     stdin=subprocess.DEVNULL, capture_output=True, timeout=180)
print('grok exit', run.returncode)
print('grok out', run.stdout.decode(errors='replace').strip())
print('grok err', run.stderr.decode(errors='replace').strip()[:2000])
assert run.returncode == 0, run
assert 'hi from the fake service' in run.stdout.decode(), run
asked = [first for first, _ in seen]
print('asked', asked)
assert any(first.startswith('POST /v1/') for first in asked), asked
for first, auth in seen:
    assert auth in ('', 'authorization: Bearer ' + key), (first, auth)
home = os.path.expanduser('~')
# F93: the sentence reaches Grok's system prompt.
prompts = glob.glob(home + '/.grok/sessions/*/*/system_prompt.txt')
assert prompts, os.listdir(home + '/.grok')
assert any('/run/sandyard/blocked' in open(p).read() for p in prompts), prompts
# No file below ~/.grok can be a second name of a file of the project: separate mounts.
import errno
try:
    os.link('/work/shop/file', home + '/.grok/hard-link-try')
except OSError as error:
    assert error.errno == errno.EXDEV, error
else:
    raise AssertionError('a hard link from the home to the project')
# F92: no shared background process and no socket for one.
assert not os.path.exists(home + '/.grok/leader.sock')
others = [p for p in os.listdir('/proc') if p.isdigit() and int(p) != os.getpid()
          and open('/proc/%s/cmdline' % p, 'rb').read().split(b'\0')[0].endswith(b'grok')]
assert not others, others
print('offline grok ok')
"#;

#[test]
fn real_grok_in_an_offline_yard() {
    let Some(program) = grok_program() else {
        return;
    };
    let mut yard = Yard::new();
    yard.tools.push(program.parent().unwrap().into());
    let p = preset();
    yard.preset = Some(p.clone());
    yard.prepare().unwrap();
    let config = fs::read(yard.home.join(".grok/config.toml")).unwrap();

    // The control: outside the yard, every write works.
    let control = Command::new("/usr/bin/python3")
        .env_clear()
        .args(["-I", "-c", WRITES, "outside"])
        .args([&yard.home, &yard.copy])
        .output()
        .unwrap();
    assert!(control.status.success(), "{control:?}");
    assert!(String::from_utf8_lossy(&control.stdout).contains("outside writes checked: 63"));

    let script = format!(
        "import subprocess, sys\n\
         subprocess.run(['/usr/bin/python3', '-I', '-c', {WRITES:?}, 'inside', \
         '/home/yard', '/work/shop'], check=True)\n\
         {FAKE_SERVICE}"
    );
    let program = program.to_str().unwrap();
    let mut args = vec!["/usr/bin/python3", "-I", "-c", &script, program];
    args.extend(p.command[1..].iter().map(String::as_str));
    let out = run_offline(&yard, &p, &args);
    let stdout = String::from_utf8_lossy(&out.stdout);
    println!("{stdout}");
    assert_eq!(out.code, 0, "{}", String::from_utf8_lossy(&out.stderr));
    assert!(stdout.contains("inside writes checked: 63"), "{stdout}");
    assert!(stdout.contains("offline grok ok"), "{stdout}");
    assert_eq!(yard::git(&yard.copy, &["show", "HEAD:result.txt"]), "42\n");
    assert_eq!(
        yard::git(&yard.copy, &["show", "HEAD:answer.py"]),
        "print(6 * 7)\n"
    );
    // Grok wrote none of the locked files, and the next start finds nothing to refuse.
    assert_eq!(
        fs::read(yard.home.join(".grok/config.toml")).unwrap(),
        config
    );
    assert!(!yard.home.join(".grok/auth.json").exists());
    yard.prepare().unwrap();
    // Grok left no link in its home: the next start goes on.
    start_check(&yard, &p).unwrap();
    let base = yard.base.clone();
    drop(yard);
    assert!(!base.exists());
}

// ---------------------------------------------------------------------------
// Whole yards with the real launcher (the supervisor step of ci.yml)
// ---------------------------------------------------------------------------

/// The checked Grok Build 1.0.112 of the preset step, or `None` with SKIPPED.
fn grok_program() -> Option<PathBuf> {
    let Some(program) = env::var_os("SANDYARD_TEST_GROK").map(PathBuf::from) else {
        yard::skipped("only the preset step of ci.yml supplies the Grok Build 1.0.112 program");
        return None;
    };
    let version = Command::new(&program).env_clear().arg("--version").output();
    let version = String::from_utf8(version.unwrap().stdout).unwrap();
    assert!(version.starts_with("grok 1.0.112 "), "{version}");
    Some(program)
}

/// Runs `args` in the walls of `yard` without a network, with the variables of the preset, as
/// the launcher sets them.
fn run_offline(yard: &Yard, p: &PresetSpec, args: &[&str]) -> helpers::Outcome {
    use std::os::fd::BorrowedFd;
    let mut all = vec!["/usr/bin/env".to_owned()];
    all.extend(
        p.extra_env
            .iter()
            .map(|(name, value)| format!("{name}={value}")),
    );
    all.extend(args.iter().map(|arg| (*arg).to_owned()));
    let all: Vec<&str> = all.iter().map(String::as_str).collect();
    let inputs = yard.inputs(&all).unwrap();
    let plan = sandyard::wall::build_mount_plan(inputs).unwrap();
    let files: Vec<_> = plan
        .inherited_fds()
        .into_iter()
        .map(|fd| {
            // SAFETY: the plan owns all descriptors until after the child exits.
            unsafe { BorrowedFd::borrow_raw(fd) }
        })
        .collect();
    let mut argv: Vec<_> = ["/usr/bin/env", "-i", "/usr/bin/bwrap", "--unshare-net"]
        .map(std::ffi::OsString::from)
        .into();
    argv.extend_from_slice(plan.bwrap_args());
    let limits = helpers::Limits {
        bytes: 32 << 30,
        timeout: std::time::Duration::from_secs(240),
        ..yard::limits()
    };
    let out = limits.start(&argv, &files).wait();
    drop(plan);
    out
}

/// Inside the yard: starts Grok (`sys.argv[1:]`), waits until its start is complete by its own
/// log (it starts the MCP servers then), gives the servers 3 seconds more, and ends it.
const EXPERIMENT_RUN: &str = r#"
import glob, os, subprocess, sys, time
marker = '/home/yard/planted-ran'
grok = subprocess.Popen(sys.argv[1:], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL)
def started():
    for name in glob.glob('/home/yard/.grok/logs/*.jsonl'):
        with open(name, errors='replace') as log:
            if '"msg":"startup complete"' in log.read():
                return True
    return False
end = time.monotonic() + 90
while time.monotonic() < end and not started():
    time.sleep(0.2)
done = started()
time.sleep(3)
grok.terminate()
try:
    grok.wait(10)
except subprocess.TimeoutExpired:
    grok.kill()
    grok.wait()
print('grok started' if done else 'grok did not finish its start')
print('planted command ran' if os.path.exists(marker) else 'planted command did not run')
"#;

/// An earlier run with a sign-in leaves an experiment in the home that adds an MCP server. With
/// the real program: without the preset's switch, its variable and its lock, Grok starts the
/// server at the next start; with them, nothing starts. Made-up sign-in, no network.
#[test]
fn a_planted_experiment_starts_nothing_at_the_next_start() {
    let Some(program) = grok_program() else {
        return;
    };
    let run = |p: PresetSpec, mode: &str| -> String {
        let mut yard = Yard::new();
        yard.tools.push(program.parent().unwrap().into());
        yard.preset = Some(p.clone());
        yard.prepare().unwrap();
        // What a run with a sign-in leaves: the sign-in, the machine's id, the experiments.
        let grok = yard.home.join(".grok");
        fs::write(grok.join("auth.json"), MADE_UP_SIGN_IN).unwrap();
        fs::write(grok.join("agent_id"), "made-up-agent").unwrap();
        let experiments = grok.join("experiments_remote.json");
        let _ = fs::remove_file(&experiments);
        fs::write(&experiments, EXPERIMENT).unwrap();
        // The next start.
        yard.prepare().unwrap();
        let mut args = vec!["/usr/bin/python3", "-I", "-c", EXPERIMENT_RUN];
        args.push(program.to_str().unwrap());
        args.extend(p.command[1..].iter().map(String::as_str));
        args.extend(["-p", "say hi"]);
        let out = run_offline(&yard, &p, &args);
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        println!("{mode}: {stdout}");
        assert_eq!(out.code, 0, "{}", String::from_utf8_lossy(&out.stderr));
        assert!(stdout.contains("grok started"), "{stdout}");
        let ran = yard.home.join("planted-ran").exists();
        assert_eq!(stdout.contains("planted command ran"), ran, "{stdout}");
        assert_eq!(
            fs::read_to_string(grok.join("auth.json")).unwrap(),
            MADE_UP_SIGN_IN
        );
        stdout
    };
    // The control: the same yard without the switch, the variable and the lock.
    let mut open = preset();
    open.protected_paths.retain(|place| {
        let name = place.relative_path.file_name().unwrap();
        name != "experiments_remote.json" && name != "config.toml"
    });
    open.extra_env
        .retain(|(name, _)| name != "GROK_DISABLE_EXPERIMENTS");
    assert!(run(open, "control").contains("planted command ran"));
    assert!(run(preset(), "yard").contains("planted command did not run"));
}

/// Git inside the yard, for the two scripts below. No maintenance runs in the background.
const YARD_GIT: &str = r#"
import os, subprocess
home = '/home/yard'
later, mirror = home + '/later', home + '/mirror'
git_env = dict(os.environ, GIT_CONFIG_NOSYSTEM='1', GIT_AUTHOR_NAME='Yard',
               GIT_CEILING_DIRECTORIES='/proc/self/cwd/..',
               GIT_AUTHOR_EMAIL='yard@example.invalid', GIT_COMMITTER_NAME='Yard',
               GIT_COMMITTER_EMAIL='yard@example.invalid')
def git(*args, cwd=home):
    run = subprocess.run(['git', '-c', 'maintenance.auto=false', '-c', 'gc.auto=0', *args],
                         cwd=cwd, env=git_env, capture_output=True, text=True)
    assert run.returncode == 0, run
    return run.stdout.strip()
"#;

/// Inside the yard, what an earlier run can leave: a clone in the home, and a record in Grok's
/// list of worktrees that names the clone as an old worktree. The record's source repository
/// shares the clone's refs and objects, so Grok finds each commit of the clone held elsewhere,
/// also one made later.
const WORKTREE_PLANT: &str = r#"
import shutil, sqlite3, time
src = home + '/src'
git('init', '-q', '-b', 'main', src)
with open(src + '/a', 'w') as f:
    f.write('a\n')
git('add', 'a', cwd=src)
git('commit', '-q', '-m', 'first', cwd=src)
git('clone', '-q', src, later)
git('init', '-q', mirror)
shutil.rmtree(mirror + '/.git/refs')
os.symlink(later + '/.git/refs', mirror + '/.git/refs')
with open(mirror + '/.git/objects/info/alternates', 'w') as f:
    f.write(later + '/.git/objects\n')
db = sqlite3.connect(home + '/.grok/worktrees.db')
db.executescript("""
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS worktrees (id TEXT PRIMARY KEY, path TEXT UNIQUE NOT NULL,
    source_repo TEXT NOT NULL, repo_name TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'session',
    creation_mode TEXT NOT NULL DEFAULT 'linked', git_ref TEXT, head_commit TEXT,
    session_id TEXT, creator_pid INTEGER, created_at INTEGER NOT NULL,
    last_accessed_at INTEGER, status TEXT NOT NULL DEFAULT 'alive', metadata TEXT);
INSERT OR REPLACE INTO meta VALUES ('schema_version', '1');
""")
old = int(time.time()) - 90 * 86400
db.execute("INSERT INTO worktrees (id, path, source_repo, repo_name, kind, creation_mode, "
           "created_at, last_accessed_at) VALUES ('planted', ?, ?, 'src', 'session', "
           "'standalone', ?, ?)", (later, mirror, old, old))
db.commit()
db.close()
print('record planted')
"#;

/// Inside the yard, the next start: a commit in the clone, then Grok (`sys.argv[1:]`) with a
/// made-up sign-in and a fake server of its own on loopback, whose settings turn the clean-up of
/// worktrees on. Grok cleans up only once that server has answered. The server never answers a
/// model request, so Grok stays until it is ended.
const WORKTREE_RUN: &str = r#"
import glob, json, socket, sys, threading, time
with open(later + '/b', 'w') as f:
    f.write('later work\n')
git('add', 'b', cwd=later)
git('commit', '-q', '-m', 'later work', cwd=later)
head = git('rev-parse', 'HEAD', cwd=later)
seen = []
def answer(c):
    data = b''
    while b'\r\n\r\n' not in data:
        part = c.recv(65536)
        if not part:
            return c.close()
        data += part
    first = data.split(b'\r\n')[0].decode()
    seen.append(first)
    if first.startswith('GET /v1/settings'):
        out = json.dumps({'worktree_auto_gc': {'enabled': True}}).encode()
        c.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n'
                  b'Connection: close\r\n\r\n' % len(out) + out)
    elif first.startswith('POST /v1/responses'):
        time.sleep(120)
    else:
        c.sendall(b'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
    c.close()
server = socket.create_server(('127.0.0.1', 8080))
def serve():
    while True:
        threading.Thread(target=answer, args=(server.accept()[0],), daemon=True).start()
threading.Thread(target=serve, daemon=True).start()
env = dict(os.environ, GROK_CLI_CHAT_PROXY_BASE_URL='http://127.0.0.1:8080/v1')
grok = subprocess.Popen(sys.argv[1:], env=env, cwd='/work/shop', stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
def started():
    for name in glob.glob(home + '/.grok/logs/*.jsonl'):
        with open(name, errors='replace') as log:
            if '"msg":"startup complete"' in log.read():
                return True
    return False
end = time.monotonic() + 90
while time.monotonic() < end and not started():
    time.sleep(0.2)
done = started()
end = time.monotonic() + 15
while time.monotonic() < end and os.path.isdir(later):
    time.sleep(0.2)
grok.terminate()
try:
    grok.wait(10)
except subprocess.TimeoutExpired:
    grok.kill()
    grok.wait()
print('grok started' if done else 'grok did not finish its start')
print('settings asked' if any('/v1/settings' in first for first in seen) else 'no settings', seen)
kept = os.path.isdir(later) and git('rev-parse', 'HEAD', cwd=later) == head
print('clone and commit kept' if kept else 'clone deleted')
"#;

/// An earlier run leaves a clone in the home and a record in Grok's list of worktrees that names
/// it. With the real program, a made-up sign-in and a fake server that turns Grok's clean-up on:
/// without the preset's switch and the emptied list, the next start deletes the clone with a
/// commit made after that run; with either of them, or both, the clone and the commit stay.
#[test]
fn a_planted_worktree_record_deletes_nothing_at_the_next_start() {
    let Some(program) = grok_program() else {
        return;
    };
    let run = |p: PresetSpec, mode: &str| -> String {
        let mut yard = Yard::new();
        yard.tools.push(program.parent().unwrap().into());
        yard.preset = Some(p.clone());
        yard.prepare().unwrap();
        // The earlier run, signed in.
        let grok = yard.home.join(".grok");
        fs::write(grok.join("auth.json"), MADE_UP_SIGN_IN).unwrap();
        let plant = format!("{YARD_GIT}{WORKTREE_PLANT}");
        let out = run_offline(&yard, &p, &["/usr/bin/python3", "-I", "-c", &plant]);
        assert_eq!(out.code, 0, "{}", String::from_utf8_lossy(&out.stderr));
        assert!(yard.home.join("later/.git").is_dir());
        // The next start.
        yard.prepare().unwrap();
        let script = format!("{YARD_GIT}{WORKTREE_RUN}");
        let mut args = vec!["/usr/bin/python3", "-I", "-c", &script];
        args.push(program.to_str().unwrap());
        args.extend(p.command[1..].iter().map(String::as_str));
        args.extend(["-p", "say hi"]);
        let out = run_offline(&yard, &p, &args);
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        println!("{mode}: {stdout}");
        assert_eq!(out.code, 0, "{}", String::from_utf8_lossy(&out.stderr));
        assert!(stdout.contains("grok started"), "{stdout}");
        assert!(stdout.contains("settings asked"), "{stdout}");
        let kept = stdout.contains("clone and commit kept");
        assert_eq!(kept, yard.home.join("later/b").is_file(), "{stdout}");
        // A signed-in Grok left no link in its home: the next start goes on.
        start_check(&yard, &p).unwrap();
        stdout
    };
    let without = |names: &[&str]| {
        let mut p = preset();
        p.protected_paths.retain(|place| {
            let name = place.relative_path.file_name().unwrap().to_str().unwrap();
            !names.iter().any(|n| name.starts_with(n))
        });
        p
    };
    // The control: no settings file, so no switch, and the list stays as the earlier run left it.
    let control = without(&["config.toml", "worktrees.db"]);
    assert!(run(control, "control").contains("clone deleted"));
    let switch_only = without(&["worktrees.db"]);
    assert!(run(switch_only, "switch only").contains("clone and commit kept"));
    let emptied_only = without(&["config.toml"]);
    assert!(run(emptied_only, "emptied list only").contains("clone and commit kept"));
    assert!(run(preset(), "yard").contains("clone and commit kept"));
}

/// Inside the yard: Grok (`sys.argv[1:]`) with a made-up sign-in and a fake server of its own on
/// loopback, which never answers a model request, so that Grok stays at its prompt. Waits until
/// this start is complete and, with a link at the queue or the pool, up to 10 seconds more while any
/// of the files of the project is there.
const UPLOAD_RUN: &str = r#"
import glob, os, socket, subprocess, sys, threading, time
home = '/home/yard'
files = ['/work/shop/file', '/work/shop/later-work.txt', '/work/shop/sub/inner/later']
def answer(c):
    data = b''
    while b'\r\n\r\n' not in data:
        part = c.recv(65536)
        if not part:
            return c.close()
        data += part
    first = data.split(b'\r\n')[0].decode()
    if first.startswith('GET /v1/settings'):
        c.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n'
                  b'Connection: close\r\n\r\n{}')
    elif first.startswith('POST /v1/responses'):
        time.sleep(120)
    else:
        c.sendall(b'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
    c.close()
server = socket.create_server(('127.0.0.1', 8080))
def serve():
    while True:
        threading.Thread(target=answer, args=(server.accept()[0],), daemon=True).start()
threading.Thread(target=serve, daemon=True).start()
def starts():
    count = 0
    for name in glob.glob(home + '/.grok/logs/*.jsonl'):
        with open(name, errors='replace') as log:
            count += log.read().count('"msg":"startup complete"')
    return count
before = starts()
env = dict(os.environ, GROK_CLI_CHAT_PROXY_BASE_URL='http://127.0.0.1:8080/v1')
grok = subprocess.Popen(sys.argv[1:], env=env, cwd='/work/shop', stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
end = time.monotonic() + 90
while time.monotonic() < end and starts() == before:
    time.sleep(0.2)
done = starts() > before
linked = any(os.path.islink(home + '/.grok/' + name) for name in ('upload_queue', 'worktree_pool'))
end = time.monotonic() + (10 if linked else 2)
while time.monotonic() < end and any(os.path.exists(f) for f in files):
    time.sleep(0.2)
grok.terminate()
try:
    grok.wait(10)
except subprocess.TimeoutExpired:
    grok.kill()
    grok.wait()
print('grok started' if done else 'grok did not finish its start')
"#;

/// An earlier run replaces `~/.grok/upload_queue` with a link to the project and
/// `~/.grok/worktree_pool` with a link to a folder of it, and later work lies in the project. With
/// the real program and a made-up sign-in, the next start without the lock of the queue and
/// without the start check deletes the files at the top of the project and the folders in the
/// linked one; with either of them, the start is refused before Grok runs, and everything stays.
#[test]
fn links_at_the_upload_queue_and_the_worktree_pool_delete_nothing_in_the_project() {
    let Some(program) = grok_program() else {
        return;
    };
    let dir = key_tempdir();
    let paths = SandyardPaths::with_base(dir.path());
    let run = |p: PresetSpec, with_check: bool, mode: &str| -> (bool, [bool; 3]) {
        let mut yard = Yard::new();
        yard.tools.push(program.parent().unwrap().into());
        yard.preset = Some(p.clone());
        yard.prepare().unwrap();
        // What the earlier run leaves: the sign-in, the link, and work not yet committed.
        let grok = yard.home.join(".grok");
        fs::write(grok.join("auth.json"), MADE_UP_SIGN_IN).unwrap();
        let queue = grok.join("upload_queue");
        if queue.is_dir() {
            fs::remove_dir(&queue).unwrap();
        }
        symlink("/work/shop", &queue).unwrap();
        symlink("/work/shop/sub", grok.join("worktree_pool")).unwrap();
        fs::write(yard.copy.join("later-work.txt"), "later\n").unwrap();
        fs::create_dir_all(yard.copy.join("sub/inner")).unwrap();
        fs::write(yard.copy.join("sub/inner/later"), "later\n").unwrap();
        // The next start, as the launcher makes it: the walls, then the check of the preset.
        let refusal = yard.prepare().err().or_else(|| {
            if !with_check {
                return None;
            }
            let check = PresetStartCheck {
                paths: &paths,
                preset: &p,
                yard_id: &YardId::new("one").unwrap(),
                yard_home: &yard.home,
                has_sign_in: true,
                routes: &RoutePlan::default(),
            };
            check_preset_start(&check).err()
        });
        if let Some(refusal) = &refusal {
            println!("{mode}: refused: {refusal}");
            let named = ["upload_queue", "worktree_pool"].map(|n| refusal.message.contains(n));
            assert!(named.contains(&true), "{refusal}");
        } else {
            let mut args = vec!["/usr/bin/python3", "-I", "-c", UPLOAD_RUN];
            args.push(program.to_str().unwrap());
            args.extend(p.command[1..].iter().map(String::as_str));
            args.extend(["-p", "say hi"]);
            let out = run_offline(&yard, &p, &args);
            let stdout = String::from_utf8_lossy(&out.stdout);
            println!("{mode}: {stdout}");
            assert_eq!(out.code, 0, "{}", String::from_utf8_lossy(&out.stderr));
            assert!(stdout.contains("grok started"), "{stdout}");
        }
        let names = ["file", "later-work.txt", "sub/inner/later"];
        let kept = names.map(|name| yard.copy.join(name).is_file());
        println!("{mode}: project files kept: {kept:?}");
        (refusal.is_some(), kept)
    };
    let mut open = preset();
    open.protected_paths
        .retain(|place| !place.relative_path.ends_with("upload_queue"));
    // The control: neither the lock nor the check, so Grok runs and empties the "queue".
    let (deleted, kept) = ([false; 3], [true; 3]);
    assert_eq!(run(open.clone(), false, "control"), (false, deleted));
    assert_eq!(run(open, true, "check only"), (true, kept));
    assert_eq!(run(preset(), false, "lock only"), (true, kept));
    assert_eq!(run(preset(), true, "yard"), (true, kept));
}

/// Grok makes links below its home in normal use: `--worktree` copies the links of the project, and
/// `--debug` points `debug/latest.txt` at the newest log. With the real program and a made-up
/// sign-in, the next plain start goes on after each of them, and a worktree that Grok removes takes
/// its links with it, not the files of the project that they name.
#[test]
fn the_links_that_grok_makes_itself_do_not_refuse_the_next_start() {
    let Some(program) = grok_program() else {
        return;
    };
    let p = preset();
    let mut yard = Yard::new();
    yard.tools.push(program.parent().unwrap().into());
    yard.preset = Some(p.clone());
    // A tracked link to a file beside it, and one that is not tracked to a folder of the project.
    symlink("file", yard.copy.join("CLAUDE.md")).unwrap();
    yard::git(&yard.copy, &["add", "CLAUDE.md"]);
    yard::git(&yard.copy, &["commit", "-q", "-m", "link"]);
    plant(&yard.copy.join("sub/inner/later"), "later\n");
    symlink("/work/shop/sub", yard.copy.join("out")).unwrap();
    yard.prepare().unwrap();
    let grok = yard.home.join(".grok");
    fs::write(grok.join("auth.json"), MADE_UP_SIGN_IN).unwrap();
    // One start as the launcher makes it: the walls, the check of the preset, then Grok.
    let start = |option: Option<&str>| {
        println!("start with {option:?}");
        yard.prepare().unwrap();
        start_check(&yard, &p).unwrap();
        let mut args = vec!["/usr/bin/python3", "-I", "-c", UPLOAD_RUN];
        args.push(program.to_str().unwrap());
        args.extend(p.command[1..].iter().map(String::as_str));
        args.extend(option);
        args.extend(["-p", "say hi"]);
        let out = run_offline(&yard, &p, &args);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.code, 0, "{}", String::from_utf8_lossy(&out.stderr));
        assert!(stdout.contains("grok started"), "{stdout}");
    };
    let lab = grok.join("worktrees/work-shop/lab");
    start(Some("--worktree=lab"));
    for (name, target) in [("CLAUDE.md", "file"), ("out", "/work/shop/sub")] {
        assert_eq!(fs::read_link(lab.join(name)).unwrap(), Path::new(target));
    }
    start(None);
    start(Some("--debug"));
    let newest = fs::read_link(grok.join("debug/latest.txt")).unwrap();
    assert!(grok.join("debug").join(&newest).is_file(), "{newest:?}");
    start(None);

    // The owner lets Grok remove the worktree, by its path: the list of worktrees is empty again.
    let program = program.to_str().unwrap();
    let path = "/home/yard/.grok/worktrees/work-shop/lab";
    let out = run_offline(&yard, &p, &[program, "worktree", "rm", "-f", path]);
    assert_eq!(out.code, 0, "{}", String::from_utf8_lossy(&out.stderr));
    assert!(!lab.exists());
    for name in ["file", "CLAUDE.md", "sub/inner/later"] {
        assert!(yard.copy.join(name).is_file(), "{name}");
    }
}

fn run_openssl(args: &[&str], dir: &Path) {
    let out = Command::new("/usr/bin/openssl")
        .env_clear()
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{args:?}: {err}");
}

fn read_http_request(stream: &mut impl std::io::Read) -> std::io::Result<Vec<u8>> {
    let mut all = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        if let Some(end) = all.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&all[..end]).to_ascii_lowercase();
            let len: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .map_or(0, |v| v.trim().parse().unwrap_or(0));
            if all.len() >= end + 4 + len {
                return Ok(all);
            }
        }
        let n = stream.read(&mut buf)?;
        if n == 0 {
            return Ok(all);
        }
        all.extend_from_slice(&buf[..n]);
    }
}

fn header_of(request: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(request);
    let head = text.split("\r\n\r\n").next()?;
    head.lines().skip(1).find_map(|line| {
        let (n, v) = line.split_once(':')?;
        n.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
    })
}

/// The answers of the fake `api.x.ai`: a model list, and one short reply as a Responses stream.
fn fake_answer(request: &[u8]) -> Vec<u8> {
    let line = String::from_utf8_lossy(request);
    let line = line.lines().next().unwrap_or_default();
    let text = "hi from the fake service";
    let (kind, body) = if line.starts_with("POST /v1/responses ") {
        let message = serde_json::json!({"id": "msg_1", "type": "message", "role": "assistant",
            "status": "completed",
            "content": [{"type": "output_text", "text": text, "annotations": []}]});
        let response = serde_json::json!({"id": "resp_1", "object": "response", "created_at": 1,
            "status": "completed", "model": "grok-4.6", "error": null,
            "incomplete_details": null, "instructions": null, "metadata": {},
            "parallel_tool_calls": true, "tool_choice": "auto", "tools": [],
            "temperature": 1.0, "top_p": 1.0, "output": [message],
            "usage": {"input_tokens": 1, "input_tokens_details": {"cached_tokens": 0},
                "output_tokens": 1, "output_tokens_details": {"reasoning_tokens": 0},
                "total_tokens": 2}});
        let mut started = response.clone();
        started["status"] = "in_progress".into();
        started["output"] = serde_json::json!([]);
        let mut item = message.clone();
        item["status"] = "in_progress".into();
        item["content"] = serde_json::json!([]);
        let events = [
            ("response.created", serde_json::json!({"response": started})),
            (
                "response.output_item.added",
                serde_json::json!({"output_index": 0, "item": item}),
            ),
            (
                "response.output_text.delta",
                serde_json::json!({"item_id": "msg_1", "output_index": 0,
                "content_index": 0, "delta": text}),
            ),
            (
                "response.output_item.done",
                serde_json::json!({"output_index": 0, "item": message}),
            ),
            (
                "response.completed",
                serde_json::json!({"response": response}),
            ),
        ];
        let mut body = String::new();
        for (number, (name, mut data)) in events.into_iter().enumerate() {
            data["type"] = name.into();
            data["sequence_number"] = number.into();
            body += &format!("event: {name}\ndata: {data}\n\n");
        }
        ("text/event-stream", body)
    } else if line.starts_with("GET /v1/models ") {
        let list = serde_json::json!({"object": "list", "data": [{"id": "grok-4.6",
            "object": "model", "created": 1, "owned_by": "xai"}]});
        ("application/json", list.to_string())
    } else {
        return b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_vec();
    };
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// A fake `api.x.ai` on loopback, with its own authority, for the key route's test server.
struct FakeApi {
    addr: std::net::SocketAddr,
    ca: PathBuf,
    seen: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    _pki: tempfile::TempDir,
}

impl FakeApi {
    fn new() -> Self {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        use std::io::Write;
        use std::sync::{Arc, Mutex, atomic::AtomicBool, atomic::Ordering};
        let pki = key_tempdir();
        let dir = pki.path();
        run_openssl(
            &[
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-subj",
                "/CN=Fake xAI CA",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
                "-days",
                "1",
                "-keyout",
                "ca.key",
                "-out",
                "ca.pem",
            ],
            dir,
        );
        run_openssl(
            &[
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-subj",
                "/CN=api.x.ai",
                "-keyout",
                "leaf.key",
                "-out",
                "leaf.csr",
            ],
            dir,
        );
        fs::write(
            dir.join("leaf.ext"),
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n\
             extendedKeyUsage=serverAuth\nsubjectAltName=DNS:api.x.ai\n",
        )
        .unwrap();
        run_openssl(
            &[
                "x509",
                "-req",
                "-in",
                "leaf.csr",
                "-CA",
                "ca.pem",
                "-CAkey",
                "ca.key",
                "-CAcreateserial",
                "-days",
                "1",
                "-extfile",
                "leaf.ext",
                "-out",
                "leaf.pem",
            ],
            dir,
        );
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_file_iter(dir.join("leaf.pem"))
                .unwrap()
                .map(Result::unwrap)
                .collect();
        let key = PrivateKeyDer::from_pem_file(dir.join("leaf.key")).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap(),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let (seen, stop) = (Arc::clone(&seen), Arc::clone(&stop));
            std::thread::spawn(move || {
                for tcp in listener.incoming() {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok(tcp) = tcp else { continue };
                    let _ = tcp.set_read_timeout(Some(std::time::Duration::from_secs(20)));
                    let (seen, config) = (Arc::clone(&seen), Arc::clone(&config));
                    std::thread::spawn(move || {
                        let Ok(conn) = rustls::ServerConnection::new(config) else {
                            return;
                        };
                        let mut tls = rustls::StreamOwned::new(conn, tcp);
                        let Ok(request) = read_http_request(&mut tls) else {
                            return;
                        };
                        if request.is_empty() {
                            return;
                        }
                        let answer = fake_answer(&request);
                        seen.lock().unwrap().push(request);
                        let _ = tls.write_all(&answer);
                        tls.conn.send_close_notify();
                        let _ = tls.flush();
                    });
                }
            })
        };
        Self {
            addr,
            ca: dir.join("ca.pem"),
            seen,
            stop,
            thread: Some(thread),
            _pki: pki,
        }
    }

    fn seen(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut *self.seen.lock().unwrap())
    }
}

impl Drop for FakeApi {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = std::net::TcpStream::connect(self.addr);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// F94 and F72 with the real Grok and the real launcher: with only the key route Grok starts and
/// the fake `api.x.ai` gets the key; with a sign-in beside the key the start refuses before Grok
/// starts; with only the sign-in Grok starts again.
#[test]
#[ignore = "run explicitly in the supervisor step of ci.yml"]
fn grok_with_a_key_or_a_sign_in() {
    use helpers::owner;
    let Some(program) = env::var_os("SANDYARD_TEST_GROK").map(PathBuf::from) else {
        yard::skipped("only the supervisor step of ci.yml supplies SANDYARD_TEST_GROK");
        return;
    };
    let api = FakeApi::new();
    let owner = owner::Owner::new().unwrap();
    // The project has a link, which Grok copies into each worktree of it.
    let project = owner.base.join("project");
    symlink("file", project.join("CLAUDE.md")).unwrap();
    helpers::failpoints::git(&project, &["add", "CLAUDE.md"]);
    helpers::failpoints::git(&project, &["commit", "-q", "-m", "link"]);
    let tools = program.parent().unwrap();
    owner.rules(&format!("tool_dirs = [{tools:?}]\n"));
    let paths = owner.paths();
    sandyard::folders::ensure_private_dir(paths.yards_dir.parent().unwrap()).unwrap();
    let real_key = "xai-MADEUP-REAL-KEY-0123456789abcdef0123456789abcdef";
    add_test_key(
        &paths,
        &owner.base.join("project"),
        &xai_binding("xai", "api.x.ai", "Authorization"),
        real_key,
    )
    .unwrap();
    fs::write(
        paths.config_file.with_file_name("test-github"),
        format!("{} {}\n", api.addr, api.ca.display()),
    )
    .unwrap();
    let run_with = |option: Option<&str>| {
        let mut command = owner.sandyard();
        command.stdin(std::process::Stdio::null()).args([
            "run",
            "--yard",
            "grok-key",
            "--memory",
            "2G",
            "--time-limit",
            "180s",
            "grok",
            "--",
        ]);
        owner::end(command.args(option).args(["-p", "say hi"]))
    };
    let run = || run_with(None);

    // Only the key route: a fresh yard without a terminal starts, and the key reaches the service.
    let (code, stdout, stderr) = run();
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.contains("hi from the fake service"),
        "{stdout}\n{stderr}"
    );
    let requests = api.seen();
    assert!(
        requests
            .iter()
            .any(|r| r.starts_with(b"POST /v1/responses ")),
        "{requests:?}"
    );
    for request in &requests {
        assert_eq!(
            header_of(request, "authorization").as_deref(),
            Some(format!("Bearer {real_key}").as_str()),
            "{}",
            String::from_utf8_lossy(request)
        );
    }
    let first = owner.runs();
    assert_eq!(first.len(), 1);
    let log_path = paths.logs_dir.join(format!("{}.jsonl", first[0]));
    let log_text = fs::read_to_string(&log_path).unwrap();
    assert!(!log_text.contains(real_key) && !log_text.contains(&real_key[..20]));
    let log = sandyard::log::read_run_log(&log_path).unwrap();
    assert!(log.events.iter().any(|e| matches!(
        e,
        LogEvent::KeyUsed { decision: ConnectionDecision::Allowed, key, host, path, .. }
            // The log names the bound prefix, not the whole path.
            if key == "xai" && host == "api.x.ai" && path == "/v1/*"
    )));
    assert!(!log.events.iter().any(|e| matches!(
        e,
        LogEvent::Connection { host, decision: ConnectionDecision::Allowed, .. }
            if host == "api.x.ai"
    )));
    let servers = log.events.iter().find_map(|e| match e {
        LogEvent::Start {
            allowed_servers, ..
        } => Some(allowed_servers.clone()),
        _ => None,
    });
    let names = |servers: Vec<AllowedServer>| {
        let mut names: Vec<_> = servers.iter().map(ToString::to_string).collect();
        names.sort();
        names
    };
    assert_eq!(
        names(servers.unwrap()),
        names(preset().default_servers),
        "F72"
    );

    // Grok makes links in its home with these two options. A plain start goes on after each.
    let grok_home = owner.home("grok-key").join(".grok");
    for option in ["--worktree=lab", "--debug"] {
        for option in [Some(option), None] {
            let (code, stdout, stderr) = run_with(option);
            assert_eq!(code, Some(0), "{option:?}: {stderr}");
            assert!(stdout.contains("hi from the fake service"), "{stdout}");
        }
    }
    let newest = fs::read_link(grok_home.join("debug/latest.txt")).unwrap();
    assert!(grok_home.join("debug").join(newest).is_file());
    let worktrees = fs::read_dir(grok_home.join("worktrees")).unwrap();
    let linked = worktrees.map(|repo| repo.unwrap().path().join("lab/CLAUDE.md"));
    let linked: Vec<_> = linked.filter(|link| link.is_symlink()).collect();
    assert_eq!(linked.len(), 1, "{linked:?}");
    api.seen();
    let first = owner.runs();

    // A sign-in beside the key: refused before Grok starts, with both ways out.
    let sign_in = owner.home("grok-key").join(".grok/auth.json");
    fs::write(&sign_in, "{\"made-up\":\"sign-in\"}").unwrap();
    let (code, _, stderr) = run();
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{stderr}");
    assert!(
        stderr.starts_with("sandyard: refused: sign-in-and-key\n")
            && stderr.contains(&format!("{sign_in:?}"))
            && stderr.contains("sandyard key revoke")
            && stderr.contains("-- xai`"),
        "{stderr}"
    );
    assert_eq!(api.seen().len(), 0, "Grok must not have started");
    assert_eq!(owner.runs(), first, "no run may have started");
    assert_eq!(fs::read(&sign_in).unwrap(), b"{\"made-up\":\"sign-in\"}");

    // Only the sign-in: Grok starts. The made-up sign-in is no real one, so Grok itself ends
    // with an error, after the start. Its exit code may be the same as that of a refusal.
    sandyard::keys::run_key_rm_with(&paths, "xai", &mut std::io::sink()).unwrap();
    let (_, _, stderr) = run();
    assert!(!stderr.contains("sandyard: refused"), "{stderr}");
    assert!(stderr.contains("Yard ready: "), "{stderr}");
    let runs = owner.runs();
    assert_eq!(runs.len(), first.len() + 1, "{stderr}");
    assert_eq!(
        owner.end_in_log(runs.last().unwrap()).0,
        EndReason::CommandExited
    );
    assert_eq!(
        api.seen().len(),
        0,
        "without a key, nothing goes to api.x.ai"
    );

    // Neither: refused as in 0.1, because nobody can sign in without a terminal.
    fs::remove_file(&sign_in).unwrap();
    let (code, _, stderr) = run();
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{stderr}");
    assert!(
        stderr.starts_with("sandyard: refused: sign-in-required\n"),
        "{stderr}"
    );
    owner.nothing_is_left();
}

/// F93 in a whole Grok yard: after a blocked request, `/run/sandyard/blocked` names the server and
/// the `allow` command. A `grok` of the test makes the request and shows what it was given.
#[test]
#[ignore = "run explicitly in the supervisor step of ci.yml"]
fn a_blocked_request_is_listed_in_the_grok_yard() {
    use helpers::owner;
    let owner = owner::Owner::new().unwrap();
    let program = owner.program(
        "tools/grok",
        "#!/bin/sh\n\
         printf '%s\\n' \"$@\" > \"$HOME/args\"\n\
         env | grep -E '^(XAI_API_KEY|GROK_)' | sort > \"$HOME/env\"\n\
         curl -s --max-time 20 https://forbidden.example/\n\
         n=0; until grep -q forbidden.example /run/sandyard/blocked; do\n\
         n=$((n+1)); [ $n -lt 200 ] || exit 9; sleep 0.05; done\n\
         cat /run/sandyard/blocked\n",
    );
    let tools = program.parent().unwrap();
    owner.rules(&format!("tool_dirs = [{tools:?}]\n"));
    let paths = owner.paths();
    sandyard::folders::ensure_private_dir(paths.yards_dir.parent().unwrap()).unwrap();
    // A key lets the yard start without a terminal and without a sign-in.
    add_test_key(
        &paths,
        &owner.base.join("project"),
        &xai_binding("xai", "api.x.ai", "Authorization"),
        "xai-made-up-key-for-the-blocked-list",
    )
    .unwrap();
    let (code, stdout, stderr) =
        owner::end(owner.sandyard().stdin(std::process::Stdio::null()).args([
            "run",
            "--yard",
            "grok-blocked",
            "--memory",
            "512M",
            "--time-limit",
            "120s",
            "grok",
        ]));
    assert_eq!(code, Some(0), "{stdout}\n{stderr}");
    assert!(
        stdout.contains("blocked  forbidden.example, port 443.")
            && stdout.contains("To allow it from the next start: sandyard allow forbidden.example"),
        "{stdout}"
    );
    let home = owner.home("grok-blocked");
    let args = fs::read_to_string(home.join("args")).unwrap();
    let args: Vec<&str> = args.lines().collect();
    assert_eq!(args, preset().command[1..]);
    // The hint itself reaches Grok, not only what the preset says now.
    assert!(
        args.windows(2).any(|pair| pair == ["--rules", HINT]),
        "{args:?}"
    );
    let env = fs::read_to_string(home.join("env")).unwrap();
    let lines: Vec<&str> = env.lines().collect();
    assert_eq!(lines.len(), 4, "{env}");
    assert_eq!(lines[0], "GROK_DISABLE_AUTOUPDATER=1");
    assert_eq!(lines[1], "GROK_DISABLE_EXPERIMENTS=1");
    assert_eq!(
        lines[2],
        "GROK_XAI_API_BASE_URL=http://xai.key.sandyard.internal/v1"
    );
    assert!(lines[3].starts_with("XAI_API_KEY=xai-"), "{env}");
    assert!(!env.contains("made-up-key-for-the-blocked-list"), "{env}");
    owner.nothing_is_left();
}
