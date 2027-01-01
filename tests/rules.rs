//! Integration and security tests for `src/rules.rs`.

#[path = "helpers/git.rs"]
mod git_helper;
#[path = "helpers/locks.rs"]
mod locks;

use locks::wait_until_lock_free;
use std::ffi::CString;
use std::fs::{self, OpenOptions, TryLockError};
use std::io::{Cursor, Read, Write};
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, chown, symlink};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

#[path = "rules/address_like_names.rs"]
mod address_like_names;

use address_like_names::ADDRESS_LIKE_NAMES;
use sandyard::cli::run_with_args;
use sandyard::control::run_deny_command;
use sandyard::keys::{run_key_add_scoped_with, run_key_rm_with};
use sandyard::presets::get_preset;
use sandyard::project_settings::{self, Approval, run_approve_with};
use sandyard::rules::{
    DenialScope, ExcludedServer, MIN_MAX_PROCESSES, MIN_MEMORY_BYTES, ServerResolutionInput,
    ServerResolveMode, allow_server, checksum_effective_rules, load_effective_rules,
    load_rules_of_a_start, parse_rules_toml, resolve_servers, run_allow_command,
    validate_listed_server, validate_server_target,
};
use sandyard::types::{
    AllowedServer, DEFAULT_CPU_QUOTA_PERCENT, DEFAULT_DISK_RESERVE_BYTES, DEFAULT_MAX_PROCESSES,
    DEFAULT_RUNTIME_LIMIT_SECS, DEFAULT_TMPFS_SIZE_BYTES, EffectiveRules, KeyBinding, PresetKind,
    PresetSpec, ProjectRules, RefusalKind, Rules, RunOverrides, SandyardPaths, SandyardResult,
    YardId, YardLayout, YardLimits,
};
use sandyard::yards::{
    YardLock, acquire_yard, edit_existing_yard, finalize_staging_yard, find_existing_yard,
    identify_project, try_lock_yard,
};

fn write_private_file(path: &Path, content: &str) {
    let parent = path.parent().expect("file has parent");
    fs::create_dir_all(parent).expect("create parent dirs");
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).expect("chmod parent 0700");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .expect("create private file");
    file.write_all(content.as_bytes()).expect("write content");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod file 0600");
}

fn sample_preset(servers: &[(&str, u16)]) -> PresetSpec {
    PresetSpec {
        kind: PresetKind::Claude,
        display_name: "Claude Code".to_owned(),
        default_servers: servers
            .iter()
            .map(|(h, p)| AllowedServer {
                host: (*h).to_owned(),
                port: *p,
            })
            .collect(),
        command: vec!["claude".to_owned()],
        protected_paths: Vec::new(),
        sign_in_rel_path: PathBuf::from(".claude/.credentials.json"),
        blocked_hint_instruction: String::new(),
        extra_env: Vec::new(),
    }
}

/// A throwaway project with its finished yard, made by the same functions as in a real run.
struct Yard {
    tmp: tempfile::TempDir,
    paths: SandyardPaths,
    project: PathBuf,
    id: YardId,
    dir: PathBuf,
    rules: PathBuf,
    /// The lock of a run. So every `allow` in these tests happens while the yard is in use.
    _running: YardLock,
}

impl Yard {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let project = tmp.path().join("project");
        // The folders that make a Git repository, so that no test has to start Git.
        fs::create_dir_all(project.join(".git/objects")).unwrap();
        fs::create_dir_all(project.join(".git/refs")).unwrap();
        fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let paths = SandyardPaths::with_base(tmp.path());
        let identity = identify_project(&project).expect("project");
        let (staged, running) = acquire_yard(&paths, &identity, None, None).expect("new yard");
        let layout = finalize_staging_yard(&staged).expect("finished yard");
        Self {
            tmp,
            paths,
            project,
            id: layout.yard_id,
            dir: layout.yard_dir,
            rules: layout.yard_rules_file,
            _running: running,
        }
    }

    fn allow(&self, target: &str) -> SandyardResult<AllowedServer> {
        run_allow_command(
            &self.paths,
            target,
            Some(&self.project),
            Some(&self.id),
            false,
        )
    }

    fn load(&self) -> SandyardResult<EffectiveRules> {
        load_effective_rules(
            &self.paths,
            Some(&self.rules),
            None,
            &RunOverrides::default(),
        )
    }
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
}

/// The file that says which project a yard belongs to. A yard that a test makes by hand needs it:
/// without it Sandyard refuses to check the exclusions of a project for that yard.
fn write_identity(yard_dir: &Path, project_id: &str) {
    write_private_file(
        &yard_dir.join("identity"),
        &format!(r#"{{"project_id":"{project_id}","preset":null,"project":"/nowhere"}}"#),
    );
}

/// The refusal must be about the folder or file, and give the expected reason.
fn assert_unsafe<T: std::fmt::Debug>(what: &str, result: SandyardResult<T>, reason: &str) {
    let err = result.expect_err(what);
    assert_eq!(err.kind, RefusalKind::UnsafeFolder, "{what}: {err}");
    assert!(err.message.contains(reason), "{what}: {err}");
}

const A_LINK: &str = "(os error 40)";
const MISSING: &str = "(os error 2)";
const NO_ACCESS: &str = "(os error 13)";

#[test]
fn empty_rules_keep_empty_server_list_and_default_limits() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = SandyardPaths::with_base(tmp.path());

    let eff = load_effective_rules(&paths, None, None, &RunOverrides::default())
        .expect("missing files should use defaults");
    assert!(
        eff.rules.allowed_servers.is_empty(),
        "empty list must stay empty and never mean allow everything"
    );
    let info = fs::read_to_string("/proc/meminfo").unwrap();
    let kib: u64 = info
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let usual = if kib >= 15 << 20 { 6 << 30 } else { 3 << 30 };
    // The shared limit is half of that, and one yard gets one MiB less than 90% of it, in whole MiB.
    let most = ((kib * 512 / 100 * 90) >> 20) - 1;
    assert_eq!(eff.rules.limits.memory_bytes, usual.min(most << 20));
    assert_eq!(eff.rules.limits.max_processes, DEFAULT_MAX_PROCESSES);
    assert_eq!(
        eff.rules.limits.cpu_quota_percent,
        DEFAULT_CPU_QUOTA_PERCENT
    );
    assert_eq!(
        eff.rules.limits.runtime_limit_secs,
        DEFAULT_RUNTIME_LIMIT_SECS
    );
    assert_eq!(eff.rules.limits.tmpfs_size_bytes, DEFAULT_TMPFS_SIZE_BYTES);
    assert_eq!(eff.rules.disk_reserve_bytes, DEFAULT_DISK_RESERVE_BYTES);
    assert_eq!(eff.rules.shared_memory_limit_bytes, None);
    assert_eq!(eff.rules.shared_cpu_quota_percent, None);
    assert_eq!(eff.checksum_sha256.len(), 64);

    let parsed_empty = parse_rules_toml("").expect("empty TOML valid");
    let parsed_explicit =
        parse_rules_toml("allowed_servers = []\n").expect("explicit empty list valid");
    assert!(parsed_empty.allowed_servers.is_empty());
    assert!(parsed_explicit.allowed_servers.is_empty());
    assert_eq!(parsed_empty, Rules::default());
    assert_eq!(parsed_explicit, Rules::default());
    assert_eq!(
        checksum_effective_rules(&parsed_empty).unwrap(),
        eff.checksum_sha256
    );
}

/// Options over the yard over the project's settings over the owner's rules over what is built in.
/// The winner goes each time, and the next one counts.
#[test]
fn each_layer_of_the_limits_wins_over_the_ones_below_it() {
    const MIB: u64 = 1024 * 1024;
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let paths = SandyardPaths::with_base(tmp.path());
    let proj = tmp.path().join("proj");
    make_fake_git_repo(&proj);
    let identity = identify_project(&proj).unwrap();
    let layout = make_yard(&paths, &proj, "y1", None);
    let file = &layout.yard_rules_file;
    let start = |settings: &ProjectRules, options: &RunOverrides| {
        load_rules_of_a_start(&paths, Some(file), None, settings, options, &identity, &[])
            .map(|(effective, _)| effective.rules)
    };
    let memory = |bytes: u64| RunOverrides {
        memory_bytes: Some(bytes),
        ..RunOverrides::default()
    };
    let nothing = RunOverrides::default();
    let options = memory(1001 * MIB);
    let mut settings = ProjectRules {
        limits: RunOverrides {
            max_processes: Some(103),
            cpu_quota_percent: Some(130),
            runtime_limit_secs: Some(1300),
            ..memory(1003 * MIB)
        },
        tmpfs_size_bytes: Some(103 * MIB),
        servers: vec![srv("project.example")],
    };
    write_private_file(
        &paths.config_file,
        "allowed_servers = [\"owner.example\"]\n[limits]\nmemory = \"1004MiB\"\n\
         tmp_size = \"104MiB\"\ndisk_reserve = \"7GiB\"\n",
    );
    let yard = "[limits]\nmemory = \"1002MiB\"\ntmp_size = \"102MiB\"\n";
    write_private_file(file, yard);

    let rules = start(&settings, &options).unwrap();
    assert_eq!(rules.limits.memory_bytes, 1001 * MIB, "the options");
    // What the options do not name is the project's.
    assert_eq!(rules.limits.max_processes, 103);
    assert_eq!(rules.limits.cpu_quota_percent, 130);
    assert_eq!(rules.limits.runtime_limit_secs, 1300);
    let servers = [srv("owner.example"), srv("project.example")];
    assert_eq!(rules.allowed_servers, servers);

    let limits = start(&settings, &nothing).unwrap().limits;
    assert_eq!(limits.memory_bytes, 1002 * MIB, "the yard");
    assert_eq!(limits.tmpfs_size_bytes, 102 * MIB, "the yard");
    write_private_file(file, "");
    let limits = start(&settings, &nothing).unwrap().limits;
    assert_eq!(limits.memory_bytes, 1003 * MIB, "the project");
    assert_eq!(limits.tmpfs_size_bytes, 103 * MIB, "the project");
    let rules = start(&ProjectRules::default(), &nothing).unwrap();
    assert_eq!(rules.limits.memory_bytes, 1004 * MIB, "the owner's rules");
    assert_eq!(rules.limits.tmpfs_size_bytes, 104 * MIB);
    assert_eq!(rules.allowed_servers, [srv("owner.example")]);
    write_private_file(
        &paths.config_file,
        "[limits]\nmemory = \"2GiB\"\n[shared]\nmemory = \"8GiB\"\n",
    );
    let owner = start(&ProjectRules::default(), &nothing).unwrap();
    assert_eq!(
        owner.limits.memory_bytes,
        2 << 30,
        "the owner's smaller limit"
    );
    fs::remove_file(&paths.config_file).unwrap();
    let limits = start(&ProjectRules::default(), &nothing).unwrap().limits;
    assert_eq!(limits, YardLimits::default(), "what is built in");

    // The disk reserve and the limits for all yards together are the owner's alone, and a limit
    // that no yard may have is refused whoever asks for it.
    write_private_file(
        &paths.config_file,
        "[limits]\ndisk_reserve = \"7GiB\"\n[shared]\nmemory = \"2GiB\"\ncpus = 1\n",
    );
    let rules = start(&settings, &options).unwrap();
    assert_eq!(rules.disk_reserve_bytes, 7 * 1024 * MIB);
    let usual = start(&ProjectRules::default(), &nothing).unwrap();
    // 90% of 2048 MiB are 1843.2 MiB.
    assert_eq!(usual.limits.memory_bytes, 1842 << 20);
    assert_eq!(rules.shared_memory_limit_bytes, Some(2 * 1024 * MIB));
    assert_eq!(rules.shared_cpu_quota_percent, Some(100));
    for limits in [
        memory(255 * MIB),
        RunOverrides {
            max_processes: Some(63),
            ..RunOverrides::default()
        },
        RunOverrides {
            cpu_quota_percent: Some(0),
            ..RunOverrides::default()
        },
    ] {
        settings.limits = limits;
        let refusal = start(&settings, &nothing).unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::InvalidRules, "{refusal}");
    }
}

#[test]
fn unknown_keys_are_refused_at_top_level_limits_and_shared() {
    assert!(
        parse_rules_toml(
            "allowed_servers = [\"example.com\"]\n[limits]\nmax_processes = 128\n[shared]\ncpus = 2\n"
        )
        .is_ok()
    );

    for (doc, bad_key) in [
        ("allow_servers = [\"example.com\"]\n", "allow_servers"),
        ("[limits]\nmemory_mb = 512\n", "memory_mb"),
        ("[shared]\nmax_memory = \"4GB\"\n", "max_memory"),
    ] {
        let err = parse_rules_toml(doc).unwrap_err();
        assert_eq!(err.kind, RefusalKind::InvalidRules);
        assert!(
            err.message.contains(bad_key),
            "error should name {bad_key}: {}",
            err.message
        );
    }
}

#[test]
fn limits_and_shared_must_be_tables_and_not_lists() {
    // Control: the same values with their names, as a table and as an inline table.
    for good in [
        "[limits]\nmemory = \"3GB\"\n[shared]\nmemory = \"3GB\"\n",
        "limits = { memory = \"3GB\" }\nshared = { memory = \"3GB\" }\n",
    ] {
        let rules = parse_rules_toml(good).expect("tables are accepted");
        assert_eq!(rules.limits.memory_bytes, 3 * 1024 * 1024 * 1024);
        assert_eq!(rules.shared_memory_limit_bytes, Some(3 << 30));
    }
    for bad in [
        "limits = ['3GB', 64, 1.5, '10s', '3MB', '4GB']\n",
        "shared = ['3GB', 1.5]\n",
        "limits = []\n",
        "shared = []\n",
        "[[limits]]\nmemory = \"3GB\"\n",
        "[[shared]]\nmemory = \"3GB\"\n",
    ] {
        let err = parse_rules_toml(bad).expect_err(&format!("list must be refused: {bad}"));
        assert_eq!(err.kind, RefusalKind::InvalidRules);
        assert!(err.message.contains("expected a map"), "{}", err.message);
    }
}

#[test]
fn server_target_normalization_and_valid_ports() {
    assert_eq!(
        validate_server_target("API.Anthropic.COM").unwrap(),
        AllowedServer {
            host: "api.anthropic.com".to_owned(),
            port: 443,
        }
    );
    assert_eq!(
        validate_server_target("api.anthropic.com.").unwrap(),
        AllowedServer {
            host: "api.anthropic.com".to_owned(),
            port: 443,
        }
    );
    assert_eq!(
        validate_server_target("Registry.NPMJS.org.:443").unwrap(),
        AllowedServer {
            host: "registry.npmjs.org".to_owned(),
            port: 443,
        }
    );
    assert_eq!(
        validate_server_target("Example.COM.:8443").unwrap(),
        AllowedServer {
            host: "example.com".to_owned(),
            port: 8443,
        }
    );
    assert_eq!(
        validate_server_target("git.example.com:22").unwrap(),
        AllowedServer {
            host: "git.example.com".to_owned(),
            port: 22,
        }
    );

    for valid in [
        "3com.com",
        "1password.com",
        "s3.amazonaws.com",
        "0x.org",
        "0x1.example.com",
        "1.2.3.4.example.com",
    ] {
        let parsed = validate_server_target(valid)
            .unwrap_or_else(|e| panic!("expected valid hostname {valid:?}, got {e}"));
        assert_eq!(parsed.host, valid);
        assert_eq!(parsed.port, 443);
    }
}

#[test]
fn server_target_refuses_wildcards_ips_unusual_addresses_and_port_80() {
    assert!(validate_server_target("registry.npmjs.org").is_ok());

    let port80 = validate_server_target("example.com:80").unwrap_err();
    assert_eq!(port80.kind, RefusalKind::InvalidRules);
    assert!(port80.message.contains("80"));
    assert_eq!(
        validate_server_target("EXAMPLE.COM.:80").unwrap_err().kind,
        RefusalKind::InvalidRules
    );

    let wildcard = validate_server_target("*.example.com").unwrap_err();
    assert_eq!(wildcard.kind, RefusalKind::InvalidRules);
    assert!(wildcard.message.to_ascii_lowercase().contains("wildcard"));

    let forbidden = [
        "",
        ".",
        "*",
        "a.*.example.com",
        "example.com..",
        ".example.com",
        "example..com",
        "-example.com",
        "example-.com",
        "example.com:",
        ":443",
        "example.com:0",
        "example.com:080",
        "example.com:0443",
        "example.com:65536",
        "example.com:-443",
        "example.com:https",
        "https://example.com",
        "example.com/path",
        "user@example.com",
        " example.com",
        "example.com ",
        "example.com\n",
        "example.com\0evil.com",
        "exämple.com",
        "::1",
        "[::1]",
        "[::1]:443",
        "2001:db8::1",
        "::ffff:127.0.0.1",
        "fd00:ec2::254",
        "dev",
        "dev.",
        "dev:443",
        "localhost",
        "localhost.",
    ];

    for bad in forbidden {
        let err =
            validate_server_target(bad).expect_err(&format!("target {bad:?} must be refused"));
        assert_eq!(err.kind, RefusalKind::InvalidRules);
    }

    let short = validate_server_target("dev").unwrap_err();
    assert_eq!(short.kind, RefusalKind::InvalidRules);
    assert_eq!(
        short.message,
        r#"A full name with a dot is needed, because a search domain can turn a short one into another server: "dev""#
    );

    for name in ADDRESS_LIKE_NAMES {
        for target in [(*name).to_owned(), format!("{name}:443")] {
            let err = validate_server_target(&target)
                .expect_err(&format!("address {target:?} must be refused"));
            assert_eq!(err.kind, RefusalKind::InvalidRules);
            assert!(err.message.contains("address"), "{target}: {}", err.message);
        }
    }

    let long_label = format!("{}.com", "a".repeat(64));
    assert_eq!(
        validate_server_target(&long_label).unwrap_err().kind,
        RefusalKind::InvalidRules
    );
    let long_host = format!(
        "{}.{}.{}.{}.com",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(63)
    );
    assert_eq!(
        validate_server_target(&long_host).unwrap_err().kind,
        RefusalKind::InvalidRules
    );
}

#[test]
fn limits_require_units_enforce_minimums_and_refuse_negatives() {
    let at_min = parse_rules_toml(
        r#"
[limits]
memory = "256MB"
max_processes = 64
cpus = 1.5
time_limit = "30s"
tmp_size = "1MB"
disk_reserve = "16MB"

[shared]
memory = "256MB"
cpus = 2
"#,
    )
    .expect("exact minimums must be accepted");
    assert_eq!(at_min.limits.memory_bytes, MIN_MEMORY_BYTES);
    assert_eq!(at_min.limits.max_processes, MIN_MAX_PROCESSES);
    assert_eq!(at_min.limits.cpu_quota_percent, 150);
    assert_eq!(at_min.limits.runtime_limit_secs, 30);
    assert_eq!(at_min.limits.tmpfs_size_bytes, 1024 * 1024);
    assert_eq!(at_min.disk_reserve_bytes, 16 * 1024 * 1024);
    assert_eq!(at_min.shared_memory_limit_bytes, Some(MIN_MEMORY_BYTES));
    assert_eq!(at_min.shared_cpu_quota_percent, Some(200));

    // Bare numbers (integers or strings without a unit) must error, name the setting and show
    // an example form.
    for (table, key, number, example) in [
        ("limits", "memory", "268435456", "3GB"),
        ("limits", "time_limit", "30", "12h"),
        ("limits", "tmp_size", "134217728", "3GB"),
        ("limits", "disk_reserve", "5368709120", "3GB"),
        ("shared", "memory", "12884901888", "3GB"),
    ] {
        for value in [number.to_owned(), format!("\"{number}\"")] {
            let doc = format!("[{table}]\n{key} = {value}\n");
            let err =
                parse_rules_toml(&doc).expect_err(&format!("bare number must be refused:\n{doc}"));
            assert_eq!(err.kind, RefusalKind::InvalidRules);
            let setting = format!("{table}.{key}");
            assert!(
                err.message.contains(&setting) && err.message.contains(example),
                "the error should name {setting} and show {example}: {}",
                err.message
            );
        }
    }

    // Below minimums must error (never silently raised).
    for doc in [
        "[limits]\nmemory = \"255MB\"\n",
        "[limits]\nmemory = \"96MB\"\n",
        "[limits]\nmemory = \"0MB\"\n",
        "[limits]\nmax_processes = 63\n",
        "[limits]\nmax_processes = 40\n",
        "[limits]\nmax_processes = 0\n",
        "[limits]\ncpus = 0\n",
        "[limits]\ncpus = 0.0\n",
        "[limits]\ncpus = 0.09\n",
        "[shared]\ncpus = 0.09\n",
        "[limits]\ntime_limit = \"0s\"\n",
        "[limits]\ntmp_size = \"0MB\"\n",
        "[limits]\ndisk_reserve = \"0GB\"\n",
        "[shared]\nmemory = \"128MB\"\n",
        "[shared]\ncpus = 0\n",
    ] {
        let err = parse_rules_toml(doc)
            .expect_err(&format!("below-minimum rule must be refused:\n{doc}"));
        assert_eq!(err.kind, RefusalKind::InvalidRules);
    }

    // Negative limits must be refused.
    for doc in [
        "[limits]\nmemory = -1\n",
        "[limits]\nmemory = \"-256MB\"\n",
        "[limits]\nmax_processes = -64\n",
        "[limits]\ncpus = -1.5\n",
        "[limits]\ntime_limit = -60\n",
        "[limits]\ntime_limit = \"-30s\"\n",
        "[limits]\ntmp_size = \"-1MB\"\n",
        "[limits]\ndisk_reserve = \"-1GB\"\n",
        "[shared]\nmemory = \"-1GB\"\n",
        "[shared]\ncpus = -2\n",
    ] {
        let err =
            parse_rules_toml(doc).expect_err(&format!("negative rule must be refused:\n{doc}"));
        assert_eq!(err.kind, RefusalKind::InvalidRules);
        assert!(
            err.message.to_ascii_lowercase().contains("negative"),
            "negative refusal should explain why: {}",
            err.message
        );
    }

    // RunOverrides below minimums must also be refused, never silently raised.
    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = SandyardPaths::with_base(tmp.path());
    assert_eq!(
        load_effective_rules(
            &paths,
            None,
            None,
            &RunOverrides {
                memory_bytes: Some(96 * 1024 * 1024),
                ..RunOverrides::default()
            },
        )
        .unwrap_err()
        .kind,
        RefusalKind::InvalidRules
    );
    assert_eq!(
        load_effective_rules(
            &paths,
            None,
            None,
            &RunOverrides {
                max_processes: Some(32),
                ..RunOverrides::default()
            },
        )
        .unwrap_err()
        .kind,
        RefusalKind::InvalidRules
    );
}

#[test]
fn yard_rules_override_global_rules_and_merge_preset_without_duplicates() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = SandyardPaths::with_base(tmp.path());
    let yard_rules = tmp.path().join("share/sandyard/yards/y1/rules.toml");

    write_private_file(
        &paths.config_file,
        r#"
allowed_servers = ["pypi.org", "registry.npmjs.org"]
own_addresses = ["203.0.113.10"]
tool_dirs = ["/opt/global-tools"]

[limits]
memory = "4GB"
max_processes = 512
cpus = 2.0
time_limit = "6h"
disk_reserve = "8GB"

[shared]
memory = "8GB"
cpus = 4.0
"#,
    );

    write_private_file(
        &yard_rules,
        r#"
allowed_servers = ["CRATES.IO.", "API.ANTHROPIC.COM.", "api.anthropic.com:8443"]
own_addresses = ["198.51.100.20"]
tool_dirs = ["/opt/yard-tools"]

[limits]
memory = "2GB"
"#,
    );
    write_identity(&tmp.path().join("share/sandyard/yards/y1"), &"a".repeat(64));

    let preset = sample_preset(&[("api.anthropic.com", 443)]);
    let eff = load_effective_rules(
        &paths,
        Some(&yard_rules),
        Some(&preset),
        &RunOverrides {
            runtime_limit_secs: Some(900),
            ..RunOverrides::default()
        },
    )
    .expect("effective rules merge");

    assert_eq!(eff.rules.limits.memory_bytes, 2 * 1024 * 1024 * 1024);
    assert_eq!(eff.rules.limits.max_processes, 512);
    assert_eq!(eff.rules.limits.cpu_quota_percent, 200);
    assert_eq!(eff.rules.limits.runtime_limit_secs, 900);
    assert_eq!(eff.rules.disk_reserve_bytes, 8 * 1024 * 1024 * 1024);
    assert_eq!(
        eff.rules.shared_memory_limit_bytes,
        Some(8 * 1024 * 1024 * 1024)
    );
    assert_eq!(eff.rules.shared_cpu_quota_percent, Some(400));

    assert_eq!(
        eff.rules.allowed_servers,
        vec![
            AllowedServer {
                host: "api.anthropic.com".to_owned(),
                port: 443,
            },
            AllowedServer {
                host: "api.anthropic.com".to_owned(),
                port: 8443,
            },
            AllowedServer {
                host: "crates.io".to_owned(),
                port: 443,
            },
        ]
    );
    assert_eq!(eff.rules.tool_dirs, vec![PathBuf::from("/opt/yard-tools")]);
    assert_eq!(
        eff.rules.own_addresses,
        vec![
            "198.51.100.20".parse::<IpAddr>().unwrap(),
            "203.0.113.10".parse::<IpAddr>().unwrap(),
        ]
    );

    // Same yard without duplicating the preset's server produces the exact same checksum.
    write_private_file(
        &yard_rules,
        r#"
allowed_servers = ["crates.io", "api.anthropic.com:8443"]
own_addresses = ["198.51.100.20"]
tool_dirs = ["/opt/yard-tools"]

[limits]
memory = "2GB"
"#,
    );
    let eff_without_dup = load_effective_rules(
        &paths,
        Some(&yard_rules),
        Some(&preset),
        &RunOverrides {
            runtime_limit_secs: Some(900),
            ..RunOverrides::default()
        },
    )
    .expect("effective rules without duplicate");
    assert_eq!(eff.rules, eff_without_dup.rules);
    assert_eq!(eff.checksum_sha256, eff_without_dup.checksum_sha256);

    // Explicit empty list in yard overrides global list to empty.
    write_private_file(&yard_rules, "allowed_servers = []\ntool_dirs = []\n");
    let locked_down =
        load_effective_rules(&paths, Some(&yard_rules), None, &RunOverrides::default())
            .expect("empty yard list overrides global");
    assert!(locked_down.rules.allowed_servers.is_empty());
    assert!(locked_down.rules.tool_dirs.is_empty());

    // `[shared]` in a per-yard rules file is refused (even when empty).
    for bad_yard in ["[shared]\nmemory = \"4GB\"\n", "[shared]\n"] {
        write_private_file(&yard_rules, bad_yard);
        let shared_err =
            load_effective_rules(&paths, Some(&yard_rules), None, &RunOverrides::default())
                .unwrap_err();
        assert_eq!(shared_err.kind, RefusalKind::InvalidRules);
    }
}

#[test]
fn allow_in_yard_inherits_global_list_when_yard_has_none_yet() {
    let yard = Yard::new();
    write_private_file(
        &yard.paths.config_file,
        "allowed_servers = [\"pypi.org\"]\n",
    );

    // Yard has no rules.toml yet: `allow --yard` seeds from global so pypi.org stays allowed.
    yard.allow("registry.npmjs.org").expect("allow in yard");

    let eff = yard.load().expect("load yard rules");
    assert_eq!(
        eff.rules.allowed_servers,
        vec![
            AllowedServer {
                host: "pypi.org".to_owned(),
                port: 443,
            },
            AllowedServer {
                host: "registry.npmjs.org".to_owned(),
                port: 443,
            },
        ]
    );

    // Now the yard owns its list: later global additions do not silently apply to this yard.
    allow_server(&yard.paths.config_file, "later-global.example.com").unwrap();
    let eff_after = yard.load().unwrap();
    assert_eq!(eff_after.rules.allowed_servers, eff.rules.allowed_servers);

    // If a yard explicitly set `allowed_servers = []`, `allow --yard` does NOT import global.
    write_private_file(&yard.rules, "allowed_servers = []\n");
    yard.allow("only-this.example.com").unwrap();
    let closed_eff = yard.load().unwrap();
    assert_eq!(
        closed_eff.rules.allowed_servers,
        vec![AllowedServer {
            host: "only-this.example.com".to_owned(),
            port: 443,
        }]
    );
}

#[test]
fn allow_preserves_comments_blank_lines_key_order_and_units() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let rules_file = tmp.path().join("custom/rules.toml");

    let before = "\
# Owner configuration — do not reformat

own_addresses = [\"203.0.113.10\"]

# Keep allowed servers in the middle
allowed_servers = [\"pypi.org\"] # Python registry

[limits]
# Generous memory and time
memory = \"3GB\"
cpus = 1.5
time_limit = \"12h\"
";
    write_private_file(&rules_file, before);

    allow_server(&rules_file, "registry.npmjs.org").expect("allow server");
    let after = fs::read_to_string(&rules_file).expect("read updated");

    let expected = "\
# Owner configuration — do not reformat

own_addresses = [\"203.0.113.10\"]

# Keep allowed servers in the middle
allowed_servers = [\"pypi.org\", \"registry.npmjs.org\"] # Python registry

[limits]
# Generous memory and time
memory = \"3GB\"
cpus = 1.5
time_limit = \"12h\"
";
    assert_eq!(
        after, expected,
        "allow must change only allowed_servers and preserve comments, blank lines, order, and units"
    );

    // Also when the file has no `allowed_servers` key yet, comments and `[limits]` stay intact.
    let no_list_file = tmp.path().join("nolist/rules.toml");
    let before_no_list = "# Header comment\n\n[limits]\nmemory = \"3GB\" # stay readable\n";
    write_private_file(&no_list_file, before_no_list);
    allow_server(&no_list_file, "example.com").expect("add first server");
    let after_no_list = fs::read_to_string(&no_list_file).expect("read updated");
    assert!(after_no_list.contains("# Header comment\n"));
    assert!(after_no_list.contains("memory = \"3GB\" # stay readable\n"));
    assert_eq!(
        parse_rules_toml(&after_no_list).unwrap().allowed_servers,
        vec![AllowedServer {
            host: "example.com".to_owned(),
            port: 443,
        }]
    );
}

/// Each case is a file before and after `allow new.org`. Everything that was there stays, byte
/// for byte, so each "after" is its "before" with one or two pieces inserted.
#[test]
fn allow_inserts_one_entry_and_keeps_every_other_byte() {
    let cases = [
        (
            "Windows line ends, a comment on the last entry, no comma there, no last line break",
            "allowed_servers = [\r\n  'one.org', # first\r\n  'two.org' # second\r\n]\r\nlimits={memory='3GB'}",
            "allowed_servers = [\r\n  'one.org', # first\r\n  'two.org', # second\r\n  \"new.org\",\r\n]\r\nlimits={memory='3GB'}",
        ),
        (
            "a comma in the comment is not the comma of the entry",
            "allowed_servers = [\n\t'two.org' # one, two\n\t# nothing, yet\n]\n",
            "allowed_servers = [\n\t'two.org', # one, two\n\t# nothing, yet\n\t\"new.org\",\n]\n",
        ),
        (
            "a comma after the last entry",
            "allowed_servers = [\n    'two.org', # second\n\n  ] # end\n",
            "allowed_servers = [\n    'two.org', # second\n\n    \"new.org\",\n  ] # end\n",
        ),
        (
            "the bracket behind the last entry",
            "allowed_servers = ['one.org', # first\n  'two.org' ]",
            "allowed_servers = ['one.org', # first\n  'two.org', \"new.org\" ]",
        ),
        (
            "one line with a comma at the end",
            "allowed_servers=['one.org',] # end",
            "allowed_servers=['one.org', \"new.org\"] # end",
        ),
        (
            "brackets and quotes in comments",
            "allowed_servers = [ # ] \"\n  'one.org', # ]\n]\n",
            "allowed_servers = [ # ] \"\n  'one.org', # ]\n  \"new.org\",\n]\n",
        ),
        (
            "an empty list",
            "allowed_servers = [ ]\n[limits]\ncpus = 1\n",
            "allowed_servers = [\"new.org\" ]\n[limits]\ncpus = 1\n",
        ),
        (
            "an empty list with a comment",
            "\"allowed_servers\" = [ # none\n]\n",
            "\"allowed_servers\" = [ # none\n  \"new.org\",\n]\n",
        ),
        (
            "no list yet",
            "# Mine\r\n[limits] # all yards\r\ncpus = 1",
            "allowed_servers = [\"new.org\"]\r\n# Mine\r\n[limits] # all yards\r\ncpus = 1",
        ),
        (
            "a byte order mark",
            "\u{feff}[limits]\ncpus = 1\n",
            "\u{feff}allowed_servers = [\"new.org\"]\n[limits]\ncpus = 1\n",
        ),
        (
            "a byte order mark and a list",
            "\u{feff}allowed_servers = ['one.org']\n",
            "\u{feff}allowed_servers = ['one.org', \"new.org\"]\n",
        ),
        ("an empty file", "", "allowed_servers = [\"new.org\"]\n"),
        (
            "the server is already there",
            "allowed_servers = [ 'NEW.org.:443' ,]",
            "allowed_servers = [ 'NEW.org.:443' ,]",
        ),
    ];
    let tmp = tempfile::tempdir().expect("tempdir");
    let rules_file = tmp.path().join("allow/rules.toml");
    for (what, before, after) in cases {
        write_private_file(&rules_file, before);
        allow_server(&rules_file, "new.org").unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(fs::read_to_string(&rules_file).unwrap(), after, "{what}");
    }
}

#[test]
fn leftover_fixed_temp_file_is_cleaned_up_under_lock() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("cleanup");
    let rules_file = dir.join("rules.toml");
    write_private_file(&rules_file, "allowed_servers = [\"initial.example.com\"]\n");

    let leftover_tmp = dir.join(".rules.toml.tmp");
    write_private_file(&leftover_tmp, "allowed_servers = [\"half-written");
    assert!(leftover_tmp.exists());

    allow_server(&rules_file, "next.example.com").expect("allow cleans leftover .tmp");
    assert!(
        !leftover_tmp.exists(),
        "leftover .rules.toml.tmp must be removed once lock is held"
    );
    let parsed = parse_rules_toml(&fs::read_to_string(&rules_file).unwrap()).unwrap();
    assert_eq!(
        parsed.allowed_servers,
        vec![
            AllowedServer {
                host: "initial.example.com".to_owned(),
                port: 443,
            },
            AllowedServer {
                host: "next.example.com".to_owned(),
                port: 443,
            },
        ]
    );
}

#[test]
fn checksum_is_canonical_and_sensitive_to_every_rule_change() {
    let a = parse_rules_toml(
        r#"
allowed_servers = ["B.Example.COM.", "a.example.com:443", "a.example.com"]
own_addresses = ["203.0.113.2", "203.0.113.1"]
tool_dirs = ["/opt/z", "/opt/a"]

[limits]
memory = "1GB"
"#,
    )
    .unwrap();

    let b = parse_rules_toml(
        r#"
# Different formatting, order of sets, and equivalent unit.
tool_dirs = ["/opt/z", "/opt/a"]
own_addresses = ["203.0.113.1", "203.0.113.2"]
allowed_servers = ["a.example.com", "b.example.com"]

[limits]
memory = "1024MB"
"#,
    )
    .unwrap();

    let sum_a = checksum_effective_rules(&a).unwrap();
    let sum_b = checksum_effective_rules(&b).unwrap();
    assert_eq!(sum_a, sum_b);
    let mut reversed = b.clone();
    reversed.tool_dirs.reverse();
    assert_ne!(sum_a, checksum_effective_rules(&reversed).unwrap());
    assert_eq!(sum_a.len(), 64);
    assert!(
        sum_a
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    );

    // Every field counts. The list names each one, so a new field does not compile here until
    // it has a change of its own.
    let Rules {
        allowed_servers: _,
        own_addresses: _,
        tool_dirs: _,
        limits:
            YardLimits {
                memory_bytes: _,
                guaranteed_memory_bytes: _,
                max_processes: _,
                cpu_quota_percent: _,
                runtime_limit_secs: _,
                tmpfs_size_bytes: _,
            },
        disk_reserve_bytes: _,
        shared_memory_limit_bytes: _,
        shared_cpu_quota_percent: _,
    } = &a;
    let changes: [fn(&mut Rules); 14] = [
        |r| r.limits.guaranteed_memory_bytes = Some(1),
        |r| r.allowed_servers[0].host.push('x'),
        |r| r.allowed_servers[0].port += 1,
        |r| r.allowed_servers.truncate(1),
        |r| r.own_addresses.truncate(1),
        |r| r.tool_dirs[0].push("x"),
        |r| r.limits.memory_bytes += 1,
        |r| r.limits.max_processes += 1,
        |r| r.limits.cpu_quota_percent += 1,
        |r| r.limits.runtime_limit_secs += 1,
        |r| r.limits.tmpfs_size_bytes += 1,
        |r| r.disk_reserve_bytes += 1,
        |r| r.shared_memory_limit_bytes = Some(1),
        |r| r.shared_cpu_quota_percent = Some(1),
    ];
    let mut sums = vec![sum_a];
    for change in changes {
        let mut changed = a.clone();
        change(&mut changed);
        sums.push(checksum_effective_rules(&changed).unwrap());
    }
    sums.sort();
    sums.dedup();
    assert_eq!(sums.len(), 15, "each change must give its own checksum");
}

#[test]
fn equal_paths_have_one_spelling_and_one_checksum() {
    let parse = |dirs: &str| parse_rules_toml(&format!("tool_dirs = [{dirs}]\n")).unwrap();
    let plain = parse("'/opt/a'");
    for same in [
        "'/opt/a', '/opt//a'",
        "'/opt//a', '/opt/a'",
        "'/opt/a/'",
        "'/opt/./a/.'",
        "'//opt/a'",
    ] {
        let rules = parse(same);
        assert_eq!(rules.tool_dirs.len(), 1, "{same}");
        assert_eq!(rules.tool_dirs[0].as_os_str(), "/opt/a", "{same}");
        assert_eq!(
            checksum_effective_rules(&rules).unwrap(),
            checksum_effective_rules(&plain).unwrap(),
            "{same}"
        );
    }
    // Rules that were put together by hand get the same checksum as well.
    let mut by_hand = plain.clone();
    by_hand.tool_dirs = vec![PathBuf::from("/opt//a/"), PathBuf::from("/opt/a")];
    assert_eq!(
        checksum_effective_rules(&by_hand).unwrap(),
        checksum_effective_rules(&plain).unwrap()
    );
}

#[test]
fn a_named_yard_must_exist_and_be_safe_before_the_rules_for_all_yards_count() {
    let granted = |eff: EffectiveRules| eff.rules.allowed_servers[0].host.clone();
    let new = || {
        let yard = Yard::new();
        write_private_file(
            &yard.paths.config_file,
            "allowed_servers = [\"global.test\"]\n",
        );
        yard
    };

    // Control: an existing yard without a file of its own has the rules for all yards, also
    // when the folder above Sandyard's own folders is a link.
    let yard = new();
    assert!(!yard.rules.exists());
    assert_eq!(granted(yard.load().unwrap()), "global.test");
    let share = yard.tmp.path().join("share");
    fs::rename(&share, yard.tmp.path().join("other-disk")).unwrap();
    symlink("other-disk", &share).unwrap();
    yard.allow("yard.test").expect("a link above is fine");
    let project = identify_project(&yard.project).unwrap();
    let found = find_existing_yard(&yard.paths, &project, None, Some(&yard.id)).unwrap();
    chmod(yard.tmp.path(), 0o777);
    let lookup = find_existing_yard(&yard.paths, &project, None, Some(&yard.id));
    assert_unsafe("folder with the link", lookup, "others can write");
    chmod(yard.tmp.path(), 0o700);
    let file = Some(found.yard_rules_file.as_path());
    let eff = load_effective_rules(&yard.paths, file, None, &RunOverrides::default()).unwrap();
    assert_eq!(eff.rules.allowed_servers.len(), 2);

    type Break = fn(&Yard);
    let cases: [(&str, &str, Break); 18] = [
        ("missing yard", MISSING, |y| {
            fs::remove_dir_all(&y.dir).unwrap();
        }),
        ("missing folder of all yards", MISSING, |y| {
            fs::remove_dir_all(&y.paths.yards_dir).unwrap();
        }),
        ("broken link above the yard", A_LINK, |y| {
            fs::remove_dir_all(&y.paths.yards_dir).unwrap();
            symlink("nowhere", &y.paths.yards_dir).unwrap();
        }),
        ("working link above the yard", A_LINK, |y| {
            fs::rename(&y.paths.yards_dir, y.tmp.path().join("real")).unwrap();
            symlink(y.tmp.path().join("real"), &y.paths.yards_dir).unwrap();
        }),
        ("the yard is a link", A_LINK, |y| {
            fs::rename(&y.dir, y.tmp.path().join("real")).unwrap();
            symlink(y.tmp.path().join("real"), &y.dir).unwrap();
        }),
        ("no access above the yard", NO_ACCESS, |y| {
            chmod(&y.paths.yards_dir, 0o000);
        }),
        ("yard without access", "0700", |y| chmod(&y.dir, 0o000)),
        ("yard open for others", "0700", |y| chmod(&y.dir, 0o755)),
        ("rules with mode 644", "0600", |y| {
            write_private_file(&y.rules, "");
            chmod(&y.rules, 0o644);
        }),
        ("rules with mode 400", "0600", |y| {
            write_private_file(&y.rules, "");
            chmod(&y.rules, 0o400);
        }),
        ("rules with mode 700", "0600", |y| {
            write_private_file(&y.rules, "");
            chmod(&y.rules, 0o700);
        }),
        ("rules with mode 4600", "0600", |y| {
            write_private_file(&y.rules, "");
            chmod(&y.rules, 0o4600);
        }),
        (
            "others can exchange a folder above",
            "others can write",
            |y| {
                chmod(&y.tmp.path().join("share"), 0o777);
            },
        ),
        ("rules with a second name", "0600", |y| {
            write_private_file(&y.rules, "");
            fs::hard_link(&y.rules, y.tmp.path().join("second")).unwrap();
        }),
        (
            "others can write to Sandyard's folder",
            "others can write",
            |y| {
                chmod(&y.tmp.path().join("share/sandyard"), 0o777);
            },
        ),
        ("rules are a working link", A_LINK, |y| {
            write_private_file(&y.tmp.path().join("real/rules.toml"), "");
            symlink(y.tmp.path().join("real/rules.toml"), &y.rules).unwrap();
        }),
        ("rules are a broken link", A_LINK, |y| {
            symlink("nowhere", &y.rules).unwrap();
        }),
        ("rules are a folder", "regular file", |y| {
            fs::create_dir(&y.rules).unwrap();
        }),
    ];
    for (what, reason, break_it) in cases {
        let yard = new();
        yard.load()
            .unwrap_or_else(|e| panic!("{what}, before: {e}"));
        break_it(&yard);
        assert_unsafe(what, yard.load(), reason);
        let allowed = yard.allow("yard.test");
        // A yard that is not there is no unsafe one.
        let kind = match reason {
            MISSING => RefusalKind::InvalidCommand,
            _ => RefusalKind::UnsafeFolder,
        };
        assert_eq!(allowed.expect_err(what).kind, kind, "{what}");
        let moved = yard.tmp.path().join("real");
        for file in [moved.join("rules.toml"), moved.join("claude-1/rules.toml")] {
            assert_eq!(fs::read_to_string(file).unwrap_or_default(), "", "{what}");
        }
        // So that the throwaway folder can be deleted.
        if fs::symlink_metadata(&yard.paths.yards_dir).is_ok_and(|m| m.is_dir()) {
            chmod(&yard.paths.yards_dir, 0o700);
            if fs::symlink_metadata(&yard.dir).is_ok_and(|m| m.is_dir()) {
                chmod(&yard.dir, 0o700);
            }
        }
    }
}

#[test]
fn allow_writes_only_into_the_yard_that_it_checked() {
    let yard = Yard::new();
    let edit = |f: &dyn Fn(&fs::File)| {
        let project = identify_project(&yard.project).unwrap();
        edit_existing_yard(&yard.paths, &project, Some(&yard.id), |dir, _| {
            f(dir);
            Ok(())
        })
    };

    // During the edit nobody else gets the lock that publication and deletion need. The
    // folder stays the checked one, even if its name is exchanged without this lock.
    let aside = yard.tmp.path().join("aside");
    edit(&|dir| {
        let lock = fs::File::open(&yard.paths.yards_dir).unwrap();
        assert!(matches!(lock.try_lock(), Err(TryLockError::WouldBlock)));
        fs::rename(&yard.dir, &aside).unwrap();
        let opened = format!("/proc/self/fd/{}/identity", dir.as_raw_fd());
        assert!(Path::new(&opened).exists());
        fs::rename(&aside, &yard.dir).unwrap();
    })
    .unwrap();

    // `allow` waits while somebody exchanges the yard for one of another project. Then it
    // looks again, refuses, and writes nothing into either of them.
    let other = Yard::new();
    let lock = fs::File::open(&yard.paths.yards_dir).unwrap();
    lock.lock().unwrap();
    thread::scope(|scope| {
        let waiting = scope.spawn(|| yard.allow("late.test"));
        thread::sleep(Duration::from_millis(300));
        assert!(!waiting.is_finished(), "allow must wait for the lock");
        fs::rename(&yard.dir, &aside).unwrap();
        fs::rename(&other.dir, &yard.dir).unwrap();
        lock.unlock().unwrap();
        assert_unsafe("exchanged", waiting.join().unwrap(), "another project");
    });
    assert!(!yard.rules.exists());
    assert!(!aside.join("rules.toml").exists());

    // Control: with its own yard back, the same command works.
    fs::rename(&yard.dir, &other.dir).unwrap();
    fs::rename(&aside, &yard.dir).unwrap();
    yard.allow("late.test").unwrap();
    assert!(yard.rules.exists() && !other.rules.exists());
}

#[test]
fn rules_for_all_yards_may_be_readable_and_behind_a_folder_link() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = SandyardPaths::with_base(tmp.path());
    let load = || load_effective_rules(&paths, None, None, &RunOverrides::default());

    // A missing file or folder means "no rules". Reading creates nothing.
    assert!(load().unwrap().rules.allowed_servers.is_empty());
    assert!(!tmp.path().join("config").exists());

    // Dotfiles: the folder is a link, and the file is readable for others.
    let dotfiles = tmp.path().join("dotfiles/sandyard");
    write_private_file(&dotfiles.join("config.toml"), "allowed_servers = []\n");
    chmod(&dotfiles, 0o755);
    chmod(&dotfiles.join("config.toml"), 0o644);
    fs::create_dir(tmp.path().join("config")).unwrap();
    symlink(&dotfiles, tmp.path().join("config/sandyard")).unwrap();
    allow_server(&paths.config_file, "one.test").unwrap();
    assert_eq!(load().unwrap().rules.allowed_servers.len(), 1);
    assert!(tmp.path().join("config/sandyard").is_symlink());

    // The private group of the owner may write to the folder and the file, as is usual on
    // Ubuntu. Every other group is refused. An account can give its files to its own groups.
    let file = dotfiles.join("config.toml");
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find_map(|l| l.strip_prefix("Groups:"));
    let mut groups: Vec<u32> = line
        .unwrap()
        .split_whitespace()
        .flat_map(str::parse)
        .collect();
    let m = fs::metadata(&dotfiles).unwrap();
    groups.push(m.gid());
    for kind in ["private", "foreign"] {
        let Some(group) = groups
            .iter()
            .find(|g| (**g == m.uid()) == (kind == "private"))
        else {
            eprintln!("SKIPPED here: this account has no {kind} group");
            continue;
        };
        for (path, mode, usual) in [
            (&dotfiles, 0o775, 0o755),
            (&file, 0o664, 0o600),
            (&file, 0o620, 0o600),
        ] {
            chown(path, None, Some(*group)).unwrap();
            chmod(path, mode);
            let what = format!("{kind} group {group}, mode {mode:o}");
            if kind == "private" {
                load().expect(&what);
                allow_server(&paths.config_file, "one.test").expect(&what);
            } else {
                assert_unsafe(&what, load(), "others can write");
                let allowed = allow_server(&paths.config_file, "other.test");
                assert_unsafe(&what, allowed, "others can write");
            }
            chmod(path, usual);
        }
    }
    chmod(&dotfiles, 0o755);
    let names: Vec<_> = fs::read_dir(&dotfiles).unwrap().collect();
    assert_eq!(names.len(), 1, "only the rules are left there: {names:?}");
    assert_eq!(
        fs::metadata(&paths.config_file).unwrap().mode() & 0o777,
        0o600
    );

    // A link further up also works, and the missing folder behind it is made private.
    fs::create_dir(tmp.path().join("home")).unwrap();
    symlink("home", tmp.path().join("linked")).unwrap();
    allow_server(&tmp.path().join("linked/sandyard/config.toml"), "two.test").unwrap();
    let made = fs::metadata(tmp.path().join("home/sandyard")).unwrap();
    assert_eq!(made.mode() & 0o7777, 0o700);
}

/// The umask belongs to the whole process, so this test runs its steps in a child of its own.
#[test]
fn a_strange_umask_does_not_change_the_modes_of_new_files_and_folders() {
    const NAME: &str = "a_strange_umask_does_not_change_the_modes_of_new_files_and_folders";
    if std::env::var_os("SANDYARD_TEST_UMASK").is_none() {
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture"])
            .env("SANDYARD_TEST_UMASK", "yes")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        let errors = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{text}{errors}");
        assert!(text.contains("1 passed"), "{text}{errors}");
        return;
    }
    let mode = |path: &Path| fs::metadata(path).unwrap().mode() & 0o7777;
    for umask in [0o277, 0o777] {
        let yard = Yard::new();
        let control = yard.tmp.path().join("control");
        let mut private = OpenOptions::new();
        private.write(true).create_new(true).mode(0o600);

        // SAFETY: umask has no preconditions, and no other test runs in this process.
        let usual = unsafe { libc::umask(umask) };
        let made = private.open(&control);
        let in_yard = yard.allow("yard.test");
        let for_all = allow_server(&yard.paths.config_file, "global.test");
        // SAFETY: as above.
        unsafe { libc::umask(usual) };

        made.unwrap();
        assert_ne!(mode(&control), 0o600, "the umask must have an effect");
        in_yard.unwrap();
        for_all.unwrap();
        assert_eq!(mode(&yard.rules), 0o600);
        assert_eq!(mode(&yard.paths.config_file), 0o600);
        let folder = yard.paths.config_file.parent().unwrap();
        assert_eq!(mode(folder), 0o700);
        assert_eq!(mode(folder.parent().unwrap()), 0o700);
        assert_eq!(yard.load().unwrap().rules.allowed_servers.len(), 1);
    }
}

#[test]
fn unsafe_rules_for_all_yards_are_refused() {
    type Break = fn(&Path, &Path);
    let cases: [(&str, &str, Break); 13] = [
        ("the file is a working link", A_LINK, |dir, file| {
            fs::rename(file, dir.join("real.toml")).unwrap();
            symlink("real.toml", file).unwrap();
        }),
        ("the file is a broken link", A_LINK, |_, file| {
            fs::remove_file(file).unwrap();
            symlink("nowhere", file).unwrap();
        }),
        ("the folder is a broken link", MISSING, |dir, _| {
            fs::remove_dir_all(dir).unwrap();
            symlink("nowhere", dir).unwrap();
        }),
        ("a broken link above the folder", MISSING, |dir, _| {
            let above = dir.parent().unwrap();
            fs::remove_dir_all(above).unwrap();
            symlink("nowhere", above).unwrap();
        }),
        (
            "a file in the place of the folder",
            "(os error 20)",
            |dir, _| {
                fs::remove_dir_all(dir).unwrap();
                fs::write(dir, "").unwrap();
            },
        ),
        ("a folder without access", NO_ACCESS, |dir, _| {
            chmod(dir.parent().unwrap(), 0o000);
        }),
        (
            "a folder that others can write",
            "others can write",
            |dir, _| {
                chmod(dir, 0o777);
            },
        ),
        (
            "others can exchange a folder above",
            "others can write",
            |dir, _| {
                chmod(dir.parent().unwrap(), 0o777);
            },
        ),
        (
            "a link leads through a folder of others",
            "others can write",
            |dir, _| {
                let open = dir.join("../../open");
                fs::create_dir(&open).unwrap();
                fs::rename(dir, open.join("private")).unwrap();
                symlink("../open/private", dir).unwrap();
                chmod(&open, 0o777);
            },
        ),
        ("mode 602", "others can write", |_, f| chmod(f, 0o602)),
        ("mode 666", "others can write", |_, f| chmod(f, 0o666)),
        (
            "a folder in the place of the file",
            "regular file",
            |_, file| {
                fs::remove_file(file).unwrap();
                fs::create_dir(file).unwrap();
            },
        ),
        ("a pipe, which must not block", "regular file", |_, file| {
            fs::remove_file(file).unwrap();
            let name = CString::new(file.as_os_str().as_bytes()).unwrap();
            // SAFETY: `name` is a valid NUL-terminated path inside our throwaway folder.
            assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        }),
    ];
    for (what, reason, break_it) in cases {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = SandyardPaths::with_base(tmp.path());
        let file = &paths.config_file;
        let load = || load_effective_rules(&paths, None, None, &RunOverrides::default());
        write_private_file(file, "allowed_servers = [\"example.com\"]\n");
        load().unwrap_or_else(|e| panic!("{what}, before: {e}"));
        allow_server(file, "second.example.com").unwrap_or_else(|e| panic!("{what}, before: {e}"));

        break_it(file.parent().unwrap(), file);
        assert_unsafe(what, load(), reason);
        assert_unsafe(what, allow_server(file, "other.example.com"), reason);
        assert!(!tmp.path().join("nowhere").exists(), "{what}");
        assert!(!tmp.path().join("config/nowhere").exists(), "{what}");
        if tmp.path().join("config").is_dir() {
            chmod(&tmp.path().join("config"), 0o700);
        }
    }

    // A file or folder of somebody else. The folder `/usr` belongs to the administrator.
    let usr = Path::new("/usr/config.toml");
    assert_unsafe(
        "owner",
        allow_server(usr, "example.com"),
        "unexpected owner",
    );
}

#[test]
fn allow_applies_from_next_start_only_and_preserves_other_settings() {
    let yard = Yard::new();
    write_private_file(
        &yard.paths.config_file,
        "[limits]\nmemory = \"4GB\"\nmax_processes = 512\n",
    );
    write_private_file(
        &yard.rules,
        "own_addresses = [\"203.0.113.5\"]\n\n[limits]\ncpus = 1.2\n",
    );

    let run1 = yard.load().expect("run 1 rules");
    assert!(run1.rules.allowed_servers.is_empty());
    assert_eq!(run1.rules.limits.memory_bytes, 4 * 1024 * 1024 * 1024);
    assert_eq!(run1.rules.limits.max_processes, 512);
    assert_eq!(run1.rules.limits.cpu_quota_percent, 120);

    let added = yard
        .allow("Registry.NPMJS.org.")
        .expect("allow during run 1");
    assert_eq!(
        added,
        AllowedServer {
            host: "registry.npmjs.org".to_owned(),
            port: 443,
        }
    );

    // Run 1 snapshot is unchanged; run 2 sees the new server and keeps inherited global limits.
    assert!(run1.rules.allowed_servers.is_empty());
    assert_eq!(fs::metadata(&yard.rules).unwrap().mode() & 0o777, 0o600);

    let run2 = yard.load().expect("run 2 rules");
    assert_eq!(run2.rules.allowed_servers, vec![added]);
    assert_eq!(run2.rules.limits.memory_bytes, 4 * 1024 * 1024 * 1024);
    assert_eq!(run2.rules.limits.max_processes, 512);
    assert_eq!(run2.rules.limits.cpu_quota_percent, 120);
    assert_eq!(
        run2.rules.own_addresses,
        vec!["203.0.113.5".parse::<IpAddr>().unwrap()]
    );
    assert_ne!(run1.checksum_sha256, run2.checksum_sha256);
}

#[test]
fn concurrent_allow_commands_never_lose_updates() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let rules_file = tmp.path().join("config/sandyard/config.toml");
    let count = 12usize;
    let barrier = Arc::new(Barrier::new(count));

    let handles: Vec<_> = (0..count)
        .map(|i| {
            let file = rules_file.clone();
            let b = Arc::clone(&barrier);
            thread::spawn(move || {
                let target = format!("svc-{i:02}.example.com");
                b.wait();
                allow_server(&file, &target).expect("concurrent allow_server must succeed");
            })
        })
        .collect();
    for h in handles {
        h.join().expect("worker thread must not panic");
    }

    let content = fs::read_to_string(&rules_file).expect("read combined rules");
    let parsed = parse_rules_toml(&content).expect("combined rules must be valid TOML");
    assert_eq!(parsed.allowed_servers.len(), count);
    for i in 0..count {
        let expected = AllowedServer {
            host: format!("svc-{i:02}.example.com"),
            port: 443,
        };
        assert!(parsed.allowed_servers.contains(&expected));
    }
}

#[test]
fn concurrent_allow_cli_processes_never_lose_updates() {
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        eprintln!(
            "SKIPPED concurrent_allow_cli_processes_never_lose_updates: \
             multi-process CLI tests run only when GITHUB_ACTIONS is set."
        );
        return;
    }

    let bin = env!("CARGO_BIN_EXE_sandyard");
    let proc_tmp = tempfile::tempdir().expect("proc tempdir");
    let xdg_config = proc_tmp.path().join("cfg");
    let mut children = Vec::new();
    for name in [
        "proc-a.example.com",
        "proc-b.example.com",
        "proc-c.example.com",
    ] {
        let child = Command::new(bin)
            .args(["allow", "--global", name])
            .env("HOME", proc_tmp.path())
            .env("XDG_CONFIG_HOME", &xdg_config)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sandyard allow");
        children.push((name, child));
    }
    for (name, child) in children {
        let out = child.wait_with_output().expect("wait child");
        assert!(
            out.status.success(),
            "sandyard allow --global {name} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let cfg_path = xdg_config.join("sandyard/config.toml");
    let cfg_parsed =
        parse_rules_toml(&fs::read_to_string(&cfg_path).unwrap()).expect("valid config.toml");
    assert_eq!(cfg_parsed.allowed_servers.len(), 3);
    for name in [
        "proc-a.example.com",
        "proc-b.example.com",
        "proc-c.example.com",
    ] {
        assert!(cfg_parsed.allowed_servers.contains(&AllowedServer {
            host: name.to_owned(),
            port: 443,
        }));
    }
    assert_eq!(fs::metadata(&cfg_path).unwrap().mode() & 0o777, 0o600);
    assert_eq!(
        fs::metadata(cfg_path.parent().unwrap()).unwrap().mode() & 0o777,
        0o700
    );
}

#[test]
fn cli_allow_validates_flags_and_refuses_bad_targets() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = SandyardPaths::with_base(tmp.path());

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run_with_args(
        ["sandyard", "allow", "--global", "registry.npmjs.org"],
        &paths,
        &mut stdout,
        &mut stderr,
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
    let eff = load_effective_rules(&paths, None, None, &RunOverrides::default()).unwrap();
    assert_eq!(
        eff.rules.allowed_servers,
        vec![AllowedServer {
            host: "registry.npmjs.org".to_owned(),
            port: 443,
        }]
    );

    stderr.clear();
    let code = run_with_args(
        ["sandyard", "allow", "--global", "example.com:80"],
        &paths,
        &mut stdout,
        &mut stderr,
    );
    assert_eq!(code, 1);
    let err_text = String::from_utf8(stderr.clone()).unwrap();
    assert!(err_text.starts_with("sandyard: refused: invalid-rules\n"));
    assert!(err_text.contains("80"));

    stderr.clear();
    let code = run_with_args(
        [
            "sandyard",
            "allow",
            "--global",
            "--yard",
            "y1",
            "example.com",
        ],
        &paths,
        &mut stdout,
        &mut stderr,
    );
    assert_eq!(code, 1);
    assert!(
        String::from_utf8(stderr.clone())
            .unwrap()
            .starts_with("sandyard: refused: invalid-command\n")
    );

    let yard = Yard::new();
    stderr.clear();
    let code = run_with_args(
        [
            "sandyard",
            "allow",
            "--project",
            yard.project.to_str().unwrap(),
            "--yard",
            "missing",
            "example.com",
        ],
        &yard.paths,
        &mut stdout,
        &mut stderr,
    );
    assert_eq!(code, 1);
    let err_text = String::from_utf8(stderr).unwrap();
    assert!(err_text.contains("There is no yard"), "{err_text}");
    assert!(
        !yard
            .paths
            .yard_dir(&YardId::new("missing").unwrap())
            .exists()
    );
}

#[test]
fn invalid_own_addresses_tool_dirs_preset_and_corrupt_existing_file_are_refused() {
    for bad_ip in [
        "example.com",
        "10.0.0.0/8",
        "0x7f.1",
        "127.0.0.1:443",
        " 127.0.0.1",
    ] {
        let doc = format!("own_addresses = [\"{bad_ip}\"]\n");
        assert_eq!(
            parse_rules_toml(&doc).unwrap_err().kind,
            RefusalKind::InvalidRules
        );
    }

    for bad_dir in ["", "relative/bin", "/opt/../etc", "/opt/bad\\npath"] {
        let doc = format!("tool_dirs = [\"{bad_dir}\"]\n");
        assert_eq!(
            parse_rules_toml(&doc).unwrap_err().kind,
            RefusalKind::InvalidRules
        );
    }

    for bad_type in [
        "[limits]\nmemory = 256.5\n",
        "[limits]\nmax_processes = 64.0\n",
        "[limits]\nmax_processes = \"64\"\n",
        "[limits]\ncpus = true\n",
        "[limits]\ncpus = \"1.5\"\n",
        "[limits]\ntime_limit = 30.5\n",
    ] {
        assert_eq!(
            parse_rules_toml(bad_type).unwrap_err().kind,
            RefusalKind::InvalidRules
        );
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = SandyardPaths::with_base(tmp.path());
    let bad_preset = sample_preset(&[("api.anthropic.com", 80)]);
    assert_eq!(
        load_effective_rules(&paths, None, Some(&bad_preset), &RunOverrides::default())
            .unwrap_err()
            .kind,
        RefusalKind::InvalidRules
    );

    let broken_file = tmp.path().join("broken/rules.toml");
    let broken_text = "unknown_key = 123\n";
    write_private_file(&broken_file, broken_text);
    assert_eq!(
        allow_server(&broken_file, "example.com").unwrap_err().kind,
        RefusalKind::InvalidRules
    );
    assert_eq!(fs::read_to_string(&broken_file).unwrap(), broken_text);

    let clean_dir = tmp.path().join("dedup");
    let clean_file = clean_dir.join("rules.toml");
    allow_server(&clean_file, "API.Example.COM.").unwrap();
    allow_server(&clean_file, "api.example.com:443").unwrap();
    allow_server(&clean_file, "api.example.com").unwrap();
    let parsed = parse_rules_toml(&fs::read_to_string(&clean_file).unwrap()).unwrap();
    assert_eq!(
        parsed.allowed_servers,
        vec![AllowedServer {
            host: "api.example.com".to_owned(),
            port: 443,
        }]
    );
    assert!(!clean_dir.join(".rules.toml.tmp").exists());
}

/// An earlier version took 0.01. A file that still has such a number says at the start what to change.
#[test]
fn a_file_with_too_few_processors_names_the_smallest_number() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = SandyardPaths::with_base(tmp.path());
    let load = || load_effective_rules(&paths, None, None, &RunOverrides::default());
    for table in ["limits", "shared"] {
        write_private_file(&paths.config_file, &format!("[{table}]\ncpus = 0.05\n"));
        let refusal = load().unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::InvalidRules);
        assert_eq!(
            refusal.message,
            format!(
                "\"{table}.cpus\": The smallest number of processors is 0.1, and 0.05 is less."
            )
        );
        let hint = format!(
            "Set cpus to at least 0.1 in config.toml. Correct {}, then run the command again.",
            paths.config_file.display()
        );
        assert_eq!(refusal.hint.as_deref(), Some(&*hint));
        // The control: with the number that the message names, the same file is good.
        write_private_file(&paths.config_file, &format!("[{table}]\ncpus = 0.1\n"));
        load().unwrap();
    }
}

#[test]
fn a_broken_rules_file_asks_to_correct_the_path_as_typed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = SandyardPaths::with_base(tmp.path());
    write_private_file(&paths.config_file, "unknown_key = 123\n");
    let loaded = load_effective_rules(&paths, None, None, &RunOverrides::default()).unwrap_err();
    assert_eq!(loaded.kind, RefusalKind::InvalidRules);
    assert_eq!(
        loaded.hint.as_deref(),
        Some(
            format!(
                "Correct {}, then run the command again.",
                paths.config_file.display()
            )
            .as_str()
        )
    );

    let broken_file = tmp.path().join("broken/rules.toml");
    write_private_file(&broken_file, "unknown_key = 123\n");
    let allowed = allow_server(&broken_file, "example.com").unwrap_err();
    assert_eq!(allowed.kind, RefusalKind::InvalidRules);
    assert_eq!(
        allowed.hint.as_deref(),
        Some(
            format!(
                "Correct {}, then run the command again.",
                broken_file.display()
            )
            .as_str()
        )
    );
}

fn make_fake_git_repo(dir: &Path) {
    fs::create_dir_all(dir.join(".git/objects")).unwrap();
    fs::create_dir_all(dir.join(".git/refs")).unwrap();
    fs::write(dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
}

fn make_yard(
    paths: &SandyardPaths,
    project: &Path,
    name: &str,
    preset: Option<PresetKind>,
) -> YardLayout {
    let identity = identify_project(project).expect("identify project");
    let yard_id = YardId::new(name).expect("valid yard name");
    let (staged, lock) =
        acquire_yard(paths, &identity, preset, Some(&yard_id)).expect("acquire yard");
    let layout = finalize_staging_yard(&staged).expect("finalize yard");
    drop(lock);
    wait_until_lock_free(&layout.yard_dir.join(".lock"));
    layout
}

fn make_cli_command(base: &Path, cwd: &Path, args: &[&str]) -> Command {
    for sub in ["config", "share", "state", "runtime"] {
        let dir = base.join(sub);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sandyard"));
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", base)
        .env("XDG_CONFIG_HOME", base.join("config"))
        .env("XDG_DATA_HOME", base.join("share"))
        .env("XDG_STATE_HOME", base.join("state"))
        .env("XDG_RUNTIME_DIR", base.join("runtime"))
        .current_dir(cwd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn run_sandyard_cli(base: &Path, cwd: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let out = make_cli_command(base, cwd, args)
        .output()
        .expect("run sandyard cli");
    (
        out.status.code(),
        String::from_utf8(out.stdout).expect("utf8 stdout"),
        String::from_utf8(out.stderr).expect("utf8 stderr"),
    )
}

fn srv(host: &str) -> AllowedServer {
    AllowedServer {
        host: host.to_owned(),
        port: 443,
    }
}

fn approve_settings(paths: &SandyardPaths, project: &Path, text: &str) {
    fs::write(project.join(".sandyard.toml"), text).unwrap();
    let (mut yes, mut out) = (Cursor::new(b"yes\n"), Vec::new());
    let code = run_approve_with(
        paths,
        Some(project),
        Approval::File,
        true,
        &mut yes,
        &mut out,
    );
    assert_eq!(code.unwrap(), 0, "{}", String::from_utf8_lossy(&out));
}

#[test]
fn allow_answers_for_the_selected_worktree_with_several_yards() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let paths = SandyardPaths::with_base(tmp.path());
    let main = tmp.path().join("main");
    let linked = tmp.path().join("linked");
    make_fake_git_repo(&main);
    let admin = main.join(".git/worktrees/linked");
    fs::create_dir_all(&admin).unwrap();
    fs::create_dir(&linked).unwrap();
    fs::write(admin.join("HEAD"), "ref: refs/heads/linked\n").unwrap();
    fs::write(admin.join("gitdir"), "../../../../linked/.git\n").unwrap();
    fs::write(admin.join("commondir"), "../..\n").unwrap();
    fs::write(
        linked.join(".git"),
        "gitdir: ../main/.git/worktrees/linked\n",
    )
    .unwrap();
    write_private_file(&paths.config_file, "allowed_servers = [\"kept.example\"]\n");
    approve_settings(&paths, &main, "allowed_servers = [\"main.example\"]\n");
    approve_settings(&paths, &linked, "allowed_servers = [\"shop.example\"]\n");
    let yards = ["one", "two"].map(|name| make_yard(&paths, &linked, name, None));
    for (cwd, other, host) in [
        (&main, &linked, "main.example"),
        (&linked, &main, "shop.example"),
    ] {
        let (code, _, err) = run_sandyard_cli(tmp.path(), cwd, &["deny", host]);
        assert_eq!(code, Some(0), "{err}");
        let (code, out, err) = run_sandyard_cli(tmp.path(), cwd, &["allow", host]);
        assert_eq!(code, Some(0), "{err}");
        for yard in &yards {
            let opens = |dir: &Path| {
                start_of(&paths, yard, dir)
                    .unwrap()
                    .rules
                    .allowed_servers
                    .contains(&srv(host))
            };
            assert!(opens(cwd) && !opens(other), "{host}");
        }
        assert_eq!(out, format!("Allowed from the next start: {host}:443\n"));
    }
}

/// What a start of this yard would reach, with the approved settings of its project.
fn start_of(
    paths: &SandyardPaths,
    layout: &YardLayout,
    project: &Path,
) -> SandyardResult<sandyard::types::EffectiveRules> {
    let identity = identify_project(project).unwrap();
    let approved = project_settings::capture(paths, &identity)?;
    let settings = ProjectRules {
        servers: approved
            .as_ref()
            .map(|approved| approved.settings.allowed_servers.clone())
            .unwrap_or_default(),
        ..ProjectRules::default()
    };
    load_rules_of_a_start(
        paths,
        Some(&layout.yard_rules_file),
        None,
        &settings,
        &RunOverrides::default(),
        &identity,
        &[],
    )
    .map(|(rules, _)| rules)
}

#[test]
fn common_server_resolver_subtracts_exclusions_last_and_reports_excluded_notice() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let paths = SandyardPaths::with_base(tmp.path());
    let proj_a = tmp.path().join("proj-a");
    let proj_b = tmp.path().join("proj-b");
    make_fake_git_repo(&proj_a);
    make_fake_git_repo(&proj_b);

    write_private_file(
        &paths.config_file,
        r#"allowed_servers = ["global-cut.example", "project-cut.example", "yard-cut.example", "kept.example"]
"#,
    );

    let a1 = make_yard(&paths, &proj_a, "a1", None);
    let a2 = make_yard(&paths, &proj_a, "a2", None);
    let b1 = make_yard(&paths, &proj_b, "b1", None);
    let id_a = identify_project(&proj_a).unwrap().project_id;
    let id_b = identify_project(&proj_b).unwrap().project_id;

    let project_servers = vec![srv("proj-setting.example"), srv("project-cut.example")];

    // Positive control before any exclusions: all five servers resolve cleanly in `a1` and `b1`.
    let before = resolve_servers(&ServerResolutionInput {
        paths: &paths,
        project_id: Some(&id_a),
        yard_id: Some(&a1.yard_id),
        yard_rules_file: Some(&a1.yard_rules_file),
        project_servers: &project_servers,
        preset: None,
        mode: ServerResolveMode::Launch {
            active_key_servers: &[],
        },
    })
    .unwrap();
    assert_eq!(
        before.allowed_servers,
        vec![
            srv("global-cut.example"),
            srv("kept.example"),
            srv("proj-setting.example"),
            srv("project-cut.example"),
            srv("yard-cut.example"),
        ]
    );
    assert!(before.excluded.is_empty());
    assert_eq!(before.excluded_notice_line(), None);

    // Apply exclusions at all three scopes.
    run_deny_command(&paths, "global-cut.example", true, None, None).unwrap();
    run_deny_command(&paths, "project-cut.example", false, Some(&proj_a), None).unwrap();
    run_deny_command(&paths, "proj-setting.example", false, Some(&proj_a), None).unwrap();
    run_deny_command(
        &paths,
        "yard-cut.example",
        false,
        Some(&proj_a),
        Some(&a1.yard_id),
    )
    .unwrap();

    // Even if `project_servers` or a freshly rewritten `rules.toml` still names the excluded
    // servers, `resolve_servers` subtracts exclusions last.
    write_private_file(
        &a1.yard_rules_file,
        r#"allowed_servers = ["global-cut.example", "project-cut.example", "yard-cut.example", "kept.example"]
"#,
    );
    let resolved_a1 = resolve_servers(&ServerResolutionInput {
        paths: &paths,
        project_id: Some(&id_a),
        yard_id: Some(&a1.yard_id),
        yard_rules_file: Some(&a1.yard_rules_file),
        project_servers: &project_servers,
        preset: None,
        mode: ServerResolveMode::Launch {
            active_key_servers: &[],
        },
    })
    .unwrap();
    assert_eq!(resolved_a1.allowed_servers, vec![srv("kept.example")]);
    assert_eq!(
        resolved_a1.excluded,
        vec![
            ExcludedServer {
                server: srv("global-cut.example"),
                scopes: vec![DenialScope::Global],
            },
            ExcludedServer {
                server: srv("proj-setting.example"),
                scopes: vec![DenialScope::Project],
            },
            ExcludedServer {
                server: srv("project-cut.example"),
                scopes: vec![DenialScope::Project],
            },
            ExcludedServer {
                server: srv("yard-cut.example"),
                scopes: vec![DenialScope::Yard],
            },
        ]
    );
    assert_eq!(
        resolved_a1.excluded_notice_line().as_deref(),
        Some(
            "Excluded by owner denial: global-cut.example:443 (global), proj-setting.example:443 (project), project-cut.example:443 (project), yard-cut.example:443 (yard)."
        )
    );

    // Sibling yard `a2` and a brand-new yard `a3` created AFTER `deny` inherit project + global
    // exclusions, while keeping `yard-cut.example` (which was excluded only in `a1`).
    let a3 = make_yard(&paths, &proj_a, "a3", None);
    for layout in [&a2, &a3] {
        let eff = load_effective_rules(
            &paths,
            Some(&layout.yard_rules_file),
            None,
            &RunOverrides::default(),
        )
        .unwrap();
        assert_eq!(
            eff.rules.allowed_servers,
            vec![srv("kept.example"), srv("yard-cut.example")],
            "yard {} must exclude global and project denials while keeping a1-only yard denial",
            layout.yard_id
        );
    }

    // Positive control: Project B (`b1`) is unaffected by Project A's project and yard exclusions.
    let resolved_b1 = resolve_servers(&ServerResolutionInput {
        paths: &paths,
        project_id: Some(&id_b),
        yard_id: Some(&b1.yard_id),
        yard_rules_file: Some(&b1.yard_rules_file),
        project_servers: &project_servers,
        preset: None,
        mode: ServerResolveMode::Launch {
            active_key_servers: &[],
        },
    })
    .unwrap();
    assert_eq!(
        resolved_b1.allowed_servers,
        vec![
            srv("kept.example"),
            srv("proj-setting.example"),
            srv("project-cut.example"),
            srv("yard-cut.example"),
        ]
    );
}

#[test]
fn required_preset_server_refuses_launch_exempts_active_key_route_and_subtracts_on_reload() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let paths = SandyardPaths::with_base(tmp.path());
    let proj = tmp.path().join("proj-preset");
    make_fake_git_repo(&proj);
    let claude = get_preset(PresetKind::Claude).unwrap();
    let layout = make_yard(&paths, &proj, "claude-1", Some(PresetKind::Claude));
    let project_id = identify_project(&proj).unwrap().project_id;

    // Positive control: preset launch succeeds before any server is denied.
    let ok_before = load_effective_rules(
        &paths,
        Some(&layout.yard_rules_file),
        Some(&claude),
        &RunOverrides::default(),
    )
    .unwrap();
    assert_eq!(
        ok_before.rules.allowed_servers,
        vec![srv("api.anthropic.com"), srv("platform.claude.com")]
    );

    // Deny `platform.claude.com` for the project: launch with preset Claude refuses with
    // InvalidRules, naming the server, standing scope, and exact reallow command.
    run_deny_command(&paths, "platform.claude.com", false, Some(&proj), None).unwrap();
    let err = load_effective_rules(
        &paths,
        Some(&layout.yard_rules_file),
        Some(&claude),
        &RunOverrides::default(),
    )
    .unwrap_err();
    assert_eq!(err.kind, RefusalKind::InvalidRules);
    assert!(
        err.message.contains("Claude Code")
            && err.message.contains("platform.claude.com:443")
            && err.message.contains("for this project"),
        "unexpected refusal message: {}",
        err.message
    );
    let hint = err.hint.as_deref().unwrap_or_default();
    assert!(
        hint.contains("`sandyard allow platform.claude.com`"),
        "expected exact reallow command in hint: {hint}"
    );

    // Even if a dead supervisor left stale bytes in `<yard_dir>/.lock`, launch must still fail
    // closed because no live service holds that lock.
    write_private_file(&layout.yard_dir.join(".lock"), "run-dead-supervisor\n");
    let stale_err = load_effective_rules(
        &paths,
        Some(&layout.yard_rules_file),
        Some(&claude),
        &RunOverrides::default(),
    )
    .unwrap_err();
    assert_eq!(stale_err.kind, RefusalKind::InvalidRules);
    fs::remove_file(layout.yard_dir.join(".lock")).unwrap();

    // A reload of an already-running yard never fails because of a denial: it only removes the
    // denied server. Starts without a preset also succeed without the server.
    let reloaded = resolve_servers(&ServerResolutionInput {
        paths: &paths,
        project_id: Some(&project_id),
        yard_id: Some(&layout.yard_id),
        yard_rules_file: Some(&layout.yard_rules_file),
        project_servers: &[],
        preset: Some(&claude),
        mode: ServerResolveMode::Reload,
    })
    .unwrap();
    assert_eq!(reloaded.allowed_servers, vec![srv("api.anthropic.com")]);

    let without_preset = load_effective_rules(
        &paths,
        Some(&layout.yard_rules_file),
        None,
        &RunOverrides::default(),
    )
    .unwrap();
    assert!(without_preset.rules.allowed_servers.is_empty());

    // Take back `platform.claude.com` and deny `api.anthropic.com` instead to verify the active
    // key-route exception.
    let (code, _, allow_err) =
        run_sandyard_cli(tmp.path(), &proj, &["allow", "platform.claude.com"]);
    assert_eq!(code, Some(0), "{allow_err}");

    let (d_code, d_out, d_err) =
        run_sandyard_cli(tmp.path(), &proj, &["deny", "api.anthropic.com"]);
    assert_eq!(d_code, Some(0), "{d_err}");
    assert!(
        d_out.contains("Denied: api.anthropic.com:443 (required by preset claude; next start refuses until allowed (unless a key route or supported --model-server applies))."),
        "unexpected stdout: {d_out}"
    );
    assert_eq!(
        load_effective_rules(
            &paths,
            Some(&layout.yard_rules_file),
            Some(&claude),
            &RunOverrides::default(),
        )
        .unwrap_err()
        .kind,
        RefusalKind::InvalidRules
    );

    // Store one key bound to `api.anthropic.com:443`: `deny` names `sandyard key revoke`, and
    // preset launch now succeeds because the active key route serves `api.anthropic.com:443` while
    // direct connections to `api.anthropic.com:443` remain closed.
    let fake_creds = Path::new("/nonexistent/systemd-creds");
    // The store has the form of this version, so adding a key looks for no older programs, such as
    // the commands of the tests beside this one.
    let upgrade = paths.yards_dir.with_file_name("upgrade");
    write_private_file(&upgrade.join("lock"), "");
    write_private_file(&upgrade.join("state"), "0.3\n");
    let binding_1 = KeyBinding {
        name: "claude-key".to_owned(),
        host: "api.anthropic.com".to_owned(),
        port: 443,
        header: "x-api-key".to_owned(),
        methods: vec!["POST".to_owned()],
        paths: vec!["/v1/".to_owned()],
    };
    let add_key = |name: &str, project: &Path| {
        let binding = KeyBinding {
            name: name.to_owned(),
            ..binding_1.clone()
        };
        run_key_add_scoped_with(
            &paths,
            &binding,
            &[project.to_owned()],
            false,
            &mut Cursor::new(b"sk-ant-synthetic-test\n".as_slice()),
            &mut std::io::sink(),
            &mut std::io::sink(),
            Some(fake_creds),
            None,
        )
        .unwrap();
    };
    // The rules of a start of `layout`, as `sandyard run claude --skip-key SKIPPED...` reads them.
    let start = |project: &Path, layout: &YardLayout, skipped: &[&str]| {
        let skipped: Vec<String> = skipped.iter().map(|name| (*name).to_owned()).collect();
        load_rules_of_a_start(
            &paths,
            Some(&layout.yard_rules_file),
            Some(&claude),
            &ProjectRules::default(),
            &RunOverrides::default(),
            &identify_project(project).unwrap(),
            &skipped,
        )
        .map(|(effective, _)| effective.rules.allowed_servers)
    };
    let refuses = |project: &Path, layout: &YardLayout, skipped: &[&str]| {
        let refusal = start(project, layout, skipped).unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::InvalidRules, "{refusal}");
        assert!(
            refusal.message.contains("requires api.anthropic.com:443"),
            "{refusal}"
        );
    };
    // Another project denies the server too, and the key is not granted to it.
    let other = tmp.path().join("proj-other");
    make_fake_git_repo(&other);
    let other_yard = make_yard(&paths, &other, "claude-2", Some(PresetKind::Claude));
    run_deny_command(&paths, "api.anthropic.com", false, Some(&other), None).unwrap();
    refuses(&proj, &layout, &[]);
    add_key("claude-key", &proj);

    let (d2_code, d2_out, d2_err) =
        run_sandyard_cli(tmp.path(), &proj, &["deny", "api.anthropic.com"]);
    assert_eq!(d2_code, Some(0), "{d2_err}");
    assert!(
        d2_out.contains("Note: stored key claude-key is bound to api.anthropic.com:443")
            && d2_out.contains("`sandyard key revoke -- claude-key`"),
        "expected key route note on stdout: {d2_out}"
    );

    let served = [srv("platform.claude.com")];
    assert_eq!(
        start(&proj, &layout, &[]).unwrap(),
        served,
        "the key route takes the place of the server, and the direct way stays closed"
    );
    // Only a key that this very run uses counts. Without it the preset would start without its
    // server, so the start refuses.
    refuses(&proj, &layout, &["claude-key"]);
    refuses(&other, &other_yard, &[]);
    // A key of another project takes nothing away from this one.
    add_key("claude-key-two", &other);
    assert_eq!(start(&proj, &layout, &[]).unwrap(), served);
    assert_eq!(start(&other, &other_yard, &[]).unwrap(), served);
    // Two keys of one project: none is chosen, so there is no route.
    add_key("claude-key-three", &proj);
    refuses(&proj, &layout, &[]);
    assert_eq!(
        start(&proj, &layout, &["claude-key-three"]).unwrap(),
        served
    );

    // Without its keys the server is denied and unserved, so the start refuses until
    // `sandyard allow api.anthropic.com` takes the project exclusion back.
    let mut out_buf = Vec::new();
    for name in ["claude-key", "claude-key-three"] {
        run_key_rm_with(&paths, name, &mut out_buf).unwrap();
    }
    refuses(&proj, &layout, &[]);

    let (a_code, _, a_err) = run_sandyard_cli(tmp.path(), &proj, &["allow", "api.anthropic.com"]);
    assert_eq!(a_code, Some(0), "{a_err}");
    let recovered = load_effective_rules(
        &paths,
        Some(&layout.yard_rules_file),
        Some(&claude),
        &RunOverrides::default(),
    )
    .unwrap();
    assert_eq!(
        recovered.rules.allowed_servers,
        vec![srv("api.anthropic.com"), srv("platform.claude.com")]
    );
}

#[test]
fn scope_reallow_rules_zero_yard_projects_and_surviving_wider_denials() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let paths = SandyardPaths::with_base(tmp.path());
    write_private_file(
        &paths.config_file,
        "allowed_servers = [\"registry.npmjs.org\", \"pypi.org\", \"crates.io\"]\n",
    );

    // 1. Project with zero yards: `deny` persists in Sandyard's private store (nothing in the
    // project folder), excludes yards made later, and `allow` clears it even before any yard exists.
    let proj_zero = tmp.path().join("proj-zero");
    make_fake_git_repo(&proj_zero);
    let (dz_code, dz_out, dz_err) =
        run_sandyard_cli(tmp.path(), &proj_zero, &["deny", "registry.npmjs.org"]);
    assert_eq!(dz_code, Some(0), "{dz_err}");
    assert_eq!(dz_out, "Denied: registry.npmjs.org:443\n");
    assert!(
        !proj_zero.join(".sandyard.toml").exists() && !proj_zero.join("denials.json").exists(),
        "exclusions must never be stored inside the project folder"
    );

    // Allowing a server that has no exclusion on a 0-yard project still refuses as before.
    let (az_bad, _, az_bad_err) = run_sandyard_cli(tmp.path(), &proj_zero, &["allow", "crates.io"]);
    assert_eq!(az_bad, Some(1));
    assert!(az_bad_err.contains("There is no yard"), "{az_bad_err}");

    // Taking back the project exclusion on a 0-yard project succeeds cleanly.
    let (az_code, az_out, az_err) =
        run_sandyard_cli(tmp.path(), &proj_zero, &["allow", "registry.npmjs.org"]);
    assert_eq!(az_code, Some(0), "{az_err}");
    assert_eq!(
        az_out,
        "Allowed from the next start: registry.npmjs.org:443\n"
    );

    // Re-deny on `proj_zero`, then create yard `z1`: `z1` inherits `pypi.org` and `crates.io`
    // while `registry.npmjs.org` stays excluded.
    let (dz2_code, _, dz2_err) =
        run_sandyard_cli(tmp.path(), &proj_zero, &["deny", "registry.npmjs.org"]);
    assert_eq!(dz2_code, Some(0), "{dz2_err}");
    let z1 = make_yard(&paths, &proj_zero, "z1", None);
    let z1_eff = load_effective_rules(
        &paths,
        Some(&z1.yard_rules_file),
        None,
        &RunOverrides::default(),
    )
    .unwrap();
    assert_eq!(
        z1_eff.rules.allowed_servers,
        vec![srv("crates.io"), srv("pypi.org")]
    );

    // 2. Surviving wider exclusions on a multi-yard project (`y1`, `y2`).
    let proj_multi = tmp.path().join("proj-multi");
    make_fake_git_repo(&proj_multi);
    let y1 = make_yard(&paths, &proj_multi, "y1", None);
    let y2 = make_yard(&paths, &proj_multi, "y2", None);

    for args in [
        &["deny", "--global", "pypi.org"][..],
        &["deny", "pypi.org"][..],
        &["deny", "--yard", "y1", "pypi.org"][..],
    ] {
        let (c, _, e) = run_sandyard_cli(tmp.path(), &proj_multi, args);
        assert_eq!(c, Some(0), "{args:?}: {e}");
    }

    let y1_denials_before = fs::read_to_string(y1.yard_dir.join("denials.json")).unwrap();
    assert!(!y1.yard_rules_file.exists());

    // `allow --yard y1 pypi.org` must refuse without writing anything while global + project stand.
    let (ay_bad1, _, ay_err1) = run_sandyard_cli(
        tmp.path(),
        &proj_multi,
        &["allow", "--yard", "y1", "pypi.org"],
    );
    assert_eq!(ay_bad1, Some(1));
    assert!(
        ay_err1.starts_with("sandyard: refused: invalid-rules\n")
            && ay_err1.contains("globally and for this project")
            && ay_err1.contains("`sandyard allow --global pypi.org`")
            && ay_err1.contains("`sandyard allow pypi.org`"),
        "unexpected refusal: {ay_err1}"
    );
    assert_eq!(
        fs::read_to_string(y1.yard_dir.join("denials.json")).unwrap(),
        y1_denials_before
    );
    assert!(!y1.yard_rules_file.exists());

    // `allow pypi.org` (project) must refuse while global exclusion stands.
    let (ap_bad, _, ap_err) = run_sandyard_cli(tmp.path(), &proj_multi, &["allow", "pypi.org"]);
    assert_eq!(ap_bad, Some(1));
    assert!(
        ap_err.starts_with("sandyard: refused: invalid-rules\n")
            && ap_err.contains("excluded globally")
            && ap_err.contains("`sandyard allow --global pypi.org`"),
        "unexpected refusal: {ap_err}"
    );

    // `allow --global pypi.org` clears ONLY the global exclusion, says that the global list
    // names the server again, and notes the 1 remaining project. It does not say "Allowed":
    // no running yard reaches the server after this.
    let (ag_code, ag_out, ag_err) =
        run_sandyard_cli(tmp.path(), &proj_multi, &["allow", "--global", "pypi.org"]);
    assert_eq!(ag_code, Some(0), "{ag_err}");
    assert!(
        ag_out.starts_with("pypi.org:443 is on the global list from the next start.\n")
            && ag_out.contains(
                "Note: 1 project still excludes pypi.org:443; run `sandyard allow pypi.org` in that project to open it there."
            ),
        "expected global list + remaining project note on stdout: {ag_out}"
    );
    assert!(!ag_out.contains("Allowed"), "{ag_out}");
    for layout in [&y1, &y2] {
        let eff = load_effective_rules(
            &paths,
            Some(&layout.yard_rules_file),
            None,
            &RunOverrides::default(),
        )
        .unwrap();
        assert!(
            !eff.rules.allowed_servers.contains(&srv("pypi.org")),
            "project exclusion must survive allow --global in {}",
            layout.yard_id
        );
    }

    // `allow --yard y1 pypi.org` STILL refuses because the project exclusion still stands.
    let (ay_bad2, _, ay_err2) = run_sandyard_cli(
        tmp.path(),
        &proj_multi,
        &["allow", "--yard", "y1", "pypi.org"],
    );
    assert_eq!(ay_bad2, Some(1));
    assert!(
        ay_err2.starts_with("sandyard: refused: invalid-rules\n")
            && ay_err2.contains("excluded for this project")
            && ay_err2.contains("`sandyard allow pypi.org`"),
        "unexpected refusal: {ay_err2}"
    );

    // `allow pypi.org` on the 2-yard project clears the project exclusion. It says that `y2`
    // (whose list still names the server) is open from the next start, and that `y1`, with its
    // own exclusion, stays closed until the command it names.
    let (ap_ok, ap_out, ap_note) =
        run_sandyard_cli(tmp.path(), &proj_multi, &["allow", "pypi.org"]);
    assert_eq!(ap_ok, Some(0), "{ap_note}");
    assert_eq!(
        ap_out,
        "The exclusion of pypi.org:443 is taken back. Allowed from the next start in yard y2.\nIt stays closed in yard y1: to open it there, run `sandyard allow --yard y1 pypi.org`.\n"
    );
    assert!(
        load_effective_rules(
            &paths,
            Some(&y2.yard_rules_file),
            None,
            &RunOverrides::default()
        )
        .unwrap()
        .rules
        .allowed_servers
        .contains(&srv("pypi.org")),
        "y2 has no exclusion of its own, so it is open from the next start"
    );
    assert!(
        !load_effective_rules(
            &paths,
            Some(&y1.yard_rules_file),
            None,
            &RunOverrides::default(),
        )
        .unwrap()
        .rules
        .allowed_servers
        .contains(&srv("pypi.org")),
        "y1 yard-only exclusion must stay until allow --yard y1"
    );

    // Now `allow --yard y1 pypi.org` opens `y1` too.
    let (ay_ok, _, ay_ok_err) = run_sandyard_cli(
        tmp.path(),
        &proj_multi,
        &["allow", "--yard", "y1", "pypi.org"],
    );
    assert_eq!(ay_ok, Some(0), "{ay_ok_err}");
    assert!(
        load_effective_rules(
            &paths,
            Some(&y1.yard_rules_file),
            None,
            &RunOverrides::default(),
        )
        .unwrap()
        .rules
        .allowed_servers
        .contains(&srv("pypi.org"))
    );

    // 3. Single-yard project: `allow NAME` (without `--yard`) clears that yard's own exclusion too.
    let (dy_z1, _, dy_z1_err) = run_sandyard_cli(
        tmp.path(),
        &proj_zero,
        &["deny", "--yard", "z1", "crates.io"],
    );
    assert_eq!(dy_z1, Some(0), "{dy_z1_err}");
    assert!(
        !load_effective_rules(
            &paths,
            Some(&z1.yard_rules_file),
            None,
            &RunOverrides::default(),
        )
        .unwrap()
        .rules
        .allowed_servers
        .contains(&srv("crates.io"))
    );
    let (ay_z1, _, ay_z1_err) = run_sandyard_cli(tmp.path(), &proj_zero, &["allow", "crates.io"]);
    assert_eq!(ay_z1, Some(0), "{ay_z1_err}");
    assert!(
        load_effective_rules(
            &paths,
            Some(&z1.yard_rules_file),
            None,
            &RunOverrides::default(),
        )
        .unwrap()
        .rules
        .allowed_servers
        .contains(&srv("crates.io"))
    );
}

#[test]
fn a_deny_cannot_write_a_file_too_large_to_read() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let paths = SandyardPaths::with_base(tmp.path());
    let proj = tmp.path().join("proj");
    make_fake_git_repo(&proj);
    let host = |n: usize| {
        let a = "a".repeat(63);
        format!("{n:04}{}.{a}.{a}.{}", "a".repeat(59), "b".repeat(61))
    };
    let deny = |n| run_deny_command(&paths, &host(n), false, Some(&proj), None);
    deny(0).unwrap();
    let id = identify_project(&proj).unwrap().project_id;
    let file = tmp
        .path()
        .join(format!("share/sandyard/denials/projects/{id}.json"));
    let names: Vec<_> = (0..4031).map(|n| format!("{}:443", host(n))).collect();
    let json = serde_json::json!({"denied_servers": names});
    write_private_file(&file, &json.to_string());
    deny(4031).unwrap();
    let before = fs::read(&file).unwrap();
    assert_eq!(before.len(), 1_048_341);
    let err = deny(4032).unwrap_err();
    assert_eq!(err.kind, RefusalKind::InvalidRules);
    assert!(err.message.contains("1048576"), "{err}");
    assert_eq!(fs::read(&file).unwrap(), before);
    run_allow_command(&paths, &host(4031), Some(&proj), None, false).unwrap();
}

#[test]
fn damaged_wide_foreign_or_linked_exclusion_files_fail_closed_and_umask_stays_private() {
    // 1. Even under `umask(0o777)`, newly created `denials/`, `denials/projects/`, `global.json`,
    // `<project_id>.json`, and `<yard_dir>/denials.json` get strict `0700` / `0600` permissions.
    let umask_tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let umask_paths = SandyardPaths::with_base(umask_tmp.path());
    let umask_proj = umask_tmp.path().join("proj-umask");
    make_fake_git_repo(&umask_proj);
    let umask_yard = make_yard(&umask_paths, &umask_proj, "u1", None);
    let umask_pid = identify_project(&umask_proj).unwrap().project_id;

    for args in [
        &["deny", "--global", "one.example"][..],
        &["deny", "two.example"][..],
        &["deny", "--yard", "u1", "three.example"][..],
    ] {
        let mut cmd = make_cli_command(umask_tmp.path(), &umask_proj, args);
        // SAFETY: `umask` is async-signal-safe and affects only the freshly forked child process.
        unsafe {
            cmd.pre_exec(|| {
                libc::umask(0o777);
                Ok(())
            });
        }
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let denials_dir = umask_tmp.path().join("share/sandyard/denials");
    let projects_dir = denials_dir.join("projects");
    assert_eq!(
        fs::metadata(&denials_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&projects_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    for file in [
        denials_dir.join("global.json"),
        projects_dir.join(format!("{umask_pid}.json")),
        umask_yard.yard_dir.join("denials.json"),
    ] {
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600,
            "expected 0600 on {file:?}"
        );
    }

    // 2. Every damaged, wide-mode, symlinked, hard-linked, directory-replaced, or foreign file in
    // the private exclusions store must refuse launch and edits — never count as "nothing denied".
    // A damaged file of one other project stops nothing: that is in
    // `a_damaged_project_file_stops_only_its_project_and_is_named_with_its_reason`.
    type FaultCase<'a> = (
        &'a str,
        Box<dyn Fn(&Path, &SandyardPaths, &Path, &YardLayout, &str)>,
    );
    let cases: Vec<FaultCase<'_>> = vec![
        (
            "corrupt global.json",
            Box::new(|base, _, _, _, _| {
                write_private_file(&base.join("share/sandyard/denials/global.json"), "{broken");
            }),
        ),
        (
            "corrupt project denials json",
            Box::new(|base, _, _, _, pid| {
                write_private_file(
                    &base
                        .join("share/sandyard/denials/projects")
                        .join(format!("{pid}.json")),
                    "[1, 2, 3]",
                );
            }),
        ),
        (
            "corrupt yard denials.json",
            Box::new(|_, _, _, yard, _| {
                write_private_file(&yard.yard_dir.join("denials.json"), "not json");
            }),
        ),
        (
            "unknown field in global.json",
            Box::new(|base, _, _, _, _| {
                write_private_file(
                    &base.join("share/sandyard/denials/global.json"),
                    r#"{"denied_servers":["bad.example:443"],"unexpected":true}"#,
                );
            }),
        ),
        (
            "wrong root type in global.json",
            Box::new(|base, _, _, _, _| {
                write_private_file(
                    &base.join("share/sandyard/denials/global.json"),
                    r#"{"denied_servers":"not-a-list"}"#,
                );
            }),
        ),
        (
            "wildcard entry in global.json",
            Box::new(|base, _, _, _, _| {
                write_private_file(
                    &base.join("share/sandyard/denials/global.json"),
                    r#"{"denied_servers":["*.example.com:443"]}"#,
                );
            }),
        ),
        (
            "plain http port 80 entry in global.json",
            Box::new(|base, _, _, _, _| {
                write_private_file(
                    &base.join("share/sandyard/denials/global.json"),
                    r#"{"denied_servers":["example.com:80"]}"#,
                );
            }),
        ),
        (
            "internal route name in yard denials.json",
            Box::new(|_, _, _, yard, _| {
                write_private_file(
                    &yard.yard_dir.join("denials.json"),
                    r#"{"denied_servers":["git.sandyard.internal:443"]}"#,
                );
            }),
        ),
        (
            "foreign file in denials directory",
            Box::new(|base, _, _, _, _| {
                write_private_file(
                    &base.join("share/sandyard/denials/stranger.json"),
                    r#"{"denied_servers":[]}"#,
                );
            }),
        ),
        (
            "foreign temp file in denials directory",
            Box::new(|base, _, _, _, _| {
                write_private_file(
                    &base.join("share/sandyard/denials/.stranger.json.tmp"),
                    r#"{"denied_servers":[]}"#,
                );
            }),
        ),
        (
            "symlink .global.json.tmp in denials directory",
            Box::new(|base, _, _, _, _| {
                let target = base.join("decoy.json");
                write_private_file(&target, r#"{"denied_servers":[]}"#);
                symlink(
                    &target,
                    base.join("share/sandyard/denials/.global.json.tmp"),
                )
                .unwrap();
            }),
        ),
        (
            "wide 0644 .global.json.tmp in denials directory",
            Box::new(|base, _, _, _, _| {
                let p = base.join("share/sandyard/denials/.global.json.tmp");
                write_private_file(&p, r#"{"denied_servers":[]}"#);
                fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
            }),
        ),
        (
            "non-hex project file in denials/projects",
            Box::new(|base, _, _, _, _| {
                write_private_file(
                    &base.join("share/sandyard/denials/projects/not-a-sha256.json"),
                    r#"{"denied_servers":[]}"#,
                );
            }),
        ),
        (
            "wide 0644 mode on global.json",
            Box::new(|base, _, _, _, _| {
                let p = base.join("share/sandyard/denials/global.json");
                fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
            }),
        ),
        (
            "wide 0755 mode on denials directory",
            Box::new(|base, _, _, _, _| {
                let p = base.join("share/sandyard/denials");
                fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            }),
        ),
        (
            "wide 0755 mode on denials/projects directory",
            Box::new(|base, _, _, _, _| {
                let p = base.join("share/sandyard/denials/projects");
                fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            }),
        ),
        (
            "wide 0644 mode on yard denials.json",
            Box::new(|_, _, _, yard, _| {
                let p = yard.yard_dir.join("denials.json");
                write_private_file(&p, r#"{"denied_servers":["cut.example:443"]}"#);
                fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
            }),
        ),
        (
            "hard-linked global.json",
            Box::new(|base, _, _, _, _| {
                let p = base.join("share/sandyard/denials/global.json");
                fs::hard_link(&p, base.join("outside-link.json")).unwrap();
            }),
        ),
        (
            "hard-linked yard denials.json",
            Box::new(|base, _, _, yard, _| {
                let p = yard.yard_dir.join("denials.json");
                write_private_file(&p, r#"{"denied_servers":["cut.example:443"]}"#);
                fs::hard_link(&p, base.join("yard-link.json")).unwrap();
            }),
        ),
        (
            "symlink global.json",
            Box::new(|base, _, _, _, _| {
                let target = base.join("elsewhere.json");
                write_private_file(&target, r#"{"denied_servers":[]}"#);
                let p = base.join("share/sandyard/denials/global.json");
                fs::remove_file(&p).unwrap();
                symlink(&target, &p).unwrap();
            }),
        ),
        (
            "symlink denials directory",
            Box::new(|base, _, _, _, _| {
                let target = base.join("fake-denials");
                fs::create_dir_all(&target).unwrap();
                fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).unwrap();
                let p = base.join("share/sandyard/denials");
                fs::remove_dir_all(&p).unwrap();
                symlink(&target, &p).unwrap();
            }),
        ),
        (
            "symlink yard denials.json",
            Box::new(|base, _, _, yard, _| {
                let target = base.join("fake-yard-denials.json");
                write_private_file(&target, r#"{"denied_servers":[]}"#);
                symlink(&target, yard.yard_dir.join("denials.json")).unwrap();
            }),
        ),
        (
            "directory in place of global.json",
            Box::new(|base, _, _, _, _| {
                let p = base.join("share/sandyard/denials/global.json");
                fs::remove_file(&p).unwrap();
                fs::create_dir(&p).unwrap();
                fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
            }),
        ),
    ];

    for (label, inject) in cases {
        let case_tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
        let paths = SandyardPaths::with_base(case_tmp.path());
        let proj = case_tmp.path().join("proj");
        make_fake_git_repo(&proj);
        write_private_file(
            &paths.config_file,
            "allowed_servers = [\"secret.example\", \"public.example\"]\n",
        );
        let yard = make_yard(&paths, &proj, "y1", None);
        let pid = identify_project(&proj).unwrap().project_id;

        // Seed valid global + project exclusions first so `secret.example` is genuinely denied.
        run_deny_command(&paths, "secret.example", true, None, None).unwrap();
        run_deny_command(&paths, "secret.example", false, Some(&proj), None).unwrap();

        inject(case_tmp.path(), &paths, &proj, &yard, &pid);

        let load_err = load_effective_rules(
            &paths,
            Some(&yard.yard_rules_file),
            None,
            &RunOverrides::default(),
        )
        .expect_err(&format!("load_effective_rules must fail closed on {label}"));
        assert!(
            matches!(
                load_err.kind,
                RefusalKind::InvalidRules | RefusalKind::UnsafeFolder
            ),
            "{label}: unexpected kind {:?}: {}",
            load_err.kind,
            load_err.message
        );

        let deny_err = run_deny_command(&paths, "public.example", false, Some(&proj), None)
            .expect_err(&format!("deny must fail closed on {label}"));
        assert!(
            matches!(
                deny_err.kind,
                RefusalKind::InvalidRules | RefusalKind::UnsafeFolder
            ),
            "{label}: unexpected deny kind {:?}: {}",
            deny_err.kind,
            deny_err.message
        );
    }
}

#[test]
fn concurrent_deny_and_allow_of_same_server_end_in_consistent_state_without_half_files() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let paths = SandyardPaths::with_base(tmp.path());
    let proj = tmp.path().join("proj-race");
    make_fake_git_repo(&proj);
    write_private_file(
        &paths.config_file,
        "allowed_servers = [\"steady.example\"]\n",
    );
    let yard = make_yard(&paths, &proj, "y1", None);
    let pid = identify_project(&proj).unwrap().project_id;

    // Exercise real cross-process `flock` + atomic rename races across all three scopes (`project`,
    // `--yard y1`, and `--global`), while concurrent in-process readers load effective rules.
    let scopes: &[(&str, &[&str], &[&str])] = &[
        (
            "project",
            &["deny", "race-proj.example"],
            &["allow", "race-proj.example"],
        ),
        (
            "yard",
            &["deny", "--yard", "y1", "race-yard.example"],
            &["allow", "--yard", "y1", "race-yard.example"],
        ),
        (
            "global",
            &["deny", "--global", "race-global.example"],
            &["allow", "--global", "race-global.example"],
        ),
    ];

    for (at, &(scope_name, deny_args, allow_args)) in scopes.iter().enumerate() {
        let server_host = deny_args.last().unwrap();
        let target_server = srv(server_host);
        // The list of the yard may name the server that nobody touches, the one of this scope,
        // and the ones of the scopes before: an `allow` of an earlier scope wrote those into it.
        let named: Vec<AllowedServer> = std::iter::once(srv("steady.example"))
            .chain(
                scopes[..=at]
                    .iter()
                    .map(|(_, deny, _)| srv(deny.last().unwrap())),
            )
            .collect();

        for round in 0..10 {
            let stop_reader = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let reader_paths = paths.clone();
            let reader_rules = yard.yard_rules_file.clone();
            let reader_stop = Arc::clone(&stop_reader);
            let reader_named = named.clone();
            let reader = thread::spawn(move || {
                while !reader_stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let eff = load_effective_rules(
                        &reader_paths,
                        Some(&reader_rules),
                        None,
                        &RunOverrides::default(),
                    )
                    .expect("concurrent load_effective_rules must never see a half file");
                    // Whatever the moment of the read, the list is whole: the server that nobody
                    // touches is in it, and the one being denied or allowed is either in or out.
                    assert!(
                        eff.rules.allowed_servers.contains(&srv("steady.example")),
                        "a half list was read: {:?}",
                        eff.rules.allowed_servers
                    );
                    assert!(
                        eff.rules
                            .allowed_servers
                            .iter()
                            .all(|server| reader_named.contains(server)),
                        "a server from nowhere is in the list: {:?}",
                        eff.rules.allowed_servers
                    );
                }
            });

            let barrier = Arc::new(Barrier::new(2));
            let base_a = tmp.path().to_path_buf();
            let proj_a = proj.clone();
            let bar_a = Arc::clone(&barrier);
            let base_b = tmp.path().to_path_buf();
            let proj_b = proj.clone();
            let bar_b = Arc::clone(&barrier);

            let (first_args, second_args) = if round % 2 == 0 {
                (deny_args, allow_args)
            } else {
                (allow_args, deny_args)
            };

            let t1 = thread::spawn(move || {
                let mut cmd = make_cli_command(&base_a, &proj_a, first_args);
                bar_a.wait();
                cmd.output().expect("spawn first command")
            });
            let t2 = thread::spawn(move || {
                let mut cmd = make_cli_command(&base_b, &proj_b, second_args);
                bar_b.wait();
                cmd.output().expect("spawn second command")
            });

            let out1 = t1.join().unwrap();
            let out2 = t2.join().unwrap();
            stop_reader.store(true, std::sync::atomic::Ordering::Relaxed);
            reader.join().unwrap();

            assert!(
                out1.status.success(),
                "{scope_name} round {round} cmd1 failed: {}",
                String::from_utf8_lossy(&out1.stderr)
            );
            assert!(
                out2.status.success(),
                "{scope_name} round {round} cmd2 failed: {}",
                String::from_utf8_lossy(&out2.stderr)
            );

            // Verify zero leftover `.tmp` files anywhere.
            for dir in [
                paths.config_file.parent().unwrap().to_path_buf(),
                tmp.path().join("share/sandyard/denials"),
                tmp.path().join("share/sandyard/denials/projects"),
                yard.yard_dir.clone(),
            ] {
                if dir.exists() {
                    for entry in fs::read_dir(&dir).unwrap() {
                        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
                        assert!(
                            !name.ends_with(".tmp"),
                            "{scope_name} round {round}: leftover temp file {name} in {dir:?}"
                        );
                    }
                }
            }

            // Check that the end state is strictly one of the two valid states (Allowed or Denied)
            // and never split between the exclusion store and `config.toml` / `rules.toml`.
            let resolved = resolve_servers(&ServerResolutionInput {
                paths: &paths,
                project_id: Some(&pid),
                yard_id: Some(&yard.yard_id),
                yard_rules_file: Some(&yard.yard_rules_file),
                project_servers: std::slice::from_ref(&target_server),
                preset: None,
                mode: ServerResolveMode::Launch {
                    active_key_servers: &[],
                },
            })
            .unwrap();
            let is_excluded_in_store = resolved.excluded.iter().any(|e| e.server == target_server);

            let list_file = if scope_name == "global" {
                &paths.config_file
            } else {
                &yard.yard_rules_file
            };
            let listed_in_toml = if list_file.exists() {
                parse_rules_toml(&fs::read_to_string(list_file).unwrap())
                    .unwrap()
                    .allowed_servers
                    .contains(&target_server)
            } else {
                false
            };

            assert_ne!(
                is_excluded_in_store, listed_in_toml,
                "{scope_name} round {round}: split state! excluded_in_store={is_excluded_in_store}, listed_in_toml={listed_in_toml}"
            );
        }

        // Clean up the global exclusion before the next scope if the last round ended Denied.
        if scope_name == "global" {
            let _ = run_sandyard_cli(tmp.path(), &proj, allow_args);
        }
    }
}

/// What a start of this yard would reach, or the refusal of that start.
fn load_yard(paths: &SandyardPaths, layout: &YardLayout) -> SandyardResult<EffectiveRules> {
    load_effective_rules(
        paths,
        Some(&layout.yard_rules_file),
        None,
        &RunOverrides::default(),
    )
}

#[test]
fn a_global_allow_names_the_project_step_before_an_empty_yard_list() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let paths = SandyardPaths::with_base(tmp.path());
    let proj = tmp.path().join("project");
    make_fake_git_repo(&proj);
    let yard = make_yard(&paths, &proj, "one", None);
    let run = |args: &[&str]| {
        let (code, out, err) = run_sandyard_cli(tmp.path(), &proj, args);
        assert_eq!(code, Some(0), "{args:?}: {err}");
        out
    };
    run(&["allow", "--yard", "one", "shop.example"]);
    run(&["deny", "shop.example"]);
    // A run elsewhere does not answer. The exclusion and the way to take it back still matter.
    let quiet = sandyard::types::RunId::new("quiet").unwrap();
    let listener = sandyard::control::ControlListener::bind(&paths, &quiet).unwrap();
    let err =
        sandyard::control::run_allow_command(&paths, "shop.example", true, None, None).unwrap_err();
    drop(listener);
    assert!(!sandyard::control::control_socket_path(&paths, &quiet).exists());
    assert_eq!(err.code, "yard-not-confirmed");
    assert!(
        err.message
            .contains("run quiet (did not confirm within 1.5s)"),
        "{err:?}"
    );
    assert!(
        err.message
            .contains("1 project still excludes shop.example:443")
            && err.message.contains("`sandyard allow shop.example`")
            && !err.message.contains("allow --yard"),
        "{err:?}"
    );
    assert!(err.hint.unwrap().contains("sandyard allow --global"));
    let out = run(&["allow", "--global", "shop.example"]);
    assert!(
        out.contains("1 project still excludes shop.example:443")
            && out.contains("`sandyard allow shop.example`"),
        "{out}"
    );
    assert!(!out.contains("allow --yard"), "{out}");
    assert!(
        !load_yard(&paths, &yard)
            .unwrap()
            .rules
            .allowed_servers
            .contains(&srv("shop.example"))
    );
    run(&["allow", "shop.example"]);
    assert!(
        load_yard(&paths, &yard)
            .unwrap()
            .rules
            .allowed_servers
            .contains(&srv("shop.example"))
    );
    let out = run(&["allow", "--global", "other.example"]);
    assert!(
        out.contains("`sandyard allow --yard one other.example`"),
        "{out}"
    );
}

/// `allow` never says "Allowed" for a yard where the server stays closed. What it writes does not
/// change: only the words say, for each yard, whether the server is open there from the next
/// start, and which command opens it where it is not.
#[test]
fn allow_never_says_allowed_where_the_server_stays_closed() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let paths = SandyardPaths::with_base(tmp.path());
    write_private_file(
        &paths.config_file,
        "allowed_servers = [\"pypi.org\", \"own.example\"]\n",
    );

    // 1. Both yards list the server. Then the project excludes it, and the owner takes that
    //    back. No yard is open, and the answer names both with the command for each.
    let proj = tmp.path().join("proj");
    make_fake_git_repo(&proj);
    let y1 = make_yard(&paths, &proj, "y1", None);
    let y2 = make_yard(&paths, &proj, "y2", None);
    for args in [
        &["allow", "--yard", "y1", "extra.example"][..],
        &["allow", "--yard", "y2", "extra.example"],
        &["deny", "extra.example"],
    ] {
        let (code, _, err) = run_sandyard_cli(tmp.path(), &proj, args);
        assert_eq!(code, Some(0), "{args:?}: {err}");
    }
    for layout in [&y1, &y2] {
        assert!(
            !load_yard(&paths, layout)
                .unwrap()
                .rules
                .allowed_servers
                .contains(&srv("extra.example")),
            "the exclusion of the project keeps the server closed in {}",
            layout.yard_id
        );
    }
    let (code, out, err) = run_sandyard_cli(tmp.path(), &proj, &["allow", "extra.example"]);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(
        out,
        "The exclusion of extra.example:443 is taken back.\nIt stays closed in yard y1 and yard y2: to open it there, run `sandyard allow --yard y1 extra.example` and `sandyard allow --yard y2 extra.example`.\n"
    );
    // The control: each command it names opens that yard, and only the one it names.
    for (opened, other) in [(&y1, &y2), (&y2, &y1)] {
        let (code, _, err) = run_sandyard_cli(
            tmp.path(),
            &proj,
            &["allow", "--yard", opened.yard_id.as_str(), "extra.example"],
        );
        assert_eq!(code, Some(0), "{err}");
        assert!(
            load_yard(&paths, opened)
                .unwrap()
                .rules
                .allowed_servers
                .contains(&srv("extra.example")),
            "{} must be open now",
            opened.yard_id
        );
        let other_reaches = load_yard(&paths, other)
            .unwrap()
            .rules
            .allowed_servers
            .contains(&srv("extra.example"));
        // The first command leaves the other yard closed; the second names the yard the first
        // command opened.
        assert_eq!(
            other_reaches,
            opened.yard_id == y2.yard_id,
            "{}",
            other.yard_id
        );
    }

    // 2. A yard has an exclusion of its own beside the exclusion of the project. Taking
    //    the project's back opens the second yard only. The project had one yard when it excluded
    //    the server; the second yard came later, so it has no exclusion of its own.
    let proj_own = tmp.path().join("proj own");
    make_fake_git_repo(&proj_own);
    let o1 = make_yard(&paths, &proj_own, "o1", None);
    for args in [
        &["allow", "--yard", "o1", "own.example"][..],
        &["deny", "--yard", "o1", "own.example"],
        &["deny", "own.example"],
    ] {
        let (code, _, err) = run_sandyard_cli(tmp.path(), &proj_own, args);
        assert_eq!(code, Some(0), "{args:?}: {err}");
    }
    let o2 = make_yard(&paths, &proj_own, "o2", None);
    let (code, out, err) = run_sandyard_cli(tmp.path(), &proj_own, &["allow", "own.example"]);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(
        out,
        "The exclusion of own.example:443 is taken back. Allowed from the next start in yard o2.\nIt stays closed in yard o1: to open it there, run `sandyard allow --yard o1 own.example`.\n"
    );
    assert!(
        !load_yard(&paths, &o1)
            .unwrap()
            .rules
            .allowed_servers
            .contains(&srv("own.example")),
        "the exclusion of the yard keeps the server closed in o1"
    );
    assert!(
        load_yard(&paths, &o2)
            .unwrap()
            .rules
            .allowed_servers
            .contains(&srv("own.example")),
        "the second yard reaches the server that the global list names"
    );

    // 3. A project without any yard. No list names the server, so the answer says that too.
    let proj_zero = tmp.path().join("proj-zero");
    make_fake_git_repo(&proj_zero);
    for (args, answer) in [
        (&["deny", "zero.example"][..], "Denied: zero.example:443\n"),
        (
            &["allow", "zero.example"],
            "The exclusion of zero.example:443 is taken back. No list names it yet.\n",
        ),
    ] {
        let (code, out, err) = run_sandyard_cli(tmp.path(), &proj_zero, args);
        assert_eq!((code, &*out), (Some(0), answer), "{args:?}: {err}");
    }
    let z1 = make_yard(&paths, &proj_zero, "z1", None);
    assert!(
        !load_yard(&paths, &z1)
            .unwrap()
            .rules
            .allowed_servers
            .contains(&srv("zero.example")),
        "a yard made later does not reach a server that no list names"
    );
    // The control: for a server that the global list names, the answer says that.
    for args in [&["deny", "pypi.org"][..], &["allow", "pypi.org"]] {
        let (code, out, err) = run_sandyard_cli(tmp.path(), &proj_zero, args);
        assert_eq!(code, Some(0), "{args:?}: {err}");
        if args[0] == "allow" {
            assert_eq!(out, "Allowed from the next start: pypi.org:443\n");
        }
    }

    // 4. The global list. A yard with a list of its own stays closed, and the answer names it with
    //    its command.
    let (code, out, err) =
        run_sandyard_cli(tmp.path(), &proj, &["allow", "--global", "wide.example"]);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(
        out,
        format!(
            "wide.example:443 is on the global list from the next start.\nIt stays closed in yard o1, yard y1, yard y2 and yard z1: to open it there, run `sandyard allow --yard o1 wide.example --project '{}'`, `sandyard allow --yard y1 wide.example`, `sandyard allow --yard y2 wide.example` and `sandyard allow --yard z1 wide.example --project {}`.\n",
            proj_own.display(),
            proj_zero.display()
        )
    );
    for (layout, open) in [
        (&o1, false),
        (&y1, false),
        (&y2, false),
        (&z1, false),
        (&o2, true),
    ] {
        let reached = load_yard(&paths, layout).unwrap().rules.allowed_servers;
        assert_eq!(
            reached.contains(&srv("wide.example")),
            open,
            "{}: {reached:?}",
            layout.yard_id
        );
    }
    // When the yards cannot be listed, the answer says that, and never "Allowed".
    chmod(&paths.yards_dir, 0o000);
    let (code, out, err) =
        run_sandyard_cli(tmp.path(), &proj, &["allow", "--global", "blind.example"]);
    chmod(&paths.yards_dir, 0o700);
    assert_eq!(code, Some(0), "{err}");
    assert!(
        out.starts_with(
            "blind.example:443 is on the global list from the next start.\nNote: the yards could not be listed ("
        ) && out.ends_with(
            "), so whether blind.example:443 stays closed in one of them is not known. Each start names what it took off its list.\n"
        ),
        "{out}"
    );
}

/// The servers of a yard's preset are open from its next start without any list. So `allow` says
/// "Allowed" when it takes the exclusion of one back, and the yards reach it.
#[test]
fn allow_says_allowed_for_a_server_that_the_preset_of_the_yards_opens() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let paths = SandyardPaths::with_base(tmp.path());
    let proj = tmp.path().join("proj");
    make_fake_git_repo(&proj);
    let claude = get_preset(PresetKind::Claude).unwrap();
    let yards = ["c1", "c2"].map(|name| make_yard(&paths, &proj, name, Some(PresetKind::Claude)));
    let starts = |layout: &YardLayout| {
        let file = Some(&*layout.yard_rules_file);
        load_effective_rules(&paths, file, Some(&claude), &RunOverrides::default())
    };
    let (code, _, err) = run_sandyard_cli(tmp.path(), &proj, &["deny", "api.anthropic.com"]);
    assert_eq!(code, Some(0), "{err}");
    for layout in &yards {
        assert_eq!(
            starts(layout).unwrap_err().kind,
            RefusalKind::InvalidRules,
            "the control: no yard starts while the server is denied"
        );
    }
    let (code, out, err) = run_sandyard_cli(tmp.path(), &proj, &["allow", "api.anthropic.com"]);
    assert_eq!(
        (code, &*out),
        (
            Some(0),
            "Allowed from the next start: api.anthropic.com:443\n"
        ),
        "{err}"
    );
    for layout in &yards {
        let reached = starts(layout).unwrap().rules.allowed_servers;
        assert!(reached.contains(&srv("api.anthropic.com")), "{reached:?}");
    }
    // A yard of another preset beside them does not open the server, and only it is named.
    make_yard(&paths, &proj, "c3", Some(PresetKind::Codex));
    for args in [
        &["deny", "api.anthropic.com"][..],
        &["allow", "api.anthropic.com"],
    ] {
        let (code, out, err) = run_sandyard_cli(tmp.path(), &proj, args);
        assert_eq!(code, Some(0), "{args:?}: {err}");
        if args[0] == "allow" {
            assert_eq!(
                out,
                "The exclusion of api.anthropic.com:443 is taken back. Allowed from the next start in yard c1 and yard c2.\nIt stays closed in yard c3: to open it there, run `sandyard allow --yard c3 api.anthropic.com`.\n"
            );
        }
    }
}

/// A start holds its yard before its run can be asked, and with `--live` it takes the server in.
/// `allow` cannot see `--live` then, so it says what it knows instead of the next start alone. The
/// control is the same yard while nobody holds it.
#[test]
fn allow_does_not_promise_only_the_next_start_for_a_yard_that_is_held() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let paths = SandyardPaths::with_base(tmp.path());
    let proj = tmp.path().join("proj");
    make_fake_git_repo(&proj);
    let y1 = make_yard(&paths, &proj, "y1", None);
    let words = |rest: &str| {
        format!(
            "{rest} just starting with --live, the start takes in shop.example:443 too, and says \
             whether it is open.\n"
        )
    };
    let one = words("Yard y1 is in use, but no run could be asked there yet. If it is");
    let all = words("1 yard is in use, but no run could be asked there yet. If it is");
    for held in [false, true] {
        let _start = held.then(|| try_lock_yard(&y1.yard_dir).unwrap());
        for (more, said) in [(&[][..], &one), (&["--global"], &all)] {
            let args = [&["allow", "shop.example"], more].concat();
            let (code, out, err) = run_sandyard_cli(tmp.path(), &proj, &args);
            assert_eq!(code, Some(0), "{args:?}: {err}");
            let (first, said) = match held {
                true => (
                    "Allowed: shop.example:443. It stays on the list for later starts.\n",
                    said.as_str(),
                ),
                false => ("Allowed from the next start: shop.example:443\n", ""),
            };
            assert_eq!(out, format!("{first}{said}"), "{args:?}, held: {held}");
        }
    }

    // An exclusion of the project that is taken back, with a second yard that nobody holds.
    make_yard(&paths, &proj, "y2", None);
    let (code, _, err) = run_sandyard_cli(tmp.path(), &proj, &["deny", "shop.example"]);
    assert_eq!(code, Some(0), "{err}");
    let _start = try_lock_yard(&y1.yard_dir).unwrap();
    let (code, out, err) = run_sandyard_cli(tmp.path(), &proj, &["allow", "shop.example"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.ends_with(&all), "{out}");
}

/// The project's own settings open a server at the next start. `allow` must say that, and it must
/// not promise a server is open when those settings cannot be read.
#[test]
fn allow_uses_the_servers_that_the_settings_of_the_project_open() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let paths = SandyardPaths::with_base(tmp.path());
    write_private_file(&paths.config_file, "allowed_servers = [\"kept.example\"]\n");
    let proj = tmp.path().join("proj");
    make_fake_git_repo(&proj);
    approve_settings(
        &paths,
        &proj,
        "allowed_servers = [\"from-settings.example\"]\n",
    );
    // Even without a yard, the approved list already names the server.
    let (code, _, err) = run_sandyard_cli(tmp.path(), &proj, &["deny", "from-settings.example"]);
    assert_eq!(code, Some(0), "{err}");
    let (code, out, err) = run_sandyard_cli(tmp.path(), &proj, &["allow", "from-settings.example"]);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(
        out,
        "Allowed from the next start: from-settings.example:443\n"
    );
    let y1 = make_yard(&paths, &proj, "y1", None);
    let y2 = make_yard(&paths, &proj, "y2", None);

    let (code, _, err) = run_sandyard_cli(tmp.path(), &proj, &["deny", "from-settings.example"]);
    assert_eq!(code, Some(0), "{err}");
    for layout in [&y1, &y2] {
        assert!(
            !start_of(&paths, layout, &proj)
                .unwrap()
                .rules
                .allowed_servers
                .contains(&srv("from-settings.example")),
            "the control: the exclusion keeps the server closed in {}",
            layout.yard_id
        );
    }
    let (code, out, err) = run_sandyard_cli(tmp.path(), &proj, &["allow", "from-settings.example"]);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(
        out, "Allowed from the next start: from-settings.example:443\n",
        "{out}"
    );
    for layout in [&y1, &y2] {
        assert!(
            start_of(&paths, layout, &proj)
                .unwrap()
                .rules
                .allowed_servers
                .contains(&srv("from-settings.example")),
            "a start of {} opens the server from the settings of the project",
            layout.yard_id
        );
    }

    // An unapproved change, then a missing project folder: a name the lists already open is
    // not called closed, and a name that only the settings could open is not called open.
    fs::write(
        proj.join(".sandyard.toml"),
        "allowed_servers = [\"from-settings.example\", \"later.example\"]\n",
    )
    .unwrap();
    let (code, out, err) =
        run_sandyard_cli(tmp.path(), &proj, &["allow", "--global", "kept.example"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(
        !out.contains("stays closed"),
        "an unapproved change must not close a name on the global list: {out}"
    );
    let (code, _, err) = run_sandyard_cli(tmp.path(), &proj, &["deny", "from-settings.example"]);
    assert_eq!(code, Some(0), "{err}");
    let (code, out, err) = run_sandyard_cli(tmp.path(), &proj, &["allow", "from-settings.example"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(
        !out.contains("Allowed"),
        "a name that only the unapproved settings could open must not be called open: {out}"
    );

    let gone = tmp.path().join("proj-gone");
    fs::rename(&proj, &gone).unwrap();
    let (code, out, err) = run_sandyard_cli(
        tmp.path(),
        tmp.path(),
        &["allow", "--global", "kept.example"],
    );
    assert_eq!(code, Some(0), "{err}");
    assert!(
        !out.contains("stays closed"),
        "a missing project folder must not close a name on the global list: {out}"
    );
    fs::rename(&gone, &proj).unwrap();

    for yard in ["y1", "y2"] {
        let (code, _, err) =
            run_sandyard_cli(tmp.path(), &proj, &["allow", "--yard", yard, "own.example"]);
        assert_eq!(code, Some(0), "{err}");
    }
    let (code, out, err) =
        run_sandyard_cli(tmp.path(), &proj, &["allow", "--global", "own.example"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(
        !out.contains("stays closed"),
        "an unapproved change must not close a name on the yard's own list: {out}"
    );

    fs::rename(&proj, &gone).unwrap();
    let (code, out, err) = run_sandyard_cli(
        tmp.path(),
        tmp.path(),
        &["allow", "--global", "own.example"],
    );
    assert_eq!(code, Some(0), "{err}");
    assert!(
        !out.contains("stays closed"),
        "a missing project folder must not close a name on the yard's own list: {out}"
    );
    // Those yards now have lists of their own, without from-settings.example.
    let (code, out, err) = run_sandyard_cli(
        tmp.path(),
        tmp.path(),
        &["allow", "--global", "from-settings.example"],
    );
    assert_eq!(code, Some(0), "{err}");
    assert!(
        !out.contains("Allowed"),
        "a name that only the missing settings could open must not be called open: {out}"
    );
    fs::rename(&gone, &proj).unwrap();
}

/// A yard without its identity file cannot say which project it belongs to, so the exclusions of
/// that project cannot be subtracted from its list. Such a yard refuses to start. It does not open
/// what the project excluded.
#[test]
fn a_yard_without_identity_file_refuses_instead_of_losing_the_project_exclusion() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let paths = SandyardPaths::with_base(tmp.path());
    write_private_file(
        &paths.config_file,
        "allowed_servers = [\"secret.example\", \"public.example\"]\n",
    );
    let proj = tmp.path().join("proj");
    make_fake_git_repo(&proj);
    let y1 = make_yard(&paths, &proj, "y1", None);
    let identity = identify_project(&proj).unwrap();
    run_deny_command(&paths, "secret.example", false, Some(&proj), None).unwrap();

    // The control: with its identity file, the yard keeps the exclusion of the project.
    assert_eq!(
        load_yard(&paths, &y1).unwrap().rules.allowed_servers,
        vec![srv("public.example")]
    );

    let identity_file = y1.yard_dir.join("identity");
    let kept = fs::read(&identity_file).unwrap();
    fs::remove_file(&identity_file).unwrap();
    let err = load_yard(&paths, &y1).unwrap_err();
    assert_eq!(err.kind, RefusalKind::UnsafeFolder, "{err}");
    assert_eq!(
        err.message,
        "The project of this yard is not known without its identity file, so the exclusions of the project cannot be checked. Nothing was started."
    );
    assert_eq!(
        err.hint.as_deref(),
        Some(
            "Start without `--yard y1`: Sandyard then uses another yard of this project, or makes a new one."
        )
    );
    // A start that names the yard refuses too, and `allow` and `deny` change nothing in it.
    assert!(
        find_existing_yard(&paths, &identity, None, Some(&y1.yard_id)).is_err(),
        "a start with --yard y1 must refuse"
    );
    let before = names_in(&y1.yard_dir);
    for args in [
        &["allow", "--yard", "y1", "secret.example"][..],
        &["deny", "--yard", "y1", "other.example"],
    ] {
        let (code, _, err) = run_sandyard_cli(tmp.path(), &proj, args);
        assert_eq!(code, Some(1), "{args:?}: {err}");
        assert_eq!(names_in(&y1.yard_dir), before, "{args:?} changed the yard");
    }
    // The control: with its identity file back, the exclusion of the project holds again.
    write_private_file(&identity_file, &String::from_utf8(kept).unwrap());
    assert_eq!(
        load_yard(&paths, &y1).unwrap().rules.allowed_servers,
        vec![srv("public.example")]
    );
}

/// The names in a folder, sorted.
fn names_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .expect("read folder")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

/// The lock of the exclusions is waited for ten seconds at most. A command of Sandyard that
/// stopped while it held the lock must not hold up every start and every `allow` and `deny`
/// without a word.
#[test]
fn the_lock_of_the_exclusions_is_waited_for_ten_seconds_at_most() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let paths = SandyardPaths::with_base(tmp.path());
    let proj = tmp.path().join("proj");
    make_fake_git_repo(&proj);
    let y1 = make_yard(&paths, &proj, "y1", None);
    write_private_file(
        &paths.config_file,
        "allowed_servers = [\"locked.example\"]\n",
    );
    // The first exclusion makes the folder that is locked.
    let (code, _, err) = run_sandyard_cli(tmp.path(), &proj, &["deny", "first.example"]);
    assert_eq!(code, Some(0), "{err}");
    let denials = tmp.path().join("share/sandyard/denials");
    assert!(denials.is_dir());

    // As a command that was stopped with Ctrl-Z does: the lock is held, and never freed.
    let held = fs::File::open(&denials).unwrap();
    held.lock().unwrap();
    let began = Instant::now();
    let mut child = make_cli_command(tmp.path(), &proj, &["deny", "locked.example"])
        .spawn()
        .expect("start sandyard deny");
    let mut stderr = child.stderr.take().expect("stderr is piped");
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if began.elapsed() > Duration::from_secs(15) {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("`sandyard deny` waited more than 15 seconds for the lock");
                }
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) => panic!("try_wait: {e}"),
        }
    };
    let waited = began.elapsed();
    let mut said = String::new();
    stderr.read_to_string(&mut said).unwrap();
    assert_eq!(status.code(), Some(1), "{said}");
    assert!(
        Duration::from_secs(9) <= waited && waited < Duration::from_secs(15),
        "waited {waited:?}"
    );
    assert!(
        said.starts_with("sandyard: refused: yard-busy\n")
            && said.contains("Another command of Sandyard still uses the exclusions."),
        "{said}"
    );
    assert!(
        said.contains("Try again in a moment, or stop the other command of Sandyard."),
        "{said}"
    );
    // The control: with the lock free, nothing was stored, and the same command goes through at
    // once.
    held.unlock().unwrap();
    wait_until_lock_free(&denials);
    let id = identify_project(&proj).unwrap().project_id;
    let stored = fs::read_to_string(denials.join("projects").join(format!("{id}.json"))).unwrap();
    assert!(
        !stored.contains("locked.example")
            && load_yard(&paths, &y1)
                .unwrap()
                .rules
                .allowed_servers
                .contains(&srv("locked.example")),
        "nothing was stored: {stored}"
    );
    let began = Instant::now();
    let (code, out, err) = run_sandyard_cli(tmp.path(), &proj, &["deny", "locked.example"]);
    assert_eq!(
        (code, out.as_str()),
        (Some(0), "Denied: locked.example:443\n"),
        "{err}"
    );
    assert!(
        began.elapsed() < Duration::from_secs(5),
        "{:?}",
        began.elapsed()
    );
    assert!(
        !load_yard(&paths, &y1)
            .unwrap()
            .rules
            .allowed_servers
            .contains(&srv("locked.example"))
    );
}

/// One damaged file of project exclusions stops only its own project. The refusal names the file
/// and the reason. The other projects go on, and `allow --global` and `deny --global` work and
/// say in one line which project's file could not be read. Only the global file stops all.
#[test]
fn a_damaged_project_file_stops_only_its_project_and_is_named_with_its_reason() {
    // The same shape as the file that Sandyard reads, so the reason is the same word for word.
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct DenialFile {
        denied_servers: Vec<String>,
    }
    // Why Sandyard cannot read a file with this text: the parse, else the first bad entry.
    let reason_of = |text: &str| match serde_json::from_str::<DenialFile>(text) {
        Err(e) => format!("Invalid exclusions file: {e}"),
        Ok(file) => file
            .denied_servers
            .iter()
            .find_map(|entry| validate_listed_server(entry).err())
            .map(|e| e.message)
            .expect("the text of this case names a server that is refused"),
    };
    // What is done to the file, and, when the reason is not in its text, the reason Sandyard says.
    // The second path is a folder outside the exclusions, for what is moved there.
    type Damage = Box<dyn Fn(&Path, &Path)>;
    let damages: Vec<(&str, Damage, Option<&str>)> = vec![
        (
            "an empty file",
            Box::new(|file, _| write_private_file(file, "")),
            None,
        ),
        (
            "broken JSON",
            Box::new(|file, _| write_private_file(file, "{not-valid-json")),
            None,
        ),
        (
            "a list",
            Box::new(|file, _| write_private_file(file, "[1, 2, 3]")),
            None,
        ),
        (
            "an unknown field",
            Box::new(|file, _| {
                write_private_file(file, r#"{"denied_servers":[],"unexpected":true}"#)
            }),
            None,
        ),
        (
            "an invalid server",
            Box::new(|file, _| {
                write_private_file(file, r#"{"denied_servers":["*.example.com:443"]}"#)
            }),
            None,
        ),
        (
            "a wide mode (0644)",
            Box::new(|file, _| chmod(file, 0o644)),
            Some("expected a private file (0600) with one name"),
        ),
        (
            "a folder in its place",
            Box::new(|file, _| {
                fs::remove_file(file).unwrap();
                fs::create_dir(file).unwrap();
            }),
            Some("expected regular file"),
        ),
        (
            "a link in its place",
            Box::new(|file, outside| {
                let target = outside.join("moved-elsewhere.json");
                fs::rename(file, &target).unwrap();
                symlink(&target, file).unwrap();
            }),
            // The file is opened without following any link.
            Some("Too many levels of symbolic links (os error 40)"),
        ),
    ];

    for (what, damage, kind_reason) in damages {
        let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
        let paths = SandyardPaths::with_base(tmp.path());
        write_private_file(
            &paths.config_file,
            "allowed_servers = [\"public.example\", \"cut.example\"]\n",
        );
        let proj_a = tmp.path().join("proj-a");
        let proj_b = tmp.path().join("proj-b");
        make_fake_git_repo(&proj_a);
        make_fake_git_repo(&proj_b);
        let a1 = make_yard(&paths, &proj_a, "a1", None);
        let b1 = make_yard(&paths, &proj_b, "b1", None);
        let id_a = identify_project(&proj_a).unwrap().project_id;
        // Each project excludes `cut.example`, so each has a file of exclusions.
        for proj in [&proj_a, &proj_b] {
            run_deny_command(&paths, "cut.example", false, Some(proj), None).unwrap();
        }
        assert_eq!(
            load_yard(&paths, &b1).unwrap().rules.allowed_servers,
            vec![srv("public.example")],
            "the control before the damage"
        );

        let file = tmp
            .path()
            .join("share/sandyard/denials/projects")
            .join(format!("{id_a}.json"));
        assert!(
            file.is_file(),
            "the control: the project has a file of exclusions"
        );
        damage(&file, tmp.path());
        let reason = match kind_reason {
            Some(reason) => reason.to_owned(),
            None => reason_of(&fs::read_to_string(&file).unwrap()),
        };
        let kind = if kind_reason.is_some() {
            RefusalKind::UnsafeFolder
        } else {
            RefusalKind::InvalidRules
        };
        // A start of a yard of that project refuses. It names the file and the reason.
        let err = load_yard(&paths, &a1).unwrap_err();
        assert_eq!(err.kind, kind, "{what}: {err}");
        assert!(
            err.message
                .starts_with("The exclusions of this project cannot be read from ")
                && err
                    .message
                    .ends_with(&format!("denials/projects/{id_a}.json: {reason}")),
            "{what}: {}",
            err.message
        );
        let hint = err.hint.unwrap();
        assert!(
            hint.ends_with(&format!(
                "denials/projects/{id_a}.json as the list of what you denied: move it out of its folder, for example to your home folder. From then on nothing is denied for this project, so deny each server again with `sandyard deny NAME` in this project before you start a yard."
            )),
            "{what}: {hint}"
        );
        // `allow` and `deny` refuse there the same way, in every scope.
        for args in [
            &["deny", "other.example"][..],
            &["deny", "--yard", "a1", "other.example"],
            &["allow", "cut.example"],
            &["allow", "--yard", "a1", "other.example"],
        ] {
            let (code, _, err) = run_sandyard_cli(tmp.path(), &proj_a, args);
            assert_eq!(code, Some(1), "{what}: {args:?}: {err}");
            assert!(
                err.starts_with("sandyard: refused: ")
                    && err.contains(&format!("denials/projects/{id_a}.json: {reason}")),
                "{what}: {args:?}: {err}"
            );
        }

        // The other project goes on, with its own exclusion.
        let (code, out, err) = run_sandyard_cli(tmp.path(), &proj_b, &["deny", "late.example"]);
        assert_eq!(
            (code, out.as_str()),
            (Some(0), "Denied: late.example:443\n"),
            "{what}: {err}"
        );
        assert_eq!(
            load_yard(&paths, &b1).unwrap().rules.allowed_servers,
            vec![srv("public.example")]
        );
        let (code, _, err) = run_sandyard_cli(tmp.path(), &proj_b, &["allow", "late.example"]);
        assert_eq!(code, Some(0), "{what}: {err}");

        // The global commands work. Each says in one line which file could not be read, and
        // that it holds the exclusions of that project.
        let note = format!(
            "Note: the exclusions of project {id_a} could not be read from {} (",
            file.display()
        );
        let rest = format!(
            "{reason}). Until that file is repaired or moved, no yard of that project starts, and `allow` and `deny` refuse there. Keep it as the list of what was denied: move it out of its folder, for example to your home folder. From then on nothing is denied for that project, so deny each server again there before you start a yard.\n"
        );
        let global_file = tmp.path().join("share/sandyard/denials/global.json");
        for (args, held) in [
            (&["deny", "--global", "wide.example"][..], true),
            (&["allow", "--global", "wide.example"], false),
        ] {
            let (code, out, err) = run_sandyard_cli(tmp.path(), &proj_b, args);
            assert_eq!(code, Some(0), "{what}: {args:?}: {err}");
            let rest_at = out
                .find(&note)
                .unwrap_or_else(|| panic!("{what}: {args:?}: no note: {out}"))
                + note.len();
            assert!(out[rest_at..].starts_with(&rest), "{what}: {args:?}: {out}");
            assert_eq!(
                out.matches("Note: the exclusions of project").count(),
                1,
                "{what}: {args:?}: {out}"
            );
            // The global exclusion was stored, and then taken back.
            let global_text = fs::read_to_string(&global_file).unwrap();
            assert_eq!(
                global_text.contains("wide.example:443"),
                held,
                "{what}: {args:?}: {global_text}"
            );
        }
        // The global commands worked for the other project too: a yard made there later reaches
        // the name that `allow --global` put on the global list.
        let b2 = make_yard(&paths, &proj_b, "b2", None);
        assert!(
            load_yard(&paths, &b2)
                .unwrap()
                .rules
                .allowed_servers
                .contains(&srv("wide.example")),
            "{what}"
        );

        // The repair: the file is moved away. Then the project starts again. The yard that was
        // there keeps what its own list excludes; a yard made now reaches what the lists name,
        // because the project has no exclusions any more. So they must be denied again.
        fs::rename(&file, tmp.path().join("moved-away.json")).unwrap();
        assert_eq!(
            load_yard(&paths, &a1).unwrap().rules.allowed_servers,
            vec![srv("public.example")],
            "{what}: the yard starts, and its own exclusions still hold"
        );
        let a2 = make_yard(&paths, &proj_a, "a2", None);
        assert_eq!(
            load_yard(&paths, &a2).unwrap().rules.allowed_servers,
            vec![
                srv("cut.example"),
                srv("public.example"),
                srv("wide.example")
            ],
            "{what}: without its file the project has no exclusion"
        );
        run_deny_command(&paths, "cut.example", false, Some(&proj_a), None).unwrap();
        assert_eq!(
            load_yard(&paths, &a1).unwrap().rules.allowed_servers,
            vec![srv("public.example")]
        );
        assert!(
            !load_yard(&paths, &a2)
                .unwrap()
                .rules
                .allowed_servers
                .contains(&srv("cut.example")),
            "{what}: the exclusion denied again holds in the new yard too"
        );
    }

    // Only the global file stops all projects. The refusal names the file and the reason.
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let paths = SandyardPaths::with_base(tmp.path());
    write_private_file(
        &paths.config_file,
        "allowed_servers = [\"public.example\", \"cut.example\"]\n",
    );
    let proj_a = tmp.path().join("proj-a");
    let proj_b = tmp.path().join("proj-b");
    make_fake_git_repo(&proj_a);
    make_fake_git_repo(&proj_b);
    let a1 = make_yard(&paths, &proj_a, "a1", None);
    let b1 = make_yard(&paths, &proj_b, "b1", None);
    run_deny_command(&paths, "cut.example", false, Some(&proj_a), None).unwrap();
    let global = tmp.path().join("share/sandyard/denials/global.json");
    write_private_file(&global, "{broken");
    let reason = reason_of("{broken");
    for layout in [&a1, &b1] {
        let err = load_yard(&paths, layout).unwrap_err();
        assert_eq!(err.kind, RefusalKind::InvalidRules, "{err}");
        assert_eq!(err.message, reason);
        assert!(err.hint.unwrap().contains("global.json"));
    }
    for args in [
        &["deny", "--global", "other.example"][..],
        &["allow", "--global", "other.example"],
        &["deny", "other.example"],
        &["allow", "cut.example"],
    ] {
        let (code, out, err) = run_sandyard_cli(tmp.path(), &proj_b, args);
        assert_eq!(code, Some(1), "{args:?}: {out}{err}");
        assert!(
            err.contains(&format!("sandyard: refused: invalid-rules\n{reason}\n"))
                && err.contains("global.json")
                && !out.contains("Note: the exclusions of project"),
            "{args:?}: {out}{err}"
        );
    }
}

/// A `deny` that stores the exclusion and then fails at the list of one yard says both: that the
/// exclusion is stored and holds from the next start, and what failed.
#[test]
fn a_deny_that_stores_the_exclusion_and_fails_at_a_yard_says_both() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let paths = SandyardPaths::with_base(tmp.path());
    write_private_file(
        &paths.config_file,
        "allowed_servers = [\"late.example\", \"kept.example\"]\n",
    );
    let proj = tmp.path().join("proj");
    make_fake_git_repo(&proj);
    let y1 = make_yard(&paths, &proj, "y1", None);
    let y2 = make_yard(&paths, &proj, "y2", None);
    let reaches = |layout: &YardLayout| {
        load_yard(&paths, layout)
            .unwrap()
            .rules
            .allowed_servers
            .clone()
    };
    // The control: without the exclusion both yards reach the server.
    for layout in [&y1, &y2] {
        assert!(reaches(layout).contains(&srv("late.example")));
    }
    // `y1` cannot be written to.
    chmod(&y1.yard_dir, 0o500);
    let (code, out, err) = run_sandyard_cli(tmp.path(), &proj, &["deny", "late.example"]);
    chmod(&y1.yard_dir, 0o700);
    assert_eq!(code, Some(1), "{out}{err}");
    assert!(
        err.contains("sandyard: refused: unsafe-folder\n")
            && err.contains("The exclusion of late.example:443 is stored, so it holds from the next start of every yard of this project, and of yards made later, but the own rules of these yards could not be changed: yard y1 ("),
        "{err}"
    );
    assert!(out.is_empty(), "nothing was denied in full: {out}");
    // It holds: from the next start neither yard reaches the server, and the list of the yard
    // that could be written names the server no more.
    for layout in [&y1, &y2] {
        assert!(
            !reaches(layout).contains(&srv("late.example")),
            "{}",
            layout.yard_id
        );
    }
    assert!(y2.yard_rules_file.exists(), "the list of y2 was changed");
    assert!(
        !y1.yard_rules_file.exists(),
        "the list of y1 could not be changed"
    );

    // Once the yard can be written to again, the same command ends well.
    let (code, out, err) = run_sandyard_cli(tmp.path(), &proj, &["deny", "late.example"]);
    assert_eq!(
        (code, out.as_str()),
        (Some(0), "Denied: late.example:443\n"),
        "{err}"
    );
    assert!(
        y1.yard_rules_file.exists(),
        "the list of y1 was changed this time"
    );
    assert!(!reaches(&y1).contains(&srv("late.example")));

    // For one yard only, nothing is stored when the list of that yard cannot be changed. So the
    // answer does not say that an exclusion is stored.
    chmod(&y1.yard_dir, 0o500);
    let (code, _, err) = run_sandyard_cli(
        tmp.path(),
        &proj,
        &["deny", "--yard", "y1", "ownlate.example"],
    );
    chmod(&y1.yard_dir, 0o700);
    assert_eq!(code, Some(1));
    assert!(
        err.contains("Could not update rules for ownlate.example:443 in: yard y1 (")
            && !err.contains("is stored"),
        "{err}"
    );
    assert!(!y1.yard_dir.join("denials.json").exists());

    // The same for `--global`: the exclusion is stored first, so it holds for every yard.
    chmod(&y1.yard_dir, 0o500);
    let (code, _, err) = run_sandyard_cli(tmp.path(), &proj, &["deny", "--global", "wide.example"]);
    chmod(&y1.yard_dir, 0o700);
    assert_eq!(code, Some(1));
    assert!(
        err.contains("The exclusion of wide.example:443 is stored, so it holds from the next start of every yard, but the own rules of these yards could not be changed: yard y1 ("),
        "{err}"
    );
    assert!(
        fs::read_to_string(tmp.path().join("share/sandyard/denials/global.json"))
            .unwrap()
            .contains("wide.example:443")
    );
    assert!(
        !reaches(&y2).contains(&srv("wide.example")),
        "the global exclusion holds in the yard that could be written"
    );

    // The note about a project whose file cannot be read comes also when the command then fails.
    let id = identify_project(&proj).unwrap().project_id;
    let file = tmp
        .path()
        .join(format!("share/sandyard/denials/projects/{id}.json"));
    write_private_file(&file, "{broken");
    chmod(&y1.yard_dir, 0o500);
    let (code, out, err) =
        run_sandyard_cli(tmp.path(), &proj, &["deny", "--global", "wider.example"]);
    chmod(&y1.yard_dir, 0o700);
    assert_eq!(code, Some(1), "{out}");
    assert!(
        err.contains("The exclusion of wider.example:443 is stored"),
        "{err}"
    );
    assert!(
        out.starts_with(&format!(
            "Note: the exclusions of project {id} could not be read from {} (",
            file.display()
        )),
        "{out}"
    );
}

/// `allow` that cannot change the list changes nothing: the exclusion still stands, for every yard and for
/// one yard. Otherwise the server would be open from another list although the command has refused.
#[test]
fn an_allow_that_cannot_change_the_list_leaves_the_exclusion() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let paths = SandyardPaths::with_base(tmp.path());
    let good = "allowed_servers = [\"kept.example\"]\n";
    write_private_file(&paths.config_file, good);
    let proj = tmp.path().join("proj");
    make_fake_git_repo(&proj);
    let yard = make_yard(&paths, &proj, "y1", None);
    let cases = [
        (
            &["--global"][..],
            &paths.config_file,
            tmp.path().join("share/sandyard/denials/global.json"),
        ),
        (
            &["--yard", "y1"][..],
            &yard.yard_rules_file,
            yard.yard_dir.join("denials.json"),
        ),
    ];
    for (scope, list, exclusions) in cases {
        let run = |what: &str| {
            let args = [&[what][..], scope, &["shop.example"]].concat();
            run_sandyard_cli(tmp.path(), &proj, &args)
        };
        let (code, out, err) = run("deny");
        assert_eq!(code, Some(0), "{scope:?}: {out}{err}");
        let stored = fs::read_to_string(&exclusions).unwrap();
        assert!(stored.contains("shop.example:443"), "{scope:?}: {stored}");

        let broken = "allowed_servers = [\n";
        write_private_file(list, broken);
        let (code, out, err) = run("allow");
        assert_eq!((code, &*out), (Some(1), ""), "{scope:?}: {err}");
        assert!(
            err.contains("sandyard: refused: invalid-rules\n") && err.contains("Correct "),
            "{scope:?}: {err}"
        );
        assert_eq!(fs::read_to_string(&exclusions).unwrap(), stored);
        assert_eq!(fs::read_to_string(list).unwrap(), broken);

        // The control: with a list that can be changed, both change.
        write_private_file(list, good);
        let (code, out, err) = run("allow");
        assert_eq!(code, Some(0), "{scope:?}: {out}{err}");
        let left = fs::read_to_string(&exclusions).unwrap();
        assert!(!left.contains("shop.example"), "{scope:?}: {left}");
        assert!(fs::read_to_string(list).unwrap().contains("shop.example"));
    }
}

/// A command that refuses leaves no new folder behind. The folder of the exclusions is made when
/// the first exclusion is stored, and not before.
#[test]
fn a_refused_command_leaves_no_new_folder_behind() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let proj = tmp.path().join("proj");
    make_fake_git_repo(&proj);
    for (cwd, args) in [
        (
            &proj,
            &["deny", "--yard", "no-such-yard", "one.example"][..],
        ),
        (&proj, &["allow", "--yard", "no-such-yard", "one.example"]),
        (&proj, &["allow", "one.example"]),
        (&proj, &["deny", "not a host"]),
        (&proj, &["deny", "--global", "git.sandyard.internal"]),
        (
            &proj,
            &["allow", "--global", "one.example", "--yard", "no-such-yard"],
        ),
    ] {
        let (code, _, err) = run_sandyard_cli(tmp.path(), cwd, args);
        assert_eq!(code, Some(1), "{args:?}: {err}");
        assert!(
            names_in(&tmp.path().join("share")).is_empty(),
            "{args:?} left a folder behind"
        );
    }
    // The control: the first stored exclusion makes the folder.
    let (code, _, err) = run_sandyard_cli(tmp.path(), &proj, &["deny", "--global", "one.example"]);
    assert_eq!(code, Some(0), "{err}");
    let denials = tmp.path().join("share/sandyard/denials");
    assert!(denials.is_dir());
    assert!(
        !denials.join("projects").exists(),
        "`deny --global` stores nothing per project"
    );
}

#[test]
fn a_launch_warns_about_leftover_kept_rules_files_without_refusing() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let paths = SandyardPaths::with_base(tmp.path());
    let proj = tmp.path().join("proj");
    fs::create_dir_all(&proj).unwrap();
    let git = |args: &[&str]| {
        let out = git_helper::git_command(&proj).args(args).output().unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["config", "user.name", "Test"]);
    git(&["config", "user.email", "test@example.invalid"]);
    fs::write(proj.join("README.md"), "hello\n").unwrap();
    git(&["add", "README.md"]);
    git(&["commit", "-q", "-m", "initial"]);

    write_private_file(&paths.config_file, "allowed_servers = []\n");
    drop(sandyard::upgrade::require(&paths).unwrap());
    let yard = make_yard(&paths, &proj, "y1", None);
    let global_kept = paths.config_file.with_file_name(".config.toml.kept");
    let yard_kept = yard.yard_rules_file.with_file_name(".rules.toml.kept");

    let preview = || {
        run_sandyard_cli(
            tmp.path(),
            &proj,
            &["run", "--dry-run", "--yard", "y1", "--", "true"],
        )
    };

    // Neither `.kept` file exists: no warning.
    let (code, _, err) = preview();
    assert_eq!(code, Some(0), "{err}");
    assert!(!err.contains(".kept"), "{err}");

    // Global `.config.toml.kept` warns and still succeeds.
    write_private_file(&global_kept, "allowed_servers = [\"one.example\"]\n");
    let (code, _, err) = preview();
    assert_eq!(code, Some(0), "{err}");
    assert!(err.contains("sandyard: warning:"), "{err}");
    assert!(err.contains(&format!("{global_kept:?}")), "{err}");
    assert!(err.contains("Compare it with"), "{err}");
    assert!(!err.contains(&format!("{yard_kept:?}")), "{err}");

    // Both global and yard `.kept` files warn.
    write_private_file(&yard_kept, "allowed_servers = [\"two.example\"]\n");
    let (code, _, err) = preview();
    assert_eq!(code, Some(0), "{err}");
    assert!(err.contains(&format!("{global_kept:?}")), "{err}");
    assert!(err.contains(&format!("{yard_kept:?}")), "{err}");

    // Yard `.rules.toml.kept` only.
    fs::remove_file(&global_kept).unwrap();
    let (code, _, err) = preview();
    assert_eq!(code, Some(0), "{err}");
    assert!(!err.contains(&format!("{global_kept:?}")), "{err}");
    assert!(err.contains(&format!("{yard_kept:?}")), "{err}");

    // Redirecting stderr to `/dev/full` must not panic or prevent the dry-run plan on stdout.
    let full = OpenOptions::new().write(true).open("/dev/full").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_sandyard"))
        .current_dir(&proj)
        .env("XDG_CONFIG_HOME", tmp.path().join("config"))
        .env("XDG_DATA_HOME", tmp.path().join("share"))
        .env("XDG_STATE_HOME", tmp.path().join("state"))
        .env("XDG_RUNTIME_DIR", tmp.path().join("run"))
        .args(["run", "--dry-run", "--yard", "y1", "--", "true"])
        .stderr(Stdio::from(full))
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let shown = String::from_utf8(out.stdout).unwrap();
    assert!(shown.contains("y1"), "{shown}");
}
