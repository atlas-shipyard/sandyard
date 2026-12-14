//! Integration and security tests for `src/rules.rs`.

use std::ffi::CString;
use std::fs::{self, OpenOptions, TryLockError};
use std::io::Write;
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, chown, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

#[path = "rules/address_like_names.rs"]
mod address_like_names;

use address_like_names::ADDRESS_LIKE_NAMES;
use sandyard::cli::run_with_args;
use sandyard::rules::{
    MIN_MAX_PROCESSES, MIN_MEMORY_BYTES, allow_server, checksum_effective_rules,
    load_effective_rules, parse_rules_toml, run_allow_command, validate_server_target,
};
use sandyard::types::{
    AllowedServer, DEFAULT_CPU_QUOTA_PERCENT, DEFAULT_DISK_RESERVE_BYTES, DEFAULT_MAX_PROCESSES,
    DEFAULT_MEMORY_BYTES, DEFAULT_RUNTIME_LIMIT_SECS, DEFAULT_TMPFS_SIZE_BYTES, EffectiveRules,
    PresetKind, PresetSpec, RefusalKind, Rules, RunOverrides, SandyardPaths, SandyardResult,
    YardId, YardLimits,
};
use sandyard::yards::{
    YardLock, acquire_yard, edit_existing_yard, finalize_staging_yard, find_existing_yard,
    identify_project,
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
    assert_eq!(eff.rules.limits.memory_bytes, DEFAULT_MEMORY_BYTES);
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
        "[limits]\ncpus = 0.005\n",
        "[shared]\ncpus = 0.009\n",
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
# Different formatting, order, and equivalent unit.
tool_dirs = ["/opt/a", "/opt/z"]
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
                max_processes: _,
                cpu_quota_percent: _,
                runtime_limit_secs: _,
                tmpfs_size_bytes: _,
            },
        disk_reserve_bytes: _,
        shared_memory_limit_bytes: _,
        shared_cpu_quota_percent: _,
    } = &a;
    let changes: [fn(&mut Rules); 13] = [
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
    assert_eq!(sums.len(), 14, "each change must give its own checksum");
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
        assert_eq!(allowed.expect_err(what).kind, RefusalKind::UnsafeFolder);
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
            .starts_with("sandyard: refused: invalid-rules\n")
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
