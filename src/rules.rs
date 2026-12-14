//! Global and per-yard TOML rules, validation, checksums, and `sandyard allow`.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{ErrorKind, Read, Write};
use std::net::IpAddr;
use std::ops::Range;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;
use sha2::{Digest, Sha256};
use toml::{Spanned, Table, Value};

use crate::cli::{parse_byte_size, parse_cpus, parse_duration_secs};
use crate::folders::{
    anchor, at, child, ensure_private_dir, error, only_ours, owned, pinned, private, refuse,
    trusted,
};
use crate::types::{
    AllowedServer, EffectiveRules, PresetSpec, Refusal, RefusalKind, Rules, RunOverrides,
    SandyardPaths, SandyardResult, YardId,
};

/// Smallest allowed per-yard memory limit (256 MiB).
pub const MIN_MEMORY_BYTES: u64 = 256 * 1024 * 1024;
/// Smallest allowed per-yard process/thread limit.
pub const MIN_MAX_PROCESSES: u32 = 64;
/// Largest allowed CPU quota percentage (1024 CPUs).
pub const MAX_CPU_QUOTA_PERCENT: u32 = 102_400;

const MAX_RULES_FILE_BYTES: u64 = 1024 * 1024;

macro_rules! bad {
    ($($t:tt)+) => { return Err(Refusal::new(RefusalKind::InvalidRules, format!($($t)+))) };
}

/// Loads global and per-yard TOML rule files, merges preset defaults and run overrides,
/// validates every field, and computes the canonical SHA-256 checksum.
pub fn load_effective_rules(
    paths: &SandyardPaths,
    yard_rules_file: Option<&Path>,
    preset: Option<&PresetSpec>,
    overrides: &RunOverrides,
) -> SandyardResult<EffectiveRules> {
    let mut rules = Rules::default();
    load_file(&mut rules, &paths.config_file, false)?;
    if let Some(file) = yard_rules_file {
        load_file(&mut rules, file, true)?;
    }
    for s in preset.into_iter().flat_map(|p| &p.default_servers) {
        let server = validate_server_target(&s.to_string())?;
        rules.allowed_servers.push(server);
    }
    let l = &mut rules.limits;
    l.memory_bytes = overrides.memory_bytes.unwrap_or(l.memory_bytes);
    l.max_processes = overrides.max_processes.unwrap_or(l.max_processes);
    l.cpu_quota_percent = overrides.cpu_quota_percent.unwrap_or(l.cpu_quota_percent);
    l.runtime_limit_secs = overrides.runtime_limit_secs.unwrap_or(l.runtime_limit_secs);
    canonicalize(&mut rules);
    check_limits(&rules)?;
    Ok(EffectiveRules {
        checksum_sha256: checksum_effective_rules(&rules)?,
        preset: preset.map(|p| p.kind),
        rules,
    })
}

/// Parses and validates a TOML rules document, rejecting unknown keys, wildcards,
/// IP addresses, port 80, and invalid limits.
pub fn parse_rules_toml(input: &str) -> SandyardResult<Rules> {
    let mut rules = Rules::default();
    apply_toml(&mut rules, input, false)?;
    Ok(rules)
}

/// Validates a `NAME` or `NAME:PORT` target string (default port 443, port 80 refused).
pub fn validate_server_target(raw: &str) -> SandyardResult<AllowedServer> {
    if raw.contains('*') {
        bad!("Wildcards are not allowed: {raw:?}");
    }
    let (name, port) = raw.split_once(':').unwrap_or((raw, "443"));
    let port = match port.parse::<u16>() {
        Ok(80) => bad!("Port 80 (plain HTTP) is refused: {raw:?}"),
        // The comparison refuses other spellings of a number, such as `+443` and `0443`.
        Ok(n) if n != 0 && n.to_string() == port => n,
        _ => bad!("Not a NAME or NAME:PORT with a port from 1 to 65535: {raw:?}"),
    };
    let low = name.to_ascii_lowercase();
    let host = low.strip_suffix('.').unwrap_or(&low);
    let label_ok = |l: &str| {
        let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
        (1..=63).contains(&l.len())
            && l.bytes().all(plain)
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    if host.len() > 253 || !host.split('.').all(label_ok) {
        bad!("Not a valid server name: {raw:?}");
    }
    // Every spelling of an IPv4 address (`127.1`, `0x7f.0x`, `017700000001`) has a last part
    // that starts with a digit. No top-level domain does.
    let last = host.rsplit('.').next().unwrap_or_default();
    if last.starts_with(|c: char| c.is_ascii_digit()) {
        bad!("A name is needed here and not an address: {raw:?}");
    }
    // `systemd-resolved` ignores `LOCALDOMAIN` and appends search domains to single-label names.
    if !host.contains('.') {
        bad!(
            "A full name with a dot is needed, because a search domain can turn a short one into another server: {raw:?}"
        );
    }
    Ok(AllowedServer {
        host: host.to_owned(),
        port,
    })
}

/// Whether the list allows this server. The filter decides with it, and the hints ask the same
/// question. `host` is the name that [`validate_server_target`] returns.
pub fn is_listed(servers: &[AllowedServer], host: &str, port: u16) -> bool {
    servers.iter().any(|s| s.host == host && s.port == port)
}

/// Atomically adds a validated server entry to `rules_file` (temp file + rename)
/// so it takes effect from the next start.
pub fn allow_server(rules_file: &Path, target: &str) -> SandyardResult<AllowedServer> {
    let server = validate_server_target(target)?;
    let dir = open_dir(rules_file, false, true).map_err(at(rules_file))?;
    let dir = dir.ok_or_else(|| internal("The folder of the rules is missing."))?;
    write_allowed(&dir, rules_file, &server, None, || Ok(()))?;
    Ok(server)
}

/// Implements the `sandyard allow` CLI command.
pub fn run_allow_command(
    paths: &SandyardPaths,
    target: &str,
    project: Option<&Path>,
    yard: Option<&YardId>,
    global: bool,
) -> SandyardResult<AllowedServer> {
    if global {
        if yard.is_some() || project.is_some() {
            bad!("--global cannot be combined with --yard or --project.");
        }
        return allow_server(&paths.config_file, target);
    }
    let server = validate_server_target(target)?;
    let project = crate::yards::identify_project(project.unwrap_or(Path::new(".")))?;
    let mut global_rules = Rules::default();
    load_file(&mut global_rules, &paths.config_file, false)?;
    let inherited = Some(&global_rules.allowed_servers[..]);
    crate::yards::edit_existing_yard(paths, &project, yard, |dir, layout| {
        write_allowed(dir, &layout.yard_rules_file, &server, inherited, || Ok(()))
    })?;
    Ok(server)
}

/// Computes the lowercase hex SHA-256 checksum over the effective rules.
/// Equal rules have equal checksums, in whatever order and spelling they were written.
pub fn checksum_effective_rules(rules: &Rules) -> SandyardResult<String> {
    let mut rules = rules.clone();
    canonicalize(&mut rules);
    let bytes = serde_json::to_vec(&rules).map_err(internal)?;
    Ok(format!("{:x}", Sha256::digest(&bytes)))
}

fn internal(e: impl std::fmt::Display) -> Refusal {
    Refusal::new(RefusalKind::InternalError, e.to_string())
}

/// The limits are tables here and not structs, because serde also fills a struct from a list.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDoc {
    allowed_servers: Option<Spanned<Vec<Spanned<String>>>>,
    own_addresses: Option<Vec<String>>,
    tool_dirs: Option<Vec<String>>,
    limits: Option<Table>,
    shared: Option<Table>,
}

/// Where a file has its server list: the list with its brackets, and the last entry.
struct ListPlace {
    list: Range<usize>,
    last: Option<Range<usize>>,
}

/// Puts the settings of one file over `rules` and checks the result.
fn apply_toml(rules: &mut Rules, text: &str, is_yard: bool) -> SandyardResult<Option<ListPlace>> {
    if text.len() as u64 > MAX_RULES_FILE_BYTES {
        bad!("Rules file exceeds {MAX_RULES_FILE_BYTES} bytes.");
    }
    let raw: RawDoc = match toml::from_str(text) {
        Ok(raw) => raw,
        Err(e) => bad!("Invalid TOML rules: {e}"),
    };
    if is_yard && raw.shared.is_some() {
        bad!("[shared] limits are only allowed in the global config file.");
    }
    let mut place = None;
    if let Some(list) = raw.allowed_servers {
        place = Some(ListPlace {
            list: list.span(),
            last: list.get_ref().last().map(Spanned::span),
        });
        let entries = list.get_ref().iter();
        rules.allowed_servers = entries
            .map(|entry| validate_server_target(entry.get_ref()))
            .collect::<Result<_, _>>()?;
    }
    for entry in raw.own_addresses.into_iter().flatten() {
        let Ok(ip) = entry.parse::<IpAddr>() else {
            bad!("Invalid IP: {entry:?}");
        };
        rules.own_addresses.push(ip);
    }
    if let Some(list) = raw.tool_dirs {
        for entry in &list {
            let up = Path::new(entry)
                .components()
                .any(|c| c == Component::ParentDir);
            if !entry.starts_with('/') || up || entry.contains(|c: char| c.is_ascii_control()) {
                bad!("Invalid tool_dirs path: {entry:?}");
            }
        }
        rules.tool_dirs = list.into_iter().map(PathBuf::from).collect();
    }
    for (table, entries) in [("limits", raw.limits), ("shared", raw.shared)] {
        for (key, value) in entries.into_iter().flatten() {
            let key = format!("{table}.{key}");
            if let Err(e) = set_limit(rules, &key, &value) {
                bad!("{key:?}: {}", e.message);
            }
        }
    }
    canonicalize(rules);
    check_limits(rules)?;
    Ok(place)
}

fn set_limit(rules: &mut Rules, key: &str, value: &Value) -> SandyardResult<()> {
    let l = &mut rules.limits;
    // A number without quotes has no unit, so the two parsers refuse it like any other.
    let text = value
        .as_str()
        .map_or_else(|| value.to_string(), str::to_owned);
    let number = value.as_float().or(value.as_integer().map(|n| n as f64));
    match key {
        "limits.memory" => l.memory_bytes = parse_byte_size(&text)?,
        "limits.max_processes" => {
            let Some(n) = value.as_integer().and_then(|n| n.try_into().ok()) else {
                bad!("This must be a whole number such as 256, and not negative: {value}");
            };
            l.max_processes = n;
        }
        "limits.cpus" => l.cpu_quota_percent = parse_cpus(number.unwrap_or(f64::NAN))?,
        "limits.time_limit" => l.runtime_limit_secs = parse_duration_secs(&text)?,
        "limits.tmp_size" => l.tmpfs_size_bytes = parse_byte_size(&text)?,
        "limits.disk_reserve" => rules.disk_reserve_bytes = parse_byte_size(&text)?,
        "shared.memory" => rules.shared_memory_limit_bytes = Some(parse_byte_size(&text)?),
        "shared.cpus" => {
            rules.shared_cpu_quota_percent = Some(parse_cpus(number.unwrap_or(f64::NAN))?);
        }
        _ => bad!("Unknown key."),
    }
    Ok(())
}

/// Gives equal rules one form: one spelling for each path, sorted lists, nothing twice.
fn canonicalize(rules: &mut Rules) {
    for dir in &mut rules.tool_dirs {
        *dir = dir.components().collect();
    }
    rules.allowed_servers.sort();
    rules.allowed_servers.dedup();
    rules.own_addresses.sort();
    rules.own_addresses.dedup();
    rules.tool_dirs.sort();
    rules.tool_dirs.dedup();
}

fn check_limits(rules: &Rules) -> SandyardResult<()> {
    let l = &rules.limits;
    let shared_memory = rules.shared_memory_limit_bytes.unwrap_or(MIN_MEMORY_BYTES);
    if l.memory_bytes.min(shared_memory) < MIN_MEMORY_BYTES {
        bad!("Memory limits must be at least 256 MiB.");
    }
    if l.max_processes < MIN_MAX_PROCESSES {
        bad!("Process limit must be at least {MIN_MAX_PROCESSES}.");
    }
    if !(1..=MAX_CPU_QUOTA_PERCENT).contains(&l.cpu_quota_percent) {
        bad!("CPU quota must be 1..={MAX_CPU_QUOTA_PERCENT}%.");
    }
    if l.runtime_limit_secs == 0 || l.tmpfs_size_bytes == 0 || rules.disk_reserve_bytes == 0 {
        bad!("Time limit, tmp_size, and disk_reserve must be greater than zero.");
    }
    Ok(())
}

/// Puts the settings of `file` over `rules`. A file that does not exist changes nothing.
fn load_file(rules: &mut Rules, file: &Path, is_yard: bool) -> SandyardResult<()> {
    let read = || match open_dir(file, is_yard, false)? {
        Some(dir) => read_rules(&dir, file, is_yard),
        None => Ok(None),
    };
    if let Some(text) = read().map_err(at(file))? {
        apply_toml(rules, &text, is_yard).map_err(|e| e.with_hint(format!("Correct {file:?}.")))?;
    }
    Ok(())
}

/// Opens the folder of a rules file. The folder of a yard must exist, be private and have no
/// link in its path. The folder of the rules for all yards is the owner's own: it may be
/// missing, and it may lie behind a link. A broken link is an error and never "no rules".
/// Others must not be able to exchange any folder on the way.
fn open_dir(file: &Path, is_yard: bool, create: bool) -> SandyardResult<Option<File>> {
    let (Some(parent), Some(_)) = (file.parent(), file.file_name()) else {
        return Err(refuse("expected the path of a file"));
    };
    if is_yard {
        let dir = anchor(parent)?;
        private(&dir)?;
        trusted(parent)?;
        return Ok(Some(dir));
    }
    let mut existing = parent;
    while let Err(e) = existing.symlink_metadata() {
        let above = existing.parent();
        let above = above.filter(|_| e.kind() == ErrorKind::NotFound);
        existing = above.ok_or_else(|| error(e))?;
    }
    let missing = parent.strip_prefix(existing).map_err(refuse)?;
    let real = trusted(existing)?.join(missing);
    if existing != parent {
        if !create {
            return Ok(None);
        }
        ensure_private_dir(&real)?;
    }
    let dir = anchor(&real)?;
    owned(&dir.metadata().map_err(error)?)?;
    Ok(Some(dir))
}

/// Nobody else may write to the file. The one of a yard is exactly as Sandyard makes it.
fn check_access(f: &File, is_yard: bool) -> SandyardResult<()> {
    let m = f.metadata().map_err(error)?;
    owned(&m)?;
    let mode = m.mode() & 0o7777;
    if !only_ours(&m, None) {
        return Err(refuse(format!("others can write here (mode {mode:04o})")));
    }
    if is_yard && (mode != 0o600 || m.nlink() != 1) {
        return Err(refuse("expected a private file (0600) with one name"));
    }
    Ok(())
}

fn read_rules(dir: &File, file: &Path, is_yard: bool) -> SandyardResult<Option<String>> {
    let found = match child(dir, Path::new(file.file_name().unwrap_or_default())) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(error(e)),
    };
    if !found.metadata().map_err(error)?.is_file() {
        return Err(refuse("expected regular file"));
    }
    check_access(&found, is_yard)?;
    let mut text = String::new();
    let open = File::open(pinned(&found)).map_err(error)?;
    // One byte more than allowed is enough for `apply_toml` to refuse the file.
    if let Err(e) = open
        .take(MAX_RULES_FILE_BYTES + 1)
        .read_to_string(&mut text)
    {
        bad!("The rules cannot be read: {e}");
    }
    Ok(Some(text))
}

/// Adds `server` to the rules in `text`. Only the list changes: the new entry is inserted
/// into the original text, so every other byte stays. A yard without a list of its own
/// (`inherited` is set for yards) starts with the servers it had before. The second part of
/// the answer says whether the list is new.
fn add_server(
    text: &str,
    server: &AllowedServer,
    inherited: Option<&[AllowedServer]>,
) -> SandyardResult<(String, bool)> {
    let is_yard = inherited.is_some();
    let mut old = Rules::default();
    let place = apply_toml(&mut old, text, is_yard)?;
    let is_new_list = place.is_none();
    if is_new_list {
        old.allowed_servers = inherited.unwrap_or_default().to_vec();
    } else if old.allowed_servers.contains(server) {
        return Ok((text.to_owned(), false));
    }
    old.allowed_servers.push(server.clone());
    canonicalize(&mut old);

    let quote = |s: &AllowedServer| format!("\"{}\"", s.to_string().trim_end_matches(":443"));
    let new = quote(server);
    let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let mut out = text.to_owned();
    if let Some(ListPlace { list, last }) = place {
        let close = list.end - 1;
        let line_start = |at: usize| text[..at].rfind('\n').map_or(0, |i| i + 1);
        let line = line_start(close);
        if line > list.start && text[line..close].trim().is_empty() {
            // The closing bracket has its own line. The new entry gets one too, above it.
            let (mut indent, mut missing_comma) = ("  ", None);
            if let Some(last) = last {
                let entry_line = &text[line_start(last.start)..last.start];
                indent = &entry_line[..entry_line.len() - entry_line.trim_start().len()];
                let mut after = text[last.end..close].lines();
                let comma = after.any(|l| l.split('#').next().is_some_and(|l| l.contains(',')));
                missing_comma = (!comma).then_some(last.end);
            }
            out.insert_str(line, &format!("{indent}{new},{newline}"));
            if let Some(at) = missing_comma {
                out.insert(at, ',');
            }
        } else {
            let before = text[..close].trim_end();
            let separator = match before.as_bytes().last() {
                Some(b'[') => "",
                Some(b',') => " ",
                _ => ", ",
            };
            out.insert_str(before.len(), &format!("{separator}{new}"));
        }
    } else {
        // The top is the one place that is never inside a table. A byte order mark stays first.
        let top = if text.starts_with('\u{feff}') { 3 } else { 0 };
        let all: Vec<_> = old.allowed_servers.iter().map(quote).collect();
        let line = format!("allowed_servers = [{}]{newline}", all.join(", "));
        out.insert_str(top, &line);
    }
    check_edit(text, &out, &old.allowed_servers, is_yard)?;
    Ok((out, is_new_list))
}

/// The new text must have exactly `servers`, and every other setting as it stood before.
/// The documents are compared and not the rules, because in a yard a missing setting and one
/// with the built-in value are two different things.
fn check_edit(
    old: &str,
    new: &str,
    servers: &[AllowedServer],
    is_yard: bool,
) -> SandyardResult<()> {
    let mut rules = Rules::default();
    apply_toml(&mut rules, new, is_yard)?;
    let others = |text: &str| -> SandyardResult<Table> {
        let mut table: Table = text.parse().map_err(internal)?;
        table.remove("allowed_servers");
        Ok(table)
    };
    if rules.allowed_servers != servers || others(old)? != others(new)? {
        return Err(internal(
            "The server could not be added. The rules file is unchanged.",
        ));
    }
    Ok(())
}

/// Replaces `file`, which lies in the opened folder `dir`, with a version that also allows `server`. `after_half` runs when half of
/// the new file is written, so that tests can interrupt it there.
fn write_allowed(
    dir: &File,
    file: &Path,
    server: &AllowedServer,
    inherited: Option<&[AllowedServer]>,
    after_half: impl FnOnce() -> std::io::Result<()>,
) -> SandyardResult<()> {
    let is_yard = inherited.is_some();
    // Opened again, because `dir` can only look up names. The lock on the folder lets one
    // `allow` after the other read and replace the file. It ends with this function.
    let dir = File::open(pinned(dir)).map_err(error)?;
    dir.lock().map_err(error)?;

    let name = file.file_name().unwrap_or_default();
    let mut temp_name = OsString::from(".");
    temp_name.push(name);
    temp_name.push(".tmp");
    let temp = pinned(&dir).join(temp_name);
    // A killed `allow` can leave its file behind.
    if let Err(e) = fs::remove_file(&temp)
        && e.kind() != ErrorKind::NotFound
    {
        return Err(at(file)(error(e)));
    }
    let old = read_rules(&dir, file, is_yard).map_err(at(file))?;
    let (new, is_new_list) = add_server(&old.unwrap_or_default(), server, inherited)
        .map_err(|e| e.with_hint(format!("Correct {file:?}.")))?;

    let replace = || {
        let mut options = OpenOptions::new();
        let mut f = options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        // The umask can take rights away, and then the next start would refuse the file.
        f.set_permissions(Permissions::from_mode(0o600))?;
        let (first, second) = new.as_bytes().split_at(new.len() / 2);
        f.write_all(first)?;
        after_half()?;
        f.write_all(second)?;
        f.sync_all()?;
        fs::rename(&temp, pinned(&dir).join(name))
    };
    if let Err(e) = replace() {
        let _ = fs::remove_file(&temp);
        return Err(internal(format!("{file:?} is unchanged: {e}")));
    }
    if let Err(e) = dir.sync_all() {
        eprintln!("sandyard: warning: {file:?} is changed, but a power loss now may undo it: {e}");
    }
    if is_yard && is_new_list {
        eprintln!("sandyard: note: this yard now has its own allowed_servers list.");
    }
    Ok(())
}

#[cfg(test)]
mod unit_tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::os::unix::process::ExitStatusExt;
    use std::process::{Command, Stdio};

    const HELPER_ENV_FILE: &str = "SANDYARD_TEST_MIDWRITE_RULES_FILE";
    const HELPER_ENV_TARGET: &str = "SANDYARD_TEST_MIDWRITE_TARGET";

    #[test]
    fn mid_write_sigkill_child_helper() {
        let Ok(rules_path) = std::env::var(HELPER_ENV_FILE) else {
            return;
        };
        let target = std::env::var(HELPER_ENV_TARGET).expect("target env var");
        let server = validate_server_target(&target).expect("valid target");
        let dir = File::open(Path::new(&rules_path).parent().unwrap()).unwrap();
        let _ = write_allowed(&dir, Path::new(&rules_path), &server, None, || {
            println!("MIDWRITE_READY");
            let _ = std::io::stdout().flush();
            let mut line = String::new();
            let _ = std::io::stdin().read_line(&mut line);
            Ok(())
        });
    }

    #[test]
    fn an_edit_that_loses_or_changes_anything_else_is_refused() {
        let old = "allowed_servers = ['a.org']\ntool_dirs = []\n[limits]\nmemory = '3GB'\n";
        let servers = ["a.org", "b.org"].map(|s| validate_server_target(s).unwrap());
        let new = old.replace("'a.org'", "'a.org', 'b.org'");
        check_edit(old, &new, &servers, true).expect("the right edit");
        for (what, bad) in [
            ("nothing added", old.to_owned()),
            ("one server too many", new.replace("'b", "'c.org', 'b")),
            ("a server lost", new.replace("'a.org', ", "")),
            ("an empty list lost", new.replace("tool_dirs = []\n", "")),
            ("a built-in value lost", new.replace("memory = '3GB'\n", "")),
            (
                "an empty table lost",
                new.replace("[limits]\nmemory = '3GB'\n", ""),
            ),
            ("a value changed", new.replace("3GB", "4GB")),
            (
                "a built-in value added",
                format!("{new}max_processes = 256\n"),
            ),
        ] {
            assert_ne!(bad, new, "{what}");
            let err = check_edit(old, &bad, &servers, true).expect_err(what);
            assert_eq!(err.kind, RefusalKind::InternalError, "{what}");
        }
    }

    #[test]
    fn aborted_mid_write_leaves_old_rules_file_complete() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let rules_path = tmp.path().join("rules.toml");
        allow_server(&rules_path, "initial.example.com").expect("write initial");
        let before = fs::read_to_string(&rules_path).expect("read initial");

        let temp_file = tmp.path().join(".rules.toml.tmp");
        let server = validate_server_target("aborted.example.com").unwrap();
        let dir = File::open(tmp.path()).unwrap();
        let err = write_allowed(&dir, &rules_path, &server, None, || {
            assert!(!fs::read(&temp_file).expect("read partial").is_empty());
            Err(std::io::Error::other("simulated abort"))
        })
        .unwrap_err();
        assert_eq!(err.kind, RefusalKind::InternalError);
        assert_eq!(fs::read_to_string(&rules_path).unwrap(), before);
        assert!(!temp_file.exists());
    }

    #[test]
    fn sigkill_mid_write_leaves_old_rules_file_complete() {
        if std::env::var_os("GITHUB_ACTIONS").is_none() {
            eprintln!(
                "SKIPPED rules::unit_tests::sigkill_mid_write_leaves_old_rules_file_complete: \
                 process-spawning and SIGKILL tests run only when GITHUB_ACTIONS is set."
            );
            return;
        }

        let tmp = tempfile::tempdir().expect("tempdir");
        let rules_path = tmp.path().join("rules.toml");
        allow_server(&rules_path, "initial.example.com").expect("write initial");
        let before = fs::read_to_string(&rules_path).expect("read initial");

        let _guard = crate::yards::FORK_GUARD.read().unwrap();
        let mut child = Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                "rules::unit_tests::mid_write_sigkill_child_helper",
                "--nocapture",
            ])
            .env(HELPER_ENV_FILE, &rules_path)
            .env(HELPER_ENV_TARGET, "interrupted.example.com")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn child");
        drop(_guard);

        let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
        let mut ready = false;
        let mut line = String::new();
        while reader.read_line(&mut line).expect("read stdout") > 0 {
            // The test runner can print its own words at the start of this line.
            if line.contains("MIDWRITE_READY") {
                ready = true;
                break;
            }
            line.clear();
        }
        assert!(ready, "child must signal MIDWRITE_READY");
        let temp_file = tmp.path().join(".rules.toml.tmp");
        assert!(temp_file.exists());
        assert!(!fs::read(&temp_file).unwrap().is_empty());

        child.kill().expect("SIGKILL child");
        let status = child.wait().expect("wait child");
        assert_eq!(status.signal(), Some(libc::SIGKILL));

        assert_eq!(fs::read_to_string(&rules_path).unwrap(), before);
        assert!(temp_file.exists(), "killed writer leaves fixed .tmp file");

        allow_server(&rules_path, "after-kill.example.com").expect("allow after SIGKILL");
        assert!(
            !temp_file.exists(),
            "next allow cleans up leftover .tmp file"
        );
        let updated = parse_rules_toml(&fs::read_to_string(&rules_path).unwrap()).unwrap();
        assert_eq!(
            updated.allowed_servers,
            vec![
                AllowedServer {
                    host: "after-kill.example.com".to_owned(),
                    port: 443,
                },
                AllowedServer {
                    host: "initial.example.com".to_owned(),
                    port: 443,
                },
            ]
        );
    }
}
