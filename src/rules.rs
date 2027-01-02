//! Global and per-yard TOML rules, validation, checksums, and `sandyard allow`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, File, OpenOptions, Permissions, TryLockError};
use std::io::{ErrorKind, Read, Write};
use std::net::IpAddr;
use std::ops::Range;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use toml::{Spanned, Table, Value};

use crate::cli::{parse_byte_size, parse_cpus, parse_duration_secs};
use crate::escape::escape_untrusted;
use crate::folders::{
    anchor, at, child, ensure_private_dir, error, only_ours, owned, pinned, private, refuse,
    trusted,
};
use crate::printed;
use crate::routes::is_route_name;
use crate::types::{
    AllowedServer, DEFAULT_LOG_NAME_MAX_CHARS, EffectiveRules, PresetSpec, ProjectIdentity,
    ProjectRules, Refusal, RefusalKind, Rules, RunOverrides, SandyardPaths, SandyardResult, YardId,
    YardLayout, YardLimits, shown_path,
};
use crate::yards::MatchedYard;

/// Smallest allowed per-yard memory limit (256 MiB).
pub const MIN_MEMORY_BYTES: u64 = 256 * 1024 * 1024;
/// Smallest allowed per-yard process/thread limit.
pub const MIN_MAX_PROCESSES: u32 = 64;
/// Largest allowed CPU quota percentage (1024 CPUs).
pub const MIN_CPU_QUOTA_PERCENT: u32 = 10;
pub const MAX_CPU_QUOTA_PERCENT: u32 = 102_400;

const MAX_RULES_FILE_BYTES: u64 = 1024 * 1024;
const MAX_IDENTITY_BYTES: u64 = 65_536;
const DENIALS_DIR_NAME: &str = "denials";
const GLOBAL_DENIALS_FILE: &str = "global.json";
const PROJECTS_DENIALS_DIR: &str = "projects";
const YARD_DENIALS_FILE: &str = "denials.json";

macro_rules! bad {
    ($($t:tt)+) => { return Err(Refusal::new(RefusalKind::InvalidRules, format!($($t)+))) };
}

/// Scope where a persistent owner server exclusion stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DenialScope {
    Global,
    Project,
    Yard,
}

/// A non-required listed server removed from a run's effective server list by one or more
/// persistent owner exclusions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExcludedServer {
    pub server: AllowedServer,
    pub scopes: Vec<DenialScope>,
}

/// Whether server resolution runs for a new launch (which refuses denied required preset servers
/// unless served by an active key route) or for a reload of an already-running yard (which only
/// subtracts denied servers without failing the run).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerResolveMode<'a> {
    Launch {
        active_key_servers: &'a [AllowedServer],
    },
    Reload,
}

/// Inputs to common server resolution across launch and reload.
#[derive(Debug, Clone)]
pub struct ServerResolutionInput<'a> {
    pub paths: &'a SandyardPaths,
    pub project_id: Option<&'a str>,
    pub yard_id: Option<&'a YardId>,
    pub yard_rules_file: Option<&'a Path>,
    /// Approved project `.sandyard.toml` `allowed_servers`, unioned before subtracting exclusions.
    pub project_servers: &'a [AllowedServer],
    pub preset: Option<&'a PresetSpec>,
    pub mode: ServerResolveMode<'a>,
}

/// Resolved effective server list and every listed or preset server removed by exclusions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedServers {
    pub allowed_servers: Vec<AllowedServer>,
    pub excluded: Vec<ExcludedServer>,
}

impl ResolvedServers {
    /// One-line start summary note when servers were taken off by persistent owner exclusions
    /// (`None` when none were taken off).
    pub fn excluded_notice_line(&self) -> Option<String> {
        excluded_notice_line(&self.excluded)
    }
}

/// The one line that a start says about listed servers that the owner's exclusions took off
/// (`None` when none were).
pub fn excluded_notice_line(excluded: &[ExcludedServer]) -> Option<String> {
    if excluded.is_empty() {
        return None;
    }
    let items: Vec<String> = excluded
        .iter()
        .map(|entry| {
            let scopes: Vec<&str> = entry
                .scopes
                .iter()
                .map(|scope| match scope {
                    DenialScope::Global => "global",
                    DenialScope::Project => "project",
                    DenialScope::Yard => "yard",
                })
                .collect();
            format!("{} ({})", entry.server, scopes.join(", "))
        })
        .collect();
    Some(format!("Excluded by owner denial: {}.", items.join(", ")))
}

/// The line of a start about the servers that the owner's exclusions took off its list. A key
/// route does not end with an exclusion, so the line also names each key that still reaches one,
/// and how to end its grant for this project: `key rm` would take it from every project.
pub(crate) fn start_notice(
    excluded: &[ExcludedServer],
    key_routes: &[(String, AllowedServer)],
) -> Option<String> {
    let mut line = excluded_notice_line(excluded)?;
    for (key, server) in key_routes {
        if excluded.iter().any(|entry| entry.server == *server) {
            line.push_str(&format!(
                " This yard still reaches {server} through the key route of key {key}, until you \
                 run `{} -- {key}`.",
                printed::in_project("sandyard key revoke")
            ));
        }
    }
    Some(line)
}

/// Common server resolver for launch and reload: unions approved project servers with the
/// effective global/yard server list and preset defaults, subtracts persistent yard, project, and
/// global exclusions last, and refuses denied required preset servers on launch (unless served by
/// an active key route).
pub fn resolve_servers(input: &ServerResolutionInput<'_>) -> SandyardResult<ResolvedServers> {
    let mut rules = Rules::default();
    load_file(&mut rules, &input.paths.config_file, false)?;
    if let Some(file) = input.yard_rules_file {
        load_file(&mut rules, file, true)?;
    }
    resolve_servers_with_base(
        input.paths,
        &rules.allowed_servers,
        input.project_servers,
        input.preset,
        input.project_id,
        input.yard_id,
        input.yard_rules_file,
        input.mode,
        DENIALS_LOCK_WAIT,
    )
    .map(|(resolved, _)| resolved)
}

/// Loads global and per-yard TOML rule files, merges preset defaults and run overrides,
/// subtracts persistent owner exclusions, validates every field, and computes the canonical
/// SHA-256 checksum. It knows no project, whose settings could add something or whose key could
/// serve the preset; a start asks [`load_rules_of_a_start`].
pub fn load_effective_rules(
    paths: &SandyardPaths,
    yard_rules_file: Option<&Path>,
    preset: Option<&PresetSpec>,
    overrides: &RunOverrides,
) -> SandyardResult<EffectiveRules> {
    let active_key_servers = &[];
    let mode = ServerResolveMode::Launch { active_key_servers };
    let (project, wait) = (&ProjectRules::default(), DENIALS_LOCK_WAIT);
    read_effective_rules(
        paths,
        yard_rules_file,
        None,
        preset,
        project,
        overrides,
        mode,
        wait,
    )
    .map(|(rules, _, _)| rules)
}

/// The rules as the owner's files have them, for what does not ask about servers, such as the
/// limits and the disk reserve. Exclusions that cannot be read stop a start, and not this.
pub(crate) fn load_rules_of_the_files(
    paths: &SandyardPaths,
    yard_rules_file: Option<&Path>,
) -> SandyardResult<Rules> {
    let mut rules = Rules::default();
    load_file(&mut rules, &paths.config_file, false)?;
    if let Some(file) = yard_rules_file {
        load_file(&mut rules, file, true)?;
    }
    canonicalize(&mut rules);
    check_limits(&rules)?;
    Ok(rules)
}

/// The same for a start, and with it the servers that the owner's exclusions took off its list,
/// so that the start can say what it took off. A start never goes on without a server that its
/// preset needs. Only a key that this very run gets a route for takes the place of one: granted
/// to its project, and not among `skip_keys`. `settings` is what the approved settings of the
/// project add.
///
/// The yard's rules file names its project. A yard that does not exist yet has no file, and
/// `None` here: then the exclusions of `project` still apply.
pub fn load_rules_of_a_start(
    paths: &SandyardPaths,
    yard_rules_file: Option<&Path>,
    preset: Option<&PresetSpec>,
    settings: &ProjectRules,
    overrides: &RunOverrides,
    project: &ProjectIdentity,
    skip_keys: &[String],
) -> SandyardResult<(EffectiveRules, Vec<ExcludedServer>)> {
    let served = match preset {
        Some(spec) => crate::routes::server_of_preset_key(paths, project, spec.kind, skip_keys)?,
        None => None,
    };
    let active_key_servers = served.as_slice();
    let mode = ServerResolveMode::Launch { active_key_servers };
    let wait = DENIALS_LOCK_WAIT;
    let (rules, excluded, _) = read_effective_rules(
        paths,
        yard_rules_file,
        Some(&project.project_id),
        preset,
        settings,
        overrides,
        mode,
        wait,
    )?;
    for warning in kept_warnings(paths, yard_rules_file) {
        let _ = writeln!(std::io::stderr(), "sandyard: warning: {warning}");
    }
    Ok((rules, excluded))
}

/// The rules of a yard that runs, read again, with the exclusions that stand for its yard. A
/// denied server only leaves the list, also when the preset needs it: the run goes on without
/// it. The exclusions also hold for servers on no list. `settings` is what the project's settings added
/// at the start of this run; their file is never read again. `wait` is how long the caller can
/// stand still while a command of Sandyard changes the exclusions.
pub(crate) fn reload_effective_rules(
    paths: &SandyardPaths,
    yard_rules_file: Option<&Path>,
    preset: Option<&PresetSpec>,
    settings: &ProjectRules,
    overrides: &RunOverrides,
    wait: Duration,
) -> SandyardResult<(EffectiveRules, DenialSets)> {
    let mode = ServerResolveMode::Reload;
    read_effective_rules(
        paths,
        yard_rules_file,
        None,
        preset,
        settings,
        overrides,
        mode,
        wait,
    )
    .map(|(rules, _, exclusions)| (rules, exclusions))
}

/// Which file it is, who owns it, who may read it, and when it last changed.
pub(crate) type FileStamp = Option<(u64, u64, u32, u32, u32, i64, i64, i64, i64, u64)>;

pub(crate) fn file_stamp(path: &Path) -> FileStamp {
    let m = fs::symlink_metadata(path).ok()?;
    Some((
        m.dev(),
        m.ino(),
        m.mode(),
        m.uid(),
        m.gid(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
        m.len(),
    ))
}

/// A folder whose entries do not decide what is read: which one it is, who owns it, and who may
/// use it. Its new entries, such as the log of a run, change nothing here.
fn folder_stamp(path: Option<&Path>) -> FileStamp {
    let m = fs::symlink_metadata(path?).ok()?;
    Some((m.dev(), m.ino(), m.mode(), m.uid(), m.gid(), 0, 0, 0, 0, 0))
}

/// How many stamps [`rules_stamps`] gives.
pub(crate) const RULES_STAMPS: usize = 14;

/// The files that say which servers a yard may reach, as they are now, without reading them: the
/// global rules, the exclusions for everywhere and for the project, and the rules and exclusions
/// of the yard, before and after it has its final name. After them the folders on the way, so
/// that a change that makes a file unreadable without writing it changes a stamp too. A new entry
/// in the folders of the exclusions changes nothing here: it is another project's exclusion, or a
/// strange file, and neither says anything about this yard.
pub(crate) fn rules_stamps(
    paths: &SandyardPaths,
    project_id: &str,
    staging_dir: Option<&Path>,
    yard_dir: &Path,
) -> [FileStamp; RULES_STAMPS] {
    let denials = paths.yards_dir.with_file_name(DENIALS_DIR_NAME);
    let staging = |name: &str| staging_dir.and_then(|d| file_stamp(&d.join(name)));
    [
        file_stamp(&paths.config_file),
        file_stamp(&denials.join(GLOBAL_DENIALS_FILE)),
        file_stamp(
            &denials
                .join(PROJECTS_DENIALS_DIR)
                .join(format!("{project_id}.json")),
        ),
        staging("rules.toml"),
        staging(YARD_DENIALS_FILE),
        file_stamp(&yard_dir.join("rules.toml")),
        file_stamp(&yard_dir.join(YARD_DENIALS_FILE)),
        folder_stamp(paths.config_file.parent()),
        folder_stamp(denials.parent()),
        folder_stamp(Some(&denials)),
        folder_stamp(Some(&denials.join(PROJECTS_DENIALS_DIR))),
        folder_stamp(staging_dir),
        folder_stamp(yard_dir.parent()),
        folder_stamp(Some(yard_dir)),
    ]
}

/// Puts the limits that `over` names over `limits`.
fn override_limits(limits: &mut YardLimits, over: &RunOverrides) {
    let l = limits;
    l.memory_bytes = over.memory_bytes.unwrap_or(l.memory_bytes);
    l.max_processes = over.max_processes.unwrap_or(l.max_processes);
    l.cpu_quota_percent = over.cpu_quota_percent.unwrap_or(l.cpu_quota_percent);
    l.runtime_limit_secs = over.runtime_limit_secs.unwrap_or(l.runtime_limit_secs);
}

/// From below to above: what is built in, the global rules, the project's settings, the rules of
/// the yard, the options of the start. The exclusions come last of all. `project_id` counts only
/// without `yard_rules_file`, whose yard names its own project.
#[allow(clippy::too_many_arguments)]
fn read_effective_rules(
    paths: &SandyardPaths,
    yard_rules_file: Option<&Path>,
    project_id: Option<&str>,
    preset: Option<&PresetSpec>,
    settings: &ProjectRules,
    overrides: &RunOverrides,
    mode: ServerResolveMode<'_>,
    wait: Duration,
) -> SandyardResult<(EffectiveRules, Vec<ExcludedServer>, DenialSets)> {
    let mut rules = Rules::default();
    load_file(&mut rules, &paths.config_file, false)?;
    override_limits(&mut rules.limits, &settings.limits);
    if let Some(bytes) = settings.tmpfs_size_bytes {
        rules.limits.tmpfs_size_bytes = bytes;
    }
    if let Some(file) = yard_rules_file {
        load_file(&mut rules, file, true)?;
    }
    let (project_id, yard_id) = match yard_rules_file {
        Some(file) => inspect_yard_context_for_rules(file)?,
        None => (project_id.map(str::to_owned), None),
    };
    let (resolved, exclusions) = resolve_servers_with_base(
        paths,
        &rules.allowed_servers,
        &settings.servers,
        preset,
        project_id.as_deref(),
        yard_id.as_ref(),
        yard_rules_file,
        mode,
        wait,
    )?;
    let excluded = resolved.excluded;
    rules.allowed_servers = resolved.allowed_servers;
    override_limits(&mut rules.limits, overrides);
    if overrides
        .memory_bytes
        .is_some_and(|bytes| bytes < MIN_MEMORY_BYTES)
        || settings
            .limits
            .memory_bytes
            .is_some_and(|bytes| bytes < MIN_MEMORY_BYTES)
    {
        bad!("Memory limits must be at least 256 MiB.");
    }
    canonicalize(&mut rules);
    check_limits(&rules)?;
    let effective = EffectiveRules {
        checksum_sha256: checksum_effective_rules(&rules)?,
        preset: preset.map(|p| p.kind),
        rules,
    };
    Ok((effective, excluded, exclusions))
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

/// [`validate_server_target`] for a name on a list of servers: in the rules, in `sandyard allow`
/// and in a preset. A name below `sandyard.internal` is a route of Sandyard, which a run gets from
/// its plan and never from a list, so it is refused here. The filter and nono's profile still
/// check route names with [`validate_server_target`] alone.
pub fn validate_listed_server(raw: &str) -> SandyardResult<AllowedServer> {
    let server = validate_server_target(raw)?;
    if is_route_name(&server.host) {
        bad!(
            "{raw:?} is a name of Sandyard's own routes. A run gets its routes from its plan, never \
             from a list of servers."
        );
    }
    Ok(server)
}

/// Whether the list allows this server. The filter decides with it, and the hints ask the same
/// question. `host` is the name that [`validate_server_target`] returns.
pub fn is_listed(servers: &[AllowedServer], host: &str, port: u16) -> bool {
    servers.iter().any(|s| s.host == host && s.port == port)
}

/// Atomically adds a validated server entry to `rules_file` (temp file + rename)
/// so it takes effect from the next start.
pub fn allow_server(rules_file: &Path, target: &str) -> SandyardResult<AllowedServer> {
    let server = validate_listed_server(target)?;
    let dir = open_dir(rules_file, false, true).map_err(at(rules_file))?;
    let dir = dir.ok_or_else(|| internal("The folder of the rules is missing."))?;
    write_allowed(&dir, rules_file, &server, None, None, || Ok(()))?;
    Ok(server)
}

/// Atomically removes a validated server entry from the global `config_file` if it is present.
/// A missing `config_file` changes nothing and returns `(server, false)`.
pub fn deny_global_server(
    config_file: &Path,
    target: &str,
) -> SandyardResult<(AllowedServer, bool)> {
    let server = validate_listed_server(target)?;
    let Some(dir) = open_dir(config_file, false, false).map_err(at(config_file))? else {
        return Ok((server, false));
    };
    let changed = write_denied(&dir, config_file, &server, None, None, || Ok(()))?;
    Ok((server, changed))
}

/// Loads `allowed_servers` from the global `config.toml` (empty when absent).
pub(crate) fn load_global_allowed_servers(
    paths: &SandyardPaths,
) -> SandyardResult<Vec<AllowedServer>> {
    let mut global_rules = Rules::default();
    load_file(&mut global_rules, &paths.config_file, false)?;
    Ok(global_rules.allowed_servers)
}

/// Atomically removes `server` from a yard's `rules.toml` inside the opened yard folder `dir`,
/// creating a narrower per-yard `allowed_servers` list when `inherited` contains `server`, and
/// optionally persisting a per-yard exclusion in `denials.json` under the same directory lock.
/// For an explicit yard, record what happened to its exclusion even if the list then fails.
/// Until the old exclusions have been read, whether this one stands is unknown.
/// Returns whether `denials.json` or `file` was created or modified.
fn write_denied_yard_with_exclusion(
    yard: &YardId,
    dir: &File,
    file: &Path,
    server: &AllowedServer,
    inherited: &[AllowedServer],
    exclusion: Option<&mut Option<bool>>,
) -> SandyardResult<bool> {
    let locked_dir = File::open(pinned(dir)).map_err(error)?;
    locked_dir.lock().map_err(error)?;
    let yard_dir_path = file.parent().unwrap_or_else(|| Path::new("."));
    // Always verify any existing `denials.json` even on project/global deny so a damaged file
    // cannot go unnoticed.
    let mut current = read_yard_denials_locked(&locked_dir, yard_dir_path)?;
    let mut denial_added = false;
    if let Some(stored) = exclusion {
        if current.insert(server.clone()) {
            *stored = Some(false);
            let denials_path = yard_dir_path.join(YARD_DENIALS_FILE);
            write_denial_set_locked(&locked_dir, &denials_path, &current, || Ok(None))?;
            denial_added = true;
        }
        *stored = Some(true);
    }
    let rules_changed = write_denied_locked(
        &locked_dir,
        file,
        server,
        Some(inherited),
        Some(yard),
        || Ok(()),
    )?;
    Ok(denial_added || rules_changed)
}

/// Atomically removes `server` from a yard's `rules.toml` inside the opened yard folder `dir`,
/// creating a narrower per-yard `allowed_servers` list when `inherited` contains `server`.
/// Returns whether `file` was created or modified.
fn write_denied_yard(
    yard: &YardId,
    dir: &File,
    file: &Path,
    server: &AllowedServer,
    inherited: &[AllowedServer],
) -> SandyardResult<bool> {
    write_denied_yard_with_exclusion(yard, dir, file, server, inherited, None)
}

/// What `sandyard allow` has written, and the yards it must talk about.
pub(crate) enum AllowTargets {
    Global {
        remaining_projects: usize,
        /// Yards that stay closed, because their own list or their own exclusion does not name
        /// the server. A yard that the exclusion of its project keeps closed is not among them:
        /// that exclusion has its own command, which `remaining_projects` names. An error when the
        /// yards could not be listed, so nothing is known about any of them.
        still_closed: SandyardResult<Vec<YardId>>,
        unreadable: Vec<UnreadableExclusions>,
    },
    SingleYard(YardLayout),
    /// The project exclusion is taken back and the project has no yard. `named` says whether the
    /// global list gives the server to a yard that is made later.
    ProjectClearedNoYard {
        named: bool,
    },
    /// The project exclusion is taken back, and the project has several yards. The server was
    /// written into the list of none of them.
    ProjectClearedManyYards {
        yards: Vec<MatchedYard>,
        still_closed: Vec<YardId>,
    },
}

pub(crate) struct AllowWriteResult {
    pub server: AllowedServer,
    pub targets: AllowTargets,
}

/// Implements the `sandyard allow` CLI command (disk update without live run notifications).
pub fn run_allow_command(
    paths: &SandyardPaths,
    target: &str,
    project: Option<&Path>,
    yard: Option<&YardId>,
    global: bool,
) -> SandyardResult<AllowedServer> {
    write_allowed_server_full(paths, target, project, yard, global).map(|res| res.server)
}

/// Writes `target` into the rules of one yard of the project, or into `config.toml` with
/// `global`, clearing the matching exclusion scope under lock and refusing when a wider exclusion
/// still stands.
#[cfg(test)]
pub(crate) fn write_allowed_server(
    paths: &SandyardPaths,
    target: &str,
    project: Option<&Path>,
    yard: Option<&YardId>,
    global: bool,
) -> SandyardResult<(AllowedServer, Option<YardLayout>)> {
    let res = write_allowed_server_full(paths, target, project, yard, global)?;
    let layout = match res.targets {
        AllowTargets::SingleYard(layout) => Some(layout),
        AllowTargets::Global { .. }
        | AllowTargets::ProjectClearedNoYard { .. }
        | AllowTargets::ProjectClearedManyYards { .. } => None,
    };
    Ok((res.server, layout))
}

pub(crate) fn write_allowed_server_full(
    paths: &SandyardPaths,
    target: &str,
    project: Option<&Path>,
    yard: Option<&YardId>,
    global: bool,
) -> SandyardResult<AllowWriteResult> {
    if global {
        if yard.is_some() || project.is_some() {
            bad!("--global cannot be combined with --yard or --project.");
        }
        let server = validate_listed_server(target)?;
        let edit = lock_for_allow(paths, true)?;
        // `allow` only takes exclusions back, so it never makes the folder of the exclusions.
        let denials_lock = lock_denials_exclusive(paths, false)?;
        let store = read_denials_store(denials_lock.as_ref())?;
        let list = || allow_server(&paths.config_file, target).map(|_| Some(&server));
        if let Some(lock) = &denials_lock
            && store.global.contains(&server)
        {
            let mut updated = store.global.clone();
            updated.remove(&server);
            let global_path = lock.dir_path.join(GLOBAL_DENIALS_FILE);
            write_denial_set_locked(&lock.lock_file, &global_path, &updated, list)?;
        } else {
            list()?;
        }
        let remaining_projects = store
            .projects
            .values()
            .filter(|set| set.contains(&server))
            .count();
        let unreadable = store.unreadable;
        drop(denials_lock);
        drop(edit);
        // The lists are written, so a list of yards that cannot be read is a part of the answer and
        // not a refusal.
        let still_closed =
            crate::yards::edit_all_yards(paths, &std::collections::HashSet::new(), |_, _, _| {
                Ok(false)
            })
            .map(|yards| yards_still_closed(paths, &server, &yards, None));
        return Ok(AllowWriteResult {
            server,
            targets: AllowTargets::Global {
                remaining_projects,
                still_closed,
                unreadable,
            },
        });
    }

    let server = validate_listed_server(target)?;
    let project = crate::yards::identify_project(project.unwrap_or(Path::new(".")))?;
    // Without the folder of Sandyard's data there is no yard to write into.
    let _edit = lock_for_allow(paths, false)?;
    let denials_lock = lock_denials_exclusive(paths, false)?;
    let (global_denied, mut project_set) = if let Some(lock) = &denials_lock {
        let mut store = read_denials_store_locked(lock)?;
        store.check_readable(&project.project_id)?;
        let g = store.global.contains(&server);
        let p = store.projects.remove(&project.project_id);
        (g, p)
    } else {
        (false, None)
    };
    let project_denied = project_set
        .as_ref()
        .is_some_and(|set| set.contains(&server));

    if let Some(explicit_yard) = yard {
        if global_denied || project_denied {
            return Err(refuse_wider_exclusion_for_yard(
                &server,
                explicit_yard,
                global_denied,
                project_denied,
            ));
        }
        let mut global_rules = Rules::default();
        load_file(&mut global_rules, &paths.config_file, false)?;
        let inherited = Some(&global_rules.allowed_servers[..]);
        let layout = crate::yards::edit_existing_yard(
            paths,
            &project,
            Some(explicit_yard),
            |dir, layout| {
                write_allowed_and_clear_yard_denial(dir, layout, &server, inherited)?;
                Ok(layout.clone())
            },
        )?;
        drop(denials_lock);
        return Ok(AllowWriteResult {
            server,
            targets: AllowTargets::SingleYard(layout),
        });
    }

    if global_denied {
        let arg = server_cli_arg(&server);
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "{server} is excluded globally, so allowing it in one project cannot open it. Nothing was changed."
            ),
        )
        .with_hint(format!(
            "Take back the global exclusion with `sandyard allow --global {arg}`."
        )));
    }

    let mut global_rules = Rules::default();
    load_file(&mut global_rules, &paths.config_file, false)?;
    let inherited = Some(&global_rules.allowed_servers[..]);

    let mut clear_project_denial = |one: Option<(&File, &YardLayout)>| -> SandyardResult<()> {
        let list = || {
            if let Some((dir, layout)) = one {
                write_allowed_and_clear_yard_denial(dir, layout, &server, inherited)?;
                Ok(Some(&server))
            } else {
                Ok(None)
            }
        };
        if let (Some(lock), Some(current)) = (&denials_lock, &mut project_set)
            && current.remove(&server)
        {
            let (projects_path, projects_dir) = open_or_create_projects_denials_dir(lock)?;
            let projects_lock = File::open(pinned(&projects_dir)).map_err(error)?;
            let file_path = projects_path.join(format!("{}.json", project.project_id));
            write_denial_set_locked(&projects_lock, &file_path, current, list)?;
        } else {
            list()?;
        }
        Ok(())
    };

    match crate::yards::edit_existing_yard(paths, &project, None, |dir, layout| {
        clear_project_denial(Some((dir, layout)))?;
        Ok(layout.clone())
    }) {
        Ok(layout) => {
            drop(denials_lock);
            Ok(AllowWriteResult {
                server,
                targets: AllowTargets::SingleYard(layout),
            })
        }
        Err(err)
            if project_denied
                && err.kind == RefusalKind::InvalidCommand
                && err.message.contains("There is no yard for the project") =>
        {
            clear_project_denial(None)?;
            drop(denials_lock);
            // Even the first start can add servers from the approved project settings.
            let named = inherited.is_some_and(|list| list.contains(&server))
                || approved_servers(paths, &project).contains(&server);
            Ok(AllowWriteResult {
                server,
                targets: AllowTargets::ProjectClearedNoYard { named },
            })
        }
        Err(err)
            if project_denied
                && err.kind == RefusalKind::InvalidCommand
                && err.message.contains("This project has several yards:") =>
        {
            clear_project_denial(None)?;
            let matched = crate::yards::edit_matching_yards(
                paths,
                &project,
                None,
                &std::collections::HashSet::new(),
                false,
                |_, _, _| Ok(false),
            )?;
            drop(denials_lock);
            let servers = approved_servers(paths, &project);
            let still_closed = yards_still_closed(paths, &server, &matched, Some(&servers));
            Ok(AllowWriteResult {
                server,
                targets: AllowTargets::ProjectClearedManyYards {
                    yards: matched,
                    still_closed,
                },
            })
        }
        Err(err) => Err(err),
    }
}

/// What the first step of a global `deny` did.
pub(crate) struct GlobalDenialStart {
    pub server: AllowedServer,
    pub denial_added: bool,
    pub config_changed: bool,
    pub batch: Vec<MatchedYard>,
    /// Project files that could not be read. The global exclusion stands without them, and each
    /// of these projects refuses its own starts until its file is moved away.
    pub unreadable: Vec<UnreadableExclusions>,
}

/// For whom an exclusion holds after `deny` stored it, in the words of the messages.
pub(crate) const HOLDS_FOR_EVERY_YARD: &str = "every yard";
pub(crate) const HOLDS_FOR_PROJECT: &str = "every yard of this project, and of yards made later";

/// `deny` stored the exclusion, and a step after it failed. The owner must hear both, or the
/// refusal sounds as if nothing was denied.
pub(crate) fn exclusion_stored(
    server: &AllowedServer,
    holds_for: &str,
    mut refusal: Refusal,
) -> Refusal {
    refusal.message = format!(
        "The exclusion of {server} is stored, so it holds from the next start of {holds_for}. \
         What failed: {}",
        refusal.message
    );
    refusal
}

/// Persists a global exclusion for `target`, removes it from `config.toml`, and updates Pass 0 of
/// all existing/staging yards under one uninterrupted denials lock.
pub(crate) fn persist_global_denial_and_edit_initial(
    paths: &SandyardPaths,
    target: &str,
    seen_yards: &std::collections::HashSet<YardId>,
) -> SandyardResult<GlobalDenialStart> {
    let server = validate_listed_server(target)?;
    let lock = lock_denials_exclusive(paths, false)?;
    let store = read_denials_store(lock.as_ref())?;
    let (lock, mut store, denial_added) = if store.global.contains(&server) {
        (lock, store, false)
    } else {
        let (held, mut store) = lock_to_store(paths, lock)?;
        let denial_added = store.global.insert(server.clone());
        if denial_added {
            let global_path = held.dir_path.join(GLOBAL_DENIALS_FILE);
            write_denial_set_locked(&held.lock_file, &global_path, &store.global, || Ok(None))?;
        }
        (Some(held), store, denial_added)
    };
    let unreadable = std::mem::take(&mut store.unreadable);
    // From here on the exclusion stands, whatever goes wrong with a list.
    let after = deny_global_server(&paths.config_file, target).and_then(|(_, config_changed)| {
        crate::yards::edit_all_yards(paths, seen_yards, |yard_id, dir, rules_file| {
            write_denied_yard(yard_id, dir, rules_file, &server, &[])
        })
        .map(|batch| (config_changed, batch))
    });
    drop(lock);
    let (config_changed, batch) =
        after.map_err(|e| exclusion_stored(&server, HOLDS_FOR_EVERY_YARD, e))?;
    Ok(GlobalDenialStart {
        server,
        denial_added,
        config_changed,
        batch,
        unreadable,
    })
}

/// Persists a project-wide exclusion for `server`, loads inherited global servers, and updates
/// Pass 0 of matching existing/staging yards under one uninterrupted denials lock.
pub(crate) fn persist_project_denial_and_edit_initial(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    server: &AllowedServer,
    seen_yards: &std::collections::HashSet<YardId>,
) -> SandyardResult<(bool, Vec<AllowedServer>, Vec<MatchedYard>)> {
    validate_project_denial_key(&project.project_id)?;
    let lock = lock_denials_exclusive(paths, false)?;
    let store = read_denials_store(lock.as_ref())?;
    store.check_readable(&project.project_id)?;
    let (lock, denial_added) = if store
        .projects
        .get(&project.project_id)
        .is_some_and(|set| set.contains(server))
    {
        (lock, false)
    } else {
        let (held, store) = lock_to_store(paths, lock)?;
        store.check_readable(&project.project_id)?;
        let mut project_set = store
            .projects
            .get(&project.project_id)
            .cloned()
            .unwrap_or_default();
        let denial_added = project_set.insert(server.clone());
        if denial_added {
            let (projects_path, projects_dir) = open_or_create_projects_denials_dir(&held)?;
            let projects_lock = File::open(pinned(&projects_dir)).map_err(error)?;
            let file_path = projects_path.join(format!("{}.json", project.project_id));
            write_denial_set_locked(&projects_lock, &file_path, &project_set, || Ok(None))?;
        }
        (Some(held), denial_added)
    };
    // From here on the exclusion stands, whatever goes wrong with a list.
    let after = load_global_allowed_servers(paths).and_then(|inherited| {
        crate::yards::edit_matching_yards(
            paths,
            project,
            None,
            seen_yards,
            false,
            |yard_id, dir, rules_file| {
                write_denied_yard(yard_id, dir, rules_file, server, &inherited)
            },
        )
        .map(|batch| (inherited, batch))
    });
    drop(lock);
    let (inherited, batch) = after.map_err(|e| exclusion_stored(server, HOLDS_FOR_PROJECT, e))?;
    Ok((denial_added, inherited, batch))
}

/// Verifies the denials store and runs Pass 0 of `deny --yard Y` under the denials lock so
/// concurrent `allow` / `deny` commands on `Y` follow the same lock hierarchy.
pub(crate) fn persist_yard_denial_and_edit_initial(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: &YardId,
    server: &AllowedServer,
    seen_yards: &std::collections::HashSet<YardId>,
) -> SandyardResult<(Option<bool>, Vec<AllowedServer>, Vec<MatchedYard>)> {
    // `deny --yard` stores nothing in the folder of the exclusions. It takes the lock of the
    // exclusions all the same, so that it never runs beside a start or another `allow` or `deny`,
    // and for that lock the folder is made. The yard has to be found first, so that the refusal
    // for a yard that is not there leaves no new folder behind.
    crate::yards::edit_matching_yards(paths, project, Some(yard), seen_yards, true, |_, _, _| {
        Ok(false)
    })?;
    let lock = lock_denials_exclusive(paths, true)?
        .ok_or_else(|| internal("Could not open Sandyard denials directory."))?;
    read_denials_store_locked(&lock)?.check_readable(&project.project_id)?;
    let inherited = load_global_allowed_servers(paths)?;
    let mut stored = None;
    let batch = crate::yards::edit_matching_yards(
        paths,
        project,
        Some(yard),
        seen_yards,
        true,
        |yard_id, dir, rules_file| {
            write_denied_yard_with_exclusion(
                yard_id,
                dir,
                rules_file,
                server,
                &inherited,
                Some(&mut stored),
            )
        },
    )?;
    drop(lock);
    Ok((stored, inherited, batch))
}

/// Runs a follow-up global `deny` scan pass under the denials lock, stopping immediately if a
/// concurrent `allow --global` already cleared the global exclusion.
pub(crate) fn sync_global_denial_pass(
    paths: &SandyardPaths,
    server: &AllowedServer,
    seen_yards: &std::collections::HashSet<YardId>,
) -> SandyardResult<Option<Vec<MatchedYard>>> {
    let Some(lock) = lock_denials_exclusive(paths, false)? else {
        return Ok(None);
    };
    let store = read_denials_store_locked(&lock)?;
    if !store.global.contains(server) {
        return Ok(None);
    }
    let batch = crate::yards::edit_all_yards(paths, seen_yards, |yard_id, dir, rules_file| {
        write_denied_yard(yard_id, dir, rules_file, server, &[])
    })?;
    drop(lock);
    Ok(Some(batch))
}

/// Runs a follow-up project `deny` scan pass under the denials lock, stopping immediately if a
/// concurrent `allow` already cleared the project exclusion.
pub(crate) fn sync_project_denial_pass(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    server: &AllowedServer,
    seen_yards: &std::collections::HashSet<YardId>,
) -> SandyardResult<Option<Vec<MatchedYard>>> {
    let Some(lock) = lock_denials_exclusive(paths, false)? else {
        return Ok(None);
    };
    let store = read_denials_store_locked(&lock)?;
    if !store
        .projects
        .get(&project.project_id)
        .is_some_and(|set| set.contains(server))
    {
        return Ok(None);
    }
    let inherited = load_global_allowed_servers(paths)?;
    let batch = crate::yards::edit_matching_yards(
        paths,
        project,
        None,
        seen_yards,
        false,
        |yard_id, dir, rules_file| write_denied_yard(yard_id, dir, rules_file, server, &inherited),
    )?;
    drop(lock);
    Ok(Some(batch))
}

/// Computes the lowercase hex SHA-256 checksum over the effective rules.
/// Spelling and the order of sets do not count. The tool search order does.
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
    tool_dirs: Option<Spanned<Vec<Spanned<String>>>>,
    limits: Option<Table>,
    shared: Option<Table>,
}

/// Where a file has its server list: the list with its brackets, and every entry with its span.
struct ListPlace {
    list: Range<usize>,
    entries: Vec<(Range<usize>, AllowedServer)>,
}

pub(crate) const GUARANTEE_OPTION_HINT: &str =
    "This is an option of `sandyard run`, not a setting.";

pub(crate) fn is_guarantee_key(key: &str) -> bool {
    matches!(
        key,
        "guarantee_memory" | "guarantee-memory" | "guaranteed_memory" | "guaranteed-memory"
    )
}

pub(crate) fn unknown_guarantee_field(toml_error: &str) -> bool {
    toml_error
        .split("unknown field `")
        .nth(1)
        .and_then(|rest| rest.split('`').next())
        .is_some_and(is_guarantee_key)
}

/// Puts the settings of one file over `rules` and checks the result.
fn apply_toml(rules: &mut Rules, text: &str, is_yard: bool) -> SandyardResult<Option<ListPlace>> {
    if text.len() as u64 > MAX_RULES_FILE_BYTES {
        bad!("Rules file exceeds {MAX_RULES_FILE_BYTES} bytes.");
    }
    let raw: RawDoc = match toml::from_str(text) {
        Ok(raw) => raw,
        Err(e) => {
            let raw_err = e.to_string();
            let err = Refusal::new(
                RefusalKind::InvalidRules,
                format!("Invalid TOML rules: {raw_err}"),
            );
            return Err(if unknown_guarantee_field(&raw_err) {
                err.with_hint(GUARANTEE_OPTION_HINT)
            } else {
                err
            });
        }
    };
    if is_yard && raw.shared.is_some() {
        bad!("[shared] limits are only allowed in the global config file.");
    }
    let mut place = None;
    if let Some(list) = raw.allowed_servers {
        let list_span = list.span();
        let mut entries = Vec::with_capacity(list.get_ref().len());
        let mut parsed = Vec::with_capacity(list.get_ref().len());
        for entry in list.get_ref() {
            let server = validate_listed_server(entry.get_ref())?;
            entries.push((entry.span(), server.clone()));
            parsed.push(server);
        }
        place = Some(ListPlace {
            list: list_span,
            entries,
        });
        rules.allowed_servers = parsed;
    }
    for entry in raw.own_addresses.into_iter().flatten() {
        let Ok(ip) = entry.parse::<IpAddr>() else {
            bad!("Invalid IP: {entry:?}");
        };
        rules.own_addresses.push(ip);
    }
    if let Some(list) = raw.tool_dirs {
        let list: Vec<String> = list
            .into_inner()
            .into_iter()
            .map(Spanned::into_inner)
            .collect();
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
    let has_yard_memory = raw
        .limits
        .as_ref()
        .is_some_and(|limits| limits.contains_key("memory"));
    for (table, entries) in [("limits", raw.limits), ("shared", raw.shared)] {
        for (key, value) in entries.into_iter().flatten() {
            let key = format!("{table}.{key}");
            if let Err(e) = set_limit(rules, &key, &value) {
                let err =
                    Refusal::new(RefusalKind::InvalidRules, format!("{key:?}: {}", e.message));
                return Err(match e.hint {
                    Some(hint) => err.with_hint(hint),
                    None => err,
                });
            }
        }
    }
    // Only the global file can change the shared limit. Later layers can still set their own.
    if !is_yard && !has_yard_memory && rules.shared_memory_limit_bytes.is_some() {
        rules.limits.memory_bytes = crate::types::usual_memory_bytes(
            crate::budget::host_memory()?,
            rules.shared_memory_limit_bytes,
        );
    }
    if has_yard_memory && rules.limits.memory_bytes < MIN_MEMORY_BYTES {
        bad!("Memory limits must be at least 256 MiB.");
    }
    canonicalize(rules);
    check_limits(rules)?;
    Ok(place)
}

pub fn set_limit(rules: &mut Rules, key: &str, value: &Value) -> SandyardResult<()> {
    let l = &mut rules.limits;
    // A number without quotes has no unit, so the two parsers refuse it like any other.
    let text = value
        .as_str()
        .map_or_else(|| value.to_string(), str::to_owned);
    let number = value.as_float().or(value.as_integer().map(|n| n as f64));
    // A number of processors has no unit, and other limits have quotes.
    let processors = || -> SandyardResult<f64> {
        match number {
            Some(n) => Ok(n),
            None => Err(Refusal::new(
                RefusalKind::InvalidRules,
                format!("This must be a number without quotes, such as 1.5: {value}"),
            )),
        }
    };
    match key {
        "limits.memory" => l.memory_bytes = parse_byte_size(&text)?,
        "limits.max_processes" => {
            let Some(n) = value.as_integer().and_then(|n| n.try_into().ok()) else {
                bad!("This must be a whole number such as 256, and not negative: {value}");
            };
            l.max_processes = n;
        }
        "limits.cpus" => l.cpu_quota_percent = parse_cpus(processors()?)?,
        "limits.time_limit" => l.runtime_limit_secs = parse_duration_secs(&text)?,
        "limits.tmp_size" => l.tmpfs_size_bytes = parse_byte_size(&text)?,
        "limits.disk_reserve" => rules.disk_reserve_bytes = parse_byte_size(&text)?,
        "shared.memory" => rules.shared_memory_limit_bytes = Some(parse_byte_size(&text)?),
        "shared.cpus" => {
            rules.shared_cpu_quota_percent = Some(parse_cpus(processors()?)?);
        }
        _ => {
            let err = Refusal::new(RefusalKind::InvalidRules, "Unknown key.");
            return Err(
                if key
                    .split_once('.')
                    .is_some_and(|(_, k)| is_guarantee_key(k))
                {
                    err.with_hint(GUARANTEE_OPTION_HINT)
                } else {
                    err
                },
            );
        }
    }
    Ok(())
}

/// Gives equal rules one form, keeping the first occurrence of each tool directory.
fn canonicalize(rules: &mut Rules) {
    for dir in &mut rules.tool_dirs {
        *dir = dir.components().collect();
    }
    rules.allowed_servers.sort();
    rules.allowed_servers.dedup();
    rules.own_addresses.sort();
    rules.own_addresses.dedup();
    let mut seen = BTreeSet::new();
    rules.tool_dirs.retain(|dir| seen.insert(dir.clone()));
}

// Linux PID_MAX_LIMIT on the supported 64-bit machines. RuntimeMaxUSec
// also needs room for the service's grace period after the run limit.
const MAX_PROCESSES: u32 = 4 * 1024 * 1024;
const MAX_SECONDS: u64 = u64::MAX / 1_000_000 - crate::service::END_ROOM_SECS;

pub(crate) fn largest_limits() -> String {
    format!(
        "The largest process limit is {MAX_PROCESSES} and the longest time limit is {MAX_SECONDS}s."
    )
}

pub(crate) fn too_little_host_memory(host_bytes: u64) -> Refusal {
    const MIB: u64 = 1024 * 1024;
    Refusal::new(
        RefusalKind::SharedLimitExceeded,
        format!(
            "This computer has only {} MiB of memory, so by default all yards together could use \
             at most {} MiB, and a yard needs at least {} MiB.",
            host_bytes / MIB,
            crate::types::shared_memory(host_bytes) / MIB,
            MIN_MEMORY_BYTES / MIB
        ),
    )
    .with_hint("Use a computer with more memory.")
}

pub fn check_limits(rules: &Rules) -> SandyardResult<()> {
    check_limits_for_host(rules, crate::budget::host_memory().ok())
}

fn check_limits_for_host(rules: &Rules, host: Option<u64>) -> SandyardResult<()> {
    let l = &rules.limits;
    if rules
        .shared_memory_limit_bytes
        .is_some_and(|shared| shared < MIN_MEMORY_BYTES)
    {
        bad!("Memory limits must be at least 256 MiB.");
    }
    if l.memory_bytes < MIN_MEMORY_BYTES {
        if rules.shared_memory_limit_bytes.is_none()
            && let Some(host) = host
            && crate::types::shared_memory(host) < MIN_MEMORY_BYTES
            && l.memory_bytes == crate::types::usual_memory_bytes(host, None)
        {
            return Err(too_little_host_memory(host));
        }
        bad!("Memory limits must be at least 256 MiB.");
    }
    if l.max_processes > MAX_PROCESSES || l.runtime_limit_secs > MAX_SECONDS {
        return Err(Refusal::new(RefusalKind::InvalidRules, largest_limits()));
    }
    if l.max_processes < MIN_MAX_PROCESSES {
        bad!("Process limit must be at least {MIN_MAX_PROCESSES}.");
    }
    if !(MIN_CPU_QUOTA_PERCENT..=MAX_CPU_QUOTA_PERCENT).contains(&l.cpu_quota_percent) {
        bad!("CPU quota must be {MIN_CPU_QUOTA_PERCENT}..={MAX_CPU_QUOTA_PERCENT}%.");
    }
    if l.runtime_limit_secs == 0 || l.tmpfs_size_bytes == 0 || rules.disk_reserve_bytes == 0 {
        bad!("Time limit, tmp_size, and disk_reserve must be greater than zero.");
    }
    Ok(())
}

pub(crate) const GLOBAL_CPU_MINIMUM: &str = "Set cpus to at least 0.1 in config.toml.";
pub(crate) const YARD_CPU_MINIMUM: &str = "Set cpus to at least 0.1 in the yard's rules.toml.";

fn annotate_file_error(e: Refusal, file: &Path, is_yard: bool) -> Refusal {
    if e.kind == RefusalKind::SharedLimitExceeded {
        return e;
    }
    let fix = format!("Correct {}, then run the command again.", shown_path(file));
    let hint = match e.hint.as_deref() {
        Some(crate::cli::CPU_MINIMUM) if is_yard => format!("{YARD_CPU_MINIMUM} {fix}"),
        Some(crate::cli::CPU_MINIMUM) => format!("{GLOBAL_CPU_MINIMUM} {fix}"),
        Some(existing) => format!("{existing} {fix}"),
        None => fix,
    };
    e.with_hint(hint)
}

/// Puts the settings of `file` over `rules`. A file that does not exist changes nothing.
fn load_file(rules: &mut Rules, file: &Path, is_yard: bool) -> SandyardResult<()> {
    let read = || match open_dir(file, is_yard, false)? {
        Some(dir) => read_rules(&dir, file, is_yard),
        None => Ok(None),
    };
    if let Some(text) = read().map_err(at(file))? {
        apply_toml(rules, &text, is_yard).map_err(|e| annotate_file_error(e, file, is_yard))?;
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
    let out = if let Some(ListPlace { list, entries }) = place {
        let last = entries.last().map(|(span, _)| span.clone());
        insert_into_list(text, list, last, &new)
    } else {
        let all: Vec<_> = old.allowed_servers.iter().map(quote).collect();
        insert_at_top(text, &format!("allowed_servers = [{}]", all.join(", ")))
    };
    check_edit(text, &out, &old.allowed_servers, is_yard)?;
    Ok((out, is_new_list))
}

fn newline_of(text: &str) -> &'static str {
    if text.contains("\r\n") { "\r\n" } else { "\n" }
}

/// Puts a line at the top, the one place that is never inside a table. A byte order mark stays first.
fn insert_at_top(text: &str, line: &str) -> String {
    let top = if text.starts_with('\u{feff}') { 3 } else { 0 };
    let mut out = text.to_owned();
    out.insert_str(top, &format!("{line}{}", newline_of(text)));
    out
}

/// Puts `new` behind the last entry of a list. `list` is the place of the list with its brackets,
/// and `last` the one of its last entry.
fn insert_into_list(
    text: &str,
    list: Range<usize>,
    last: Option<Range<usize>>,
    new: &str,
) -> String {
    let mut out = text.to_owned();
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
        out.insert_str(line, &format!("{indent}{new},{}", newline_of(text)));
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
    out
}

/// Finds the byte offset of the first comma outside `#` comments within `text[range]`.
fn find_comma_outside_comments(text: &str, range: Range<usize>) -> Option<usize> {
    let slice = &text[range.clone()];
    let bytes = slice.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b',' => return Some(range.start + i),
            _ => i += 1,
        }
    }
    None
}

/// Removes `server` from the rules in `text`, preserving comments and every other setting.
/// Returns `(new_text, changed, is_new_list)`.
fn remove_server(
    text: &str,
    server: &AllowedServer,
    inherited: Option<&[AllowedServer]>,
) -> SandyardResult<(String, bool, bool)> {
    let is_yard = inherited.is_some();
    let mut old = Rules::default();
    let place = apply_toml(&mut old, text, is_yard)?;
    let quote = |s: &AllowedServer| format!("\"{}\"", s.to_string().trim_end_matches(":443"));
    let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };

    if place.is_none() {
        let Some(inherited) = inherited else {
            return Ok((text.to_owned(), false, false));
        };
        if !inherited.contains(server) {
            return Ok((text.to_owned(), false, false));
        }
        old.allowed_servers = inherited.iter().filter(|&s| s != server).cloned().collect();
        canonicalize(&mut old);
        let mut out = text.to_owned();
        let top = if text.starts_with('\u{feff}') { 3 } else { 0 };
        let all: Vec<_> = old.allowed_servers.iter().map(quote).collect();
        let line = format!("allowed_servers = [{}]{newline}", all.join(", "));
        out.insert_str(top, &line);
        check_edit(text, &out, &old.allowed_servers, is_yard)?;
        return Ok((out, true, true));
    }

    if !old.allowed_servers.contains(server) {
        return Ok((text.to_owned(), false, false));
    }
    old.allowed_servers.retain(|s| s != server);
    canonicalize(&mut old);

    let mut out = text.to_owned();
    loop {
        let mut current = Rules::default();
        let Some(ListPlace { list, entries }) = apply_toml(&mut current, &out, is_yard)? else {
            break;
        };
        let Some(idx) = entries.iter().position(|(_, s)| s == server) else {
            break;
        };
        let (s, e) = (entries[idx].0.start, entries[idx].0.end);
        let is_hspace = |b: u8| b == b' ' || b == b'\t';
        let line_start = out[..s].rfind('\n').map_or(0, |i| i + 1);
        let line_nl = out[e..].find('\n').map(|off| e + off);
        let only_indent_before =
            line_start > list.start && out[line_start..s].bytes().all(is_hspace);
        let dedicated_line = only_indent_before
            && line_nl.is_some_and(|nl| {
                if nl >= list.end - 1 {
                    return false;
                }
                let tail = out[e..nl].strip_suffix('\r').unwrap_or(&out[e..nl]);
                let tail = tail.trim_start_matches([' ', '\t']);
                let tail = tail.strip_prefix(',').unwrap_or(tail);
                let tail = tail.trim_start_matches([' ', '\t']);
                tail.is_empty() || tail.starts_with('#')
            });

        let after_bound = entries
            .get(idx + 1)
            .map_or(list.end - 1, |(span, _)| span.start);
        let following = find_comma_outside_comments(&out, e..after_bound);
        // A leading comma on the next line belongs to the removed entry.
        if dedicated_line && following.is_none_or(|comma| Some(comma) < line_nl) {
            let nl = line_nl.expect("checked Some");
            if let Some(comment) = out[e..nl].find('#') {
                out.replace_range(s..e + comment, "");
            } else {
                out.replace_range(line_start..=nl, "");
            }
            continue;
        }

        if let Some(comma) = following {
            let mut end_remove = comma + 1;
            while end_remove < after_bound && is_hspace(out.as_bytes()[end_remove]) {
                end_remove += 1;
            }
            if !out[e..comma].contains('#') {
                out.replace_range(s..end_remove, "");
            } else {
                out.replace_range(comma..end_remove, "");
                out.replace_range(s..e, "");
            }
        } else if idx > 0 {
            let prev_end = entries[idx - 1].0.end;
            if let Some(comma) = find_comma_outside_comments(&out, prev_end..s)
                && !out[comma..s].contains('#')
            {
                out.replace_range(comma..e, "");
            } else {
                let mut start_remove = s;
                while start_remove > prev_end && is_hspace(out.as_bytes()[start_remove - 1]) {
                    start_remove -= 1;
                }
                out.replace_range(start_remove..e, "");
            }
        } else if out[list.start + 1..s].bytes().all(is_hspace)
            && out[e..list.end - 1].bytes().all(is_hspace)
        {
            out.replace_range((list.start + 1)..(list.end - 1), "");
        } else {
            out.replace_range(s..e, "");
        }
    }

    check_edit(text, &out, &old.allowed_servers, is_yard)?;
    Ok((out, true, false))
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
    if rules.allowed_servers != servers || !same_besides(old, new, "allowed_servers")? {
        return Err(internal(
            "The server list could not be updated. The rules file is unchanged.",
        ));
    }
    Ok(())
}

/// Whether both texts have the same settings, apart from the one with this name at the top.
fn same_besides(old: &str, new: &str, name: &str) -> SandyardResult<bool> {
    let others = |text: &str| -> SandyardResult<Table> {
        let mut table: Table = text.parse().map_err(internal)?;
        table.remove(name);
        Ok(table)
    };
    Ok(others(old)? == others(new)?)
}

fn yard_note_subject(yard: Option<&YardId>) -> String {
    match yard {
        Some(id) => format!(
            "yard {}",
            escape_untrusted(id.as_str().as_bytes(), DEFAULT_LOG_NAME_MAX_CHARS)
        ),
        None => "this yard".to_owned(),
    }
}

/// The mode for the new version of the rules file `name`: the one it has, but never with write
/// access for group or others, since the new file may get another group. A new file gets `0600`,
/// as a yard's `rules.toml` always has.
fn kept_mode(dir: &File, name: &OsStr) -> u32 {
    child(dir, Path::new(name))
        .and_then(|f| f.metadata())
        .map_or(0o600, |m| m.mode() & 0o755)
}

/// Puts the staged file `temp` at `name` in `dir`, but only while `name` still holds `old`, the text
/// that the command read (`None`: there was no file). An editor takes no lock on the folder, so
/// the owner can save a hand edit between reading and writing. Both files change places in one
/// step, and what came out is compared with `old`: if it is not the same, it goes back in place.
/// Returns whether the new file, with the text `new`, is in place. What `temp` holds afterwards is for
/// [`end_exchange`] to judge.
fn put_in_place(
    dir: &File,
    temp: &OsStr,
    name: &OsStr,
    old: Option<&str>,
    new: &str,
    staged: &File,
) -> std::io::Result<bool> {
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    let c_name = |n: &OsStr| CString::new(n.as_bytes()).map_err(std::io::Error::other);
    let (from, to) = (c_name(temp)?, c_name(name)?);
    let swap = |flags| {
        // SAFETY: `dir` is an open directory descriptor that lives through the call, and `from` and
        // `to` are NUL-terminated names of one component each, relative to it.
        let rc = unsafe {
            libc::renameat2(
                dir.as_raw_fd(),
                from.as_ptr(),
                dir.as_raw_fd(),
                to.as_ptr(),
                flags,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    };
    let Some(old) = old else {
        return match swap(libc::RENAME_NOREPLACE) {
            Ok(()) => Ok(true),
            // The owner has made the file meanwhile.
            Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(e),
        };
    };
    match swap(libc::RENAME_EXCHANGE) {
        Ok(()) => {}
        // The owner has removed the file meanwhile.
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    }
    if contents(dir, temp, None).as_deref() == Some(old.as_bytes()) {
        return Ok(true);
    }
    #[cfg(test)]
    between();
    match swap(libc::RENAME_EXCHANGE) {
        Ok(()) => {}
        // The owner has removed the file between both exchanges. That is the newest save.
        Err(e) if e.kind() == ErrorKind::NotFound => {
            // But a folder with whatever is in it is not deleted for the owner. At `temp` nobody
            // would look for it, and it would stop every later change.
            if fs::symlink_metadata(pinned(dir).join(temp)).is_ok_and(|m| m.is_dir()) {
                swap(libc::RENAME_NOREPLACE).map_err(|e| {
                    let what = format!("the folder that was there is at {temp:?} now: {e}");
                    std::io::Error::new(e.kind(), what)
                })?;
            }
            return Ok(false);
        }
        Err(e) => return Err(e),
    }
    // A second save between both exchanges is newer still, so that one goes back in place. Its
    // device and inode tell it apart, also when it is a link or cannot be read. An editor that
    // writes into the file itself keeps both, and then only the text tells.
    #[cfg(test)]
    if FAIL_STAGED_LOOK.replace(false) {
        return Err(std::io::Error::from_raw_os_error(libc::EIO));
    }
    let ours = staged.metadata().map(|m| (m.dev(), m.ino()))?;
    if fs::symlink_metadata(pinned(dir).join(temp)).is_ok_and(|m| {
        (m.dev(), m.ino()) != ours || contents(dir, temp, None).as_deref() != Some(new.as_bytes())
    }) {
        #[cfg(test)]
        between();
        swap(libc::RENAME_EXCHANGE)?;
    }
    Ok(false)
}

/// The contents of what is at `name` now, only of an ordinary file of the owner. A link, a folder or a
/// pipe there holds no saved text, also not an empty one.
fn contents(dir: &File, name: &OsStr, staged: Option<&File>) -> Option<Vec<u8>> {
    let found = child(dir, Path::new(name)).ok()?;
    let m = found.metadata().ok()?;
    if let Some(staged) = staged
        && crate::folders::inode(staged).ok()? != (m.dev(), m.ino())
    {
        return None;
    }
    if !m.is_file() || m.uid() != crate::folders::euid() {
        return None;
    }
    let mut bytes = Vec::new();
    File::open(pinned(&found))
        .ok()?
        .take(MAX_RULES_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(bytes)
}

#[cfg(test)]
thread_local! {
    static FAIL_STAGED_LOOK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    pub(crate) static FAIL_DENIAL_WRITE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_DENIAL_RENAME: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// What a test does between the exchanges of [`put_in_place`]. It can put the next one here.
    static BETWEEN: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
    /// What a test does when [`lock_denials_exclusive`] has found no folder of the exclusions.
    static NO_EXCLUSIONS_YET: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn between() {
    if let Some(hook) = BETWEEN.with(|hook| hook.borrow_mut().take()) {
        hook();
    }
}

/// The owner saved the rules file while `allow` or `deny` changed it. The owner's version stays.
fn edited_meanwhile(file: &Path) -> Refusal {
    Refusal::new(
        RefusalKind::YardBusy,
        format!(
            "{file:?} was saved by somebody else while Sandyard changed it. Sandyard has kept that \
             version and changed nothing."
        ),
    )
    .with_hint("Run the command again: it starts from the version that is there now.")
}

/// A killed `allow` or `deny` can leave its file behind. Anything else there is not Sandyard's, so it
/// stays, and the refusal says where it is.
fn remove_leftover(file: &Path, temp_name: &OsStr, temp: &Path) -> SandyardResult<()> {
    match fs::remove_file(temp) {
        Err(e) if e.kind() != ErrorKind::NotFound => {
            let place = file.with_file_name(temp_name);
            let hint = format!("Sandyard needs this name to change {file:?}. Move it away.");
            Err(refuse(format!("{place:?} is in the way: {e}.")).with_hint(hint))
        }
        _ => Ok(()),
    }
}

/// The name under which the new version changes places with the file `name`. From then on it can be the
/// only copy of a hand edit, so it goes only by the rule of [`end_exchange`]. The unfinished file has
/// another name, which never holds anything of the owner's.
fn kept_name(name: &OsStr) -> OsString {
    let mut kept = OsString::from(".");
    kept.push(name);
    kept.push(".kept");
    kept
}

/// Checks whether a rules file has a leftover `.kept` sibling without waiting, refusing, or
/// failing the start. Takes a single non-blocking shared lock on the rules folder and rechecks;
/// if the lock is held, emits no warning so contention never delays or misleads a start.
fn kept_warning(file: &Path) -> Option<String> {
    let name = file.file_name()?;
    let place = file.with_file_name(kept_name(name));
    match fs::symlink_metadata(&place) {
        Err(e) if e.kind() == ErrorKind::NotFound => return None,
        Err(e) => return Some(format!("Sandyard could not check {place:?}: {e}.")),
        Ok(_) => {}
    }
    let Some(parent) = file.parent() else {
        return Some(format!(
            "{place:?} was seen beside {file:?}, but its folder could not be checked for an \
             active edit. Recheck after any rules edit finishes."
        ));
    };
    let dir = match File::open(parent) {
        Ok(dir) => dir,
        Err(e) => {
            return Some(format!(
                "{place:?} was seen beside {file:?}, but Sandyard could not check its folder \
                 lock ({e}). Recheck after any rules edit finishes."
            ));
        }
    };
    match dir.try_lock_shared() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => return None,
        Err(TryLockError::Error(e)) => {
            return Some(format!(
                "{place:?} was seen beside {file:?}, but Sandyard could not check its folder \
                 lock ({e}). Recheck after any rules edit finishes."
            ));
        }
    }
    let meta = match fs::symlink_metadata(&place) {
        Err(e) if e.kind() == ErrorKind::NotFound => return None,
        Err(e) => return Some(format!("Sandyard could not check {place:?}: {e}.")),
        Ok(rechecked) => rechecked,
    };
    if meta.is_file() {
        Some(format!(
            "{place:?} exists beside {file:?}. It may be a leftover version from an `allow`, \
             `deny` or `tools add` that did not finish, and it can hold another edit. Compare it with {file:?}, \
             if that file is there, put what you need into {file:?}, and move {place:?} away."
        ))
    } else {
        let kind = if meta.is_dir() {
            "directory"
        } else if meta.file_type().is_symlink() {
            "symbolic link"
        } else {
            "non-regular entry"
        };
        Some(format!(
            "{place:?} exists beside {file:?} as a {kind}, not a regular rules file. Inspect it \
             and move {place:?} away if it does not belong there."
        ))
    }
}

fn kept_warnings(paths: &SandyardPaths, yard_rules_file: Option<&Path>) -> Vec<String> {
    std::iter::once(paths.config_file.as_path())
        .chain(yard_rules_file)
        .filter_map(kept_warning)
        .collect()
}

/// An `allow` or `deny` that ended between its steps has left a version of `file`. Only the owner can say
/// which of the two is the right one.
fn refuse_kept(dir: &File, file: &Path) -> SandyardResult<()> {
    let name = kept_name(file.file_name().unwrap_or_default());
    match fs::symlink_metadata(pinned(dir).join(&name)) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => {
            let place = file.with_file_name(name);
            Err(refuse(format!("Sandyard could not check {place:?}: {e}.")))
        }
        Ok(_) => {
            let place = file.with_file_name(name);
            let what = format!(
                "{place:?} is another version of {file:?}. It is from an `allow`, `deny` or `tools add` that \
                 did not come to its end, and it can hold what somebody else saved at that moment."
            );
            Err(refuse(what).with_hint(format!(
                "Compare it with {file:?}, if that file is there, and put what you need into that one. \
                 Then move {place:?} away and run the command again."
            )))
        }
    }
}

/// What [`put_in_place`] has left at the other name goes only when it is exactly the text that belongs
/// there. After a rollback or an error, the owner's last save can have the same text as the
/// draft. Only the draft itself may go then, so keep it open until this check.
fn end_exchange(
    dir: &File,
    file: &Path,
    placed: std::io::Result<bool>,
    old: Option<&str>,
    new: &str,
    staged: Option<&File>,
) -> SandyardResult<()> {
    end_exchange_with_remove(dir, file, placed, old, new, staged, |path| {
        fs::remove_file(path)
    })
}

fn end_exchange_with_remove(
    dir: &File,
    file: &Path,
    placed: std::io::Result<bool>,
    old: Option<&str>,
    new: &str,
    staged: Option<&File>,
    remove_kept: impl FnOnce(&Path) -> std::io::Result<()>,
) -> SandyardResult<()> {
    let kept = kept_name(file.file_name().unwrap_or_default());
    let remove = match placed {
        Ok(true) => {
            old.is_some_and(|s| contents(dir, &kept, None).as_deref() == Some(s.as_bytes()))
        }
        _ => staged.is_some() && contents(dir, &kept, staged).as_deref() == Some(new.as_bytes()),
    };
    let cleanup = remove.then(|| remove_kept(&pinned(dir).join(&kept)));
    let mut left = refuse_kept(dir, file);
    if let Some(Err(e)) = cleanup
        && e.kind() != ErrorKind::NotFound
    {
        let place = file.with_file_name(kept);
        let why = format!("Sandyard could not remove {place:?}: {e}.");
        match &mut left {
            Ok(()) => left = Err(refuse(why)),
            Err(refusal) => refusal.message += &format!(" {why}"),
        }
    }
    match placed {
        Ok(true) => left,
        Ok(false) => left.and_then(|()| Err(edited_meanwhile(file))),
        Err(e) => {
            left.map_err(|mut refusal| {
                refusal.message += &format!(" The step that failed: {e}.");
                refusal
            })?;
            Err(internal(format!("{file:?} is unchanged: {e}")))
        }
    }
}

/// Replaces `file`, which lies in the opened folder `dir`, with a version that also allows `server`. `after_half` runs when half of
/// the new file is written, so that tests can interrupt it there.
fn write_allowed(
    dir: &File,
    file: &Path,
    server: &AllowedServer,
    inherited: Option<&[AllowedServer]>,
    yard: Option<&YardId>,
    after_half: impl FnOnce() -> std::io::Result<()>,
) -> SandyardResult<()> {
    // Opened again, because `dir` can only look up names. The lock on the folder lets one
    // `allow` after the other read and replace the file. It ends with this function.
    let locked_dir = File::open(pinned(dir)).map_err(error)?;
    locked_dir.lock().map_err(error)?;
    write_allowed_locked(&locked_dir, file, server, inherited, yard, after_half)
}

fn write_allowed_locked(
    dir: &File,
    file: &Path,
    server: &AllowedServer,
    inherited: Option<&[AllowedServer]>,
    yard: Option<&YardId>,
    after_half: impl FnOnce() -> std::io::Result<()>,
) -> SandyardResult<()> {
    let is_yard = inherited.is_some();
    let old = read_to_change(dir, file, is_yard)?;
    let (new, is_new_list) = add_server(old.as_deref().unwrap_or_default(), server, inherited)
        .map_err(|e| to_correct(file, e))?;
    replace_rules(dir, file, old.as_deref(), &new, after_half)?;
    if is_yard && is_new_list {
        eprintln!(
            "sandyard: note: {} now has its own allowed_servers list, so a later `sandyard allow --global SERVER` will not add servers to it.",
            yard_note_subject(yard)
        );
    }
    Ok(())
}

/// The rules file `file` as it is now, for a command that changes it. The caller holds the lock of
/// its folder `dir`.
fn read_to_change(dir: &File, file: &Path, is_yard: bool) -> SandyardResult<Option<String>> {
    let temp_name = unfinished_name(file);
    remove_leftover(file, &temp_name, &pinned(dir).join(&temp_name))?;
    refuse_kept(dir, file)?;
    read_rules(dir, file, is_yard).map_err(at(file))
}

/// The name of the new version until it is whole.
fn unfinished_name(file: &Path) -> OsString {
    let mut name = OsString::from(".");
    name.push(file.file_name().unwrap_or_default());
    name.push(".tmp");
    name
}

/// A rules file with a mistake is never changed.
fn to_correct(file: &Path, e: Refusal) -> Refusal {
    e.with_hint(format!(
        "Correct {}, then run the command again.",
        shown_path(file)
    ))
}

/// Puts the text `new` in the place of `old`, which [`read_to_change`] has read. The caller still
/// holds the lock of the folder.
fn replace_rules(
    dir: &File,
    file: &Path,
    old: Option<&str>,
    new: &str,
    after_half: impl FnOnce() -> std::io::Result<()>,
) -> SandyardResult<()> {
    let name = file.file_name().unwrap_or_default();
    let temp_name = unfinished_name(file);
    let temp = pinned(dir).join(&temp_name);
    let mode = kept_mode(dir, name);
    let mut staged = None;
    let replace = || {
        let mut options = OpenOptions::new();
        let mut f = options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        // The umask can take rights away, and then the next start would refuse the file.
        f.set_permissions(Permissions::from_mode(mode))?;
        let (first, second) = new.as_bytes().split_at(new.len() / 2);
        f.write_all(first)?;
        after_half()?;
        f.write_all(second)?;
        f.sync_all()?;
        // Without a file there is nothing to displace, and the name stays the same.
        let from = old.map_or(temp_name, |_| kept_name(name));
        fs::rename(&temp, pinned(dir).join(&from))?;
        put_in_place(dir, &from, name, old, new, staged.insert(f))
    };
    let placed = replace();
    let _ = fs::remove_file(&temp);
    end_exchange(dir, file, placed, old, new, staged.as_ref())?;
    if let Err(e) = dir.sync_all() {
        eprintln!("sandyard: warning: {file:?} is changed, but a power loss now may undo it: {e}");
    }
    Ok(())
}

/// Adds `dirs` to `tool_dirs` in the owner's global settings. `shown` is the list that the owner has
/// seen with the question. `check` runs under the lock, as the last step before the change.
pub(crate) fn add_global_tool_dirs(
    paths: &SandyardPaths,
    dirs: &[PathBuf],
    shown: &[PathBuf],
    check: impl FnOnce() -> SandyardResult<()>,
) -> SandyardResult<()> {
    let _edit = lock_for_allow(paths, true)?;
    let file = &paths.config_file;
    let dir = open_dir(file, false, true).map_err(at(file))?;
    let dir = dir.ok_or_else(|| internal("The folder of the rules is missing."))?;
    let dir = File::open(pinned(&dir)).map_err(error)?;
    dir.lock().map_err(error)?;
    let old = read_to_change(&dir, file, false)?;
    let text = old.as_deref().unwrap_or_default();
    let mut now = Rules::default();
    apply_toml(&mut now, text, false).map_err(|e| to_correct(file, e))?;
    if now.tool_dirs != shown {
        return Err(Refusal::new(
            RefusalKind::YardBusy,
            format!(
                "`tool_dirs` in {} has changed since the question. Nothing was added.",
                shown_path(file)
            ),
        )
        .with_hint("Run the command again: it starts from the list that is there now."));
    }
    let new = add_tool_dirs(text, dirs)?;
    check()?;
    replace_rules(&dir, file, old.as_deref(), &new, || Ok(()))
}

/// Adds `dirs` at the end of `tool_dirs` in the text of the global settings. As with
/// [`add_server`], every other byte stays.
fn add_tool_dirs(text: &str, dirs: &[PathBuf]) -> SandyardResult<String> {
    let mut rules = Rules::default();
    apply_toml(&mut rules, text, false)?;
    let mut all = rules.tool_dirs;
    let mut out = text.to_owned();
    for dir in dirs {
        if all.contains(dir) {
            continue;
        }
        let name = dir
            .to_str()
            .ok_or_else(|| refuse(format!("The name of {dir:?} is no plain text.")))?;
        // TOML's own writer knows what a quote or a backslash in a name needs.
        let new = Value::from(name).to_string();
        let raw: RawDoc = toml::from_str(&out).map_err(internal)?;
        out = match raw.tool_dirs {
            Some(list) => {
                let last = list.get_ref().last().map(Spanned::span);
                insert_into_list(&out, list.span(), last, &new)
            }
            None => insert_at_top(&out, &format!("tool_dirs = [{new}]")),
        };
        all.push(dir.clone());
    }
    let mut rules = Rules::default();
    apply_toml(&mut rules, &out, false)?;
    if rules.tool_dirs != all || !same_besides(text, &out, "tool_dirs")? {
        return Err(internal(
            "The list of tool folders could not be updated. The rules file is unchanged.",
        ));
    }
    Ok(out)
}

/// Whether this rules file of a yard has a `tool_dirs` list, which takes the place of the global one.
pub(crate) fn has_tool_dirs(yard_rules_file: &Path) -> SandyardResult<bool> {
    let Some(dir) = open_dir(yard_rules_file, true, false).map_err(at(yard_rules_file))? else {
        return Ok(false);
    };
    let text = read_rules(&dir, yard_rules_file, true).map_err(at(yard_rules_file))?;
    let raw: RawDoc = toml::from_str(text.as_deref().unwrap_or_default()).map_err(internal)?;
    Ok(raw.tool_dirs.is_some())
}

/// Replaces `file`, which lies in the opened folder `dir`, with a version that denies `server`.
/// When neither `file` nor `inherited` lists `server`, `file` is left untouched after validation.
/// Returns whether `file` was created or modified.
fn write_denied(
    dir: &File,
    file: &Path,
    server: &AllowedServer,
    inherited: Option<&[AllowedServer]>,
    yard: Option<&YardId>,
    after_half: impl FnOnce() -> std::io::Result<()>,
) -> SandyardResult<bool> {
    let locked_dir = File::open(pinned(dir)).map_err(error)?;
    locked_dir.lock().map_err(error)?;
    write_denied_locked(&locked_dir, file, server, inherited, yard, after_half)
}

fn write_denied_locked(
    dir: &File,
    file: &Path,
    server: &AllowedServer,
    inherited: Option<&[AllowedServer]>,
    yard: Option<&YardId>,
    after_half: impl FnOnce() -> std::io::Result<()>,
) -> SandyardResult<bool> {
    let is_yard = inherited.is_some();
    let old = read_to_change(dir, file, is_yard)?;
    if !is_yard && old.is_none() {
        return Ok(false);
    }
    let (new, changed, is_new_list) =
        remove_server(old.as_deref().unwrap_or_default(), server, inherited)
            .map_err(|e| to_correct(file, e))?;
    if !changed {
        return Ok(false);
    }
    replace_rules(dir, file, old.as_deref(), &new, after_half)?;
    if is_yard && is_new_list {
        eprintln!(
            "sandyard: note: {} now has its own allowed_servers list, so a later `sandyard allow --global SERVER` will not add servers to it.",
            yard_note_subject(yard)
        );
    }
    Ok(true)
}

// ---------------------------------------------------------------------------
// Persistent Owner Exclusions and Common Server Resolution
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DenialFile {
    denied_servers: Vec<String>,
}

/// A file of project exclusions that is named right and cannot be read. It stops only its own
/// project: no other project has a part in it.
#[derive(Debug, Clone)]
pub(crate) struct UnreadableExclusions {
    pub project_id: String,
    pub file: PathBuf,
    /// Why it could not be read, as the reader of the store says.
    pub reason: Refusal,
}

#[derive(Debug, Default)]
struct DenialsStore {
    global: BTreeSet<AllowedServer>,
    projects: std::collections::BTreeMap<String, BTreeSet<AllowedServer>>,
    unreadable: Vec<UnreadableExclusions>,
}

impl DenialsStore {
    /// Nothing may act as if it knew the exclusions of `project_id` while their file cannot be
    /// read.
    fn check_readable(&self, project_id: &str) -> SandyardResult<()> {
        match self.unreadable.iter().find(|u| u.project_id == project_id) {
            Some(unreadable) => Err(unreadable_refusal(unreadable)),
            None => Ok(()),
        }
    }
}

/// The refusal for a project whose exclusions cannot be read. It names the file and the reason.
fn unreadable_refusal(unreadable: &UnreadableExclusions) -> Refusal {
    let file = unreadable.file.display();
    Refusal {
        message: format!(
            "The exclusions of this project cannot be read from {file}: {}",
            unreadable.reason.message
        ),
        hint: Some(format!(
            "Keep {file} as the list of what you denied: move it out of its folder, for example \
             to your home folder. From then on nothing is denied for this project, so deny each \
             server again with `sandyard deny NAME` in this project before you start a yard."
        )),
        ..unreadable.reason.clone()
    }
}

struct DenialsLock {
    dir_path: PathBuf,
    lock_file: File,
}

impl Drop for DenialsLock {
    fn drop(&mut self) {
        // Closing is not enough: a child that was started at this moment still has the open file.
        let _ = self.lock_file.unlock();
    }
}

#[derive(Deserialize)]
struct PartialYardIdentity {
    project_id: String,
}

fn validate_project_denial_key(raw: &str) -> SandyardResult<()> {
    let valid = raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !valid {
        bad!("Invalid project identifier in exclusions: {raw:?}");
    }
    Ok(())
}

pub(crate) fn server_cli_arg(server: &AllowedServer) -> String {
    if server.port == 443 {
        server.host.clone()
    } else {
        server.to_string()
    }
}

pub(crate) fn allow_cmd_for_scope(
    scope: DenialScope,
    server: &AllowedServer,
    yard_id: Option<&YardId>,
) -> String {
    let arg = server_cli_arg(server);
    match scope {
        DenialScope::Global => format!("sandyard allow --global {arg}"),
        DenialScope::Project => printed::in_project(&format!("sandyard allow {arg}")),
        DenialScope::Yard => match yard_id {
            Some(y) => {
                printed::in_project(&format!("sandyard allow {} {arg}", printed::yard_option(y)))
            }
            None => printed::in_project(&format!("sandyard allow {arg}")),
        },
    }
}

fn refuse_wider_exclusion_for_yard(
    server: &AllowedServer,
    yard: &YardId,
    global_denied: bool,
    project_denied: bool,
) -> Refusal {
    let arg = server_cli_arg(server);
    let global_cmd = format!("sandyard allow --global {arg}");
    let project_cmd = printed::in_project(&format!("sandyard allow {arg}"));
    let (where_excluded, hint) = match (global_denied, project_denied) {
        (true, true) => (
            "globally and for this project",
            format!(
                "Take back the wider exclusions first with `{global_cmd}` and `{project_cmd}`."
            ),
        ),
        (true, false) => (
            "globally",
            format!("Take back the global exclusion with `{global_cmd}`."),
        ),
        (false, true) => (
            "for this project",
            format!("Take back the project exclusion with `{project_cmd}`."),
        ),
        (false, false) => unreachable!("checked at least one wider exclusion"),
    };
    Refusal::new(
        RefusalKind::InvalidRules,
        format!(
            "{server} is excluded {where_excluded}, so `{}` alone cannot open it. Nothing was changed.",
            printed::yard_option(yard)
        ),
    )
    .with_hint(hint)
}

fn refuse_denied_required_server(
    preset: &PresetSpec,
    server: &AllowedServer,
    scopes: &[DenialScope],
    yard_id: Option<&YardId>,
) -> Refusal {
    let where_list: Vec<String> = scopes
        .iter()
        .map(|scope| match scope {
            DenialScope::Global => "globally".to_owned(),
            DenialScope::Project => "for this project".to_owned(),
            DenialScope::Yard => match yard_id {
                Some(y) => format!("for yard {y}"),
                None => "for this yard".to_owned(),
            },
        })
        .collect();
    let where_text = match where_list.as_slice() {
        [one] => one.clone(),
        [a, b] => format!("{a} and {b}"),
        many => format!(
            "{}, and {}",
            many[..many.len() - 1].join(", "),
            many[many.len() - 1]
        ),
    };
    let cmds: Vec<String> = scopes
        .iter()
        .map(|&scope| format!("`{}`", allow_cmd_for_scope(scope, server, yard_id)))
        .collect();
    let hint = match cmds.as_slice() {
        [one] => format!("To allow {server} again, run {one}."),
        many => format!(
            "To allow {server} again, clear each exclusion: {}.",
            many.join(", then ")
        ),
    };
    Refusal::new(
        RefusalKind::InvalidRules,
        format!(
            "Preset {} ({}) requires {server}, which is excluded {where_text}. Nothing was started.",
            preset.display_name, preset.kind
        ),
    )
    .with_hint(hint)
}

fn inspect_yard_context_for_rules(
    yard_rules_file: &Path,
) -> SandyardResult<(Option<String>, Option<YardId>)> {
    let Some(yard_dir_path) = yard_rules_file.parent() else {
        return Err(at(yard_rules_file)(refuse("expected the path of a file")));
    };
    let dir = anchor(yard_dir_path).map_err(at(yard_dir_path))?;
    private(&dir).map_err(at(yard_dir_path))?;
    let yard_id = yard_dir_path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.strip_prefix(".tmp-").unwrap_or(n))
        .and_then(|raw| YardId::new(raw).ok());
    let id_path = yard_dir_path.join("identity");
    let project_id = match child(&dir, Path::new("identity")) {
        Ok(f) => {
            if !f.metadata().map_err(error).map_err(at(&id_path))?.is_file() {
                return Err(at(&id_path)(refuse("expected regular file")));
            }
            check_access(&f, true).map_err(at(&id_path))?;
            let mut bytes = Vec::new();
            File::open(pinned(&f))
                .map_err(error)
                .map_err(at(&id_path))?
                .take(MAX_IDENTITY_BYTES + 1)
                .read_to_end(&mut bytes)
                .map_err(error)
                .map_err(at(&id_path))?;
            if bytes.len() as u64 > MAX_IDENTITY_BYTES {
                return Err(at(&id_path)(refuse("yard identity exceeds size limit")));
            }
            let parsed: PartialYardIdentity = serde_json::from_slice(&bytes)
                .map_err(refuse)
                .map_err(at(&id_path))?;
            validate_project_denial_key(&parsed.project_id).map_err(at(&id_path))?;
            Some(parsed.project_id)
        }
        // Without the identity file the project of the yard is not known, so no exclusion of the
        // project could be checked. That is a refusal, and never "nothing excluded".
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let named = yard_id.as_ref().map_or("`--yard NAME`".to_owned(), |id| {
                format!("`{}`", printed::yard_option(id))
            });
            return Err(at(&id_path)(
                Refusal::new(
                    RefusalKind::UnsafeFolder,
                    "The project of this yard is not known without its identity file, so the \
                     exclusions of the project cannot be checked. Nothing was started.",
                )
                .with_hint(format!(
                    "Start without {named}: Sandyard then uses another yard of this project, or \
                     makes a new one."
                )),
            ));
        }
        Err(e) => return Err(at(&id_path)(error(e))),
    };
    Ok((project_id, yard_id))
}

/// The yards of `yards` where `server` is not on the list that the yard reads at its next start,
/// in the order of the list. The resolver of a start answers. A yard whose files cannot be read
/// counts as closed, because nothing can say that it is open, except a yard whose exclusions of
/// its project cannot be read: the command that asks says that itself. A project answer uses
/// the settings of the selected worktree for every yard. A global answer has no such worktree
/// and leaves out project exclusions, which have their own command.
fn yards_still_closed(
    paths: &SandyardPaths,
    server: &AllowedServer,
    yards: &[MatchedYard],
    selected: Option<&[AllowedServer]>,
) -> Vec<YardId> {
    let mut closed = Vec::new();
    let mut project_servers = BTreeMap::new();
    for (at, matched) in yards.iter().enumerate() {
        match opens_at_next_start(paths, matched, server, selected, &mut project_servers) {
            Ok(NextStart::Open | NextStart::ProjectDenied | NextStart::NotKnown) => (),
            Ok(NextStart::Closed) => closed.push(matched.yard_id.clone()),
            // Another command holds the exclusions: no yard can be checked, so each counts as
            // closed, and none is waited for again.
            Err(e) if e.kind == RefusalKind::YardBusy => {
                closed.extend(yards[at..].iter().map(|left| left.yard_id.clone()));
                break;
            }
            Err(_) => closed.push(matched.yard_id.clone()),
        }
    }
    closed
}

/// What the next start of a yard does with one server.
enum NextStart {
    Open,
    Closed,
    /// A global answer gives the project command first. A yard command would refuse.
    ProjectDenied,
    /// The file with the exclusions of the yard's project cannot be read. Which exclusion keeps
    /// the yard closed cannot be known then, and no command could open it.
    NotKnown,
}

fn opens_at_next_start(
    paths: &SandyardPaths,
    matched: &MatchedYard,
    server: &AllowedServer,
    selected: Option<&[AllowedServer]>,
    project_servers: &mut BTreeMap<PathBuf, Vec<AllowedServer>>,
) -> SandyardResult<NextStart> {
    let rules_file = &matched.active_dir.join("rules.toml");
    let Ok((project_id, yard_id)) = inspect_yard_context_for_rules(rules_file) else {
        return Ok(NextStart::Closed);
    };
    if let (Some(id), Some(lock)) = (&project_id, lock_denials_shared(paths, DENIALS_LOCK_WAIT)?) {
        let store = read_denials_store_locked(&lock)?;
        if store.unreadable.iter().any(|file| file.project_id == *id) {
            return Ok(NextStart::NotKnown);
        }
        // A denial can have removed the server from the yard's own list. Then the
        // resolver has nothing to subtract, but the project denial still stands.
        if selected.is_none()
            && store
                .projects
                .get(id)
                .is_some_and(|set| set.contains(server))
        {
            return Ok(NextStart::ProjectDenied);
        }
    }
    // A start with the yard's preset adds the servers of the preset, so they count here too.
    // It also adds the servers of the approved settings of the project, when those can be had.
    let preset = matched.preset.map(crate::presets::get_preset).transpose()?;
    let servers = match (selected, &yard_id) {
        (Some(servers), _) => servers,
        (None, Some(yard)) => servers_of_the_next_start(paths, yard, project_servers),
        (None, None) => &[],
    };
    let resolved = resolve_servers(&ServerResolutionInput {
        paths,
        project_id: project_id.as_deref(),
        yard_id: yard_id.as_ref(),
        yard_rules_file: Some(rules_file),
        project_servers: servers,
        preset: preset.as_ref(),
        mode: ServerResolveMode::Reload,
    })?;
    let opens = resolved.allowed_servers.contains(server)
        || (selected.is_none()
            && resolved.excluded.iter().any(|entry| {
                entry.server == *server && entry.scopes.contains(&DenialScope::Project)
            }));
    Ok(if opens {
        NextStart::Open
    } else {
        NextStart::Closed
    })
}

/// The settings can only add servers. When they cannot be read, count only the other lists.
fn approved_servers(paths: &SandyardPaths, project: &ProjectIdentity) -> Vec<AllowedServer> {
    crate::project_settings::capture(paths, project)
        .ok()
        .flatten()
        .map(|approved| approved.settings.allowed_servers)
        .unwrap_or_default()
}

/// For a global answer, read the recorded project once for all its yards.
fn servers_of_the_next_start<'a>(
    paths: &SandyardPaths,
    yard: &YardId,
    cache: &'a mut BTreeMap<PathBuf, Vec<AllowedServer>>,
) -> &'a [AllowedServer] {
    let Some(root) = crate::yards::recorded_root(paths, yard) else {
        return &[];
    };
    cache.entry(root).or_insert_with_key(|root| {
        crate::yards::identify_project(root)
            .map(|project| approved_servers(paths, &project))
            .unwrap_or_default()
    })
}

/// Resolves and verifies `<data_base>/denials` (`0700`, no symlinks below the XDG data prefix).
/// When `create` is `false`, a missing directory returns `Ok(None)` without touching disk, while
/// broken links, non-directories, or wide permissions always fail closed.
fn open_denials_root(
    paths: &SandyardPaths,
    create: bool,
) -> SandyardResult<Option<(PathBuf, File)>> {
    let Some((real_sandyard, sandyard_fd)) = open_data_root(paths, create)? else {
        return Ok(None);
    };
    let denials_path = real_sandyard.join(DENIALS_DIR_NAME);
    let denials_fd = match child(&sandyard_fd, Path::new(DENIALS_DIR_NAME)) {
        Ok(fd) => fd,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if !create {
                return Ok(None);
            }
            ensure_private_dir(&denials_path)?;
            child(&sandyard_fd, Path::new(DENIALS_DIR_NAME))
                .map_err(error)
                .map_err(at(&denials_path))?
        }
        Err(e) => return Err(at(&denials_path)(error(e))),
    };
    let dm = denials_fd
        .metadata()
        .map_err(error)
        .map_err(at(&denials_path))?;
    if !dm.is_dir() {
        return Err(at(&denials_path)(refuse("expected directory")));
    }
    private(&denials_fd).map_err(at(&denials_path))?;
    Ok(Some((denials_path, denials_fd)))
}

/// The other part of [`open_denials_root`]: the folder of Sandyard's data, which holds the folders
/// of the yards and of the exclusions.
fn open_data_root(paths: &SandyardPaths, create: bool) -> SandyardResult<Option<(PathBuf, File)>> {
    let Some(sandyard_data) = paths
        .yards_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    else {
        return Err(refuse("invalid Sandyard data directory"));
    };
    let (Some(prefix), Some(sandyard_name)) = (sandyard_data.parent(), sandyard_data.file_name())
    else {
        return Err(refuse("invalid Sandyard data directory"));
    };
    let prefix = if prefix.as_os_str().is_empty() {
        Path::new(".")
    } else {
        prefix
    };

    let mut existing = prefix;
    while let Err(e) = existing.symlink_metadata() {
        let above = existing
            .parent()
            .filter(|_| e.kind() == ErrorKind::NotFound);
        existing = above.ok_or_else(|| at(prefix)(error(e)))?;
    }
    let missing = prefix
        .strip_prefix(existing)
        .map_err(refuse)
        .map_err(at(prefix))?;
    let real_prefix = trusted(existing).map_err(at(prefix))?.join(missing);
    if existing != prefix {
        if !create {
            return Ok(None);
        }
        ensure_private_dir(&real_prefix).map_err(at(&real_prefix))?;
    }

    let real_sandyard = real_prefix.join(sandyard_name);
    let prefix_fd = anchor(&real_prefix)?;
    owned(
        &prefix_fd
            .metadata()
            .map_err(error)
            .map_err(at(&real_prefix))?,
    )
    .map_err(at(&real_prefix))?;

    let sandyard_fd = match child(&prefix_fd, Path::new(sandyard_name)) {
        Ok(fd) => fd,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if !create {
                return Ok(None);
            }
            ensure_private_dir(&real_sandyard)?;
            child(&prefix_fd, Path::new(sandyard_name))
                .map_err(error)
                .map_err(at(&real_sandyard))?
        }
        Err(e) => return Err(at(&real_sandyard)(error(e))),
    };
    let sm = sandyard_fd
        .metadata()
        .map_err(error)
        .map_err(at(&real_sandyard))?;
    owned(&sm).map_err(at(&real_sandyard))?;
    if !sm.is_dir() {
        return Err(at(&real_sandyard)(refuse("expected directory")));
    }
    if !only_ours(&sm, None) {
        return Err(at(&real_sandyard)(refuse(format!(
            "others can write to the folder {real_sandyard:?}"
        ))));
    }
    Ok(Some((real_sandyard, sandyard_fd)))
}

/// The store of the exclusions as `lock` holds it. Without a lock there is no store: the folder of
/// the exclusions is not there, so no exclusion stands.
fn read_denials_store(lock: Option<&DenialsLock>) -> SandyardResult<DenialsStore> {
    match lock {
        Some(lock) => read_denials_store_locked(lock),
        None => Ok(DenialsStore::default()),
    }
}

fn lock_denials_exclusive(
    paths: &SandyardPaths,
    create: bool,
) -> SandyardResult<Option<DenialsLock>> {
    let Some((dir_path, dir_fd)) = open_denials_root(paths, create)? else {
        #[cfg(test)]
        if let Some(hook) = NO_EXCLUSIONS_YET.with(|hook| hook.borrow_mut().take()) {
            hook();
        }
        return Ok(None);
    };
    lock_denials(dir_path, dir_fd, false, DENIALS_LOCK_WAIT).map(Some)
}

/// The lock for a command that is about to store an exclusion. The folder of the exclusions is
/// made only here, when the first exclusion is stored, so a command that refuses before that
/// leaves no new folder behind. The store is read again under the lock, because another command
/// may have stored something since the command looked without the folder.
fn lock_to_store(
    paths: &SandyardPaths,
    lock: Option<DenialsLock>,
) -> SandyardResult<(DenialsLock, DenialsStore)> {
    let lock = match lock {
        Some(lock) => lock,
        None => lock_denials_exclusive(paths, true)?
            .ok_or_else(|| internal("Could not open Sandyard denials directory."))?,
    };
    let store = read_denials_store_locked(&lock)?;
    Ok((lock, store))
}

fn lock_denials_shared(
    paths: &SandyardPaths,
    wait: Duration,
) -> SandyardResult<Option<DenialsLock>> {
    let Some((dir_path, dir_fd)) = open_denials_root(paths, false)? else {
        return Ok(None);
    };
    lock_denials(dir_path, dir_fd, true, wait).map(Some)
}

/// How long a command or a start waits for the lock of the exclusions. A command that stopped must
/// not hold every start of every project without a word.
pub(crate) const DENIALS_LOCK_WAIT: Duration = Duration::from_secs(10);

/// Takes the lock of the exclusions, exclusive or shared, as the lock of the key bindings is
/// taken: it tries at least once, waits for `wait` at most, and then refuses and says why.
fn lock_denials(
    dir_path: PathBuf,
    dir_fd: File,
    shared: bool,
    wait: Duration,
) -> SandyardResult<DenialsLock> {
    let lock_file = File::open(pinned(&dir_fd))
        .map_err(error)
        .map_err(at(&dir_path))?;
    let until = Instant::now() + wait;
    loop {
        let tried = if shared {
            lock_file.try_lock_shared()
        } else {
            lock_file.try_lock()
        };
        match tried {
            Ok(()) => break,
            Err(TryLockError::Error(e)) => return Err(at(&dir_path)(error(e))),
            Err(TryLockError::WouldBlock) if Instant::now() < until => {
                sleep(Duration::from_millis(20));
            }
            Err(TryLockError::WouldBlock) => {
                return Err(at(&dir_path)(
                    Refusal::new(
                        RefusalKind::YardBusy,
                        "Another command of Sandyard still uses the exclusions.",
                    )
                    .with_hint("Try again in a moment, or stop the other command of Sandyard."),
                ));
            }
        }
    }
    Ok(DenialsLock {
        dir_path,
        lock_file,
    })
}

/// What `allow` and `deny` hold while they change lists and exclusions. The lock of the exclusions
/// is not enough: its folder is made only by the first exclusion, so before it there is nothing to
/// lock. This one is on the folder of Sandyard's data, which is there before.
#[must_use]
pub(crate) enum RulesEdit {
    Held(#[allow(dead_code)] File),
    /// There is no folder of Sandyard's data, so there is no yard and no exclusion either.
    NoData,
    /// Another `allow` or `deny` still holds it.
    Busy,
}

/// How long `deny` waits for another `allow` or `deny`. The owner may need the server closed now,
/// so after that it goes on without the lock.
pub(crate) const DENY_EDIT_WAIT: Duration = Duration::from_secs(3);

/// Takes the lock of [`RulesEdit`] within `wait`. With `create`, a missing folder of Sandyard's data
/// is made.
pub(crate) fn lock_rules_edit(
    paths: &SandyardPaths,
    create: bool,
    wait: Duration,
) -> SandyardResult<RulesEdit> {
    let Some((path, dir)) = open_data_root(paths, create)? else {
        return Ok(RulesEdit::NoData);
    };
    let lock = File::open(pinned(&dir)).map_err(error).map_err(at(&path))?;
    let until = Instant::now() + wait;
    loop {
        match lock.try_lock() {
            Ok(()) => return Ok(RulesEdit::Held(lock)),
            Err(TryLockError::Error(e)) => return Err(at(&path)(error(e))),
            Err(TryLockError::WouldBlock) if Instant::now() < until => {
                sleep(Duration::from_millis(20));
            }
            Err(TryLockError::WouldBlock) => return Ok(RulesEdit::Busy),
        }
    }
}

/// `allow` is not urgent: it waits as for the exclusions, and refuses when the other command takes
/// longer.
fn lock_for_allow(paths: &SandyardPaths, create: bool) -> SandyardResult<RulesEdit> {
    match lock_rules_edit(paths, create, DENIALS_LOCK_WAIT)? {
        RulesEdit::Busy => Err(Refusal::new(
            RefusalKind::YardBusy,
            "Another `sandyard allow`, `sandyard deny` or `sandyard tools add` still changes the rules.",
        )
        .with_hint("Try again in a moment, or stop the other command of Sandyard.")),
        edit => Ok(edit),
    }
}

fn open_or_create_projects_denials_dir(lock: &DenialsLock) -> SandyardResult<(PathBuf, File)> {
    let projects_path = lock.dir_path.join(PROJECTS_DENIALS_DIR);
    let root_anchor = anchor(&lock.dir_path)?;
    let fd = match child(&root_anchor, Path::new(PROJECTS_DENIALS_DIR)) {
        Ok(fd) => fd,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            ensure_private_dir(&projects_path)?;
            child(&root_anchor, Path::new(PROJECTS_DENIALS_DIR))
                .map_err(error)
                .map_err(at(&projects_path))?
        }
        Err(e) => return Err(at(&projects_path)(error(e))),
    };
    if !fd
        .metadata()
        .map_err(error)
        .map_err(at(&projects_path))?
        .is_dir()
    {
        return Err(at(&projects_path)(refuse("expected directory")));
    }
    private(&fd).map_err(at(&projects_path))?;
    Ok((projects_path, fd))
}

fn check_transient_temp_entry(dir: &File, dir_path: &Path, entry_name: &str) -> SandyardResult<()> {
    let path = dir_path.join(entry_name);
    match fs::symlink_metadata(pinned(dir).join(entry_name)) {
        Ok(m) => {
            owned(&m).map_err(at(&path))?;
            if !m.is_file() {
                return Err(at(&path)(refuse("expected regular temporary file")));
            }
            if m.permissions().mode() & 0o077 != 0 || m.nlink() != 1 {
                return Err(at(&path)(refuse(
                    "unsafe permissions or links on temporary file",
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(at(&path)(error(e))),
    }
}

fn parse_denial_file_text(text: &str, file_path: &Path) -> SandyardResult<BTreeSet<AllowedServer>> {
    if text.len() as u64 > MAX_RULES_FILE_BYTES {
        return Err(at(file_path)(Refusal::new(
            RefusalKind::InvalidRules,
            format!("Exclusions file exceeds {MAX_RULES_FILE_BYTES} bytes."),
        )));
    }
    let raw: DenialFile = serde_json::from_str(text).map_err(|e| {
        at(file_path)(Refusal::new(
            RefusalKind::InvalidRules,
            format!("Invalid exclusions file: {e}"),
        ))
    })?;
    let mut set = BTreeSet::new();
    for entry in &raw.denied_servers {
        let server = validate_listed_server(entry).map_err(at(file_path))?;
        set.insert(server);
    }
    Ok(set)
}

fn read_denial_file_in_dir(
    dir_anchor: &File,
    dir_path: &Path,
    file_name: &str,
) -> SandyardResult<Option<BTreeSet<AllowedServer>>> {
    let file_path = dir_path.join(file_name);
    let found = match child(dir_anchor, Path::new(file_name)) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(at(&file_path)(error(e))),
    };
    if !found
        .metadata()
        .map_err(error)
        .map_err(at(&file_path))?
        .is_file()
    {
        return Err(at(&file_path)(refuse("expected regular file")));
    }
    check_access(&found, true).map_err(at(&file_path))?;
    let mut text = String::new();
    let open = File::open(pinned(&found))
        .map_err(error)
        .map_err(at(&file_path))?;
    if let Err(e) = open
        .take(MAX_RULES_FILE_BYTES + 1)
        .read_to_string(&mut text)
    {
        return Err(at(&file_path)(Refusal::new(
            RefusalKind::InvalidRules,
            format!("The exclusions cannot be read: {e}"),
        )));
    }
    parse_denial_file_text(&text, &file_path).map(Some)
}

/// What the owner excluded for every yard, read alone: no list, no exclusion of a project or of
/// a yard is looked at. For a run whose rules cannot be read now, for example because the
/// exclusions of its project are damaged. The answer only ever names servers to close, so
/// nothing can open through it. `wait` is as for [`reload_effective_rules`].
pub(crate) fn global_exclusions(
    paths: &SandyardPaths,
    wait: Duration,
) -> SandyardResult<BTreeSet<AllowedServer>> {
    let Some(lock) = lock_denials_shared(paths, wait)? else {
        return Ok(BTreeSet::new());
    };
    let root_anchor = anchor(&lock.dir_path)?;
    private(&root_anchor).map_err(at(&lock.dir_path))?;
    let global = read_denial_file_in_dir(&root_anchor, &lock.dir_path, GLOBAL_DENIALS_FILE)?;
    Ok(global.unwrap_or_default())
}

/// Strictly inspects every entry in `<data_base>/denials/` and `<data_base>/denials/projects/` so
/// any damaged, foreign, symlinked, or wide-mode entry fails closed rather than acting as empty.
fn read_denials_store_locked(lock: &DenialsLock) -> SandyardResult<DenialsStore> {
    let root_anchor = anchor(&lock.dir_path)?;
    private(&root_anchor).map_err(at(&lock.dir_path))?;
    let mut store = DenialsStore::default();
    let entries = crate::yards::names(&lock.lock_file).map_err(at(&lock.dir_path))?;
    for entry in entries {
        if entry == GLOBAL_DENIALS_FILE {
            if let Some(set) =
                read_denial_file_in_dir(&root_anchor, &lock.dir_path, GLOBAL_DENIALS_FILE)?
            {
                store.global = set;
            }
        } else if entry == format!(".{GLOBAL_DENIALS_FILE}.tmp") {
            check_transient_temp_entry(&lock.lock_file, &lock.dir_path, &entry)?;
        } else if entry == PROJECTS_DENIALS_DIR {
            let projects_path = lock.dir_path.join(PROJECTS_DENIALS_DIR);
            let projects_anchor = child(&root_anchor, Path::new(PROJECTS_DENIALS_DIR))
                .map_err(error)
                .map_err(at(&projects_path))?;
            if !projects_anchor
                .metadata()
                .map_err(error)
                .map_err(at(&projects_path))?
                .is_dir()
            {
                return Err(at(&projects_path)(refuse("expected directory")));
            }
            private(&projects_anchor).map_err(at(&projects_path))?;
            let projects_list_fd = File::open(pinned(&projects_anchor))
                .map_err(error)
                .map_err(at(&projects_path))?;
            let proj_entries =
                crate::yards::names(&projects_list_fd).map_err(at(&projects_path))?;
            for proj_entry in proj_entries {
                if let Some(tmp_stem) = proj_entry
                    .strip_prefix('.')
                    .and_then(|s| s.strip_suffix(".json.tmp"))
                    && validate_project_denial_key(tmp_stem).is_ok()
                {
                    check_transient_temp_entry(&projects_list_fd, &projects_path, &proj_entry)?;
                    continue;
                }
                let Some(project_key) = proj_entry.strip_suffix(".json") else {
                    return Err(at(&projects_path.join(&proj_entry))(refuse(
                        "unexpected file in project exclusions directory",
                    )));
                };
                if validate_project_denial_key(project_key).is_err() {
                    return Err(at(&projects_path.join(&proj_entry))(refuse(
                        "unexpected file in project exclusions directory",
                    )));
                }
                // A file that cannot be read stops its own project and no other. Each reader of
                // the store asks for the project that it is about.
                match read_denial_file_in_dir(&projects_anchor, &projects_path, &proj_entry) {
                    Ok(Some(set)) => {
                        store.projects.insert(project_key.to_owned(), set);
                    }
                    Ok(None) => (),
                    Err(reason) => store.unreadable.push(UnreadableExclusions {
                        project_id: project_key.to_owned(),
                        file: projects_path.join(&proj_entry),
                        reason,
                    }),
                }
            }
        } else {
            return Err(at(&lock.dir_path.join(&entry))(refuse(
                "unexpected file in exclusions directory",
            )));
        }
    }
    Ok(store)
}

fn read_yard_denials_locked(
    yard_locked_dir: &File,
    yard_dir_path: &Path,
) -> SandyardResult<BTreeSet<AllowedServer>> {
    let temp_name = format!(".{YARD_DENIALS_FILE}.tmp");
    check_transient_temp_entry(yard_locked_dir, yard_dir_path, &temp_name)?;
    let yard_anchor = anchor(yard_dir_path)?;
    private(&yard_anchor).map_err(at(yard_dir_path))?;
    Ok(
        read_denial_file_in_dir(&yard_anchor, yard_dir_path, YARD_DENIALS_FILE)?
            .unwrap_or_default(),
    )
}

/// Prepare the exclusion file before changing a list, but publish it only after
/// the list. With a full disk the yard can then keep inheriting the global list.
fn write_denial_set_locked<'a>(
    locked_dir: &File,
    file: &Path,
    servers: &BTreeSet<AllowedServer>,
    write_list: impl FnOnce() -> SandyardResult<Option<&'a AllowedServer>>,
) -> SandyardResult<()> {
    let name = file
        .file_name()
        .ok_or_else(|| at(file)(refuse("expected the path of a file")))?;
    let mut temp_name = OsString::from(".");
    temp_name.push(name);
    temp_name.push(".tmp");
    let temp = pinned(locked_dir).join(temp_name);
    if let Err(e) = fs::remove_file(&temp)
        && e.kind() != ErrorKind::NotFound
    {
        return Err(at(file)(error(e)));
    }
    let payload = DenialFile {
        denied_servers: servers.iter().map(ToString::to_string).collect(),
    };
    let mut bytes = serde_json::to_vec(&payload).map_err(internal)?;
    bytes.push(b'\n');
    if bytes.len() as u64 > MAX_RULES_FILE_BYTES {
        return Err(at(file)(Refusal::new(
            RefusalKind::InvalidRules,
            format!("Exclusions would exceed {MAX_RULES_FILE_BYTES} bytes. The file is unchanged."),
        )));
    }

    let stage = || {
        let mut options = OpenOptions::new();
        let mut f = options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        f.set_permissions(Permissions::from_mode(0o600))?;
        let (first, second) = bytes.split_at(bytes.len() / 2);
        f.write_all(first)?;
        #[cfg(test)]
        if FAIL_DENIAL_WRITE.replace(false) {
            return Err(std::io::Error::from_raw_os_error(libc::ENOSPC));
        }
        f.write_all(second)?;
        f.sync_all()
    };
    let unchanged = |e| internal(format!("{file:?} is unchanged: {e}"));
    let written = stage().map_err(unchanged).and_then(|()| write_list());
    let written = written.inspect_err(|_| {
        let _ = fs::remove_file(&temp);
    })?;
    #[cfg(test)]
    if FAIL_DENIAL_RENAME.replace(false) {
        fs::remove_file(&temp).unwrap();
    }
    if let Err(e) = fs::rename(&temp, pinned(locked_dir).join(name)) {
        let _ = fs::remove_file(&temp);
        let mut refusal = unchanged(e);
        if let Some(server) = written {
            refusal.message = format!(
                "{server} is on the list, but the exclusion still stands. {}",
                refusal.message
            );
            refusal = refusal.with_hint("Correct the problem and run the same `allow` again.");
        }
        return Err(refusal);
    }
    if let Err(e) = locked_dir.sync_all() {
        eprintln!("sandyard: warning: {file:?} is changed, but a power loss now may undo it: {e}");
    }
    Ok(())
}

fn write_allowed_and_clear_yard_denial(
    dir: &File,
    layout: &YardLayout,
    server: &AllowedServer,
    inherited: Option<&[AllowedServer]>,
) -> SandyardResult<()> {
    let locked_dir = File::open(pinned(dir)).map_err(error)?;
    locked_dir.lock().map_err(error)?;
    let yard_dir_path = layout.yard_rules_file.parent().unwrap_or(&layout.yard_dir);
    let mut yard_denials = read_yard_denials_locked(&locked_dir, yard_dir_path)?;
    let list = || {
        write_allowed_locked(
            &locked_dir,
            &layout.yard_rules_file,
            server,
            inherited,
            Some(&layout.yard_id),
            || Ok(()),
        )?;
        Ok(Some(server))
    };
    if yard_denials.remove(server) {
        let denials_path = yard_dir_path.join(YARD_DENIALS_FILE);
        write_denial_set_locked(&locked_dir, &denials_path, &yard_denials, list)?;
    } else {
        list()?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn resolve_servers_with_base(
    paths: &SandyardPaths,
    base_servers: &[AllowedServer],
    project_servers: &[AllowedServer],
    preset: Option<&PresetSpec>,
    project_id: Option<&str>,
    yard_id: Option<&YardId>,
    yard_rules_file: Option<&Path>,
    mode: ServerResolveMode<'_>,
    wait: Duration,
) -> SandyardResult<(ResolvedServers, DenialSets)> {
    if let Some(pid) = project_id {
        validate_project_denial_key(pid)?;
    }

    let mut listed_settings = BTreeSet::new();
    for s in base_servers {
        listed_settings.insert(validate_listed_server(&s.to_string())?);
    }
    for s in project_servers {
        listed_settings.insert(validate_listed_server(&s.to_string())?);
    }

    let mut preset_defaults = Vec::new();
    if let Some(p) = preset {
        for s in &p.default_servers {
            preset_defaults.push(validate_listed_server(&s.to_string())?);
        }
    }

    let sets = {
        let lock = lock_denials_shared(paths, wait)?;
        read_denial_sets(paths, lock.as_ref(), project_id, yard_id, yard_rules_file)?
    };
    let scopes_for = |server: &AllowedServer| sets.scopes_for(server);

    if let (Some(p), ServerResolveMode::Launch { active_key_servers }) = (preset, mode) {
        for req in &preset_defaults {
            if active_key_servers.contains(req) {
                continue;
            }
            let scopes = scopes_for(req);
            if !scopes.is_empty() {
                return Err(refuse_denied_required_server(p, req, &scopes, yard_id));
            }
        }
    }

    let mut unioned = listed_settings.clone();
    for s in &preset_defaults {
        unioned.insert(s.clone());
    }

    let mut allowed_servers = Vec::new();
    let mut excluded = Vec::new();
    for server in unioned {
        let scopes = scopes_for(&server);
        // A denied preset server gets here only when a key route serves it, or on reload. Either
        // way the owner and the log hear that it left the list.
        if scopes.is_empty() {
            allowed_servers.push(server);
        } else {
            excluded.push(ExcludedServer { server, scopes });
        }
    }

    let resolved = ResolvedServers {
        allowed_servers,
        excluded,
    };
    Ok((resolved, sets))
}

/// The three sets of exclusions that stand for one yard of one project.
#[derive(Debug, Default)]
pub(crate) struct DenialSets {
    global: BTreeSet<AllowedServer>,
    project: BTreeSet<AllowedServer>,
    yard: BTreeSet<AllowedServer>,
}

impl DenialSets {
    /// Every scope that excludes `server`, the widest first.
    fn scopes_for(&self, server: &AllowedServer) -> Vec<DenialScope> {
        [
            (DenialScope::Global, &self.global),
            (DenialScope::Project, &self.project),
            (DenialScope::Yard, &self.yard),
        ]
        .into_iter()
        .filter(|(_, set)| set.contains(server))
        .map(|(scope, _)| scope)
        .collect()
    }

    /// Whether any scope excludes `server`, whether or not it is on any list.
    pub(crate) fn excludes(&self, server: &AllowedServer) -> bool {
        [&self.global, &self.project, &self.yard]
            .into_iter()
            .any(|set| set.contains(server))
    }
}

/// Reads the exclusions of `project_id` and of the yard while `lock` is held. Without a lock the
/// folder of the exclusions is not there, so only the yard's own file can exclude something. A
/// project whose file cannot be read refuses.
fn read_denial_sets(
    paths: &SandyardPaths,
    lock: Option<&DenialsLock>,
    project_id: Option<&str>,
    yard_id: Option<&YardId>,
    yard_rules_file: Option<&Path>,
) -> SandyardResult<DenialSets> {
    let mut store = read_denials_store(lock)?;
    if let Some(pid) = project_id {
        store.check_readable(pid)?;
    }
    let project = project_id
        .and_then(|pid| store.projects.remove(pid))
        .unwrap_or_default();
    let yard = if let Some(rules_file) = yard_rules_file {
        let yard_dir_path = rules_file
            .parent()
            .ok_or_else(|| at(rules_file)(refuse("expected the path of a file")))?;
        let yard_anchor = anchor(yard_dir_path)?;
        private(&yard_anchor).map_err(at(yard_dir_path))?;
        let list_fd = File::open(pinned(&yard_anchor))
            .map_err(error)
            .map_err(at(yard_dir_path))?;
        read_yard_denials_locked(&list_fd, yard_dir_path)?
    } else if let Some(yid) = yard_id {
        match open_denials_yard_dir_optional(paths, yid)? {
            Some((resolved_yard_path, list_fd)) => {
                read_yard_denials_locked(&list_fd, &resolved_yard_path)?
            }
            None => BTreeSet::new(),
        }
    } else {
        BTreeSet::new()
    };
    Ok(DenialSets {
        global: store.global,
        project,
        yard,
    })
}

/// A shared hold on the exclusions, for a decision about one server that a `deny` must not
/// overtake: every `deny` stores its exclusion under the exclusive lock, so while this hold
/// stands, no exclusion of any scope is added or removed.
pub(crate) struct ExclusionsHold {
    lock: DenialsLock,
}

/// Takes the shared lock of the exclusions within `wait`, and refuses with
/// [`RefusalKind::YardBusy`] when a command of Sandyard holds it longer. On first use it makes
/// the empty folder that is locked, and writes no exclusion into it.
pub(crate) fn hold_exclusions(
    paths: &SandyardPaths,
    wait: Duration,
) -> SandyardResult<ExclusionsHold> {
    let (dir_path, dir_fd) = open_denials_root(paths, true)?
        .ok_or_else(|| internal("Could not open Sandyard denials directory."))?;
    let lock = lock_denials(dir_path, dir_fd, true, wait)?;
    Ok(ExclusionsHold { lock })
}

impl ExclusionsHold {
    /// Every scope that excludes `server` for the yard of `yard_rules_file` in `project_id`,
    /// whether or not the server is on any list. Refuses when any of the three cannot be read.
    pub(crate) fn scopes_of(
        &self,
        paths: &SandyardPaths,
        project_id: &str,
        yard_rules_file: &Path,
        server: &AllowedServer,
    ) -> SandyardResult<Vec<DenialScope>> {
        validate_project_denial_key(project_id)?;
        let sets = read_denial_sets(
            paths,
            Some(&self.lock),
            Some(project_id),
            None,
            Some(yard_rules_file),
        )?;
        Ok(sets.scopes_for(server))
    }
}

fn open_denials_yard_dir_optional(
    paths: &SandyardPaths,
    yard: &YardId,
) -> SandyardResult<Option<(PathBuf, File)>> {
    let resolved = crate::yards::resolved(paths)?;
    if !resolved.yards_dir.try_exists().map_err(error)? {
        return Ok(None);
    }
    let root = anchor(&resolved.yards_dir)?;
    private(&root).map_err(at(&resolved.yards_dir))?;
    let yard_path = resolved.yards_dir.join(yard.as_str());
    let yard_fd = match child(&root, Path::new(yard.as_str())) {
        Ok(fd) => fd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(at(&yard_path)(error(e))),
    };
    private(&yard_fd).map_err(at(&yard_path))?;
    let open = File::open(pinned(&yard_fd))
        .map_err(error)
        .map_err(at(&yard_path))?;
    Ok(Some((yard_path, open)))
}

#[cfg(test)]
mod unit_tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::symlink;
    use std::os::unix::process::ExitStatusExt;
    use std::process::{Command, Stdio};

    #[test]
    fn generated_server_edits_round_trip_comments_and_limits() {
        let mut inputs = crate::generated::Inputs::new();
        for _ in 0..128 {
            let n = inputs.number();
            let newline = inputs.pick(&["\n", "\r\n"]);
            let list = inputs.pick(&[
                "['old.example']",
                "['old.example',]",
                "[\n  'old.example', # keep, ]\n]",
                "[\n    'old.example' # keep, ]\n]",
                "[]",
            ]);
            let text = format!("# 界 {n}\nallowed_servers = {list}\n[limits]\nmemory = '512M'\n")
                .replace('\n', newline);
            inputs.case(&text);
            let old = parse_rules_toml(&text).unwrap();
            let port = inputs.pick(&[1, 79, 81, 443, 8443, 65535]);
            inputs.case((&text, port));
            let server = validate_listed_server(&format!("new{n}.example:{port}")).unwrap();
            let (added, new_list) = add_server(&text, &server, None).unwrap();
            assert!(!new_list);
            let mut expected = old.clone();
            expected.allowed_servers.push(server.clone());
            expected.allowed_servers.sort();
            assert_eq!(parse_rules_toml(&added).unwrap(), expected);
            assert_eq!(
                add_server(&added, &server, None).unwrap(),
                (added.clone(), false)
            );
            let (removed, changed, _) = remove_server(&added, &server, None).unwrap();
            assert!(changed);
            assert_eq!(parse_rules_toml(&removed).unwrap(), old);
            for line in text.lines() {
                if let Some((_, comment)) = line.split_once('#') {
                    assert!(removed.contains(&format!("#{comment}")), "{removed:?}");
                }
            }
        }
    }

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
        let _ = write_allowed(&dir, Path::new(&rules_path), &server, None, None, || {
            println!("MIDWRITE_READY");
            let _ = std::io::stdout().flush();
            let mut line = String::new();
            let _ = std::io::stdin().read_line(&mut line);
            Ok(())
        });
    }

    #[test]
    fn an_edit_that_loses_or_changes_anything_else_is_refused() {
        let old =
            "allowed_servers = ['a.org']\ntool_dirs = []\n[limits]\nmemory = '3GB'\ncpus = 1.5\n";
        let servers = ["a.org", "b.org"].map(|s| validate_server_target(s).unwrap());
        let new = old.replace("'a.org'", "'a.org', 'b.org'");
        check_edit(old, &new, &servers, true).expect("the right edit");
        for (what, bad) in [
            ("nothing added", old.to_owned()),
            ("one server too many", new.replace("'b", "'c.org', 'b")),
            ("a server lost", new.replace("'a.org', ", "")),
            ("an empty list lost", new.replace("tool_dirs = []\n", "")),
            ("a built-in value lost", new.replace("cpus = 1.5\n", "")),
            ("a memory limit lost", new.replace("memory = '3GB'\n", "")),
            (
                "an empty table lost",
                new.replace("[limits]\nmemory = '3GB'\ncpus = 1.5\n", ""),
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

    /// Only the list changes, whatever else stands in the file, and each name comes back as it is.
    #[test]
    fn tool_folders_are_added_at_the_end_and_nothing_else_changes() {
        let added = |text: &str, dirs: &[&str]| {
            let dirs: Vec<PathBuf> = dirs.iter().map(PathBuf::from).collect();
            add_tool_dirs(text, &dirs)
        };
        for (old, new) in [
            ("", "tool_dirs = [\"/n\"]\n"),
            (
                "# mine\n[limits]\ncpus = 1.5 # few\n",
                "tool_dirs = [\"/n\"]\n# mine\n[limits]\ncpus = 1.5 # few\n",
            ),
            (
                "\u{feff}own_addresses = []\r\n",
                "\u{feff}tool_dirs = [\"/n\"]\r\nown_addresses = []\r\n",
            ),
            ("tool_dirs = []\n", "tool_dirs = [\"/n\"]\n"),
            (
                "allowed_servers = ['a.org']\ntool_dirs = ['/z', \"/a\"] # both\n",
                "allowed_servers = ['a.org']\ntool_dirs = ['/z', \"/a\", \"/n\"] # both\n",
            ),
            ("tool_dirs = ['/z', ]", "tool_dirs = ['/z', \"/n\" ]"),
            (
                "tool_dirs = [\r\n    '/z', # one, two\r\n    '/a' # no comma\r\n]\r\n",
                "tool_dirs = [\r\n    '/z', # one, two\r\n    '/a', # no comma\r\n    \"/n\",\r\n]\r\n",
            ),
            // The same folder in another spelling.
            ("tool_dirs = ['//n/.']\n", "tool_dirs = ['//n/.']\n"),
        ] {
            assert_eq!(added(old, &["/n"]).unwrap(), new, "{old:?}");
        }
        let names = [
            "/a b",
            "/it's",
            "/\"q\"",
            "/back\\slash\\",
            "/'''",
            "/\"\"\"'",
            "/#",
            "/[x], ]",
            "/漢字",
        ];
        for text in ["", "tool_dirs = [\n]\n[shared]\ncpus = 4\n"] {
            let new = added(text, &names).unwrap();
            let rules = parse_rules_toml(&new).unwrap();
            assert_eq!(rules.tool_dirs, names.map(PathBuf::from), "{new}");
            // The control: one that is there already is not added again.
            assert_eq!(added(&new, &names).unwrap(), new);
        }
        // Nothing is added to a file with a mistake, and nothing that the rules do not take.
        assert!(added("tool_dirs = '/a'\n", &["/n"]).is_err());
        assert!(added("[limits]\nother = 1\n", &["/n"]).is_err());
        assert!(added("", &["relative"]).is_err());
        assert!(added("", &["/a/../b"]).is_err());
    }

    /// Between the look at the file and the change, the owner saves a list of their own.
    #[test]
    fn a_hand_edit_beside_the_new_tool_folder_stays() {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        // Nobody else can write above it, as they can in `/tmp`.
        fs::set_permissions(&base, Permissions::from_mode(0o700)).unwrap();
        let paths = SandyardPaths::with_base(&base);
        let file = &paths.config_file;
        let save = |text: &str| {
            fs::write(file, text).unwrap();
            fs::set_permissions(file, Permissions::from_mode(0o600)).unwrap();
        };
        let dir = [PathBuf::from("/home/you/tools")];
        add_global_tool_dirs(&paths, &dir, &[], || Ok(())).unwrap();
        assert_eq!(
            fs::read_to_string(file).unwrap(),
            "tool_dirs = [\"/home/you/tools\"]\n"
        );

        let (first, edited) = ("# mine\n", "# mine, edited\ntool_dirs = []\n");
        save(first);
        let refused = add_global_tool_dirs(&paths, &dir, &[], || {
            save(edited);
            Ok(())
        });
        assert_eq!(refused.unwrap_err().kind, RefusalKind::YardBusy);
        assert_eq!(fs::read_to_string(file).unwrap(), edited);

        // The last look at the folders refuses, or the list is not the one of the question.
        save(first);
        let refused = add_global_tool_dirs(&paths, &dir, &[], || Err(refuse("another folder")));
        assert_eq!(refused.unwrap_err().message, "another folder");
        let refused = add_global_tool_dirs(&paths, &dir, &["/other".into()], || Ok(()));
        assert!(
            refused
                .unwrap_err()
                .message
                .contains("has changed since the question")
        );
        assert_eq!(fs::read_to_string(file).unwrap(), first);
    }

    /// A hand edit that the owner saves while `allow` or `deny` writes the file stays, also when
    /// the editor writes into the file itself, and the command asks to be run again. Without such
    /// an edit both write.
    #[test]
    fn a_hand_edit_saved_meanwhile_is_not_written_over() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("config.toml");
        let temp = tmp.path().join(".config.toml.tmp");
        // As most editors save: a new file in place of the old one.
        let renamed = |text: &str| {
            let new = tmp.path().join("edit");
            fs::write(&new, text).unwrap();
            fs::set_permissions(&new, Permissions::from_mode(0o600)).unwrap();
            fs::rename(&new, &path).unwrap();
        };
        // As some editors save: into the file itself.
        let in_place = |text: &str| fs::write(&path, text).unwrap();
        let dir = || File::open(tmp.path()).unwrap();
        let first = "# mine\nallowed_servers = [\"old.example\"]\n";
        let saved = "# mine, edited\nallowed_servers = []\n";
        let added = validate_server_target("new.example").unwrap();
        let listed = validate_server_target("old.example").unwrap();

        // Without a hand edit, both write, and the comment stays.
        renamed(first);
        write_allowed(&dir(), &path, &added, None, None, || Ok(())).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(
            text.starts_with("# mine\n") && text.contains("new.example"),
            "{text}"
        );
        assert!(write_denied(&dir(), &path, &listed, None, None, || Ok(())).unwrap());
        assert!(!fs::read_to_string(&path).unwrap().contains("old.example"));
        assert!(!temp.exists());

        for (how, save) in [
            ("renamed", &renamed as &dyn Fn(&str)),
            ("in place", &in_place),
        ] {
            renamed(first);
            let err = write_allowed(&dir(), &path, &added, None, None, || {
                save(saved);
                Ok(())
            })
            .unwrap_err();
            assert_eq!(err.kind, RefusalKind::YardBusy, "{how}: {err}");
            assert!(err.message.contains("changed nothing"), "{how}: {err}");
            assert!(err.hint.unwrap().contains("Run the command again"), "{how}");
            assert_eq!(fs::read_to_string(&path).unwrap(), saved, "{how}");
            assert!(!temp.exists(), "{how}");

            renamed(first);
            let err = write_denied(&dir(), &path, &listed, None, None, || {
                save(saved);
                Ok(())
            })
            .unwrap_err();
            assert_eq!(err.kind, RefusalKind::YardBusy, "{how}: {err}");
            assert_eq!(fs::read_to_string(&path).unwrap(), saved, "{how}");
            assert!(!temp.exists(), "{how}");
        }

        // The owner makes the file while `allow` makes it.
        fs::remove_file(&path).unwrap();
        let err = write_allowed(&dir(), &path, &added, None, None, || {
            renamed(saved);
            Ok(())
        })
        .unwrap_err();
        assert_eq!(err.kind, RefusalKind::YardBusy, "{err}");
        assert_eq!(fs::read_to_string(&path).unwrap(), saved);

        // The owner removes the file while `allow` changes it.
        renamed(first);
        let err = write_allowed(&dir(), &path, &added, None, None, || fs::remove_file(&path))
            .unwrap_err();
        assert_eq!(err.kind, RefusalKind::YardBusy, "{err}");
        assert!(!path.exists() && !temp.exists());
    }

    /// What takes the place of an empty file meanwhile, a link or a folder, is no edit that the
    /// command may write over: it stays where the owner put it.
    #[test]
    fn a_link_or_a_folder_in_the_place_of_an_empty_file_stays() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("config.toml");
        let temp = tmp.path().join(".config.toml.tmp");
        let dir = || File::open(tmp.path()).unwrap();
        let added = validate_server_target("new.example").unwrap();
        let target = tmp.path().join("elsewhere.toml");
        fs::write(&target, "").unwrap();
        // Positive control: an empty file that stays is changed.
        fs::write(&path, "").unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
        write_allowed(&dir(), &path, &added, None, None, || Ok(())).unwrap();
        assert!(fs::read_to_string(&path).unwrap().contains("new.example"));
        let link = || symlink(&target, &path);
        let folder = || fs::create_dir(&path);
        let puts: [(&str, &dyn Fn() -> std::io::Result<()>); 2] =
            [("a link", &link), ("a folder", &folder)];
        for (what, put) in puts {
            fs::write(&path, "").unwrap();
            fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
            let err = write_allowed(&dir(), &path, &added, None, None, || {
                fs::remove_file(&path)?;
                put()
            })
            .unwrap_err();
            assert_eq!(err.kind, RefusalKind::YardBusy, "{what}: {err}");
            let m = path.symlink_metadata().unwrap();
            match what {
                "a link" => assert_eq!(fs::read_link(&path).unwrap(), target, "{what}"),
                _ => assert!(m.is_dir(), "{what}"),
            }
            assert!(temp.symlink_metadata().is_err(), "{what}");
            assert_eq!(fs::read_to_string(&target).unwrap(), "", "{what}");
            if m.is_dir() {
                fs::remove_dir(&path).unwrap();
            } else {
                fs::remove_file(&path).unwrap();
            }
        }
    }

    #[test]
    fn a_failed_exclusion_write_leaves_the_inherited_list_alone() {
        for scope in [DenialScope::Yard, DenialScope::Project, DenialScope::Global] {
            let tmp =
                tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
            let paths = SandyardPaths::with_base(tmp.path());
            let project = tmp.path().join("project");
            fs::create_dir_all(project.join(".git/objects")).unwrap();
            fs::create_dir_all(project.join(".git/refs")).unwrap();
            fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
            let id = crate::yards::identify_project(&project).unwrap();
            let (stage, lock) = crate::yards::acquire_yard(&paths, &id, None, None).unwrap();
            let yard = crate::yards::finalize_staging_yard(&stage).unwrap();
            crate::yards::tests::release(lock);
            let global = scope == DenialScope::Global;
            let place = (!global).then_some(project.as_path());
            let name = (scope == DenialScope::Yard).then_some(&yard.yard_id);
            let host = "shop.example";
            let allow = || run_allow_command(&paths, host, place, name, global);
            let listed = || {
                let file = if global {
                    &paths.config_file
                } else {
                    &yard.yard_rules_file
                };
                fs::read_to_string(file).unwrap().contains(host)
            };
            let open = || {
                let rules = Some(yard.yard_rules_file.as_path());
                let eff =
                    load_effective_rules(&paths, rules, None, &RunOverrides::default()).unwrap();
                eff.rules
                    .allowed_servers
                    .contains(&validate_server_target(host).unwrap())
            };
            crate::control::run_deny_command(&paths, host, global, place, name).unwrap();
            assert!(!yard.yard_rules_file.exists() && !paths.config_file.exists());

            FAIL_DENIAL_WRITE.set(true);
            let e = allow().unwrap_err();
            assert!(
                e.message.contains("No space left on device"),
                "{scope:?}: {e}"
            );
            assert!(
                !yard.yard_rules_file.exists() && !paths.config_file.exists(),
                "{scope:?}"
            );

            // The second time the server is already on the list.
            for _ in 0..2 {
                FAIL_DENIAL_RENAME.set(true);
                let e = allow().unwrap_err();
                assert!(
                    e.message.contains("No such file or directory"),
                    "{scope:?}: {e}"
                );
                assert!(
                    e.message.contains("shop.example:443 is on the list"),
                    "{scope:?}: {e}"
                );
                assert!(
                    e.message.contains("exclusion still stands"),
                    "{scope:?}: {e}"
                );
                assert!(e.hint.unwrap().contains("run the same"), "{scope:?}");
                assert!(listed() && !open(), "{scope:?}");
            }
            allow().unwrap();
            assert!(listed() && open(), "{scope:?}");
        }
    }

    /// `allow` and `deny` of the same server, of the same or of another width, where the second
    /// begins while the first runs. That is also so when the first `deny` ever makes the folder of
    /// the exclusions, and the first command stops there a moment. The second one waits, and the
    /// end is what the second one says: a `deny` that answered is never undone, and a refused
    /// `allow` writes nothing. Nowhere is the server listed while an exclusion keeps it closed.
    #[test]
    fn allow_and_deny_at_the_same_time_end_as_the_second_one_says() {
        type Step = fn(&SandyardPaths, &Path) -> SandyardResult<()>;
        const HOST: &str = "race.example";
        let y1 = || YardId::new("y1").unwrap();
        let allow_global: Step = |p, _| run_allow_command(p, HOST, None, None, true).map(drop);
        let allow_project: Step =
            |p, project| run_allow_command(p, HOST, Some(project), None, false).map(drop);
        let allow_yard: Step = |p, project| {
            let yard = YardId::new("y1").unwrap();
            run_allow_command(p, HOST, Some(project), Some(&yard), false).map(drop)
        };
        let deny_global: Step = |p, _| crate::control::run_deny_command(p, HOST, true, None, None);
        let deny_project: Step =
            |p, project| crate::control::run_deny_command(p, HOST, false, Some(project), None);
        // The first, the second, whether the server is open for the yard at the end, whether the
        // second is refused, and whether the global list may still name it.
        let cases: [(&str, Step, Step, bool, bool, bool); 8] = [
            (
                "allow --global, deny --global",
                allow_global,
                deny_global,
                false,
                false,
                false,
            ),
            (
                "deny --global, allow --global",
                deny_global,
                allow_global,
                true,
                false,
                true,
            ),
            (
                "allow --yard, deny --global",
                allow_yard,
                deny_global,
                false,
                false,
                false,
            ),
            (
                "deny --global, allow --yard",
                deny_global,
                allow_yard,
                false,
                true,
                false,
            ),
            (
                "allow --yard, deny",
                allow_yard,
                deny_project,
                false,
                false,
                false,
            ),
            (
                "deny, allow --yard",
                deny_project,
                allow_yard,
                false,
                true,
                false,
            ),
            (
                "allow, deny --global",
                allow_project,
                deny_global,
                false,
                false,
                false,
            ),
            (
                "allow --global, deny",
                allow_global,
                deny_project,
                false,
                false,
                true,
            ),
        ];
        for (what, first, second, open, refused, global_may_list) in cases {
            let tmp =
                tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
            let paths = SandyardPaths::with_base(tmp.path());
            let project = tmp.path().join("project");
            fs::create_dir_all(project.join(".git/objects")).unwrap();
            fs::create_dir_all(project.join(".git/refs")).unwrap();
            fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
            ensure_private_dir(paths.config_file.parent().unwrap()).unwrap();
            fs::write(
                &paths.config_file,
                "allowed_servers = [\"steady.example\"]\n",
            )
            .unwrap();
            fs::set_permissions(&paths.config_file, Permissions::from_mode(0o600)).unwrap();
            let id = crate::yards::identify_project(&project).unwrap();
            let (stage, lock) = crate::yards::acquire_yard(&paths, &id, None, Some(&y1())).unwrap();
            let yard = crate::yards::finalize_staging_yard(&stage).unwrap();
            drop(lock);
            assert!(
                open_denials_root(&paths, false).unwrap().is_none(),
                "{what}"
            );

            let later = std::sync::Arc::new(std::sync::Mutex::new(None));
            let (to_later, place, base) = (later.clone(), project.clone(), paths.clone());
            NO_EXCLUSIONS_YET.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    let run = std::thread::spawn(move || second(&base, &place));
                    *to_later.lock().unwrap() = Some(run);
                    // Without a lock the second one would be through by now.
                    std::thread::sleep(Duration::from_millis(200));
                }));
            });
            first(&paths, &project).unwrap_or_else(|e| panic!("{what}: {e}"));
            NO_EXCLUSIONS_YET.with(|hook| hook.borrow_mut().take());
            let run = later.lock().unwrap().take();
            let answer = run
                .unwrap_or_else(|| panic!("{what}: the second did not run"))
                .join();
            let answer = answer.unwrap();
            assert_eq!(answer.is_err(), refused, "{what}: {answer:?}");

            let server = validate_server_target(HOST).unwrap();
            let names = |file: &Path| {
                let text = fs::read_to_string(file).unwrap_or_default();
                parse_rules_toml(&text)
                    .unwrap()
                    .allowed_servers
                    .contains(&server)
            };
            let rules = Some(&*yard.yard_rules_file);
            let eff = load_effective_rules(&paths, rules, None, &RunOverrides::default()).unwrap();
            assert_eq!(eff.rules.allowed_servers.contains(&server), open, "{what}");
            if !open {
                assert!(!names(&yard.yard_rules_file), "{what}: listed in the yard");
                if !global_may_list {
                    assert!(!names(&paths.config_file), "{what}: listed for all");
                }
            }
        }
    }

    #[test]
    fn dash_commands_in_the_wider_exclusion_refusal() {
        let server = validate_server_target("shop.example").unwrap();
        let yard = YardId::new("-demo").unwrap();
        let err = refuse_wider_exclusion_for_yard(&server, &yard, true, false);
        printed::check_dash_commands(&err.message, 1);
    }

    /// A `deny` waits only a moment for another command that holds the lock, and then closes the
    /// server all the same.
    #[test]
    fn deny_closes_the_server_also_when_another_command_holds_the_rules() {
        let tmp =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let paths = SandyardPaths::with_base(tmp.path());
        ensure_private_dir(paths.config_file.parent().unwrap()).unwrap();
        fs::write(&paths.config_file, "allowed_servers = [\"held.example\"]\n").unwrap();
        fs::set_permissions(&paths.config_file, Permissions::from_mode(0o600)).unwrap();
        let RulesEdit::Held(held) = lock_rules_edit(&paths, true, Duration::ZERO).unwrap() else {
            panic!("nobody else has this folder");
        };
        assert!(matches!(
            lock_rules_edit(&paths, true, Duration::ZERO).unwrap(),
            RulesEdit::Busy
        ));
        let began = Instant::now();
        crate::control::run_deny_command(&paths, "held.example", true, None, None).unwrap();
        assert!(began.elapsed() >= DENY_EDIT_WAIT, "{:?}", began.elapsed());
        let text = fs::read_to_string(&paths.config_file).unwrap();
        let server = validate_server_target("held.example").unwrap();
        assert!(
            !parse_rules_toml(&text)
                .unwrap()
                .allowed_servers
                .contains(&server)
        );
        let lock = lock_denials_exclusive(&paths, false).unwrap();
        assert!(
            read_denials_store(lock.as_ref())
                .unwrap()
                .global
                .contains(&server)
        );
        // Closing the file is not enough: a program that another test starts at this moment has a
        // copy of it until it runs, and the lock stays as long. Here a copy is always there.
        let copy = held.try_clone().unwrap();
        held.unlock().unwrap();
        assert!(matches!(
            lock_rules_edit(&paths, false, Duration::ZERO).unwrap(),
            RulesEdit::Held(_)
        ));
        drop(copy);
    }

    /// While another command holds the rules, `deny` first closes the server in the running yards
    /// and then waits. They hear it once more after the exclusion is stored, because the other
    /// command could have opened it again. The control: that second time comes after the wait.
    #[test]
    fn deny_closes_the_server_in_running_yards_before_it_waits_for_the_rules() {
        use crate::control::{ControlListener, ControlRequest, ControlResponse};
        let tmp =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let paths = SandyardPaths::with_base(tmp.path());
        ensure_private_dir(paths.config_file.parent().unwrap()).unwrap();
        fs::write(&paths.config_file, "allowed_servers = [\"held.example\"]\n").unwrap();
        fs::set_permissions(&paths.config_file, Permissions::from_mode(0o600)).unwrap();
        let run = crate::types::RunId::new("run-1").unwrap();
        let mut listener = ControlListener::bind(&paths, &run).unwrap();
        let held = lock_rules_edit(&paths, true, Duration::ZERO).unwrap();
        assert!(matches!(held, RulesEdit::Held(_)));
        let server = validate_server_target("held.example").unwrap();
        let stored = || {
            let lock = lock_denials_exclusive(&paths, false).unwrap();
            read_denials_store(lock.as_ref())
                .unwrap()
                .global
                .contains(&server)
        };
        let began = Instant::now();
        let deny_paths = paths.clone();
        let deny = std::thread::spawn(move || {
            crate::control::run_deny_command(&deny_paths, "held.example", true, None, None)
        });
        let mut heard = Vec::new();
        loop {
            if let Some((client, request)) = listener.try_accept().unwrap() {
                let deny = ControlRequest::Deny {
                    server: server.clone(),
                };
                assert_eq!(request, deny);
                heard.push((began.elapsed(), stored()));
                client.reply(&ControlResponse::Ok { cut: 1 });
            } else if deny.is_finished() {
                break;
            } else {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        deny.join().unwrap().unwrap();
        assert_eq!(heard.len(), 2, "{heard:?}");
        assert!(heard[0].0 < DENY_EDIT_WAIT / 2 && !heard[0].1, "{heard:?}");
        assert!(heard[1].0 >= DENY_EDIT_WAIT && heard[1].1, "{heard:?}");
        assert!(stored());
        drop(held);
    }

    /// A run that answers `deny` before the wait and has ended by the second time keeps its
    /// answer: a run that could not write the line to its full log is named, with
    /// `yard-not-confirmed`. The control: a run that cut a connection lets `deny` succeed. Both
    /// times the exclusion is stored.
    #[test]
    fn deny_keeps_what_a_run_answered_before_it_waited_for_the_rules() {
        use crate::control::{ControlListener, ControlResponse};
        for refused in [true, false] {
            let tmp =
                tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
            let paths = SandyardPaths::with_base(tmp.path());
            ensure_private_dir(paths.config_file.parent().unwrap()).unwrap();
            fs::write(&paths.config_file, "allowed_servers = [\"held.example\"]\n").unwrap();
            fs::set_permissions(&paths.config_file, Permissions::from_mode(0o600)).unwrap();
            let run = crate::types::RunId::new("run-1").unwrap();
            let mut listener = ControlListener::bind(&paths, &run).unwrap();
            let held = lock_rules_edit(&paths, true, Duration::ZERO).unwrap();
            assert!(matches!(held, RulesEdit::Held(_)));
            let deny_paths = paths.clone();
            let deny = std::thread::spawn(move || {
                crate::control::run_deny_command(&deny_paths, "held.example", true, None, None)
            });
            let end = Instant::now() + DENY_EDIT_WAIT / 2;
            let client = loop {
                if let Some((client, _)) = listener.try_accept().unwrap() {
                    break client;
                }
                assert!(
                    Instant::now() < end,
                    "the run did not hear the deny before the wait"
                );
                std::thread::sleep(Duration::from_millis(5));
            };
            client.reply(&match refused {
                true => ControlResponse::Refused {
                    refusal: internal("The log is full."),
                },
                false => ControlResponse::Ok { cut: 1 },
            });
            // The run ends, and its socket goes with it, before the lock is free.
            drop(listener);
            drop(held);
            let answer = deny.join().unwrap();
            if refused {
                let e = answer.unwrap_err();
                assert_eq!(e.code, "yard-not-confirmed", "{e:?}");
                assert!(e.message.contains("run run-1 (The log is full)"), "{e:?}");
            } else {
                answer.unwrap();
            }
            let server = validate_server_target("held.example").unwrap();
            let lock = lock_denials_exclusive(&paths, false).unwrap();
            assert!(
                read_denials_store(lock.as_ref())
                    .unwrap()
                    .global
                    .contains(&server)
            );
        }
    }

    /// What the owner does between both exchanges is newer than the edit that is going back, so
    /// it stays: a removal, a link, or a file that cannot be read. The command asks to be run
    /// again.
    #[test]
    fn what_the_owner_does_between_both_exchanges_stays() {
        for what in ["removed", "a link", "cannot be read", "in place"] {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.toml");
            let temp = tmp.path().join(".config.toml.tmp");
            let target = tmp.path().join("elsewhere.toml");
            let staged = File::options()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temp)
                .unwrap();
            // The command read the empty list, and a hand edit is there before the exchange.
            fs::write(&path, "# edited\n").unwrap();
            let (at, to) = (path.clone(), target.clone());
            BETWEEN.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    if what == "in place" {
                        let before = fs::metadata(&at).unwrap().ino();
                        fs::write(&at, "# newer\n").unwrap();
                        assert_eq!(fs::metadata(&at).unwrap().ino(), before);
                        return;
                    }
                    fs::remove_file(&at).unwrap();
                    match what {
                        "removed" => {}
                        "a link" => symlink(&to, &at).unwrap(),
                        _ => {
                            fs::write(&at, "# newer\n").unwrap();
                            fs::set_permissions(&at, Permissions::from_mode(0o000)).unwrap();
                        }
                    }
                }));
            });
            let placed = put_in_place(
                &File::open(tmp.path()).unwrap(),
                OsStr::new(".config.toml.tmp"),
                OsStr::new("config.toml"),
                Some("allowed_servers = []\n"),
                "",
                &staged,
            );
            assert!(matches!(placed, Ok(false)), "{what}: {placed:?}");
            match what {
                "removed" => assert!(path.symlink_metadata().is_err(), "{what}"),
                "a link" => assert_eq!(fs::read_link(&path).unwrap(), target, "{what}"),
                "in place" => {
                    assert_eq!(fs::read_to_string(&path).unwrap(), "# newer\n", "{what}");
                    assert_eq!(fs::read_to_string(&temp).unwrap(), "# edited\n", "{what}");
                }
                _ => {
                    assert_eq!(path.metadata().unwrap().mode() & 0o7777, 0, "{what}");
                    fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
                    assert_eq!(fs::read_to_string(&path).unwrap(), "# newer\n", "{what}");
                }
            }
        }
    }

    /// `allow` or `deny` ends between both exchanges, by a kill or because the second one fails. Then
    /// the hand edit is only at the other name. No later command deletes it: each one names it, until
    /// the owner has moved it.
    #[test]
    fn a_hand_edit_outlives_an_end_between_both_exchanges() {
        use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
        let first = "allowed_servers = [\"old.example\"]\n";
        let saved = "allowed_servers = [\"old.example\"]\n[limits]\nmax_processes = 96\n";
        let added = validate_server_target("new.example").unwrap();
        let listed = validate_server_target("old.example").unwrap();
        for (is_allow, is_killed) in [(true, true), (false, true), (true, false), (false, false)] {
            let what = format!("allow: {is_allow}, killed: {is_killed}");
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.toml");
            let dir = || File::open(tmp.path()).unwrap();
            let write = |text: &str| {
                fs::write(&path, text).unwrap();
                fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
            };
            let change = |is_allow, save: bool| {
                let after_half = || {
                    if save {
                        write(saved);
                    }
                    Ok(())
                };
                match is_allow {
                    true => write_allowed(&dir(), &path, &added, None, None, after_half),
                    false => write_denied(&dir(), &path, &listed, None, None, after_half).map(drop),
                }
            };
            write(first);
            let place = tmp.path().to_owned();
            BETWEEN.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || match is_killed {
                    // Nothing after this line of the command runs, as after SIGKILL.
                    true => resume_unwind(Box::new("killed")),
                    false => {
                        fs::set_permissions(&place, Permissions::from_mode(0o500)).unwrap();
                    }
                }));
            });
            let ended = catch_unwind(AssertUnwindSafe(|| change(is_allow, true)));
            fs::set_permissions(tmp.path(), Permissions::from_mode(0o700)).unwrap();
            // The control: the file has the version that is based on the old text.
            assert!(!fs::read_to_string(&path).unwrap().contains("96"), "{what}");
            let mut refusals = vec![];
            match ended {
                Err(_) => assert!(is_killed, "{what}"),
                Ok(result) => {
                    assert!(!is_killed, "{what}");
                    refusals.push(result.unwrap_err());
                    assert!(refusals[0].message.contains("Permission denied"), "{what}");
                }
            }

            for is_allow in [true, false] {
                let again = change(is_allow, false);
                let texts = fs::read_dir(tmp.path()).unwrap();
                let mut texts = texts.map(|e| fs::read_to_string(e.unwrap().path()).unwrap());
                assert!(texts.any(|text| text == saved), "{what}: the edit is gone");
                refusals.push(again.unwrap_err());
            }
            let kept = tmp.path().join(".config.toml.kept");
            assert_eq!(fs::read_to_string(&kept).unwrap(), saved, "{what}");
            for refusal in refusals {
                assert_eq!(refusal.kind, RefusalKind::UnsafeFolder, "{what}: {refusal}");
                let named = format!("{kept:?} is another version of {path:?}.");
                assert!(refusal.message.starts_with(&named), "{what}: {refusal}");
                assert!(refusal.hint.unwrap().contains("Compare it with"), "{what}");
            }

            // What the hint says works.
            fs::rename(&kept, &path).unwrap();
            change(true, false).unwrap();
            change(false, false).unwrap();
            let text = fs::read_to_string(&path).unwrap();
            assert!(text.contains("max_processes = 96"), "{what}: {text}");
            assert!(text.contains("new.example"), "{what}: {text}");
            assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 1, "{what}");
        }
    }

    /// The owner saves up to three times while `allow` or `deny` changes places. The last save, one that
    /// cannot be read and one whose file has been removed stay at the other name, and are named.
    #[test]
    fn no_save_between_the_exchanges_is_deleted() {
        let added = validate_server_target("new.example").unwrap();
        let listed = validate_server_target("old.example").unwrap();
        for (is_allow, case) in [true, false].into_iter().flat_map(|is_allow| {
            ["last", "unreadable", "removed", "equal", "metadata"].map(|case| (is_allow, case))
        }) {
            let what = format!("allow: {is_allow}, {case}");
            let text = move |n: u32| {
                if (case, n) == ("equal", 3) || (case, n) == ("metadata", 2) {
                    let servers = if is_allow {
                        "\"old.example\", \"new.example\""
                    } else {
                        ""
                    };
                    return format!("allowed_servers = [{servers}]\n# save 0\n");
                }
                format!("allowed_servers = [\"old.example\"]\n# save {n}\n")
            };
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.toml");
            let kept = tmp.path().join(".config.toml.kept");
            let dir = || File::open(tmp.path()).unwrap();
            // As most editors save: a new file in place of the old one.
            let place = tmp.path().to_owned();
            let save = move |n: u32, mode: u32| {
                let edit = place.join("edit");
                fs::write(&edit, text(n)).unwrap();
                fs::set_permissions(&edit, Permissions::from_mode(mode)).unwrap();
                fs::rename(&edit, place.join("config.toml")).unwrap();
            };
            let change = |save: &dyn Fn()| {
                let after_half = || {
                    save();
                    Ok(())
                };
                match is_allow {
                    true => write_allowed(&dir(), &path, &added, None, None, after_half),
                    false => write_denied(&dir(), &path, &listed, None, None, after_half).map(drop),
                }
            };
            save(0, 0o600);
            let (at, again) = (path.clone(), save.clone());
            BETWEEN.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    if case == "removed" {
                        return fs::remove_file(&at).unwrap();
                    }
                    if case == "equal" || case == "metadata" {
                        let last = if case == "equal" { 3 } else { 2 };
                        assert_eq!(fs::read_to_string(&at).unwrap(), text(last));
                    }
                    again(2, 0o600);
                    if case == "metadata" {
                        FAIL_STAGED_LOOK.set(true);
                        return;
                    }
                    let mode = if case == "unreadable" { 0o000 } else { 0o600 };
                    BETWEEN.with(|hook| {
                        *hook.borrow_mut() = Some(Box::new(move || again(3, mode)));
                    });
                }));
            });
            let first = change(&|| save(1, 0o600));
            // The control: every save of this case has happened.
            assert!(BETWEEN.with(|hook| hook.borrow().is_none()), "{what}");
            let second = change(&|| ());
            assert!(kept.exists(), "{what}: the save is gone");
            fs::set_permissions(&kept, Permissions::from_mode(0o600)).unwrap();
            let (live, aside) = match case {
                "removed" => (None, text(1)),
                "metadata" => (Some(text(1)), text(2)),
                _ => (Some(text(2)), text(3)),
            };
            assert_eq!(fs::read_to_string(&path).ok(), live, "{what}");
            assert_eq!(fs::read_to_string(&kept).unwrap(), aside, "{what}");
            for refusal in [first.unwrap_err(), second.unwrap_err()] {
                assert_eq!(refusal.kind, RefusalKind::UnsafeFolder, "{what}: {refusal}");
                let named = format!("{kept:?} is another version of {path:?}.");
                assert!(refusal.message.starts_with(&named), "{what}: {refusal}");
            }
        }
    }

    #[test]
    fn a_failed_lookup_does_not_claim_a_saved_version_exists() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("config.toml");
        let kept = tmp.path().join(".config.toml.kept");
        let dir = File::open(tmp.path()).unwrap();
        let rights = |mode| dir.set_permissions(Permissions::from_mode(mode)).unwrap();
        let denied = std::io::Error::from_raw_os_error(libc::EACCES).to_string();
        refuse_kept(&dir, &file).unwrap();
        rights(0o600);
        let result = refuse_kept(&dir, &file);
        rights(0o700);
        let e = result.unwrap_err();
        assert_eq!(e.kind, RefusalKind::UnsafeFolder);
        assert!(e.message.contains(&format!("{kept:?}")), "{e}");
        assert!(e.message.contains(&denied), "{e}");
        assert!(!e.message.contains("another version"), "{e}");
        assert!(e.hint.is_none(), "{e}");
        assert!(!kept.try_exists().unwrap());
        refuse_kept(&dir, &file).unwrap();
    }

    #[test]
    fn launch_kept_warnings_cover_global_yard_both_neither_and_lookup_error() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(tmp.path());
        fs::create_dir_all(paths.config_file.parent().unwrap()).unwrap();
        let yard_dir = paths.yards_dir.join("yard-1");
        fs::create_dir_all(&yard_dir).unwrap();
        let yard_rules = yard_dir.join("rules.toml");
        let global_kept = paths.config_file.with_file_name(".config.toml.kept");
        let yard_kept = yard_rules.with_file_name(".rules.toml.kept");

        // Neither path has a `.kept` file.
        assert!(kept_warnings(&paths, Some(&yard_rules)).is_empty());

        // Global `.kept` only.
        fs::write(&global_kept, "allowed_servers = []\n").unwrap();
        let warnings = kept_warnings(&paths, Some(&yard_rules));
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains(&format!("{global_kept:?}")),
            "{warnings:?}"
        );
        assert!(
            warnings[0].contains(&format!("{:?}", paths.config_file)),
            "{warnings:?}"
        );
        assert!(warnings[0].contains("Compare it with"), "{warnings:?}");
        assert!(warnings[0].contains("move "), "{warnings:?}");

        // Both global and yard `.kept`.
        fs::write(&yard_kept, "allowed_servers = []\n").unwrap();
        let warnings = kept_warnings(&paths, Some(&yard_rules));
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(
            warnings[0].contains(&format!("{global_kept:?}")),
            "{warnings:?}"
        );
        assert!(
            warnings[1].contains(&format!("{yard_kept:?}")),
            "{warnings:?}"
        );
        assert!(
            warnings[1].contains(&format!("{yard_rules:?}")),
            "{warnings:?}"
        );

        // Yard `.kept` only.
        fs::remove_file(&global_kept).unwrap();
        let warnings = kept_warnings(&paths, Some(&yard_rules));
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains(&format!("{yard_kept:?}")),
            "{warnings:?}"
        );
        fs::remove_file(&yard_kept).unwrap();

        // Lookup error (unsearchable directory) is distinguished from an existing `.kept` file.
        let denied = std::io::Error::from_raw_os_error(libc::EACCES).to_string();
        let config_dir = paths.config_file.parent().unwrap();
        fs::set_permissions(config_dir, Permissions::from_mode(0o600)).unwrap();
        let warnings = kept_warnings(&paths, Some(&yard_rules));
        fs::set_permissions(config_dir, Permissions::from_mode(0o700)).unwrap();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains(&format!("{global_kept:?}")),
            "{warnings:?}"
        );
        assert!(warnings[0].contains(&denied), "{warnings:?}");
        assert!(!warnings[0].contains("another version"), "{warnings:?}");
        assert!(!warnings[0].contains("Compare it with"), "{warnings:?}");

        // A directory at `.kept` is described as a directory, not another version of the rules.
        fs::create_dir(&global_kept).unwrap();
        let warnings = kept_warnings(&paths, Some(&yard_rules));
        fs::remove_dir(&global_kept).unwrap();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("directory"), "{warnings:?}");
        assert!(!warnings[0].contains("another version"), "{warnings:?}");
        assert!(!warnings[0].contains("Compare it with"), "{warnings:?}");
    }

    #[test]
    fn kept_warning_does_not_wait_on_held_lock_or_advise_moving_on_open_error() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(tmp.path());
        let config_dir = paths.config_file.parent().unwrap();
        fs::create_dir_all(config_dir).unwrap();
        let global_kept = paths.config_file.with_file_name(".config.toml.kept");
        fs::write(&global_kept, "allowed_servers = []\n").unwrap();

        // When the folder lock is held, emit no warning and do not wait at all.
        let held = File::open(config_dir).unwrap();
        held.lock().unwrap();
        let began = Instant::now();
        let warnings = kept_warnings(&paths, None);
        let elapsed = began.elapsed();
        drop(held);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(
            elapsed < Duration::from_millis(100),
            "kept_warnings waited {elapsed:?} while lock was held"
        );

        // When `.kept` is visible via search permission (0o100) but the folder cannot be opened to
        // check the lock, advise rechecking rather than moving the file.
        fs::set_permissions(config_dir, Permissions::from_mode(0o100)).unwrap();
        let warnings = kept_warnings(&paths, None);
        fs::set_permissions(config_dir, Permissions::from_mode(0o700)).unwrap();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("Recheck after any rules edit finishes"),
            "{warnings:?}"
        );
        assert!(!warnings[0].contains("move "), "{warnings:?}");
        assert!(!warnings[0].contains("Compare it with"), "{warnings:?}");
    }

    #[test]
    fn a_failed_cleanup_names_the_saved_version_and_the_system_error() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("config.toml");
        let kept = tmp.path().join(".config.toml.kept");
        let dir = File::open(tmp.path()).unwrap();
        fs::write(&kept, "old").unwrap();
        let finish = || end_exchange(&dir, &file, Ok(true), Some("old"), "new", None);
        dir.set_permissions(Permissions::from_mode(0o500)).unwrap();
        let result = finish();
        dir.set_permissions(Permissions::from_mode(0o700)).unwrap();
        let e = result.unwrap_err();
        let denied = std::io::Error::from_raw_os_error(libc::EACCES).to_string();
        let named = format!("{kept:?} is another version");
        assert!(e.message.contains(&named), "{e}");
        assert!(e.message.contains(&denied), "{e}");
        assert!(e.hint.unwrap().contains("Compare it with"));
        assert_eq!(fs::read_to_string(&kept).unwrap(), "old");
        finish().unwrap();
        assert!(!kept.try_exists().unwrap());
    }

    #[test]
    fn a_kept_file_already_removed_counts_as_removed() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("config.toml");
        let kept = tmp.path().join(".config.toml.kept");
        let dir = File::open(tmp.path()).unwrap();
        fs::write(&kept, "old").unwrap();
        end_exchange_with_remove(&dir, &file, Ok(true), Some("old"), "new", None, |path| {
            fs::remove_file(path).unwrap();
            fs::remove_file(path)
        })
        .unwrap();
        assert!(!kept.try_exists().unwrap());
    }

    /// After each end of the exchange only one text may go from the other name. A folder in which
    /// everything can be deleted shows that the rule keeps the others.
    #[test]
    fn only_the_text_that_belongs_there_goes_after_the_exchange() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("config.toml");
        let kept = tmp.path().join(".config.toml.kept");
        let dir = File::open(tmp.path()).unwrap();
        type Placed = fn() -> std::io::Result<bool>;
        let ends: [(&str, Placed, &str); 3] = [
            ("in place", || Ok(true), "old"),
            ("back", || Ok(false), "new"),
            ("failed", || Err(ErrorKind::Other.into()), "new"),
        ];
        for (what, placed, ours) in ends {
            for text in ["old", "new", "of the owner", ""] {
                fs::write(&kept, text).unwrap();
                let staged = File::open(&kept).unwrap();
                let end = end_exchange(&dir, &path, placed(), Some("old"), "new", Some(&staged));
                assert_eq!(kept.exists(), text != ours, "{what}: {text:?}");
                let kind = end.err().map(|refusal| refusal.kind);
                let expected = match (text == ours, what) {
                    (false, _) => Some(RefusalKind::UnsafeFolder),
                    (true, "in place") => None,
                    (true, "back") => Some(RefusalKind::YardBusy),
                    (true, _) => Some(RefusalKind::InternalError),
                };
                assert_eq!(kind, expected, "{what}: {text:?}");
            }
        }
    }

    /// The first exchange takes a folder of the owner away from its name. If its place is empty at the
    /// second one, it goes back there with everything in it. Otherwise it would stay at the name of
    /// the temporary file, and stop every later `allow` and `deny`.
    #[test]
    fn a_folder_of_the_owner_does_not_stay_at_the_temporary_name() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("config.toml");
        let temp = tmp.path().join(".config.toml.tmp");
        let dir = || File::open(tmp.path()).unwrap();
        let added = validate_server_target("new.example").unwrap();
        fs::write(&path, "").unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
        let at = path.clone();
        BETWEEN.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || fs::remove_file(&at).unwrap()));
        });
        let err = write_allowed(&dir(), &path, &added, None, None, || {
            fs::remove_file(&path)?;
            fs::create_dir(&path)?;
            fs::write(path.join("mine"), "kept")
        })
        .unwrap_err();
        assert_eq!(err.kind, RefusalKind::YardBusy, "{err}");
        assert!(temp.symlink_metadata().is_err());
        assert_eq!(fs::read_to_string(path.join("mine")).unwrap(), "kept");

        // A folder that the owner has made at that name is not Sandyard's. Both commands leave it
        // there and name it.
        fs::rename(&path, &temp).unwrap();
        fs::write(&path, "allowed_servers = [\"new.example\"]\n").unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
        let more = validate_server_target("more.example").unwrap();
        for err in [
            write_allowed(&dir(), &path, &more, None, None, || Ok(())).unwrap_err(),
            write_denied(&dir(), &path, &added, None, None, || Ok(())).unwrap_err(),
        ] {
            assert!(err.message.contains(".config.toml.tmp"), "{err}");
            assert!(err.hint.unwrap().contains("Move it away"));
            assert_eq!(fs::read_to_string(temp.join("mine")).unwrap(), "kept");
        }
        fs::remove_dir_all(&temp).unwrap();
        write_allowed(&dir(), &path, &more, None, None, || Ok(())).unwrap();
        assert!(write_denied(&dir(), &path, &added, None, None, || Ok(())).unwrap());
    }

    /// `config.toml` keeps a mode by which nobody else can write, such as 0644; a new one gets
    /// 0600. Write access for group or others is never carried over.
    #[test]
    fn a_change_keeps_the_safe_mode_of_config_toml() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("config.toml");
        let dir = || File::open(tmp.path()).unwrap();
        let mode = || fs::metadata(&path).unwrap().mode() & 0o7777;
        let server = |name: &str| validate_server_target(name).unwrap();
        write_allowed(&dir(), &path, &server("a.example"), None, None, || Ok(())).unwrap();
        assert_eq!(mode(), 0o600);
        for kept in [0o644, 0o640, 0o600, 0o400] {
            fs::set_permissions(&path, Permissions::from_mode(kept)).unwrap();
            let added = server(&format!("m{kept:o}.example"));
            write_allowed(&dir(), &path, &added, None, None, || Ok(())).unwrap();
            assert_eq!(mode(), kept, "allow");
            assert!(write_denied(&dir(), &path, &added, None, None, || Ok(())).unwrap());
            assert_eq!(mode(), kept, "deny");
        }
        for (had, gets) in [(0o664, 0o644), (0o666, 0o644), (0o4755, 0o755)] {
            fs::set_permissions(&path, Permissions::from_mode(had)).unwrap();
            assert_eq!(
                kept_mode(&dir(), OsStr::new("config.toml")),
                gets,
                "{had:o}"
            );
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
        let err = write_allowed(&dir, &rules_path, &server, None, None, || {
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

    #[test]
    fn remove_server_with_a_comma_on_the_following_line() {
        let a = validate_server_target("a.example").unwrap();
        for between in ["\n", " # both\n", "\r\n  # both,\r\n"] {
            let doc = format!("allowed_servers = [\n  'a.example'{between}  , 'b.example'\n]\n");
            let (edited, changed, _) = remove_server(&doc, &a, None).unwrap();
            assert!(changed);
            assert_eq!(
                parse_rules_toml(&edited).unwrap().allowed_servers,
                [validate_server_target("b.example").unwrap()]
            );
            assert_eq!(edited.contains("# both"), between.contains("# both"));
        }
        let (edited, _, _) =
            remove_server("allowed_servers = [\n'a.example'\n,\n]\n", &a, None).unwrap();
        assert!(
            parse_rules_toml(&edited)
                .unwrap()
                .allowed_servers
                .is_empty()
        );
    }

    #[test]
    fn remove_server_preserves_comments_other_settings_and_narrows_inherited_lists() {
        let a = validate_server_target("a.example").unwrap();
        let b = validate_server_target("b.example").unwrap();
        let c = validate_server_target("c.example:8443").unwrap();

        // Inline single, first, middle, last, and duplicate spellings.
        let (out, changed, new_list) =
            remove_server("allowed_servers = [\"a.example\"]\n", &a, None).unwrap();
        assert_eq!(
            (out.as_str(), changed, new_list),
            ("allowed_servers = []\n", true, false)
        );

        let (out, changed, _) = remove_server(
            "allowed_servers = [\"A.EXAMPLE.\", \"b.example\", \"a.example:443\"]\n",
            &a,
            None,
        )
        .unwrap();
        assert!(changed);
        assert_eq!(out, "allowed_servers = [\"b.example\"]\n");

        let (out, changed, _) = remove_server(
            "allowed_servers = [\"a.example\", \"b.example\", \"c.example:8443\"]\n",
            &b,
            None,
        )
        .unwrap();
        assert!(changed);
        assert_eq!(
            out,
            "allowed_servers = [\"a.example\", \"c.example:8443\"]\n"
        );

        // Multi-line with comments and other tables preserved byte-for-byte.
        let doc = "\
# Global comment
allowed_servers = [
  # Keep comment
  \"a.example\", # note a
  \"b.example\", # note b
  \"c.example:8443\" # no trailing comma
]
tool_dirs = [\"/opt/tools\"]

[limits]
memory = \"3GB\"
";
        let (without_c, changed, _) = remove_server(doc, &c, None).unwrap();
        assert!(changed);
        assert!(without_c.contains("# Global comment"));
        assert!(without_c.contains("# Keep comment"));
        assert!(without_c.contains("# note b"));
        assert!(without_c.contains("\n  # no trailing comma\n]"));
        let (without_a, _, _) = remove_server(doc, &a, None).unwrap();
        assert!(without_a.contains("\n  # note a\n  \"b.example\""));
        assert!(!without_c.contains("c.example"));
        assert!(without_c.contains("memory = \"3GB\""));

        // Yard without its own list narrows from inherited global servers when needed.
        let yard_only_limits = "[limits]\nmemory = \"512MB\"\n";
        let inherited = [a.clone(), b.clone()];
        let (unchanged, changed, new_list) =
            remove_server(yard_only_limits, &c, Some(&inherited)).unwrap();
        assert_eq!(
            (unchanged.as_str(), changed, new_list),
            (yard_only_limits, false, false)
        );

        let (narrowed, changed, new_list) =
            remove_server(yard_only_limits, &a, Some(&inherited)).unwrap();
        assert!(changed && new_list);
        assert_eq!(
            narrowed,
            "allowed_servers = [\"b.example\"]\n[limits]\nmemory = \"512MB\"\n"
        );
    }

    #[test]
    fn each_file_about_servers_changes_the_stamps() {
        let dir = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let project_id = "a".repeat(64);
        let staging_dir = dir.path().join("staging");
        let yard_dir = dir.path().join("yard");
        let denials = paths.yards_dir.with_file_name(DENIALS_DIR_NAME);
        let files = [
            paths.config_file.clone(),
            denials.join(GLOBAL_DENIALS_FILE),
            denials
                .join(PROJECTS_DENIALS_DIR)
                .join(format!("{project_id}.json")),
            staging_dir.join("rules.toml"),
            staging_dir.join(YARD_DENIALS_FILE),
            yard_dir.join("rules.toml"),
            yard_dir.join(YARD_DENIALS_FILE),
        ];
        for file in &files {
            fs::create_dir_all(file.parent().unwrap()).unwrap();
        }
        let stamps = || rules_stamps(&paths, &project_id, Some(&staging_dir), &yard_dir);
        let write_atomic = |path: &Path, text: &str| {
            let new = path.with_extension("new");
            fs::write(&new, text).unwrap();
            fs::rename(&new, path).unwrap();
        };
        type Stamps = [FileStamp; RULES_STAMPS];
        let assert_only = |before: Stamps, after: Stamps, changed: usize| {
            for (i, (old, new)) in before.iter().zip(after.iter()).enumerate() {
                assert_eq!(old != new, i == changed, "entry {i}");
            }
        };
        let mut before = stamps();
        assert!(before[..7].iter().all(|stamp| stamp.is_none()));
        assert!(before[7..].iter().all(|stamp| stamp.is_some()));
        for (index, file) in files.iter().enumerate() {
            write_atomic(file, "aaaa");
            let after = stamps();
            assert_only(before, after, index);
            // The same length again: a new file still gets a new inode.
            write_atomic(file, "bbbb");
            let replaced = stamps();
            assert_only(after, replaced, index);
            // Unreadable without a write: only its mode changes.
            fs::set_permissions(file, fs::Permissions::from_mode(0o000)).unwrap();
            let locked_out = stamps();
            assert_only(replaced, locked_out, index);
            before = locked_out;
        }
        let folders = [
            paths.config_file.parent().unwrap().to_owned(),
            denials.parent().unwrap().to_owned(),
            denials.clone(),
            denials.join(PROJECTS_DENIALS_DIR),
            staging_dir.clone(),
            yard_dir.parent().unwrap().to_owned(),
            yard_dir.clone(),
        ];
        for (index, folder) in folders.iter().enumerate() {
            fs::set_permissions(folder, fs::Permissions::from_mode(0o777)).unwrap();
            let after = stamps();
            assert_only(before, after, 7 + index);
            before = after;
        }
        // The control: a new log in the yard, another project's exclusion and a strange file among
        // the exclusions change nothing.
        fs::write(yard_dir.join("run.log"), "log").unwrap();
        let other = denials
            .join(PROJECTS_DENIALS_DIR)
            .join(format!("{}.json", "b".repeat(64)));
        write_atomic(&other, "aaaa");
        fs::write(denials.join("stray"), "").unwrap();
        assert_eq!(stamps(), before);
    }

    #[test]
    fn no_settings_file_can_ask_for_the_whole_guarantee() {
        // Positive controls: valid limits in [limits] and [shared] are accepted.
        parse_rules_toml("[limits]\nmemory = \"1GiB\"\n[shared]\nmemory = \"2GiB\"\n").unwrap();
        for text in [
            "guarantee_memory = true\n",
            "guarantee-memory = true\n",
            "guaranteed_memory = \"1GiB\"\n",
            "guaranteed-memory = \"1GiB\"\n",
            "[limits]\nguarantee_memory = true\n",
            "[limits]\nguarantee-memory = true\n",
            "[limits]\nguaranteed_memory = \"1GiB\"\n",
            "[limits]\nguaranteed-memory = \"1GiB\"\n",
            "[shared]\nguarantee_memory = true\n",
            "[shared]\nguarantee-memory = true\n",
            "[shared]\nguaranteed_memory = \"1GiB\"\n",
            "[shared]\nguaranteed-memory = \"1GiB\"\n",
        ] {
            let err = parse_rules_toml(text).unwrap_err();
            assert_eq!(err.kind, RefusalKind::InvalidRules, "{text:?}");
            assert_eq!(
                err.hint.as_deref(),
                Some(GUARANTEE_OPTION_HINT),
                "{text:?}: {}",
                err.message
            );
        }
        // Any other table is also refused.
        let other_table = parse_rules_toml("[other]\nguarantee_memory = true\n").unwrap_err();
        assert_eq!(other_table.kind, RefusalKind::InvalidRules);
        // Unrelated unknown keys do not carry the guarantee-option hint.
        for text in [
            "extra_top = true\n",
            "[limits]\nextra_limit = 1\n",
            "[shared]\nextra_shared = 1\n",
        ] {
            let err = parse_rules_toml(text).unwrap_err();
            assert_eq!(err.kind, RefusalKind::InvalidRules, "{text:?}");
            assert_eq!(err.hint, None, "{text:?}");
        }
        // Loading from config.toml keeps the guarantee hint alongside the file path hint.
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let config = dir.path().join("config.toml");
        fs::write(&config, "[limits]\nguarantee_memory = true\n").unwrap();
        let mut rules = Rules::default();
        let err = load_file(&mut rules, &config, false).unwrap_err();
        assert_eq!(err.kind, RefusalKind::InvalidRules);
        let hint = err.hint.unwrap();
        assert!(
            hint.contains(GUARANTEE_OPTION_HINT) && hint.contains("Correct "),
            "{hint}"
        );
    }

    /// A number of processors in quotes is refused with what was written, never `NaN`. A size or a
    /// time with a space before its unit, as Sandyard itself shows them, is read. The controls: the
    /// usual forms still work, and a broken unit or a negative number is still refused.
    #[test]
    fn a_quoted_number_of_processors_and_a_unit_after_a_space_are_read_rightly() {
        for text in ["cpus = \"2\"", "cpus = true", "cpus = \"1.5\""] {
            let refused = parse_rules_toml(&format!("[limits]\n{text}\n")).unwrap_err();
            assert!(
                !refused.message.contains("NaN"),
                "{text}: {}",
                refused.message
            );
            assert!(
                refused
                    .message
                    .contains("This must be a number without quotes, such as 1.5"),
                "{text}: {}",
                refused.message
            );
            assert!(
                refused.message.contains(text.split("= ").nth(1).unwrap()),
                "{}",
                refused.message
            );
        }
        let read =
            parse_rules_toml("[limits]\nmemory = \"6 GiB\"\ntime_limit = \"30 min\"\n").unwrap();
        assert_eq!(read.limits.memory_bytes, 6 << 30);
        assert_eq!(read.limits.runtime_limit_secs, 30 * 60);
        let usual =
            parse_rules_toml("[limits]\ncpus = 2\nmemory = \"6GiB\"\ntime_limit = \"30m\"\n")
                .unwrap();
        assert_eq!(usual.limits.memory_bytes, 6 << 30);
        assert_eq!(usual.limits.cpu_quota_percent, 200);
        for text in [
            "memory = \"6 G iB\"",
            "memory = \"-6 GiB\"",
            "memory = \" GiB\"",
            "memory = \"6\"",
        ] {
            assert!(
                parse_rules_toml(&format!("[limits]\n{text}\n")).is_err(),
                "{text}"
            );
        }
    }

    #[test]
    fn low_memory_host_refuses_plainly_without_raising_limits_or_blaming_config() {
        // Positive control: a 1 GiB host produces a valid default limit >= 256 MiB.
        let one_gib = 1024 << 20;
        let mut ok_rules = Rules::default();
        ok_rules.limits.memory_bytes = crate::types::usual_memory_bytes(one_gib, None);
        assert!(ok_rules.limits.memory_bytes >= MIN_MEMORY_BYTES);
        check_limits_for_host(&ok_rules, Some(one_gib)).unwrap();

        // A 512 MB Linux VM (~480 MiB MemTotal) must not raise its default limit above what the
        // computer can give (240 MiB), and must refuse plainly as SharedLimitExceeded rather than
        // InvalidRules blaming config.toml.
        let small_host = 480 << 20;
        let default_mem = crate::types::usual_memory_bytes(small_host, None);
        assert_eq!(default_mem, 240 << 20);
        let mut small_rules = Rules::default();
        small_rules.limits.memory_bytes = default_mem;
        let err = check_limits_for_host(&small_rules, Some(small_host)).unwrap_err();
        assert_eq!(err.kind, RefusalKind::SharedLimitExceeded, "{err:?}");
        assert!(
            err.message.contains("480 MiB")
                && err.message.contains("240 MiB")
                && err.message.contains("256 MiB"),
            "{err}"
        );
        // `load_file` must not tell the owner to "Correct config.toml" for a host memory refusal.
        let annotated = annotate_file_error(err, Path::new("/etc/config.toml"), false);
        assert!(
            !annotated.hint.as_deref().unwrap_or("").contains("Correct "),
            "{annotated:?}"
        );

        // An explicit too-small limit in rules is still InvalidRules and blames the file.
        let mut explicit_small = Rules::default();
        explicit_small.limits.memory_bytes = 128 << 20;
        let err = check_limits_for_host(&explicit_small, Some(small_host)).unwrap_err();
        assert_eq!(err.kind, RefusalKind::InvalidRules, "{err:?}");
        let annotated = annotate_file_error(err, Path::new("/etc/config.toml"), false);
        assert!(
            annotated.hint.as_deref().unwrap_or("").contains("Correct "),
            "{annotated:?}"
        );
    }
}
