//! The owner's GitHub Apps: one record and one key for each App ID, the projects that each App is
//! granted to, the push settings of each project, and the number that a start of a yard takes
//! over. Also the one move of the store of Sandyard 0.2 into this form, for `crate::upgrade`.
//!
//! Every reader takes the lock of `push/` shared, every writer exclusive and only for its writes.
//! Nobody holds it while a key is decrypted, while GitHub is asked, or while the owner types: a
//! reader looks under the lock, decrypts without it, and looks again (see [`read_key_unlocked`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, TryLockError};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::escape::shell_name;
use crate::folders::{at, error, optional_anchor, pinned, refuse};
use crate::push::github::{
    fits_branch_name, parse_app_id, parse_repository_slug, parse_rsa_key_pair,
};
use crate::secrets::{
    CapturedSecret, PreparedSecret, SYSTEMD_CREDS_BIN, SecretBytes, SecretScope, StorageMode,
    capture_scoped_secret, commit_prepared_scoped_secret, data_subdir_path, ensure_data_subdir,
    make_process_non_dumpable, open_existing_data_subdir, prepare_scoped_secret, remove_scoped,
    secret_exists_scoped, secret_non_empty_scoped, secrets_dir_path, sync_dir_fd,
    write_atomic_locked,
};
use crate::types::{
    GrantChange, GrantedProject, ProjectIdentity, Refusal, RefusalKind, SandyardPaths,
    SandyardResult, YardId, escape_control_chars,
};
use crate::yards::{
    identify_project, identify_project_to_use, names, optional, recorded_root, regular, resolved,
};

/// The key of Sandyard 0.2, `secrets/github-app.private-key`. A record that the move wrote names it
/// until `push on --key-file` stores the key under the App's own name.
const OLD_KEY: &str = "private-key";
/// The App of Sandyard 0.2, `push/app.json`. Only the move reads it.
const OLD_APP: &str = "app.json";
const FORMAT_V1: u32 = 1;
const CLI_LOCK_WAIT: Duration = Duration::from_secs(2);
/// How long a request of a route waits for the store: as long as one request to GitHub may take.
const ROUTE_LOCK_WAIT: Duration = Duration::from_secs(15);
const MAX_READER_RETRIES: usize = 4;
const MAX_RECORD_BYTES: u64 = 1024 * 1024;

pub(crate) fn default_creds_bin() -> PathBuf {
    #[cfg(any(test, debug_assertions))]
    if let Some(p) = std::env::var_os("SANDYARD_TEST_CREDS_BIN").filter(|v| !v.is_empty()) {
        return PathBuf::from(p);
    }
    PathBuf::from(SYSTEMD_CREDS_BIN)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAppInfo {
    pub app_id: u64,
}

/// One project that may use one App, and the numbers of its permission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppGrant {
    pub project_id: String,
    pub project: GrantedProject,
    pub project_generation: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub yard_generations: BTreeMap<String, u64>,
}

impl AppGrant {
    fn validate(&self, next_generation: u64) -> SandyardResult<()> {
        validate_project_id_hex(&self.project_id)?;
        self.project.validate()?;
        let numbers =
            std::iter::once(self.project_generation).chain(self.yard_generations.values().copied());
        for number in numbers {
            if number == 0 || number >= next_generation {
                return Err(refuse("invalid permission number in GitHub App record"));
            }
        }
        for yard in self.yard_generations.keys() {
            YardId::new(yard)?;
        }
        Ok(())
    }

    /// The number that a start of `yard` takes over: the larger of the project's last change and
    /// this yard's last change.
    pub fn generation_for_yard(&self, yard: &YardId) -> u64 {
        let own = self.yard_generations.get(yard.as_str()).copied();
        self.project_generation.max(own.unwrap_or(0))
    }
}

/// `push/apps/ID.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredScopedApp {
    pub format_version: u32,
    pub app_id: u64,
    pub next_generation: u64,
    pub grants: Vec<AppGrant>,
    /// The key is still the one of Sandyard 0.2, at `secrets/github-app.private-key`, until
    /// `push on --key-file` stores it under the App's own name.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub key_from_0_2: bool,
}

/// The present time in milliseconds. Numbers start there, so a record that is made again never
/// hands out a number that an older one has given, as long as the clock is not set back.
fn now_ms() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(1, |d| {
        u64::try_from(d.as_millis()).unwrap_or(u64::MAX).max(1)
    })
}

impl StoredScopedApp {
    fn new(app_id: u64) -> Self {
        Self {
            format_version: FORMAT_V1,
            app_id,
            next_generation: now_ms(),
            grants: Vec::new(),
            key_from_0_2: false,
        }
    }

    /// The one place that says where the key of this App is.
    fn key_name(&self) -> String {
        match self.key_from_0_2 {
            true => OLD_KEY.to_owned(),
            false => scoped_app_secret_name(self.app_id),
        }
    }

    /// The larger of "the last one plus 1" and the present time.
    fn alloc_generation(&mut self) -> SandyardResult<u64> {
        let number = self.next_generation.max(now_ms());
        self.next_generation = number
            .checked_add(1)
            .ok_or_else(|| Refusal::new(RefusalKind::InternalError, "generation overflowed"))?;
        Ok(number)
    }

    fn validate(&self, app_id: u64) -> SandyardResult<()> {
        if self.format_version != FORMAT_V1 || self.app_id == 0 || self.app_id != app_id {
            return Err(refuse("invalid GitHub App record header"));
        }
        let (mut projects, mut grants) = (BTreeSet::new(), BTreeSet::new());
        for grant in &self.grants {
            grant.validate(self.next_generation)?;
            // Two grants with one project ID: one of them is of a repository that is gone.
            if !projects.insert(&grant.project_id) || !grants.insert(&grant.project.id) {
                return Err(refuse("two grants for one project in GitHub App record"));
            }
        }
        Ok(())
    }

    /// The one way to find a project's grant, for a start, a route and every command.
    fn grant_index(&self, grant_id: &str) -> Option<usize> {
        self.grants
            .iter()
            .position(|g| g.project.matches_grant_id(grant_id))
    }

    pub fn grant(&self, grant_id: &str) -> Option<&AppGrant> {
        self.grant_index(grant_id).map(|i| &self.grants[i])
    }

    /// A new grant with a new number. It takes away every other grant with the same project ID:
    /// that repository cannot exist any more.
    fn add_grant(&mut self, project: &ProjectIdentity) -> SandyardResult<u64> {
        let granted = GrantedProject::from_identity(project)?;
        let number = self.alloc_generation()?;
        self.grants
            .retain(|g| g.project_id != project.project_id && g.project.id != granted.id);
        self.grants.push(AppGrant {
            project_id: project.project_id.clone(),
            project: granted,
            project_generation: number,
            yard_generations: BTreeMap::new(),
        });
        Ok(number)
    }

    /// A new number for the whole project, and so for each of its yards.
    fn renew(&mut self, index: usize) -> SandyardResult<u64> {
        let number = self.alloc_generation()?;
        self.grants[index].project_generation = number;
        self.grants[index].yard_generations.clear();
        Ok(number)
    }
}

/// `push/projects/PROJECT.json`, the same form as in Sandyard 0.2, with `format_version` beside it
/// since 0.5 (see [`config_from`]). A field that this version does not know is refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectPushConfig {
    pub project_id: String,
    pub repository: String,
    pub repository_id: u64,
    pub installation_id: u64,
    pub app_id: u64,
    pub all_yards: bool,
    pub enabled_yards: BTreeSet<String>,
    pub disabled_yards: BTreeSet<String>,
}

impl ProjectPushConfig {
    pub fn is_enabled_for_yard(&self, yard: &YardId) -> bool {
        if self.enabled_yards.contains(yard.as_str()) {
            true
        } else if self.disabled_yards.contains(yard.as_str()) {
            false
        } else {
            self.all_yards
        }
    }

    pub fn has_any_enabled(&self) -> bool {
        self.all_yards || !self.enabled_yards.is_empty()
    }

    fn validate(&self, project_id: &str) -> SandyardResult<()> {
        validate_project_id_hex(project_id)?;
        if self.project_id != project_id
            || self.repository_id == 0
            || self.installation_id == 0
            || self.app_id == 0
            || !self.enabled_yards.is_disjoint(&self.disabled_yards)
        {
            return Err(refuse("invalid stored project push configuration"));
        }
        parse_repository_slug(&self.repository)?;
        for name in self.enabled_yards.iter().chain(&self.disabled_yards) {
            YardId::new(name)?;
        }
        Ok(())
    }
}

/// What a start plans for a yard with pushing. The routes get `grant_id` and `generation`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PushTarget {
    #[serde(default)]
    pub generation: Option<u64>,
    pub grant_id: String,
    pub repository: String,
    pub repository_id: u64,
    pub installation_id: u64,
    pub app_id: u64,
}

impl PushTarget {
    fn new(cfg: ProjectPushConfig, grant: &AppGrant, yard: &YardId) -> Self {
        Self {
            generation: Some(grant.generation_for_yard(yard)),
            grant_id: grant.project.id.clone(),
            repository: cfg.repository,
            repository_id: cfg.repository_id,
            installation_id: cfg.installation_id,
            app_id: cfg.app_id,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ActivePushError {
    ConfigInvalid,
    Disabled,
    RepositoryMismatch,
    AppCredentialsMissing,
    AppIdMismatch,
    Busy,
}

impl ActivePushError {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::ConfigInvalid => "pushing-config-invalid",
            Self::Disabled => "pushing-disabled",
            Self::RepositoryMismatch => "repository-mismatch",
            Self::AppCredentialsMissing => "app-credentials-missing",
            Self::AppIdMismatch => "app-id-mismatch",
            Self::Busy => "yard-busy",
        }
    }
}

pub(crate) struct ActivePush {
    pub(crate) target: PushTarget,
    pub(crate) app: StoredAppInfo,
    pub(crate) key_pem: SecretBytes,
}

pub(crate) struct PushOnPersist<'a> {
    pub(crate) project: &'a ProjectIdentity,
    pub(crate) repository: &'a str,
    pub(crate) repository_id: u64,
    pub(crate) installation_id: u64,
    pub(crate) app_id: u64,
    pub(crate) key_pem: &'a SecretBytes,
    pub(crate) provided_key_file: Option<&'a Path>,
    pub(crate) replace_key: bool,
    /// With its folder, held open since the owner named the yard.
    pub(crate) yard: Option<(&'a YardId, &'a File)>,
    pub(crate) creds_bin: &'a Path,
}

/// After each durable write. A test can count them, and end the program right after one with
/// `_exit`, as a sudden stop would.
#[cfg(any(test, debug_assertions))]
pub(crate) fn durable_write_boundary(label: &str) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    let n = COUNT.fetch_add(1, Ordering::SeqCst) + 1;
    if let Some(log_path) = std::env::var_os("SANDYARD_TEST_APP_WRITE_COUNT_FILE")
        && let Ok(mut f) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path)
    {
        let _ = writeln!(f, "{n}:{label}");
        let _ = f.sync_all();
    }
    if std::env::var("SANDYARD_TEST_APP_WRITE_STOP")
        .ok()
        .and_then(|s| s.parse().ok())
        == Some(n)
    {
        // SAFETY: `_exit` terminates only this test child process right after a durable filesystem
        // boundary so no destructors run and the kernel closes descriptors and `flock`s.
        unsafe { libc::_exit(99) };
    }
}

#[cfg(not(any(test, debug_assertions)))]
#[inline]
pub(crate) fn durable_write_boundary(_label: &str) {}

pub(crate) fn scoped_app_secret_name(app_id: u64) -> String {
    format!("app.{app_id}")
}

fn fmt_path(p: &Path) -> String {
    escape_control_chars(&p.to_string_lossy(), false)
}

fn missing(msg: impl Into<String>) -> Refusal {
    Refusal::new(RefusalKind::MissingProtection, msg.into())
}

pub(crate) fn check_nonzero_app_id(app_id: u64) -> SandyardResult<()> {
    if app_id == 0 {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            "GitHub App ID must be greater than zero.",
        ));
    }
    Ok(())
}

fn validate_project_id_hex(project_id: &str) -> SandyardResult<()> {
    if !crate::yards::is_valid_grant_id(project_id) {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            "Invalid project identifier.",
        ));
    }
    Ok(())
}

/// Where the project and its yards are not known, the hint names no whole command: one without
/// `--yard` switches pushing on for every yard, also where it is off.
const NAME_THE_YARD: &str = "Use `--yard NAME` to enable an existing yard. Other yard settings \
    are preserved only with the same App and repository, a current grant and readable settings. \
    Omitting `--yard` enables every yard in this project.";

fn repair_app_hint(app_id: u64) -> String {
    format!(
        "Outside the yard, run `sandyard push on` with `--app-id {app_id}` and `--key-file FILE` \
         in a project you want to grant. If the stored key is empty or damaged, add \
         `--replace-key`. This replaces the key for every project using this App. {NAME_THE_YARD}"
    )
}

/// For a record that cannot be read: `push on` with a key file puts it aside, and the new record
/// grants only that project.
fn damaged_record_hint(app_id: u64) -> String {
    format!(
        "Outside the yard, run `sandyard push on` with `--app-id {app_id}` and `--key-file FILE` \
         in the project you want to grant. The new record grants only this project. With \
         `--yard NAME` only that yard has pushing on. Without it every yard of this project does."
    )
}

/// For a key of the App that was stored before this computer could encrypt: `push on` with Enter
/// stores the same key encrypted, see `docs/pushing.md`.
fn store_again_hint(app_id: u64) -> String {
    format!(
        "The stored key is not encrypted. Set it up again with `sandyard push on` outside the \
         yard, in a project with a grant for this App, with `--app-id {app_id}`, and press Enter \
         at the question for the key file: it stores the key that Sandyard has, encrypted. \
         {NAME_THE_YARD}"
    )
}

/// How a key of an App that no start uses is stored again.
#[derive(Clone, Copy)]
enum Repair {
    /// It is missing or empty: from the key file.
    KeyFile,
    /// It is cut off: from the key file, in place of what cannot be compared with it.
    ReplaceKey,
    /// It is not encrypted: the same key again, encrypted, with Enter at the question.
    Enter,
}

/// The `push on` that stores the key of `app_id` again for `project`, as pushing is on now: with
/// the yard where pushing is on only for some yards, and what leaving it out does.
fn repair_for_project(
    app_id: u64,
    project: &ProjectIdentity,
    cfg: &ProjectPushConfig,
    yard: &YardId,
    is_new: bool,
    how: Repair,
) -> String {
    let folder = crate::printed::name_option("--project", &project.worktree_root);
    // Without `--yard`, `push on` switches pushing on for every yard and clears the yards where
    // it is off. `--yard` takes only a yard that is there and whose name can start a branch, so
    // a new one, or one with another name, is not named.
    let without = " Without `--yard`, pushing is switched on for every yard of the project, also \
                   where it is off now.";
    let preview = is_new || !super::github::fits_branch_name(yard.as_str());
    let (yard, without) = match (cfg.all_yards && cfg.disabled_yards.is_empty(), preview) {
        (true, _) => (String::new(), String::new()),
        (false, false) => (
            format!(" {}", crate::printed::yard_option(yard)),
            without.into(),
        ),
        (false, true) => (
            " --yard NAME".to_owned(),
            format!(
                " For NAME, choose an existing yard whose name allows pushing. If pushing is off \
                 there, this turns it on. If none qualifies, use another project and yard set up \
                 for this App if you have one, changing both `--project` and `--yard`.{without}"
            ),
        ),
    };
    match how {
        Repair::KeyFile => format!(
            "Run `sandyard push on --app-id {app_id} --key-file FILE {folder}{yard}` outside \
             the yard.{without}"
        ),
        Repair::ReplaceKey => format!(
            "Run `sandyard push on --app-id {app_id} --key-file FILE --replace-key {folder}{yard}` \
             outside the yard. The new key replaces the stored one for every project that uses \
             this App.{without}"
        ),
        Repair::Enter => format!(
            "Run `sandyard push on --app-id {app_id} {folder}{yard}` outside the yard and press \
             Enter at the question for the key file: it stores the key that Sandyard has, \
             encrypted, without a key file.{without}"
        ),
    }
}

/// Whether the key `name` of an App is a plain file in a store that encrypts by now. Reads only
/// the headers of the files.
fn is_plain_in_encrypting_store(paths: &SandyardPaths, name: &str) -> bool {
    crate::secrets::list_scoped_snapshot(paths, SecretScope::GitHubApp)
        .is_ok_and(|found| found.plain.iter().any(|plain| plain == name))
}

fn no_app(app_id: u64) -> Refusal {
    missing(format!(
        "No stored credentials were found for GitHub App {app_id}."
    ))
    .with_hint(format!(
        "Run `sandyard push on --app-id {app_id} --key-file FILE` first to store this App's private key."
    ))
}

pub(crate) fn grant_required_refusal(
    app_id: u64,
    project: &ProjectIdentity,
    explicit_dir: Option<&Path>,
) -> Refusal {
    let hint = match explicit_dir {
        Some(d) => format!(
            "Run `sandyard push grant --app-id {app_id} --project {}` outside the yard first, or pass `--key-file FILE`.",
            shell_name(d.as_os_str().as_bytes())
        ),
        None => format!(
            "Run `sandyard push grant --app-id {app_id}` in this project outside the yard first, or pass `--key-file FILE`."
        ),
    };
    let name = escape_control_chars(&project.project_name, false);
    Refusal::new(
        RefusalKind::GrantRequired,
        format!("Project `{name}` has no grant to use stored GitHub App {app_id}."),
    )
    .with_hint(hint)
}

fn busy_refusal() -> Refusal {
    Refusal::new(
        RefusalKind::YardBusy,
        "Another command of Sandyard still uses the folder of push settings.",
    )
    .with_hint("Try again in a moment.")
}

/// For the commands that the owner runs: they hold the upgrade guard from their start on.
pub(crate) fn held(
    guard: Option<&crate::upgrade::Guard>,
) -> SandyardResult<&crate::upgrade::Guard> {
    guard.ok_or_else(|| {
        Refusal::new(
            RefusalKind::UpgradeBlocked,
            "The stores of Sandyard do not have the form of this version yet.",
        )
        .with_hint("Run the command again.")
    })
}

fn lock_wait(env_var: &str, default: Duration) -> Duration {
    #[cfg(any(test, debug_assertions))]
    if let Some(ms) = std::env::var(env_var)
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
    {
        return Duration::from_millis(ms);
    }
    #[cfg(not(any(test, debug_assertions)))]
    let _ = env_var;
    default
}

fn cli_wait() -> Duration {
    lock_wait("SANDYARD_TEST_PUSH_CLI_LOCK_WAIT_MS", CLI_LOCK_WAIT)
}

fn route_wait() -> Duration {
    lock_wait("SANDYARD_TEST_PUSH_ROUTE_LOCK_WAIT_MS", ROUTE_LOCK_WAIT)
}

// ---------------------------------------------------------------------------
// The folder `push/` and its lock
// ---------------------------------------------------------------------------

struct CheckedPushDir {
    path: PathBuf,
    fd: File,
}

impl CheckedPushDir {
    fn ensure(paths: &SandyardPaths, sub: Option<&str>) -> SandyardResult<Self> {
        let (path, fd) = ensure_data_subdir(paths, "push", sub)?;
        Ok(Self { path, fd })
    }

    fn open(paths: &SandyardPaths, sub: Option<&str>) -> SandyardResult<Option<Self>> {
        let (path, fd) = open_existing_data_subdir(paths, "push", sub)?;
        Ok(fd.map(|fd| Self { path, fd }))
    }

    fn sync(&self) -> SandyardResult<()> {
        #[cfg(test)]
        if tests::FAIL_SETTINGS_SYNC.replace(false) {
            return Err(error(io::Error::from_raw_os_error(libc::EIO)));
        }
        sync_dir_fd(&self.fd, &self.path)
    }

    fn has(&self, name: &str) -> SandyardResult<bool> {
        Ok(optional(&self.fd, name)
            .map_err(at(&self.path.join(name)))?
            .is_some())
    }

    /// The bytes of `name`, or `None`. Only an I/O error or an unsafe file is an error here.
    fn read(&self, name: &str) -> SandyardResult<Option<Vec<u8>>> {
        let file_path = self.path.join(name);
        let Some(found) = optional(&self.fd, name).map_err(at(&file_path))? else {
            return Ok(None);
        };
        regular(&found).map_err(at(&file_path))?;
        let mut bytes = Vec::new();
        File::open(pinned(&found))
            .and_then(|f| f.take(MAX_RECORD_BYTES).read_to_end(&mut bytes))
            .map_err(error)
            .map_err(at(&file_path))?;
        Ok(Some(bytes))
    }

    fn read_json<T: for<'de> Deserialize<'de>>(&self, name: &str) -> SandyardResult<Option<T>> {
        let Some(bytes) = self.read(name)? else {
            return Ok(None);
        };
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(refuse)
            .map_err(at(&self.path.join(name)))
    }

    fn write_json<T: Serialize>(
        &self,
        name: &str,
        val: &T,
        projects: usize,
        label: &str,
    ) -> SandyardResult<()> {
        let bytes = serde_json::to_vec_pretty(val)
            .map_err(|e| Refusal::new(RefusalKind::InternalError, e.to_string()))?;
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(refuse(format!(
                "Cannot save {name} for {projects} projects. The record exceeds {MAX_RECORD_BYTES} bytes."
            )));
        }
        write_atomic_locked(&self.fd, &self.path, name, &bytes, true, || Ok(()))?;
        self.sync()?;
        durable_write_boundary(label);
        Ok(())
    }

    fn remove_file(&self, name: &str, label: &str) -> SandyardResult<bool> {
        let file_path = self.path.join(name);
        let Some(entry) = optional(&self.fd, name).map_err(at(&file_path))? else {
            return Ok(false);
        };
        regular(&entry).map_err(at(&file_path))?;
        fs::remove_file(pinned(&self.fd).join(name))
            .map_err(error)
            .map_err(at(&file_path))?;
        self.sync()?;
        durable_write_boundary(label);
        Ok(true)
    }
}

/// `push/`, locked shared or exclusive for as long as this lives.
struct Store {
    dir: CheckedPushDir,
    lock: File,
}

fn lock_store(
    paths: &SandyardPaths,
    create: bool,
    exclusive: bool,
    timeout: Duration,
) -> SandyardResult<Option<Store>> {
    let dir = match create {
        true => Some(CheckedPushDir::ensure(paths, None)?),
        false => CheckedPushDir::open(paths, None)?,
    };
    let Some(dir) = dir else {
        return Ok(None);
    };
    let lock = File::open(pinned(&dir.fd))
        .map_err(error)
        .map_err(at(&dir.path))?;
    take_lock(&lock, exclusive, timeout)?;
    Ok(Some(Store { dir, lock }))
}

fn take_lock(lock: &File, exclusive: bool, timeout: Duration) -> SandyardResult<()> {
    #[cfg(any(test, debug_assertions))]
    if std::env::var_os("SANDYARD_TEST_DISABLE_PUSH_LOCK").is_some() {
        return Ok(());
    }
    let deadline = Instant::now() + timeout;
    loop {
        let taken = match exclusive {
            true => lock.try_lock(),
            false => lock.try_lock_shared(),
        };
        match taken {
            Ok(()) => return Ok(()),
            Err(TryLockError::Error(e)) => return Err(error(e)),
            Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(15));
            }
            Err(TryLockError::WouldBlock) => return Err(busy_refusal()),
        }
    }
}

// ---------------------------------------------------------------------------
// Records, settings and keys, read and written under the lock
// ---------------------------------------------------------------------------

enum Record {
    Missing,
    /// Cannot be read. It refuses only for the projects that use this App.
    Damaged(Refusal),
    Good(StoredScopedApp),
}

fn load_record(paths: &SandyardPaths, app_id: u64) -> SandyardResult<Record> {
    let Some(apps) = CheckedPushDir::open(paths, Some("apps"))? else {
        return Ok(Record::Missing);
    };
    let name = format!("{app_id}.json");
    let Some(bytes) = apps.read(&name)? else {
        return Ok(Record::Missing);
    };
    let parsed = serde_json::from_slice::<StoredScopedApp>(&bytes).map_err(refuse);
    Ok(
        match parsed.and_then(|rec| rec.validate(app_id).map(|()| rec)) {
            Ok(rec) => Record::Good(rec),
            Err(e) => Record::Damaged(
                at(&apps.path.join(&name))(e).with_hint(damaged_record_hint(app_id)),
            ),
        },
    )
}

fn read_record(paths: &SandyardPaths, app_id: u64) -> SandyardResult<Option<StoredScopedApp>> {
    match load_record(paths, app_id)? {
        Record::Missing => Ok(None),
        Record::Damaged(e) => Err(e),
        Record::Good(rec) => Ok(Some(rec)),
    }
}

fn write_record(paths: &SandyardPaths, rec: &StoredScopedApp, label: &str) -> SandyardResult<()> {
    let name = format!("{}.json", rec.app_id);
    CheckedPushDir::ensure(paths, Some("apps"))?.write_json(&name, rec, rec.grants.len(), label)
}

/// Puts the unreadable record of `app_id` aside, beside it, under a name that says so.
fn put_record_aside(paths: &SandyardPaths, app_id: u64) -> SandyardResult<PathBuf> {
    let apps = CheckedPushDir::ensure(paths, Some("apps"))?;
    let name = format!("{app_id}.json");
    let mut aside = format!("{name}.damaged-{}", now_ms());
    while apps.has(&aside)? {
        aside.push('x');
    }
    fs::rename(pinned(&apps.fd).join(&name), pinned(&apps.fd).join(&aside))
        .map_err(error)
        .map_err(at(&apps.path.join(&name)))?;
    apps.sync()?;
    durable_write_boundary("damaged-record-put-aside");
    Ok(apps.path.join(aside))
}

/// The App IDs that have a record. Other names in `push/apps/` are not records.
fn app_ids(paths: &SandyardPaths) -> SandyardResult<Vec<u64>> {
    let Some(apps) = CheckedPushDir::open(paths, Some("apps"))? else {
        return Ok(Vec::new());
    };
    let mut ids: Vec<u64> = names(&apps.fd)
        .map_err(at(&apps.path))?
        .iter()
        .filter_map(|n| n.strip_suffix(".json").and_then(|s| parse_app_id(s).ok()))
        .collect();
    ids.sort_unstable();
    Ok(ids)
}

/// The form of the push settings of a project that this version reads and writes. Those of 0.2 to
/// 0.4 have no `format_version` and are this form too.
const CONFIG_FORMAT: u64 = 1;

/// The push settings in `bytes`. Another format, or a field that this version does not know,
/// refuses: a newer version may have written there what narrows pushing.
fn config_from(bytes: &[u8], path: &Path) -> SandyardResult<ProjectPushConfig> {
    let not_known = |what: String| {
        refuse(format!(
            "The push settings {} {what}, so this Sandyard uses none of them and pushes nothing \
             for this project.",
            fmt_path(path)
        ))
        .with_hint(
            "A newer Sandyard may have written them: use that one again. Or run `sandyard push \
             off` in the project, which removes them, and then `sandyard push on` to set pushing \
             up again.",
        )
    };
    let mut value: serde_json::Value = serde_json::from_slice(bytes).map_err(refuse)?;
    let read = match value
        .as_object_mut()
        .and_then(|o| o.remove("format_version"))
    {
        // As written by 0.2 to 0.4.
        None => serde_json::from_slice(bytes),
        Some(version) if version.as_u64() == Some(CONFIG_FORMAT) => serde_json::from_value(value),
        Some(version) => {
            return Err(not_known(format!(
                "have the format {version}, and this Sandyard knows only the format \
                 {CONFIG_FORMAT}"
            )));
        }
    };
    read.map_err(|e| {
        let e = e.to_string();
        if e.starts_with("unknown field") {
            not_known(format!(
                "name something that this Sandyard does not know ({e})"
            ))
        } else {
            refuse(e)
        }
    })
}

fn read_config(
    paths: &SandyardPaths,
    project_id: &str,
) -> SandyardResult<Option<ProjectPushConfig>> {
    validate_project_id_hex(project_id)?;
    let Some(dir) = CheckedPushDir::open(paths, Some("projects"))? else {
        return Ok(None);
    };
    let name = format!("{project_id}.json");
    let path = dir.path.join(&name);
    let Some(bytes) = dir.read(&name)? else {
        return Ok(None);
    };
    let cfg = config_from(&bytes, &path).map_err(at(&path))?;
    cfg.validate(project_id).map_err(at(&path))?;
    Ok(Some(cfg))
}

fn write_config(paths: &SandyardPaths, cfg: &ProjectPushConfig, label: &str) -> SandyardResult<()> {
    let name = format!("{}.json", cfg.project_id);
    let mut value = serde_json::to_value(cfg)
        .map_err(|e| Refusal::new(RefusalKind::InternalError, e.to_string()))?;
    if let Some(fields) = value.as_object_mut() {
        fields.insert("format_version".into(), CONFIG_FORMAT.into());
    }
    CheckedPushDir::ensure(paths, Some("projects"))?.write_json(&name, &value, 1, label)
}

fn remove_config(paths: &SandyardPaths, project_id: &str, label: &str) -> SandyardResult<()> {
    if let Some(dir) = CheckedPushDir::open(paths, Some("projects"))? {
        dir.remove_file(&format!("{project_id}.json"), label)?;
    }
    Ok(())
}

/// Removes the settings of `project_id` if they name `app_id`, also when they cannot be read.
/// Returns the ID of any other App whose settings were kept.
fn remove_config_of_app(
    paths: &SandyardPaths,
    project_id: &str,
    app_id: u64,
    label: &str,
) -> SandyardResult<Option<u64>> {
    match read_config(paths, project_id) {
        Ok(Some(cfg)) if cfg.app_id != app_id => Ok(Some(cfg.app_id)),
        Ok(None) => Ok(None),
        _ => remove_config(paths, project_id, label).map(|()| None),
    }
}

fn require_key(paths: &SandyardPaths, rec: &StoredScopedApp) -> SandyardResult<()> {
    let app_id = rec.app_id;
    if !secret_non_empty_scoped(paths, SecretScope::GitHubApp, &rec.key_name())? {
        return Err(missing(format!(
            "Stored private key for GitHub App {app_id} is missing or empty."
        ))
        .with_hint(repair_app_hint(app_id)));
    }
    Ok(())
}

/// Says in one line for each file of Sandyard 0.2 that is still there that nothing uses it. It
/// blocks nothing.
pub(crate) fn note_leftovers(paths: &SandyardPaths, out: &mut dyn Write) {
    let mut left = Vec::new();
    if let Ok(Some(dir)) = CheckedPushDir::open(paths, None)
        && dir.has(OLD_APP).unwrap_or(false)
    {
        left.push(dir.path.join(OLD_APP));
    }
    if secret_exists_scoped(paths, SecretScope::GitHubApp, OLD_KEY).unwrap_or(false)
        && is_old_key_unnamed(paths).unwrap_or(false)
        && let Ok(dir) = secrets_dir_path(paths)
    {
        left.push(dir.join("github-app.private-key"));
    }
    for path in left {
        let _ = writeln!(
            out,
            "sandyard: note: `{}` is left from Sandyard 0.2 and is not used any more. You may delete it.",
            fmt_path(&path)
        );
    }
}

/// Whether no record names the key of Sandyard 0.2. A record that cannot be read may name it.
fn is_old_key_unnamed(paths: &SandyardPaths) -> SandyardResult<bool> {
    for id in app_ids(paths)? {
        match load_record(paths, id)? {
            Record::Good(rec) if !rec.key_from_0_2 => {}
            Record::Missing => {}
            _ => return Ok(false),
        }
    }
    Ok(true)
}

// ---------------------------------------------------------------------------
// Reading a key without holding the lock
// ---------------------------------------------------------------------------

/// `look` reads what it needs and the key's file under the lock and lets go. The key is decrypted
/// without the lock; then `look` runs again, and only the same answer with the same key file
/// counts. Otherwise it starts again, a few times and at least until `until`, and then gives up
/// with `busy`.
fn read_key_unlocked<S: PartialEq, E>(
    creds_bin: &Path,
    raw_in_pinned: bool,
    until: Instant,
    busy: impl Fn() -> E,
    damaged: impl Fn(Refusal) -> E,
    mut look: impl FnMut() -> Result<(S, CapturedSecret), E>,
) -> Result<(S, SecretBytes), E> {
    let mut tries = 0;
    while tries < MAX_READER_RETRIES || Instant::now() < until {
        tries += 1;
        let (seen, key) = look()?;
        let (_, pem) = key.decode(creds_bin, raw_in_pinned).map_err(&damaged)?;
        parse_rsa_key_pair(pem.as_bytes()).map_err(&damaged)?;
        let (now, key_now) = look()?;
        if now == seen && key.is_same_file(&key_now) {
            return Ok((seen, pem));
        }
    }
    Err(busy())
}

/// The key of `app_id`, for the rule check.
pub fn load_app_key(
    paths: &SandyardPaths,
    app_id: u64,
    creds_bin: &Path,
) -> SandyardResult<SecretBytes> {
    load_app_key_inner(paths, app_id, creds_bin, false)
}

/// The same for reusing the stored key in `push on`, also an unencrypted one in a store that is
/// now encrypted: `push on` stores it again encrypted, so the owner needs no new key. Nothing
/// gives it to a yard before.
pub(crate) fn load_app_key_to_store_again(
    paths: &SandyardPaths,
    app_id: u64,
    creds_bin: &Path,
) -> SandyardResult<SecretBytes> {
    load_app_key_inner(paths, app_id, creds_bin, true)
}

fn load_app_key_inner(
    paths: &SandyardPaths,
    app_id: u64,
    creds_bin: &Path,
    raw_in_pinned: bool,
) -> SandyardResult<SecretBytes> {
    make_process_non_dumpable()?;
    check_nonzero_app_id(app_id)?;
    // Which key the record names is read only below, and the store that encrypts by now is known
    // only then, so the hint for a plain key is chosen from what is on disk when it is refused.
    // Enter is named only where it reuses the key: where Enter itself was refused, it is not.
    let with_hint = |e: Refusal| {
        let plain = !raw_in_pinned
            && read_record(paths, app_id)
                .ok()
                .flatten()
                .is_some_and(|rec| is_plain_in_encrypting_store(paths, &rec.key_name()));
        match plain {
            true => e.with_hint(store_again_hint(app_id)),
            false => e.with_hint(repair_app_hint(app_id)),
        }
    };
    let now = Instant::now();
    let (_, key) = read_key_unlocked(
        creds_bin,
        raw_in_pinned,
        now,
        busy_refusal,
        with_hint,
        || {
            let _store =
                lock_store(paths, false, false, cli_wait())?.ok_or_else(|| no_app(app_id))?;
            let name = read_record(paths, app_id)?
                .ok_or_else(|| no_app(app_id))?
                .key_name();
            let key =
                capture_scoped_secret(paths, SecretScope::GitHubApp, &name)?.ok_or_else(|| {
                    missing(format!(
                        "Stored private key for GitHub App {app_id} is missing."
                    ))
                    .with_hint(repair_app_hint(app_id))
                })?;
            Ok((name, key))
        },
    )?;
    Ok(key)
}

// ---------------------------------------------------------------------------
// A start
// ---------------------------------------------------------------------------

/// The settings of `project`, only when they are there and pushing is on for `yard`. Under the
/// lock of the store, which the caller holds. For a yard that `is_new` the settings are taken as
/// [`forget_yard`] leaves them: a start has done that already, and a preview changes nothing.
fn enabled_config(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: &YardId,
    is_new: bool,
) -> SandyardResult<Option<ProjectPushConfig>> {
    let Some(mut cfg) = read_config(paths, &project.project_id)? else {
        return Ok(None);
    };
    if is_new {
        cfg.enabled_yards.remove(yard.as_str());
    }
    if !cfg.is_enabled_for_yard(yard) {
        return Ok(None);
    }
    Ok(Some(cfg))
}

/// What a start of `yard` takes over, if pushing is on for it, this project has a grant for the
/// App of its settings, and that App has a key. A damaged record refuses here, only for the
/// projects that use that App.
pub fn push_target_for_project(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: &YardId,
) -> SandyardResult<Option<PushTarget>> {
    push_target_for_start(paths, project, yard, false)
}

/// The same for a yard that may be a new one, see [`enabled_config`].
pub(crate) fn push_target_for_start(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: &YardId,
    is_new: bool,
) -> SandyardResult<Option<PushTarget>> {
    let Some(_store) = lock_store(paths, false, false, cli_wait())? else {
        return Ok(None);
    };
    let Some(cfg) = enabled_config(paths, project, yard, is_new)? else {
        return Ok(None);
    };
    let Some(rec) = read_record(paths, cfg.app_id)? else {
        return Ok(None);
    };
    let Some(grant) = rec.grant(&project.grant_id) else {
        return Ok(None);
    };
    let app_id = rec.app_id;
    let repair = |how| repair_for_project(app_id, project, &cfg, yard, is_new, how);
    // As the start reads the key: one that is missing or cut off, or that is not encrypted
    // although the store encrypts by now, is used by no start. No byte of the key is read here.
    let name = rec.key_name();
    // An empty file is there, and counts as cut: `push on` would compare it with the key file.
    if !secret_exists_scoped(paths, SecretScope::GitHubApp, &name)? {
        return Err(missing(format!(
            "Stored private key for GitHub App {app_id} is missing."
        ))
        .with_hint(repair(Repair::KeyFile)));
    }
    if !crate::secrets::secret_has_envelope_scoped(paths, SecretScope::GitHubApp, &name)? {
        return Err(missing(format!(
            "Stored private key for GitHub App {app_id} is empty, cut off or no key file of \
             Sandyard."
        ))
        .with_hint(repair(Repair::ReplaceKey)));
    }
    if is_plain_in_encrypting_store(paths, &name) {
        return Err(missing(format!(
            "Stored private key for GitHub App {app_id} is not encrypted, and this computer \
             encrypts keys by now, so no start uses it."
        ))
        .with_hint(repair(Repair::Enter)));
    }
    Ok(Some(PushTarget::new(cfg, grant, yard)))
}

/// Pushing is on for `yard`, but this project cannot push: the record of the App of its
/// settings is missing, or it has no grant for this project. Reads no key and no secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoPushGrant {
    pub app_id: u64,
    /// Whether the record of `app_id` is there; only then is a grant missing.
    pub has_record: bool,
}

/// [`push_target_for_project`] gives `None` for this case too, but silently. This says why,
/// so that a start can warn instead of letting the owner believe that pushing works.
pub fn push_without_grant(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: &YardId,
) -> SandyardResult<Option<NoPushGrant>> {
    push_without_grant_for_start(paths, project, yard, false)
}

/// The same for a yard that may be a new one, see [`enabled_config`].
pub(crate) fn push_without_grant_for_start(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: &YardId,
    is_new: bool,
) -> SandyardResult<Option<NoPushGrant>> {
    let Some(_store) = lock_store(paths, false, false, cli_wait())? else {
        return Ok(None);
    };
    let Some(cfg) = enabled_config(paths, project, yard, is_new)? else {
        return Ok(None);
    };
    match read_record(paths, cfg.app_id)? {
        None => Ok(Some(NoPushGrant {
            app_id: cfg.app_id,
            has_record: false,
        })),
        Some(rec) if rec.grant(&project.grant_id).is_none() => Ok(Some(NoPushGrant {
            app_id: cfg.app_id,
            has_record: true,
        })),
        Some(_) => Ok(None),
    }
}

// ---------------------------------------------------------------------------
// The routes
// ---------------------------------------------------------------------------

/// The permission that a start of a yard took over for its push routes. The store must still say
/// exactly this: the grant of this project, the settings with this yard, repository and App, and
/// the same number. A permission that was taken away and given again has another number, so a
/// route that started before stays refused until a new start.
#[derive(Clone, Copy)]
pub(crate) struct Permission<'a> {
    pub(crate) paths: &'a SandyardPaths,
    pub(crate) project_id: &'a str,
    pub(crate) grant_id: &'a str,
    pub(crate) yard: &'a YardId,
    pub(crate) repository: &'a str,
    pub(crate) app_id: Option<u64>,
    /// A route without a number has no permission.
    pub(crate) generation: Option<u64>,
}

impl<'a> Permission<'a> {
    fn route_check(self) -> Result<RouteCheck<'a>, ActivePushError> {
        Ok(RouteCheck {
            project_id: self.project_id,
            grant_id: self.grant_id,
            yard: self.yard,
            expected_repo: Some(self.repository),
            expected_app: self.app_id,
            required_gen: Some(self.generation.ok_or(ActivePushError::Disabled)?),
        })
    }

    /// Asks the store, without decrypting anything. A busy store is asked again until the time
    /// of a request is over.
    pub(crate) fn check(self) -> Result<PushTarget, ActivePushError> {
        let ((target, _), _) = route_state(self.paths, self.route_check()?, route_deadline())?;
        Ok(target)
    }

    /// Asks the store, and runs `send` while nobody can change it. So what `send` hands to the
    /// kernel was handed over before the permission was taken away, and nothing is handed over
    /// after that. `send` must not block.
    ///
    /// One push asks this for many pieces, so the store is read again only when it has changed
    /// since the last piece, see [`Reading`].
    pub(crate) fn while_held<T>(self, send: impl FnOnce() -> T) -> Result<T, ActivePushError> {
        let rc = self.route_check()?;
        let until = route_deadline();
        let mut turn = my_turn();
        let last = turn.last.take().filter(|last| last.is_for(self));
        if let Some(last) = &last {
            take_lock(&last.store.lock, false, left(until))
                .map_err(busy_or(ActivePushError::ConfigInvalid))?;
        }
        let mut held = Instant::now();
        let reading = match last.filter(Reading::is_current) {
            Some(last) => Ok(last),
            None => {
                let store = lock_for_route(self.paths, until)?;
                held = Instant::now();
                Reading::new(self, rc, store)
            }
        };
        let sent = reading.map(|reading| {
            let sent = send();
            if reading.store.lock.unlock().is_ok() {
                turn.last = Some(reading);
            }
            sent
        });
        turn.rest = Some(Instant::now() + 2 * held.elapsed());
        sent
    }

    /// Asks the store, and loads the App's key.
    pub(crate) fn credentials(self) -> Result<ActivePush, ActivePushError> {
        active_push(self.paths, self.route_check()?, &default_creds_bin())
    }
}

fn route_deadline() -> Instant {
    Instant::now() + route_wait()
}

fn left(until: Instant) -> Duration {
    until.saturating_duration_since(Instant::now())
}

#[derive(Clone, Copy)]
struct RouteCheck<'a> {
    project_id: &'a str,
    grant_id: &'a str,
    yard: &'a YardId,
    expected_repo: Option<&'a str>,
    expected_app: Option<u64>,
    required_gen: Option<u64>,
}

/// The route's target and App, and the name of the App's key.
type RouteState = ((PushTarget, StoredAppInfo), String);

/// The last reading that gave a route its permission for a piece. The answer is still the same
/// while the folder, the settings and the record are the same files with the same time of their
/// last change, because every writer puts a new file in the place of the old one. The old ones
/// stay open here, so no new file can have the number (inode) of one of them.
struct Reading {
    store: Store,
    paths: SandyardPaths,
    project_id: String,
    grant_id: String,
    yard: YardId,
    repository: String,
    app_id: Option<u64>,
    generation: Option<u64>,
    /// The folder `push/`, the settings and the record. `None` if one of them cannot be told.
    files: Option<[SeenFile; 3]>,
    /// Only whether it is there and not empty.
    key: PathBuf,
}

impl Reading {
    /// Only under the lock `store`. What the files are is asked before they are read.
    fn new(
        asked: Permission<'_>,
        rc: RouteCheck<'_>,
        store: Store,
    ) -> Result<Self, ActivePushError> {
        let files = Self::files(asked, &store);
        let (_, key) = read_route_state(asked.paths, rc)?;
        Ok(Self {
            files,
            key: secrets_dir_path(asked.paths)
                .map_err(|_| ActivePushError::AppCredentialsMissing)?
                .join(format!("github-app.{key}")),
            store,
            paths: asked.paths.clone(),
            project_id: asked.project_id.to_owned(),
            grant_id: asked.grant_id.to_owned(),
            yard: asked.yard.clone(),
            repository: asked.repository.to_owned(),
            app_id: asked.app_id,
            generation: asked.generation,
        })
    }

    fn files(asked: Permission<'_>, store: &Store) -> Option<[SeenFile; 3]> {
        let push = data_subdir_path(asked.paths, "push").ok()?;
        let settings = push.join(format!("projects/{}.json", asked.project_id));
        let record = push.join(format!("apps/{}.json", asked.app_id?));
        let open = |path: PathBuf| {
            let file = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
                .open(&path);
            SeenFile::new(path, file.ok()?)
        };
        Some([
            SeenFile::new(push, store.dir.fd.try_clone().ok()?)?,
            open(settings)?,
            open(record)?,
        ])
    }

    fn is_for(&self, asked: Permission<'_>) -> bool {
        &self.paths == asked.paths
            && self.project_id == asked.project_id
            && self.grant_id == asked.grant_id
            && &self.yard == asked.yard
            && self.repository == asked.repository
            && self.app_id == asked.app_id
            && self.generation == asked.generation
    }

    /// Only under the lock. A file that is missing or cannot be looked at is never the same.
    fn is_current(&self) -> bool {
        let files = self.files.as_ref();
        files.is_some_and(|files| files.iter().all(SeenFile::is_same))
            && fs::symlink_metadata(&self.key).is_ok_and(|m| m.is_file() && m.len() > 0)
    }
}

/// One file or folder, kept open, as it was found at `path`.
struct SeenFile {
    path: PathBuf,
    identity: FileIdentity,
    _open: File,
}

/// Device, inode, size, and the time of the last change in seconds and nanoseconds.
type FileIdentity = (u64, u64, u64, i64, i64);

fn file_identity(m: &fs::Metadata) -> FileIdentity {
    (m.dev(), m.ino(), m.size(), m.ctime(), m.ctime_nsec())
}

impl SeenFile {
    fn new(path: PathBuf, open: File) -> Option<Self> {
        Some(Self {
            path,
            identity: file_identity(&open.metadata().ok()?),
            _open: open,
        })
    }

    fn is_same(&self) -> bool {
        fs::symlink_metadata(&self.path).is_ok_and(|m| file_identity(&m) == self.identity)
    }
}

/// How the routes of this process use the lock: one after the other.
struct Turn {
    /// Until when this process leaves the lock alone: after each use twice as long as it was held.
    /// Otherwise a yard could keep `push off` and `push revoke` waiting with many requests or
    /// with one fast push.
    rest: Option<Instant>,
    last: Option<Reading>,
}

static TURN: Mutex<Turn> = Mutex::new(Turn {
    rest: None,
    last: None,
});

fn my_turn() -> MutexGuard<'static, Turn> {
    let mut turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(end) = turn.rest.take() {
        thread::sleep(left(end));
    }
    turn
}

fn lock_for_route(paths: &SandyardPaths, until: Instant) -> Result<Store, ActivePushError> {
    lock_store(paths, false, false, left(until))
        .map_err(busy_or(ActivePushError::ConfigInvalid))?
        .ok_or(ActivePushError::Disabled)
}

/// Reads the state of a route under the lock.
fn route_state(
    paths: &SandyardPaths,
    rc: RouteCheck<'_>,
    until: Instant,
) -> Result<RouteState, ActivePushError> {
    let mut turn = my_turn();
    let store = lock_for_route(paths, until)?;
    let held = Instant::now();
    let seen = read_route_state(paths, rc);
    drop(store);
    turn.rest = Some(Instant::now() + 2 * held.elapsed());
    seen
}

/// A store that is in use is never one that is damaged.
fn busy_or(other: ActivePushError) -> impl Fn(Refusal) -> ActivePushError {
    move |e| match e.kind {
        RefusalKind::YardBusy => ActivePushError::Busy,
        _ => other,
    }
}

/// Only under the lock.
fn read_route_state(
    paths: &SandyardPaths,
    rc: RouteCheck<'_>,
) -> Result<RouteState, ActivePushError> {
    let cfg = read_config(paths, rc.project_id)
        .map_err(busy_or(ActivePushError::ConfigInvalid))?
        .ok_or(ActivePushError::Disabled)?;
    if !cfg.is_enabled_for_yard(rc.yard) {
        return Err(ActivePushError::Disabled);
    }
    if rc
        .expected_repo
        .is_some_and(|want| !cfg.repository.eq_ignore_ascii_case(want))
    {
        return Err(ActivePushError::RepositoryMismatch);
    }
    if rc.expected_app.is_some_and(|id| id != cfg.app_id) {
        return Err(ActivePushError::AppIdMismatch);
    }
    let rec = read_record(paths, cfg.app_id)
        .map_err(busy_or(ActivePushError::ConfigInvalid))?
        .ok_or(ActivePushError::Disabled)?;
    let grant = rec.grant(rc.grant_id).ok_or(ActivePushError::Disabled)?;
    if grant.project_id != rc.project_id {
        return Err(ActivePushError::Disabled);
    }
    let target = PushTarget::new(cfg, grant, rc.yard);
    if rc
        .required_gen
        .is_some_and(|want| target.generation != Some(want))
    {
        return Err(ActivePushError::Disabled);
    }
    let name = rec.key_name();
    if !secret_non_empty_scoped(paths, SecretScope::GitHubApp, &name).unwrap_or(false) {
        return Err(ActivePushError::AppCredentialsMissing);
    }
    let app = StoredAppInfo {
        app_id: target.app_id,
    };
    Ok(((target, app), name))
}

fn active_push(
    paths: &SandyardPaths,
    rc: RouteCheck<'_>,
    creds_bin: &Path,
) -> Result<ActivePush, ActivePushError> {
    make_process_non_dumpable().map_err(|_| ActivePushError::AppCredentialsMissing)?;
    let gone = ActivePushError::AppCredentialsMissing;
    let until = route_deadline();
    // The key is there, and `systemd-creds` did not decrypt it at this moment, as with a busy
    // security chip: nothing is missing, and the owner is not told to store the key again. The
    // same rule as for the keys of the routes, see `routes::not_read_at_the_moment`.
    let not_read = |e: Refusal| match e.kind {
        RefusalKind::MissingProtection => ActivePushError::Busy,
        _ => gone,
    };
    let (((target, app), _), key_pem) = read_key_unlocked(
        creds_bin,
        false,
        until,
        || ActivePushError::Busy,
        not_read,
        || {
            let state = route_state(paths, rc, until)?;
            let key = capture_scoped_secret(paths, SecretScope::GitHubApp, &state.1)
                .map_err(|_| gone)?
                .ok_or(gone)?;
            Ok((state, key))
        },
    )?;
    Ok(ActivePush {
        target,
        app,
        key_pem,
    })
}

#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn verify_active_push_for_test(
    paths: &SandyardPaths,
    project_id: &str,
    grant_id: &str,
    yard: &YardId,
    expected_repository: &str,
    expected_app_id: Option<u64>,
    required_generation: Option<u64>,
    creds_bin: &Path,
) -> Result<PushTarget, &'static str> {
    let rc = RouteCheck {
        project_id,
        grant_id,
        yard,
        expected_repo: Some(expected_repository),
        expected_app: expected_app_id,
        required_gen: required_generation,
    };
    active_push(paths, rc, creds_bin)
        .map(|a| a.target)
        .map_err(|e| e.code())
}

pub(crate) fn load_active_yard_push_credentials(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: &YardId,
    creds_bin: &Path,
) -> SandyardResult<(PushTarget, StoredAppInfo, SecretBytes)> {
    let rc = RouteCheck {
        project_id: &project.project_id,
        grant_id: &project.grant_id,
        yard,
        expected_repo: None,
        expected_app: None,
        required_gen: None,
    };
    let active = active_push(paths, rc, creds_bin).map_err(|e| match e {
        ActivePushError::Busy => busy_refusal(),
        _ => missing(format!("Pushing is not switched on for yard {yard}.")),
    })?;
    Ok((active.target, active.app, active.key_pem))
}

/// For a note of `sandyard deny`: reads only the project's settings, no lock and no secret.
pub(crate) fn is_pushing_enabled_for_project(
    paths: &SandyardPaths,
    project_id: &str,
    yard: Option<&YardId>,
) -> bool {
    let Ok(Some(cfg)) = read_config(paths, project_id) else {
        return false;
    };
    yard.map_or_else(|| cfg.has_any_enabled(), |y| cfg.is_enabled_for_yard(y))
}

/// For a note of `sandyard deny`: reads only the settings, no lock and no secret.
pub(crate) fn is_pushing_enabled_anywhere(paths: &SandyardPaths) -> bool {
    let Ok(Some(dir)) = CheckedPushDir::open(paths, Some("projects")) else {
        return false;
    };
    let Ok(entries) = names(&dir.fd) else {
        return false;
    };
    entries.iter().any(|name| {
        name.strip_suffix(".json").is_some_and(|project_id| {
            read_config(paths, project_id).is_ok_and(|c| c.is_some_and(|c| c.has_any_enabled()))
        })
    })
}

// ---------------------------------------------------------------------------
// `push on`, `push off`, `push grant` and `push revoke`
// ---------------------------------------------------------------------------

pub(crate) enum PromptAppChoice {
    DefaultGranted(u64),
    UngrantedStored(Vec<u64>),
    NoneStored,
}

pub(crate) fn inspect_apps_for_app_id_prompt(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
) -> SandyardResult<PromptAppChoice> {
    let Some(_store) = lock_store(paths, false, false, cli_wait())? else {
        return Ok(PromptAppChoice::NoneStored);
    };
    if let Some(cfg) = read_config(paths, &project.project_id)?
        && read_record(paths, cfg.app_id)?.is_some_and(|r| r.grant(&project.grant_id).is_some())
    {
        return Ok(PromptAppChoice::DefaultGranted(cfg.app_id));
    }
    let (mut granted, mut stored) = (Vec::new(), Vec::new());
    for id in app_ids(paths)? {
        if let Ok(Record::Good(rec)) = load_record(paths, id) {
            stored.push(id);
            if rec.grant(&project.grant_id).is_some() {
                granted.push(id);
            }
        }
    }
    Ok(match granted.as_slice() {
        &[single] => PromptAppChoice::DefaultGranted(single),
        [] if !stored.is_empty() => PromptAppChoice::UngrantedStored(stored),
        _ => PromptAppChoice::NoneStored,
    })
}

pub(crate) enum KeyReuseState {
    NotStored,
    StoredUngranted,
    CanReuse,
}

pub(crate) fn inspect_app_for_key_prompt(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    app_id: u64,
) -> SandyardResult<KeyReuseState> {
    let Some(_store) = lock_store(paths, false, false, cli_wait())? else {
        return Ok(KeyReuseState::NotStored);
    };
    let Some(rec) = read_record(paths, app_id)? else {
        return Ok(KeyReuseState::NotStored);
    };
    if rec.grant(&project.grant_id).is_none() {
        return Ok(KeyReuseState::StoredUngranted);
    }
    require_key(paths, &rec)?;
    Ok(KeyReuseState::CanReuse)
}

pub(crate) fn known_project_repo_ids(
    paths: &SandyardPaths,
    project_id: &str,
    app_id: u64,
    repository: &str,
) -> SandyardResult<Option<(u64, u64)>> {
    let Some(_store) = lock_store(paths, false, false, cli_wait())? else {
        return Ok(None);
    };
    Ok(read_config(paths, project_id)
        .ok()
        .flatten()
        .filter(|c| c.app_id == app_id && c.repository.eq_ignore_ascii_case(repository))
        .map(|c| (c.installation_id, c.repository_id)))
}

/// A different stored key refuses before GitHub is asked, unless `--replace-key` was given.
fn compare_stored_key(
    stored: &CapturedSecret,
    p_app_id: u64,
    key_pem: &SecretBytes,
    key_file: &Path,
    creds_bin: &Path,
    project: &ProjectIdentity,
    yard: Option<&YardId>,
) -> SandyardResult<StorageMode> {
    let replace = || {
        let file = crate::printed::name_option("--key-file", key_file);
        let folder = crate::printed::name_option("--project", &project.worktree_root);
        let yard = yard.map_or_else(String::new, |y| {
            format!(" {}", crate::printed::yard_option(y))
        });
        format!(
            "Run `sandyard push on --app-id {p_app_id} {file} --replace-key {folder}{yard}` to replace the stored private key."
        )
    };
    let (mode, bytes) = stored.decode(creds_bin, true).map_err(|mut e| {
        // `systemd-creds` does not tell a busy chip from a damaged file apart, so the hint of
        // the refusal names both ways.
        if e.kind == RefusalKind::MissingProtection && e.message.ends_with("No key was read.") {
            let wait = e.hint.take().unwrap_or_default();
            return e.with_hint(format!(
                "{wait} If the stored key is damaged rather than the chip busy: {}",
                replace()
            ));
        }
        if e.kind != RefusalKind::UnsafeFolder {
            return e;
        }
        e.message = format!(
            "Stored key `{}`: {}",
            fmt_path(&stored.file_path),
            e.message
        );
        e.with_hint(replace())
    })?;
    if bytes != *key_pem {
        return Err(Refusal::new(
            RefusalKind::UnsafeFolder,
            format!("A different private key is already stored for GitHub App {p_app_id}; refusing to overwrite it."),
        ).with_hint(replace()));
    }
    Ok(mode)
}

/// The name of the key that `app_id` uses now, and whether it is still the one of Sandyard 0.2.
/// Without a readable record it is the App's own name.
fn current_key_name(paths: &SandyardPaths, app_id: u64) -> SandyardResult<(String, bool)> {
    Ok(match load_record(paths, app_id)? {
        Record::Good(rec) => (rec.key_name(), rec.key_from_0_2),
        _ => (scoped_app_secret_name(app_id), false),
    })
}

/// The key that `app_id` uses now, read under a shared lock: its name, whether it is still the one
/// of Sandyard 0.2, and its file.
fn current_key(
    paths: &SandyardPaths,
    app_id: u64,
) -> SandyardResult<(String, bool, Option<CapturedSecret>)> {
    let _store = lock_store(paths, false, false, cli_wait())?;
    let (name, from_0_2) = current_key_name(paths, app_id)?;
    let key = capture_scoped_secret(paths, SecretScope::GitHubApp, &name)?;
    Ok((name, from_0_2, key))
}

pub(crate) fn check_provided_key_before_github(
    paths: &SandyardPaths,
    app_id: u64,
    key_file: &Path,
    key_pem: &SecretBytes,
    creds_bin: &Path,
    project: &ProjectIdentity,
    yard: Option<&YardId>,
) -> SandyardResult<()> {
    if let (_, _, Some(stored)) = current_key(paths, app_id)? {
        compare_stored_key(&stored, app_id, key_pem, key_file, creds_bin, project, yard)?;
    }
    Ok(())
}

/// What `push on` writes into the secret store, prepared without the lock.
struct KeyPlan {
    /// The key that the App used when this was planned.
    name: String,
    seen: Option<CapturedSecret>,
    /// The key under the App's own name, and whether it may take the place of a file there.
    write: Option<(PreparedSecret, bool)>,
}

fn plan_key_write(paths: &SandyardPaths, p: &PushOnPersist<'_>) -> SandyardResult<KeyPlan> {
    let (name, from_0_2, seen) = current_key(paths, p.app_id)?;
    let own = scoped_app_secret_name(p.app_id);
    let prepare = || {
        prepare_scoped_secret(
            paths,
            SecretScope::GitHubApp,
            &own,
            p.key_pem.as_bytes(),
            p.creds_bin,
        )
    };
    // While the record names the key of 0.2, nothing uses a file under the App's own name.
    let write = match (&seen, p.provided_key_file) {
        (None, _) => Some((prepare()?, from_0_2)),
        // The key came from the store. An unencrypted one in a store that is now encrypted is
        // stored again, encrypted, when it is still the same key. So is one in a store that is
        // not pinned yet, when this computer can encrypt now; when it cannot, all stays as it is.
        (Some(cap), None) if cap.is_unencrypted() => {
            let (_, stored) = cap.decode(p.creds_bin, true)?;
            if stored != *p.key_pem {
                None
            } else if cap.is_unencrypted_in_pinned_store() {
                Some((prepare()?, true))
            } else {
                let better = prepare().ok();
                better
                    .filter(|b| b.mode() == StorageMode::SystemdCredsUser)
                    .map(|b| (b, true))
            }
        }
        (Some(_), None) => None,
        (Some(_), Some(_)) if p.replace_key => Some((prepare()?, true)),
        (Some(cap), Some(file)) => {
            let mode = compare_stored_key(
                cap,
                p.app_id,
                p.key_pem,
                file,
                p.creds_bin,
                p.project,
                p.yard.map(|(yard, _)| yard),
            )?;
            if from_0_2 || cap.is_unencrypted_in_pinned_store() {
                Some((prepare()?, true))
            } else if mode == StorageMode::PrivateFile {
                let better = prepare()?;
                (better.mode() == StorageMode::SystemdCredsUser).then_some((better, true))
            } else {
                None
            }
        }
    };
    Ok(KeyPlan { name, seen, write })
}

/// Removes the key of Sandyard 0.2 once no record names it and it holds the key that `push on`
/// has just stored. Another key there stays: it blocks nothing, and the note names it. The key that
/// the App uses now is read back first: the old file goes only when the new one on the disk gives
/// the same key.
fn retire_old_key(
    paths: &SandyardPaths,
    app_id: u64,
    key_pem: &SecretBytes,
    creds_bin: &Path,
) -> SandyardResult<()> {
    let unnamed = |paths| -> SandyardResult<Option<CapturedSecret>> {
        let old = capture_scoped_secret(paths, SecretScope::GitHubApp, OLD_KEY)?;
        Ok(old.filter(|_| is_old_key_unnamed(paths).unwrap_or(false)))
    };
    let seen = {
        let _store = lock_store(paths, false, false, cli_wait())?;
        unnamed(paths)?
    };
    let Some(seen) = seen else {
        return Ok(());
    };
    if !seen
        .decode(creds_bin, true)
        .is_ok_and(|(_, old)| old == *key_pem)
    {
        return Ok(());
    }
    if load_app_key(paths, app_id, creds_bin)? != *key_pem {
        return Ok(());
    }
    let _store = lock_store(paths, false, true, cli_wait())?;
    if unnamed(paths)?.is_some_and(|now| now.is_same_file(&seen))
        && remove_scoped(paths, SecretScope::GitHubApp, OLD_KEY)?
    {
        durable_write_boundary("push-on-old-key-removed");
    }
    Ok(())
}

pub(crate) fn persist_push_on_after_verified_rule(
    paths: &SandyardPaths,
    p: &PushOnPersist<'_>,
    stderr: &mut dyn Write,
) -> SandyardResult<()> {
    let has_key_file = p.provided_key_file.is_some();
    let project = p.project;
    parse_repository_slug(p.repository)?;
    for _ in 0..MAX_READER_RETRIES {
        let plan = plan_key_write(paths, p)?;
        let store = lock_store(paths, true, true, cli_wait())?;
        // Under this lock, because a start takes the name out of these settings, with the same
        // lock, before it makes another yard with it.
        if let Some((yard, folder)) = p.yard {
            crate::yards::check_same_yard(paths, yard, folder)?;
        }
        let rec = match load_record(paths, p.app_id)? {
            Record::Good(rec) => Some(rec),
            Record::Missing => None,
            Record::Damaged(e) if !has_key_file => return Err(e),
            Record::Damaged(_) => {
                let aside = put_record_aside(paths, p.app_id)?;
                if p.yard.is_some() {
                    let _ = writeln!(
                        stderr,
                        "sandyard: note: Repairing this record with --yard leaves pushing off for all other yards of this project."
                    );
                }
                let _ = writeln!(
                    stderr,
                    "sandyard: note: the record of GitHub App {} could not be read and was put aside as `{}`. It now grants only this project; other projects need `sandyard push grant --app-id {}` again.",
                    p.app_id,
                    fmt_path(&aside),
                    p.app_id
                );
                None
            }
        };
        let granted = rec
            .as_ref()
            .is_some_and(|r| r.grant(&project.grant_id).is_some());
        if !has_key_file && !granted {
            return Err(grant_required_refusal(p.app_id, project, None));
        }
        let name = rec.as_ref().map_or_else(
            || scoped_app_secret_name(p.app_id),
            StoredScopedApp::key_name,
        );
        let now = capture_scoped_secret(paths, SecretScope::GitHubApp, &name)?;
        let unchanged = name == plan.name
            && match (&plan.seen, &now) {
                (Some(seen), Some(now)) => seen.is_same_file(now),
                (None, None) => true,
                _ => false,
            };
        if !unchanged {
            drop(store);
            continue;
        }
        let mut rec = rec.unwrap_or_else(|| StoredScopedApp::new(p.app_id));
        let mut changed = false;
        if let Some((prepared, replace)) = &plan.write {
            commit_prepared_scoped_secret(paths, prepared, *replace)?;
            durable_write_boundary("push-on-key");
            changed = rec.key_from_0_2;
            rec.key_from_0_2 = false;
        }
        // The project's own settings: if they cannot be read, they are written new.
        let previous = read_config(paths, &project.project_id).ok().flatten();
        let old_app = previous
            .as_ref()
            .map(|c| c.app_id)
            .filter(|id| *id != p.app_id);
        let old_repository = previous
            .as_ref()
            .filter(|c| c.app_id == p.app_id && !c.repository.eq_ignore_ascii_case(p.repository))
            .map(|c| c.repository.clone());
        let same = previous.filter(|c| {
            granted && c.app_id == p.app_id && c.repository.eq_ignore_ascii_case(p.repository)
        });
        let this_grant = GrantedProject::from_identity(project)?;
        match rec.grant_index(&project.grant_id) {
            Some(index) if same.is_some() => {
                changed |= rec.grants[index].project.add_worktrees_of(&this_grant);
            }
            Some(index) => {
                rec.grants[index].project.add_worktrees_of(&this_grant);
                rec.renew(index)?;
                changed = true;
            }
            None => {
                rec.add_grant(project)?;
                changed = true;
            }
        }
        if changed {
            // A stop after granting must never make stale yard settings live.
            if !granted {
                remove_config_of_app(
                    paths,
                    &project.project_id,
                    p.app_id,
                    "push-on-stale-settings",
                )?;
            }
            write_record(paths, &rec, "push-on-record")?;
        }
        let (all_yards, mut enabled_yards, mut disabled_yards) = same.map_or_else(
            || (false, BTreeSet::new(), BTreeSet::new()),
            |c| (c.all_yards, c.enabled_yards, c.disabled_yards),
        );
        let all_yards = match p.yard {
            Some((y, _)) => {
                disabled_yards.remove(y.as_str());
                enabled_yards.insert(y.as_str().to_owned());
                all_yards
            }
            None => {
                disabled_yards.clear();
                true
            }
        };
        let cfg = ProjectPushConfig {
            project_id: project.project_id.clone(),
            repository: p.repository.to_owned(),
            repository_id: p.repository_id,
            installation_id: p.installation_id,
            app_id: p.app_id,
            all_yards,
            enabled_yards,
            disabled_yards,
        };
        cfg.validate(&project.project_id)?;
        let saved = write_config(paths, &cfg, "push-on-settings");
        // A failed directory flush leaves the renamed file visible. Check under the same lock.
        if saved.is_err()
            && read_config(paths, &project.project_id)
                .ok()
                .flatten()
                .as_ref()
                != Some(&cfg)
        {
            return saved;
        }
        drop(store);
        if let (Some(old), Some((yard, _))) = (old_app, p.yard) {
            let _ = writeln!(
                stderr,
                "sandyard: note: Switching this project from GitHub App {old} to GitHub App {} for yard {yard} leaves pushing off for all other yards of this project.",
                p.app_id
            );
        }
        if let (Some(old), Some((yard, _))) = (old_repository, p.yard) {
            let _ = writeln!(
                stderr,
                "sandyard: note: Switching this project from repository {} to repository {} for yard {yard} leaves pushing off for all other yards of this project.",
                escape_control_chars(&old, false),
                p.repository
            );
        }
        if let Err(mut err) = saved {
            let folder = crate::printed::name_option("--project", &project.worktree_root);
            let (scope, yard) = match p.yard {
                Some((y, _)) => (
                    format!("yard {y}"),
                    format!(" {}", crate::printed::yard_option(y)),
                ),
                None => ("all yards of this project".to_owned(), String::new()),
            };
            err.message = format!(
                "Pushing is on for {scope} with GitHub App {}, but the disk did not confirm the settings. {}",
                p.app_id, err.message
            );
            return Err(err.with_hint(format!(
                "Check the disk. To switch pushing off, run `sandyard push off {folder}{yard}`."
            )));
        }
        // Also after Enter, and also when an earlier `push on` was stopped before this step.
        // Pushing is on by now, so this is no failure of the command.
        if let Err(e) = retire_old_key(paths, p.app_id, p.key_pem, p.creds_bin) {
            let _ = writeln!(
                stderr,
                "sandyard: note: pushing is on, but the key of Sandyard 0.2 could not be removed: {} Nothing uses it any more. The next `sandyard push on` tries it again.",
                e.message
            );
        }
        return Ok(());
    }
    Err(busy_refusal())
}

pub(crate) struct PushOffOutcome {
    pub(crate) repository: Option<String>,
    pub(crate) was_enabled: bool,
}

/// First the new number, then the settings. Stopped in between, a yard is still on with the new
/// number, never with the old one. With a damaged record of its App, the settings alone close it:
/// the record that `push on --key-file` then writes starts with numbers that were never given.
pub(crate) fn record_project_push_off(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: Option<&YardId>,
) -> SandyardResult<PushOffOutcome> {
    let off = PushOffOutcome {
        repository: None,
        was_enabled: false,
    };
    let Some(_store) = lock_store(paths, false, true, cli_wait())? else {
        return Ok(off);
    };
    let mut cfg = match read_config(paths, &project.project_id) {
        Ok(Some(cfg)) => cfg,
        Ok(None) => return Ok(off),
        Err(_) => {
            remove_config(paths, &project.project_id, "push-off-damaged-settings")?;
            return Ok(PushOffOutcome {
                repository: None,
                was_enabled: true,
            });
        }
    };
    let was_enabled = yard.map_or_else(|| cfg.has_any_enabled(), |y| cfg.is_enabled_for_yard(y));
    if was_enabled
        && let Record::Good(mut rec) = load_record(paths, cfg.app_id)?
        && let Some(index) = rec.grant_index(&project.grant_id)
    {
        match yard {
            Some(y) => {
                let number = rec.alloc_generation()?;
                let yards = &mut rec.grants[index].yard_generations;
                yards.insert(y.as_str().to_owned(), number);
            }
            None => {
                rec.renew(index)?;
            }
        }
        write_record(paths, &rec, "push-off-new-number")?;
    }
    let repository = Some(cfg.repository.clone());
    match yard {
        Some(y) => {
            cfg.enabled_yards.remove(y.as_str());
            if cfg.all_yards {
                cfg.disabled_yards.insert(y.as_str().to_owned());
            }
        }
        None => {
            cfg.all_yards = false;
            cfg.enabled_yards.clear();
            cfg.disabled_yards.clear();
        }
    }
    if !cfg.has_any_enabled() {
        remove_config(paths, &project.project_id, "push-off-settings")?;
    } else if was_enabled {
        write_config(paths, &cfg, "push-off-settings")?;
    }
    Ok(PushOffOutcome {
        repository,
        was_enabled,
    })
}

/// Whether `push on --yard` has put the name of `yard` into the settings of `project`. Settings
/// that cannot be read may name it, and are an error.
pub(crate) fn names_yard(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: &YardId,
) -> SandyardResult<bool> {
    let Some(_store) = lock_store(paths, false, false, cli_wait())? else {
        return Ok(false);
    };
    let cfg = read_config(paths, &project.project_id)?;
    Ok(cfg.is_some_and(|cfg| cfg.enabled_yards.contains(yard.as_str())))
}

/// What `push on --yard NAME` gave belongs to one yard, and the settings keep it under its name.
/// So the name goes out of them just before a yard loses it (`delete`, `prune` and the end of
/// `run --rm`), and once more before a new yard gets it, for a name that an older version or a
/// stopped command has left. An error means that the settings may still name the yard: then the
/// caller deletes nothing, or makes no yard.
///
/// Returns whether the settings named the yard. As in [`record_project_push_off`], the new number
/// comes first. A yard that `push off --yard` has closed stays closed: that only closes.
pub fn forget_yard(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: &YardId,
) -> SandyardResult<bool> {
    // Most settings name no yard: then nobody waits for the store's writers.
    if !names_yard(paths, project, yard)? {
        return Ok(false);
    }
    let Some(_store) = lock_store(paths, false, true, cli_wait())? else {
        return Ok(false);
    };
    let Some(mut cfg) = read_config(paths, &project.project_id)? else {
        return Ok(false);
    };
    if !cfg.enabled_yards.remove(yard.as_str()) {
        return Ok(false);
    }
    if let Record::Good(mut rec) = load_record(paths, cfg.app_id)?
        // Not by the ID of the grant: nobody can know it when the folder of the project is gone.
        && let Some(grant) = rec.grants.iter().position(|g| g.project_id == project.project_id)
    {
        let number = rec.alloc_generation()?;
        let yards = &mut rec.grants[grant].yard_generations;
        yards.insert(yard.as_str().to_owned(), number);
        write_record(paths, &rec, "forget-yard-new-number")?;
    }
    match cfg.has_any_enabled() {
        true => write_config(paths, &cfg, "forget-yard-settings")?,
        false => remove_config(paths, &project.project_id, "forget-yard-settings")?,
    }
    Ok(true)
}

/// `push grant` and `push revoke` for the project in `project_dir`. A revoke also works for a
/// folder that is gone, and with a damaged record: then it takes away the project's settings.
/// `.` and `..` taken away by the words of the path alone, as the recorded folders were cleaned.
fn lexically_clean(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

pub fn change_app_grant(
    paths: &SandyardPaths,
    app_id: u64,
    project_dir: &Path,
    change: GrantChange,
    stdout: &mut dyn Write,
) -> SandyardResult<Option<u64>> {
    check_nonzero_app_id(app_id)?;
    if project_dir.as_os_str().is_empty() {
        return Err(Refusal::new(
            RefusalKind::InvalidCommand,
            "Project path cannot be empty.",
        ));
    }
    // A revoke compares recorded folders, which are absolute and clean. So the path becomes one such
    // path once, by its words alone, and that one is used everywhere below.
    let cleaned;
    let project_dir = match change {
        GrantChange::Grant => project_dir,
        GrantChange::Revoke => {
            crate::keys::refuse_dots_after_a_name(project_dir)?;
            cleaned = lexically_clean(&std::path::absolute(project_dir).map_err(|e| {
                Refusal::new(RefusalKind::InvalidCommand, format!("Project path: {e}."))
            })?);
            &cleaned
        }
    };
    let identity = match change {
        GrantChange::Grant => Some(identify_project_to_use(paths, project_dir)?),
        GrantChange::Revoke => identify_project(project_dir).ok(),
    };
    let label = identity.as_ref().map_or_else(
        || escape_control_chars(&project_dir.to_string_lossy(), true),
        |id| escape_control_chars(&id.project_name, true),
    );
    let _store = lock_store(paths, false, true, cli_wait())?.ok_or_else(|| no_app(app_id))?;
    let rec = match (load_record(paths, app_id)?, &identity, change) {
        (Record::Missing, ..) => return Err(no_app(app_id)),
        (Record::Damaged(_), Some(id), GrantChange::Revoke) => {
            remove_config_of_app(paths, &id.project_id, app_id, "revoke-settings")?;
            let _ = writeln!(
                stdout,
                "GitHub App {app_id}: its record could not be read. Project {label} has no push settings for this App now. `sandyard push on --app-id {app_id} --key-file FILE` writes a new record."
            );
            return Ok(None);
        }
        (Record::Damaged(e), ..) => return Err(e),
        (Record::Good(rec), ..) => rec,
    };
    let mut rec = rec;
    if change == GrantChange::Grant {
        let project = identity.as_ref().expect("a grant needs the project");
        require_key(paths, &rec)?;
        if let Some(index) = rec.grant_index(&project.grant_id) {
            // Granted from another worktree too: that path also finds the grant from now on.
            let granted = GrantedProject::from_identity(project)?;
            if rec.grants[index].project.add_worktrees_of(&granted) {
                write_record(paths, &rec, "grant-worktree")?;
            }
            let grant = &rec.grants[index];
            let _ = writeln!(
                stdout,
                "GitHub App {app_id}: project {label} already has access. A grant alone does not switch pushing on."
            );
            return Ok(Some(grant.project_generation));
        }
        let mut removed = String::new();
        let mut yard = String::new();
        if let Ok(Some(cfg)) = read_config(paths, &project.project_id)
            && cfg.app_id == app_id
        {
            if !cfg.disabled_yards.is_empty() {
                removed = format!(
                    " The removed settings had pushing off for these yards: {}.",
                    cfg.disabled_yards
                        .into_iter()
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                yard = " --yard NAME".into();
            }
            if !cfg.all_yards && !cfg.enabled_yards.is_empty() {
                removed.push_str(&format!(
                    " Only these yards were on: {}.",
                    cfg.enabled_yards
                        .iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
                if let Some(first) = cfg.enabled_yards.iter().find(|name| fits_branch_name(name)) {
                    yard = format!(" {}", crate::printed::name_option("--yard", first));
                } else {
                    removed.push_str(
                        " None of those names fits a Git branch for pushing. Choose a different yard for NAME.",
                    );
                    yard = " --yard NAME".into();
                }
            }
        }
        // Left by a revoke that was stopped: the next `push on` names what is on.
        remove_config_of_app(paths, &project.project_id, app_id, "grant-stale-settings")?;
        let number = rec.add_grant(project)?;
        write_record(paths, &rec, "grant-record")?;
        let folder = crate::printed::name_option("--project", &project.worktree_root);
        let _ = writeln!(
            stdout,
            "GitHub App {app_id}: granted access to project {label}. A grant alone does not switch pushing on.{removed} Run `sandyard push on --app-id {app_id}{yard} {folder}` to enable pushing."
        );
        return Ok(Some(number));
    }

    // One rule. A grant fits the path when the path is or was its main folder or one of its worktrees,
    // or when it is the grant of the repository that is at the path now. Those whose main folder is or
    // was the path end. Every other one is named, with the command that ends it. Only without such a
    // main folder does one other end alone, and with more than one nobody knows which is meant.
    let live_main = identity
        .as_ref()
        .and_then(|id| GrantedProject::from_identity(id).ok())
        .is_some_and(|now| now.has_main_folder(project_dir));
    let is_live = |g: &AppGrant| {
        identity
            .as_ref()
            .is_some_and(|id| !id.grant_id.is_empty() && g.project.id == id.grant_id)
    };
    let fits = |g: &AppGrant| {
        g.project.names_path(project_dir)
            || identity
                .as_ref()
                .is_some_and(|id| g.project.names_path(&id.worktree_root))
            || is_live(g)
    };
    let is_main =
        |g: &AppGrant| g.project.has_main_folder(project_dir) || (live_main && is_live(g));
    let fitting: Vec<usize> = (0..rec.grants.len())
        .filter(|&i| fits(&rec.grants[i]))
        .collect();
    let mains: Vec<usize> = fitting
        .iter()
        .copied()
        .filter(|&i| is_main(&rec.grants[i]))
        .collect();
    // The command that ends one grant by the folder that it records, which works also when the
    // folder is gone: a grant always has the main folder that it records.
    let ending = |g: &AppGrant| {
        format!(
            "`sandyard push revoke --app-id {app_id} {}`",
            crate::printed::name_option("--project", &g.project.folder)
        )
    };
    // That command ends every grant whose main folder is or was that folder, so it says which others.
    let live_at = |folder: &Path| {
        identify_project(folder)
            .ok()
            .filter(|id| {
                GrantedProject::from_identity(id).is_ok_and(|now| now.has_main_folder(folder))
            })
            .map(|id| id.grant_id)
    };
    let also = |i: usize, ended: &[usize]| {
        let folder = &rec.grants[i].project.folder;
        let now = live_at(folder);
        let others: Vec<String> = (0..rec.grants.len())
            .filter(|j| *j != i && !ended.contains(j))
            .filter(|&j| {
                let o = &rec.grants[j];
                o.project.has_main_folder(folder) || now.as_deref() == Some(o.project.id.as_str())
            })
            .map(|j| rec.grants[j].project.display_for_ls())
            .collect();
        match others.is_empty() {
            true => String::new(),
            false => format!(
                "; that command also ends the grant of project {}, whose main folder is or was the same",
                others.join(" and of project ")
            ),
        }
    };
    let command_of =
        |i: usize, ended: &[usize]| format!("{}{}", ending(&rec.grants[i]), also(i, ended));
    // A grant keeps a bounded list of worktrees. One with a full list may have been used from a folder
    // that it does not record: when that folder is gone, or lies beside its folders, it is named too.
    let near = |g: &AppGrant| {
        let parent = project_dir.parent();
        std::iter::once(&g.project.folder)
            .chain(&g.project.worktrees)
            .any(|path| path.parent() == parent)
    };
    let maybe: Vec<usize> = (0..rec.grants.len())
        .filter(|i| !fitting.contains(i))
        .filter(|&i| {
            let g = &rec.grants[i];
            g.project.worktrees.len() >= crate::yards::MAX_GRANT_WORKTREES
                && (identity.is_none() || near(g))
        })
        .collect();
    let maybe_lines = |ended: &[usize]| -> Vec<String> {
        maybe
            .iter()
            .map(|&i| {
                format!(
                    "Project {} may also have been used from this folder, because its list of worktrees is full and Sandyard cannot tell. To end its grant: {}.",
                    rec.grants[i].project.display_for_ls(),
                    command_of(i, ended)
                )
            })
            .collect()
    };
    let ended: Vec<usize> = match (mains.is_empty(), fitting.len()) {
        (false, _) => mains,
        (true, 1) => fitting.clone(),
        (true, 0) => Vec::new(),
        (true, _) => {
            let named: Vec<_> = fitting
                .iter()
                .map(|&i| {
                    format!(
                        "{} {}",
                        rec.grants[i].project.display_for_ls(),
                        command_of(i, &[])
                    )
                })
                .collect();
            let mut message = format!(
                "{} was a folder of more than one project with a grant for GitHub App {app_id}, and the main folder of none of them: {}. Nothing was revoked.",
                fmt_path(project_dir),
                named.join("; ")
            );
            for line in maybe_lines(&[]) {
                message = format!("{message} {line}");
            }
            return Err(Refusal::new(RefusalKind::InvalidCommand, message)
                .with_hint("To end the grant of one of them, run the command after its folder."));
        }
    };
    if !ended.is_empty() {
        let mut kept: Vec<String> = fitting
            .iter()
            .filter(|i| !ended.contains(i))
            .map(|&i| {
                format!(
                    "Project {} keeps its grant for GitHub App {app_id}, because `{}` was only a worktree of it. To end it: {}.",
                    rec.grants[i].project.display_for_ls(),
                    fmt_path(project_dir),
                    command_of(i, &ended)
                )
            })
            .collect();
        kept.extend(maybe_lines(&ended));
        // Only then did the repository that is there now have no grant.
        let had_live = fitting.iter().any(|&i| is_live(&rec.grants[i]));
        let mut removed = Vec::new();
        for &i in ended.iter().rev() {
            removed.push(rec.grants.remove(i));
        }
        removed.reverse();
        write_record(paths, &rec, "revoke-record")?;
        for grant in &removed {
            let other = remove_config_of_app(paths, &grant.project_id, app_id, "revoke-settings")?;
            let shown = match is_live(grant) && live_main {
                true => label.clone(),
                false => grant.project.display_for_ls(),
            };
            let _ = write!(
                stdout,
                "GitHub App {app_id}: revoked access for project {shown}. "
            );
            if let Some(other) = other {
                let _ = writeln!(stdout, "Pushing with GitHub App {other} is unchanged.");
            } else {
                let _ = writeln!(
                    stdout,
                    "Running yards of this project using this App stop pushing, also a push on its way, and need a new start to push again."
                );
            }
        }
        if !had_live && identity.is_some() {
            let _ = writeln!(
                stdout,
                "That grant was of a repository that is no longer at `{}`. The repository there now had no grant for GitHub App {app_id}.",
                fmt_path(project_dir)
            );
        }
        for line in kept {
            let _ = writeln!(stdout, "{line}");
        }
        return Ok(None);
    }
    if let Some(id) = &identity {
        remove_config_of_app(paths, &id.project_id, app_id, "revoke-settings")?;
    }
    let folders: Vec<String> = rec
        .grants
        .iter()
        .map(|g| g.project.display_for_ls())
        .collect();
    // Without a repository there, nobody can say that it had no access.
    let said = match identity.is_none() {
        true => format!("GitHub App {app_id}: No recorded folder matched. Nothing was revoked."),
        false => {
            // Push settings that an earlier revoke left can be gone now, so no word says that nothing changed.
            format!("GitHub App {app_id}: project {label} already had no access.")
        }
    };
    let _ = match folders.is_empty() {
        true => writeln!(
            stdout,
            "{said} No projects currently have a grant for this App."
        ),
        false => writeln!(
            stdout,
            "{said} Folders with access to this App: {}.",
            folders.join(", ")
        ),
    };
    for line in maybe_lines(&[]) {
        let _ = writeln!(stdout, "{line}");
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// The move of the store of Sandyard 0.2, for `crate::upgrade`
// ---------------------------------------------------------------------------

/// Brings the store of Sandyard 0.2 into the form of this version. It runs only from the list in
/// `crate::upgrade`, while nothing else uses the stores, and it can run again from its beginning
/// after a stop at any point. It always ends, except for a write that fails: what it cannot read
/// or carry over stays where it is, gets no grant, and is named in one line. It never touches the
/// key: the record says that the key is still the one of 0.2, and `push on --key-file` moves it.
pub fn move_app_store(paths: &SandyardPaths) -> SandyardResult<()> {
    move_app_store_with(paths, &mut io::stderr())
}

#[doc(hidden)]
pub fn move_app_store_with(paths: &SandyardPaths, out: &mut dyn Write) -> SandyardResult<()> {
    let Some(store) = lock_store(paths, false, true, cli_wait())? else {
        return Ok(());
    };
    let mut said = Vec::new();
    let old_app = fmt_path(&store.dir.path.join(OLD_APP));
    let app_id = match store.dir.read_json::<StoredAppInfo>(OLD_APP) {
        Ok(None) => None,
        Ok(Some(info)) if info.app_id > 0 => Some(info.app_id),
        _ => {
            said.push(format!(
                "`{old_app}` from Sandyard 0.2 could not be read, so no GitHub App was carried over from it. You may delete it."
            ));
            None
        }
    };
    let old_key_path = fmt_path(&secrets_dir_path(paths)?.join("github-app.private-key"));
    let settings = old_settings(paths, &mut said)?;
    let yards = projects_of_yards(paths);
    let mut remove_old = false;
    if let Some(id) = app_id {
        match load_record(paths, id)? {
            Record::Good(_) => remove_old = true,
            Record::Damaged(e) => said.push(format!(
                "GitHub App {id}: could not read `{}` ({}). It was kept, and nothing was carried over into it.",
                fmt_path(&store.dir.path.join(format!("apps/{id}.json"))),
                e.message
            )),
            Record::Missing => {
                let mut rec = StoredScopedApp::new(id);
                rec.key_from_0_2 = true;
                for (project, cfg, written) in &settings {
                    if cfg.app_id == id
                        && cfg.has_any_enabled()
                        && let Some(found) = yards.get(project)
                        && is_not_younger(found, *written)
                    {
                        rec.add_grant(found)?;
                    }
                }
                write_record(paths, &rec, "move-record")?;
                remove_old = true;
            }
        }
    } else if secret_exists_scoped(paths, SecretScope::GitHubApp, OLD_KEY).unwrap_or(false)
        && is_old_key_unnamed(paths).unwrap_or(false)
    {
        said.push(format!(
            "`{old_key_path}` from Sandyard 0.2 belongs to no stored GitHub App. You may delete it."
        ));
    }

    // Report from the durable grants even if a previous run already removed app.json.
    for (project_id, cfg, written) in &settings {
        if !cfg.has_any_enabled() {
            continue;
        }
        let found = yards.get(project_id);
        let place = found.map_or_else(
            || format!("{} (id {})", cfg.repository, &project_id[..12]),
            |id| format!("in `{}`", fmt_path(&id.worktree_root)),
        );
        let id = cfg.app_id;
        let Ok(Some(rec)) = read_record(paths, id) else {
            said.push(format!(
                "Pushing for the project {place} named GitHub App {id}, which has no readable record. Run `sandyard push on --app-id {id} --key-file FILE` there."
            ));
            continue;
        };
        let why = match found {
            Some(project) if rec.grant(&project.grant_id).is_some() => continue,
            None => "no yard records its folder",
            Some(project) if !is_not_younger(project, *written) => {
                "its `.git` is younger than its push settings or has no creation time"
            }
            Some(_) => "the saved record has no grant for it",
        };
        let dir = found.map_or_else(
            || "DIR".to_owned(),
            |id| shell_name(id.worktree_root.as_os_str().as_bytes()),
        );
        said.push(format!(
            "GitHub App {id} was not granted to the project {place}: {why}. If it should push, run `sandyard push grant --app-id {id} --project {dir}`, then `sandyard push on --app-id {id}` in that project."
        ));
    }
    for line in said {
        let _ = writeln!(out, "sandyard: upgraded: {line}");
    }
    if remove_old {
        store.dir.remove_file(OLD_APP, "move-old-app-removed")?;
    }
    Ok(())
}

/// The push settings of Sandyard 0.2, each with the time it was last written. What cannot be read
/// is named and left where it is.
fn old_settings(
    paths: &SandyardPaths,
    said: &mut Vec<String>,
) -> SandyardResult<Vec<(String, ProjectPushConfig, SystemTime)>> {
    let mut found = Vec::new();
    let unreadable = |path: &Path| {
        format!(
            "`{}` from Sandyard 0.2 could not be read, so it was not carried over. You may delete it.",
            fmt_path(path)
        )
    };
    let dir = match CheckedPushDir::open(paths, Some("projects")) {
        Ok(Some(dir)) => dir,
        Ok(None) => return Ok(found),
        Err(e) => {
            said.push(e.message);
            return Ok(found);
        }
    };
    for name in names(&dir.fd).map_err(at(&dir.path))? {
        if name.starts_with('.') {
            continue;
        }
        let read = || -> SandyardResult<(String, ProjectPushConfig, SystemTime)> {
            let project_id = name
                .strip_suffix(".json")
                .ok_or_else(|| refuse("no settings"))?;
            let bytes = dir.read(&name)?.ok_or_else(|| refuse("gone"))?;
            let cfg = config_from(&bytes, &dir.path.join(&name))?;
            cfg.validate(project_id)?;
            let entry = optional(&dir.fd, &name)?.ok_or_else(|| refuse("gone"))?;
            let written = entry.metadata().and_then(|m| m.modified()).map_err(error)?;
            Ok((project_id.to_owned(), cfg, written))
        };
        match read() {
            Ok(settings) => found.push(settings),
            Err(_) => said.push(unreadable(&dir.path.join(&name))),
        }
    }
    Ok(found)
}

/// The projects in the folders that the yards record, by project ID.
fn projects_of_yards(paths: &SandyardPaths) -> BTreeMap<String, ProjectIdentity> {
    let mut found = BTreeMap::new();
    let Ok(Some(dir)) = resolved(paths).and_then(|r| optional_anchor(&r.yards_dir)) else {
        return found;
    };
    for name in names(&dir).unwrap_or_default() {
        let Some(root) = YardId::new(&name)
            .ok()
            .and_then(|yard| recorded_root(paths, &yard))
        else {
            continue;
        };
        if let Ok(project) = identify_project(&root) {
            found.entry(project.project_id.clone()).or_insert(project);
        }
    }
    found
}

/// Sandyard 0.2 wrote the push settings when pushing was last changed. A `.git` made after that
/// belongs to another repository in the same place.
fn is_not_younger(project: &ProjectIdentity, settings_written: SystemTime) -> bool {
    fs::symlink_metadata(&project.git_common_dir)
        .and_then(|m| m.created())
        .is_ok_and(|made| made <= settings_written)
}

// ---------------------------------------------------------------------------
// For tests
// ---------------------------------------------------------------------------

/// The one way for a test to set up the store: the key of `app_id` (if given), and its record
/// with a grant for each `(project ID, grant ID)`. The folder of such a grant is `/PROJECT_ID`.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn store_app_for_test(
    paths: &SandyardPaths,
    app_id: u64,
    key_pem: Option<&[u8]>,
    creds_bin: Option<&Path>,
    grants: &[(&str, &str)],
) -> SandyardResult<()> {
    let creds_bin = creds_bin.map_or_else(default_creds_bin, Path::to_path_buf);
    let name = scoped_app_secret_name(app_id);
    let prepared = key_pem
        .map(|pem| prepare_scoped_secret(paths, SecretScope::GitHubApp, &name, pem, &creds_bin))
        .transpose()?;
    let _store = lock_store(paths, true, true, cli_wait())?;
    if let Some(prepared) = prepared {
        commit_prepared_scoped_secret(paths, &prepared, true)?;
    }
    let mut rec = read_record(paths, app_id)?.unwrap_or_else(|| StoredScopedApp::new(app_id));
    for &(project_id, grant_id) in grants {
        let project = GrantedProject {
            id: grant_id.to_owned(),
            folder: Path::new("/").join(project_id),
            worktrees: Vec::new(),
        };
        let number = rec.alloc_generation()?;
        rec.grants
            .retain(|g| g.project_id != project_id && g.project.id != grant_id);
        rec.grants.push(AppGrant {
            project_id: project_id.to_owned(),
            project,
            project_generation: number,
            yard_generations: BTreeMap::new(),
        });
    }
    write_record(paths, &rec, "test-record")
}

/// The record of `app_id`, for tests.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn load_scoped_app_record(
    paths: &SandyardPaths,
    app_id: u64,
) -> SandyardResult<Option<StoredScopedApp>> {
    let Some(_store) = lock_store(paths, false, false, cli_wait())? else {
        return Ok(None);
    };
    read_record(paths, app_id)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    const PROJECT: &str = "abababababababababababababababababababababababababababababababab";

    /// A store in which `yard-1` may push, and the number of that permission.
    fn store() -> (tempfile::TempDir, SandyardPaths, u64) {
        let dir = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(&dir.path().canonicalize().unwrap());
        let no_creds = Some(Path::new("/nonexistent/systemd-creds"));
        store_app_for_test(&paths, 7, Some(b"key"), no_creds, &[(PROJECT, PROJECT)]).unwrap();
        let cfg = ProjectPushConfig {
            project_id: PROJECT.into(),
            repository: "o/r".into(),
            repository_id: 1,
            installation_id: 2,
            app_id: 7,
            all_yards: true,
            enabled_yards: BTreeSet::new(),
            disabled_yards: BTreeSet::new(),
        };
        write_config(&paths, &cfg, "test-settings").unwrap();
        let rec = load_scoped_app_record(&paths, 7).unwrap().unwrap();
        (dir, paths, rec.grants[0].project_generation)
    }

    fn permission<'a>(paths: &'a SandyardPaths, yard: &'a YardId, number: u64) -> Permission<'a> {
        Permission {
            paths,
            project_id: PROJECT,
            grant_id: PROJECT,
            yard,
            repository: "o/r",
            app_id: Some(7),
            generation: Some(number),
        }
    }

    /// Bytes leave only while no command can change the store, so none leaves after `push off`
    /// or `push revoke` has returned.
    #[test]
    fn the_store_cannot_change_while_bytes_leave() {
        let (_dir, paths, number) = store();
        let yard = YardId::new("yard-1").unwrap();
        let store = File::open(paths.yards_dir.with_file_name("push")).unwrap();
        let mut sent = false;
        let allowed = permission(&paths, &yard, number).while_held(|| {
            sent = true;
            assert!(
                store.try_lock().is_err(),
                "a command could change the store"
            );
        });
        assert_eq!((allowed, sent), (Ok(()), true));
        // The next pieces do not read the store again, and still hold the lock.
        for piece in 2..5 {
            let held = permission(&paths, &yard, number).while_held(|| store.try_lock().is_err());
            assert_eq!(held, Ok(true), "piece {piece} left without the lock");
        }
        // A test beside this one may have forked with the lock's descriptor open for a moment.
        let end = Instant::now() + Duration::from_secs(5);
        while store.try_lock().is_err() {
            assert!(Instant::now() < end, "not free after the bytes left");
            thread::sleep(Duration::from_millis(5));
        }
        store.unlock().unwrap();

        let refused = permission(&paths, &yard, number - 1).while_held(|| panic!("sent"));
        assert_eq!(refused, Err(ActivePushError::Disabled));
    }

    /// A change of the settings or of the record is seen at the very next piece, also when the new
    /// file is as long as the old one and has the same time of its last change.
    #[test]
    fn a_change_of_either_file_is_seen_at_the_next_piece() {
        let (_dir, paths, number) = store();
        let yard = YardId::new("yard-1").unwrap();
        let push = paths.yards_dir.with_file_name("push");
        let record = push.join("apps/7.json");
        let other = number.to_string().replace(|_| true, "1");
        for (path, from, to) in [
            (push.join(format!("projects/{PROJECT}.json")), "o/r", "o/q"),
            (record, &*number.to_string(), &*other),
        ] {
            let good = fs::read_to_string(&path).unwrap();
            let bad = good.replace(from, to);
            assert!(good != bad && good.len() == bad.len());
            for round in 0..100 {
                for (text, allowed) in [(&bad, false), (&good, true)] {
                    let new = path.with_extension("new");
                    let mut file = fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(&new)
                        .unwrap();
                    file.write_all(text.as_bytes()).unwrap();
                    fs::rename(&new, &path).unwrap();
                    for piece in 0..2 {
                        let sent = permission(&paths, &yard, number).while_held(|| ());
                        assert_eq!(sent.is_ok(), allowed, "{to}, {round}, {piece}: {sent:?}");
                    }
                }
            }
        }

        // What is missing is never the same.
        let key = secrets_dir_path(&paths).unwrap().join("github-app.app.7");
        for path in [
            push.join(format!("projects/{PROJECT}.json")),
            push.join("apps/7.json"),
            key,
        ] {
            let ask = || permission(&paths, &yard, number).while_held(|| ());
            assert_eq!(ask(), Ok(()));
            // Beside it, so that the folder `push/` itself stays the same.
            let aside = path.with_extension("aside");
            fs::rename(&path, &aside).unwrap();
            assert!(ask().is_err(), "{}", path.display());
            fs::rename(&aside, &path).unwrap();
        }

        // The same files in another folder: the lock that counts is the one of the folder there.
        assert_eq!(permission(&paths, &yard, number).while_held(|| ()), Ok(()));
        let aside = push.with_file_name("push-aside");
        fs::rename(&push, &aside).unwrap();
        fs::create_dir(&push).unwrap();
        fs::set_permissions(&push, fs::Permissions::from_mode(0o700)).unwrap();
        for sub in ["apps", "projects"] {
            fs::rename(aside.join(sub), push.join(sub)).unwrap();
        }
        let store = File::open(&push).unwrap();
        let held = permission(&paths, &yard, number).while_held(|| store.try_lock().is_err());
        assert_eq!(held, Ok(true), "a command could change the store");

        // Two files of one size that were made within one tick of the clock are still two.
        let alike = (0..1000).find_map(|i| {
            let pair = ["a", "b"].map(|name| push.join(format!("{i}{name}")));
            for path in &pair {
                fs::write(path, "same").unwrap();
            }
            let [a, b] = pair.map(|path| file_identity(&fs::metadata(path).unwrap()));
            ((a.2, a.3, a.4) == (b.2, b.3, b.4)).then_some((a, b))
        });
        let (a, b) = alike.expect("two files within one tick");
        assert_ne!(a, b);
    }

    /// However many requests a yard makes at once, the owner's command finds the store free.
    #[test]
    fn many_requests_leave_the_store_free_for_the_owner() {
        use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
        let (_dir, paths, number) = store();
        let yard = YardId::new("yard-1").unwrap();
        let store = File::open(paths.yards_dir.with_file_name("push")).unwrap();
        let round = |pieces: bool| {
            let stop = AtomicBool::new(false);
            thread::scope(|s| {
                for _ in 0..8 {
                    s.spawn(|| {
                        while !stop.load(Relaxed) {
                            let asked = permission(&paths, &yard, number);
                            match pieces {
                                // About as long as the kernel takes for a large piece.
                                true => asked
                                    .while_held(|| thread::sleep(Duration::from_micros(200)))
                                    .unwrap(),
                                false => drop(asked.check().unwrap()),
                            }
                        }
                    });
                }
                let mut free = 0;
                for _ in 0..60 {
                    thread::sleep(Duration::from_millis(2));
                    if store.try_lock().is_ok() {
                        free += 1;
                        store.unlock().unwrap();
                    }
                }
                stop.store(true, Relaxed);
                free
            })
        };
        // Measured: 39 to 47 with the rest of `my_turn`, 23 on a busy computer, and 0 to 12
        // without it. Other programs can take the processor from one round, but not the rest from
        // `my_turn`, so one good round of five is enough.
        for pieces in [false, true] {
            let mut free = Vec::new();
            while free.last().is_none_or(|n| *n <= 17) {
                assert!(
                    free.len() < 5,
                    "free in {free:?} of 60 looks, pieces: {pieces}"
                );
                free.push(round(pieces));
            }
        }
    }

    const OTHER_PROJECT: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    fn project_identity(project_id: &str) -> ProjectIdentity {
        ProjectIdentity {
            project_id: project_id.into(),
            grant_id: project_id.into(),
            project_name: "shop".into(),
            git_common_dir: PathBuf::from(format!("/{project_id}/.git")),
            worktree_root: PathBuf::from(format!("/{project_id}")),
            worktree_id: project_id.into(),
            invoked_in_subdir: None,
        }
    }

    fn config_for(
        all_yards: bool,
        enabled_yards: &[&str],
        disabled_yards: &[&str],
    ) -> ProjectPushConfig {
        ProjectPushConfig {
            project_id: PROJECT.into(),
            repository: "o/r".into(),
            repository_id: 1,
            installation_id: 2,
            app_id: 7,
            all_yards,
            enabled_yards: enabled_yards.iter().map(|s| s.to_string()).collect(),
            disabled_yards: disabled_yards.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn fresh_paths() -> (tempfile::TempDir, SandyardPaths) {
        let dir = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(&dir.path().canonicalize().unwrap());
        (dir, paths)
    }

    thread_local! {
        pub(super) static FAIL_SETTINGS_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    #[test]
    fn push_on_reports_visible_settings_after_the_directory_flush_fails() {
        for named in [true, false] {
            let (_dir, paths) = fresh_paths();
            let project = project_identity(PROJECT);
            let yard = YardId::new("-one").unwrap();
            let folder = paths.yards_dir.join(yard.as_str());
            fs::create_dir_all(&folder).unwrap();
            let held = File::open(folder).unwrap();
            let creds = Path::new("/nonexistent/systemd-creds");
            store_app_for_test(&paths, 7, Some(b"key"), Some(creds), &[(PROJECT, PROJECT)])
                .unwrap();
            write_config(&paths, &config_for(false, &[], &[]), "test-settings").unwrap();
            let target = |y: &YardId| push_target_for_project(&paths, &project, y).unwrap();
            assert_eq!(target(&yard), None);
            let p = PushOnPersist {
                project: &project,
                repository: "o/r",
                repository_id: 1,
                installation_id: 2,
                app_id: 7,
                key_pem: &SecretBytes::new(b"key".to_vec()),
                provided_key_file: None,
                replace_key: false,
                yard: named.then_some((&yard, &held)),
                creds_bin: creds,
            };
            FAIL_SETTINGS_SYNC.set(true);
            let err = persist_push_on_after_verified_rule(&paths, &p, &mut Vec::new()).unwrap_err();
            assert_eq!(target(&yard).unwrap().app_id, 7);
            assert_eq!(target(&YardId::new("two").unwrap()).is_some(), !named);
            assert!(
                err.message.contains("Pushing is on") && err.message.contains("disk"),
                "{err:?}"
            );
            let scope = if named { " --yard=-one" } else { "" };
            assert!(
                err.hint
                    .unwrap()
                    .contains(&format!("`sandyard push off --project /{PROJECT}{scope}`"))
            );
            persist_push_on_after_verified_rule(&paths, &p, &mut Vec::new()).unwrap();
        }
    }

    /// As for another App: the other yards lose pushing, and `push on --yard` says so.
    #[test]
    fn push_on_for_a_yard_says_that_another_repository_leaves_the_other_yards_off() {
        for (before, said) in [("o/old", true), ("O/R", false)] {
            let (_dir, paths) = fresh_paths();
            let project = project_identity(PROJECT);
            let yard = YardId::new("one").unwrap();
            let folder = paths.yards_dir.join(yard.as_str());
            fs::create_dir_all(&folder).unwrap();
            let held = File::open(folder).unwrap();
            let creds = Path::new("/nonexistent/systemd-creds");
            store_app_for_test(&paths, 7, Some(b"key"), Some(creds), &[(PROJECT, PROJECT)])
                .unwrap();
            let mut cfg = config_for(true, &[], &[]);
            cfg.repository = before.into();
            write_config(&paths, &cfg, "test-settings").unwrap();
            let p = PushOnPersist {
                project: &project,
                repository: "o/r",
                repository_id: 1,
                installation_id: 2,
                app_id: 7,
                key_pem: &SecretBytes::new(b"key".to_vec()),
                provided_key_file: None,
                replace_key: false,
                yard: Some((&yard, &held)),
                creds_bin: creds,
            };
            let mut stderr = Vec::new();
            persist_push_on_after_verified_rule(&paths, &p, &mut stderr).unwrap();
            let text = String::from_utf8(stderr).unwrap();
            let note = "Switching this project from repository o/old to repository o/r for yard one \
                        leaves pushing off for all other yards of this project.";
            assert_eq!(text.contains(note), said, "{text}");
            assert_eq!(text.is_empty(), !said, "{text}");
        }
    }

    /// A store that is killed halfway leaves its staging file, with the key or a part of it.
    #[test]
    fn the_page_names_both_files_that_can_hold_the_key_of_an_app() {
        let name = format!("github-app.{}", scoped_app_secret_name(7)).replace('7', "ID");
        let page = include_str!("../../docs/pushing.md");
        assert!(page.contains(&format!("secrets/{name}`")), "{name}");
        assert!(page.contains(&format!("secrets/.{name}.tmp`")), "{name}");
    }

    fn grant_again(enabled: &[&str]) -> String {
        let (dir, paths) = fresh_paths();
        let repo = dir.path().join("shop");
        std::fs::create_dir_all(repo.join(".git/objects")).unwrap();
        std::fs::create_dir(repo.join(".git/refs")).unwrap();
        std::fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let project = identify_project(&repo).unwrap();
        let none = Some(Path::new("/nonexistent/systemd-creds"));
        store_app_for_test(&paths, 7, Some(b"planted"), none, &[]).unwrap();
        let mut cfg = config_for(false, enabled, &[]);
        cfg.project_id = project.project_id;
        write_config(&paths, &cfg, "test-settings").unwrap();
        let mut out = Vec::new();
        change_app_grant(&paths, 7, &repo, GrantChange::Grant, &mut out).unwrap();
        assert!(read_config(&paths, &cfg.project_id).unwrap().is_none());
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn dash_commands_when_granting_an_app_again() {
        crate::printed::check_dash_commands(&grant_again(&["-demo"]), 1);
    }

    #[test]
    fn grant_recovery_names_only_a_yard_that_can_push() {
        let some = grant_again(&["a..b", "dev", "test"]);
        assert!(
            some.contains("Only these yards were on: a..b, dev, test."),
            "{some}"
        );
        assert!(
            some.contains("sandyard push on --app-id 7 --yard dev --project "),
            "{some}"
        );
        let none = grant_again(&["a..b", "dev.lock"]);
        assert!(
            none.contains("Only these yards were on: a..b, dev.lock."),
            "{none}"
        );
        assert!(none.contains("Choose a different yard"), "{none}");
        assert!(
            none.contains("sandyard push on --app-id 7 --yard NAME --project "),
            "{none}"
        );
    }

    /// Push settings in a format or with a field that this version does not know push nothing,
    /// and the message says what to do. Those of 0.2 to 0.4 are read as before.
    #[test]
    fn push_settings_refuse_what_they_do_not_know() {
        let project = project_identity(PROJECT);
        let yard = YardId::new("yard-1").unwrap();
        let (_dir, paths, _) = store();
        let file = paths
            .yards_dir
            .with_file_name("push")
            .join("projects")
            .join(format!("{PROJECT}.json"));
        let written: serde_json::Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        assert_eq!(written["format_version"], 1);
        assert!(
            push_target_for_project(&paths, &project, &yard)
                .unwrap()
                .is_some()
        );

        // As 0.2 to 0.4 wrote them: no `format_version`.
        let old = serde_json::to_vec(&config_for(true, &[], &[])).unwrap();
        fs::write(&file, &old).unwrap();
        assert!(
            push_target_for_project(&paths, &project, &yard)
                .unwrap()
                .is_some()
        );

        let mut newer = written.clone();
        newer["format_version"] = 2.into();
        let mut unknown = written.clone();
        unknown["only_branches"] = serde_json::json!(["agent/yard-1/x"]);
        let mut unknown_old: serde_json::Value = serde_json::from_slice(&old).unwrap();
        unknown_old["only_branches"] = serde_json::json!(["agent/yard-1/x"]);
        for (bytes, says) in [
            (
                &newer,
                "have the format 2, and this Sandyard knows only the format 1",
            ),
            (&unknown, "name something that this Sandyard does not know"),
            (
                &unknown_old,
                "name something that this Sandyard does not know",
            ),
        ] {
            fs::write(&file, serde_json::to_vec(bytes).unwrap()).unwrap();
            let err = push_target_for_project(&paths, &project, &yard).unwrap_err();
            assert!(err.message.contains(says), "{err}");
            assert!(err.message.contains("pushes nothing"), "{err}");
            let hint = err.hint.as_deref().unwrap();
            assert!(hint.contains("`sandyard push off`"), "{hint}");
            let err = push_without_grant(&paths, &project, &yard).unwrap_err();
            assert!(err.message.contains(says), "{err}");
        }

        // `push off` takes them away, as with other settings that cannot be read.
        assert!(
            record_project_push_off(&paths, &project, None)
                .unwrap()
                .was_enabled
        );
        assert!(!file.exists());
        assert_eq!(
            push_target_for_project(&paths, &project, &yard).unwrap(),
            None
        );
    }

    /// A start that is on but not permitted says so, and only then: the same cases give
    /// `push_target_for_project` nothing, as they must.
    #[test]
    fn push_without_grant_only_when_on_but_not_permitted() {
        let project = project_identity(PROJECT);
        let yard = YardId::new("yard-1").unwrap();
        let no_creds = Some(Path::new("/nonexistent/systemd-creds"));

        // Settings off.
        let (_dir, paths) = fresh_paths();
        store_app_for_test(&paths, 7, Some(b"key"), no_creds, &[(PROJECT, PROJECT)]).unwrap();
        write_config(&paths, &config_for(false, &[], &[]), "test-settings").unwrap();
        assert_eq!(push_without_grant(&paths, &project, &yard).unwrap(), None);
        assert_eq!(
            push_target_for_project(&paths, &project, &yard).unwrap(),
            None
        );

        // Settings on with a grant.
        let (_dir, paths) = fresh_paths();
        store_app_for_test(&paths, 7, Some(b"key"), no_creds, &[(PROJECT, PROJECT)]).unwrap();
        write_config(&paths, &config_for(true, &[], &[]), "test-settings").unwrap();
        assert_eq!(push_without_grant(&paths, &project, &yard).unwrap(), None);
        assert!(
            push_target_for_project(&paths, &project, &yard)
                .unwrap()
                .is_some()
        );

        // Settings on without a grant, record there.
        let (_dir, paths) = fresh_paths();
        store_app_for_test(&paths, 7, Some(b"key"), no_creds, &[]).unwrap();
        write_config(&paths, &config_for(true, &[], &[]), "test-settings").unwrap();
        assert_eq!(
            push_without_grant(&paths, &project, &yard).unwrap(),
            Some(NoPushGrant {
                app_id: 7,
                has_record: true
            })
        );
        assert_eq!(
            push_target_for_project(&paths, &project, &yard).unwrap(),
            None
        );

        // Settings on without a record.
        let (_dir, paths) = fresh_paths();
        write_config(&paths, &config_for(true, &[], &[]), "test-settings").unwrap();
        assert_eq!(
            push_without_grant(&paths, &project, &yard).unwrap(),
            Some(NoPushGrant {
                app_id: 7,
                has_record: false
            })
        );
        assert_eq!(
            push_target_for_project(&paths, &project, &yard).unwrap(),
            None
        );

        // Settings on for another yard only.
        let (_dir, paths) = fresh_paths();
        store_app_for_test(&paths, 7, Some(b"key"), no_creds, &[(PROJECT, PROJECT)]).unwrap();
        write_config(
            &paths,
            &config_for(false, &["other-yard"], &[]),
            "test-settings",
        )
        .unwrap();
        assert_eq!(push_without_grant(&paths, &project, &yard).unwrap(), None);
        assert_eq!(
            push_target_for_project(&paths, &project, &yard).unwrap(),
            None
        );

        // A grant for another project only.
        let (_dir, paths) = fresh_paths();
        store_app_for_test(
            &paths,
            7,
            Some(b"key"),
            no_creds,
            &[(OTHER_PROJECT, OTHER_PROJECT)],
        )
        .unwrap();
        write_config(&paths, &config_for(true, &[], &[]), "test-settings").unwrap();
        assert_eq!(
            push_without_grant(&paths, &project, &yard).unwrap(),
            Some(NoPushGrant {
                app_id: 7,
                has_record: true
            })
        );
        assert_eq!(
            push_target_for_project(&paths, &project, &yard).unwrap(),
            None
        );
    }

    /// A path can have been a worktree of one repository and the main folder of another, and both can have a
    /// grant. A revoke by that path ends the grant of the repository whose main folder it was, also when that
    /// one is gone, and keeps the other. When the path was only a worktree of two repositories, it refuses and
    /// revokes nothing. The control: a path that was a worktree of one repository finds its grant.
    #[test]
    fn a_revoke_by_a_reused_path_ends_the_grant_that_the_owner_named() {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        fs::create_dir_all(&base).unwrap();
        let tmp = tempfile::tempdir_in(&base).unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let paths = SandyardPaths::with_base(&base);
        let no_creds = Some(Path::new("/nonexistent/systemd-creds"));
        store_app_for_test(&paths, 100, Some(b"planted-key"), no_creds, &[]).unwrap();
        let git = |dir: &Path, args: &[&str]| {
            let out = crate::handover::fixtures::limited_git()
                .arg("-C")
                .arg(dir)
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
        };
        let repository = |dir: &Path| {
            fs::create_dir_all(dir).unwrap();
            git(dir, &["init", "-q", "-b", "main"]);
            let name = ["-c", "user.name=a", "-c", "user.email=a@example.com"];
            git(
                dir,
                &[&name[..], &["commit", "-q", "--allow-empty", "-m", "a"]].concat(),
            );
        };
        let worktree = |repo: &Path, at: &Path, branch: &str| {
            git(
                repo,
                &["worktree", "add", "-q", "-b", branch, at.to_str().unwrap()],
            );
        };
        let unlink = |repo: &Path, at: &Path| {
            git(
                repo,
                &["worktree", "remove", "--force", at.to_str().unwrap()],
            );
        };
        let change = |at: &Path, change| {
            let mut out = Vec::new();
            let done = change_app_grant(&paths, 100, at, change, &mut out);
            (done.map(|_| ()), String::from_utf8(out).unwrap())
        };
        let granted = || {
            let rec = load_scoped_app_record(&paths, 100).unwrap().unwrap();
            let mut ids: Vec<_> = rec.grants.iter().map(|g| g.project.id.clone()).collect();
            ids.sort();
            ids
        };
        let (a, c) = (base.join("a"), base.join("c"));
        let shared = base.join("shared");
        repository(&a);
        repository(&c);
        let id_a = identify_project(&a).unwrap().grant_id;
        let id_c = identify_project(&c).unwrap().grant_id;

        // The control.
        worktree(&a, &shared, "one");
        change(&shared, GrantChange::Grant).0.unwrap();
        unlink(&a, &shared);
        let (done, said) = change(&shared, GrantChange::Revoke);
        done.unwrap();
        assert_eq!(granted(), Vec::<String>::new(), "{said}");
        assert!(said.contains(&a.display().to_string()), "{said}");

        // A worktree of `a` first, then the main folder of `b`, which is gone now.
        worktree(&a, &shared, "two");
        change(&shared, GrantChange::Grant).0.unwrap();
        unlink(&a, &shared);
        repository(&shared);
        let id_b = identify_project(&shared).unwrap().grant_id;
        change(&shared, GrantChange::Grant).0.unwrap();
        fs::remove_dir_all(&shared).unwrap();
        let (done, said) = change(&shared, GrantChange::Revoke);
        done.unwrap();
        assert_eq!(granted(), vec![id_a.clone()], "{said}");
        assert!(!granted().contains(&id_b));
        assert!(
            said.contains(&a.display().to_string()),
            "the grant that stays: {said}"
        );

        // Only a worktree of `a` and of `c`: nobody but the owner knows which one is meant.
        worktree(&c, &shared, "three");
        change(&shared, GrantChange::Grant).0.unwrap();
        unlink(&c, &shared);
        let mut both = vec![id_a.clone(), id_c.clone()];
        both.sort();
        assert_eq!(granted(), both);
        let (done, said) = change(&shared, GrantChange::Revoke);
        let refused = done.unwrap_err();
        assert!(
            refused.message.contains("more than one project"),
            "{refused:?}"
        );
        assert!(
            refused.message.contains(&a.display().to_string()),
            "{refused:?}"
        );
        assert!(
            refused.message.contains(&c.display().to_string()),
            "{refused:?}"
        );
        assert!(said.is_empty(), "{said}");
        assert_eq!(granted(), both);
    }

    /// One rule: every grant that fits the path, in any way, is taken. Those whose main folder is or was the path
    /// end. Each other one is named as still allowed, with the command that ends it, and that command works
    /// also when its folder is gone. Without such a main folder and with more than one other, nothing ends
    /// and all are named.
    #[test]
    fn a_revoke_ends_each_grant_of_the_main_folder_and_names_every_other() {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        fs::create_dir_all(&base).unwrap();
        let tmp = tempfile::tempdir_in(&base).unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let paths = SandyardPaths::with_base(&base);
        let no_creds = Some(Path::new("/nonexistent/systemd-creds"));
        store_app_for_test(&paths, 100, Some(b"planted-key"), no_creds, &[]).unwrap();
        let git = |dir: &Path, args: &[&str]| {
            let out = crate::handover::fixtures::limited_git()
                .arg("-C")
                .arg(dir)
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
        };
        let repository = |dir: &Path| {
            fs::create_dir_all(dir).unwrap();
            git(dir, &["init", "-q", "-b", "main"]);
            let name = ["-c", "user.name=a", "-c", "user.email=a@example.com"];
            git(
                dir,
                &[&name[..], &["commit", "-q", "--allow-empty", "-m", "a"]].concat(),
            );
            identify_project(dir).unwrap().grant_id
        };
        let worktree = |repo: &Path, at: &Path, branch: &str| {
            git(
                repo,
                &["worktree", "add", "-q", "-b", branch, at.to_str().unwrap()],
            );
        };
        let unlink = |repo: &Path, at: &Path| {
            git(
                repo,
                &["worktree", "remove", "--force", at.to_str().unwrap()],
            );
        };
        let change = |at: &Path, change| {
            let mut out = Vec::new();
            let done = change_app_grant(&paths, 100, at, change, &mut out);
            (done.map(|_| ()), String::from_utf8(out).unwrap())
        };
        let granted = || {
            let rec = load_scoped_app_record(&paths, 100).unwrap().unwrap();
            let mut ids: Vec<_> = rec.grants.iter().map(|g| g.project.id.clone()).collect();
            ids.sort();
            ids
        };
        let sorted = |mut ids: Vec<String>| {
            ids.sort();
            ids
        };
        // The command for a folder, as the output must print it.
        let command = |folder: &Path| {
            format!(
                "`sandyard push revoke --app-id 100 {}`",
                crate::printed::name_option("--project", folder)
            )
        };
        // Runs a printed command by its folder.
        let run = |said: &str, folder: &Path| {
            assert!(said.contains(&command(folder)), "{said}");
            change(folder, GrantChange::Revoke)
        };
        let w = base.join("w");

        // The case of the reading: a worktree of `a` at W, then a worktree of `c` at W, both granted.
        let (a, c) = (base.join("a"), base.join("c"));
        let id_a = repository(&a);
        let id_c = repository(&c);
        worktree(&a, &w, "one");
        change(&w, GrantChange::Grant).0.unwrap();
        unlink(&a, &w);
        worktree(&c, &w, "two");
        change(&w, GrantChange::Grant).0.unwrap();
        let both = sorted(vec![id_a.clone(), id_c.clone()]);
        let (done, said) = change(&w, GrantChange::Revoke);
        let refused = done.unwrap_err();
        assert!(said.is_empty(), "{said}");
        assert_eq!(granted(), both, "nothing ends");
        let all = format!(
            "{} {}",
            refused.message,
            refused.hint.clone().unwrap_or_default()
        );
        assert!(
            all.contains(&command(&a)) && all.contains(&command(&c)),
            "{all}"
        );
        // A printed command works also when the folder is gone.
        unlink(&c, &w);
        fs::remove_dir_all(&a).unwrap();
        let (done, said) = run(&all, &a);
        done.unwrap();
        assert_eq!(granted(), vec![id_c.clone()], "{said}");
        let (done, said) = run(&all, &c);
        done.unwrap();
        assert!(granted().is_empty(), "{said}");

        // Two main checkouts at X, both moved away: both end.
        let x = base.join("x");
        let first = repository(&x);
        change(&x, GrantChange::Grant).0.unwrap();
        fs::rename(&x, base.join("x1")).unwrap();
        let second = repository(&x);
        change(&x, GrantChange::Grant).0.unwrap();
        fs::rename(&x, base.join("x2")).unwrap();
        assert_eq!(granted(), sorted(vec![first, second]));
        let (done, said) = change(&x, GrantChange::Revoke);
        done.unwrap();
        assert!(granted().is_empty(), "{said}");
        assert!(!said.contains("only a worktree"), "{said}");

        // The main folder of `b` before, a granted worktree of `d` now: `b` ends, `d` is named with its command.
        let (b, d) = (base.join("b"), base.join("d"));
        repository(&b);
        change(&b, GrantChange::Grant).0.unwrap();
        fs::rename(&b, base.join("b-moved")).unwrap();
        let id_d = repository(&d);
        worktree(&d, &b, "three");
        change(&b, GrantChange::Grant).0.unwrap();
        let (done, said) = change(&b, GrantChange::Revoke);
        done.unwrap();
        assert_eq!(granted(), vec![id_d.clone()], "{said}");
        assert!(said.contains(&command(&d)), "the grant that stays: {said}");
        // `d` is the repository at that folder now, and it has a grant: no sentence may say otherwise.
        assert!(!said.contains("had no grant"), "{said}");
        let (done, said) = change(&d, GrantChange::Revoke);
        done.unwrap();
        assert!(granted().is_empty(), "{said}");
        unlink(&d, &b);

        // A printed command that would end another grant too says so in the same line: the main folder of `e`
        // holds the granted repository `r` now.
        let (e, p) = (base.join("e"), base.join("p"));
        repository(&e);
        worktree(&e, &p, "four");
        change(&p, GrantChange::Grant).0.unwrap();
        unlink(&e, &p);
        repository(&p);
        change(&p, GrantChange::Grant).0.unwrap();
        fs::remove_dir_all(&p).unwrap();
        fs::rename(&e, base.join("e-moved")).unwrap();
        let id_r = repository(&e);
        change(&e, GrantChange::Grant).0.unwrap();
        let (done, said) = change(&p, GrantChange::Revoke);
        done.unwrap();
        let line = said
            .lines()
            .find(|line| line.contains(&command(&e)))
            .expect(&said);
        assert!(line.contains("also ends the grant of project"), "{line}");
        assert!(granted().contains(&id_r));
        let (done, said) = run(&said, &e);
        done.unwrap();
        assert!(granted().is_empty(), "{said}");
    }

    /// A grant keeps at most 16 worktrees. One with a full list may have been used from a folder that it does
    /// not record, so a revoke of a folder near it names it with its command, also when it ends another grant,
    /// and also when nothing fits. The control: a grant whose list is not full and that does not fit is not
    /// named.
    #[test]
    fn a_grant_with_a_full_list_of_worktrees_is_named_as_maybe_used_from_the_folder() {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        fs::create_dir_all(&base).unwrap();
        let tmp = tempfile::tempdir_in(&base).unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let paths = SandyardPaths::with_base(&base);
        let no_creds = Some(Path::new("/nonexistent/systemd-creds"));
        store_app_for_test(&paths, 100, Some(b"planted-key"), no_creds, &[]).unwrap();
        let git = |dir: &Path, args: &[&str]| {
            let out = crate::handover::fixtures::limited_git()
                .arg("-C")
                .arg(dir)
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
        };
        let repository = |dir: &Path| {
            fs::create_dir_all(dir).unwrap();
            git(dir, &["init", "-q", "-b", "main"]);
            let name = ["-c", "user.name=a", "-c", "user.email=a@example.com"];
            git(
                dir,
                &[&name[..], &["commit", "-q", "--allow-empty", "-m", "a"]].concat(),
            );
        };
        let change = |at: &Path, change| {
            let mut out = Vec::new();
            let done = change_app_grant(&paths, 100, at, change, &mut out);
            (done.map(|_| ()), String::from_utf8(out).unwrap())
        };
        let (g, other, w) = (base.join("g"), base.join("other"), base.join("w"));
        repository(&g);
        repository(&other);
        change(&other, GrantChange::Grant).0.unwrap();
        for i in 0..crate::yards::MAX_GRANT_WORKTREES {
            let at = base.join(format!("g-{i}"));
            git(
                &g,
                &[
                    "worktree",
                    "add",
                    "-q",
                    "-b",
                    &format!("b{i}"),
                    at.to_str().unwrap(),
                ],
            );
            change(&at, GrantChange::Grant).0.unwrap();
        }
        // `w` was the main folder of a gone repository.
        repository(&w);
        change(&w, GrantChange::Grant).0.unwrap();
        fs::remove_dir_all(&w).unwrap();
        let maybe = "may also have been used from this folder";
        let command = format!(
            "`sandyard push revoke --app-id 100 {}`",
            crate::printed::name_option("--project", &g)
        );
        // Also a folder that no grant knows.
        let never = base.join("never");
        for at in [&w, &never] {
            let (done, said) = change(at, GrantChange::Revoke);
            done.unwrap();
            let line = said.lines().find(|line| line.contains(maybe)).expect(&said);
            assert!(line.contains(&command), "{line}");
            let other = format!("Project {} may", other.display());
            assert!(!said.contains(&other), "the control: {said}");
        }
    }

    /// A revoke by a relative spelling of a folder, as `.`, `..`, a trailing slash or `a/../b`, is the
    /// revoke by that folder: the same grants end and the same words are said. A folder that no grant
    /// knows and that is gone says that no recorded folder matched.
    #[test]
    fn a_revoke_by_a_relative_path_is_the_revoke_by_the_absolute_path() {
        let _alone = crate::yards::FORK_GUARD
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        fs::create_dir_all(&base).unwrap();
        let tmp = tempfile::tempdir_in(&base).unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let git = |dir: &Path, args: &[&str]| {
            let out = crate::handover::fixtures::limited_git()
                .arg("-C")
                .arg(dir)
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
        };
        let repository = |dir: &Path| {
            fs::create_dir_all(dir).unwrap();
            git(dir, &["init", "-q", "-b", "main"]);
            let name = ["-c", "user.name=a", "-c", "user.email=a@example.com"];
            git(
                dir,
                &[&name[..], &["commit", "-q", "--allow-empty", "-m", "a"]].concat(),
            );
        };
        // The same case for each spelling, in a store of its own: a worktree of `a` at `w`, then the main
        // folder of a gone repository at `w`.
        let case = |n: usize, spelled: &dyn Fn(&Path, &str) -> PathBuf| -> (String, String) {
            let home = base.join(format!("case-{n}"));
            let paths = SandyardPaths::with_base(&home);
            let no_creds = Some(Path::new("/nonexistent/systemd-creds"));
            store_app_for_test(&paths, 100, Some(b"planted-key"), no_creds, &[]).unwrap();
            let change = |at: &Path, change| {
                let mut out = Vec::new();
                let done = change_app_grant(&paths, 100, at, change, &mut out);
                (done.map(|_| ()), String::from_utf8(out).unwrap())
            };
            let (a, w) = (home.join("a"), home.join("w"));
            repository(&a);
            git(
                &a,
                &["worktree", "add", "-q", "-b", "one", w.to_str().unwrap()],
            );
            change(&w, GrantChange::Grant).0.unwrap();
            git(&a, &["worktree", "remove", "--force", w.to_str().unwrap()]);
            repository(&w);
            change(&w, GrantChange::Grant).0.unwrap();
            fs::remove_dir_all(&w).unwrap();
            let (done, said) = change(&spelled(&home, "w"), GrantChange::Revoke);
            done.unwrap();
            let (done, none) = change(&spelled(&home, "never"), GrantChange::Revoke);
            done.unwrap();
            let strip = |text: &str| text.replace(&home.display().to_string(), "HOME");
            (strip(&said), strip(&none))
        };
        let here = std::env::current_dir().unwrap();
        let relative = |home: &Path, name: &str| home.strip_prefix(&here).unwrap().join(name);
        let absolute = case(0, &|home, name| home.join(name));
        assert!(
            absolute.0.contains("Project HOME/a keeps its grant"),
            "{}",
            absolute.0
        );
        assert!(
            absolute
                .1
                .contains("No recorded folder matched. Nothing was revoked."),
            "{}",
            absolute.1
        );
        assert!(
            !absolute.1.contains("already had no access"),
            "{}",
            absolute.1
        );
        type Spelling<'a> = &'a dyn Fn(&Path, &str) -> PathBuf;
        let spellings: [Spelling; 4] = [
            &|home, name| relative(home, name),
            &|home, name| PathBuf::from(format!("{}/", relative(home, name).display())),
            &|home, name| {
                Path::new(".")
                    .join(relative(home, "."))
                    .join(".")
                    .join(name)
            },
            // `..` at the beginning, where the folder of the person is known without links.
            &|home, name| {
                let up = Path::new("..").join(here.file_name().unwrap());
                up.join(relative(home, name))
            },
        ];
        for (n, spelled) in spellings.into_iter().enumerate() {
            let got = case(n + 1, spelled);
            assert_eq!(got, absolute, "spelling {n}");
        }
    }

    /// `..` after a name can lead through a link elsewhere than its words, also to a folder that was moved
    /// or cannot be read, and a revoke would then end another grant. So it is refused in one line, and no
    /// grant ends, whatever the file system holds: `link/../b` with `link` leading to `other/sub`, while
    /// `other/b` is there, after it was moved away, and with `link/../box/b` while `other/box` cannot be
    /// read; and `a/../b` through a real folder. The control: `..` at the beginning revokes.
    #[test]
    fn a_revoke_with_dot_dot_after_a_name_ends_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let _alone = crate::yards::FORK_GUARD
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        fs::create_dir_all(&base).unwrap();
        let tmp = tempfile::tempdir_in(&base).unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let paths = SandyardPaths::with_base(&home);
        let no_creds = Some(Path::new("/nonexistent/systemd-creds"));
        store_app_for_test(&paths, 100, Some(b"planted-key"), no_creds, &[]).unwrap();
        let git = |dir: &Path, args: &[&str]| {
            let out = crate::handover::fixtures::limited_git()
                .arg("-C")
                .arg(dir)
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
        };
        let repository = |dir: &Path| {
            fs::create_dir_all(dir).unwrap();
            git(dir, &["init", "-q", "-b", "main"]);
            let name = ["-c", "user.name=a", "-c", "user.email=a@example.com"];
            git(
                dir,
                &[&name[..], &["commit", "-q", "--allow-empty", "-m", "a"]].concat(),
            );
        };
        let change = |at: &Path, change| {
            let mut out = Vec::new();
            let done = change_app_grant(&paths, 100, at, change, &mut out);
            (done.map(|_| ()), String::from_utf8(out).unwrap())
        };
        let granted = || {
            load_scoped_app_record(&paths, 100)
                .unwrap()
                .unwrap()
                .grants
                .len()
        };
        let (b, other_b, other_box) =
            (home.join("b"), home.join("other/b"), home.join("other/box"));
        fs::create_dir_all(home.join("other/sub")).unwrap();
        std::os::unix::fs::symlink(home.join("other/sub"), home.join("link")).unwrap();
        repository(&b);
        repository(&other_b);
        repository(&other_box.join("b"));
        for granted_at in [&b, &other_b, &other_box.join("b")] {
            change(granted_at, GrantChange::Grant).0.unwrap();
        }
        let refused = |at: PathBuf| {
            let (done, said) = change(&at, GrantChange::Revoke);
            let refusal = done.unwrap_err();
            assert!(said.is_empty(), "{at:?}: {said}");
            assert_eq!(granted(), 3, "{at:?}: nothing ends");
            assert_eq!(
                refusal.message,
                "Nothing was revoked. Use `..` only at the start of a relative path."
            );
        };
        refused(home.join("link/../b"));
        fs::rename(&other_b, home.join("moved")).unwrap();
        refused(home.join("link/../b"));
        fs::rename(home.join("moved"), &other_b).unwrap();
        fs::set_permissions(&other_box, fs::Permissions::from_mode(0o000)).unwrap();
        refused(home.join("link/../box/b"));
        fs::set_permissions(&other_box, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir_all(home.join("x")).unwrap();
        refused(home.join("x/../b"));
        refused(b.join(".."));
        refused(Path::new("/..").join(b.strip_prefix("/").unwrap()));
        let here = std::env::current_dir().unwrap();
        let below = b.strip_prefix(&here).unwrap();
        refused(Path::new(".").join(below).join("..").join("b"));
        // The control: `..` at the beginning.
        let up = Path::new("..").join(here.file_name().unwrap()).join(below);
        let (done, said) = change(&up, GrantChange::Revoke);
        done.unwrap();
        assert!(said.contains("revoked access"), "{said}");
        assert_eq!(granted(), 2, "{said}");
    }

    /// A revoke can remove push settings that an earlier revoke left, also when the project had no grant.
    /// So the answer does not say that nothing changed. The control: the project is named as one without
    /// access.
    #[test]
    fn a_revoke_without_a_grant_does_not_say_that_nothing_changed() {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        fs::create_dir_all(&base).unwrap();
        let tmp = tempfile::tempdir_in(&base).unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let paths = SandyardPaths::with_base(&base);
        let no_creds = Some(Path::new("/nonexistent/systemd-creds"));
        store_app_for_test(&paths, 100, Some(b"planted-key"), no_creds, &[]).unwrap();
        let project = base.join("a");
        fs::create_dir_all(project.join(".git/objects")).unwrap();
        fs::create_dir_all(project.join(".git/refs")).unwrap();
        fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let mut out = Vec::new();
        change_app_grant(&paths, 100, &project, GrantChange::Revoke, &mut out).unwrap();
        let said = String::from_utf8(out).unwrap();
        assert!(said.contains("project a already had no access."), "{said}");
        assert!(!said.contains("nothing changed"), "{said}");
    }

    /// A key of the App that was stored unencrypted, before this computer could encrypt, is used by
    /// no start once another key is stored encrypted. A preview says so as the start does, and both
    /// name `push on` with Enter, which stores the same key encrypted, not a new key file. A key
    /// file that is cut off is refused by the preview too. The control: before the store encrypts,
    /// the preview takes the App.
    #[test]
    fn a_plain_app_key_in_a_store_that_encrypts_is_refused_with_push_on_and_enter() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        fs::create_dir_all(&target).unwrap();
        let dir = tempfile::tempdir_in(&target).unwrap();
        let paths = SandyardPaths::with_base(&dir.path().canonicalize().unwrap());
        let no_creds = Path::new("/nonexistent/systemd-creds");
        store_app_for_test(
            &paths,
            7,
            Some(b"key"),
            Some(no_creds),
            &[(PROJECT, PROJECT)],
        )
        .unwrap();
        let cfg = ProjectPushConfig {
            project_id: PROJECT.into(),
            repository: "o/r".into(),
            repository_id: 1,
            installation_id: 2,
            app_id: 7,
            all_yards: true,
            enabled_yards: BTreeSet::new(),
            disabled_yards: BTreeSet::new(),
        };
        write_config(&paths, &cfg, "test-settings").unwrap();
        let project = project_identity(PROJECT);
        let yard = YardId::new("yard-1").unwrap();
        assert!(
            push_target_for_project(&paths, &project, &yard)
                .unwrap()
                .is_some()
        );

        let creds = dir.path().join("creds");
        fs::write(
            &creds,
            "#!/bin/sh\ncase \" $* \" in\n*\" encrypt \"*) exec base64 -w0 ;;\n\
             *\" decrypt \"*) exec base64 -d ;;\nesac\nexit 2\n",
        )
        .unwrap();
        fs::set_permissions(&creds, fs::Permissions::from_mode(0o700)).unwrap();
        crate::secrets::store_scoped_with_creds_bin(
            &paths,
            SecretScope::ApiKey,
            "model",
            b"made-up-api-key",
            &creds,
        )
        .unwrap();
        let here = format!(
            "`sandyard push on --app-id 7 --project {}`",
            project.worktree_root.display()
        );
        let refused = push_target_for_project(&paths, &project, &yard).unwrap_err();
        let hint = refused.hint.clone().unwrap_or_default();
        assert!(
            hint.contains(&here) && hint.contains("Enter"),
            "{refused:?}"
        );
        assert!(!hint.contains("--key-file"), "{refused:?}");
        let enter = "`sandyard push on --app-id 7`";
        // Where the project and its yards are not known, the hint names no whole command, as
        // one without `--yard` would switch pushing on for yards where it is off.
        let refused = load_app_key(&paths, 7, &creds).unwrap_err();
        let hint = refused.hint.clone().unwrap_or_default();
        assert!(
            hint.contains("`--app-id 7`") && hint.contains("Enter"),
            "{refused:?}"
        );
        assert!(
            !hint.contains("--key-file") && !hint.contains(enter),
            "{refused:?}"
        );
        assert!(hint.contains("`--yard NAME`"), "{refused:?}");

        // An empty key file is there, and `push on` compares the stored key with a new key file, so
        // it needs `--replace-key` as a cut one does.
        let file_empty = crate::secrets::secrets_dir_path(&paths)
            .unwrap()
            .join(format!("github-app.{}", scoped_app_secret_name(7)));
        fs::write(&file_empty, b"").unwrap();
        let hint = push_target_for_project(&paths, &project, &yard)
            .unwrap_err()
            .hint
            .unwrap_or_default();
        assert!(hint.contains("--replace-key"), "{hint}");
        // A key file that is cut off needs the key file again.
        let file = crate::secrets::secrets_dir_path(&paths)
            .unwrap()
            .join(format!("github-app.{}", scoped_app_secret_name(7)));
        fs::write(&file, b"x").unwrap();
        let refused = push_target_for_project(&paths, &project, &yard).unwrap_err();
        let hint = refused.hint.unwrap_or_default();
        assert!(
            hint.contains("--key-file FILE --replace-key --project")
                && hint.contains("every project that uses this App"),
            "{hint}"
        );

        // Pushing on for one yard only: the command names that yard, and says what the option
        // does when it is left out.
        let cfg = ProjectPushConfig {
            all_yards: false,
            enabled_yards: BTreeSet::from(["yard-1".to_owned()]),
            ..cfg
        };
        write_config(&paths, &cfg, "test-settings").unwrap();
        let hint = push_target_for_project(&paths, &project, &yard)
            .unwrap_err()
            .hint
            .unwrap_or_default();
        assert!(hint.contains(" --yard yard-1`"), "{hint}");
        assert!(hint.contains("Without `--yard`"), "{hint}");

        // Pushing on for the project with one yard switched off: the command names the yard too,
        // because without `--yard` the yard that is off would push again.
        let cfg = ProjectPushConfig {
            all_yards: true,
            enabled_yards: BTreeSet::new(),
            disabled_yards: BTreeSet::from(["yard-2".to_owned()]),
            ..cfg
        };
        write_config(&paths, &cfg, "test-settings").unwrap();
        let hint = push_target_for_project(&paths, &project, &yard)
            .unwrap_err()
            .hint
            .unwrap_or_default();
        assert!(hint.contains(" --yard yard-1`"), "{hint}");
        assert!(hint.contains("Without `--yard`"), "{hint}");
        // A preview of a new yard cannot name it, as `push on` takes only a yard that is there.
        let new = YardId::new("yard-9").unwrap();
        let hint = push_target_for_start(&paths, &project, &new, true)
            .unwrap_err()
            .hint
            .unwrap_or_default();
        assert!(hint.contains(" --yard NAME`"), "{hint}");
        assert!(hint.contains(FOR_NAME), "{hint}");
        // Pushing on for the project, with no yard switched off: no `--yard` is needed.
        let cfg = ProjectPushConfig {
            disabled_yards: BTreeSet::new(),
            ..cfg
        };
        write_config(&paths, &cfg, "test-settings").unwrap();
        let hint = push_target_for_project(&paths, &project, &yard)
            .unwrap_err()
            .hint
            .unwrap_or_default();
        assert!(!hint.contains("--yard"), "{hint}");
    }

    /// The sentence for `--yard NAME` where the command cannot name the yard.
    const FOR_NAME: &str = "For NAME, choose an existing yard whose name allows pushing. If \
        pushing is off there, this turns it on. If none qualifies, use another project and yard \
        set up for this App if you have one, changing both `--project` and `--yard`.";

    /// The sentence of both general hints about `--yard`.
    const GENERAL_YARD: &str = "Use `--yard NAME` to enable an existing yard. Other yard \
        settings are preserved only with the same App and repository, a current grant and \
        readable settings. Omitting `--yard` enables every yard in this project.";

    /// Throwaway paths under `target/`, and App 7 with a grant for [`PROJECT`], with `key` or no
    /// key, and pushing on for the project with yard-2 off.
    fn app_with_one_yard_off(key: Option<&[u8]>) -> (tempfile::TempDir, SandyardPaths) {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        fs::create_dir_all(&target).unwrap();
        let dir = tempfile::tempdir_in(&target).unwrap();
        let paths = SandyardPaths::with_base(&dir.path().canonicalize().unwrap());
        let no_creds = Path::new("/nonexistent/systemd-creds");
        store_app_for_test(&paths, 7, key, Some(no_creds), &[(PROJECT, PROJECT)]).unwrap();
        let cfg = ProjectPushConfig {
            project_id: PROJECT.into(),
            repository: "o/r".into(),
            repository_id: 1,
            installation_id: 2,
            app_id: 7,
            all_yards: true,
            enabled_yards: BTreeSet::new(),
            disabled_yards: BTreeSet::from(["yard-2".to_owned()]),
        };
        write_config(&paths, &cfg, "test-settings").unwrap();
        (dir, paths)
    }

    /// A record that cannot be read is put aside by `push on` with a key file, and the new one
    /// grants only that project, so its hint says so, not that other yards keep their settings.
    #[test]
    fn a_damaged_app_record_gets_the_hint_of_a_new_record() {
        let (_dir, paths) = app_with_one_yard_off(Some(b"key"));
        assert!(read_record(&paths, 7).unwrap().is_some());
        let apps = CheckedPushDir::open(&paths, Some("apps")).unwrap().unwrap();
        fs::write(apps.path.join("7.json"), b"{").unwrap();
        let refused = read_record(&paths, 7).unwrap_err();
        assert_eq!(
            refused.hint.as_deref(),
            Some(
                "Outside the yard, run `sandyard push on` with `--app-id 7` and `--key-file FILE` \
                 in the project you want to grant. The new record grants only this project. With \
                 `--yard NAME` only that yard has pushing on. Without it every yard of this \
                 project does."
            ),
            "{refused:?}"
        );
    }

    /// With no key, `push grant` refuses. Its hint asks for no project with a grant, which may be
    /// none, and names `--replace-key` for a key that is there but empty or damaged.
    #[test]
    fn a_missing_app_key_gets_the_general_key_file_hint() {
        let (_dir, paths) = app_with_one_yard_off(None);
        let rec = read_record(&paths, 7).unwrap().unwrap();
        let refused = require_key(&paths, &rec).unwrap_err();
        assert_eq!(
            refused.hint.as_deref(),
            Some(
                format!(
                    "Outside the yard, run `sandyard push on` with `--app-id 7` and `--key-file \
                     FILE` in a project you want to grant. If the stored key is empty or damaged, \
                     add `--replace-key`. This replaces the key for every project using this App. \
                     {GENERAL_YARD}"
                )
                .as_str()
            ),
            "{refused:?}"
        );
    }

    /// A plain key that cannot be used is refused also when Enter tries to store it again, so
    /// that refusal names the key file, not Enter again. The control: the check of the rules
    /// refuses it as a plain key, with Enter.
    #[test]
    fn a_damaged_plain_app_key_is_not_sent_back_to_enter() {
        let (dir, paths) = app_with_one_yard_off(Some(b"key"));
        let creds = dir.path().join("creds");
        fs::write(
            &creds,
            "#!/bin/sh\ncase \" $* \" in\n*\" encrypt \"*) exec base64 -w0 ;;\n\
             *\" decrypt \"*) exec base64 -d ;;\nesac\nexit 2\n",
        )
        .unwrap();
        fs::set_permissions(&creds, fs::Permissions::from_mode(0o700)).unwrap();
        crate::secrets::store_scoped_with_creds_bin(
            &paths,
            SecretScope::ApiKey,
            "model",
            b"made-up-api-key",
            &creds,
        )
        .unwrap();
        let hint = load_app_key(&paths, 7, &creds)
            .unwrap_err()
            .hint
            .unwrap_or_default();
        assert!(hint.contains("press Enter"), "{hint}");
        assert!(hint.ends_with(GENERAL_YARD), "{hint}");
        let refused = load_app_key_to_store_again(&paths, 7, &creds).unwrap_err();
        let hint = refused.hint.unwrap_or_default();
        assert!(!hint.contains("Enter"), "{hint}");
        assert!(
            hint.contains("`--key-file FILE`") && hint.contains("add `--replace-key`"),
            "{hint}"
        );
    }

    /// The repair of a yard whose name cannot start a branch: `push on --yard` refuses that yard.
    fn repair_for_the_yard(name: &str) -> String {
        let (_dir, paths) = app_with_one_yard_off(None);
        let yard = YardId::new(name).unwrap();
        assert!(!super::super::github::fits_branch_name(name));
        push_target_for_project(&paths, &project_identity(PROJECT), &yard)
            .unwrap_err()
            .hint
            .unwrap_or_default()
    }

    #[test]
    fn a_yard_with_two_dots_is_not_named_in_the_repair() {
        let hint = repair_for_the_yard("a..b");
        assert!(!hint.contains("a..b"), "{hint}");
        assert!(hint.contains(" --yard NAME`"), "{hint}");
        assert!(hint.contains(FOR_NAME), "{hint}");
        assert!(hint.contains("Without `--yard`"), "{hint}");
    }

    #[test]
    fn a_yard_ending_in_lock_is_not_named_in_the_repair() {
        let hint = repair_for_the_yard("dev.lock");
        assert!(!hint.contains("dev.lock"), "{hint}");
        assert!(hint.contains(" --yard NAME`"), "{hint}");
        assert!(hint.contains(FOR_NAME), "{hint}");
        assert!(hint.contains("Without `--yard`"), "{hint}");
    }
}
