//! Shared data types exchanged across Sandyard modules.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::error::Error;
use std::ffi::OsString;
use std::fmt;
use std::net::IpAddr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::ValueEnum;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::report::Shown;
use crate::test::record::{self, LastTest};

pub const REFUSAL_EXIT_CODE: i32 = 1;

/// The exit code of a command, or a part of one, that the command line already has but whose code
/// is not there yet ([`RefusalKind::NotBuilt`]). It is not the code of any other refusal, so that
/// nobody can take "not built yet" for a protection that said no.
pub const NOT_BUILT_EXIT_CODE: i32 = 69;

pub const DEFAULT_MAX_PROCESSES: u32 = 256;
pub const DEFAULT_CPU_QUOTA_PERCENT: u32 = 150;
pub const DEFAULT_RUNTIME_LIMIT_SECS: u64 = 12 * 60 * 60;
pub const DEFAULT_TMPFS_SIZE_BYTES: u64 = 128 * 1024 * 1024;
pub const DEFAULT_DISK_RESERVE_BYTES: u64 = 5 * 1024 * 1024 * 1024;
pub const DEFAULT_SHARED_MEMORY_CAP_BYTES: u64 = 12 * 1024 * 1024 * 1024;
/// The yards act together above this share of their limit, before the kernel does.
pub(crate) const LINE_PERCENT: u64 = 90;
/// A yard is guaranteed one part of the shared limit, and never more than this.
pub const GUARANTEED_PARTS: u64 = 10;
pub const MAX_GUARANTEED_MEMORY_BYTES: u64 = 768 * 1024 * 1024;
pub const DEFAULT_LOG_MAX_BYTES: u64 = 16 * 1024 * 1024;
pub const DEFAULT_LOG_NAME_MAX_CHARS: usize = 100;

pub const INSIDE_YARD_HOME: &str = "/home/yard";
pub const INSIDE_COPY_DIR: &str = "/work/shop";
pub const INSIDE_BLOCKED_HINT_FILE: &str = "/run/sandyard/blocked";

pub type SandyardResult<T> = Result<T, Refusal>;

/// `1 file` at one, and the plural otherwise.
pub fn count(n: u64, one: &str, more: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { more })
}

/// A runtime as the start already prints it: `1 s`, `2 s`, `1 min`, `1 h`.
pub fn duration(secs: u64) -> String {
    match secs {
        s if s % 3600 == 0 => format!("{} h", s / 3600),
        s if s % 60 == 0 => format!("{} min", s / 60),
        s => format!("{s} s"),
    }
}

/// A size as the owner set it: whole GiB or MiB stay short, and nothing is rounded down.
pub fn shown_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;
    if bytes >= GIB && bytes.is_multiple_of(GIB) {
        format!("{} GiB", bytes / GIB)
    } else if bytes >= MIB && bytes.is_multiple_of(MIB) {
        format!("{} MiB", bytes / MIB)
    } else if bytes >= KIB && bytes.is_multiple_of(KIB) {
        format!("{} KiB", bytes / KIB)
    } else {
        format!("{bytes} bytes")
    }
}

/// A path as a person types it. It is shown without quotes only when it starts with `/`, every
/// character is an ASCII letter, a digit, or one of `/._-+@%,:=`, and no part of the path begins
/// with `-`. Every other path stays in the Debug form, as before.
pub fn shown_path(path: &std::path::Path) -> String {
    match path.to_str() {
        Some(text) if shown_plain(text) => text.to_owned(),
        _ => format!("{path:?}"),
    }
}

fn shown_plain(text: &str) -> bool {
    text.starts_with('/')
        && text.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '/' | '.' | '_' | '-' | '+' | '@' | '%' | ',' | ':' | '=')
        })
        && text.split('/').all(|part| !part.starts_with('-'))
}

/// Escapes control characters and characters that nobody sees or that move other text.
pub fn escape_control_chars(input: &str, preserve_newlines: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let code = ch as u32;
        if ch == '\n' && preserve_newlines {
            out.push('\n');
        } else if ch == '\t' {
            out.push_str("\\t");
        } else if ch == '\r' {
            out.push_str("\\r");
        } else if ch == '\n' {
            out.push_str("\\n");
        } else if ch == '\x1b' {
            out.push_str("\\x1b");
        } else if code < 0x20 || code == 0x7f || (0x80..=0x9f).contains(&code) {
            out.push_str(&format!("\\x{code:02x}"));
        } else if matches!(
            code,
            0x061c | 0x200b | 0x200e..=0x200f | 0x2028..=0x202e | 0x2060..=0x206f | 0xfeff | 0xe0000..=0xe0fff
        ) {
            out.push_str(&format!("\\u{{{code:04x}}}"));
        } else {
            out.push(ch);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RefusalKind {
    UnsupportedSystem,
    MissingProtection,
    InvalidRules,
    /// The command itself is wrong, for example an option that does not exist.
    InvalidCommand,
    NonoVerificationFailed,
    PixiVerificationFailed,
    UnsafeFolder,
    ProtectedPathOverlap,
    GithubLoginFound,
    OwnAddressesUnavailable,
    AddressRefused,
    NetworkBlocked,
    DoorwayInvalid,
    LimitsNotEnforced,
    SharedLimitExceeded,
    DiskReserveLow,
    NotAGitRepository,
    /// Sandyard cannot work with this kind of Git project, or not in its present state.
    UnsupportedProject,
    /// Git ended with an error, ran too long or wrote too much.
    GitFailed,
    GitConflict,
    UnreviewedCommit,
    BranchMoved,
    UncommittedWork,
    UnlandedCommits,
    YardBusy,
    YardRunning,
    SignInRequired,
    HandoverInvalid,
    /// The owner's terminal, file or pipe did not take everything that had to be shown.
    OutputFailed,
    SetupFailed,
    LogLimitExceeded,
    UpgradeBlocked,
    KeyUnassigned,
    GrantRequired,
    ApprovalRequired,
    SyncFailed,
    SyncBusy,
    GuidanceFailed,
    /// The command or option exists, but its code is not there yet. Nothing was done.
    NotBuilt,
    /// `exec`, `shell`, `attach`, `publish` or `unpublish` found no running yard.
    YardStopped,
    /// A name below `sandyard.internal` that is no route of this run.
    RouteUnknown,
    InternalError,
}

impl RefusalKind {
    pub const fn default_code(self) -> &'static str {
        match self {
            Self::UnsupportedSystem => "unsupported-system",
            Self::MissingProtection => "missing-protection",
            Self::InvalidRules => "invalid-rules",
            Self::InvalidCommand => "invalid-command",
            Self::NonoVerificationFailed => "nono-verification-failed",
            Self::PixiVerificationFailed => "pixi-verification-failed",
            Self::UnsafeFolder => "unsafe-folder",
            Self::ProtectedPathOverlap => "protected-path-overlap",
            Self::GithubLoginFound => "github-login-found",
            Self::OwnAddressesUnavailable => "own-addresses-unavailable",
            Self::AddressRefused => "address-refused",
            Self::NetworkBlocked => "network-blocked",
            Self::DoorwayInvalid => "doorway-invalid",
            Self::LimitsNotEnforced => "limits-not-enforced",
            Self::SharedLimitExceeded => "shared-limit-exceeded",
            Self::DiskReserveLow => "disk-reserve-low",
            Self::NotAGitRepository => "not-a-git-repository",
            Self::UnsupportedProject => "unsupported-project",
            Self::GitFailed => "git-failed",
            Self::GitConflict => "git-conflict",
            Self::UnreviewedCommit => "unreviewed-commit",
            Self::BranchMoved => "branch-moved",
            Self::UncommittedWork => "uncommitted-work",
            Self::UnlandedCommits => "unlanded-commits",
            Self::YardBusy => "yard-busy",
            Self::YardRunning => "yard-running",
            Self::SignInRequired => "sign-in-required",
            Self::HandoverInvalid => "handover-invalid",
            Self::OutputFailed => "output-failed",
            Self::SetupFailed => "setup-failed",
            Self::LogLimitExceeded => "log-limit-exceeded",
            Self::UpgradeBlocked => "upgrade-blocked",
            Self::KeyUnassigned => "key-unassigned",
            Self::GrantRequired => "grant-required",
            Self::ApprovalRequired => "approval-required",
            Self::SyncFailed => "sync-failed",
            Self::SyncBusy => "sync-busy",
            Self::GuidanceFailed => "guidance-failed",
            Self::NotBuilt => "not-built",
            Self::YardStopped => "yard-stopped",
            Self::RouteUnknown => "route-unknown",
            Self::InternalError => "internal-error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refusal {
    pub kind: RefusalKind,
    pub code: String,
    pub message: String,
    pub hint: Option<String>,
}

impl Refusal {
    pub fn new(kind: RefusalKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            code: kind.default_code().to_owned(),
            message: message.into(),
            hint: None,
        }
    }

    pub fn with_code(
        kind: RefusalKind,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            code: code.into(),
            message: message.into(),
            hint: None,
        }
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// For what the command line has and the program does not have yet. `what` names it, for
    /// example "`sandyard ls`". It does nothing, and it never looks as if it had worked.
    pub fn not_built(what: &str) -> Self {
        Self::new(
            RefusalKind::NotBuilt,
            format!("{what} is not built yet. Nothing was done."),
        )
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "sandyard: refused: {}",
            escape_control_chars(&self.code, false)
        )?;
        if !self.message.is_empty() {
            write!(f, "\n{}", escape_control_chars(&self.message, true))?;
        }
        if let Some(hint) = &self.hint {
            write!(f, "\n{}", escape_control_chars(hint, true))?;
        }
        Ok(())
    }
}

impl Error for Refusal {}

// ---------------------------------------------------------------------------
// Timestamps (strict UTC RFC-3339: YYYY-MM-DDTHH:MM:SS.mmmZ, 1970..=9999)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp {
    unix_ms: u64,
}

impl Timestamp {
    pub fn now() -> Self {
        let unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        Self { unix_ms }
    }

    pub const fn from_unix_ms(unix_ms: u64) -> Self {
        Self { unix_ms }
    }

    pub const fn unix_ms(self) -> u64 {
        self.unix_ms
    }

    pub fn to_rfc3339(self) -> String {
        let total_secs = self.unix_ms / 1_000;
        let millis = self.unix_ms % 1_000;
        let days = (total_secs / 86_400) as i64;
        let secs_of_day = total_secs % 86_400;
        let (year, month, day) = civil_from_days(days);
        format!(
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}Z",
            secs_of_day / 3_600,
            (secs_of_day % 3_600) / 60,
            secs_of_day % 60
        )
    }

    pub fn parse_rfc3339(input: &str) -> Result<Self, String> {
        let b = input.as_bytes();
        if b.len() != 24
            || b[4] != b'-'
            || b[7] != b'-'
            || b[10] != b'T'
            || b[13] != b':'
            || b[16] != b':'
            || b[19] != b'.'
            || b[23] != b'Z'
        {
            return Err(format!(
                "timestamp must match YYYY-MM-DDTHH:MM:SS.mmmZ: {}",
                escape_control_chars(input, false)
            ));
        }
        let year = parse_digits::<u32>(&input[0..4])?;
        let month = parse_digits::<u32>(&input[5..7])?;
        let day = parse_digits::<u32>(&input[8..10])?;
        let hour = parse_digits::<u64>(&input[11..13])?;
        let minute = parse_digits::<u64>(&input[14..16])?;
        let second = parse_digits::<u64>(&input[17..19])?;
        let millis = parse_digits::<u64>(&input[20..23])?;

        if !(1970..=9999).contains(&year)
            || !(1..=12).contains(&month)
            || day == 0
            || day > days_in_month(year, month)
            || hour >= 24
            || minute >= 60
            || second >= 60
        {
            return Err(format!(
                "invalid date or time in timestamp: {}",
                escape_control_chars(input, false)
            ));
        }
        let days = days_from_civil(i64::from(year), month, day) as u64;
        let unix_ms = (days * 86_400 + hour * 3_600 + minute * 60 + second) * 1_000 + millis;
        Ok(Self { unix_ms })
    }
}

fn parse_digits<T: std::str::FromStr>(s: &str) -> Result<T, String> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("expected ASCII digits".to_owned());
    }
    s.parse::<T>().map_err(|_| "digit parse error".to_owned())
}

const fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + i64::from(m <= 2), m as u32, d as u32)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_rfc3339())
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_rfc3339())
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse_rfc3339(&raw).map_err(serde::de::Error::custom)
    }
}

// ---------------------------------------------------------------------------
// Validated Identifiers and Paths
// ---------------------------------------------------------------------------

fn validate_single_component_id(label: &str, raw: &str) -> SandyardResult<()> {
    let valid = !raw.is_empty()
        && raw.len() <= 128
        && !raw.starts_with('.')
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.');
    if !valid {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "The name of a {label} has only letters, digits, `.`, `_` and `-`, and does not begin \
                 with a dot: {}",
                escape_control_chars(raw, false)
            ),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct RunId(String);

impl RunId {
    pub fn new(raw: impl Into<String>) -> SandyardResult<Self> {
        let s = raw.into();
        validate_single_component_id("run", &s)?;
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RunId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for RunId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(|e| serde::de::Error::custom(e.message))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct YardId(String);

impl YardId {
    pub fn new(raw: impl Into<String>) -> SandyardResult<Self> {
        let s = raw.into();
        validate_single_component_id("yard", &s)?;
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for YardId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for YardId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(|e| serde::de::Error::custom(e.message))
    }
}

/// A validated SHA-256 worktree digest (64 lowercase hexadecimal digits), matching
/// `ProjectIdentity::worktree_id`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct WorktreeId(String);

impl WorktreeId {
    pub fn new(raw: impl Into<String>) -> SandyardResult<Self> {
        let s = raw.into();
        if s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            Ok(Self(s))
        } else {
            Err(Refusal::new(
                RefusalKind::InvalidRules,
                "Invalid worktree identifier: expected 64 lowercase hexadecimal digits.",
            ))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for WorktreeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for WorktreeId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(|e| serde::de::Error::custom(e.message))
    }
}

fn deserialize_some_worktree_id<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<WorktreeId>, D::Error> {
    WorktreeId::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PresetKind {
    Claude,
    Codex,
    Grok,
    Omp,
}

impl PresetKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Grok => "grok",
            Self::Omp => "omp",
        }
    }
}

impl fmt::Display for PresetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandyardPaths {
    pub config_file: PathBuf,
    pub yards_dir: PathBuf,
    pub reviews_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub runtime_dir: PathBuf,
}

impl SandyardPaths {
    pub fn from_env() -> SandyardResult<Self> {
        // The way to the owner's folder may lead over a link; below it Sandyard follows none.
        // Where the way cannot be trusted, the name stays, and its first use refuses. The data
        // and the settings are resolved where they are opened.
        Self::of_env(|dir| crate::folders::real_place(&dir).unwrap_or(dir))
    }

    /// The same folders by the names that the owner gave them, with every link still in them.
    pub(crate) fn as_written() -> SandyardResult<Self> {
        Self::of_env(|dir| dir)
    }

    fn of_env(real: impl Fn(PathBuf) -> PathBuf) -> SandyardResult<Self> {
        let home = std::env::var_os("HOME").map(PathBuf::from).ok_or_else(|| {
            Refusal::new(
                RefusalKind::InternalError,
                "HOME is not set. Log in as your own user in a normal session, so that HOME is your home folder, then run the command again.",
            )
        })?;
        let set = Self::set_by_owner;
        let env_or = |var: &str, fallback: PathBuf| set(var).unwrap_or(fallback);
        let state_base = real(env_or("XDG_STATE_HOME", home.join(".local/state")));
        Ok(Self {
            config_file: env_or("XDG_CONFIG_HOME", home.join(".config"))
                .join("sandyard/config.toml"),
            yards_dir: env_or("XDG_DATA_HOME", home.join(".local/share")).join("sandyard/yards"),
            reviews_dir: env_or("XDG_DATA_HOME", home.join(".local/share"))
                .join("sandyard/reviews"),
            logs_dir: state_base.join("sandyard/logs"),
            runtime_dir: set("XDG_RUNTIME_DIR")
                .map_or_else(|| state_base.join("run"), &real)
                .join("sandyard"),
        })
    }

    /// The folder that this variable names, if it counts.
    pub(crate) fn set_by_owner(var: &str) -> Option<PathBuf> {
        // A relative path would name another folder in each project. The XDG rules ignore it.
        std::env::var_os(var)
            .map(PathBuf::from)
            .filter(|dir| dir.is_absolute())
    }

    pub fn with_base(base: &Path) -> Self {
        Self {
            config_file: base.join("config/sandyard/config.toml"),
            yards_dir: base.join("share/sandyard/yards"),
            reviews_dir: base.join("share/sandyard/reviews"),
            logs_dir: base.join("state/sandyard/logs"),
            runtime_dir: base.join("runtime/sandyard"),
        }
    }

    pub fn yard_dir(&self, yard: &YardId) -> PathBuf {
        self.yards_dir.join(yard.as_str())
    }

    pub fn review_repo_dir(&self, yard: &YardId) -> PathBuf {
        self.reviews_dir.join(yard.as_str())
    }

    /// The folders of the tests lie here, one for each run. No list of yards has them.
    pub fn tests_dir(&self) -> PathBuf {
        self.yards_dir.with_file_name("tests")
    }

    /// The folder of one test, with its lock, its duplicate and its home, see [`crate::test`].
    pub fn test_dir(&self, run_id: &RunId) -> PathBuf {
        self.tests_dir().join(run_id.as_str())
    }

    pub fn run_log_path(&self, run_id: &RunId) -> PathBuf {
        self.logs_dir.join(format!("{}.jsonl", run_id.as_str()))
    }

    pub fn run_socket_path(&self, run_id: &RunId) -> PathBuf {
        self.runtime_dir.join(format!("{}.sock", run_id.as_str()))
    }

    /// Deterministic runtime spec path read by both `internal-supervisor` and `internal-cleanup`.
    pub fn run_spec_path(&self, run_id: &RunId) -> PathBuf {
        self.runtime_dir
            .join(format!("{}.spec.json", run_id.as_str()))
    }

    /// This empty file says that the program that waited for the run is dead. The supervisor makes it.
    pub(crate) fn run_alone_path(&self, run_id: &RunId) -> PathBuf {
        self.runtime_dir.join(format!("{}.alone", run_id.as_str()))
    }

    /// Small runtime file holding the slice and yard `oom` counters seen during this run.
    pub fn run_look_path(&self, run_id: &RunId) -> PathBuf {
        self.runtime_dir.join(format!("{}.look", run_id.as_str()))
    }
}

// ---------------------------------------------------------------------------
// Rules and Limits
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AllowedServer {
    pub host: String,
    pub port: u16,
}

impl fmt::Display for AllowedServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YardLimits {
    pub memory_bytes: u64,
    /// What this yard gets whatever the others use, see [`Self::guaranteed`]. A start sets it.
    /// Nothing here, as in every log before 0.5, means all of `memory_bytes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guaranteed_memory_bytes: Option<u64>,
    pub max_processes: u32,
    pub cpu_quota_percent: u32,
    pub runtime_limit_secs: u64,
    pub tmpfs_size_bytes: u64,
}

pub(crate) fn shared_memory(host: u64) -> u64 {
    (host / 2).min(DEFAULT_SHARED_MEMORY_CAP_BYTES)
}

/// Above this much of the shared limit, the watch over the memory ends a yard.
pub(crate) fn line_of(shared: u64) -> u64 {
    (u128::from(shared) * u128::from(LINE_PERCENT) / 100) as u64
}

/// What one yard can use of the shared limit without a guarantee: whole MiB, just below the line of the
/// watch. With a higher limit, a yard would end at that line also when it runs alone, and its end would
/// speak of other yards. Of less than about 285 MiB this is still the least that a yard may have.
pub(crate) fn most_of_one_yard(shared: u64) -> u64 {
    const MIB: u64 = 1024 * 1024;
    let below = (line_of(shared) / MIB).saturating_sub(1) * MIB;
    below.max(crate::rules::MIN_MEMORY_BYTES).min(shared)
}

/// Linux often reports only 15 to 15.6 GiB on a computer sold with 16 GB.
pub(crate) fn usual_memory_bytes(host: u64, shared: Option<u64>) -> u64 {
    let yard = if host >= 15 << 30 { 6 << 30 } else { 3 << 30 };
    yard.min(most_of_one_yard(
        shared.unwrap_or_else(|| shared_memory(host)),
    ))
}

impl Default for YardLimits {
    fn default() -> Self {
        Self {
            // A start also reads the shared limits and refuses if it cannot read MemTotal.
            memory_bytes: crate::budget::host_memory()
                .map_or(3 << 30, |host| usual_memory_bytes(host, None)),
            guaranteed_memory_bytes: None,
            max_processes: DEFAULT_MAX_PROCESSES,
            cpu_quota_percent: DEFAULT_CPU_QUOTA_PERCENT,
            runtime_limit_secs: DEFAULT_RUNTIME_LIMIT_SECS,
            tmpfs_size_bytes: DEFAULT_TMPFS_SIZE_BYTES,
        }
    }
}

/// Shared memory and CPU limits for `sandyard.slice`, derived from host capacity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedLimits {
    pub slice_name: String,
    pub max_memory_bytes: u64,
    /// `None` when the yards together get no limit, because this Linux could stand still with one.
    pub cpu_quota_percent: Option<u32>,
}

impl YardLimits {
    /// The memory that this yard takes of the shared limit when it starts.
    pub fn guaranteed(&self) -> u64 {
        self.guaranteed_memory_bytes
            .unwrap_or(self.memory_bytes)
            .min(self.memory_bytes)
    }

    /// The guaranteed part in MiB, when it is not all of the memory. The part of an uneven shared
    /// limit has bytes that say nothing to anybody.
    pub fn guaranteed_part_mib(&self) -> Option<u64> {
        let part = self.guaranteed();
        (part < self.memory_bytes).then_some(part >> 20)
    }
}

impl SharedLimits {
    /// A yard cannot use more of the processors than all yards together.
    pub fn cpu_for(&self, yard_percent: u32) -> u32 {
        self.cpu_quota_percent
            .map_or(yard_percent, |shared| shared.min(yard_percent))
    }

    /// What a yard with this memory limit is guaranteed. All parts together fit into the limit.
    pub fn part_of(&self, memory_bytes: u64) -> u64 {
        (self.max_memory_bytes / GUARANTEED_PARTS)
            .min(MAX_GUARANTEED_MEMORY_BYTES)
            .min(memory_bytes)
    }

    pub fn from_host_capacity(
        host_memory_bytes: u64,
        host_cpus: u32,
        memory_override: Option<u64>,
        cpu_quota_override: Option<u32>,
    ) -> SandyardResult<Self> {
        if host_memory_bytes < 2 || host_cpus == 0 {
            return Err(Refusal::new(
                RefusalKind::LimitsNotEnforced,
                "Host memory or CPU capacity could not be determined.",
            ));
        }
        let max_memory_bytes = match memory_override {
            Some(0) => {
                return Err(Refusal::new(
                    RefusalKind::InvalidRules,
                    "Shared memory limit override must be greater than zero.",
                ));
            }
            Some(v) => v,
            None => shared_memory(host_memory_bytes),
        };
        let cpu_quota_percent = match cpu_quota_override {
            Some(0) => {
                return Err(Refusal::new(
                    RefusalKind::InvalidRules,
                    "Shared CPU quota override must be greater than zero.",
                ));
            }
            Some(v) => v,
            None => (host_cpus.saturating_mul(100) / 2).max(50),
        };
        Ok(Self {
            slice_name: "sandyard.slice".to_owned(),
            max_memory_bytes,
            cpu_quota_percent: Some(cpu_quota_percent),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rules {
    pub allowed_servers: Vec<AllowedServer>,
    pub own_addresses: Vec<IpAddr>,
    pub tool_dirs: Vec<PathBuf>,
    pub limits: YardLimits,
    pub disk_reserve_bytes: u64,
    pub shared_memory_limit_bytes: Option<u64>,
    pub shared_cpu_quota_percent: Option<u32>,
}

impl Default for Rules {
    fn default() -> Self {
        Self {
            allowed_servers: Vec::new(),
            own_addresses: Vec::new(),
            tool_dirs: Vec::new(),
            limits: YardLimits::default(),
            disk_reserve_bytes: DEFAULT_DISK_RESERVE_BYTES,
            shared_memory_limit_bytes: None,
            shared_cpu_quota_percent: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveRules {
    pub rules: Rules,
    pub preset: Option<PresetKind>,
    pub checksum_sha256: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunOverrides {
    pub memory_bytes: Option<u64>,
    pub max_processes: Option<u32>,
    pub cpu_quota_percent: Option<u32>,
    pub runtime_limit_secs: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RunMode {
    Interactive,
    Unattended,
    /// A program waits for the end, see [`crate::task`]. When it says stop, the yard ends. When it is
    /// gone without a word, the run goes on, as an unattended one does.
    WaitedFor,
    /// The agent's last commit is tested in a folder of its own, see [`crate::test`]. Always closed: no
    /// server, sign-in or port, and nobody can open one or join in. It ends with its launcher.
    Test,
}

impl RunMode {
    /// Whether the run goes on when its launcher is gone.
    pub fn goes_on_alone(self) -> bool {
        match self {
            Self::Interactive | Self::Test => false,
            Self::Unattended | Self::WaitedFor => true,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, clap::Args)]
#[serde(default)]
pub struct RunOptions {
    /// Start this one run without the key NAME, as if it were not stored. Can be given again.
    #[arg(long, value_name = "NAME")]
    pub skip_key: Vec<String>,
    /// Keep nono's own check of every name, also when the project's settings ask for live.
    #[arg(long, conflicts_with = "live")]
    pub no_live: bool,
    /// Open a port of the yard on this computer's loopback address at the start. Can be given again.
    #[arg(short = 'p', long, value_name = "[HOST_PORT:]PORT")]
    pub publish: Vec<PublishSpec>,
    /// Open no ports at the start, also none that the project's settings ask for.
    #[arg(long, conflicts_with = "publish")]
    pub no_publish: bool,
    /// Take a new yard, and delete it when the command ends by itself and leaves no work. Not with `--yard` or `--resolve`. Detaching keeps the yard.
    #[arg(long, conflicts_with_all = ["yard", "resolve"])]
    pub rm: bool,
    /// Guarantee this yard all the memory that it may use. Fewer yards fit beside it.
    #[arg(long)]
    pub guarantee_memory: bool,
    /// Reach this named model server (from `sandyard model ls`) for this one run only.
    #[arg(long, value_name = "NAME")]
    pub model_server: Option<String>,
    /// Choose one model ID from `--model-server`. Needed for an agent when the server names more than one.
    #[arg(long, value_name = "ID", requires = "model_server")]
    pub model: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantChange {
    Grant,
    Revoke,
}

/// Only the legacy reader may accept a missing scope. An empty list means all grants were revoked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredKey {
    #[serde(flatten)]
    pub binding: KeyBinding,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projects: Option<Vec<GrantedProject>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectSettings {
    pub preset: Option<PresetKind>,
    pub allowed_servers: Vec<AllowedServer>,
    pub env: Vec<(String, String)>,
    pub limits: RunOverrides,
    pub tmpfs_size_bytes: Option<u64>,
    pub live: Option<bool>,
    pub publish: Vec<PublishSpec>,
}

/// What the approved settings of a project add to the rules of one start.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectRules {
    /// They join the list of the global rules or of the yard.
    pub servers: Vec<AllowedServer>,
    /// Over the global rules, and below the rules of the yard and the options of the start.
    pub limits: RunOverrides,
    pub tmpfs_size_bytes: Option<u64>,
}

/// What the launcher has planned for the routes of a run: its start message, the command line of a
/// preset and the list of variables come from this. The supervisor plans once more and refuses a
/// start whose own plan differs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToldRoutes {
    pub keys: Vec<ToldKey>,
    /// The names of all variables of the routes, in their order.
    pub variables: Vec<String>,
    pub push: Option<ToldPush>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<ToldModel>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToldModel {
    pub server: String,
    /// The server program, as the owner named it.
    pub program: crate::model::ModelProgram,
    pub address: String,
    pub certificate_sha256: String,
    pub models: Vec<String>,
    /// Preset cloud and sign-in servers that stay closed whenever this run uses a model server.
    #[serde(default)]
    pub closed_servers: Vec<AllowedServer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToldKey {
    pub key: String,
    pub host: String,
    pub port: u16,
    /// The command line of a preset can depend on it.
    pub header: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToldPush {
    pub repository: String,
    pub app_id: u64,
    pub generation: Option<u64>,
}

/// Captured inputs for recalculating access without reopening the worktree.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StartAccess {
    pub settings_digest: Option<String>,
    pub project_servers: Vec<AllowedServer>,
    pub skip_keys: Vec<String>,
    /// Empty when nobody has said anything, and then a run with a route does not start.
    pub routes: ToldRoutes,
    pub publish: Vec<PublishSpec>,
    pub rm: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Review {
    pub copy: YardId,
    pub base: String,
    pub tip: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryStatus {
    Failed,
    Unknown,
    Reported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentStatus {
    Exited(i32),
    Signaled(i32),
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunRequest {
    #[serde(default)]
    pub options: RunOptions,
    pub project_dir: PathBuf,
    pub preset: Option<PresetKind>,
    pub command: Vec<String>,
    pub yard: Option<YardId>,
    pub unattended_flag: bool,
    pub overrides: RunOverrides,
    /// See [`SupervisorStartSpec::resolve`].
    pub resolve: bool,
    pub resolve_command: String,
    /// `--live`: only the filter decides about names, so that `allow` works while the yard runs.
    pub live: bool,
    /// `--read-only`: folders that the yard shows and cannot change, as the owner typed them.
    pub read_only: Vec<PathBuf>,
    /// `-e`: variables as typed, `NAME=VALUE`. Nothing has checked them yet.
    pub env: Vec<String>,
    /// `--detach-keys`: the keys that leave the terminal of an interactive run, as typed.
    pub detach_keys: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LingerStatus {
    Enabled,
    Disabled,
}

// ---------------------------------------------------------------------------
// Verified Handles and Mount Plans
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct CheckedDir {
    fd: OwnedFd,
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl CheckedDir {
    #[allow(dead_code)]
    pub(crate) fn from_verified(fd: OwnedFd, path: PathBuf, dev: u64, ino: u64) -> Self {
        Self { fd, path, dev, ino }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn fd_path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.fd.as_raw_fd()))
    }

    pub fn raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    pub fn dev(&self) -> u64 {
        self.dev
    }

    pub fn ino(&self) -> u64 {
        self.ino
    }

    pub fn into_fd(self) -> OwnedFd {
        self.fd
    }
}

impl AsFd for CheckedDir {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

#[derive(Debug)]
pub struct CheckedFile {
    fd: OwnedFd,
    path: PathBuf,
    dev: u64,
    ino: u64,
    nlink: u64,
    size: u64,
}

impl CheckedFile {
    #[allow(dead_code)]
    pub(crate) fn from_verified(
        fd: OwnedFd,
        path: PathBuf,
        dev: u64,
        ino: u64,
        nlink: u64,
        size: u64,
    ) -> Self {
        Self {
            fd,
            path,
            dev,
            ino,
            nlink,
            size,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn fd_path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.fd.as_raw_fd()))
    }

    pub fn raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    pub fn dev(&self) -> u64 {
        self.dev
    }

    pub fn ino(&self) -> u64 {
        self.ino
    }

    pub fn nlink(&self) -> u64 {
        self.nlink
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn into_fd(self) -> OwnedFd {
        self.fd
    }
}

impl AsFd for CheckedFile {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

#[derive(Debug)]
pub enum CheckedHandle {
    Dir(CheckedDir),
    File(CheckedFile),
}

impl CheckedHandle {
    pub fn fd_path(&self) -> PathBuf {
        match self {
            Self::Dir(d) => d.fd_path(),
            Self::File(f) => f.fd_path(),
        }
    }

    pub fn raw_fd(&self) -> RawFd {
        match self {
            Self::Dir(d) => d.raw_fd(),
            Self::File(f) => f.raw_fd(),
        }
    }

    pub fn dev(&self) -> u64 {
        match self {
            Self::Dir(d) => d.dev(),
            Self::File(f) => f.dev(),
        }
    }

    pub fn ino(&self) -> u64 {
        match self {
            Self::Dir(d) => d.ino(),
            Self::File(f) => f.ino(),
        }
    }
}

impl AsFd for CheckedHandle {
    fn as_fd(&self) -> BorrowedFd<'_> {
        match self {
            Self::Dir(d) => d.as_fd(),
            Self::File(f) => f.as_fd(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountAccess {
    ReadWrite,
    ReadOnly,
}

#[derive(Debug)]
pub struct VerifiedMount {
    pub source: CheckedHandle,
    pub target: PathBuf,
    pub access: MountAccess,
}

/// One step of a [`MountPlan`]. Bubblewrap does them in order, and a later mount lies on top
/// of an earlier one.
#[derive(Debug)]
pub enum MountStep {
    /// Options that need no open file, such as `--size N --tmpfs /tmp`.
    Args(Vec<OsString>),
    /// A checked folder or file of the computer.
    Bind(VerifiedMount),
    /// A small read-only file with the text that can be read from `content`.
    File { content: OwnedFd, target: PathBuf },
}

/// Owns every verified open descriptor until bubblewrap has started and derives the
/// `--bind-fd` / `--ro-bind-fd` arguments directly from those handles so they can never disagree.
///
/// Bubblewrap gets the number of a handle and never a path like `/proc/self/fd/N`. With a path it
/// would not know the handle and would leave it open in the yard, where it leads out of the yard
/// and past every read-only mount.
///
/// Bubblewrap must be started with an empty environment. The command can read that environment in
/// `/proc/1/environ`, whatever the plan says about its own.
#[derive(Debug)]
pub struct MountPlan {
    mounts: Vec<VerifiedMount>,
    files: Vec<OwnedFd>,
    bwrap_args: Vec<OsString>,
}

impl MountPlan {
    pub fn new(steps: Vec<MountStep>, inner_command: Vec<OsString>) -> Self {
        let (mut mounts, mut files, mut bwrap_args) = (Vec::new(), Vec::new(), Vec::new());
        for step in steps {
            let (flag, fd, target) = match step {
                MountStep::Args(args) => {
                    bwrap_args.extend(args);
                    continue;
                }
                MountStep::Bind(mount) => {
                    let flag = match mount.access {
                        MountAccess::ReadWrite => "--bind-fd",
                        MountAccess::ReadOnly => "--ro-bind-fd",
                    };
                    let place = (flag, mount.source.raw_fd(), mount.target.clone());
                    mounts.push(mount);
                    place
                }
                MountStep::File { content, target } => {
                    let fd = content.as_raw_fd();
                    files.push(content);
                    ("--ro-bind-data", fd, target)
                }
            };
            bwrap_args.extend([flag.into(), fd.to_string().into(), target.into()]);
        }
        if !inner_command.is_empty() {
            bwrap_args.push(OsString::from("--"));
            bwrap_args.extend(inner_command);
        }
        Self {
            mounts,
            files,
            bwrap_args,
        }
    }

    pub fn mounts(&self) -> &[VerifiedMount] {
        &self.mounts
    }

    pub fn bwrap_args(&self) -> &[OsString] {
        &self.bwrap_args
    }

    pub fn inherited_fds(&self) -> Vec<RawFd> {
        let mounts = self.mounts.iter().map(|m| m.source.raw_fd());
        mounts
            .chain(self.files.iter().map(AsRawFd::as_raw_fd))
            .collect()
    }
}

/// Verified host handles passed into `wall::build_mount_plan`.
#[derive(Debug)]
pub struct WallInputs {
    /// Sandyard's empty root folder, from `wall::open_root_dir`.
    pub root: CheckedDir,
    pub yard_home: CheckedDir,
    pub copy_dir: CheckedDir,
    pub ca_bundle: CheckedFile,
    /// Read-only files for nono and the starter. They must lie below `/run`.
    pub run_files: Vec<VerifiedMount>,
    pub tool_dirs: Vec<CheckedDir>,
    /// Everything that `wall::prepare_placeholders` returned.
    pub protected_mounts: Vec<VerifiedMount>,
    /// The list that `wall::prepare_placeholders` got. Only files that it resets or cleans before
    /// each start may lack a read-only mount, because the agent must be able to write them.
    pub protected: Vec<ProtectedPath>,
    /// Sandyard's own folders, only to refuse a tool folder that touches them.
    pub paths: SandyardPaths,
    pub tmpfs_size_bytes: u64,
    /// The variables of the yard. They stand in the command line of bubblewrap, which other
    /// programs on the computer can read, so a secret must never be in here.
    pub env: Vec<(String, String)>,
    pub inner_command: Vec<OsString>,
}

/// What an offline yard can write. The wall helper has a fixed plan for each of these, and accepts
/// nothing else under its name.
#[derive(Debug)]
pub enum OfflinePlan {
    /// Reads `work_dir`, and can write nowhere.
    Read,
    /// Copies this folder, which it can only read, into `work_dir`. It runs no other command.
    Duplicate(CheckedDir),
    /// Can write to `work_dir`, and sees no other folder of the owner. The file is its input.
    Merge(std::fs::File),
}

/// Verified host handles passed into `offline::run_in_offline_yard` (no raw paths).
#[derive(Debug)]
pub struct OfflineYardSpec {
    pub plan: OfflinePlan,
    /// The place of work, `/work/shop` in the yard.
    pub work_dir: CheckedDir,
    /// [`OfflinePlan::Duplicate`] ignores this.
    pub command: Vec<OsString>,
    pub limits: YardLimits,
    /// The yard is ended after this time.
    pub time_limit: std::time::Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProtectedRoot {
    Copy,
    YardHome,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProtectedEntryKind {
    File,
    Directory,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProtectedPath {
    pub root: ProtectedRoot,
    pub relative_path: PathBuf,
    pub kind: ProtectedEntryKind,
}

// ---------------------------------------------------------------------------
// Project, Yard, Copy, and Supervisor Protocol Types
// ---------------------------------------------------------------------------

/// Current filesystem state of a [`GrantedProject`]'s recorded folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantedProjectStatus {
    /// The recorded folder still holds the same repository (`grant_id` matches).
    Present,
    /// The recorded folder (or its `.git` entry) is no longer present.
    Gone,
    /// Another repository or non-matching entry now occupies the recorded folder.
    AnotherProject,
}

/// A project recorded in a host grant (for example an API key, GitHub App, or project approval).
/// `id` stores [`ProjectIdentity::grant_id`]; `folder` stores the project path as the owner writes
/// it, used only for display and for revoking by path when the project is gone or moved.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantedProject {
    pub id: String,
    pub folder: PathBuf,
    /// The linked worktrees from which the owner granted, each once and at most
    /// `yards::MAX_GRANT_WORKTREES`. Like `folder`, they only find the grant when it is taken back
    /// or listed, also when a worktree is gone; whether a project may use it says `id` alone.
    /// Not written when empty, so a grant without one has the form of Sandyard 0.4.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub worktrees: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectIdentity {
    pub project_id: String,
    /// Grant identifier incorporating `.git` creation time (`STATX_BTIME`) when the filesystem
    /// provides one. Empty in legacy serialized start records; an empty value never matches any
    /// grant.
    #[serde(default)]
    pub grant_id: String,
    pub project_name: String,
    pub git_common_dir: PathBuf,
    pub worktree_root: PathBuf,
    pub worktree_id: String,
    pub invoked_in_subdir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YardLayout {
    pub yard_id: YardId,
    pub yard_dir: PathBuf,
    pub staging_dir: Option<PathBuf>,
    pub yard_home: PathBuf,
    pub yard_rules_file: PathBuf,
    pub copy_dir: PathBuf,
    pub copy_meta_file: PathBuf,
    pub review_repo_dir: PathBuf,
    pub is_first_start: bool,
}

/// The folders of the owner's project when a run began. Every later step compares them with what
/// Git uses then, because a setting can lead Git into another project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedPlace {
    pub worktree: PathBuf,
    /// `.git`, or the folder of a linked worktree inside it.
    pub git_dir: PathBuf,
    /// What all worktrees share: objects, branches and settings.
    pub common_dir: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopyMetadata {
    /// Oldest first. An offer carries no proof of integration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub offers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review: Option<Review>,
    pub branch: String,
    pub base_commit: String,
    pub place: RecordedPlace,
    pub reviewed_commit: Option<String>,
    pub reviewed_base: Option<String>,
    pub reviewed_branch: Option<String>,
    /// In how many other places of the copy `diff` has seen commits that stay behind: branches,
    /// tags, worktrees without a branch, and stashes.
    #[serde(default)]
    pub places_left_behind: usize,
    /// Git began to land this commit. It stays until the landing is noted, or until it is sure
    /// that nothing was written, also across a new review.
    #[serde(default)]
    pub landing_started: Option<String>,
    /// Nobody knows whether the disk of the project has this commit, which was landing or has landed. It is
    /// written before `land` waits for that disk, and goes only together with the note of the landing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landing_unsure: Option<String>,
    /// Without it, nothing has landed from this copy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landed: Option<Landed>,
    /// Where the owner's branch was at earlier starts, as far as the base does not have it: earlier
    /// bases, and what the copy has got as a branch `yours/BRANCH`. That is no work of the agent.
    /// When the owner has taken such commits back, a landing of the agent's work can bring them back.
    #[serde(default)]
    pub given: Vec<String>,
    /// The commits that Sandyard itself has put on the agent's branch, for the protected files. Only
    /// they are no work of the agent. The commits before them are.
    #[serde(default)]
    pub taken_over: Vec<String>,
    /// [`Self::given`] at the last landing. `diff` has warned of these commits in general, and goes
    /// on to name what it finds of them.
    #[serde(default)]
    pub told: Vec<String>,
    /// What the last finished `diff` of this copy has shown, only for `ls`. `land` does not look at it, so
    /// it also stays when the review counts no more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_review: Option<FinishedReview>,
    /// Lines that are ready to show: escaped, a whole folder as one line, and not too many.
    pub uncommitted_excluded: Vec<String>,
    /// The same for committed files with the typical name of a secret.
    pub secret_warnings: Vec<String>,
    /// In the file, an older Sandyard finds a sentence here, see [`USED_BY_NEWER`].
    #[serde(flatten, with = "submodules")]
    pub has_submodules: bool,
    pub has_git_lfs: bool,
    /// The owner's settings have no name or no address for commits.
    pub neutral_author: bool,
    /// The run that last began with this copy, written before its command starts. A note of 0.5
    /// does not have it, and 0.5 passes over it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run: Option<RunId>,
    /// Only for `sandyard result`. No command decides anything by it, so a damaged one stops none: it is
    /// [`LastLanding::NotKnown`]. Without it, no landing is recorded, for example after an older Sandyard has
    /// written this note. That does not say that nothing has landed.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "LastLanding::tolerant"
    )]
    pub last_landing: Option<LastLanding>,
}

/// The last landing of a copy by `land`, in its note and in `sandyard result --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "facts", rename_all = "kebab-case")]
pub enum LastLanding {
    Recorded(Box<LandingFacts>),
    /// `land` was interrupted after Git had begun to change the branch, or it began with a mark that an earlier
    /// one had left, or the record is damaged. When `land` is interrupted before Git begins, nothing has landed
    /// and the record of the landing before stays. The empty value is the `null` in `facts`.
    NotKnown(()),
}

/// What `land` knew when it landed. It does not change when the owner takes the commits back. The agent has
/// chosen nothing in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LandingFacts {
    pub yard: YardId,
    pub worktree_id: WorktreeId,
    pub base_commit: String,
    pub head_commit: String,
    /// Always true, because `land` takes nothing else.
    pub shown_by_diff: bool,
    /// The last test of the commits that landed: no field when no test was recorded, `null` when the last one
    /// did not count for them, for example because it was about a newer commit.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "record::there"
    )]
    pub last_test: Option<Option<LastTest>>,
}

impl LastLanding {
    /// Takes only what Sandyard can have written exactly so. If one part is wrong, nobody knows which one.
    fn tolerant<'de, D: Deserializer<'de>>(field: D) -> Result<Option<Self>, D::Error> {
        let there = serde_json::Value::deserialize(field)?;
        let landing = Self::deserialize(&there).ok().filter(|landing| {
            landing.fits_together()
                && serde_json::to_value(landing).is_ok_and(|again| again == there)
        });
        Ok(Some(landing.unwrap_or(Self::NotKnown(()))))
    }

    fn fits_together(&self) -> bool {
        let Self::Recorded(facts) = self else {
            return true;
        };
        let commits = [&facts.base_commit, &facts.head_commit];
        let test = facts.last_test.as_ref().and_then(Option::as_ref);
        commits
            .iter()
            .all(|id| crate::sync::is_commit_id(id.as_bytes()))
            && facts.shown_by_diff
            && test.is_none_or(LastTest::fits_together)
    }
}

/// 0.4 does not know what 0.5 keeps in a yard, and could delete work there. It expects yes or no in the
/// field `has_submodules` of the note of a copy, and it reads this note before it works with the copy. So
/// 0.5 writes this sentence there, and 0.4 refuses and shows it. The real value is in `submodules`.
pub(crate) const USED_BY_NEWER: &str = "This yard was used by Sandyard 0.5 or newer, and an older \
    version could lose work in it. Go on with that version, or take a new yard with `sandyard run \
    --yard NAME`.";

/// Reads both forms, because a note of 0.4 has the value itself.
mod submodules {
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Known {
        Value(bool),
        Sentence(String),
    }

    #[derive(Deserialize)]
    struct Read {
        has_submodules: Known,
        submodules: Option<bool>,
    }

    #[derive(Serialize)]
    struct Written {
        has_submodules: &'static str,
        submodules: bool,
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<bool, D::Error> {
        let read = Read::deserialize(from)?;
        match read.has_submodules {
            Known::Value(value) => Ok(value),
            Known::Sentence(text) => read.submodules.ok_or_else(|| {
                D::Error::custom(format!("missing field `submodules` beside {text:?}"))
            }),
        }
    }

    pub(super) fn serialize<S: Serializer>(value: &bool, to: S) -> Result<S::Ok, S::Error> {
        let written = Written {
            has_submodules: super::USED_BY_NEWER,
            submodules: *value,
        };
        written.serialize(to)
    }
}

/// The last landing from a copy. Everything between the two commits has landed from it, and nothing
/// before the first one: a landing that follows directly on another one goes on with its beginning. The
/// two are the same after the owner has taken the landing away and the agent has its commits again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Landed {
    pub from: String,
    pub to: String,
    /// Every commit of the agent that has landed from this copy is between the two, as far as its note
    /// knows. So any other one is the owner's. An older note does not say.
    #[serde(default)]
    pub first: bool,
    /// Sandyard has waited until the disk of the project had it. Before 0.5 nobody has.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub on_disk: bool,
}

/// A yard has one folder with the commits of its last `diff`, but can have several copies. This says whose
/// commits they are. It does not say whether they have landed: `ls` looks at the branches for that.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinishedReview {
    /// The name of the copy in the folder of its yard, `copy-KEY`.
    pub copy: String,
    pub branch: String,
    /// The last commit that it has shown.
    pub end: String,
    /// [`HandoverSummary::folder_mark`]. Only a `diff` that has shown everything writes it here, and the
    /// commits alone do not say whose they are. Empty for a `diff` of an older Sandyard.
    pub mark: String,
}

impl CopyMetadata {
    /// [`Self::finished_review`] stays: it does not let anything land. An older Sandyard has not written
    /// one, so what it has shown is kept there, with a mark that fits no folder.
    pub fn invalidate_review(&mut self) {
        self.review = None;
        let (end, branch) = (self.reviewed_commit.take(), self.reviewed_branch.take());
        if let (None, Some(end)) = (&self.finished_review, end) {
            self.finished_review = Some(FinishedReview {
                copy: String::new(),
                branch: branch.unwrap_or_else(|| self.branch.clone()),
                end,
                mark: String::new(),
            });
        }
        self.reviewed_base = None;
        self.places_left_behind = 0;
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerRepoSummary {
    pub place: RecordedPlace,
    pub branch: String,
    pub head_commit: String,
    /// Lines that are ready to show: escaped, a whole folder as one line, and not too many.
    pub uncommitted_excluded: Vec<String>,
    /// The same for committed files with the typical name of a secret.
    pub secret_warnings: Vec<String>,
    pub has_submodules: bool,
    pub has_git_lfs: bool,
    /// The owner's settings have no name or no address for commits.
    pub neutral_author: bool,
}

/// Contains owner-supplied arguments and paths, never credential contents or environment values.
/// Frozen start payload written by `service::write_start_spec` and read by `internal-supervisor`
/// and `internal-cleanup`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupervisorStartSpec {
    #[serde(default)]
    pub access: StartAccess,
    pub run_id: RunId,
    pub paths: SandyardPaths,
    pub project: ProjectIdentity,
    pub layout: YardLayout,
    pub effective_rules: EffectiveRules,
    pub preset: Option<PresetSpec>,
    pub command: Vec<String>,
    pub mode: RunMode,
    pub has_tty: bool,
    pub socket_path: PathBuf,
    /// When the owner's new commits cannot simply go into the copy, the agent starts all the same,
    /// with its own files. It gets the commits as a branch, and merges them itself.
    pub resolve: bool,
    /// The command of this start with `--resolve`, as the owner can type it.
    pub resolve_command: String,
    /// For the other commands that a message of the supervisor names.
    #[serde(default)]
    pub place: crate::printed::Place,
    /// `--live`: nono's list of names is open, Sandyard's filter decides alone, and `allow` opens
    /// a name while the yard runs. Each start says it again; nothing keeps it for the next one.
    #[serde(default)]
    pub live: bool,
    /// `--read-only`: the real paths of the folders that the yard shows and cannot change.
    #[serde(default)]
    pub read_only: Vec<PathBuf>,
    /// `-e`: the variables that the owner gives to the yard, as NAME and VALUE. The launcher has
    /// checked them, and the supervisor checks each pair again before it uses one.
    #[serde(default)]
    pub env: Vec<(String, String)>,
}

/// Control messages sent from the supervisor back to the launcher (framed by `src/terminal.rs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SupervisorMessage {
    Ready,
    Refused { refusal: Refusal },
    Ended { end: RunEnd },
}

// ---------------------------------------------------------------------------
// Audit Log Events and Run Outcomes
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EventSource {
    Filter,
    Nono,
    Supervisor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConnectionDecision {
    Allowed,
    Blocked,
}

/// Why Sandyard itself closed a server that was open until the run stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClosedReason {
    /// The exclusions of the owner could not be read, or another command of Sandyard held them
    /// too long, so nobody knew whether one of them names the server.
    ExclusionsUnread,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EndReason {
    CommandExited,
    /// The supervisor was asked to end, with `SIGTERM`. That is `sandyard stop`, but also any
    /// other program that sends it, and systemd: when the unit is stopped, at the last logout of
    /// an owner without lingering, and at a shutdown. The supervisor cannot tell them apart.
    StoppedByOwner,
    TimeLimitExceeded,
    /// The yard was ended because memory ran out. This can also be the memory of all yards or of
    /// the computer, so a text must not say that the yard reached its own limit.
    MemoryLimitExceeded,
    DiskReserveLow,
    /// The free space could not be read any more, so nobody knows whether it is low.
    DiskReserveUnknown,
    LogLimitExceeded,
    FilterDied,
    WallDied,
    NonoDied,
    TerminalClosed,
    SupervisorError,
    /// The command does not exist or cannot be run, so it never began.
    CommandNotStarted,
    /// nono's record was broken, replaced or could not be read.
    NonoRecordBroken,
    /// Only in the log: the start was refused, so the command never began. The detail of
    /// [`LogEvent::End::nono_audit`] is then the code of the [`Refusal`].
    StartRefused,
}

/// How much memory a yard held when Sandyard ended it, beside the limit of all yards together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryHeld {
    pub held_bytes: u64,
    pub shared_bytes: u64,
}

/// Why a run ended with [`EndReason::MemoryLimitExceeded`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MemoryCause {
    /// The memory watch ended this yard because all yards together ran short and this yard used
    /// more than its guaranteed part.
    ForOtherYards,
    /// The memory watch ended this yard because the computer ran short of available memory and
    /// this yard used more than its guaranteed part.
    ForComputer,
    /// The memory watch ended this yard because programs waited too long for memory, and the memory
    /// guard of the system (`systemd-oomd`) was about to end programs. Most likely it was this yard
    /// that needed the memory, but not surely.
    BeforeMemoryGuard,
    /// Linux ended this yard at its own memory limit.
    OwnLimit,
    /// Linux ended this yard at the shared limit of all yards.
    SharedLimit,
    /// The system memory guard (`systemd-oomd`) ended this yard.
    MemoryGuard,
    /// Linux ended this yard because the whole computer ran out of memory.
    Computer,
    /// Memory ran out, and which limit was reached cannot be known.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum NonoAuditStatus {
    Intact,
    Tampered { detail: String },
    Truncated { detail: String },
    Unavailable { detail: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedHint {
    pub host: String,
    pub port: u16,
    pub reason: String,
    pub allow_command: String,
}

/// JSONL record written outside the yard; intentionally has no fields for request bodies,
/// environment variables, credentials, or command lines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum LogEvent {
    Access {
        time: Timestamp,
        live: bool,
        variables: Vec<String>,
        routes: Vec<String>,
        ports: Vec<crate::publish::PublishedPort>,
        /// Which approved version of the project's settings this run started with.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        settings: Option<String>,
    },
    Sync {
        time: Timestamp,
        status: DeliveryStatus,
    },
    Retained {
        time: Timestamp,
        detail: String,
        reason: EndReason,
    },
    Start {
        time: Timestamp,
        run_id: RunId,
        yard: YardId,
        /// The copy's worktree identifier (`ProjectIdentity::worktree_id`), if recorded.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "deserialize_some_worktree_id"
        )]
        worktree_id: Option<WorktreeId>,
        preset: Option<PresetKind>,
        version: String,
        allowed_servers: Vec<AllowedServer>,
        limits: YardLimits,
        /// The CPU share of all yards together at the start, if there was a limit. The JSON keeps the
        /// yard's own `limits.cpu_quota_percent`; the text for people uses the smaller of the two.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        shared_cpu_quota_percent: Option<u32>,
        rules_checksum: String,
    },
    Connection {
        time: Timestamp,
        source: EventSource,
        host: String,
        port: u16,
        decision: ConnectionDecision,
        rule: String,
        address: Option<IpAddr>,
        bytes_sent: u64,
        bytes_received: u64,
        count: u64,
    },
    FileBlock {
        time: Timestamp,
        path: String,
        count: u64,
    },
    /// The error of Sandyard itself that ended the yard. The end has only its reason. The text can
    /// hold anything, so it must be escaped like a name.
    Problem { time: Timestamp, message: String },
    /// `allow` on a yard that runs with `--live`, once the new list is in force. `until_stop`
    /// says the opening ends when this run stops. It is absent in older logs and left out when
    /// `false`, so an ordinary `allow` writes the same bytes as before.
    ServerAllowed {
        time: Timestamp,
        host: String,
        port: u16,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        until_stop: bool,
    },
    /// `deny`, once the new list is in force. `cut` is how many open connections it ended.
    /// Without a `reason` the owner denied the server; so it is in older logs, and an ordinary
    /// `deny` writes the same bytes as before. With one, nobody denied it: Sandyard itself closed
    /// a server that was open until the run stops.
    ServerDenied {
        time: Timestamp,
        host: String,
        port: u16,
        cut: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<ClosedReason>,
    },
    /// A request on a key route: either the route process put in the key, or it refused the
    /// request before sending anything. Only the name of the key, the server and the pattern of the
    /// path; never the key, the query or any header. `reason` is only for a refusal.
    KeyUsed {
        time: Timestamp,
        decision: ConnectionDecision,
        key: String,
        host: String,
        path: String,
        reason: Option<String>,
    },
    /// The second line about a request whose `KeyUsed` line is allowed: it was sent, and no answer
    /// came that says what the server did with it. It is no further use of the key. The same key,
    /// server and path as that line; `reason` is why the outcome is not known.
    KeyOutcomeUnknown {
        time: Timestamp,
        key: String,
        host: String,
        path: String,
        reason: String,
    },
    /// A request on the model route: it was sent to the server `server` of the owner's list, or
    /// refused, or it was sent and the answer broke off, which is a second line about the same
    /// request. The line for a sent request is written before the sending begins, because nothing
    /// goes out without it. `path` is that of a line of our own table, and `place` a shape and a
    /// field of it. Nothing here is a word of the agent.
    ModelUsed {
        time: Timestamp,
        server: String,
        path: String,
        outcome: ModelOutcome,
        /// The size of the request as it is sent, without the head. 0 for a refused request.
        body_bytes: u64,
        reason: Option<String>,
        place: Option<String>,
    },
    /// `model off`, once nothing of the run reaches the model server `server` any more. It stays so
    /// until the run ends, so a run has at most one such line.
    ModelOff { time: Timestamp, server: String },
    /// A push through the Git route. It has the commits, never the pack. The commits and
    /// the reference come from the yard, so they are escaped like any other name. `forced` is
    /// for an allowed update that is not a fast-forward. `reason` is only for a refusal.
    Push {
        time: Timestamp,
        decision: ConnectionDecision,
        repository: String,
        reference: String,
        old_commit: String,
        new_commit: String,
        forced: bool,
        reason: Option<String>,
    },
    /// A request for a pull request through the gateway. `number` is only for one that opened.
    PullRequest {
        time: Timestamp,
        decision: ConnectionDecision,
        repository: String,
        branch: String,
        number: Option<u64>,
        reason: Option<String>,
    },
    /// `publish`: a port of the yard on a port of this computer's loopback address.
    Published {
        time: Timestamp,
        host_port: u16,
        yard_port: u16,
    },
    Unpublished {
        time: Timestamp,
        host_port: u16,
        yard_port: u16,
    },
    /// A command of `exec` or `shell` that ended in the yard. Never its words.
    Exec {
        time: Timestamp,
        shell: bool,
        exit_code: Option<i32>,
    },
    /// A terminal took the session.
    Attached { time: Timestamp },
    /// The terminal left the session, and the run goes on.
    Detached { time: Timestamp },
    End {
        time: Timestamp,
        reason: EndReason,
        /// Why memory ran out, when `reason` is [`EndReason::MemoryLimitExceeded`]. Absent in
        /// logs from before 0.5 and omitted for every other reason.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        memory_cause: Option<MemoryCause>,
        /// How much file data of the yard was not on the disk yet when Linux ended it at its own limit
        /// ([`MemoryCause::OwnLimit`]). The number is the one of the last look before the end. Only
        /// there when it was more than half of the limit. Absent in logs from before 0.8 and when
        /// nobody knows.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        memory_unwritten: Option<u64>,
        exit_code: Option<i32>,
        nono_audit: NonoAuditStatus,
    },
}

/// Outcome details of a run once the starter wrote `started` (unless it reported a pre-exec
/// `refused` failure): the command ran, `execve` failed (`CommandNotStarted`), or the starter
/// died, stopped, or broke after `started` (`SupervisorError`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunEnd {
    pub reason: EndReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_cause: Option<MemoryCause>,
    /// What the yard held when Sandyard ended it for the memory, if its watch knew. Not in the log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_held: Option<MemoryHeld>,
    /// As in [`LogEvent::End`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_unwritten: Option<u64>,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub nono_audit: NonoAuditStatus,
    pub log_path: Option<PathBuf>,
    pub blocked_hints: Vec<BlockedHint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum RunOutcome {
    Refused(Refusal),
    Finished(RunEnd),
}

// ---------------------------------------------------------------------------
// Strict Protection Probes
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProbeKind {
    System,
    Kernel,
    Bubblewrap,
    Nono,
    Pixi,
    Limits,
    Git,
    OwnAddresses,
    SharedLimit,
    DiskReserve,
}

impl ProbeKind {
    pub const ALL_REQUIRED: [Self; 10] = [
        Self::System,
        Self::Kernel,
        Self::Bubblewrap,
        Self::Nono,
        Self::Pixi,
        Self::Limits,
        Self::Git,
        Self::OwnAddresses,
        Self::SharedLimit,
        Self::DiskReserve,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Kernel => "kernel",
            Self::Bubblewrap => "bubblewrap",
            Self::Nono => "nono",
            Self::Pixi => "pixi",
            Self::Limits => "limits",
            Self::Git => "git",
            Self::OwnAddresses => "own-addresses",
            Self::SharedLimit => "shared-limit",
            Self::DiskReserve => "disk-reserve",
        }
    }
}

impl fmt::Display for ProbeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ProbeStatus {
    Pass {
        detail: String,
    },
    Fail {
        reason: String,
        hint: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeReport {
    pub kind: ProbeKind,
    pub status: ProbeStatus,
}

impl ProbeReport {
    pub fn is_passed(&self) -> bool {
        matches!(self.status, ProbeStatus::Pass { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckReport {
    pub probes: Vec<ProbeReport>,
}

impl CheckReport {
    /// Strict check: true only when every distinct kind in [`ProbeKind::ALL_REQUIRED`] is
    /// present exactly once and actively passed.
    pub fn all_passed(&self) -> bool {
        if self.probes.len() != ProbeKind::ALL_REQUIRED.len() {
            return false;
        }
        let mut seen = HashSet::with_capacity(ProbeKind::ALL_REQUIRED.len());
        for probe in &self.probes {
            if !probe.is_passed() || !seen.insert(probe.kind) {
                return false;
            }
        }
        ProbeKind::ALL_REQUIRED.iter().all(|k| seen.contains(k))
    }

    /// Lists every required probe kind that is missing, duplicated, or did not pass.
    pub fn missing_or_failed(&self) -> Vec<ProbeKind> {
        let mut counts = HashMap::new();
        for probe in &self.probes {
            *counts.entry(probe.kind).or_insert(0usize) += 1;
        }
        ProbeKind::ALL_REQUIRED
            .into_iter()
            .filter(|required| {
                counts.get(required).copied() != Some(1)
                    || !self
                        .probes
                        .iter()
                        .any(|p| p.kind == *required && p.is_passed())
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Presets, Git Handover, Diff Report, Landing, and Role Arguments
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetSpec {
    pub kind: PresetKind,
    pub display_name: String,
    pub default_servers: Vec<AllowedServer>,
    pub command: Vec<String>,
    pub protected_paths: Vec<ProtectedPath>,
    pub sign_in_rel_path: PathBuf,
    pub blocked_hint_instruction: String,
    /// Fixed values. They never come from the owner's environment.
    pub extra_env: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeGitOutput {
    pub status_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// The further worktrees of a copy. Each one can have files that are not committed, and lie where Git
/// ignores it or outside of the copy. So it is work, without a look into it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Worktrees {
    /// Where the first ones are, escaped.
    pub names: Vec<String>,
    pub more: usize,
}

/// What lies in the copy besides the files that Git shows as changed or new. `sandyard delete` finds it
/// in the same way, and its look tells both.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeftFiles<Text = String> {
    /// Files whose changes Git was told not to show.
    pub hidden: u64,
    /// Repositories that lie in a folder with committed files.
    pub nested: u64,
    /// The agent is in the middle of a merge, a rebase or the like.
    pub unfinished: bool,
    pub ignored: u64,
    /// The folders with the most ignored files, escaped.
    pub folders: Vec<(Text, u64)>,
    /// Why nobody can tell, escaped. Then no number here says anything, and the one of the uncommitted
    /// files is 0 and only a lower bound.
    pub unknown: Option<Text>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoverSummary {
    pub review_repo_dir: PathBuf,
    pub base_commit: String,
    pub head_commit: String,
    pub commit_count: usize,
    /// Capped at 10,000. The flag distinguishes an exact count from a lower bound.
    pub uncommitted_count: usize,
    pub more_uncommitted: bool,
    /// Up to twenty escaped branch names and counts of commits outside the review.
    /// Other places have a name in brackets: "(detached HEAD)", "(stash)", "(tag NAME)" and
    /// "(worktree FOLDER)". A tag, a stash or a worktree is listed only if no branch has its commits.
    pub left_behind: Vec<(String, u64)>,
    pub other_branch_count: usize,
    pub worktrees: Worktrees,
    pub left: LeftFiles,
    /// [`CopyMetadata::given`] as it is now.
    pub given: Vec<String>,
    /// Admitted relative paths and their SHA-256 digests from the yard's record outside the copy.
    pub admitted: BTreeMap<String, Vec<String>>,
    /// Size of the files that a landing writes: those that differ between the base and the head.
    pub unpacked_bytes: u64,
    /// The random mark in the folder `review_repo_dir`. It has it from the beginning and never another
    /// one, so nobody takes the folder of another `diff` with the same commits for this one.
    pub folder_mark: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RiskCategory {
    GitHook,
    HookInstaller,
    EditorTask,
    AgentSetting,
    GitConfiguration,
    Executable,
    BuildScript,
    ExternalSymlink,
    DependencyFolder,
}

// Every text from a commit is a `Shown` here, so nothing in a report can reach the screen unescaped.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskItem {
    pub category: RiskCategory,
    /// It runs or steers without another file, or it is a link that leaves the project.
    pub runs_itself: bool,
    /// 0 for a link whose end was moved by a change of another file.
    pub commit_count: usize,
    pub path: Shown,
    pub details: Vec<Shown>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitSummary {
    pub oid: String,
    pub subject: Shown,
}

/// What the owner's branch once had and has no more, and what a landing would bring back.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TakenBack {
    /// There is something of that kind, whether the agent's work has it or not.
    pub is_any: bool,
    /// Such commits that are in the agent's work, as they were or made again with the same author,
    /// time and subject.
    pub commits: Vec<CommitSummary>,
    /// Files that other commits of the agent have in the very same version, with the commit that the
    /// version comes from.
    pub files: Vec<(Shown, CommitSummary)>,
    /// Commits that the owner's Git has deleted, so there is nothing to compare with.
    pub deleted: Vec<String>,
}

/// A file in the agent's commits that matches an admitted file by path or by content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedItem {
    pub path: Shown,
    /// Admitted paths matched by content (empty when matched by name alone because the base lacked it).
    pub same_as: Vec<Shown>,
    pub commit_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewReport {
    pub base_commit: String,
    pub head_commit: String,
    pub branch: Shown,
    /// Files in the agent's commits that the owner admitted (by path or content).
    pub admitted: Vec<AdmittedItem>,
    /// The newest one comes first.
    pub commits: Vec<CommitSummary>,
    pub taken_back: TakenBack,
    /// Paths that landing the tip would change, from the base to the end.
    pub files_changed: usize,
    /// Unique paths that the commits on the way touched, which can be more than a landing changes.
    pub files_touched: usize,
    pub uncommitted_in_yard: usize,
    /// There are more uncommitted files than the number says.
    pub more_uncommitted: bool,
    /// Branches, tags, a stash and other places with commits that are not in this report, and how
    /// many commits. The rest of the places is only counted.
    pub left_behind: Vec<(Shown, u64)>,
    pub other_branch_count: usize,
    /// The line about the further worktrees, when there are any.
    pub worktrees: Option<Shown>,
    pub left: LeftFiles<Shown>,
    pub risks: Vec<RiskItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LandResult {
    pub branch: String,
    pub previous_commit: String,
    pub landed_commit: String,
    pub commit_count: usize,
    pub filtered_files: Vec<PathBuf>,
    /// Places of the copy with commits that have not landed, such as a branch, a tag or a stash.
    pub places_left_behind: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirstBytesVerdict {
    Allow,
    NeedMoreBytes,
    Refuse { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterSpec {
    pub run_id: RunId,
    /// The wall helper of this yard. The filter accepts only a port in the network of exactly
    /// this process.
    pub helper_pid: u32,
    pub allowed_servers: Vec<AllowedServer>,
    pub extra_own_addresses: Vec<IpAddr>,
    pub request_timeout_ms: u64,
    pub dns_timeout_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceSpec {
    pub run_id: RunId,
    pub slice_name: String,
    pub limits: YardLimits,
    pub supervisor_spec_path: PathBuf,
    pub socket_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupervisorRoleArgs {
    pub run_id: RunId,
    pub spec_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterRoleArgs {
    pub spec_path: PathBuf,
    pub handoff_fd: i32,
    pub event_fd: i32,
}

/// What became of a request on the model route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ModelOutcome {
    Sent,
    Refused,
    BrokenOff,
}

/// What `internal-route` gets, as `internal-filter` gets its arguments. The route process never
/// has a secret in its arguments or its environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteRoleArgs {
    pub spec_path: PathBuf,
    /// The end of the private socket pair on which the filter hands over connections.
    pub handoff_fd: i32,
    pub event_fd: i32,
}

/// What `sandyard key add` binds a key to. The key itself is never part of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyBinding {
    pub name: String,
    pub host: String,
    pub port: u16,
    /// The header that carries the key, as typed.
    pub header: String,
    /// Empty means every method that the route allows for the service.
    pub methods: Vec<String>,
    /// The beginnings of the paths that the key is for.
    pub paths: Vec<String>,
}

/// `[HOST_PORT:]PORT` of `publish` and `unpublish`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishSpec {
    /// The port on this computer's loopback address. Without it, the program picks a free one.
    pub host_port: Option<u16>,
    /// The port of the server inside the yard.
    pub yard_port: u16,
}

impl std::str::FromStr for PublishSpec {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let port = |word: &str| match word.parse::<u16>() {
            Ok(n) if n > 0 && word.bytes().all(|b| b.is_ascii_digit()) => Ok(n),
            _ => Err(format!(
                "`{}` is not a port from 1 to 65535",
                escape_control_chars(word, false)
            )),
        };
        match text.split_once(':') {
            Some((host, yard)) => Ok(Self {
                host_port: Some(port(host)?),
                yard_port: port(yard)?,
            }),
            None => Ok(Self {
                host_port: None,
                yard_port: port(text)?,
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StarterRoleArgs {
    pub expected_env: Vec<String>,
    /// The start decided for [`crate::socket_wall::SocketWall::OwnOnly`].
    pub own_sockets: bool,
    pub command: Vec<OsString>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, File};
    use std::os::unix::fs::MetadataExt;

    fn passing_probes() -> Vec<ProbeReport> {
        ProbeKind::ALL_REQUIRED
            .iter()
            .map(|&kind| ProbeReport {
                kind,
                status: ProbeStatus::Pass {
                    detail: "ok".to_owned(),
                },
            })
            .collect()
    }

    #[test]
    fn duration_uses_the_start_form() {
        assert_eq!(duration(1), "1 s");
        assert_eq!(duration(2), "2 s");
        assert_eq!(duration(60), "1 min");
        assert_eq!(duration(3600), "1 h");
        assert_eq!(duration(43200), "12 h");
    }

    #[test]
    fn count_uses_the_singular_at_one() {
        assert_eq!(count(1, "line", "lines"), "1 line");
        assert_eq!(count(2, "line", "lines"), "2 lines");
        assert_eq!(count(1, "file", "files"), "1 file");
        assert_eq!(count(0, "file", "files"), "0 files");
    }

    #[test]
    fn shown_bytes_never_prints_less_than_the_size() {
        assert_eq!(shown_bytes(3 * 1024 * 1024 * 1024), "3 GiB");
        assert_eq!(shown_bytes(512 * 1024 * 1024), "512 MiB");
        assert_eq!(shown_bytes(256 * 1024 * 1024), "256 MiB");
        let plus_one_kib = 256 * 1024 * 1024 + 1024;
        assert_eq!(shown_bytes(plus_one_kib), "262145 KiB");
        assert_ne!(shown_bytes(plus_one_kib), "256 MiB");
        assert_eq!(shown_bytes(plus_one_kib + 1), "268436481 bytes");
    }

    #[test]
    fn a_safe_path_is_shown_as_typed_and_an_unsafe_one_stays_in_debug() {
        assert_eq!(
            shown_path(Path::new("/home/you/project")),
            "/home/you/project"
        );
        assert_eq!(
            shown_path(Path::new("/home/you/a_b-c+d@e%f,g:h=i")),
            "/home/you/a_b-c+d@e%f,g:h=i"
        );
        for path in [
            Path::new("/tmp/a b"),
            Path::new("/tmp/a'b"),
            Path::new("/tmp/a\"b"),
            Path::new("/tmp/$(id)"),
            Path::new("/tmp/a`id`"),
            Path::new("/tmp/a;b"),
            Path::new("/tmp/a\nb"),
            Path::new("/tmp/a\u{1b}b"),
            Path::new("/tmp/a\u{202e}b"),
            Path::new("/tmp/a\u{200b}b"),
            Path::new("/tmp/a\u{00a0}b"),
            Path::new("/tmp/café"),
            Path::new("-foo"),
            Path::new("/tmp/-foo"),
            Path::new("relative/path"),
        ] {
            assert_eq!(shown_path(path), format!("{path:?}"), "{path:?}");
        }
        let broken = Path::new("/tmp/a\nb");
        assert!(!shown_path(broken).contains('\n'));
    }

    #[test]
    fn refusal_escapes_control_chars() {
        let r = Refusal::new(RefusalKind::InvalidRules, "bad: 1\x1b[2J");
        let s = r.to_string();
        assert!(s.starts_with("sandyard: refused: invalid-rules\n"));
        assert!(!s.contains('\x1b'));
        assert!(s.contains("\\x1b[2J"));
    }

    #[test]
    fn check_report_strict_requires_all_nine_distinct_passes() {
        assert!(
            CheckReport {
                probes: passing_probes()
            }
            .all_passed()
        );

        for omitted in ProbeKind::ALL_REQUIRED {
            let probes: Vec<_> = passing_probes()
                .into_iter()
                .filter(|p| p.kind != omitted)
                .collect();
            let report = CheckReport { probes };
            assert!(!report.all_passed());
            assert_eq!(report.missing_or_failed(), vec![omitted]);
        }

        // Duplicate replacing a required kind must fail.
        let mut dup = passing_probes();
        dup.pop();
        dup.push(ProbeReport {
            kind: ProbeKind::System,
            status: ProbeStatus::Pass {
                detail: "dup".to_owned(),
            },
        });
        assert!(!CheckReport { probes: dup }.all_passed());
    }

    #[test]
    fn mount_plan_derives_bind_source_and_stays_pinned_after_swap() {
        let tmp = tempfile::tempdir().unwrap();
        let (dir_a, dir_b, dir_old) = (
            tmp.path().join("a"),
            tmp.path().join("b"),
            tmp.path().join("old"),
        );
        fs::create_dir(&dir_a).unwrap();
        fs::create_dir(&dir_b).unwrap();
        fs::write(dir_a.join("marker"), "original").unwrap();
        fs::write(dir_b.join("marker"), "swapped").unwrap();

        let fd = File::open(&dir_a).unwrap();
        let meta = fd.metadata().unwrap();
        let checked =
            CheckedDir::from_verified(OwnedFd::from(fd), dir_a.clone(), meta.dev(), meta.ino());
        let fd_num = checked.raw_fd();
        let plan = MountPlan::new(
            vec![MountStep::Bind(VerifiedMount {
                source: CheckedHandle::Dir(checked),
                target: PathBuf::from(INSIDE_COPY_DIR),
                access: MountAccess::ReadWrite,
            })],
            vec![OsString::from("/bin/true")],
        );

        fs::rename(&dir_a, &dir_old).unwrap();
        fs::rename(&dir_b, &dir_a).unwrap();
        assert_eq!(fs::read_to_string(dir_a.join("marker")).unwrap(), "swapped");

        // Inspect the exact bind source emitted in bwrap_args.
        assert_eq!(plan.inherited_fds(), vec![fd_num]);
        let args = plan.bwrap_args();
        let number = fd_num.to_string();
        assert_eq!(args[..3], ["--bind-fd", &number, INSIDE_COPY_DIR]);
        let actual_source = plan.mounts()[0].source.fd_path();
        assert_eq!(
            fs::read_to_string(actual_source.join("marker")).unwrap(),
            "original"
        );
    }

    #[test]
    fn ids_reject_traversal_and_escape_attempts() {
        for bad in ["", ".", "..", ".dot", "/tmp/other", "../x", "a/b", "a\x1bb"] {
            assert!(RunId::new(bad).is_err());
            assert!(YardId::new(bad).is_err());
            let json = serde_json::to_string(bad).unwrap();
            assert!(serde_json::from_str::<RunId>(&json).is_err());
            assert!(serde_json::from_str::<YardId>(&json).is_err());
        }
        let paths = SandyardPaths::with_base(Path::new("/tmp/sandyard-base"));
        let run = RunId::new("run-1").unwrap();
        assert!(paths.run_socket_path(&run).starts_with(&paths.runtime_dir));
        assert!(paths.run_spec_path(&run).starts_with(&paths.runtime_dir));
    }

    #[test]
    fn the_memory_line_rounds_down_only_after_taking_ninety_percent() {
        let shared = 7680 << 20;
        assert_eq!(line_of(shared), 6912 << 20);
        assert!(usual_memory_bytes(15 << 30, Some(shared)) < line_of(shared));
        assert_eq!(line_of(101), 90);
        assert_eq!(line_of(u64::MAX), 16_602_069_666_338_596_453);
    }

    #[test]
    fn usual_yard_memory_fits_the_shared_limit_without_changing_the_guarantee() {
        for (host, yard, shared, part_mib) in [
            // 90% of 2048 MiB are 1843.2 MiB.
            (4, 1842, 2048, 204),
            (6, 2763, 3072, 307),
            (7, 3072, 3584, 358),
            (8, 3072, 4096, 409),
            (12, 3072, 6144, 614),
            (15, 6144, 7680, 768),
            (16, 6144, 8192, 768),
            (32, 6144, 12288, 768),
            (64, 6144, 12288, 768),
        ] {
            let bytes = usual_memory_bytes(host << 30, None);
            let all = SharedLimits::from_host_capacity(host << 30, 8, None, None).unwrap();
            assert_eq!(bytes, yard << 20, "{host}");
            assert!(bytes < line_of(all.max_memory_bytes), "{host}");
            assert_eq!(all.max_memory_bytes, shared << 20, "{host}");
            assert_eq!(all.part_of(bytes) >> 20, part_mib, "{host}");
            assert!(10 * all.part_of(bytes) <= all.max_memory_bytes);
        }
        assert_eq!(usual_memory_bytes((15 << 30) - 1024, None), 3 << 30);
        assert_eq!(usual_memory_bytes(16 << 30, Some(1 << 30)), 920 << 20);
        assert_eq!(usual_memory_bytes(16 << 30, Some(6 << 30)), 5528 << 20);
        assert_eq!(usual_memory_bytes(16 << 30, Some(7 << 30)), 6 << 30);
        assert_eq!(usual_memory_bytes(4 << 30, Some(4 << 30)), 3 << 30);
    }

    #[test]
    fn shared_limits_derive_from_host_capacity() {
        let gib = 1024 * 1024 * 1024u64;
        let small = SharedLimits::from_host_capacity(8 * gib, 4, None, None).unwrap();
        assert_eq!(
            (small.max_memory_bytes, small.cpu_quota_percent),
            (4 * gib, Some(200))
        );
        let large = SharedLimits::from_host_capacity(64 * gib, 16, None, None).unwrap();
        assert_eq!(
            (large.max_memory_bytes, large.cpu_quota_percent),
            (12 * gib, Some(800))
        );
        assert!(SharedLimits::from_host_capacity(0, 4, None, None).is_err());
        assert!(SharedLimits::from_host_capacity(8 * gib, 0, None, None).is_err());
    }

    #[test]
    fn timestamp_rejects_invalid_dates_and_overflow_years() {
        let leap = Timestamp::parse_rfc3339("2024-02-29T23:59:59.987Z").unwrap();
        assert_eq!(leap.to_rfc3339(), "2024-02-29T23:59:59.987Z");
        for bad in [
            "2026-02-31T00:00:00.000Z",
            "2025-02-29T00:00:00.000Z",
            "9223372036854775807-01-01T00:00:00.000Z",
            "1969-12-31T23:59:59.999Z",
        ] {
            assert!(Timestamp::parse_rfc3339(bad).is_err());
        }
    }

    #[test]
    fn copy_metadata_invalidate_review_clears_fields() {
        let mut meta = CopyMetadata {
            offers: vec!["ccc".into()],
            review: Some(Review {
                copy: YardId::new("dev").unwrap(),
                base: "aaa".into(),
                tip: "bbb".into(),
            }),
            branch: "main".into(),
            base_commit: "aaa".into(),
            place: RecordedPlace {
                worktree: PathBuf::from("/tmp/repo"),
                git_dir: PathBuf::from("/tmp/repo/.git"),
                common_dir: PathBuf::from("/tmp/repo/.git"),
            },
            reviewed_commit: Some("bbb".into()),
            reviewed_base: Some("aaa".into()),
            reviewed_branch: Some("main".into()),
            places_left_behind: 2,
            landing_started: None,
            landing_unsure: None,
            landed: None,
            given: vec![],
            taken_over: vec![],
            told: vec![],
            finished_review: None,
            uncommitted_excluded: vec![],
            secret_warnings: vec![],
            has_submodules: false,
            has_git_lfs: false,
            neutral_author: false,
            last_run: None,
            last_landing: None,
        };
        meta.invalidate_review();
        assert_eq!(meta.offers, ["ccc"]);
        assert!(meta.review.is_none());
        assert!(meta.reviewed_commit.is_none());
        assert!(meta.reviewed_base.is_none());
        assert!(meta.reviewed_branch.is_none());
        assert_eq!(meta.places_left_behind, 0);
        // Only `ls` still knows what an older Sandyard has shown.
        let shown = meta.finished_review.clone().unwrap();
        assert_eq!(
            (&*shown.branch, &*shown.end, &*shown.mark),
            ("main", "bbb", "")
        );

        // A newer `diff` counts more than that, and a second time changes nothing.
        meta.reviewed_commit = Some("ddd".into());
        meta.invalidate_review();
        assert_eq!(meta.finished_review, Some(shown));
        assert!(meta.reviewed_commit.is_none());
    }

    #[test]
    fn a_refusal_shows_characters_that_nobody_sees() {
        let text = "a\u{61c}\u{200b}\u{2028}\u{2029}\u{2060}\u{feff}\u{e0041}b";
        let shown = r"a\u{061c}\u{200b}\u{2028}\u{2029}\u{2060}\u{feff}\u{e0041}b";
        assert_eq!(escape_control_chars(text, false), shown);
        assert_eq!(escape_control_chars("é 日本 👩‍💻", false), "é 日本 👩‍💻");
    }
}
