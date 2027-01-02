//! Owner-managed list of local and private-network model servers (`sandyard model`).
//!
//! Each entry pins one numeric `IP:PORT` inside the allowed ranges (`127.0.0.0/8`, `::1`,
//! `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`, and `100.64.0.0/10`, excluding
//! broadcast/network endpoints, IPv6 zone IDs, and cloud metadata addresses), one exact X.509 v3
//! server certificate usable with TLS 1.3 (pinned byte-for-byte), and the model IDs yards may
//! request from it.
//!
//! Server records live in `~/.local/share/sandyard/models/` (`0700` directory, `0600` JSON files),
//! verified with `openat2` (`RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH`) and locked with `flock`.
//! Optional server keys/passwords live only in [`crate::secrets`] under
//! [`SecretScope::ModelServer`], bound inside the secret envelope to the exact server address and
//! certificate SHA-256 digest they were given for, and are read under the models lock only with a
//! proved [`connect::ModelTlsStream`].
//!
//! [`ModelServer`] has private fields and can only be constructed by loading and re-validating a
//! record from the owner's store, so [`connect`] cannot be handed an unchecked address or
//! certificate.

pub mod connect;
pub mod request;
pub mod serve;
pub mod tables;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, IsTerminal, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::pki_types::{CertificateDer, pem::PemObject};
use rustls::server::ParsedCertificate;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::folders::{at, child, error, pinned, private, refuse, remove_child};
use crate::keys::{is_sendable_key, read_key_from_stdin_with_prompt};
#[cfg(any(test, debug_assertions))]
use crate::secrets::commit_prepared_scoped_secret_with_hooks;
use crate::secrets::{
    MAX_SECRET_BYTES, SYSTEMD_CREDS_BIN, ScopedSecretSnapshot, SecretBytes, SecretScope,
    StorageMode, capture_scoped_secret, commit_prepared_scoped_secret, ensure_data_subdir,
    list_scoped_snapshot, make_process_non_dumpable, open_existing_data_subdir,
    prepare_scoped_secret, read_whole, remove_leftover, remove_scoped_matching, sync_dir_fd,
    write_atomic_locked,
};
use crate::types::{
    REFUSAL_EXIT_CODE, Refusal, RefusalKind, SandyardPaths, SandyardResult, escape_control_chars,
};
use crate::yards::{names, optional, regular};

/// Maximum model server name length so `"model-server."` + name + `"."` + 32-hex mark fits the
/// 128-byte secret name cap.
pub const MAX_MODEL_NAME_LEN: usize = 82;

/// Maximum length of one model ID string.
pub const MAX_MODEL_ID_LEN: usize = 256;

/// Maximum number of model IDs bound to one model server.
pub const MAX_MODELS_PER_SERVER: usize = 64;

/// Maximum input PEM certificate file size (64 KiB).
pub const MAX_CERT_FILE_BYTES: u64 = 64 * 1024;

/// Maximum on-disk JSON record size (128 KiB).
const MAX_RECORD_FILE_BYTES: u64 = 128 * 1024;

const MODELS_DIR_NAME: &str = "models";
const STORE_SCHEMA_VERSION: u32 = 1;
const LOCK_TIMEOUT: Duration = Duration::from_secs(10);
const LOCK_POLL_INTERVAL: Duration = Duration::from_millis(20);
const BOUND_KEY_HEADER: &str = "sandyard-model-key-v2";
const KEY_ID_BYTES: usize = 16;

const CERT_GENERATION_HINT: &str = "Make a v3 certificate with an RSA (2048 to 8192 bits), \
    ECDSA P-256/P-384, or Ed25519 key in a new empty folder (so it does not overwrite an \
    existing pair), for example: `openssl req -x509 -newkey ec -pkeyopt \
    ec_paramgen_curve:prime256v1 -nodes -subj /CN=model -days 365 -keyout server.key -out \
    server.pem`";

// ASN.1 DER object identifiers (value bytes only, without tag/length).
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];

/// Where a permitted model server address lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ModelPlace {
    #[serde(rename = "this-computer")]
    ThisComputer,
    #[serde(rename = "private-network")]
    PrivateNetwork,
    #[serde(rename = "tailscale")]
    Tailscale,
}

impl fmt::Display for ModelPlace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ThisComputer => f.write_str("this-computer"),
            Self::PrivateNetwork => f.write_str("private-network"),
            Self::Tailscale => f.write_str("tailscale"),
        }
    }
}

/// The server program behind an address, as the owner names it with `model add --server`.
///
/// Nothing checks it: Sandyard does not ask the server. The pinned certificate says which server
/// it is, and this word says only which row of the passed combinations counts for it. Each one has
/// its tables in [`tables::PAIRS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum ModelProgram {
    LlamaServer,
    Vllm,
}

impl ModelProgram {
    pub const ALL: [Self; 2] = [Self::LlamaServer, Self::Vllm];

    /// The word that `model add --server` takes.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LlamaServer => "llama-server",
            Self::Vllm => "vllm",
        }
    }

    fn named(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|program| program.as_str() == word)
    }
}

impl fmt::Display for ModelProgram {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One validated model server loaded from the owner's list.
///
/// All fields are private and the only constructors read and re-validate a record from the owner's
/// pinned store ([`load_model_server`] and [`load_model_servers`]). A caller holding a
/// `ModelServer` can connect only to its single verified address and pinned certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelServer {
    name: String,
    program: ModelProgram,
    address: SocketAddr,
    place: ModelPlace,
    certificate_der: Vec<u8>,
    certificate_sha256: String,
    certificate_expires_at: String,
    certificate_not_after_unix: i64,
    models: Vec<String>,
    has_key: bool,
    key_id: Option<String>,
}

impl ModelServer {
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The server program, as the owner named it. Not checked.
    pub fn program(&self) -> ModelProgram {
        self.program
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    pub fn place(&self) -> ModelPlace {
        self.place
    }

    pub fn certificate_der(&self) -> &[u8] {
        &self.certificate_der
    }

    pub fn certificate_sha256(&self) -> &str {
        &self.certificate_sha256
    }

    pub fn certificate_expires_at(&self) -> &str {
        &self.certificate_expires_at
    }

    pub fn certificate_expired(&self) -> bool {
        is_expired_at(self.certificate_not_after_unix, now_unix_secs())
    }

    pub fn models(&self) -> &[String] {
        &self.models
    }

    pub fn has_key(&self) -> bool {
        self.has_key
    }

    /// Returns the non-secret random save mark identifying this server's stored key slot, if keyed.
    pub fn key_id(&self) -> Option<&str> {
        self.key_id.as_deref()
    }
}

/// One row of `sandyard model ls` and `sandyard model ls --json`. Never contains key bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ModelRow {
    pub name: String,
    pub state: &'static str,
    /// As the owner named it with `--server`.
    pub program: Option<ModelProgram>,
    pub address: Option<String>,
    pub place: Option<ModelPlace>,
    pub models: Vec<String>,
    pub certificate_sha256: Option<String>,
    pub certificate_expires_at: Option<String>,
    pub certificate_expired: Option<bool>,
    pub has_key: bool,
}

pub(crate) struct ModelListing {
    pub servers: Vec<ModelRow>,
    pub damaged_reasons: BTreeMap<String, String>,
    pub leftover_keys: BTreeMap<String, usize>,
    pub skipped_entries: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredModelRecord {
    schema_version: u32,
    name: String,
    /// The word of `--server`. Read as any text, so that a record without it or with another word
    /// gets a refusal that says so.
    #[serde(default)]
    program: Option<String>,
    address: String,
    certificate_pem: String,
    certificate_sha256: String,
    models: Vec<String>,
    has_key: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key_id: Option<String>,
}

#[derive(Debug, Clone)]
struct ParsedCert {
    der: Vec<u8>,
    pem: String,
    sha256_hex: String,
    expires_at: String,
    not_after_unix: i64,
}

fn invalid_rules(message: impl Into<String>) -> Refusal {
    Refusal::new(RefusalKind::InvalidRules, message)
}

/// Validates an existing or requested model server name.
pub fn validate_model_name(name: &str) -> SandyardResult<()> {
    let valid = !name.is_empty()
        && name.len() <= MAX_MODEL_NAME_LEN
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.');
    if !valid {
        return Err(invalid_rules(format!(
            "The name of a model server has only letters, digits, `.`, `_` and `-`, does not \
             begin with a dot, and is at most {MAX_MODEL_NAME_LEN} characters: {}",
            escape_control_chars(name, false)
        )));
    }
    Ok(())
}

/// Validates a model server name when adding a new entry (cannot begin with `-`).
pub fn validate_new_model_name(name: &str) -> SandyardResult<()> {
    validate_model_name(name)?;
    if name.starts_with('-') {
        return Err(invalid_rules(format!(
            "The name of a model server does not begin with a dash: {name}"
        )));
    }
    Ok(())
}

/// Checks whether `ip` is inside the narrow allowlist of addresses permitted for an owner-named
/// model server.
///
/// Allowed:
/// - This computer: `127.0.0.0/8` (excluding `.0.0.0` and `.255.255.255`) and `::1`
/// - Private networks: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` (each excluding its network
///   and broadcast endpoints), and `fc00::/7` (excluding cloud metadata addresses `fd00:ec2::254`,
///   `fd00:ec2::23`, `fd20:ce::254`, and `fd00:42::42`)
/// - Tailscale: `100.64.0.0/10` (excluding `.64.0.0`, `.127.255.255`, and cloud metadata address
///   `100.100.100.200`)
///
/// Everything else — including `0.0.0.0`, `::`, `169.254.0.0/16`, `::ffff:0:0/96`, `fe80::/10`,
/// broadcast, multicast, and public internet addresses — is refused. This check intentionally
/// never calls [`crate::address::check_address`].
pub fn check_model_ip(ip: IpAddr) -> SandyardResult<ModelPlace> {
    match ip {
        IpAddr::V4(v4) => check_model_ipv4(v4),
        IpAddr::V6(v6) => check_model_ipv6(v6),
    }
}

fn check_model_ipv4(v4: Ipv4Addr) -> SandyardResult<ModelPlace> {
    let o = v4.octets();
    // Explicit cloud metadata address inside 100.64.0.0/10.
    if o == [100, 100, 100, 200] {
        return Err(disallowed_ip(
            IpAddr::V4(v4),
            "is a cloud metadata address, not a model server address",
        ));
    }
    // This computer: 127.0.0.0/8, excluding network and broadcast endpoints.
    if o[0] == 127 {
        if v4 == Ipv4Addr::new(127, 0, 0, 0) || v4 == Ipv4Addr::new(127, 255, 255, 255) {
            return Err(disallowed_ip(
                IpAddr::V4(v4),
                "is a network or broadcast address, not a host address",
            ));
        }
        return Ok(ModelPlace::ThisComputer);
    }
    // RFC 1918 private networks, excluding CIDR network and broadcast endpoints.
    if o[0] == 10 {
        if v4 == Ipv4Addr::new(10, 0, 0, 0) || v4 == Ipv4Addr::new(10, 255, 255, 255) {
            return Err(disallowed_ip(
                IpAddr::V4(v4),
                "is a network or broadcast address, not a host address",
            ));
        }
        return Ok(ModelPlace::PrivateNetwork);
    }
    if o[0] == 172 && (16..=31).contains(&o[1]) {
        if v4 == Ipv4Addr::new(172, 16, 0, 0) || v4 == Ipv4Addr::new(172, 31, 255, 255) {
            return Err(disallowed_ip(
                IpAddr::V4(v4),
                "is a network or broadcast address, not a host address",
            ));
        }
        return Ok(ModelPlace::PrivateNetwork);
    }
    if o[0] == 192 && o[1] == 168 {
        if v4 == Ipv4Addr::new(192, 168, 0, 0) || v4 == Ipv4Addr::new(192, 168, 255, 255) {
            return Err(disallowed_ip(
                IpAddr::V4(v4),
                "is a network or broadcast address, not a host address",
            ));
        }
        return Ok(ModelPlace::PrivateNetwork);
    }
    // Tailscale / RFC 6598 shared address space: 100.64.0.0/10.
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        if v4 == Ipv4Addr::new(100, 64, 0, 0) || v4 == Ipv4Addr::new(100, 127, 255, 255) {
            return Err(disallowed_ip(
                IpAddr::V4(v4),
                "is a network or broadcast address, not a host address",
            ));
        }
        return Ok(ModelPlace::Tailscale);
    }
    let why = if v4.is_unspecified() || o[0] == 0 {
        "is an unspecified address"
    } else if v4.is_broadcast() {
        "is a broadcast address"
    } else if v4.is_link_local() {
        "is a link-local or cloud metadata address"
    } else if v4.is_multicast() {
        "is a multicast address"
    } else {
        "is outside the allowed local, private-network, and Tailscale ranges"
    };
    Err(disallowed_ip(IpAddr::V4(v4), why))
}

fn check_model_ipv6(v6: Ipv6Addr) -> SandyardResult<ModelPlace> {
    if v6 == Ipv6Addr::LOCALHOST {
        return Ok(ModelPlace::ThisComputer);
    }
    // Cloud metadata / internal service addresses sitting inside fc00::/7.
    let cloud_v6_metadata: [Ipv6Addr; 4] = [
        // fd00:ec2::254 (AWS EC2 metadata)
        Ipv6Addr::from([
            0xfd, 0x00, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54,
        ]),
        // fd00:ec2::23 (AWS EC2 time/metadata)
        Ipv6Addr::from([
            0xfd, 0x00, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x23,
        ]),
        // fd20:ce::254 (GCP IPv6 metadata)
        Ipv6Addr::from([
            0xfd, 0x20, 0x00, 0xce, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54,
        ]),
        // fd00:42::42 (Scaleway IPv6 metadata)
        Ipv6Addr::from([
            0xfd, 0x00, 0x00, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x42,
        ]),
    ];
    if cloud_v6_metadata.contains(&v6) {
        return Err(disallowed_ip(
            IpAddr::V6(v6),
            "is a cloud metadata address, not a model server address",
        ));
    }
    let segs = v6.segments();
    // Unique local addresses: fc00::/7.
    if (segs[0] & 0xfe00) == 0xfc00 {
        return Ok(ModelPlace::PrivateNetwork);
    }
    let why = if v6.is_unspecified() {
        "is an unspecified address"
    } else if v6.to_ipv4_mapped().is_some() {
        "is an IPv4-mapped IPv6 address (use the plain IPv4 address instead)"
    } else if (segs[0] & 0xffc0) == 0xfe80 {
        "is a link-local address"
    } else if v6.is_multicast() {
        "is a multicast address"
    } else {
        "is outside the allowed local, private-network, and Tailscale ranges"
    };
    Err(disallowed_ip(IpAddr::V6(v6), why))
}

fn disallowed_ip(ip: IpAddr, why: &str) -> Refusal {
    invalid_rules(format!("Model server address `{ip}` {why}.")).with_hint(
        "Use a numeric address on this computer (127.0.0.0/8, ::1), a private network \
         (10/8, 172.16/12, 192.168/16, fc00::/7), or Tailscale (100.64/10). \
         For a public server, use `sandyard key add`.",
    )
}

/// Parses `IP:PORT` (or `[IPv6]:PORT`) strictly as a numeric socket address and checks that its IP
/// is inside the permitted model-server ranges and its port is non-zero. Hostnames, schemes, paths,
/// whitespace, and IPv6 zone identifiers (`%...`) are refused.
pub fn parse_model_address(raw: &str) -> SandyardResult<(SocketAddr, ModelPlace)> {
    if raw.is_empty() || raw != raw.trim() {
        return Err(invalid_rules(format!(
            "Model server address must be a numeric `IP:PORT` (or `[IPv6]:PORT`) with no spaces: {}",
            escape_control_chars(raw, false)
        )));
    }
    if raw.contains('%') {
        return Err(invalid_rules(format!(
            "Model server address must not include an IPv6 zone identifier: {}",
            escape_control_chars(raw, false)
        ))
        .with_hint(
            "Use a plain numeric IPv6 address without `%`, such as `[fd00::1]:8443` or `[::1]:8443`.",
        ));
    }
    let addr: SocketAddr = raw.parse().map_err(|_| {
        invalid_rules(format!(
            "Model server address must be a numeric `IP:PORT` (or `[IPv6]:PORT`), not a name or URL: {}",
            escape_control_chars(raw, false)
        ))
        .with_hint(
            "Pass a numeric address and port such as `127.0.0.1:8443` or `[fd00::1]:8443`.",
        )
    })?;
    if let SocketAddr::V6(v6) = addr
        && v6.scope_id() != 0
    {
        return Err(invalid_rules(format!(
            "Model server address must not include an IPv6 zone identifier: {}",
            escape_control_chars(raw, false)
        )));
    }
    if addr.port() == 0 {
        return Err(invalid_rules(
            "Model server port must be between 1 and 65535, not 0.",
        ));
    }
    let place = check_model_ip(addr.ip())?;
    Ok((addr, place))
}

/// Validates one model identifier.
pub fn validate_model_id(id: &str) -> SandyardResult<()> {
    if id.is_empty() || id.len() > MAX_MODEL_ID_LEN {
        return Err(invalid_rules(format!(
            "A model ID must be between 1 and {MAX_MODEL_ID_LEN} bytes."
        )));
    }
    if id != id.trim() {
        return Err(invalid_rules(format!(
            "A model ID must not begin or end with whitespace: {}",
            escape_control_chars(id, false)
        )));
    }
    if id.chars().any(is_disallowed_model_char) {
        return Err(invalid_rules(format!(
            "A model ID must not contain control or invisible characters: {}",
            escape_control_chars(id, false)
        )));
    }
    Ok(())
}

fn is_disallowed_model_char(ch: char) -> bool {
    let code = ch as u32;
    code < 0x20
        || code == 0x7f
        || (0x80..=0x9f).contains(&code)
        || matches!(
            code,
            0x061c
                | 0x200b
                | 0x200e..=0x200f
                | 0x2028..=0x202e
                | 0x2060..=0x206f
                | 0xfeff
                | 0xe0000..=0xe0fff
        )
}

fn validate_model_ids(models: &[String]) -> SandyardResult<Vec<String>> {
    if models.is_empty() {
        return Err(invalid_rules("Give at least one `--model ID`."));
    }
    if models.len() > MAX_MODELS_PER_SERVER {
        return Err(invalid_rules(format!(
            "Give at most {MAX_MODELS_PER_SERVER} model IDs for one server."
        )));
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(models.len());
    for id in models {
        validate_model_id(id)?;
        if !seen.insert(id.as_str()) {
            return Err(invalid_rules(format!(
                "Model ID `{}` was given more than once.",
                escape_control_chars(id, false)
            )));
        }
        out.push(id.clone());
    }
    Ok(out)
}

/// Returns the expected path of the `models` directory (`~/.local/share/sandyard/models`).
pub fn models_dir_path(paths: &SandyardPaths) -> SandyardResult<PathBuf> {
    crate::secrets::data_subdir_path(paths, MODELS_DIR_NAME)
}

/// Adds or replaces a named model server in the owner's list.
pub fn run_model_add(
    paths: &SandyardPaths,
    name: &str,
    program: ModelProgram,
    address: &str,
    certificate: &Path,
    models: &[String],
    with_key: bool,
) -> SandyardResult<i32> {
    let mut stdin = io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map(File::from)
        .map_err(error)?;
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let interactive = io::stdin().is_terminal();
    run_model_add_inner(
        paths,
        name,
        program,
        address,
        certificate,
        models,
        with_key,
        interactive,
        &mut stdin,
        &mut stdout,
        &mut stderr,
        None,
        SaveHooks::default(),
    )
}

/// Test-only `sandyard model add` entry point with injectable I/O streams and `systemd-creds` path.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn run_model_add_with(
    paths: &SandyardPaths,
    name: &str,
    program: ModelProgram,
    address: &str,
    certificate: &Path,
    models: &[String],
    with_key: bool,
    interactive: bool,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    creds_bin: Option<&Path>,
) -> SandyardResult<()> {
    let code = run_model_add_inner(
        paths,
        name,
        program,
        address,
        certificate,
        models,
        with_key,
        interactive,
        stdin,
        stdout,
        stderr,
        creds_bin,
        SaveHooks::default(),
    )?;
    if code != 0 {
        return Err(Refusal::new(
            RefusalKind::OutputFailed,
            "Summary output could not be written after save completed.",
        ));
    }
    Ok(())
}

type IoStepHook = Box<dyn FnOnce() -> io::Result<()>>;
type StepHook = Box<dyn FnOnce() -> SandyardResult<()>>;
type BarrierHook = Box<dyn FnOnce()>;

#[derive(Default)]
struct SaveHooks {
    before_secret_rename: Option<IoStepHook>,
    after_secret_rename: Option<StepHook>,
    after_record_rename: Option<StepHook>,
}

/// Test-only `sandyard model add` entry point with hooks to simulate failures at each save step:
/// before secret rename, after secret rename, or after record rename.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn run_model_add_with_hooks(
    paths: &SandyardPaths,
    name: &str,
    program: ModelProgram,
    address: &str,
    certificate: &Path,
    models: &[String],
    with_key: bool,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    creds_bin: Option<&Path>,
    before_secret_rename: Option<IoStepHook>,
    after_secret_rename: Option<StepHook>,
    after_record_rename: Option<StepHook>,
) -> SandyardResult<i32> {
    run_model_add_inner(
        paths,
        name,
        program,
        address,
        certificate,
        models,
        with_key,
        false,
        stdin,
        stdout,
        stderr,
        creds_bin,
        SaveHooks {
            before_secret_rename,
            after_secret_rename,
            after_record_rename,
        },
    )
}

/// Removes a named model server, any leftover staging file, and any stored or leftover keys.
pub fn run_model_rm(paths: &SandyardPaths, name: &str) -> SandyardResult<i32> {
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    run_model_rm_inner(paths, name, &mut stdout, &mut stderr, None)
}

/// Test-only `sandyard model rm` entry point with injectable stdout.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn run_model_rm_with(
    paths: &SandyardPaths,
    name: &str,
    stdout: &mut dyn Write,
) -> SandyardResult<()> {
    let mut stderr = Vec::new();
    let code = run_model_rm_inner(paths, name, stdout, &mut stderr, None)?;
    if code != 0 {
        return Err(Refusal::new(
            RefusalKind::OutputFailed,
            "Summary output could not be written after removal completed.",
        ));
    }
    Ok(())
}

/// Test-only `sandyard model rm` entry point with a hook invoked between inspecting `models/` and
/// removing the secret, for barrier concurrency tests.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn run_model_rm_with_hook(
    paths: &SandyardPaths,
    name: &str,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    after_models_check: impl FnOnce() + 'static,
) -> SandyardResult<i32> {
    run_model_rm_inner(
        paths,
        name,
        stdout,
        stderr,
        Some(Box::new(after_models_check)),
    )
}

/// Lists all named model servers in plain text. Never reads or prints any key bytes.
pub fn run_model_ls(paths: &SandyardPaths) -> SandyardResult<()> {
    let mut stdout = io::stdout().lock();
    run_model_ls_inner(paths, &mut stdout)
}

/// Test-only `sandyard model ls` entry point with injectable stdout.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn run_model_ls_with(paths: &SandyardPaths, stdout: &mut dyn Write) -> SandyardResult<()> {
    run_model_ls_inner(paths, stdout)
}

/// Test-only `sandyard model ls` entry point with a hook invoked right after `models/` is observed
/// absent, before reading secrets, for barrier concurrency tests.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn run_model_ls_with_missing_dir_hook(
    paths: &SandyardPaths,
    stdout: &mut dyn Write,
    after_missing_models_dir: impl FnOnce() + 'static,
) -> SandyardResult<()> {
    let listed = listing_inner(paths, Some(Box::new(after_missing_models_dir)))?;
    write_model_listing(listed, stdout)
}

/// Loads and re-validates one named [`ModelServer`] from the owner's pinned store.
///
/// Refuses if the server is not in the list or if the file on disk was tampered with (symlink,
/// wrong permissions, unknown fields, disallowed address, mismatched certificate digest, or name
/// mismatch).
pub fn load_model_server(paths: &SandyardPaths, name: &str) -> SandyardResult<ModelServer> {
    validate_model_name(name)?;
    let (dir_path, Some(dir)) = open_existing_data_subdir(paths, MODELS_DIR_NAME, None)? else {
        return Err(missing_model_server(name));
    };
    let _lock = lock_models_shared(&dir, &dir_path)?;
    load_model_server_locked(&dir, &dir_path, name)
}

fn load_model_server_locked(
    dir: &File,
    dir_path: &Path,
    name: &str,
) -> SandyardResult<ModelServer> {
    let file_name = record_file_name(name);
    let file_path = dir_path.join(&file_name);
    let Some(file) = optional(dir, &file_name).map_err(at(&file_path))? else {
        return Err(missing_model_server(name));
    };
    read_and_validate_record_file(file, &file_path, name)
}

/// Dedicated hint when a named model server does not exist so preview can match start safely.
pub(crate) const MODEL_SERVER_MISSING_HINT: &str =
    "See the named servers with `sandyard model ls`.";

/// Dedicated hint when the `models/` store has a stray file or wrong permissions.
pub(crate) const MODEL_STORE_STRAY_HINT: &str = "Inspect `~/.local/share/sandyard/models` with `sandyard model ls` and remove or fix the \
     file named above.";

/// Prefix of the hint attached to damaged/wrong-mode model record files.
pub(crate) const MODEL_RECORD_DAMAGED_HINT_PREFIX: &str =
    "Remove the damaged record with `sandyard model rm ";

/// Loads one named [`ModelServer`] while validating the whole `models/` directory (so stray files
/// or wrong permissions in `models/` refuse and name the file on model-server starts and previews).
pub(crate) fn load_model_server_checked(
    paths: &SandyardPaths,
    name: &str,
) -> SandyardResult<ModelServer> {
    validate_model_name(name)?;
    with_model_servers_read_locked(paths, false, |servers| {
        servers
            .iter()
            .find(|s| s.name() == name)
            .cloned()
            .ok_or_else(|| missing_model_server(name))
    })
}

/// Runs `f` while holding the shared read lock on the owner's `models/` store, passing all
/// validated [`ModelServer`] records sorted by name. When `create_dir` is `true`, creates
/// `models/` first so the lock also coordinates with creation of the very first model record.
pub(crate) fn with_model_servers_read_locked<T>(
    paths: &SandyardPaths,
    create_dir: bool,
    f: impl FnOnce(&[ModelServer]) -> SandyardResult<T>,
) -> SandyardResult<T> {
    let (dir_path, dir) = if create_dir {
        ensure_data_subdir(paths, MODELS_DIR_NAME, None)?
    } else {
        let (dir_path, Some(dir)) = open_existing_data_subdir(paths, MODELS_DIR_NAME, None)? else {
            return f(&[]);
        };
        (dir_path, dir)
    };
    let _lock = lock_models_shared(&dir, &dir_path)?;
    let records = read_all_records_locked(&dir, &dir_path)?;
    let servers: Vec<ModelServer> = records.into_values().collect();
    f(&servers)
}

/// The hint of the refusal for a saved key that no request can use, by which a preview knows it.
pub(crate) const MODEL_KEY_UNUSABLE_HINT: &str =
    "No run with this model server starts until its key is stored again.";

/// Refuses a model server whose saved key no request can use, as far as `model ls` sees it
/// without decrypting. Under the lock of the models folder, so that a `model add` cannot come
/// between the record and its key.
pub(crate) fn require_usable_key(paths: &SandyardPaths, name: &str) -> SandyardResult<()> {
    let (dir_path, Some(dir)) = open_existing_data_subdir(paths, MODELS_DIR_NAME, None)? else {
        return Err(missing_model_server(name));
    };
    let _lock = lock_models_shared(&dir, &dir_path)?;
    let server = load_model_server_locked(&dir, &dir_path, name)?;
    let Some(key_id) = server.key_id.as_deref() else {
        return Ok(());
    };
    let slot = secret_slot_name(name, key_id);
    let keys = list_scoped_snapshot(paths, SecretScope::ModelServer)?;
    let why = if !keys.ok.contains(&slot) {
        "its secret is missing or damaged"
    } else if keys.plain.contains(&slot) {
        "it is not encrypted: it was stored before this computer could encrypt keys"
    } else {
        return Ok(());
    };
    let models: String = server
        .models()
        .iter()
        .map(|id| format!(" {}", crate::printed::name_option("--model", id)))
        .collect();
    let add = format!(
        "sandyard model add {} --server {} {} --certificate FILE{models} --key",
        crate::escape::shell_word(name),
        server.program(),
        crate::printed::name_option("--address", server.address().to_string()),
    );
    let fix = crate::printed::model_add_hint(
        name,
        format!("Store it again, with the file of the server's certificate: `{add}`"),
    );
    Err(Refusal::new(
        RefusalKind::MissingProtection,
        format!(
            "The key of model server `{name}` cannot be read ({why}). No request could use it, \
             so this run does not start. {fix}"
        ),
    )
    .with_hint(MODEL_KEY_UNUSABLE_HINT))
}

/// Loads and re-validates every [`ModelServer`] in the owner's pinned store, sorted by name.
/// Dot-prefixed staging leftovers from an interrupted `model add` are skipped.
pub fn load_model_servers(paths: &SandyardPaths) -> SandyardResult<Vec<ModelServer>> {
    with_model_servers_read_locked(paths, false, |servers| Ok(servers.to_vec()))
}

/// Reads the optional stored key/password for the server proved by `proved`.
///
/// Takes the shared lock of the models directory, re-verifies that the server's stored record has
/// not changed (address, certificate, models, `has_key`, `key_id`), reads the bound secret slot
/// `model-server.<name>.<key_id>`, and verifies that the address, certificate SHA-256, and random
/// `key_id` inside the secret match `proved.server()`.
pub fn read_model_server_key(
    paths: &SandyardPaths,
    proved: &connect::ModelTlsStream,
) -> SandyardResult<Option<SecretBytes>> {
    read_model_server_key_inner(paths, proved.server(), None)
}

#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn read_model_server_key_with(
    paths: &SandyardPaths,
    proved: &connect::ModelTlsStream,
    creds_bin: Option<&Path>,
) -> SandyardResult<Option<SecretBytes>> {
    read_model_server_key_inner(paths, proved.server(), creds_bin)
}

#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn read_model_server_key_for_server_with(
    paths: &SandyardPaths,
    server: &ModelServer,
    creds_bin: Option<&Path>,
) -> SandyardResult<Option<SecretBytes>> {
    read_model_server_key_inner(paths, server, creds_bin)
}

fn read_model_server_key_inner(
    paths: &SandyardPaths,
    server: &ModelServer,
    creds_bin: Option<&Path>,
) -> SandyardResult<Option<SecretBytes>> {
    // Capture the encrypted secret bytes under the shared `models/` lock, then release the lock
    // BEFORE running `systemd-creds decrypt` so a slow decrypt never blocks `model add` or `rm`.
    let captured = {
        let (dir_path, Some(dir)) = open_existing_data_subdir(paths, MODELS_DIR_NAME, None)? else {
            return Err(missing_model_server(&server.name));
        };
        let _lock = lock_models_shared(&dir, &dir_path)?;
        let current = load_model_server_locked(&dir, &dir_path, &server.name)?;
        verify_server_matches(&current, server, MatchContext::AfterGreeting)?;
        if !server.has_key {
            return Ok(None);
        }
        let Some(key_id) = server.key_id.as_deref() else {
            return Err(invalid_rules(format!(
                "Model server `{}` is missing its key identifier.",
                server.name
            )));
        };
        let slot = secret_slot_name(&server.name, key_id);
        capture_scoped_secret(paths, SecretScope::ModelServer, &slot)?.ok_or_else(|| {
            Refusal::new(
                RefusalKind::MissingProtection,
                format!(
                    "No stored key was found for model server `{}`.",
                    server.name
                ),
            )
            .with_hint(crate::printed::model_add_hint(
                &server.name,
                format!(
                    "Retry the command, or repeat `sandyard model add {} --server PROGRAM \
                     --address IP:PORT --certificate FILE --model ID ... --key` with every model \
                     if the key is still needed.",
                    server.name
                ),
            ))
        })?
    };
    let bin = creds_bin.unwrap_or_else(|| Path::new(SYSTEMD_CREDS_BIN));
    let (_, raw) = captured.decode(bin, false)?;
    decode_bound_key(&raw, server).map(Some)
}

#[derive(Clone, Copy)]
enum MatchContext {
    BeforeConnect,
    AfterGreeting,
}

pub(crate) fn verify_server_unchanged(
    paths: &SandyardPaths,
    expected: &ModelServer,
) -> SandyardResult<()> {
    let current = load_model_server(paths, expected.name())?;
    verify_server_matches(&current, expected, MatchContext::BeforeConnect)
}

/// The refusal of a start whose first message names a model server that is no longer the saved one.
pub(crate) fn changed_while_starting(name: &str) -> Refusal {
    Refusal::new(
        RefusalKind::YardBusy,
        format!("The model server `{name}` was changed while this run started."),
    )
    .with_hint("Start it again.")
}

fn verify_server_matches(
    current: &ModelServer,
    expected: &ModelServer,
    context: MatchContext,
) -> SandyardResult<()> {
    if current.address() != expected.address()
        || current.program() != expected.program()
        || !ct_bytes_eq(current.certificate_der(), expected.certificate_der())
        || current.has_key() != expected.has_key()
        || current.models() != expected.models()
        || current.key_id != expected.key_id
    {
        let message = match context {
            MatchContext::BeforeConnect => format!(
                "Model server `{}` changed in the owner's list since it was loaded; no connection \
                 was allowed.",
                expected.name()
            ),
            MatchContext::AfterGreeting => format!(
                "Model server `{}` changed in the owner's list after the greeting; the stored key \
                 was withheld.",
                expected.name()
            ),
        };
        return Err(Refusal::new(RefusalKind::InvalidRules, message)
            .with_hint("Reload the model server list or restart the yard."));
    }
    Ok(())
}

fn generate_key_id() -> SandyardResult<String> {
    let mut bytes = [0u8; KEY_ID_BYTES];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|e| {
            Refusal::new(
                RefusalKind::InternalError,
                format!("Could not read random bytes for model server key identifier: {e}"),
            )
        })?;
    Ok(hex_lower(&bytes))
}

fn is_valid_key_id(id: &str) -> bool {
    id.len() == KEY_ID_BYTES * 2 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn encode_bound_key(
    address: SocketAddr,
    certificate_sha256: &str,
    key_id: &str,
    key: &SecretBytes,
) -> SandyardResult<SecretBytes> {
    if !is_sendable_key(key.as_bytes()) {
        return Err(invalid_rules(
            "A model server key must contain visible ASCII characters with no spaces.",
        ));
    }
    let header = format!(
        "{BOUND_KEY_HEADER}\naddress={address}\ncertificate_sha256={certificate_sha256}\nkey_id={key_id}\nkey="
    );
    let total = header.len() + key.len();
    if total > MAX_SECRET_BYTES {
        return Err(invalid_rules(format!(
            "Model server key with its binding header exceeds the {MAX_SECRET_BYTES}-byte limit."
        )));
    }
    let mut buf = Vec::with_capacity(total);
    buf.extend_from_slice(header.as_bytes());
    buf.extend_from_slice(key.as_bytes());
    Ok(SecretBytes::new(buf))
}

fn decode_bound_key(raw: &SecretBytes, server: &ModelServer) -> SandyardResult<SecretBytes> {
    let mismatch = || {
        invalid_rules(format!(
            "The stored key for model server `{}` does not match the saved record (`{}` / \
             sha256:{}); nothing was sent.",
            server.name, server.address, server.certificate_sha256
        ))
        .with_hint(crate::printed::model_add_hint(
            &server.name,
            format!(
                "Repeat `sandyard model add {} --server PROGRAM --address IP:PORT --certificate \
                 FILE --model ID ... --key` to repair it, or remove it with `{}`.",
                server.name,
                crate::printed::model_rm(&server.name)
            ),
        ))
    };
    let Some(expected_key_id) = server.key_id.as_deref() else {
        return Err(mismatch());
    };
    let text = std::str::from_utf8(raw.as_bytes()).map_err(|_| mismatch())?;
    let mut lines = text.split('\n');
    let Some(header) = lines.next() else {
        return Err(mismatch());
    };
    let Some(addr_line) = lines.next() else {
        return Err(mismatch());
    };
    let Some(sha_line) = lines.next() else {
        return Err(mismatch());
    };
    let Some(id_line) = lines.next() else {
        return Err(mismatch());
    };
    let Some(key_line) = lines.next() else {
        return Err(mismatch());
    };
    if lines.next().is_some() || header != BOUND_KEY_HEADER {
        return Err(mismatch());
    }
    let Some(bound_addr) = addr_line.strip_prefix("address=") else {
        return Err(mismatch());
    };
    let Some(bound_sha) = sha_line.strip_prefix("certificate_sha256=") else {
        return Err(mismatch());
    };
    let Some(bound_id) = id_line.strip_prefix("key_id=") else {
        return Err(mismatch());
    };
    let Some(key_str) = key_line.strip_prefix("key=") else {
        return Err(mismatch());
    };
    if bound_addr != server.address.to_string()
        || !ct_bytes_eq(bound_sha.as_bytes(), server.certificate_sha256.as_bytes())
        || !ct_bytes_eq(bound_id.as_bytes(), expected_key_id.as_bytes())
        || !is_sendable_key(key_str.as_bytes())
    {
        return Err(mismatch());
    }
    Ok(SecretBytes::new(key_str.as_bytes().to_vec()))
}

fn missing_model_server(name: &str) -> Refusal {
    invalid_rules(format!("No model server named `{name}`.")).with_hint(MODEL_SERVER_MISSING_HINT)
}

fn record_file_name(name: &str) -> String {
    format!("{name}.json")
}

fn staging_temp_name(name: &str) -> String {
    format!(".{name}.json.tmp")
}

fn secret_slot_name(name: &str, key_id: &str) -> String {
    format!("{name}.{key_id}")
}

fn split_model_secret_slot(unscoped: &str) -> (&str, Option<&str>) {
    if let Some((prefix, suffix)) = unscoped.rsplit_once('.')
        && is_valid_key_id(suffix)
    {
        (prefix, Some(suffix))
    } else {
        (unscoped, None)
    }
}

fn remove_model_secrets(
    paths: &SandyardPaths,
    name: &str,
    keep_key_id: Option<&str>,
) -> SandyardResult<bool> {
    remove_scoped_matching(paths, SecretScope::ModelServer, |unscoped, is_temp| {
        let (entry_name, entry_id) = split_model_secret_slot(unscoped);
        if entry_name != name {
            return false;
        }
        if is_temp {
            return true;
        }
        match keep_key_id {
            Some(keep) => entry_id != Some(keep),
            None => true,
        }
    })
}

fn post_rename_sync_refusal(name: &str, err: Refusal) -> Refusal {
    Refusal::new(
        err.kind,
        format!(
            "Model server `{name}` was saved and is already visible, but syncing the models \
             folder failed ({}). The change may be lost at a power cut.",
            err.message
        ),
    )
    .with_hint("Check the saved list with `sandyard model ls` and repeat the save if needed.")
}

fn remove_one_secret_slot(paths: &SandyardPaths, slot: &str) {
    let _ = remove_scoped_matching(paths, SecretScope::ModelServer, |unscoped, _| {
        unscoped == slot
    });
}

#[allow(clippy::too_many_arguments)]
fn run_model_add_inner(
    paths: &SandyardPaths,
    name: &str,
    program: ModelProgram,
    address: &str,
    certificate: &Path,
    models: &[String],
    with_key: bool,
    interactive: bool,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    creds_bin: Option<&Path>,
    hooks: SaveHooks,
) -> SandyardResult<i32> {
    validate_new_model_name(name)?;
    let (addr, place) = parse_model_address(address)?;
    let validated_models = validate_model_ids(models)?;
    let cert = read_and_parse_certificate_file(certificate)?;

    // Prepare (and encrypt via `systemd-creds --user` when available) OUTSIDE all store locks,
    // under a fresh per-save name `model-server.<name>.<key_id>`. Existing records and keys are
    // untouched and other commands (`key revoke`, `key grant`, `key ls`) never wait on encryption.
    let prepared_key = if with_key {
        make_process_non_dumpable()?;
        let key = read_key_from_stdin_with_prompt(
            "Enter model server key: ",
            interactive,
            stdin,
            stderr,
        )?;
        let id = generate_key_id()?;
        let encoded_key = encode_bound_key(addr, &cert.sha256_hex, &id, &key)?;
        let slot = secret_slot_name(name, &id);
        let bin = creds_bin.unwrap_or_else(|| Path::new(SYSTEMD_CREDS_BIN));
        let prepared = prepare_scoped_secret(
            paths,
            SecretScope::ModelServer,
            &slot,
            encoded_key.as_bytes(),
            bin,
        )?;
        Some((id, slot, prepared))
    } else {
        None
    };

    let file_name = record_file_name(name);
    let record = StoredModelRecord {
        schema_version: STORE_SCHEMA_VERSION,
        name: name.to_owned(),
        program: Some(program.as_str().to_owned()),
        address: addr.to_string(),
        certificate_pem: cert.pem.clone(),
        certificate_sha256: cert.sha256_hex.clone(),
        models: validated_models.clone(),
        has_key: with_key,
        key_id: prepared_key.as_ref().map(|(id, _, _)| id.clone()),
    };
    let encoded = serde_json::to_vec_pretty(&record).map_err(|e| {
        Refusal::new(
            RefusalKind::InternalError,
            format!("Could not serialize model server record: {e}"),
        )
    })?;

    let mut storage_mode: Option<StorageMode> = None;
    let mut cleanup_warning: Option<String> = None;

    // Hold the exclusive `models/` lock across commit, then release it BEFORE writing the summary
    // receipt. The atomic rename of `models/<name>.json` is the single commit point: before it,
    // any previous record and its own key slot remain untouched; after it, the new pair is live
    // and cleaning older slots is best-effort and never turns a completed save into a refusal.
    {
        let (dir_path, dir) = ensure_data_subdir(paths, MODELS_DIR_NAME, None)?;
        let _lock = lock_models_exclusive(&dir, &dir_path)?;

        if let Some((id, slot, prepared)) = prepared_key {
            let commit_res = {
                #[cfg(any(test, debug_assertions))]
                if hooks.before_secret_rename.is_some() || hooks.after_secret_rename.is_some() {
                    let before = hooks.before_secret_rename;
                    let after = hooks.after_secret_rename;
                    commit_prepared_scoped_secret_with_hooks(
                        paths,
                        &prepared,
                        false,
                        || match before {
                            Some(f) => f(),
                            None => Ok(()),
                        },
                        || match after {
                            Some(f) => f(),
                            None => Ok(()),
                        },
                    )
                } else {
                    commit_prepared_scoped_secret(paths, &prepared, false)
                }
                #[cfg(not(any(test, debug_assertions)))]
                {
                    let _ = (hooks.before_secret_rename, hooks.after_secret_rename);
                    commit_prepared_scoped_secret(paths, &prepared, false)
                }
            };
            let mode = commit_res?;
            storage_mode = Some(mode);

            if let Err(err) =
                write_atomic_locked(&dir, &dir_path, &file_name, &encoded, true, || Ok(()))
            {
                // `commit_res` succeeded with `replace_existing = false`, so this attempt
                // published `slot` itself and may clean it now that the record rename failed.
                remove_one_secret_slot(paths, &slot);
                return Err(err);
            }

            if let Some(hook) = hooks.after_record_rename {
                hook().map_err(|err| post_rename_sync_refusal(name, err))?;
            }
            sync_dir_fd(&dir, &dir_path).map_err(|err| post_rename_sync_refusal(name, err))?;

            if let Err(err) = remove_model_secrets(paths, name, Some(&id)) {
                cleanup_warning = Some(err.message);
            }
        } else {
            write_atomic_locked(&dir, &dir_path, &file_name, &encoded, true, || Ok(()))?;
            if let Some(hook) = hooks.after_record_rename {
                hook().map_err(|err| post_rename_sync_refusal(name, err))?;
            }
            sync_dir_fd(&dir, &dir_path).map_err(|err| post_rename_sync_refusal(name, err))?;
            // Only touches `secrets/` if leftover keys for `name` actually exist, and never turns
            // a finished keyless save into a refusal.
            if let Err(err) = remove_model_secrets(paths, name, None) {
                cleanup_warning = Some(err.message);
            }
        }
    }

    if let Some(warn) = cleanup_warning {
        let _ = writeln!(
            stderr,
            "sandyard: warning: Model server {name} was saved, but removing leftover key(s) did \
             not finish ({warn}).\n  Hint: Check with `sandyard model ls`; the next `add` or `rm` \
             cleans unused leftovers."
        );
        let _ = stderr.flush();
    }

    let expired = is_expired_at(cert.not_after_unix, now_unix_secs());
    let receipt = writeln!(stdout, "Model server {name} saved.")
        .and_then(|()| writeln!(stdout, "  Program:     {program} (as you named it)"))
        .and_then(|()| writeln!(stdout, "  Address:     {addr} ({place})"))
        .and_then(|()| writeln!(stdout, "  Models:      {}", validated_models.join(", ")))
        .and_then(|()| writeln!(stdout, "  Certificate: sha256:{}", cert.sha256_hex))
        .and_then(|()| {
            if expired {
                writeln!(stdout, "  Expires:     {} (expired)", cert.expires_at)?;
                writeln!(
                    stdout,
                    "Note: this certificate expired on {}. Pinning still checks its exact bytes \
                     and key.",
                    cert.expires_at
                )
            } else {
                writeln!(stdout, "  Expires:     {}", cert.expires_at)
            }
        })
        .and_then(|()| match storage_mode {
            Some(StorageMode::SystemdCredsUser) => {
                writeln!(
                    stdout,
                    "  Key:         stored (encrypted with systemd-creds)"
                )
            }
            Some(StorageMode::PrivateFile) => {
                writeln!(stdout, "  Key:         stored (private 0600 file)")
            }
            None => writeln!(stdout, "  Key:         none"),
        })
        .and_then(|()| stdout.flush());
    if let Err(e) = receipt {
        let _ = writeln!(
            stderr,
            "sandyard: warning: Model server {name} was saved, but the summary could not be \
             written: {e}.\n  Hint: Check the list with `sandyard model ls`."
        );
        let _ = stderr.flush();
        return Ok(REFUSAL_EXIT_CODE);
    }
    Ok(0)
}

fn run_model_rm_inner(
    paths: &SandyardPaths,
    name: &str,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    after_models_check: Option<BarrierHook>,
) -> SandyardResult<i32> {
    validate_model_name(name)?;

    // Always create and exclusively lock `models/` before inspecting either store so a first-ever
    // `model add` and `model rm` of the same name serialize cleanly.
    {
        let (dir_path, dir) = ensure_data_subdir(paths, MODELS_DIR_NAME, None)?;
        let _lock = lock_models_exclusive(&dir, &dir_path)?;

        let file_name = record_file_name(name);
        let temp_name = staging_temp_name(name);
        let has_record = dir_entry_exists(&dir, &dir_path, &file_name)?;
        let has_temp = dir_entry_exists(&dir, &dir_path, &temp_name)?;

        if let Some(hook) = after_models_check {
            hook();
        }

        // Remove every active, leftover, wrong-mode, or half-written `.tmp` secret for `name`.
        let removed_secret = remove_model_secrets(paths, name, None)?;

        if !has_record && !has_temp && !removed_secret {
            return Err(missing_model_server(name));
        }

        if has_record {
            let file_path = dir_path.join(&file_name);
            remove_child(&dir, Path::new(&file_name)).map_err(at(&file_path))?;
        }
        if has_temp {
            remove_leftover(&dir, &dir_path, &temp_name)?;
        }
        if has_record || has_temp {
            sync_dir_fd(&dir, &dir_path).map_err(|err| {
                Refusal::new(
                    err.kind,
                    format!(
                        "Model server `{name}` was removed and the change is already visible, but \
                         syncing the models folder failed ({}). The removal may be lost at a \
                         power cut.",
                        err.message
                    ),
                )
                .with_hint("Check the list with `sandyard model ls`.")
            })?;
        }
    }

    if let Err(e) = writeln!(stdout, "Model server {name} removed.").and_then(|()| stdout.flush()) {
        let _ = writeln!(
            stderr,
            "sandyard: warning: Model server {name} was removed, but the summary could not be \
             written: {e}.\n  Hint: Check the list with `sandyard model ls`."
        );
        let _ = stderr.flush();
        return Ok(REFUSAL_EXIT_CODE);
    }
    Ok(0)
}

pub(crate) fn listing(paths: &SandyardPaths) -> SandyardResult<ModelListing> {
    listing_inner(paths, None)
}

fn empty_row(name: String, state: &'static str, has_key: bool) -> ModelRow {
    ModelRow {
        name,
        state,
        program: None,
        address: None,
        place: None,
        models: Vec::new(),
        certificate_sha256: None,
        certificate_expires_at: None,
        certificate_expired: None,
        has_key,
    }
}

fn record_row(server: &ModelServer, state: &'static str, has_key: bool, now: i64) -> ModelRow {
    ModelRow {
        name: server.name.clone(),
        state,
        program: Some(server.program),
        address: Some(server.address.to_string()),
        place: Some(server.place),
        models: server.models.clone(),
        certificate_sha256: Some(server.certificate_sha256.clone()),
        certificate_expires_at: Some(server.certificate_expires_at.clone()),
        certificate_expired: Some(is_expired_at(server.certificate_not_after_unix, now)),
        has_key,
    }
}

fn read_locked_listing(
    paths: &SandyardPaths,
    dir: &File,
    dir_path: &Path,
) -> SandyardResult<(ListingRecords, ScopedSecretSnapshot)> {
    let _lock = lock_models_shared(dir, dir_path)?;
    let records = read_records_for_listing_locked(dir, dir_path)?;
    let snap = list_scoped_snapshot(paths, SecretScope::ModelServer)?;
    Ok((records, snap))
}

fn listing_inner(
    paths: &SandyardPaths,
    after_missing_models_dir: Option<BarrierHook>,
) -> SandyardResult<ModelListing> {
    let ((records, mut damaged_reasons, skipped_entries), snapshot) = {
        let (dir_path, dir_opt) = open_existing_data_subdir(paths, MODELS_DIR_NAME, None)?;
        if let Some(dir) = dir_opt {
            read_locked_listing(paths, &dir, &dir_path)?
        } else {
            if let Some(hook) = after_missing_models_dir {
                hook();
            }
            let snap = list_scoped_snapshot(paths, SecretScope::ModelServer)?;
            // If `models/` appeared while we read the secret store (first-ever `model add` racing
            // with `model ls`), re-read both stores together under the shared `models/` lock so
            // `ls` never reports a spurious `orphan-key`.
            let (retry_path, retry_dir) = open_existing_data_subdir(paths, MODELS_DIR_NAME, None)?;
            if let Some(dir) = retry_dir {
                read_locked_listing(paths, &dir, &retry_path)?
            } else {
                ((BTreeMap::new(), BTreeMap::new(), Vec::new()), snap)
            }
        }
    };

    let mut ok_by_server: BTreeMap<String, BTreeSet<Option<String>>> = BTreeMap::new();
    let mut plain_by_server: BTreeMap<String, BTreeSet<Option<String>>> = BTreeMap::new();
    let mut bad_by_server: BTreeMap<String, BTreeMap<Option<String>, String>> = BTreeMap::new();
    for slot in snapshot.ok {
        let (name, id) = split_model_secret_slot(&slot);
        ok_by_server
            .entry(name.to_owned())
            .or_default()
            .insert(id.map(str::to_owned));
    }
    for slot in snapshot.plain {
        let (name, id) = split_model_secret_slot(&slot);
        plain_by_server
            .entry(name.to_owned())
            .or_default()
            .insert(id.map(str::to_owned));
    }
    for (slot, reason) in snapshot.damaged {
        let (name, id) = split_model_secret_slot(&slot);
        bad_by_server
            .entry(name.to_owned())
            .or_default()
            .insert(id.map(str::to_owned), reason);
    }

    let now = now_unix_secs();
    let mut all_names: BTreeSet<String> = records.keys().cloned().collect();
    all_names.extend(damaged_reasons.keys().cloned());
    all_names.extend(ok_by_server.keys().cloned());
    all_names.extend(bad_by_server.keys().cloned());

    let mut leftover_keys: BTreeMap<String, usize> = BTreeMap::new();
    let mut servers = Vec::with_capacity(all_names.len());

    for name in all_names {
        let ok_marks = ok_by_server.get(&name);
        let plain_marks = plain_by_server.get(&name);
        let bad_marks = bad_by_server.get(&name);
        let has_any_ok = ok_marks.is_some_and(|s| !s.is_empty());

        if damaged_reasons.contains_key(&name) {
            servers.push(empty_row(name, "damaged", has_any_ok));
        } else if let Some(server) = records.get(&name) {
            if server.has_key {
                let active = server.key_id.clone();
                let leftovers = ok_marks
                    .map(|s| s.iter().filter(|m| **m != active).count())
                    .unwrap_or(0)
                    + bad_marks
                        .map(|m| m.keys().filter(|k| **k != active).count())
                        .unwrap_or(0);
                if leftovers > 0 {
                    leftover_keys.insert(name.clone(), leftovers);
                }
                if let Some(reason) = bad_marks.and_then(|m| m.get(&active)) {
                    damaged_reasons.insert(
                        name.clone(),
                        format!("stored key file is unusable ({reason})"),
                    );
                    servers.push(empty_row(name, "damaged", false));
                } else {
                    let active_ok = ok_marks.is_some_and(|s| s.contains(&active));
                    let active_plain = plain_marks.is_some_and(|s| s.contains(&active));
                    let state = if !active_ok {
                        "missing-key"
                    } else if active_plain {
                        "not-encrypted"
                    } else {
                        "ready"
                    };
                    servers.push(record_row(server, state, active_ok, now));
                }
            } else {
                let leftovers = ok_marks.map(BTreeSet::len).unwrap_or(0)
                    + bad_marks.map(BTreeMap::len).unwrap_or(0);
                if leftovers > 0 {
                    leftover_keys.insert(name.clone(), leftovers);
                }
                servers.push(record_row(server, "ready", false, now));
            }
        } else if !has_any_ok && let Some(reason) = bad_marks.and_then(|m| m.values().next()) {
            damaged_reasons.insert(
                name.clone(),
                format!("stored key file is unusable ({reason})"),
            );
            servers.push(empty_row(name, "damaged", false));
        } else {
            servers.push(empty_row(name, "orphan-key", has_any_ok));
        }
    }

    Ok(ModelListing {
        servers,
        damaged_reasons,
        leftover_keys,
        skipped_entries,
    })
}

fn run_model_ls_inner(paths: &SandyardPaths, stdout: &mut dyn Write) -> SandyardResult<()> {
    let listed = listing(paths)?;
    write_model_listing(listed, stdout)
}

fn write_model_listing(listed: ModelListing, stdout: &mut dyn Write) -> SandyardResult<()> {
    let ModelListing {
        servers,
        damaged_reasons,
        leftover_keys,
        skipped_entries,
    } = listed;
    if servers.is_empty() {
        writeln!(stdout, "No model servers.").map_err(output_failed)?;
    }
    for row in &servers {
        if row.state == "damaged" {
            let reason = damaged_reasons
                .get(&row.name)
                .map(|s| escape_control_chars(s, false))
                .unwrap_or_else(|| "record is unreadable".to_owned());
            writeln!(stdout, "{}  [damaged]", row.name)
                .and_then(|()| writeln!(stdout, "  Reason:      {reason}"))
                .and_then(|()| {
                    let again = if validate_new_model_name(&row.name).is_ok() {
                        "and add it again."
                    } else {
                        "and add it again under a new name."
                    };
                    writeln!(
                        stdout,
                        "  Remove it with `{}` {again} {DAMAGED_RECORD_READY_NOTE}",
                        crate::printed::model_rm(&row.name)
                    )
                })
                .map_err(output_failed)?;
            continue;
        }
        let addr = row.address.as_deref().unwrap_or("-");
        let place = row.place.map(|p| format!(" ({p})")).unwrap_or_default();
        let models = if row.models.is_empty() {
            "-".to_owned()
        } else {
            row.models
                .iter()
                .map(|m| escape_control_chars(m, false))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let key_note = match (row.state, row.has_key) {
            ("missing-key", _) => "missing",
            ("not-encrypted", _) => "not encrypted",
            ("orphan-key", _) => "orphan secret",
            (_, true) => "stored",
            (_, false) => "none",
        };
        writeln!(stdout, "{}  [{}]", row.name, row.state)
            .and_then(|()| match row.program {
                Some(program) => writeln!(stdout, "  Program:     {program} (as you named it)"),
                None => Ok(()),
            })
            .and_then(|()| writeln!(stdout, "  Address:     {addr}{place}"))
            .and_then(|()| writeln!(stdout, "  Models:      {models}"))
            .and_then(|()| {
                if let Some(sha) = &row.certificate_sha256 {
                    writeln!(stdout, "  Certificate: sha256:{sha}")?;
                }
                if let Some(exp) = &row.certificate_expires_at {
                    if row.certificate_expired == Some(true) {
                        writeln!(stdout, "  Expires:     {exp} (expired)")?;
                    } else {
                        writeln!(stdout, "  Expires:     {exp}")?;
                    }
                }
                writeln!(stdout, "  Key:         {key_note}")?;
                if let Some(&count) = leftover_keys.get(&row.name) {
                    writeln!(
                        stdout,
                        "  Leftover:    {count} unused key file(s) from an earlier save (cleaned \
                         on next add or rm)"
                    )?;
                }
                Ok(())
            })
            .map_err(output_failed)?;
    }
    for entry in skipped_entries {
        writeln!(
            stdout,
            "Note: skipped unexpected entry in models directory: {}",
            escape_control_chars(&entry, false)
        )
        .map_err(output_failed)?;
    }
    stdout.flush().map_err(output_failed)
}

fn output_failed(e: io::Error) -> Refusal {
    Refusal::new(
        RefusalKind::OutputFailed,
        format!("Could not write output: {e}."),
    )
}

// ---------------------------------------------------------------------------
// Store locking and pinned record reads
// ---------------------------------------------------------------------------

struct ModelsLock {
    file: File,
}

impl Drop for ModelsLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn lock_models_dir(dir: &File, dir_path: &Path, shared: bool) -> SandyardResult<ModelsLock> {
    private(dir).map_err(at(dir_path))?;
    let file = File::open(pinned(dir))
        .map_err(error)
        .map_err(at(dir_path))?;
    let deadline = Instant::now() + LOCK_TIMEOUT;
    loop {
        let tried = if shared {
            file.try_lock_shared()
        } else {
            file.try_lock()
        };
        match tried {
            Ok(()) => return Ok(ModelsLock { file }),
            Err(std::fs::TryLockError::Error(e)) => return Err(error(e)),
            Err(std::fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(LOCK_POLL_INTERVAL);
            }
            Err(_) => {
                return Err(Refusal::new(
                    RefusalKind::YardBusy,
                    "Another command of Sandyard still uses the list of model servers.",
                )
                .with_hint("Try again in a moment."));
            }
        }
    }
}

fn lock_models_exclusive(dir: &File, dir_path: &Path) -> SandyardResult<ModelsLock> {
    lock_models_dir(dir, dir_path, false)
}

fn lock_models_shared(dir: &File, dir_path: &Path) -> SandyardResult<ModelsLock> {
    lock_models_dir(dir, dir_path, true)
}

fn dir_entry_exists(dir: &File, dir_path: &Path, entry: &str) -> SandyardResult<bool> {
    let list = names(dir).map_err(at(dir_path))?;
    Ok(list.iter().any(|n| n == entry))
}

fn read_all_records_locked(
    dir: &File,
    dir_path: &Path,
) -> SandyardResult<BTreeMap<String, ModelServer>> {
    private(dir).map_err(|e| {
        Refusal::new(
            e.kind,
            format!("Model servers folder is not private: {}", e.message),
        )
        .with_hint(MODEL_STORE_STRAY_HINT)
    })?;
    let mut out = BTreeMap::new();
    for entry in names(dir).map_err(at(dir_path))? {
        if entry.starts_with('.') {
            continue;
        }
        let file_path = dir_path.join(&entry);
        let Some(name) = entry
            .strip_suffix(".json")
            .filter(|name| validate_model_name(name).is_ok())
        else {
            return Err(refuse(format!(
                "Unexpected file `{}` in model servers directory.",
                escape_control_chars(&entry, false)
            ))
            .with_hint(MODEL_STORE_STRAY_HINT));
        };
        let file = child(dir, Path::new(&entry)).map_err(|e| {
            let r = error(e);
            Refusal::new(
                r.kind,
                format!(
                    "Model server file `{}` cannot be opened: {}",
                    escape_control_chars(&entry, false),
                    r.message
                ),
            )
            .with_hint(MODEL_STORE_STRAY_HINT)
        })?;
        let server = read_and_validate_record_file(file, &file_path, name)?;
        out.insert(name.to_owned(), server);
    }
    Ok(out)
}

type ListingRecords = (
    BTreeMap<String, ModelServer>,
    BTreeMap<String, String>,
    Vec<String>,
);

/// Lists all valid records and collects damaged `<name>.json` reasons and unexpected filenames so
/// one damaged or stray file never hides healthy servers in `sandyard model ls`.
fn read_records_for_listing_locked(dir: &File, dir_path: &Path) -> SandyardResult<ListingRecords> {
    private(dir).map_err(at(dir_path))?;
    let mut ok = BTreeMap::new();
    let mut damaged = BTreeMap::new();
    let mut skipped = Vec::new();
    for entry in names(dir).map_err(at(dir_path))? {
        if entry.starts_with('.') {
            continue;
        }
        let Some(name) = entry.strip_suffix(".json") else {
            skipped.push(entry);
            continue;
        };
        if validate_model_name(name).is_err() {
            skipped.push(entry);
            continue;
        }
        let file_path = dir_path.join(&entry);
        match child(dir, Path::new(&entry))
            .map_err(error)
            .map_err(at(&file_path))
            .and_then(|file| read_and_validate_record_file(file, &file_path, name))
        {
            Ok(server) => {
                ok.insert(name.to_owned(), server);
            }
            Err(err) => {
                damaged.insert(name.to_owned(), err.message);
            }
        }
    }
    Ok((ok, damaged, skipped))
}

const DAMAGED_RECORD_READY_NOTE: &str = "Before removing, make sure you can supply the address, \
    all model IDs, the certificate and any key again. Removal deletes the saved settings and any \
    stored key. These may be your only copies.";

fn read_and_validate_record_file(
    file: File,
    file_path: &Path,
    expected_name: &str,
) -> SandyardResult<ModelServer> {
    let again = if validate_new_model_name(expected_name).is_ok() {
        "and add it again."
    } else {
        "and add it again under a new name."
    };
    let rm_hint = format!(
        "Remove the damaged record with `{}` {again} {DAMAGED_RECORD_READY_NOTE}",
        crate::printed::model_rm(expected_name)
    );
    let shown_file = escape_control_chars(&record_file_name(expected_name), false);
    let m = regular(&file).map_err(|e| {
        Refusal::new(
            e.kind,
            format!(
                "Model server file `{shown_file}` is not usable: {}",
                e.message
            ),
        )
        .with_hint(rm_hint.clone())
    })?;
    if m.len() > MAX_RECORD_FILE_BYTES {
        return Err(
            at(file_path)(refuse("model server record is larger than 128 KiB")).with_hint(rm_hint),
        );
    }
    let reader = File::open(pinned(&file))
        .map_err(error)
        .map_err(at(file_path))
        .map_err(|e| e.with_hint(rm_hint.clone()))?;
    let bytes = read_whole(reader, MAX_RECORD_FILE_BYTES + 1)
        .map_err(error)
        .map_err(at(file_path))
        .map_err(|e| e.with_hint(rm_hint.clone()))?;
    if bytes.len() as u64 > MAX_RECORD_FILE_BYTES {
        return Err(
            at(file_path)(refuse("model server record is larger than 128 KiB")).with_hint(rm_hint),
        );
    }
    let record: StoredModelRecord = serde_json::from_slice(&bytes).map_err(|e| {
        invalid_rules(format!(
            "Model server record `{expected_name}` is damaged: {}",
            escape_control_chars(&e.to_string(), false)
        ))
        .with_hint(rm_hint.clone())
    })?;
    if record.schema_version != STORE_SCHEMA_VERSION {
        return Err(invalid_rules(format!(
            "Model server record `{expected_name}` has unsupported version {}.",
            record.schema_version
        ))
        .with_hint(rm_hint));
    }
    if record.name != expected_name {
        return Err(invalid_rules(format!(
            "Model server record `{expected_name}` names `{}` instead.",
            escape_control_chars(&record.name, false)
        ))
        .with_hint(rm_hint));
    }
    validate_model_name(&record.name)?;
    let programs = ModelProgram::ALL.map(ModelProgram::as_str).join("`, `");
    let Some(program) = record.program.as_deref().and_then(ModelProgram::named) else {
        return Err(invalid_rules(match &record.program {
            None => format!(
                "Model server record `{expected_name}` does not say which program the server is \
                 (`{programs}`)."
            ),
            Some(word) => format!(
                "Model server record `{expected_name}` names the program `{}`, which Sandyard \
                 does not know (`{programs}`).",
                escape_control_chars(word, false)
            ),
        })
        .with_hint(rm_hint));
    };
    let (address, place) = parse_model_address(&record.address)?;
    let models = validate_model_ids(&record.models)?;
    let cert = parse_pinned_certificate_pem(record.certificate_pem.as_bytes())?;
    if !ct_bytes_eq(
        cert.sha256_hex.as_bytes(),
        record.certificate_sha256.as_bytes(),
    ) {
        return Err(invalid_rules(format!(
            "Model server `{expected_name}` has a certificate whose digest does not match its \
             stored fingerprint."
        ))
        .with_hint(rm_hint));
    }
    if record.has_key {
        if !record.key_id.as_deref().is_some_and(is_valid_key_id) {
            return Err(invalid_rules(format!(
                "Model server `{expected_name}` is missing a valid key identifier."
            ))
            .with_hint(rm_hint));
        }
    } else if record.key_id.is_some() {
        return Err(invalid_rules(format!(
            "Model server `{expected_name}` carries a key identifier even though `has_key` is \
             false."
        ))
        .with_hint(rm_hint));
    }
    Ok(ModelServer {
        name: record.name,
        program,
        address,
        place,
        certificate_der: cert.der,
        certificate_sha256: cert.sha256_hex,
        certificate_expires_at: cert.expires_at,
        certificate_not_after_unix: cert.not_after_unix,
        models,
        has_key: record.has_key,
        key_id: record.key_id,
    })
}

pub(crate) fn ct_bytes_eq(lhs: &[u8], rhs: &[u8]) -> bool {
    if lhs.len() != rhs.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in lhs.iter().zip(rhs) {
        diff |= a ^ b;
    }
    std::hint::black_box(diff) == 0
}

// ---------------------------------------------------------------------------
// Certificate PEM & X.509 v3 DER parsing (structure, TLS 1.3 usability, validity, SHA-256)
// ---------------------------------------------------------------------------

fn read_and_parse_certificate_file(path: &Path) -> SandyardResult<ParsedCert> {
    // Without waiting: a named pipe would hold this until somebody writes into it. What was opened is
    // looked at below, and a regular file is read as always.
    let mut open = OpenOptions::new();
    let open = open.read(true).custom_flags(libc::O_NONBLOCK);
    let file = open.open(path).map_err(|e| {
        invalid_rules(format!(
            "Could not open certificate file `{}`: {e}.",
            escape_control_chars(&path.to_string_lossy(), false)
        ))
    })?;
    let meta = file.metadata().map_err(|e| {
        invalid_rules(format!(
            "Could not inspect certificate file `{}`: {e}.",
            escape_control_chars(&path.to_string_lossy(), false)
        ))
    })?;
    if !meta.is_file() {
        return Err(invalid_rules(format!(
            "Certificate path `{}` is not a regular file.",
            escape_control_chars(&path.to_string_lossy(), false)
        )));
    }
    if meta.len() > MAX_CERT_FILE_BYTES {
        return Err(invalid_rules(format!(
            "Certificate file exceeds the {MAX_CERT_FILE_BYTES}-byte limit."
        )));
    }
    let bytes = read_whole(file, MAX_CERT_FILE_BYTES + 1).map_err(|e| {
        invalid_rules(format!(
            "Could not read certificate file `{}`: {e}.",
            escape_control_chars(&path.to_string_lossy(), false)
        ))
    })?;
    if bytes.len() as u64 > MAX_CERT_FILE_BYTES {
        return Err(invalid_rules(format!(
            "Certificate file exceeds the {MAX_CERT_FILE_BYTES}-byte limit."
        )));
    }
    parse_pinned_certificate_pem(&bytes)
}

fn parse_pinned_certificate_pem(pem_bytes: &[u8]) -> SandyardResult<ParsedCert> {
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem_bytes) {
        let cert = item.map_err(|_| {
            invalid_rules("The certificate file does not contain valid PEM certificate data.")
        })?;
        certs.push(cert);
        if certs.len() > 1 {
            return Err(invalid_rules(
                "The certificate file contains more than one certificate. Pin only the server's \
                 own certificate, not a chain.",
            ));
        }
    }
    let Some(cert) = certs.pop() else {
        return Err(invalid_rules(
            "The certificate file does not contain a PEM certificate.",
        ));
    };
    let der = cert.as_ref().to_vec();
    let (expires_at, not_after_unix) = parse_x509_der_and_check_tls13(&der)?;
    // Verify rustls/webpki itself accepts this certificate (catches X.509 v1 and encoding issues
    // that would otherwise fail only at connect time).
    let cert_ref = CertificateDer::from(der.as_slice());
    ParsedCertificate::try_from(&cert_ref).map_err(|e| {
        invalid_rules(format!("The certificate cannot be used for TLS 1.3 ({e})."))
            .with_hint(CERT_GENERATION_HINT)
    })?;
    let digest = Sha256::digest(&der);
    let sha256_hex = hex_lower(&digest);
    let pem = encode_certificate_pem(&der);
    Ok(ParsedCert {
        der,
        pem,
        sha256_hex,
        expires_at,
        not_after_unix,
    })
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn encode_certificate_pem(der: &[u8]) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        b64.push(B64[((n >> 18) & 0x3f) as usize] as char);
        b64.push(B64[((n >> 12) & 0x3f) as usize] as char);
        b64.push(if chunk.len() > 1 {
            B64[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        b64.push(if chunk.len() > 2 {
            B64[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    let mut out = String::with_capacity(b64.len() + b64.len() / 64 + 64);
    out.push_str("-----BEGIN CERTIFICATE-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

struct DerReader<'a> {
    bytes: &'a [u8],
}

impl<'a> DerReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.bytes.first().copied()
    }

    fn read_tlv(&mut self) -> SandyardResult<(u8, &'a [u8])> {
        let (&tag, rest) = self
            .bytes
            .split_first()
            .ok_or_else(|| invalid_rules("Certificate DER ended unexpectedly."))?;
        let (&first_len, mut rest) = rest
            .split_first()
            .ok_or_else(|| invalid_rules("Certificate DER length is truncated."))?;
        let len = if first_len < 0x80 {
            usize::from(first_len)
        } else if first_len == 0x80 {
            return Err(invalid_rules(
                "Certificate uses indefinite ASN.1 length (not valid DER).",
            ));
        } else {
            let count = usize::from(first_len & 0x7f);
            if count == 0 || count > 4 || rest.len() < count {
                return Err(invalid_rules("Certificate DER length field is invalid."));
            }
            if rest[0] == 0 {
                return Err(invalid_rules(
                    "Certificate DER length is not minimally encoded.",
                ));
            }
            let mut val = 0usize;
            for &b in &rest[..count] {
                val = (val << 8) | usize::from(b);
            }
            if val < 0x80 {
                return Err(invalid_rules(
                    "Certificate DER length uses long form for a short length.",
                ));
            }
            rest = &rest[count..];
            val
        };
        if rest.len() < len {
            return Err(invalid_rules(
                "Certificate DER element exceeds remaining bytes.",
            ));
        }
        let (value, tail) = rest.split_at(len);
        self.bytes = tail;
        Ok((tag, value))
    }

    fn expect_tag(&mut self, expected: u8) -> SandyardResult<&'a [u8]> {
        let (tag, value) = self.read_tlv()?;
        if tag != expected {
            return Err(invalid_rules(
                "Certificate DER does not match the X.509 structure.",
            ));
        }
        Ok(value)
    }
}

/// Validates X.509 v3 DER structure and TLS 1.3 public-key support (`ring` supports RSA >= 2048
/// bits, ECDSA P-256 / P-384, and Ed25519), returning `(not_after_iso8601, unix_secs)`.
fn parse_x509_der_and_check_tls13(der: &[u8]) -> SandyardResult<(String, i64)> {
    let mut outer = DerReader::new(der);
    let cert_seq = outer.expect_tag(0x30)?;
    if !outer.is_empty() {
        return Err(invalid_rules("Certificate has trailing bytes after DER."));
    }
    let mut cert = DerReader::new(cert_seq);
    let tbs_bytes = cert.expect_tag(0x30)?;
    let _sig_alg = cert.expect_tag(0x30)?;
    let sig_val = cert.expect_tag(0x03)?;
    if sig_val.is_empty() || sig_val[0] > 7 {
        return Err(invalid_rules(
            "Certificate signature bit string is invalid.",
        ));
    }
    if !cert.is_empty() {
        return Err(invalid_rules("Certificate has unexpected extra fields."));
    }

    let mut tbs = DerReader::new(tbs_bytes);
    // Require X.509 v3 (`[0] EXPLICIT INTEGER 2`); `rustls-webpki` refuses v1/v2 certificates.
    if tbs.peek_tag() != Some(0xa0) {
        return Err(invalid_rules(
            "Certificate is X.509 version 1, which TLS 1.3 verification refuses.",
        )
        .with_hint(CERT_GENERATION_HINT));
    }
    let ver_wrap = tbs.expect_tag(0xa0)?;
    let mut ver = DerReader::new(ver_wrap);
    let ver_int = ver.expect_tag(0x02)?;
    if !ver.is_empty() || ver_int != [0x02] {
        return Err(
            invalid_rules("Certificate must be X.509 version 3 for TLS 1.3.")
                .with_hint(CERT_GENERATION_HINT),
        );
    }

    let _serial = tbs.expect_tag(0x02)?;
    let _tbs_sig = tbs.expect_tag(0x30)?;
    let _issuer = tbs.expect_tag(0x30)?;
    let validity_bytes = tbs.expect_tag(0x30)?;
    let _subject = tbs.expect_tag(0x30)?;
    let spki_bytes = tbs.expect_tag(0x30)?;

    check_spki_supported_for_tls13(spki_bytes)?;

    // Consume any remaining optional TBSCertificate elements (unique IDs, extensions) to ensure
    // well-formed DER.
    while !tbs.is_empty() {
        let _ = tbs.read_tlv()?;
    }

    // Parse Validity { notBefore Time, notAfter Time }.
    let mut validity = DerReader::new(validity_bytes);
    let (nb_tag, nb_val) = validity.read_tlv()?;
    let _ = parse_x509_time(nb_tag, nb_val)?;
    let (na_tag, na_val) = validity.read_tlv()?;
    let not_after = parse_x509_time(na_tag, na_val)?;
    if !validity.is_empty() {
        return Err(invalid_rules(
            "Certificate validity field has trailing data.",
        ));
    }
    Ok(not_after)
}

fn check_spki_supported_for_tls13(spki_bytes: &[u8]) -> SandyardResult<()> {
    let mut spki = DerReader::new(spki_bytes);
    let alg_bytes = spki.expect_tag(0x30)?;
    let key_bits = spki.expect_tag(0x03)?;
    if key_bits.len() < 2 || key_bits[0] != 0 || !spki.is_empty() {
        return Err(invalid_rules("Certificate public key field is invalid."));
    }
    let key_body = &key_bits[1..];
    let mut alg = DerReader::new(alg_bytes);
    let alg_oid = alg.expect_tag(0x06)?;

    if alg_oid == OID_RSA_ENCRYPTION {
        let mut rsa_outer = DerReader::new(key_body);
        let rsa_seq = rsa_outer.expect_tag(0x30)?;
        if !rsa_outer.is_empty() {
            return Err(invalid_rules(
                "Certificate RSA public key has trailing data.",
            ));
        }
        let mut rsa = DerReader::new(rsa_seq);
        let modulus = rsa.expect_tag(0x02)?;
        let _exponent = rsa.expect_tag(0x02)?;
        if !rsa.is_empty() {
            return Err(invalid_rules(
                "Certificate RSA public key has extra fields.",
            ));
        }
        let unsigned = modulus.strip_prefix(&[0x00]).unwrap_or(modulus);
        let bits = match unsigned.first() {
            Some(&first) if first != 0 => unsigned.len() * 8 - first.leading_zeros() as usize,
            _ => 0,
        };
        if !(2048..=8192).contains(&bits) {
            return Err(invalid_rules(format!(
                "Certificate RSA key is {bits} bits; TLS 1.3 requires between 2048 and 8192 bits."
            ))
            .with_hint(CERT_GENERATION_HINT));
        }
        Ok(())
    } else if alg_oid == OID_EC_PUBLIC_KEY {
        let curve_oid = alg.expect_tag(0x06).map_err(|_| {
            invalid_rules("Certificate EC key must name its curve (P-256 or P-384).")
                .with_hint(CERT_GENERATION_HINT)
        })?;
        if !alg.is_empty() || (curve_oid != OID_PRIME256V1 && curve_oid != OID_SECP384R1) {
            return Err(invalid_rules(
                "Certificate uses an elliptic curve that TLS 1.3 here does not support (only \
                 P-256 and P-384 are supported, not P-521).",
            )
            .with_hint(CERT_GENERATION_HINT));
        }
        Ok(())
    } else if alg_oid == OID_ED25519 {
        if !alg.is_empty() || key_body.len() != 32 {
            return Err(invalid_rules("Certificate Ed25519 public key is invalid."));
        }
        Ok(())
    } else {
        Err(invalid_rules(
            "Certificate uses a public key algorithm that TLS 1.3 here does not support.",
        )
        .with_hint(CERT_GENERATION_HINT))
    }
}

fn parse_x509_time(tag: u8, bytes: &[u8]) -> SandyardResult<(String, i64)> {
    if !bytes.is_ascii() {
        return Err(invalid_rules(
            "Certificate validity timestamp must be ASCII.",
        ));
    }
    let s = std::str::from_utf8(bytes)
        .map_err(|_| invalid_rules("Certificate validity timestamp is not ASCII."))?;
    let (year, rest) = match tag {
        0x17 => {
            // UTCTime: YYMMDDHHMMSSZ
            if s.len() != 13 || !s.ends_with('Z') {
                return Err(invalid_rules("Certificate UTCTime timestamp is invalid."));
            }
            let yy: i32 = parse_ascii_digits(&s[0..2])?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &s[2..12])
        }
        0x18 => {
            // GeneralizedTime: YYYYMMDDHHMMSSZ
            if s.len() != 15 || !s.ends_with('Z') {
                return Err(invalid_rules(
                    "Certificate GeneralizedTime timestamp is invalid.",
                ));
            }
            let year: i32 = parse_ascii_digits(&s[0..4])?;
            (year, &s[4..14])
        }
        _ => {
            return Err(invalid_rules(
                "Certificate validity timestamp has an unexpected ASN.1 tag.",
            ));
        }
    };
    let month: u32 = parse_ascii_digits(&rest[0..2])?;
    let day: u32 = parse_ascii_digits(&rest[2..4])?;
    let hour: u32 = parse_ascii_digits(&rest[4..6])?;
    let minute: u32 = parse_ascii_digits(&rest[6..8])?;
    let second: u32 = parse_ascii_digits(&rest[8..10])?;
    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(invalid_rules("Certificate validity date is out of range."));
    }
    let days = days_from_civil(year, month, day);
    let unix = days * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second);
    let iso = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z");
    Ok((iso, unix))
}

fn parse_ascii_digits<T: std::str::FromStr>(s: &str) -> SandyardResult<T> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid_rules("Certificate timestamp contains non-digits."));
    }
    s.parse::<T>()
        .map_err(|_| invalid_rules("Certificate timestamp could not be parsed."))
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Days since 1970-01-01 (Howard Hinnant's civil-to-days algorithm).
fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = i64::from(if month <= 2 { year - 1 } else { year });
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn is_expired_at(not_after_unix: i64, now_unix: i64) -> bool {
    now_unix > not_after_unix
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_and_disallowed_model_ip_ranges() {
        for (addr, expected) in [
            ("127.0.0.1:8443", ModelPlace::ThisComputer),
            ("127.0.0.2:443", ModelPlace::ThisComputer),
            ("127.255.255.254:8080", ModelPlace::ThisComputer),
            ("[::1]:8443", ModelPlace::ThisComputer),
            ("10.0.0.1:8443", ModelPlace::PrivateNetwork),
            ("10.77.0.2:443", ModelPlace::PrivateNetwork),
            ("10.255.255.254:8443", ModelPlace::PrivateNetwork),
            ("172.16.0.1:8443", ModelPlace::PrivateNetwork),
            ("172.31.255.254:8443", ModelPlace::PrivateNetwork),
            ("192.168.0.1:8443", ModelPlace::PrivateNetwork),
            ("192.168.255.254:8443", ModelPlace::PrivateNetwork),
            ("[fc00::1]:8443", ModelPlace::PrivateNetwork),
            ("[fd77::2]:8443", ModelPlace::PrivateNetwork),
            ("100.64.0.1:8443", ModelPlace::Tailscale),
            ("100.127.255.254:8443", ModelPlace::Tailscale),
        ] {
            let (parsed, place) = parse_model_address(addr).unwrap_or_else(|e| {
                panic!("expected {addr} to pass, got {}", e.message);
            });
            assert_eq!(place, expected, "{addr}");
            assert_ne!(parsed.port(), 0);
        }

        for bad in [
            "",
            "localhost:8443",
            "model.local:8443",
            "example.com:443",
            "https://127.0.0.1:8443",
            "127.0.0.1",
            "127.0.0.1:0",
            "[::1]:0",
            " 127.0.0.1:8443",
            "127.0.0.1:8443 ",
            "[fd00::1%3]:8443",
            "[::1%1]:8443",
            "[fd00::1%eth0]:8443",
            "127.1:80",
            "0127.0.0.1:80",
            "2130706433:80",
            "[::127.0.0.1]:80",
            "[64:ff9b::a00:1]:80",
            "[fec0::1]:80",
            "0.0.0.0:8443",
            "0.1.2.3:8443",
            "[::]:8443",
            "169.254.169.254:443",
            "169.254.0.1:8443",
            "[::ffff:169.254.169.254]:443",
            "[::ffff:127.0.0.1]:8443",
            "[::ffff:10.0.0.1]:8443",
            "[fe80::1]:8443",
            "[fe80::]:8443",
            "100.100.100.200:443",
            "[fd00:ec2::254]:443",
            "[fd00:ec2::23]:443",
            "[fd20:ce::254]:443",
            "[fd00:42::42]:443",
            "1.1.1.1:443",
            "8.8.8.8:443",
            "51.15.20.30:443",
            "[2606:4700:4700::1111]:443",
            "100.63.255.255:8443",
            "100.128.0.0:8443",
            "172.15.255.255:8443",
            "172.32.0.1:8443",
            "192.167.1.1:8443",
            "192.169.1.1:8443",
            "255.255.255.255:8443",
            "224.0.0.1:8443",
            "[ff02::1]:8443",
            "127.0.0.0:8443",
            "127.255.255.255:8443",
            "10.0.0.0:8443",
            "10.255.255.255:8443",
            "172.16.0.0:8443",
            "172.31.255.255:8443",
            "192.168.0.0:8443",
            "192.168.255.255:8443",
            "100.64.0.0:8443",
            "100.127.255.255:8443",
        ] {
            let err = parse_model_address(bad).unwrap_err();
            assert_eq!(err.kind, RefusalKind::InvalidRules, "{bad}");
        }
    }

    #[test]
    fn x509_time_parsing_handles_utc_generalized_and_non_ascii_without_panic() {
        let (iso, unix) = parse_x509_time(0x17, b"261225184043Z").unwrap();
        assert_eq!(iso, "2026-12-25T18:40:43Z");
        assert_eq!(unix, 1_798_224_043);

        let (iso, unix) = parse_x509_time(0x17, b"991231235959Z").unwrap();
        assert_eq!(iso, "1999-12-31T23:59:59Z");
        assert!(unix < 1_000_000_000);

        let (iso, unix) = parse_x509_time(0x18, b"20500101000000Z").unwrap();
        assert_eq!(iso, "2050-01-01T00:00:00Z");
        assert_eq!(unix, 2_524_608_000);

        assert!(parse_x509_time(0x17, b"20261225184043Z").is_err());
        assert!(parse_x509_time(0x18, b"20260229120000Z").is_err());
        assert!(parse_x509_time(0x18, b"20240229120000Z").is_ok());
        // Non-ASCII multi-byte UTF-8 character at a slice boundary must be refused cleanly.
        assert!(parse_x509_time(0x17, "2\u{00e9}122518404Z".as_bytes()).is_err());
    }

    /// `--server` takes the servers of the request tables, each under one word everywhere.
    #[test]
    fn server_programs_are_those_with_tables_under_one_word() {
        use clap::ValueEnum;
        let named = |table: &str| match table.split(' ').next().unwrap() {
            "llama-server" => ModelProgram::LlamaServer,
            "vLLM" => ModelProgram::Vllm,
            other => panic!("no word for the server {other}"),
        };
        for pair in &tables::PAIRS {
            assert!(ModelProgram::ALL.contains(&named(pair.server)));
        }
        assert_eq!(ModelProgram::value_variants(), ModelProgram::ALL);
        for program in ModelProgram::ALL {
            assert!(tables::PAIRS.iter().any(|p| named(p.server) == program));
            let word = program.as_str();
            assert_eq!(program.to_possible_value().unwrap().get_name(), word);
            assert_eq!(serde_json::to_value(program).unwrap(), word);
            assert_eq!(ModelProgram::named(word), Some(program));
        }
        assert_eq!(ModelProgram::named("ollama"), None);
    }

    #[test]
    fn bad_model_name_says_model_server_not_secret() {
        let err = validate_model_name("../bad").unwrap_err();
        assert!(err.message.contains("model server"), "{}", err.message);
        assert!(!err.message.contains("secret"), "{}", err.message);
        let err = validate_new_model_name("-bad").unwrap_err();
        assert!(err.message.contains("model server"), "{}", err.message);
        assert!(!err.message.contains("secret"), "{}", err.message);
    }

    #[test]
    fn damaged_dash_model_record_hints_ask_for_a_new_name() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let (models_dir, _dir_fd) = ensure_data_subdir(&paths, MODELS_DIR_NAME, None).unwrap();
        for name in ["-demo", "home"] {
            let path = models_dir.join(record_file_name(name));
            std::fs::write(&path, b"{not json").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let dash_path = models_dir.join(record_file_name("-demo"));
        let dash_file = File::open(&dash_path).unwrap();
        let dash_err = read_and_validate_record_file(dash_file, &dash_path, "-demo").unwrap_err();
        let dash_hint = dash_err.hint.as_deref().unwrap_or("");
        assert!(
            dash_hint.starts_with(MODEL_RECORD_DAMAGED_HINT_PREFIX),
            "{dash_hint}"
        );
        assert!(
            dash_hint.contains("`sandyard model rm -- -demo` and add it again under a new name."),
            "{dash_hint}"
        );
        assert!(dash_hint.contains(DAMAGED_RECORD_READY_NOTE), "{dash_hint}");
        assert!(!dash_hint.contains("holds the only copy"), "{dash_hint}");
        crate::printed::check_dash_commands(dash_hint, 1);

        let home_path = models_dir.join(record_file_name("home"));
        let home_file = File::open(&home_path).unwrap();
        let home_err = read_and_validate_record_file(home_file, &home_path, "home").unwrap_err();
        let home_hint = home_err.hint.as_deref().unwrap_or("");
        assert!(
            home_hint.contains("`sandyard model rm home` and add it again."),
            "{home_hint}"
        );
        assert!(home_hint.contains(DAMAGED_RECORD_READY_NOTE), "{home_hint}");
        assert!(!home_hint.contains("under a new name"), "{home_hint}");

        let mut out = Vec::new();
        run_model_ls_inner(&paths, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains(
                "Remove it with `sandyard model rm -- -demo` and add it again under a new name."
            ),
            "{text}"
        );
        assert!(
            text.contains("Remove it with `sandyard model rm home` and add it again."),
            "{text}"
        );
        assert!(text.contains(DAMAGED_RECORD_READY_NOTE), "{text}");
    }
}
