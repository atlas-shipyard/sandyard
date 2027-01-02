//! The GitHub App: its tokens, the rule check and `sandyard push on|off`.
//!
//! All requests to GitHub run outside every yard over verified TLS (`rustls`), without following
//! redirects. App private keys live only in [`crate::secrets`]; minted installation tokens live
//! only in memory ([`MintedToken`], never serialized to disk) and always name a single repository
//! and explicit narrow permissions before any connection is opened.
//!
//! GitHub's REST API omits a ruleset's `bypass_actors` list unless the caller has write access to
//! the ruleset (`Administration: write`), which Sandyard's App never requests. Instead,
//! [`check_rule_for_app`] verifies the App installation, mints a short-lived `administration: read`
//! token for the one repository (revoked before returning), checks every active repository and
//! organization branch ruleset (`includes_parents=true`) that restricts updates on the default
//! branch, and allows pushing only when every qualifying ruleset reports
//! `current_user_can_bypass == "never"`.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, ErrorKind, IsTerminal, Read, Write};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

use crate::folders::{anchor, at, child, error, owned, pinned, refuse};
use crate::push::apps::{
    KeyReuseState, PromptAppChoice, PushOnPersist, check_nonzero_app_id,
    check_provided_key_before_github, default_creds_bin, grant_required_refusal, held,
    inspect_app_for_key_prompt, inspect_apps_for_app_id_prompt, known_project_repo_ids,
    load_active_yard_push_credentials, names_yard, note_leftovers,
    persist_push_on_after_verified_rule, record_project_push_off,
};
use crate::safe_git::{SafeGit, record_place};
use crate::secrets::{SecretBytes, make_process_non_dumpable, read_whole};
use crate::types::{
    ProjectIdentity, RecordedPlace, Refusal, RefusalKind, SandyardPaths, SandyardResult, Timestamp,
    YardId, escape_control_chars,
};
use crate::yards::{
    find_existing_yard, hold_existing_yard, identify_project, identify_project_to_use, names,
    optional,
};

pub(crate) use crate::push::apps::{
    ActivePushError, Permission, is_pushing_enabled_anywhere, is_pushing_enabled_for_project,
    load_app_key_to_store_again,
};
pub use crate::push::apps::{
    AppGrant, ProjectPushConfig, PushTarget, StoredAppInfo, StoredScopedApp, change_app_grant,
    load_app_key, move_app_store, move_app_store_with, push_target_for_project,
};
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub use crate::push::apps::{
    load_scoped_app_record, store_app_for_test, verify_active_push_for_test,
};

const GITHUB_API_HOST: &str = "api.github.com";
const GITHUB_API_PORT: u16 = 443;
const GITHUB_API_VERSION: &str = "2022-11-28";

/// Fixed root-owned system CA bundle locations on Sandyard's supported Linux distributions
/// (`arch`, `omarchy`, and `ubuntu` 24.04 or 26.04, plus `debian` 13 during qualification). Read
/// directly so `SSL_CERT_FILE` and `SSL_CERT_DIR` in the caller's environment can never replace
/// the trust anchors for connections carrying the App JWT or installation tokens.
const SYSTEM_CA_BUNDLE_PATHS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/ca-certificates/extracted/tls-ca-bundle.pem",
];

/// Maximum accepted size of an RSA private key PEM file (32 KiB).
const MAX_APP_KEY_PEM_BYTES: u64 = 32 * 1024;
/// Maximum accepted size of a workflow YAML file scanned for F77 warnings (256 KiB).
const MAX_WORKFLOW_FILE_BYTES: u64 = 256 * 1024;
/// Maximum HTTP response header bytes read from GitHub.
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
/// Maximum HTTP response body bytes read from GitHub (2 MiB).
const MAX_HTTP_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Maximum ruleset pages fetched before refusing unbounded pagination.
const MAX_PAGINATION_PAGES: usize = 10;
/// Whole-request timeout for each HTTPS request to GitHub.
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// Push tokens live 1 hour and are renewed once they are 50 minutes old (`design.md`).
pub const TOKEN_RENEWAL_AGE: Duration = Duration::from_secs(50 * 60);
const TOKEN_RENEWAL_MARGIN_MS: u64 = 10 * 60 * 1_000;

/// Access level for a single GitHub App repository permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PermissionAccess {
    Read,
    Write,
}

impl PermissionAccess {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}

/// Parameters for minting a narrow GitHub App installation access token (`F74`).
///
/// [`validate_mint_request`] and [`mint_installation_token`] refuse before opening any network
/// connection unless `installation_id` is non-zero, `repository_ids` holds **exactly one**
/// non-zero repository ID, and `permissions` is non-empty and contains only permissions Sandyard
/// permits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenMintRequest {
    pub installation_id: u64,
    pub repository_ids: Vec<u64>,
    pub permissions: BTreeMap<String, PermissionAccess>,
}

impl TokenMintRequest {
    /// Narrow token for the Git push route (`contents: write` only, `F74`).
    pub fn for_push(installation_id: u64, repository_id: u64) -> Self {
        let mut permissions = BTreeMap::new();
        permissions.insert("contents".to_owned(), PermissionAccess::Write);
        Self {
            installation_id,
            repository_ids: vec![repository_id],
            permissions,
        }
    }

    /// Narrow token for opening pull requests (`pull_requests: write`, `contents: read`, `F75`).
    pub fn for_pull_request(installation_id: u64, repository_id: u64) -> Self {
        let mut permissions = BTreeMap::new();
        permissions.insert("contents".to_owned(), PermissionAccess::Read);
        permissions.insert("pull_requests".to_owned(), PermissionAccess::Write);
        Self {
            installation_id,
            repository_ids: vec![repository_id],
            permissions,
        }
    }

    /// Short-lived read-only token for checking branch rules (`administration: read` only, `F76`).
    pub fn for_rule_check(installation_id: u64, repository_id: u64) -> Self {
        let mut permissions = BTreeMap::new();
        permissions.insert("administration".to_owned(), PermissionAccess::Read);
        Self {
            installation_id,
            repository_ids: vec![repository_id],
            permissions,
        }
    }
}

/// In-memory installation access token. Intentionally does not implement `Serialize` or `Display`
/// so it can never be written to disk or formatted into a message.
pub struct MintedToken {
    token: SecretBytes,
    repository_id: u64,
    permissions: BTreeMap<String, PermissionAccess>,
    minted_at: Instant,
    expires_at: Timestamp,
}

impl MintedToken {
    pub fn token_bytes(&self) -> &[u8] {
        self.token.as_bytes()
    }

    pub(crate) fn token_secret(&self) -> &SecretBytes {
        &self.token
    }

    pub fn repository_id(&self) -> u64 {
        self.repository_id
    }

    pub fn permissions(&self) -> &BTreeMap<String, PermissionAccess> {
        &self.permissions
    }

    pub fn expires_at(&self) -> Timestamp {
        self.expires_at
    }

    /// True once the token is 50 minutes old or within 10 minutes of `expires_at`.
    pub fn needs_renewal(&self) -> bool {
        self.needs_renewal_at(self.minted_at.elapsed(), Timestamp::now())
    }

    pub fn needs_renewal_at(&self, age: Duration, now: Timestamp) -> bool {
        age >= TOKEN_RENEWAL_AGE
            || now.unix_ms().saturating_add(TOKEN_RENEWAL_MARGIN_MS) >= self.expires_at.unix_ms()
    }
}

impl fmt::Debug for MintedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MintedToken")
            .field("token", &"[REDACTED]")
            .field("repository_id", &self.repository_id)
            .field("permissions", &self.permissions)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Clone)]
enum EndpointTarget {
    /// Production DNS resolution inside `HTTP_REQUEST_TIMEOUT` with private/own-IP refusal.
    SystemDns,
    /// Test-only synthetic DNS result passed through the exact production private/own-IP refusal
    /// pipeline without touching external DNS.
    #[cfg(any(test, debug_assertions))]
    SimulatedDnsForTest(Vec<IpAddr>),
    /// Test-only direct loopback socket for the in-process fake GitHub TLS server.
    #[cfg(any(test, debug_assertions))]
    FixedLoopbackForTest(SocketAddr),
}

impl fmt::Debug for EndpointTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SystemDns => f.write_str("SystemDns"),
            #[cfg(any(test, debug_assertions))]
            Self::SimulatedDnsForTest(ips) => {
                f.debug_tuple("SimulatedDnsForTest").field(ips).finish()
            }
            #[cfg(any(test, debug_assertions))]
            Self::FixedLoopbackForTest(addr) => {
                f.debug_tuple("FixedLoopbackForTest").field(addr).finish()
            }
        }
    }
}

/// Verified TLS endpoint for GitHub's REST API.
#[derive(Clone)]
pub struct GitHubEndpoint {
    server_name: String,
    port: u16,
    target: EndpointTarget,
    roots: Arc<rustls::RootCertStore>,
}

impl fmt::Debug for GitHubEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitHubEndpoint")
            .field("server_name", &self.server_name)
            .field("port", &self.port)
            .field("target", &self.target)
            .finish()
    }
}

/// Loads trusted TLS root certificates directly from the fixed root-owned system CA bundle,
/// ignoring `SSL_CERT_FILE` and `SSL_CERT_DIR`. Shared within the crate so the Git and
/// pull-request routes use the exact same environment-proof root store.
pub(crate) fn load_system_root_certs() -> SandyardResult<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    let mut loaded_bundle = false;
    for candidate in SYSTEM_CA_BUNDLE_PATHS {
        let path = Path::new(candidate);
        let meta = match fs::metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(Refusal::new(
                    RefusalKind::MissingProtection,
                    format!("Could not inspect system TLS root bundle `{candidate}`: {e}."),
                ));
            }
        };
        if !meta.is_file() || meta.uid() != 0 {
            return Err(Refusal::new(
                RefusalKind::MissingProtection,
                format!("System TLS root bundle `{candidate}` is not a root-owned regular file."),
            ));
        }
        let iter = CertificateDer::pem_file_iter(path).map_err(|e| {
            Refusal::new(
                RefusalKind::MissingProtection,
                format!("Could not open system TLS root bundle `{candidate}`: {e}."),
            )
        })?;
        let certs: Vec<_> = iter.flatten().collect();
        let (added, _) = roots.add_parsable_certificates(certs);
        if added > 0 {
            loaded_bundle = true;
            break;
        }
    }
    if !loaded_bundle {
        return Err(Refusal::new(
            RefusalKind::MissingProtection,
            "No trusted system TLS root certificates could be loaded from the system store.",
        ));
    }
    Ok(roots)
}

impl GitHubEndpoint {
    /// Production endpoint (`https://api.github.com:443`) verified against the fixed system CA
    /// bundle (never `SSL_CERT_FILE` or `SSL_CERT_DIR`) and Sandyard's private/own-address checks.
    pub fn github_com() -> SandyardResult<Self> {
        let roots = load_system_root_certs()?;
        Ok(Self {
            server_name: GITHUB_API_HOST.to_owned(),
            port: GITHUB_API_PORT,
            target: EndpointTarget::SystemDns,
            roots: Arc::new(roots),
        })
    }

    /// Test-only TLS endpoint pointing to a local fake GitHub server with an explicit trust anchor.
    /// Excluded from release builds so normal builds can never use a non-system trust anchor.
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn for_test(
        addr: SocketAddr,
        server_name: &str,
        roots: rustls::RootCertStore,
    ) -> SandyardResult<Self> {
        if server_name.is_empty() || ServerName::try_from(server_name.to_owned()).is_err() {
            return Err(Refusal::new(
                RefusalKind::InvalidRules,
                "Invalid TLS server name for test GitHub endpoint.",
            ));
        }
        Ok(Self {
            server_name: server_name.to_owned(),
            port: addr.port(),
            target: EndpointTarget::FixedLoopbackForTest(addr),
            roots: Arc::new(roots),
        })
    }

    /// Test-only TLS endpoint that uses the exact root store loaded by [`Self::github_com`] against
    /// a local loopback server so tests can prove `SSL_CERT_FILE` and `SSL_CERT_DIR` are ignored
    /// without contacting `api.github.com`.
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn with_system_roots_for_test(addr: SocketAddr, server_name: &str) -> SandyardResult<Self> {
        let prod = Self::github_com()?;
        if server_name.is_empty() || ServerName::try_from(server_name.to_owned()).is_err() {
            return Err(Refusal::new(
                RefusalKind::InvalidRules,
                "Invalid TLS server name for test GitHub endpoint.",
            ));
        }
        Ok(Self {
            server_name: server_name.to_owned(),
            port: addr.port(),
            target: EndpointTarget::FixedLoopbackForTest(addr),
            roots: prod.roots,
        })
    }

    /// Test-only TLS endpoint that runs the exact production post-DNS private/own-address checks
    /// (`resolve_and_check_host_for_tests` + `recheck_before_connect`) against `lookup_ips`.
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn for_test_with_lookup(
        server_name: &str,
        port: u16,
        roots: rustls::RootCertStore,
        lookup_ips: Vec<IpAddr>,
    ) -> SandyardResult<Self> {
        if server_name.is_empty() || ServerName::try_from(server_name.to_owned()).is_err() {
            return Err(Refusal::new(
                RefusalKind::InvalidRules,
                "Invalid TLS server name for test GitHub endpoint.",
            ));
        }
        Ok(Self {
            server_name: server_name.to_owned(),
            port,
            target: EndpointTarget::SimulatedDnsForTest(lookup_ips),
            roots: Arc::new(roots),
        })
    }
}

/// The host that serves Git over HTTPS for GitHub. The Git route of a yard talks only to it.
const GITHUB_GIT_HOST: &str = "github.com";

impl GitHubEndpoint {
    /// Production endpoint for Git over HTTPS (`https://github.com:443`), verified in the same way
    /// as [`Self::github_com`].
    pub fn github_git() -> SandyardResult<Self> {
        let roots = load_system_root_certs()?;
        Ok(Self {
            server_name: GITHUB_GIT_HOST.to_owned(),
            port: GITHUB_API_PORT,
            target: EndpointTarget::SystemDns,
            roots: Arc::new(roots),
        })
    }

    /// The name that this endpoint's certificate must carry, which is also the `Host` of a
    /// request.
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    /// The `Host` header of a request to this endpoint.
    pub fn host_header(&self) -> String {
        if self.port == 443 {
            self.server_name.clone()
        } else {
            format!("{}:{}", self.server_name, self.port)
        }
    }

    /// Opens one verified TLS connection to this endpoint, blocking, for a caller that streams
    /// its own request (the Git route). The addresses pass the same private and own-address
    /// checks as every other request to GitHub, once at the lookup and again just before the
    /// connection. The handshake gives up after 15 seconds without progress, later reads and
    /// writes after `idle`.
    pub fn connect_blocking(
        &self,
        idle: Duration,
    ) -> SandyardResult<rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream>> {
        self.connect_within(idle, HTTP_REQUEST_TIMEOUT.min(idle))
    }

    fn connect_within(
        &self,
        idle: Duration,
        handshake: Duration,
    ) -> SandyardResult<rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream>> {
        let (addrs, recheck_host_ip) = resolve_endpoint_addrs(self, HTTP_REQUEST_TIMEOUT)?;
        let mut last_err = None;
        let mut tcp = None;
        for addr in addrs {
            if recheck_host_ip {
                crate::address::recheck_before_connect(addr, &[])?;
            }
            match std::net::TcpStream::connect_timeout(&addr, HTTP_REQUEST_TIMEOUT) {
                Ok(stream) => {
                    tcp = Some(stream);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let Some(tcp) = tcp else {
            let detail = last_err.map(|e| format!(": {e}")).unwrap_or_default();
            return Err(Refusal::new(
                RefusalKind::NetworkBlocked,
                format!("Could not connect to GitHub{detail}."),
            ));
        };
        let failed = |e: io::Error| {
            Refusal::new(
                RefusalKind::NetworkBlocked,
                format!("Could not prepare the connection to GitHub: {e}."),
            )
        };
        let _ = tcp.set_nodelay(true);
        tcp.set_read_timeout(Some(handshake)).map_err(failed)?;
        tcp.set_write_timeout(Some(handshake)).map_err(failed)?;
        let server_name = ServerName::try_from(self.server_name.clone()).map_err(|_| {
            Refusal::new(
                RefusalKind::InvalidRules,
                "Invalid TLS server name for a GitHub endpoint.",
            )
        })?;
        let connection =
            rustls::ClientConnection::new(tls_client_config(Arc::clone(&self.roots)), server_name)
                .map_err(|e| {
                    Refusal::new(
                        RefusalKind::NetworkBlocked,
                        format!("TLS to GitHub could not start: {e}."),
                    )
                })?;
        let mut stream = rustls::StreamOwned::new(connection, tcp);
        // The handshake, with its check of the certificate, before any byte of a request.
        while stream.conn.is_handshaking() {
            stream.conn.complete_io(&mut stream.sock).map_err(|e| {
                Refusal::new(
                    RefusalKind::NetworkBlocked,
                    format!("TLS verification of GitHub failed: {e}."),
                )
            })?;
        }
        stream.sock.set_read_timeout(Some(idle)).map_err(failed)?;
        stream.sock.set_write_timeout(Some(idle)).map_err(failed)?;
        Ok(stream)
    }
}

/// The endpoint of GitHub's REST API for the owner of `paths`.
///
/// Only in a test build: a file `test-github` beside the owner's `config.toml` with the line
/// `ADDRESS:PORT CA_FILE` sends every request to a fake GitHub at that loopback address, trusted
/// through that one certificate. A release build never reads this file.
pub fn api_endpoint(paths: &SandyardPaths) -> SandyardResult<GitHubEndpoint> {
    #[cfg(any(test, debug_assertions))]
    if let Some(endpoint) = test_endpoint(paths, GITHUB_API_HOST)? {
        return Ok(endpoint);
    }
    let _ = paths;
    GitHubEndpoint::github_com()
}

/// The endpoint of Git over HTTPS for the owner of `paths`, with the same test file as
/// [`api_endpoint`].
pub fn git_endpoint(paths: &SandyardPaths) -> SandyardResult<GitHubEndpoint> {
    #[cfg(any(test, debug_assertions))]
    if let Some(endpoint) = test_endpoint(paths, GITHUB_GIT_HOST)? {
        return Ok(endpoint);
    }
    let _ = paths;
    GitHubEndpoint::github_git()
}

#[cfg(any(test, debug_assertions))]
fn test_endpoint(paths: &SandyardPaths, host: &str) -> SandyardResult<Option<GitHubEndpoint>> {
    let file = paths.config_file.with_file_name("test-github");
    let text = match fs::read_to_string(&file) {
        Ok(text) => text,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(Refusal::new(
                RefusalKind::InternalError,
                format!("The test GitHub cannot be read: {e}."),
            ));
        }
    };
    let bad = || {
        Refusal::new(
            RefusalKind::InternalError,
            "The test GitHub is not one line `ADDRESS:PORT CA_FILE`.",
        )
    };
    let (addr, ca) = text.trim().split_once(' ').ok_or_else(bad)?;
    let addr: SocketAddr = addr.parse().map_err(|_| bad())?;
    if !addr.ip().is_loopback() {
        return Err(bad());
    }
    let pem = fs::read(ca).map_err(|_| bad())?;
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&pem) {
        roots.add(cert.map_err(|_| bad())?).map_err(|_| bad())?;
    }
    GitHubEndpoint::for_test(addr, host, roots).map(Some)
}

// ---------------------------------------------------------------------------
// Public CLI & Start-Check Entry Points
// ---------------------------------------------------------------------------

/// `sandyard push on`: prompts for a missing `--app-id` or `--key-file`, checks
/// `.github/workflows` for `F77` warnings, runs the `F76` branch rule check, and stores the App
/// key and the project's push settings only when every protection check succeeds.
pub(crate) fn run_push_on_command(
    paths: &SandyardPaths,
    guard: Option<&crate::upgrade::Guard>,
    app_id: Option<&str>,
    key_file: Option<&Path>,
    replace_key: bool,
    project: Option<&Path>,
    yard: Option<&YardId>,
) -> SandyardResult<()> {
    held(guard)?;
    CANCEL_PROMPT.store(false, Ordering::Relaxed);
    let (mut stdout, mut stderr, mut stdin) = (io::stdout(), io::stderr(), io::stdin().lock());
    let interactive = io::stdin().is_terminal();
    let terminal_fd = interactive.then(|| io::stdin().as_raw_fd());
    let creds_bin = default_creds_bin();
    run_push_on_inner(PushOnCall {
        paths,
        app_id,
        key_file,
        replace_key,
        project,
        yard,
        creds_bin: &creds_bin,
        endpoint: None,
        interactive,
        terminal_fd,
        stdin: &mut stdin,
        stdout: &mut stdout,
        stderr: &mut stderr,
    })
}

/// `sandyard push on` for a test, against a stand-in for GitHub.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn run_push_on_with(
    paths: &SandyardPaths,
    app_id: Option<&str>,
    key_file: Option<&Path>,
    replace_key: bool,
    project: Option<&Path>,
    yard: Option<&YardId>,
    creds_bin: &Path,
    endpoint: &GitHubEndpoint,
    interactive: bool,
    stdin: &mut dyn BufRead,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> SandyardResult<()> {
    let _guard = crate::upgrade::require(paths)?;
    run_push_on_inner(PushOnCall {
        paths,
        app_id,
        key_file,
        replace_key,
        project,
        yard,
        creds_bin,
        endpoint: Some(endpoint),
        interactive,
        terminal_fd: None,
        stdin,
        stdout,
        stderr,
    })
}

struct PushOnCall<'a> {
    paths: &'a SandyardPaths,
    app_id: Option<&'a str>,
    key_file: Option<&'a Path>,
    replace_key: bool,
    project: Option<&'a Path>,
    yard: Option<&'a YardId>,
    creds_bin: &'a Path,
    endpoint: Option<&'a GitHubEndpoint>,
    interactive: bool,
    terminal_fd: Option<RawFd>,
    stdin: &'a mut dyn BufRead,
    stdout: &'a mut dyn Write,
    stderr: &'a mut dyn Write,
}

/// Yard names are more permissive than the branch names allowed by the Git route.
pub(super) fn fits_branch_name(yard: &str) -> bool {
    crate::push::guard::is_safe_ref(&format!("refs/heads/agent/{yard}/x"))
}

pub(crate) fn branch_name_warning(yard: &YardId) -> Option<String> {
    (!fits_branch_name(yard.as_str())).then(|| {
        format!("Yard {yard} cannot push or open pull requests because no valid Git branch can start with `agent/{yard}/`. Use a different yard name for pushing.")
    })
}

fn run_push_on_inner(c: PushOnCall<'_>) -> SandyardResult<()> {
    make_process_non_dumpable()?;
    if c.replace_key && (c.app_id.is_none() || c.key_file.is_none()) {
        return Err(Refusal::new(
            RefusalKind::InvalidCommand,
            "`--replace-key` requires both `--app-id ID` and `--key-file FILE`.",
        ));
    }
    note_leftovers(c.paths, c.stderr);
    let project_identity = identify_project_to_use(c.paths, &resolve_project_dir(c.project)?)?;
    let yard_folder = match c.yard {
        Some(yard) => {
            let folder = hold_existing_yard(c.paths, &project_identity, yard)?;
            if let Some(message) = branch_name_warning(yard) {
                return Err(Refusal::new(RefusalKind::InvalidCommand, message));
            }
            Some(folder)
        }
        None => None,
    };
    let (owner, repo) = discover_project_github_repo(&record_place(&project_identity)?)?;
    let repository = format!("{owner}/{repo}");

    let resolved_app_id = match c.app_id {
        Some(raw) => parse_app_id(raw)?,
        None => prompt_app_id(
            c.paths,
            &project_identity,
            c.project,
            c.interactive,
            c.terminal_fd,
            c.stdin,
            c.stderr,
        )?,
    };
    let (key_pem, provided_key_file) = match c.key_file {
        Some(path) => (read_private_key_file(path)?, Some(path.to_path_buf())),
        None => prompt_private_key(
            c.paths,
            &project_identity,
            c.project,
            resolved_app_id,
            c.creds_bin,
            c.interactive,
            c.terminal_fd,
            c.stdin,
            c.stderr,
        )?,
    };
    if !c.replace_key
        && let Some(ref kf) = provided_key_file
    {
        check_provided_key_before_github(
            c.paths,
            resolved_app_id,
            kf,
            &key_pem,
            c.creds_bin,
            &project_identity,
            c.yard,
        )?;
    }

    for warning in check_project_workflows(&project_identity.worktree_root)? {
        let _ = writeln!(c.stderr, "sandyard: warning: {warning}");
    }

    let default_endpoint;
    let endpoint = match c.endpoint {
        Some(ep) => ep,
        None => {
            default_endpoint = api_endpoint(c.paths)?;
            &default_endpoint
        }
    };

    let known_ids = known_project_repo_ids(
        c.paths,
        &project_identity.project_id,
        resolved_app_id,
        &repository,
    )?;
    let verified =
        check_rule_with_key(&repository, resolved_app_id, &key_pem, known_ids, endpoint)?;
    if let Some(note) = rule_tokens_not_revoked(verified.not_revoked) {
        let _ = writeln!(c.stderr, "sandyard: note: {note}");
    }

    persist_push_on_after_verified_rule(
        c.paths,
        &PushOnPersist {
            project: &project_identity,
            repository: &repository,
            repository_id: verified.repository_id,
            installation_id: verified.installation_id,
            app_id: resolved_app_id,
            key_pem: &key_pem,
            provided_key_file: provided_key_file.as_deref(),
            replace_key: c.replace_key,
            yard: c.yard.zip(yard_folder.as_ref()),
            creds_bin: c.creds_bin,
        },
        c.stderr,
    )?;
    let restart_note = "A running yard that was started without pushing, for another repository or App, or before `push off` or `push revoke`, needs a new start.";
    let _ = match c.yard {
        Some(y) => writeln!(
            c.stdout,
            "Pushing on: {repository}, yard {y}. {restart_note}"
        ),
        None => writeln!(c.stdout, "Pushing on: {repository}. {restart_note}"),
    };
    Ok(())
}

/// `sandyard push off` for a test.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn run_push_off(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
) -> SandyardResult<()> {
    let guard = crate::upgrade::require(paths)?;
    run_push_off_command(paths, Some(&guard), project, yard)
}

/// `sandyard push off`, for the project or for one `--yard`.
pub(crate) fn run_push_off_command(
    paths: &SandyardPaths,
    guard: Option<&crate::upgrade::Guard>,
    project: Option<&Path>,
    yard: Option<&YardId>,
) -> SandyardResult<()> {
    held(guard)?;
    note_leftovers(paths, &mut io::stderr());
    let project_dir = resolve_project_dir(project)?;
    let project_identity = identify_project(&project_dir)?;
    if let Some(explicit_yard) = yard
        && let Err(no_yard) = find_existing_yard(paths, &project_identity, None, Some(explicit_yard))
        // A name that the settings hold can always go out of them, with its yard or without it.
        // One that they do not hold needs its yard, so that a slip of the hand is noticed.
        && !names_yard(paths, &project_identity, explicit_yard).unwrap_or(true)
    {
        return Err(no_yard);
    }
    let outcome = record_project_push_off(paths, &project_identity, yard)?;
    let label = match &outcome.repository {
        Some(repo) => escape_control_chars(repo, true),
        None => escape_control_chars(&project_identity.project_name, true),
    };
    let _ = match (outcome.was_enabled, yard) {
        (true, Some(_)) if outcome.repository.is_none() => writeln!(
            io::stdout(),
            "Pushing off for the whole project {label}. The damaged push settings were removed."
        ),
        (true, Some(y)) => writeln!(
            io::stdout(),
            "Pushing off: {label}, yard {y}. Only yard {y} stops pushing, also a push on its way, and needs a new start to push again."
        ),
        (true, None) => writeln!(
            io::stdout(),
            "Pushing off: {label}. Running yards stop pushing, also a push on its way, and need a new start to push again."
        ),
        (false, Some(y)) => writeln!(
            io::stdout(),
            "Pushing already off: {label}, yard {y} (nothing changed). Only yard {y} stops pushing, also a push on its way, and needs a new start to push again."
        ),
        (false, None) => writeln!(
            io::stdout(),
            "Pushing already off: {label} (nothing changed). Running yards stop pushing, also a push on its way, and need a new start to push again."
        ),
    };
    Ok(())
}

/// The branch rule check of step 4 of a start (`F76`), with the stored key of the App that the
/// planned route names. Only the process of the hidden role `internal-rule-check` runs it, so
/// neither the launcher nor the supervisor ever holds the key.
pub fn check_rule_for_app(
    paths: &SandyardPaths,
    app_id: u64,
    repository: &str,
    known_ids: Option<(u64, u64)>,
) -> SandyardResult<u32> {
    check_rule_inner(paths, app_id, repository, known_ids, &api_endpoint(paths)?)
}

/// The same check for a test, against a stand-in for GitHub.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn check_rule_for_app_against(
    paths: &SandyardPaths,
    app_id: u64,
    repository: &str,
    known_ids: Option<(u64, u64)>,
    endpoint: &GitHubEndpoint,
) -> SandyardResult<u32> {
    check_rule_inner(paths, app_id, repository, known_ids, endpoint)
}

fn check_rule_inner(
    paths: &SandyardPaths,
    app_id: u64,
    repository: &str,
    known_ids: Option<(u64, u64)>,
    endpoint: &GitHubEndpoint,
) -> SandyardResult<u32> {
    check_nonzero_app_id(app_id)?;
    make_process_non_dumpable()?;
    let _ = parse_repository_slug(repository)?;
    let key_pem = load_app_key(paths, app_id, &default_creds_bin())?;
    let rule = check_rule_with_key(repository, app_id, &key_pem, known_ids, endpoint)?;
    Ok(rule.not_revoked)
}

// ---------------------------------------------------------------------------
// App Key Parsing, Base64URL, and RS256 JWT Signing
// ---------------------------------------------------------------------------

/// Parses an App ID string (strict positive integer, ASCII digits without leading zeros or `+`).
pub fn parse_app_id(raw: &str) -> SandyardResult<u64> {
    match raw.parse::<u64>() {
        Ok(id) if id > 0 && id.to_string() == raw => Ok(id),
        _ => Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "A GitHub App ID is a positive whole number: `{}`.",
                escape_control_chars(raw, false)
            ),
        )),
    }
}

/// Parses `"OWNER/REPO"` strictly.
pub fn parse_repository_slug(raw: &str) -> SandyardResult<(String, String)> {
    let valid_part = |part: &str| {
        !part.is_empty()
            && part.len() <= 100
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    };
    let Some((owner, repo)) = raw.split_once('/') else {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "Expected a GitHub repository as `OWNER/REPO`: `{}`.",
                escape_control_chars(raw, false)
            ),
        ));
    };
    if repo.contains('/') || !valid_part(owner) || !valid_part(repo) {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "Invalid GitHub repository name: `{}`.",
                escape_control_chars(raw, false)
            ),
        ));
    }
    Ok((owner.to_owned(), repo.to_owned()))
}

/// Validates and parses an RSA private key in PKCS#1 (`RSA PRIVATE KEY`) or PKCS#8 (`PRIVATE KEY`)
/// PEM format. Never includes any byte of `pem_bytes` in refusal messages.
pub fn parse_rsa_key_pair(pem_bytes: &[u8]) -> SandyardResult<RsaKeyPair> {
    if pem_bytes.is_empty() || pem_bytes.len() as u64 > MAX_APP_KEY_PEM_BYTES {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            "The GitHub App private key file is empty or exceeds 32 KiB.",
        ));
    }
    let mut items = PrivateKeyDer::pem_slice_iter(pem_bytes);
    let Some(first) = items.next() else {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            "The file does not contain a PEM private key for a GitHub App.",
        ));
    };
    if items.next().is_some() {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            "The file contains more than one PEM private key.",
        ));
    }
    let der = first.map_err(|_| {
        Refusal::new(
            RefusalKind::InvalidRules,
            "The PEM private key file could not be parsed.",
        )
    })?;
    let key_pair = match &der {
        PrivateKeyDer::Pkcs1(pkcs1) => RsaKeyPair::from_der(pkcs1.secret_pkcs1_der()),
        PrivateKeyDer::Pkcs8(pkcs8) => RsaKeyPair::from_pkcs8(pkcs8.secret_pkcs8_der()),
        _ => {
            return Err(Refusal::new(
                RefusalKind::InvalidRules,
                "GitHub App authentication requires an RSA private key.",
            ));
        }
    }
    .map_err(|_| {
        Refusal::new(
            RefusalKind::InvalidRules,
            "The PEM file does not hold a valid 2048-bit (or larger) RSA private key.",
        )
    })?;

    if key_pair.public().modulus_len() < 256 {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            "The RSA private key must be at least 2048 bits.",
        ));
    }
    Ok(key_pair)
}

/// Signs a short-lived RS256 JWT (`iat = now - 60`, `exp = now + 540`, `iss = "<app_id>"`) for
/// GitHub App authentication.
pub fn sign_app_jwt(
    app_id: u64,
    pem_bytes: &[u8],
    now_unix_secs: u64,
) -> SandyardResult<SecretBytes> {
    make_process_non_dumpable()?;
    if app_id == 0 {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            "GitHub App ID must be greater than zero.",
        ));
    }
    let key_pair = parse_rsa_key_pair(pem_bytes)?;
    let iat = now_unix_secs.saturating_sub(60);
    let exp = now_unix_secs.saturating_add(540);
    let header = br#"{"alg":"RS256","typ":"JWT"}"#;
    let payload = format!(r#"{{"iat":{iat},"exp":{exp},"iss":"{app_id}"}}"#);

    let encoded_header = base64url_nopad(header);
    let encoded_payload = base64url_nopad(payload.as_bytes());
    let mut signing_input = String::with_capacity(encoded_header.len() + 1 + encoded_payload.len());
    signing_input.push_str(&encoded_header);
    signing_input.push('.');
    signing_input.push_str(&encoded_payload);

    let mut sig = vec![0u8; key_pair.public().modulus_len()];
    let rng = SystemRandom::new();
    key_pair
        .sign(&RSA_PKCS1_SHA256, &rng, signing_input.as_bytes(), &mut sig)
        .map_err(|_| {
            Refusal::new(
                RefusalKind::InternalError,
                "Failed to sign GitHub App JWT with RSA private key.",
            )
        })?;
    let encoded_sig = base64url_nopad(&sig);
    sig.fill(0);

    let mut jwt = Vec::with_capacity(signing_input.len() + 1 + encoded_sig.len());
    jwt.extend_from_slice(signing_input.as_bytes());
    jwt.push(b'.');
    jwt.extend_from_slice(encoded_sig.as_bytes());
    Ok(SecretBytes::new(jwt))
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn base64url_nopad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, remainder) = input.as_chunks::<3>();
    for &[a, b, c] in chunks {
        let n = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
    }
    match remainder {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        }
        _ => {}
    }
    out
}

// ---------------------------------------------------------------------------
// Token Minting & Pre-Request Validation (F74)
// ---------------------------------------------------------------------------

/// Validates a [`TokenMintRequest`] before any signing or network I/O (`F74`).
/// Returns the single validated `repository_id`.
pub fn validate_mint_request(request: &TokenMintRequest) -> SandyardResult<u64> {
    if request.installation_id == 0 {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            "Minting a GitHub App token requires a non-zero installation ID.",
        ));
    }
    let &[repository_id] = request.repository_ids.as_slice() else {
        let msg = if request.repository_ids.is_empty() {
            "Minting a GitHub App token requires a repository ID; unscoped tokens are refused."
        } else {
            "Minting a GitHub App token allows only one repository ID; multi-repository tokens are refused."
        };
        return Err(Refusal::new(RefusalKind::InvalidRules, msg));
    };
    if repository_id == 0 {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            "Minting a GitHub App token requires a non-zero repository ID.",
        ));
    }
    validate_permissions_map(&request.permissions)?;
    Ok(repository_id)
}

fn validate_permissions_map(
    permissions: &BTreeMap<String, PermissionAccess>,
) -> SandyardResult<()> {
    if permissions.is_empty() {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            "Minting a GitHub App token requires explicit permissions; default App permissions are refused.",
        ));
    }
    let exact_push =
        permissions.len() == 1 && permissions.get("contents") == Some(&PermissionAccess::Write);
    let exact_pull_request = permissions.len() == 2
        && permissions.get("contents") == Some(&PermissionAccess::Read)
        && permissions.get("pull_requests") == Some(&PermissionAccess::Write);
    let exact_rule_check = permissions.len() == 1
        && permissions.get("administration") == Some(&PermissionAccess::Read);

    if exact_push || exact_pull_request || exact_rule_check {
        return Ok(());
    }
    let summary = permissions
        .iter()
        .map(|(name, access)| format!("{}: {}", escape_control_chars(name, false), access.as_str()))
        .collect::<Vec<_>>()
        .join(", ");
    Err(Refusal::new(
        RefusalKind::InvalidRules,
        format!(
            "Refusing to mint a GitHub App token with permission set `{{{summary}}}`; only `{{contents: write}}`, `{{contents: read, pull_requests: write}}`, or `{{administration: read}}` is permitted."
        ),
    ))
}

/// Mints a narrow installation access token for a single repository ID and explicit permissions.
/// Refuses before opening any network connection if `repository_ids` or `permissions` is missing,
/// empty, asks for more than one repository, or asks for a forbidden permission (`F74`, `F77`).
pub fn mint_installation_token(
    endpoint: &GitHubEndpoint,
    app_id: u64,
    app_key_pem: &[u8],
    request: &TokenMintRequest,
) -> SandyardResult<MintedToken> {
    mint(endpoint, app_id, app_key_pem, request, None).map_err(HttpRequestError::into_refusal)
}

/// Like [`mint_installation_token`], for a route: no byte of the request leaves without
/// `permission`.
pub(crate) fn mint_for_route(
    endpoint: &GitHubEndpoint,
    app_id: u64,
    app_key_pem: &[u8],
    request: &TokenMintRequest,
    permission: Permission<'_>,
) -> Result<MintedToken, HttpRequestError> {
    mint(endpoint, app_id, app_key_pem, request, Some(permission))
}

fn mint(
    endpoint: &GitHubEndpoint,
    app_id: u64,
    app_key_pem: &[u8],
    request: &TokenMintRequest,
    permission: Option<Permission<'_>>,
) -> Result<MintedToken, HttpRequestError> {
    let unsent = |e| HttpRequestError::NoToken(NoToken::Unusable, e);
    let repository_id = validate_mint_request(request).map_err(unsent)?;
    let jwt = sign_app_jwt(app_id, app_key_pem, current_unix_secs()).map_err(unsent)?;

    #[derive(Serialize)]
    struct MintBody<'a> {
        repository_ids: [u64; 1],
        permissions: &'a BTreeMap<String, PermissionAccess>,
    }

    let body = serde_json::to_vec(&MintBody {
        repository_ids: [repository_id],
        permissions: &request.permissions,
    })
    .map_err(|e| unsent(Refusal::new(RefusalKind::InternalError, e.to_string())))?;

    let path = format!(
        "/app/installations/{}/access_tokens",
        request.installation_id
    );
    let minted_at = Instant::now();
    let resp =
        https_json_request_classified(endpoint, "POST", &path, &jwt, Some(&body), permission)
            .map_err(|e| match e {
                HttpRequestError::BeforeSend(e) | HttpRequestError::AfterSend(e) => {
                    HttpRequestError::NoToken(NoToken::NoAnswer, e)
                }
                HttpRequestError::Redirect(e) => HttpRequestError::NoToken(NoToken::Unusable, e),
                other => other,
            })?;
    let why = match resp.status {
        200 | 201 => NoToken::Unusable,
        status => NoToken::of_answer(status, &resp.body),
    };
    parse_minted_token_response(
        endpoint,
        resp,
        Some(repository_id),
        None,
        &request.permissions,
        minted_at,
    )
    .map_err(|e| match e.message.ends_with(UNUSABLE_TOKEN_NOT_REVOKED) {
        true => HttpRequestError::NoToken(NoToken::NotRevoked, e),
        false => HttpRequestError::NoToken(why, e),
    })
}

/// A push token, or with `pull_request` a pull-request token, for `yard` of `project`, after the
/// same checks as its route. For the live test against the real GitHub.
pub fn mint_token_for_yard(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: &YardId,
    pull_request: bool,
) -> SandyardResult<MintedToken> {
    let (target, app, key_pem) =
        load_active_yard_push_credentials(paths, project, yard, &default_creds_bin())?;
    let make = match pull_request {
        true => TokenMintRequest::for_pull_request,
        false => TokenMintRequest::for_push,
    };
    let req = make(target.installation_id, target.repository_id);
    mint_installation_token(&api_endpoint(paths)?, app.app_id, key_pem.as_bytes(), &req)
}

#[derive(Deserialize)]
struct AccessTokenResponse {
    token: String,
    expires_at: String,
    #[serde(default)]
    repository_selection: Option<String>,
    #[serde(default)]
    permissions: Option<BTreeMap<String, String>>,
    #[serde(default)]
    repositories: Option<Vec<AccessTokenRepo>>,
}

#[derive(Deserialize)]
struct AccessTokenRepo {
    id: u64,
    #[serde(default)]
    name: Option<String>,
}

fn response_permissions_match_request(
    got: &BTreeMap<String, String>,
    requested: &BTreeMap<String, PermissionAccess>,
) -> bool {
    for (req_name, req_access) in requested {
        if got.get(req_name).map(String::as_str) != Some(req_access.as_str()) {
            return false;
        }
    }
    for (got_name, got_access) in got {
        let matches_requested = requested
            .get(got_name)
            .is_some_and(|req| req.as_str() == got_access.as_str());
        let automatic_metadata_read = got_name == "metadata" && got_access == "read";
        if !matches_requested && !automatic_metadata_read {
            return false;
        }
    }
    true
}

fn parse_minted_token_response(
    endpoint: &GitHubEndpoint,
    mut resp: HttpResponse,
    expected_repo_id: Option<u64>,
    expected_repo_name: Option<&str>,
    permissions: &BTreeMap<String, PermissionAccess>,
    minted_at: Instant,
) -> SandyardResult<MintedToken> {
    if resp.status != 201 && resp.status != 200 {
        let status = resp.status;
        let summary = safe_api_error_detail(&resp.body);
        resp.zero_body();
        return Err(Refusal::new(
            RefusalKind::MissingProtection,
            format!(
                "GitHub refused to mint the narrow App installation token (HTTP {status}{summary})."
            ),
        ));
    }
    let parsed: Result<AccessTokenResponse, _> = serde_json::from_slice(&resp.body);
    resp.zero_body();
    let mut parsed = parsed.map_err(|_| {
        Refusal::new(
            RefusalKind::MissingProtection,
            "GitHub returned a malformed installation access token response.",
        )
    })?;

    if parsed.token.is_empty() {
        return Err(Refusal::new(
            RefusalKind::MissingProtection,
            "GitHub returned an empty installation access token.",
        ));
    }
    let token = SecretBytes::new(std::mem::take(&mut parsed.token).into_bytes());
    let revoke_and_refuse = |mut msg: String| -> SandyardResult<MintedToken> {
        if !best_effort_revoke_token(endpoint, &token) {
            msg.push_str(UNUSABLE_TOKEN_NOT_REVOKED);
        }
        Err(Refusal::new(RefusalKind::MissingProtection, msg))
    };

    // Parse GitHub's RFC-3339 timestamp (`YYYY-MM-DDTHH:MM:SSZ` or `.mmmZ`).
    let expires_at = match parse_github_timestamp(&parsed.expires_at) {
        Ok(ts) => ts,
        Err(msg) => return revoke_and_refuse(msg),
    };

    if parsed.repository_selection.as_deref() != Some("selected") {
        return revoke_and_refuse(
            "GitHub returned an installation token without `repository_selection: \"selected\"`."
                .to_owned(),
        );
    }

    let Some(ref got_perms) = parsed.permissions else {
        return revoke_and_refuse(
            "GitHub returned an installation token without a `permissions` map.".to_owned(),
        );
    };
    if !response_permissions_match_request(got_perms, permissions) {
        return revoke_and_refuse(
            "GitHub returned an installation token whose permissions do not match what was requested."
                .to_owned(),
        );
    }

    let Some(ref repos) = parsed.repositories else {
        return revoke_and_refuse(
            "GitHub returned an installation token without a single-entry `repositories` list."
                .to_owned(),
        );
    };
    if repos.len() != 1 {
        return revoke_and_refuse(format!(
            "GitHub returned an installation token covering {} repositories instead of 1.",
            repos.len()
        ));
    }
    let repo_entry = &repos[0];
    if repo_entry.id == 0 {
        return revoke_and_refuse(
            "GitHub returned repository ID 0 on an installation token.".to_owned(),
        );
    }
    if let Some(expected_id) = expected_repo_id
        && repo_entry.id != expected_id
    {
        return revoke_and_refuse(
            "GitHub returned an installation token for an unexpected repository ID.".to_owned(),
        );
    }
    if let Some(want_name) = expected_repo_name {
        let Some(got_name) = repo_entry.name.as_deref() else {
            return revoke_and_refuse(
                "GitHub returned an installation token without the repository name.".to_owned(),
            );
        };
        if !got_name.eq_ignore_ascii_case(want_name) {
            return revoke_and_refuse(
                "GitHub returned an installation token for an unexpected repository name."
                    .to_owned(),
            );
        }
    }

    Ok(MintedToken {
        token,
        repository_id: repo_entry.id,
        permissions: permissions.clone(),
        minted_at,
        expires_at,
    })
}

fn parse_github_timestamp(raw: &str) -> Result<Timestamp, String> {
    if raw.len() == 20 && raw.ends_with('Z') {
        let with_ms = format!("{}.000Z", &raw[..19]);
        Timestamp::parse_rfc3339(&with_ms)
            .map_err(|_| "GitHub returned an invalid `expires_at` timestamp.".to_owned())
    } else {
        Timestamp::parse_rfc3339(raw)
            .map_err(|_| "GitHub returned an invalid `expires_at` timestamp.".to_owned())
    }
}

/// Returns whether the token is dead now: GitHub has revoked it, or does not know it any more.
pub(crate) fn best_effort_revoke_token(endpoint: &GitHubEndpoint, token: &SecretBytes) -> bool {
    match https_json_request(endpoint, "DELETE", "/installation/token", token, None) {
        Ok(mut resp) => {
            resp.zero_body();
            matches!(resp.status, 204 | 401)
        }
        Err(_) => false,
    }
}

// ---------------------------------------------------------------------------
// Rule Check (F76)
// ---------------------------------------------------------------------------

struct VerifiedRepoRule {
    repository_id: u64,
    installation_id: u64,
    /// How many short-lived tokens of this check GitHub did not revoke when asked.
    not_revoked: u32,
}

/// What the owner reads about tokens of a rule check that GitHub did not revoke: in the terminal
/// after `push on`, and in the log of a run after the check of its start. It never names a token.
pub fn rule_tokens_not_revoked(count: u32) -> Option<String> {
    match count {
        0 => None,
        1 => Some(
            "GitHub did not revoke a short-lived token of the rule check when Sandyard asked \
             for it. It never was in a yard, and ends by itself within the hour."
                .to_owned(),
        ),
        n => Some(format!(
            "GitHub did not revoke {n} short-lived tokens of the rule check when Sandyard asked \
             for it. They never were in a yard, and each ends by itself within the hour."
        )),
    }
}

/// The same words for a check that refused: its refusal ends with them, and may also say that a
/// token which was not the one asked for was not revoked. The log of a run gets only these fixed
/// words, never the refusal, which can name folders of the owner.
pub fn rule_tokens_not_revoked_in(refusal: &Refusal) -> Option<String> {
    let said = refusal.message.as_str();
    let ends_with = |count| rule_tokens_not_revoked(count).is_some_and(|n| said.ends_with(&n));
    let counted = (1..=2).find(|&count| ends_with(count)).unwrap_or(0);
    let unusable = said
        .matches(UNUSABLE_TOKEN_NOT_REVOKED.trim_start())
        .count();
    rule_tokens_not_revoked(counted + u32::try_from(unusable).unwrap_or(u32::MAX - 2))
}

/// A refusal of the check says it too.
fn with_tokens_not_revoked(mut refusal: Refusal, count: u32) -> Refusal {
    if let Some(note) = rule_tokens_not_revoked(count) {
        refusal.message = format!("{} {note}", refusal.message);
    }
    refusal
}

#[derive(Deserialize)]
struct InstallationResponse {
    id: u64,
    #[serde(default)]
    app_id: Option<u64>,
}

#[derive(Deserialize)]
struct RepoMetadataResponse {
    id: u64,
    full_name: String,
    default_branch: String,
    #[serde(default)]
    fork: bool,
}

#[derive(Deserialize)]
struct RulesetSummary {
    id: u64,
    #[serde(default)]
    target: Option<String>,
}

#[derive(Deserialize)]
struct RulesetDetail {
    id: u64,
    #[serde(default)]
    name: String,
    #[serde(default)]
    target: Option<String>,
    enforcement: String,
    #[serde(default)]
    current_user_can_bypass: Option<serde_json::Value>,
    #[serde(default)]
    conditions: Option<RulesetConditions>,
    #[serde(default)]
    rules: Vec<RulesetRule>,
}

#[derive(Deserialize)]
struct RulesetConditions {
    #[serde(default)]
    ref_name: Option<RefNameCondition>,
}

#[derive(Deserialize)]
struct RefNameCondition {
    #[serde(default)]
    include: Vec<String>,
    #[serde(default)]
    exclude: Vec<String>,
}

#[derive(Deserialize)]
struct RulesetRule {
    #[serde(rename = "type")]
    rule_type: String,
    #[serde(default)]
    parameters: Option<UpdateRuleParameters>,
}

#[derive(Deserialize)]
struct UpdateRuleParameters {
    #[serde(default)]
    update_allows_fetch_and_merge: Option<bool>,
}

#[derive(Deserialize)]
struct BranchRuleEntry {
    #[serde(rename = "type")]
    rule_type: String,
    #[serde(default)]
    ruleset_id: Option<u64>,
    #[serde(default)]
    parameters: Option<UpdateRuleParameters>,
}

fn check_rule_with_key(
    repository: &str,
    app_id: u64,
    key_pem: &SecretBytes,
    known_ids: Option<(u64, u64)>,
    endpoint: &GitHubEndpoint,
) -> SandyardResult<VerifiedRepoRule> {
    let (owner, repo) = parse_repository_slug(repository)?;
    let jwt = sign_app_jwt(app_id, key_pem.as_bytes(), current_unix_secs())?;

    // 1. Discover the App's installation ID on `owner/repo`.
    let inst_path = format!("/repos/{owner}/{repo}/installation");
    let mut inst_resp = https_json_request(endpoint, "GET", &inst_path, &jwt, None)?;
    if inst_resp.status == 404 {
        inst_resp.zero_body();
        return Err(Refusal::new(
            RefusalKind::MissingProtection,
            format!(
                "GitHub App {app_id} is not installed on `{}`.",
                escape_control_chars(repository, false)
            ),
        ));
    }
    if inst_resp.status != 200 {
        let status = inst_resp.status;
        let detail = safe_api_error_detail(&inst_resp.body);
        inst_resp.zero_body();
        return Err(Refusal::new(
            RefusalKind::MissingProtection,
            format!(
                "Could not verify GitHub App installation on `{}` (HTTP {status}{detail}).",
                escape_control_chars(repository, false)
            ),
        ));
    }
    let inst: Result<InstallationResponse, _> = serde_json::from_slice(&inst_resp.body);
    inst_resp.zero_body();
    let inst = inst.map_err(|_| {
        Refusal::new(
            RefusalKind::MissingProtection,
            "GitHub returned a malformed App installation response.",
        )
    })?;
    if inst.id == 0 || inst.app_id != Some(app_id) {
        return Err(Refusal::new(
            RefusalKind::MissingProtection,
            "GitHub returned an installation that does not match the configured App ID.",
        ));
    }

    // 2. Resolve the numeric `repository_id` (using this project's stored configuration when
    //    available, or a short-lived single-repository discovery token that reads `meta.id` and is
    //    revoked at once), then mint the rule-check token strictly by numeric
    //    `repository_ids: [repository_id]` through `mint_installation_token`.
    let mut not_revoked = 0;
    let repository_id =
        match known_ids.filter(|&(inst_id, repo_id)| inst_id == inst.id && repo_id > 0) {
            Some((_, repo_id)) => repo_id,
            None => {
                let (id, revoked) =
                    discover_repository_id_by_name(endpoint, &jwt, inst.id, &owner, &repo)?;
                not_revoked += u32::from(!revoked);
                id
            }
        };

    let req = TokenMintRequest::for_rule_check(inst.id, repository_id);
    let read_token = mint_installation_token(endpoint, app_id, key_pem.as_bytes(), &req)
        .map_err(|e| with_tokens_not_revoked(e, not_revoked))?;

    // Always revoke the short-lived `administration: read` token before returning. A token that
    // GitHub does not revoke is counted, and the caller tells the owner.
    let result =
        inspect_branch_rules_with_token(endpoint, &owner, &repo, app_id, inst.id, &read_token);
    not_revoked += u32::from(!best_effort_revoke_token(endpoint, &read_token.token));
    match result {
        Ok(rule) => Ok(VerifiedRepoRule {
            not_revoked,
            ..rule
        }),
        Err(e) => Err(with_tokens_not_revoked(e, not_revoked)),
    }
}

/// Discovers the numeric `repository_id` of a private or public repository when it is not yet
/// stored on disk (`GET /repos/{owner}/{repo}` requires an installation token on private
/// repositories). Mints a single-repository `administration: read` token scoped to `[repo_name]`,
/// cross-checks the token's repository ID against `GET /repos/{owner}/{repo}`, and immediately
/// revokes that discovery token before returning `meta.id`, with whether GitHub has revoked it.
fn discover_repository_id_by_name(
    endpoint: &GitHubEndpoint,
    jwt: &SecretBytes,
    installation_id: u64,
    owner: &str,
    repo_name: &str,
) -> SandyardResult<(u64, bool)> {
    if installation_id == 0 || repo_name.is_empty() || repo_name.contains('/') {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            "Minting a discovery rule-check token requires a single repository name.",
        ));
    }
    let mut permissions = BTreeMap::new();
    permissions.insert("administration".to_owned(), PermissionAccess::Read);
    validate_permissions_map(&permissions)?;

    #[derive(Serialize)]
    struct NameScopedMintBody<'a> {
        repositories: [&'a str; 1],
        permissions: &'a BTreeMap<String, PermissionAccess>,
    }

    let body = serde_json::to_vec(&NameScopedMintBody {
        repositories: [repo_name],
        permissions: &permissions,
    })
    .map_err(|e| Refusal::new(RefusalKind::InternalError, e.to_string()))?;

    let path = format!("/app/installations/{installation_id}/access_tokens");
    let minted_at = Instant::now();
    let resp = https_json_request(endpoint, "POST", &path, jwt, Some(&body))?;
    let disc_token = parse_minted_token_response(
        endpoint,
        resp,
        None,
        Some(repo_name),
        &permissions,
        minted_at,
    )?;

    let meta_res = fetch_verified_repo_metadata(endpoint, owner, repo_name, &disc_token);
    let revoked = best_effort_revoke_token(endpoint, &disc_token.token);
    match meta_res {
        Ok(meta) => Ok((meta.id, revoked)),
        Err(e) => Err(with_tokens_not_revoked(e, u32::from(!revoked))),
    }
}

fn fetch_verified_repo_metadata(
    endpoint: &GitHubEndpoint,
    owner: &str,
    repo: &str,
    read_token: &MintedToken,
) -> SandyardResult<RepoMetadataResponse> {
    let expected_full = format!("{owner}/{repo}");
    let repo_path = format!("/repos/{owner}/{repo}");
    let mut repo_resp = https_json_request(endpoint, "GET", &repo_path, &read_token.token, None)?;
    if repo_resp.status != 200 {
        let status = repo_resp.status;
        let detail = safe_api_error_detail(&repo_resp.body);
        repo_resp.zero_body();
        return Err(Refusal::new(
            RefusalKind::MissingProtection,
            format!(
                "Could not read repository metadata for `{}` (HTTP {status}{detail}).",
                escape_control_chars(&expected_full, false)
            ),
        ));
    }
    let meta: Result<RepoMetadataResponse, _> = serde_json::from_slice(&repo_resp.body);
    repo_resp.zero_body();
    let meta = meta.map_err(|_| {
        Refusal::new(
            RefusalKind::MissingProtection,
            "GitHub returned malformed repository metadata.",
        )
    })?;
    if meta.id == 0 || !meta.full_name.eq_ignore_ascii_case(&expected_full) {
        return Err(Refusal::new(
            RefusalKind::MissingProtection,
            "GitHub returned repository metadata that did not match the requested repository.",
        ));
    }
    if read_token.repository_id != meta.id {
        return Err(Refusal::new(
            RefusalKind::MissingProtection,
            "GitHub repository ID disagreed with the installation token's repository ID.",
        ));
    }
    Ok(meta)
}

fn fetch_ruleset_detail(
    endpoint: &GitHubEndpoint,
    owner: &str,
    repo: &str,
    expected_full: &str,
    ruleset_id: u64,
    token: &SecretBytes,
) -> SandyardResult<RulesetDetail> {
    if ruleset_id == 0 {
        return Err(Refusal::new(
            RefusalKind::MissingProtection,
            "GitHub returned a ruleset with ID 0.",
        ));
    }
    let detail_path = format!("/repos/{owner}/{repo}/rulesets/{ruleset_id}?includes_parents=true");
    let mut detail_resp = https_json_request(endpoint, "GET", &detail_path, token, None)?;
    if detail_resp.status != 200 {
        let status = detail_resp.status;
        let detail = safe_api_error_detail(&detail_resp.body);
        detail_resp.zero_body();
        return Err(Refusal::new(
            RefusalKind::MissingProtection,
            format!(
                "Could not read ruleset {ruleset_id} on `{}` (HTTP {status}{detail}).",
                escape_control_chars(expected_full, false)
            ),
        ));
    }
    let parsed: Result<RulesetDetail, _> = serde_json::from_slice(&detail_resp.body);
    detail_resp.zero_body();
    let ruleset = parsed.map_err(|_| {
        Refusal::new(
            RefusalKind::MissingProtection,
            format!("GitHub returned malformed JSON for ruleset {ruleset_id}."),
        )
    })?;
    if ruleset.id != ruleset_id {
        return Err(Refusal::new(
            RefusalKind::MissingProtection,
            format!(
                "GitHub returned mismatched ID {} when reading ruleset {ruleset_id}.",
                ruleset.id
            ),
        ));
    }
    if ruleset.target.is_none() {
        return Err(Refusal::new(
            RefusalKind::MissingProtection,
            format!("GitHub returned ruleset {ruleset_id} without a `target` field."),
        ));
    }
    Ok(ruleset)
}

fn verify_ruleset_cannot_be_bypassed(
    app_id: u64,
    ruleset: &RulesetDetail,
    shown_branch: &str,
) -> SandyardResult<()> {
    let shown_name = if ruleset.name.trim().is_empty() {
        format!("id {}", ruleset.id)
    } else {
        format!(
            "`{}` (id {})",
            escape_control_chars(ruleset.name.trim(), false),
            ruleset.id
        )
    };
    match &ruleset.current_user_can_bypass {
        Some(serde_json::Value::String(val)) if val == "never" => Ok(()),
        Some(serde_json::Value::String(val))
            if matches!(val.as_str(), "always" | "pull_requests_only" | "exempt") =>
        {
            Err(Refusal::new(
                RefusalKind::MissingProtection,
                format!(
                    "GitHub App {app_id} can bypass branch ruleset {shown_name} on `{shown_branch}` (`current_user_can_bypass` is `{val}`, expected `never`)."
                ),
            )
            .with_hint(
                "Remove the GitHub App from the bypass list of every ruleset protecting your default branch.",
            ))
        }
        Some(serde_json::Value::String(other)) => Err(Refusal::new(
            RefusalKind::MissingProtection,
            format!(
                "GitHub returned unexpected `current_user_can_bypass` value `{}` for branch ruleset {shown_name} on `{shown_branch}` (expected `never`).",
                escape_control_chars(other, false)
            ),
        )),
        None | Some(serde_json::Value::Null) => Err(Refusal::new(
            RefusalKind::MissingProtection,
            format!(
                "GitHub omitted `current_user_can_bypass` for branch ruleset {shown_name} on `{shown_branch}`; refusing because non-bypass could not be verified."
            ),
        )),
        Some(_) => Err(Refusal::new(
            RefusalKind::MissingProtection,
            format!(
                "GitHub returned a malformed non-string `current_user_can_bypass` field for branch ruleset {shown_name} on `{shown_branch}`."
            ),
        )),
    }
}

fn inspect_branch_rules_with_token(
    endpoint: &GitHubEndpoint,
    owner: &str,
    repo: &str,
    app_id: u64,
    installation_id: u64,
    read_token: &MintedToken,
) -> SandyardResult<VerifiedRepoRule> {
    let expected_full = format!("{owner}/{repo}");
    let meta = fetch_verified_repo_metadata(endpoint, owner, repo, read_token)?;
    let default_branch = meta.default_branch.trim();
    if default_branch.is_empty() {
        return Err(Refusal::new(
            RefusalKind::MissingProtection,
            format!(
                "Repository `{}` has no default branch yet; push an initial commit and add an active branch ruleset first.",
                escape_control_chars(&expected_full, false)
            ),
        ));
    }
    let shown_branch = escape_control_chars(default_branch, false);

    // Fetch all rulesets applying to the repository (including organization rulesets via
    // `includes_parents=true`) so we can distinguish: no ruleset on default branch, ruleset
    // disabled/evaluate, active ruleset lacking `Restrict updates`, and active update-restricting
    // rulesets where `current_user_can_bypass` must be `"never"` on every single one.
    let rulesets_prefix = format!("/repos/{owner}/{repo}/rulesets");
    let rulesets_id_prefix = format!("/repositories/{}/rulesets", meta.id);
    let summaries = fetch_paginated::<RulesetSummary>(
        endpoint,
        &read_token.token,
        &format!("{rulesets_prefix}?includes_parents=true"),
        &[&rulesets_prefix, &rulesets_id_prefix],
    )?;

    let mut seen_summary_ids = BTreeSet::new();
    let mut matching_inactive_names = Vec::new();
    let mut matching_active_without_update = false;
    let mut has_provable_qualifying_ruleset = false;
    let mut checked_bypass_ids = BTreeSet::new();
    let mut rulesets_to_check_bypass: Vec<RulesetDetail> = Vec::new();

    for summary in summaries {
        if summary.id == 0 {
            return Err(Refusal::new(
                RefusalKind::MissingProtection,
                "GitHub returned a ruleset summary with ID 0.",
            ));
        }
        if !seen_summary_ids.insert(summary.id) {
            return Err(Refusal::new(
                RefusalKind::MissingProtection,
                format!(
                    "GitHub returned duplicate ruleset ID {} across paginated results.",
                    summary.id
                ),
            ));
        }
        if summary.target.as_deref().is_some_and(|t| t != "branch") {
            continue;
        }
        let ruleset = fetch_ruleset_detail(
            endpoint,
            owner,
            repo,
            &expected_full,
            summary.id,
            &read_token.token,
        )?;
        if ruleset.target.as_deref() != Some("branch") {
            continue;
        }
        let (provably_targets, might_target) =
            evaluate_ruleset_branch_target(&ruleset, default_branch);
        if !provably_targets && !might_target {
            continue;
        }
        if ruleset.enforcement != "active" {
            if provably_targets {
                matching_inactive_names.push(format!(
                    "`{}` ({})",
                    escape_control_chars(&ruleset.name, false),
                    escape_control_chars(&ruleset.enforcement, false)
                ));
            }
            continue;
        }
        if ruleset_restricts_updates(&ruleset.rules, meta.fork) {
            if provably_targets {
                has_provable_qualifying_ruleset = true;
            }
            checked_bypass_ids.insert(ruleset.id);
            rulesets_to_check_bypass.push(ruleset);
        } else if provably_targets {
            matching_active_without_update = true;
        }
    }

    if !has_provable_qualifying_ruleset {
        if matching_active_without_update {
            return Err(Refusal::new(
                RefusalKind::MissingProtection,
                format!(
                    "The active branch ruleset on `{shown_branch}` does not restrict updates (`Restrict updates`)."
                ),
            )
            .with_hint(
                "Enable `Restrict updates` in the branch ruleset for your default branch so only bypass actors can update it.",
            ));
        }
        if !matching_inactive_names.is_empty() {
            return Err(Refusal::new(
                RefusalKind::MissingProtection,
                format!(
                    "The branch ruleset on `{shown_branch}` is not active: {}.",
                    matching_inactive_names.join(", ")
                ),
            )
            .with_hint(
                "Set the ruleset's enforcement status to `Active` on GitHub, then try again.",
            ));
        }
        return Err(Refusal::new(
            RefusalKind::MissingProtection,
            format!(
                "No branch ruleset protects the default branch `{shown_branch}` of `{}`.",
                escape_control_chars(&expected_full, false)
            ),
        )
        .with_hint(
            "Create an active branch ruleset targeting your default branch with `Restrict updates` switched on.",
        ));
    }

    // Confirm with GitHub's authoritative branch-rule evaluator that `type == "update"` is in
    // force on `default_branch` right now, and inspect every `ruleset_id` it names (refusing any
    // update-restricting rule whose `ruleset_id` is missing or zero so its bypass status can never
    // go unchecked).
    let encoded_branch = percent_encode_path_segment(default_branch);
    let branch_rules_prefix = format!("/repos/{owner}/{repo}/rules/branches/{encoded_branch}");
    let branch_rules_id_prefix =
        format!("/repositories/{}/rules/branches/{encoded_branch}", meta.id);
    let active_rules = fetch_paginated::<BranchRuleEntry>(
        endpoint,
        &read_token.token,
        &format!("{branch_rules_prefix}?"),
        &[&branch_rules_prefix, &branch_rules_id_prefix],
    )?;
    let mut branch_update_active = false;
    for rule in &active_rules {
        let restricts_update = rule.rule_type == "update"
            && !(meta.fork
                && rule
                    .parameters
                    .as_ref()
                    .and_then(|p| p.update_allows_fetch_and_merge)
                    .unwrap_or(false));
        if !restricts_update {
            continue;
        }
        let Some(rid) = rule.ruleset_id.filter(|&id| id > 0) else {
            return Err(Refusal::new(
                RefusalKind::MissingProtection,
                format!(
                    "GitHub reported an active `Restrict updates` rule on `{shown_branch}` without a valid `ruleset_id`; refusing because its bypass status cannot be checked."
                ),
            ));
        };
        branch_update_active = true;
        if checked_bypass_ids.insert(rid) {
            let extra = fetch_ruleset_detail(
                endpoint,
                owner,
                repo,
                &expected_full,
                rid,
                &read_token.token,
            )?;
            if extra.enforcement != "active" || !ruleset_restricts_updates(&extra.rules, meta.fork)
            {
                return Err(Refusal::new(
                    RefusalKind::MissingProtection,
                    format!(
                        "GitHub reported ruleset {rid} on `{shown_branch}`, but ruleset {rid} is not an active update-restricting ruleset."
                    ),
                ));
            }
            rulesets_to_check_bypass.push(extra);
        }
    }
    if !branch_update_active {
        return Err(Refusal::new(
            RefusalKind::MissingProtection,
            format!(
                "GitHub reports no active `Restrict updates` rule in force on `{shown_branch}`."
            ),
        ));
    }

    // Every active ruleset that restricts updates on `default_branch` (repository rulesets and
    // organization rulesets alike) must say `current_user_can_bypass == "never"`.
    for ruleset in &rulesets_to_check_bypass {
        verify_ruleset_cannot_be_bypassed(app_id, ruleset, &shown_branch)?;
    }

    Ok(VerifiedRepoRule {
        repository_id: meta.id,
        installation_id,
        not_revoked: 0,
    })
}

fn ruleset_restricts_updates(rules: &[RulesetRule], is_fork: bool) -> bool {
    rules.iter().any(|rule| {
        rule.rule_type == "update"
            && !(is_fork
                && rule
                    .parameters
                    .as_ref()
                    .and_then(|p| p.update_allows_fetch_and_merge)
                    .unwrap_or(false))
    })
}

/// Returns `(provably_targets_branch, might_target_branch)` so ambiguous glob tokens (such as
/// `[...]` or unknown `~...` condition tokens) can neither grant unverified protection nor hide a
/// ruleset from the `current_user_can_bypass == "never"` check.
fn evaluate_ruleset_branch_target(ruleset: &RulesetDetail, default_branch: &str) -> (bool, bool) {
    let Some(ref_cond) = ruleset
        .conditions
        .as_ref()
        .and_then(|c| c.ref_name.as_ref())
    else {
        return (false, false);
    };
    let full_ref = format!("refs/heads/{default_branch}");
    let is_ambiguous = |pat: &str| match pat {
        "~DEFAULT_BRANCH" | "~ALL" => false,
        p if p.starts_with('~') => true,
        p if p.starts_with("refs/heads/") => p
            .bytes()
            .any(|b| matches!(b, b'[' | b']' | b'{' | b'}' | b'\\')),
        p if p.starts_with("refs/tags/") => false,
        _ => true,
    };
    let definitely_matches = |pat: &str| match pat {
        "~DEFAULT_BRANCH" | "~ALL" => true,
        p if p.starts_with("refs/heads/") && !is_ambiguous(p) => fnmatch_ref(p, &full_ref),
        _ => false,
    };
    let any_definite_include = ref_cond.include.iter().any(|p| definitely_matches(p));
    let any_ambiguous_include = ref_cond.include.iter().any(|p| is_ambiguous(p));
    let any_definite_exclude = ref_cond.exclude.iter().any(|p| definitely_matches(p));
    let any_ambiguous_exclude = ref_cond.exclude.iter().any(|p| is_ambiguous(p));

    let provably_targets = any_definite_include && !any_definite_exclude && !any_ambiguous_exclude;
    let might_target = (any_definite_include || any_ambiguous_include) && !any_definite_exclude;
    (provably_targets, might_target)
}

/// Pathname-aware (`FNM_PATHNAME`) `*`, `**`, and `?` matcher for GitHub ruleset `refs/heads/...`
/// patterns (`*` and `?` do not cross `/`, while `**` does).
fn fnmatch_ref(pattern: &str, text: &str) -> bool {
    glob_match_bytes(pattern.as_bytes(), text.as_bytes(), false)
}

fn glob_match_bytes(pat: &[u8], text: &[u8], star_crosses_slash: bool) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);
    while ti < text.len() {
        if pi < pat.len() && (pat[pi] == b'?' && (star_crosses_slash || text[ti] != b'/')) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
            let double = pi + 1 < pat.len() && pat[pi + 1] == b'*';
            if double {
                while pi < pat.len() && pat[pi] == b'*' {
                    pi += 1;
                }
                // `**` crosses `/` unconditionally; explore recursively for soundness when mixed
                // with single `*`.
                if pi == pat.len() {
                    return true;
                }
                for next_ti in ti..=text.len() {
                    if glob_match_bytes(&pat[pi..], &text[next_ti..], star_crosses_slash) {
                        return true;
                    }
                }
                return false;
            }
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < pat.len() && pat[pi] == text[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            if !star_crosses_slash && text[star_ti] == b'/' {
                return false;
            }
            star_ti += 1;
            ti = star_ti;
            pi = sp + 1;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

fn percent_encode_path_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn fetch_paginated<T: for<'de> Deserialize<'de>>(
    endpoint: &GitHubEndpoint,
    token: &SecretBytes,
    base_path_with_query: &str,
    allowed_path_prefixes: &[&str],
) -> SandyardResult<Vec<T>> {
    let sep = if base_path_with_query.ends_with('?') {
        ""
    } else if base_path_with_query.contains('?') {
        "&"
    } else {
        "?"
    };
    let mut all = Vec::new();
    let mut next_path = format!("{base_path_with_query}{sep}per_page=100&page=1");
    for page in 1..=MAX_PAGINATION_PAGES {
        let mut resp = https_json_request(endpoint, "GET", &next_path, token, None)?;
        if resp.status != 200 {
            let status = resp.status;
            let detail = safe_api_error_detail(&resp.body);
            resp.zero_body();
            return Err(Refusal::new(
                RefusalKind::MissingProtection,
                format!("GitHub rules request failed (HTTP {status}{detail})."),
            ));
        }
        let link_next = resp.link_rel_next.take();
        let items: Result<Vec<T>, _> = serde_json::from_slice(&resp.body);
        resp.zero_body();
        let items = items.map_err(|_| {
            Refusal::new(
                RefusalKind::MissingProtection,
                "GitHub returned malformed JSON for branch rules.",
            )
        })?;
        let count = items.len();
        all.extend(items);
        match link_next {
            Some(Ok(raw_next_url)) => {
                next_path =
                    validate_same_origin_next_path(&raw_next_url, endpoint, allowed_path_prefixes)?;
            }
            Some(Err(())) => {
                return Err(Refusal::new(
                    RefusalKind::MissingProtection,
                    "GitHub returned a malformed pagination Link header.",
                ));
            }
            None if count < 100 => return Ok(all),
            None => {
                next_path = format!("{base_path_with_query}{sep}per_page=100&page={}", page + 1);
            }
        }
    }
    Err(Refusal::new(
        RefusalKind::MissingProtection,
        "GitHub returned too many paginated ruleset pages; refusing pagination that could not finish.",
    ))
}

fn validate_same_origin_next_path(
    raw_url: &str,
    endpoint: &GitHubEndpoint,
    allowed_path_prefixes: &[&str],
) -> SandyardResult<String> {
    let Some(after_scheme) = raw_url.strip_prefix("https://") else {
        return Err(Refusal::new(
            RefusalKind::MissingProtection,
            "GitHub pagination Link header did not use HTTPS.",
        ));
    };
    let Some((authority, rest)) = after_scheme.split_once('/') else {
        return Err(Refusal::new(
            RefusalKind::MissingProtection,
            "GitHub pagination Link header lacked a request path.",
        ));
    };
    let host_with_port = format!("{}:{}", endpoint.server_name, endpoint.port);
    if !authority.eq_ignore_ascii_case(&endpoint.server_name)
        && !authority.eq_ignore_ascii_case(&host_with_port)
    {
        return Err(Refusal::new(
            RefusalKind::MissingProtection,
            "GitHub pagination Link header pointed to a different host.",
        ));
    }
    let path_and_query = format!("/{rest}");
    let matches_allowed_prefix = allowed_path_prefixes.iter().any(|prefix| {
        path_and_query
            .strip_prefix(*prefix)
            .is_some_and(|tail| tail.is_empty() || tail.starts_with('?'))
    });
    if path_and_query.contains('#')
        || path_and_query.bytes().any(|b| b < 0x21 || b == 0x7f)
        || !matches_allowed_prefix
    {
        return Err(Refusal::new(
            RefusalKind::MissingProtection,
            "GitHub pagination Link header pointed outside the expected API path.",
        ));
    }
    Ok(path_and_query)
}

// ---------------------------------------------------------------------------
// Workflow Trigger Scanner (F77)
// ---------------------------------------------------------------------------

/// Scans `.github/workflows/*.yml` and `*.yaml` inside `worktree_root` (without following symlinks)
/// and returns human-readable `F77` warning lines for every workflow that can run on `agent/*`
/// pushes or pull requests.
pub fn check_project_workflows(worktree_root: &Path) -> SandyardResult<Vec<String>> {
    let root = anchor(worktree_root)?;
    let gh_path = worktree_root.join(".github");
    let Some(gh_dir) = optional(&root, ".github").map_err(at(&gh_path))? else {
        return Ok(Vec::new());
    };
    let gh_meta = gh_dir.metadata().map_err(error).map_err(at(&gh_path))?;
    owned(&gh_meta).map_err(at(&gh_path))?;
    if !gh_meta.is_dir() {
        return Ok(Vec::new());
    }

    let wf_path = gh_path.join("workflows");
    let Some(wf_dir) = optional(&gh_dir, "workflows").map_err(at(&wf_path))? else {
        return Ok(Vec::new());
    };
    let wf_meta = wf_dir.metadata().map_err(error).map_err(at(&wf_path))?;
    owned(&wf_meta).map_err(at(&wf_path))?;
    if !wf_meta.is_dir() {
        return Ok(Vec::new());
    }

    let mut warnings = Vec::new();
    for file_name in names(&wf_dir).map_err(at(&wf_path))? {
        let lower = file_name.to_ascii_lowercase();
        if !lower.ends_with(".yml") && !lower.ends_with(".yaml") {
            continue;
        }
        let entry_path = wf_path.join(&file_name);
        let entry = child(&wf_dir, Path::new(&file_name))
            .map_err(error)
            .map_err(at(&entry_path))?;
        let m = entry.metadata().map_err(error).map_err(at(&entry_path))?;
        owned(&m).map_err(at(&entry_path))?;
        if !m.is_file() {
            return Err(at(&entry_path)(refuse(
                "expected regular file in `.github/workflows`",
            )));
        }
        if m.len() > MAX_WORKFLOW_FILE_BYTES {
            warnings.push(format!(
                "workflow `.github/workflows/{}` exceeds 256 KiB and could not be checked; verify that it excludes `agent/**`.",
                escape_control_chars(&file_name, false)
            ));
            continue;
        }
        let mut content = String::new();
        File::open(pinned(&entry))
            .map_err(error)
            .map_err(at(&entry_path))?
            .take(MAX_WORKFLOW_FILE_BYTES + 1)
            .read_to_string(&mut content)
            .map_err(error)
            .map_err(at(&entry_path))?;

        if let Some(reason) = workflow_runs_on_agent_branches(&content) {
            let advice = if Some(reason) == agent_trigger_reason("push") {
                "Exclude `agent/**` from pushes with `branches-ignore: ['agent/**']` or `branches: [main]`, or require approval for access to repository secrets."
            } else if reason.contains("`pull_request`") {
                "Branch filters on pull requests select the base branch. Keep repository secrets out of these jobs or require approval for access."
            } else {
                "Check whether jobs can run on `agent/**` and require approval for access to repository secrets."
            };
            warnings.push(format!(
                "workflow `.github/workflows/{}` {reason}. {advice}",
                escape_control_chars(&file_name, false)
            ));
        }
    }
    Ok(warnings)
}

/// Inspects a GitHub Actions workflow YAML document and returns a short reason if it can run on
/// `agent/<yard>/<branch>` pushes or pull requests, failing toward a warning whenever the YAML uses
/// flow mappings, multi-line flow forms, YAML anchors/aliases, character-class globs, or any
/// structure this lightweight scanner cannot prove safe.
pub fn workflow_runs_on_agent_branches(yaml: &str) -> Option<&'static str> {
    let lines: Vec<&str> = yaml.lines().collect();
    let mut doc_separators = 0usize;
    let mut seen_content = false;
    let mut on_indices = Vec::new();

    for (idx, &line) in lines.iter().enumerate() {
        let raw = strip_yaml_comment(line);
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if raw
            .as_bytes()
            .iter()
            .take_while(|&&b| b.is_ascii_whitespace())
            .any(|&b| b == b'\t')
        {
            return Some(
                "uses tab indentation in YAML and cannot be verified to exclude `agent/**`",
            );
        }
        if trimmed == "---" {
            doc_separators += 1;
            if seen_content || doc_separators > 1 {
                return Some("contains multiple YAML documents and may trigger on `agent/**`");
            }
            continue;
        }
        if trimmed == "..." {
            continue;
        }
        seen_content = true;
        let indent = leading_spaces(raw);
        if indent == 0 {
            if trimmed.starts_with('?')
                || trimmed.starts_with("<<")
                || trimmed.starts_with('&')
                || trimmed.starts_with('*')
                || trimmed.starts_with('!')
            {
                return Some(
                    "uses advanced top-level YAML syntax and cannot be verified to exclude `agent/**`",
                );
            }
            if strip_top_level_on_key(trimmed).is_some() {
                on_indices.push(idx);
            }
        }
    }

    let &[on_idx] = on_indices.as_slice() else {
        return Some("has no single verifiable top-level `on:` trigger block");
    };
    let raw = strip_yaml_comment(lines[on_idx]);
    let rest = strip_top_level_on_key(raw.trim())
        .unwrap_or_default()
        .trim();
    if !rest.is_empty() {
        return evaluate_inline_on_value(rest);
    }
    evaluate_block_on_mapping(&lines[on_idx + 1..])
}

fn strip_top_level_on_key(trimmed: &str) -> Option<&str> {
    for prefix in ["on:", "\"on\":", "'on':"] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            return Some(rest);
        }
    }
    None
}

fn is_plain_event_ident(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

fn agent_trigger_reason(event: &str) -> Option<&'static str> {
    match event {
        "push" => Some("triggers on `push` without excluding `agent/**`"),
        "pull_request" | "pull_request_target" => {
            Some("triggers on `pull_request` for agent branches")
        }
        "pull_request_review" | "pull_request_review_comment" => {
            Some("triggers on pull-request reviews, which can run on agent pull requests")
        }
        "create" => Some("triggers on `create`, which fires when an agent pushes a new branch"),
        "workflow_run" => {
            Some("triggers on `workflow_run`, which can run after workflows on agent branches")
        }
        _ => None,
    }
}

fn evaluate_inline_on_value(value: &str) -> Option<&'static str> {
    if value.starts_with('[') {
        let Some(inner) = value.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
            return Some("uses a multi-line or unclosed `on: [...]` trigger list");
        };
        let Some(items) = parse_yaml_flow_list_strict(inner) else {
            return Some("uses complex flow or anchor syntax inside `on: [...]`");
        };
        let mut has_push = false;
        let mut has_pr = false;
        let mut other_reason = None;
        for item in &items {
            if !is_plain_event_ident(item) {
                return Some("uses unrecognized trigger syntax inside `on: [...]`");
            }
            match item.as_str() {
                "push" => has_push = true,
                "pull_request" | "pull_request_target" => has_pr = true,
                other => {
                    if let Some(r) = agent_trigger_reason(other) {
                        other_reason = Some(r);
                    }
                }
            }
        }
        return match (has_push, has_pr, other_reason) {
            (true, true, _) => Some("triggers on `push` and `pull_request` across all branches"),
            (true, false, _) => Some("triggers on `push` without excluding `agent/**`"),
            (false, true, _) => Some("triggers on `pull_request` for agent branches"),
            (false, false, Some(r)) => Some(r),
            (false, false, None) => None,
        };
    }

    if value.bytes().any(|b| {
        matches!(
            b,
            b'{' | b'}' | b'[' | b']' | b'&' | b'*' | b'!' | b'|' | b'>' | b',' | b':'
        )
    }) {
        return Some("uses flow or anchor syntax in `on:` that may trigger on `agent/**`");
    }

    let Some(word) = unquote_yaml_scalar_strict(value) else {
        return Some("uses unrecognized `on:` trigger syntax that may run on `agent/**`");
    };
    if !is_plain_event_ident(&word) {
        return Some("uses unrecognized `on:` trigger syntax that may run on `agent/**`");
    }
    agent_trigger_reason(&word)
}

fn evaluate_block_on_mapping(lines: &[&str]) -> Option<&'static str> {
    let mut block: Vec<(usize, String)> = Vec::new();
    for &line in lines {
        let stripped = strip_yaml_comment(line);
        let trimmed = stripped.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "---" || trimmed == "..." {
            break;
        }
        let indent = leading_spaces(stripped);
        if indent == 0 {
            break;
        }
        block.push((indent, trimmed.to_owned()));
    }
    if block.is_empty() {
        return Some("has an empty `on:` trigger block that cannot be verified");
    }

    if block[0].1.starts_with('-') {
        let seq_indent = block[0].0;
        let mut has_push = false;
        let mut has_pr = false;
        let mut other_reason = None;
        for (indent, item) in &block {
            if *indent != seq_indent {
                return Some(
                    "uses nested block-sequence syntax in `on:` that may run on `agent/**`",
                );
            }
            let Some(rest) = item.strip_prefix('-') else {
                return Some("mixes sequence and mapping syntax in `on:`");
            };
            let raw_item = rest.trim();
            if raw_item.is_empty()
                || raw_item.starts_with('&')
                || raw_item.starts_with('*')
                || raw_item.contains(':')
                || raw_item.contains('{')
                || raw_item.contains('[')
            {
                return Some("uses complex sequence item syntax in `on:`");
            }
            let Some(name) = unquote_yaml_scalar_strict(raw_item) else {
                return Some("uses unrecognized trigger name in `on:`");
            };
            if !is_plain_event_ident(&name) {
                return Some("uses unrecognized trigger name in `on:`");
            }
            match name.as_str() {
                "push" => has_push = true,
                "pull_request" | "pull_request_target" => has_pr = true,
                other => {
                    if let Some(r) = agent_trigger_reason(other) {
                        other_reason = Some(r);
                    }
                }
            }
        }
        return match (has_push, has_pr, other_reason) {
            (true, true, _) => Some("triggers on `push` and `pull_request` across all branches"),
            (true, false, _) => Some("triggers on `push` without excluding `agent/**`"),
            (false, true, _) => Some("triggers on `pull_request` for agent branches"),
            (false, false, Some(r)) => Some(r),
            (false, false, None) => None,
        };
    }

    let event_indent = block[0].0;
    let mut push_warn = false;
    let mut pr_warn = false;
    let mut other_reason = None;
    let mut i = 0usize;
    while i < block.len() {
        let (indent, ref text) = block[i];
        if indent < event_indent {
            return Some("uses irregular indentation inside `on:`");
        }
        if indent > event_indent {
            return Some("uses unexpected nested lines inside `on:`");
        }
        let Some((key, after_colon)) = text.split_once(':') else {
            return Some("uses non-mapping syntax inside `on:`");
        };
        let raw_key = key.trim();
        if raw_key == "<<"
            || raw_key.starts_with('&')
            || raw_key.starts_with('*')
            || raw_key.contains('{')
            || raw_key.contains('[')
        {
            return Some("uses YAML merge keys, anchors, or complex keys inside `on:`");
        }
        let Some(event) = unquote_yaml_scalar_strict(raw_key) else {
            return Some("uses an unrecognized event key inside `on:`");
        };
        if !is_plain_event_ident(&event) {
            return Some("uses an unrecognized event key inside `on:`");
        }
        let inline_val = after_colon.trim();
        let start = i + 1;
        let mut end = start;
        while end < block.len() && block[end].0 > event_indent {
            end += 1;
        }
        let sub = &block[start..end];
        match event.as_str() {
            "push" => {
                if event_section_allows_agent(sub, inline_val, true) {
                    push_warn = true;
                }
            }
            "pull_request" | "pull_request_target" => {
                if event_section_allows_agent(sub, inline_val, false) {
                    pr_warn = true;
                }
            }
            other => {
                if let Some(r) = agent_trigger_reason(other) {
                    other_reason = Some(r);
                }
            }
        }
        i = end;
    }

    match (push_warn, pr_warn, other_reason) {
        (true, true, _) => {
            Some("triggers on `push` and `pull_request` without excluding `agent/**`")
        }
        (true, false, _) => Some("triggers on `push` without excluding `agent/**`"),
        (false, true, _) => Some("triggers on `pull_request` without excluding `agent/**`"),
        (false, false, Some(r)) => Some(r),
        (false, false, None) => None,
    }
}

fn event_section_allows_agent(sub: &[(usize, String)], inline_val: &str, is_push: bool) -> bool {
    if sub.is_empty() {
        return true;
    }
    if !inline_val.is_empty() {
        return true;
    }

    let filter_indent = sub[0].0;
    let mut branches: Option<Vec<String>> = None;
    let mut branches_ignore: Option<Vec<String>> = None;
    let mut has_tags_only_filter = false;

    let mut i = 0usize;
    while i < sub.len() {
        let (indent, ref text) = sub[i];
        if indent != filter_indent {
            return true;
        }
        let Some((raw_key, after)) = text.split_once(':') else {
            return true;
        };
        let trimmed_key = raw_key.trim();
        if trimmed_key == "<<" || trimmed_key.starts_with('&') || trimmed_key.starts_with('*') {
            return true;
        }
        let Some(key) = unquote_yaml_scalar_strict(trimmed_key) else {
            return true;
        };
        let after = after.trim();
        let start = i + 1;
        let mut end = start;
        while end < sub.len() && sub[end].0 > filter_indent {
            end += 1;
        }
        match key.as_str() {
            "branches" => {
                let Some(items) = collect_yaml_list_strict(after, &sub[start..end]) else {
                    return true;
                };
                if items.is_empty() {
                    return true;
                }
                branches = Some(items);
            }
            "branches-ignore" => {
                let Some(items) = collect_yaml_list_strict(after, &sub[start..end]) else {
                    return true;
                };
                if items.is_empty() {
                    return true;
                }
                branches_ignore = Some(items);
            }
            "tags" | "tags-ignore" => {
                let Some(items) = collect_yaml_list_strict(after, &sub[start..end]) else {
                    return true;
                };
                if items.is_empty() {
                    return true;
                }
                has_tags_only_filter = true;
            }
            _ => {
                if after.starts_with('&') || after.starts_with('*') {
                    return true;
                }
            }
        }
        i = end;
    }

    // On `pull_request` / `pull_request_target`, GitHub Actions `branches` and `branches-ignore`
    // filter the base branch (for example `main`), not the agent's head branch (`agent/...`).
    if !is_push {
        return true;
    }

    if branches.is_some() && branches_ignore.is_some() {
        return true;
    }
    if let Some(list) = &branches {
        return branches_filter_matches_agent(list);
    }
    if let Some(ignored) = &branches_ignore {
        let has_negation = ignored.iter().any(|p| p.starts_with('!'));
        return has_negation
            || !ignored
                .iter()
                .any(|pat| pattern_excludes_all_agent_branches(pat));
    }
    !has_tags_only_filter
}

/// Evaluates a GitHub Actions `branches:` filter list in order, failing toward a warning unless
/// the list provably excludes every possible branch under `agent/` (`agent/<yard>/<branch...>`).
fn branches_filter_matches_agent(patterns: &[String]) -> bool {
    let mut any_agent_can_match = false;
    for pat in patterns {
        if let Some(neg) = pat.strip_prefix('!') {
            if pattern_excludes_all_agent_branches(neg) {
                any_agent_can_match = false;
            }
        } else if !positive_pattern_cannot_match_any_agent_branch(pat) {
            any_agent_can_match = true;
        }
    }
    any_agent_can_match
}

/// True only when a positive `branches:` pattern uses solely plain branch characters and `*`/`**`
/// wildcards and provably cannot match any branch under `agent/` (`agent/<yard>/<branch...>`).
/// Any pattern containing `?`, `+`, `[...]`, `\`, `{...}`, or other metacharacters fails closed
/// (`false`, causing a warning).
fn positive_pattern_cannot_match_any_agent_branch(pat: &str) -> bool {
    if pat.is_empty()
        || !pat
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b'*'))
    {
        return false;
    }
    let Some(first_star) = pat.find('*') else {
        return !pat.starts_with("agent/");
    };
    let prefix = &pat[..first_star];
    if prefix.len() >= "agent/".len() {
        return !prefix.starts_with("agent/");
    }
    if !"agent/".starts_with(prefix) {
        return true;
    }
    // `prefix` is a prefix of `"agent/"` (`""`, `"a"`, ..., `"agent"`). Without `**`, single `*`
    // never crosses `/`, so `pat` can match only names with the exact same `/` count; every
    // Sandyard agent branch `agent/<yard>/<branch>` has at least two `/`. Patterns starting with
    // `"agent/"` (such as `agent/*`) also warn conservatively.
    !pat.contains("**")
        && !pat.starts_with("agent/")
        && pat.bytes().filter(|&b| b == b'/').count() < 2
}

/// True only when `pattern` in `branches-ignore` (or `!pattern` in `branches`) provably matches
/// every branch under `agent/` (`agent/<yard>/<branch...>` of arbitrary depth).
fn pattern_excludes_all_agent_branches(pattern: &str) -> bool {
    matches!(pattern, "agent/**" | "**" | "agent**" | "agent/**/**")
}

fn collect_yaml_list_strict(
    inline_after_colon: &str,
    sub: &[(usize, String)],
) -> Option<Vec<String>> {
    if inline_after_colon.starts_with('[') {
        if !sub.is_empty() {
            return None;
        }
        let inner = inline_after_colon
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))?;
        return parse_yaml_flow_list_strict(inner);
    }
    if !inline_after_colon.is_empty() {
        if !sub.is_empty() {
            return None;
        }
        return Some(vec![unquote_yaml_scalar_strict(inline_after_colon)?]);
    }
    if sub.is_empty() {
        return None;
    }
    let item_indent = sub[0].0;
    let mut items = Vec::new();
    for (indent, line) in sub {
        if *indent != item_indent {
            return None;
        }
        let rest = line.strip_prefix('-')?.trim();
        items.push(unquote_yaml_scalar_strict(rest)?);
    }
    Some(items)
}

fn parse_yaml_flow_list_strict(inner: &str) -> Option<Vec<String>> {
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            escaped = false;
            cur.push(ch);
            continue;
        }
        match (quote, ch) {
            (Some('"'), '\\') => {
                escaped = true;
                cur.push(ch);
            }
            (Some(q), c) if c == q => {
                quote = None;
                cur.push(c);
            }
            (Some(_), c) => cur.push(c),
            (None, '\'' | '"') => {
                quote = Some(ch);
                cur.push(ch);
            }
            (None, '[' | ']' | '{' | '}' | ':') => return None,
            (None, ',') => {
                let raw_item = cur.trim();
                if !raw_item.is_empty() {
                    items.push(unquote_yaml_scalar_strict(raw_item)?);
                }
                cur.clear();
            }
            (None, c) => cur.push(c),
        }
    }
    if quote.is_some() || escaped {
        return None;
    }
    let raw_tail = cur.trim();
    if !raw_tail.is_empty() {
        items.push(unquote_yaml_scalar_strict(raw_tail)?);
    }
    Some(items)
}

/// Unquotes a simple YAML scalar strictly, returning `None` (which fails toward emitting the F77
/// warning) on double-quoted backslash escapes (such as `"agent/\x2a\x2a"`), interior quotes,
/// YAML anchors/aliases, tags, block-scalar indicators, or flow delimiters.
fn unquote_yaml_scalar_strict(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    if t.starts_with('"') {
        if t.len() < 2 || !t.ends_with('"') {
            return None;
        }
        let inner = &t[1..t.len() - 1];
        if inner.contains('\\') || inner.contains('"') {
            return None;
        }
        return Some(inner.to_owned());
    }
    if t.starts_with('\'') {
        if t.len() < 2 || !t.ends_with('\'') {
            return None;
        }
        let inner = &t[1..t.len() - 1];
        if inner.contains('\'') {
            return None;
        }
        return Some(inner.to_owned());
    }
    if t.starts_with('&')
        || t.starts_with('*')
        || t.starts_with('!')
        || t.starts_with('%')
        || t.starts_with('@')
        || t.starts_with('`')
        || t.starts_with('|')
        || t.starts_with('>')
        || t.contains('{')
        || t.contains('}')
        || t.contains('[')
        || t.contains(']')
        || t.contains('"')
        || t.contains('\'')
    {
        return None;
    }
    Some(t.to_owned())
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let bytes = line.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match quote {
            Some(b'"') if b == b'\\' => escaped = true,
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'\'' || b == b'"' => quote = Some(b),
            None if b == b'#' && (idx == 0 || bytes[idx - 1].is_ascii_whitespace()) => {
                return &line[..idx];
            }
            None => {}
        }
    }
    line
}

fn leading_spaces(line: &str) -> usize {
    line.bytes().take_while(|&b| b == b' ').count()
}

// ---------------------------------------------------------------------------
// Project Remote Discovery, Prompts, and Push State Storage
// ---------------------------------------------------------------------------

fn resolve_project_dir(project: Option<&Path>) -> SandyardResult<PathBuf> {
    match project {
        Some(p) => Ok(p.to_path_buf()),
        None => std::env::current_dir().map_err(|err| {
            Refusal::new(
                RefusalKind::InternalError,
                format!("Could not determine current working directory: {err}"),
            )
        }),
    }
}

/// Discovers `(owner, repo)` on `github.com` from the project's Git configuration via [`SafeGit`].
pub fn discover_project_github_repo(place: &RecordedPlace) -> SandyardResult<(String, String)> {
    let mut remote_name = "origin".to_owned();
    let head_out = SafeGit::owner(place)
        .args(["symbolic-ref", "-q", "HEAD"])
        .run()?;
    if head_out.status_code == 0
        && let Ok(head_ref) = std::str::from_utf8(&head_out.stdout)
        && let Some(branch) = head_ref.trim().strip_prefix("refs/heads/")
        && !branch.is_empty()
    {
        let key = format!("branch.{branch}.remote");
        let branch_remote = SafeGit::owner(place)
            .args(["config", "--includes", "-z", "--get", &key])
            .run()?;
        if branch_remote.status_code == 0
            && let Ok(val) = std::str::from_utf8(&branch_remote.stdout)
        {
            let trimmed = val.trim_end_matches('\0').trim();
            if !trimmed.is_empty() && !trimmed.contains('/') && !trimmed.contains(':') {
                remote_name = trimmed.to_owned();
            }
        }
    }

    let url_key = format!("remote.{remote_name}.url");
    let url_out = SafeGit::owner(place)
        .args(["config", "--includes", "-z", "--get", &url_key])
        .run()?;
    if url_out.status_code != 0 {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "This project has no `{}` configured; add a GitHub remote first.",
                escape_control_chars(&url_key, false)
            ),
        ));
    }
    let raw_url = std::str::from_utf8(&url_out.stdout)
        .map_err(|_| {
            Refusal::new(
                RefusalKind::InvalidRules,
                "The Git remote URL is not valid UTF-8.",
            )
        })?
        .trim_end_matches('\0')
        .trim();
    parse_github_remote_url(raw_url)
}

/// Parses a GitHub remote URL (`https://github.com/OWNER/REPO(.git)`,
/// `git@github.com:OWNER/REPO(.git)`, or `ssh://git@github.com/OWNER/REPO(.git)`), redacting any
/// embedded userinfo on error so credentials in a URL can never be echoed.
pub fn parse_github_remote_url(raw: &str) -> SandyardResult<(String, String)> {
    let tail = if let Some(rest) = raw.strip_prefix("https://") {
        if rest.split('/').next().unwrap_or_default().contains('@') {
            return Err(Refusal::new(
                RefusalKind::GithubLoginFound,
                "The project's GitHub remote URL contains embedded user credentials; remove them and use a plain `https://github.com/OWNER/REPO` URL.",
            ));
        }
        let Some((host, path)) = rest.split_once('/') else {
            return Err(invalid_remote_refusal(raw));
        };
        if !host.eq_ignore_ascii_case("github.com") {
            return Err(invalid_remote_refusal(raw));
        }
        path
    } else if let Some(rest) = raw.strip_prefix("git@") {
        let Some((host, path)) = rest.split_once(':') else {
            return Err(invalid_remote_refusal(raw));
        };
        if !host.eq_ignore_ascii_case("github.com") {
            return Err(invalid_remote_refusal(raw));
        }
        path
    } else if let Some(rest) = raw.strip_prefix("ssh://") {
        let Some((authority, path)) = rest.split_once('/') else {
            return Err(invalid_remote_refusal(raw));
        };
        let host_port = authority.strip_prefix("git@").unwrap_or(authority);
        if host_port.contains('@') {
            return Err(invalid_remote_refusal(raw));
        }
        let host = host_port.strip_suffix(":22").unwrap_or(host_port);
        if !host.eq_ignore_ascii_case("github.com") {
            return Err(invalid_remote_refusal(raw));
        }
        path
    } else {
        return Err(invalid_remote_refusal(raw));
    };

    let cleaned = tail.trim_end_matches('/');
    let cleaned = cleaned.strip_suffix(".git").unwrap_or(cleaned);
    parse_repository_slug(cleaned).map_err(|_| invalid_remote_refusal(raw))
}

fn invalid_remote_refusal(raw: &str) -> Refusal {
    let redacted = redact_url_userinfo(raw);
    Refusal::new(
        RefusalKind::InvalidRules,
        format!(
            "Sandyard pushing supports only `github.com` repositories (`OWNER/REPO`), not `{}`.",
            escape_control_chars(&redacted, false)
        ),
    )
}

/// Hides everything up to the last `@`, wherever it stands: a password can hold an `@` itself, and
/// also a `/`, `?` or `#` that somebody forgot to write as `%2F`. An `@` in a path hides more than
/// needed.
fn redact_url_userinfo(raw: &str) -> String {
    let Some((before, after)) = raw.rsplit_once('@') else {
        return raw.to_owned();
    };
    let is_scheme = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    };
    match before.split_once("://") {
        Some((scheme, _)) if is_scheme(scheme) => format!("{scheme}://[REDACTED]@{after}"),
        _ => format!("[REDACTED]@{after}"),
    }
}

const PROMPT_QUIET: Duration = Duration::from_secs(1);
const PROMPT_CANCEL_MAX: Duration = Duration::from_secs(3);
const CANON_LINE_LIMIT: usize = 4095;
const PASTE_OPEN: &[u8] = b"\x1b[200~";
const PASTE_CLOSE: &[u8] = b"\x1b[201~";
const KEY_PATH_ADVICE: &str = "Give the path of the key file, not the key.";

static CANCEL_PROMPT: AtomicBool = AtomicBool::new(false);

extern "C" fn cancel_prompt(_: libc::c_int) {
    CANCEL_PROMPT.store(true, Ordering::Relaxed);
}

struct ZeroString(String);

impl Drop for ZeroString {
    fn drop(&mut self) {
        // SAFETY: overwriting UTF-8 string bytes with NUL bytes preserves valid UTF-8.
        let bytes = unsafe { self.0.as_bytes_mut() };
        bytes.fill(0);
        std::hint::black_box(bytes);
    }
}

fn zero_slice(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(buf);
}

fn prompt_cancelled() -> Refusal {
    Refusal::new(
        RefusalKind::InvalidCommand,
        "Cancelled. Nothing was stored.",
    )
}

/// For a paste at a question of `push on`: the terminal showed it as it came in.
const PASTED_ON_SCREEN: &str = "If you pasted a private key, it is on your screen now: clear the screen, and make a new key at GitHub if the screen is recorded or shared.";

fn prompt_multiline() -> Refusal {
    Refusal::new(
        RefusalKind::InvalidCommand,
        format!(
            "The answer had more than one line, so nothing was stored. The rest did not go to your shell. {PASTED_ON_SCREEN}"
        ),
    )
    .with_hint(KEY_PATH_ADVICE)
}

fn prompt_too_long() -> Refusal {
    Refusal::new(
        RefusalKind::InvalidRules,
        "The answer is too long, so nothing was stored.",
    )
    .with_hint(KEY_PATH_ADVICE)
}

fn prompt_read_failed(what: &str, e: io::Error) -> Refusal {
    Refusal::new(
        RefusalKind::OutputFailed,
        format!("Could not read {what} from standard input: {e}"),
    )
}

/// After a prompt was cancelled by a signal, skip printing the refusal only when stderr is a
/// blocked terminal (for example a full PTY whose window is not reading), so the first
/// SIGTERM/SIGINT/SIGHUP ends `sandyard push on` instead of hanging in `write_refusal`.
pub(crate) fn skip_blocked_cancel_refusal() -> bool {
    CANCEL_PROMPT.load(Ordering::Relaxed) && io::stderr().is_terminal() && !stderr_is_writable_now()
}

fn stderr_is_writable_now() -> bool {
    let mut out = libc::pollfd {
        fd: libc::STDERR_FILENO,
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: `out` is a valid writable `pollfd` for the duration of `poll`.
    let rc = unsafe { libc::poll(&raw mut out, 1, 0) };
    rc > 0
        && out.revents & libc::POLLOUT != 0
        && out.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) == 0
}

struct PromptTerminalGuard {
    fd: RawFd,
    orig: libc::termios,
    saved_signals: [(libc::c_int, Option<libc::sigaction>); 5],
}

impl PromptTerminalGuard {
    fn enter(fd: RawFd) -> SandyardResult<Self> {
        // If started in the background (`sandyard push on ... &`), stop on `SIGTTOU` before
        // reading termios so we do not snapshot the shell's line-editor settings before `fg`.
        // SAFETY: `fd` is the open prompt terminal; `tcdrain` takes only the descriptor.
        while unsafe { libc::tcdrain(fd) } != 0
            && io::Error::last_os_error().kind() == ErrorKind::Interrupted
        {}

        // SAFETY: `termios` is a plain-old-data C struct.
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `orig` is valid writable memory for `tcgetattr` on `fd`.
        if unsafe { libc::tcgetattr(fd, &raw mut orig) } != 0 {
            let err = io::Error::last_os_error();
            return Err(Refusal::new(
                RefusalKind::InternalError,
                format!("Could not read terminal settings before prompt: {err}"),
            ));
        }

        CANCEL_PROMPT.store(false, Ordering::Relaxed);
        let mut saved_signals = [
            (libc::SIGINT, None),
            (libc::SIGTERM, None),
            (libc::SIGHUP, None),
            (libc::SIGTSTP, None),
            (libc::SIGQUIT, None),
        ];
        for (sig, prev_slot) in &mut saved_signals {
            // SAFETY: valid actions and empty mask; the handler only sets an atomic flag.
            unsafe {
                let mut sa: libc::sigaction = std::mem::zeroed();
                sa.sa_sigaction = cancel_prompt as *const () as usize;
                libc::sigemptyset(&raw mut sa.sa_mask);
                let mut prev: libc::sigaction = std::mem::zeroed();
                if libc::sigaction(*sig, &raw const sa, &raw mut prev) != 0 {
                    let err = io::Error::last_os_error();
                    restore_prompt_signals(&saved_signals);
                    return Err(error(err));
                }
                *prev_slot = Some(prev);
            }
        }

        Ok(Self {
            fd,
            orig,
            saved_signals,
        })
    }

    /// Writes the question. While the terminal takes nothing, Ctrl-C still sends a signal, and the
    /// wait is in `poll` and not in `write`, so that a signal ends it. Once there is room, line mode
    /// comes first: when the question shows, Ctrl-C and Ctrl-Z are already bytes.
    fn ask(&self, question: &[u8]) -> SandyardResult<bool> {
        let mut written = 0usize;
        while written < question.len() && !CANCEL_PROMPT.load(Ordering::Relaxed) {
            let mut out = libc::pollfd {
                fd: libc::STDERR_FILENO,
                events: libc::POLLOUT,
                revents: 0,
            };
            // SAFETY: `out` is a valid writable `pollfd` for the duration of `poll`.
            match unsafe { libc::poll(&raw mut out, 1, 100) } {
                0 => continue,
                -1 if io::Error::last_os_error().kind() == ErrorKind::Interrupted => continue,
                // Room, or a fault that `write` reports.
                _ => {}
            }
            // A signal can have come with the room to write.
            if CANCEL_PROMPT.load(Ordering::Relaxed) {
                break;
            }
            self.enter_line()?;
            let rest = &question[written..];
            // SAFETY: `rest` is a valid readable slice of `rest.len()` bytes.
            let n = unsafe { libc::write(libc::STDERR_FILENO, rest.as_ptr().cast(), rest.len()) };
            if n > 0 {
                written += n as usize;
            } else if n == 0 || io::Error::last_os_error().kind() != ErrorKind::Interrupted {
                break;
            }
        }
        Ok(written == question.len())
    }

    fn enter_line(&self) -> SandyardResult<()> {
        // Enable canonical mode so Backspace, Ctrl-U, Ctrl-W, and UTF-8 work even if the
        // terminal started without ICANON (for example `stty -icanon`), while disabling ISIG
        // so Ctrl-C/Ctrl-Z never signal a wrapper script or pause us. Setting VEOL to Ctrl-C
        // wakes canonical read immediately so we can drain the rest.
        let mut line_mode = self.orig;
        line_mode.c_lflag |= libc::ICANON;
        line_mode.c_lflag &= !libc::ISIG;
        line_mode.c_cc[libc::VEOL] = 0x03;
        // SAFETY: `line_mode` is a valid `termios` derived from `orig` on `self.fd`.
        if unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &raw const line_mode) } != 0 {
            let err = io::Error::last_os_error();
            return Err(Refusal::new(
                RefusalKind::InternalError,
                format!("Could not configure terminal before prompt: {err}"),
            ));
        }
        Ok(())
    }

    fn enter_drain(&self) -> SandyardResult<()> {
        let mut drain = self.orig;
        drain.c_lflag &= !(libc::ECHO | libc::ECHONL | libc::ICANON | libc::ISIG | libc::IEXTEN);
        drain.c_iflag &= !(libc::IXON | libc::IGNCR | libc::INLCR | libc::ICRNL);
        drain.c_cc[libc::VMIN] = 0;
        drain.c_cc[libc::VTIME] = 1;
        // SAFETY: `drain` is a valid `termios` on `self.fd`; `TCSANOW` keeps queued bytes visible
        // so the drain loop can detect and discard a multi-line paste.
        if unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &raw const drain) } != 0 {
            let err = io::Error::last_os_error();
            return Err(Refusal::new(
                RefusalKind::InternalError,
                format!("Could not switch terminal to drain mode: {err}"),
            ));
        }
        Ok(())
    }
}

fn restore_prompt_signals(saved: &[(libc::c_int, Option<libc::sigaction>)]) {
    for (sig, prev) in saved {
        if let Some(act) = prev {
            // SAFETY: `act` is a valid `sigaction` returned earlier by `sigaction`.
            unsafe {
                libc::sigaction(*sig, act, std::ptr::null_mut());
            }
        }
    }
}

impl Drop for PromptTerminalGuard {
    fn drop(&mut self) {
        // SAFETY: `self.orig` came from this still-open terminal; `TCSAFLUSH` discards any last
        // straggling bytes before returning control to the shell.
        while unsafe { libc::tcsetattr(self.fd, libc::TCSAFLUSH, &raw const self.orig) } != 0 {
            if io::Error::last_os_error().kind() != ErrorKind::Interrupted {
                break;
            }
        }
        restore_prompt_signals(&self.saved_signals);
    }
}

fn prompt_line(
    terminal_fd: Option<RawFd>,
    stdin: &mut dyn BufRead,
    stderr: &mut dyn Write,
    prompt: &str,
    what: &str,
) -> SandyardResult<ZeroString> {
    if let Some(fd) = terminal_fd {
        return read_terminal_line(fd, stderr, prompt, what);
    }
    let _ = write!(stderr, "{prompt}");
    let _ = stderr.flush();
    let mut line = String::new();
    let n = stdin
        .read_line(&mut line)
        .map_err(|e| prompt_read_failed(what, e))?;
    if n == 0 || !line.ends_with('\n') {
        let mut z = ZeroString(line);
        z.0.clear();
        return Err(prompt_cancelled());
    }
    Ok(ZeroString(line))
}

fn read_terminal_line(
    fd: RawFd,
    stderr: &mut dyn Write,
    prompt: &str,
    what: &str,
) -> SandyardResult<ZeroString> {
    let guard = PromptTerminalGuard::enter(fd)?;
    let prompt_written = guard.ask(prompt.as_bytes())?;

    let mut first = [0u8; 8192];
    let mut first_len = 0usize;
    let mut cancelled = false;
    let mut closed = false;

    loop {
        if CANCEL_PROMPT.load(Ordering::Relaxed) {
            cancelled = true;
            break;
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is a valid writable `pollfd` for the duration of `poll`.
        match unsafe { libc::poll(&raw mut pfd, 1, 100) } {
            -1 => {
                let e = io::Error::last_os_error();
                if e.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(prompt_read_failed(what, e));
            }
            0 => continue,
            _ if pfd.revents & libc::POLLIN != 0 => {
                // SAFETY: `first` is a valid writable buffer of `first.len()` bytes.
                let n = unsafe { libc::read(fd, first.as_mut_ptr().cast(), first.len()) };
                if n < 0 {
                    let e = io::Error::last_os_error();
                    if e.kind() == ErrorKind::Interrupted {
                        continue;
                    }
                    if e.raw_os_error() == Some(libc::EIO) {
                        cancelled = true;
                        closed = true;
                        break;
                    }
                    return Err(prompt_read_failed(what, e));
                }
                if n == 0 {
                    cancelled = true;
                    closed = pfd.revents & (libc::POLLHUP | libc::POLLERR) != 0;
                } else {
                    first_len = n as usize;
                }
                break;
            }
            _ => {
                cancelled = true;
                closed = true;
                break;
            }
        }
    }

    let raw_slice = &first[..first_len];
    let ended_with_nl = raw_slice.ends_with(b"\n");
    if !cancelled && (raw_slice.contains(&3) || !ended_with_nl) {
        cancelled = true;
    }
    let without_nl = raw_slice.strip_suffix(b"\n").unwrap_or(raw_slice);
    let without_nl = without_nl.strip_suffix(b"\r").unwrap_or(without_nl);
    let too_long = without_nl.len() >= CANON_LINE_LIMIT;
    let expect_paste_close = without_nl.starts_with(PASTE_OPEN)
        && !without_nl
            .windows(PASTE_CLOSE.len())
            .any(|w| w == PASTE_CLOSE);

    let mut extra_bytes = 0usize;
    let mut tail = Vec::new();
    if !closed {
        guard.enter_drain()?;
        let mut last_input = Instant::now();
        let mut cancelled_at = cancelled.then_some(last_input);
        let mut drain_buf = [0u8; 1024];
        loop {
            if cancelled_at.is_none() && CANCEL_PROMPT.load(Ordering::Relaxed) {
                cancelled = true;
                last_input = Instant::now();
                cancelled_at = Some(last_input);
            }
            if cancelled_at.is_some_and(|at| at.elapsed() >= PROMPT_CANCEL_MAX) {
                break;
            }
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `pfd` is a valid writable `pollfd` for the duration of `poll`.
            match unsafe { libc::poll(&raw mut pfd, 1, 100) } {
                -1 => {
                    let e = io::Error::last_os_error();
                    if e.kind() == ErrorKind::Interrupted {
                        continue;
                    }
                    zero_slice(&mut first[..first_len]);
                    zero_slice(&mut tail);
                    return Err(prompt_read_failed(what, e));
                }
                0 if last_input.elapsed() >= PROMPT_QUIET => break,
                0 => continue,
                _ if pfd.revents & libc::POLLIN != 0 => {
                    // SAFETY: `drain_buf` is a valid writable buffer of `drain_buf.len()` bytes.
                    let n =
                        unsafe { libc::read(fd, drain_buf.as_mut_ptr().cast(), drain_buf.len()) };
                    if n < 0 {
                        let e = io::Error::last_os_error();
                        if e.kind() == ErrorKind::Interrupted {
                            continue;
                        }
                        if e.raw_os_error() == Some(libc::EIO) {
                            cancelled = true;
                            break;
                        }
                        zero_slice(&mut first[..first_len]);
                        zero_slice(&mut tail);
                        return Err(prompt_read_failed(what, e));
                    }
                    if n == 0 {
                        cancelled = true;
                        break;
                    }
                    let n = n as usize;
                    last_input = Instant::now();
                    if drain_buf[..n].contains(&3) {
                        cancelled = true;
                        cancelled_at.get_or_insert(last_input);
                    }
                    extra_bytes = extra_bytes.saturating_add(n);
                    if expect_paste_close && tail.len() <= PASTE_CLOSE.len() {
                        let take = (PASTE_CLOSE.len() + 1 - tail.len()).min(n);
                        tail.extend_from_slice(&drain_buf[..take]);
                    }
                    zero_slice(&mut drain_buf[..n]);
                }
                _ => {
                    cancelled = true;
                    break;
                }
            }
        }
    }

    let only_paste_close = expect_paste_close
        && !cancelled
        && extra_bytes == PASTE_CLOSE.len()
        && tail.as_slice() == PASTE_CLOSE;
    let had_more = extra_bytes > 0 && !only_paste_close;
    let signal_cancelled = cancelled || CANCEL_PROMPT.load(Ordering::Relaxed);

    let result = if signal_cancelled {
        Err(prompt_cancelled())
    } else if had_more {
        Err(prompt_multiline())
    } else if too_long {
        Err(prompt_too_long())
    } else {
        let cleaned = if only_paste_close {
            without_nl.strip_prefix(PASTE_OPEN).unwrap_or(without_nl)
        } else if let Some(rest) = without_nl.strip_prefix(PASTE_OPEN)
            && let Some(inner) = rest.strip_suffix(PASTE_CLOSE)
        {
            inner
        } else {
            without_nl
        };
        match std::str::from_utf8(cleaned) {
            Ok(s) => Ok(ZeroString(s.to_owned())),
            Err(_) => Err(Refusal::new(
                RefusalKind::InvalidRules,
                "The answer is not valid UTF-8, so nothing was stored.",
            )),
        }
    };

    zero_slice(&mut first[..first_len]);
    zero_slice(&mut tail);
    drop(guard);
    if prompt_written && !ended_with_nl && !closed && stderr_is_writable_now() {
        let _ = writeln!(stderr);
        let _ = stderr.flush();
    }
    result
}

fn parse_prompt_app_id(raw: &str) -> SandyardResult<u64> {
    match raw.parse::<u64>() {
        Ok(id) if id > 0 && id.to_string() == raw => Ok(id),
        _ => Err(Refusal::new(
            RefusalKind::InvalidRules,
            "A GitHub App ID is a positive whole number.",
        )),
    }
}

fn prompt_app_id(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    explicit_project_arg: Option<&Path>,
    interactive: bool,
    terminal_fd: Option<RawFd>,
    stdin: &mut dyn BufRead,
    stderr: &mut dyn Write,
) -> SandyardResult<u64> {
    if !interactive {
        return Err(Refusal::new(
            RefusalKind::InvalidCommand,
            "`--app-id ID` is required when `sandyard push on` runs without a terminal.",
        ));
    }
    let choice = inspect_apps_for_app_id_prompt(paths, project)?;
    let prompt = match choice {
        PromptAppChoice::DefaultGranted(prev) => format!("GitHub App ID [{prev}]: "),
        _ => "GitHub App ID: ".to_owned(),
    };
    let line = prompt_line(terminal_fd, stdin, stderr, &prompt, "GitHub App ID")?;
    let trimmed = line.0.trim();
    if !trimmed.is_empty() {
        return parse_prompt_app_id(trimmed);
    }
    match choice {
        PromptAppChoice::DefaultGranted(prev) => Ok(prev),
        PromptAppChoice::UngrantedStored(ref ids) if ids.len() == 1 => {
            Err(grant_required_refusal(ids[0], project, explicit_project_arg))
        }
        PromptAppChoice::UngrantedStored(_) => Err(Refusal::new(
            RefusalKind::GrantRequired,
            format!(
                "Project `{}` has no grant to reuse any stored GitHub App.",
                escape_control_chars(&project.project_name, false)
            ),
        )
        .with_hint(
            "Run `sandyard push grant --app-id ID` outside the yard first, or enter an App ID and `--key-file FILE`.",
        )),
        PromptAppChoice::NoneStored => parse_prompt_app_id(trimmed),
    }
}

#[allow(clippy::too_many_arguments)]
fn prompt_private_key(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    explicit_project_arg: Option<&Path>,
    app_id: u64,
    creds_bin: &Path,
    interactive: bool,
    terminal_fd: Option<RawFd>,
    stdin: &mut dyn BufRead,
    stderr: &mut dyn Write,
) -> SandyardResult<(SecretBytes, Option<PathBuf>)> {
    if !interactive {
        return Err(Refusal::new(
            RefusalKind::InvalidCommand,
            "`--key-file FILE` is required when `sandyard push on` runs without a terminal.",
        ));
    }
    let reuse_state = inspect_app_for_key_prompt(paths, project, app_id)?;
    let prompt = if matches!(reuse_state, KeyReuseState::CanReuse) {
        "Path to the GitHub App private key PEM file [press Enter to reuse stored key]: "
    } else {
        "Path to the GitHub App private key PEM file: "
    };
    let line = prompt_line(terminal_fd, stdin, stderr, prompt, "private key path")?;
    let trimmed = line.0.trim();
    if trimmed.is_empty() {
        return match reuse_state {
            KeyReuseState::StoredUngranted => Err(grant_required_refusal(
                app_id,
                project,
                explicit_project_arg,
            )),
            KeyReuseState::CanReuse => {
                Ok((load_app_key_to_store_again(paths, app_id, creds_bin)?, None))
            }
            KeyReuseState::NotStored => Err(Refusal::new(
                RefusalKind::InvalidCommand,
                "No private key file was given.",
            )),
        };
    }
    let path = PathBuf::from(trimmed);
    Ok((read_prompt_private_key_file(&path)?, Some(path)))
}

fn os_error_reason(e: &io::Error) -> String {
    let s = e.to_string();
    match s.rsplit_once(" (os error ") {
        Some((msg, rest)) if rest.ends_with(')') => msg.to_owned(),
        _ => s,
    }
}

fn read_prompt_private_key_file(path: &Path) -> SandyardResult<SecretBytes> {
    make_process_non_dumpable()?;
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            Refusal::new(
                RefusalKind::UnsafeFolder,
                format!(
                    "The file that you named cannot be opened: {}.",
                    os_error_reason(&e)
                ),
            )
            .with_hint(KEY_PATH_ADVICE)
        })?;
    let m = f.metadata().map_err(|e| {
        Refusal::new(
            RefusalKind::UnsafeFolder,
            format!(
                "The file that you named cannot be inspected: {}.",
                os_error_reason(&e)
            ),
        )
        .with_hint(KEY_PATH_ADVICE)
    })?;
    owned(&m).map_err(|_| {
        Refusal::new(
            RefusalKind::UnsafeFolder,
            "The file that you named cannot be used: unexpected owner.",
        )
        .with_hint(KEY_PATH_ADVICE)
    })?;
    if !m.is_file() {
        return Err(Refusal::new(
            RefusalKind::UnsafeFolder,
            "The file that you named cannot be used: expected a regular PEM private key file.",
        )
        .with_hint(KEY_PATH_ADVICE));
    }
    if m.len() > MAX_APP_KEY_PEM_BYTES {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            "The GitHub App private key file exceeds 32 KiB.",
        )
        .with_hint(KEY_PATH_ADVICE));
    }
    let buf = read_whole(f, MAX_APP_KEY_PEM_BYTES).map_err(|e| {
        Refusal::new(
            RefusalKind::UnsafeFolder,
            format!(
                "The file that you named cannot be read: {}.",
                os_error_reason(&e)
            ),
        )
        .with_hint(KEY_PATH_ADVICE)
    })?;
    let secret = SecretBytes::new(buf);
    parse_rsa_key_pair(secret.as_bytes())?;
    Ok(secret)
}

fn read_private_key_file(path: &Path) -> SandyardResult<SecretBytes> {
    make_process_non_dumpable()?;
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(error)
        .map_err(at(path))?;
    let m = f.metadata().map_err(error).map_err(at(path))?;
    owned(&m).map_err(at(path))?;
    if !m.is_file() {
        return Err(at(path)(refuse("expected a regular PEM private key file")));
    }
    if m.len() > MAX_APP_KEY_PEM_BYTES {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            "The GitHub App private key file exceeds 32 KiB.",
        ));
    }
    let buf = read_whole(f, MAX_APP_KEY_PEM_BYTES)
        .map_err(error)
        .map_err(at(path))?;
    let secret = SecretBytes::new(buf);
    parse_rsa_key_pair(secret.as_bytes())?;
    Ok(secret)
}

// ---------------------------------------------------------------------------
// Minimal Verified-TLS HTTP/1.1 JSON Client (no redirects, bounded sizes)
// ---------------------------------------------------------------------------

pub(crate) struct HttpResponse {
    pub(crate) status: u16,
    link_rel_next: Option<Result<String, ()>>,
    pub(crate) body: Vec<u8>,
}

impl HttpResponse {
    pub(crate) fn zero_body(&mut self) {
        self.body.fill(0);
        std::hint::black_box(self.body.as_mut_slice());
    }
}

impl Drop for HttpResponse {
    fn drop(&mut self) {
        self.zero_body();
    }
}

#[derive(Deserialize)]
struct GitHubErrorPayload {
    #[serde(default)]
    message: Option<String>,
}

/// Extracts only a short, control-character-escaped message from a GitHub error body (capped at
/// 160 characters) so response headers or unexpected body fields are never printed verbatim.
pub(crate) fn safe_api_error_detail(body: &[u8]) -> String {
    let Ok(parsed) = serde_json::from_slice::<GitHubErrorPayload>(body) else {
        return String::new();
    };
    let Some(msg) = parsed.message else {
        return String::new();
    };
    let trimmed = msg.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let truncated: String = trimmed.chars().take(160).collect();
    format!(": {}", escape_control_chars(&truncated, false))
}

#[allow(deprecated)]
fn tls_client_config(roots: Arc<rustls::RootCertStore>) -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring supports safe default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config)
}

fn make_tls_connector(roots: Arc<rustls::RootCertStore>) -> tokio_rustls::TlsConnector {
    tokio_rustls::TlsConnector::from(tls_client_config(roots))
}

fn system_dns_lookup(host: &str, port: u16) -> io::Result<Vec<IpAddr>> {
    Ok((host, port).to_socket_addrs()?.map(|sa| sa.ip()).collect())
}

fn resolve_checked_addrs<F>(
    host: &str,
    port: u16,
    timeout: Duration,
    lookup: F,
) -> SandyardResult<Vec<SocketAddr>>
where
    F: FnOnce(&str, u16) -> io::Result<Vec<IpAddr>> + Send + 'static,
{
    let normalized = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    if !matches!(
        ServerName::try_from(normalized.as_str()),
        Ok(ServerName::DnsName(_))
    ) {
        return Err(Refusal::new(
            RefusalKind::AddressRefused,
            format!(
                "Invalid DNS hostname for GitHub API endpoint: `{}`.",
                escape_control_chars(host, false)
            ),
        ));
    }
    crate::address::resolve_and_check_host_for_tests(&normalized, port, &[], timeout, lookup)
}

fn resolve_endpoint_addrs(
    endpoint: &GitHubEndpoint,
    timeout: Duration,
) -> SandyardResult<(Vec<SocketAddr>, bool)> {
    match &endpoint.target {
        EndpointTarget::SystemDns => {
            let addrs = resolve_checked_addrs(
                &endpoint.server_name,
                endpoint.port,
                timeout,
                system_dns_lookup,
            )?;
            Ok((addrs, true))
        }
        #[cfg(any(test, debug_assertions))]
        EndpointTarget::SimulatedDnsForTest(ips) => {
            let ips = ips.clone();
            let addrs = resolve_checked_addrs(
                &endpoint.server_name,
                endpoint.port,
                timeout,
                move |_h, _p| Ok(ips),
            )?;
            Ok((addrs, true))
        }
        #[cfg(any(test, debug_assertions))]
        EndpointTarget::FixedLoopbackForTest(addr) => Ok((vec![*addr], false)),
    }
}

/// Failure of an HTTPS API request to GitHub, classified by whether any byte of the HTTP request
/// was written to the verified TLS stream.
#[derive(Debug)]
pub(crate) enum HttpRequestError {
    /// Failed before any byte of the HTTP request was written to the TLS stream (validation, DNS
    /// lookup, address check, TCP connect, TLS handshake, or a timeout during any of those steps).
    BeforeSend(Refusal),
    /// The permission of the route was gone before the whole request had left. GitHub never got
    /// a complete request.
    Refused(ActivePushError),
    /// GitHub answered with a 3xx redirect, which Sandyard refuses to follow.
    Redirect(Refusal),
    /// Failed while writing/flushing the request or reading/parsing/timing out on the response
    /// after bytes started leaving over TLS.
    AfterSend(Refusal),
    /// No token was made, for every reason but a permission that was taken away. Only
    /// [`mint_for_route`] and its like give this.
    NoToken(NoToken, Refusal),
}

/// Why no token was made, as far as Sandyard can tell. A yard and the log get only the fixed words
/// of this list and the status number of GitHub's answer, never a text of that answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoToken {
    /// GitHub gave no answer: no network, a name that does not resolve, a connection that broke
    /// or an answer that did not come in time.
    NoAnswer,
    /// GitHub refused the sign-in of the App because of its times. They come from the clock of
    /// this computer.
    Clock(u16),
    /// GitHub's limit of requests is reached.
    RateLimit(u16),
    /// The App, its key at GitHub or its installation is gone or suspended, or its rights or its
    /// repositories were changed.
    AppOrRights(u16),
    /// Any other status, such as an error of GitHub's own servers.
    Status(u16),
    /// Sandyard could not make the request, or GitHub's answer was not the token asked for.
    Unusable,
    /// GitHub sent a token that was not the one asked for, and did not revoke it when asked.
    NotRevoked,
}

/// The end of a refusal about a token that was not the one asked for and that GitHub kept.
const UNUSABLE_TOKEN_NOT_REVOKED: &str = " GitHub did not revoke that token when Sandyard asked \
                                          for it. It never was in a yard, and ends by itself \
                                          within the hour.";

impl NoToken {
    /// The reason in the log and in the answer to the yard.
    pub const fn code(self) -> &'static str {
        match self {
            Self::NoAnswer => "no-token-network",
            Self::Clock(_) => "no-token-clock",
            Self::RateLimit(_) => "no-token-rate-limit",
            Self::AppOrRights(_) => "no-token-app",
            Self::Status(_) | Self::Unusable | Self::NotRevoked => "no-token",
        }
    }

    /// One sentence in Sandyard's own words, with the status number and nothing else of the
    /// answer.
    pub fn words(self) -> String {
        match self {
            Self::NoAnswer => "GitHub gave no answer: there is no network, or GitHub cannot be \
                               reached. Try again later."
                .to_owned(),
            Self::Clock(status) => format!(
                "GitHub refused the times in the sign-in of the GitHub App (HTTP {status}): the \
                 clock of this computer is wrong. The owner sets the clock, then try again."
            ),
            Self::RateLimit(status) => {
                format!("GitHub's limit of requests is reached (HTTP {status}). Try again later.")
            }
            Self::AppOrRights(status) => {
                // GitHub answers a sign-in with wrong times with 401 too, and Sandyard knows its
                // words for that only from GitHub's own pages.
                let clock = match status {
                    401 => " A wrong clock on this computer can give the same answer.",
                    _ => "",
                };
                format!(
                    "GitHub refused the GitHub App (HTTP {status}): the App, its key at GitHub \
                     or its installation is gone or suspended, or its rights or repositories \
                     were changed.{clock} The owner runs `sandyard push on` outside the yard, \
                     which names what is missing."
                )
            }
            Self::Status(status) => {
                format!("GitHub answered with an error (HTTP {status}). Try again later.")
            }
            Self::Unusable => "Sandyard could not ask GitHub for the token, or GitHub's answer \
                               was not the token asked for."
                .to_owned(),
            Self::NotRevoked => {
                format!("GitHub's answer was not the token asked for.{UNUSABLE_TOKEN_NOT_REVOKED}")
            }
        }
    }

    /// Tells the answers apart by the status and by the words that GitHub uses for the times of
    /// a sign-in and for its limits. Those words are only compared, and never shown.
    pub fn of_answer(status: u16, body: &[u8]) -> Self {
        let message = serde_json::from_slice::<GitHubErrorPayload>(body)
            .ok()
            .and_then(|parsed| parsed.message)
            .unwrap_or_default()
            .to_ascii_lowercase();
        let says = |words: &[&str]| words.iter().any(|word| message.contains(word));
        match status {
            429 => Self::RateLimit(status),
            403 if says(&["rate limit"]) => Self::RateLimit(status),
            401 if says(&["'exp'", "'iat'", "expiration time", "issued at"]) => Self::Clock(status),
            401 | 403 | 404 | 422 => Self::AppOrRights(status),
            _ => Self::Status(status),
        }
    }
}

impl HttpRequestError {
    pub(crate) fn into_refusal(self) -> Refusal {
        match self {
            Self::BeforeSend(r) | Self::Redirect(r) | Self::AfterSend(r) => r,
            Self::NoToken(_, r) => r,
            Self::Refused(_) => {
                Refusal::new(RefusalKind::NetworkBlocked, "Pushing is no longer active.")
            }
        }
    }
}

pub(crate) fn https_json_request(
    endpoint: &GitHubEndpoint,
    method: &str,
    path_and_query: &str,
    bearer_secret: &SecretBytes,
    body: Option<&[u8]>,
) -> SandyardResult<HttpResponse> {
    https_json_request_classified(endpoint, method, path_and_query, bearer_secret, body, None)
        .map_err(HttpRequestError::into_refusal)
}

/// One request to GitHub's API. With a `permission`, each piece is handed to the kernel only while
/// the store still has it.
pub(crate) fn https_json_request_classified(
    endpoint: &GitHubEndpoint,
    method: &str,
    path_and_query: &str,
    bearer_secret: &SecretBytes,
    body: Option<&[u8]>,
    permission: Option<Permission<'_>>,
) -> Result<HttpResponse, HttpRequestError> {
    if !path_and_query.starts_with('/') || path_and_query.bytes().any(|b| b < 0x21 || b == 0x7f) {
        return Err(HttpRequestError::BeforeSend(Refusal::new(
            RefusalKind::InvalidRules,
            "Invalid GitHub API request path.",
        )));
    }
    let auth_bytes = bearer_secret.as_bytes();
    if auth_bytes.is_empty() || auth_bytes.iter().any(|&b| b <= b' ' || b >= 0x7f) {
        return Err(HttpRequestError::BeforeSend(Refusal::new(
            RefusalKind::InvalidRules,
            "Invalid bearer token format for GitHub API request.",
        )));
    }

    let deadline = Instant::now() + HTTP_REQUEST_TIMEOUT;
    let (addrs, recheck_host_ip) = resolve_endpoint_addrs(endpoint, HTTP_REQUEST_TIMEOUT)
        .map_err(HttpRequestError::BeforeSend)?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(HttpRequestError::BeforeSend(Refusal::new(
            RefusalKind::NetworkBlocked,
            "Timed out waiting for a response from GitHub.",
        )));
    }
    let connector = make_tls_connector(Arc::clone(&endpoint.roots));
    let server_name = ServerName::try_from(endpoint.server_name.clone()).map_err(|_| {
        HttpRequestError::BeforeSend(Refusal::new(
            RefusalKind::InvalidRules,
            "Invalid TLS server name for GitHub API endpoint.",
        ))
    })?;
    let host_header = if endpoint.port == 443 {
        endpoint.server_name.clone()
    } else {
        format!("{}:{}", endpoint.server_name, endpoint.port)
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|e| {
            HttpRequestError::BeforeSend(Refusal::new(
                RefusalKind::InternalError,
                format!("Could not start async runtime for GitHub HTTPS request: {e}"),
            ))
        })?;

    let mut request_written = false;
    rt.block_on(async {
        match tokio::time::timeout(
            remaining,
            send_https_once(
                &addrs,
                recheck_host_ip,
                connector,
                server_name,
                &host_header,
                method,
                path_and_query,
                auth_bytes,
                body,
                permission,
                &mut request_written,
            ),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => {
                let refusal = Refusal::new(
                    RefusalKind::NetworkBlocked,
                    "Timed out waiting for a response from GitHub.",
                );
                if request_written {
                    Err(HttpRequestError::AfterSend(refusal))
                } else {
                    Err(HttpRequestError::BeforeSend(refusal))
                }
            }
        }
    })
}

/// The connection below TLS. Each write asks for the permission, and the bytes go to the kernel
/// before the store can change.
struct PermittedStream<'a> {
    tcp: TcpStream,
    permission: Option<Permission<'a>>,
    refused: &'a Cell<Option<ActivePushError>>,
}

impl AsyncRead for PermittedStream<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_read(cx, buf)
    }
}

impl AsyncWrite for PermittedStream<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Some(permission) = self.permission else {
            return Pin::new(&mut self.tcp).poll_write(cx, buf);
        };
        if self.refused.get().is_some() {
            return Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()));
        }
        match permission.while_held(|| Pin::new(&mut self.tcp).poll_write(cx, buf)) {
            Ok(written) => written,
            Err(err) => {
                self.refused.set(Some(err));
                Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_https_once(
    addrs: &[SocketAddr],
    recheck_host_ip: bool,
    connector: tokio_rustls::TlsConnector,
    server_name: ServerName<'static>,
    host_header: &str,
    method: &str,
    path_and_query: &str,
    auth_bytes: &[u8],
    body: Option<&[u8]>,
    permission: Option<Permission<'_>>,
    request_written: &mut bool,
) -> Result<HttpResponse, HttpRequestError> {
    let mut last_err = None;
    let mut tcp = None;
    for &addr in addrs {
        if recheck_host_ip {
            crate::address::recheck_before_connect(addr, &[])
                .map_err(HttpRequestError::BeforeSend)?;
        }
        match TcpStream::connect(addr).await {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                tcp = Some(stream);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let tcp = match tcp {
        Some(s) => s,
        None => {
            let detail = last_err.map(|e| format!(": {e}")).unwrap_or_default();
            return Err(HttpRequestError::BeforeSend(Refusal::new(
                RefusalKind::NetworkBlocked,
                format!("Could not connect to GitHub API{detail}."),
            )));
        }
    };

    let refused = Cell::new(None);
    let tcp = PermittedStream {
        tcp,
        permission,
        refused: &refused,
    };
    let failed = |other: HttpRequestError| refused.get().map_or(other, HttpRequestError::Refused);
    let mut tls = connector.connect(server_name, tcp).await.map_err(|e| {
        failed(HttpRequestError::BeforeSend(Refusal::new(
            RefusalKind::NetworkBlocked,
            format!("TLS verification of GitHub API failed: {e}."),
        )))
    })?;

    let mut req = Vec::with_capacity(512 + body.map_or(0, <[u8]>::len));
    req.extend_from_slice(
        format!(
            "{method} {path_and_query} HTTP/1.1\r\n\
             Host: {host_header}\r\n\
             User-Agent: sandyard\r\n\
             Accept: application/vnd.github+json\r\n\
             X-GitHub-Api-Version: {GITHUB_API_VERSION}\r\n\
             Connection: close\r\n\
             Authorization: Bearer "
        )
        .as_bytes(),
    );
    req.extend_from_slice(auth_bytes);
    req.extend_from_slice(b"\r\n");
    if let Some(payload) = body {
        req.extend_from_slice(
            format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                payload.len()
            )
            .as_bytes(),
        );
        req.extend_from_slice(payload);
    } else {
        req.extend_from_slice(b"\r\n");
    }

    *request_written = true;
    let write_res = tls.write_all(&req).await;
    req.fill(0);
    std::hint::black_box(req.as_mut_slice());
    write_res.map_err(|e| {
        failed(HttpRequestError::AfterSend(Refusal::new(
            RefusalKind::NetworkBlocked,
            format!("Failed to send HTTPS request to GitHub: {e}."),
        )))
    })?;
    tls.flush().await.map_err(|e| {
        failed(HttpRequestError::AfterSend(Refusal::new(
            RefusalKind::NetworkBlocked,
            format!("Failed to flush HTTPS request to GitHub: {e}."),
        )))
    })?;

    let mut was_redirect = false;
    read_http_response(&mut tls, &mut was_redirect)
        .await
        .map_err(|r| {
            if was_redirect {
                HttpRequestError::Redirect(r)
            } else {
                HttpRequestError::AfterSend(r)
            }
        })
}

async fn read_http_response<R: tokio::io::AsyncRead + Unpin>(
    stream: &mut R,
    was_redirect: &mut bool,
) -> SandyardResult<HttpResponse> {
    let mut buf = Vec::with_capacity(4096);
    let mut scratch = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            buf.fill(0);
            return Err(Refusal::new(
                RefusalKind::NetworkBlocked,
                "GitHub HTTP response headers exceeded 64 KiB.",
            ));
        }
        let n = stream.read(&mut scratch).await.map_err(|e| {
            Refusal::new(
                RefusalKind::NetworkBlocked,
                format!("Failed reading HTTPS response from GitHub: {e}."),
            )
        })?;
        if n == 0 {
            buf.fill(0);
            return Err(Refusal::new(
                RefusalKind::NetworkBlocked,
                "GitHub closed the HTTPS connection before sending response headers.",
            ));
        }
        buf.extend_from_slice(&scratch[..n]);
    };
    scratch.fill(0);

    let header_bytes = &buf[..header_end];
    let header_text = std::str::from_utf8(header_bytes).map_err(|_| {
        Refusal::new(
            RefusalKind::NetworkBlocked,
            "GitHub returned non-UTF-8 HTTP response headers.",
        )
    })?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status = parse_http_status(status_line)?;

    // Never follow redirects: a redirect could drop or forward credentials to another endpoint.
    if (300..400).contains(&status) {
        buf.fill(0);
        *was_redirect = true;
        return Err(Refusal::new(
            RefusalKind::NetworkBlocked,
            format!("Refusing unexpected HTTP redirect ({status}) from GitHub API."),
        ));
    }

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut link_rel_next: Option<Result<String, ()>> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, val)) = line.split_once(':') else {
            buf.fill(0);
            return Err(Refusal::new(
                RefusalKind::NetworkBlocked,
                "Malformed HTTP header in GitHub response.",
            ));
        };
        let val = val.trim();
        if name.eq_ignore_ascii_case("content-length") {
            let parsed = val.parse::<usize>().map_err(|_| {
                Refusal::new(
                    RefusalKind::NetworkBlocked,
                    "Invalid Content-Length in GitHub HTTP response.",
                )
            })?;
            if parsed > MAX_HTTP_BODY_BYTES {
                buf.fill(0);
                return Err(Refusal::new(
                    RefusalKind::NetworkBlocked,
                    "GitHub HTTP response body exceeds 2 MiB limit.",
                ));
            }
            if content_length
                .replace(parsed)
                .is_some_and(|prev| prev != parsed)
            {
                buf.fill(0);
                return Err(Refusal::new(
                    RefusalKind::NetworkBlocked,
                    "Conflicting Content-Length headers in GitHub response.",
                ));
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if val
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
            {
                chunked = true;
            } else {
                buf.fill(0);
                return Err(Refusal::new(
                    RefusalKind::NetworkBlocked,
                    "Unsupported Transfer-Encoding in GitHub HTTP response.",
                ));
            }
        } else if name.eq_ignore_ascii_case("link") {
            match extract_link_rel_next(val) {
                Ok(None) => {}
                Ok(Some(url)) => {
                    if link_rel_next.is_some() {
                        link_rel_next = Some(Err(()));
                    } else {
                        link_rel_next = Some(Ok(url));
                    }
                }
                Err(()) => link_rel_next = Some(Err(())),
            }
        }
    }

    if chunked && content_length.is_some() {
        buf.fill(0);
        return Err(Refusal::new(
            RefusalKind::NetworkBlocked,
            "Conflicting Transfer-Encoding and Content-Length in GitHub HTTP response.",
        ));
    }

    let mut raw_body = buf[header_end + 4..].to_vec();
    buf.fill(0);

    if status == 204 || status == 304 {
        raw_body.fill(0);
        return Ok(HttpResponse {
            status,
            link_rel_next,
            body: Vec::new(),
        });
    }

    if chunked {
        while !chunked_complete(&raw_body)? {
            if raw_body.len() > MAX_HTTP_BODY_BYTES + 65_536 {
                raw_body.fill(0);
                return Err(Refusal::new(
                    RefusalKind::NetworkBlocked,
                    "GitHub chunked HTTP response exceeded 2 MiB limit.",
                ));
            }
            let n = stream.read(&mut scratch).await.map_err(|e| {
                Refusal::new(
                    RefusalKind::NetworkBlocked,
                    format!("Failed reading chunked HTTPS body from GitHub: {e}."),
                )
            })?;
            if n == 0 {
                scratch.fill(0);
                raw_body.fill(0);
                return Err(Refusal::new(
                    RefusalKind::NetworkBlocked,
                    "Truncated chunked HTTP response from GitHub.",
                ));
            }
            raw_body.extend_from_slice(&scratch[..n]);
        }
        scratch.fill(0);
        let decoded = decode_chunked_body(&raw_body)?;
        raw_body.fill(0);
        Ok(HttpResponse {
            status,
            link_rel_next,
            body: decoded,
        })
    } else if let Some(expected_len) = content_length {
        while raw_body.len() < expected_len {
            let n = stream.read(&mut scratch).await.map_err(|e| {
                Refusal::new(
                    RefusalKind::NetworkBlocked,
                    format!("Failed reading HTTPS response body from GitHub: {e}."),
                )
            })?;
            if n == 0 {
                scratch.fill(0);
                raw_body.fill(0);
                return Err(Refusal::new(
                    RefusalKind::NetworkBlocked,
                    "GitHub closed the HTTPS connection before sending the full response body.",
                ));
            }
            raw_body.extend_from_slice(&scratch[..n]);
            if raw_body.len() > MAX_HTTP_BODY_BYTES {
                scratch.fill(0);
                raw_body.fill(0);
                return Err(Refusal::new(
                    RefusalKind::NetworkBlocked,
                    "GitHub HTTP response body exceeded 2 MiB limit.",
                ));
            }
        }
        scratch.fill(0);
        raw_body.truncate(expected_len);
        Ok(HttpResponse {
            status,
            link_rel_next,
            body: raw_body,
        })
    } else {
        loop {
            let n = stream.read(&mut scratch).await.map_err(|e| {
                Refusal::new(
                    RefusalKind::NetworkBlocked,
                    format!("Failed reading HTTPS response body from GitHub: {e}."),
                )
            })?;
            if n == 0 {
                break;
            }
            raw_body.extend_from_slice(&scratch[..n]);
            if raw_body.len() > MAX_HTTP_BODY_BYTES {
                scratch.fill(0);
                raw_body.fill(0);
                return Err(Refusal::new(
                    RefusalKind::NetworkBlocked,
                    "GitHub HTTP response body exceeded 2 MiB limit.",
                ));
            }
        }
        scratch.fill(0);
        Ok(HttpResponse {
            status,
            link_rel_next,
            body: raw_body,
        })
    }
}

fn extract_link_rel_next(header_val: &str) -> Result<Option<String>, ()> {
    let mut entries = Vec::new();
    let mut start = 0usize;
    let mut in_angles = false;
    let mut quote: Option<u8> = None;
    let bytes = header_val.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match (in_angles, quote, b) {
            (true, _, b'>') => in_angles = false,
            (true, _, _) => {}
            (false, Some(q), c) if c == q => quote = None,
            (false, Some(_), _) => {}
            (false, None, b'<') => in_angles = true,
            (false, None, b'"' | b'\'') => quote = Some(b),
            (false, None, b',') => {
                entries.push(&header_val[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if in_angles || quote.is_some() {
        return Err(());
    }
    entries.push(&header_val[start..]);

    let mut found: Option<String> = None;
    for raw_entry in entries {
        let entry = raw_entry.trim();
        if entry.is_empty() {
            continue;
        }
        let (target_part, params_part) = if let Some(after_open) = entry.strip_prefix('<') {
            let Some((url, rest)) = after_open.split_once('>') else {
                return Err(());
            };
            (Some(url.trim()), rest)
        } else {
            (None, entry)
        };
        let is_rel_next = params_part.split(';').any(|param| {
            let p = param.trim();
            if let Some((k, v)) = p.split_once('=')
                && k.trim().eq_ignore_ascii_case("rel")
            {
                let unquoted = v.trim().trim_matches('"').trim_matches('\'');
                unquoted
                    .split_whitespace()
                    .any(|r| r.eq_ignore_ascii_case("next"))
            } else {
                false
            }
        });
        if is_rel_next {
            let Some(url) = target_part.filter(|u| !u.is_empty()) else {
                return Err(());
            };
            if found.replace(url.to_owned()).is_some() {
                return Err(());
            }
        }
    }
    Ok(found)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_http_status(status_line: &str) -> SandyardResult<u16> {
    let mut parts = status_line.split_whitespace();
    let Some(proto) = parts.next() else {
        return Err(Refusal::new(
            RefusalKind::NetworkBlocked,
            "Empty HTTP status line from GitHub.",
        ));
    };
    if proto != "HTTP/1.1" && proto != "HTTP/1.0" {
        return Err(Refusal::new(
            RefusalKind::NetworkBlocked,
            "Unexpected HTTP protocol version from GitHub.",
        ));
    }
    let code = parts
        .next()
        .filter(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|&c| (100..=599).contains(&c))
        .ok_or_else(|| {
            Refusal::new(
                RefusalKind::NetworkBlocked,
                "Invalid HTTP status code from GitHub.",
            )
        })?;
    Ok(code)
}

fn chunked_complete(raw: &[u8]) -> SandyardResult<bool> {
    let mut pos = 0usize;
    loop {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Ok(false);
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_end]).map_err(|_| {
            Refusal::new(
                RefusalKind::NetworkBlocked,
                "Invalid chunk size line in GitHub HTTP response.",
            )
        })?;
        let size_hex = size_line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_hex, 16).map_err(|_| {
            Refusal::new(
                RefusalKind::NetworkBlocked,
                "Invalid hexadecimal chunk size in GitHub HTTP response.",
            )
        })?;
        pos += rel_end + 2;
        if size == 0 {
            return Ok(
                raw[pos..].starts_with(b"\r\n") || raw[pos..].windows(4).any(|w| w == b"\r\n\r\n")
            );
        }
        if size > MAX_HTTP_BODY_BYTES {
            return Err(Refusal::new(
                RefusalKind::NetworkBlocked,
                "Chunk in GitHub HTTP response exceeds 2 MiB limit.",
            ));
        }
        let Some(after_chunk) = pos.checked_add(size).and_then(|p| p.checked_add(2)) else {
            return Err(Refusal::new(
                RefusalKind::NetworkBlocked,
                "Chunk length overflow in GitHub HTTP response.",
            ));
        };
        if raw.len() < after_chunk {
            return Ok(false);
        }
        if &raw[pos + size..after_chunk] != b"\r\n" {
            return Err(Refusal::new(
                RefusalKind::NetworkBlocked,
                "Missing CRLF after chunk body in GitHub HTTP response.",
            ));
        }
        pos = after_chunk;
    }
}

fn decode_chunked_body(raw: &[u8]) -> SandyardResult<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let rel_end = raw[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| {
                Refusal::new(
                    RefusalKind::NetworkBlocked,
                    "Incomplete chunk header in GitHub HTTP response.",
                )
            })?;
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_end]).map_err(|_| {
            Refusal::new(
                RefusalKind::NetworkBlocked,
                "Invalid chunk size line in GitHub HTTP response.",
            )
        })?;
        let size_hex = size_line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_hex, 16).map_err(|_| {
            Refusal::new(
                RefusalKind::NetworkBlocked,
                "Invalid hexadecimal chunk size in GitHub HTTP response.",
            )
        })?;
        pos += rel_end + 2;
        if size == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(size) > MAX_HTTP_BODY_BYTES {
            out.fill(0);
            return Err(Refusal::new(
                RefusalKind::NetworkBlocked,
                "Decoded chunked HTTP body exceeded 2 MiB limit.",
            ));
        }
        out.extend_from_slice(&raw[pos..pos + size]);
        pos += size + 2;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pasted_key_is_said_to_be_on_the_screen() {
        let sentence = "If you pasted a private key, it is on your screen now: clear the screen, and make a new key at GitHub if the screen is recorded or shared.";
        assert!(prompt_multiline().message.ends_with(sentence));
        assert!(include_str!("../../docs/pushing.md").contains(sentence));
    }

    #[test]
    fn parses_github_remotes_and_redacts_embedded_credentials() {
        for (url, expected) in [
            (
                "https://github.com/atlas-shipyard/sandyard.git",
                ("atlas-shipyard", "sandyard"),
            ),
            (
                "https://github.com/atlas-shipyard/sandyard/",
                ("atlas-shipyard", "sandyard"),
            ),
            (
                "git@github.com:atlas-shipyard/sandyard.git",
                ("atlas-shipyard", "sandyard"),
            ),
            (
                "ssh://git@github.com/atlas-shipyard/sandyard",
                ("atlas-shipyard", "sandyard"),
            ),
            (
                "ssh://git@github.com:22/Owner_1/Repo.Name.git",
                ("Owner_1", "Repo.Name"),
            ),
        ] {
            let (o, r) = parse_github_remote_url(url).expect(url);
            assert_eq!((o.as_str(), r.as_str()), expected, "{url}");
        }

        for bad in [
            "http://github.com/owner/repo.git",
            "https://gitlab.com/owner/repo.git",
            "https://github.com.evil.test/owner/repo.git",
            "https://github.com/owner",
            "https://github.com/owner/repo/extra",
            "https://github.com/../repo",
        ] {
            assert!(parse_github_remote_url(bad).is_err(), "{bad}");
        }

        let planted = "super_secret_inline_cred_8821";
        let with_cred = format!("https://user:{planted}@github.com/owner/repo.git");
        let err = parse_github_remote_url(&with_cred).unwrap_err();
        assert_eq!(err.kind, RefusalKind::GithubLoginFound);
        assert!(!err.to_string().contains(planted));

        let non_gh_cred = format!("https://user:{planted}@gitlab.com/owner/repo.git");
        let err2 = parse_github_remote_url(&non_gh_cred).unwrap_err();
        assert!(!err2.to_string().contains(planted));

        // A password can hold an `@`, and signs that should have been written as `%2F`.
        for (address, shown) in [
            (
                "ssh://user:one@TWO@github.com/o/r.git",
                "`ssh://[REDACTED]@github.com/o/r.git`",
            ),
            (
                "http://user:one@TWO@github.com/o/r",
                "`http://[REDACTED]@github.com/o/r`",
            ),
            (
                "user:one@TWO@host.example:o/r",
                "`[REDACTED]@host.example:o/r`",
            ),
            (
                "https://user:one/TWO@github.com/o/r",
                "`https://[REDACTED]@github.com/o/r`",
            ),
            (
                "ssh://user:one#TWO@host.example/o/r",
                "`ssh://[REDACTED]@host.example/o/r`",
            ),
            (
                "user:one://TWO@host.example:o/r",
                "`[REDACTED]@host.example:o/r`",
            ),
            ("http://host.example/o/r", "`http://host.example/o/r`"),
        ] {
            let said = parse_github_remote_url(address).unwrap_err().to_string();
            assert!(said.contains(shown), "{said}");
            assert!(!said.contains("one") && !said.contains("TWO"), "{said}");
        }
    }

    #[test]
    fn only_push_warnings_suggest_branch_filters() {
        let project = tempfile::tempdir().unwrap();
        let dir = project.path().join(".github/workflows");
        fs::create_dir_all(&dir).unwrap();
        let warning = |yaml: &str| {
            fs::write(dir.join("ci.yml"), yaml).unwrap();
            let mut warnings = check_project_workflows(project.path()).unwrap();
            assert_eq!(warnings.len(), 1, "{yaml}");
            warnings.pop().unwrap()
        };
        let push = warning("on: push\n");
        assert!(push.contains("branches-ignore: ['agent/**']"), "{push}");
        assert!(push.contains("branches: [main]"), "{push}");
        for yaml in [
            "on: pull_request\n",
            "on:\n  pull_request:\n    branches: [main]\n",
            "on:\n  pull_request:\n    branches-ignore: ['agent/**']\n",
            "on: [push, pull_request]\n",
        ] {
            let text = warning(yaml);
            assert!(!text.contains("branches-ignore:"), "{text}");
            assert!(!text.contains("branches: [main]"), "{text}");
            assert!(text.contains("base branch"), "{text}");
            assert!(text.contains("approval"), "{text}");
        }
    }

    #[test]
    fn workflow_scanner_distinguishes_excluded_and_unexcluded_agent_triggers() {
        // Safe workflows (no warning).
        for safe in [
            "name: CI\non:\n  push:\n    branches: [main]\n  workflow_dispatch:\n",
            "name: CI\non:\n  push:\n    branches:\n      - main\n      - 'release/*'\n",
            "name: CI\non:\n  push:\n    branches-ignore:\n      - 'agent/**'\n",
            "name: CI\non:\n  push:\n    branches:\n      - '**'\n      - '!agent/**'\n",
            "name: Release\non:\n  push:\n    tags:\n      - 'v*'\n",
            "name: Manual\non: workflow_dispatch\n",
            "name: Scheduled\non: [workflow_dispatch, schedule]\n",
            "---\nname: SingleDoc\non: workflow_dispatch\n",
        ] {
            assert_eq!(
                workflow_runs_on_agent_branches(safe),
                None,
                "expected no warning for:\n{safe}"
            );
        }

        // Unsafe or unverified workflows (must all warn, failing toward the F77 warning).
        for unsafe_wf in [
            "on: push\n",
            "on: pull_request\n",
            "on: pull_request_target\n",
            "on: pull_request_review\n",
            "on: create\n",
            "on: workflow_run\n",
            "on: [push, workflow_dispatch]\n",
            "on: [workflow_dispatch, create]\n",
            "on:\n  - push\n",
            "on:\n  push:\n",
            "on:\n  push:\n    paths:\n      - 'src/**'\n",
            "on:\n  push:\n    branches: ['**']\n",
            "on:\n  push:\n    branches-ignore: ['docs/**']\n",
            // Single `*` or single-yard exclusions do not exclude every `agent/<yard>/<branch>` name.
            "on:\n  push:\n    branches-ignore: ['agent/*']\n",
            "on:\n  push:\n    branches-ignore: ['agent/yard-1/**']\n",
            "on:\n  push:\n    branches: ['**', '!agent/yard-1/**']\n",
            // Positive filters that match some agent branches.
            "on:\n  push:\n    branches: ['agent/*/feat-*']\n",
            "on:\n  push:\n    branches: ['agent/**/release']\n",
            "on:\n  push:\n    branches: ['*/*/fix-*']\n",
            "on:\n  push:\n    branches: ['**/hotfix']\n",
            "on:\n  push:\n    branches: ['agent/yard-2/**']\n",
            "on:\n  push:\n    branches: ['agent?/work']\n",
            "on:\n  push:\n    branches: ['a+gent/**']\n",
            // Double-quoted YAML backslash escapes.
            "on:\n  push:\n    branches: [\"agent/\\x2a\\x2a\"]\n",
            "on:\n  push:\n    branches: [\"\\x61gent/**\"]\n",
            "on:\n  push:\n    branches: [\"agent\\x2f**\"]\n",
            "on:\n  push:\n    branches:\n      - \"\\x61gent/**\"\n",
            // `pull_request` branch filters match the base branch (`main`), so PRs from `agent/*` still run it.
            "on:\n  pull_request:\n    branches: [main]\n",
            "on:\n  pull_request:\n    branches-ignore: ['agent/**']\n",
            // Single-line and multi-line flow mappings.
            "on: {push: {}, pull_request: {}}\n",
            "on: { workflow_dispatch: {} }\n",
            "on: {\n  push: {},\n  pull_request: {}\n}\n",
            "on: {\n  push:\n    { branches: [main] }\n}\n",
            // Multi-line flow sequences.
            "on: [\n  push,\n  pull_request\n]\n",
            "on:\n  push:\n    branches: [\n      main\n    ]\n",
            // YAML anchors, aliases, and merge keys.
            "on: &triggers\n  push:\n    branches: [main]\n",
            "on: *triggers\n",
            "on:\n  <<: *defaults\n",
            "on:\n  push: *push_defaults\n",
            "on:\n  push:\n    branches: *branch_list\n",
            "on:\n  push:\n    branches:\n      - *main_branch\n",
            // Other workflow events and `[...]` character-class globs.
            "on:\n  create:\n",
            "on:\n  workflow_run:\n    workflows: ['CI']\n    types: [completed]\n",
            "on:\n  pull_request_review:\n",
            "on:\n  push:\n    branches: ['[a-z]*/**']\n",
            "on:\n  push:\n    branches-ignore: ['[a]gent/**']\n",
            "on:\n  push:\n    branches: ['**', '![a]gent/**']\n",
            // Multi-document, missing `on:`, duplicate `on:`, or tab indentation.
            "name: NoOnKey\njobs: {}\n",
            "on: workflow_dispatch\non: push\n",
            "---\non: workflow_dispatch\n---\non: push\n",
            "on:\n\tpush:\n\t\tbranches: [main]\n",
        ] {
            assert!(
                workflow_runs_on_agent_branches(unsafe_wf).is_some(),
                "expected F77 warning for:\n{unsafe_wf}"
            );
        }
    }

    #[test]
    fn chunked_decoder_handles_multi_chunk_responses_and_rejects_truncation() {
        let body = b"5\r\nhello\r\n7;ext=1\r\n, world\r\n0\r\n\r\n";
        assert!(chunked_complete(body).unwrap());
        assert_eq!(decode_chunked_body(body).unwrap(), b"hello, world");
        assert!(!chunked_complete(b"5\r\nhell").unwrap());
        assert!(chunked_complete(b"5\r\nhelloXX").is_err());
    }

    #[test]
    fn a_github_that_accepts_and_says_nothing_is_given_up_in_the_handshake() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let endpoint = GitHubEndpoint::for_test(
            listener.local_addr().unwrap(),
            "github.test",
            rustls::RootCertStore::empty(),
        )
        .unwrap();
        let started = Instant::now();
        let refusal = endpoint
            .connect_within(Duration::from_secs(60), Duration::from_millis(300))
            .expect_err("no handshake without an answer");
        assert_eq!(refusal.kind, RefusalKind::NetworkBlocked);
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "{:?}",
            started.elapsed()
        );
    }
}
