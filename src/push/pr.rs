//! The pull-request route (`pulls.sandyard.internal`, `F75`).
//!
//! Serves `POST http://pulls.sandyard.internal/` inside the route process (outside every yard):
//!
//! - Accepts only `POST /` with `Host: pulls.sandyard.internal` (optional `:80`) and
//!   `Content-Type: application/json` (optional `; charset=utf-8`), up to 64 KiB, with no
//!   `Transfer-Encoding` or `Content-Encoding`.
//! - Parses the JSON body strictly: single top-level JSON object, no trailing tokens, no duplicate
//!   keys, and only the fields `title` (required), `head` (required), `body` (optional), `base`
//!   (optional), and `draft` (optional). Every other field, path, or method is refused.
//! - Enforces the `owner:branch` check on `head`: if `head` contains `:`, the owner prefix must
//!   match this yard's own repository owner (case-insensitively), refusing forks and other
//!   repositories; the stripped branch must then be a valid plain Git branch name under
//!   `agent/<yard_id>/...`.
//! - When `base` is given, it must be a valid plain Git branch name (no `owner:`); when omitted,
//!   the route queries GitHub for the repository's `default_branch`.
//! - Mints a narrow pull-request token (`pull_requests: write`, `contents: read`) scoped to the
//!   one repository via [`crate::push::github`], calls `POST /repos/{owner}/{repo}/pulls` over
//!   verified TLS without redirects, immediately revokes and zeroes the token, logs a
//!   [`LogEvent::PullRequest`], and returns only sanitized PR fields to the yard.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use serde::de::{Deserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::escape::escape_untrusted;
use crate::push::github::{
    ActivePushError, GitHubEndpoint, HttpRequestError, MintedToken, NoToken, Permission,
    TokenMintRequest, api_endpoint, best_effort_revoke_token, https_json_request_classified,
    mint_for_route, parse_repository_slug, safe_api_error_detail,
};
use crate::routes::PULLS_ROUTE;
use crate::secrets::make_process_non_dumpable;
use crate::types::{
    ConnectionDecision, LogEvent, SandyardPaths, SandyardResult, Timestamp, YardId,
    escape_control_chars,
};

/// Maximum accepted HTTP request head size (16 KiB).
pub const MAX_REQUEST_HEADER_BYTES: usize = 16 * 1024;
/// Maximum accepted JSON request body size (64 KiB).
pub const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024;
/// Environment variable exported inside a yard when pushing is enabled so the agent knows the
/// pull-request gateway address.
pub const PULLS_URL_ENV: &str = "SANDYARD_PULLS_URL";
/// Maximum accepted HTTP header lines.
const MAX_REQUEST_HEADERS: usize = 64;
/// Maximum accepted pull-request title length in Unicode scalar values.
const MAX_TITLE_CHARS: usize = 512;
/// Maximum accepted Git branch name length in bytes.
const MAX_BRANCH_BYTES: usize = 255;
/// Whole-request read deadline for the plain-HTTP request coming from the yard.
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Write deadline when sending the HTTP response back to the yard.
const RESPONSE_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum unread request bytes drained after writing an early error response (for example 413)
/// so clients uploading oversized bodies receive the complete refusal instead of TCP RST.
const MAX_ERROR_DRAIN_BYTES: usize = 2 * 1024 * 1024;
/// Maximum time spent draining an unread oversized request body after sending an error response.
const ERROR_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);

/// The permissions of the App as section 3 of `docs/pushing.md` names them.
const TOKEN_MINT_FAILED_HINT: &str = "If the GitHub App is still installed, check that it has `Administration: Read-only`, `Contents: Read and write` and `Pull requests: Read and write` on this repository.";
const USAGE_HINT: &str = "Send POST http://pulls.sandyard.internal/ with Content-Type: application/json and a JSON object containing \"title\" and \"head\" (and optional \"body\", \"base\", \"draft\").";

/// Non-secret route context passed into `internal-route` for `pulls.sandyard.internal`.
///
/// The App private key is never placed here; it is loaded on demand from `paths` via
/// [`crate::secrets`] only after a request passes every local validation check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PullRequestRoute {
    /// The number of the permission that the start took over. Without it nothing is allowed.
    #[serde(default)]
    pub generation: Option<u64>,
    /// Target GitHub repository (`OWNER/REPO`).
    pub repository: String,
    /// Project identifier (64-character hex) used to look up the yard's push target.
    pub project_id: String,
    /// The grant that the start check found.
    pub grant_id: String,
    /// Yard identifier whose branches (`agent/<yard_id>/...`) are allowed as PR heads.
    pub yard_id: YardId,
    /// Host-side Sandyard paths used to read the App key and push configuration.
    pub paths: SandyardPaths,
    /// GitHub App ID that was active when this route was planned, when known.
    #[serde(default)]
    pub app_id: Option<u64>,
}

impl PullRequestRoute {
    fn permission(&self) -> Permission<'_> {
        Permission {
            paths: &self.paths,
            project_id: &self.project_id,
            grant_id: &self.grant_id,
            yard: &self.yard_id,
            repository: &self.repository,
            app_id: self.app_id,
            generation: self.generation,
        }
    }
}

/// Validated pull-request payload parsed from the yard's `POST /` JSON request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullRequestInput {
    pub title: String,
    /// Canonical plain branch name under `agent/<yard_id>/...` (any verified `owner:` prefix has
    /// been stripped so GitHub can never treat it as cross-repository).
    pub head: String,
    /// Optional validated plain base branch name (`None` means use the repository's default
    /// branch).
    pub base: Option<String>,
    pub body: Option<String>,
    pub draft: Option<bool>,
}

/// Sanitized pull-request summary returned to the yard after GitHub creates the pull request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatedPullRequest {
    pub number: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub html_url: Option<String>,
    pub title: String,
    pub head: String,
    pub base: String,
    pub draft: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RouteError(Box<RouteErrorInner>);

#[derive(Debug, Clone, PartialEq, Eq)]
struct RouteErrorInner {
    status: &'static str,
    allow_header: Option<&'static str>,
    reason_code: &'static str,
    message: String,
    hint: String,
    branch: String,
    log_decision: ConnectionDecision,
    /// One more line for the owner's log, after the line of the refused request.
    problem: Option<String>,
}

impl std::ops::Deref for RouteError {
    type Target = RouteErrorInner;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl RouteError {
    fn new(
        status: &'static str,
        reason_code: &'static str,
        message: impl Into<String>,
        hint: impl Into<String>,
    ) -> Self {
        Self(Box::new(RouteErrorInner {
            status,
            allow_header: None,
            reason_code,
            message: message.into(),
            hint: hint.into(),
            branch: String::new(),
            log_decision: ConnectionDecision::Blocked,
            problem: None,
        }))
    }

    fn method_not_allowed(method: &str) -> Self {
        Self(Box::new(RouteErrorInner {
            status: "405 Method Not Allowed",
            allow_header: Some("POST"),
            reason_code: "method-not-allowed",
            message: format!(
                "HTTP method `{}` is not allowed on `{PULLS_ROUTE}`; only POST is allowed.",
                escape_control_chars(method, false)
            ),
            hint: USAGE_HINT.to_owned(),
            branch: String::new(),
            log_decision: ConnectionDecision::Blocked,
            problem: None,
        }))
    }

    fn with_branch(mut self, raw: &str) -> Self {
        self.0.branch = escape_untrusted(raw.as_bytes(), 200);
        self
    }

    /// Marks an error that happened after `POST /repos/{owner}/{repo}/pulls` was sent to GitHub
    /// (for example a lost connection or malformed 201 response), where the pull request may
    /// already exist on GitHub and must not be logged as `Blocked`.
    fn with_uncertain_outcome(mut self) -> Self {
        self.0.log_decision = ConnectionDecision::Allowed;
        self
    }
}

/// Serves one connection handed over by the route process for `pulls.sandyard.internal`.
///
/// Always logs a [`LogEvent::PullRequest`] via `log_event` before sending an HTTP response back to
/// the yard. If `log_event` returns `false` (event pipe closed), the connection ends without
/// answering, matching [`crate::routes`]'s fail-closed logging invariant.
pub fn serve(
    connection: UnixStream,
    route: &PullRequestRoute,
    log_event: impl FnMut(&LogEvent) -> bool,
) -> SandyardResult<()> {
    serve_inner(connection, route, None, log_event)
}

/// Test-only entry point using an explicit [`GitHubEndpoint`] (for example a loopback fake GitHub
/// server, simulated DNS lookup, or system-roots verification test). Excluded from release builds.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn serve_against(
    connection: UnixStream,
    route: &PullRequestRoute,
    endpoint: &GitHubEndpoint,
    log_event: impl FnMut(&LogEvent) -> bool,
) -> SandyardResult<()> {
    serve_inner(connection, route, Some(endpoint), log_event)
}

fn serve_inner(
    mut connection: UnixStream,
    route: &PullRequestRoute,
    injected_endpoint: Option<&GitHubEndpoint>,
    mut log_event: impl FnMut(&LogEvent) -> bool,
) -> SandyardResult<()> {
    // Whether GitHub did not revoke the token of this request when Sandyard asked for it.
    let kept = std::cell::Cell::new(false);
    let outcome = handle_connection(&mut connection, route, injected_endpoint, &kept);
    // The line about the request comes first, as for a push. A line that cannot be written ends
    // the connection unanswered.
    let mut log_event = |event: &LogEvent| {
        let written = log_event(event);
        let message = "GitHub did not revoke a pull-request token of this run when Sandyard \
                       asked for it. The token never was in the yard, and ends by itself within \
                       the hour.";
        let (time, message) = (Timestamp::now(), message.to_owned());
        written && (!kept.replace(false) || log_event(&LogEvent::Problem { time, message }))
    };
    match outcome {
        Ok(created) => {
            let event = LogEvent::PullRequest {
                time: Timestamp::now(),
                decision: ConnectionDecision::Allowed,
                repository: route.repository.clone(),
                branch: created.head.clone(),
                number: Some(created.number),
                reason: None,
            };
            if !log_event(&event) {
                return Ok(());
            }
            write_created_response(&mut connection, &created);
        }
        Err(err) => {
            let event = LogEvent::PullRequest {
                time: Timestamp::now(),
                decision: err.log_decision,
                repository: route.repository.clone(),
                branch: err.branch.clone(),
                number: None,
                reason: Some(err.reason_code.to_owned()),
            };
            if !log_event(&event) {
                return Ok(());
            }
            if let Some(message) = err.problem.clone() {
                let time = Timestamp::now();
                if !log_event(&LogEvent::Problem { time, message }) {
                    return Ok(());
                }
            }
            write_error_response(&mut connection, &err);
        }
    }
    Ok(())
}

fn handle_connection(
    connection: &mut UnixStream,
    route: &PullRequestRoute,
    injected_endpoint: Option<&GitHubEndpoint>,
    kept: &std::cell::Cell<bool>,
) -> Result<CreatedPullRequest, RouteError> {
    let (repo_owner, repo_name) = parse_repository_slug(&route.repository).map_err(|_| {
        RouteError::new(
            "403 Forbidden",
            "invalid-repository",
            "Configured repository name for this pull-request route is invalid.",
            "Re-enable pushing with `sandyard push on`.",
        )
    })?;

    // 1. Read and strictly validate the HTTP request head and JSON body BEFORE touching the secret
    //    store or opening any upstream connection to GitHub.
    let body_bytes = read_http_post_json_body(connection)?;
    let input = parse_and_validate_pr_body(&body_bytes, &repo_owner, &route.yard_id)?;

    // 2. All local checks passed. Mark non-dumpable, resolve the GitHub endpoint, verify pushing
    //    is still enabled for this yard, mint a narrow PR token, and call GitHub.
    make_process_non_dumpable().map_err(|_| {
        RouteError::new(
            "500 Internal Server Error",
            "internal-error",
            "Could not protect the route process before reading credentials.",
            "Retry the request or inspect `sandyard check`.",
        )
        .with_branch(&input.head)
    })?;

    let resolved_endpoint;
    let endpoint = match injected_endpoint {
        Some(ep) => ep,
        None => {
            resolved_endpoint = api_endpoint(&route.paths).map_err(|e| {
                RouteError::new(
                    "502 Bad Gateway",
                    "github-endpoint-unavailable",
                    format!(
                        "Could not prepare verified TLS endpoint for GitHub: {}.",
                        e.message
                    ),
                    "Check that the system CA certificate package is installed and readable outside the yard.",
                )
                .with_branch(&input.head)
            })?;
            &resolved_endpoint
        }
    };

    create_pull_request_on_github(route, &repo_owner, &repo_name, &input, endpoint, kept)
}

// ---------------------------------------------------------------------------
// Strict HTTP/1.x Request Reader & Validator
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct ParsedHttpHead {
    content_length: usize,
    expect_continue: bool,
}

fn read_http_post_json_body(connection: &mut UnixStream) -> Result<Vec<u8>, RouteError> {
    let deadline = Instant::now() + REQUEST_READ_TIMEOUT;
    let mut buf = Vec::with_capacity(2048);
    let mut scratch = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_REQUEST_HEADER_BYTES {
            return Err(RouteError::new(
                "431 Request Header Fields Too Large",
                "headers-too-large",
                "HTTP request headers exceeded the 16 KiB limit.",
                USAGE_HINT,
            ));
        }
        let n = read_before_deadline(connection, &mut scratch, deadline)?;
        if n == 0 {
            return Err(RouteError::new(
                "400 Bad Request",
                "invalid-request",
                "Connection closed before a complete HTTP request head was received.",
                USAGE_HINT,
            ));
        }
        buf.extend_from_slice(&scratch[..n]);
        if buf.len() > MAX_REQUEST_HEADER_BYTES + MAX_REQUEST_BODY_BYTES {
            // Even before seeing `\r\n\r\n`, cap total buffered bytes so an attacker cannot
            // allocate unbounded memory by omitting CRLFCRLF.
            if find_header_end(&buf).is_none() {
                return Err(RouteError::new(
                    "431 Request Header Fields Too Large",
                    "headers-too-large",
                    "HTTP request headers exceeded the 16 KiB limit.",
                    USAGE_HINT,
                ));
            }
        }
    };

    if header_end > MAX_REQUEST_HEADER_BYTES {
        return Err(RouteError::new(
            "431 Request Header Fields Too Large",
            "headers-too-large",
            "HTTP request headers exceeded the 16 KiB limit.",
            USAGE_HINT,
        ));
    }

    let head = parse_and_validate_http_head(&buf[..header_end])?;

    // Send `100 Continue` ONLY after method, path, Host, Content-Type, and Content-Length have all
    // been validated.
    if head.expect_continue {
        let _ = connection.set_write_timeout(Some(RESPONSE_WRITE_TIMEOUT));
        if connection
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .is_err()
        {
            return Err(RouteError::new(
                "400 Bad Request",
                "invalid-request",
                "Connection closed before the request body could be read.",
                USAGE_HINT,
            ));
        }
    }

    let mut body = Vec::with_capacity(head.content_length);
    let already = &buf[header_end + 4..];
    let take_initial = already.len().min(head.content_length);
    body.extend_from_slice(&already[..take_initial]);

    while body.len() < head.content_length {
        let remaining = head.content_length - body.len();
        let to_read = remaining.min(scratch.len());
        let n = read_before_deadline(connection, &mut scratch[..to_read], deadline)?;
        if n == 0 {
            return Err(RouteError::new(
                "400 Bad Request",
                "truncated-body",
                "Connection closed before the full JSON request body was received.",
                USAGE_HINT,
            ));
        }
        body.extend_from_slice(&scratch[..n]);
    }

    Ok(body)
}

fn read_before_deadline(
    stream: &mut UnixStream,
    buf: &mut [u8],
    deadline: Instant,
) -> Result<usize, RouteError> {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(RouteError::new(
                "408 Request Timeout",
                "request-timeout",
                "Timed out reading the pull-request HTTP request.",
                USAGE_HINT,
            ));
        }
        let _ = stream.set_read_timeout(Some(left));
        match stream.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(RouteError::new(
                    "408 Request Timeout",
                    "request-timeout",
                    "Timed out reading the pull-request HTTP request.",
                    USAGE_HINT,
                ));
            }
            Err(_) => {
                return Err(RouteError::new(
                    "400 Bad Request",
                    "invalid-request",
                    "Failed reading the HTTP request from the yard.",
                    USAGE_HINT,
                ));
            }
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Strictly validates the HTTP request line (`POST / HTTP/1.1` or `HTTP/1.0`) and headers.
fn parse_and_validate_http_head(raw_head: &[u8]) -> Result<ParsedHttpHead, RouteError> {
    let head_str = std::str::from_utf8(raw_head).map_err(|_| {
        RouteError::new(
            "400 Bad Request",
            "invalid-request",
            "HTTP request head is not valid UTF-8.",
            USAGE_HINT,
        )
    })?;

    // Reject bare CR or bare LF anywhere in the header block to prevent smuggling.
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    if request_line.is_empty()
        || request_line
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f || b == b'\r' || b == b'\n')
    {
        return Err(RouteError::new(
            "400 Bad Request",
            "invalid-request",
            "Malformed HTTP request line.",
            USAGE_HINT,
        ));
    }

    let version = validate_request_line(request_line)?;

    let mut header_count = 0usize;
    let mut host_seen = false;
    let mut content_length: Option<usize> = None;
    let mut content_type_seen = false;
    let mut expect_continue = false;

    for line in lines {
        if line.is_empty() || line.contains('\r') || line.contains('\n') {
            return Err(RouteError::new(
                "400 Bad Request",
                "invalid-request",
                "Malformed HTTP header line.",
                USAGE_HINT,
            ));
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(RouteError::new(
                "400 Bad Request",
                "invalid-request",
                "Obs-fold HTTP header continuation lines are refused.",
                USAGE_HINT,
            ));
        }
        header_count += 1;
        if header_count > MAX_REQUEST_HEADERS {
            return Err(RouteError::new(
                "431 Request Header Fields Too Large",
                "headers-too-large",
                "Too many HTTP headers in request.",
                USAGE_HINT,
            ));
        }

        let Some((name, raw_val)) = line.split_once(':') else {
            return Err(RouteError::new(
                "400 Bad Request",
                "invalid-request",
                "Malformed HTTP header without `:` separator.",
                USAGE_HINT,
            ));
        };
        if !is_valid_http_header_name(name) {
            return Err(RouteError::new(
                "400 Bad Request",
                "invalid-request",
                "Invalid HTTP header name.",
                USAGE_HINT,
            ));
        }
        if raw_val
            .bytes()
            .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(RouteError::new(
                "400 Bad Request",
                "invalid-request",
                "HTTP header value contains control characters.",
                USAGE_HINT,
            ));
        }
        let val = raw_val.trim_matches([' ', '\t']);

        if name.eq_ignore_ascii_case("host") {
            if host_seen {
                return Err(RouteError::new(
                    "400 Bad Request",
                    "invalid-request",
                    "Duplicate Host header is refused.",
                    USAGE_HINT,
                ));
            }
            host_seen = true;
            if !is_allowed_pulls_host(val) {
                return Err(RouteError::new(
                    "403 Forbidden",
                    "host-not-allowed",
                    format!(
                        "Host `{}` is not allowed on this route; expected `{PULLS_ROUTE}`.",
                        escape_control_chars(val, false)
                    ),
                    USAGE_HINT,
                ));
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(RouteError::new(
                "400 Bad Request",
                "transfer-encoding-refused",
                "Transfer-Encoding is not supported on this route; send a fixed Content-Length JSON body.",
                USAGE_HINT,
            ));
        } else if name.eq_ignore_ascii_case("content-encoding") {
            return Err(RouteError::new(
                "415 Unsupported Media Type",
                "content-encoding-refused",
                "Compressed request bodies (Content-Encoding) are refused on this route.",
                USAGE_HINT,
            ));
        } else if name.eq_ignore_ascii_case("expect") {
            if expect_continue || !val.eq_ignore_ascii_case("100-continue") {
                return Err(RouteError::new(
                    "417 Expectation Failed",
                    "expectation-failed",
                    "Unsupported Expect header on this route.",
                    USAGE_HINT,
                ));
            }
            expect_continue = true;
        } else if name.eq_ignore_ascii_case("content-type") {
            if content_type_seen {
                return Err(RouteError::new(
                    "400 Bad Request",
                    "invalid-request",
                    "Duplicate Content-Type header is refused.",
                    USAGE_HINT,
                ));
            }
            content_type_seen = true;
            if !is_allowed_json_content_type(val) {
                return Err(RouteError::new(
                    "415 Unsupported Media Type",
                    "content-type-not-allowed",
                    format!(
                        "Content-Type `{}` is not allowed; send `application/json`.",
                        escape_control_chars(val, false)
                    ),
                    USAGE_HINT,
                ));
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(RouteError::new(
                    "400 Bad Request",
                    "invalid-request",
                    "Duplicate Content-Length header is refused.",
                    USAGE_HINT,
                ));
            }
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(RouteError::new(
                    "400 Bad Request",
                    "invalid-request",
                    "Invalid Content-Length header.",
                    USAGE_HINT,
                ));
            }
            let parsed = val.parse::<usize>().map_err(|_| {
                RouteError::new(
                    "413 Payload Too Large",
                    "body-too-large",
                    "Request body exceeds the 64 KiB limit.",
                    USAGE_HINT,
                )
            })?;
            if parsed > MAX_REQUEST_BODY_BYTES {
                return Err(RouteError::new(
                    "413 Payload Too Large",
                    "body-too-large",
                    format!(
                        "Request body ({parsed} bytes) exceeds the {MAX_REQUEST_BODY_BYTES}-byte (64 KiB) limit."
                    ),
                    "Keep the pull-request JSON payload at or below 64 KiB.",
                ));
            }
            content_length = Some(parsed);
        }
    }

    if version == "HTTP/1.1" && !host_seen {
        return Err(RouteError::new(
            "400 Bad Request",
            "invalid-request",
            "Missing Host header in HTTP/1.1 request.",
            USAGE_HINT,
        ));
    }
    if !content_type_seen {
        return Err(RouteError::new(
            "415 Unsupported Media Type",
            "content-type-not-allowed",
            "Missing Content-Type header; send `Content-Type: application/json`.",
            USAGE_HINT,
        ));
    }
    let Some(len) = content_length else {
        return Err(RouteError::new(
            "411 Length Required",
            "missing-content-length",
            "Missing Content-Length header.",
            USAGE_HINT,
        ));
    };
    if len == 0 {
        return Err(RouteError::new(
            "400 Bad Request",
            "invalid-json",
            "Request body is empty; expected a JSON object.",
            USAGE_HINT,
        ));
    }

    Ok(ParsedHttpHead {
        content_length: len,
        expect_continue,
    })
}

/// Validates the HTTP request line: strictly `POST / HTTP/1.1` or `POST / HTTP/1.0`.
/// Refuses every other method (including `GET`, `PUT`, `PATCH`, `DELETE`) and every other path
/// (including `/repos/...`, `/pulls`, query strings, or merge endpoints).
fn validate_request_line(request_line: &str) -> Result<&str, RouteError> {
    let mut parts = request_line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(RouteError::new(
            "400 Bad Request",
            "invalid-request",
            "Malformed HTTP request line; expected `POST / HTTP/1.1`.",
            USAGE_HINT,
        ));
    };
    if method.is_empty() || target.is_empty() || version.is_empty() {
        return Err(RouteError::new(
            "400 Bad Request",
            "invalid-request",
            "Malformed HTTP request line; expected `POST / HTTP/1.1`.",
            USAGE_HINT,
        ));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(RouteError::new(
            "505 HTTP Version Not Supported",
            "invalid-request",
            "Only HTTP/1.1 and HTTP/1.0 are supported on this route.",
            USAGE_HINT,
        ));
    }
    if method != "POST" {
        return Err(RouteError::method_not_allowed(method));
    }
    if target != "/" {
        return Err(RouteError::new(
            "403 Forbidden",
            "path-not-allowed",
            format!(
                "Path `{}` is not allowed on `{PULLS_ROUTE}`; only `POST /` is allowed to open a pull request.",
                escape_control_chars(target, false)
            ),
            USAGE_HINT,
        ));
    }
    Ok(version)
}

fn is_valid_http_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn is_allowed_pulls_host(host: &str) -> bool {
    host.eq_ignore_ascii_case(PULLS_ROUTE)
        || host
            .strip_suffix(":80")
            .is_some_and(|name| name.eq_ignore_ascii_case(PULLS_ROUTE))
}

fn is_allowed_json_content_type(val: &str) -> bool {
    let mut segments = val.split(';');
    let Some(media) = segments.next() else {
        return false;
    };
    if !media.trim().eq_ignore_ascii_case("application/json") {
        return false;
    }
    for param in segments {
        let trimmed = param.trim();
        if trimmed.is_empty() {
            return false;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            return false;
        };
        let k = k.trim();
        let v = v.trim().trim_matches('"');
        if !k.eq_ignore_ascii_case("charset") || !v.eq_ignore_ascii_case("utf-8") {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Strict JSON Body Parsing & Branch Validation (F75 + owner:branch trap)
// ---------------------------------------------------------------------------

struct RawPrBody {
    title: String,
    head: String,
    body: Option<String>,
    base: Option<String>,
    draft: Option<bool>,
}

enum JsonParseError {
    DuplicateKey(String),
    UnknownField(String),
    MissingField(&'static str),
    Syntax(String),
}

/// Strictly parses the pull-request JSON body:
/// - must be valid UTF-8 and <= 64 KiB,
/// - must be a single top-level JSON object with no trailing bytes/tokens,
/// - rejects duplicate keys,
/// - rejects any key outside `title`, `head`, `body`, `base`, `draft`,
/// - validates `title`, `body`, `head` (including `owner:` check and yard prefix), and optional
///   `base` (plain valid branch name only).
fn parse_and_validate_pr_body(
    raw: &[u8],
    repo_owner: &str,
    yard_id: &YardId,
) -> Result<PullRequestInput, RouteError> {
    if raw.len() > MAX_REQUEST_BODY_BYTES {
        return Err(RouteError::new(
            "413 Payload Too Large",
            "body-too-large",
            format!("Request body exceeds the {MAX_REQUEST_BODY_BYTES}-byte (64 KiB) limit."),
            "Keep the pull-request JSON payload at or below 64 KiB.",
        ));
    }
    let text = std::str::from_utf8(raw).map_err(|_| {
        RouteError::new(
            "400 Bad Request",
            "invalid-json",
            "Request body is not valid UTF-8.",
            USAGE_HINT,
        )
    })?;

    let parsed = parse_pr_json_strict(text).map_err(|err| match err {
        JsonParseError::DuplicateKey(key) => RouteError::new(
            "400 Bad Request",
            "duplicate-json-key",
            format!(
                "Duplicate JSON key `{}` is refused.",
                escape_untrusted(key.as_bytes(), 64)
            ),
            USAGE_HINT,
        ),
        JsonParseError::UnknownField(key) => RouteError::new(
            "403 Forbidden",
            "unknown-field",
            format!(
                "Unknown pull-request field `{}` is refused.",
                escape_untrusted(key.as_bytes(), 64)
            ),
            "Allowed fields are \"title\", \"head\", and optional \"body\", \"base\", \"draft\".",
        ),
        JsonParseError::MissingField(field) => RouteError::new(
            "400 Bad Request",
            "missing-field",
            format!("Missing required pull-request field `{field}`."),
            USAGE_HINT,
        ),
        JsonParseError::Syntax(detail) => RouteError::new(
            "400 Bad Request",
            "invalid-json",
            format!("Invalid pull-request JSON body: {detail}"),
            USAGE_HINT,
        ),
    })?;

    // Validate `head` first so any refusal records the sanitized attempted branch in the audit log.
    let head = validate_head_branch(&parsed.head, repo_owner, yard_id)?;

    if parsed.title.trim().is_empty()
        || parsed.title.chars().count() > MAX_TITLE_CHARS
        || parsed.title.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(RouteError::new(
            "400 Bad Request",
            "invalid-title",
            "Pull request `title` must be a non-empty single-line string of at most 512 characters.",
            "Provide a non-empty \"title\" without control characters or line breaks.",
        )
        .with_branch(&head));
    }

    if let Some(ref body) = parsed.body
        && body.bytes().any(|b| b == 0)
    {
        return Err(RouteError::new(
            "400 Bad Request",
            "invalid-body",
            "Pull request `body` must not contain NUL bytes.",
            "Remove NUL bytes from \"body\" and try again.",
        )
        .with_branch(&head));
    }

    let base = match parsed.base {
        Some(raw_base) => Some(validate_base_branch(&raw_base).map_err(|e| e.with_branch(&head))?),
        None => None,
    };

    Ok(PullRequestInput {
        title: parsed.title,
        head,
        base,
        body: parsed.body,
        draft: parsed.draft,
    })
}

fn parse_pr_json_strict(text: &str) -> Result<RawPrBody, JsonParseError> {
    struct PrBodyVisitor<'a> {
        rejection: &'a mut Option<JsonParseError>,
    }

    impl<'de> Visitor<'de> for PrBodyVisitor<'_> {
        type Value = RawPrBody;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON object with pull-request fields")
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut title: Option<String> = None;
            let mut head: Option<String> = None;
            let mut body: Option<String> = None;
            let mut base: Option<String> = None;
            let mut draft: Option<bool> = None;

            while let Some(key) = map.next_key::<String>()? {
                match key.as_str() {
                    "title" => {
                        if title.is_some() {
                            *self.rejection = Some(JsonParseError::DuplicateKey(key));
                            return Err(serde::de::Error::custom("duplicate key"));
                        }
                        title = Some(map.next_value::<String>()?);
                    }
                    "head" => {
                        if head.is_some() {
                            *self.rejection = Some(JsonParseError::DuplicateKey(key));
                            return Err(serde::de::Error::custom("duplicate key"));
                        }
                        head = Some(map.next_value::<String>()?);
                    }
                    "body" => {
                        if body.is_some() {
                            *self.rejection = Some(JsonParseError::DuplicateKey(key));
                            return Err(serde::de::Error::custom("duplicate key"));
                        }
                        body = Some(map.next_value::<String>()?);
                    }
                    "base" => {
                        if base.is_some() {
                            *self.rejection = Some(JsonParseError::DuplicateKey(key));
                            return Err(serde::de::Error::custom("duplicate key"));
                        }
                        base = Some(map.next_value::<String>()?);
                    }
                    "draft" => {
                        if draft.is_some() {
                            *self.rejection = Some(JsonParseError::DuplicateKey(key));
                            return Err(serde::de::Error::custom("duplicate key"));
                        }
                        draft = Some(map.next_value::<bool>()?);
                    }
                    _ => {
                        *self.rejection = Some(JsonParseError::UnknownField(key));
                        return Err(serde::de::Error::custom("unknown field"));
                    }
                }
            }

            let Some(title) = title else {
                *self.rejection = Some(JsonParseError::MissingField("title"));
                return Err(serde::de::Error::custom("missing title"));
            };
            let Some(head) = head else {
                *self.rejection = Some(JsonParseError::MissingField("head"));
                return Err(serde::de::Error::custom("missing head"));
            };
            Ok(RawPrBody {
                title,
                head,
                body,
                base,
                draft,
            })
        }
    }

    let mut rejection: Option<JsonParseError> = None;
    let mut de = serde_json::Deserializer::from_str(text);
    let raw = match de.deserialize_map(PrBodyVisitor {
        rejection: &mut rejection,
    }) {
        Ok(raw) => raw,
        Err(err) => {
            if let Some(rej) = rejection {
                return Err(rej);
            }
            return Err(JsonParseError::Syntax(classify_serde_error(&err)));
        }
    };
    de.end()
        .map_err(|_| JsonParseError::Syntax("unexpected trailing data after JSON object".into()))?;
    Ok(raw)
}

fn classify_serde_error(err: &serde_json::Error) -> String {
    let raw = err.to_string();
    let short: String = raw.chars().take(160).collect();
    escape_control_chars(&short, false)
}

/// Validates the pull-request `head` branch for `yard_id` in repository `repo_owner/...`:
///
/// 1. If `raw_head` contains `:`, splits once into `(head_owner, branch)` and requires
///    `head_owner` to match `repo_owner` (case-insensitively). Forks (`other:agent/yard-1/x`),
///    repository-qualified heads (`owner/other:branch`), empty owners (`:branch`), and multiple
///    colons are all refused.
/// 2. Validates `branch` as a strict plain Git branch name (no `refs/...`, no `..`, no control
///    characters, no Git ref metacharacters).
/// 3. Requires `branch` to begin with `agent/<yard_id>/` with a non-empty suffix.
///
/// Returns the canonical plain branch name (`agent/<yard_id>/<rest>`), without any `owner:` prefix.
fn validate_head_branch(
    raw_head: &str,
    repo_owner: &str,
    yard_id: &YardId,
) -> Result<String, RouteError> {
    let branch = if let Some((head_owner, rest)) = raw_head.split_once(':') {
        if head_owner.is_empty() || !head_owner.eq_ignore_ascii_case(repo_owner) {
            return Err(RouteError::new(
                "403 Forbidden",
                "head-owner-mismatch",
                "Pull request head owner does not match this yard's repository owner; forks and other repositories are refused.",
                format!(
                    "Use a branch of this yard under `agent/{}/...` (or `{repo_owner}:agent/{}/...`).",
                    yard_id.as_str(),
                    yard_id.as_str()
                ),
            )
            .with_branch(raw_head));
        }
        if rest.contains(':') {
            return Err(RouteError::new(
                "403 Forbidden",
                "invalid-head-branch",
                "Pull request head branch name is not a valid plain Git branch name.",
                format!(
                    "Use a branch of this yard under `agent/{}/...`.",
                    yard_id.as_str()
                ),
            )
            .with_branch(raw_head));
        }
        rest
    } else {
        raw_head
    };

    if !is_valid_plain_branch_name(branch) {
        return Err(RouteError::new(
            "403 Forbidden",
            "invalid-head-branch",
            "Pull request head branch name is not a valid plain Git branch name.",
            format!(
                "Use a branch of this yard under `agent/{}/...`.",
                yard_id.as_str()
            ),
        )
        .with_branch(raw_head));
    }

    let expected_prefix = format!("agent/{}/", yard_id.as_str());
    let Some(suffix) = branch.strip_prefix(&expected_prefix) else {
        return Err(RouteError::new(
            "403 Forbidden",
            "head-branch-not-allowed",
            format!(
                "Pull request head `{}` is not one of this yard's own branches (`agent/{}/...`).",
                escape_untrusted(branch.as_bytes(), 120),
                yard_id.as_str()
            ),
            format!(
                "Push your work to a branch under `agent/{}/...` and pass that branch as \"head\".",
                yard_id.as_str()
            ),
        )
        .with_branch(raw_head));
    };
    if suffix.is_empty() {
        return Err(RouteError::new(
            "403 Forbidden",
            "head-branch-not-allowed",
            format!(
                "Pull request head must name a branch under `agent/{}/...`.",
                yard_id.as_str()
            ),
            format!(
                "Push your work to a branch under `agent/{}/...` and pass that branch as \"head\".",
                yard_id.as_str()
            ),
        )
        .with_branch(raw_head));
    }

    Ok(branch.to_owned())
}

/// Validates an optional `base` branch name: must be a valid plain Git branch name (no `owner:`,
/// no `refs/...`, no `..`, no control characters or ref metacharacters).
fn validate_base_branch(raw_base: &str) -> Result<String, RouteError> {
    if raw_base.contains(':') || !is_valid_plain_branch_name(raw_base) {
        return Err(RouteError::new(
            "403 Forbidden",
            "invalid-base-branch",
            "Pull request `base` must be a plain Git branch name without an owner prefix or ref path.",
            "Pass a plain branch name such as \"main\", or omit \"base\" to use the repository's default branch.",
        ));
    }
    Ok(raw_base.to_owned())
}

/// Strict Git plain branch name check (aligned with `git check-ref-format --branch`, restricted to
/// printable ASCII without spaces, and refusing `refs/...`).
pub fn is_valid_plain_branch_name(name: &str) -> bool {
    if name.is_empty()
        || name.len() > MAX_BRANCH_BYTES
        || name == "@"
        || name.starts_with('/')
        || name.ends_with('/')
        || name.ends_with('.')
        || name.starts_with("refs/")
        || name == "refs"
        || name.contains("..")
        || name.contains("//")
        || name.contains("@{")
    {
        return false;
    }
    if name.bytes().any(|b| {
        b <= 0x20 || b >= 0x7f || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
    }) {
        return false;
    }
    for component in name.split('/') {
        if component.is_empty() || component.starts_with('.') || component.ends_with(".lock") {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Upstream GitHub PR Creation (Narrow PR Token, Verified TLS, Immediate Revoke)
// ---------------------------------------------------------------------------

struct RevokeOnDrop<'a> {
    endpoint: &'a GitHubEndpoint,
    token: MintedToken,
    /// Set when GitHub did not revoke the token, for the log.
    kept: &'a std::cell::Cell<bool>,
}

impl Drop for RevokeOnDrop<'_> {
    fn drop(&mut self) {
        if !best_effort_revoke_token(self.endpoint, self.token.token_secret()) {
            self.kept.set(true);
        }
    }
}

#[derive(Deserialize)]
struct RepoDefaultBranchPayload {
    id: u64,
    full_name: String,
    default_branch: String,
}

#[derive(Serialize)]
struct GitHubCreatePullBody<'a> {
    title: &'a str,
    head: &'a str,
    base: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    draft: Option<bool>,
}

#[derive(Deserialize)]
struct GitHubCreatePullResponse {
    number: u64,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    draft: Option<bool>,
}

fn map_active_push_error(err: ActivePushError, head: &str) -> RouteError {
    let route_err = match err {
        ActivePushError::ConfigInvalid => RouteError::new(
            "403 Forbidden",
            "pushing-config-invalid",
            "Could not verify pushing configuration for this yard.",
            "Run `sandyard push on` outside the yard and try again.",
        ),
        ActivePushError::Disabled => RouteError::new(
            "403 Forbidden",
            "pushing-disabled",
            "Pushing is not enabled for this yard, or it was switched off after this yard started.",
            "Enable pushing with `sandyard push on` outside the yard, then start the yard again.",
        ),
        ActivePushError::RepositoryMismatch => RouteError::new(
            "403 Forbidden",
            "repository-mismatch",
            "The yard's pushing configuration no longer matches this route's repository.",
            "Restart the yard after updating `sandyard push on`.",
        ),
        ActivePushError::AppCredentialsMissing => RouteError::new(
            "403 Forbidden",
            "app-credentials-missing",
            "GitHub App credentials could not be loaded outside the yard.",
            "Run `sandyard push on` outside the yard to configure the GitHub App.",
        ),
        ActivePushError::AppIdMismatch => RouteError::new(
            "403 Forbidden",
            "app-id-mismatch",
            "The stored GitHub App ID changed since pushing was switched on.",
            "Start the yard again after updating `sandyard push on`.",
        ),
        ActivePushError::Busy => RouteError::new(
            "403 Forbidden",
            "yard-busy",
            "The push settings were busy, or the key of the GitHub App could not be read at this moment; try again.",
            "Retry the pull-request request in a moment.",
        ),
    };
    route_err.with_branch(head)
}

fn create_pull_request_on_github(
    route: &PullRequestRoute,
    repo_owner: &str,
    repo_name: &str,
    input: &PullRequestInput,
    endpoint: &GitHubEndpoint,
    kept: &std::cell::Cell<bool>,
) -> Result<CreatedPullRequest, RouteError> {
    let permission = route.permission();
    let refused = |err| map_active_push_error(err, &input.head);
    let active = permission.credentials().map_err(refused)?;
    let (target, app, key_pem) = (active.target, active.app, active.key_pem);

    let mint_req = TokenMintRequest::for_pull_request(target.installation_id, target.repository_id);
    let minted = mint_for_route(
        endpoint,
        app.app_id,
        key_pem.as_bytes(),
        &mint_req,
        permission,
    );
    // Zero and drop the App private key immediately after minting.
    drop(key_pem);

    // Why GitHub made no token, in Sandyard's own words with the status number. Nothing of
    // GitHub's answer goes to the yard or into the log.
    let minted = minted.map_err(|e| {
        let why = match e {
            HttpRequestError::Refused(err) => return refused(err),
            HttpRequestError::NoToken(why, _) => why,
            _ => NoToken::Unusable,
        };
        let mut failed = RouteError::new(
            "502 Bad Gateway",
            "token-mint-failed",
            format!("GitHub made no pull-request token. {}", why.words()),
            TOKEN_MINT_FAILED_HINT,
        )
        .with_branch(&input.head);
        failed.0.problem = Some(failed.message.clone());
        failed
    })?;

    // Guarantee token revocation + zeroization on every exit path.
    let guard = RevokeOnDrop {
        endpoint,
        token: minted,
        kept,
    };

    let base = match &input.base {
        Some(explicit) => explicit.clone(),
        None => fetch_default_branch(
            endpoint,
            repo_owner,
            repo_name,
            &route.repository,
            target.repository_id,
            &guard.token,
            permission,
            &input.head,
        )?,
    };

    let payload = serde_json::to_vec(&GitHubCreatePullBody {
        title: &input.title,
        head: &input.head,
        base: &base,
        body: input.body.as_deref(),
        draft: input.draft,
    })
    .map_err(|_| {
        RouteError::new(
            "500 Internal Server Error",
            "internal-error",
            "Could not serialize pull-request payload for GitHub.",
            "Retry the request.",
        )
        .with_branch(&input.head)
    })?;

    let pulls_path = format!("/repos/{repo_owner}/{repo_name}/pulls");
    let mut resp = https_json_request_classified(
        endpoint,
        "POST",
        &pulls_path,
        guard.token.token_secret(),
        Some(&payload),
        Some(permission),
    )
    .map_err(|err| match err {
        HttpRequestError::Refused(e) => refused(e),
        HttpRequestError::BeforeSend(e) | HttpRequestError::NoToken(_, e) => {
            let scrubbed = scrub_token_from_text(&e.message, guard.token.token_bytes());
            RouteError::new(
                "502 Bad Gateway",
                "github-request-failed",
                format!("Could not reach GitHub to open the pull request: {scrubbed}"),
                "Check network access and GitHub availability, then try again.",
            )
            .with_branch(&input.head)
        }
        HttpRequestError::Redirect(e) => {
            let scrubbed = scrub_token_from_text(&e.message, guard.token.token_bytes());
            RouteError::new(
                "502 Bad Gateway",
                "github-redirect-refused",
                format!("Could not reach GitHub to open the pull request: {scrubbed}"),
                "Check network access and GitHub availability, then try again.",
            )
            .with_branch(&input.head)
        }
        HttpRequestError::AfterSend(e) => {
            let scrubbed = scrub_token_from_text(&e.message, guard.token.token_bytes());
            RouteError::new(
                "502 Bad Gateway",
                "result-unknown-after-post",
                format!(
                    "The pull-request call was sent to GitHub, but reading the outcome failed (result unknown; check GitHub before retrying): {scrubbed}"
                ),
                "Check the repository on GitHub to see whether the pull request was created before retrying.",
            )
            .with_branch(&input.head)
            .with_uncertain_outcome()
        }
    })?;

    if resp.status != 201 {
        let status = resp.status;
        let detail = safe_scrubbed_api_error_detail(&resp.body, guard.token.token_bytes());
        resp.zero_body();
        // Only a refusal of the `4xx` kind says that GitHub made no pull request, and not even a
        // request that timed out (`408`) or was given up (`499`), as for a push in `taken_at`.
        if matches!(status, 408 | 499) || !(400..=499).contains(&status) {
            return Err(RouteError::new(
                "502 Bad Gateway",
                "result-unknown-after-post",
                format!(
                    "GitHub returned HTTP {status}{detail} after the pull-request call was sent (result unknown; check GitHub before retrying)."
                ),
                "Check the repository on GitHub to see whether the pull request was created before retrying.",
            )
            .with_branch(&input.head)
            .with_uncertain_outcome());
        }
        let (http_status, reason_code, hint) = if status == 422 {
            (
                "422 Unprocessable Entity",
                "github-rejected",
                "Ensure the head branch has been pushed to GitHub, has commits ahead of base, and does not already have an open pull request.",
            )
        } else {
            (
                "502 Bad Gateway",
                "github-error",
                "Verify the repository and GitHub App permissions outside the yard, then try again.",
            )
        };
        return Err(RouteError::new(
            http_status,
            reason_code,
            format!("GitHub refused to open the pull request (HTTP {status}{detail})."),
            hint,
        )
        .with_branch(&input.head));
    }

    let parsed: Result<GitHubCreatePullResponse, _> = serde_json::from_slice(&resp.body);
    resp.zero_body();
    let parsed = parsed.map_err(|_| {
        RouteError::new(
            "502 Bad Gateway",
            "result-unknown-malformed-201",
            "GitHub returned HTTP 201 Created, but the pull-request response body was malformed (result unknown).",
            "Check the repository on GitHub before retrying.",
        )
        .with_branch(&input.head)
        .with_uncertain_outcome()
    })?;

    if parsed.number == 0 {
        return Err(RouteError::new(
            "502 Bad Gateway",
            "result-unknown-malformed-201",
            "GitHub returned HTTP 201 Created with pull-request number 0 (result unknown).",
            "Check the repository on GitHub before retrying.",
        )
        .with_branch(&input.head)
        .with_uncertain_outcome());
    }

    let html_url = sanitize_github_html_url(parsed.html_url.as_deref(), guard.token.token_bytes());

    // Revoke and zero the PR token BEFORE returning a response to the yard.
    drop(guard);

    Ok(CreatedPullRequest {
        number: parsed.number,
        html_url,
        title: input.title.clone(),
        head: input.head.clone(),
        base,
        draft: parsed.draft.unwrap_or_else(|| input.draft.unwrap_or(false)),
    })
}

#[allow(clippy::too_many_arguments)]
fn fetch_default_branch(
    endpoint: &GitHubEndpoint,
    repo_owner: &str,
    repo_name: &str,
    expected_full: &str,
    expected_repo_id: u64,
    token: &MintedToken,
    permission: Permission<'_>,
    head_for_log: &str,
) -> Result<String, RouteError> {
    let repo_path = format!("/repos/{repo_owner}/{repo_name}");
    let token_secret = token.token_secret();
    let mut resp = https_json_request_classified(
        endpoint,
        "GET",
        &repo_path,
        token_secret,
        None,
        Some(permission),
    )
    .map_err(|e| {
        let e = match e {
            HttpRequestError::Refused(err) => return map_active_push_error(err, head_for_log),
            e => e.into_refusal(),
        };
        RouteError::new(
            "502 Bad Gateway",
            "github-request-failed",
            format!(
                "Could not read repository metadata from GitHub to determine default branch: {}",
                scrub_token_from_text(&e.message, token.token_bytes())
            ),
            "Pass \"base\" explicitly or check GitHub connectivity.",
        )
        .with_branch(head_for_log)
    })?;
    if resp.status != 200 {
        let status = resp.status;
        let detail = safe_scrubbed_api_error_detail(&resp.body, token.token_bytes());
        resp.zero_body();
        return Err(RouteError::new(
            "502 Bad Gateway",
            "github-error",
            format!("GitHub refused repository metadata lookup for default branch (HTTP {status}{detail})."),
            "Pass \"base\" explicitly or check the GitHub App installation.",
        )
        .with_branch(head_for_log));
    }
    let meta: Result<RepoDefaultBranchPayload, _> = serde_json::from_slice(&resp.body);
    resp.zero_body();
    let meta = meta.map_err(|_| {
        RouteError::new(
            "502 Bad Gateway",
            "github-malformed-response",
            "GitHub returned malformed repository metadata.",
            "Pass \"base\" explicitly or retry.",
        )
        .with_branch(head_for_log)
    })?;
    if meta.id != expected_repo_id
        || !meta.full_name.eq_ignore_ascii_case(expected_full)
        || !is_valid_plain_branch_name(&meta.default_branch)
    {
        return Err(RouteError::new(
            "502 Bad Gateway",
            "github-malformed-response",
            "GitHub returned repository metadata that did not match this repository or had an invalid default branch.",
            "Pass \"base\" explicitly or verify the repository configuration.",
        )
        .with_branch(head_for_log));
    }
    Ok(meta.default_branch)
}

fn sanitize_github_html_url(raw: Option<&str>, token_bytes: &[u8]) -> Option<String> {
    let url = raw?.trim();
    if !url.starts_with("https://")
        || url.len() > 512
        || url.bytes().any(|b| b <= 0x20 || b >= 0x7f)
        || url.contains('@')
        || url.contains('?')
        || url.contains('#')
        || contains_bytes(url.as_bytes(), token_bytes)
    {
        return None;
    }
    Some(url.to_owned())
}

/// Checks both the raw response body and the full (untruncated) JSON `message` field for
/// `token_bytes` BEFORE calling `safe_api_error_detail` (which truncates to 160 characters).
/// This guarantees a token echoed across the 160-character truncation boundary or JSON-escaped
/// inside `message` can never leak a partial prefix to the yard.
fn safe_scrubbed_api_error_detail(raw_body: &[u8], token_bytes: &[u8]) -> String {
    if contains_bytes(raw_body, token_bytes) {
        return ": [redacted]".to_owned();
    }
    #[derive(Deserialize)]
    struct FullErrorMessage {
        #[serde(default)]
        message: Option<String>,
    }
    if let Ok(parsed) = serde_json::from_slice::<FullErrorMessage>(raw_body)
        && let Some(msg) = parsed.message
        && contains_bytes(msg.as_bytes(), token_bytes)
    {
        return ": [redacted]".to_owned();
    }
    scrub_token_from_text(&safe_api_error_detail(raw_body), token_bytes)
}

fn scrub_token_from_text(text: &str, token_bytes: &[u8]) -> String {
    if !token_bytes.is_empty() && contains_bytes(text.as_bytes(), token_bytes) {
        return "[redacted]".to_owned();
    }
    escape_control_chars(text, false)
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

// ---------------------------------------------------------------------------
// HTTP Responses Back to the Yard
// ---------------------------------------------------------------------------

fn write_created_response(connection: &mut UnixStream, created: &CreatedPullRequest) {
    let Ok(mut body) = serde_json::to_vec(created) else {
        return;
    };
    body.push(b'\n');
    let head = format!(
        "HTTP/1.1 201 Created\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    let _ = connection.set_write_timeout(Some(RESPONSE_WRITE_TIMEOUT));
    let _ = connection.write_all(head.as_bytes());
    let _ = connection.write_all(&body);
    let _ = connection.shutdown(Shutdown::Write);
}

fn write_error_response(connection: &mut UnixStream, err: &RouteError) {
    let body = format!(
        "sandyard: refused: {}: {}\nhint: {}\n",
        err.reason_code,
        escape_control_chars(&err.message, false),
        escape_control_chars(&err.hint, false),
    );
    let allow = err
        .allow_header
        .map_or(String::new(), |a| format!("Allow: {a}\r\n"));
    let head = format!(
        "HTTP/1.1 {}\r\n\
         {allow}\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        err.status,
        body.len()
    );
    let _ = connection.set_write_timeout(Some(RESPONSE_WRITE_TIMEOUT));
    let _ = connection.write_all(head.as_bytes());
    let _ = connection.write_all(body.as_bytes());
    let _ = connection.flush();
    let _ = connection.shutdown(Shutdown::Write);
    drain_unread_request_bounded(connection);
}

/// Drains a bounded amount of any unread request body after shutting down our write half so
/// proxies and HTTP clients (such as `curl` uploading an oversized body) receive the complete
/// refusal response instead of a TCP RST / empty reply.
fn drain_unread_request_bounded(connection: &mut UnixStream) {
    let deadline = Instant::now() + ERROR_DRAIN_TIMEOUT;
    let mut buf = [0u8; 8192];
    let mut drained = 0usize;
    while drained < MAX_ERROR_DRAIN_BYTES {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        let _ = connection.set_read_timeout(Some(left));
        let to_read = (MAX_ERROR_DRAIN_BYTES - drained).min(buf.len());
        match connection.read(&mut buf[..to_read]) {
            Ok(0) => break,
            Ok(n) => drained += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::SecretBytes;
    use crate::types::RefusalKind;

    fn yard(name: &str) -> YardId {
        YardId::new(name).unwrap()
    }

    #[test]
    fn the_hint_of_a_refused_token_names_the_permissions_of_the_page() {
        let page = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/pushing.md"),
        )
        .unwrap();
        let section = page.split("\n## 3. ").nth(1).unwrap();
        let section = section.split("\n## ").next().unwrap();
        let named: Vec<String> = section
            .lines()
            .filter_map(|line| {
                let (_, item) = line.trim_start().split_once(". **")?;
                let (what, rest) = item.split_once("**: **")?;
                let (access, _) = rest.split_once("**")?;
                Some(format!("`{what}: {access}`"))
            })
            .collect();
        assert_eq!(named.len(), 3, "{named:?}");
        for permission in &named {
            assert!(
                TOKEN_MINT_FAILED_HINT.contains(permission.as_str()),
                "{permission}: {TOKEN_MINT_FAILED_HINT}"
            );
        }
    }

    #[test]
    fn generated_pull_requests_keep_text_and_canonical_branch_names() {
        use crate::generated::{Inputs, plain};
        use serde_json::json;

        let mut inputs = Inputs::new();
        for i in 0..192 {
            let id = yard(&format!("yard-{i}"));
            let branch = format!("agent/{id}/feature-{}", inputs.number());
            let head = if i % 2 == 0 {
                format!("OWNER:{branch}")
            } else {
                branch.clone()
            };
            let base = format!("stable/{}", inputs.number());
            let length = inputs.pick(&[1, 2, 511, 512]);
            let title = "界".repeat(length);
            let body = inputs.text().replace('\0', "");
            let draft = i % 3 == 0;
            let doc =
                json!({"head": head, "title": title, "base": base, "body": body, "draft": draft});
            inputs.case((&head, length, &base, &body, draft));
            let wire = serde_json::to_vec(&doc).unwrap();
            let parsed = parse_and_validate_pr_body(&wire, "owner", &id).unwrap();
            assert_eq!(parsed.head, branch);
            assert_eq!(parsed.title, title);
            assert_eq!(parsed.body, Some(body));
            assert_eq!(parsed.base, Some(base));
            assert_eq!(parsed.draft, Some(draft));

            let short = json!({"head": branch, "title": "x"});
            inputs.case(&short);
            let minimal =
                parse_and_validate_pr_body(short.to_string().as_bytes(), "owner", &id).unwrap();
            assert_eq!(
                (minimal.base, minimal.body, minimal.draft),
                (None, None, None)
            );

            for (field, value, code) in [
                ("title", " ".into(), "invalid-title"),
                ("title", "界".repeat(513), "invalid-title"),
                (
                    "title",
                    format!("x{}", inputs.pick(&['\r', '\n', '\x7f'])),
                    "invalid-title",
                ),
                ("body", "\0".into(), "invalid-body"),
                ("head", format!("other:{branch}"), "head-owner-mismatch"),
                (
                    "head",
                    format!("agent/other/{i}"),
                    "head-branch-not-allowed",
                ),
                (
                    "head",
                    format!("{branch}{}", inputs.pick(&[".lock", "..", " ", "\n"])),
                    "invalid-head-branch",
                ),
                ("base", format!("refs/heads/{i}"), "invalid-base-branch"),
                ("extra", i.to_string(), "unknown-field"),
            ] {
                let mut bad = short.clone();
                bad[field] = json!(value);
                inputs.case((&id, field, &value));
                let err = parse_and_validate_pr_body(bad.to_string().as_bytes(), "owner", &id)
                    .unwrap_err();
                assert_eq!(err.reason_code, code);
                assert!(err.message.split_whitespace().count() >= 2);
                for text in [&err.message, &err.hint, &err.branch] {
                    plain(text);
                }
            }
        }

        let id = yard("yard-1");
        for (bad, code) in [
            ("", "invalid-json"),
            ("{", "invalid-json"),
            ("{}", "missing-field"),
            (r#"{"title":"a","title":"b"}"#, "duplicate-json-key"),
        ] {
            inputs.case(bad);
            let err = parse_and_validate_pr_body(bad.as_bytes(), "owner", &id).unwrap_err();
            assert_eq!(err.reason_code, code);
            assert!(err.message.split_whitespace().count() >= 2);
        }
        let oversized = vec![b' '; 65537];
        inputs.case(("spaces", oversized.len()));
        let err = parse_and_validate_pr_body(&oversized, "owner", &id).unwrap_err();
        assert_eq!(err.reason_code, "body-too-large");
        assert!(err.message.contains("64 KiB"));
    }

    #[test]
    fn head_branch_enforces_owner_and_yard_prefix() {
        let y = yard("yard-1");

        // Plain own branches pass.
        assert_eq!(
            validate_head_branch("agent/yard-1/fix", "acme", &y).unwrap(),
            "agent/yard-1/fix"
        );
        assert_eq!(
            validate_head_branch("agent/yard-1/sub/feature-2", "acme", &y).unwrap(),
            "agent/yard-1/sub/feature-2"
        );

        // Matching `owner:branch` strips owner and passes (case-insensitive owner).
        assert_eq!(
            validate_head_branch("acme:agent/yard-1/fix", "acme", &y).unwrap(),
            "agent/yard-1/fix"
        );
        assert_eq!(
            validate_head_branch("ACME:agent/yard-1/fix", "acme", &y).unwrap(),
            "agent/yard-1/fix"
        );

        // Trap: wrong owner / fork / repo-qualified owner / empty owner are refused.
        for wrong_owner in [
            "fork-owner:agent/yard-1/fix",
            "evil:agent/yard-1/fix",
            "acme/other-repo:agent/yard-1/fix",
            ":agent/yard-1/fix",
            "acme :agent/yard-1/fix",
            " acme:agent/yard-1/fix",
        ] {
            let err = validate_head_branch(wrong_owner, "acme", &y).unwrap_err();
            assert_eq!(err.reason_code, "head-owner-mismatch", "{wrong_owner}");
        }

        // Multiple colons refused.
        let err = validate_head_branch("acme:evil:agent/yard-1/fix", "acme", &y).unwrap_err();
        assert_eq!(err.reason_code, "invalid-head-branch");

        // Other branches and other yards refused.
        for bad_branch in [
            "main",
            "acme:main",
            "agent/yard-2/fix",
            "acme:agent/yard-2/fix",
            "agent/yard-10/fix",
            "agent/yard-1",
            "agent/yard-1/",
            "AGENT/yard-1/fix",
            "refs/heads/agent/yard-1/fix",
            "acme:refs/heads/agent/yard-1/fix",
            "agent/yard-1/../main",
            "agent/yard-1/a/../../main",
            "agent/yard-1/a..b",
            "agent/yard-1/.hidden",
            "agent/yard-1/bad.lock",
            "agent/yard-1/with space",
            "agent/yard-1/bad~1",
            "agent/yard-1/bad^2",
            "agent/yard-1/bad@{0}",
            "agent/yard-1/trailing.",
            "agent/yard-1//double",
            "",
        ] {
            let err = validate_head_branch(bad_branch, "acme", &y).unwrap_err();
            assert!(
                matches!(
                    err.reason_code,
                    "head-branch-not-allowed" | "invalid-head-branch"
                ),
                "{bad_branch}: {:?}",
                err.reason_code
            );
        }
    }

    #[test]
    fn base_branch_rejects_owner_prefixes_and_invalid_refs() {
        for ok in ["main", "develop", "release/0.2", "v1.0-hotfix"] {
            assert_eq!(validate_base_branch(ok).unwrap(), ok);
        }
        for bad in [
            "",
            "acme:main",
            "other:main",
            ":main",
            "refs/heads/main",
            "../main",
            "main..dev",
            "main.lock",
            ".main",
            "main/",
            "/main",
            "main branch",
            "main@{0}",
            "@",
        ] {
            let err = validate_base_branch(bad).unwrap_err();
            assert_eq!(err.reason_code, "invalid-base-branch", "{bad}");
        }
    }

    #[test]
    fn strict_json_body_rejects_unknown_fields_duplicates_and_trailing_data() {
        let y = yard("yard-1");

        let ok = parse_and_validate_pr_body(
            br#"{"title":"Add feature","head":"acme:agent/yard-1/feat","body":"Details","base":"main","draft":true}"#,
            "acme",
            &y,
        )
        .unwrap();
        assert_eq!(ok.title, "Add feature");
        assert_eq!(ok.head, "agent/yard-1/feat");
        assert_eq!(ok.base.as_deref(), Some("main"));
        assert_eq!(ok.body.as_deref(), Some("Details"));
        assert_eq!(ok.draft, Some(true));

        // Unknown fields refused.
        for bad in [
            br#"{"title":"T","head":"agent/yard-1/f","maintainer_can_modify":true}"#.as_slice(),
            br#"{"title":"T","head":"agent/yard-1/f","issue":12}"#,
            br#"{"title":"T","head":"agent/yard-1/f","head_repo":"other/repo"}"#,
            br#"{"title":"T","head":"agent/yard-1/f","merge_method":"squash"}"#,
            br#"{"title":"T","head":"agent/yard-1/f","state":"closed"}"#,
        ] {
            let err = parse_and_validate_pr_body(bad, "acme", &y).unwrap_err();
            assert_eq!(err.reason_code, "unknown-field");
        }

        // Duplicate keys refused.
        let dup = parse_and_validate_pr_body(
            br#"{"title":"T","head":"agent/yard-1/ok","head":"main"}"#,
            "acme",
            &y,
        )
        .unwrap_err();
        assert_eq!(dup.reason_code, "duplicate-json-key");

        // Trailing data refused.
        let trailing = parse_and_validate_pr_body(
            br#"{"title":"T","head":"agent/yard-1/ok"} {"extra":1}"#,
            "acme",
            &y,
        )
        .unwrap_err();
        assert_eq!(trailing.reason_code, "invalid-json");

        // Non-object JSON and null field values refused.
        for bad in [
            br#"[]"#.as_slice(),
            br#"{"title":"T","head":"agent/yard-1/ok","base":null}"#,
            br#"{"title":"T","head":"agent/yard-1/ok","draft":"true"}"#,
            br#"{"title":"","head":"agent/yard-1/ok"}"#,
            br#"{"title":"line1\nline2","head":"agent/yard-1/ok"}"#,
        ] {
            assert!(parse_and_validate_pr_body(bad, "acme", &y).is_err());
        }
    }

    #[test]
    fn http_head_validation_only_allows_post_root_json() {
        let ok = parse_and_validate_http_head(
            b"POST / HTTP/1.1\r\nHost: pulls.sandyard.internal\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 42",
        )
        .unwrap();
        assert_eq!(ok.content_length, 42);
        assert!(!ok.expect_continue);

        // Wrong methods refused with 405.
        for method in ["GET", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] {
            let req = format!(
                "{method} / HTTP/1.1\r\nHost: pulls.sandyard.internal\r\nContent-Type: application/json\r\nContent-Length: 2"
            );
            let err = parse_and_validate_http_head(req.as_bytes()).unwrap_err();
            assert_eq!(err.reason_code, "method-not-allowed", "{method}");
            assert_eq!(err.status, "405 Method Not Allowed");
        }

        // Wrong paths refused with 403.
        for path in [
            "/pulls",
            "/repos/acme/widget/pulls",
            "/repos/acme/widget/pulls/1/merge",
            "/repos/acme/widget/branches/main/protection",
            "/graphql",
            "/?foo=bar",
            "//",
        ] {
            let req = format!(
                "POST {path} HTTP/1.1\r\nHost: pulls.sandyard.internal\r\nContent-Type: application/json\r\nContent-Length: 2"
            );
            let err = parse_and_validate_http_head(req.as_bytes()).unwrap_err();
            assert_eq!(err.reason_code, "path-not-allowed", "{path}");
            assert_eq!(err.status, "403 Forbidden");
        }

        // Wrong host refused.
        let bad_host = parse_and_validate_http_head(
            b"POST / HTTP/1.1\r\nHost: api.github.com\r\nContent-Type: application/json\r\nContent-Length: 2",
        )
        .unwrap_err();
        assert_eq!(bad_host.reason_code, "host-not-allowed");

        // Transfer-Encoding refused.
        let te = parse_and_validate_http_head(
            b"POST / HTTP/1.1\r\nHost: pulls.sandyard.internal\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nContent-Length: 2",
        )
        .unwrap_err();
        assert_eq!(te.reason_code, "transfer-encoding-refused");

        // Oversized Content-Length refused.
        let big = format!(
            "POST / HTTP/1.1\r\nHost: pulls.sandyard.internal\r\nContent-Type: application/json\r\nContent-Length: {}",
            MAX_REQUEST_BODY_BYTES + 1
        );
        let big_err = parse_and_validate_http_head(big.as_bytes()).unwrap_err();
        assert_eq!(big_err.reason_code, "body-too-large");
        assert_eq!(big_err.status, "413 Payload Too Large");
    }

    /// A private address from the lookup must fail the production address check before any
    /// request is sent, and that failure must be classified `BeforeSend`, never `AfterSend`.
    #[test]
    fn failed_lookup_before_the_request_is_before_send() {
        let endpoint = GitHubEndpoint::for_test_with_lookup(
            "api.github.test",
            443,
            rustls::RootCertStore::empty(),
            vec!["10.0.0.1".parse().unwrap()],
        )
        .unwrap();
        let result = https_json_request_classified(
            &endpoint,
            "GET",
            "/repos/o/r",
            &SecretBytes::new(b"t0ken".to_vec()),
            None,
            None,
        );
        let Err(HttpRequestError::BeforeSend(refusal)) = &result else {
            panic!("a failed address lookup must be classified BeforeSend, never AfterSend");
        };
        assert_eq!(
            refusal.kind,
            RefusalKind::AddressRefused,
            "the refusal must come from the address check, not an earlier one"
        );
    }
}
