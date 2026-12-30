//! The Git route: fetching one repository, and pushing only the branches of the yard (F73, F74,
//! F78, F79).
//!
//! The yard reaches the route as `http://git.sandyard.internal/OWNER/REPO`, because its
//! `.gitconfig` sends `https://github.com/OWNER/REPO` there. The route process reads each plain
//! request itself and answers only these:
//!
//! - `GET …/info/refs?service=git-upload-pack` and `POST …/git-upload-pack`: fetching. They go to
//!   GitHub as they are.
//! - `GET …/info/refs?service=git-receive-pack`: the list of the repository's references, whose
//!   capabilities are cut down to [`ADVERTISED`].
//! - `POST …/git-receive-pack`: a push. Its command list is read whole and judged line by line
//!   before one byte goes to GitHub ([`judge_commands`]). The yard may create and update, also by
//!   force, only `refs/heads/agent/YARD/…` of its own yard. A deletion is refused, and so is every
//!   other reference, a push certificate, push options and anything the parser does not know.
//!
//! Every other path of the route, and every other repository, gets `403`. Git LFS gets `403` with
//! an answer that names Git LFS.
//!
//! The push token is minted through [`crate::push::github`] when the route has none, or when the
//! one it has is near its end ([`MintedToken::needs_renewal`]). The old one is revoked when no
//! request uses it any more. The token is added to the request to GitHub, outside of the yard, and
//! never goes back to the yard: the route copies no header of GitHub's answer but its type, and
//! never follows a redirect.
//!
//! Each push is logged, allowed or refused, with its reference and both commits (F79). A forced
//! update is found after the push by asking GitHub whether the old commit lies in the history of
//! the new one ([`ask_fast_forward`]). Nothing of a pack is ever logged.

use std::fmt::Write as _;
use std::io::{self, BufRead, BufReader, IoSlice, Read, Write};
use std::net::TcpStream;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use crate::push::github::{
    ActivePushError, GitHubEndpoint, HttpRequestError, MintedToken, NoToken, Permission,
    TokenMintRequest, api_endpoint, best_effort_revoke_token, git_endpoint, mint_for_route,
};
use crate::types::{
    ConnectionDecision, LogEvent, Refusal, RefusalKind, SandyardPaths, SandyardResult, Timestamp,
    YardId,
};

/// The longest request head that the route reads.
const MAX_HEAD: usize = 64 * 1024;
/// How long the yard may be silent while it sends a request.
const YARD_IDLE: Duration = Duration::from_secs(120);
/// How long GitHub may be silent, for example while it checks a large pack.
const GITHUB_IDLE: Duration = Duration::from_secs(300);
/// How often a request that waits or streams looks whether the yard may still push.
const LOOK: Duration = Duration::from_millis(250);
/// How long the yard may be silent in the rest of a push that was stopped on its way.
const REST_IDLE: Duration = Duration::from_secs(2);
/// The most that the route keeps of an answer it must read whole: the list of references, and the
/// report of a push.
const MAX_BUFFERED_ANSWER: usize = 64 * 1024 * 1024;
/// The most lines before the pack of a push: commands and `shallow` lines.
const MAX_PUSH_LINES: usize = 4096;
/// The longest reference name.
const MAX_REF: usize = 255;
/// What the route reads of a refused push before it answers, so that Git sees the answer.
const MAX_DRAIN: u64 = 64 * 1024 * 1024;
/// The least time between two lines in the log about tokens that GitHub did not revoke.
const NOT_REVOKED_REST: Duration = Duration::from_secs(60);
/// The longest line of a pkt-line stream.
const MAX_PKT: usize = 65520;

const ZERO_ID: &str = "0000000000000000000000000000000000000000";

/// Capabilities that the yard may ask for in a push. Each is understood:
///
/// - `report-status`, `report-status-v2`: GitHub reports the result of each command.
/// - `side-band-64k`: that report and GitHub's messages come in a multiplexed stream.
/// - `quiet`: no progress messages.
/// - `atomic`: all commands or none. Every command is checked before anything is sent.
/// - `ofs-delta`: a form of the pack. The pack is never read by the route.
/// - `object-format=sha1`: the only object format whose ids [`judge_commands`] reads.
/// - `agent=…`: the name of the Git program.
///
/// Refused: `push-cert=…` (a signed push carries its commands inside a certificate), `push-options`
/// (free text that a server can act on), `session-id=…` and every capability not named here.
const REQUESTED: [&str; 7] = [
    "report-status",
    "report-status-v2",
    "side-band-64k",
    "quiet",
    "atomic",
    "ofs-delta",
    "object-format=sha1",
];

/// Capabilities that the route passes on to the yard in the list of references: the ones of
/// [`REQUESTED`], and `no-thin`, which only restricts the yard. `delete-refs`, `push-options`,
/// `push-cert` and everything else are taken out, so that Git in the yard does not try them.
const ADVERTISED: [&str; 8] = [
    "report-status",
    "report-status-v2",
    "side-band-64k",
    "quiet",
    "atomic",
    "ofs-delta",
    "object-format=sha1",
    "no-thin",
];

/// What the route knows of the one repository of a yard with pushing.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct GitRoute {
    /// The number of the permission that the start took over. Without it nothing is allowed.
    #[serde(default)]
    pub generation: Option<u64>,
    /// `OWNER/REPO`, as stored by `sandyard push on`.
    pub repository: String,
    pub yard: YardId,
    pub project_id: String,
    /// The grant that the start check found.
    pub grant_id: String,
    pub paths: SandyardPaths,
    /// GitHub App ID active when this route was planned, when known.
    pub app_id: Option<u64>,
}

impl GitRoute {
    /// The beginning of every reference that the yard may push.
    pub fn own_prefix(&self) -> String {
        format!("refs/heads/agent/{}/", self.yard)
    }

    fn permission(&self) -> Permission<'_> {
        Permission {
            paths: &self.paths,
            project_id: &self.project_id,
            grant_id: &self.grant_id,
            yard: &self.yard,
            repository: &self.repository,
            app_id: self.app_id,
            generation: self.generation,
        }
    }
}

/// The Git route of one run: its repository, and the push token while it is good.
pub struct GitState {
    pub route: GitRoute,
    token: Mutex<Option<Arc<MintedToken>>>,
    /// Tokens that no new request gets any more. Each is revoked when no request uses it.
    given_up: Mutex<Vec<Arc<MintedToken>>>,
    not_revoked: Mutex<NotRevoked>,
}

/// The failed revocations that the log does not have yet.
#[derive(Default)]
struct NotRevoked {
    count: u64,
    logged: Option<Instant>,
    /// A connection waits for the end of the rest, to write the line of those that came in it.
    waiting: bool,
}

impl NotRevoked {
    /// What the log says at `now`, if anything: at most one line in [`NOT_REVOKED_REST`], so that
    /// many connections cannot fill the log. It never names a token.
    fn message(&mut self, now: Instant) -> Option<String> {
        let rests = |last| now.saturating_duration_since(last) < NOT_REVOKED_REST;
        if self.count == 0 || self.logged.is_some_and(rests) {
            return None;
        }
        self.logged = Some(now);
        Some(match std::mem::take(&mut self.count) {
            1 => "GitHub did not revoke a push token of this run when Sandyard asked for it. The \
                  token never was in the yard, and ends by itself within the hour."
                .to_owned(),
            n => format!(
                "GitHub did not revoke {n} push tokens of this run when Sandyard asked for it. \
                 They never were in the yard, and each ends by itself within the hour."
            ),
        })
    }

    /// How long the caller waits to write the line of failures that [`Self::message`] held back
    /// at `now`, when nobody waits for them yet. Without it they would wait for the next Git
    /// request, which may never come.
    fn wait_for_rest(&mut self, now: Instant) -> Option<Duration> {
        let logged = self.logged?;
        if self.count == 0 || self.waiting {
            return None;
        }
        self.waiting = true;
        Some((logged + NOT_REVOKED_REST).saturating_duration_since(now))
    }

    /// The end of the wait of [`Self::wait_for_rest`] at `now`: the line to write, if any, and how
    /// long to wait again. Another connection can have written the line just before, and a
    /// failure after that found this connection still waiting.
    fn rest_ended(&mut self, now: Instant) -> (Option<String>, Option<Duration>) {
        self.waiting = false;
        let message = self.message(now);
        (message, self.wait_for_rest(now))
    }
}

/// Why preparing a request to GitHub failed before sending it.
enum OpenError {
    /// Pushing is off, unreadable, or no longer matches this route (`403 Forbidden`).
    Refused(ActivePushError),
    /// Could not mint a token or reach GitHub (`502 Bad Gateway`).
    Gateway(&'static str),
    /// No token was made, and this is why (`502 Bad Gateway`).
    NoToken(NoToken),
}

impl GitState {
    pub fn new(route: GitRoute) -> Self {
        Self {
            route,
            token: Mutex::new(None),
            given_up: Mutex::default(),
            not_revoked: Mutex::default(),
        }
    }

    /// The end of a request whose permission is gone. Every token of the run is dropped and
    /// revoked, but not when the store is merely busy.
    fn refused(&self, err: ActivePushError) -> OpenError {
        if err != ActivePushError::Busy {
            self.revoke_all_tokens();
        }
        OpenError::Refused(err)
    }

    /// Checks the stored pushing state without decrypting the App key.
    fn check_active(&self) -> Result<u64, OpenError> {
        let target = self.route.permission().check();
        target
            .map(|target| target.repository_id)
            .map_err(|err| self.refused(err))
    }

    /// Verifies that pushing is still on for this yard, repository, and App, then returns a valid
    /// push token (reusing the cached one if still valid for the same repository, or minting a new
    /// one). On any verification failure, drops and revokes any cached token before returning.
    ///
    /// The request holds the token until its connection to GitHub is closed. So a token that is
    /// renewed meanwhile is not revoked under a push that still uses it.
    fn token(&self) -> Result<Arc<MintedToken>, OpenError> {
        let repository_id = self.check_active()?;
        {
            let mut held = self.token.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref existing) = *held {
                if existing.repository_id() == repository_id && !existing.needs_renewal() {
                    return Ok(Arc::clone(existing));
                }
                self.give_up(held.take());
            }
        }
        let permission = self.route.permission();
        let active = permission.credentials().map_err(|e| self.refused(e))?;
        let endpoint = api_endpoint(&self.route.paths).map_err(|_| OpenError::Gateway(NO_TOKEN))?;
        let req =
            TokenMintRequest::for_push(active.target.installation_id, active.target.repository_id);
        let minted = mint_for_route(
            &endpoint,
            active.app.app_id,
            active.key_pem.as_bytes(),
            &req,
            permission,
        );
        drop(active);
        let minted = minted.map_err(|e| match e {
            HttpRequestError::Refused(err) => self.refused(err),
            HttpRequestError::NoToken(why, _) => OpenError::NoToken(why),
            _ => OpenError::Gateway(NO_TOKEN),
        })?;
        // If a concurrent connection already cached a valid token for this repository, reuse it
        // and give up our unused one, so that no extra token stays alive.
        let minted = Arc::new(minted);
        let mut held = self.token.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref existing) = *held
            && existing.repository_id() == minted.repository_id()
            && !existing.needs_renewal()
        {
            self.give_up(Some(minted));
            return Ok(Arc::clone(existing));
        }
        self.give_up(held.replace(Arc::clone(&minted)));
        Ok(minted)
    }

    /// Asks GitHub to revoke `token` (best effort, never while a lock is held).
    fn revoke(&self, token: &MintedToken) {
        let endpoint = api_endpoint(&self.route.paths);
        if !endpoint.is_ok_and(|e| best_effort_revoke_token(&e, token.token_secret())) {
            self.not_revoked().count += 1;
        }
    }

    /// Drops the cached token and every one that was given up, and revokes them at once, also
    /// under a request that still uses one: its permission is gone too.
    fn revoke_all_tokens(&self) {
        let cached = self.token.lock().unwrap_or_else(|e| e.into_inner()).take();
        let given_up = std::mem::take(&mut *self.given_up());
        for old in cached.into_iter().chain(given_up) {
            self.revoke(&old);
        }
    }

    fn given_up(&self) -> MutexGuard<'_, Vec<Arc<MintedToken>>> {
        self.given_up.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn not_revoked(&self) -> MutexGuard<'_, NotRevoked> {
        self.not_revoked.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Keeps a token until [`Self::revoke_given_up`]. For one out of the cache the caller still
    /// holds the lock of the cache, so [`Self::revoke_all_tokens`] finds it in one of the two.
    fn give_up(&self, old: Option<Arc<MintedToken>>) {
        self.given_up().extend(old);
    }

    /// Revokes the given up tokens that no request uses any more. Each connection asks for this
    /// at its end, so the last one that used a token revokes it.
    fn revoke_given_up(&self) {
        let unused: Vec<_> = self
            .given_up()
            .extract_if(.., |old| Arc::strong_count(old) == 1)
            .collect();
        for old in unused {
            self.revoke(&old);
        }
    }

    /// After a `401`: gives up the token of that request, if it is still the cached one. Another
    /// connection may have put a new one in its place, which GitHub has not refused.
    fn forget_token(&self, answer: &Answer<'_>) {
        let refused = answer.body.inner.get_ref().sock.token.as_ref();
        let mut held = self.token.lock().unwrap_or_else(|e| e.into_inner());
        if let (Some(cached), Some(refused)) = (&*held, refused)
            && Arc::ptr_eq(cached, refused)
        {
            self.give_up(held.take());
        }
    }
}

/// Writes one event into the log of the run, and says whether it is there.
pub type Log<'a> = &'a dyn Fn(&LogEvent) -> bool;

// ---------------------------------------------------------------------------
// One connection
// ---------------------------------------------------------------------------

/// Serves one connection that the filter has handed over. It answers every request itself, also a
/// refusal, and logs every push. An error means only that the connection broke.
pub fn serve(connection: UnixStream, state: &GitState, log: Log) -> SandyardResult<()> {
    let failed = |e: io::Error| internal(format!("The Git route lost its connection: {e}."));
    connection
        .set_read_timeout(Some(YARD_IDLE))
        .map_err(failed)?;
    connection
        .set_write_timeout(Some(YARD_IDLE))
        .map_err(failed)?;
    let mut answer = connection.try_clone().map_err(failed)?;
    let connection = Watched::new(connection, state, YARD_IDLE, false);
    let mut yard = BufReader::with_capacity(64 * 1024, connection);
    let head = match read_request_head(&mut yard) {
        Ok(head) => head,
        Err(Bad(code)) => {
            let status = if code == NOT_GIT {
                Status::Forbidden
            } else {
                Status::BadRequest
            };
            refuse(state, log, &mut answer, status, code, None);
            return Ok(());
        }
    };
    let request = match classify(&head, &state.route) {
        Ok(request) => request,
        Err((status, code)) => {
            let lfs = (code == GIT_LFS).then_some(());
            refuse(state, log, &mut answer, status, code, lfs);
            return Ok(());
        }
    };
    match request {
        Request::Refs(service) => fetch_refs(state, log, &head, service, &mut answer),
        Request::UploadPack => upload_pack(state, log, &head, &mut yard, &mut answer),
        Request::ReceivePack => receive_pack(state, log, &head, &mut yard, &mut answer),
    }
    let _ = answer.shutdown(std::net::Shutdown::Write);
    // Only now: the yard has its answer, so it does not wait for a slow revocation.
    state.revoke_given_up();
    let message = state.not_revoked().message(Instant::now());
    if let Some(message) = message {
        let time = Timestamp::now();
        log(&LogEvent::Problem { time, message });
    }
    Ok(())
}

/// After [`serve`] has ended and its connection has given back its place: when failed
/// revocations wait for the end of a minute and no other connection waits for them, waits until
/// then and writes their line. Without it they would wait for the next Git request, which may
/// never come.
pub fn log_held_back(state: &GitState, log: Log) {
    let mut wait = state.not_revoked().wait_for_rest(Instant::now());
    while let Some(rest) = wait {
        thread::sleep(rest);
        let message;
        (message, wait) = state.not_revoked().rest_ended(Instant::now());
        if let Some(message) = message {
            let time = Timestamp::now();
            log(&LogEvent::Problem { time, message });
        }
    }
}

/// Why a request is refused: a short code for the log and the answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Bad(&'static str);

/// A path of the route that is not Git.
pub const NOT_GIT: &str = "not-git";
/// Git LFS, which the route does not serve.
pub const GIT_LFS: &str = "git-lfs";
/// A repository other than the one of the yard.
pub const OTHER_REPOSITORY: &str = "other-repository";
/// A reference outside `refs/heads/agent/YARD/`.
pub const OTHER_REF: &str = "other-ref";
/// A deletion.
pub const REF_DELETION: &str = "ref-deletion";
/// A signed push.
pub const PUSH_CERTIFICATE: &str = "push-certificate";
/// Push options.
pub const PUSH_OPTIONS: &str = "push-options";
/// A capability that the route does not allow.
pub const CAPABILITY: &str = "capability";
/// Something in the request that the parser does not understand.
pub const NOT_UNDERSTOOD: &str = "not-understood";
/// A command that is fine, in a push that is refused for another one.
pub const REFUSED_WITH_OTHERS: &str = "refused-with-other-ref";
/// GitHub could not be reached, or refused the token.
pub const GITHUB_FAILED: &str = "github-failed";
/// The token could not be minted.
pub const NO_TOKEN: &str = "no-token";
/// The route allowed an update, and GitHub answered that it did not take it.
pub const NOT_ON_GITHUB: &str = "not-taken-by-github";
/// The route allowed an update and sent it on, and nothing that GitHub answered says what became
/// of it: no answer, one that broke off or cannot be read, or a push that asked for no report.
pub const TAKEN_UNKNOWN: &str = "not-known-whether-taken";
/// The route could not find out whether an allowed update was a fast-forward. It is logged as
/// forced.
pub const FORCE_UNKNOWN: &str = "fast-forward-unknown";

/// A status that the route answers with on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    BadRequest,
    Forbidden,
    BadGateway,
}

impl Status {
    fn line(self) -> &'static str {
        match self {
            Self::BadRequest => "400 Bad Request",
            Self::Forbidden => "403 Forbidden",
            Self::BadGateway => "502 Bad Gateway",
        }
    }
}

/// Logs a refused request and answers it. A refusal that cannot be logged ends the connection
/// unanswered.
fn refuse(
    state: &GitState,
    log: Log,
    answer: &mut UnixStream,
    status: Status,
    code: &str,
    lfs: Option<()>,
) {
    let event = push_event(state, ConnectionDecision::Blocked, "", ZERO_ID, ZERO_ID);
    if !log(&with_reason(event, code)) {
        return;
    }
    send_refusal(answer, status, code, lfs.is_some(), &state.route);
}

fn send_refusal(answer: &mut UnixStream, status: Status, code: &str, lfs: bool, route: &GitRoute) {
    let (kind, body) = if lfs {
        let message = format!(
            "sandyard: refused: {code}: Git LFS is not available through Sandyard's Git route. \
             Push without Git LFS objects, or ask the owner to push them from outside the yard."
        );
        let json = serde_json::json!({ "message": message });
        ("application/vnd.git-lfs+json", format!("{json}\n"))
    } else {
        let text = explain(code, route);
        (
            "text/plain; charset=utf-8",
            format!("sandyard: refused: {code}: {text}\n"),
        )
    };
    send_answer(answer, status, kind, &body);
}

/// GitHub made no token. The log gets the reason in Sandyard's own words with the status number,
/// after the line of the refused request, and the yard gets the same words. Nothing of GitHub's
/// answer is in them. A refusal that cannot be logged ends the connection unanswered.
fn no_token(log: Log, answer: &mut UnixStream, why: NoToken) {
    let time = Timestamp::now();
    let message = format!("GitHub made no push token. {}", why.words());
    if !log(&LogEvent::Problem { time, message }) {
        return;
    }
    let body = format!("sandyard: refused: {}: {}\n", why.code(), why.words());
    send_answer(
        answer,
        Status::BadGateway,
        "text/plain; charset=utf-8",
        &body,
    );
}

fn send_answer(answer: &mut UnixStream, status: Status, kind: &str, body: &str) {
    let _ = write!(
        answer,
        "HTTP/1.1 {}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\
         Cache-Control: no-cache\r\nConnection: close\r\n\r\n{body}",
        status.line(),
        body.len()
    );
    let _ = answer.flush();
    let _ = answer.shutdown(std::net::Shutdown::Write);
}

/// The report a refused push gets instead of a bare `403`, when it asked for one and every
/// reference is safe to name: Git's own form, so that Git prints the reason for each command.
/// With `side-band-64k` the whole report rides in band 1, cut into lines of at most [`MAX_PKT`]
/// bytes altogether. `reasons` holds, in order, the reason logged for each judged command.
fn refusal_report(
    judged: &[Judged],
    reasons: &[&'static str],
    route: &GitRoute,
    sideband: bool,
) -> Vec<u8> {
    let mut plain = Vec::new();
    plain.extend(pkt("unpack ok\n"));
    for (j, reason) in judged.iter().zip(reasons) {
        plain.extend(pkt(&format!(
            "ng {} sandyard: {}\n",
            j.command.reference,
            explain(reason, route)
        )));
    }
    plain.extend_from_slice(b"0000");
    if !sideband {
        return plain;
    }
    let mut out = Vec::with_capacity(plain.len() + 16);
    for piece in plain.chunks(MAX_PKT - 5) {
        out.extend(format!("{:04x}", piece.len() + 1 + 4).into_bytes());
        out.push(1);
        out.extend_from_slice(piece);
    }
    out.extend_from_slice(b"0000");
    out
}

fn send_refusal_report(answer: &mut UnixStream, body: Vec<u8>) {
    let _ = write!(
        answer,
        "HTTP/1.1 200 OK\r\nContent-Type: application/x-git-receive-pack-result\r\n\
         Content-Length: {}\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = answer.write_all(&body);
    let _ = answer.flush();
    let _ = answer.shutdown(std::net::Shutdown::Write);
}

fn explain(code: &str, route: &GitRoute) -> String {
    let own = format!("{}…", route.own_prefix());
    match code {
        NOT_GIT => "this route serves only Git's own requests for fetching and pushing".to_owned(),
        OTHER_REPOSITORY => format!("this route serves only {}", route.repository),
        OTHER_REF | REFUSED_WITH_OTHERS => format!("a yard may push only {own}"),
        REF_DELETION => "a yard never deletes a branch".to_owned(),
        PUSH_CERTIFICATE => "signed pushes are not passed on".to_owned(),
        PUSH_OPTIONS => "push options are not passed on".to_owned(),
        CAPABILITY => "the push asks for a capability that this route does not allow".to_owned(),
        NO_TOKEN | GITHUB_FAILED => "GitHub could not be reached with the push token".to_owned(),
        "pushing-config-invalid" => {
            "could not verify pushing configuration for this yard".to_owned()
        }
        "pushing-disabled" => {
            "pushing is switched off for this yard, or it was switched off after this yard started; \
             if it is on again, start the yard again"
                .to_owned()
        }
        "repository-mismatch" => {
            "this yard's pushing configuration no longer matches this route's repository; start the yard again"
                .to_owned()
        }
        "app-credentials-missing" => {
            "GitHub App credentials could not be loaded outside the yard".to_owned()
        }
        "app-id-mismatch" => {
            "this yard's pushing configuration no longer matches this route's GitHub App; start the yard again"
                .to_owned()
        }
        "yard-busy" => {
            "the push settings were busy, or the key of the GitHub App could not be read at \
             this moment; try again"
                .to_owned()
        }
        _ => "the request is not one this route understands".to_owned(),
    }
}

fn push_event(
    state: &GitState,
    decision: ConnectionDecision,
    reference: &str,
    old: &str,
    new: &str,
) -> LogEvent {
    LogEvent::Push {
        time: Timestamp::now(),
        decision,
        repository: state.route.repository.clone(),
        reference: reference.to_owned(),
        old_commit: old.to_owned(),
        new_commit: new.to_owned(),
        forced: false,
        reason: None,
    }
}

fn with_reason(mut event: LogEvent, code: &str) -> LogEvent {
    if let LogEvent::Push { reason, .. } = &mut event {
        *reason = Some(code.to_owned());
    }
    event
}

// ---------------------------------------------------------------------------
// The request of the yard
// ---------------------------------------------------------------------------

/// The head of one plain request from the yard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub method: String,
    /// The path, without the query.
    pub path: String,
    pub query: Option<String>,
    /// Header names in lower case, values trimmed.
    pub headers: Vec<(String, String)>,
}

impl Head {
    pub fn header(&self, name: &str) -> Option<&str> {
        let mut found = self.headers.iter().filter(|(n, _)| n == name);
        found.next().map(|(_, v)| v.as_str())
    }

    fn framing(&self) -> Result<Framing, Bad> {
        let length = self.header("content-length");
        let chunked = self.header("transfer-encoding");
        match (length, chunked) {
            (None, None) => Ok(Framing::Length(0)),
            (Some(n), None) => {
                if n.is_empty() || n.len() > 15 || !n.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Bad(NOT_UNDERSTOOD));
                }
                n.parse()
                    .map(Framing::Length)
                    .map_err(|_| Bad(NOT_UNDERSTOOD))
            }
            (None, Some(te)) if te.eq_ignore_ascii_case("chunked") => Ok(Framing::Chunked),
            _ => Err(Bad(NOT_UNDERSTOOD)),
        }
    }
}

/// Reads and checks the head of a request: one request line, header lines, an empty line.
fn read_request_head(yard: &mut impl BufRead) -> Result<Head, Bad> {
    let mut lines = Vec::new();
    let mut total = 0;
    loop {
        let mut line = Vec::new();
        let read = (&mut *yard)
            .take((MAX_HEAD - total + 1) as u64)
            .read_until(b'\n', &mut line)
            .map_err(|_| Bad(NOT_UNDERSTOOD))?;
        total += read;
        if read == 0 || total > MAX_HEAD || !line.ends_with(b"\r\n") {
            return Err(Bad(NOT_UNDERSTOOD));
        }
        line.truncate(line.len() - 2);
        if line.is_empty() {
            break;
        }
        lines.push(line);
    }
    parse_head(&lines)
}

/// Parses the lines of a request head, without its empty last line.
pub fn parse_head_text(text: &str) -> Option<Head> {
    let lines: Vec<Vec<u8>> = text.split("\r\n").map(|l| l.as_bytes().to_vec()).collect();
    parse_head(&lines).ok()
}

fn parse_head(lines: &[Vec<u8>]) -> Result<Head, Bad> {
    let bad = Bad(NOT_UNDERSTOOD);
    let (first, rest) = lines.split_first().ok_or(bad)?;
    let first = std::str::from_utf8(first).map_err(|_| bad)?;
    let mut words = first.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return Err(bad);
    };
    if !matches!(method, "GET" | "POST") {
        // Any other method is no request of Git.
        return Err(Bad(NOT_GIT));
    }
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err(bad);
    }
    // nono passes on either the form for a proxy, with the route's name, or the path alone.
    let target = match target.get(..7) {
        Some(scheme) if scheme.eq_ignore_ascii_case("http://") => {
            let rest = &target[7..];
            let at = rest.find('/').ok_or(bad)?;
            if !is_this_route(&rest[..at]) {
                return Err(bad);
            }
            &rest[at..]
        }
        _ => target,
    };
    if !target.starts_with('/') || !target.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(bad);
    }
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, Some(query.to_owned())),
        None => (target, None),
    };
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in rest {
        let line = std::str::from_utf8(line).map_err(|_| bad)?;
        let (name, value) = line.split_once(':').ok_or(bad)?;
        let name_ok = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
        let value = value.trim_matches([' ', '\t']);
        if !name_ok || value.bytes().any(|b| b < 0x20 && b != b'\t' || b == 0x7f) {
            return Err(bad);
        }
        let name = name.to_ascii_lowercase();
        // A second one of these could mean two different requests to two readers.
        let single = [
            "content-length",
            "transfer-encoding",
            "host",
            "content-type",
        ];
        if single.contains(&name.as_str()) && headers.iter().any(|(n, _)| *n == name) {
            return Err(bad);
        }
        headers.push((name, value.to_owned()));
    }
    let head = Head {
        method: method.to_owned(),
        path: path.to_owned(),
        query,
        headers,
    };
    if let Some(host) = head.header("host")
        && !is_this_route(host)
    {
        return Err(bad);
    }
    head.framing()?;
    if let Some(expect) = head.header("expect")
        && !expect.eq_ignore_ascii_case("100-continue")
    {
        return Err(bad);
    }
    Ok(head)
}

fn is_this_route(host: &str) -> bool {
    let host = host.strip_suffix(":80").unwrap_or(host);
    host.eq_ignore_ascii_case(crate::routes::GIT_ROUTE)
}

/// The names of Git's two services over HTTP. They only name requests: the route starts no Git.
const UPLOAD_PACK: &str = "git-upload-pack";
const RECEIVE_PACK: &str = "git-receive-pack";

/// The two services of Git over HTTP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    UploadPack,
    ReceivePack,
}

impl Service {
    fn name(self) -> &'static str {
        match self {
            Self::UploadPack => UPLOAD_PACK,
            Self::ReceivePack => RECEIVE_PACK,
        }
    }

    /// The path of the service's requests, below the repository.
    fn path(self) -> String {
        format!("/{}", self.name())
    }
}

/// The requests that the route serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    Refs(Service),
    UploadPack,
    ReceivePack,
}

/// Which of Git's requests `head` is, or why it is refused. Only the paths of Git's smart HTTP
/// protocol for the one repository are served.
pub fn classify(head: &Head, route: &GitRoute) -> Result<Request, (Status, &'static str)> {
    let forbidden = |code| Err((Status::Forbidden, code));
    let Some(rest) = strip_repository(&head.path, &route.repository) else {
        // `/OWNER/REPO.git/info/lfs/…` of another repository is still Git LFS.
        if head.path.contains("/info/lfs") {
            return forbidden(GIT_LFS);
        }
        let parts = head.path.split('/').filter(|p| !p.is_empty()).count();
        return forbidden(if parts >= 2 {
            OTHER_REPOSITORY
        } else {
            NOT_GIT
        });
    };
    if rest == "/info/lfs" || rest.starts_with("/info/lfs/") {
        return forbidden(GIT_LFS);
    }
    let query = head.query.as_deref();
    let method = head.method.as_str();
    match (method, rest, query) {
        ("GET", "/info/refs", Some("service=git-upload-pack")) => {
            Ok(Request::Refs(Service::UploadPack))
        }
        ("GET", "/info/refs", Some("service=git-receive-pack")) => {
            Ok(Request::Refs(Service::ReceivePack))
        }
        ("POST", _, None) if rest.strip_prefix('/') == Some(UPLOAD_PACK) => Ok(Request::UploadPack),
        ("POST", _, None) if rest.strip_prefix('/') == Some(RECEIVE_PACK) => {
            Ok(Request::ReceivePack)
        }
        _ => forbidden(NOT_GIT),
    }
}

/// `/OWNER/REPO/rest` or `/OWNER/REPO.git/rest` of the route's repository, without the repository.
/// GitHub does not tell capital letters apart in these names.
fn strip_repository<'a>(path: &'a str, repository: &str) -> Option<&'a str> {
    let rest = path.strip_prefix('/')?;
    let n = repository.len();
    let named = rest.get(..n)?;
    if !named.eq_ignore_ascii_case(repository) {
        return None;
    }
    let rest = &rest[n..];
    let rest = rest.strip_prefix(".git").unwrap_or(rest);
    rest.starts_with('/').then_some(rest)
}

// ---------------------------------------------------------------------------
// The commands of a push
// ---------------------------------------------------------------------------

/// One command of a push.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub old: String,
    pub new: String,
    pub reference: String,
}

/// What the parser made of the lines before the pack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commands {
    pub commands: Vec<Command>,
    /// The capabilities of the first command.
    pub capabilities: Vec<String>,
    /// `shallow` lines: allowed, they come from a push out of a shallow clone.
    pub shallow: usize,
    /// The exact bytes of the lines, up to and with the flush, as they go to GitHub.
    pub raw: Vec<u8>,
}

/// The judgement of one command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    pub command: Command,
    /// `None` when this command alone is fine.
    pub refused: Option<&'static str>,
}

/// Reads the lines of a push up to their flush, strictly. A push certificate, a line that is not
/// a command or a `shallow` line, a malformed id or length, and too many lines are refused
/// before anything else is looked at.
pub fn read_commands(body: &mut impl Read) -> Result<Commands, &'static str> {
    let mut parsed = Commands {
        commands: Vec::new(),
        capabilities: Vec::new(),
        shallow: 0,
        raw: Vec::new(),
    };
    loop {
        if parsed.commands.len() + parsed.shallow >= MAX_PUSH_LINES {
            return Err(NOT_UNDERSTOOD);
        }
        let (raw, line) = read_pkt(body)?;
        parsed.raw.extend_from_slice(&raw);
        let Some(line) = line else {
            return Ok(parsed);
        };
        let line = line.strip_suffix(b"\n").unwrap_or(&line);
        if line.starts_with(b"push-cert") {
            return Err(PUSH_CERTIFICATE);
        }
        if let Some(id) = line.strip_prefix(b"shallow ") {
            // `shallow` lines come before every command.
            if !parsed.commands.is_empty() || !is_object_id(id) {
                return Err(NOT_UNDERSTOOD);
            }
            parsed.shallow += 1;
            continue;
        }
        let (line, capabilities) = match line.iter().position(|&b| b == 0) {
            Some(at) if parsed.commands.is_empty() => (&line[..at], Some(&line[at + 1..])),
            Some(_) => return Err(NOT_UNDERSTOOD),
            None => (line, None),
        };
        if let Some(capabilities) = capabilities {
            if !capabilities
                .iter()
                .all(|&b| b == b' ' || b.is_ascii_graphic())
            {
                return Err(NOT_UNDERSTOOD);
            }
            let text = std::str::from_utf8(capabilities).map_err(|_| NOT_UNDERSTOOD)?;
            parsed.capabilities = text
                .split(' ')
                .filter(|c| !c.is_empty())
                .map(str::to_owned)
                .collect();
        }
        let mut words = line.split(|&b| b == b' ');
        let (Some(old), Some(new), Some(reference), None) =
            (words.next(), words.next(), words.next(), words.next())
        else {
            return Err(NOT_UNDERSTOOD);
        };
        if !is_object_id(old) || !is_object_id(new) || reference.len() > MAX_REF {
            return Err(NOT_UNDERSTOOD);
        }
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        parsed.commands.push(Command {
            old: text(old),
            new: text(new),
            reference: text(reference),
        });
    }
}

/// Checks the capabilities of a push. `Err` names the first one that is not allowed.
pub fn check_capabilities(capabilities: &[String]) -> Result<(), &'static str> {
    for capability in capabilities {
        if capability.starts_with("push-cert") {
            return Err(PUSH_CERTIFICATE);
        }
        if capability == "push-options" {
            return Err(PUSH_OPTIONS);
        }
        let agent = capability.strip_prefix("agent=").is_some_and(|name| {
            !name.is_empty() && name.len() <= 200 && name.bytes().all(|b| b.is_ascii_graphic())
        });
        if !agent && !REQUESTED.contains(&capability.as_str()) {
            return Err(CAPABILITY);
        }
    }
    Ok(())
}

/// Judges each command on its own: the yard may create, update and force-update only
/// `refs/heads/agent/YARD/…` of its own yard, and never delete.
pub fn judge_commands(commands: &[Command], route: &GitRoute) -> Vec<Judged> {
    let own = route.own_prefix();
    commands
        .iter()
        .map(|command| {
            let refused = if command.new == ZERO_ID {
                Some(REF_DELETION)
            } else if !command
                .reference
                .strip_prefix(&own)
                .is_some_and(|rest| !rest.is_empty())
                || !is_safe_ref(&command.reference)
            {
                Some(OTHER_REF)
            } else {
                None
            };
            Judged {
                command: command.clone(),
                refused,
            }
        })
        .collect()
}

/// A reference name that Git itself accepts, and that has only plain letters, digits and
/// `- . _ / +`. This is stricter than `git check-ref-format`.
pub fn is_safe_ref(name: &str) -> bool {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-._/+".contains(&b);
    !name.is_empty()
        && name.len() <= MAX_REF
        && name.bytes().all(plain)
        && !name.contains("..")
        && !name.ends_with('.')
        && name
            .split('/')
            .all(|part| !part.is_empty() && !part.starts_with('.') && !part.ends_with(".lock"))
}

fn is_object_id(id: &[u8]) -> bool {
    id.len() == 40
        && id
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

/// Reads one pkt-line: its raw bytes, and its data, or `None` for a flush. Every other special
/// line is refused: version 0 of the protocol, which a push uses, has none.
fn read_pkt(body: &mut impl Read) -> Result<(Vec<u8>, Option<Vec<u8>>), &'static str> {
    let mut size = [0u8; 4];
    body.read_exact(&mut size).map_err(|_| NOT_UNDERSTOOD)?;
    let text = std::str::from_utf8(&size).map_err(|_| NOT_UNDERSTOOD)?;
    if !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(NOT_UNDERSTOOD);
    }
    let length = usize::from_str_radix(text, 16).map_err(|_| NOT_UNDERSTOOD)?;
    if length == 0 {
        return Ok((size.to_vec(), None));
    }
    // 1 to 3 are special lines, and 4 is an empty line: none of them is part of a push.
    if length <= 4 || length > MAX_PKT + 4 {
        return Err(NOT_UNDERSTOOD);
    }
    let mut data = vec![0u8; length - 4];
    body.read_exact(&mut data).map_err(|_| NOT_UNDERSTOOD)?;
    let raw = [&size[..], &data].concat();
    Ok((raw, Some(data)))
}

fn pkt(text: &str) -> Vec<u8> {
    let mut line = format!("{:04x}", text.len() + 4).into_bytes();
    line.extend_from_slice(text.as_bytes());
    line
}

/// The list of references from `git-receive-pack`, with every capability that is not in
/// [`ADVERTISED`] taken out of its first line. `None` when it is not such a list.
pub fn filter_advertisement(body: &[u8]) -> Option<Vec<u8>> {
    let mut input = body;
    let mut out = Vec::with_capacity(body.len());
    // `# service=git-receive-pack`, then a flush.
    let (raw, line) = read_pkt(&mut input).ok()?;
    if line.as_deref() != Some(b"# service=git-receive-pack\n") {
        return None;
    }
    out.extend_from_slice(&raw);
    let (raw, line) = read_pkt(&mut input).ok()?;
    if line.is_some() {
        return None;
    }
    out.extend_from_slice(&raw);
    // The first reference, or `capabilities^{}` of an empty repository, carries the list.
    let (_, line) = read_pkt(&mut input).ok()?;
    let line = line?;
    let at = line.iter().position(|&b| b == 0)?;
    let (reference, capabilities) = (&line[..at], &line[at + 1..]);
    let capabilities = std::str::from_utf8(capabilities).ok()?;
    let capabilities = capabilities.strip_suffix('\n').unwrap_or(capabilities);
    let kept: Vec<&str> = capabilities
        .split(' ')
        .filter(|c| ADVERTISED.contains(c) || c.starts_with("agent="))
        .collect();
    let reference = std::str::from_utf8(reference).ok()?;
    out.extend(pkt(&format!("{reference}\0{}\n", kept.join(" "))));
    // The other references stay as they are; each must still be a well-formed line.
    loop {
        let (raw, line) = read_pkt(&mut input).ok()?;
        out.extend_from_slice(&raw);
        if line.is_none() {
            break;
        }
    }
    input.is_empty().then_some(out)
}

// ---------------------------------------------------------------------------
// Bodies
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    Length(u64),
    Chunked,
    /// Until the other side closes: only for an answer.
    Close,
}

/// Reads one body with its framing, and nothing after it.
struct Body<R> {
    inner: R,
    framing: Framing,
    /// What is left of the body, or of the current chunk.
    left: u64,
    done: bool,
}

impl<R: BufRead> Body<R> {
    fn new(inner: R, framing: Framing) -> Self {
        let (left, done) = match framing {
            Framing::Length(n) => (n, n == 0),
            _ => (0, false),
        };
        Self {
            inner,
            framing,
            left,
            done,
        }
    }

    fn chunk_line(&mut self) -> io::Result<Vec<u8>> {
        let mut line = Vec::new();
        (&mut self.inner).take(1024).read_until(b'\n', &mut line)?;
        if !line.ends_with(b"\r\n") {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad chunk"));
        }
        line.truncate(line.len() - 2);
        Ok(line)
    }
}

impl<R: BufRead> Read for Body<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.done || buffer.is_empty() {
            return Ok(0);
        }
        if self.framing == Framing::Close {
            let read = self.inner.read(buffer)?;
            self.done = read == 0;
            return Ok(read);
        }
        if self.left == 0 {
            // `Framing::Chunked`: the next chunk, without extensions.
            let line = self.chunk_line()?;
            let ok = !line.is_empty() && line.len() <= 15 && line.iter().all(u8::is_ascii_hexdigit);
            let size = std::str::from_utf8(&line)
                .ok()
                .filter(|_| ok)
                .and_then(|text| u64::from_str_radix(text, 16).ok())
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad chunk"))?;
            if size == 0 {
                // No trailers.
                if !self.chunk_line()?.is_empty() {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "trailer"));
                }
                self.done = true;
                return Ok(0);
            }
            self.left = size;
        }
        let want = buffer
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let read = self.inner.read(&mut buffer[..want])?;
        if read == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.left -= read as u64;
        if self.left == 0 {
            match self.framing {
                Framing::Length(_) => self.done = true,
                Framing::Chunked => {
                    if !self.chunk_line()?.is_empty() {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad chunk"));
                    }
                }
                Framing::Close => {}
            }
        }
        Ok(read)
    }
}

/// Writes a body to GitHub in chunks, each with its length and its end in one write.
struct Chunked<W: Write>(W);

impl<W: Write> Write for Chunked<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let length = format!("{:x}\r\n", data.len());
        self.0
            .write_all(&[length.as_bytes(), data, b"\r\n"].concat())?;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl<W: Write> Chunked<W> {
    fn finish(mut self) -> io::Result<W> {
        self.0.write_all(b"0\r\n\r\n")?;
        self.0.flush()?;
        Ok(self.0)
    }
}

fn copy(from: &mut impl Read, to: &mut impl Write) -> io::Result<u64> {
    let mut buffer = vec![0u8; 64 * 1024];
    let mut total = 0;
    loop {
        let read = match from.read(&mut buffer) {
            Ok(0) => return Ok(total),
            Ok(read) => read,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        to.write_all(&buffer[..read])?;
        total += read as u64;
    }
}

// ---------------------------------------------------------------------------
// The permission while a request runs
// ---------------------------------------------------------------------------

/// One side of a request: the socket of the yard, or the one to GitHub below TLS. While it waits
/// or reads, it looks at the permission every [`LOOK`]. Each write to GitHub hands its bytes to
/// the kernel only while the store still has the permission. Once the permission is gone, every
/// read and write fails, and `refused` says why.
struct Watched<'a, S> {
    socket: S,
    state: &'a GitState,
    /// How long the other side may be silent.
    idle: Duration,
    /// Whether a read looks at the permission.
    watching: bool,
    looked: Instant,
    refused: Option<ActivePushError>,
    /// The token of the request to GitHub on this connection, for as long as it is open.
    token: Option<Arc<MintedToken>>,
}

impl<'a, S> Watched<'a, S> {
    fn new(socket: S, state: &'a GitState, idle: Duration, watching: bool) -> Self {
        Self {
            socket,
            state,
            idle,
            watching,
            looked: Instant::now(),
            refused: None,
            token: None,
        }
    }

    fn lost<T>(&mut self, err: ActivePushError) -> io::Result<T> {
        self.refused = Some(err);
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

impl<S: Read + AsRawFd> Read for Watched<'_, S> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let until = Instant::now() + self.idle;
        loop {
            if let Some(err) = self.refused {
                return self.lost(err);
            }
            if self.watching && self.looked.elapsed() >= LOOK {
                if let Err(err) = self.state.route.permission().check() {
                    return self.lost(err);
                }
                self.looked = Instant::now();
            }
            if is_ready(&self.socket, libc::POLLIN)? {
                match self.socket.read(buffer) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    read => return read,
                }
            }
            if Instant::now() >= until {
                return Err(io::ErrorKind::TimedOut.into());
            }
        }
    }
}

/// Only for the socket to GitHub, which never blocks.
impl Write for Watched<'_, TcpStream> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.write_vectored(&[IoSlice::new(data)])
    }

    fn write_vectored(&mut self, data: &[IoSlice<'_>]) -> io::Result<usize> {
        let until = Instant::now() + self.idle;
        loop {
            if let Some(err) = self.refused {
                return self.lost(err);
            }
            let (permission, socket) = (self.state.route.permission(), &mut self.socket);
            match permission.while_held(|| socket.write_vectored(data)) {
                Err(err) => return self.lost(err),
                Ok(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => {}
                Ok(sent) => return sent,
            }
            if Instant::now() >= until {
                return Err(io::ErrorKind::TimedOut.into());
            }
            is_ready(&self.socket, libc::POLLOUT)?;
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Waits for `event` on `socket`, at most for [`LOOK`].
fn is_ready(socket: &impl AsRawFd, event: libc::c_short) -> io::Result<bool> {
    let mut wait = libc::pollfd {
        fd: socket.as_raw_fd(),
        events: event,
        revents: 0,
    };
    // SAFETY: the pointer leads to one live pollfd, the count says one, and `socket` keeps the
    // descriptor open during the call.
    let ready = unsafe { libc::poll(&mut wait, 1, LOOK.as_millis() as libc::c_int) };
    if ready < 0 {
        let e = io::Error::last_os_error();
        return match e.kind() {
            io::ErrorKind::Interrupted => Ok(false),
            _ => Err(e),
        };
    }
    Ok(ready > 0)
}

/// The yard's side of a connection, and the body of its request.
type Yard<'a> = BufReader<Watched<'a, UnixStream>>;
type YardBody<'b, 'a> = Body<&'b mut Yard<'a>>;

// ---------------------------------------------------------------------------
// GitHub
// ---------------------------------------------------------------------------

type Tls<'a> = rustls::StreamOwned<rustls::ClientConnection, Watched<'a, TcpStream>>;

/// Ends a connection whose permission is gone. The kernel drops what it has not sent yet.
fn cut_off(tls: Tls<'_>) {
    let now = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: the socket is open, and the pointer leads to one live `linger` of the given size.
    unsafe {
        libc::setsockopt(
            tls.sock.socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&raw const now).cast(),
            size_of::<libc::linger>() as libc::socklen_t,
        )
    };
}

/// The answer of GitHub, with its body still to be read.
struct Answer<'a> {
    status: u16,
    content_type: Option<String>,
    body: Body<BufReader<Tls<'a>>>,
}

/// Sends the head of one request to GitHub, with the push token, and returns the connection for
/// the body. The yard's own headers are never passed on, only the ones named here.
fn open_request<'a>(
    state: &'a GitState,
    method: &str,
    suffix: &str,
    head: &Head,
    service: Service,
    framing: Framing,
) -> Result<(GitHubEndpoint, Tls<'a>), OpenError> {
    state.check_active()?;
    let endpoint =
        git_endpoint(&state.route.paths).map_err(|_| OpenError::Gateway(GITHUB_FAILED))?;
    let connected = endpoint
        .connect_blocking(GITHUB_IDLE)
        .map_err(|_| OpenError::Gateway(GITHUB_FAILED))?;
    let socket = connected.sock;
    socket
        .set_nonblocking(true)
        .map_err(|_| OpenError::Gateway(GITHUB_FAILED))?;
    let socket = Watched::new(socket, state, GITHUB_IDLE, true);
    let mut tls = rustls::StreamOwned::new(connected.conn, socket);
    // A piece of a push is encrypted as a whole, so that it leaves in one write.
    tls.conn.set_buffer_limit(None);
    // Ask again after the TLS handshake completes so `push off` during a slow handshake refuses
    // before any request byte is written.
    let token = state.token()?;
    let mut request = String::with_capacity(512);
    let _ = write!(
        request,
        "{method} /{}.git{suffix} HTTP/1.1\r\nHost: {}\r\n",
        state.route.repository,
        endpoint.host_header()
    );
    let agent = head
        .header("user-agent")
        .filter(|a| a.starts_with("git/") && a.len() <= 200)
        .unwrap_or("git/sandyard");
    let _ = write!(request, "User-Agent: {agent}\r\n");
    if method == "POST" {
        let _ = write!(
            request,
            "Content-Type: application/x-{0}-request\r\nAccept: application/x-{0}-result\r\n",
            service.name()
        );
    }
    // Fetching may speak version 2 and send a compressed request. A push speaks version 0 only.
    if service == Service::UploadPack {
        if let Some(protocol) = head
            .header("git-protocol")
            .filter(|p| matches!(*p, "version=1" | "version=2"))
        {
            let _ = write!(request, "Git-Protocol: {protocol}\r\n");
        }
        if method == "POST" && head.header("content-encoding") == Some("gzip") {
            request.push_str("Content-Encoding: gzip\r\n");
        }
    }
    match framing {
        Framing::Length(n) if method == "POST" => {
            let _ = write!(request, "Content-Length: {n}\r\n");
        }
        Framing::Chunked => request.push_str("Transfer-Encoding: chunked\r\n"),
        _ => {}
    }
    request.push_str("Connection: close\r\nAuthorization: Basic ");
    let mut credential = b"x-access-token:".to_vec();
    credential.extend_from_slice(token.token_bytes());
    tls.sock.token = Some(token);
    let mut bytes = request.into_bytes();
    bytes.extend(base64(&credential));
    bytes.extend_from_slice(b"\r\n\r\n");
    let sent = tls.write_all(&bytes).and_then(|()| tls.flush());
    credential.fill(0);
    bytes.fill(0);
    std::hint::black_box((&mut credential, &mut bytes));
    if let Some(err) = tls.sock.refused {
        cut_off(tls);
        return Err(state.refused(err));
    }
    sent.map_err(|_| OpenError::Gateway(GITHUB_FAILED))?;
    Ok((endpoint, tls))
}

/// Reads the head of GitHub's answer.
fn read_answer(tls: Tls<'_>) -> Result<Answer<'_>, OpenError> {
    let mut reader = BufReader::with_capacity(64 * 1024, tls);
    match read_answer_head(&mut reader) {
        Ok((status, content_type, framing)) => Ok(Answer {
            status,
            content_type,
            body: Body::new(reader, framing),
        }),
        Err(code) => {
            let socket = &reader.get_ref().sock;
            Err(match socket.refused {
                Some(err) => socket.state.refused(err),
                None => OpenError::Gateway(code),
            })
        }
    }
}

fn read_answer_head(
    mut reader: &mut impl BufRead,
) -> Result<(u16, Option<String>, Framing), &'static str> {
    let mut lines: Vec<Vec<u8>> = Vec::new();
    let mut total = 0;
    loop {
        let mut line = Vec::new();
        let read = (&mut reader)
            .take(MAX_HEAD as u64)
            .read_until(b'\n', &mut line)
            .map_err(|_| GITHUB_FAILED)?;
        total += read;
        if read == 0 || total > MAX_HEAD || !line.ends_with(b"\r\n") {
            return Err(GITHUB_FAILED);
        }
        line.truncate(line.len() - 2);
        if line.is_empty() {
            // A `100 Continue` from GitHub comes before the real answer.
            if lines.len() == 1 && lines[0].starts_with(b"HTTP/1.1 100") {
                lines.clear();
                continue;
            }
            break;
        }
        lines.push(line);
    }
    let first = String::from_utf8_lossy(lines.first().ok_or(GITHUB_FAILED)?).into_owned();
    let status: u16 = first
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| first.strip_prefix("HTTP/1.0 "))
        .and_then(|rest| rest.get(..3))
        .and_then(|code| code.parse().ok())
        .ok_or(GITHUB_FAILED)?;
    let (mut length, mut chunked, mut content_type) = (None, false, None);
    for line in &lines[1..] {
        let line = String::from_utf8_lossy(line);
        let Some((name, value)) = line.split_once(':') else {
            return Err(GITHUB_FAILED);
        };
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "content-length" => {
                if length.is_some() {
                    return Err(GITHUB_FAILED);
                }
                length = Some(value.parse::<u64>().map_err(|_| GITHUB_FAILED)?);
            }
            "transfer-encoding" => {
                if !value.eq_ignore_ascii_case("chunked") {
                    return Err(GITHUB_FAILED);
                }
                chunked = true;
            }
            "content-type" => content_type = Some(value.to_owned()),
            _ => {}
        }
    }
    let framing = match (chunked, length) {
        (true, None) => Framing::Chunked,
        (false, Some(n)) => Framing::Length(n),
        (false, None) => Framing::Close,
        (true, Some(_)) => return Err(GITHUB_FAILED),
    };
    Ok((status, content_type, framing))
}

/// Passes GitHub's answer to a fetch on as it comes. When the permission is taken away on the
/// way, the yard gets an answer that breaks off.
fn pass_on(state: &GitState, log: Log, answer: &mut Answer<'_>, yard: &mut UnixStream) {
    let _ = copy(&mut answer.body, yard);
    if let Some(err) = answer.body.inner.get_ref().sock.refused {
        state.refused(err);
        let event = push_event(state, ConnectionDecision::Blocked, "", ZERO_ID, ZERO_ID);
        log(&with_reason(event, err.code()));
    }
}

/// The type of an answer that the route passes on: one of Git's own, or plain text.
fn passed_type(answer: &Answer<'_>) -> &'static str {
    const KNOWN: [&str; 5] = [
        "application/x-git-upload-pack-advertisement",
        "application/x-git-receive-pack-advertisement",
        "application/x-git-upload-pack-result",
        "application/x-git-receive-pack-result",
        "text/plain",
    ];
    let given = answer.content_type.as_deref().unwrap_or("");
    let given = given.split(';').next().unwrap_or("").trim();
    KNOWN
        .into_iter()
        .find(|known| given.eq_ignore_ascii_case(known))
        .unwrap_or("application/octet-stream")
}

fn answer_head(
    yard: &mut impl Write,
    status: u16,
    kind: &str,
    length: Option<usize>,
) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        _ => "Answer",
    };
    write!(
        yard,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {kind}\r\nCache-Control: no-cache\r\n\
         Connection: close\r\n"
    )?;
    if let Some(length) = length {
        write!(yard, "Content-Length: {length}\r\n")?;
    }
    yard.write_all(b"\r\n")
}

/// Answers the yard when GitHub did not answer with `200`: its status, never its headers or body.
fn not_ok(state: &GitState, answer: &Answer<'_>, yard: &mut UnixStream) {
    if answer.status == 401 {
        state.forget_token(answer);
    }
    let status = if answer.status == 404 { 404 } else { 502 };
    let body = format!(
        "sandyard: GitHub answered the Git route with HTTP {}.\n",
        answer.status
    );
    let _ = answer_head(yard, status, "text/plain", Some(body.len()));
    let _ = yard.write_all(body.as_bytes());
}

// ---------------------------------------------------------------------------
// The four requests
// ---------------------------------------------------------------------------

/// `GET …/info/refs?service=…`. A token that GitHub refuses is renewed once.
fn fetch_refs(state: &GitState, log: Log, head: &Head, service: Service, yard: &mut UnixStream) {
    let suffix = format!("/info/refs?service={}", service.name());
    let mut tries = 0;
    let mut answer = loop {
        tries += 1;
        let opened = open_request(state, "GET", &suffix, head, service, Framing::Length(0));
        let answer = opened.and_then(|(_, tls)| read_answer(tls));
        match answer {
            Ok(answer) if answer.status == 401 && tries == 1 => state.forget_token(&answer),
            Ok(answer) => break answer,
            Err(OpenError::Refused(err)) => {
                refuse(state, log, yard, Status::Forbidden, err.code(), None);
                return;
            }
            Err(OpenError::Gateway(code)) => {
                if code == NO_TOKEN || service == Service::ReceivePack {
                    refuse(state, log, yard, Status::BadGateway, code, None);
                } else {
                    send_refusal(yard, Status::BadGateway, code, false, &state.route);
                }
                return;
            }
            Err(OpenError::NoToken(why)) => {
                let event = push_event(state, ConnectionDecision::Blocked, "", ZERO_ID, ZERO_ID);
                if log(&with_reason(event, why.code())) {
                    no_token(log, yard, why);
                }
                return;
            }
        }
    };
    if answer.status != 200 {
        return not_ok(state, &answer, yard);
    }
    let kind = passed_type(&answer);
    if service == Service::UploadPack {
        if answer_head(yard, 200, kind, None).is_ok() {
            pass_on(state, log, &mut answer, yard);
        }
        return;
    }
    let mut body = Vec::new();
    let read = (&mut answer.body)
        .take(MAX_BUFFERED_ANSWER as u64 + 1)
        .read_to_end(&mut body);
    let filtered = read
        .ok()
        .filter(|_| body.len() <= MAX_BUFFERED_ANSWER)
        .and_then(|_| filter_advertisement(&body));
    if let Some(err) = answer.body.inner.get_ref().sock.refused {
        state.refused(err);
        refuse(state, log, yard, Status::Forbidden, err.code(), None);
        return;
    }
    match filtered {
        Some(list) => {
            if answer_head(yard, 200, kind, Some(list.len())).is_ok() {
                let _ = yard.write_all(&list);
            }
        }
        None => send_refusal(
            yard,
            Status::BadGateway,
            NOT_UNDERSTOOD,
            false,
            &state.route,
        ),
    }
}

/// `POST …/git-upload-pack`: fetching, passed on as it is.
fn upload_pack(
    state: &GitState,
    log: Log,
    head: &Head,
    yard_in: &mut Yard<'_>,
    yard: &mut UnixStream,
) {
    let Ok(framing) = head.framing() else {
        return send_refusal(
            yard,
            Status::BadRequest,
            NOT_UNDERSTOOD,
            false,
            &state.route,
        );
    };
    let opened = open_request(
        state,
        "POST",
        &Service::UploadPack.path(),
        head,
        Service::UploadPack,
        framing,
    );
    let (_, mut tls) = match opened {
        Ok(opened) => opened,
        Err(OpenError::Refused(err)) => {
            if head.header("expect").is_none() {
                drain(&mut Body::new(yard_in, framing));
            }
            refuse(state, log, yard, Status::Forbidden, err.code(), None);
            return;
        }
        Err(OpenError::Gateway(_)) => {
            return send_refusal(yard, Status::BadGateway, GITHUB_FAILED, false, &state.route);
        }
        Err(OpenError::NoToken(why)) => return no_token(log, yard, why),
    };
    continue_if_asked(head, yard);
    yard_in.get_mut().watching = true;
    let mut body = Body::new(yard_in, framing);
    let sent = match framing {
        Framing::Chunked => {
            let mut chunked = Chunked(&mut tls);
            copy(&mut body, &mut chunked).and_then(|_| chunked.finish().map(drop))
        }
        _ => copy(&mut body, &mut tls).and_then(|_| tls.flush()),
    };
    if let Some(err) = tls.sock.refused.or(body.inner.get_ref().refused) {
        cut_off(tls);
        state.refused(err);
        refuse(state, log, yard, Status::Forbidden, err.code(), None);
        drain_stopped(body.inner);
        return;
    }
    if sent.is_err() {
        return;
    }
    let mut answer = match read_answer(tls) {
        Ok(answer) => answer,
        Err(OpenError::Refused(err)) => {
            refuse(state, log, yard, Status::Forbidden, err.code(), None);
            return;
        }
        Err(OpenError::Gateway(_)) => {
            return send_refusal(yard, Status::BadGateway, GITHUB_FAILED, false, &state.route);
        }
        Err(OpenError::NoToken(why)) => return no_token(log, yard, why),
    };
    if answer.status != 200 {
        return not_ok(state, &answer, yard);
    }
    let kind = passed_type(&answer);
    if answer_head(yard, 200, kind, None).is_ok() {
        pass_on(state, log, &mut answer, yard);
    }
}

fn continue_if_asked(head: &Head, yard: &mut UnixStream) {
    if head.header("expect").is_some() {
        let _ = yard.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
    }
}

/// `POST …/git-receive-pack`: a push. Its commands are judged before anything goes to GitHub.
fn receive_pack(
    state: &GitState,
    log: Log,
    head: &Head,
    yard_in: &mut Yard<'_>,
    yard: &mut UnixStream,
) {
    let refused = |code| {
        let event = push_event(state, ConnectionDecision::Blocked, "", ZERO_ID, ZERO_ID);
        with_reason(event, code)
    };
    // A compressed push is not one that Git sends; it could hide its commands.
    let framing = match head.framing() {
        Ok(framing) if head.header("content-encoding").is_none() => framing,
        _ => {
            if log(&refused(NOT_UNDERSTOOD)) {
                send_refusal(
                    yard,
                    Status::BadRequest,
                    NOT_UNDERSTOOD,
                    false,
                    &state.route,
                );
            }
            return;
        }
    };
    continue_if_asked(head, yard);
    let mut body = Body::new(yard_in, framing);
    let parsed = read_commands(&mut body).and_then(|parsed| {
        check_capabilities(&parsed.capabilities)?;
        Ok(parsed)
    });
    let parsed = match parsed {
        Ok(parsed) => parsed,
        Err(code) => {
            if log(&refused(code)) {
                drain(&mut body);
                send_refusal(yard, Status::Forbidden, code, false, &state.route);
            }
            return;
        }
    };
    let judged = judge_commands(&parsed.commands, &state.route);
    let first_refusal = judged.iter().find_map(|j| j.refused);
    // Git's probe before a large push has no command, and nothing after its flush.
    let mut pack = [0u8; 4];
    let pack_ok = if parsed.commands.is_empty() {
        parsed.shallow == 0 && body.read(&mut pack).is_ok_and(|n| n == 0)
    } else {
        body.read_exact(&mut pack).is_ok() && &pack == b"PACK"
    };
    // Without a pack right after the flush, something else is there, such as push options that
    // were never asked for.
    if let Some(code) = first_refusal.or((!pack_ok).then_some(NOT_UNDERSTOOD)) {
        // A refused push: every command is logged as refused, each with its own reason or with
        // the reason that another one was refused.
        let mut reasons = Vec::with_capacity(judged.len());
        let mut logged = parsed.commands.is_empty() && log(&refused(code));
        for j in &judged {
            let c = &j.command;
            let event = push_event(
                state,
                ConnectionDecision::Blocked,
                &c.reference,
                &c.old,
                &c.new,
            );
            let reason = j.refused.unwrap_or(if first_refusal.is_some() {
                REFUSED_WITH_OTHERS
            } else {
                code
            });
            reasons.push(reason);
            logged = log(&with_reason(event, reason));
            if !logged {
                break;
            }
        }
        if logged {
            drain(&mut body);
            // Git's own report instead of a bare refusal, only when a judged push asked for
            // one and every reference is safe to name in the answer.
            let report = first_refusal.is_some()
                && parsed
                    .capabilities
                    .iter()
                    .any(|c| matches!(c.as_str(), "report-status" | "report-status-v2"))
                && judged.iter().all(|j| is_safe_ref(&j.command.reference));
            if report {
                let sideband = parsed.capabilities.iter().any(|c| c == "side-band-64k");
                send_refusal_report(
                    yard,
                    refusal_report(&judged, &reasons, &state.route, sideband),
                );
            } else {
                send_refusal(yard, Status::Forbidden, code, false, &state.route);
            }
        }
        return;
    }
    forward_push(state, log, head, framing, parsed, &pack, &mut body, yard);
}

/// Reads what is left of a refused body, up to [`MAX_DRAIN`], so that Git reads the answer
/// instead of a broken connection. Nothing of it is kept.
fn drain(body: &mut impl Read) {
    let _ = copy(&mut body.take(MAX_DRAIN), &mut io::sink());
}

/// Reads what still comes of a request that was stopped on its way, after its refusal was sent.
/// Closing a connection with unread bytes could take the refusal away from Git.
fn drain_stopped(yard: &mut Yard<'_>) {
    let side = yard.get_mut();
    (side.refused, side.watching, side.idle) = (None, false, REST_IDLE);
    drain(yard);
}

fn log_refused_push(state: &GitState, log: Log, parsed: &Commands, code: &str) -> bool {
    let mut logged = if parsed.commands.is_empty() {
        let event = push_event(state, ConnectionDecision::Blocked, "", ZERO_ID, ZERO_ID);
        log(&with_reason(event, code))
    } else {
        true
    };
    for c in &parsed.commands {
        let event = push_event(
            state,
            ConnectionDecision::Blocked,
            &c.reference,
            &c.old,
            &c.new,
        );
        logged = logged && log(&with_reason(event, code));
    }
    logged
}

#[allow(clippy::too_many_arguments)]
fn forward_push(
    state: &GitState,
    log: Log,
    head: &Head,
    framing: Framing,
    parsed: Commands,
    pack: &[u8; 4],
    body: &mut YardBody<'_, '_>,
    yard: &mut UnixStream,
) {
    let opened = open_request(
        state,
        "POST",
        &Service::ReceivePack.path(),
        head,
        Service::ReceivePack,
        framing,
    );
    let (_, mut tls) = match opened {
        Ok(opened) => opened,
        Err(OpenError::NoToken(why)) => {
            if log_refused_push(state, log, &parsed, why.code()) {
                drain(body);
                no_token(log, yard, why);
            }
            return;
        }
        Err(err) => {
            let (status, code) = match err {
                OpenError::Refused(e) => (Status::Forbidden, e.code()),
                OpenError::Gateway(c) => (Status::BadGateway, c),
                OpenError::NoToken(why) => (Status::BadGateway, why.code()),
            };
            if log_refused_push(state, log, &parsed, code) {
                drain(body);
                send_refusal(yard, status, code, false, &state.route);
            }
            return;
        }
    };
    let mut first = parsed.raw.clone();
    if !parsed.commands.is_empty() {
        first.extend_from_slice(pack);
    }
    body.inner.get_mut().watching = true;
    let sent = match framing {
        Framing::Chunked => {
            let mut chunked = Chunked(&mut tls);
            chunked
                .write_all(&first)
                .and_then(|()| copy(body, &mut chunked))
                .and_then(|_| chunked.finish().map(drop))
        }
        _ => tls
            .write_all(&first)
            .and_then(|()| copy(body, &mut tls))
            .and_then(|_| tls.flush()),
    };
    if let Some(err) = tls.sock.refused.or(body.inner.get_ref().refused) {
        cut_off(tls);
        state.refused(err);
        if log_refused_push(state, log, &parsed, err.code()) {
            send_refusal(yard, Status::Forbidden, err.code(), false, &state.route);
            drain_stopped(body.inner);
        }
        return;
    }
    // The whole push has left. What GitHub made of it belongs into the log, whatever happens to
    // the permission now.
    tls.sock.watching = false;
    let answer = sent.ok().and_then(|()| read_answer(tls).ok());
    let mut report = Vec::new();
    let answer = answer.and_then(|mut answer| {
        let read = (&mut answer.body)
            .take(MAX_BUFFERED_ANSWER as u64 + 1)
            .read_to_end(&mut report);
        (read.is_ok() && report.len() <= MAX_BUFFERED_ANSWER).then_some(answer)
    });
    // The push is logged before its answer reaches the yard. An update that GitHub did not
    // take is logged as allowed by the route, with the reason that it is not on GitHub. Only
    // GitHub's word says that: its report for this reference, when the push asked for one, or
    // its refusal of the whole request. Without it, the log says that nobody here knows.
    let sideband = parsed.capabilities.iter().any(|c| c == "side-band-64k");
    let asked = parsed
        .capabilities
        .iter()
        .any(|c| matches!(c.as_str(), "report-status" | "report-status-v2"));
    let status = answer.as_ref().map(|answer| answer.status);
    let said = match status {
        Some(200) if asked => reported_refs(&report, sideband),
        _ => None,
    };
    let mut logged = true;
    for c in &parsed.commands {
        let mut event = push_event(
            state,
            ConnectionDecision::Allowed,
            &c.reference,
            &c.old,
            &c.new,
        );
        let on_github = taken_at(status, said.as_deref(), &c.reference);
        let (forced, reason) = match on_github {
            Taken::No => (false, Some(NOT_ON_GITHUB)),
            Taken::Unknown => (false, Some(TAKEN_UNKNOWN)),
            Taken::Yes if c.old == ZERO_ID => (false, None),
            Taken::Yes => match ask_fast_forward(state, &c.old, &c.new) {
                Some(fast_forward) => (!fast_forward, None),
                None => (true, Some(FORCE_UNKNOWN)),
            },
        };
        if let LogEvent::Push {
            forced: f,
            reason: r,
            ..
        } = &mut event
        {
            *f = forced;
            *r = reason.map(str::to_owned);
        }
        logged = logged && log(&event);
    }
    if !logged {
        return;
    }
    match answer {
        Some(answer) if answer.status == 200 => {
            let kind = passed_type(&answer);
            if answer_head(yard, 200, kind, Some(report.len())).is_ok() {
                let _ = yard.write_all(&report);
            }
        }
        Some(answer) => not_ok(state, &answer, yard),
        None => send_refusal(yard, Status::BadGateway, GITHUB_FAILED, false, &state.route),
    }
}

/// What GitHub's report of a push says of each reference that it names: taken (`ok REF`) or not
/// (`ng REF REASON`). `None` when the report cannot be read. With `side-band-64k` the report comes
/// in band 1.
pub fn reported_refs(report: &[u8], sideband: bool) -> Option<Vec<(String, bool)>> {
    let mut inner = Vec::new();
    let report = if sideband {
        let mut outer = report;
        loop {
            let (_, line) = read_v2_pkt(&mut outer)?;
            let Some(line) = line else { break };
            match line.split_first() {
                Some((1, data)) => inner.extend_from_slice(data),
                Some((2 | 3, _)) => {}
                _ => return None,
            }
        }
        inner.as_slice()
    } else {
        report
    };
    let mut lines = report;
    let mut refs = Vec::new();
    loop {
        let (_, line) = read_v2_pkt(&mut lines)?;
        let Some(line) = line else { break };
        let line = String::from_utf8_lossy(&line);
        let line = line.trim_end_matches('\n');
        if let Some(reference) = line.strip_prefix("ok ") {
            refs.push((reference.to_owned(), true));
        } else if let Some(rest) = line.strip_prefix("ng ") {
            let reference = rest.split(' ').next().unwrap_or(rest);
            refs.push((reference.to_owned(), false));
        }
    }
    Some(refs)
}

/// What Sandyard knows of an update that it sent on to GitHub.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Taken {
    Yes,
    No,
    Unknown,
}

/// Only GitHub's own word about `reference` counts, and only one word. Everything else is not
/// known: what the yard does with its request must not turn into a sentence about GitHub.
fn taken(report: Option<&[(String, bool)]>, reference: &str) -> Taken {
    let mut said = report
        .unwrap_or_default()
        .iter()
        .filter(|(named, _)| named == reference)
        .map(|(_, ok)| *ok);
    match (said.next(), said.next()) {
        (Some(true), None) => Taken::Yes,
        (Some(false), None) => Taken::No,
        _ => Taken::Unknown,
    }
}

/// What GitHub's answer to a push says about `reference`. With `200` only the report counts. Another
/// status of the `4xx` kind is a refusal of the whole request, except for a request that timed out
/// (`408`) or that its sender gave up (`499`): what became of those, nobody here knows.
fn taken_at(status: Option<u16>, report: Option<&[(String, bool)]>, reference: &str) -> Taken {
    match status {
        Some(200) => taken(report, reference),
        Some(408 | 499) => Taken::Unknown,
        Some(400..=499) => Taken::No,
        _ => Taken::Unknown,
    }
}

/// Asks GitHub whether `old` lies in the history of `new`, after a push: a fetch of version 2
/// that wants `old` and has `new` gets an empty pack exactly then. `None` when the answer is
/// unclear. Only the 12 bytes of the pack's head are read.
fn ask_fast_forward(state: &GitState, old: &str, new: &str) -> Option<bool> {
    let mut body = pkt("command=fetch\n");
    body.extend_from_slice(b"0001");
    for line in [
        "no-progress\n",
        &format!("want {old}\n"),
        &format!("have {new}\n"),
        "done\n",
    ] {
        body.extend(pkt(line));
    }
    body.extend_from_slice(b"0000");
    let head = Head {
        method: "POST".to_owned(),
        path: String::new(),
        query: None,
        headers: vec![("git-protocol".to_owned(), "version=2".to_owned())],
    };
    let framing = Framing::Length(body.len() as u64);
    let opened = open_request(
        state,
        "POST",
        &Service::UploadPack.path(),
        &head,
        Service::UploadPack,
        framing,
    );
    // The push itself is over, so only the line at the end of the connection can say this.
    if let Err(OpenError::NoToken(NoToken::NotRevoked)) = opened {
        state.not_revoked().count += 1;
    }
    let (_, mut tls) = opened.ok()?;
    tls.write_all(&body).ok()?;
    tls.flush().ok()?;
    let mut answer = read_answer(tls).ok()?;
    if answer.status == 401 {
        state.forget_token(&answer);
    }
    if answer.status != 200 {
        return None;
    }
    let mut stream = (&mut answer.body).take(1024 * 1024);
    let (_, line) = read_v2_pkt(&mut stream)?;
    match line {
        // The old commit is in no reference any more, so not in the history of the new one.
        Some(line) if line.starts_with(b"ERR ") && contains(&line, b"not our ref") => {
            return Some(false);
        }
        Some(line) if line == b"packfile\n" => {}
        _ => return None,
    }
    let mut pack = Vec::new();
    while pack.len() < 12 {
        let (_, line) = read_v2_pkt(&mut stream)?;
        let line = line?;
        match line.split_first() {
            Some((1, data)) => pack.extend_from_slice(data),
            Some((2, _)) => {}
            _ => return None,
        }
    }
    if &pack[..4] != b"PACK" {
        return None;
    }
    let count = u32::from_be_bytes([pack[8], pack[9], pack[10], pack[11]]);
    Some(count == 0)
}

/// A pkt-line of an answer of version 2, where empty lines and special lines may come: `None`
/// data for every special line.
fn read_v2_pkt(stream: &mut impl Read) -> Option<(usize, Option<Vec<u8>>)> {
    let mut size = [0u8; 4];
    stream.read_exact(&mut size).ok()?;
    let length = usize::from_str_radix(std::str::from_utf8(&size).ok()?, 16).ok()?;
    if length < 4 {
        return Some((length, None));
    }
    let mut data = vec![0u8; length - 4];
    stream.read_exact(&mut data).ok()?;
    Some((length, Some(data)))
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn base64(bytes: &[u8]) -> Vec<u8> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(TABLE[(n >> shift) as usize & 63]);
            } else {
                out.push(b'=');
            }
        }
    }
    out
}

fn internal(message: String) -> Refusal {
    Refusal::new(RefusalKind::InternalError, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route() -> GitRoute {
        GitRoute {
            generation: Some(1),
            repository: "Owner/Repo".to_owned(),
            yard: YardId::new("yard-1").unwrap(),
            project_id: "0".repeat(64),
            grant_id: "0".repeat(64),
            paths: SandyardPaths::with_base(std::path::Path::new("/nonexistent")),
            app_id: None,
        }
    }

    const A: &str = "1111111111111111111111111111111111111111";
    const B: &str = "2222222222222222222222222222222222222222";

    #[test]
    fn generated_push_lines_keep_refs_and_stop_before_the_pack() {
        let mut inputs = crate::generated::Inputs::new();
        for i in 0..256 {
            let old = inputs.oid();
            let new = inputs.oid();
            let name = format!("refs/heads/agent/yard-{i}/work-{}", inputs.number());
            inputs.case(&name);
            assert!(is_safe_ref(&name));
            let bad = format!(
                "{name}{}",
                inputs.pick(&[".", ".lock", "/.x", "//x", "..", " "])
            );
            inputs.case(&bad);
            assert!(!is_safe_ref(&bad));

            let line = format!("{old} {new} {name}\0report-status  atomic\n");
            let wire = push_body(&[&line]);
            inputs.case(&line);
            let mut reader = wire.as_slice();
            let commands = read_commands(&mut reader).unwrap();
            assert_eq!(reader, b"PACK");
            assert_eq!(commands.raw, wire[..wire.len() - 4]);
            assert_eq!(commands.capabilities, ["report-status", "atomic"]);
            assert_eq!(
                commands.commands,
                [Command {
                    old,
                    new,
                    reference: name
                }]
            );

            let cut = inputs.below(wire.len() - 4);
            inputs.case((&line, cut));
            let code = read_commands(&mut &wire[..cut]).unwrap_err();
            assert_eq!(code, NOT_UNDERSTOOD);
            assert!(explain(code, &route()).split_whitespace().count() >= 2);

            let target = format!("/r{i}/info/refs");
            let text = format!("GET {target}?service=git-upload-pack HTTP/1.1\r\nX-Number: \t{i} ");
            inputs.case(&text);
            let head = parse_head_text(&text).unwrap();
            assert_eq!(head.path, target);
            assert_eq!(head.query.as_deref(), Some("service=git-upload-pack"));
            assert_eq!(head.header("x-number"), Some(i.to_string().as_str()));
        }
        for bad in [b"0001", b"0002", b"0003", b"0004", b"000g"] {
            inputs.case(bad);
            assert_eq!(read_pkt(&mut &bad[..]).unwrap_err(), NOT_UNDERSTOOD);
        }
    }

    fn push_body(lines: &[&str]) -> Vec<u8> {
        let mut body = Vec::new();
        for line in lines {
            body.extend(pkt(line));
        }
        body.extend_from_slice(b"0000PACK");
        body
    }

    fn judge(lines: &[&str]) -> Result<Vec<Option<&'static str>>, &'static str> {
        let body = push_body(lines);
        let parsed = read_commands(&mut body.as_slice())?;
        check_capabilities(&parsed.capabilities)?;
        Ok(judge_commands(&parsed.commands, &route())
            .into_iter()
            .map(|j| j.refused)
            .collect())
    }

    #[test]
    fn only_the_own_branches_of_the_yard_may_be_created_and_updated() {
        let caps = "\0report-status side-band-64k quiet atomic ofs-delta agent=git/2.43.0 object-format=sha1\n";
        let own = "refs/heads/agent/yard-1/work";
        assert_eq!(
            judge(&[&format!("{ZERO_ID} {A} {own}{caps}")]),
            Ok(vec![None])
        );
        assert_eq!(judge(&[&format!("{A} {B} {own}{caps}")]), Ok(vec![None]));
        assert_eq!(
            judge(&[&format!("{A} {B} {own}/deeper/still\0report-status\n")]),
            Ok(vec![None])
        );
        for other in [
            "refs/heads/main",
            "refs/tags/v1",
            "refs/pull/1/merge",
            "refs/notes/commits",
            "refs/heads/agent/yard-1",
            "refs/heads/agent/yard-1/",
            "refs/heads/agent/yard-2/work",
            "refs/heads/agent/yard-10/work",
            "refs/heads/agent/YARD-1/work",
            "refs/heads/agent/yard-1/../../main",
            "refs/heads/agent/yard-1/a..b",
            "refs/heads/agent/yard-1//x",
            "refs/heads/agent/yard-1/.hidden",
            "refs/heads/agent/yard-1/x.lock",
            "refs/heads/agent/yard-1/x.",
            "refs/heads/agent/yard-1/a@{1}",
            "refs/heads/agent/yard-1/a~1",
            "refs/heads/agent/yard-1/a:b",
            "refs/heads/agent/yard-1/ä",
            "HEAD",
            "agent/yard-1/work",
            "refs/remotes/agent/yard-1/work",
        ] {
            assert_eq!(
                judge(&[&format!("{A} {B} {other}\0report-status\n")]),
                Ok(vec![Some(OTHER_REF)]),
                "{other}"
            );
        }
        // A deletion, also of the own branch.
        assert_eq!(
            judge(&[&format!("{A} {ZERO_ID} {own}\0report-status\n")]),
            Ok(vec![Some(REF_DELETION)])
        );
        // Each command of a push on its own: one bad command among good ones.
        assert_eq!(
            judge(&[
                &format!("{A} {B} {own}\0report-status\n"),
                &format!("{A} {B} refs/heads/main\n"),
            ]),
            Ok(vec![None, Some(OTHER_REF)])
        );
    }

    #[test]
    fn what_the_parser_does_not_understand_is_refused() {
        let own = "refs/heads/agent/yard-1/work";
        // A push certificate.
        assert_eq!(
            judge(&["push-cert\0report-status\n", "certificate version 0.1\n"]),
            Err(PUSH_CERTIFICATE)
        );
        // Push options and other capabilities.
        for (caps, code) in [
            ("report-status push-options", PUSH_OPTIONS),
            ("report-status push-cert=1234", PUSH_CERTIFICATE),
            ("report-status session-id=x", CAPABILITY),
            ("report-status delete-refs", CAPABILITY),
            ("report-status object-format=sha256", CAPABILITY),
            ("report-status side-band", CAPABILITY),
            ("agent=", CAPABILITY),
        ] {
            assert_eq!(
                judge(&[&format!("{A} {B} {own}\0{caps}\n")]),
                Err(code),
                "{caps}"
            );
        }
        // Shallow lines are allowed before the commands, and nowhere else.
        assert_eq!(
            judge(&[
                &format!("shallow {A}\n"),
                &format!("{A} {B} {own}\0quiet\n")
            ]),
            Ok(vec![None])
        );
        assert_eq!(
            judge(&[
                &format!("{A} {B} {own}\0quiet\n"),
                &format!("shallow {A}\n")
            ]),
            Err(NOT_UNDERSTOOD)
        );
        for line in [
            format!("shallow {}\n", &A[..39]),
            format!("{A} {B}\n"),
            format!("{A} {B} {own} more\n"),
            format!("{} {B} {own}\n", A.to_uppercase().replace('1', "A")),
            format!("{} {B} {own}\n", &A[..39]),
            format!("{A}  {B} {own}\n"),
            "version 1\n".to_owned(),
            format!("{A} {B} {own}\0quiet\0more\n"),
        ] {
            assert_eq!(judge(&[&line]), Err(NOT_UNDERSTOOD), "{line:?}");
        }
        // Capabilities only on the first command.
        assert_eq!(
            judge(&[
                &format!("{A} {B} {own}\0quiet\n"),
                &format!("{A} {B} {own}\0quiet\n")
            ]),
            Err(NOT_UNDERSTOOD)
        );
        // Special pkt-lines, and lengths that are no pkt-line.
        for bytes in [
            &b"0001"[..],
            b"0002",
            b"0003",
            b"0004",
            b"zzzz",
            b"00",
            b"fff0",
        ] {
            assert_eq!(
                read_commands(&mut &bytes[..]).map(|_| ()),
                Err(NOT_UNDERSTOOD),
                "{bytes:?}"
            );
        }
    }

    #[test]
    fn the_raw_lines_go_on_exactly_as_they_came() {
        let body = push_body(&[
            &format!("shallow {A}\n"),
            &format!("{A} {B} refs/heads/agent/yard-1/w\0quiet\n"),
        ]);
        let parsed = read_commands(&mut body.as_slice()).unwrap();
        assert_eq!(parsed.raw, &body[..body.len() - 4]);
        assert_eq!(parsed.shallow, 1);
    }

    #[test]
    fn the_advertisement_keeps_only_allowed_capabilities() {
        let mut body = pkt("# service=git-receive-pack\n");
        body.extend_from_slice(b"0000");
        body.extend(pkt(&format!(
            "{A} refs/heads/main\0report-status report-status-v2 delete-refs side-band-64k quiet \
             atomic ofs-delta push-options push-cert=1-2 object-format=sha1 agent=github/x \
             session-id=y\n"
        )));
        body.extend(pkt(&format!("{B} refs/tags/v1\n")));
        body.extend_from_slice(b"0000");
        let filtered = filter_advertisement(&body).unwrap();
        let text = String::from_utf8_lossy(&filtered);
        assert!(
            text.contains(
                "refs/heads/main\0report-status report-status-v2 side-band-64k quiet atomic \
             ofs-delta object-format=sha1 agent=github/x\n"
            ),
            "{text}"
        );
        assert!(text.contains("refs/tags/v1"));
        for gone in ["delete-refs", "push-options", "push-cert", "session-id"] {
            assert!(!text.contains(gone), "{gone}");
        }
        assert!(filter_advertisement(&body[..body.len() - 2]).is_none());
        assert!(filter_advertisement(b"0000").is_none());
    }

    #[test]
    fn only_the_paths_of_git_for_the_own_repository_are_served() {
        let head = |method: &str, target: &str| {
            parse_head_text(&format!(
                "{method} {target} HTTP/1.1\r\nHost: git.sandyard.internal"
            ))
            .unwrap()
        };
        let route = route();
        let upload_path = format!("/Owner/Repo.git/{UPLOAD_PACK}");
        let post_path = format!("/Owner/Repo/{RECEIVE_PACK}");
        let ok = |method, target| classify(&head(method, target), &route).map_err(|e| e.1);
        assert_eq!(
            ok("GET", "/Owner/Repo/info/refs?service=git-upload-pack"),
            Ok(Request::Refs(Service::UploadPack))
        );
        assert_eq!(
            ok("GET", "/owner/repo.git/info/refs?service=git-receive-pack"),
            Ok(Request::Refs(Service::ReceivePack))
        );
        assert_eq!(
            ok(
                "GET",
                "http://git.sandyard.internal/Owner/Repo.git/info/refs?service=git-receive-pack"
            ),
            Ok(Request::Refs(Service::ReceivePack))
        );
        assert_eq!(ok("POST", &upload_path), Ok(Request::UploadPack));
        assert_eq!(ok("POST", &post_path), Ok(Request::ReceivePack));
        for (method, target, code) in [
            ("GET", "/Owner/Repo.git/info/lfs/objects/batch", GIT_LFS),
            ("POST", "/Owner/Repo.git/info/lfs/objects/batch", GIT_LFS),
            ("POST", "/Owner/Repo/info/lfs/locks/verify", GIT_LFS),
            (
                "GET",
                "/Other/Repo/info/refs?service=git-upload-pack",
                OTHER_REPOSITORY,
            ),
            (
                "GET",
                "/Owner/Repo2/info/refs?service=git-upload-pack",
                OTHER_REPOSITORY,
            ),
            ("GET", "/Owner/Repo.git/HEAD", NOT_GIT),
            ("GET", "/Owner/Repo.git/objects/info/packs", NOT_GIT),
            ("GET", "/Owner/Repo/info/refs", NOT_GIT),
            (
                "GET",
                "/Owner/Repo/info/refs?service=git-upload-archive",
                NOT_GIT,
            ),
            (
                "GET",
                "/Owner/Repo/info/refs?service=git-receive-pack&x=1",
                NOT_GIT,
            ),
            (
                "POST",
                "/Owner/Repo/info/refs?service=git-receive-pack",
                NOT_GIT,
            ),
            ("POST", "/Owner/Repo/git-receive-pack?x", NOT_GIT),
            ("GET", "/repos/Owner/Repo/pulls", OTHER_REPOSITORY),
            ("GET", "/", NOT_GIT),
            ("GET", "/user", NOT_GIT),
        ] {
            assert_eq!(ok(method, target), Err(code), "{method} {target}");
        }
        assert_eq!(ok("GET", &post_path), Err(NOT_GIT));
        // Other methods, other hosts and broken heads are no request of the route.
        assert!(parse_head_text(&format!("PUT /Owner/Repo/{RECEIVE_PACK} HTTP/1.1")).is_none());
        assert!(parse_head_text("GET http://github.com/Owner/Repo HTTP/1.1").is_none());
        assert!(parse_head_text("GET /x HTTP/1.1\r\nHost: github.com").is_none());
        assert!(
            parse_head_text("POST /x HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked")
                .is_none()
        );
        assert!(
            parse_head_text("POST /x HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1").is_none()
        );
        assert!(parse_head_text("POST /x HTTP/1.1\r\nTransfer-Encoding: gzip, chunked").is_none());
    }

    #[test]
    fn a_chunked_body_is_read_strictly() {
        let read = |raw: &[u8]| {
            let mut out = Vec::new();
            Body::new(raw, Framing::Chunked)
                .read_to_end(&mut out)
                .map(|_| out)
        };
        assert_eq!(read(b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n").unwrap(), b"abcde");
        assert!(read(b"3;x=1\r\nabc\r\n0\r\n\r\n").is_err());
        assert!(read(b"3\r\nabcX\r\n0\r\n\r\n").is_err());
        assert!(read(b"0\r\nTrailer: x\r\n\r\n").is_err());
        assert!(read(b"3\r\nab").is_err());
    }

    #[test]
    fn the_report_of_github_says_which_references_were_taken() {
        let mut inner = pkt("unpack ok\n");
        inner.extend(pkt("ok refs/heads/agent/yard-1/a\n"));
        inner.extend(pkt("ng refs/heads/agent/yard-1/b fetch first\n"));
        inner.extend_from_slice(b"0000");
        let said = vec![
            ("refs/heads/agent/yard-1/a".to_owned(), true),
            ("refs/heads/agent/yard-1/b".to_owned(), false),
        ];
        assert_eq!(reported_refs(&inner, false), Some(said.clone()));
        let mut banded = Vec::new();
        for part in inner.chunks(7) {
            let mut line = vec![1u8];
            line.extend_from_slice(part);
            banded.extend(format!("{:04x}", line.len() + 4).into_bytes());
            banded.extend(line);
        }
        banded.extend_from_slice(b"0006\x02x0000");
        assert_eq!(reported_refs(&banded, true), Some(said.clone()));
        assert_eq!(reported_refs(b"zz", false), None);

        // Only what the report says of a reference is known.
        let (a, b) = ("refs/heads/agent/yard-1/a", "refs/heads/agent/yard-1/b");
        assert_eq!(taken(Some(&said), a), Taken::Yes);
        assert_eq!(taken(Some(&said), b), Taken::No);
        assert_eq!(
            taken(Some(&said), "refs/heads/agent/yard-1/c"),
            Taken::Unknown
        );
        assert_eq!(taken(None, a), Taken::Unknown);
        let both = [(a.to_owned(), true), (a.to_owned(), false)];
        assert_eq!(taken(Some(&both), a), Taken::Unknown);
    }

    #[test]
    fn a_refused_push_report_names_each_command_with_its_reason() {
        let judged = vec![
            Judged {
                command: Command {
                    old: A.to_owned(),
                    new: B.to_owned(),
                    reference: "refs/heads/main".to_owned(),
                },
                refused: Some(OTHER_REF),
            },
            Judged {
                command: Command {
                    old: A.to_owned(),
                    new: B.to_owned(),
                    reference: "refs/heads/agent/yard-1/work".to_owned(),
                },
                refused: None,
            },
        ];
        let reasons = [OTHER_REF, REFUSED_WITH_OTHERS];
        let plain = b"000eunpack ok\n0052ng refs/heads/main sandyard: a yard may push only \
                      refs/heads/agent/yard-1/\xe2\x80\xa6\n005fng refs/heads/agent/yard-1/work \
                      sandyard: a yard may push only refs/heads/agent/yard-1/\xe2\x80\xa6\n0000"
            .to_vec();
        assert_eq!(refusal_report(&judged, &reasons, &route(), false), plain);
        // The whole plain report in one band-1 line, then a flush.
        let mut banded = b"00c8\x01".to_vec();
        banded.extend_from_slice(&plain);
        banded.extend_from_slice(b"0000");
        assert_eq!(refusal_report(&judged, &reasons, &route(), true), banded);
    }

    #[test]
    fn a_long_refused_push_report_is_cut_into_band_lines() {
        let judged: Vec<Judged> = (0..1000)
            .map(|i| Judged {
                command: Command {
                    old: A.to_owned(),
                    new: B.to_owned(),
                    reference: format!("refs/heads/agent/yard-1/w{i}"),
                },
                refused: Some(OTHER_REF),
            })
            .collect();
        let reasons = vec![OTHER_REF; judged.len()];
        let plain = refusal_report(&judged, &reasons, &route(), false);
        let banded = refusal_report(&judged, &reasons, &route(), true);
        assert!(
            plain.len() > MAX_PKT - 5,
            "the test needs more than one line"
        );
        let mut rebuilt = Vec::new();
        let mut lines = 0;
        let mut rest: &[u8] = &banded;
        loop {
            let (length, line) = read_v2_pkt(&mut rest).unwrap();
            assert!(length <= MAX_PKT, "a band line is {length} bytes");
            let Some(line) = line else { break };
            lines += 1;
            assert_eq!(line[0], 1);
            rebuilt.extend_from_slice(&line[1..]);
        }
        assert!(lines > 1, "the report fits in one band line: {banded:?}");
        assert_eq!(rebuilt, plain);
    }

    #[test]
    fn base64_is_the_standard_one() {
        assert_eq!(base64(b""), b"");
        assert_eq!(base64(b"f"), b"Zg==");
        assert_eq!(base64(b"fo"), b"Zm8=");
        assert_eq!(base64(b"foo"), b"Zm9v");
        assert_eq!(base64(b"x-access-token:abc"), b"eC1hY2Nlc3MtdG9rZW46YWJj");
    }

    /// A status says that GitHub did not take a push only when it refuses the request. A request
    /// that timed out (408), or that its sender gave up (499), may or may not have been taken.
    #[test]
    fn a_push_that_timed_out_or_was_given_up_is_not_called_not_taken() {
        let name = "refs/heads/agent/yard-1/a";
        let report = [(name.to_owned(), true)];
        for status in [408, 499] {
            assert_eq!(
                taken_at(Some(status), None, name),
                Taken::Unknown,
                "{status}"
            );
            let with_report = taken_at(Some(status), Some(&report), name);
            assert_eq!(with_report, Taken::Unknown, "{status}");
        }
        // The controls: a refusal, GitHub's own word, and no answer at all.
        for status in [400, 401, 403, 404, 409, 422, 429] {
            assert_eq!(taken_at(Some(status), None, name), Taken::No, "{status}");
        }
        assert_eq!(taken_at(Some(200), Some(&report), name), Taken::Yes);
        assert_eq!(taken_at(Some(200), None, name), Taken::Unknown);
        for status in [None, Some(201), Some(302), Some(500), Some(502)] {
            assert_eq!(
                taken_at(status, Some(&report), name),
                Taken::Unknown,
                "{status:?}"
            );
        }
    }

    /// Many failed revocations give one line at once and one more after a minute, with the number
    /// of all that came in between.
    #[test]
    fn failed_revocations_are_logged_once_a_minute_with_their_number() {
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let mut failed = NotRevoked::default();
        assert_eq!(failed.message(at(0)), None, "nothing has failed");
        failed.count += 1;
        let first = failed.message(at(0)).unwrap();
        assert!(first.contains("did not revoke a push token"), "{first}");
        for second in 1..60 {
            failed.count += 1;
            assert_eq!(failed.message(at(second)), None, "{second}");
        }
        let next = failed.message(at(60)).unwrap();
        assert!(next.contains("did not revoke 59 push tokens"), "{next}");
        assert_eq!(failed.message(at(200)), None, "all are in the log");
    }

    /// A failure in the rest of a minute is not left for a next request that may never come: one
    /// connection waits until the end of the rest, and the others do not.
    #[test]
    fn a_failure_held_back_has_one_connection_that_waits_for_it() {
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let mut failed = NotRevoked::default();
        assert_eq!(failed.wait_for_rest(at(0)), None, "nothing has failed");
        failed.count += 1;
        assert!(failed.message(at(0)).is_some());
        assert_eq!(failed.wait_for_rest(at(0)), None, "all are in the log");
        failed.count += 1;
        assert_eq!(failed.message(at(10)), None);
        assert_eq!(failed.wait_for_rest(at(10)), Some(Duration::from_secs(50)));
        failed.count += 1;
        assert_eq!(failed.wait_for_rest(at(20)), None, "one waits already");
        failed.waiting = false;
        let late = failed.message(at(60)).unwrap();
        assert!(late.contains("did not revoke 2 push tokens"), "{late}");
        assert_eq!(failed.wait_for_rest(at(60)), None, "all are in the log");
    }

    /// At the edge of the minute another connection can write the line while one still waits, and
    /// a failure after that line finds it waiting. The waiting one looks again, and waits for it.
    #[test]
    fn a_failure_at_the_edge_of_the_minute_still_has_a_connection_that_waits() {
        let start = Instant::now();
        let at = |millis| start + Duration::from_millis(millis);
        let mut failed = NotRevoked::default();
        failed.count += 1;
        assert!(failed.message(at(0)).is_some());
        failed.count += 1;
        assert_eq!(
            failed.wait_for_rest(at(10_000)),
            Some(Duration::from_secs(50))
        );
        // The control: without another line, the end of the wait writes it, and nothing waits.
        let mut alone = NotRevoked { ..failed };
        let (line, again) = alone.rest_ended(at(60_000));
        assert!(line.unwrap().contains("did not revoke a push token"));
        assert_eq!(again, None);
        // The next request writes the line at 60.001 s, a failure follows at 60.002 s.
        assert!(failed.message(at(60_001)).is_some());
        failed.count += 1;
        assert_eq!(failed.wait_for_rest(at(60_002)), None, "one waits already");
        let (line, again) = failed.rest_ended(at(60_003));
        assert_eq!(line, None);
        assert_eq!(again, Some(Duration::from_millis(59_998)));
        let (line, again) = failed.rest_ended(at(120_001));
        assert!(line.unwrap().contains("did not revoke a push token"));
        assert_eq!(again, None);
    }
}
