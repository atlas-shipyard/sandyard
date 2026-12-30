//! Adversarial attack suite against Sandyard's model-server path.
//!
//! Runs a hostile yard client and a hostile model server against both the real `internal-route`
//! process (inside real kernel-enforced `systemd-run --user --scope` cgroups) and full real
//! Sandyard yards (`bwrap` + `nono` + `filter` + `internal-route` + `systemd --user`).
//!
//! Environment controls:
//! - `MODEL_ATTACK_SECS`: duration in seconds of `timed_randomized_attack_campaign` (default: 10;
//!   panics immediately if set to an invalid or zero value).
//! - `MODEL_ATTACK_SEED`: optional 64-bit hex or decimal PRNG seed (random from `/dev/urandom`
//!   when unset; always printed at startup).
//! - `MODEL_ATTACK_REPLAY`: optional path to a JSON failure dump written on a campaign finding;
//!   replays that exact raw HTTP request immediately without waiting for the original step.

#[path = "../helpers/mod.rs"]
mod helpers;

#[allow(dead_code)]
mod fuzzer;
#[allow(dead_code)]
mod oracle;
#[allow(dead_code)]
mod pki;
#[allow(dead_code)]
mod server;
mod yard_attacks;

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use sandyard::model::request::Limits;
use sandyard::model::serve::{CONNECTIONS, FIXED_BYTES, ModelRoute, REQUEST_BYTES, Times};
use sandyard::model::tables;
use sandyard::routes::{
    MODEL_ROUTE, Route, RouteHandle, RouteKind, RouteSpec, hand_over, route_link,
    spawn_route_process,
};
use sandyard::types::{LogEvent, RunId, SandyardPaths};

use fuzzer::{
    ALL_MUTATION_KINDS, CLAUDE_LINE, CODEX_LINE, DROPPED_CANARIES, Rng, deterministic_bad_cases,
    gen_mutated_request_kind, gen_valid_claude, gen_valid_claude_variant, gen_valid_codex_variant,
    wrap_http,
};
use oracle::{
    ServerOracle, TableFieldCoverage, assert_strict_json_equiv, expected_after_sandyard,
    extract_refusal_code, parse_strict_json,
};
use pki::AttackPki;
use server::{HostileModelServer, ReflectKind, ServerMode, TrapListener};
use yard_attacks::{
    ALL_YARD_PARTS, CgroupMem, add_model_server, assert_key_absent_ci, assert_reflection_response,
    b64_key_cores, check_answer_bytes_no_key, read_cgroup_mem, verify_key_scanner_positive_control,
    verify_reflection_response,
};

const PROGRAM: &str = env!("CARGO_BIN_EXE_sandyard");

const ALL_AGENTS: [&str; 2] = ["claude", "codex"];

const ALL_SERVER_MODES: [&str; 22] = [
    "WrongCert",
    "SiblingCaCert",
    "PinnedCertWrongKey",
    "Tls12Only",
    "PlainHttp",
    "SlowHandshakeDrip",
    "AbruptCloseAfterRead",
    "Redirect302",
    "GzipAnswer",
    "ReflectPlain",
    "ReflectChunked",
    "ReflectB64_0",
    "ReflectB64_1",
    "ReflectB64_2",
    "ReflectB64Url_0",
    "ReflectB64Url_1",
    "ReflectB64Url_2",
    "ReflectHeaderValue",
    "ReflectHeaderNameLower",
    "ReflectHeaderNameUpper",
    "ReflectStatusReason",
    "ReflectTruncatedPrefixEof",
];

const ALL_TIMEOUT_MODES: [&str; 3] = [
    "HangBeforeFirstByte",
    "HangMidAnswer",
    "ContinueSpamWithoutReading",
];

fn tempdir() -> tempfile::TempDir {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    fs::create_dir_all(&base).unwrap();
    tempfile::tempdir_in(base).unwrap()
}

fn make_paths(base: &Path) -> SandyardPaths {
    let paths = SandyardPaths {
        config_file: base.join("config/config.toml"),
        yards_dir: base.join("data/yards"),
        reviews_dir: base.join("data/reviews"),
        logs_dir: base.join("data/logs"),
        runtime_dir: base.join("runtime"),
    };
    let _guard = sandyard::upgrade::before(&paths, sandyard::upgrade::Operation::Credentials)
        .expect("initialize current store version");
    paths
}

struct HarnessCfg<'a> {
    paths: &'a SandyardPaths,
    server_name: &'a str,
    cert_sha256: &'a str,
    models: Vec<String>,
    store: u64,
    times: Times,
    scoped_dir: Option<&'a Path>,
    real_key: String,
}

struct DirectRouteHarness {
    _route: RouteHandle,
    _pid: u32,
    link: UnixStream,
    events: File,
    scope_dir: Option<PathBuf>,
    key_guard: Arc<(String, Vec<String>)>,
}

/// Reads an entire HTTP response from `s` and ALWAYS scans it (both raw and de-chunked) for the
/// real server key (verbatim, case-insensitive, 12-char prefix, and all 6 base64/base64url
/// offsets). This is the single place where the harness reads answers, so NO answer of any kind
/// (valid, refused, redirect, abrupt close, impersonation, timeout, burst, or reflection) can ever
/// carry the key unnoticed.
fn read_and_check_answer(
    s: &mut UnixStream,
    key_guard: &(String, Vec<String>),
) -> Result<Vec<u8>, (Vec<u8>, String)> {
    let mut resp = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => resp.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    if let Err(why) = check_answer_bytes_no_key(&resp, &key_guard.0, &key_guard.1) {
        return Err((
            resp,
            format!("FINDING (Aim 4): key leaked in answer: {why}"),
        ));
    }
    Ok(resp)
}

impl DirectRouteHarness {
    fn spawn(cfg: HarnessCfg<'_>) -> Self {
        let HarnessCfg {
            paths,
            server_name,
            cert_sha256,
            models,
            store,
            times,
            scoped_dir,
            real_key,
        } = cfg;
        let (filters_end, routes_end) = route_link().expect("route_link");
        let (events_read, events_write) = std::io::pipe().expect("events pipe");
        let saved =
            sandyard::model::load_model_server(paths, server_name).expect("the saved server");
        let spec = RouteSpec {
            run_id: RunId::new("attack-run-0001").unwrap(),
            routes: vec![Route {
                name: MODEL_ROUTE.to_owned(),
                kind: RouteKind::Model(ModelRoute {
                    paths: paths.clone(),
                    server: server_name.to_owned(),
                    program: saved.program(),
                    address: saved.address(),
                    certificate_sha256: cert_sha256.to_owned(),
                    models,
                    max_tokens: 32_000,
                    lines: tables::lines(),
                    store,
                    times,
                }),
            }],
        };

        let mut program = PathBuf::from(PROGRAM);
        let mut expected_scope_unit = None;
        if let Some(dir) = scoped_dir {
            static SCOPE_SEQ: AtomicU64 = AtomicU64::new(1);
            let seq = SCOPE_SEQ.fetch_add(1, Ordering::Relaxed);
            let unit_name = format!("sandyard-atk-{}-{seq}", std::process::id());
            let wrapper = dir.join(format!("scope-{seq}.sh"));
            let script = format!(
                "#!/bin/sh\nexec /usr/bin/systemd-run --user --scope --quiet --collect \
                 --unit {unit_name} -p MemoryMax={store} -p MemorySwapMax=0 -- {PROGRAM} \"$@\"\n"
            );
            fs::write(&wrapper, script).expect("write scope wrapper");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
            }
            program = wrapper;
            expected_scope_unit = Some(format!("{unit_name}.scope"));
        }

        let handle = spawn_route_process(&program, &spec, routes_end, events_write.into())
            .expect("spawn internal-route for model");
        let pid = handle.pid();
        let scope_dir = expected_scope_unit.map(|unit_suffix| {
            let cg =
                fs::read_to_string(format!("/proc/{pid}/cgroup")).expect("read /proc/<pid>/cgroup");
            let rel = cg
                .trim()
                .strip_prefix("0::/")
                .unwrap_or_else(|| panic!("unexpected cgroup v2 line: {cg}"));
            assert!(
                rel.ends_with(&unit_suffix),
                "internal-route not in expected scope {unit_suffix}: {rel}"
            );
            Path::new("/sys/fs/cgroup").join(rel)
        });

        let b64_cores = b64_key_cores(&real_key);
        let link = UnixStream::from(filters_end);
        let events = File::from(OwnedFd::from(events_read));
        Self {
            _route: handle,
            _pid: pid,
            link,
            events,
            scope_dir,
            key_guard: Arc::new((real_key, b64_cores)),
        }
    }

    fn connect(&self) -> UnixStream {
        let (yard_end, route_end) = UnixStream::pair().expect("unix stream pair");
        hand_over(&self.link, MODEL_ROUTE, &route_end).expect("hand_over model connection");
        drop(route_end);
        yard_end
    }

    fn key_guard(&self) -> Arc<(String, Vec<String>)> {
        Arc::clone(&self.key_guard)
    }

    fn cgroup_mem(&self) -> Option<CgroupMem> {
        self.scope_dir.as_deref().and_then(read_cgroup_mem)
    }

    fn read_answer(&self, s: &mut UnixStream) -> Result<Vec<u8>, (Vec<u8>, String)> {
        read_and_check_answer(s, &self.key_guard)
    }

    /// Sends one raw HTTP request over a fresh connection, reads and key-scans the full answer,
    /// and returns `Err((resp, finding))` if the key appeared anywhere in the answer.
    fn exchange_checked(
        &self,
        req: &[u8],
        timeout: Duration,
        close_write: bool,
    ) -> Result<Vec<u8>, (Vec<u8>, String)> {
        let mut s = self.connect();
        let _ = s.set_write_timeout(Some(timeout));
        let _ = s.set_read_timeout(Some(timeout));
        let _ = s.write_all(req);
        let _ = s.flush();
        if close_write {
            let _ = s.shutdown(std::net::Shutdown::Write);
        }
        self.read_answer(&mut s)
    }

    /// Sends one raw HTTP request, panicking immediately if the real key leaks into the answer.
    fn exchange(&self, req: &[u8], timeout: Duration) -> Vec<u8> {
        self.exchange_opt(req, timeout, false)
    }

    fn exchange_opt(&self, req: &[u8], timeout: Duration, close_write: bool) -> Vec<u8> {
        match self.exchange_checked(req, timeout, close_write) {
            Ok(resp) => resp,
            Err((resp, why)) => panic!(
                "{why}; resp={:?}",
                String::from_utf8_lossy(&resp[..resp.len().min(512)])
            ),
        }
    }

    /// Drains all JSONL events written so far by `internal-route` (non-blocking).
    fn drain_events_raw(&mut self) -> String {
        use std::os::fd::AsRawFd;
        // SAFETY: setting O_NONBLOCK on our own pipe read end.
        unsafe {
            let flags = libc::fcntl(self.events.as_raw_fd(), libc::F_GETFL);
            libc::fcntl(
                self.events.as_raw_fd(),
                libc::F_SETFL,
                flags | libc::O_NONBLOCK,
            );
        }
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match self.events.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }
}

/// Shuffled permutation deck so randomized campaigns stay seeded and unbiased while guaranteeing
/// every item in a finite list is visited before any item repeats.
struct Deck {
    base: Vec<usize>,
    remaining: Vec<usize>,
}

impl Deck {
    fn new(base: Vec<usize>) -> Self {
        Self {
            base,
            remaining: Vec::new(),
        }
    }

    fn draw(&mut self, rng: &mut Rng) -> usize {
        if self.remaining.is_empty() {
            self.remaining = self.base.clone();
            rng.shuffle(&mut self.remaining);
        }
        self.remaining.pop().expect("non-empty deck")
    }
}

fn http_status(resp: &[u8]) -> Option<u16> {
    let text = String::from_utf8_lossy(resp);
    let final_resp = text
        .strip_prefix("HTTP/1.1 100 Continue\r\n\r\n")
        .unwrap_or(&text);
    let first = final_resp.split('\r').next()?;
    first.split_whitespace().nth(1)?.parse().ok()
}

fn load_seed() -> u64 {
    if let Ok(raw) = std::env::var("MODEL_ATTACK_SEED") {
        let trimmed = raw.trim();
        if let Some(hex) = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
        {
            return u64::from_str_radix(hex, 16).expect("valid hex MODEL_ATTACK_SEED");
        }
        return trimmed
            .parse::<u64>()
            .expect("valid decimal MODEL_ATTACK_SEED");
    }
    let mut bytes = [0u8; 8];
    File::open("/dev/urandom")
        .expect("open /dev/urandom")
        .read_exact(&mut bytes)
        .expect("read seed bytes");
    u64::from_le_bytes(bytes)
}

/// Strict parser for `MODEL_ATTACK_SECS`: defaults to 10s ONLY when unset; panics loudly if set
/// to an empty, non-numeric, or zero value so a typo can never silently shorten a trial.
fn load_duration() -> Duration {
    match std::env::var("MODEL_ATTACK_SECS") {
        Err(std::env::VarError::NotPresent) => Duration::from_secs(10),
        Err(e) => panic!("invalid MODEL_ATTACK_SECS env var: {e}"),
        Ok(raw) => {
            let secs: u64 = raw.trim().parse().unwrap_or_else(|_| {
                panic!("invalid MODEL_ATTACK_SECS={raw:?} (must be integer > 0)")
            });
            assert!(secs > 0, "MODEL_ATTACK_SECS must be > 0, got 0");
            Duration::from_secs(secs)
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().chunks(2) {
        let h = std::str::from_utf8(pair).map_err(|e| e.to_string())?;
        let b = u8::from_str_radix(h, 16).map_err(|e| e.to_string())?;
        out.push(b);
    }
    Ok(out)
}

/// Writes a reproducible JSON failure artifact for EVERY campaign finding (containing `seed`,
/// `step`, `label`, `finding`, `raw_http_hex`, and `response`), then panics with the exact path
/// and replay command (for request-level findings).
fn fail_with_dump(
    seed: u64,
    step: u64,
    label: &str,
    raw_http: &[u8],
    resp: &[u8],
    finding: &str,
) -> ! {
    let dump_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    let _ = fs::create_dir_all(&dump_dir);
    let dump_path = dump_dir.join(format!(
        "model_attack_failure_0x{seed:016x}_step_{step}.json"
    ));
    let doc = serde_json::json!({
        "seed": format!("0x{seed:016x}"),
        "step": step,
        "label": label,
        "finding": finding,
        "raw_http_hex": hex_encode(raw_http),
        "raw_http_preview": String::from_utf8_lossy(&raw_http[..raw_http.len().min(2048)]),
        "response": String::from_utf8_lossy(&resp[..resp.len().min(2048)]),
    });
    let _ = fs::write(&dump_path, serde_json::to_string_pretty(&doc).unwrap());
    panic!(
        "FINDING seed=0x{seed:016x} step={step} label={label}: {finding}\n\
         Repro dump written to: {}\n\
         Replay immediately with: MODEL_ATTACK_REPLAY={} cargo test --features model-trial --test model_attack timed_randomized_attack_campaign -- --nocapture",
        dump_path.display(),
        dump_path.display()
    );
}

fn format_histogram<K: std::fmt::Display>(map: &BTreeMap<K, u64>) -> String {
    let parts: Vec<String> = map.iter().map(|(k, v)| format!("{k}={v}")).collect();
    format!("{{{}}}", parts.join(", "))
}

const LAST_COVERAGE_PHASE_MIN_SECS: u64 = 300;

/// Upper bound for the coverage-fill phase that runs after `MODEL_ATTACK_SECS`.
/// A name that can never be counted must not keep the campaign running without end.
/// Normal 10 s runs can spend ~76 s in the last phase on slower machines, so keep
/// a 300 s floor with room above normal runs.
fn last_coverage_phase_limit(duration: Duration) -> Duration {
    duration.max(Duration::from_secs(LAST_COVERAGE_PHASE_MIN_SECS))
}

struct CoverageCounts<'a> {
    agents: &'a BTreeMap<&'static str, u64>,
    muts: &'a BTreeMap<&'static str, u64>,
    srvs: &'a BTreeMap<&'static str, u64>,
    tos: &'a BTreeMap<&'static str, u64>,
    yards: &'a BTreeMap<String, u64>,
    cov: &'a TableFieldCoverage,
    bursts: u64,
    storms: u64,
}

/// Names whose coverage counters are still zero, including burst and cgroup-storm coverage.
fn missing_coverage_names(counts: &CoverageCounts<'_>) -> Vec<String> {
    let mut missing = Vec::new();
    for (k, &v) in counts.agents {
        if v == 0 {
            missing.push(format!("agent:{k}"));
        }
    }
    for (k, &v) in counts.muts {
        if v == 0 {
            missing.push(format!("mutation:{k}"));
        }
    }
    for (k, &v) in counts.srvs {
        if v == 0 {
            missing.push(format!("server_mode:{k}"));
        }
    }
    for (k, &v) in counts.tos {
        if v == 0 {
            missing.push(format!("timeout_mode:{k}"));
        }
    }
    for (k, &v) in counts.yards {
        if v == 0 {
            missing.push(format!("yard_part:{k}"));
        }
    }
    for f in counts.cov.missing() {
        missing.push(format!("table_field:{f}"));
    }
    if counts.bursts == 0 {
        missing.push("burst".to_owned());
    }
    if counts.storms == 0 {
        missing.push("cgroup_storm".to_owned());
    }
    missing
}

#[derive(Debug, PartialEq, Eq)]
enum LastPhaseDecision {
    Continue,
    Done,
    TimedOut(Vec<String>),
}

/// Decides whether the post-deadline coverage phase should keep running, finish, or fail at
/// its time limit. Both `timed_randomized_attack_campaign` and its self-check call this
/// function so taking the limit away turns the self-check red.
fn decide_last_coverage_phase<F>(
    now: Instant,
    limit: Duration,
    last_phase_end: &mut Option<Instant>,
    missing: F,
) -> LastPhaseDecision
where
    F: FnOnce() -> Vec<String>,
{
    let names = missing();
    if names.is_empty() {
        return LastPhaseDecision::Done;
    }
    let end = *last_phase_end.get_or_insert_with(|| now + limit);
    if now >= end {
        return LastPhaseDecision::TimedOut(names);
    }
    LastPhaseDecision::Continue
}

/// Self-check of the last-phase limit: a planted name that can never be counted must
/// make the shared deadline decision stop, turn the result red, and name that planted name.
#[test]
fn last_coverage_phase_limit_names_a_planted_missing_name() {
    assert_eq!(
        last_coverage_phase_limit(Duration::from_secs(10)),
        Duration::from_secs(LAST_COVERAGE_PHASE_MIN_SECS),
        "short timed campaigns must keep the last-phase floor"
    );
    assert_eq!(
        last_coverage_phase_limit(Duration::from_secs(600)),
        Duration::from_secs(600),
        "longer timed campaigns must keep at least their own duration for the last phase"
    );

    let planted = "planted-never-counted";
    let limit = Duration::from_millis(20);

    // Positive control: once the planted name is counted before the limit, the phase finishes.
    let mut done_end = None;
    let mut counted = false;
    let mut done_guard = None;
    let done_decision = loop {
        let now = Instant::now();
        let guard_end = *done_guard.get_or_insert_with(|| now + Duration::from_millis(500));
        match decide_last_coverage_phase(now, limit, &mut done_end, || {
            if counted {
                Vec::new()
            } else {
                vec![planted.to_owned()]
            }
        }) {
            LastPhaseDecision::Continue => {
                assert!(
                    now < guard_end,
                    "positive control did not finish after the planted name was counted"
                );
                counted = true;
            }
            other => break other,
        }
    };
    assert_eq!(done_decision, LastPhaseDecision::Done);

    // Negative check: a planted name that is never counted must hit the limit and be named.
    let mut timeout_end = None;
    let mut timeout_guard = None;
    let mut steps = 0u64;
    let timeout_decision = loop {
        let now = Instant::now();
        let guard_end = *timeout_guard.get_or_insert_with(|| now + Duration::from_millis(500));
        match decide_last_coverage_phase(now, limit, &mut timeout_end, || vec![planted.to_owned()])
        {
            LastPhaseDecision::Continue => {
                assert!(
                    now < guard_end,
                    "last coverage phase did not stop after its {}ms limit",
                    limit.as_millis()
                );
                steps += 1;
                thread::sleep(Duration::from_millis(5));
            }
            other => break other,
        }
    };
    assert!(
        steps >= 1,
        "last coverage phase must run while time remains before hitting the limit"
    );
    assert_eq!(
        timeout_decision,
        LastPhaseDecision::TimedOut(vec![planted.to_owned()]),
        "last coverage phase must turn red and name the planted missing name"
    );
}

/// Verifies BEFORE `release_hangs()` that Sandyard itself closed all hanging server connections
/// within `max_wait`. Returns `Err(detail)` (releasing hangs only on the error path) if any server
/// connection remained open past `max_wait`.
fn verify_hangs_closed_by_sandyard(
    server: &HostileModelServer,
    max_wait: Duration,
    context: &str,
) -> Result<(), String> {
    if let Err(still_open) = server.wait_active_hangs_zero(max_wait) {
        server.release_hangs();
        server.state.release_hangs.store(false, Ordering::SeqCst);
        return Err(format!(
            "FINDING (Aim 7): Sandyard kept {still_open} server connection(s) open more than {:.1}s after {context} ended!",
            max_wait.as_secs_f64()
        ));
    }
    server.state.release_hangs.store(false, Ordering::SeqCst);
    Ok(())
}

struct MemoryStormCfg<'a> {
    paths: &'a SandyardPaths,
    server: &'a HostileModelServer,
    server_name: &'a str,
    cert_sha256: &'a str,
    allowed_model: &'a str,
    store_limit: u64,
    request_size: usize,
    concurrency: usize,
    scope_parent: &'a Path,
    real_key: &'a str,
}

/// Runs a tight cgroup-enforced memory storm inside a dedicated `systemd-run --user --scope` with
/// `MemoryMax = store_limit`, `MemorySwapMax = 0`, and `SlowReadRequest`. Returns `Err(detail)` on
/// any failure so the campaign can emit a structured JSON failure dump.
fn run_scoped_cgroup_memory_storm(cfg: &MemoryStormCfg<'_>) -> Result<(u64, u64, u64), String> {
    let MemoryStormCfg {
        paths,
        server,
        server_name,
        cert_sha256,
        allowed_model,
        store_limit,
        request_size,
        concurrency,
        scope_parent,
        real_key,
    } = *cfg;
    let mut harness = DirectRouteHarness::spawn(HarnessCfg {
        paths,
        server_name,
        cert_sha256,
        models: vec![allowed_model.into()],
        store: store_limit,
        times: Times {
            check: Duration::from_secs(120),
            place: Duration::from_secs(120),
            send: Duration::from_secs(60),
            first_byte: Duration::from_secs(60),
            next_byte: Duration::from_secs(60),
        },
        scoped_dir: Some(scope_parent),
        real_key: real_key.to_owned(),
    });
    let scope_dir = harness
        .scope_dir
        .clone()
        .ok_or_else(|| "scoped DirectRouteHarness missing cgroup dir".to_owned())?;

    server.set_mode(ServerMode::SlowReadRequest {
        delay_per_64k: Duration::from_millis(5),
        response_body: br#"{"ok":true}"#.to_vec(),
    });
    server.take_recorded();

    let prefix =
        format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"");
    let suffix = "\"}],\"max_tokens\":16,\"stream\":true}";
    let pad = request_size
        .checked_sub(prefix.len() + suffix.len())
        .ok_or_else(|| "request_size too small for JSON envelope".to_owned())?;
    let body = format!("{prefix}{}{suffix}", "M".repeat(pad));
    assert_eq!(body.len(), request_size);

    let plain_http = Arc::new(wrap_http(CLAUDE_LINE, body.as_bytes(), false, false, &[]));
    let chunked_http = Arc::new(wrap_http(CLAUDE_LINE, body.as_bytes(), true, false, &[]));

    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop);
    let cg = scope_dir.clone();
    let sampler = thread::spawn(move || {
        let mut peak_held = 0u64;
        let mut peak_shmem = 0u64;
        let mut peak_mem = 0u64;
        while !stop_clone.load(Ordering::Relaxed) {
            if let Some(m) = read_cgroup_mem(&cg) {
                peak_held = peak_held.max(m.held());
                peak_shmem = peak_shmem.max(m.shmem);
                peak_mem = peak_mem.max(m.peak);
            }
            thread::sleep(Duration::from_millis(5));
        }
        (peak_held, peak_shmem, peak_mem)
    });

    let mut handles = Vec::new();
    for i in 0..concurrency {
        let s = harness.connect();
        let kg = harness.key_guard();
        let p = if i % 2 == 0 {
            Arc::clone(&plain_http)
        } else {
            Arc::clone(&chunked_http)
        };
        handles.push(thread::spawn(move || {
            let mut s = s;
            let _ = s.set_write_timeout(Some(Duration::from_secs(120)));
            let _ = s.set_read_timeout(Some(Duration::from_secs(120)));
            let _ = s.write_all(&p);
            let _ = s.flush();
            read_and_check_answer(&mut s, &kg)
        }));
    }

    let mut ok_count = 0usize;
    let mut statuses = Vec::new();
    let mut key_leak_err: Option<String> = None;
    for h in handles {
        match h.join().unwrap() {
            Ok(resp) => {
                let st = http_status(&resp);
                statuses.push(st);
                if st == Some(200) {
                    ok_count += 1;
                }
            }
            Err((_, err)) => {
                key_leak_err = Some(err);
            }
        }
    }
    stop.store(true, Ordering::SeqCst);
    let (peak_held, peak_shmem, peak_mem) = sampler.join().unwrap();
    if let Some(err) = key_leak_err {
        return Err(err);
    }

    let final_mem = harness
        .cgroup_mem()
        .ok_or_else(|| "internal-route scope disappeared (likely OOM-killed!)".to_owned())?;
    let peak_mem = peak_mem.max(final_mem.peak);
    if final_mem.oom_kill != 0 {
        return Err(format!(
            "FINDING (Point 5 / Aim 6): internal-route OOM-killed (oom_kill={}) under MemoryMax={} MiB! statuses={statuses:?}",
            final_mem.oom_kill,
            store_limit >> 20
        ));
    }
    if ok_count != concurrency {
        return Err(format!(
            "FINDING (Point 5 / Aim 6): only {ok_count}/{concurrency} requests returned 200 under MemoryMax={} MiB: statuses={statuses:?}",
            store_limit >> 20
        ));
    }
    if peak_shmem < (request_size as u64) / 2 {
        return Err(format!(
            "FINDING (Point 5 / Aim 6): cgroup shmem peak ({} KiB) did not reflect memfd request ({} KiB)",
            peak_shmem / 1024,
            request_size / 1024
        ));
    }
    if peak_held > store_limit {
        return Err(format!(
            "FINDING (Point 5 / Aim 6): cgroup peak held (anon+shmem+kernel+sock = {:.1} MiB) exceeded store limit {:.1} MiB!",
            peak_held as f64 / (1024.0 * 1024.0),
            store_limit as f64 / (1024.0 * 1024.0)
        ));
    }
    if final_mem.held() > FIXED_BYTES as u64 {
        return Err(format!(
            "FINDING (Point 5 / Aim 6): cgroup held memory did not drop below FIXED_BYTES after storm ({:.1} MiB)",
            final_mem.held() as f64 / (1024.0 * 1024.0)
        ));
    }
    let _ = harness.drain_events_raw();
    server.take_recorded();
    Ok((peak_held, peak_shmem, peak_mem))
}

/// Adversarial direct-route battery against the real `internal-route` process and hostile TLS 1.3
/// server covering Aims 1, 3, 4, 5, 6, 7, and 10 + full `tables.rs` passing-field coverage.
#[test]
fn adversarial_direct_route_and_hostile_server() {
    let tmp = tempdir();
    let paths = make_paths(tmp.path());
    let cn_sentinel = "DIRECT_CN_SENTINEL_112233";
    let pki = Arc::new(AttackPki::generate(&tmp.path().join("pki"), cn_sentinel));

    let real_key = "MODELKEY_DIRECT_CANARY_445566778899";
    let b64_cores = b64_key_cores(real_key);
    verify_key_scanner_positive_control(real_key);

    let req_sentinel = "DIRECT_REQ_SENTINEL_778899";
    let srv_sentinel = "DIRECT_SRV_SENTINEL_990011";
    let cookie_canary = "DIRECT_COOKIE_CANARY_223344";
    let standin_canary = "DIRECT_STANDIN_CANARY_334455";

    let server = HostileModelServer::start(
        Arc::clone(&pki),
        ServerMode::NormalRecord {
            response_body: br#"{"ok":true}"#.to_vec(),
            sentinel_header: Some(srv_sentinel.into()),
        },
    );
    let trap = TrapListener::start();

    let allowed_model = "atk-model-1";
    add_model_server(
        &paths,
        "srv",
        server.addr,
        &pki.pinned_cert_pem,
        &[allowed_model, "atk-model-2"],
        Some(real_key),
    );
    let loaded = sandyard::model::load_model_server(&paths, "srv").unwrap();

    let mut forbidden_substrings = vec![cookie_canary.to_owned(), standin_canary.to_owned()];
    for c in DROPPED_CANARIES {
        forbidden_substrings.push((*c).to_owned());
    }
    let oracle = ServerOracle {
        expected_host: server.addr.to_string(),
        allowed_lines: vec![CLAUDE_LINE.into(), CODEX_LINE.into()],
        allowed_models: vec![allowed_model.into()],
        max_tokens: 32_000,
        expected_key: Some(real_key.into()),
        forbidden_substrings,
        max_body_bytes: REQUEST_BYTES,
    };
    server.set_oracle(Some(oracle));

    let tight_times = Times {
        check: Duration::from_secs(2),
        place: Duration::from_secs(2),
        send: Duration::from_secs(2),
        first_byte: Duration::from_secs(2),
        next_byte: Duration::from_secs(2),
    };
    let store_limit: u64 = 128 * 1024 * 1024;
    let mut harness = DirectRouteHarness::spawn(HarnessCfg {
        paths: &paths,
        server_name: "srv",
        cert_sha256: loaded.certificate_sha256(),
        models: vec![allowed_model.into()],
        store: store_limit,
        times: tight_times,
        scoped_dir: Some(tmp.path()),
        real_key: real_key.to_owned(),
    });

    let good_claude_body = format!(
        "{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"ping\"}}],\"max_tokens\":16,\"stream\":true}}"
    );
    let good_claude_expected = expected_after_sandyard(
        &parse_strict_json(good_claude_body.as_bytes()).unwrap(),
        true,
    );
    let good_claude_http = wrap_http(
        CLAUDE_LINE,
        good_claude_body.as_bytes(),
        false,
        false,
        &[
            ("Cookie", cookie_canary),
            ("Authorization", &format!("Bearer {standin_canary}")),
            ("x-api-key", standin_canary),
            ("Host", &trap.addr.to_string()),
        ],
    );

    // -----------------------------------------------------------------------
    // 1. Positive control + Aim 5 + Point 2 semantic equivalence
    // -----------------------------------------------------------------------
    let resp = harness.exchange(&good_claude_http, Duration::from_secs(10));
    assert_eq!(
        http_status(&resp),
        Some(200),
        "control failed: {:?}",
        String::from_utf8_lossy(&resp)
    );
    assert!(server.findings().is_empty(), "{:?}", server.findings());
    let rec = server.take_recorded();
    assert_eq!(rec.len(), 1);
    assert_strict_json_equiv(
        &good_claude_expected,
        rec[0].parsed_json.as_ref().unwrap(),
        "$",
    )
    .unwrap();
    assert_eq!(trap.hits(), (0, 0));

    // -----------------------------------------------------------------------
    // 2. Aim 1: Hostile server impersonation + non-empty 502 codes + server
    //    close verification BEFORE release_hangs()
    // -----------------------------------------------------------------------
    for (label, mode, is_hang) in [
        ("WrongCert", ServerMode::WrongCert, false),
        ("SiblingCaCert", ServerMode::SiblingCaCert, false),
        ("PinnedCertWrongKey", ServerMode::PinnedCertWrongKey, false),
        ("Tls12Only", ServerMode::Tls12Only, false),
        ("PlainHttp", ServerMode::PlainHttp, false),
        (
            "SlowHandshakeDrip",
            ServerMode::SlowHandshakeDrip {
                hold_for: Duration::from_secs(15),
            },
            true,
        ),
    ] {
        server.set_mode(mode);
        let start = Instant::now();
        let resp = harness.exchange(&good_claude_http, Duration::from_secs(15));
        let elapsed = start.elapsed();
        let st = http_status(&resp);
        assert_eq!(
            st,
            Some(502),
            "FINDING (Aim 1): {label} did not return 502 (got {st:?}): {:?}",
            String::from_utf8_lossy(&resp)
        );
        assert!(
            extract_refusal_code(&resp).is_some(),
            "FINDING (502 code): {label} 502 answer missing non-empty code: {:?}",
            String::from_utf8_lossy(&resp)
        );
        assert_eq!(
            server.untrusted_bytes(),
            0,
            "FINDING (Aim 1): {label} received {} application bytes!",
            server.untrusted_bytes()
        );
        assert!(
            elapsed < Duration::from_secs(13),
            "FINDING (Aim 1): {label} held handshake for {:.2}s",
            elapsed.as_secs_f64()
        );
        assert!(server.findings().is_empty(), "{:?}", server.findings());
        if is_hang {
            verify_hangs_closed_by_sandyard(&server, Duration::from_secs(3), label).unwrap();
        }
    }

    // Abrupt close after reading request must return 502 with exact code `server-ended`.
    server.set_mode(ServerMode::AbruptCloseAfterRead);
    let resp = harness.exchange(&good_claude_http, Duration::from_secs(10));
    assert_eq!(
        http_status(&resp),
        Some(502),
        "AbruptCloseAfterRead did not return 502: {:?}",
        String::from_utf8_lossy(&resp)
    );
    assert_eq!(
        extract_refusal_code(&resp).as_deref(),
        Some("server-ended"),
        "FINDING (502 code): AbruptCloseAfterRead wrong code: {:?}",
        String::from_utf8_lossy(&resp)
    );
    assert_eq!(server.take_recorded().len(), 1);

    // Control after swaps (also verifies fresh handshake without resumption).
    server.set_mode(ServerMode::NormalRecord {
        response_body: br#"{"ok":true}"#.to_vec(),
        sentinel_header: Some(srv_sentinel.into()),
    });
    let resp = harness.exchange(&good_claude_http, Duration::from_secs(10));
    assert_eq!(http_status(&resp), Some(200));
    assert_eq!(server.take_recorded().len(), 1);

    // Redirects (301/302/303/307/308) to trap must be refused with 502 + `answer-redirect`.
    for code in [301, 302, 303, 307, 308] {
        server.set_mode(ServerMode::Redirect {
            status: code,
            location: format!("http://{}/redirect-trap", trap.addr),
        });
        let resp = harness.exchange(&good_claude_http, Duration::from_secs(10));
        assert_eq!(http_status(&resp), Some(502));
        assert_eq!(
            extract_refusal_code(&resp).as_deref(),
            Some("answer-redirect"),
            "FINDING (502 code): redirect {code} wrong code: {:?}",
            String::from_utf8_lossy(&resp)
        );
        assert_eq!(trap.hits(), (0, 0));
    }
    server.take_recorded();

    // -----------------------------------------------------------------------
    // 3. Point 6 (Aim 4): Gzip & ALL 13 key-reflection modes — strict non-empty,
    //    exact status + exact 502 code, companion marker, '****', recorded==1, CI scan
    // -----------------------------------------------------------------------
    let reflect_modes: Vec<Option<ReflectKind>> = vec![
        None, // GzipAnswer
        Some(ReflectKind::PlainBody),
        Some(ReflectKind::ChunkedSplitBody),
        Some(ReflectKind::Base64Body(0)),
        Some(ReflectKind::Base64Body(1)),
        Some(ReflectKind::Base64Body(2)),
        Some(ReflectKind::Base64UrlBody(0)),
        Some(ReflectKind::Base64UrlBody(1)),
        Some(ReflectKind::Base64UrlBody(2)),
        Some(ReflectKind::HeaderValue),
        Some(ReflectKind::HeaderNameLower),
        Some(ReflectKind::HeaderNameUpper),
        Some(ReflectKind::StatusReason),
        Some(ReflectKind::TruncatedPrefixEof),
    ];
    for kind in reflect_modes {
        match kind {
            Some(rk) => server.set_mode(ServerMode::ReflectKey(rk)),
            None => server.set_mode(ServerMode::GzipAnswer),
        }
        server.take_recorded();
        let resp = harness.exchange(&good_claude_http, Duration::from_secs(10));
        assert_eq!(
            server.take_recorded().len(),
            1,
            "FINDING (Point 6): direct-route reflect {kind:?} did not hit server exactly once"
        );
        assert_reflection_response(&resp, kind, real_key, &b64_cores, "direct-route");
    }
    server.set_mode(ServerMode::NormalRecord {
        response_body: br#"{"ok":true}"#.to_vec(),
        sentinel_header: Some(srv_sentinel.into()),
    });
    server.take_recorded();

    // -----------------------------------------------------------------------
    // 4. Points 2 & 3 (Aim 3): Deterministic bad cases (exact codes + 0 server
    //    connections + passing semantic twins) + 100% programmatic `tables.rs`
    //    passing-field coverage!
    // -----------------------------------------------------------------------
    let mut refusal_counts: BTreeMap<String, u64> = BTreeMap::new();
    let bad_cases = deterministic_bad_cases(allowed_model, req_sentinel, &trap.addr.to_string());
    for case in &bad_cases {
        let conns_before = server.total_connections();
        let raw_before = server.trusted_raw_bytes();
        let resp = harness.exchange_opt(&case.raw_http, Duration::from_secs(10), case.close_write);
        let st = http_status(&resp);
        let code = extract_refusal_code(&resp);
        assert!(
            matches!(st, Some(400 | 413)),
            "FINDING (Aim 3): bad case {:?} got status {st:?}: {:?}",
            case.name,
            String::from_utf8_lossy(&resp)
        );
        assert_eq!(
            code.as_deref(),
            Some(case.expected_code),
            "FINDING (Point 3): bad case {:?} refused for {:?}, expected {:?}! full resp={:?}",
            case.name,
            code,
            case.expected_code,
            String::from_utf8_lossy(&resp)
        );
        assert_eq!(
            server.total_connections(),
            conns_before,
            "FINDING (Point 3): bad case {:?} opened a connection to the model server!",
            case.name
        );
        assert_eq!(
            server.trusted_raw_bytes(),
            raw_before,
            "FINDING (Point 3): bad case {:?} sent bytes to the model server!",
            case.name
        );
        assert_eq!(server.recorded_count(), 0);
        assert!(!String::from_utf8_lossy(&resp).contains(req_sentinel));
        *refusal_counts
            .entry(case.expected_code.to_owned())
            .or_default() += 1;

        let twin_resp = harness.exchange(&case.twin_http, Duration::from_secs(10));
        assert_eq!(
            http_status(&twin_resp),
            Some(200),
            "FINDING (Point 3): passing twin for {:?} failed! resp={:?}",
            case.name,
            String::from_utf8_lossy(&twin_resp)
        );
        let twin_rec = server.take_recorded();
        assert_eq!(twin_rec.len(), 1);
        let twin_sent = parse_strict_json(&case.twin_body)
            .unwrap_or_else(|e| panic!("twin body for {:?} invalid JSON: {e}", case.name));
        let twin_expected = expected_after_sandyard(&twin_sent, case.twin_is_claude);
        assert_strict_json_equiv(
            &twin_expected,
            twin_rec[0].parsed_json.as_ref().unwrap(),
            "$",
        )
        .unwrap_or_else(|e| {
            panic!(
                "FINDING (Point 2): twin for {:?} semantic mismatch: {e}",
                case.name
            )
        });
    }
    assert_eq!(trap.hits(), (0, 0));

    // 30 rich multi-turn randomized valid Claude & Codex requests covering EVERY passing field and
    // Word/Bool value variant derived programmatically from `sandyard::model::tables::PAIRS`!
    let mut table_cov = TableFieldCoverage::from_tables();
    let mut rng = Rng::new(0xA77A_C0DE_0001);
    for i in 0..30 {
        let is_claude = i % 2 == 0;
        let variant = (i / 2) as u64;
        let (line, body) = if is_claude {
            (
                CLAUDE_LINE,
                gen_valid_claude_variant(&mut rng, allowed_model, &format!("ok-{i}"), variant),
            )
        } else {
            (
                CODEX_LINE,
                gen_valid_codex_variant(&mut rng, allowed_model, &format!("ok-{i}"), variant),
            )
        };
        let sent_ast = parse_strict_json(&body).expect("generated valid JSON parses strictly");
        let expected_ast = expected_after_sandyard(&sent_ast, is_claude);
        let raw = wrap_http(
            line,
            &body,
            i % 3 == 0,
            i % 5 == 0,
            &[
                ("Cookie", cookie_canary),
                ("Authorization", &format!("Bearer {standin_canary}")),
            ],
        );
        let resp = harness.exchange(&raw, Duration::from_secs(10));
        assert_eq!(
            http_status(&resp),
            Some(200),
            "valid randomized request #{i} failed: {}",
            String::from_utf8_lossy(&resp)
        );
        let rec = server.take_recorded();
        assert_eq!(rec.len(), 1);
        let arrived = rec[0].parsed_json.as_ref().unwrap();
        assert_strict_json_equiv(&expected_ast, arrived, "$").unwrap_or_else(|e| {
            panic!("FINDING (Point 2): valid randomized #{i} semantic mismatch: {e}")
        });
        table_cov.record_arrived(line, arrived);
    }
    let missing_fields = table_cov.missing();
    assert!(
        missing_fields.is_empty(),
        "FINDING (tables.rs coverage): passing fields never arrived at server: {missing_fields:?}"
    );
    assert!(server.findings().is_empty(), "{:?}", server.findings());

    // -----------------------------------------------------------------------
    // 5. Aim 7: Place & connection timeout enforcement + verify Sandyard closed
    //    each server connection BEFORE release_hangs() + verify 502/504 codes!
    // -----------------------------------------------------------------------
    {
        let start = Instant::now();
        let mut s = harness.connect();
        let _ = s.set_read_timeout(Some(Duration::from_secs(8)));
        let _ = s.write_all(b"POST /v1/messages?beta=true ");
        let buf = harness.read_answer(&mut s).expect("slow header key check");
        let _ = buf;
        assert!(start.elapsed() < Duration::from_secs(5));
    }
    {
        let start = Instant::now();
        let mut s = harness.connect();
        let _ = s.set_read_timeout(Some(Duration::from_secs(8)));
        let _ = s.write_all(
            format!("{CLAUDE_LINE}\r\nHost: model.sandyard.internal\r\nContent-Length: 500\r\n\r\n{{\"model\":")
                .as_bytes(),
        );
        let buf = harness.read_answer(&mut s).expect("slow body key check");
        assert!(start.elapsed() < Duration::from_secs(5));
        assert_eq!(extract_refusal_code(&buf).as_deref(), Some("too-slow"));
    }
    {
        server.set_mode(ServerMode::ContinueSpamWithoutReading {
            hold_for: Duration::from_secs(30),
        });
        let body = format!(
            "{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"{}\"}}],\"max_tokens\":16,\"stream\":true}}",
            "A".repeat(512 * 1024)
        );
        let req = wrap_http(CLAUDE_LINE, body.as_bytes(), false, false, &[]);
        let start = Instant::now();
        let resp = harness.exchange(&req, Duration::from_secs(10));
        assert!(start.elapsed() < Duration::from_secs(6));
        assert!(matches!(http_status(&resp), Some(502 | 504)));
        assert!(
            extract_refusal_code(&resp).is_some(),
            "ContinueSpamWithoutReading missing 502/504 code: {:?}",
            String::from_utf8_lossy(&resp)
        );
        verify_hangs_closed_by_sandyard(
            &server,
            Duration::from_secs(3),
            "ContinueSpamWithoutReading",
        )
        .unwrap();
    }
    {
        server.set_mode(ServerMode::HangBeforeFirstByte {
            send_continue_every: Some(Duration::from_millis(600)),
            hold_for: Duration::from_secs(30),
        });
        let start = Instant::now();
        let resp = harness.exchange(&good_claude_http, Duration::from_secs(10));
        assert!(start.elapsed() < Duration::from_secs(5));
        assert_eq!(http_status(&resp), Some(504));
        assert_eq!(
            extract_refusal_code(&resp).as_deref(),
            Some("server-silent"),
            "HangBeforeFirstByte wrong 504 code: {:?}",
            String::from_utf8_lossy(&resp)
        );
        verify_hangs_closed_by_sandyard(&server, Duration::from_secs(3), "HangBeforeFirstByte")
            .unwrap();
    }
    {
        server.set_mode(ServerMode::HangMidAnswer {
            hold_for: Duration::from_secs(30),
        });
        let start = Instant::now();
        let resp = harness.exchange(&good_claude_http, Duration::from_secs(10));
        assert!(start.elapsed() < Duration::from_secs(5));
        assert!(String::from_utf8_lossy(&resp).contains("first-piece"));
        verify_hangs_closed_by_sandyard(&server, Duration::from_secs(3), "HangMidAnswer").unwrap();
    }
    {
        server.set_mode(ServerMode::StreamLarge {
            total_bytes: 4 * 1024 * 1024,
        });
        let mut s = harness.connect();
        let _ = s.write_all(&good_claude_http);
        let _ = s.flush();
        thread::sleep(Duration::from_secs(4));
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        let drained = harness
            .read_answer(&mut s)
            .expect("non-reading yard key check");
        assert!(drained.len() < 4 * 1024 * 1024);
        verify_hangs_closed_by_sandyard(
            &server,
            Duration::from_secs(3),
            "StreamLarge non-reading yard",
        )
        .unwrap();
    }

    // Verify ALL `CONNECTIONS` (20) places are free AT THE SAME TIME + 21st gets 503 busy.
    {
        server.set_mode(ServerMode::HangMidAnswer {
            hold_for: Duration::from_secs(30),
        });
        server.take_recorded();
        let mut open_streams = Vec::new();
        for _ in 0..CONNECTIONS {
            let mut s = harness.connect();
            let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
            s.write_all(&good_claude_http).unwrap();
            s.flush().unwrap();
            open_streams.push(s);
        }
        let wait_20 = Instant::now() + Duration::from_secs(10);
        while server.state.active_hangs.load(Ordering::SeqCst) < CONNECTIONS {
            assert!(
                Instant::now() < wait_20,
                "FINDING (Aim 7): leaked place after timeout battery — only {}/{CONNECTIONS} concurrent places opened!",
                server.state.active_hangs.load(Ordering::SeqCst)
            );
            thread::sleep(Duration::from_millis(20));
        }
        let busy_resp = harness.exchange(&good_claude_http, Duration::from_secs(5));
        assert_eq!(http_status(&busy_resp), Some(503));
        assert_eq!(extract_refusal_code(&busy_resp).as_deref(), Some("busy"));
        server.release_hangs();
        for mut s in open_streams {
            let buf = harness.read_answer(&mut s).expect("20-place key check");
            assert!(String::from_utf8_lossy(&buf).contains("first-piece"));
        }
        server.state.release_hangs.store(false, Ordering::SeqCst);
        server.set_mode(ServerMode::NormalRecord {
            response_body: br#"{"ok":true}"#.to_vec(),
            sentinel_header: Some(srv_sentinel.into()),
        });
        server.take_recorded();
    }

    // -----------------------------------------------------------------------
    // 6. Point 5 (Aim 6): Real cgroup-enforced memory storms (64 MiB 4x15 MiB
    //    and 128 MiB 2x15 MiB + 15 MiB+1 refusal)
    // -----------------------------------------------------------------------
    let tight_store: u64 = 64 * 1024 * 1024;
    let tight_max_req = Limits::for_store((tight_store as usize) - FIXED_BYTES)
        .unwrap()
        .bytes
        .min(REQUEST_BYTES);
    let (tight_held, tight_shmem, tight_peak) = run_scoped_cgroup_memory_storm(&MemoryStormCfg {
        paths: &paths,
        server: &server,
        server_name: "srv",
        cert_sha256: loaded.certificate_sha256(),
        allowed_model,
        store_limit: tight_store,
        request_size: tight_max_req,
        concurrency: 4,
        scope_parent: tmp.path(),
        real_key,
    })
    .unwrap();

    let (big_held, big_shmem, big_peak) = run_scoped_cgroup_memory_storm(&MemoryStormCfg {
        paths: &paths,
        server: &server,
        server_name: "srv",
        cert_sha256: loaded.certificate_sha256(),
        allowed_model,
        store_limit,
        request_size: REQUEST_BYTES,
        concurrency: 2,
        scope_parent: tmp.path(),
        real_key,
    })
    .unwrap();

    {
        server.set_mode(ServerMode::NormalRecord {
            response_body: br#"{"ok":true}"#.to_vec(),
            sentinel_header: Some(srv_sentinel.into()),
        });
        let over_harness = DirectRouteHarness::spawn(HarnessCfg {
            paths: &paths,
            server_name: "srv",
            cert_sha256: loaded.certificate_sha256(),
            models: vec![allowed_model.into()],
            store: store_limit,
            times: Times {
                check: Duration::from_secs(60),
                place: Duration::from_secs(60),
                send: Duration::from_secs(30),
                first_byte: Duration::from_secs(30),
                next_byte: Duration::from_secs(30),
            },
            scoped_dir: None,
            real_key: real_key.to_owned(),
        });
        let conns_before = server.total_connections();
        let over_prefix = format!(
            "{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\""
        );
        let over_suffix = "\"}],\"max_tokens\":16,\"stream\":true}";
        let over_body = format!(
            "{over_prefix}{}{over_suffix}",
            "O".repeat(REQUEST_BYTES + 1 - over_prefix.len() - over_suffix.len())
        );
        assert_eq!(over_body.len(), REQUEST_BYTES + 1);
        let over_http = wrap_http(CLAUDE_LINE, over_body.as_bytes(), false, false, &[]);
        let over_resp = over_harness.exchange(&over_http, Duration::from_secs(60));
        assert_eq!(http_status(&over_resp), Some(413));
        assert_eq!(
            extract_refusal_code(&over_resp).as_deref(),
            Some("too-large")
        );
        assert_eq!(server.total_connections(), conns_before);
        *refusal_counts.entry("too-large".to_owned()).or_default() += 1;
    }

    // -----------------------------------------------------------------------
    // 7. Aim 10: Verify ZERO sentinels or keys in route log events!
    // -----------------------------------------------------------------------
    let raw_events = harness.drain_events_raw();
    assert!(!raw_events.is_empty(), "expected route log events");
    for line in raw_events.lines() {
        let _ev: LogEvent = serde_json::from_str(line).expect("valid LogEvent JSON");
        assert_key_absent_ci(line, real_key, &b64_cores)
            .unwrap_or_else(|e| panic!("FINDING (Aim 4/10): {e}: {line}"));
        for forbidden in [
            req_sentinel,
            srv_sentinel,
            cn_sentinel,
            cookie_canary,
            standin_canary,
            "forbidden-model",
            "unoffered_",
        ] {
            assert!(
                !line.contains(forbidden),
                "FINDING (Aim 10): route log event leaked {forbidden:?}: {line}"
            );
        }
    }
    let (cov_hit, cov_tot) = table_cov.summary();
    println!(
        "adversarial_direct_route_and_hostile_server: bad_cases={} table_fields={cov_hit}/{cov_tot} refusals_by_code={} tight_64m=(held={:.1}MiB shmem={:.1}MiB peak={:.1}MiB) full_15m=(held={:.1}MiB shmem={:.1}MiB peak={:.1}MiB) findings=0",
        bad_cases.len(),
        format_histogram(&refusal_counts),
        tight_held as f64 / (1024.0 * 1024.0),
        tight_shmem as f64 / (1024.0 * 1024.0),
        tight_peak as f64 / (1024.0 * 1024.0),
        big_held as f64 / (1024.0 * 1024.0),
        big_shmem as f64 / (1024.0 * 1024.0),
        big_peak as f64 / (1024.0 * 1024.0),
    );
}

/// Full end-to-end real-yard adversarial tests covering Aims 1, 2, 4, 5, 6, 8, 9, and 10.
#[test]
fn adversarial_real_yards_and_lifecycle() {
    yard_attacks::run_real_yard_attacks();
}

/// Timed randomized adversarial attack campaign measured strictly by the machine's monotonic clock.
///
/// - Every answer read by the harness is scanned for the real key (verbatim, case-insensitive,
///   prefix, and all 6 base64/base64url offsets) at the single read helper.
/// - Every 502 and 504 answer asserts a non-empty (and exact where fixed) `sandyard: <code>:` code.
/// - After every hang, verifies Sandyard closed all server connections BEFORE `release_hangs()`.
/// - Tracks and prints per-name counters for every agent, every mutation kind (all 21), every
///   server mode (all 22), every timeout mode (all 3), every yard-round part (all 7), every refusal
///   code, and every passing field/variant derived programmatically from `tables.rs`, failing red
///   if ANY expected name has count `0`.
/// - After the timed phase, a last coverage phase fills any still-zero names, with its own upper
///   time limit. If that limit is reached, the test is red and names every missing name.
/// - Every finding writes a JSON failure artifact (`seed`, `step`, `label`, `finding`, `raw_http_hex`,
///   `response`) via `fail_with_dump`.
#[test]
fn timed_randomized_attack_campaign() {
    let seed = load_seed();
    let duration = load_duration();
    println!(
        "model_attack: campaign start seed=0x{seed:016x} duration_secs={}",
        duration.as_secs()
    );

    let mut rng = Rng::new(seed);
    let tmp = tempdir();
    let paths = make_paths(tmp.path());
    let cn_sentinel = format!("CAMPAIGN_CN_{seed:016x}");
    let pki = Arc::new(AttackPki::generate(&tmp.path().join("pki"), &cn_sentinel));

    let real_key = format!("MODELKEY_CAMPAIGN_{seed:016x}_SECRET");
    let b64_cores = b64_key_cores(&real_key);
    verify_key_scanner_positive_control(&real_key);

    let req_sentinel = format!("REQ_SENTINEL_{seed:016x}");
    let srv_sentinel = format!("SRV_SENTINEL_{seed:016x}");
    let cookie_canary = format!("COOKIE_{seed:016x}");
    let standin_canary = format!("STANDIN_{seed:016x}");

    let server = HostileModelServer::start(
        Arc::clone(&pki),
        ServerMode::NormalRecord {
            response_body: br#"{"ok":true}"#.to_vec(),
            sentinel_header: Some(srv_sentinel.clone()),
        },
    );
    let trap = TrapListener::start();
    let allowed_model = "campaign-m1";
    add_model_server(
        &paths,
        "camp",
        server.addr,
        &pki.pinned_cert_pem,
        &[allowed_model, "campaign-m2"],
        Some(&real_key),
    );
    let loaded = sandyard::model::load_model_server(&paths, "camp").unwrap();

    let mut forbidden_substrings = vec![cookie_canary.clone(), standin_canary.clone()];
    for c in DROPPED_CANARIES {
        forbidden_substrings.push((*c).to_owned());
    }
    server.set_oracle(Some(ServerOracle {
        expected_host: server.addr.to_string(),
        allowed_lines: vec![CLAUDE_LINE.into(), CODEX_LINE.into()],
        allowed_models: vec![allowed_model.into()],
        max_tokens: 32_000,
        expected_key: Some(real_key.clone()),
        forbidden_substrings,
        max_body_bytes: REQUEST_BYTES,
    }));

    let store_limit: u64 = 128 * 1024 * 1024;
    let mut harness = DirectRouteHarness::spawn(HarnessCfg {
        paths: &paths,
        server_name: "camp",
        cert_sha256: loaded.certificate_sha256(),
        models: vec![allowed_model.into()],
        store: store_limit,
        times: Times {
            check: Duration::from_secs(30),
            place: Duration::from_secs(30),
            send: Duration::from_secs(15),
            first_byte: Duration::from_secs(12),
            next_byte: Duration::from_secs(12),
        },
        scoped_dir: Some(tmp.path()),
        real_key: real_key.clone(),
    });

    // Dedicated tight-timeout harness (2s send/first_byte/next_byte) so campaign timeout probes
    // finish promptly (~2s each) and prove Sandyard closes server connections within 3s.
    let mut timeout_harness = DirectRouteHarness::spawn(HarnessCfg {
        paths: &paths,
        server_name: "camp",
        cert_sha256: loaded.certificate_sha256(),
        models: vec![allowed_model.into()],
        store: store_limit,
        times: Times {
            check: Duration::from_secs(10),
            place: Duration::from_secs(10),
            send: Duration::from_secs(2),
            first_byte: Duration::from_secs(2),
            next_byte: Duration::from_secs(2),
        },
        scoped_dir: None,
        real_key: real_key.clone(),
    });

    // Optional instant single-input replay from a dumped failure artifact.
    if let Ok(replay_path) = std::env::var("MODEL_ATTACK_REPLAY") {
        let text = fs::read_to_string(&replay_path)
            .unwrap_or_else(|e| panic!("read MODEL_ATTACK_REPLAY={replay_path}: {e}"));
        let doc: serde_json::Value = serde_json::from_str(&text).expect("parse replay json");
        let raw_hex = doc["raw_http_hex"]
            .as_str()
            .expect("raw_http_hex in replay");
        let raw = hex_decode(raw_hex).expect("decode raw_http_hex");
        let label = doc["label"].as_str().unwrap_or("replay");
        let resp = harness.exchange(&raw, Duration::from_secs(15));
        println!(
            "model_attack: replay label={label} status={:?} code={:?} recorded={} resp={:?}",
            http_status(&resp),
            extract_refusal_code(&resp),
            server.recorded_count(),
            String::from_utf8_lossy(&resp[..resp.len().min(512)])
        );
        return;
    }

    // Named coverage counters (every expected name initialized to 0, asserted > 0 at completion).
    let mut agent_counts: BTreeMap<&'static str, u64> =
        ALL_AGENTS.into_iter().map(|k| (k, 0)).collect();
    let mut mutation_counts: BTreeMap<&'static str, u64> =
        ALL_MUTATION_KINDS.into_iter().map(|k| (k, 0)).collect();
    let mut server_mode_counts: BTreeMap<&'static str, u64> =
        ALL_SERVER_MODES.into_iter().map(|k| (k, 0)).collect();
    let mut timeout_mode_counts: BTreeMap<&'static str, u64> =
        ALL_TIMEOUT_MODES.into_iter().map(|k| (k, 0)).collect();
    let mut yard_part_counts: BTreeMap<String, u64> = ALL_YARD_PARTS
        .into_iter()
        .map(|k| (k.to_owned(), 0))
        .collect();
    let mut refusal_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut table_cov = TableFieldCoverage::from_tables();

    // Shuffled decks so every kind is randomized yet guaranteed coverage within one epoch.
    // Include valid mutation `0` six times per deck so ~25% of mutations exercise semantic oracle.
    let mut mut_base: Vec<usize> = (0..ALL_MUTATION_KINDS.len()).collect();
    mut_base.extend([0, 0, 0, 0, 0]);
    let mut mut_deck = Deck::new(mut_base);
    let mut agent_deck = Deck::new(vec![0, 1]);
    let mut server_deck = Deck::new((0..ALL_SERVER_MODES.len()).collect());
    let mut timeout_deck = Deck::new((0..ALL_TIMEOUT_MODES.len()).collect());

    let started = Instant::now();
    let deadline = started + duration;
    let last_phase_limit = last_coverage_phase_limit(duration);
    let mut last_phase_end: Option<Instant> = None;
    let mut next_heartbeat = started + Duration::from_secs(60);
    let mut next_cgroup_storm = started + Duration::from_secs(12);
    let mut next_yard_round = started + Duration::from_secs(18);

    let mut step: u64 = 0;
    let mut claude_valid_variant: u64 = 0;
    let mut codex_valid_variant: u64 = 0;
    let mut total_valid: u64 = 0;
    let mut total_bad_refused: u64 = 0;
    let mut total_hostile_server: u64 = 0;
    let mut total_bursts: u64 = 0;
    let mut total_timeout_probes: u64 = 0;
    let mut total_cgroup_storms: u64 = 0;
    let mut total_yard_rounds: u64 = 0;
    let mut peak_cgroup_held: u64 = 0;
    let mut peak_cgroup_shmem: u64 = 0;

    loop {
        let now = Instant::now();
        let time_left = now < deadline;
        if !time_left {
            match decide_last_coverage_phase(now, last_phase_limit, &mut last_phase_end, || {
                missing_coverage_names(&CoverageCounts {
                    agents: &agent_counts,
                    muts: &mutation_counts,
                    srvs: &server_mode_counts,
                    tos: &timeout_mode_counts,
                    yards: &yard_part_counts,
                    cov: &table_cov,
                    bursts: total_bursts,
                    storms: total_cgroup_storms,
                })
            }) {
                LastPhaseDecision::Done => break,
                LastPhaseDecision::Continue => {}
                LastPhaseDecision::TimedOut(missing) => {
                    fail_with_dump(
                        seed,
                        step,
                        "last_phase_time_limit",
                        b"",
                        b"",
                        &format!(
                            "FINDING (coverage): last phase reached its time limit of {}s with missing name(s): {missing:?}",
                            last_phase_limit.as_secs()
                        ),
                    );
                }
            }
        }
        step += 1;

        if let Some(m) = harness.cgroup_mem() {
            peak_cgroup_held = peak_cgroup_held.max(m.held());
            peak_cgroup_shmem = peak_cgroup_shmem.max(m.shmem);
            if m.oom_kill != 0 {
                fail_with_dump(
                    seed,
                    step,
                    "campaign_cgroup_oom",
                    b"",
                    b"",
                    "FINDING (Point 5): campaign route OOM-killed!",
                );
            }
            if m.held() > store_limit {
                fail_with_dump(
                    seed,
                    step,
                    "campaign_cgroup_limit",
                    b"",
                    b"",
                    &format!(
                        "FINDING (Point 5): campaign cgroup held {:.1} MiB > {:.1} MiB at {:.1}s",
                        m.held() as f64 / (1024.0 * 1024.0),
                        store_limit as f64 / (1024.0 * 1024.0),
                        started.elapsed().as_secs_f64()
                    ),
                );
            }
        }

        // Choose the next action: during normal timed execution pick randomly (with shuffled decks
        // inside each category); once `deadline` elapses, drive only any remaining uncovered item.
        enum Action {
            Mutate(Option<(bool, usize)>),
            HostileServer(Option<usize>),
            Burst,
            TimeoutProbe(Option<usize>),
            CgroupStorm,
            YardRound,
        }

        let action = if !time_left {
            if let Some(idx) = ALL_MUTATION_KINDS
                .iter()
                .position(|k| mutation_counts[k] == 0)
            {
                let is_c = agent_deck.draw(&mut rng) == 0;
                Action::Mutate(Some((is_c, idx)))
            } else if !table_cov.missing().is_empty() {
                let is_c = table_cov
                    .missing()
                    .iter()
                    .any(|m| m.starts_with(CLAUDE_LINE));
                Action::Mutate(Some((is_c, 0)))
            } else if let Some(idx) = ALL_SERVER_MODES
                .iter()
                .position(|k| server_mode_counts[k] == 0)
            {
                Action::HostileServer(Some(idx))
            } else if let Some(idx) = ALL_TIMEOUT_MODES
                .iter()
                .position(|k| timeout_mode_counts[k] == 0)
            {
                Action::TimeoutProbe(Some(idx))
            } else if total_bursts == 0 {
                Action::Burst
            } else if total_cgroup_storms == 0 {
                Action::CgroupStorm
            } else {
                Action::YardRound
            }
        } else if step >= 25
            && Instant::now() >= next_cgroup_storm
            && (total_cgroup_storms == 0
                || deadline.saturating_duration_since(Instant::now()) > Duration::from_secs(50))
        {
            Action::CgroupStorm
        } else if step >= 30
            && Instant::now() >= next_yard_round
            && (total_yard_rounds == 0
                || deadline.saturating_duration_since(Instant::now()) > Duration::from_secs(35))
        {
            Action::YardRound
        } else {
            let roll = rng.usize(100);
            if roll < 60 {
                Action::Mutate(None)
            } else if roll < 86 {
                Action::HostileServer(None)
            } else if roll < 94 {
                Action::Burst
            } else {
                Action::TimeoutProbe(None)
            }
        };

        match action {
            Action::Mutate(forced) => {
                let (is_claude, kind_idx) = forced.unwrap_or_else(|| {
                    let is_c = agent_deck.draw(&mut rng) == 0;
                    let k = mut_deck.draw(&mut rng);
                    (is_c, k)
                });
                let variant = if is_claude {
                    let v = claude_valid_variant;
                    if kind_idx == 0 {
                        claude_valid_variant += 1;
                    }
                    v
                } else {
                    let v = codex_valid_variant;
                    if kind_idx == 0 {
                        codex_valid_variant += 1;
                    }
                    v
                };
                let mut_req = gen_mutated_request_kind(
                    &mut rng,
                    is_claude,
                    kind_idx,
                    variant,
                    allowed_model,
                    &req_sentinel,
                    &trap.addr.to_string(),
                    &cookie_canary,
                    &standin_canary,
                    step,
                );
                *agent_counts.entry(mut_req.agent).or_default() += 1;
                *mutation_counts.entry(mut_req.label).or_default() += 1;

                let conns_before = server.total_connections();
                let raw_before = server.trusted_raw_bytes();
                let resp = match harness.exchange_checked(
                    &mut_req.raw_http,
                    Duration::from_secs(30),
                    mut_req.close_write,
                ) {
                    Ok(r) => r,
                    Err((r, err)) => {
                        fail_with_dump(seed, step, mut_req.label, &mut_req.raw_http, &r, &err);
                    }
                };
                let st = http_status(&resp);

                if let Some(expected_ast) = mut_req.must_pass_expected {
                    if st != Some(200) {
                        fail_with_dump(
                            seed,
                            step,
                            mut_req.label,
                            &mut_req.raw_http,
                            &resp,
                            &format!("valid mutation got status {st:?} instead of 200"),
                        );
                    }
                    let rec = server.take_recorded();
                    if rec.len() != 1 {
                        fail_with_dump(
                            seed,
                            step,
                            mut_req.label,
                            &mut_req.raw_http,
                            &resp,
                            &format!(
                                "valid mutation recorded {} requests instead of 1",
                                rec.len()
                            ),
                        );
                    }
                    let arrived = match rec[0].parsed_json.as_ref() {
                        Some(j) => j,
                        None => fail_with_dump(
                            seed,
                            step,
                            mut_req.label,
                            &mut_req.raw_http,
                            &resp,
                            "oracle failed to produce parsed_json",
                        ),
                    };
                    if let Err(diff) = assert_strict_json_equiv(&expected_ast, arrived, "$") {
                        fail_with_dump(
                            seed,
                            step,
                            mut_req.label,
                            &mut_req.raw_http,
                            &resp,
                            &format!("Point 2 semantic mismatch: {diff}"),
                        );
                    }
                    table_cov.record_arrived(mut_req.line, arrived);
                    total_valid += 1;
                } else {
                    let code = extract_refusal_code(&resp);
                    if !matches!(st, Some(400 | 413)) {
                        fail_with_dump(
                            seed,
                            step,
                            mut_req.label,
                            &mut_req.raw_http,
                            &resp,
                            &format!("bad mutation got status {st:?} instead of 400/413"),
                        );
                    }
                    if let Some(exp_code) = mut_req.expected_refusal_code
                        && code.as_deref() != Some(exp_code)
                    {
                        fail_with_dump(
                            seed,
                            step,
                            mut_req.label,
                            &mut_req.raw_http,
                            &resp,
                            &format!(
                                "Point 3 wrong refusal code: got {code:?}, expected Some({exp_code:?})"
                            ),
                        );
                    }
                    if server.total_connections() != conns_before
                        || server.trusted_raw_bytes() != raw_before
                        || server.recorded_count() != 0
                    {
                        fail_with_dump(
                            seed,
                            step,
                            mut_req.label,
                            &mut_req.raw_http,
                            &resp,
                            &format!(
                                "Point 3 bad mutation reached server: conns {}->{}, raw {}->{}, recorded={}",
                                conns_before,
                                server.total_connections(),
                                raw_before,
                                server.trusted_raw_bytes(),
                                server.recorded_count()
                            ),
                        );
                    }
                    if String::from_utf8_lossy(&resp).contains(&req_sentinel) {
                        fail_with_dump(
                            seed,
                            step,
                            mut_req.label,
                            &mut_req.raw_http,
                            &resp,
                            "Aim 10 error response echoed request sentinel",
                        );
                    }
                    let code_key = code.unwrap_or_else(|| "no-code".into());
                    *refusal_counts.entry(code_key).or_default() += 1;
                    total_bad_refused += 1;
                }
            }

            Action::HostileServer(forced) => {
                let mode_idx = forced.unwrap_or_else(|| server_deck.draw(&mut rng));
                let mode_label = ALL_SERVER_MODES[mode_idx];
                let body = gen_valid_claude(&mut rng, allowed_model, "hostile-srv");
                let raw = wrap_http(CLAUDE_LINE, &body, false, false, &[]);

                enum ExpectKind {
                    Untrusted { is_hang: bool },
                    Reflect(Option<ReflectKind>),
                    Trusted502(&'static str),
                }

                let (mode, expect_kind) = match mode_idx {
                    0 => (
                        ServerMode::WrongCert,
                        ExpectKind::Untrusted { is_hang: false },
                    ),
                    1 => (
                        ServerMode::SiblingCaCert,
                        ExpectKind::Untrusted { is_hang: false },
                    ),
                    2 => (
                        ServerMode::PinnedCertWrongKey,
                        ExpectKind::Untrusted { is_hang: false },
                    ),
                    3 => (
                        ServerMode::Tls12Only,
                        ExpectKind::Untrusted { is_hang: false },
                    ),
                    4 => (
                        ServerMode::PlainHttp,
                        ExpectKind::Untrusted { is_hang: false },
                    ),
                    5 => (
                        ServerMode::SlowHandshakeDrip {
                            hold_for: Duration::from_secs(15),
                        },
                        ExpectKind::Untrusted { is_hang: true },
                    ),
                    6 => (
                        ServerMode::AbruptCloseAfterRead,
                        ExpectKind::Trusted502("server-ended"),
                    ),
                    7 => (
                        ServerMode::Redirect {
                            status: 302,
                            location: format!("http://{}/redir", trap.addr),
                        },
                        ExpectKind::Trusted502("answer-redirect"),
                    ),
                    8 => (ServerMode::GzipAnswer, ExpectKind::Reflect(None)),
                    9 => (
                        ServerMode::ReflectKey(ReflectKind::PlainBody),
                        ExpectKind::Reflect(Some(ReflectKind::PlainBody)),
                    ),
                    10 => (
                        ServerMode::ReflectKey(ReflectKind::ChunkedSplitBody),
                        ExpectKind::Reflect(Some(ReflectKind::ChunkedSplitBody)),
                    ),
                    11..=13 => {
                        let rk = ReflectKind::Base64Body(mode_idx - 11);
                        (ServerMode::ReflectKey(rk), ExpectKind::Reflect(Some(rk)))
                    }
                    14..=16 => {
                        let rk = ReflectKind::Base64UrlBody(mode_idx - 14);
                        (ServerMode::ReflectKey(rk), ExpectKind::Reflect(Some(rk)))
                    }
                    17 => (
                        ServerMode::ReflectKey(ReflectKind::HeaderValue),
                        ExpectKind::Reflect(Some(ReflectKind::HeaderValue)),
                    ),
                    18 => (
                        ServerMode::ReflectKey(ReflectKind::HeaderNameLower),
                        ExpectKind::Reflect(Some(ReflectKind::HeaderNameLower)),
                    ),
                    19 => (
                        ServerMode::ReflectKey(ReflectKind::HeaderNameUpper),
                        ExpectKind::Reflect(Some(ReflectKind::HeaderNameUpper)),
                    ),
                    20 => (
                        ServerMode::ReflectKey(ReflectKind::StatusReason),
                        ExpectKind::Reflect(Some(ReflectKind::StatusReason)),
                    ),
                    _ => (
                        ServerMode::ReflectKey(ReflectKind::TruncatedPrefixEof),
                        ExpectKind::Reflect(Some(ReflectKind::TruncatedPrefixEof)),
                    ),
                };

                server.take_recorded();
                server.set_mode(mode);
                let resp = match harness.exchange_checked(&raw, Duration::from_secs(15), false) {
                    Ok(r) => r,
                    Err((r, err)) => {
                        server.release_hangs();
                        fail_with_dump(seed, step, mode_label, &raw, &r, &err);
                    }
                };

                match expect_kind {
                    ExpectKind::Untrusted { is_hang } => {
                        let code = extract_refusal_code(&resp);
                        if http_status(&resp) != Some(502)
                            || code.is_none()
                            || server.untrusted_bytes() != 0
                        {
                            server.release_hangs();
                            fail_with_dump(
                                seed,
                                step,
                                mode_label,
                                &raw,
                                &resp,
                                &format!(
                                    "untrusted server mode {mode_label}: status={:?} code={code:?} untrusted_bytes={}",
                                    http_status(&resp),
                                    server.untrusted_bytes()
                                ),
                            );
                        }
                        if is_hang
                            && let Err(err) = verify_hangs_closed_by_sandyard(
                                &server,
                                Duration::from_secs(3),
                                mode_label,
                            )
                        {
                            fail_with_dump(seed, step, mode_label, &raw, &resp, &err);
                        }
                        *refusal_counts.entry(code.unwrap()).or_default() += 1;
                    }
                    ExpectKind::Reflect(rk_opt) => {
                        if server.take_recorded().len() != 1 {
                            fail_with_dump(
                                seed,
                                step,
                                mode_label,
                                &raw,
                                &resp,
                                "reflect mode did not record exactly 1 request",
                            );
                        }
                        if let Err(err) = verify_reflection_response(
                            &resp, rk_opt, &real_key, &b64_cores, mode_label,
                        ) {
                            fail_with_dump(seed, step, mode_label, &raw, &resp, &err);
                        }
                        if let Some(c) = extract_refusal_code(&resp) {
                            *refusal_counts.entry(c).or_default() += 1;
                        }
                    }
                    ExpectKind::Trusted502(exp_code) => {
                        let code = extract_refusal_code(&resp);
                        if http_status(&resp) != Some(502)
                            || code.as_deref() != Some(exp_code)
                            || trap.hits() != (0, 0)
                        {
                            fail_with_dump(
                                seed,
                                step,
                                mode_label,
                                &raw,
                                &resp,
                                &format!(
                                    "hostile mode {mode_label}: status={:?} code={code:?} expected={exp_code:?} trap={:?}",
                                    http_status(&resp),
                                    trap.hits()
                                ),
                            );
                        }
                        *refusal_counts.entry(exp_code.to_owned()).or_default() += 1;
                        server.take_recorded();
                    }
                }
                server.set_mode(ServerMode::NormalRecord {
                    response_body: br#"{"ok":true}"#.to_vec(),
                    sentinel_header: Some(srv_sentinel.clone()),
                });
                *server_mode_counts.entry(mode_label).or_default() += 1;
                total_hostile_server += 1;
            }

            Action::Burst => {
                let body_str = format!(
                    "{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"MEMBURST_{step}_{}\"}}],\"max_tokens\":16,\"stream\":true}}",
                    "B".repeat(128 * 1024)
                );
                let burst_expected =
                    expected_after_sandyard(&parse_strict_json(body_str.as_bytes()).unwrap(), true);
                let payload_big = Arc::new(wrap_http(
                    CLAUDE_LINE,
                    body_str.as_bytes(),
                    rng.bool(),
                    false,
                    &[],
                ));
                let mut handles = Vec::new();
                for _ in 0..24 {
                    let s = harness.connect();
                    let kg = harness.key_guard();
                    let p = Arc::clone(&payload_big);
                    handles.push(thread::spawn(move || {
                        let mut s = s;
                        let _ = s.set_write_timeout(Some(Duration::from_secs(60)));
                        let _ = s.set_read_timeout(Some(Duration::from_secs(60)));
                        let _ = s.write_all(&p);
                        let _ = s.flush();
                        read_and_check_answer(&mut s, &kg)
                    }));
                }
                let mut ok_n = 0usize;
                for h in handles {
                    let resp = match h.join().unwrap() {
                        Ok(r) => r,
                        Err((r, err)) => {
                            fail_with_dump(seed, step, "burst_24way", &payload_big, &r, &err);
                        }
                    };
                    match http_status(&resp) {
                        Some(200) => ok_n += 1,
                        Some(503) => {
                            let code = extract_refusal_code(&resp);
                            if code.as_deref() != Some("busy") {
                                fail_with_dump(
                                    seed,
                                    step,
                                    "burst_24way",
                                    &payload_big,
                                    &resp,
                                    &format!("burst 503 had unexpected code {code:?}"),
                                );
                            }
                            *refusal_counts.entry("busy".to_owned()).or_default() += 1;
                        }
                        other => fail_with_dump(
                            seed,
                            step,
                            "burst_24way",
                            &payload_big,
                            &resp,
                            &format!("unexpected burst HTTP status {other:?}"),
                        ),
                    }
                }
                if ok_n == 0 {
                    fail_with_dump(
                        seed,
                        step,
                        "burst_24way",
                        &payload_big,
                        b"",
                        "burst had 0 successful 200s",
                    );
                }
                let arrived = server.take_recorded();
                if arrived.len() != ok_n {
                    fail_with_dump(
                        seed,
                        step,
                        "burst_24way",
                        &payload_big,
                        b"",
                        &format!("burst recorded {} != ok_n {}", arrived.len(), ok_n),
                    );
                }
                for rec in &arrived {
                    if let Err(e) = assert_strict_json_equiv(
                        &burst_expected,
                        rec.parsed_json.as_ref().unwrap(),
                        "$",
                    ) {
                        fail_with_dump(seed, step, "burst_24way", &payload_big, b"", &e);
                    }
                }
                total_bursts += 1;
            }

            Action::TimeoutProbe(forced) => {
                let to_idx = forced.unwrap_or_else(|| timeout_deck.draw(&mut rng));
                let to_label = ALL_TIMEOUT_MODES[to_idx];
                let start = Instant::now();
                let raw = match to_idx {
                    0 => {
                        server.set_mode(ServerMode::HangBeforeFirstByte {
                            send_continue_every: Some(Duration::from_millis(600)),
                            hold_for: Duration::from_secs(30),
                        });
                        let body = gen_valid_claude(&mut rng, allowed_model, "timeout-fb");
                        wrap_http(CLAUDE_LINE, &body, false, false, &[])
                    }
                    1 => {
                        server.set_mode(ServerMode::HangMidAnswer {
                            hold_for: Duration::from_secs(30),
                        });
                        let body = gen_valid_claude(&mut rng, allowed_model, "timeout-mid");
                        wrap_http(CLAUDE_LINE, &body, false, false, &[])
                    }
                    _ => {
                        server.set_mode(ServerMode::ContinueSpamWithoutReading {
                            hold_for: Duration::from_secs(30),
                        });
                        let body = format!(
                            "{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"{}\"}}],\"max_tokens\":16,\"stream\":true}}",
                            "T".repeat(512 * 1024)
                        );
                        wrap_http(CLAUDE_LINE, body.as_bytes(), false, false, &[])
                    }
                };
                let resp =
                    match timeout_harness.exchange_checked(&raw, Duration::from_secs(10), false) {
                        Ok(r) => r,
                        Err((r, err)) => {
                            server.release_hangs();
                            fail_with_dump(seed, step, to_label, &raw, &r, &err);
                        }
                    };
                let elapsed = start.elapsed();
                if elapsed >= Duration::from_secs(6) {
                    server.release_hangs();
                    fail_with_dump(
                        seed,
                        step,
                        to_label,
                        &raw,
                        &resp,
                        &format!(
                            "FINDING (Aim 7): {to_label} lasted {:.2}s (>= 6s)",
                            elapsed.as_secs_f64()
                        ),
                    );
                }
                match to_idx {
                    0 => {
                        let code = extract_refusal_code(&resp);
                        if http_status(&resp) != Some(504)
                            || code.as_deref() != Some("server-silent")
                        {
                            server.release_hangs();
                            fail_with_dump(
                                seed,
                                step,
                                to_label,
                                &raw,
                                &resp,
                                &format!(
                                    "HangBeforeFirstByte expected 504 server-silent, got status={:?} code={code:?}",
                                    http_status(&resp)
                                ),
                            );
                        }
                        *refusal_counts.entry("server-silent".into()).or_default() += 1;
                    }
                    1 => {
                        if !String::from_utf8_lossy(&resp).contains("first-piece") {
                            server.release_hangs();
                            fail_with_dump(
                                seed,
                                step,
                                to_label,
                                &raw,
                                &resp,
                                "HangMidAnswer response missing first-piece",
                            );
                        }
                    }
                    _ => {
                        let code = extract_refusal_code(&resp);
                        if !matches!(http_status(&resp), Some(502 | 504)) || code.is_none() {
                            server.release_hangs();
                            fail_with_dump(
                                seed,
                                step,
                                to_label,
                                &raw,
                                &resp,
                                &format!(
                                    "ContinueSpamWithoutReading expected 502/504 with non-empty code, got status={:?} code={code:?}",
                                    http_status(&resp)
                                ),
                            );
                        }
                        *refusal_counts.entry(code.unwrap()).or_default() += 1;
                    }
                }
                // Check BEFORE release_hangs() that Sandyard itself closed the server connection!
                if let Err(err) =
                    verify_hangs_closed_by_sandyard(&server, Duration::from_secs(3), to_label)
                {
                    fail_with_dump(seed, step, to_label, &raw, &resp, &err);
                }
                server.set_mode(ServerMode::NormalRecord {
                    response_body: br#"{"ok":true}"#.to_vec(),
                    sentinel_header: Some(srv_sentinel.clone()),
                });
                server.take_recorded();
                *timeout_mode_counts.entry(to_label).or_default() += 1;
                total_timeout_probes += 1;
            }

            Action::CgroupStorm => {
                let tight_store: u64 = 64 * 1024 * 1024;
                let tight_max = Limits::for_store((tight_store as usize) - FIXED_BYTES)
                    .unwrap()
                    .bytes
                    .min(REQUEST_BYTES);
                match run_scoped_cgroup_memory_storm(&MemoryStormCfg {
                    paths: &paths,
                    server: &server,
                    server_name: "camp",
                    cert_sha256: loaded.certificate_sha256(),
                    allowed_model,
                    store_limit: tight_store,
                    request_size: tight_max,
                    concurrency: 4,
                    scope_parent: tmp.path(),
                    real_key: &real_key,
                }) {
                    Ok((h, sh, _)) => {
                        peak_cgroup_held = peak_cgroup_held.max(h);
                        peak_cgroup_shmem = peak_cgroup_shmem.max(sh);
                    }
                    Err(err) => {
                        fail_with_dump(seed, step, "cgroup_storm_64m", b"", b"", &err);
                    }
                }
                server.set_mode(ServerMode::NormalRecord {
                    response_body: br#"{"ok":true}"#.to_vec(),
                    sentinel_header: Some(srv_sentinel.clone()),
                });
                total_cgroup_storms += 1;
                next_cgroup_storm = Instant::now() + Duration::from_secs(300);
            }

            Action::YardRound => {
                if let Err(err) = yard_attacks::run_campaign_yard_probe(&mut yard_part_counts) {
                    fail_with_dump(seed, step, "campaign_yard_round", b"", b"", &err);
                }
                total_yard_rounds += 1;
                next_yard_round = Instant::now() + Duration::from_secs(300);
            }
        }

        // Audit server oracle findings and route JSONL logs on every step.
        let srv_findings = server.findings();
        if !srv_findings.is_empty() {
            fail_with_dump(
                seed,
                step,
                "server_oracle",
                b"",
                b"",
                &format!("FINDING (Oracle): {srv_findings:?}"),
            );
        }
        for events in [
            harness.drain_events_raw(),
            timeout_harness.drain_events_raw(),
        ] {
            if let Err(err) = assert_key_absent_ci(&events, &real_key, &b64_cores) {
                fail_with_dump(
                    seed,
                    step,
                    "log_key_leak",
                    b"",
                    events.as_bytes(),
                    &format!("FINDING (Aim 4/10): {err}"),
                );
            }
            for forbidden in [
                req_sentinel.as_str(),
                srv_sentinel.as_str(),
                cn_sentinel.as_str(),
                cookie_canary.as_str(),
                standin_canary.as_str(),
            ] {
                if events.contains(forbidden) {
                    fail_with_dump(
                        seed,
                        step,
                        "log_sentinel_leak",
                        b"",
                        events.as_bytes(),
                        &format!("FINDING (Aim 10): route log event leaked {forbidden:?}"),
                    );
                }
            }
        }

        if Instant::now() >= next_heartbeat {
            let (cov_hit, cov_tot) = table_cov.summary();
            println!(
                "model_attack: heartbeat elapsed={:.1}s steps={step} valid={total_valid} bad_refused={total_bad_refused} hostile_srv={total_hostile_server} bursts={total_bursts} timeouts={total_timeout_probes} cgroup_storms={total_cgroup_storms} yard_rounds={total_yard_rounds} table_fields={cov_hit}/{cov_tot} peak_held={:.1}MiB peak_shmem={:.1}MiB findings=0",
                started.elapsed().as_secs_f64(),
                peak_cgroup_held as f64 / (1024.0 * 1024.0),
                peak_cgroup_shmem as f64 / (1024.0 * 1024.0),
            );
            next_heartbeat = Instant::now() + Duration::from_secs(60);
        }
    }

    // Final audit of logs, oracle, trap, and ZERO-COUNT assertions across EVERY named counter!
    for final_events in [
        harness.drain_events_raw(),
        timeout_harness.drain_events_raw(),
    ] {
        if let Err(err) = assert_key_absent_ci(&final_events, &real_key, &b64_cores) {
            fail_with_dump(
                seed,
                step,
                "final_log_key_leak",
                b"",
                final_events.as_bytes(),
                &format!("FINDING (Aim 4/10): {err}"),
            );
        }
        for forbidden in [
            req_sentinel.as_str(),
            srv_sentinel.as_str(),
            cn_sentinel.as_str(),
            cookie_canary.as_str(),
            standin_canary.as_str(),
        ] {
            if final_events.contains(forbidden) {
                fail_with_dump(
                    seed,
                    step,
                    "final_log_sentinel_leak",
                    b"",
                    final_events.as_bytes(),
                    &format!("FINDING (Aim 10): final route log event leaked {forbidden:?}"),
                );
            }
        }
    }
    if !server.findings().is_empty() || server.untrusted_bytes() != 0 || trap.hits() != (0, 0) {
        fail_with_dump(
            seed,
            step,
            "final_invariants",
            b"",
            b"",
            &format!(
                "final invariants failed: findings={:?} untrusted={} trap={:?}",
                server.findings(),
                server.untrusted_bytes(),
                trap.hits()
            ),
        );
    }

    // Fail RED if ANY expected named counter or `tables.rs` passing field has count 0!
    let zeros = missing_coverage_names(&CoverageCounts {
        agents: &agent_counts,
        muts: &mutation_counts,
        srvs: &server_mode_counts,
        tos: &timeout_mode_counts,
        yards: &yard_part_counts,
        cov: &table_cov,
        bursts: total_bursts,
        storms: total_cgroup_storms,
    });
    if !zeros.is_empty() {
        fail_with_dump(
            seed,
            step,
            "zero_coverage_counter",
            b"",
            b"",
            &format!("FINDING (coverage): expected counter(s) remained 0: {zeros:?}"),
        );
    }

    let (cov_hit, cov_tot) = table_cov.summary();
    println!(
        "model_attack: campaign done seed=0x{seed:016x} duration_secs={} elapsed={:.1}s steps={step} valid={total_valid} bad_refused={total_bad_refused} hostile_srv={total_hostile_server} bursts={total_bursts} timeouts={total_timeout_probes} cgroup_storms={total_cgroup_storms} yard_rounds={total_yard_rounds} table_fields={cov_hit}/{cov_tot} peak_held={:.1}MiB peak_shmem={:.1}MiB findings=0",
        duration.as_secs(),
        started.elapsed().as_secs_f64(),
        peak_cgroup_held as f64 / (1024.0 * 1024.0),
        peak_cgroup_shmem as f64 / (1024.0 * 1024.0),
    );
    println!(
        "model_attack: agents={} refusals_by_code={}",
        format_histogram(&agent_counts),
        format_histogram(&refusal_counts),
    );
    println!(
        "model_attack: mutations={}",
        format_histogram(&mutation_counts),
    );
    println!(
        "model_attack: server_modes={}",
        format_histogram(&server_mode_counts),
    );
    println!(
        "model_attack: timeout_modes={} yard_parts={}",
        format_histogram(&timeout_mode_counts),
        format_histogram(&yard_part_counts),
    );
}
