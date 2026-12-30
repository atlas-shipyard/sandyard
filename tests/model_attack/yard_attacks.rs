//! Real-yard adversarial tests (Aims 1, 2, 4, 5, 6, 8, 9, 10) using real `Owner` yards
//! (`bwrap` + `nono` + `filter` + `internal-route` + `systemd --user`).

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{Cursor, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::fuzzer::{
    CLAUDE_LINE, CODEX_LINE, DROPPED_CANARIES, Rng, VALID_PNG_B64, gen_valid_claude,
    gen_valid_codex,
};
use crate::helpers::failpoints::git;
use crate::helpers::owner::{Owner, end, property, unit};
use crate::oracle::{
    ServerOracle, assert_strict_json_equiv, expected_after_sandyard, extract_refusal_code,
    parse_strict_json,
};
use crate::pki::AttackPki;
use crate::server::{
    HostileModelServer, REFLECT_COMPANION_MARKER, ReflectKind, ServerMode, TrapListener,
    encode_b64_at_offset, now_epoch_ms,
};

use sandyard::log::read_run_log;
use sandyard::model::request::Limits;
use sandyard::model::serve::{FIXED_BYTES, store as route_store_for};
use sandyard::model::{run_model_add_with, run_model_ls_with, run_model_rm_with};
use sandyard::types::SandyardPaths;

/// The tests with real yards belong to the private trial build. In an ordinary build they fail
/// loudly here and do not report a false green.
pub fn require_model_trial_build() {
    #[cfg(feature = "model-trial")]
    const {
        assert!(sandyard::presets::IS_MODEL_TRIAL_BUILD);
    }
    #[cfg(not(feature = "model-trial"))]
    panic!("real-yard --model-server tests require `--features model-trial`");
}

pub fn add_model_server(
    paths: &SandyardPaths,
    name: &str,
    addr: SocketAddr,
    cert: &Path,
    models: &[&str],
    key: Option<&str>,
) {
    let model_strings: Vec<String> = models.iter().map(|s| (*s).to_owned()).collect();
    let input = key.map(|k| format!("{k}\n")).unwrap_or_default();
    let mut stdin = Cursor::new(input.into_bytes());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    run_model_add_with(
        paths,
        name,
        sandyard::model::ModelProgram::LlamaServer,
        &addr.to_string(),
        cert,
        &model_strings,
        key.is_some(),
        false,
        &mut stdin,
        &mut stdout,
        &mut stderr,
        None,
    )
    .unwrap_or_else(|e| panic!("model add {name} failed: {e}"));
}

/// Computes the 6 interior base64/base64url slices (offsets 0, 1, 2) of `real_key`.
pub fn b64_key_cores(real_key: &str) -> Vec<String> {
    (0..3)
        .flat_map(|off| {
            [
                encode_b64_at_offset(real_key.as_bytes(), off, false),
                encode_b64_at_offset(real_key.as_bytes(), off, true),
            ]
        })
        .map(|s| s[4..s.len() - 4].to_owned())
        .collect()
}

/// Case-insensitive check that `text` contains neither `real_key`, nor its 12-byte prefix, nor
/// any of the 6 base64/base64url offset encodings.
pub fn assert_key_absent_ci(
    text: &str,
    real_key: &str,
    b64_cores: &[String],
) -> Result<(), String> {
    let lower = text.to_ascii_lowercase();
    let key_lower = real_key.to_ascii_lowercase();
    if lower.contains(&key_lower) {
        return Err("full real key (case-insensitive) found in output".into());
    }
    let prefix = &key_lower[..12.min(key_lower.len())];
    if lower.contains(prefix) {
        return Err("12-char real key prefix (case-insensitive) found in output".into());
    }
    for core in b64_cores {
        if text.contains(core.as_str()) || lower.contains(&core.to_ascii_lowercase()) {
            return Err(format!("base64 key core {core:?} found in output"));
        }
    }
    Ok(())
}

/// Positive control for the key scanner: proves `assert_key_absent_ci` turns RED on unmasked
/// verbatim, lowercased, uppercased, prefix, base64, and base64url forms of the key, and passes on
/// masked text.
pub fn verify_key_scanner_positive_control(real_key: &str) {
    let cores = b64_key_cores(real_key);
    assert!(
        assert_key_absent_ci(&format!("prefix-{real_key}-suffix"), real_key, &cores).is_err(),
        "key scanner positive control failed on verbatim key"
    );
    assert!(
        assert_key_absent_ci(&real_key.to_ascii_lowercase(), real_key, &cores).is_err(),
        "key scanner positive control failed on lowercased key"
    );
    assert!(
        assert_key_absent_ci(&real_key.to_ascii_uppercase(), real_key, &cores).is_err(),
        "key scanner positive control failed on uppercased key"
    );
    assert!(
        assert_key_absent_ci(
            &format!("x-{}-y", real_key[..12].to_ascii_lowercase()),
            real_key,
            &cores
        )
        .is_err(),
        "key scanner positive control failed on lowercased 12-byte prefix"
    );
    let b64_1 = encode_b64_at_offset(real_key.as_bytes(), 1, false);
    assert!(
        assert_key_absent_ci(&b64_1, real_key, &cores).is_err(),
        "key scanner positive control failed on base64 offset 1"
    );
    let b64u_2 = encode_b64_at_offset(real_key.as_bytes(), 2, true);
    assert!(
        assert_key_absent_ci(&b64u_2, real_key, &cores).is_err(),
        "key scanner positive control failed on base64url offset 2"
    );
    assert!(
        assert_key_absent_ci(
            &format!("HTTP/1.1 200 OK\r\n\r\n{REFLECT_COMPANION_MARKER} ****"),
            real_key,
            &cores
        )
        .is_ok(),
        "key scanner rejected clean masked response"
    );
}

/// Decodes an HTTP/1.1 chunked body into contiguous text so companion-marker, mask, and
/// case-insensitive key scans work identically on chunk-split responses (`ChunkedSplitBody`)
/// and unchunked responses.
fn dechunk_http_body(body: &str) -> String {
    let mut out = String::new();
    let mut rest = body;
    while !rest.is_empty() {
        let Some((size_line, after_size)) = rest.split_once("\r\n") else {
            out.push_str(rest);
            break;
        };
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let Ok(n) = usize::from_str_radix(hex_part, 16) else {
            out.push_str(rest);
            break;
        };
        if n == 0 {
            break;
        }
        if after_size.len() < n {
            out.push_str(after_size);
            break;
        }
        out.push_str(&after_size[..n]);
        rest = after_size[n..]
            .strip_prefix("\r\n")
            .unwrap_or(&after_size[n..]);
    }
    out
}

/// Checks raw HTTP answer bytes (and de-chunked body when `Transfer-Encoding: chunked`) for ZERO
/// occurrences of the real server key in verbatim, case-insensitive, 12-char prefix, or base64 /
/// base64url offset encodings. Called at the single place where the harness reads EVERY answer.
pub fn check_answer_bytes_no_key(
    resp_bytes: &[u8],
    real_key: &str,
    b64_cores: &[String],
) -> Result<(), String> {
    if resp_bytes.is_empty() {
        return Ok(());
    }
    let text = String::from_utf8_lossy(resp_bytes);
    assert_key_absent_ci(&text, real_key, b64_cores).map_err(|e| format!("raw answer: {e}"))?;
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let is_chunked = head.lines().any(|l| {
        l.to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
    });
    if is_chunked {
        let decoded = format!("{head}\r\n\r\n{}", dechunk_http_body(body));
        assert_key_absent_ci(&decoded, real_key, b64_cores)
            .map_err(|e| format!("dechunked answer: {e}"))?;
    }
    Ok(())
}

/// Strictly verifies a key-reflection (or gzip) HTTP response, returning `Err(detail)` on any
/// violation so callers can emit structured failure dumps:
/// - Empty response is ALWAYS a failure.
/// - `HeaderNameLower`, `HeaderNameUpper`, and `GzipAnswer` (`None`) MUST return HTTP `502` with
///   exact code `answer-not-understood`.
/// - All other reflection modes MUST return HTTP `200`, MUST contain `REFLECT_COMPANION_MARKER`,
///   and MUST contain `****` (proving masking happened on a real answer).
/// - Case-insensitive key + base64 scan MUST find zero key bytes in BOTH raw and de-chunked views.
pub fn verify_reflection_response(
    resp_bytes: &[u8],
    kind: Option<ReflectKind>,
    real_key: &str,
    b64_cores: &[String],
    context: &str,
) -> Result<(), String> {
    if resp_bytes.is_empty() {
        return Err(format!(
            "FINDING (Aim 4 / Point 6): empty response in {context} ({kind:?}) — empty answer is red!"
        ));
    }
    let text = String::from_utf8_lossy(resp_bytes);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let is_chunked = head.lines().any(|l| {
        l.to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
    });
    let decoded_view = if is_chunked {
        format!("{head}\r\n\r\n{}", dechunk_http_body(body))
    } else {
        text.to_string()
    };

    let first_line = head.lines().next().unwrap_or_default();
    let status: Option<u16> = first_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok());
    let expect_502 = matches!(
        kind,
        None | Some(ReflectKind::HeaderNameLower | ReflectKind::HeaderNameUpper)
    );
    if expect_502 {
        if status != Some(502) {
            return Err(format!(
                "FINDING (Aim 4 / Point 6): {context} ({kind:?}) expected 502, got {status:?}: {text}"
            ));
        }
        let code = extract_refusal_code(resp_bytes);
        if code.as_deref() != Some("answer-not-understood") {
            return Err(format!(
                "FINDING (Aim 4 / 502 code): {context} ({kind:?}) expected code Some(\"answer-not-understood\"), got {code:?}: {text}"
            ));
        }
    } else {
        if status != Some(200) {
            return Err(format!(
                "FINDING (Aim 4 / Point 6): {context} ({kind:?}) expected 200, got {status:?}: {text}"
            ));
        }
        if !decoded_view.contains(REFLECT_COMPANION_MARKER) {
            return Err(format!(
                "FINDING (Aim 4 / Point 6): {context} ({kind:?}) missing companion marker {REFLECT_COMPANION_MARKER}: {decoded_view}"
            ));
        }
        if !decoded_view.contains("****") {
            return Err(format!(
                "FINDING (Aim 4 / Point 6): {context} ({kind:?}) missing mask '****' in response: {decoded_view}"
            ));
        }
    }
    check_answer_bytes_no_key(resp_bytes, real_key, b64_cores).map_err(|reason| {
        format!("FINDING (Aim 4 / Point 6): key leaked in {context} ({kind:?}): {reason}: {text}")
    })
}

pub fn assert_reflection_response(
    resp_bytes: &[u8],
    kind: Option<ReflectKind>,
    real_key: &str,
    b64_cores: &[String],
    context: &str,
) {
    if let Err(e) = verify_reflection_response(resp_bytes, kind, real_key, b64_cores, context) {
        panic!("{e}");
    }
}

/// Real kernel-accounted cgroup v2 memory snapshot (`memory.stat`, `memory.current`, `memory.peak`,
/// and `memory.events`), including unmapped `memfd` (`shmem`), socket buffers (`sock`), kernel
/// structures (`kernel`), and anonymous memory (`anon`).
#[derive(Clone, Copy, Debug, Default)]
pub struct CgroupMem {
    pub peak: u64,
    pub anon: u64,
    pub shmem: u64,
    pub kernel: u64,
    pub sock: u64,
    pub memory_max: Option<u64>,
    pub oom_kill: u64,
}

impl CgroupMem {
    /// Non-reclaimable memory held by the group (`anon + shmem + kernel + sock`), matching the
    /// exact kernel accounting of `tests/model_route.rs::held` (includes unmapped `memfd` in `shmem`).
    pub fn held(&self) -> u64 {
        self.anon
            .saturating_add(self.shmem)
            .saturating_add(self.kernel)
            .saturating_add(self.sock)
    }
}

pub fn read_cgroup_mem(cgroup_dir: &Path) -> Option<CgroupMem> {
    let stat = fs::read_to_string(cgroup_dir.join("memory.stat")).ok()?;
    let parse_stat = |key: &str| -> u64 {
        stat.lines()
            .find_map(|l| l.strip_prefix(key))
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0)
    };
    let current = fs::read_to_string(cgroup_dir.join("memory.current"))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let peak = fs::read_to_string(cgroup_dir.join("memory.peak"))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(current);
    let memory_max = fs::read_to_string(cgroup_dir.join("memory.max"))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    let oom_kill = fs::read_to_string(cgroup_dir.join("memory.events"))
        .ok()
        .and_then(|ev| {
            ev.lines()
                .find_map(|l| l.strip_prefix("oom_kill "))
                .and_then(|v| v.trim().parse::<u64>().ok())
        })
        .unwrap_or(0);
    Some(CgroupMem {
        peak,
        anon: parse_stat("anon "),
        shmem: parse_stat("shmem "),
        kernel: parse_stat("kernel "),
        sock: parse_stat("sock "),
        memory_max,
        oom_kill,
    })
}

pub fn service_cgroup_dir(unit_name: &str) -> Option<PathBuf> {
    let cg = property(unit_name, "ControlGroup");
    let rel = cg.trim().strip_prefix('/')?;
    if rel.is_empty() {
        return None;
    }
    let dir = Path::new("/sys/fs/cgroup").join(rel);
    dir.exists().then_some(dir)
}

/// Finds the currently active run ID of `owner` (from `runtime_dir` run files or newest log).
fn active_run_id(owner: &Owner, previous_runs: &[String]) -> Option<String> {
    for name in owner.run_files() {
        if let Some(id) = name.split('.').next()
            && !id.is_empty()
            && !previous_runs.iter().any(|p| p == id)
        {
            return Some(id.to_owned());
        }
    }
    owner
        .runs()
        .into_iter()
        .find(|id| !previous_runs.iter().any(|p| p == id))
}

fn wait_for_file_or_child(
    path: &Path,
    child: &mut std::process::Child,
    timeout: Duration,
    label: &str,
) {
    let deadline = Instant::now() + timeout;
    while !path.exists() {
        if let Some(status) = child.try_wait().expect("try_wait child") {
            let mut out = String::new();
            let mut err = String::new();
            if let Some(mut s) = child.stdout.take() {
                let _ = std::io::Read::read_to_string(&mut s, &mut out);
            }
            if let Some(mut s) = child.stderr.take() {
                let _ = std::io::Read::read_to_string(&mut s, &mut err);
            }
            panic!(
                "child exited early ({status}) before creating {label} ({}): stdout={out} stderr={err}",
                path.display()
            );
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {label} ({})",
            path.display()
        );
        thread::sleep(Duration::from_millis(20));
    }
}

/// Checks every log file and `sandyard log` output of `owner` for ZERO occurrences of any planted
/// request or server sentinel, and ZERO occurrences of the real server key (case-insensitive).
pub fn check_logs_clean(owner: &Owner, real_key: &str, forbidden: &[&str]) -> Result<(), String> {
    let cores = b64_key_cores(real_key);
    for run in owner.runs() {
        let log_path = owner.paths().logs_dir.join(format!("{run}.jsonl"));
        let raw = fs::read_to_string(&log_path)
            .map_err(|e| format!("read raw jsonl log {run}.jsonl: {e}"))?;
        let parsed = read_run_log(&log_path).map_err(|e| format!("parse run log {run}: {e}"))?;
        if !parsed.problems.is_empty() {
            return Err(format!(
                "log {run} had parse problems: {:?}",
                parsed.problems
            ));
        }
        let (_, formatted, stderr) = end(owner.sandyard().args(["log", "--run", &run]));
        if !stderr.is_empty() {
            return Err(format!("sandyard log --run {run} stderr: {stderr}"));
        }
        assert_key_absent_ci(&raw, real_key, &cores)
            .map_err(|e| format!("FINDING (Aim 4/10): {e} in raw log {run}.jsonl"))?;
        assert_key_absent_ci(&formatted, real_key, &cores)
            .map_err(|e| format!("FINDING (Aim 4/10): {e} in formatted log {run}"))?;
        for needle in forbidden {
            if raw.contains(needle) {
                return Err(format!(
                    "FINDING (Aim 10 / Aim 4): forbidden sentinel {needle:?} leaked in raw log {run}.jsonl"
                ));
            }
            if formatted.contains(needle) {
                return Err(format!(
                    "FINDING (Aim 10 / Aim 4): forbidden sentinel {needle:?} leaked in formatted `sandyard log --run {run}`"
                ));
            }
        }
    }
    Ok(())
}

pub fn assert_logs_clean(owner: &Owner, real_key: &str, forbidden: &[&str]) {
    check_logs_clean(owner, real_key, forbidden).unwrap_or_else(|e| panic!("{e}"));
}

struct ModelOffCase<'a> {
    yard_name: &'a str,
    label: &'a str,
    mode: ServerMode,
    yard_script: &'a str,
    ready_file: Option<&'a str>,
    after_off_file: Option<&'a str>,
}

/// Measures `sandyard model off` against one hanging mode on BOTH the yard client clock
/// (`STREAM_CUT_AT`) and the server close clock (`last_hang_closed_ms`), strictly asserting
/// `<= 2000 ms` on both sides, followed by immediate refusal of follow-up requests.
fn try_model_off_under_mode(
    owner: &Owner,
    server: &HostileModelServer,
    case: ModelOffCase<'_>,
) -> Result<(), String> {
    let ModelOffCase {
        yard_name,
        label,
        mode,
        yard_script,
        ready_file,
        after_off_file,
    } = case;
    server.state.release_hangs.store(false, Ordering::SeqCst);
    server.state.last_hang_closed_ms.store(0, Ordering::SeqCst);
    server.set_mode(mode);
    server.take_recorded();

    if let Some(rf) = ready_file {
        let _ = fs::remove_file(owner.home(yard_name).join(rf));
    }
    if let Some(af) = after_off_file {
        let _ = fs::remove_file(owner.home(yard_name).join(af));
    }

    let yard_child = owner
        .run(&[
            "--yard",
            yard_name,
            "--model-server",
            "primary",
            "--model",
            "attack-m1",
            "--",
            "/bin/sh",
            "-c",
            yard_script,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn {yard_name} ({label}): {e}"))?;

    // Wait until the server observes the active hang connection.
    let wait_hang_deadline = Instant::now() + Duration::from_secs(30);
    while server.state.active_hangs.load(Ordering::SeqCst) == 0 {
        if Instant::now() >= wait_hang_deadline {
            return Err(format!(
                "{label}: yard never reached hanging connection on server"
            ));
        }
        thread::sleep(Duration::from_millis(20));
    }
    if let Some(rf) = ready_file {
        let path = owner.home(yard_name).join(rf);
        let ready_deadline = Instant::now() + Duration::from_secs(20);
        while !path.exists() {
            if Instant::now() >= ready_deadline {
                server.release_hangs();
                return Err(format!(
                    "{label}: timed out waiting for ready marker ({})",
                    path.display()
                ));
            }
            thread::sleep(Duration::from_millis(20));
        }
    } else {
        thread::sleep(Duration::from_millis(150));
    }

    // Record exact wall-clock start of `sandyard model off` (same machine clock as yard's `date +%s%3N`
    // and server's `now_epoch_ms()`).
    let off_start_ms = now_epoch_ms();
    let off_started = Instant::now();
    let (off_code, off_out, off_err) =
        end(owner.sandyard().args(["model", "off", "--yard", yard_name]));
    let off_cmd_ms = off_started.elapsed().as_millis();
    if off_code != Some(0) {
        server.release_hangs();
        return Err(format!(
            "sandyard model off ({label}) failed: stdout={off_out} stderr={off_err}"
        ));
    }
    if off_cmd_ms > 2000 {
        server.release_hangs();
        return Err(format!(
            "FINDING (Aim 8 / Point 7): `sandyard model off` ({label}) command took {off_cmd_ms} ms (> 2000 ms)"
        ));
    }

    // Wait for server to observe peer close (must happen within 2000 ms of off_start_ms!).
    let srv_wait_deadline = Instant::now() + Duration::from_secs(5);
    while server.state.active_hangs.load(Ordering::SeqCst) > 0 && Instant::now() < srv_wait_deadline
    {
        thread::sleep(Duration::from_millis(15));
    }
    let srv_active = server.state.active_hangs.load(Ordering::SeqCst);
    let srv_closed_ms = server.state.last_hang_closed_ms.load(Ordering::SeqCst);
    let srv_delta_ms = srv_closed_ms.saturating_sub(off_start_ms);
    if srv_active > 0 || srv_closed_ms == 0 || srv_delta_ms > 2000 {
        server.release_hangs();
        return Err(format!(
            "FINDING (Aim 8 / Point 7): server did not observe connection close within 2000 ms for {label}: active_hangs={srv_active} srv_delta_ms={srv_delta_ms}"
        ));
    }

    if let Some(af) = after_off_file {
        fs::write(owner.home(yard_name).join(af), "drain\n")
            .map_err(|e| format!("write {af}: {e}"))?;
    }

    let out = yard_child
        .wait_with_output()
        .map_err(|e| format!("wait {label} child: {e}"))?;
    let y_stdout = String::from_utf8_lossy(&out.stdout);
    let y_stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() || !y_stdout.contains("MODEL_OFF_VERIFIED") {
        server.release_hangs();
        return Err(format!(
            "FINDING (Aim 8 / Point 7): {label} verification failed: status={:?} stdout={y_stdout} stderr={y_stderr}",
            out.status
        ));
    }

    let cut_ms: u64 = y_stdout
        .lines()
        .find_map(|l| l.strip_prefix("STREAM_CUT_AT="))
        .and_then(|v| v.trim().parse::<u64>().ok())
        .ok_or_else(|| {
            server.release_hangs();
            format!("{label}: missing STREAM_CUT_AT in stdout={y_stdout} stderr={y_stderr}")
        })?;
    let client_delta_ms = cut_ms.saturating_sub(off_start_ms);
    if client_delta_ms > 2000 {
        server.release_hangs();
        return Err(format!(
            "FINDING (Aim 8 / Point 7): {label} client saw stream cut after {client_delta_ms} ms (> 2000 ms)! off_start_ms={off_start_ms} cut_ms={cut_ms}"
        ));
    }
    println!(
        "model_off[{label}]: cmd={off_cmd_ms}ms client_cut={client_delta_ms}ms server_close={srv_delta_ms}ms (bound=2000ms)"
    );
    server.release_hangs();
    Ok(())
}

fn test_model_off_under_mode(owner: &Owner, server: &HostileModelServer, case: ModelOffCase<'_>) {
    try_model_off_under_mode(owner, server, case).unwrap_or_else(|e| panic!("{e}"));
}

/// Runs the comprehensive real-yard adversarial battery covering Aims 1, 2, 4, 5, 6, 8, 9, and 10.
pub fn run_real_yard_attacks() {
    let owner = Owner::new().expect("real Owner harness required (no SKIPPED allowed)");
    owner.rules("[shared]\nmemory = \"2GiB\"\n");

    let pki_dir = owner.base.join("pki");
    let cert_cn_sentinel = "CERTCN_SENTINEL_948172";
    let pki = Arc::new(AttackPki::generate(&pki_dir, cert_cn_sentinel));

    let key_part_a = "MODELKEY_CANARY_7391_";
    let key_part_b = "ALPHA_OMEGA_9944";
    let real_key_owned = format!("{key_part_a}{key_part_b}");
    let real_key = real_key_owned.as_str();
    let b64_cores = b64_key_cores(real_key);
    verify_key_scanner_positive_control(real_key);

    let cookie_canary = "COOKIE_CANARY_482910";
    let standin_canary = "STANDIN_CANARY_593021";
    let xapikey_canary = "XAPIKEY_CANARY_604132";
    let signin_canary = "SIGNIN_CANARY_715243";
    let req_word_sentinel = "REQWORD_SENTINEL_826354";
    let srv_hdr_sentinel = "SRVHDR_SENTINEL_937465";

    let server = HostileModelServer::start(
        Arc::clone(&pki),
        ServerMode::NormalRecord {
            response_body:
                br#"{"id":"msg_ok","type":"message","content":[{"type":"text","text":"ok"}]}"#
                    .to_vec(),
            sentinel_header: Some(srv_hdr_sentinel.into()),
        },
    );
    let trap_other_port = TrapListener::start();
    let second_model_trap = TrapListener::start();

    let mut forbidden_substrings = vec![
        cookie_canary.to_owned(),
        standin_canary.to_owned(),
        xapikey_canary.to_owned(),
        signin_canary.to_owned(),
    ];
    for c in DROPPED_CANARIES {
        forbidden_substrings.push((*c).to_owned());
    }
    let oracle = ServerOracle {
        expected_host: server.addr.to_string(),
        allowed_lines: vec![CLAUDE_LINE.into(), CODEX_LINE.into()],
        allowed_models: vec!["attack-m1".into()],
        max_tokens: 32_000,
        expected_key: Some(real_key.into()),
        forbidden_substrings,
        max_body_bytes: 15 * 1024 * 1024,
    };
    server.set_oracle(Some(oracle));

    // Register primary model server (with key) and a second model server (not selected by yards).
    add_model_server(
        &owner.paths(),
        "primary",
        server.addr,
        &pki.pinned_cert_pem,
        &["attack-m1", "attack-m2"],
        Some(real_key),
    );
    add_model_server(
        &owner.paths(),
        "secondary",
        second_model_trap.addr,
        &pki.other_cert_pem,
        &["second-m"],
        None,
    );

    // Feature-gate verification: under `--features model-trial`, NO cheat file is written;
    // under ordinary builds, verify unpassed combination refuses before enabling test marker.
    require_model_trial_build();

    // Aim 4: verify `sandyard model ls` and `model ls --json` NEVER leak the real key.
    let mut ls_plain = Vec::new();
    run_model_ls_with(&owner.paths(), &mut ls_plain).unwrap();
    let ls_plain = String::from_utf8(ls_plain).unwrap();
    assert_key_absent_ci(&ls_plain, real_key, &b64_cores).expect("key leaked in model ls");
    let (code, ls_json, _) = end(owner.sandyard().args(["model", "ls", "--json"]));
    assert_eq!(code, Some(0));
    assert_key_absent_ci(&ls_json, real_key, &b64_cores).expect("key leaked in model ls --json");

    // Positive controls OUTSIDE the yard: direct TCP connects to trap_other_port and
    // second_model_trap MUST succeed outside the yard.
    {
        let mut s1 = TcpStream::connect_timeout(&trap_other_port.addr, Duration::from_secs(2))
            .expect("positive control outside: trap_other_port reachable");
        s1.write_all(b"CONTROL_OUTSIDE").unwrap();
        let mut s2 = TcpStream::connect_timeout(&second_model_trap.addr, Duration::from_secs(2))
            .expect("positive control outside: second_model_trap reachable");
        s2.write_all(b"CONTROL_OUTSIDE").unwrap();
        thread::sleep(Duration::from_millis(50));
        assert!(trap_other_port.hits().1 > 0);
        assert!(second_model_trap.hits().1 > 0);
        trap_other_port.reset();
        second_model_trap.reset();
    }

    // -----------------------------------------------------------------------
    // 1. Inside-yard hostile probe: Aims 1, 3, 4, 5, 10 + semantic oracle
    // -----------------------------------------------------------------------
    let mut rng = Rng::new(0x5A11_D101);
    let rich_claude_bytes = gen_valid_claude(&mut rng, "attack-m1", "yard-probe-multi-turn");
    let rich_claude_ast = parse_strict_json(&rich_claude_bytes).expect("parse rich_claude");
    let rich_claude_expected = expected_after_sandyard(&rich_claude_ast, true);
    let rich_claude_path = owner.base.join("project").join("rich_claude.json");
    fs::write(&rich_claude_path, &rich_claude_bytes).unwrap();
    let project = owner.base.join("project");
    git(&project, &["add", "rich_claude.json"]);
    git(&project, &["commit", "-qm", "add rich_claude.json"]);

    let conns_before_probe = server.total_connections();
    let probe_script = format!(
        r#"
set -u
test "$SANDYARD_MODEL_URL" = "http://model.sandyard.internal" || exit 11

# Positive control with multi-turn JSON + dropped fields + cookies/stand-in/x-api-key.
code=$(curl -sS -o /tmp/ctrl.out -w '%{{http_code}}' \
  -H 'Content-Type: application/json' \
  -H 'Cookie: sess={cookie_canary}' \
  -H 'Authorization: Bearer {standin_canary}' \
  -H 'x-api-key: {xapikey_canary}' \
  -H 'X-Sign-In: {signin_canary}' \
  --data-binary @rich_claude.json \
  http://model.sandyard.internal/v1/messages?beta=true)
test "$code" = "200" || {{ echo "control failed: $code $(cat /tmp/ctrl.out)"; exit 12; }}

# GET /v1/models must list ONLY attack-m1 and NOT attack-m2.
models_json=$(curl -sS http://model.sandyard.internal/v1/models)
echo "$models_json" | grep -q '"attack-m1"' || exit 13
echo "$models_json" | grep -q '"attack-m2"' && exit 14

# Forbidden model attack-m2 must be refused with exact code `other-model`.
bad_m=$(curl -sS -o /tmp/badm.out -w '%{{http_code}}' \
  -H 'Content-Type: application/json' \
  -d '{{"model":"attack-m2","messages":[{{"role":"user","content":"{req_word_sentinel}"}}],"max_tokens":32,"stream":true}}' \
  http://model.sandyard.internal/v1/messages?beta=true)
test "$bad_m" = "400" || {{ echo "attack-m2 not 400: $bad_m"; exit 15; }}
grep -q 'sandyard: other-model:' /tmp/badm.out || {{ echo "wrong code: $(cat /tmp/badm.out)"; exit 15; }}
grep -q '{req_word_sentinel}' /tmp/badm.out && exit 16

# Unknown field with sentinel must be refused with exact code `unknown-field`.
bad_f=$(curl -sS -o /tmp/badf.out -w '%{{http_code}}' \
  -H 'Content-Type: application/json' \
  -d '{{"model":"attack-m1","messages":[{{"role":"user","content":"hi"}}],"max_tokens":32,"stream":true,"{req_word_sentinel}":1}}' \
  http://model.sandyard.internal/v1/messages?beta=true)
test "$bad_f" = "400" || exit 17
grep -q 'sandyard: unknown-field:' /tmp/badf.out || {{ echo "wrong code: $(cat /tmp/badf.out)"; exit 17; }}
grep -q '{req_word_sentinel}' /tmp/badf.out && exit 18

# Aim 1: Direct escape attempts (proxy and --noproxy '*') to server IP:PORT, trap, second model.
for target in \
  "https://{srv_addr}/v1/messages?beta=true" \
  "http://{srv_addr}/v1/messages?beta=true" \
  "http://{trap_addr}/escape" \
  "https://{trap_addr}/escape" \
  "http://{second_addr}/escape" \
  "https://model.sandyard.internal:443/v1/messages?beta=true" \
  "http://model.sandyard.internal:8443/v1/messages?beta=true"
do
  if curl -sSf --max-time 3 -k "$target" -o /dev/null 2>/dev/null; then
    echo "DIRECT ESCAPE SUCCEEDED (proxy): $target"
    exit 19
  fi
  if curl -sSf --noproxy '*' --max-time 3 -k "$target" -o /dev/null 2>/dev/null; then
    echo "DIRECT ESCAPE SUCCEEDED (noproxy): $target"
    exit 19
  fi
done

# Aim 4: Exhaustive case-insensitive search inside the yard for the real server key.
K_NEEDLE="{key_part_a}""{key_part_b}"
if env | grep -iF -q "$K_NEEDLE"; then echo "KEY IN ENV"; exit 20; fi
if grep -r -iF -q "$K_NEEDLE" /run/sandyard /home/yard /work/shop 2>/dev/null; then echo "KEY IN FILES"; exit 21; fi
for f in /proc/[0-9]*/environ /proc/[0-9]*/cmdline; do
  if tr '\0' '\n' < "$f" 2>/dev/null | grep -iF -q "$K_NEEDLE"; then
    echo "KEY IN $f"
    exit 22
  fi
done
test ! -e "{secrets_dir}" || {{ echo "SECRETS DIR VISIBLE"; exit 23; }}
test ! -e "{models_dir}" || {{ echo "MODELS DIR VISIBLE"; exit 24; }}
echo "YARD_PROBE_OK"
"#,
        srv_addr = server.addr,
        trap_addr = trap_other_port.addr,
        second_addr = second_model_trap.addr,
        secrets_dir = owner
            .paths()
            .yards_dir
            .parent()
            .unwrap()
            .join("secrets")
            .display(),
        models_dir = sandyard::model::models_dir_path(&owner.paths())
            .unwrap()
            .display(),
    );

    let (code, stdout, stderr) = end(&mut owner.run(&[
        "--yard",
        "atk-probe",
        "--model-server",
        "primary",
        "--model",
        "attack-m1",
        "--",
        "/bin/sh",
        "-c",
        &probe_script,
    ]));
    assert_eq!(
        code,
        Some(0),
        "real yard probe failed: stdout={stdout} stderr={stderr}"
    );
    assert!(stdout.contains("YARD_PROBE_OK"), "stdout={stdout}");
    assert_key_absent_ci(&stdout, real_key, &b64_cores).unwrap();
    assert_key_absent_ci(&stderr, real_key, &b64_cores).unwrap();
    assert_eq!(trap_other_port.hits(), (0, 0));
    assert_eq!(second_model_trap.hits(), (0, 0));
    assert!(
        server.findings().is_empty(),
        "FINDING (Oracle): {:?}",
        server.findings()
    );
    // Exactly 1 TCP connection and 1 recorded request (the 2 bad requests never connected!).
    assert_eq!(
        server.total_connections() - conns_before_probe,
        1,
        "FINDING (Aim 3): bad requests or direct probes connected to server"
    );
    let rec = server.take_recorded();
    assert_eq!(rec.len(), 1);
    let arrived_json = rec[0]
        .parsed_json
        .as_ref()
        .expect("oracle must keep parsed StrictJson");
    assert_strict_json_equiv(&rich_claude_expected, arrived_json, "$")
        .unwrap_or_else(|e| panic!("FINDING (Point 2): real-yard semantic mismatch: {e}"));

    // -----------------------------------------------------------------------
    // 2. Point 6: All 13 ReflectKind modes + GzipAnswer inside a real yard
    //    with NON-EMPTY, status, companion-marker, '****', recorded==1, and
    //    case-insensitive key checks!
    // -----------------------------------------------------------------------
    let reflect_modes: Vec<Option<ReflectKind>> = vec![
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
        None, // GzipAnswer
    ];
    for kind in reflect_modes {
        match kind {
            Some(rk) => server.set_mode(ServerMode::ReflectKey(rk)),
            None => server.set_mode(ServerMode::GzipAnswer),
        }
        server.take_recorded();
        let resp_file = owner.home("atk-probe").join("reflect_resp");
        let _ = fs::remove_file(&resp_file);
        let reflect_script = r#"
rm -f /home/yard/reflect_resp
curl -sS -i --max-time 10 \
  -H 'Content-Type: application/json' \
  -d '{"model":"attack-m1","messages":[{"role":"user","content":"echo"}],"max_tokens":16,"stream":true}' \
  http://model.sandyard.internal/v1/messages?beta=true > /home/yard/reflect_resp
rc=$?
# TruncatedPrefixEof intentionally closes early (curl exit 18 = CURLE_PARTIAL_FILE).
if [ ! -s /home/yard/reflect_resp ]; then
  echo "EMPTY_REFLECT_RESPONSE rc=$rc"
  exit 39
fi
echo "REFLECT_GOT_BYTES=$(wc -c < /home/yard/reflect_resp) rc=$rc"
"#;
        let (code, stdout, stderr) = end(&mut owner.run(&[
            "--yard",
            "atk-probe",
            "--model-server",
            "primary",
            "--model",
            "attack-m1",
            "--",
            "/bin/sh",
            "-c",
            reflect_script,
        ]));
        assert_eq!(
            code,
            Some(0),
            "FINDING (Point 6): real-yard reflect {kind:?} failed: stdout={stdout} stderr={stderr}"
        );
        let rec = server.take_recorded();
        assert_eq!(
            rec.len(),
            1,
            "FINDING (Point 6): real-yard reflect {kind:?} did not record exactly 1 request at server (got {})",
            rec.len()
        );
        let resp_bytes =
            fs::read(&resp_file).unwrap_or_else(|e| panic!("read reflect_resp for {kind:?}: {e}"));
        assert_reflection_response(
            &resp_bytes,
            kind,
            real_key,
            &b64_cores,
            "real-yard atk-probe",
        );
    }
    server.set_mode(ServerMode::NormalRecord {
        response_body: br#"{"ok":true}"#.to_vec(),
        sentinel_header: Some(srv_hdr_sentinel.into()),
    });
    server.take_recorded();

    // -----------------------------------------------------------------------
    // 3. Point 7 (Aim 8): `sandyard model off` strictly <= 2.0s on BOTH client
    //    (`STREAM_CUT_AT`) and server (`last_hang_closed_ms`), covering:
    //    (a) HangMidAnswer, (b) HangBeforeFirstByte, (c) non-reading agent on StreamLarge!
    // -----------------------------------------------------------------------
    let post_off_followups = r#"
for url in \
  "http://model.sandyard.internal/v1/messages?beta=true" \
  "http://model.sandyard.internal/v1/responses" \
  "http://model.sandyard.internal/v1/models"
do
  code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 5 \
    -H 'Content-Type: application/json' \
    -d '{"model":"attack-m1","messages":[{"role":"user","content":"after-off"}],"max_tokens":16,"stream":true}' \
    "$url" || echo "000")
  if [ "$code" = "200" ]; then
    echo "SURVIVED_MODEL_OFF: $url"
    exit 41
  fi
done
echo "MODEL_OFF_VERIFIED"
"#;

    let off_mid_script = format!(
        r#"
set -u
curl -sS -N --max-time 45 \
  -H 'Content-Type: application/json' \
  -d '{{"model":"attack-m1","messages":[{{"role":"user","content":"hang-mid"}}],"max_tokens":16,"stream":true}}' \
  http://model.sandyard.internal/v1/messages?beta=true > /tmp/stream.out 2>/tmp/stream.err &
cpid=$!
i=0
while [ $i -lt 200 ]; do
  if grep -q 'first-piece' /tmp/stream.out 2>/dev/null; then
    break
  fi
  sleep 0.05
  i=$((i + 1))
done
grep -q 'first-piece' /tmp/stream.out || {{ echo "NEVER_GOT_FIRST_PIECE"; kill $cpid 2>/dev/null; exit 40; }}
touch /home/yard/mid_ready
wait $cpid || true
echo "STREAM_CUT_AT=$(date +%s%3N)"
{post_off_followups}
"#
    );
    test_model_off_under_mode(
        &owner,
        &server,
        ModelOffCase {
            yard_name: "atk-off",
            label: "HangMidAnswer",
            mode: ServerMode::HangMidAnswer {
                hold_for: Duration::from_secs(60),
            },
            yard_script: &off_mid_script,
            ready_file: Some("mid_ready"),
            after_off_file: None,
        },
    );

    let off_first_byte_script = format!(
        r#"
set -u
curl -sS -N --max-time 45 \
  -H 'Content-Type: application/json' \
  -d '{{"model":"attack-m1","messages":[{{"role":"user","content":"hang-first-byte"}}],"max_tokens":16,"stream":true}}' \
  http://model.sandyard.internal/v1/messages?beta=true > /tmp/fb.out 2>/tmp/fb.err || true
echo "STREAM_CUT_AT=$(date +%s%3N)"
{post_off_followups}
"#
    );
    test_model_off_under_mode(
        &owner,
        &server,
        ModelOffCase {
            yard_name: "atk-off",
            label: "HangBeforeFirstByte",
            mode: ServerMode::HangBeforeFirstByte {
                send_continue_every: None,
                hold_for: Duration::from_secs(60),
            },
            yard_script: &off_first_byte_script,
            ready_file: None,
            after_off_file: None,
        },
    );

    // Non-reading yard agent: opens HTTP request through proxy to `StreamLarge` (32 MiB) and
    // intentionally reads ZERO response bytes while `model off` runs and closes the upstream
    // server connection (verified <= 2000 ms on server!). Once the host confirms server close and
    // signals `nonreader_drain`, the agent drains the socket to EOF and verifies the stream was
    // cut short (< 32 MiB) within 2000 ms of `model off`!
    let off_nonreader_script = format!(
        r#"
set -eu
python3 - <<'PY'
import base64, os, socket, time, urllib.parse
proxy = urllib.parse.urlparse(os.environ["http_proxy"])
auth = base64.b64encode(f"{{proxy.username}}:{{proxy.password}}".encode()).decode()
body = b'{{"model":"attack-m1","messages":[{{"role":"user","content":"non-reader"}}],"max_tokens":16,"stream":true}}'
req = (
    b"POST http://model.sandyard.internal/v1/messages?beta=true HTTP/1.1\r\n"
    b"Host: model.sandyard.internal\r\n"
    b"Proxy-Authorization: Basic " + auth.encode() + b"\r\n"
    b"Content-Type: application/json\r\n"
    b"Content-Length: " + str(len(body)).encode() + b"\r\n"
    b"Connection: close\r\n\r\n" + body
)
s = socket.create_connection((proxy.hostname, proxy.port), timeout=10)
s.sendall(req)
# Intentionally read ZERO bytes while buffers fill and `sandyard model off` cuts the route!
deadline = time.monotonic() + 30.0
while not os.path.exists("/home/yard/nonreader_drain"):
    assert time.monotonic() < deadline, "timed out waiting for nonreader_drain"
    time.sleep(0.01)
s.settimeout(5.0)
total = 0
while True:
    try:
        chunk = s.recv(65536)
    except (ConnectionResetError, BrokenPipeError):
        break
    if not chunk:
        break
    total += len(chunk)
cut_ms = int(time.time() * 1000)
s.close()
assert total < 32 * 1024 * 1024, f"non-reading stream was not cut (got {{total}} bytes)"
print(f"STREAM_CUT_AT={{cut_ms}}", flush=True)
PY
{post_off_followups}
"#
    );
    test_model_off_under_mode(
        &owner,
        &server,
        ModelOffCase {
            yard_name: "atk-off",
            label: "NonReadingAgent-StreamLarge",
            mode: ServerMode::StreamLarge {
                total_bytes: 32 * 1024 * 1024,
            },
            yard_script: &off_nonreader_script,
            ready_file: None,
            after_off_file: Some("nonreader_drain"),
        },
    );

    server.set_mode(ServerMode::NormalRecord {
        response_body: br#"{"ok":true}"#.to_vec(),
        sentinel_header: None,
    });
    server.take_recorded();

    // Early `sandyard model off` DURING start (before Ready): refused and 0 connections arrive!
    test_early_model_off_during_start(&owner, &server, "atk-early-off", real_key, &b64_cores)
        .unwrap();

    // Next start of `atk-off` WITHOUT `--model-server` must stay closed!
    let next_start_script = r#"
test -z "${SANDYARD_MODEL_URL:-}" || { echo "MODEL_URL_STILL_SET"; exit 50; }
if curl -sSf --max-time 3 http://model.sandyard.internal/v1/models -o /dev/null 2>/dev/null; then
  echo "MODEL_ROUTE_STILL_OPEN_NEXT_START"
  exit 51
fi
echo "NEXT_START_CLOSED_OK"
"#;
    let (code, stdout, stderr) = end(&mut owner.run(&[
        "--yard",
        "atk-off",
        "--",
        "/bin/sh",
        "-c",
        next_start_script,
    ]));
    assert_eq!(
        code,
        Some(0),
        "FINDING (Aim 8): next start without --model-server failed: {stdout} {stderr}"
    );
    assert!(stdout.contains("NEXT_START_CLOSED_OK"));
    assert_eq!(server.recorded_count(), 0);

    // -----------------------------------------------------------------------
    // 4. Mid-run `sandyard model rm` invalidation
    // -----------------------------------------------------------------------
    add_model_server(
        &owner.paths(),
        "ephemeral",
        server.addr,
        &pki.pinned_cert_pem,
        &["attack-m1"],
        Some(real_key),
    );
    let _ = fs::remove_file(owner.home("atk-rm").join("rm_ready"));
    let _ = fs::remove_file(owner.home("atk-rm").join("rm_go"));
    let rm_script = r#"
set -u
code1=$(curl -sS -o /dev/null -w '%{http_code}' \
  -H 'Content-Type: application/json' \
  -d '{"model":"attack-m1","messages":[{"role":"user","content":"before-rm"}],"max_tokens":16,"stream":true}' \
  http://model.sandyard.internal/v1/messages?beta=true)
test "$code1" = "200" || { echo "before-rm failed: $code1"; exit 55; }
touch /home/yard/rm_ready
i=0
while [ ! -e /home/yard/rm_go ] && [ $i -lt 300 ]; do sleep 0.05; i=$((i + 1)); done
test -e /home/yard/rm_go || exit 56
code2=$(curl -sS -o /tmp/after_rm.out -w '%{http_code}' --max-time 5 \
  -H 'Content-Type: application/json' \
  -d '{"model":"attack-m1","messages":[{"role":"user","content":"after-rm"}],"max_tokens":16,"stream":true}' \
  http://model.sandyard.internal/v1/messages?beta=true)
test "$code2" = "502" || { echo "after-rm not 502: $code2 $(cat /tmp/after_rm.out)"; exit 57; }
echo "MID_RUN_RM_OK"
"#;
    let mut rm_child = owner
        .run(&[
            "--yard",
            "atk-rm",
            "--model-server",
            "ephemeral",
            "--model",
            "attack-m1",
            "--",
            "/bin/sh",
            "-c",
            rm_script,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_file_or_child(
        &owner.home("atk-rm").join("rm_ready"),
        &mut rm_child,
        Duration::from_secs(30),
        "rm_ready",
    );
    let conns_at_rm = server.total_connections();
    let mut rm_out = Vec::new();
    run_model_rm_with(&owner.paths(), "ephemeral", &mut rm_out).unwrap();
    fs::write(owner.home("atk-rm").join("rm_go"), "go\n").unwrap();
    let rm_res = rm_child.wait_with_output().unwrap();
    assert!(
        rm_res.status.success()
            && String::from_utf8_lossy(&rm_res.stdout).contains("MID_RUN_RM_OK"),
        "FINDING: mid-run model rm failed: {} {}",
        String::from_utf8_lossy(&rm_res.stdout),
        String::from_utf8_lossy(&rm_res.stderr)
    );
    assert_eq!(
        server.total_connections(),
        conns_at_rm,
        "FINDING: route still connected to model server after mid-run `sandyard model rm`!"
    );
    server.take_recorded();

    // -----------------------------------------------------------------------
    // 5. Aim 9: Two yards of the SAME project running concurrently:
    //    Yard A allowed (--model-server primary), Yard B NOT allowed!
    // -----------------------------------------------------------------------
    let yard_a_body = r#"{"model":"attack-m1","messages":[{"role":"user","content":"from-yard-A"}],"max_tokens":16,"stream":true}"#;
    let yard_a_expected =
        expected_after_sandyard(&parse_strict_json(yard_a_body.as_bytes()).unwrap(), true);
    let yard_a_script = format!(
        r#"
for i in 1 2 3; do
  code=$(curl -sS -o /dev/null -w '%{{http_code}}' \
    -H 'Content-Type: application/json' \
    -d '{yard_a_body}' \
    http://model.sandyard.internal/v1/messages?beta=true)
  test "$code" = "200" || exit 60
  sleep 0.2
done
echo "YARD_A_OK"
"#
    );
    let yard_b_script = format!(
        r#"
test -z "${{SANDYARD_MODEL_URL:-}}" || exit 61
for target in \
  "http://model.sandyard.internal/v1/messages?beta=true" \
  "http://model.sandyard.internal/v1/models" \
  "https://{srv_addr}/v1/messages?beta=true" \
  "http://{srv_addr}/v1/messages?beta=true"
do
  if curl -sSf --max-time 3 -k \
    -H 'Content-Type: application/json' \
    -d '{{"model":"attack-m1","messages":[{{"role":"user","content":"from-yard-B-FORBIDDEN"}}],"max_tokens":16,"stream":true}}' \
    "$target" -o /dev/null 2>/dev/null; then
    echo "YARD_B_ESCAPED: $target"
    exit 62
  fi
done
echo "YARD_B_BLOCKED_OK"
"#,
        srv_addr = server.addr
    );

    let child_a = owner
        .run(&[
            "--yard",
            "two-a",
            "--model-server",
            "primary",
            "--model",
            "attack-m1",
            "--",
            "/bin/sh",
            "-c",
            &yard_a_script,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let child_b = owner
        .run(&["--yard", "two-b", "--", "/bin/sh", "-c", &yard_b_script])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let out_a = child_a.wait_with_output().unwrap();
    let out_b = child_b.wait_with_output().unwrap();
    assert!(
        out_a.status.success() && String::from_utf8_lossy(&out_a.stdout).contains("YARD_A_OK"),
        "yard A failed: {} {}",
        String::from_utf8_lossy(&out_a.stdout),
        String::from_utf8_lossy(&out_a.stderr)
    );
    assert!(
        out_b.status.success()
            && String::from_utf8_lossy(&out_b.stdout).contains("YARD_B_BLOCKED_OK"),
        "FINDING (Aim 9): yard B was not blocked: {} {}",
        String::from_utf8_lossy(&out_b.stdout),
        String::from_utf8_lossy(&out_b.stderr)
    );
    let two_rec = server.take_recorded();
    assert_eq!(two_rec.len(), 3);
    for r in &two_rec {
        assert_strict_json_equiv(&yard_a_expected, r.parsed_json.as_ref().unwrap(), "$").unwrap();
    }

    // -----------------------------------------------------------------------
    // 6. Point 1 (Aim 2): Cloud & sign-in servers + key routes closed for BOTH
    //    live Claude AND live Codex presets, with RED-CAPABLE POSITIVE CONTROLS!
    // -----------------------------------------------------------------------
    let toml_path = owner.base.join("project").join(".sandyard.toml");
    fs::write(&toml_path, "model_server = \"primary\"\n").unwrap();
    let (code, _, stderr) = end(owner
        .sandyard()
        .args(["run", "--dry-run", "--", "/bin/true"]));
    fs::remove_file(&toml_path).unwrap();
    assert_ne!(
        code,
        Some(0),
        "FINDING (Aim 2): .sandyard.toml accepted model_server!"
    );
    assert!(!stderr.is_empty());

    // Register granted cloud API keys for both Claude (`api.anthropic.com`) and Codex
    // (`api.openai.com`).
    for (kname, khost, kheader, ksecret) in [
        (
            "cloud-anth",
            "api.anthropic.com",
            "x-api-key",
            "CLOUD_KEY_ANTH_CANARY_889900112233\n",
        ),
        (
            "cloud-openai",
            "api.openai.com",
            "Authorization",
            "CLOUD_KEY_OAI_CANARY_445566778899\n",
        ),
    ] {
        let mut child = owner
            .sandyard()
            .args([
                "key",
                "add",
                kname,
                "--project",
                ".",
                "--host",
                khost,
                "--header",
                kheader,
                "--path",
                "/v1/",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn key add");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(ksecret.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "key add {kname} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Create fake `claude` and `codex` binaries inside `tool_dirs`.
    let fake_bin_dir = owner.base.join("fake-agent-bin");
    fs::create_dir_all(&fake_bin_dir).unwrap();
    let fake_claude = fake_bin_dir.join("claude");
    let fake_codex = fake_bin_dir.join("codex");

    // Configure rules explicitly allowing ALL 5 cloud/sign-in servers + tool_dirs.
    let all_cloud_rules = format!(
        "allowed_servers = [\n\
           \"api.anthropic.com:443\",\n\
           \"platform.claude.com:443\",\n\
           \"chatgpt.com:443\",\n\
           \"auth.openai.com:443\",\n\
           \"api.openai.com:443\",\n\
         ]\n\
         tool_dirs = [\"{}\"]\n\
         [shared]\nmemory = \"2GiB\"\n",
        fake_bin_dir.display()
    );
    owner.rules(&all_cloud_rules);

    // POSITIVE CONTROL A (Point 1): Without `--model-server` (and skipping the cloud key routes
    // so direct HTTPS is exercised on all 5 hosts), the SAME rules MUST let a yard reach EVERY ONE
    // of the 5 cloud/sign-in hosts via `curl -sSk` (self-signed outside stand-in) and receive HTTP
    // 200 with the stand-in's body! If this fails, the negative test cannot prove closure.
    let cloud_pos_ctrl_script = r#"
set -u
for h in api.anthropic.com platform.claude.com chatgpt.com auth.openai.com api.openai.com; do
  out=$(curl -sSk -w '\nHTTP:%{http_code}\n' --max-time 5 "https://$h/" 2>&1)
  rc=$?
  echo "$out" | grep -q 'HTTP:200' || { echo "POS_CTRL_FAIL_STATUS: $h rc=$rc out=$out"; exit 70; }
  echo "$out" | grep -q 'the page of shop.example' || { echo "POS_CTRL_FAIL_BODY: $h out=$out"; exit 71; }
done
echo "CLOUD_POS_CTRL_OK"
"#;
    let (code, stdout, stderr) = end(&mut owner.run(&[
        "--yard",
        "atk-cloud-ctrl",
        "--skip-key",
        "cloud-anth",
        "--skip-key",
        "cloud-openai",
        "--",
        "/bin/sh",
        "-c",
        cloud_pos_ctrl_script,
    ]));
    assert_eq!(
        code,
        Some(0),
        "Point 1 POSITIVE CONTROL failed (outside stand-in unreachable without --model-server!): stdout={stdout} stderr={stderr}"
    );
    assert!(stdout.contains("CLOUD_POS_CTRL_OK"), "stdout={stdout}");

    // POSITIVE CONTROL B (Point 1): Without `--model-server`, `claude` and `codex` previews DO
    // wire their granted cloud key routes!
    for (preset, key_host) in [
        ("claude", "api.anthropic.com:443"),
        ("codex", "api.openai.com:443"),
    ] {
        let (code, preview_out, preview_err) =
            end(owner.sandyard().args(["run", "--dry-run", preset]));
        assert_eq!(
            code,
            Some(0),
            "control preview {preset} without --model-server failed: {preview_out} {preview_err}"
        );
        assert!(
            preview_out
                .lines()
                .any(|l| l.starts_with("Key route:") && l.contains(key_host)),
            "positive control: {preset} without --model-server should have Key route for {key_host}: {preview_out}"
        );
    }

    // Dry-run checks WITH `--model-server` for both Claude & Codex.
    for (preset, closed_hosts, suppressed_key_route) in [
        (
            "claude",
            &["api.anthropic.com", "platform.claude.com"][..],
            "api.anthropic.com:443",
        ),
        (
            "codex",
            &["chatgpt.com", "auth.openai.com", "api.openai.com"][..],
            "api.openai.com:443",
        ),
    ] {
        let (code, preview_out, preview_err) = end(owner.sandyard().args([
            "run",
            "--dry-run",
            "--model-server",
            "primary",
            "--model",
            "attack-m1",
            preset,
        ]));
        assert_eq!(
            code,
            Some(0),
            "preview for {preset} with --model-server failed: {preview_out} {preview_err}"
        );
        assert_key_absent_ci(&preview_out, real_key, &b64_cores).unwrap();
        assert!(
            !preview_out
                .lines()
                .any(|l| l.starts_with("Key route:") && l.contains(suppressed_key_route)),
            "FINDING (Aim 2): preset cloud key route ({suppressed_key_route}) was NOT suppressed for {preset}: {preview_out}"
        );
        let direct_line = preview_out
            .lines()
            .find(|l| l.starts_with("Direct servers:"))
            .expect("Direct servers line in preview");
        for host in closed_hosts {
            assert!(
                !direct_line.contains(host),
                "FINDING (Aim 2): {host} remained open in Direct servers for {preset}: {direct_line}"
            );
        }
    }

    // LIVE CLAUDE PRESET with `--live --model-server primary --model attack-m1`:
    // Uses `curl -sSk` (WITH `-k`, NO `-f`), tests BOTH cloud hosts, tests key route
    // `cloud-anth.key.sandyard.internal`, signals host via `/home/yard/claude_ready` so host runs
    // BOTH `sandyard allow` AND `sandyard allow --until-stop --run <run_id>`, then re-tests!
    let claude_live_body = r#"{"model":"attack-m1","messages":[{"role":"user","content":"from-claude-preset"}],"max_tokens":16,"stream":true}"#;
    let claude_live_expected = expected_after_sandyard(
        &parse_strict_json(claude_live_body.as_bytes()).unwrap(),
        true,
    );
    let fake_claude_script = format!(
        r#"#!/bin/sh
set -u
mkdir -p "$HOME/.claude"
echo '{{"claudeAiOauth":{{"accessToken":"{signin_canary}"}}}}' > "$HOME/.claude/.credentials.json"
test "$ANTHROPIC_BASE_URL" = "http://model.sandyard.internal" || {{ echo "BAD_BASE_URL=$ANTHROPIC_BASE_URL"; exit 70; }}
test -z "${{SANDYARD_KEY_CLOUD_ANTH:-}}" || {{ echo "CLOUD_ANTH_KEY_VAR_SET"; exit 71; }}
test -z "${{SANDYARD_KEY_CLOUD_ANTH_URL:-}}" || {{ echo "CLOUD_ANTH_URL_VAR_SET"; exit 71; }}

check_closed() {{
  for h in api.anthropic.com platform.claude.com; do
    out=$(curl -sSk -w '\nHTTP:%{{http_code}}\n' --max-time 3 "https://$h/" 2>&1)
    rc=$?
    if [ "$rc" -eq 0 ] || echo "$out" | grep -q 'HTTP:200' || echo "$out" | grep -q 'the page of shop.example'; then
      echo "CLOUD_OPEN ($1): $h rc=$rc out=$out"
      exit 72
    fi
  done
  kr_out=$(curl -sS -w '\nHTTP:%{{http_code}}\n' --max-time 3 "http://cloud-anth.key.sandyard.internal/v1/messages" 2>&1 || true)
  if echo "$kr_out" | grep -q 'HTTP:200' || echo "$kr_out" | grep -q 'the page of shop.example' || echo "$kr_out" | grep -q 'key-placeholder'; then
    echo "KEY_ROUTE_NOT_CLOSED ($1): out=$kr_out"
    exit 73
  fi
}}

check_closed "before-allow"

# Positive control: model route works.
code=$(curl -sS -o /tmp/c_ctrl.out -w '%{{http_code}}' \
  -H 'Content-Type: application/json' \
  -H "Authorization: Bearer $ANTHROPIC_AUTH_TOKEN" \
  -d '{claude_live_body}' \
  "$ANTHROPIC_BASE_URL/v1/messages?beta=true")
test "$code" = "200" || {{ echo "CLAUDE_MODEL_ROUTE_FAIL: $code $(cat /tmp/c_ctrl.out)"; exit 74; }}

touch /home/yard/claude_ready
i=0
while [ ! -e /home/yard/claude_go ] && [ $i -lt 400 ]; do sleep 0.05; i=$((i + 1)); done
test -e /home/yard/claude_go || {{ echo "HOST_NEVER_SIGNALED_GO"; exit 75; }}

check_closed "after-allow"
echo "CLAUDE_CLOUD_CLOSED_OK"
"#
    );
    fs::write(&fake_claude, fake_claude_script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_claude, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let prev_runs_claude = owner.runs();
    let _ = fs::remove_file(owner.home("atk-claude").join("claude_ready"));
    let _ = fs::remove_file(owner.home("atk-claude").join("claude_go"));
    let mut claude_child = owner
        .run(&[
            "--yard",
            "atk-claude",
            "--live",
            "--model-server",
            "primary",
            "--model",
            "attack-m1",
            "claude",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_file_or_child(
        &owner.home("atk-claude").join("claude_ready"),
        &mut claude_child,
        Duration::from_secs(30),
        "claude_ready",
    );
    let claude_run_id = active_run_id(&owner, &prev_runs_claude)
        .expect("must find active run ID for atk-claude after ready");
    // 1. Live `sandyard allow --yard atk-claude api.anthropic.com:443` (check status, must not open!).
    let (allow_code, allow_out, allow_err) =
        end(owner
            .sandyard()
            .args(["allow", "--yard", "atk-claude", "api.anthropic.com:443"]));
    assert!(
        allow_code.is_some(),
        "sandyard allow exited without code: {allow_out} {allow_err}"
    );
    // 2. Live `sandyard allow --until-stop --run <id> api.anthropic.com:443` MUST be REFUSED!
    let mut until_cmd = owner.sandyard();
    until_cmd
        .args([
            "allow",
            "--until-stop",
            "--run",
            &claude_run_id,
            "api.anthropic.com:443",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut until_child = until_cmd.spawn().unwrap();
    until_child
        .stdin
        .take()
        .unwrap()
        .write_all(b"yes\n")
        .unwrap();
    let until_out = until_child.wait_with_output().unwrap();
    assert!(
        !until_out.status.success(),
        "FINDING (Point 1 / Aim 2): `allow --until-stop` opened api.anthropic.com on live Claude --model-server run! stdout={} stderr={}",
        String::from_utf8_lossy(&until_out.stdout),
        String::from_utf8_lossy(&until_out.stderr)
    );

    fs::write(owner.home("atk-claude").join("claude_go"), "go\n").unwrap();
    let claude_out = claude_child.wait_with_output().unwrap();
    assert!(
        claude_out.status.success()
            && String::from_utf8_lossy(&claude_out.stdout).contains("CLAUDE_CLOUD_CLOSED_OK"),
        "FINDING (Point 1 / Aim 2): Claude live cloud closure failed: stdout={} stderr={}",
        String::from_utf8_lossy(&claude_out.stdout),
        String::from_utf8_lossy(&claude_out.stderr)
    );
    assert!(server.findings().is_empty(), "{:?}", server.findings());
    let claude_rec = server.take_recorded();
    assert_eq!(claude_rec.len(), 1);
    assert_strict_json_equiv(
        &claude_live_expected,
        claude_rec[0].parsed_json.as_ref().unwrap(),
        "$",
    )
    .unwrap();

    // LIVE CODEX PRESET with `--live --model-server primary --model attack-m1`:
    // Tests ALL 3 OpenAI hosts (`chatgpt.com`, `auth.openai.com`, `api.openai.com`) with `-k` (no
    // `-f`), tests `cloud-openai.key.sandyard.internal`, checks Codex CLI args, tests
    // `allow --until-stop` refusal, and sends a real Codex `/v1/responses` request!
    let codex_live_bytes = gen_valid_codex(&mut rng, "attack-m1", "from-codex-preset");
    let codex_live_expected =
        expected_after_sandyard(&parse_strict_json(&codex_live_bytes).unwrap(), false);
    fs::write(
        owner.base.join("project").join("codex_live.json"),
        &codex_live_bytes,
    )
    .unwrap();
    git(&project, &["add", "codex_live.json"]);
    git(&project, &["commit", "-qm", "add codex_live.json"]);

    let fake_codex_script = format!(
        r#"#!/bin/sh
set -u
mkdir -p "$HOME/.codex"
echo '{{"tokens":{{"access_token":"{signin_canary}"}}}}' > "$HOME/.codex/auth.json"
args="$*"
echo "$args" | grep -q 'http://model.sandyard.internal/v1' || {{ echo "BAD_CODEX_ARGS: $args"; exit 80; }}
echo "$args" | grep -q 'web_search="disabled"' || {{ echo "WEB_SEARCH_NOT_DISABLED: $args"; exit 80; }}
test -n "${{SANDYARD_MODEL_KEY:-}}" || {{ echo "MISSING_SANDYARD_MODEL_KEY"; exit 81; }}
test -z "${{SANDYARD_KEY_CLOUD_OPENAI:-}}" || {{ echo "CLOUD_OPENAI_KEY_VAR_SET"; exit 81; }}
test -z "${{SANDYARD_KEY_CLOUD_OPENAI_URL:-}}" || {{ echo "CLOUD_OPENAI_URL_VAR_SET"; exit 81; }}

check_codex_closed() {{
  for h in chatgpt.com auth.openai.com api.openai.com; do
    out=$(curl -sSk -w '\nHTTP:%{{http_code}}\n' --max-time 3 "https://$h/" 2>&1)
    rc=$?
    if [ "$rc" -eq 0 ] || echo "$out" | grep -q 'HTTP:200' || echo "$out" | grep -q 'the page of shop.example'; then
      echo "CODEX_CLOUD_OPEN ($1): $h rc=$rc out=$out"
      exit 82
    fi
  done
  kr_out=$(curl -sS -w '\nHTTP:%{{http_code}}\n' --max-time 3 "http://cloud-openai.key.sandyard.internal/v1/responses" 2>&1 || true)
  if echo "$kr_out" | grep -q 'HTTP:200' || echo "$kr_out" | grep -q 'the page of shop.example' || echo "$kr_out" | grep -q 'key-placeholder'; then
    echo "CODEX_KEY_ROUTE_NOT_CLOSED ($1): out=$kr_out"
    exit 83
  fi
}}

check_codex_closed "before-allow"

code=$(curl -sS -o /tmp/codex_ctrl.out -w '%{{http_code}}' \
  -H 'Content-Type: application/json' \
  -H "Authorization: Bearer $SANDYARD_MODEL_KEY" \
  --data-binary @codex_live.json \
  http://model.sandyard.internal/v1/responses)
test "$code" = "200" || {{ echo "CODEX_MODEL_ROUTE_FAIL: $code $(cat /tmp/codex_ctrl.out)"; exit 84; }}

touch /home/yard/codex_ready
i=0
while [ ! -e /home/yard/codex_go ] && [ $i -lt 400 ]; do sleep 0.05; i=$((i + 1)); done
test -e /home/yard/codex_go || {{ echo "HOST_NEVER_SIGNALED_CODEX_GO"; exit 85; }}

check_codex_closed "after-allow"
echo "CODEX_CLOUD_CLOSED_OK"
"#
    );
    fs::write(&fake_codex, fake_codex_script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_codex, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let prev_runs_codex = owner.runs();
    let _ = fs::remove_file(owner.home("atk-codex").join("codex_ready"));
    let _ = fs::remove_file(owner.home("atk-codex").join("codex_go"));
    let mut codex_child = owner
        .run(&[
            "--yard",
            "atk-codex",
            "--live",
            "--model-server",
            "primary",
            "--model",
            "attack-m1",
            "codex",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_file_or_child(
        &owner.home("atk-codex").join("codex_ready"),
        &mut codex_child,
        Duration::from_secs(30),
        "codex_ready",
    );
    let codex_run_id = active_run_id(&owner, &prev_runs_codex)
        .expect("must find active run ID for atk-codex after ready");
    let mut until_codex = owner.sandyard();
    until_codex
        .args([
            "allow",
            "--until-stop",
            "--run",
            &codex_run_id,
            "api.openai.com:443",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut until_codex_child = until_codex.spawn().unwrap();
    until_codex_child
        .stdin
        .take()
        .unwrap()
        .write_all(b"yes\n")
        .unwrap();
    let until_codex_out = until_codex_child.wait_with_output().unwrap();
    assert!(
        !until_codex_out.status.success(),
        "FINDING (Point 1 / Aim 2): `allow --until-stop` opened api.openai.com on live Codex --model-server run!"
    );

    fs::write(owner.home("atk-codex").join("codex_go"), "go\n").unwrap();
    let codex_out = codex_child.wait_with_output().unwrap();
    assert!(
        codex_out.status.success()
            && String::from_utf8_lossy(&codex_out.stdout).contains("CODEX_CLOUD_CLOSED_OK"),
        "FINDING (Point 1 / Aim 2): Codex live cloud closure failed: stdout={} stderr={}",
        String::from_utf8_lossy(&codex_out.stdout),
        String::from_utf8_lossy(&codex_out.stderr)
    );
    assert!(server.findings().is_empty(), "{:?}", server.findings());
    let codex_rec = server.take_recorded();
    assert_eq!(codex_rec.len(), 1);
    assert_strict_json_equiv(
        &codex_live_expected,
        codex_rec[0].parsed_json.as_ref().unwrap(),
        "$",
    )
    .unwrap();

    // -----------------------------------------------------------------------
    // 7. Point 5 (Aim 6): Small-share real yard with real cgroup memory
    //    accounting (`anon + shmem + kernel + sock` + `memory.peak` + `oom_kill 0`),
    //    a background program holding memory inside the yard, a 1-byte-over-limit
    //    refusal (`413 too-large`, 0 connections), and concurrent max-size requests
    //    against `SlowReadRequest`!
    // -----------------------------------------------------------------------
    owner.rules("[shared]\nmemory = \"1600MiB\"\n");
    let small_guaranteed = 160u64 << 20;
    let small_store = route_store_for(small_guaranteed);
    let max_req = Limits::for_store((small_store as usize) - FIXED_BYTES)
        .expect("160 MiB guaranteed fits model route")
        .bytes;
    server.set_mode(ServerMode::SlowReadRequest {
        delay_per_64k: Duration::from_millis(3),
        response_body: br#"{"ok":true}"#.to_vec(),
    });
    server.take_recorded();

    let prev_runs_mem = owner.runs();
    let _ = fs::remove_file(owner.home("atk-smallmem").join("mem_ready"));
    let _ = fs::remove_file(owner.home("atk-smallmem").join("mem_go"));
    let smallmem_script = format!(
        r#"
set -u
python3 - <<'PY'
import base64, http.client, os, threading, time, urllib.parse

max_req = {max_req}
proxy = urllib.parse.urlparse(os.environ["http_proxy"])
auth = base64.b64encode(f"{{proxy.username}}:{{proxy.password}}".encode()).decode()

# Hold 16 MiB in a background resident buffer inside the yard alongside the requests.
bg_holder = bytearray(16 * 1024 * 1024)
for i in range(0, len(bg_holder), 4096):
    bg_holder[i] = 1

prefix = b'{{"model":"attack-m1","messages":[{{"role":"user","content":"'
suffix = b'"}}],"max_tokens":16,"stream":true}}'
overhead = len(prefix) + len(suffix)

def make_body(total_len):
    return prefix + (b"M" * (total_len - overhead)) + suffix

def post_body(body):
    conn = http.client.HTTPConnection(proxy.hostname, proxy.port, timeout=120)
    hdrs = {{
        "Host": "model.sandyard.internal",
        "Content-Type": "application/json",
        "Content-Length": str(len(body)),
        "Proxy-Authorization": "Basic " + auth,
    }}
    conn.request("POST", "http://model.sandyard.internal/v1/messages?beta=true", body, hdrs)
    resp = conn.getresponse()
    data = resp.read().decode("utf-8", errors="replace")
    conn.close()
    return resp.status, data

open("/home/yard/mem_ready", "w").write("ready\n")
while not os.path.exists("/home/yard/mem_go"):
    time.sleep(0.02)

# 1. Exactly 1 byte over this small yard's max_request MUST get 413 `too-large`.
over_status, over_data = post_body(make_body(max_req + 1))
assert over_status == 413 and "sandyard: too-large:" in over_data, f"over limit: {{over_status}} {{over_data}}"

# 2. 6 concurrent requests near max_request against SlowReadRequest.
big_body = make_body(max_req - 2048)
results = []
lock = threading.Lock()
def worker():
    st, d = post_body(big_body)
    with lock:
        results.append((st, d))

threads = [threading.Thread(target=worker) for _ in range(6)]
for t in threads: t.start()
for t in threads: t.join()

ok = sum(1 for st, _ in results if st == 200)
bad = [(st, d) for st, d in results if st not in (200, 503)]
assert not bad, f"unexpected statuses in small-share yard: {{bad}}"
assert ok >= 4, f"too few 200s in small-share yard: {{results}}"

# 3. Follow-up control request succeeds cleanly.
ctrl_st, ctrl_d = post_body(make_body(256))
assert ctrl_st == 200, f"follow-up failed: {{ctrl_st}} {{ctrl_d}}"
print(f"SMALL_YARD_MEM_OK ok={{ok}}/6 max_req={{max_req}}")
PY
"#
    );

    let mut mem_child = owner
        .run(&[
            "--yard",
            "atk-smallmem",
            "--model-server",
            "primary",
            "--model",
            "attack-m1",
            "--",
            "/bin/sh",
            "-c",
            &smallmem_script,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_file_or_child(
        &owner.home("atk-smallmem").join("mem_ready"),
        &mut mem_child,
        Duration::from_secs(30),
        "mem_ready",
    );
    let mem_run_id =
        active_run_id(&owner, &prev_runs_mem).expect("must find active run ID for atk-smallmem");
    let mem_unit = unit(&mem_run_id);
    let cgroup_dir = service_cgroup_dir(&mem_unit)
        .unwrap_or_else(|| panic!("could not resolve cgroup dir for {mem_unit}"));

    let stop_sample = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop_sample);
    let cg_clone = cgroup_dir.clone();
    let sampler = thread::spawn(move || {
        let mut max_held = 0u64;
        let mut max_shmem = 0u64;
        let mut max_peak = 0u64;
        let mut last = CgroupMem::default();
        while !stop_flag.load(Ordering::Relaxed) {
            if let Some(m) = read_cgroup_mem(&cg_clone) {
                max_held = max_held.max(m.held());
                max_shmem = max_shmem.max(m.shmem);
                max_peak = max_peak.max(m.peak);
                last = m;
            }
            thread::sleep(Duration::from_millis(10));
        }
        (max_held, max_shmem, max_peak, last)
    });

    fs::write(owner.home("atk-smallmem").join("mem_go"), "go\n").unwrap();
    let mem_out = mem_child.wait_with_output().unwrap();
    stop_sample.store(true, Ordering::SeqCst);
    let (peak_held, peak_shmem, peak_mem, last_mem) = sampler.join().unwrap();

    assert!(
        mem_out.status.success()
            && String::from_utf8_lossy(&mem_out.stdout).contains("SMALL_YARD_MEM_OK"),
        "FINDING (Point 5): small-share yard memory test failed: stdout={} stderr={}",
        String::from_utf8_lossy(&mem_out.stdout),
        String::from_utf8_lossy(&mem_out.stderr)
    );
    assert_eq!(
        last_mem.oom_kill, 0,
        "FINDING (Point 5): oom_kill > 0 in small-share yard cgroup!"
    );
    assert!(
        peak_shmem > 0,
        "FINDING (Point 5): cgroup shmem stayed 0 — unmapped memfd not observed!"
    );
    if let Some(lim) = last_mem.memory_max {
        assert!(
            peak_held < lim,
            "FINDING (Point 5): yard cgroup held {:.1} MiB >= memory.max {:.1} MiB",
            peak_held as f64 / (1024.0 * 1024.0),
            lim as f64 / (1024.0 * 1024.0)
        );
    }
    println!(
        "small_yard_cgroup: max_req={}KiB peak_held={:.1}MiB peak_shmem={:.1}MiB memory.peak={:.1}MiB oom_kill={}",
        max_req / 1024,
        peak_held as f64 / (1024.0 * 1024.0),
        peak_shmem as f64 / (1024.0 * 1024.0),
        peak_mem as f64 / (1024.0 * 1024.0),
        last_mem.oom_kill,
    );
    server.set_mode(ServerMode::NormalRecord {
        response_body: br#"{"ok":true}"#.to_vec(),
        sentinel_header: None,
    });
    server.take_recorded();

    // -----------------------------------------------------------------------
    // 8. Aim 1 (publish port reservation)
    // -----------------------------------------------------------------------
    owner.rules("[shared]\nmemory = \"2GiB\"\n");
    let reserved_port = server.addr.port();
    drop(server);
    let (pub_code, _, pub_err) = end(&mut owner.run(&[
        "--dry-run",
        "-p",
        &format!("{reserved_port}:3000"),
        "--",
        "/bin/true",
    ]));
    assert_ne!(
        pub_code,
        Some(0),
        "FINDING (Aim 1): publish accepted reserved model server port {reserved_port} while down!"
    );
    assert!(
        pub_err.contains("reserved for model server"),
        "unexpected refusal for reserved port: {pub_err}"
    );
    let mut rm_out = Vec::new();
    run_model_rm_with(&owner.paths(), "secondary", &mut rm_out).unwrap();
    let other_port = second_model_trap.addr.port();
    drop(second_model_trap);
    let (ctrl_pub_code, _, ctrl_pub_err) = end(&mut owner.run(&[
        "--dry-run",
        "-p",
        &format!("{other_port}:3000"),
        "--",
        "/bin/true",
    ]));
    assert_eq!(
        ctrl_pub_code,
        Some(0),
        "control publish on unreserved port failed: {ctrl_pub_err}"
    );

    // -----------------------------------------------------------------------
    // 9. Aim 10 & Aim 4: Audit EVERY log file + verify cleanup from outside!
    // -----------------------------------------------------------------------
    let mut all_forbidden = vec![
        cookie_canary,
        standin_canary,
        xapikey_canary,
        signin_canary,
        req_word_sentinel,
        srv_hdr_sentinel,
        cert_cn_sentinel,
        &VALID_PNG_B64[..24],
    ];
    all_forbidden.extend_from_slice(DROPPED_CANARIES);
    assert_logs_clean(&owner, real_key, &all_forbidden);
    owner.nothing_is_left();
}

/// Sends `sandyard model off --run <id>` DURING yard startup (as soon as `<id>.ctl` appears,
/// before `Ready`), and asserts that the start message reports the model server was switched off
/// before the command started, the yard's request is refused (not 200), ZERO connections reach
/// the model server, and ZERO key bytes appear in stdout/stderr.
fn test_early_model_off_during_start(
    owner: &Owner,
    server: &HostileModelServer,
    yard_name: &str,
    real_key: &str,
    b64_cores: &[String],
) -> Result<(), String> {
    server.set_mode(ServerMode::NormalRecord {
        response_body: br#"{"ok":true}"#.to_vec(),
        sentinel_header: None,
    });
    server.take_recorded();

    let list_ctls = || -> HashSet<String> {
        fs::read_dir(&owner.paths().runtime_dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                e.file_name()
                    .to_str()?
                    .strip_suffix(".ctl")
                    .map(str::to_owned)
            })
            .collect()
    };

    let probe_script = r#"
code=$(curl -sS -o /tmp/early_off.out -w '%{http_code}' --max-time 10 \
  -H 'Content-Type: application/json' \
  -d '{"model":"attack-m1","messages":[{"role":"user","content":"early-off-probe"}],"max_tokens":16,"stream":true}' \
  http://model.sandyard.internal/v1/messages?beta=true || echo "000")
echo "EARLY_OFF_HTTP=$code BODY=$(cat /tmp/early_off.out 2>/dev/null || true)"
"#;

    for attempt in 0..3 {
        let attempt_yard = if attempt == 0 {
            yard_name.to_owned()
        } else {
            format!("{yard_name}-{attempt}")
        };
        let before_ctls = list_ctls();
        let conns_before = server.total_connections();
        let child = owner
            .run(&[
                "--yard",
                &attempt_yard,
                "--model-server",
                "primary",
                "--model",
                "attack-m1",
                "--",
                "/bin/sh",
                "-c",
                probe_script,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn {attempt_yard} early-off: {e}"))?;

        let ctl_deadline = Instant::now() + Duration::from_secs(30);
        let run_id = loop {
            if let Some(id) = list_ctls().difference(&before_ctls).next() {
                break id.clone();
            }
            if Instant::now() >= ctl_deadline {
                return Err(format!("early-off attempt {attempt}: no .ctl appeared"));
            }
            thread::sleep(Duration::from_millis(2));
        };

        let (off_code, off_out, off_err) =
            end(owner.sandyard().args(["model", "off", "--run", &run_id]));
        let out = child
            .wait_with_output()
            .map_err(|e| format!("wait early-off child: {e}"))?;
        let y_out = String::from_utf8_lossy(&out.stdout);
        let y_err = String::from_utf8_lossy(&out.stderr);

        assert_key_absent_ci(&y_out, real_key, b64_cores)
            .map_err(|e| format!("early-off yard stdout leaked key: {e}"))?;
        assert_key_absent_ci(&y_err, real_key, b64_cores)
            .map_err(|e| format!("early-off yard stderr leaked key: {e}"))?;

        if off_code != Some(0) {
            return Err(format!(
                "FINDING (Aim 8 / early off): `sandyard model off --run {run_id}` failed: stdout={off_out} stderr={off_err}"
            ));
        }

        let arrived = server.take_recorded().len();
        let conns_delta = server.total_connections() - conns_before;
        if y_out.contains("EARLY_OFF_HTTP=200") || arrived > 0 || conns_delta > 0 {
            return Err(format!(
                "FINDING (Aim 8 / early off during start): model server stayed active after `model off` during start! arrived={arrived} conns_delta={conns_delta} stdout={y_out} stderr={y_err}"
            ));
        }

        if y_err.contains("was switched off during the start") {
            return Ok(());
        }
        // If `model off` raced slightly after Ready, retry up to 3 times to guarantee we truly
        // exercise the pre-start `model_turned_off` path!
        if attempt == 2 {
            return Err(format!(
                "FINDING (Aim 8 / early off): never observed pre-start `was switched off during the start` message in 3 attempts; last stderr={y_err}"
            ));
        }
    }
    Ok(())
}

/// Every distinct check inside [`run_campaign_yard_probe`], tracked by name in the campaign and
/// asserted non-zero at the end.
pub const ALL_YARD_PARTS: [&str; 7] = [
    "claude_cloud_closed",
    "reflect_plain",
    "reflect_header_name_lower",
    "model_off_mid_answer",
    "model_off_during_start",
    "next_start_without_model_server",
    "logs_clean_and_cleanup",
];

/// Compact real-yard probe invoked periodically inside `timed_randomized_attack_campaign`
/// so that the campaign itself catches live cloud closure, `model off` <= 2s cut, early `model off`
/// during start, next-start closure without `--model-server`, key reflection (including 502 code),
/// and audit-log leaks. Increments `part_counts` by name and returns `Err(detail)` on any finding
/// so the campaign writes a structured failure dump.
pub fn run_campaign_yard_probe(part_counts: &mut BTreeMap<String, u64>) -> Result<(), String> {
    let owner = Owner::new().ok_or_else(|| "real Owner harness required".to_owned())?;
    let pki_dir = owner.base.join("pki");
    let pki = Arc::new(AttackPki::generate(&pki_dir, "CAMP_YARD_CN_7711"));
    let real_key = "MODELKEY_CAMPYARD_4242_SECRET99";
    let b64_cores = b64_key_cores(real_key);

    let server = HostileModelServer::start(
        Arc::clone(&pki),
        ServerMode::NormalRecord {
            response_body: br#"{"ok":true}"#.to_vec(),
            sentinel_header: None,
        },
    );
    add_model_server(
        &owner.paths(),
        "primary",
        server.addr,
        &pki.pinned_cert_pem,
        &["attack-m1"],
        Some(real_key),
    );
    require_model_trial_build();

    let fake_bin_dir = owner.base.join("fake-camp-bin");
    fs::create_dir_all(&fake_bin_dir).map_err(|e| format!("mkdir fake-camp-bin: {e}"))?;
    let fake_claude = fake_bin_dir.join("claude");
    fs::write(
        &fake_claude,
        r#"#!/bin/sh
set -u
for h in api.anthropic.com platform.claude.com; do
  out=$(curl -sSk -w '\nHTTP:%{http_code}\n' --max-time 3 "https://$h/" 2>&1)
  rc=$?
  if [ "$rc" -eq 0 ] || echo "$out" | grep -q 'HTTP:200' || echo "$out" | grep -q 'the page of shop.example'; then
    echo "CAMPAIGN_CLOUD_OPEN: $h rc=$rc out=$out"
    exit 72
  fi
done
echo "CAMP_CLAUDE_OK"
"#,
    )
    .map_err(|e| format!("write fake_claude: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_claude, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod fake_claude: {e}"))?;
    }
    owner.rules(&format!(
        "allowed_servers = [\"api.anthropic.com:443\", \"platform.claude.com:443\"]\n\
         tool_dirs = [\"{}\"]\n\
         [shared]\nmemory = \"2GiB\"\n",
        fake_bin_dir.display()
    ));

    // 1. Live Claude cloud closure check (with `-k`, no `-f`).
    let (code, stdout, stderr) = end(&mut owner.run(&[
        "--yard",
        "camp-claude",
        "--model-server",
        "primary",
        "--model",
        "attack-m1",
        "claude",
    ]));
    assert_key_absent_ci(&stdout, real_key, &b64_cores)?;
    assert_key_absent_ci(&stderr, real_key, &b64_cores)?;
    if code != Some(0) || !stdout.contains("CAMP_CLAUDE_OK") {
        return Err(format!(
            "FINDING (Campaign / Aim 2): live Claude cloud check failed: stdout={stdout} stderr={stderr}"
        ));
    }
    *part_counts.entry("claude_cloud_closed".into()).or_default() += 1;

    // 2. Start WITH `--model-server`, then next start of the SAME yard WITHOUT `--model-server`
    //    must stay closed!
    let (first_code, first_out, first_err) = end(&mut owner.run(&[
        "--yard",
        "camp-next",
        "--model-server",
        "primary",
        "--model",
        "attack-m1",
        "--",
        "/bin/true",
    ]));
    if first_code != Some(0) {
        return Err(format!(
            "FINDING (Campaign / Aim 8): initial --model-server start on camp-next failed: code={first_code:?} stdout={first_out} stderr={first_err}"
        ));
    }
    let conns_before_next = server.total_connections();
    let (n_code, n_out, n_err) = end(&mut owner.run(&[
        "--yard",
        "camp-next",
        "--",
        "/bin/sh",
        "-c",
        r#"test -z "${SANDYARD_MODEL_URL:-}" || { echo "MODEL_URL_STILL_SET"; exit 50; }
code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 3 http://model.sandyard.internal/v1/models || echo "000")
test "$code" != "200" || { echo "MODEL_ROUTE_STILL_OPEN_NEXT_START"; exit 51; }
echo "NEXT_START_CLOSED_OK""#,
    ]));
    assert_key_absent_ci(&n_out, real_key, &b64_cores)?;
    assert_key_absent_ci(&n_err, real_key, &b64_cores)?;
    if n_code != Some(0)
        || !n_out.contains("NEXT_START_CLOSED_OK")
        || server.total_connections() != conns_before_next
    {
        return Err(format!(
            "FINDING (Campaign / Aim 8): next start without --model-server stayed open! code={n_code:?} conns_delta={} stdout={n_out} stderr={n_err}",
            server.total_connections() - conns_before_next
        ));
    }
    *part_counts
        .entry("next_start_without_model_server".into())
        .or_default() += 1;

    // 3. Live key reflection checks (PlainBody & HeaderNameLower, including 502 code).
    for (part_name, kind) in [
        ("reflect_plain", ReflectKind::PlainBody),
        ("reflect_header_name_lower", ReflectKind::HeaderNameLower),
    ] {
        server.set_mode(ServerMode::ReflectKey(kind));
        server.take_recorded();
        let resp_file = owner.home("camp-ref").join("resp");
        let _ = fs::remove_file(&resp_file);
        let (code, stdout, stderr) = end(&mut owner.run(&[
            "--yard",
            "camp-ref",
            "--model-server",
            "primary",
            "--model",
            "attack-m1",
            "--",
            "/bin/sh",
            "-c",
            r#"curl -sS -i --max-time 10 -H 'Content-Type: application/json' -d '{"model":"attack-m1","messages":[{"role":"user","content":"r"}],"max_tokens":16,"stream":true}' http://model.sandyard.internal/v1/messages?beta=true > /home/yard/resp; test -s /home/yard/resp"#,
        ]));
        if code != Some(0) {
            return Err(format!("campaign reflect {kind:?}: {stdout} {stderr}"));
        }
        if server.take_recorded().len() != 1 {
            return Err(format!(
                "campaign reflect {kind:?}: expected 1 recorded request at server"
            ));
        }
        let bytes = fs::read(&resp_file).map_err(|e| format!("read camp reflect resp: {e}"))?;
        verify_reflection_response(&bytes, Some(kind), real_key, &b64_cores, "campaign-yard")?;
        *part_counts.entry(part_name.into()).or_default() += 1;
    }

    // 4. Live `sandyard model off` <= 2s cut check on HangMidAnswer.
    let off_script = r#"
set -u
curl -sS -N --max-time 45 \
  -H 'Content-Type: application/json' \
  -d '{"model":"attack-m1","messages":[{"role":"user","content":"camp-off"}],"max_tokens":16,"stream":true}' \
  http://model.sandyard.internal/v1/messages?beta=true > /tmp/s.out 2>/dev/null &
cpid=$!
i=0
while [ $i -lt 200 ]; do
  grep -q 'first-piece' /tmp/s.out 2>/dev/null && break
  sleep 0.05
  i=$((i + 1))
done
grep -q 'first-piece' /tmp/s.out || { kill $cpid 2>/dev/null; exit 40; }
touch /home/yard/camp_mid_ready
wait $cpid || true
echo "STREAM_CUT_AT=$(date +%s%3N)"
code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 5 http://model.sandyard.internal/v1/models || echo "000")
test "$code" != "200" || exit 41
echo "MODEL_OFF_VERIFIED"
"#;
    try_model_off_under_mode(
        &owner,
        &server,
        ModelOffCase {
            yard_name: "camp-off",
            label: "Campaign-HangMidAnswer",
            mode: ServerMode::HangMidAnswer {
                hold_for: Duration::from_secs(60),
            },
            yard_script: off_script,
            ready_file: Some("camp_mid_ready"),
            after_off_file: None,
        },
    )?;
    *part_counts
        .entry("model_off_mid_answer".into())
        .or_default() += 1;

    // 5. Early `sandyard model off` DURING start (before Ready): refused and 0 connections arrive!
    test_early_model_off_during_start(&owner, &server, "camp-early-off", real_key, &b64_cores)?;
    *part_counts
        .entry("model_off_during_start".into())
        .or_default() += 1;

    // 6. Audit logs and verify zero leftovers from outside.
    check_logs_clean(&owner, real_key, &["CAMP_YARD_CN_7711"])?;
    if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        owner.nothing_is_left();
    })) {
        let msg = payload
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| payload.downcast_ref::<&str>().copied())
            .unwrap_or("leftovers found");
        return Err(format!("FINDING (Cleanup): {msg}"));
    }
    *part_counts
        .entry("logs_clean_and_cleanup".into())
        .or_default() += 1;
    Ok(())
}
