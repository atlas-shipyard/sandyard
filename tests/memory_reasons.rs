//! F154: memory end causes in the launcher, `attach`, `log`, and `result`, plus `sandyard ls`
//! with ten yards, held memory without file cache, guaranteed/limit memory, blocked connections,
//! and estimated remaining capacity.
//!
//! All tests here start real yards or fill memory, so they skip outside the throwaway CI machine.

mod helpers;

use helpers::{
    failpoints::{self, ASK, may_flood, processes, signal, until},
    memory::{everything_is_written, outside_leaves},
    owner::{Owner, end, property, unit},
    terminal::{Guard, Window},
};
use sandyard::{
    json::{SCHEMA_VERSION, VERSION_FIELD},
    ls::{LsOutput, YardState},
    types::*,
};
use serde_json::Value;
use std::{
    ffi::CString,
    fs::{self, File},
    io::Read,
    os::unix::{
        ffi::OsStrExt,
        fs::{FileExt, MetadataExt},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

const MIB: u64 = 1 << 20;
const SOON: Duration = Duration::from_secs(60);

/// All yards of this user share one `sandyard.slice`, so tests here run one after the other.
fn alone() -> Option<(MutexGuard<'static, ()>, Owner)> {
    static ONE: Mutex<()> = Mutex::new(());
    if !may_flood() {
        return None;
    }
    let turn = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let owner = Owner::new()?;
    Some((turn, owner))
}

fn validate_ls_json(raw: &str) -> (Value, LsOutput) {
    assert_eq!(raw.matches('\n').count(), 1, "{raw:?}");
    let value: Value = serde_json::from_str(raw.trim_end_matches('\n')).unwrap();
    let schema: Value = serde_json::from_str(include_str!("../docs/schema/ls.json")).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    assert!(
        validator.is_valid(&value),
        "ls --json failed schema: {:?}\n{value}",
        validator.iter_errors(&value).collect::<Vec<_>>()
    );
    assert_eq!(value[VERSION_FIELD], SCHEMA_VERSION);
    let parsed: LsOutput = serde_json::from_value(value.clone()).unwrap();
    (value, parsed)
}

fn log_summary_json(owner: &Owner, run: &str) -> Value {
    let (code, out, err) = end(owner.sandyard().args(["log", "--json", "--run", run]));
    assert_eq!((code, err.as_str()), (Some(0), ""), "{out}");
    let value: Value = serde_json::from_str(out.trim_end()).unwrap();
    let log_schema: Value = serde_json::from_str(include_str!("../docs/schema/log.json")).unwrap();
    let summary_schema: Value =
        serde_json::from_str(include_str!("../docs/schema/summary.json")).unwrap();
    let registry = jsonschema::Registry::new()
        .add("https://example.invalid/log.json", log_schema)
        .unwrap()
        .prepare()
        .unwrap();
    let validator = jsonschema::options()
        .with_registry(&registry)
        .with_base_uri("https://example.invalid/summary.json")
        .build(&summary_schema)
        .unwrap();
    assert!(
        validator.is_valid(&value),
        "log --json failed schema: {:?}\n{value}",
        validator.iter_errors(&value).collect::<Vec<_>>()
    );
    value
}

fn result_json(owner: &Owner, yard: &str) -> (Value, String) {
    let (code, out, err) = end(owner.sandyard().args(["result", "--json", "--yard", yard]));
    assert_eq!((code, err.as_str()), (Some(0), ""), "{out}");
    let value: Value = serde_json::from_str(out.trim_end()).unwrap();
    let schema: Value = serde_json::from_str(include_str!("../docs/schema/result.json")).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    assert!(
        validator.is_valid(&value),
        "result --json failed schema: {:?}\n{value}",
        validator.iter_errors(&value).collect::<Vec<_>>()
    );
    let (code, text, err) = end(owner.sandyard().args(["result", "--yard", yard]));
    assert_eq!((code, err.as_str()), (Some(0), ""), "{text}");
    (value, text)
}

fn slice_oom_count() -> u64 {
    let out = Command::new("/usr/bin/systemctl")
        .args([
            "--user",
            "show",
            "sandyard.slice",
            "-p",
            "ControlGroup",
            "--value",
        ])
        .output()
        .unwrap();
    let group = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if group.is_empty() {
        return 0;
    }
    let path = format!("/sys/fs/cgroup{group}/memory.events.local");
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| {
            raw.lines()
                .find_map(|line| line.strip_prefix("oom "))
                .and_then(|v| v.trim().parse::<u64>().ok())
        })
        .unwrap_or(0)
}

/// Interactive/background program that holds memory as instructed by `~/want` (`<mib> <rate_mib_s>`),
/// and can optionally fill file cache on `~/cache` or exit cleanly on `~/done`.
const HOLDER_PROGRAM: &str = r#"
exec /usr/bin/python3 -c '
import mmap, os, time
home, have = os.environ["HOME"], []
open(home + "/ready", "w").write("ok\n")
while not os.path.exists(home + "/done"):
    if os.path.exists(home + "/cache"):
        os.remove(home + "/cache")
        os.system("head -c 140M /dev/zero > ~/cached.bin && sync ~/cached.bin && cat ~/cached.bin > /dev/null && touch ~/cached_done")
    try:
        want, rate = map(int, open(home + "/want").read().split())
    except (OSError, ValueError):
        want, rate = 0, 0
    for _ in range(min(max(0, want - len(have)), max(1, rate // 200))):
        have.append(mmap.mmap(-1, 1 << 20, mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS))
        have[-1].write(bytes([1]) * (1 << 20))
    while len(have) > want:
        have.pop().close()
    time.sleep(0.005)
'"#;

struct LiveYard {
    name: String,
    run: String,
    launcher: Guard,
    supervisor: i32,
    group: PathBuf,
}

fn spawn_holder_with_extra(owner: &Owner, name: &str, mem_mib: u64, extra: &[&str]) -> LiveYard {
    spawn(owner, name, Some(mem_mib), extra, HOLDER_PROGRAM)
}

fn spawn(
    owner: &Owner,
    name: &str,
    mem_mib: Option<u64>,
    extra: &[&str],
    program: &str,
) -> LiveYard {
    let before = owner.runs();
    let mut cmd = owner.sandyard();
    cmd.arg("run");
    if let Some(mib) = mem_mib {
        cmd.args(["--memory", &format!("{mib}M")]);
    }
    cmd.args([
        "--max-processes",
        "128",
        "--cpus",
        "1",
        "--time-limit",
        "600s",
        "--yard",
        name,
    ]);
    cmd.args(extra);
    cmd.args(["--", "/bin/sh", "-c", program]);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let launcher = Guard(cmd.spawn().unwrap());
    until("yard ready", SOON, || {
        owner.home(name).join("ready").exists()
    });
    let run = owner
        .runs()
        .into_iter()
        .find(|r| !before.contains(r))
        .expect("run id must appear");
    let supervisor = processes(&unit(&run))
        .into_iter()
        .find(|(_, line)| line.contains(" internal-supervisor"))
        .expect("supervisor pid")
        .0;
    let group = PathBuf::from(format!(
        "/sys/fs/cgroup{}",
        property(&unit(&run), "ControlGroup")
    ));
    LiveYard {
        name: name.to_owned(),
        run,
        launcher,
        supervisor,
        group,
    }
}

fn spawn_holder(owner: &Owner, name: &str, mem_mib: u64) -> LiveYard {
    spawn_holder_with_extra(owner, name, mem_mib, &[])
}

fn set_want(owner: &Owner, name: &str, mib: u64, rate: u64) {
    let home = owner.home(name);
    fs::write(home.join("want.new"), format!("{mib} {rate}\n")).unwrap();
    fs::rename(home.join("want.new"), home.join("want")).unwrap();
}

fn held_mib(group: &Path) -> u64 {
    let read = |name: &str| fs::read_to_string(group.join(name)).unwrap_or_default();
    let all: u64 = read("memory.current").trim().parse().unwrap_or(0);
    let stat = read("main/memory.stat");
    let of = |key: &str| {
        stat.lines()
            .find_map(|line| line.strip_prefix(key))
            .map_or(0, |n| n.trim().parse::<u64>().unwrap())
    };
    let files = (of("active_file ") + of("inactive_file "))
        .min(of("file ").saturating_sub(of("shmem ") + of("unevictable ")));
    let back = files + of("slab_reclaimable ").min(128 * MIB);
    all.saturating_sub(back) / MIB
}

fn wait_held(group: &Path, target_mib: u64) {
    until("yard holds memory", SOON, || {
        held_mib(group) + 6 >= target_mib
    });
}

fn wait_dead(group: &Path) {
    until("yard ended", SOON, || {
        !fs::read_to_string(group.join("main/cgroup.events"))
            .is_ok_and(|raw| raw.contains("populated 1"))
    });
}

fn finish_stderr(yard: &mut LiveYard) -> (Option<i32>, String) {
    let mut err = String::new();
    if let Some(mut stderr) = yard.launcher.0.stderr.take() {
        let _ = stderr.read_to_string(&mut err);
    }
    let code = yard.launcher.end().code();
    (code, err)
}

fn finish_clean(owner: &Owner, yards: Vec<LiveYard>) {
    for y in &yards {
        let _ = fs::write(owner.home(&y.name).join("done"), "");
    }
    for mut y in yards {
        let (code, err) = finish_stderr(&mut y);
        assert_eq!(code, Some(0), "yard {} failed: {err}", y.name);
    }
}

fn run_with_memory(owner: &Owner, memory: &str, words: &[&str]) -> Command {
    let mut cmd = owner.sandyard();
    cmd.args([
        "run",
        "--memory",
        memory,
        "--max-processes",
        "128",
        "--cpus",
        "1.5",
        "--time-limit",
        "120s",
    ]);
    cmd.args(words);
    cmd.stdin(Stdio::null());
    cmd
}

#[test]
fn usual_yard_memory_explains_a_request_above_the_shared_limit() {
    let Some((_turn, owner)) = alone() else {
        return;
    };
    owner.rules("[limits]\nmemory = \"2GiB\"\n[shared]\nmemory = \"1GiB\"\n");
    let (code, preview, err) = end(owner.sandyard().args(["run", "--dry-run", "--", "true"]));
    assert_eq!(code, Some(0), "{err}");
    let (code, _, start) = end(owner.sandyard().args(["run", "--", "/usr/bin/true"]));
    assert_eq!(code, Some(0), "{start}");
    owner.nothing_is_left();
    let notice = "You asked for 2 GiB of memory. The shared limit (`memory` under `[shared]`) caps this yard at 1 GiB.";
    for text in [preview, start] {
        assert_eq!(text.matches(notice).count(), 1, "{text}");
    }
}

#[test]
fn usual_yard_memory_agrees_in_preview_service_listing_and_record() {
    let Some((_turn, owner)) = alone() else {
        return;
    };
    let usual = YardLimits::default().memory_bytes;
    let memory = format!("{} of memory,", shown_bytes(usual));
    let (code, preview, err) = end(owner.sandyard().args(["run", "--dry-run", "--", "true"]));
    assert_eq!(code, Some(0), "{err}");
    assert!(
        preview.contains(&format!("Yard limits: {memory}")),
        "{preview}"
    );

    let mut yard = spawn(&owner, "yard-1", None, &[], HOLDER_PROGRAM);
    let limit = fs::read_to_string(yard.group.join("memory.max")).unwrap();
    let (code, listing, err) = end(owner.sandyard().args(["ls", "--json"]));
    fs::write(owner.home(&yard.name).join("done"), "").unwrap();
    let (status, start) = finish_stderr(&mut yard);
    assert_eq!(status, Some(0), "{start}");
    owner.nothing_is_left();
    assert!(start.contains(&format!("Limits: {memory}")), "{start}");
    assert_eq!(limit.trim(), usual.to_string());
    assert_eq!(code, Some(0), "{err}");
    let (_, list) = validate_ls_json(&listing);
    assert_eq!(list.yards[0].memory_limit_bytes, Some(usual));

    owner.rules("[limits]\nmemory = \"256MiB\"\n");
    let log = log_summary_json(&owner, &yard.run);
    assert_eq!(log["data"]["events"][0]["limits"]["memory_bytes"], usual);
    let (result, _) = result_json(&owner, &yard.name);
    assert_eq!(result["data"]["run"]["id"], yard.run);
    assert_eq!(result["data"]["run"]["end_reason"], "command-exited");
    owner.nothing_is_left();
}

/// Verifies `own-limit` (including via `sandyard attach`), `for-other-yards`, `for-computer`,
/// `memory-guard` (via cgroup `user.oomd_ooms` xattr vs plain SIGKILL control), and ordinary-exit
/// control across launcher, `attach`, `log`, `log --json`, `result`, and `result --json`.
#[test]
fn memory_causes_reach_launcher_attach_log_and_result() {
    let Some((_turn, owner)) = alone() else {
        return;
    };

    // Give the 6G retry example room even where the usual shared limit is smaller.
    owner.rules("[shared]\nmemory = \"6GiB\"\n");
    // 1. Control: ordinary exit has NO `memory_cause` anywhere.
    let (code, _, err) = end(&mut owner.run(&["--yard", "yard-ctrl", "--", "/usr/bin/true"]));
    assert_eq!(code, Some(0), "{err}");
    let ctrl_run = owner.runs().pop().unwrap();
    let ctrl_log = log_summary_json(&owner, &ctrl_run);
    assert_eq!(ctrl_log["data"]["reason"], "command-exited");
    assert!(ctrl_log["data"].get("memory_cause").is_none());
    let (ctrl_res, _) = result_json(&owner, "yard-ctrl");
    assert_eq!(ctrl_res["data"]["run"]["end_reason"], "command-exited");
    assert!(ctrl_res["data"]["run"].get("memory_cause").is_none());
    owner.nothing_is_left();

    // 2. `own-limit` in launcher, `log`, and `result`.
    let before_slice_oom = slice_oom_count();
    let eat = "x = [bytearray(1 << 20) for _ in range(384)]";
    let (code, _, err) = end(&mut run_with_memory(
        &owner,
        "256M",
        &["--yard", "yard-own", "--", "/usr/bin/python3", "-c", eat],
    ));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(
        err.contains("The yard was ended because memory ran out.\n"),
        "{err}"
    );
    assert!(
        err.contains(
            "If this yard alone needs more, give it a higher limit, for example with --memory 6G."
        ),
        "{err}"
    );
    assert_eq!(slice_oom_count(), before_slice_oom);
    let own_run = owner.runs().into_iter().find(|r| r != &ctrl_run).unwrap();
    let own_log = log_summary_json(&owner, &own_run);
    assert_eq!(own_log["data"]["reason"], "memory-limit-exceeded");
    assert_eq!(own_log["data"]["memory_cause"], "own-limit");
    let (own_res, own_res_text) = result_json(&owner, "yard-own");
    assert_eq!(
        own_res["data"]["run"]["end_reason"],
        "memory-limit-exceeded"
    );
    assert_eq!(own_res["data"]["run"]["memory_cause"], "own-limit");
    assert!(own_res_text.contains("own memory limit"), "{own_res_text}");
    owner.nothing_is_left();

    // 3. `own-limit` delivered through `sandyard attach`.
    let mut bg = owner.sandyard();
    bg.args([
        "run",
        "--unattended",
        "--memory",
        "256M",
        "--yard",
        "yard-attach",
        "--",
        "/bin/sh",
        "-c",
        "echo ready; touch ~/ready; while [ ! -f ~/go ]; do sleep 0.05; done; exec /usr/bin/python3 -c 'x = [bytearray(1 << 20) for _ in range(384)]'",
    ]);
    bg.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut bg_child = Guard(bg.spawn().unwrap());
    until("attach yard ready", SOON, || {
        owner.home("yard-attach").join("ready").exists()
    });
    let mut window = Window::new(30, 200);
    let mut attach_cmd = owner.sandyard();
    attach_cmd.args(["attach", "--yard", "yard-attach"]);
    let mut attached = window.start(&mut attach_cmd);
    window.read_to("ready\r\n");
    fs::write(owner.home("yard-attach").join("go"), "").unwrap();
    let attach_status = attached.end();
    assert_eq!(attach_status.code(), Some(REFUSAL_EXIT_CODE));
    let _ = bg_child.end();
    while window.look(50) {}
    let shown = window.shown();
    assert!(
        shown.contains(
            "If this yard alone needs more, give it a higher limit, for example with --memory 6G."
        ),
        "attach output did not show own-limit sentence:\n{shown}"
    );
    owner.nothing_is_left();

    // 4. `for-other-yards` (memory watch).
    owner.rules("[shared]\nmemory = \"1000MiB\"\n");
    let y0 = spawn_holder(&owner, "yard-foy-0", 512);
    let y1 = spawn_holder(&owner, "yard-foy-1", 512);
    let mut y2 = spawn_holder(&owner, "yard-foy-2", 512);
    let before_slice_oom = slice_oom_count();
    set_want(&owner, &y0.name, 90, 400);
    wait_held(&y0.group, 90);
    set_want(&owner, &y1.name, 420, 400);
    wait_held(&y1.group, 420);
    std::thread::sleep(Duration::from_secs(3));
    set_want(&owner, &y2.name, 450, 60);
    wait_dead(&y2.group);
    let (code, err) = finish_stderr(&mut y2);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(
        err.contains(
            "All yards together had too little memory, and this one used more than its guaranteed part. Run fewer yards at once, or start this one with --guarantee-memory."
        ),
        "{err}"
    );
    assert_eq!(slice_oom_count(), before_slice_oom);
    let foy_log = log_summary_json(&owner, &y2.run);
    assert_eq!(foy_log["data"]["reason"], "memory-limit-exceeded");
    assert_eq!(foy_log["data"]["memory_cause"], "for-other-yards");
    let (foy_res, _) = result_json(&owner, &y2.name);
    assert_eq!(foy_res["data"]["run"]["memory_cause"], "for-other-yards");
    finish_clean(&owner, vec![y0, y1]);
    owner.nothing_is_left();

    // 5. `for-computer` (memory watch, low host MemAvailable while slice is below 90%).
    owner.rules("[shared]\nmemory = \"3000MiB\"\n");
    everything_is_written();
    let yc0 = spawn_holder(&owner, "yard-fc-0", 512);
    let mut yc1 = spawn_holder(&owner, "yard-fc-1", 512);
    // Keep yc0 clearly inside its 300 MiB guaranteed part (accounting for ~50 MiB process
    // overhead) so the watch only ends yc1 when host MemAvailable drops below 512 MiB.
    set_want(&owner, &yc0.name, 180, 400);
    wait_held(&yc0.group, 180);
    let outside = outside_leaves(400);
    let before_slice_oom = slice_oom_count();
    set_want(&owner, &yc1.name, 380, 60);
    wait_dead(&yc1.group);
    drop(outside);
    let (code, err) = finish_stderr(&mut yc1);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(
        err.contains("This computer had too little memory left"),
        "{err}"
    );
    assert_eq!(slice_oom_count(), before_slice_oom);
    let fc_log = log_summary_json(&owner, &yc1.run);
    assert_eq!(fc_log["data"]["reason"], "memory-limit-exceeded");
    assert_eq!(fc_log["data"]["memory_cause"], "for-computer");
    let (fc_res, _) = result_json(&owner, &yc1.name);
    assert_eq!(fc_res["data"]["run"]["memory_cause"], "for-computer");
    finish_clean(&owner, vec![yc0]);
    owner.nothing_is_left();

    // 6. `memory-guard` (cgroup `user.oomd_ooms` xattr + SIGKILL vs plain SIGKILL control).
    owner.rules("");
    let mut yg = spawn_holder(&owner, "yard-guard", 512);
    let main_cg = yg.group.join("main");
    let cpath = CString::new(main_cg.as_os_str().as_bytes()).unwrap();
    // SAFETY: valid C strings and 1-byte buffer to set user.oomd_ooms on our own unit's cgroup.
    let rc = unsafe {
        libc::setxattr(
            cpath.as_ptr(),
            c"user.oomd_ooms".as_ptr(),
            b"1".as_ptr().cast(),
            1,
            0,
        )
    };
    assert_eq!(
        rc,
        0,
        "owner must be able to set user.oomd_ooms on delegated main cgroup: {}",
        std::io::Error::last_os_error()
    );
    failpoints::kill(yg.supervisor);
    let (code, err) = finish_stderr(&mut yg);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(err.contains("systemd-oomd"), "{err}");
    let guard_log = log_summary_json(&owner, &yg.run);
    assert_eq!(guard_log["data"]["reason"], "memory-limit-exceeded");
    assert_eq!(guard_log["data"]["memory_cause"], "memory-guard");
    let (guard_res, _) = result_json(&owner, &yg.name);
    assert_eq!(guard_res["data"]["run"]["memory_cause"], "memory-guard");

    // 6b. Whole-unit kill from outside with `user.oomd_kill` on the unit cgroup (simulating
    //     systemd-oomd ending both the yard programs and the supervisor together in an
    //     `--unattended` run): ExecStopPost (`internal-cleanup`) reads the mark, and `run`, `log`,
    //     and `result` report `memory-guard` while the next `ls` sees `stopped` (not `stale`).
    let mut ygu = spawn_holder_with_extra(&owner, "yard-guard-unit", 512, &["--unattended"]);
    let unit_cpath = CString::new(ygu.group.as_os_str().as_bytes()).unwrap();
    // SAFETY: valid C strings and 1-byte buffer to set user.oomd_kill on our unit's cgroup.
    let rc = unsafe {
        libc::setxattr(
            unit_cpath.as_ptr(),
            c"user.oomd_kill".as_ptr(),
            b"1".as_ptr().cast(),
            1,
            0,
        )
    };
    assert_eq!(
        rc,
        0,
        "owner must be able to set user.oomd_kill on unit cgroup: {}",
        std::io::Error::last_os_error()
    );
    // `systemctl kill --kill-whom=all` answers "Invalid argument" on Ubuntu 24.04 with Linux 6.8,
    // because the yard has a control group with threads.
    fs::write(ygu.group.join("cgroup.kill"), "1").unwrap();
    let (code, err) = finish_stderr(&mut ygu);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(
        err.contains("The yard was ended because memory ran out.\n"),
        "{err}"
    );
    assert!(err.contains("systemd-oomd"), "{err}");
    assert!(
        !err.contains("The end is still not written"),
        "launcher should receive memory-guard from ExecStopPost, not time out: {err}"
    );
    let (ls_code, ls_json, ls_err) = end(owner.sandyard().args(["ls", "--json"]));
    assert_eq!((ls_code, ls_err.as_str()), (Some(0), ""));
    let (_, ls_out) = validate_ls_json(&ls_json);
    let ygu_entry = ls_out
        .yards
        .iter()
        .find(|y| y.yard.as_str() == "yard-guard-unit")
        .expect("yard-guard-unit in ls");
    assert_eq!(ygu_entry.state, YardState::Stopped);
    let unit_guard_log = log_summary_json(&owner, &ygu.run);
    assert_eq!(unit_guard_log["data"]["reason"], "memory-limit-exceeded");
    assert_eq!(unit_guard_log["data"]["memory_cause"], "memory-guard");
    let (unit_guard_res, _) = result_json(&owner, &ygu.name);
    assert_eq!(
        unit_guard_res["data"]["run"]["memory_cause"],
        "memory-guard"
    );

    // Positive control: plain SIGKILL without `user.oomd_ooms` is `supervisor-error`, never
    // `memory-guard`.
    let mut yk = spawn_holder(&owner, "yard-plain-kill", 512);
    failpoints::kill(yk.supervisor);
    let (code, err) = finish_stderr(&mut yk);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(!err.contains("memory ran out"), "{err}");
    let kill_log = log_summary_json(&owner, &yk.run);
    assert_eq!(kill_log["data"]["reason"], "supervisor-error");
    assert!(kill_log["data"].get("memory_cause").is_none());
    owner.nothing_is_left();

    // 7. `unknown`: remove `RUN.look` before the yard hits its limit so cleanup cannot tell which
    //    limit fired and openly reports `unknown` instead of guessing.
    //    (A live host-wide kernel OOM for `computer` would have to exhaust all RAM and swap in the
    //    test VM without killing the test runner or systemd, so `computer` is covered by the unit
    //    tests of `classify_memory_kill` instead.)
    let mut yu = spawn_holder(&owner, "yard-unknown", 256);
    let look_path = owner.paths().run_look_path(&RunId::new(&yu.run).unwrap());
    until("RUN.look created", SOON, || look_path.exists());
    fs::remove_file(&look_path).unwrap();
    assert!(!look_path.exists());
    set_want(&owner, &yu.name, 384, 20_000);
    wait_dead(&yu.group);
    let (code, err) = finish_stderr(&mut yu);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(
        err.contains("The yard was ended because memory ran out.\n"),
        "{err}"
    );
    assert!(
        err.contains("Which limit was reached cannot be known."),
        "{err}"
    );
    let unk_log = log_summary_json(&owner, &yu.run);
    assert_eq!(unk_log["data"]["reason"], "memory-limit-exceeded");
    assert_eq!(unk_log["data"]["memory_cause"], "unknown");
    let (unk_res, unk_res_text) = result_json(&owner, &yu.name);
    assert_eq!(
        unk_res["data"]["run"]["end_reason"],
        "memory-limit-exceeded"
    );
    assert_eq!(unk_res["data"]["run"]["memory_cause"], "unknown");
    assert!(unk_res_text.contains("cannot be known"), "{unk_res_text}");
    owner.nothing_is_left();
}

/// Four programs that read a file at random places. With too little room for it, nearly all their time
/// goes into waiting for what Linux has just taken away. The file lies in the project: the home folder of
/// a yard is in memory, and small.
const WAITER_PROGRAM: &str = r#"
touch ~/ready
exec /usr/bin/python3 -c '
import os, random, threading
size = 300
with open("large", "wb") as out:
    for _ in range(size):
        out.write(os.urandom(1 << 20))
    out.flush()
    os.fsync(out.fileno())
for seed in range(3):
    if not os.fork():
        break
else:
    seed = 3
have = os.urandom(25 << 20)
def reads(seed):
    r, f = random.Random(seed), os.open("large", os.O_RDONLY)
    os.posix_fadvise(f, 0, 0, os.POSIX_FADV_RANDOM)
    while True:
        two = [r.randrange(size << 8) << 12 for _ in range(2)]
        for place in two + two:
            os.pread(f, 4096, place)
for n in range(8):
    threading.Thread(target=reads, args=(seed * 100 + n,)).start()
'"#;

/// When programs wait too long for memory, the guard of the system (`systemd-oomd`) can end the whole
/// desktop. Before that, exactly the yard that waits ends, and says why. The guard here is only
/// planned, so nothing else can end: the watch believes that it looks at the shared slice.
#[cfg(debug_assertions)]
#[test]
fn the_yard_that_waits_for_memory_ends_before_the_guard_and_no_other_one() {
    let Some((_turn, owner)) = alone() else {
        return;
    };
    let plan = owner.paths().config_file.with_file_name("test-guard");
    fs::create_dir_all(plan.parent().unwrap()).unwrap();
    let full = |group: &Path| {
        let text = fs::read_to_string(group.join("memory.pressure")).unwrap_or_default();
        let full = text
            .lines()
            .find_map(|line| line.strip_prefix("full avg10="));
        full.map_or(0.0, |n| {
            n.split(' ').next().unwrap().parse::<f64>().unwrap()
        })
    };
    // The second time no guard is there. Then nobody ends for this, however long the programs wait.
    for guard in [true, false] {
        // 200 percent is never reached. A machine with a real guard must not count here.
        fs::write(&plan, if guard { "50" } else { "200" }).unwrap();
        let quiet = spawn_holder(&owner, &format!("yard-quiet-{guard}"), 512);
        let name = format!("yard-waits-{guard}");
        let mut waits = spawn(&owner, &name, Some(512), &[], WAITER_PROGRAM);
        fs::write(waits.group.join("memory.high"), "150M").unwrap();
        let slice = waits.group.parent().unwrap().to_owned();
        until("the programs wait", SOON, || full(&slice) > 50.0);
        let since = Instant::now();
        let lives = |yard: &LiveYard| {
            fs::read_to_string(yard.group.join("main/cgroup.events"))
                .is_ok_and(|raw| raw.contains("populated 1"))
        };
        while lives(&waits) && since.elapsed() < Duration::from_secs(25) {
            std::thread::sleep(Duration::from_millis(50));
        }
        let took = since.elapsed();
        assert!(lives(&quiet));
        if guard {
            assert!(took > Duration::from_secs(5), "{took:?}");
            assert!(took < Duration::from_secs(18), "{took:?}");
            let (code, err) = finish_stderr(&mut waits);
            assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
            assert!(err.contains("waited too long for memory"), "{err}");
            let log = log_summary_json(&owner, &waits.run);
            assert_eq!(log["data"]["reason"], "memory-limit-exceeded");
            assert_eq!(log["data"]["memory_cause"], "before-memory-guard");
            let (result, _) = result_json(&owner, &name);
            assert_eq!(result["data"]["run"]["memory_cause"], "before-memory-guard");
        } else {
            assert!(lives(&waits), "ended after {took:?} without a guard");
            assert!(full(&slice) > 50.0, "the programs wait no more");
            let (code, _, err) = end(owner.sandyard().args(["stop", "--yard", &name]));
            assert_eq!(code, Some(0), "{err}");
            finish_stderr(&mut waits);
        }
        finish_clean(&owner, vec![quiet]);
        owner.nothing_is_left();
    }
}

/// Another supervisor ends a yard that hangs, and then the cleanup hangs too, as with a slow disk. The
/// order still says why, also when another command cleans up before the launcher asks. Without an order
/// nobody knows it.
#[cfg(debug_assertions)]
#[test]
fn a_yard_that_was_killed_for_an_order_says_why_although_its_cleanup_was_cut_off() {
    let Some((_turn, owner)) = alone() else {
        return;
    };
    let config = owner.paths().config_file;
    let hold = config.with_file_name("test-hold-cleanup");
    let held = config.with_file_name("test-cleanup-held");
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    for (way, ordered) in [
        ("first", true),
        ("stop", true),
        ("sweep", true),
        ("none", false),
    ] {
        let mut yard = spawn_holder(&owner, &format!("yard-cut-{way}"), 300);
        fs::write(&hold, "").unwrap();
        if ordered {
            // An order for the computer that is taken. See `Order::word` in src/memory.rs.
            let uid = fs::metadata("/proc/self").unwrap().uid();
            let path = format!("/run/user/{uid}/sandyard-orders");
            let orders = File::options().read(true).write(true).open(path).unwrap();
            let mut all = Vec::new();
            (&orders).read_to_end(&mut all).unwrap();
            let words = all
                .chunks(8)
                .map(|w| u64::from_ne_bytes(w.try_into().unwrap()));
            let number = words.map(|word| word >> 36).max().unwrap() + 1;
            let group = u64::from(fs::metadata(&yard.group).unwrap().ino() as u32);
            let word = number << 36 | 1 << 34 | group << 2 | 2;
            orders
                .write_all_at(&word.to_ne_bytes(), number % 1024 * 8)
                .unwrap();
        }
        if matches!(way, "stop" | "sweep") {
            // It asks only after the other command.
            signal(yard.launcher.0.id() as i32, libc::SIGSTOP);
        }
        fs::write(yard.group.join("main/cgroup.kill"), "1").unwrap();
        until("the cleanup hangs", SOON, || held.exists());
        // systemd ends it after 15 seconds. The launcher must not hang at the same file afterwards.
        until("the cleanup was cut off", SOON, || !yard.group.exists());
        fs::remove_file(&hold).unwrap();
        if matches!(way, "stop" | "sweep") {
            until("systemd gave up", SOON, || {
                property(&unit(&yard.run), "ActiveState") == "failed"
            });
            if way == "stop" {
                let (code, _, err) = end(owner.sandyard().args(["stop", "--run", &yard.run]));
                assert_eq!(code, Some(0), "{err}");
            } else {
                let (result, _) = result_json(&owner, &yard.name);
                assert_eq!(result["data"]["run"]["memory_cause"], "for-computer");
            }
            let run = RunId::new(&*yard.run).unwrap();
            assert!(!owner.paths().run_look_path(&run).exists());
            let log = log_summary_json(&owner, &yard.run);
            assert_eq!(log["data"]["memory_cause"], "for-computer");
            signal(yard.launcher.0.id() as i32, libc::SIGCONT);
        }
        let (_, err) = finish_stderr(&mut yard);
        let log = log_summary_json(&owner, &yard.run);
        if ordered {
            assert!(err.contains("too little memory left"), "{err}");
            assert_eq!(log["data"]["reason"], "memory-limit-exceeded", "{err}");
            assert_eq!(log["data"]["memory_cause"], "for-computer", "{err}");
        } else {
            assert!(err.contains("an error in Sandyard"), "{err}");
            assert_eq!(log["data"]["reason"], "supervisor-error", "{err}");
        }
        fs::remove_file(&held).unwrap();
        owner.nothing_is_left();
    }
}

/// Only the suite of the installed program sets this, and ci.yml on GitHub's computers. A kernel can
/// end a yard too slowly for two ends in the same tenth of a second, and the test then says so instead
/// of failing.
#[cfg(debug_assertions)]
const MAY_MISS: &str = "SANDYARD_TEST_SAME_TENTH_MAY_MISS";

/// One attempt with two ends: how far apart they were, and for each of the two yards what its
/// launcher said and the cause in its log.
#[cfg(debug_assertions)]
struct Pair {
    gap: Duration,
    own: (String, String),
    shared: (String, String),
}

/// Every attempt names both causes right, and one attempt ends both yards within a tenth of a second.
/// With `may_miss` a miss of the tenth passes, and the answer is the line that says it.
#[cfg(debug_assertions)]
fn judge(pairs: &[Pair], may_miss: bool) -> Result<Option<String>, String> {
    for Pair { own, shared, .. } in pairs {
        if !own.0.contains("own memory limit") || own.1 != "own-limit" {
            return Err(format!("yard-pair-own must stay own-limit: {own:?}"));
        }
        if !shared.0.contains("shared memory limit") || shared.1 != "shared-limit" {
            return Err(format!("shared victim must be shared-limit: {shared:?}"));
        }
    }
    let Some(gap) = pairs.iter().map(|pair| pair.gap).min() else {
        return Err("no attempt was made".to_owned());
    };
    if gap <= Duration::from_millis(100) {
        Ok(None)
    } else if may_miss {
        let ms = gap.as_millis();
        Ok(Some(format!(
            "NOT SHOWN: same tenth not reached, smallest gap {ms} ms"
        )))
    } else {
        Err(format!(
            "expected own-limit and shared-limit ends within 100 ms in at least one attempt (smallest gap: {gap:?})"
        ))
    }
}

#[cfg(debug_assertions)]
#[test]
fn a_missed_tenth_passes_only_with_the_switch_and_right_causes() {
    let pair = |ms, own: &str, shared: &str| Pair {
        gap: Duration::from_millis(ms),
        own: ("its own memory limit".to_owned(), own.to_owned()),
        shared: ("the shared memory limit".to_owned(), shared.to_owned()),
    };
    let right = |ms| pair(ms, "own-limit", "shared-limit");
    let missed = [right(504), right(173)];
    assert!(judge(&missed, false).is_err());
    let line = "NOT SHOWN: same tenth not reached, smallest gap 173 ms";
    assert_eq!(judge(&missed, true), Ok(Some(line.to_owned())));
    assert_eq!(judge(&[right(504), right(40)], false), Ok(None));
    // A wrong or a missing cause stays red, also with the switch and also within the tenth.
    for (own, shared) in [
        ("shared-limit", "shared-limit"),
        ("own-limit", "own-limit"),
        ("", "shared-limit"),
        ("own-limit", ""),
    ] {
        for ms in [40, 173] {
            let pairs = [right(504), pair(ms, own, shared)];
            assert!(judge(&pairs, true).is_err(), "{own:?} {shared:?} {ms}");
        }
    }
}

/// Verifies `shared-limit` (with the memory watch disabled via debug failpoint) AND two ends in
/// the same tenth of a second (`own-limit` + `shared-limit`) keeping their exact causes.
#[cfg(debug_assertions)]
#[test]
fn shared_limit_and_two_ends_in_the_same_tenth_of_a_second() {
    let Some((_turn, owner)) = alone() else {
        return;
    };
    owner.rules("[shared]\nmemory = \"1000MiB\"\n");
    let plan = owner.paths().config_file.with_file_name("test-memory");
    fs::write(&plan, "off").unwrap();

    let populated = |group: &Path| {
        fs::read_to_string(group.join("main/cgroup.events"))
            .is_ok_and(|raw| raw.contains("populated 1"))
    };

    // 1. Single `shared-limit` end: every yard has a 700 MiB own limit so the surviving yard stays
    //    well below its own limit after the sibling is killed at the 1000 MiB shared limit.
    let y0 = spawn_holder(&owner, "yard-sl-0", 700);
    let y1 = spawn_holder(&owner, "yard-sl-1", 700);
    let y2 = spawn_holder(&owner, "yard-sl-2", 700);
    let before_slice_oom = slice_oom_count();
    set_want(&owner, &y0.name, 90, 400);
    wait_held(&y0.group, 90);
    set_want(&owner, &y1.name, 460, 400);
    wait_held(&y1.group, 460);
    set_want(&owner, &y2.name, 520, 200);
    until("one of y1/y2 died at shared limit", SOON, || {
        !populated(&y1.group) || !populated(&y2.group)
    });
    assert!(
        slice_oom_count() > before_slice_oom,
        "kernel slice oom counter must have incremented"
    );
    let mut alive = vec![y0];
    let mut victim = if !populated(&y2.group) {
        alive.push(y1);
        y2
    } else {
        alive.push(y2);
        y1
    };
    let (code, err) = finish_stderr(&mut victim);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(err.contains("shared memory limit"), "{err}");
    let sl_log = log_summary_json(&owner, &victim.run);
    assert_eq!(sl_log["data"]["reason"], "memory-limit-exceeded");
    assert_eq!(sl_log["data"]["memory_cause"], "shared-limit");
    let (sl_res, _) = result_json(&owner, &victim.name);
    assert_eq!(sl_res["data"]["run"]["memory_cause"], "shared-limit");
    finish_clean(&owner, alive);
    owner.nothing_is_left();

    // 2. Two ends in the same tenth of a second: `own-limit` beside `shared-limit`. Both b and c
    //    have 700 MiB own limits so the shared-limit survivor stays clearly below its own limit,
    //    and b + c exceeds 1000 MiB even if `a` dies a few milliseconds earlier.
    let mut pairs = Vec::new();
    for attempt in 0..5 {
        let own_name = format!("yard-pair-own-{attempt}");
        let sh1_name = format!("yard-pair-sh1-{attempt}");
        let sh2_name = format!("yard-pair-sh2-{attempt}");
        let mut a = spawn_holder(&owner, &own_name, 256);
        let b = spawn_holder(&owner, &sh1_name, 700);
        let c = spawn_holder(&owner, &sh2_name, 700);
        set_want(&owner, &a.name, 200, 400);
        wait_held(&a.group, 200);
        set_want(&owner, &b.name, 420, 400);
        wait_held(&b.group, 420);
        set_want(&owner, &c.name, 260, 400);
        wait_held(&c.group, 260);
        // Trigger both at the same moment at full speed and record each kernel OOM instant.
        set_want(&owner, &c.name, 600, 20_000);
        set_want(&owner, &a.name, 380, 20_000);
        let mut a_died: Option<Instant> = None;
        let mut sh_died: Option<Instant> = None;
        let deadline = Instant::now() + SOON;
        while a_died.is_none() || sh_died.is_none() {
            assert!(
                Instant::now() < deadline,
                "both yards must die (a_died={a_died:?}, sh_died={sh_died:?})"
            );
            if a_died.is_none() && !populated(&a.group) {
                a_died = Some(Instant::now());
            }
            if sh_died.is_none() && (!populated(&b.group) || !populated(&c.group)) {
                sh_died = Some(Instant::now());
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        let (t_a, t_sh) = (a_died.unwrap(), sh_died.unwrap());
        let gap = if t_a >= t_sh {
            t_a.duration_since(t_sh)
        } else {
            t_sh.duration_since(t_a)
        };
        let cause = |run: &str| {
            log_summary_json(&owner, run)["data"]["memory_cause"]
                .as_str()
                .unwrap_or_default()
                .to_owned()
        };

        let (_, err_a) = finish_stderr(&mut a);
        let own = (err_a, cause(&a.run));
        let (mut sh_victim, sh_survivor) = if !populated(&c.group) { (c, b) } else { (b, c) };
        let (_, err_sh) = finish_stderr(&mut sh_victim);
        let shared = (err_sh, cause(&sh_victim.run));
        pairs.push(Pair { gap, own, shared });
        finish_clean(&owner, vec![sh_survivor]);
        owner.nothing_is_left();
        if gap <= Duration::from_millis(100) {
            break;
        }
    }
    match judge(&pairs, std::env::var_os(MAY_MISS).is_some()) {
        Ok(None) => {}
        Ok(Some(line)) => println!("\n{line}"),
        Err(why) => panic!("{why}"),
    }
    let _ = fs::remove_file(&plan);
    owner.nothing_is_left();
}

/// Stopping a yard as the owner while memory is genuinely short (> 90% of the shared limit, the
/// watch's shortage threshold) records `stopped-by-owner`, never a memory death.
#[test]
fn owner_stop_while_memory_is_short_is_not_a_memory_end() {
    let Some((_turn, owner)) = alone() else {
        return;
    };
    // Three yards with `--guarantee-memory` of 1000 MiB each fill the 3000 MiB shared limit. Each
    // stays ~60 MiB below its 1000 MiB guaranteed part (~940 MiB total including ~40 MiB process
    // overhead), so total held (~2820 MiB) exceeds 90% (> 2700 MiB) and the real watch sees
    // `Memory::Short` on every look without choosing any yard, while staying safely below 3000 MiB.
    owner.rules("[shared]\nmemory = \"3000MiB\"\n");
    let y0 = spawn_holder_with_extra(&owner, "yard-stop-0", 1000, &["--guarantee-memory"]);
    let y1 = spawn_holder_with_extra(&owner, "yard-stop-1", 1000, &["--guarantee-memory"]);
    let mut y2 = spawn_holder_with_extra(&owner, "yard-stop-2", 1000, &["--guarantee-memory"]);
    set_want(&owner, &y0.name, 900, 1_000);
    wait_held(&y0.group, 900);
    set_want(&owner, &y1.name, 900, 1_000);
    wait_held(&y1.group, 900);
    set_want(&owner, &y2.name, 900, 1_000);
    wait_held(&y2.group, 900);
    // Let the watch complete several 100 ms looks while memory is > 90% full (> 2700 MiB).
    std::thread::sleep(Duration::from_millis(500));
    let total_held = held_mib(&y0.group) + held_mib(&y1.group) + held_mib(&y2.group);
    assert!(
        total_held > 2_700,
        "expected memory to be short (> 2700 MiB of 3000 MiB) before owner stop, saw {total_held} MiB"
    );

    let (code, _, err) = end(owner.sandyard().args(["stop", "--yard", &y2.name]));
    assert_eq!(code, Some(0), "{err}");
    let (_, launcher_err) = finish_stderr(&mut y2);
    assert!(
        launcher_err.contains("The run was stopped."),
        "{launcher_err}"
    );
    assert!(!launcher_err.contains("memory ran out"), "{launcher_err}");
    let log = log_summary_json(&owner, &y2.run);
    assert_eq!(log["data"]["reason"], "stopped-by-owner");
    assert!(log["data"].get("memory_cause").is_none());
    let (res, _) = result_json(&owner, &y2.name);
    assert_eq!(res["data"]["run"]["end_reason"], "stopped-by-owner");
    assert!(res["data"]["run"].get("memory_cause").is_none());

    finish_clean(&owner, vec![y0, y1]);
    owner.nothing_is_left();
}

/// F154 `ls` and `ls --json` with ten yards:
/// - held memory without file cache (vs raw `memory.current` control),
/// - guaranteed memory and memory limit,
/// - unlanded commits and 3 real blocked connections,
/// - does not wait while the start lock is held,
/// - `0 more yards fit` with 10 running, `2 more yards fit` after 2 end,
/// - all ten stay at the exact same places after ending.
#[test]
fn ls_shows_ten_yards_memory_blocked_and_room_without_waiting_for_a_start() {
    let Some((_turn, owner)) = alone() else {
        return;
    };
    // 2560 MiB shared -> 256 MiB guaranteed per yard -> 10 yards fit exactly.
    owner.rules("[shared]\nmemory = \"2560MiB\"\n[limits]\nmemory = \"512M\"\n");

    // Give yard-1 one unlanded commit via `diff`.
    let commit_script = "\
        echo one > one.txt && \
        git add one.txt && \
        git -c user.name=Agent -c user.email=agent@example.invalid commit -qm 'work'";
    let (code, _, err) =
        end(&mut owner.run(&["--yard", "yard-1", "--", "/bin/sh", "-c", commit_script]));
    assert_eq!(code, Some(0), "{err}");
    let (code, _, err) = end(owner.sandyard().args(["diff", "--yard", "yard-1"]));
    assert_eq!(code, Some(0), "{err}");
    owner.nothing_is_left();

    // Start yard-1 with 3 real blocked connections + 140 MiB file cache + holder loop.
    let before = owner.runs();
    let y1_script = format!(
        r#"/usr/bin/python3 - <<'END'
{ASK}
for host in ('blocked-a.example', 'blocked-b.example', 'blocked-c.example'):
    ask(host)
END
{HOLDER_PROGRAM}"#
    );
    let mut cmd = owner.sandyard();
    cmd.args([
        "run",
        "--memory",
        "512M",
        "--max-processes",
        "128",
        "--cpus",
        "1",
        "--time-limit",
        "600s",
        "--yard",
        "yard-1",
        "--",
        "/bin/sh",
        "-c",
        &y1_script,
    ]);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let y1_launcher = Guard(cmd.spawn().unwrap());
    until("yard-1 ready", SOON, || {
        owner.home("yard-1").join("ready").exists()
    });
    let y1_run = owner
        .runs()
        .into_iter()
        .find(|r| !before.contains(r))
        .unwrap();
    let y1_sup = processes(&unit(&y1_run))
        .into_iter()
        .find(|(_, line)| line.contains(" internal-supervisor"))
        .unwrap()
        .0;
    let y1_group = PathBuf::from(format!(
        "/sys/fs/cgroup{}",
        property(&unit(&y1_run), "ControlGroup")
    ));
    let mut yards = vec![LiveYard {
        name: "yard-1".into(),
        run: y1_run,
        launcher: y1_launcher,
        supervisor: y1_sup,
        group: y1_group,
    }];

    // Start yards 2..=10 first, then populate 140 MiB of fresh file cache in yard-1 right before
    // listing so starting the other nine yards cannot reclaim yard-1's page cache beforehand.
    for i in 2..=10 {
        yards.push(spawn_holder(&owner, &format!("yard-{i}"), 512));
    }
    fs::write(owner.home("yard-1").join("cache"), "").unwrap();
    until("yard-1 cached file", SOON, || {
        owner.home("yard-1").join("cached_done").exists()
    });

    // Hold the start lock (`/run/user/UID/systemd`) to prove `ls` never waits for a starting yard.
    let uid = fs::metadata("/proc/self").unwrap().uid();
    let start_lock = File::open(format!("/run/user/{uid}/systemd")).unwrap();
    start_lock.lock().unwrap();
    let t0 = Instant::now();
    let (code, json_10, err) = end(owner.sandyard().args(["ls", "--json"]));
    let elapsed = t0.elapsed();
    let (code_t, table_10, err_t) = end(owner.sandyard().arg("ls"));
    drop(start_lock);
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert_eq!((code_t, err_t.as_str()), (Some(0), ""));
    assert!(
        elapsed < Duration::from_secs(10),
        "ls took {elapsed:?} while start lock was held"
    );

    let (_, list_10) = validate_ls_json(&json_10);
    assert_eq!(list_10.yards.len(), 10);
    assert_eq!(list_10.more_yards_fit, Some(0));
    assert!(
        table_10.contains("0 more yards fit (estimate, with default limits)."),
        "{table_10}"
    );
    let order_10: Vec<String> = list_10
        .yards
        .iter()
        .map(|y| y.yard.as_str().to_owned())
        .collect();

    // Inspect yard-1: held memory excludes the 140 MiB file cache (positive control: raw
    // `memory.current` includes it), guaranteed == 256 MiB, limit == 512 MiB, unlanded == 1,
    // blocked == 3.
    let y1_entry = list_10
        .yards
        .iter()
        .find(|y| y.yard.as_str() == "yard-1")
        .unwrap();
    let raw_current: u64 = fs::read_to_string(yards[0].group.join("memory.current"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let ls_mem = y1_entry.memory_bytes.expect("yard-1 memory");
    assert!(
        raw_current >= 120 * MIB,
        "positive control: raw memory.current ({raw_current}) should include file cache"
    );
    assert!(
        ls_mem + 60 * MIB < raw_current,
        "ls memory_bytes ({ls_mem}) must exclude reclaimable file cache (raw={raw_current})"
    );
    assert_eq!(y1_entry.memory_guaranteed_bytes, Some(256 * MIB));
    assert_eq!(y1_entry.memory_limit_bytes, Some(512 * MIB));
    assert_eq!(y1_entry.unlanded_commits, Some(1));
    assert_eq!(y1_entry.blocked_connections, Some(3));
    assert!(!y1_entry.blocked_connections_more);

    // End 2 yards (yard-9 and yard-10) -> "2 more yards fit" and order unchanged.
    let ended_two = yards.split_off(8);
    finish_clean(&owner, ended_two);

    let (code, json_8, err) = end(owner.sandyard().args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let (_, list_8) = validate_ls_json(&json_8);
    assert_eq!(list_8.more_yards_fit, Some(2));
    let order_8: Vec<String> = list_8
        .yards
        .iter()
        .map(|y| y.yard.as_str().to_owned())
        .collect();
    assert_eq!(order_8, order_10);
    for stopped_name in ["yard-9", "yard-10"] {
        let entry = list_8
            .yards
            .iter()
            .find(|y| y.yard.as_str() == stopped_name)
            .unwrap();
        assert_eq!(entry.state, YardState::Stopped);
        assert_eq!(entry.memory_bytes, None);
        assert_eq!(entry.memory_guaranteed_bytes, None);
        assert_eq!(entry.memory_limit_bytes, None);
    }

    let (code, table_8, err) = end(owner.sandyard().arg("ls"));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert!(
        table_8.contains("2 more yards fit (estimate, with default limits)."),
        "{table_8}"
    );

    // End the remaining 8 yards -> all 10 stay at the exact same places; yard-1 still shows
    // unlanded == 1 and blocked == 3.
    finish_clean(&owner, yards);
    owner.nothing_is_left();

    let (code, json_0, err) = end(owner.sandyard().args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let (_, list_0) = validate_ls_json(&json_0);
    let order_0: Vec<String> = list_0
        .yards
        .iter()
        .map(|y| y.yard.as_str().to_owned())
        .collect();
    assert_eq!(order_0, order_10);
    let y1_stopped = list_0
        .yards
        .iter()
        .find(|y| y.yard.as_str() == "yard-1")
        .unwrap();
    assert_eq!(y1_stopped.state, YardState::Stopped);
    assert_eq!(y1_stopped.unlanded_commits, Some(1));
    assert_eq!(y1_stopped.blocked_connections, Some(3));
    assert!(!y1_stopped.blocked_connections_more);
    assert_eq!(list_0.more_yards_fit, Some(10));
}
