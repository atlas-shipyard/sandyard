#[path = "helpers/locks.rs"]
mod locks;

use locks::wait_until_lock_free;
use sandyard::{service::*, types::*};
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::Command,
    sync::{Mutex, MutexGuard},
};

/// The right to put something into `sandyard.slice`. All services of this user share that slice,
/// and `systemd-run` does not take the lock that the starts of Sandyard take. A service that it
/// starts between the look of a probe and its call makes systemd refuse the probe. So a test keeps
/// its turn until everything that it has put there is gone.
struct Turn(#[allow(dead_code)] MutexGuard<'static, ()>);

fn turn() -> Turn {
    static ONE: Mutex<()> = Mutex::new(());
    // A test that failed is no reason for the next one to fail.
    Turn(ONE.lock().unwrap_or_else(|e| e.into_inner()))
}

/// The probe `limits`, as a start makes it.
fn probe(rules: &Rules) -> ProbeReport {
    let [own, _] = probe_limits_of_both(rules);
    own
}

/// The probe of this computer, with its real systemd.
fn probe_in_turn(_: &Turn) -> ProbeReport {
    probe(&Rules::default())
}

/// A service in the slice that no start of Sandyard knows about.
fn foreign_service(_: &Turn) -> Command {
    let mut command = Command::new("/usr/bin/systemd-run");
    command.args(["--user", "-p", "Slice=sandyard.slice"]);
    command
}

fn spec(base: &Path) -> SupervisorStartSpec {
    let run_id = RunId::new(format!(
        "-b09-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
    .unwrap();
    let yard_id = YardId::new("shop-1").unwrap();
    let paths = SandyardPaths::with_base(base);
    SupervisorStartSpec {
        access: Default::default(),
        read_only: Vec::new(),
        env: Vec::new(),
        run_id: run_id.clone(),
        paths: paths.clone(),
        project: ProjectIdentity {
            project_id: "p1".into(),
            grant_id: String::new(),
            project_name: "shop".into(),
            git_common_dir: PathBuf::from("/tmp/repo/.git"),
            worktree_root: PathBuf::from("/tmp/repo"),
            worktree_id: "w1".into(),
            invoked_in_subdir: None,
        },
        layout: YardLayout {
            yard_id: yard_id.clone(),
            yard_dir: paths.yard_dir(&yard_id),
            staging_dir: None,
            yard_home: paths.yard_dir(&yard_id).join("home"),
            yard_rules_file: paths.yard_dir(&yard_id).join("rules.toml"),
            copy_dir: paths.yard_dir(&yard_id).join("copy"),
            copy_meta_file: paths.yard_dir(&yard_id).join("copy.meta.json"),
            review_repo_dir: paths.review_repo_dir(&yard_id),
            is_first_start: true,
        },
        effective_rules: EffectiveRules {
            rules: Rules::default(),
            preset: None,
            checksum_sha256: String::new(),
        },
        preset: None,
        command: vec![
            "-one %n $HOME
 two"
            .into(),
        ],
        mode: RunMode::Unattended,
        has_tty: false,
        resolve: false,
        resolve_command: String::new(),
        place: Default::default(),
        live: false,
        socket_path: paths.run_socket_path(&run_id),
    }
}

fn prepare(base: &Path) -> SupervisorStartSpec {
    let s = spec(base);
    fs::create_dir_all(&s.paths.runtime_dir).unwrap();
    fs::set_permissions(&s.paths.runtime_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let runtime = base.join("runtime");
    fs::create_dir(runtime.join("systemd")).unwrap();
    let real = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap());
    for name in ["bus", "systemd/private"] {
        symlink(real.join(name), runtime.join(name)).unwrap();
    }
    s
}

#[test]
fn private_one_shot() {
    let d = tempfile::Builder::new()
        .prefix("- %n $HOME\n")
        .tempdir()
        .unwrap();
    let s = prepare(d.path());
    let file = s.paths.run_spec_path(&s.run_id);
    write_start_spec(&s, &file).unwrap();
    assert_eq!(
        fs::metadata(&file).unwrap().permissions().mode() & 0o7777,
        0o600
    );
    assert_eq!(
        write_start_spec(&s, &file).unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    for (target, mode, restore) in [(&file, 0o640, 0o600), (&s.paths.runtime_dir, 0o750, 0o700)] {
        fs::set_permissions(target, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            serde_json::from_slice::<SupervisorStartSpec>(&fs::read(&file).unwrap()).unwrap(),
            s
        );
        assert!(
            read_start_spec(&file)
                .unwrap_err()
                .message
                .contains(if restore == 0o600 { "0600" } else { "0700" })
        );
        fs::set_permissions(target, fs::Permissions::from_mode(restore)).unwrap();
    }
    let mut wrong = s.clone();
    wrong.run_id = RunId::new("wrong").unwrap();
    wrong.socket_path = s.paths.run_socket_path(&wrong.run_id);
    fs::write(&file, serde_json::to_vec(&wrong).unwrap()).unwrap();
    assert!(
        read_start_spec(&file)
            .unwrap_err()
            .message
            .contains("does not match")
    );
    fs::write(&file, serde_json::to_vec(&s).unwrap()).unwrap();
    assert_eq!(read_start_spec(&file).unwrap(), s);
    assert!(!file.exists());
    assert_eq!(
        read_start_spec(&file).unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    let marker = d.path().join("marker");
    fs::write(&marker, serde_json::to_vec(&s).unwrap()).unwrap();
    fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&marker, &file).unwrap();
    let control = fs::read(&file).unwrap();
    assert_eq!(
        serde_json::from_slice::<SupervisorStartSpec>(&control).unwrap(),
        s
    );
    assert_eq!(
        read_start_spec(&file).unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    assert_eq!(
        write_start_spec(&s, &file).unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    assert_eq!(fs::read(&marker).unwrap(), control);
    fs::remove_file(&file).unwrap();
    fs::remove_file(file.with_extension("stage")).unwrap();
    let real = d.path().join("real");
    fs::rename(&s.paths.runtime_dir, &real).unwrap();
    symlink(&real, &s.paths.runtime_dir).unwrap();
    fs::write(&file, b"control").unwrap();
    fs::remove_file(&file).unwrap();
    assert_eq!(
        write_start_spec(&s, &file).unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    assert!(!real.join(file.file_name().unwrap()).exists());
}

#[test]
fn concurrent_partial_cleanup() {
    let d = tempfile::tempdir().unwrap();
    let s = prepare(d.path());
    let file = s.paths.run_spec_path(&s.run_id);
    let marker = d.path().join("marker");
    fs::write(&marker, "untouched").unwrap();
    symlink(&marker, &s.socket_path).unwrap();
    let folder = s.paths.runtime_dir.join(s.run_id.as_str());
    sandyard::folders::ensure_private_dir(&folder).unwrap();
    symlink(&marker, folder.join("profile")).unwrap();
    fs::write(folder.join("blocked"), "entry").unwrap();
    assert_eq!(
        fs::read_to_string(folder.join("profile")).unwrap(),
        "untouched"
    );
    assert_eq!(fs::read_to_string(&s.socket_path).unwrap(), "untouched");
    write_start_spec(&s, &file).unwrap();
    let start = || cleanup(d.path(), &s).spawn().unwrap();
    let mut a = start();
    let mut b = start();
    assert!(a.wait().unwrap().success());
    assert!(b.wait().unwrap().success());
    assert!(start().wait().unwrap().success());
    assert_eq!(fs::read_dir(&s.paths.runtime_dir).unwrap().count(), 0);
    assert_eq!(fs::read_to_string(marker).unwrap(), "untouched");
}

#[test]
fn live_probe() {
    let report = probe_in_turn(&turn());
    assert!(report.is_passed(), "{report:?}");
}

/// Each of these two is done in a fraction of a second when nothing holds it back.
#[test]
fn nothing_goes_into_the_slice_out_of_turn() {
    let tests: [fn(); 2] = [
        live_probe,
        verify_active_cgroup_limits_checks_yard_subgroup_and_rejects_unarmed_oom_group,
    ];
    let held = turn();
    let others = tests.map(std::thread::spawn);
    std::thread::sleep(std::time::Duration::from_secs(3));
    let early = others.each_ref().map(|other| other.is_finished());
    drop(held);
    // The control: with their turn, both do their work and pass.
    let passed = others.map(|other| other.join().is_ok());
    assert_eq!((early, passed), ([false; 2], [true; 2]));
}

#[test]
fn missing_or_unresponsive_manager() {
    use std::{os::unix::net::UnixListener, time::Instant};
    if let Ok(expected) = std::env::var("SANDYARD_TEST_EXPECT_REFUSAL") {
        let report = probe(&Rules::default());
        let ProbeStatus::Fail { reason, .. } = report.status else {
            panic!("unexpected success")
        };
        assert!(reason.starts_with(&expected), "{reason}");
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let attempt = |expected: &str, home: &Path| {
        let status = Command::new(std::env::current_exe().unwrap())
            .env_clear()
            .env("XDG_RUNTIME_DIR", d.path())
            .env("XDG_CONFIG_HOME", d.path().join("config"))
            .env("XDG_DATA_HOME", d.path().join("share"))
            .env("XDG_STATE_HOME", d.path().join("state"))
            .env("XDG_CACHE_HOME", d.path().join("cache"))
            .env("HOME", home)
            .env("SANDYARD_TEST_EXPECT_REFUSAL", expected)
            .args(["--exact", "missing_or_unresponsive_manager"])
            .status()
            .unwrap();
        assert!(status.success());
    };
    use std::os::unix::ffi::OsStrExt;
    let invalid = d.path().join(std::ffi::OsStr::from_bytes(b"home-\xff"));
    fs::create_dir(&invalid).unwrap();
    attempt("HOME is not valid UTF-8.", &invalid);
    attempt(
        "User systemd refused the operation or is unavailable. ",
        d.path(),
    );
    // `systemctl` uses the second socket, and some versions only that one. Both take the call and
    // never answer.
    fs::create_dir(d.path().join("systemd")).unwrap();
    let sockets = ["bus", "systemd/private"].map(|name| {
        let socket = UnixListener::bind(d.path().join(name)).unwrap();
        socket.set_nonblocking(true).unwrap();
        socket
    });
    let start = Instant::now();
    attempt("User systemd did not answer within five seconds.", d.path());
    assert!((5..9).contains(&start.elapsed().as_secs()));
    assert!(sockets.iter().any(|socket| socket.accept().is_ok()));
}

#[test]
fn interrupted_staging_record() {
    let d = tempfile::tempdir().unwrap();
    let mut s = prepare(d.path());
    s.layout.staging_dir = Some(s.paths.yards_dir.join(".tmp-shop-1"));
    let file = s.paths.run_spec_path(&s.run_id);
    write_start_spec(&s, &file).unwrap();
    fs::write(file.with_extension("writing"), "incomplete").unwrap();
    fs::write(&file, b"{}").unwrap();
    assert!(
        read_start_spec(&file)
            .unwrap_err()
            .message
            .contains("Invalid private run file")
    );
    fs::write(file.with_extension("cleaning"), "").unwrap();
    let out = cleanup(d.path(), &s).output().unwrap();
    assert!(out.status.success());
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .contains("Retrying interrupted cleanup")
    );
    assert_eq!(fs::read_dir(&s.paths.runtime_dir).unwrap().count(), 0);
    write_start_spec(&s, &file).unwrap();
    assert_eq!(read_start_spec(&file).unwrap(), s);
    let record: serde_json::Value =
        serde_json::from_slice(&fs::read(file.with_extension("stage")).unwrap()).unwrap();
    assert_eq!(record["yard_id"], "shop-1");
    assert_eq!(record["yards_dir"], s.paths.yards_dir.to_str().unwrap());
    assert!(cleanup(d.path(), &s).status().unwrap().success());
    assert_eq!(fs::read_dir(&s.paths.runtime_dir).unwrap().count(), 0);
}

fn cleanup(base: &Path, s: &SupervisorStartSpec) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_sandyard"));
    command
        .env_clear()
        .env("HOME", base)
        .env("XDG_DATA_HOME", base.join("share"))
        .env("XDG_CONFIG_HOME", base.join("config"))
        .env("XDG_STATE_HOME", base.join("state"))
        .env("XDG_CACHE_HOME", base.join("cache"))
        .env("XDG_RUNTIME_DIR", base.join("runtime"))
        .args(["internal-cleanup", "--", s.run_id.as_str()]);
    command
}

#[test]
fn staging_retry() {
    let d = tempfile::tempdir().unwrap();
    let mut s = prepare(d.path());
    let target = s.paths.yards_dir.join(".tmp-shop-1");
    s.layout.staging_dir = Some(target.clone());
    fs::create_dir_all(&target).unwrap();
    for dir in [&target, &s.paths.yards_dir] {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let marker = d.path().join("marker");
    fs::write(&marker, "keep").unwrap();
    symlink(&marker, target.join("link")).unwrap();
    assert_eq!(fs::read_to_string(target.join("link")).unwrap(), "keep");
    let lock = sandyard::yards::try_lock_yard(&target).unwrap();
    let file = s.paths.run_spec_path(&s.run_id);
    write_start_spec(&s, &file).unwrap();
    assert_eq!(read_start_spec(&file).unwrap(), s);
    let refusal = cleanup(d.path(), &s).output().unwrap();
    assert!(!refusal.status.success());
    assert!(
        String::from_utf8(refusal.stderr)
            .unwrap()
            .lines()
            .any(|line| line == "sandyard: refused: yard-busy")
    );
    let start = || cleanup(d.path(), &s).spawn().unwrap();
    assert!(target.exists());
    let sweep = clean_dead_runs(&s.paths).unwrap();
    assert!(sweep.cleaned.is_empty() && sweep.problems.is_empty());
    assert!(file.with_extension("stage").exists());
    drop(lock);
    wait_until_lock_free(&target.join(".lock"));
    let catalog = fs::File::open(&s.paths.yards_dir).unwrap();
    catalog.lock().unwrap();
    let began = std::time::Instant::now();
    let out = cleanup(d.path(), &s).output().unwrap();
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .contains("still uses the folder of all yards")
    );
    assert!(began.elapsed() < std::time::Duration::from_secs(5));
    drop(catalog);
    wait_until_lock_free(&s.paths.yards_dir);
    let out = cleanup(d.path(), &s)
        .env("XDG_DATA_HOME", d.path().join("other"))
        .output()
        .unwrap();
    assert!(String::from_utf8(out.stderr).unwrap().contains("expects"));
    assert!(file.with_extension("stage").exists());
    assert!(target.exists());
    let mut a = start();
    let mut b = start();
    assert!(a.wait().unwrap().success());
    assert!(b.wait().unwrap().success());
    assert!(!target.exists());
    assert_eq!(fs::read_to_string(marker).unwrap(), "keep");
    assert_eq!(fs::read_dir(&s.paths.runtime_dir).unwrap().count(), 0);
}

/// Between the start file and the start of the service, only this lock shows that a run lives.
#[test]
fn lock_of_an_existing_yard() {
    let d = tempfile::tempdir().unwrap();
    let s = prepare(d.path());
    sandyard::folders::ensure_private_dir(&s.layout.yard_dir).unwrap();
    let lock = sandyard::yards::try_lock_yard(&s.layout.yard_dir).unwrap();
    let file = s.paths.run_spec_path(&s.run_id);
    write_start_spec(&s, &file).unwrap();
    let sweep = clean_dead_runs(&s.paths).unwrap();
    assert!(sweep.cleaned.is_empty() && sweep.problems.is_empty());
    assert_eq!(read_start_spec(&file).unwrap(), s);
    drop(lock);
    wait_until_lock_free(&s.layout.yard_dir.join(".lock"));
    // A start holds the catalog while it looks for an idle yard. The cleanup must wait for it.
    let catalog = fs::File::open(&s.paths.yards_dir).unwrap();
    catalog.lock().unwrap();
    let out = cleanup(d.path(), &s).output().unwrap();
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .contains("still uses the folder of all yards")
    );
    drop(catalog);
    wait_until_lock_free(&s.paths.yards_dir);
    let sweep = clean_dead_runs(&s.paths).unwrap();
    assert_eq!(sweep.cleaned[0].run_id, s.run_id);
    assert_eq!(sweep.cleaned[0].yard_id, s.layout.yard_id);
    assert!(sweep.cleaned[0].result.is_none() && s.layout.yard_dir.exists());
}

#[test]
fn bad_records_do_not_stop_the_sweep() {
    let d = tempfile::tempdir().unwrap();
    let mut s = prepare(d.path());
    let healthy = s.run_id.clone();
    let dir = s.paths.runtime_dir.clone();
    // Names that come before the healthy run, which begins with "-b09".
    let record = |name: &str| dir.join(format!("{name}.spec.stage"));
    let mut write = |name: &str, paths: SandyardPaths| {
        s.run_id = RunId::new(name).unwrap();
        s.socket_path = paths.run_socket_path(&s.run_id);
        s.layout.yard_dir = paths.yard_dir(&s.layout.yard_id);
        s.paths = paths.clone();
        write_start_spec(&s, &paths.run_spec_path(&s.run_id)).unwrap();
    };
    let paths = SandyardPaths::with_base(d.path());
    write("--rights", paths.clone());
    fs::set_permissions(record("--rights"), fs::Permissions::from_mode(0o644)).unwrap();
    write("--empty", paths.clone());
    fs::write(record("--empty"), "").unwrap();
    let mut other = paths.clone();
    other.yards_dir = d.path().join("other/sandyard/yards");
    write("--other", other);
    fs::write(record("\x1b[31m"), "").unwrap();
    write(healthy.as_str(), paths.clone());

    for expected in [1, 0] {
        let sweep = clean_dead_runs(&paths).unwrap();
        assert_eq!(sweep.cleaned.len(), expected, "{sweep:?}");
        assert!(sweep.cleaned.iter().all(|run| run.run_id == healthy));
        assert_eq!(sweep.problems.len(), 4, "{sweep:?}");
        for part in ["--rights.spec", "--empty.spec", "--other.spec", "[31m.spec"] {
            assert!(sweep.problems.iter().any(|p| p.contains(part)), "{part}");
        }
        assert!(sweep.problems.iter().all(|p| !p.contains('\x1b')));
    }
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        clean_dead_runs(&paths).unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
}

fn parse_proc_stat_starttime(stat: &str) -> Option<u64> {
    let after_comm = stat.rsplit_once(") ")?.1;
    after_comm.split_whitespace().nth(19)?.parse::<u64>().ok()
}

fn proc_starttime(pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_proc_stat_starttime(&stat)
}

fn own_cgroup_dir() -> PathBuf {
    let membership = fs::read_to_string("/proc/self/cgroup").unwrap();
    let group = membership
        .lines()
        .find_map(|line| line.strip_prefix("0::/"))
        .expect("unified cgroup entry");
    Path::new("/sys/fs/cgroup").join(group)
}

fn d04_limits(runtime_secs: u64) -> YardLimits {
    YardLimits {
        memory_bytes: 96 << 20,
        guaranteed_memory_bytes: None,
        max_processes: 64,
        cpu_quota_percent: 150,
        runtime_limit_secs: runtime_secs,
        ..Default::default()
    }
}

/// The time that the program itself gives the service of a run with these limits, as a property.
fn yard_service_time(limits: &YardLimits) -> String {
    let time = safety_net_usec(limits.runtime_limit_secs).unwrap();
    format!("RuntimeMaxSec={time}us")
}

fn parse_kv(text: &str) -> std::collections::BTreeMap<String, String> {
    text.lines()
        .filter_map(|line| {
            let (k, v) = line.split_once('=')?;
            Some((k.trim().to_owned(), v.trim().to_owned()))
        })
        .collect()
}

fn run_checked(program: &str, args: &[&str]) -> String {
    let out = Command::new(program).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "{program} {args:?} failed ({:?}):\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn user_unit_property(unit: &str, prop: &str) -> String {
    run_checked(
        "/usr/bin/systemctl",
        &["--user", "show", "-p", prop, "--value", unit],
    )
    .trim()
    .to_owned()
}

struct SessionState {
    uid: u32,
    manager_pid: u32,
    manager_starttime: u64,
    manager_invocation: String,
    manager_restarts: String,
    sessions: Vec<(String, u32, String)>,
}

impl SessionState {
    fn capture() -> Self {
        use std::os::unix::fs::MetadataExt;
        let uid = fs::metadata("/proc/self").unwrap().uid();
        let unit = format!("user@{uid}.service");
        let mgr = parse_kv(&run_checked(
            "/usr/bin/systemctl",
            &[
                "show",
                "--system",
                "-p",
                "ActiveState,MainPID,InvocationID,NRestarts",
                &unit,
            ],
        ));
        assert_eq!(mgr.get("ActiveState").map(String::as_str), Some("active"));
        let manager_pid: u32 = mgr["MainPID"].parse().unwrap();
        assert!(manager_pid > 0, "{mgr:?}");
        let manager_starttime = proc_starttime(manager_pid).unwrap();
        let manager_invocation = mgr["InvocationID"].clone();
        assert!(!manager_invocation.is_empty(), "{mgr:?}");
        let manager_restarts = mgr.get("NRestarts").cloned().unwrap_or_default();

        let uid_str = uid.to_string();
        let user_info = parse_kv(&run_checked(
            "/usr/bin/loginctl",
            &["show-user", &uid_str, "-p", "Sessions"],
        ));
        let mut sessions = Vec::new();
        let mut observed = Vec::new();
        if let Some(list) = user_info.get("Sessions") {
            for id in list.split_whitespace() {
                let info = parse_kv(&run_checked(
                    "/usr/bin/loginctl",
                    &[
                        "show-session",
                        id,
                        "-p",
                        "Class",
                        "-p",
                        "Leader",
                        "-p",
                        "State",
                        "-p",
                        "TimestampMonotonic",
                    ],
                ));
                let class = info.get("Class").map(String::as_str).unwrap_or("");
                let state = info.get("State").map(String::as_str).unwrap_or("");
                observed.push(format!("{id}(Class={class},State={state})"));
                if class == "user" && state == "active" {
                    let leader: u32 = info["Leader"].parse().unwrap();
                    sessions.push((id.to_owned(), leader, info["TimestampMonotonic"].clone()));
                }
            }
        }
        assert!(
            !sessions.is_empty(),
            "expected at least one active Class=user login session before OOM \
             (observed: {observed:?}; Class=manager and Class=background do not count)"
        );
        Self {
            uid,
            manager_pid,
            manager_starttime,
            manager_invocation,
            manager_restarts,
            sessions,
        }
    }

    fn assert_intact(&self) {
        let unit = format!("user@{}.service", self.uid);
        let mgr = parse_kv(&run_checked(
            "/usr/bin/systemctl",
            &[
                "show",
                "--system",
                "-p",
                "ActiveState,MainPID,InvocationID,NRestarts",
                &unit,
            ],
        ));
        assert_eq!(mgr.get("ActiveState").map(String::as_str), Some("active"));
        let pid: u32 = mgr["MainPID"].parse().unwrap();
        assert_eq!(pid, self.manager_pid, "{unit} MainPID changed: {mgr:?}");
        assert_eq!(proc_starttime(pid), Some(self.manager_starttime));
        assert_eq!(
            mgr.get("InvocationID").map(String::as_str),
            Some(self.manager_invocation.as_str()),
            "{unit} InvocationID changed: {mgr:?}"
        );
        assert_eq!(
            mgr.get("NRestarts").map(String::as_str),
            Some(self.manager_restarts.as_str()),
            "{unit} restarted: {mgr:?}"
        );

        let uid_str = self.uid.to_string();
        let user_info = parse_kv(&run_checked(
            "/usr/bin/loginctl",
            &["show-user", &uid_str, "-p", "Sessions"],
        ));
        let live: std::collections::BTreeSet<&str> = user_info
            .get("Sessions")
            .map(|s| s.split_whitespace().collect())
            .unwrap_or_default();
        for (id, leader, ts) in &self.sessions {
            assert!(
                live.contains(id.as_str()),
                "original session {id} vanished after OOM: {live:?}"
            );
            let info = parse_kv(&run_checked(
                "/usr/bin/loginctl",
                &[
                    "show-session",
                    id,
                    "-p",
                    "Class",
                    "-p",
                    "Leader",
                    "-p",
                    "State",
                    "-p",
                    "TimestampMonotonic",
                ],
            ));
            assert_eq!(
                info.get("Class").map(String::as_str),
                Some("user"),
                "session {id} class changed: {info:?}"
            );
            assert_eq!(
                info.get("State").map(String::as_str),
                Some("active"),
                "session {id} left active state: {info:?}"
            );
            assert_eq!(
                info.get("Leader").and_then(|v| v.parse::<u32>().ok()),
                Some(*leader),
                "session {id} leader changed: {info:?}"
            );
            assert_eq!(
                info.get("TimestampMonotonic").map(String::as_str),
                Some(ts.as_str()),
                "session {id} timestamp changed: {info:?}"
            );
        }
    }
}

struct UnitGuard(String);

impl Drop for UnitGuard {
    fn drop(&mut self) {
        let _ = Command::new("/usr/bin/systemctl")
            .args(["--user", "stop", &self.0])
            .output();
        let _ = Command::new("/usr/bin/systemctl")
            .args(["--user", "reset-failed", &self.0])
            .output();
    }
}

/// Verifies `verify_active_cgroup_limits` inside a real transient systemd service: refuses
/// outside a yard service, refuses before `main/memory.oom.group` is armed, accepts once armed,
/// refuses limit mismatches, and refuses the unsafe `OOMPolicy=kill` unit layout that puts
/// `ExecStopPost` in a group-killed unit.
#[test]
fn verify_active_cgroup_limits_checks_yard_subgroup_and_rejects_unarmed_oom_group() {
    let limits = d04_limits(30);
    if let Ok(role) = std::env::var("SANDYARD_TEST_SERVICE_ROLE") {
        let group = own_cgroup_dir();
        assert!(group.ends_with("main"), "expected main subgroup: {group:?}");
        let unit_dir = group.parent().unwrap();
        match role.as_str() {
            "verify-cgroup" => {
                // Before arming `cgroup.subtree_control` and `main/memory.oom.group`, verification
                // must fail closed.
                assert_eq!(
                    verify_active_cgroup_limits(&limits).unwrap_err().kind,
                    RefusalKind::LimitsNotEnforced
                );
                fs::write(unit_dir.join("cgroup.subtree_control"), "+memory").unwrap();
                assert_eq!(
                    verify_active_cgroup_limits(&limits).unwrap_err().kind,
                    RefusalKind::LimitsNotEnforced
                );
                fs::write(unit_dir.join("main/memory.oom.group"), "1").unwrap();
                verify_active_cgroup_limits(&limits).unwrap();

                // Any limit mismatch must be refused.
                let mut wrong_mem = limits.clone();
                wrong_mem.memory_bytes += 65536;
                assert!(
                    verify_active_cgroup_limits(&wrong_mem)
                        .unwrap_err()
                        .message
                        .contains("memory.max expected")
                );
                let mut wrong_tasks = limits.clone();
                wrong_tasks.max_processes += 1;
                assert!(
                    verify_active_cgroup_limits(&wrong_tasks)
                        .unwrap_err()
                        .message
                        .contains("pids.max expected")
                );
                let mut wrong_cpu = limits.clone();
                wrong_cpu.cpu_quota_percent += 10;
                assert!(
                    verify_active_cgroup_limits(&wrong_cpu)
                        .unwrap_err()
                        .message
                        .contains("cpu.max expected")
                );
                let mut wrong_time = limits.clone();
                wrong_time.runtime_limit_secs += 1;
                assert!(
                    verify_active_cgroup_limits(&wrong_time)
                        .unwrap_err()
                        .message
                        .contains("RuntimeMaxUSec expected")
                );

                // Disarming `main/memory.oom.group` must immediately fail verification again.
                fs::write(unit_dir.join("main/memory.oom.group"), "0").unwrap();
                assert!(
                    verify_active_cgroup_limits(&limits)
                        .unwrap_err()
                        .message
                        .contains("main/memory.oom.group")
                );
                fs::write(unit_dir.join("main/memory.oom.group"), "1").unwrap();
                verify_active_cgroup_limits(&limits).unwrap();
            }
            "verify-unsafe-oom-policy" => {
                // Even with `main/memory.oom.group` set to 1, a unit with `OOMPolicy=kill`
                // (`memory.oom.group == 1` on the unit itself) must be refused because
                // `ExecStopPost` must never enter a group-killed unit.
                fs::write(unit_dir.join("cgroup.subtree_control"), "+memory").unwrap();
                fs::write(unit_dir.join("main/memory.oom.group"), "1").unwrap();
                let err = verify_active_cgroup_limits(&limits).unwrap_err();
                assert_eq!(err.kind, RefusalKind::LimitsNotEnforced);
                assert!(err.message.contains("memory.oom.group expected 0"), "{err}");
            }
            other => panic!("unexpected role {other}"),
        }
        return;
    }

    // Outside any yard transient service, verification must fail closed.
    assert_eq!(
        verify_active_cgroup_limits(&limits).unwrap_err().kind,
        RefusalKind::LimitsNotEnforced
    );

    let exe = std::env::current_exe().unwrap();
    let exe_str = exe.to_str().unwrap();
    let turn = turn();
    for (label, oom_policy, role) in [
        ("safe", "continue", "verify-cgroup"),
        ("unsafe", "kill", "verify-unsafe-oom-policy"),
    ] {
        let since = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let unit = format!(
            "sandyard-d04-{label}-{}-{since}.service",
            std::process::id()
        );
        let _guard = UnitGuard(unit.clone());
        let out = foreign_service(&turn)
            .args([
                "--wait",
                "--pipe",
                "--collect",
                "--service-type=exec",
                &format!("--unit={unit}"),
                "-p",
                "MemoryMax=100663296",
                "-p",
                "MemoryLow=100663296",
                "-p",
                "MemorySwapMax=0",
                "-p",
                &format!("OOMPolicy={oom_policy}"),
                "-p",
                "Delegate=memory",
                "-p",
                "DelegateSubgroup=main",
                "-p",
                "TasksMax=64",
                "-p",
                "CPUQuota=150%",
                "-p",
                &yard_service_time(&limits),
                &format!("--setenv=SANDYARD_TEST_SERVICE_ROLE={role}"),
                "--",
                exe_str,
                "--exact",
                "verify_active_cgroup_limits_checks_yard_subgroup_and_rejects_unarmed_oom_group",
                "--nocapture",
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success()
                && stdout.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"),
            "role {role} failed or did not run 1 test ({:?}):\nstdout:\n{stdout}\nstderr:\n{}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// Runs real OOM group kills at the `sandyard::service` layer on disposable CI/VM machines only:
/// verifies that the kernel kills the whole `main` subgroup (including a detached descendant),
/// `ExecStopPost` (`internal-cleanup`) runs safely in `.control` and records `MemoryLimitExceeded`,
/// `user@<uid>.service` and all original login sessions survive intact, and a subsequent probe
/// succeeds.
#[test]
fn oom_group_kill_preserves_user_manager_and_records_memory_limit_exceeded() {
    if let Ok(role) = std::env::var("SANDYARD_TEST_SERVICE_ROLE") {
        let limits = d04_limits(60);
        match role.as_str() {
            "oom-victim" => {
                let spec_path = PathBuf::from(std::env::var_os("SANDYARD_TEST_SPEC").unwrap());
                let base = PathBuf::from(std::env::var_os("SANDYARD_TEST_BASE").unwrap());
                let _ = read_start_spec(&spec_path).unwrap();
                let group = own_cgroup_dir();
                assert!(group.ends_with("main"), "{group:?}");
                let unit_dir = group.parent().unwrap();
                fs::write(unit_dir.join("cgroup.subtree_control"), "+memory").unwrap();
                fs::write(unit_dir.join("main/memory.oom.group"), "1").unwrap();
                verify_active_cgroup_limits(&limits).unwrap();

                // Spawn a detached descendant in its own session inside `main` to prove OOM group
                // kill sweeps every descendant, not only the allocating child.
                let desc_pid_file = base.join("descendant.pid");
                let desc_py = "import os, sys, time; os.setsid(); \
                    st = open('/proc/self/stat').read().rsplit(') ', 1)[1].split()[19]; \
                    tmp = sys.argv[1] + '.tmp'; \
                    open(tmp, 'w').write(f'{os.getpid()} {st}\\n'); \
                    os.replace(tmp, sys.argv[1]); \
                    time.sleep(60)";
                let mut desc = Command::new("/usr/bin/python3")
                    .args(["-I", "-c", desc_py, desc_pid_file.to_str().unwrap()])
                    .spawn()
                    .unwrap();
                let wait_desc = std::time::Instant::now() + std::time::Duration::from_secs(10);
                while !desc_pid_file.exists() {
                    assert!(std::time::Instant::now() < wait_desc);
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }

                // Exhaust the 96 MiB service memory limit with dirty pages.
                let _ = Command::new("/usr/bin/python3")
                    .args([
                        "-I",
                        "-c",
                        "x = [bytearray([1]) * (1 << 20) for _ in range(128)]",
                    ])
                    .status();
                let _ = fs::write(base.join("survived"), "survived\n");
                let _ = desc.kill();
                let _ = desc.wait();
            }
            "oom-driver" => {
                let base = PathBuf::from(std::env::var_os("SANDYARD_TEST_BASE").unwrap());
                let exe = std::env::current_exe().unwrap();
                let exe_str = exe.to_str().unwrap();
                let sandyard_bin = env!("CARGO_BIN_EXE_sandyard");
                let base_str = base.to_str().unwrap();
                assert!(
                    !base_str.contains(['%', '$', ' ', '\n'])
                        && !sandyard_bin.contains(['%', '$', ' ', '\n']),
                    "unexpected special chars in test paths"
                );
                let paths = SandyardPaths::from_env().unwrap();
                // The test that started this process has the turn there.
                let turn = turn();

                for round in 0..3u32 {
                    let desc_pid_file = base.join("descendant.pid");
                    let survived_file = base.join("survived");
                    let _ = fs::remove_file(&desc_pid_file);
                    let _ = fs::remove_file(&survived_file);

                    let mut s = spec(&base);
                    let since = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_nanos();
                    s.run_id =
                        RunId::new(format!("d04-oom-{}-{round}-{since}", std::process::id()))
                            .unwrap();
                    s.socket_path = paths.run_socket_path(&s.run_id);
                    let spec_file = paths.run_spec_path(&s.run_id);
                    write_start_spec(&s, &spec_file).unwrap();

                    let unit = unit_name_for_run(&s.run_id);
                    let _guard = UnitGuard(unit.clone());
                    let stop_post = format!(
                        "/usr/bin/env -i PATH=/usr/bin:/bin HOME={base_str} \
                         XDG_RUNTIME_DIR={base_str}/runtime XDG_DATA_HOME={base_str}/share \
                         XDG_STATE_HOME={base_str}/state XDG_CONFIG_HOME={base_str}/config \
                         XDG_CACHE_HOME={base_str}/cache {sandyard_bin} internal-cleanup -- {}",
                        s.run_id.as_str()
                    );
                    let launch = foreign_service(&turn)
                        .args([
                            "--quiet",
                            "--service-type=exec",
                            &format!("--unit={unit}"),
                            "-p",
                            "CollectMode=inactive",
                            "-p",
                            "Restart=no",
                            "-p",
                            "KillMode=control-group",
                            "-p",
                            "TimeoutStopSec=15",
                            "-p",
                            "MemoryMax=100663296",
                            "-p",
                            "MemoryLow=100663296",
                            "-p",
                            "MemorySwapMax=0",
                            "-p",
                            "OOMPolicy=continue",
                            "-p",
                            "Delegate=memory",
                            "-p",
                            "DelegateSubgroup=main",
                            "-p",
                            "TasksMax=64",
                            "-p",
                            "CPUQuota=150%",
                            "-p",
                            &yard_service_time(&limits),
                            "-p",
                            &format!("ExecStopPost={stop_post}"),
                            &format!("--setenv=HOME={base_str}"),
                            &format!("--setenv=XDG_RUNTIME_DIR={base_str}/runtime"),
                            &format!("--setenv=XDG_DATA_HOME={base_str}/share"),
                            &format!("--setenv=XDG_STATE_HOME={base_str}/state"),
                            &format!("--setenv=XDG_CONFIG_HOME={base_str}/config"),
                            &format!("--setenv=XDG_CACHE_HOME={base_str}/cache"),
                            "--setenv=SANDYARD_TEST_SERVICE_ROLE=oom-victim",
                            &format!("--setenv=SANDYARD_TEST_SPEC={}", spec_file.display()),
                            &format!("--setenv=SANDYARD_TEST_BASE={base_str}"),
                            "--",
                            exe_str,
                            "--exact",
                            "oom_group_kill_preserves_user_manager_and_records_memory_limit_exceeded",
                        ])
                        .output()
                        .unwrap();
                    assert!(
                        launch.status.success(),
                        "round {round} systemd-run failed: {}",
                        String::from_utf8_lossy(&launch.stderr)
                    );

                    // Wait for both main and ExecStopPost (`internal-cleanup`) to finish.
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(45);
                    let result = loop {
                        match service_result(&s.run_id) {
                            Err(e)
                                if e.kind == RefusalKind::YardRunning
                                    && std::time::Instant::now() < deadline =>
                            {
                                std::thread::sleep(std::time::Duration::from_millis(25));
                            }
                            other => break other.unwrap(),
                        }
                    };
                    let result = result.expect("expected failed ServiceResult after OOM");
                    // This bare-service test starts no supervisor and creates no RUN.look, so
                    // cleanup honestly reports Unknown rather than guessing which limit fired.
                    assert_eq!(
                        result,
                        ServiceResult {
                            result: "signal".into(),
                            reason: Some(EndReason::MemoryLimitExceeded),
                            memory_cause: Some(sandyard::types::MemoryCause::Unknown),
                            exit_code: None,
                            signal: Some(libc::SIGKILL),
                        },
                        "round {round}: unexpected ServiceResult"
                    );
                    assert!(
                        !survived_file.exists(),
                        "round {round}: main process survived OOM group kill"
                    );
                    let desc_raw =
                        fs::read_to_string(&desc_pid_file).expect("descendant PID file missing");
                    let mut parts = desc_raw.split_whitespace();
                    let desc_pid: u32 = parts.next().unwrap().parse().unwrap();
                    let desc_start: u64 = parts.next().unwrap().parse().unwrap();
                    let desc_deadline =
                        std::time::Instant::now() + std::time::Duration::from_secs(5);
                    while proc_starttime(desc_pid) == Some(desc_start) {
                        assert!(
                            std::time::Instant::now() < desc_deadline,
                            "round {round}: detached descendant {desc_pid} survived OOM group kill"
                        );
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }

                    forget_yard_service(&s.run_id).unwrap();
                    run_cleanup_role(&s.run_id).unwrap();
                    let gone_deadline =
                        std::time::Instant::now() + std::time::Duration::from_secs(10);
                    while user_unit_property(&unit, "LoadState") != "not-found" {
                        assert!(std::time::Instant::now() < gone_deadline);
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                    assert_eq!(service_result(&s.run_id).unwrap(), None);
                    assert_eq!(fs::read_dir(&paths.runtime_dir).unwrap().count(), 0);
                }
            }
            other => panic!("unexpected role {other}"),
        }
        return;
    }

    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        println!(
            "SKIPPED oom_group_kill_preserves_user_manager_and_records_memory_limit_exceeded: \
             memory exhaustion runs only on disposable CI/VM machines"
        );
        return;
    }

    // Positive control outside the 96 MiB service: allocating 128 MiB of dirty pages succeeds.
    let ctrl = Command::new("/usr/bin/python3")
        .args([
            "-I",
            "-c",
            "x = [bytearray([1]) * (1 << 20) for _ in range(128)]; print('ok')",
        ])
        .output()
        .unwrap();
    assert!(
        ctrl.status.success() && String::from_utf8_lossy(&ctrl.stdout).trim() == "ok",
        "outside 128 MiB allocation control failed: {}",
        String::from_utf8_lossy(&ctrl.stderr)
    );

    let session_before = SessionState::capture();
    let d = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = d.path().canonicalize().unwrap();
    let _s = prepare(&base);

    let turn = turn();
    let out = Command::new(std::env::current_exe().unwrap())
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &base)
        .env("XDG_DATA_HOME", base.join("share"))
        .env("XDG_CONFIG_HOME", base.join("config"))
        .env("XDG_STATE_HOME", base.join("state"))
        .env("XDG_CACHE_HOME", base.join("cache"))
        .env("XDG_RUNTIME_DIR", base.join("runtime"))
        .env("SANDYARD_TEST_SERVICE_ROLE", "oom-driver")
        .env("SANDYARD_TEST_BASE", &base)
        .args([
            "--exact",
            "oom_group_kill_preserves_user_manager_and_records_memory_limit_exceeded",
            "--nocapture",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"),
        "oom-driver failed or did not run 1 test ({:?}):\nstdout:\n{stdout}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );

    session_before.assert_intact();
    let report = probe_in_turn(&turn);
    assert!(
        report.is_passed(),
        "probe failed after OOM events: {report:?}"
    );
}
