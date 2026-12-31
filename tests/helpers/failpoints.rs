//! Whole runs through the real service, with a place to fail after each step. Shared test code.
//! The test program plays every part itself, see [`roles`]: it has the whole library, and the
//! supervisor in it calls back after each step. The product has no switch for that. Everything
//! lies in one throwaway folder below `target/`, also the run folder, which has links to the
//! sockets of the real systemd.
use super::needs::{self, Need};
use sandyard::{
    cli, folders::*, presets::get_preset, service::*, supervisor::*, terminal::*, types::*,
    yards::*,
};
use serde::{Deserialize, Serialize};
use std::{
    env,
    fs::{self, File},
    io::Write,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{fs::MetadataExt, fs::symlink, process::ExitStatusExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{PoisonError, RwLock},
    time::{Duration, Instant},
};

const PLAN: &str = "SANDYARD_TEST_RUN";
/// This program was started as Sandyard by its owner, and not by `cargo test`.
const OWNER: &str = "SANDYARD_TEST_OWNER";
/// The first word of the next command of the owner, see [`Lab::clean_dead_runs`].
const CLEAN: &str = "clean-dead-runs";
/// A file with the seconds after which a launcher is let go that takes nothing.
pub const LET_GO: &str = "let-go";
/// A file with the seconds after which a program waits no longer for the end of a run.
pub const END_TIME: &str = "end-time";
pub const LOG_AT_STOP: &str = "log-at-stop";
/// A run has 30 seconds for everything to vanish.
pub const GONE: Duration = Duration::from_secs(30);
/// For a whole start. The checksum of nono alone takes seconds in a test build.
const PATIENCE: Duration = Duration::from_secs(60);

/// Asks nono for a connection, and says how it answers.
pub const ASK: &str = r#"
import base64, os, socket, sys
from urllib.parse import urlsplit
proxy = urlsplit(os.environ['HTTPS_PROXY'])
login = base64.b64encode(f'{proxy.username}:{proxy.password}'.encode()).decode()
def ask(name, port=443):
    s = socket.create_connection((proxy.hostname, proxy.port), 20)
    s.sendall(f'CONNECT {name}:{port} HTTP/1.1\r\nHost: {name}:{port}\r\n'
              f'Proxy-Authorization: Basic {login}\r\n\r\n'.encode())
    return s.recv(4096).split(b'\r\n')[0].decode()
"#;

/// What one run shall do.
#[derive(Clone, Serialize, Deserialize)]
pub struct Plan {
    pub run: String,
    pub yard: Option<String>,
    pub command: Vec<String>,
    pub servers: Vec<String>,
    pub tools: Vec<PathBuf>,
    pub preset: Option<PresetKind>,
    pub mode: RunMode,
    pub has_tty: bool,
    pub seconds: u64,
    pub processes: u32,
    pub shared: Option<u64>,
    pub reserve: Option<u64>,
    pub resolve: bool,
    /// What `-e` gave. The launcher of a test does not check it, so a test can show that the
    /// supervisor does.
    #[serde(default)]
    pub env: Vec<(String, String)>,
}

/// Ubuntu starts no yard without its rule, and only the workflow installs one.
/// That workflow fails when it finds the word SKIPPED. Elsewhere, see [`needs`].
fn can_start() -> bool {
    let installed = env::var_os("SANDYARD_TEST_DOOR").is_some();
    if env::var_os("GITHUB_ACTIONS").is_some() && !installed {
        skipped("this step has no rule for yards, see \"All tests of the supervisor\" in ci.yml");
        return false;
    }
    !needs::skip(&[Need::Product, Need::UserSession])
}

/// Writes past `cargo test`, which hides what a passing test prints.
pub fn skipped(reason: &str) {
    let test = std::thread::current();
    let test = test.name().unwrap_or_default();
    writeln!(std::io::stdout(), "SKIPPED {test}: {reason}").unwrap();
}

/// Git without any settings of the owner of this computer, and without background maintenance.
pub fn git(dir: &Path, args: &[&str]) -> String {
    let out = super::git::git_command(dir).args(args).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "git {args:?}: {err}");
    String::from_utf8(out.stdout).unwrap()
}

/// The empty root folder of a yard, as it will be installed.
fn empty_root(bin: &Path) {
    let root = bin.join("root");
    fs::create_dir(&root).unwrap();
    for name in "dev etc home proc root run tmp usr var work".split(' ') {
        fs::create_dir(root.join(name)).unwrap();
    }
    for name in ["bin", "lib", "lib64", "sbin"] {
        symlink(Path::new("usr").join(name), root.join(name)).unwrap();
    }
}

/// Floods and yards that use up a limit run only on GitHub's machines.
pub fn may_flood() -> bool {
    let may = env::var_os("GITHUB_ACTIONS").is_some();
    if !may {
        skipped("it uses up a limit and runs on GitHub");
    }
    may
}

/// The server on a "public" address, `shop.example`. Only the workflow has it.
pub fn outside() -> bool {
    let there = env::var_os("SANDYARD_TEST_OUTSIDE").is_some();
    if !there {
        skipped("only ci.yml makes the network outside");
    }
    there
}

/// Held for writing while this program has closed its own memory, see [`with_closed_memory`].
static OWN_MEMORY: RwLock<()> = RwLock::new(());

/// Runs `work`, which closes the memory of the process that it runs in (`PR_SET_DUMPABLE = 0`),
/// and opens it again. For `sandyard push on` that process ends soon. Here it is this test
/// program, with all its tests: a run cannot read `/proc/PID/ns/user` of a closed process, so it
/// drops each control request that another test sends from here. [`with_open_memory`] waits for the end.
pub fn with_closed_memory<T>(work: impl FnOnce() -> T) -> T {
    struct Restore(libc::c_int);
    impl Drop for Restore {
        fn drop(&mut self) {
            if self.0 > 0 {
                // SAFETY: `PR_SET_DUMPABLE` takes a plain integer and dereferences no pointer.
                unsafe {
                    libc::prctl(libc::PR_SET_DUMPABLE, self.0);
                }
            }
        }
    }
    let _alone = OWN_MEMORY.write().unwrap_or_else(PoisonError::into_inner);
    // SAFETY: `PR_GET_DUMPABLE` reads a flag of this process and takes no pointer.
    let _restore = Restore(unsafe { libc::prctl(libc::PR_GET_DUMPABLE) });
    work()
}

/// A question to a run from this test program, never while its memory is closed.
pub fn with_open_memory<T>(ask: impl FnOnce() -> T) -> T {
    let _open = OWN_MEMORY.read().unwrap_or_else(PoisonError::into_inner);
    ask()
}

pub fn until(what: &str, patience: Duration, mut question: impl FnMut() -> bool) {
    let end = Instant::now() + patience;
    while !question() {
        assert!(Instant::now() < end, "waited in vain: {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

// ---------------------------------------------------------------------------
// The parts of Sandyard, played by the test program
// ---------------------------------------------------------------------------

/// Becomes a part of Sandyard if this program was started as one. Each test file that needs it
/// calls this before `main`, because the test library starts threads.
pub fn roles() {
    let role = env::args_os().nth(1).unwrap_or_default();
    let role = role.to_string_lossy().into_owned();
    let (plan, owner) = (env::var(PLAN), env::var_os(OWNER).is_some());
    if !role.starts_with("internal-") && !owner {
        return;
    }
    if let Some(h) = env::home_dir() {
        for (name, limit) in [
            (LET_GO, &sandyard::terminal::LET_GO_SECS),
            (END_TIME, &sandyard::run::END_SECS),
        ] {
            if let Ok(secs) = fs::read_to_string(h.join(name)) {
                let secs = secs.parse().unwrap_or_default();
                limit.store(secs, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }
    // SAFETY: takes plain numbers. Rust does the same at the start of `main`.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
    // A panic must not leave a function that C has called: that would end in a crash.
    let code = std::panic::catch_unwind(|| match (role.as_str(), plan) {
        ("internal-supervisor", _) => supervisor(),
        ("internal-starter", _) => starter(),
        (CLEAN, _) if owner => {
            let sweep = clean_dead_runs(&SandyardPaths::from_env().unwrap()).unwrap();
            assert_eq!(sweep.problems, [""; 0]);
            println!("{}", sweep.cleaned.len());
            0
        }
        (_, Ok(plan)) if !role.starts_with("internal-") => launcher(&plan),
        _ => cli::parse_and_dispatch(),
    });
    std::process::exit(code.unwrap_or(101));
}

fn home() -> PathBuf {
    env::home_dir().unwrap()
}

fn supervisor() -> i32 {
    let args: Vec<String> = env::args().collect();
    let value = |name: &str| args.iter().find_map(|a| a.strip_prefix(name)).unwrap();
    let args = SupervisorRoleArgs {
        run_id: RunId::new(value("--run-id=")).unwrap(),
        spec_path: value("--spec=").into(),
    };
    let fail = fs::read_to_string(home().join("fail")).unwrap_or_default();
    // The library reads this line itself. It can stand below any other order.
    let fail = fail
        .strip_suffix("\npixi hangs")
        .unwrap_or(&fail)
        .to_owned();
    #[cfg(debug_assertions)]
    if fail.contains("no systemd") {
        sandyard::supervisor::closed::DEAF.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    if fail.contains("stubborn") {
        // A program of the service, outside the walls, that only the last order of systemd ends.
        let script = "trap '' TERM HUP INT; echo $$ > stubborn; while :; do sleep 600; done";
        let mut stubborn = Command::new("/bin/sh");
        stubborn.args(["-c", script]).current_dir(home());
        // Nobody waits for it here: this process is killed first.
        #[allow(clippy::zombie_processes)]
        stubborn.spawn().unwrap();
    }
    let yard_home = fs::read(&args.spec_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<SupervisorStartSpec>(&bytes).ok())
        .map(|spec| spec.layout.yard_home);
    let mut yard_ended = false;
    let outcome = run_with_steps(&args, &mut |step| {
        if step == Step::Folders
            && fail.starts_with("starter ")
            && let Some(yard_home) = &yard_home
        {
            fs::write(yard_home.join(".tmp/starter-fail"), &fail).unwrap();
        }
        if step == Step::Record && fail == "starter stop-after-spawn" {
            #[cfg(debug_assertions)]
            sandyard::supervisor::START_COMMAND_MS
                .store(1_500, std::sync::atomic::Ordering::Relaxed);
        }
        if fail == format!("fail {step:?}") {
            return Err(Refusal::new(RefusalKind::InternalError, "a planted error"));
        }
        if fail == format!("stop {step:?}") {
            // As `sandyard stop` does, but without waiting for the end. The step then fails, as
            // if it had met a part that the same order has ended.
            let mut stop = Command::new("/usr/bin/systemctl");
            stop.args(["--user", "--no-block", "stop"]);
            stop.arg(unit_name_for_run(&args.run_id));
            // It belongs to the service here, so its own order may end it.
            stop.status().unwrap();
            std::thread::sleep(Duration::from_millis(300));
            return Err(Refusal::new(RefusalKind::InternalError, "a part has died"));
        }
        if let Some(part) = fail.strip_prefix("lose ")
            && let Some(part) = part.strip_suffix(&format!(" {step:?}"))
        {
            let pid = process(&unit_name_for_run(&args.run_id), part);
            let end = open_process(pid);
            kill(pid);
            wait_for_end(&end);
        }
        // Only once, because this step comes again and again.
        if !yard_ended
            && let Some(part) = fail.strip_prefix("end yard with ")
            && let Some(part) = part.strip_suffix(&format!(" {step:?}"))
        {
            yard_ended = true;
            let unit = unit_name_for_run(&args.run_id);
            until("the part of the yard runs", GONE, || {
                processes(&unit).iter().any(|(_, line)| called(line, part))
            });
            let wall = open_process(process(&unit, "bwrap"));
            kill(process(&unit, part));
            wait_for_end(&wall);
        }
        if fail == format!("fill {step:?}") {
            // One gigabyte at once, far faster than the next look of the monitor.
            let mut fill = Command::new("/usr/bin/fallocate");
            let file = home().join("share/filler");
            assert!(
                fill.args(["-l", "1G"])
                    .arg(file)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        if fail == format!("wait {step:?}") {
            std::thread::sleep(Duration::from_secs(3));
        }
        let later = fail == format!("later {step:?}") && home().join("now").exists();
        if later || fail == format!("hold {step:?}") {
            // The test lifts this hold with [`Lab::release`], so that a `deny` can happen while
            // the start is still held. It gives up after 20 seconds, so a test that forgets
            // cannot wedge the supervisor forever; when it gives up, an empty `hold-over` marks
            // that the hold ended by itself and not by a release, which [`Lab::hold_ran_out`]
            // tells the test.
            let release = home().join("release");
            fs::write(home().join("held"), "").unwrap();
            let end = Instant::now() + Duration::from_secs(20);
            while !release.exists() && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(20));
            }
            if !release.exists() {
                let _ = fs::write(home().join("hold-over"), "");
            }
        }
        // What stood in the log before anything about the end was written, for a test that has made
        // this file.
        let at_stop = home().join(LOG_AT_STOP);
        if step == Step::WallStopped && at_stop.exists() {
            let log = SandyardPaths::from_env()
                .unwrap()
                .run_log_path(&args.run_id);
            fs::copy(log, at_stop).unwrap();
        }
        if fail == format!("pause {step:?}") {
            std::thread::sleep(Duration::from_millis(600));
        }
        if fail == format!("kill {step:?}") {
            // SAFETY: ends this process only.
            unsafe { libc::kill(libc::getpid(), libc::SIGKILL) };
        }
        Ok(())
    });
    match outcome {
        Ok(outcome) => cli::outcome_exit_code(outcome, &mut std::io::sink()),
        Err(refusal) => {
            fs::write(home().join("last-error"), refusal.to_string()).unwrap();
            REFUSAL_EXIT_CODE
        }
    }
}

fn starter() -> i32 {
    let Ok(cli::Cli {
        command:
            cli::Command::InternalStarter {
                expected_env,
                own_sockets,
                command,
            },
    }) = cli::parse_args(env::args_os())
    else {
        return cli::parse_and_dispatch();
    };
    let args = StarterRoleArgs {
        expected_env,
        own_sockets,
        command,
    };
    let mark = Path::new("/home/yard/.tmp/starter-fail");
    let before_spawn = || {
        let Ok(what) = fs::read_to_string(mark) else {
            return Ok(());
        };
        match what.as_str() {
            "starter kill-before-spawn" => {
                let _ = fs::remove_file(mark);
                // SAFETY: ends this starter process only.
                unsafe { libc::kill(libc::getpid(), libc::SIGKILL) };
                Ok(())
            }
            "starter fail-spawn" => {
                let _ = fs::remove_file(mark);
                Err((
                    libc::EAGAIN,
                    Refusal::new(
                        RefusalKind::InternalError,
                        "Could not prepare the child session: planted spawn failure.",
                    ),
                ))
            }
            _ => Ok(()),
        }
    };
    let after_spawn = || {
        let Ok(what) = fs::read_to_string(mark) else {
            return;
        };
        match what.as_str() {
            "starter kill-after-spawn" => {
                let _ = fs::remove_file(mark);
                until(
                    "the command writes its mark",
                    Duration::from_secs(5),
                    || Path::new("/home/yard/.tmp/ran").exists(),
                );
                // SAFETY: ends this starter process only.
                unsafe { libc::kill(libc::getpid(), libc::SIGKILL) };
            }
            "starter stop-after-spawn" => {
                let _ = fs::remove_file(mark);
                until(
                    "the command writes its mark",
                    Duration::from_secs(5),
                    || Path::new("/home/yard/.tmp/ran").exists(),
                );
                // SAFETY: stops this starter process before `drop(ready)`, as an agent sending
                // `SIGSTOP` does.
                unsafe { libc::kill(libc::getpid(), libc::SIGSTOP) };
            }
            _ => {}
        }
    };
    #[cfg(debug_assertions)]
    let end = sandyard::starter::run_starter_role_with(&args, before_spawn, after_spawn);
    // A release build has no such steps. It is only for the tests that measure.
    #[cfg(not(debug_assertions))]
    let end = {
        let _ = (before_spawn, after_spawn);
        sandyard::starter::run_starter_role(&args)
    };
    match end {
        Ok(code) => code,
        Err(refusal) => cli::write_refusal(&refusal, &mut std::io::stderr()),
    }
}

/// Steps 1 and 2 of a start, without the checks, and then the owner's side of the run.
fn launcher(plan: &str) -> i32 {
    let plan: Plan = serde_json::from_str(plan).unwrap();
    let outcome = launch(&plan);
    let file = home().join(format!("{}.outcome", plan.run));
    let new = file.with_extension("new");
    fs::write(&new, serde_json::to_vec(&outcome).unwrap()).unwrap();
    fs::rename(new, file).unwrap();
    match outcome {
        Ok(outcome) => cli::outcome_exit_code(outcome, &mut std::io::stderr()),
        Err(refusal) => cli::write_refusal(&refusal, &mut std::io::stderr()),
    }
}

fn launch(plan: &Plan) -> SandyardResult<RunOutcome> {
    let paths = SandyardPaths::from_env()?;
    let project = identify_project(&home().join("project"))?;
    let yard = plan.yard.clone().map(YardId::new).transpose()?;
    let (layout, lock) = acquire_yard(&paths, &project, None, yard.as_ref())?;
    let run_id = RunId::new(plan.run.as_str())?;
    let server = |name: &String| AllowedServer {
        host: name.clone(),
        port: 443,
    };
    let limits = YardLimits {
        memory_bytes: 512 << 20,
        guaranteed_memory_bytes: None,
        max_processes: plan.processes,
        cpu_quota_percent: 150,
        runtime_limit_secs: plan.seconds,
        tmpfs_size_bytes: 32 << 20,
    };
    let start = SupervisorStartSpec {
        access: Default::default(),
        run_id: run_id.clone(),
        project,
        layout,
        effective_rules: EffectiveRules {
            rules: Rules {
                allowed_servers: plan.servers.iter().map(server).collect(),
                tool_dirs: plan.tools.clone(),
                limits: limits.clone(),
                shared_memory_limit_bytes: plan.shared,
                disk_reserve_bytes: plan.reserve.unwrap_or(DEFAULT_DISK_RESERVE_BYTES),
                ..Rules::default()
            },
            preset: plan.preset,
            checksum_sha256: String::new(),
        },
        preset: plan.preset.map(get_preset).transpose()?,
        command: plan.command.clone(),
        mode: plan.mode,
        has_tty: plan.has_tty,
        resolve: plan.resolve,
        resolve_command: String::new(),
        place: Default::default(),
        live: false,
        read_only: Vec::new(),
        env: plan.env.clone(),
        socket_path: paths.run_socket_path(&run_id),
        paths,
    };
    let service = ServiceSpec {
        slice_name: "sandyard.slice".to_owned(),
        limits,
        supervisor_spec_path: start.paths.run_spec_path(&run_id),
        socket_path: start.socket_path.clone(),
        run_id,
    };
    ensure_private_dir(&start.paths.runtime_dir)?;
    write_start_spec(&start, &service.supervisor_spec_path)?;
    let fail = fs::read_to_string(home().join("fail")).unwrap_or_default();
    if fail == "kill launcher" {
        kill(std::process::id() as i32);
    }
    let run_id = &service.run_id;
    let started = start_yard_service(&service);
    if fail == "kill launcher later" && started.is_ok() {
        kill(std::process::id() as i32);
    }
    let more = match fail.as_str() {
        "more memory" => Some(""),
        // Of all yards together. Only for a test that has the slice to itself.
        "more shared memory" => Some("/.."),
        _ => None,
    };
    if let Some(of) = more
        && started.is_ok()
    {
        // The same file that systemd would change for `MemoryMax`, but nothing of it stays.
        // Right after the start, systemd does not always name the group yet.
        let mut limit = String::new();
        until("the group of the service", PATIENCE, || {
            let group = property(&unit_name_for_run(run_id), "ControlGroup");
            limit = format!("/sys/fs/cgroup{group}{of}/memory.max");
            group.ends_with(".service") && Path::new(&limit).exists()
        });
        fs::write(limit, (2048u64 << 20).to_string()).unwrap();
    }
    let outcome = started
        .and_then(|_| handoff_yard_lock(&service.socket_path, lock))
        .and_then(|channel| connect_launcher_channel(channel, || ()));
    settle(run_id, outcome)
}

/// What the launcher does after each end, also after a refused start: it asks systemd for the
/// reason that a killed supervisor could not give, and then lets the service go.
pub(super) fn settle(
    run_id: &RunId,
    mut outcome: SandyardResult<RunOutcome>,
) -> SandyardResult<RunOutcome> {
    // The supervisor sends the end shortly before its own.
    let end = Instant::now() + GONE;
    let result = loop {
        match service_result(run_id) {
            Err(e) if e.kind == RefusalKind::YardRunning && Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(10));
            }
            result => break result?,
        }
    };
    if let Ok(RunOutcome::Finished(end)) = &mut outcome
        && end.reason == EndReason::SupervisorError
        && let Some(reason) = result.and_then(|result| result.reason)
    {
        end.reason = reason;
    }
    // In this order: what stays after a sudden death in between still has its record, and so the
    // next command finds it.
    forget_yard_service(run_id)?;
    run_cleanup_role(run_id)?;
    outcome
}

// ---------------------------------------------------------------------------
// The folder of a test
// ---------------------------------------------------------------------------

pub struct Lab {
    _dir: tempfile::TempDir,
    pub base: PathBuf,
}

impl Lab {
    /// With the test program in the place of Sandyard. `None` where no yard can start.
    pub fn new() -> Option<Self> {
        Self::with(super::test_build)
    }

    pub(super) fn with(sandyard: impl FnOnce() -> PathBuf) -> Option<Self> {
        if !can_start() {
            return None;
        }
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let base = dir.path().canonicalize().unwrap();
        for name in ["bin", "runtime", "share", "state"] {
            ensure_private_dir(&base.join(name)).unwrap();
        }
        let bin = base.join("bin");
        // One more name for each program, so that they lie beside each other as installed.
        fs::hard_link(sandyard(), bin.join("sandyard")).unwrap();
        let helper = env!("CARGO_BIN_EXE_sandyard-wall");
        fs::hard_link(helper, bin.join("sandyard-wall")).unwrap();
        // On Ubuntu the workflow has installed it, and then that one counts.
        for name in ["nono", "pixi"] {
            let program =
                Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("target/{name}/{name}"));
            fs::hard_link(&program, bin.join(name)).unwrap_or_else(|e| {
                panic!("{program:?}, see \"Working on Sandyard\" in README.md: {e}")
            });
        }
        empty_root(&bin);
        let real = PathBuf::from(env::var_os("XDG_RUNTIME_DIR").expect("a user session"));
        for name in ["bus", "systemd"] {
            symlink(real.join(name), base.join("runtime").join(name)).unwrap();
        }

        let project = base.join("project");
        fs::create_dir(&project).unwrap();
        git(&project, &["init", "-q", "--template=", "-b", "main"]);
        git(&project, &["config", "user.name", "Owner"]);
        git(&project, &["config", "user.email", "owner@example.invalid"]);
        fs::write(project.join("file"), "one\n").unwrap();
        git(&project, &["add", "."]);
        git(&project, &["commit", "-q", "-m", "first"]);
        let lab = Self { _dir: dir, base };
        // So no start here has an older store, and asks what else runs on this computer.
        sandyard::upgrade::require(&lab.paths()).unwrap();
        Some(lab)
    }

    pub fn paths(&self) -> SandyardPaths {
        SandyardPaths {
            config_file: self.base.join(".config/sandyard/config.toml"),
            yards_dir: self.base.join("share/sandyard/yards"),
            reviews_dir: self.base.join("share/sandyard/reviews"),
            logs_dir: self.base.join("state/sandyard/logs"),
            runtime_dir: self.base.join("runtime/sandyard"),
        }
    }

    /// Sandyard as a program of this owner. Nothing of the real environment goes along.
    pub fn sandyard(&self) -> Command {
        let mut command = Command::new(self.base.join("bin/sandyard"));
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env(OWNER, "1")
            .env("HOME", &self.base)
            .env("XDG_RUNTIME_DIR", self.base.join("runtime"))
            .env("XDG_DATA_HOME", self.base.join("share"))
            .env("XDG_STATE_HOME", self.base.join("state"))
            // The tests about a loss of power take this away.
            .env("SANDYARD_TEST_DISK", "skip")
            .current_dir(self.base.join("project"));
        command
    }

    /// Lets the next supervisors fail (`fail Copy`), die (`kill Copy`), be stopped (`stop Copy`),
    /// meet a full disk (`fill Copy`, only on a disk made for that), be held after a step until
    /// [`Lab::release`] (`hold Copy`), or lose a part (`lose nono Checked`) after a step. With
    /// `end yard with sleep AskWall`, this program is killed and the step lasts until the whole
    /// wall has ended. With `pixi hangs`, alone or as the last line, the check of pixi stands still
    /// until [`Lab::release_pixi`].
    pub fn fail(&self, what: &str) {
        // Only the debug starter calls the hooks around spawning the command. Fail in the
        // test itself, before the launcher can mistake a missing hook for the planted failure.
        #[cfg(not(debug_assertions))]
        assert!(
            !what.starts_with("starter ") && !what.contains("pixi hangs"),
            "The step `{what}` needs a build with debug assertions."
        );
        // An old `release` from an earlier hold would lift the next hold at once, and an old
        // `hold-over` would say that this hold ran out when it did not.
        for name in [
            "release",
            "hold-over",
            "held",
            "now",
            "pixi-held",
            "pixi-release",
        ] {
            match fs::remove_file(self.base.join(name)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => panic!("could not remove an old {name} file: {e}"),
            }
        }
        fs::write(self.base.join("fail"), what).unwrap();
    }

    /// Lifts the hold that [`Lab::fail`] planted with `hold <step>`.
    pub fn release(&self) {
        fs::write(self.base.join("release"), "").unwrap();
    }

    /// Waits until the check of pixi stands still, as [`Lab::fail`] has planted with `pixi hangs`.
    pub fn until_pixi_hangs(&self) {
        until("the pixi check is held", PATIENCE, || {
            self.base.join("pixi-held").exists()
        });
    }

    /// Lets that check go on.
    pub fn release_pixi(&self) {
        fs::write(self.base.join("pixi-release"), "").unwrap();
    }

    /// From here on a supervisor that was started with `later <step>` is held after that step, as
    /// with `hold <step>`. It reads its order only once, at its start.
    pub fn hold_from_now(&self) {
        fs::write(self.base.join("now"), "").unwrap();
    }

    /// Waits until a supervisor has come to its `hold <step>`.
    pub fn until_held(&self) {
        until("the supervisor is held", PATIENCE, || {
            self.base.join("held").exists()
        });
    }

    /// True when a `hold <step>` gave up after its 20 seconds without a [`Lab::release`], so
    /// the hold ended by itself and a run from it proves nothing.
    pub fn hold_ran_out(&self) -> bool {
        self.base.join("hold-over").exists()
    }

    pub fn plan(&self, script: &str) -> Plan {
        static NUMBER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let number = NUMBER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Plan {
            run: format!("test-{}-{number}", std::process::id()),
            yard: None,
            command: [
                "/bin/sh".to_owned(),
                "-c".to_owned(),
                super::git::with_no_auto_maintenance_sh(script),
            ]
            .into(),
            servers: Vec::new(),
            tools: Vec::new(),
            preset: None,
            mode: RunMode::Unattended,
            has_tty: false,
            seconds: 120,
            processes: 128,
            shared: None,
            reserve: None,
            resolve: false,
            env: Vec::new(),
        }
    }

    pub fn command(&self, plan: &Plan) -> Command {
        let mut command = self.sandyard();
        command.env(PLAN, serde_json::to_string(plan).unwrap());
        command
    }

    /// Starts a run, with files for its output.
    pub fn start(&self, plan: &Plan) -> Run {
        let file = |kind: &str| File::create(self.base.join(&plan.run).with_extension(kind));
        let mut command = self.command(plan);
        command.stdin(Stdio::null());
        command.stdout(file("out").unwrap());
        command.stderr(file("err").unwrap());
        self.watch(plan, command.spawn().unwrap())
    }

    /// A run whose launcher was started in another way, for example in a window.
    pub fn watch(&self, plan: &Plan, launcher: Child) -> Run {
        Run {
            base: self.base.clone(),
            unit: format!("sandyard-{}.service", plan.run),
            name: plan.run.clone(),
            launcher,
        }
    }

    /// The next command of the owner cleans up after runs whose launcher has died. Returns how
    /// many it found.
    pub fn clean_dead_runs(&self) -> usize {
        let out = self.sandyard().arg(CLEAN).output().unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    /// The same cleanup that systemd starts after the end of a service.
    pub fn cleanup(&self, run: &str) -> Child {
        let mut command = self.sandyard();
        command.args(["internal-cleanup", "--", run]);
        command.spawn().unwrap()
    }

    /// The names of all yards, also of unfinished ones.
    pub fn yards(&self) -> Vec<String> {
        names(&self.paths().yards_dir)
    }

    /// What the runs have left in the runtime folder.
    pub fn run_files(&self) -> Vec<String> {
        names(&self.paths().runtime_dir)
    }
}

pub fn names(dir: &Path) -> Vec<String> {
    let mut all: Vec<_> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    all.sort();
    all
}

// ---------------------------------------------------------------------------
// One run
// ---------------------------------------------------------------------------

/// A run, seen from outside. Dropping it stops exactly its own service.
pub struct Run {
    base: PathBuf,
    pub unit: String,
    pub name: String,
    pub launcher: Child,
}

impl Run {
    fn text(&self, kind: &str) -> String {
        fs::read_to_string(self.base.join(&self.name).with_extension(kind)).unwrap_or_default()
    }
    pub fn out(&self) -> String {
        self.text("out")
    }
    pub fn err(&self) -> String {
        self.text("err")
    }

    /// Waits for this text in the output of the command.
    pub fn says(&mut self, text: &str) {
        let end = Instant::now() + PATIENCE;
        while !self.out().contains(text) {
            let ended = self.launcher.try_wait().unwrap().is_some() && !self.out().contains(text);
            if ended || Instant::now() > end {
                let last = fs::read_to_string(self.base.join("last-error"));
                let (out, err) = (self.out(), self.err());
                panic!("{text:?} did not come. Out: {out}\nErr: {err}\nLast: {last:?}");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Waits for the launcher, and returns its exit code and what it heard.
    pub fn end(&mut self) -> (Option<i32>, SandyardResult<RunOutcome>) {
        self.end_within(PATIENCE)
    }

    /// Waits for the launcher up to `patience`, and returns its exit code and what it heard.
    pub fn end_within(&mut self, patience: Duration) -> (Option<i32>, SandyardResult<RunOutcome>) {
        until("the launcher ends", patience, || {
            self.launcher.try_wait().unwrap().is_some()
        });
        let status = self.launcher.wait().unwrap();
        assert_eq!(status.signal(), None);
        // Otherwise the cleanup of the service could still take the lock of the yard for a
        // moment, and the next run of the owner would hear that the yard is busy.
        let state = property(&self.unit, "ActiveState");
        let faster = format!("the launcher was faster: {status}\n{}", self.err());
        assert_eq!(state, "inactive", "{faster}");
        // systemd forgets an ended service only a moment later.
        until("the service is forgotten", GONE, || !self.service_exists());
        let outcome = fs::read(self.base.join(&self.name).with_extension("outcome")).unwrap();
        (status.code(), serde_json::from_slice(&outcome).unwrap())
    }

    /// The end of a run whose command had started.
    pub fn finished(&mut self) -> RunEnd {
        self.finished_within(PATIENCE)
    }

    /// The end of a run whose command had started, waiting up to `patience`.
    pub fn finished_within(&mut self, patience: Duration) -> RunEnd {
        match self.end_within(patience).1 {
            Ok(RunOutcome::Finished(end)) => end,
            other => panic!("{other:?}\n{}", self.err()),
        }
    }

    pub fn refused(&mut self) -> Refusal {
        match self.end().1 {
            Ok(RunOutcome::Refused(refusal)) => refusal,
            other => panic!("{other:?}\n{}", self.err()),
        }
    }

    /// The log of the run, which must be whole.
    pub fn events(&self) -> Vec<LogEvent> {
        let log = format!("state/sandyard/logs/{}.jsonl", self.name);
        let log = sandyard::log::read_run_log(&self.base.join(log)).unwrap();
        assert_eq!(log.problems, [""; 0]);
        log.events
    }

    pub fn processes(&self) -> Vec<(i32, String)> {
        processes(&self.unit)
    }

    /// After the end of the run: nobody in its service works any more, and soon nobody is left.
    ///
    /// The kernel can still take back the memory and the files of a process that has ended. Since
    /// Linux 7.0 the group does not list such a process, so systemd may call the service ended a
    /// moment before the process is gone.
    #[track_caller]
    pub fn nobody_works(&self) {
        let mut all = self.processes();
        all.retain(|(pid, _)| !has_ended(*pid));
        assert!(all.is_empty(), "still at work after the end: {all:?}");
        until("nobody is left", GONE, || self.processes().is_empty());
    }

    /// The first process with this program or role, for example `nono` or `internal-filter`.
    pub fn process(&self, name: &str) -> i32 {
        process(&self.unit, name)
    }

    /// The private networks of the yard: the one of the doorway, and the one that nono makes.
    pub fn networks(&self) -> Vec<u64> {
        let own = network(std::process::id() as i32).unwrap();
        let all = self.processes().into_iter().map(|(pid, _)| network(pid));
        let mut all: Vec<_> = all.flatten().filter(|n| *n != own).collect();
        all.sort();
        all.dedup();
        all
    }

    /// Waits until nothing runs any more after the launcher was killed. Its unit stays, because
    /// nobody has read the result, and nothing else. The next command must take it away.
    pub fn is_dead(&self) {
        until(&format!("{} is dead", self.unit), GONE, || {
            self.processes().is_empty() && property(&self.unit, "ActiveState") == "failed"
        });
    }

    /// Waits until nothing runs any more: no process, no service and no network of `before`.
    pub fn vanishes(&self, before: &[u64]) {
        let begin = Instant::now();
        until(&format!("{} vanishes", self.unit), GONE, || {
            self.processes().is_empty() && !self.service_exists()
        });
        let all = fs::read_dir("/proc").unwrap().flatten();
        let numbers = all.filter_map(|e| e.file_name().to_str()?.parse().ok());
        let left = numbers.filter(|pid| network(*pid).is_some_and(|n| before.contains(&n)));
        // A network number can already belong to a short-lived offline command
        // in another test. Pin the candidate's proc directory so a recycled PID
        // cannot prolong the wait or supply another command's diagnostics.
        let mut candidates = Vec::new();
        for pid in left {
            let dir = match File::open(format!("/proc/{pid}")) {
                Ok(dir) => dir,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => panic!("cannot inspect PID {pid}: {e}"),
            };
            let path = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
            let group = fs::read_to_string(path.join("cgroup")).unwrap_or_default();
            if group.contains("/sandyard.slice/sandyard-") && !group.contains(&self.unit) {
                continue;
            }
            candidates.push((pid, dir, path));
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while !candidates.is_empty() {
            candidates.retain(|(_, _, path)| {
                !matches!(fs::read(path.join("stat")), Err(e)
                    if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)))
            });
            if candidates.is_empty() {
                break;
            }
            if Instant::now() >= deadline {
                let mut details = String::new();
                for (pid, _dir, path) in candidates {
                    let line = proc_text(&path.join("cmdline"));
                    let group = proc_text(&path.join("cgroup"));
                    details.push_str(&format!("\nPID {pid} cmdline={line:?} cgroup={group:?}"));
                }
                panic!("processes in the network of the yard:{details}");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let mounts = fs::read_to_string("/proc/self/mountinfo").unwrap();
        assert!(!mounts.contains(self.base.to_str().unwrap()), "{mounts}");
        println!("{} vanished after {:?}", self.unit, begin.elapsed());
    }

    pub fn service_exists(&self) -> bool {
        exists(&self.unit)
    }
}

/// Every process of a service: its number and its command line.
pub fn processes(unit: &str) -> Vec<(i32, String)> {
    let all = fs::read_dir("/proc").unwrap().flatten();
    let numbers = all.filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok());
    numbers
        .filter_map(|pid| {
            let dir = PathBuf::from(format!("/proc/{pid}"));
            let group = fs::read_to_string(dir.join("cgroup")).ok()?;
            let line = fs::read(dir.join("cmdline")).ok()?;
            let mut line = String::from_utf8_lossy(&line).replace('\0', " ");
            line.truncate(line.floor_char_boundary(150));
            group.contains(unit).then_some((pid, line))
        })
        .collect()
}

/// Whether no thread of this process runs its program any more: each one is on its way out in the
/// kernel, or gone. An order to end that still waits is not enough.
pub fn has_ended(pid: i32) -> bool {
    // `PF_EXITING` of the kernel.
    const EXITING: u64 = 4;
    let Ok(threads) = fs::read_dir(format!("/proc/{pid}/task")) else {
        return true;
    };
    threads.flatten().all(|thread| {
        let Ok(stat) = fs::read_to_string(thread.path().join("stat")) else {
            return true;
        };
        // The name before it can have brackets and spaces too.
        let (_, rest) = stat.rsplit_once(") ").expect(&stat);
        let flags: u64 = rest.split(' ').nth(6).unwrap().parse().unwrap();
        flags & EXITING != 0
    })
}

/// Whether this command line is the program or the role `name`.
fn called(line: &str, name: &str) -> bool {
    let mut words = line.split(' ');
    let program = words.next().unwrap_or_default();
    program.rsplit('/').next() == Some(name) || words.next() == Some(name)
}

fn process(unit: &str, name: &str) -> i32 {
    let all = processes(unit);
    let found = all.iter().filter(|(_, line)| called(line, name));
    let first = found.map(|(pid, _)| *pid).min();
    first.unwrap_or_else(|| panic!("{name}: {all:?}"))
}

fn exists(unit: &str) -> bool {
    property(unit, "LoadState") != "not-found"
}

pub fn property(unit: &str, name: &str) -> String {
    let mut show = Command::new("/usr/bin/systemctl");
    show.args(["--user", "show", "-p", name, "--value", unit]);
    let out = show.output().unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

impl Drop for Run {
    fn drop(&mut self) {
        let _ = self.launcher.kill();
        let _ = self.launcher.wait();
        if self.service_exists() {
            for order in ["stop", "reset-failed"] {
                let mut command = Command::new("/usr/bin/systemctl");
                let _ = command.args(["--user", order, &self.unit]).output();
            }
        }
    }
}

fn proc_text(path: &Path) -> String {
    match fs::read(path) {
        Ok(bytes) => String::from_utf8_lossy(&bytes)
            .replace('\0', " ")
            .trim()
            .to_owned(),
        Err(e) => format!("<{e}>"),
    }
}

fn network(pid: i32) -> Option<u64> {
    let network = fs::metadata(format!("/proc/{pid}/ns/net"));
    network.ok().map(|m| m.ino())
}

/// For [`wait_for_end`]. Open it before the process can end.
fn open_process(pid: i32) -> OwnedFd {
    // SAFETY: takes plain numbers.
    let process = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as i32;
    assert!(process >= 0, "{}", std::io::Error::last_os_error());
    // SAFETY: the kernel has just given this number to us alone.
    unsafe { OwnedFd::from_raw_fd(process) }
}

/// Only this says exactly when the supervisor can see the end. Before it, the process has no
/// memory and no command line any more.
fn wait_for_end(process: &OwnedFd) {
    let mut ended = [libc::pollfd {
        fd: process.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    }];
    // SAFETY: the list has one live entry.
    assert_eq!(unsafe { libc::poll(ended.as_mut_ptr(), 1, 30_000) }, 1);
}

/// `pid` must be this process or come from [`Run::process`], so that it belongs to the test.
pub fn kill(pid: i32) {
    signal(pid, libc::SIGKILL);
}

/// The same with another signal, for example to let a process stand still.
pub fn signal(pid: i32, signal: i32) {
    assert!(pid > 1);
    // SAFETY: takes plain numbers.
    assert_eq!(unsafe { libc::kill(pid, signal) }, 0);
}
