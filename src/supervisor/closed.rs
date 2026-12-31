//! The start of a test ([`RunMode::Test`]), which is always closed.
//!
//! The supervisor holds the mode, so a launcher that is wrong or was replaced opens nothing. It does not
//! look for what is forbidden. [`start_message`] makes the only message that a test can have from the few
//! facts that a test may state, and [`check`] refuses every other one. The rules come from the owner's
//! settings as they are now, without a server, and the message can only repeat them.

use crate::folders::{anchor, open_checked_dir};
use crate::rules::{check_limits, checksum_effective_rules, reload_effective_rules};
use crate::terminal::{send_files, wait, watch};
use crate::test::copy::{COPY, HOME};
use crate::types::*;
use crate::yards::{self, YardLock};
use std::ffi::OsStr;
use std::io::{self, ErrorKind};
use std::os::fd::AsFd;
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::time::{Duration, Instant};

/// The name of the folder with the agent's own tools in its home.
const ENV: &str = "env";
/// For systemd to say that it has read what it got.
const PATIENCE: Duration = Duration::from_secs(2);

/// As if systemd did not listen. Only a test program sets this.
#[doc(hidden)]
#[cfg(debug_assertions)]
pub static DEAF: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Everything that a test may state. The rest of its start message has only one possible value.
#[derive(Debug, Clone)]
pub struct Stated {
    pub run_id: RunId,
    pub paths: SandyardPaths,
    /// Only named. It opens nothing.
    pub project: ProjectIdentity,
    /// The yard of the agent.
    pub yard_id: YardId,
    pub command: Vec<String>,
    pub limits: YardLimits,
    /// For the messages.
    pub place: crate::printed::Place,
}

/// The rules of this yard as the owner's settings have them now, without a server.
fn rules_without_servers(stated: &Stated) -> SandyardResult<EffectiveRules> {
    let file = stated.paths.yard_dir(&stated.yard_id).join("rules.toml");
    let (mut found, _) = reload_effective_rules(
        &stated.paths,
        Some(&file),
        None,
        &ProjectRules::default(),
        &RunOverrides::default(),
        crate::rules::DENIALS_LOCK_WAIT,
    )?;
    found.rules.allowed_servers.clear();
    found.rules.limits = stated.limits.clone();
    check_limits(&found.rules)?;
    found.checksum_sha256 = checksum_effective_rules(&found.rules)?;
    Ok(found)
}

/// The start message of a test. The caller holds the yard of the agent.
pub fn start_message(stated: Stated) -> SandyardResult<SupervisorStartSpec> {
    let real = yards::resolved(&stated.paths)?;
    let own = real.test_dir(&stated.run_id);
    Ok(SupervisorStartSpec {
        effective_rules: rules_without_servers(&stated)?,
        layout: YardLayout {
            yard_home: own.join(HOME),
            copy_dir: own.join(COPY),
            yard_rules_file: own.join("rules.toml"),
            copy_meta_file: own.join("copy.json"),
            review_repo_dir: real.review_repo_dir(&stated.yard_id),
            yard_dir: own,
            staging_dir: None,
            is_first_start: false,
            yard_id: stated.yard_id,
        },
        socket_path: stated.paths.run_socket_path(&stated.run_id),
        run_id: stated.run_id,
        paths: stated.paths,
        project: stated.project,
        command: stated.command,
        place: stated.place,
        mode: RunMode::Test,
        // Nobody else can say anything: no server, sign-in, key, port, variable or folder.
        access: StartAccess::default(),
        preset: None,
        has_tty: false,
        resolve: false,
        resolve_command: String::new(),
        live: false,
        read_only: Vec::new(),
        env: Vec::new(),
    })
}

/// Refuses a start message that says more than a test can. The folder of a test and this mode belong
/// together, so an ordinary run cannot begin in one either. `own` are the folders that this program finds
/// itself.
pub(super) fn check(
    spec: &SupervisorStartSpec,
    own: impl FnOnce() -> SandyardResult<SandyardPaths>,
) -> SandyardResult<()> {
    let stop = |what: &str| {
        let hint = "If the settings of Sandyard have just changed, start the test again.";
        Err(Refusal::with_code(
            RefusalKind::InvalidCommand,
            "not-a-closed-test",
            format!("This test does not start, because {what}."),
        )
        .with_hint(hint))
    };
    let tests = yards::resolved(&spec.paths)?.tests_dir();
    if spec.mode != RunMode::Test {
        return match spec.layout.yard_dir.starts_with(tests) {
            true => stop("its start message does not say that it is a test"),
            false => Ok(()),
        };
    }
    if spec.paths != own()? {
        return stop("its start message names other folders of Sandyard");
    }
    let only = start_message(Stated {
        run_id: spec.run_id.clone(),
        paths: spec.paths.clone(),
        project: spec.project.clone(),
        yard_id: spec.layout.yard_id.clone(),
        command: spec.command.clone(),
        limits: spec.effective_rules.rules.limits.clone(),
        place: spec.place.clone(),
    })?;
    if spec.layout != only.layout {
        return stop("its start message names a folder that is not its own");
    }
    if spec.effective_rules != only.effective_rules {
        return stop("its rules are not the ones of this yard without servers");
    }
    match *spec == only {
        true => Ok(()),
        false => stop("its start message would open something, and a test is always closed"),
    }
}

/// What a test has from the yard of the agent.
pub(super) struct Agent {
    /// Nobody else can use the yard until this process has ended, and with [`keep`] until nothing of the
    /// unit runs any more.
    _lock: YardLock,
    /// The agent that the yard was made for. It decides about sockets.
    pub(super) kind: Option<PresetKind>,
    /// `~/env`, for reading. It is the only thing of the agent's home that the test sees.
    pub(super) env: Option<CheckedDir>,
    /// Why there is no `~/env`, when there is something with this name.
    pub(super) left_out: Option<&'static str>,
}

impl Agent {
    /// The yard is the one of the lock, whatever else the start message says.
    pub(super) fn of(lock: YardLock) -> SandyardResult<Self> {
        let place = lock.lock_path();
        let yard = place.parent().unwrap_or(Path::new("/"));
        // Without it the test is what it was: only when somebody kills this process, the yard is free
        // some moments before the last program of the test has gone.
        let runtime = std::env::var_os("XDG_RUNTIME_DIR");
        #[cfg(debug_assertions)]
        let runtime = runtime.filter(|_| !DEAF.load(std::sync::atomic::Ordering::Relaxed));
        let _ = keep(&lock, runtime.as_deref(), PATIENCE);
        let (env, left_out) = match env_of(&yard.join("home")) {
            Ok(env) => (env, None),
            Err(why) => (None, Some(why)),
        };
        Ok(Self {
            kind: yards::agent_of(yard)?,
            _lock: lock,
            env,
            left_out,
        })
    }
}

/// Gives systemd a second handle of the lock. It closes that one when the unit has ended with its cleanup,
/// however this process ends, also after a restart of the manager by `daemon-reexec`.
///
/// `runtime` is the folder of the owner's session, where their systemd listens. Its usual variable does not
/// come here, because each service of Sandyard starts with a clean environment. systemd hears only this
/// process, and nothing that this process starts gets the handle.
fn keep(lock: &YardLock, runtime: Option<&OsStr>, patience: Duration) -> io::Result<()> {
    let runtime = Path::new(runtime.ok_or(ErrorKind::NotFound)?);
    let systemd = UnixDatagram::unbound()?;
    systemd.connect(runtime.join("systemd/notify"))?;
    systemd.set_write_timeout(Some(patience))?;
    send_files(&systemd, b"FDSTORE=1\nFDNAME=yard", &[lock.as_fd()])?;
    // systemd closes this one when it comes to it, and then it has read the message before it.
    let (read, barrier) = io::pipe()?;
    send_files(&systemd, b"BARRIER=1", &[barrier.as_fd()])?;
    drop(barrier);
    let end = Instant::now() + patience;
    loop {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        let mut files = [watch(Some(&read), 0)];
        wait(&mut files, Some(left), None).map_err(io::Error::other)?;
        if files[0].revents != 0 {
            return Ok(());
        }
    }
}

/// The agent can have put anything there. A link is not followed.
fn env_of(home: &Path) -> Result<Option<CheckedDir>, &'static str> {
    const ODD: &str = "it could not be opened";
    let dir = anchor(home).map_err(|_| ODD)?;
    let entry = crate::folders::pinned(&dir).join(ENV);
    match entry.symlink_metadata() {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(ODD),
        Ok(m) if m.is_symlink() => return Err("it is a link"),
        Ok(m) if !m.is_dir() => return Err("it is not a folder"),
        Ok(_) => (),
    }
    // Opens it by its name once more, also without following a link.
    open_checked_dir(home, ENV.as_ref())
        .map(Some)
        .map_err(|_| ODD)
}

/// What the owner reads when the agent's tools do not come along.
pub(super) fn without_env(why: &str) -> String {
    format!("The agent's `~/env` is not in the test, because {why}.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::folders::ensure_private_dir;
    use crate::terminal::receive_files;
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn private_file(path: &Path, text: &str) {
        ensure_private_dir(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
        fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
    }

    fn stated(base: &Path) -> Stated {
        Stated {
            run_id: RunId::new("one").unwrap(),
            paths: SandyardPaths::with_base(base),
            project: yards::tests::record_project(base),
            yard_id: YardId::new("yard-1").unwrap(),
            command: vec!["make".into(), "test".into()],
            limits: YardLimits::default(),
            place: Default::default(),
        }
    }

    /// This test plays systemd: it reads what comes, and closes the second file when it has done so.
    #[test]
    fn systemd_gets_the_lock_before_anything_starts() {
        let folder = tempfile::tempdir_in("target").unwrap();
        let place = folder.path().join("yard/.lock");
        private_file(&place, "");
        let _guard = yards::FORK_GUARD.write().unwrap();
        let file = fs::File::open(&place).unwrap();
        file.try_lock().unwrap();
        let lock = YardLock::from_received_fd(file.into(), place.clone()).unwrap();
        let is_free = || fs::File::open(&place).unwrap().try_lock().is_ok();

        let runtime = folder.path().join("yard");
        let name = runtime.join("systemd/notify");
        fs::create_dir(name.parent().unwrap()).unwrap();
        let systemd = UnixDatagram::bind(&name).unwrap();
        systemd.set_read_timeout(Some(PATIENCE)).unwrap();
        // The same open socket. Reading a message with files is the same call for each kind.
        let reading = systemd.as_fd().try_clone_to_owned().unwrap().into();
        let receive = || {
            let mut text = [0; 64];
            let (length, [file]) = receive_files(&reading, &mut text).unwrap();
            (text[..length].to_vec(), file)
        };
        let kept = std::thread::scope(|scope| {
            let giving = scope.spawn(|| keep(&lock, Some(runtime.as_os_str()), PATIENCE * 10));
            let (text, kept) = receive();
            assert_eq!(text, b"FDSTORE=1\nFDNAME=yard");
            let (text, barrier) = receive();
            assert_eq!(text, b"BARRIER=1");
            assert!(!giving.is_finished(), "it waits for the answer");
            drop(barrier);
            giving.join().unwrap().unwrap();
            kept
        });
        drop(lock);
        assert!(!is_free(), "systemd still has it");
        let lock = YardLock::from_received_fd(kept, place.clone()).unwrap();

        // A systemd that reads nothing, one that is not there, and none at all. The lock stays as it was.
        let short = Duration::from_millis(100);
        let error = |socket: Option<&OsStr>| keep(&lock, socket, short).unwrap_err().kind();
        assert_eq!(error(Some(runtime.as_os_str())), ErrorKind::TimedOut);
        let gone = folder.path().join("gone");
        assert_eq!(error(Some(gone.as_os_str())), ErrorKind::NotFound);
        assert_eq!(error(None), ErrorKind::NotFound);
        assert!(!is_free());
        // What it has not read goes with its socket (Linux may release queued SCM_RIGHTS fds
        // asynchronously via unix_gc after the socket closes).
        drop((lock, systemd, reading));
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        while !is_free() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(is_free());
    }

    /// Each value that opens something or lies in another folder, one at a time. The message without a
    /// change is the control.
    #[test]
    fn a_start_message_that_says_more_than_a_test_can_is_refused() {
        let folder = tempfile::tempdir().unwrap();
        let base = folder.path().canonicalize().unwrap();
        let paths = SandyardPaths::with_base(&base);
        // What the owner has opened for this yard, also with `allow`, is not for its test.
        let settings = "allowed_servers = ['a.example']\ntool_dirs = ['/opt/tools']\n";
        private_file(&paths.config_file, settings);
        let yard = paths.yards_dir.join("yard-1");
        private_file(
            &yard.join("rules.toml"),
            "allowed_servers = ['b.example']\n",
        );
        let project = "0".repeat(64);
        let record = format!(r#"{{"project_id":"{project}","preset":null,"project":"/p"}}"#);
        private_file(&yard.join("identity"), &record);
        let good = start_message(stated(&base)).unwrap();
        let own = || Ok(paths.clone());
        check(&good, own).unwrap();
        let rules = &good.effective_rules.rules;
        assert!(rules.allowed_servers.is_empty());
        assert_eq!(rules.tool_dirs, [Path::new("/opt/tools")]);

        let server = AllowedServer {
            host: "a.example".into(),
            port: 443,
        };
        let claude = || crate::presets::get_preset(PresetKind::Claude).unwrap();
        let home = yard.join("home");
        type Change<'a> = (&'a str, &'a dyn Fn(&mut SupervisorStartSpec));
        let publish = PublishSpec {
            host_port: None,
            yard_port: 8000,
        };
        let key = ToldModel {
            server: "home".into(),
            program: serde_json::from_str("\"vllm\"").unwrap(),
            address: "127.0.0.1:11434".into(),
            certificate_sha256: String::new(),
            models: Vec::new(),
            closed_servers: Vec::new(),
        };
        let opens: [Change; 17] = [
            ("a preset", &|s| s.preset = Some(claude())),
            ("a terminal", &|s| s.has_tty = true),
            ("live", &|s| s.live = true),
            ("resolve", &|s| s.resolve = true),
            ("its command", &|s| s.resolve_command = "x".into()),
            ("a variable", &|s| s.env = vec![("A".into(), "b".into())]),
            ("a folder to read", &|s| {
                s.read_only = vec!["/opt/tools".into()];
            }),
            ("a package folder of the agent", &|s| {
                s.read_only = vec![home.join(".cargo/registry")];
            }),
            ("a port", &|s| s.access.publish = vec![publish]),
            ("rm", &|s| s.access.rm = true),
            ("a server of the project", &|s| {
                s.access.project_servers = vec![server.clone()];
            }),
            ("settings", &|s| {
                s.access.settings_digest = Some("0".into());
            }),
            ("a skipped key", &|s| {
                s.access.skip_keys = vec!["key".into()];
            }),
            ("a variable of a route", &|s| {
                s.access.routes.variables = vec!["KEY".into()];
            }),
            ("a model server", &|s| {
                s.access.model_server = Some("home".into());
            }),
            ("a model", &|s| s.access.model = Some("big".into())),
            ("the route to a model", &|s| {
                s.access.routes.model = Some(key.clone());
            }),
        ];
        let rules: [Change; 7] = [
            ("a server", &|s| {
                s.effective_rules.rules.allowed_servers = vec![server.clone()];
            }),
            ("the agent", &|s| {
                s.effective_rules.preset = Some(PresetKind::Claude);
            }),
            ("another checksum", &|s| {
                s.effective_rules.checksum_sha256.clear();
            }),
            ("the home of the agent", &|s| {
                s.effective_rules.rules.tool_dirs.push(home.clone());
            }),
            ("a package folder as a tool folder", &|s| {
                s.effective_rules.rules.tool_dirs = vec![home.join("go/pkg/mod")];
            }),
            ("less reserve", &|s| {
                s.effective_rules.rules.disk_reserve_bytes = 0;
            }),
            ("more memory for all yards", &|s| {
                s.effective_rules.rules.shared_memory_limit_bytes = Some(1 << 40);
            }),
        ];
        let folders: [Change; 8] = [
            ("the yard of the agent", &|s| {
                s.layout.yard_dir = yard.clone();
            }),
            ("the home of the agent", &|s| {
                s.layout.yard_home = home.clone();
            }),
            ("the copy of the agent", &|s| {
                s.layout.copy_dir = yard.join("copy-1");
            }),
            ("another test", &|s| {
                s.layout.yard_dir = paths.tests_dir().join("two");
            }),
            ("a first start", &|s| s.layout.is_first_start = true),
            ("a temporary name", &|s| {
                s.layout.staging_dir = Some(yard.clone());
            }),
            ("other rules", &|s| {
                s.layout.yard_rules_file = yard.join("rules.toml");
            }),
            ("another note", &|s| {
                s.layout.copy_meta_file = yard.join("copy-1.json");
            }),
        ];
        let lists = [
            (&opens[..], "would open something"),
            (&rules[..], "its rules are not"),
            (&folders[..], "a folder that is not its own"),
        ];
        for (changes, why) in lists {
            for (what, change) in changes {
                let mut wrong = good.clone();
                change(&mut wrong);
                let refusal = check(&wrong, own).expect_err(what);
                assert_eq!(refusal.code, "not-a-closed-test", "{what}");
                assert!(refusal.message.contains(why), "{what}: {refusal}");
            }
        }

        // An ordinary run in the folder of a test, and a test in the folder of a yard.
        for mode in [
            RunMode::Interactive,
            RunMode::Unattended,
            RunMode::WaitedFor,
        ] {
            let mut other = good.clone();
            other.mode = mode;
            let refusal = check(&other, own).unwrap_err();
            assert!(refusal.message.contains("does not say that it is a test"));
            other.layout.yard_dir = yard.clone();
            other.effective_rules.rules.allowed_servers = vec![server.clone()];
            check(&other, || panic!("only a test is asked this")).unwrap();
        }
        let elsewhere = SandyardPaths::with_base(Path::new("/elsewhere"));
        let refusal = check(&good, || Ok(elsewhere)).unwrap_err();
        assert!(refusal.message.contains("other folders of Sandyard"));

        // The owner's list has changed since the launcher read it.
        private_file(&paths.config_file, "tool_dirs = []\n");
        let refusal = check(&good, own).unwrap_err();
        assert!(refusal.message.contains("its rules are not"), "{refusal}");
        // Without any settings a test starts too.
        fs::remove_file(&paths.config_file).unwrap();
        fs::remove_file(yard.join("rules.toml")).unwrap();
        check(&start_message(stated(&base)).unwrap(), own).unwrap();
    }

    #[test]
    fn a_test_has_the_agent_and_the_tools_of_the_yard_that_it_holds() {
        let folder = tempfile::tempdir().unwrap();
        let base = folder.path().canonicalize().unwrap();
        let yard = SandyardPaths::with_base(&base).yards_dir.join("yard-1");
        let home = yard.join("home");
        ensure_private_dir(&home).unwrap();
        fs::write(home.join("sign-in"), "false").unwrap();
        let env = home.join("env");
        type Prepare<'a> = &'a dyn Fn();
        let cases: [(Prepare, _); 5] = [
            (&|| (), Ok(false)),
            (&|| fs::write(&env, "").unwrap(), Err("it is not a folder")),
            (&|| symlink(&home, &env).unwrap(), Err("it is a link")),
            (&|| symlink("nowhere", &env).unwrap(), Err("it is a link")),
            (&|| fs::create_dir(&env).unwrap(), Ok(true)),
        ];
        for (at, (prepare, expected)) in cases.into_iter().enumerate() {
            prepare();
            for (name, kind) in [("\"omp\"", Some(PresetKind::Omp)), ("null", None)] {
                let text = format!(r#"{{"project_id":"p","preset":{name},"project":"/p"}}"#);
                private_file(&yard.join("identity"), &text);
                let agent = Agent::of(yards::try_lock_yard(&yard).unwrap()).unwrap();
                assert_eq!(agent.kind, kind);
                let found = agent.left_out.map_or(Ok(agent.env.is_some()), Err);
                assert_eq!(found, expected, "{at}");
                // Nobody else gets the yard meanwhile.
                assert!(yards::try_lock_yard(&yard).is_err());
                yards::tests::release(agent._lock);
            }
            let _ = fs::remove_file(&env);
        }
        // Without its record nobody knows the agent, so nobody knows about sockets either.
        fs::remove_file(yard.join("identity")).unwrap();
        assert!(Agent::of(yards::try_lock_yard(&yard).unwrap()).is_err());
    }
}
