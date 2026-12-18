use sandyard::{service::*, types::*};
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::Command,
};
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
        read_only: Vec::new(),
        env: Vec::new(),
        run_id: run_id.clone(),
        paths: paths.clone(),
        project: ProjectIdentity {
            project_id: "p1".into(),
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
    let report = probe(&Rules::default());
    assert!(report.is_passed(), "{report:?}");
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
