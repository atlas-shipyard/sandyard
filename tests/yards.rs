#[path = "helpers/git.rs"]
mod test_git;

use sandyard::{folders::ensure_private_dir, types::*, yards::*};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

// A concurrent fork briefly inherits other tests' flock descriptors until exec.
// Serialize the fixtures while keeping each concurrency test fully concurrent.
static FIXTURE: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn git(root: &Path, args: &[&str]) {
    assert!(
        test_git::git_command(root)
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "core.hooksPath=/dev/null"
            ])
            .args(args)
            .output()
            .unwrap()
            .status
            .success()
    );
}

fn fixture() -> (tempfile::TempDir, SandyardPaths, ProjectIdentity) {
    let d = tempfile::tempdir().unwrap();
    git(d.path(), &["init", "--template=", "main"]);
    let project = identify_project(&d.path().join("main")).unwrap();
    let paths = SandyardPaths::with_base(d.path());
    (d, paths, project)
}

#[test]
fn worktrees_share_home_but_keep_separate_copies() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let (d, paths, main) = fixture();
    let root = &main.worktree_root;
    git(root, &["commit", "--allow-empty", "-m", "initial"]);
    let odd = d.path().join("odd \n ' $ space");
    git(
        root,
        &["worktree", "add", "-b", "other", odd.to_str().unwrap()],
    );
    fs::create_dir(odd.join("sub")).unwrap();
    let other = identify_project(&odd.join("sub")).unwrap();
    assert_eq!(other.invoked_in_subdir, Some("sub".into()));
    assert_eq!(main.project_id, other.project_id);
    let (a, lock) = acquire_yard(&paths, &main, None, None).unwrap();
    finalize_staging_yard(&a).unwrap();
    drop(lock);
    let existing = find_existing_yard(&paths, &main, None, None).unwrap();
    let (b, _lock) = acquire_yard(&paths, &other, None, None).unwrap();
    assert_eq!(existing.yard_home, b.yard_home);
    assert_ne!(existing.copy_dir, b.copy_dir);
    let moved = d.path().join("moved");
    fs::rename(&odd, &moved).unwrap();
    assert_eq!(
        identify_project(&moved).unwrap_err().kind,
        RefusalKind::NotAGitRepository
    );
    assert!(
        identify_project(&odd)
            .unwrap_err()
            .message
            .contains("os error 2")
    );
    fs::rename(&moved, &odd).unwrap();
    git(
        root,
        &[
            "worktree",
            "move",
            odd.to_str().unwrap(),
            moved.to_str().unwrap(),
        ],
    );
    let new = identify_project(&moved).unwrap();
    assert_ne!(other.worktree_id, new.worktree_id);
    assert_eq!(other.project_id, new.project_id);
    let fake = d.path().join("fake");
    fs::create_dir(&fake).unwrap();
    fs::copy(moved.join(".git"), fake.join(".git")).unwrap();
    assert_eq!(
        identify_project(&fake).unwrap_err().kind,
        RefusalKind::NotAGitRepository
    );
    git(
        root,
        &["worktree", "remove", "--force", moved.to_str().unwrap()],
    );
    assert_eq!(identify_project(root).unwrap(), main);
}

#[test]
fn rejects_foreign_git_pointers_bare_and_non_repositories() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let (d, _, project) = fixture();
    let root = &project.worktree_root;
    let gitdir = &project.git_common_dir;
    git(d.path(), &["init", "--bare", "--template=", "bare"]);
    let sub = root.join("sub");
    fs::create_dir(&sub).unwrap();
    fs::write(sub.join(".git"), "gitdir: ../.git/modules/sub\n").unwrap();
    // TMPDIR itself may live inside the source checkout.
    let outside = tempfile::tempdir_in("/tmp").unwrap();
    for p in [outside.path(), &d.path().join("bare"), &sub] {
        assert_eq!(
            identify_project(p).unwrap_err().kind,
            RefusalKind::NotAGitRepository
        );
    }
    fs::write(sub.join(".git"), format!("gitdir: {}\n", gitdir.display())).unwrap();
    assert_eq!(
        identify_project(&sub).unwrap_err().kind,
        RefusalKind::NotAGitRepository
    );
    fs::write(gitdir.join("commondir"), "../../bare\n").unwrap();
    assert_eq!(
        identify_project(root).unwrap_err().kind,
        RefusalKind::NotAGitRepository
    );
}

#[test]
fn lock_handoff_and_explicit_selection() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let (_d, paths, project) = fixture();
    let id = YardId::new("explicit").unwrap();
    let (a, lock) = acquire_yard(&paths, &project, None, Some(&id)).unwrap();
    let duplicate = lock.as_fd().try_clone_to_owned().unwrap();
    let path = lock.lock_path();
    let wrong = fs::File::open(path.with_file_name("identity")).unwrap();
    assert_eq!(
        YardLock::from_received_fd(wrong.into(), path.clone())
            .unwrap_err()
            .message,
        "wrong lock descriptor"
    );
    drop(lock);
    let receiver = YardLock::from_received_fd(duplicate, path).unwrap();
    finalize_staging_yard(&a).unwrap();
    assert_eq!(
        acquire_yard(&paths, &project, None, Some(&id))
            .unwrap_err()
            .kind,
        RefusalKind::YardBusy
    );
    assert_ne!(
        acquire_yard(&paths, &project, None, None)
            .unwrap()
            .0
            .yard_id,
        id
    );
    drop(receiver);
    try_lock_yard(&a.yard_dir).unwrap();
    let other = acquire_yard(&paths, &project, Some(PresetKind::Claude), Some(&id));
    let message = other.unwrap_err().message;
    assert!(message.contains("belongs to another project or another agent"));
    assert_eq!(cleanup_abandoned_temp_dirs(&paths).unwrap(), 1);
}

/// A start waits while Git reads the yard for another command. All other projects can start then.
#[test]
fn a_start_that_waits_for_a_look_holds_up_no_other_project() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let (d, paths, project) = fixture();
    let (yard, lock) = acquire_yard(&paths, &project, None, None).unwrap();
    finalize_staging_yard(&yard).unwrap();
    drop(lock);
    // It holds the lock and has the word of the offline service in its command, until its input ends.
    let mut look = Command::new("/usr/bin/flock")
        .arg(yard.yard_dir.join(".lock"))
        .args(["/bin/sh", "-c", "echo; read -r _", "internal-offline"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    look.stdout.take().unwrap().read_exact(&mut [0]).unwrap();
    let others = ["one", "two", "three"].map(|name| {
        git(d.path(), &["init", "--template=", name]);
        identify_project(&d.path().join(name)).unwrap()
    });
    thread::scope(|scope| {
        let first = scope.spawn(|| acquire_yard(&paths, &project, None, None).unwrap());
        thread::sleep(Duration::from_millis(200));
        for other in &others {
            let begin = Instant::now();
            acquire_yard(&paths, other, None, None).unwrap();
            let waited = begin.elapsed();
            assert!(waited < Duration::from_secs(1), "{waited:?}");
        }
        assert!(!first.is_finished());
        drop(look.stdin.take());
        assert_eq!(first.join().unwrap().0.yard_id, yard.yard_id);
    });
    look.wait().unwrap();
}

use std::os::fd::AsFd;
#[test]
fn reject_aliased_locks() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("private");
    ensure_private_dir(&p).unwrap();
    let lock = p.join(".lock");
    let other = p.join("other");
    drop(try_lock_yard(&p).unwrap());
    fs::rename(&lock, &other).unwrap();
    symlink(&other, &lock).unwrap();
    fs::File::open(&lock).unwrap().try_lock().unwrap();
    assert!(
        try_lock_yard(&p)
            .unwrap_err()
            .message
            .contains("os error 40")
    );
    fs::remove_file(&lock).unwrap();
    fs::hard_link(&other, &lock).unwrap();
    fs::File::open(&lock).unwrap().try_lock().unwrap();
    assert_eq!(
        try_lock_yard(&p).unwrap_err().message,
        "expected private single-link regular file (0600)"
    );
}

#[test]
fn collect_only_abandoned_staging() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let (d, paths, project) = fixture();
    let (a, lock) = acquire_yard(&paths, &project, None, None).unwrap();
    let marker = d.path().join("marker");
    fs::write(&marker, "safe").unwrap();
    symlink(&marker, a.yard_home.join("link")).unwrap();
    assert_eq!(fs::read(a.yard_home.join("link")).unwrap(), b"safe");
    fs::set_permissions(&a.yard_home, fs::Permissions::from_mode(0o000)).unwrap();
    assert_eq!(cleanup_abandoned_temp_dirs(&paths).unwrap(), 0);
    assert!(a.staging_dir.as_ref().unwrap().exists());
    drop(lock);
    let guard = fs::File::open(a.staging_dir.as_ref().unwrap()).unwrap();
    guard.try_lock().unwrap();
    assert_eq!(cleanup_abandoned_temp_dirs(&paths).unwrap(), 0);
    assert!(a.staging_dir.as_ref().unwrap().exists());
    drop(guard);
    assert_eq!(cleanup_abandoned_temp_dirs(&paths).unwrap(), 1);
    assert_eq!(fs::read(marker).unwrap(), b"safe");
    assert!(!a.staging_dir.unwrap().exists());
}

#[test]
fn metadata_round_trip_and_atomic_replace() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let (_d, paths, project) = fixture();
    let (a, _lock) = acquire_yard(&paths, &project, None, None).unwrap();
    let p = &a.copy_meta_file;
    let mut meta = CopyMetadata {
        branch: "main".into(),
        base_commit: "abc".into(),
        place: sandyard::types::RecordedPlace {
            worktree: project.worktree_root,
            git_dir: project.git_common_dir.clone(),
            common_dir: project.git_common_dir,
        },
        reviewed_commit: None,
        reviewed_base: None,
        reviewed_branch: None,
        places_left_behind: 0,
        landing_started: None,
        given: vec![],
        taken_over: vec![],
        told: vec![],
        uncommitted_excluded: vec![],
        secret_warnings: vec![],
        has_submodules: false,
        has_git_lfs: false,
        neutral_author: false,
    };
    write_copy_metadata(p, &meta).unwrap();
    let old = fs::File::open(p).unwrap();
    meta.branch = "next".into();
    // An earlier writer was killed in the middle, and its file goes away.
    let name = p.file_name().unwrap().to_str().unwrap();
    let half = p.with_file_name(format!(".{name}.new"));
    fs::write(&half, "{").unwrap();
    write_copy_metadata(p, &meta).unwrap();
    assert!(!half.exists());
    assert_eq!(read_copy_metadata(p).unwrap(), meta);
    assert_eq!(
        serde_json::from_reader::<_, CopyMetadata>(old)
            .unwrap()
            .branch,
        "main"
    );
}

#[test]
fn ten_threads() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let (_d, paths, project) = fixture();
    let start = std::sync::Barrier::new(10);
    let runs = thread::scope(|scope| {
        let handles: Vec<_> = (0..10)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    acquire_yard(&paths, &project, None, None).unwrap()
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect::<Vec<_>>()
    });
    let ids: std::collections::HashSet<_> = runs.iter().map(|(a, _)| &a.yard_id).collect();
    assert_eq!(ids.len(), 10);
    drop(runs);
    assert_eq!(cleanup_abandoned_temp_dirs(&paths).unwrap(), 10);
}

fn wait_for(condition: impl Fn() -> bool) {
    let start = Instant::now();
    while !condition() {
        assert!(
            start.elapsed() < Duration::from_secs(15),
            "process barrier timed out"
        );
        thread::sleep(Duration::from_millis(10))
    }
}

struct Participant(std::process::Child);
impl Drop for Participant {
    fn drop(&mut self) {
        if let Ok(None) = self.0.try_wait() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn processes(test: &str, n: usize) {
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        writeln!(std::io::stdout(), "SKIP {test} requires GitHub Actions").unwrap();
        return;
    }
    if let Some(base) = std::env::var_os("B02_CHILD") {
        let p = Path::new(&base);
        let project = identify_project(&p.join("main")).unwrap();
        fs::write(p.join(format!("ready-{}", std::process::id())), "").unwrap();
        wait_for(|| p.join("start").exists());
        let (a, _lock) = acquire_yard(&SandyardPaths::with_base(p), &project, None, None).unwrap();
        fs::write(p.join(format!("held-{}", a.yard_id)), "").unwrap();
        wait_for(|| p.join("release").exists());
        return;
    }
    let (d, paths, _) = fixture();
    let p = d.path();
    let mut jobs: Vec<_> = (0..n)
        .map(|_| {
            Participant(
                Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", test])
                    .env("B02_CHILD", p)
                    .spawn()
                    .unwrap(),
            )
        })
        .collect();
    let count = |prefix: &str| {
        fs::read_dir(p)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(prefix)
            })
            .count()
    };
    wait_for(|| count("ready-") == n);
    fs::write(p.join("start"), "").unwrap();
    wait_for(|| count("held-") == n);
    assert_eq!(cleanup_abandoned_temp_dirs(&paths).unwrap(), 0);
    if n == 1 {
        use std::os::unix::process::ExitStatusExt;
        jobs[0].0.kill().unwrap();
        assert_eq!(jobs[0].0.wait().unwrap().signal(), Some(libc::SIGKILL));
    } else {
        fs::write(p.join("release"), "").unwrap();
        for mut job in jobs {
            assert!(job.0.wait().unwrap().success())
        }
    }
    assert_eq!(cleanup_abandoned_temp_dirs(&paths).unwrap(), n);
    assert_eq!(fs::read_dir(paths.yards_dir).unwrap().count(), 0);
    writeln!(
        std::io::stdout(),
        "PASS {test} collected {n} abandoned yards"
    )
    .unwrap();
}
#[test]
fn ten_processes() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    processes("ten_processes", 10)
}
#[test]
fn killed_before_rename() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    processes("killed_before_rename", 1)
}

#[test]
fn publication_does_not_clobber_an_existing_directory() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let (_d, paths, project) = fixture();
    let (a, _lock) = acquire_yard(&paths, &project, None, None).unwrap();
    fs::create_dir(&a.yard_dir).unwrap();
    assert_eq!(
        finalize_staging_yard(&a).unwrap_err().message,
        std::io::Error::from_raw_os_error(libc::EEXIST).to_string()
    );
    assert!(a.staging_dir.as_ref().unwrap().exists());
    fs::remove_dir(&a.yard_dir).unwrap();
    finalize_staging_yard(&a).unwrap();
    fs::set_permissions(&a.yard_dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        acquire_yard(&paths, &project, None, None)
            .unwrap_err()
            .message,
        "expected private directory (0700)"
    );
}

#[test]
fn lookup_is_project_scoped_and_reports_choices() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let (d, paths, project) = fixture();
    let missing = find_existing_yard(&paths, &project, None, None).unwrap_err();
    assert!(missing.message.contains("There is no yard"));
    assert!(missing.hint.unwrap().contains("sandyard run"));
    let (a, lock) = acquire_yard(&paths, &project, Some(PresetKind::Claude), None).unwrap();
    let a = finalize_staging_yard(&a).unwrap();
    assert_eq!(lock.lock_path(), a.yard_dir.join(".lock"));
    assert!(a.yard_home.is_dir());
    assert!(a.staging_dir.is_none());
    for p in [&a.copy_dir, &a.copy_meta_file, &a.yard_rules_file] {
        assert_eq!(p.parent().unwrap(), a.yard_dir)
    }
    let catalog = fs::File::open(&paths.yards_dir).unwrap();
    catalog.try_lock().unwrap();
    assert_eq!(
        find_existing_yard(&paths, &project, None, None)
            .unwrap()
            .yard_id,
        a.yard_id
    );
    assert_eq!(
        lock_existing_yard(&paths, &project, None, None)
            .unwrap_err()
            .kind,
        RefusalKind::YardBusy
    );
    drop(catalog);
    drop(lock);
    let (b, _) = acquire_yard(&paths, &project, Some(PresetKind::Codex), None).unwrap();
    finalize_staging_yard(&b).unwrap();
    let err = find_existing_yard(&paths, &project, None, None).unwrap_err();
    assert!(err.message.contains("claude-1 (claude)") && err.message.contains("codex-1 (codex)"));
    assert!(err.hint.unwrap().contains("--yard"));
    assert_eq!(
        lock_existing_yard(&paths, &project, None, Some(&a.yard_id))
            .unwrap()
            .0
            .yard_id,
        a.yard_id
    );
    git(d.path(), &["init", "--template=", "second"]);
    let other = identify_project(&d.path().join("second")).unwrap();
    let e = find_existing_yard(&paths, &other, None, Some(&a.yard_id)).unwrap_err();
    assert!(e.message.contains("belongs to another project"));
    assert!(e.message.contains(project.git_common_dir.to_str().unwrap()));
    let (new, _) = acquire_yard(&paths, &other, Some(PresetKind::Claude), None).unwrap();
    assert_ne!(new.yard_id, a.yard_id);
}

#[test]
fn prefer_idle_copy() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let (_d, paths, project) = fixture();
    let (a, l1) = acquire_yard(&paths, &project, None, None).unwrap();
    finalize_staging_yard(&a).unwrap();
    let (b, l2) = acquire_yard(&paths, &project, None, None).unwrap();
    fs::create_dir(&b.copy_dir).unwrap();
    finalize_staging_yard(&b).unwrap();
    drop((l1, l2));
    assert_eq!(
        acquire_yard(&paths, &project, None, None)
            .unwrap()
            .0
            .yard_id,
        b.yard_id
    );
}

#[test]
fn stray_entries_and_partial_cleanup() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    use std::os::unix::ffi::OsStrExt;
    let (d, paths, project) = fixture();
    let root = &paths.yards_dir;
    ensure_private_dir(root).unwrap();
    for name in [".directory", "stray", "bad name", ".tmp-.x"] {
        fs::write(root.join(name), "").unwrap();
    }
    fs::write(root.join(std::ffi::OsStr::from_bytes(b"\xff")), "").unwrap();
    fs::create_dir(root.join("broken")).unwrap();
    fs::create_dir(root.join(".tmp-a")).unwrap();
    fs::set_permissions(root.join(".tmp-a"), fs::Permissions::from_mode(0o755)).unwrap();
    symlink(d.path(), root.join(".tmp-b")).unwrap();
    let (a, lock) = acquire_yard(&paths, &project, None, None).unwrap();
    drop(lock);
    let err = cleanup_abandoned_temp_dirs(&paths).unwrap_err();
    for p in [".tmp-a", ".tmp-b", ".tmp-.x"] {
        assert!(err.message.contains(p))
    }
    assert!(!a.staging_dir.unwrap().exists());
    assert!(project.worktree_root.exists());
    acquire_yard(&paths, &project, None, None).unwrap();
}

#[test]
fn aliases_above_the_boundary_and_relative_git_records() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let (d, mut paths, main) = fixture();
    let p = d.path();
    symlink("main", p.join("alias")).unwrap();
    assert_eq!(identify_project(&p.join("alias")).unwrap(), main);
    fs::create_dir(p.join("data")).unwrap();
    symlink("data", p.join("share")).unwrap();
    symlink(p, p.join("home")).unwrap();
    paths.yards_dir = p.join("home/share/sandyard/yards");
    paths.reviews_dir = p.join("home/share/sandyard/reviews");
    let (a, _lock) = acquire_yard(&paths, &main, None, None).unwrap();
    assert!(a.yard_dir.starts_with(p.join("data")));
    assert!(a.review_repo_dir.starts_with(p.join("data")));
    ensure_private_dir(&a.review_repo_dir).unwrap();
    let common = &main.git_common_dir;
    let rel = p.join("rel");
    fs::create_dir(&rel).unwrap();
    let admin = common.join("worktrees/rel");
    fs::create_dir_all(&admin).unwrap();
    fs::write(admin.join("HEAD"), "ref: refs/heads/rel\n").unwrap();
    fs::write(admin.join("gitdir"), "../../../../rel/.git\n").unwrap();
    fs::write(admin.join("commondir"), "../..\n").unwrap();
    fs::write(rel.join(".git"), "gitdir: ../main/.git/worktrees/rel\n").unwrap();
    assert_eq!(identify_project(&rel).unwrap().project_id, main.project_id);
    fs::write(admin.join("commondir"), "../../../other\n").unwrap();
    assert_eq!(
        identify_project(&rel).unwrap_err().kind,
        RefusalKind::NotAGitRepository
    );
    fs::write(admin.join("commondir"), "../..\n").unwrap();
    fs::rename(common.join("worktrees"), common.join("rogue")).unwrap();
    fs::write(rel.join(".git"), "gitdir: ../main/.git/rogue/rel\n").unwrap();
    assert_eq!(
        identify_project(&rel).unwrap_err().kind,
        RefusalKind::NotAGitRepository
    );
    fs::rename(common.join("rogue"), common.join("worktrees")).unwrap();
    fs::rename(common, p.join("bare")).unwrap();
    fs::write(rel.join(".git"), "gitdir: ../main/../bare/worktrees/rel\n").unwrap();
    assert!(identify_project(&rel).unwrap_err().message.contains("bare"));
}

#[test]
fn validate_head_and_detect_replaced_repository() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let (d, _, main) = fixture();
    fs::write(main.git_common_dir.join("HEAD"), "invalid").unwrap();
    assert_eq!(
        identify_project(&main.worktree_root).unwrap_err().message,
        "The file `HEAD` of this Git project is damaged."
    );
    fs::write(main.git_common_dir.join("HEAD"), "a".repeat(40)).unwrap();
    assert_eq!(identify_project(&main.worktree_root).unwrap(), main);
    fs::rename(&main.git_common_dir, d.path().join("old")).unwrap();
    git(d.path(), &["init", "--template=", "main"]);
    assert_ne!(
        identify_project(&main.worktree_root).unwrap().project_id,
        main.project_id
    );
}

/// No link and no folder above a bind mount tells where it comes from. Needs Bubblewrap.
#[test]
fn a_second_mount_of_a_copy_is_no_project() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let (d, paths, main) = fixture();
    let copy = paths.yards_dir.join("yard-1/copy");
    ensure_private_dir(copy.parent().unwrap()).unwrap();
    git(d.path(), &["init", "--template=", copy.to_str().unwrap()]);
    let program = Path::new(env!("CARGO_BIN_EXE_sandyard"));
    let land = |mounted: &Path, project: &str| {
        let mut wall = Command::new("/usr/bin/bwrap");
        let system = "--ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib \
             --symlink usr/lib64 /lib64 --proc /proc --dev /dev --tmpfs /tmp --clearenv";
        wall.args(system.split_whitespace());
        for (name, folder) in [
            ("HOME", "home"),
            ("XDG_DATA_HOME", "share"),
            ("XDG_STATE_HOME", "state"),
            ("XDG_CONFIG_HOME", "config"),
            ("XDG_RUNTIME_DIR", "runtime"),
        ] {
            wall.args(["--setenv", name]).arg(d.path().join(folder));
        }
        wall.arg("--bind").args([d.path(), d.path()]);
        wall.arg("--ro-bind").args([program, program]);
        wall.arg("--bind").arg(mounted).arg("/var/second");
        wall.arg("--").arg(program);
        let output = wall.args(["land", "--project", project]).output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        String::from_utf8(output.stderr).unwrap()
    };
    let refused = "lies in Sandyard's own folder";
    for (mounted, project) in [
        (copy.as_path(), "/var/second"),
        (copy.parent().unwrap(), "/var/second/copy"),
        (&paths.yards_dir, "/var/second/yard-1/copy"),
    ] {
        let said = land(mounted, project);
        assert!(said.contains(refused), "{mounted:?}: {said}");
    }
    // A second mount of the project itself gets further: it only has no yard.
    let said = land(&main.worktree_root, "/var/second");
    assert!(said.contains("There is no "), "{said}");
}

/// On an NTFS disk that takes capital and small letters for the same, neither the path nor the
/// place on the disk shows that this is a copy. Only the folders above it do. On ext4, the kernel
/// knows a folder by one name.
#[test]
fn a_copy_in_other_letters_is_no_project() {
    const TEST: &str = "a_copy_in_other_letters_is_no_project";
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        println!("SKIPPED {TEST} mounts a disk, only in a throwaway machine");
        return;
    }
    let d = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    // The same names also exist in the control, on a disk that tells the letters apart.
    let script = r#"
set -eu
truncate -s 64M volume
/usr/sbin/mkntfs -Q -F -q volume 2>/dev/null
mkdir mount plain
sudo lowntfs-3g -o "ignore_case,uid=$(id -u),gid=$(id -g),umask=077" volume mount
trap 'sudo umount mount' EXIT
export HOME="$PWD/home" XDG_STATE_HOME="$PWD/state" XDG_CONFIG_HOME="$PWD/config"
export XDG_RUNTIME_DIR="$PWD/runtime" GIT_CONFIG_NOSYSTEM=1
umask 077
for base in mount plain; do
    mkdir -p "$base/share/sandyard/yards/yard-1" "$base/SHARE/SANDYARD/YARDS/yard-1"
    git -c gc.auto=0 -c maintenance.auto=false init -q "$base/SHARE/SANDYARD/YARDS/yard-1/copy"
    echo "== $base"
    XDG_DATA_HOME="$PWD/$base/share" "$1" land --project "$base/SHARE/SANDYARD/YARDS/yard-1/copy" 2>&1 || true
done
"#;
    let output = Command::new("/bin/sh")
        .current_dir(d.path())
        .args(["-c", script, "test", env!("CARGO_BIN_EXE_sandyard")])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let said = String::from_utf8(output.stdout).unwrap();
    let (folded, plain) = said.split_once("== plain").unwrap();
    assert!(folded.contains("lies in Sandyard's own folder"), "{said}");
    assert!(plain.contains("There is no yard for the project"), "{said}");
}
