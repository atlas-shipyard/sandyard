#[path = "helpers/needs.rs"]
#[allow(dead_code)]
mod needs;
#[path = "helpers/git.rs"]
mod test_git;

use sandyard::{folders::ensure_private_dir, types::*, yards::*};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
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
fn a_folder_that_is_not_a_usable_git_project_says_what_sandyard_needs() {
    let outside = tempfile::tempdir_in("/tmp").unwrap();
    let plain = identify_project(outside.path()).unwrap_err();
    assert_eq!(plain.kind, RefusalKind::NotAGitRepository);
    assert_eq!(
        plain.message,
        "This folder is not a Git project that Sandyard can use. Sandyard needs a folder with its own `.git` folder, or a linked working tree of that project (`git worktree`), with HEAD, objects and refs in the Git folder."
    );
    assert_eq!(
        plain.hint.as_deref(),
        Some(
            format!(
                "{} — Go to the folder of your project, or run the same command with `--project` and that folder.",
                outside.path().display()
            )
            .as_str()
        )
    );

    let broken = outside.path().join("broken");
    fs::create_dir(&broken).unwrap();
    fs::create_dir(broken.join(".git")).unwrap();
    let damaged = identify_project(&broken).unwrap_err();
    assert_eq!(damaged.kind, RefusalKind::NotAGitRepository);
    assert_eq!(damaged.message, plain.message);
    assert_eq!(
        damaged.hint.as_deref(),
        Some(
            format!(
                "{} — Go to the folder of your project, or run the same command with `--project` and that folder.",
                broken.display()
            )
            .as_str()
        )
    );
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

/// The number of waits of a thread so far, if it is in a sleep right now. The same number twice means
/// one single sleep, without a moment between.
fn sleep_of(thread: libc::pid_t) -> Option<u64> {
    let read = |name| fs::read_to_string(format!("/proc/self/task/{thread}/{name}")).ok();
    let waits = || {
        let status = read("status")?;
        let line = status
            .lines()
            .find_map(|l| l.strip_prefix("voluntary_ctxt_switches:"));
        line?.trim().parse().ok()
    };
    let before = waits()?;
    let call = read("syscall")?;
    let call: libc::c_long = call.split(' ').next()?.parse().ok()?;
    let sleeps = [libc::SYS_nanosleep, libc::SYS_clock_nanosleep].contains(&call);
    (sleeps && waits() == Some(before)).then_some(before)
}

/// A start waits while Git reads the yard for another command. All other projects can start then.
///
/// How long the others need says nothing: a slow disk or a full computer makes every start slow. So
/// this looks into single sleeps of the start that waits. The folder of all yards is free in each.
#[test]
fn a_start_that_waits_for_a_look_holds_up_no_other_project() {
    const SLEEPS: usize = 5;
    // From the program: so long a start waits for the look, and so long for the folder of all yards.
    // On a full computer that can be over before all is seen. Then the next round goes on. A start
    // that ends earlier in another way than it should is an error in every round.
    const LOOK: Duration = Duration::from_secs(5);
    const FOLDER: Duration = Duration::from_secs(2);
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let (d, paths, project) = fixture();
    let (yard, lock) = acquire_yard(&paths, &project, None, None).unwrap();
    finalize_staging_yard(&yard).unwrap();
    drop(lock);
    let others = ["one", "two", "three"].map(|name| {
        git(d.path(), &["init", "--template=", name]);
        identify_project(&d.path().join(name)).unwrap()
    });
    let all_yards = fs::File::open(&paths.yards_dir).unwrap();
    let (mut seen, mut started) = (0, 0);
    let is_done = (0..20).any(|_| {
        // It holds the lock and has the word of the offline service in its command, until its input
        // ends.
        let mut look = Command::new("/usr/bin/flock")
            .arg(yard.yard_dir.join(".lock"))
            .args(["/bin/sh", "-c", "echo; read -r _", "internal-offline"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        look.stdout.take().unwrap().read_exact(&mut [0]).unwrap();
        let (tell, told) = std::sync::mpsc::channel();
        let (first, waited, is_seen) = thread::scope(|scope| {
            let first = scope.spawn(|| {
                let begin = Instant::now();
                // SAFETY: gettid takes nothing and always succeeds.
                tell.send(unsafe { libc::gettid() }).unwrap();
                let yard = acquire_yard(&paths, &project, None, None).map(|(yard, _)| yard.yard_id);
                (yard, begin.elapsed())
            });
            let thread = told.recv().unwrap();
            let mut last = None;
            while (seen < SLEEPS || last.is_none()) && !first.is_finished() {
                let sleep = sleep_of(thread);
                if sleep.is_none() || sleep == last {
                    thread::sleep(Duration::from_millis(1));
                    continue;
                }
                let is_free = all_yards.try_lock().is_ok();
                all_yards.unlock().unwrap();
                if sleep_of(thread) == sleep {
                    // The look ends first, or the panic would wait for the start.
                    if !is_free {
                        look.stdin.take();
                        panic!("a start that waits holds the lock of all yards");
                    }
                    (seen, last) = (seen + 1, sleep);
                }
            }
            while started < others.len() && !first.is_finished() {
                let begin = Instant::now();
                match acquire_yard(&paths, &others[started], None, None) {
                    Ok(_) => started += 1,
                    // Only while the first start makes another yard, after its own limit.
                    Err(e) => {
                        let waited = begin.elapsed();
                        look.stdin.take();
                        assert!(waited >= FOLDER, "after {waited:?}: {}", e.message);
                        break;
                    }
                }
            }
            let is_seen = seen >= SLEEPS && started == others.len() && !first.is_finished();
            look.stdin.take();
            let (first, waited) = first.join().unwrap();
            (first, waited, is_seen)
        });
        look.wait().unwrap();
        match first {
            Ok(id) if id == yard.yard_id => is_seen,
            Ok(_) => {
                assert!(waited >= LOOK, "it made another yard after {waited:?}");
                false
            }
            Err(e) => {
                assert!(waited >= FOLDER, "after {waited:?}: {}", e.message);
                false
            }
        }
    });
    assert!(is_done, "seen {seen} sleeps and {started} other starts");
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
        offers: Vec::new(),
        review: None,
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
        landing_unsure: None,
        landed: None,
        given: vec![],
        taken_over: vec![],
        told: vec![],
        finished_review: None,
        uncommitted_excluded: vec![],
        secret_warnings: vec![],
        has_submodules: false,
        has_git_lfs: false,
        neutral_author: false,
        last_run: None,
        last_landing: None,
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

/// The note of a copy outlives an update of Sandyard. One from before the landings were noted says
/// that nothing has landed, and looks the same when it is written again. A yard of 0.3 has `offers`
/// and `review`. A later version has more fields, and this one passes over them. When this one writes a
/// note, 0.4 finds a sentence in it where it expects yes or no, and refuses the yard.
#[test]
fn notes_of_an_earlier_and_a_later_version_are_read() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let p = dir.path().join("copy.json");
    let earlier = serde_json::json!({
        "branch": "main", "base_commit": "abc",
        "place": { "worktree": "/p", "git_dir": "/p/.git", "common_dir": "/p/.git" },
        "reviewed_commit": "def", "reviewed_base": "abc", "reviewed_branch": "main",
        "places_left_behind": 1, "landing_started": "def", "given": ["0"], "taken_over": ["1"],
        "told": ["0"], "uncommitted_excluded": ["x"], "secret_warnings": ["y"],
        "has_submodules": true, "has_git_lfs": true, "neutral_author": true
    });
    let mut of_0_3 = earlier.clone();
    of_0_3["offers"] = serde_json::json!(["2"]);
    of_0_3["review"] = serde_json::json!({ "copy": "yard-1", "base": "abc", "tip": "def" });
    let mut later = earlier.clone();
    later["landed"] = serde_json::json!({ "from": "0", "to": "abc" });
    // Nobody knows whether that landing was the first one, and the note says so from now on.
    let mut later_again = later.clone();
    later_again["landed"]["first"] = serde_json::json!(false);
    let mut first = later.clone();
    first["landed"]["first"] = serde_json::json!(true);
    let mut much_later = later.clone();
    much_later["later_field"] = serde_json::json!(1);
    for (note, again) in [
        (&earlier, &earlier),
        (&of_0_3, &of_0_3),
        (&later, &later_again),
        (&first, &first),
        (&much_later, &later_again),
    ] {
        fs::write(&p, note.to_string()).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        let meta = read_copy_metadata(&p).unwrap();
        assert_eq!(meta.landed.is_some(), note.get("landed").is_some());
        assert_eq!(meta.offers.is_empty(), note.get("offers").is_none());
        assert_eq!(meta.review.is_some(), note.get("review").is_some());
        write_copy_metadata(&p, &meta).unwrap();
        let bytes = fs::read(&p).unwrap();
        let mut written: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        // It is read again as the same, and stays the same.
        assert_eq!(read_copy_metadata(&p).unwrap(), meta);
        write_copy_metadata(&p, &meta).unwrap();
        assert_eq!(fs::read(&p).unwrap(), bytes);
        let value = written.as_object_mut().unwrap().remove("submodules");
        assert_eq!(value, Some(true.into()));
        assert_eq!(
            written["has_submodules"],
            "This yard was used by Sandyard 0.5 or newer, and an older version could lose work in it. \
             Go on with that version, or take a new yard with `sandyard run --yard NAME`."
        );
        written["has_submodules"] = true.into();
        assert_eq!(&written, again);
    }
    // The sentence is no value, so one must be beside it.
    let mut broken = earlier;
    broken["has_submodules"] = "text".into();
    fs::write(&p, broken.to_string()).unwrap();
    let refusal = read_copy_metadata(&p).unwrap_err();
    assert!(
        refusal.message.contains("missing field `submodules`"),
        "{refusal:?}"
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
        writeln!(std::io::stdout(), "SKIPPED {test} requires GitHub Actions").unwrap();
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

/// A start holds the yard before its service has it. Who is told to start it again then makes
/// another yard with a second agent.
#[test]
fn a_yard_that_somebody_holds_is_not_told_to_start() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let (d, paths, project) = fixture();
    let (stage, start) = acquire_yard(&paths, &project, Some(PresetKind::Claude), None).unwrap();
    let yard = finalize_staging_yard(&stage).unwrap();
    let said_by_all = |parts: &[&str], never: &str| {
        for words in [
            &["exec", "--", "true"][..],
            &["shell"],
            &["attach"],
            &["publish", "3000"],
            &["unpublish", "3000"],
        ] {
            let output = Command::new(env!("CARGO_BIN_EXE_sandyard"))
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", d.path())
                .env("XDG_CONFIG_HOME", d.path().join("config"))
                .env("XDG_DATA_HOME", d.path().join("share"))
                .env("XDG_STATE_HOME", d.path().join("state"))
                .env("XDG_RUNTIME_DIR", d.path().join("runtime"))
                .current_dir(&project.worktree_root)
                .args(words)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            let said = String::from_utf8(output.stderr).unwrap();
            assert_eq!(output.status.code(), Some(REFUSAL_EXIT_CODE), "{said}");
            assert!(
                said.starts_with("sandyard: refused: yard-stopped\n"),
                "{words:?}: {said}"
            );
            for part in parts {
                assert!(said.contains(part), "{words:?}: {said}");
            }
            assert!(!said.contains(never), "{words:?}: {said}");
        }
    };
    let held = || {
        let who = "The yard claude-1 is in use: it is just starting or stopping, or another \
                   command works on it.";
        let next = "Run the same command again in a moment. A start that has much to copy takes \
                    longer.";
        said_by_all(&[who, next], "sandyard run");
    };
    let free = || said_by_all(&["claude-1", " run", "sandyard run"], "in use");

    // The start itself.
    held();
    drop(start);
    free();
    // `diff`, `delete` and `prune` take the yard in this way for their own work.
    let (_, work) = lock_existing_yard(&paths, &project, None, None).unwrap();
    held();
    drop(work);
    free();
    // A launcher that is killed has nothing any more, and the yard needs a new start.
    let mut launcher = Command::new("/usr/bin/flock")
        .args(["--exclusive", "--no-fork"])
        .arg(yard.yard_dir.join(".lock"))
        .args(["/bin/sh", "-c", "echo held; exec sleep 60"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = [0; 5];
    let mut pipe = launcher.stdout.take().unwrap();
    pipe.read_exact(&mut said).unwrap();
    held();
    launcher.kill().unwrap();
    launcher.wait().unwrap();
    free();
    // All these questions have left the yard free for a start.
    lock_existing_yard(&paths, &project, None, None).unwrap();
}

/// During its first start a yard has no name yet. Who is told that there is no yard starts another
/// one, so every command says that this one is not ready, and one that was cut off is not called so.
#[test]
fn a_yard_whose_first_start_goes_on_is_not_called_missing() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let (d, paths, project) = fixture();
    let sandyard = |words: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_sandyard"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", d.path())
            .env("XDG_CONFIG_HOME", d.path().join("config"))
            .env("XDG_DATA_HOME", d.path().join("share"))
            .env("XDG_STATE_HOME", d.path().join("state"))
            .env("XDG_RUNTIME_DIR", d.path().join("runtime"))
            .current_dir(&project.worktree_root)
            .args(words)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let said = String::from_utf8(output.stderr).unwrap();
        (String::from_utf8(output.stdout).unwrap(), said)
    };
    let commands = [
        &["exec", "--", "true"][..],
        &["shell"],
        &["attach"],
        &["publish", "3000"],
        &["unpublish", "3000"],
        &["sync"],
        &["log"],
        &["log", "--follow"],
        &["diff"],
        &["result"],
        &["land"],
        &["allow", "shop.example"],
        &["checkpoint"],
        &["exec", "--yard", "claude-1", "--", "true"],
        &["diff", "--yard", "claude-1"],
        &["run", "--yard", "claude-1", "claude"],
        &["delete", "--yard", "claude-1"],
        &["delete", "--yard", "claude-1", "--dry-run"],
        &["delete"],
    ];
    // The first start of this version brings the stores into their new form. It ends without a yard.
    let refused = |agent| sandyard(&["run", "--read-only", "/no/such/folder", agent]).1;
    refused("claude");
    assert_eq!(fs::read_dir(&paths.yards_dir).unwrap().count(), 0);
    let (stage, start) = acquire_yard(&paths, &project, Some(PresetKind::Claude), None).unwrap();
    let not_ready = "The yard claude-1 is not ready yet: its first start began ";
    let next = "Run the same command again once the yard has its name, which it gets when its \
                command starts. `sandyard stop --yard claude-1` ends this start.";
    for words in commands {
        let (_, said) = sandyard(words);
        assert!(
            said.contains("sandyard: refused: yard-busy\n"),
            "{words:?}: {said}"
        );
        assert!(said.contains(not_ready), "{words:?}: {said}");
        assert!(said.contains(" and still goes on."), "{words:?}: {said}");
        assert!(said.contains(next), "{words:?}: {said}");
    }
    // The launcher works alone still, and only its own terminal can end it.
    for words in [&["stop"][..], &["stop", "--yard", "claude-1"]] {
        let (_, said) = sandyard(words);
        assert!(said.contains(not_ready), "{words:?}: {said}");
        assert!(
            said.contains("press Ctrl-C where that start goes on"),
            "{words:?}: {said}"
        );
    }
    let (list, _) = sandyard(&["prune"]);
    assert!(list.contains("its first start began "), "{list}");
    let (list, _) = sandyard(&["ls"]);
    assert!(
        list.contains("starting") && list.contains("its first start began "),
        "{list}"
    );
    // Another name is missing, and another project has no yard.
    let (_, said) = sandyard(&["diff", "--yard", "gone"]);
    assert!(said.contains("There is no yard gone"), "{said}");
    // Two of them.
    let (_, second) = acquire_yard(&paths, &project, Some(PresetKind::Codex), None).unwrap();
    let (_, said) = sandyard(&["diff"]);
    for yard in ["claude-1", "codex-1"] {
        assert!(
            said.contains(&format!("The yard {yard} is not ready yet")),
            "{said}"
        );
    }
    let (_, said) = sandyard(&["stop"]);
    let choose = "Choose one with `--yard`, for example `sandyard stop --yard claude-1`.";
    assert!(said.contains(choose), "{said}");
    assert!(!said.contains("in a moment"), "{said}");
    drop(second);
    // The same command twice makes another yard, and says why and how to end it.
    let said = refused("claude");
    let new = "claude-1 is just being made, so this is a new yard with a home and sign-ins of its \
               own.\nIf you did not want another one, `sandyard stop --yard claude-2` ends it.\n";
    assert!(said.contains(new), "{said}");
    let said = refused("codex");
    assert!(!said.contains("so this is a new yard"), "{said}");

    // A command that deletes a yard holds its folder too, and that is no start.
    let folder = fs::File::open(stage.staging_dir.as_ref().unwrap()).unwrap();
    folder.lock().unwrap();
    let (list, _) = sandyard(&["ls"]);
    assert!(!list.contains("claude-1"), "{list}");
    let (_, said) = sandyard(&["diff"]);
    assert!(said.contains("There is no yard for"), "{said}");
    drop(folder);

    // The start was cut off.
    drop(start);
    let (list, _) = sandyard(&["ls"]);
    assert!(
        list.contains("interrupted") && !list.contains("starting"),
        "{list}"
    );
    let (_, said) = sandyard(&["diff"]);
    assert!(said.contains("There is no yard for"), "{said}");
}

/// A command that finds no yard, or several, says so. Only a folder that is really unsafe is called
/// `unsafe-folder`.
#[test]
fn a_command_that_cannot_know_its_yard_calls_no_folder_unsafe() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let (d, paths, project) = fixture();
    let sandyard = |words: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_sandyard"));
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", d.path())
            .env("XDG_CONFIG_HOME", d.path().join("config"))
            .env("XDG_DATA_HOME", d.path().join("share"))
            .env("XDG_STATE_HOME", d.path().join("state"))
            .env("XDG_RUNTIME_DIR", d.path().join("runtime"))
            .current_dir(&project.worktree_root)
            .args(words)
            .stdin(Stdio::null());
        let output = command.output().unwrap();
        let said = String::from_utf8(output.stderr).unwrap();
        (output.status.code(), said)
    };
    let refused = |words: &[&str], code: &str, reason: &str, hint: &str| {
        let (exit, said) = sandyard(words);
        assert_eq!(exit, Some(REFUSAL_EXIT_CODE), "{words:?}: {said}");
        let start = format!("sandyard: refused: {code}\n");
        // `diff` can say a warning first.
        assert!(said.contains(&start), "{words:?}: {said}");
        for part in [reason, hint] {
            assert!(said.contains(part), "{words:?}: {said}");
        }
    };
    let add = |preset| {
        let (stage, _lock) = acquire_yard(&paths, &project, Some(preset), None).unwrap();
        finalize_staging_yard(&stage).unwrap()
    };
    let running = [
        &["exec", "--", "true"][..],
        &["shell"],
        &["attach"],
        &["sync"],
        &["stop"],
    ];
    let ports = [&["publish", "3000"][..], &["unpublish", "3000"]];
    let others = [
        &["log"][..],
        &["log", "--json"],
        &["log", "--follow"],
        &["diff"],
        &["land"],
        &["allow", "shop.example"],
        &["admit", "file"],
        &["checkpoint"],
        &["undo"],
        &["delete"],
    ];

    // No yard: without the folder of the yards, and with it.
    let makes = "A first `sandyard run` in that folder makes a yard, for example `sandyard run claude` or `sandyard run -- COMMAND`.";
    for _ in 0..2 {
        for words in running.iter().chain(&others) {
            refused(words, "invalid-command", "There is no yard for", makes);
        }
        for words in ports {
            refused(words, "yard-stopped", "There is no yard for", makes);
        }
        let named = ["deny", "--yard", "gone", "shop.example"];
        refused(
            &named,
            "invalid-command",
            "There is no yard gone",
            "`sandyard run claude --yard gone` or `sandyard run --yard gone -- COMMAND`",
        );
        ensure_private_dir(&paths.yards_dir).unwrap();
    }
    // An exclusion of the whole project needs no yard, so `allow` can take it back.
    let whole_project = || {
        for word in ["deny", "allow"] {
            let (code, said) = sandyard(&[word, "shop.example"]);
            assert_eq!(code, Some(0), "{word}: {said}");
        }
    };
    whole_project();

    // The control: one yard is found, and only its log is missing. When others can write to it, it
    // is unsafe as before.
    let one = add(PresetKind::Claude);
    refused(
        &["log"],
        "no-log",
        "There is no log of this yard yet.",
        "Its first run writes one.",
    );
    refused(
        &["log", "--run", "missing"],
        "no-log",
        "There is no log of run missing.",
        "Check the name in the start message. A stopped yard keeps its runs in the folder of the logs; `sandyard ls` shows a run name only while that yard runs. Without `--run`, `sandyard log` shows the last run of the yard.",
    );
    refused(
        &["stop"],
        "not-running",
        "The yard claude-1 is not running. There is nothing to stop.",
        "If a first start is still going, `sandyard ls` shows its yard, and `sandyard stop --yard NAME` ends it.",
    );
    let rights = |mode| fs::set_permissions(&one.yard_dir, fs::Permissions::from_mode(mode));
    rights(0o777).unwrap();
    refused(&["log"], "unsafe-folder", "", "");
    rights(0o700).unwrap();

    add(PresetKind::Codex);
    let several = "This project has several yards: claude-1 (claude), codex-1 (codex).\n";
    for words in running.iter().chain(&ports).chain(&others) {
        let hint = "Choose one with `--yard` and a name from that list.";
        refused(words, "invalid-command", several, hint);
    }
    refused(&["log", "--yard", "codex-1"], "no-log", "", "");
    whole_project();

    // A link in the place of the yards, or of the folder above, is no missing folder, also when it
    // leads nowhere.
    let named = &["deny", "--yard", "codex-1", "shop.example"][..];
    let wide = [
        &["deny", "shop.example"][..],
        &["deny", "--global", "wide.example"],
    ];
    let aside = d.path().join("aside");
    for place in [&*paths.yards_dir, paths.yards_dir.parent().unwrap()] {
        fs::rename(place, &aside).unwrap();
        for target in [Path::new("nowhere"), &aside] {
            symlink(target, place).unwrap();
            for words in [named].iter().chain(&running).chain(&ports).chain(&others) {
                refused(words, "unsafe-folder", "share/sandyard", "");
            }
            for words in wide {
                // The exclusions lie beside the yards. Behind the upper link nothing can be stored.
                let stored = match place == paths.yards_dir {
                    true => format!("{}:443 is stored", words.last().unwrap()),
                    false => String::new(),
                };
                refused(words, "unsafe-folder", &stored, "share/sandyard");
            }
            fs::remove_file(place).unwrap();
        }
        fs::rename(&aside, place).unwrap();
    }
}

// Include the parent directories so that creating and removing even a
// temporary file is visible. Reads themselves can change access times.
fn unchanged<T>(root: &Path, inspect: impl FnOnce() -> T) -> T {
    let tree = || {
        let mut pending = vec![root.to_owned()];
        let mut entries = std::collections::BTreeMap::new();
        while let Some(path) = pending.pop() {
            let m = path.symlink_metadata().unwrap();
            if m.is_dir() {
                for entry in fs::read_dir(&path).unwrap() {
                    pending.push(entry.unwrap().path());
                }
            }
            let data = m.is_file().then(|| fs::read(&path).unwrap());
            let times = (m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec());
            entries.insert(path, (m.ino(), m.mode(), m.len(), times, data));
        }
        entries
    };
    let before = tree();
    let result = inspect();
    assert_eq!(before, tree());
    result
}

#[test]
fn preview_selects_the_same_worktree_copy_and_skips_busy_yards() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let (d, paths, main) = fixture();
    git(
        &main.worktree_root,
        &["commit", "--allow-empty", "-m", "base"],
    );
    let linked = d.path().join("linked");
    git(
        &main.worktree_root,
        &["worktree", "add", "-b", "linked", linked.to_str().unwrap()],
    );
    let other = identify_project(&linked).unwrap();
    let preset = Some(PresetKind::Claude);
    let make = |project, agent, name| {
        let id = YardId::new(name).unwrap();
        let (yard, _lock) = acquire_yard(&paths, project, agent, Some(&id)).unwrap();
        fs::create_dir(&yard.copy_dir).unwrap();
        finalize_staging_yard(&yard).unwrap();
        find_existing_yard(&paths, project, agent, Some(&id)).unwrap()
    };
    let raw = make(&other, None, "a");
    let first = make(&main, preset, "b");
    let second = make(&other, preset, "c");
    let preview = |explicit| {
        unchanged(d.path(), || {
            preview_yard(&paths, &other, preset, explicit, false)
        })
    };
    let wrong = preview(Some(&raw.yard_id)).unwrap_err();
    assert_eq!(wrong.kind, RefusalKind::UnsafeFolder);
    assert!(
        wrong
            .message
            .contains("belongs to another project or another agent")
    );
    let chosen = preview(None).unwrap();
    assert_eq!(chosen.layout, second);
    assert!(!chosen.recovery_pending);
    fs::File::open(&paths.yards_dir)
        .unwrap()
        .try_lock()
        .unwrap();
    assert_eq!(
        preview(Some(&second.yard_id)).unwrap_err().kind,
        RefusalKind::YardBusy
    );
    let fallback = preview(None).unwrap();
    assert_eq!(fallback.layout.yard_id, first.yard_id);
    assert_ne!(fallback.layout.copy_dir, first.copy_dir);
    let next = preview(None).unwrap();
    assert!(next.layout.is_first_start);
    assert_eq!(next.layout.yard_id.as_str(), "claude-1");
    drop(fallback);
    assert_eq!(
        acquire_yard(&paths, &other, preset, None)
            .unwrap()
            .0
            .yard_id,
        first.yard_id
    );
    drop(chosen);
    assert_eq!(
        acquire_yard(&paths, &other, preset, None).unwrap().0,
        second
    );
}

#[test]
fn preview_reserves_nothing_and_leaves_staging_to_the_start() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let (d, paths, project) = fixture();
    let preview = |explicit, fresh| {
        unchanged(d.path(), || {
            preview_yard(&paths, &project, None, explicit, fresh)
        })
    };
    let named = YardId::new("chosen").unwrap();
    let conflict = preview(Some(&named), true).unwrap_err();
    assert_eq!(conflict.kind, RefusalKind::UnsafeFolder);
    assert_eq!(conflict.message, "`--rm` always takes a new yard.");
    assert_eq!(preview(Some(&named), false).unwrap().layout.yard_id, named);
    let empty = preview(None, true).unwrap();
    assert_eq!(empty.layout.yard_id.as_str(), "yard-1");
    assert!(!empty.recovery_pending);
    let (one, lock) = acquire_yard(&paths, &project, None, None).unwrap();
    assert_eq!(empty.layout, one);
    let one = finalize_staging_yard(&one).unwrap();
    let (two, stage_lock) = acquire_yard(&paths, &project, None, None).unwrap();
    let stage = two.staging_dir.as_ref().unwrap();
    fs::write(stage.join("entered"), "").unwrap();
    drop((lock, stage_lock));
    let busy = preview(Some(&two.yard_id), false).unwrap_err();
    assert_eq!(busy.kind, RefusalKind::YardBusy);
    assert!(
        busy.hint
            .unwrap()
            .contains(&format!("{:?}", paths.yards_dir))
    );
    let existing = preview(None, false).unwrap();
    assert_eq!(existing.layout.yard_id, one.yard_id);
    assert!(existing.recovery_pending);
    drop(existing);
    let fresh = preview(None, true).unwrap();
    assert!(fresh.recovery_pending);
    assert!(fresh.layout.is_first_start);
    assert_eq!(fresh.layout.yard_id.as_str(), "yard-3");
    cleanup_abandoned_temp_dirs(&paths).unwrap();
    assert!(two.yard_dir.is_dir());
    assert!(!stage.exists());
}

#[test]
fn preview_checks_the_yards_parent_even_before_the_first_start() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let (d, paths, project) = fixture();
    let parent = paths.yards_dir.parent().unwrap();
    ensure_private_dir(parent).unwrap();
    let mode = |bits| fs::set_permissions(parent, fs::Permissions::from_mode(bits)).unwrap();
    let preview = || {
        unchanged(d.path(), || {
            preview_yard(&paths, &project, None, None, false)
        })
    };
    mode(0o500);
    assert!(preview().unwrap().layout.is_first_start);
    mode(0o777);
    let missing = preview().unwrap_err();
    assert_eq!(missing.kind, RefusalKind::UnsafeFolder);
    assert_eq!(
        missing.message,
        format!("others can write to the folder {parent:?}")
    );
    // A start creates the catalog before checking the parent. Both cases
    // must give the same refusal without preview ever creating the catalog.
    let start = acquire_yard(&paths, &project, None, None).unwrap_err();
    assert!(paths.yards_dir.is_dir());
    let existing = preview().unwrap_err();
    for error in [start, existing] {
        assert_eq!(error.kind, missing.kind);
        assert_eq!(error.message, missing.message);
    }
    mode(0o700);
    assert!(preview().unwrap().layout.is_first_start);
}

#[test]
fn preview_neither_repairs_a_copy_nor_creates_a_missing_lock() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let (d, paths, project) = fixture();
    let (yard, lock) = acquire_yard(&paths, &project, None, None).unwrap();
    let yard = finalize_staging_yard(&yard).unwrap();
    drop(lock);
    fs::create_dir(&yard.copy_dir).unwrap();
    let ino = yard.copy_dir.metadata().unwrap().ino();
    let waiting = yard
        .yard_dir
        .join(format!("copy-{}.new-{ino}.fresh", project.worktree_id));
    fs::write(&waiting, "new").unwrap();
    fs::write(&yard.copy_meta_file, "old").unwrap();
    let admit = yard.yard_dir.join(".admit-tmp");
    fs::write(&admit, "pending").unwrap();
    let scratch = yard.yard_dir.join("sync");
    ensure_private_dir(&scratch).unwrap();
    fs::write(scratch.join("marker"), "pending").unwrap();
    let preview = || {
        unchanged(d.path(), || {
            preview_yard(&paths, &project, None, None, false)
        })
    };
    let layout = preview().unwrap().layout;
    assert_eq!(layout.yard_id, yard.yard_id);
    assert_eq!(
        acquire_yard(&paths, &project, None, None).unwrap().0,
        layout
    );
    assert_eq!(fs::read(&yard.copy_meta_file).unwrap(), b"new");
    assert!(!waiting.exists() && !admit.exists() && !scratch.exists());
    fs::remove_file(yard.yard_dir.join(".lock")).unwrap();
    let e = preview().unwrap_err();
    assert_eq!(e.kind, RefusalKind::UnsafeFolder);
    assert_eq!(e.message, "missing yard lock");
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

#[test]
fn grant_id_and_granted_project_resist_path_and_inode_reuse_and_track_folder_state() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    fs::create_dir_all("target").unwrap();
    let d = tempfile::tempdir_in(fs::canonicalize("target").unwrap()).unwrap();
    let base = d.path();

    // 1. Main repository with control characters in its directory name to prove `ls` escaping.
    let repo_dir = base.join("proj-\x1b[31m\nalpha");
    fs::create_dir(&repo_dir).unwrap();
    git(&repo_dir, &["init", "--template=", "."]);
    git(&repo_dir, &["commit", "--allow-empty", "-m", "init"]);

    let main_id = identify_project(&repo_dir).unwrap();
    assert_eq!(main_id.grant_id.len(), 64);
    let grant = GrantedProject::from_identity(&main_id).unwrap();
    grant.validate().unwrap();
    assert_eq!(grant.folder, repo_dir);
    assert!(grant.is_project(&main_id));
    assert!(grant.matches_grant_id(&main_id.grant_id));
    assert_eq!(grant.status(), GrantedProjectStatus::Present);

    let shown_present = grant.display_for_ls();
    assert!(!shown_present.contains('\x1b'), "{shown_present}");
    assert!(!shown_present.contains('\n'), "{shown_present}");
    assert!(
        shown_present.contains("\\x1b[31m\\nalpha"),
        "{shown_present}"
    );
    assert!(!shown_present.contains("(gone)"), "{shown_present}");
    assert!(
        !shown_present.contains("(another project)"),
        "{shown_present}"
    );

    // 2. Linked worktrees share `project_id`, `grant_id`, and `GrantedProject`.
    let wt_dir = base.join("linked-wt");
    git(
        &repo_dir,
        &["worktree", "add", "-b", "wt", wt_dir.to_str().unwrap()],
    );
    let wt_id = identify_project(&wt_dir).unwrap();
    assert_eq!(wt_id.project_id, main_id.project_id);
    assert_eq!(wt_id.grant_id, main_id.grant_id);
    assert!(grant.is_project(&wt_id));
    // The same grant and folder; the worktree's own path is only beside them, for revoking.
    let from_wt = GrantedProject::from_identity(&wt_id).unwrap();
    assert_eq!((&from_wt.id, &from_wt.folder), (&grant.id, &grant.folder));
    assert_eq!(from_wt.worktrees, std::slice::from_ref(&wt_dir));
    git(
        &repo_dir,
        &["worktree", "remove", "--force", wt_dir.to_str().unwrap()],
    );

    // 3. Separate `git clone` and recursive directory copy (`cp -R`) do NOT match.
    let clone_dir = base.join("cloned");
    git(
        base,
        &[
            "clone",
            "-q",
            repo_dir.to_str().unwrap(),
            clone_dir.to_str().unwrap(),
        ],
    );
    let clone_id = identify_project(&clone_dir).unwrap();
    assert_ne!(clone_id.grant_id, main_id.grant_id);
    assert!(!grant.is_project(&clone_id));

    let copy_dir = base.join("copied");
    assert!(
        Command::new("/usr/bin/cp")
            .args(["-R", "--"])
            .arg(&repo_dir)
            .arg(&copy_dir)
            .status()
            .unwrap()
            .success()
    );
    let copy_id = identify_project(&copy_dir).unwrap();
    assert_ne!(copy_id.grant_id, main_id.grant_id);
    assert!(!grant.is_project(&copy_id));

    // 4. `names_path` cleans `.` and `..` without following symlinks.
    let link_to_repo = base.join("symlink-alias");
    symlink(&repo_dir, &link_to_repo).unwrap();
    assert!(
        !grant.names_path(&link_to_repo),
        "names_path must not follow symlinks"
    );
    assert!(grant.names_path(&base.join("other/../proj-\x1b[31m\nalpha/.")));

    // 5. Moved project does NOT match at its new location, reports `(gone)` at its old path,
    //    and can still be named by its old path (including uncleaned `..` segments).
    let moved_dir = base.join("moved-alpha");
    fs::rename(&repo_dir, &moved_dir).unwrap();
    let moved_id = identify_project(&moved_dir).unwrap();
    assert_ne!(moved_id.project_id, main_id.project_id);
    assert_ne!(moved_id.grant_id, main_id.grant_id);
    assert!(!grant.is_project(&moved_id));
    assert!(!grant.names_path(&moved_dir));
    assert!(grant.names_path(&repo_dir));
    assert!(grant.names_path(&base.join("nonexistent/../proj-\x1b[31m\nalpha")));
    assert_eq!(grant.status(), GrantedProjectStatus::Gone);
    let shown_gone = grant.display_for_ls();
    assert!(shown_gone.ends_with(" (gone)"), "{shown_gone}");
    assert!(!shown_gone.contains('\x1b'), "{shown_gone}");

    // 6. A brand-new repository at the EXACT SAME path does NOT match, reports `(another project)`,
    //    and still does NOT match even when the filesystem reuses the exact same `.git` inode
    //    number (tested deterministically via `identify_project_with_git_stat`).
    fs::create_dir(&repo_dir).unwrap();
    // Empty folder without `.git` (even inside an outer workspace checkout) is still `Gone`.
    assert_eq!(grant.status(), GrantedProjectStatus::Gone);

    // Pause briefly only to guarantee real wall-clock `STATX_BTIME` also differs on fast tmpfs/ext4,
    // then verify deterministic same-inode override independently below.
    thread::sleep(Duration::from_millis(5));
    git(&repo_dir, &["init", "--template=", "."]);
    let replaced_real = identify_project(&repo_dir).unwrap();
    assert!(!grant.is_project(&replaced_real));
    assert!(grant.names_path(&repo_dir));
    assert_eq!(grant.status(), GrantedProjectStatus::AnotherProject);
    assert!(
        grant.display_for_ls().ends_with(" (another project)"),
        "{}",
        grant.display_for_ls()
    );

    // Deterministic same-inode, different-btime proof (no reliance on filesystem luck):
    let same_ino_first =
        identify_project_with_git_stat(&repo_dir, 77_777, Some((1_700_000_000, 111))).unwrap();
    let same_ino_second =
        identify_project_with_git_stat(&repo_dir, 77_777, Some((1_700_000_000, 112))).unwrap();
    assert_eq!(
        same_ino_first.project_id, same_ino_second.project_id,
        "`project_id` must stay unchanged for 0.1/0.2 yard compatibility"
    );
    assert_ne!(
        same_ino_first.grant_id, same_ino_second.grant_id,
        "`grant_id` must distinguish a new `.git` with the same path and inode"
    );
    let other_ino =
        identify_project_with_git_stat(&repo_dir, 77_778, Some((1_700_000_000, 111))).unwrap();
    assert_ne!(
        same_ino_first.grant_id, other_ino.grant_id,
        "`grant_id` must distinguish a new `.git` made at the same moment"
    );
    let grant_same_ino = GrantedProject::from_identity(&same_ino_first).unwrap();
    assert!(grant_same_ino.is_project(&same_ino_first));
    assert!(!grant_same_ino.is_project(&same_ino_second));

    // Fallback when a filesystem supplies no `STATX_BTIME`: uses plain `project_id`.
    let no_btime = identify_project_with_git_stat(&repo_dir, 77_777, None).unwrap();
    assert_eq!(no_btime.grant_id, no_btime.project_id);

    // 7. Old serialized `ProjectIdentity` without `grant_id` deserializes to empty `""`, and an
    //    empty `grant_id` never matches anything.
    let legacy_json = r#"{
        "project_id":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "project_name":"legacy",
        "git_common_dir":"/repo/.git",
        "worktree_root":"/repo",
        "worktree_id":"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
        "invoked_in_subdir":null
    }"#;
    let legacy_id: ProjectIdentity = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(legacy_id.grant_id, "");
    assert!(GrantedProject::from_identity(&legacy_id).is_err());
    assert!(!grant.is_project(&legacy_id));
    let forged_empty = GrantedProject {
        id: String::new(),
        folder: Path::new("/repo").into(),
        worktrees: Vec::new(),
    };
    assert!(forged_empty.validate().is_err());
    assert!(!forged_empty.is_project(&legacy_id));
    assert!(!forged_empty.matches_grant_id(""));
}

/// No link and no folder above a bind mount tells where it comes from. Needs Bubblewrap.
#[test]
fn a_second_mount_of_a_copy_is_no_project() {
    if needs::skip(&[needs::Need::Bubblewrap]) {
        return;
    }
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

/// Neither the path nor a link shows that the project is the home, only its place on the disk.
#[test]
fn a_second_mount_of_the_home_is_no_project() {
    if needs::skip(&[needs::Need::Bubblewrap]) {
        return;
    }
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let (d, _paths, main) = fixture();
    git(d.path(), &["init", "-q", "--template=", "-b", "main"]);
    let settings = ["-c", "user.name=O", "-c", "user.email=o@example.invalid"];
    let words = ["commit", "-q", "--allow-empty", "-m", "settings"];
    git(d.path(), &[&settings[..], &words].concat());
    let program = Path::new(env!("CARGO_BIN_EXE_sandyard"));
    let run = |mounted: &Path, home: &Path| {
        let mut wall = Command::new("/usr/bin/bwrap");
        // Every computer has the last file. On Arm64 Sandyard reads it before it looks at the project.
        let system = "--ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib \
             --symlink usr/lib64 /lib64 --proc /proc --dev /dev --tmpfs /tmp --clearenv \
             --ro-bind /etc/os-release /etc/os-release";
        wall.args(system.split_whitespace());
        wall.args(["--setenv", "HOME"]).arg(home);
        for (name, folder) in [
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
        let words = ["run", "--project", "/var/second", "--dry-run", "--", "true"];
        let output = wall.args(words).output().unwrap();
        String::from_utf8(output.stderr).unwrap()
    };
    let refused = "A yard cannot have your home for its project";
    let said = run(d.path(), d.path());
    assert!(said.contains(refused), "{said}");
    // It also holds the folders of Sandyard, whatever the home is.
    let said = run(d.path(), Path::new("/tmp"));
    assert!(said.contains(refused), "{said}");
    // The control: a second mount of a project in it.
    let said = run(&main.worktree_root, d.path());
    assert!(!said.contains(refused), "{said}");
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
    for program in ["/usr/sbin/mkntfs", "/usr/bin/lowntfs-3g"] {
        assert!(
            Path::new(program).is_file(),
            "{program} is missing. Install the package ntfs-3g."
        );
    }
    let d = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    // The same names also exist in the control, on a disk that tells the letters apart.
    let script = r#"
set -eu
truncate -s 64M volume
/usr/sbin/mkntfs -Q -F -q volume 2>words || { cat words >&2; exit 1; }
mkdir mount plain
sudo /usr/bin/lowntfs-3g -o "ignore_case,uid=$(id -u),gid=$(id -g),umask=077" volume mount
trap 'sudo umount mount' EXIT
export HOME="$PWD/home" XDG_STATE_HOME="$PWD/state" XDG_CONFIG_HOME="$PWD/config"
export XDG_RUNTIME_DIR="$PWD/runtime" GIT_CONFIG_NOSYSTEM=1
umask 077
for base in mount plain; do
    mkdir -p "$base/share/sandyard/yards/yard-1" "$base/SHARE/SANDYARD/YARDS/yard-1"
    git -c gc.auto=0 -c maintenance.auto=false init -q "$base/SHARE/SANDYARD/YARDS/yard-1/copy"
    echo "== $base"
    XDG_DATA_HOME="$PWD/$base/share" "$1" land --project "$base/SHARE/SANDYARD/YARDS/yard-1/copy" 2>&1 || true
    XDG_DATA_HOME="$PWD/$base/share" XDG_STATE_HOME="$PWD/$base/SHARE/SANDYARD/YARDS/yard-1" \
        "$1" land --project "$base/SHARE/SANDYARD/YARDS/yard-1/copy" 2>&1 || true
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
    // The same for the logs. The control gets as far as the look for a yard, both times.
    let logs = "Neither your home nor the settings, data, logs and sockets of Sandyard may lie \
                where a yard can write.\nThe way to the logs, ";
    assert!(folded.contains(logs), "{said}");
    assert!(!plain.contains(logs), "{said}");
    let no_yard = plain.matches("There is no yard for the project").count();
    assert_eq!(no_yard, 2, "{said}");
}

/// A new repository at the same path whose `.git` gets the old inode number is another project:
/// it gets none of the old yard's rules or home. A yard of 0.2 to 0.4 knows only the path and the
/// inode number; its first start after the update writes which repository it belongs to.
#[test]
fn a_new_repository_with_the_old_inode_gets_no_old_yard() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let (_d, paths, real) = fixture();
    let root = real.worktree_root.clone();
    let old = identify_project_with_git_stat(&root, 77_777, Some((1_700_000_000, 1))).unwrap();
    let new = identify_project_with_git_stat(&root, 77_777, Some((1_700_000_000, 2))).unwrap();
    assert_eq!(old.project_id, new.project_id);
    assert_ne!(old.grant_id, new.grant_id);
    let start = |project: &ProjectIdentity| {
        let (layout, lock) = acquire_yard(&paths, project, None, None).unwrap();
        if layout.is_first_start {
            finalize_staging_yard(&layout).unwrap();
        }
        drop(lock);
        layout.yard_id
    };
    let identity = |yard: &YardId| -> serde_json::Value {
        serde_json::from_slice(&fs::read(paths.yard_dir(yard).join("identity")).unwrap()).unwrap()
    };

    // The repository itself gets its yard again.
    let a = start(&old);
    assert_eq!(start(&old), a);
    assert_eq!(identity(&a)["grant_id"], old.grant_id.as_str());

    // The new repository gets a yard of its own, and the old one is not for it.
    let b = start(&new);
    assert_ne!(b, a);
    assert_eq!(
        find_existing_yard(&paths, &new, None, None)
            .unwrap()
            .yard_id,
        b
    );
    let err = find_existing_yard(&paths, &new, None, Some(&a)).unwrap_err();
    assert!(err.message.contains("belongs to another project"), "{err}");

    // A yard of 0.4 has no `grant_id`. It goes on working, and its first start adds it.
    let mut legacy = identity(&a);
    legacy.as_object_mut().unwrap().remove("grant_id");
    fs::write(
        paths.yard_dir(&a).join("identity"),
        serde_json::to_vec(&legacy).unwrap(),
    )
    .unwrap();
    assert_eq!(
        find_existing_yard(&paths, &old, None, Some(&a))
            .unwrap()
            .yard_id,
        a
    );
    assert_eq!(start(&old), a);
    assert_eq!(identity(&a)["grant_id"], old.grant_id.as_str());
    assert_eq!(start(&new), b);
    assert!(find_existing_yard(&paths, &new, None, Some(&a)).is_err());
}

/// The worktree paths of a grant: each once, at most `MAX_GRANT_WORKTREES`, and when the list is
/// full only a path that still holds the repository makes room. A grant of 0.4 without them is
/// read, and one without them is written exactly as 0.4 wrote it. They never decide who may use a
/// grant.
#[test]
fn the_worktree_paths_of_a_grant_stay_few_and_keep_the_form_of_0_4() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let (d, _paths, main) = fixture();
    let root = main.worktree_root.clone();
    git(&root, &["commit", "--allow-empty", "-m", "initial"]);
    let worktree = |name: &str| {
        let dir = d.path().join(name);
        git(
            &root,
            &["worktree", "add", "-q", "-b", name, dir.to_str().unwrap()],
        );
        identify_project(&dir).unwrap()
    };
    let live = worktree("live");
    let new = worktree("new");

    // The form of 0.4, both ways.
    let plain = GrantedProject::from_identity(&main).unwrap();
    assert!(plain.worktrees.is_empty());
    let old = format!(
        r#"{{"id":"{}","folder":{}}}"#,
        plain.id,
        serde_json::to_string(&plain.folder).unwrap()
    );
    assert_eq!(serde_json::to_string(&plain).unwrap(), old);
    assert_eq!(serde_json::from_str::<GrantedProject>(&old).unwrap(), plain);

    // From a linked worktree: the main checkout stays the folder, the worktree is beside it.
    let mut grant = GrantedProject::from_identity(&live).unwrap();
    assert_eq!(grant.folder, root);
    assert_eq!(grant.worktrees, std::slice::from_ref(&live.worktree_root));
    grant.validate().unwrap();
    // Each path once, also the main checkout.
    assert!(!grant.add_worktrees_of(&GrantedProject::from_identity(&live).unwrap()));
    assert!(!grant.add_worktrees_of(&plain));
    // A grant of another repository adds nothing.
    let mut stranger = GrantedProject::from_identity(&new).unwrap();
    stranger.id = "f".repeat(64);
    assert!(!grant.add_worktrees_of(&stranger));
    // A path never decides who may use it.
    let mut elsewhere = main.clone();
    elsewhere.grant_id = "e".repeat(64);
    elsewhere.worktree_root = live.worktree_root.clone();
    assert!(grant.names_path(&live.worktree_root) && !grant.is_project(&elsewhere));

    // Full, with paths that are gone: the new path is left out.
    let gone: Vec<_> = (0..MAX_GRANT_WORKTREES)
        .map(|i| d.path().join(format!("gone-{i}")))
        .collect();
    let mut full = GrantedProject {
        worktrees: gone.clone(),
        ..plain.clone()
    };
    full.validate().unwrap();
    let from_new = GrantedProject::from_identity(&new).unwrap();
    assert!(!full.add_worktrees_of(&from_new));
    assert_eq!(full.worktrees, gone);
    // Full, with one path that still holds the repository: that one makes room.
    full.worktrees[3] = live.worktree_root.clone();
    assert!(full.add_worktrees_of(&from_new));
    assert_eq!(full.worktrees.len(), MAX_GRANT_WORKTREES);
    assert!(!full.worktrees.contains(&live.worktree_root));
    assert_eq!(full.worktrees.last(), Some(&new.worktree_root));
    assert!(full.names_path(&gone[0]) && full.names_path(&new.worktree_root));

    // What a stored grant may not be.
    for (what, worktrees) in [
        ("too many", {
            let mut w = gone.clone();
            w.push(d.path().join("one-more"));
            w
        }),
        ("twice", vec![gone[0].clone(), gone[0].clone()]),
        ("the folder", vec![root.clone()]),
        ("relative", vec!["relative".into()]),
        ("not cleaned", vec![d.path().join("a/../b")]),
    ] {
        let bad = GrantedProject {
            worktrees,
            ..plain.clone()
        };
        let err = bad.validate().unwrap_err();
        assert!(err.message.contains("worktrees"), "{what}: {err}");
    }
}

/// A later version can write into the identity of a yard that it needs at least this version. Then only
/// `ls`, `log`, `stop` and `delete --force` go on here, and every other command refuses before it changes
/// anything, also before it finishes what is cut off.
#[test]
fn a_yard_that_needs_a_later_version_is_only_seen_stopped_or_deleted_by_force() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let (d, _, project) = fixture();
    let root = &project.worktree_root;
    git(root, &["commit", "--allow-empty", "-m", "initial"]);
    let paths = SandyardPaths {
        yards_dir: d.path().join("share/sandyard/yards"),
        ..SandyardPaths::with_base(d.path())
    };
    ensure_private_dir(&d.path().join("runtime")).unwrap();
    // Otherwise the first command asks for programs of 0.2 on this computer.
    let upgrade = d.path().join("share/sandyard/upgrade");
    ensure_private_dir(&upgrade).unwrap();
    for (name, text) in [("lock", ""), ("state", "0.3\n")] {
        fs::write(upgrade.join(name), text).unwrap();
        fs::set_permissions(upgrade.join(name), fs::Permissions::from_mode(0o600)).unwrap();
    }
    let (yard, lock) = acquire_yard(&paths, &project, None, None).unwrap();
    let yard = finalize_staging_yard(&yard).unwrap();
    drop(lock);
    let copy = sandyard::copy::create_initial_copy(&project, &yard.copy_dir, &yard.copy_meta_file);
    copy.unwrap();
    let run = |words: &str| {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_sandyard"));
        command
            .env_clear()
            .current_dir(root)
            .env("PATH", "/usr/bin:/bin");
        command.env("HOME", d.path());
        for (name, folder) in [
            ("CONFIG_HOME", "config"),
            ("DATA_HOME", "share"),
            ("STATE_HOME", "state"),
            ("RUNTIME_DIR", "runtime"),
        ] {
            command.env(format!("XDG_{name}"), d.path().join(folder));
        }
        let done = command.args(words.split(' ')).output().unwrap();
        let text = String::from_utf8([done.stdout, done.stderr].concat()).unwrap();
        (done.status.code(), text)
    };
    let identity = yard.yard_dir.join("identity");
    let needs = |number: Option<u32>| {
        let text = fs::read(&identity).unwrap();
        let mut value: serde_json::Value = serde_json::from_slice(&text).unwrap();
        value.as_object_mut().unwrap().remove("needs");
        if let Some(number) = number {
            value["needs"] = number.into();
        }
        fs::write(&identity, value.to_string()).unwrap();
    };
    // Whoever takes the lock finishes this. The number is that of the copy.
    let number = yard.copy_dir.metadata().unwrap().ino();
    let name = yard.copy_dir.file_name().unwrap().to_str().unwrap();
    let waiting = yard.yard_dir.join(format!("{name}.swap-{number}.merged"));
    let wait = || {
        fs::copy(&yard.copy_meta_file, &waiting).unwrap();
        fs::set_permissions(&waiting, fs::Permissions::from_mode(0o600)).unwrap();
    };

    let refusing = [
        "run -- /usr/bin/true",
        "run --yard yard-1 -- /usr/bin/true",
        "checkpoint",
        "undo",
        "diff",
        "land",
        "admit file",
        "sync",
        "result",
        "exec -- /usr/bin/true",
        "attach",
        "allow --yard yard-1 example.com",
        "deny --yard yard-1 example.com",
        "delete",
        "delete --dry-run",
    ];
    run("ls");
    for (number, version) in [(10, "0.10"), (1002, "1.2")] {
        needs(Some(number));
        wait();
        for words in refusing {
            let (code, text) = unchanged(&paths.yards_dir, || run(words));
            assert_eq!(code, Some(1), "{words}: {text}");
            let what = format!(
                "The yard yard-1 needs Sandyard {version} or newer, and this one is older."
            );
            assert!(text.contains(&what), "{words}: {text}");
        }
        let (code, text) = unchanged(&paths.yards_dir, || run("run --dry-run -- /usr/bin/true"));
        assert_eq!(code, Some(1), "{text}");
        assert!(
            text.contains("newer-version-needed\nThe yard needs a newer version"),
            "{text}"
        );
        let (code, text) = unchanged(&paths.yards_dir, || run("ls"));
        assert!(code == Some(0) && text.contains("yard-1"), "{text}");
        let (_, text) = unchanged(&paths.yards_dir, || run("log"));
        assert!(text.contains("There is no log of this yard yet."), "{text}");
        let (_, text) = unchanged(&paths.yards_dir, || run("stop"));
        assert!(text.contains("The yard yard-1 is not running."), "{text}");
        let (_, text) = unchanged(&paths.yards_dir, || run("prune --json"));
        assert!(text.contains("\"removable\":false"), "{text}");
        // An exclusion for all yards is stored, and only this yard keeps its rules as they are.
        for (words, holds_for) in [
            ("deny one.example.com", "every yard of this project"),
            ("deny --global two.example.com", "every yard"),
        ] {
            let (code, text) = unchanged(&yard.yard_dir, || run(words));
            assert_eq!(code, Some(1), "{words}: {text}");
            for part in [
                &format!("needs Sandyard {version} or newer")[..],
                "newer-version-needed",
                holds_for,
            ] {
                assert!(text.contains(part), "{words}: no {part:?}: {text}");
            }
        }
        let stored = fs::read_to_string(d.path().join("share/sandyard/denials/global.json"));
        assert!(stored.unwrap().contains("two.example.com"));
    }
    // The control: this version, the earlier releases, and what no version has said.
    for number in [Some(5), Some(6), Some(7), None] {
        needs(number);
        wait();
        let (code, text) = run("land");
        assert_eq!(code, Some(1), "{text}");
        assert!(text.contains("unreviewed-commit"), "{text}");
        assert!(!waiting.exists());
        let (code, text) = run("allow --yard yard-1 example.com");
        assert_eq!(code, Some(0), "{text}");
        for words in ["deny three.example.com", "deny --yard yard-1 example.com"] {
            let (code, text) = run(words);
            assert_eq!(code, Some(0), "{words}: {text}");
        }
        let (_, text) = run("delete --dry-run");
        assert!(!text.contains("needs Sandyard"), "{text}");
    }
    // A preview changes nothing. Only what an earlier command has left is finished first, as by every
    // command, and it says so: when it would refuse, and when it would delete.
    let said =
        "An earlier command had left something unfinished in this yard. It is finished now.\n";
    let gone = yard.yard_dir.join("checkpoints/.gone-000009");
    let scratch = yard.yard_dir.join("sync");
    for (rest, code, plain, other) in [
        (
            &gone,
            1,
            "Nothing was changed.",
            "Nothing else was changed.",
        ),
        (
            &scratch,
            0,
            "Nothing was deleted or changed.",
            "Nothing else was deleted or changed.",
        ),
    ] {
        let (now, text) = unchanged(&paths.yards_dir, || run("delete --dry-run"));
        assert_eq!(now, Some(code), "{text}");
        assert!(text.contains(plain) && !text.contains(said), "{text}");
        ensure_private_dir(rest).unwrap();
        fs::write(rest.join("file"), "left\n").unwrap();
        let (now, text) = run("delete --dry-run");
        assert_eq!(now, Some(code), "{text}");
        assert!(text.contains(other) && text.contains(said), "{text}");
        assert!(!text.contains(plain), "{text}");
        assert!(!rest.exists());
        // Without a copy nothing stands against the deletion, and no service has to look.
        if yard.copy_dir.exists() {
            fs::remove_dir_all(&yard.copy_dir).unwrap();
            fs::remove_file(&yard.copy_meta_file).unwrap();
        }
    }
    // A broken folder of the checkpoints gets its own words, as before.
    let store = yard.yard_dir.join("checkpoints");
    fs::write(&store, "").unwrap();
    let (code, text) = unchanged(&paths.yards_dir, || run("delete --dry-run"));
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("cannot count the checkpoints"), "{text}");
    fs::remove_file(&store).unwrap();
    needs(Some(8));
    let (code, text) = run("delete --force");
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("Deleted the yard yard-1"), "{text}");
    assert!(!yard.yard_dir.exists());
}
