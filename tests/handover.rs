use sandyard::{
    safe_git::SafeGit,
    types::{Refusal, RefusalKind},
};
use std::{path::Path, time::Duration};

#[test]
fn stream_checks_exit_and_stops_the_group() {
    let dir = tempfile::tempdir_in("target").unwrap();
    let git = |script: &str| {
        SafeGit::own(dir.path())
            .setting("alias.trial", format!("!{script}"))
            .args(["trial"])
    };
    let place = sandyard::types::RecordedPlace {
        worktree: dir.path().into(),
        git_dir: dir.path().into(),
        common_dir: dir.path().into(),
    };
    assert_eq!(
        SafeGit::owner(&place)
            .args(["status"])
            .stream(|_| Ok(()))
            .unwrap_err()
            .message,
        "Streaming requires a private repository."
    );
    let err = git("printf large >&2")
        .max_output(2)
        .stream(|_| Ok(()))
        .unwrap_err();
    assert!(err.message.contains("error output limit"), "{err:?}");
    let mut bytes = Vec::new();
    let err = git("printf first && echo refused >&2 && exit 17")
        .stream(|pipe| {
            pipe.read_to_end(&mut bytes).unwrap();
            Ok(())
        })
        .unwrap_err();
    assert_eq!(bytes, b"first");
    assert!(err.message.contains("refused"), "{err:?}");
    let mut pid = 0;
    let err = git("echo $$ && exec sleep 20")
        .stream::<()>(|pipe| {
            use std::io::BufRead;
            pid = std::io::BufReader::new(pipe)
                .lines()
                .next()
                .unwrap()
                .unwrap()
                .parse::<u32>()
                .unwrap();
            Err(Refusal::new(RefusalKind::HandoverInvalid, "too large"))
        })
        .unwrap_err();
    assert_eq!(err.message, "too large");
    // Far less than the 20 seconds after which it would end by itself.
    for _ in 0..500 {
        if !Path::new(&format!("/proc/{pid}")).exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!Path::new(&format!("/proc/{pid}")).exists());
    // `timeout` alone would wait five more seconds for a program that ignores its first signal.
    let start = std::time::Instant::now();
    let err = git("trap '' TERM && exec sleep 20")
        .time_limit(Duration::from_secs(1))
        .stream(|pipe| {
            std::io::copy(pipe, &mut std::io::sink()).unwrap();
            Ok(())
        })
        .unwrap_err();
    assert!(err.message.contains("time limit"), "{err:?}");
    assert!(
        start.elapsed() < Duration::from_secs(4),
        "it was not stopped"
    );
}

mod helpers_git;
#[path = "helpers/kept.rs"]
mod kept;
#[path = "helpers/locks.rs"]
mod locks;
#[path = "helpers/needs.rs"]
#[allow(dead_code)]
mod needs;
use kept::{LETTER, kept};
use sandyard::{
    folders,
    types::{HandoverSummary, SandyardPaths, SandyardResult},
    yards,
};
use std::{
    fs::{self, Permissions},
    io::Write,
    os::unix::fs::{PermissionsExt, symlink},
    path::PathBuf,
    process::{Command, Stdio},
};

// Like the supervisor tests, let this executable play its service role before libtest.
#[used]
// SAFETY: the ELF initializer has the C calling convention and returns normally
// for test invocations. Only the two explicit child roles exit here.
#[unsafe(link_section = ".init_array")]
static ENTRY: extern "C" fn() = {
    extern "C" fn child() {
        match std::env::args_os()
            .nth(1)
            .as_deref()
            .and_then(|v| v.to_str())
        {
            Some("internal-offline") => std::process::exit(sandyard::cli::parse_and_dispatch()),
            Some(
                role @ ("offline-tmp-limit"
                | "offline-in-a-terminal"
                | "offline-two-seconds"
                | "offline-sockets"),
            ) => {
                let look = (role == "offline-in-a-terminal").then(look_at_the_yard);
                let work = std::env::args_os().nth(2).unwrap();
                let work = Path::new(&work);
                let dir = folders::open_checked_dir(
                    work.parent().unwrap(),
                    work.file_name().unwrap().as_ref(),
                )
                .unwrap();
                let limit = match role {
                    "offline-two-seconds" => 2,
                    // A busy computer can be slow to read the folders from its disk for the first time.
                    "offline-sockets" => 180,
                    _ => 30,
                };
                let limits = sandyard::types::YardLimits {
                    memory_bytes: 256 << 20,
                    guaranteed_memory_bytes: None,
                    max_processes: 64,
                    cpu_quota_percent: 100,
                    // What the service around it has, as the runner checks.
                    runtime_limit_secs: if role == "offline-sockets" { 210 } else { 60 },
                    tmpfs_size_bytes: 1 << 20,
                };
                let script = std::env::args_os().nth(3).unwrap();
                let out =
                    sandyard::offline::run_in_offline_yard(sandyard::types::OfflineYardSpec {
                        plan: sandyard::types::OfflinePlan::Read,
                        work_dir: dir,
                        command: [
                            "/usr/bin/python3".into(),
                            "-I".into(),
                            "-c".into(),
                            script,
                            "inside".into(),
                            "/tmp/fill".into(),
                        ]
                        .into(),
                        limits,
                        time_limit: Duration::from_secs(limit),
                    });
                if let Some(look) = look {
                    println!("{}", look.join().unwrap());
                    println!("after the end: {}", left_behind().len());
                }
                match out {
                    Ok(out) => {
                        let _ = std::io::stdout().write_all(&out.stdout);
                        let _ = std::io::stderr().write_all(&out.stderr);
                        std::process::exit(out.status_code);
                    }
                    Err(e) => {
                        let _ = writeln!(std::io::stderr(), "{e}");
                        std::process::exit(1);
                    }
                }
            }
            Some("handover-client") => {
                let result = (|| {
                    let (paths, layout, meta): (
                        SandyardPaths,
                        sandyard::types::YardLayout,
                        sandyard::types::CopyMetadata,
                    ) = serde_json::from_reader(std::io::stdin())
                        .map_err(|e| Refusal::new(RefusalKind::InternalError, e.to_string()))?;
                    sandyard::handover::export_and_import_bundle(&paths, &layout, &meta)
                })();
                let ok = serde_json::to_writer(std::io::stdout(), &result).is_ok();
                std::process::exit(i32::from(!ok));
            }
            _ => (),
        }
    }
    child
};

fn launch(
    root: &Path,
    paths: &SandyardPaths,
    layout: &sandyard::types::YardLayout,
    meta: &sandyard::types::CopyMetadata,
) -> SandyardResult<HandoverSummary> {
    answer(client(root, paths, layout, meta))
}

fn answer(client: std::process::Child) -> SandyardResult<HandoverSummary> {
    let out = client.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
    serde_json::from_slice(&out.stdout).unwrap()
}

fn client(
    root: &Path,
    paths: &SandyardPaths,
    layout: &sandyard::types::YardLayout,
    meta: &sandyard::types::CopyMetadata,
) -> std::process::Child {
    let binary = root.join("sandyard%$HOME-${HOME}");
    if !binary.exists() {
        helpers_git::install::install(&helpers_git::install::test_build(), &binary);
    }
    let mut client = Command::new(binary)
        .arg("handover-client")
        .env_clear()
        .env("HOME", root.join("home"))
        .env(
            "XDG_RUNTIME_DIR",
            std::env::var_os("XDG_RUNTIME_DIR").unwrap(),
        )
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    serde_json::to_writer(client.stdin.take().unwrap(), &(paths, layout, meta)).unwrap();
    client
}

#[test]
fn through_both_walls() {
    if needs::skip_until_the_rule() {
        return;
    }
    if needs::skip(&[needs::Need::Product, needs::Need::UserSession]) {
        return;
    }
    let tmp = tempfile::Builder::new()
        .prefix("yard-")
        .tempdir_in("target")
        .unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let project = helpers_git::TrapProject::new(&root);
    project.must(&project.owner, &["status", "--porcelain"]);
    assert!(project.did_run("file-monitor"));
    project.clear();
    let base = project.head(&project.owner);
    let head = project.head(&project.agent);
    let id = yards::identify_project(&project.owner).unwrap();
    let paths = SandyardPaths::with_base(&root);
    let (stage, lock) = yards::acquire_yard(&paths, &id, None, None).unwrap();
    let layout = yards::finalize_staging_yard(&stage).unwrap();
    let meta =
        sandyard::copy::create_initial_copy(&id, &layout.copy_dir, &layout.copy_meta_file).unwrap();
    assert_eq!(meta.base_commit, base);
    project.agent_commits(&layout.copy_dir);
    let expected = project.head(&layout.copy_dir);
    assert_ne!(head, base);
    fs::write(layout.copy_dir.join("untracked"), "change").unwrap();
    // Git in the copy may run a clean filter. Make it return the committed
    // bytes only after the three offline restrictions have been observed.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    fs::create_dir_all(&layout.yard_home).unwrap();
    fs::write(layout.yard_home.join("marker"), "home").unwrap();
    let host_net = fs::read_link("/proc/self/ns/net")
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let host_ipc = fs::read_link("/proc/self/ns/ipc")
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let keyctl = sandyard::calls::CURRENT.native.keyctl;
    let probe = layout.copy_dir.join(".git/probe");
    fs::write(
        &probe,
        format!(
            r#"import errno, os, socket, sys
home=sys.argv[1]
inside=home=='/home/yard'
def attempt(call,expected):
    try:
        call()
    except OSError as e:
        assert inside and e.errno==expected, (e,expected)
    else:
        assert not inside, expected
def connect():
    with socket.socket() as sock:
        sock.settimeout(2)
        sock.connect(('127.0.0.1',{port}))
import ctypes
libc=ctypes.CDLL(None,use_errno=True)
assert libc.syscall({keyctl}, 99999, 0, 0, 0, 0) == -1
assert ctypes.get_errno()==(errno.ENOSYS if inside else errno.EOPNOTSUPP), ctypes.get_errno()
assert (os.readlink('/proc/self/ns/net')!='{host_net}')==inside
assert (os.readlink('/proc/self/ns/ipc')!='{host_ipc}')==inside
assert (socket.gethostname()=='yard')==inside, socket.gethostname()
# The list of the owner's kernel keys is covered.
attempt(lambda:open('/proc/keys').read(),errno.EACCES)
attempt(lambda:open('/proc/key-users').read(),errno.EACCES)
attempt(connect,errno.ECONNREFUSED)
attempt(lambda:open(home+'/marker').read(),errno.ENOENT)
attempt(lambda:open('kept.txt','a').close(),errno.EROFS)
# Only what disappears with the yard can be written, by whatever name.
mounts=[line.split(' - ') for line in open('/proc/self/mountinfo')]
disk=[a for a,b in mounts if 'rw' in a.split()[5].split(',') and b.split()[0] not in ('tmpfs','proc','devtmpfs','devpts','mqueue')]
assert (not disk)==inside, disk
# These and no other folders in memory can be written.
places={{'/dev/shm','/home','/root','/run/nono-home','/run/nono-state','/tmp','/var'}}
found={{a.split()[4] for a,b in mounts if 'rw' in a.split()[5].split(',') and b.split()[0]=='tmpfs'}}
assert (found==places)==inside, found
print('one')
"#
        ),
    )
    .unwrap();
    let control = Command::new("/usr/bin/python3")
        .env_clear()
        .current_dir(&layout.copy_dir)
        .arg(&probe)
        .arg(&layout.yard_home)
        .output()
        .unwrap();
    assert!(control.status.success(), "{control:?}");
    listener.set_nonblocking(true).unwrap();
    drop(listener.accept().unwrap());
    fs::create_dir_all(layout.copy_dir.join(".git/info")).unwrap();
    fs::write(
        layout.copy_dir.join(".git/info/attributes"),
        "kept.txt filter=check\n",
    )
    .unwrap();
    let mut config = fs::OpenOptions::new()
        .append(true)
        .open(layout.copy_dir.join(".git/config"))
        .unwrap();
    writeln!(config,"[filter \"check\"]\n clean = /usr/bin/python3 .git/probe /home/yard\n required = true\n smudge = cat").unwrap();
    fs::write(layout.copy_dir.join("kept.txt"), "two\n").unwrap();
    project.clear();
    let binary = root.join("sandyard%$HOME-${HOME}");
    helpers_git::install::install(&helpers_git::install::test_build(), &binary);
    install_wall(&root);
    let nono = if Path::new("/usr/lib/sandyard/nono").exists() {
        Path::new("/usr/lib/sandyard/nono")
    } else {
        Path::new("target/nono/nono")
    };
    let request = serde_json::json!({"paths":paths,"yard":layout.yard_id,"project":project.owner,"nono":nono.canonicalize().unwrap()});
    let wrong_limits = || {
        let mut child = Command::new("/usr/bin/systemd-run")
            .env_clear()
            .env(
                "XDG_RUNTIME_DIR",
                std::env::var_os("XDG_RUNTIME_DIR").unwrap(),
            )
            .args([
                "--user",
                "--pipe",
                "--collect",
                "--wait",
                "--expand-environment=no",
                "-p",
                "MemoryMax=192M",
                "-p",
                "MemorySwapMax=0",
                "-p",
                "OOMPolicy=kill",
                "-p",
                "CPUQuota=100%",
                "-p",
                "TasksMax=64",
                "-p",
                "RuntimeMaxSec=60",
            ])
            .arg(format!(
                "--unit=sandyard-handover-test@{}",
                std::process::id()
            ))
            .args(["/usr/bin/env", "-i", "PATH=/usr/bin:/bin"])
            .arg(format!("HOME={}/home", root.display()))
            .arg(format!(
                "XDG_RUNTIME_DIR={}",
                std::env::var("XDG_RUNTIME_DIR").unwrap()
            ))
            .arg(&binary)
            .arg("internal-offline")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        // The service ends with its input, so that stays open.
        let mut input = child.stdin.take().unwrap();
        writeln!(input, "{request}").unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{out:?}");
        serde_json::from_slice::<SandyardResult<HandoverSummary>>(&out.stdout).unwrap()
    };
    let err = wrong_limits().unwrap_err();
    assert_eq!(err.kind, RefusalKind::LimitsNotEnforced, "{err:?}");
    assert!(err.message.contains("memory.max expected"), "{err:?}");
    let run = || launch(&root, &paths, &layout, &meta);
    let busy = run().unwrap_err();
    assert_eq!(busy.kind, RefusalKind::YardBusy, "{busy:?}");
    drop(lock);
    locks::wait_until_lock_free(&layout.yard_dir.join(".lock"));
    let abandoned = paths
        .reviews_dir
        .join(format!(".handover-{}", layout.yard_id));
    folders::ensure_private_dir(&abandoned).unwrap();
    fs::write(abandoned.join("stale"), "partial").unwrap();
    folders::ensure_private_dir(&layout.review_repo_dir).unwrap();
    fs::write(layout.review_repo_dir.join("previous"), "old").unwrap();
    for i in 0..3000 {
        fs::write(layout.review_repo_dir.join(format!("old-{i}")), "").unwrap();
    }
    // At every moment one whole review is there: all files of the old one, or the new one.
    let done = std::sync::atomic::AtomicBool::new(false);
    let summary = std::thread::scope(|scope| {
        let watcher = scope.spawn(|| {
            let there = |name: &str| layout.review_repo_dir.join(name).exists();
            let names = ["previous", "old-0", "old-1500", "old-2999"];
            while !done.load(std::sync::atomic::Ordering::Relaxed) {
                // The exchange can happen between two questions, so the new one is asked last.
                let whole = names.iter().all(|name| there(name)) || there("HEAD");
                assert!(
                    whole,
                    "the old review was deleted before the new one was there"
                );
            }
        });
        let summary = run();
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        watcher.join().unwrap();
        summary.unwrap()
    });
    assert!(!abandoned.exists());
    assert!(!layout.review_repo_dir.join("previous").exists());
    assert!(!layout.review_repo_dir.join("stale").exists());
    assert_eq!(summary.head_commit, expected);
    assert_eq!(summary.base_commit, base);
    assert_eq!((summary.commit_count, summary.uncommitted_count), (1, 1));
    assert_eq!(
        SafeGit::own(&summary.review_repo_dir)
            .args(["rev-parse", "refs/heads/review"])
            .read()
            .unwrap()
            .trim_ascii(),
        expected.as_bytes()
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert!(project.ran().is_empty(), "{:?}", project.ran());
    assert_eq!(fs::read_dir(&paths.reviews_dir).unwrap().count(), 1);
    yards::try_lock_yard(&layout.yard_dir).unwrap();
}

#[test]
fn measure_handover() {
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        println!("Large projects run only in the Ubuntu handover job.");
        return;
    }
    if needs::skip_until_the_rule() {
        return;
    }
    for fixture in ["django", "git", "history", "large", "untracked"] {
        let tmp = tempfile::tempdir_in("target").unwrap();
        let root = tmp.path().canonicalize().unwrap();
        install_wall(&root);
        let owner = Path::new("target")
            .join("measure")
            .join(if fixture == "untracked" {
                "large"
            } else {
                fixture
            })
            .canonicalize()
            .unwrap();
        let id = yards::identify_project(&owner).unwrap();
        let paths = SandyardPaths::with_base(&root);
        let (stage, lock) = yards::acquire_yard(&paths, &id, None, None).unwrap();
        let layout = yards::finalize_staging_yard(&stage).unwrap();
        // The normal end-to-end test covers initial copying. Here prepare
        // independent local objects without timing a scan of all old commits.
        let clone = helpers_git::test_git::git_command(&root)
            .env("HOME", &root)
            .args([
                "clone",
                "-q",
                "--no-hardlinks",
                "--no-tags",
                "--template=",
                "--",
            ])
            .arg(&owner)
            .arg(&layout.copy_dir)
            .output()
            .unwrap();
        assert!(clone.status.success(), "{clone:?}");
        let git = |args: &[&str]| {
            let output = helpers_git::test_git::git_command(&layout.copy_dir)
                .env("HOME", &root)
                .args([
                    "-c",
                    "user.name=Trial",
                    "-c",
                    "user.email=test@example.invalid",
                    "-c",
                    "core.hooksPath=/dev/null",
                ])
                .args(args)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            String::from_utf8(output.stdout).unwrap().trim().to_owned()
        };
        let meta = sandyard::types::CopyMetadata {
            offers: Vec::new(),
            review: None,
            branch: git(&["symbolic-ref", "--short", "HEAD"]),
            base_commit: git(&["rev-parse", "HEAD"]),
            place: sandyard::safe_git::record_place(&id).unwrap(),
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
        yards::write_copy_metadata(&layout.copy_meta_file, &meta).unwrap();
        let size = if fixture == "large" { 150 << 20 } else { 8 };
        fs::File::create(layout.copy_dir.join("handover-test"))
            .unwrap()
            .set_len(size)
            .unwrap();
        git(&["add", "-f", "handover-test"]);
        git(&["commit", "-qm", "trial"]);
        let expected = git(&["rev-parse", "HEAD"]);
        if fixture == "untracked" {
            let files = layout.copy_dir.join("untracked-trial");
            fs::create_dir(&files).unwrap();
            for i in 0..200_000 {
                fs::File::create(files.join(format!("uncommitted-file-{i:06}"))).unwrap();
            }
        }
        drop(lock);
        locks::wait_until_lock_free(&layout.yard_dir.join(".lock"));
        let start = std::time::Instant::now();
        let summary = launch(&root, &paths, &layout, &meta).unwrap();
        println!(
            "Measurement {fixture}: {:?}, {} changed bytes, {} uncommitted or more",
            start.elapsed(),
            summary.unpacked_bytes,
            summary.uncommitted_count
        );
        assert_eq!(summary.head_commit, expected);
        assert_eq!(summary.unpacked_bytes, size);
        assert_eq!(summary.commit_count, 1);
        if fixture == "untracked" {
            assert!(summary.more_uncommitted);
            assert_eq!(summary.uncommitted_count, 10_000);
        }
    }
}

fn install_wall(root: &Path) {
    helpers_git::install::install(Path::new("target/nono/nono"), &root.join("nono"));
    helpers_git::install::install(Path::new("target/pixi/pixi"), &root.join("pixi"));
    helpers_git::install::install(
        Path::new(env!("CARGO_BIN_EXE_sandyard-wall")),
        &root.join("sandyard-wall"),
    );
    for name in "dev etc home proc root run tmp usr var work".split_whitespace() {
        fs::create_dir_all(root.join("root").join(name)).unwrap();
    }
    for name in ["bin", "lib", "lib64", "sbin"] {
        symlink(format!("usr/{name}"), root.join("root").join(name)).unwrap();
    }
}

#[test]
fn branch_choice_and_leftovers() {
    if needs::skip_until_the_rule() {
        return;
    }
    if needs::skip(&[needs::Need::Product, needs::Need::UserSession]) {
        return;
    }
    let tmp = tempfile::tempdir_in("target").unwrap();
    let root = tmp.path().canonicalize().unwrap();
    install_wall(&root);
    let project = helpers_git::TrapProject::harmless(&root);
    let id = yards::identify_project(&project.owner).unwrap();
    let paths = SandyardPaths::with_base(&root);
    let (stage, lock) = yards::acquire_yard(&paths, &id, None, None).unwrap();
    let layout = yards::finalize_staging_yard(&stage).unwrap();
    let meta =
        sandyard::copy::create_initial_copy(&id, &layout.copy_dir, &layout.copy_meta_file).unwrap();
    drop(lock);
    locks::wait_until_lock_free(&layout.yard_dir.join(".lock"));
    let git = |args: &[&str]| project.must(&layout.copy_dir, args);
    let run = || launch(&root, &paths, &layout, &meta);
    git(&["switch", "-qc", "feature"]);
    git(&["commit", "-qm", "first", "--allow-empty"]);
    let first = git(&["rev-parse", "HEAD"]);
    let feature = run().unwrap();
    assert_eq!(feature.head_commit, first);
    assert!(feature.left_behind.is_empty());
    git(&["branch", "-D", "main"]);
    git(&["branch", "-m", "renamed"]);
    assert_eq!(run().unwrap().head_commit, first);
    git(&["switch", "--detach", "-q"]);
    git(&["commit", "-qm", "second", "--allow-empty"]);
    let second = git(&["rev-parse", "HEAD"]);
    assert_eq!(run().unwrap().head_commit, second);
    git(&["branch", "main", &first]);
    git(&["branch", "other", &second]);
    let preferred = run().unwrap();
    assert_eq!(preferred.head_commit, first);
    assert_eq!(
        preferred.left_behind,
        vec![("(detached HEAD)".into(), 1), ("other".into(), 1)]
    );
    assert_eq!(preferred.other_branch_count, 0);
    git(&["branch", "-f", "main", "main~2"]);
    assert_eq!(run().unwrap().head_commit, second);
    git(&["switch", "-q", "main"]);
    let err = run().unwrap_err();
    assert!(err.message.contains("has rewritten it"), "{err:?}");
    assert!(err.hint.unwrap().contains("agent"));
    assert_eq!(
        SafeGit::own(&layout.review_repo_dir)
            .args(["rev-parse", "refs/heads/review"])
            .read()
            .unwrap()
            .trim_ascii(),
        second.as_bytes()
    );

    // An old commit in the folder is no rewritten history, and work elsewhere is still named.
    let base = &meta.base_commit;
    git(&["branch", "-D", "renamed"]);
    git(&["checkout", "-q", "--detach", "main"]);
    git(&["branch", "-f", "main", base]);
    let old = run().unwrap();
    assert_eq!((&old.head_commit, old.commit_count), (base, 0));
    assert_eq!(old.left_behind, vec![("other".into(), 2)]);
    assert_eq!(old.worktrees, Default::default());

    // Work that no branch has: a stash, a tag and a second worktree. A tag of a branch is no news.
    git(&["switch", "-q", "main"]);
    git(&["tag", "known", "other"]);
    fs::write(layout.copy_dir.join("kept.txt"), "stashed\n").unwrap();
    git(&["stash", "push", "-q"]);
    let commit = |message: &str| git(&["commit-tree", "HEAD^{tree}", "-p", "HEAD", "-m", message]);
    git(&["tag", "-a", "-m", "kept", "only-here", &commit("tagged")]);
    let second = commit("in the second worktree");
    let worktree = |name: &str, commit: &str| {
        let path = format!(".git/{name}");
        git(&[
            "worktree",
            "add",
            "-q",
            "--no-checkout",
            "--detach",
            &path,
            commit,
        ]);
    };
    // These hold nothing new, and they do not use up the twenty names.
    for i in 0..21 {
        worktree(&format!("known-{i}"), "other");
    }
    worktree("second", &second);
    let named = run().unwrap();
    assert_eq!((&named.head_commit, named.commit_count), (base, 0));
    assert_eq!(
        named.left_behind,
        vec![
            ("other".into(), 2),
            // Git keeps the files and the prepared files as two commits.
            ("(stash)".into(), 2),
            ("(tag only-here)".into(), 1),
            ("(worktree second)".into(), 1),
        ]
    );
    assert_eq!(named.other_branch_count, 0);
    // Where files can be that nobody has committed: the first ones by their path, the rest counted.
    let worktrees = &named.worktrees;
    assert_eq!((worktrees.names.len(), worktrees.more), (10, 12));
    let is_named = |path: &String| path.contains("/copy-");
    assert!(worktrees.names.iter().all(is_named), "{worktrees:?}");

    // A folder on a new branch without any commit.
    git(&["symbolic-ref", "HEAD", "refs/heads/empty"]);
    assert_eq!(run().unwrap().commit_count, 0);

    // The service is stopped in the middle, here while Git waits for a slow filter.
    let attributes = layout.copy_dir.join(".git/info/attributes");
    fs::create_dir_all(attributes.parent().unwrap()).unwrap();
    fs::write(attributes, "kept.txt filter=slow\n").unwrap();
    git(&["config", "filter.slow.clean", "sleep 60"]);
    let kept = layout.copy_dir.join("kept.txt");
    fs::write(&kept, fs::read(&kept).unwrap()).unwrap();
    let stage = paths
        .reviews_dir
        .join(format!(".handover-{}", layout.yard_id));
    let client = client(&root, &paths, &layout, &meta);
    let begin = std::time::Instant::now();
    while !stage.exists() {
        assert!(begin.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(10));
    }
    fs::write(stage.join("large"), "partial").unwrap();
    let unit = format!("sandyard-offline-{}.service", client.id());
    // What systemd has really taken over, and the variables of the service.
    let shown = Command::new("/usr/bin/systemctl")
        .args(["--user", "show", &unit])
        .arg("--property=KillMode,TimeoutStopUSec,CollectMode,MainPID,OOMPolicy,Slice")
        .output()
        .unwrap();
    let shown = String::from_utf8(shown.stdout).unwrap();
    let pid = shown
        .lines()
        .find_map(|l| l.strip_prefix("MainPID="))
        .unwrap();
    // systemctl show can omit empty command lists. Ask for both arrays directly.
    let object = format!(
        "/org/freedesktop/systemd1/unit/sandyard_2doffline_2d{}_2eservice",
        client.id()
    );
    let commands = Command::new("/usr/bin/busctl")
        .args([
            "--user",
            "get-property",
            "org.freedesktop.systemd1",
            &object,
            "org.freedesktop.systemd1.Service",
            "ExecStop",
            "ExecStopPost",
        ])
        .output();
    let variables = fs::read_to_string(format!("/proc/{pid}/environ"));
    // Only the main process: systemd then ends the others, as after a crash. When it is told to kill
    // them all, systemd 255 also goes through their threads. On a kernel before 6.16 that fails with
    // "Invalid argument" when one is still there, although every process has its signal.
    let stopped = Command::new("/usr/bin/systemctl")
        .args(["--user", "kill", "--kill-whom=main", "--signal=KILL", &unit])
        .status()
        .unwrap();
    assert!(stopped.success());
    let err = answer(client).unwrap_err();
    assert!(err.message.contains("ended with an error"), "{err:?}");
    assert!(!stage.exists());
    assert!(layout.review_repo_dir.join("HEAD").exists());
    // Only now, so that a wrong one does not leave the service running.
    for line in [
        // A slice of its own would stay when the service has ended, also after a removal.
        "Slice=app.slice",
        "KillMode=control-group",
        "TimeoutStopUSec=2s",
        "CollectMode=inactive-or-failed",
        "OOMPolicy=kill",
    ] {
        assert!(shown.lines().any(|l| l == line), "{line}: {shown}");
    }
    let commands = commands.unwrap();
    assert!(commands.status.success(), "{commands:?}");
    let lists = String::from_utf8(commands.stdout).unwrap();
    assert_eq!(lists.lines().count(), 2, "{lists}");
    for list in lists.lines() {
        assert_eq!(list.split_once(' ').unwrap().1, "0", "{list}");
    }
    let variables = variables.unwrap();
    let mut variables: Vec<&str> = variables.split_terminator('\0').collect();
    variables.sort_unstable();
    let home = format!("HOME={}", root.join("home").display());
    let runtime = std::env::var("XDG_RUNTIME_DIR").unwrap();
    let runtime = format!("XDG_RUNTIME_DIR={runtime}");
    assert_eq!(variables, [&*home, "PATH=/usr/bin:/bin", &*runtime]);
}

/// A folder of the owner beside everything else.
fn letters(root: &Path) -> PathBuf {
    let letters = root.join("letters");
    fs::create_dir_all(letters.join("old")).unwrap();
    fs::write(letters.join("letter.txt"), LETTER).unwrap();
    // Private like the folders of Sandyard, so that nothing but a link is wrong.
    fs::set_permissions(&letters, Permissions::from_mode(0o700)).unwrap();
    letters
}

/// A folder at `place`, or the one that is there, with links to the folder of the owner.
fn with_links(letters: &Path, place: &Path) {
    fs::create_dir_all(place.join("folder")).unwrap();
    symlink(letters, place.join("all")).unwrap();
    symlink(letters, place.join("folder/all")).unwrap();
    symlink(letters.join("letter.txt"), place.join("one")).unwrap();
}

/// A handover that was killed has left its folder behind, with links that lead to the owner's
/// files. The next one takes the folder away, and only that.
#[test]
fn a_leftover_folder_with_links_takes_nothing_outside_with_it() {
    let tmp = tempfile::tempdir_in("target").unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let project = helpers_git::TrapProject::harmless(&root);
    let id = yards::identify_project(&project.owner).unwrap();
    let paths = SandyardPaths::with_base(&root);
    let (stage, lock) = yards::acquire_yard(&paths, &id, None, None).unwrap();
    let layout = yards::finalize_staging_yard(&stage).unwrap();
    let reviews = folders::ensure_private_dir(&paths.reviews_dir).unwrap();
    let left = reviews.path().join(format!(".handover-{}", layout.yard_id));
    let letters = letters(&root);
    let before = kept(&letters);

    let clean = || {
        sandyard::handover::cleanup_handover(&layout, &lock).unwrap();
        assert!(left.symlink_metadata().is_err());
        assert_eq!(kept(&letters), before);
    };
    with_links(&letters, &left);
    clean();
    // The folder itself is a link, also one that leads nowhere.
    symlink(&letters, &left).unwrap();
    clean();
    symlink(root.join("nowhere"), &left).unwrap();
    clean();

    // Control: who deletes what the names lead to deletes the file of the owner.
    with_links(&letters, &left);
    fs::remove_file(left.join("folder/all/letter.txt")).unwrap();
    assert_ne!(kept(&letters), before);
}

/// The same with a whole handover, which also replaces the folder of the last review.
#[test]
fn a_handover_over_folders_with_links_leaves_their_targets_alone() {
    if needs::skip_until_the_rule() {
        return;
    }
    if needs::skip(&[needs::Need::Product, needs::Need::UserSession]) {
        return;
    }
    let tmp = tempfile::tempdir_in("target").unwrap();
    let root = tmp.path().canonicalize().unwrap();
    install_wall(&root);
    let project = helpers_git::TrapProject::harmless(&root);
    let id = yards::identify_project(&project.owner).unwrap();
    let paths = SandyardPaths::with_base(&root);
    let (stage, lock) = yards::acquire_yard(&paths, &id, None, None).unwrap();
    let layout = yards::finalize_staging_yard(&stage).unwrap();
    let meta =
        sandyard::copy::create_initial_copy(&id, &layout.copy_dir, &layout.copy_meta_file).unwrap();
    drop(lock);
    locks::wait_until_lock_free(&layout.yard_dir.join(".lock"));
    let letters = letters(&root);
    let before = kept(&letters);
    let review = &layout.review_repo_dir;
    let left = review.with_file_name(format!(".handover-{}", layout.yard_id));
    let hand_over = |message: &str| {
        let commit = ["commit", "-qm", message, "--allow-empty"];
        project.must(&layout.copy_dir, &commit);
        let result = launch(&root, &paths, &layout, &meta);
        assert_eq!(kept(&letters), before, "{message}: {result:?}");
        let said = format!("{result:?}");
        assert!(!said.contains(LETTER.trim()), "{said}");
        let summary = result.unwrap();
        assert_eq!(summary.head_commit, project.head(&layout.copy_dir));
        assert!(review.join("HEAD").exists() && !review.is_symlink());
        assert!(review.join("all").symlink_metadata().is_err());
        assert!(left.symlink_metadata().is_err());
    };
    hand_over("nothing is there");
    with_links(&letters, review);
    with_links(&letters, &left);
    hand_over("links in the last review and in a leftover");
    fs::remove_dir_all(review).unwrap();
    symlink(&letters, review).unwrap();
    symlink(&letters, &left).unwrap();
    hand_over("the last review and the leftover are links");

    // Control: the same links do lead there.
    with_links(&letters, &left);
    fs::remove_file(left.join("all/letter.txt")).unwrap();
    assert_ne!(kept(&letters), before);
}

/// The number of the terminal of a process, 0 without one, or `None` when it is gone.
fn terminal_of(process: &str) -> Option<String> {
    let line = fs::read_to_string(format!("/proc/{process}/stat")).ok()?;
    // The name of the program can hold spaces and brackets.
    let (_, rest) = line.rsplit_once(") ")?;
    rest.split(' ').nth(4).map(str::to_owned)
}

/// What the script of [`an_offline_command_has_nothing_of_nono_and_leaves_nothing_behind`] leaves.
fn left_behind() -> Vec<String> {
    let all = fs::read_dir("/proc").unwrap().flatten();
    let names = all.filter_map(|entry| entry.file_name().into_string().ok());
    let is_it = |name: &String| {
        let line = fs::read(format!("/proc/{name}/cmdline")).unwrap_or_default();
        line.split(|b| *b == 0).any(|word| word == b"left-behind")
    };
    names.filter(is_it).collect()
}

/// Gives this process a terminal of its own, as the window of the owner. Then it waits until the
/// command of the yard has left a program behind, and says which terminals the processes have.
fn look_at_the_yard() -> std::thread::JoinHandle<String> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let flags = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
    // SAFETY: takes plain numbers, and each new descriptor gets one owner.
    let ends = unsafe {
        let outer = OwnedFd::from_raw_fd(libc::posix_openpt(flags));
        assert_eq!(libc::unlockpt(outer.as_raw_fd()), 0);
        let inner = libc::ioctl(outer.as_raw_fd(), libc::TIOCGPTPEER, flags);
        assert!(inner > 2);
        // The first process of a service has a session already.
        libc::setsid();
        assert_eq!(libc::ioctl(inner, libc::TIOCSCTTY, 0), 0);
        (outer, OwnedFd::from_raw_fd(inner))
    };
    std::thread::spawn(move || {
        let end = std::time::Instant::now() + Duration::from_secs(20);
        while left_behind().is_empty() && std::time::Instant::now() < end {
            std::thread::sleep(Duration::from_millis(5));
        }
        let group = |process: &str| fs::read_to_string(format!("/proc/{process}/cgroup")).ok();
        let own = std::process::id().to_string();
        let mut with = std::collections::BTreeSet::new();
        let mut without = with.clone();
        for entry in fs::read_dir("/proc").unwrap().flatten() {
            let process = entry.file_name().into_string().unwrap();
            if !process.bytes().all(|b| b.is_ascii_digit()) || group(&process) != group(&own) {
                continue;
            }
            let name = fs::read_to_string(format!("/proc/{process}/comm"));
            let (Ok(name), Some(terminal)) = (name, terminal_of(&process)) else {
                continue;
            };
            let name = if process == own {
                "Sandyard"
            } else {
                name.trim()
            };
            let list = if terminal == "0" {
                &mut without
            } else {
                &mut with
            };
            list.insert(name.to_owned());
        }
        // A closed terminal would end the process that it belongs to.
        std::mem::forget(ends);
        let left = left_behind().len();
        format!("during the yard: {left}\nterminal: {with:?}\nno terminal: {without:?}")
    })
}

/// No starter runs in an offline yard, so what closes the connection of nono there is a part of its
/// own. The program that starts the yard has a terminal here, and the command leaves a program behind
/// that has its own session and ignores every signal.
#[test]
fn an_offline_command_has_nothing_of_nono_and_leaves_nothing_behind() {
    const LEAVE: &str = r#"
import os, subprocess, sys, time
DEAF = """
import signal, sys, time
for number in signal.valid_signals() - {signal.SIGKILL, signal.SIGSTOP}:
    signal.signal(number, signal.SIG_IGN)
print('deaf', flush=True)
time.sleep(600)
"""
files = [n for n in os.listdir('/proc/self/fd') if os.path.exists('/proc/self/fd/' + n)]
print('open files:', *sorted(files, key=int))
words = [sys.executable, '-I', '-c', DEAF, 'left' + '-behind']
# It holds no output of the command, so nobody waits for its end.
quiet = subprocess.DEVNULL
child = subprocess.Popen(words, stdin=quiet, stdout=subprocess.PIPE, stderr=quiet, start_new_session=True)
assert child.stdout.readline() == b'deaf\n'
# The test looks from outside meanwhile.
time.sleep(3)
print('ended', flush=True)
"#;
    let Some(out) = in_offline_service("offline-in-a-terminal", LEAVE) else {
        return;
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout={stdout}\nstderr={stderr}");
    let lines: Vec<_> = stdout.lines().collect();
    let [during, with, without, after, files, ended] = lines[..] else {
        panic!("stdout={stdout}\nstderr={stderr}");
    };
    assert_eq!(during, "during the yard: 1", "the control: {stdout}");
    assert_eq!(with, "terminal: {\"Sandyard\"}", "{stdout}");
    for name in ["\"bwrap\"", "\"nono\"", "\"python3"] {
        assert!(without.contains(name), "{name}: {stdout}");
    }
    assert_eq!(after, "after the end: 0");
    assert_eq!((files, ended), ("open files: 0 1 2", "ended"));
}

/// Through a socket in a folder that it sees, a command could speak with a program outside. The only
/// other one is the socket that nono makes in the `/tmp` of the yard, and it takes nobody. Nor can the
/// command listen on one of its own.
#[test]
fn an_offline_command_sees_no_socket() {
    let Some(out) = in_offline_service("offline-sockets", include_str!("helpers/sockets.py"))
    else {
        return;
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    println!("{stdout}");
    assert!(out.status.success(), "stdout={stdout}\nstderr={stderr}");
    let found = "sockets: /tmp/nono-url-sock-X/supervisor.sock /tmp/planted\nconnected:\n\
                 a socket of its own: bind: ";
    assert!(stdout.starts_with(found), "{stdout}");
}

/// Runs this program in this role as a small service, which starts an offline yard with this script.
/// `None` where that cannot work.
fn in_offline_service(role: &str, script: &str) -> Option<std::process::Output> {
    if needs::skip_until_the_rule() {
        return None;
    }
    // It takes an installed helper of any build, and needs one of its own only without one.
    if needs::skip(&[needs::Need::UserSession])
        || !Path::new("/usr/lib/sandyard/sandyard-wall").exists()
            && needs::skip(&[needs::Need::BuiltHelper])
    {
        return None;
    }
    let tmp = tempfile::tempdir_in("target").unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let work = root.join("work");
    fs::create_dir(&work).unwrap();
    let home = root.join("home");
    fs::create_dir(&home).unwrap();
    let binary = root.join("offline-runner");
    helpers_git::install::install(&helpers_git::install::test_build(), &binary);
    if !Path::new("/usr/lib/sandyard/sandyard-wall").exists() {
        install_wall(&root);
    }
    let outer_limit = if role == "offline-sockets" { 210 } else { 60 };
    let mut script = script.to_owned();
    if role == "offline-sockets" {
        // Read here, right before the service starts, so that the list is as new as it can be.
        // The sockets of the programs that run outside, as the kernel lists them. The path is the rest of
        // its line and can hold spaces. A link on the way can lead elsewhere in the yard, so where the
        // path really leads counts too.
        let kernel = fs::read_to_string("/proc/net/unix").unwrap();
        let mut known = std::collections::BTreeSet::new();
        for line in kernel.lines() {
            let Some((_, path)) = line.split_once(" /") else {
                continue;
            };
            let path = format!("/{path}");
            if let Ok(real) = fs::canonicalize(&path) {
                known.insert(real.to_string_lossy().into_owned());
            }
            known.insert(path);
        }
        assert!(!known.is_empty(), "{kernel}");
        let known = serde_json::to_string(&known).unwrap();
        script = format!("KNOWN = {known}\n{script}");
    }
    let out = Command::new("/usr/bin/systemd-run")
        .env_clear()
        .env("LC_ALL", "C")
        .env(
            "XDG_RUNTIME_DIR",
            std::env::var_os("XDG_RUNTIME_DIR").unwrap(),
        )
        .args([
            "--user",
            "--wait",
            "--pipe",
            "--collect",
            "--expand-environment=no",
            "--service-type=exec",
            "-p",
            "MemoryMax=268435456",
            "-p",
            "MemorySwapMax=0",
            "-p",
            "OOMPolicy=kill",
            "-p",
            "KillMode=control-group",
            "-p",
            "TimeoutStopSec=2",
            "-p",
            "TasksMax=64",
            "-p",
            "CPUQuota=100%",
        ])
        .args(["-p", &format!("RuntimeMaxSec={outer_limit}")])
        .arg(format!("--unit=sandyard-{role}-{}", std::process::id()))
        .args(["--", "/usr/bin/env", "-i", "PATH=/usr/bin:/bin"])
        .arg(format!("HOME={}", home.display()))
        .arg(format!(
            "XDG_RUNTIME_DIR={}",
            std::env::var("XDG_RUNTIME_DIR").unwrap()
        ))
        .arg(&binary)
        .arg(role)
        .arg(&work)
        .arg(script)
        .output()
        .unwrap();
    Some(out)
}

#[test]
fn offline_yard_bounds_temporary_space() {
    const CHECK_TMPFS: &str = r#"
import errno, os, sys
if sys.argv[1] == 'control':
    with open(sys.argv[2], 'wb') as f:
        f.write(b'x' * (2 << 20))
    print('ok')
    sys.exit(0)
bad = []
for line in open('/proc/self/mountinfo'):
    mount, kind = line.split(' - ', 1)
    fields = mount.split(' ')
    opts = fields[5].split(',')
    if kind.startswith('tmpfs ') and 'ro' not in opts and 'size=' not in kind:
        bad.append(f'{fields[4]}: {kind.strip()}')
print('sized' if not bad else 'unsized: ' + '; '.join(bad))
try:
    with open(sys.argv[2], 'wb') as f:
        for _ in range(32):
            f.write(b'x' * (64 << 10))
    print('wrote')
except OSError as e:
    print(errno.errorcode[e.errno])
finally:
    try:
        os.unlink(sys.argv[2])
    except OSError:
        pass
print('alive')
"#;
    let tmp = tempfile::tempdir_in("target").unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let control = root.join("control-fill");
    let outside = Command::new("/usr/bin/python3")
        .args(["-I", "-c", CHECK_TMPFS, "control"])
        .arg(&control)
        .output()
        .unwrap();
    assert!(outside.status.success(), "{outside:?}");
    assert_eq!(outside.stdout, b"ok\n", "the control failed");
    fs::remove_file(&control).unwrap();

    let Some(out) = in_offline_service("offline-tmp-limit", CHECK_TMPFS) else {
        return;
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout={stdout}\nstderr={stderr}");
    assert_eq!(stdout, "sized\nENOSPC\nalive\n", "stderr={stderr}");

    // The same wall with a command that never ends.
    let begin = std::time::Instant::now();
    let out = in_offline_service("offline-two-seconds", "import time; time.sleep(50)").unwrap();
    let took = begin.elapsed();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(stderr.contains("time limit of 2 seconds"), "{stderr}");
    assert!(took >= Duration::from_secs(2), "{took:?}");
    assert!(took < Duration::from_secs(20), "{took:?}");
}
