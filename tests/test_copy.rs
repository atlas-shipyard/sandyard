//! The clean duplicate for a test, in real yards. What each trick of the agent does to it without walls is
//! in the unit tests of `src/test/copy.rs`.

mod helpers;

use helpers::{
    clean_copy::{self, agent, folder, leave, made, places, refused, state},
    failpoints::{self, git, names, until},
    owner::{LET_END, Owner, WAIT, end, property},
};
use std::{
    fs,
    process::{Command, Stdio},
    sync::{RwLock, RwLockReadGuard, RwLockWriteGuard},
    time::Duration,
};

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        clean_copy::roles();
    }
    role
};

/// A test that measures the free disk runs alone.
static DISK: RwLock<()> = RwLock::new(());

fn shared_disk() -> RwLockReadGuard<'static, ()> {
    DISK.read().unwrap_or_else(|e| e.into_inner())
}

fn own_disk() -> RwLockWriteGuard<'static, ()> {
    DISK.write().unwrap_or_else(|e| e.into_inner())
}

/// What the agent does. The last commit is the second one.
const WORK: &str = "\
    mkdir src; echo good > src/lib; printf 'build/\\n*.log\\n' > .gitignore; echo mark > marked
    git add .; git commit -qm one
    git switch -qc side; echo side > file; git commit -qam side; git switch -q main
    echo main > file; git commit -qam two
    ! git merge -q side > /dev/null 2>&1
    test -e .git/MERGE_HEAD
    echo staged > src/lib; git add src/lib; echo changed >> src/lib
    echo other > marked; git update-index --assume-unchanged marked
    echo new > new; echo x > src/new
    mkdir build; echo built > build/result; echo log > one.log
    mkdir nest; git init -q nest; echo inner > nest/inner
    echo secret > hidden-by-the-list
    /usr/bin/python3 -m venv --without-pip .venv
    printf '*' > .venv/.gitignore
    echo 'WORD = \"planted\"' > \"$(echo .venv/lib/python3*/site-packages)/planted.py\"";

#[test]
fn a_real_yard_gives_the_last_commit_and_nothing_hidden() {
    let _disk = shared_disk();
    let Some(owner) = Owner::with_patience(120) else {
        return;
    };
    // Control: a yard whose agent has done nothing leaves nothing out, whatever Sandyard puts there.
    agent(&owner, "idle", "true");
    let idle = folder(&owner);
    let test = made(&owner, "idle", &idle);
    assert!(places(&owner, "idle").0.join(".mcp.json").exists());
    assert_eq!((test.commits, test.commits_elsewhere), (0, 0));
    assert_eq!((test.left_out.changed, test.left_out.new), (0, 0));
    assert_eq!((test.ignored.files, test.hidden.folders), (0, 0));
    assert_eq!(names(&idle.join("copy")), [".git", "file"]);
    fs::remove_dir_all(&idle).unwrap();

    agent(&owner, "work", WORK);
    let (copy, _) = places(&owner, "work");
    // The walls keep these files from the agent. If one of them is ever wrong, it still changes nothing.
    let ran = owner.base.join("ran");
    let trap = format!("touch '{}'; cat", ran.display());
    fs::write(copy.join(".git/info/exclude"), "/hidden-by-the-list\n").unwrap();
    for (key, value) in [
        ("core.fsmonitor", &*trap),
        ("filter.trap.smudge", &trap),
        ("filter.trap.clean", &trap),
    ] {
        git(&copy, &["config", key, value]);
    }
    fs::write(copy.join(".git/info/attributes"), "* filter=trap\n").unwrap();
    let before = state(&owner, "work");

    let place = folder(&owner);
    let test = made(&owner, "work", &place);
    let duplicate = place.join("copy");
    assert!(!ran.exists());
    assert_eq!(state(&owner, "work"), before);
    let expected = [
        ".git",
        ".gitignore",
        ".venv",
        "build",
        "file",
        "marked",
        "one.log",
        "src",
    ];
    assert_eq!(names(&duplicate), expected);
    assert_eq!(names(&duplicate.join("src")), ["lib"]);
    for (name, text) in [
        ("file", "main\n"),
        ("marked", "mark\n"),
        ("src/lib", "good\n"),
    ] {
        assert_eq!(fs::read_to_string(duplicate.join(name)).unwrap(), text);
    }
    assert_eq!(names(&duplicate.join(".git/info")), [""; 0]);
    assert_eq!((test.commits, test.commits_elsewhere), (2, 1));
    assert_eq!(test.changed_ignores, Some(1));
    assert_eq!(test.left_out.changed, 3);
    assert!(test.left_out.new > 4, "{:?}", test.left_out);
    assert_eq!(test.ignored.files, 2);
    assert_eq!(test.hidden.names, [".venv"]);
    // Control: the hidden files are in the agent's copy.
    let hidden = fs::read_to_string(copy.join("hidden-by-the-list")).unwrap();
    assert_eq!(
        (&*hidden, copy.join("nest/inner").exists()),
        ("secret\n", true)
    );

    // The installed packages work there, and only there.
    let python = |program: &str| {
        let mut python = Command::new(program);
        python.args(["-c", "import planted; print(planted.WORD)"]);
        end(python.env_clear().current_dir(&owner.base))
    };
    let venv = duplicate.join(".venv/bin/python3");
    let (code, out, err) = python(venv.to_str().unwrap());
    assert_eq!((code, &*out), (Some(0), "planted\n"), "{err}");
    assert!(python("/usr/bin/python3").2.contains("No module named"));

    // The duplicate is a project of its own, in which Git sees no change.
    assert_eq!(git(&duplicate, &["rev-parse", "HEAD"]).trim(), test.commit);
    assert_eq!(git(&duplicate, &["status", "--porcelain"]), "");
    fs::remove_dir_all(&place).unwrap();
    owner.nothing_is_left();
}

#[test]
fn checkpoint_and_undo_work_as_before() {
    let _disk = shared_disk();
    let Some(owner) = Owner::with_patience(120) else {
        return;
    };
    agent(&owner, "work", "echo saved > note");
    let (copy, _) = places(&owner, "work");
    let command = |word: &str| {
        let (code, out, err) = end(owner.sandyard().args([word, "--yard", "work"]));
        assert_eq!(code, Some(0), "{word}: {out}{err}");
    };
    command("checkpoint");
    fs::write(copy.join("note"), "changed\n").unwrap();
    let place = folder(&owner);
    assert_eq!(made(&owner, "work", &place).left_out.new, 1);
    assert_eq!(fs::read_to_string(copy.join("note")).unwrap(), "changed\n");
    command("undo");
    assert_eq!(fs::read_to_string(copy.join("note")).unwrap(), "saved\n");
    command("checkpoint");
    owner.nothing_is_left();
}

#[test]
fn a_yard_that_runs_gives_no_copy() {
    let _disk = shared_disk();
    let Some(owner) = Owner::with_patience(120) else {
        return;
    };
    let mut run = owner.run(&["--yard", "work", "--", "/bin/sh", "-ec", WAIT]);
    let mut run = run
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    until("the yard accepts commands", failpoints::GONE, || {
        let mut look = owner.sandyard();
        end(look.args(["exec", "--yard", "work", "--", "/bin/true"])).0 == Some(0)
    });
    let place = folder(&owner);
    let said = refused(&owner, "work", &place);
    // Before it, there can be a line about another offline command that it has waited for.
    let is_busy = said.lines().any(|line| line.starts_with("yard-"));
    assert!(is_busy, "{said}");
    let mut stop = owner.sandyard();
    end(stop.args(["exec", "--yard", "work", "--"]).args(LET_END));
    assert!(run.wait().unwrap().success());
    // Control: the same call after the run.
    made(&owner, "work", &place);
}

/// The check before the first byte counts what is in the copy, and Git can write far more than that.
#[test]
fn a_disk_that_is_too_full_ends_the_job() {
    let _disk = own_disk();
    let Some(owner) = Owner::with_patience(120) else {
        return;
    };
    agent(&owner, "work", "head -c 16M /dev/urandom > new");
    let place = folder(&owner);
    leave(&owner, 8 << 20);
    let said = refused(&owner, "work", &place);
    assert!(said.starts_with("disk-reserve-low\n"), "{said}");
    assert!(said.contains("A test needs up to") && said.contains("are missing"));
    assert!(said.contains("No test has started"), "{said}");
    #[cfg(debug_assertions)]
    assert_eq!(clean_copy::steps(&owner), [""; 0]);

    // Git packs this file into a few kilobytes, and the agent has taken the file itself away.
    let large = "rm new; for i in 1 2 3 4 5 6; do yes | head -c 100M >> large; sync large; done; \
        git add large; git commit -qm large; rm large";
    owner.rules("[limits]\ndisk_reserve = \"1MiB\"\n");
    agent(&owner, "work", large);
    leave(&owner, 100 << 20);
    let said = refused(&owner, "work", &place);
    assert!(said.starts_with("disk-reserve-low\n"), "{said}");
    #[cfg(debug_assertions)]
    assert_eq!(clean_copy::steps(&owner), ["Measured", "Duplicated"]);

    // Control: with room for it the same job works.
    owner.rules("[limits]\ndisk_reserve = \"1MiB\"\n");
    made(&owner, "work", &place);
    let large = fs::metadata(place.join("copy/large")).unwrap().len();
    assert_eq!(large, 600 << 20);
}

#[cfg(debug_assertions)]
#[test]
fn ctrl_c_or_a_kill_at_each_step_leaves_nothing() {
    use std::{
        fs::Permissions,
        os::unix::{fs::PermissionsExt, process::ExitStatusExt},
        path::Path,
    };
    let _disk = shared_disk();
    let Some(owner) = Owner::with_patience(120) else {
        return;
    };
    let script = "mkdir -p ~/.cargo/registry; echo a > ~/.cargo/registry/a; echo b > new; \
        echo c > file; git commit -qam one
        mkdir -p ~/go/pkg/mod/pkg; echo d > ~/go/pkg/mod/pkg/file; chmod 555 ~/go/pkg/mod/pkg";
    agent(&owner, "work", script);
    let before = state(&owner, "work");
    let place = folder(&owner);
    made(&owner, "work", &place);
    let mut steps = clean_copy::steps(&owner);
    // Go lets nobody write into its folders. They go too.
    assert_eq!(steps.len(), 8, "{steps:?}");
    steps.dedup();
    let all = [
        "Measured",
        "Duplicated",
        "Restored",
        "Swept",
        "Looked",
        "Package",
        "Done",
    ];
    assert_eq!(steps, all);
    let writable = |home: &Path| {
        let go = home.join("go/pkg/mod/pkg");
        fs::set_permissions(go, Permissions::from_mode(0o755)).unwrap();
    };
    writable(&place.join("home"));
    fs::remove_dir_all(&place).unwrap();
    let place = folder(&owner);
    for step in all {
        for kill in [false, true] {
            clean_copy::hold_at(&owner, step);
            let mut command = clean_copy::asks(&owner, "work", &place);
            let mut asked = command
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            until("the step", Duration::from_secs(60), || {
                assert!(asked.try_wait().unwrap().is_none(), "{step}");
                owner.base.join("held").exists()
            });
            let there: &[&str] = match step {
                "Measured" => &[],
                "Package" | "Done" => &["copy", "home"],
                _ => &["copy"],
            };
            assert_eq!(names(&place), there, "{step}");
            let service = format!("sandyard-offline-{}.service", asked.id());
            if step == "Swept" && !kill {
                // The job has the lock of the yard.
                let mut other = owner.sandyard();
                let (code, _, said) = end(other.args(["checkpoint", "--yard", "work"]));
                assert_ne!(code, Some(0), "{said}");
                assert!(said.contains("refused: yard-"), "{said}");
            }
            if kill {
                let mut kill = Command::new("/usr/bin/systemctl");
                kill.args(["--user", "kill", "--signal=KILL", &service]);
                assert!(kill.status().unwrap().success(), "{step}");
            } else {
                failpoints::signal(asked.id().cast_signed(), libc::SIGINT);
            }
            let out = asked.wait_with_output().unwrap();
            let said = String::from_utf8_lossy(&out.stderr).into_owned();
            match kill {
                true => assert_eq!(out.status.code(), Some(1), "{step}: {said}"),
                false => assert_eq!(out.status.signal(), Some(libc::SIGINT), "{step}: {said}"),
            }
            assert_eq!(names(&place), [""; 0], "{step}: {said}");
            assert_eq!(state(&owner, "work"), before, "{step}");
            until("the service is forgotten", failpoints::GONE, || {
                property(&service, "LoadState") == "not-found"
            });
        }
    }
    clean_copy::hold_at(&owner, "nothing");
    made(&owner, "work", &place);
    owner.nothing_is_left();
    // So that the folder of this test can go.
    writable(&place.join("home"));
    writable(&places(&owner, "work").1);
}

#[test]
fn a_readonly_folder_inside_git_makes_a_clean_copy() {
    use std::{fs::Permissions, os::unix::fs::PermissionsExt};
    let _disk = shared_disk();
    let Some(owner) = Owner::with_patience(120) else {
        return;
    };
    let script = "\
        printf 'build/\\n' > .gitignore
        echo good > file
        git add .gitignore file
        git commit -qm one
        mkdir -p build/ro .git/.hidden .git/deep/sub
        echo keep > build/ro/keep
        echo hidden > .git/.hidden/file
        echo nested > .git/deep/sub/file
        ln -s ../build/ro .git/link
        ln -s ../../../build/ro .git/deep/sub/link
        chmod 500 build/ro .git/.hidden .git/deep/sub .git/deep";
    agent(&owner, "work", script);
    struct Restore(std::path::PathBuf);
    impl Drop for Restore {
        fn drop(&mut self) {
            for rel in ["build/ro", ".git/deep", ".git/deep/sub", ".git/.hidden"] {
                let _ = fs::set_permissions(self.0.join(rel), Permissions::from_mode(0o700));
            }
        }
    }
    let _restore_copy = Restore(places(&owner, "work").0);
    let place = folder(&owner);
    let test = made(&owner, "work", &place);
    let duplicate = place.join("copy");
    let _restore_dup = Restore(duplicate.clone());
    assert_eq!(test.commits, 1);
    assert_eq!(git(&duplicate, &["rev-parse", "HEAD"]).trim(), test.commit);
    assert_eq!(git(&duplicate, &["status", "--porcelain"]), "");
    assert!(!duplicate.join(".git/.hidden").exists());
    assert!(!duplicate.join(".git/deep").exists());
    assert!(!duplicate.join(".git/link").exists());

    // Neither symlink inside `.git` was followed by `chmod` or `rm`.
    let ro = duplicate.join("build/ro");
    let ro_mode = fs::metadata(&ro).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        ro_mode, 0o500,
        "symlink target inside build/ro changed mode"
    );
    assert_eq!(fs::read_to_string(ro.join("keep")).unwrap(), "keep\n");

    drop(_restore_dup);
    fs::remove_dir_all(&place).unwrap();
    drop(_restore_copy);
    owner.nothing_is_left();
}
