//! All parts together: what happens where the commands meet. Each part has its own tests as well.

mod helpers;

use helpers::{
    failpoints::{self, ASK, GONE, Lab, git, may_flood, names, outside, skipped, until},
    owner::{Owner, end, property, wait, words},
    terminal::Window,
};
use sandyard::{
    log::read_run_log,
    supervisor::Step,
    types::*,
    yards::{read_copy_metadata, try_lock_yard},
};
use std::{
    ffi::OsString,
    fs::{self, File},
    io::{self, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        failpoints::roles();
    }
    role
};

const REFUSED: &str = "sandyard: refused: ";
/// Where the command leaves its mark, seen from the yard and from outside.
const MARK: &str = "touch ~/ran";
const ANOTHER_YARD: &str =
    "yard-1 is in use, so this is a new yard with a home and sign-ins of its own.\n";
const INSTALLED: &str = "/usr/lib/sandyard";
const AGENTS: [(&str, &str); 2] = [
    ("claude", ".claude/.credentials.json"),
    ("codex", ".codex/auth.json"),
];

/// A command of the owner that must work. Returns what it says.
fn sandyard(owner: &Owner, words: &[&str]) -> String {
    let (code, out, err) = end(owner.sandyard().args(words));
    println!("$ sandyard {}\n{out}{err}", words.join(" "));
    assert_eq!(code, Some(0), "{words:?}");
    out
}

/// A run that must come to its end. Returns its output and its messages.
#[track_caller]
fn works(command: &mut Command) -> (String, String) {
    let (code, out, err) = end(command);
    assert_eq!(code, Some(0), "{out}{err}");
    (out, err)
}

/// A command of the owner that must be refused for this reason.
#[track_caller]
fn refuses(command: &mut Command, code: &str) -> String {
    let (exit, out, err) = end(command);
    assert_eq!(exit, Some(REFUSAL_EXIT_CODE), "{out}{err}");
    let (_, reason) = err.split_once(REFUSED).expect(&err);
    assert!(reason.starts_with(&format!("{code}\n")), "{err}");
    reason.to_owned()
}

fn project(owner: &Lab) -> PathBuf {
    owner.base.join("project")
}

fn head(project: &Path) -> String {
    git(project, &["rev-parse", "HEAD"]).trim().to_owned()
}

/// The owner commits a file.
fn commit(owner: &Lab, name: &str, text: &str) -> String {
    let project = project(owner);
    fs::write(project.join(name), text).unwrap();
    git(&project, &["add", name]);
    git(&project, &["commit", "-qm", &format!("Owner: {name}")]);
    head(&project)
}

/// The note of the only copy in a yard.
fn note(owner: &Owner, yard: &str) -> CopyMetadata {
    let yard = owner.paths().yards_dir.join(yard);
    let mut notes = names(&yard).into_iter();
    let name = notes.find(|name| name.starts_with("copy-") && name.ends_with(".json"));
    read_copy_metadata(&yard.join(name.unwrap())).unwrap()
}

/// Asks the whole computer, and not only Sandyard: no process that has anything of this owner in its
/// command, its environment or its mounts, no service that does, and no yard that is still locked.
/// Without a process, there is also no port and no mount.
fn nothing_runs(owner: &Lab) {
    let mine = owner.base.to_str().unwrap();
    let has = |pid: &str| {
        let part = |name| fs::read(format!("/proc/{pid}/{name}")).unwrap_or_default();
        ["cmdline", "environ", "mountinfo"]
            .into_iter()
            .any(|name| String::from_utf8_lossy(&part(name)).contains(mine))
    };
    let processes = || {
        let all = names(Path::new("/proc")).into_iter();
        let all = all.filter(|name| name.parse::<u32>().is_ok() && has(name));
        all.map(|pid| {
            let line = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            format!(
                "{pid} {}",
                String::from_utf8_lossy(&line).replace('\0', " ")
            )
        })
        .collect::<Vec<_>>()
    };
    let services = || {
        let mut show = Command::new("/usr/bin/systemctl");
        show.args([
            "--user",
            "show",
            "--all",
            "-p",
            "Id,ExecStart",
            "sandyard-*",
        ]);
        let all = String::from_utf8(show.output().unwrap().stdout).unwrap();
        let all = all.split("\n\n").filter(|unit| unit.contains(mine));
        all.map(str::to_owned).collect::<Vec<_>>()
    };
    let begin = Instant::now();
    loop {
        let left = [processes(), services()].concat();
        if left.is_empty() {
            break;
        }
        assert!(begin.elapsed() < GONE, "{left:#?}");
        std::thread::sleep(Duration::from_millis(20));
    }
    for yard in owner.yards().iter().filter(|name| *name != ".lock") {
        until(&format!("the lock of {yard} is free"), GONE, || {
            try_lock_yard(&owner.paths().yards_dir.join(yard)).is_ok()
        });
    }
}

/// What a command leaves only while it works. The next one has put it away.
fn no_temporary_files(owner: &Lab) {
    let paths = owner.paths();
    let is_rest = |name: &String| name.starts_with('.') && name != ".lock";
    let mut left: Vec<_> = owner.run_files();
    for dir in [&paths.yards_dir, &paths.reviews_dir] {
        left.extend(names(dir).into_iter().filter(is_rest));
    }
    for yard in owner.yards() {
        let there = names(&paths.yards_dir.join(yard)).into_iter();
        // An unfinished copy has a second dot in its name, or a kind of its own.
        let kinds = [".json", ".admitted", ".looked"];
        let known = |name: &str| kinds.iter().any(|kind| name.ends_with(kind));
        let half = |name: &String| name.starts_with("copy-") && name.contains('.') && !known(name);
        left.extend(there.filter(|name| is_rest(name) || half(name)));
    }
    assert_eq!(left, [""; 0]);
}

// ---------------------------------------------------------------------------
// Each protection
// ---------------------------------------------------------------------------

/// The same command, started by another program that takes one protection away. Only the launcher
/// feels it: systemd starts the service. So if the launcher did not look, the command would run.
fn behind(front: &[OsString], command: &Command) -> Command {
    let mut all = Command::new(&front[0]);
    all.args(&front[1..]).args(["/usr/bin/env", "-i"]);
    for (name, value) in command.get_envs() {
        let mut word = name.to_owned();
        word.push("=");
        word.push(value.unwrap());
        all.arg(word);
    }
    all.arg(command.get_program()).args(command.get_args());
    all.current_dir(command.get_current_dir().unwrap());
    all.stdin(Stdio::null());
    all
}

/// Shows the launcher `file` in the place of `target`. This needs the administrator, so it works
/// only on GitHub.
fn exchanged(file: &Path, target: &str) -> Vec<OsString> {
    let script = "mount --bind \"$1\" \"$2\" && shift 2 && exec \"$@\"";
    let mut front = words_of("/usr/bin/sudo -n /usr/bin/unshare --mount /bin/sh -c");
    front.extend([script.into(), "sh".into(), file.into(), target.into()]);
    front.extend(as_the_owner());
    front
}

fn words_of(line: &str) -> Vec<OsString> {
    line.split(' ').map(OsString::from).collect()
}

fn as_the_owner() -> Vec<OsString> {
    // SAFETY: neither call takes anything or can fail.
    let (user, group) = unsafe { (libc::getuid(), libc::getgid()) };
    words_of(&format!(
        "/usr/bin/setpriv --reuid={user} --regid={group} --init-groups"
    ))
}

#[test]
fn without_any_one_of_the_protections_the_command_never_runs() {
    let Some(owner) = Owner::new() else { return };
    let mark = owner.home("yard-1").join("ran");
    let script = owner.script(MARK);
    let runs_behind = |front: &[OsString]| {
        let (code, _, err) = end(&mut behind(front, &script));
        assert_eq!(code, Some(0), "{err}");
        // The control: the command leaves its mark, and there is nothing else to prevent it.
        fs::remove_file(&mark).unwrap();
    };
    let refuses_behind = |front: &[OsString], missing: &str, reason: &str| {
        let before = owner.runs();
        let (code, out, err) = end(&mut behind(front, &script));
        println!("{err}");
        assert!(!mark.exists(), "the command ran without {missing}");
        assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""));
        let first = missing.split(", ").next().unwrap();
        let start = format!(
            "{REFUSED}missing-protection\nThese checks of this computer failed: {missing}. {first}: failed\n"
        );
        assert!(err.starts_with(&start), "{err}");
        assert!(err.contains(reason), "{reason}: {err}");
        assert_eq!(owner.runs(), before);
        owner.nothing_is_left();
        assert_eq!(owner.yards(), ["yard-1"]);
    };
    let plain = words_of("/usr/bin/env");
    runs_behind(&plain);

    let without = |call: &str| {
        let mut front = words_of("/usr/bin/systemd-run --user --pipe --wait --quiet --collect");
        front.push(
            format!(
                "--working-directory={}",
                owner.base.join("project").display()
            )
            .into(),
        );
        let filter = format!("-p SystemCallFilter=~{call} -p SystemCallErrorNumber=EPERM");
        front.extend(words_of(&filter));
        front
    };
    // Behind such a front, Ubuntu's rule gives the helper no rights, so it cannot start either.
    let on_ubuntu = Path::new(INSTALLED).exists();
    if !on_ubuntu {
        // The control: without a call that nobody needs, everything works.
        runs_behind(&without("acct"));
    }
    let missing = match on_ubuntu {
        true => "kernel, bubblewrap, nono",
        false => "kernel, nono",
    };
    let reason = "The kernel has no usable Landlock";
    refuses_behind(&without("landlock_create_ruleset"), missing, reason);

    owner.rules("[limits]\ndisk_reserve = \"1000000GB\"\n");
    refuses_behind(&plain, "disk-reserve", "Keep at least 1024000000 MiB");
    owner.rules("");

    let refusal = "#!/bin/sh\necho 'planted wall refusal' >&2\nexit 125\n";
    let wall = owner.program("wall", refusal);
    let missing = "bubblewrap, nono";
    let has_admin = on_ubuntu || std::env::var_os("GITHUB_ACTIONS").is_some();
    if has_admin {
        // The control: the launcher behind it has every right that it needs.
        let same = Path::new("/usr/bin/true");
        runs_behind(&exchanged(same, "/usr/bin/true"));
    }
    if on_ubuntu {
        let nono = owner.program("nono", "not nono");
        for (file, target, missing, reason) in [
            // Ubuntu's rule for the helper holds for the planted one too, so its shell cannot start.
            (
                &wall,
                "/usr/lib/sandyard/sandyard-wall",
                missing,
                "ended before it handed over its port. /bin/sh: ",
            ),
            // The way to nono may not lead over a mount, so its checksum is never reached.
            (
                &nono,
                "/usr/lib/sandyard/nono",
                "nono",
                "is not nono 0.83.0: it is a link or cannot be opened",
            ),
        ] {
            refuses_behind(&exchanged(file, target), missing, reason);
        }
    } else {
        let bin = owner.base.join("bin");
        fs::rename(bin.join("sandyard-wall"), owner.base.join("saved")).unwrap();
        fs::rename(&wall, bin.join("sandyard-wall")).unwrap();
        refuses_behind(&plain, missing, "planted wall refusal");
        fs::rename(owner.base.join("saved"), bin.join("sandyard-wall")).unwrap();

        // The check and the start look in the same places, and the `PATH` of the owner is none.
        fs::remove_file(bin.join("nono")).unwrap();
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/nono");
        assert!(target.join("nono").exists(), "the control failed");
        let path = format!("{}:/usr/bin:/bin", target.display());
        let reason = "nono is not installed. It must be one of these files: ";
        let (code, _, err) = end(owner.script(MARK).env("PATH", &path));
        assert_eq!(code, Some(REFUSAL_EXIT_CODE));
        assert!(err.contains("These checks of this computer failed: nono. nono: failed"));
        assert!(err.contains(reason), "{err}");
        let (code, out, _) = end(owner.sandyard().arg("check").env("PATH", &path));
        assert_eq!(code, Some(REFUSAL_EXIT_CODE));
        assert_eq!(out.matches(": failed").count(), 1, "{out}");
        assert!(out.contains(&format!("nono: failed\n  {reason}")), "{out}");
        assert!(!mark.exists());

        // One byte more, in the right place and with the right name.
        let changed = bin.join("nono");
        let mut newer = fs::read(target.join("nono")).unwrap();
        newer.push(b'x');
        let mode = fs::metadata(target.join("nono"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        helpers::write(&changed, &newer, mode);
        refuses_behind(&plain, "nono", "is not nono 0.83.0: its checksum is ");
        fs::remove_file(&changed).unwrap();
        fs::hard_link(target.join("nono"), &changed).unwrap();
        assert_eq!(end(owner.sandyard().arg("check")).0, Some(0));
    }

    if has_admin {
        let empty = owner.base.join("empty");
        fs::create_dir(&empty).unwrap();
        let debian12 = owner.program("os", "ID=debian\nVERSION_ID=12\n");
        let debian12_front = exchanged(&debian12, "/etc/os-release");
        let unsupported = format!("Unsupported system debian 12 ({}).", std::env::consts::ARCH);
        for (file, target, missing, reason) in [
            (
                &owner.program("git", "#!/bin/sh\necho git version 2.42.9\n"),
                "/usr/bin/git",
                "git",
                "2.42.9",
            ),
            // The sentence depends on whether the yard of another test runs at the same time.
            (
                &empty,
                "/sys/fs/cgroup",
                "limits, shared-limit",
                "limits: failed",
            ),
        ] {
            refuses_behind(&exchanged(file, target), missing, reason);
        }
        let mut chk = owner.sandyard();
        chk.arg("check");
        let mut chkj = owner.sandyard();
        chkj.args(["check", "--json"]);
        let dry = owner.run(&["--dry-run", "--", "/bin/true"]);
        if cfg!(target_arch = "x86_64") {
            // PC parity check: on an unsupported x86-64 OS (Debian 12), `check`, `check --json`,
            // `run --dry-run`, and `run claude` keep the exact answers of the base.
            refuses_behind(&debian12_front, "system", &unsupported);
            let (code, out, err) = end(&mut behind(&debian12_front, &chk));
            assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
            assert!(out.starts_with("system: failed\n"), "{out}");
            assert!(out.contains(&unsupported), "{out}");
            assert!(out.contains("disk-reserve: "), "{out}");

            let (code, out, err) = end(&mut behind(&debian12_front, &chkj));
            assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
            let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(parsed["error"]["code"], "failed-check", "{out}");
            assert_eq!(
                parsed["data"]["checks"].as_array().unwrap().len(),
                ProbeKind::ALL_REQUIRED.len(),
                "{out}"
            );

            let (code, out, err) = end(&mut behind(&debian12_front, &dry));
            assert_eq!(code, Some(0), "{out}{err}");
            assert!(out.starts_with("Preview of "), "{out}");
        } else {
            // Every other processor is refused before the first check, and nothing runs.
            let before = owner.runs();
            let start = format!("unsupported-system\n{unsupported}");
            for command in [&chk, &dry, &script] {
                let mut command = behind(&debian12_front, command);
                let said = refuses(&mut command, "unsupported-system");
                assert!(said.starts_with(&start), "{said}");
            }
            let (code, out, err) = end(&mut behind(&debian12_front, &chkj));
            assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
            let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(parsed["error"]["code"], "unsupported-system", "{out}");
            let message = parsed["error"]["message"].as_str().unwrap();
            assert!(message.starts_with(&unsupported), "{out}");
            assert!(parsed["data"].is_null(), "{out}");
            assert!(!mark.exists(), "the command ran on an unsupported system");
            assert_eq!(owner.runs(), before);
            owner.nothing_is_left();
            assert_eq!(owner.yards(), ["yard-1"]);
        }
        // Only the shared limit. The kernel has its file as long as another yard runs. Both checks
        // start a service below this limit, so both say it.
        let other = Owner::new().unwrap();
        let mut waits = Talk::new(&mut other.script(ECHO));
        waits.says("ready");
        let slice = property("sandyard.slice", "ControlGroup");
        let limit = format!("/sys/fs/cgroup{slice}/memory.max");
        assert_ne!(fs::read_to_string(&limit).unwrap(), "max\n");
        let file = owner.program("limit", "max\n");
        let missing = "limits, shared-limit";
        let reason = "limits: failed\n  Shared memory.max must be";
        refuses_behind(&exchanged(&file, &limit), missing, reason);
        // The control: the same file with the right number.
        fs::copy(&limit, &file).unwrap();
        runs_behind(&exchanged(&file, &limit));
        drop(waits);

        if on_ubuntu {
            // After an update of Sandyard, and before `sandyard setup`: the installed helper or
            // rule is an old one that still works. Nothing may use it, also no command that only
            // looks.
            let no_other_command = |front: &[OsString], reason: &str| {
                for (words, code) in [
                    (&["diff"][..], "missing-protection"),
                    (&["delete"], "work-unknown"),
                    (&["delete", "--dry-run"], "work-unknown"),
                ] {
                    let mut command = owner.sandyard();
                    let said = refuses(&mut behind(front, command.args(words)), code);
                    assert!(said.contains(reason), "{words:?}: {said}");
                    assert!(said.contains("Run `sandyard setup`."), "{words:?}: {said}");
                }
            };
            let missing = "bubblewrap, nono";
            let shipped = owner.base.join("bin/sandyard-wall");
            let mut newer = fs::read(&shipped).unwrap();
            newer.push(0);
            fs::rename(&shipped, owner.base.join("saved")).unwrap();
            let mode = fs::metadata(owner.base.join("saved"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            helpers::write(&shipped, &newer, mode);
            let reason = "The installed wall helper does not match this version of Sandyard.";
            refuses_behind(&plain, missing, reason);
            no_other_command(&plain, reason);
            fs::rename(owner.base.join("saved"), &shipped).unwrap();
            let rule = Path::new("/etc/apparmor.d/sandyard");
            let mut old = fs::read_to_string(rule).unwrap();
            old += "# An older one.\n";
            let old = exchanged(&owner.program("rule", &old), rule.to_str().unwrap());
            let reason = "The installed AppArmor rule is missing or outdated.";
            refuses_behind(&old, missing, reason);
            no_other_command(&old, reason);
            // The control: with the right ones, the review works.
            assert!(sandyard(&owner, &["diff"]).starts_with("No new commits\n"));
        }

        let mut alone = words_of("/usr/bin/sudo -n /usr/bin/unshare --net");
        alone.extend(as_the_owner());
        refuses_behind(&alone, "own-addresses", "found no addresses");
    } else {
        skipped("system, git, the limits and the own addresses need the administrator of GitHub");
    }
    // Everything is there again.
    runs_behind(&plain);
}

// ---------------------------------------------------------------------------
// Nothing is left
// ---------------------------------------------------------------------------

/// The first start of a yard is in `tests/leftovers.rs`, and the steps of an update are in
/// `tests/update.rs`. This is every start after that, with new commits of the owner each time.
#[test]
fn a_later_start_that_ends_after_any_step_leaves_nothing() {
    let Some(owner) = Owner::with_patience(60) else {
        return;
    };
    let work = "echo work > work; git add work; git commit -qm Work";
    works(&mut owner.script(work));
    for (number, (how, step)) in [
        ("fail", Step::Lock),
        ("kill", Step::Copy),
        ("fail", Step::Folders),
        ("kill", Step::Helper),
        ("fail", Step::Filter),
        ("kill", Step::Checked),
        ("fail", Step::Record),
        ("kill", Step::Started),
        ("fail", Step::Kept),
    ]
    .into_iter()
    .enumerate()
    {
        println!("{how} {step:?}");
        let tip = commit(&owner, "file", &format!("{number}\n"));
        owner.fail(&format!("{how} {step:?}"));
        let (code, _, err) = end(&mut owner.script("sleep 600"));
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
        nothing_runs(&owner);
        assert_eq!(owner.yards(), ["yard-1"]);

        owner.fail("");
        let (code, out, err) = end(&mut owner.script("cat work file"));
        assert_eq!((code, out), (Some(0), format!("work\n{number}\n")), "{err}");
        assert_eq!(note(&owner, "yard-1").base_commit, tip);
        no_temporary_files(&owner);
    }
    // The control: without an error, the same script goes on until somebody ends it.
    let mut run = Talk::new(&mut owner.script(ECHO));
    run.says("ready");
    sandyard(&owner, &["stop"]);
    assert_eq!(run.end().0, Some(REFUSAL_EXIT_CODE));
    nothing_runs(&owner);
}

/// Git reads a huge file in the yard for minutes here, and the owner ends the command. Then the
/// service ends too, whatever was killed, and the yard is free at once.
#[test]
fn a_command_that_ends_takes_git_in_the_yard_along() {
    if !may_flood() {
        return skipped("Git reads 160 GiB of zeros in this test");
    }
    let Some(owner) = Owner::new() else { return };
    // Git notes only the last 32 bits of a size, so it has to read the file to see a change. The
    // file is a hole and takes no room.
    let (size, hole) = (1 << 20, (1 << 20) + (40_u64 << 32));
    let mut run = owner.script(&format!(
        "head -c {size} /dev/urandom > big; git add big; git commit -qm Big; truncate -s {hole} big
         exit 7"
    ));
    let send = |pid: i32, signal| {
        // SAFETY: takes plain numbers. The test has started this process and has not collected it.
        assert_eq!(unsafe { libc::kill(pid, signal) }, 0);
    };
    let held = || try_lock_yard(&owner.paths().yards_dir.join("yard-1")).is_err();
    // Other tests read their copies at the same time, so only the service of this command counts.
    let reads_now = |command: u32| {
        let service = format!("/sandyard-offline-{command}.service");
        names(Path::new("/proc")).iter().any(|pid| {
            let group = fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
            let line = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            let line = String::from_utf8_lossy(&line).replace('\0', " ");
            // Git gets this setting only for a copy, and the launcher also asks the owner's project.
            line.starts_with("/usr/bin/git ")
                && group.contains(&service)
                && line.contains("core.bigFileThreshold")
                && line.contains(" status ")
        })
    };
    let words_of_the_end = |child| words(wait(child));
    let reads = |command: &mut Command| {
        let command = command.stdin(Stdio::null());
        let command = command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let child = command.spawn().unwrap();
        until("Git reads the copy", GONE, || reads_now(child.id()));
        assert!(held());
        child
    };
    let begin = |words: &[&str]| reads(owner.sandyard().args(words));
    // The report after the run reads it too. Ctrl-C ends the report and not the code of the run.
    let child = reads(&mut run);
    send(child.id() as i32, libc::SIGINT);
    let (code, _, err) = words_of_the_end(child);
    assert_eq!(code, Some(7), "{err}");
    let ended = "\nThere is no short report. You have ended it. To see the work in the yard:";
    assert!(err.contains(ended), "{err}");
    nothing_runs(&owner);
    let unfinished = |name: &String| name.starts_with(".handover");
    let kept = names(&owner.paths().reviews_dir);
    assert!(!kept.iter().any(unfinished), "{kept:?}");
    let mut child = reads(&mut owner.script("true"));
    send(child.id() as i32, libc::SIGKILL);
    child.wait().unwrap();
    nothing_runs(&owner);
    let starter = |child: &Child| {
        // `diff` starts it in a thread of its own, and each thread has its own children.
        let tasks = format!("/proc/{}/task", child.id());
        let of_a_thread =
            |task| fs::read_to_string(format!("{tasks}/{task}/children")).unwrap_or_default();
        let all: String = names(Path::new(&tasks)).iter().map(of_a_thread).collect();
        let [pid] = all.split_whitespace().collect::<Vec<_>>()[..] else {
            panic!("{all:?}")
        };
        let name = fs::read_to_string(format!("/proc/{pid}/comm")).unwrap();
        assert_eq!(name, "systemd-run\n");
        pid.parse::<i32>().unwrap()
    };
    for words in [
        &["diff"][..],
        &["delete"],
        &["delete", "--force"],
        &["delete", "--dry-run"],
    ] {
        for (of_the_starter, signal) in [
            (false, libc::SIGINT),
            (false, libc::SIGHUP),
            (false, libc::SIGKILL),
            (true, libc::SIGKILL),
        ] {
            // Then this command goes on, and deletes the yard as it was told.
            if of_the_starter && words.contains(&"--force") {
                continue;
            }
            let mut child = begin(words);
            let pid = match of_the_starter {
                true => starter(&child),
                false => child.id() as i32,
            };
            let since = Instant::now();
            send(pid, signal);
            until("the yard is free", GONE, || !held());
            let free = since.elapsed();
            let status = child.wait().unwrap();
            nothing_runs(&owner);
            let whole = since.elapsed();
            println!("{words:?}, {signal} to {of_the_starter}: free {free:?}, ended {whole:?}");
            assert!(whole < Duration::from_secs(4), "{words:?}: {whole:?}");
            assert_ne!(status.code(), Some(0));
            assert_eq!(owner.yards(), ["yard-1"]);
        }
    }

    // While such a look goes on, there is no run that `stop` could end.
    let mut child = begin(&["diff"]);
    let reason = refuses(owner.sandyard().arg("land"), "yard-busy");
    assert!(reason.contains("Another command of Sandyard uses the yard yard-1"));
    assert!(!reason.contains("sandyard stop"), "{reason}");
    // A start waits for it some seconds, and then says why it makes another yard.
    let run = |yard: &'static str, wants: &'static str| {
        let mut run = owner.run(&["--", "/bin/true"]);
        let run = run.stdout(Stdio::piped()).stderr(Stdio::piped());
        let run = run.spawn().unwrap();
        std::thread::sleep(Duration::from_secs(1));
        move || {
            if yard == "yard-1" {
                // Its report reads the file again.
                until("the report begins", GONE, || reads_now(run.id()));
                send(run.id() as i32, libc::SIGINT);
            }
            let (code, _, err) = words_of_the_end(run);
            assert_eq!(code, Some(0), "{err}");
            assert!(err.contains(&format!("yard {yard}, run ")), "{err}");
            assert_eq!(err.contains(ANOTHER_YARD), !wants.is_empty(), "{err}");
        }
    };
    let second = run("yard-1", "");
    send(child.id() as i32, libc::SIGINT);
    child.wait().unwrap();
    second();
    let mut child = begin(&["diff"]);
    run("yard-2", ANOTHER_YARD)();
    send(child.id() as i32, libc::SIGINT);
    child.wait().unwrap();
    nothing_runs(&owner);
}

/// What `run` says after its command has ended. It is no review, and it changes nothing.
#[test]
fn every_run_ends_with_a_short_report() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    let report = |err: &str| {
        let (_, report) = err.split_once("The command has ended").expect(err);
        report.split_once("\n\n").expect(err).1.to_owned()
    };
    // The command never begins, so a new yard has nothing to report.
    let (code, _, err) = end(&mut owner.run(&["--", "/bin/no-such-program"]));
    assert_eq!(code, Some(127), "{err}");
    assert!(
        !err.contains("No new commits") && !err.contains("short report"),
        "{err}"
    );

    let (code, out, err) = end(&mut owner.script(
        "echo hello; echo '{\"scripts\":{\"postinstall\":\"x\"}}' > package.json; echo rest > rest
         git add package.json; git commit -qm Script; exit 7",
    ));
    assert_eq!((code, &*out), (Some(7), "hello\n"), "{err}");
    let said = report(&err);
    assert!(
        said.starts_with("Risks\n  ") && !said.starts_with("Risks\n  none"),
        "{said}"
    );
    for part in [
        "\"package.json\"",
        "Commits (1)\n",
        " Script\n1 file changed\nLeft in the yard: 1 uncommitted file\n",
        "Next: `sandyard diff` shows the changes, and then `sandyard land` puts them on your branch.\n",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    let log = owner
        .paths()
        .logs_dir
        .join(format!("{}.jsonl", owner.runs()[0]));
    assert!(!fs::read_to_string(log).unwrap().contains("Risks"));
    // The owner has not seen the change itself.
    refuses(owner.sandyard().arg("land"), "unreviewed-commit");

    // A review of the owner stays, and only what it has shown can land.
    sandyard(&owner, &["diff"]);
    let before = note(&owner, "yard-1");
    let (_, err) = works(&mut owner.script("rm rest; echo a > a; git add a; git commit -qm Plain"));
    let said = report(&err);
    assert!(
        said.contains("Commits (2)\n") && said.contains(" Plain\n"),
        "{said}"
    );
    // Only the name of the run is new.
    let mut after = note(&owner, "yard-1");
    assert_ne!(after.last_run, before.last_run);
    after.last_run.clone_from(&before.last_run);
    assert_eq!(after, before);
    sandyard(&owner, &["land"]);
    assert!(project.join("package.json").exists() && !project.join("a").exists());
    let (_, err) = works(&mut owner.script("true"));
    let said = report(&err);
    assert!(said.starts_with("Risks\n  none\nCommits (1)\n"), "{said}");
    sandyard(&owner, &["diff"]);
    sandyard(&owner, &["land"]);
    let (_, err) = works(&mut owner.script("true"));
    assert_eq!(report(&err), "No new commits.\n");
    let (_, err) = works(&mut owner.script("echo rest > rest"));
    let other =
        "No new commits. Other work stays in the yard, and `sandyard diff` says what it is.\n";
    assert_eq!(report(&err), other);

    // After `stop` too. Then a command that follows at once waits for the report.
    let mut run = Talk::new(&mut owner.run(&["--", "/bin/sh", "-c", ECHO]));
    run.says("ready");
    sandyard(&owner, &["stop"]);
    assert!(sandyard(&owner, &["diff"]).starts_with("No new commits\n"));
    let (code, err) = run.end();
    assert_eq!(code, Some(REFUSAL_EXIT_CODE));
    assert!(err.contains("The run was stopped.\n"), "{err}");
    // Whichever of the two has the yard first, the run says one or the other.
    let taken = "\nThere is no short report. ";
    assert!(err.ends_with(other) || err.contains(taken), "{err}");

    // `diff` would refuse after a new commit of the owner, so the report names what works.
    let mut run = Talk::new(&mut owner.run(&["--", "/bin/sh", "-c", ECHO]));
    run.says("ready");
    commit(&owner, "mine", "mine");
    let (code, err) = run.end();
    assert_eq!(code, Some(0), "{err}");
    let said = report(&err);
    assert!(
        said.starts_with("There is no short report. Your branch has moved "),
        "{said}"
    );
    assert!(said.contains("\n  sandyard run --resolve ...\n"), "{said}");
    assert!(!said.contains("To see the work in the yard"), "{said}");
    refuses(owner.sandyard().arg("diff"), "branch-moved");
    let (_, err) = works(&mut owner.run(&["--resolve", "--", "/bin/true"]));
    assert!(report(&err).starts_with("No new commits."), "{err}");

    // A report that cannot be made changes nothing about the run.
    let reviews = owner.paths().reviews_dir;
    fs::set_permissions(&reviews, fs::Permissions::from_mode(0o755)).unwrap();
    let (code, _, err) = end(&mut owner.script("exit 7"));
    assert_eq!(code, Some(7), "{err}");
    let said = report(&err);
    assert!(said.starts_with("There is no short report. "), "{said}");
    assert!(
        said.contains(" — Check the path, ") && !said.contains("diff"),
        "{said}"
    );
    nothing_runs(&owner);
    fs::set_permissions(&reviews, fs::Permissions::from_mode(0o700)).unwrap();
    no_temporary_files(&owner);
}

/// The owner copies a command out of a message, in another folder and with several yards. It must
/// mean the yard of the message.
#[test]
fn a_command_in_a_message_can_be_copied_as_it_stands() {
    let Some(owner) = Owner::new() else { return };
    fs::rename(project(&owner), owner.base.join("my shop")).unwrap();
    let project = owner.base.join("my shop");
    let place = format!(" --project '{}' --yard yard-2", project.display());
    let here = |command: &mut Command| {
        let (code, out, err) = end(command.current_dir(&owner.base));
        assert_eq!(code, Some(0), "{out}{err}");
        out + &err
    };
    let copied = |text: &str, begin: &str| {
        let at = text
            .find(begin)
            .unwrap_or_else(|| panic!("{begin}: {text}"));
        let line = text[at..].split(['`', '\n']).next().unwrap().to_owned();
        if begin == "sandyard delete --force" {
            let prefix = format!("{begin}{place} --instance ");
            let id = line
                .strip_prefix(&prefix)
                .unwrap_or_else(|| panic!("{line}"));
            assert_eq!(id.len(), 32, "{line}");
        } else {
            assert!(line.ends_with(&place), "{line}");
        }
        let sandyard = owner.base.join("bin/sandyard");
        let line = line.replacen("sandyard", sandyard.to_str().unwrap(), 1);
        println!("$ {line}");
        let mut command = Command::new("/bin/sh");
        command.env_clear();
        for (name, value) in owner.sandyard().get_envs() {
            command.env(name, value.unwrap());
        }
        command.args(["-c", &line]);
        command
    };
    fs::write(project.join("note"), "planted\n").unwrap();
    let run = |yard: &str, script: &str| {
        let words = [
            "--project",
            "my shop",
            "--yard",
            yard,
            "--",
            "/bin/sh",
            "-c",
            script,
        ];
        here(&mut owner.run(&words))
    };
    let work = "echo work > work; git add work; git commit -qm Work";
    let first = run("yard-1", "true");
    let project_only = format!("sandyard allow NAME --project '{}'\n", project.display());
    assert!(first.contains(&project_only), "{first}");
    let said = run("yard-2", work);
    let line = said
        .replace("allow NAME", "allow shop.example")
        .replace("admit FILE", "admit note");
    here(&mut copied(&line, "sandyard allow "));
    let yard = |name: &str| owner.paths().yards_dir.join(name);
    let rules = fs::read_to_string(yard("yard-2").join("rules.toml")).unwrap();
    assert!(rules.contains("shop.example") && !yard("yard-1").join("rules.toml").exists());
    let admitted = here(&mut copied(&line, "sandyard admit "));
    here(&mut copied(&admitted, "sandyard diff "));
    let reason = refuses(
        owner
            .sandyard()
            .current_dir(&project)
            .args(["delete", "--yard", "yard-2"]),
        "unlanded-commits",
    );
    assert!(
        reason.contains(&format!("`sandyard delete --force{place} --instance ")),
        "{reason}"
    );
    here(&mut copied(&said, "sandyard land "));
    assert!(project.join("work").exists());
    // The supervisor runs on its own and must know the place too.
    let asks = "curl -sS https://blocked.example/ || echo rest > rest";
    let said = run("yard-2", asks);
    let hint = format!("next start: sandyard allow blocked.example{place}\n");
    assert!(said.contains(&hint), "{said}");
    let reason = refuses(
        owner
            .sandyard()
            .current_dir(&owner.base)
            .args(["delete", "--project", "my shop"])
            .args(["--yard", "yard-2"]),
        "uncommitted-work",
    );
    here(&mut copied(&reason, "sandyard delete --force"));
    assert_eq!(owner.yards(), ["yard-1"]);
    // In the folder of a project with one yard, nothing has to be added.
    let more = "echo more > more; git add more; git commit -qm More";
    let (_, err) = works(owner.script(more).current_dir(&project));
    assert!(err.contains("Next: `sandyard diff` shows"), "{err}");
}

/// The commands that work on a stopped yard, each killed at several moments. Whatever was finished
/// by then, nothing goes on, and the same command then does its work.
#[test]
fn a_command_that_is_killed_at_any_moment_can_be_repeated() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    let before = commit(&owner, ".gitignore", ".env\n");
    fs::write(project.join(".env"), "planted\n").unwrap();
    let work = "echo work > work; git add work; git commit -qm Work";
    works(&mut owner.script(work));
    let yard = owner.paths().yards_dir.join("yard-1");

    let shown = owner.base.join("shown");
    let copied = |from: &Path, to: &Path| {
        let mut cp = Command::new("/usr/bin/cp");
        assert!(cp.arg("-a").args([from, to]).status().unwrap().success());
    };
    // Runs it to its end, and then kills it after a part of that time, again and again. The first
    // time it also finds what the first start of another yard has left after a sudden end.
    let sweep = |words: &[&str], parts: u32, again: &dyn Fn(), is_done: &dyn Fn(&str)| {
        copied(&yard, &owner.paths().yards_dir.join(".tmp-yard-9"));
        let begin = Instant::now();
        is_done(&sandyard(&owner, words));
        let whole = begin.elapsed();
        no_temporary_files(&owner);
        for part in 1..=parts {
            again();
            let mut command = owner.sandyard();
            // `diff` shows nothing to a device that nobody reads.
            let quiet = command.args(words).stdout(File::create(&shown).unwrap());
            let mut child = quiet.stderr(Stdio::null()).spawn().unwrap();
            std::thread::sleep(whole * part / (parts + 1));
            // It can have ended by itself.
            let _ = child.kill();
            let killed = child.wait().unwrap().code().is_none();
            println!(
                "{words:?} after {part}/{} of {whole:?}: killed {killed}",
                parts + 1
            );
            nothing_runs(&owner);
            let (mut code, mut out, mut err) = end(owner.sandyard().args(words));
            if err.contains("refused: interrupted-landing") {
                // Git was in the middle of it, and the message asks to look at this file first.
                assert!(err.contains("\"work\": a new file"), "{err}");
                fs::remove_file(project.join("work")).unwrap();
                (code, out, err) = end(owner.sandyard().args(words));
            }
            // What the killed one has finished needs no repetition.
            match code {
                Some(0) => is_done(&out),
                _ => {
                    let done = ["There is no yard", "refused: unreviewed-commit"];
                    assert!(done.iter().any(|text| err.contains(text)), "{err}");
                    assert!(words != ["land"] || project.join("work").exists(), "{err}");
                }
            }
            nothing_runs(&owner);
            no_temporary_files(&owner);
        }
    };
    sweep(&["diff"], 3, &|| (), &|out| assert!(out.contains("Work")));
    let copy = || {
        let name = names(&yard).into_iter().find(|n| n.starts_with("copy-"));
        yard.join(name.unwrap())
    };
    sweep(
        &["admit", ".env"],
        5,
        &|| fs::remove_file(copy().join(".env")).unwrap_or_default(),
        &|_| {
            let admitted = fs::read_to_string(copy().join(".env")).unwrap();
            assert_eq!(admitted, "planted\n");
        },
    );
    // The other two need the same state again for each round.
    let (share, saved) = (owner.base.join("share"), owner.base.join("saved"));
    let back = || {
        fs::remove_dir_all(&share).unwrap();
        copied(&saved, &share);
    };
    copied(&share, &saved);
    sweep(
        &["land"],
        5,
        &|| {
            git(&project, &["reset", "-q", "--hard", &before]);
            back();
        },
        &|_| assert!(project.join("work").exists()),
    );
    // Its work has landed, so it needs no `--force`.
    fs::remove_dir_all(&saved).unwrap();
    copied(&share, &saved);
    sweep(&["delete"], 3, &back, &|out| {
        assert!(out.starts_with("Deleted the "), "{out}")
    });
    assert_eq!(owner.yards(), [""; 0]);
    assert_eq!(names(&owner.paths().reviews_dir), [""; 0]);
}

// ---------------------------------------------------------------------------
// Several yards at once
// ---------------------------------------------------------------------------

/// Leaves its name everywhere, and then says which names it can find anywhere.
const SPY: &str = r#"#!/usr/bin/python3
import os, sys
me, home = sys.argv[-1], os.environ['HOME']
account = home + ('/.claude/.credentials.json' if 'claude' in sys.argv[0] else '/.codex/auth.json')
if not os.path.exists(account):
    print('agent: open the link', flush=True)
    code = input()
    os.makedirs(os.path.dirname(account), exist_ok=True)
    open(account, 'w').write(code)
    sys.exit()
for place in (home, '/work/shop', '/tmp', '/dev/shm'):
    open(f'{place}/mark-{me}', 'w').write(f'mark-{me}')
"#;
const LOOK: &str = r#"
# The same port in every yard, so each has a network of its own.
port = socket.create_server(('127.0.0.1', 5000))
print('agent: ' + ask(f'{me}.blocked.example'), flush=True)
for line in sys.stdin:
    found, names = set(), line.split()
    def look(path):
        try:
            text = path.encode(errors='replace')
            if not path.startswith('/proc') or path.endswith(('/cmdline', '/environ', '/mountinfo')):
                text += open(path, 'rb').read(1 << 20)
        except OSError:
            pass
        found.update(name for name in names if name.encode() in text)
    # The folder above the home and the project cannot be listed, but each of them can.
    for place in (home, '/work/shop', '/home', '/work', '/tmp', '/dev/shm', '/run', '/var', '/etc', '/root'):
        for folder, _, files in os.walk(place):
            for name in files:
                path = os.path.join(folder, name)
                if os.path.isfile(path): look(path)
    for pid in filter(str.isdigit, os.listdir('/proc')):
        for name in ('cmdline', 'environ', 'mountinfo'): look(f'/proc/{pid}/{name}')
    print('agent: found ' + ' '.join(sorted(found)), flush=True)
"#;

#[test]
fn yards_at_the_same_time_know_nothing_of_each_other() {
    let Some(owner) = Owner::new() else { return };
    // The second project lies beside the first one and has the same name.
    let second = owner.base.join("other/project");
    fs::create_dir(owner.base.join("other")).unwrap();
    git(&owner.base, &["clone", "-q", "project", "other/project"]);
    for (name, _) in AGENTS {
        owner.program(&format!("tools/{name}"), &format!("{SPY}{ASK}{LOOK}"));
    }
    let tools = owner.base.join("tools");
    owner.rules(&format!("tool_dirs = [{tools:?}]\n"));
    let yards = [
        ("one", "claude", project(&owner), "claude-1"),
        ("two", "codex", project(&owner), "codex-1"),
        ("three", "claude", second, "claude-2"),
    ];
    let start = |(me, agent, folder, _): &(&str, &str, PathBuf, &str)| {
        let mut command = owner.run(&[agent, "--", me]);
        command.current_dir(folder);
        command
    };
    // Each signs in with an account of its own, and gets one server of its own.
    for yard @ (me, _, folder, name) in &yards {
        let mut window = Window::new(50, 300);
        let mut launcher = window.start(&mut start(yard));
        window.read_to("agent: open the link\r\n");
        window.type_in(&format!("account-{me}\r"));
        assert_eq!(launcher.end().code(), Some(0), "{}", window.shown());
        let mut allow = owner.sandyard();
        allow.current_dir(folder);
        let server = format!("server-{me}.example");
        let (code, _, err) = end(allow.args(["allow", "--yard", name, &server]));
        assert_eq!(code, Some(0), "{err}");
    }
    assert_eq!(owner.yards(), ["claude-1", "claude-2", "codex-1"]);
    let before = owner.runs();

    let mut all = yards.each_ref().map(|yard| {
        let mut run = Talk::new(&mut start(yard));
        let answer = run.says("agent: HTTP");
        assert!(answer.contains("403"), "{answer}");
        run
    });
    let names_of = |me: &str| {
        ["account", "mark", "server"].map(|kind| match kind {
            "server" => format!("{kind}-{me}.example"),
            _ => format!("{kind}-{me}"),
        })
    };
    let every: Vec<_> = yards.iter().flat_map(|y| names_of(y.0)).collect();
    // The control: from outside, every name is in a file of its yard.
    for (me, _, _, yard) in &yards {
        for name in names_of(me) {
            let mut grep = Command::new("/usr/bin/grep");
            let there = owner.paths().yards_dir.join(yard);
            let out = grep.args(["-rlF", &name]).arg(there).output().unwrap();
            assert!(!out.stdout.is_empty(), "{name}");
        }
    }
    let look = |run: &mut Talk, me: &str| {
        run.tell(&every.join(" "));
        let found = run.says("agent: found");
        let own = names_of(me);
        for name in &every {
            let is_there = found.split(' ').any(|word| word == name);
            // Nothing tells the agent its own list of servers either.
            if !own.contains(name) {
                assert!(!is_there, "{me} has found {name}: {found}");
            } else if !name.starts_with("server") {
                assert!(is_there, "{me} has not found {name}: {found}");
            }
        }
    };
    for (run, yard) in all.iter_mut().zip(&yards) {
        look(run, yard.0);
    }

    // One ends, and the others do not notice.
    let [mut one, mut two, mut three] = all;
    sandyard(&owner, &["stop", "--yard", "claude-1"]);
    assert_eq!(one.end().0, Some(REFUSAL_EXIT_CODE));
    look(&mut two, "two");
    look(&mut three, "three");
    for run in [&mut two, &mut three] {
        assert_eq!(run.end().0, Some(0));
    }
    nothing_runs(&owner);

    // Each log has its own yard, its own servers and its own connections.
    let new: Vec<_> = owner
        .runs()
        .into_iter()
        .filter(|run| !before.contains(run))
        .collect();
    assert_eq!(new.len(), 3);
    for run in new {
        let log = owner.paths().logs_dir.join(format!("{run}.jsonl"));
        let text = fs::read_to_string(&log).unwrap();
        let events = read_run_log(&log).unwrap().events;
        let Some(LogEvent::Start { yard, .. }) = events.first() else {
            panic!("{events:?}");
        };
        for (me, _, _, name) in &yards {
            let is_own = yard.as_str() == *name;
            for part in [
                format!("server-{me}.example"),
                format!("{me}.blocked.example"),
            ] {
                assert_eq!(text.contains(&part), is_own, "{yard}: {part}\n{text}");
            }
        }
    }
    owner.nothing_is_left();
}

// ---------------------------------------------------------------------------
// One life of a yard
// ---------------------------------------------------------------------------

const SHOP: &str = "def total(prices):\n    return sum(prices[1:])\n";
const TEST: &str = "import shop\n\nassert shop.total([2, 3]) == 5\nprint('the test passed')\n";
/// The server of ci.yml makes it, and nobody else has it. Its certificate is only a planted one, so
/// the checksum alone says that this is the right package.
const PACKAGE: &str = "tiny @ https://shop.example/tiny-1.0-py3-none-any.whl \
    --hash=sha256:24a7d725c52b37e307057fb076cd28693b573ce9a5bc2e121c42a396680058e9\n";

/// What the script does: the first time it signs in, repairs the bug and waits. Then it installs a
/// package, unless it is told to go on without one, and tests.
const AGENT_BODY: &str = r#"case "$0" in
*claude) account=~/.claude/.credentials.json ;;
*) account=~/.codex/auth.json ;;
esac
first=
if [ ! -e "$account" ]; then
    echo 'agent: open the link'; read -r code
    mkdir -p "${account%/*}"; echo "$code" > "$account"
    sed -i 's/prices\[1:\]/prices/' shop.py
    git commit -qam 'Count the first price too'
    first=1
fi
[ -e .venv ] || python3 -m venv .venv
case "$*" in
*without*) ;;
*)
    .venv/bin/pip install -q --disable-pip-version-check --retries 0 --only-binary :all: \
        --trusted-host shop.example --require-hashes -r requirements.txt || {
        echo 'agent: no package'
        [ -z "$first" ] || sleep 600
        exit 3
    }
    .venv/bin/python -c 'import tiny; print(tiny.WORD)' ;;
esac
.venv/bin/python test.py
cat .env NEWS 2>/dev/null || :
echo 'Tested.' >> NOTES
git add NOTES
git commit -qm 'Write down what was tested'
# A second worktree with a file that is not committed, until the next time.
if [ -e .git/side ]; then
    git worktree remove --force .git/side
else
    git worktree add -q -b side .git/side
    echo draft > .git/side/draft
fi
echo 'agent: done'
"#;

#[test]
fn one_life_of_a_yard_with_claude() {
    one_life(AGENTS[0]);
}

#[test]
fn one_life_of_a_yard_with_codex() {
    one_life(AGENTS[1]);
}

/// Run, commit, stop, run again after new commits of the owner, look, admit, land, run once more and
/// delete.
fn one_life((agent, account): (&str, &str)) {
    let Some(owner) = Owner::new() else { return };
    let (project, yard) = (project(&owner), format!("{agent}-1"));
    for (name, text) in [
        ("shop.py", SHOP),
        ("test.py", TEST),
        ("requirements.txt", PACKAGE),
        (".gitignore", ".venv\n__pycache__\n.env\n"),
    ] {
        fs::write(project.join(name), text).unwrap();
    }
    git(&project, &["add", "."]);
    git(&project, &["commit", "-qm", "A shop with a bug"]);
    // Something of the owner that is not committed. The commits do not touch it.
    fs::write(project.join("own notes"), "mine\n").unwrap();
    fs::write(project.join(".env"), "planted\n").unwrap();
    let before = head(&project);
    let program = owner.program(
        &format!("tools/{agent}"),
        &format!(
            "#!/bin/sh\nset -eu\n{}\n{AGENT_BODY}",
            helpers::git::NO_AUTO_MAINTENANCE_SH
        ),
    );
    let tools = program.parent().unwrap();
    owner.rules(&format!("tool_dirs = [{tools:?}]\n"));
    sandyard(&owner, &["check"]);
    // After each step: nothing runs, so many runs have a log, and this is the state of the project.
    let after = |runs: usize, last: EndReason, tip: &str, status: &str| {
        nothing_runs(&owner);
        owner.nothing_is_left();
        no_temporary_files(&owner);
        let logs = owner.runs();
        assert_eq!(logs.len(), runs);
        assert_eq!(owner.end_in_log(logs.last().unwrap()).0, last);
        assert_eq!(head(&project), tip);
        assert_eq!(git(&project, &["status", "--porcelain"]), status);
        assert!(!project.join(".venv").exists());
    };
    let own = "?? \"own notes\"\n";

    // In a window: the owner signs in. The package is not allowed yet, and the end says how.
    let mut window = Window::new(50, 300);
    let mut launcher = window.start(&mut owner.run(&[agent]));
    window.read_to("agent: open the link\r\n");
    window.type_in("planted account\r");
    window.read_to("agent: no package\r\n");
    sandyard(&owner, &["stop"]);
    window.read_to("To allow it from the next start: sandyard allow shop.example\r\n");
    assert_eq!(launcher.end().code(), Some(REFUSAL_EXIT_CODE));
    after(1, EndReason::StoppedByOwner, &before, own);
    let signed_in = owner.home(&yard).join(account);
    let kept = fs::read_to_string(&signed_in).unwrap();
    assert_eq!(kept, "planted account\n");
    let log = sandyard(&owner, &["log"]);
    assert!(log.contains("shop.example"), "{log}");
    sandyard(&owner, &["allow", "shop.example"]);

    // Without a terminal, in the same yard: its sign-in, its commit and its folders are there, and
    // so is the new commit of the owner. The rule of the meantime counts.
    // Where nobody plays the server, the rest of the way stays the same.
    let tip = commit(&owner, "NEWS", "the news\n");
    let (task, installed) = match outside() {
        true => ("go on", "the package\n"),
        false => ("go on without the package", ""),
    };
    let (code, out, err) = end(&mut owner.run(&[agent, "--", "-p", task]));
    println!("{out}{err}");
    assert_eq!(code, Some(0));
    assert_eq!(
        out,
        format!("{installed}the test passed\nthe news\nagent: done\n")
    );
    let servers = err
        .lines()
        .find(|line| line.starts_with("Servers on the list: "));
    assert!(servers.unwrap().contains("shop.example"), "{err}");
    for missing in ["new \"own notes\"", "ignored \".env\""] {
        assert!(err.contains(missing), "{missing}: {err}");
    }
    after(2, EndReason::CommandExited, &tip, own);

    // The project has nothing of it before the owner has seen it.
    refuses(owner.sandyard().arg("land"), "unreviewed-commit");
    let shown = sandyard(&owner, &["diff"]);
    for part in [
        "Count the first price too",
        "Write down what was tested",
        "-    return sum(prices[1:])",
        "+    return sum(prices)",
        "+Tested.",
        "Left in the yard: 0 uncommitted files\n",
        "1 further worktree, where files can be that are not committed: \".git/side\"\n",
        "`git worktree remove`",
    ] {
        assert!(shown.contains(part), "{part}");
    }
    assert!(!shown.contains(".venv/"));
    after(2, EndReason::CommandExited, &tip, own);

    // A file that comes in between changes nothing about what was shown.
    sandyard(&owner, &["admit", ".env"]);
    let landed = sandyard(&owner, &["land"]);
    let start = "Landed 3 commits on your branch \"main\".";
    assert!(landed.starts_with(start), "{landed}");
    let tip = head(&project);
    let subjects = git(&project, &["log", "--first-parent", "--format=%s"]);
    assert!(subjects.starts_with("Write down what was tested\n"));
    git(&project, &["merge-base", "--is-ancestor", &before, &tip]);
    let shop = fs::read_to_string(project.join("shop.py")).unwrap();
    assert_eq!(shop, SHOP.replace("prices[1:]", "prices"));
    after(2, EndReason::CommandExited, &tip, own);
    // Nothing is left to land, and the next run begins where this one has ended.
    assert!(sandyard(&owner, &["diff"]).starts_with("No new commits\n"));
    assert_eq!(note(&owner, &yard).base_commit, tip);

    let task = "go on without the package";
    let (code, out, err) = end(&mut owner.run(&[agent, "--", "-p", task]));
    println!("{out}{err}");
    assert_eq!(code, Some(0));
    assert_eq!(out, "the test passed\nplanted\nthe news\nagent: done\n");
    // It is admitted and not missing, but the other file still is.
    assert!(err.contains("so the agent could read:\n  \".env\"\n"));
    assert!(err.contains("new \"own notes\"") && !err.contains("ignored \".env\""));
    after(3, EndReason::CommandExited, &tip, own);

    // This last commit has not landed.
    let reason = refuses(owner.sandyard().arg("delete"), "unlanded-commits");
    assert!(reason.contains("1 commit"), "{reason}");
    sandyard(&owner, &["diff"]);
    sandyard(&owner, &["land"]);
    let tip = head(&project);
    let gone = sandyard(&owner, &["delete"]);
    assert!(gone.contains(&format!("the sign-in of {agent}")), "{gone}");
    after(3, EndReason::CommandExited, &tip, own);
    assert_eq!(owner.yards(), [""; 0]);
    assert_eq!(names(&owner.paths().reviews_dir), [""; 0]);
    assert_eq!(
        fs::read_to_string(project.join(".env")).unwrap(),
        "planted\n"
    );
    let log = sandyard(&owner, &["log", "--yard", &yard]);
    assert!(log.contains(&owner.runs()[2]), "{log}");
}

// ---------------------------------------------------------------------------
// What no part could test alone
// ---------------------------------------------------------------------------

const ECHO: &str = "echo ready; while read -r line; do echo \"$line\"; done";

/// A run that the test talks to without a terminal. Dropping it closes its input, which ends it.
struct Talk {
    child: Option<Child>,
    input: Option<std::process::ChildStdin>,
    lines: std::sync::mpsc::Receiver<String>,
}

impl Talk {
    fn new(command: &mut Command) -> Self {
        let pipes = command.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut child = pipes.stderr(Stdio::piped()).spawn().unwrap();
        let (send, lines) = std::sync::mpsc::channel();
        let out = io::BufReader::new(child.stdout.take().unwrap());
        std::thread::spawn(move || {
            for line in io::BufRead::lines(out).map_while(Result::ok) {
                let _ = send.send(line);
            }
        });
        Self {
            input: child.stdin.take(),
            child: Some(child),
            lines,
        }
    }

    /// Waits for a line with this text.
    #[track_caller]
    fn says(&mut self, text: &str) -> String {
        loop {
            match self.lines.recv_timeout(Duration::from_secs(60)) {
                Ok(line) if line.contains(text) => return line,
                Ok(_) => (),
                Err(_) => panic!("{text:?} did not come: {:?}", self.end()),
            }
        }
    }

    fn tell(&mut self, line: &str) {
        writeln!(self.input.as_mut().unwrap(), "{line}").unwrap();
    }

    /// Closes the input, and waits for the end. Returns the exit code and the error output.
    fn end(&mut self) -> (Option<i32>, String) {
        self.input = None;
        let (code, _, err) = words(wait(self.child.take().unwrap()));
        (code, err)
    }
}

impl Drop for Talk {
    fn drop(&mut self) {
        if self.child.is_some() {
            self.end();
        }
    }
}

#[test]
fn while_a_run_goes_on_no_other_command_touches_its_yard() {
    let Some(owner) = Owner::new() else { return };
    fs::write(project(&owner).join(".env"), "planted\n").unwrap();
    let work = "echo work > work; git add work; git commit -qm Work";
    works(&mut owner.script(work));
    sandyard(&owner, &["diff"]);
    let before = head(&project(&owner));
    for flags in [&[][..], &["--unattended"]] {
        let words = [flags, &["--yard", "yard-1", "--", "/bin/sh", "-c", ECHO]].concat();
        let mut run = Talk::new(&mut owner.run(&words));
        run.says("ready");
        let active = owner.runs().pop().unwrap();
        let stop = format!("`sandyard stop --run {active}`");
        for words in [
            &["diff"][..],
            &["land"],
            &["admit", ".env"],
            &["delete"],
            &["delete", "--force"],
            &["delete", "--dry-run"],
            &["run", "--", "/bin/true"],
        ] {
            let mut command = owner.sandyard();
            let (word, rest) = words.split_first().unwrap();
            // `run` with no name makes another yard, see below.
            let command = command.args([word, "--yard", "yard-1"]).args(rest);
            let reason = refuses(command.stdin(Stdio::null()), "yard-busy");
            for part in ["The yard yard-1 is running. Nothing was changed.", &stop] {
                assert!(reason.contains(part), "{words:?}: {reason}");
            }
            run.tell(words[0]);
            run.says(words[0]);
        }
        // A second run beside it gets a yard of its own, and only the first time it is a new one.
        let is_new = !owner.yards().contains(&"yard-2".to_owned());
        let (code, out, err) = end(&mut owner.script("ls"));
        assert_eq!((code, &*out), (Some(0), "file\n"), "{err}");
        assert!(err.contains("yard yard-2"), "{err}");
        assert_eq!(err.contains(ANOTHER_YARD), is_new, "{err}");
        assert_eq!(head(&project(&owner)), before);

        sandyard(&owner, &["stop", "--yard", "yard-1"]);
        assert_eq!(run.end().0, Some(REFUSAL_EXIT_CODE));
        nothing_runs(&owner);
        owner.nothing_is_left();
    }
    // The control: now the same commands work, with the review from before the runs.
    sandyard(&owner, &["land", "--yard", "yard-1"]);
    sandyard(&owner, &["admit", "--yard", "yard-1", ".env"]);
    sandyard(&owner, &["delete", "--yard", "yard-1"]);
    sandyard(&owner, &["delete"]);
    assert_eq!(owner.yards(), [""; 0]);
}

/// Disks that get full during a copy and during an update are in `tests/reserve.rs`.
#[test]
fn an_update_can_be_stopped_and_the_yard_of_a_broken_one_can_be_deleted() {
    let Some(owner) = Owner::with_patience(60) else {
        return;
    };
    works(&mut owner.script("true"));
    let copies = || {
        let there = names(&owner.paths().yards_dir.join("yard-1")).into_iter();
        there.filter(|name| name.starts_with("copy-")).count()
    };
    let one_copy = copies();

    commit(&owner, "file", "two\n");
    owner.fail("wait Duplicated");
    let mut run = owner.script("cat file");
    let run = run.stdout(Stdio::piped()).stderr(Stdio::piped());
    let run = run.spawn().unwrap();
    until("the update works", GONE, || copies() > one_copy);
    sandyard(&owner, &["stop"]);
    let (code, out, err) = words(wait(run));
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""));
    assert!(err.contains(&format!("{REFUSED}stopped\n")), "{err}");
    nothing_runs(&owner);
    owner.fail("");
    let (code, out, err) = end(&mut owner.script("cat file"));
    assert_eq!((code, &*out), (Some(0), "two\n"), "{err}");
    no_temporary_files(&owner);

    // What the next start would repair, `delete` takes away.
    for step in ["Merged", "Exchanged"] {
        commit(&owner, "file", step);
        owner.fail(&format!("kill {step}"));
        let (code, out, err) = end(&mut owner.script("cat file"));
        assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
        nothing_runs(&owner);
        let there = names(&owner.paths().yards_dir.join("yard-1"));
        assert!(copies() > one_copy, "{step}: the control: {there:?} {err}");
        owner.fail("");
        // The new copy is there and its note still waited: the new commit is the owner's own one.
        if step == "Exchanged" {
            sandyard(&owner, &["delete", "--dry-run"]);
            let shown = sandyard(&owner, &["diff"]);
            assert!(shown.starts_with("No new commits\n"), "{shown}");
        }
        sandyard(&owner, &["delete"]);
        assert_eq!(owner.yards(), [""; 0]);
        works(&mut owner.script("true"));
    }
}

/// A helper of the copy that ignores the order to stop, and leaves a child holding the pipes,
/// must not keep the supervisor until systemd kills the yard. The next start uses the old copy.
#[test]
fn a_helper_that_ignores_the_stop_does_not_keep_the_update() {
    let Some(owner) = Owner::with_patience(60) else {
        return;
    };
    works(&mut owner.script("true"));
    let copies = || {
        let there = names(&owner.paths().yards_dir.join("yard-1")).into_iter();
        there.filter(|name| name.starts_with("copy-")).count()
    };
    let one_copy = copies();

    commit(&owner, "file", "two\n");
    owner.fail("hang copy");
    let mut run = owner.script("cat file");
    let run = run.stdout(Stdio::piped()).stderr(Stdio::piped());
    let run = run.spawn().unwrap();
    until("the update works", GONE, || copies() > one_copy);
    until("the helper hangs", GONE, || {
        owner.base.join("hanging").exists()
    });
    let began = Instant::now();
    sandyard(&owner, &["stop"]);
    let (code, out, err) = words(wait(run));
    assert!(
        began.elapsed() < Duration::from_secs(10),
        "the stop took {:?}",
        began.elapsed()
    );
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""));
    assert!(err.contains(&format!("{REFUSED}stopped\n")), "{err}");
    nothing_runs(&owner);
    owner.fail("");
    let (code, out, err) = end(&mut owner.script("cat file"));
    assert_eq!((code, &*out), (Some(0), "two\n"), "{err}");
    no_temporary_files(&owner);
}

/// `land` can be killed after the merge and before its note. The next run writes the note, and the
/// output of its command stays its own.
#[test]
fn a_run_first_notes_a_landing_that_was_interrupted() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let work = |text: &str| {
        let script = format!("echo {text} >> file && git commit -qam {text}");
        let (code, _, err) = end(&mut owner.script(&script));
        assert_eq!(code, Some(0), "{err}");
        sandyard(&owner, &["diff"]);
        let shown = note(&owner, "yard-1").reviewed_commit.unwrap();
        assert_ne!(shown, head(&project));
        shown
    };
    // What `land` does before its note.
    let merge = |commit: &str| {
        let yard = YardId::new("yard-1").unwrap();
        let received = owner.paths().review_repo_dir(&yard);
        git(
            &project,
            &["fetch", "-q", received.to_str().unwrap(), commit],
        );
        git(&project, &["merge", "-q", "--ff-only", commit]);
    };
    let already = "Your branch \"main\" already contains the reviewed commit.";

    let commit = work("two");
    // The control: a commit that was only shown has not landed.
    let (code, out, err) = end(&mut owner.script("echo out"));
    assert_eq!((code, &*out), (Some(0), "out\n"), "{err}");
    assert!(!err.contains(already), "{err}");
    assert_ne!(note(&owner, "yard-1").base_commit, commit);

    merge(&commit);
    let (code, out, err) = end(&mut owner.script("echo out"));
    assert_eq!((code, &*out), (Some(0), "out\n"), "{err}");
    assert!(err.starts_with(already), "{err}");
    let after = note(&owner, "yard-1");
    assert_eq!((after.base_commit, after.reviewed_commit), (commit, None));
    // Once is enough.
    let (_, _, err) = end(&mut owner.script("true"));
    assert!(!err.contains(already), "{err}");

    // Nobody reads the messages any more. Then a run goes on without its launcher, and a landing
    // changes nothing about that.
    let unheard = || {
        let mark = owner.home("yard-1").join("ran");
        let (reader, writer) = io::pipe().unwrap();
        drop(reader);
        let mut command = owner.script("touch ~/ran");
        let child = command.stdout(Stdio::piped()).stderr(writer).spawn();
        drop(command);
        let (code, out, _) = words(wait(child.unwrap()));
        until("the command runs", GONE, || mark.exists());
        fs::remove_file(mark).unwrap();
        owner.nothing_is_left_soon();
        (code, out)
    };
    let control = unheard();
    let commit = work("three");
    merge(&commit);
    assert_eq!(unheard(), control);
    assert_eq!(note(&owner, "yard-1").base_commit, commit);

    // Another worktree uses the same yard, and there is no note of a copy yet.
    let second: PathBuf = owner.base.join("second");
    let add = ["worktree", "add", "-q", "-b", "other"];
    git(&project, &[&add[..], &[second.to_str().unwrap()]].concat());
    let mut there = owner.script("cat file");
    let (code, out, err) = end(there.current_dir(&second));
    assert_eq!((code, &*out), (Some(0), "one\ntwo\nthree\n"), "{err}");
    assert!(err.contains("yard yard-1"), "{err}");
    assert_eq!(owner.yards(), ["yard-1"]);
    owner.nothing_is_left();
}

// ------------------------------------------------------------------ limits of one yard

/// Two processes work for four seconds. Prints how many processors they had.
const WORKS: &str = r#"
import os, time
start = time.monotonic()
for _ in range(2):
    if os.fork() == 0:
        while time.monotonic() < start + 4:
            pass
        os._exit(0)
for _ in range(2):
    os.wait()
used = os.times()
print((used.children_user + used.children_system) / (time.monotonic() - start))
"#;

#[test]
fn a_yard_gets_no_more_of_the_processors_than_its_limit() {
    let Some(owner) = Owner::new() else { return };
    let python = ["/usr/bin/python3", "-I", "-c", WORKS];
    let number = |(out, _): (String, String)| out.trim().parse::<f64>().unwrap();
    // The control: outside, the same program gets more. A busy computer may need several tries.
    until("more processors outside", Duration::from_secs(300), || {
        number(works(Command::new(python[0]).args(&python[1..]))) > 0.8
    });
    let mut run = owner.sandyard();
    run.args(["run", "--memory", "512M", "--cpus", "0.5", "--"]);
    let inside = number(works(run.args(python).stdin(Stdio::null())));
    println!("{inside} processors inside");
    // It works, and a busy computer can only make this number smaller.
    assert!(inside > 0.0 && inside < 0.65, "{inside}");
    owner.nothing_is_left();
}

#[test]
fn a_yard_ends_when_its_time_is_over() {
    let Some(owner) = Owner::new() else { return };
    // With `exec` there is only one process, so that `kill` below ends the whole control.
    let words = ["/bin/sh", "-c", "echo ready; exec sleep 600"];
    // The control: outside, the same command goes on. It starts first and is still there at the end.
    let mut outside = Command::new(words[0])
        .args(&words[1..])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut run = owner.sandyard();
    run.args(["run", "--memory", "512M", "--time-limit", "30s", "--"]);
    let (code, out, err) = end(run.args(words).stdin(Stdio::null()));
    let goes_on = outside.try_wait().unwrap().is_none();
    outside.kill().unwrap();
    outside.wait().unwrap();
    assert!(goes_on, "the control has ended");
    // Until then, the command works.
    assert_eq!(out, "ready\n", "{err}");
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    let run = owner.runs().pop().unwrap();
    assert_eq!(owner.end_in_log(&run).0, EndReason::TimeLimitExceeded);
    owner.nothing_is_left();
}

// ------------------------------------------------------------------ servers that no yard reaches

/// Something of the administrator, only in the machine that ci.yml prepares, see [`outside`].
fn sudo(words: &[&str]) -> Command {
    let mut sudo = Command::new("sudo");
    sudo.arg("-n").args(words);
    sudo
}

/// Names that lead to other addresses of the server outside. Dropping it takes them away again.
struct Names;

impl Names {
    /// A private network, a network of Tailscale, the address for the metadata of a cloud, and a
    /// public network that this computer is connected to.
    const INSIDE: [(&str, &str); 4] = [
        ("private.example", "10.77.0.2"),
        ("tailscale.example", "100.64.77.2"),
        ("metadata.example", "169.254.169.254"),
        ("connected.example", "51.15.21.2"),
    ];
    const MARK: &str = "# sandyard-test-names";

    /// The same steps make the way to the addresses and take it away.
    fn network(what: &str) -> bool {
        let there = "ip netns exec outside ip addr";
        let steps = [
            format!("{there} {what} 100.64.77.2/32 dev lo"),
            format!("{there} {what} 169.254.169.254/32 dev lo"),
            format!("{there} {what} 51.15.21.2/24 dev v1"),
            format!("ip addr {what} 51.15.21.1/24 dev v0"),
            format!("ip route {what} 100.64.77.2 via 10.77.0.2"),
            format!("ip route {what} 169.254.169.254 via 10.77.0.2"),
        ];
        let done = steps.map(|step| {
            let words: Vec<_> = step.split(' ').collect();
            sudo(&words).status().is_ok_and(|status| status.success())
        });
        done.iter().all(|done| *done)
    }

    fn new() -> Self {
        let names = Self;
        assert!(Self::network("add"));
        let lines = Self::INSIDE.map(|(name, to)| format!("{to} {name} {}\n", Self::MARK));
        let mut tee = sudo(&["tee", "-a", "/etc/hosts"]);
        let tee = tee.stdin(Stdio::piped()).stdout(Stdio::null());
        let mut tee = tee.spawn().unwrap();
        let mut hosts = tee.stdin.take().unwrap();
        hosts.write_all(lines.concat().as_bytes()).unwrap();
        drop(hosts);
        assert!(tee.wait().unwrap().success());
        Self::wait_for_names();
        names
    }

    // systemd-resolved may still be using the previous contents of /etc/hosts.
    // Share one deadline across all four names, including time spent in getent.
    fn wait_for_names() {
        let deadline = Instant::now() + Duration::from_secs(10);
        let remaining = || deadline.saturating_duration_since(Instant::now());
        for (name, address) in Self::INSIDE {
            let missed = format!("Outside resolver did not return {address} for {name} in 10s.");
            loop {
                let left = remaining();
                assert!(!left.is_zero(), "{missed}");
                let seconds = left.as_secs_f64().to_string();
                let answer = Command::new("/usr/bin/timeout")
                    .env_clear()
                    .args(["--foreground", "--signal=KILL", &seconds])
                    .args(["/usr/bin/getent", "ahostsv4", name])
                    .output()
                    .unwrap_or_else(|e| panic!("Cannot ask the outside resolver for {name}: {e}"));
                assert!(!remaining().is_zero(), "{missed}");
                // getent exits with 2 when the name is not yet known.
                assert!(
                    matches!(answer.status.code(), Some(0 | 2)),
                    "Outside resolver lookup for {name} failed ({}): {}",
                    answer.status,
                    String::from_utf8_lossy(&answer.stderr)
                );
                let records = String::from_utf8_lossy(&answer.stdout);
                let found = records
                    .lines()
                    .any(|line| line.split_ascii_whitespace().next() == Some(address));
                if answer.status.success() && found {
                    break;
                }
                std::thread::sleep(remaining().min(Duration::from_millis(100)));
            }
        }
    }
}

impl Drop for Names {
    fn drop(&mut self) {
        let lines = format!("/{}/d", Self::MARK);
        let _ = sudo(&["sed", "-i", &lines, "/etc/hosts"]).status();
        Self::network("del");
    }
}

/// The rule of each refused connection to this server.
fn refusals(owner: &Owner, host: &str, port: u16) -> Vec<String> {
    let run = RunId::new(owner.runs().pop().unwrap()).unwrap();
    let log = read_run_log(&owner.paths().run_log_path(&run)).unwrap();
    let events = log.events.into_iter();
    events
        .filter_map(|event| match event {
            LogEvent::Connection {
                host: name,
                port: number,
                decision: ConnectionDecision::Blocked,
                rule,
                ..
            } if (&*name, number) == (host, port) => Some(rule),
            _ => None,
        })
        .collect()
}

#[test]
fn a_listed_name_opens_no_private_network_and_no_metadata_address() {
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    let _names = Names::new();
    let page = "the page of shop.example\n";
    let ask = |more: &str, host: &str| {
        format!("echo '{host}:'; curl -skf {more} --max-time 60 https://{host}/page; ")
    };
    // The control: outside, every address answers, by its name and by its number.
    for (name, number) in Names::INSIDE {
        let mut shell = Command::new("/bin/sh");
        let both = ask("", name) + &ask("", number);
        let (out, _) = works(shell.env_clear().args(["-c", &both]));
        assert_eq!(out, format!("{name}:\n{page}{number}:\n{page}"));
    }

    let names = Names::INSIDE
        .map(|(name, _)| format!("\"{name}\", "))
        .concat();
    owner.rules(&format!("allowed_servers = [{names}\"shop.example\"]\n"));
    let (mut script, mut refused) = (String::new(), String::new());
    for (name, number) in Names::INSIDE {
        script += &(ask("", name) + &ask("--noproxy '*'", number));
        refused += &format!("{name}:\n{number}:\n");
    }
    // The neighbour: a name on the same list that leads to a public address far away.
    script += &ask("", "shop.example");
    let (out, err) = works(&mut owner.script(&script));
    assert_eq!(out, format!("{refused}shop.example:\n{page}"), "{err}");
    for (name, _) in Names::INSIDE {
        let rules = refusals(&owner, name, 443);
        // nono writes down the same refusal once more, under its own name.
        assert!(rules.iter().any(|r| r == "address-refused"), "{rules:?}");
        let known = ["address-refused", "nono"];
        assert!(rules.iter().all(|r| known.contains(&&**r)), "{rules:?}");
    }
    owner.nothing_is_left();
}

/// Sends something that is no HTTP through the tunnel of the yard, and prints the answer.
const OTHER_PROTOCOL: &str = r#"
import base64, os, socket, urllib.parse
proxy = urllib.parse.urlsplit(os.environ['HTTPS_PROXY'])
key = base64.b64encode(f'{proxy.username or ""}:{proxy.password or ""}'.encode()).decode()
s = socket.create_connection((proxy.hostname, proxy.port), 60)
to = 'shop.example:8080'
s.sendall(f'CONNECT {to} HTTP/1.1\r\nHost: {to}\r\nProxy-Authorization: Basic {key}\r\n\r\n'.encode())
answer = b''
while b'\r\n\r\n' not in answer:
    part = s.recv(4096)
    if not part:
        raise SystemExit(f'no tunnel: {answer}')
    answer += part
s.sendall(b'SSH-2.0-test\r\n')
while part := s.recv(4096):
    answer += part
print(answer.decode())
"#;

#[test]
fn a_yard_gets_out_neither_over_port_80_nor_with_plain_http() {
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    // The server of ci.yml gives the same page on both ports without encryption, and on 443 with it.
    let page = "the page of shop.example";
    let urls = ["http://shop.example/", "http://shop.example:8080/"];
    // The control: outside, both ports answer.
    for url in urls {
        let mut curl = Command::new("/usr/bin/curl");
        let (out, _) = works(curl.env_clear().args(["-sf", url]));
        assert_eq!(out, format!("{page}\n"));
    }

    owner.rules("allowed_servers = [\"shop.example\", \"shop.example:8080\"]\n");
    // Once as usual, and once through a tunnel, where the filter sees only bytes.
    let mut script = String::new();
    for url in urls {
        for way in ["", "-p -x \"$HTTPS_PROXY\""] {
            script += &format!("curl -s {way} --max-time 60 {url} | grep -F '{page}'; ");
        }
    }
    script += "echo tried; ";
    // The neighbours: another protocol on the same port, and the encrypted page.
    script += &format!("/usr/bin/python3 -I -c \"$1\" | grep -F '{page}' | sed 's/^/other: /'; ");
    script += "curl -skf --max-time 60 https://shop.example/page";
    let words = ["--", "/bin/sh", "-c", &script, "sh", OTHER_PROTOCOL];
    let (out, err) = works(&mut owner.run(&words));
    let allowed = format!("tried\nother: {page}\n{page}\n");
    assert_eq!(out, allowed, "{err}");
    let rules = refusals(&owner, "shop.example", 8080);
    assert!(rules.iter().any(|rule| rule == "plain-http"), "{rules:?}");
    owner.nothing_is_left();
}

/// nono answers a request without the password of its proxy with 407 and then closes the connection
/// without saying so. A Git that has to ask first gives up there, so it must give the password at once.
#[test]
fn git_fetches_over_https_from_a_listed_server() {
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    // The certificate of the server of ci.yml is only a planted one.
    let fetch = "export GIT_SSL_NO_VERIFY=1; cd \"$(mktemp -d)\" && git init -q . && \
        git fetch -q https://shop.example/shop.git main && git show FETCH_HEAD:WORD";
    let word = "from the repository\n";
    // The control: outside, without a proxy, the same commands work.
    let mut shell = Command::new("/bin/sh");
    let (out, _) = works(
        shell
            .env_clear()
            .env("TMPDIR", &owner.base)
            .args(["-c", fetch]),
    );
    assert_eq!(out, word);

    owner.rules("allowed_servers = [\"shop.example\"]\n");
    // The neighbour: the password opens no server that is not on the list.
    let script = format!("{fetch}; git ls-remote https://chatgpt.com/shop.git; echo \"exit $?\"");
    let (out, err) = works(&mut owner.script(&script));
    assert_eq!(out, format!("{word}exit 128\n"), "{err}");
    assert!(err.contains("response 403"), "{err}");
    // And Git gave the password with its first request.
    assert_eq!(refusals(&owner, "shop.example", 443), [""; 0], "{err}");
    let other = refusals(&owner, "chatgpt.com", 443);
    assert!(
        !other.is_empty() && other.iter().all(|rule| rule == "nono"),
        "{other:?}"
    );
    owner.nothing_is_left();
}

/// Some programs start Git with a cleaned environment: Hugo passes the proxy and the home on, but no
/// variable of Git. The yard's `.gitconfig` reaches Git there too. A `.gitconfig` that the owner put
/// into the yard stays, and the variable alone helps Git there.
#[test]
fn git_fetches_over_https_also_with_a_cleaned_environment() {
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    owner.rules("allowed_servers = [\"shop.example\"]\n");
    let ask = "git -c http.sslVerify=false ls-remote https://shop.example/shop.git main | cut -f2";
    let cleaned = format!(
        "env -i HOME=\"$HOME\" PATH=\"$PATH\" HTTPS_PROXY=\"$HTTPS_PROXY\" /bin/sh -c '{ask}'"
    );
    let config = owner.home("yard-1").join(".gitconfig");
    let branch = "refs/heads/main\n";

    // The control: only the cleaned environment has lost the variable.
    let script = format!(
        "echo \"$GIT_HTTP_PROXY_AUTHMETHOD\"; {}; {cleaned}",
        cleaned.replace(ask, "echo \"[$GIT_HTTP_PROXY_AUTHMETHOD]\"")
    );
    let (out, err) = works(&mut owner.script(&script));
    assert_eq!(out, format!("basic\n[]\n{branch}"), "{err}");
    assert_eq!(refusals(&owner, "shop.example", 443), [""; 0], "{err}");
    let written = fs::read_to_string(&config).unwrap();
    assert!(written.starts_with("# Written by Sandyard at each start: "));

    // Another one of Sandyard, as an older version wrote it for pushing, is written anew.
    let old = "# Written by Sandyard at each start: Git reaches GitHub only through the Git route.\n\
        [url \"http://git.sandyard.internal/Owner/Repo\"]\n\tinsteadOf = https://github.com/Owner/Repo\n";
    fs::write(&config, old).unwrap();
    let (out, err) = works(&mut owner.script(&cleaned));
    assert_eq!(out, branch, "{err}");
    assert_eq!(fs::read_to_string(&config).unwrap(), written);

    // The owner's own one stays, letter for letter.
    let own = "[user]\n\tname = Owner\n";
    fs::write(&config, own).unwrap();
    // Not asserted, because a later nono may repair it: here the cleaned environment does not help.
    let (out, err) = works(&mut owner.script(&cleaned));
    println!("the owner's own .gitconfig, cleaned environment: {out:?}\n{err}");
    let (out, err) = works(&mut owner.script(&format!("git config --global user.name; {ask}")));
    assert_eq!(out, format!("Owner\n{branch}"), "{err}");
    assert_eq!(fs::read_to_string(&config).unwrap(), own);
    owner.nothing_is_left();
}
