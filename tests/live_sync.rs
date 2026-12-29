//! `sandyard sync` into real yards, with an agent that works on meanwhile.

mod helpers;

use helpers::{
    failpoints::*,
    git::git_command,
    owner::{self, Owner, end, words},
    terminal::Guard,
};
use sandyard::{types::*, yards::read_copy_metadata};
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        roles();
    }
    role
};

const REF: &str = "refs/sandyard/yours/main";
const PATIENCE: Duration = Duration::from_secs(60);

/// Works in its copy until the test lets it go: a new file in the index, a changed file and a new
/// one. Its own number goes into a file all the time.
const AGENT: &str = "set -e
    echo staged > staged; git add staged
    echo changed > file; echo new > new
    echo ready
    while [ ! -e /home/yard/done ]; do echo $$ >> /home/yard/beat; sleep 0.02; done";

type Ended = (Option<i32>, String, String);

fn project(lab: &Lab) -> PathBuf {
    lab.base.join("project")
}

fn yard(lab: &Lab) -> PathBuf {
    lab.paths().yards_dir.join("yard-1")
}

fn copy(lab: &Lab) -> PathBuf {
    let found = names(&yard(lab)).into_iter();
    let mut found = found.filter(|name| name.starts_with("copy-") && !name.contains('.'));
    yard(lab).join(found.next().unwrap())
}

fn note(lab: &Lab) -> CopyMetadata {
    read_copy_metadata(&copy(lab).with_extension("json")).unwrap()
}

fn rev(dir: &Path, name: &str) -> String {
    git(dir, &["rev-parse", "-q", "--verify", name])
        .trim()
        .to_owned()
}

fn commit(lab: &Lab, name: &str, text: &str) -> String {
    let project = project(lab);
    fs::write(project.join(name), text).unwrap();
    git(&project, &["add", "--", name]);
    git(&project, &["commit", "-qm", &format!("The owner's {name}")]);
    rev(&project, "HEAD")
}

fn large_commit(lab: &Lab, megabytes: usize) {
    let mut content = vec![0; megabytes << 20];
    let mut random = fs::File::open("/dev/urandom").unwrap();
    random.read_exact(&mut content).unwrap();
    fs::write(project(lab).join("large"), content).unwrap();
    git(&project(lab), &["add", "large"]);
    git(&project(lab), &["commit", "-qm", "large"]);
}

fn sync(lab: &Lab) -> Ended {
    end(lab.sandyard().arg("sync"))
}

/// `sync` in the background.
fn syncing(lab: &Lab) -> Child {
    let mut command = lab.sandyard();
    command.arg("sync").stdin(Stdio::null());
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    command.spawn().unwrap()
}

fn exec(lab: &Lab, command: &[&str]) -> Ended {
    end(lab
        .sandyard()
        .args(["exec", "--"])
        .args(command)
        .stdin(Stdio::null()))
}

fn delivered(ended: &Ended) {
    let (code, out, err) = ended;
    println!("{out}{err}");
    assert_eq!(*code, Some(0), "{out}{err}");
    assert!(
        out.starts_with("The yard reports the delivery of "),
        "{out}"
    );
}

/// Everything of the agent: each file with its number, its time and its content. Only the objects
/// and the refs of a delivery may be new.
fn work(copy: &Path) -> BTreeMap<PathBuf, (u64, i64, i64, Vec<u8>)> {
    let mut all = BTreeMap::new();
    let mut open = vec![copy.to_owned()];
    while let Some(dir) = open.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.strip_prefix(copy).unwrap().to_owned();
            if name == Path::new(".git/objects") || name == Path::new(".git/refs/sandyard") {
                continue;
            }
            let info = path.symlink_metadata().unwrap();
            if info.is_dir() {
                open.push(path);
            } else if info.is_file() {
                let text = fs::read(&path).unwrap();
                all.insert(name, (info.ino(), info.mtime(), info.mtime_nsec(), text));
            }
        }
    }
    all
}

/// Neither a lock nor a half file in the copy, and no bundle outside.
fn nothing_of_a_transfer_is_left(lab: &Lab) {
    let mut open = vec![copy(lab).join(".git")];
    let mut packs = Vec::new();
    while let Some(dir) = open.pop() {
        for name in names(&dir) {
            let path = dir.join(&name);
            if path.symlink_metadata().unwrap().is_dir() {
                open.push(path);
                continue;
            }
            let ours = ["sandyard-import", "shallow.lock"].contains(&&*name);
            let half = [".lock", ".keep"].iter().any(|end| name.ends_with(end));
            assert!(!ours && !half && !name.starts_with("tmp_"), "{path:?}");
            if name.ends_with(".pack") {
                packs.push(path);
            }
        }
    }
    for pack in packs {
        assert!(pack.with_extension("idx").exists(), "{pack:?}");
    }
    assert!(!yard(lab).join("sync").exists());
    let fsck = git_command(&copy(lab))
        .args(["fsck", "--full", "--strict"])
        .output()
        .unwrap();
    assert!(fsck.status.success(), "{fsck:?}");
}

fn sync_lines(events: &[LogEvent]) -> Vec<DeliveryStatus> {
    let lines = events.iter().filter_map(|event| match event {
        LogEvent::Sync { status, .. } => Some(*status),
        _ => None,
    });
    lines.collect()
}

fn started(lab: &Lab, script: &str) -> Run {
    let mut run = lab.start(&lab.plan(script));
    run.says("ready");
    run
}

fn let_go(lab: &Lab) {
    fs::write(yard(lab).join("home/done"), "").unwrap();
}

#[test]
fn a_sync_brings_a_ref_and_the_agent_works_on() {
    let Some(lab) = Lab::new() else { return };
    let run = &mut started(&lab, AGENT);
    let copy = copy(&lab);
    let home = yard(&lab).join("home");
    let beat = || helpers::line("the agent works", PATIENCE, &home.join("beat"), || {});

    // The owner commits. A file that is not committed and every hook stay outside.
    commit(&lab, ".env", "TOKEN=made-up\n");
    let tip = commit(&lab, "file", "two\n");
    let secret = project(&lab).join("untracked");
    fs::write(&secret, "only for the owner").unwrap();
    let ran = lab.base.join("a-hook-ran");
    let hooks = project(&lab).join(".git/hooks");
    fs::create_dir_all(&hooks).unwrap();
    for name in [
        "post-commit",
        "pre-push",
        "pre-auto-gc",
        "post-checkout",
        "reference-transaction",
        "post-index-change",
    ] {
        let hook = hooks.join(name);
        helpers::write(
            &hook,
            format!("#!/bin/sh\ntouch '{}'\n", ran.display()),
            0o755,
        );
    }

    let before = (work(&copy), note(&lab).base_commit, run.process("sh"));
    let beats = beat().lines().count();
    let ended = sync(&lab);
    delivered(&ended);
    assert!(ended.1.contains("Nobody outside has checked"), "{ended:?}");
    // The owner reads the name of a committed file that looks like a secret before anything goes.
    let (before_it, _) = ended.2.split_once("Sending your commits up to").unwrap();
    assert!(
        before_it.contains("Their names look like secrets:\n") && before_it.contains("\".env\""),
        "{ended:?}"
    );
    let more = beat();
    assert!(more.lines().count() > beats, "the agent stood still");
    let mut numbers: Vec<_> = more.lines().collect();
    numbers.dedup();
    assert_eq!(numbers.len(), 1, "{numbers:?}");
    // The same program, HEAD, branch, index and files.
    let after = (work(&copy), note(&lab).base_commit, run.process("sh"));
    for (name, file) in &before.0 {
        assert!(after.0.get(name) == Some(file), "{name:?} changed");
    }
    assert!(before == after, "something is new in the copy");
    assert_eq!(rev(&copy, REF), tip);
    assert_eq!(rev(&copy, "HEAD"), before.1);
    assert_eq!(note(&lab).offers, std::slice::from_ref(&tip));
    nothing_of_a_transfer_is_left(&lab);
    let (_, tmp, _) = exec(&lab, &["/usr/bin/ls", "-A", "/tmp"]);
    assert!(!tmp.contains("sandyard-import"), "{tmp}");

    // What the agent reads.
    let read = |name: &str| exec(&lab, &["/usr/bin/cat", &format!("/run/sandyard/{name}")]).1;
    until("the guide is fresh", Duration::from_secs(2), || {
        read("yard.txt").contains("Last delivery")
    });
    let text = read("yard.txt");
    println!("{text}");
    assert!(text.contains("commits: reported, 20"), "{text}");
    assert!(text.contains(&format!(
        ", to {REF}. Only the yard says so, nobody outside"
    )));
    let json: serde_json::Value = serde_json::from_str(&read("yard.json")).unwrap();
    assert_eq!(
        (&json["synced_ref"], &json["last_sync_status"]),
        (&REF.into(), &"reported".into())
    );
    assert!(json["last_sync_time"].is_string());

    // No hook ran, and nothing of the owner came along that is not committed. Both controls: Git
    // itself runs the hooks, and the committed file is there.
    assert!(!ran.exists());
    let id = |file: &str| {
        git(&project(&lab), &["hash-object", file])
            .trim()
            .to_owned()
    };
    let has = |id: &str| {
        let look = git_command(&copy).args(["cat-file", "-e", id]).output();
        look.unwrap().status.success()
    };
    assert!(has(&id("file")) && has(&id(".env")) && !has(&id("untracked")));
    let place = project(&lab);
    let (code, _, _) = exec(&lab, &["/usr/bin/ls", place.to_str().unwrap()]);
    assert_eq!(code, Some(2));
    git(&place, &["commit", "-q", "--allow-empty", "-m", "control"]);
    assert!(ran.exists());

    // Another worktree of the same project has the yard, but not this copy.
    let other = lab.base.join("other");
    git(
        &place,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "other",
            other.to_str().unwrap(),
        ],
    );
    fs::write(other.join("foreign"), "foreign").unwrap();
    git(&other, &["add", "foreign"]);
    git(&other, &["commit", "-qm", "foreign"]);
    let foreign = rev(&other, "HEAD");
    let (code, out, err) = end(lab
        .sandyard()
        .args(["sync", "--yard", "yard-1"])
        .current_dir(&other));
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    assert!(err.contains("another worktree"), "{err}");
    assert!(!has(&foreign));
    assert_eq!(rev(&copy, REF), tip);

    let_go(&lab);
    assert_eq!(run.finished().reason, EndReason::CommandExited);
    use DeliveryStatus::{Failed, Reported};
    assert_eq!(sync_lines(&run.events()), [Reported, Failed]);
    run.vanishes(&[]);
}

/// The yard has checked everything and waits. Then the last looks of the supervisor find what has
/// happened meanwhile.
#[test]
fn what_happens_just_before_the_ref_is_published_leaves_the_old_one() {
    for what in ["stop", "agent ends", "owner gone", "supervisor killed"] {
        println!("{what}");
        let Some(lab) = Lab::new() else { return };
        let killed = what == "supervisor killed";
        lab.fail(["hold SyncReady", "kill SyncReady"][usize::from(killed)]);
        let run = &mut started(&lab, AGENT);
        let copy = copy(&lab);
        let old = rev(&copy, "HEAD");
        git(&copy, &["update-ref", REF, "HEAD"]);
        commit(&lab, "file", "two\n");
        let mut owner = syncing(&lab);
        if !killed {
            lab.until_held();
        }
        match what {
            "stop" => {
                let mut stop = Command::new("/usr/bin/systemctl");
                stop.args(["--user", "--no-block", "stop", &run.unit]);
                assert!(stop.status().unwrap().success());
                until("the order has come", PATIENCE, || {
                    owner::property(&run.unit, "ActiveState") == "deactivating"
                });
            }
            "agent ends" => {
                let agent = run.process("sh");
                let_go(&lab);
                until("the agent has ended", PATIENCE, || {
                    !Path::new(&format!("/proc/{agent}")).exists()
                });
            }
            "owner gone" => owner.kill().unwrap(),
            _ => (),
        }
        lab.release();
        let (code, out, err) = words(owner::wait(owner));
        println!("{out}{err}");
        assert!(!lab.hold_ran_out());
        assert!(!out.contains("reports the delivery"), "{out}");
        let lines = match what {
            "owner gone" => {
                // The yard goes on, and the next delivery arrives.
                until("the delivery has ended", PATIENCE, || {
                    sync_lines(&run.events()).len() == 1
                });
                assert_eq!(rev(&copy, REF), old);
                nothing_of_a_transfer_is_left(&lab);
                delivered(&sync(&lab));
                assert_ne!(rev(&copy, REF), old);
                let_go(&lab);
                assert_eq!(run.finished().reason, EndReason::CommandExited);
                vec![DeliveryStatus::Failed, DeliveryStatus::Reported]
            }
            "supervisor killed" => {
                // Nobody can tell the owner, and nobody writes the log.
                assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
                assert!(err.contains("It is unknown whether"), "{err}");
                let _ = run.end();
                assert_eq!(rev(&copy, REF), old);
                vec![]
            }
            _ => {
                assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
                assert!(err.contains("sandyard: refused: yard-stopped\n"), "{err}");
                assert!(err.contains("Nothing was delivered."), "{err}");
                assert!(err.contains("Start the yard again with the same"), "{err}");
                let reason = match what {
                    "stop" => EndReason::StoppedByOwner,
                    _ => EndReason::CommandExited,
                };
                assert_eq!(run.finished().reason, reason);
                assert_eq!(rev(&copy, REF), old);
                vec![DeliveryStatus::Failed]
            }
        };
        nothing_of_a_transfer_is_left(&lab);
        if !killed {
            assert_eq!(sync_lines(&run.events()), lines);
        }
    }
}

/// The supervisor hears of the end of an `exec` in the same look in which it finds the order to stop.
/// The log can wait for a disk, so the line about it comes after the stop.
#[test]
fn an_exec_that_ends_just_before_the_go_ahead_is_not_logged_before_the_stop() {
    let Some(lab) = Lab::new() else { return };
    lab.fail("hold SyncReady");
    let at_stop = lab.base.join(LOG_AT_STOP);
    fs::write(&at_stop, "").unwrap();
    let run = &mut started(&lab, AGENT);
    let home = yard(&lab).join("home");
    let script = "echo in; until [ -e ~/leave ]; do sleep 0.02; done; touch ~/left; exit 5";
    let mut exec = lab.sandyard();
    exec.args(["exec", "--", "/bin/sh", "-c", script]);
    exec.stdin(Stdio::null()).stdout(Stdio::piped());
    let mut exec = Guard(exec.spawn().unwrap());
    let mut line = [0; 3];
    exec.0.stdout.take().unwrap().read_exact(&mut line).unwrap();
    commit(&lab, "file", "two\n");
    let owner = syncing(&lab);
    lab.until_held();
    let works = || {
        let all = run.processes();
        all.iter().any(|(_, line)| line.contains("touch ~/left"))
    };
    assert!(works(), "{:?}", run.processes());
    fs::write(home.join("leave"), "").unwrap();
    until("the exec has ended", PATIENCE, || {
        home.join("left").exists() && !works()
    });
    // The starter tells it a moment later, and the supervisor does not listen yet.
    std::thread::sleep(Duration::from_secs(1));
    let mut stop = Command::new("/usr/bin/systemctl");
    stop.args(["--user", "--no-block", "stop", &run.unit]);
    assert!(stop.status().unwrap().success());
    until("the order has come", PATIENCE, || {
        owner::property(&run.unit, "ActiveState") == "deactivating"
    });
    lab.release();
    owner::wait(owner);
    assert_eq!(run.finished().reason, EndReason::StoppedByOwner);
    assert!(!lab.hold_ran_out());
    let is_exec = |event: &LogEvent| matches!(event, LogEvent::Exec { exit_code, .. } if *exit_code == Some(5));
    // The control: the supervisor has heard of it, and the log was there.
    let events = run.events();
    assert!(events.iter().any(is_exec), "{events:?}");
    let before = fs::read_to_string(&at_stop).unwrap();
    let before = before.lines().map(|l| serde_json::from_str(l).unwrap());
    let before: Vec<LogEvent> = before.collect();
    assert!(matches!(before[0], LogEvent::Start { .. }), "{before:?}");
    assert!(!before.iter().any(is_exec), "{before:?}");
    run.vanishes(&[]);
}

/// The go-ahead is out, and the ref is there. A stop now takes nothing back, and nobody says that
/// the delivery failed.
#[test]
fn a_stop_right_after_the_ref_is_published_keeps_the_whole_new_one() {
    for what in ["stop", "supervisor killed", "owner gone"] {
        println!("{what}");
        let Some(lab) = Lab::new() else { return };
        lab.fail("hold SyncConfirmed");
        let run = &mut started(&lab, AGENT);
        let copy = copy(&lab);
        let tip = commit(&lab, "file", "two\n");
        let mut owner = syncing(&lab);
        lab.until_held();
        until("the ref is there", PATIENCE, || {
            fs::read_to_string(copy.join(".git").join(REF)).is_ok_and(|text| text.trim() == tip)
        });
        match what {
            "stop" => {
                let mut stop = Command::new("/usr/bin/systemctl");
                stop.args(["--user", "--no-block", "stop", &run.unit]);
                assert!(stop.status().unwrap().success());
                until("the order has come", PATIENCE, || {
                    owner::property(&run.unit, "ActiveState") == "deactivating"
                });
            }
            "owner gone" => owner.kill().unwrap(),
            _ => kill(run.process("internal-supervisor")),
        }
        lab.release();
        let (code, out, err) = words(owner::wait(owner));
        println!("{out}{err}");
        assert!(!lab.hold_ran_out());
        assert!(!err.contains("Nothing was delivered"), "{err}");
        if what != "owner gone" {
            let reported = code == Some(0) && out.contains("reports the delivery");
            assert!(reported || err.contains("unknown whether"), "{out}{err}");
        } else {
            let_go(&lab);
        }
        let _ = run.end();
        assert_eq!(rev(&copy, REF), tip);
        if what != "supervisor killed" {
            let lines = sync_lines(&run.events());
            assert!(
                matches!(
                    lines[..],
                    [DeliveryStatus::Reported | DeliveryStatus::Unknown]
                ),
                "{lines:?}"
            );
            nothing_of_a_transfer_is_left(&lab);
        }
        let fsck = git_command(&copy)
            .args(["fsck", "--full", "--strict"])
            .output();
        assert!(fsck.unwrap().status.success());
        assert!(note(&lab).base_commit != tip);
    }
}

/// A small file system in the place of the owner's disk, only in the throwaway machine.
struct Mounted(PathBuf);

impl Mounted {
    fn new(lab: &Lab) -> Self {
        assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
        let (place, image) = (lab.base.join("share"), lab.base.join("disk.img"));
        let owner = fs::metadata(&place).unwrap();
        let file = fs::File::create_new(&image).unwrap();
        file.set_len(4 << 30).unwrap();
        let root = format!("root_owner={}:{}", owner.uid(), owner.gid());
        let make = Command::new("mkfs.ext4")
            .args(["-q", "-m", "0", "-E", &root])
            .arg(&image)
            .status();
        assert!(make.unwrap().success());
        let mount = Command::new("sudo")
            .args(["-n", "mount", "-o", "loop,nosuid,nodev"])
            .args([&image, &place])
            .status();
        assert!(mount.unwrap().success());
        Self(place)
    }

    /// What `statvfs` calls free, as Sandyard's own look reads it.
    fn free(&self) -> u64 {
        let disk = fs::File::open(&self.0).unwrap();
        let mut stat = std::mem::MaybeUninit::uninit();
        // SAFETY: `disk` is open and `stat` has space for one `statvfs` record.
        let got = unsafe { libc::fstatvfs(disk.as_raw_fd(), stat.as_mut_ptr()) };
        assert_eq!(got, 0);
        // SAFETY: `fstatvfs` succeeded and initialized `stat`.
        let stat = unsafe { stat.assume_init() };
        stat.f_bavail * stat.f_frsize
    }

    fn fill(&self, leave: u64) {
        // The file system needs some blocks for its own lists, so the last ones go one by one.
        let spare = 64 << 20;
        let mut fill = Command::new("/usr/bin/fallocate");
        fill.args(["-l", &(self.free() - leave.max(spare)).to_string()]);
        assert!(fill.arg(self.0.join("filler")).status().unwrap().success());
        if leave < spare {
            self.fill_to_the_end();
        }
    }

    /// Writes until the disk reads full. ext4 can give a few blocks back after a write has found no
    /// room, so what is written goes down to the disk, and then those are taken too.
    fn fill_to_the_end(&self) {
        let mut rest = fs::File::create(self.0.join("rest")).unwrap();
        // Well inside the 20 seconds for which the supervisor is held.
        let (began, limit) = (Instant::now(), Duration::from_secs(10));
        let mut rounds = 0;
        while rounds < 20 && began.elapsed() < limit {
            rounds += 1;
            let no_room = loop {
                if let Err(error) = rest.write_all(&[0; 4096]) {
                    break error;
                }
                assert!(began.elapsed() < limit, "the small disk has no end");
            };
            assert_eq!(no_room.raw_os_error(), Some(libc::ENOSPC), "{no_room}");
            rest.sync_all().unwrap();
            if self.free() == 0 {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!(
            "the small disk never read full: {} bytes are still free after {rounds} rounds in {:?}",
            self.free(),
            began.elapsed()
        );
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        let end = Command::new("sudo")
            .args(["-n", "umount"])
            .arg(&self.0)
            .status();
        if !end.is_ok_and(|s| s.success()) && !std::thread::panicking() {
            panic!("the small file system is still mounted");
        }
    }
}

/// The disk fills up after the yard has checked the commits and before the go-ahead. The supervisor
/// is held then, so its own last look has to find it. The run ends as at every low disk.
#[test]
fn a_low_or_full_disk_just_before_the_ref_is_published_leaves_the_old_one() {
    if !may_flood() {
        return;
    }
    for full in [false, true] {
        let Some(lab) = Lab::new() else { return };
        let mount = Mounted::new(&lab);
        lab.fail("hold SyncReady");
        let mut plan = lab.plan(AGENT);
        plan.reserve = Some(1 << 30);
        let mut run = lab.start(&plan);
        run.says("ready");
        let copy = copy(&lab);
        let old = rev(&copy, "HEAD");
        git(&copy, &["update-ref", REF, "HEAD"]);
        commit(&lab, "file", "two\n");
        let owner = syncing(&lab);
        lab.until_held();
        let free = mount.free();
        let leave = if full { 0 } else { 900 << 20 };
        mount.fill(leave);
        // The last look before the supervisor takes its own. Full means full, not nearly.
        let now = mount.free();
        println!("{free} bytes were free, now {now}");
        assert!(if full { now == 0 } else { now < 1 << 30 }, "{now}");
        lab.release();
        let (code, out, err) = words(owner::wait(owner));
        println!("{out}{err}");
        assert!(!lab.hold_ran_out());
        assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
        assert!(err.contains("refused: disk-reserve-low\n"), "{err}");
        assert!(err.contains("Nothing was delivered."), "{err}");
        assert_eq!(run.finished().reason, EndReason::DiskReserveLow);
        assert_eq!(rev(&copy, REF), old);
        nothing_of_a_transfer_is_left(&lab);
        assert_eq!(sync_lines(&run.events()), [DeliveryStatus::Failed]);
        // The disk goes only when nothing of the yard uses it any more.
        drop(mount);
        run.vanishes(&[]);
    }
}

/// One line through the supervisor into the yard and back, again and again.
struct Echo {
    child: Guard,
    input: std::process::ChildStdin,
    output: BufReader<std::process::ChildStdout>,
}

impl Echo {
    fn new(lab: &Lab) -> Self {
        let mut command = lab.sandyard();
        command.args(["exec", "--", "/usr/bin/cat"]);
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let mut echo = Self {
            input: child.stdin.take().unwrap(),
            output: BufReader::new(child.stdout.take().unwrap()),
            child: Guard(child),
        };
        echo.ask();
        echo
    }

    fn ask(&mut self) -> Duration {
        let began = Instant::now();
        self.input.write_all(b"x\n").unwrap();
        let mut line = String::new();
        self.output.read_line(&mut line).unwrap();
        assert_eq!(line, "x\n");
        began.elapsed()
    }
}

fn shown(what: &str, mut times: Vec<Duration>) -> Duration {
    times.sort();
    let (middle, longest) = (times[times.len() / 2], times[times.len() - 1]);
    println!(
        "{what}: {} times, middle {middle:?}, longest {longest:?}",
        times.len()
    );
    longest
}

/// The first line of `sync` that says that the supervisor has the request.
fn accepted(sync: &mut Child) -> BufReader<std::process::ChildStderr> {
    let mut news = BufReader::new(sync.stderr.take().unwrap());
    let mut line = String::new();
    while !line.contains("The yard has the request.") {
        line.clear();
        assert_ne!(news.read_line(&mut line).unwrap(), 0, "sync has ended");
    }
    news
}

#[test]
fn the_yard_is_served_while_a_large_delivery_goes_on_and_a_stop_does_not_wait_for_one() {
    let Some(owner) = Owner::new() else { return };
    owner.rules("allowed_servers = ['shop.example.test:443', 'other.example.test:443']\n");
    let script = "echo ready; while [ ! -e /home/yard/done ]; do sleep 0.05; done";
    let mut agent = Guard(owner.script(script).stdout(Stdio::piped()).spawn().unwrap());
    let mut ready = String::new();
    let mut out = BufReader::new(agent.0.stdout.take().unwrap());
    out.read_line(&mut ready).unwrap();
    assert_eq!(ready, "ready\n");
    let mut echo = Echo::new(&owner);
    let idle = (0..200).map(|_| {
        std::thread::sleep(Duration::from_millis(1));
        echo.ask()
    });
    shown("a line there and back without a delivery", idle.collect());

    large_commit(&owner, 200);
    let began = Instant::now();
    let mut first = syncing(&owner);
    let mut news = accepted(&mut first);
    // The other work of the supervisor, each once, while the commits are prepared.
    let second = Instant::now();
    let (code, _, err) = sync(&owner);
    let busy = second.elapsed();
    assert_eq!(code, Some(REFUSAL_EXIT_CODE));
    assert!(err.contains("sandyard: refused: sync-busy\n"), "{err}");
    let denied = Instant::now();
    let (code, _, err) = end(owner.sandyard().args(["deny", "shop.example.test"]));
    assert_eq!(code, Some(0), "{err}");
    let denied = denied.elapsed();
    let mut times = Vec::new();
    while first.try_wait().unwrap().is_none() {
        assert!(began.elapsed() < PATIENCE, "the delivery does not end");
        times.push(echo.ask());
        std::thread::sleep(Duration::from_millis(1));
    }
    let whole = began.elapsed();
    let mut rest = String::new();
    news.read_to_string(&mut rest).unwrap();
    let ended = first.wait_with_output().unwrap();
    assert!(ended.status.success(), "{rest}");
    assert_eq!(rev(&copy(&owner), REF), rev(&project(&owner), "HEAD"));
    println!("200 MiB delivered after {whole:?}; busy after {busy:?}; deny took {denied:?}");
    let longest = shown("a line there and back during it", times);
    assert!(longest < Duration::from_secs(1), "{longest:?}");
    assert!(busy < Duration::from_secs(5) && denied < Duration::from_secs(5));
    drop(echo.input);
    assert_eq!(echo.child.end().code(), Some(0));

    // A stop in the middle of the next preparation.
    commit(&owner, "file", "two\n");
    let mut next = syncing(&owner);
    let mut news = accepted(&mut next);
    let stop = Instant::now();
    let (code, _, err) = end(owner.sandyard().arg("stop"));
    assert_eq!(code, Some(0), "{err}");
    let stop = stop.elapsed();
    let mut rest = String::new();
    news.read_to_string(&mut rest).unwrap();
    assert!(!next.wait().unwrap().success());
    println!("stopped after {stop:?}\n{rest}");
    assert!(rest.contains("sandyard: refused: yard-stopped\n"), "{rest}");
    assert!(stop < whole, "{stop:?}");
    agent.end();
    nothing_of_a_transfer_is_left(&owner);
    assert_ne!(rev(&copy(&owner), REF), rev(&project(&owner), "HEAD"));
    owner.nothing_is_left();
}

// ---------------------------------------------------------------------------
// From the sync to the owner's branch
// ---------------------------------------------------------------------------

/// Starts this agent in a run of its own, and returns once it says `ready`.
fn agent(owner: &Owner, words: &[&str]) -> Guard {
    let mut command = owner.run(words);
    let mut agent = Guard(
        command
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    let out = agent.0.stdout.take().unwrap();
    let mut out = BufReader::new(out);
    while line != "ready\n" {
        line.clear();
        assert_ne!(out.read_line(&mut line).unwrap(), 0, "the agent has ended");
    }
    // Nobody reads the rest, and it is short.
    std::mem::forget(out);
    agent
}

fn done(owner: &Owner, mut agent: Guard) {
    let_go(owner);
    assert_eq!(agent.end().code(), Some(0));
    fs::remove_file(yard(owner).join("home/done")).unwrap();
    owner.nothing_is_left();
}

fn command(owner: &Owner, word: &str) -> Ended {
    let ended = end(owner.sandyard().arg(word));
    println!("$ sandyard {word}\n{}{}", ended.1, ended.2);
    ended
}

const UNTIL_DONE: &str = "while [ ! -e /home/yard/done ]; do sleep 0.05; done";

#[test]
fn from_the_sync_to_the_landing_only_real_history_counts() {
    for way in ["merge -q --no-edit", "rebase -q", "update-ref"] {
        println!("{way}");
        let Some(owner) = Owner::new() else { return };
        // The last one merges nothing and forges the ref.
        let take = match way {
            "update-ref" => format!("git update-ref {REF} HEAD"),
            way => format!("git {way} {REF}; echo b > more; git add more; git commit -qm More"),
        };
        let script = format!(
            "set -e; echo a > agent; git add agent; git commit -qm Work; echo ready
            until git rev-parse -q --verify {REF} >/dev/null; do sleep 0.05; done
            {take}; touch /home/yard/taken; {UNTIL_DONE}"
        );
        let run = agent(&owner, &["--", "/bin/sh", "-c", &script]);
        let base = note(&owner).base_commit;
        let tip = commit(&owner, "file", "two\n");
        delivered(&sync(&owner));
        until("the agent has taken it", PATIENCE, || {
            yard(&owner).join("home/taken").exists()
        });
        // The yard reports, the agent merges, and still nothing counts outside.
        assert_eq!(note(&owner).base_commit, base);
        assert_eq!(note(&owner).review, None);
        done(&owner, run);

        let (code, _, _) = command(&owner, "land");
        assert_eq!(code, Some(REFUSAL_EXIT_CODE));
        assert_eq!(rev(&project(&owner), "HEAD"), tip);
        let (code, out, err) = command(&owner, "diff");
        if way == "update-ref" {
            assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
            assert_eq!(note(&owner).base_commit, base);
            let (code, _, _) = command(&owner, "land");
            assert_eq!(code, Some(REFUSAL_EXIT_CODE));
            assert_eq!(rev(&project(&owner), "HEAD"), tip);
            continue;
        }
        assert_eq!(code, Some(0), "{err}");
        assert_eq!(note(&owner).base_commit, tip);
        assert!(!out.contains("The owner's file"), "{out}");
        assert!(out.contains("Work") && out.contains("More"), "{out}");
        let (code, _, err) = command(&owner, "land");
        assert_eq!(code, Some(0), "{err}");
        let landed = rev(&project(&owner), "HEAD");
        assert_eq!(landed, rev(&copy(&owner), "HEAD"));
        assert_eq!(
            fs::read_to_string(project(&owner).join("file")).unwrap(),
            "two\n"
        );
        // The next start brings nothing twice.
        let run = agent(
            &owner,
            &["--", "/bin/sh", "-c", &format!("echo ready; {UNTIL_DONE}")],
        );
        assert_eq!(rev(&copy(&owner), "HEAD"), landed);
        done(&owner, run);
    }
}

#[test]
fn an_amended_delivery_warns_and_a_conflict_at_the_next_start_keeps_both_sides() {
    let Some(owner) = Owner::new() else { return };
    let script = format!("echo agent > file; git commit -qam Agent; echo ready; {UNTIL_DONE}");
    let run = agent(&owner, &["--", "/bin/sh", "-c", &script]);
    let inside = copy(&owner);
    let (base, mine) = (note(&owner).base_commit, rev(&inside, "HEAD"));
    let first = commit(&owner, "file", "owner\n");
    let ended = sync(&owner);
    delivered(&ended);
    assert!(!ended.2.contains("Warning"), "{}", ended.2);
    assert_eq!(rev(&inside, REF), first);

    let repo = project(&owner);
    fs::write(repo.join("file"), "owner, amended\n").unwrap();
    git(&repo, &["commit", "-q", "--amend", "-am", "Amended"]);
    let amended = rev(&repo, "HEAD");
    let ended = sync(&owner);
    delivered(&ended);
    let warning = format!("Warning: your branch \"main\" was rewritten from {first} to {amended}");
    assert!(ended.2.contains(&warning), "{}", ended.2);
    assert_eq!(rev(&inside, REF), amended);
    assert_eq!(rev(&inside, "HEAD"), mine);
    assert_eq!(note(&owner).offers, [first, amended.clone()]);
    done(&owner, run);

    // As if a supervisor had died while it prepared a delivery. The next start takes it away.
    let left = yard(&owner).join("sync");
    fs::create_dir(&left).unwrap();
    fs::write(left.join("half a bundle"), "half").unwrap();
    let (code, _, err) = end(&mut owner.script("echo started"));
    assert!(!left.exists());
    assert_eq!(code, Some(REFUSAL_EXIT_CODE));
    assert!(err.contains("refused: git-conflict\n"), "{err}");
    assert_eq!(rev(&copy(&owner), "HEAD"), mine);
    assert_eq!(rev(&repo, "HEAD"), amended);
    let script = format!("echo ready; {UNTIL_DONE}");
    let run = agent(&owner, &["--resolve", "--", "/bin/sh", "-c", &script]);
    assert_eq!(rev(&copy(&owner), "yours/main"), amended);
    assert_eq!(rev(&copy(&owner), "HEAD"), mine);
    done(&owner, run);
    assert_eq!(note(&owner).base_commit, base);
    let (code, _, _) = command(&owner, "land");
    assert_eq!(code, Some(REFUSAL_EXIT_CODE));
}

#[test]
fn delivery_respects_existing_locks_and_indirection() {
    for (case, prepare, remove) in [
        ("lock", "echo held > yours/main.lock", "yours/main.lock"),
        (
            "file link",
            "ln -s /home/yard/target/main yours/main",
            "yours/main",
        ),
        (
            "directory link",
            "rmdir yours; ln -s /home/yard/target yours",
            "yours",
        ),
        (
            "symbolic ref",
            "git --git-dir=../.. symbolic-ref refs/sandyard/yours/main refs/heads/main",
            "yours/main",
        ),
    ] {
        println!("{case}");
        let Some(owner) = Owner::new() else { return };
        let script = format!(
            "set -e; mkdir -p .git/refs/sandyard/yours /home/yard/target
            echo marker > /home/yard/target/main
            (cd .git/refs/sandyard; {prepare})
            echo ready; {UNTIL_DONE}"
        );
        let run = agent(&owner, &["--", "/bin/sh", "-c", &script]);
        let repo = copy(&owner);
        let before = rev(&repo, "refs/heads/main");
        let tip = commit(&owner, "file", "new");
        let (code, _, err) = sync(&owner);
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
        let reason = if case == "lock" {
            "sync-busy"
        } else {
            "sync-failed"
        };
        assert!(
            err.contains(&format!("refused: {reason}\n")) && err.contains("sandyard sync"),
            "{err}"
        );
        let obstacle = repo.join(".git/refs/sandyard").join(remove);
        if case == "lock" {
            assert_eq!(fs::read_to_string(&obstacle).unwrap(), "held\n");
        } else {
            assert!(err.contains("not an ordinary Git ref"), "{err}");
            if case == "symbolic ref" {
                assert_eq!(git(&repo, &["symbolic-ref", REF]).trim(), "refs/heads/main");
            } else {
                assert!(obstacle.is_symlink());
            }
        }
        let target = yard(&owner).join("home/target");
        assert_eq!(fs::read_to_string(target.join("main")).unwrap(), "marker\n");
        assert_eq!(names(&target).len(), 1);
        assert_eq!(rev(&repo, "refs/heads/main"), before);
        fs::remove_file(obstacle).unwrap();
        delivered(&sync(&owner));
        assert_eq!(rev(&repo, REF), tip);
        done(&owner, run);
        nothing_of_a_transfer_is_left(&owner);
    }
}

#[test]
fn deliveries_beside_commits_fetches_and_collection() {
    let Some(owner) = Owner::new() else { return };
    let script = "set -e; n=0; echo ready
        until test -e /home/yard/start; do sleep 0.02; done
        while test ! -e /home/yard/done; do
            n=$((n+1))
            git commit --allow-empty -qm step-$n
            git fetch -q . HEAD:refs/heads/side-$n
            git gc -q --prune=now
            echo $n > /home/yard/count
        done";
    let run = agent(&owner, &["--", "/bin/sh", "-c", script]);
    let home = yard(&owner).join("home");
    let repo = copy(&owner);
    let base = rev(&repo, "HEAD");
    let mut sent = vec![commit(&owner, "file", "seed")];
    delivered(&sync(&owner));
    fs::write(home.join("start"), "").unwrap();
    until("first collection", PATIENCE, || home.join("count").exists());
    let mut arrived = 0;
    for n in 1..=10 {
        let tip = commit(&owner, "file", &n.to_string());
        let ended = sync(&owner);
        if ended.0 == Some(REFUSAL_EXIT_CODE) {
            assert!(ended.2.contains("refused: sync-busy\n"), "{ended:?}");
        } else {
            delivered(&ended);
            arrived += 1;
            sent.push(tip);
        }
        assert!(sent.contains(&rev(&repo, REF)));
    }
    done(&owner, run);
    assert!(arrived > 0);
    let count: usize = fs::read_to_string(home.join("count"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(count > 1);
    let history = git(
        &repo,
        &["log", "--reverse", "--format=%H", &format!("{base}..HEAD")],
    );
    assert_eq!(history.lines().count(), count);
    for (i, id) in history.lines().enumerate() {
        assert_eq!(rev(&repo, &format!("refs/heads/side-{}", i + 1)), id);
    }
    nothing_of_a_transfer_is_left(&owner);
}

#[test]
fn both_guides_remain_readable_during_delivery() {
    let Some(lab) = Lab::new() else { return };
    let mut run = started(
        &lab,
        r#"exec python3 -c '
import json, time
from pathlib import Path
home = Path("/home/yard")
guide = Path("/run/sandyard")
count = 0
print("ready", flush=True)
while True:
    finished = (home/"done").exists()
    try:
        data = json.loads((guide/"yard.json").read_bytes())
        text = (guide/"yard.txt").read_bytes()
        if not 0 < len(text) <= 1024:
            raise ValueError(len(text))
        count += 1
        if finished:
            (home/"last.json").write_text(json.dumps(data))
            (home/"last.txt").write_bytes(text)
            break
    except Exception as error:
        with (home/"errors").open("a") as log:
            print(repr(error), file=log)
        if finished:
            break
    time.sleep(.002)
(home/"count").write_text(str(count))
'"#,
    );
    let home = yard(&lab).join("home");
    for n in 1..=3 {
        commit(&lab, "file", &n.to_string());
        delivered(&sync(&lab));
    }
    let events = run.events();
    let time = events
        .iter()
        .rev()
        .find_map(|event| match event {
            LogEvent::Sync { time, .. } => Some(time.to_rfc3339()),
            _ => None,
        })
        .unwrap();
    until("last delivery published", PATIENCE, || {
        exec(&lab, &["/usr/bin/cat", "/run/sandyard/yard.txt"])
            .1
            .contains(&time)
    });
    let_go(&lab);
    assert_eq!(run.finished().reason, EndReason::CommandExited);
    run.vanishes(&[]);
    let read = |file: &str| fs::read_to_string(home.join(file)).unwrap();
    assert!(!home.join("errors").exists(), "{}", read("errors"));
    assert!(read("count").parse::<usize>().unwrap() >= 20);
    let json: serde_json::Value = serde_json::from_str(&read("last.json")).unwrap();
    assert_eq!(json["last_sync_time"], time);
    assert_eq!(json["last_sync_status"], "reported");
    assert_eq!(json["synced_ref"], REF);
    assert!(read("last.txt").contains(&format!("reported, {time}, to {REF}")));
}

fn refused_landing(owner: &Owner, reason: &str) {
    let before = rev(&project(owner), "HEAD");
    let (code, _, err) = command(owner, "land");
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(
        err.contains(&format!("refused: {reason}\n")) && err.contains("sandyard diff"),
        "{err}"
    );
    assert_eq!(rev(&project(owner), "HEAD"), before);
}

#[test]
fn review_follows_the_branch_through_repeated_deliveries() {
    review_cases(&[
        "rollback",
        "first only",
        "detached HEAD",
        "owner moves",
        "sync again",
        "closed pipe",
    ]);
}

#[test]
fn a_commit_after_the_review_lands_only_with_a_review_of_its_own() {
    review_cases(&["agent moves"]);
}

fn review_cases(cases: &[&str]) {
    for &case in cases {
        println!("{case}");
        let Some(owner) = Owner::new() else { return };
        let take = if case == "detached HEAD" {
            format!("git update-ref --no-deref HEAD {REF}")
        } else {
            format!("git merge -q --no-edit {REF}")
        };
        let work = if case == "closed pipe" {
            "seq 50000 > agent"
        } else {
            "echo work > agent"
        };
        let script = format!(
            "set -e; {work}; git add agent; git commit -qm Work; echo ready
            until git rev-parse -q --verify {REF} >/dev/null; do sleep 0.02; done
            {take}; touch /home/yard/taken; {UNTIL_DONE}"
        );
        let run = agent(&owner, &["--", "/bin/sh", "-c", &script]);
        let base = note(&owner).base_commit;
        let repo = project(&owner);
        let first = commit(&owner, "secret", "one");
        delivered(&sync(&owner));
        until("first delivery taken", PATIENCE, || {
            yard(&owner).join("home/taken").exists()
        });
        match case {
            "rollback" => {
                git(&repo, &["reset", "-q", "--hard", &base]);
                let ended = sync(&owner);
                delivered(&ended);
                assert!(ended.2.contains("rolled back"), "{ended:?}");
                assert_eq!(rev(&copy(&owner), REF), base);
            }
            "first only" => {
                for text in ["two", "three"] {
                    commit(&owner, "file", text);
                    delivered(&sync(&owner));
                }
            }
            "detached HEAD" => {
                assert_eq!(rev(&copy(&owner), "HEAD"), first);
                assert_eq!(rev(&copy(&owner), "refs/heads/main^"), base);
            }
            _ => (),
        }
        done(&owner, run);
        if case == "closed pipe" {
            let mut child = Guard(
                owner
                    .sandyard()
                    .arg("diff")
                    .stderr(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap(),
            );
            let mut line = String::new();
            assert!(
                BufReader::new(child.0.stdout.take().unwrap())
                    .read_line(&mut line)
                    .unwrap()
                    > 0
            );
            let status = child.end();
            let mut err = String::new();
            child
                .0
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut err)
                .unwrap();
            assert_eq!(status.code(), Some(REFUSAL_EXIT_CODE), "{err}");
            assert!(
                err.contains("refused: output-failed") && err.contains("Broken pipe"),
                "{err}"
            );
            assert!(note(&owner).review.is_none());
            refused_landing(&owner, "unreviewed-commit");
            let report = owner.sandyard().arg("diff").output().unwrap();
            assert!(
                report.status.success(),
                "{}",
                String::from_utf8_lossy(&report.stderr)
            );
            assert!(report.stdout.len() > 65536);
            assert!(note(&owner).review.is_some());
            continue;
        }
        let (code, out, err) = command(&owner, "diff");
        if matches!(case, "first only" | "detached HEAD") {
            assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
            assert!(err.contains("refused: branch-moved"), "{err}");
            assert_eq!(
                note(&owner).base_commit,
                if case == "first only" { first } else { base }
            );
            refused_landing(&owner, "branch-moved");
            continue;
        }
        assert_eq!(code, Some(0), "{err}");
        assert!(note(&owner).review.is_some());
        match case {
            "rollback" => {
                assert!(
                    out.contains("would bring them back")
                        && out.contains(&format!("{first} The owner's secret")),
                    "{out}"
                );
                assert_eq!(command(&owner, "land").0, Some(0));
                assert_eq!(rev(&repo, "HEAD"), rev(&copy(&owner), "refs/heads/main"));
            }
            "owner moves" => {
                commit(&owner, "file", "later");
                refused_landing(&owner, "branch-moved");
            }
            "agent moves" => {
                let reviewed = rev(&copy(&owner), "refs/heads/main");
                assert_eq!(
                    end(&mut owner.script("git commit --allow-empty -qm Later")).0,
                    Some(0)
                );
                let later = rev(&copy(&owner), "refs/heads/main");
                assert_eq!(rev(&copy(&owner), "refs/heads/main^"), reviewed);
                // Exactly what the owner has seen.
                assert_eq!(command(&owner, "land").0, Some(0));
                assert_eq!(rev(&repo, "HEAD"), reviewed);
                refused_landing(&owner, "unreviewed-commit");
                let (code, out, err) = command(&owner, "diff");
                assert_eq!(code, Some(0), "{err}");
                assert!(out.contains("Later") && !out.contains("Work"), "{out}");
                assert_eq!(command(&owner, "land").0, Some(0));
                assert_eq!(rev(&repo, "HEAD"), later);
            }
            "sync again" => {
                let run = agent(
                    &owner,
                    &["--", "/bin/sh", "-c", &format!("echo ready; {UNTIL_DONE}")],
                );
                assert!(note(&owner).review.is_some());
                delivered(&sync(&owner));
                done(&owner, run);
                assert!(note(&owner).review.is_none());
                refused_landing(&owner, "unreviewed-commit");
            }
            _ => unreachable!(),
        }
    }
}
