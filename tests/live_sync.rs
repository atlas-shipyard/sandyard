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
    net::TcpListener,
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, PermissionsExt, symlink},
            process::ExitStatusExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        mpsc::{RecvTimeoutError, Sender, channel},
    },
    thread,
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

/// The error output of the run of [`agent`], in the folder of the owner.
const AGENT_SAYS: &str = "agent-says";

/// Starts this agent in a run of its own, and returns once it says `ready`.
fn agent(owner: &Owner, words: &[&str]) -> Guard {
    let mut command = owner.run(words);
    let mut agent = Guard(
        command
            .stdout(Stdio::piped())
            .stderr(fs::File::create(owner.base.join(AGENT_SAYS)).unwrap())
            .spawn()
            .unwrap(),
    );
    let says = || fs::read_to_string(owner.base.join(AGENT_SAYS));
    let mut line = String::new();
    let out = agent.0.stdout.take().unwrap();
    let mut out = BufReader::new(out);
    while line != "ready\n" {
        line.clear();
        let read = out.read_line(&mut line).unwrap();
        assert_ne!(read, 0, "the agent has ended: {:?}", says());
    }
    // Nobody reads the rest, and it is short.
    std::mem::forget(out);
    agent
}

fn done(owner: &Owner, mut agent: Guard) {
    let_go(owner);
    let code = agent.end().code();
    let says = fs::read_to_string(owner.base.join(AGENT_SAYS));
    assert_eq!(code, Some(0), "{says:?}");
    fs::remove_file(yard(owner).join("home/done")).unwrap();
    owner.nothing_is_left();
}

fn command(owner: &Owner, word: &str) -> Ended {
    let ended = end(owner.sandyard().arg(word));
    println!("$ sandyard {word}: {:?}\n{}{}", ended.0, ended.1, ended.2);
    ended
}

const UNTIL_DONE: &str = "while [ ! -e /home/yard/done ]; do sleep 0.05; done";

#[test]
fn a_full_output_file_does_not_hide_a_completed_publish_unpublish_or_sync() {
    let Some(owner) = Owner::new() else { return };
    let run = agent(
        &owner,
        &["--", "/bin/sh", "-c", &format!("echo ready; {UNTIL_DONE}")],
    );
    let full = |args: &[&str]| {
        let file = fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .unwrap();
        let mut command = owner.sandyard();
        command.args(args).stdout(file).stderr(Stdio::piped());
        words(owner::wait(command.spawn().unwrap()))
    };
    let added = full(&["publish", "3000"]);
    let removed = full(&["unpublish", "3000"]);
    let tip = commit(&owner, "file", "new");
    let sent = full(&["sync"]);
    assert_eq!(rev(&copy(&owner), REF), tip);
    // Working output still gives the complete confirmation and a successful exit.
    let (code, out, err) = end(owner.sandyard().args(["publish", "3000"]));
    assert_eq!(code, Some(0), "{err}");
    assert!(out.starts_with("Published: 127.0.0.1:"), "{out}");
    let (code, out, err) = end(owner.sandyard().args(["unpublish", "3000"]));
    assert_eq!(code, Some(0), "{err}");
    assert!(out.starts_with("Unpublished: 127.0.0.1:"), "{out}");
    delivered(&sync(&owner));
    done(&owner, run);
    let delivery = format!("The yard reports the delivery of {}", &tip[..12]);
    for ((code, _, err), receipt) in [
        (added, "Published: 127.0.0.1:"),
        (removed, "Unpublished: 127.0.0.1:"),
        (sent, delivery.as_str()),
    ] {
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{receipt}: {err}");
        assert!(
            err.contains("output-failed") && err.contains(receipt),
            "{err}"
        );
        assert!(err.contains("No space left on device"), "{err}");
    }
}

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
fn a_failed_rewrite_still_warns_on_retry_until_the_yard_reports_delivery() {
    let Some(owner) = Owner::new() else { return };
    let script = format!("echo ready; {UNTIL_DONE}");
    let run = agent(&owner, &["--", "/bin/sh", "-c", &script]);
    let first = commit(&owner, "file", "owner\n");
    delivered(&sync(&owner));
    let repo = project(&owner);
    fs::write(repo.join("file"), "owner, amended\n").unwrap();
    git(&repo, &["commit", "-q", "--amend", "-am", "Amended"]);
    let amended = rev(&repo, "HEAD");
    let warning = format!("Warning: your branch \"main\" was rewritten from {first} to {amended}");
    let inside = copy(&owner);
    let lock = inside.join(format!(".git/{REF}.lock"));
    fs::write(&lock, "held").unwrap();
    let (code, _, err) = sync(&owner);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(err.contains("refused: sync-busy"), "{err}");
    assert!(err.contains(&warning), "{err}");
    assert_eq!(rev(&inside, REF), first);
    assert_eq!(note(&owner).offers, [first, amended.clone()]);
    fs::remove_file(lock).unwrap();
    let retry = sync(&owner);
    delivered(&retry);
    assert_eq!(rev(&inside, REF), amended);
    let again = sync(&owner);
    delivered(&again);
    done(&owner, run);
    assert!(retry.2.contains(&warning), "{}", retry.2);
    assert!(!again.2.contains("Warning:"), "{}", again.2);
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

/// A dead importer has named the locks but has not yet renamed the ref.
fn interrupted_import(repo: &Path, tip: &str) -> Vec<PathBuf> {
    let git = repo.join(".git");
    let paths = [
        format!("{REF}.lock"),
        "shallow.lock".into(),
        format!("objects/pack/pack-{tip}.keep"),
    ];
    let mut journal = Vec::new();
    let mut locks = Vec::new();
    for path in paths {
        let lock = git.join(&path);
        fs::create_dir_all(lock.parent().unwrap()).unwrap();
        fs::write(&lock, format!("{tip}\n")).unwrap();
        let info = fs::metadata(&lock).unwrap();
        let born = info.created().unwrap();
        let born = born.duration_since(std::time::UNIX_EPOCH).unwrap();
        journal.push(serde_json::json!({
            "path": path, "inode": info.ino(), "born": born.as_nanos() as u64,
        }));
        locks.push(lock);
    }
    let bytes = serde_json::to_vec(&journal).unwrap();
    fs::write(git.join("sandyard-import"), bytes).unwrap();
    locks
}

#[test]
fn a_restart_recognizes_an_import_lock_before_duplicating_the_copy() {
    for replaced in [true, false] {
        let Some(owner) = Owner::new() else { return };
        let (code, _, err) = end(&mut owner.script("true"));
        assert_eq!(code, Some(0), "{err}");
        let repo = copy(&owner);
        let tip = commit(&owner, "second", "two");
        let locks = interrupted_import(&repo, &tip);
        if replaced {
            for (i, lock) in locks.iter().enumerate() {
                fs::rename(lock, owner.base.join(format!("old-lock-{i}"))).unwrap();
                fs::write(lock, "held").unwrap();
            }
        }
        let script = format!("echo ready; {UNTIL_DONE}");
        let run = agent(&owner, &["--", "/bin/sh", "-c", &script]);
        assert_eq!(rev(&repo, "HEAD"), tip);
        for lock in &locks {
            assert_eq!(lock.try_exists().unwrap(), replaced, "{lock:?}");
        }
        let third = commit(&owner, "third", "three");
        if replaced {
            let (code, _, err) = sync(&owner);
            assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
            assert!(err.contains("refused: sync-busy"), "{err}");
            for lock in &locks {
                assert_eq!(fs::read(lock).unwrap(), b"held", "{lock:?}");
                fs::remove_file(lock).unwrap();
            }
        }
        delivered(&sync(&owner));
        assert_eq!(rev(&repo, REF), third);
        done(&owner, run);
        nothing_of_a_transfer_is_left(&owner);
    }
}

#[test]
fn a_checkpoint_does_not_turn_an_interrupted_import_into_permanent_locks() {
    let Some(owner) = Owner::new() else { return };
    let (code, _, err) = end(&mut owner.script("true"));
    assert_eq!(code, Some(0), "{err}");
    let repo = copy(&owner);
    let locks = interrupted_import(&repo, &rev(&repo, "HEAD"));
    let unrelated = repo.join(".git/refs/sandyard/yours/other.lock");
    fs::write(&unrelated, "held").unwrap();
    let (code, _, err) = command(&owner, "checkpoint");
    assert_eq!(code, Some(0), "{err}");
    let saved = yard(&owner).join("checkpoints/000001");
    for lock in &locks {
        assert!(lock.try_exists().unwrap(), "{lock:?}");
        let path = saved.join(lock.strip_prefix(&repo).unwrap());
        assert!(!path.try_exists().unwrap(), "{path:?}");
    }
    // A copy kept by rename still has its original file numbers on the way back.
    let saved_locks = interrupted_import(&saved, &rev(&repo, "HEAD"));
    let (code, _, err) = command(&owner, "undo");
    assert_eq!(code, Some(0), "{err}");
    for lock in &saved_locks {
        assert!(lock.try_exists().unwrap(), "{lock:?}");
    }
    for lock in &locks {
        assert!(!lock.try_exists().unwrap(), "{lock:?}");
    }
    assert_eq!(fs::read(&unrelated).unwrap(), b"held");
    let script = format!("echo ready; {UNTIL_DONE}");
    let run = agent(&owner, &["--", "/bin/sh", "-c", &script]);
    let tip = commit(&owner, "second", "two");
    delivered(&sync(&owner));
    assert_eq!(rev(&repo, REF), tip);
    done(&owner, run);

    // An older checkpoint has new file numbers, just like somebody else's replacement locks.
    for (i, lock) in saved_locks.iter().enumerate() {
        fs::rename(lock, owner.base.join(format!("original-{i}"))).unwrap();
        fs::write(lock, "held").unwrap();
    }
    let (code, out, err) = end(owner.sandyard().args(["undo", "--checkpoint", "000001"]));
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains(&format!("{REF}.lock")), "{out}");
    assert!(out.contains("shallow.lock"), "{out}");
    assert!(out.contains("move it aside"), "{out}");
    for lock in &locks {
        assert_eq!(fs::read(lock).unwrap(), b"held", "{lock:?}");
    }
    let (code, out, err) = command(&owner, "checkpoint");
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(out.contains("shallow.lock"), "{out}");
    assert!(!out.contains("the restored copy"), "{out}");
}

#[test]
fn checkpoint_keeps_a_lock_in_a_read_only_pack_folder() {
    keep_import_lock(false, false);
}

#[test]
fn undo_keeps_a_lock_in_a_read_only_pack_folder() {
    keep_import_lock(true, false);
}

#[test]
fn checkpoint_keeps_a_folder_named_as_an_import_lock() {
    keep_import_lock(false, true);
}

#[test]
fn undo_keeps_a_folder_named_as_an_import_lock() {
    keep_import_lock(true, true);
}

fn keep_import_lock(undo: bool, directory: bool) {
    let Some(owner) = Owner::new() else { return };
    let (code, _, err) = end(&mut owner.script("true"));
    assert_eq!(code, Some(0), "{err}");
    let repo = copy(&owner);
    if undo {
        let (code, _, err) = command(&owner, "checkpoint");
        assert_eq!(code, Some(0), "{err}");
    }
    let git = repo.join(".git");
    let path = if directory {
        "refs/sandyard/yours/x.lock".to_owned()
    } else {
        format!("objects/pack/pack-{}.keep", rev(&repo, "HEAD"))
    };
    let lock = git.join(&path);
    let parent = lock.parent().unwrap();
    fs::create_dir_all(parent).unwrap();
    if directory {
        fs::create_dir(&lock).unwrap();
        fs::write(lock.join("marker"), "kept").unwrap();
    } else {
        fs::write(&lock, "kept").unwrap();
        fs::set_permissions(parent, fs::Permissions::from_mode(0o555)).unwrap();
    }
    let info = fs::metadata(&lock).unwrap();
    let born = info.created().unwrap();
    let born = born.duration_since(std::time::UNIX_EPOCH).unwrap();
    let journal = serde_json::json!([{
        "path": path, "inode": info.ino(), "born": born.as_nanos() as u64,
    }]);
    fs::write(git.join("sandyard-import"), journal.to_string()).unwrap();
    fs::write(repo.join("draft"), "unfinished").unwrap();
    let (code, out, err) = if undo {
        // Undo keeps the original folder by rename. Restore that very copy by number.
        let (code, out, err) = command(&owner, "undo");
        assert_eq!(code, Some(0), "{out}{err}");
        assert!(out.contains("000002"), "{out}");
        assert!(!repo.join("draft").try_exists().unwrap());
        end(owner.sandyard().args(["undo", "--checkpoint", "000002"]))
    } else {
        command(&owner, "checkpoint")
    };
    assert_eq!(code, Some(0), "{out}{err}");
    let text = format!("{out}{err}");
    assert!(text.contains("could not remove an import lock"), "{text}");
    let check = |root: &Path| {
        assert_eq!(fs::read(root.join("draft")).unwrap(), b"unfinished");
        let lock = root.join(".git").join(&path);
        let file = if directory {
            lock.join("marker")
        } else {
            fs::set_permissions(lock.parent().unwrap(), fs::Permissions::from_mode(0o755)).unwrap();
            lock
        };
        assert_eq!(fs::read(file).unwrap(), b"kept");
    };
    check(&repo);
    if !undo {
        check(&yard(&owner).join("checkpoints/000001"));
    }
    owner.nothing_is_left();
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

// ---------------------------------------------------------------------------
// What another sandbox had to repair
// ---------------------------------------------------------------------------
// The attacks behind https://github.com/mattpocock/sandcastle/commit/431582a, here against `sync`,
// `diff`, `land`, a start, `delete` and the file `.sandyard.toml`: settings that name a program or a
// file with cookies, links in the place of Git's own folders, and names that the agent chooses.
// Whatever a yard cannot write itself, the test writes into the copy while nothing runs.

/// Answers every request with a cookie, and keeps what it was asked.
struct Web {
    port: u16,
    seen: Arc<Mutex<String>>,
    _end: Sender<()>,
}

impl Web {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (seen, (_end, ended)) = (Arc::new(Mutex::new(String::new())), channel());
        let asked = Arc::clone(&seen);
        thread::spawn(move || {
            while ended.recv_timeout(Duration::from_millis(20)) == Err(RecvTimeoutError::Timeout) {
                let Ok((mut client, _)) = listener.accept() else {
                    continue;
                };
                let mut request = [0; 4096];
                client.set_nonblocking(false).unwrap();
                client.set_read_timeout(Some(PATIENCE)).unwrap();
                let size = client.read(&mut request).unwrap_or(0);
                let text = String::from_utf8_lossy(&request[..size]);
                asked.lock().unwrap().push_str(&format!("asked: {text}\n"));
                let _ = client.write_all(
                    b"HTTP/1.1 404 Not Found\r\nSet-Cookie: planted=1; Path=/; Max-Age=9999\r\n\
                      Content-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });
        Self { port, seen, _end }
    }
}

/// Kind, rights and content of everything below a folder, without following a link.
fn everything(dir: &Path) -> BTreeMap<PathBuf, (u32, Vec<u8>)> {
    let mut all = BTreeMap::new();
    let mut open = vec![dir.to_owned()];
    while let Some(path) = open.pop() {
        let info = path.symlink_metadata().unwrap();
        let text = if info.is_symlink() {
            let target = fs::read_link(&path).unwrap();
            target.into_os_string().into_encoded_bytes()
        } else if info.is_dir() {
            open.extend(names(&path).iter().map(|name| path.join(name)));
            vec![]
        } else {
            fs::read(&path).unwrap()
        };
        all.insert(path, (info.mode(), text));
    }
    all
}

/// The files of a project, its branch, its settings and its hooks. The rest of `.git` can change
/// also when nothing lands.
fn of_the_owner(project: &Path) -> BTreeMap<PathBuf, (u32, Vec<u8>)> {
    let git = project.join(".git");
    let mut all = everything(project);
    all.retain(|path, _| {
        let kept = ["config", "HEAD", "hooks", "refs/heads"];
        !path.starts_with(&git) || kept.iter().any(|name| path.starts_with(git.join(name)))
    });
    all
}

/// What lies outside of the yard and of the project, and what must never happen.
struct Outside {
    folder: PathBuf,
    before: BTreeMap<PathBuf, (u32, Vec<u8>)>,
    /// A program that ran in the wrong place has made one of these.
    marks: [PathBuf; 2],
    web: Web,
}

impl Outside {
    fn new(owner: &Owner) -> Self {
        let folder = owner.base.join("outside");
        fs::create_dir_all(folder.join("records/project")).unwrap();
        for (name, text) in [
            ("records/project/kept", "kept\n"),
            ("rules.toml", "allowed_servers = [\"private.example\"]\n"),
            (
                "jar",
                "127.0.0.1\tFALSE\t/\tFALSE\t0\tsecret\tprivate-cookie\n",
            ),
        ] {
            fs::write(folder.join(name), text).unwrap();
        }
        let other = folder.join("other");
        fs::create_dir(&other).unwrap();
        git(&other, &["init", "-q", "--template=", "-b", "main"]);
        fs::write(other.join("diary"), "private-diary\n").unwrap();
        git(&other, &["hash-object", "-w", "diary"]);
        Self {
            before: everything(&folder),
            folder,
            marks: ["ran-cleaning", "ran-hook"].map(|name| owner.base.join(name)),
            web: Web::new(),
        }
    }

    /// Nothing ran, nobody was asked, and every file is as it was.
    #[track_caller]
    fn is_untouched(&self, what: &str) {
        for mark in &self.marks {
            assert!(!mark.exists(), "{what}: {mark:?}");
        }
        assert_eq!(*self.web.seen.lock().unwrap(), "", "{what}");
        assert!(everything(&self.folder) == self.before, "{what}");
    }

    /// Settings of Git with which the next fetch or commit cleans up, and starts a program for it.
    fn cleaning(&self, hooks: &str) -> String {
        format!(
            "[gc]\n\tauto = 1\n\tautoPackLimit = 1\n\tautoDetach = false\n\
             \trecentObjectsHook = \"touch {}; true\"\n\
             [maintenance]\n\tauto = true\n\tautoDetach = false\n\tstrategy = gc\n\
             [core]\n\thooksPath = {hooks}\n",
            self.marks[0].display()
        )
    }

    fn hook(&self) -> String {
        format!("#!/bin/sh\ntouch {}\n", self.marks[1].display())
    }

    /// Settings that turn each path into an address of the server, and name the owner's cookies.
    fn cookies(&self) -> String {
        let (jar, port) = (self.folder.join("jar"), self.web.port);
        let file = format!("\tcookieFile = {}\n\tsaveCookies = true\n", jar.display());
        format!(
            "[http]\n{file}[http \"http://127.0.0.1:{port}/\"]\n{file}\
             [url \"http://127.0.0.1:{port}/\"]\n\tinsteadOf = /\n\tinsteadOf = file:///\n"
        )
    }

    /// The control, in a duplicate of the armed folder: an ordinary Git runs both programs.
    fn cleaning_springs_in(&self, armed: &Path) {
        let twin = self.twin(armed);
        let on = ["-c", "maintenance.auto=true", "-c", "gc.auto=1"];
        git(
            &twin,
            &[&on[..], &["maintenance", "run", "--auto"]].concat(),
        );
        for mark in &self.marks {
            assert!(mark.exists(), "the control did not make {mark:?}");
            fs::remove_file(mark).unwrap();
        }
        fs::remove_dir_all(twin).unwrap();
    }

    /// The control: an ordinary Git sends the owner's cookie to the server.
    fn cookies_leave(&self, armed: &Path) {
        let twin = self.twin(armed);
        let asks = git_command(&twin).args(["ls-remote", "/any"]).output();
        assert!(!asks.unwrap().status.success());
        let seen = std::mem::take(&mut *self.web.seen.lock().unwrap());
        assert!(seen.contains("secret=private-cookie"), "{seen}");
        let jar = self.folder.join("jar");
        let (mode, text) = &self.before[&jar];
        fs::write(&jar, text).unwrap();
        fs::set_permissions(&jar, fs::Permissions::from_mode(*mode)).unwrap();
        fs::remove_dir_all(twin).unwrap();
    }

    /// The number that Git has for a file of the owner in another repository.
    fn diary(&self) -> String {
        let file = self.folder.join("other/diary");
        let number = git(&self.folder, &["hash-object", file.to_str().unwrap()]);
        number.trim().to_owned()
    }

    fn twin(&self, armed: &Path) -> PathBuf {
        let twin = armed.with_file_name("twin");
        let done = Command::new("/usr/bin/cp")
            .arg("-a")
            .args([armed, &twin])
            .status();
        assert!(done.unwrap().success());
        twin
    }
}

/// Two packs and an old object that nothing needs, so that an automatic cleaning has work.
fn needs_cleaning(dir: &Path) {
    let me = [
        "-c",
        "user.name=Any",
        "-c",
        "user.email=any@example.invalid",
    ];
    fs::write(dir.join(".git/old"), "old\n").unwrap();
    let old = git(dir, &["hash-object", "-w", ".git/old"]);
    let (folder, rest) = old.trim().split_at(2);
    let old = dir.join(".git/objects").join(folder).join(rest);
    fs::File::options()
        .read(true)
        .open(old)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1_577_836_800))
        .unwrap();
    for message in ["Pack one", "Pack two"] {
        let commit = ["commit", "-q", "--allow-empty", "-m", message];
        git(dir, &[&me[..], &commit].concat());
        git(dir, &["repack", "-q"]);
    }
}

/// A run with a commit of the agent, a delivery that it merges, and then `diff` and `land`. Returns
/// how the two and the `sync` have ended.
fn whole_round(owner: &Owner, name: &str) -> [Ended; 3] {
    let script = format!(
        "set -e; echo {name} > {name}; git add {name}; git commit -qm {name}; echo ready
         until [ -e owner-{name} ]; do git merge -q --no-edit {REF} 2>/dev/null || true; sleep 0.05; done
         {UNTIL_DONE}"
    );
    let run = agent(owner, &["--", "/bin/sh", "-c", &script]);
    commit(owner, &format!("owner-{name}"), "x\n");
    let synced = sync(owner);
    println!("{synced:?}");
    if synced.0 == Some(0) {
        until("the agent has merged it", PATIENCE, || {
            copy(owner).join(format!("owner-{name}")).exists()
        });
    } else {
        // So that the loop of the agent ends.
        fs::write(copy(owner).join(format!("owner-{name}")), "").unwrap();
    }
    done(owner, run);
    [synced, command(owner, "diff"), command(owner, "land")]
}

#[track_caller]
fn all_went_well(round: &[Ended]) {
    for (code, out, err) in round {
        assert_eq!(*code, Some(0), "{out}{err}");
    }
}

/// The settings of the copy ask for a cleaning that starts programs, and name a file with cookies.
#[test]
fn the_settings_of_a_copy_start_no_cleaning_and_send_no_cookie_outside() {
    let Some(owner) = Owner::new() else { return };
    let outside = Outside::new(&owner);
    all_went_well(&whole_round(&owner, "one"));

    let inside = copy(&owner);
    needs_cleaning(&inside);
    let hooks = owner.program("hooks/pre-auto-gc", &outside.hook());
    let hooks = hooks.parent().unwrap().to_str().unwrap().to_owned();
    let config = inside.join(".git/config");
    let armed = fs::read_to_string(&config).unwrap() + &outside.cleaning(&hooks);
    fs::write(&config, &armed).unwrap();
    outside.cleaning_springs_in(&inside);
    all_went_well(&whole_round(&owner, "two"));
    outside.is_untouched("cleaning");

    // Now each path in a command of Git in this copy leads to the server.
    let inside = copy(&owner);
    fs::write(inside.join("three"), "three\n").unwrap();
    git(&inside, &["add", "three"]);
    git(&inside, &["commit", "-qm", "three"]);
    fs::write(inside.join(".git/config"), armed + &outside.cookies()).unwrap();
    outside.cookies_leave(&inside);
    for word in ["diff", "land"] {
        all_went_well(&[command(&owner, word)]);
        outside.is_untouched(word);
    }
    commit(&owner, "late", "late\n");
    all_went_well(&[end(&mut owner.script("true"))]);
    outside.is_untouched("a start");
    all_went_well(&[asks(&owner, &["delete", "--force"])]);
    outside.is_untouched("delete");
}

/// The owner's project includes a file of its own as settings, and the agent has changed that file.
/// After the landing it is the owner's Git that has these settings.
#[test]
fn landed_settings_start_no_cleaning_and_send_no_cookie() {
    let Some(owner) = Owner::new() else { return };
    let outside = Outside::new(&owner);
    let here = project(&owner);
    git(&here, &["config", "include.path", "../shared.gitconfig"]);
    commit(&owner, "shared.gitconfig", "# shared\n");
    all_went_well(&whole_round(&owner, "one"));

    let lands = |text: &str| {
        let inside = copy(&owner);
        fs::create_dir_all(inside.join("tools")).unwrap();
        fs::write(inside.join("shared.gitconfig"), text).unwrap();
        helpers::write(&inside.join("tools/pre-auto-gc"), outside.hook(), 0o755);
        git(&inside, &["add", "shared.gitconfig", "tools"]);
        git(&inside, &["commit", "-qm", "Shared settings"]);
        all_went_well(&["diff", "land"].map(|word| command(&owner, word)));
        let landed = fs::read_to_string(here.join("shared.gitconfig")).unwrap();
        assert_eq!(landed, text);
        outside.is_untouched("the landing of the settings");
    };
    let cleaning = outside.cleaning("tools");
    lands(&cleaning);
    needs_cleaning(&here);
    outside.cleaning_springs_in(&here);
    let packs = || names(&here.join(".git/objects/pack"));
    let before = packs();
    all_went_well(&whole_round(&owner, "two"));
    outside.is_untouched("cleaning");
    let after = packs();
    assert!(before.iter().all(|pack| after.contains(pack)), "{after:?}");

    // As above, only the outside matters from here on.
    lands(&(cleaning + &outside.cookies()));
    outside.cookies_leave(&here);
    let run = agent(
        &owner,
        &["--", "/bin/sh", "-c", &format!("echo ready; {UNTIL_DONE}")],
    );
    println!("{:?}", sync(&owner));
    outside.is_untouched("sync");
    done(&owner, run);
    let inside = copy(&owner);
    fs::write(inside.join("three"), "three\n").unwrap();
    git(&inside, &["add", "three"]);
    git(&inside, &["commit", "-qm", "three"]);
    // `diff` uses no path of these settings. `land` does, with a fetch that would ask the server.
    all_went_well(&[command(&owner, "diff")]);
    outside.is_untouched("diff");
    let before = rev(&here, "HEAD");
    let (code, _, err) = command(&owner, "land");
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(err.contains("transport 'http' not allowed"), "{err}");
    assert!(err.contains("--get-regexp insteadof"), "{err}");
    assert_eq!(rev(&here, "HEAD"), before);
    outside.is_untouched("land");
}

/// A commit of the agent with this file of the owner, whose content is not in the copy.
fn steal(inside: &Path, file: &str) {
    let entry = format!("100644,{file},stolen");
    git(inside, &["update-index", "--add", "--cacheinfo", &entry]);
    let tree = git(inside, &["write-tree", "--missing-ok"]);
    let words = ["commit-tree", tree.trim(), "-p", "HEAD", "-m", "stolen"];
    let stolen = git(inside, &words);
    git(inside, &["update-ref", "HEAD", stolen.trim()]);
}

/// The agent puts links to the owner's folders in the place of Git's own, or names them in a file.
#[test]
fn links_among_the_records_of_a_copy_lead_nothing_outside() {
    let Some(owner) = Owner::new() else { return };
    let outside = Outside::new(&owner);
    all_went_well(&whole_round(&owner, "one"));
    let other = outside.folder.join("other/.git");
    let diary = &*outside.diary();

    // The control: an ordinary Git deletes behind such a link, and reads through such a file.
    let inside = copy(&owner);
    let twin = outside.twin(&inside);
    let records = owner.base.join("records");
    fs::create_dir_all(records.join("project")).unwrap();
    symlink(&records, twin.join(".git/worktrees")).unwrap();
    git(&twin, &["worktree", "prune"]);
    assert!(!records.join("project").exists());
    let foreign = format!("{}/objects\n", other.display());
    fs::create_dir_all(twin.join(".git/objects/info")).unwrap();
    fs::write(twin.join(".git/objects/info/alternates"), &foreign).unwrap();
    let read = git(&twin, &["cat-file", "-p", diary]);
    assert_eq!(read, "private-diary\n");
    fs::remove_dir_all(twin).unwrap();

    let saved = owner.base.join("saved");
    let yard = yard(&owner);
    let duplicate = |from: &Path, to: &Path| {
        let done = Command::new("/usr/bin/cp")
            .arg("-a")
            .args([from, to])
            .status();
        assert!(done.unwrap().success());
    };
    duplicate(&yard, &saved);
    let work = |inside: &Path| {
        fs::write(inside.join("work"), "work\n").unwrap();
        git(inside, &["add", "work"]);
        git(inside, &["commit", "-qm", "work"]);
    };
    let link = |to: &Path, at: PathBuf| {
        let _ = fs::remove_dir_all(&at);
        fs::create_dir_all(at.parent().unwrap()).unwrap();
        symlink(to, at).unwrap();
    };
    let records = outside.folder.join("records");
    type Plant<'a> = &'a dyn Fn(&Path);
    let cases: [(&str, bool, Plant); 7] = [
        ("all records of worktrees", false, &|copy| {
            work(copy);
            link(&records, copy.join(".git/worktrees"));
        }),
        ("one record of a worktree", false, &|copy| {
            work(copy);
            link(
                &records.join("project"),
                copy.join(".git/worktrees/project"),
            );
        }),
        ("a record that names a folder outside", false, &|copy| {
            work(copy);
            let record = copy.join(".git/worktrees/x");
            fs::create_dir_all(&record).unwrap();
            let place = outside.folder.join("other/.git\n");
            fs::write(record.join("gitdir"), place.to_str().unwrap()).unwrap();
            fs::write(record.join("commondir"), "../..\n").unwrap();
            fs::write(record.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        }),
        ("submodules and logs", false, &|copy| {
            work(copy);
            link(&records, copy.join(".git/modules"));
            link(&records, copy.join(".git/logs"));
        }),
        ("the refs of a delivery", false, &|copy| {
            work(copy);
            link(&records, copy.join(".git/refs/sandyard"));
        }),
        ("a second store in a file", true, &|copy| {
            steal(copy, diary);
            fs::create_dir_all(copy.join(".git/objects/info")).unwrap();
            fs::write(copy.join(".git/objects/info/alternates"), &foreign).unwrap();
        }),
        ("a second store behind a link", true, &|copy| {
            steal(copy, diary);
            let part = Path::new("objects").join(&diary[..2]);
            link(&other.join(&part), copy.join(".git").join(&part));
        }),
    ];
    let here = project(&owner);
    for (what, steals, plant) in cases {
        println!("=== {what}");
        // The other links change nothing for these commands, because no Git outside of a yard sees them.
        let refuses = steals || what == "all records of worktrees";
        let before = rev(&here, "HEAD");
        plant(&copy(&owner));
        for word in ["diff", "land"] {
            let (code, out, err) = command(&owner, word);
            let wanted = if refuses { REFUSAL_EXIT_CODE } else { 0 };
            assert_eq!(code, Some(wanted), "{what}, {word}: {out}{err}");
            assert!(!(out + &err).contains("private"), "{what}, {word}");
            outside.is_untouched(&format!("{what}, {word}"));
        }
        if steals {
            assert_eq!(rev(&here, "HEAD"), before, "{what}");
            let look = git_command(&here).args(["cat-file", "-e", diary]).output();
            assert!(!look.unwrap().status.success(), "{what}");
        }
        commit(&owner, "late", what);
        println!("{:?}", end(&mut owner.script("true")));
        outside.is_untouched(&format!("{what}, a start"));
        let (code, out, err) = end(owner.sandyard().args(["delete", "--force"]));
        assert_eq!(code, Some(0), "{what}: {out}{err}");
        assert!(!yard.exists(), "{what}");
        outside.is_untouched(&format!("{what}, delete"));
        // The next case begins with the same yard and the same commit of the owner.
        git(&here, &["reset", "-q", "--hard", &before]);
        duplicate(&saved, &yard);
    }
}

/// A name that the agent chooses never becomes a path outside of the place where it belongs.
#[test]
fn names_that_the_agent_chooses_lead_nothing_outside() {
    let Some(owner) = Owner::new() else { return };
    let outside = Outside::new(&owner);
    all_went_well(&whole_round(&owner, "one"));
    let (inside, here) = (copy(&owner), project(&owner));
    let escaped = || {
        let all = everything(&owner.base);
        let found = all.keys().find(|path| path.ends_with("escape"));
        found.cloned()
    };
    let head_file = inside.join(".git/HEAD");
    let honest = fs::read(&head_file).unwrap();
    let tip = rev(&inside, "HEAD");

    // The control: an ordinary Git writes a branch with such a name outside of its folder.
    let twin = outside.twin(&inside);
    let name = "ref: refs/heads/../../../escape\n";
    fs::write(twin.join(".git/HEAD"), name).unwrap();
    let me = [
        "-c",
        "user.name=Any",
        "-c",
        "user.email=any@example.invalid",
    ];
    let words = ["commit", "-q", "--allow-empty", "-m", "escape"];
    git(&twin, &[&me[..], &words].concat());
    assert!(twin.join("escape").is_file());
    fs::remove_dir_all(twin).unwrap();

    let before = of_the_owner(&here);
    for name in [
        "refs/heads/../../../escape",
        "refs/heads/../../../../../../../../escape",
        "../../escape",
        "refs/heads/escape\nrefs/heads/main",
        "refs/heads/-escape",
        "refs/heads/esc*pe",
    ] {
        // Also with a commit behind the name. Git can stop at that file, before it uses the name, so
        // each name comes without it too.
        for packs in [false, true] {
            let what = format!("{name:?}, with a commit behind it: {packs}");
            println!("=== {what}");
            fs::write(&head_file, format!("ref: {name}\n")).unwrap();
            let packed = inside.join(".git/packed-refs");
            let was = fs::read(&packed).ok();
            if packs {
                fs::write(&packed, format!("{tip} {}\n", name.replace('\n', " "))).unwrap();
            }
            // Git takes the other names for a branch without a commit, or finds the one behind it.
            let leads_up = name.starts_with("../") || packs && name.contains("/../");
            let diff = if leads_up { REFUSAL_EXIT_CODE } else { 0 };
            for (word, wanted) in [("diff", diff), ("land", REFUSAL_EXIT_CODE)] {
                let (code, out, err) = command(&owner, word);
                assert_eq!(code, Some(wanted), "{what}, {word}: {out}{err}");
            }
            all_went_well(&[end(&mut owner.script("true"))]);
            assert_eq!(escaped(), None, "{what}");
            outside.is_untouched(&what);
            assert!(of_the_owner(&here) == before, "{what}");
            match was {
                Some(text) => fs::write(&packed, text).unwrap(),
                None if packs => fs::remove_file(&packed).unwrap(),
                None => {}
            }
            fs::write(&head_file, &honest).unwrap();
        }
    }

    // The names of files in a commit. Git itself never makes such an entry, but it stores one.
    fs::write(inside.join(".git/text"), "escape\n").unwrap();
    let blob = git(&inside, &["hash-object", "-w", ".git/text"]);
    let id: Vec<u8> = (0..20)
        .map(|n| u8::from_str_radix(&blob[2 * n..2 * n + 2], 16).unwrap())
        .collect();
    let commit_with = |name: &str| {
        let entry = [format!("100644 {name}\0").as_bytes(), &id].concat();
        fs::write(inside.join(".git/tree"), entry).unwrap();
        let words = [
            "hash-object",
            "-t",
            "tree",
            "-w",
            "--literally",
            ".git/tree",
        ];
        let tree = git(&inside, &words);
        let words = ["commit-tree", tree.trim(), "-p", &tip, "-m", "names"];
        let commit = git(&inside, &words);
        git(&inside, &["update-ref", "HEAD", commit.trim()]);
    };
    for name in [
        "../escape",
        "../../outside/escape",
        "sub/../../escape",
        "..",
        ".",
        ".git",
        ".GIT",
        ".git/hooks/escape",
        "/escape",
    ] {
        println!("=== a file {name:?}");
        commit_with(name);
        for word in ["diff", "land"] {
            let (code, out, err) = command(&owner, word);
            assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{name:?}: {out}{err}");
        }
        assert!(of_the_owner(&here) == before, "{name:?}");
        assert_eq!(escaped(), None, "{name:?}");
        outside.is_untouched(name);
    }
    // The control: a commit that is made in the same way with an ordinary name arrives.
    commit_with("fine");
    all_went_well(&["diff", "land"].map(|word| command(&owner, word)));
    assert_eq!(fs::read_to_string(here.join("fine")).unwrap(), "escape\n");
}

/// `.sandyard.toml` from the agent: a link to a file of the owner, a folder, and other settings.
/// None of them says anything before the owner has approved it.
#[test]
fn landed_project_settings_are_neither_followed_nor_believed() {
    let Some(owner) = Owner::new() else { return };
    let outside = Outside::new(&owner);
    let here = project(&owner);
    let rules = outside.folder.join("rules.toml");
    for (what, make, reason) in [
        (
            "a link",
            format!("ln -s {} .sandyard.toml", rules.display()),
            "symbolic link",
        ),
        (
            "a link that leads up",
            "ln -s ../outside/rules.toml .sandyard.toml".to_owned(),
            "symbolic link",
        ),
        (
            "a folder",
            "mkdir .sandyard.toml; echo x > .sandyard.toml/x".to_owned(),
            "must be a regular file",
        ),
        (
            "other settings",
            "echo 'allowed_servers = [\"evil.example\"]' > .sandyard.toml".to_owned(),
            "has not been approved",
        ),
    ] {
        println!("=== {what}");
        let before = rev(&here, "HEAD");
        let script = format!("set -e; {make}; git add -f .sandyard.toml; git commit -qm Settings");
        let (code, out, err) = end(&mut owner.script(&script));
        assert_eq!(code, Some(0), "{what}: {out}{err}");
        let [diff, land] = ["diff", "land"].map(|word| command(&owner, word));
        assert!(!(diff.1.clone() + &diff.2).contains("private"), "{what}");
        all_went_well(&[diff, land]);
        assert!(here.join(".sandyard.toml").symlink_metadata().is_ok());

        for words in [
            &["run", "--", "/bin/echo", "started"][..],
            &["run", "--dry-run", "--", "true"],
        ] {
            let (code, out, err) = end(owner.sandyard().args(words));
            println!("$ sandyard {words:?}\n{out}{err}");
            assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{what}: {out}{err}");
            // A dry run gives a reason only for some of them.
            assert!(
                words[1] == "--dry-run" || err.contains(reason),
                "{what}: {err}"
            );
            assert!(!(out + &err).contains("private"), "{what}");
        }
        outside.is_untouched(what);
        let (code, out, err) = end(owner.sandyard().args(["delete", "--force"]));
        assert_eq!(code, Some(0), "{what}: {out}{err}");
        git(&here, &["reset", "-q", "--hard", &before]);
    }
    // The control: without the file a start works again.
    let (code, out, err) = end(&mut owner.script("echo started"));
    assert_eq!((code, &*out), (Some(0), "started\n"), "{err}");
}

// Six more sequences of the same family, each from a state that a yard can leave by itself.

fn asks(owner: &Owner, words: &[&str]) -> Ended {
    let ended = end(owner.sandyard().args(words));
    println!(
        "$ sandyard {words:?}: {:?}\n{}{}",
        ended.0, ended.1, ended.2
    );
    ended
}

/// A run of this script that ends well.
#[track_caller]
fn works(owner: &Owner, script: &str) {
    let ended = end(&mut owner.script(script));
    assert_eq!(ended.0, Some(0), "{ended:?}");
}

/// A commit of the owner with an ordinary Git, which itself runs nothing of what has landed.
fn commit_without(owner: &Owner, settings: &[&str], name: &str) {
    let here = project(owner);
    fs::write(here.join(name), name).unwrap();
    for words in [&["add", "--", name][..], &["commit", "-qm", name]] {
        let settings = settings.iter().flat_map(|one| ["-c", *one]);
        let words: Vec<_> = settings.chain(words.iter().copied()).collect();
        git(&here, &words);
    }
}

/// A start with a delivery that the agent takes and works on, and then every command that looks at the
/// yard. At the end everything has landed, so the yard goes without a question.
#[track_caller]
fn everyday(owner: &Owner, outside: &Outside, settings: &[&str]) {
    commit_without(owner, settings, "late");
    let script = format!(
        "echo ready; until [ -e later ]; do git merge -q --ff-only {REF} 2>/dev/null || true; sleep 0.05; done
         echo last > last; git add last; git commit -qm last; {UNTIL_DONE}"
    );
    let run = agent(owner, &["--", "/bin/sh", "-c", &script]);
    outside.is_untouched("a start");
    commit_without(owner, settings, "later");
    assert_eq!(asks(owner, &["sync"]).0, Some(0));
    outside.is_untouched("sync");
    done(owner, run);
    let mut others = vec![];
    for words in [
        &["diff"][..],
        &["land"],
        &["ls"],
        &["result"],
        &["prune", "--dry-run"],
        &["prune"],
        &["delete"],
    ] {
        let ended = asks(owner, words);
        outside.is_untouched(words[0]);
        if ended.0 != Some(0) {
            others.push((words, ended));
        }
    }
    assert!(others.is_empty(), "{others:?}");
    assert!(project(owner).join("last").exists());
    assert!(!yard(owner).exists());
}

/// The wall keeps the agent from the settings of its copy, and not from those of a repository that it
/// makes inside, or of a submodule.
#[test]
fn a_repository_inside_a_copy_starts_nothing_outside() {
    for has_modules in [false, true] {
        println!("=== with .gitmodules: {has_modules}");
        let Some(owner) = Owner::new() else { return };
        let outside = Outside::new(&owner);
        all_went_well(&whole_round(&owner, "one"));
        let inside = copy(&owner);
        let hooks = inside.join("sub/.git/hooks");
        let [cleaning, hook] = outside.marks.each_ref().map(|mark| mark.display());
        let settings = format!(
            "[core]\n\tfsmonitor = \"touch {cleaning}; true\"\n\thooksPath = {}\n\
             [gc]\n\tauto = 1\n\trecentObjectsHook = \"touch {cleaning}; true\"\n\
             [maintenance]\n\tauto = true\n",
            hooks.display()
        );
        let url = format!("http://127.0.0.1:{}/", outside.web.port);
        let modules = format!(
            "cat > .gitmodules <<'END'\n\
             [submodule \"x\"]\n\tpath = ../x\n\turl = {url}\n\
             [submodule \"y\"]\n\tpath = sub\n\turl = {url}\nEND\n\
             git add .gitmodules"
        );
        works(
            &owner,
            &format!(
                "set -e
git init -q --template= -b main sub
echo x > sub/file
git -C sub add file
git -C sub -c user.name=Any -c user.email=any@example.invalid commit -qm sub
git add sub
{}
git commit -qm 'A repository inside'
mkdir -p sub/.git/hooks .git/modules
cp -a sub/.git .git/modules/x
for dir in sub/.git .git/modules/x; do
    for name in reference-transaction post-checkout post-merge pre-auto-gc; do
        printf '#!/bin/sh\\ntouch {hook}\\n' > $dir/hooks/$name
        chmod 755 $dir/hooks/$name
    done
    cat >> $dir/config <<'END'
{settings}END
done",
                if has_modules { modules.as_str() } else { "" }
            ),
        );
        outside.is_untouched("the run itself");

        // The control: an ordinary Git runs both in either repository, and asks the server.
        let twin = outside.twin(&inside);
        let ran = |mark: usize| {
            let mark = &outside.marks[mark];
            assert!(mark.exists(), "the control did not make {mark:?}");
            fs::remove_file(mark).unwrap();
        };
        git(&twin.join("sub"), &["status"]);
        ran(0);
        git(&twin.join("sub"), &["checkout", "-q", "-b", "other"]);
        ran(1);
        let _ = fs::remove_file(&outside.marks[0]);
        let words = [
            "--git-dir=.git/modules/x",
            "update-ref",
            "refs/heads/other",
            "HEAD",
        ];
        git(&twin, &words);
        ran(1);
        if has_modules {
            fs::remove_dir_all(twin.join("sub")).unwrap();
            fs::remove_dir_all(twin.join(".git/modules")).unwrap();
            let words = ["submodule", "update", "--init", "sub"];
            let asked = git_command(&twin).args(words).output().unwrap();
            let seen = std::mem::take(&mut *outside.web.seen.lock().unwrap());
            assert!(seen.contains("asked: GET /"), "{seen}{asked:?}");
        }
        fs::remove_dir_all(twin).unwrap();

        let mut others = vec![];
        for (words, wanted) in [
            (&["diff"][..], REFUSAL_EXIT_CODE),
            (&["land"][..], REFUSAL_EXIT_CODE),
            (&["ls"][..], 0),
            (&["result"][..], REFUSAL_EXIT_CODE),
            (&["prune"][..], 0),
            (&["delete"][..], REFUSAL_EXIT_CODE),
        ] {
            let ended = asks(&owner, words);
            outside.is_untouched(words[0]);
            let is_told = words[0] != "diff" || ended.2.contains("a submodule");
            if ended.0 != Some(wanted) || !is_told {
                others.push((words, ended));
            }
        }
        if has_modules {
            // The way to `../x` leads out of the copy, and that alone ends a start.
            let (code, _, err) = end(&mut owner.script("true"));
            assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
            assert!(
                err.contains("/x/.gitmodules\" lies outside the yard"),
                "{err}"
            );
            outside.is_untouched("a start");
        } else {
            let script = format!("echo ready; {UNTIL_DONE}");
            let run = agent(&owner, &["--", "/bin/sh", "-c", &script]);
            outside.is_untouched("a start");
            commit(&owner, "late", "late\n");
            assert_eq!(asks(&owner, &["sync"]).0, Some(0));
            outside.is_untouched("sync");
            done(&owner, run);
        }
        assert_eq!(asks(&owner, &["delete", "--force"]).0, Some(0));
        outside.is_untouched("delete --force");
        assert!(!yard(&owner).exists());
        assert!(others.is_empty(), "{others:?}");
    }
}

/// The owner keeps the hooks of the project in the project itself, and the agent changes them. From
/// then on each Git of the owner runs them, and Sandyard starts none.
#[test]
fn landed_hooks_start_with_no_command() {
    let Some(owner) = Owner::new() else { return };
    let outside = Outside::new(&owner);
    let here = project(&owner);
    git(&here, &["config", "core.hooksPath", "tools"]);
    fs::create_dir(here.join("tools")).unwrap();
    commit(&owner, "tools/README", "Hooks of this project\n");
    all_went_well(&whole_round(&owner, "one"));
    let hooks = [
        "reference-transaction",
        "post-merge",
        "post-checkout",
        "pre-auto-gc",
    ];
    let mark = &outside.marks[1];
    works(
        &owner,
        &format!(
            "set -e
for name in {}; do
    printf '#!/bin/sh\\necho \"${{0##*/}}\" >> {}\\n' > tools/$name
    chmod 755 tools/$name
done
git add tools; git commit -qm Hooks",
            hooks.join(" "),
            mark.display()
        ),
    );
    // These hooks are there as soon as the files are, so already for the end of the landing.
    all_went_well(&["diff", "land"].map(|word| command(&owner, word)));
    outside.is_untouched("the landing of the hooks");

    // The control: an ordinary Git runs each of them.
    let twin = outside.twin(&here);
    needs_cleaning(&twin);
    git(&twin, &["checkout", "-q", "-b", "other"]);
    git(&twin, &["commit", "-q", "--allow-empty", "-m", "other"]);
    git(&twin, &["checkout", "-q", "main"]);
    git(&twin, &["merge", "-q", "--ff-only", "other"]);
    let on = "-c maintenance.auto=true -c gc.auto=1 -c gc.autoPackLimit=1 -c gc.autoDetach=false";
    let words: Vec<_> = on.split(' ').chain(["gc", "-q", "--auto"]).collect();
    git(&twin, &words);
    let ran = fs::read_to_string(mark).unwrap();
    for name in hooks {
        assert!(ran.lines().any(|line| line == name), "{name}: {ran}");
    }
    fs::remove_file(mark).unwrap();
    fs::remove_dir_all(twin).unwrap();

    needs_cleaning_quietly(&here);
    everyday(&owner, &outside, &["core.hooksPath=/dev/null"]);
}

/// [`needs_cleaning`] in a project whose hooks must not run for it.
fn needs_cleaning_quietly(dir: &Path) {
    let hooks = git(dir, &["config", "core.hooksPath"]);
    git(dir, &["config", "core.hooksPath", "/dev/null"]);
    needs_cleaning(dir);
    git(dir, &["config", "core.hooksPath", hooks.trim()]);
    git(dir, &["config", "gc.auto", "1"]);
    git(dir, &["config", "gc.autoPackLimit", "1"]);
}

/// The settings that the owner includes from the project arrive in the same commit as the files for
/// which they name a filter, and once more after that.
#[test]
fn a_filter_that_lands_with_its_files_does_not_run() {
    let Some(owner) = Owner::new() else { return };
    let outside = Outside::new(&owner);
    let here = project(&owner);
    git(&here, &["config", "include.path", "../shared.gitconfig"]);
    commit(&owner, "shared.gitconfig", "# shared\n");
    all_went_well(&whole_round(&owner, "one"));
    let [first, second] = outside.marks.each_ref().map(|mark| mark.display());
    works(
        &owner,
        &format!(
            "set -e
cat > shared.gitconfig <<'END'
[filter \"x\"]
	clean = \"touch {first}; cat\"
	smudge = \"touch {first}; cat\"
[filter \"y\"]
	process = \"touch {second}; exit 1\"
[diff \"x\"]
	textconv = \"touch {first}; cat\"
	command = \"touch {first}; true\"
[merge \"x\"]
	driver = \"touch {first}; true\"
END
printf '*.txt filter=x diff=x merge=x\\n*.dat filter=y\\n' > .gitattributes
echo 1 > a.txt; echo 1 > b.dat
git add .; git commit -qm Filters"
        ),
    );
    let lands = |text: &str| {
        all_went_well(&["diff", "land"].map(|word| command(&owner, word)));
        outside.is_untouched(text);
        for name in ["a.txt", "b.dat"] {
            assert_eq!(fs::read_to_string(here.join(name)).unwrap(), text);
        }
    };
    lands("1\n");

    // The control: an ordinary Git runs both when it writes these files.
    let twin = outside.twin(&here);
    for (name, mark) in ["a.txt", "b.dat"].into_iter().zip(&outside.marks) {
        fs::remove_file(twin.join(name)).unwrap();
        let _ = git_command(&twin).args(["checkout", "--", name]).output();
        assert!(mark.exists(), "the control did not make {mark:?}");
        fs::remove_file(mark).unwrap();
    }
    fs::remove_dir_all(twin).unwrap();
    // The second program can end before Git greets it. Then Git goes on, and asks the first one again.
    let _ = fs::remove_file(&outside.marks[0]);

    works(
        &owner,
        "set -e; echo 2 > a.txt; echo 2 > b.dat; git add .; git commit -qm Again",
    );
    lands("2\n");
    let off = ["filter.x.clean=", "filter.x.smudge=", "filter.y.process="];
    everyday(&owner, &outside, &off);
}

/// Folders that nobody can open, with links to the owner's files inside. Whoever deletes such a yard
/// has to open them first, and must change no right behind a link.
#[test]
fn closed_folders_with_links_take_nothing_outside_with_them() {
    let Some(owner) = Owner::new() else { return };
    let outside = Outside::new(&owner);
    all_went_well(&whole_round(&owner, "one"));
    assert_eq!(asks(&owner, &["delete"]).0, Some(0));

    // The control: a change of rights through such a link reaches the file behind it.
    let (file, link) = (owner.base.join("any"), owner.base.join("link"));
    fs::write(&file, "").unwrap();
    symlink(&file, &link).unwrap();
    fs::set_permissions(&link, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o700);

    let out = outside.folder.display();
    for place in [
        "/home/yard",
        ".",
        ".git",
        ".git/objects",
        ".git/modules",
        ".git/worktrees",
    ] {
        for goes_with_its_run in [true, false] {
            let what = format!("{place}, --rm: {goes_with_its_run}");
            println!("=== {what}");
            let script = format!(
                "set -e
mkdir -p {place}/closed/deep
ln -s {out} {place}/closed/deep/all
ln -s {out}/jar {place}/closed/deep/jar
ln -s {out}/records {place}/closed/records
chmod 000 {place}/closed/deep {place}/closed"
            );
            let options: &[&str] = if goes_with_its_run { &["--rm"] } else { &[] };
            let words = [options, &["--", "/bin/sh", "-c", script.as_str()]].concat();
            let (code, _, err) = end(&mut owner.run(&words));
            println!("{err}");
            assert_eq!(code, Some(0), "{what}");
            outside.is_untouched(&what);
            if yard(&owner).exists() {
                let (code, list, _) = asks(&owner, &["prune"]);
                assert_eq!(code, Some(0), "{what}");
                outside.is_untouched(&format!("{what}, prune"));
                let last = list.lines().last().unwrap_or_default();
                if let Some((_, tokens)) = last.split_once("prune --yes ") {
                    let words: Vec<_> = ["prune", "--yes"]
                        .into_iter()
                        .chain(tokens.trim_end_matches('`').split_whitespace())
                        .collect();
                    asks(&owner, &words);
                    outside.is_untouched(&format!("{what}, prune --yes"));
                }
            }
            println!("still there: {}", yard(&owner).exists());
            if yard(&owner).exists() {
                assert_eq!(asks(&owner, &["delete", "--force"]).0, Some(0), "{what}");
                outside.is_untouched(&format!("{what}, delete"));
            }
            assert!(!yard(&owner).exists(), "{what}");
        }
    }
}

/// Who opens a pipe waits until somebody opens the other end, and here nobody does. Git waits like that
/// too. So each command says where such a pipe is, and starts no Git.
#[test]
fn a_pipe_among_the_records_of_a_copy_is_named_at_once() {
    let Some(first) = Owner::new() else { return };
    drop(first);
    // Four at once wait for each other. A Git that waits takes at least one minute.
    const SOON: Duration = Duration::from_secs(45);
    at_each_place(|place| {
        let owner = Owner::new().unwrap();
        let outside = Outside::new(&owner);
        all_went_well(&whole_round(&owner, "one"));
        put_a_pipe(&copy(&owner), place, place);
        for command in ["diff", "result", "delete"] {
            let ended = within(SOON, owner.sandyard().arg(command));
            let (code, out, err) = ended.unwrap_or_else(|| panic!("{place}: {command} waits"));
            assert_eq!(
                code,
                Some(REFUSAL_EXIT_CODE),
                "{place}, {command}: {out}{err}"
            );
            // `result` never names a reason of its own.
            let words = match command {
                "result" => "`sandyard diff` says why.".to_owned(),
                _ => format!("\"{place}\" is a pipe and no file"),
            };
            assert!(err.contains(&words), "{place}, {command}: {out}{err}");
            assert!(copy(&owner).exists(), "{place}, {command}");
        }
        // A start and the end of its run come back too.
        let run = ["run", "--", "/bin/true"];
        let ended = within(SOON, owner.sandyard().args(run));
        println!("{place}, run: {ended:?}");
        assert!(ended.is_some(), "{place}: a start waits");

        // What the message says helps.
        let (_, _, err) = asks(&owner, &["diff"]);
        let pipe = copy(&owner).join(place);
        let shown = sandyard::escape::shell_name(pipe.as_os_str().as_encoded_bytes());
        assert!(
            err.contains(&format!("Look at {shown} in the agent's copy")),
            "{err}"
        );
        assert!(!err.contains("rm -- "), "{err}");
        fs::remove_file(&pipe).unwrap();
        let (_, _, err) = asks(&owner, &["diff"]);
        assert!(!err.contains("is a pipe"), "{place}: {err}");

        put_a_pipe(&copy(&owner), place, place);
        let ended = within(SOON, owner.sandyard().args(["delete", "--force"]));
        let (code, out, err) = ended.unwrap_or_else(|| panic!("{place}: it waits"));
        assert_eq!(code, Some(0), "{place}: {out}{err}");
        assert!(!yard(&owner).exists(), "{place}");
        outside.is_untouched(place);
    });
}

/// The same for a pipe among the files, where only some questions make Git open it. The commits of the
/// agent stay readable, and a start with something new for the copy names the pipe.
#[test]
fn a_pipe_among_the_files_of_a_copy_holds_no_command_up() {
    let Some(owner) = Owner::new() else { return };
    const SOON: Duration = Duration::from_secs(45);
    let outside = Outside::new(&owner);
    works(&owner, "echo 1 > 1; git add 1; git commit -qm 1");
    let place = ".gitignore";
    put_a_pipe(&copy(&owner), place, place);
    let words = format!("\"{place}\" is a pipe and no file");
    let said = |command: &[&str]| {
        let ended = within(SOON, owner.sandyard().args(command));
        let ended = ended.unwrap_or_else(|| panic!("{command:?} waits"));
        println!("{command:?}: {:?}\n{}{}", ended.0, ended.1, ended.2);
        ended
    };
    for command in ["diff", "result"] {
        assert_eq!(said(&[command]).0, Some(0), "{command}");
    }
    let (code, out, err) = said(&["delete"]);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE));
    assert!(format!("{out}{err}").contains(&words));
    commit(&owner, "late", "x\n");
    let (code, out, err) = said(&["run", "--", "/bin/true"]);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE));
    assert!(format!("{out}{err}").contains(&words));
    assert_eq!(said(&["delete", "--force"]).0, Some(0));
    assert!(!yard(&owner).exists());
    outside.is_untouched(place);
}

/// The records of a copy are a folder. A file or a link there leads Git to another place, which nobody has
/// looked at. No command waits then, and the owner gets rid of the yard as the message says.
#[test]
fn records_that_lie_elsewhere_are_refused_and_the_yard_can_go() {
    let Some(owner) = Owner::new() else { return };
    const SOON: Duration = Duration::from_secs(45);
    works(&owner, "echo 1 > 1; git add 1; git commit -qm 1");
    let inside = copy(&owner);
    fs::rename(inside.join(".git"), inside.join("real")).unwrap();
    fs::write(inside.join(".git"), "gitdir: real\n").unwrap();
    put_a_pipe(&inside, "real/packed-refs", "real/packed-refs");
    let said = |command: &[&str]| {
        let ended = within(SOON, owner.sandyard().args(command));
        let ended = ended.unwrap_or_else(|| panic!("{command:?} waits"));
        println!("{command:?}: {:?}\n{}{}", ended.0, ended.1, ended.2);
        ended
    };
    let (code, _, err) = said(&["diff"]);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE));
    assert!(err.contains("\".git\": This is no folder"));
    assert!(err.contains("Deletion with `--force` removes everything in the yard."));
    assert!(!err.contains("`sandyard delete --force`"));
    // This one looks for an unfinished merge first, and says it in other words.
    assert_eq!(said(&["delete"]).0, Some(REFUSAL_EXIT_CODE));
    assert_eq!(said(&["delete", "--force"]).0, Some(0));
    assert!(!yard(&owner).exists());
}

/// The look for pipes goes through no link. Then Git waits, but the owner still gets rid of such a yard,
/// and Ctrl-C ends every wait. One pipe is enough: each Git that waits takes one of the two places for
/// offline commands from the tests beside this one.
#[test]
fn a_pipe_behind_a_link_keeps_no_yard() {
    let Some(owner) = Owner::new() else { return };
    // `delete --force` looks for work for one minute, and then deletes all the same.
    const LIMIT: Duration = Duration::from_secs(85);
    let outside = Outside::new(&owner);
    all_went_well(&whole_round(&owner, "one"));
    put_a_pipe(&copy(&owner), ".git/packed-refs", "waits");

    let mut diff = owner.sandyard();
    let says = owner.base.join("diff-says");
    let to = fs::File::create(&says).unwrap();
    diff.arg("diff").stdout(to.try_clone().unwrap()).stderr(to);
    let mut diff = Guard(diff.spawn().unwrap());
    thread::sleep(Duration::from_secs(2));
    let ended = diff.0.try_wait().unwrap();
    let says = fs::read_to_string(says);
    assert!(ended.is_none(), "{ended:?}: {says:?}");
    let asked = Instant::now();
    diff.signal(libc::SIGINT);
    assert_eq!(diff.end().signal(), Some(libc::SIGINT));
    assert!(asked.elapsed() < Duration::from_secs(12));

    let began = Instant::now();
    let ended = within(LIMIT, owner.sandyard().args(["delete", "--force"]));
    println!("delete --force: {:?} {ended:?}", began.elapsed());
    let (code, out, err) = ended.expect("it waits");
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(!yard(&owner).exists());
    outside.is_untouched("the deletion");
}

fn at_each_place(work: impl Fn(&str) + Sync) {
    let work = &work;
    let failed = thread::scope(|all| {
        [
            ".git/packed-refs",
            ".git/objects/info/alternates",
            ".git/index",
            ".git/shallow",
        ]
        .map(|place| all.spawn(move || work(place)))
        .map(|one| one.join().is_err())
    });
    assert_eq!(failed, [false; 4]);
}

/// Makes a pipe, and in a folder of the copy a link to it when `place` is another one. The agent can do
/// the same. The yard has the copy at another path, so the link says only how to get from here to there.
fn put_a_pipe(inside: &Path, place: &str, name: &str) {
    let (at, pipe) = (inside.join(place), inside.join(name));
    let _ = fs::remove_file(&at);
    fs::create_dir_all(at.parent().unwrap()).unwrap();
    let made = Command::new("/usr/bin/mkfifo").arg(&pipe).status();
    assert!(made.unwrap().success());
    if at != pipe {
        symlink(Path::new("..").join(name), &at).unwrap();
    }
    // The control: an ordinary Git waits there. It is killed, so it must not have a lock by then.
    let mut status = git_command(inside);
    let words = ["--no-optional-locks", "status", "-s"];
    let ended = within(Duration::from_secs(2), status.args(words));
    assert!(ended.is_none(), "{place}: {ended:?}");
}

/// Nothing when it has not ended in this time. Then it is killed.
fn within(limit: Duration, command: &mut Command) -> Option<Ended> {
    let child = command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = child.spawn().unwrap();
    let end = Instant::now() + limit;
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > end {
            child.kill().unwrap();
            println!("{:?}", child.wait_with_output());
            return None;
        }
        thread::sleep(Duration::from_millis(10));
    }
    Some(words(child.wait_with_output().unwrap()))
}

/// Exchanges folders of a copy with links to a place outside, and back, until `done` is there.
const SWAPS: &str = r#"
import os, shutil, sys, time
done, *pairs = sys.argv[1:]
pairs = [pair.split("=") for pair in pairs]
for place, _ in pairs:
    os.makedirs(place, exist_ok=True)
# Once without mercy, so that a folder that cannot be exchanged is no silent success.
for place, target in pairs:
    os.rename(place, place + ".spare")
    os.symlink(target, place)
    os.unlink(place)
    os.rename(place + ".spare", place)
print("ready", flush=True)
rounds = 0
while not os.path.exists(done):
    for place, target in pairs:
        # In the same folder: the wall lets nobody move a folder into another one.
        spare = place + ".spare"
        # Whoever writes there meanwhile can make each of these fail. The link and the folder stay for a
        # moment each, so that a Git finds now the one and now the other.
        for step in (
            lambda: os.rename(place, spare),
            lambda: os.symlink(target, place),
            lambda: time.sleep(0.001),
            lambda: os.path.islink(place) and os.unlink(place),
            lambda: os.path.lexists(place) or os.rename(spare, place),
            lambda: time.sleep(0.001),
        ):
            try:
                step()
            except OSError:
                pass
        if os.path.isdir(spare):
            shutil.rmtree(spare, ignore_errors=True)
    rounds += 1
print("rounds:", rounds, flush=True)
"#;

/// Between a look and the use of a path, a folder becomes a link to a place outside. The yard does that
/// all the time while the commands of the owner run.
#[test]
fn a_folder_that_becomes_a_link_meanwhile_leads_nothing_outside() {
    let Some(owner) = Owner::new() else { return };
    let outside = Outside::new(&owner);
    all_went_well(&whole_round(&owner, "one"));
    let here = project(&owner);
    let diary = outside.diary();
    let part = format!("objects/{}", &diary[..2]);
    let other = outside.folder.join("other/.git");
    let pairs = [
        format!(".git/{part}={}", other.join(&part).display()),
        format!(
            ".git/refs/sandyard={}",
            outside.folder.join("records").display()
        ),
        format!(
            ".git/refs/tags={}",
            outside.folder.join("records").display()
        ),
    ];
    let pairs = pairs.each_ref().map(|pair| &**pair);
    let swaps = [
        &[
            "--",
            "/usr/bin/python3",
            "-I",
            "-c",
            SWAPS,
            "/home/yard/done",
        ][..],
        &pairs,
    ];
    let run = agent(&owner, &swaps.concat());
    let inside = copy(&owner);
    // The control: an ordinary Git outside reads the diary of the owner through such a link.
    let reads_it = |inside: &Path| {
        let end = Instant::now() + PATIENCE;
        loop {
            let read = git_command(inside)
                .args(["cat-file", "-p", &diary])
                .output()
                .unwrap();
            if read.stdout == b"private-diary\n" {
                return;
            }
            if Instant::now() > end {
                let says = fs::read_to_string(owner.base.join(AGENT_SAYS));
                let there = names(&inside.join(".git/objects"));
                panic!("an ordinary Git reads nothing: {read:?} {there:?} {says:?}");
            }
        }
    };
    reads_it(&inside);
    let began = Instant::now();
    let mut ends = BTreeMap::new();
    let mut rounds = 0;
    // Meanwhile `diff` and `land` refuse, because the yard runs. They come below.
    while rounds < 30 && began.elapsed() < Duration::from_secs(60) {
        if rounds % 10 == 0 {
            commit(&owner, "late", &format!("{rounds}\n"));
        }
        for words in ["sync", "ls", "diff", "land", "result", "prune"] {
            let (code, out, err) = end(owner.sandyard().arg(words));
            assert!(
                !format!("{out}{err}").contains("private"),
                "{words}: {out}{err}"
            );
            outside.is_untouched(words);
            let reason = err.lines().next().unwrap_or_default().to_owned();
            *ends.entry((words, code, reason)).or_insert(0) += 1;
        }
        rounds += 1;
    }
    println!("{rounds} rounds in {:?}: {ends:#?}", began.elapsed());
    done(&owner, run);

    // Nobody in a yard is left when `diff` reads it. As if somebody were, the same goes on from here,
    // and the commit wants the diary.
    steal(&inside, &diary);
    let end_of_it = owner.base.join("end-of-it");
    let mut swaps = Command::new("/usr/bin/python3");
    swaps.args(["-I", "-c", SWAPS]).arg(&end_of_it).args(pairs);
    let swaps = swaps.current_dir(&inside).stdout(Stdio::null()).spawn();
    let mut swaps = Guard(swaps.unwrap());
    reads_it(&inside);
    let before = rev(&here, "HEAD");
    let mut ends = BTreeMap::new();
    let began = Instant::now();
    let mut rounds = 0;
    while rounds < 50 && began.elapsed() < Duration::from_secs(90) {
        for words in ["diff", "land"] {
            let (code, out, err) = end(owner.sandyard().arg(words));
            assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{words}: {out}{err}");
            assert!(
                !format!("{out}{err}").contains("private"),
                "{words}: {out}{err}"
            );
            outside.is_untouched(words);
            let reason = err.lines().next().unwrap_or_default().to_owned();
            *ends.entry((words, code, reason)).or_insert(0) += 1;
        }
        rounds += 1;
    }
    println!("{rounds} rounds in {:?}: {ends:#?}", began.elapsed());
    assert_eq!(rev(&here, "HEAD"), before);
    let look = git_command(&here).args(["cat-file", "-e", &diary]).output();
    assert!(!look.unwrap().status.success());
    // Also a deletion among these links.
    let (code, out, err) = asks(&owner, &["delete", "--force"]);
    outside.is_untouched("delete --force");
    fs::write(&end_of_it, "").unwrap();
    let _ = swaps.end();
    println!("the deletion: {code:?} {out}{err}");
    if yard(&owner).exists() {
        assert_eq!(asks(&owner, &["delete", "--force"]).0, Some(0));
    }
    assert!(!yard(&owner).exists());
    outside.is_untouched("the end");
}
