//! Nothing is left when a run ends, however it ends: no process, no network, no mount, no service
//! and no unfinished yard. A new yard in which the command may have run is kept, with its name.

mod helpers;

use helpers::failpoints::*;
use sandyard::{supervisor::Step, types::*};
use std::{
    fs,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::atomic::{AtomicBool, Ordering},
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

/// systemd sends its order to stop to every process of the service, so the parts die of it while
/// the supervisor still waits for them. The reason is the order all the same.
#[test]
fn a_start_that_is_stopped_says_so() {
    let Some(lab) = Lab::new() else { return };
    for step in ["Lock", "Helper", "Checked"] {
        lab.fail(&format!("stop {step}"));
        let mut run = lab.start(&lab.plan("sleep 600; exit 3"));
        assert_eq!(run.refused().code, "stopped", "{step}");
        run.vanishes(&[]);
        assert_eq!(lab.run_files(), [""; 0], "{step}");
        assert_eq!(lab.yards(), [""; 0], "{step}");
    }
}

const STEPS: [Step; 10] = [
    Step::Lock,
    Step::Copy,
    Step::Folders,
    Step::Helper,
    Step::Filter,
    Step::Checked,
    Step::Record,
    Step::Started,
    Step::Kept,
    Step::Ended,
];

#[test]
fn an_error_after_each_step_leaves_nothing() {
    let Some(lab) = Lab::new() else { return };
    for step in STEPS {
        println!("{step:?}");
        lab.fail(&format!("fail {step:?}"));
        let before = lab.yards().len();
        let mut run = lab.start(&lab.plan("echo ready; sleep 600; exit 3"));
        match step {
            Step::Started | Step::Kept => {
                assert_eq!(run.finished().reason, EndReason::SupervisorError);
                let told = run.events().into_iter().any(|event| match event {
                    LogEvent::Problem { message, .. } => message == "a planted error",
                    _ => false,
                });
                assert!(told, "{step:?}");
            }
            Step::Ended => {
                run.says("ready");
                kill(run.process("internal-filter"));
                assert_eq!(run.finished().reason, EndReason::FilterDied);
            }
            _ => assert_eq!(run.refused().message, "a planted error", "{step:?}"),
        }
        run.vanishes(&[]);
        assert_eq!(lab.run_files(), [""; 0], "{step:?}");
        // The later runs find the yard that this one has kept.
        let kept = usize::from(step == Step::Started);
        assert_eq!(lab.yards().len(), before + kept, "{step:?}");
        assert!(lab.yards().iter().all(|yard| yard == "yard-1"), "{step:?}");
    }
}

/// A command must never start without one of the parts that hold it.
#[test]
fn a_part_that_dies_just_before_the_command_refuses_the_start() {
    let Some(lab) = Lab::new() else { return };
    for part in ["internal-filter", "bwrap", "nono"] {
        for step in [Step::Checked, Step::Record] {
            lab.fail(&format!("lose {part} {step:?}"));
            let mut run = lab.start(&lab.plan("echo started; sleep 600"));
            let reason = run.refused().message;
            println!("{part} {step:?}: {reason}");
            // After the earlier step, opening the record can notice a dead yard first.
            if step == Step::Record || part == "internal-filter" {
                assert!(
                    reason.ends_with("ended before the command started."),
                    "{reason}"
                );
                assert!(
                    !reason.starts_with("The yard"),
                    "only the starter was missed"
                );
            }
            run.vanishes(&[]);
            assert!(!run.out().contains("started"), "{part} {step:?}");
            assert_eq!(lab.yards(), [""; 0], "{part} {step:?}");
        }
    }
}

#[test]
fn a_supervisor_that_is_killed_after_each_step_leaves_nothing() {
    let Some(lab) = Lab::new() else { return };
    for step in &STEPS[..9] {
        println!("{step:?}");
        lab.fail(&format!("kill {step:?}"));
        let before = lab.yards().len();
        let mut run = lab.start(&lab.plan("sleep 600"));
        let (code, outcome) = run.end();
        assert_eq!(code, Some(REFUSAL_EXIT_CODE));
        assert!(outcome.is_err(), "{outcome:?}");
        run.vanishes(&[]);
        assert_eq!(lab.run_files(), [""; 0], "{step:?}");
        // The last run finds the yard that the one before it has kept.
        let kept = usize::from(*step == Step::Started);
        assert_eq!(lab.yards().len(), before + kept, "{step:?}");
        assert!(lab.yards().iter().all(|yard| yard == "yard-1"), "{step:?}");
    }
}

/// The only copy of this worktree in a yard.
fn copy(lab: &Lab, yard: &str) -> PathBuf {
    let yard = lab.paths().yards_dir.join(yard);
    let mut copies: Vec<_> = names(&yard)
        .into_iter()
        .filter(|name| name.starts_with("copy-") && !name.contains('.'))
        .collect();
    assert_eq!(copies.len(), 1, "{copies:?}");
    yard.join(copies.remove(0))
}

/// What `prune` says about one yard.
fn listed(lab: &Lab, yard: &str) -> serde_json::Value {
    let out = lab.sandyard().args(["prune", "--json"]).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let list: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let yards = list["data"]["yards"].as_array().unwrap();
    let mut found = yards.iter().filter(|entry| entry["yard"] == yard);
    let entry = found.next().unwrap_or_else(|| panic!("{yard}: {list}"));
    entry.clone()
}

/// During the first start the yard has only its temporary name. It is shown, no command calls it
/// missing, and `stop` ends the start by the name of the yard.
#[test]
fn a_first_start_is_shown_and_can_be_stopped_by_the_name_of_its_yard() {
    let Some(lab) = Lab::new() else { return };
    lab.fail("hold Copy");
    let mut run = lab.start(&lab.plan("echo never > ~/ran"));
    lab.until_held();
    let said = |words: &[&str]| {
        let out = lab.sandyard().args(words).output().unwrap();
        String::from_utf8([out.stdout, out.stderr].concat()).unwrap()
    };
    let listed = said(&["ls"]);
    assert!(
        listed.contains("yard-1") && listed.contains("starting"),
        "{listed}"
    );
    let missing = said(&["exec", "--", "true"]);
    assert!(
        missing.contains("The yard yard-1 is not ready yet"),
        "{missing}"
    );

    let mut stop = lab.sandyard();
    let mut stop = stop.args(["stop", "--yard", "yard-1"]).spawn().unwrap();
    let unit = run.unit.clone();
    until("systemd has the order", GONE, || {
        let mut show = Command::new("/usr/bin/systemctl");
        show.args(["--user", "show", "--property=ActiveState", "--value", &unit]);
        show.output().unwrap().stdout.starts_with(b"deactivating")
    });
    assert!(!lab.hold_ran_out());
    lab.release();
    assert!(stop.wait().unwrap().success());
    assert_eq!(run.refused().code, "stopped");
    run.vanishes(&[]);
    assert_eq!((lab.run_files(), lab.yards()), (vec![], vec![]));
    let gone = said(&["exec", "--", "true"]);
    assert!(gone.contains("There is no yard for"), "{gone}");
}

/// The command works already, and the yard has only its temporary name. Then the supervisor dies.
#[test]
fn a_new_yard_is_kept_from_the_first_moment_of_its_command() {
    let Some(lab) = Lab::new() else { return };
    // The control: a moment earlier the command has not run, and nothing stays.
    lab.fail("kill Record");
    let mut run = lab.start(&lab.plan("echo work > work"));
    assert!(run.end().1.is_err());
    run.vanishes(&[]);
    assert_eq!(lab.yards(), [""; 0]);

    lab.fail("hold Started");
    let work = "echo note > ~/note; echo work > work; : > ~/ready; sleep 600";
    let mut run = lab.start(&lab.plan(work));
    // While the supervisor is held, no output comes. So the test looks into the yard.
    let ready = lab.paths().yards_dir.join(".tmp-yard-1/home/ready");
    until("the command has worked", GONE, || ready.exists());
    let yards = lab.yards();
    assert!(!lab.hold_ran_out());
    assert_eq!(yards, [".tmp-yard-1"]);
    kill(run.process("internal-supervisor"));
    let (code, outcome) = run.end();
    assert!(!lab.hold_ran_out());
    assert_eq!(code, Some(REFUSAL_EXIT_CODE));
    assert!(outcome.is_err(), "{outcome:?}");
    run.vanishes(&[]);
    assert_eq!(lab.run_files(), [""; 0]);
    assert_eq!(lab.yards(), ["yard-1"]);
    let yard = lab.paths().yards_dir.join("yard-1");
    assert_eq!(fs::read(yard.join("home/note")).unwrap(), b"note\n");
    assert_eq!(
        fs::read(copy(&lab, "yard-1").join("work")).unwrap(),
        b"work\n"
    );
    assert!(!names(&yard).contains(&"entered".to_owned()));

    // The next start finds it, with everything in it.
    lab.fail("");
    let mut next = lab.start(&lab.plan("cat ~/note work"));
    assert_eq!(next.finished().exit_code, Some(0));
    assert_eq!(next.out(), "note\nwork\n");
    next.vanishes(&[]);
    assert_eq!(lab.yards(), ["yard-1"]);
    let entry = listed(&lab, "yard-1");
    assert_eq!(entry["removable"], false, "{entry}");
    let keep = entry["keep"].as_array().unwrap();
    let kinds: Vec<_> = keep.iter().map(|reason| &reason["kind"]).collect();
    assert!(kinds.iter().any(|kind| *kind == "untracked"), "{entry}");
    assert!(kinds.iter().all(|kind| *kind != "unknown_entry"), "{entry}");
}

/// A mark that stays would be an unknown entry, and `prune` would keep every new yard for it.
#[test]
fn an_ordinary_first_run_leaves_no_mark() {
    let Some(lab) = Lab::new() else { return };
    let mut run = lab.start(&lab.plan("true"));
    assert_eq!(run.finished().exit_code, Some(0));
    run.vanishes(&[]);
    assert_eq!(lab.yards(), ["yard-1"]);
    let yard = lab.paths().yards_dir.join("yard-1");
    assert!(!names(&yard).contains(&"entered".to_owned()));
    let entry = listed(&lab, "yard-1");
    assert_eq!(entry["removable"], true, "{entry}");

    // The control: with the mark, the same yard stays for this reason alone.
    fs::write(yard.join("entered"), "").unwrap();
    let entry = listed(&lab, "yard-1");
    assert_eq!(entry["removable"], false, "{entry}");
    assert_eq!(entry["keep"].as_array().unwrap().len(), 1, "{entry}");
    assert_eq!(entry["keep"][0]["kind"], "unknown_entry", "{entry}");

    // The next run in it takes away a mark that a sudden end has left.
    let mut run = lab.start(&lab.plan("true"));
    assert_eq!(run.finished().exit_code, Some(0));
    run.vanishes(&[]);
    assert_eq!(lab.yards(), ["yard-1"]);
    assert_eq!(listed(&lab, "yard-1")["removable"], true);
}

/// 500 folders with 1,000 empty files each, below the folder that the command names.
const MANY: &str = "
import os, sys
for a in range(500):
    folder = f'{sys.argv[1]}/{a}'
    os.makedirs(folder)
    for b in range(1000):
        os.close(os.open(f'{folder}/{b}', os.O_CREAT | os.O_WRONLY))
print('made', flush=True)
";

/// `sandyard run` with these options and limits that are enough for [`MANY`].
fn sized(lab: &Lab, options: &[&str], memory: &str, command: &[&str]) -> Command {
    let mut run = lab.sandyard();
    run.args(["run", "--memory", memory, "--max-processes", "128"]);
    run.args(["--cpus", "1.5", "--time-limit", "280s"]);
    run.args(options).arg("--").args(command);
    run.stdin(Stdio::null());
    run
}

/// For how long the lock on this folder was never free, until `over`.
fn longest_hold(folder: &Path, over: &AtomicBool) -> Duration {
    let folder = fs::File::open(folder).unwrap();
    let (mut longest, mut since) = (Duration::ZERO, None);
    while !over.load(Ordering::SeqCst) {
        match folder.try_lock() {
            Ok(()) => {
                folder.unlock().unwrap();
                since = None;
            }
            Err(_) => {
                longest = longest.max(since.get_or_insert_with(Instant::now).elapsed());
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    longest
}

/// Nobody may hold the lock on the folder of all yards for longer. A start waits two seconds for it, but
/// a fast computer looks at every file of [`MANY`] in 1.3 seconds. The short look took 0.3 at most.
const LONGEST: Duration = Duration::from_millis(750);

/// Starts the yard `small-1` again and again until `busy` has ended. Each start must work, and the
/// lock on the folder of all yards must never be held for longer than [`LONGEST`].
fn others_start_during(lab: &Lab, mut busy: Child) -> Output {
    let over = AtomicBool::new(false);
    let yards = lab.paths().yards_dir;
    let (mut starts, mut refused) = (0, vec![]);
    let began = Instant::now();
    let longest = std::thread::scope(|scope| {
        let watch = scope.spawn(|| longest_hold(&yards, &over));
        while let Ok(None) = busy.try_wait() {
            let out = sized(lab, &["--yard", "small-1"], "256M", &["true"]).output();
            match out {
                Ok(out) if out.status.success() => starts += 1,
                out => refused.push(format!("{:?}: {out:?}", began.elapsed())),
            }
        }
        over.store(true, Ordering::SeqCst);
        watch.join().unwrap()
    });
    let took = began.elapsed();
    println!("{starts} starts in {took:?}, the lock was held for {longest:?} at most");
    let out = busy.wait_with_output().unwrap();
    assert_eq!(refused, [""; 0], "{out:?}");
    assert!(starts > 2, "too short to prove anything");
    assert!(longest < LONGEST, "{longest:?}");
    out
}

/// The long look of `prune --yes` at every file must not keep other yards from starting.
#[test]
fn another_yard_starts_while_prune_looks_through_a_big_one() {
    if !may_flood() {
        return;
    }
    let Some(lab) = Lab::new() else { return };
    let command = ["/usr/bin/python3", "-c", MANY, "/home/yard/many"];
    let made = sized(&lab, &["--yard", "big-1"], "1G", &command).output();
    let made = made.unwrap();
    assert!(made.status.success(), "{made:?}");
    let entry = listed(&lab, "big-1");
    assert_eq!(entry["removable"], true, "{entry}");
    let mut prune = lab.sandyard();
    prune.args(["prune", "--yes", entry["token"].as_str().unwrap()]);
    prune.stdout(Stdio::piped()).stderr(Stdio::piped());
    let out = others_start_during(&lab, prune.spawn().unwrap());
    assert!(out.status.success(), "{out:?}");
    assert_eq!(lab.yards(), ["small-1"]);
}

/// The same for the end of `run --rm`, which does not look into the home. So the files are in the Git
/// folder of the copy, where nothing speaks for keeping them.
#[test]
fn another_yard_starts_while_a_big_throwaway_yard_ends() {
    if !may_flood() {
        return;
    }
    let Some(lab) = Lab::new() else { return };
    let command = ["/usr/bin/python3", "-c", MANY, ".git/branches/many"];
    let mut run = sized(&lab, &["--rm"], "1G", &command);
    run.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut run = run.spawn().unwrap();
    let mut said = String::new();
    let mut out = BufReader::new(run.stdout.take().unwrap());
    out.read_line(&mut said).unwrap();
    assert_eq!(said, "made\n");
    let end = others_start_during(&lab, run);
    let err = String::from_utf8_lossy(&end.stderr);
    assert!(end.status.success(), "{err}");
    assert!(err.contains("\nDeleted the yard yard-1 "), "{err}");
    assert_eq!(lab.yards(), ["small-1"]);
}

#[test]
fn the_next_command_cleans_up_after_a_killed_launcher() {
    let Some(lab) = Lab::new() else { return };
    lab.fail("kill launcher");
    let mut dead = lab.start(&lab.plan(""));
    assert!(!dead.launcher.wait().unwrap().success());
    assert!(lab.yards()[0].starts_with(".tmp-") && !lab.run_files().is_empty());
    // A run that is alive is left alone.
    lab.fail("");
    let mut alive = lab.start(&lab.plan("echo ready; sleep 600; exit 3"));
    alive.says("ready");
    assert_eq!(lab.clean_dead_runs(), 1);
    alive.process("sh");
    assert!(lab.yards().iter().all(|y| !y.starts_with('.')));
    assert!(lab.run_files().iter().all(|f| f.starts_with(&alive.name)));
    assert!(!lab.run_files().is_empty());
}

/// systemd can receive the request to start after the launcher has given up. The supervisor then
/// never gets the lock of the yard, so it does nothing there and ends by itself.
#[test]
fn a_service_without_a_launcher_never_starts_its_yard() {
    let Some(lab) = Lab::new() else { return };
    lab.fail("kill launcher later");
    let plan = lab.plan("echo ready");
    let mut run = lab.start(&plan);
    assert!(!run.launcher.wait().unwrap().success());
    // The control: the service is there, and waits with its start file read.
    let spec = format!("{}.spec.json", run.name);
    until("the supervisor waits", GONE, || {
        !lab.run_files().contains(&spec)
    });
    let began = Instant::now();
    run.process("internal-supervisor");
    run.is_dead();
    println!("the service ended after {:?}", began.elapsed());
    assert!(began.elapsed() < GONE);
    let error = || fs::read_to_string(lab.base.join("last-error")).unwrap();
    assert!(
        error().contains("The launcher did not come."),
        "{}",
        error()
    );
    assert_eq!((run.out(), run.err()), (String::new(), String::new()));
    assert_eq!(lab.yards(), [""; 0]);
    assert_eq!(lab.clean_dead_runs(), 1);
    run.vanishes(&[]);
    assert_eq!(lab.run_files(), [""; 0]);

    // When the launcher has also cleaned up, the supervisor finds no start file.
    let mut late = lab.sandyard();
    late.arg("internal-supervisor");
    late.arg(format!("--run-id={}", run.name));
    late.arg(format!(
        "--spec={}",
        lab.paths().runtime_dir.join(spec).display()
    ));
    assert_eq!(late.status().unwrap().code(), Some(REFUSAL_EXIT_CODE));
    assert!(error().contains("No such file"), "{}", error());
    assert_eq!(lab.run_files(), [""; 0]);
}

/// The kernel kills the supervisor with the workload. Cleanup reports why.
#[test]
fn a_yard_that_uses_up_its_memory_leaves_nothing() {
    let Some(lab) = Lab::new() else { return };
    if !may_flood() {
        return;
    }
    let script = "echo ready; python3 -c '
all = []
while True: all.append(b\"x\" * (10 << 20))'";
    let mut run = lab.start(&lab.plan(script));
    run.says("ready");
    let networks = run.networks();
    let end = run.finished();
    assert_eq!(
        (end.reason, end.exit_code),
        (EndReason::MemoryLimitExceeded, None)
    );
    run.vanishes(&networks);
    assert_eq!(lab.run_files(), [""; 0]);
}

#[test]
fn cleanup_survives_a_group_kill_without_the_launcher() {
    let Some(lab) = Lab::new() else { return };
    if !may_flood() {
        return;
    }
    let script = r#"echo ready
        while [ ! -f ~/go ]; do sleep 0.05; done
        python3 -c 'data = bytearray(544 << 20)'
        echo SURVIVED-AFTER-OOM > ~/survived"#;
    assert!(
        std::process::Command::new("/usr/bin/python3")
            .args(["-c", "data = bytearray(544 << 20)"])
            .status()
            .unwrap()
            .success()
    );
    let mut run = lab.start(&lab.plan(script));
    run.says("ready");
    let networks = run.networks();
    let pid = run.process("internal-supervisor") as u32;
    let dir = helpers::cgroup::assert_service_limits(
        &run.unit,
        pid,
        helpers::cgroup::ServiceLimits {
            memory_bytes: 512 << 20,
            swap_bytes: 0,
            tasks: 128,
            cpu_quota_us: 150000,
            cpu_period_us: 100000,
            oom_group: true,
        },
    );
    assert!(
        fs::read_to_string(dir.join("cgroup.procs"))
            .unwrap()
            .is_empty()
    );
    run.launcher.kill().unwrap();
    run.launcher.wait().unwrap();
    let home = lab.paths().yards_dir.join(&lab.yards()[0]).join("home");
    fs::write(home.join("go"), "").unwrap();
    run.is_dead();
    assert!(!home.join("survived").exists());
    // No launcher or sweep has helped. Only cleanup in .control can record
    // the group kill, and nothing except the recovery record may remain.
    assert_eq!(lab.run_files(), [format!("{}.spec.stage", run.name)]);
    assert!(matches!(
        run.events().last(),
        Some(LogEvent::End {
            reason: EndReason::MemoryLimitExceeded,
            ..
        })
    ));
    let sweep = sandyard::service::clean_dead_runs(&lab.paths()).unwrap();
    assert!(sweep.problems.is_empty(), "{sweep:?}");
    assert_eq!(sweep.cleaned.len(), 1);
    let result = sweep.cleaned[0].result.as_ref().unwrap();
    assert_eq!(result.signal, Some(libc::SIGKILL));
    assert_eq!(result.reason, Some(EndReason::MemoryLimitExceeded));
    run.vanishes(&networks);
    assert_eq!(lab.run_files(), [""; 0]);
}

/// Nobody reads the result of this service, so its unit stays until the next command.
#[test]
fn the_next_command_takes_away_what_has_lost_its_launcher() {
    let Some(lab) = Lab::new() else { return };
    let wait = "echo ready; sleep 600; exit 3";
    let [mut dead, mut stopped] = [lab.plan(wait), lab.plan(wait)].map(|plan| lab.start(&plan));
    for run in [&mut dead, &mut stopped] {
        run.says("ready");
        run.launcher.kill().unwrap();
        run.launcher.wait().unwrap();
    }
    kill(dead.process("internal-supervisor"));
    dead.is_dead();
    assert_eq!(lab.clean_dead_runs(), 1);
    dead.vanishes(&[]);
    assert!(lab.run_files().iter().all(|f| f.starts_with(&stopped.name)));

    // `sandyard stop` is such a command itself.
    stopped.process("sh");
    let mut stop = lab.sandyard();
    let stop = stop
        .args(["stop", "--run", &stopped.name])
        .output()
        .unwrap();
    assert!(stop.status.success(), "{stop:?}");
    stopped.vanishes(&[]);
    assert_eq!(lab.run_files(), [""; 0]);
    assert_eq!(lab.clean_dead_runs(), 0);
}

/// A normal end leaves the same `.lock` file without a name, and the private record of the yard
/// keeps its instance and names the last run that ended, also one that ended without its launcher.
#[test]
fn a_yard_records_its_instance_and_its_last_stop() {
    use std::os::unix::fs::MetadataExt;
    let Some(lab) = Lab::new() else { return };
    let mut first = lab.start(&lab.plan("exit 0"));
    assert_eq!(first.finished().reason, EndReason::CommandExited);
    first.vanishes(&[]);
    assert_eq!(lab.yards(), ["yard-1"]);
    let yard = lab.paths().yards_dir.join("yard-1");
    let lock = || {
        let lock = yard.join(".lock");
        (fs::metadata(&lock).unwrap().ino(), fs::read(&lock).unwrap())
    };
    let history = || sandyard::yards::history(&fs::File::open(&yard).unwrap()).unwrap();
    let (ino, name) = lock();
    assert_eq!(name, b"");
    let after_first = history();
    assert_eq!(after_first.uncertain, None);
    let stop = |h: &sandyard::yards::History| h.record.as_ref().unwrap().stopped.clone().unwrap();
    assert_eq!(stop(&after_first).run.as_str(), first.name);
    assert_eq!(after_first.record.as_ref().unwrap().copies.len(), 1);

    // Its launcher goes away, and the run ends by itself later.
    let mut detached = lab.start(&lab.plan("echo ready; sleep 3"));
    detached.says("ready");
    detached.launcher.kill().unwrap();
    detached.launcher.wait().unwrap();
    detached.vanishes(&[]);
    assert_eq!(lab.yards(), ["yard-1"]);
    assert_eq!(lock(), (ino, vec![]));
    let after_second = history();
    assert_eq!(after_second.uncertain, None);
    assert_eq!(after_second.instance, after_first.instance);
    assert_eq!(stop(&after_second).run.as_str(), detached.name);
    assert!(stop(&after_second).ended() > stop(&after_first).ended());
}

#[test]
fn a_crash_at_lock_and_a_refusal_after_copy_never_restore_an_old_stop() {
    let Some(lab) = Lab::new() else { return };
    let mut first = lab.start(&lab.plan("exit 0"));
    assert_eq!(first.finished().reason, EndReason::CommandExited);
    first.vanishes(&[]);
    let yard = lab.paths().yards_dir.join("yard-1");
    let history = || sandyard::yards::history(&fs::File::open(&yard).unwrap()).unwrap();
    assert_eq!(history().uncertain, None);

    lab.fail("kill Lock");
    let mut killed = lab.start(&lab.plan("exit 0"));
    let (code, outcome) = killed.end();
    assert_eq!(code, Some(REFUSAL_EXIT_CODE));
    assert!(outcome.is_err());
    killed.vanishes(&[]);
    let interrupted = history();
    assert_eq!(interrupted.last_run().unwrap().as_str(), killed.name);
    assert_eq!(
        interrupted.uncertain,
        Some("A run began in it and its end is not recorded.")
    );

    lab.fail("fail Copy");
    let mut refused = lab.start(&lab.plan("exit 0"));
    assert_eq!(refused.refused().message, "a planted error");
    refused.vanishes(&[]);
    assert_eq!(fs::read(yard.join(".lock")).unwrap(), b"");
    let after = history();
    assert_eq!(after.uncertain, None);
    assert_eq!(
        after.record.unwrap().stopped.unwrap().run.as_str(),
        refused.name
    );
}

#[test]
fn an_unreadable_record_keeps_the_yard_but_allows_a_restart() {
    let Some(lab) = Lab::new() else { return };
    let restart = || {
        let mut run = lab.start(&lab.plan("exit 0"));
        assert_eq!(run.finished().reason, EndReason::CommandExited);
        run.vanishes(&[]);
        assert_eq!(lab.yards(), ["yard-1"]);
    };
    restart();
    let yard = lab.paths().yards_dir.join("yard-1");
    let record = yard.join(sandyard::yards::RECORD);
    let newer = br#"{"version":999,"unknown":true}"#;
    fs::write(&record, newer).unwrap();
    restart();
    assert_eq!(fs::read(record).unwrap(), newer);
    assert!(sandyard::yards::history(&fs::File::open(yard).unwrap()).is_err());
}

#[test]
fn stop_knows_a_dead_run_and_refuses_a_wrong_name() {
    let Some(lab) = Lab::new() else { return };
    let stop = |name: &str| {
        let out = lab.sandyard().args(["stop", "--run", name]).output();
        let out = out.unwrap();
        (out.status.success(), String::from_utf8(out.stderr).unwrap())
    };
    let done = (true, String::new());

    // Only a record: its launcher died before the service.
    lab.fail("kill launcher");
    let mut dead = lab.start(&lab.plan(""));
    dead.launcher.wait().unwrap();
    assert!(!dead.service_exists() && !lab.run_files().is_empty());
    let (stopped, error) = stop(&format!("{}x", dead.name));
    assert!(!stopped && error.contains("not-running"), "{error}");
    assert!(error.contains(&format!("There is no run {}x.", dead.name)));
    assert!(!lab.run_files().is_empty());
    assert_eq!(stop(&dead.name), done);
    assert_eq!((lab.run_files(), lab.yards()), (vec![], vec![]));
    assert!(!stop(&dead.name).0, "it is gone now");

    // Only a failed service: its record is gone.
    lab.fail("");
    let mut dead = lab.start(&lab.plan("echo ready; sleep 600"));
    dead.says("ready");
    dead.launcher.kill().unwrap();
    dead.launcher.wait().unwrap();
    kill(dead.process("internal-supervisor"));
    dead.is_dead();
    let record = format!("{}.spec.stage", dead.name);
    assert_eq!(lab.run_files(), [record.as_str()]);
    fs::remove_file(lab.paths().runtime_dir.join(record)).unwrap();
    assert_eq!(stop(&dead.name), done);
    dead.vanishes(&[]);
}

#[test]
fn two_cleanups_of_one_run_do_not_disturb_each_other() {
    let Some(lab) = Lab::new() else { return };
    lab.fail("kill Filter");
    let mut run = lab.start(&lab.plan("sleep 600"));
    assert!(run.end().1.is_err());
    run.vanishes(&[]);
    for mut cleanup in [lab.cleanup(&run.name), lab.cleanup(&run.name)] {
        assert!(cleanup.wait().unwrap().success());
    }
    assert_eq!(lab.yards(), [""; 0]);
}

#[test]
fn a_filter_killed_during_a_download_ends_only_its_own_yard() {
    let Some(lab) = Lab::new() else { return };
    if !outside() {
        return;
    }
    let script = "echo ready; curl -skN https://shop.example/slow";
    let mut plans = [lab.plan(script), lab.plan(script)];
    for plan in &mut plans {
        plan.servers = vec!["shop.example".to_owned()];
    }
    let [mut one, mut two] = plans.map(|plan| lab.start(&plan));
    for run in [&mut one, &mut two] {
        run.says("part");
    }
    let networks = one.networks();
    kill(one.process("internal-filter"));
    assert_eq!(one.finished().reason, EndReason::FilterDied);
    one.vanishes(&networks);
    let end = two.finished();
    assert_eq!(
        (end.reason, end.exit_code),
        (EndReason::CommandExited, Some(0))
    );
    assert!(two.out().ends_with("all\n"), "{}", two.out());
}

#[test]
fn a_yard_without_free_processes_can_be_stopped() {
    let Some(lab) = Lab::new() else { return };
    if !may_flood() {
        return;
    }
    let mut plan = lab.plan(
        "echo ready; python3 -c '
import os, time
n = 0
while True:
    try: pid = os.fork()
    except OSError: print(\"full\", n, flush=True); time.sleep(600)
    if pid == 0: time.sleep(600)
    n += 1'",
    );
    plan.processes = 64;
    let mut run = lab.start(&plan);
    run.says("full");
    let networks = run.networks();
    let mut stop = lab.sandyard();
    stop.args(["stop", "--run", &run.name]);
    assert!(stop.status().unwrap().success());
    assert_eq!(run.finished().reason, EndReason::StoppedByOwner);
    run.vanishes(&networks);
    assert!(lab.cleanup(&run.name).wait().unwrap().success());
    assert_eq!(lab.run_files(), [""; 0]);
}
