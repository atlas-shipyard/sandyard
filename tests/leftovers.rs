//! Nothing is left when a run ends, however it ends: no process, no network, no mount, no service
//! and no unfinished yard.

mod helpers;

use helpers::failpoints::*;
use sandyard::{supervisor::Step, types::*};
use std::{fs, time::Instant};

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
        // The last run finds the yard that the one before it has kept.
        let kept = usize::from(step == Step::Kept);
        assert_eq!(lab.yards().len(), before + kept, "{step:?}");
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
        let kept = usize::from(*step == Step::Kept);
        assert_eq!(lab.yards().len(), before + kept, "{step:?}");
    }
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
