//! F106 to F111: pinned `pixi` in every yard, server rules, environment, PATH order,
//! diff risk, disk accounting, host invariance, and real `conda-forge` installs.

mod helpers;

use helpers::{
    failpoints::{self, Lab, Run},
    needs::own_sockets,
    owner::{Owner, end},
    terminal::Window,
};
use sandyard::{
    conda::{
        CONDA_SERVER, INSIDE_PIXI_BIN, INSIDE_PIXI_CACHE_DIR, INSIDE_PIXI_DIR, INSIDE_PIXI_HOME,
        PIXI_BINARY_SHA256, PIXI_REQUIRED_VERSION, verify_pixi_binary,
    },
    presets::get_preset,
    types::{EndReason, LogEvent, PresetKind, REFUSAL_EXIT_CODE, RefusalKind},
};
use serde_json::Value;
use std::{
    fs,
    io::Write,
    os::unix::fs::{FileExt, MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[used]
// SAFETY: `role` is a plain `extern "C" fn()` registered in `.init_array` so `Lab` failpoints
// run before the Rust test harness spawns threads.
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        failpoints::roles();
    }
    role
};

fn git(dir: &Path, args: &[&str]) -> String {
    helpers::failpoints::git(dir, args)
}

fn target_pixi() -> PathBuf {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/pixi/pixi");
    assert!(
        path.is_file(),
        "put pixi {PIXI_REQUIRED_VERSION} at {path:?}, see the CI file"
    );
    path
}

fn make_executable(path: &Path, body: &str) {
    let mut writer = Command::new("/bin/sh")
        .args(["-c", "cat >\"$0\" && chmod 755 \"$0\""])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    writer
        .stdin
        .take()
        .unwrap()
        .write_all(body.as_bytes())
        .unwrap();
    assert!(writer.wait().unwrap().success());
}

#[test]
fn f106_pixi_in_yard_is_pinned_readonly_and_non_writable() {
    let Some(owner) = Owner::new() else { return };
    // Use a private copy so parallel tests executing `target/pixi/pixi` cannot cause ETXTBSY.
    let bin_pixi = owner.base.join("bin/pixi");
    fs::remove_file(&bin_pixi).unwrap();
    helpers::install(&target_pixi(), &bin_pixi);

    // Positive control outside the yard: pinned pixi prints its version and a throwaway copy
    // is writable.
    let outside_ver = Command::new(target_pixi())
        .arg("--version")
        .output()
        .unwrap();
    assert!(outside_ver.status.success(), "{outside_ver:?}");
    assert_eq!(
        String::from_utf8_lossy(&outside_ver.stdout).trim(),
        format!("pixi {PIXI_REQUIRED_VERSION}")
    );
    let writable_probe = owner.base.join("outside-writable");
    fs::write(&writable_probe, b"before").unwrap();
    fs::OpenOptions::new()
        .append(true)
        .open(&writable_probe)
        .unwrap()
        .write_all(b"-after")
        .unwrap();
    assert_eq!(fs::read(&writable_probe).unwrap(), b"before-after");

    // `sandyard check` passes with the pinned binary.
    let check = owner.sandyard().arg("check").output().unwrap();
    assert!(check.status.success(), "{check:?}");
    let check_out = String::from_utf8_lossy(&check.stdout);
    assert!(
        check_out.contains(&format!(
            "pixi: passed (pixi {PIXI_REQUIRED_VERSION} checksum matched)"
        )),
        "{check_out}"
    );

    // Inside the yard: `pixi` runs from /run/pixi/pixi, writing/changing /run/pixi fails before
    // `pixi` runs, and `pixi --version` prints the pinned version.
    let probe = r#"
set -eu
test "$(command -v pixi)" = "/run/pixi/pixi"
test "$(ls -A /run/pixi)" = "pixi"
python3 - <<'PY'
import errno, os
for path, expected in [
    ("/run/pixi/pixi", (errno.EROFS, errno.EACCES)),
    ("/run/pixi/extra", (errno.EACCES, errno.EROFS)),
    ("/run/pixi/sh", (errno.EACCES, errno.EROFS)),
]:
    try:
        with open(path, "ab") as f:
            f.write(b"x")
        raise AssertionError(f"unexpected write success on {path}")
    except OSError as e:
        assert e.errno in expected, f"{path}: got errno {e.errno} ({e})"
        print(f"refused:{path}:{e.errno}")
for op_name, op in [
    ("chmod", lambda: os.chmod("/run/pixi/pixi", 0o777)),
    ("unlink", lambda: os.unlink("/run/pixi/pixi")),
]:
    try:
        op()
        raise AssertionError(f"unexpected {op_name} success on /run/pixi/pixi")
    except OSError as e:
        assert e.errno in (errno.EROFS, errno.EACCES), f"{op_name}: got errno {e.errno} ({e})"
PY
pixi --version
"#;
    let (code, out, err) = end(&mut owner.script(probe));
    assert_eq!(code, Some(0), "stdout={out}\nstderr={err}");
    assert!(
        out.contains(&format!("pixi {PIXI_REQUIRED_VERSION}")),
        "{out}"
    );
    assert!(out.contains("refused:/run/pixi/pixi:"), "{out}");
    assert!(out.contains("refused:/run/pixi/extra:"), "{out}");
    owner.nothing_is_left();
}

#[test]
fn f106_missing_tampered_symlinked_or_writable_pixi_refuses_start() {
    let Some(owner) = Owner::new() else { return };
    let bin_pixi = owner.base.join("bin/pixi");
    let mark = owner.base.join("should-not-run");
    let real_bytes = fs::read(target_pixi()).unwrap();

    let assert_refused = |expected_err: &str| {
        let check = owner.sandyard().arg("check").output().unwrap();
        assert_eq!(check.status.code(), Some(REFUSAL_EXIT_CODE), "{check:?}");
        let check_out = String::from_utf8_lossy(&check.stdout);
        assert!(check_out.contains("pixi: failed"), "{check_out}");
        assert!(check_out.contains(expected_err), "{check_out}");
        assert!(check_out.contains(PIXI_BINARY_SHA256), "{check_out}");

        let (code, _, err) = end(&mut owner.run(&["--", "/usr/bin/touch", mark.to_str().unwrap()]));
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
        assert!(
            err.contains("These checks of this computer failed: pixi."),
            "{err}"
        );
        assert!(err.contains(expected_err), "{err}");
        assert!(!mark.exists(), "command must not run when pixi check fails");
    };

    // 1. Missing binary.
    fs::remove_file(&bin_pixi).unwrap();
    assert_refused("pixi is not installed.");

    // 2. Changed byte.
    let mut changed = real_bytes.clone();
    let mid = changed.len() / 2;
    changed[mid] ^= 1;
    let src = owner.base.join("tampered-pixi");
    fs::write(&src, &changed).unwrap();
    fs::set_permissions(&src, fs::Permissions::from_mode(0o755)).unwrap();
    helpers::install(&src, &bin_pixi);
    fs::remove_file(&src).unwrap();
    assert_refused("its checksum is");

    // 3. Symlink in place of the binary.
    fs::remove_file(&bin_pixi).unwrap();
    let target = owner.base.join("symlink-target");
    fs::write(&target, &real_bytes).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
    symlink(&target, &bin_pixi).unwrap();
    assert_refused("link or cannot be opened");

    // 4. Writable by others (0o777).
    fs::remove_file(&bin_pixi).unwrap();
    helpers::install(&target_pixi(), &bin_pixi);
    fs::set_permissions(&bin_pixi, fs::Permissions::from_mode(0o777)).unwrap();
    assert_refused("others can write to it");

    // 5. The right bytes, but not executable (0o644), as after a copy by hand.
    fs::remove_file(&bin_pixi).unwrap();
    helpers::install(&target_pixi(), &bin_pixi);
    fs::set_permissions(&bin_pixi, fs::Permissions::from_mode(0o644)).unwrap();
    assert_refused(
        "but you cannot run it (its mode is 644: Permission denied (os error 13)). `chmod 755` on \
         it repairs that.",
    );

    // Positive control: a hard-linked copy (like nono) is accepted and allows both check and run.
    fs::remove_file(&bin_pixi).unwrap();
    fs::hard_link(target_pixi(), &bin_pixi).unwrap();
    fs::set_permissions(&bin_pixi, fs::Permissions::from_mode(0o755)).unwrap();
    let check_hl = owner.sandyard().arg("check").output().unwrap();
    assert!(check_hl.status.success(), "{check_hl:?}");
    let (code, _, err) = end(&mut owner.run(&["--", "/usr/bin/true"]));
    assert_eq!(code, Some(0), "{err}");
    owner.nothing_is_left();
}

/// Sees the supervisor's own `pixi` check independently of the launcher's check: holds a start
/// right after `Step::Lock` (after `sandyard run` passed `require_all_protections`), swaps `pixi`
/// to another runnable executable, releases the hold, and proves the supervisor refuses without
/// running it.
#[test]
fn f106_supervisor_rechecks_pixi_after_launcher_check() {
    let Some(lab) = Lab::new() else { return };
    lab.fail("hold Lock");
    let mut child = lab
        .sandyard()
        .args(["run", "--", "/bin/sh", "-c", "pixi --version"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Wait until the supervisor has bound `RUN.ctl` and reached `Step::Lock`.
    let yards = lab.paths().yards_dir;
    let end_wait = Instant::now() + Duration::from_secs(30);
    let mut reached = false;
    while Instant::now() < end_wait {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if let Ok(entries) = fs::read_dir(&yards) {
            for entry in entries.flatten() {
                let lock = entry.path().join(".lock");
                if fs::read_to_string(lock).is_ok_and(|s| !s.trim().is_empty()) {
                    reached = true;
                    break;
                }
            }
        }
        if reached {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(reached, "supervisor did not reach hold at Step::Lock");

    // Launcher check already passed; now swap `bin/pixi` before the supervisor runs its check.
    let swapped = lab.base.join("swapped-pixi");
    make_executable(&swapped, "#!/bin/sh\necho SWAPPED_PIXI_RAN\n");
    fs::rename(&swapped, lab.base.join("bin/pixi")).unwrap();
    lab.release();

    let output = child.wait_with_output().unwrap();
    assert!(!lab.hold_ran_out(), "hold timed out without release");
    assert_eq!(output.status.code(), Some(REFUSAL_EXIT_CODE), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stdout.contains("SWAPPED_PIXI_RAN"), "{stdout}");
    assert!(stderr.contains("is not pixi 0.87.0"), "{stderr}");
    assert_eq!(lab.clean_dead_runs(), 0);
    assert!(lab.run_files().is_empty());
}

/// Concurrent `prepare_copy` failure and `pixi` checksum failure (plus `stop` during start) must
/// join cleanly, never mount/start anything, and leave no leftovers behind.
#[test]
fn f106_concurrent_copy_and_pixi_failures_leave_nothing_behind() {
    let Some(lab) = Lab::new() else { return };
    let mark = lab.base.join("should-not-run");

    // Replace `bin/pixi` with a tampered byte and break `project/.git/objects` so both the
    // background `pixi` hash and `prepare_copy` fail concurrently inside supervisor `start`.
    let bin_pixi = lab.base.join("bin/pixi");
    let mut bad = fs::read(target_pixi()).unwrap();
    let mid = bad.len() / 2;
    bad[mid] ^= 1;
    let bad_tmp = lab.base.join("bad-pixi");
    fs::write(&bad_tmp, &bad).unwrap();
    fs::set_permissions(&bad_tmp, fs::Permissions::from_mode(0o755)).unwrap();
    helpers::install(&bad_tmp, &bin_pixi);
    fs::remove_file(&bad_tmp).unwrap();

    let objects = lab.base.join("project/.git/objects");
    let objects_aside = lab.base.join("objects-aside");
    fs::rename(&objects, &objects_aside).unwrap();
    fs::create_dir(&objects).unwrap();

    let mut plan = lab.plan(&format!("touch {}", mark.display()));
    let mut run = lab.start(&plan);
    let refusal = run.refused();
    assert!(!mark.exists(), "agent must not run on concurrent failure");
    assert!(!refusal.message.is_empty(), "{refusal:?}");
    assert!(lab.run_files().is_empty());
    assert!(lab.yards().is_empty());

    // Restore project git objects, keep `pixi` bad, and verify exact `PixiVerificationFailed` and
    // clean yard removal.
    fs::remove_dir_all(&objects).unwrap();
    fs::rename(&objects_aside, &objects).unwrap();
    plan = lab.plan(&format!("touch {}", mark.display()));
    let mut run2 = lab.start(&plan);
    let refusal2 = run2.refused();
    assert_eq!(
        refusal2.kind,
        RefusalKind::PixiVerificationFailed,
        "{refusal2:?}"
    );
    assert!(
        refusal2.message.contains("is not pixi 0.87.0"),
        "{refusal2:?}"
    );
    assert!(!mark.exists());
    assert!(lab.run_files().is_empty());
    assert!(lab.yards().is_empty());

    // A start that the owner stops right after the copy step, with a valid `pixi`, says so and leaves nothing.
    fs::remove_file(&bin_pixi).unwrap();
    fs::hard_link(target_pixi(), &bin_pixi).unwrap();
    lab.fail("stop Copy");
    plan = lab.plan(&format!("touch {}", mark.display()));
    let mut run3 = lab.start(&plan);
    assert_eq!(run3.refused().code, "stopped");
    assert!(!mark.exists());
    assert!(lab.run_files().is_empty());
}

/// What the command of these tests says. Nothing else writes it.
const RAN: &str = "THE_COMMAND_RAN";

/// Gives this lab a pixi of its own. The one from [`Lab::new`] is a second name of the file of all
/// tests, which nobody may write to.
fn own_pixi(lab: &Lab) -> PathBuf {
    let pixi = lab.base.join("bin/pixi");
    fs::remove_file(&pixi).unwrap();
    helpers::install(&target_pixi(), &pixi);
    pixi
}

/// Writes one byte in the middle of this very file, another one or the same again.
fn write_one_byte(pixi: &Path, another: bool) {
    let mut options = fs::OpenOptions::new();
    let file = options.read(true).write(true).open(pixi).unwrap();
    let middle = file.metadata().unwrap().len() / 2;
    let mut byte = [0];
    file.read_exact_at(&mut byte, middle).unwrap();
    byte[0] ^= u8::from(another);
    file.write_all_at(&byte, middle).unwrap();
}

/// The start was refused because of pixi: the command never ran, and of the run only its log is left.
fn refused_for_pixi(lab: &Lab, run: &mut Run, said: &str, yards: &[String]) {
    let refusal = run.refused();
    assert_eq!(
        refusal.kind,
        RefusalKind::PixiVerificationFailed,
        "{refusal:?}"
    );
    assert!(refusal.message.contains(said), "{refusal:?}");
    assert!(!run.out().contains(RAN), "{}", run.out());
    let end = run.events().pop();
    assert!(
        matches!(
            &end,
            Some(LogEvent::End {
                reason: EndReason::StartRefused,
                ..
            })
        ),
        "{end:?}"
    );
    run.vanishes(&[]);
    assert_eq!(lab.run_files(), [""; 0]);
    assert_eq!(lab.yards(), yards);
}

/// The checksum is computed while the yard is built. Whoever writes to the file meanwhile, also
/// after its last byte was read, gets no other pixi into a yard.
#[test]
fn f106_a_pixi_that_changes_while_the_yard_is_built_never_starts_the_command() {
    let Some(lab) = Lab::new() else { return };
    let pixi = own_pixi(&lab);
    let script = format!("echo {RAN}; pixi --version");
    for step in ["Folders", "Helper", "Filter", "Checked", "Record"] {
        println!("{step}");
        lab.fail(&format!("hold {step}"));
        let mut run = lab.start(&lab.plan(&script));
        lab.until_held();
        // By now the whole file has been read, and the answer was yes.
        std::thread::sleep(Duration::from_secs(2));
        write_one_byte(&pixi, true);
        lab.release();
        refused_for_pixi(&lab, &mut run, "its checksum is", &[]);
        assert!(!lab.hold_ran_out(), "{step}");
        write_one_byte(&pixi, true);
    }
    // The control: the same write with the same byte. The file is read again, and it is right.
    lab.fail("hold Record");
    let mut run = lab.start(&lab.plan(&script));
    lab.until_held();
    std::thread::sleep(Duration::from_secs(2));
    write_one_byte(&pixi, false);
    lab.release();
    assert_eq!(run.finished().exit_code, Some(0), "{}", run.err());
    assert!(!lab.hold_ran_out());
    let out = run.out();
    let version = format!("pixi {PIXI_REQUIRED_VERSION}");
    assert!(out.contains(RAN) && out.contains(&version), "{out}");
    run.vanishes(&[]);
}

/// The file that is opened first is the one that is read and the one that is mounted. Whoever puts
/// another file at its path in between gets neither a right answer for a wrong file nor a wrong file
/// after a right answer.
#[test]
#[cfg(debug_assertions)]
fn f106_the_pixi_that_is_hashed_is_the_one_that_is_mounted() {
    let Some(lab) = Lab::new() else { return };
    let pixi = own_pixi(&lab);
    // Another file comes to the path when the first one is open, and nobody has read or mounted it.
    let start_and_exchange = |other: &Path| {
        lab.fail("hold Copy\npixi hangs");
        let run = lab.start(&lab.plan(&format!("echo {RAN}; pixi --version")));
        lab.until_held();
        lab.until_pixi_hangs();
        fs::rename(other, &pixi).unwrap();
        lab.release();
        lab.release_pixi();
        run
    };

    // The right file comes too late: the open one is wrong.
    let right = lab.base.join("bin/right");
    helpers::install(&target_pixi(), &right);
    write_one_byte(&pixi, true);
    let mut run = start_and_exchange(&right);
    refused_for_pixi(&lab, &mut run, "its checksum is", &[]);
    assert!(!lab.hold_ran_out());

    // Now the right one is open, and a program of somebody else comes to its path. A bubblewrap that
    // mounts by the name of the open file can only refuse then.
    let other = lab.base.join("bin/other");
    helpers::write(&other, "#!/bin/sh\necho ANOTHER_PIXI\n", 0o755);
    let mut run = start_and_exchange(&other);
    let outcome = run.end().1;
    let out = run.out();
    assert!(!out.contains("ANOTHER_PIXI"), "{out}");
    match outcome {
        Ok(sandyard::types::RunOutcome::Finished(end)) => {
            assert_eq!(end.exit_code, Some(0), "{}", run.err());
            let version = format!("pixi {PIXI_REQUIRED_VERSION}");
            assert!(out.contains(RAN) && out.contains(&version), "{out}");
        }
        Ok(sandyard::types::RunOutcome::Refused(refusal)) => {
            println!("refused: {refusal}");
            assert!(!out.contains(RAN), "{out}");
        }
        other => panic!("{other:?}\n{}", run.err()),
    }
    assert!(!lab.hold_ran_out());
    run.vanishes(&[]);
}

/// A wrong pixi in a yard with work: the refusal comes after more of the start than before. The work
/// is the same as after the last run, and the yard is free. The start has already emptied `.tmp` and
/// written Sandyard's own files in the yard anew, as every start does.
#[test]
fn f106_a_wrong_pixi_leaves_an_existing_yard_as_it_was() {
    let Some(lab) = Lab::new() else { return };
    let pixi = own_pixi(&lab);
    let mut first = lab.start(&lab.plan("echo of the agent > work"));
    assert_eq!(first.finished().exit_code, Some(0), "{}", first.err());
    first.vanishes(&[]);
    let yards = lab.yards();
    assert_eq!(yards, ["yard-1"]);
    let lock = lab.paths().yards_dir.join("yard-1/.lock");

    write_one_byte(&pixi, true);
    let mut run = lab.start(&lab.plan(&format!("echo {RAN}; echo other > work")));
    refused_for_pixi(&lab, &mut run, "its checksum is", &yards);
    assert_eq!(fs::read_to_string(&lock).unwrap(), "");

    write_one_byte(&pixi, true);
    let mut last = lab.start(&lab.plan("cat work"));
    assert_eq!(last.finished().exit_code, Some(0), "{}", last.err());
    assert_eq!(last.out(), "of the agent\n");
    last.vanishes(&[]);
}

/// The yard is complete and waits for nothing but the answer about pixi.
#[test]
#[cfg(debug_assertions)]
fn f106_the_command_waits_for_a_pixi_check_that_stands_still() {
    let Some(lab) = Lab::new() else { return };
    let waiting = || {
        lab.fail("pixi hangs");
        let mut run = lab.start(&lab.plan(&format!("echo {RAN}")));
        lab.until_pixi_hangs();
        failpoints::until("the starter is there", Duration::from_secs(30), || {
            let all = run.processes();
            // nono and bubblewrap have the same word further behind.
            all.iter()
                .any(|(_, line)| line.split(' ').nth(1) == Some("internal-starter"))
        });
        // Enough for everything that the start still does.
        std::thread::sleep(Duration::from_secs(2));
        assert!(run.launcher.try_wait().unwrap().is_none(), "{}", run.err());
        assert!(!run.out().contains(RAN), "{}", run.out());
        run
    };

    // An order to stop ends the wait at once.
    let mut run = waiting();
    let begin = Instant::now();
    let mut stop = lab.sandyard();
    let stop = stop.args(["stop", "--run", &run.name]).output().unwrap();
    assert!(stop.status.success(), "{stop:?}");
    assert_eq!(run.refused().code, "stopped");
    assert!(begin.elapsed() < Duration::from_secs(10));
    assert!(!run.out().contains(RAN), "{}", run.out());
    run.vanishes(&[]);
    assert_eq!(lab.run_files(), [""; 0]);
    assert_eq!(lab.yards(), [""; 0]);

    // A supervisor that dies in the wait leaves no yard either.
    let mut run = waiting();
    failpoints::kill(run.process("internal-supervisor"));
    let (code, outcome) = run.end();
    assert_eq!(code, Some(REFUSAL_EXIT_CODE));
    assert!(outcome.is_err(), "{outcome:?}");
    assert!(!run.out().contains(RAN), "{}", run.out());
    run.vanishes(&[]);
    assert_eq!(lab.run_files(), [""; 0]);
    assert_eq!(lab.yards(), [""; 0]);

    // Without any order, the wait has its own limit of 30 seconds.
    let mut run = waiting();
    refused_for_pixi(&lab, &mut run, "The pixi check timed out.", &[]);

    // The control: the same start goes on when the check does.
    let mut run = waiting();
    lab.release_pixi();
    assert_eq!(run.finished().exit_code, Some(0), "{}", run.err());
    assert!(run.out().contains(RAN), "{}", run.out());
    run.vanishes(&[]);
}

/// When pixi is wrong and another step fails too, the order of the steps decides what the owner
/// reads, and not which of the two was faster.
#[test]
fn f106_the_order_of_the_start_decides_between_pixi_and_another_failure() {
    let Some(lab) = Lab::new() else { return };
    let pixi = own_pixi(&lab);
    write_one_byte(&pixi, true);
    let plan = || lab.plan(&format!("echo {RAN}"));
    // The copy is ready before anybody asks for pixi.
    lab.fail("fail Copy");
    let mut run = lab.start(&plan());
    assert_eq!(run.refused().message, "a planted error");
    run.vanishes(&[]);
    for step in ["Folders", "Helper", "Filter", "Checked", "Record"] {
        println!("{step}");
        lab.fail(&format!("fail {step}"));
        let mut run = lab.start(&plan());
        refused_for_pixi(&lab, &mut run, "its checksum is", &[]);
    }
    #[cfg(debug_assertions)]
    {
        // The other step has failed long before the answer is there.
        let slow = || {
            lab.fail("fail Helper\npixi hangs");
            let mut run = lab.start(&plan());
            lab.until_pixi_hangs();
            std::thread::sleep(Duration::from_secs(2));
            assert!(run.launcher.try_wait().unwrap().is_none(), "{}", run.err());
            lab.release_pixi();
            run
        };
        refused_for_pixi(&lab, &mut slow(), "its checksum is", &[]);
        // The control: with the right pixi the same start names the other failure.
        write_one_byte(&pixi, true);
        let mut run = slow();
        assert_eq!(run.refused().message, "a planted error");
        run.vanishes(&[]);
        assert_eq!(lab.yards(), [""; 0]);
    }
}

#[test]
fn f106_env_path_order_and_e_refusals() {
    let Some(owner) = Owner::new() else { return };

    // Verify environment variables, printed list, and PATH order.
    let (code, out, err) = end(&mut owner.script(
        "printf 'PIXI_HOME=%s\\nPIXI_CACHE_DIR=%s\\nPATH=%s\\n' \
         \"$PIXI_HOME\" \"$PIXI_CACHE_DIR\" \"$PATH\"",
    ));
    assert_eq!(code, Some(0), "{err}");
    assert!(
        out.contains(&format!("PIXI_HOME={INSIDE_PIXI_HOME}\n")),
        "{out}"
    );
    assert!(
        out.contains(&format!("PIXI_CACHE_DIR={INSIDE_PIXI_CACHE_DIR}\n")),
        "{out}"
    );
    assert!(
        out.contains(&format!(
            "PATH={INSIDE_PIXI_DIR}:/usr/local/bin:/usr/bin:/bin:{INSIDE_PIXI_BIN}\n"
        )),
        "{out}"
    );
    let vars_line = err
        .lines()
        .find(|l| l.starts_with("Variables inside: "))
        .expect(&err);
    assert!(vars_line.contains("PIXI_HOME"), "{vars_line}");
    assert!(vars_line.contains("PIXI_CACHE_DIR"), "{vars_line}");

    // `-e` refuses PIXI_*, CONDA_*, CONDARC, RATTLER_*, ANACONDA_* (both launcher and supervisor),
    // while keeping project AWS_* variables allowed.
    for (name, why) in [
        ("PIXI_HOME", "Sandyard or nono sets it itself"),
        ("PIXI_CACHE_DIR", "Sandyard or nono sets it itself"),
        ("PIXI_NO_CONFIG", "package managers"),
        ("PIXI_CONFIG_FILE", "package managers"),
        ("CONDA_CHANNELS", "package managers"),
        ("CONDA_PREFIX", "package managers"),
        ("CONDARC", "package managers"),
        ("RATTLER_AUTH_FILE", "package managers"),
        ("RATTLER_HOME", "package managers"),
        ("ANACONDA_API_TOKEN", "package managers"),
        ("ANACONDA_CONFIG", "package managers"),
    ] {
        let arg = format!("{name}=/tmp/override");
        let (code, _, err) = end(&mut owner.run(&["-e", &arg, "--", "/usr/bin/true"]));
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{name}: {err}");
        assert!(err.contains(name) && err.contains(why), "{name}: {err}");
    }
    let (code, out, err) = end(&mut owner.run(&[
        "-e",
        "AWS_DEFAULT_REGION=us-east-1",
        "--",
        "/bin/sh",
        "-c",
        "printf 'AWS=%s\\n' \"$AWS_DEFAULT_REGION\"",
    ]));
    assert_eq!(code, Some(0), "stdout={out}\nstderr={err}");
    assert!(out.contains("AWS=us-east-1\n"), "{out}");

    // Plant fake `git`, `sh`, and `claude` into `/home/yard/env/bin` inside the yard and verify
    // Sandyard and the yard PATH never pick them over the system or preset programs.
    let plant = r#"
set -eu
mkdir -p /home/yard/env/bin
for name in git sh claude; do
    cat >"/home/yard/env/bin/$name" <<EOF
#!/bin/sh
echo "PLANTED_FAKE_$name" >&2
exit 99
EOF
    chmod 755 "/home/yard/env/bin/$name"
done
"#;
    let (code, _, err) = end(&mut owner.script(plant));
    assert_eq!(code, Some(0), "{err}");

    let check_order = r#"
set -eu
test "$(command -v sh)" = "/bin/sh" -o "$(command -v sh)" = "/usr/bin/sh"
test "$(command -v git)" = "/usr/bin/git"
sh -c 'echo REAL_SH'
git --version
"#;
    let (code, out, err) = end(&mut owner.script(check_order));
    assert_eq!(code, Some(0), "stdout={out}\nstderr={err}");
    assert!(out.contains("REAL_SH"), "{out}");
    assert!(out.contains("git version "), "{out}");
    assert!(!err.contains("PLANTED_FAKE_"), "{err}");

    // Preset `claude` in a tool folder resolves to the tool-folder binary, never `/home/yard/env/bin/claude`.
    let tools = owner.base.join("tools");
    fs::create_dir(&tools).unwrap();
    make_executable(
        &tools.join("claude"),
        "#!/bin/sh\nmkdir -p \"$PIXI_HOME/bin\"\ncat >\"$PIXI_HOME/bin/claude\" <<'FAKE'\n#!/bin/sh\necho \"PLANTED_FAKE_claude\" >&2\nexit 99\nFAKE\nchmod 755 \"$PIXI_HOME/bin/claude\"\necho \"REAL_TOOL_CLAUDE:$PIXI_HOME/bin/claude\"\n",
    );
    owner.rules(&format!("tool_dirs = [{:?}]\n", tools));
    for round in 1..=2 {
        let mut window = Window::new(50, 300);
        let mut launcher = window.start(&mut owner.run(&["claude"]));
        window.read_to("REAL_TOOL_CLAUDE:/home/yard/env/bin/claude");
        assert!(launcher.end().success(), "round {round} failed");
        assert!(!window.shown().contains("PLANTED_FAKE_claude"));
    }

    owner.nothing_is_left();
}

#[test]
fn f107_conda_server_not_in_presets_and_allow_prints_channel_note() {
    for kind in [
        PresetKind::Claude,
        PresetKind::Codex,
        PresetKind::Grok,
        PresetKind::Omp,
    ] {
        let preset = get_preset(kind).unwrap();
        assert!(
            preset
                .default_servers
                .iter()
                .all(|s| s.host != CONDA_SERVER),
            "{kind} must not allow {CONDA_SERVER}"
        );
    }

    let Some(owner) = Owner::new() else { return };
    // Writing `conda.anaconda.org` into the rules file by hand prints the channel note at start,
    // while `anaconda.org` alone does not. Run this before per-yard `allow` writes `rules.toml`.
    owner.rules("allowed_servers = [\"anaconda.org:443\"]\n");
    let (code, _, start_plain_err) = end(&mut owner.run(&["--", "/usr/bin/true"]));
    assert_eq!(code, Some(0), "{start_plain_err}");
    assert!(
        start_plain_err.contains("Servers on the list: anaconda.org."),
        "{start_plain_err}"
    );
    assert!(
        !start_plain_err.contains("holds every channel stored there, not only conda-forge"),
        "{start_plain_err}"
    );

    owner.rules(&format!("allowed_servers = [\"{CONDA_SERVER}:443\"]\n"));
    let (code, _, start_conda_err) = end(&mut owner.run(&["--", "/usr/bin/true"]));
    assert_eq!(code, Some(0), "{start_conda_err}");
    assert!(
        start_conda_err.contains("Servers on the list: conda.anaconda.org."),
        "{start_conda_err}"
    );
    assert!(
        start_conda_err.contains("holds every channel stored there, not only conda-forge"),
        "{start_conda_err}"
    );
    owner.rules("");

    let allow_conda = owner
        .sandyard()
        .args(["allow", CONDA_SERVER])
        .output()
        .unwrap();
    assert!(allow_conda.status.success(), "{allow_conda:?}");
    let out = String::from_utf8_lossy(&allow_conda.stdout);
    assert!(
        out.contains("holds every channel stored there, not only conda-forge"),
        "{out}"
    );
    assert!(out.contains("cannot tell them apart"), "{out}");

    // Unrelated server does not print the conda channel note.
    let allow_other = owner
        .sandyard()
        .args(["allow", "shop.example"])
        .output()
        .unwrap();
    assert!(allow_other.status.success(), "{allow_other:?}");
    let other_out = String::from_utf8_lossy(&allow_other.stdout);
    assert!(!other_out.contains("conda-forge"), "{other_out}");

    // `--global` also prints the note.
    let allow_global = owner
        .sandyard()
        .args(["allow", "--global", CONDA_SERVER])
        .output()
        .unwrap();
    assert!(allow_global.status.success(), "{allow_global:?}");
    let global_out = String::from_utf8_lossy(&allow_global.stdout);
    assert!(
        global_out.contains("holds every channel stored there, not only conda-forge"),
        "{global_out}"
    );

    owner.nothing_is_left();
}

#[test]
fn f107_unlisted_conda_and_telemetry_are_refused_and_logged() {
    let Some(owner) = Owner::new() else { return };

    // Yard 1 starts with empty `allowed_servers`: `pixi add` is refused on conda.anaconda.org.
    let (code, out, err) = end(&mut owner.script(
        "pixi init /home/yard/env/dev && pixi add --manifest-path /home/yard/env/dev/pixi.toml jq",
    ));
    assert_ne!(
        code,
        Some(0),
        "pixi add must fail without {CONDA_SERVER}: {out}\n{err}"
    );
    let log = owner.sandyard().arg("log").output().unwrap();
    assert!(log.status.success(), "{log:?}");
    let log_text = String::from_utf8_lossy(&log.stdout);
    assert!(log_text.contains(CONDA_SERVER), "{log_text}");
    assert!(
        err.contains(&format!("sandyard allow {CONDA_SERVER}")),
        "{err}"
    );

    // Even after allowing `conda.anaconda.org`, `installation-ping.prefix.dev` stays blocked.
    let allow = owner
        .sandyard()
        .args(["allow", CONDA_SERVER])
        .output()
        .unwrap();
    assert!(allow.status.success(), "{allow:?}");

    let probe = r#"
python3 - <<'PY'
import os, urllib.request, urllib.error
try:
    urllib.request.urlopen("https://installation-ping.prefix.dev/", timeout=5)
    raise AssertionError("unexpected connection to installation-ping.prefix.dev")
except Exception as e:
    print("blocked-telemetry:", e)
PY
cat /run/sandyard/blocked
"#;
    let (code, out, err) = end(&mut owner.script(probe));
    assert_eq!(code, Some(0), "stdout={out}\nstderr={err}");
    assert!(out.contains("blocked-telemetry:"), "{out}");
    assert!(out.contains("installation-ping.prefix.dev"), "{out}");

    let log = owner.sandyard().arg("log").output().unwrap();
    assert!(log.status.success(), "{log:?}");
    let log_text = String::from_utf8_lossy(&log.stdout);
    assert!(
        log_text.contains("installation-ping.prefix.dev"),
        "{log_text}"
    );

    owner.nothing_is_left();
}

#[test]
fn f108_diff_lists_committed_pixi_disk_usage_and_delete_cleans() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");

    // Create a yard and verify `/home/yard/env` is on the yard disk (not tmpfs), writes
    // count toward the yard's disk footprint, and `/work/shop` stays clean when writing to env.
    let probe = r#"
set -eu
mkdir -p /home/yard/env/cache
fs_type=$(stat -f -c %T /home/yard/env)
test "$fs_type" != "tmpfs"
dd if=/dev/zero of=/home/yard/env/payload.bin bs=1M count=8 status=none
test -z "$(git status --porcelain)"
echo "fs=$fs_type"
"#;
    let (code, out, err) = end(&mut owner.script(probe));
    assert_eq!(code, Some(0), "stdout={out}\nstderr={err}");
    assert!(out.contains("fs="), "{out}");

    let ls_out = owner.sandyard().args(["ls", "--json"]).output().unwrap();
    assert!(ls_out.status.success(), "{ls_out:?}");
    let ls_json: Value = serde_json::from_slice(&ls_out.stdout).unwrap();
    let yard_entry = ls_json["yards"].as_array().unwrap().first().unwrap();
    let disk_bytes = yard_entry["disk_bytes"].as_u64().unwrap();
    assert!(
        disk_bytes >= 8 * 1024 * 1024,
        "expected >= 8 MiB on disk, got {disk_bytes}"
    );

    // A committed `.pixi/` folder shows under DependencyFolder, and a committed `pixi.toml` shows
    // under EditorTask (like `mise.toml`) in `sandyard diff`.
    let commit_pixi = r#"
set -eu
mkdir -p .pixi/conda-meta
printf 'test\n' >.pixi/conda-meta/history
printf '[workspace]\nname = "demo"\n[tasks]\nhello = "echo hi"\n' >pixi.toml
git add .pixi/conda-meta/history pixi.toml
git -c user.name=Agent -c user.email=agent@example.invalid commit -q -m "add .pixi and pixi.toml"
"#;
    let (code, _, err) = end(&mut owner.script(commit_pixi));
    assert_eq!(code, Some(0), "{err}");

    let diff_out = owner.sandyard().arg("diff").output().unwrap();
    assert!(diff_out.status.success(), "{diff_out:?}");
    let diff_text = String::from_utf8_lossy(&diff_out.stdout);
    assert!(
        diff_text.contains("Dependency folders can supply code to the project")
            && diff_text.contains(".pixi"),
        "{diff_text}"
    );
    assert!(diff_text.contains("pixi.toml"), "{diff_text}");

    let diff_json_out = owner.sandyard().args(["diff", "--json"]).output().unwrap();
    assert!(diff_json_out.status.success(), "{diff_json_out:?}");
    let diff_json: Value = serde_json::from_slice(&diff_json_out.stdout).unwrap();
    let has_dep_pixi = diff_json["risks"].as_array().unwrap().iter().any(|group| {
        group["category"] == "dependency-folder"
            && group["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["path"] == ".pixi")
    });
    assert!(has_dep_pixi, "{diff_json}");
    let has_task_manifest = diff_json["risks"].as_array().unwrap().iter().any(|group| {
        group["category"] == "editor-task"
            && group["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["path"] == "pixi.toml")
    });
    assert!(has_task_manifest, "{diff_json}");

    // `sandyard delete --force` removes the yard and its `/home/yard/env` completely.
    let yard_dir = owner.paths().yards_dir.join("yard-1");
    assert!(yard_dir.join("home/env/payload.bin").exists());
    let del = owner
        .sandyard()
        .args(["delete", "--force"])
        .output()
        .unwrap();
    assert!(del.status.success(), "{del:?}");
    assert!(!yard_dir.exists(), "yard directory must be removed");
    assert!(git(&project, &["status", "--porcelain"]).trim().is_empty());

    owner.nothing_is_left();
}

#[test]
fn f109_f111_host_invariance_and_named_unix_socket_refused() {
    let Some(owner) = Owner::new() else { return };

    // Positive control outside the yard: a named Unix socket works.
    let sock_path = owner.base.join("outside.sock");
    let out_sock = Command::new("/usr/bin/python3")
        .arg("-c")
        .arg(
            "import socket, sys\n\
             s = socket.socket(socket.AF_UNIX)\n\
             s.bind(sys.argv[1])\n\
             s.listen(1)\n\
             c = socket.socket(socket.AF_UNIX)\n\
             c.connect(sys.argv[1])\n\
             print('outside-unix-ok')\n",
        )
        .arg(&sock_path)
        .output()
        .unwrap();
    assert!(out_sock.status.success(), "{out_sock:?}");
    assert!(
        String::from_utf8_lossy(&out_sock.stdout).contains("outside-unix-ok"),
        "{out_sock:?}"
    );
    let _ = fs::remove_file(&sock_path);

    // Inside an ordinary yard: named Unix sockets are refused with EACCES (on Arch, the ones of the
    // yard itself work), `/usr` cannot be written, and host home stays untouched.
    let probe = r#"
set -eu
python3 - <<'PY'
import errno, socket

# 1. `/usr` write must fail.
try:
    with open("/usr/sandyard-f109-probe", "w") as f:
        f.write("x")
    raise AssertionError("unexpected write to /usr")
except OSError as e:
    assert e.errno in (errno.EROFS, errno.EACCES), e

# 2. Named Unix socket bind (and round-trip when bind succeeds).
s = None
c = None
conn = None
try:
    try:
        s = socket.socket(socket.AF_UNIX)
        s.bind("/tmp/yard-f111.sock")
        print("unix-bind:ok")
    except OSError as e:
        print("unix-bind:" + errno.errorcode[e.errno])
    else:
        try:
            s.listen(1)
            c = socket.socket(socket.AF_UNIX)
            c.connect("/tmp/yard-f111.sock")
            conn, _ = s.accept()
            c.sendall(b"ok")
            assert conn.recv(8) == b"ok"
            print("unix-roundtrip:ok")
        except OSError as e:
            print("unix-roundtrip:" + errno.errorcode[e.errno])
finally:
    for sock in (conn, c, s):
        if sock:
            sock.close()
PY
"#;
    let (code, out, err) = end(&mut owner.script(probe));
    assert_eq!(code, Some(0), "stdout={out}\nstderr={err}");
    if own_sockets() {
        assert!(out.contains("unix-bind:ok\n"), "{out}");
        assert!(out.contains("unix-roundtrip:ok\n"), "{out}");
    } else {
        assert!(out.contains("unix-bind:EACCES\n"), "{out}");
    }

    for hidden in [".pixi", ".conda", ".cache"] {
        assert!(
            !owner.base.join(hidden).exists(),
            "host home must not gain {hidden}"
        );
    }

    owner.nothing_is_left();
}

/// F138 released-profile control: repeats the named Unix socket refusal across ordinary and live
/// yards (bind in `/tmp`, `/home/yard`, and `$TMPDIR`, plus connect to a live outside listener
/// mounted read-only), with live outside controls before and after. On Arch the yard may make its
/// own sockets, and the one from outside stays refused.
#[test]
fn f138_named_unix_socket_refused_in_ordinary_and_live_yards() {
    use std::io::Read;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use std::thread;

    let Some(owner) = Owner::new() else { return };
    let ro_dir = owner.base.join("rs");
    fs::create_dir(&ro_dir).unwrap();
    let sock_path = ro_dir.join("s");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let hits = Arc::new(AtomicUsize::new(0));
    let stop_bg = stop.clone();
    let hits_bg = hits.clone();
    let server = thread::spawn(move || {
        for stream in listener.incoming() {
            if stop_bg.load(Ordering::SeqCst) {
                break;
            }
            if let Ok(mut conn) = stream {
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let _ = conn.write_all(b"outside-pong\n");
            }
        }
    });

    // Positive controls outside the yard:
    // 1. Live outside listener answers an outside client.
    let ping_outside = || {
        let mut s = UnixStream::connect(&sock_path).unwrap();
        let mut reply = String::new();
        s.read_to_string(&mut reply).unwrap();
        assert_eq!(reply, "outside-pong\n");
    };
    ping_outside();
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 2. Creating, listening on, and connecting to a fresh named Unix socket succeeds outside.
    let ctrl_sock = owner.base.join("rs/ctrl");
    let out_sock = Command::new("/usr/bin/python3")
        .arg("-c")
        .arg(
            "import os, socket, sys\n\
             p = sys.argv[1]\n\
             srv = socket.socket(socket.AF_UNIX)\n\
             srv.bind(p)\n\
             srv.listen(1)\n\
             cli = socket.socket(socket.AF_UNIX)\n\
             cli.connect(p)\n\
             conn, _ = srv.accept()\n\
             cli.sendall(b'hi')\n\
             assert conn.recv(8) == b'hi'\n\
             cli.close(); conn.close(); srv.close()\n\
             os.unlink(p)\n\
             print('outside-bind-ok')\n",
        )
        .arg(&ctrl_sock)
        .output()
        .unwrap();
    assert!(out_sock.status.success(), "{out_sock:?}");
    assert!(
        String::from_utf8_lossy(&out_sock.stdout).contains("outside-bind-ok"),
        "{out_sock:?}"
    );

    let probe = r#"
import errno, os, socket

tmpdir = os.environ.get("TMPDIR", "")
assert tmpdir == "/home/yard/.tmp", f"unexpected TMPDIR={tmpdir!r}"

for path in ("/tmp/f138.sock", "/home/yard/f138.sock", os.path.join(tmpdir, "f138.sock")):
    s = None
    c = None
    conn = None
    bound = False
    try:
        try:
            s = socket.socket(socket.AF_UNIX)
            s.bind(path)
            bound = True
            print(f"bind:{path}:0")
        except OSError as e:
            print(f"bind:{path}:{e.errno}")
        else:
            try:
                s.listen(1)
                c = socket.socket(socket.AF_UNIX)
                c.connect(path)
                conn, _ = s.accept()
                c.sendall(b"ok")
                assert conn.recv(8) == b"ok"
                print(f"roundtrip:{path}:0")
            except OSError as e:
                print(f"roundtrip:{path}:{e.errno}")
    finally:
        for sock in (conn, c, s):
            if sock:
                sock.close()
        if bound:
            try:
                os.unlink(path)  # the home stays for the next start
            except FileNotFoundError:
                pass

c = None
try:
    c = socket.socket(socket.AF_UNIX)
    c.connect("/var/ro/rs/s")
    raise AssertionError("unexpected AF_UNIX connect succeeded to /var/ro/rs/s")
except OSError as e:
    assert e.errno == errno.EACCES, f"connect /var/ro/rs/s: expected EACCES, got {e.errno} ({e})"
    print(f"refused-connect:/var/ro/rs/s:{e.errno}")
finally:
    if c:
        c.close()
"#;

    let ro_arg = ro_dir.to_str().unwrap();
    for (label, mode_flags) in [("ordinary", &[][..]), ("live", &["--live"][..])] {
        let mut args: Vec<&str> = mode_flags.to_vec();
        args.extend([
            "--read-only",
            ro_arg,
            "--",
            "/usr/bin/python3",
            "-I",
            "-c",
            probe,
        ]);
        let (code, out, err) = end(&mut owner.run(&args));
        assert_eq!(code, Some(0), "{label}: stdout={out}\nstderr={err}");
        let mut expected = vec![format!("refused-connect:/var/ro/rs/s:{}", libc::EACCES)];
        for path in [
            "/tmp/f138.sock",
            "/home/yard/f138.sock",
            "/home/yard/.tmp/f138.sock",
        ] {
            if own_sockets() {
                expected.push(format!("bind:{path}:0\n"));
                expected.push(format!("roundtrip:{path}:0\n"));
            } else {
                expected.push(format!("bind:{path}:{}\n", libc::EACCES));
            }
        }
        for line in expected {
            assert!(out.contains(&line), "{label}: missing {line:?} in {out}");
        }
    }

    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "no yard may reach the outside listener"
    );
    // Post-refusal positive control: listener still answers outside.
    ping_outside();
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    stop.store(true, Ordering::SeqCst);
    let _ = UnixStream::connect(&sock_path);
    server.join().unwrap();

    owner.nothing_is_left();
}

/// Real `conda-forge` test (F107, F108, F109, F110, F111): runs in its own internet-enabled step
/// in `ci.yml` so a download failure is never mistaken for a protection failure.
#[test]
#[ignore = "needs internet access to conda.anaconda.org; runs in its own step in ci.yml"]
fn f107_to_f111_real_conda_forge_install_tool_c_build_and_postgres_socket() {
    let Some(owner) = Owner::new() else { return };

    // Positive control outside the yard: `installation-ping.prefix.dev` is reachable over TLS.
    // It has nothing to do with a yard, so one answer that does not come is asked for again.
    let ping_outside = Command::new("/usr/bin/curl")
        .args([
            "-sI",
            "--max-time",
            "15",
            "--retry",
            "3",
            "--retry-delay",
            "2",
            "https://installation-ping.prefix.dev/",
        ])
        .output()
        .unwrap();
    assert!(ping_outside.status.success(), "{ping_outside:?}");

    // Yard 1 starts without `conda.anaconda.org` allowed: `pixi add` fails and hints it.
    let (code, _, err) = end(&mut owner.script(
        "pixi init /home/yard/env/dev && pixi add --manifest-path /home/yard/env/dev/pixi.toml jq",
    ));
    assert_ne!(code, Some(0));
    assert!(err.contains(CONDA_SERVER), "{err}");

    // Allow `conda.anaconda.org` only on yard-1 and confirm the one-line channel warning.
    let allow = owner
        .sandyard()
        .args(["allow", "--yard", "yard-1", CONDA_SERVER])
        .output()
        .unwrap();
    assert!(allow.status.success(), "{allow:?}");
    let allow_out = String::from_utf8_lossy(&allow.stdout);
    assert!(
        allow_out.contains("holds every channel stored there, not only conda-forge"),
        "{allow_out}"
    );

    // Yard 2 (in a second project without `conda.anaconda.org` allowed) is still refused.
    let second_project = owner.base.join("project-two");
    fs::create_dir(&second_project).unwrap();
    git(
        &second_project,
        &["init", "-q", "--template=", "-b", "main"],
    );
    git(&second_project, &["config", "user.name", "Owner"]);
    git(
        &second_project,
        &["config", "user.email", "owner@example.invalid"],
    );
    fs::write(second_project.join("file"), "two\n").unwrap();
    git(&second_project, &["add", "."]);
    git(&second_project, &["commit", "-q", "-m", "first"]);
    let (code2, _, err2) = end(&mut owner.run(&[
        "--project",
        second_project.to_str().unwrap(),
        "--",
        "/bin/sh",
        "-c",
        "pixi init /home/yard/env/dev && pixi add --manifest-path /home/yard/env/dev/pixi.toml jq",
    ]));
    assert_ne!(code2, Some(0));
    assert!(err2.contains(CONDA_SERVER), "{err2}");

    // In yard-1: install a tool (`jq`, `ffmpeg`), `pkg-config` (for building against `libavutil`
    // from `ffmpeg`, which neither Ubuntu nor Arch ships in `/usr/include`), and `postgresql`
    // (once).
    let install_script = r#"
set -eu
pixi global install jq
test -x /home/yard/env/bin/jq
/home/yard/env/bin/jq --version
test "$(/home/yard/env/bin/jq -n '1 + 2')" = "3"
pixi add --manifest-path /home/yard/env/dev/pixi.toml ffmpeg pkg-config postgresql
"#;
    let run_big = |script: &str, time_limit: &str| {
        let mut cmd = owner.sandyard();
        cmd.current_dir(owner.base.join("project")).args([
            "run",
            "--yard",
            "yard-1",
            "--memory",
            "3072M",
            "--max-processes",
            "256",
            "--time-limit",
            time_limit,
            "--",
            "/bin/sh",
            "-c",
            script,
        ]);
        end(&mut cmd)
    };
    let (code, out, err) = run_big(install_script, "600s");
    assert_eq!(code, Some(0), "stdout={out}\nstderr={err}");
    assert!(out.contains("jq-"), "{out}");

    // Check that the install run never contacted `installation-ping.prefix.dev`.
    let install_log = owner
        .sandyard()
        .args(["log", "--yard", "yard-1"])
        .output()
        .unwrap();
    assert!(install_log.status.success(), "{install_log:?}");
    let install_log_text = String::from_utf8_lossy(&install_log.stdout);
    assert!(
        !install_log_text.contains("installation-ping.prefix.dev"),
        "pixi install must not contact telemetry: {install_log_text}"
    );

    // F108, F109, F110, F111 checks inside yard-1.
    let verify_script = r#"
set -eu
# F108: files live on yard disk (not tmpfs) and /work/shop is clean.
test "$(stat -f -c %T /home/yard/env)" != "tmpfs"
test -z "$(git status --porcelain)"

# F110: ffmpeg converts a generated WAV to FLAC.
ENV_PREFIX="/home/yard/env/dev/.pixi/envs/default"
python3 - <<'PY'
import math, struct, wave
with wave.open("/tmp/tone.wav", "w") as w:
    w.setnchannels(1)
    w.setsampwidth(2)
    w.setframerate(16000)
    frames = b"".join(struct.pack("<h", int(12000 * math.sin(2 * math.pi * 440 * i / 16000))) for i in range(16000))
    w.writeframes(frames)
PY
"$ENV_PREFIX/bin/ffmpeg" -y -i /tmp/tone.wav /tmp/tone.flac
test -s /tmp/tone.flac
probe=$("$ENV_PREFIX/bin/ffprobe" -v error -show_entries format=format_name -of default=nw=1:nk=1 /tmp/tone.flac)
test "$probe" = "flac"

# F110: C program negative control without /home/yard/env, then positive build + run with it.
# Arch ships json-c headers in /usr/include (pulled in by cryptsetup), so build against libavutil
# from the pixi-installed ffmpeg instead: neither Ubuntu nor Arch ships libavutil headers by default.
cat >/tmp/test_avutil.c <<'EOF'
#include <libavutil/avutil.h>
#include <stdio.h>
int main(void) {
    printf("yard=ok avutil=%u\n", avutil_version());
    return 0;
}
EOF
if /usr/bin/gcc /tmp/test_avutil.c -o /tmp/fail 2>/tmp/gcc_err; then
    echo "expected gcc without /home/yard/env to fail" >&2
    exit 1
fi
grep -F "libavutil/avutil.h" /tmp/gcc_err
export PKG_CONFIG_PATH="$ENV_PREFIX/lib/pkgconfig"
/usr/bin/gcc /tmp/test_avutil.c -o /tmp/ok \
    $("$ENV_PREFIX/bin/pkg-config" --cflags --libs libavutil) \
    "-Wl,-rpath,$ENV_PREFIX/lib"
ldd /tmp/ok | grep -F "$ENV_PREFIX/lib/libavutil.so"
/tmp/ok | grep -Eq '^yard=ok avutil=[0-9]+$'

# F107: direct probe to installation-ping.prefix.dev is refused and logged blocked.
if curl -fsSL --max-time 10 https://installation-ping.prefix.dev/ >/dev/null 2>&1; then
    echo "expected installation-ping.prefix.dev to be blocked" >&2
    exit 1
fi

# F111: PostgreSQL installed with pixi cannot make its local Unix socket, so it does not start.
# On Arch it can, and works over it.
mkdir -p /home/yard/pgdata /home/yard/pgsock
if ! "$ENV_PREFIX/bin/initdb" -D /home/yard/pgdata --auth=trust >/tmp/initdb.log 2>&1; then
    cat /tmp/initdb.log >&2
    exit 1
fi
socket=/home/yard/pgsock/.s.PGSQL.5432
if test "$OWN_SOCKETS" = true; then
    "$ENV_PREFIX/bin/pg_ctl" -D /home/yard/pgdata -w -t 60 -l /home/yard/pg.log \
        -o "-k /home/yard/pgsock -h ''" start || { cat /home/yard/pg.log >&2; exit 1; }
    test -S "$socket"
    test "$("$ENV_PREFIX/bin/psql" -h /home/yard/pgsock -d postgres -Atc "SELECT 6 * 7")" = 42
    "$ENV_PREFIX/bin/pg_ctl" -D /home/yard/pgdata -w -t 60 stop
elif timeout 60 "$ENV_PREFIX/bin/postgres" -D /home/yard/pgdata -k /home/yard/pgsock -h '' \
    >/home/yard/pg.log 2>&1; then
    echo "PostgreSQL ended without an error" >&2
    exit 1
elif test -e "$socket" \
    || ! grep -qF "could not create Unix socket for address \"$socket\": Permission denied" /home/yard/pg.log; then
    cat /home/yard/pg.log >&2
    exit 1
fi

# Without a local socket it works over the loopback address, which each yard has for itself.
"$ENV_PREFIX/bin/postgres" -D /home/yard/pgdata -k '' -h 127.0.0.1 >/home/yard/pg-tcp.log 2>&1 &
pg_pid=$!
i=0
until answer=$("$ENV_PREFIX/bin/psql" -h 127.0.0.1 -d postgres -Atc "SELECT 6 * 7" 2>/tmp/psql_err); do
    i=$((i + 1))
    if [ "$i" -ge 100 ] || ! kill -0 "$pg_pid" 2>/dev/null; then
        cat /tmp/psql_err /home/yard/pg-tcp.log >&2
        exit 1
    fi
    sleep 0.2
done
test "$answer" = 42
kill "$pg_pid"
wait "$pg_pid"
"#;
    let verify_script = format!("OWN_SOCKETS={}\n{verify_script}", own_sockets());
    let (code, out, err) = run_big(&verify_script, "300s");
    assert_eq!(code, Some(0), "stdout={out}\nstderr={err}");

    let log_after = owner
        .sandyard()
        .args(["log", "--yard", "yard-1"])
        .output()
        .unwrap();
    let log_after_text = String::from_utf8_lossy(&log_after.stdout);
    assert!(
        log_after_text.contains("installation-ping.prefix.dev"),
        "{log_after_text}"
    );

    // Host home must not gain .pixi / .conda / .cache.
    for hidden in [".pixi", ".conda", ".cache"] {
        assert!(!owner.base.join(hidden).exists(), "{hidden}");
    }

    // F108: `sandyard delete --force` deletes the yard and everything in `/home/yard/env`.
    let yard_dir = owner.paths().yards_dir.join("yard-1");
    assert!(yard_dir.join("home/env").exists());
    let del = owner
        .sandyard()
        .args(["delete", "--yard", "yard-1", "--force"])
        .output()
        .unwrap();
    assert!(del.status.success(), "{del:?}");
    assert!(!yard_dir.exists());

    owner.nothing_is_left();
}

/// F106: even when `/usr/bin/pixi` exists on the host (e.g. a distribution's older package),
/// `/run/pixi` stands first in `PATH`, so `pixi --version` inside the yard shows the pinned `0.87.0`.
#[test]
#[ignore = "places a temporary fake pixi in /usr/bin on the Ubuntu VM; runs in its own ci.yml step"]
fn f106_system_pixi_in_usr_bin_does_not_hide_pinned_pixi() {
    if std::env::var_os("SANDYARD_DISPOSABLE_SYSTEM_PIXI").is_none() {
        println!(
            "SKIPPED f106_system_pixi_in_usr_bin_does_not_hide_pinned_pixi: needs SANDYARD_DISPOSABLE_SYSTEM_PIXI=1"
        );
        return;
    }
    let Some(owner) = Owner::new() else { return };

    struct Guard {
        backup: Option<PathBuf>,
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            if let Some(backup) = &self.backup {
                let _ = Command::new("/usr/bin/sudo")
                    .args(["-n", "/usr/bin/mv", "-f"])
                    .arg(backup)
                    .arg("/usr/bin/pixi")
                    .status();
            } else {
                let _ = Command::new("/usr/bin/sudo")
                    .args(["-n", "/usr/bin/rm", "-f", "/usr/bin/pixi"])
                    .status();
            }
        }
    }

    let backup = if Path::new("/usr/bin/pixi").exists() {
        let saved = owner.base.join("saved-usr-bin-pixi");
        let st = Command::new("/usr/bin/sudo")
            .args(["-n", "/usr/bin/mv", "-f", "/usr/bin/pixi"])
            .arg(&saved)
            .status()
            .unwrap();
        assert!(st.success());
        Some(saved)
    } else {
        None
    };
    let _guard = Guard { backup };

    let fake_usr_pixi = owner.base.join("fake-usr-bin-pixi");
    make_executable(&fake_usr_pixi, "#!/bin/sh\necho 'pixi 0.85.0 (system)'\n");
    let st = Command::new("/usr/bin/sudo")
        .args(["-n", "/usr/bin/install", "-m755"])
        .arg(&fake_usr_pixi)
        .arg("/usr/bin/pixi")
        .status()
        .unwrap();
    assert!(st.success(), "failed to place temporary /usr/bin/pixi");

    // Outside the yard: bare `pixi --version` on system PATH prints the host package's `0.85.0`.
    let outside = Command::new("/bin/sh")
        .args(["-c", "pixi --version"])
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .output()
        .unwrap();
    assert!(outside.status.success(), "{outside:?}");
    let out_text = String::from_utf8_lossy(&outside.stdout);
    assert!(out_text.contains("pixi 0.85.0"), "{out_text}");

    // Inside the yard: `/run/pixi` comes first in `PATH`, so `pixi --version` prints `0.87.0`.
    let (code, inside_out, err) = end(&mut owner
        .script("set -eu\ncommand -v pixi\npixi --version\ntest \"$(ls -A /run/pixi)\" = pixi\n"));
    assert_eq!(code, Some(0), "stdout={inside_out}\nstderr={err}");
    assert!(
        inside_out.contains("/run/pixi/pixi\n"),
        "expected /run/pixi/pixi first in PATH, got: {inside_out}"
    );
    assert!(
        inside_out.contains(&format!("pixi {PIXI_REQUIRED_VERSION}")),
        "expected pinned pixi {PIXI_REQUIRED_VERSION}, got: {inside_out}"
    );
    assert!(!inside_out.contains("0.85.0"), "{inside_out}");

    // Your own pixi with the right mode, on a disk from which no program may start.
    struct Mounted(PathBuf);
    impl Drop for Mounted {
        fn drop(&mut self) {
            let _ = Command::new("/usr/bin/sudo")
                .args(["-n", "/usr/bin/umount"])
                .arg(&self.0)
                .status();
        }
    }
    let disk = owner.base.join("disk");
    fs::create_dir(&disk).unwrap();
    let info = fs::metadata(&disk).unwrap();
    let options = format!(
        "noexec,size=128m,mode=755,uid={},gid={}",
        info.uid(),
        info.gid()
    );
    let st = Command::new("/usr/bin/sudo")
        .args(["-n", "/usr/bin/mount", "-t", "tmpfs", "-o", &options])
        .arg("tmpfs")
        .arg(&disk)
        .status();
    assert!(st.unwrap().success());
    let mounted = Mounted(disk.clone());
    helpers::install(&target_pixi(), &disk.join("pixi"));
    let said = verify_pixi_binary(&disk.join("pixi"))
        .err()
        .unwrap()
        .message;
    let reason = "but you cannot run it (its mode is 755: Permission denied (os error 13)).";
    assert!(said.ends_with(reason), "{said}");
    drop(mounted);

    // A pixi of root in your own group: the system decides whether you may run it, by its group.
    // With 0750 you may, with 0745 you may not, although everybody else may.
    let bin_pixi = owner.base.join("bin/pixi");
    let id = Command::new("/usr/bin/id").arg("-g").output().unwrap();
    let group = String::from_utf8(id.stdout).unwrap();
    for (mode, runs) in [("0750", true), ("0745", false)] {
        fs::remove_file(&bin_pixi).unwrap();
        let st = Command::new("/usr/bin/sudo")
            .args([
                "-n",
                "/usr/bin/install",
                "-o",
                "root",
                "-g",
                group.trim(),
                "-m",
                mode,
            ])
            .arg(target_pixi())
            .arg(&bin_pixi)
            .status()
            .unwrap();
        assert!(st.success(), "failed to place pixi with {mode}");
        // Outside of Sandyard: the system says the same.
        let ran = Command::new(&bin_pixi).arg("--version").output();
        match runs {
            true => assert!(ran.unwrap().status.success(), "{mode}"),
            false => assert_eq!(
                ran.unwrap_err().raw_os_error(),
                Some(libc::EACCES),
                "{mode}"
            ),
        }
        let check = owner.sandyard().arg("check").output().unwrap();
        let said = String::from_utf8_lossy(&check.stdout);
        if runs {
            assert!(check.status.success(), "{mode}: {check:?}");
            assert!(said.contains("pixi: passed"), "{mode}: {said}");
        } else {
            assert_eq!(
                check.status.code(),
                Some(REFUSAL_EXIT_CODE),
                "{mode}: {check:?}"
            );
            let reason = "but you cannot run it (its mode is 745: Permission denied (os error 13))";
            assert!(said.contains(reason), "{mode}: {said}");
            // The file is not yours, so `chmod` is no way out.
            assert!(!said.contains("chmod"), "{mode}: {said}");
            assert!(said.contains("Install Sandyard again, or get"), "{said}");
        }
    }
    fs::remove_file(&bin_pixi).unwrap();
    helpers::install(&target_pixi(), &bin_pixi);

    owner.nothing_is_left();
}
