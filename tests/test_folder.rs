//! The folder of a test in real yards: whoever dies, the next start leaves nothing of it, and nobody takes
//! it for a yard. The test program plays the launcher, see `helpers/test_run.rs`. How a cleanup that is
//! killed goes on is in the unit tests of `src/yards.rs` and `src/service.rs`.

mod helpers;

use helpers::{
    clean_copy::{agent, places as yard_places, state},
    failpoints::{self, Run, git, kill, names, property, until},
    owner::{Owner, end, pause},
    test_run::{self, die_at, has_ended, place, places, start},
};
use sandyard::types::*;
use std::{
    fs::{self, Permissions},
    os::unix::{fs::PermissionsExt, process::ExitStatusExt},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        test_run::roles();
    }
    role
};

/// An owner with a file and a folder outside, and an agent whose package folder leads there and lets
/// nobody write into it.
fn owner() -> Option<(Owner, PathBuf)> {
    let owner = Owner::with_patience(120)?;
    let outside = owner.base.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("marker"), "the owner's").unwrap();
    let to = outside.display();
    let script = format!(
        "mkdir -p ~/go/pkg/mod/one ~/.cargo/registry; echo a > ~/.cargo/registry/a
        ln -s '{to}' ~/go/pkg/mod/one/folder; ln -s '{to}/marker' ~/go/pkg/mod/one/link
        echo d > ~/go/pkg/mod/one/file; chmod 555 ~/go/pkg/mod/one ~/go/pkg/mod
        echo two > file; git commit -qam two"
    );
    agent(&owner, "work", &script);
    Some((owner, outside))
}

/// So that the folder of this test can go.
fn writable(owner: &Owner) {
    for name in ["go/pkg/mod", "go/pkg/mod/one"] {
        let folder = yard_places(owner, "work").1.join(name);
        fs::set_permissions(folder, Permissions::from_mode(0o755)).unwrap();
    }
}

/// An ordinary start in another yard. The one of the agent can be taken.
#[track_caller]
fn next_start(owner: &Owner) -> String {
    let (code, out, err) = end(&mut owner.run(&["--yard", "other", "--", "/bin/true"]));
    assert_eq!(code, Some(0), "{out}{err}");
    err
}

#[track_caller]
fn is_whole(outside: &Path) {
    assert_eq!(names(outside), ["marker"]);
    assert_eq!(fs::read(outside.join("marker")).unwrap(), b"the owner's");
}

#[track_caller]
fn was_killed(run: &mut Run) {
    until("the launcher ends", Duration::from_secs(90), || {
        run.launcher.try_wait().unwrap().is_some()
    });
    let status = run.launcher.wait().unwrap();
    assert_eq!(status.signal(), Some(libc::SIGKILL), "{}", run.err());
}

/// The job that makes the duplicate, as long as its launcher asks for it.
fn job(run: &Run) -> String {
    format!("sandyard-offline-{}.service", run.launcher.id())
}

fn kill_service(unit: &str) {
    let mut kill = Command::new("/usr/bin/systemctl");
    kill.args(["--user", "kill", "--signal=KILL", unit]);
    assert!(kill.status().unwrap().success(), "{unit}");
    until("the service is gone", failpoints::GONE, || {
        failpoints::processes(unit).is_empty()
    });
}

#[test]
fn after_a_killed_launcher_the_next_start_leaves_nothing() {
    let Some((owner, outside)) = owner() else {
        return;
    };
    let before = state(&owner, "work");
    for step in test_run::STEPS {
        println!("{step}");
        die_at(&owner, step);
        let mut run = start(&owner, "work", "sleep 600");
        was_killed(&mut run);
        let folder = place(&owner, &run);
        if ["Made", "Copied", "Written"].contains(&step) {
            // Nobody else is there yet.
            let there = names(&folder);
            let whole = there.contains(&"copy".into()) && there.contains(&"home".into());
            assert!(there.contains(&".lock".into()), "{step}: {}", run.err());
            assert_eq!(whole, step != "Made", "{step}: {there:?}");
        } else if step == "Started" {
            // Nobody gives the lock to the supervisor any more, so it ends by itself.
            has_ended(&run);
        } else {
            // A test ends with its caller, and takes its folder along.
            has_ended(&run);
            assert_eq!(places(&owner), [""; 0], "{step}");
        }
        next_start(&owner);
        is_whole(&outside);
        assert_eq!(places(&owner), [""; 0], "{step}");
        assert_eq!(state(&owner, "work"), before, "{step}");
        owner.nothing_is_left();
    }
    writable(&owner);
}

/// With the control: as long as somebody holds the folder, no start touches it.
#[cfg(debug_assertions)]
#[test]
fn after_a_killed_job_the_next_start_leaves_nothing() {
    use helpers::clean_copy::hold_at;
    let Some((owner, outside)) = owner() else {
        return;
    };
    let before = state(&owner, "work");
    // In the middle of the duplicate, of the package folders, and at the end.
    for step in ["Duplicated", "Swept", "Package", "Done"] {
        for launcher_too in [false, true] {
            println!("{step} {launcher_too}");
            hold_at(&owner, step);
            let mut run = start(&owner, "work", "true");
            until("the job is held", Duration::from_secs(90), || {
                assert!(run.launcher.try_wait().unwrap().is_none(), "{}", run.err());
                owner.base.join("held").exists()
            });
            let (unit, folder) = (job(&run), place(&owner, &run));
            let there = names(&folder);
            assert!(there.contains(&"copy".to_owned()), "{there:?}");
            let said = next_start(&owner);
            assert!(!said.contains("test"), "{said}");
            assert_eq!(names(&folder), there, "{step}: it is held");
            assert!(folder.join("copy/file").exists());

            if launcher_too {
                // The job hears that nobody waits for it any more, and ends in the middle.
                kill(run.launcher.id().cast_signed());
                was_killed(&mut run);
                until("the job is gone", failpoints::GONE, || {
                    failpoints::processes(&unit).is_empty()
                });
                assert_eq!(names(&folder), there, "{step}: nobody has cleaned up yet");
            } else {
                kill_service(&unit);
                let status = run.launcher.wait().unwrap();
                assert_eq!(status.code(), Some(REFUSAL_EXIT_CODE), "{}", run.err());
                assert_eq!(names(&folder), [".lock"], "{step}: the launcher has");
            }
            next_start(&owner);
            is_whole(&outside);
            assert_eq!(places(&owner), [""; 0], "{step}");
            assert_eq!(state(&owner, "work"), before, "{step}");
            until("the service is forgotten", failpoints::GONE, || {
                property(&unit, "LoadState") == "not-found"
            });
        }
    }
    owner.nothing_is_left();
    writable(&owner);
}

/// The first steps of a supervisor are the same for a yard and for the folder of a test.
#[test]
fn after_a_killed_supervisor_or_cleanup_nothing_is_left() {
    let Some((owner, outside)) = owner() else {
        return;
    };
    agent(&owner, "other", "echo three > file; git commit -qam three");
    let others = result(&owner, "other");
    let known: serde_json::Value = serde_json::from_str(&others).unwrap();
    let known = &known["data"]["other_yards"];
    assert_eq!(
        (&known["yards"], &known["not_known"]),
        (&1.into(), &0.into())
    );
    let before = state(&owner, "work");
    for step in ["Lock", "Copy", "Folders", "Checked", "Started"] {
        println!("{step}");
        owner.fail(&format!("kill {step}"));
        let mut run = start(&owner, "work", "echo ran; sleep 600");
        let (_, outcome) = run.end();
        println!("{outcome:?}");
        assert!(outcome.is_err(), "{step}: {outcome:?}");
        run.vanishes(&[]);
        is_whole(&outside);
        // Another yard still knows what the agent has changed, so `work` has no run without an end.
        assert_eq!(result(&owner, "other"), others, "{step}");
        assert_eq!(state(&owner, "work"), before, "{step}");
        assert_eq!(places(&owner), [""; 0], "{step}");
    }
    owner.fail("");
    // The control: the same run comes to its end when nobody is killed, and takes its folder along.
    let mut run = start(&owner, "work", "cat file");
    let (code, outcome) = run.end();
    assert_eq!(code, Some(0), "{outcome:?}: {}", run.err());
    assert_eq!(run.out(), "two\n");
    assert_eq!(places(&owner), [""; 0]);
    assert_eq!(state(&owner, "work"), before);

    // The cleanup of systemd dies before it has done anything, and the launcher too.
    #[cfg(debug_assertions)]
    {
        let settings = owner.paths().config_file;
        fs::create_dir_all(settings.parent().unwrap()).unwrap();
        fs::write(settings.with_file_name("test-hold-cleanup"), "").unwrap();
        let mut run = start(&owner, "work", "true");
        until("the cleanup is held", Duration::from_secs(90), || {
            settings.with_file_name("test-cleanup-held").exists()
        });
        kill(run.launcher.id().cast_signed());
        was_killed(&mut run);
        assert!(place(&owner, &run).join("copy/file").exists());
        // Its own program is still in the service, so the folder is not free.
        next_start(&owner);
        assert!(place(&owner, &run).join("copy/file").exists());
        kill_service(&run.unit);
        has_ended(&run);
        fs::remove_file(settings.with_file_name("test-hold-cleanup")).unwrap();
        next_start(&owner);
        assert_eq!(places(&owner), [""; 0]);
        is_whole(&outside);
    }
    owner.nothing_is_left();
    writable(&owner);
}

/// Everything that lists yards, and the logs of this one.
fn seen(owner: &Owner) -> Vec<String> {
    let all: [&[&str]; 6] = [
        &["log", "--yard", "work"],
        &["log", "--yard", "work", "--follow", "--json"],
        &["ls", "--json"],
        &["ls", "--waiting", "--json"],
        &["prune", "--dry-run", "--json"],
        &["result", "--yard", "other", "--json"],
    ];
    all.map(|words| {
        let (code, out, err) = end(owner.sandyard().args(words));
        assert_eq!(code, Some(0), "{words:?}: {out}{err}");
        // How long a yard has been stopped, and how many more the computer has memory for: both change
        // all the time.
        let changing = ["\"stopped_for_seconds\":", "\"more_yards_fit\":"];
        changing.iter().fold(out, |out, name| {
            let mut parts = out.split(name);
            let first = parts.next().unwrap_or_default().to_owned();
            parts.fold(first, |text, part| {
                text + part.trim_start_matches(|c: char| c.is_ascii_digit())
            })
        })
    })
    .into()
}

/// What `result` says of a yard, with the comparison with the others.
#[track_caller]
fn result(owner: &Owner, yard: &str) -> String {
    let (code, out, err) = end(owner.sandyard().args(["result", "--yard", yard, "--json"]));
    assert_eq!(code, Some(0), "{out}{err}");
    out
}

#[test]
fn nobody_takes_the_folder_or_the_log_of_a_test_for_a_yard() {
    let Some((owner, outside)) = owner() else {
        return;
    };
    // The same file as in `work`, so the comparison has something to say.
    agent(&owner, "other", "echo three > file; git commit -qam three");
    let before = (seen(&owner), state(&owner, "work"));
    let of_work = result(&owner, "work");
    let agents = owner.runs().first().unwrap().clone();

    let mut run = start(&owner, "work", "echo ready; sleep 600");
    run.says("ready");
    // It has a log that says what it is, and `log` shows it only to whoever asks for it.
    let log = owner.paths().logs_dir.join(format!("{}.jsonl", run.name));
    let first = fs::read_to_string(&log).unwrap();
    let first = first.lines().next().unwrap();
    assert!(first.contains(r#""yard":"work""#), "{first}");
    assert!(first.ends_with(r#","test":true}"#), "{first}");
    // While the test runs, the yard is in use. Nothing else about it is different.
    let now = seen(&owner);
    assert_eq!(now[..2], before.0[..2]);
    for text in &now {
        assert!(
            !text.contains(&run.name) && !text.contains("/tests/"),
            "{text}"
        );
    }
    let (code, out, _) = end(owner.sandyard().args(["log", "--run", &run.name]));
    assert_eq!(code, Some(0));
    assert!(out.contains(&run.name) && !before.0[0].contains(&run.name));
    assert!(before.0[0].contains(&agents), "{}", before.0[0]);

    // One that was killed in the middle has left its log. Another one leaves only its folder.
    kill(run.process("internal-supervisor"));
    run.vanishes(&[]);
    assert_eq!(places(&owner), [""; 0]);
    die_at(&owner, "Copied");
    let mut left = start(&owner, "work", "true");
    was_killed(&mut left);
    let folder = place(&owner, &left);
    assert!(folder.join("copy/file").exists());
    assert_eq!(state(&owner, "work"), before.1);
    for (now, before) in seen(&owner).iter().zip(&before.0) {
        assert_eq!(now, before);
    }
    assert_eq!(result(&owner, "work"), of_work);
    is_whole(&outside);

    // The agent's yard goes as ever, and the folder of its test with it.
    writable(&owner);
    let (code, out, err) = end(owner
        .sandyard()
        .args(["delete", "--yard", "work", "--force"]));
    assert_eq!(code, Some(0), "{out}{err}");
    assert_eq!(owner.yards(), ["other"]);
    assert_eq!(places(&owner), [""; 0]);
    owner.nothing_is_left();
}

/// `SANDYARD_OLDER` names folders with the program of an older version, with `:` between them.
#[test]
#[ignore = "not in ci.yml: only by hand, needs older versions of Sandyard, see SANDYARD_OLDER"]
fn an_older_sandyard_works_beside_the_folder_and_the_log_of_a_test() {
    let older = std::env::var("SANDYARD_OLDER").unwrap();
    for program in older.split(':') {
        println!("{program}");
        let Some((owner, outside)) = owner() else {
            return;
        };
        let older = owner.base.join("bin/older");
        fs::hard_link(Path::new(program).join("sandyard"), &older).unwrap();
        let old = |words: &[&str]| {
            let ours = owner.sandyard();
            let mut command = Command::new(&older);
            command.env_clear().current_dir(owner.base.join("project"));
            command.envs(ours.get_envs().filter_map(|(k, v)| Some((k, v?))));
            let (code, out, err) = end(command.args(words));
            assert_eq!(code, Some(0), "{program} {words:?}: {out}{err}");
            println!("{words:?}: {err}");
            out
        };
        let (listed, shown) = (old(&["ls"]), old(&["log", "--yard", "work"]));
        let agents = owner.runs().first().unwrap().clone();
        assert!(shown.contains(&agents), "{shown}");

        // A test that runs, with a marked log. One that was killed with its record, and only a folder.
        let mut run = start(&owner, "work", "echo ready; sleep 600; echo end");
        run.says("ready");
        let mut left = Vec::new();
        agent(
            &owner,
            "second",
            "echo two > second; git add .; git commit -qm s",
        );
        for step in ["Copied", "Written"] {
            die_at(&owner, step);
            let mut dead = start(&owner, "second", "true");
            was_killed(&mut dead);
            left.push(dead);
        }
        let held = place(&owner, &run);
        let there = |folder: &Path| folder.join("copy/file").exists();

        assert_eq!(old(&["log", "--yard", "work"]), shown);
        assert_eq!(old(&["ls"]).lines().count(), listed.lines().count() + 1);
        let start = ["run", "--memory", "512M", "--yard", "third", "--"];
        old(&[&start[..], &["/bin/sh", "-c", "echo 3 > third"]].concat());
        assert!(old(&["result", "--yard", "third"]).contains("third"));
        // It knows neither folder, and the test goes on.
        assert!(there(&held) && left.iter().all(|run| there(&place(&owner, run))));
        assert!(run.launcher.try_wait().unwrap().is_none());
        assert!(!run.processes().is_empty());
        old(&["delete", "--yard", "third", "--force"]);
        old(&["log", "--run", &run.name]);

        // The next newer start takes the rest away, and still not what is held.
        next_start(&owner);
        assert_eq!(places(&owner), [run.name.as_str()]);
        // It was the older one that met the dead run. Its launcher has no time to clean up.
        pause(run.launcher.id().cast_signed());
        kill(run.process("internal-supervisor"));
        kill(run.launcher.id().cast_signed());
        was_killed(&mut run);
        has_ended(&run);
        old(&[&start[..], &["/bin/true"]].concat());
        next_start(&owner);
        assert_eq!(places(&owner), [""; 0]);
        is_whole(&outside);
        writable(&owner);
    }
}

/// Before and after a restart of the computer, with `SANDYARD_RESTART` as the folder that outlives it.
#[test]
#[ignore = "not in ci.yml: only by hand, restarts the computer in between, see SANDYARD_RESTART"]
fn after_a_restart_the_next_command_takes_the_folder() {
    let keep = PathBuf::from(std::env::var_os("SANDYARD_RESTART").unwrap());
    let result = |base: &Path| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_sandyard"));
        command.env_clear().env("HOME", base);
        command.env("PATH", "/usr/bin:/bin");
        command.env("XDG_DATA_HOME", base.join("share"));
        command.env("XDG_STATE_HOME", base.join("state"));
        command.env(
            "XDG_RUNTIME_DIR",
            std::env::var_os("XDG_RUNTIME_DIR").unwrap(),
        );
        let command = command.current_dir(base.join("project"));
        end(command.args(["result", "--yard", "work"]))
    };
    let paths = SandyardPaths::with_base(&keep);
    let before = keep.join("folders");
    if before.exists() {
        let folders = fs::read_to_string(&before).unwrap();
        println!("{folders}");
        assert_eq!(
            names(&paths.tests_dir()),
            folders.lines().collect::<Vec<_>>()
        );
        println!("{:?}", result(&keep));
        assert_eq!(names(&paths.tests_dir()), [""; 0]);
        is_whole(&keep.join("outside"));
        return;
    }
    let project = keep.join("project");
    fs::create_dir_all(&project).unwrap();
    git(&project, &["init", "-q", "--template=", "-b", "main"]);
    let outside = keep.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("marker"), "the owner's").unwrap();
    // Held until the computer goes down: this process never gives them back.
    for name in ["one", "two"] {
        let run = RunId::new(name).unwrap();
        let (folder, lock) = sandyard::yards::make_test_folder(&paths, &run).unwrap();
        std::mem::forget(lock);
        let package = folder.join("home/go/pkg/mod");
        fs::create_dir_all(&package).unwrap();
        fs::write(package.join("file"), "package").unwrap();
        std::os::unix::fs::symlink(&outside, package.join("link")).unwrap();
        fs::set_permissions(&package, Permissions::from_mode(0o555)).unwrap();
    }
    println!("{:?}", result(&keep));
    fs::write(&before, names(&paths.tests_dir()).join("\n")).unwrap();
    // SAFETY: takes no arguments.
    unsafe { libc::sync() };
    assert_eq!(names(&paths.tests_dir()), ["one", "two"], "the control");
}
