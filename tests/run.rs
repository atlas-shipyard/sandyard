//! `sandyard run` as the owner types it: the real program, the real service and whole yards, with
//! a script in the place of an agent.

mod helpers;

use helpers::{
    failpoints::{self, git, names, skipped, until},
    owner::{
        INPUT_RESET, Owner, branch, connected_input, end, go_on, pause, property, reset,
        service_has_ended, unit, wait, words,
    },
    queue::without_wait,
    terminal::{Guard, Window},
};
use sandyard::{log::read_run_log, types::*};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    ffi::CString,
    fs::{self, File},
    net::{TcpListener, TcpStream, ToSocketAddrs},
    os::unix::{
        fs::{MetadataExt, symlink},
        process::{CommandExt, ExitStatusExt},
    },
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

const PATIENCE: Duration = Duration::from_secs(60);
const REFUSED: &str = "sandyard: refused: ";
const MISSING: &str = "missing-protection\nThese checks of this computer failed: ";
const OTHER_PROGRAMS: &str = "Other programs that you run can reach into this yard.";
/// Where the command leaves its mark, seen from the yard and from outside.
const MARK: &str = "touch ~/ran";

#[test]
fn without_a_terminal_the_code_of_the_command_comes_back_and_nothing_waits() {
    let Some(owner) = Owner::new() else { return };
    for (number, code) in [0, 1, 42, 125].into_iter().enumerate() {
        let mut command = owner.script(&format!("echo out; echo problem >&2; exit {code}"));
        // Nobody answers, and nobody closes the input either.
        let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped());
        child = child.stderr(Stdio::piped());
        let mut child = child.spawn().unwrap();
        let _input = child.stdin.take().unwrap();
        let (found, out, err) = words(wait(child));
        assert_eq!(found, Some(code), "{err}");
        assert_eq!(out, "out\n");
        assert!(!err.contains(REFUSED), "{err}");

        // The message comes before everything of the command.
        let (message, after) = err.split_once("problem\n").unwrap();
        println!("{err}");
        let (before, message) = message.split_at(message.find("Yard ready: ").unwrap());
        // Where a logout ends the run, this warning comes first. See tests/unattended.rs.
        assert!(
            before.lines().all(|l| l.contains("enable-linger")),
            "{before}"
        );
        assert!(message.starts_with("Yard ready: project \"project\", no preset, yard yard-1"));
        assert!(message.contains("No server is on the list, so the yard reaches none."));
        assert!(message.contains("512 MiB of memory, 128 processes, 150% of a processor, 2 min."));
        assert_eq!(message.matches(OTHER_PROGRAMS).count(), 1);
        for other in ["Shared servers.", "Harmful use of", "Flaws in Linux."] {
            assert_eq!(message.contains(other), number == 0, "{other}: {message}");
        }
        assert!(after.contains("The command has ended"), "{after}");
        assert_eq!(after.contains(&format!("exit code {code}.")), code != 0);

        let runs = owner.runs();
        assert_eq!(runs.len(), number + 1);
        let last = owner.end_in_log(runs.last().unwrap());
        assert_eq!(last, (EndReason::CommandExited, Some(code)));
        owner.nothing_is_left();
        assert_eq!(owner.yards(), ["yard-1"]);
    }
}

/// An input that cannot be read is no end of input, also when the run would go on without this program.
/// The run is stopped, and the exit code is no 0.
#[test]
fn a_broken_input_stops_the_run_and_is_no_success() {
    let Some(owner) = Owner::new() else { return };
    let command = "cat > received && cp received \"$HOME/received\"";
    let received = owner.home("yard-1").join("received");
    let whole = owner.base.join("whole");
    fs::write(&whole, "all of it").unwrap();
    for more in [&[][..], &["--unattended"]] {
        let run = |input: File, command: &str| {
            let words = [more, &["--", "/bin/sh", "-c", command]].concat();
            let (code, _, err) = end(owner.run(&words).stdin(input));
            let last = owner.end_in_log(owner.runs().last().unwrap());
            owner.nothing_is_left();
            (code, last, err)
        };
        let (code, last, err) = run(File::open(&owner.base).unwrap(), command);
        assert_eq!(code, Some(1), "{more:?}: {err}");
        assert_eq!(last, (EndReason::StoppedByOwner, None), "{err}");
        let said = "\nThis program could not read its input and sent no end of it to the command: Is a \
                    directory (os error 21).\n";
        assert_eq!(err.matches(said).count(), 1, "{err}");
        assert!(!received.exists(), "{more:?}: {err}");

        // The controls: a whole input, and one that is open only for writing, as GNU `nohup` gives.
        let (code, last, err) = run(File::open(&whole).unwrap(), command);
        assert_eq!(code, Some(0), "{more:?}: {err}");
        assert_eq!(last, (EndReason::CommandExited, Some(0)));
        assert!(!err.contains("could not read"), "{err}");
        assert_eq!(fs::read_to_string(&received).unwrap(), "all of it");
        fs::remove_file(&received).unwrap();
        let write_only = File::options().write(true).open("/dev/null").unwrap();
        let (code, last, err) = run(write_only, "cat; exit 3");
        assert_eq!(code, Some(3), "{more:?}: {err}");
        assert_eq!(last, (EndReason::CommandExited, Some(3)));
        assert!(!err.contains("could not read"), "{err}");
    }
}

/// A command that has closed its input misses nothing when the one of the launcher breaks. It works to
/// its end, and only the launcher ends without a 0.
#[test]
fn a_broken_input_that_nobody_reads_leaves_the_run_alone() {
    let Some(owner) = Owner::new() else { return };
    let home = owner.home(&owner.default_claude(
        "exec < /dev/null; touch ~/works; while ! [ -e ~/go ]; do sleep 0.05; done; touch ~/saved",
    ));
    let errors = owner.base.join("errors");
    let said = || fs::read_to_string(&errors).unwrap();
    for more in [&["claude"][..], &["--unattended", "claude"]] {
        // The control is an ordinary end of the input.
        for breaks in [true, false] {
            let what = format!("{more:?}, breaks: {breaks}");
            let mut run = owner.run(more);
            let giver = connected_input(&mut run);
            run.stdout(Stdio::null())
                .stderr(File::create(&errors).unwrap());
            let mut launcher = Guard(run.spawn().unwrap());
            until("the command works", PATIENCE, || {
                home.join("works").exists()
            });
            if breaks {
                reset(giver);
                until("the launcher says it", PATIENCE, || {
                    said().contains(INPUT_RESET)
                });
            } else {
                drop(giver);
            }
            // The service has time to do something wrong.
            std::thread::sleep(Duration::from_secs(1));
            fs::write(home.join("go"), "").unwrap();
            let code = launcher.end().code();
            let err = said();
            assert_eq!(code, Some(i32::from(breaks)), "{what}: {err}");
            assert_eq!(err.matches(INPUT_RESET).count(), usize::from(breaks));
            let last = owner.end_in_log(owner.runs().last().unwrap());
            assert_eq!(last, (EndReason::CommandExited, Some(0)), "{what}: {err}");
            for mark in ["works", "go", "saved"] {
                fs::remove_file(home.join(mark)).unwrap();
            }
            owner.nothing_is_left();
        }
    }
}

/// The command has ended, and its launcher reads that only after its input broke. The code of the command
/// comes back, as after an ordinary end of the input.
#[test]
fn an_input_that_breaks_after_the_end_does_not_change_the_code() {
    let Some(owner) = Owner::new() else { return };
    let home = owner.home("yard-1");
    let errors = owner.base.join("errors");
    for more in [&[][..], &["--unattended"]] {
        for (code, breaks) in [(0, true), (17, true), (17, false)] {
            let what = format!("{more:?}, {code}, breaks: {breaks}");
            let script = format!(
                "touch ~/works; while ! [ -e ~/go ]; do sleep 0.05; done; rm ~/works ~/go; exit {code}"
            );
            let mut run = owner.run(&[more, &["--", "/bin/sh", "-c", &script]].concat());
            let giver = connected_input(&mut run);
            run.stdout(Stdio::null())
                .stderr(File::create(&errors).unwrap());
            let mut launcher = Guard(run.spawn().unwrap());
            until("the command works", PATIENCE, || {
                home.join("works").exists()
            });
            let run = owner.runs().pop().unwrap();
            let pid = launcher.0.id() as i32;
            pause(pid);
            fs::write(home.join("go"), "").unwrap();
            until("the service has ended", PATIENCE, || {
                service_has_ended(&run)
            });
            assert_eq!(
                owner.end_in_log(&run),
                (EndReason::CommandExited, Some(code))
            );
            match breaks {
                true => reset(giver),
                false => drop(giver),
            }
            go_on(pid);
            let found = launcher.end().code();
            let err = fs::read_to_string(&errors).unwrap();
            assert_eq!(found, Some(code), "{what}: {err}");
            assert!(!err.contains("could not read"), "{what}: {err}");
            owner.nothing_is_left();
        }
    }
}

#[test]
fn a_command_that_does_not_exist_gets_no_yard_and_no_terminal() {
    let Some(owner) = Owner::new() else { return };
    let words = ["--", "/no-such-binary"];
    let said = "could not start \"/no-such-binary\": No such file";
    let (code, out, err) = end(&mut owner.run(&words));
    assert_eq!((code, &*out), (Some(127), ""), "{err}");
    assert!(err.contains(said), "{err}");
    assert!(!err.contains("Yard ready"), "{err}");
    assert_eq!(err.matches("The command did not start.").count(), 1);

    let mut window = Window::new(30, 200);
    let before = window.modes();
    let mut launcher = window.start(&mut owner.run(&words));
    let shown = window.read_to("sandyard log --run ");
    assert_eq!(launcher.end().code(), Some(127));
    assert!(shown.contains(said) && !shown.contains("Yard ready"));
    // Neither the keys nor the screen were ever changed.
    assert_eq!(window.modes(), before);
    assert!(!shown.contains('\x1b'), "{shown:?}");
    owner.nothing_is_left();
    assert!(!owner.yards().iter().any(|name| name != ".lock"));
}

/// The owner names a project and stands in another repository. The Git commands of a refused start work on
/// the project that was named.
#[test]
fn the_git_commands_of_a_refused_start_are_about_the_named_project() {
    let Some(owner) = Owner::new() else { return };
    let there = owner.second_project();
    let named = ["--project", there.to_str().unwrap(), "--", "/usr/bin/true"];
    let refused = |why: &str| {
        let (code, _, err) = end(&mut owner.run(&named));
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
        assert!(err.contains(why), "{err}");
        err
    };
    for (words, name) in [("a branch with ", "main"), ("make one with ", "made")] {
        git(&there, &["switch", "-q", "--detach"]);
        owner.types(&refused("not on a branch"), words, name);
        assert_eq!(branch(&there), name);
    }

    let strange = std::os::unix::ffi::OsStrExt::from_bytes(b"x\xff");
    let mut rename = helpers::git::git_command(&there);
    let rename = rename
        .args(["branch", "-m"])
        .arg::<&std::ffi::OsStr>(strange);
    assert!(rename.status().unwrap().success());
    owner.types(&refused("is not UTF-8"), "the branch with ", "again");
    assert_eq!(branch(&there), "again");

    // Two commits that change the same line.
    for (place, text) in [("again", "one"), ("main", "two")] {
        git(&there, &["switch", "-q", place]);
        fs::write(there.join("same"), text).unwrap();
        git(&there, &["add", "same"]);
        let who = ["-c", "user.name=a", "-c", "user.email=a@example.invalid"];
        git(&there, &[&who[..], &["commit", "-qm", text]].concat());
    }
    let mut rebase = helpers::git::git_command(&there);
    rebase.args(["-c", "user.name=a", "-c", "user.email=a@example.invalid"]);
    assert!(
        !rebase
            .args(["rebase", "-q", "again"])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(branch(&there), "");
    let err = refused("in the middle of a rebase");
    let go_on = format!(
        "`git -C '{}' rebase --continue`",
        there.display().to_string().replace('\'', r"'\''")
    );
    assert!(err.contains(&go_on), "{go_on}: {err}");
    owner.types(&err, "go back with ", "");
    assert_eq!(branch(&there), "main");
    let (code, _, err) = end(&mut owner.run(&named));
    assert_eq!(code, Some(0), "{err}");
    owner.nothing_is_left();
}

#[test]
fn the_message_says_what_the_copy_lacks_and_which_secret_it_has() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    fs::write(project.join("server.key"), "planted").unwrap();
    for words in [
        &["add", "server.key"][..],
        &[
            "-c",
            "user.name=a",
            "-c",
            "user.email=a@b",
            "commit",
            "-qm",
            "key",
        ],
    ] {
        git(&project, words);
    }
    fs::write(project.join(".env"), "planted").unwrap();
    let (code, out, err) = end(&mut owner.script("ls -A"));
    assert_eq!(code, Some(0), "{err}");
    for part in [
        "The agent works in its own copy of \"project\", branch \"",
        "Not committed, so the agent does not get:\n  new \".env\"\n",
        "Their names look like secrets:\n  \"server.key\"\n",
    ] {
        assert!(err.contains(part), "{part}: {err}");
    }
    // The message is right.
    let files: Vec<_> = out.lines().collect();
    assert!(files.contains(&"server.key") && !files.contains(&".env"));
}

#[test]
fn the_message_names_exactly_the_variables_inside() {
    let Some(owner) = Owner::new() else { return };
    let mut command = owner.run(&["--", "/usr/bin/python3", "-c"]);
    command.arg("import os; print(', '.join(sorted(os.environ)))");
    command.env("SANDYARD_TEST_SECRET", "secret");
    let (code, out, err) = end(&mut command);
    assert_eq!(code, Some(0), "{err}");
    let line = err
        .lines()
        .find_map(|l| l.strip_prefix("Variables inside: "));
    let mut named: Vec<_> = line.unwrap().trim_end_matches('.').split(", ").collect();
    named.sort();
    assert!(named.contains(&"HTTPS_PROXY"));
    // Python itself adds one when the locale is the plain one.
    let inside: Vec<_> = out
        .trim()
        .split(", ")
        .filter(|n| *n != "LC_CTYPE")
        .collect();
    assert_eq!(inside, named);
}

#[test]
fn a_refusal_before_the_start_says_why_and_leaves_nothing() {
    let Some(owner) = Owner::new() else { return };
    let tools = owner.base.join("tools");
    fs::create_dir(&tools).unwrap();
    let mark = ["--", "/bin/sh", "-c", MARK];
    let refused = |words: &[&str], rules: &str, code: &str, reason: &str, advice: &str| {
        owner.rules(rules);
        let (exit, out, err) = end(&mut owner.run(words));
        assert_eq!((exit, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
        assert!(err.starts_with(&format!("{REFUSED}{code}\n")), "{err}");
        assert!(err.contains(reason) && err.contains(advice), "{err}");
        assert!(!err.contains("Yard ready") && !err.contains(OTHER_PROGRAMS));
        assert_eq!(owner.runs(), [""; 0]);
        owner.nothing_is_left();
        assert!(!owner.yards().iter().any(|name| name != ".lock"));
    };
    refused(
        &[],
        "",
        "invalid-command",
        "There is nothing to run.",
        "sandyard run -- COMMAND",
    );
    refused(&["--quick"], "", "invalid-command", "--quick", "");
    let project = ["--project", "/", "--", "/bin/true"];
    refused(&project, "", "not-a-git-repository", "", "");
    let star = "allowed_servers = [\"*.example\"]\n";
    refused(&mark, star, "invalid-rules", "Wildcards", "Correct");
    let bad = format!("tool_dirs = [{:?}]\n", owner.base.join("missing"));
    refused(
        &mark,
        &bad,
        "unsafe-folder",
        "cannot be used: No such file",
        "",
    );

    // Claude Code is not there, and then it is there and nobody has signed in.
    let rules = format!("tool_dirs = [{tools:?}]\n");
    // Unless the system has one, which a yard shows as well.
    let system = ["/usr/local/bin", "/usr/bin", "/bin"].map(|dir| Path::new(dir).join("claude"));
    if !system.iter().any(|file| file.exists()) {
        let (reason, advice) = ("is not installed", "tool_dirs");
        refused(&["claude"], &rules, "setup-failed", reason, advice);
    }
    owner.program("tools/claude", "#!/bin/sh\ntouch ~/ran\n");
    for words in [
        &["claude"][..],
        &["--unattended", "claude", "--", "-p", "x"],
    ] {
        refused(
            words,
            &rules,
            "sign-in-required",
            "Claude Code has no sign-in in the yard claude-1",
            "in a terminal, in the folder of the project, and sign in: sandyard run claude\n",
        );
    }
    // With only a part of a terminal, nobody could answer either.
    for part in 0..3 {
        let mut window = Window::new(30, 200);
        let mut command = owner.run(&["claude"]);
        let mut launcher = window.start_without(&mut command, part);
        if part != 2 {
            window.read_to("sandyard: refused: sign-in-required\r\n");
        }
        assert_eq!(launcher.end().code(), Some(REFUSAL_EXIT_CODE));
        owner.nothing_is_left();
    }
    // The control: without a reason to refuse, the same command leaves its mark.
    owner.rules("");
    assert_eq!(end(&mut owner.run(&mark)).0, Some(0));
    assert!(owner.home("yard-1").join("ran").exists());
}

// ---------------------------------------------------------------------------
// In a window
// ---------------------------------------------------------------------------

#[test]
fn an_agent_signs_in_once_in_a_window_and_then_runs_without_one() {
    let Some(owner) = Owner::new() else { return };
    let script = r#"#!/bin/sh
        printf '%s\n' "$@" > ~/words
        if [ -e ~/.claude/.credentials.json ]; then echo signed in; exit 3; fi
        echo 'agent: open the link'; read -r code
        mkdir -p ~/.claude; echo "$code" > ~/.claude/.credentials.json; echo thanks"#;
    let program = owner.program("tools/claude", script);
    owner.rules(&format!("tool_dirs = [{:?}]\n", program.parent().unwrap()));

    let mut window = Window::new(50, 200);
    let before = window.modes();
    let mut launcher = window.start(&mut owner.run(&["claude"]));
    let message = window.read_to("agent: open the link\r\n");
    println!("{message}");
    let first = format!(
        "Yard ready: project \"project\", Claude Code ({}), yard claude-1, run ",
        program.display()
    );
    for part in [
        &*first,
        "Servers on the list: api.anthropic.com, platform.claude.com. To add one: sandyard allow",
        "Sandyard accepts this in your name.",
        "This yard has no sign-in yet.",
        "The yard keeps it for the next time.",
        "- Shared servers.",
        "- Harmful use of",
        "- Flaws in Linux.",
        OTHER_PROGRAMS,
    ] {
        assert!(message.contains(part), "{part}: {message}");
    }
    assert!(!message.contains("This run goes on"));
    window.type_in("planted\r");
    window.read_to("thanks\r\n");
    window.read_to("The command has ended.\r\n");
    assert_eq!(launcher.end().code(), Some(0));
    assert_eq!(window.modes(), before);

    // The same yard again, without a terminal. The own words come after those of the preset.
    let (code, out, err) = end(&mut owner.run(&["claude", "--", "-p", "hello"]));
    assert_eq!((code, &*out), (Some(3), "signed in\n"), "{err}");
    assert!(err.contains("yard claude-1") && err.contains("accepts this in your name"));
    assert!(err.contains("This run goes on when nobody watches it"));
    assert!(!err.contains("no sign-in yet") && !err.contains("Shared servers."));
    let words = fs::read_to_string(owner.home("claude-1").join("words")).unwrap();
    assert!(words.starts_with("--permission-mode\nbypassPermissions\n"));
    assert!(words.ends_with("\n-p\nhello\n"), "{words}");

    // In a fresh throwaway yard, the same agent signs in but its home goes with the yard.
    let mut window = Window::new(50, 200);
    let mut launcher = window.start(&mut owner.run(&["--rm", "claude"]));
    let message = window.read_to("agent: open the link\r\n");
    window.type_in("planted\r");
    window.read_to("thanks\r\n");
    assert_eq!(launcher.end().code(), Some(0));
    assert_eq!(owner.yards(), ["claude-1"]);
    owner.nothing_is_left();
    assert!(
        message.contains("This yard has no sign-in yet."),
        "{message}"
    );
    assert!(!message.contains("keeps it for the next time"), "{message}");
    assert!(
        message.contains("Deleting this yard also deletes this sign-in."),
        "{message}"
    );
}

#[test]
fn nested_tool_folders_start_in_either_order_and_the_first_supplies_the_agent() {
    let Some(owner) = Owner::new() else { return };
    let outer = owner.program("tools/claude", "#!/bin/sh\necho outer-agent\n");
    let inner = owner.program("tools/package/bin/claude", "#!/bin/sh\necho inner-agent\n");
    let outer = outer.parent().unwrap();
    let inner = inner.parent().unwrap();
    for (dirs, expected) in [
        ([outer, inner], "outer-agent"),
        ([inner, outer], "inner-agent"),
    ] {
        owner.rules(&format!("tool_dirs = {dirs:?}\n"));
        let mut window = Window::new(50, 400);
        let mut launcher = window.start(&mut owner.run(&["claude"]));
        helpers::terminal::until("the agent ends", || {
            window.look(50);
            launcher.0.try_wait().unwrap().is_some()
        });
        while window.look(0) {}
        let shown = window.shown();
        assert_eq!(launcher.end().code(), Some(0), "{dirs:?}: {shown}");
        assert!(shown.contains(expected), "{shown}");
        owner.nothing_is_left();
    }
}

/// The usual first day. The installer of Claude Code puts a link into one folder and the program into
/// another one, and a yard needs both.
#[test]
fn both_folders_of_the_installer_of_claude_code_come_in_with_one_yes() {
    const PROBE: &str = r#"#!/usr/bin/python3 -I
import errno, os
for name, place in [('bin', BIN), ('versions', VERSIONS), ('home', os.path.expanduser('~'))]:
    try: open(place + '/planted', 'x').close(); word = 'written'
    except OSError as e: word = errno.errorcode[e.errno]
    print('agent:', name, word)
print('agent: started as', __file__)
"#;
    let Some(owner) = Owner::new() else { return };
    if ["/usr/local/bin/claude", "/usr/bin/claude"]
        .map(Path::new)
        .iter()
        .any(|p| p.exists())
    {
        return skipped("this computer has a Claude Code for every yard");
    }
    let bin = owner.base.join(".local/bin");
    let versions = owner.base.join(".local/share/claude/versions");
    let probe = PROBE
        .replace("BIN", &format!("{bin:?}"))
        .replace("VERSIONS", &format!("{versions:?}"));
    let program = owner.program(".local/share/claude/versions/2.1.0", &probe);
    fs::create_dir_all(&bin).unwrap();
    symlink(&program, bin.join("claude")).unwrap();
    // The shell of the owner starts it, and so finds it.
    let path = format!("{}:/usr/bin:/bin", bin.display());
    let start = || {
        let mut command = owner.run(&["claude"]);
        command.env("PATH", &path);
        command
    };

    let (code, _, err) = end(&mut start());
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(err.contains("refused: setup-failed"), "{err}");
    let line = err.trim_end().lines().last().unwrap();
    let both = format!(
        "sandyard tools add -- {} {}",
        bin.display(),
        versions.display()
    );
    assert_eq!(line, both, "{err}");
    owner.nothing_is_left();

    // The owner pastes that line into the shell.
    let sandyard = owner.sandyard();
    let mut shell = Command::new("/bin/sh");
    let given = sandyard
        .get_envs()
        .filter_map(|(name, value)| Some((name, value?)));
    shell.env_clear().envs(given).args(["-c", line]);
    shell.env(
        "PATH",
        format!("{}:/usr/bin:/bin", owner.base.join("bin").display()),
    );
    let mut window = Window::new(50, 400);
    let mut asks = window.start(&mut shell);
    let question = window.read_to("Type \"yes\" to confirm: ");
    println!("{question}");
    for folder in [&bin, &versions] {
        assert!(
            question.contains(&format!("  {folder:?}\r\n")),
            "{question}"
        );
    }
    window.type_in("yes\r");
    assert_eq!(asks.end().code(), Some(0), "{}", window.shown());
    let rules = fs::read_to_string(owner.paths().config_file).unwrap();
    let rules = sandyard::rules::parse_rules_toml(&rules).unwrap();
    assert_eq!(rules.tool_dirs, [bin.clone(), versions.clone()]);

    // The same start again. In the yard nobody can write to the folders, and outside the owner can.
    let mut window = Window::new(50, 400);
    let mut launcher = window.start(&mut start());
    let message = window.read_to("agent: started as ");
    for line in ["bin EROFS", "versions EROFS", "home written"] {
        assert!(
            message.contains(&format!("agent: {line}\r\n")),
            "{line}: {message}"
        );
    }
    window.read_to(&format!("{}\r\n", bin.join("claude").display()));
    assert_eq!(launcher.end().code(), Some(0));
    assert!(owner.home("claude-1").join("planted").exists());
    for folder in [&bin, &versions] {
        assert!(!folder.join("planted").exists());
        File::create_new(folder.join("planted")).unwrap();
    }
    owner.nothing_is_left();
}

/// An agent can commit a program into such a folder, and once that is landed the next yard would start
/// it. The preview asks only the launcher, and a test only the supervisor.
#[test]
fn a_tool_folder_in_the_project_is_refused_for_every_kind_of_start() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let commit =
        "echo two > file; git -c user.name=A -c user.email=a@example.invalid commit -qam two";
    let (code, _, err) = end(&mut owner.script(commit));
    assert_eq!(code, Some(0), "{err}");
    let (linked, clone) = (owner.base.join("linked"), owner.base.join("clone"));
    git(
        &project,
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            linked.to_str().unwrap(),
        ],
    );
    git(&project, &["clone", "-q", ".", clone.to_str().unwrap()]);

    let start = |words: &[&str]| {
        let mut command = owner.sandyard();
        command.args(words).args(["--time-limit", "120s"]);
        // A test takes the other limits from the settings.
        if words != ["test"] {
            command.args(["--memory", "512M", "--max-processes", "128"]);
        }
        command.args(["--yard", "yard-1", "--", "/bin/true"]);
        end(command.stdin(Stdio::null()))
    };
    let starts = [&["run", "--dry-run"][..], &["run"], &["task"], &["test"]];
    for (folder, place) in [
        (project.join("tools"), &project),
        (project.join(".git/tools"), &project),
        (project.clone(), &project),
        (linked.join("tools"), &linked),
    ] {
        fs::create_dir_all(&folder).unwrap();
        owner.rules(&format!("tool_dirs = [{folder:?}]\n"));
        for words in starts {
            let (code, out, err) = start(words);
            let what = format!("{words:?} {folder:?}: {out}{err}");
            assert!(![None, Some(0)].contains(&code), "{what}");
            assert!(err.contains("refused: unsafe-folder"), "{what}");
            // A task says only where to look, and the preview keeps the names of folders to itself.
            if words == ["task"] {
                let look = "To see why, use `sandyard run` with the same arguments";
                assert!(err.contains(look) && !err.contains("tool folder"), "{what}");
                continue;
            }
            let why = "after `sandyard land` the next yard would start it.";
            assert!(err.contains(why), "{what}");
            let named = format!(
                "The tool folder {folder:?} is or lies in {place:?}, which belongs to this project."
            );
            let is_preview = words.contains(&"--dry-run");
            assert_eq!(err.contains(&named), !is_preview, "{what}");
            assert!(err.contains("nstall the program"), "{what}");
            owner.nothing_is_left();
        }
    }
    // The control: a folder that Git has cloned is no worse than another one outside the project.
    owner.rules(&format!("tool_dirs = [{clone:?}]\n"));
    for words in starts {
        let (code, out, err) = start(words);
        // A task without a new commit ends with 10.
        let expected = if words == ["task"] { 10 } else { 0 };
        assert_eq!(code, Some(expected), "{words:?}: {out}{err}");
    }
    // The home can be the worktree of the owner's settings. All the usual tool folders lie in it.
    let settings = owner.base.join("settings");
    git(&owner.base, &["init", "-q", "--template=", "-b", "main"]);
    let identity = [
        "-c",
        "user.name=Owner",
        "-c",
        "user.email=owner@example.invalid",
    ];
    git(
        &owner.base,
        &[
            &identity[..],
            &["commit", "-q", "--allow-empty", "-m", "first"],
        ]
        .concat(),
    );
    git(
        &owner.base,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "agent",
            settings.to_str().unwrap(),
        ],
    );
    let mut preview = owner.sandyard();
    preview
        .args(["run", "--dry-run", "--", "/bin/true"])
        .current_dir(&settings);
    let (code, _, err) = end(&mut preview);
    assert_eq!(code, Some(0), "{err}");
}

/// Another program of that name in the `PATH` of the owner, which the yard does not show.
#[test]
#[ignore = "needs the planted claude that ci.yml gives to the system"]
fn a_new_yard_says_that_the_shell_would_start_another_claude() {
    let system = "/usr/local/bin/claude";
    assert_eq!(
        fs::read_to_string(system).unwrap(),
        "#!/bin/sh\necho planted\n"
    );
    let owner = Owner::new().unwrap();
    let other = owner.program("other/claude", "#!/bin/sh\necho other\n");
    let path = format!("{}:/usr/bin:/bin", other.parent().unwrap().display());
    for is_new in [true, false] {
        let mut window = Window::new(50, 400);
        let mut launcher = window.start(owner.run(&["claude"]).env("PATH", &path));
        let message = window.read_to("planted\r\n");
        println!("{message}");
        assert!(message.contains(&format!("Claude Code ({system}), yard claude-1")));
        let note = format!(
            "The first claude in your PATH is not the one in the yard, because {other:?} needs"
        );
        assert_eq!(message.contains(&note), is_new, "{message}");
        let command = format!(
            "\r\nsandyard tools add -- {}\r\n",
            other.parent().unwrap().display()
        );
        assert_eq!(message.contains(&command), is_new, "{message}");
        assert_eq!(launcher.end().code(), Some(0));
    }
    owner.nothing_is_left();
}

/// What stands on a screen, without the spaces, because a full screen is drawn word by word.
/// What a Codex from its own installer sees of the folder that it lies in. It tries each name
/// itself, because a folder that cannot be listed can still have places that can be read.
const NATIVE: &str = r#"#!/usr/bin/python3 -I
import errno, os, sys
codex, *names = sys.argv[sys.argv.index('look') + 1:]
release = os.path.dirname(os.path.dirname(sys.argv[0]))
def attempt(action):
    try: return action() or 'done'
    except OSError as e: return errno.errorcode[e.errno]
def word(): return open(release + '/codex-path/word').read()
for name in names:
    path = f'{codex}/{name}'
    print(f'agent: {name}', attempt(lambda: os.listdir(path) and None if os.path.isdir(path) else open(path).close()))
# The folders above the release cannot be listed in a yard, so the walk begins at both.
found = {os.path.relpath(os.path.join(at, name), codex)
         for top in (codex, release) for at, _, files in os.walk(top) for name in files}
print('agent: files', *sorted(found))
mounts = [line.split()[4] for line in open('/proc/self/mountinfo')]
print('agent: mounts', *[os.path.relpath(m, codex) for m in mounts if m.startswith(codex)])
print('agent: link', attempt(lambda: open(release + '/codex-path/link').close()))
print('agent: write', attempt(lambda: open(release + '/codex-path/word', 'a').close()))
print('agent: add', attempt(lambda: open(release + '/new', 'w').close()))
print('agent: word', word())
own = os.path.expanduser('~/.codex/auth.json')
if not os.path.exists(own):
    os.makedirs(os.path.dirname(own), exist_ok=True)
    open(own, 'w').write('of the yard')
    print('agent: waits', flush=True)
    sys.stdin.readline()
    print('agent: still', word())
print('agent: done', flush=True)
"#;

/// Codex's own installer puts the program below `~/.codex`, where the sign-in of the owner lies too.
/// The yard shows the one release and nothing else, and needs no setting for it.
#[test]
fn codex_from_its_own_installer_starts_and_sees_nothing_else_of_its_folder() {
    let Some(owner) = Owner::new() else { return };
    let codex = owner.base.join(".codex");
    let secrets = [
        "auth.json",
        "config.toml",
        "history.jsonl",
        "state_5.sqlite",
        "sessions/one.jsonl",
        "skills/mine/SKILL.md",
        "plugins/one",
        "packages/app-server-daemon/releases/1/bin/codex",
        "packages/standalone/releases/0.1/bin/codex",
        "packages/standalone/selection-history",
    ];
    for name in secrets {
        owner.program(&format!(".codex/{name}"), "planted");
    }
    let install = |version: &str| {
        let release = format!(".codex/packages/standalone/releases/{version}");
        owner.program(&format!("{release}/bin/codex"), NATIVE);
        owner.program(&format!("{release}/codex-package.json"), "{}");
        owner.program(&format!("{release}/codex-path/word"), version);
        let release = owner.base.join(release);
        symlink("bin/codex", release.join("codex")).unwrap();
        symlink(codex.join("auth.json"), release.join("codex-path/link")).unwrap();
        // The installer changes the link in one step.
        let standalone = codex.join("packages/standalone");
        symlink(&release, standalone.join(".current.1")).unwrap();
        fs::rename(standalone.join(".current.1"), standalone.join("current")).unwrap();
        release
    };
    let first = install("0.2");
    let bin = owner.base.join(".local/bin");
    fs::create_dir_all(&bin).unwrap();
    let link = bin.join("codex");
    symlink(codex.join("packages/standalone/current/bin/codex"), &link).unwrap();
    let mut words = vec!["look", codex.to_str().unwrap()];
    words.extend(secrets);
    let says = |shown: &str, what: &str, answer: &str| {
        let line = format!("agent: {what} {answer}");
        assert!(
            shown.lines().any(|l| l.trim_end() == line),
            "{line}: {shown}"
        );
    };

    // The control: outside, the same program reads everything and changes its own folder.
    let outside_home = owner.base.join("outside");
    fs::create_dir_all(outside_home.join(".codex")).unwrap();
    fs::write(outside_home.join(".codex/auth.json"), "").unwrap();
    let program = first.join("bin/codex");
    let mut outside = Command::new(&program);
    outside.env_clear().env("HOME", &outside_home).args(&words);
    let (code, out, err) = end(&mut outside);
    assert_eq!(code, Some(0), "{err}");
    for name in secrets {
        says(&out, name, "done");
    }
    for what in ["link", "write", "add"] {
        says(&out, what, "done");
    }
    assert!(out.contains("agent: files auth.json config.toml "), "{out}");
    fs::remove_file(first.join("new")).unwrap();

    let path = format!("{}:/usr/bin:/bin", bin.display());
    let start = |more: &[&str]| {
        let mut all = vec![];
        all.extend_from_slice(more);
        all.extend(["codex", "--"]);
        all.extend(&words);
        let mut command = owner.run(&all);
        command.env("PATH", &path);
        command
    };
    let inside = |shown: &str, version: &str| {
        for name in secrets {
            says(shown, name, "ENOENT");
        }
        let release = format!("packages/standalone/releases/{version}");
        let files = [
            "bin/codex",
            "codex",
            "codex-package.json",
            "codex-path/link",
            "codex-path/word",
        ];
        let files = files.map(|file| format!("{release}/{file}")).join(" ");
        says(shown, "files", &files);
        says(shown, "mounts", &release);
        // It still leads to the sign-in of the owner, and nothing is there.
        says(shown, "link", "ENOENT");
        for what in ["write", "add"] {
            says(shown, what, "EROFS");
        }
        says(shown, "word", version);
    };

    // An update while the yard runs changes nothing in it.
    let mut window = Window::new(50, 1000);
    let mut launcher = window.start(&mut start(&[]));
    let shown = window.read_to("agent: waits\r\n");
    assert!(
        shown.contains(&format!("Codex ({})", program.display())),
        "{shown}"
    );
    inside(&shown, "0.2");
    let second = install("0.3");
    window.type_in("\r");
    let shown = window.read_to("agent: done\r\n");
    says(&shown, "still", "0.2");
    assert_eq!(launcher.end().code(), Some(0), "{shown}");

    // The next start of the same yard takes the new release.
    let (code, out, err) = end(&mut start(&["--yard", "codex-1"]));
    assert_eq!(code, Some(0), "{out}{err}");
    let program = second.join("bin/codex");
    assert!(
        err.contains(&format!("Codex ({})", program.display())),
        "{err}"
    );
    inside(&out, "0.3");

    // The sign-in of the yard is a file of its own.
    let own = owner.home("codex-1").join(".codex/auth.json");
    assert_eq!(fs::read_to_string(own).unwrap(), "of the yard");
    assert_eq!(
        fs::read_to_string(codex.join("auth.json")).unwrap(),
        "planted"
    );
    owner.nothing_is_left();
}

fn screen(shown: &str) -> String {
    let mut text = String::new();
    let mut signs = shown.chars();
    while let Some(sign) = signs.next() {
        match sign {
            // Orders to the terminal: `ESC [ ... letter`, or `ESC` and one sign.
            '\x1b' if signs.next() == Some('[') => {
                signs.find(|c| ('@'..='~').contains(c));
            }
            '\x1b' => (),
            sign if !sign.is_whitespace() => text.push(sign),
            _ => (),
        }
    }
    text
}

/// Nobody signs in here. This only shows that the program starts in a whole yard, gets a terminal
/// and lives on until the owner stops it.
#[test]
fn the_real_claude_code_shows_its_first_screen() {
    let Some(program) = env::var_os("SANDYARD_TEST_CLAUDE").map(PathBuf::from) else {
        skipped("only ci.yml has the real Claude Code");
        return;
    };
    let Some(owner) = Owner::new() else { return };
    let tools = program.parent().unwrap();
    owner.rules(&format!("tool_dirs = [{tools:?}]\n"));
    let mut window = Window::new(50, 160);
    let before = window.modes();
    let mut command = owner.sandyard();
    command.args(["run", "--memory", "2G", "--time-limit", "180s", "claude"]);
    let mut launcher = window.start(&mut command);
    let message = window.read_to(&format!("{OTHER_PROGRAMS}\r\n\r\n"));
    assert!(
        message.contains("This yard has no sign-in yet."),
        "{message}"
    );
    let mut text = String::new();
    failpoints::until("the first screen", Duration::from_secs(60), || {
        window.look(100);
        text = screen(&window.shown());
        ["Welcome", "Choose", "Select", "login"]
            .iter()
            .any(|word| text.contains(word))
    });
    println!("{text}");
    assert!(!text.contains("error:"), "{text}");
    assert_eq!(end(owner.sandyard().arg("stop")).0, Some(0));
    window.read_to("The run was stopped.\r\nThe record of nono could not be checked, because the");
    assert_eq!(launcher.end().code(), Some(REFUSAL_EXIT_CODE));
    assert_eq!(window.modes(), before);
    owner.nothing_is_left();

    // The workflow plays its servers, so no request has reached a real one.
    let run = owner.runs().pop().unwrap();
    let log = read_run_log(&owner.paths().logs_dir.join(format!("{run}.jsonl"))).unwrap();
    for event in log.events {
        if let LogEvent::Connection { host, address, .. } = event {
            println!("{host} {address:?}");
            let real = address.filter(|a| a.to_string() != "51.15.20.30");
            assert_eq!(real, None, "{host}");
        }
    }
}

#[test]
fn an_unattended_run_outlives_its_window_and_stop_ends_it() {
    let Some(owner) = Owner::new() else { return };
    let window = Window::new(30, 200);
    let script = "echo ready; sleep 1; touch ~/ran; sleep 600";
    let words = ["--unattended", "--", "/bin/sh", "-c", script];
    let mut launcher = window.start(&mut owner.run(&words));
    let mut window = window;
    let message = window.read_to("ready\r\n");
    let run = owner.runs().pop().unwrap();
    assert!(
        message.contains("This run goes on when nobody watches it"),
        "{message}"
    );
    assert!(message.contains(&format!("sandyard stop --run {run}")));
    drop(window);
    launcher.end();
    let mark = owner.home("yard-1").join("ran");
    failpoints::until("the run goes on", Duration::from_secs(20), || mark.exists());
    assert_eq!(property(&unit(&run), "ActiveState"), "active");

    let (code, out, err) = end(owner.sandyard().arg("stop"));
    assert_eq!((code, &*out, &*err), (Some(0), "The run has ended.\n", ""));
    assert_eq!(owner.end_in_log(&run), (EndReason::StoppedByOwner, None));
    owner.nothing_is_left();
    let (code, out, _) = end(owner.sandyard().arg("log"));
    assert_eq!(code, Some(0));
    let stopped = "  end    The run was stopped, for example by `sandyard stop`, by another";
    assert!(out.contains(&format!("Run {run}, yard yard-1")) && out.contains(stopped));
}

/// Nobody takes the output any more, for example after `| head`. There was no terminal.
#[test]
fn an_unattended_run_goes_on_when_its_output_closes() {
    let Some(owner) = Owner::new() else { return };
    let mut command = owner.script("sleep 1; echo lost; sleep 1; touch ~/ran; sleep 600");
    let child = command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = child.spawn().unwrap();
    drop(child.stdout.take());
    let began = Instant::now();
    let (code, _, err) = words(wait(child));
    println!("{err}");
    // It does not wait for the end of the run.
    assert!(began.elapsed() < Duration::from_secs(30));
    assert!(!err.contains("may not have ended"), "{err}");
    assert_eq!(code, Some(REFUSAL_EXIT_CODE));
    let run = owner.runs().pop().unwrap();
    let said = format!("the run goes on. To end it: sandyard stop --run {run}\n");
    assert!(err.contains(&said), "{err}");
    assert!(!err.contains("terminal"), "{err}");
    let mark = owner.home("yard-1").join("ran");
    failpoints::until("the run goes on", Duration::from_secs(20), || mark.exists());
    assert_eq!(end(owner.sandyard().arg("stop")).0, Some(0));
    assert_eq!(owner.end_in_log(&run), (EndReason::StoppedByOwner, None));
    owner.nothing_is_left();
}

#[test]
fn ctrl_c_belongs_to_the_command_and_blocked_names_come_at_the_end() {
    let Some(owner) = Owner::new() else { return };
    let script = format!(
        "{}\nprint('answer', ask('forbidden.example').split()[1], flush=True)
import signal, time
signal.signal(signal.SIGINT, lambda *_: sys.exit(5))
print('ready', flush=True)
time.sleep(60)",
        failpoints::ASK
    );
    let mut window = Window::new(30, 200);
    let mut launcher = window.start(&mut owner.run(&["--", "/usr/bin/python3", "-c", &script]));
    let before = window.read_to("ready\r\n");
    assert!(before.contains("answer 403"), "{before}");
    // A line in the middle would break the screen of an agent.
    assert!(!before.contains("blocked  "), "{before}");
    window.type_in("\x03");
    window.read_to("The command has ended with the exit code 5.\r\n");
    window.read_to("  blocked  forbidden.example, port 443. Not on the list.\r\n");
    window.read_to("To allow it from the next start: sandyard allow forbidden.example\r\n");
    assert_eq!(launcher.end().code(), Some(5));

    // Without a terminal, the same line comes at once. Then the owner allows the name.
    let script = format!("{}\nprint(ask('forbidden.example'))", failpoints::ASK);
    let mut python = owner.run(&["--", "/usr/bin/python3", "-c", &script]);
    let (_, out, err) = end(&mut python);
    assert!(out.contains("403"), "{out}");
    assert_eq!(err.matches("  blocked  forbidden.example").count(), 1);
    let allow = end(owner.sandyard().args(["allow", "forbidden.example"]));
    let said = "Allowed from the next start: forbidden.example:443\n";
    assert_eq!((allow.0, &*allow.1), (Some(0), said), "{}", allow.2);
    let (_, _, err) = end(&mut owner.script("true"));
    let list = "Servers on the list: forbidden.example.";
    assert!(err.contains(list), "{err}");
}

// ---------------------------------------------------------------------------
// What the agent works with, and whom it reaches
// ---------------------------------------------------------------------------

/// Every file below this folder, with its number on the disk and its content.
fn files(root: &Path) -> BTreeMap<PathBuf, (u64, Vec<u8>)> {
    let (mut all, mut open) = (BTreeMap::new(), vec![root.to_owned()]);
    while let Some(dir) = open.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let info = path.symlink_metadata().unwrap();
            if info.is_dir() {
                open.push(path);
            } else if info.is_file() {
                all.insert(path.clone(), (info.ino(), fs::read(path).unwrap()));
            }
        }
    }
    all
}

/// The folder of the only copy in this yard.
fn copy_of(yard: &Path) -> PathBuf {
    let mut copies = names(yard);
    copies.retain(|name| name.starts_with("copy-") && !name.contains('.'));
    assert_eq!(copies.len(), 1, "{copies:?}");
    yard.join(&copies[0])
}

#[test]
fn the_agent_works_in_a_copy_with_its_own_git_folder() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    // The first start can leave a mark in the project. The agent must change nothing after it.
    assert_eq!(end(&mut owner.script("true")).0, Some(0));
    let before = files(&project);
    assert!(before.contains_key(&project.join(".git/HEAD")));
    assert!(before.contains_key(&project.join("file")));

    let script = "set -e
        pwd
        git rev-parse --path-format=absolute --git-dir --git-common-dir
        test -d .git && test ! -L .git && test ! -e .git/objects/info/alternates
        echo agent > file; echo agent > new
        git add . && git commit -qm agent
        git tag agent-tag && git switch -qc agent-branch
        git rev-parse HEAD";
    let (code, out, err) = end(&mut owner.script(script));
    assert_eq!(code, Some(0), "{out}{err}");
    let lines: Vec<_> = out.lines().collect();
    let [folder, own, common, commit] = lines[..] else {
        panic!("{out}");
    };
    assert_ne!(Path::new(folder), project);
    let expected = format!("{folder}/.git");
    assert_eq!((own, common), (&*expected, &*expected));

    // The commit, the branch and the tag are in the copy, and the project is as it was.
    let copy = copy_of(&owner.paths().yards_dir.join("yard-1"));
    let has = |place: &Path, name: &str| {
        let mut git = helpers::git::git_command(place);
        git.args(["rev-parse", "--quiet", "--verify"]);
        let found = git.arg(format!("{name}^{{commit}}")).output().unwrap();
        found.status.success()
    };
    for name in [commit, "agent-branch", "agent-tag"] {
        assert!(has(&copy, name), "the control: {name}");
        assert!(!has(&project, name), "{name}");
    }
    assert!(files(&project) == before, "the project has changed");
    // No file of the copy is one of the project under a second name.
    let numbers: BTreeSet<_> = before.values().map(|(number, _)| *number).collect();
    let copied = files(&copy);
    assert!(copied.contains_key(&copy.join(".git/HEAD")));
    assert!(copied.values().all(|(number, _)| !numbers.contains(number)));
    owner.nothing_is_left();
}

/// A yard shows its home and its copy with write access. A link in their place would lead the agent
/// out of the yard.
#[test]
fn a_yard_folder_that_became_a_link_starts_nothing() {
    let Some(owner) = Owner::new() else { return };
    let starts = |when: &str| {
        let (code, out, err) = end(&mut owner.script("echo inside"));
        assert_eq!((code, &*out), (Some(0), "inside\n"), "{when}: {err}");
    };
    starts("the control before");
    let keys = owner.base.join(".ssh");
    fs::create_dir(&keys).unwrap();
    fs::write(keys.join("id_planted"), "planted").unwrap();
    let yard = owner.paths().yards_dir.join("yard-1");
    let aside = owner.base.join("aside");
    for folder in [yard.join("home"), copy_of(&yard)] {
        fs::rename(&folder, &aside).unwrap();
        symlink(&keys, &folder).unwrap();
        let runs = owner.runs();
        let script = "echo inside; echo planted > new; echo planted > ~/new";
        let (code, out, err) = end(&mut owner.script(script));
        println!("{err}");
        assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
        assert!(err.contains(&format!("{REFUSED}unsafe-folder\n")), "{err}");
        assert!(!err.contains("Yard ready"), "{err}");
        assert_eq!(names(&keys), ["id_planted"]);
        for run in owner.runs().iter().filter(|run| !runs.contains(run)) {
            assert_eq!(owner.end_in_log(run).0, EndReason::StartRefused);
        }
        fs::remove_file(&folder).unwrap();
        fs::rename(&aside, &folder).unwrap();
        starts("the control after");
    }
    owner.nothing_is_left();
}

/// What the filter has logged for this name and port: the decision, its rule, and how many bytes went
/// out and came in.
fn logged(
    events: &[LogEvent],
    name: &str,
    asked: u16,
) -> Vec<(ConnectionDecision, String, [u64; 2])> {
    let of_the_filter = events.iter().filter_map(|event| match event {
        LogEvent::Connection {
            source: EventSource::Filter,
            host,
            port,
            decision,
            rule,
            bytes_sent,
            bytes_received,
            ..
        } if host == name && *port == asked => {
            Some((*decision, rule.clone(), [*bytes_sent, *bytes_received]))
        }
        _ => None,
    });
    of_the_filter.collect()
}

fn events_of_the_last_run(owner: &Owner) -> Vec<LogEvent> {
    let run = owner.runs().pop().unwrap();
    let log = owner.paths().logs_dir.join(format!("{run}.jsonl"));
    read_run_log(&log).unwrap().events
}

/// The filter and nono can both refuse a connection, and nono also writes down what the filter has
/// answered. The log has each refusal once, with the part that refused.
#[test]
fn each_refusal_is_in_the_log_once_with_the_part_that_refused() {
    let Some(owner) = Owner::new() else { return };
    owner.rules("allowed_servers = [\"shop.example\"]\n");
    let script = format!(
        "{}
def plain(name):
    s = socket.create_connection((proxy.hostname, proxy.port), 20)
    s.sendall(f'GET http://{{name}}/ HTTP/1.1\\r\\nHost: {{name}}\\r\\n'
              f'Proxy-Authorization: Basic {{login}}\\r\\nConnection: close\\r\\n\\r\\n'.encode())
    return s.recv(4096).split(b'\\r\\n')[0].decode()
print(ask('shop.example', 8443).split()[1], plain('shop.example').split()[1])
print(ask('other.example').split()[1], plain('other.example').split()[1])",
        failpoints::ASK
    );
    let line = |host: &str, port, source: &str, rule: &str| {
        (host.to_owned(), port, source.to_owned(), rule.to_owned(), 1)
    };
    let refused = |words: &[&str], script: &str| {
        let words = [words, &["--", "/usr/bin/python3", "-c", script]].concat();
        let (code, out, err) = end(&mut owner.run(&words));
        assert_eq!(code, Some(0), "{err}");
        assert!(!out.contains("200"), "{out}");
        let blocked = |event: LogEvent| match event {
            LogEvent::Connection {
                source,
                host,
                port,
                decision: ConnectionDecision::Blocked,
                rule,
                count,
                ..
            } => Some((host, port, format!("{source:?}"), rule, count)),
            _ => None,
        };
        let events = events_of_the_last_run(&owner).into_iter();
        let mut found: Vec<_> = events.filter_map(blocked).collect();
        found.sort();
        found
    };
    assert_eq!(
        refused(&[], &script),
        [
            line("other.example", 80, "Nono", "nono"),
            line("other.example", 443, "Nono", "nono"),
            line("shop.example", 80, "Filter", "plain-http"),
            line("shop.example", 8443, "Filter", "not-on-list"),
        ]
    );
    // In such a yard nono passes every name. The filter takes no `_`, so its own line has no name.
    let script = format!("{}\nprint(ask('a_b.example'))", failpoints::ASK);
    assert_eq!(
        refused(&["--live"], &script),
        [line("a_b.example", 443, "Filter", "unclear-request")]
    );
}

#[test]
fn a_listed_name_that_points_inside_is_refused() {
    if !failpoints::outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (host, lan, metadata) = ("host.example", "lan.example", "metadata.example");
    // The control: outside, the names lead to this computer and to a server in its network. Nobody
    // answers at the address that clouds use for the data of a machine, so only the name is read.
    TcpStream::connect((host, port)).unwrap();
    listener.accept().unwrap();
    TcpStream::connect((lan, 443)).unwrap();
    let addresses: Vec<_> = (metadata, 443).to_socket_addrs().unwrap().collect();
    assert_eq!(addresses, ["169.254.169.254:443".parse().unwrap()]);

    owner.rules(&format!(
        "allowed_servers = [\"shop.example\", \"{host}:{port}\", \"{lan}\", \"{metadata}\"]\n"
    ));
    let script = format!(
        "{}
for name, port in (('shop.example', 443), ('{host}', {port}), ('{lan}', 443), ('{metadata}', 443)):
    print(name, ask(name, port).split()[1])",
        failpoints::ASK
    );
    let (code, out, err) = end(&mut owner.run(&["--", "/usr/bin/python3", "-c", &script]));
    assert_eq!(code, Some(0), "{err}");
    // nono says 502 when the filter behind it refuses. The log has the reason.
    let wanted = format!("shop.example 200\n{host} 502\n{lan} 502\n{metadata} 502\n");
    assert_eq!(out, wanted, "{err}");
    // Nobody has come from the yard.
    listener.set_nonblocking(true).unwrap();
    let nobody = listener.accept().unwrap_err();
    assert_eq!(nobody.kind(), std::io::ErrorKind::WouldBlock);
    let events = events_of_the_last_run(&owner);
    let refused = "address-refused".to_owned();
    let refused = [(ConnectionDecision::Blocked, refused, [0, 0])];
    for (name, port) in [(host, port), (lan, 443), (metadata, 443)] {
        assert_eq!(logged(&events, name, port), refused, "{name}");
    }
    owner.nothing_is_left();
}

#[test]
fn a_page_over_plain_http_never_comes_into_the_yard() {
    if !failpoints::outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    // The control: outside, the server gives its page over plain HTTP on both ports.
    for port in [80, 8080] {
        let mut curl = Command::new("/usr/bin/curl");
        let page = format!("http://shop.example:{port}/page");
        let (_, out, err) = end(curl.args(["-sSf", "--max-time", "20", &page]));
        assert_eq!(out, "the page of shop.example\n", "{err}");
    }
    owner.rules("allowed_servers = [\"shop.example\", \"shop.example:8080\"]\n");
    // The first line is the control in the yard: the same page over HTTPS.
    let script = r#"
        ask() {
            way=$1; shift
            if curl -s --max-time 20 "$@" | grep -q 'the page of shop.example'
            then echo "$way: page"; else echo "$way: nothing"; fi
        }
        ask https -k https://shop.example/page
        for port in 80 8080; do
            page="http://shop.example:$port/page"
            ask "$port direct" --noproxy '*' --resolve "shop.example:$port:51.15.20.30" "$page"
            ask "$port proxy" -x "$HTTPS_PROXY" "$page"
            ask "$port tunnel" -p -x "$HTTPS_PROXY" "$page"
        done"#;
    let (code, out, err) = end(&mut owner.script(script));
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(
        out,
        "https: page\n80 direct: nothing\n80 proxy: nothing\n80 tunnel: nothing\n\
         8080 direct: nothing\n8080 proxy: nothing\n8080 tunnel: nothing\n",
        "{err}"
    );
    let events = events_of_the_last_run(&owner);
    let https = logged(&events, "shop.example", 443);
    assert!(https.iter().any(|(.., [sent, _])| *sent > 0), "{https:?}");
    // Port 8080 is on the list, and a server may speak first there. So the connection opens, and only
    // the plain words of HTTP are the reason why no byte goes through.
    let plain = logged(&events, "shop.example", 8080);
    let refused = |(decision, rule, _): &(ConnectionDecision, String, [u64; 2])| {
        *decision == ConnectionDecision::Blocked && rule == "plain-http"
    };
    assert!(plain.iter().any(refused), "{plain:?}");
    let http = [plain, logged(&events, "shop.example", 80)].concat();
    assert!(http.iter().all(|(.., bytes)| *bytes == [0, 0]), "{http:?}");
    owner.nothing_is_left();
}

#[test]
fn allowing_github_gives_no_login_and_a_login_in_the_yard_stops_the_start() {
    let Some(owner) = Owner::new() else { return };
    owner.rules("allowed_servers = [\"github.com\"]\n");
    // The owner has a login in a file and one in a variable. Both are false.
    let login = "machine github.com login a password planted-login\n";
    fs::write(owner.base.join(".netrc"), login).unwrap();
    let look = "env; cat ~/.netrc; echo looked";
    let (code, out, err) = end(owner.script(look).env("GITHUB_TOKEN", "planted-login"));
    assert_eq!(code, Some(0), "{err}");
    assert!(out.ends_with("looked\n"), "{out}");
    assert!(!out.contains("planted-login"), "{out}");
    assert!(!out.contains("GITHUB_TOKEN"), "{out}");

    // The agent puts a login into its own home.
    let write = "echo machine github.com login a password false > ~/.netrc";
    assert_eq!(end(&mut owner.script(write)).0, Some(0));
    // Sandyard looks for it at every start, also when GitHub is not on the list any more.
    for rules in ["allowed_servers = [\"github.com\"]\n", ""] {
        owner.rules(rules);
        let (code, out, err) = end(&mut owner.script("echo inside"));
        assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
        let refused = format!("{REFUSED}github-login-found\n");
        assert!(err.contains(&refused), "{err}");
    }
    // The control: without the login, it starts, also with GitHub on the list.
    owner.rules("allowed_servers = [\"github.com\"]\n");
    fs::remove_file(owner.home("yard-1").join(".netrc")).unwrap();
    let (code, out, err) = end(&mut owner.script("echo inside"));
    assert_eq!((code, &*out), (Some(0), "inside\n"), "{err}");
    owner.nothing_is_left();
}

// ---------------------------------------------------------------------------
// Sudden ends
// ---------------------------------------------------------------------------

/// A run that says "ready" and waits, its name, and where its output goes.
fn waiting(owner: &Owner) -> (Child, String, PathBuf) {
    let before = owner.runs().len();
    let (out, err) = (owner.base.join("out"), owner.base.join("err"));
    let mut command = owner.script("echo ready; sleep 600");
    command.stdout(File::create(&out).unwrap());
    let child = command.stderr(File::create(&err).unwrap()).spawn();
    failpoints::until("the command runs", Duration::from_secs(60), || {
        fs::read_to_string(&out).unwrap().contains("ready")
    });
    let runs = owner.runs();
    assert_eq!(runs.len(), before + 1);
    (child.unwrap(), runs.last().unwrap().clone(), err)
}

fn kill_supervisor(run: &str) {
    let pid: i32 = property(&unit(run), "MainPID").parse().unwrap();
    failpoints::kill(pid);
}

// ---------------------------------------------------------------------------
// The probes before a start, which run side by side
// ---------------------------------------------------------------------------

/// The live processes below this one, with the time at which each began.
fn below(pid: u32) -> Vec<(u32, String)> {
    let mut found = Vec::new();
    for task in fs::read_dir(format!("/proc/{pid}/task"))
        .into_iter()
        .flatten()
    {
        let children = fs::read_to_string(task.unwrap().path().join("children"));
        for child in children.unwrap_or_default().split_whitespace() {
            let child: u32 = child.parse().unwrap();
            found.extend(process(child).map(|(_, began)| (child, began)));
            found.extend(below(child));
        }
    }
    found
}

/// The state of a process and when it began.
fn process(pid: u32) -> Option<(String, String)> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let words: Vec<_> = stat.rsplit_once(") ")?.1.split(' ').collect();
    Some((words[0].into(), words[19].into()))
}

fn probe_services(launcher: u32) -> String {
    let mut list = std::process::Command::new("/usr/bin/systemctl");
    list.args(["--user", "list-units", "--all", "--plain", "--no-legend"]);
    list.args(["", "hold-"].map(|kind| format!("sandyard-probe:{kind}{launcher}-*")));
    let list = list.output().unwrap();
    assert!(list.status.success(), "{list:?}");
    String::from_utf8(list.stdout).unwrap()
}

/// No service, folder, process or yard of a start that got no further than its probes.
fn nothing_of_the_probes(owner: &Owner, launcher: u32, processes: &[(u32, String)]) {
    assert_eq!(probe_services(launcher), "");
    for folder in [format!("probe-{launcher}"), format!("probe-{launcher}-git")] {
        assert!(!owner.paths().runtime_dir.join(folder).exists());
    }
    for (pid, began) in processes {
        let now = process(*pid);
        assert!(now.is_none_or(|(_, other)| other != *began), "{pid}");
    }
    assert_eq!(owner.runs(), [""; 0]);
    let yards = owner.yards();
    assert!(yards.iter().all(|name| name == ".lock"), "{yards:?}");
    owner.nothing_is_left();
}

/// Starts a yard while these probes fail or hang. Returns how long it took and what was said.
fn refused_by_probes(owner: &Owner, plan: &str) -> (Duration, String) {
    fs::write(owner.base.join("fail"), plan).unwrap();
    let begin = Instant::now();
    let mut command = owner.script(MARK);
    let child = command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let child = child.spawn().unwrap();
    let launcher = child.id();
    let (code, out, err) = words(wait(child));
    let took = begin.elapsed();
    println!("{plan:?} took {took:?}: {err}");
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    nothing_of_the_probes(owner, launcher, &[]);
    (took, err)
}

#[test]
fn a_failed_probe_refuses_the_start_while_the_others_run() {
    let Some(owner) = Owner::new() else { return };
    let planted = "failed\n  Planted by a test.\n";
    for probe in ProbeKind::ALL_REQUIRED {
        let (_, err) = refused_by_probes(&owner, &format!("probe {probe} fails"));
        let said = format!("{REFUSED}{MISSING}{probe}. {probe}: {planted}");
        assert!(err.starts_with(&said), "{err}");
    }
    // The first one of the list is named first, and also when it is the last one to end.
    let [nono, limits] = [ProbeKind::Nono, ProbeKind::Limits];
    let both = format!("{REFUSED}{MISSING}{nono}, {limits}. {nono}: failed\n");
    for [first, second] in [["fails", "hangs"], ["hangs", "fails"], ["fails", "fails"]] {
        let plan = format!("probe {nono} {first}\nprobe {limits} {second}");
        let (_, err) = refused_by_probes(&owner, &plan);
        assert!(err.starts_with(&both), "{err}");
    }
    // The same for every two that run beside each other or share a service. `first` stands first in
    // the list, and the plan names it last.
    let [bubblewrap, git] = [ProbeKind::Bubblewrap, ProbeKind::Git];
    let [pixi, shared] = [ProbeKind::Pixi, ProbeKind::SharedLimit];
    for (first, second, how) in [
        (limits, shared, ["fails", "fails"]),
        (limits, shared, ["hangs", "fails"]),
        (limits, shared, ["fails", "hangs"]),
        (limits, shared, ["hangs", "hangs"]),
        (limits, git, ["hangs", "fails"]),
        (git, shared, ["hangs", "fails"]),
        (nono, git, ["hangs", "fails"]),
        (bubblewrap, git, ["fails", "hangs"]),
        (pixi, git, ["fails", "fails"]),
    ] {
        let plan = format!("probe {second} {}\nprobe {first} {}", how[1], how[0]);
        let (_, err) = refused_by_probes(&owner, &plan);
        let both = format!("{REFUSED}{MISSING}{first}, {second}. {first}: failed\n");
        assert!(err.starts_with(&both), "{plan}: {err}");
    }
    // Without a plan, the same yard starts.
    fs::remove_file(owner.base.join("fail")).unwrap();
    assert_eq!(end(&mut owner.script("true")).0, Some(0));
}

#[test]
fn a_probe_that_hangs_ends_at_its_own_time_limit() {
    let Some(owner) = Owner::new() else { return };
    for (probe, limit, said) in [
        (ProbeKind::Nono, 5, "The nono check timed out."),
        (
            ProbeKind::Limits,
            3,
            "No probe process in the main subgroup.",
        ),
        (
            ProbeKind::SharedLimit,
            3,
            "No probe process in the main subgroup.",
        ),
        (
            ProbeKind::Bubblewrap,
            10,
            "A yard did not end in time. It was stopped.",
        ),
        // The one for a stand-in. The real one is five minutes.
        (
            ProbeKind::Git,
            4,
            "`git wait` was stopped, because it passed the time limit of 4 seconds.",
        ),
    ] {
        let (took, err) = refused_by_probes(&owner, &format!("probe {probe} hangs"));
        let said = format!("{REFUSED}{MISSING}{probe}. {probe}: failed\n  {said}\n");
        // Both waits ran out, and neither may name a cause that only another failure has.
        let advice = match probe {
            ProbeKind::Git => "  Try again when the computer and its disk are less busy.",
            _ => "  Try again when the computer is less busy.",
        };
        assert!(err.starts_with(&format!("{said}{advice}")), "{err}");
        assert!(took >= Duration::from_secs(limit), "{took:?}");
    }
}

/// Each look is made, and not only its answer reported: here both expect another limit than the test
/// service and its slice really have.
#[test]
fn a_start_compares_the_limits_of_both_probes() {
    let Some(owner) = Owner::new() else { return };
    for (probe, said) in [
        (ProbeKind::Limits, " pids.max expected "),
        (ProbeKind::SharedLimit, "  Shared memory.max must be "),
    ] {
        let (_, err) = refused_by_probes(&owner, &format!("probe {probe} differs"));
        let failed = format!("{REFUSED}{MISSING}{probe}. {probe}: failed\n");
        assert!(err.starts_with(&failed) && err.contains(said), "{err}");
    }
}

/// A process that still sleeps for 60 seconds, as the stand-ins of these tests do.
fn sleeps((pid, _): &(u32, String)) -> bool {
    let line = fs::read(format!("/proc/{pid}/cmdline"));
    line.is_ok_and(|line| line == b"sleep\x0060\0")
}

/// loginctl can take five seconds, and its answer decides nothing. Neither a refusal nor the end of
/// the launcher waits for it. The signal goes only to the launcher, as from a service manager.
#[test]
fn a_question_about_the_logout_that_hangs_holds_nothing_up() {
    let Some(owner) = Owner::new() else { return };
    owner.program("loginctl", "#!/bin/sh\nexec sleep 60\n");
    let (took, err) = refused_by_probes(&owner, "own loginctl\nprobe git fails");
    let git = ProbeKind::Git;
    assert!(
        err.starts_with(&format!("{REFUSED}{MISSING}{git}. ")),
        "{err}"
    );
    assert!(took < Duration::from_secs(5), "{took:?}");

    // During the probes, and when only the question is still open.
    for (plan, later) in [
        ("own loginctl\nprobe limits hangs", 0),
        ("own loginctl", 1500),
    ] {
        fs::write(owner.base.join("fail"), plan).unwrap();
        let mut command = owner.script(MARK);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let launcher = child.id();
        let mut processes = Vec::new();
        failpoints::until("the question is open", Duration::from_secs(20), || {
            processes = below(launcher);
            processes.iter().any(sleeps)
        });
        std::thread::sleep(Duration::from_millis(later));
        // The control: the launcher still waits, and the question is not over.
        assert!(child.try_wait().unwrap().is_none());
        processes = below(launcher);
        assert!(processes.iter().any(sleeps), "{plan:?}");
        let begin = Instant::now();
        // SAFETY: nobody has waited for the launcher yet, so the number is still its own.
        assert_eq!(
            unsafe { libc::kill(launcher as i32, libc::SIGTERM) },
            0,
            "{plan:?}"
        );
        let ended = wait(child);
        let took = begin.elapsed();
        assert_eq!(ended.status.signal(), Some(libc::SIGTERM), "{ended:?}");
        assert!(took < Duration::from_secs(2), "{plan:?}: {took:?}");
        nothing_of_the_probes(&owner, launcher, &processes);
    }

    // Without a refusal, the owner is warned and the yard starts.
    fs::write(owner.base.join("fail"), "own loginctl").unwrap();
    owner.program("loginctl", "#!/bin/sh\necho Linger=no\n");
    let (code, _, err) = end(&mut owner.script("true"));
    assert_eq!(code, Some(0), "{err}");
    assert!(err.contains("loginctl enable-linger"), "{err}");
}

#[test]
fn ctrl_c_during_the_probes_leaves_nothing_behind() {
    let Some(owner) = Owner::new() else { return };
    for probe in [
        ProbeKind::Nono,
        ProbeKind::Limits,
        ProbeKind::SharedLimit,
        ProbeKind::Bubblewrap,
        ProbeKind::Git,
    ] {
        for signal in [libc::SIGINT, libc::SIGTERM] {
            fs::write(owner.base.join("fail"), format!("probe {probe} hangs")).unwrap();
            let mut command = owner.script(MARK);
            command.stdout(Stdio::piped()).stderr(Stdio::piped());
            let child = command.process_group(0).spawn().unwrap();
            let launcher = child.id();
            let mut processes = Vec::new();
            // The hanging one is in its middle: the stopped yard, or a service that stays.
            let mut seen = (String::new(), Instant::now());
            failpoints::until("the probe hangs", Duration::from_secs(20), || {
                if probe == ProbeKind::Git {
                    // The last program of the stand-in, below `timeout`, Git and a shell.
                    processes = below(launcher);
                    return processes.iter().any(sleeps);
                }
                if matches!(probe, ProbeKind::Nono | ProbeKind::Bubblewrap) {
                    processes = below(launcher);
                    let stopped =
                        |(pid, _): &(u32, String)| process(*pid).is_some_and(|p| p.0 == "T");
                    return processes.iter().any(stopped);
                }
                let now = probe_services(launcher);
                // Only a service that hangs is there for so long.
                let name = now.split_whitespace().next().unwrap_or_default().to_owned();
                if name != seen.0 {
                    seen = (name, Instant::now());
                }
                processes = below(launcher);
                now.contains(" running ") && seen.1.elapsed() > Duration::from_millis(400)
            });
            let begin = Instant::now();
            // As the terminal does it: to every process of the group.
            // SAFETY: the launcher leads this group, and nobody has waited for it yet.
            assert_eq!(unsafe { libc::kill(-(launcher as i32), signal) }, 0);
            let ended = wait(child);
            let took = begin.elapsed();
            println!("{probe}, signal {signal}: ended after {took:?}");
            assert_eq!(ended.status.signal(), Some(signal), "{ended:?}");
            assert!(took < Duration::from_secs(2), "{took:?}");
            nothing_of_the_probes(&owner, launcher, &processes);
        }
    }
}

/// The two probes of limits look at one service, also when neither gets an answer. A second one
/// would make every start longer.
#[test]
fn the_probes_of_the_limits_start_one_service() {
    let Some(owner) = Owner::new() else { return };
    let [limits, shared] = [ProbeKind::Limits, ProbeKind::SharedLimit];
    let plan = format!("probe {limits} hangs\nprobe {shared} hangs");
    fs::write(owner.base.join("fail"), plan).unwrap();
    let mut command = owner.script(MARK);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let launcher = child.id();
    let mut seen = BTreeSet::new();
    while child.try_wait().unwrap().is_none() {
        for line in probe_services(launcher).lines() {
            let name = line.split_whitespace().next().unwrap_or_default();
            // A start makes the other kind for a moment to keep the slice.
            if !name.contains(":hold-") {
                seen.insert(name.to_owned());
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let (code, _, err) = words(wait(child));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert_eq!(seen.len(), 1, "{seen:?}");
    nothing_of_the_probes(&owner, launcher, &[]);
}

/// The size of the kernel's table of open files, from the `status` of a process.
fn file_table(status: &str) -> u32 {
    let size = status.lines().find_map(|l| l.strip_prefix("FDSize:"));
    size.unwrap().trim().parse().unwrap()
}

/// With several threads, each start would wait for the kernel when the table grows (20 to 30 ms on
/// Debian 13). The table never shrinks, so its size later tells whether the room was made.
#[test]
fn the_supervisor_has_room_for_its_open_files_before_it_needs_it() {
    let Some(owner) = Owner::new() else { return };
    // An ordinary process begins with a small table. One file with a high number in its parent makes
    // it larger, and callers such as GitHub's runner leave files open. So the parent closes them.
    let ordinary = "import os, subprocess; os.closerange(3, 65536); \
                    subprocess.run(['/usr/bin/cat', '/proc/self/status'], check=True)";
    let ordinary = end(Command::new("/usr/bin/python3").args(["-c", ordinary]));
    assert_eq!(ordinary.0, Some(0), "{}", ordinary.2);
    assert!(file_table(&ordinary.1) < 256, "{}", ordinary.1);
    let (child, run, _) = waiting(&owner);
    let supervisor = property(&unit(&run), "MainPID");
    let status = fs::read_to_string(format!("/proc/{supervisor}/status")).unwrap();
    assert_eq!(file_table(&status), 256);
    let stop = end(owner.sandyard().args(["stop", "--run", &run]));
    assert_eq!(stop.0, Some(0), "{}", stop.2);
    wait(child);
    owner.nothing_is_left();
}

#[test]
fn a_killed_supervisor_leaves_a_reason_also_when_nobody_waited_for_it() {
    let Some(owner) = Owner::new() else { return };
    let reason = (EndReason::SupervisorError, None);

    let (child, first, err) = waiting(&owner);
    kill_supervisor(&first);
    assert_eq!(wait(child).status.code(), Some(REFUSAL_EXIT_CODE));
    let said = fs::read_to_string(err).unwrap();
    let because = "The yard was ended because of an error in Sandyard.\n";
    assert!(said.contains(because) && said.contains(&format!("sandyard log --run {first}")));
    assert_eq!(owner.end_in_log(&first), reason);
    owner.nothing_is_left();

    // Now the launcher is gone first. The next start writes the last line and cleans up.
    let (mut child, second, _) = waiting(&owner);
    child.kill().unwrap();
    child.wait().unwrap();
    kill_supervisor(&second);
    failpoints::until("the service has ended", failpoints::GONE, || {
        property(&unit(&second), "ActiveState") == "failed"
    });
    let log = owner.paths().logs_dir.join(format!("{second}.jsonl"));
    let events = read_run_log(&log).unwrap().events;
    assert!(!matches!(events.last(), Some(LogEvent::End { .. })));
    let (code, _, err) = end(&mut owner.script("exit 4"));
    assert_eq!(code, Some(4));
    // Only about the logout, on a computer where that ends the run.
    let mut warnings = err.lines().filter(|line| line.contains("warning"));
    assert!(warnings.all(|line| line.contains("enable-linger")), "{err}");
    assert_eq!(owner.end_in_log(&second), reason);
    assert_eq!(owner.yards(), ["yard-1"]);
    owner.nothing_is_left();

    // The same, but the owner stops the dead run before anything starts. `stop` lets the service go,
    // so it writes the last line too.
    let (mut child, third, _) = waiting(&owner);
    child.kill().unwrap();
    child.wait().unwrap();
    kill_supervisor(&third);
    failpoints::until("the service has ended", failpoints::GONE, || {
        property(&unit(&third), "ActiveState") == "failed"
    });
    let (code, _, err) = end(owner.sandyard().args(["stop", "--run", &third]));
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(owner.end_in_log(&third), reason);
    owner.nothing_is_left();
}

/// Its last line stands in the log, and its last message is not sent yet. systemd then only knows that it
/// was killed, or that this was for memory. The owner hears the end that `log` and `result` show.
#[test]
fn an_end_in_the_log_counts_also_when_the_supervisor_could_not_tell_it() {
    for for_memory in [false, true] {
        let Some(owner) = Owner::with_patience(120) else {
            return;
        };
        owner.fail("hold ClosingControl");
        let mut window = Window::new(30, 200);
        let mut launcher = window.start(&mut owner.script("echo ready; exit 3"));
        window.read_to("ready\r\n");
        owner.until_held();
        let run = owner.runs().pop().unwrap();
        let last = (EndReason::CommandExited, Some(3));
        assert_eq!(owner.end_in_log(&run), last);
        if for_memory {
            // The mark that systemd-oomd leaves.
            let group = property(&unit(&run), "ControlGroup");
            let group = CString::new(format!("/sys/fs/cgroup{group}")).unwrap();
            let (name, one) = (c"user.oomd_kill".as_ptr(), c"1".as_ptr().cast());
            // SAFETY: the two names end with a zero, and one byte is there to read.
            let set = unsafe { libc::setxattr(group.as_ptr(), name, one, 1, 0) };
            assert_eq!(set, 0, "{}", std::io::Error::last_os_error());
        }
        kill_supervisor(&run);
        window.read_to(
            "\r\nThe connection to the run broke before the run could tell its end. So a part of the \
             output may be missing, and this program ends with the exit code 1.\r\n\
             \r\nThe command has ended with the exit code 3.\r\n",
        );
        assert_eq!(launcher.end().code(), Some(REFUSAL_EXIT_CODE));
        assert!(!owner.hold_ran_out());
        assert_eq!(owner.end_in_log(&run), last);
        owner.nothing_is_left();
    }
}

#[test]
fn when_memory_runs_out_the_owner_hears_exactly_that() {
    if !failpoints::may_flood() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    let eat = "x = [bytearray(1 << 20) for _ in range(4096)]";
    let (code, _, err) = end(&mut owner.run(&["--", "/usr/bin/python3", "-c", eat]));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    let said = "\nThe yard was ended because memory ran out.\n";
    assert!(err.contains(said), "{err}");
    let run = owner.runs().pop().unwrap();
    let last = owner.end_in_log(&run);
    assert_eq!(last, (EndReason::MemoryLimitExceeded, None));
    owner.nothing_is_left();
}

/// What systemd knows of the service that looks at the yard for this launcher.
fn report_service(launcher: u32) -> String {
    property(&format!("sandyard-offline-{launcher}.service"), "LoadState")
}

/// That service has ended, and nothing of its work is left.
fn the_report_has_ended(owner: &Owner, launcher: u32) {
    assert_eq!(report_service(launcher), "not-found");
    let reviews = failpoints::names(&owner.paths().reviews_dir);
    assert!(reviews.is_empty(), "{reviews:?}");
    owner.nothing_is_left();
}

#[test]
fn a_report_that_fails_or_is_ended_says_so_and_leaves_nothing() {
    let Some(owner) = Owner::new() else { return };
    let (code, _, err) = end(&mut owner.script("exit 7"));
    assert_eq!(code, Some(7), "{err}");
    assert!(err.ends_with("\nNo new commits.\n"), "{err}");

    // Ctrl-C between the second and the third question.
    owner.fail("hold check 4");
    let mut window = Window::new(24, 80);
    let mut launcher = window.start(&mut owner.run(&["--", "/bin/sh", "-c", "exit 7"]));
    owner.until_held();
    let process = launcher.0.id();
    assert_eq!(report_service(process), "loaded");
    window.type_in("\x03");
    window.read_to("There is no short report. You have ended it.");
    assert_eq!(launcher.end().code(), Some(7));
    assert!(!owner.hold_ran_out());
    the_report_has_ended(&owner, process);
    fs::remove_file(owner.base.join("fail")).unwrap();

    // A question fails: for Git the copy is no repository any more.
    let child = owner
        .script("printf broken > .git/HEAD; exit 7")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let process = child.id();
    let (code, _, err) = words(wait(child));
    println!("{err}");
    assert_eq!(code, Some(7), "{err}");
    let said = "There is no short report. The offline yard could not export the agent's work \
                (status 128): ";
    assert!(err.contains(said), "{err}");
    assert!(!err.contains("No new commits"), "{err}");
    the_report_has_ended(&owner, process);
}

/// Puts the nono back that a test has moved aside, also when the test fails.
struct Back {
    aside: PathBuf,
    new: PathBuf,
    nono: PathBuf,
}

impl Back {
    fn after_moving(nono: &Path) -> Self {
        let aside = nono.with_file_name("nono.aside");
        // Else a test that was killed could cost the only right one. No `Back` exists yet, so
        // nothing is moved here.
        let left = aside.symlink_metadata().is_ok();
        assert!(!left, "Put {aside:?} back first.");
        let back = Self {
            aside,
            new: nono.with_file_name("nono.new"),
            nono: nono.into(),
        };
        fs::rename(nono, &back.aside).unwrap();
        back
    }
}

impl Drop for Back {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.new);
        let _ = fs::rename(&self.aside, &self.nono);
    }
}

/// On Ubuntu this exchanges the installed nono, so the workflow runs it alone and first gives the
/// folder to this user.
#[test]
#[ignore = "exchanges the installed nono"]
fn a_nono_that_is_exchanged_before_or_during_the_report_never_runs() {
    use std::{io::Write, os::unix::fs::FileExt, os::unix::fs::OpenOptionsExt};
    let Some(owner) = Owner::new() else { return };
    let installed = PathBuf::from("/usr/lib/sandyard/nono");
    let nono = match installed.exists() {
        true => installed,
        false => owner.base.join("bin/nono"),
    };
    let back = Back::after_moving(&nono);
    let right = fs::read(&back.aside).unwrap();
    let put = |content: &[u8]| {
        let new = &back.new;
        let mut file = File::options();
        let mut file = file
            .write(true)
            .create_new(true)
            .mode(0o755)
            .open(new)
            .unwrap();
        file.write_all(content).unwrap();
        drop(file);
        fs::rename(new, &nono).unwrap();
    };
    let another = b"#!/bin/sh\necho another program >&2\nexit 1\n";
    let refused =
        format!("There is no short report. {nono:?} is not nono 0.83.0: its checksum is ");
    let said = |child: Child| {
        let process = child.id();
        let (code, out, err) = words(wait(child));
        println!("{err}");
        assert_eq!(code, Some(7), "{err}");
        assert!(!format!("{out}{err}").contains("another program"), "{err}");
        the_report_has_ended(&owner, process);
        err
    };
    let start = |script: &str| {
        let mut command = owner.script(script);
        let command = command.stdout(Stdio::piped()).stderr(Stdio::piped());
        command.spawn().unwrap()
    };

    // The control. Then another file in its place before the service begins.
    put(&right);
    assert!(said(start("exit 7")).ends_with("\nNo new commits.\n"));
    let child = start("touch ~/begun; until test -e ~/done; do sleep 0.05; done; exit 7");
    let home = owner.home("yard-1");
    failpoints::until("the command runs", Duration::from_secs(60), || {
        home.join("begun").exists()
    });
    put(another);
    fs::write(home.join("done"), "").unwrap();
    let err = said(child);
    assert!(err.contains(&refused), "{err}");

    // Between the second and the third wall.
    let during = |change: &dyn Fn()| {
        put(&right);
        // Then the times of the file are old enough to count.
        std::thread::sleep(Duration::from_millis(2200));
        owner.fail("hold check 4");
        let child = start("exit 7");
        owner.until_held();
        change();
        owner.release();
        let err = said(child);
        assert!(!owner.hold_ran_out());
        err
    };
    let err = during(&|| put(another));
    assert!(err.contains(&refused), "{err}");
    let err = during(&|| {
        let time = fs::metadata(&nono).unwrap().modified().unwrap();
        let file = File::options().write(true).open(&nono).unwrap();
        file.write_all_at(b"?", right.len() as u64 - 1).unwrap();
        file.set_modified(time).unwrap();
    });
    assert!(err.contains(&refused), "{err}");
    // The same nono installed again.
    let err = during(&|| put(&right));
    assert!(err.ends_with("\nNo new commits.\n"), "{err}");
}

#[test]
fn delivered_history_of_admissions_survives_a_fresh_copy_for_warnings_only() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let admit = |bytes: &str| {
        fs::write(project.join("sample.txt"), bytes).unwrap();
        end(owner.sandyard().args(["admit", "sample.txt"]))
    };
    let run = |script: &str| {
        let (code, _, err) = end(&mut owner.script(script));
        assert_eq!(code, Some(0), "{err}");
        err
    };
    run("true");
    assert_eq!(admit("alpha").0, Some(0));
    run("cp sample.txt ~/first.txt");
    assert_eq!(admit("beta").0, Some(0));
    run("cp sample.txt ~/second.txt");
    git(&project, &["switch", "-qc", "next"]);
    let changed = run("test ! -e sample.txt");
    assert!(changed.contains("admit` again"), "{changed}");
    assert_eq!(admit("gamma").0, Some(0));
    let short = run(
        "cp ~/second.txt fixture.txt && cp ~/first.txt original.txt && \
         git add fixture.txt original.txt && git commit -qm Examples",
    );
    let (code, out, err) = end(owner.sandyard().args(["diff", "--json"]));
    assert_eq!(code, Some(0), "{err}");
    let report: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(report["admitted_total"], 2, "{out}");
    for name in ["fixture.txt", "original.txt"] {
        let warning = format!(r#""{name}" (same content as "sample.txt", 1 commit)"#);
        assert!(short.contains(&warning), "{short}");
        assert!(
            report["admitted"].as_array().unwrap().iter().any(|row| {
                row["path"] == name && row["same_as"] == serde_json::json!(["sample.txt"])
            }),
            "{out}"
        );
    }
    run("cp ~/second.txt sample.txt");
    let (code, _, err) = admit("delta");
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(err.contains("that the agent has changed"), "{err}");
    run("cmp ~/second.txt sample.txt");
    owner.nothing_is_left();
}

#[test]
fn an_earlier_admission_warns_but_cannot_authorize_replacement() {
    let Some(owner) = Owner::new() else { return };
    let sample = owner.base.join("project/sample.txt");
    let admit = || end(owner.sandyard().args(["admit", "sample.txt"]));
    let run = |script: &str| {
        let (code, _, err) = end(&mut owner.script(script));
        assert_eq!(code, Some(0), "{err}");
        err
    };
    run("true");
    fs::write(&sample, "one").unwrap();
    assert_eq!(admit().0, Some(0));
    run("cp sample.txt fixture.txt");
    fs::write(&sample, "two").unwrap();
    assert_eq!(admit().0, Some(0));
    let short = run(
        "printf ond > changed.txt && git add fixture.txt changed.txt && git commit -qm Examples",
    );
    let (code, out, err) = end(owner.sandyard().args(["diff", "--json"]));
    assert_eq!(code, Some(0), "{err}");
    let report: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(report["admitted_total"], 1, "{out}");
    let found = &report["admitted"][0];
    assert_eq!(found["path"], "fixture.txt");
    assert_eq!(found["same_as"], serde_json::json!(["sample.txt"]));
    let warning = r#""fixture.txt" (same content as "sample.txt", 1 commit)"#;
    assert!(short.contains(warning), "{short}");
    assert!(!short.contains(r#""changed.txt" (same content"#));

    // The agent puts the earlier bytes back by hand. Only the second admission counts here.
    run("cp fixture.txt sample.txt");
    let (code, _, err) = admit();
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(err.contains("that the agent has changed"), "{err}");
    run("cmp fixture.txt sample.txt");
    owner.nothing_is_left();
}

#[test]
fn a_damaged_admission_does_not_turn_a_clean_run_into_work() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    fs::write(project.join(".gitignore"), "sample.txt\n").unwrap();
    git(&project, &["add", ".gitignore"]);
    git(&project, &["commit", "-qm", "ignore the sample"]);
    fs::write(project.join("sample.txt"), "unchanged\n").unwrap();
    let run = || {
        let (code, _, err) = end(&mut owner.script("true"));
        assert_eq!(code, Some(0), "{err}");
        err
    };
    run();
    let (code, out, err) = end(owner.sandyard().args(["admit", "sample.txt"]));
    assert_eq!(code, Some(0), "{out}{err}");
    let yard = owner.paths().yards_dir.join("yard-1");
    let record = fs::read_dir(yard)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|ext| ext == "admitted"))
        .unwrap();
    let copy = record.with_extension("").join("sample.txt");
    let clean = || {
        let text = run();
        assert!(text.ends_with("\nNo new commits.\n"), "{text}");
        assert_eq!(fs::read_to_string(&copy).unwrap(), "unchanged\n");
    };
    clean();
    let valid = fs::read(&record).unwrap();
    fs::write(&record, b"{").unwrap();
    let warning = "Cannot use the admission record";
    let text = run();
    let warned = format!("{warning} {record:?}");
    assert!(text.contains(&warned), "{text}");
    let last = "No new commits. Sandyard could not check what other work remains.\n";
    assert!(text.ends_with(last), "{text}");
    assert!(!text.contains("Other work stays"), "{text}");
    assert!(!text.contains("says what it is"), "{text}");
    let (code, out, err) = end(owner.sandyard().args(["result", "--json"]));
    assert_eq!(code, Some(0), "{out}{err}");
    let result: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(result["data"]["commits"], 0);
    assert_eq!(
        result["data"].get("not_committed"),
        Some(&serde_json::Value::Null)
    );
    let (code, out, err) = end(owner.sandyard().arg("diff"));
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    assert!(err.contains(&warned), "{err}");
    assert!(err.contains("unsafe-folder"), "{err}");
    fs::write(&record, &valid).unwrap();
    let name = record.file_name().unwrap().to_str().unwrap();
    let earlier = record.with_file_name(format!(".{name}-{}", "0".repeat(64)));
    for contents in [b"{".as_slice(), &valid] {
        fs::copy(&record, &earlier).unwrap();
        fs::write(&earlier, contents).unwrap();
        let (code, out, err) = end(owner.sandyard().arg("diff"));
        assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
        assert!(err.contains(&format!("{warning} {earlier:?}")), "{err}");
        assert!(err.contains("earlier record"), "{err}");
        assert!(err.contains("may no longer warn"), "{err}");
        assert!(!err.contains("admit yours again"), "{err}");
        let text = run();
        assert!(text.contains(&format!("{warning} {earlier:?}")), "{text}");
        assert!(text.contains("may no longer warn"), "{text}");
        assert_eq!(fs::read(&earlier).unwrap(), contents);
        fs::remove_file(&earlier).unwrap();
    }
    clean();
    fs::write(&record, b"{").unwrap();
    let (code, out, err) = end(owner.sandyard().args(["delete", "--force"]));
    assert_eq!(code, Some(0), "{out}{err}");
    let text = format!("{out}{err}");
    assert!(text.contains(&warned), "{text}");
    assert!(
        text.contains("If the yard was deleted, these steps no longer apply"),
        "{text}"
    );
    assert!(!text.contains("First run the command again"), "{text}");
    assert!(!record.try_exists().unwrap());
    owner.nothing_is_left();
}

#[test]
fn admitted_files_warn_in_short_report_and_diff_and_still_land() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    fs::write(project.join(".gitignore"), ".env\n").unwrap();
    for words in [
        &["add", ".gitignore"][..],
        &[
            "-c",
            "user.name=a",
            "-c",
            "user.email=a@b",
            "commit",
            "-qm",
            "ignore env",
        ],
    ] {
        git(&project, words);
    }
    fs::write(project.join(".env"), "PLANTED_SECRET=1\n").unwrap();
    fs::write(project.join("kept.env"), "KEPT_SECRET=1\n").unwrap();

    // First run creates the yard copy; then admit `.env` and `kept.env`.
    let (code, _, err) = end(&mut owner.script("true"));
    assert_eq!(code, Some(0), "{err}");
    for name in [".env", "kept.env"] {
        let (code, out, err) = end(owner.sandyard().args(["admit", name]));
        assert_eq!(code, Some(0), "{name}: {out}{err}");
    }

    // Not admitted: no warning in the short report or in `diff`, and `land` works.
    let (code, _, err) =
        end(&mut owner.script("echo ok > app.txt && git add app.txt && git commit -qm ok"));
    assert_eq!(code, Some(0), "{err}");
    assert!(!err.contains("Files that you admitted"), "{err}");
    let (code, out, err) = end(owner.sandyard().arg("diff"));
    assert_eq!(code, Some(0), "{err}");
    assert!(!out.contains("Files that you admitted"), "{out}");
    let (code, out, err) = end(owner.sandyard().arg("land"));
    assert_eq!(code, Some(0), "{out}{err}");

    // Admitted file copied under another name, changed and committed under its own name, then
    // deleted in a later commit, plus `kept.env` committed and kept for landing, alongside a
    // build-script risk.
    let (code, _, err) = end(&mut owner.script(
        "cp .env moved.txt && echo changed > .env && git add -f .env kept.env moved.txt \
         && git commit -qm leak && git rm -q .env && git commit -qm hide \
         && echo 'fn main() {}' > build.rs && git add build.rs && git commit -qm build",
    ));
    assert_eq!(code, Some(0), "{err}");
    let expected = "Files that you admitted are in the agent's commits. After `land` they are in your history:\n  \".env\" (1 commit)\n  \"kept.env\" (1 commit)\n  \"moved.txt\" (same content as \".env\", 1 commit)\n";
    assert!(err.contains(expected), "{err}");
    assert!(
        err.find(expected).unwrap() < err.find("Risks\n").unwrap(),
        "{err}"
    );

    let (code, out, err) = end(owner.sandyard().arg("diff"));
    assert_eq!(code, Some(0), "{err}");
    assert!(out.starts_with(expected), "{out}");
    assert!(
        out.find(expected).unwrap() < out.find("Risks\n").unwrap(),
        "{out}"
    );

    // It is a warning, not a refusal: `land` still succeeds after `diff` has shown it (moving the
    // owner's untracked `kept.env` aside so Git does not overwrite it).
    fs::remove_file(project.join("kept.env")).unwrap();
    let (code, out, err) = end(owner.sandyard().arg("land"));
    assert_eq!(code, Some(0), "{out}{err}");
    assert_eq!(
        fs::read_to_string(project.join("moved.txt")).unwrap(),
        "PLANTED_SECRET=1\n"
    );
    assert_eq!(
        fs::read_to_string(project.join("kept.env")).unwrap(),
        "KEPT_SECRET=1\n"
    );

    // Damaged admission record: short report shows the refusal in place of the warning plus the
    // rest of the report; `diff` refuses with the same message and hint as `admit`, and `land`
    // refuses the unreviewed commit. Editing the already-landed `kept.env` to other content also
    // verifies that once the record is restored, an admitted name already in base gives no warning.
    let yard_dir = owner.paths().yards_dir.join("yard-1");
    let record = fs::read_dir(&yard_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|ext| ext == "admitted"))
        .unwrap();
    let valid = fs::read(&record).unwrap();
    fs::write(&record, b"{").unwrap();

    let (code, _, err) = end(&mut owner.script(
        "echo more >> app.txt && echo updated > kept.env && git add app.txt kept.env && git commit -qm more",
    ));
    assert_eq!(code, Some(0), "{err}");
    assert!(!err.contains(REFUSED), "{err}");
    let damaged_msg = "Cannot use the admission record";
    // Without the record nobody knows the agent's changes, so they are saved before it goes.
    let copy = record.with_extension("");
    let damaged_hint = format!(
        "If the copy {copy:?} still exists, check the admitted files, including ignored ones. \
         Save any edits outside the yard. Only if the record is still damaged, move it out of the yard."
    );
    let damaged_hint = damaged_hint.as_str();
    assert!(
        err.contains(damaged_msg) && err.contains(damaged_hint),
        "{err}"
    );
    assert!(
        err.find(damaged_msg).unwrap() < err.find("Risks\n").unwrap(),
        "{err}"
    );
    assert!(
        err.contains("Commits (1)\n") && err.contains("2 files changed\n"),
        "{err}"
    );

    let (code, out, err) = end(owner.sandyard().arg("diff"));
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    assert!(
        without_wait(&err).starts_with("sandyard: refused: unsafe-folder\n")
            && err.contains(damaged_msg)
            && err.contains(damaged_hint),
        "{err}"
    );

    let (code, out, err) = end(owner.sandyard().arg("land"));
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    assert!(err.contains("unreviewed-commit"), "{err}");

    // Restoring the record makes `diff` work again, and editing `kept.env` (now in base) gives no
    // admitted-file warning by name.
    fs::write(&record, &valid).unwrap();
    let (code, out, err) = end(owner.sandyard().arg("diff"));
    assert_eq!(code, Some(0), "{err}");
    assert!(out.starts_with("Risks\n"), "{out}");
    owner.nothing_is_left();
}

/// The owner's part of a path may lead over a link: a home that was moved to another disk, or
/// only `~/.local/state`. What Sandyard makes below it may not.
#[test]
fn whole_runs_work_behind_a_linked_home_and_a_linked_state_folder() {
    for linked in ["home", "state"] {
        let Some(owner) = Owner::new() else { return };
        let base = owner.base.clone();
        fs::create_dir(base.join(".local")).unwrap();
        let state = base.join(".local/state");
        let (home, runtime, project) = if linked == "home" {
            symlink(&base, base.join("via")).unwrap();
            (
                base.join("via"),
                base.join("via/runtime"),
                base.join("via/project"),
            )
        } else {
            fs::create_dir(base.join("moved")).unwrap();
            symlink(base.join("moved"), &state).unwrap();
            (base.clone(), base.join("runtime"), base.join("project"))
        };
        // The data and the state folder have their usual places below the home.
        let as_owner = |mut command: Command| {
            command
                .env("HOME", &home)
                .env("XDG_RUNTIME_DIR", &runtime)
                .env_remove("XDG_DATA_HOME")
                .env_remove("XDG_STATE_HOME")
                .current_dir(&project);
            command
        };
        let sandyard = |words: &[&str]| {
            let mut command = as_owner(owner.sandyard());
            end(command.args(words))
        };
        let run = |words: &[&str]| end(&mut as_owner(owner.run(words)));
        let (code, _, err) = run(&["--", "true"]);
        assert_eq!(code, Some(0), "{linked}: {err}");

        for words in [&["log"][..], &["log", "--follow"]] {
            let (code, out, err) = sandyard(words);
            assert_eq!(code, Some(0), "{linked} {words:?}: {err}");
            assert!(out.contains("yard yard-1"), "{linked} {words:?}: {out}");
        }
        let (code, out, err) = sandyard(&["ls"]);
        assert_eq!(code, Some(0), "{linked}: {err}");
        assert!(out.contains("yard-1"), "{linked}: {out}");
        let (code, _, err) = run(&["--rm", "--", "true"]);
        assert_eq!(code, Some(0), "{linked}: {err}");
        assert!(err.contains("Deleted the yard yard-2"), "{linked}: {err}");
        let own = base.join(if linked == "home" {
            ".local/state/sandyard"
        } else {
            "moved/sandyard"
        });
        // The note about that yard is gone with it, so no later command speaks of it.
        let notes = failpoints::names(&own.join("throwaway"));
        assert_eq!(notes, [""; 0], "{linked}");
        let (code, _, err) = run(&["--", "true"]);
        assert_eq!(code, Some(0), "{linked}: {err}");
        assert!(!err.contains("yard-2"), "{linked}: {err}");

        // A link where Sandyard has a folder of its own is followed by nobody. The place it
        // leads to holds no project, so nothing else would refuse.
        fs::create_dir(base.join("aside")).unwrap();
        for (name, options) in [("logs", &[][..]), ("throwaway", &["--rm"][..])] {
            let elsewhere = base.join("aside").join(name);
            fs::rename(own.join(name), &elsewhere).unwrap();
            symlink(&elsewhere, own.join(name)).unwrap();
            let before = failpoints::names(&elsewhere);
            let (code, _, err) = run(&[options, &["--", "true"]].concat());
            assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{linked} {name}: {err}");
            assert!(
                err.contains("refused: unsafe-folder\n") && err.contains("symbolic links"),
                "{linked} {name}: {err}"
            );
            if name == "logs" {
                let (code, out, err) = sandyard(&["log"]);
                assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{linked}: {out}");
                assert!(err.contains("refused: unsafe-folder\n"), "{linked}: {err}");
            }
            assert_eq!(failpoints::names(&elsewhere), before, "{linked} {name}");
            fs::remove_file(own.join(name)).unwrap();
            fs::rename(&elsewhere, own.join(name)).unwrap();
        }

        let (code, out, err) = sandyard(&["delete", "--force", "--yard", "yard-1"]);
        assert_eq!(code, Some(0), "{linked}: {out}{err}");
        let (code, out, err) = sandyard(&["ls"]);
        assert_eq!(code, Some(0), "{linked}: {err}");
        assert!(!out.contains("yard-1"), "{linked}: {out}");
        owner.nothing_is_left_soon();
    }
}

/// Starting an agent whose program leads into another Git project that has a yard prints a
/// warning on stderr at every start (including the second start), and still starts the yard.
/// Programs outside every project and programs in another Git project without yards stay silent.
#[test]
fn a_program_in_another_project_with_a_yard_warns_at_every_start() {
    let Some(owner) = Owner::new() else { return };
    let git_init = |dir: &Path| {
        fs::create_dir_all(dir).unwrap();
        let id = [
            "-c",
            "user.name=Owner",
            "-c",
            "user.email=owner@example.invalid",
        ];
        git(dir, &["init", "-q", "--template=", "-b", "main"]);
        git(
            dir,
            &[&id[..], &["commit", "-q", "--allow-empty", "-m", "first"]].concat(),
        );
    };
    let make_yard = |project: &Path, name: &str| {
        let identity = sandyard::yards::identify_project(project).unwrap();
        let id = YardId::new(name).unwrap();
        let (yard, lock) = sandyard::yards::acquire_yard(
            &owner.paths(),
            &identity,
            Some(PresetKind::Claude),
            Some(&id),
        )
        .unwrap();
        sandyard::yards::finalize_staging_yard(&yard).unwrap();
        drop(lock);
    };

    // Pre-create a signed-in yard for `project` so each `sandyard run claude` runs non-interactively.
    let _yard = owner.default_claude("echo ran; exit 0");

    let work = owner.base.join("work");
    let other = work.join("other");
    git_init(&other);
    make_yard(&other, "other-yard");

    let linked = owner.base.join("linked");
    git(
        &other,
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            linked.to_str().unwrap(),
        ],
    );

    let outer = owner.base.join("outer");
    let sub_origin = owner.base.join("sub-origin");
    git_init(&outer);
    git_init(&sub_origin);
    let id = [
        "-c",
        "user.name=Owner",
        "-c",
        "user.email=owner@example.invalid",
    ];
    git(
        &outer,
        &[
            &id[..],
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "-q",
                "add",
                sub_origin.to_str().unwrap(),
                "sub",
            ],
        ]
        .concat(),
    );
    git(&outer, &[&id[..], &["commit", "-q", "-m", "sub"]].concat());
    make_yard(&outer, "outer-yard");
    let sub = outer.join("sub");

    let quiet = owner.base.join("quiet");
    git_init(&quiet);

    let run_once = || end(&mut owner.run(&["claude", "--", "-p", "hi"]));
    let expected = |program: &Path, project: &Path, listed: Option<&Path>| {
        let mut text = format!(
            "sandyard: warning: Claude Code starts from {program:?}, which leads into your \
             project {project:?}. Agents work there too, and what you land there can change this \
             program for your yards.\nTo avoid that, install Claude Code outside your projects."
        );
        if let Some(dir) = listed {
            text += &format!(" If {dir:?} is in tool_dirs, take it out.");
        }
        text
    };

    // Control: program in `tools` (outside every project) starts without a warning.
    let (code, out, err) = run_once();
    assert_eq!((code, out.as_str()), (Some(0), "ran\n"), "{err}");
    assert!(!err.contains("leads into your project"), "{err}");

    // Another project without any yard also starts without a warning.
    let quiet_bin = quiet.join("bin");
    owner.program("quiet/bin/claude", "#!/bin/sh\necho ran\n");
    owner.rules(&format!("tool_dirs = [{quiet_bin:?}]\n"));
    let (code, out, err) = run_once();
    assert_eq!((code, out.as_str()), (Some(0), "ran\n"), "{err}");
    assert!(!err.contains("leads into your project"), "{err}");

    // 1. Direct program in `other`: warns on both first and second start.
    let other_bin = other.join("bin");
    let direct = owner.program("work/other/bin/claude", "#!/bin/sh\necho ran\n");
    owner.rules(&format!("tool_dirs = [{other_bin:?}]\n"));
    let want = expected(&direct, &other, Some(&other_bin));
    for attempt in ["first start", "second start"] {
        let (code, out, err) = run_once();
        assert_eq!((code, out.as_str()), (Some(0), "ran\n"), "{attempt}: {err}");
        assert!(
            err.contains(&want),
            "{attempt}:\nwant:\n{want}\ngot:\n{err}"
        );
    }

    // 2. Symlink from holding folder `work` into `other` (no `tool_dirs` removal sentence).
    let link = work.join("claude");
    symlink("other/bin/claude", &link).unwrap();
    owner.rules(&format!("tool_dirs = [{work:?}]\n"));
    let want = expected(&link, &other, None);
    let (code, out, err) = run_once();
    assert_eq!((code, out.as_str()), (Some(0), "ran\n"), "{err}");
    assert!(err.contains(&want), "want:\n{want}\ngot:\n{err}");
    assert!(!err.contains("is in tool_dirs, take it out."), "{err}");
    fs::remove_file(&link).unwrap();

    // 3. First script whose interpreter lies in `other`.
    let runner = owner.program("work/other/bin/run", "#!/bin/sh\necho ran\n");
    let script = owner.program("work/claude", &format!("#!{}\n", runner.display()));
    owner.rules(&format!("tool_dirs = [{work:?}, {other_bin:?}]\n"));
    let want = expected(&script, &other, Some(&other_bin));
    let (code, out, err) = run_once();
    assert_eq!((code, out.as_str()), (Some(0), "ran\n"), "{err}");
    assert!(err.contains(&want), "want:\n{want}\ngot:\n{err}");
    fs::remove_file(&script).unwrap();

    // 4. Linked worktree of `other`.
    let linked_bin = linked.join("bin");
    let in_linked = owner.program("linked/bin/claude", "#!/bin/sh\necho ran\n");
    owner.rules(&format!("tool_dirs = [{linked_bin:?}]\n"));
    let want = expected(&in_linked, &linked, Some(&linked_bin));
    let (code, out, err) = run_once();
    assert_eq!((code, out.as_str()), (Some(0), "ran\n"), "{err}");
    assert!(err.contains(&want), "want:\n{want}\ngot:\n{err}");

    // 5. Submodule inside `outer`.
    let sub_bin = sub.join("bin");
    let in_sub = owner.program("outer/sub/bin/claude", "#!/bin/sh\necho ran\n");
    owner.rules(&format!("tool_dirs = [{sub_bin:?}]\n"));
    let want = expected(&in_sub, &outer, Some(&sub_bin));
    let (code, out, err) = run_once();
    assert_eq!((code, out.as_str()), (Some(0), "ran\n"), "{err}");
    assert!(err.contains(&want), "want:\n{want}\ngot:\n{err}");

    owner.nothing_is_left();
}

/// Behind a second script or named as a full path on a `#!` line, a program in the start's own
/// project warns even at its very first start (before any yard exists) and still starts. A second
/// script whose interpreter exists only in the yard's own `~/env` is not refused and runs.
#[test]
fn chained_scripts_and_shebang_paths_warn_and_start_in_real_yards() {
    let Some(owner) = Owner::new() else { return };
    let work = owner.base.join("work");
    let shop = work.join("shop");
    fs::create_dir_all(&shop).unwrap();
    let id = [
        "-c",
        "user.name=Owner",
        "-c",
        "user.email=owner@example.invalid",
    ];
    git(&shop, &["init", "-q", "--template=", "-b", "main"]);
    git(
        &shop,
        &[&id[..], &["commit", "-q", "--allow-empty", "-m", "first"]].concat(),
    );
    helpers::owner::approve(&owner, &shop, sandyard::project_settings::Approval::Absent);

    let run_in_shop = |words: &[&str]| {
        let mut command = owner.sandyard();
        command
            .current_dir(&shop)
            .args([
                "run",
                "--memory",
                "512M",
                "--max-processes",
                "128",
                "--time-limit",
                "120s",
            ])
            .args(words);
        command
    };

    // 1. Very first start of `shop` (no yard exists yet): 2-script chain into `shop`.
    //    Signs in interactively so the yard is created and started.
    let s3 = owner.program(
        "work/shop/s3",
        r#"#!/bin/sh
echo 'agent: ready'
mkdir -p ~/.claude
echo '{"made-up":true}' > ~/.claude/.credentials.json
exit 0
"#,
    );
    let s2 = owner.program("work/s2", &format!("#!{}\n", s3.display()));
    let agent = owner.program("work/claude", &format!("#!{}\n", s2.display()));
    owner.rules(&format!("tool_dirs = [{work:?}]\n"));

    let want = format!(
        "sandyard: warning: Claude Code starts from {agent:?}, which leads into your project \
         {shop:?}. Agents work there too, and what you land there can change this program for \
         your yards."
    );
    let mut window = Window::new(50, 240);
    let mut launcher = window.start(&mut run_in_shop(&["claude"]));
    let shown = window.read_to("The command has ended.\r\n");
    assert_eq!(launcher.end().code(), Some(0), "{shown}");
    assert!(
        shown.contains("leads into your project") && shown.contains(&format!("{shop:?}")),
        "first start before any yard must warn:\n{shown}"
    );
    assert!(shown.contains("agent: ready"), "{shown}");

    // 2. Non-interactive start with `env -S` naming a full path inside `shop`.
    let helper_sh = shop.join("run.sh");
    helpers::write(&helper_sh, "echo from-env-s\n", 0o644);
    owner.program(
        "work/claude",
        &format!("#!/usr/bin/env -S sh {}\n", helper_sh.display()),
    );
    let (code, out, err) = end(&mut run_in_shop(&["claude", "--", "-p", "hi"]));
    assert_eq!((code, out.as_str()), (Some(0), "from-env-s\n"), "{err}");
    assert!(err.contains(&want), "want:\n{want}\ngot:\n{err}");

    // 3. Second script whose interpreter lives only in the yard's own `~/env/bin`.
    let yard_env_bin = owner.home("claude-1").join("env/bin");
    fs::create_dir_all(&yard_env_bin).unwrap();
    helpers::write(
        &yard_env_bin.join("yard-only-runner"),
        "#!/bin/sh\necho from-yard-env\n",
        0o755,
    );
    owner.program("work/s2", "#!/usr/bin/env yard-only-runner\n");
    owner.program("work/claude", &format!("#!{}\n", s2.display()));
    let (code, out, err) = end(&mut run_in_shop(&["claude", "--", "-p", "hi"]));
    assert_eq!((code, out.as_str()), (Some(0), "from-yard-env\n"), "{err}");
    assert!(!err.contains("leads into your project"), "{err}");

    owner.nothing_is_left();
}
