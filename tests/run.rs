//! `sandyard run` as the owner types it: the real program, the real service and whole yards, with
//! a script in the place of an agent.

mod helpers;

use helpers::{
    failpoints::{self, git, skipped},
    owner::{Owner, end, property, unit, wait, words},
    terminal::Window,
};
use sandyard::{log::read_run_log, types::*};
use std::{
    env,
    fs::{self, File},
    path::{Path, PathBuf},
    process::{Child, Stdio},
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
    owner.nothing_is_left();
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
        assert_eq!(message.contains("\r\ntool_dirs = ["), is_new, "{message}");
        assert_eq!(launcher.end().code(), Some(0));
    }
    owner.nothing_is_left();
}

/// What stands on a screen, without the spaces, because a full screen is drawn word by word.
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
    assert!(out.contains(&format!("Run {run}, yard yard-1")) && out.contains("stopped-by-owner"));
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
    let damaged_hint = "If the file is damaged, delete it.";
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
        err.starts_with("sandyard: refused: unsafe-folder\n")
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
