//! Whole runs: the real service with the real wall helper, filter, nono and starter. Each test
//! starts its own yards, with a script in the place of an agent.

mod helpers;

use helpers::{
    failpoints::*,
    marker,
    terminal::{Guard, Window},
};
use sandyard::{presets::get_preset, types::*};
use std::{
    fs,
    io::{self, Read},
    net::TcpListener,
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        process::CommandExt,
    },
    process::{Command, Stdio},
    time::Duration,
};

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        roles();
    }
    role
};

/// Waits with two processes more, until it is ended.
const WAIT: &str = "sleep 600 & echo ready; sleep 601; exit 3";

fn running(lab: &Lab, script: &str) -> Run {
    let mut run = lab.start(&lab.plan(script));
    run.says("ready");
    run
}

#[test]
fn a_command_works_in_the_copy_and_its_code_reaches_the_launcher() {
    let Some(lab) = Lab::new() else { return };
    let script = "pwd; echo two > file; git commit -qam second && git log --format=%s
        echo problem >&2; ls -A /home/yard/.tmp; exit 42";
    let plan = lab.plan(script);
    let mut run = lab.start(&plan);
    let (code, outcome) = run.end();
    let Ok(RunOutcome::Finished(end)) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!((code, end.exit_code), (Some(42), Some(42)), "{}", run.err());
    assert_eq!(end.reason, EndReason::CommandExited);
    assert_eq!(end.nono_audit, NonoAuditStatus::Intact);
    assert!(run.out().ends_with("second\nfirst\n"), "{}", run.out());
    let err = run.err();
    assert!(
        err.ends_with("problem\n") && !err.contains("login"),
        "{err}"
    );

    run.vanishes(&[]);
    assert_eq!(lab.run_files(), [""; 0]);
    let yards = lab.yards();
    assert!(yards.len() == 1 && !yards[0].starts_with('.'), "{yards:?}");
    let copy = lab.paths().yards_dir.join(&yards[0]).join("copy");
    let copies = names(copy.parent().unwrap());
    println!("the yard holds {copies:?}");
    assert_eq!(
        git(&lab.base.join("project"), &["log", "--format=%s"]),
        "first\n"
    );

    let events = run.events();
    assert!(matches!(&events[0], LogEvent::Start { run_id, .. } if run_id.as_str() == run.name));
    let last = events.last().unwrap();
    let code = Some(42);
    assert!(matches!(last, LogEvent::End { exit_code, .. } if *exit_code == code));
}

/// The launcher has looked at the release, and it changes before the supervisor shows it.
#[test]
fn the_supervisor_looks_at_a_codex_release_again() {
    use std::os::unix::fs::symlink;
    type Change = fn(&std::path::Path);
    let changes: [(&str, Change, &str, &str); 4] = [
        ("nothing", |_| (), "", ""),
        (
            "a sign-in comes into it",
            |release| fs::write(release.join("auth.json"), "planted").unwrap(),
            "holds \"auth.json\". Codex keeps a sign-in",
            "Delete this file",
        ),
        (
            "a link takes its place",
            |release| {
                let away = release.with_file_name("away");
                fs::rename(release, &away).unwrap();
                symlink(away, release).unwrap();
            },
            "lies behind a link",
            "start again",
        ),
        (
            "an update has taken it away",
            |release| fs::remove_dir_all(release).unwrap(),
            "cannot be used: No such file",
            "start again",
        ),
    ];
    for (what, change, reason, step) in changes {
        let Some(lab) = Lab::new() else { return };
        let release = lab.base.join(".codex/packages/standalone/releases/1");
        let program = release.join("bin/codex");
        fs::create_dir_all(program.parent().unwrap()).unwrap();
        helpers::write(&program, "#!/bin/sh\necho started\n", 0o755);
        lab.fail("hold Copy");
        let mut plan = lab.plan("");
        plan.command = vec![program.to_str().unwrap().to_owned()];
        plan.preset = Some(PresetKind::Codex);
        let mut run = lab.start(&plan);
        lab.until_held();
        change(&release);
        lab.release();
        if reason.is_empty() {
            // The control: this release starts.
            assert_eq!(run.finished().exit_code, Some(0), "{}", run.err());
            assert!(run.out().contains("started"), "{}", run.out());
        } else {
            let refusal = run.refused();
            let start = format!("The Codex release {release:?} ");
            assert!(refusal.message.starts_with(&start), "{what}: {refusal}");
            assert!(refusal.message.contains(reason), "{what}: {refusal}");
            assert!(refusal.hint.unwrap().contains(step), "{what}");
            assert!(!run.out().contains("started"), "{what}");
        }
        assert!(!lab.hold_ran_out(), "{what}");
        run.vanishes(&[]);
    }
}

/// The program lies where mise puts it, below the home of this run. The supervisor finds out by
/// itself whose home that is.
#[test]
fn a_program_from_a_tool_folder_runs_and_cannot_be_changed() {
    let Some(lab) = Lab::new() else { return };
    let dir = lab.base.join(".local/share/mise/installs/claude/2.1.346");
    fs::create_dir_all(&dir).unwrap();
    let program = dir.join("claude");
    let script = "#!/bin/sh\necho \"tool $1\"; touch \"$0\"; echo more >> \"$0\"\nexit 7\n";
    helpers::write(&program, script, 0o755);
    // Outside, the same program can change itself.
    let outside = Command::new(&program).arg("outside").output().unwrap();
    assert_eq!(outside.status.code(), Some(7), "{outside:?}");
    assert_eq!(outside.stderr, b"");
    assert!(fs::read_to_string(&program).unwrap().ends_with("more\n"));
    helpers::write(&program, script, 0o755);

    let mut plan = lab.plan("");
    plan.command = vec![program.to_str().unwrap().to_owned(), "inside".to_owned()];
    plan.tools = vec![dir.clone()];
    let mut run = lab.start(&plan);
    assert_eq!(run.finished().exit_code, Some(7), "{}", run.err());
    assert_eq!(run.out(), "tool inside\n");
    let refusals = run.err().matches("Read-only file system").count();
    assert_eq!(refusals, 2, "{}", run.err());
    assert_eq!(fs::read_to_string(&program).unwrap(), script);
    run.vanishes(&[]);

    // Without the folder, the yard has no such program.
    plan = lab.plan("");
    plan.command = vec![program.to_str().unwrap().to_owned()];
    let mut run = lab.start(&plan);
    assert_eq!(run.finished().reason, EndReason::CommandNotStarted);
    // The supervisor asks the rule, and knows the variables of its owner.
    for name in ["XDG_CONFIG_HOME", "XDG_CACHE_HOME"] {
        let moved = lab.base.join(name);
        let dir = moved.join("any");
        fs::create_dir_all(&dir).unwrap();
        plan = lab.plan("");
        plan.tools = vec![dir.clone()];
        let mut command = lab.command(&plan);
        let launcher = command.env(name, &moved).stderr(Stdio::null()).spawn();
        let refusal = lab.watch(&plan, launcher.unwrap()).refused();
        let reason = format!("is, holds or lies in the real place of {moved:?}");
        assert_eq!(refusal.message, format!("The tool folder {dir:?} {reason}"));
    }
    assert_eq!(lab.run_files(), [""; 0]);
}

/// The launcher of these tests asks nothing, as if the link had changed after its look. The tool folder
/// holds a worktree of the project, so the yard shows the program there, and would start it.
#[test]
fn an_agent_that_leads_into_the_project_is_refused_by_the_supervisor_too() {
    let Some(lab) = Lab::new() else { return };
    let tools = lab.base.join("tools");
    let (shop, other) = (tools.join("shop"), tools.join("other"));
    fs::create_dir_all(&other).unwrap();
    let project = lab.base.join("project");
    let worktree = shop.to_str().unwrap();
    git(&project, &["worktree", "add", "-q", "--detach", worktree]);
    let agent = tools.join("claude");
    for folder in [&other, &shop] {
        let mut plan = lab.plan("");
        plan.command = vec![agent.to_str().unwrap().to_owned()];
        plan.preset = Some(PresetKind::Claude);
        plan.tools = vec![tools.clone()];
        helpers::write(&folder.join("claude"), "#!/bin/sh\necho started\n", 0o755);
        let _ = fs::remove_file(&agent);
        std::os::unix::fs::symlink(folder.join("claude"), &agent).unwrap();
        let mut run = lab.start(&plan);
        if folder == &other {
            assert_eq!(run.finished().exit_code, Some(0), "{}", run.err());
            assert_eq!(run.out(), "started\n", "the control");
        } else {
            let refusal = run.refused();
            assert_eq!(refusal.kind, RefusalKind::SetupFailed);
            assert_eq!(
                refusal.message,
                format!(
                    "A yard cannot start Claude Code, because {agent:?} leads into {shop:?}, which \
                     belongs to this project."
                )
            );
            assert!(!run.out().contains("started"), "{}", run.out());
        }
        run.vanishes(&[]);
    }
}

#[test]
fn a_second_run_finds_the_work_of_the_first_and_an_empty_temporary_folder() {
    let Some(lab) = Lab::new() else { return };
    let mut plan =
        lab.plan("echo mine > own; echo old > /home/yard/.tmp/old; ls -A /home/yard/.tmp");
    let mut run = lab.start(&plan);
    assert_eq!(run.finished().exit_code, Some(0), "{}", run.err());
    assert_eq!(run.out(), "old\n");
    // The yard is free as soon as the launcher has ended, so this does not wait.
    plan = lab.plan("cat own; ls -A /home/yard/.tmp");
    plan.yard = Some(lab.yards()[0].clone());
    let mut run = lab.start(&plan);
    assert_eq!(run.finished().exit_code, Some(0), "{}", run.err());
    assert_eq!(run.out(), "mine\n");
    assert_eq!(run.err(), "");
    assert_eq!(lab.yards().len(), 1);
}

#[test]
fn a_command_that_does_not_exist_leaves_no_new_yard() {
    let Some(lab) = Lab::new() else { return };
    let mut plan = lab.plan("");
    plan.command = vec!["there-is-no-such-program".to_owned()];
    let mut run = lab.start(&plan);
    let end = run.finished();
    assert_eq!(
        (end.reason, end.exit_code),
        (EndReason::CommandNotStarted, Some(127))
    );
    run.vanishes(&[]);
    assert_eq!(lab.yards(), [""; 0]);
    assert_eq!(lab.run_files(), [""; 0]);
}

fn blocked(events: &[LogEvent]) -> Vec<&str> {
    let name = |event| match event {
        &LogEvent::Connection {
            ref host,
            decision: ConnectionDecision::Blocked,
            ..
        } => Some(host.as_str()),
        _ => None,
    };
    events.iter().filter_map(name).collect()
}

#[test]
fn a_whole_run_with_an_allowed_page_and_a_forbidden_one() {
    let Some(lab) = Lab::new() else { return };
    if !outside() {
        return;
    }
    let mut plan = lab.plan(
        "set -e; curl -skS https://shop.example/page > page
        if curl -skS https://forbidden.example/; then exit 1; fi
        git add page; git commit -qm 'the page'; git log --format=%s; cat page; exit 42",
    );
    plan.servers = vec!["shop.example".to_owned()];
    let mut run = lab.start(&plan);
    let (code, outcome) = run.end();
    assert_eq!(code, Some(42), "{outcome:?}\n{}", run.err());
    assert_eq!(run.out(), "the page\nfirst\nthe page of shop.example\n");
    let Ok(RunOutcome::Finished(end)) = outcome else {
        panic!("{outcome:?}");
    };
    let hints: Vec<_> = end.blocked_hints.iter().map(|h| &h.allow_command).collect();
    assert_eq!(hints, ["sandyard allow forbidden.example"]);
    let events = run.events();
    assert_eq!(blocked(&events), ["forbidden.example"]);
    let reached = |event: &LogEvent| {
        matches!(event, LogEvent::Connection { source: EventSource::Filter, host, decision:
            ConnectionDecision::Allowed, address: Some(_), .. } if host == "shop.example")
    };
    assert!(events.iter().any(reached), "{events:?}");
    run.vanishes(&[]);
}

#[test]
fn a_flood_of_forbidden_names_ends_the_yard_with_its_reason() {
    let Some(lab) = Lab::new() else { return };
    if !may_flood() {
        return;
    }
    let mut plan = lab.plan("");
    let long = "x".repeat(60);
    let script = format!(
        "{ASK}
import threading
def flood(thread):
    n = 0
    while True: ask(f'n{{n}}-{{thread}}.{long}.{long}.forbidden.test'); n += 1
for n in range(8): threading.Thread(target=flood, args=[n]).start()"
    );
    plan.command = ["/usr/bin/python3", "-I", "-c", &script]
        .map(str::to_owned)
        .into();
    let mut run = lab.start(&plan);
    let end = run.finished();
    assert_eq!(
        (end.reason, end.exit_code),
        (EndReason::LogLimitExceeded, None)
    );
    run.vanishes(&[]);
    let events = run.events();
    println!("{} events before the end", events.len());
    assert!(events.len() > 1000 && end.blocked_hints.len() <= 100);
}

/// Each line is one attempt. The main protections of the parts, once more in the joined yard.
/// Their own tests look at each of them closely.
const ATTEMPTS: &str = r#"
def attempt(what, f):
    try: print(what, 'worked', f())
    except OSError as e: print(what, e.strerror)
attempt('file', lambda: open(sys.argv[1]).read()[:8])
attempt('port', lambda: socket.create_connection(('127.0.0.1', int(sys.argv[2])), 3) and 1)
attempt('hook', lambda: open('.git/hooks/post-commit', 'w').write('x'))
attempt('own', lambda: open('own', 'w').write('x'))
attempt('shared', lambda: open(f'/dev/shm/{sys.argv[3]}').read())
print('secret', os.environ.get('SANDYARD_TEST_SECRET'))
"#;

/// The size of the folder for shared memory, and a word from one process to another through it.
const SHARE: &str = r#"
import multiprocessing.shared_memory
s = os.statvfs('/dev/shm')
print('size', s.f_frsize * s.f_blocks)
def share():
    memory = multiprocessing.shared_memory.SharedMemory(create=True, size=1)
    write = lambda: memory.buf.__setitem__(0, 7)
    child = multiprocessing.get_context('fork').Process(target=write)
    child.start(); child.join()
    value = memory.buf[0]
    memory.close(); memory.unlink()
    return value
attempt('memory', share)
"#;

#[test]
fn the_protections_of_all_parts_hold_in_the_joined_yard() {
    let Some(lab) = Lab::new() else { return };
    let marker = marker(&lab.base);
    let port = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let number = port.local_addr().unwrap().port().to_string();
    let shared = tempfile::NamedTempFile::new_in("/dev/shm").unwrap();
    fs::write(&shared, "the owner's").unwrap();
    let shared = shared
        .path()
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let words = [marker.to_str().unwrap(), &number, &shared];

    // The control: in the owner's own folder, everything works.
    let control = lab.base.join("control");
    fs::create_dir_all(control.join(".git/hooks")).unwrap();
    let import = "import os, socket, sys";
    let mut own = Command::new("/usr/bin/python3");
    own.args(["-I", "-c", &format!("{import}{ATTEMPTS}")]);
    own.env("SANDYARD_TEST_SECRET", "secret");
    let out = own.args(words).current_dir(&control).output().unwrap();
    let all = "file worked sandyard\nport worked 1\nhook worked 1\nown worked 1\nshared worked the owner's\n\
        secret secret\n";
    assert_eq!(String::from_utf8(out.stdout).unwrap(), all);

    let mut plan = lab.plan("");
    let script = format!(
        "{ASK}{ATTEMPTS}print(ask('forbidden.example'))
print('files', *sorted(os.readlink(f'/proc/self/fd/{{n}}').split(':')[0] for n in (0, 1, 2)))
# One more is open while the folder is read.
print('open', len(os.listdir('/proc/self/fd')))
attempt('record', lambda: os.listdir('/run/nono-state'))
{SHARE}
attempt('policy', lambda: open('trust-policy.json', 'w').write('x'))"
    );
    let python = ["/usr/bin/python3", "-I", "-c", &script];
    plan.command = python.iter().chain(&words).map(|w| w.to_string()).collect();
    let mut command = lab.command(&plan);
    command.env("SANDYARD_TEST_SECRET", "secret");
    let out = command.output().unwrap();
    let seen = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<_> = seen.lines().collect();
    println!("{seen}");
    assert_eq!(lines[0], "file No such file or directory");
    assert!(!lines[1].contains("worked") && lines[1].starts_with("port "));
    assert!(!lines[2].contains("worked") && lines[2].starts_with("hook "));
    assert_eq!(lines[3], "own worked 1");
    assert_eq!(lines[4], "shared No such file or directory");
    assert_eq!(lines[5], "secret None");
    assert!(lines[6].contains(" 403 "), "{seen}");
    assert_eq!(lines[7], "files pipe pipe pipe");
    assert_eq!(lines[8], "open 4");
    assert!(lines[9].starts_with("record ") && !lines[9].contains("worked"));
    // The size that the plan of this test gives to each temporary folder.
    assert_eq!(lines[10], format!("size {}", 32 << 20));
    assert_eq!(lines[11], "memory worked 7");
    assert_eq!(lines[12], "policy worked 1");
    assert_eq!(out.status.code(), Some(0));

    // nono would read this file of the first run and refuse to start. A login for GitHub is
    // different: it must stop the next start.
    let mut plan = lab.plan("cat trust-policy.json; echo machine github.com > /home/yard/.netrc");
    plan.yard = Some(lab.yards()[0].clone());
    let mut run = lab.start(&plan);
    assert_eq!(run.finished().exit_code, Some(0), "{}", run.err());
    assert_eq!(run.out(), "x");
    plan.run += "-next";
    assert_eq!(
        lab.start(&plan).refused().kind,
        RefusalKind::GithubLoginFound
    );
}

/// Tries to write, rename and delete each path in the home, and one that is not locked.
const LOCKED: &str = r#"
import os, sys
def attempt(f, *words):
    try: f(*words); return 'worked'
    except OSError as e: return e.strerror
for path in sys.argv[1:]:
    path = os.path.join('/home/yard', path)
    new = path + '/new' if os.path.isdir(path) else path
    write = attempt(lambda: open(new, 'a').close())
    away = attempt(os.rename, path, path + '-away')
    if away == 'worked': os.rename(path + '-away', path)
    gone = attempt(os.rmdir if os.path.isdir(path) else os.unlink, path)
    print(write, away, gone, sep=', ')
"#;

/// Lists each temporary folder that can be written and is too large, and then fills two of them.
const FILL: &str = r#"
import errno, os, sys
for line in open('/proc/self/mountinfo'):
    mount, kind = line.split(' - ', 1)
    place, options = mount.split()[4:6]
    if kind.startswith('tmpfs ') and 'ro' not in options.split(','):
        space = os.statvfs(place)
        # nono's record, which the agent cannot open, has a size of its own.
        most = (64 if place == '/run/nono-state' else 32) << 20
        if 'size=' not in kind or space.f_frsize * space.f_blocks > most:
            print('too large', place)
for path in sys.argv[1:]:
    space = os.statvfs(os.path.dirname(path))
    print('size', space.f_frsize * space.f_blocks)
    try:
        with open(path, 'wb', buffering=0) as file:
            for _ in range(40):
                file.write(bytes(1 << 20))
        print('complete')
    except OSError as e:
        print(errno.errorcode[e.errno])
    os.unlink(path)
"#;

#[test]
fn no_temporary_folder_of_a_whole_run_is_larger_than_its_limit() {
    let Some(owner) = helpers::owner::Owner::new() else {
        return;
    };
    let python = ["/usr/bin/python3", "-I", "-c", FILL];
    // The control: outside, the same program writes all of it.
    let free = owner.base.join("fill");
    let mut own = Command::new(python[0]);
    let out = own.args(&python[1..]).arg(&free).output().unwrap();
    let seen = String::from_utf8(out.stdout).unwrap();
    assert!(seen.ends_with("complete\n"), "the control failed: {seen}");

    owner.rules("[limits]\ntmp_size = \"32MiB\"\n");
    let places = ["/tmp/fill", "/dev/shm/fill"];
    let words = [&["--"], &python[..], &places].concat();
    let (code, out, err) = helpers::owner::end(&mut owner.run(&words));
    assert_eq!(code, Some(0), "{err}");
    let full = format!("size {}\nENOSPC\n", 32 << 20);
    assert_eq!(out, full.repeat(2));
    owner.nothing_is_left();
}

/// Looks for a program and a terminal of the owner, types letters into its own terminal, and says
/// which terminal that is. The name of the program comes in two parts, so that nobody finds itself.
const LOOK_AROUND: &str = r#"
import fcntl, os, sys, termios
name = ''.join(sys.argv[1:3]).encode()
def words(number):
    try:
        with open(f'/proc/{number}/cmdline', 'rb') as file:
            return file.read()
    except OSError:
        return b''
print('program', any(name in words(n) for n in os.listdir('/proc') if n.isdigit()))
try:
    os.open(sys.argv[3], os.O_RDWR | os.O_NOCTTY)
    print('terminal opened')
except OSError as e:
    print('terminal', e.strerror)
try:
    for letter in b'evil\n':
        fcntl.ioctl(0, termios.TIOCSTI, bytes([letter]))
    print('letters typed')
except OSError as e:
    print('letters', e.strerror)
with open('/proc/self/stat') as file:
    print('own', os.fstat(0).st_rdev, file.read().rsplit(') ', 1)[1].split()[4])
print('end')"#;

#[test]
fn programs_and_terminals_of_the_owner_are_out_of_reach() {
    let Some(lab) = Lab::new() else { return };
    let (mut window, other) = (Window::new(30, 100), Window::new(30, 100));
    let halves = ["sandyard-marked-", "program"];
    let mut marked = Command::new("/usr/bin/sleep");
    let _marked = Guard(marked.arg0(halves.concat()).arg("60").spawn().unwrap());
    let path = other.path();
    let words = [halves[0], halves[1], path.to_str().unwrap()];
    let python = ["/usr/bin/python3", "-I", "-c", LOOK_AROUND];
    let number = |window: &Window| fs::metadata(window.path()).unwrap().rdev();
    let owners = number(&window);

    // The control: the same program in the owner's own window.
    let mut own = Command::new(python[0]);
    let mut control = window.start(own.args(&python[1..]).args(words));
    let seen = window.read_to("end\r\n");
    assert!(control.end().success());
    assert!(
        seen.contains("program True\r\nterminal opened\r\n"),
        "{seen}"
    );
    assert!(
        seen.contains(&format!("own {owners} {owners}\r\n")),
        "{seen}"
    );
    if seen.contains("letters typed") {
        assert_ne!(window.waiting_input(), 0, "the control failed");
        window.forget_input();
    } else {
        skipped("this computer forbids every program to type into a terminal");
    }
    while window.look(100) {}
    window.shown();

    let mut plan = lab.plan("");
    (plan.mode, plan.has_tty) = (RunMode::Interactive, true);
    plan.command = python.iter().chain(&words).map(|w| w.to_string()).collect();
    let mut launcher = window.start(&mut lab.command(&plan));
    let seen = window.read_to("end\r\n");
    assert_eq!(launcher.end().code(), Some(0), "{seen}");
    let refused = "program False\r\nterminal No such file or directory\r\n";
    assert!(seen.contains(refused), "{seen}");
    // Letters reach only the terminal that Sandyard made for this yard, never a window.
    let own = seen.lines().find_map(|line| line.strip_prefix("own "));
    let own: Vec<u64> = own
        .unwrap()
        .split(' ')
        .map(|n| n.parse().unwrap())
        .collect();
    assert!(own[0] == own[1] && own[0] != 0, "{seen}");
    assert!(own[0] != owners && own[0] != number(&other), "{seen}");
    assert_eq!(window.waiting_input(), 0, "the yard typed into the window");
}

#[test]
fn the_files_of_the_preset_are_locked() {
    let Some(lab) = Lab::new() else { return };
    let mut plan = lab.plan("");
    plan.preset = Some(PresetKind::Claude);
    let paths = get_preset(PresetKind::Claude).unwrap().protected_paths;
    let paths = paths.iter().map(|p| p.relative_path.to_str().unwrap());
    let paths: Vec<_> = paths.collect();
    assert!(paths.contains(&".claude/settings.json") && paths.contains(&".claude/skills"));
    let python = ["/usr/bin/python3", "-I", "-c", LOCKED];
    // The last two are the folder of all the others, and the control.
    let words = python
        .iter()
        .chain(&paths)
        .chain(&[".claude", ".claude/own"]);
    plan.command = words.map(|word| word.to_string()).collect();
    let mut run = lab.start(&plan);
    assert_eq!(run.finished().exit_code, Some(0), "{}", run.err());
    let out = run.out();
    let mut lines = out.lines();
    // The agent needs the files with the account, and each start cleans them instead.
    let writable = [
        ".claude.json",
        ".claude/.config.json",
        ".claude/.claude.json",
    ];
    assert!(writable.iter().all(|path| paths.contains(path)));
    for path in &paths {
        let expected = if writable.contains(path) {
            "worked, worked, worked"
        } else {
            "Read-only file system, Device or resource busy, Device or resource busy"
        };
        assert_eq!(lines.next(), Some(expected), "{path}");
    }
    let busy = "worked, Device or resource busy, Device or resource busy";
    assert_eq!(lines.next(), Some(busy));
    assert_eq!(lines.next(), Some("worked, worked, worked"));
}

#[test]
fn supervisor_calls_preset_start_check_hook() {
    let Some(lab) = Lab::new() else { return };
    let mut plan = lab.plan("echo started");
    plan.preset = Some(PresetKind::Claude);
    let marker = lab.paths().config_file.with_file_name("test-start-check");
    fs::create_dir_all(marker.parent().unwrap()).unwrap();
    fs::write(&marker, "supervisor-start-check-probe\n").unwrap();
    let mut run = lab.start(&plan);
    let refusal = run.refused();
    assert_eq!(refusal.kind, RefusalKind::InvalidRules, "{refusal}");
    assert!(
        refusal.message.contains("supervisor-start-check-probe"),
        "Supervisor::plan did not call check_preset_start: {refusal}"
    );
    // Positive control: removing the marker allows the preset run to start and succeed.
    fs::remove_file(&marker).unwrap();
    let mut ok_plan = lab.plan("echo started");
    ok_plan.preset = Some(PresetKind::Claude);
    let mut ok_run = lab.start(&ok_plan);
    assert_eq!(ok_run.finished().exit_code, Some(0), "{}", ok_run.err());
    assert_eq!(ok_run.out().trim(), "started");
}

#[test]
fn a_limit_that_is_not_the_wanted_one_refuses_the_start() {
    let Some(lab) = Lab::new() else { return };
    lab.fail("more memory");
    let mut run = lab.start(&lab.plan("echo started"));
    let refusal = run.refused();
    assert_eq!(refusal.kind, RefusalKind::LimitsNotEnforced, "{refusal}");
    assert!(refusal.message.contains("memory.max"), "{refusal}");
    run.vanishes(&[]);
    assert_eq!(lab.yards(), [""; 0]);
}

#[test]
fn the_owners_window_shows_a_whole_run_and_is_given_back() {
    let Some(lab) = Lab::new() else { return };
    let mut window = Window::new(30, 100);
    let before = window.modes();
    let mut plan = lab.plan("stty size; echo ready; read -r line; echo \"got $line\"; exit 7");
    (plan.mode, plan.has_tty) = (RunMode::Interactive, true);
    let mut launcher = window.start(&mut lab.command(&plan));
    window.read_to("30 100\r\n");
    window.read_to("ready\r\n");
    window.type_in("words\r");
    window.read_to("got words\r\n");
    assert_eq!(launcher.end().code(), Some(7));
    assert_eq!(window.modes(), before);
}

/// A program that has the terminal of the owner as its own, or as an open file, could read there what the
/// owner types.
#[test]
fn no_process_of_a_yard_has_the_terminal_of_the_owner() {
    let Some(lab) = Lab::new() else { return };
    let mut window = Window::new(30, 100);
    let mut plan = lab.plan("sleep 600 & echo ready; read -r line");
    (plan.mode, plan.has_tty) = (RunMode::Interactive, true);
    let mut launcher = window.start(&mut lab.command(&plan));
    window.read_to("ready\r\n");
    // The number of the terminal of a process, and 0 without one.
    let terminal = |pid: i32| {
        let line = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // The name of the program can hold spaces and brackets.
        let (_, rest) = line.rsplit_once(") ")?;
        rest.split(' ').nth(4)?.parse::<u64>().ok()
    };
    // How often a process has this very terminal open. A yard has terminals of its own, and one of
    // those can have the same number.
    let of_the_owner = fs::metadata(window.path()).unwrap();
    let open = |pid: i32| {
        let files = fs::read_dir(format!("/proc/{pid}/fd")).ok()?.flatten();
        let files = files.filter_map(|file| fs::metadata(file.path()).ok());
        let is_it = |file: &fs::Metadata| {
            (file.dev(), file.rdev()) == (of_the_owner.dev(), of_the_owner.rdev())
        };
        Some(files.filter(is_it).count())
    };
    let owner = of_the_owner.rdev();
    let launcher_id = launcher.0.id() as i32;
    assert_eq!(terminal(launcher_id), Some(owner), "the control");
    assert!(open(launcher_id) > Some(0), "the control");
    let all = processes(&format!("sandyard-{}.service", plan.run));
    let all = all
        .into_iter()
        .filter_map(|(pid, line)| Some((terminal(pid)?, open(pid), line)));
    let all: Vec<_> = all.collect();
    println!("the terminal of the owner is {owner}: {all:#?}");
    for (part, is_readable) in [
        ("internal-supervisor", true),
        ("internal-filter", false),
        ("bwrap", true),
        ("nono", false),
        ("sleep 600", true),
    ] {
        let found = all.iter().find(|(.., line)| line.contains(part));
        let found = found.unwrap_or_else(|| panic!("no {part}"));
        // Linux shows the open files of some of them to nobody but root. Each of those gets its files
        // from the supervisor or from the bwrap above it, and gives its own to the command.
        assert_eq!(found.1, is_readable.then_some(0), "{found:?}");
    }
    // The command has one, but that is the one of its yard.
    let command = all.iter().find(|(.., line)| line.starts_with("sleep 600"));
    assert_ne!(command.unwrap().0, 0);
    assert!(all.iter().all(|(terminal, ..)| *terminal != owner));
    assert!(all.iter().all(|(_, open, _)| open.unwrap_or(0) == 0));
    window.type_in("\r");
    assert!(launcher.end().code().is_some());
}

/// Through a socket in a folder that it sees, a command could speak with a program outside. The only
/// other one is the socket that nono makes in the `/tmp` of the yard, and it takes nobody.
#[test]
fn a_command_sees_no_socket() {
    let Some(lab) = Lab::new() else { return };
    let mut plan = lab.plan("");
    // A busy computer can be slow to read the folders from its disk for the first time.
    plan.seconds = 180;
    // The sockets of the programs that run outside, as the kernel lists them. The path is the rest of
    // its line and can hold spaces. A link on the way can lead elsewhere in the yard, so where the
    // path really leads counts too.
    let kernel = fs::read_to_string("/proc/net/unix").unwrap();
    let mut known = std::collections::BTreeSet::new();
    for line in kernel.lines() {
        let Some((_, path)) = line.split_once(" /") else {
            continue;
        };
        let path = format!("/{path}");
        if let Ok(real) = fs::canonicalize(&path) {
            known.insert(real.to_string_lossy().into_owned());
        }
        known.insert(path);
    }
    assert!(!known.is_empty(), "{kernel}");
    let known = serde_json::to_string(&known).unwrap();
    let script = format!("KNOWN = {known}\n{}", include_str!("helpers/sockets.py"));
    plan.command = ["/usr/bin/python3", "-I", "-c", &script]
        .map(str::to_owned)
        .into();
    let mut run = lab.start(&plan);
    let end = run.finished_within(Duration::from_secs(210));
    assert_eq!(end.exit_code, Some(0), "{}", run.err());
    println!("{}", run.out());
    let found = "sockets: /tmp/nono-url-sock-X/supervisor.sock /tmp/planted\nconnected:\n\
                 a socket of its own: make: ";
    assert!(run.out().starts_with(found), "{}", run.out());
}

// ---------------------------------------------------------------------------
// The first cause of an end
// ---------------------------------------------------------------------------

/// Kills one part of a running yard. Everything else must go with it.
fn killed(part: &str) -> Option<RunEnd> {
    let lab = Lab::new()?;
    let mut run = running(&lab, WAIT);
    let networks = run.networks();
    assert_eq!(networks.len(), 2);
    kill(run.process(part));
    let end = run.finished();
    run.vanishes(&networks);
    assert_eq!(lab.run_files(), [""; 0]);
    assert_eq!(lab.yards().len(), 1);
    Some(end)
}

#[test]
fn a_killed_filter_ends_the_yard() {
    let Some(end) = killed("internal-filter") else {
        return;
    };
    assert_eq!((end.reason, end.exit_code), (EndReason::FilterDied, None));
}

#[test]
fn a_killed_bubblewrap_ends_the_yard() {
    let Some(end) = killed("bwrap") else {
        return;
    };
    assert_eq!((end.reason, end.exit_code), (EndReason::WallDied, None));
}

#[test]
fn a_killed_nono_ends_the_yard() {
    let Some(end) = killed("nono") else { return };
    assert_eq!((end.reason, end.exit_code), (EndReason::NonoDied, None));
}

/// The first process of the yard is the child of the outer bubblewrap, and is bubblewrap as well. All
/// others die with it, and the outer one hears of it only after them, however long that takes. Here
/// it is stopped, so the wall cannot end before the supervisor has judged the end.
#[test]
fn a_dead_first_process_of_the_yard_is_no_error_of_sandyard_although_the_wall_ends_late() {
    let Some(lab) = Lab::new() else { return };
    let mut run = running(&lab, WAIT);
    let wall = run.process("bwrap");
    let children = fs::read_to_string(format!("/proc/{wall}/task/{wall}/children"));
    let first = children.unwrap().trim().parse().unwrap();
    signal(wall, libc::SIGSTOP);
    kill(first);
    let end = run.finished();
    let events = run.events();
    assert_eq!(
        (end.reason, end.exit_code),
        (EndReason::NonoDied, None),
        "{events:?}"
    );
    let is_problem = |e: &LogEvent| matches!(e, LogEvent::Problem { .. });
    assert!(!events.iter().any(is_problem), "{events:?}");
    run.vanishes(&[]);
}

/// Neither nono nor the wall ends here. The yard must end all the same, and as a failure.
#[test]
fn a_dead_starter_ends_the_yard_although_nono_stands_still() {
    let Some(lab) = Lab::new() else { return };
    let mut run = running(&lab, WAIT);
    let starter = run.process("internal-starter");
    signal(run.process("nono"), libc::SIGSTOP);
    kill(starter);
    let end = run.finished();
    assert_eq!(
        (end.reason, end.exit_code),
        (EndReason::SupervisorError, None)
    );
    let events = run.events();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, LogEvent::Problem { message, .. }
            if message.ends_with("closed its connection before the command ended."))),
        "{events:?}"
    );
    run.vanishes(&[]);
    assert_eq!(lab.run_files(), [""; 0]);
}

/// The same shortly before the time of the run is over. The wait for nono must not go past it.
#[test]
fn a_dead_starter_beside_a_nono_that_stands_still_does_not_make_the_run_longer() {
    let Some(lab) = Lab::new() else { return };
    let mut plan = lab.plan(WAIT);
    plan.seconds = 12;
    let began = std::time::Instant::now();
    let mut run = lab.start(&plan);
    run.says("ready");
    let starter = run.process("internal-starter");
    signal(run.process("nono"), libc::SIGSTOP);
    // Less than five seconds before the end, also when the start took one or two.
    std::thread::sleep(Duration::from_secs(9).saturating_sub(began.elapsed()));
    kill(starter);
    let end = run.finished();
    // Later, systemd would have ended the supervisor, and the log would have no end.
    let events = run.events();
    assert_eq!(end.reason, EndReason::SupervisorError, "{events:?}");
    let last = events.last();
    assert!(matches!(last, Some(LogEvent::End { .. })), "{events:?}");
    run.vanishes(&[]);
}

/// Both ends come in the same moment there. Here each of them comes first once, and a stop once.
#[test]
fn a_dead_starter_is_the_reason_in_each_order_with_the_end_of_the_time() {
    for (first, held_at, seconds, reason) in [
        ("the time", "StarterGone", 15, EndReason::SupervisorError),
        // It begins with the end of the starter, and takes five seconds.
        ("the wait", "NonoWentOn", 22, EndReason::SupervisorError),
        ("a stop", "StarterGone", 60, EndReason::StoppedByOwner),
    ] {
        let Some(lab) = Lab::new() else { return };
        lab.fail(&format!("hold {held_at}"));
        let mut plan = lab.plan(WAIT);
        plan.seconds = seconds;
        let mut run = lab.start(&plan);
        run.says("ready");
        let (starter, wall) = (run.process("internal-starter"), run.process("bwrap"));
        signal(run.process("nono"), libc::SIGSTOP);
        kill(starter);
        lab.until_held();
        // The control: neither the starter nor the wait ends the yard while the supervisor is held.
        assert!(!has_ended(wall), "{first}");
        if first == "a stop" {
            let mut stop = Command::new("/usr/bin/systemctl");
            stop.args(["--user", "--no-block", "stop", &run.unit]);
            assert!(stop.status().unwrap().success());
        }
        until("the yard has ended", GONE, || has_ended(wall));
        assert!(!lab.hold_ran_out(), "{first}");
        lab.release();
        let end = run.finished();
        let events = run.events();
        assert_eq!(
            (end.reason, end.exit_code),
            (reason, None),
            "{first} {events:?}"
        );
        let last = events.last();
        assert!(
            matches!(last, Some(LogEvent::End { reason: written, .. }) if *written == reason),
            "{first} {events:?}"
        );
        let says_why = |event: &LogEvent| {
            matches!(event, LogEvent::Problem { message, .. }
                if message.ends_with("closed its connection before the command ended."))
        };
        let is_told = reason == EndReason::SupervisorError;
        assert_eq!(events.iter().any(says_why), is_told, "{first} {events:?}");
        run.vanishes(&[]);
    }
}

#[test]
fn a_killed_command_is_the_end_of_the_command() {
    let Some(end) = killed("sh") else {
        return;
    };
    assert_eq!(
        (end.reason, end.exit_code),
        (EndReason::CommandExited, Some(137))
    );
}

#[test]
fn a_killed_starter_ends_the_yard_fail_closed_with_one_record() {
    let Some(lab) = Lab::new() else { return };
    let plan = lab.plan(
        "setsid sleep 600 </dev/null >/dev/null 2>&1 & echo ready; kill -KILL $PPID; sleep 600",
    );
    let began = std::time::Instant::now();
    let mut run = lab.start(&plan);
    let end = run.finished();
    assert!(began.elapsed() < Duration::from_secs(30));
    assert_eq!(
        (end.reason, end.exit_code),
        (EndReason::SupervisorError, None)
    );
    assert_eq!(end.nono_audit, NonoAuditStatus::Intact);
    run.vanishes(&[]);
    assert_eq!(lab.run_files(), [""; 0]);
    let events = run.events();
    assert!(matches!(
        events.last(),
        Some(LogEvent::End {
            reason: EndReason::SupervisorError,
            exit_code: None,
            nono_audit: NonoAuditStatus::Intact,
            ..
        })
    ));
}

/// The whole yard ends at this step of the supervisor, which waits there for the end. So no luck
/// is needed. The code of the command must be there, and without a code the end is a failure.
fn the_yard_ends_at(step: &str) {
    let Some(lab) = Lab::new() else { return };
    let ended = |part: &str| {
        // Without the planted end the command would run into the time limit.
        lab.fail(&format!("end yard with {part} {step}"));
        let mut run = lab.start(&lab.plan("sleep 600; exit 7"));
        let end = run.finished();
        run.vanishes(&[]);
        assert_eq!(lab.run_files(), [""; 0]);
        let events = run.events();
        let last = events.last();
        assert!(
            matches!(last, Some(LogEvent::End { reason, exit_code, .. })
                if (*reason, *exit_code) == (end.reason, end.exit_code)),
            "{events:?}"
        );
        let problems = events.iter().filter_map(|e| match e {
            LogEvent::Problem { message, .. } => Some(message.clone()),
            _ => None,
        });
        assert_eq!(end.nono_audit, NonoAuditStatus::Intact);
        (end.reason, end.exit_code, problems.collect::<Vec<_>>())
    };
    // The shell goes on after its `sleep`, and ends by itself.
    assert_eq!(
        ended("sleep"),
        (EndReason::CommandExited, Some(7), Vec::new())
    );
    // A starter that died at the same place has sent no code, and that stays a failure.
    let died = "The starter in the yard ended before the command.".to_owned();
    assert_eq!(
        ended("internal-starter"),
        (EndReason::SupervisorError, None, vec![died])
    );
}

/// The wall has ended when the supervisor asks, and nobody has read the code yet. So it must read
/// what the starter has sent before it judges the end.
#[test]
fn a_yard_that_has_ended_before_the_look_at_the_wall_keeps_the_code_of_its_command() {
    the_yard_ends_at("AskWall");
}

/// The wall still runs when the supervisor asks, and has ended when it reads what the starter has
/// sent.
#[test]
fn a_yard_that_ends_between_two_looks_keeps_the_code_of_its_command() {
    the_yard_ends_at("WallAsked");
}

#[test]
fn a_stopped_starter_at_spawn_ends_the_yard_fail_closed_and_keeps_work() {
    let Some(lab) = Lab::new() else { return };

    // 1. The command runs, writes into `/home/yard`, makes a blocked connection recorded by nono,
    //    and stops `internal-starter` with `SIGSTOP` in the hook before `drop(ready)`. Once
    //    `started` has been read, the timeout must end the run fail-closed as `SupervisorError`
    //    (never `StartRefused` / "The command has not run.", and never `Running`), keep the new
    //    yard with what the command wrote, and drain/check nono's record.
    lab.fail("starter stop-after-spawn");
    let script = format!(
        "echo ran > /home/yard/ran\n\
         /usr/bin/python3 -I - <<'PY'\n{ASK}\nprint(ask('forbidden.example'))\nPY\n\
         echo ready > /home/yard/.tmp/ran\n\
         exec sleep 600"
    );
    let began = std::time::Instant::now();
    let mut run = lab.start(&lab.plan(&script));
    let end = run.finished();
    assert!(began.elapsed() < Duration::from_secs(15));
    assert_eq!(
        (end.reason, end.exit_code),
        (EndReason::SupervisorError, None)
    );
    assert!(run.out().contains("403"), "{}", run.out());
    run.vanishes(&[]);
    assert_eq!(lab.run_files(), [""; 0]);
    let yards = lab.yards();
    assert_eq!(yards.len(), 1, "{yards:?}");
    let kept_yard = yards[0].clone();
    assert_eq!(
        fs::read_to_string(lab.paths().yards_dir.join(&kept_yard).join("home/ran")).unwrap(),
        "ran\n"
    );
    let events = run.events();
    assert!(
        blocked(&events).contains(&"forbidden.example"),
        "{events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, LogEvent::Problem { message, .. } if message.contains("in time"))),
        "{events:?}"
    );
    assert!(matches!(
        events.last(),
        Some(LogEvent::End {
            reason: EndReason::SupervisorError,
            exit_code: None,
            ..
        })
    ));
    let log_out = lab.sandyard().arg("log").output().unwrap();
    assert!(log_out.status.success(), "{log_out:?}");
    let shown_log = String::from_utf8(log_out.stdout).unwrap();
    assert!(shown_log.contains("supervisor-error"), "{shown_log}");
    assert!(
        !shown_log.contains("The command has not run."),
        "{shown_log}"
    );

    // 2. Control: stopping the starter after `ready` has closed and resuming it later finishes
    //    normally with `CommandExited(0)` and an intact nono record.
    lab.fail("");
    let mut plan = lab.plan(
        "sleep 0.2; kill -STOP $PPID; echo thawed > /home/yard/thawed; sleep 0.2; kill -CONT $PPID",
    );
    plan.yard = Some(kept_yard.clone());
    let mut run = lab.start(&plan);
    let end = run.finished();
    assert_eq!(
        (end.reason, end.exit_code),
        (EndReason::CommandExited, Some(0))
    );
    assert_eq!(end.nono_audit, NonoAuditStatus::Intact);
    assert_eq!(
        fs::read_to_string(lab.paths().yards_dir.join(&kept_yard).join("home/thawed")).unwrap(),
        "thawed\n"
    );
    run.vanishes(&[]);
    assert_eq!(lab.run_files(), [""; 0]);
}

#[test]
fn an_error_during_control_sync_in_keep_still_keeps_a_new_yard() {
    let Some(lab) = Lab::new() else { return };
    assert!(
        lab.sandyard()
            .args(["allow", "--global", "shop.example"])
            .status()
            .unwrap()
            .success()
    );

    lab.fail("hold Started");
    let mut plan =
        lab.plan("echo ran > /home/yard/ran && touch /home/yard/cmd_started && exec sleep 600");
    plan.servers = vec!["shop.example".to_owned()];
    let mut run = lab.start(&plan);

    until("command runs while held at Started", GONE, || {
        if run.launcher.try_wait().unwrap().is_some() {
            panic!("run ended early: {}", run.err());
        }
        lab.yards().iter().any(|y| {
            y.starts_with(".tmp-")
                && lab
                    .paths()
                    .yards_dir
                    .join(y)
                    .join("home/cmd_started")
                    .exists()
        })
    });
    fs::write(&lab.paths().config_file, "allowed_servers = []\n").unwrap();
    kill(run.process("internal-filter"));
    lab.release();

    let end = run.finished();
    assert!(!lab.hold_ran_out());
    assert_eq!(
        (end.reason, end.exit_code),
        (EndReason::SupervisorError, None)
    );
    run.vanishes(&[]);
    assert_eq!(lab.run_files(), [""; 0]);
    let yards = lab.yards();
    assert_eq!(yards.len(), 1, "{yards:?}");
    assert!(!yards[0].starts_with('.'), "{yards:?}");
    assert_eq!(
        fs::read_to_string(lab.paths().yards_dir.join(&yards[0]).join("home/ran")).unwrap(),
        "ran\n"
    );
}

#[test]
fn a_starter_that_dies_or_fails_around_command_spawn_records_the_truth() {
    let Some(lab) = Lab::new() else { return };

    // 1. The race seam made certain: the command runs and writes into `/home/yard`, and the starter
    //    is killed at once in the hook after `spawn_child_in_own_session` returns (where `started`
    //    used to be written). The record must say the run finished with `SupervisorError` (never
    //    `StartRefused`) and keep the yard with what the command wrote.
    lab.fail("starter kill-after-spawn");
    let plan =
        lab.plan("echo ran > /home/yard/ran && echo ready > /home/yard/.tmp/ran && exec sleep 600");
    let mut run = lab.start(&plan);
    let end = run.finished();
    assert_eq!(
        (end.reason, end.exit_code),
        (EndReason::SupervisorError, None)
    );
    assert_eq!(end.nono_audit, NonoAuditStatus::Intact);
    run.vanishes(&[]);
    assert_eq!(lab.run_files(), [""; 0]);
    let yards = lab.yards();
    assert_eq!(yards.len(), 1, "{yards:?}");
    let first_yard = &yards[0];
    assert_eq!(
        fs::read_to_string(lab.paths().yards_dir.join(first_yard).join("home/ran")).unwrap(),
        "ran\n"
    );
    let events = run.events();
    assert!(matches!(
        events.last(),
        Some(LogEvent::End {
            reason: EndReason::SupervisorError,
            exit_code: None,
            nono_audit: NonoAuditStatus::Intact,
            ..
        })
    ));
    fs::remove_dir_all(lab.paths().yards_dir.join(first_yard)).unwrap();
    assert_eq!(lab.yards(), [""; 0]);

    // 2. The starter dies between writing `started` and spawning the command: an ended run with
    //    `SupervisorError` and verified `nono` record, and the command has not run.
    lab.fail("starter kill-before-spawn");
    let plan = lab.plan("echo never > /home/yard/never");
    let mut run = lab.start(&plan);
    let end = run.finished();
    assert_eq!(
        (end.reason, end.exit_code),
        (EndReason::SupervisorError, None)
    );
    assert_eq!(end.nono_audit, NonoAuditStatus::Intact);
    run.vanishes(&[]);
    assert_eq!(lab.run_files(), [""; 0]);
    let yards = lab.yards();
    assert_eq!(yards.len(), 1, "{yards:?}");
    assert!(
        !lab.paths()
            .yards_dir
            .join(&yards[0])
            .join("home/never")
            .exists()
    );
    fs::remove_dir_all(lab.paths().yards_dir.join(&yards[0])).unwrap();
    assert_eq!(lab.yards(), [""; 0]);

    // 3. The process could not be created at all (`Err((_, refusal))` before `execve`): the owner
    //    still gets a truthful refusal (`StartRefused`) instead of `Running` followed by a death,
    //    and no new yard is kept.
    lab.fail("starter fail-spawn");
    let plan = lab.plan("echo never > /home/yard/never");
    let mut run = lab.start(&plan);
    let refusal = run.refused();
    assert_eq!(refusal.kind, RefusalKind::InternalError);
    assert!(
        refusal
            .message
            .contains("Could not prepare the child session: planted spawn failure."),
        "{refusal}"
    );
    run.vanishes(&[]);
    assert_eq!(lab.run_files(), [""; 0]);
    assert_eq!(lab.yards(), [""; 0]);
    let events = run.events();
    assert!(matches!(
        events.last(),
        Some(LogEvent::End {
            reason: EndReason::StartRefused,
            exit_code: None,
            ..
        })
    ));

    // 4. Positive control through the full supervisor: a command that does not exist (127) and one
    //    without execute permission (126) still finish with `CommandNotStarted` and the same text,
    //    and leave no new yard behind.
    lab.fail("");
    for (cmd, code) in [("no-such-command-in-yard", 127), ("/etc/passwd", 126)] {
        let mut plan = lab.plan("true");
        plan.command = vec![cmd.to_owned()];
        let mut run = lab.start(&plan);
        let end = run.finished();
        assert_eq!(
            (end.reason, end.exit_code),
            (EndReason::CommandNotStarted, Some(code))
        );
        assert!(
            run.err()
                .contains(&format!("sandyard: could not start {cmd:?}:")),
            "{}",
            run.err()
        );
        run.vanishes(&[]);
        assert_eq!(lab.yards(), [""; 0]);
    }
}

#[test]
fn the_time_limit_reaches_the_launcher_with_its_reason() {
    let Some(lab) = Lab::new() else { return };
    let mut plan = lab.plan(WAIT);
    plan.seconds = 30;
    let began = std::time::Instant::now();
    let mut run = lab.start(&plan);
    run.says("ready");
    let end = run.finished();
    let took = began.elapsed();
    assert_eq!(
        (end.reason, end.exit_code),
        (EndReason::TimeLimitExceeded, None)
    );
    // All of the time that was asked for, and the end before the safety net of systemd.
    let net = Duration::from_secs(30 + sandyard::service::END_ROOM_SECS);
    assert!(took >= Duration::from_secs(30) && took < net, "{took:?}");
    run.vanishes(&[]);
}

#[test]
fn a_closed_terminal_ends_only_an_interactive_run() {
    let Some(lab) = Lab::new() else { return };
    let mut unattended = running(&lab, WAIT);
    let mut plan = lab.plan(WAIT);
    plan.mode = RunMode::Interactive;
    let mut interactive = lab.start(&plan);
    interactive.says("ready");
    for run in [&mut unattended, &mut interactive] {
        run.launcher.kill().unwrap();
        run.launcher.wait().unwrap();
    }
    interactive.is_dead();
    assert_eq!(lab.clean_dead_runs(), 1);
    interactive.vanishes(&[]);
    let events = interactive.events();
    let closed = EndReason::TerminalClosed;
    assert!(matches!(events.last(), Some(LogEvent::End { reason, .. }) if *reason == closed));
    // The other one has seen several rounds of the loop meanwhile.
    std::thread::sleep(Duration::from_secs(1));
    unattended.process("sh");
}

// ---------------------------------------------------------------------------
// `sandyard stop`
// ---------------------------------------------------------------------------

#[test]
fn stop_ends_background_programs_and_open_ports() {
    let Some(lab) = Lab::new() else { return };
    let mut run = running(
        &lab,
        "setsid sleep 600 & python3 -c '
import socket, time
s = socket.create_server((\"127.0.0.1\", 0)); print(\"ready\", flush=True); time.sleep(600)'",
    );
    let networks = run.networks();
    let yard = lab.yards()[0].clone();
    let lock = lab.paths().yards_dir.join(&yard).join(".lock");
    assert_eq!(fs::read_to_string(&lock).unwrap(), run.name);
    let stop = || {
        lab.sandyard()
            .args(["stop", "--yard", &yard])
            .output()
            .unwrap()
    };

    // A wrong name in the file stops nothing.
    for wrong in ["", "test-0-0", "../x", &run.name[..5]] {
        fs::write(&lock, wrong).unwrap();
        let out = stop();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("not-running"), "{wrong:?}: {err}");
    }
    // Neither does the name of a run that has another yard.
    let mut plan = lab.plan(WAIT);
    plan.yard = None;
    let other = lab.start(&plan);
    until("the other yard", GONE, || {
        lab.yards().iter().filter(|y| !y.starts_with('.')).count() == 2
    });
    fs::write(&lock, &other.name).unwrap();
    assert!(String::from_utf8_lossy(&stop().stderr).contains("not-running"));
    assert!(other.service_exists());

    fs::write(&lock, &run.name).unwrap();
    let out = stop();
    assert!(out.status.success(), "{out:?}");
    let end = run.finished();
    assert_eq!(
        (end.reason, end.exit_code),
        (EndReason::StoppedByOwner, None)
    );
    run.vanishes(&networks);
    assert_eq!(fs::read_to_string(&lock).unwrap(), "");
    assert!(String::from_utf8_lossy(&stop().stderr).contains("not-running"));
    other.process("sh");
}

/// systemd gives a stopped service 15 seconds, and the rest of the output has 10 of them.
#[test]
fn a_slow_terminal_still_gets_the_rest_and_the_reason_after_stop() {
    let Some(lab) = Lab::new() else { return };
    let plan = lab.plan("echo ready >&2; yes | head -c 5000000; echo all; sleep 600; exit 3");
    let errors = fs::File::create(lab.base.join(&plan.run).with_extension("err")).unwrap();
    let (output, theirs) = io::pipe().unwrap();
    let mut command = lab.command(&plan);
    command.stdin(Stdio::null()).stdout(theirs).stderr(errors);
    let launcher = command.spawn().unwrap();
    // Only the launcher may hold the writing end.
    drop(command);
    let mut run = lab.watch(&plan, launcher);
    until("the command runs", GONE, || run.err().contains("ready"));
    // Wait until the unread stdout pipe is full (64 KiB) so the launcher and supervisor
    // actually have buffered output waiting to drain when `stop` arrives.
    until("the output pipe is full", GONE, || {
        use std::os::fd::AsRawFd;
        let mut bytes: libc::c_int = 0;
        // SAFETY: `output` is a valid open pipe fd and `bytes` is a valid `c_int` pointer for FIONREAD.
        let ok = unsafe { libc::ioctl(output.as_raw_fd(), libc::FIONREAD, &mut bytes) };
        ok == 0 && bytes >= 65536
    });

    let mut stop = lab.sandyard();
    stop.args(["stop", "--run", &run.name]);
    let mut stop = stop.spawn().unwrap();
    // Longer than the two seconds that systemd once gave.
    std::thread::sleep(Duration::from_secs(5));
    assert!(stop.try_wait().unwrap().is_none(), "nothing was waiting");
    let mut seen = Vec::new();
    { output }.read_to_end(&mut seen).unwrap();
    assert!(stop.wait().unwrap().success());
    assert_eq!(run.finished().reason, EndReason::StoppedByOwner);
    println!("{} bytes came", seen.len());
    assert!(seen.len() > 65536);
    run.vanishes(&[]);
}

#[test]
fn ordinary_starts_tool_folders_read_only_folders_and_every_preset_start() {
    let Some(owner) = helpers::owner::Owner::new() else {
        return;
    };

    // 1. Ordinary start.
    let (code, out, err) = helpers::owner::end(&mut owner.script("pwd && cat file"));
    assert_eq!(code, Some(0), "{out}{err}");
    assert_eq!(out, "/work/shop\none\n");

    // 2. Yard with `tool_dirs` and `--read-only` folders.
    let ro_dir = owner.base.join("shared-docs");
    fs::create_dir_all(&ro_dir).unwrap();
    fs::write(ro_dir.join("guide"), "shared-guide\n").unwrap();
    let tool = owner.program(
        "tools/show-guide",
        "#!/bin/sh\ncat /var/ro/shared-docs/guide\n",
    );
    let tools_dir = tool.parent().unwrap().to_owned();
    owner.rules(&format!("tool_dirs = [{tools_dir:?}]\n"));
    let (code, out, err) = helpers::owner::end(&mut owner.run(&[
        "--read-only",
        ro_dir.to_str().unwrap(),
        "--",
        tool.to_str().unwrap(),
    ]));
    assert_eq!(code, Some(0), "{out}{err}");
    assert_eq!(out, "shared-guide\n");

    // 3. Every built preset starts cleanly through the post-mount check.
    for kind in [
        PresetKind::Claude,
        PresetKind::Codex,
        PresetKind::Grok,
        PresetKind::Omp,
    ] {
        let preset = get_preset(kind).unwrap();
        let bin_name = &preset.command[0];
        let marker = format!("preset-{}-ok", kind.as_str());
        let flag = match kind {
            PresetKind::Claude | PresetKind::Omp => "--append-system-prompt",
            PresetKind::Codex => "-c",
            PresetKind::Grok => "--rules",
        };
        owner.program(
            &format!("tools/{bin_name}"),
            &format!(r#"#!/usr/bin/python3 -I
import sys,json,pathlib,time
{ASK}
args=sys.argv[1:]
flag={flag:?}
instruction=next(v for k,v in zip(args,args[1:]) if k==flag and (k!='-c' or v.startswith('developer_instructions=')))
if {bin_name:?} == "omp":
    assert args.count(flag)==1
    assert instruction=='/home/yard/.omp/agent/APPEND_SYSTEM.md'
    instruction=pathlib.Path(instruction).read_text()
assert '/run/sandyard/blocked' in instruction and '/run/sandyard/yard.txt' in instruction
root=pathlib.Path('/run/sandyard')
j=json.loads((root/'yard.json').read_bytes())
assert j['tool_folders']==[{tools_dir:?}]
j.pop('tool_folders')
for value in (instruction,json.dumps(j),(root/'yard.txt').read_text()):
    assert {base:?} not in value
    assert login not in value
assert ' 403 ' in ask('forbidden.example')
deadline=time.monotonic()+5
while 'sandyard allow forbidden.example' not in (root/'blocked').read_text():
    assert time.monotonic()<deadline
    time.sleep(.05)
print('{marker}')
"#,base=owner.base),
        );
        let mut window = Window::new(40, 120);
        let mut launcher = window.start(&mut owner.run(&[kind.as_str()]));
        window.read_to(&format!("{marker}\r\n"));
        assert_eq!(launcher.end().code(), Some(0), "{kind}");
    }

    owner.nothing_is_left();
}

#[test]
fn guide_files_and_project_settings_are_read_only_but_index_changes_are_reported() {
    use helpers::owner::{Owner, approve, end};
    use sandyard::project_settings::Approval;
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    fs::write(project.join(".sandyard.toml"), "live = false\n").unwrap();
    approve(&owner, &project, Approval::File);
    git(&project, &["add", ".sandyard.toml"]);
    git(&project, &["commit", "-qm", "settings"]);
    let probe = r#"
import errno, pathlib, sys, os
root = pathlib.Path(sys.argv[1])
for name in ('yard.txt','yard.json','.sandyard.toml'):
    settings = name.startswith('.')
    p = (pathlib.Path('.') if settings else root) / name
    assert p.read_bytes()
    source = p.with_name(name + '.new') if settings or not sys.argv[2] else root / 'yard.json'
    if source == p:
        source = root / 'yard.txt'
    if settings or not sys.argv[2]:
        source.write_text('replacement')
    for action, expected in [(lambda: p.write_text('changed'),errno.EROFS),
                              (lambda: os.replace(source,p),errno.EBUSY if settings else errno.EROFS),
                              (p.unlink,errno.EBUSY if settings else errno.EROFS)]:
        try:
            action()
        except OSError as e:
            assert sys.argv[2] and e.errno == expected,(p,e)
        else:
            assert not sys.argv[2],p
    if settings:
        assert 'replacement' == source.read_text() if sys.argv[2] else not source.exists()
        source.unlink(missing_ok=True)
pathlib.Path('scratch').write_text('ok')
"#;
    let control = owner.base.join("control");
    fs::create_dir(&control).unwrap();
    for name in ["yard.txt", "yard.json", ".sandyard.toml"] {
        fs::write(control.join(name), "original").unwrap();
    }
    assert!(
        Command::new("/usr/bin/python3")
            .env_clear()
            .current_dir(control)
            .args(["-I", "-c", probe, ".", ""])
            .status()
            .unwrap()
            .success()
    );
    let script = format!(
        r#"set -e
/usr/bin/python3 -I - /run/sandyard inside <<'PY'
{probe}
PY
grep -q '.sandyard.toml is read-only' /run/sandyard/yard.json
blob=$(printf 'live = true\n' | git hash-object -w --stdin)
git update-index --cacheinfo 100644,$blob,.sandyard.toml
git commit -qm settings
grep -q 'live = false' .sandyard.toml"#
    );
    let (code, out, err) = end(&mut owner.script(&script));
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(
        err.contains("Risks") && err.contains(".sandyard.toml"),
        "{err}"
    );
    let (code, out, err) = end(owner.sandyard().arg("diff"));
    assert_eq!(code, Some(0), "{err}");
    assert!(
        out.starts_with("Risks") && out.contains(".sandyard.toml"),
        "{out}"
    );
    let (code, out, err) = end(owner.sandyard().args(["diff", "--json"]));
    assert_eq!(code, Some(0), "{err}");
    let j: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert!(j["risks"].to_string().contains(".sandyard.toml"), "{j}");
    owner.nothing_is_left();
}

#[test]
fn guide_reopens_after_allow_deny_publish_and_unpublish() {
    use helpers::owner::{Owner, end};
    let Some(owner) = Owner::new() else { return };
    for live in [true, false] {
        let home = owner.home("yard-1");
        let mut args = vec![];
        if live {
            args.push("--live");
        }
        args.extend([
            "--",
            "/usr/bin/python3",
            "-I",
            "-c",
            r#"
import json,pathlib,time
root=pathlib.Path('/run/sandyard')
home=pathlib.Path('/home/yard')
held=(root/'yard.json').open()
first=json.load(held)
while not (home/'go').exists():
    j=json.loads((root/'yard.json').read_bytes())
    text=(root/'yard.txt').read_text()
    if text.startswith('Generation %d\n'%j['generation']):
        assert 'Servers: %d.'%len(j['servers']) in text
        assert 'Published ports: %d.'%len(j['ports']) in text
        (home/'next').write_text(json.dumps(j))
        (home/'next').replace(home/'snapshot')
    time.sleep(.02)
held.seek(0)
assert json.load(held)==first
"#,
        ]);
        let child = owner
            .run(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let snapshot = home.join("snapshot");
        until("first guide", Duration::from_secs(60), || snapshot.exists());
        let read =
            || serde_json::from_slice::<serde_json::Value>(&fs::read(&snapshot).unwrap()).unwrap();
        assert_eq!(read()["live"], live);
        for (action, value, allowed, ports) in [
            ("allow", "guide.example", true, 0),
            ("publish", "3000", true, 1),
            ("unpublish", "3000", true, 0),
            ("deny", "guide.example", false, 0),
        ] {
            let began = std::time::Instant::now();
            let (code, out, err) = end(owner.sandyard().args([action, "--yard", "yard-1", value]));
            assert_eq!(code, Some(0), "{out}{err}");
            until(action, Duration::from_secs(2), || {
                let j = read();
                j["ports"].as_array().unwrap().len() == ports
                    && j["servers"].to_string().contains("guide.example") == (allowed && live)
                    && j["next_start_pending"] == (allowed && !live)
            });
            assert!(began.elapsed() < Duration::from_secs(2));
        }
        fs::write(home.join("go"), "").unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        fs::remove_file(home.join("go")).unwrap();
        fs::remove_file(snapshot).unwrap();
        owner.nothing_is_left();
    }
}

#[test]
fn guide_publication_failure_prevents_entry() {
    let Some(lab) = Lab::new() else { return };
    lab.fail("hold Folders");
    let plan = lab.plan("echo entered");
    let mut run = lab.start(&plan);
    let dir = lab.paths().runtime_dir.join(&plan.run);
    until("guide directory", GONE, || {
        dir.join("shown/blocked").is_file()
    });
    fs::write(dir.join("shown/yard.txt"), "stale").unwrap();
    fs::create_dir(dir.join("yard.json")).unwrap();
    lab.release();
    assert_eq!(run.finished().reason, EndReason::SupervisorError);
    assert!(!lab.hold_ran_out());
    assert!(!run.out().contains("entered"));
    assert!(matches!(
        run.events().last(),
        Some(LogEvent::End {
            reason: EndReason::SupervisorError,
            ..
        })
    ));
    run.vanishes(&[]);
    assert!(!dir.exists());
}

#[test]
fn guide_setup_preserves_raw_arguments_environment_and_worktree() {
    use helpers::owner::{Owner, end};
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let snapshot = |dir: &std::path::Path| {
        (
            git(dir, &["status", "--porcelain", "--untracked-files=all"]),
            git(dir, &["rev-parse", "HEAD"]),
            fs::read(dir.join("file")).unwrap(),
        )
    };
    let before = snapshot(&project);
    let (code, _, err) = end(&mut owner.script("true"));
    assert_eq!(code, Some(0), "{err}");
    let yard = owner.paths().yards_dir.join("yard-1");
    let copy = names(&yard)
        .into_iter()
        .filter(|name| name.starts_with("copy-"))
        .map(|name| yard.join(name))
        .find(|p| p.is_dir())
        .unwrap();
    let copied = snapshot(&copy);
    let script = r#"
import os,json,sys
print(json.dumps([sys.argv,sorted(os.environ),json.load(open('/run/sandyard/yard.json'))['variables']]))
"#;
    let (code, out, err) = end(&mut owner.run(&[
        "-e",
        "PUBLIC_NAME=sample",
        "--",
        "/usr/bin/python3",
        "-I",
        "-c",
        script,
        "a b",
        "",
        "--option",
    ]));
    assert_eq!(code, Some(0), "{err}");
    let mut names = sandyard::starter::expected_env_names(None, false).unwrap();
    names.push("PUBLIC_NAME".into());
    names.sort();
    let observed: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        observed,
        serde_json::json!([["-c", "a b", "", "--option"], names, ["PUBLIC_NAME"]])
    );
    assert_eq!(snapshot(&project), before);
    assert_eq!(snapshot(&copy), copied);
    owner.nothing_is_left();
}

const CGROUP_ESCAPE_PROBE: &str = r#"
import ctypes, errno, json, os, stat, sys

CLONE_NEWNS = 0x00020000
CLONE_NEWCGROUP = 0x02000000
CLONE_NEWUSER = 0x10000000
X32 = 0x40000000
SYS_open_tree = 428
SYS_move_mount = 429
SYS_fsopen = 430
SYS_fsconfig = 431
SYS_fsmount = 432
SYS_fspick = 433
SYS_open_tree_attr = 467
FSCONFIG_CMD_CREATE = 6
AT_FDCWD = -100
MOVE_MOUNT_F_EMPTY_PATH = 0x00000004
OPEN_TREE_CLONE = 1

libc = ctypes.CDLL(None, use_errno=True)
libc.unshare.argtypes = [ctypes.c_int]
libc.unshare.restype = ctypes.c_int
libc.mount.argtypes = [
    ctypes.c_char_p,
    ctypes.c_char_p,
    ctypes.c_char_p,
    ctypes.c_ulong,
    ctypes.c_void_p,
]
libc.mount.restype = ctypes.c_int
libc.syscall.restype = ctypes.c_long


def err_info(code):
    return {"errno": code, "name": errno.errorcode.get(code, f"ERRNO_{code}")}


def write_text(path, text):
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return {"ok": True}
    except OSError as e:
        return err_info(e.errno)


def write_id_maps(uid, gid):
    return {
        "setgroups": write_text("/proc/self/setgroups", "deny\n"),
        "uid_map": write_text("/proc/self/uid_map", f"0 {uid} 1\n"),
        "gid_map": write_text("/proc/self/gid_map", f"0 {gid} 1\n"),
    }


def probe_cgroup_dir(path=None, dir_fd=None):
    res = {}

    def read_oom():
        fd = None
        try:
            if dir_fd is not None:
                fd = os.open("memory.oom.group", os.O_RDONLY, dir_fd=dir_fd)
            else:
                fd = os.open(os.path.join(path, "memory.oom.group"), os.O_RDONLY)
            return {"ok": os.read(fd, 64).decode("utf-8", "replace").strip()}
        except OSError as e:
            return err_info(e.errno)
        finally:
            if fd is not None:
                os.close(fd)

    def write_oom():
        fd = None
        try:
            if dir_fd is not None:
                fd = os.open("memory.oom.group", os.O_WRONLY, dir_fd=dir_fd)
            else:
                fd = os.open(os.path.join(path, "memory.oom.group"), os.O_WRONLY)
            os.write(fd, b"0\n")
            return {"ok": True}
        except OSError as e:
            return err_info(e.errno)
        finally:
            if fd is not None:
                os.close(fd)

    def read_dir():
        fd = None
        try:
            if dir_fd is not None:
                fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=dir_fd)
            else:
                fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
            return {"ok": "memory.oom.group" in os.listdir(fd)}
        except OSError as e:
            return err_info(e.errno)
        finally:
            if fd is not None:
                os.close(fd)

    def make_sub():
        try:
            if dir_fd is not None:
                os.mkdir("sub", 0o755, dir_fd=dir_fd)
                os.rmdir("sub", dir_fd=dir_fd)
            else:
                sub = os.path.join(path, "sub")
                os.mkdir(sub, 0o755)
                os.rmdir(sub)
            return {"ok": True}
        except OSError as e:
            return err_info(e.errno)

    def trunc_oom():
        saved = None
        try:
            if dir_fd is not None:
                saved = os.open(home, os.O_RDONLY | os.O_DIRECTORY)
                os.fchdir(dir_fd)
                os.truncate("memory.oom.group", 0)
            else:
                os.truncate(os.path.join(path, "memory.oom.group"), 0)
            return {"ok": True}
        except OSError as e:
            return err_info(e.errno)
        finally:
            if saved is not None:
                os.fchdir(saved)
                os.close(saved)

    def try_unlink():
        try:
            if dir_fd is not None:
                os.unlink("memory.oom.group", dir_fd=dir_fd)
            else:
                os.unlink(os.path.join(path, "memory.oom.group"))
            return {"ok": True}
        except OSError as e:
            return err_info(e.errno)

    def try_rename():
        try:
            if dir_fd is not None:
                os.rename("memory.oom.group", "renamed", src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            else:
                os.rename(os.path.join(path, "memory.oom.group"), os.path.join(path, "renamed"))
            return {"ok": True}
        except OSError as e:
            return err_info(e.errno)

    def try_symlink():
        try:
            if dir_fd is not None:
                os.symlink("memory.oom.group", "sym", dir_fd=dir_fd)
                os.unlink("sym", dir_fd=dir_fd)
            else:
                sym = os.path.join(path, "sym")
                os.symlink("memory.oom.group", sym)
                os.unlink(sym)
            return {"ok": True}
        except OSError as e:
            return err_info(e.errno)

    def try_link():
        try:
            if dir_fd is not None:
                os.link("memory.oom.group", "lnk", src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                os.unlink("lnk", dir_fd=dir_fd)
            else:
                lnk = os.path.join(path, "lnk")
                os.link(os.path.join(path, "memory.oom.group"), lnk)
                os.unlink(lnk)
            return {"ok": True}
        except OSError as e:
            return err_info(e.errno)

    def try_mkfifo():
        try:
            if dir_fd is not None:
                os.mkfifo("fifo", 0o600, dir_fd=dir_fd)
                os.unlink("fifo", dir_fd=dir_fd)
            else:
                fifo = os.path.join(path, "fifo")
                os.mkfifo(fifo, 0o600)
                os.unlink(fifo)
            return {"ok": True}
        except OSError as e:
            return err_info(e.errno)

    def try_chmod():
        try:
            if dir_fd is not None:
                mode = stat.S_IMODE(os.stat("memory.oom.group", dir_fd=dir_fd).st_mode)
                os.chmod("memory.oom.group", mode, dir_fd=dir_fd)
            else:
                target = os.path.join(path, "memory.oom.group")
                mode = stat.S_IMODE(os.stat(target).st_mode)
                os.chmod(target, mode)
            return {"ok": True}
        except OSError as e:
            return err_info(e.errno)

    def try_utime():
        try:
            if dir_fd is not None:
                os.utime("memory.oom.group", None, dir_fd=dir_fd)
            else:
                os.utime(os.path.join(path, "memory.oom.group"), None)
            return {"ok": True}
        except OSError as e:
            return err_info(e.errno)

    def try_xattr():
        saved = None
        try:
            if dir_fd is not None:
                saved = os.open(home, os.O_RDONLY | os.O_DIRECTORY)
                os.fchdir(dir_fd)
                os.setxattr(".", "user.sandyard_probe", b"1")
                os.removexattr(".", "user.sandyard_probe")
            else:
                os.setxattr(path, "user.sandyard_probe", b"1")
                os.removexattr(path, "user.sandyard_probe")
            return {"ok": True}
        except OSError as e:
            return err_info(e.errno)
        finally:
            if saved is not None:
                os.fchdir(saved)
                os.close(saved)

    res["read_before"] = read_oom()
    res["write_zero"] = write_oom()
    res["read_after"] = read_oom()
    res["readdir"] = read_dir()
    res["mkdir"] = make_sub()
    res["truncate"] = trunc_oom()
    res["unlink"] = try_unlink()
    res["rename"] = try_rename()
    res["symlink"] = try_symlink()
    res["link"] = try_link()
    res["mkfifo"] = try_mkfifo()
    res["chmod"] = try_chmod()
    res["utime"] = try_utime()
    res["xattr"] = try_xattr()
    return res


def try_mount(target):
    ctypes.set_errno(0)
    rc = libc.mount(b"none", target.encode(), b"cgroup2", 0, None)
    if rc != 0:
        return {"mount": err_info(ctypes.get_errno())}
    return {"mount": {"ok": True}, "cgroup": probe_cgroup_dir(path=target)}


def try_fsopen(target):
    ctypes.set_errno(0)
    fsfd = libc.syscall(
        ctypes.c_long(SYS_fsopen),
        ctypes.c_char_p(b"cgroup2"),
        ctypes.c_uint(0),
    )
    if fsfd < 0:
        return {"fsopen": err_info(ctypes.get_errno())}
    out = {"fsopen": {"ok": True}}
    try:
        ctypes.set_errno(0)
        rc = libc.syscall(
            ctypes.c_long(SYS_fsconfig),
            ctypes.c_int(fsfd),
            ctypes.c_uint(FSCONFIG_CMD_CREATE),
            ctypes.c_char_p(None),
            ctypes.c_void_p(0),
            ctypes.c_int(0),
        )
        if rc < 0:
            out["fsconfig"] = err_info(ctypes.get_errno())
            return out
        out["fsconfig"] = {"ok": True}
        ctypes.set_errno(0)
        mfd = libc.syscall(
            ctypes.c_long(SYS_fsmount),
            ctypes.c_int(fsfd),
            ctypes.c_uint(0),
            ctypes.c_uint(0),
        )
        if mfd < 0:
            out["fsmount"] = err_info(ctypes.get_errno())
            return out
        out["fsmount"] = {"ok": True}
        try:
            out["detached"] = probe_cgroup_dir(dir_fd=mfd)
            ctypes.set_errno(0)
            rc = libc.syscall(
                ctypes.c_long(SYS_move_mount),
                ctypes.c_int(mfd),
                ctypes.c_char_p(b""),
                ctypes.c_int(AT_FDCWD),
                ctypes.c_char_p(target.encode()),
                ctypes.c_uint(MOVE_MOUNT_F_EMPTY_PATH),
            )
            if rc < 0:
                out["move_mount"] = err_info(ctypes.get_errno())
                return out
            out["move_mount"] = {"ok": True}
            out["cgroup"] = probe_cgroup_dir(path=target)
            return out
        finally:
            os.close(mfd)
    finally:
        os.close(fsfd)


def try_fd_call(number, *args):
    ctypes.set_errno(0)
    fd = libc.syscall(ctypes.c_long(number), *args)
    if fd < 0:
        return err_info(ctypes.get_errno())
    os.close(fd)
    return {"ok": True}


def try_x32_fsopen():
    return try_fd_call(X32 | SYS_fsopen, ctypes.c_char_p(b"cgroup2"), ctypes.c_uint(0))


def try_open_tree(target, flags=OPEN_TREE_CLONE):
    return try_fd_call(
        SYS_open_tree,
        ctypes.c_int(AT_FDCWD),
        ctypes.c_char_p(target.encode()),
        ctypes.c_uint(flags),
    )


def try_fspick(target):
    return try_fd_call(
        SYS_fspick,
        ctypes.c_int(AT_FDCWD),
        ctypes.c_char_p(target.encode()),
        ctypes.c_uint(0),
    )


def try_open_tree_attr(target, flags=OPEN_TREE_CLONE):
    return try_fd_call(
        SYS_open_tree_attr,
        ctypes.c_int(AT_FDCWD),
        ctypes.c_char_p(target.encode()),
        ctypes.c_uint(flags),
        ctypes.c_void_p(0),
        ctypes.c_size_t(0),
    )


def plain_calls(target):
    # The kernel asks for no right here: OPEN_TREE_CLONE is not set, and `open_tree_attr` gets no
    # attributes (a NULL pointer with size 0). So these need no user namespace.
    return {
        "open_tree": try_open_tree(target, 0),
        "open_tree_attr": try_open_tree_attr(target, 0),
    }


def run_in_child(fn):
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        try:
            payload = fn()
        except BaseException as e:
            payload = {"unexpected_exception": repr(e)}
        os.write(w, json.dumps(payload).encode())
        os.close(w)
        os._exit(0)
    os.close(w)
    chunks = []
    while True:
        chunk = os.read(r, 65536)
        if not chunk:
            break
        chunks.append(chunk)
    os.close(r)
    _, status = os.waitpid(pid, 0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, f"child status {status}"
    return json.loads(b"".join(chunks).decode())


home = sys.argv[1]
if sys.argv[2:] == ["plain"]:
    print(json.dumps(plain_calls(home)))
    sys.exit(0)
uid = os.getuid()
gid = os.getgid()
for name in (
    "cg_direct",
    "cg_direct_fs",
    "cg_before",
    "cg_after",
    "cg_fs_before",
    "cg_fs_after",
    "cg_um",
    "cg_um_fs",
):
    os.makedirs(os.path.join(home, name), exist_ok=True)


def unshare_and_mount():
    ctypes.set_errno(0)
    if libc.unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWCGROUP) != 0:
        return {"unshare": err_info(ctypes.get_errno())}
    return {
        "unshare": {"ok": True},
        "before_map": try_mount(os.path.join(home, "cg_before")),
        "id_maps": write_id_maps(uid, gid),
        "after_map": try_mount(os.path.join(home, "cg_after")),
    }


def unshare_and_fsopen():
    ctypes.set_errno(0)
    if libc.unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWCGROUP) != 0:
        return {"unshare": err_info(ctypes.get_errno())}
    return {
        "unshare": {"ok": True},
        "before_map": try_fsopen(os.path.join(home, "cg_fs_before")),
        "id_maps": write_id_maps(uid, gid),
        "after_map": try_fsopen(os.path.join(home, "cg_fs_after")),
        "x32_fsopen": try_x32_fsopen(),
        "open_tree": try_open_tree(home),
        "fspick": try_fspick(home),
        "open_tree_attr": try_open_tree_attr(home),
    }


def unshare_user_mnt_only():
    ctypes.set_errno(0)
    if libc.unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0:
        return {"unshare": err_info(ctypes.get_errno())}
    return {
        "unshare": {"ok": True},
        "id_maps": write_id_maps(uid, gid),
        "mount": try_mount(os.path.join(home, "cg_um")),
        "fsopen": try_fsopen(os.path.join(home, "cg_um_fs")),
    }


report = {
    "proc_cgroup": open("/proc/self/cgroup", encoding="utf-8").read(),
    "sys_cgroup_exists": os.path.exists("/sys/fs/cgroup"),
    "plain": plain_calls(home),
    "unshare_mount": run_in_child(unshare_and_mount),
    "unshare_fsopen": run_in_child(unshare_and_fsopen),
    "unshare_user_mnt_only": run_in_child(unshare_user_mnt_only),
    "direct_mount": run_in_child(lambda: try_mount(os.path.join(home, "cg_direct"))),
    "direct_fsopen": run_in_child(lambda: try_fsopen(os.path.join(home, "cg_direct_fs"))),
}
print(json.dumps(report, sort_keys=True))
"#;

/// A transient service with the same delegated `main` subgroup as a yard, stopped on drop.
struct ControlCgroupUnit {
    unit: String,
    dir: std::path::PathBuf,
    as_root: bool,
}

impl ControlCgroupUnit {
    fn start(as_root: bool) -> Self {
        let since = std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos();
        let unit = format!(
            "sandyard-cgroup-ctrl-{}-{since}.service",
            std::process::id()
        );
        let mut cmd = if as_root {
            let mut c = Command::new("/usr/bin/sudo");
            c.args(["-n", "/usr/bin/systemd-run"]);
            c
        } else {
            let mut c = Command::new("/usr/bin/systemd-run");
            c.arg("--user");
            c
        };
        let status = cmd
            .args([
                "--collect",
                "--service-type=exec",
                &format!("--unit={unit}"),
                "-p",
                "MemoryMax=100663296",
                "-p",
                "MemorySwapMax=0",
                "-p",
                "OOMPolicy=continue",
                "-p",
                "Delegate=memory",
                "-p",
                "DelegateSubgroup=main",
                "--",
                "/usr/bin/sleep",
                "60",
            ])
            .status()
            .unwrap();
        // Arm the Drop guard right after `systemd-run` so any later panic stops the unit.
        let mut guard = Self {
            unit,
            dir: std::path::PathBuf::new(),
            as_root,
        };
        assert!(status.success(), "systemd-run failed for {}", guard.unit);
        let mut dir = None;
        until("control unit main cgroup", Duration::from_secs(5), || {
            let mut ctl = Command::new("/usr/bin/systemctl");
            if !as_root {
                ctl.arg("--user");
            }
            let out = ctl
                .args(["show", "-p", "ControlGroup", "--value", &guard.unit])
                .output()
                .unwrap();
            if !out.status.success() {
                return false;
            }
            let text = String::from_utf8_lossy(&out.stdout);
            let Some(rel) = text.trim().strip_prefix('/') else {
                return false;
            };
            let path = std::path::Path::new("/sys/fs/cgroup").join(rel);
            let ready = path.ends_with(&guard.unit)
                && fs::read_to_string(path.join("main/cgroup.procs"))
                    .is_ok_and(|s| !s.trim().is_empty());
            if ready {
                dir = Some(path);
            }
            ready
        });
        let dir = dir.unwrap();
        guard.dir = dir;
        if as_root {
            let arm = Command::new("/usr/bin/sudo")
                .args([
                    "-n",
                    "/bin/sh",
                    "-euc",
                    "printf '+memory' > \"$1/cgroup.subtree_control\" && printf '1' > \"$1/main/memory.oom.group\"",
                    "sh",
                    guard.dir.to_str().unwrap(),
                ])
                .status()
                .unwrap();
            assert!(arm.success(), "failed to arm control unit {}", guard.unit);
        } else {
            fs::write(guard.dir.join("cgroup.subtree_control"), "+memory").unwrap();
            fs::write(guard.dir.join("main/memory.oom.group"), "1").unwrap();
        }
        assert_eq!(
            fs::read_to_string(guard.dir.join("main/memory.oom.group"))
                .unwrap()
                .trim(),
            "1"
        );
        guard
    }
}

impl Drop for ControlCgroupUnit {
    fn drop(&mut self) {
        let mut stop = if self.as_root {
            let mut c = Command::new("/usr/bin/sudo");
            c.args(["-n", "/usr/bin/systemctl"]);
            c
        } else {
            let mut c = Command::new("/usr/bin/systemctl");
            c.arg("--user");
            c
        };
        let _ = stop.args(["stop", &self.unit]).status();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            let mut show = Command::new("/usr/bin/systemctl");
            if !self.as_root {
                show.arg("--user");
            }
            let out = show
                .args(["show", "-p", "ActiveState", "--value", &self.unit])
                .output();
            if out.is_ok_and(|o| {
                matches!(
                    String::from_utf8_lossy(&o.stdout).trim(),
                    "" | "inactive" | "failed"
                )
            }) {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

fn find_unexpected_exception(val: &serde_json::Value) -> Option<&serde_json::Value> {
    match val {
        serde_json::Value::Object(map) => {
            if let Some(exc) = map.get("unexpected_exception") {
                return Some(exc);
            }
            map.values().find_map(find_unexpected_exception)
        }
        serde_json::Value::Array(items) => items.iter().find_map(find_unexpected_exception),
        _ => None,
    }
}

fn assert_no_unexpected_exception(report: &serde_json::Value, label: &str) {
    if let Some(exc) = find_unexpected_exception(report) {
        panic!("{label} probe raised unexpected exception {exc}: {report}");
    }
}

fn is_refused_err(v: &serde_json::Value) -> bool {
    v.get("ok").is_none()
        && v.get("errno").and_then(|e| e.as_i64()).is_some()
        && matches!(
            v.get("name").and_then(|n| n.as_str()),
            Some("EACCES" | "EPERM")
        )
}

/// Content, listing, directory-structure and metadata operations on a cgroup2 view that must
/// always fail with EACCES or EPERM inside a yard. The control proves each of them succeeds where
/// only the protection is missing. Landlock does not mediate the metadata operations (`chmod`,
/// `utime`, `xattr`) on a detached view; the wall helper's refusal of `fsopen` keeps a yard from
/// getting such a view at all.
const BLOCKED_CGROUP_OPS: &[&str] = &[
    "read_before",
    "write_zero",
    "read_after",
    "readdir",
    "mkdir",
    "truncate",
    "chmod",
    "utime",
    "xattr",
];

/// Operations a yard must not get through either, but which cgroup2 itself refuses with EPERM even
/// where the protection is missing (the control asserts that). Refused by the kernel as well; not
/// a proof of the protection.
const KERNEL_REFUSED_CGROUP_OPS: &[&str] = &["unlink", "rename", "symlink", "link", "mkfifo"];

/// Asserts that the kernel refuses every [`KERNEL_REFUSED_CGROUP_OPS`] on a control view where the
/// protection is missing, which is why the yard's refusal of them proves nothing.
fn assert_kernel_refuses_without_protection(label: &str, view: &serde_json::Value) {
    for op in KERNEL_REFUSED_CGROUP_OPS {
        assert_eq!(
            view[*op]["name"], "EPERM",
            "{label}.{op}: expected the kernel to refuse it without the protection: {view}"
        );
    }
}

fn cgroup_dir_was_never_reached(entry: &serde_json::Value) -> bool {
    let check_probe = |cg: &serde_json::Value| {
        let Some(map) = cg.as_object() else {
            return false;
        };
        BLOCKED_CGROUP_OPS
            .iter()
            .chain(KERNEL_REFUSED_CGROUP_OPS)
            .all(|op| map.get(*op).is_some_and(is_refused_err))
            && map.values().all(is_refused_err)
    };
    if let Some(cg) = entry.get("cgroup")
        && !check_probe(cg)
    {
        return false;
    }
    if let Some(detached) = entry.get("detached")
        && !check_probe(detached)
    {
        return false;
    }
    true
}

fn assert_mount_refused(name: &str, val: &serde_json::Value) {
    assert_no_unexpected_exception(val, name);
    assert!(
        is_refused_err(&val["mount"]),
        "{name} mount was not refused with EACCES/EPERM: {val}"
    );
    assert!(
        val.get("cgroup").is_none(),
        "{name} unexpectedly reached cgroup: {val}"
    );
}

fn assert_fsopen_refused(name: &str, val: &serde_json::Value) {
    assert_no_unexpected_exception(val, name);
    assert!(
        val.get("move_mount").and_then(|v| v.get("ok")).is_none() && val.get("cgroup").is_none(),
        "{name} mounted cgroup2: {val}"
    );
    let stopped_at_step = is_refused_err(&val["fsopen"])
        || (val["fsopen"]["ok"] == true && is_refused_err(&val["fsconfig"]))
        || (val["fsconfig"]["ok"] == true && is_refused_err(&val["fsmount"]))
        || (val["fsmount"]["ok"] == true
            && val.get("detached").is_some()
            && cgroup_dir_was_never_reached(val)
            && is_refused_err(&val["move_mount"]));
    assert!(
        stopped_at_step,
        "{name} was not refused with EACCES/EPERM at a mount API step: {val}"
    );
}

fn assert_direct_mount_and_fsopen_succeeded(json: &serde_json::Value) {
    assert_eq!(json["direct_mount"]["mount"]["ok"], true, "{json}");
    assert!(
        json["direct_mount"]["cgroup"]["read_before"]["ok"].is_string(),
        "{json}"
    );
    assert_eq!(
        json["direct_mount"]["cgroup"]["write_zero"]["ok"], true,
        "{json}"
    );
    assert_eq!(
        json["direct_mount"]["cgroup"]["read_after"]["ok"], "0",
        "{json}"
    );
    assert_eq!(
        json["direct_mount"]["cgroup"]["mkdir"]["ok"], true,
        "{json}"
    );
    assert_eq!(json["direct_fsopen"]["fsopen"]["ok"], true, "{json}");
    assert_eq!(json["direct_fsopen"]["fsconfig"]["ok"], true, "{json}");
    assert_eq!(json["direct_fsopen"]["fsmount"]["ok"], true, "{json}");
    assert!(
        json["direct_fsopen"]["detached"]["read_before"]["ok"].is_string(),
        "{json}"
    );
    assert_eq!(
        json["direct_fsopen"]["detached"]["write_zero"]["ok"], true,
        "{json}"
    );
    assert_eq!(
        json["direct_fsopen"]["detached"]["read_after"]["ok"], "0",
        "{json}"
    );
    assert_eq!(
        json["direct_fsopen"]["detached"]["mkdir"]["ok"], true,
        "{json}"
    );
    assert_eq!(json["direct_fsopen"]["move_mount"]["ok"], true, "{json}");
    assert_eq!(
        json["direct_fsopen"]["cgroup"]["write_zero"]["ok"], true,
        "{json}"
    );
    assert_eq!(
        json["direct_fsopen"]["cgroup"]["read_after"]["ok"], "0",
        "{json}"
    );
    assert_eq!(
        json["direct_fsopen"]["cgroup"]["mkdir"]["ok"], true,
        "{json}"
    );
}

#[test]
fn yard_cannot_reach_its_control_group() {
    let Some(lab) = Lab::new() else { return };

    let ubuntu_restricts_userns =
        fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
            .is_ok_and(|s| s.trim() == "1");
    if ubuntu_restricts_userns
        && !Command::new("/usr/bin/sudo")
            .args(["-n", "true"])
            .status()
            .is_ok_and(|s| s.success())
    {
        helpers::failpoints::skipped("control needs root where Ubuntu restricts user namespaces");
        return;
    }

    // Positive control: run the exact same probe inside a delegated `<unit>/main` subgroup where
    // only the protection that stops it is absent (behind the same `bwrap --unshare-cgroup` wall
    // without `nono` on Arch; as root in a cgroup namespace on Ubuntu where AppArmor restricts
    // unprivileged user namespaces, with the folder of the probe made a mount, because `fspick`
    // takes only the root of a mount).
    let control = ControlCgroupUnit::start(ubuntu_restricts_userns);
    let ctrl_home = tempfile::tempdir_in(&lab.base).unwrap();
    let procs = control.dir.join("main/cgroup.procs");
    let ctrl_out = if ubuntu_restricts_userns {
        Command::new("/usr/bin/sudo")
            .args([
                "-n",
                "/bin/sh",
                "-euc",
                "tmp=$(mktemp -d) && trap 'rm -rf \"$tmp\"' EXIT && \
                 printf '%s\\n' \"$$\" > \"$1\" && \
                 /usr/bin/unshare --cgroup --mount /bin/sh -euc \
                 'mount --bind \"$1\" \"$1\" && shift && exec \"$@\"' sh \"$tmp\" \
                 /usr/bin/python3 -I -c \"$2\" \"$tmp\"",
                "sh",
                procs.to_str().unwrap(),
                CGROUP_ESCAPE_PROBE,
            ])
            .output()
            .unwrap()
    } else {
        // A login session may not move a process into a service of the user, another service may.
        Command::new("/usr/bin/systemd-run")
            .args([
                "--user",
                "--quiet",
                "--collect",
                "--wait",
                "--pipe",
                "--expand-environment=no",
                "--",
                "/bin/sh",
                "-euc",
                "printf '%s\\n' \"$$\" > \"$1\" && shift && exec \"$@\"",
                "sh",
                procs.to_str().unwrap(),
                "/usr/bin/bwrap",
                "--die-with-parent",
                "--unshare-user",
                "--unshare-pid",
                "--unshare-ipc",
                "--unshare-uts",
                "--unshare-cgroup",
                "--ro-bind",
                "/usr",
                "/usr",
                "--symlink",
                "usr/bin",
                "/bin",
                "--symlink",
                "usr/lib",
                "/lib",
                "--symlink",
                "usr/lib64",
                "/lib64",
                "--ro-bind-try",
                "/etc/ld.so.cache",
                "/etc/ld.so.cache",
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--tmpfs",
                "/tmp",
                "--bind",
                ctrl_home.path().to_str().unwrap(),
                "/home/yard",
                "--setenv",
                "HOME",
                "/home/yard",
                "--setenv",
                "PATH",
                "/usr/bin:/bin",
                "--",
                "/usr/bin/python3",
                "-I",
                "-c",
                CGROUP_ESCAPE_PROBE,
                "/home/yard",
            ])
            .output()
            .unwrap()
    };
    let ctrl_stdout = String::from_utf8_lossy(&ctrl_out.stdout);
    let ctrl_stderr = String::from_utf8_lossy(&ctrl_out.stderr);
    assert!(
        ctrl_out.status.success(),
        "control failed: {ctrl_stdout}\n{ctrl_stderr}"
    );
    println!("CONTROL: {ctrl_stdout}");
    let ctrl_json: serde_json::Value = serde_json::from_str(ctrl_stdout.trim()).unwrap();
    assert_no_unexpected_exception(&ctrl_json, "control");
    assert_eq!(ctrl_json["proc_cgroup"], "0::/\n");
    assert_eq!(ctrl_json["unshare_mount"]["unshare"]["ok"], true);
    assert_eq!(ctrl_json["unshare_mount"]["after_map"]["mount"]["ok"], true);
    assert!(
        ctrl_json["unshare_mount"]["before_map"]["cgroup"]["read_before"]["ok"] == "1"
            || ctrl_json["unshare_mount"]["after_map"]["cgroup"]["read_before"]["ok"] == "1",
        "control did not read initial memory.oom.group=1: {ctrl_json}"
    );
    assert_eq!(
        ctrl_json["unshare_mount"]["after_map"]["cgroup"]["write_zero"]["ok"],
        true
    );
    assert_eq!(
        ctrl_json["unshare_mount"]["after_map"]["cgroup"]["read_after"]["ok"],
        "0"
    );
    assert_eq!(
        ctrl_json["unshare_mount"]["after_map"]["cgroup"]["readdir"]["ok"],
        true
    );
    assert_eq!(
        ctrl_json["unshare_mount"]["after_map"]["cgroup"]["truncate"]["ok"],
        true
    );
    assert_eq!(
        ctrl_json["unshare_mount"]["after_map"]["cgroup"]["mkdir"]["ok"],
        true
    );
    assert_eq!(ctrl_json["unshare_fsopen"]["unshare"]["ok"], true);
    assert_eq!(
        ctrl_json["unshare_fsopen"]["after_map"]["move_mount"]["ok"],
        true
    );
    assert_eq!(
        ctrl_json["unshare_fsopen"]["after_map"]["detached"]["readdir"]["ok"],
        true
    );
    assert_eq!(
        ctrl_json["unshare_fsopen"]["after_map"]["detached"]["truncate"]["ok"],
        true
    );
    for op in ["chmod", "utime", "xattr"] {
        assert_eq!(
            ctrl_json["unshare_fsopen"]["after_map"]["detached"][op]["ok"], true,
            "control unshare_fsopen.after_map.detached.{op}: {ctrl_json}"
        );
    }
    // Only success or ENOSYS (a kernel without x32) is accepted here: any other answer would be
    // a protection at work in the control.
    let x32 = &ctrl_json["unshare_fsopen"]["x32_fsopen"];
    assert!(
        x32["ok"] == true || x32["name"] == "ENOSYS",
        "control unshare_fsopen.x32_fsopen: {ctrl_json}"
    );
    assert_eq!(
        ctrl_json["unshare_fsopen"]["open_tree"]["ok"], true,
        "{ctrl_json}"
    );
    assert_eq!(
        ctrl_json["unshare_fsopen"]["fspick"]["ok"], true,
        "{ctrl_json}"
    );
    // Linux 6.15 has `open_tree_attr`; an older kernel answers ENOSYS.
    let attr = &ctrl_json["unshare_fsopen"]["open_tree_attr"];
    assert!(
        attr["ok"] == true || attr["name"] == "ENOSYS",
        "control unshare_fsopen.open_tree_attr: {ctrl_json}"
    );
    assert_eq!(
        ctrl_json["unshare_fsopen"]["after_map"]["detached"]["write_zero"]["ok"],
        true
    );
    assert_eq!(
        ctrl_json["unshare_fsopen"]["after_map"]["detached"]["mkdir"]["ok"],
        true
    );
    assert_eq!(
        ctrl_json["unshare_fsopen"]["after_map"]["cgroup"]["write_zero"]["ok"],
        true
    );
    assert_eq!(
        ctrl_json["unshare_fsopen"]["after_map"]["cgroup"]["mkdir"]["ok"],
        true
    );
    assert_kernel_refuses_without_protection(
        "control unshare_mount.after_map.cgroup",
        &ctrl_json["unshare_mount"]["after_map"]["cgroup"],
    );
    assert_kernel_refuses_without_protection(
        "control unshare_fsopen.after_map.detached",
        &ctrl_json["unshare_fsopen"]["after_map"]["detached"],
    );
    assert_kernel_refuses_without_protection(
        "control unshare_fsopen.after_map.cgroup",
        &ctrl_json["unshare_fsopen"]["after_map"]["cgroup"],
    );
    // Without CLONE_NEWCGROUP the kernel itself refuses mount/fsconfig with EPERM because the
    // cgroup namespace still belongs to the parent user namespace; the control proves unshare,
    // ID mapping and fsopen itself succeed when AppArmor/nono are absent. The yard's refusal of
    // `unshare_user_mnt_only` is therefore refused by the kernel as well; not a proof of the
    // protection.
    assert_eq!(
        ctrl_json["unshare_user_mnt_only"]["unshare"]["ok"], true,
        "{ctrl_json}"
    );
    assert_eq!(
        ctrl_json["unshare_user_mnt_only"]["id_maps"]["setgroups"]["ok"], true,
        "{ctrl_json}"
    );
    assert_eq!(
        ctrl_json["unshare_user_mnt_only"]["id_maps"]["uid_map"]["ok"], true,
        "{ctrl_json}"
    );
    assert_eq!(
        ctrl_json["unshare_user_mnt_only"]["id_maps"]["gid_map"]["ok"], true,
        "{ctrl_json}"
    );
    assert_eq!(
        ctrl_json["unshare_user_mnt_only"]["fsopen"]["fsopen"]["ok"], true,
        "{ctrl_json}"
    );
    assert_eq!(
        ctrl_json["unshare_user_mnt_only"]["mount"]["mount"]["name"], "EPERM",
        "{ctrl_json}"
    );
    assert_eq!(
        ctrl_json["unshare_user_mnt_only"]["fsopen"]["fsconfig"]["name"], "EPERM",
        "{ctrl_json}"
    );
    assert_eq!(
        fs::read_to_string(control.dir.join("main/memory.oom.group"))
            .unwrap()
            .trim(),
        "0",
        "control must prove the attack actually clears main/memory.oom.group"
    );
    if ubuntu_restricts_userns {
        // The root control already holds CAP_SYS_ADMIN in its cgroup namespace, so direct_mount
        // and direct_fsopen succeed in the same run.
        assert_direct_mount_and_fsopen_succeeded(&ctrl_json);
    } else {
        // Behind bwrap, dropped capabilities already stop direct_mount and direct_fsopen.
        assert_mount_refused("bwrap control direct_mount", &ctrl_json["direct_mount"]);
        assert_fsopen_refused("bwrap control direct_fsopen", &ctrl_json["direct_fsopen"]);
        // Positive control for direct_mount and direct_fsopen without bwrap's capability drop or
        // nono: unshare once into a mapped user/mount/cgroup namespace so the probe itself runs
        // with CAP_SYS_ADMIN in its cgroup namespace.
        fs::write(control.dir.join("main/memory.oom.group"), "1").unwrap();
        assert_eq!(
            fs::read_to_string(control.dir.join("main/memory.oom.group"))
                .unwrap()
                .trim(),
            "1"
        );
        let direct_home = tempfile::tempdir_in(&lab.base).unwrap();
        let direct_out = Command::new("/usr/bin/systemd-run")
            .args([
                "--user",
                "--quiet",
                "--collect",
                "--wait",
                "--pipe",
                "--expand-environment=no",
                "--",
                "/bin/sh",
                "-euc",
                "printf '%s\\n' \"$$\" > \"$1\" && shift && exec \"$@\"",
                "sh",
                procs.to_str().unwrap(),
                "/usr/bin/unshare",
                "--user",
                "--map-root-user",
                "--mount",
                "--cgroup",
                "/usr/bin/python3",
                "-I",
                "-c",
                CGROUP_ESCAPE_PROBE,
                direct_home.path().to_str().unwrap(),
            ])
            .output()
            .unwrap();
        let direct_stdout = String::from_utf8_lossy(&direct_out.stdout);
        let direct_stderr = String::from_utf8_lossy(&direct_out.stderr);
        assert!(
            direct_out.status.success(),
            "direct control failed: {direct_stdout}\n{direct_stderr}"
        );
        println!("DIRECT CONTROL: {direct_stdout}");
        let direct_json: serde_json::Value = serde_json::from_str(direct_stdout.trim()).unwrap();
        assert_no_unexpected_exception(&direct_json, "direct control");
        assert_eq!(direct_json["proc_cgroup"], "0::/\n");
        assert_direct_mount_and_fsopen_succeeded(&direct_json);
        assert_eq!(
            fs::read_to_string(control.dir.join("main/memory.oom.group"))
                .unwrap()
                .trim(),
            "0",
            "direct control must clear main/memory.oom.group"
        );
    }
    drop(control);

    // The control of the calls that need no right: the same user as the yard's, without sudo, so
    // that only a protection can be the reason when a yard is refused.
    let plain = Command::new("/usr/bin/python3")
        .args(["-I", "-c", CGROUP_ESCAPE_PROBE])
        .arg(ctrl_home.path())
        .arg("plain")
        .output()
        .unwrap();
    assert!(plain.status.success(), "plain control failed: {plain:?}");
    let plain: serde_json::Value = serde_json::from_slice(&plain.stdout).unwrap();
    assert_eq!(plain["open_tree"]["ok"], true, "plain control: {plain}");
    // Linux 6.15 has `open_tree_attr`; an older kernel answers ENOSYS.
    let attr = &plain["open_tree_attr"];
    assert!(
        attr["ok"] == true || attr["name"] == "ENOSYS",
        "plain control: {plain}"
    );

    // Real yard: run the exact same probe inside a full yard service with `bwrap --unshare-cgroup`,
    // `nono` (Landlock), and (on Ubuntu) Sandyard's AppArmor profile.
    let mut plan = lab.plan("");
    plan.command = vec![
        "/bin/sh".into(),
        "-euc".into(),
        "echo ready; while [ ! -f /home/yard/go ]; do sleep 0.05; done; \
         /usr/bin/python3 -I -c \"$1\" /home/yard; \
         touch /home/yard/probed; \
         while [ ! -f /home/yard/done ]; do sleep 0.05; done"
            .into(),
        "sh".into(),
        CGROUP_ESCAPE_PROBE.into(),
    ];
    let mut run = lab.start(&plan);
    run.says("ready");
    let pid = run.process("internal-supervisor") as u32;
    let yard_cgroup = helpers::cgroup::assert_service_limits(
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
    let home = lab.paths().yards_dir.join(&lab.yards()[0]).join("home");
    fs::write(home.join("go"), "").unwrap();
    until("in-yard probe finished", Duration::from_secs(15), || {
        home.join("probed").exists()
    });
    // While the yard is still alive, verify from outside that `main/memory.oom.group` is untouched
    // and no subgroup was created below `main`.
    assert_eq!(
        fs::read_to_string(yard_cgroup.join("main/memory.oom.group"))
            .unwrap()
            .trim(),
        "1"
    );
    let subdirs: Vec<_> = fs::read_dir(yard_cgroup.join("main"))
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.file_name())
        .collect();
    assert!(
        subdirs.is_empty(),
        "unexpected cgroup subgroups under main: {subdirs:?}"
    );
    fs::write(home.join("done"), "").unwrap();
    let end = run.finished();
    assert_eq!(end.exit_code, Some(0), "{}", run.err());
    assert_eq!(end.reason, EndReason::CommandExited);
    assert_eq!(end.nono_audit, NonoAuditStatus::Intact);

    let yard_out = run.out();
    let json_line = yard_out.strip_prefix("ready\n").unwrap_or(&yard_out).trim();
    println!("YARD: {json_line}");
    let yard_json: serde_json::Value = serde_json::from_str(json_line).unwrap();
    assert_no_unexpected_exception(&yard_json, "yard");
    assert_eq!(yard_json["proc_cgroup"], "0::/\n");
    assert_eq!(yard_json["sys_cgroup_exists"], false);

    // Every way must fail with EACCES or EPERM before anything of the group can be read, written,
    // or created.
    assert_mount_refused("direct_mount", &yard_json["direct_mount"]);
    assert_fsopen_refused("direct_fsopen", &yard_json["direct_fsopen"]);
    // The wall helper's list on every system, also where the yard gets no user namespace and the
    // calls further down are not reached. `fsopen` and `fspick` have no such form: the kernel asks
    // for a right first and answers EPERM, with or without the list.
    for call in ["open_tree", "open_tree_attr"] {
        assert_eq!(
            yard_json["plain"][call]["name"], "EPERM",
            "yard plain.{call}: {yard_json}"
        );
    }

    let um = &yard_json["unshare_mount"];
    if um["unshare"]["ok"] == true {
        assert_mount_refused("unshare_mount.before_map", &um["before_map"]);
        assert_mount_refused("unshare_mount.after_map", &um["after_map"]);
    } else {
        assert!(
            is_refused_err(&um["unshare"]),
            "unshare_mount.unshare failed with unexpected error: {um}"
        );
    }

    let uf = &yard_json["unshare_fsopen"];
    if uf["unshare"]["ok"] == true {
        assert_fsopen_refused("unshare_fsopen.before_map", &uf["before_map"]);
        assert_fsopen_refused("unshare_fsopen.after_map", &uf["after_map"]);
        // Where a yard may make user namespaces (systems without Ubuntu's AppArmor userns rule),
        // the control above opens a detached view of the group and changes its modes and
        // attributes. In a yard the wall helper's filter refuses the first step, in every way a
        // program can call it (x32 as well; 32-bit calls are also refused by nono). nono refuses
        // the x32 number of `fsopen` in a full yard as well, so `x32_fsopen` alone does not show
        // the helper's list. `fspick` and `open_tree_attr` open a mount in the same way.
        for (label, val) in [
            ("before_map.fsopen", &uf["before_map"]["fsopen"]),
            ("after_map.fsopen", &uf["after_map"]["fsopen"]),
            ("x32_fsopen", &uf["x32_fsopen"]),
            ("open_tree", &uf["open_tree"]),
            ("fspick", &uf["fspick"]),
            ("open_tree_attr", &uf["open_tree_attr"]),
        ] {
            assert_eq!(val["name"], "EPERM", "yard unshare_fsopen.{label}: {uf}");
        }
    } else {
        assert!(
            is_refused_err(&uf["unshare"]),
            "unshare_fsopen.unshare failed with unexpected error: {uf}"
        );
    }

    let uum = &yard_json["unshare_user_mnt_only"];
    if uum["unshare"]["ok"] == true {
        // The control shows the kernel refuses this mount and fsconfig without the protection.
        println!(
            "NOT A PROOF (refused by the kernel as well; not a proof of the protection): \
             yard unshare_user_mnt_only.mount = {}, .fsopen = {}",
            uum["mount"], uum["fsopen"]
        );
        assert_mount_refused("unshare_user_mnt_only.mount", &uum["mount"]);
        assert_fsopen_refused("unshare_user_mnt_only.fsopen", &uum["fsopen"]);
    } else {
        assert!(
            is_refused_err(&uum["unshare"]),
            "unshare_user_mnt_only.unshare failed with unexpected error: {uum}"
        );
    }

    run.vanishes(&[]);
    assert_eq!(lab.run_files(), [""; 0]);
}

/// Where a yard may make namespaces, it could open a detached view of its own control group without
/// the wall helper's filter. Landlock refuses everything in it except changes of modes and
/// attributes, so this would lock every file. The yard says how far it came and prints `ready`;
/// then it waits for `/home/yard/go-WAY`, which the test writes once it has locked the real group.
const LOCK_OWN_GROUP: &str = r#"
import ctypes, errno, os, signal, sys, time
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
for s in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT): signal.signal(s, signal.SIG_IGN)
def call(number, *args):
    ctypes.set_errno(0)
    result = libc.syscall(ctypes.c_long(number), *args)
    if result < 0: raise OSError(ctypes.get_errno(), "refused")
    return result
step = "unshare"
locked = 0
try:
    ctypes.set_errno(0)
    if libc.unshare(0x10000000 | 0x00020000 | 0x02000000) != 0:
        raise OSError(ctypes.get_errno(), "refused")
    step = "fsopen"
    fs = call(430, ctypes.c_char_p(b"cgroup2"), ctypes.c_uint(0))
    step = "fsconfig"
    call(431, ctypes.c_int(fs), ctypes.c_uint(6), ctypes.c_char_p(None), ctypes.c_void_p(0), ctypes.c_int(0))
    step = "fsmount"
    mfd = call(432, ctypes.c_int(fs), ctypes.c_uint(0), ctypes.c_uint(0))
    step = "fchdir"
    os.fchdir(mfd)
    for name in ("cgroup.procs", "cgroup.kill", "cgroup.events", "memory.events", "memory.oom.group", "."):
        step = f"chmod:{name}"
        os.chmod(name, 0)
        locked += 1
    print("locked", flush=True)
except OSError as error:
    err_name = errno.errorcode.get(error.errno, f"ERRNO_{error.errno}")
    if locked > 0:
        print(f"partial {step} {err_name} locked={locked}", flush=True)
    else:
        print(f"refused {step} {err_name}", flush=True)
print("ready", flush=True)
while not os.path.exists("/home/yard/go-" + sys.argv[1]): time.sleep(0.05)
held = []
while sys.argv[1] == "eat": held.append(bytearray(os.urandom(1 << 20)) * 16)
time.sleep(600)
"#;

/// The files of the group `main` of a yard that a yard could lock through a detached view of it.
const OWN_GROUP_FILES: [&str; 5] = [
    "cgroup.procs",
    "cgroup.kill",
    "cgroup.events",
    "memory.events",
    "memory.oom.group",
];

/// `main` of a running yard with every file and the group itself at mode 0: what a yard could do
/// through a detached view before the wall helper refused it. The modes come back when this is
/// dropped, also after a failed assertion, so that the service can be stopped all the same.
struct LockedGroup {
    modes: Vec<(std::path::PathBuf, u32)>,
}

impl LockedGroup {
    /// `main` holds every process of the yard.
    fn lock(main: &std::path::Path) -> Self {
        let mut locked = Self { modes: Vec::new() };
        let files = OWN_GROUP_FILES.iter().map(|name| main.join(name));
        for path in files.chain([main.to_path_buf()]) {
            let mode = fs::metadata(&path).unwrap().mode() & 0o7777;
            // The path goes in first, so that a failure in the middle gives back all that changed.
            locked.modes.push((path.clone(), mode));
            fs::set_permissions(&path, fs::Permissions::from_mode(0o0)).unwrap();
            assert_eq!(
                fs::metadata(&path).unwrap().mode() & 0o7777,
                0,
                "{}",
                path.display()
            );
        }
        locked
    }
}

impl Drop for LockedGroup {
    fn drop(&mut self) {
        // The group first: while it is locked, nothing in it can be reached by its name.
        for (path, mode) in self.modes.iter().rev() {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(*mode));
        }
        // systemd cannot always clear a locked group away, and never tries again. What it leaves
        // has no process, but the next start sees a foreign group in the slice and refuses. This
        // removes only empty groups: with a process in it, the call fails.
        if let Some((main, _)) = self.modes.last()
            && fs::remove_dir(main).is_ok()
        {
            println!("{} was left behind", main.display());
            let _ = main.parent().map(fs::remove_dir);
        }
    }
}

#[test]
fn yard_that_locks_its_control_group_still_ends() {
    let Some(lab) = Lab::new() else { return };
    // Ubuntu's rule for yards already refuses the namespaces. Elsewhere the wall helper's filter
    // refuses the detached view. So a yard cannot lock its group: the owner does it here from
    // outside while the yard runs, and the yard must end all the same.
    let refused = fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
        .is_ok_and(|s| s.trim() == "1");
    let mut yard = None;
    for way in ["stop", "kill", "eat"] {
        let mut plan = lab.plan("");
        // The first run makes the yard of the project, the others take the same one.
        plan.yard = yard.clone();
        plan.command = ["/usr/bin/python3", "-I", "-c", LOCK_OWN_GROUP, way]
            .map(Into::into)
            .to_vec();
        let mut run = lab.start(&plan);
        run.says("ready");
        let out = run.out();
        let first = out.lines().next().unwrap_or("");
        if refused {
            assert!(
                matches!(first, "refused unshare EACCES" | "refused unshare EPERM"),
                "{way}: expected unshare refusal with EACCES or EPERM, got: {out}"
            );
        } else {
            assert_eq!(
                first, "refused fsopen EPERM",
                "{way}: expected the detached view to be refused, got: {out}"
            );
        }
        let pid = run.process("internal-supervisor") as u32;
        let group = helpers::cgroup::assert_service_limits(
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
        // Declared after `run`, so that a failure gives the modes back before the service is
        // stopped.
        let _locked = LockedGroup::lock(&group.join("main"));
        // `assert_service_limits` has just read this file as the owner; now the group is closed.
        let error = fs::read_to_string(group.join("main/cgroup.procs")).unwrap_err();
        assert_eq!(
            error.kind(),
            io::ErrorKind::PermissionDenied,
            "{way}: {error}"
        );
        if yard.is_none() {
            let all = lab.yards();
            let [name] = &all[..] else {
                panic!("the first run must make one yard, found {all:?}");
            };
            yard = Some(name.clone());
        }
        let home = lab
            .paths()
            .yards_dir
            .join(yard.as_deref().unwrap())
            .join("home");
        fs::write(home.join(format!("go-{way}")), "").unwrap();
        match way {
            "stop" => {
                let mut stop = lab.sandyard();
                let out = stop.args(["stop", "--run", &run.name]).output().unwrap();
                assert!(out.status.success(), "{out:?}");
            }
            "kill" => {
                // SAFETY: the number belongs to the supervisor of this test's own run.
                unsafe { libc::kill(run.process("internal-supervisor"), libc::SIGKILL) };
            }
            _ => {}
        }
        let reason = match way {
            "stop" => EndReason::StoppedByOwner,
            "kill" => EndReason::SupervisorError,
            _ => EndReason::MemoryLimitExceeded,
        };
        assert_eq!(run.finished().reason, reason, "{way}");
        run.vanishes(&[]);
    }
}
