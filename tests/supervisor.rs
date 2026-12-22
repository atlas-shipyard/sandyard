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

/// The program lies where mise puts it, below the home of this run. The supervisor finds out by
/// itself whose home that is.
#[test]
fn a_program_from_a_tool_folder_runs_and_cannot_be_changed() {
    let Some(lab) = Lab::new() else { return };
    let dir = lab.base.join(".local/share/mise/installs/claude/2.1.346");
    fs::create_dir_all(&dir).unwrap();
    let program = dir.join("claude");
    let script = "#!/bin/sh\necho \"tool $1\"; touch \"$0\"; echo more >> \"$0\"\nexit 7\n";
    let src = program.with_extension("src");
    fs::write(&src, script).unwrap();
    fs::set_permissions(&src, fs::Permissions::from_mode(0o755)).unwrap();
    helpers::install(&src, &program);
    fs::remove_file(&src).unwrap();
    // Outside, the same program can change itself.
    let outside = Command::new(&program).arg("outside").output().unwrap();
    assert_eq!(outside.status.code(), Some(7), "{outside:?}");
    assert_eq!(outside.stderr, b"");
    assert!(fs::read_to_string(&program).unwrap().ends_with("more\n"));
    fs::write(&src, script).unwrap();
    fs::set_permissions(&src, fs::Permissions::from_mode(0o755)).unwrap();
    helpers::install(&src, &program);
    fs::remove_file(&src).unwrap();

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
    let Some(lab) = Lab::new() else { return };
    let python = ["/usr/bin/python3", "-I", "-c", FILL];
    // The control: outside, the same program writes all of it.
    let free = lab.base.join("fill");
    let mut own = Command::new(python[0]);
    let out = own.args(&python[1..]).arg(&free).output().unwrap();
    let seen = String::from_utf8(out.stdout).unwrap();
    assert!(seen.ends_with("complete\n"), "the control failed: {seen}");

    let mut plan = lab.plan("");
    let places = ["/tmp/fill", "/dev/shm/fill"];
    plan.command = python
        .iter()
        .chain(&places)
        .map(|w| w.to_string())
        .collect();
    let mut run = lab.start(&plan);
    assert_eq!(run.finished().exit_code, Some(0), "{}", run.err());
    // The size that the plan of this test gives to each temporary folder.
    let full = format!("size {}\nENOSPC\n", 32 << 20);
    assert_eq!(run.out(), full.repeat(2));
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
    let mut run = lab.start(&plan);
    run.says("ready");
    let end = run.finished();
    assert_eq!(
        (end.reason, end.exit_code),
        (EndReason::TimeLimitExceeded, None)
    );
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
        owner.program(
            &format!("tools/{bin_name}"),
            &format!("#!/bin/sh\necho {marker}\n"),
        );
        let mut window = Window::new(40, 120);
        let mut launcher = window.start(&mut owner.run(&[kind.as_str()]));
        window.read_to(&format!("{marker}\r\n"));
        assert_eq!(launcher.end().code(), Some(0), "{kind}");
    }

    owner.nothing_is_left();
}
