//! The owner and the agent learn what was blocked and how to allow it.

mod helpers;

use helpers::{failpoints::*, terminal::Window};
use sandyard::{hints::*, types::*};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Command,
    sync::atomic::{AtomicBool, Ordering},
    thread,
};

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        roles();
    }
    role
};

fn event(host: &str, port: u16, rule: &str, decision: ConnectionDecision) -> LogEvent {
    LogEvent::Connection {
        time: Timestamp::from_unix_ms(0),
        source: EventSource::Nono,
        host: host.to_owned(),
        port,
        decision,
        rule: rule.to_owned(),
        address: None,
        bytes_sent: 0,
        bytes_received: 0,
        count: 1,
    }
}

fn hint(host: &str, port: u16, rule: &str) -> BlockedHint {
    blocked_hint(&event(host, port, rule, ConnectionDecision::Blocked), &[]).unwrap()
}

#[test]
fn an_unlisted_name_gives_the_exact_command() {
    for (host, port, rule, command) in [
        ("registry.npmjs.org", 443, "nono", "registry.npmjs.org"),
        ("a.example", 443, "not-on-list", "a.example"),
        ("a.example", 22, "nono", "a.example:22"),
        // The same server in the one spelling that the rules know.
        ("A.Example.", 443, "nono", "a.example"),
    ] {
        let hint = hint(host, port, rule);
        assert_eq!(hint.allow_command, format!("sandyard allow {command}"));
        assert_eq!(
            format_owner_hint(&hint),
            format!(
                "  blocked  {host}, port {port}. Not on the list.\n           To allow it from \
                 the next start: sandyard allow {command}\n"
            )
        );
    }
    let allowed = event("a.example", 443, "on-list", ConnectionDecision::Allowed);
    assert_eq!(blocked_hint(&allowed, &[]), None);
    // A connection that never said where it wants to go.
    let nameless = event("", 0, "connection-lost", ConnectionDecision::Blocked);
    assert_eq!(blocked_hint(&nameless, &[]), None);
}

/// A deny for a missing proxy sign-in from nono is not a blocked server, so it gives no hint.
/// The controls keep their hints: rule `nono` from nono, and `no-sign-in` from the filter,
/// which never uses this word.
#[test]
fn no_sign_in_from_nono_gives_no_hint() {
    let with_source =
        |host: &str, port: u16, rule: &str, source: EventSource| LogEvent::Connection {
            time: Timestamp::from_unix_ms(0),
            source,
            host: host.to_owned(),
            port,
            decision: ConnectionDecision::Blocked,
            rule: rule.to_owned(),
            address: None,
            bytes_sent: 0,
            bytes_received: 0,
            count: 1,
        };
    let listed = [AllowedServer {
        host: "shop.example".to_owned(),
        port: 443,
    }];
    for servers in [&[][..], &listed[..]] {
        for (host, port) in [("git.sandyard.internal", 80), ("shop.example", 443)] {
            assert_eq!(
                blocked_hint(
                    &with_source(host, port, "no-sign-in", EventSource::Nono),
                    servers
                ),
                None,
                "{host}:{port} from nono"
            );
            assert!(
                blocked_hint(&with_source(host, port, "nono", EventSource::Nono), servers)
                    .is_some(),
                "{host}:{port} with rule nono"
            );
            assert!(
                blocked_hint(
                    &with_source(host, port, "no-sign-in", EventSource::Filter),
                    servers
                )
                .is_some(),
                "{host}:{port} from the filter"
            );
        }
        // The first request of a working program also comes without the sign-in.
        assert_eq!(
            blocked_hint(
                &with_source("registry.npmjs.org", 443, "no-sign-in", EventSource::Nono),
                servers
            ),
            None
        );
        let listed = hint("registry.npmjs.org", 443, "not-on-list");
        assert_eq!(listed.reason, "Not on the list.");
        assert_eq!(listed.allow_command, "sandyard allow registry.npmjs.org");
        assert!(!listed.reason.contains("npm 9.2"));
    }
}

/// With pushing on, GitHub's SSH servers are closed through the key-route list. The hint says
/// that it is Git over SSH, closed because of pushing, and that no `allow` opens it.
#[test]
fn closed_ssh_to_github_is_named_as_such() {
    for (host, port) in [
        ("github.com", 22),
        ("GitHub.com.", 22),
        ("ssh.github.com", 443),
        ("ssh.github.com", 22),
    ] {
        let hint = hint(host, port, "key-route-only");
        assert_eq!(hint.allow_command, "", "{host}:{port}");
        assert!(
            hint.reason
                .starts_with("Git over SSH to GitHub is closed while pushing is on"),
            "{hint:?}"
        );
        assert!(hint.reason.contains("Git route"), "{hint:?}");
    }
    // The control: another server of a key route keeps its own words, and GitHub over HTTPS is
    // not named as SSH.
    for (host, port) in [("api.example", 443), ("github.com", 443)] {
        let hint = hint(host, port, "key-route-only");
        assert_eq!(
            hint.reason,
            "This server is reached only through its key route, never directly."
        );
    }
}

#[test]
fn shortened_server_names_give_no_command() {
    let name = format!("{}example", "a.".repeat(60));
    sandyard::rules::validate_server_target(&name).unwrap();
    for rule in ["nono", "not-on-list"] {
        let hint = hint(&name, 443, rule);
        assert_eq!(hint.allow_command, "");
        assert_eq!(
            hint.reason,
            "The server name was shortened. Check the full name before allowing it."
        );
        assert!(!format_owner_hint(&hint).contains("To allow"));
    }
}

#[test]
fn a_name_that_is_no_server_name_gives_no_command() {
    let long = format!("{}.example", "a.".repeat(60));
    for name in [
        "a.example;id",
        "$(id).example",
        "`id`.example",
        "a.example --global",
        "--global",
        "-a.example",
        "a.example\nsandyard allow b.example",
        "a.example\rsandyard",
        "\x1b[2Ja.example",
        "a.example\u{202e}",
        "a.example'",
        "a.example\"",
        "a.example\\",
        r"a\…(1 more bytes)",
        "a.example#",
        "a.example/..",
        "a.example:22",
        "*.example",
        "*",
        "~",
        ".",
        "127.0.0.1",
        "[::1]",
        "dev",
        "notlocalhost",
        "bücher.example",
        &long,
    ] {
        let hint = hint(name, 443, "nono");
        let text = format_owner_hint(&hint);
        assert_eq!(hint.allow_command, "", "{name}");
        assert!(!text.contains("To allow"), "{text}");
        if name == long {
            assert!(text.ends_with(
                ". The server name was shortened. Check the full name before allowing it.\n"
            ));
        } else {
            assert!(text.ends_with(". This is no name of a server that can be allowed.\n"));
        }
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(
            !text
                .trim_end()
                .contains(|c: char| c.is_control() || c == '\u{202e}')
        );
        assert!(text.chars().count() < 250, "{text}");
    }
}

#[test]
fn no_command_is_shown_where_none_would_help() {
    for (port, rule, reason) in [
        (
            80,
            "plain-http",
            "Port 80 is not encrypted and is never allowed.",
        ),
        (80, "nono", "Port 80 is not encrypted and is never allowed."),
        (
            443,
            "address-refused",
            "Refused by the filter: address-refused.",
        ),
        (443, "not\x1btls", r"Refused by the filter: not\x1btls."),
    ] {
        let hint = hint("a.example", port, rule);
        assert_eq!(
            (hint.reason.as_str(), hint.allow_command.as_str()),
            (reason, "")
        );
    }
}

#[test]
fn only_a_server_that_is_not_listed_gets_a_command() {
    let listed = ["pass.example", "metadata.google.internal", "localhost"];
    let servers = listed.map(|name| AllowedServer {
        host: name.to_owned(),
        port: 443,
    });
    let (refused, never) = ("On the list, but refused.", "This name is never allowed.");
    let missing = "Not on the list.";
    for (host, port, rule, reason, command) in [
        ("pass.example", 443, "nono", refused, ""),
        ("PASS.Example.", 443, "nono", refused, ""),
        ("pass.example", 8443, "nono", missing, "pass.example:8443"),
        (
            "pass.example",
            8443,
            "not-on-list",
            missing,
            "pass.example:8443",
        ),
        ("other.example", 443, "nono", missing, "other.example"),
        ("metadata.google.internal", 443, "nono", never, ""),
        ("Metadata.Azure.Internal.", 8443, "nono", never, ""),
        ("localhost", 443, "nono", never, ""),
        ("LOCALHOST.", 443, "nono", never, ""),
        ("a.localhost", 443, "nono", never, ""),
        ("a.notlocalhost", 443, "nono", missing, "a.notlocalhost"),
    ] {
        let event = event(host, port, rule, ConnectionDecision::Blocked);
        let hint = blocked_hint(&event, &servers).unwrap();
        assert_eq!(hint.reason, reason, "{host}:{port}");
        let shown = match command {
            "" => String::new(),
            server => format!("sandyard allow {server}"),
        };
        assert_eq!(hint.allow_command, shown, "{host}:{port}");
    }
}

#[test]
fn the_list_for_the_agent_has_a_limit_and_ends_with_a_whole_line() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let path = dir.path().join("blocked");
    let written = |hints: &[BlockedHint]| {
        write_agent_blocked_file(&path, hints).unwrap();
        fs::read_to_string(&path).unwrap()
    };
    assert_eq!(
        written(&[]),
        "Nothing has been blocked in this run so far.\n"
    );
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let few: Vec<_> = (1..4).map(|n| hint("a.example", n, "nono")).collect();
    let text = written(&few);
    assert!(
        few.iter().all(|h| text.contains(&format_owner_hint(h))),
        "{text}"
    );
    assert!(!text.contains("more"));

    let long = "漢".repeat(90);
    let many: Vec<_> = (0..10_000)
        .map(|n| hint(&format!("{n}{long}"), 443, "nono"))
        .collect();
    let text = written(&many);
    println!("{} bytes", text.len());
    assert!(text.len() <= MAX_BLOCKED_FILE_BYTES && text.len() > MAX_BLOCKED_FILE_BYTES / 2);
    assert!(text.ends_with(
        "be allowed.\nThere may be more. The owner sees all of them with: sandyard log\n"
    ));
    // Not all are in the list, also when the list is short.
    let full: Vec<_> = (1..=MAX_HINTS as u16).map(|n| hint("a", n, "x")).collect();
    assert!(written(&full).contains("There may be more."));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn nobody_reads_half_of_the_list() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let path = dir.path().join("blocked");
    let hints: Vec<_> = (1..=90).map(|n| hint("a.example", n, "nono")).collect();
    let versions = [&hints[..1], &hints[..]].map(|hints| {
        write_agent_blocked_file(&path, hints).unwrap();
        (hints, fs::read(&path).unwrap())
    });
    let stop = AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..2000 {
                for (hints, _) in &versions {
                    write_agent_blocked_file(&path, hints).unwrap();
                }
            }
            stop.store(true, Ordering::Relaxed);
        });
        let mut seen = [0, 0];
        while !stop.load(Ordering::Relaxed) {
            let text = fs::read(&path).unwrap();
            let which = versions.iter().position(|(_, whole)| *whole == text);
            seen[which.expect("a whole list")] += 1;
        }
        println!("{seen:?}");
    });
}

// ---------------------------------------------------------------------------
// Whole runs
// ---------------------------------------------------------------------------

/// What a program may try with the list, in the folder `sys.argv[1]`.
const CHANGE: &str = r#"
import os, sys, time
folder = sys.argv[1]
blocked = folder + '/blocked'
def attempt(what, f):
    try: f(); print(what, 'worked')
    except OSError as e: print(what, e.strerror)
def put(path, mode):
    with open(path, mode) as f: f.write('planted')
attempt('mode', lambda: os.chmod(blocked, 0o644))
attempt('write', lambda: put(blocked, 'r+'))
attempt('append', lambda: put(blocked, 'a'))
attempt('new', lambda: put(folder + '/new', 'w'))
attempt('link', lambda: os.symlink('/etc/passwd', folder + '/link'))
attempt('rename', lambda: os.rename(blocked, folder + '/old'))
attempt('remove', lambda: os.remove(folder + '/old' if os.path.exists(folder + '/old') else blocked))
def replace():
    # The whole folder goes aside, and a list of one's own takes the place of the other.
    os.rename(folder, folder + '-aside')
    os.mkdir(folder)
    put(blocked, 'w')
attempt('replace', replace)
"#;

#[test]
fn the_agent_and_the_owner_read_the_same_at_once_and_the_agent_cannot_change_it() {
    let Some(lab) = Lab::new() else { return };
    // The control: in a folder of the owner, every attempt works.
    let own = lab.base.join("own");
    fs::create_dir(&own).unwrap();
    fs::write(own.join("blocked"), "").unwrap();
    let python = |folder: &Path| {
        let mut python = Command::new("/usr/bin/python3");
        python.args(["-I", "-c", CHANGE]).arg(folder);
        let out = python.output().unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    let names = ["mode", "write", "append", "new", "link", "rename", "remove"];
    let all = names.into_iter().chain(["replace"]);
    let worked: String = all.map(|name| format!("{name} worked\n")).collect();
    assert_eq!(python(&own), worked);

    let script = format!(
        "cat /run/sandyard/blocked
        curl -s --max-time 20 https://forbidden.example/
        curl -s --max-time 20 https://second.example:8443/
        n=0; until grep -q second /run/sandyard/blocked; do
            n=$((n+1)); [ $n -lt 200 ] || exit 9; sleep 0.05; done
        python3 -I -c \"{CHANGE}\" /run/sandyard
        ls -A /run/sandyard; cat /run/sandyard/blocked; echo ready; sleep 600"
    );
    let mut run = lab.start(&lab.plan(&script));
    run.says("ready");
    let out = run.out();
    println!("{out}");
    let lines: Vec<_> = out.lines().collect();
    assert_eq!(lines[0], "Nothing has been blocked in this run so far.");
    let refused: Vec<_> = names
        .map(|name| format!("{name} Read-only file system"))
        .into();
    assert_eq!(lines[1..8], refused);
    // Its folder lies in `/run`, whose mount is closed for writing, and that refuses before nono is
    // asked. The rules of nono, which let a command only read there, and the mount of the folder,
    // which nothing can rename either, stand behind that.
    assert_eq!(lines[8], "replace Read-only file system");
    assert_eq!(lines[9..11], ["blocked", "sandyard"]);
    let hints = "  blocked  forbidden.example, port 443. Not on the list.
           To allow it from the next start: sandyard allow forbidden.example
  blocked  second.example, port 8443. Not on the list.
           To allow it from the next start: sandyard allow second.example:8443\n";
    assert!(out.ends_with(&format!("{hints}ready\n")));
    // The owner of an unattended run has the same text already, while the command still runs.
    let err = run.err();
    assert!(err.ends_with(hints), "{err}");

    kill(run.process("sleep"));
    let end = run.finished();
    let text: String = end.blocked_hints.iter().map(format_owner_hint).collect();
    assert_eq!(text, hints);
    // Some shells add a line about the kill.
    let later = run.err().split_off(err.len());
    assert!(!later.contains("blocked"), "said twice: {later}");
    run.vanishes(&[]);
    assert_eq!(lab.run_files(), [""; 0]);

    // The command works as it is shown.
    let mut allow = lab.sandyard();
    let words = end.blocked_hints[1].allow_command.split(' ').skip(1);
    let out = allow.args(words).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let rules = lab.paths().yards_dir.join(&lab.yards()[0]);
    assert_eq!(files_naming(&rules, "second.example"), 1);
}

/// How many files directly in this folder contain a text.
fn files_naming(dir: &Path, text: &str) -> usize {
    let files = fs::read_dir(dir).unwrap().map(|e| e.unwrap().path());
    files
        .filter(|p| fs::read_to_string(p).is_ok_and(|t| t.contains(text)))
        .count()
}

#[test]
fn no_question_appears_after_a_run_and_enter_allows_nothing() {
    let Some(lab) = Lab::new() else { return };
    let mut yard = None;
    // The second run shows that the name is still blocked.
    for _ in 0..2 {
        let mut window = Window::new(30, 100);
        let mut plan = lab.plan(
            "curl -s --max-time 20 -w 'answer %{http_connect}' https://forbidden.example/; echo
            cat /etc/shadow /home/yard/nothing 2>/dev/null; echo ready; read -r line; exit 7",
        );
        (plan.mode, plan.has_tty, plan.yard) = (RunMode::Interactive, true, yard);
        let mut launcher = window.start(&mut lab.command(&plan));
        let before = window.read_to("ready\r\n");
        assert!(before.contains("answer 403\r\n"), "{before}");
        assert!(
            !before.contains("sandyard allow"),
            "in the middle of the screen: {before}"
        );
        // One for the command, and the rest for anybody who would ask afterwards.
        window.type_in("\r\r\r\r\r\r");
        assert_eq!(launcher.end().code(), Some(7));
        window.type_in("the end\r");
        let after = window.read_to("the end");
        println!("{after:?}");
        // Only the codes that give the window back, and not one word.
        let mut words = after.split(|c: char| !c.is_alphabetic());
        assert!(words.all(|word| word.len() < 3), "{after:?}");

        let outcome = fs::read(lab.base.join(&plan.run).with_extension("outcome")).unwrap();
        let outcome: SandyardResult<RunOutcome> = serde_json::from_slice(&outcome).unwrap();
        let Ok(RunOutcome::Finished(end)) = outcome else {
            panic!("{outcome:?}");
        };
        let hints: Vec<_> = end.blocked_hints.iter().map(|h| &h.allow_command).collect();
        assert_eq!(hints, ["sandyard allow forbidden.example"]);
        let dir = lab.paths().yards_dir.join(&lab.yards()[0]);
        assert_eq!(files_naming(&dir, "forbidden.example"), 0);
        assert!(!lab.paths().config_file.exists());
        yard = Some(lab.yards()[0].clone());
    }
}

/// Only a real nono shows what it writes down when the filter behind it refuses, and which names
/// it refuses by itself.
#[test]
fn a_listed_server_is_never_called_missing() {
    let Some(lab) = Lab::new() else { return };
    let asks = [
        ("gone.invalid", 443),
        ("metadata.google.internal", 443),
        ("gone.invalid", 8443),
        ("localhost", 443),
        ("other.invalid", 443),
    ];
    let asks: String = asks
        .iter()
        .map(|(name, port)| format!("ask('{name}', {port})\n"))
        .collect();
    let mut plan = lab.plan(&format!(
        "python3 -I -c \"{ASK}{asks}\" || exit 8
        n=0; until grep -q other.invalid /run/sandyard/blocked; do
            n=$((n+1)); [ $n -lt 200 ] || exit 7; sleep 0.05; done
        cat /run/sandyard/blocked"
    ));
    plan.servers = ["gone.invalid", "metadata.google.internal"]
        .map(str::to_owned)
        .into();
    let mut run = lab.start(&plan);
    let end = run.finished();
    assert_eq!(end.exit_code, Some(0), "{}", run.err());
    let hints = "  blocked  gone.invalid, port 443. Refused by the filter: lookup-failed.
  blocked  metadata.google.internal, port 443. This name is never allowed.
  blocked  gone.invalid, port 8443. Not on the list.
           To allow it from the next start: sandyard allow gone.invalid:8443
  blocked  localhost, port 443. This name is never allowed.
  blocked  other.invalid, port 443. Not on the list.
           To allow it from the next start: sandyard allow other.invalid\n";
    let sorted = |text: &str| {
        let mut all: Vec<_> = text
            .split("  blocked  ")
            .skip(1)
            .map(str::to_owned)
            .collect();
        all.sort();
        all
    };
    let launcher: String = end.blocked_hints.iter().map(format_owner_hint).collect();
    for text in [run.err(), run.out(), launcher] {
        assert_eq!(sorted(&text), sorted(hints), "{text}");
    }

    // The log has each refusal once, and says whose it is. nono writes the one of the filter down too.
    let log = lab.sandyard().args(["log", "--run", &run.name]).output();
    let log = String::from_utf8(log.unwrap().stdout).unwrap();
    println!("{log}");
    for line in [
        "gone.invalid, port 443, by the filter. Refused by the filter: lookup-failed.\n",
        "metadata.google.internal, port 443, by nono. This name is never allowed.\n",
        "gone.invalid, port 8443, by the filter. Not on the list.\n",
        "localhost, port 443, by nono. This name is never allowed.\n",
        "other.invalid, port 443, by nono. Not on the list.\n",
    ] {
        assert!(log.contains(line), "{line}{log}");
    }
    assert_eq!(log.matches("  blocked  ").count(), 5, "{log}");
    assert!(!log.contains("allow gone.invalid\n") && !log.contains("allow metadata"));
}

#[test]
fn the_agent_blocked_file_advises_selecting_the_yard_in_multi_yard_projects() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let paths = SandyardPaths::with_base(dir.path());
    let project = dir.path().join("my shop");
    let elsewhere = dir.path().join("elsewhere");
    fs::create_dir_all(project.join(".git/objects")).unwrap();
    fs::create_dir_all(project.join(".git/refs")).unwrap();
    fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::create_dir_all(&elsewhere).unwrap();

    let identity = sandyard::yards::identify_project(&project).unwrap();
    let mut demo_rules = None;
    for name in ["-demo", "other"] {
        let id = YardId::new(name).unwrap();
        let (layout, lock) =
            sandyard::yards::acquire_yard(&paths, &identity, None, Some(&id)).unwrap();
        let final_layout = sandyard::yards::finalize_staging_yard(&layout).unwrap();
        if name == "-demo" {
            demo_rules = Some(final_layout.yard_rules_file);
        }
        drop(lock);
    }
    let demo_rules = demo_rules.unwrap();

    let run_allow = |cwd: &Path, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sandyard"))
            .current_dir(cwd)
            .env("XDG_CONFIG_HOME", dir.path().join("config"))
            .env("XDG_DATA_HOME", dir.path().join("share"))
            .env("XDG_STATE_HOME", dir.path().join("state"))
            .env("XDG_RUNTIME_DIR", dir.path().join("run"))
            .args(args)
            .output()
            .unwrap()
    };

    // Give `-demo` its own server list while leaving `other` on the global list.
    let seeded = run_allow(&project, &["allow", "--yard=-demo", "seed.example"]);
    assert!(seeded.status.success(), "{seeded:?}");

    // Bare `allow` is ambiguous, and `--yard -demo` treats `-demo` as an option.
    let ambiguous = run_allow(&project, &["allow", "blocked.example"]);
    assert!(!ambiguous.status.success(), "{ambiguous:?}");
    let dashed_flag = run_allow(&project, &["allow", "--yard", "-demo", "blocked.example"]);
    assert!(!dashed_flag.status.success(), "{dashed_flag:?}");

    // `--global` would update the global list while leaving `-demo`'s own list without the server.
    let global = run_allow(&project, &["allow", "--global", "wrong-list.example"]);
    assert!(global.status.success(), "{global:?}");
    assert!(
        !fs::read_to_string(&demo_rules)
            .unwrap()
            .contains("wrong-list.example")
    );

    // `--yard=-demo` works from the project and with `--project` from another directory.
    let from_project = run_allow(&project, &["allow", "--yard=-demo", "blocked.example"]);
    assert!(from_project.status.success(), "{from_project:?}");
    let from_elsewhere = run_allow(
        &elsewhere,
        &[
            "allow",
            "--project",
            project.to_str().unwrap(),
            "--yard=-demo",
            "second.example",
        ],
    );
    assert!(from_elsewhere.status.success(), "{from_elsewhere:?}");
    let saved = fs::read_to_string(&demo_rules).unwrap();
    assert!(
        saved.contains("blocked.example") && saved.contains("second.example"),
        "{saved}"
    );

    // The agent's blocked file advises `--yard=NAME` and `--project` without `--global`,
    // while the owner's own formatted hint stays intact.
    let blocked = dir.path().join("blocked");
    let h = hint("blocked.example", 443, "nono");
    for moment in [Moment::NextStart, Moment::AtOnce] {
        write_agent_blocked_file_at(&blocked, std::slice::from_ref(&h), moment).unwrap();
        let text = fs::read_to_string(&blocked).unwrap();
        assert!(text.contains("--yard=NAME"), "{moment:?}: {text}");
        assert!(text.contains("--project FOLDER"), "{moment:?}: {text}");
        assert!(!text.contains("--global"), "{moment:?}: {text}");
        assert!(text.contains("sandyard allow blocked.example"), "{text}");

        let owner_hint = format_owner_hint_at(&h, moment);
        assert!(!owner_hint.contains("--yard=NAME"), "{owner_hint}");
        assert!(!owner_hint.contains("several yards"), "{owner_hint}");
    }
}

/// nono refuses the metadata names of a cloud whatever the list says, and a name below `localhost` means
/// this computer, which the filter never connects to (`a_listed_server_is_never_called_missing` shows both
/// with a real yard). So `allow` of such a name says that no yard reaches it. The control: an ordinary name
/// gets no such words.
#[test]
fn allow_says_that_no_yard_reaches_a_name_that_is_never_allowed() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let allow = |name: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_sandyard"))
            .current_dir(dir.path())
            .env("XDG_CONFIG_HOME", dir.path().join("config"))
            .env("XDG_DATA_HOME", dir.path().join("share"))
            .env("XDG_STATE_HOME", dir.path().join("state"))
            .env("XDG_RUNTIME_DIR", dir.path().join("run"))
            .args(["allow", "--global", name])
            .output()
            .unwrap();
        assert!(out.status.success(), "{name}: {out:?}");
        String::from_utf8(out.stderr).unwrap()
    };
    let words = "but no yard reaches it";
    assert!(!allow("shop.example").contains(words), "the control");
    for name in [
        "metadata.google.internal",
        "metadata.azure.internal",
        "api.localhost",
    ] {
        let said = allow(name);
        assert!(
            said.contains(&format!(
                "sandyard: note: {name}:443 is on the list now, {words}"
            )),
            "{said}"
        );
    }
}
