//! What the approved `.sandyard.toml` of a project does at a start. Every run here is a real one.

mod helpers;

use helpers::{
    failpoints::{Lab, git, outside, roles, until},
    git::with_no_auto_maintenance_sh,
    owner::{Owner, approve, end, property, unit, wait, words},
};
use sandyard::{
    keys::{run_key_add_scoped_with, run_key_add_with},
    log::{RunLog, read_run_log},
    project_settings::{Approval, SETTINGS_FILE_NAME},
    rules::DenialScope,
    run::plan_launch,
    types::{
        AllowedServer, ConnectionDecision, EventSource, KeyBinding, LogEvent, PresetKind,
        PublishSpec, REFUSAL_EXIT_CODE, RunOptions, RunRequest, YardId, YardLimits,
    },
};
use std::{
    fs,
    io::{Cursor, Write},
    net::TcpListener,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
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

const LIVE: &str = "This yard runs with --live: only Sandyard's filter checks the names";
const ORDINARY: &str = "Both nono and Sandyard's filter check each name";
const PATIENCE: Duration = Duration::from_secs(60);
const APPROVAL: &str = "sandyard: refused: approval-required\n";

/// The yards of this file get their memory from the owner's rules, below everything that the
/// settings say. Give them small limits so two can run together on a small computer.
const SMALL: &str = "[limits]\nmemory = \"512MiB\"\n";

fn new_owner() -> Option<Owner> {
    let owner = Owner::new()?;
    owner.rules(SMALL);
    Some(owner)
}

/// `sandyard run` without an option, so that nothing covers what the settings say.
fn run(lab: &Lab, project: &Path, words: &[&str]) -> Command {
    let mut command = lab.sandyard();
    command.current_dir(project).arg("run").args(words);
    command.stdin(Stdio::null());
    command
}

fn script<'a>(options: &[&'a str], script: &'a str) -> Vec<&'a str> {
    [options, &["--", "/bin/sh", "-c", script]].concat()
}

fn settings(project: &Path, text: &str) {
    fs::write(project.join(SETTINGS_FILE_NAME), text).unwrap();
}

/// Writes these settings and approves them. The answer is their checksum.
#[track_caller]
fn approved(lab: &Lab, project: &Path, text: &str) -> String {
    settings(project, text);
    let out = approve(lab, project, Approval::File);
    // The second line is the answer when the owner has approved exactly this text before.
    let digest = out.lines().find_map(|line| {
        let again = || line.strip_prefix("Already approved: ")?.strip_suffix('.');
        line.strip_prefix("SHA-256: ").or_else(again)
    });
    digest.unwrap_or_else(|| panic!("{out}")).to_owned()
}

/// A start that works: what its command said, and what the owner read.
#[track_caller]
fn works(mut command: Command) -> (String, String) {
    let (code, out, err) = end(&mut command);
    assert_eq!(code, Some(0), "{out}\n{err}");
    (out, err)
}

/// A start that is refused, and leaves no run, no yard and no file behind.
#[track_caller]
fn refused(owner: &Owner, mut command: Command, begins: &str) -> String {
    let before = (owner.runs(), owner.yards());
    let (code, out, err) = end(&mut command);
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    assert!(err.starts_with(begins), "{err}");
    assert_eq!((owner.runs(), owner.yards()), before, "{err}");
    owner.nothing_is_left();
    err
}

/// The servers and the limits that the newest log names.
#[track_caller]
fn logged(owner: &Owner) -> (Vec<AllowedServer>, YardLimits) {
    let run = owner.runs().pop().unwrap();
    let log = owner.paths().logs_dir.join(format!("{run}.jsonl"));
    let log = read_run_log(&log).unwrap();
    assert_eq!(log.problems, [""; 0]);
    let start = log.events.into_iter().find_map(|event| match event {
        LogEvent::Start {
            allowed_servers,
            limits,
            ..
        } => Some((allowed_servers, limits)),
        _ => None,
    });
    start.unwrap()
}

/// The newest log's only line about the access of its run, and the whole log.
#[track_caller]
fn access_line(owner: &Owner) -> (LogEvent, RunLog) {
    let run = owner.runs().pop().unwrap();
    let log = read_run_log(&owner.paths().logs_dir.join(format!("{run}.jsonl"))).unwrap();
    assert_eq!(log.problems, [""; 0]);
    let is_access = |event: &&LogEvent| matches!(event, LogEvent::Access { .. });
    let lines: Vec<_> = log.events.iter().filter(is_access).cloned().collect();
    let [line] = &lines[..] else {
        panic!("{:?}", log.events);
    };
    (line.clone(), log)
}

fn server(host: &str) -> AllowedServer {
    AllowedServer {
        host: host.to_owned(),
        port: 443,
    }
}

/// The owner stores the made-up key "shop" for this server and grants it to the project.
fn add_key(owner: &Owner, project: &PathBuf, host: &str) -> &'static str {
    let key = "made-up-key-of-the-test-0123456789";
    let shop = KeyBinding {
        name: "shop".to_owned(),
        host: host.to_owned(),
        port: 443,
        header: "x-api-key".to_owned(),
        methods: vec!["POST".to_owned()],
        paths: vec!["/v1/".to_owned()],
    };
    run_key_add_scoped_with(
        &owner.paths(),
        &shop,
        std::slice::from_ref(project),
        false,
        &mut Cursor::new(format!("{key}\n")),
        &mut Vec::new(),
        &mut Vec::new(),
        None,
        None,
    )
    .unwrap();
    key
}

fn reserve_port_excluding(exclude: &[u16]) -> helpers::servers::BoundLoopbackPort {
    helpers::servers::bind_non_ephemeral_loopback_excluding(exclude)
}

fn reserve_port() -> helpers::servers::BoundLoopbackPort {
    reserve_port_excluding(&[])
}

fn signal(pid: i32, signal: i32) {
    // SAFETY: the number comes from systemd, and the service still runs.
    assert_eq!(unsafe { libc::kill(pid, signal) }, 0);
}

fn worktree(project: &Path, name: &str) -> PathBuf {
    let path = project.with_file_name(name);
    let place = path.to_str().unwrap();
    git(project, &["worktree", "add", "-q", "-b", name, place]);
    path
}

/// Two worktrees of one project have their own settings file, each with its own approval. One
/// changed byte, a withdrawn approval, a missing file and a clone each stop a start, and only there.
#[test]
fn each_worktree_starts_with_its_own_approved_settings() {
    let Some(owner) = new_owner() else { return };
    let first = owner.base.join("project");
    let second = worktree(&first, "second");
    let text = |which: &str, memory: &str, host: &str| {
        format!(
            "allowed_servers = [\"{host}\"]\n[env]\nWHICH = \"{which}\"\n[limits]\n\
             memory = \"{memory}\"\nmax_processes = 128\n"
        )
    };
    let one = text("one", "300MiB", "one.example");
    let two = text("two", "400MiB", "two.example");
    let one_digest = approved(&owner, &first, &one);
    let two_digest = approved(&owner, &second, &two);
    let says = script(&[], "echo $WHICH; ls -a; stat -f -c %T /tmp");
    for round in 0..2 {
        for (project, which, digest, memory, host) in [
            (&first, "one", &one_digest, 300, "one.example"),
            (&second, "two", &two_digest, 400, "two.example"),
        ] {
            let (out, err) = works(run(&owner, project, &says));
            println!("{round}: {err}");
            assert!(out.starts_with(&format!("{which}\n")), "{out}");
            // Nobody has committed the file, so the yard does not have it.
            assert!(!out.contains(SETTINGS_FILE_NAME), "{out}");
            for line in [
                format!("\nSettings of the project: {SETTINGS_FILE_NAME}, approved as {digest}.\n"),
                format!("\nGiven by the project settings: WHICH={which}.\n"),
                format!("Servers on the list: {host}."),
            ] {
                assert!(err.contains(&line), "{line}: {err}");
            }
            let (servers, limits) = logged(&owner);
            assert_eq!(servers, [server(host)]);
            assert_eq!(limits.memory_bytes, memory * 1024 * 1024);
            assert_eq!(limits.max_processes, 128);
            let LogEvent::Access { settings, .. } = access_line(&owner).0 else {
                unreachable!()
            };
            assert_eq!(settings.as_ref(), Some(digest));
        }
    }

    // One byte that nobody has committed.
    settings(&first, &one.replace("one.example", "ane.example"));
    let err = refused(&owner, run(&owner, &first, &says), APPROVAL);
    assert!(
        err.contains("\n+ allowed_servers = [\"ane.example\"]\n")
            && err.contains("sandyard approve"),
        "{err}"
    );
    works(run(&owner, &second, &says));
    settings(&first, &one);
    works(run(&owner, &first, &says));

    // A clone is another project.
    let clone = first.with_file_name("clone");
    let (from, to) = (first.to_str().unwrap(), clone.to_str().unwrap());
    git(&first, &["clone", "-q", from, to]);
    settings(&clone, &one);
    refused(&owner, run(&owner, &clone, &says), APPROVAL);

    // Withdrawn for one, and the other goes on.
    approve(&owner, &first, Approval::Revoke(one_digest));
    refused(&owner, run(&owner, &first, &says), APPROVAL);
    works(run(&owner, &second, &says));

    // Without the file, the ordinary rules come only after the owner has said so.
    fs::remove_file(second.join(SETTINGS_FILE_NAME)).unwrap();
    refused(&owner, run(&owner, &second, &says), APPROVAL);
    approve(&owner, &second, Approval::Absent);
    let (out, err) = works(run(&owner, &second, &says));
    assert!(out.starts_with('\n'), "{out}");
    assert!(
        !err.contains("ettings") && err.contains("No server is on the list"),
        "{err}"
    );

    // A link is never followed, and nothing shows where it leads.
    let marked = owner.base.join("marked");
    fs::write(&marked, "marked-content\n").unwrap();
    std::os::unix::fs::symlink(&marked, second.join(SETTINGS_FILE_NAME)).unwrap();
    let err = refused(&owner, run(&owner, &second, &says), "sandyard: refused: ");
    assert!(!err.contains("marked-content"), "{err}");
}

/// The start file has everything that the settings gave, so the rest of the start and the run
/// itself never read the project's file again.
#[test]
fn a_file_that_changes_during_the_start_changes_nothing_in_this_run() {
    let Some(owner) = Owner::with_patience(60) else {
        return;
    };
    owner.rules(SMALL);
    let project = owner.base.join("project");
    let old = "allowed_servers = [\"old.example\"]\n[env]\nWHICH = \"old\"\n";
    let new = "allowed_servers = [\"new.example\"]\nlive = true\n[env]\nWHICH = \"new\"\n";
    approved(&owner, &project, new);
    approved(&owner, &project, old);
    owner.fail("hold Lock");
    // The rules of the owner change as well, so the supervisor reads the lists once more.
    let text = "echo $WHICH; echo ready; while [ ! -e ~/done ]; do sleep 0.02; done";
    let mut command = run(&owner, &project, &script(&[], text));
    let child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let child = child.unwrap();
    owner.until_held();
    settings(&project, new);
    owner.release();
    until("the run shows its start", PATIENCE, || {
        !owner.runs().is_empty() && owner.yards().iter().any(|yard| yard == "yard-1")
    });
    assert!(!owner.hold_ran_out());
    let (code, _, err) = end(owner.sandyard().args(["allow", "later.example"]));
    assert_eq!(code, Some(0), "{err}");
    let (code, _, err) = end(owner.sandyard().args(["deny", "other.example"]));
    assert_eq!(code, Some(0), "{err}");
    fs::write(owner.home("yard-1").join("done"), "").unwrap();
    let (code, out, err) = words(wait(child));
    assert_eq!((code, &*out), (Some(0), "old\nready\n"), "{err}");
    assert!(err.contains("Servers on the list: old.example."), "{err}");
    assert!(
        err.contains(ORDINARY) && !err.contains("new.example"),
        "{err}"
    );
    assert_eq!(logged(&owner).0, [server("old.example")]);

    // The control: the next start has the new ones.
    let (out, err) = works(run(&owner, &project, &script(&[], "echo $WHICH")));
    assert_eq!(out, "new\n", "{err}");
    assert!(err.contains(LIVE), "{err}");
    let both = [server("later.example"), server("new.example")];
    assert_eq!(logged(&owner).0, both);
}

/// What the owner types wins over the settings, each part by itself.
#[test]
fn the_command_line_wins_over_the_settings_of_the_project() {
    let Some(owner) = new_owner() else { return };
    let project = owner.base.join("project");
    let echo = "echo $ONE $TWO";

    // Nothing is typed: the preset of the settings, and its yard.
    let nothing = "sandyard: refused: invalid-command\nThere is nothing to run.";
    refused(&owner, run(&owner, &project, &[]), nothing);
    let program = owner.program("tools/claude", "#!/bin/sh\necho preset\n");
    let tools = program.parent().unwrap();
    owner.rules(&format!("tool_dirs = [{tools:?}]\n{SMALL}"));
    approved(&owner, &project, "preset = \"claude\"\n");
    let sign_in = "sandyard: refused: sign-in-required\n";
    let err = refused(&owner, run(&owner, &project, &[]), sign_in);
    assert!(err.contains("in the yard claude-1"), "{err}");
    // Another preset, and a command of the owner without any.
    let codex = refused(
        &owner,
        run(&owner, &project, &["codex"]),
        "sandyard: refused: ",
    );
    assert!(
        codex.contains("Codex") && !codex.contains("Claude"),
        "{codex}"
    );
    let (out, err) = works(run(&owner, &project, &script(&[], "echo mine")));
    assert_eq!(out, "mine\n");
    assert!(err.contains("no preset, yard yard-1"), "{err}");
    assert!(!err.contains("api.anthropic.com"), "{err}");

    // Variables, limits and `live`.
    let text = "live = true\n[env]\nONE = \"1\"\nTWO = \"2\"\n[limits]\nmemory = \"300MiB\"\n\
                max_processes = 100\ntmp_size = \"32MiB\"\n";
    approved(&owner, &project, text);
    let (out, err) = works(run(&owner, &project, &script(&[], echo)));
    assert_eq!(out, "1 2\n");
    assert!(
        err.contains(LIVE) && !err.contains("Given with -e"),
        "{err}"
    );
    let typed = ["--no-live", "-e", "TWO=typed", "--memory", "400MiB"];
    let (out, err) = works(run(&owner, &project, &script(&typed, echo)));
    assert_eq!(out, "1 typed\n");
    assert!(
        err.contains(ORDINARY)
            && err.contains("\nGiven by the project settings: ONE=1.\nGiven with -e: TWO=typed.\n"),
        "{err}"
    );
    let (_, limits) = logged(&owner);
    assert_eq!(limits.memory_bytes, 400 * 1024 * 1024);
    assert_eq!(limits.max_processes, 100);
    assert_eq!(limits.tmpfs_size_bytes, 32 * 1024 * 1024);
    approved(&owner, &project, "live = false\n");
    let (_, err) = works(run(&owner, &project, &script(&["--live"], "true")));
    assert!(err.contains(LIVE), "{err}");

    // Too many variables together, though each side alone has few enough.
    let many: String = (0..30).map(|n| format!("V{n} = \"x\"\n")).collect();
    approved(&owner, &project, &format!("[env]\n{many}"));
    let more = script(&["-e", "A=1", "-e", "B=2", "-e", "C=3"], "true");
    let err = refused(
        &owner,
        run(&owner, &project, &more),
        "sandyard: refused: invalid-command\n",
    );
    assert!(
        err.contains("The variables of .sandyard.toml (30) and of `-e` (3) are 33 together"),
        "{err}"
    );
    // One of the project's replaced is one less.
    let fewer = script(&["-e", "A=1", "-e", "B=2", "-e", "V0=3"], "echo $V0 $V1 $B");
    assert_eq!(works(run(&owner, &project, &fewer)).0, "3 x 2\n");
}

/// The ports of the settings open at the start. `-p` takes their place, and `--no-publish` opens
/// none.
#[test]
fn ports_of_the_settings_open_unless_the_command_line_says_otherwise() {
    let Some(owner) = new_owner() else { return };
    let project = owner.base.join("project");
    let of_settings_guard = reserve_port();
    let of_settings = of_settings_guard.port();
    let typed_guard = reserve_port_excluding(&[of_settings]);
    let typed = typed_guard.port();
    approved(
        &owner,
        &project,
        &format!("publish = [\"{of_settings}:3000\"]\n"),
    );
    let line = |host: u16, yard: u16| format!("Published: 127.0.0.1:{host} -> port {yard} of yard");
    let first = run(&owner, &project, &script(&[], "true"));
    drop(of_settings_guard);
    let (_, err) = works(first);
    assert!(err.contains(&line(of_settings, 3000)), "{err}");
    let pair = format!("{typed}:4000");
    let second = run(&owner, &project, &script(&["-p", &pair], "true"));
    drop(typed_guard);
    let (_, err) = works(second);
    assert!(
        err.contains(&line(typed, 4000)) && err.matches("Published:").count() == 1,
        "{err}"
    );
    let (_, err) = works(run(&owner, &project, &script(&["--no-publish"], "true")));
    assert!(!err.contains("Published:"), "{err}");
}

/// A server of the settings that the owner has denied stays closed, also for a yard that runs.
#[test]
fn a_denied_server_of_the_settings_stays_closed_until_the_owner_allows_it() {
    let Some(owner) = new_owner() else { return };
    let project = owner.base.join("project");
    let text = "allowed_servers = [\"one.example\", \"two.example\"]\n";
    approved(&owner, &project, text);
    let sandyard = |words: &[&str]| {
        let (code, out, err) = end(owner.sandyard().args(words));
        assert_eq!(code, Some(0), "{words:?}: {out}\n{err}");
        out
    };
    sandyard(&["deny", "one.example"]);
    let (_, err) = works(run(&owner, &project, &script(&[], "true")));
    assert!(err.contains("Servers on the list: two.example."), "{err}");
    assert!(err.contains("one.example"), "the start names it: {err}");
    assert_eq!(logged(&owner).0, [server("two.example")]);
    sandyard(&["allow", "one.example"]);
    works(run(&owner, &project, &script(&[], "true")));
    let both = [server("one.example"), server("two.example")];
    assert_eq!(logged(&owner).0, both);
}

/// A key that came later takes the place of the direct way to its server. The owner, the yard and
/// the log name the same servers, and the log names neither the key nor a placeholder of it.
#[test]
fn a_key_for_a_server_of_the_settings_closes_the_direct_way_everywhere() {
    let Some(owner) = new_owner() else { return };
    let project = owner.base.join("project");
    let text = "allowed_servers = [\"one.example\", \"two.example\"]\n";
    approved(&owner, &project, text);
    // The servers in the yard's own note, and the placeholder that it has for the key.
    let tells = "cat /run/sandyard/yard.json > ~/note; printf %s \"$SANDYARD_KEY_SHOP\" > ~/key";
    let starts = || {
        let (_, err) = works(run(&owner, &project, &script(&[], tells)));
        let home = owner.home("yard-1");
        let note: serde_json::Value =
            serde_json::from_slice(&fs::read(home.join("note")).unwrap()).unwrap();
        let hosts = note["servers"].as_array().unwrap().iter();
        let hosts: Vec<_> = hosts.map(|s| server(s["host"].as_str().unwrap())).collect();
        let placeholder = fs::read_to_string(home.join("key")).unwrap();
        (err, hosts, placeholder)
    };
    let both = [server("one.example"), server("two.example")];
    let (err, hosts, placeholder) = starts();
    let line = "Servers on the list: one.example, two.example.";
    assert!(err.contains(line) && !err.contains("Key \""), "{err}");
    assert_eq!((&*hosts, &*placeholder), (&both[..], ""));
    assert_eq!(logged(&owner).0, both);

    let key = add_key(&owner, &project, "one.example");
    let (err, hosts, placeholder) = starts();
    let list = "Servers on the list: two.example.";
    assert!(err.contains(list), "{err}");
    let line = "Key \"shop\" serves one.example through a key route";
    assert!(err.contains(line), "{err}");
    assert_eq!(hosts, both[1..]);
    assert_eq!(logged(&owner).0, both[1..]);
    let log = owner.runs().pop().unwrap();
    let log = owner.paths().logs_dir.join(format!("{log}.jsonl"));
    let log = fs::read_to_string(log).unwrap();
    assert!(placeholder.starts_with("sandyard-key-"), "{placeholder}");
    assert!(!log.contains(key) && !log.contains(&placeholder), "{log}");

    // What the yard, the owner and the log read when the command goes there directly.
    let asks = "curl -s --max-time 10 https://one.example/; curl -s --max-time 10 https://no.example/; \
                while ! grep -q no.example /run/sandyard/blocked; do sleep 0.1; done; \
                cat /run/sandyard/blocked";
    let (agent, err) = works(run(&owner, &project, &script(&[], asks)));
    let (code, log, _) = end(owner
        .sandyard()
        .current_dir(&project)
        .args(["log", "--yard", "yard-1"]));
    assert_eq!(code, Some(0));
    for told in [&agent, &err, &log] {
        let why = "one.example, port 443";
        assert!(
            told.contains(why) && told.contains("only through its key route"),
            "{told}"
        );
        assert!(!told.contains("allow one.example"), "{told}");
        assert!(told.contains("allow no.example"), "the control: {told}");
    }

    // `allow` promises nothing for a yard that runs with the key route.
    let wait = "touch ~/ready; while [ ! -e ~/done ]; do sleep 0.02; done";
    let mut command = run(&owner, &project, &script(&[], wait));
    let mut child = command.stderr(Stdio::null()).spawn().unwrap();
    let home = owner.home("yard-1");
    until("the yard runs", PATIENCE, || home.join("ready").exists());
    let closed = "In 1 running yard one.example:443 stays closed for direct connections while it \
                  runs, because of a key, a key route or pushing.\n";
    for (words, first) in [
        (
            &["allow", "one.example"][..],
            "one.example:443 is on the list of yard yard-1.\n",
        ),
        (
            &["allow", "--global", "one.example"],
            "one.example:443 is on the global list from the next start.\n",
        ),
    ] {
        let (code, out, err) = end(owner.sandyard().current_dir(&project).args(words));
        assert_eq!(
            (code, &*out),
            (Some(0), &*format!("{first}{closed}")),
            "{err}"
        );
    }
    fs::write(home.join("done"), "").unwrap();
    assert!(child.wait().unwrap().success());
    owner.nothing_is_left();
}

/// Asks for each name directly, so that the log also has what the yard really reaches.
/// `shop.example` is answered locally by `/etc/hosts` and the test server in the `outside`
/// network. `.invalid` is answered locally where the machine's resolver handles RFC 6761
/// `.invalid` itself (such as `systemd-resolved`); elsewhere a slow outside answer can make the
/// test fail, but never pass wrongly.
const ASKS_ALL: &str = "cat /run/sandyard/yard.json; for name in shop.example two.invalid no.invalid; do \
    curl -sk -o /dev/null --max-time 20 https://$name/page; done; true";
/// Same without probing an unkeyed `shop.example`, used when no `outside` network is set up so
/// the message, note, log, `.invalid`, and key-route checks still run everywhere without querying
/// an outside name server for `shop.example`.
const ASKS_LOCAL: &str = "cat /run/sandyard/yard.json; for name in two.invalid no.invalid; do \
    curl -sk -o /dev/null --max-time 20 https://$name/page; done; true";

/// What one account of a start says about the access of the yard.
#[derive(Debug, PartialEq, Eq)]
struct Access {
    live: bool,
    servers: Vec<AllowedServer>,
    ports: Vec<(u16, u16)>,
}

/// The owner's message, the note in the yard, the log, and what the filter let through, are the
/// same in each way to start: without and with a key of the project, and with `--live`.
#[test]
fn every_account_of_a_start_names_the_same_access() {
    let Some(owner) = new_owner() else { return };
    // Without the `outside` network, skip only the direct probe of `shop.example` in the unkeyed
    // run so the message, note, log, `.invalid`, and key-route checks still run everywhere.
    let has_outside = outside();
    let project = owner.base.join("project");
    let value = "marker-value-of-the-test";
    for (live, with_key) in [(false, false), (false, true), (true, true)] {
        if with_key && !live {
            add_key(&owner, &project, "shop.example");
        }
        let port_guard = reserve_port();
        let port = port_guard.port();
        let text = format!(
            "live = {live}\nallowed_servers = [\"shop.example\", \"two.invalid\"]\npublish = \
             [\"{port}:3000\"]\n[env]\nWHICH = \"{value}\"\n"
        );
        let digest = approved(&owner, &project, &text);
        let typed = format!("TYPED={value}");
        let probe_shop_direct = has_outside && !with_key;
        let asks = if with_key || has_outside {
            ASKS_ALL
        } else {
            ASKS_LOCAL
        };
        let command = run(&owner, &project, &script(&["-e", &typed], asks));
        drop(port_guard);
        let (note, err) = works(command);
        let expected = Access {
            live,
            servers: match with_key {
                false => vec![server("shop.example"), server("two.invalid")],
                true => vec![server("two.invalid")],
            },
            ports: vec![(port, 3000)],
        };

        // The message to the owner.
        assert!(err.contains(if live { LIVE } else { ORDINARY }), "{err}");
        let hosts: Vec<_> = expected.servers.iter().map(|s| s.host.as_str()).collect();
        let list = format!("Servers on the list: {}. ", hosts.join(", "));
        assert!(err.contains(&list), "{err}");
        let settings =
            format!("Settings of the project: {SETTINGS_FILE_NAME}, approved as {digest}.");
        assert!(err.lines().any(|line| line == settings), "{err}");
        // The launcher also names built-in variables, which the note and log omit.
        let inside = err
            .lines()
            .find_map(|line| line.strip_prefix("Variables inside: ")?.strip_suffix('.'))
            .unwrap_or_else(|| panic!("{err}"));
        let published = format!("Published: 127.0.0.1:{port} -> port 3000 of yard");
        assert!(err.contains(&published), "{err}");
        assert_eq!(err.contains("Key \"shop\" serves shop.example"), with_key);

        // The note in the yard.
        let note: serde_json::Value = serde_json::from_str(&note).unwrap();
        let list = |name: &str| note[name].as_array().unwrap().clone();
        let texts = |list: Vec<serde_json::Value>| -> Vec<String> {
            list.iter()
                .map(|v| v.as_str().unwrap().to_owned())
                .collect()
        };
        let number = |v: &serde_json::Value| u16::try_from(v.as_u64().unwrap()).unwrap();
        let in_yard = Access {
            live: note["live"].as_bool().unwrap(),
            servers: serde_json::from_value(note["servers"].clone()).unwrap(),
            ports: list("ports")
                .iter()
                .map(|p| (number(&p["host_port"]), number(&p["yard_port"])))
                .collect(),
        };
        assert_eq!(in_yard, expected);

        // The log: its line about the access, and the list in its first line.
        let (line, log) = access_line(&owner);
        let LogEvent::Access {
            live: logged_live,
            variables,
            routes,
            ports,
            settings,
            ..
        } = &line
        else {
            unreachable!()
        };
        let in_log = Access {
            live: *logged_live,
            servers: logged(&owner).0,
            ports: ports.iter().map(|p| (p.host_port, p.yard_port)).collect(),
        };
        assert_eq!(in_log, expected);
        assert_eq!(settings.as_ref(), Some(&digest));
        assert_eq!(*variables, texts(list("variables")));
        for name in variables {
            assert!(
                inside.split(", ").any(|v| v == name),
                "{name} missing in {inside}"
            );
        }
        for name in ["WHICH", "TYPED"] {
            assert!(variables.iter().any(|v| v == name), "{variables:?}");
        }
        assert_eq!(routes.len(), usize::from(with_key), "{routes:?}");
        assert!(routes.iter().all(|route| route == "shop"), "{routes:?}");
        assert_eq!(*routes, texts(list("routes")));
        // Names only, and before the first thing that the command does.
        let run = owner.runs().pop().unwrap();
        let raw = owner.paths().logs_dir.join(format!("{run}.jsonl"));
        assert!(!fs::read_to_string(raw).unwrap().contains(value));
        let at = log.events.iter().position(|event| *event == line).unwrap();
        let early = |event: &LogEvent| matches!(event, LogEvent::Connection { .. });
        assert!(!log.events[..at].iter().any(early), "{:?}", log.events);

        // What really happened.
        // Count every connection the filter logged except `not-on-list` and `key-route-only`, so
        // any name that must be refused but slipped past the list check and failed later (for
        // example with `connect-failed` or `address-refused`) still shows up here and fails the
        // test.
        // - When `outside` is present, `shop.example` resolves locally via `/etc/hosts` to the
        //   test server and logs `Allowed` (`rule == "on-list"`) iff no key route replaces it.
        // - `two.invalid` reaches lookup and logs `Blocked` (`rule == "lookup-failed"`) locally
        //   only where the machine's resolver handles RFC 6761 `.invalid` itself; elsewhere a
        //   slow outside answer can make the test fail, but never pass wrongly.
        // - Refused names (`no.invalid`, and `shop.example` when served by a key route) stop
        //   before lookup (`not-on-list` or `key-route-only`) and never appear in `reached`.
        let mut reached: Vec<_> = log
            .events
            .iter()
            .filter_map(|event| match event {
                LogEvent::Connection {
                    source: EventSource::Filter,
                    host,
                    port,
                    rule,
                    ..
                } if rule != "not-on-list" && rule != "key-route-only" => Some(AllowedServer {
                    host: host.clone(),
                    port: *port,
                }),
                _ => None,
            })
            .collect();
        reached.dedup();
        let expected_reached = if probe_shop_direct {
            expected.servers.clone()
        } else {
            vec![server("two.invalid")]
        };
        assert_eq!(reached, expected_reached, "{:?}", log.events);
        assert!(
            log.events.iter().any(|event| matches!(
                event,
                LogEvent::Connection {
                    source: EventSource::Filter,
                    host,
                    port: 443,
                    decision: ConnectionDecision::Blocked,
                    rule,
                    ..
                } if host == "two.invalid" && rule == "lookup-failed"
            )),
            "{:?}",
            log.events
        );
        assert_eq!(
            log.events.iter().any(|event| matches!(
                event,
                LogEvent::Connection {
                    source: EventSource::Filter,
                    host,
                    port: 443,
                    decision: ConnectionDecision::Allowed,
                    rule,
                    address: Some(_),
                    ..
                } if host == "shop.example" && rule == "on-list"
            )),
            probe_shop_direct,
            "{:?}",
            log.events
        );
        if live && with_key {
            assert!(
                log.events.iter().any(|event| matches!(
                    event,
                    LogEvent::Connection {
                        source: EventSource::Filter,
                        host,
                        port: 443,
                        decision: ConnectionDecision::Blocked,
                        rule,
                        ..
                    } if host == "shop.example" && rule == "key-route-only"
                )),
                "{:?}",
                log.events
            );
            assert!(
                log.events.iter().any(|event| matches!(
                    event,
                    LogEvent::Connection {
                        source: EventSource::Filter,
                        host,
                        port: 443,
                        decision: ConnectionDecision::Blocked,
                        rule,
                        ..
                    } if host == "no.invalid" && rule == "not-on-list"
                )),
                "{:?}",
                log.events
            );
        }
        owner.nothing_is_left();
    }
}

/// In a yard that runs, `allow` and `deny` work on the list as it is, with the servers that the
/// settings gave.
#[test]
fn allow_and_deny_keep_the_other_servers_of_the_settings_in_a_running_yard() {
    let Some(owner) = new_owner() else { return };
    let project = owner.base.join("project");
    let text = "live = true\nallowed_servers = [\"one.example\", \"two.example\"]\n";
    approved(&owner, &project, text);
    let text = "touch ~/ready; while [ ! -e ~/done ]; do sleep 0.02; done";
    let mut command = run(&owner, &project, &script(&[], text));
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let child = command.spawn().unwrap();
    let home = owner.home("yard-1");
    until("the yard runs", PATIENCE, || home.join("ready").exists());
    // What the yard is told about itself.
    let note = owner.paths().runtime_dir.join(owner.runs().pop().unwrap());
    let reaches = || {
        let note = fs::read(note.join("shown/yard.json")).unwrap();
        let note: serde_json::Value = serde_json::from_slice(&note).unwrap();
        let hosts = note["servers"].as_array().unwrap().iter();
        let mut hosts: Vec<_> = hosts
            .map(|server| server["host"].as_str().unwrap().to_owned())
            .collect();
        hosts.sort();
        hosts
    };
    assert_eq!(reaches(), ["one.example", "two.example"]);
    let order = |words: &[&str]| {
        let (code, out, err) = end(owner.sandyard().args(words));
        assert_eq!(code, Some(0), "{words:?}: {out}\n{err}");
    };
    order(&["allow", "later.example"]);
    until("the new server is open", PATIENCE, || {
        reaches() == ["later.example", "one.example", "two.example"]
    });
    order(&["deny", "one.example"]);
    until("the denied server is closed", PATIENCE, || {
        reaches() == ["later.example", "two.example"]
    });
    fs::write(home.join("done"), "").unwrap();
    let (code, _, err) = words(wait(child));
    assert_eq!(code, Some(0), "{err}");
}

/// Asks the proxy of the yard for each name that the test names.
const ASKS: &str = r#"
import base64, os, socket, time, urllib.parse
proxy = urllib.parse.urlparse(os.environ["HTTPS_PROXY"])
user = urllib.parse.unquote(f"{proxy.username or ''}:{proxy.password or ''}")
word = base64.b64encode(user.encode()).decode()
home = os.environ["HOME"]
number = 0
open(f"{home}/ready", "w").close()
while not os.path.exists(f"{home}/done"):
    try:
        target = open(f"{home}/ask-{number}").read()
    except FileNotFoundError:
        time.sleep(0.02)
        continue
    with socket.create_connection((proxy.hostname, proxy.port), 5) as s:
        s.settimeout(20)
        s.sendall(f"CONNECT {target}:443 HTTP/1.1\r\nHost: {target}:443\r\nProxy-Authorization: Basic {word}\r\n\r\n".encode())
        s.recv(99)
    open(f"{home}/answer-{number}", "w").close()
    number += 1
"#;

/// The filter knows the servers of the settings too, also when they are many. It keeps them when
/// it reads the rules again, and closes one by itself that the owner denies while the supervisor
/// of the yard does not answer.
#[test]
fn the_filter_of_a_running_yard_knows_the_servers_of_the_settings() {
    let Some(owner) = new_owner() else { return };
    let project = owner.base.join("project");
    let more: String = (0..400)
        .map(|n| format!("\"number-{n}.of-many-servers.example\", "))
        .collect();
    let text = format!(
        "live = true\nallowed_servers = [{more}\"one.invalid\", \"two.invalid\"]\n[limits]\n\
         max_processes = 128\n"
    );
    approved(&owner, &project, &text);
    let words_of_run = ["--", "/usr/bin/python3", "-I", "-c", ASKS];
    let mut command = run(&owner, &project, &words_of_run);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let child = command.spawn().unwrap();
    let home = owner.home("yard-1");
    until("the yard runs", PATIENCE, || home.join("ready").exists());
    let mut number = 0;
    let mut ask = |host: &str| {
        let new = home.join("new-question");
        fs::write(&new, host).unwrap();
        fs::rename(new, home.join(format!("ask-{number}"))).unwrap();
        let answer = home.join(format!("answer-{number}"));
        until("the proxy answers", PATIENCE, || answer.exists());
        number += 1;
    };
    // What the filter says about a name, in its own words. The proxy before it answers a refused
    // name and one that nobody has in the same way.
    let run_id = owner.runs().pop().unwrap();
    let log = owner.paths().logs_dir.join(format!("{run_id}.jsonl"));
    let rules = |name: &str| -> Vec<String> {
        let events = read_run_log(&log).unwrap().events.into_iter();
        let rule = |event| match event {
            LogEvent::Connection {
                source: EventSource::Filter,
                host,
                rule,
                ..
            } if host == name => Some(rule),
            _ => None,
        };
        events.filter_map(rule).collect()
    };
    // Never allowed. What the filter said before it is in the log with it.
    let said = |marker: &str| {
        until("the filter has spoken", PATIENCE, || {
            rules(marker) == ["not-on-list"]
        });
    };
    let refused = |name: &str| rules(name).iter().any(|rule| rule == "not-on-list");
    let passed = |name: &str| rules(name).iter().any(|rule| rule != "not-on-list");
    let order = |words: &[&str]| {
        let (code, out, err) = end(owner.sandyard().args(words));
        assert_eq!(code, Some(0), "{words:?}: {out}\n{err}");
    };
    for name in [
        "one.invalid",
        "two.invalid",
        "later.invalid",
        "marker-1.invalid",
    ] {
        ask(name);
    }
    said("marker-1.invalid");
    assert!(passed("one.invalid") && passed("two.invalid"));
    assert!(refused("later.invalid") && !passed("later.invalid"));
    order(&["allow", "later.invalid"]);
    for name in [
        "later.invalid",
        "one.invalid",
        "two.invalid",
        "marker-2.invalid",
    ] {
        ask(name);
    }
    said("marker-2.invalid");
    assert!(passed("later.invalid"), "the control");
    assert!(!refused("one.invalid") && !refused("two.invalid"));

    let supervisor: i32 = property(&unit(&run_id), "MainPID").parse().unwrap();
    signal(supervisor, libc::SIGSTOP);
    let (code, _, err) = end(owner.sandyard().args(["deny", "one.invalid"]));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(
        err.starts_with("sandyard: refused: yard-not-confirmed\n"),
        "the control: nobody has told the yard: {err}"
    );
    for name in ["one.invalid", "two.invalid", "marker-3.invalid"] {
        ask(name);
    }
    signal(supervisor, libc::SIGCONT);
    said("marker-3.invalid");
    assert!(refused("one.invalid"), "the filter closes it by itself");
    assert!(!refused("two.invalid"));
    until("the log names the denied server", PATIENCE, || {
        let denied = |event: &LogEvent| matches!(event, LogEvent::ServerDenied { host, .. } if host == "one.invalid");
        read_run_log(&log).unwrap().events.iter().any(denied)
    });
    fs::write(home.join("done"), "").unwrap();
    let (code, _, err) = words(wait(child));
    assert_eq!(code, Some(0), "{err}");
}

/// The agent cannot touch the file in its copy, but it can commit another one. What lands needs
/// the owner's approval like any other change.
#[test]
fn a_change_that_the_agent_lands_stops_the_next_start() {
    let Some(owner) = new_owner() else { return };
    let project = owner.base.join("project");
    let text = "[env]\nWHICH = \"mine\"\n";
    approved(&owner, &project, text);
    git(&project, &["add", SETTINGS_FILE_NAME]);
    git(&project, &["commit", "-qm", "Settings"]);
    let change = with_no_auto_maintenance_sh(
        "for try in 'echo x >> .sandyard.toml' 'rm .sandyard.toml' 'mv README .sandyard.toml'; do\n\
         (eval \"$try\") 2> /dev/null && echo \"worked: $try\"\ndone\n\
         new=$(printf '[env]\\nWHICH = \"agent\"\\n' | git hash-object -w --stdin)\n\
         git update-index --cacheinfo 100644,$new,.sandyard.toml\n\
         git commit -qm Agent; echo $WHICH",
    );
    let (out, err) = works(run(&owner, &project, &script(&[], &change)));
    assert_eq!(out, "mine\n", "{err}");
    let risk = err
        .split("Risks\n")
        .nth(1)
        .unwrap_or_else(|| panic!("{err}"));
    assert!(
        risk.split("Commits (")
            .next()
            .unwrap()
            .contains(SETTINGS_FILE_NAME),
        "{err}"
    );
    // Not landed yet, so nothing has changed for a start.
    works(run(&owner, &project, &script(&[], "true")));
    for order in ["diff", "land"] {
        let (code, out, err) = end(owner.sandyard().arg(order));
        assert_eq!(code, Some(0), "{order}: {out}\n{err}");
    }
    let landed = fs::read_to_string(project.join(SETTINGS_FILE_NAME)).unwrap();
    assert!(landed.contains("agent"), "{landed}");
    let next = script(&[], "echo $WHICH");
    let err = refused(&owner, run(&owner, &project, &next), APPROVAL);
    assert!(
        err.contains("\n- WHICH = \"mine\"\n+ WHICH = \"agent\"\n"),
        "{err}"
    );
    approve(&owner, &project, Approval::File);
    assert_eq!(works(run(&owner, &project, &next)).0, "agent\n");
}

/// The request that `sandyard run` makes of these words, as far as these tests need it.
fn request(project: &Path, preset: Option<PresetKind>, words: &[&str]) -> RunRequest {
    let (mut live, mut read_only) = (false, Vec::new());
    let (mut options, mut yard, mut env, mut command) =
        (RunOptions::default(), None, vec![], vec![]);
    let mut words = words.iter();
    while let Some(word) = words.next() {
        let mut next = || words.next().unwrap().to_string();
        match *word {
            "--rm" => options.rm = true,
            "--live" => live = true,
            "--no-live" => options.no_live = true,
            "--read-only" => read_only.push(PathBuf::from(next())),
            "--yard" => yard = Some(YardId::new(next()).unwrap()),
            "--skip-key" => options.skip_key.push(next()),
            "-e" => env.push(next()),
            "-p" => {
                let spec = next();
                let (host, port) = match spec.split_once(':') {
                    Some((host, port)) => (Some(host.parse().unwrap()), port),
                    None => (None, &*spec),
                };
                let yard_port = port.parse().unwrap();
                options.publish.push(PublishSpec {
                    host_port: host,
                    yard_port,
                });
            }
            "--" => command = words.by_ref().map(|w| w.to_string()).collect(),
            other => panic!("{other}"),
        }
    }
    RunRequest {
        options,
        project_dir: project.to_owned(),
        preset,
        command,
        yard,
        unattended_flag: false,
        overrides: Default::default(),
        resolve: false,
        resolve_command: String::new(),
        live,
        read_only,
        env,
        detach_keys: None,
    }
}

/// The code of a refused start, from its first line.
fn code_of(err: &str) -> &str {
    // A warning can stand before the refusal, such as the one about a logout.
    err.lines()
        .find_map(|line| line.strip_prefix("sandyard: refused: "))
        .unwrap_or(err)
}

/// A preview and a real start of the same words refuse with the same code. Each preview looks at
/// a yard that does not exist yet, and neither leaves anything behind.
#[test]
fn a_plan_refuses_with_the_code_of_a_real_start() {
    let Some(owner) = new_owner() else { return };
    let project = owner.base.join("project");
    let same = |preset: Option<PresetKind>, words: &[&str], code: &str| {
        let mut command = run(&owner, &project, preset.map(|p| p.as_str()).as_slice());
        command.args(words);
        // A refusal of the ports comes from the supervisor, which has a log by then.
        let (exit, out, err) = end(&mut command);
        assert_eq!((exit, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
        assert_eq!(code_of(&err), code, "{err}");
        owner.nothing_is_left();
        let before = (owner.runs(), owner.yards());
        let plan = plan_launch(&owner.paths(), request(&project, preset, words));
        assert_eq!(plan.unwrap_err().code, code, "{words:?}");
        assert_eq!((owner.runs(), owner.yards()), before);
    };
    let ports: Vec<String> = (3000..=3032)
        .flat_map(|p| ["-p".into(), p.to_string()])
        .collect();
    let mut many: Vec<&str> = ports.iter().map(String::as_str).collect();
    many.extend(["--", "true"]);
    settings(&project, "allowed_servers = [\"one.example\"]\n");
    same(None, &["--", "true"], "approval-required");
    fs::remove_file(project.join(SETTINGS_FILE_NAME)).unwrap();
    // The command line refuses this pair before either path. The plan refuses it all the same.
    let conflict = ["--rm", "--yard", "yard-1", "--", "true"];
    let command = run(&owner, &project, &conflict);
    assert_eq!(code_of(&refused(&owner, command, "")), "invalid-command");
    let plan = plan_launch(&owner.paths(), request(&project, None, &conflict));
    assert!(
        plan.unwrap_err()
            .message
            .contains("`--rm` always takes a new yard.")
    );
    same(
        None,
        &["-p", "5000:3000", "-p", "5000:3001", "--", "true"],
        "invalid-command",
    );
    same(None, &many, "invalid-command");
    owner.rules("[limits]\nmemory = \"100MiB\"\n");
    same(None, &["--", "true"], "invalid-rules");
    owner.rules(SMALL);

    // The project's exclusion holds for a yard that has no rules file yet.
    let claude = Some(PresetKind::Claude);
    let (code, out, err) = end(owner.sandyard().args(["deny", "api.anthropic.com"]));
    assert_eq!(code, Some(0), "{out}\n{err}");
    same(claude, &[], "invalid-rules");
    // A key of the project serves the preset instead, unless this run does without it.
    add_key(&owner, &project, "api.anthropic.com");
    let plan = plan_launch(&owner.paths(), request(&project, claude, &[])).unwrap();
    let anthropic = server("api.anthropic.com");
    assert_eq!(plan.key_routes, [("shop".to_owned(), anthropic.clone())]);
    assert!(!plan.allowed_servers.contains(&anthropic), "{plan:?}");
    assert!(plan.new_yard && !plan.push, "{plan:?}");
    same(claude, &["--skip-key", "shop"], "invalid-rules");
    // A key that belongs to no project refuses the start that it matches.
    let old = KeyBinding {
        name: "old".to_owned(),
        host: "api.anthropic.com".to_owned(),
        port: 443,
        header: "x-api-key".to_owned(),
        methods: vec!["POST".to_owned()],
        paths: vec!["/v1/".to_owned()],
    };
    let mut key = Cursor::new("made-up-key-of-the-test-old-0123456789\n");
    let (mut out, mut err) = (Vec::new(), Vec::new());
    run_key_add_with(
        &owner.paths(),
        &old,
        false,
        &mut key,
        &mut out,
        &mut err,
        None,
    )
    .unwrap();
    same(claude, &[], "key-unassigned");
}

/// The plan of a raw command in a linked worktree names what the real start then has: the
/// settings, the direct servers, the exclusion, the key route, the limits and the variable
/// names. No value of a variable appears in it.
#[test]
fn a_plan_names_what_the_same_start_then_has() {
    let Some(owner) = new_owner() else { return };
    let project = owner.base.join("project");
    let tree = worktree(&project, "linked");
    let text = "allowed_servers = [\"one.example\", \"two.example\", \"three.example\"]\n\
                [env]\nWHICH = \"marker-value-of-the-settings\"\n";
    let digest = approved(&owner, &tree, text);
    let (code, out, err) = end(owner.sandyard().args(["deny", "one.example"]));
    assert_eq!(code, Some(0), "{out}\n{err}");
    // Granted to the first worktree, and so to the linked one.
    add_key(&owner, &project, "two.example");
    let words = [
        "-e",
        "TYPED=marker-value-typed",
        "-p",
        "3000",
        "--",
        "/bin/sh",
        "-c",
        "true",
    ];
    let plan = plan_launch(&owner.paths(), request(&tree, None, &words)).unwrap();
    let shown = format!("{plan:?}");
    assert!(!shown.contains("marker-value"), "{shown}");
    assert_eq!(plan.settings_digest.as_deref(), Some(&*digest));
    assert_eq!(plan.preset, None);
    assert_eq!(plan.excluded[0].server, server("one.example"));
    assert_eq!(
        plan.key_routes,
        [("shop".to_owned(), server("two.example"))]
    );
    assert_eq!(plan.given_variables, ["WHICH", "TYPED"]);
    assert_eq!(plan.settings_variables, 1);
    assert!(
        plan.route_variables
            .iter()
            .all(|name| plan.variables.contains(name))
    );
    assert_eq!(
        plan.ports,
        [PublishSpec {
            host_port: None,
            yard_port: 3000
        }]
    );
    assert!(plan.new_yard && !plan.recovery_pending);

    let mut start = run(&owner, &tree, &[]);
    start.args(words);
    works(start);
    let (servers, limits) = logged(&owner);
    assert_eq!((servers, limits), (plan.allowed_servers, plan.limits));
    assert_eq!(plan.yard_id.as_str(), owner.yards().pop().unwrap());
    let (line, _) = access_line(&owner);
    let LogEvent::Access {
        variables,
        routes,
        settings,
        ..
    } = line
    else {
        unreachable!()
    };
    assert_eq!(settings, plan.settings_digest);
    assert_eq!(routes, ["shop"]);
    for name in plan.given_variables.iter().chain(&plan.route_variables) {
        assert!(variables.contains(name), "{name}: {variables:?}");
    }
}

/// A preset server that the owner has denied and a key of the project serves stays off the direct
/// list. The plan, the start message and the log say so, whether only the preset brings the server
/// or the settings list it too.
#[test]
fn a_denied_preset_server_that_a_key_serves_is_named() {
    for listed in [false, true] {
        let Some(owner) = new_owner() else { return };
        let project = owner.base.join("project");
        let program = owner.program("tools/claude", "#!/bin/sh\necho preset\n");
        let tools = program.parent().unwrap();
        owner.rules(&format!("tool_dirs = [{tools:?}]\n{SMALL}"));
        if listed {
            approved(
                &owner,
                &project,
                "allowed_servers = [\"api.anthropic.com\"]\n",
            );
        }
        let (code, out, err) = end(owner.sandyard().args(["deny", "api.anthropic.com"]));
        assert_eq!(code, Some(0), "{out}\n{err}");
        add_key(&owner, &project, "api.anthropic.com");
        let anthropic = server("api.anthropic.com");
        let still =
            "This yard still reaches api.anthropic.com:443 through the key route of key shop";

        let claude = Some(PresetKind::Claude);
        let plan = plan_launch(&owner.paths(), request(&project, claude, &[])).unwrap();
        let excluded: Vec<_> = plan.excluded.iter().map(|e| &e.server).collect();
        assert_eq!(excluded, [&anthropic], "{listed}: {plan:?}");
        let notice = plan.excluded_notice.as_deref().unwrap_or_default();
        assert!(notice.contains(still), "{listed}: {notice}");

        let (_, err) = works(run(&owner, &project, &["claude"]));
        assert!(err.contains(still), "{listed}: {err}");
        let run = owner.runs().pop().unwrap();
        let log = read_run_log(&owner.paths().logs_dir.join(format!("{run}.jsonl"))).unwrap();
        let denied = log.events.iter().any(|event| {
            matches!(event, LogEvent::ServerDenied { host, port: 443, cut: 0, .. }
                if host == "api.anthropic.com")
        });
        assert!(denied, "{listed}: {:?}", log.events);
        assert!(!logged(&owner).0.contains(&anthropic));
    }
}

/// The plan of a yard that exists reads its rules and its exclusions, holds its lock no longer
/// than the plan takes, binds no port, and shows names but no key, placeholder or value.
#[test]
fn a_plan_of_an_existing_yard_follows_its_rules_and_options() {
    let Some(owner) = new_owner() else { return };
    let project = owner.base.join("project");
    let text = "live = true\nallowed_servers = [\"two.example\", \"three.example\"]\n\
                [env]\nWHICH = \"marker-value-of-the-settings\"\n";
    approved(&owner, &project, text);
    works(run(&owner, &project, &script(&[], "true")));
    let rules = owner.paths().yards_dir.join("yard-1/rules.toml");
    let mut file = fs::OpenOptions::new();
    file.write(true).create(true).truncate(true).mode(0o600);
    let mut file = file.open(&rules).unwrap();
    file.write_all(b"allowed_servers = [\"yard.example\"]\n")
        .unwrap();
    drop(file);
    let deny = ["deny", "--yard", "yard-1", "two.example"];
    let (code, out, err) = end(owner.sandyard().args(deny));
    assert_eq!(code, Some(0), "{out}\n{err}");
    let key = add_key(&owner, &project, "three.example");
    let docs = owner.base.join("docs");
    fs::create_dir(&docs).unwrap();
    let occupied = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = occupied.local_addr().unwrap().port();
    let fixed = format!("{port}:3000");
    let docs_word = docs.to_str().unwrap();

    let plan = |words: &[&str]| {
        let words = [words, &["-e", "TYPED=marker-value-typed", "--", "true"]].concat();
        let plan = plan_launch(&owner.paths(), request(&project, None, &words)).unwrap();
        // `Debug` shows every public field.
        let shown = format!("{plan:?}");
        for hidden in [key, "marker-value", "sandyard-key-"] {
            assert!(!shown.contains(hidden), "{hidden}: {shown}");
        }
        assert_eq!((plan.yard_id.as_str(), plan.new_yard), ("yard-1", false));
        let excluded: Vec<_> = plan
            .excluded
            .iter()
            .map(|e| (&e.server, &e.scopes))
            .collect();
        assert_eq!(
            excluded,
            [(&server("two.example"), &vec![DenialScope::Yard])]
        );
        assert!(
            plan.allowed_servers.contains(&server("yard.example")),
            "{shown}"
        );
        plan
    };
    let three = server("three.example");
    let shop = ("shop".to_owned(), three.clone());
    let cases: [(&[&str], bool, bool); 3] = [
        (&["-p", &fixed, "--read-only", docs_word], true, true),
        (&["--no-live"], false, true),
        (&["--skip-key", "shop"], true, false),
    ];
    for (words, live, keyed) in cases {
        let route = keyed.then_some(&shop);
        let plan = plan(words);
        assert_eq!(plan.live, live, "{words:?}");
        assert_eq!(plan.key_routes.first(), route, "{words:?}");
        assert_eq!(
            plan.allowed_servers.contains(&three),
            route.is_none(),
            "{words:?}"
        );
        let skipped: Vec<_> = plan.skipped_keys.iter().map(|(name, _)| &**name).collect();
        assert_eq!(skipped == ["shop"], route.is_none(), "{words:?}");
        if words.contains(&"-p") {
            let spec = PublishSpec {
                host_port: Some(port),
                yard_port: 3000,
            };
            assert_eq!(plan.ports, [spec]);
            assert_eq!(plan.read_only.len(), 1);
            assert_eq!(plan.read_only[0].0, docs);
        }
    }

    // The start refuses the port that the plan only names, and the lock is free for a start
    // that names the yard.
    let mut start = run(
        &owner,
        &project,
        &["--yard", "yard-1", "-p", &fixed, "--", "true"],
    );
    let (code, _, err) = end(&mut start);
    assert_eq!(
        (code, code_of(&err)),
        (Some(REFUSAL_EXIT_CODE), "invalid-command"),
        "{err}"
    );
    assert!(
        err.contains(&format!("Could not listen on 127.0.0.1:{port}")),
        "{err}"
    );
    drop(occupied);
    let planned = plan(&[]);
    works(run(&owner, &project, &["--yard", "yard-1", "--", "true"]));
    assert_eq!(logged(&owner), (planned.allowed_servers, planned.limits));
}
