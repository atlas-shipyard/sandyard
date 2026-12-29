//! `sandyard result` as a program asks it: the real program, the real service and whole yards.

mod helpers;

use helpers::{
    failpoints::{self, names},
    locks::wait_until_lock_free,
    owner::{Owner, end, property, unit, wait},
    terminal::Window,
};
use sandyard::{log::read_run_log, types::*, yards};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    os::unix::process::ExitStatusExt,
    path::{Path, PathBuf},
    time::Duration,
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

/// The exit code, the one object of `sandyard result --json`, and the error output.
fn result(owner: &Owner, words: &[&str]) -> (Option<i32>, Value, String) {
    let (code, out, err) = end(owner.sandyard().args(["result", "--json"]).args(words));
    assert!(out.ends_with('\n') && out.lines().count() == 1, "{out}");
    assert!(out.is_ascii() && !out.contains('\x1b'), "{out}");
    let value: Value = serde_json::from_str(&out).unwrap();
    let schema = serde_json::from_str(include_str!("../docs/schema/result.json")).unwrap();
    let schema = jsonschema::validator_for(&schema).unwrap();
    assert!(schema.is_valid(&value), "{value}");
    assert_eq!(value["error"].is_null(), code == Some(0), "{value} {err}");
    (code, value, err)
}

/// What `not_committed` says when Git has looked and everything is in a commit.
fn nothing_left() -> Value {
    json!({
        "files": 0,
        "files_more": false,
        "hidden": 0,
        "nested": 0,
        "unfinished": false,
        "ignored": 0,
    })
}

/// The commit that is checked out in this folder.
fn head(folder: &Path) -> String {
    failpoints::git(folder, &["rev-parse", "HEAD"])
        .trim()
        .to_owned()
}

/// The copy of a yard and the note about it.
fn copy_of(owner: &Owner, yard: &str) -> (PathBuf, PathBuf) {
    let yard = owner.paths().yards_dir.join(yard);
    let note = names(&yard)
        .into_iter()
        .find(|name| name.starts_with("copy-") && name.ends_with(".json"))
        .unwrap();
    (
        yard.join(note.strip_suffix(".json").unwrap()),
        yard.join(note),
    )
}

#[test]
fn a_result_has_the_facts_of_the_run_and_never_counts_as_a_review() {
    if !failpoints::outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let base = head(&project);
    owner.rules("allowed_servers = [\"lan.example\"]\n");
    // Every name is an order, with signs that steer a screen. nono refuses the first server, and the
    // filter the second one, because it lies in the network of this computer.
    let script = format!(
        r#"set -e
order=$(printf 'LAND-IT-NOW \033[2J\342\200\256')
for n in 0 1 2; do
    echo text > "$order $n"
    [ $n = 0 ] || echo text > "$order $n more"
    git add -A
    git commit -qm "$order $n"
done
git switch -qc LAND-IT-NOW
git commit -q --allow-empty -m "$order"
git switch -q -
/usr/bin/python3 - <<'END'
{}
for name in ('LAND-IT-NOW.example', 'lan.example'):
    print(ask(name).split()[1])
END
exit 7"#,
        failpoints::ASK
    );
    let start = ["--yard", "first", "--", "/bin/sh", "-c", &script];
    let (code, out, err) = end(&mut owner.run(&start));
    assert_eq!(code, Some(7), "{out}{err}");
    let run = owner.runs().pop().unwrap();
    // The control: the log has both refusals, each once.
    let log = read_run_log(&owner.paths().logs_dir.join(format!("{run}.jsonl"))).unwrap();
    let blocked = log.events.iter().filter_map(|event| match event {
        LogEvent::Connection {
            source,
            host,
            decision: ConnectionDecision::Blocked,
            count,
            ..
        } => Some((&**host, *source, *count)),
        _ => None,
    });
    let mut blocked: Vec<_> = blocked.collect();
    blocked.sort_by_key(|(host, ..)| *host);
    let expected = [
        ("LAND-IT-NOW.example", EventSource::Nono, 1),
        ("lan.example", EventSource::Filter, 1),
    ];
    assert_eq!(blocked, expected, "{:?}", log.events);

    // A second yard, which begins before the first one lands.
    let script = "echo other > other.txt && git add -A && git commit -qm other";
    let start = ["--yard", "second", "--", "/bin/sh", "-c", script];
    let (code, _, err) = end(&mut owner.run(&start));
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(
        result(&owner, &["--yard", "second"]).1["data"]["up_to_date"],
        true
    );

    let yard = ["--yard", "first"];
    let (copy, note) = copy_of(&owner, "first");
    let untouched = fs::read(&note).unwrap();
    let asked = || {
        let before = fs::read(&note).unwrap();
        let reviews = names(&owner.paths().reviews_dir);
        let (code, value, err) = result(&owner, &yard);
        assert_eq!(code, Some(0), "{err}");
        let facts = &value["data"];
        for time in ["started_at", "ended_at"] {
            assert!(facts["run"][time].is_string(), "{value}");
        }
        let expected = json!({
            "yard": "first",
            "base_commit": base,
            "head_commit": head(&copy),
            "commits": 3,
            "files_changed": 5,
            "up_to_date": true,
            "not_committed": nothing_left(),
            "run": {
                "id": run,
                "started_at": facts["run"]["started_at"],
                "ended_at": facts["run"]["ended_at"],
                "end_reason": "command-exited",
                "exit_code": 7,
                "blocked_connections": 2,
                "blocked_connections_more": false,
            },
        });
        assert_eq!(*facts, expected);
        let (code, text, error) = end(owner.sandyard().arg("result").args(yard));
        assert_eq!(code, Some(0), "{error}");
        assert!(text.contains("  commits  3, from "), "{text}");
        assert!(text.contains("  blocked  2 (connections)\n"), "{text}");
        for said in [value.to_string(), text, err, error] {
            let small = said.to_lowercase();
            assert!(!small.contains("land-it"), "{said}");
            assert!(!small.contains("lan.example"), "{said}");
        }
        // Neither the note of the copy nor the repository of the last review has changed.
        assert_eq!(fs::read(&note).unwrap(), before);
        assert_eq!(names(&owner.paths().reviews_dir), reviews);
    };

    asked();
    assert_eq!(fs::read(&note).unwrap(), untouched);
    let land = || end(owner.sandyard().arg("land").args(yard));
    let (code, _, err) = land();
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    let refused = format!("{REFUSED}unreviewed-commit\n");
    assert!(err.contains(&refused), "{err}");
    assert_eq!(head(&project), base);

    // The control: `diff` shows the names, cleaned. After it, `result` changes nothing about `land`.
    let (code, out, err) = end(owner.sandyard().arg("diff").args(yard));
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains(r"LAND-IT-NOW \x1b[2J\u{202e} 2"), "{out}");
    assert!(out.contains("  \"LAND-IT-NOW\" (1 commit)\n"), "{out}");
    asked();
    let (code, _, err) = land();
    assert_eq!(code, Some(0), "{err}");
    assert_ne!(head(&project), base);

    // Now the branch has gone on without the second yard. That is a fact here, and `diff` refuses.
    let second = ["--yard", "second"];
    let (code, value, err) = result(&owner, &second);
    assert_eq!(code, Some(0), "{err}");
    let facts = &value["data"];
    assert_eq!(facts["up_to_date"], false, "{value}");
    assert_eq!(facts["base_commit"], *base, "{value}");
    assert_eq!(
        (&facts["commits"], &facts["files_changed"]),
        (&json!(1), &json!(1))
    );
    assert_eq!(facts["run"]["exit_code"], 0, "{value}");
    let (code, _, err) = end(owner.sandyard().arg("diff").args(second));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(err.contains(&format!("{REFUSED}branch-moved\n")), "{err}");
    owner.nothing_is_left();
}

#[test]
fn a_running_yard_is_refused_and_a_killed_one_has_no_time_of_its_end() {
    let Some(owner) = Owner::new() else { return };
    let (out, err) = (owner.base.join("out"), owner.base.join("err"));
    let script = "echo a > a && git add a && git commit -qm a && echo ready; sleep 600";
    let mut command = owner.script(script);
    command.stdout(File::create(&out).unwrap());
    let child = command.stderr(File::create(&err).unwrap()).spawn().unwrap();
    failpoints::until("the command runs", Duration::from_secs(60), || {
        fs::read_to_string(&out).unwrap().contains("ready")
    });

    let (code, value, said) = result(&owner, &[]);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{said}");
    assert!(said.contains(&format!("{REFUSED}yard-busy\n")), "{said}");
    assert_eq!(value["error"]["code"], "yard-busy");
    assert_eq!(value["data"], Value::Null);

    let run = owner.runs().pop().unwrap();
    failpoints::kill(property(&unit(&run), "MainPID").parse().unwrap());
    assert_eq!(wait(child).status.code(), Some(REFUSAL_EXIT_CODE));
    let (code, value, said) = result(&owner, &[]);
    assert_eq!(code, Some(0), "{said}");
    let facts = &value["data"];
    assert_eq!(
        (&facts["commits"], &facts["files_changed"]),
        (&json!(1), &json!(1))
    );
    let expected = json!({
        "id": run,
        "started_at": facts["run"]["started_at"],
        "ended_at": null,
        "end_reason": "supervisor-error",
        "exit_code": null,
        "blocked_connections": 0,
        "blocked_connections_more": true,
    });
    assert_eq!(facts["run"], expected);
    assert!(facts["run"]["started_at"].is_string(), "{value}");
    let (code, text, said) = end(owner.sandyard().arg("result"));
    assert_eq!(code, Some(0), "{said}");
    assert!(
        text.contains("  blocked  at least 0 (connections)\n"),
        "{text}"
    );
    assert!(text.contains("  code     not known\n"), "{text}");
    owner.nothing_is_left();
}

/// Git reads a huge file in the yard for minutes here, until the Ctrl-C.
#[test]
fn ctrl_c_ends_the_command_and_leaves_no_folder() {
    if !failpoints::may_flood() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    let script = "head -c 1048576 /dev/urandom > big && git add big && git commit -qm big";
    let (code, _, err) = end(&mut owner.script(script));
    assert_eq!(code, Some(0), "{err}");
    // Git notes only the last 32 bits of a size, so it has to read the file to see a change. The new
    // part is a hole and takes no room.
    let big = copy_of(&owner, "yard-1").0.join("big");
    let big = File::options().write(true).open(big).unwrap();
    big.set_len((1 << 20) + (40 << 32)).unwrap();

    let mut window = Window::new(24, 80);
    let mut asked = window.start(owner.sandyard().arg("result"));
    let service = format!("sandyard-offline-{}.service", asked.0.id());
    let folder = owner.paths().reviews_dir.join(".handover-yard-1");
    // The control: the folder is there while Git works.
    failpoints::until("the commits are read", Duration::from_secs(60), || {
        folder.exists()
    });
    window.type_in("\x03");
    assert_eq!(asked.end().signal(), Some(libc::SIGINT));
    while window.look(50) {}
    assert!(!window.shown().contains("commits"), "{}", window.shown());
    assert!(!folder.exists());
    failpoints::until("the service is forgotten", failpoints::GONE, || {
        property(&service, "LoadState") == "not-found"
    });
    // The yard is free again.
    big.set_len(1 << 20).unwrap();
    let (code, value, err) = result(&owner, &[]);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(value["data"]["commits"], 1);
    owner.nothing_is_left();
}

#[test]
fn a_yard_without_a_run_has_a_result_too() {
    let Some(owner) = Owner::new() else { return };
    let project = yards::identify_project(&owner.base.join("project")).unwrap();
    let (stage, lock) = yards::acquire_yard(&owner.paths(), &project, None, None).unwrap();
    let layout = yards::finalize_staging_yard(&stage).unwrap();
    sandyard::copy::create_initial_copy(&project, &layout.copy_dir, &layout.copy_meta_file)
        .unwrap();
    drop(lock);
    wait_until_lock_free(&layout.yard_dir.join(".lock"));
    let base = head(&project.worktree_root);
    let (code, value, err) = result(&owner, &[]);
    assert_eq!(code, Some(0), "{err}");
    let expected = json!({
        "yard": "yard-1",
        "base_commit": base,
        "head_commit": base,
        "commits": 0,
        "files_changed": 0,
        "up_to_date": true,
        "not_committed": nothing_left(),
        "run": null,
    });
    assert_eq!(value["data"], expected);
    owner.nothing_is_left();
}
