//! `sandyard prune`: a read-only list. Text and JSON give the same facts, a clean stopped
//! yard is removable, and nothing in the yards changes. Every run here is a real one, so
//! this file needs yards to start and is checked by compiling it, not by running it here.

mod helpers;

use helpers::{
    failpoints::until,
    owner::{Owner, end, wait},
};
use sandyard::{
    ls::format_bytes,
    types::{SandyardPaths, escape_control_chars},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::MetadataExt,
    path::PathBuf,
    process::{Command, Stdio},
    time::Duration,
};

const PRUNE_SCHEMA: &str = include_str!("../docs/schema/prune.json");
const PATIENCE: Duration = Duration::from_secs(60);
/// Works until the test writes `~/done`.
const WAITS: &str = "echo ready; while [ ! -e ~/done ]; do sleep 0.02; done";

fn validator() -> jsonschema::Validator {
    let schema: Value = serde_json::from_str(PRUNE_SCHEMA).unwrap();
    jsonschema::validator_for(&schema).unwrap()
}

fn script(owner: &Owner, yard: &str, text: &str) -> (Option<i32>, String, String) {
    let mut command = owner.run(&["--yard", yard, "--", "/bin/sh", "-c", text]);
    end(&mut command)
}

fn prune(owner: &Owner, args: &[&str]) -> (Option<i32>, String, String) {
    let mut command = owner.sandyard();
    command.args(args);
    end(&mut command)
}

fn prune_json(owner: &Owner, args: &[&str]) -> Value {
    let (code, out, err) = prune(owner, args);
    assert_eq!(code, Some(0), "{out}{err}");
    assert_eq!(
        out.matches('\n').count(),
        1,
        "expected one JSON line: {out:?}"
    );
    assert_eq!(escape_control_chars(out.trim_end(), false), out.trim_end());
    let value: Value = serde_json::from_str(out.trim_end()).unwrap();
    assert!(
        validator().is_valid(&value),
        "prune --json failed schema validation: {:?}\n{value}",
        validator().iter_errors(&value).collect::<Vec<_>>()
    );
    value
}

fn yard_json<'a>(value: &'a Value, name: &str) -> &'a Value {
    value["data"]["yards"]
        .as_array()
        .unwrap()
        .iter()
        .find(|yard| yard["yard"] == json!(name))
        .unwrap_or_else(|| panic!("no entry for {name} in {value}"))
}

/// The text of two runs a moment apart can differ only in the age after `stopped `, so that
/// part is replaced by a fixed word before comparing them.
fn without_age(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("stopped ") {
        let (before, after) = rest.split_at(start + "stopped ".len());
        out.push_str(before);
        match after.find(" (") {
            Some(end) => {
                out.push_str("AGE");
                rest = &after[end..];
            }
            None => {
                out.push_str(after);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

/// The JSON of two runs a moment apart can differ only in `stopped_for_seconds`, so it is
/// taken out before comparing them.
fn without_age_json(mut value: Value) -> Value {
    if let Some(yards) = value["data"]["yards"].as_array_mut() {
        for yard in yards {
            if let Some(object) = yard.as_object_mut() {
                object.remove("stopped_for_seconds");
            }
        }
    }
    value
}

fn keep_kinds(yard: &Value) -> Vec<&str> {
    yard["keep"]
        .as_array()
        .unwrap()
        .iter()
        .map(|reason| reason["kind"].as_str().unwrap())
        .collect()
}

/// One entry below the yards and the reviews: inode, mode, size, change times, and contents
/// (or the link target for a link). A read-only command must leave all of it exactly as it was.
#[derive(Debug, PartialEq)]
struct SnapshotEntry {
    ino: u64,
    mode: u32,
    len: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
    contents: Vec<u8>,
}

type Snapshot = BTreeMap<PathBuf, SnapshotEntry>;

fn snapshot(paths: &SandyardPaths) -> Snapshot {
    let mut all = BTreeMap::new();
    for root in [&paths.yards_dir, &paths.reviews_dir] {
        if !root.is_dir() {
            continue;
        }
        let mut todo = vec![root.to_path_buf()];
        while let Some(path) = todo.pop() {
            let m = fs::symlink_metadata(&path).unwrap();
            if m.is_dir() {
                for entry in fs::read_dir(&path).unwrap() {
                    todo.push(entry.unwrap().path());
                }
            }
            let contents = if m.is_file() {
                fs::read(&path).unwrap()
            } else if m.file_type().is_symlink() {
                fs::read_link(&path)
                    .unwrap()
                    .as_os_str()
                    .as_encoded_bytes()
                    .to_vec()
            } else {
                Vec::new()
            };
            all.insert(
                path,
                SnapshotEntry {
                    ino: m.ino(),
                    mode: m.mode(),
                    len: m.len(),
                    mtime: m.mtime(),
                    mtime_nsec: m.mtime_nsec(),
                    ctime: m.ctime(),
                    ctime_nsec: m.ctime_nsec(),
                    contents,
                },
            );
        }
    }
    all
}

fn two_stopped_yards() -> Option<Owner> {
    let owner = Owner::new()?;
    let (code, _, err) = script(&owner, "yard-1", "true");
    assert_eq!(code, Some(0), "{err}");
    let (code, _, err) = script(&owner, "yard-2", "echo work > new");
    assert_eq!(code, Some(0), "{err}");
    Some(owner)
}

#[test]
fn text_and_json_give_the_same_facts() {
    let Some(owner) = two_stopped_yards() else {
        return;
    };

    let (code, text, err) = prune(&owner, &["prune"]);
    assert_eq!(code, Some(0), "{err}");
    let (code, dry_text, err) = prune(&owner, &["prune", "--dry-run"]);
    assert_eq!(code, Some(0), "{err}");
    // The two runs are a moment apart, so only the age may differ between them.
    assert_eq!(
        without_age(&text),
        without_age(&dry_text),
        "plain and --dry-run must be the same apart from the age"
    );
    assert!(text.contains("Could go"), "{text}");
    assert!(text.contains("Staying"), "{text}");
    assert!(text.contains("yard-1"), "{text}");
    assert!(text.contains("yard-2"), "{text}");
    assert!(text.contains("1 file new and not committed"), "{text}");
    assert!(text.contains("This command removes nothing."), "{text}");
    assert!(text.contains("sign-ins"), "{text}");
    let going: Vec<&str> = text.split("Staying").next().unwrap().lines().collect();
    assert!(going.iter().any(|line| line.contains("yard-1")), "{text}");
    assert!(!going.iter().any(|line| line.contains("yard-2")), "{text}");

    let plain = prune_json(&owner, &["prune", "--json"]);
    let dry = prune_json(&owner, &["prune", "--dry-run", "--json"]);
    assert_eq!(
        without_age_json(plain.clone()),
        without_age_json(dry.clone()),
        "--json and --dry-run --json must be the same apart from the age"
    );
    // The age itself is a number, and not smaller in the second run.
    for name in ["yard-1", "yard-2"] {
        let first = yard_json(&plain, name)["stopped_for_seconds"].as_u64();
        let second = yard_json(&dry, name)["stopped_for_seconds"].as_u64();
        assert!(
            yard_json(&plain, name)["stopped_for_seconds"].is_number()
                && yard_json(&dry, name)["stopped_for_seconds"].is_number(),
            "{name} age must be a number: {plain} / {dry}"
        );
        assert!(
            second.unwrap_or(0) >= first.unwrap_or(0),
            "{name} age went backwards: {first:?} then {second:?}"
        );
    }
    let names: Vec<&str> = plain["data"]["yards"]
        .as_array()
        .unwrap()
        .iter()
        .map(|yard| yard["yard"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["yard-1", "yard-2"]);
    assert_eq!(plain["error"], Value::Null);
    assert_eq!(
        plain["data"]["warning"],
        json!("Removing a yard also destroys its home, with saved sign-ins and files outside Git.")
    );
    assert_eq!(yard_json(&plain, "yard-1")["removable"], json!(true));
    assert_eq!(yard_json(&plain, "yard-1")["keep"], json!([]));
    assert!(yard_json(&plain, "yard-1")["id"].is_string());
    assert!(yard_json(&plain, "yard-1")["stopped_for_seconds"].is_number());
    assert_eq!(yard_json(&plain, "yard-2")["removable"], json!(false));
    assert!(keep_kinds(yard_json(&plain, "yard-2")).contains(&"untracked"));
    // The JSON bytes are the same numbers the text sizes came from.
    for yard in plain["data"]["yards"].as_array().unwrap() {
        assert!(yard["bytes"].as_u64().unwrap() > 0, "{yard}");
        assert!(yard["bytes_complete"].as_bool().unwrap(), "{yard}");
    }

    // Text and JSON of the same yards, fact by fact.
    let lines: Vec<&str> = text.lines().collect();
    for yard in plain["data"]["yards"].as_array().unwrap() {
        let name = yard["yard"].as_str().unwrap();
        let line_index = lines
            .iter()
            .position(|line| line.starts_with(&format!("- {name} —")))
            .unwrap_or_else(|| panic!("no text line for {name} in {text}"));
        let line = lines[line_index];
        if let Some(project) = yard["project"].as_str() {
            assert!(line.contains(&format!("project: {project}")), "{text}");
        }
        if let Some(id) = yard["id"].as_str() {
            let first_12: String = id.chars().take(12).collect();
            assert!(line.contains(&format!("id: {first_12}")), "{text}");
        }
        if let Some(last_run) = yard["last_run"].as_str() {
            assert!(line.contains(&format!("last run: {last_run}")), "{text}");
        }
        if let Some(stopped_at) = yard["stopped_at"].as_str() {
            assert!(line.contains(stopped_at), "{text}");
        }
        assert!(
            line.contains(&format_bytes(yard["bytes"].as_u64().unwrap())),
            "{text}"
        );
        // Every JSON reason has one `  - ` line under its yard in the text, and the
        // untracked reason reads as the same count of new files in both.
        let mut reason_lines = 0;
        for following in &lines[line_index + 1..] {
            if following.starts_with("  - ") {
                reason_lines += 1;
            } else if following.starts_with("- ") || following.starts_with("Total:") {
                break;
            }
        }
        let reasons = yard["keep"].as_array().unwrap();
        assert_eq!(reason_lines, reasons.len(), "{text} vs {yard}");
        for reason in reasons {
            if reason["kind"] == json!("untracked") {
                let count = reason["count"].as_u64().unwrap();
                let phrase = if count == 1 {
                    "1 file new and not committed".to_owned()
                } else {
                    format!("{count} files new and not committed")
                };
                assert!(text.contains(&phrase), "{text}");
            }
        }
    }
    if let Some(warning) = plain["data"]["warning"].as_str() {
        assert!(text.contains(warning), "{text}");
    }
}

#[test]
fn admission_history_alone_allows_pruning_a_fresh_copy_before_and_after_land() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let run = |text: &str| {
        let (code, _, err) = end(&mut owner.script(text));
        assert_eq!(code, Some(0), "{err}");
        err
    };
    let listed = || {
        let value = prune_json(&owner, &["prune", "--json"]);
        yard_json(&value, "yard-1").clone()
    };
    run("true");
    fs::write(project.join("sample.txt"), "first").unwrap();
    let (code, out, err) = end(owner.sandyard().args(["admit", "sample.txt"]));
    assert_eq!(code, Some(0), "{out}{err}");
    let current = listed();
    assert!(keep_kinds(&current).contains(&"admitted"), "{current}");
    assert!(current["token"].is_null());
    helpers::failpoints::git(&project, &["switch", "-qc", "other"]);
    run("test ! -e sample.txt");
    let fresh = listed();
    assert_eq!(fresh["removable"], true, "{fresh}");
    assert!(fresh["token"].is_string());
    // A former admission still warns by content, even under a new name. Its old
    // name alone says nothing about an unrelated file in the fresh copy.
    let short = run(
        "echo work > sample.txt && printf first > new && git add new sample.txt && git commit -qm work",
    );
    assert!(
        short.contains(r#""new" (same content as "sample.txt", 1 commit)"#),
        "{short}"
    );
    assert!(!short.contains(r#""sample.txt" (1 commit)"#), "{short}");
    let (code, out, err) = end(owner.sandyard().args(["diff", "--json"]));
    assert_eq!(code, Some(0), "{out}{err}");
    let report: Value = serde_json::from_str(&out).unwrap();
    let admitted = report["admitted"].as_array().unwrap();
    assert!(
        admitted
            .iter()
            .any(|file| file["path"] == "new" && file["same_as"][0] == "sample.txt"),
        "{out}"
    );
    assert_eq!(admitted.len(), 1, "{out}");
    fs::remove_file(project.join("sample.txt")).unwrap();
    for action in ["diff", "land"] {
        let (code, out, err) = end(owner.sandyard().arg(action));
        assert_eq!(code, Some(0), "{action}: {out}{err}");
    }
    let landed = listed();
    assert_eq!(landed["removable"], true, "{landed}");
    let token = landed["token"].as_str().unwrap();
    let (code, out, err) = prune(&owner, &["prune", "--yes", token]);
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(owner.yards().is_empty());
    owner.nothing_is_left();
}

#[test]
fn admitting_the_same_name_again_restores_the_warning_even_after_an_edit() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    for bytes in ["first", "second"] {
        let (code, _, err) = end(&mut owner.script("test ! -e sample.txt"));
        assert_eq!(code, Some(0), "{err}");
        fs::write(project.join("sample.txt"), bytes).unwrap();
        let (code, out, err) = end(owner.sandyard().args(["admit", "sample.txt"]));
        assert_eq!(code, Some(0), "{out}{err}");
        if bytes == "first" {
            helpers::failpoints::git(&project, &["switch", "-qc", "other"]);
        }
    }
    let script = "echo edited > sample.txt && git add sample.txt && git commit -qm edit";
    let (code, _, short) = end(&mut owner.script(script));
    assert_eq!(code, Some(0), "{short}");
    assert!(short.contains(r#""sample.txt" (1 commit)"#), "{short}");
    let (code, out, err) = end(owner.sandyard().args(["diff", "--json"]));
    assert_eq!(code, Some(0), "{out}{err}");
    let report: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        report["admitted"],
        json!([{"path": "sample.txt", "same_as": [], "commit_count": 1}]),
        "{out}"
    );
    let list = prune_json(&owner, &["prune", "--json"]);
    let current = yard_json(&list, "yard-1");
    assert!(keep_kinds(current).contains(&"admitted"), "{current}");
    owner.nothing_is_left();
}

#[test]
fn a_clean_stopped_yard_is_removable_and_a_running_or_dirty_one_is_not() {
    let Some(owner) = Owner::new() else { return };
    let (code, _, err) = script(&owner, "clean-1", "true");
    assert_eq!(code, Some(0), "{err}");
    let (code, _, err) = script(&owner, "dirty-1", "echo work > new");
    assert_eq!(code, Some(0), "{err}");

    let value = prune_json(&owner, &["prune", "--json"]);
    assert_eq!(yard_json(&value, "clean-1")["removable"], json!(true));
    assert_eq!(yard_json(&value, "dirty-1")["removable"], json!(false));

    let launcher = owner
        .run(&["--yard", "running-1", "--", "/bin/sh", "-c", WAITS])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    until("the run has begun", PATIENCE, || {
        owner.yards().contains(&"running-1".to_owned())
    });

    let value = prune_json(&owner, &["prune", "--json"]);
    let running = yard_json(&value, "running-1");
    assert_eq!(running["removable"], json!(false));
    assert!(keep_kinds(running).contains(&"running"), "{running}");
    assert_eq!(yard_json(&value, "clean-1")["removable"], json!(true));

    fs::write(owner.home("running-1").join("done"), "").unwrap();
    let output = wait(launcher);
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn stop_advice_in_every_prune_list_works_outside_git() {
    let Some(owner) = Owner::new() else { return };
    let outside = tempfile::tempdir().unwrap();
    stopped(&owner, "newer", "true");
    let identity = owner.paths().yards_dir.join("newer/identity");
    let mut record: Value = serde_json::from_slice(&fs::read(&identity).unwrap()).unwrap();
    record["needs"] = json!(1002);
    fs::write(identity, record.to_string()).unwrap();

    let launcher = owner
        .run(&["--yard", "one", "--", "/bin/sh", "-c", WAITS])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    until("the run has begun", PATIENCE, || {
        owner.yards().contains(&"one".to_owned()) && owner.runs().len() == 2
    });
    let run = owner.runs().pop().unwrap();
    let stop = format!("sandyard stop --run {run}");
    let project = owner.base.join("project");
    let folder = sandyard::escape::shell_name(project.as_os_str().as_encoded_bytes());
    let newer = format!("sandyard stop --project {folder} --yard newer");
    for args in [
        &["prune"][..],
        &["prune", "--dry-run"],
        &["prune", "--json"],
        &["prune", "--dry-run", "--json"],
    ] {
        let (code, out, err) = end(owner.sandyard().current_dir(outside.path()).args(args));
        assert_eq!(code, Some(0), "{out}{err}");
        let json = args
            .contains(&"--json")
            .then(|| serde_json::from_str(&out).unwrap());
        for (yard, command) in [("one", &stop), ("newer", &newer)] {
            let text = match &json {
                Some(list) => yard_json(list, yard)["keep"][0]["detail"].as_str().unwrap(),
                None => &out,
            };
            assert!(text.contains(&format!("`{command}`")), "{args:?}: {out}");
        }
        assert!(!out.contains("sandyard stop --yard"), "{args:?}: {out}");
    }
    let (code, out, err) = end(owner
        .sandyard()
        .current_dir(outside.path())
        .args(stop.split_whitespace().skip(1)));
    assert_eq!(code, Some(0), "{out}{err}");
    assert_eq!(
        wait(launcher).status.code(),
        Some(sandyard::types::REFUSAL_EXIT_CODE)
    );
    owner.nothing_is_left_soon();
}

#[test]
fn prune_lists_an_ignored_build_folder_in_text_and_json() {
    use helpers::failpoints::git;
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    fs::write(project.join(".gitignore"), "target/\n").unwrap();
    git(&project, &["add", ".gitignore"]);
    git(&project, &["commit", "-qm", "Ignore builds"]);
    stopped(&owner, "yard-1", "mkdir target && echo built > target/out");
    git(&project, &["switch", "-qc", "next"]);
    stopped(&owner, "yard-1", "true");

    let before = snapshot(&owner.paths());
    let list = prune_json(&owner, &["prune", "--json"]);
    let yard = yard_json(&list, "yard-1");
    assert_eq!(yard["removable"], false);
    assert_eq!(yard["token"], Value::Null);
    assert_eq!(keep_kinds(yard), ["checkpoint"]);
    let detail = yard["keep"][0]["detail"].as_str().unwrap();
    let named = "000001, an old copy from the branch \"main\", with 1 entry that Git ignores \
                 (\"target/\")";
    assert!(detail.contains(named), "{detail}");
    assert!(
        detail.contains(" MiB") && detail.contains("only copy"),
        "{detail}"
    );
    assert!(detail.contains("/checkpoints/000001.json"), "{detail}");
    let (code, text, err) = prune(&owner, &["prune"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(
        text.contains(detail) && !text.contains("  token: "),
        "{text}"
    );
    assert_eq!(snapshot(&owner.paths()), before);

    let store = owner.paths().yards_dir.join("yard-1/checkpoints");
    let copy = store.join("000001");
    let folder = copy.display();
    let command = format!("chmod -R u+rwX {folder} && rm -rf {folder} {folder}.json");
    assert!(detail.ends_with(&command), "{detail}");
    assert!(
        Command::new("/bin/sh")
            .args(["-c", &command])
            .status()
            .unwrap()
            .success()
    );
    let list = prune_json(&owner, &["prune", "--json"]);
    let yard = yard_json(&list, "yard-1");
    assert_eq!(yard["token"], Value::Null);
    let advice = yard["keep"][0]["detail"].as_str().unwrap();
    assert!(
        advice.contains("sandyard delete --dry-run --yard yard-1"),
        "{advice}"
    );
    assert!(store.is_dir());
    let (code, out, err) = prune(&owner, &["delete", "--dry-run", "--yard", "yard-1"]);
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(!store.exists());
    let list = prune_json(&owner, &["prune", "--json"]);
    assert!(yard_json(&list, "yard-1")["token"].is_string(), "{list}");
}

#[test]
fn prune_changes_nothing_in_the_yards() {
    let Some(owner) = Owner::new() else { return };
    let (code, _, err) = script(
        &owner,
        "yard-1",
        "mkdir -p ~/.claude; echo false-sign-in > ~/.claude/.credentials.json",
    );
    assert_eq!(code, Some(0), "{err}");
    let (code, _, err) = script(&owner, "yard-2", "echo work > new");
    assert_eq!(code, Some(0), "{err}");
    let before = snapshot(&owner.paths());

    for args in [
        &["prune"][..],
        &["prune", "--dry-run"][..],
        &["prune", "--json"][..],
        &["prune", "--dry-run", "--json"][..],
    ] {
        let (code, _, err) = prune(&owner, args);
        assert_eq!(code, Some(0), "{args:?}: {err}");
    }
    assert_eq!(snapshot(&owner.paths()), before, "prune changed the yards");
    assert_eq!(owner.yards(), vec!["yard-1", "yard-2"]);
}

// ------------------------------------------------------------------ prune --yes

/// Holds the file named first open for appending, in a program that nobody may look at in
/// `/proc`, as with a sign-in service.
const APPENDS_HIDDEN: &str = "import ctypes, os, sys
os.open(sys.argv[1], os.O_WRONLY | os.O_APPEND)
assert ctypes.CDLL(None).prctl(4, 0, 0, 0, 0) == 0
print('ready', flush=True)
sys.stdin.read()
";

#[track_caller]
fn stopped(owner: &Owner, yard: &str, text: &str) {
    let (code, out, err) = script(owner, yard, text);
    assert_eq!(code, Some(0), "{out}{err}");
}

/// The token and the last run of a yard that could go.
#[track_caller]
fn reviewed(owner: &Owner, name: &str) -> (String, String) {
    let list = prune_json(owner, &["prune", "--json"]);
    let yard = yard_json(&list, name);
    assert_eq!(yard["removable"], json!(true), "{yard}");
    let text = |field: &str| yard[field].as_str().unwrap().to_owned();
    (text("token"), text("last_run"))
}

/// The log of the run is still there and can be read.
#[track_caller]
fn log_stays(owner: &Owner, run: &str) {
    let (code, out, err) = prune(owner, &["log", "--run", run]);
    assert_eq!(code, Some(0), "{out}{err}");
}

/// `prune --yes ... --json`: the exit code and each entry of `chosen`.
fn confirm_json(owner: &Owner, tokens: &[&str]) -> (Option<i32>, Vec<Value>) {
    let mut args = vec!["prune", "--yes", "--json"];
    args.extend(tokens);
    confirmation(prune(owner, &args))
}

fn confirmation((code, out, err): (Option<i32>, String, String)) -> (Option<i32>, Vec<Value>) {
    let value: Value =
        serde_json::from_str(out.trim_end()).unwrap_or_else(|e| panic!("{e}: {out}{err}"));
    assert!(
        validator().is_valid(&value),
        "{:?}\n{value}",
        validator().iter_errors(&value).collect::<Vec<_>>()
    );
    assert_eq!(value["error"].is_null(), code == Some(0), "{value}");
    if code == Some(1) {
        let hint = value["error"]["hint"].as_str().unwrap();
        assert!(!hint.contains("new tokens"), "{hint}");
        if out.contains("partly_removed") {
            assert!(hint.contains("`next`"), "{hint}");
        }
    }
    (code, value["data"]["chosen"].as_array().unwrap().clone())
}

#[track_caller]
fn outcome_is(chosen: &Value, outcome: &str, reason: Option<&str>) {
    assert_eq!(chosen["outcome"], json!(outcome), "{chosen}");
    assert_eq!(chosen["reason"], json!(reason), "{chosen}");
}

#[test]
fn every_wrong_command_line_is_refused_before_a_yard_is_looked_at() {
    let Some(owner) = Owner::new() else { return };
    stopped(&owner, "yard-1", "true");
    let (token, run) = reviewed(&owner, "yard-1");
    let cut = &token[..token.len() - 1];
    let twin = format!("{}0", &token[..token.len() - 1]);
    let wrong: &[&[&str]] = &[
        &["prune", "--force"],
        &["prune", "--force", "--yes", &token],
        &["prune", "--yes", &token, "--force"],
        &["prune", "--force=yes", "--yes", &token],
        &["prune", "-f", "--yes", &token],
        &["prune", "--dry-run", "--force"],
        &["prune", "--dry-run", "--yes", &token],
        &["prune", "--yes", &token, "--dry-run"],
        &["prune", "--yes", "--json", &token, "--dry-run"],
        &["prune", "--yes"],
        &["prune", &token],
        &["prune", "--dry-run", &token],
        &["prune", "--yes", ""],
        &["prune", "--yes", cut],
        &["prune", "--yes", "v1.not-a-token"],
        &["prune", "--yes", &token, &token],
        &["prune", "--yes", &token, &twin],
        &["prune", "--yes", &token, "-x"],
        // A command line that the program itself cannot read.
        &["prune", "--yes", "--json", &token, "-x"],
    ];
    let before = snapshot(&owner.paths());
    for args in wrong {
        let (code, out, err) = prune(&owner, args);
        assert_eq!(code, Some(2), "{args:?}: {out}{err}");
        assert!(err.starts_with("sandyard: refused: "), "{args:?}: {err}");
        if args.contains(&"--json") {
            let value: Value = serde_json::from_str(out.trim_end()).unwrap();
            assert!(
                value["data"].is_null() && value["error"].is_object(),
                "{value}"
            );
        } else {
            assert_eq!(out, "", "{args:?}");
        }
        assert_eq!(snapshot(&owner.paths()), before, "{args:?} changed a yard");
        log_stays(&owner, &run);
    }
    assert_eq!(owner.yards(), ["yard-1"]);

    // The control: the same token alone with --yes removes the yard, and its log stays.
    let (code, out, err) = prune(&owner, &["prune", "--yes", &token]);
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(out.starts_with("Removed the yard yard-1 (ID "), "{out}");
    assert!(
        out.contains(&format!("Its logs stay: sandyard log --run {run}")),
        "{out}"
    );
    assert!(out.ends_with("Removed 1 of 1 chosen yards.\n"), "{out}");
    assert_eq!(owner.yards(), [""; 0]);
    log_stays(&owner, &run);
    owner.nothing_is_left_soon();
}

/// A command line of `prune` that the program cannot read is refused with 2, as one that it can
/// read and refuses: before anything is looked at, and with `--json` also as one JSON object.
#[test]
fn a_prune_command_line_that_cannot_be_read_answers_in_the_form_that_was_asked_for() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path();
    let refused = |words: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_sandyard"));
        command
            .env_clear()
            .env("HOME", base)
            .env("PATH", "/usr/bin:/bin")
            .current_dir(base)
            .args(words);
        end(&mut command)
    };
    const TOKEN: &str = "v1.0123456789abcdef0123456789abcdef.1700000000000.\
        00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    for (words, json) in [
        (&["prune", "--yes", "--json", TOKEN, "-x"][..], true),
        (&["prune", "--json", "-x"], true),
        (&["prune", "--json=true", "--yes", TOKEN, "-x"], true),
        (&["prune", "--json", "--dry-run", "--dry-run"], true),
        (&["prune", "--yes", TOKEN, "-x"], false),
        // After `--` the same word is a review token, and no flag.
        (
            &["prune", "--dry-run", "--dry-run", "--", TOKEN, "--json"],
            false,
        ),
    ] {
        let (code, out, err) = refused(words);
        assert_eq!(code, Some(2), "{words:?}: {out}{err}");
        assert!(
            err.starts_with("sandyard: refused: invalid-command\n"),
            "{words:?}: {err}"
        );
        assert!(
            err.contains("Nothing was looked at or removed."),
            "{words:?}: {err}"
        );
        if json {
            let value: Value = serde_json::from_str(out.trim_end())
                .unwrap_or_else(|e| panic!("{e}: {words:?}: {out}"));
            assert!(
                validator().is_valid(&value),
                "{words:?}: {:?}\n{value}",
                validator().iter_errors(&value).collect::<Vec<_>>()
            );
            assert_eq!(value["data"], Value::Null, "{words:?}: {value}");
            assert_eq!(value["error"]["code"], json!("invalid-command"), "{value}");
            // Both forms say the same.
            for said in ["message", "hint"] {
                let said = value["error"][said].as_str().unwrap();
                assert!(err.contains(said), "{words:?}: {said} not in {err}");
            }
            assert_eq!(out.matches('\n').count(), 1, "{out:?}");
        } else {
            assert_eq!(out, "", "{words:?}");
        }
        // Nothing was looked at: the home of this owner is still empty.
        assert_eq!(fs::read_dir(base).unwrap().count(), 0, "{words:?}");
    }
    // The control: a command line that the program can read is refused by `prune` itself, in
    // the same forms.
    let (code, out, err) = refused(&["prune", "--json", "--yes"]);
    assert_eq!(code, Some(2), "{out}{err}");
    assert!(
        serde_json::from_str::<Value>(out.trim_end()).is_ok(),
        "{out}"
    );
    let (code, out, err) = refused(&["prune", "--yes", "--", TOKEN, "--json"]);
    assert_eq!((code, out.as_str()), (Some(2), ""), "{out}{err}");
    assert!(err.contains("\"--json\" is no review token"), "{err}");
}

#[test]
fn only_the_chosen_yards_that_are_unchanged_go() {
    let Some(owner) = Owner::new() else { return };
    for name in [
        "chosen-1",
        "other-1",
        "home-1",
        "point-1",
        "again-1",
        "replaced-1",
    ] {
        stopped(&owner, name, "echo notes > ~/notes");
    }
    let list = prune_json(&owner, &["prune", "--json"]);
    let (text, _) = prune(&owner, &["prune"])
        .1
        .split_once("To remove")
        .map_or_else(
            || panic!("the list names no command"),
            |(_, last)| (last.to_owned(), ()),
        );
    let token = |name: &str| yard_json(&list, name)["token"].as_str().unwrap().to_owned();
    for name in ["chosen-1", "other-1"] {
        assert!(text.contains(&token(name)), "{text}");
    }
    let run = yard_json(&list, "chosen-1")["last_run"]
        .as_str()
        .unwrap()
        .to_owned();

    // After the list: a changed home, a new checkpoint, another run and a replacement.
    fs::write(owner.home("home-1").join("notes"), "other").unwrap();
    let (code, out, err) = prune(&owner, &["checkpoint", "--yard", "point-1"]);
    assert_eq!(code, Some(0), "{out}{err}");
    stopped(&owner, "again-1", "true");
    let (code, out, err) = prune(&owner, &["delete", "--force", "--yard", "replaced-1"]);
    assert_eq!(code, Some(0), "{out}{err}");
    stopped(&owner, "replaced-1", "true");
    let before = snapshot(&owner.paths());

    let names = ["chosen-1", "home-1", "point-1", "again-1", "replaced-1"];
    let tokens: Vec<_> = names.iter().map(|name| token(name)).collect();
    let tokens: Vec<_> = tokens.iter().map(String::as_str).collect();
    let (code, chosen) = confirm_json(&owner, &tokens);
    assert_eq!(code, Some(1));
    let said: Vec<_> = chosen
        .iter()
        .map(|c| c["token"].as_str().unwrap())
        .collect();
    assert_eq!(said, tokens, "in the order given");
    outcome_is(&chosen[0], "removed", None);
    outcome_is(&chosen[1], "kept", Some("changed_files"));
    outcome_is(&chosen[2], "kept", Some("new_checkpoint"));
    outcome_is(&chosen[3], "kept", Some("started_again"));
    outcome_is(&chosen[4], "kept", Some("gone"));
    log_stays(&owner, &run);

    // Only the chosen unchanged yard is gone. Every other one is as it was, and the clean one
    // that was not chosen still has its token.
    let mut yards = owner.yards();
    yards.sort();
    assert_eq!(
        yards,
        ["again-1", "home-1", "other-1", "point-1", "replaced-1"]
    );
    // The two catalog folders themselves change when the chosen yard leaves them.
    let catalogs = [&owner.paths().yards_dir, &owner.paths().reviews_dir];
    let after = snapshot(&owner.paths());
    let after: Vec<_> = after
        .iter()
        .filter(|(path, _)| !catalogs.contains(path))
        .collect();
    let kept: Vec<_> = before
        .iter()
        .filter(|(path, _)| !catalogs.contains(path))
        .filter(|(path, _)| !path.starts_with(owner.paths().yards_dir.join("chosen-1")))
        .filter(|(path, _)| !path.starts_with(owner.paths().reviews_dir.join("chosen-1")))
        .collect();
    assert_eq!(kept, after, "a yard that stays has changed");
    let (other, _) = reviewed(&owner, "other-1");
    assert_eq!(other, token("other-1"));

    // The checkpoint of a kept yard still brings its copy back.
    let (code, out, err) = prune(&owner, &["undo", "--yard", "point-1"]);
    assert_eq!(code, Some(0), "{out}{err}");
    owner.nothing_is_left_soon();
}

#[test]
fn a_hidden_program_that_writes_keeps_its_yard() {
    let Some(owner) = Owner::new() else { return };
    stopped(&owner, "written-1", "echo notes > ~/notes");
    stopped(&owner, "control-1", "echo notes > ~/notes");
    let (written, _) = reviewed(&owner, "written-1");
    let (control, _) = reviewed(&owner, "control-1");
    let outside = owner.base.join("outside");
    fs::write(&outside, "outside").unwrap();
    let hold = |file: &std::path::Path| {
        let mut child = std::process::Command::new("/usr/bin/python3")
            .args(["-c", APPENDS_HIDDEN])
            .arg(file)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
        std::io::BufRead::read_line(&mut out, &mut line).unwrap();
        assert_eq!(line, "ready\n");
        child
    };
    let release = |mut child: std::process::Child| {
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
    };

    let writer = hold(&owner.home("written-1").join("notes"));
    let (code, chosen) = confirm_json(&owner, &[&written]);
    release(writer);
    assert_eq!(code, Some(1));
    outcome_is(&chosen[0], "kept", Some("still_writing"));
    assert!(owner.home("written-1").join("notes").exists());

    // The control: the same program with a file outside the yard.
    let writer = hold(&outside);
    let (code, chosen) = confirm_json(&owner, &[&control]);
    release(writer);
    assert_eq!(code, Some(0));
    outcome_is(&chosen[0], "removed", None);
    assert_eq!(owner.yards(), ["written-1"]);
    owner.nothing_is_left_soon();
}

#[test]
fn a_command_killed_between_two_removals_removes_nothing_more() {
    let Some(owner) = Owner::new() else { return };
    for name in ["kill-1", "kill-2", "kill-3"] {
        stopped(&owner, name, "true");
    }
    let (first, _) = reviewed(&owner, "kill-1");
    let (second, _) = reviewed(&owner, "kill-2");
    let (third, _) = reviewed(&owner, "kill-3");
    let mut command = owner.sandyard();
    command.args(["prune", "--yes", &first, &second]);
    let mut launcher = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    let mut out = std::io::BufReader::new(launcher.stdout.take().unwrap());
    std::io::BufRead::read_line(&mut out, &mut line).unwrap();
    assert!(line.starts_with("Removed the yard kill-1 "), "{line}");
    // A sudden end of our own child, which is what a crash between two removals leaves.
    launcher.kill().unwrap();
    launcher.wait().unwrap();

    // The second yard is whole: it keeps its token, nothing goes on later, and it starts again.
    std::thread::sleep(Duration::from_secs(5));
    owner.nothing_is_left_soon();
    let (now, _) = reviewed(&owner, "kill-2");
    assert_eq!(now, second);
    let (code, chosen) = confirm_json(&owner, &[&third]);
    assert_eq!(code, Some(0));
    outcome_is(&chosen[0], "removed", None);
    assert_eq!(owner.yards(), ["kill-2"]);
    stopped(&owner, "kill-2", "true");
    owner.nothing_is_left_soon();
}

#[test]
fn a_removal_that_stops_half_way_is_told_apart() {
    let Some(owner) = Owner::new() else { return };
    stopped(&owner, "half-1", "true");
    let paths = owner.paths();
    let review = paths.reviews_dir.join("half-1");
    sandyard::folders::ensure_private_dir(&review).unwrap();
    fs::write(review.join("kept"), "x").unwrap();
    let (token, run) = reviewed(&owner, "half-1");

    let rights = |mode| {
        let mode = std::os::unix::fs::PermissionsExt::from_mode(mode);
        fs::set_permissions(&paths.reviews_dir, mode).unwrap();
    };
    rights(0o500);
    let answer = prune(&owner, &["prune", "--yes", "--json", &token]);
    rights(0o700);
    let (code, chosen) = confirmation(answer);
    assert_eq!(code, Some(1));
    outcome_is(&chosen[0], "partly_removed", None);
    let left = chosen[0]["left"].as_str().unwrap();
    assert!(left.contains("not all"), "{left}");
    let next = chosen[0]["next"].as_str().unwrap();
    assert!(
        next.contains(&format!("Look inside {}", review.display())) && !next.contains("rm -rf"),
        "{next}"
    );
    // Its contents are gone, but the folder of the review storage cannot leave its catalog.
    assert_eq!(owner.yards(), [""; 0]);
    assert!(review.exists());
    log_stays(&owner, &run);

    // The text summary points back to the cleanup step. This yard cannot be listed again.
    stopped(&owner, "half-2", "true");
    let review = paths.reviews_dir.join("half-2");
    sandyard::folders::ensure_private_dir(&review).unwrap();
    let (token, run) = reviewed(&owner, "half-2");
    rights(0o500);
    let (code, out, err) = prune(&owner, &["prune", "--yes", &token]);
    rights(0o700);
    assert_eq!(code, Some(1), "{out}{err}");
    assert!(out.contains("To finish it:"), "{out}");
    assert!(out.contains("0 completely and 1 only in part"), "{out}");
    assert!(!out.contains("stays as it was"), "{out}");
    assert!(!out.contains("new tokens"), "{out}");
    assert_eq!(owner.yards(), [""; 0]);
    assert!(review.exists());
    log_stays(&owner, &run);

    // The control: the same with the rights of the folder as they are.
    stopped(&owner, "whole-1", "true");
    let whole = paths.reviews_dir.join("whole-1");
    sandyard::folders::ensure_private_dir(&whole).unwrap();
    let (token, _) = reviewed(&owner, "whole-1");
    let (code, chosen) = confirm_json(&owner, &[&token]);
    assert_eq!(code, Some(0));
    outcome_is(&chosen[0], "removed", None);
    assert!(!whole.exists());
    owner.nothing_is_left_soon();
}

#[test]
fn a_yard_whose_last_run_was_a_task_is_pruned_while_an_unknown_file_keeps_it() {
    let Some(owner) = Owner::new() else { return };
    let yards_dir = owner.paths().yards_dir;
    for name in ["task-1", "task-2"] {
        let mut command = owner.sandyard();
        command
            .args([
                "task",
                "--memory",
                "512M",
                "--max-processes",
                "128",
                "--cpus",
                "1.5",
                "--time-limit",
                "5m",
                "--yard",
                name,
                "--",
                "/bin/sh",
                "-c",
                "true",
            ])
            .stdin(Stdio::null());
        let (code, out, err) = end(&mut command);
        assert_eq!(code, Some(10), "{name}: {out}{err}");
        assert!(
            yards_dir
                .join(name)
                .join(sandyard::yards::TASK_STOP)
                .is_file(),
            "task must write {}",
            sandyard::yards::TASK_STOP
        );
    }

    // Half-written `.task-stop.new` beside `task-stop` must also allow pruning.
    let tmp_stop = yards_dir
        .join("task-1")
        .join(sandyard::yards::TASK_STOP_TMP);
    fs::write(&tmp_stop, "{\"run\":\"half\"").unwrap();
    // An unknown file in the yard still keeps it from being pruned.
    fs::write(yards_dir.join("task-2").join("stray-note"), "keep").unwrap();

    let list = prune_json(&owner, &["prune", "--json"]);
    let first = yard_json(&list, "task-1");
    assert_eq!(first["removable"], json!(true), "{first}");
    assert_eq!(keep_kinds(first), Vec::<&str>::new(), "{first}");

    let second = yard_json(&list, "task-2");
    assert_eq!(second["removable"], json!(false), "{second}");
    assert_eq!(keep_kinds(second), vec!["unknown_entry"], "{second}");
    assert!(
        second["keep"].to_string().contains("stray-note"),
        "{second}"
    );

    let token = first["token"].as_str().unwrap().to_owned();
    let (code, chosen) = confirm_json(&owner, &[&token]);
    assert_eq!(code, Some(0), "{chosen:?}");
    outcome_is(&chosen[0], "removed", None);
    assert_eq!(owner.yards(), ["task-2"]);
    assert!(!yards_dir.join("task-1").exists());
    owner.nothing_is_left_soon();
}
