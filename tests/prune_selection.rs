//! The review token of `sandyard prune` and its check under the lock of the yard. The list gives a
//! token for each yard that could go, the same one for as long as nothing changed. The check reads
//! everything again and says why a token is old. Nothing is removed here. Every run is a real one,
//! so this file needs yards to start.

mod helpers;

use helpers::failpoints::roles;
use helpers::owner::{Owner, end, wait};
use sandyard::types::SandyardPaths;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

/// The word with which this program, playing Sandyard, checks one token.
const RECHECK: &str = "recheck-token";

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        let mut args = std::env::args();
        let owner = std::env::var_os("SANDYARD_TEST_OWNER").is_some();
        if owner && args.nth(1).as_deref() == Some(RECHECK) {
            // SAFETY: takes plain numbers. Rust does the same at the start of `main`.
            unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
            // A panic must not leave a function that C has called: that would end in a crash.
            let token = args.next();
            let done = std::panic::catch_unwind(|| {
                let paths = SandyardPaths::from_env().unwrap();
                let token = token.unwrap();
                let answer = match sandyard::prune::recheck(&paths, &token) {
                    Ok(answer) => serde_json::to_value(answer).unwrap(),
                    Err(e) => json!({ "refused": e.message }),
                };
                println!("{answer}");
            });
            std::process::exit(if done.is_ok() { 0 } else { 101 });
        }
        roles();
    }
    role
};

/// Works until the test writes `~/done`.
const WAITS: &str = "echo ready; while [ ! -e ~/done ]; do sleep 0.02; done";
/// Holds the file named first open for appending, which changes nothing in it.
const APPENDS: &str = "exec 3>>\"$0\"; echo ready; read x; true";
/// The same in a program that nobody may look at in `/proc`, as with a sign-in service.
const APPENDS_HIDDEN: &str = "import ctypes, os, sys
os.open(sys.argv[1], os.O_WRONLY | os.O_APPEND)
assert ctypes.CDLL(None).prctl(4, 0, 0, 0, 0) == 0
print('ready', flush=True)
sys.stdin.read()
";

fn owner() -> Option<Owner> {
    Owner::with_patience(120)
}

fn script(owner: &Owner, yard: &str, text: &str) {
    let mut command = owner.run(&["--yard", yard, "--", "/bin/sh", "-c", text]);
    let (code, out, err) = end(&mut command);
    assert_eq!(code, Some(0), "{out}{err}");
}

fn prune(owner: &Owner, args: &[&str]) -> String {
    let (code, out, err) = end(owner.sandyard().args(args));
    assert_eq!(code, Some(0), "{out}{err}");
    out
}

fn list(owner: &Owner) -> Value {
    serde_json::from_str(prune(owner, &["prune", "--json"]).trim_end()).unwrap()
}

fn yard<'a>(list: &'a Value, name: &str) -> &'a Value {
    let yards = list["data"]["yards"].as_array().unwrap();
    let found = yards.iter().find(|yard| yard["yard"] == json!(name));
    found.unwrap_or_else(|| panic!("no entry for {name} in {list}"))
}

/// The token of a yard that could go.
#[track_caller]
fn fresh_token(owner: &Owner, name: &str) -> String {
    let list = list(owner);
    let entry = yard(&list, name);
    assert_eq!(entry["removable"], json!(true), "{entry}");
    entry["token"].as_str().unwrap().to_owned()
}

/// What the check under the lock answers, or why it refused the token.
fn recheck(owner: &Owner, token: &str) -> Value {
    let (code, out, err) = end(owner.sandyard().args([RECHECK, token]));
    assert_eq!(code, Some(0), "{out}{err}");
    serde_json::from_str(out.trim_end()).unwrap_or_else(|e| panic!("{e}: {out}{err}"))
}

#[track_caller]
fn answer_is(owner: &Owner, token: &str, expected: &str) {
    let answer = recheck(owner, token);
    assert_eq!(answer["answer"], json!(expected), "{answer}");
}

/// Starts a program outside every yard, and returns once it is ready.
fn hold(program: &str, args: &[&str], file: &Path) -> Child {
    let mut child = Command::new(program)
        .args(args)
        .arg(file)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    out.read_line(&mut line).unwrap();
    assert_eq!(line, "ready\n");
    child
}

fn release(mut child: Child) {
    drop(child.stdin.take());
    assert!(child.wait().unwrap().success());
}

/// Inode, mode, size and change times of every entry below the yards and the reviews.
fn snapshot(paths: &SandyardPaths) -> BTreeMap<PathBuf, [i64; 5]> {
    let mut all = BTreeMap::new();
    let mut todo = vec![paths.yards_dir.clone(), paths.reviews_dir.clone()];
    while let Some(path) = todo.pop() {
        let Ok(m) = fs::symlink_metadata(&path) else {
            continue;
        };
        if m.is_dir() {
            todo.extend(fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
        }
        let entry = [m.ino() as i64, i64::from(m.mode()), m.size() as i64];
        all.insert(
            path,
            [entry[0], entry[1], entry[2], m.ctime(), m.ctime_nsec()],
        );
    }
    all
}

#[test]
fn two_lists_give_the_same_token_and_the_check_finds_every_change() {
    let Some(owner) = owner() else { return };
    script(&owner, "yard-1", "echo notes > ~/notes");
    script(&owner, "yard-2", "echo work > new");

    let first = list(&owner);
    std::thread::sleep(Duration::from_millis(1_100));
    let second = list(&owner);
    let token = yard(&first, "yard-1")["token"].as_str().unwrap().to_owned();
    assert_eq!(
        yard(&second, "yard-1")["token"],
        json!(token),
        "{first}\n{second}"
    );
    let age = |list: &Value| {
        yard(list, "yard-1")["stopped_for_seconds"]
            .as_u64()
            .unwrap()
    };
    assert!(age(&second) > age(&first), "{first}\n{second}");
    assert_eq!(yard(&first, "yard-2")["token"], json!(null), "{first}");
    assert!(prune(&owner, &["prune"]).contains(&format!("  token: {token}\n")));

    // The check reads and changes nothing, and finds the same yard.
    let before = snapshot(&owner.paths());
    answer_is(&owner, &token, "unchanged");
    assert_eq!(
        before,
        snapshot(&owner.paths()),
        "the check changed something"
    );
    answer_is(&owner, &token, "unchanged");

    // A program that holds a file of the home open for writing, also a hidden one, and the
    // controls: the same programs with a file outside the yard.
    let notes = owner.home("yard-1").join("notes");
    let outside = owner.base.join("outside");
    fs::write(&outside, "outside").unwrap();
    for (program, text) in [("/bin/sh", APPENDS), ("/usr/bin/python3", APPENDS_HIDDEN)] {
        for (file, expected) in [(&notes, "still_writing"), (&outside, "unchanged")] {
            let writer = hold(program, &["-c", text], file);
            answer_is(&owner, &token, expected);
            release(writer);
        }
    }

    // A changed file in the home, which no other check looks at.
    fs::write(&notes, "other").unwrap();
    answer_is(&owner, &token, "changed_files");
    let token = renewed(&owner, &token);

    // A file in the review storage of the yard.
    let review = owner.paths().reviews_dir.join("yard-1");
    sandyard::folders::ensure_private_dir(&review).unwrap();
    fs::write(review.join("note"), "x").unwrap();
    answer_is(&owner, &token, "changed_files");
    let token = renewed(&owner, &token);

    // Another run, which the list shows with the same ID and another last run.
    let old = yard(&list(&owner), "yard-1").clone();
    script(&owner, "yard-1", "true");
    answer_is(&owner, &token, "started_again");
    let now = list(&owner);
    assert_eq!(yard(&now, "yard-1")["id"], old["id"]);
    assert_ne!(yard(&now, "yard-1")["last_run"], old["last_run"]);
    let token = renewed(&owner, &token);

    // A run that goes on.
    let mut running = owner.run(&["--yard", "yard-1", "--", "/bin/sh", "-c", WAITS]);
    let mut launcher = running
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(launcher.stdout.as_mut().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line.trim_end(), "ready");
    answer_is(&owner, &token, "busy");
    fs::write(owner.home("yard-1").join("done"), "").unwrap();
    assert_eq!(wait(launcher).status.code(), Some(0));
    let token = renewed(&owner, &token);

    // A yard of the same name in the place of this one has another ID.
    let (code, out, err) = end(owner
        .sandyard()
        .args(["delete", "--force", "--yard", "yard-1"]));
    assert_eq!(code, Some(0), "{out}{err}");
    script(&owner, "yard-1", "true");
    // The token has no name, so a new yard in its place is only a yard without its ID.
    answer_is(&owner, &token, "gone");
    let new = fresh_token(&owner, "yard-1");
    assert_ne!(new.split('.').nth(1), token.split('.').nth(1));
    answer_is(&owner, &new, "unchanged");
    owner.nothing_is_left_soon();
}

/// The token is old, the list has a new one, and that one is unchanged.
#[track_caller]
fn renewed(owner: &Owner, old: &str) -> String {
    let new = fresh_token(owner, "yard-1");
    assert_ne!(new, old);
    answer_is(owner, &new, "unchanged");
    new
}

#[test]
fn unexpected_copies_and_unreadable_state_keep_the_yard() {
    let Some(owner) = owner() else { return };
    script(&owner, "yard-1", "true");
    let first = fresh_token(&owner, "yard-1");

    // A copy that the record of the yard does not know.
    let extra = owner.paths().yards_dir.join("yard-1/copy-0000000000000000");
    fs::create_dir(&extra).unwrap();
    answer_is(&owner, &first, "changed_files");
    let list_now = list(&owner);
    assert_eq!(
        yard(&list_now, "yard-1")["token"],
        json!(null),
        "{list_now}"
    );
    fs::remove_dir(&extra).unwrap();
    let second = fresh_token(&owner, "yard-1");

    // A folder in the home that cannot be read gives no token, and the yard stays with a reason.
    let hidden = owner.home("yard-1").join("hidden");
    fs::create_dir(&hidden).unwrap();
    fs::set_permissions(&hidden, fs::Permissions::from_mode(0o000)).unwrap();
    let list_now = list(&owner);
    let answer = recheck(&owner, &second);
    fs::set_permissions(&hidden, fs::Permissions::from_mode(0o700)).unwrap();
    let entry = yard(&list_now, "yard-1");
    assert_eq!(entry["token"], json!(null), "{entry}");
    assert_eq!(entry["removable"], json!(false), "{entry}");
    let kinds: Vec<_> = entry["keep"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| &r["kind"])
        .collect();
    assert_eq!(kinds, [&json!("unreadable")], "{entry}");
    assert_eq!(answer["answer"], json!("unreadable"), "{answer}");
    // The control: readable again, the yard has a token, and it is unchanged.
    let third = renewed(&owner, &second);

    // A token that is not one is refused, and one of no yard is gone.
    for bad in ["", "v1.x", &third.to_uppercase()] {
        let answer = recheck(&owner, bad);
        assert_eq!(
            answer["refused"],
            json!("This is no review token."),
            "{answer}"
        );
    }
    let unknown = format!(
        "v1.{}{}",
        "f".repeat(32),
        &third[third.find('.').unwrap() + 33..]
    );
    answer_is(&owner, &unknown, "gone");
    owner.nothing_is_left_soon();
}
