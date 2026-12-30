//! The note of each look into a yard, with which other yards are compared: whole yards, the real program and
//! the real service. What the note must say comes from plain Git in the copy.

mod helpers;

use helpers::{
    failpoints::{self, git, names},
    git::git_command,
    owner::{Owner, end},
};
use sandyard::{
    siblings::{
        Comparison, Extent, Facts, Files, Looked, Mine, Note, Why, compare, read_note, write_note,
    },
    types::*,
    yards,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs::{self, File},
    io::ErrorKind,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, PermissionsExt},
        process::ExitStatusExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

/// The first word for the child that only writes a note.
const WRITE: &str = "write-note";

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        if std::env::args_os().nth(1).is_some_and(|word| word == WRITE) {
            let (layout, note): (YardLayout, Note) =
                serde_json::from_reader(std::io::stdin()).unwrap();
            std::process::exit(i32::from(write_note(&layout, &note).is_err()));
        }
        failpoints::roles();
    }
    role
};

fn layout(owner: &Owner, yard: &str) -> YardLayout {
    let project = yards::identify_project(&owner.base.join("project")).unwrap();
    let yard = YardId::new(yard).unwrap();
    yards::find_existing_yard(&owner.paths(), &project, None, Some(&yard)).unwrap()
}

/// The file with the note.
fn place(layout: &YardLayout) -> PathBuf {
    layout.copy_dir.with_extension("looked")
}

#[track_caller]
fn works(command: &mut Command) -> String {
    let (code, out, err) = end(command);
    assert_eq!(code, Some(0), "{out}{err}");
    out
}

/// The last look, which counts.
#[track_caller]
fn known(layout: &YardLayout) -> Note {
    let note = read_note(layout).unwrap();
    let looked = note.clone().looked(&Facts::of(layout).unwrap());
    assert!(matches!(looked, Looked::Known(_)), "{looked:?}");
    note
}

/// Names that end with a zero byte.
fn listed(copy: &Path, args: &[&str], skip: usize) -> BTreeSet<PathBuf> {
    let out = git_command(copy).args(args).output().unwrap();
    assert!(out.status.success(), "{args:?}: {out:?}");
    let all = out.stdout.split(|byte| *byte == 0);
    all.filter(|name| !name.is_empty())
        .map(|name| OsStr::from_bytes(&name[skip..]).into())
        .collect()
}

fn paths(all: &[&[u8]]) -> BTreeSet<PathBuf> {
    all.iter()
        .map(|name| OsStr::from_bytes(name).into())
        .collect()
}

#[test]
fn the_note_has_the_same_names_as_plain_git_in_the_copy() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    for name in ["back", "changed", "deleted", "moved"] {
        fs::write(project.join(name), format!("{name}\n")).unwrap();
    }
    fs::write(project.join(".gitignore"), "ignored\n*.env\n").unwrap();
    git(&project, &["add", "."]);
    let submodule = format!("160000,{},sub", "1".repeat(40));
    git(
        &project,
        &["update-index", "--add", "--cacheinfo", &submodule],
    );
    git(&project, &["commit", "-q", "-m", "more"]);
    let base = git(&project, &["rev-parse", "HEAD"]).trim().to_owned();
    for name in ["same.env", "other.env"] {
        fs::write(project.join(name), "secret\n").unwrap();
    }

    let script = r#"set -e
echo agent > file
echo agent > back
git rm -q deleted
git mv moved away
echo text > "$(printf 'steers \033[2J\342\200\256 a\nscreen')"
echo text > "$(printf 'no text \377')"
git add file back away "$(printf 'steers \033[2J\342\200\256 a\nscreen')" "$(printf 'no text \377')"
git commit -qm one
echo back > back
git commit -qam two
echo more >> changed
mkdir folder
echo new > folder/new
echo new > "$(printf 'new \377\n')"
echo new > ignored
git init -q sub
git -C sub -c user.name=Agent -c user.email=agent@example.invalid commit -q --allow-empty -m sub"#;
    works(&mut owner.script(script));
    let layout = layout(&owner, "yard-1");
    let copy = &layout.copy_dir;
    // The short report after the run has looked already.
    let after_the_run = known(&layout);

    // An admitted file is no work of the agent, but one that the agent has changed is. Git ignores both.
    for name in ["same.env", "other.env"] {
        works(owner.sandyard().args(["admit", name]));
    }
    let now = Facts::of(&layout).unwrap();
    let Looked::NotKnown { why, seen } = after_the_run.clone().looked(&now) else {
        panic!("a look from before `admit` counts");
    };
    assert_eq!(
        (why, seen),
        (Why::ChangedSince, after_the_run.files.clone())
    );
    fs::write(copy.join("other.env"), "changed\n").unwrap();

    for command in ["result", "diff"] {
        fs::remove_file(place(&layout)).unwrap();
        works(owner.sandyard().arg(command));
        let note = known(&layout);
        let head = git(copy, &["rev-parse", "HEAD"]).trim().to_owned();
        assert_eq!((&note.work.from, &note.work.to), (&base, &head));
        // The control: plain Git says the same, and it is what this test has planted.
        let words = ["diff", "--name-only", "-z", "--no-renames", &base, "HEAD"];
        assert_eq!(note.files.committed, listed(copy, &words, 0), "{command}");
        let committed: [&[u8]; 6] = [
            b"away",
            b"deleted",
            b"file",
            b"moved",
            b"no text \xff",
            "steers \x1b[2J\u{202e} a\nscreen".as_bytes(),
        ];
        assert_eq!(note.files.committed, paths(&committed));
        let words = ["status", "--porcelain", "-z", "--untracked-files=all"];
        let mut plain = listed(copy, &words, 3);
        assert_eq!(after_the_run.files.uncommitted, plain);
        assert!(plain.insert("other.env".into()));
        assert_eq!(note.files.uncommitted, plain, "{command}");
        let uncommitted: [&[u8]; 5] =
            [b"changed", b"folder/new", b"new \xff", b"other.env", b"sub"];
        assert_eq!(note.files.uncommitted, paths(&uncommitted));
    }

    // `diff` refuses a changed submodule in a commit as ever, and then nobody has seen the names.
    git(copy, &["add", "sub"]);
    git(copy, &["commit", "-qm", "sub"]);
    fs::remove_file(place(&layout)).unwrap();
    let (code, _, err) = end(owner.sandyard().arg("diff"));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    let words = "The tip adds, deletes or changes a submodule relative to base commit ";
    assert!(err.contains(words), "{err}");
    assert_eq!(read_note(&layout), Err(Why::NeverLookedAt));
    owner.nothing_is_left();
}

#[test]
fn a_yard_behind_its_branch_is_refused_and_its_names_are_noted() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let base = git(&project, &["rev-parse", "HEAD"]).trim().to_owned();
    let script = "echo work > work && git add work && git commit -qm work && echo new > new";
    works(&mut owner.script(script));
    let layout = layout(&owner, "yard-1");
    let diff = || {
        let _ = fs::remove_file(place(&layout));
        assert_eq!(read_note(&layout), Err(Why::NeverLookedAt));
        end(owner.sandyard().arg("diff"))
    };
    let (code, _, err) = diff();
    assert_eq!(code, Some(0), "{err}");
    let before = known(&layout);
    assert_eq!(before.files.committed, paths(&[b"work"]));
    assert_eq!(before.files.uncommitted, paths(&[b"new"]));

    fs::write(project.join("owner"), "one\n").unwrap();
    git(&project, &["add", "."]);
    git(&project, &["commit", "-q", "-m", "owner"]);
    let meta = fs::read(&layout.copy_meta_file).unwrap();
    let (code, out, err) = diff();
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    // Another test can have had this command wait first, and then it has said so.
    assert!(err.contains("sandyard: refused: branch-moved\n"), "{err}");
    assert_eq!(known(&layout), before);
    assert_eq!(before.work.from, base);
    assert_eq!(fs::read(&layout.copy_meta_file).unwrap(), meta);
    // The same after a run in which the agent has got the owner's commits as a branch and has not merged them,
    // because both have made the same file. That branch is no work of the agent.
    fs::write(project.join("work"), "owner\n").unwrap();
    git(&project, &["add", "."]);
    git(&project, &["commit", "-q", "-m", "the same file"]);
    let more = ["--resolve", "--", "/bin/sh", "-c", "echo more > more"];
    works(&mut owner.run(&more));
    let given = git(&layout.copy_dir, &["rev-parse", "yours/main"]);
    assert_eq!(given, git(&project, &["rev-parse", "main"]));
    let note = known(&layout);
    assert_eq!(note.files.uncommitted, paths(&[b"more", b"new"]));
    assert_eq!(note.files.committed, before.files.committed);
    let (code, out, err) = diff();
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    assert!(err.contains("sandyard: refused: branch-moved\n"), "{err}");
    assert_eq!(known(&layout).files, note.files);
    owner.nothing_is_left();
}

/// The agent deletes an admitted file that made Git show another one. The owner admits it again, and nothing
/// else in the yard changes, but Git answers something else from then on.
#[test]
fn a_second_admission_of_the_same_file_ends_the_note() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    fs::create_dir(project.join("src")).unwrap();
    fs::write(project.join("src/seed"), "").unwrap();
    fs::write(project.join(".gitignore"), "*.tmp\n").unwrap();
    git(&project, &["add", "."]);
    git(&project, &["commit", "-q", "-m", "src"]);
    fs::write(project.join("src/.gitignore"), "!draft.tmp\n").unwrap();
    works(&mut owner.script("true"));
    let admit = || works(owner.sandyard().args(["admit", "src/.gitignore"]));
    admit();
    works(&mut owner.script("rm src/.gitignore && echo draft > src/draft.tmp"));
    let layout = layout(&owner, "yard-1");
    let before = known(&layout);
    assert_eq!(before.files.uncommitted, paths(&[]));
    let list = layout.copy_dir.with_extension("admitted");
    let text = fs::read(&list).unwrap();
    admit();
    assert_eq!(fs::read(list).unwrap(), text);
    let now = Facts::of(&layout).unwrap();
    let Looked::NotKnown { why, .. } = before.looked(&now) else {
        panic!("the look from before the second `admit` counts");
    };
    assert_eq!(why, Why::ChangedSince);
    works(owner.sandyard().arg("result"));
    let draft: &[u8] = b"src/draft.tmp";
    assert_eq!(known(&layout).files.uncommitted, paths(&[draft]));
    owner.nothing_is_left();
}

/// A kill at each call of the system while the note is written, over an old note and without one.
#[test]
fn a_kill_leaves_the_old_note_or_the_new_one() {
    let Some(owner) = Owner::new() else { return };
    works(&mut owner.script("echo new > new"));
    let layout = layout(&owner, "yard-1");
    let place = place(&layout);
    let old = fs::read(&place).unwrap();
    let mut note = known(&layout);
    note.files.uncommitted = (0..500).map(|n| format!("name-{n}").into()).collect();
    note.extent = Extent::CutShort;
    let (log, asked) = (owner.base.join("trace"), owner.base.join("asked"));
    fs::write(&asked, serde_json::to_vec(&(&layout, &note)).unwrap()).unwrap();
    let write = |kill: Option<&(String, usize)>| {
        let mut trace = Command::new("/usr/bin/strace");
        trace.arg("-o").arg(&log).args(["-s", "4096"]);
        if let Some((call, when)) = kill {
            trace.args(["-e", &format!("inject={call}:signal=SIGKILL:when={when}")]);
        }
        trace.arg(std::env::current_exe().unwrap()).arg(WRITE);
        trace.stdin(Stdio::from(File::open(&asked).unwrap()));
        trace.output().unwrap().status
    };
    let half = place.with_file_name(format!(".{}.new", place.file_name().unwrap().display()));
    assert_eq!(write(None).code(), Some(0));
    let new = fs::read(&place).unwrap();
    assert_ne!(new, old);
    assert!(!half.exists());
    assert_eq!(read_note(&layout), Ok(note));
    let calls = fs::read_to_string(&log).unwrap();
    // strace counts each kind of call for itself.
    let (mut kinds, mut steps) = (BTreeMap::new(), vec![]);
    for line in calls.lines() {
        let Some((call, _)) = line.split_once('(') else {
            continue;
        };
        let when = kinds.entry(call).or_insert(0);
        *when += 1;
        // Only memory, which changes nothing on the disk, and the number of these calls is not fixed.
        if ["brk", "mmap", "munmap", "mremap", "madvise"].contains(&call) {
            continue;
        }
        if !steps.is_empty() || line.contains(".looked.new") {
            steps.push((call.to_owned(), *when));
        }
    }
    assert!(steps.len() > 8, "{calls}");

    for begin in [Some(&old), None] {
        let (mut stayed, mut written, mut halves) = (0, 0, 0);
        for step in &steps {
            match begin {
                Some(old) => {
                    fs::write(&place, old).unwrap();
                    fs::set_permissions(&place, fs::Permissions::from_mode(0o600)).unwrap();
                }
                None => {
                    let _ = fs::remove_file(&place);
                }
            }
            // What the kill before has left does not hold up this one.
            let ended = write(Some(step));
            let there = match fs::read(&place) {
                Err(e) if e.kind() == ErrorKind::NotFound => None,
                there => Some(there.unwrap()),
            };
            assert!(
                there.as_ref() == begin || there.as_ref() == Some(&new),
                "{step:?}: {} bytes",
                there.map_or(0, |there| there.len())
            );
            assert!(ended.signal() == Some(libc::SIGKILL), "{step:?}: {ended}");
            match there.as_ref() == Some(&new) {
                true => written += 1,
                false => stayed += 1,
            }
            halves += usize::from(half.exists());
        }
        println!("{stayed} kills before the note was there, {written} after, {halves} left a rest");
        assert!(stayed > 4 && written > 0 && halves > 2);
    }
    owner.nothing_is_left();
}

/// `prune` and `run --rm` keep a yard with anything that they do not know.
#[test]
fn a_note_keeps_no_yard() {
    let Some(owner) = Owner::new() else { return };
    works(&mut owner.script("true"));
    let layout = layout(&owner, "yard-1");
    known(&layout);
    let half = format!(".{}.new", place(&layout).file_name().unwrap().display());
    let half = layout.yard_dir.join(half);
    let private = |path: &Path| {
        fs::write(path, "{").unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    };
    private(&half);
    let prune = |words: &[&str]| {
        let out = works(owner.sandyard().args(["prune", "--json"]).args(words));
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["data"].clone()
    };
    // The control: a name that nobody knows keeps it.
    let other = layout.yard_dir.join("copy-x.other");
    private(&other);
    let listed = prune(&[]);
    assert_eq!(listed["yards"][0]["removable"], false, "{listed}");
    fs::remove_file(other).unwrap();
    let listed = prune(&[]);
    assert_eq!(listed["yards"][0]["removable"], true, "{listed}");
    let token = listed["yards"][0]["token"].as_str().unwrap();
    prune(&["--yes", token]);
    assert_eq!(owner.yards(), [""; 0]);

    // The same command without `--rm` has left a note above.
    let (code, _, err) = end(&mut owner.run(&["--rm", "--", "/bin/sh", "-c", "true"]));
    assert_eq!(code, Some(0), "{err}");
    assert!(err.contains("\nDeleted the yard "), "{err}");
    assert_eq!(owner.yards(), [""; 0]);
    assert_eq!(names(&owner.paths().reviews_dir), [""; 0]);
    owner.nothing_is_left();
}

// ------------------------------------------------------------------ comparing

/// What `yard-1` hears about the other yards when it has changed these files and would land on `branch`.
fn compared(owner: &Owner, branch: &str, files: BTreeSet<PathBuf>) -> Comparison {
    let mine = layout(owner, "yard-1");
    let meta = yards::read_copy_metadata(&mine.copy_meta_file).unwrap();
    let files = Looked::Known(Files {
        committed: files,
        uncommitted: BTreeSet::new(),
    });
    let mine = Mine {
        layout: &mine,
        lock: None,
        place: &meta.place,
        branch,
        from: &meta.base_commit,
        files: &files,
    };
    compare(&owner.paths(), &mine)
}

/// What plain Git says that the agent has changed in this copy.
fn truth(layout: &YardLayout) -> BTreeSet<PathBuf> {
    let base = yards::read_copy_metadata(&layout.copy_meta_file)
        .unwrap()
        .base_commit;
    let words = ["diff", "--name-only", "-z", "--no-renames", &base, "HEAD"];
    let words = listed(&layout.copy_dir, &words, 0);
    let status = ["status", "--porcelain", "-z", "--untracked-files=all"];
    &words | &listed(&layout.copy_dir, &status, 3)
}

/// The same command with an older Sandyard, if there is one: `SANDYARD_OLDER` names the folder with its two
/// programs. That one writes no note, so it must not matter who has done something in a yard.
fn older(owner: &Owner, command: &Command) -> Command {
    let own = command.get_program().to_owned();
    let program = match std::env::var_os("SANDYARD_OLDER") {
        Some(folder) => {
            let place = owner.base.join("bin-older");
            if !place.exists() {
                fs::create_dir(&place).unwrap();
                fs::set_permissions(&place, fs::Permissions::from_mode(0o700)).unwrap();
                for name in ["sandyard", "sandyard-wall"] {
                    fs::copy(Path::new(&folder).join(name), place.join(name)).unwrap();
                }
                for name in ["nono", "pixi"] {
                    fs::hard_link(owner.base.join("bin").join(name), place.join(name)).unwrap();
                }
            }
            place.join("sandyard").into()
        }
        None => own,
    };
    let mut same = Command::new(program);
    same.env_clear().args(command.get_args());
    same.envs(
        command
            .get_envs()
            .filter_map(|(name, value)| Some((name, value?))),
    );
    same.current_dir(command.get_current_dir().unwrap());
    same.stdin(Stdio::null());
    same
}

/// Whatever is done with a yard after a look, the comparison never takes the old note for the truth. Commands
/// that change nothing leave it as it is, because an answer that is always "not known" would be worthless.
#[test]
fn no_command_after_the_look_makes_an_old_note_count() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let commit = |name: &str, text: &str| {
        fs::write(project.join(name), text).unwrap();
        git(&project, &["add", name]);
        git(&project, &["commit", "-q", "-m", name]);
    };
    commit(".gitignore", "*.env\n");
    fs::write(project.join("same.env"), "secret\n").unwrap();
    works(&mut owner.script("true"));
    let in_other = |script: &str| owner.run(&["--yard", "yard-2", "--", "/bin/sh", "-c", script]);
    works(&mut in_other(
        "echo one > work && git add work && git commit -qm work && echo new > new",
    ));
    // The same after the owner's branch has moved.
    let resolves = |script: &str| {
        let words = [
            "--yard",
            "yard-2",
            "--resolve",
            "--",
            "/bin/sh",
            "-c",
            script,
        ];
        owner.run(&words)
    };
    let words = |words: &[&str]| {
        let mut command = owner.sandyard();
        command.args(words).args(["--yard", "yard-2"]);
        command
    };
    let by_older = |command: Command| works(&mut older(&owner, &command));
    let version = by_older({
        let mut command = owner.sandyard();
        command.arg("--version");
        command
    });
    println!("the commands between are those of {}", version.trim());

    let running = || {
        let sleep = ["--yard", "yard-2", "--", "/bin/sleep", "100"];
        let launcher = older(&owner, &owner.run(&sleep))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        failpoints::until("the yard runs", failpoints::GONE, || {
            let mut inside = words(&["exec"]);
            inside.args(["--", "/bin/true"]);
            end(&mut older(&owner, &inside)).0 == Some(0)
        });
        launcher
    };
    let stopped = |mut launcher: std::process::Child| {
        by_older(words(&["stop"]));
        launcher.wait().unwrap();
    };
    type Step<'a> = (&'a str, bool, Box<dyn Fn() + 'a>);
    let command = |line: &'static [&'static str]| {
        let (words, by_older) = (&words, &by_older);
        Box::new(move || drop(by_older(words(line)))) as Box<dyn Fn() + '_>
    };
    let script = |text: &'static str| {
        let (in_other, by_older) = (&in_other, &by_older);
        Box::new(move || drop(by_older(in_other(text)))) as Box<dyn Fn() + '_>
    };
    let steps: Vec<Step> = vec![
        ("log", true, command(&["log"])),
        ("result", true, command(&["result"])),
        ("diff", true, command(&["diff"])),
        ("checkpoint", true, command(&["checkpoint"])),
        (
            "ls and prune",
            true,
            Box::new(|| {
                for name in ["ls", "prune"] {
                    let mut list = owner.sandyard();
                    list.arg(name);
                    by_older(list);
                }
            }),
        ),
        ("admit", false, command(&["admit", "same.env"])),
        ("a run without a change", false, script("true")),
        ("a run with a change", false, script("echo more > more")),
        ("undo", false, command(&["undo"])),
        (
            "exec",
            false,
            Box::new(|| {
                let launcher = running();
                let mut inside = words(&["exec"]);
                inside.args(["--", "/bin/sh", "-c", "echo exec > exec"]);
                by_older(inside);
                stopped(launcher);
            }),
        ),
        (
            "sync",
            false,
            Box::new(|| {
                let launcher = running();
                commit("for-sync", "owner\n");
                by_older(words(&["sync"]));
                stopped(launcher);
            }),
        ),
        (
            "land",
            false,
            Box::new(|| {
                // The yard has the owner's last commit only after a merge.
                by_older(resolves("git merge -q -m merge refs/sandyard/yours/main"));
                by_older(words(&["diff"]));
                by_older(words(&["land"]));
            }),
        ),
        (
            "an update at a start",
            false,
            Box::new(|| {
                commit("for-update", "owner\n");
                by_older(resolves("true"));
            }),
        ),
    ];
    let yard = layout(&owner, "yard-2");
    let place = place(&yard);
    for (what, counts, step) in &steps {
        // The control: right after a look the answer is known, and it is the truth.
        let _ = fs::remove_file(&place);
        works(&mut words(&["result"]));
        let truth_before = truth(&yard);
        let mine = &truth_before | &paths(&[b"more", b"exec", b"mine"]);
        let before = compared(&owner, "main", mine.clone()).others.unwrap();
        assert_eq!(before.len(), 1, "before {what}: {before:?}");
        assert_eq!(before[0].is_known, Ok(()), "before {what}");
        let shared: BTreeSet<_> = before[0].shared.all().cloned().collect();
        assert_eq!(shared, truth_before, "before {what}");
        let (note, number) = (
            fs::read(&place).unwrap(),
            fs::metadata(&place).unwrap().ino(),
        );

        step();
        // An older Sandyard leaves the note as it was. This one can have written a new one.
        let is_new = fs::metadata(&place).unwrap().ino() != number;
        fs::write(&place, note).unwrap();
        let found = compared(&owner, "main", mine);
        assert_eq!(found.no_other(), None, "{what}");
        let others = found.others.unwrap();
        assert_eq!(others.len(), 1, "{what}: {others:?}");
        let expected = if *counts {
            Ok(())
        } else if *what == "land" {
            Err(Why::LandedSince)
        } else {
            Err(Why::ChangedSince)
        };
        assert_eq!(others[0].is_known, expected, "{what}");
        if *counts {
            assert_eq!(truth(&yard), truth_before, "{what}");
        }
        println!("{what}: {:?}, a new note: {is_new}", others[0].is_known);
    }
    drop(steps);

    // While it runs, and when it is gone.
    let launcher = running();
    let found = compared(&owner, "main", paths(&[b"mine"])).others.unwrap();
    assert_eq!(found[0].is_known, Err(Why::RunsNow));
    stopped(launcher);
    by_older(words(&["delete", "--force"]));
    let found = compared(&owner, "main", paths(&[b"mine"]));
    assert!(found.no_other().is_some(), "{found:?}");
    owner.nothing_is_left();
}

/// The run starts although nobody can write down that it has begun. Then only the lock file tells it.
#[test]
fn a_start_without_a_record_ends_the_note() {
    let Some(owner) = Owner::new() else { return };
    works(&mut owner.script("true"));
    let in_other = |script: &str| owner.run(&["--yard", "yard-2", "--", "/bin/sh", "-c", script]);
    works(&mut in_other("true"));
    let yard = layout(&owner, "yard-2");
    // A folder in the place of each file that a new record can be written to.
    let in_the_way = [".instance.new", ".instance.retry"].map(|name| yard.yard_dir.join(name));
    for folder in &in_the_way {
        fs::create_dir(folder).unwrap();
    }
    works(owner.sandyard().args(["result", "--yard", "yard-2"]));
    let mine = || paths(&[b"mine"]);
    let found = compared(&owner, "main", mine());
    assert!(found.no_other().is_some(), "{found:?}");
    let (note, before) = (fs::read(place(&yard)).unwrap(), Facts::of(&yard).unwrap());
    let record = fs::read(yard.yard_dir.join("instance")).unwrap();

    // Directly after the look.
    works(&mut in_other("echo mine > mine"));
    fs::write(place(&yard), note).unwrap();
    // The control: the record says nothing of this run.
    assert_eq!(fs::read(yard.yard_dir.join("instance")).unwrap(), record);
    assert_ne!(Facts::of(&yard).unwrap(), before);
    let found = compared(&owner, "main", mine());
    assert_eq!(found.no_other(), None);
    assert_eq!(found.others.unwrap()[0].is_known, Err(Why::ChangedSince));
    for folder in in_the_way {
        fs::remove_dir(folder).unwrap();
    }
    owner.nothing_is_left();
}

/// `land` changes nothing in a yard, and other branches do not have what it has landed. Killed at each step
/// that changes something or starts a program, it leaves no moment in which this work is forgotten.
#[test]
fn a_killed_landing_forgets_nothing() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    git(&project, &["branch", "other"]);
    let base = git(&project, &["rev-parse", "main"]);
    works(&mut owner.script("true"));
    let script = "echo work > work && git add work && git commit -qm work";
    works(&mut owner.run(&["--yard", "yard-2", "--", "/bin/sh", "-c", script]));
    works(owner.sandyard().args(["diff", "--yard", "yard-2"]));
    let yard = layout(&owner, "yard-2");
    let kept = [place(&yard), yard.copy_meta_file.clone()];
    let kept = kept.map(|file| (fs::read(&file).unwrap(), file));
    let work = || paths(&[b"work"]);
    let log = owner.base.join("trace");
    let land = |kill: Option<&(String, usize)>| {
        let own = owner.sandyard();
        let mut trace = Command::new("/usr/bin/strace");
        trace.env_clear().envs(
            own.get_envs()
                .filter_map(|(name, value)| Some((name, value?))),
        );
        trace.current_dir(&project).arg("-o").arg(&log);
        if let Some((call, when)) = kill {
            trace.args(["-e", &format!("inject={call}:signal=SIGKILL:when={when}")]);
        }
        trace
            .arg(own.get_program())
            .args(["land", "--yard", "yard-2"]);
        let out = trace.stdin(Stdio::null()).output().unwrap();
        // A Git that it has started can go on for a moment.
        failpoints::until("nobody works in the project", failpoints::GONE, || {
            !fs::read_dir("/proc").unwrap().flatten().any(|entry| {
                fs::read_link(entry.path().join("cwd")).is_ok_and(|cwd| cwd.starts_with(&project))
            })
        });
        out
    };
    let back = || {
        for name in [
            "index.lock",
            "HEAD.lock",
            "ORIG_HEAD.lock",
            "refs/heads/main.lock",
        ] {
            let _ = fs::remove_file(project.join(".git").join(name));
        }
        git(&project, &["reset", "-q", "--hard", base.trim()]);
        for (bytes, file) in &kept {
            fs::write(file, bytes).unwrap();
        }
    };
    // Neither branch, and never an all-clear for `work`. Returns whether the note still counts.
    let is_known = |what: &str| {
        let other = compared(&owner, "other", work());
        assert_eq!(other.no_other(), None, "{what} on other");
        let others = other.others.as_ref().unwrap();
        let [there] = &others[..] else {
            panic!("{what} on other: {others:?}")
        };
        let shared: BTreeSet<_> = there.shared.all().cloned().collect();
        assert_eq!(shared, work(), "{what}");
        let known = there.is_known.is_ok();

        let main = compared(&owner, "main", work());
        assert_eq!(main.no_other(), None, "{what} on main");
        let main_others = main.others.as_ref().unwrap();
        if main_others.is_empty() {
            // Only empty on `main` once `land` has moved `main` and renewed the note.
            assert!(known, "{what} on main: empty others while not known");
            assert_eq!(main.on_branch, Ok(work()), "{what} on main");
        } else {
            assert_eq!(main_others.len(), 1, "{what} on main: {main_others:?}");
        }
        known
    };
    assert!(is_known("the control"));
    let out = land(None);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    // A completed landing renews the note when it counted immediately before.
    assert!(is_known("landed"));
    assert!(
        compared(&owner, "main", paths(&[b"mine"]))
            .no_other()
            .is_some()
    );
    let calls = fs::read_to_string(&log).unwrap();
    let (mut kinds, mut steps) = (BTreeMap::new(), vec![]);
    for line in calls.lines() {
        let Some((call, _)) = line.split_once('(') else {
            continue;
        };
        let when = kinds.entry(call.to_owned()).or_insert(0);
        *when += 1;
        let changes = [
            "clone",
            "fork",
            "ftruncate",
            "link",
            "mkdir",
            "rename",
            "sync",
        ];
        if call != "readlink" && call != "readlinkat" && changes.iter().any(|c| call.contains(c)) {
            steps.push((call.to_owned(), *when));
        }
    }
    let mut each = BTreeMap::new();
    for (call, _) in &steps {
        *each.entry(call).or_insert(0) += 1;
    }
    println!("{each:?}");
    assert!(steps.len() > 20, "{each:?}");
    let (mut counts, mut open, mut landed, mut renewed, mut last_open) = (0, 0, 0, 0, None);
    for step in &steps {
        back();
        assert!(is_known("before the kill"), "{step:?}");
        let ended = land(Some(step)).status;
        let has_moved = git(&project, &["rev-parse", "main"]) != base;
        let still = is_known(&format!("{step:?} {ended}"));
        match (still, has_moved) {
            (true, true) => {
                // Only valid once `land` has renewed the note and moved `work` into `landed`.
                let other = compared(&owner, "other", work()).others.unwrap();
                assert_eq!(other[0].shared.landed, work(), "{step:?} {ended}");
                assert!(other[0].shared.committed.is_empty(), "{step:?} {ended}");
                renewed += 1;
            }
            (true, false) => counts += 1,
            (false, false) => (open, last_open) = (open + 1, Some(step)),
            (false, true) => landed += 1,
        }
    }
    println!(
        "{} kills: {counts} before anything, {open} in between, {landed} after, {renewed} after renewal",
        steps.len()
    );
    assert!(counts > 0 && open > 0 && landed > 0);

    // The next `land` finishes what a kill has left. Then a look knows it, and only the other branch hears of
    // this work. The kills at the end have taken the review away, so this one begins with a new one.
    back();
    works(owner.sandyard().args(["diff", "--yard", "yard-2"]));
    let ended = land(last_open).status;
    assert_eq!(ended.signal(), Some(libc::SIGKILL), "{ended}");
    let out = land(None);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    works(owner.sandyard().args(["result", "--yard", "yard-2"]));
    let other = compared(&owner, "other", work()).others.unwrap();
    assert_eq!(
        (other[0].is_known, &other[0].shared.landed),
        (Ok(()), &work())
    );
    let main = compared(&owner, "main", work());
    assert_eq!(main.others, Ok(vec![]));
    assert_eq!(main.on_branch, Ok(work()));
    assert!(
        compared(&owner, "main", paths(&[b"mine"]))
            .no_other()
            .is_some()
    );
    owner.nothing_is_left();
}
