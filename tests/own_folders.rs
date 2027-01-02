//! Sandyard believes its settings, data, logs and sockets, so none of them may lie where a yard can
//! write. Only the environment of the owner can put them there, so every test here is about `HOME`,
//! the `XDG_*` variables and what lies on the way that they name.

mod helpers;

use helpers::{
    failpoints::{self, Lab, git, names, until},
    needs,
    owner::{Owner, end, property},
};
use sandyard::{
    folders::ensure_private_dir,
    types::SandyardPaths,
    yards::{acquire_yard, finalize_staging_yard, identify_project},
};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed},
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

const CONFIG: &str = "XDG_CONFIG_HOME";
const DATA: &str = "XDG_DATA_HOME";
const STATE: &str = "XDG_STATE_HOME";
const RUNTIME: &str = "XDG_RUNTIME_DIR";
const REFUSED: &str = "sandyard: refused: unsafe-folder\n\
     Neither your home nor the settings, data, logs and sockets of Sandyard may lie where a yard \
     can write.";
const HOME_IS_NONE: &str = "sandyard: refused: unsafe-folder\n\
     A yard cannot have your home for its project, nor a folder that holds your home or a folder of \
     Sandyard.";
/// Everything that starts a yard, or says whether one could start.
const STARTS: [&[&str]; 9] = [
    &["run", "--", "true"],
    &["run", "--rm", "--", "true"],
    &["run", "--unattended", "--", "true"],
    &["run", "--dry-run", "--", "true"],
    &["task", "--time-limit", "60s", "--", "true"],
    &["test", "--", "true"],
    &["test", "--json", "--", "true"],
    &["check"],
    &["check", "--json"],
];

/// The other commands that believe something of the owner's folders. `setup` asks for a password,
/// so a unit test of `src/cli.rs` has it.
const OTHERS: [&[&str]; 43] = [
    &["prove"],
    &["prove", "--json"],
    &["approve", "--list"],
    &["approve", "--absent"],
    &["sync"],
    &["allow", "new.example"],
    &["allow", "--global", "new.example"],
    &["deny", "new.example"],
    &["deny", "--global", "new.example"],
    &["admit", "file"],
    &["diff"],
    &["diff", "--json"],
    &["result"],
    &["result", "--json"],
    &["compare", "yard-1", "yard-2"],
    &["land"],
    &["prune"],
    &["prune", "--json"],
    &["prune", "--yes", "yard-1:token"],
    &["exec", "--", "true"],
    &["shell"],
    &["attach"],
    &["publish", "3000"],
    &["unpublish", "3000"],
    &["checkpoint"],
    &["undo"],
    &["push", "on", "--app-id", "1", "--key-file", "file"],
    &["push", "off"],
    &["push", "grant", "--app-id", "1"],
    &["push", "revoke", "--app-id", "1"],
    &["key", "grant", "shop"],
    &["key", "revoke", "shop"],
    &["tools", "add", "--", "/"],
    &[
        "key",
        "add",
        "shop",
        "--project",
        ".",
        "--host",
        "shop.example",
        "--header",
        "x-key",
        "--path",
        "/v1/",
    ],
    &["key", "rm", "shop"],
    &["key", "ls"],
    &["key", "ls", "--json"],
    &[
        "model",
        "add",
        "home",
        "--server",
        "llama-server",
        "--address",
        "127.0.0.1:8443",
        "--certificate",
        "cert.pem",
        "--model",
        "m",
    ],
    &["model", "rm", "home"],
    &["model", "ls"],
    &["model", "ls", "--json"],
    &["model", "off"],
    &["run", "claude"],
];
/// What these find when they look for unsaved work decides whether it is deleted.
const LOOKS: [&[&str]; 4] = [
    &["delete"],
    &["delete", "--yard", "yard-1"],
    &["delete", "--dry-run"],
    &["delete", "--dry-run", "--json"],
];
/// They help the owner out, so they go on, `delete` only with `--force`.
const GO_ON: [&str; 4] = ["ls", "log", "stop", "delete"];

/// One owner with a project and one yard that has not run yet. Nothing here can start a service,
/// because no folder in here has the socket of systemd.
struct Home {
    dir: tempfile::TempDir,
    base: PathBuf,
    yard: PathBuf,
    copy: PathBuf,
}

impl Home {
    fn new() -> Self {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let base = dir.path().canonicalize().unwrap();
        let project = base.join("project");
        fs::create_dir(&project).unwrap();
        git(&project, &["init", "-q", "--template=", "-b", "main"]);
        git(&project, &["config", "user.name", "Owner"]);
        git(&project, &["config", "user.email", "owner@example.invalid"]);
        git(&project, &["commit", "-q", "--allow-empty", "-m", "first"]);
        let paths = SandyardPaths::with_base(&base);
        for name in ["share", "state", "runtime", "outside"] {
            ensure_private_dir(&base.join(name)).unwrap();
        }
        sandyard::upgrade::require(&paths).unwrap();
        let project = identify_project(&project).unwrap();
        let (layout, lock) = acquire_yard(&paths, &project, None, None).unwrap();
        finalize_staging_yard(&layout).unwrap();
        drop(lock);
        let yard = paths.yards_dir.join("yard-1");
        let copy = yard.join(layout.copy_dir.file_name().unwrap());
        for folder in [yard.join("home"), copy.clone()] {
            ensure_private_dir(&folder).unwrap();
        }
        Self {
            dir,
            base,
            yard,
            copy,
        }
    }

    /// The real program with the right settings.
    fn sandyard(&self, words: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_sandyard"));
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.base)
            .env(CONFIG, self.base.join("config"))
            .env(DATA, self.base.join("share"))
            .env(STATE, self.base.join("state"))
            .env(RUNTIME, self.base.join("runtime"))
            .current_dir(self.base.join("project"))
            .stdin(Stdio::null())
            .args(words);
        command
    }

    /// Every start refuses with this environment and makes nothing. Returns what `run` said.
    #[track_caller]
    fn refused(&self, set: impl Fn(&mut Command)) -> String {
        self.all_refused(&STARTS, set)
    }

    #[track_caller]
    fn all_refused(&self, commands: &[&[&str]], set: impl Fn(&mut Command)) -> String {
        let before = snapshot(&self.base);
        let mut first = String::new();
        for words in commands {
            let mut command = self.sandyard(words);
            set(&mut command);
            let (code, out, err) = end(&mut command);
            // `prune` has a code of its own for what it refuses before it looks at a yard.
            // `task` and `test` exit 12 before starting (`task` and `test --json` write one
            // `not-started` JSON report on stdout).
            let expected = match words[0] {
                "prune" => 2,
                "task" | "test" => 12,
                _ => 1,
            };
            assert_eq!(code, Some(expected), "{words:?}: {out}{err}");
            assert_eq!(before, snapshot(&self.base), "{words:?}: {err}");
            // As with every other refusal, `diff --json` has no object for one.
            if words[0] == "task" {
                let report: serde_json::Value = serde_json::from_str(&out).unwrap();
                assert_eq!(report["end"], "not-started", "{out}");
                assert_eq!(
                    err,
                    "sandyard: refused: unsafe-folder\n\
                     To see why, use `sandyard run` with the same arguments (this can start the command).\n"
                );
                // Follow that hint in the same place with the same environment.
                let mut retry = self.sandyard(&["run"]);
                retry.args(&words[1..]);
                set(&mut retry);
                let (code, out, err) = end(&mut retry);
                assert_eq!(code, Some(1), "{out}{err}");
                assert!(out.is_empty() && err.starts_with(REFUSED), "{out}{err}");
                assert_eq!(before, snapshot(&self.base), "{err}");
                continue;
            }
            if words[0] == "test" && words.contains(&"--json") {
                let report: serde_json::Value = serde_json::from_str(&out).unwrap();
                assert_eq!(report["end"], "not-started", "{out}");
                assert_eq!(err, "sandyard: refused: unsafe-folder\n");
                continue;
            }
            if words.contains(&"--json") && words[0] != "diff" {
                let report: serde_json::Value = serde_json::from_str(&out).unwrap();
                assert_eq!(report["error"]["code"], "unsafe-folder", "{out}");
                assert!(report["data"].is_null(), "{out}");
            } else {
                assert_eq!(out, "", "{words:?}");
            }
            assert!(err.starts_with(REFUSED), "{words:?}: {err}");
            if words[0] == "delete" {
                assert!(!err.contains("sandyard delete --force"), "{err}");
                assert!(err.contains("choose the yard again"), "{err}");
                if words.contains(&"--json") {
                    let report: serde_json::Value = serde_json::from_str(&out).unwrap();
                    let hint = report["error"]["hint"].as_str().unwrap();
                    assert!(!hint.contains("sandyard delete --force"), "{out}");
                    assert!(hint.contains("choose the yard again"), "{out}");
                }
            }
            if words[0] == "run" && words.contains(&"--dry-run") {
                // A preview shows no value of the owner's settings.
                assert!(!err.contains(self.base.to_str().unwrap()), "{err}");
                assert!(err.contains("`sandyard check` says what leads"), "{err}");
            }
            if first.is_empty() {
                first = err;
            }
        }
        first
    }

    fn close(self) {
        self.dir.close().unwrap();
    }
}

#[test]
fn a_copy_without_git_does_not_make_home_the_project() {
    let home = Home::new();
    git(
        &home.base,
        &["--git-dir=.git", "init", "-q", "--template=", "-b", "main"],
    );
    git(
        &home.base,
        &[
            "--git-dir=.git",
            "-c",
            "user.name=Owner",
            "-c",
            "user.email=owner@example.invalid",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "settings",
        ],
    );
    let preview = &["run", "--dry-run", "--", "/usr/bin/true"][..];
    // An ordinary subfolder finds the home project, which no start takes. A named yard needs none.
    let (code, out, err) = end(home
        .sandyard(preview)
        .current_dir(home.base.join("outside")));
    assert_eq!((code, &*out), (Some(1), ""), "{err}");
    assert!(err.starts_with(HOME_IS_NONE), "{err}");
    let (code, _, err) = end(home
        .sandyard(&["log", "--yard", "yard-1"])
        .current_dir(&home.copy));
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("There is no log of this yard yet."), "{err}");

    let link = home.base.join("link");
    symlink(&home.copy, &link).unwrap();
    let data = home.base.join("data");
    let share = home.base.join("share");
    symlink(&share, &data).unwrap();
    let before = snapshot(&home.base);
    for words in [preview, &["log"], &["land"], &["diff"]] {
        for (folder, store) in [
            (&home.copy, &share),
            (&share.join("sandyard"), &share),
            // The yard still counts when XDG_DATA_HOME has changed.
            (&home.copy, &home.base.join("outside")),
        ] {
            let (code, out, err) = end(home.sandyard(words).current_dir(folder).env(DATA, store));
            assert_eq!(code, Some(1), "{words:?}: {out}{err}");
            assert!(
                err.starts_with("sandyard: refused: unsafe-folder\n"),
                "{words:?}: {err}"
            );
            assert!(
                err.contains("Change into your project folder"),
                "{words:?}: {err}"
            );
        }
    }
    let (code, _, err) = end(home
        .sandyard(&["log", "--project"])
        .arg(link)
        .env(DATA, data));
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("Change into your project folder"), "{err}");
    assert_eq!(snapshot(&home.base), before);
    home.close();
}

/// Makes a folder a repository with one commit.
fn repository(at: &Path) {
    git(
        at,
        &["--git-dir=.git", "init", "-q", "--template=", "-b", "main"],
    );
    let words = "--git-dir=.git -c user.name=Owner -c user.email=owner@example.invalid commit -q \
                 --allow-empty -m first";
    git(at, &words.split_whitespace().collect::<Vec<_>>());
}

/// Somebody keeps the settings of the home in `~/.git`. Then the home is the project of each folder
/// below it that has no repository of its own.
#[test]
fn no_start_takes_the_home_for_the_project() {
    let home = Home::new();
    let base = &home.base;
    let deep = base.join("outside/new/project");
    fs::create_dir_all(&deep).unwrap();
    let there = base.join("there");
    symlink(base, &there).unwrap();
    let starts = &STARTS[..4];
    let preview = &["run", "--dry-run", "--", "true"][..];

    repository(base);
    let before = snapshot(base);
    for words in starts {
        for (folder, name, own) in [
            (&deep, None, base),
            (base, None, base),
            (&home.base.join("project"), Some(base), base),
            // The same folder by another name, for the project or for the home.
            (&home.base.join("project"), Some(&there), base),
            (&deep, None, &there),
        ] {
            let mut command = home.sandyard(&words[..1]);
            if let Some(name) = name {
                command.arg("--project").arg(name);
            }
            command
                .args(&words[1..])
                .current_dir(folder)
                .env("HOME", own);
            let (code, out, err) = end(&mut command);
            assert_eq!(
                (code, &*out),
                (Some(1), ""),
                "{words:?} in {folder:?}: {err}"
            );
            assert!(
                err.starts_with(HOME_IS_NONE),
                "{words:?} in {folder:?}: {err}"
            );
            assert!(err.contains("`git init`"), "{err}");
            let found = format!("The project {base:?} is or holds your home folder {own:?}.");
            assert_eq!(err.contains(&found), !words.contains(&"--dry-run"), "{err}");
        }
    }
    assert_eq!(before, snapshot(base));

    // The usual case, and a worktree of the settings in a folder of its own.
    let own = base.join("settings");
    let own = own.to_str().unwrap();
    git(
        base,
        &[
            "--git-dir=.git",
            "worktree",
            "add",
            "-q",
            "-b",
            "agent",
            own,
        ],
    );
    repository(&deep);
    for folder in [&base.join("project"), &deep, &base.join("settings")] {
        let (code, out, err) = end(home.sandyard(preview).current_dir(folder));
        assert_eq!((code, &*err), (Some(0), ""), "{folder:?}: {out}");
    }
    home.close();
}

/// An empty `HOME` stands for the current folder, as in the paths of Sandyard, also when every
/// `XDG_*` variable names a folder elsewhere.
#[test]
fn an_empty_home_is_the_current_folder() {
    let home = Home::new();
    let project = home.base.join("project");
    let preview = &["run", "--dry-run", "--", "true"][..];
    for words in &STARTS[..4] {
        let mut command = home.sandyard(words);
        let (code, out, err) = end(command.env("HOME", ""));
        assert_eq!((code, &*out), (Some(1), ""), "{words:?}: {err}");
        assert!(err.starts_with(HOME_IS_NONE), "{words:?}: {err}");
        let found = format!("The project {project:?} is or holds your home folder \".\".");
        assert_eq!(err.contains(&found), !words.contains(&"--dry-run"), "{err}");
    }
    // The controls: the same project from a folder outside it, and with the home set. Outside it, a
    // later check refuses the empty HOME, which is no full path.
    let mut outside = home.sandyard(&["run", "--project"]);
    outside.arg(&project).args(&preview[1..]);
    outside
        .current_dir(home.base.join("outside"))
        .env("HOME", "");
    let (code, out, err) = end(&mut outside);
    assert_eq!((code, &*out), (Some(1), ""), "{err}");
    assert!(
        err.starts_with("sandyard: refused: unsafe-folder\n"),
        "{err}"
    );
    assert!(!err.starts_with(HOME_IS_NONE), "{err}");
    let (code, out, err) = end(&mut home.sandyard(preview));
    assert_eq!((code, &*err), (Some(0), ""), "{out}");
    home.close();
}

/// The settings of the owner's desktop in a repository, for example, with those of Sandyard in it.
#[test]
fn no_start_takes_a_project_that_holds_a_folder_of_sandyard() {
    let home = Home::new();
    let base = &home.base;
    let holder = base.join("holder");
    fs::create_dir_all(holder.join("in")).unwrap();
    repository(&holder);
    // Two links, one to a place in the project, and one that leads through it and out again.
    symlink(holder.join("in"), base.join("near")).unwrap();
    symlink(base.join("outside"), holder.join("out")).unwrap();
    let preview = &["run", "--dry-run", "--", "true"][..];
    let start = |words: &[&str], variable: &str, place: &Path| {
        let mut command = home.sandyard(words);
        end(command.current_dir(&holder).env(variable, place))
    };
    let mut control = home.sandyard(preview);
    let (code, _, err) = end(control.current_dir(&holder));
    assert_eq!((code, &*err), (Some(0), ""));
    let before = snapshot(base);
    for variable in [CONFIG, DATA, STATE, RUNTIME] {
        for place in [
            holder.join("in"),
            holder.join("not/yet"),
            base.join("near"),
            holder.join("out"),
        ] {
            for words in &STARTS[..4] {
                let (code, out, err) = start(words, variable, &place);
                assert_eq!((code, &*out), (Some(1), ""), "{variable} {place:?}: {err}");
                assert!(err.starts_with(HOME_IS_NONE), "{variable} {place:?}: {err}");
                if !words.contains(&"--dry-run") {
                    let found = format!("The project {holder:?} holds Sandyard's own folder ");
                    assert!(err.contains(&found), "{variable} {place:?}: {err}");
                }
            }
        }
    }
    // A start makes its stores before it looks at the project, but no yard and no copy.
    let new = snapshot(base)
        .into_keys()
        .filter(|p| !before.contains_key(p));
    let new: Vec<_> = new.collect();
    println!("{new:#?}");
    let of_a_yard = |p: &PathBuf| p.parent().is_some_and(|p| p.ends_with("yards"));
    assert!(!new.iter().any(of_a_yard), "{new:#?}");
    home.close();
}

/// An earlier version has made a yard for the home. Every command but a start treats it like the one
/// of any other project.
#[test]
fn a_yard_that_the_home_has_already_stays_usable() {
    let home = Home::new();
    let base = &home.base;
    repository(base);
    let paths = SandyardPaths::with_base(base);
    let project = identify_project(base).unwrap();
    let (layout, lock) = acquire_yard(&paths, &project, None, None).unwrap();
    finalize_staging_yard(&layout).unwrap();
    drop(lock);
    let name = layout.yard_id.as_str();
    assert_eq!(name, "yard-2");
    // As with the yard of the other project: a copy without a note about it.
    let copy = layout.copy_dir.file_name().unwrap();
    ensure_private_dir(&paths.yards_dir.join(name).join(copy)).unwrap();
    for words in [
        &["log"][..],
        &["diff"],
        &["result"],
        &["land"],
        &["stop"],
        &["checkpoint"],
        &["delete", "--dry-run"],
    ] {
        let say = |folder: &Path, own: &str| {
            let (code, out, err) = end(home.sandyard(words).current_dir(folder));
            let said = (out + &err).replace(own, "YARD");
            let root = folder.to_str().unwrap();
            (
                code,
                said.replace(&format!("{root}/.git"), "GIT")
                    .replace(root, "ROOT"),
            )
        };
        let (usual, here) = (say(&base.join("project"), "yard-1"), say(base, name));
        println!("{words:?}: {here:?}");
        assert!(
            !here.1.contains("cannot have your home"),
            "{words:?}: {here:?}"
        );
        assert_eq!(here.0, usual.0, "{words:?}: {here:?} and {usual:?}");
        let start = |said: &str| said.lines().take(2).collect::<Vec<_>>().join("\n");
        assert_eq!(start(&here.1), start(&usual.1), "{words:?}");
    }
    for words in [&["ls"], &["prune"]] {
        let (code, out, err) = end(&mut home.sandyard(words));
        assert_eq!(code, Some(0), "{err}");
        assert!(out.contains(name), "{out}");
    }
    let (code, _, err) = end(home.sandyard(&["run", "--", "true"]).current_dir(base));
    assert_eq!(code, Some(1));
    assert!(err.starts_with(HOME_IS_NONE), "{err}");
    home.close();
}

#[derive(Debug, PartialEq, Eq)]
struct SnapshotEntry {
    linked: bool,
    ino: u64,
    mode: u32,
    len: u64,
    time: (i64, i64),
}

/// Everything below `base`, without following a link. The time of the last change shows also what
/// came and went; for regular files with more than one name (such as the shared programs linked
/// into `bin`), use mtime and mode so a link added or removed beside the test does not move it.
fn snapshot(base: &Path) -> BTreeMap<PathBuf, SnapshotEntry> {
    // The times of some disks move only every few milliseconds.
    std::thread::sleep(Duration::from_millis(10));
    let mut found = BTreeMap::new();
    let mut todo = vec![base.to_owned()];
    while let Some(path) = todo.pop() {
        let m = path.symlink_metadata().unwrap();
        if m.is_dir() {
            todo.extend(fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
        }
        let linked = m.is_file() && m.nlink() > 1;
        let time = if linked {
            (m.mtime(), m.mtime_nsec())
        } else {
            (m.ctime(), m.ctime_nsec())
        };
        found.insert(
            path,
            SnapshotEntry {
                linked,
                ino: m.ino(),
                mode: m.mode(),
                len: m.len(),
                time,
            },
        );
    }
    found
}

#[test]
fn snapshot_ignores_sibling_hard_links_and_catches_real_changes() {
    let dir = helpers::scratch();
    let shared = dir.path().join("shared");
    fs::write(&shared, "one\n").unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o755)).unwrap();

    let base = dir.path().join("base");
    let bin = base.join("bin");
    let sub = base.join("sub");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir(&sub).unwrap();
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
    let tool = bin.join("tool");
    fs::hard_link(&shared, &tool).unwrap();
    let solo = base.join("solo");
    fs::write(&solo, "solo\n").unwrap();
    fs::set_permissions(&solo, fs::Permissions::from_mode(0o600)).unwrap();

    let ctime_of = |p: &Path| {
        let m = p.symlink_metadata().unwrap();
        (m.ctime(), m.ctime_nsec())
    };
    let tick = Duration::from_millis(20);

    // Adding and removing a hard link beside `base` moves ctime, but must not change `snapshot`.
    let before = snapshot(&base);
    let before_ctime = ctime_of(&tool);
    let extra = dir.path().join("extra");
    std::thread::sleep(tick);
    fs::hard_link(&shared, &extra).unwrap();
    assert_ne!(
        ctime_of(&tool),
        before_ctime,
        "control: sibling hard link must advance ctime"
    );
    assert_eq!(snapshot(&base), before);
    fs::remove_file(&extra).unwrap();
    assert_eq!(snapshot(&base), before);

    // Overwriting the linked file (even with the same length) still turns it red.
    std::thread::sleep(tick);
    fs::write(&tool, "two\n").unwrap();
    assert_ne!(snapshot(&base), before);

    // Changing permissions on the linked file still turns it red.
    let before = snapshot(&base);
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o644)).unwrap();
    assert_ne!(snapshot(&base), before);

    // Replacing the linked file with a new inode of the same bytes and mode still turns it red.
    let before = snapshot(&base);
    fs::remove_file(&tool).unwrap();
    fs::write(&tool, "two\n").unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o644)).unwrap();
    assert_ne!(snapshot(&base), before);

    // Single-link files still check ctime (a chmod round-trip moves only ctime).
    let before = snapshot(&base);
    std::thread::sleep(tick);
    fs::set_permissions(&solo, fs::Permissions::from_mode(0o644)).unwrap();
    fs::set_permissions(&solo, fs::Permissions::from_mode(0o600)).unwrap();
    assert_ne!(snapshot(&base), before);

    // Directories (nlink >= 2) still check ctime.
    let before = snapshot(&base);
    std::thread::sleep(tick);
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
    assert_ne!(snapshot(&base), before);

    // Hard-linking a previously single-link file still turns it red even if mtime stays equal.
    let before = snapshot(&base);
    fs::hard_link(&solo, dir.path().join("solo-alias")).unwrap();
    assert_ne!(snapshot(&base), before);
}

/// Each of these ways leads into a yard, or through one.
#[test]
fn every_start_refuses_a_way_into_a_yard_and_makes_nothing() {
    let home = Home::new();
    let (base, yard) = (&home.base, &home.yard);
    let yards = yard.parent().unwrap();
    let link = |to: PathBuf, name: &str| {
        let link = base.join(name);
        symlink(to, &link).unwrap();
        link
    };
    fs::create_dir(yard.join("home/there")).unwrap();
    // The agent has made this one. It leads out, and the agent can exchange it at any time.
    symlink(base.join("outside"), yard.join("home/out")).unwrap();
    // Sandyard's own part of the way, where no link is followed.
    fs::create_dir(base.join("below")).unwrap();
    symlink(yard.join("home"), base.join("below/sandyard")).unwrap();
    let near = link(yard.join("home/there"), "near");
    for way in [
        yard.join("home/there"),
        yard.join("home/not/there/yet"),
        home.copy.join("state"),
        yards.to_owned(),
        yards.join("yard-9/home"),
        near,
        link("near".into(), "far"),
        link(yard.join("home/later"), "dead"),
        yard.join("home/out"),
        base.join("outside/../far"),
        base.join("below"),
    ] {
        let mut folders = vec![(CONFIG, "settings"), (STATE, "logs"), (RUNTIME, "sockets")];
        // Beside the yards nobody writes. Only a yard itself is a wrong place for the data.
        if way != yards && way != yards.join("yard-9/home") {
            folders.push((DATA, "data"));
        }
        for (wrong, what) in folders {
            let said = home.refused(|c| {
                c.env(wrong, &way);
            });
            assert!(said.contains(&format!("The way to the {what}, ")), "{said}");
            assert!(said.contains(&format!("Set {wrong} to ")), "{said}");
            assert!(
                wrong == DATA
                    || said.contains(&format!("leads to where a yard can write: {yards:?}.")),
                "{said}"
            );
            assert_eq!(said.matches("The way to the ").count(), 1, "{said}");
        }
        // All at once are named at once.
        let said = home.refused(|c| {
            c.env(CONFIG, &way).env(STATE, &way).env(RUNTIME, &way);
        });
        assert_eq!(said.matches("The way to the ").count(), 3, "{said}");
    }
    home.close();
}

/// The same for every other command that believes one of these folders, for each of them and for a
/// home in a yard. No command is forgotten.
#[test]
fn every_command_that_believes_a_folder_refuses_one_in_a_yard() {
    let home = Home::new();
    let way = home.yard.join("home/way");
    // What an agent would write there.
    fs::create_dir_all(way.join("sandyard")).unwrap();
    let rules = "allowed_servers = ['agent.example']\n";
    fs::write(way.join("sandyard/config.toml"), rules).unwrap();
    // The Git of the owner would obey this.
    fs::write(way.join(".gitconfig"), "[broken").unwrap();
    for wrong in [CONFIG, DATA, STATE, RUNTIME] {
        home.all_refused(&OTHERS, |c| {
            c.env(wrong, &way);
        });
        home.all_refused(&LOOKS, |c| {
            c.env(wrong, &way);
        });
    }
    let all = [&STARTS[..], &OTHERS, &LOOKS].concat();
    // Only the home, with every other folder outside.
    let said = home.all_refused(&all, |c| {
        c.env("HOME", &way);
    });
    assert_eq!(said.matches("The way to ").count(), 1, "{said}");
    assert!(said.contains("The way to your home, "), "{said}");
    for folder in [&way, &home.copy, &home.yard] {
        let said = home.all_refused(&all, |c| {
            for name in [CONFIG, DATA, STATE, RUNTIME] {
                c.env_remove(name);
            }
            c.env("HOME", folder);
        });
        // What lies in the home is not named again. The session is not below it.
        assert_eq!(said.matches("The way to ").count(), 2, "{said}");
        assert!(said.contains("Set HOME to your own home folder."), "{said}");
        assert!(said.contains("Set XDG_RUNTIME_DIR to the "), "{said}");
    }

    // Each of them says something else with the right environment.
    for words in all {
        let (_, _, err) = end(&mut home.sandyard(words));
        assert!(!err.contains("where a yard can write"), "{err}");
    }

    let (_, help, _) = end(&mut home.sandyard(&["--help"]));
    let commands = help.split_once("Commands:\n").unwrap().1;
    let commands = commands.split("\n\n").next().unwrap();
    let known: Vec<&str> = [&STARTS[..], &OTHERS]
        .concat()
        .iter()
        .map(|w| w[0])
        .collect();
    let mut seen = 0;
    for line in commands.lines().filter(|l| !l.starts_with("   ")) {
        let name = line.split_whitespace().next().unwrap();
        seen += 1;
        assert!(
            known.contains(&name) || GO_ON.contains(&name) || ["setup", "help"].contains(&name),
            "does `{name}` believe the folders of the owner?"
        );
    }
    assert!(seen > 20, "{help}");
    home.close();
}

/// Without a variable the folders of the home count, and a link can stand there too. So it can on
/// the way to the yards.
#[test]
fn the_folders_of_the_home_and_the_way_to_the_yards_count_too() {
    let home = Home::new();
    let base = &home.base;
    fs::create_dir(base.join(".local")).unwrap();
    symlink(home.yard.join("home"), base.join(".local/state")).unwrap();
    let said = home.refused(|c| {
        c.env_remove(STATE);
    });
    assert!(
        said.contains("A link or a mount leads there. Remove it"),
        "{said}"
    );
    let session = "Set XDG_RUNTIME_DIR to the folder of your session";
    assert!(!said.contains(session), "{said}");
    // Without a session the sockets lie below the state. A relative path counts as not set.
    let said = home.refused(|c| {
        c.env(STATE, "state").env_remove(RUNTIME);
    });
    assert!(said.contains(session), "{said}");

    // The yards behind a link, and the logs by the real name, and the other way round.
    symlink("share", base.join("data")).unwrap();
    let real = home.yard.join("home/state");
    let linked = base.join("data/sandyard/yards/yard-1/home/state");
    for (data, state) in [("data", &real), ("share", &linked), ("data", &linked)] {
        home.refused(|c| {
            c.env(DATA, base.join(data)).env(STATE, state);
        });
    }
    // Neither the yards nor the folder behind the link is there yet.
    symlink("later", base.join("new")).unwrap();
    home.refused(|c| {
        c.env(DATA, base.join("new"));
        c.env(STATE, base.join("later/sandyard/yards/yard-1/home"));
    });
    home.close();
}

/// The reviews lie in the data, and a link there can lead into a yard by itself. Every command
/// that believes the folders refuses it with the words about the folders, and none takes it for a
/// project that holds the home.
#[test]
fn a_link_from_the_reviews_into_a_yard_is_refused_by_every_command() {
    let home = Home::new();
    let reviews = home.base.join("share/sandyard/reviews");
    // The control: the reviews where they belong.
    let (code, out, err) = end(&mut home.sandyard(&["run", "--dry-run", "--", "true"]));
    assert_eq!((code, &*err), (Some(0), ""));
    assert!(out.starts_with("Preview of existing yard yard-1."), "{out}");
    match fs::remove_dir(&reviews) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        removed => removed.unwrap(),
    }
    symlink(home.yard.join("home/reviews"), &reviews).unwrap();
    let all = [&STARTS[..], &OTHERS, &LOOKS].concat();
    let said = home.all_refused(&all, |_| {});
    assert!(
        said.contains(&format!("The way to the reviews, {reviews:?}, ")),
        "{said}"
    );
    assert!(
        said.contains("A link or a mount leads there. Remove it"),
        "{said}"
    );
    assert_eq!(said.matches("The way to ").count(), 1, "{said}");
    assert!(!said.contains(HOME_IS_NONE), "{said}");
    // The data in a yard is named once, and the reviews in it are not named again.
    let said = home.refused(|c| {
        c.env(DATA, home.yard.join("home/data"));
    });
    assert!(said.contains("The way to the data, "), "{said}");
    assert_eq!(said.matches("The way to ").count(), 1, "{said}");
    home.close();
}

/// The control: the same kinds of ways to a folder outside are fine.
#[test]
fn a_folder_outside_the_yards_works() {
    let home = Home::new();
    let base = &home.base;
    symlink("outside", base.join("near")).unwrap();
    symlink("near", base.join("far")).unwrap();
    // One of the two files of a yard is no sign of one, and neither is a folder with such a name.
    for name in ["locked", "named", "folders"] {
        ensure_private_dir(&base.join(name)).unwrap();
    }
    fs::write(base.join("locked/.lock"), "").unwrap();
    fs::write(base.join("named/identity"), "").unwrap();
    for name in [".lock", "identity"] {
        fs::create_dir(base.join("folders").join(name)).unwrap();
    }
    for (way, real) in [
        ("outside", "outside"),
        ("outside/not/there/yet", "outside/not/there/yet"),
        ("far", "outside"),
        ("far/other", "outside/other"),
        ("outside/../far/third", "outside/third"),
        // Beside the yards, and with a name that only begins like theirs.
        ("share", "share"),
        ("share/sandyard/yards-of-old", "share/sandyard/yards-of-old"),
        ("locked", "locked"),
        ("named/state", "named/state"),
        ("folders", "folders"),
    ] {
        let set = |words: &[&str]| {
            let mut command = home.sandyard(words);
            command.env(STATE, base.join(way));
            command.env(RUNTIME, base.join(way));
            command
        };
        let (code, out, err) = end(&mut set(&["run", "--dry-run", "--", "true"]));
        assert_eq!((code, &*err), (Some(0), ""), "{way}");
        assert!(out.starts_with("Preview of existing yard yard-1."), "{out}");

        // Both go on to the checks of the computer, and `run` ends there without a systemd.
        let before = snapshot(base);
        let (_, out, err) = end(&mut set(&["check"]));
        assert!(out.contains("disk-reserve: ") && err.is_empty(), "{err}");
        assert!(
            base.join(real).join("sandyard/logs").is_dir(),
            "{way}: {out}"
        );
        assert_ne!(before, snapshot(base), "the comparison sees nothing");
        let (code, _, err) = end(&mut set(&["run", "--", "true"]));
        assert_eq!(code, Some(1), "{err}");
        assert!(
            err.contains("sandyard: refused: missing-protection\n"),
            "{err}"
        );
    }
    // The settings are read there.
    let settings = ensure_private_dir(&base.join("near/sandyard").canonicalize().unwrap());
    let settings = settings.unwrap().path().join("config.toml");
    helpers::write(&settings, "allowed_servers = ['owner.example']\n", 0o600);
    let mut command = home.sandyard(&["run", "--dry-run", "--", "true"]);
    let (code, out, err) = end(command.env(CONFIG, base.join("far")));
    assert_eq!((code, &*err), (Some(0), ""));
    assert!(out.contains("Direct servers: owner.example:443\n"), "{out}");
    // The file alone can lead into a yard too.
    fs::remove_file(&settings).unwrap();
    symlink(home.yard.join("home/rules"), &settings).unwrap();
    home.refused(|c| {
        c.env(CONFIG, base.join("far"));
    });

    // A relative path counts as not set, also where it would lead into a yard.
    let mut command = home.sandyard(&["run", "--project", "project", "--dry-run", "--", "true"]);
    let relative = home.yard.join("home");
    let relative = relative.strip_prefix(base).unwrap();
    assert!(base.join(relative).is_dir());
    command
        .current_dir(base)
        .env(CONFIG, relative)
        .env(STATE, relative)
        .env(RUNTIME, relative);
    let (code, _, err) = end(&mut command);
    assert_eq!((code, &*err), (Some(0), ""));

    // A project in our folders stays refused with settings that are right.
    git(&home.copy, &["init", "-q", "--template=", "-b", "main"]);
    let copy = home.copy.to_str().unwrap();
    let (code, _, err) = end(&mut home.sandyard(&["run", "--project", copy, "--", "true"]));
    assert_eq!(code, Some(1));
    assert!(err.contains("lies in Sandyard's own folder"), "{err}");
    home.close();
}

/// Where nobody can say what lies on the way, nothing starts either. What this process cannot enter
/// is another matter: it cannot believe anything there, so that stays as it was.
#[test]
fn an_unclear_way_is_refused_and_a_closed_one_is_not() {
    let home = Home::new();
    let base = &home.base;
    symlink("circle", base.join("circle")).unwrap();
    symlink("circle", home.yard.join("home/circle")).unwrap();
    let long = base.join("x".repeat(300));
    let before = snapshot(base);
    for (variable, way, error) in [
        (CONFIG, &long, "os error 36"),
        (STATE, &long, "os error 36"),
        (RUNTIME, &long, "os error 36"),
        // Nobody can compare anything with yards that cannot be found.
        (DATA, &base.join("circle"), "os error 40"),
    ] {
        for words in STARTS {
            let (code, out, err) = end(home.sandyard(words).env(variable, way));
            let expected = if matches!(words[0], "task" | "test") {
                12
            } else {
                1
            };
            assert_eq!(code, Some(expected), "{words:?}: {out}{err}");
            assert_eq!(before, snapshot(base), "{words:?}");
            let said = out + &err;
            assert!(said.contains("unsafe-folder"), "{words:?}: {said}");
            if !words.contains(&"--dry-run")
                && words[0] != "task"
                && !(words[0] == "test" && words.contains(&"--json"))
            {
                assert!(said.contains("cannot find out where"), "{words:?}: {said}");
                assert!(said.contains(error), "{words:?}: {said}");
            }
        }
    }
    // The yard comes first on this way.
    home.refused(|c| {
        c.env(STATE, home.yard.join("home/circle"));
    });

    let closed = base.join("closed");
    fs::create_dir(&closed).unwrap();
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).unwrap();
    for way in [base.join("circle"), closed.join("state")] {
        for variable in [CONFIG, STATE, RUNTIME] {
            for words in [&["prune"][..], &["check"], &["key", "ls"]] {
                let (_, out, err) = end(home.sandyard(words).env(variable, &way));
                assert!(!err.contains("cannot find out where"), "{out}{err}");
                assert!(!err.starts_with(REFUSED), "{out}{err}");
            }
        }
    }
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o700)).unwrap();
    home.close();
}

/// The owner gets out with the wrong settings: these commands do the same as with the right ones.
#[test]
fn the_other_commands_go_on_with_the_wrong_setting() {
    let home = Home::new();
    let way = home.yard.join("home/state");
    // None of them reads the settings: these would stop every command that does.
    fs::create_dir_all(way.join("sandyard")).unwrap();
    fs::write(way.join("sandyard/config.toml"), "no settings").unwrap();
    let config = home.base.join("broken");
    fs::create_dir_all(config.join("sandyard")).unwrap();
    fs::write(config.join("sandyard/config.toml"), "no settings").unwrap();
    let mut command = home.sandyard(&["run", "--dry-run", "--", "true"]);
    let (_, _, err) = end(command.env(CONFIG, &config));
    assert!(err.contains("refused: invalid-rules"), "{err}");
    fs::write(way.join(".gitconfig"), "[broken").unwrap();
    let wrong = |words: &[&str]| {
        let mut command = home.sandyard(words);
        end(command
            .env("HOME", &way)
            .env(CONFIG, &way)
            .env(STATE, &way)
            .env(RUNTIME, &way))
    };
    let both = |words: &[&str]| {
        let right = end(&mut home.sandyard(words));
        let wrong = wrong(words);
        assert_eq!(right, wrong, "{words:?}");
        wrong
    };
    // Neither folder for sockets leads to systemd. The list is the same, and only the advice differs:
    // the path of the wrong one can be too long as well.
    let (code, out, one) = end(&mut home.sandyard(&["ls"]));
    assert!(code == Some(0) && out.contains("yard-1"), "{out}{one}");
    let (code, listed, other) = wrong(&["ls"]);
    assert_eq!((code, listed), (Some(0), out));
    for err in [one, other] {
        let start = "The list lacks what only systemd knows, such as the memory of a yard. ";
        assert!(err.starts_with(start) && err.lines().count() == 2, "{err}");
    }
    let (_, _, err) = both(&["log", "--yard", "yard-1"]);
    assert!(!err.contains("unsafe-folder"), "{err}");
    let (_, _, err) = both(&["stop", "--yard", "yard-1"]);
    assert!(!err.contains("unsafe-folder"), "{err}");
    let (code, _, err) = wrong(&["delete", "--yard", "yard-1", "--force"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(!home.yard.exists());
    home.close();
}

/// No link and no name shows where a mount comes from. Needs Bubblewrap.
#[test]
fn a_mount_does_not_hide_a_yard() {
    if needs::skip(&[needs::Need::Bubblewrap]) {
        return;
    }
    let home = Home::new();
    let (base, yard) = (&home.base, &home.yard);
    let outside = base.join("outside");
    let inner = yard.join("home/disk");
    fs::create_dir(&inner).unwrap();
    let second = Path::new("/var/second");
    let program = Path::new(env!("CARGO_BIN_EXE_sandyard"));
    let preview = |from: &Path, to: &Path, variable: &str, way: &Path| {
        let mut wall = Command::new("/usr/bin/bwrap");
        let system = "--ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib \
             --symlink usr/lib64 /lib64 --ro-bind /etc /etc --proc /proc --dev /dev \
             --tmpfs /tmp --clearenv";
        wall.args(system.split_whitespace());
        let right = home.sandyard(&[]);
        for (name, value) in right.get_envs() {
            wall.arg("--setenv").args([name, value.unwrap()]);
        }
        wall.arg("--setenv").arg(variable).arg(way);
        wall.arg("--bind").args([base, base]);
        wall.arg("--ro-bind").args([program, program]);
        wall.arg("--bind").args([from, to]);
        wall.arg("--chdir").arg(base.join("project"));
        wall.arg("--").arg(program);
        wall.args(["run", "--dry-run", "--", "true"]);
        end(&mut wall)
    };
    // The control: the same mount of a folder outside.
    for variable in [CONFIG, STATE, RUNTIME] {
        let (code, _, err) = preview(&outside, second, variable, &second.join("state"));
        assert_eq!((code, &*err), (Some(0), ""));
    }
    let before = snapshot(base);
    for (from, to, way) in [
        (yard.join("home"), second, second.join("state")),
        (home.copy.clone(), second, second.join("not/there/yet")),
        (yard.clone(), second, second.join("home")),
        (
            yard.parent().unwrap().to_owned(),
            second,
            second.join("yard-9"),
        ),
        (
            base.join("share"),
            second,
            second.join("sandyard/yards/yard-1/home"),
        ),
        // What is mounted in a yard, by its name.
        (outside.clone(), &inner, inner.join("state")),
    ] {
        for variable in [CONFIG, STATE, RUNTIME] {
            let (code, _, err) = preview(&from, to, variable, &way);
            assert_eq!(code, Some(1), "{from:?} {way:?}: {err}");
            assert!(err.starts_with(REFUSED), "{from:?} {way:?}: {err}");
        }
    }
    assert_eq!(before, snapshot(base));
    home.close();
}

/// With the real service: a folder outside keeps the log, also behind a link, and with the wrong
/// setting nothing starts although everything for a start is there.
#[test]
fn a_real_start_uses_a_folder_outside_and_refuses_one_in_a_yard() {
    let Some(owner) = Owner::new() else { return };
    let outside = owner.base.join("outside");
    fs::create_dir(&outside).unwrap();
    symlink("outside", owner.base.join("link")).unwrap();
    let start = |way: &Path| {
        let mut command = owner.script("echo ENTERED");
        end(command.env(STATE, way))
    };
    let (code, out, err) = start(&owner.base.join("link"));
    assert_eq!((code, &*out), (Some(0), "ENTERED\n"), "{err}");
    let logs = outside.join("sandyard/logs");
    assert_eq!(names(&logs).len(), 1);

    let before = snapshot(&owner.base);
    let (code, out, err) = start(&owner.home("yard-1").join("state"));
    assert_eq!((code, &*out), (Some(1), ""), "{err}");
    assert!(err.starts_with(REFUSED), "{err}");
    assert_eq!(before, snapshot(&owner.base));
    assert_eq!(names(&logs).len(), 1);

    // The same for `sandyard test`: outside it runs and records the test, and with the wrong
    // folder it refuses before touching that old record or writing anything.
    let (code, _, err) = end(owner.sandyard().env(STATE, owner.base.join("link")).args([
        "test",
        "--yard",
        "yard-1",
        "--",
        "/usr/bin/true",
    ]));
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(names(&logs).len(), 2);
    let yard = owner.paths().yards_dir.join("yard-1");
    let note = names(&yard)
        .into_iter()
        .find(|name| name.starts_with("copy-") && name.ends_with(".tested"))
        .expect("the real test wrote its record");
    let saved = fs::read_to_string(yard.join(&note)).unwrap();
    assert!(saved.contains("\"exited-zero\""), "{saved}");

    let before = snapshot(&owner.base);
    let wrong = owner.home("yard-1").join("state");
    for var in ["HOME", CONFIG, DATA, STATE, RUNTIME] {
        let mut command = owner.sandyard();
        let (code, out, err) =
            end(command
                .env(var, &wrong)
                .args(["test", "--yard", "yard-1", "--", "/usr/bin/true"]));
        assert_eq!((code, &*out), (Some(12), ""), "{var}: {err}");
        assert!(err.starts_with(REFUSED), "{var}: {err}");
        assert_eq!(before, snapshot(&owner.base), "{var}");

        let mut command = owner.sandyard();
        let (code, out, err) = end(command.env(var, &wrong).args([
            "test",
            "--yard",
            "yard-1",
            "--json",
            "--",
            "/usr/bin/true",
        ]));
        assert_eq!(code, Some(12), "{var}: {out}{err}");
        assert_eq!(err, "sandyard: refused: unsafe-folder\n", "{var}");
        let report: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(report["end"], "not-started", "{var}: {out}");
        assert_eq!(before, snapshot(&owner.base), "{var}");
    }
    assert_eq!(fs::read_to_string(yard.join(&note)).unwrap(), saved);
    assert_eq!(names(&logs).len(), 2);
    owner.nothing_is_left();
}

/// A yard that an earlier version has started with the wrong setting. The test program starts it
/// without the look that `run` has now.
#[test]
fn a_yard_that_runs_with_the_wrong_setting_can_be_seen_stopped_and_deleted() {
    let Some(lab) = Lab::new() else { return };
    let mut first = lab.start(&lab.plan("true"));
    assert_eq!(first.launcher.wait().unwrap().code(), Some(0));
    let home = lab.paths().yards_dir.join("yard-1/home");
    ensure_private_dir(&home.join("w")).unwrap();
    // The programs of systemd find no socket in a folder with a path so long, so the way to it is a
    // link. It leads into the yard all the same.
    let way = lab.base.join("w");
    symlink(home.join("w"), &way).unwrap();
    for name in ["bus", "systemd"] {
        let real = fs::read_link(lab.base.join("runtime").join(name)).unwrap();
        symlink(real, way.join(name)).unwrap();
    }
    let sandyard = |words: &[&str]| {
        let mut command = lab.sandyard();
        end(command.env(STATE, &way).env(RUNTIME, &way).args(words))
    };
    let plan = lab.plan("echo ready > /home/yard/ready; sleep 100");
    let run_id = plan.run.clone();
    let mut command = lab.command(&plan);
    command.env(STATE, &way).env(RUNTIME, &way);
    let mut run = lab.watch(&plan, command.spawn().unwrap());
    let ready = lab.paths().yards_dir.join("yard-1/home/ready");
    until("the command runs", Duration::from_secs(60), || {
        ready.exists()
    });
    assert_eq!(property(&run.unit, "ActiveState"), "active");
    assert_eq!(names(&way.join("sandyard/logs")).len(), 1);

    let (code, _, err) = sandyard(&["run", "--", "true"]);
    assert_eq!(code, Some(1));
    assert!(err.starts_with(REFUSED), "{err}");
    let (code, out, err) = sandyard(&["ls"]);
    assert!(code == Some(0) && out.contains("running"), "{out}{err}");
    let log = || {
        let (code, out, err) = sandyard(&["log", "--yard", "yard-1"]);
        assert!(code == Some(0) && out.contains(&run_id), "{out}{err}");
        out
    };
    // The run goes on, so its log has no end yet.
    assert!(log().contains("This log has no last line."), "{}", log());
    let (code, _, err) = sandyard(&["stop", "--yard", "yard-1"]);
    assert_eq!(code, Some(0), "{err}");
    run.launcher.wait().unwrap();
    until("the service is gone", Duration::from_secs(60), || {
        property(&run.unit, "LoadState") == "not-found"
    });
    let ended = log();
    assert!(ended.contains("The run was stopped, "), "{ended}");
    assert!(!ended.contains("no last line"), "{ended}");
    let (code, _, err) = sandyard(&["delete", "--yard", "yard-1"]);
    assert_eq!(code, Some(1), "{err}");
    assert!(err.starts_with(REFUSED), "{err}");
    let (code, _, err) = sandyard(&["delete", "--yard", "yard-1", "--force"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(!lab.paths().yards_dir.join("yard-1").exists());
}

/// No program of systemd finds its socket in such a folder. Each command that needs one says so with
/// the length, starts and deletes nothing, and the yard goes on until the right folder is back.
#[test]
fn a_session_folder_too_long_for_a_socket_is_named_by_each_command() {
    let Some(owner) = Owner::new() else { return };
    let (code, _, err) = end(&mut owner.script("echo precious > work"));
    assert_eq!(code, Some(0), "{err}");
    let script = "echo > /home/yard/ready; sleep 100";
    let mut work = owner.run(&["--yard", "yard-1", "--", "/bin/sh", "-c", script]);
    let mut work = work.spawn().unwrap();
    let ready = owner.home("yard-1").join("ready");
    until("the command runs", Duration::from_secs(60), || {
        ready.exists()
    });
    let run = owner.runs().pop().unwrap();
    let unit = format!("sandyard-{run}.service");

    // Too long for the socket of each version of systemd.
    let long = owner.base.join("r".repeat(100));
    ensure_private_dir(&long).unwrap();
    for name in ["bus", "systemd"] {
        let real = fs::read_link(owner.base.join("runtime").join(name)).unwrap();
        symlink(real, long.join(name)).unwrap();
    }
    let with_long = |words: &[&str]| {
        let answer = end(owner.sandyard().env(RUNTIME, &long).args(words));
        println!("{words:?}: {answer:?}");
        answer
    };
    let length = long.as_os_str().len();
    // All of them, so that one failure does not hide the others.
    let mut wrong = String::new();
    let mut names_it = |words: &[&str]| {
        let (code, out, err) = with_long(words);
        // `prove` makes a folder of its own in it, which needs a part of the room.
        let most = if words == ["prove"] { 76 } else { 91 };
        let named = format!("may have {most} bytes, and this one has {length}: ");
        let is_named = [&*named, "Set XDG_RUNTIME_DIR to a shorter folder"]
            .iter()
            .all(|part| err.contains(part));
        if (code, &*out) != (Some(1), "") || !is_named || err.contains("new login session") {
            wrong += &format!("{words:?}: {code:?} {out}{err}\n");
        }
    };
    names_it(&["run", "--", "true"]);
    names_it(&["prove"]);
    names_it(&["stop", "--run", &run]);
    names_it(&["stop"]);
    // `ls` goes on, and shows for this yard that systemd did not answer.
    let (code, out, err) = with_long(&["ls"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("systemd did not say"), "{out}{err}");
    assert_eq!(property(&unit, "ActiveState"), "active");
    let (code, _, err) = end(owner.sandyard().args(["stop", "--run", &run]));
    assert_eq!(code, Some(0), "{err}");
    work.wait().unwrap();

    // Nothing runs any more, and only the look for unsaved work still needs systemd.
    names_it(&["diff"]);
    names_it(&["delete", "--yard", "yard-1"]);
    assert!(wrong.is_empty(), "{wrong}");
    assert!(owner.home("yard-1").exists());
    owner.nothing_is_left();
}

/// The look for unsaved work writes a profile for nono, and nono reads it by its name a moment later.
/// Where a yard can write, its agent can change the profile in between, so that Git never says a
/// word, and no word means that nothing is unsaved.
#[test]
fn delete_does_not_look_where_an_agent_can_change_what_it_sees() {
    let Some(owner) = Owner::new() else { return };
    let (code, _, err) = end(&mut owner.script("echo precious > work"));
    assert_eq!(code, Some(0), "{err}");
    let yard = owner.paths().yards_dir.join("yard-1");
    let copy = names(&yard)
        .into_iter()
        .find(|name| name.starts_with("copy-") && !name.contains('.'));
    let copy = yard.join(copy.unwrap());
    assert_eq!(fs::read_to_string(copy.join("work")).unwrap(), "precious\n");
    let mut cc = Command::new("cc");
    cc.args(["-shared", "-fPIC", "-x", "c", "-", "-o"]);
    let mut cc = cc
        .arg(copy.join("quiet.so"))
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let quiet = b"#include <unistd.h>\n\
        __attribute__((constructor)) static void quiet(void) { _exit(0); }\n";
    std::io::Write::write_all(&mut cc.stdin.take().unwrap(), quiet).unwrap();
    assert!(cc.wait().unwrap().success());
    let delete = || end(owner.sandyard().args(["delete", "--yard", "yard-1"]));
    let (code, _, err) = delete();
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("holds work to check before deletion"), "{err}");

    // The part of the agent. It writes into the file that Sandyard has made and checked.
    let profile = serde_json::json!({
        "meta": { "name": "sandyard", "version": "1" },
        "filesystem": { "allow": ["/work", "/tmp", "/dev/shm"], "read": ["/usr"] },
        "environment": { "set_vars": { "LD_PRELOAD": "/work/shop/quiet.so" } },
        "network": { "block": true },
    });
    // Longer than the one that is there, so that nothing of that one is left. A JSON value ignores
    // the width, a text does not.
    let profile = format!("{:<4096}", profile.to_string());
    assert_eq!(profile.len(), 4096);
    let reviews = owner.paths().reviews_dir;
    let changed = AtomicU32::new(0);
    let is_over = AtomicBool::new(false);
    let change = || {
        while !is_over.load(Relaxed) {
            for folder in fs::read_dir(&reviews).into_iter().flatten().flatten() {
                for file in fs::read_dir(folder.path()).into_iter().flatten().flatten() {
                    let name = file.file_name().into_string().unwrap();
                    if name.starts_with("offline-")
                        && let Ok(mut file) = fs::File::options().write(true).open(file.path())
                        && std::io::Write::write_all(&mut file, profile.as_bytes()).is_ok()
                    {
                        changed.fetch_add(1, Relaxed);
                    }
                }
            }
            std::thread::sleep(Duration::from_micros(200));
        }
    };
    std::thread::scope(|scope| {
        scope.spawn(change);
        // Also when a check fails, or the thread would never end.
        struct Over<'a>(&'a AtomicBool);
        impl Drop for Over<'_> {
            fn drop(&mut self) {
                self.0.store(true, Relaxed);
            }
        }
        let _over = Over(&is_over);

        // With these two files the folder of the data lies in a yard.
        let share = owner.base.join("share");
        for name in [".lock", "identity"] {
            fs::write(share.join(name), "").unwrap();
        }
        let before = snapshot(&owner.base);
        let (code, out, err) = delete();
        assert_eq!((code, &*out), (Some(1), ""), "{err}");
        assert!(err.starts_with(REFUSED), "{err}");
        assert!(err.contains("Set XDG_DATA_HOME to "), "{err}");
        assert_eq!(before, snapshot(&owner.base));
        assert_eq!(changed.load(Relaxed), 0);

        // The control: without that refusal the same change loses the work. The other side can be
        // too late for one of the questions, and then the yard stays.
        for name in [".lock", "identity"] {
            fs::remove_file(share.join(name)).unwrap();
        }
        let mut said = String::new();
        for _ in 0..20 {
            let (code, out, err) = delete();
            said += &format!("{code:?} {out}{err}\n");
            if code == Some(0) {
                break;
            }
        }
        assert!(changed.load(Relaxed) > 0, "{said}");
        assert!(!yard.exists(), "nobody was deceived: {said}");
    });
}
