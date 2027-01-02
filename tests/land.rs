//! `sandyard land`: exactly the commits that `diff` has shown arrive, or the owner's folder stays
//! as it was. Every test runs the real program in a throwaway project below `target/`.

#[path = "helpers/hang_git.rs"]
mod hang_git;
mod helpers_git;
#[path = "helpers/locks.rs"]
mod locks;
#[path = "helpers/needs.rs"]
#[allow(dead_code)]
mod needs;

use hang_git::{hang_git_asking, hang_git_asking_after};
use helpers_git::{Disk, ROUGH_TRAPS, TRAPS, TrapProject, git_version, run, text};
use locks::wait_until_lock_free;
use sandyard::report::{review_matches, show_and_record};
use sandyard::types::{CopyMetadata, HandoverSummary, LastLanding, SandyardPaths, YardLayout};
use sandyard::{copy, folders, yards};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Permissions};
use std::io::{BufRead, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant, UNIX_EPOCH};

const ONLY_SHOWN: &str = "Only what `sandyard diff` had shown has landed. If the agent has worked \
    since then, run `sandyard diff` again.\n";
const NOTHING_LEFT: &str = "The last `sandyard diff` or `sandyard land` here left nothing to land. \
    If the agent has worked since the last review, run `sandyard diff` first.";
const UNCHANGED: &str = "Nothing was changed in your project.";
const WAITS: &str = "Sandyard waits until the disk of your project has everything. This takes longer \
    while other programs write a lot. After Ctrl-C, the next `sandyard land` goes on with it.";

struct Case {
    project: TrapProject,
    paths: SandyardPaths,
    layout: YardLayout,
    base: String,
    _folder: tempfile::TempDir,
}

impl Case {
    /// A project without traps, its yard, and one commit of the agent that `diff` has shown.
    fn new(agent: impl Fn(&Path)) -> Self {
        Self::new_below(env!("CARGO_TARGET_TMPDIR").as_ref(), agent)
    }

    /// In the memory of the computer. A real wait for this disk is short and holds up nobody.
    fn in_memory(agent: impl Fn(&Path)) -> Self {
        Self::new_below("/dev/shm".as_ref(), agent)
    }

    fn new_below(folder: &Path, agent: impl Fn(&Path)) -> Self {
        let case = Self::below(folder, TrapProject::harmless, |p| {
            fs::create_dir(p.owner.join("folder")).unwrap();
            for name in ["folder/one.txt", "folder/two.txt", "Letter.txt"] {
                p.write(name, "1\n2\n3\n");
            }
            p.write("number.txt", "$Id$\n1\n");
            p.commit(&p.owner, "base");
        });
        case.agent(agent);
        case.diff();
        case
    }

    fn of(make: fn(&Path) -> TrapProject, prepare: impl Fn(&TrapProject)) -> Self {
        Self::below(env!("CARGO_TARGET_TMPDIR").as_ref(), make, prepare)
    }

    fn below(
        folder: &Path,
        make: fn(&Path) -> TrapProject,
        prepare: impl Fn(&TrapProject),
    ) -> Self {
        let folder = tempfile::tempdir_in(folder).unwrap();
        let project = make(folder.path());
        prepare(&project);
        let paths = SandyardPaths::with_base(&project.root);
        let layout = in_yard(&paths, &project.owner);
        Self {
            base: project.head(&project.owner),
            project,
            paths,
            layout,
            _folder: folder,
        }
    }

    /// Changes files in the copy and commits them.
    fn agent(&self, work: impl Fn(&Path)) -> String {
        let copy = &self.layout.copy_dir;
        work(copy);
        self.project.must(copy, &["add", "-f", "-A"]);
        let commit = ["commit", "-q", "--allow-empty", "-m", "agent"];
        self.project.must(copy, &commit);
        self.project.head(copy)
    }

    fn receive(&self) -> HandoverSummary {
        receive(&self.project, &self.layout, "1")
    }

    /// What `diff` does after the handover. Returns what the owner reads.
    fn diff(&self) -> String {
        let mut shown = vec![];
        show_and_record(&self.layout.copy_meta_file, &self.receive(), &mut shown).unwrap();
        String::from_utf8(shown).unwrap()
    }

    fn meta(&self) -> CopyMetadata {
        yards::read_copy_metadata(&self.layout.copy_meta_file).unwrap()
    }

    fn tip(&self) -> String {
        self.project.head(&self.layout.copy_dir)
    }

    fn head(&self) -> String {
        let head = fs::read_to_string(self.owner(".git/HEAD")).unwrap();
        let branch = head.trim().strip_prefix("ref: ").unwrap();
        fs::read_to_string(self.owner(".git").join(branch))
            .unwrap()
            .trim()
            .into()
    }

    fn owner(&self, name: &str) -> PathBuf {
        self.project.owner.join(name)
    }

    fn content(&self, name: &str) -> String {
        fs::read_to_string(self.owner(name)).unwrap()
    }

    /// A command that the owner types.
    fn git(&self, words: &[String]) -> Output {
        run(self.project.plain(&self.project.owner).args(words))
    }

    fn command(&self, folder: &Path) -> Command {
        program(&self.project.root, folder, "land")
    }

    fn land(&self) -> Output {
        self.command(&self.project.owner).output().unwrap()
    }

    fn land_yard(&self, yard: &str) -> Output {
        self.command(&self.project.owner)
            .args(["--yard", yard])
            .output()
            .unwrap()
    }

    /// `land` succeeds and its note is complete. Returns what the owner reads.
    fn lands(&self) -> String {
        let output = self.land();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(self.meta().reviewed_commit, None);
        assert_eq!(self.meta().reviewed_base, None);
        assert_eq!(self.meta().base_commit, self.tip());
        String::from_utf8(output.stdout).unwrap()
    }

    fn lands_yard(&self, yard: &str) -> String {
        let output = self.land_yard(yard);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(self.meta().reviewed_commit, None);
        assert_eq!(self.meta().reviewed_base, None);
        assert_eq!(self.meta().base_commit, self.tip());
        String::from_utf8(output.stdout).unwrap()
    }

    /// `land` refuses for each of these reasons, and neither the folder nor the note changes. Git has not
    /// written anything either: nobody would know that the disk may not have it.
    fn refused(&self, reasons: &[&str]) -> String {
        let objects = || {
            self.project
                .must(&self.owner(".git"), &["count-objects", "-v"])
        };
        let (before, note) = (objects(), self.meta());
        let said = self.refused_with(reasons, &note);
        assert_eq!(objects(), before, "{said}");
        said
    }

    /// The same when Git itself fails to bring the commits. It can have written a part of them, so the mark
    /// says that the disk may not have them.
    fn git_fails(&self, reasons: &[&str]) -> String {
        let mut note = self.meta();
        assert_eq!(note.landing_unsure, None);
        note.landing_unsure = Some(self.tip());
        self.refused_with(reasons, &note)
    }

    fn refused_with(&self, reasons: &[&str], note: &CopyMetadata) -> String {
        let before = Snapshot::of(&self.project.root);
        let output = self.land();
        let said = text(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{reasons:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        for reason in reasons.iter().chain(&[UNCHANGED]) {
            assert!(said.contains(reason), "expected {reason:?}:\n{said}");
        }
        before.same(&Snapshot::of(&self.project.root));
        assert_eq!(self.meta(), *note);
        println!("{said}\n");
        // A line begins with a word, or with two spaces and a name or a command.
        let stray = |line: &&str| line.starts_with(' ') && !line.starts_with("  ");
        assert_eq!(said.lines().find(stray), None);
        said
    }
}

/// Puts the commits of the copy into the receiving repository, as the handover does, but without a
/// yard. With the limit "1" it keeps all that the copy sends, as the handover does. With a higher
/// one it leaves out what the owner's project has, also what nothing there points to.
fn receive(project: &TrapProject, layout: &YardLayout, limit: &str) -> HandoverSummary {
    let receiving = &layout.review_repo_dir;
    let _ = fs::remove_dir_all(receiving);
    folders::ensure_private_dir(receiving).unwrap();
    let git = |args: &[&str]| project.must(receiving, args);
    git(&["init", "-q", "--bare", "--template="]);
    let meta = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();
    let common = &meta.place.common_dir;
    let objects = format!("{}\n", common.join("objects").display());
    fs::write(receiving.join("objects/info/alternates"), objects).unwrap();
    if common.join("shallow").exists() {
        fs::copy(common.join("shallow"), receiving.join("shallow")).unwrap();
    }
    git(&["update-ref", "refs/heads/base", &meta.base_commit]);
    let limit = format!("fetch.unpackLimit={limit}");
    let branch = format!("+refs/heads/{}:refs/heads/review", meta.branch);
    let copy = layout.copy_dir.to_str().unwrap();
    git(&["-c", &limit, "fetch", "-q", "--no-tags", copy, &branch]);
    HandoverSummary {
        given: vec![],
        admitted: Default::default(),
        review_repo_dir: receiving.clone(),
        base_commit: meta.base_commit,
        head_commit: git(&["rev-parse", "refs/heads/review"]),
        commit_count: 1,
        uncommitted_count: 0,
        more_uncommitted: false,
        left_behind: vec![],
        other_branch_count: 0,
        worktrees: Default::default(),
        left: Default::default(),
        unpacked_bytes: 0,
        folder_mark: String::new(),
    }
}

/// A yard with a first copy of this project.
fn in_yard(paths: &SandyardPaths, owner: &Path) -> YardLayout {
    let identity = yards::identify_project(owner).unwrap();
    let (stage, lock) = yards::acquire_yard(paths, &identity, None, None).unwrap();
    let layout = yards::finalize_staging_yard(&stage).unwrap();
    copy::create_initial_copy(&identity, &layout.copy_dir, &layout.copy_meta_file).unwrap();
    release(lock, &layout);
    layout
}

/// Gives a lock back and waits until it is free. A process that another test starts at this moment
/// has a copy of it until its program begins, and `land` would find the yard busy.
fn release(lock: yards::YardLock, layout: &YardLayout) {
    drop(lock);
    wait_until_lock_free(&layout.yard_dir.join(".lock"));
}

/// Sandyard as the owner starts it, with a home of its own.
fn program(root: &Path, folder: &Path, command: &str) -> Command {
    let mut program = Command::new(env!("CARGO_BIN_EXE_sandyard"));
    program
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", root.join("home"))
        .env("XDG_DATA_HOME", root.join("share"))
        .env("XDG_STATE_HOME", root.join("state"))
        .env("XDG_RUNTIME_DIR", root.join("runtime"))
        // Hundreds of landings would hold up everybody who uses this disk.
        .env("SANDYARD_TEST_DISK", "skip")
        .current_dir(folder)
        .arg(command);
    program
}

/// Everything in the owner's folder and in what its links lead to: kind, rights, times, content.
#[derive(Debug)]
struct Snapshot(BTreeMap<PathBuf, (u32, i128, Vec<u8>)>);

impl Snapshot {
    fn of(root: &Path) -> Self {
        let folders = ["owner", "outside", "moved"].map(|f| root.join(f));
        Self::of_folders(&folders, &root.join("owner/.git/objects"))
    }

    /// One folder and all in it.
    fn whole(folder: &Path) -> Self {
        assert!(folder.is_dir());
        Self::of_folders(&[folder.to_owned()], Path::new("/nothing here"))
    }

    fn of_folders(folders: &[PathBuf], objects: &Path) -> Self {
        let mut found = BTreeMap::new();
        let mut todo = folders.to_vec();
        while let Some(path) = todo.pop() {
            let Ok(info) = path.symlink_metadata() else {
                continue;
            };
            let content = if info.is_dir() {
                let entries = fs::read_dir(&path).unwrap();
                todo.extend(entries.map(|e| e.unwrap().path()));
                vec![]
            } else if info.is_symlink() {
                fs::read_link(&path).unwrap().as_os_str().as_bytes().into()
            } else if info.is_file() {
                fs::read(&path).unwrap()
            } else {
                vec![]
            };
            // The time of the last change counts new rights and a new name too.
            let mut time = i128::from(info.ctime()) * 1_000_000_000 + i128::from(info.ctime_nsec());
            // Git gives an object that it gets a second time a new time.
            if path.starts_with(objects) {
                time = 0;
            }
            found.insert(path, (info.mode(), time, content));
        }
        Self(found)
    }

    /// Only new objects may have come.
    #[track_caller]
    fn same(&self, now: &Self) {
        for (path, old) in &self.0 {
            let new = now.0.get(path);
            assert!(new == Some(old), "changed: {path:?}");
        }
        for path in now.0.keys().filter(|path| !self.0.contains_key(*path)) {
            assert!(
                path.to_str().unwrap().contains("/owner/.git/objects/"),
                "new: {path:?}"
            );
        }
    }
}

fn put(folder: &Path, name: &str, content: &str) {
    let path = folder.join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

const AGENT_FILE: fn(&Path) = |a| put(a, "folder/one.txt", "agent\n");
const AGENT_NEW: fn(&Path) = |a| put(a, "new.private", "agent\n");
const AGENT_NEW_FOLDER: fn(&Path) = |a| put(a, "new.private/file", "agent\n");
const AGENT_DELETES: fn(&Path) = |a| fs::remove_file(a.join("folder/one.txt")).unwrap();
const AGENT_FOLDER_TO_FILE: fn(&Path) = |a| {
    fs::remove_dir_all(a.join("folder")).unwrap();
    put(a, "folder", "agent\n");
};
const AGENT_FOLDER_TO_LINK: fn(&Path) = |a| {
    fs::remove_dir_all(a.join("folder")).unwrap();
    symlink("../outside", a.join("folder")).unwrap();
};

// ------------------------------------------------------------------ what arrives

#[test]
fn agent_start_files_are_named_only_when_landing_them() {
    const TITLE: &str = "Files an agent can use at startup\n";
    const REVIEW: &str =
        "Before landing, review the risks and the full patch with `sandyard diff`.";
    let names = [
        "AGENTS.md",
        "CLAUDE.local.md",
        "CLAUDE.md",
        ".venv/bin/python",
    ];
    let write = |copy: &Path, text| {
        for name in names {
            put(copy, name, text);
        }
    };
    let case = Case::new(|copy| write(copy, "new"));
    for text in ["new", "changed"] {
        if text == "changed" {
            case.agent(|copy| write(copy, text));
            case.diff();
        }
        let said = case.lands();
        assert!(!said.contains("Risks\n"), "{said}");
        let (_, risks) = said.split_once(TITLE).unwrap_or_else(|| panic!("{said}"));
        assert!(!said.contains(REVIEW), "{said}");
        for name in names {
            assert!(risks.contains(&format!("\"{name}\"")), "{said}");
            assert_eq!(case.content(name), text);
        }
    }
    case.agent(|copy| {
        for name in names {
            fs::remove_file(copy.join(name)).unwrap();
        }
    });
    case.diff();
    let said = case.lands();
    assert!(!said.contains("Risks"), "{said}");
    assert!(!said.contains(TITLE) && !said.contains(REVIEW), "{said}");
}

#[test]
fn land_startup_notice_matches_capped_diff_risk_list() {
    const REVIEW: &str =
        "Before landing, review the risks and the full patch with `sandyard diff`.";
    let case = Case::new(|copy| {
        put(copy, "AGENTS.md", "start\n");
        for i in 1..=21 {
            let name = format!("bin/tool{i:02}");
            put(copy, &name, "#!/bin/sh\necho ok\n");
            fs::set_permissions(copy.join(&name), Permissions::from_mode(0o755)).unwrap();
        }
    });
    let diff = case.diff();
    assert!(diff.contains("1 more are not named"), "{diff}");
    let said = case.lands();
    assert!(said.contains("\"AGENTS.md\""), "{said}");
    assert!(!said.contains(REVIEW), "{said}");
    assert!(!said.contains("lists all risks"), "{said}");
}

#[test]
fn a_link_above_the_program_of_omp_is_named_when_landing_it() {
    const THROUGH: &str = "OMP can start a program through this link";
    for (at, to, program) in [
        (".venv", "tools", "tools/bin/python"),
        (".venv/bin", "../tools", "tools/python"),
    ] {
        let link = |copy: &Path, to: &str| {
            let at = copy.join(at);
            fs::create_dir_all(at.parent().unwrap()).unwrap();
            let _ = fs::remove_file(&at);
            symlink(to, at).unwrap();
        };
        let case = Case::new(|copy| {
            put(copy, program, "other program");
            link(copy, to);
        });
        let named = format!("Files an agent can use at startup\n  \"{at}\" ({THROUGH})\n");
        let said = case.lands();
        assert!(said.contains(&named), "{said}");
        assert_eq!(case.content(".venv/bin/python"), "other program");

        case.agent(|copy| link(copy, "elsewhere"));
        case.diff();
        let said = case.lands();
        assert!(said.contains(&named), "{said}");

        case.agent(|copy| fs::remove_file(copy.join(at)).unwrap());
        case.diff();
        let said = case.lands();
        assert!(!said.contains(THROUGH), "{said}");
    }
}

#[test]
fn a_later_landing_names_the_program_behind_an_omp_link() {
    for (at, to, program) in [
        (".venv", "tools", "tools/bin/python"),
        (".venv/bin", "../tools", "tools/python"),
        (".venv/bin/python", "../../tools/python", "tools/python"),
    ] {
        let case = Case::new(|copy| {
            let at = copy.join(at);
            fs::create_dir_all(at.parent().unwrap()).unwrap();
            symlink(to, at).unwrap();
            put(copy, program, "old");
        });
        case.lands();
        assert_eq!(case.content(".venv/bin/python"), "old");
        let reviewed = case.agent(|copy| put(copy, program, "new"));
        let diff = case.diff();
        let detail = "OMP can start this program through .venv/bin/python";
        // A newer, unreviewed commit must not change which file the landing names.
        case.agent(|copy| fs::remove_file(copy.join(at)).unwrap());
        let output = case.land();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(case.head(), reviewed);
        let said = String::from_utf8(output.stdout).unwrap();
        let named = format!("Files an agent can use at startup\n  \"{program}\" ({detail})\n");
        assert!(said.contains(&named), "{said}");
        assert!(!said.contains("Before landing, review"), "{said}");
        assert!(
            diff.contains(&format!("\"{program}\" ({detail}, 1 commit)")),
            "{diff}"
        );
        assert_eq!(case.content(".venv/bin/python"), "new");
        case.agent(|copy| {
            symlink(to, copy.join(at)).unwrap();
            put(copy, "tools/unrelated", "other");
        });
        case.diff();
        let said = case.lands();
        assert!(
            !said.contains("Files an agent can use at startup"),
            "{said}"
        );
    }
}

#[test]
fn exactly_the_shown_commits_arrive_and_other_work_stays() {
    let case = Case::new(AGENT_FILE);
    let first = case.tip();
    let second = case.agent(|a| {
        put(a, "new folder/new.sh", "agent\n");
        let mode = Permissions::from_mode(0o755);
        fs::set_permissions(a.join("new folder/new.sh"), mode).unwrap();
        fs::remove_file(a.join("Letter.txt")).unwrap();
        symlink("folder/one.txt", a.join("link")).unwrap();
    });
    case.diff();
    // Work of the owner in other files is no obstacle, not even in the same folder.
    let project = &case.project;
    project.write("folder/two.txt", "owner\n");
    project.write("kept.txt", "owner\n");
    project.write("own.txt", "owner\n");
    project.write("folder/own.private", "owner\n");
    let refs = project.must(&project.owner, &["for-each-ref"]);

    let said = case.lands();
    assert_eq!(
        said,
        format!(
            "Landed 2 commits on your branch \"main\".\n  before {}\n  now    {second}\n{ONLY_SHOWN}Before landing, no other yard changed these files.\n",
            case.base
        )
    );
    assert_eq!(case.head(), second);
    let history = project.must(&project.owner, &["rev-list", "main"]);
    let history: Vec<_> = history.lines().take(3).collect();
    assert_eq!(history, [&second, &first, &case.base]);
    assert_eq!(case.content("folder/one.txt"), "agent\n");
    let mode = case.owner("new folder/new.sh").metadata().unwrap().mode();
    assert_eq!(mode & 0o111, 0o111);
    assert!(!case.owner("Letter.txt").exists());
    assert!(case.owner("link").is_symlink());
    for (name, mine) in [
        ("folder/two.txt", "owner\n"),
        ("kept.txt", "owner\n"),
        ("own.txt", "owner\n"),
        ("folder/own.private", "owner\n"),
    ] {
        assert_eq!(case.content(name), mine);
    }
    // Only the branch has moved. No tag, no branch and no trace of the fetch came along.
    let now = project.must(&project.owner, &["for-each-ref"]);
    let line = |id: &str| format!("{id} commit\trefs/heads/main");
    assert_eq!(now, refs.replace(&line(&case.base), &line(&second)));
    assert!(!case.owner(".git/FETCH_HEAD").exists());

    // Nothing is left to land, and the next `diff` shows only what is new.
    case.refused(&[NOTHING_LEFT]);
    assert!(case.diff().starts_with("No new commits\n"));
    case.refused(&[NOTHING_LEFT]);
    let third = case.agent(AGENT_DELETES);
    let shown = case.diff();
    assert!(shown.contains("Commits (1)\n") && shown.contains(&third));
    assert!(case.lands().starts_with("Landed 1 commit on"));
    assert!(!case.owner("folder/one.txt").exists());
}

#[test]
fn a_worktree_and_a_shortened_project() {
    let case = Case::new(AGENT_FILE);
    let project = &case.project;
    let git = |args: &[&str]| project.must(&project.root, args);
    let from = format!("file://{}", project.owner.display());
    git(&["clone", "-q", "--depth=1", &from, "short"]);
    project.must(&project.owner, &["branch", "side"]);
    project.must(
        &project.owner,
        &["worktree", "add", "-q", "../tree", "side"],
    );
    for name in ["short", "tree"] {
        let folder = project.root.join(name);
        // The worktree shares the yard of its project, and has a copy of its own.
        let identity = yards::identify_project(&folder).unwrap();
        let (found, lock) = yards::acquire_yard(&case.paths, &identity, None, None).unwrap();
        let layout = match found.staging_dir {
            Some(_) => yards::finalize_staging_yard(&found).unwrap(),
            None => found,
        };
        copy::create_initial_copy(&identity, &layout.copy_dir, &layout.copy_meta_file).unwrap();
        put(&layout.copy_dir, "folder/one.txt", name);
        project.commit(&layout.copy_dir, "agent");
        let handover = receive(project, &layout, "1");
        show_and_record(&layout.copy_meta_file, &handover, &mut vec![]).unwrap();
        release(lock, &layout);
        let output = case.command(&folder).output().unwrap();
        assert!(output.status.success(), "{name}: {output:?}");
        assert_eq!(project.head(&folder), project.head(&layout.copy_dir));
        let content = fs::read_to_string(folder.join("folder/one.txt")).unwrap();
        assert_eq!(content, name);
    }
    assert_eq!(case.content("folder/one.txt"), "1\n2\n3\n");
}

#[test]
fn line_ends_that_git_converts_are_no_edit() {
    // The folder has plain line ends, and Git would now write others. `git status` is silent.
    let plain = || {
        let case = Case::new(AGENT_FILE);
        case.project.settings("[core]\n autocrlf = true\n");
        case
    };
    let case = plain();
    let status = ["status", "--porcelain"];
    assert_eq!(case.project.must(&case.project.owner, &status), "");
    case.lands();
    assert_eq!(case.content("folder/one.txt"), "agent\r\n");

    // What Git would write now is no edit either. The second file lies after the first one.
    let case = Case::new(|a| {
        put(a, "Letter.txt", "agent\n");
        put(a, "folder/one.txt", "agent\n");
    });
    case.project.settings("[core]\n autocrlf = true\n");
    for name in ["Letter.txt", "folder/one.txt"] {
        case.project.write(name, "1\r\n2\r\n3\r\n");
        case.project.must(&case.project.owner, &["add", name]);
    }
    case.lands();

    // A real edit is refused, also one that changes a single line end.
    for edit in ["9\n2\n3\n", "1\r\n2\n3\n"] {
        let case = plain();
        case.project.write("folder/one.txt", edit);
        case.refused(&["\n  \"folder/one.txt\": "]);
        assert_eq!(case.content("folder/one.txt"), edit);
    }
}

#[test]
fn a_filter_is_named_and_does_not_run() {
    let attributes = |p: &TrapProject| {
        p.write(".gitattributes", "*.big filter=up\n");
        p.write("old.big", "1\n");
        p.commit(&p.owner, "filter");
        p.settings("[filter \"up\"]\n smudge = tr 1 X\n clean = tr X 1\n");
        fs::remove_file(p.owner.join("old.big")).unwrap();
        p.must(&p.owner, &["checkout", "-q", "old.big"]);
        assert_eq!(
            fs::read_to_string(p.owner.join("old.big")).unwrap(),
            "X\n",
            "control: the filter of an ordinary Git runs"
        );
    };
    // A new file is written as it is stored, and named.
    let case = Case::of(TrapProject::harmless, attributes);
    case.agent(|a| put(a, "new\x1b.big", "1\n"));
    case.diff();
    let said = case.lands();
    assert!(said.contains("Git LFS"), "{said}");
    assert!(
        said.ends_with(
            ":\n  \"new\\x1b.big\"\nBefore landing, no other yard changed these files.\n"
        ),
        "{said}"
    );
    assert_eq!(case.content("new\x1b.big"), "1\n");
    assert_eq!(case.content("old.big"), "X\n");

    // The folder holds what the filter wrote, which no commit has. So it must stay.
    // The owner has changed nothing. The converting filter still makes the folder differ.
    let case = Case::of(TrapProject::harmless, attributes);
    case.agent(|a| {
        put(a, "old.big", "2\n");
        put(a, "Letter.txt", "agent\n");
    });
    case.diff();
    let said = case.refused(&[
        "\"old.big\": ",
        "the filter \"up\"",
        "so the folder does not have the bytes that Git has.",
        "Ask the agent to commit this file as it was, and look at it with `sandyard diff`.",
        "Then run `sandyard land` again.",
    ]);
    assert!(!said.contains("stash"), "{said}");
    let before = stashes(&case);
    let output = case.git(&["stash".into(), "push".into(), "--include-untracked".into()]);
    let stash_said = text(&output.stdout) + &text(&output.stderr);
    assert!(
        stash_said.contains("No local changes"),
        "stash should find nothing to save: {output:?}"
    );
    assert_eq!(stashes(&case), before);
    assert_eq!(case.content("old.big"), "X\n");
    case.refused(&["\"old.big\": ", "the filter \"up\""]);
    let with_project = program(&case.project.root, &case.project.owner, "land")
        .args(["--project", case.project.owner.to_str().unwrap()])
        .output()
        .unwrap();
    let named = text(&with_project.stderr);
    let diff = format!("sandyard diff --project {}", case.project.owner.display());
    assert!(named.contains(&diff), "{named}");
    // Follow the hint: the agent puts the old content back, then the owner lands again.
    case.agent(|a| put(a, "old.big", "1\n"));
    case.diff();
    let said = case.lands();
    assert!(said.starts_with("Landed "), "{said}");
    assert_eq!(case.content("Letter.txt"), "agent\n");
    assert_eq!(case.content("old.big"), "X\n");

    // An ordinary uncommitted file beside the filtered one. The refusal lists it with its
    // plain reason. After the agent puts the filtered file back, the next refusal names only
    // that other file and gives its steps.
    let case = Case::of(TrapProject::harmless, attributes);
    case.agent(|a| {
        put(a, "old.big", "2\n");
        put(a, "Letter.txt", "agent\n");
    });
    case.diff();
    case.project.write("Letter.txt", "owner\n");
    let said = case.refused(&[
        "\"old.big\": ",
        "the filter \"up\"",
        "Ask the agent to commit this file as it was, and look at it with `sandyard diff`.",
        "\"Letter.txt\": a new file",
    ]);
    assert!(!said.contains("stash"), "{said}");
    assert!(!said.contains("Move it away by hand."), "{said}");
    assert_eq!(case.content("Letter.txt"), "owner\n");
    assert_eq!(case.content("old.big"), "X\n");
    case.agent(|a| put(a, "old.big", "1\n"));
    case.diff();
    let said = case.refused(&["\"Letter.txt\": a new file"]);
    assert!(!said.contains("old.big"), "{said}");
    assert!(said.contains("stash"), "{said}");
    follow(&case, said);
    assert_eq!(case.content("old.big"), "X\n");
    let kept = kept(&case.project);
    assert!(kept.contains("owner\n"), "{kept:?}");
    assert!(kept.contains("X\n"), "{kept:?}");
}

/// The stash would destroy the later edit, and the words about the filter would not say so.
#[test]
fn an_edit_that_git_overlooks_in_a_file_with_a_filter_is_not_lost() {
    for staged in [true, false] {
        // This filter changes nothing, so nothing but the edit is in the way.
        let case = Case::of(TrapProject::harmless, |p| {
            p.write(".gitattributes", "*.big filter=same\n");
            p.write("old.big", "1\n2\n3\n");
            p.commit(&p.owner, "filter");
            p.settings("[filter \"same\"]\n smudge = cat\n clean = cat\n");
            p.settings("[core]\n trustctime = false\n");
        });
        case.agent(|a| put(a, "old.big", "agent\n"));
        case.diff();
        if staged {
            case.project.write("old.big", "8\n2\n3\n");
            case.project.must(&case.project.owner, &["add", "old.big"]);
        }
        edit_in_place(&case.project, "old.big", ANOTHER_SECOND);
        let mine = kept(&case.project);
        assert!(mine.contains("9\n2\n3\n"), "{mine:?}");
        let said = case.refused(&["\"old.big\": not as Git has it, and Git does not see that."]);
        follow(&case, said);
        assert_eq!(case.head(), case.tip());
        let now = kept(&case.project);
        let lost: Vec<_> = mine.difference(&now).collect();
        assert!(lost.is_empty(), "staged: {staged}: {lost:?}");
    }
}

/// The agent leaves this file alone. Even so, putting the staged version aside
/// can erase the next edit if Git thinks the two are the same.
fn hidden_staged_edit(flag: Option<&str>, later: bool) {
    let case = Case::new(AGENT_NEW);
    let p = &case.project;
    if flag == Some("--assume-unchanged") {
        p.settings("[core]\n trustctime = false\n");
    }
    stage_then_edit(&case, flag, later);
    let said = case.refused(&[OVERLOOKED]);
    let (_, stash) = follow(&case, said);
    assert_eq!(case.head(), case.tip());
    assert!(bring_back(&case, &stash));
    assert_eq!(case.content("folder/one.txt"), "8\n2\n3\n");
    assert_eq!(
        fs::read_to_string(p.root.join("moved/0")).unwrap(),
        "9\n2\n3\n"
    );
}

fn stage_then_edit(case: &Case, flag: Option<&str>, later: bool) {
    let p = &case.project;
    let name = "folder/one.txt";
    let path = case.owner(name);
    let write = |content| {
        p.write(name, content);
        // Older than the index, so Git can trust the time without reading the bytes.
        let file = File::options().write(true).open(&path).unwrap();
        file.set_modified(UNIX_EPOCH + Duration::from_secs(1_600_000_000))
            .unwrap();
        file.metadata().unwrap().ctime()
    };
    // Retry just the fixture if the clock ticked during git add.
    for attempt in 0..3 {
        let staged = write("8\n2\n3\n");
        p.must(&p.owner, &["add", name]);
        if let Some(flag) = flag {
            hide(p, flag);
        }
        if later {
            std::thread::sleep(ANOTHER_SECOND);
        }
        let edited = write("9\n2\n3\n");
        if (edited > staged) == later {
            break;
        }
        assert!(
            attempt < 2,
            "could not prepare the edit in the requested second"
        );
        hide(p, "--no-skip-worktree");
        hide(p, "--no-assume-unchanged");
        p.must(&p.owner, &["restore", "--staged", name]);
    }
    assert_eq!(
        p.must(&p.owner, &["status", "--porcelain"]),
        "M  folder/one.txt"
    );
    assert_eq!(p.must(&p.owner, &["show", ":folder/one.txt"]), "8\n2\n3");
}

#[test]
fn staged_edit_hidden_by_assume_unchanged_in_a_later_second() {
    hidden_staged_edit(Some("--assume-unchanged"), true);
}

#[test]
fn staged_edit_with_the_same_size_and_time_in_the_same_second() {
    hidden_staged_edit(None, false);
}

#[test]
fn staged_edit_hidden_by_skip_worktree_in_the_same_second() {
    hidden_staged_edit(Some("--skip-worktree"), false);
}

#[test]
fn staged_edit_hidden_by_skip_worktree_in_a_later_second() {
    hidden_staged_edit(Some("--skip-worktree"), true);
}

fn hidden_filtered_edit(flag: &str) {
    for staged in [false, true] {
        let case = Case::of(TrapProject::harmless, |p| {
            p.write(".gitattributes", "*.big filter=same\n");
            p.write("old.big", "base\n");
            p.commit(&p.owner, "filter");
            p.settings("[filter \"same\"]\n smudge = cat\n clean = cat\n");
        });
        let p = &case.project;
        case.agent(|a| put(a, "old.big", "agent\n"));
        case.diff();
        if staged {
            p.write("old.big", "staged\n");
            p.must(&p.owner, &["add", "old.big"]);
        }
        p.must(&p.owner, &["update-index", flag, "old.big"]);
        p.write("old.big", "owner\n");
        assert_eq!(p.must(&p.owner, &["diff", "--name-only"]), "");
        let said = case.refused(&["\"old.big\": not as Git has it, and Git does not see that."]);
        let (_, stash) = follow(&case, said);
        assert_eq!(case.head(), case.tip());
        assert_eq!(
            fs::read_to_string(p.root.join("moved/0")).unwrap(),
            "owner\n"
        );
        if staged {
            assert!(!stash.is_empty());
            assert_eq!(p.must(&p.owner, &["show", "stash^2:old.big"]), "staged");
        }
    }
}

#[test]
fn filtered_edit_hidden_by_assume_unchanged() {
    hidden_filtered_edit("--assume-unchanged");
}

#[test]
fn filtered_edit_hidden_by_skip_worktree() {
    hidden_filtered_edit("--skip-worktree");
}

#[test]
fn staged_edit_behind_a_converting_filter_and_skip_worktree() {
    let case = Case::of(TrapProject::harmless, converting_filter);
    case.agent(AGENT_NEW);
    case.diff();
    let p = &case.project;
    p.write("old.big", "X staged\n");
    p.must(&p.owner, &["add", "old.big"]);
    p.must(&p.owner, &["update-index", "--skip-worktree", "old.big"]);
    p.write("old.big", "X later\n");
    let said = case.refused(&["\"old.big\": not as Git has it, and Git does not see that."]);
    // After restore, the filter writes X again. Once the flag is clear, the
    // owner can save the ambiguous bytes and go on to the stash.
    let (_, stash) = follow(&case, said);
    assert_eq!(moved(&case), 1);
    assert!(bring_back(&case, &stash));
    assert_eq!(case.content("old.big"), "X staged\n");
    assert_eq!(
        fs::read_to_string(p.root.join("moved/0")).unwrap(),
        "X later\n"
    );
}

#[test]
fn staged_crlf_and_filtered_checkouts_can_be_stashed_without_moving_files() {
    let case = Case::of(TrapProject::harmless, converting_filter);
    case.agent(AGENT_NEW);
    case.diff();
    let p = &case.project;
    p.settings("[core]\n autocrlf = true\n");
    p.write("lines.txt", "one\r\ntwo\r\n");
    p.write("old.big", "X and more\r\n");
    p.must(&p.owner, &["add", "lines.txt", "old.big"]);
    assert_eq!(p.must(&p.owner, &["show", ":lines.txt"]), "one\ntwo");
    assert_eq!(p.must(&p.owner, &["show", ":old.big"]), "1 and more");
    let said = case.refused(&["\"lines.txt\": staged", "\"old.big\": staged"]);
    let (_, stash) = follow(&case, said);
    assert_eq!(moved(&case), 0);
    assert!(bring_back(&case, &stash));
    assert_eq!(case.content("lines.txt"), "one\r\ntwo\r\n");
    assert_eq!(case.content("old.big"), "X and more\r\n");
}

#[test]
fn staged_filter_with_a_same_second_edit_keeps_both_versions() {
    let case = hidden_by_a_filter();
    let said = case.refused(&[
        STAGED,
        "cp -pP --parents -- folder/one.txt ../saved-before-land",
    ]);
    assert!(said.find("cp -pP").unwrap() < said.find("git update-index").unwrap());
    let (_, stash) = follow(&case, said);
    assert!(bring_back(&case, &stash));
    let saved = case.project.root.join("saved-before-land/folder/one.txt");
    assert_eq!(fs::read_to_string(saved).unwrap(), "9\n2\n3\n");
    assert_eq!(
        case.project
            .must(&case.project.owner, &["show", "stash^2:folder/one.txt"]),
        "8\n2\n3"
    );
}

/// A project with a filter that changes nothing, where Git misses the owner's last edit.
fn hidden_by_a_filter() -> Case {
    let case = Case::of(TrapProject::harmless, |p| {
        p.write(".gitattributes", "*.txt filter=same\n");
        put(&p.owner, "folder/one.txt", "1\n2\n3\n");
        p.write("plan.md", "# plan\n");
        p.commit(&p.owner, "filter");
        p.settings("[filter \"same\"]\n smudge = cat\n clean = cat\n");
    });
    case.agent(AGENT_NEW);
    case.diff();
    stage_then_edit(&case, None, false);
    case
}

/// The same in a sparse checkout, where a plain `git add` refuses the file also without a mark.
#[test]
fn an_announced_file_outside_a_sparse_checkout_is_no_dead_end() {
    let case = Case::new(AGENT_NEW);
    let p = &case.project;
    let git = |args: &[&str]| p.must(&p.owner, args);
    git(&["sparse-checkout", "set", "--no-cone", "/*", "!/deep/"]);
    put(&p.owner, "deep/mine.txt", "owner\n");
    git(&["add", "--sparse", "-N", "deep/mine.txt"]);
    git(&["update-index", "--assume-unchanged", "deep/mine.txt"]);
    assert_eq!(git(&["status", "--porcelain"]), "");
    let said = case.refused(&["\"deep/mine.txt\": staged"]);
    // Control: without its option, the command is no way out.
    git(&["update-index", "--no-assume-unchanged", "deep/mine.txt"]);
    let add = case.git(&["add".into(), "deep/mine.txt".into()]);
    assert!(!add.status.success(), "{add:?}");
    assert!(text(&add.stderr).contains("sparse-checkout"), "{add:?}");
    git(&["update-index", "--assume-unchanged", "deep/mine.txt"]);

    in_order(&case, &said, "deep/mine.txt", None);
    assert_eq!(case.head(), case.tip());
    assert_eq!(case.content("deep/mine.txt"), "owner\n");
    assert_eq!(staged(&case, "deep/mine.txt"), "owner");
}

/// The files in this folder and in those below it.
fn files_in(folder: &Path) -> Vec<PathBuf> {
    let entries = fs::read_dir(folder).unwrap().map(|e| e.unwrap().path());
    let (folders, mut files): (Vec<_>, Vec<_>) = entries.partition(|path| path.is_dir());
    files.extend(folders.iter().flat_map(|folder| files_in(folder)));
    files
}

/// Does what a message says from its first line to its last, each step where it stands. `one` and
/// `new` are the files that the owner puts in the place of FILE. Returns what `git stash apply` says.
fn in_order(case: &Case, said: &str, one: &str, new: Option<&str>) -> String {
    let (p, owner) = (&case.project, &case.project.owner);
    let run = |command: &str| {
        let words = command.split(' ').map(|word| word.replace('\'', ""));
        let words: Vec<_> = words.collect();
        let output = Command::new(&words[0])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &p.root)
            .envs(helpers_git::test_git::NO_AUTO_MAINTENANCE_ENV)
            .args(&words[1..])
            .current_dir(owner)
            .output();
        let output = output.unwrap();
        println!("{command}: {}", output.status);
        output
    };
    let mut applied = String::new();
    for line in said.lines() {
        if let Some((_, rest)) = line.split_once("compare the files in `") {
            let folder = owner.join(rest.split_once('`').unwrap().0);
            let mode = fs::metadata(&folder).unwrap().mode();
            assert_eq!(mode & 0o777, 0o700, "others can read the copies");
            let files = files_in(&folder);
            assert!(!files.is_empty(), "nothing was saved");
            for saved in files {
                let here = owner.join(saved.strip_prefix(&folder).unwrap());
                let mine = fs::read(&saved).unwrap();
                if fs::read(&here).ok().as_ref() != Some(&mine) {
                    fs::write(here, mine).unwrap();
                }
            }
            assert!(line.to_lowercase().contains("delete"), "{line}");
            fs::remove_dir_all(folder).unwrap();
        }
        let command = line.strip_prefix("  `").and_then(|l| l.strip_suffix('`'));
        let Some(command) = command else {
            continue;
        };
        let file = if command.contains("^3") {
            new
        } else {
            Some(one)
        };
        match command {
            "sandyard land" => {
                let output = case.land();
                assert!(output.status.success(), "{output:?}");
            }
            "git update-index --really-refresh" => {
                run(command);
            }
            "git stash apply" => {
                let output = run(command);
                applied = text(&output.stdout) + &text(&output.stderr);
            }
            _ if command.ends_with(" FILE") => {
                if let Some(file) = file {
                    // Only a file that has no conflict can come out like this, or one after the other.
                    let output = run(&command.replace("FILE", file));
                    assert!(output.status.success(), "{command}: {output:?}");
                }
            }
            _ => {
                let output = run(command);
                assert!(output.status.success(), "{command}: {output:?}");
            }
        }
    }
    println!("{}", p.must(owner, &["status", "--porcelain"]));
    applied
}

/// The number of the staged content of a file, and that content.
fn staged(case: &Case, name: &str) -> String {
    let p = &case.project;
    p.must(&p.owner, &["show", &format!(":{name}")])
}

/// The copies are looked at last. Each step before that can still put an older version in place.
#[test]
fn the_saved_copies_are_compared_after_every_other_step() {
    for interrupted in [true, false] {
        let case = hidden_by_a_filter();
        let p = &case.project;
        p.write("other.md", "owner\n");
        if interrupted {
            mark(&case);
        } else {
            // The stash cannot be applied without a conflict.
            case.agent(|a| put(a, "kept.big", "agent\n"));
            case.diff();
            p.write("kept.big", "owner\n");
        }
        let said = case.refused(&[STAGED]);
        assert_eq!(said.contains("interrupted"), interrupted, "{said}");
        in_order(&case, &said, "folder/one.txt", Some("other.md"));
        assert_eq!(case.head(), case.tip());
        assert_eq!(case.content("folder/one.txt"), "9\n2\n3\n");
        assert_eq!(staged(&case, "folder/one.txt"), "8\n2\n3");
        assert_eq!(case.content("other.md"), "owner\n");
        assert!(!p.root.join("saved-before-land").exists());
    }
}

/// `git stash apply` leaves such a version in the stash, and does not say so.
#[test]
fn a_version_that_was_only_staged_is_named_and_stays_in_the_stash() {
    let name = "folder/one.txt";
    let look = "git diff 'stash@{0}^1' 'stash@{0}^2'";
    for in_folder in ["1\n2\n3\n", "later\n", "only staged\n"] {
        let case = Case::new(AGENT_NEW);
        let p = &case.project;
        p.write(name, "only staged\n");
        p.must(&p.owner, &["add", name]);
        p.write(name, in_folder);
        let said = case.refused(&[STAGED]);
        // With one version there is nothing to say.
        assert_eq!(said.contains(look), in_folder != "only staged\n", "{said}");
        in_order(&case, &said, name, None);
        assert_eq!(case.head(), case.tip());
        assert_eq!(case.content(name), in_folder);
        assert_eq!(stashes(&case).len(), 1);
        let shown = case.git(&advice(&format!("`{look}`"), "git diff"));
        let shown = text(&shown.stdout);
        assert!(shown.contains("\n+only staged"), "{shown}");
    }
}

/// `git stash apply` makes such a file tracked again, and does not say so.
#[test]
fn a_file_taken_out_of_git_is_named_and_its_removal_stays_in_the_stash() {
    const LOOK: &str = "`git diff 'stash@{0}^1' 'stash@{0}^2'`";
    let git = |p: &TrapProject, args: &[&str]| p.must(&p.owner, args);
    let name = "secret.env";
    for ignored in [true, false] {
        for again in [false, true] {
            println!("ignored: {ignored}, made again: {again}");
            let case = Case::of(TrapProject::harmless, |p| {
                p.write(name, "old\n");
                p.commit(&p.owner, "secret");
            });
            case.agent(AGENT_NEW);
            case.diff();
            let p = &case.project;
            if ignored {
                p.write(".gitignore", "*.private\nsecret.env\n");
                git(p, &["add", ".gitignore"]);
            }
            if again {
                git(p, &["rm", "-q", name]);
            } else {
                git(p, &["rm", "-q", "--cached", name]);
            }
            p.write(name, "mine\n");
            let said = case.refused(&["\"secret.env\": staged", LOOK]);
            in_order(&case, &said, name, None);
            assert_eq!(case.head(), case.tip());
            assert_eq!(case.content(name), "mine\n");
            // Tracked again. What the message names shows the removal.
            assert_eq!(git(p, &["ls-files", name]), name);
            let shown = git(p, &["diff", "stash@{0}^1", "stash@{0}^2", "--", name]);
            assert!(shown.contains("deleted file mode"), "{shown}");
        }
    }
    // Nothing is left in the folder here, so there is nothing to say.
    let plain: [&[&str]; 2] = [
        &["rm", "-q", "folder/one.txt"],
        &["mv", "folder/one.txt", "moved.md"],
    ];
    for command in plain {
        println!("{command:?}");
        let case = Case::new(AGENT_NEW);
        git(&case.project, command);
        let said = case.refused(&["staged", "git stash push"]);
        assert!(!said.contains(LOOK), "{said}");
    }
}

/// With `core.fileMode=false` Git does not count new rights as another version.
#[test]
fn new_rights_that_git_ignores_are_no_second_version() {
    for (rights, named) in [("false", false), ("true", true)] {
        let case = Case::new(AGENT_NEW);
        let p = &case.project;
        p.settings(&format!("[core]\n fileMode = {rights}\n"));
        p.write("folder/one.txt", "mine\n");
        p.must(&p.owner, &["add", "folder/one.txt"]);
        let mode = Permissions::from_mode(0o755);
        fs::set_permissions(case.owner("folder/one.txt"), mode).unwrap();
        let said = case.refused(&[STAGED, "git stash push"]);
        assert_eq!(said.contains("only staged"), named, "{said}");
    }
}

/// The commits and the owner have changed the same line of another file.
#[test]
fn a_conflict_of_the_stash_does_not_lose_the_saved_edit() {
    let case = hidden_by_a_filter();
    let p = &case.project;
    case.agent(|a| put(a, "plan.md", "# agent\n"));
    case.diff();
    p.write("plan.md", "# owner\n");
    let said = case.refused(&[STAGED, "\"plan.md\": changed here"]);
    assert!(!said.contains("interrupted"), "{said}");
    let applied = in_order(&case, &said, "folder/one.txt", None);
    assert!(applied.contains("CONFLICT (content)"), "{applied}");
    assert_eq!(case.head(), case.tip());
    assert_eq!(case.content("folder/one.txt"), "9\n2\n3\n");
    assert_eq!(staged(&case, "folder/one.txt"), "8\n2\n3");
    let both = case.content("plan.md");
    assert!(
        both.contains("# agent\n") && both.contains("# owner\n"),
        "{both}"
    );
    let stored = p.must(&p.owner, &["show", "stash@{0}:plan.md"]);
    assert_eq!(stored, "# owner");
    assert!(!p.root.join("saved-before-land").exists());
}

/// `git status` says nothing about such a file, but the stash stops at it, and so does `git add`.
#[test]
fn an_announced_file_with_a_mark_is_no_dead_end() {
    for flags in [
        &[][..],
        &["--skip-worktree"],
        &["--assume-unchanged"],
        &["--skip-worktree", "--assume-unchanged"],
    ] {
        // One is new, and the other was taken out of the index and announced again.
        for name in ["mine.txt", "folder/one.txt"] {
            println!("{name} {flags:?}");
            let case = Case::new(AGENT_NEW);
            let p = &case.project;
            if name == "folder/one.txt" {
                p.must(&p.owner, &["rm", "-q", "--cached", name]);
            }
            p.write(name, "owner\n");
            p.must(&p.owner, &["add", "-N", name]);
            for flag in flags {
                p.must(&p.owner, &["update-index", flag, name]);
            }
            let status = p.must(&p.owner, &["status", "--porcelain", "--", name]);
            let taken_out = name == "folder/one.txt";
            let expected = match (flags.is_empty(), taken_out) {
                (true, true) => "DA folder/one.txt",
                (true, false) => " A mine.txt",
                (false, true) => "D  folder/one.txt",
                (false, false) => "",
            };
            assert_eq!(status, expected);
            // Control: the stash stops.
            let stash = ["stash", "push", "--include-untracked"].map(Into::into);
            let output = case.git(&stash);
            assert!(!output.status.success(), "{output:?}");
            assert!(text(&output.stderr).contains("not uptodate"), "{output:?}");

            let said = case.refused(&[&format!("\"{name}\": staged")]);
            for flag in ["--skip-worktree", "--assume-unchanged"] {
                let clear = format!("  `git update-index --no-{} -- {name}`", &flag[2..]);
                assert_eq!(said.contains(&clear), flags.contains(&flag), "{said}");
            }
            in_order(&case, &said, name, None);
            assert_eq!(case.head(), case.tip());
            assert_eq!(case.content(name), "owner\n");
            assert_eq!(staged(&case, name), "owner");
        }
    }
}

/// The folder of an earlier `land` can still be there. The commands must work even so, and leave
/// what is in it alone.
#[test]
fn a_later_landing_saves_into_a_folder_of_its_own() {
    let case = hidden_by_a_filter();
    let root = &case.project.root;
    case.refused(&["`mkdir -m 700 ../saved-before-land`"]);
    put(root, "saved-before-land/folder/one.txt", "earlier\n");
    // Even a link that leads nowhere stops mkdir.
    symlink("nowhere", root.join("saved-before-land-2")).unwrap();
    let said = case.refused(&[
        "`mkdir -m 700 ../saved-before-land-3`",
        "`cp -pP --parents -- folder/one.txt ../saved-before-land-3`",
        "compare the files in `../saved-before-land-3` with those in your project",
    ]);
    let at = |words: &str| said.find(words).unwrap();
    assert!(at("cp -pP") < at("git stash push"), "{said}");
    let last = at("compare the files in");
    assert!(at("'stash@{0}^3' -- FILE") < last, "{said}");
    assert!(
        last < at("kept: `../saved-before-land`, `../saved-before-land-2`."),
        "{said}"
    );
    let (_, stash) = follow(&case, said);
    assert!(bring_back(&case, &stash));
    let saved = |folder: &str| fs::read_to_string(root.join(folder).join("folder/one.txt"));
    assert_eq!(saved("saved-before-land").unwrap(), "earlier\n");
    assert_eq!(saved("saved-before-land-3").unwrap(), "9\n2\n3\n");
}

/// Who only reads the first answer and then puts all aside must have read this too.
#[test]
fn files_to_save_are_named_beside_a_step_by_hand() {
    let case = hidden_by_a_filter();
    let p = &case.project;
    p.write("new.private", "ignored\n");
    let said = case.refused(&[
        "\"new.private\": Git cannot put this aside. Move it away by hand.",
        STAGED,
        "`mkdir -m 700 ../saved-before-land`",
        "`cp -pP --parents -- folder/one.txt ../saved-before-land`",
    ]);
    assert!(!said.contains("compare the files"), "{said}");
    let (_, stash) = follow(&case, said);
    // The second answer does not stop at the folder of the first, and does not forget it.
    let earlier = "Already there before, and kept: `../saved-before-land`.";
    assert!(stash.contains(earlier), "{stash}");
    assert!(stash.contains("../saved-before-land-2`"), "{stash}");
    assert!(bring_back(&case, &stash));
    for folder in ["saved-before-land", "saved-before-land-2"] {
        let saved = p.root.join(folder).join("folder/one.txt");
        assert_eq!(fs::read_to_string(saved).unwrap(), "9\n2\n3\n");
    }
}

/// Nothing is hidden here: only the time of the file is new. The stash stops at it all the same.
#[test]
fn a_staged_file_with_skip_worktree_that_was_only_touched_is_no_dead_end() {
    for (flags, content, settings) in [
        (&["--skip-worktree"][..], "mine\n", ""),
        (&["--skip-worktree", "--assume-unchanged"], "mine\n", ""),
        (
            &["--skip-worktree"],
            "mine\r\n",
            "[core]\n autocrlf = true\n",
        ),
    ] {
        let prepare = || {
            let case = Case::new(AGENT_NEW);
            let p = &case.project;
            p.settings(settings);
            p.write("folder/one.txt", content);
            p.must(&p.owner, &["add", "folder/one.txt"]);
            flags.iter().for_each(|flag| hide(p, flag));
            let path = case.owner("folder/one.txt");
            let file = File::options().write(true).open(path).unwrap();
            file.set_modified(UNIX_EPOCH + Duration::from_secs(1_600_000_000))
                .unwrap();
            case
        };
        // Control: the stash alone stops, and `git add` is no way out.
        let control = prepare();
        let git = |words: &[&str]| {
            let words: Vec<_> = words.iter().map(|w| w.to_string()).collect();
            let output = control.git(&words);
            // The number differs between versions of Git. The words are checked below.
            assert!(!output.status.success(), "{output:?}");
            text(&output.stderr)
        };
        let said = git(&["stash", "push", "--include-untracked"]);
        assert!(said.contains("'folder/one.txt' not uptodate"), "{said}");
        let said = git(&["add", "folder/one.txt"]);
        assert!(said.contains("sparse-checkout"), "{said}");

        let case = prepare();
        let clear = "git update-index --no-skip-worktree -- folder/one.txt";
        let said = case.refused(&[STAGED, &format!("\n  `{clear}`\n")]);
        assert!(!said.contains("saved-before-land"), "{said}");
        assert!(said.find(clear) < said.find("git update-index --really"));
        let (_, stash) = follow(&case, said);
        assert_eq!(moved(&case), 0);
        assert!(bring_back(&case, &stash));
        assert_eq!(case.content("folder/one.txt"), content);
    }
}

fn newly_filtered(index: bool) {
    let case = Case::new(AGENT_NEW);
    let p = &case.project;
    p.settings("[filter \"up\"]\n smudge = tr 1 X\n clean = tr X 1\n");
    p.write(".gitattributes", "*.bin filter=up\n");
    p.write("x.bin", "X work\n");
    // Keep it older than the index so even status with filters off trusts the stat data.
    File::options()
        .write(true)
        .open(case.owner("x.bin"))
        .unwrap()
        .set_modified(UNIX_EPOCH + Duration::from_secs(1_600_000_000))
        .unwrap();
    p.must(&p.owner, &["add", "x.bin"]);
    if index {
        p.must(&p.owner, &["add", ".gitattributes"]);
        // Only the index still has the filter.
        p.write(".gitattributes", "# no filter here\n");
    }
    assert_eq!(p.must(&p.owner, &["show", ":x.bin"]), "1 work");
    assert_eq!(
        p.must(
            &p.owner,
            &[
                "-c",
                "filter.up.clean=",
                "status",
                "--porcelain",
                "--",
                "x.bin"
            ]
        ),
        "A  x.bin"
    );
    let said = case.refused(&[
        "\"x.bin\": staged",
        "cp -pP --parents -- x.bin ../saved-before-land",
    ]);
    let (_, stash) = follow(&case, said);
    assert_eq!(case.head(), case.tip());
    assert_eq!(moved(&case), 0);
    assert!(bring_back(&case, &stash));
    assert_eq!(p.must(&p.owner, &["show", "stash^2:x.bin"]), "1 work");
    let saved = p.root.join("saved-before-land/x.bin");
    assert_eq!(fs::read_to_string(saved).unwrap(), "X work\n");
}

#[test]
fn staged_filter_new_in_the_worktree_does_not_loop() {
    newly_filtered(false);
}

#[test]
fn staged_filter_new_in_the_index_does_not_loop() {
    newly_filtered(true);
}

fn staged_crlf_with_lf_checkout(input: bool) {
    let case = Case::new(AGENT_NEW);
    let p = &case.project;
    if input {
        p.settings("[core]\n autocrlf = input\n");
    } else {
        p.write(".git/info/attributes", "*.txt text eol=lf\n");
    }
    p.write("folder/one.txt", "one\r\ntwo\r\n");
    p.must(&p.owner, &["add", "folder/one.txt"]);
    assert_eq!(p.must(&p.owner, &["show", ":folder/one.txt"]), "one\ntwo");
    let said = case.refused(&[STAGED, "git stash push"]);
    assert!(!said.contains("saved-before-land"), "{said}");
    let (_, stash) = follow(&case, said);
    assert!(bring_back(&case, &stash));
    assert_eq!(case.content("folder/one.txt"), "one\ntwo\n");
}

#[test]
fn staged_crlf_with_autocrlf_input_is_no_edit() {
    staged_crlf_with_lf_checkout(true);
}

#[test]
fn staged_crlf_with_eol_lf_is_no_edit() {
    staged_crlf_with_lf_checkout(false);
}

/// Git writes this file in another encoding than it stores, and no filter has a part in that.
#[test]
fn a_staged_file_in_another_encoding_is_no_edit() {
    let wide = |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
    for flag in [None, Some("--assume-unchanged"), Some("--skip-worktree")] {
        let case = Case::new(AGENT_NEW);
        let p = &case.project;
        let attributes = "folder/one.txt text working-tree-encoding=UTF-16LE\n";
        p.write(".git/info/attributes", attributes);
        fs::write(case.owner("folder/one.txt"), wide("mine\n")).unwrap();
        p.must(&p.owner, &["add", "folder/one.txt"]);
        assert_eq!(p.must(&p.owner, &["show", ":folder/one.txt"]), "mine");
        if let Some(flag) = flag {
            hide(p, flag);
        }
        let said = case.refused(&[STAGED, "git stash push"]);
        assert!(!said.contains("saved-before-land"), "{said}");
        let (_, stash) = follow(&case, said);
        assert_eq!(moved(&case), 0);
        assert!(bring_back(&case, &stash));
        let back = fs::read(case.owner("folder/one.txt")).unwrap();
        assert_eq!(back, wide("mine\n"));
    }
}

#[test]
fn crlf_is_still_an_edit_when_git_keeps_the_line_endings() {
    let case = Case::new(AGENT_NEW);
    let p = &case.project;
    p.settings("[core]\n autocrlf = input\n");
    p.write(".git/info/attributes", "*.txt -text\n");
    p.write("folder/one.txt", "one\ntwo\n");
    p.must(&p.owner, &["add", "folder/one.txt"]);
    hide(p, "--assume-unchanged");
    p.write("folder/one.txt", "one\r\ntwo\r\n");
    assert_eq!(
        p.must(&p.owner, &["status", "--porcelain"]),
        "M  folder/one.txt"
    );
    let said = case.refused(&[OVERLOOKED]);
    assert!(!said.contains("git stash push"), "{said}");
}

#[test]
fn staged_mode_ignored_by_git_is_no_content_edit() {
    let case = Case::new(AGENT_NEW);
    let p = &case.project;
    p.settings("[core]\n fileMode = false\n");
    p.write("folder/one.txt", "mine\n");
    fs::set_permissions(case.owner("folder/one.txt"), Permissions::from_mode(0o755)).unwrap();
    p.must(&p.owner, &["add", "folder/one.txt"]);
    assert!(
        p.must(&p.owner, &["ls-files", "-s", "folder/one.txt"])
            .starts_with("100644 ")
    );
    let said = case.refused(&[STAGED, "git stash push"]);
    let (_, stash) = follow(&case, said);
    assert!(bring_back(&case, &stash));
    assert_eq!(case.content("folder/one.txt"), "mine\n");
}

/// FAT, exFAT and some other disks give every file the same right to run.
#[test]
fn a_right_to_run_in_the_way_is_named_with_the_disk() {
    const DISK: &str = "If this disk keeps no Linux rights (FAT, exFAT, some NTFS and network \
        disks), `land` cannot change such a file there; keep the project on a Linux disk.";
    const SEEN: &str = "\"folder/one.txt\": changed here";
    for (told_to_overlook, content, right, reason, named) in [
        (false, "1\n2\n3\n", true, SEEN, true),
        (false, "mine\n", true, SEEN, false),
        (false, "mine\n", false, SEEN, false),
        (true, "1\n2\n3\n", true, OVERLOOKED, true),
        (true, "mine\n", true, SEEN, true),
    ] {
        let case = Case::new(|a| {
            put(a, "folder/one.txt", "agent\n");
            put(a, "new.private", "agent\n");
        });
        let p = &case.project;
        if told_to_overlook {
            p.settings("[core]\n fileMode = false\n");
        }
        p.write("folder/one.txt", content);
        let mode = Permissions::from_mode(if right { 0o755 } else { 0o644 });
        fs::set_permissions(case.owner("folder/one.txt"), mode).unwrap();
        // Another file in the way does not take the sentence away.
        p.write("new.private", "mine\n");
        let said = case.refused(&[reason, "\"new.private\": Git cannot put this aside."]);
        assert_eq!(said.contains(DISK), named, "{content:?} {right}: {said}");
    }
}

#[test]
fn ignoring_the_staged_mode_still_checks_the_content() {
    let case = Case::new(AGENT_NEW);
    case.project.settings("[core]\n fileMode = false\n");
    fs::set_permissions(case.owner("folder/one.txt"), Permissions::from_mode(0o755)).unwrap();
    stage_then_edit(&case, None, false);
    let said = case.refused(&[OVERLOOKED]);
    assert!(!said.contains("git stash push"), "{said}");
}

#[test]
fn normalizing_line_endings_cannot_hide_an_edit_inside_id() {
    let case = Case::new(AGENT_NEW);
    let p = &case.project;
    p.write(".git/info/attributes", "number.txt ident text eol=lf\n");
    p.write("number.txt", "$Id: the owner's note $\r\nstaged\r\n");
    p.must(&p.owner, &["add", "number.txt"]);
    assert_eq!(p.must(&p.owner, &["show", ":number.txt"]), "$Id$\nstaged");
    assert_eq!(
        p.must(&p.owner, &["status", "--porcelain"]),
        "M  number.txt"
    );
    let said = case.refused(&["\"number.txt\": not as Git has it"]);
    assert!(!said.contains("git stash push"), "{said}");
}

// ------------------------------------------------------------------ what is in the way

/// Name, what the agent commits, what the owner has, the thing that a careless landing destroys,
/// and the reason of the refusal.
type Obstacle = (
    &'static str,
    fn(&Path),
    fn(&TrapProject),
    &'static str,
    &'static str,
);

fn folder_becomes_link(p: &TrapProject) {
    fs::rename(p.owner.join("folder"), p.root.join("outside")).unwrap();
    symlink(p.root.join("outside"), p.owner.join("folder")).unwrap();
}

fn hide(p: &TrapProject, how: &str) {
    p.must(&p.owner, &["update-index", how, "folder/one.txt"]);
}

const CHANGED: &str = "\"folder/one.txt\": changed here";
const STAGED: &str = "\"folder/one.txt\": staged";
const OVERLOOKED: &str = "\"folder/one.txt\": not as Git has it, and Git does not see \
    that. Move it away by hand.";
/// All that `land` names: one staged repository.
const STAGED_REPOSITORY: &str = "overwrite them:\n  \"nested\": a staged repository. Run `git --literal-pathspecs \
    restore --staged -- NAME` for it first.\nNothing";
const NOT_STAGED_REPOSITORY: &str = "\"nested\": Git cannot put this aside. Move it away by hand.";
const AGENT_NESTED: fn(&Path) = |a| put(a, "nested/new.txt", "agent\n");

const OBSTACLES: &[Obstacle] = &[
    (
        "changed file",
        AGENT_FILE,
        |p| p.write("folder/one.txt", "owner\n"),
        "folder/one.txt",
        CHANGED,
    ),
    (
        "changed file, staged",
        AGENT_FILE,
        |p| {
            p.write("folder/one.txt", "owner\n");
            p.must(&p.owner, &["add", "folder/one.txt"]);
        },
        "folder/one.txt",
        STAGED,
    ),
    (
        "change that is only staged",
        AGENT_FILE,
        |p| {
            p.write("folder/one.txt", "owner\n");
            p.must(&p.owner, &["add", "folder/one.txt"]);
            p.write("folder/one.txt", "1\n2\n3\n");
        },
        "staged folder/one.txt",
        STAGED,
    ),
    (
        "changed file that the agent deletes",
        AGENT_DELETES,
        |p| p.write("folder/one.txt", "owner\n"),
        "folder/one.txt",
        CHANGED,
    ),
    (
        "changed rights",
        AGENT_FILE,
        |p| {
            let mode = Permissions::from_mode(0o755);
            fs::set_permissions(p.owner.join("folder/one.txt"), mode).unwrap();
        },
        "folder/one.txt",
        CHANGED,
    ),
    (
        "changed rights that Git was told to overlook",
        AGENT_FILE,
        |p| {
            hide(p, "--assume-unchanged");
            let mode = Permissions::from_mode(0o755);
            fs::set_permissions(p.owner.join("folder/one.txt"), mode).unwrap();
        },
        "folder/one.txt",
        OVERLOOKED,
    ),
    (
        "new file with the same name",
        |a| put(a, "new.txt", "agent\n"),
        |p| p.write("new.txt", "owner\n"),
        "new.txt",
        "\"new.txt\": a new file",
    ),
    (
        "new file, announced",
        |a| put(a, "new.txt", "agent\n"),
        |p| {
            p.write("new.txt", "owner\n");
            p.must(&p.owner, &["add", "-N", "new.txt"]);
        },
        "new.txt",
        "\"new.txt\": staged",
    ),
    (
        "ignored file with the same name",
        AGENT_NEW,
        |p| p.write("new.private", "owner\n"),
        "new.private",
        "\"new.private\": Git cannot put this aside. Move it away by hand.",
    ),
    (
        "ignored file where a folder comes",
        AGENT_NEW_FOLDER,
        |p| p.write("new.private", "owner\n"),
        "new.private",
        "\"new.private\": Git cannot put this aside. Move it away by hand.",
    ),
    (
        "ignored folder where a file comes",
        AGENT_NEW,
        |p| put(&p.owner, "new.private/file", "owner\n"),
        "new.private/file",
        "\"new.private/file\": Git cannot put this aside. Move it away by hand.",
    ),
    (
        "ignored file in a folder that becomes a file",
        AGENT_FOLDER_TO_FILE,
        |p| p.write("folder/key.private", "owner\n"),
        "folder/key.private",
        "\"folder/key.private\": Git cannot put this aside. Move it away by hand.",
    ),
    (
        "ignored file in a folder that becomes a link",
        AGENT_FOLDER_TO_LINK,
        |p| p.write("folder/key.private", "owner\n"),
        "folder/key.private",
        "\"folder/key.private\": Git cannot put this aside. Move it away by hand.",
    ),
    (
        "new file in a folder that becomes a file",
        AGENT_FOLDER_TO_FILE,
        |p| p.write("folder/new.txt", "owner\n"),
        "folder/new.txt",
        "\"folder/new.txt\": a new file",
    ),
    (
        "repository in a folder that becomes a file",
        AGENT_FOLDER_TO_FILE,
        |p| {
            p.must(&p.owner, &["init", "-q", "folder/mine"]);
            p.write("folder/mine/file", "owner\n");
        },
        "folder/mine/file",
        "\"folder/mine\": Git cannot put this aside. Move it away by hand.",
    ),
    (
        "repository where a file comes",
        AGENT_NEW,
        |p| {
            p.must(&p.owner, &["init", "-q", "new.private"]);
            p.write("new.private/file", "owner\n");
        },
        "new.private/file",
        "\"new.private\": Git cannot put this aside. Move it away by hand.",
    ),
    (
        "deleted file",
        AGENT_FILE,
        |p| fs::remove_file(p.owner.join("folder/one.txt")).unwrap(),
        "folder/one.txt",
        "\"folder/one.txt\": deleted here",
    ),
    (
        "deleted file that Git was told to overlook",
        AGENT_FILE,
        |p| {
            hide(p, "--assume-unchanged");
            fs::remove_file(p.owner.join("folder/one.txt")).unwrap();
        },
        "folder/one.txt",
        OVERLOOKED,
    ),
    (
        "link in the place of a folder",
        AGENT_FILE,
        folder_becomes_link,
        "folder",
        "\"folder\": Git cannot put this aside. Move it away by hand.\n  \"folder/one.txt\": deleted here",
    ),
    (
        "link in the place of a folder, overlooked",
        AGENT_FILE,
        |p| {
            hide(p, "--skip-worktree");
            folder_becomes_link(p);
        },
        "folder",
        OVERLOOKED,
    ),
    (
        "new file behind a link",
        |a| put(a, "folder/new.txt", "agent\n"),
        folder_becomes_link,
        "folder",
        "\"folder\": Git cannot put this aside. Move it away by hand.",
    ),
    (
        "ignored link where a folder comes",
        AGENT_NEW_FOLDER,
        |p| {
            fs::create_dir(p.root.join("outside")).unwrap();
            symlink("../outside", p.owner.join("new.private")).unwrap();
        },
        "new.private",
        "\"new.private\": Git cannot put this aside. Move it away by hand.",
    ),
    (
        "link in the place of a file",
        AGENT_FILE,
        |p| {
            hide(p, "--assume-unchanged");
            fs::remove_file(p.owner.join("folder/one.txt")).unwrap();
            symlink("two.txt", p.owner.join("folder/one.txt")).unwrap();
        },
        "folder/one.txt",
        OVERLOOKED,
    ),
    (
        "edit hidden with assume-unchanged",
        AGENT_FILE,
        |p| {
            hide(p, "--assume-unchanged");
            p.write("folder/one.txt", "owner\n");
        },
        "folder/one.txt",
        OVERLOOKED,
    ),
    (
        "hidden file that the owner has cut off at a line break",
        AGENT_FILE,
        |p| {
            hide(p, "--assume-unchanged");
            p.write("folder/one.txt", "1\n2");
        },
        "folder/one.txt",
        OVERLOOKED,
    ),
    (
        "two hidden files, and only the first one is cut off",
        |a| {
            put(a, "folder/one.txt", "agent\n");
            put(a, "number.txt", "agent\n");
        },
        |p| {
            hide(p, "--assume-unchanged");
            p.settings("[core]\n autocrlf = true\n");
            p.write("folder/one.txt", "1\r\n2\r");
            p.write("number.txt", "$Id$\r\n1\r\n");
            p.must(&p.owner, &["add", "number.txt"]);
        },
        "folder/one.txt",
        "overwrite them:\n  \"folder/one.txt\": not as Git has it, and Git does not see \
         that. Move it away by hand.\nNothing",
    ),
    (
        "edit hidden with skip-worktree, and the agent deletes the file",
        AGENT_DELETES,
        |p| {
            hide(p, "--skip-worktree");
            p.write("folder/one.txt", "owner\n");
        },
        "folder/one.txt",
        OVERLOOKED,
    ),
    (
        "edit with the old size and time",
        AGENT_FILE,
        |p| {
            for setting in ["checkStat = minimal", "trustctime = false"] {
                p.settings(&format!("[core]\n {setting}\n"));
            }
            edit_in_place(p, "folder/one.txt", Duration::ZERO);
        },
        "folder/one.txt",
        OVERLOOKED,
    ),
    // Sandyard's own Git sees these, because it does not follow these settings. The owner's Git does
    // not, so its stash has nothing to save, or destroys them.
    (
        "edit with the old size and time, in another second",
        AGENT_FILE,
        |p| {
            p.settings("[core]\n trustctime = false\n");
            edit_in_place(p, "folder/one.txt", ANOTHER_SECOND);
        },
        "folder/one.txt",
        OVERLOOKED,
    ),
    (
        "changed rights that the settings overlook",
        AGENT_FILE,
        |p| {
            p.settings("[core]\n fileMode = false\n");
            let mode = Permissions::from_mode(0o755);
            fs::set_permissions(p.owner.join("folder/one.txt"), mode).unwrap();
        },
        "folder/one.txt",
        OVERLOOKED,
    ),
    (
        "staged file with a later edit that Git overlooks",
        AGENT_FILE,
        |p| {
            p.settings("[core]\n trustctime = false\n");
            p.write("folder/one.txt", "8\n2\n3\n");
            p.must(&p.owner, &["add", "folder/one.txt"]);
            edit_in_place(p, "folder/one.txt", ANOTHER_SECOND);
        },
        "folder/one.txt",
        OVERLOOKED,
    ),
    (
        "staged file that the commits do not touch, with a later edit that Git overlooks",
        AGENT_FILE,
        |p| {
            p.settings("[core]\n trustctime = false\n");
            p.write("number.txt", "8\n2\n3\n");
            p.must(&p.owner, &["add", "number.txt"]);
            edit_in_place(p, "number.txt", ANOTHER_SECOND);
        },
        "number.txt",
        "\"number.txt\": not as Git has it, and Git does not see that. Move it away by \
         hand.",
    ),
    (
        "edit between the signs that Git fills in itself",
        |a| put(a, "number.txt", "$Id$\nagent\n"),
        |p| {
            p.write(".git/info/attributes", "number.txt ident\n");
            fs::remove_file(p.owner.join("number.txt")).unwrap();
            p.must(&p.owner, &["checkout", "-q", "number.txt"]);
            let note = format!("$Id: {:<40} $\n1\n", "the owner's note");
            p.write("number.txt", &note);
            assert_eq!(p.must(&p.owner, &["diff", "--name-only"]), "");
        },
        "number.txt",
        "\"number.txt\": not as Git has it",
    ),
    // Nothing may be staged, also in files that the commits do not touch.
    (
        "staged change in another file",
        AGENT_FILE,
        |p| {
            p.write("Letter.txt", "owner\n");
            p.must(&p.owner, &["add", "Letter.txt"]);
        },
        "Letter.txt",
        "\"Letter.txt\": staged",
    ),
    (
        "what a pick without a commit leaves",
        AGENT_FILE,
        |p| pick(p, &["picked.txt"]),
        "picked.txt",
        "\"picked.txt\": staged",
    ),
    (
        "conflict",
        AGENT_FILE,
        |p| pick(p, &["folder/one.txt", "folder/one.txt"]),
        "folder/one.txt",
        "\"folder/one.txt\": in conflict. Solve this first.",
    ),
    (
        "conflict in another file",
        AGENT_FILE,
        |p| pick(p, &["Letter.txt", "Letter.txt"]),
        "Letter.txt",
        "\"Letter.txt\": in conflict. Solve this first.",
    ),
    (
        "staged repository above a new file",
        AGENT_NESTED,
        |p| {
            own_repository(p, "nested");
            p.must(&p.owner, &["add", "nested"]);
        },
        "nested/new.txt",
        STAGED_REPOSITORY,
    ),
    (
        "staged repository in another place",
        AGENT_FILE,
        |p| {
            own_repository(p, "nested");
            p.must(&p.owner, &["add", "nested"]);
        },
        "staged nested",
        STAGED_REPOSITORY,
    ),
    (
        "staged submodule above a new file",
        AGENT_NESTED,
        |p| submodule(p, "nested"),
        "nested/new.txt",
        "\"nested\": a staged repository. Run",
    ),
    (
        "staged submodule in a folder that becomes a link",
        AGENT_FOLDER_TO_LINK,
        |p| {
            submodule(p, "folder/mine");
            p.write("folder/mine/file", "not committed\n");
        },
        "folder/mine/file",
        "\"folder/mine\": a staged repository. Run",
    ),
    (
        "repository above a new file",
        AGENT_NESTED,
        |p| own_repository(p, "nested"),
        "nested/new.txt",
        NOT_STAGED_REPOSITORY,
    ),
    (
        "repository around files of the project",
        |a| put(a, "folder/new.txt", "agent\n"),
        |p| {
            p.must(&p.owner, &["init", "-q", "folder"]);
        },
        "folder/new.txt",
        "\"folder\": Git cannot put this aside. Move it away by hand.",
    ),
    // The stash would put a file or a folder of the project back, and delete what is there instead.
    (
        "ignored file in a folder in the place of a file",
        AGENT_FILE,
        |p| key_instead_of(p, "folder/one.txt"),
        "folder/one.txt/key.private",
        "\"folder/one.txt\": Git cannot put this aside. Move it away by hand.\nNothing",
    ),
    (
        "ignored file in a folder in the place of a file that is no longer tracked",
        AGENT_FILE,
        |p| {
            p.must(&p.owner, &["rm", "-q", "--cached", "folder/one.txt"]);
            key_instead_of(p, "folder/one.txt");
        },
        "folder/one.txt/key.private",
        "\"folder/one.txt\": Git cannot put this aside. Move it away by hand.\nNothing",
    ),
    (
        "ignored file in a folder in the place of another file",
        AGENT_FILE,
        |p| {
            p.write("folder/one.txt", "owner\n");
            key_instead_of(p, "number.txt");
        },
        "number.txt/key.private",
        "\"number.txt\": Git cannot put this aside. Move it away by hand.\n  \"folder/one.txt\": changed",
    ),
    (
        "ignored file in a folder in the place of a new file that is staged",
        AGENT_FILE,
        |p| {
            p.write("new.txt", "staged\n");
            p.must(&p.owner, &["add", "new.txt"]);
            key_instead_of(p, "new.txt");
        },
        "staged new.txt",
        "\"new.txt\": Git cannot put this aside. Move it away by hand.\nNothing",
    ),
    (
        "ignored file in a folder in the place of a new file, announced",
        AGENT_FILE,
        |p| {
            p.write("new.txt", "mine\n");
            p.must(&p.owner, &["add", "-N", "new.txt"]);
            key_instead_of(p, "new.txt");
        },
        "staged new.txt",
        "\"new.txt\": Git cannot put this aside. Move it away by hand.\nNothing",
    ),
    (
        "ignored file in the place of a folder with a new file that is staged",
        AGENT_FILE,
        |p| {
            put(&p.owner, "new/file", "staged\n");
            p.must(&p.owner, &["add", "new/file"]);
            fs::remove_dir_all(p.owner.join("new")).unwrap();
            p.write("new", "owner\n");
            p.write(".git/info/exclude", "new\n");
        },
        "staged new/file",
        "\"new\": Git cannot put this aside. Move it away by hand.\n  \"new/file\": staged\nNothing",
    ),
    (
        "ignored file in the place of a folder",
        AGENT_FILE,
        |p| {
            fs::remove_dir_all(p.owner.join("folder")).unwrap();
            p.write("folder", "owner\n");
            p.write(".git/info/exclude", "folder\n");
        },
        "folder",
        "\"folder\": Git cannot put this aside. Move it away by hand.",
    ),
    (
        "staged repository in the place of a file",
        AGENT_FILE,
        |p| {
            fs::remove_file(p.owner.join("folder/one.txt")).unwrap();
            own_repository(p, "folder/one.txt");
            p.must(&p.owner, &["add", "folder/one.txt"]);
        },
        "folder/one.txt/file",
        "\"folder/one.txt\": a staged repository. Run `git --literal-pathspecs restore --staged -- NAME` for it first. Git \
         cannot put this aside. Move it away by hand.",
    ),
    (
        "link in the place of another folder",
        |a| put(a, "Letter.txt", "agent\n"),
        |p| {
            folder_becomes_link(p);
            p.write("Letter.txt", "owner\n");
        },
        "Letter.txt",
        "\"folder\": Git cannot put this aside. Move it away by hand.\n  \"Letter.txt\": changed",
    ),
    // `git status` is silent about all of these.
    (
        "pipe where a file comes",
        AGENT_NEW,
        |p| pipe(&p.owner.join("new.private")),
        "new.private",
        "\"new.private\": Git cannot put this aside. Move it away by hand.",
    ),
    (
        "pipe where a folder comes",
        AGENT_NEW_FOLDER,
        |p| pipe(&p.owner.join("new.private")),
        "new.private",
        "\"new.private\": Git cannot put this aside. Move it away by hand.",
    ),
    (
        "pipe in a folder that becomes a file",
        AGENT_FOLDER_TO_FILE,
        |p| pipe(&p.owner.join("folder/pipe")),
        "folder/pipe",
        "\"folder/pipe\": Git cannot put this aside. Move it away by hand.",
    ),
    (
        "empty folder where a file comes",
        AGENT_NEW,
        |p| fs::create_dir(p.owner.join("new.private")).unwrap(),
        "new.private",
        "\"new.private\": Git cannot put this aside. Move it away by hand.",
    ),
    (
        "empty folder in a folder that becomes a file",
        AGENT_FOLDER_TO_FILE,
        |p| fs::create_dir_all(p.owner.join("folder/deep/empty")).unwrap(),
        "folder/deep/empty",
        "\"folder/deep/empty\": Git cannot put this aside. Move it away by hand.",
    ),
];

/// The owner has an ignored file in a folder, and the folder where the project has a file.
fn key_instead_of(p: &TrapProject, name: &str) {
    fs::remove_file(p.owner.join(name)).unwrap();
    put(&p.owner, &format!("{name}/key.private"), "owner\n");
}

/// Takes over the last of these changes without a commit. The same file twice makes a conflict.
fn pick(p: &TrapProject, names: &[&str]) {
    p.must(&p.owner, &["checkout", "-q", "-b", "side"]);
    for (number, name) in names.iter().enumerate() {
        p.write(name, &format!("side {number}\n"));
        p.commit(&p.owner, "side");
    }
    p.must(&p.owner, &["checkout", "-q", "main"]);
    let mut pick = p.plain(&p.owner);
    let picked = run(pick.args(["cherry-pick", "--no-commit", "side"]));
    assert_eq!(picked.status.success(), names.len() == 1, "{picked:?}");
    assert!(!p.owner.join(".git/CHERRY_PICK_HEAD").exists());
}

/// A submodule of the owner that is only staged, and that the settings hide.
fn submodule(p: &TrapProject, name: &str) {
    own_repository(p, "../origin");
    let add = "-c protocol.file.allow=always submodule -q add ../origin";
    let add = add.split(' ').chain([name]);
    p.must(&p.owner, &add.collect::<Vec<_>>());
    let ignore = format!("submodule.{name}.ignore");
    p.must(&p.owner, &["config", "-f", ".gitmodules", &ignore, "all"]);
    p.must(&p.owner, &["add", ".gitmodules"]);
}

/// A repository of the owner with one commit.
fn own_repository(p: &TrapProject, name: &str) {
    let folder = p.owner.join(name);
    put(&folder, "file", "committed\n");
    p.must(&folder, &["init", "-q"]);
    p.commit(&folder, "mine");
}

fn pipe(path: &Path) {
    run(Command::new("/usr/bin/mkfifo").arg(path));
    assert!(path.symlink_metadata().is_ok());
}

/// Git compares the time of the last change to a file's data or rights in whole seconds.
const ANOTHER_SECOND: Duration = Duration::from_millis(1100);

/// Changes a file after this time, so that its size and its time stay the same.
fn edit_in_place(p: &TrapProject, name: &str, after: Duration) {
    let path = p.owner.join(name);
    let old = UNIX_EPOCH + Duration::from_secs(1_600_000_000);
    let set_time = || {
        let file = File::options().write(true).open(&path).unwrap();
        file.set_modified(old).unwrap();
    };
    set_time();
    // Git has to note the time in its index. This fails when it cannot write the index, and
    // `git status` would leave the index as it is without a word.
    p.must(&p.owner, &["update-index", "--refresh"]);
    std::thread::sleep(after);
    fs::write(&path, "9\n2\n3\n").unwrap();
    set_time();
    // With `trustctime = false` Git does not see this edit.
    assert_eq!(
        p.must(&p.owner, &["diff", "--name-only"]),
        "",
        "Git sees it"
    );
}

/// One thing of the owner, in the folder or staged.
fn thing(p: &TrapProject, name: &str) -> String {
    if let Some(name) = name.strip_prefix("staged ") {
        return p.must(&p.owner, &["ls-files", "-s", "--", name]);
    }
    let path = p.owner.join(name);
    match path.symlink_metadata() {
        Err(error) => format!("nothing: {}", error.kind()),
        Ok(info) if info.is_file() => {
            format!("{:o} {}", info.mode(), fs::read_to_string(path).unwrap())
        }
        Ok(info) => format!("{:?}", info.file_type()),
    }
}

/// Each obstacle has a project of its own, so four can go at the same time.
fn each_obstacle(test: impl Fn(&Obstacle) + Sync) {
    let part = OBSTACLES.len().div_ceil(4);
    std::thread::scope(|threads| {
        for part in OBSTACLES.chunks(part) {
            threads.spawn(|| part.iter().for_each(&test));
        }
    });
}

#[test]
fn everything_in_the_way_is_kept_and_named() {
    each_obstacle(|(name, agent, owner, lost, reason)| {
        println!("{name}");
        // Control 1: the same commit lands when nothing is in the way.
        let case = Case::new(agent);
        case.lands();

        let case = Case::new(agent);
        owner(&case.project);
        case.refused(&["or the commits would overwrite them", reason]);

        // Control 2: a careless command succeeds, and destroys exactly this thing.
        let project = &case.project;
        let mine = thing(project, lost);
        let receiving = case.layout.review_repo_dir.to_str().unwrap();
        let mut fetch = project.plain(&project.owner);
        let fetch = run(fetch.args(["fetch", "-q", receiving, &case.tip()]));
        assert!(fetch.status.success(), "{name}: {fetch:?}");
        for flag in ["--no-skip-worktree", "--no-assume-unchanged"] {
            let mut show = project.plain(&project.owner);
            run(show.args(["update-index", flag, "folder/one.txt"]));
        }
        let mut reset = project.plain(&project.owner);
        let reset = run(reset.args(["reset", "-q", "--hard", &case.tip()]));
        assert!(reset.status.success(), "{name}: {reset:?}");
        assert_ne!(mine, thing(project, lost), "{name}");
    });
}

/// Everything that the owner still has: in the folder, moved away, staged, or in a commit or stash.
/// Line ends count as equal, because Git converts them when its settings say so.
fn kept(p: &TrapProject) -> BTreeSet<String> {
    let files = Snapshot::of(&p.root).0.into_iter();
    let files = files.filter(|(path, _)| !path.starts_with(p.owner.join(".git")));
    let mut texts: BTreeSet<_> = files.map(|(_, (_, _, text))| text).collect();
    // `--all` knows only the newest stash.
    let stashes = p.must(&p.owner, &["stash", "list", "--format=%H"]);
    let objects = ["rev-list", "--objects", "--all"];
    let objects: Vec<_> = objects.into_iter().chain(stashes.lines()).collect();
    let objects = p.must(&p.owner, &objects);
    let staged = p.must(&p.owner, &["ls-files", "-s"]);
    let staged = staged.lines().filter(|line| line.starts_with("1"));
    let staged = staged.filter(|line| !line.starts_with("160000"));
    let staged = staged.map(|line| line.split(' ').nth(1).unwrap());
    let numbers: BTreeSet<_> = objects.lines().map(|l| &l[..40]).chain(staged).collect();
    for number in numbers {
        let mut show = p.plain(&p.owner);
        let text = run(show.args(["cat-file", "blob", number])).stdout;
        texts.insert(text);
    }
    let texts = texts
        .into_iter()
        .map(|t| String::from_utf8_lossy(&t).replace("\r\n", "\n"));
    texts.collect()
}

/// How many things the owner has moved away.
fn moved(case: &Case) -> usize {
    let moved = fs::read_dir(case.project.root.join("moved"));
    moved.unwrap().count()
}

/// The command of a message that begins like this, without `git`.
fn advice(said: &str, start: &str) -> Vec<String> {
    let mut commands = said.split('`').skip(1).step_by(2);
    let found = commands.find(|c| c.starts_with(start));
    let found = found.unwrap_or_else(|| panic!("no `{start}` in: {said}"));
    let words = found.split(' ').skip(1);
    words.map(|word| word.replace('\'', "")).collect()
}

/// Follows the advice of a refusal word by word, until `land` succeeds. Returns its answer, and the
/// last message that names the stash. The commands come from the message, so a test fails when they
/// are no longer there, and each has the result that the message promises.
fn follow(case: &Case, said: String) -> (String, String) {
    follow_with(case, said, || case.land())
}

fn follow_with(case: &Case, mut said: String, land: impl Fn() -> Output) -> (String, String) {
    let (p, owner) = (&case.project, &case.project.owner);
    let for_file = |said: &str, start: &str, name: &str| {
        let mut words = advice(said, start);
        *words.last_mut().unwrap() = name.into();
        let output = case.git(&words);
        assert!(output.status.success(), "{words:?}: {output:?}");
    };
    fs::create_dir_all(p.root.join("moved")).unwrap();
    let mut with_stash = String::new();
    for _ in 0..3 {
        let names = said.lines().filter_map(|line| line.strip_prefix("  \""));
        let names: Vec<_> = names.filter_map(|l| l.split_once("\": ")).collect();
        let has = |test: &dyn Fn(&str) -> bool| names.iter().any(|(_, reason)| test(reason));
        // Each part is there exactly when a line needs it. A list that is cut off has the steps first.
        let by_hand = has(&|r| r.ends_with("Move it away by hand."));
        let do_first = "Where it says `Move it away by hand`, do that first.";
        assert_eq!(said.contains(do_first), by_hand, "{said}");
        let unseen = has(&|r| r.contains("Git does not see that"));
        assert_eq!(
            said.contains("git --literal-pathspecs restore --ignore"),
            unseen,
            "{said}"
        );
        // The stash is there exactly when nothing has a step of its own.
        let steps = has(&|r| r.ends_with('.'));
        assert_eq!(said.contains("stash"), !steps, "{said}");
        let staged = !steps && has(&|r| r == "staged");
        assert!(staged || !said.contains("only staged"), "{said}");
        for (name, reason) in &names {
            let path = owner.join(name);
            // It can lie in something that has moved already.
            if reason.ends_with("Move it away by hand.") && path.symlink_metadata().is_ok() {
                let to = p.root.join(format!("moved/{}", moved(case)));
                fs::rename(&path, to).unwrap();
            }
            if reason.contains("Git does not see that") {
                for_file(&said, "git --literal-pathspecs restore --ignore", name);
                for_file(&said, "git update-index --no-skip-worktree", name);
                for_file(&said, "git update-index --no-assume-unchanged", name);
            } else if reason.starts_with("a staged repository") {
                for_file(reason, "git --literal-pathspecs restore --staged", name);
            } else if reason.starts_with("in conflict") {
                p.must(owner, &["add", name]);
            }
        }
        // Follow the backup commands before the first Git command, in every round.
        for command in said.split('`').skip(1).step_by(2) {
            if command.starts_with("mkdir ") || command.starts_with("cp ") {
                let mut words = command.split(' ');
                let status = Command::new(words.next().unwrap())
                    .args(words)
                    .current_dir(owner)
                    .status()
                    .unwrap();
                assert!(status.success(), "{command}");
            }
        }
        if !steps {
            for command in said.split('`').skip(1).step_by(2) {
                if command.starts_with("git update-index --no-")
                    || command.starts_with("git --literal-pathspecs add --sparse")
                {
                    let words: Vec<_> = command.split(' ').skip(1).map(Into::into).collect();
                    let output = case.git(&words);
                    assert!(output.status.success(), "{command}: {output:?}");
                }
            }
            let before = stashes(case).len();
            // Git says with a 1 that it has found an edit.
            let refresh = case.git(&advice(&said, "git update-index --really"));
            let found = text(&refresh.stdout).contains(": needs update");
            assert_eq!(refresh.status.code(), Some(found.into()), "{refresh:?}");
            assert!(said.contains("fine if the first command says `needs update`"));
            let push = advice(&said, "git stash push");
            let output = case.git(&push);
            assert!(output.status.success(), "{output:?}");
            // So what the next commands call the newest stash is this one.
            assert_eq!(stashes(case).len(), before + 1, "{output:?}");
            with_stash.clone_from(&said);
        } else {
            assert!(said.ends_with("Then run `sandyard land` again."), "{said}");
        }
        let output = land();
        if output.status.success() {
            return (text(&output.stdout), with_stash);
        }
        said = text(&output.stderr);
        println!("{said}\n");
    }
    panic!("no way out: {said}");
}

/// The numbers of all stashes, the newest one first.
fn stashes(case: &Case) -> Vec<String> {
    let list = ["stash", "list", "--format=%H"];
    let list = case.project.must(&case.project.owner, &list);
    list.lines().map(Into::into).collect()
}

/// `git stash apply` cannot bring all of these back, because the commits have the same files. It
/// brings back all others.
const CONFLICTS: &[&str] = &[
    "changed file",
    "changed file, staged",
    "staged file with a later edit that Git overlooks",
    "changed file that the agent deletes",
    "new file with the same name",
    "new file, announced",
    "new file in a folder that becomes a file",
    "deleted file",
    "link in the place of a folder",
    "conflict",
    // What was in the place of these has moved away, and the stash holds that the file is gone.
    "ignored file in a folder in the place of a file",
    "ignored file in a folder in the place of a file that is no longer tracked",
    "ignored file in a folder in the place of another file",
    "ignored file in the place of a folder",
    "staged repository in the place of a file",
    "link in the place of another folder",
];

/// The last step for an ordinary obstacle. Returns whether all came back.
fn bring_back(case: &Case, said: &str) -> bool {
    let output = case.git(&advice(said, "git stash apply"));
    if !output.status.success() {
        let said = text(&output.stdout) + &text(&output.stderr);
        let reasons = ["CONFLICT", "could not restore untracked files from stash"];
        assert!(reasons.iter().any(|r| said.contains(r)), "{said}");
    }
    output.status.success()
}

#[test]
fn the_advice_always_works_and_loses_nothing() {
    each_obstacle(|(name, agent, owner, _, _)| {
        println!("{name}");
        let case = Case::new(agent);
        // An older stash of the owner stays, and nothing takes it for the new one.
        case.project.write("Letter.txt", "older\n");
        case.project.must(&case.project.owner, &["stash", "push"]);
        let older = stashes(&case);
        owner(&case.project);
        let mine = kept(&case.project);
        let said = case.refused(&["or the commits would overwrite them"]);
        assert!(!said.contains("interrupted"), "{said}");
        let (_, said) = follow(&case, said);
        assert_eq!(case.head(), case.tip());
        let back = said.is_empty() || bring_back(&case, &said);
        assert_eq!(!back, CONFLICTS.contains(name));
        assert_eq!(stashes(&case).last(), older.last());
        assert_eq!(stashes(&case).len(), if said.is_empty() { 1 } else { 2 });
        let now = kept(&case.project);
        let lost: Vec<_> = mine.difference(&now).collect();
        assert!(lost.is_empty(), "{name}: {lost:?}");
    });
}

/// The list names only twenty, so the one that the stash would destroy can be behind them.
#[test]
fn nothing_names_the_stash_before_all_is_moved_by_hand() {
    let names: Vec<_> = (0..=20).map(|n| format!("a{n:02}.private")).collect();
    let case = Case::new(|a| {
        AGENT_FILE(a);
        names.iter().for_each(|name| put(a, name, "agent\n"));
    });
    let p = &case.project;
    names.iter().for_each(|name| p.write(name, "ignored\n"));
    key_instead_of(p, "number.txt");
    p.write("folder/one.txt", "my edit\n");
    let said = case.refused(&["\n  and 3 more"]);
    assert!(
        !said.contains("number.txt") && !said.contains("stash"),
        "{said}"
    );
    let (_, with_stash) = follow(&case, said);
    assert!(with_stash.contains(CHANGED), "{with_stash}");
    assert_eq!(moved(&case), 22);
    assert!(!bring_back(&case, &with_stash));
    let kept = kept(p);
    assert!(kept.contains("owner\n") && kept.contains("my edit\n"));
}

/// First the steps, also the one for a conflict, and then the stash.
#[test]
fn a_mixture_takes_two_rounds() {
    let case = Case::new(AGENT_FILE);
    let p = &case.project;
    pick(p, &["Letter.txt", "Letter.txt"]);
    p.write("folder/one.txt", "my edit\n");
    p.write("staged.txt", "my staged work\n");
    p.must(&p.owner, &["add", "staged.txt"]);
    key_instead_of(p, "number.txt");
    let mine = kept(p);
    let said = case.refused(&[
        "\"Letter.txt\": in conflict. Solve this first.",
        "\"number.txt\": Git cannot put this aside.",
        CHANGED,
        "\"staged.txt\": staged",
    ]);
    let (_, with_stash) = follow(&case, said);
    for line in [CHANGED, "\"Letter.txt\": staged", "\"staged.txt\": staged"] {
        assert!(with_stash.contains(line), "{with_stash}");
    }
    assert!(!bring_back(&case, &with_stash));
    let now = kept(p);
    let lost: Vec<_> = mine.difference(&now).collect();
    assert!(lost.is_empty(), "{lost:?}");
}

/// The usual case is short, and has nothing that is for other cases.
#[test]
fn a_file_that_both_have_changed_has_a_short_message() {
    let case = Case::new(AGENT_FILE);
    case.project.write("folder/one.txt", "owner\n");
    let short = "sandyard: refused: uncommitted-work
These are staged, or the commits would overwrite them:
  \"folder/one.txt\": changed here
Nothing was changed in your project.
Go to the top folder of your project. Put all changes aside and land. It is fine if the first \
command says `needs update`:
  `git update-index --really-refresh`
  `git stash push --include-untracked`
  `sandyard land`
Then bring your changes back:
  `git stash apply`
This can end in a conflict or stop at a file, because the commits may have the same files. The \
stash stays. If you use several worktrees, look at `git stash list` first: the stash is one for all of \
them.
For a single file, the first of these brings back a changed one, and the second a new one. They \
replace the file in the folder, which can be the agent's:
  `git --literal-pathspecs checkout stash@{0} -- FILE`
  `git --literal-pathspecs checkout 'stash@{0}^3' -- FILE`";
    assert_eq!(case.refused(&[]), short);
}

/// A submodule is a folder too, but the project has it there.
#[test]
fn a_submodule_of_the_project_is_not_in_the_way() {
    let case = Case::of(TrapProject::harmless, |p| {
        own_repository(p, "library");
        p.commit(&p.owner, "submodule");
    });
    case.agent(|a| put(a, "kept.txt", "agent\n"));
    case.diff();
    case.project.write("kept.txt", "owner\n");
    case.project.write("library/file", "owner\n");
    let said = case.refused(&["overwrite them:\n  \"kept.txt\": changed here\nNothing"]);
    follow(&case, said);
    assert_eq!(case.content("library/file"), "owner\n");
}

/// The stash makes a submodule and the folders above it again, and deletes what is there instead. Git
/// keeps that only when another changed name comes before it, so some of these come first.
#[test]
fn what_lies_in_the_place_of_a_submodule_or_above_it_is_not_lost() {
    for (submodule, place) in [
        ("a/mod", "a/mod"),
        ("a/mod", "a"),
        ("a/b/mod", "a/b/mod"),
        ("a/b/mod", "a/b"),
        ("lib/mod", "lib/mod"),
        ("lib/mod", "lib"),
    ] {
        for (is_link, key) in [(false, "KEY\n"), (true, "KEY")] {
            println!("{place} for {submodule}, a link: {is_link}");
            let case = Case::of(TrapProject::harmless, |p| {
                own_repository(p, submodule);
                p.commit(&p.owner, "submodule");
            });
            case.agent(|a| put(a, "kept.txt", "agent\n"));
            case.diff();
            let p = &case.project;
            fs::remove_dir_all(p.owner.join(place)).unwrap();
            p.write(".git/info/exclude", &format!("{place}\n"));
            match is_link {
                true => symlink(key, p.owner.join(place)).unwrap(),
                false => p.write(place, key),
            }
            p.write("kept.txt", "owner\n");
            let line = format!("\"{place}\": Git cannot put this aside. Move it away by hand.");
            let said = case.refused(&["\"kept.txt\": changed here"]);
            follow(&case, said.clone());
            assert_eq!(case.head(), case.tip());
            assert!(kept(p).contains(key), "lost: {said}");
            assert!(said.contains(&line), "{said}");
        }
    }
}

/// Such a folder is only in the way of the stash. A landing next to it leaves it alone.
#[test]
fn a_folder_in_the_place_of_another_file_is_no_obstacle_alone() {
    let case = Case::new(AGENT_FILE);
    key_instead_of(&case.project, "number.txt");
    case.lands();
    assert_eq!(case.content("number.txt/key.private"), "owner\n");
}

/// A stash destroys an edit that Git was told to overlook, also in a file that nobody asked about.
#[test]
fn the_advice_keeps_an_overlooked_edit_in_another_file() {
    let case = Case::new(AGENT_FILE);
    let overlook = ["update-index", "--assume-unchanged", "Letter.txt"];
    case.project.must(&case.project.owner, &overlook);
    case.project.write("Letter.txt", "owner\n");
    case.project.write("folder/one.txt", "mine\n");
    let said = case.refused(&[CHANGED]);
    assert!(!said.contains("Letter.txt"), "{said}");
    follow(&case, said.clone());
    assert!(!bring_back(&case, &said));
    assert_eq!(case.content("Letter.txt"), "owner\n");
}

/// Nothing is missing after the last step, whatever was staged.
#[test]
fn all_comes_back_after_a_staged_change_in_a_file_of_the_commits() {
    let case = Case::new(AGENT_FILE);
    let project = &case.project;
    project.write("folder/one.txt", "my staged work\n");
    project.must(&project.owner, &["add", "folder/one.txt"]);
    project.write("other.txt", "owner\n");
    project.write("folder/two.txt", "owner\n");
    let said = case.refused(&[STAGED, "can end in a conflict or stop at a file"]);
    follow(&case, said.clone());
    assert!(!bring_back(&case, &said));
    assert_eq!(case.content("other.txt"), "owner\n");
    assert_eq!(case.content("folder/two.txt"), "owner\n");
    let one = case.content("folder/one.txt");
    assert!(one.contains("agent\n") && one.contains("my staged work\n"));

    // Single files come out of the stash too, changed ones and new ones.
    take_out(
        &case,
        &said,
        "git --literal-pathspecs checkout stash@{0} --",
        "folder/one.txt",
    );
    assert_eq!(case.content("folder/one.txt"), "my staged work\n");
    fs::remove_file(case.owner("other.txt")).unwrap();
    take_out(
        &case,
        &said,
        "git --literal-pathspecs checkout 'stash@{0}^3' --",
        "other.txt",
    );
    assert_eq!(case.content("other.txt"), "owner\n");
    assert!(!said.contains("drop"), "{said}");
}

/// Takes one file out of the stash, as the message says.
fn take_out(case: &Case, said: &str, start: &str, name: &str) {
    let mut words = advice(said, start);
    *words.last_mut().unwrap() = name.into();
    let output = case.git(&words);
    assert!(output.status.success(), "{words:?}: {output:?}");
}

/// `pages/[id].js` is an ordinary name in many projects. For Git it is also a pattern that means
/// `pages/i.js`. The advice for the one file must leave the other one alone.
#[test]
fn the_advice_for_one_file_touches_no_file_that_its_name_matches() {
    const ONE: &str = "pages/[id].js";
    const OTHER: &str = "pages/i.js";
    let with_pages = |agent: fn(&Path)| {
        let case = Case::of(TrapProject::harmless, |p| {
            put(&p.owner, ONE, "1\n");
            put(&p.owner, OTHER, "1\n");
            p.commit(&p.owner, "pages");
        });
        case.agent(agent);
        case.diff();
        case
    };
    // Only this one lands, so no message names the edit of the other one.
    let mine = |case: &Case| {
        case.project.write(OTHER, "only here\n");
        let output = case.git(&["diff", "--cached", "--quiet", "--", OTHER].map(Into::into));
        assert!(output.status.success(), "it is staged: {output:?}");
    };
    let is_there = |case: &Case, said: &str| {
        assert_eq!(case.content(OTHER), "only here\n", "lost: {said}");
        assert_eq!(staged(case, OTHER), "1", "staged: {said}");
    };

    // An edit that Git does not see.
    let case = with_pages(|a| put(a, ONE, "agent\n"));
    let p = &case.project;
    p.must(&p.owner, &["update-index", "--assume-unchanged", ONE]);
    p.write(ONE, "owner\n");
    mine(&case);
    let said = case.refused(&["\"pages/[id].js\": not as Git has it"]);
    assert!(!said.contains(OTHER), "{said}");
    follow(&case, said.clone());
    is_there(&case, &said);
    assert_eq!(case.content(ONE), "agent\n");

    // A changed and a new file, taken out of the stash one by one.
    let case = with_pages(|a| put(a, ONE, "agent\n"));
    for (name, text) in [
        (ONE, "owner\n"),
        (OTHER, "older\n"),
        ("pages/[no].js", "new\n"),
        ("pages/n.js", "older\n"),
    ] {
        case.project.write(name, text);
    }
    let said = case.refused(&["\"pages/[id].js\": changed here"]);
    follow(&case, said.clone());
    mine(&case);
    case.project.write("pages/n.js", "only here\n");
    take_out(
        &case,
        &said,
        "git --literal-pathspecs checkout stash@{0} --",
        ONE,
    );
    assert_eq!(case.content(ONE), "owner\n");
    is_there(&case, &said);
    take_out(
        &case,
        &said,
        "git --literal-pathspecs checkout 'stash@{0}^3' --",
        "pages/[no].js",
    );
    assert_eq!(case.content("pages/[no].js"), "new\n");
    assert_eq!(case.content("pages/n.js"), "only here\n", "lost: {said}");

    // A file that is only announced has to be staged before the stash.
    let case = with_pages(AGENT_NEW);
    let p = &case.project;
    p.write("pages/[in].js", "owner\n");
    p.must(&p.owner, &["add", "-N", "--", "pages/[in].js"]);
    mine(&case);
    let said = case.refused(&["\"pages/[in].js\": staged"]);
    let add = said
        .split('`')
        .find(|part| part.contains(" add --sparse -- "));
    let words = add.expect(&said).split(' ').skip(1);
    let words: Vec<_> = words.map(|word| word.replace('\'', "")).collect();
    let output = case.git(&words);
    assert!(output.status.success(), "{words:?}: {output:?}");
    assert_eq!(staged(&case, "pages/[in].js"), "owner");
    is_there(&case, &said);

    // A staged repository beside a staged file.
    let case = with_pages(AGENT_NEW);
    let p = &case.project;
    own_repository(p, "pages/[id]");
    p.must(&p.owner, &["add", "pages/[id]"]);
    p.write("pages/i", "staged\n");
    p.must(&p.owner, &["add", "--", "pages/i"]);
    p.write("pages/i", "later\n");
    let said = case.refused(&["\"pages/[id]\": a staged repository."]);
    let line = said
        .lines()
        .find(|line| line.contains("a staged repository"));
    let command = line.unwrap().split('`').nth(1).unwrap();
    let mut words: Vec<_> = command.split(' ').skip(1).map(String::from).collect();
    *words.last_mut().unwrap() = "pages/[id]".into();
    let output = case.git(&words);
    assert!(output.status.success(), "{words:?}: {output:?}");
    let listed = p.must(&p.owner, &["ls-files"]);
    assert!(!listed.contains("pages/[id]\n"), "{listed}");
    assert_eq!(staged(&case, "pages/i"), "staged", "lost: {said}");
}

/// Copy the displayed name, with its quotes, into the printed command. In double quotes the
/// shell expands $lang to nothing, and Git would restore the owner's other file.
#[test]
fn the_shell_receives_the_whole_name_from_the_landing_refusal() {
    let long = format!("pages/{}/{}/file", "a".repeat(150), "b".repeat(150));
    for name in ["pages/i$lang.js", "pages/[id].js", "pages/a'b $c.js", &long] {
        let sibling = "pages/i.js";
        let case = Case::of(TrapProject::harmless, |p| {
            put(&p.owner, name, "base\n");
            put(&p.owner, sibling, "base\n");
            p.commit(&p.owner, "pages");
        });
        case.agent(|a| put(a, name, "agent\n"));
        case.diff();
        let p = &case.project;
        p.must(&p.owner, &["update-index", "--assume-unchanged", name]);
        p.write(name, "my edit\n");
        p.write(sibling, "only here\n");
        let said = case.refused(&["Git does not see that"]);
        let word = said.lines().find_map(|line| {
            let (word, _) = line.strip_prefix("  ")?.split_once(": not as Git has it")?;
            Some(word)
        });
        let restore = said
            .split('`')
            .find(|part| part.starts_with("git --literal-pathspecs restore --ignore"))
            .unwrap();
        let command = restore.replace("FILE", word.unwrap());
        fs::rename(case.owner(name), p.root.join("saved")).unwrap();
        let output = Command::new("bash")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &p.root)
            .envs(helpers_git::test_git::NO_AUTO_MAINTENANCE_ENV)
            .args(["-c", &command])
            .current_dir(&p.owner)
            .output()
            .unwrap();
        assert!(output.status.success(), "{command}: {output:?}");
        assert_eq!(case.content(sibling), "only here\n", "{said}");
        assert_eq!(case.content(name), "base\n", "{said}");
    }
}

/// The same for the steps after an interrupted landing of a file with a filter.
#[test]
fn the_steps_after_an_interruption_touch_no_file_that_the_name_matches() {
    let case = Case::of(TrapProject::harmless, |p| {
        converting_filter(p);
        // The other file has no filter.
        p.write(".gitattributes", "*.big filter=up\no.big -filter\n");
        p.write("[old].big", "1\n");
        p.write("o.big", "1\n");
        p.commit(&p.owner, "a name like a pattern");
    });
    let work = |name: &str, text: &str| {
        let (name, text) = (name.to_owned(), text.to_owned());
        case.agent(move |a| put(a, &name, &text));
        case.diff();
    };
    work("[old].big", "2\n");
    let interrupted = case.tip();
    work("[old].big", "1\n");
    let mut meta = case.meta();
    meta.landing_started = Some(interrupted);
    yards::write_copy_metadata(&case.layout.copy_meta_file, &meta).unwrap();
    case.project.write("[old].big", "2\n");
    case.project.write("o.big", "only here\n");
    let said = text(&case.land().stderr);
    let mut checkouts = 0;
    for command in said.split('`').skip(1).step_by(2) {
        if !command.contains(" checkout ") || !command.contains("[old].big") {
            continue;
        }
        checkouts += 1;
        let output = Command::new("bash")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &case.project.root)
            .envs(helpers_git::test_git::NO_AUTO_MAINTENANCE_ENV)
            .args(["-c", command])
            .current_dir(&case.project.owner)
            .output()
            .unwrap();
        assert!(output.status.success(), "{command}: {output:?}");
        assert_eq!(case.content("o.big"), "only here\n", "lost: {command}");
    }
    assert_eq!(checkouts, 2, "{said}");
}

/// Nobody can say what is in there, so it counts as something that stays.
#[test]
fn an_unreadable_folder_is_in_the_way() {
    for (agent, name) in [
        (AGENT_NEW, "new.private"),
        (AGENT_FOLDER_TO_FILE, "folder/closed"),
    ] {
        let case = Case::new(agent);
        put(&case.owner(name), "file", "owner\n");
        let mode = |mode| fs::set_permissions(case.owner(name), Permissions::from_mode(mode));
        mode(0).unwrap();
        let output = case.land();
        mode(0o755).unwrap();
        let said = text(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let named = format!("\"{name}\": Git cannot put this aside. Move it away by hand.");
        assert!(said.contains(&named) && said.contains(UNCHANGED), "{said}");
        assert_eq!(case.head(), case.base);
        assert_eq!(case.meta().landing_started, None);
        assert_eq!(case.content(&format!("{name}/file")), "owner\n");
    }
}

#[test]
fn a_sparse_checkout_is_refused_and_has_a_way_out() {
    let case = Case::new(AGENT_FILE);
    let git = |args: &[&str]| case.project.must(&case.project.owner, args);
    git(&["sparse-checkout", "set", "--no-cone", "/*", "!folder/"]);
    let way = "git sparse-checkout disable";
    case.refused(&[OVERLOOKED, &format!("\n  `{way}`\n")]);
    git(&way.split(' ').skip(1).collect::<Vec<_>>());
    case.lands();
}

/// On a disk that does not tell capital letters apart this would be the same file. Here it is not.
#[test]
fn many_names_are_listed_shortly_and_every_name_is_escaped() {
    let odd = "line\nbreak \x1b[2J \u{202e}\"quote";
    let case = Case::new(|a| {
        put(a, odd, "agent\n");
        for number in 0..30 {
            put(a, &format!("x{number:02}"), "agent\n");
        }
        put(a, "z.private", "agent\n");
    });
    case.project.write(odd, "owner\n");
    let only = r#"$'line\nbreak \x1b[2J \xe2\x80\xae\"quote': a new file"#;
    let said = case.refused(&[only]);
    assert!(!said.contains(['\x1b', '\u{202e}']));
    for number in 0..30 {
        case.project.write(&format!("x{number:02}"), "owner\n");
    }
    // What the owner must do by hand comes first, so it is never among the names left out.
    case.project.write("z.private", "owner\n");
    let said = case.refused(&[
        "overwrite them:\n  \"z.private\": Git cannot put this aside.",
        "\n  and 12 more",
    ]);
    assert_eq!(said.matches(": a new file").count(), 19);
    // The advice needs no list of names.
    follow(&case, said);
    assert_eq!(moved(&case), 1);
}

// ------------------------------------------------------------------ objects that are only borrowed

/// The agent commits a text that the owner's project has too, though nothing there points to it.
/// The receiving repository keeps it or leaves it out. `gone` says whether Git then cleans up.
fn borrowed(limit: &str, gone: bool) -> (Case, String) {
    let case = Case::of(TrapProject::harmless, |_| ());
    let owner = &case.project.owner;
    let text = case.project.object(owner, "blob", b"known text\n");
    case.agent(|a| {
        put(a, "a-first.txt", "agent\n");
        put(a, "known.txt", "known text\n");
    });
    let handover = receive(&case.project, &case.layout, limit);
    show_and_record(&case.layout.copy_meta_file, &handover, &mut vec![]).unwrap();
    if gone {
        case.project.must(owner, &["gc", "-q", "--prune=now"]);
        let mut ask = case.project.plain(owner);
        let there = run(ask.args(["cat-file", "-e", &text])).status.success();
        assert!(!there, "control: the cleanup takes it away");
    }
    (case, text)
}

#[test]
fn the_owner_has_every_object_after_the_landing() {
    for (limit, gone) in [("1", false), ("1", true), ("100", false)] {
        let (case, _) = borrowed(limit, gone);
        case.lands();
        // Nothing is left to borrow from, and no object of the commits was loose by accident.
        fs::remove_dir_all(&case.layout.review_repo_dir).unwrap();
        let git = |args: &[&str]| case.project.must(&case.project.owner, args);
        git(&["gc", "-q", "--prune=now"]);
        git(&["fsck", "--strict", "--no-dangling"]);
        git(&["rev-list", "--objects", "--quiet", "HEAD"]);
        assert_eq!(git(&["show", "HEAD:known.txt"]), "known text");
        assert_eq!(case.content("known.txt"), "known text\n");
    }
}

#[test]
fn a_missing_object_stops_the_landing_before_the_first_file() {
    // Two processes of Git report this error, and only the faster one names the object.
    let (case, _) = borrowed("100", true);
    case.git_fails(&[
        "An object of the commits can be missing",
        "`sandyard diff` again",
    ]);

    // A branch of the owner has the commits already, so the fetch alone looks at nothing.
    let (case, text) = borrowed("1", false);
    let receiving = case.layout.review_repo_dir.to_str().unwrap();
    let git = |args: &[&str]| case.project.must(&case.project.owner, args);
    git(&["fetch", "-q", receiving, "refs/heads/review:kept"]);
    let (folder, rest) = text.split_at(2);
    let stored = case.owner(".git/objects").join(folder).join(rest);
    fs::remove_file(stored).unwrap();
    git(&["fetch", "-q", receiving, &case.tip()]);
    case.git_fails(&[&text, "An object of the commits can be missing"]);
}

// ------------------------------------------------------------------ what stays in the yard

#[test]
fn commits_in_other_places_are_mentioned() {
    let line = |places: &str| {
        format!(
            "\nThe last review left out commits in {places}, such as a branch, a tag or a stash. \
             Check with `sandyard diff` again. If they are still separate, ask the agent to merge \
             them into its branch \"main\", then run `sandyard diff` and `sandyard land`.\n"
        )
    };
    let show = |case: &Case, names: usize, more: usize| {
        let mut handover = case.receive();
        handover.left_behind = vec![("side".into(), 3); names];
        handover.other_branch_count = more;
        show_and_record(&case.layout.copy_meta_file, &handover, &mut vec![]).unwrap();
    };
    for (names, more, words) in [(1, 0, "1 other place"), (20, 4, "24 other places")] {
        let case = Case::new(AGENT_FILE);
        show(&case, names, more);
        let note = case.meta();
        let said = case.lands();
        assert!(
            said.ends_with(&format!(
                "{}Before landing, no other yard changed these files.\n",
                line(words)
            )),
            "{said}"
        );
        // The answer of a landing that is only finished says it too.
        yards::write_copy_metadata(&case.layout.copy_meta_file, &note).unwrap();
        let said = case.lands();
        assert!(
            said.starts_with("Your branch \"main\" already contains the reviewed commit")
                && said.ends_with(&line(words))
        );
    }
    // The agent can also bring the work together before the owner lands
    // the review. The reviewed tip stays put, but the count is historical.
    let case = Case::new(AGENT_FILE);
    let reviewed = case.tip();
    let git = |args: &[&str]| case.project.must(&case.layout.copy_dir, args);
    git(&["switch", "-qc", "side"]);
    let newer = case.agent(|copy| put(copy, "later", "work"));
    git(&["switch", "-q", "main"]);
    show(&case, 1, 0);
    git(&["merge", "--ff-only", "side"]);
    git(&["branch", "-d", "side"]);
    assert_eq!(case.tip(), newer);
    let output = case.land();
    assert!(output.status.success(), "{output:?}");
    let said = text(&output.stdout);
    assert_eq!(case.head(), reviewed);
    assert!(
        said.contains("The last review left out commits in 1 other place"),
        "{said}"
    );
    assert!(!said.contains("Left in the yard: commits"), "{said}");

    // A later review without other places counts, and not the one before it.
    let case = Case::new(AGENT_FILE);
    show(&case, 1, 0);
    show(&case, 0, 0);
    let said = case.lands();
    assert!(!said.contains("Left in the yard") && !said.contains("The last review left out"));
}

// ------------------------------------------------------------------ the wrong place or commit

#[test]
fn another_place_is_refused() {
    let moved = "Your branch \"main\" has moved";
    let cases: &[(&[&[&str]], &str)] = &[
        (&[&["commit", "-q", "--allow-empty", "-m", "later"]], moved),
        (&[&["reset", "-q", "--hard", "HEAD~1"]], moved),
        (
            &[&["checkout", "-q", "other"]],
            "and you are on the branch \"other\"",
        ),
        (
            &[&["checkout", "-q", "-b", "twin\u{a0}"]],
            "and you are on the branch \"twin\\u{a0}\"",
        ),
        (
            &[&["checkout", "-q", "--detach"]],
            "and you are on no branch",
        ),
        // The branch is now only another name for a second one.
        (
            &[
                &["branch", "-q", "twin"],
                &["symbolic-ref", "refs/heads/main", "refs/heads/twin"],
            ],
            "and you are on the branch \"twin\"",
        ),
    ];
    for (steps, reason) in cases {
        let case = Case::new(AGENT_FILE);
        for step in *steps {
            case.project.must(&case.project.owner, step);
        }
        let said = case.refused(&[reason, "\"main\""]);
        assert_eq!(
            said.contains("Go back with `git switch --no-overwrite-ignore --no-guess main`"),
            *reason != moved
        );
    }
}

/// `git switch main` would make a new branch from the one of the remote, and the commits of the agent
/// would not fit onto it. Which branch is the right one, only the owner knows, so `land` prints no
/// command that makes or renames a branch. It names the commit where the yard last saw the branch.
#[test]
fn a_renamed_branch_gets_its_old_name_back() {
    let case = Case::new(AGENT_FILE);
    let owner = |words: &[&str]| case.project.must(&case.project.owner, words);
    owner(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    owner(&["branch", "-m", "new-name's"]);
    let last_seen = format!(
        "The saved base of the yard on it is the commit {}.",
        case.base
    );
    let said = case.refused(&[
        "There is no branch \"main\" any more.",
        "you are on the branch",
        &last_seen,
        "rename it back",
    ]);
    assert!(!said.contains("`git "), "{said}");
    owner(&["branch", "-m", "new-name's", "main"]);
    case.lands();

    let case = Case::new(AGENT_FILE);
    let owner = |words: &[&str]| case.project.must(&case.project.owner, words);
    owner(&["branch", "-m", "other-name"]);
    owner(&["checkout", "-q", "--detach"]);
    let said = case.refused(&["you are on no branch", "rename it back"]);
    assert!(!said.contains("`git "), "{said}");
}

/// The owner names the project and stands in another repository. Each Git command of the refusal works on
/// the project that was named.
#[test]
fn the_way_back_leads_to_the_project_that_was_named() {
    let case = Case::new(AGENT_FILE);
    let there = &case.project.owner;
    let here = case.project.root.join("another project");
    let must = |place: &Path, words: &[&str]| case.project.must(place, words);
    must(there, &["clone", "-q", ".", here.to_str().unwrap()]);
    must(&here, &["checkout", "-q", "-b", "working"]);
    let branch = |place: &Path| must(place, &["symbolic-ref", "--short", "HEAD"]);
    let state = || must(&here, &["for-each-ref"]) + &branch(&here);
    let before = state();
    let follow = |words: &str| {
        let output = case.command(&here).arg("--project").arg(there).output();
        let output = output.unwrap();
        let said = text(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let (_, line) = said.split_once(&format!("{words}`")).expect(&said);
        let (line, _) = line.split_once('`').unwrap();
        assert!(line.starts_with("git "), "{line}");
        let mut shell = Command::new("/bin/sh");
        shell.args(["-c", line]).current_dir(&here).env_clear();
        shell.env("PATH", "/usr/bin:/bin").env("HOME", &here);
        shell.env("GIT_CONFIG_NOSYSTEM", "1");
        let output = shell
            .envs(helpers_git::test_git::NO_AUTO_MAINTENANCE_ENV)
            .output();
        let output = output.unwrap();
        assert!(output.status.success(), "{line}: {output:?}");
        assert_eq!(branch(there).trim_end(), "main", "{line}");
        assert_eq!(state(), before, "{line}");
    };
    // For a branch that is gone it names no command, only the commit where the yard last saw it.
    let gone = || {
        let output = case.command(&here).arg("--project").arg(there).output();
        let said = text(&output.unwrap().stderr);
        assert!(
            said.contains("There is no branch \"main\" any more."),
            "{said}"
        );
        assert!(
            said.contains(&case.base) && !said.contains("`git "),
            "{said}"
        );
    };
    must(there, &["checkout", "-q", "other"]);
    follow("Go back with ");
    must(there, &["branch", "-m", "renamed"]);
    gone();
    must(there, &["branch", "-m", "renamed", "main"]);
    must(there, &["checkout", "-q", "other"]);
    must(there, &["branch", "-q", "-D", "main"]);
    gone();
    must(there, &["switch", "-q", "-c", "main", &case.base]);
    case.lands();
}

/// Git refuses to go to a branch that another worktree is on.
#[test]
fn a_branch_in_another_worktree_is_named() {
    let case = Case::new(AGENT_FILE);
    let linked = case.project.root.join("linked");
    let owner = |words: &[&str]| case.project.must(&case.project.owner, words);
    owner(&[
        "worktree",
        "add",
        "-q",
        "-b",
        "side",
        linked.to_str().unwrap(),
    ]);
    owner(&["checkout", "-q", "--detach"]);
    let hint = "Another worktree of your project is on that branch now.";
    let said = case.refused(&["Go back with `git switch --no-overwrite-ignore --no-guess main`"]);
    assert!(!said.contains(hint), "{said}");
    case.project.must(&linked, &["checkout", "-q", "main"]);
    let switch = ["switch", "-q", "main"].map(Into::into);
    assert!(!case.git(&switch).status.success(), "the control");
    case.refused(&[
        hint,
        "Go back with `git switch --no-overwrite-ignore --no-guess main`",
    ]);
    case.project.must(&linked, &["checkout", "-q", "side"]);
    assert!(case.git(&switch).status.success());
    case.lands();
}

/// A tag named `refs/heads/main` makes the short name ambiguous to Git, packed or not. The branch is still
/// there, in a second worktree, and the message says so and names no branch as gone. A branch whose name only
/// begins with the name, as `main/x`, is no such branch: the control is that `main` alone is gone then.
#[test]
fn a_tag_with_the_name_of_the_branch_does_not_make_the_branch_gone() {
    for packed in [false, true] {
        let case = Case::new(AGENT_FILE);
        let linked = case.project.root.join("linked");
        let owner = |words: &[&str]| case.project.must(&case.project.owner, words);
        owner(&[
            "worktree",
            "add",
            "-q",
            "-b",
            "side",
            linked.to_str().unwrap(),
        ]);
        owner(&["checkout", "-q", "--detach"]);
        case.project.must(&linked, &["checkout", "-q", "main"]);
        owner(&["tag", "refs/heads/main", "HEAD"]);
        if packed {
            owner(&["pack-refs", "--all"]);
        }
        let said = case.refused(&["Another worktree of your project is on that branch now."]);
        assert!(
            !said.contains("There is no branch"),
            "packed {packed}: {said}"
        );
        owner(&["tag", "-d", "refs/heads/main"]);
        case.project.must(&linked, &["checkout", "-q", "side"]);
        owner(&["checkout", "-q", "main"]);
        owner(&["checkout", "-q", "--detach"]);
        owner(&["branch", "-q", "-m", "main", "main/x"]);
        case.refused(&["There is no branch \"main\" any more."]);
    }
}

/// The command of the message brings a worktree back to the place where its yard knows it, whatever the owner
/// has done with it. The mark of an uncertain landing goes there and nowhere else. What Git has only for
/// this worktree is still there: a commit that is on no branch, what is staged, and a ref of its own.
#[test]
fn a_worktree_that_is_gone_comes_back_with_the_command_of_the_message() {
    for (what, away, words) in [
        (
            "moved",
            "git worktree move \"$OLD\" \"$NEW\"; rmdir \"${OLD%/*}\"",
            "worktree move",
        ),
        ("moved by hand", "mv \"$OLD\" \"$NEW\"", "mv -T"),
        (
            "moved by hand and repaired",
            "mv \"$OLD\" \"$NEW\"; git worktree repair \"$NEW\"",
            "worktree move",
        ),
        ("deleted", "rm -r \"$OLD\"", "worktree repair"),
        (
            "deleted with the folder above",
            "rm -r \"${OLD%/*}\"",
            "worktree repair",
        ),
        (
            "moved and then deleted",
            "git worktree move \"$OLD\" \"$NEW\"; rm -r \"$NEW\"",
            "worktree repair",
        ),
        ("removed", "git worktree remove \"$OLD\"", "worktree add"),
    ] {
        let case = Case::in_memory(AGENT_FILE);
        let project = &case.project;
        let old = project.root.join("work trees/it's one");
        let new = project.root.join("a new place");
        project.must(
            &project.owner,
            &["worktree", "add", "-q", "-b", "side", old.to_str().unwrap()],
        );
        let identity = yards::identify_project(&old).unwrap();
        let (layout, lock) = yards::acquire_yard(&case.paths, &identity, None, None).unwrap();
        copy::create_initial_copy(&identity, &layout.copy_dir, &layout.copy_meta_file).unwrap();
        put(&layout.copy_dir, "folder/one.txt", "tree\n");
        project.commit(&layout.copy_dir, "agent");
        let handover = receive(project, &layout, "1");
        show_and_record(&layout.copy_meta_file, &handover, &mut vec![]).unwrap();
        release(lock, &layout);
        let output = case.command(&old).output().unwrap();
        assert!(output.status.success(), "{what}: {output:?}");
        let mut note = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();
        note.landing_unsure = Some(note.base_commit.clone());
        yards::write_copy_metadata(&layout.copy_meta_file, &note).unwrap();

        let shell = |script: &str| {
            let mut shell = Command::new("/bin/sh");
            shell.args(["-euc", script]).env_clear();
            shell
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", &project.root);
            shell.envs([
                helpers_git::test_git::CEILING,
                ("GIT_CONFIG_GLOBAL", "/dev/null"),
                ("GIT_CONFIG_NOSYSTEM", "1"),
            ]);
            shell.env("OLD", &old).env("NEW", &new);
            run(shell.current_dir(&project.owner))
        };
        // Git removes no worktree with something staged, so that one has nothing of its own.
        let own = "cd \"$OLD\"; git switch -q --detach; echo mine >mine; git add mine
            git -c user.name=o -c user.email=o@o commit -qm mine; git update-ref refs/worktree/mine HEAD
            echo staged >staged; git add staged";
        let state = "cd \"$OLD\"; git log --format=%H%d -1; git rev-parse refs/worktree/mine
            git ls-files -s; git restore .; git status --short; cat mine staged";
        let state = (what != "removed").then(|| {
            let output = shell(own);
            assert!(output.status.success(), "{what}: {output:?}");
            let output = shell(state);
            assert!(output.status.success(), "{what}: {output:?}");
            (state, text(&output.stdout))
        });
        let output = shell(away);
        assert!(output.status.success(), "{what}: {output:?}");
        assert!(!old.exists(), "{what}");
        let output = program(&project.root, &project.owner, "delete")
            .output()
            .unwrap();
        let said = text(&output.stderr);
        println!("{what}: {said}\n");
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(said.contains("is gone"), "{what}: {said}");
        let command = said.split('`').skip(1).step_by(2);
        let command: Vec<_> = command.filter(|command| command.contains(words)).collect();
        let [command] = command[..] else {
            panic!("{what}: {command:?}: {said}");
        };
        // Git cannot tell a disk that is not mounted from these two, and there no command is right.
        if ["mv -T", "worktree repair"].contains(&words) {
            let mount = said.find("not mounted, mount that disk and do nothing else");
            assert!(mount.is_some() && mount < said.find(command), "{said}");
        }
        let output = shell(&command.replace("FOLDER", "\"$NEW\""));
        assert!(output.status.success(), "{what}: {command}: {output:?}");
        // The next `land` works before the files are back.
        let output = case.command(&old).output().unwrap();
        assert!(output.status.success(), "{what}: {output:?}");
        let note = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();
        assert_eq!(note.landing_unsure, None, "{what}");
        if let Some((state, before)) = state {
            let output = shell(state);
            assert!(output.status.success(), "{what}: {output:?}");
            assert_eq!(text(&output.stdout), before, "{what}");
        }
    }
}

/// The commands of the message bring the project back, and then its yard is there again.
#[test]
fn a_moved_project_hears_of_its_yard() {
    let case = Case::new(AGENT_FILE);
    let (old, root) = (&case.project.owner, &case.project.root);
    let place = root.join("a \"new\" place");
    fs::create_dir(&place).unwrap();
    let now = place.join("it's");
    let land = |folder: &Path| {
        let output = case.command(folder).output().unwrap();
        let said = text(&output.stderr);
        println!("{said}\n");
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        said
    };
    let then = "Then `sandyard diff` and `sandyard land` work there as before:";
    // What the owner's Git asks for is not looked at. A copy of the project is another project.
    let run = |program: &str, words: &[&Path]| {
        assert!(
            Command::new(program)
                .args(words)
                .status()
                .unwrap()
                .success()
        );
    };
    let twin = root.join("twin");
    run("/usr/bin/cp", &["-a".as_ref(), old, &twin]);
    let none = "A first `sandyard run` in that folder makes a yard";
    assert!(land(&twin).contains(none));

    fs::rename(old, &now).unwrap();
    let said = land(&now);
    assert!(said.contains("There is no yard for the project"), "{said}");
    assert!(said.contains("The yard yard-1 was made for this project at its old place"));
    assert!(
        !said.contains(none) && !said.contains("Something else"),
        "{said}"
    );
    assert!(said.contains(then), "{said}");
    // From elsewhere. The new place is empty after the `mv`, so the commands do not name it.
    let mut from = case.command(root);
    let from = from.arg("--project").arg(&now).output().unwrap();
    assert!(text(&from.stderr).contains(then), "{from:?}");
    // The same with its name, also for `diff`.
    let named = case
        .command(&now)
        .args(["--yard", "yard-1"])
        .output()
        .unwrap();
    assert!(text(&named.stderr).contains("made for this project at its old place"));
    let diff = program(root, &now, "diff").output().unwrap();
    assert!(text(&diff.stderr).contains("made for this project at its old place"));
    // Nothing was adopted.
    assert_eq!(names_in(&case.paths.yards_dir), ["yard-1"]);
    // Something else at the old place.
    fs::create_dir(old).unwrap();
    assert!(land(&now).contains("Something else is there now, so move that away first."));
    fs::remove_dir(old).unwrap();
    // A yard from before 0.5 knows only the number of the folder, which another folder can get.
    let identity = case.layout.yard_dir.join("identity");
    let recorded = fs::read(&identity).unwrap();
    let mut known: serde_json::Value = serde_json::from_slice(&recorded).unwrap();
    assert!(known.as_object_mut().unwrap().remove("grant_id").is_some());
    fs::write(&identity, known.to_string()).unwrap();
    let maybe = land(&now);
    assert!(
        maybe.contains("was made for a project at") && !maybe.contains("mv -T"),
        "{maybe}"
    );
    fs::create_dir_all(old.join(".git")).unwrap();
    assert!(!land(&now).contains("yard-1"), "the old place is not empty");
    fs::remove_dir_all(old).unwrap();
    fs::write(&identity, recorded).unwrap();

    let way: Vec<_> = said.lines().filter(|line| line.starts_with("  ")).collect();
    let way = way.join("\n");
    println!("{way}");
    let shell = Command::new("/bin/bash").args(["-c", &way]).status();
    assert!(shell.unwrap().success());
    assert!(!now.exists());
    case.lands();
}

/// The only copy of the yard belongs to a linked worktree outside the project. After the project has
/// its place back, the commands work in that worktree and not in the project, so the message names it.
#[test]
fn a_moved_project_names_the_worktree_of_its_yard() {
    let case = Case::new(AGENT_FILE);
    let (old, root) = (&case.project.owner, &case.project.root);
    let linked = root.join("linked");
    let add = [
        "worktree",
        "add",
        "-q",
        "-b",
        "side",
        linked.to_str().unwrap(),
    ];
    case.project.must(old, &add);
    fs::remove_dir_all(&case.layout.copy_dir).unwrap();
    fs::remove_file(&case.layout.copy_meta_file).unwrap();
    let identity = yards::identify_project(&linked).unwrap();
    let (layout, lock) = yards::acquire_yard(&case.paths, &identity, None, None).unwrap();
    assert_eq!(layout.yard_dir, case.layout.yard_dir);
    copy::create_initial_copy(&identity, &layout.copy_dir, &layout.copy_meta_file).unwrap();
    put(&layout.copy_dir, "folder/one.txt", "linked\n");
    case.project.commit(&layout.copy_dir, "agent");
    let tip = case.project.head(&layout.copy_dir);
    let handover = receive(&case.project, &layout, "1");
    show_and_record(&layout.copy_meta_file, &handover, &mut vec![]).unwrap();
    release(lock, &layout);

    let now = root.join("moved");
    fs::rename(old, &now).unwrap();
    let output = case.command(&now).output().unwrap();
    let said = text(&output.stderr);
    println!("{said}\n");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        said.contains("made for this project at its old place"),
        "{said}"
    );
    let then = format!(
        "Then `sandyard diff` and `sandyard land` work as before in the worktree {}:",
        linked.display()
    );
    assert!(said.contains(&then), "{said}");
    let way: Vec<_> = said.lines().filter(|line| line.starts_with("  ")).collect();
    let shell = Command::new("/bin/bash")
        .args(["-c", &way.join("\n")])
        .status();
    assert!(shell.unwrap().success());
    assert!(!now.exists());
    // The control: the project itself has no copy in the yard, so the place that the message named
    // before has nothing to land.
    let output = case.command(old).output().unwrap();
    println!("{}\n", text(&output.stderr));
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(case.project.head(old), case.base);
    let output = case.command(&linked).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(case.project.head(&linked), tip);
}

/// On another disk the project has another Git folder, so only its history can say something. What an
/// agent has in its copy says nothing.
#[test]
fn a_project_on_another_disk_hears_of_the_old_yard_and_a_foreign_one_does_not() {
    let case = Case::new(AGENT_FILE);
    let (old, root) = (&case.project.owner, &case.project.root);
    let (now, foreign) = (root.join("now"), root.join("foreign"));
    let run = |program: &str, words: &[&Path]| {
        assert!(
            Command::new(program)
                .args(words)
                .status()
                .unwrap()
                .success()
        );
    };
    run("/usr/bin/cp", &["-a".as_ref(), old, &now]);
    fs::create_dir(&foreign).unwrap();
    case.project.must(&foreign, &["init", "-q", "-b", "main"]);
    let empty = ["commit", "-q", "--allow-empty", "-m", "foreign"];
    case.project.must(&foreign, &empty);
    // The agent brings the history of the foreign project into its copy.
    let copy = &case.layout.copy_dir;
    let source = foreign.to_str().unwrap();
    case.project.must(copy, &["fetch", "-q", source, "main"]);
    case.project
        .must(copy, &["reset", "-q", "--hard", "FETCH_HEAD"]);
    let land = |folder: &Path| {
        let output = case.command(folder).output().unwrap();
        let said = text(&output.stderr);
        println!("{said}\n");
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        said
    };
    let yard = "The yard yard-1 was made for a project at";
    // While the old place has a project, nothing has moved.
    assert!(!land(&now).contains(yard));
    fs::rename(old, root.join("aside")).unwrap();
    let said = land(&now);
    assert!(
        said.contains(yard) && said.contains("which is gone"),
        "{said}"
    );
    assert!(said.contains(&format!("\n  {}", copy.display())), "{said}");
    let said = land(&foreign);
    assert!(!said.contains("yard-1"), "{said}");
}

/// A snapshot has the same numbers as the project, which has not moved. After the project is gone, only a
/// person knows which of the two this is, and a move back to its disk would give it new numbers.
#[test]
fn a_snapshot_of_the_disk_is_not_called_the_moved_project() {
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        let _ = writeln!(
            std::io::stdout(),
            "SKIPPED: it mounts a disk image and runs on GitHub"
        );
        return;
    }
    let folder = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let disk = std::cell::OnceCell::new();
    let case = Case::below(folder.path(), TrapProject::harmless, |p| {
        let below = Disk::under(folder.path().join("disk.img"), &p.owner);
        assert!(disk.set(below).is_ok());
        p.write("number.txt", "1\n");
        p.commit(&p.owner, "base");
    });
    let disk = disk.into_inner().unwrap();
    let place = folder.path().join("snapshot");
    let twin = disk.twin(folder.path().join("twin.img"), &place);
    let number = |place: &Path| fs::metadata(place.join(".git")).unwrap().ino();
    assert_eq!(number(&place), number(&case.project.owner), "the control");
    let land = || {
        let output = case.command(&place).output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        println!("{}\n", text(&output.stderr));
        text(&output.stderr)
    };
    assert!(!land().contains("yard-1"));
    drop(disk);
    let said = land();
    assert!(
        said.contains("The yard yard-1 was made for a project at"),
        "{said}"
    );
    assert!(!said.contains("mv -T"), "{said}");
    drop(twin);
}

fn names_in(folder: &Path) -> Vec<String> {
    let names = fs::read_dir(folder).unwrap();
    let names = names.map(|entry| entry.unwrap().file_name().into_string().unwrap());
    names.filter(|name| !name.starts_with('.')).collect()
}

#[test]
fn a_setting_cannot_lead_the_landing_into_another_project() {
    let case = Case::new(AGENT_FILE);
    let project = &case.project;
    // The other project has the same branch and the same commits.
    project.must(
        &project.root,
        &["clone", "-q", "--no-local", "owner", "outside"],
    );
    let outside = project.root.join("outside");
    let worktree = format!("[core]\n worktree = {}\n", outside.display());
    project.settings(&worktree);
    let named = format!("Git uses: \"{}\"", outside.display());
    case.refused(&["Git would work in another folder", &named]);
    // Control: an ordinary Git does follow the setting.
    let receiving = case.layout.review_repo_dir.to_str().unwrap();
    project.must(&project.owner, &["fetch", "-q", receiving, &case.tip()]);
    project.must(&project.owner, &["merge", "-q", "--ff-only", &case.tip()]);
    let content = fs::read_to_string(outside.join("folder/one.txt")).unwrap();
    assert_eq!(content, "agent\n");
    assert_eq!(case.content("folder/one.txt"), "1\n2\n3\n");
}

/// A `diff` without commits records no review. `land` must not ask for that review again.
#[test]
fn after_an_empty_review_land_says_that_nothing_was_left() {
    let case = Case::of(TrapProject::harmless, |p| {
        p.write("number.txt", "1\n");
        p.commit(&p.owner, "base");
    });
    case.refused(&["Run `sandyard diff` first"]);
    assert!(case.diff().starts_with("No new commits\n"));
    case.refused(&[NOTHING_LEFT]);
    // The same for a review in JSON, which alone has been made here.
    let mut meta = case.meta();
    meta.finished_review = None;
    yards::write_copy_metadata(&case.layout.copy_meta_file, &meta).unwrap();
    case.refused(&["Run `sandyard diff` first"]);
    let (yard, file) = (&case.layout.yard_id, &case.layout.copy_meta_file);
    sandyard::report::show_json_and_record(yard, file, &case.receive(), &mut vec![]).unwrap();
    case.refused(&[NOTHING_LEFT]);
}

#[test]
fn only_the_commit_that_was_shown_last_counts() {
    let first = "Run `sandyard diff` first, because `land` only lands commits that it has shown.";
    let case = Case::new(AGENT_FILE);
    let shown = case.meta();
    let note = |edit: &dyn Fn(&mut CopyMetadata)| {
        let mut meta = shown.clone();
        edit(&mut meta);
        yards::write_copy_metadata(&case.layout.copy_meta_file, &meta).unwrap();
    };
    note(&|m| m.invalidate_review());
    case.refused(&[first]);
    note(&|m| m.reviewed_commit = Some(case.base.clone()));
    case.refused(&[first]);
    note(&|m| m.reviewed_base = m.reviewed_commit.clone());
    case.refused(&[first]);
    note(&|m| m.reviewed_branch = Some("other".into()));
    case.refused(&[first]);
    note(&|_| ());
    // The agent goes on, and a handover brings the commit, but nobody has seen it.
    case.agent(AGENT_DELETES);
    case.receive();
    case.refused(&[first]);
    fs::remove_dir_all(&case.layout.review_repo_dir).unwrap();
    case.refused(&[first]);
    // Control: the same state lands once it was shown.
    case.diff();
    case.lands();
}

/// A review counts for one copy, from one base to exactly one received commit. Both of its records
/// must say the same, and the receiving repository must still hold that base.
#[test]
fn a_review_counts_for_its_copy_base_and_received_commit() {
    let first = "Run `sandyard diff` first, because `land` only lands commits that it has shown.";
    let case = Case::new(AGENT_FILE);
    let shown = case.meta();
    let review = shown.review.clone().unwrap();
    assert_eq!(review.copy, case.layout.yard_id);
    assert_eq!((&*review.base, &*review.tip), (&*case.base, &*case.tip()));
    let note = |edit: &dyn Fn(&mut CopyMetadata)| {
        let mut meta = shown.clone();
        edit(&mut meta);
        yards::write_copy_metadata(&case.layout.copy_meta_file, &meta).unwrap();
    };
    let other = sandyard::types::YardId::new("yard-9").unwrap();
    note(&|m| m.review.as_mut().unwrap().copy = other.clone());
    case.refused(&[first]);
    note(&|m| m.review.as_mut().unwrap().tip = case.base.clone());
    case.refused(&[first]);
    note(&|m| m.review.as_mut().unwrap().base = m.reviewed_commit.clone().unwrap());
    case.refused(&[first]);
    // A note of an older Sandyard has only the first record.
    note(&|m| m.review = None);
    case.refused(&[first]);
    // The receiving repository has another base than the review.
    note(&|_| ());
    let receiving = &case.layout.review_repo_dir;
    let tip = case.tip();
    case.project
        .must(receiving, &["update-ref", "refs/heads/base", &tip]);
    case.refused(&[first]);
    case.project
        .must(receiving, &["update-ref", "refs/heads/base", &case.base]);
    // Control: the review as it was lands exactly the reviewed commit.
    assert!(review_matches(&case.meta(), &tip));
    case.lands();
    assert_eq!(case.head(), tip);
}

/// Two worktrees share the folder of the review. The note of the first copy still has its review then, and only
/// the folder says that it was replaced.
#[test]
fn a_review_in_another_worktree_replaces_the_one_here() {
    let case = Case::new(AGENT_FILE);
    let (project, note) = (&case.project, case.meta());
    let add = ["worktree", "add", "-q", "-b", "side", "../tree"];
    project.must(&project.owner, &add);
    let tree = project.root.join("tree");
    let identity = yards::identify_project(&tree).unwrap();
    let (layout, lock) = yards::acquire_yard(&case.paths, &identity, None, None).unwrap();
    assert_eq!(layout.review_repo_dir, case.layout.review_repo_dir);
    copy::create_initial_copy(&identity, &layout.copy_dir, &layout.copy_meta_file).unwrap();
    put(&layout.copy_dir, "folder/one.txt", "side");
    project.commit(&layout.copy_dir, "agent");
    let handover = receive(project, &layout, "1");
    show_and_record(&layout.copy_meta_file, &handover, &mut vec![]).unwrap();
    release(lock, &layout);

    assert_eq!(case.meta(), note);
    case.refused(&[
        "refused: unreviewed-commit",
        "Run `sandyard diff` first, because `land` only lands commits that it has shown. A review in \
         another worktree of this yard can replace the review here.",
    ]);
    // Control: there it lands, and here too after another `diff`.
    let output = case.command(&tree).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(project.head(&tree), project.head(&layout.copy_dir));
    case.diff();
    case.lands();
}

/// The agent goes on after the review: only the reviewed commit lands, by a fast-forward. The owner
/// goes on: nothing lands, not even over an older base that the agent's work continues.
#[test]
fn only_the_reviewed_commit_lands_and_only_on_its_base() {
    let case = Case::new(AGENT_FILE);
    let reviewed = case.tip();
    case.agent(AGENT_NEW);
    let output = case.land();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(case.head(), reviewed);
    assert_eq!(case.meta().base_commit, reviewed);
    assert!(!case.owner("new.private").exists());

    let case = Case::new(AGENT_FILE);
    let before = case.head();
    case.project.write("owner.txt", "owner\n");
    case.project
        .commit(&case.project.owner, "the owner goes on");
    let moved = case.head();
    let said = case.refused(&["Your branch \"main\" has moved."]);
    assert!(said.contains(&before) && said.contains(&moved), "{said}");
    // Control: back where the review began, it lands.
    case.project
        .must(&case.project.owner, &["reset", "-q", "--hard", &before]);
    case.lands();
}

#[test]
fn a_running_yard_is_refused() {
    let case = Case::new(AGENT_FILE);
    let lock = yards::try_lock_yard(&case.layout.yard_dir).unwrap();
    case.refused(&[
        "Another command of Sandyard uses the yard yard-1, such as `sandyard diff` or `sandyard test`.",
        "Try again when that command has ended.",
    ]);
    release(lock, &case.layout);
    case.lands();
}

// ------------------------------------------------------------------ links that lead outside

/// What lies in `outside`, without the owner's folder.
fn outside(project: &TrapProject) -> BTreeMap<PathBuf, (u32, i128, Vec<u8>)> {
    let mut all = Snapshot::of(&project.root).0;
    all.retain(|path, _| path.starts_with(project.root.join("outside")));
    assert!(all.len() > 1, "nothing lies outside");
    all
}

/// An ordinary shell command in the owner's folder, with the copy of the agent as `$1`.
fn shell(case: &Case, script: &str) {
    let mut command = Command::new("/bin/sh");
    command.args(["-euc", script, "sh"]);
    command.arg(&case.layout.copy_dir).env_clear();
    command.envs([helpers_git::test_git::CEILING]);
    command.env("PATH", "/usr/bin:/bin");
    let output = run(command.current_dir(&case.project.owner));
    assert!(output.status.success(), "{script}: {output:?}");
}

/// The owner has committed a link that leads out of the project, and the commits put a folder with
/// a file of the same name in its place.
///
/// Git alone does this right, and no check of Sandyard takes part. The test is here for the day when
/// Sandyard writes files of a landing itself.
#[test]
fn a_committed_link_that_becomes_a_folder_is_not_written_through() {
    let case = || {
        let case = Case::of(TrapProject::harmless, |p| {
            put(&p.root, "outside/letter.txt", "owner\n");
            symlink("../outside", p.owner.join("post")).unwrap();
            p.commit(&p.owner, "a link");
        });
        case.agent(|a| {
            fs::remove_file(a.join("post")).unwrap();
            put(a, "post/letter.txt", "agent\n");
        });
        case.diff();
        case
    };
    let landed = case();
    let before = outside(&landed.project);
    landed.lands();
    assert!(!landed.owner("post").is_symlink());
    assert_eq!(landed.content("post/letter.txt"), "agent\n");
    assert_eq!(outside(&landed.project), before);

    // Control: who copies the file to its name writes through the link.
    let plain = case();
    let before = outside(&plain.project);
    shell(&plain, "cp -- \"$1/post/letter.txt\" post/letter.txt");
    assert_ne!(outside(&plain.project), before);
    let letter = plain.project.root.join("outside/letter.txt");
    assert_eq!(fs::read_to_string(letter).unwrap(), "agent\n");
}

/// The commits delete the files of a folder and put a link in its place, which leads to files with
/// the same names. The next commits take the link away again. As above, only Git does this.
#[test]
fn a_landed_link_takes_no_file_outside_with_it() {
    let case = Case::new(AGENT_FOLDER_TO_LINK);
    let there = case.project.root.join("outside");
    for name in ["one.txt", "two.txt"] {
        put(&there, name, "owner\n");
    }
    let before = outside(&case.project);
    case.lands();
    assert!(case.owner("folder").is_symlink());
    assert_eq!(outside(&case.project), before);
    case.agent(|a| {
        fs::remove_file(a.join("folder")).unwrap();
        put(a, "folder/two.txt", "agent\n");
    });
    case.diff();
    case.lands();
    assert_eq!(case.content("folder/two.txt"), "agent\n");
    assert!(!case.owner("folder/one.txt").exists());
    assert_eq!(outside(&case.project), before);

    // Control: who makes the link first, and then deletes the old files by their names.
    let plain = Case::new(AGENT_FOLDER_TO_LINK);
    let there = plain.project.root.join("outside");
    put(&there, "one.txt", "owner\n");
    shell(
        &plain,
        "mv folder ../old; ln -s ../outside folder; rm -- folder/one.txt",
    );
    assert!(!there.join("one.txt").exists());
}

/// The owner has put a link in the place of a folder. It leads to the same files, and Git was told
/// not to look at them. So a merge says nothing and takes the link away, and only Sandyard's own look
/// at each file, which goes through no link, can find it.
#[test]
fn a_link_to_the_same_files_that_git_overlooks_is_kept() {
    let case = || {
        let case = Case::new(AGENT_FILE);
        for name in ["folder/one.txt", "folder/two.txt"] {
            let hide = ["update-index", "--skip-worktree", name];
            case.project.must(&case.project.owner, &hide);
        }
        folder_becomes_link(&case.project);
        case
    };
    // This compares everything in the project and outside.
    case().refused(&[OVERLOOKED]);

    // Control: an ordinary merge succeeds, and the link is gone.
    let plain = case();
    let (p, tip) = (&plain.project, plain.tip());
    let review = plain.layout.review_repo_dir.to_str().unwrap();
    p.must(&p.owner, &["fetch", "-q", review, &tip]);
    p.must(&p.owner, &["merge", "-q", "--ff-only", &tip]);
    assert!(!plain.owner("folder").is_symlink());
}

/// Git keeps the index and the `HEAD` of a linked worktree in `.git/worktrees`. Here that folder is
/// a link to the one of another clone, so a merge would write there.
#[test]
fn a_worktree_whose_records_lie_behind_a_link_is_refused() {
    for plain in [false, true] {
        let case = Case::new(AGENT_FILE);
        let project = &case.project;
        project.must(&project.owner, &["branch", "side"]);
        let add = ["worktree", "add", "-q", "../tree", "side"];
        project.must(&project.owner, &add);
        let (tree, records) = (project.root.join("tree"), case.owner(".git/worktrees"));
        let identity = yards::identify_project(&tree).unwrap();
        let (layout, lock) = yards::acquire_yard(&case.paths, &identity, None, None).unwrap();
        copy::create_initial_copy(&identity, &layout.copy_dir, &layout.copy_meta_file).unwrap();
        put(&layout.copy_dir, "folder/one.txt", "tree\n");
        project.commit(&layout.copy_dir, "agent");
        let handover = receive(project, &layout, "1");
        show_and_record(&layout.copy_meta_file, &handover, &mut vec![]).unwrap();
        release(lock, &layout);

        shell(&case, "cp -a . ../outside; mv .git/worktrees ../records");
        symlink("../../outside/.git/worktrees", &records).unwrap();
        let before = outside(project);
        if plain {
            // Control: an ordinary Git writes there.
            let receiving = layout.review_repo_dir.to_str().unwrap();
            let tip = project.head(&layout.copy_dir);
            project.must(&tree, &["fetch", "-q", receiving, &tip]);
            project.must(&tree, &["merge", "-q", "--ff-only", &tip]);
            assert_ne!(outside(project), before);
            continue;
        }
        let output = case.command(&tree).output().unwrap();
        let said = text(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(
            said.contains("Nothing was changed in your project."),
            "{said}"
        );
        assert!(said.contains("unsafe-folder"), "{said}");
        assert!(said.contains("symbolic links"), "{said}");
        assert_eq!(outside(project), before);
        // With the folder in its place the same landing works.
        fs::remove_file(&records).unwrap();
        fs::rename(project.root.join("records"), &records).unwrap();
        let output = case.command(&tree).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(project.head(&tree), project.head(&layout.copy_dir));
    }
}

// ------------------------------------------------------------------ nothing runs

/// With a new time, Git reads these files again and gives them to their filter.
fn touch_filtered(p: &TrapProject) {
    for entry in fs::read_dir(&p.owner).unwrap() {
        let path = entry.unwrap().path();
        if path.file_stem().is_some_and(|name| name == "data") {
            let content = fs::read(&path).unwrap();
            fs::remove_file(&path).unwrap();
            fs::write(&path, content).unwrap();
        }
    }
}

#[test]
fn no_trap_runs_and_an_ordinary_git_runs_them() {
    let case = Case::of(TrapProject::new, |_| ());
    case.project.agent_commits(&case.layout.copy_dir);
    case.diff();
    touch_filtered(&case.project);
    case.project.clear();
    let said = case.lands();
    assert!(said.contains("\n  \"new.late\"\n"), "{said}");
    assert_eq!(case.content("data.plain"), "agent\n");
    let ran = case.project.ran();
    assert!(ran.is_empty(), "{ran:?}");
    // Control: this project is armed.
    run(case.project.plain(&case.project.owner).arg("status"));
    assert!(case.project.did_run("file-monitor"));

    // The commits change a settings file that the project includes. It comes alive, but not here.
    let case = Case::of(TrapProject::harmless, |_| ());
    case.project.agent_commits(&case.layout.copy_dir);
    case.diff();
    case.project.clear();
    case.lands();
    let ran = case.project.ran();
    assert!(ran.is_empty(), "{ran:?}");
    run(case.project.plain(&case.project.owner).arg("status"));
    assert!(case.project.did_run("late-monitor"));
}

#[test]
fn no_rough_trap_runs() {
    for trap in ROUGH_TRAPS {
        let case = Case::of(TrapProject::harmless, |_| ());
        case.project.agent_commits(&case.layout.copy_dir);
        case.diff();
        case.project.arm(trap.name);
        match trap.name {
            "missing-object" => drop(case.refused(&["partial clone"])),
            // Git would contact something else than a local path.
            "address-to-shell" | "address-to-ssh" | "address-to-proxy" | "login-helper" => {
                case.git_fails(&["not allowed", "insteadof"]);
            }
            _ => drop(case.lands()),
        }
        let ran = case.project.ran();
        assert!(ran.is_empty(), "{}: {ran:?}", trap.name);
        // Control: in the same project, before a landing, the trap runs.
        let case = Case::of(TrapProject::harmless, |_| ());
        case.project.arm(trap.name);
        let report = case.project.spring(trap);
        let expected = git_version() >= trap.since;
        assert_eq!(case.project.did_run(trap.name), expected, "{report}");
    }
    assert!(TRAPS.len() > 10, "all of them are set in the test above");
}

/// A careless merge follows all of these settings. Some make every merge fail, others land
/// something else than the commits that were shown, and the last one deletes the owner's tags.
#[test]
fn settings_of_the_owner_do_not_change_the_landing() {
    const SIGN: &str = "[gpg]\n program = false\n";
    for settings in [
        "[pull]\n twohead = ours\n",
        "[pull]\n twohead = subtree\n",
        "[branch \"main\"]\n mergeOptions = -s ours\n",
        "[branch \"main\"]\n mergeOptions = -s nowhere\n",
        "[branch \"main\"]\n mergeOptions = --no-such-option\n",
        "[branch \"main\"]\n mergeOptions = --squash\n",
        "[branch \"main\"]\n mergeOptions = --no-ff\n",
        "[merge]\n ff = false\n",
        "[merge]\n verifySignatures = true\n",
        "[merge]\n ff = false\n[commit]\n gpgSign = true\n",
        "[fetch]\n prune = true\n pruneTags = true\n",
    ] {
        for careless in [false, true] {
            let case = Case::new(AGENT_FILE);
            let (project, owner, tip) = (&case.project, &case.project.owner, case.tip());
            project.settings(&format!("{SIGN}{settings}"));
            project.must(owner, &["tag", "mine"]);
            let expected = project.must(owner, &["for-each-ref"]).replace(
                &format!("{} commit\trefs/heads/main", case.base),
                &format!("{tip} commit\trefs/heads/main"),
            );
            if careless {
                let receiving = case.layout.review_repo_dir.to_str().unwrap();
                run(project.plain(owner).args(["fetch", "-q", receiving]));
                run(project.plain(owner).args(["merge", "-q", &tip]));
            } else {
                case.lands();
                assert_eq!(case.content("folder/one.txt"), "agent\n", "{settings}");
                assert_eq!(project.must(owner, &["diff", "HEAD"]), "", "{settings}");
            }
            let same = project.must(owner, &["for-each-ref"]) == expected;
            assert_ne!(same, careless, "{settings}");
        }
    }
}

/// Git 2.43 crashes when it merges with this setting. So nothing here merges without `land`.
#[test]
fn merge_options_without_a_value_are_refused() {
    let case = Case::new(AGENT_FILE);
    case.project.settings("[branch \"main\"]\n mergeOptions\n");
    case.refused(&["`branch.main.mergeoptions` has no value", "--show-origin"]);
}

/// An address in the settings from which Git would load something before it fetches.
#[test]
fn a_landing_contacts_nobody() {
    let case = Case::new(AGENT_FILE);
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    server.set_nonblocking(true).unwrap();
    let address = server.local_addr().unwrap();
    let setting = format!("[fetch]\n bundleURI = http://{address}/x\n");
    case.project.settings(&setting);
    // Every call is dropped at once, so that Git gives up and goes on.
    let calls = |command: &mut Command| {
        let quiet = command.stdout(Stdio::null()).stderr(Stdio::null());
        let (mut child, mut calls) = (quiet.spawn().unwrap(), 0);
        let status = loop {
            let ended = child.try_wait().unwrap();
            calls += usize::from(server.accept().is_ok());
            if let Some(status) = ended {
                break status;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        (calls, status.success())
    };
    let receiving = case.layout.review_repo_dir.to_str().unwrap();
    let mut plain = case.project.plain(&case.project.owner);
    let (called, _) = calls(plain.args(["fetch", "-q", receiving]));
    assert!(called > 0, "control: plain Git calls there");
    assert_eq!(calls(&mut case.command(&case.project.owner)), (0, true));
    assert_eq!(case.head(), case.tip());
}

/// Git itself writes down which commands it was given. The settings of the home folder ask for it.
#[test]
fn after_the_merge_git_is_only_asked_for_the_commit() {
    let case = Case::new(AGENT_FILE);
    let trace = case.project.root.join("trace");
    let home = case.project.root.join("home/.gitconfig");
    let old = fs::read_to_string(&home).unwrap();
    let target = format!("{old}[trace2]\n eventTarget = {}\n", trace.display());
    fs::write(&home, target).unwrap();
    let output = case.land();
    let events = fs::read_to_string(&trace).unwrap();
    assert!(output.status.success(), "{output:?}");
    let commands: Vec<_> = events
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .filter(|event| event["event"] == "start")
        .map(|event| {
            let words = event["argv"].as_array().unwrap().iter();
            let words = words.map(|w| w.as_str().unwrap()).skip(1);
            let mut words = words.skip_while(|w| w.starts_with('-'));
            words.next().unwrap().to_owned()
        })
        .collect();
    let merge = commands.iter().position(|c| c == "merge").unwrap();
    assert!(commands[..merge].contains(&"status".into()), "{commands:?}");
    let after = &commands[merge + 1..];
    // Before each command, Sandyard asks once for the settings and once for all three folders.
    assert_eq!(after.first().unwrap(), "config");
    assert_eq!(after[1..], ["rev-parse"; 2], "{commands:?}");
}

/// GNU timeout sleeps until SIGCHLD. The tracer must pass that signal on, or timeout never sees
/// that its program has ended.
#[test]
fn gnu_timeout_still_sees_its_program_end_under_the_tracer() {
    let timeout = if Path::new("/usr/bin/gnutimeout").exists() {
        "/usr/bin/gnutimeout"
    } else {
        "/usr/bin/timeout"
    };
    let (mut child, tracer) = hang_git_asking(
        Command::new(timeout)
            .args(["2", "/bin/sleep", "0.1"])
            .process_group(0),
        vec!["no-such-git-question".into()],
    );
    let end = Instant::now() + Duration::from_secs(3);
    while !tracer.is_finished() {
        if Instant::now() >= end {
            let saw = tracer.end();
            let _ = child.wait();
            panic!("GNU timeout did not see that its program had ended: {saw}");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    tracer.join();
    // The tracer saw the end of the child and left it to this test.
    assert!(child.wait().unwrap().success(), "the program was ended");
}

/// A test that fails drops the tracer. Nothing of what it followed may stay, least of all a stopped Git.
#[test]
fn nothing_stays_of_a_test_that_fails_under_the_tracer() {
    let (mut child, tracer) = hang_git_asking(
        Command::new("/bin/sh").args(["-c", "/usr/bin/git --version; exec /bin/sleep 60"]),
        vec!["--version".into()],
    );
    let git = tracer.found().unwrap();
    let there = || Path::new(&format!("/proc/{git}")).exists();
    assert!(there());
    let start = Instant::now();
    drop(tracer);
    assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
    while there() {
        assert!(start.elapsed() < Duration::from_secs(20), "Git {git} stays");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(start.elapsed() < Duration::from_secs(20));
}

/// Runs `land`, and does something at the moment when its Git is about to do exactly this.
fn land_while(case: &Case, words: &[&str], now: impl FnOnce()) -> Output {
    let mut land = case.command(&case.project.owner);
    land.stdout(Stdio::piped()).stderr(Stdio::piped());
    land.process_group(0);
    let words = words.iter().map(|&word| word.into()).collect();
    let (land, tracer) = hang_git_asking(&mut land, words);
    if tracer.found().is_none() {
        let saw = tracer.end();
        panic!("no such Git: {saw}: {:?}", land.wait_with_output());
    }
    now();
    tracer.go();
    tracer.join();
    land.wait_with_output().unwrap()
}

/// Like [`land_while`], but waits until a Git invocation matching `after` has run first.
fn land_while_after(case: &Case, after: &[&str], words: &[&str], now: impl FnOnce()) -> Output {
    let mut land = case.command(&case.project.owner);
    land.stdout(Stdio::piped()).stderr(Stdio::piped());
    land.process_group(0);
    let after = after.iter().map(|&word| word.into()).collect();
    let words = words.iter().map(|&word| word.into()).collect();
    let (land, tracer) = hang_git_asking_after(&mut land, after, words);
    if tracer.found().is_none() {
        let saw = tracer.end();
        panic!("no such Git: {saw}: {:?}", land.wait_with_output());
    }
    now();
    tracer.go();
    tracer.join();
    land.wait_with_output().unwrap()
}

/// The owner changes the branch in another terminal while `land` works. Git lands on the branch
/// that it finds, so `land` must look at the owner's branch by its name.
#[test]
fn a_branch_that_changes_during_the_landing_gets_no_false_note() {
    let merge = ["merge", "--ff-only"];
    let ways: [(&str, &[&str]); 2] = [
        ("the branch \"try\"", &["switch", "-q", "-c", "try"]),
        ("no branch", &["switch", "-q", "--detach"]),
    ];
    for (place, words) in ways {
        let case = Case::new(AGENT_FILE);
        let git = |words: &[&str]| case.project.must(&case.project.owner, words);
        let main = || git(&["rev-parse", "refs/heads/main"]).trim().to_owned();
        let note = case.meta();
        let output = land_while(&case, &merge, || {
            git(words);
        });
        let said = text(&output.stdout) + &text(&output.stderr);
        // The control: Git has landed them there, and not where they belong.
        assert_eq!(git(&["rev-parse", "HEAD"]).trim(), case.tip(), "{place}");
        assert_eq!(main(), case.base, "{place}");
        assert!(!output.status.success(), "{said}");
        for part in [
            "refused: branch-moved",
            place,
            "not on your branch \"main\"",
        ] {
            assert!(said.contains(part), "{part}: {said}");
        }
        for wrong in ["Landed", UNCHANGED, "as they were"] {
            assert!(!said.contains(wrong), "{wrong}: {said}");
        }
        assert_eq!(case.meta(), note, "{place}");
        // The commands of the message bring them where they belong.
        let line = said.lines().find_map(|line| line.strip_prefix("  `git "));
        let words = line.and_then(|line| line.strip_suffix('`'));
        git(&words.expect(&said).split(' ').collect::<Vec<_>>());
        assert!(case.lands().starts_with("Landed 1 commit"), "{place}");
        assert_eq!(main(), case.tip(), "{place}");
    }

    // The owner's branch has them, and only then goes the owner to another one. That is a landing.
    let case = Case::new(AGENT_FILE);
    let output = land_while_after(
        &case,
        &merge,
        &["rev-parse", "refs/heads/main^{commit}"],
        || {
            case.project
                .must(&case.project.owner, &["switch", "-q", "other"]);
        },
    );
    assert!(output.status.success(), "{output:?}");
    assert!(text(&output.stdout).starts_with("Landed 1 commit on your branch \"main\"."));
    assert_eq!(case.meta().base_commit, case.tip());
}

/// `diff` has shown the commits after one certain commit. When the branch stands somewhere else at the
/// moment when Git begins, a landing would also bring what nobody has looked at, such as a commit that
/// the owner has just taken away.
#[test]
fn only_the_branch_as_it_was_reviewed_moves() {
    let merge = ["merge", "--ff-only"];
    let ways: [(&str, &[&[&str]], &str); 4] = [
        (
            "the owner takes the last commit away",
            &[&["reset", "-q", "--hard", "HEAD~1"]],
            "Your branch \"main\" has moved.",
        ),
        (
            "another branch that is behind",
            &[&["switch", "-q", "behind"]],
            "you are on the branch \"behind\"",
        ),
        (
            "no branch, and behind",
            &[&["switch", "-q", "--detach", "HEAD~1"]],
            "you are on no branch",
        ),
        (
            "a new commit of the owner",
            &[&[
                "commit",
                "-q",
                "--allow-empty",
                "--no-verify",
                "-m",
                "owner",
            ]],
            "Your branch \"main\" has moved.",
        ),
    ];
    for (what, commands, reason) in ways {
        println!("{what}");
        let case = Case::new(AGENT_FILE);
        let git = |words: &[&str]| case.project.must(&case.project.owner, words);
        let state = || (git(&["rev-parse", "HEAD"]), git(&["for-each-ref"]));
        // Git may have tried to lock something in its own folder, but it has written no file.
        let files = || {
            let mut all = Snapshot::of(&case.project.root);
            all.0
                .retain(|path, _| !path.starts_with(case.owner(".git")));
            all
        };
        git(&["branch", "behind", "HEAD~1"]);
        let note = case.meta();
        let mut before = None;
        let output = land_while(&case, &merge, || {
            for words in commands {
                git(words);
            }
            before = Some((state(), files()));
        });
        let said = text(&output.stdout) + &text(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{what}: {said}");
        for part in ["refused: branch-moved", reason, UNCHANGED] {
            assert!(said.contains(part), "{what}: {part}: {said}");
        }
        assert!(!said.contains("Landed"), "{said}");
        let (refs, old) = before.unwrap();
        assert_eq!(state(), refs, "{what}");
        old.same(&files());
        assert_eq!(case.meta(), note, "{what}");
        if what.contains("behind") {
            // The file of the commit that is not here does not come back either.
            assert!(!case.owner("folder").exists());
            git(&["switch", "-q", "main"]);
            assert!(case.lands().starts_with("Landed 1 commit"), "{what}");
        }
    }
    // The control: nobody changes anything while Git waits.
    let case = Case::new(AGENT_FILE);
    let output = land_while(&case, &merge, || {});
    assert!(output.status.success(), "{output:?}");
    assert_eq!(case.head(), case.tip());
}

/// Git has landed the commits, and the branch moves once more before `land` can look. Nothing is
/// "as it was" then, and the next `land` finds out where the commits are.
#[test]
fn a_branch_that_moves_on_right_after_the_landing_is_not_called_unchanged() {
    let merge = ["merge", "--ff-only"];
    let look = ["rev-parse", "--verify", "refs/heads/main^{commit}"];
    let commit = [
        "commit",
        "-q",
        "--allow-empty",
        "--no-verify",
        "-m",
        "owner",
    ];
    let moved = |now: &[&[&str]]| {
        let case = Case::new(AGENT_FILE);
        let git = |words: &[&str]| {
            case.project.must(&case.project.owner, words);
        };
        git(&["branch", "elsewhere"]);
        let output = land_while_after(&case, &merge, &look, || {
            now.iter().for_each(|words| git(words));
        });
        let said = text(&output.stdout) + &text(&output.stderr);
        assert!(!output.status.success(), "{said}");
        assert!(said.contains("refused: branch-moved"), "{said}");
        assert!(said.contains("Git has landed the commits"), "{said}");
        for wrong in ["status 0", "as it was", "as they were", UNCHANGED] {
            assert!(!said.contains(wrong), "{wrong}: {said}");
        }
        assert_eq!(case.meta().base_commit, case.base);
        assert_eq!(case.meta().landing_started, Some(case.tip()));
        case
    };
    // A new commit of the owner on top.
    let case = moved(&[&commit]);
    let said = case.lands();
    assert!(
        said.contains("already contains the reviewed commit."),
        "{said}"
    );
    assert_eq!(case.meta().base_commit, case.tip());

    // The branch went back, and the owner is on another one.
    let case = moved(&[
        &["reset", "-q", "--hard", "HEAD~1"],
        &["switch", "-q", "elsewhere"],
    ]);
    case.project
        .must(&case.project.owner, &["switch", "-q", "main"]);
    assert!(case.lands().starts_with("Landed 1 commit"));
    assert_eq!(case.meta().base_commit, case.tip());
}

/// After the merge the note asks whether a taken-back commit is still there. A Git that cannot
/// answer must not drop it, and the landing that has already happened must still be written down.
#[test]
fn a_git_ended_by_force_does_not_drop_a_taken_back_commit() {
    let case = Case::new(AGENT_FILE);
    let mut meta = case.meta();
    meta.given = vec![case.base.clone()];
    meta.told = meta.given.clone();
    yards::write_copy_metadata(&case.layout.copy_meta_file, &meta).unwrap();
    let ask = format!("{}^{{commit}}", case.base);
    let mut child = case.command(&case.project.owner);
    child
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let (mut child, tracer) = hang_git_asking(
        &mut child,
        vec!["rev-parse".into(), "-q".into(), "--verify".into(), ask],
    );
    let Some(git) = tracer.found() else {
        let saw = tracer.end();
        let _ = child.wait();
        panic!("no Git asked: {saw}");
    };
    unsafe {
        // SAFETY: `git` is the Git this test left stopped, and SIGKILL takes only that pid.
        libc::kill(git, libc::SIGKILL);
    }
    let output = child.wait_with_output().unwrap();
    tracer.join();
    let said = text(&output.stdout) + &text(&output.stderr);
    assert!(output.status.success(), "{said}");
    assert!(
        case.meta().given.contains(&case.base),
        "the commit was dropped: {:?}",
        case.meta().given
    );
    assert_eq!(case.meta().told, case.meta().given);
}

#[test]
fn a_file_restored_after_a_landing_sets_the_json_warning_again() {
    let case = Case::new(AGENT_FILE);
    let project = &case.project;
    project.write("removed", "old contents");
    project.commit(&project.owner, "old version");
    let old = project.head(&project.owner);
    project.must(&project.owner, &["reset", "-q", "--hard", &case.base]);
    let file = &case.layout.copy_meta_file;
    let mut meta = case.meta();
    meta.given.push(old.clone());
    yards::write_copy_metadata(file, &meta).unwrap();
    let review = || {
        let mut handover = case.receive();
        handover.given = case.meta().given;
        let mut out = vec![];
        let report =
            sandyard::report::show_json_and_record(&case.layout.yard_id, file, &handover, &mut out)
                .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
        (
            sandyard::report::format_review_report(&report),
            json["taken_back"].clone(),
        )
    };
    let (text, warning) = review();
    assert!(text.contains("Your branch once had commits"));
    assert_eq!(warning["is_any"], true);
    case.lands();
    assert_eq!(case.meta().told, std::slice::from_ref(&old));
    case.agent(|copy| put(copy, "unrelated", "new"));
    let (text, warning) = review();
    assert!(text.starts_with("Risks\n"), "{text}");
    assert_eq!(warning["is_any"], false);
    case.agent(|copy| put(copy, "removed", "old contents"));
    let (text, warning) = review();
    assert!(text.contains(&format!("\"removed\" from {old}")), "{text}");
    assert_eq!(warning["files_total"], 1);
    assert_eq!(warning["is_any"], true, "{warning}");
}

// ------------------------------------------------------------------ interrupted landings

/// What a `land` that was killed between the merge and its note leaves: the folder after the
/// landing and the note from before it.
fn without_note(agent: fn(&Path)) -> Case {
    let case = Case::new(agent);
    let note = case.meta();
    case.lands();
    yards::write_copy_metadata(&case.layout.copy_meta_file, &note).unwrap();
    assert!(review_matches(&case.meta(), &case.tip()));
    case
}

#[test]
fn a_retried_landing_reports_startup_files_of_the_reviewed_tip() {
    for missing_review in [false, true] {
        let case = without_note(|copy| put(copy, "AGENTS.md", "start\n"));
        let tip = case.tip();
        let mut before = case.meta();
        before.landing_started = Some(tip.clone());
        before.landing_unsure = Some(tip.clone());
        yards::write_copy_metadata(&case.layout.copy_meta_file, &before).unwrap();
        case.agent(|copy| put(copy, "CLAUDE.md", "later\n"));
        if missing_review {
            fs::remove_dir_all(&case.layout.review_repo_dir).unwrap();
        }
        let output = case.land();
        assert!(output.status.success(), "{output:?}");
        let said = text(&output.stdout);
        assert!(
            said.contains("already contains the reviewed commit"),
            "{said}"
        );
        assert_eq!(case.meta().base_commit, tip);
        assert_eq!(case.head(), tip);
        assert!(!said.contains("CLAUDE.md"), "{said}");
        assert!(!said.contains("Before landing, review"), "{said}");
        if missing_review {
            assert!(said.contains("could not check the startup files"), "{said}");
        } else {
            assert!(
                said.contains("Files an agent can use at startup\n  \"AGENTS.md\""),
                "{said}"
            );
        }
        assert!(
            said.contains("comparison from before this landing is unavailable"),
            "{said}"
        );
    }
}

#[test]
fn a_landing_without_its_note_is_finished_by_the_next_command() {
    let there = "Your branch \"main\" already contains the reviewed commit.";
    let git = |case: &Case, args: &[&str]| case.project.must(&case.project.owner, args);

    let case = without_note(AGENT_FILE);
    let before = Snapshot::of(&case.project.root);
    assert!(case.lands().starts_with(there));
    before.same(&Snapshot::of(&case.project.root));
    case.refused(&[NOTHING_LEFT]);

    // `diff` does the same before it begins. The yard that it needs next does not start here.
    let case = without_note(AGENT_FILE);
    let diff = || {
        program(&case.project.root, &case.project.owner, "diff")
            .output()
            .unwrap()
    };
    let output = diff();
    assert!(text(&output.stdout).starts_with(there), "{output:?}");
    assert!(!text(&output.stderr).contains("moved"), "{output:?}");
    assert_eq!(case.meta().base_commit, case.tip());
    assert_eq!(case.meta().reviewed_commit, None);
    assert!(diff().stdout.is_empty(), "it says so only once");

    // The owner went on: with a commit, and on another branch.
    let case = without_note(AGENT_FILE);
    git(&case, &["commit", "-q", "--allow-empty", "-m", "later"]);
    git(&case, &["checkout", "-q", "other"]);
    assert!(case.lands().starts_with(there));
    // What the copy really lacks is now only the owner's own commit.
    git(&case, &["checkout", "-q", "main"]);
    case.refused(&["Your branch \"main\" has moved", &case.tip()]);

    // The owner took the landing back. Nothing is finished, and the commits can land again.
    let case = without_note(AGENT_FILE);
    git(&case, &["reset", "-q", "--hard", &case.base]);
    assert!(case.lands().starts_with("Landed 1 commit"));

    // A commit that only happens to be on the branch was not landed.
    let case = without_note(AGENT_FILE);
    let mut meta = case.meta();
    meta.reviewed_branch = Some("other".into());
    yards::write_copy_metadata(&case.layout.copy_meta_file, &meta).unwrap();
    case.refused(&["Your branch \"main\" has moved"]);
}

const THREE_FILES: fn(&Path) = |a| {
    put(a, "a-first.txt", "agent\n");
    put(a, "folder/one.txt", "agent\n");
    put(a, "z-last.txt", "agent\n");
    fs::remove_file(a.join("Letter.txt")).unwrap();
};

const INTERRUPTED: &str = "An earlier landing was interrupted";

/// The note from right before the merge, as a killed `land` leaves it.
fn mark(case: &Case) {
    let mut meta = case.meta();
    meta.landing_started = Some(case.tip());
    yards::write_copy_metadata(&case.layout.copy_meta_file, &meta).unwrap();
}

/// The last steps after an interruption: the stash shows the owner's new file, which then comes out.
fn look_and_take_out(case: &Case, said: &str, mine: &str) {
    assert!(!said.contains("stash apply"), "{said}");
    let look = case.git(&advice(said, "git log"));
    assert!(look.status.success(), "{look:?}");
    assert!(text(&look.stdout).contains("\n+owner"), "{look:?}");
    assert!(!case.owner(mine).exists());
    take_out(
        case,
        said,
        "git --literal-pathspecs checkout 'stash@{0}^3' --",
        mine,
    );
    assert_eq!(case.content(mine), "owner\n");
}

/// What the first landing has written must not stay behind as if it were the owner's.
#[test]
fn an_interrupted_landing_is_cleaned_up_when_the_commits_have_changed() {
    let case = Case::new(|a| {
        put(a, "Letter.txt", "agent\n");
        put(a, "a-first.txt", "agent\n");
        put(a, "folder/new.txt", "agent\n");
    });
    let mode = |m| fs::set_permissions(case.owner("folder"), Permissions::from_mode(m)).unwrap();
    mode(0o555);
    let output = case.land();
    mode(0o755);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(case.content("Letter.txt"), "agent\n");
    case.agent(|a| {
        put(a, "Letter.txt", "1\n2\n3\n");
        fs::remove_file(a.join("a-first.txt")).unwrap();
    });
    case.diff();
    case.project.write("own.txt", "owner\n");
    let said = case.refused(&[
        INTERRUPTED,
        "\"Letter.txt\": changed here",
        "\"a-first.txt\": a new file",
        "\"own.txt\": a new file",
    ]);
    // With only one of them, it still refuses.
    let letter = case.owner("Letter.txt");
    fs::write(&letter, "1\n2\n3\n").unwrap();
    case.refused(&[INTERRUPTED, "\"a-first.txt\""]);
    fs::write(&letter, "agent\n").unwrap();

    assert!(
        follow(&case, said.clone())
            .0
            .starts_with("Landed 2 commits")
    );
    assert_eq!(case.meta().landing_started, None);
    let status = ["status", "--porcelain"];
    assert_eq!(case.project.must(&case.project.owner, &status), "");
    assert_eq!(case.content("Letter.txt"), "1\n2\n3\n");
    assert!(!case.owner("a-first.txt").exists());
    look_and_take_out(&case, &said, "own.txt");
}

/// A converting filter, as Git LFS does: the folder holds other bytes than Git stores.
fn converting_filter(p: &TrapProject) {
    p.write(".gitattributes", "*.big filter=up\n");
    p.write("old.big", "1\n");
    p.commit(&p.owner, "filter");
    p.settings("[filter \"up\"]\n smudge = tr 1 X\n clean = tr X 1\n");
    fs::remove_file(p.owner.join("old.big")).unwrap();
    p.must(&p.owner, &["checkout", "-q", "old.big"]);
    assert_eq!(
        fs::read_to_string(p.owner.join("old.big")).unwrap(),
        "X\n",
        "control: the filter of an ordinary Git runs"
    );
}

/// After an interrupted landing every changed file is refused. A filter that Sandyard does not
/// run makes an untouched file look changed, and the stash then finds nothing to save.
#[test]
fn an_untouched_filtered_file_does_not_stop_the_landing_after_an_interruption() {
    let case = Case::of(TrapProject::harmless, converting_filter);
    case.agent(AGENT_FILE);
    case.diff();
    mark(&case);
    let said = case.lands();
    assert!(said.starts_with("Landed "), "{said}");
    assert_eq!(case.content("folder/one.txt"), "agent\n");
    assert_eq!(case.content("old.big"), "X\n");
}

/// Follows the commands of a leftover filtered file, then sees that the landing worked.
/// After the landing, only one of the two parts is followed, as an owner would.
fn follow_leftover(case: &Case, said: &str, edit: bool) {
    let edit_part = "If it held your edit:";
    let leftover_part = "If it held what the interrupted landing wrote:";
    assert!(said.contains(edit_part), "{said}");
    assert!(said.contains(leftover_part), "{said}");
    let (before, rest) = said.split_once(edit_part).unwrap();
    let (edits, leftovers) = rest.split_once(leftover_part).unwrap();
    let part = if edit { edits } else { leftovers };
    let root = &case.project.root;
    let names = ["old.big", "a/b.big", "a-b.big"].map(|name| case.owner(name));
    let is_edit = |text: &str| text.starts_with("EDIT");
    let read = |path: &PathBuf| fs::read_to_string(path).unwrap_or_default();
    let mode = |path: &PathBuf| fs::metadata(path).unwrap().mode() & 0o777;
    let edits: Vec<_> = names.iter().filter(|path| is_edit(&read(path))).collect();
    let modes: Vec<_> = edits.iter().map(|path| mode(path)).collect();
    let run = |text: &str| {
        for command in text.split('`').skip(1).step_by(2) {
            if command.starts_with("sandyard land") {
                let output = case.land();
                assert!(output.status.success(), "{output:?}");
                continue;
            }
            // Somebody else has opened each file that does not hold an edit right now.
            let readers = edits.iter().filter(|path| !is_edit(&read(path)));
            let readers: Vec<_> = readers.filter_map(|path| File::open(path).ok()).collect();
            let output = Command::new("bash")
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", &case.project.root)
                .envs(helpers_git::test_git::NO_AUTO_MAINTENANCE_ENV)
                .args(["-c", command])
                .current_dir(root)
                .output()
                .unwrap();
            assert!(output.status.success(), "{command}: {output:?}");
            for reader in readers {
                let seen = std::io::read_to_string(reader).unwrap();
                assert!(!is_edit(&seen), "{command}: others have read the edit");
            }
            for (path, before) in edits.iter().zip(&modes) {
                assert!(!is_edit(&read(path)) || mode(path) == *before, "{command}");
            }
            for name in ["saved", "saved-2", "saved-3"].map(|name| root.join(name)) {
                let copies = if name.is_dir() {
                    files_in(&name)
                } else {
                    vec![]
                };
                let holds = copies.iter().any(|path| is_edit(&read(path)));
                assert!(!holds || mode(&name) == 0o700, "{command}");
            }
        }
    };
    run(before);
    if !edit {
        fs::write(root.join("old.big"), "keep me").unwrap();
    }
    run(part);
    if !edit {
        assert_eq!(fs::read(root.join("old.big")).unwrap(), b"keep me");
    }
}

/// The interrupted landing touched the filtered file, so it is still refused. The printed steps
/// end, the landing works, and the owner's edit is still there.
fn leftover_filtered_file_can_be_put_back(
    prepare: impl Fn(&TrapProject),
    started: impl Fn(&Case, &str) -> String,
) {
    leftover_of_a_filter_can_be_put_back("\"up\"", "filter.up.required=false", prepare, started);
}

/// `filter` and `off` are what the message shows of the name of the filter.
fn leftover_of_a_filter_can_be_put_back(
    filter: &str,
    off: &str,
    prepare: impl Fn(&TrapProject),
    started: impl Fn(&Case, &str) -> String,
) {
    let case = Case::of(TrapProject::harmless, prepare);
    case.agent(|a| {
        put(a, "old.big", "2\n");
        put(a, "Letter.txt", "agent\n");
    });
    case.diff();
    let interrupted = case.tip();
    case.agent(|a| {
        put(a, "old.big", "1\n");
        put(a, "folder/one.txt", "agent\n");
    });
    case.diff();
    let mut meta = case.meta();
    meta.landing_started = Some(started(&case, &interrupted));
    yards::write_copy_metadata(&case.layout.copy_meta_file, &meta).unwrap();
    case.project.write("old.big", "EDIT\n");
    fs::set_permissions(case.owner("old.big"), Permissions::from_mode(0o600)).unwrap();
    let said = case.refused(&[
        INTERRUPTED,
        "\"old.big\": ",
        &format!("the filter {filter}"),
        "Look at it with your filter on",
        "put back the bytes that Git has with the filter switched off",
        "git --literal-pathspecs diff -- old.big",
        "mkdir -m 700 ../saved",
        "cp -pP --parents -- old.big ../saved",
        off,
        "If it held your edit:",
        "cp -pP --remove-destination -- ../saved/old.big old.big",
        "If it held what the interrupted landing wrote:",
        "rm -- old.big",
        "git --literal-pathspecs checkout -- old.big",
    ]);
    assert!(!said.contains("stash"), "{said}");
    let steers = |c: char| (c.is_control() && c != '\n') || c == '\u{202e}';
    assert!(!said.contains(steers), "{}", said.escape_debug());
    let look = case.git(&["diff".into(), "--".into(), "old.big".into()]);
    assert!(look.status.success(), "{look:?}");
    assert!(text(&look.stdout).contains("+EDIT"), "{look:?}");
    follow_leftover(&case, &said, true);
    assert_eq!(case.meta().landing_started, None);
    assert_eq!(case.content("folder/one.txt"), "agent\n");
    assert_eq!(case.content("old.big"), "EDIT\n");
    let mode = fs::metadata(case.owner("old.big")).unwrap().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(staged(&case, "old.big"), "1");
}

fn converting_required(p: &TrapProject) {
    converting_filter(p);
    p.settings("[filter \"up\"]\n required = true\n");
}

fn process_filter(required: bool) -> impl Fn(&TrapProject) {
    move |p| {
        p.write(".gitattributes", "*.big filter=up\n");
        p.write("old.big", "1\n");
        p.commit(&p.owner, "filter");
        let script = p.root.join("proc.py");
        fs::write(&script, PROCESS_FILTER).unwrap();
        let command = format!("python3 {}", script.display());
        p.settings(&format!("[filter \"up\"]\n process = {command}\n"));
        if required {
            p.settings("[filter \"up\"]\n required = true\n");
        }
        fs::remove_file(p.owner.join("old.big")).unwrap();
        p.must(&p.owner, &["checkout", "-q", "old.big"]);
        assert_eq!(
            fs::read_to_string(p.owner.join("old.big")).unwrap(),
            "X\n",
            "control: the filter of an ordinary Git runs"
        );
    }
}

const PROCESS_FILTER: &str = r#"
import sys
def read_pkt():
    hdr = sys.stdin.buffer.read(4)
    if not hdr:
        return None
    n = int(hdr, 16)
    if n == 0:
        return b""
    return sys.stdin.buffer.read(n - 4)
def write_pkt(data):
    sys.stdout.buffer.write(f"{len(data)+4:04x}".encode() + data)
    sys.stdout.buffer.flush()
def write_flush():
    sys.stdout.buffer.write(b"0000")
    sys.stdout.buffer.flush()
assert read_pkt() == b"git-filter-client\n"
assert read_pkt() == b"version=2\n"
while True:
    p = read_pkt()
    if p == b"":
        break
write_pkt(b"git-filter-server\n")
write_pkt(b"version=2\n")
write_flush()
while True:
    p = read_pkt()
    if p == b"":
        break
write_pkt(b"capability=clean\n")
write_pkt(b"capability=smudge\n")
write_flush()
while True:
    cmd = None
    while True:
        p = read_pkt()
        if p is None:
            sys.exit(0)
        if p == b"":
            break
        if p.startswith(b"command="):
            cmd = p.strip().split(b"=", 1)[1]
    content = b""
    while True:
        p = read_pkt()
        if p is None:
            sys.exit(0)
        if p == b"":
            break
        content += p
    if cmd == b"smudge":
        out = content.replace(b"1", b"X")
    elif cmd == b"clean":
        out = content.replace(b"X", b"1")
    else:
        out = content
    write_pkt(b"status=success\n")
    write_flush()
    i = 0
    while i < len(out):
        write_pkt(out[i:i+65516])
        i += 65516
    write_flush()
    write_flush()
"#;

#[test]
fn a_filtered_file_of_an_interrupted_landing_can_be_put_back() {
    leftover_filtered_file_can_be_put_back(converting_filter, |_, tip| tip.into());
    leftover_filtered_file_can_be_put_back(converting_required, |_, tip| tip.into());
    leftover_filtered_file_can_be_put_back(process_filter(false), |_, tip| tip.into());
    leftover_filtered_file_can_be_put_back(process_filter(true), |_, tip| tip.into());
}

/// The project chooses the name of a filter, and Git takes nearly every byte in it. The owner sees
/// what is in it, and the commands work all the same.
#[test]
fn the_name_of_a_filter_does_not_steer_the_terminal() {
    const NAME: &str = "up\x1b]52;c;QUJD\x07'\u{202e}";
    let hostile = |p: &TrapProject| {
        converting_filter(p);
        p.write(".gitattributes", &format!("*.big filter={NAME}\n"));
        p.settings(&format!(
            "[filter \"{NAME}\"]\n smudge = tr 1 X\n clean = tr X 1\n"
        ));
        p.commit(&p.owner, "a filter with a hostile name");
        assert_eq!(fs::read_to_string(p.owner.join("old.big")).unwrap(), "X\n");
    };
    leftover_of_a_filter_can_be_put_back(
        r#""up\x1b]52;c;QUJD\x07'\u{202e}""#,
        r"-c $'filter.up\x1b]52;c;QUJD\x07\x27\xe2\x80\xae.required=false'",
        hostile,
        |_, tip| tip.into(),
    );
}

#[test]
fn a_filtered_file_is_refused_when_the_interrupted_landing_cannot_be_read() {
    leftover_filtered_file_can_be_put_back(converting_filter, |_, _| "0".repeat(40));
}

/// Two names that a flattened copy would save as one file. Both edits must still be there.
fn two_filtered_names(p: &TrapProject) {
    converting_filter(p);
    fs::create_dir(p.owner.join("a")).unwrap();
    p.write("a/b.big", "1\n");
    p.write("a-b.big", "1\n");
    p.commit(&p.owner, "more");
    for name in ["a/b.big", "a-b.big"] {
        fs::remove_file(p.owner.join(name)).unwrap();
        p.must(&p.owner, &["checkout", "-q", name]);
        assert_eq!(
            fs::read_to_string(p.owner.join(name)).unwrap(),
            "X\n",
            "control: the filter of an ordinary Git runs"
        );
    }
}

#[test]
fn two_filtered_names_keep_both_edits_when_they_are_saved() {
    let case = Case::of(TrapProject::harmless, two_filtered_names);
    case.agent(|a| {
        put(a, "a/b.big", "2\n");
        put(a, "a-b.big", "2\n");
        put(a, "Letter.txt", "agent\n");
    });
    case.diff();
    let interrupted = case.tip();
    case.agent(|a| {
        put(a, "a/b.big", "1\n");
        put(a, "a-b.big", "1\n");
        put(a, "folder/one.txt", "agent\n");
    });
    case.diff();
    let mut meta = case.meta();
    meta.landing_started = Some(interrupted);
    yards::write_copy_metadata(&case.layout.copy_meta_file, &meta).unwrap();
    case.project.write("a/b.big", "EDIT-AB\n");
    case.project.write("a-b.big", "EDIT-FLAT\n");
    let said = case.refused(&[
        INTERRUPTED,
        "\"a/b.big\": ",
        "\"a-b.big\": ",
        "mkdir -m 700 ../saved",
        "--parents -- a-b.big a/b.big ../saved",
        "If it held your edit:",
        "cp -pP --remove-destination -- ../saved/a/b.big a/b.big",
        "cp -pP --remove-destination -- ../saved/a-b.big a-b.big",
        "If it held what the interrupted landing wrote:",
    ]);
    follow_leftover(&case, &said, true);
    assert_eq!(case.meta().landing_started, None);
    assert_eq!(case.content("folder/one.txt"), "agent\n");
    assert_eq!(case.content("a/b.big"), "EDIT-AB\n");
    assert_eq!(case.content("a-b.big"), "EDIT-FLAT\n");
}

/// The interrupted landing wrote stored bytes. Putting the saved file back would keep those
/// bytes as a change of the owner. Git must write the file again, with the filter.
fn leftover_from_the_interrupted_landing_is_written_again(prepare: impl Fn(&TrapProject)) {
    let case = Case::of(TrapProject::harmless, prepare);
    case.agent(|a| {
        put(a, "old.big", "2\n");
        put(a, "Letter.txt", "agent\n");
    });
    case.diff();
    let interrupted = case.tip();
    case.agent(|a| {
        put(a, "old.big", "1\n");
        put(a, "folder/one.txt", "agent\n");
    });
    case.diff();
    let mut meta = case.meta();
    meta.landing_started = Some(interrupted);
    yards::write_copy_metadata(&case.layout.copy_meta_file, &meta).unwrap();
    case.project.write("old.big", "2\n");
    let said = case.refused(&[
        INTERRUPTED,
        "git --literal-pathspecs diff -- old.big",
        "If it held your edit:",
        "If it held what the interrupted landing wrote:",
        "rm -- old.big",
        "git --literal-pathspecs checkout -- old.big",
    ]);
    let look = case.git(&["diff".into(), "--".into(), "old.big".into()]);
    assert!(look.status.success(), "{look:?}");
    assert!(text(&look.stdout).contains("+2"), "{look:?}");
    assert!(!text(&look.stdout).contains("+EDIT"), "{look:?}");
    follow_leftover(&case, &said, false);
    assert_eq!(case.meta().landing_started, None);
    assert_eq!(case.content("folder/one.txt"), "agent\n");
    assert_eq!(case.content("old.big"), "X\n");
}

#[test]
fn a_leftover_from_the_interrupted_landing_is_written_again_by_git() {
    leftover_from_the_interrupted_landing_is_written_again(converting_filter);
    leftover_from_the_interrupted_landing_is_written_again(converting_required);
    leftover_from_the_interrupted_landing_is_written_again(process_filter(false));
    leftover_from_the_interrupted_landing_is_written_again(process_filter(true));
}

/// A folder of the save name that is already there must stop the owner before a copy overwrites it.
#[test]
fn a_save_folder_that_is_already_there_stops_before_anything_is_overwritten() {
    let case = Case::of(TrapProject::harmless, converting_filter);
    case.agent(|a| {
        put(a, "old.big", "2\n");
        put(a, "Letter.txt", "agent\n");
    });
    case.diff();
    let interrupted = case.tip();
    case.agent(|a| {
        put(a, "old.big", "1\n");
        put(a, "folder/one.txt", "agent\n");
    });
    case.diff();
    let mut meta = case.meta();
    meta.landing_started = Some(interrupted);
    yards::write_copy_metadata(&case.layout.copy_meta_file, &meta).unwrap();
    case.project.write("old.big", "EDIT\n");
    put(&case.project.root, "saved/old.big", "KEEP\n");
    let said = case.refused(&[INTERRUPTED, "&& mkdir -m 700 ../saved-2`"]);
    // Somebody else makes the folder right after the answer.
    let saved = case.project.root.join("saved-2");
    fs::create_dir(&saved).unwrap();
    fs::write(saved.join("keep"), "KEEP\n").unwrap();
    let mkdir = said
        .split('`')
        .skip(1)
        .step_by(2)
        .find(|command| command.contains("&& mkdir "))
        .unwrap();
    let output = Command::new("/bin/sh")
        .args(["-c", mkdir])
        .current_dir(&case.project.root)
        .output()
        .unwrap();
    assert!(!output.status.success(), "{mkdir}: {output:?}");
    assert_eq!(
        fs::read_to_string(saved.join("keep")).unwrap(),
        "KEEP\n",
        "the folder that was already there must stay"
    );
    assert_eq!(case.content("old.big"), "EDIT\n");
    assert!(!saved.join("old.big").exists());

    // The next answer leads through, and touches neither folder.
    let said = case.refused(&["&& mkdir -m 700 ../saved-3`"]);
    follow_leftover(&case, &said, true);
    assert_eq!(case.content("old.big"), "EDIT\n");
    assert_eq!(staged(&case, "old.big"), "1");
    for kept in ["saved/old.big", "saved-2/keep"] {
        let text = fs::read_to_string(case.project.root.join(kept));
        assert_eq!(text.unwrap(), "KEEP\n");
    }
}

#[test]
fn a_merge_that_was_cut_off_is_named_and_not_finished() {
    let many: fn(&Path) = |a| {
        THREE_FILES(a);
        for number in 0..30 {
            put(a, &format!("many/{number:02}"), "agent\n");
        }
    };
    type State = fn(&Case);
    let cut_off: State = |case| {
        for number in 0..29 {
            case.project.write(&format!("many/{number:02}"), "agent\n");
        }
        // Git was killed while it wrote this one. The index and the branch are old.
        case.project.write("many/29", "age");
        case.project.write("a-first.txt", "agent\n");
        case.project.write("folder/one.txt", "agent\n");
        fs::remove_file(case.owner("Letter.txt")).unwrap();
    };
    // Git was killed between the index and the branch. All is written and staged.
    let staged: State = |case| {
        let receiving = case.layout.review_repo_dir.to_str().unwrap();
        let git = |args: &[&str]| case.project.must(&case.project.owner, args);
        git(&["fetch", "-q", receiving, &case.tip()]);
        git(&["read-tree", "-m", "-u", &case.base, &case.tip()]);
    };
    for (agent, state) in [(many, cut_off), (many, staged)] {
        let case = Case::new(agent);
        fs::create_dir(case.owner("many")).unwrap();
        state(&case);
        case.project.write("own.txt", "owner\n");
        // Without the note nothing is said about an interruption, whatever the files hold.
        let said = case.refused(&["or the commits would overwrite them"]);
        assert!(!said.contains(INTERRUPTED), "{said}");
        mark(&case);
        case.refused(&[INTERRUPTED, "\n  and "]);
        // A new review does not hide that something is left.
        case.diff();
        let said = case.refused(&[INTERRUPTED]);
        assert!(follow(&case, said.clone()).0.starts_with("Landed 1 commit"));
        assert_eq!(moved(&case), 0);
        assert_eq!(case.meta().landing_started, None);
        assert_eq!(case.content("many/29"), "agent\n");
        look_and_take_out(&case, &said, "own.txt");
    }

    // A folder became a link, and Git was killed right after that.
    let case = Case::new(AGENT_FOLDER_TO_LINK);
    fs::remove_dir_all(case.owner("folder")).unwrap();
    symlink("../outside", case.owner("folder")).unwrap();
    mark(&case);
    follow(&case, case.refused(&[INTERRUPTED]));

    // Git was killed before it wrote anything. Then nothing is in the way.
    let case = Case::new(THREE_FILES);
    mark(&case);
    case.lands();
    assert_eq!(case.meta().landing_started, None);
}

/// Stops an ordinary Git in the middle of its work. Every command after the last `;` may fail.
const UNFINISHED: &[(&str, &str)] = &[
    ("MERGE_HEAD", "merge side"),
    ("rebase-merge", "rebase side"),
    (
        "rebase-apply",
        "format-patch -q -o ../patch main..side;am ../patch/0001-side.patch",
    ),
    ("CHERRY_PICK_HEAD", "cherry-pick side"),
    ("REVERT_HEAD", "revert --no-commit HEAD"),
    // The first of two has a conflict. After the commit that solves it, only this folder is left.
    (
        "sequencer",
        "cherry-pick side side~1;checkout --theirs shared.txt;commit -qam solved;reset -q --soft HEAD~1",
    ),
];

#[test]
fn an_unfinished_work_of_the_owner_is_not_disturbed() {
    for (file, lines) in UNFINISHED {
        println!("{file}");
        let case = Case::of(TrapProject::harmless, |p| {
            p.must(&p.owner, &["checkout", "-q", "-b", "side", "HEAD~1"]);
            for number in 1..=2 {
                p.write("shared.txt", &format!("side {number}\n"));
                p.commit(&p.owner, "side");
            }
            p.must(&p.owner, &["checkout", "-q", "main"]);
        });
        case.agent(|a| put(a, "new.txt", "agent\n"));
        case.diff();
        for line in lines.split(';') {
            run(case
                .project
                .plain(&case.project.owner)
                .args(line.split(' ')));
        }
        let there = |file: &str| case.owner(".git").join(file).exists();
        let others = UNFINISHED.iter().filter(|(other, _)| there(other));
        let others: Vec<_> = others.map(|(other, _)| other).collect();
        assert!(there(file), "control: {others:?}");
        assert!(*file != "sequencer" || others == [file], "{others:?}");
        let left = format!(
            "It has left \"{}\"",
            case.owner(".git").join(file).display()
        );
        case.refused(&[&left, "`git status` says how to finish or end"]);
    }
}

#[test]
fn a_lock_file_of_git_stops_the_landing_before_it_begins() {
    for lock in LOCKS {
        let case = Case::new(AGENT_FILE);
        let path = case.owner(".git").join(lock);
        fs::write(&path, "").unwrap();
        case.refused(&[&format!("It has left \"{}\"", path.display())]);
        fs::remove_file(path).unwrap();
        case.lands();
    }
}

#[test]
fn git_can_stop_halfway_and_the_answer_says_so() {
    let case = Case::new(|a| {
        put(a, "a-first.txt", "agent\n");
        put(a, "folder/new.txt", "agent\n");
    });
    let mode = |m| fs::set_permissions(case.owner("folder"), Permissions::from_mode(m)).unwrap();
    mode(0o555);
    let output = case.land();
    mode(0o755);
    let said = text(&output.stderr);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        said.contains("unable to create file folder/new.txt"),
        "{said}"
    );
    assert!(
        said.contains("already written or removed 1 file."),
        "{said}"
    );
    assert!(said.contains("run `sandyard land` again"), "{said}");
    assert!(!said.contains(UNCHANGED), "{said}");
    assert_eq!(case.head(), case.base);
    follow(&case, case.refused(&[INTERRUPTED, "\"a-first.txt\""]));
}

#[test]
fn a_closed_output_does_not_stop_a_landing() {
    let case = Case::new(AGENT_FILE);
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let mut land = case.command(&case.project.owner);
    let output = land.stdout(writer).stderr(Stdio::piped()).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    // Beside other programs the disk can be slow.
    let said = text(&output.stderr);
    assert!(said.is_empty() || said == WAITS, "{output:?}");
    assert_eq!(case.head(), case.tip());
    assert_eq!(case.meta().base_commit, case.tip());
}

/// No file may grow beyond 64 KiB, as on a full disk, and the note is longer than that. The signal
/// for this limit is ignored, so a write only fails.
#[test]
fn a_note_that_cannot_be_written_does_not_hide_the_landing() {
    let limited = |case: &Case| {
        let mut meta = case.meta();
        meta.secret_warnings = vec!["x".repeat(100 << 10)];
        yards::write_copy_metadata(&case.layout.copy_meta_file, &meta).unwrap();
        let land = case.command(&case.project.owner);
        let mut shell = Command::new("/usr/bin/bash");
        let envs = land
            .get_envs()
            .filter_map(|(name, value)| Some((name, value?)));
        shell
            .env_clear()
            .envs(envs)
            .current_dir(&case.project.owner);
        let line = "trap '' XFSZ; ulimit -f 64; exec \"$0\" land";
        let output = shell
            .args(["-c", line])
            .arg(land.get_program())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        text(&output.stderr)
    };
    let case = without_note(AGENT_FILE);
    let said = limited(&case);
    let there = "The commits are on your branch, but Sandyard could not write that down: ";
    assert!(said.contains(there), "{said}");
    assert!(
        said.contains("The next `sandyard land` finishes this."),
        "{said}"
    );
    assert!(
        case.lands()
            .starts_with("Your branch \"main\" already contains the reviewed commit")
    );

    // The note from before the merge fails first. Then Git does not begin.
    let case = Case::new(AGENT_FILE);
    let before = Snapshot::of(&case.project.root);
    let said = limited(&case);
    assert!(said.contains(UNCHANGED) && !said.contains(there), "{said}");
    before.same(&Snapshot::of(&case.project.root));
}

/// Git cannot write the first file, so there is nothing to go on with.
#[test]
fn a_merge_that_has_written_nothing_leaves_no_note() {
    let case = Case::new(|a| put(a, "new.txt", "agent\n"));
    let mode = |m| fs::set_permissions(&case.project.owner, Permissions::from_mode(m)).unwrap();
    mode(0o555);
    let output = case.land();
    mode(0o755);
    let said = text(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let same = "Your files and your branch are as they were.";
    assert!(
        said.contains("unable to create file") && said.contains(same),
        "{said}"
    );
    assert_eq!(case.meta().landing_started, None);
    assert_eq!(case.head(), case.base);
    case.lands();
}

/// The commits break a settings file that the project includes, so Git cannot answer any more.
#[test]
fn landed_settings_that_git_cannot_read_do_not_hide_the_landing() {
    let case = Case::new(|a| put(a, "project.gitconfig", "[broken\n"));
    let output = case.land();
    let said = text(&output.stderr);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        said.contains("Git does not say whether the commits have landed"),
        "{said}"
    );
    assert!(said.contains("project.gitconfig"), "{said}");
    assert!(!said.contains(UNCHANGED), "{said}");
    assert_eq!(case.head(), case.tip());
    case.project.write("project.gitconfig", "");
    assert!(
        case.lands()
            .starts_with("Your branch \"main\" already contains the reviewed commit.")
    );
}

// ------------------------------------------------------------------ a sudden end

/// What a killed Git can leave, in the order in which `land` looks for it.
const LOCKS: [&str; 4] = [
    "index.lock",
    "ORIG_HEAD.lock",
    "HEAD.lock",
    "refs/heads/main.lock",
];

/// Numbers of the processes that work in this folder.
fn working_in(folder: &Path) -> Vec<i32> {
    let processes = fs::read_dir("/proc").unwrap().flatten();
    let numbers = processes.filter_map(|p| p.file_name().to_str()?.parse().ok());
    numbers
        .filter(|number| {
            fs::read_link(format!("/proc/{number}/cwd")).is_ok_and(|cwd| cwd.starts_with(folder))
        })
        .collect()
}

/// The facts of the last landing are there. It went from this commit to what the agent has now.
fn is_recorded(case: &Case, from: &str) {
    let Some(LastLanding::Recorded(facts)) = case.meta().last_landing else {
        panic!("no facts: {:?}", case.meta());
    };
    assert_eq!((&*facts.base_commit, facts.head_commit), (from, case.tip()));
    assert_eq!((facts.shown_by_diff, facts.last_test), (true, None));
}

/// Kills one `land` when `now` says so, with its Git or without, and checks everything after it.
/// Returns in which state it was found.
fn kill_and_go_on(files: usize, with_git: bool, now: impl Fn(&Case, Instant) -> bool) -> String {
    let case = Case::new(|a| {
        put(a, "folder/one.txt", "agent\n");
        for number in 0..files {
            put(a, &format!("many/{number:04}"), "agent\n");
        }
    });
    case.project.write("folder/two.txt", "owner\n");
    case.project.write("own.txt", "owner\n");
    case.project.write("own.private", "owner\n");
    let owner = &case.project.owner;
    let mut land = case
        .command(owner)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let start = Instant::now();
    while land.try_wait().unwrap().is_none() && !now(&case, start) {
        assert!(start.elapsed() < Duration::from_secs(60));
        std::thread::yield_now();
    }
    // `land` gives each Git a group of its own, with the number of its only child.
    let children = format!("/proc/{0}/task/{0}/children", land.id());
    let children = fs::read_to_string(children).unwrap_or_default();
    // Not collected yet, so the number is still its own. An error means that it has ended.
    let _ = land.kill();
    if with_git {
        for child in children.split_whitespace() {
            let group: i32 = child.parse().unwrap();
            assert!(group > 1);
            // SAFETY: the call takes two numbers. The group was started a moment ago by `land`,
            // which this test started. An error means that it has ended.
            unsafe { libc::kill(-group, libc::SIGKILL) };
        }
    }
    land.wait().unwrap();
    // What was not killed goes on to its end. The folder belongs to this test alone.
    let end = Instant::now() + Duration::from_secs(60);
    while !working_in(owner).is_empty() {
        assert!(Instant::now() < end, "still there: {:?}", working_in(owner));
        std::thread::sleep(Duration::from_millis(2));
    }

    let landed = case.head() == case.tip();
    assert!(landed || case.head() == case.base);
    let note = case.meta();
    let noted = note.base_commit == case.tip();
    assert!(landed || !noted, "a note without a landing");
    // The facts of a landing are nowhere before it is noted, and nobody makes them up afterwards.
    let is_open = note.landing_started.is_some() || note.landing_unsure.is_some();
    assert!(!noted || !is_open, "{note:?}");
    match noted {
        true => is_recorded(&case, &case.base),
        false => assert_eq!(note.last_landing, None),
    }
    let mut locks = 0;
    for lock in LOCKS {
        let path = case.owner(".git").join(lock);
        if path.exists() {
            assert!(with_git, "Git was not killed, and has left {lock}");
            // Git can have moved the branch already. Then there is nothing to refuse.
            if !landed {
                case.refused(&[&path.display().to_string()]);
            }
            fs::remove_file(path).unwrap();
            locks += 1;
        }
    }
    let state = match (landed, noted) {
        (true, true) => {
            case.refused(&[NOTHING_LEFT]);
            "noted"
        }
        (true, false) => {
            assert_eq!(note.landing_started, Some(case.tip()));
            // A start and `delete` need a real yard for that, so `tests/result.rs` asks them.
            for command in ["diff", "undo"] {
                let mut other = program(&case.project.root, owner, command);
                let output = other.output().unwrap();
                let said = text(&output.stderr);
                assert_eq!(output.status.code(), Some(1), "{command}: {output:?}");
                assert!(said.contains("interrupted-landing"), "{command}: {said}");
                assert_eq!(case.meta(), note, "{command}");
            }
            assert!(
                case.lands()
                    .starts_with("Your branch \"main\" already contains the reviewed commit.")
            );
            "landed"
        }
        _ => {
            let status = |name| {
                let status = ["status", "--porcelain", "-uall", "--", name];
                case.project.must(owner, &status)
            };
            let status = status("many") + &status("folder/one.txt");
            // Git can be killed in the middle of one file, which then looks like an edit.
            let untouched = status.is_empty();
            assert!(untouched || with_git, "Git was not killed: {status}");
            if case.meta().landing_started.is_some() {
                let said = case.refused(&[INTERRUPTED]);
                assert!(follow(&case, said.clone()).0.starts_with("Landed 1 commit"));
                // Only the owner's work has an obstacle that must be moved by hand, and not this.
                assert_eq!(moved(&case), 0);
                take_out(
                    &case,
                    &said,
                    "git --literal-pathspecs checkout stash@{0} --",
                    "folder/two.txt",
                );
                take_out(
                    &case,
                    &said,
                    "git --literal-pathspecs checkout 'stash@{0}^3' --",
                    "own.txt",
                );
            } else {
                assert!(untouched, "no note: {status}");
                assert!(case.lands().starts_with("Landed 1 commit"));
            }
            if untouched { "untouched" } else { "cut off" }
        }
    };
    assert_eq!(case.head(), case.tip());
    assert_eq!(case.content("folder/one.txt"), "agent\n");
    for number in 0..files {
        assert_eq!(case.content(&format!("many/{number:04}")), "agent\n");
    }
    for mine in ["folder/two.txt", "own.txt", "own.private"] {
        assert_eq!(case.content(mine), "owner\n", "{mine}");
    }
    match is_open {
        true => assert_eq!(case.meta().last_landing, Some(LastLanding::NotKnown(()))),
        false => is_recorded(&case, &case.base),
    }
    // The next landing in one go has facts again. The owner's files can be staged after the way out.
    case.project.must(owner, &["reset", "-q"]);
    let from = case.tip();
    case.agent(|a| put(a, "later.txt", "agent\n"));
    case.diff();
    assert!(case.lands().starts_with("Landed 1 commit"));
    is_recorded(&case, &from);
    format!("{state}{}", if locks > 0 { ", lock files" } else { "" })
}

#[test]
fn killed_at_chosen_moments() {
    let arrived = |case: &Case, _| {
        let tip = case.tip_on_disk();
        tip.exists()
    };
    let locked = |case: &Case, _| case.owner(".git/index.lock").exists();
    let written = |case: &Case, _| case.owner("many/0000").exists();
    let moved = |case: &Case, _| case.head() != case.base;
    type Moment<'a> = &'a dyn Fn(&Case, Instant) -> bool;
    let moments: [(&str, Moment); 4] = [
        ("the commit has arrived", &arrived),
        ("Git begins to merge", &locked),
        ("the first file is there", &written),
        ("the branch has moved", &moved),
    ];
    for (name, moment) in moments {
        for with_git in [false, true] {
            let state = kill_and_go_on(1500, with_git, moment);
            println!("{name}, Git killed too: {with_git}: {state}");
        }
    }
}

#[test]
fn killed_at_many_moments() {
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        let _ = writeln!(std::io::stdout(), "SKIPPED: many kills run on GitHub only");
        return;
    }
    // How long a whole landing takes here.
    let start = Instant::now();
    assert_eq!(kill_and_go_on(200, false, |_, _| false), "noted");
    let case = Case::new(AGENT_FILE);
    let once = Instant::now();
    case.lands();
    let whole = once.elapsed() * 2;
    let states = Mutex::new(BTreeMap::new());
    let count = |state| *states.lock().unwrap().entry(state).or_insert(0) += 1;
    // Each round has a project of its own, so four can go at the same time.
    std::thread::scope(|threads| {
        for first in 0..4 {
            let count = &count;
            threads.spawn(move || {
                for round in (first..120u32).step_by(4) {
                    let moment = whole * (round / 2) / 60;
                    let with_git = round % 2 == 1;
                    count(kill_and_go_on(200, with_git, |_, start| {
                        start.elapsed() >= moment
                    }));
                }
                // Most moments lie before the merge. These lie in it.
                for round in (first..60u32).step_by(4) {
                    count(kill_and_go_on(200, true, |case, _| {
                        case.owner(&format!("many/{:04}", round * 3)).exists()
                    }));
                }
            });
        }
    });
    let states = states.into_inner().unwrap();
    let _ = writeln!(
        std::io::stdout(),
        "KILLED 180 times in {:?}: {states:?}",
        start.elapsed()
    );
    assert!(states.keys().any(|s| s.starts_with("untouched")));
    assert!(states.keys().any(|s| s.starts_with("cut off")));
}

impl Case {
    /// The file of the last commit among the objects of the owner, if it came by itself.
    fn tip_on_disk(&self) -> PathBuf {
        let tip = fs::read_to_string(self.layout.copy_dir.join(".git/refs/heads/main")).unwrap();
        let (folder, rest) = tip.trim().split_at(2);
        self.owner(".git/objects").join(folder).join(rest)
    }
}

// ------------------------------------------------------------------ on the disk

/// `land` under strace, which writes the calls to `log` and can answer some of them itself. This one
/// really waits for the disk.
fn traced_land(case: &Case, log: &Path, inject: &str) -> Output {
    traced(case, log, inject).output().unwrap()
}

fn traced(case: &Case, log: &Path, inject: &str) -> Command {
    let land = case.command(&case.project.owner);
    let mut trace = Command::new("/usr/bin/strace");
    let set = |(name, value): (_, Option<_>)| Some((name, value?));
    trace
        .env_clear()
        .envs(land.get_envs().filter_map(set))
        .env_remove("SANDYARD_TEST_DISK")
        .args(["-f", "-y", "-qq", "-s", "4096", "-e", "signal=none"])
        .args([
            "-e",
            "trace=syncfs,fsync,rename,renameat,renameat2,link,linkat",
        ]);
    if !inject.is_empty() {
        trace.args(["-e", &format!("inject=syncfs:{inject}")]);
    }
    trace
        .arg("-o")
        .arg(log)
        .arg(land.get_program())
        .args(land.get_args())
        .current_dir(&case.project.owner);
    trace
}

/// The steps of a landing in the order of the trace: `objects`, `branch`, `note`, and `disk` for a wait
/// until the disk has everything. The same step again is not repeated.
fn steps(case: &Case, log: &Path) -> Vec<&'static str> {
    let trace = fs::read_to_string(log).unwrap();
    let git = case.owner(".git");
    let objects = format!("\"{}/objects/", git.display());
    let (near, branch) = ("\".git/objects/", "refs/heads/main\"");
    let note = case.layout.copy_meta_file.file_name().unwrap();
    let note = format!("/{}\"", note.to_str().unwrap());
    let place = format!("<{}", git.display());
    let mut steps = vec![];
    for line in trace.lines() {
        let step = if line.contains("syncfs(") {
            assert!(line.contains(&place) && line.ends_with("= 0"), "{line}");
            "disk"
        } else if line.contains(&objects) || line.contains(near) {
            "objects"
        } else if line.contains(branch) {
            "branch"
        } else if line.contains(&note) {
            "note"
        } else {
            continue;
        };
        if steps.last() != Some(&step) {
            steps.push(step);
        }
    }
    assert!(!steps.is_empty(), "{trace}");
    steps
}

/// Whoever builds Sandyard from its source gets the wait, also without `--release`. Only a test asks this
/// program to leave it out or to note it.
#[test]
fn only_a_test_that_asks_for_it_leaves_the_wait_out() {
    for ask in [None, Some(""), Some("1"), Some("skip"), Some("noted")] {
        let case = Case::in_memory(AGENT_FILE);
        let root = &case.project.root;
        let (log, noted) = (root.join("trace"), root.join("noted"));
        let mut land = traced(&case, &log, "");
        if let Some(ask) = ask {
            let place = (ask == "noted").then_some(noted.as_os_str());
            land.env("SANDYARD_TEST_DISK", place.unwrap_or(ask.as_ref()));
        }
        let output = land.output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let waits = fs::read_to_string(&log).unwrap().matches("syncfs(").count();
        let expected = match ask {
            Some("skip" | "noted") => 0,
            _ => 2,
        };
        assert_eq!(waits, expected, "{ask:?}");
        let git = format!("{}\n", case.owner(".git").display());
        let expected = (ask == Some("noted")).then(|| git.repeat(2));
        assert_eq!(fs::read_to_string(&noted).ok(), expected, "{ask:?}");
    }
}

/// `delete` and `prune` remove the only other copy of what has landed. So the disk has the objects
/// before a branch names them, and the branch before the note calls it landed.
#[test]
fn what_has_landed_is_on_the_disk_before_the_yard_says_so() {
    let case = Case::in_memory(AGENT_FILE);
    let log = case.project.root.join("trace");
    let before = case.meta();
    let output = traced_land(&case, &log, "");
    assert!(output.status.success(), "{output:?}");
    assert_eq!(case.head(), case.tip());
    // The first note says that nobody knows what the disk has, and the second one that Git begins.
    let order = ["note", "objects", "disk", "note", "branch", "disk", "note"];
    assert_eq!(steps(&case, &log), order);
    // The names in the folder of the yard follow each note. The project can be on another disk.
    let trace = fs::read_to_string(&log).unwrap();
    let note = format!("/{}\"", last_name(&case.layout.copy_meta_file));
    let yard = format!("<{}>", case.layout.yard_dir.display());
    let mut lines = trace
        .lines()
        .skip_while(|line| !line.contains(&note))
        .peekable();
    while let Some(line) = lines.next() {
        let next = lines.peek().copied().unwrap_or_default();
        assert!(
            !line.contains(&note) || next.contains("fsync(") && next.contains(&yard),
            "{line}\n{next}"
        );
    }

    // Nobody has waited after a merge by hand, or after the `land` of an older Sandyard. After one that
    // was killed, an error of the disk can be told already, so the commits are written again.
    for (unsure, order) in [
        (None, &["note", "disk", "note"][..]),
        (Some(case.tip()), &["objects", "disk", "note"]),
    ] {
        let mut note = before.clone();
        note.landing_started = Some(case.tip());
        note.landing_unsure = unsure;
        yards::write_copy_metadata(&case.layout.copy_meta_file, &note).unwrap();
        let output = traced_land(&case, &log, "");
        assert!(output.status.success(), "{output:?}");
        assert!(text(&output.stdout).contains("already contains the reviewed commit."));
        assert_eq!(steps(&case, &log), order);
        assert_eq!(case.meta().base_commit, case.tip());
        assert_eq!(case.meta().landing_unsure, None);
    }
}

fn last_name(path: &Path) -> &str {
    path.file_name().unwrap().to_str().unwrap()
}

/// The packs in the owner's project.
fn packs(case: &Case) -> Vec<String> {
    let mut names = names_in(&case.owner(".git/objects/pack"));
    names.retain(|name| name.ends_with(".pack"));
    names
}

/// The commit of the agent is there without the objects that the first landing has written.
fn is_written_again(case: &Case) {
    let [pack] = &packs(case)[..] else {
        panic!("{:?}", packs(case));
    };
    let index = case.owner(".git/objects/pack").join(pack);
    let index = index.with_extension("idx");
    let owner = |words: &[&str]| case.project.must(&case.project.owner, words);
    let listed = owner(&["verify-pack", "-v", index.to_str().unwrap()]);
    let range = format!("{}..{}", case.base, case.tip());
    for object in owner(&["rev-list", "--objects", &range]).lines() {
        let id = object.split(' ').next().unwrap();
        assert!(listed.contains(id), "{object}:\n{listed}");
        let _ = fs::remove_file(case.owner(".git/objects").join(&id[..2]).join(&id[2..]));
    }
    owner(&["fsck", "--full"]);
    assert_eq!(owner(&["show", "HEAD:folder/one.txt"]), "agent");
}

/// The first disk wait failed. The agent then dropped the fetched commit
/// and the next review found nothing to land.
fn dropped_fetch() -> (Case, String) {
    let case = Case::new(AGENT_FILE);
    let tip = case.tip();
    let failed = traced_land(&case, &case.project.root.join("trace"), "error=EIO:when=1");
    assert_eq!(failed.status.code(), Some(1));
    assert!(
        text(&failed.stderr).contains("cannot make sure that the disk"),
        "{failed:?}"
    );
    assert_eq!(case.head(), case.base);
    case.project.must(
        &case.layout.copy_dir,
        &["reset", "-q", "--hard", &case.base],
    );
    assert!(case.diff().starts_with("No new commits"));
    let empty = case.meta();
    assert_eq!(empty.reviewed_commit, None);
    assert_eq!(empty.landing_started, None);
    assert_eq!(empty.landing_unsure.as_ref(), Some(&tip));
    (case, tip)
}

#[test]
fn a_dropped_fetch_the_owner_kept_finishes_the_disk_wait() {
    for keep in ["branch", "tag", "merge"] {
        let (case, tip) = dropped_fetch();
        let owner = |words: &[&str]| case.project.must(&case.project.owner, words);
        if keep == "merge" {
            owner(&["merge", "--ff-only", &tip]);
        } else {
            owner(&[keep, "kept", &tip]);
        }
        let mut expected = case.meta();
        expected.landing_unsure = None;
        let log = case.project.root.join("trace");
        let output = traced_land(&case, &log, "");
        assert!(output.status.success(), "{keep}: {output:?}");
        assert_eq!(
            text(&output.stdout),
            "The disk of your project has everything now that had landed from this yard."
        );
        assert_eq!(steps(&case, &log), ["objects", "disk", "note"]);
        assert_eq!(case.meta(), expected);
        assert_eq!(case.head(), if keep == "merge" { tip } else { case.base });
    }
}

#[test]
fn a_dropped_fetch_is_checked_again_after_the_disk_wait() {
    let (case, tip) = dropped_fetch();
    let before = case.meta();
    let log = case.project.root.join("trace");
    let mut land = traced(&case, &log, "delay_enter=3000000:when=1")
        .stderr(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut errors = std::io::BufReader::new(land.stderr.take().unwrap()).lines();
    assert_eq!(errors.next().unwrap().unwrap(), WAITS);
    // The first check is past. The owner now keeps the commit.
    case.project
        .must(&case.project.owner, &["tag", "kept", &tip]);
    let output = land.wait_with_output().unwrap();
    let said = errors.collect::<Result<Vec<_>, _>>().unwrap().join("\n");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(said.contains("refused: interrupted-landing"), "{said}");
    assert_eq!(case.meta(), before);
    let trace = fs::read_to_string(&log).unwrap();
    assert!(
        trace
            .lines()
            .any(|line| line.contains("syncfs(") && line.contains(" = 0")),
        "{trace}"
    );
    // On the next try the tag is already there and recovery can finish.
    assert!(
        case.lands()
            .contains("The disk of your project has everything")
    );
    assert_eq!(case.meta().landing_unsure, None);
}

#[test]
fn an_empty_review_cannot_close_an_earlier_landing_or_one_at_another_base() {
    let (case, tip) = dropped_fetch();
    let mut note = case.meta();
    let check = |note: &CopyMetadata, words: &str| {
        yards::write_copy_metadata(&case.layout.copy_meta_file, note).unwrap();
        case.refused(&["unreviewed-commit", words]);
    };
    let base = case
        .project
        .must(&case.project.owner, &["rev-parse", "HEAD^"]);
    for (to, on_disk) in [(&case.base, false), (&tip, true)] {
        note.landed = Some(sandyard::types::Landed {
            from: base.clone(),
            to: to.clone(),
            first: true,
            on_disk,
        });
        check(&note, NOTHING_LEFT);
    }
    note.landed = None;
    note.finished_review.as_mut().unwrap().end = tip;
    check(&note, "Run `sandyard diff` first");
}

#[test]
fn an_empty_review_after_an_interrupted_fetch_can_close_the_landing() {
    let (case, tip) = dropped_fetch();
    let mut empty = case.meta();
    let save = |note: &CopyMetadata| {
        yards::write_copy_metadata(&case.layout.copy_meta_file, note).unwrap()
    };

    let log = case.project.root.join("trace");
    assert!(packs(&case).is_empty());
    let failed = traced_land(&case, &log, "error=EIO:when=1");
    assert_eq!(failed.status.code(), Some(1));
    assert!(
        text(&failed.stderr).contains("cannot make sure that the disk"),
        "{failed:?}"
    );
    assert_eq!(case.meta(), empty);
    // The initial fetch left loose objects. Even this failed retry must
    // have written a new pack containing the dropped commit before waiting.
    let [pack] = &packs(&case)[..] else {
        panic!("{:?}", packs(&case));
    };
    let index = case
        .owner(".git/objects/pack")
        .join(pack)
        .with_extension("idx");
    let listed = case.project.must(
        &case.project.owner,
        &["verify-pack", "-v", index.to_str().unwrap()],
    );
    assert!(listed.contains(&format!("{tip} commit ")), "{listed}");

    let shallow = case.owner(".git/shallow");
    fs::write(&shallow, format!("{}\n", case.base)).unwrap();
    case.refused(&["interrupted-landing"]);
    fs::remove_file(shallow).unwrap();
    let mut started = empty.clone();
    started.landing_started = Some(tip);
    save(&started);
    case.refused(&["unreviewed-commit"]);
    let mut missing = empty.clone();
    missing.landing_unsure = Some("1".repeat(40));
    save(&missing);
    case.refused(&["interrupted-landing"]);
    save(&empty);

    let output = traced_land(&case, &log, "");
    assert_eq!(output.status.code(), Some(1));
    let said = text(&output.stderr);
    assert!(
        said.contains("unreviewed-commit") && said.contains("Nothing was left to land"),
        "{said}"
    );
    assert_eq!(case.head(), case.base);
    assert!(steps(&case, &log).ends_with(&["disk", "note"]));
    empty.landing_unsure = None;
    assert_eq!(case.meta(), empty);
    case.refused(&["unreviewed-commit"]);
}

#[test]
fn a_pruned_fetch_stays_open_until_the_owner_can_restore_it() {
    let (case, tip) = dropped_fetch();
    let owner = |words: &[&str]| case.project.must(&case.project.owner, words);
    let backup = "../backup.bundle";
    owner(&["tag", "saved", &tip]);
    owner(&["bundle", "create", backup, "refs/tags/saved"]);
    owner(&["tag", "-d", "saved"]);
    owner(&["prune", "--expire=now"]);
    let absent = case.git(&[
        "rev-parse".into(),
        "--verify".into(),
        "-q".into(),
        format!("{tip}^{{commit}}"),
    ]);
    assert_eq!(absent.status.code(), Some(1), "{absent:?}");
    case.refused(&[
        "interrupted-landing",
        "Keep the yard.",
        &tip,
        "restore it from a backup",
        "run `sandyard land` again",
    ]);
    owner(&["fetch", "-q", backup, "refs/tags/saved:refs/tags/saved"]);
    assert_eq!(owner(&["rev-parse", "saved"]), tip);
    assert!(
        case.lands()
            .contains("The disk of your project has everything")
    );
    assert_eq!(case.meta().landing_unsure, None);
    assert_eq!(case.head(), case.base);
}

/// strace answers for the disk. Nothing is called landed then.
#[test]
fn a_disk_that_does_not_take_the_commits_stops_the_landing() {
    let case = Case::in_memory(AGENT_FILE);
    let log = case.project.root.join("trace");
    let note = case.meta();
    let failed = |when: u8, words: &[&str]| {
        let output = traced_land(&case, &log, &format!("error=EIO:when={when}"));
        let said = text(&output.stderr);
        println!("{said}\n");
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        for word in words {
            assert!(said.contains(word), "expected {word:?}:\n{said}");
        }
    };
    let disk = "Sandyard cannot make sure that the disk has everything of ";
    let mut unsure = note.clone();
    unsure.landing_unsure = Some(case.tip());
    failed(1, &[disk, UNCHANGED]);
    assert_eq!(case.head(), case.base);
    assert_eq!(case.meta(), unsure);
    assert!(packs(&case).is_empty());

    let there = "The commits are on your branch, but maybe not on the disk.";
    let keep = "Keep the yard until then.";
    failed(2, &[there, disk, keep]);
    assert_eq!(case.head(), case.tip());
    unsure.landing_started = Some(case.tip());
    assert_eq!(case.meta(), unsure);
    // The first landing had not come to the branch, so this one has written the objects again.
    is_written_again(&case);

    // Linux has told its error. A new question gets a good answer, and nobody else takes it for one.
    for command in ["diff", "undo"] {
        let mut other = program(&case.project.root, &case.project.owner, command);
        let output = other.output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let said = text(&output.stderr);
        for word in ["maybe not on its disk", "Run `sandyard land` in the folder"] {
            assert!(said.contains(word), "{command}: {said}");
        }
        assert_eq!(case.meta(), unsure);
    }
    // Only `land` ends this, and it waits for what it has written itself.
    failed(1, &[there, disk, keep]);
    assert_eq!(case.meta(), unsure);
    assert!(
        case.lands()
            .contains("already contains the reviewed commit.")
    );
    assert_eq!(case.meta().landing_unsure, None);
}

/// `delete` has heard of an error, or somebody has ended it. The landing was noted long before.
#[test]
fn a_noted_landing_that_is_uncertain_again_is_written_again() {
    let there = "The disk of your project has everything now that had landed from this yard.\n";
    for (what, change) in [
        ("as it was", &[][..]),
        ("another name", &["branch", "-m", "new"]),
        ("only a tag", &["tag", "kept"]),
    ] {
        let case = Case::in_memory(AGENT_FILE);
        case.lands();
        let landed = case.meta();
        let mut unsure = landed.clone();
        unsure.landing_unsure = Some(case.tip());
        unsure.landed.as_mut().unwrap().on_disk = false;
        yards::write_copy_metadata(&case.layout.copy_meta_file, &unsure).unwrap();
        let owner = |words: &[&str]| case.project.must(&case.project.owner, words);
        if !change.is_empty() {
            owner(change);
        }
        if what == "only a tag" {
            owner(&["reset", "-q", "--hard", &case.base]);
        }
        assert!(packs(&case).is_empty());
        let output = case.land();
        assert!(output.status.success(), "{what}: {output:?}");
        assert_eq!(text(&output.stdout), there.trim_end(), "{what}");
        assert_eq!(case.meta(), landed, "{what}");
        if what == "only a tag" {
            owner(&["reset", "-q", "--hard", "kept"]);
        }
        is_written_again(&case);
    }

    // The next landing goes on in the same command.
    let case = Case::in_memory(AGENT_FILE);
    case.lands();
    case.agent(|a| put(a, "second", "more"));
    case.diff();
    let mut note = case.meta();
    note.landing_unsure = Some(note.base_commit.clone());
    yards::write_copy_metadata(&case.layout.copy_meta_file, &note).unwrap();
    let said = case.lands();
    assert!(
        said.starts_with(&format!("{there}Landed 1 commit")),
        "{said}"
    );
    assert_eq!(case.meta().landing_unsure, None);
}

/// Git keeps a pack that is there and writes nothing, so the one that `land` has fetched must be on the disk
/// before it gets its name, whatever the project says about that.
#[test]
fn a_pack_has_its_name_only_after_the_disk_has_it() {
    let case = Case::in_memory(AGENT_FILE);
    let settings = "[core]\n fsync = none\n[fetch]\n unpackLimit = 1\n";
    case.project.settings(settings);
    let log = case.project.root.join("trace");
    let output = traced_land(&case, &log, "");
    assert!(output.status.success(), "{output:?}");
    assert_eq!(packs(&case).len(), 1);
    let trace = fs::read_to_string(&log).unwrap();
    let synced = trace.lines().position(|line| {
        line.contains("fsync(") && line.contains("/objects/pack/tmp_pack_") && line.ends_with("= 0")
    });
    let named = trace.lines().position(|line| {
        line.contains("objects/pack/pack-") && line.contains(".pack\"") && !line.contains("fsync(")
    });
    assert!(
        named.is_some() && synced.is_some_and(|n| n < named.unwrap()),
        "{trace}"
    );
}

/// Each of these once left the owner with a `land` that failed every time, or that asked for `land`.
#[test]
fn the_mark_goes_whatever_the_owner_has_done_meanwhile() {
    let marked = |case: &Case, edit: &dyn Fn(&mut CopyMetadata)| {
        let mut note = case.meta();
        edit(&mut note);
        yards::write_copy_metadata(&case.layout.copy_meta_file, &note).unwrap();
    };
    let gone = "1".repeat(40);
    // The history was rewritten and cleaned up since the last landing. A made-up number does the same.
    for (what, noted) in [("noted", true), ("not noted", false)] {
        let case = Case::in_memory(AGENT_FILE);
        let before = case.meta();
        case.lands();
        let tip = case.tip();
        marked(&case, &|note| {
            let mut landed = note.landed.clone().unwrap();
            landed.from = gone.clone();
            if !noted {
                *note = before.clone();
                landed.to = gone.clone();
            }
            note.landed = Some(landed);
            note.landing_unsure = Some(tip.clone());
        });
        let output = case.land();
        assert!(output.status.success(), "{what}: {output:?}");
        assert_eq!(case.meta().landing_unsure, None, "{what}");
        is_written_again(&case);
    }

    // The first wait was cancelled, the agent has made something else, and the owner has merged that.
    let case = Case::in_memory(AGENT_FILE);
    let owner = |words: &[&str]| case.project.must(&case.project.owner, words);
    let receiving = case.layout.review_repo_dir.to_str().unwrap();
    owner(&["fetch", "-q", receiving, &case.tip()]);
    let first = case.tip();
    let base = &*case.base;
    case.project
        .must(&case.layout.copy_dir, &["reset", "-q", "--hard", base]);
    case.agent(|a| put(a, "second", "more"));
    case.diff();
    marked(&case, &|note| note.landing_unsure = Some(first.clone()));
    owner(&["fetch", "-q", receiving, &case.tip()]);
    owner(&["merge", "-q", "--ff-only", &case.tip()]);
    let said = case.lands();
    assert!(
        said.contains("already contains the reviewed commit."),
        "{said}"
    );
    assert_eq!(case.meta().landing_unsure, None);
}

/// The disk of the project is not the only reason why the commits cannot be written again.
#[test]
fn the_advice_fits_what_stops_the_second_writing() {
    let case = Case::in_memory(AGENT_FILE);
    case.lands();
    let mut note = case.meta();
    note.landing_unsure = Some(case.tip());
    yards::write_copy_metadata(&case.layout.copy_meta_file, &note).unwrap();
    let says = |words: &[&str], not: &str| {
        let output = case.land();
        let said = text(&output.stderr);
        println!("{said}\n");
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        for word in words {
            assert!(said.contains(word), "expected {word:?}:\n{said}");
        }
        assert!(!said.contains(not), "{said}");
        assert_eq!(case.meta(), note);
    };
    let again = "could not write the commits into your project once more: ";
    let disk = "Check the disk of your project";
    // The project takes no new file.
    let packs = case.owner(".git/objects/pack");
    let rights = |mode| fs::set_permissions(&packs, Permissions::from_mode(mode)).unwrap();
    rights(0o500);
    says(&[again, disk], "Sandyard's folder");
    rights(0o755);
    // The project has lost a file, and the yard shows something newer by now.
    let blob = case
        .project
        .must(&case.project.owner, &["rev-parse", "main:folder/one.txt"]);
    let (folder, rest) = blob.split_at(2);
    fs::remove_file(case.owner(".git/objects").join(folder).join(rest)).unwrap();
    fs::remove_dir_all(&case.layout.review_repo_dir).unwrap();
    says(&[again, "Git cannot read these commits", "keep it"], disk);
}

/// The project of the owner can be very large. Only what has landed goes to the disk once more, and what
/// the project has lost of it comes from the yard.
#[test]
fn only_what_has_landed_is_written_again() {
    for lost in [false, true] {
        let case = Case::in_memory(AGENT_FILE);
        let before = case.meta();
        case.lands();
        let owner = |words: &[&str]| case.project.must(&case.project.owner, words);
        case.project.write("later.txt", "of the owner");
        case.project.commit(&case.project.owner, "later");
        owner(&["branch", "-m", "new"]);
        owner(&["switch", "-qc", "aside", &case.base]);
        case.project.write("other.txt", "of the owner");
        case.project.commit(&case.project.owner, "other");
        owner(&["switch", "-q", "new"]);
        let mut note = before.clone();
        if lost {
            // The branch must have its name for this: only then is it the landing that was killed.
            owner(&["branch", "-m", "main"]);
            let blob = owner(&["rev-parse", "main:folder/one.txt"]);
            let (folder, rest) = blob.split_at(2);
            let file = case.owner(".git/objects").join(folder).join(rest);
            fs::remove_file(file).unwrap();
        } else {
            note = case.meta();
        }
        note.landing_unsure = Some(case.tip());
        yards::write_copy_metadata(&case.layout.copy_meta_file, &note).unwrap();
        let output = case.land();
        assert!(output.status.success(), "{lost}: {output:?}");
        assert_eq!(case.meta().landing_unsure, None);
        let [pack] = &packs(&case)[..] else {
            panic!("{:?}", packs(&case));
        };
        let index = case.owner(".git/objects/pack").join(pack);
        let index = index.with_extension("idx");
        let listed = owner(&["verify-pack", "-v", index.to_str().unwrap()]);
        let ids = |list: &str| -> BTreeSet<String> {
            let words = list.lines().filter_map(|line| line.split(' ').next());
            words
                .filter(|word| word.len() == 40)
                .map(Into::into)
                .collect()
        };
        let range = format!("{}..{}", case.base, case.tip());
        assert_eq!(
            ids(&listed),
            ids(&owner(&["rev-list", "--objects", &range])),
            "{lost}"
        );
        owner(&["fsck", "--full"]);
    }
}

/// A slow disk delays both waits, and the owner reads one sentence about it.
#[test]
fn a_long_wait_for_the_disk_is_told_once() {
    let case = Case::in_memory(AGENT_FILE);
    let log = case.project.root.join("trace");
    let output = traced_land(&case, &log, "delay_enter=1500000");
    assert!(output.status.success(), "{output:?}");
    assert_eq!(text(&output.stderr), WAITS);
    assert!(text(&output.stdout).starts_with("Landed 1 commit"));
}

/// A process that waits for the disk hears no signal. So `land` does not do it itself: it ends at once,
/// and its yard is free, while the disk still does not answer.
#[test]
fn ctrl_c_ends_a_landing_while_the_disk_does_not_answer() {
    let case = Case::in_memory(AGENT_FILE);
    let log = case.project.root.join("trace");
    let mut land = traced(&case, &log, "delay_enter=100000000");
    // As in a terminal. A shell lets its background jobs ignore this signal.
    // SAFETY: `signal` may be called between a fork and the start of a program.
    unsafe {
        land.pre_exec(|| {
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            Ok(())
        })
    };
    let mut land = land.stderr(Stdio::piped()).spawn().unwrap();
    let mut said = String::new();
    let mut errors = std::io::BufReader::new(land.stderr.take().unwrap());
    errors.read_line(&mut said).unwrap();
    assert_eq!(said.trim_end(), WAITS);
    let below = |of: u32| {
        let children = format!("/proc/{of}/task/{of}/children");
        let children = fs::read_to_string(children).unwrap();
        let children = children.split_whitespace().map(|id| id.parse().unwrap());
        children.collect::<Vec<u32>>()
    };
    let [sandyard] = below(land.id())[..] else {
        panic!("{:?}", below(land.id()));
    };
    let [waiter] = below(sandyard)[..] else {
        panic!("{:?}", below(sandyard));
    };
    // The waiter holds nothing but the connection and the folder.
    let holds = fs::read_dir(format!("/proc/{waiter}/fd")).unwrap().count();
    assert_eq!(holds, 2);
    let begin = Instant::now();
    let signal = |name: &str, id: u32| {
        let kill = Command::new("/usr/bin/kill")
            .args([name, &id.to_string()])
            .status();
        assert!(kill.unwrap().success());
    };
    signal("-INT", sandyard);
    let is_there = |id: u32| {
        let state = fs::read_to_string(format!("/proc/{id}/stat"));
        state.is_ok_and(|state| !state.contains(") Z "))
    };
    while is_there(sandyard) {
        assert!(begin.elapsed() < Duration::from_secs(20), "it still waits");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(is_there(waiter), "the control");
    wait_until_lock_free(&case.layout.yard_dir.join(".lock"));
    signal("-KILL", waiter);
    land.kill().unwrap();
    land.wait().unwrap();
    assert_eq!(case.head(), case.base);
    assert_eq!(case.meta().landing_unsure, Some(case.tip()));
    assert!(case.lands().starts_with("Landed 1 commit"));
}

/// The owner's project after a loss of power right after `land`. It is on another disk than the yard,
/// whose note is safe at once. Each wait has a control in which strace answers for the disk: without the
/// first one the branch names empty files, and without the second one it is the old one again.
#[test]
fn a_landing_is_whole_after_a_power_loss() {
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        let _ = writeln!(
            std::io::stdout(),
            "SKIPPED: it mounts a disk image and runs on GitHub"
        );
        return;
    }
    for (name, inject) in [
        ("nobody waits", "retval=0"),
        ("only the first wait", "retval=0:when=2"),
        ("right after the note", ""),
        ("no answer after the merge", "signal=SIGKILL:when=2"),
    ] {
        let folder = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let disk = std::cell::OnceCell::new();
        // Dropped before the disk.
        let case = Case::below(folder.path(), TrapProject::harmless, |p| {
            // The yard knows the project by the number of its folder, so the disk comes first.
            let below = Disk::under(folder.path().join("disk.img"), &p.owner);
            assert!(disk.set(below).is_ok());
            p.write("number.txt", "1\n");
            p.commit(&p.owner, "base");
        });
        let disk = disk.get().unwrap();
        case.agent(|a| put(a, "agent.txt", "agent\n"));
        case.diff();
        let (tip, log) = (case.tip(), folder.path().join("trace"));
        // Everything before `land` is on the disk, so only `land` itself counts.
        let mut sync = Command::new("/usr/bin/sync");
        assert!(
            sync.arg("-f")
                .arg(case.owner(""))
                .status()
                .unwrap()
                .success()
        );
        let output = traced_land(&case, &log, inject);
        assert_eq!(
            output.status.success(),
            !inject.contains("KILL"),
            "{output:?}"
        );
        assert_eq!(case.head(), tip, "the control");
        if inject.contains("KILL") {
            // The disk can get the names at any time, before what is in new files.
            let branches = File::open(case.owner(".git/refs/heads")).unwrap();
            branches.sync_all().unwrap();
        }
        disk.cut_the_power();

        let noted = case.meta().base_commit == tip;
        let found = run(case
            .project
            .plain(&case.project.owner)
            .args(["fsck", "--full"]));
        let broken = !found.status.success();
        println!("{name}: {}, noted: {noted}, {found:?}", case.head());
        if inject.starts_with("retval=0") {
            let is_lost = match inject.contains("when") {
                true => !broken && case.head() == case.base,
                false => broken,
            };
            assert!(noted && is_lost, "{name}: this proves nothing");
            continue;
        }
        assert!(!broken, "{name}: {found:?}");
        assert_eq!(case.head(), tip, "{name}");
        assert_eq!(noted, inject.is_empty(), "{name}");
        if !noted {
            case.lands();
        }
        let content = case
            .project
            .must(&case.project.owner, &["show", "HEAD:agent.txt"]);
        assert_eq!(content, "agent", "{name}");
    }
}

// ------------------------------------------------------------------ the whole way

/// The real `diff`, with its yard, and then `land`. A killed `land` between two of them.
#[test]
fn diff_and_land_through_both_walls() {
    if needs::skip_until_the_rule() {
        return;
    }
    if needs::skip(&[needs::Need::Product, needs::Need::UserSession]) {
        return;
    }
    let case = Case::of(TrapProject::new, |_| ());
    let root = &case.project.root;
    // Sandyard looks for its helper, for nono and for the empty root folder beside itself.
    for (from, name) in [
        ("target/nono/nono", "nono"),
        ("target/pixi/pixi", "pixi"),
        (env!("CARGO_BIN_EXE_sandyard"), "sandyard"),
        (env!("CARGO_BIN_EXE_sandyard-wall"), "sandyard-wall"),
    ] {
        helpers_git::install::install(Path::new(from), &root.join(name));
    }
    for name in "dev etc home proc root run tmp usr var work".split(' ') {
        fs::create_dir_all(root.join("root").join(name)).unwrap();
    }
    for name in ["bin", "lib", "lib64", "sbin"] {
        symlink(format!("usr/{name}"), root.join("root").join(name)).unwrap();
    }
    let start = |command: &str| {
        // The plain Git of this test springs traps too. So only this command can leave a mark, and
        // each one is looked at before the next clearing.
        case.project.clear();
        let output = Command::new(root.join("sandyard"))
            .env_clear()
            .env("PATH", "/usr/bin")
            .env("HOME", root.join("home"))
            .env("XDG_DATA_HOME", root.join("share"))
            .env(
                "XDG_RUNTIME_DIR",
                std::env::var_os("XDG_RUNTIME_DIR").unwrap(),
            )
            .current_dir(&case.project.owner)
            .arg(command)
            .output()
            .unwrap();
        let ran = case.project.ran();
        assert!(ran.is_empty(), "{command} ran {ran:?}: {output:?}");
        output
    };
    let sandyard = |command: &str| {
        let output = start(command);
        assert!(output.status.success(), "{command}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    };

    case.project.agent_commits(&case.layout.copy_dir);
    // One more commit of the agent lies on a branch that does not come along.
    let copy = |args: &[&str]| case.project.must(&case.layout.copy_dir, args);
    let side = copy(&["commit-tree", "HEAD^{tree}", "-p", "HEAD", "-m", "side"]);
    copy(&["branch", "side", &side]);
    touch_filtered(&case.project);
    case.project.clear();
    let before = Snapshot::of(root);
    assert!(sandyard("diff").contains("Commits (1)\n"));
    before.same(&Snapshot::of(root));
    let note = case.meta();
    let first = case.tip();
    let said = sandyard("land");
    assert!(said.starts_with("Landed 1 commit on your branch \"main\"."));
    assert!(said.contains("\nThe last review left out commits in 1 other place, "));
    assert_eq!(case.head(), first);

    // As if `land` had been killed before its note. The agent has worked again since then.
    yards::write_copy_metadata(&case.layout.copy_meta_file, &note).unwrap();
    let second = case.agent(|a| put(a, "folder/second.txt", "agent\n"));
    let shown = sandyard("diff");
    assert!(
        shown.starts_with("Your branch \"main\" already contains the reviewed commit."),
        "{shown}"
    );
    assert!(shown.contains("Commits (1)\n") && shown.contains(&format!("  {second} agent\n")));
    assert!(sandyard("land").starts_with("Landed 1 commit"));
    assert_eq!(case.head(), second);
    assert!(sandyard("diff").starts_with("No new commits\n"));

    // A folder becomes a file. Git would remove with it what the owner has there.
    let third = case.agent(AGENT_FOLDER_TO_FILE);
    assert!(sandyard("diff").contains("Commits (1)\n"));
    let p = &case.project;
    own_repository(p, "folder/repository");
    p.must(&p.owner, &["add", "folder/repository"]);
    submodule(p, "folder/submodule");
    for name in ["repository", "submodule"] {
        p.write(&format!("folder/{name}/file"), "not committed\n");
    }
    pipe(&p.owner.join("folder/pipe"));
    fs::create_dir(p.owner.join("folder/empty")).unwrap();
    p.clear();
    let before = Snapshot::of(root);
    let output = start("land");
    let said = text(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    for (name, reason) in [
        ("folder/repository", "a staged repository."),
        ("folder/submodule", "a staged repository."),
        ("folder/pipe", "Git cannot put this aside."),
        ("folder/empty", "Git cannot put this aside."),
        (".gitmodules", "staged"),
    ] {
        assert!(said.contains(&format!("\"{name}\": {reason}")), "{said}");
    }
    before.same(&Snapshot::of(root));
    assert!(case.project.ran().is_empty(), "{:?}", case.project.ran());
    follow_with(&case, said, || {
        p.clear();
        let output = start("land");
        assert!(p.ran().is_empty(), "{:?}", p.ran());
        output
    });
    assert_eq!(case.head(), third);
    assert_eq!(moved(&case), 4);
    assert!(kept(p).contains("not committed\n"));
}

#[test]
fn an_old_landing_is_finished_before_the_next_review() {
    let case = without_note(AGENT_FILE);
    let mut meta = case.meta();
    meta.review = None;
    meta.landing_started = Some(case.tip());
    yards::write_copy_metadata(&case.layout.copy_meta_file, &meta).unwrap();
    assert!(
        case.lands()
            .contains("already contains the reviewed commit")
    );
    assert_eq!(case.meta().landing_started, None);
    assert_eq!(case.meta().base_commit, case.tip());
    case.agent(|a| put(a, "second", "more"));
    case.diff();
    case.project.write("mine", "owner");
    case.lands();
    assert_eq!(case.head(), case.tip());
}

#[test]
fn publication_alone_cannot_complete_a_review() {
    let case = Case::new(AGENT_FILE);
    let mut note = case.meta();
    note.invalidate_review();
    yards::write_copy_metadata(&case.layout.copy_meta_file, &note).unwrap();
    case.refused(&["Run `sandyard diff` first"]);
    case.agent(|a| put(a, "second", "more"));
    case.receive();
    case.refused(&["Run `sandyard diff` first"]);
    case.diff();
    case.lands();
    assert_eq!(case.head(), case.tip());
}

#[test]
fn a_contradictory_review_cannot_finish_a_landing() {
    let case = without_note(AGENT_FILE);
    let mut meta = case.meta();
    meta.review.as_mut().unwrap().tip = case.base.clone();
    yards::write_copy_metadata(&case.layout.copy_meta_file, &meta).unwrap();
    case.refused(&["Your branch \"main\" has moved"]);
    assert_eq!(case.meta(), meta);
    meta.review.as_mut().unwrap().tip = case.tip();
    yards::write_copy_metadata(&case.layout.copy_meta_file, &meta).unwrap();
    assert!(
        case.lands()
            .contains("already contains the reviewed commit")
    );
}

// ---------------------------------------------------------------------------
// The copy of a yard is no project
// ---------------------------------------------------------------------------

const NO_PROJECT: &str = "lies in Sandyard's own folder";
const USE_THE_PROJECT: &str = "Use your project folder itself. `sandyard land` brings the work of \
    the yard there.";

/// The commands that start a yard, approve settings, move work or give something to a project, and
/// what each says in the project itself: it gets past the look at the place.
const WORKING: [(&[&str], &str); 11] = [
    (&["approve"], "No .sandyard.toml found"),
    (
        &["approve", "--absent"],
        "running without .sandyard.toml is already allowed",
    ),
    (&["land"], "Landed 1 commit"),
    // The next hurdle differs between computers: the wall helper, or a session of systemd.
    (&["diff"], ""),
    (&["sync"], "The yard yard-1 does not run"),
    (
        &["admit", "Letter.txt"],
        "Your last commit already contains this file",
    ),
    // Only a preview here: a real start in the project would start a yard.
    (
        &["run", "--dry-run", "--", "/usr/bin/true"],
        "Preview of existing yard yard-1",
    ),
    (
        &["push", "on", "--app-id", "7", "--key-file", "none.pem"],
        "has no `remote.origin.url`",
    ),
    (
        &["push", "grant", "--app-id", "7"],
        "No stored credentials were found for GitHub App 7",
    ),
    (&["key", "grant", "some"], "No key named `some` was found"),
    (
        &[
            "key",
            "add",
            "some",
            "--host",
            "example.com",
            "--header",
            "x-key",
            "--path",
            "/v1/",
            "--project",
            ".",
        ],
        "No key was read from standard input",
    ),
];
/// What takes something back also works in a copy.
const TAKING: [&[&str]; 5] = [
    &["approve", "--list"],
    &["approve", "--revoke-all"],
    &["push", "off"],
    &["push", "revoke", "--app-id", "7"],
    &["key", "revoke", "some"],
];

/// A project whose stores have their present form, one yard, and one shown commit in it. Before
/// the first yard, nothing has to ask systemd for that form.
fn with_present_stores() -> Case {
    let case = Case::of(TrapProject::harmless, |p| {
        let paths = SandyardPaths::with_base(&p.root);
        drop(sandyard::upgrade::require(&paths).unwrap());
        put(&p.owner, "folder/one.txt", "1\n");
        put(&p.owner, "Letter.txt", "1\n");
        p.commit(&p.owner, "base");
    });
    case.agent(|copy| put(copy, "folder/one.txt", "agent\n"));
    case.diff();
    case
}

/// What the owner reads after this command in this folder, and its exit code.
fn typed(root: &Path, folder: &Path, words: &[&str]) -> (Option<i32>, String) {
    let mut command = program(root, folder, words[0]);
    let output = command.args(&words[1..]).stdin(Stdio::null()).output();
    let output = output.unwrap();
    let said = text(&output.stdout) + &text(&output.stderr);
    (output.status.code(), said)
}

/// This command refuses there because the place is no project.
#[track_caller]
fn no_project(root: &Path, folder: &Path, words: &[&str]) {
    let (code, said) = typed(root, folder, words);
    assert_eq!(code, Some(1), "{words:?}: {said}");
    // A preview never repeats what a refusal says.
    let parts: &[&str] = match words.contains(&"--dry-run") {
        true => &["cannot be the copy of a yard"],
        false => &[NO_PROJECT, USE_THE_PROJECT],
    };
    for part in parts {
        assert!(said.contains(part), "{words:?}, expected {part:?}:\n{said}");
    }
}

/// Every one of these commands refuses in this folder, and the copy stays as it was.
#[track_caller]
fn no_command_works_in(case: &Case, folder: &Path) {
    println!("in {folder:?}");
    let before = Snapshot::whole(&case.layout.copy_dir);
    for (words, _) in WORKING {
        no_project(&case.project.root, folder, words);
    }
    // The preview has just shown that a start does not get past the place.
    no_project(&case.project.root, folder, &["run", "--", "/usr/bin/true"]);
    no_project(&case.project.root, folder, &["run"]);
    before.same(&Snapshot::whole(&case.layout.copy_dir));
}

/// The agent writes the Git folder of its copy, and the owner's Git would obey what is in there.
#[test]
fn the_copy_of_a_yard_is_no_project() {
    let case = with_present_stores();
    let (root, copy) = (&case.project.root, &case.layout.copy_dir);
    // In the project itself each command gets further.
    for (words, further) in WORKING {
        let (_, said) = typed(root, &case.project.owner, words);
        assert!(said.contains(further), "{words:?}: {said}");
        assert!(!said.contains(NO_PROJECT), "{words:?}: {said}");
    }
    let link = root.join("link");
    symlink(copy, &link).unwrap();
    for folder in [copy.clone(), copy.join("folder"), link.clone()] {
        no_command_works_in(&case, &folder);
        for words in TAKING {
            let (_, said) = typed(root, &folder, words);
            assert!(!said.contains(NO_PROJECT), "{words:?}: {said}");
        }
    }
    no_project(root, root, &["land", "--project", link.to_str().unwrap()]);

    // A worktree elsewhere still has its Git folder in the copy.
    let worktree = root.join("worktree");
    let words = ["worktree", "add", "-q", "-b", "other"];
    let words = [&words[..], &[worktree.to_str().unwrap()]].concat();
    case.project.must(copy, &words);
    no_command_works_in(&case, &worktree);
}

/// No wall locks the Git folder of a repository that the agent makes itself, in its copy or in its
/// home. Git of the owner would read the file that it names there.
#[test]
fn a_repository_that_an_agent_made_gets_nothing() {
    let case = with_present_stores();
    let root = &case.project.root;
    put(root, "outside/letter.txt", "only for the owner\n");
    for place in [&case.layout.copy_dir, &case.layout.yard_home] {
        let made = place.join("made");
        fs::create_dir_all(&made).unwrap();
        case.project.must(&made, &["init", "-q", "-b", "main"]);
        let letter = root.join("outside/letter.txt");
        let include = format!("[include]\n\tpath = {}\n", letter.display());
        let config = made.join(".git/config");
        let text = fs::read_to_string(&config).unwrap() + &include;
        fs::write(&config, text).unwrap();
        for (words, _) in WORKING {
            no_project(root, &made, words);
        }
    }
}

/// Folders of the owner that are unusual, but lawful.
#[test]
fn unusual_folders_of_the_owner_stop_no_project() {
    let case = with_present_stores();
    let (root, owner) = (&case.project.root, &case.project.owner);
    let copy = &case.layout.copy_dir;
    let land = |folder: &Path, vars: &[(&str, &Path)]| {
        let mut command = program(root, folder, "land");
        let output = command.envs(vars.iter().copied()).output().unwrap();
        text(&output.stdout) + &text(&output.stderr)
    };

    // The folder of another user, as after `su`, and a circle of links.
    let closed = root.join("closed");
    fs::create_dir(&closed).unwrap();
    fs::set_permissions(&closed, Permissions::from_mode(0o000)).unwrap();
    let circle = root.join("circle");
    symlink(&circle, &circle).unwrap();
    for (name, place) in [
        ("XDG_RUNTIME_DIR", closed.join("runtime")),
        ("XDG_RUNTIME_DIR", circle.clone()),
        ("XDG_CONFIG_HOME", closed.join("config")),
        ("XDG_CONFIG_HOME", circle.clone()),
    ] {
        println!("{name} {place:?}");
        let said = land(copy, &[(name, &place)]);
        assert!(said.contains(NO_PROJECT), "{said}");
        let said = land(owner, &[(name, &place)]);
        assert!(!said.contains(NO_PROJECT), "{said}");
        assert!(!said.contains("cannot find out where"), "{said}");
    }
    fs::set_permissions(&closed, Permissions::from_mode(0o700)).unwrap();
    // The first of them has landed.
    assert_eq!(case.content("folder/one.txt"), "agent\n");

    // A folder that is a link: neither of its names helps.
    let real = root.join("elsewhere");
    fs::rename(root.join("share"), &real).unwrap();
    symlink(&real, root.join("share")).unwrap();
    let below = copy.strip_prefix(root.join("share")).unwrap();
    for place in [real.join(below), copy.clone()] {
        assert!(land(&place, &[]).contains(NO_PROJECT), "{place:?}");
    }
    assert!(!land(owner, &[]).contains(NO_PROJECT));

    // A relative path counts as none, so the folders below the home hold the yards.
    let home = root.join("home");
    let named = |folder: &Path| land(folder, &[("XDG_DATA_HOME", Path::new("folder"))]);
    let said = named(owner);
    assert!(said.contains("There is no yard for the project"), "{said}");
    assert!(!owner.join("folder/sandyard").exists());
    let usual = home.join(".local/share/sandyard/yards/yard-1/copy");
    folders::ensure_private_dir(&usual).unwrap();
    case.project.must(&usual, &["init", "-q", "-b", "main"]);
    assert!(named(&usual).contains(NO_PROJECT));

    // A home that is a project itself holds Sandyard's folders and does not lie in them.
    case.project.must(&home, &["init", "-q", "-b", "main"]);
    let said = named(&home);
    assert!(said.contains("There is no yard for the project"), "{said}");
}

/// An earlier version made a yard for the copy of a yard. `land` there would write through the
/// links that the first agent has made, but the owner can still see that yard and delete it.
#[test]
fn a_yard_of_a_copy_does_not_land_and_can_be_deleted() {
    let case = Case::new(|copy| put(copy, "folder/one.txt", "agent\n"));
    let (p, copy) = (&case.project, &case.layout.copy_dir);
    let second = in_yard(&case.paths, copy);
    put(&second.copy_dir, "folder/two.txt", "second\n");
    p.commit(&second.copy_dir, "agent");
    let handover = receive(p, &second, "1");
    show_and_record(&second.copy_meta_file, &handover, &mut vec![]).unwrap();

    let outside = p.root.join("outside");
    put(&outside, "letter.txt", "only for the owner\n");
    let log = copy.join(".git/logs/HEAD");
    let _ = fs::remove_file(&log);
    symlink(outside.join("letter.txt"), &log).unwrap();
    let before = (Snapshot::whole(&outside), Snapshot::whole(copy));

    no_project(&p.root, copy, &["land"]);
    before.0.same(&Snapshot::whole(&outside));
    before.1.same(&Snapshot::whole(copy));

    let yard = second.yard_id.as_str();
    let start = |words: &[&str]| {
        let (code, said) = typed(&p.root, copy, words);
        assert!(!said.contains(NO_PROJECT), "{words:?}: {said}");
        (code, said)
    };
    let (_, said) = start(&["ls"]);
    assert!(said.contains(yard), "{said}");
    let (_, said) = start(&["log", "--yard", yard]);
    assert!(said.contains("no-log"), "{said}");
    let (_, said) = start(&["stop", "--yard", yard]);
    assert!(said.contains("not-running"), "{said}");
    let (code, said) = start(&["approve", "--list"]);
    assert_eq!(code, Some(0), "{said}");
    // The advice is one that the owner can follow here.
    let (code, said) = start(&["delete", "--yard", yard]);
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("copy its files out by hand"), "{said}");
    assert!(!said.contains("sandyard land"), "{said}");
    let (code, said) = start(&["delete", "--force", "--yard", yard]);
    assert_eq!(code, Some(0), "{said}");
    assert!(!second.yard_dir.exists());
    before.0.same(&Snapshot::whole(&outside));
    before.1.same(&Snapshot::whole(copy));
}

/// Only what lies in Sandyard's folders is refused, not what lies beside them or has such a name.
#[test]
fn a_project_beside_the_folders_of_sandyard_works() {
    for name in [
        "share/shop",
        "share/sandyard-notes/yards/shop",
        "shop/sandyard/yards/1/copy",
    ] {
        let folder = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let mut project = TrapProject::harmless(folder.path());
        let place = project.root.join(name);
        fs::create_dir_all(place.parent().unwrap()).unwrap();
        fs::rename(&project.owner, &place).unwrap();
        project.owner = place;
        let paths = SandyardPaths::with_base(&project.root);
        let layout = in_yard(&paths, &project.owner);
        let base = project.head(&project.owner);
        let case = Case {
            base,
            project,
            paths,
            layout,
            _folder: folder,
        };
        case.agent(|copy| put(copy, "new.txt", "agent\n"));
        case.diff();
        case.lands();
        assert_eq!(case.content("new.txt"), "agent\n", "{name}");
    }
}

/// Helper for L3 tests in `tests/land.rs`: creates a second yard in the same project, optionally
/// changes the given committed/uncommitted paths in it and writes a valid `copy-*.looked` note for it.
fn plant_sibling_yard(
    case: &Case,
    name: &str,
    committed: &[&str],
    uncommitted: &[&str],
    write_looked: bool,
) -> YardLayout {
    let identity = yards::identify_project(&case.project.owner).unwrap();
    let id = sandyard::types::YardId::new(name).unwrap();
    let (stage, lock) = yards::acquire_yard(&case.paths, &identity, None, Some(&id)).unwrap();
    let layout = yards::finalize_staging_yard(&stage).unwrap();
    copy::create_initial_copy(&identity, &layout.copy_dir, &layout.copy_meta_file).unwrap();
    if write_looked {
        let meta = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();
        let change = |names: &[&str]| {
            for name in names {
                fs::write(layout.copy_dir.join(name), format!("{id}\n")).unwrap();
            }
        };
        // Files count as committed only with a commit that the owner's branch does not have.
        let mut first_commits = vec![];
        if !committed.is_empty() {
            change(committed);
            let project = &case.project;
            project.must(&layout.copy_dir, &["add", "-f", "-A"]);
            project.must(&layout.copy_dir, &["commit", "-q", "-m", "sibling"]);
            first_commits.push(project.head(&layout.copy_dir));
        }
        change(uncommitted);
        let facts = sandyard::siblings::Facts::of(&layout).unwrap();
        let mut note_json = serde_json::json!({
            "version": 3,
            "facts": facts,
            "work": {
                "from": meta.base_commit,
                "to": first_commits.first().unwrap_or(&meta.base_commit),
            },
            "first_commits": first_commits,
            "files": {
                "committed": committed,
                "uncommitted": uncommitted,
            },
            "extent": "whole",
            "reviewed": null,
            "landings": [],
            "has_all_landings": true,
        });
        let note: sandyard::siblings::Note = serde_json::from_value(note_json.take()).unwrap();
        sandyard::siblings::write_note(&layout, &note).unwrap();
    }
    release(lock, &layout);
    layout
}

/// F183: `land` after the yard has worked again compares ONLY the reviewed commit, never newer
/// unreviewed commits in the copy, and always lands in spite of warnings.
#[test]
fn land_compares_only_the_reviewed_commit_even_after_yard_worked_again() {
    // Part 1: Yard 1 commits `reviewed.txt` and diffs. Then Yard 1 works again and commits
    // `later.txt`. Yard 2 overlaps ONLY on `later.txt`. `land` must report no overlap!
    let case = Case::new(|copy| fs::write(copy.join("reviewed.txt"), "v1\n").unwrap());
    let reviewed_tip = case.tip();
    let _later_tip = case.agent(|copy| fs::write(copy.join("later.txt"), "v2\n").unwrap());
    let _y2 = plant_sibling_yard(&case, "yard-2", &["later.txt"], &[], true);

    let output = case.land_yard("yard-1");
    assert!(output.status.success(), "{output:?}");
    let said = String::from_utf8(output.stdout).unwrap();
    assert_eq!(case.head(), reviewed_tip);
    assert!(
        said.contains("Before landing, no other yard changed these files.\n"),
        "land should compare reviewed commit only, not later.txt:\n{said}"
    );
    assert!(!said.contains("yard-2"), "{said}");
    assert!(!said.contains("later.txt"), "{said}");

    // Part 2 (reverse): Yard 1 commits `reviewed2.txt` and diffs. Then Yard 1 reverts
    // `reviewed2.txt` and commits `other2.txt`. Yard 2 overlaps ONLY on `reviewed2.txt`.
    // `land` MUST still warn about `reviewed2.txt` and STILL land!
    let case = Case::new(|copy| fs::write(copy.join("reviewed2.txt"), "v1\n").unwrap());
    let reviewed_tip = case.tip();
    let _reverted_tip = case.agent(|copy| {
        fs::remove_file(copy.join("reviewed2.txt")).unwrap();
        fs::write(copy.join("other2.txt"), "v2\n").unwrap();
    });
    let _y2 = plant_sibling_yard(&case, "yard-2", &["reviewed2.txt"], &[], true);

    let output = case.land_yard("yard-1");
    assert!(
        output.status.success(),
        "land must succeed despite warning: {output:?}"
    );
    let said = String::from_utf8(output.stdout).unwrap();
    assert_eq!(case.head(), reviewed_tip);
    assert!(said.contains("Before landing:\n"), "{said}");
    assert!(said.contains("Yard yard-2:"), "{said}");
    assert!(said.contains("\"reviewed2.txt\""), "{said}");
    assert!(
        !said.contains("no other yard changed these files."),
        "{said}"
    );
}

/// Cost budget: all that `land` does for the sibling warning gets 5 seconds together; if that
/// expires, `land` reports "not checked in time" and the landing still succeeds.
#[test]
fn land_warning_stops_at_five_seconds_and_still_lands() {
    let case = Case::new(AGENT_FILE);
    let mut land = case.command(&case.project.owner);
    land.stdout(Stdio::piped()).stderr(Stdio::piped());
    land.process_group(0);
    // Stall the first Git query made by `siblings::compare_within` (`target` rev-parse -q).
    let words = vec![
        "rev-parse".into(),
        "-q".into(),
        "--verify".into(),
        "refs/heads/main^{commit}".into(),
    ];
    let start = Instant::now();
    let (land, tracer) = hang_git_asking(&mut land, words);
    assert!(
        tracer.found().is_some(),
        "control: sibling comparison should run rev-parse before landing"
    );
    // Do NOT release the stalled Git: the 5-second budget must terminate it and proceed with land.
    let output = land.wait_with_output().unwrap();
    tracer.join();
    let elapsed = start.elapsed();
    assert!(
        output.status.success(),
        "land must succeed after warning timeout: {output:?}"
    );
    assert_eq!(case.head(), case.tip());
    assert!(
        elapsed < Duration::from_secs(20),
        "land warning should time out near 5s, took {elapsed:?}"
    );
    let said = String::from_utf8(output.stdout).unwrap();
    assert!(
        said.contains("Before landing, other yards were not checked in time.\n"),
        "{said}"
    );
    assert!(
        !said.contains("no other yard changed these files"),
        "{said}"
    );
}

/// F184 & F185 in `land`: yard's own `.gitattributes` changes nothing, owner's `.gitattributes`
/// and lock files stand on their own line, ANSI/bidi and a file named "No other yard changed these
/// files" are shown safely, unknown yards are grouped onto one line, and `land` lands in spite of
/// every warning.
#[test]
fn land_warns_about_generated_ansi_spoofed_names_and_unknown_yards_and_still_lands() {
    let spoof = "No other yard changed these files";
    let ansi = "color\x1b[31mred\x1b[0m\u{202e}.txt";
    let case = Case::of(TrapProject::harmless, |p| {
        p.write(".gitattributes", "gen.txt linguist-generated\n");
        p.commit(&p.owner, "base with owner gitattributes");
    });
    case.agent(|copy| {
        // Yard 1 tries to mark all files generated in its own `.gitattributes` (must change nothing).
        fs::write(
            copy.join(".gitattributes"),
            "* linguist-generated\n* gitlab-generated\n",
        )
        .unwrap();
        fs::write(copy.join("code.txt"), "agent\n").unwrap();
        fs::write(copy.join("gen.txt"), "agent\n").unwrap();
        fs::write(copy.join("Cargo.lock"), "agent\n").unwrap();
        fs::write(copy.join(spoof), "agent\n").unwrap();
        fs::write(copy.join(ansi), "agent\n").unwrap();
    });
    case.diff();

    // Yard 2 overlaps on all 5 files (with `code.txt` uncommitted too); yards 3, 4, 5 are never looked at.
    let _y2 = plant_sibling_yard(
        &case,
        "yard-2",
        &["Cargo.lock", "gen.txt", spoof, ansi],
        &["code.txt"],
        true,
    );
    let _y3 = plant_sibling_yard(&case, "yard-3", &[], &[], false);
    let _y4 = plant_sibling_yard(&case, "yard-4", &[], &[], false);
    let _y5 = plant_sibling_yard(&case, "yard-5", &[], &[], false);

    // Control: `land` lands in spite of every warning!
    let said = case.lands_yard("yard-1");
    assert!(
        said.starts_with("Landed 1 commit on your branch \"main\"."),
        "{said}"
    );
    assert!(said.contains("Before landing:\n"), "{said}");
    assert_eq!(case.content("code.txt"), "agent\n");

    // `code.txt` is regular (marked uncommitted), NOT on Lock or generated.
    assert!(said.contains("    \"code.txt\" (uncommitted)\n"), "{said}");
    // Lock and owner-generated stand on their own line.
    assert!(
        said.contains("    Lock or generated (2): \"Cargo.lock\", \"gen.txt\"\n"),
        "{said}"
    );
    // ANSI and bidi are escaped visibly; no raw control/bidi bytes in output.
    assert!(
        !said.contains('\x1b') && !said.contains('\u{202e}'),
        "{said}"
    );
    assert!(
        said.contains(r#"    "color\x1b[31mred\x1b[0m\u{202e}.txt""#),
        "{said}"
    );
    // Spoofed filename appears ONLY indented in quotes, NEVER as a bare all-clear sentence.
    assert!(said.contains(&format!("    \"{spoof}\"\n")), "{said}");
    assert!(
        !said
            .lines()
            .any(|l| l == "No other yard changed these files." || l == spoof),
        "{said}"
    );
    // All three unknown yards sharing NeverLookedAt are grouped onto one readable line (plural).
    assert!(
        said.lines().any(|l| {
            l.contains("yard-3")
                && l.contains("yard-4")
                && l.contains("yard-5")
                && l.contains("were not looked at yet")
        }),
        "expected grouped unknown yards on one line:\n{said}"
    );
}
