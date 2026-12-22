//! `sandyard land`: exactly the commits that `diff` has shown arrive, or the owner's folder stays
//! as it was. Every test runs the real program in a throwaway project below `target/`.

mod helpers_git;

use helpers_git::{ROUGH_TRAPS, TRAPS, TrapProject, git_version, run, text};
use sandyard::report::{review_matches, show_and_record};
use sandyard::types::{CopyMetadata, HandoverSummary, SandyardPaths, YardLayout};
use sandyard::{copy, folders, yards};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Permissions};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant, UNIX_EPOCH};

const ONLY_SHOWN: &str = "Only what `sandyard diff` had shown has landed. If the agent has worked \
    since then, run `sandyard diff` again.\n";
const UNCHANGED: &str = "Nothing was changed in your project.";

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
        let case = Self::of(TrapProject::harmless, |p| {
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
        let folder = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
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

    /// `land` succeeds and its note is complete. Returns what the owner reads.
    fn lands(&self) -> String {
        let output = self.land();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(self.meta().reviewed_commit, None);
        assert_eq!(self.meta().reviewed_base, None);
        assert_eq!(self.meta().base_commit, self.tip());
        String::from_utf8(output.stdout).unwrap()
    }

    /// `land` refuses for each of these reasons, and neither the folder nor the note changes.
    fn refused(&self, reasons: &[&str]) -> String {
        let (before, note) = (Snapshot::of(&self.project.root), self.meta());
        let output = self.land();
        let said = text(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{reasons:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        for reason in reasons.iter().chain(&[UNCHANGED]) {
            assert!(said.contains(reason), "expected {reason:?}:\n{said}");
        }
        before.same(&Snapshot::of(&self.project.root));
        assert_eq!(self.meta(), note);
        println!("{said}\n");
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
        unpacked_bytes: 0,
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
    let file = File::open(layout.yard_dir.join(".lock")).unwrap();
    file.lock().unwrap();
    // Unlike closing, this also ends the copies of this lock.
    file.unlock().unwrap();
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
            "Landed 2 commits on your branch \"main\".\n  before {}\n  now    {second}\n{ONLY_SHOWN}",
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
    case.refused(&["Run `sandyard diff` first"]);
    assert!(case.diff().starts_with("No new commits\n"));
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
    assert!(said.ends_with(":\n  \"new\\x1b.big\"\n"), "{said}");
    assert_eq!(case.content("new\x1b.big"), "1\n");
    assert_eq!(case.content("old.big"), "X\n");

    // The folder holds what the filter wrote, which no commit has. So it must stay.
    let case = Case::of(TrapProject::harmless, attributes);
    case.agent(|a| put(a, "old.big", "2\n"));
    case.diff();
    case.refused(&["\"old.big\": ", "the filter \"up\""]);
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
    let case = Case::of(TrapProject::harmless, |p| {
        p.write(".gitattributes", "*.txt filter=same\n");
        put(&p.owner, "folder/one.txt", "1\n2\n3\n");
        p.commit(&p.owner, "filter");
        p.settings("[filter \"same\"]\n smudge = cat\n clean = cat\n");
    });
    case.agent(AGENT_NEW);
    case.diff();
    stage_then_edit(&case, None, false);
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
const STAGED_REPOSITORY: &str = "overwrite them:\n  \"nested\": a staged repository. Run `git restore \
    --staged NAME` for it first.\nNothing";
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
        "\"folder/one.txt\": a staged repository. Run `git restore --staged NAME` for it first. Git \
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
        assert_eq!(said.contains("git restore --ignore"), unseen, "{said}");
        // The stash is there exactly when nothing has a step of its own.
        let steps = has(&|r| r.ends_with('.'));
        assert_eq!(said.contains("stash"), !steps, "{said}");
        let staged = !steps && has(&|r| r == "staged");
        assert_eq!(said.contains("only staged"), staged, "{said}");
        for (name, reason) in &names {
            let path = owner.join(name);
            // It can lie in something that has moved already.
            if reason.ends_with("Move it away by hand.") && path.symlink_metadata().is_ok() {
                let to = p.root.join(format!("moved/{}", moved(case)));
                fs::rename(&path, to).unwrap();
            }
            if reason.contains("Git does not see that") {
                for_file(&said, "git restore --ignore", name);
                for_file(&said, "git update-index --no-skip-worktree", name);
                for_file(&said, "git update-index --no-assume-unchanged", name);
            } else if reason.starts_with("a staged repository") {
                for_file(reason, "git restore --staged", name);
            } else if reason.starts_with("in conflict") {
                p.must(owner, &["add", name]);
            }
        }
        if !steps {
            // Follow the backup commands before the first Git command.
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
            let before = stashes(case).len();
            // Git says with a 1 that it has found an edit.
            let refresh = case.git(&advice(&said, "git update-index"));
            let found = text(&refresh.stdout).contains(": needs update");
            assert_eq!(refresh.status.code(), Some(found.into()), "{refresh:?}");
            assert!(said.contains("fine if the first command says `needs update`"));
            let push = advice(&said, "git stash push");
            let mut output = case.git(&push);
            if !output.status.success() {
                let error = text(&output.stderr);
                assert!(error.contains("not uptodate"), "{error}");
                assert!(said.contains("run `git add` for it"), "{said}");
                p.must(owner, &["add", error.split('\'').nth(1).unwrap()]);
                output = case.git(&push);
            }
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
stash stays.
For a single file, the first of these brings back a changed one, and the second a new one. They \
replace the file in the folder, which can be the agent's:
  `git checkout stash@{0} -- FILE`
  `git checkout 'stash@{0}^3' -- FILE`";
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
    take_out(&case, &said, "git checkout stash@{0} --", "folder/one.txt");
    assert_eq!(case.content("folder/one.txt"), "my staged work\n");
    fs::remove_file(case.owner("other.txt")).unwrap();
    take_out(&case, &said, "git checkout 'stash@{0}^3' --", "other.txt");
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
    let only = r#""line\nbreak \x1b[2J \u{202e}\"quote": a new file"#;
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
    case.refused(&[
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
    case.refused(&[&text, "An object of the commits can be missing"]);
}

// ------------------------------------------------------------------ what stays in the yard

#[test]
fn commits_in_other_places_are_mentioned() {
    let line = |places: &str| {
        format!(
            "\nLeft in the yard: commits in {places}, such as a branch, a tag or a stash. To land \
             them too, ask the agent to merge them into its branch \"main\", and run `sandyard diff` and `sandyard land` again.\n"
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
        assert!(said.ends_with(&line(words)), "{said}");
        // The answer of a landing that is only finished says it too.
        yards::write_copy_metadata(&case.layout.copy_meta_file, &note).unwrap();
        let said = case.lands();
        assert!(
            said.starts_with("An earlier `sandyard land` has already landed")
                && said.ends_with(&line(words))
        );
    }
    // A later review without other places counts, and not the one before it.
    let case = Case::new(AGENT_FILE);
    show(&case, 1, 0);
    show(&case, 0, 0);
    assert!(!case.lands().contains("Left in the yard"));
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
            said.contains("Go back with `git switch \"main\"`"),
            *reason != moved
        );
    }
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

#[test]
fn a_running_yard_is_refused() {
    let case = Case::new(AGENT_FILE);
    let lock = yards::try_lock_yard(&case.layout.yard_dir).unwrap();
    case.refused(&[
        "Another command of Sandyard uses the yard yard-1, such as `sandyard diff`.",
        "Try again when that command has ended.",
    ]);
    release(lock, &case.layout);
    case.lands();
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
                case.refused(&["not allowed", "insteadof"]);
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
    // Before each command, Sandyard asks for the settings and the three folders.
    assert_eq!(after.first().unwrap(), "config");
    assert_eq!(after[1..], ["rev-parse"; 4], "{commands:?}");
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
fn a_landing_without_its_note_is_finished_by_the_next_command() {
    let there = "An earlier `sandyard land` has already landed 1 commit on your branch \"main\".";
    let git = |case: &Case, args: &[&str]| case.project.must(&case.project.owner, args);

    let case = without_note(AGENT_FILE);
    let before = Snapshot::of(&case.project.root);
    assert!(case.lands().starts_with(there));
    before.same(&Snapshot::of(&case.project.root));
    case.refused(&["Run `sandyard diff` first"]);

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
    take_out(case, said, "git checkout 'stash@{0}^3' --", mine);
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
    assert!(output.stderr.is_empty(), "{output:?}");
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
            .starts_with("An earlier `sandyard land` has already landed")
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
            .starts_with("An earlier `sandyard land` has already landed 1 commit")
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
    let noted = case.meta().base_commit == case.tip();
    assert!(landed || !noted, "a note without a landing");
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
            case.refused(&["Run `sandyard diff` first"]);
            "noted"
        }
        (true, false) => {
            assert!(
                case.lands()
                    .starts_with("An earlier `sandyard land` has already landed 1 commit")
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
                take_out(&case, &said, "git checkout stash@{0} --", "folder/two.txt");
                take_out(&case, &said, "git checkout 'stash@{0}^3' --", "own.txt");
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

// ------------------------------------------------------------------ the whole way

/// The real `diff`, with its yard, and then `land`. A killed `land` between two of them.
#[test]
fn diff_and_land_through_both_walls() {
    if std::env::var_os("GITHUB_ACTIONS").is_some()
        && std::env::var_os("SANDYARD_HANDOVER_TRIAL").is_none()
    {
        let _ = writeln!(
            std::io::stdout(),
            "SKIPPED here. A later step of ci.yml installs the AppArmor rule."
        );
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
        fs::copy(from, root.join(name)).unwrap();
    }
    for name in "dev etc home proc root run tmp usr var work".split(' ') {
        fs::create_dir_all(root.join("root").join(name)).unwrap();
    }
    for name in ["bin", "lib", "lib64", "sbin"] {
        symlink(format!("usr/{name}"), root.join("root").join(name)).unwrap();
    }
    let start = |command: &str| {
        Command::new(root.join("sandyard"))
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
            .unwrap()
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
    assert!(said.contains("\nLeft in the yard: commits in 1 other place, "));
    assert_eq!(case.head(), first);

    // As if `land` had been killed before its note. The agent has worked again since then.
    yards::write_copy_metadata(&case.layout.copy_meta_file, &note).unwrap();
    let second = case.agent(|a| put(a, "folder/second.txt", "agent\n"));
    let shown = sandyard("diff");
    assert!(
        shown.starts_with(
            "An earlier `sandyard land` has already landed 1 commit on your branch \"main\"."
        ),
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

// ---------------------------------------------------------------------------
// The copy of a yard is no project
// ---------------------------------------------------------------------------

const NO_PROJECT: &str = "lies in Sandyard's own folder";
const USE_THE_PROJECT: &str = "Use your project folder itself. `sandyard land` brings the work of \
    the yard there.";

/// The commands that start a yard, move work or let a project push, and what each says in the
/// project itself: it gets past the look at the place.
const WORKING: [(&[&str], &str); 5] = [
    (&["land"], "Landed 1 commit"),
    // The next hurdle differs between computers: the wall helper, or a session of systemd.
    (&["diff"], ""),
    (
        &["admit", "Letter.txt"],
        "Your last commit already contains this file",
    ),
    (
        &["push", "on", "--app-id", "7", "--key-file", "none.pem"],
        "has no `remote.origin.url`",
    ),
    // The folder is missing, so no yard starts.
    (
        &["run", "--read-only", "/nowhere", "--", "/usr/bin/true"],
        "/nowhere",
    ),
];

/// A project with one yard, and one shown commit in it.
fn with_a_yard() -> Case {
    Case::new(|copy| put(copy, "folder/one.txt", "agent\n"))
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
    for part in [NO_PROJECT, USE_THE_PROJECT] {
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
    before.same(&Snapshot::whole(&case.layout.copy_dir));
}

/// The agent writes the Git folder of its copy, and the owner's Git would obey what is in there.
#[test]
fn the_copy_of_a_yard_is_no_project() {
    let case = with_a_yard();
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
        // What takes something back also works in a copy.
        let (_, said) = typed(root, &folder, &["push", "off"]);
        assert!(!said.contains(NO_PROJECT), "{said}");
    }
    no_project(root, root, &["land", "--project", link.to_str().unwrap()]);

    // A worktree elsewhere still has its Git folder in the copy.
    let worktree = root.join("worktree");
    let words = ["worktree", "add", "-q", "-b", "other"];
    let words = [&words[..], &[worktree.to_str().unwrap()]].concat();
    case.project.must(copy, &words);
    no_command_works_in(&case, &worktree);

    // And the other way round: only the worktree lies there.
    let worktree = case.layout.yard_home.join("worktree");
    let words = ["worktree", "add", "-q", "-b", "third"];
    let words = [&words[..], &[worktree.to_str().unwrap()]].concat();
    case.project.must(&case.project.owner, &words);
    no_command_works_in(&case, &worktree);
}

/// No wall locks the Git folder of a repository that the agent makes itself, in its copy or in its
/// home. Git of the owner would read the file that it names there.
#[test]
fn a_repository_that_an_agent_made_gets_nothing() {
    let case = with_a_yard();
    let root = &case.project.root;
    let letter = root.join("outside/letter.txt");
    let remote = "[remote \"origin\"]\n\turl = https://github.com/example/letter\n";
    put(root, "outside/letter.txt", remote);
    let include = format!("[include]\n\tpath = {}\n", letter.display());
    // Git of the owner does read it in the project itself: only the file with the key is missing.
    let (push, further) = WORKING[3];
    let (_, said) = typed(root, &case.project.owner, push);
    assert!(said.contains(further), "{said}");
    case.project.settings(&include);
    let (_, said) = typed(root, &case.project.owner, push);
    assert!(said.contains("none.pem"), "{said}");
    for place in [&case.layout.copy_dir, &case.layout.yard_home] {
        let made = place.join("made");
        fs::create_dir_all(&made).unwrap();
        case.project.must(&made, &["init", "-q", "-b", "main"]);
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
    let case = with_a_yard();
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
