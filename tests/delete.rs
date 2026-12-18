//! `sandyard delete`: no work of the agent is lost by accident, and nothing of a deleted yard stays.
//! Every test runs the real program in a throwaway project below `target/`, with a false sign-in.

mod helpers_git;

use helpers_git::{TrapProject, run, text};
use sandyard::types::{CopyMetadata, ProjectIdentity, SandyardPaths, YardId, YardLayout};
use sandyard::{copy, folders, yards};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File, Permissions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const TOKEN: &str = "false-sign-in-of-a-test";
const SIGN_IN: &str = "home/.claude/.credentials.json";
const NAME: &str = "yard-1";
const STILL_LOOKING: &str = "Sandyard is still looking for work in the yard. Ctrl-C ends this \
     command, and nothing is lost.\n";

struct Case {
    project: TrapProject,
    paths: SandyardPaths,
    identity: ProjectIdentity,
    layout: YardLayout,
    _folder: tempfile::TempDir,
}

impl Case {
    /// A stopped yard with one copy, a planted sign-in, a review, the rest of an earlier handover and
    /// a log.
    fn new() -> Self {
        Self::below(env!("CARGO_TARGET_TMPDIR"), TrapProject::harmless)
    }

    fn below(folder: impl AsRef<Path>, make: fn(&Path) -> TrapProject) -> Self {
        let folder = tempfile::tempdir_in(folder).unwrap();
        let project = make(folder.path());
        let paths = SandyardPaths::with_base(&project.root);
        let identity = yards::identify_project(&project.owner).unwrap();
        let layout = add_copy(&paths, &identity, None);
        let case = Self {
            project,
            paths,
            identity,
            layout,
            _folder: folder,
        };
        case.plant(&case.layout);
        fs::create_dir_all(&case.paths.logs_dir).unwrap();
        fs::write(case.paths.logs_dir.join("run-1.jsonl"), "{}\n").unwrap();
        case
    }

    fn plant(&self, layout: &YardLayout) {
        put(&layout.yard_dir, SIGN_IN, TOKEN);
        fs::write(&layout.yard_rules_file, "").unwrap();
        for folder in [layout.review_repo_dir.clone(), self.handover(layout)] {
            folders::ensure_private_dir(&folder).unwrap();
            put(&folder, "objects/a", TOKEN);
        }
    }

    fn handover(&self, layout: &YardLayout) -> PathBuf {
        let name = format!(".handover-{}", layout.yard_id);
        layout.review_repo_dir.with_file_name(name)
    }

    /// Where a yard is while it is deleted.
    fn aside(&self) -> PathBuf {
        self.paths.yards_dir.join(format!(".tmp-{NAME}"))
    }

    /// Without a session of the user. So the look into the copies always fails, and no wall is needed.
    fn command(&self, args: &[&str]) -> Command {
        let mut program = Command::new(env!("CARGO_BIN_EXE_sandyard"));
        program
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.project.root.join("home"))
            .env("XDG_DATA_HOME", self.project.root.join("share"))
            .env("XDG_STATE_HOME", self.project.root.join("state"))
            .env("XDG_RUNTIME_DIR", self.project.root.join("runtime"))
            .current_dir(&self.project.owner)
            .args(args);
        program
    }

    fn sandyard(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    /// Sandyard refuses for these reasons, and everything is as it was.
    #[track_caller]
    fn refused(&self, args: &[&str], reasons: &[&str]) -> String {
        let before = tree(&self.project.root);
        let output = self.sandyard(args);
        refusal(&output, reasons);
        assert!(output.stdout.is_empty(), "{output:?}");
        same(&before, &tree(&self.project.root));
        text(&output.stderr)
    }

    /// Nothing of the yard is there any more, under any name, and everything else is.
    #[track_caller]
    fn is_gone(&self) {
        let left = found(&self.project.root, TOKEN);
        assert!(left.is_empty(), "{left:?}");
        assert_eq!(names(&self.paths.yards_dir), [""; 0]);
        assert_eq!(names(&self.paths.reviews_dir), [""; 0]);
        assert_eq!(names(&self.paths.logs_dir), ["run-1.jsonl"]);
        assert!(self.project.owner.join("kept.txt").exists());
    }
}

/// A finished copy for this worktree, in an idle yard or in a new one.
fn add_copy(paths: &SandyardPaths, project: &ProjectIdentity, yard: Option<&YardId>) -> YardLayout {
    let (stage, lock) = yards::acquire_yard(paths, project, None, yard).unwrap();
    let layout = yards::finalize_staging_yard(&stage).unwrap();
    copy::create_initial_copy(project, &layout.copy_dir, &layout.copy_meta_file).unwrap();
    drop(lock);
    // A process that another test starts at this moment has a copy of the lock until it begins.
    let file = File::open(layout.yard_dir.join(".lock")).unwrap();
    file.lock().unwrap();
    file.unlock().unwrap();
    layout
}

fn put(folder: &Path, name: impl AsRef<Path>, content: &str) {
    let path = folder.join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

fn names(folder: &Path) -> Vec<String> {
    let entries = fs::read_dir(folder).into_iter().flatten();
    let mut names: Vec<_> = entries
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[track_caller]
fn refusal(output: &Output, reasons: &[&str]) {
    let said = text(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{reasons:?}: {output:?}");
    for reason in reasons {
        assert!(said.contains(reason), "expected {reason:?}:\n{said}");
    }
}

#[track_caller]
fn deleted(output: &Output) -> String {
    assert!(output.status.success(), "{output:?}");
    text(&output.stdout)
}

type Tree = BTreeMap<PathBuf, (u32, Vec<u8>)>;

/// Everything below a folder: kind, rights and content. Follows no link.
fn tree(root: &Path) -> Tree {
    let mut all = BTreeMap::new();
    let mut todo = vec![root.to_owned()];
    while let Some(path) = todo.pop() {
        // Too deep for a path. Its folder is in the list.
        let Ok(info) = path.symlink_metadata() else {
            continue;
        };
        let content = if info.is_dir() {
            let entries = fs::read_dir(&path).into_iter().flatten();
            todo.extend(entries.map(|e| e.unwrap().path()));
            vec![]
        } else if info.is_symlink() {
            fs::read_link(&path).unwrap().as_os_str().as_bytes().into()
        } else if info.is_file() {
            fs::read(&path).unwrap_or_default()
        } else {
            vec![]
        };
        all.insert(path, (info.mode(), content));
    }
    all
}

/// Everything is as it was, also the rest of an earlier handover. Empty folders that Sandyard makes
/// on its way do not count.
#[track_caller]
fn same(before: &Tree, after: &Tree) {
    for (path, old) in before {
        assert!(after.get(path) == Some(old), "changed: {path:?}");
    }
    for (path, (_, content)) in after.iter().filter(|(path, _)| !before.contains_key(*path)) {
        assert!(path.is_dir() && content.is_empty(), "new: {path:?}");
    }
}

fn found(root: &Path, token: &str) -> Vec<PathBuf> {
    let has = |bytes: &[u8]| bytes.windows(token.len()).any(|w| w == token.as_bytes());
    let all = tree(root).into_iter();
    all.filter(|(path, (_, content))| has(content) || has(path.as_os_str().as_bytes()))
        .map(|(path, _)| path)
        .collect()
}

// ------------------------------------------------------------------ the deletion

#[test]
fn force_deletes_what_sandyard_cannot_look_into() {
    let case = Case::new();
    // Control: the search finds the sign-in in all three places.
    assert_eq!(found(&case.project.root, TOKEN).len(), 3);
    let said = case.refused(
        &["delete"],
        &[
            "refused: work-unknown",
            "cannot find out",
            "What is in its 1 copy is not known: ",
            "sandyard delete --force --yard yard-1",
        ],
    );
    assert!(!said.contains(TOKEN));

    let said = deleted(&case.sandyard(&["delete", "--force"]));
    assert!(
        said.starts_with("Deleted the yard yard-1, with 1 copy, the sign-in of claude, "),
        "{said}"
    );
    assert!(said.contains("not known"), "{said}");
    assert!(said.contains("sandyard log --yard yard-1"), "{said}");
    case.is_gone();
    let again = case.sandyard(&["delete", "--force"]);
    refusal(&again, &["There is no yard"]);
}

#[test]
fn nothing_in_the_yard_can_prevent_it_or_lead_out() {
    let case = Case::new();
    let outside = case.project.root.join("outside");
    put(&outside, "folder/file", "owner");
    fs::set_permissions(outside.join("folder"), Permissions::from_mode(0o750)).unwrap();
    let before = tree(&outside);

    let copy = &case.layout.copy_dir;
    for place in [&case.layout.yard_home, copy] {
        symlink(&outside, place.join("link")).unwrap();
        symlink(outside.join("folder/file"), place.join("to-file")).unwrap();
        symlink("nowhere", place.join("broken")).unwrap();
        fs::hard_link(outside.join("folder/file"), place.join("second-name")).unwrap();
        put(place, OsStr::from_bytes(b"\xff\x1b[2J\n/\xfe"), "odd");
        let fifo = Command::new("mkfifo").arg(place.join("pipe")).status();
        assert!(fifo.unwrap().success());
        // Deeper than any path can be.
        let mut deep = File::open(place).unwrap();
        for _ in 0..1500 {
            let next = format!("/proc/self/fd/{}/a", deep.as_raw_fd());
            fs::create_dir(&next).unwrap();
            deep = File::open(next).unwrap();
        }
        for i in 0..1000 {
            fs::write(place.join(format!("file-{i}")), "").unwrap();
        }
        for (name, mode) in [("no-x", 0o600), ("closed/inner", 0o000), ("closed", 0o000)] {
            fs::create_dir_all(place.join(name)).unwrap();
            put(place, format!("{name}/file"), "x");
            fs::set_permissions(place.join(name), Permissions::from_mode(mode)).unwrap();
        }
    }
    // The agent puts a link in the place of its own sign-in.
    fs::remove_file(case.layout.yard_dir.join(SIGN_IN)).unwrap();
    symlink(
        outside.join("folder/file"),
        case.layout.yard_dir.join(SIGN_IN),
    )
    .unwrap();
    // Control: the rights do keep an ordinary command out.
    let plain = fs::read_dir(copy.join("closed")).unwrap_err();
    assert_eq!(plain.raw_os_error(), Some(libc::EACCES));

    let said = deleted(&case.sandyard(&["delete", "--force"]));
    assert!(said.contains("maybe a sign-in of claude"), "{said}");
    case.is_gone();
    same(&before, &tree(&outside));
    assert_eq!(outside.join("folder/file").metadata().unwrap().nlink(), 1);
}

#[test]
fn a_yard_in_use_is_not_deleted() {
    let case = Case::new();
    let (_, lock) = yards::lock_existing_yard(
        &case.paths,
        &case.identity,
        None,
        Some(&case.layout.yard_id),
    )
    .unwrap();
    for args in [
        &["delete"][..],
        &["delete", "--force"],
        &["delete", "--dry-run"],
    ] {
        let who = "Another command of Sandyard uses the yard yard-1";
        case.refused(args, &["refused: yard-busy", "Nothing was changed", who]);
    }
    drop(lock);
    deleted(&case.sandyard(&["delete", "--force"]));
    case.is_gone();
}

/// From any folder, the look goes into the project that the yard records, and its name cannot send
/// anything to the terminal. `delete` itself still wants the owner in the project.
#[test]
fn a_dry_run_with_a_name_finds_the_project_of_the_yard() {
    // A control code that some terminals read like `ESC [`, and that JSON writes as it is.
    let outer = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let folder = outer.path().join("odd\u{9b}31m");
    fs::create_dir(&folder).unwrap();
    let case = Case::below(folder, TrapProject::harmless);
    let elsewhere = |args: &[&str]| case.command(args).current_dir("/").output().unwrap();

    let output = elsewhere(&["delete", "--dry-run", "--yard", "yard-1"]);
    refusal(&output, &["refused: work-unknown"]);
    let said = text(&output.stdout);
    assert!(said.starts_with("Project: \""), "{said}");
    assert!(said.contains(r"odd\u{9b}31m"), "{said}");
    for bytes in [&output.stdout, &output.stderr] {
        assert!(!text(bytes).contains('\u{9b}'), "{output:?}");
    }
    refusal(
        &elsewhere(&["delete", "--yard", "yard-1"]),
        &["The yard belongs to the project of "],
    );

    // A path that is no text is recorded with a replacement sign, so no folder is there. The look
    // then starts where the owner stands.
    let record = case.layout.yard_dir.join("identity");
    let text = fs::read_to_string(&record).unwrap();
    let odd = text.replace("/owner/.git", "\u{fffd}/.git");
    assert_ne!(odd, text);
    fs::write(&record, odd).unwrap();
    refusal(
        &case.sandyard(&["delete", "--dry-run", "--yard", "yard-1"]),
        &["refused: work-unknown"],
    );
}

/// `--dry-run` answers like `delete`, and deletes, renames and clears away nothing.
#[test]
fn a_dry_run_deletes_renames_and_cleans_up_nothing() {
    let case = Case::new();
    // What an earlier command has left of another yard. Every `delete` clears it away.
    let rest = case.paths.yards_dir.join(".tmp-old-1");
    folders::ensure_private_dir(&rest).unwrap();
    put(&rest, "home/file", "x");
    let before = tree(&case.project.root);

    let output = case.sandyard(&["delete", "--dry-run"]);
    refusal(
        &output,
        &[
            "refused: work-unknown",
            "`sandyard delete` would refuse, because the yard yard-1",
            "What is in its 1 copy is not known: ",
            "Nothing was changed.",
        ],
    );
    assert!(!text(&output.stderr).contains("Nothing was deleted"));
    same(&before, &tree(&case.project.root));

    let both = case.sandyard(&["delete", "--dry-run", "--force"]);
    refusal(&both, &["refused: invalid-command", "cannot be used with"]);
    same(&before, &tree(&case.project.root));

    // The control: the command without it does clear the rest away, also when it refuses.
    refusal(&case.sandyard(&["delete"]), &["refused: work-unknown"]);
    assert!(!rest.exists());
}

#[test]
fn a_dry_run_says_what_delete_would_do_through_both_walls() {
    let case = Case::below(env!("CARGO_TARGET_TMPDIR"), TrapProject::new);
    if !with_walls(&case) {
        return;
    }
    let p = &case.project;
    let sandyard = |args: &[&str]| walled(&case, args).output().unwrap();
    let state = || {
        let paths = &case.paths;
        [
            &paths.yards_dir,
            &paths.reviews_dir,
            &paths.logs_dir,
            &p.owner,
        ]
        .map(|d| tree(d))
    };
    let dry_run = || {
        p.clear();
        let before = state();
        let output = sandyard(&["delete", "--dry-run"]);
        for (before, after) in before.iter().zip(&state()) {
            same(before, after);
        }
        assert!(p.ran().is_empty(), "{:?}", p.ran());
        output
    };
    let would_delete = "`sandyard delete` would delete the yard yard-1, with 1 copy, the sign-in \
                        of claude, ";
    // What an earlier handover has left.
    let left = case.paths.reviews_dir.join(".handover-yard-1");
    fs::create_dir_all(&left).unwrap();
    fs::set_permissions(&left, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(left.join("left"), "left").unwrap();

    let said = deleted(&dry_run());
    let project = format!("Project: {:?}\n", p.owner);
    assert!(said.starts_with(&project), "{said}");
    assert!(said.contains(would_delete), "{said}");
    assert!(said.ends_with("Nothing was deleted or changed."), "{said}");

    p.agent_commits(&case.layout.copy_dir);
    refusal(
        &dry_run(),
        &[
            "refused: unlanded-commits",
            "`sandyard delete` would refuse",
            "1 commit not landed",
        ],
    );

    // As if `land` had ended before its note. `delete` writes it first, so the commit that has
    // landed does not count. The answer is the same here, and the note stays as it is.
    assert!(sandyard(&["diff"]).status.success());
    // Shown and not landed: the commit counts, also for `delete` itself.
    for args in [&["delete", "--dry-run"][..], &["delete"]] {
        p.clear();
        refusal(
            &sandyard(args),
            &["refused: unlanded-commits", "1 commit not landed"],
        );
    }
    let note = yards::read_copy_metadata(&case.layout.copy_meta_file).unwrap();
    p.clear();
    let land = sandyard(&["land"]);
    assert!(land.status.success(), "{land:?}");
    yards::write_copy_metadata(&case.layout.copy_meta_file, &note).unwrap();
    let output = dry_run();
    let said = text(&output.stdout);
    assert!(
        said.contains("An earlier `sandyard land` has landed commits"),
        "{said}"
    );
    refusal(&output, &["1 commit that no branch names any more"]);
    assert!(
        !text(&output.stderr).contains("not landed, in"),
        "{output:?}"
    );

    let forget = ["reflog", "expire", "--expire=now", "--all"];
    p.must(&case.layout.copy_dir, &forget);
    let said = deleted(&dry_run());
    assert!(said.contains(would_delete), "{said}");

    // The control: `delete` does what was said.
    p.clear();
    let said = deleted(&sandyard(&["delete"]));
    assert!(
        said.contains("Deleted the yard yard-1, with 1 copy"),
        "{said}"
    );
    assert!(!left.exists());
    case.is_gone();
}

/// `allow` writes into a yard that may run. It relies on this lock, and so does a start.
#[test]
fn the_yard_keeps_its_name_while_another_command_holds_the_yards_folder() {
    let case = Case::new();
    let catalog = File::open(&case.paths.yards_dir).unwrap();
    catalog.lock().unwrap();
    let output = case.sandyard(&["delete", "--force"]);
    refusal(&output, &["refused: yard-busy", "the folder of all yards"]);
    assert_eq!(names(&case.paths.yards_dir), [NAME]);
    assert!(case.layout.yard_dir.join(SIGN_IN).exists());
    assert!(case.layout.copy_dir.join(".git/HEAD").exists());
    catalog.unlock().unwrap();
    deleted(&case.sandyard(&["delete", "--force"]));
    case.is_gone();
}

#[test]
fn only_the_named_yard_goes() {
    let case = Case::new();
    let other = YardId::new("other").unwrap();
    let other = add_copy(&case.paths, &case.identity, Some(&other));
    case.plant(&other);
    let keep = [
        &other.yard_dir,
        &other.review_repo_dir,
        &case.handover(&other),
    ];
    let before = keep.map(|path| tree(path));
    case.refused(&["delete", "--force"], &["This project has several yards"]);
    deleted(&case.sandyard(&["delete", "--force", "--yard", NAME]));
    for (path, before) in keep.iter().zip(&before) {
        same(before, &tree(path));
    }
    assert_eq!(names(&case.paths.yards_dir), ["other"]);
    assert_eq!(names(&case.paths.reviews_dir), [".handover-other", "other"]);
}

/// Other commands clean up while this one deletes. They must not trip over each other.
#[test]
fn another_cleanup_at_the_same_time_is_no_problem() {
    let case = Case::new();
    // The lock file goes before most of these, in whatever order the folder is read.
    for i in 0..2000 {
        put(
            &case.layout.yard_dir,
            format!("part-{}/file-{i}", i % 10),
            "",
        );
    }
    let mut child = quiet(case.command(&["delete", "--force"]));
    let end = loop {
        yards::cleanup_abandoned_temp_dirs(&case.paths).unwrap();
        if let Some(end) = child.try_wait().unwrap() {
            break end;
        }
    };
    assert!(end.success());
    case.is_gone();
}

fn quiet(mut command: Command) -> std::process::Child {
    command.stdout(Stdio::null()).stderr(Stdio::null());
    command.spawn().unwrap()
}

/// A kill leaves the whole yard, or a rest under the temporary name that the next command deletes.
#[test]
fn a_sudden_end_leaves_no_half_yard() {
    let mut rests = 0;
    for moment in 0..12 {
        // A busy machine can need more tries to end the command early enough.
        if moment >= 8 && rests > 0 {
            break;
        }
        let case = Case::new();
        for i in 0..800 {
            fs::write(case.layout.yard_home.join(format!("file-{i}")), TOKEN).unwrap();
        }
        let whole = tree(&case.layout.yard_dir);
        let mut child = quiet(case.command(&["delete", "--force"]));
        if moment % 2 == 0 {
            // Right after the rename.
            let begin = Instant::now();
            while !case.aside().exists() && child.try_wait().unwrap().is_none() {
                assert!(begin.elapsed() < Duration::from_secs(20));
            }
        } else {
            std::thread::sleep(Duration::from_millis(moment * 2));
        }
        child.kill().unwrap();
        child.wait().unwrap();
        if case.layout.yard_dir.exists() {
            assert!(!case.aside().exists());
            same(&whole, &tree(&case.layout.yard_dir));
            deleted(&case.sandyard(&["delete", "--force"]));
        } else if case.aside().exists() {
            rests += 1;
            // The next command may be about anything. Here it finds no yard.
            let output = case.sandyard(&["delete"]);
            refusal(&output, &["There is no yard"]);
        }
        case.is_gone();
    }
    assert!(rests > 0, "no kill came in the middle of a deletion");
}

/// Nobody can stand in a project that is gone. Then, and only then, the name of the yard is enough.
#[test]
fn a_yard_goes_by_its_name_when_its_project_is_gone() {
    let case = Case::new();
    let p = &case.project;
    let from = |folder: &Path, args: &[&str]| {
        let args = [&["delete"], args].concat();
        case.command(&args).current_dir(folder).output().unwrap()
    };
    let by_name = ["--force", "--yard", NAME];
    p.must(&p.root, &["init", "-q", "other"]);
    let other = p.root.join("other");
    let project = format!("{:?}", p.owner.join(".git"));
    let before = tree(&case.layout.yard_dir);
    refusal(
        &from(Path::new("/"), &by_name),
        &["no project here", &project],
    );
    let another = ["this is another one", &project, "move that aside"];
    refusal(&from(&other, &by_name), &another);
    // Nobody can see whether it is there.
    let mode = fs::metadata(&p.owner).unwrap().permissions();
    fs::set_permissions(&p.owner, Permissions::from_mode(0o000)).unwrap();
    let output = from(Path::new("/"), &by_name);
    fs::set_permissions(&p.owner, mode).unwrap();
    refusal(&output, &["no project here", &project]);

    let moved = p.root.join("moved");
    fs::rename(&p.owner, &moved).unwrap();
    // Another project in its place, or a link to the new one.
    p.must(&p.root, &["init", "-q", "owner"]);
    refusal(&from(&p.owner, &by_name), &another);
    folders::remove_dir_no_follow(&p.owner).unwrap();
    symlink(&moved, &p.owner).unwrap();
    for folder in [&p.owner, &moved] {
        refusal(&from(folder, &by_name), &another);
    }
    fs::remove_file(&p.owner).unwrap();

    refusal(&from(&other, &["--force"]), &["There is no yard"]);
    // A path that is no text cannot be recorded as it is. So Sandyard cannot know that it is gone.
    let identity = case.layout.yard_dir.join("identity");
    let recorded = fs::read_to_string(&identity).unwrap();
    let odd = recorded.replace("owner/.git", "\u{fffd}/.git");
    assert_ne!(odd, recorded);
    fs::write(&identity, odd).unwrap();
    let refused = from(Path::new("/"), &by_name);
    refusal(&refused, &["The yard belongs to the project of"]);
    fs::write(&identity, recorded).unwrap();

    let unknown = ["refused: work-unknown", "is gone. If you have moved it"];
    refusal(&from(&other, &["--yard", NAME]), &unknown);
    // A run is still a run.
    let lock = yards::try_lock_yard(&case.layout.yard_dir).unwrap();
    refusal(&from(&other, &by_name), &["refused: yard-busy"]);
    drop(lock);
    same(&before, &tree(&case.layout.yard_dir));
    deleted(&from(Path::new("/"), &by_name));
    fs::rename(&moved, &p.owner).unwrap();
    case.is_gone();
}

/// An error with the review does not keep the sign-in, and the review is named.
#[test]
fn a_review_that_cannot_be_deleted_is_named() {
    for is_rest in [false, true] {
        let case = Case::new();
        folders::remove_dir_no_follow(&case.handover(&case.layout)).unwrap();
        if is_rest {
            fs::rename(&case.layout.yard_dir, case.aside()).unwrap();
        }
        let reviews = &case.paths.reviews_dir;
        fs::set_permissions(reviews, Permissions::from_mode(0o500)).unwrap();
        if is_rest {
            let before = tree(&case.project.root);
            let dry = case.sandyard(&["delete", "--dry-run", "--yard", NAME]);
            refusal(&dry, &["refused: not-all-deleted", "for its review"]);
            same(&before, &tree(&case.project.root));
        }
        let output = case.sandyard(&["delete", "--force", "--yard", NAME]);
        fs::set_permissions(reviews, Permissions::from_mode(0o700)).unwrap();
        let review = &case.layout.review_repo_dir;
        let command = format!("rm -rf --one-file-system -- $'{}'", review.display());
        refusal(&output, &["refused: not-all-deleted", "are gone", &command]);
        assert!(output.stdout.is_empty() || is_rest, "{output:?}");
        assert!(review.exists());
        assert_eq!(names(&case.paths.yards_dir), [""; 0]);
    }
}

#[test]
fn a_rest_can_be_named() {
    let case = Case::new();
    // Not the rest of this yard. The review of the yard stays.
    folders::ensure_private_dir(&case.aside()).unwrap();
    assert_eq!(yards::cleanup_abandoned_temp_dirs(&case.paths).unwrap(), 1);
    assert!(case.layout.review_repo_dir.join("objects/a").exists());
    fs::rename(&case.layout.yard_dir, case.aside()).unwrap();
    let lock = yards::try_lock_yard(&case.aside()).unwrap();
    let args = ["delete", "--yard", NAME];
    let busy = case.sandyard(&args);
    refusal(&busy, &["refused: yard-busy", "by another command"]);
    assert!(case.aside().exists());
    let dry = ["delete", "--dry-run", "--yard", NAME];
    refusal(
        &case.sandyard(&dry),
        &["refused: yard-busy", "by another command"],
    );
    drop(lock);
    let before = tree(&case.project.root);
    let said = deleted(&case.sandyard(&dry));
    assert!(
        said.starts_with("Only a rest of the yard yard-1 is there"),
        "{said}"
    );
    same(&before, &tree(&case.project.root));
    let said = deleted(&case.sandyard(&args));
    assert_eq!(said, "Deleted the rest of the yard yard-1.");
    assert!(!case.aside().exists());
    assert!(!case.layout.review_repo_dir.exists());
}

/// An unreadable read-only subvolume needs the administrator.
#[test]
fn what_cannot_be_deleted_is_named() {
    let here = std::env::current_dir().unwrap();
    let on_github = std::env::var_os("GITHUB_ACTIONS").is_some();
    if on_github && std::env::var_os("C07_BTRFS").is_none() {
        // The test runs without rights on a throwaway disk in a file.
        let folder = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let script = r#"
set -eu
truncate -s 256M volume
mkfs.btrfs -q volume
mkdir mount
sudo mount -o loop,nodev,nosuid,noexec volume mount
trap 'sudo umount mount' EXIT
sudo chown "$(id -u):$(id -g)" mount
C07_BTRFS="$PWD/mount" "$1" --exact what_cannot_be_deleted_is_named --nocapture
"#;
        let status = Command::new("/bin/sh")
            .current_dir(folder.path())
            .args(["-c", script, "test"])
            .arg(std::env::current_exe().unwrap())
            .status();
        assert!(status.unwrap().success());
        return;
    }
    let disk = std::env::var_os("C07_BTRFS").map_or(here.join("target"), PathBuf::from);
    let mut kind = Command::new("stat");
    let kind = kind.args(["-f", "-c", "%T"]).arg(&disk).output().unwrap();
    if kind.stdout != b"btrfs\n" {
        assert!(!on_github);
        let _ = writeln!(std::io::stdout(), "SKIPPED: this needs a btrfs disk");
        return;
    }
    let case = Case::below(&disk, TrapProject::harmless);
    let blocked = case.layout.yard_home.join("a 'b'/blocked");
    fs::create_dir(blocked.parent().unwrap()).unwrap();
    let mut create = Command::new("btrfs");
    create.args(["-q", "subvolume", "create"]).arg(&blocked);
    assert!(create.status().unwrap().success());
    put(&blocked, "copied", TOKEN);
    let subvolume = File::open(&blocked).unwrap();
    let set = |flags: u64, mode| {
        let rights = || {
            subvolume
                .set_permissions(Permissions::from_mode(mode))
                .unwrap()
        };
        if flags != 0 {
            rights();
        }
        // SAFETY: the open subvolume and the number stay live for this call, SUBVOL_SETFLAGS.
        let set =
            unsafe { libc::ioctl(subvolume.as_raw_fd(), libc::_IOW::<u64>(0x94, 26), &flags) };
        assert_eq!(set, 0);
        if flags == 0 {
            rights();
        }
    };
    set(2, 0o000);
    let dry = ["delete", "--dry-run", "--yard", NAME];
    let outputs = [
        case.sandyard(&["delete", "--force"]),
        case.sandyard(&dry),
        case.sandyard(&["delete", "--yard", NAME]),
        case.sandyard(&["delete"]),
    ];
    let alone = names(&case.paths.yards_dir);
    let left = names(&case.aside());
    // What the printed command would do, without the rights of the administrator.
    set(0, 0o700);

    let path = case.aside().join("home/a 'b'/blocked");
    let reason = format!("{path:?}: Read-only");
    let said = ["refused: not-all-deleted", &reason, "Nothing was deleted"];
    refusal(&outputs[1], &said);
    for output in [&outputs[0], &outputs[2]] {
        refusal(
            output,
            &[
                "refused: not-all-deleted",
                "The yard yard-1 is gone",
                "sudo btrfs subvolume delete -- $'",
                &format!("Still there: \"{}\"", path.display()),
                "also be a copy of its sign-in",
                "`sandyard delete --yard yard-1` deletes the rest",
            ],
        );
    }
    let warning = "A sign-in can still be in it.";
    refusal(&outputs[3], &["There is no yard", warning, "sudo btrfs"]);
    assert_eq!(alone, [format!(".tmp-{NAME}")]);
    assert_eq!(left, ["home"]);
    drop(subvolume);
    deleted(&case.sandyard(&["delete", "--yard", NAME]));
    case.is_gone();
}

// ------------------------------------------------------------------ work of the agent

/// Sandyard with both walls. `false` means that this machine does not have the rule for them.
fn with_walls(case: &Case) -> bool {
    if std::env::var_os("GITHUB_ACTIONS").is_some()
        && std::env::var_os("SANDYARD_HANDOVER_TRIAL").is_none()
    {
        let _ = writeln!(
            std::io::stdout(),
            "SKIPPED here. A later step of ci.yml installs the AppArmor rule."
        );
        return false;
    }
    // Sandyard looks for its helper, for nono and for the empty root folder beside itself.
    let root = &case.project.root;
    for (from, name) in [
        ("target/nono/nono", "nono"),
        ("target/pixi/pixi", "pixi"),
        (env!("CARGO_BIN_EXE_sandyard"), "sandyard"),
        (env!("CARGO_BIN_EXE_sandyard-wall"), "sandyard-wall"),
    ] {
        // `cp` writes the program. Tests beside this one start programs, and a child of theirs
        // would keep a handle of our own open for a moment: "Text file busy".
        let copied = Command::new("/usr/bin/cp")
            .args([Path::new(from), &root.join(name)])
            .status();
        assert!(copied.unwrap().success());
    }
    for name in "dev etc home proc root run tmp usr var work".split(' ') {
        fs::create_dir_all(root.join("root").join(name)).unwrap();
    }
    for name in ["bin", "lib", "lib64", "sbin"] {
        symlink(format!("usr/{name}"), root.join("root").join(name)).unwrap();
    }
    true
}

fn walled(case: &Case, args: &[&str]) -> Command {
    let mut program = Command::new(case.project.root.join("sandyard"));
    program
        .env_clear()
        .env("PATH", "/usr/bin")
        .env("HOME", case.project.root.join("home"))
        .env("XDG_DATA_HOME", case.project.root.join("share"))
        .env("XDG_STATE_HOME", case.project.root.join("state"))
        .env(
            "XDG_RUNTIME_DIR",
            std::env::var_os("XDG_RUNTIME_DIR").unwrap(),
        )
        .current_dir(&case.project.owner)
        .args(args);
    program
}

/// Runs `delete --dry-run` before a `delete` that refuses. Both say the same, apart from how they
/// begin and that the dry run says that nothing was changed. Returns what `delete` says.
#[track_caller]
fn foretold(command: &dyn Fn() -> Command) -> Output {
    let dry = command().arg("--dry-run").output().unwrap();
    let output = command().output().unwrap();
    // Only a slow look says that it is still looking.
    let said = |output: &Output| text(&output.stderr).replace(STILL_LOOKING, "");
    let first = "`sandyard delete` would refuse, because";
    let last = "the rules of the yard.\nNothing was changed.\n";
    let expected = said(&output).replacen("Nothing was deleted, because", first, 1);
    let expected = expected.replacen("the rules of the yard.\n", last, 1);
    assert_eq!(said(&dry), expected);
    assert_eq!(dry.status.code(), output.status.code());
    output
}

fn change_meta(layout: &YardLayout, change: impl Fn(&mut CopyMetadata)) {
    let mut meta = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();
    change(&mut meta);
    yards::write_copy_metadata(&layout.copy_meta_file, &meta).unwrap();
}

#[test]
fn work_in_any_copy_refuses_through_both_walls() {
    let case = Case::new();
    if !with_walls(&case) {
        return;
    }
    let p = &case.project;
    // The second copy belongs to another worktree, and everything below happens there.
    let linked = p.root.join("linked");
    let add = ["worktree", "add", "-q", "-b", "linked", "../linked"];
    p.must(&p.owner, &add);
    let identity = yards::identify_project(&linked).unwrap();
    let layout = add_copy(&case.paths, &identity, None);
    assert_eq!(layout.yard_dir, case.layout.yard_dir);
    let copy = &layout.copy_dir;
    let git = |args: &[&str]| p.must(copy, args);
    let commit = || git(&["commit", "-q", "--allow-empty", "-m", "agent"]);
    let loose = || git(&["commit-tree", "HEAD^{tree}", "-p", "HEAD", "-m", "loose"]);
    let saved = p.root.join("saved");
    let duplicate = |from: &Path, to: &Path| {
        let done = Command::new("cp").arg("-a").args([from, to]).status();
        assert!(done.unwrap().success());
    };
    duplicate(copy, &saved);
    let meta = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();

    type Work<'a> = (&'a str, &'a dyn Fn(), &'a str, &'a str);
    let unlanded = "refused: unlanded-commits";
    let uncommitted = "refused: uncommitted-work";
    let unknown = "refused: work-unknown";
    let unnamed = "    1 commit that no branch names any more. It may be an older version of a commit \
                   that you have landed.\n";
    let cases: &[Work] = &[
        (
            "a commit",
            &|| drop(commit()),
            unlanded,
            "1 commit not landed, in \"linked\" (1)\n",
        ),
        (
            "another branch",
            &|| {
                git(&["switch", "-qc", "side\u{202e}"]);
                commit();
                commit();
                git(&["switch", "-q", "linked"]);
            },
            unlanded,
            "2 commits not landed, in \"side\\u{202e}\" (2)\n",
        ),
        (
            "a tag",
            &|| drop(git(&["tag", "kept", &loose()])),
            unlanded,
            "1 commit not landed, in \"(tag kept)\" (1)\n",
        ),
        (
            "a note",
            &|| drop(git(&["notes", "add", "-m", "note"])),
            unlanded,
            "1 commit not landed, in \"(refs/notes/commits)\" (1)\n",
        ),
        (
            "a stash",
            &|| {
                put(copy, "kept.txt", "stashed\n");
                git(&["stash", "push", "-q"]);
            },
            unlanded,
            "2 commits not landed, in \"(stash)\" (2)\n",
        ),
        (
            "no branch",
            &|| {
                git(&["switch", "-q", "--detach"]);
                commit();
            },
            unlanded,
            "1 commit not landed, in \"(detached HEAD)\" (1)\n",
        ),
        (
            "a second worktree",
            &|| {
                let add = ["worktree", "add", "-q", "--no-checkout", "--detach"];
                git(&[&add[..], &[".git/second", &loose()]].concat());
            },
            unlanded,
            "1 commit not landed, in \"(worktree second)\" (1)\n",
        ),
        (
            "a commit without a branch, and back",
            &|| {
                git(&["switch", "-q", "--detach"]);
                commit();
                git(&["switch", "-q", "-"]);
            },
            unlanded,
            unnamed,
        ),
        (
            "a reset",
            &|| {
                commit();
                git(&["reset", "-q", "--hard", "HEAD~1"]);
            },
            unlanded,
            unnamed,
        ),
        (
            "a deleted branch",
            &|| {
                git(&["switch", "-qc", "side"]);
                commit();
                commit();
                git(&["switch", "-q", "linked"]);
                git(&["branch", "-qD", "side"]);
            },
            unlanded,
            "    2 commits that no branch names any more. They may be older versions of commits that \
             you have landed.\n",
        ),
        (
            "an amend",
            &|| {
                commit();
                git(&["commit", "-q", "--allow-empty", "--amend", "-m", "better"]);
            },
            unlanded,
            "    1 commit not landed, in \"linked\" (1)\n    1 commit that no branch names any more. It ",
        ),
        (
            "a commit that only a second worktree remembers",
            &|| {
                git(&["worktree", "add", "-q", "--detach", ".git/second"]);
                let second = copy.join(".git/second");
                p.must(&second, &["commit", "-q", "--allow-empty", "-m", "agent"]);
                p.must(&second, &["reset", "-q", "--hard", "HEAD~1"]);
            },
            unlanded,
            unnamed,
        ),
        (
            "an older stash",
            &|| {
                // A fixed time, so that both stash commits get the same time whatever the clock does.
                for text in ["first\n", "second\n"] {
                    put(copy, "kept.txt", text);
                    let output = run(p
                        .plain(copy)
                        .env("GIT_AUTHOR_DATE", "2026-01-01T00:00:00+0000")
                        .env("GIT_COMMITTER_DATE", "2026-01-01T00:00:00+0000")
                        .args(["stash", "push", "-q"]));
                    assert!(output.status.success(), "git stash push: {output:?}");
                }
            },
            unlanded,
            "2 commits not landed, in \"(stash)\" (2)\n    1 commit that no branch names any more. It ",
        ),
        (
            "a place of its own",
            &|| drop(git(&["update-ref", "refs/hidden/x", &loose()])),
            unlanded,
            "1 commit not landed, in \"(refs/hidden/x)\" (1)\n",
        ),
        (
            "a changed file",
            &|| put(copy, "kept.txt", "agent\n"),
            uncommitted,
            "1 file changed and not committed\n",
        ),
        (
            "a staged file",
            &|| {
                put(copy, "new.txt", "agent\n");
                git(&["add", "new.txt"]);
                fs::remove_file(copy.join("new.txt")).unwrap();
            },
            uncommitted,
            "1 file changed and not committed\n",
        ),
        (
            "a staged file where nobody in the yard can write",
            &|| {
                put(copy, ".mcp.json", "{}\n");
                git(&["add", "-f", ".mcp.json"]);
            },
            uncommitted,
            "1 file changed and not committed\n",
        ),
        (
            "new files that a setting hides",
            &|| {
                git(&["config", "status.showUntrackedFiles", "no"]);
                put(copy, "new/one", "agent\n");
                put(copy, "new/two", "agent\n");
            },
            uncommitted,
            "2 files new and not committed\n",
        ),
        (
            "a change that Git does not show",
            &|| {
                git(&["update-index", "--skip-worktree", "kept.txt"]);
                put(copy, "kept.txt", "agent\n");
            },
            uncommitted,
            "1 file whose changes Git was told not to show\n",
        ),
        (
            "a file in the folder of a submodule",
            &|| put(copy, "sub/file", "agent\n"),
            uncommitted,
            "1 file new and not committed\n",
        ),
        // Git looks into none of these from the copy.
        (
            "files in a worktree that Git ignores",
            &|| {
                let folder = ".work\u{202e}trees";
                put(copy, ".git/info/exclude", &format!("{folder}/\n"));
                let place = format!("{folder}/side");
                git(&["worktree", "add", "-q", "-b", "side", &place]);
                put(copy, format!("{place}/new"), "agent\n");
                // As if the agent had made it in the yard.
                let inside = format!("/work/shop/{place}/.git\n");
                put(copy, ".git/worktrees/side/gitdir", &inside);
            },
            uncommitted,
            "1 further worktree, where files can be that are not committed: \
             \".work\\u{202e}trees/side\"\n",
        ),
        (
            "worktrees outside of the copy, and one that Git does not list",
            &|| {
                let outside = p.root.join("outside");
                git(&[
                    "worktree",
                    "add",
                    "-q",
                    "--detach",
                    outside.to_str().unwrap(),
                ]);
                fs::create_dir(copy.join(".git/worktrees/damaged")).unwrap();
            },
            uncommitted,
            "/outside\", 1 without a name here\n",
        ),
        (
            "a staged number of a submodule",
            &|| {
                let number = format!("160000,{},part", p.head(copy));
                git(&["update-index", "--add", "--cacheinfo", &number]);
            },
            uncommitted,
            "1 file changed and not committed\n",
        ),
        (
            "a rebase that waits",
            &|| {
                let editor = "sequence.editor=echo break >";
                git(&["-c", editor, "rebase", "-q", "-i", "HEAD"]);
            },
            uncommitted,
            "a merge, a rebase or the like that is not finished\n",
        ),
        (
            "a changed file that was admitted and that Git ignores",
            &|| {
                put(copy, ".git/info/exclude", "admitted.txt\n");
                put(copy, "admitted.txt", "agent\n");
            },
            uncommitted,
            "1 file new and not committed\n",
        ),
        (
            "a changed file that was admitted",
            &|| put(copy, "admitted.txt", "agent\n"),
            uncommitted,
            "1 file new and not committed\n",
        ),
        (
            "a folder that Git cannot open",
            &|| {
                put(copy, "closed/new", "agent\n");
                let closed = Permissions::from_mode(0o000);
                fs::set_permissions(copy.join("closed"), closed).unwrap();
            },
            unknown,
            "not known: Git gives no clear answer about it (status 0): warning: ",
        ),
        (
            "a path that is too long for Git",
            &|| {
                let mut deep = File::open(copy).unwrap();
                for _ in 0..20 {
                    let here = format!("/proc/self/fd/{}", deep.as_raw_fd());
                    let next = Path::new(&here).join("d".repeat(250));
                    fs::create_dir(&next).unwrap();
                    fs::write(next.join("new"), "agent").unwrap();
                    deep = File::open(next).unwrap();
                }
            },
            unknown,
            "not known: Git gives no clear answer about it (status 0): warning: ",
        ),
        (
            "a base that is no commit number",
            &|| change_meta(&layout, |meta| meta.base_commit = "linked".into()),
            unknown,
            "not known: The recorded commit of the copy is no commit number.",
        ),
        (
            "a base that the copy does not have",
            &|| change_meta(&layout, |meta| meta.base_commit = "1".repeat(40)),
            unknown,
            "not known: Git gives no clear answer about it (status 128): fatal: ",
        ),
        (
            "a copy without its note",
            &|| fs::remove_file(&layout.copy_meta_file).unwrap(),
            unknown,
            "The copy of an unknown folder:\n    not known: ",
        ),
    ];
    put(&linked, "admitted.txt", "owner\n");
    let mut admit = case.command(&["admit", "admitted.txt"]);
    let output = admit.current_dir(&linked).output().unwrap();
    assert!(output.status.success(), "{output:?}");

    let yard = || tree(&case.layout.yard_dir);
    for (what, work, code, line) in cases {
        println!("{what}");
        work();
        let before = yard();
        let output = foretold(&|| walled(&case, &["delete"]));
        println!("{}\n", text(&output.stderr));
        refusal(&output, &[code, line, "Nothing was deleted", "--force"]);
        let way_out = match *what {
            "a folder that Git cannot open" => "open that folder again with `chmod u+rwx`.\n",
            "a path that is too long for Git" => "Ask the agent to give it a shorter path.\n",
            "a copy without its note" => ".json\" back as it was, for example from a backup.\n",
            "files in a worktree that Git ignores" => {
                "For each further worktree, ask the agent to commit its files there, to merge its \
                 branch, and then to run `git worktree remove`.\n"
            }
            _ => "",
        };
        refusal(&output, &[way_out]);
        if *what != "a copy without its note" {
            let place = format!("The copy of \"{}\":\n", linked.display());
            refusal(&output, &[&place]);
        }
        same(&before, &yard());
        let closed = copy.join("closed");
        if closed.exists() {
            fs::set_permissions(closed, Permissions::from_mode(0o700)).unwrap();
        }
        folders::remove_dir_no_follow(copy).unwrap();
        duplicate(&saved, copy);
        yards::write_copy_metadata(&layout.copy_meta_file, &meta).unwrap();
    }

    // Nothing of this is work of the agent: ignored and admitted files, and what Sandyard itself
    // puts into a copy, here also without its entry in the list of ignored files.
    for i in 0..30 {
        put(copy, format!("node_modules/{i}.private"), "x");
        if i < 10 {
            put(copy, format!("target\x1b[2J/deep/{i}.private"), "x");
        }
    }
    put(copy, ".env.private", "x");
    put(copy, "admitted.txt", "owner\n");
    put(copy, ".claude/settings.json", "");
    // The owner has gone on, and the folder of the second copy is gone.
    put(&p.owner, "later.txt", "owner\n");
    p.commit(&p.owner, "later");
    p.must(
        &p.owner,
        &["worktree", "remove", "--force", linked.to_str().unwrap()],
    );

    // A program of the agent runs only in the yard. While it holds up the look, nobody else gets the
    // yard, and a run that came and went afterwards is noticed.
    let filter = p.script("filter-in-copy", "sleep 2; cat");
    let filter = filter.to_str().unwrap();
    git(&["config", "filter.slow.clean", filter]);
    put(copy, ".git/info/attributes", "kept.txt filter=slow\n");
    let touch = || {
        let kept = copy.join("kept.txt");
        fs::write(&kept, fs::read(&kept).unwrap()).unwrap();
    };
    touch();
    git(&["status"]);
    assert!(p.did_run("filter-in-copy"), "the control did not run");
    p.clear();
    touch();
    let output = foretold(&|| walled(&case, &["delete"]));
    refusal(&output, &[unknown, "no clear answer"]);
    assert!(p.ran().is_empty(), "{:?}", p.ran());

    git(&["config", "filter.slow.clean", "sleep 2; cat"]);
    let lock_file = case.layout.yard_dir.join(".lock");
    let meanwhile = |args: &[&str], change: &dyn Fn()| {
        touch();
        let child = walled(&case, args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // First the command itself holds the lock for a moment, and then the service for the look.
        // This only reads, because a lock of its own could be in the way of both.
        let begin = Instant::now();
        let file = format!(":{}", fs::metadata(&lock_file).unwrap().ino());
        let own = child.id().to_string();
        let is_looking = || {
            let locks = fs::read_to_string("/proc/locks").unwrap();
            locks.lines().any(|line| {
                let words: Vec<_> = line.split_whitespace().collect();
                words[1] == "FLOCK" && words[4] != own && words[5].ends_with(&file)
            })
        };
        while !is_looking() {
            assert!(begin.elapsed() < Duration::from_secs(60));
            std::thread::sleep(Duration::from_millis(50));
        }
        change();
        let output = child.wait_with_output().unwrap();
        refusal(&output, &["The yard was used while", "Nothing was deleted"]);
        assert!(copy.join("kept.txt").exists());
    };
    meanwhile(&["delete"], &|| fs::write(&lock_file, "run-2").unwrap());
    // Another file means another yard, also with `--force`.
    meanwhile(&["delete", "--force"], &|| {
        let new = p.root.join("new-lock");
        fs::copy(&lock_file, &new).unwrap();
        fs::rename(new, &lock_file).unwrap();
    });

    // The whole project is gone too. The name of the yard is enough then, and the look is the same.
    let moved = p.root.join("moved");
    fs::rename(&p.owner, &moved).unwrap();
    let by_name = || {
        let mut command = walled(&case, &["delete", "--yard", NAME]);
        command.current_dir("/");
        command
    };
    put(copy, "new.txt", "agent\n");
    let common = p.owner.join(".git");
    let project = format!(
        "The project \"{}\" is gone. If you have moved it",
        common.display()
    );
    refusal(
        &foretold(&by_name),
        &[uncommitted, "1 file new and not committed\n", &project],
    );
    fs::remove_file(copy.join("new.txt")).unwrap();
    let said = deleted(&by_name().output().unwrap());
    fs::rename(&moved, &p.owner).unwrap();
    println!("{said}");
    assert!(said.starts_with("Deleted the yard yard-1, with 2 copies, the sign-in of claude, "));
    let place = format!("The copy of \"{}\", which is gone:\n", linked.display());
    for part in [
        &*place,
        "41 files that Git ignores, most of them in \"node_modules\" (30), \"target\\x1b[2J\" (10)\n",
        "1 file that you admitted\n",
    ] {
        assert!(said.contains(part), "expected {part:?}:\n{said}");
    }
    case.is_gone();
}

/// The other half of the promise: `land` never overwrites the owner's work. And what has landed is
/// not lost, also when `land` ended before its note and the owner has gone on.
#[test]
fn land_refuses_and_delete_keeps_what_has_not_landed_through_both_walls() {
    let case = Case::below(env!("CARGO_TARGET_TMPDIR"), TrapProject::new);
    if !with_walls(&case) {
        return;
    }
    let p = &case.project;
    let sandyard = |command: &str| walled(&case, &[command]).output().unwrap();
    let delete = || foretold(&|| walled(&case, &["delete"]));
    p.agent_commits(&case.layout.copy_dir);
    let tip = p.head(&case.layout.copy_dir);
    let base = p.head(&p.owner);
    p.clear();
    assert!(sandyard("diff").status.success());
    let note = yards::read_copy_metadata(&case.layout.copy_meta_file).unwrap();

    let folder = || {
        let mut all = tree(&p.owner);
        // New objects of Git that nothing points to may stay.
        all.retain(|path, _| !path.starts_with(p.owner.join(".git/objects")));
        all
    };
    // The owner has changed a file that the commits change too.
    let committed = fs::read_to_string(p.owner.join("shared.txt")).unwrap();
    p.write("shared.txt", "owner\n");
    let before = folder();
    let land = sandyard("land");
    refusal(&land, &["refused: uncommitted-work", "\"shared.txt\""]);
    same(&before, &folder());
    refusal(&delete(), &["refused: unlanded-commits"]);
    p.write("shared.txt", &committed);

    // The owner's branch has moved.
    let moved = p.must(
        &p.owner,
        &["commit-tree", "HEAD^{tree}", "-p", "HEAD", "-m", "owner"],
    );
    p.must(&p.owner, &["update-ref", "refs/heads/main", &moved]);
    p.clear();
    let before = folder();
    refusal(&sandyard("land"), &["refused: branch-moved"]);
    same(&before, &folder());
    refusal(
        &delete(),
        &["refused: unlanded-commits", "1 commit not landed"],
    );
    assert!(case.layout.yard_dir.join(SIGN_IN).exists());
    assert_eq!(p.head(&case.layout.copy_dir), tip);

    p.must(&p.owner, &["update-ref", "refs/heads/main", &base]);
    p.clear();
    let land = sandyard("land");
    assert!(land.status.success(), "{land:?}");
    // As if `land` had ended before its note.
    yards::write_copy_metadata(&case.layout.copy_meta_file, &note).unwrap();
    assert!(p.ran().is_empty(), "{:?}", p.ran());
    let mut more = p.plain(&p.owner);
    run(more.args([
        "commit",
        "-q",
        "--allow-empty",
        "--no-verify",
        "-m",
        "later",
    ]));
    assert_ne!(p.head(&p.owner), tip);
    p.clear();
    // What has landed does not count. The agent has amended its commit, and that older version does.
    // The dry run comes before the note is written, and says the same.
    let output = delete();
    let said = text(&output.stdout);
    assert!(
        said.starts_with("An earlier `sandyard land` has already landed 1 commit"),
        "{said}"
    );
    let older = "owner\":\n    1 commit that no branch names any more. It may be an older version";
    refusal(&output, &["refused: unlanded-commits", older]);
    assert!(p.ran().is_empty(), "{:?}", p.ran());

    let forget = ["reflog", "expire", "--expire=now", "--all"];
    p.must(&case.layout.copy_dir, &forget);
    p.clear();
    let said = deleted(&sandyard("delete"));
    assert!(
        said.starts_with("Deleted the yard yard-1, with 1 copy"),
        "{said}"
    );
    assert!(p.ran().is_empty(), "{:?}", p.ran());
    case.is_gone();
}
