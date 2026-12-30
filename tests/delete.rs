//! `sandyard delete`: no work of the agent is lost by accident, and nothing of a deleted yard stays.
//! Every test runs the real program in a throwaway project below `target/`, with a false sign-in.

mod helpers_git;
#[path = "helpers/locks.rs"]
mod locks;
#[path = "helpers/needs.rs"]
#[allow(dead_code)]
mod needs;
#[path = "helpers/queue.rs"]
mod queue;

use helpers_git::{Disk, TrapProject, run, text};
use locks::wait_until_lock_free;
use queue::without_wait;
use sandyard::delete::retention::{
    self, Inspection, KeepKind, KeepReason, Retention, remove_if_nothing_is_lost,
};
use sandyard::nono::KeptNono;
use sandyard::types::{
    CopyMetadata, ProjectIdentity, SandyardPaths, YardId, YardLayout, YardLimits,
};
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

// This file itself plays the service that a later command will start, before libtest begins.
#[used]
// SAFETY: the ELF initializer has the C calling convention and returns normally for a test run. Only
// the named role exits here.
#[unsafe(link_section = ".init_array")]
static ENTRY: extern "C" fn() = {
    extern "C" fn child() {
        let role = std::env::args_os().nth(1);
        if role
            .as_ref()
            .is_some_and(|arg| arg == DECIDER || arg == INSPECTOR)
        {
            let mut line = String::new();
            std::io::stdin().read_line(&mut line).unwrap();
            let request = serde_json::from_str(&line).unwrap();
            let answer = match role.is_some_and(|arg| arg == DECIDER) {
                true => serde_json::to_string(&decide(request)),
                false => serde_json::to_string(&inspect(request)),
            };
            println!("{}", answer.unwrap());
            std::process::exit(0);
        }
    }
    child
};

const DECIDER: &str = "remove-if-nothing-is-lost";
const INSPECTOR: &str = "inspect";
/// Enough for the looks of these tests, and the service gets exactly these.
const DECIDER_LIMITS: YardLimits = YardLimits {
    memory_bytes: 512 << 20,
    guaranteed_memory_bytes: None,
    max_processes: 64,
    cpu_quota_percent: 100,
    runtime_limit_secs: 120,
    tmpfs_size_bytes: 8 << 20,
};

/// No reason means that the yard was removed.
fn decide((paths, project, nono): (SandyardPaths, PathBuf, PathBuf)) -> Vec<KeepReason> {
    let project = yards::identify_project(&project).unwrap();
    let yard = YardId::new(NAME).unwrap();
    // This trusts the yard, because the tests of the function itself are about a wrong set.
    let copies = names(&paths.yard_dir(&yard));
    let copies = copies.iter().map(|name| &**name);
    let copies = copies.filter(|name| name.starts_with("copy-") && !name.contains('.'));
    let copies: Vec<_> = copies.collect();
    match remove_if_nothing_is_lost(
        &paths,
        &project,
        &yard,
        &copies,
        &DECIDER_LIMITS,
        &KeptNono::at(&nono),
    ) {
        Retention::Removed => vec![],
        Retention::Kept(reasons) => {
            assert!(!reasons.is_empty());
            reasons
        }
        Retention::NotAllRemoved(e) => panic!("{e:?}"),
    }
}

/// The inspection that a preview of removal asks for, in the same kind of service.
fn inspect((paths, project, nono): (SandyardPaths, PathBuf, PathBuf)) -> Inspection {
    let project = yards::identify_project(&project).unwrap();
    let yard = YardId::new(NAME).unwrap();
    retention::inspect(
        &paths,
        &project,
        &yard,
        &DECIDER_LIMITS,
        &KeptNono::at(&nono),
    )
}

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
        Self::of(folder, project)
    }

    fn of(folder: tempfile::TempDir, project: TrapProject) -> Self {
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
        // As Sandyard writes it. A command that reads the rules refuses any other one.
        fs::set_permissions(&layout.yard_rules_file, Permissions::from_mode(0o600)).unwrap();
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
            .env("SANDYARD_TEST_DISK", "skip")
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
    wait_until_lock_free(&layout.yard_dir.join(".lock"));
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
            &format!(
                "sandyard delete --force --project {} --yard yard-1 --instance {}",
                case.project.owner.display(),
                instance(&case.layout)
            ),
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

type PreviewStamps = BTreeMap<PathBuf, (u64, i64, i64, i64, i64)>;

// Include directory entries, link targets, modes, sizes and both modification and
// status-change times. Reading the snapshot itself can advance access times.
fn preview_snapshot(root: &Path) -> (Tree, PreviewStamps) {
    let content = tree(root);
    let stamps = content
        .keys()
        .map(|path| {
            let m = path.symlink_metadata().unwrap();
            if m.is_file() {
                assert_eq!(fs::read(path).unwrap(), content[path].1);
            }
            (
                path.clone(),
                (
                    m.len(),
                    m.mtime(),
                    m.mtime_nsec(),
                    m.ctime(),
                    m.ctime_nsec(),
                ),
            )
        })
        .collect();
    (content, stamps)
}

fn compare_preview(
    root: &Path,
    run: impl Fn(&[&str]) -> Output,
    code: Option<&str>,
) -> serde_json::Value {
    let before = preview_snapshot(root);
    let wire = run(&["delete", "--dry-run", "--json"]);
    assert_eq!(before, preview_snapshot(root));
    let plain = run(&["delete", "--dry-run"]);
    assert_eq!(wire.status, plain.status);
    assert_eq!(without_wait(&wire.stderr), without_wait(&plain.stderr));
    let line = String::from_utf8(wire.stdout).unwrap();
    assert_eq!(line.lines().count(), 1);
    let result: serde_json::Value = serde_json::from_str(&line).unwrap();
    let schema = serde_json::from_str(include_str!("../docs/schema/preview.json")).unwrap();
    assert!(jsonschema::is_valid(&schema, &result));
    assert_eq!(result["data"]["would_delete"], plain.status.success());
    assert!(result["data"].get("text").is_none());
    if let Some(code) = code {
        assert!(text(&plain.stderr).contains(code));
    }
    assert_eq!(result["error"]["code"].as_str(), code, "{result}");
    assert_eq!(wire.status.success(), code.is_none());
    result
}

#[test]
fn a_full_output_device_cannot_hold_a_delete_preview() {
    let case = Case::new();
    fs::remove_dir_all(&case.layout.copy_dir).unwrap();
    fs::remove_file(&case.layout.copy_meta_file).unwrap();
    let args = ["delete", "--dry-run"];
    assert!(deleted(&case.sandyard(&args)).contains("would delete the yard"));
    let before = tree(&case.layout.yard_dir);
    let full = File::options().write(true).open("/dev/full").unwrap();
    let out = case.command(&args).stdout(full).output().unwrap();
    refusal(&out, &["refused: output-failed", "preview"]);
    same(&before, &tree(&case.layout.yard_dir));
}

#[test]
fn busy_preview_is_one_refusal_and_changes_nothing() {
    let case = Case::new();
    let _lock = yards::try_lock_yard(&case.layout.yard_dir).unwrap();
    compare_preview(
        &case.layout.yard_dir,
        |args| case.sandyard(args),
        Some("yard-busy"),
    );
}

#[test]
fn json_preview_through_both_walls_keeps_work_and_checkpoints() {
    let case = Case::new();
    fs::set_permissions(&case.layout.yard_rules_file, Permissions::from_mode(0o600)).unwrap();
    if !with_walls(&case) {
        return;
    }
    let run = |args: &[&str]| walled(&case, args).output().unwrap();
    let clean = compare_preview(&case.layout.yard_dir, run, None);
    assert_eq!(clean["data"]["copies"][0]["safe"], true);
    assert_eq!(clean["data"]["copies"][0]["look"]["new"], 0);
    assert_eq!(clean["data"]["checkpoints"], 0);
    assert_eq!(clean["data"]["sign_ins"][0]["state"], "there");
    assert_eq!(
        clean["data"]["project"],
        case.project.owner.to_string_lossy().as_ref()
    );
    assert_eq!(clean["data"]["yard"], "yard-1");
    assert!(!clean.to_string().contains(TOKEN));
    let name = OsStr::from_bytes(b"work\"\x1b\n\xff\xe2\x80\xae");
    put(&case.layout.copy_dir, name, "unsaved");
    compare_preview(&case.layout.yard_dir, run, Some("uncommitted-work"));
    let saved = run(&["checkpoint"]);
    assert!(saved.status.success(), "{saved:?}");
    let dirty = compare_preview(&case.layout.yard_dir, run, Some("uncommitted-work"));
    assert_eq!(dirty["data"]["checkpoints"], 1);
    assert_eq!(dirty["data"]["copies"][0]["look"]["new"], 1);
    assert!(
        dirty["error"]["message"]
            .as_str()
            .unwrap()
            .contains("also holds 1 checkpoint")
    );
    fs::remove_file(case.layout.copy_dir.join(name)).unwrap();
    let saved = compare_preview(&case.layout.yard_dir, run, Some("uncommitted-work"));
    assert!(
        saved["error"]["hint"]
            .as_str()
            .unwrap()
            .contains("sandyard undo")
    );
    put(&case.layout.yard_dir, "checkpoints/broken", "broken");
    let broken = compare_preview(&case.layout.yard_dir, run, Some("work-unknown"));
    assert!(broken["data"]["checkpoints"].is_null());
    assert!(
        broken["error"]["message"]
            .as_str()
            .unwrap()
            .contains("cannot count")
    );
}

#[test]
fn a_checkpoint_preview_reports_finished_work_and_ignored_files_through_both_walls() {
    let case = Case::new();
    if !with_walls(&case) {
        return;
    }
    let run = |args: &[&str]| walled(&case, args).output().unwrap();
    let saved = run(&["checkpoint"]);
    assert!(saved.status.success(), "{saved:?}");
    put(&case.layout.copy_dir, "build/one.private", "keep\n");
    put(&case.layout.copy_dir, "build/two.private", "keep\n");
    let ignored = "2 files that Git ignores, most of them in \"build\" (2)";
    let scratch = case.layout.yard_dir.join("sync");
    let preview = |args: &[&str]| {
        // Each preview has to finish the earlier command itself.
        folders::ensure_private_dir(&scratch).unwrap();
        put(&scratch, "file", "left\n");
        let output = run(args);
        assert!(!scratch.exists());
        refusal(
            &output,
            &["refused: uncommitted-work", "1 checkpoint", ignored],
        );
        output
    };
    let plain = preview(&["delete", "--dry-run"]);
    let json = preview(&["delete", "--dry-run", "--json"]);
    assert!(
        text(&plain.stdout).contains("It is finished now."),
        "{plain:?}"
    );
    assert_eq!(without_wait(&plain.stderr), without_wait(&json.stderr));
    let wire: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(wire["error"]["code"], "uncommitted-work");
    assert_eq!(wire["data"]["checkpoints"], 1);
    assert_eq!(wire["data"]["copies"][0]["look"]["ignored"], 2);
    let message = wire["error"]["message"].as_str().unwrap();
    assert!(
        message.contains(ignored) && text(&plain.stderr).contains(message),
        "{wire}"
    );
    assert!(message.ends_with("Nothing else was changed."), "{message}");
    assert!(!message.contains("Nothing was changed."), "{message}");

    // The same refusal, this time with nothing left to finish.
    let clean = compare_preview(&case.layout.yard_dir, run, Some("uncommitted-work"));
    let message = clean["error"]["message"].as_str().unwrap();
    assert!(
        message.contains(ignored) && message.ends_with("Nothing was changed."),
        "{message}"
    );
}

/// Without a copy there is nothing to look through, so the preview needs no walls. `state` is what the
/// JSON says of `file`, and `words` is what both texts say.
fn sign_in_is_named(preset: &str, file: &str, state: &str, words: &str) {
    let case = Case::new();
    let yard = &case.layout.yard_dir;
    fs::remove_dir_all(&case.layout.copy_dir).unwrap();
    fs::remove_file(&case.layout.copy_meta_file).unwrap();
    fs::remove_file(yard.join(SIGN_IN)).unwrap();
    // Control: with the folder of the agent alone there is none.
    let place = yard.join("home").join(file);
    fs::create_dir_all(place.parent().unwrap()).unwrap();
    let preview = || compare_preview(yard, |args| case.sandyard(args), None);
    assert_eq!(preview()["data"]["sign_ins"], serde_json::json!([]));
    let without = case.sandyard(&["delete", "--dry-run"]);
    assert!(String::from_utf8_lossy(&without.stdout).contains(" with 0 copies, no sign-in, "));

    fs::write(&place, TOKEN).unwrap();
    let expected = serde_json::json!([{ "preset": preset, "state": state }]);
    let there = preview();
    assert_eq!(there["data"]["sign_ins"], expected);
    assert!(!there.to_string().contains(TOKEN));
    let text = format!(" with 0 copies, {words}, ");
    let dry_run = case.sandyard(&["delete", "--dry-run"]);
    let dry_run = String::from_utf8_lossy(&dry_run.stdout);
    assert!(dry_run.contains(&text), "{dry_run}");
    let said = deleted(&case.sandyard(&["delete"]));
    assert!(said.contains(&text), "{said}");
    case.is_gone();
}

#[test]
fn the_sign_in_of_grok_is_named() {
    sign_in_is_named("grok", ".grok/auth.json", "there", "the sign-in of grok");
}

/// OMP has its database also without a sign-in, and Sandyard does not read it.
#[test]
fn the_database_of_omp_is_maybe_a_sign_in() {
    let file = ".omp/agent/agent.db";
    sign_in_is_named("omp", file, "maybe", "maybe a sign-in of omp");
}

#[test]
fn preview_names_an_interrupted_deletion_without_touching_it() {
    let case = Case::new();
    let rest = case.aside();
    fs::rename(&case.layout.yard_dir, &rest).unwrap();
    let result = compare_preview(
        &rest,
        |args| case.command(args).args(["--yard", NAME]).output().unwrap(),
        None,
    );
    assert_eq!(result["data"]["yard"], NAME);
    assert_eq!(result["data"]["copies"], serde_json::json!([]));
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
    wait_until_lock_free(&case.layout.yard_dir.join(".lock"));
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
    // Files that Git ignores do not stop it, so the owner must hear of them before.
    put(&case.layout.copy_dir, "build/1.private", "ignored\n");
    put(&case.layout.copy_dir, "notes.private", "ignored\n");
    let ignored = "2 files that Git ignores, including those in \"build\" (1)\n";

    let said = deleted(&dry_run());
    assert!(said.contains("This would go with it:\n"), "{said}");
    assert!(said.contains(ignored), "{said}");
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
            "1 commit since the saved base",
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
            &["refused: unlanded-commits", "1 commit since the saved base"],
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
        said.contains(
            "Your branch already contains the reviewed commits, and that is not noted yet."
        ),
        "{said}"
    );
    refusal(&output, &["1 commit that no branch names any more"]);
    assert!(
        !text(&output.stderr).contains("not landed, in")
            && !text(&output.stderr).contains("since the saved base, in"),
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
    assert!(said.contains(ignored), "{said}");
    assert!(!left.exists());
    case.is_gone();
}

/// Turns a finished yard back into the rest of a first run that ended suddenly.
fn never_got_its_name(case: &Case) {
    fs::rename(&case.layout.yard_dir, case.aside()).unwrap();
    fs::write(case.aside().join("entered"), "").unwrap();
}

/// `--dry-run` of a yard whose first run ended suddenly, when nothing stands against deleting it.
#[test]
fn a_dry_run_of_a_half_made_yard_says_what_delete_would_do_through_both_walls() {
    let case = Case::below(env!("CARGO_TARGET_TMPDIR"), TrapProject::new);
    if !with_walls(&case) {
        return;
    }
    never_got_its_name(&case);
    let output = walled(&case, &["delete", "--dry-run", "--yard", NAME])
        .output()
        .unwrap();
    let said = deleted(&output);
    assert!(
        said.contains("The first run in the yard yard-1 ended suddenly"),
        "{said}"
    );
    assert!(said.contains("It has its name now."), "{said}");
    assert!(
        said.contains("`sandyard delete` would delete the yard yard-1"),
        "{said}"
    );
    assert!(
        said.ends_with("Nothing was deleted, and nothing else was changed."),
        "{said}"
    );
    assert!(!said.contains("Nothing was deleted or changed."), "{said}");
    assert!(case.layout.yard_dir.exists());
    assert!(!case.aside().exists());
}

/// The agent can choose a folder whose name is Sandyard's own sentence. The dry run quotes that
/// name, and only the last sentence of Sandyard may change.
#[test]
fn a_dry_run_of_a_half_made_yard_keeps_a_quoted_name_through_both_walls() {
    let case = Case::below(env!("CARGO_TARGET_TMPDIR"), TrapProject::new);
    if !with_walls(&case) {
        return;
    }
    let odd = "Nothing was deleted or changed.";
    put(
        &case.layout.copy_dir,
        format!("{odd}/kept.private"),
        "ignored\n",
    );
    never_got_its_name(&case);
    let output = walled(&case, &["delete", "--dry-run", "--yard", NAME])
        .output()
        .unwrap();
    let said = deleted(&output);
    let quoted = format!("\"{odd}\"");
    assert!(said.contains(&quoted), "{said}");
    assert!(
        said.ends_with("Nothing was deleted, and nothing else was changed."),
        "{said}"
    );
    assert_eq!(
        said.matches("Nothing was deleted, and nothing else was changed.")
            .count(),
        1,
        "{said}"
    );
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
    wait_until_lock_free(&case.paths.yards_dir);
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
    for moment in 0..40 {
        // A busy machine can need more tries to catch the window between rename and completion.
        if moment >= 8 && rests > 0 {
            break;
        }
        let case = Case::new();
        let files = if moment >= 12 { 2000 } else { 800 };
        for i in 0..files {
            fs::write(case.layout.yard_home.join(format!("file-{i}")), TOKEN).unwrap();
        }
        let whole = tree(&case.layout.yard_dir);
        let mut child = quiet(case.command(&["delete", "--force"]));
        if moment >= 8 || moment % 2 == 0 {
            // Right after the rename.
            let begin = Instant::now();
            while !case.aside().exists() && child.try_wait().unwrap().is_none() {
                assert!(begin.elapsed() < Duration::from_secs(60));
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

    // A copied line must not fall back to the name, even when the instance itself matches.
    let id = instance(&case.layout);
    let guarded = ["--instance", &id, "--project", other.to_str().unwrap()];
    let args = [&by_name[..], &guarded].concat();
    refusal(&from(&other, &args), &["belongs to another project"]);
    same(&before, &tree(&case.layout.yard_dir));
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
    wait_until_lock_free(&case.layout.yard_dir.join(".lock"));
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
        let look = format!("Look inside {}", review.display());
        refusal(&output, &["refused: not-all-deleted", "are gone", &look]);
        assert!(!text(&output.stderr).contains("rm -rf"));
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
    let dry = ["delete", "--dry-run", "--yard", NAME];
    let refused = |reason: &str| {
        for words in [&args[..], &dry] {
            refusal(&case.sandyard(words), &["refused: yard-busy", reason]);
            assert!(case.aside().exists());
        }
    };
    // A first start holds the lock of the yard. A command that deletes it holds the folder too.
    refused("is not ready yet: its first start began");
    let folder = fs::File::open(case.aside()).unwrap();
    folder.lock().unwrap();
    refused("by another command");
    drop(folder);
    drop(lock);
    wait_until_lock_free(&case.aside().join(".lock"));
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
    // Make the subvolume readable again for cleanup.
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
                "Unreadable read-only subvolume",
                "administrator to look inside",
                &format!("Still there: \"{}\"", path.display()),
                "also be a copy of its sign-in",
                "choose the yard again",
            ],
        );
        assert!(!text(&output.stderr).contains("sudo "));
    }
    let warning = "A sign-in can still be in it.";
    refusal(
        &outputs[3],
        &[
            "There is no yard",
            warning,
            "Unreadable read-only subvolume",
        ],
    );
    assert_eq!(alone, [format!(".tmp-{NAME}")]);
    assert_eq!(left, ["home"]);
    drop(subvolume);
    deleted(&case.sandyard(&["delete", "--yard", NAME]));
    case.is_gone();
}

// ------------------------------------------------------------------ work of the agent

/// Sandyard with both walls. `false` means that this machine does not have the rule for them.
fn with_walls(case: &Case) -> bool {
    if needs::skip_until_the_rule() {
        return false;
    }
    if needs::skip(&[needs::Need::Product, needs::Need::UserSession]) {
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
        .env("SANDYARD_TEST_DISK", "skip")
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
    let said =
        |output: &Output| text(without_wait(&output.stderr).as_bytes()).replace(STILL_LOOKING, "");
    let first = "`sandyard delete` would refuse, because";
    let last = "the rules of the yard.\nNothing was changed.\n";
    let expected = said(&output).replacen("Nothing was deleted, because", first, 1);
    let expected = expected.replacen("the rules of the yard.\n", last, 1);
    assert_eq!(said(&dry), expected);
    assert_eq!(dry.status.code(), output.status.code());
    output
}

/// `diff` says what is in no commit in the words of `delete`, apart from the sum of the changed and new
/// files. What the owner admitted is no work, and `diff` does not say it.
#[track_caller]
fn says_the_same(delete: &str, diff: &Output) {
    assert!(diff.status.success(), "{diff:?}");
    let shown = text(&diff.stdout);
    let shown = shown
        .lines()
        .filter_map(|l| l.strip_prefix("Left in the yard: "));
    let mut shown: Vec<_> = shown.map(str::to_owned).collect();
    let (mut files, mut expected) = (0, vec![]);
    for line in delete.lines().filter_map(|l| l.strip_prefix("    ")) {
        if line.ends_with("changed and not committed") || line.ends_with("new and not committed") {
            files += line.split(' ').next().unwrap().parse::<u64>().unwrap();
        } else if !line.ends_with(" that you admitted") {
            expected.push(line.to_owned());
        }
    }
    if !expected.iter().any(|line| line.starts_with("not known: ")) {
        let word = if files == 1 { "file" } else { "files" };
        expected.push(format!("{files} uncommitted {word}"));
    }
    shown.sort();
    expected.sort();
    assert_eq!(shown, expected, "{delete}");
}

fn change_meta(layout: &YardLayout, change: impl Fn(&mut CopyMetadata)) {
    let mut meta = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();
    change(&mut meta);
    yards::write_copy_metadata(&layout.copy_meta_file, &meta).unwrap();
}

/// The command that `said` names right after these words.
#[track_caller]
fn named(said: &str, before: &str) -> String {
    let rest = said.split_once(before);
    let line = rest.and_then(|(_, rest)| rest.split_once('`'));
    line.unwrap_or_else(|| panic!("no {before:?} in {said}"))
        .0
        .to_owned()
}

/// Runs a printed line as the owner does who copies it: in a shell, in this folder. `like` gives the
/// program and its environment.
fn pasted(like: Command, folder: &Path, line: &str) -> Output {
    let words = line.strip_prefix("sandyard ").unwrap();
    let mut shell = Command::new("/bin/sh");
    shell.env_clear().current_dir(folder);
    for (name, value) in like.get_envs() {
        shell.env(name, value.unwrap());
    }
    shell.arg("-c").arg(format!("\"$0\" {words}"));
    shell.arg(like.get_program()).output().unwrap()
}

/// Another project beside that of the case, with one yard of its own without a copy: a bare
/// `sandyard delete` there deletes it at once.
fn second_project(case: &Case) -> PathBuf {
    let p = &case.project;
    let second = p.root.join("second");
    p.must(&p.root, &["clone", "-q", "owner", "second"]);
    let identity = yards::identify_project(&second).unwrap();
    let layout = add_copy(&case.paths, &identity, Some(&YardId::new("other").unwrap()));
    without_its_copy(&layout);
    second
}

fn without_its_copy(layout: &YardLayout) {
    fs::remove_dir_all(&layout.copy_dir).unwrap();
    fs::remove_file(&layout.copy_meta_file).unwrap();
}

fn instance(layout: &YardLayout) -> String {
    yards::history(&File::open(&layout.yard_dir).unwrap())
        .unwrap()
        .instance
}

#[test]
fn an_instance_only_narrows_what_delete_can_remove() {
    for rest in [false, true] {
        let case = Case::new();
        let id = instance(&case.layout);
        let second = second_project(&case);
        let args = ["delete", "--yard", NAME, "--instance", &id];
        case.refused(&args, &["refused: work-unknown"]);
        let force = [&args[..], &["--force"]].concat();
        if rest {
            never_got_its_name(&case);
            case.refused(&force, &["no longer matches this instance"]);
            fs::remove_file(case.aside().join("entered")).unwrap();
        }
        let abandoned = case.paths.yards_dir.join(".tmp-neighbour");
        folders::ensure_private_dir(&abandoned).unwrap();
        put(&abandoned, "marker", "not this yard");
        let mut wrong = force.clone();
        wrong[4] = "00000000000000000000000000000000";
        case.refused(&wrong, &["no longer matches this instance"]);
        let other = [&force[..], &["--project", second.to_str().unwrap()]].concat();
        case.refused(&other, &["another project"]);
        let done = case.sandyard(&force);
        assert!(done.status.success(), "{done:?}");
        assert!(!case.layout.yard_dir.exists() && !case.aside().exists());
        assert!(!case.layout.review_repo_dir.exists());
        assert_eq!(names(&case.paths.yards_dir), [".tmp-neighbour", "other"]);
        assert_eq!(
            fs::read(abandoned.join("marker")).unwrap(),
            b"not this yard"
        );
        case.refused(&force, &["no longer matches this instance"]);
    }
}

#[test]
fn a_printed_delete_does_not_take_the_next_yard_of_that_name() {
    for rest in [false, true] {
        let case = Case::new();
        let other = second_project(&case);
        if rest {
            fs::rename(&case.layout.yard_dir, case.aside()).unwrap();
        }
        let mut preview = case.command(&["delete", "--dry-run", "--yard", NAME]);
        let output = preview.current_dir(&other).output().unwrap();
        let line = if rest {
            named(&deleted(&output), "finish. `")
        } else {
            refusal(&output, &["refused: work-unknown"]);
            named(&text(&output.stderr), "for good, run `")
        };
        let done = pasted(case.command(&[]), &other, &line);
        assert!(done.status.success(), "{line}: {done:?}");
        assert_eq!(names(&case.paths.yards_dir), ["other"]);
        let new = add_copy(&case.paths, &case.identity, None);
        assert_eq!(new.yard_id.as_str(), NAME);
        without_its_copy(&new);
        put(&new.yard_dir, "home/draft", "keep this");
        let before = tree(&case.project.root);
        let again = pasted(case.command(&[]), &other, &line);
        refusal(&again, &["no longer matches this instance"]);
        same(&before, &tree(&case.project.root));
    }
}

#[test]
fn no_ready_deletion_without_a_recorded_instance() {
    let case = Case::new();
    let id = instance(&case.layout);
    fs::remove_file(case.layout.yard_dir.join("instance")).unwrap();
    case.refused(
        &["delete", "--yard", NAME, "--force", "--instance", &id],
        &["no longer matches this instance"],
    );
    let said = case.refused(&["delete"], &["refused: work-unknown"]);
    assert!(!said.contains("sandyard delete --force"), "{said}");
    assert!(said.contains("choose the yard again"), "{said}");

    fs::rename(&case.layout.yard_dir, case.aside()).unwrap();
    let said = deleted(&case.sandyard(&["delete", "--dry-run", "--yard", NAME]));
    assert!(
        said.contains(&format!("Look inside {:?}", case.aside())),
        "{said}"
    );
    assert!(!said.contains("sandyard delete"), "{said}");
}

/// The owner copies what a disturbed preview advises. So that is a preview again, in the same form and of
/// the same yard, also in a project that has a yard of its own.
#[test]
fn a_disturbed_dry_run_advises_a_dry_run_through_both_walls() {
    let case = Case::new();
    if !with_walls(&case) {
        return;
    }
    let p = &case.project;
    let second = second_project(&case);
    // The look is slow. The filter gives the same content, so the copy stays clean.
    let copy = &case.layout.copy_dir;
    p.must(copy, &["config", "filter.slow.clean", "sleep 3; cat"]);
    put(copy, ".git/info/attributes", "kept.txt filter=slow\n");
    let kept = copy.join("kept.txt");
    fs::write(&kept, fs::read(&kept).unwrap()).unwrap();

    let lock = fs::metadata(case.layout.yard_dir.join(".lock")).unwrap();
    let lock = format!(":{}", lock.ino());
    // Whether the service of the look holds the yard, and no longer the command itself.
    let is_looking = |command: u32| {
        let locks = fs::read_to_string("/proc/locks").unwrap();
        locks.lines().any(|line| {
            let words: Vec<_> = line.split_whitespace().collect();
            words[1] == "FLOCK" && words[5].ends_with(&lock) && words[4] != command.to_string()
        })
    };
    // The command runs, and another terminal changes a file in the folder of the yard meanwhile.
    // `allow` needs no lock of the yard.
    let disturbed = |folder: &Path, args: &[&str], server: &str| {
        let mut command = walled(&case, args);
        command.current_dir(folder);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let child = command.spawn().unwrap();
        let begin = Instant::now();
        while !is_looking(child.id()) {
            assert!(begin.elapsed() < Duration::from_secs(120));
            std::thread::sleep(Duration::from_millis(20));
        }
        let allow = ["allow", "--yard", NAME, server];
        let allowed = walled(&case, &allow).output().unwrap();
        assert!(allowed.status.success(), "{allowed:?}");
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let used = "The yard was used while Sandyard looked for work in it.";
        let said = match args.contains(&"--json") {
            false => text(&output.stderr),
            true => {
                let data: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(data["error"]["code"], "yard-busy", "{data}");
                data["error"]["hint"].as_str().unwrap().to_owned()
            }
        };
        assert!(
            args.contains(&"--json") || said.contains(used),
            "{output:?}"
        );
        named(&said, "Run `")
    };

    // From the other project the name finds the yard. In its own project nothing names it. The other
    // one first: what an advice without the name deletes there is not the yard of the preview.
    let by_name = &["delete", "--dry-run", "--yard", NAME][..];
    let json = &["delete", "--dry-run", "--json", "--yard", NAME][..];
    let mut said = vec![];
    for (folder, args, server) in [
        (&second, by_name, "a.example"),
        (&second, json, "b.example"),
        (&p.owner, &["delete", "--dry-run"][..], "c.example"),
    ] {
        let advice = disturbed(folder, args, server);
        let again = pasted(walled(&case, &[]), folder, &advice);
        said.push((advice, text(&again.stdout), text(&again.stderr)));
    }
    assert_eq!(names(&case.paths.yards_dir), ["other", NAME], "{said:#?}");
    let data: serde_json::Value = serde_json::from_str(&said[1].1).expect(&said[1].1);
    assert_eq!(data["data"]["would_delete"], true, "{data}");
    assert_eq!(data["data"]["yard"], NAME, "{data}");
    for text in [&said[0].1, &said[2].1] {
        assert!(text.contains("would delete the yard yard-1"), "{said:#?}");
    }
    let owner = p.owner.display();
    let id = instance(&case.layout);
    let advice: Vec<_> = said.iter().map(|(advice, ..)| advice.as_str()).collect();
    let expected = [
        format!("sandyard delete --dry-run --project {owner} --yard yard-1 --instance {id}"),
        format!("sandyard delete --dry-run --json --project {owner} --yard yard-1 --instance {id}"),
        format!("sandyard delete --dry-run --project {owner} --yard yard-1 --instance {id}"),
    ];
    assert_eq!(advice, expected, "{said:#?}");

    // A real deletion names the yard too, also while the project has no other.
    let advice = disturbed(&p.owner, &["delete"], "d.example");
    assert_eq!(
        advice,
        format!("sandyard delete --project {owner} --yard yard-1 --instance {id}")
    );
    let again = pasted(walled(&case, &[]), &p.owner, &advice);
    assert!(again.status.success(), "{again:?}");
    assert_eq!(names(&case.paths.yards_dir), ["other"]);
}

/// A mount that goes when the test ends, also after a failed one.
struct Mounted(PathBuf);

impl Mounted {
    fn on(folder: PathBuf) -> Self {
        fs::create_dir(&folder).unwrap();
        let mut mount = Command::new("sudo");
        mount.args(["-n", "mount", "-t", "tmpfs", "-o", "size=1m", "none"]);
        assert!(mount.arg(&folder).status().unwrap().success());
        Self(folder)
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        let mut umount = Command::new("sudo");
        let done = umount.args(["-n", "umount"]).arg(&self.0).status();
        assert!(done.unwrap().success());
    }
}

/// A preview that finds something it could not delete names a real `delete`. Copied in another project,
/// it still means the yard of the preview.
#[test]
fn a_preview_of_a_yard_that_would_stay_names_that_yard_and_its_project() {
    // The mount needs the administrator, and only a throwaway machine gives that to a test.
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        let _ = writeln!(std::io::stdout(), "SKIPPED: this needs a throwaway machine");
        return;
    }
    let case = Case::new();
    without_its_copy(&case.layout);
    let second = second_project(&case);
    // Nothing gets past a mount, so `delete` could not delete all of the yard.
    let mounted = Mounted::on(case.layout.yard_home.join("mounted"));
    let dry = ["delete", "--dry-run", "--yard", NAME];
    let output = case.command(&dry).current_dir(&second).output().unwrap();
    drop(mounted);
    refusal(&output, &["refused: not-all-deleted"]);
    let advice = named(&text(&output.stderr), "Look at that first. `");

    // The owner has looked, and the mount is gone.
    let id = instance(&case.layout);
    let again = pasted(case.command(&[]), &second, &advice);
    assert_eq!(
        names(&case.paths.yards_dir),
        ["other"],
        "{advice}: {again:?}"
    );
    let owner = case.project.owner.display();
    let expected = format!("sandyard delete --project {owner} --yard yard-1 --instance {id}");
    assert_eq!(advice, expected);
}

/// The parser takes a word that begins with a dash for an option. So the printed line writes such a name
/// after `=`.
#[test]
fn a_printed_line_can_be_copied_for_a_yard_whose_name_begins_with_a_dash() {
    let case = Case::new();
    let layout = add_copy(
        &case.paths,
        &case.identity,
        Some(&YardId::new("-demo").unwrap()),
    );
    // Without walls nobody can look into the copy, so this refuses and names the way on.
    let id = instance(&layout);
    let output = case.sandyard(&["delete", "--yard=-demo"]);
    refusal(&output, &["refused: work-unknown"]);
    let advice = named(&text(&output.stderr), "for good, run `");
    let again = pasted(case.command(&[]), &case.project.owner, &advice);
    assert!(again.status.success(), "{advice}: {again:?}");
    assert_eq!(names(&case.paths.yards_dir), [NAME]);
    let log = text(&again.stdout);
    let line = log.split_once("To see it: ").unwrap().1.trim();
    assert_eq!(line, "sandyard log --yard=-demo");
    let shown = pasted(case.command(&[]), &case.project.owner, line);
    refusal(&shown, &["There is no log of this yard yet."]);
    let owner = case.project.owner.display();
    assert_eq!(
        advice,
        format!("sandyard delete --force --project {owner} --yard=-demo --instance {id}")
    );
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
    let record = copy.with_added_extension("admitted");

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
            "1 commit since the saved base, in \"linked\" (1)\n",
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
            "2 commits since the saved base, in \"side\\u{202e}\" (2)\n",
        ),
        (
            "a tag",
            &|| drop(git(&["tag", "kept", &loose()])),
            unlanded,
            "1 commit since the saved base, in \"(tag kept)\" (1)\n",
        ),
        (
            "a note",
            &|| drop(git(&["notes", "add", "-m", "note"])),
            unlanded,
            "1 commit since the saved base, in \"(refs/notes/commits)\" (1)\n",
        ),
        (
            "a stash",
            &|| {
                put(copy, "kept.txt", "stashed\n");
                git(&["stash", "push", "-q"]);
            },
            unlanded,
            "2 commits since the saved base, in \"(stash)\" (2)\n",
        ),
        (
            "no branch",
            &|| {
                git(&["switch", "-q", "--detach"]);
                commit();
            },
            unlanded,
            "1 commit since the saved base, in \"(detached HEAD)\" (1)\n",
        ),
        (
            "a second worktree",
            &|| {
                let add = ["worktree", "add", "-q", "--no-checkout", "--detach"];
                git(&[&add[..], &[".git/second", &loose()]].concat());
            },
            unlanded,
            "1 commit since the saved base, in \"(worktree second)\" (1)\n",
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
            "    1 commit since the saved base, in \"linked\" (1)\n    1 commit that no branch names any more. It ",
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
            "2 commits since the saved base, in \"(stash)\" (2)\n    1 commit that no branch names any more. It ",
        ),
        (
            "a place of its own",
            &|| drop(git(&["update-ref", "refs/hidden/x", &loose()])),
            unlanded,
            "1 commit since the saved base, in \"(refs/hidden/x)\" (1)\n",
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
            "a changed file that Git ignores, and a list of admitted files that nobody can read",
            &|| {
                put(copy, ".git/info/exclude", "admitted.txt\n");
                put(copy, "admitted.txt", "agent\n");
                fs::write(&record, "{").unwrap();
            },
            unknown,
            "not known: Cannot use the admission record ",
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

    let list = fs::read(&record).unwrap();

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
            "a copy without its note" => {
                ".json\" back as it was, for example from a backup. If you have no backup, deletion \
                 with `--force` loses all the work in the yard. Before deleting anything, run \
                 `sandyard ls` to inspect your yards, choose the yard again, and run \
                 `sandyard delete --dry-run --yard=NAME` for a fresh preview.\n"
            }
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
        if line.contains("admission record") {
            // Whoever follows the advice must not lose the draft with the record.
            let advice = format!(
                "If the copy {copy:?} still exists, check the admitted files, including ignored ones. \
                 Save any edits outside the yard. Only if the record is still damaged, move it out of the yard. \
                 Without it Sandyard may no longer warn about admitted contents in commits. \
                 Only if the copy still exists and the file is still untracked, ask the agent to move \
                 its file aside. Then you can admit yours again."
            );
            refusal(&output, &[&advice]);
            let wire = walled(&case, &["delete", "--dry-run", "--json"]).output();
            let wire: serde_json::Value = serde_json::from_slice(&wire.unwrap().stdout).unwrap();
            assert_eq!(wire["error"]["code"], "work-unknown");
            let message = wire["error"]["message"].as_str().unwrap();
            assert!(message.contains(&advice), "{message}");
        }
        same(&before, &yard());
        let has_answer = *code == unknown && line.contains("(status 0)");
        if *code == uncommitted || has_answer {
            let diff = walled(&case, &["diff"]).current_dir(&linked).output();
            says_the_same(&text(&output.stderr), &diff.unwrap());
        }
        let closed = copy.join("closed");
        if closed.exists() {
            fs::set_permissions(closed, Permissions::from_mode(0o700)).unwrap();
        }
        folders::remove_dir_no_follow(copy).unwrap();
        duplicate(&saved, copy);
        fs::write(&record, &list).unwrap();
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
        if args.contains(&"--force") {
            let retry = named(&text(&output.stderr), "Run `");
            assert!(
                retry.starts_with("sandyard delete --force --project "),
                "{retry}"
            );
            assert!(retry.contains("--yard yard-1 --instance "), "{retry}");
        }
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
        &["refused: unlanded-commits", "1 commit since the saved base"],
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
        said.starts_with("Your branch \"main\" already contains the reviewed commit."),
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

/// The agent dropped a commit after the fetch, but the owner kept it on
/// another branch. The command that `delete` recommends must end the wait.
#[test]
fn land_unblocks_delete_after_a_kept_fetch_through_both_walls() {
    let case = Case::new();
    if !with_walls(&case) {
        return;
    }
    let p = &case.project;
    let run = |command| walled(&case, &[command]).output().unwrap();
    let owner = |args: &[&str]| p.must(&p.owner, args);
    let tip = owner(&["commit-tree", "HEAD^{tree}", "-p", "HEAD", "-m", "agent"]);
    let file = &case.layout.copy_meta_file;
    let mut note = yards::read_copy_metadata(file).unwrap();
    note.landing_unsure = Some(tip.clone());
    yards::write_copy_metadata(file, &note).unwrap();
    let diff = run("diff");
    assert!(diff.status.success(), "{diff:?}");
    assert!(text(&diff.stdout).contains("No new commits"), "{diff:?}");
    owner(&["branch", "kept", &tip]);
    refusal(
        &run("delete"),
        &["refused: interrupted-landing", "Run `sandyard land`"],
    );
    assert_eq!(
        yards::read_copy_metadata(file).unwrap().landing_unsure,
        Some(tip.clone())
    );
    let land = run("land");
    assert!(land.status.success(), "{land:?}");
    assert_eq!(
        yards::read_copy_metadata(file).unwrap().landing_unsure,
        None
    );
    deleted(&run("delete"));
    case.is_gone();
    assert_eq!(owner(&["rev-parse", "kept"]), tip);
}

/// The power goes right after `delete`, and the project is on another disk than the yard. An older
/// Sandyard has noted the landing without a wait. The control answers for the disk, so nothing waits. Then
/// neither the yard nor the project has the commit. After the `land` of today, `delete` has no wait.
#[test]
fn a_loss_of_power_takes_nothing_that_has_landed_through_both_walls() {
    for (name, is_old, inject) in [
        ("nobody waits", true, "retval=0"),
        ("a broken disk", true, "error=EIO"),
        ("an old landing", true, ""),
        ("a landing of today", false, ""),
    ] {
        let folder = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let project = TrapProject::harmless(folder.path());
        if std::env::var_os("GITHUB_ACTIONS").is_none() {
            let _ = writeln!(
                std::io::stdout(),
                "SKIPPED: it mounts a disk image and runs on GitHub"
            );
            return;
        }
        // Before the yard, which knows the project by the number of its folder. Dropped before it too.
        let image = folder.path().join("disk.img");
        let log = folder.path().join("trace");
        let needs_a_rule = std::env::var_os("SANDYARD_HANDOVER_TRIAL").is_none();
        let disk = (!needs_a_rule).then(|| Disk::under(image, &project.owner));
        let case = Case::of(folder, project);
        if !with_walls(&case) {
            return;
        }
        let disk = disk.unwrap();
        let p = &case.project;
        put(&case.layout.copy_dir, "agent.txt", "agent\n");
        p.commit(&case.layout.copy_dir, "agent");
        let tip = p.head(&case.layout.copy_dir);
        assert!(walled(&case, &["diff"]).status().unwrap().success());
        // Everything before `land` is on the disk.
        let mut sync = Command::new("/usr/bin/sync");
        assert!(sync.arg("-f").arg(&p.owner).status().unwrap().success());
        let traced = |command: &str, inject: &str| {
            let command = walled(&case, &[command]);
            let mut traced = Command::new("/usr/bin/strace");
            let set = |(name, value): (_, Option<_>)| Some((name, value?));
            traced.env_clear().envs(command.get_envs().filter_map(set));
            traced.env_remove("SANDYARD_TEST_DISK");
            traced.args(["-f", "-y", "-qq", "-e", "signal=none", "-e", "trace=syncfs"]);
            if !inject.is_empty() {
                traced.args(["-e", &format!("inject=syncfs:{inject}")]);
            }
            traced.arg("-o").arg(&log).arg(command.get_program());
            let output = traced.args(command.get_args()).current_dir(&p.owner);
            let output = output.output().unwrap();
            (output, fs::read_to_string(&log).unwrap())
        };
        let (land, _) = traced("land", if is_old { "retval=0" } else { "" });
        assert!(land.status.success(), "{land:?}");
        assert_eq!(p.head(&p.owner), tip, "the control");
        let note = &case.layout.copy_meta_file;
        if is_old {
            let mut old = yards::read_copy_metadata(note).unwrap();
            old.landed.as_mut().unwrap().on_disk = false;
            yards::write_copy_metadata(note, &old).unwrap();
        }

        let (output, trace) = traced("delete", inject);
        if inject == "error=EIO" {
            refusal(
                &output,
                &["Input/output error", "Nothing was deleted.", "--force"],
            );
            assert!(case.layout.copy_dir.join("agent.txt").exists(), "{name}");
            // Linux tells an error once, and the yard has kept it. Only `land` ends that.
            for words in [&["delete"][..], &["delete", "--dry-run"]] {
                let again = walled(&case, words).output().unwrap();
                refusal(&again, &["maybe not on its disk", "Run `sandyard land` in"]);
            }
            let land = walled(&case, &["land"]).output().unwrap();
            assert!(land.status.success(), "{land:?}");
            assert_eq!(
                yards::read_copy_metadata(note).unwrap().landing_unsure,
                None
            );
            deleted(&walled(&case, &["delete"]).output().unwrap());
            continue;
        }
        deleted(&output);
        assert_eq!(trace.contains("syncfs("), is_old, "{trace}");
        case.is_gone();
        disk.cut_the_power();

        let found = run(p.plain(&p.owner).args(["fsck", "--full"]));
        let content = run(p.plain(&p.owner).args(["show", "main:agent.txt"]));
        println!("{name}: {found:?} {content:?}\n{trace}");
        let is_there = found.status.success() && content.stdout == b"agent\n";
        assert_eq!(is_there, inject.is_empty(), "{name}");
        if is_there {
            assert_eq!(p.head(&p.owner), tip, "{name}");
        }
    }
}

// ------------------------------------------------------------------ the decision without a question

/// No service and no wall, so nobody can look into the copy. Nothing else speaks against the yard,
/// and it stays.
#[test]
fn without_a_look_nothing_is_removed_without_asking() {
    let case = Case::new();
    let before = tree(&case.layout.yard_dir);
    let reasons = decide((
        case.paths.clone(),
        case.project.owner.clone(),
        "/nonexistent".into(),
    ));
    let kinds: Vec<_> = reasons.iter().map(|reason| reason.kind).collect();
    assert_eq!(kinds, [KeepKind::Unreadable], "{reasons:?}");
    assert!(reasons[0].copy.is_some(), "{reasons:?}");
    same(&before, &tree(&case.layout.yard_dir));
}

/// Only a small service with the name of a run, and no yard.
#[test]
fn a_last_run_that_has_not_ended_keeps_the_yard() {
    let case = Case::new();
    let run = format!("test-{}", std::process::id());
    let unit = format!("sandyard-{run}.service");
    fs::write(case.layout.yard_dir.join(".lock"), &run).unwrap();
    let runs = || {
        let nono = "/nonexistent".into();
        let reasons = decide((case.paths.clone(), case.project.owner.clone(), nono));
        assert!(case.layout.yard_dir.join("identity").exists());
        reasons
            .iter()
            .any(|reason| reason.kind == KeepKind::Running)
    };
    let user = |program: &str, args: &[&str]| {
        let done = Command::new(program).arg("--user").args(args).status();
        assert!(done.unwrap().success(), "{program} {args:?}");
    };
    let name = format!("--unit={unit}");
    let sleep = ["--quiet", "--collect", &name, "/usr/bin/sleep", "60"];
    user("/usr/bin/systemd-run", &sleep);
    let while_it_runs = runs();
    user("/usr/bin/systemctl", &["stop", &unit]);
    assert!(while_it_runs);
    assert!(!runs());
}

/// The decision in a service of its own with both walls, as a later command will start it.
fn decider(case: &Case) -> std::process::Child {
    service(case, DECIDER)
}

fn inspector(case: &Case) -> std::process::Child {
    service(case, INSPECTOR)
}

fn service(case: &Case, role: &str) -> std::process::Child {
    let binary = case.project.root.join("decider");
    if !binary.exists() {
        // See `with_walls`.
        let copied = Command::new("/usr/bin/cp")
            .args([&helpers_git::install::test_build(), &binary])
            .status();
        assert!(copied.unwrap().success());
    }
    let runtime = std::env::var("XDG_RUNTIME_DIR").unwrap();
    // The decision checks the limits of its own service, and that it has the name of one.
    let root = case.project.root.file_name().unwrap().to_string_lossy();
    let unit = format!("--unit=sandyard-decider{}.service", root.replace('.', "-"));
    let mut child = Command::new("/usr/bin/systemd-run")
        .env_clear()
        .env("XDG_RUNTIME_DIR", &runtime)
        .args(["--user", "--pipe", "--collect", "--wait", "--quiet"])
        .arg(unit)
        .args(["--expand-environment=no", "--service-type=exec"])
        .args(["-p", "MemorySwapMax=0", "-p", "OOMPolicy=kill"])
        .args(["-p", "CPUQuota=100%", "-p", "TasksMax=64"])
        .arg(format!(
            "--property=MemoryMax={}",
            DECIDER_LIMITS.memory_bytes
        ))
        .arg(format!(
            "--property=RuntimeMaxSec={}",
            DECIDER_LIMITS.runtime_limit_secs
        ))
        .args(["--", "/usr/bin/env", "-i", "PATH=/usr/bin:/bin"])
        .arg(format!("HOME={}", case.project.root.join("home").display()))
        .arg(format!("XDG_RUNTIME_DIR={runtime}"))
        .arg(&binary)
        .arg(role)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // As Sandyard finds it: the installed one first. On Ubuntu the rule names only that one.
    let installed = PathBuf::from("/usr/lib/sandyard/nono");
    let nono = match installed.exists() {
        true => installed,
        false => case.project.root.join("nono"),
    };
    let request = serde_json::to_string(&(&case.paths, &case.project.owner, nono)).unwrap();
    writeln!(child.stdin.take().unwrap(), "{request}").unwrap();
    child
}

#[track_caller]
fn decided(child: std::process::Child) -> Vec<KeepReason> {
    answered(child)
}

#[track_caller]
fn answered<T: serde::de::DeserializeOwned>(child: std::process::Child) -> T {
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| panic!("{e}: {output:?}"))
}

type Stamps = BTreeMap<PathBuf, [i64; 7]>;

/// What the kernel notes about every entry of the yards, the reviews and both worktrees of the
/// owner, but the time of the last read. Sandyard's runtime folder holds the profiles of the
/// offline yards for a moment, so it is not among them.
fn stamps(case: &Case, linked: &Path) -> Stamps {
    let mut all = BTreeMap::new();
    let roots = [&case.paths.yards_dir, &case.paths.reviews_dir];
    let mut todo: Vec<PathBuf> = roots.into_iter().cloned().collect();
    todo.extend([case.project.owner.clone(), linked.to_owned()]);
    while let Some(path) = todo.pop() {
        let Ok(m) = path.symlink_metadata() else {
            continue;
        };
        if m.is_dir() {
            let entries = fs::read_dir(&path).into_iter().flatten();
            todo.extend(entries.map(|e| e.unwrap().path()));
        }
        let (ino, mode, size) = (m.ino() as i64, i64::from(m.mode()), m.size() as i64);
        let times = [m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec()];
        all.insert(
            path,
            [ino, mode, size, times[0], times[1], times[2], times[3]],
        );
    }
    all
}

/// The inspection finds what the removal finds and changes nothing. A yard without a finished run
/// has no proven history and expects no copy, so these two reasons come on top.
#[track_caller]
fn inspected_alike(case: &Case, linked: &Path, decided: &[KeepReason]) -> Inspection {
    let before = stamps(case, linked);
    let found: Inspection = answered(inspector(case));
    let after = stamps(case, linked);
    for (path, stamp) in &before {
        assert_eq!(after.get(path), Some(stamp), "changed: {path:?}");
    }
    assert_eq!(before.len(), after.len(), "{:?}", after.keys());
    use KeepKind::*;
    let kinds = |reasons: &[KeepReason]| -> std::collections::BTreeSet<String> {
        let reasons = reasons
            .iter()
            .filter(|r| ![UncertainHistory, ExtraCopy].contains(&r.kind));
        reasons.map(|r| format!("{:?}", r.kind)).collect()
    };
    assert_eq!(kinds(&found.reasons), kinds(decided), "{found:?}");
    let has = |kind| found.reasons.iter().any(|r| r.kind == kind);
    assert!(has(UncertainHistory) && has(ExtraCopy), "{found:?}");
    found
}

/// Waits until somebody holds the lock of the yard.
fn until_it_looks(case: &Case) {
    let lock = case.layout.yard_dir.join(".lock");
    let file = format!(":{}", fs::metadata(lock).unwrap().ino());
    let begin = Instant::now();
    loop {
        let locks = fs::read_to_string("/proc/locks").unwrap();
        let is_held = locks.lines().any(|line| {
            let words: Vec<_> = line.split_whitespace().collect();
            words[1] == "FLOCK" && words[5].ends_with(&file)
        });
        if is_held {
            return;
        }
        assert!(begin.elapsed() < Duration::from_secs(60));
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn only_a_yard_without_any_work_goes_without_asking_through_both_walls() {
    use KeepKind::*;
    // As after the first start of this version, otherwise `run` refuses for another reason below.
    // Before there is a yard, because then the programs of the tests beside this one do not count.
    let case = Case::below(env!("CARGO_TARGET_TMPDIR"), |folder| {
        let project = TrapProject::harmless(folder);
        let paths = SandyardPaths::with_base(&project.root);
        drop(sandyard::upgrade::before(&paths, sandyard::upgrade::Operation::Launch).unwrap());
        project
    });
    if !with_walls(&case) {
        return;
    }
    let p = &case.project;
    let linked = p.root.join("linked");
    let add = ["worktree", "add", "-q", "-b", "linked", "../linked"];
    p.must(&p.owner, &add);
    let identity = yards::identify_project(&linked).unwrap();
    let layout = add_copy(&case.paths, &identity, None);
    let copy = &layout.copy_dir;
    let folder = copy.file_name().unwrap().to_str().unwrap();
    let git = |args: &[&str]| p.must(copy, args);
    let commit = || git(&["commit", "-q", "--allow-empty", "-m", "agent"]);
    let saved = p.root.join("saved");
    let duplicate = |from: &Path, to: &Path| {
        let done = Command::new("cp").arg("-a").args([from, to]).status();
        assert!(done.unwrap().success());
    };
    duplicate(copy, &saved);
    // Another content of the same length, with the time that the index has for the old one.
    let quietly = || {
        let kept = copy.join("kept.txt");
        let (old, time) = (fs::read(&kept).unwrap(), fs::metadata(&kept).unwrap());
        fs::write(&kept, vec![b'#'; old.len()]).unwrap();
        let file = File::open(&kept).unwrap();
        file.set_modified(time.modified().unwrap()).unwrap();
    };

    type Work<'a> = (&'a str, &'a dyn Fn(), &'a [KeepKind]);
    let cases: &[Work] = &[
        ("a commit", &|| drop(commit()), &[Unlanded]),
        (
            "a detached commit",
            &|| {
                git(&["switch", "-q", "--detach"]);
                commit();
            },
            &[Unlanded],
        ),
        (
            "a commit that only a reflog names",
            &|| {
                commit();
                git(&["reset", "-q", "--hard", "HEAD~1"]);
            },
            &[Unnamed],
        ),
        (
            "a commit that nothing names",
            &|| {
                commit();
                git(&["reset", "-q", "--hard", "HEAD~1"]);
                git(&["reflog", "expire", "--expire=now", "--all"]);
            },
            &[Lost],
        ),
        (
            "a stash",
            &|| {
                put(copy, "kept.txt", "stashed\n");
                git(&["stash", "push", "-q"]);
            },
            &[Unlanded],
        ),
        (
            "a stash that was dropped",
            &|| {
                put(copy, "kept.txt", "stashed\n");
                git(&["stash", "push", "-q"]);
                git(&["stash", "drop", "-q"]);
            },
            &[Lost],
        ),
        (
            "a staged file",
            &|| {
                put(copy, "new\u{1b}[2J.txt", "agent\n");
                git(&["add", "."]);
            },
            &[Staged, NotAsCommitted],
        ),
        (
            "a staged file that is gone",
            &|| {
                put(copy, "new.txt", "agent\n");
                git(&["add", "."]);
                fs::remove_file(copy.join("new.txt")).unwrap();
            },
            &[Staged, Unstaged],
        ),
        (
            "a changed file",
            &|| put(copy, "kept.txt", "agent\n"),
            &[Unstaged, NotAsCommitted],
        ),
        (
            "a new file",
            &|| put(copy, "new\n\u{202e}.txt", "agent\n"),
            &[Untracked, NotAsCommitted],
        ),
        (
            "a new file that the list in the copy hides",
            &|| {
                put(copy, ".git/info/exclude", "new.txt\n");
                put(copy, "new.txt", "agent\n");
            },
            &[Ignored, NotAsCommitted],
        ),
        (
            "a new file that a setting of the copy hides",
            &|| {
                put(copy, ".git/info/everything", "*\n");
                git(&["config", "core.excludesFile", ".git/info/everything"]);
                put(copy, "new.txt", "agent\n");
            },
            &[Ignored, NotAsCommitted],
        ),
        (
            "assume-unchanged",
            &|| {
                git(&["update-index", "--assume-unchanged", "kept.txt"]);
                put(copy, "kept.txt", "agent\n");
            },
            &[Hidden, NotAsCommitted],
        ),
        (
            "skip-worktree",
            &|| {
                git(&["update-index", "--skip-worktree", "kept.txt"]);
                put(copy, "kept.txt", "agent\n");
            },
            &[Hidden, NotAsCommitted],
        ),
        (
            "settings that make the index believe the time of a file",
            &|| {
                git(&["config", "core.trustctime", "false"]);
                git(&["config", "core.checkStat", "minimal"]);
                git(&["status"]);
                quietly();
            },
            &[NotAsCommitted],
        ),
        (
            "a filter that shows the old content",
            &|| {
                git(&[
                    "config",
                    "filter.old.clean",
                    "git cat-file blob HEAD:kept.txt",
                ]);
                put(copy, ".git/info/attributes", "kept.txt filter=old\n");
                put(copy, "kept.txt", "agent\n");
            },
            &[NotAsCommitted],
        ),
        (
            "another folder for the files",
            &|| {
                put(copy, "kept.txt", "agent\n");
                git(&["config", "core.worktree", "/work/shop/.git/info"]);
            },
            &[NotAsCommitted],
        ),
        (
            "a repository in a folder with committed files",
            &|| {
                let inner = copy.join("tools");
                p.must(&inner, &["init", "-q"]);
                let name = ["-c", "user.name=a", "-c", "user.email=a@b"];
                let commit = ["commit", "-q", "--allow-empty", "-m", "agent"];
                p.must(&inner, &[&name[..], &commit].concat());
            },
            &[NestedRepository, NotAsCommitted],
        ),
        (
            "a file in the folder of a submodule",
            &|| put(copy, "sub/file", "agent\n"),
            &[Untracked, NotAsCommitted],
        ),
        (
            "a further worktree",
            &|| drop(git(&["worktree", "add", "-q", "--detach", ".git/second"])),
            &[Worktree, UnknownEntry],
        ),
        (
            "a rebase that waits",
            &|| {
                let editor = "sequence.editor=echo break >";
                git(&["-c", editor, "rebase", "-q", "-i", "HEAD"]);
            },
            &[UnfinishedOperation],
        ),
        (
            "a merge that waits",
            &|| {
                let head = p.head(copy);
                put(copy, ".git/MERGE_HEAD", &format!("{head}\n"));
            },
            &[UnfinishedOperation],
        ),
        (
            "a Git folder that is a file",
            &|| {
                fs::rename(copy.join(".git"), copy.join("git")).unwrap();
                put(copy, ".git", "gitdir: git\n");
            },
            &[Unreadable, NotAsCommitted],
        ),
        (
            "a Git folder that is a link",
            &|| {
                fs::rename(copy.join(".git"), copy.join("git")).unwrap();
                symlink("git", copy.join(".git")).unwrap();
            },
            &[Unreadable, NotAsCommitted],
        ),
    ];
    for (what, work, expected) in cases {
        println!("{what}");
        work();
        let before = tree(&case.layout.yard_dir);
        let reasons = decided(decider(&case));
        inspected_alike(&case, &linked, &reasons);
        // What an earlier handover has left is among it. `undo` below removes that.
        assert!(
            case.handover(&case.layout).join("objects/a").exists(),
            "{what}"
        );
        for reason in &reasons {
            println!("  {reason}");
            assert!(!reason.to_string().contains(char::is_control), "{what}");
            let place = reason.copy.as_ref().map(|copy| &*copy.folder);
            assert_eq!(place, Some(folder), "{what}: {reason:?}");
        }
        for kind in *expected {
            let is_there = reasons.iter().any(|reason| reason.kind == *kind);
            assert!(is_there, "{what}: no {kind:?} in {reasons:?}");
        }
        same(&before, &tree(&case.layout.yard_dir));
        folders::remove_dir_no_follow(copy).unwrap();
        duplicate(&saved, copy);
    }
    let kinds = |child| -> Vec<_> { decided(child).iter().map(|r| r.kind).collect() };

    // A checkpoint is kept, also when the copy is clean again.
    let saved_one = walled(&case, &["checkpoint"]).output().unwrap();
    assert!(saved_one.status.success(), "{saved_one:?}");
    assert_eq!(kinds(decider(&case)), [Checkpoint]);
    let undone = walled(&case, &["undo"]).output().unwrap();
    assert!(undone.status.success(), "{undone:?}");
    folders::remove_dir_no_follow(&case.layout.yard_dir.join("checkpoints")).unwrap();

    // The look is slow now. Meanwhile nobody gets the yard, and a program that needs no lock is seen.
    // The filter gives the same content, so nothing else speaks against the yard.
    git(&["config", "filter.slow.clean", "sleep 3; cat"]);
    put(copy, ".git/info/attributes", "kept.txt filter=slow\n");
    let touch = || {
        let kept = copy.join("kept.txt");
        fs::write(&kept, fs::read(&kept).unwrap()).unwrap();
    };
    touch();
    let child = decider(&case);
    until_it_looks(&case);
    for args in [
        &["checkpoint"][..],
        &["run", "--yard", NAME, "--", "/usr/bin/true"],
        &["delete", "--force"],
    ] {
        let output = walled(&case, args).output().unwrap();
        refusal(&output, &["refused: yard-busy"]);
    }
    fs::write(copy.join(".git/objects/left"), "x").unwrap();
    fs::remove_file(copy.join(".git/objects/left")).unwrap();
    assert_eq!(kinds(child), [ChangedMeanwhile]);

    // And this is the control for all of it.
    touch();
    inspected_alike(&case, &linked, &[]);
    let none = decided(decider(&case));
    assert!(none.is_empty(), "{none:?}");
    // This copy of the test program has the planted sign-in in it.
    fs::remove_file(p.root.join("decider")).unwrap();
    case.is_gone();
    assert!(linked.join("kept.txt").exists());
}

#[test]
fn stale_delete_json_preview_suggests_working_command_with_project_json_and_yard_option() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let paths = SandyardPaths::with_base(tmp.path());
    let project = tmp.path().join("my shop");
    let elsewhere = tmp.path().join("elsewhere");
    fs::create_dir_all(project.join(".git/objects")).unwrap();
    fs::create_dir_all(project.join(".git/refs")).unwrap();
    fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::create_dir_all(&elsewhere).unwrap();
    drop(sandyard::upgrade::require(&paths).unwrap());

    let identity = yards::identify_project(&project).unwrap();
    let create_yard = |name: &str| {
        let id = YardId::new(name).unwrap();
        let (layout, lock) = yards::acquire_yard(&paths, &identity, None, Some(&id)).unwrap();
        let final_layout = yards::finalize_staging_yard(&layout).unwrap();
        drop(lock);
        final_layout
    };
    let old_demo = create_yard("-demo");
    let _other = create_yard("other");

    let run_sandyard = |cwd: &Path, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sandyard"))
            .current_dir(cwd)
            .env("XDG_CONFIG_HOME", tmp.path().join("config"))
            .env("XDG_DATA_HOME", tmp.path().join("share"))
            .env("XDG_STATE_HOME", tmp.path().join("state"))
            .env("XDG_RUNTIME_DIR", tmp.path().join("run"))
            .args(args)
            .output()
            .unwrap()
    };

    // Capture the old instance ID from the yard's instance record, then remove and recreate `-demo`.
    let first = run_sandyard(
        &elsewhere,
        &[
            "delete",
            "--dry-run",
            "--json",
            "--project",
            project.to_str().unwrap(),
            "--yard=-demo",
        ],
    );
    assert!(first.status.success(), "{first:?}");
    let first_json: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(first_json["data"]["yard"], "-demo");
    let record: serde_json::Value =
        serde_json::from_slice(&fs::read(old_demo.yard_dir.join(yards::RECORD)).unwrap()).unwrap();
    let old_instance = record["instance"].as_str().unwrap().to_owned();
    assert_eq!(old_instance.len(), 32, "{record}");

    folders::remove_dir_no_follow(&old_demo.yard_dir).unwrap();
    let _new_demo = create_yard("-demo");

    // Replaying the stale `--dry-run --json --project ... --yard=-demo --instance OLD` refuses
    // with a fresh preview hint keeping `--json`, the quoted `--project`, and `--yard=NAME`.
    let stale = run_sandyard(
        &elsewhere,
        &[
            "delete",
            "--dry-run",
            "--json",
            "--project",
            project.to_str().unwrap(),
            "--yard=-demo",
            "--instance",
            &old_instance,
        ],
    );
    assert!(!stale.status.success(), "{stale:?}");
    let stale_json: serde_json::Value = serde_json::from_slice(&stale.stdout).unwrap();
    let hint = stale_json["error"]["hint"].as_str().unwrap();
    let quoted = sandyard::escape::shell_name(project.as_os_str().as_encoded_bytes());
    let expected = format!("sandyard delete --dry-run --json --project {quoted} --yard=NAME");
    assert!(hint.contains(&expected), "{hint}");
    assert!(
        !hint.contains("--force") && !hint.contains("--instance"),
        "{hint}"
    );

    // Substituting the freshly chosen yard name (`-demo`) and executing the suggested command
    // succeeds cleanly in a multi-yard project without hitting an ambiguity refusal.
    let bin = sandyard::escape::shell_name(
        Path::new(env!("CARGO_BIN_EXE_sandyard"))
            .as_os_str()
            .as_encoded_bytes(),
    );
    let replay = expected
        .replacen("sandyard", &bin, 1)
        .replace("--yard=NAME", "--yard=-demo");
    let fresh = Command::new("/bin/sh")
        .current_dir(&elsewhere)
        .env("XDG_CONFIG_HOME", tmp.path().join("config"))
        .env("XDG_DATA_HOME", tmp.path().join("share"))
        .env("XDG_STATE_HOME", tmp.path().join("state"))
        .env("XDG_RUNTIME_DIR", tmp.path().join("run"))
        .args(["-c", &replay])
        .output()
        .unwrap();
    assert!(fresh.status.success(), "{replay}: {fresh:?}");
    let fresh_json: serde_json::Value = serde_json::from_slice(&fresh.stdout).unwrap();
    assert_eq!(fresh_json["data"]["yard"], "-demo");

    // A named dry run alone from another directory also succeeds using the recorded project root.
    let named_only = run_sandyard(&elsewhere, &["delete", "--dry-run", "--yard=-demo"]);
    assert!(named_only.status.success(), "{named_only:?}");
}
