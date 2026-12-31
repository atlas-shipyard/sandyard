//! `sandyard ls` and `sandyard ls --json`: F47, F90 (for `ls`), broken/stale yard isolation,
//! hostile-name escaping/truncation, and the rule that Git never runs in a yard's copy.

mod helpers;

use helpers::{
    failpoints::{git, until},
    owner::{Owner, end, wait},
    queue::without_wait,
};
use sandyard::{
    folders::ensure_private_dir,
    json::{SCHEMA_VERSION, VERSION_FIELD},
    log::read_run_log,
    ls::{LsOutput, YardEntry, YardKind, YardState, format_bytes},
    types::{
        CopyMetadata, FinishedReview, LogEvent, RecordedPlace, RunId, SandyardPaths, YardId,
        escape_control_chars,
    },
    yards::write_copy_metadata,
};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

const LS_SCHEMA: &str = include_str!("../docs/schema/ls.json");
const PATIENCE: Duration = Duration::from_secs(60);
/// The mark of a finished `diff` in the folder with its commits.
const MARK: &str = "sandyard-review";

fn validator() -> jsonschema::Validator {
    let schema: Value = serde_json::from_str(LS_SCHEMA).unwrap();
    jsonschema::validator_for(&schema).unwrap()
}

fn validate_ls_json(raw: &str) -> (Value, LsOutput) {
    assert_eq!(
        raw.matches('\n').count(),
        1,
        "expected one JSON line: {raw:?}"
    );
    let trimmed = raw.trim_end_matches('\n');
    assert_eq!(
        escape_control_chars(trimmed, false),
        trimmed,
        "unescaped control character in JSON wire output: {trimmed:?}"
    );
    let value: Value = serde_json::from_str(trimmed).unwrap();
    let v = validator();
    assert!(
        v.is_valid(&value),
        "ls --json failed schema validation: {:?}\n{value}",
        v.iter_errors(&value).collect::<Vec<_>>()
    );
    assert_eq!(value[VERSION_FIELD], SCHEMA_VERSION);
    let parsed: LsOutput = serde_json::from_value(value.clone()).unwrap();
    (value, parsed)
}

fn sandyard_in(base: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sandyard"));
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", base)
        .env("XDG_CONFIG_HOME", base.join("config"))
        .env("XDG_DATA_HOME", base.join("share"))
        .env("XDG_STATE_HOME", base.join("state"))
        .env("XDG_RUNTIME_DIR", base.join("runtime"));
    cmd
}

/// The folder for sockets of [`sandyard_in`] does not exist, so systemd gives no answer. The table
/// says that once, and nothing else is on standard error.
fn assert_only_systemd_is_missing(err: &str) {
    let lines: Vec<_> = err.lines().collect();
    let [why, hint] = lines[..] else {
        panic!("{err}");
    };
    let start = "The list lacks what only systemd knows, such as the memory of a yard. User systemd \
                 refused the operation or is unavailable. Failed to connect to ";
    assert!(why.starts_with(start), "{err}");
    assert_eq!(
        hint,
        "Start a new login session as this user, not with `su` or `sudo`."
    );
}

fn init_repo(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-q", "--template=", "-b", "main"]);
    git(dir, &["config", "user.name", "Owner"]);
    git(dir, &["config", "user.email", "owner@example.invalid"]);
    fs::write(dir.join("file.txt"), "initial\n").unwrap();
    git(dir, &["add", "."]);
    git(dir, &["commit", "-q", "-m", "initial"]);
}

fn make_yard_fixture(
    paths: &SandyardPaths,
    name: &str,
    project: &str,
    worktree: Option<&str>,
    lock_contents: &str,
) -> PathBuf {
    let id = YardId::new(name).unwrap();
    let yard_dir = paths.yard_dir(&id);
    ensure_private_dir(&paths.yards_dir).unwrap();
    ensure_private_dir(&yard_dir).unwrap();
    ensure_private_dir(&yard_dir.join("home")).unwrap();

    let lock_path = yard_dir.join(".lock");
    fs::write(&lock_path, lock_contents).unwrap();
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).unwrap();

    let identity_path = yard_dir.join("identity");
    fs::write(
        &identity_path,
        serde_json::to_string(&json!({
            "project_id": format!("proj-{name}"),
            "preset": null,
            "project": format!("{project}/.git"),
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&identity_path, fs::Permissions::from_mode(0o600)).unwrap();

    if let Some(wt) = worktree {
        let meta = CopyMetadata {
            offers: Vec::new(),
            review: None,
            branch: "main".into(),
            base_commit: "1111111111111111111111111111111111111111".into(),
            place: RecordedPlace {
                worktree: PathBuf::from(wt),
                git_dir: PathBuf::from(format!("{project}/.git")),
                common_dir: PathBuf::from(format!("{project}/.git")),
            },
            reviewed_commit: None,
            reviewed_base: None,
            reviewed_branch: None,
            places_left_behind: 0,
            landing_started: None,
            landing_unsure: None,
            landed: None,
            given: Vec::new(),
            taken_over: Vec::new(),
            told: Vec::new(),
            finished_review: None,
            uncommitted_excluded: Vec::new(),
            secret_warnings: Vec::new(),
            has_submodules: false,
            has_git_lfs: false,
            neutral_author: false,
            last_run: None,
            last_landing: None,
        };
        write_copy_metadata(&yard_dir.join("copy-main.json"), &meta).unwrap();
    }

    yard_dir
}

/// Trap test: `sandyard ls` must NEVER run Git in a yard's copy, must count unlanded commits
/// in the receiving repository only, and must report unknown (`null` / `-`) before the first diff,
/// after work that no `diff` has shown, and when Git fails on the receiving repository.
#[test]
fn ls_never_runs_git_in_yard_copy_and_counts_only_in_receiving_repo() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path().canonicalize().unwrap();
    let paths = SandyardPaths::with_base(&base);

    let project = base.join("project");
    init_repo(&project);
    let base_oid = git(&project, &["rev-parse", "HEAD"]).trim().to_owned();

    let id = YardId::new("yard-1").unwrap();
    let yard_dir = paths.yard_dir(&id);
    ensure_private_dir(&paths.yards_dir).unwrap();
    ensure_private_dir(&yard_dir).unwrap();
    ensure_private_dir(&yard_dir.join("home")).unwrap();

    let lock_path = yard_dir.join(".lock");
    fs::write(&lock_path, "").unwrap();
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).unwrap();

    let identity_path = yard_dir.join("identity");
    fs::write(
        &identity_path,
        serde_json::to_string(&json!({
            "project_id": "proj-1",
            "preset": null,
            "project": project.join(".git").to_string_lossy(),
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&identity_path, fs::Permissions::from_mode(0o600)).unwrap();

    // Clone into the yard's copy and make THREE commits there.
    let copy_dir = yard_dir.join("copy-main");
    git(
        &base,
        &[
            "clone",
            "-q",
            project.to_str().unwrap(),
            copy_dir.to_str().unwrap(),
        ],
    );
    git(&copy_dir, &["config", "user.name", "Agent"]);
    git(
        &copy_dir,
        &["config", "user.email", "agent@example.invalid"],
    );
    for n in 1..=3 {
        fs::write(copy_dir.join(format!("c{n}.txt")), format!("commit {n}\n")).unwrap();
        git(&copy_dir, &["add", "."]);
        git(&copy_dir, &["commit", "-q", "-m", &format!("commit {n}")]);
    }
    let commit2_oid = git(&copy_dir, &["rev-parse", "HEAD~1"]).trim().to_owned();
    let commit3_oid = git(&copy_dir, &["rev-parse", "HEAD"]).trim().to_owned();

    let meta_path = yard_dir.join("copy-main.json");
    let mut meta = CopyMetadata {
        offers: Vec::new(),
        review: None,
        branch: "main".into(),
        base_commit: base_oid.clone(),
        place: RecordedPlace {
            worktree: project.clone(),
            git_dir: project.join(".git"),
            common_dir: project.join(".git"),
        },
        reviewed_commit: None,
        reviewed_base: None,
        reviewed_branch: None,
        places_left_behind: 0,
        landing_started: None,
        landing_unsure: None,
        landed: None,
        given: Vec::new(),
        taken_over: Vec::new(),
        told: Vec::new(),
        finished_review: None,
        uncommitted_excluded: Vec::new(),
        secret_warnings: Vec::new(),
        has_submodules: false,
        has_git_lfs: false,
        neutral_author: false,
        last_run: None,
        last_landing: None,
    };
    write_copy_metadata(&meta_path, &meta).unwrap();

    // Plant a Git core.fsmonitor trap inside the yard's copy.
    let trap_marker = base.join("git-ran-in-copy");
    let trap_script = base.join("trap-fsmonitor.sh");
    helpers::write(
        &trap_script,
        format!("#!/bin/sh\ntouch '{}'\n", trap_marker.display()),
        0o755,
    );
    git(
        &copy_dir,
        &["config", "core.fsmonitor", trap_script.to_str().unwrap()],
    );

    // Positive control: running Git in the copy DOES trigger the trap.
    let _ = helpers::git::git_command(&copy_dir)
        .args(["status", "--porcelain"])
        .output()
        .unwrap();
    assert!(
        trap_marker.exists(),
        "positive control failed: running git in copy did not trigger core.fsmonitor"
    );
    fs::remove_file(&trap_marker).unwrap();

    // Before the first `diff` (no receiving repo yet): unlanded_commits must be unknown (null / -),
    // NOT 0, and the copy-Git trap must not fire.
    let (code, json_out, err) = end(sandyard_in(&base).args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert!(!trap_marker.exists());
    let (_, before_diff) = validate_ls_json(&json_out);
    assert_eq!(before_diff.yards[0].unlanded_commits, None);

    let (code, table_out, err) = end(sandyard_in(&base).arg("ls"));
    assert_eq!(code, Some(0), "{err}");
    assert_only_systemd_is_missing(&err);
    assert!(!trap_marker.exists());
    let row = row_for(&table_out, "yard-1");
    assert_eq!(
        unlanded_cell(&table_out, "yard-1"),
        "-",
        "before diff, table should show '-' instead of 0: {row}"
    );

    // Populate the receiving repo with only the first TWO commits (leaving commit 3 only in copy).
    ensure_private_dir(&paths.reviews_dir).unwrap();
    let review_dir = paths.review_repo_dir(&id);
    ensure_private_dir(&review_dir).unwrap();
    git(&review_dir, &["init", "-q", "--bare", "--template="]);
    fs::write(
        review_dir.join("objects/info/alternates"),
        format!("{}\n", project.join(".git/objects").display()),
    )
    .unwrap();
    git(
        &review_dir,
        &["fetch", "-q", copy_dir.to_str().unwrap(), &commit2_oid],
    );
    git(&review_dir, &["update-ref", "refs/heads/base", &base_oid]);
    git(
        &review_dir,
        &["update-ref", "refs/heads/review", &commit2_oid],
    );
    meta.reviewed_commit = Some(commit2_oid.clone());
    meta.reviewed_base = Some(base_oid.clone());
    meta.reviewed_branch = Some("main".into());
    let mark = "0123456789abcdef".repeat(2);
    helpers::write(&review_dir.join(MARK), &mark, 0o600);
    meta.finished_review = Some(FinishedReview {
        copy: "copy-main".into(),
        branch: "main".into(),
        end: commit2_oid.clone(),
        mark,
    });
    write_copy_metadata(&meta_path, &meta).unwrap();

    // The third commit came after that `diff`, so nobody has shown how many there are.
    let (code, json_out, err) = end(sandyard_in(&base).args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert!(!trap_marker.exists());
    let (_, later_work) = validate_ls_json(&json_out);
    assert_eq!(later_work.yards[0].unlanded_commits, None);

    // A `diff` shows all three.
    git(
        &review_dir,
        &["fetch", "-q", copy_dir.to_str().unwrap(), &commit3_oid],
    );
    meta.reviewed_commit = Some(commit3_oid.clone());
    meta.finished_review.as_mut().unwrap().end = commit3_oid.clone();
    write_copy_metadata(&meta_path, &meta).unwrap();

    // Now run `sandyard ls --json` and `sandyard ls`: trap must NOT fire, and count must be 3.
    let (code, json_out, err) = end(sandyard_in(&base).args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert!(
        !trap_marker.exists(),
        "sandyard ls --json executed Git inside the yard copy!"
    );
    let (_, list) = validate_ls_json(&json_out);
    assert_eq!(list.yards.len(), 1);
    assert_eq!(list.yards[0].unlanded_commits, Some(3));
    assert_eq!(
        list.yards[0].project.as_deref(),
        Some(project.to_string_lossy().as_ref())
    );
    assert_eq!(
        list.yards[0].worktree.as_deref(),
        Some(project.to_string_lossy().as_ref())
    );

    let (code, table_out, err) = end(sandyard_in(&base).arg("ls"));
    assert_eq!(code, Some(0), "{err}");
    assert_only_systemd_is_missing(&err);
    assert!(
        !trap_marker.exists(),
        "sandyard ls executed Git inside the yard copy!"
    );
    assert!(table_out.contains("yard-1"), "{table_out}");
    assert_eq!(unlanded_cell(&table_out, "yard-1"), "3", "{table_out}");

    // The receiving repository cannot be read, so Git fails: unlanded_commits must become unknown
    // (None), NOT 0.
    let (objects, aside) = (review_dir.join("objects"), review_dir.join("aside"));
    fs::rename(&objects, &aside).unwrap();
    let (code, json_out, err) = end(sandyard_in(&base).args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert!(!trap_marker.exists());
    let (_, corrupted) = validate_ls_json(&json_out);
    assert_eq!(corrupted.yards[0].unlanded_commits, None);
    fs::rename(&aside, &objects).unwrap();

    // The commits arrive on the owner's branch, and no note says so. Unlanded commits must now drop to
    // Some(0).
    git(
        &project,
        &["fetch", "-q", review_dir.to_str().unwrap(), &commit3_oid],
    );
    git(&project, &["merge", "-q", "--ff-only", &commit3_oid]);
    let (code, json_out, err) = end(sandyard_in(&base).args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert!(!trap_marker.exists());
    let (_, list) = validate_ls_json(&json_out);
    assert_eq!(list.yards[0].unlanded_commits, Some(0));
}

/// One copy of a yard as `ls` finds it, with a branch of its own and the owner's worktree for it.
struct Side {
    note: CopyMetadata,
    /// The files of its Git folder.
    files: Vec<(&'static str, String)>,
    /// Where the owner's branch is.
    owner: String,
}

impl Side {
    /// The agent's branch ends here.
    fn ends_at(&mut self, commit: &str) {
        let branch = match &*self.note.branch {
            "main" => "refs/heads/main",
            "side" => "refs/heads/side",
            _ => "refs/heads/other",
        };
        self.files = vec![
            ("HEAD", format!("ref: {branch}\n")),
            (branch, format!("{commit}\n")),
        ];
    }

    fn review(&mut self) -> &mut FinishedReview {
        self.note.finished_review.as_mut().unwrap()
    }
}

/// There is a number only when the branches as they are now, the notes and the folder of the last `diff`
/// prove it together. In every other case there is none, and never a wrong one.
#[test]
fn f204_ls_gives_a_number_only_when_everything_proves_it() {
    type Change<'a> = &'a dyn Fn(&mut [Side; 2]);

    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path().canonicalize().unwrap();
    let paths = SandyardPaths::with_base(&base);
    let project = base.join("project");
    init_repo(&project);
    let words = project.to_str().unwrap();
    let commit = |on: &str, message: &str| {
        git(&project, &["switch", "-q", "--detach", on]);
        git(&project, &["commit", "-q", "--allow-empty", "-m", message]);
        git(&project, &["rev-parse", "HEAD"]).trim().to_owned()
    };
    let start = git(&project, &["rev-parse", "HEAD"]).trim().to_owned();
    let middle = commit(&start, "work");
    let shown = commit(&middle, "more work");
    let later = commit(&shown, "later work");
    let owners = commit(&start, "the owner's");
    git(&project, &["merge", "-q", "--no-edit", &shown]);
    let merged = git(&project, &["rev-parse", "HEAD"]).trim().to_owned();
    let beside = commit(&start, "beside");
    git(&project, &["branch", "side", &start]);
    git(&project, &["branch", "other", &start]);
    let plain = ["rev-list", "--count", &shown, "--not", &start];
    let plain: u64 = git(&project, &plain).trim().parse().unwrap();

    let yard_dir = make_yard_fixture(&paths, "yard-1", words, Some(words), "");
    let names = ["copy-main", "copy-side"];
    let notes = names.map(|name| yard_dir.join(format!("{name}.json")));
    let review_dir = paths.review_repo_dir(&YardId::new("yard-1").unwrap());
    ensure_private_dir(&paths.reviews_dir).unwrap();
    ensure_private_dir(&review_dir).unwrap();
    git(&review_dir, &["init", "-q", "--bare", "--template="]);
    helpers::write(
        &review_dir.join("objects/info/alternates"),
        format!("{}\n", project.join(".git/objects").display()),
        0o600,
    );

    let mark = "0123456789abcdef".repeat(2);
    let other_mark = "f".repeat(32);
    let note = sandyard::yards::read_copy_metadata(&notes[0]).unwrap();
    let review = |copy: &str, branch: &str, end: &str, mark: &str| {
        Some(FinishedReview {
            copy: copy.into(),
            branch: branch.into(),
            end: end.into(),
            mark: mark.into(),
        })
    };
    let put_mark = |text: &str| {
        let _ = fs::remove_file(review_dir.join(MARK));
        helpers::write(&review_dir.join(MARK), text, 0o600);
    };
    // The last `diff` was of the first copy. The second one has no work.
    let count = |change: Change| {
        let mut sides = ["main", "side"].map(|branch| Side {
            note: CopyMetadata {
                branch: branch.into(),
                base_commit: start.clone(),
                ..note.clone()
            },
            files: Vec::new(),
            owner: start.clone(),
        });
        sides[0].note.finished_review = review("copy-main", "main", &shown, &mark);
        sides[0].ends_at(&shown);
        sides[1].ends_at(&start);
        change(&mut sides);
        for ((name, file), side) in names.iter().zip(&notes).zip(&sides) {
            write_copy_metadata(file, &side.note).unwrap();
            let folder = yard_dir.join(name).join(".git");
            let _ = fs::remove_dir_all(&folder);
            for (name, text) in &side.files {
                let place = folder.join(name);
                fs::create_dir_all(place.parent().unwrap()).unwrap();
                match text.strip_prefix("-> ") {
                    Some(target) => symlink(target, place).unwrap(),
                    None if text == "pipe" => {
                        let name = std::ffi::CString::new(place.to_str().unwrap()).unwrap();
                        // SAFETY: the name is a live string that ends with a zero.
                        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
                    }
                    None => fs::write(place, text).unwrap(),
                }
            }
        }
        for (branch, side) in ["main", "side"].iter().zip(&sides) {
            let name = format!("refs/heads/{branch}");
            match &*side.owner {
                "gone" => git(&project, &["update-ref", "-d", &name]),
                there => git(&project, &["update-ref", &name, there]),
            };
        }
        let (code, out, err) = end(sandyard_in(&base).args(["ls", "--json"]));
        assert_eq!((code, err.as_str()), (Some(0), ""));
        let (_, list) = validate_ls_json(&out);
        assert_eq!(list.yards[0].state, YardState::Stopped, "{out}");
        let (_, table, _) = end(sandyard_in(&base).arg("ls"));
        let number = list.yards[0].unlanded_commits;
        let cell = number.map_or("-".to_owned(), |number| number.to_string());
        assert_eq!(unlanded_cell(&table, "yard-1"), cell, "{table}");
        number
    };
    let control: Change = &|_| ();
    put_mark(&mark);
    git(&review_dir, &["update-ref", "refs/heads/base", &start]);
    assert_eq!(plain, 2);
    assert_eq!(count(control), Some(plain));

    // A different review showed only the last commit. Moving main behind its
    // base must never turn the owner's earlier work into a second agent commit.
    git(&review_dir, &["update-ref", "refs/heads/base", &middle]);
    let last_only = |there: &str| {
        count(&|[main, _]| {
            main.note.base_commit = middle.clone();
            main.note.reviewed_base = Some(middle.clone());
            main.note.reviewed_commit = Some(shown.clone());
            main.owner = there.into();
        })
    };
    // Check the actual Git questions instead of timing a long history. A
    // reset behind this review must stop before walking the missing commits.
    let questions = || {
        let trace = base.join("questions");
        let ls = sandyard_in(&base);
        let (code, _, err) = end(Command::new("/usr/bin/strace")
            .env_clear()
            .envs(ls.get_envs().filter_map(|(key, value)| Some((key, value?))))
            .args(["-f", "-qq", "-v", "-e", "trace=execve", "-o"])
            .arg(&trace)
            .arg(ls.get_program())
            .args(["ls", "--json"]));
        assert_eq!(code, Some(0), "{err}");
        fs::read_to_string(trace).unwrap()
    };
    let count_command = r#""rev-list", "--count""#;
    assert_eq!(last_only(&middle), Some(1));
    assert!(questions().contains(count_command));
    assert_eq!(last_only(&shown), Some(0));
    git(&project, &["switch", "-q", "--detach", &middle]);
    git(
        &project,
        &[
            "commit",
            "-q",
            "--allow-empty",
            "--amend",
            "-m",
            "new message",
        ],
    );
    let amended = git(&project, &["rev-parse", "HEAD"]);
    assert_ne!(amended.trim(), middle);
    assert_eq!(last_only(amended.trim()), None);
    assert_eq!(last_only(&start), None);
    let reset = questions();
    assert!(reset.contains(r#""merge-base", "--is-ancestor""#));
    assert!(
        !reset.contains(count_command),
        "the reset already rules out a positive count"
    );
    assert_eq!(last_only(&owners), None);
    // The same graph counts both commits if the earlier one was the
    // previous landing from this very copy, instead of the owner's work.
    let taken_back = count(&|[main, _]| {
        main.note.base_commit = middle.clone();
        main.note.reviewed_base = Some(middle.clone());
        main.note.reviewed_commit = Some(shown.clone());
        main.note.landed = Some(sandyard::types::Landed {
            from: start.clone(),
            to: middle.clone(),
            first: true,
            on_disk: true,
        });
    });
    assert_eq!(taken_back, Some(2));
    // The receiving repository can still have a cut that the owner has since removed.
    let shallow = review_dir.join("shallow");
    fs::write(&shallow, format!("{middle}\n")).unwrap();
    assert_eq!(last_only(&middle), Some(1));
    assert_eq!(last_only(&start), None);
    // The end itself can still prove zero even when a cut hides the base.
    fs::write(&shallow, format!("{shown}\n")).unwrap();
    assert_eq!(last_only(&later), Some(0));
    assert!(!questions().contains(count_command));
    fs::remove_file(shallow).unwrap();
    git(&review_dir, &["update-ref", "refs/heads/base", &start]);

    let packed = |commit: &str| {
        let text = format!("# pack-refs with: peeled\n{start} refs/heads/a\n");
        ("packed-refs", format!("{text}{commit} refs/heads/main\n"))
    };
    let cases: &[(&str, Change, Option<u64>)] = &[
        // The branches of the owner and of the agent.
        ("landed", &|[main, _]| main.owner = shown.clone(), Some(0)),
        (
            "landed, and the owner goes on",
            &|[main, _]| main.owner = later.clone(),
            Some(0),
        ),
        (
            "the owner has a part of it",
            &|[main, _]| main.owner = middle.clone(),
            Some(1),
        ),
        (
            "the owner has something else",
            &|[main, _]| main.owner = owners.clone(),
            Some(plain),
        ),
        (
            "landed, and the owner has a new copy of the branch",
            &|[main, _]| {
                main.owner = later.clone();
                main.ends_at(&later);
            },
            Some(0),
        ),
        (
            "landed, taken back, and the agent has merged what came instead",
            &|[main, _]| {
                main.owner = owners.clone();
                main.ends_at(&merged);
            },
            None,
        ),
        ("the agent goes on", &|[main, _]| main.ends_at(&later), None),
        (
            "landed, and the agent goes on",
            &|[main, _]| {
                main.owner = shown.clone();
                main.ends_at(&later);
            },
            None,
        ),
        (
            "the agent has gone back, and what was shown still waits",
            &|[main, _]| main.ends_at(&start),
            None,
        ),
        (
            "landed, and then another branch",
            &|[main, _]| {
                main.owner = shown.clone();
                main.note.branch = "other".into();
                main.ends_at(&start);
            },
            Some(0),
        ),
        (
            "not landed, and then another branch",
            &|[main, _]| {
                main.note.branch = "other".into();
                main.ends_at(&start);
            },
            None,
        ),
        (
            "landed, and the same end again for another branch",
            &|[main, _]| {
                main.owner = shown.clone();
                main.note.branch = "other".into();
                main.ends_at(&shown);
            },
            None,
        ),
        (
            "the owner's branch is gone",
            &|[main, _]| main.owner = "gone".into(),
            None,
        ),
        // The files of the copy, which the agent can change.
        (
            "all branches in one file",
            &|[main, _]| main.files[1] = packed(&shown),
            Some(plain),
        ),
        (
            "an older end in that file",
            &|[main, _]| main.files.push(packed(&start)),
            Some(plain),
        ),
        ("no such branch", &|[main, _]| main.files.truncate(1), None),
        (
            "the agent is on another branch",
            &|[main, _]| main.files[0].1 = "ref: refs/heads/mine\n".into(),
            None,
        ),
        (
            "the agent is on no branch",
            &|[main, _]| main.files[0].1 = format!("{shown}\n"),
            None,
        ),
        (
            "a branch that is no commit",
            &|[main, _]| main.files[1].1 = "ref: refs/heads/mine\n".into(),
            None,
        ),
        (
            "a branch that is an option",
            &|[main, _]| main.files[1].1 = "--all\n".into(),
            None,
        ),
        (
            "a branch that leads elsewhere",
            &|[main, _]| {
                main.files.push(("refs/heads/there", format!("{shown}\n")));
                main.files[1].1 = "-> there".into();
            },
            None,
        ),
        (
            "a branch that is a pipe",
            &|[main, _]| main.files[1].1 = "pipe".into(),
            None,
        ),
        ("no copy", &|[main, _]| main.files.clear(), None),
        // The note.
        (
            "the name of another copy",
            &|[main, _]| main.review().copy = "copy-side".into(),
            None,
        ),
        (
            "a note of 0.5",
            &|[main, _]| {
                main.note.finished_review = None;
                main.note.reviewed_commit = Some(shown.clone());
            },
            None,
        ),
        (
            "a landing that has begun",
            &|[main, _]| {
                main.owner = shown.clone();
                main.note.landing_started = Some(shown.clone());
            },
            None,
        ),
        (
            "a landing that is not sure",
            &|[main, _]| {
                main.owner = shown.clone();
                main.note.landing_unsure = Some(shown.clone());
            },
            None,
        ),
        (
            "a shown end that is no commit",
            &|[main, _]| main.review().end = "--all".into(),
            None,
        ),
        // A copy of another worktree in the same yard.
        (
            "a neighbour that begins at the reviewed commit",
            &|[_, side]| {
                side.owner = shown.clone();
                side.ends_at(&shown);
            },
            Some(plain),
        ),
        (
            "a neighbour that waits",
            &|[_, side]| {
                side.ends_at(&beside);
                side.note.finished_review = review("copy-side", "side", &beside, &other_mark);
            },
            None,
        ),
        (
            "one that has landed beside a neighbour that waits",
            &|[main, side]| {
                main.owner = shown.clone();
                side.ends_at(&beside);
                side.note.finished_review = review("copy-side", "side", &beside, &other_mark);
            },
            None,
        ),
        (
            "one that has landed beside a neighbour with work that no `diff` has shown",
            &|[main, side]| {
                main.owner = shown.clone();
                side.ends_at(&beside);
            },
            None,
        ),
        (
            "a neighbour that has landed",
            &|[_, side]| {
                side.owner = beside.clone();
                side.ends_at(&beside);
                side.note.finished_review = review("copy-side", "side", &beside, &other_mark);
            },
            Some(plain),
        ),
        (
            "one that has landed beside a neighbour whose review of 0.5 waits",
            &|[main, side]| {
                main.owner = shown.clone();
                side.note.reviewed_commit = Some(beside.clone());
            },
            None,
        ),
        (
            "the same after an update of the neighbour",
            &|[main, side]| {
                main.owner = shown.clone();
                side.note.reviewed_commit = Some(beside.clone());
                side.note.invalidate_review();
                assert_eq!(side.note.reviewed_commit, None);
            },
            None,
        ),
        (
            "the same when the owner has that review too",
            &|[main, side]| {
                main.owner = shown.clone();
                side.owner = beside.clone();
                side.note.reviewed_commit = Some(beside.clone());
                side.note.invalidate_review();
            },
            Some(0),
        ),
        (
            "landed, and the agent is on a branch whose name ends with a space that is no ASCII",
            &|[main, _]| {
                main.owner = shown.clone();
                main.files[0].1 = "ref: refs/heads/main\u{a0}\n".into();
            },
            None,
        ),
        (
            "both with the mark of the folder",
            &|[main, side]| {
                main.owner = shown.clone();
                side.note.finished_review = review("copy-side", "side", &start, &mark);
            },
            None,
        ),
        (
            "a neighbour without its branch",
            &|[_, side]| side.owner = "gone".into(),
            None,
        ),
        (
            "a neighbour without a copy",
            &|[_, side]| side.files.clear(),
            None,
        ),
    ];
    let mut wrong = Vec::new();
    for (what, change, expected) in cases {
        let number = count(change);
        if number != *expected {
            wrong.push(format!("{what}: {number:?} and not {expected:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");

    // The same notes, and another folder.
    let landed: Change = &|[main, _]| main.owner = shown.clone();
    for text in ["", &mark[1..], &other_mark, &format!("{mark}\n")] {
        put_mark(text);
        assert_eq!((count(control), count(landed)), (None, None), "{text:?}");
    }
    fs::remove_file(review_dir.join(MARK)).unwrap();
    assert_eq!((count(control), count(landed)), (None, None));
    helpers::write(&base.join("elsewhere"), &mark, 0o600);
    symlink(base.join("elsewhere"), review_dir.join(MARK)).unwrap();
    assert_eq!((count(control), count(landed)), (None, None));
    put_mark(&mark);
    assert_eq!((count(control), count(landed)), (Some(plain), Some(0)));

    // A copy without a note, and a note that waits for its copy.
    for name in [
        "copy-new",
        "copy-main.swap-7.merged",
        "copy-main.swap-7.fresh",
    ] {
        let place = yard_dir.join(name);
        ensure_private_dir(&place).unwrap();
        assert_eq!((count(control), count(landed)), (None, None), "{name}");
        fs::remove_dir(&place).unwrap();
        assert_eq!(count(control), Some(plain), "{name}");
    }

    // Nobody can say whether a review waits in the other copy.
    helpers::write(&notes[1], "{", 0o600);
    let (code, out, _) = end(sandyard_in(&base).args(["ls", "--json"]));
    assert_eq!(code, Some(0));
    let (_, list) = validate_ls_json(&out);
    assert_eq!(list.yards[0].state, YardState::Broken, "{out}");
    assert_eq!(list.yards[0].unlanded_commits, None, "{out}");
}

/// What plain Git says: the commits of the agent in this copy that this branch of the owner does not have.
fn plain_count(owner: &Owner, copy: &Path, branch: &str) -> Option<u64> {
    let project = owner.base.join("project");
    let tip = git(copy, &["rev-parse", "HEAD"]).trim().to_owned();
    let there = git(&project, &["rev-parse", &format!("refs/heads/{branch}")]);
    let out = helpers::git::git_command(copy)
        .env(
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            project.join(".git/objects"),
        )
        .args(["rev-list", "--count", &tip, "--not", there.trim()])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    Some(
        String::from_utf8(out.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap(),
    )
}

fn listed(owner: &Owner) -> Option<u64> {
    let (code, out, err) = end(owner.sandyard().args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let (_, list) = validate_ls_json(&out);
    find_entry(&list, "yard-1").unlanded_commits
}

/// The folder of the copy of this worktree.
fn copy_of(owner: &Owner, worktree: &Path) -> PathBuf {
    let yard = owner.paths().yard_dir(&YardId::new("yard-1").unwrap());
    let copies = helpers::failpoints::names(&yard).into_iter();
    let mut notes = copies.filter(|name| name.starts_with("copy-") && name.ends_with(".json"));
    let is_it = |name: &String| {
        let note = fs::read(yard.join(name)).unwrap();
        let note: Value = serde_json::from_slice(&note).unwrap();
        note["place"]["worktree"] == worktree.to_str().unwrap()
    };
    let name = notes.find(is_it).expect("no copy of this worktree");
    yard.join(name.strip_suffix(".json").unwrap())
}

/// The same commit each time, down to its number.
const SAME_COMMIT: &str = "echo work > work.txt && git add work.txt && \
    GIT_AUTHOR_DATE='1700000000 +0000' GIT_COMMITTER_DATE='1700000000 +0000' \
    git -c user.name=Agent -c user.email=agent@example.invalid commit -qm 'agent work'";

fn good(command: &mut Command) -> String {
    let (code, out, err) = end(command);
    assert_eq!(code, Some(0), "{out}{err}");
    out
}

/// A review lands, and the owner goes on with another branch. Then the agent has the same commit there.
#[test]
fn f204_ls_counts_for_the_branch_on_which_land_would_land() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let main = git(&project, &["branch", "--show-current"])
        .trim()
        .to_owned();
    git(&project, &["branch", "other"]);
    let head = |copy: &Path| git(copy, &["rev-parse", "HEAD"]);

    good(&mut owner.script(SAME_COMMIT));
    assert_eq!(listed(&owner), None);
    // The second `diff` below shows it as text, and both must count.
    good(owner.sandyard().args(["diff", "--json"]));
    let copy = copy_of(&owner, &project);
    let first = head(&copy);
    assert_eq!(plain_count(&owner, &copy, &main), Some(1));
    assert_eq!(listed(&owner), Some(1));
    good(owner.sandyard().arg("land"));
    assert_eq!(plain_count(&owner, &copy, &main), Some(0));
    assert_eq!(listed(&owner), Some(0));

    // Another branch without work.
    git(&project, &["switch", "-q", "other"]);
    good(&mut owner.run(&["--", "/usr/bin/true"]));
    let copy = copy_of(&owner, &project);
    assert_eq!(plain_count(&owner, &copy, "other"), Some(0));
    assert_eq!(listed(&owner), Some(0));

    // The same end once more, this time for the other branch.
    good(&mut owner.script(SAME_COMMIT));
    assert_eq!(head(&copy), first);
    good(owner.sandyard().arg("diff"));
    assert_eq!(plain_count(&owner, &copy, "other"), Some(1));
    assert_eq!(listed(&owner), Some(1));
    good(owner.sandyard().arg("land"));
    assert_eq!(plain_count(&owner, &copy, "other"), Some(0));
    assert_eq!(listed(&owner), Some(0));
    owner.nothing_is_left();
}

/// A yard with a second copy, for a worktree that begins at the very commit that waits in the first one.
#[test]
fn f204_a_worktree_beside_it_does_not_hide_what_waits() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let main = git(&project, &["branch", "--show-current"])
        .trim()
        .to_owned();
    good(&mut owner.script(SAME_COMMIT));
    good(owner.sandyard().arg("diff"));
    let copy = copy_of(&owner, &project);
    assert_eq!(listed(&owner), Some(1));

    let linked = owner.base.join("linked");
    let received = owner
        .paths()
        .review_repo_dir(&YardId::new("yard-1").unwrap());
    git(
        &project,
        &["fetch", "-q", received.to_str().unwrap(), "review:linked"],
    );
    git(
        &project,
        &["worktree", "add", "-q", linked.to_str().unwrap(), "linked"],
    );
    let start = ["--yard", "yard-1", "--", "/usr/bin/true"];
    good(owner.run(&start).current_dir(&linked));
    let beside = copy_of(&owner, &linked);
    assert_ne!(beside, copy);
    assert_eq!(
        git(&beside, &["rev-parse", "HEAD"]),
        git(&copy, &["rev-parse", "HEAD"])
    );
    assert_eq!(plain_count(&owner, &beside, "linked"), Some(0));
    assert_eq!(plain_count(&owner, &copy, &main), Some(1));
    assert_eq!(listed(&owner), Some(1));
    owner.nothing_is_left();
}

/// The second `diff` puts the same commits into a new folder, and then nobody reads them.
#[test]
fn f204_a_diff_that_fails_at_its_end_leaves_no_number() {
    let Some(owner) = Owner::new() else { return };
    good(&mut owner.script(SAME_COMMIT));
    good(owner.sandyard().arg("diff"));
    assert_eq!(listed(&owner), Some(1));
    let received = owner
        .paths()
        .review_repo_dir(&YardId::new("yard-1").unwrap());
    let commits = || git(&received, &["rev-parse", "base", "review"]);
    let before = commits();

    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let mut diff = owner.sandyard();
    let failed = diff.arg("diff").stdout(writer).stderr(Stdio::piped());
    let failed = failed.spawn().unwrap().wait_with_output().unwrap();
    let err = String::from_utf8(failed.stderr).unwrap();
    assert!(err.contains("refused: output-failed"), "{err}");
    assert_eq!(commits(), before);
    assert_eq!(listed(&owner), None);
    let (_, table, _) = end(owner.sandyard().arg("ls"));
    assert_eq!(unlanded_cell(&table, "yard-1"), "-", "{table}");

    good(owner.sandyard().arg("diff"));
    assert_eq!(commits(), before);
    assert_eq!(listed(&owner), Some(1));
    owner.nothing_is_left();
}

/// F90: empty CLI run + golden fixture schema validation, field-removal/retyping rejection, and
/// cross-field invariant rejection.
#[test]
fn ls_json_validates_against_committed_schema_and_golden_fixture() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path().canonicalize().unwrap();

    let (code, out, err) = end(sandyard_in(&base).arg("ls"));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert_eq!(
        out,
        "No yards. A yard is made by the first `sandyard run` in a Git project, for example `sandyard run claude` or `sandyard run -- COMMAND`.\n"
    );

    let (code, out, err) = end(sandyard_in(&base).args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let (_, list) = validate_ls_json(&out);
    assert!(list.yards.is_empty());

    // Golden fixture with running, stopped, stale, and broken yards validates against schema.
    let golden: Value = serde_json::from_str(concat!(
        r#"{"schema_version":1,"more_yards_fit":2,"yards":["#,
        r#"{"agent":null,"blocked_connections":3,"blocked_connections_more":false,"disk_bytes":40960,"disk_bytes_more":false,"kind":"ordinary","memory_bytes":16777216,"memory_guaranteed_bytes":805306368,"memory_limit_bytes":3221225472,"nobody_waits":false,"#,
        r#""ports":[{"host_port":8080,"yard_port":3000}],"project":"/projects/one","reason":null,"run":"run-1","started_at":"2026-12-15T01:00:00.000Z","#,
        r#""state":"running","unlanded_commits":1,"worktree":"/projects/one","#,
        r#""worktrees":["/projects/one"],"yard":"yard-1"},"#,
        r#"{"agent":"claude","blocked_connections":0,"blocked_connections_more":false,"disk_bytes":24576,"disk_bytes_more":false,"kind":"ordinary","memory_bytes":null,"memory_guaranteed_bytes":null,"memory_limit_bytes":null,"nobody_waits":false,"#,
        r#""ports":[],"project":"/projects/two","reason":null,"run":null,"started_at":null,"#,
        r#""state":"stopped","unlanded_commits":null,"worktree":"/projects/two-wt","#,
        r#""worktrees":["/projects/two-wt"],"yard":"claude-1"},"#,
        r#"{"agent":null,"blocked_connections":1,"blocked_connections_more":true,"disk_bytes":16384,"disk_bytes_more":true,"kind":"ordinary","memory_bytes":4194304,"memory_guaranteed_bytes":null,"memory_limit_bytes":null,"nobody_waits":false,"#,
        r#""ports":null,"project":"/projects/three","reason":"stale service (active) does not hold the yard lock; stop with `sandyard stop --run run-9`","#,
        r#""run":"run-9","started_at":"2026-12-15T01:00:00.000Z","state":"stale","unlanded_commits":0,"#,
        r#""worktree":"/projects/three","worktrees":["/projects/three"],"yard":"stale-1"},"#,
        r#"{"agent":null,"blocked_connections":null,"blocked_connections_more":false,"disk_bytes":null,"disk_bytes_more":false,"kind":"ordinary","memory_bytes":null,"memory_guaranteed_bytes":null,"memory_limit_bytes":null,"nobody_waits":false,"#,
        r#""ports":null,"project":null,"reason":"expected private directory (0700)","run":null,"started_at":null,"#,
        r#""state":"broken","unlanded_commits":null,"worktree":null,"worktrees":[],"yard":"broken-1"},"#,
        r#"{"agent":null,"blocked_connections":null,"blocked_connections_more":false,"disk_bytes":null,"disk_bytes_more":false,"kind":"ordinary","memory_bytes":null,"memory_guaranteed_bytes":null,"memory_limit_bytes":null,"nobody_waits":false,"#,
        r#""ports":null,"project":null,"reason":"overall time limit reached before this yard was inspected","run":null,"started_at":null,"#,
        r#""state":"unknown","unlanded_commits":null,"worktree":null,"worktrees":[],"yard":"unknown-1"}]}"#
    ))
    .unwrap();
    let v = validator();
    assert!(
        v.is_valid(&golden),
        "golden fixture failed: {:?}",
        v.iter_errors(&golden).collect::<Vec<_>>()
    );

    // Removing or retyping a field without bumping schema_version must fail.
    let mut missing = golden.clone();
    missing["yards"][0]
        .as_object_mut()
        .unwrap()
        .remove("worktree");
    assert!(!v.is_valid(&missing));

    let mut retyped = golden.clone();
    retyped["yards"][0]["unlanded_commits"] = json!("1");
    assert!(!v.is_valid(&retyped));

    // A missing or retyped `ports` fails the schema too.
    let mut missing_ports = golden.clone();
    missing_ports["yards"][0]
        .as_object_mut()
        .unwrap()
        .remove("ports");
    assert!(!v.is_valid(&missing_ports));

    let mut retyped_ports = golden.clone();
    retyped_ports["yards"][0]["ports"] = json!("8080:3000");
    assert!(!v.is_valid(&retyped_ports));

    // Nobody looked at a run of these two, so their list is never known, also not as empty.
    for (entry, state) in [(3, "broken"), (4, "unknown")] {
        assert_eq!(golden["yards"][entry]["state"], state);
        let mut known = golden.clone();
        known["yards"][entry]["ports"] = json!([]);
        assert!(!v.is_valid(&known), "{state}");
    }

    let mut wrong_version = golden.clone();
    wrong_version[VERSION_FIELD] = json!(SCHEMA_VERSION + 1);
    assert!(!v.is_valid(&wrong_version));

    // Cross-field rules reject semantically impossible combinations.
    let starting_entry = |state: &str, nobody_waits: bool, run: Value| {
        json!({
            "schema_version": 1,
            "more_yards_fit": 2,
            "yards": [{
                "agent": null,
                "blocked_connections": null,
                "blocked_connections_more": false,
                "disk_bytes": 4096,
                "disk_bytes_more": false,
                "kind": "ordinary",
                "memory_bytes": null,
                "memory_guaranteed_bytes": null,
                "memory_limit_bytes": null,
                "nobody_waits": nobody_waits,
                "ports": null,
                "project": "/projects/one",
                "reason": "its first start began 2026-12-15T01:00:00Z and still goes on",
                "run": run,
                "started_at": null,
                "state": state,
                "unlanded_commits": null,
                "worktree": null,
                "worktrees": [],
                "yard": "yard-1"
            }]
        })
    };
    assert!(v.is_valid(&starting_entry("starting", true, json!("run-1"))));
    assert!(v.is_valid(&starting_entry("starting", false, Value::Null)));
    assert!(v.is_valid(&starting_entry("interrupted", false, Value::Null)));
    assert!(!v.is_valid(&starting_entry("starting", true, Value::Null)));
    assert!(!v.is_valid(&starting_entry("starting", false, json!("run-1"))));
    assert!(!v.is_valid(&starting_entry("interrupted", false, json!("run-1"))));
    assert!(!v.is_valid(&starting_entry("interrupted", true, json!("run-1"))));

    let mut running_without_run = golden.clone();
    running_without_run["yards"][0]["run"] = Value::Null;
    assert!(!v.is_valid(&running_without_run));

    let mut stopped_with_mem = golden.clone();
    stopped_with_mem["yards"][1]["memory_bytes"] = json!(1024);
    assert!(!v.is_valid(&stopped_with_mem));

    let mut unknown_worktree = golden.clone();
    unknown_worktree["yards"][0]["worktree"] = Value::Null;
    assert!(v.is_valid(&unknown_worktree));
    unknown_worktree["yards"][0]["worktree"] = json!(false);
    assert!(!v.is_valid(&unknown_worktree));

    let mut unknown_without_reason = golden.clone();
    unknown_without_reason["yards"][4]["reason"] = Value::Null;
    assert!(!v.is_valid(&unknown_without_reason));
}

/// CLI test for should-change 1: a nested path longer than 4096 bytes (`ENAMETOOLONG`) below a
/// yard root must never silently undercount — `ls --json` sets `disk_bytes_more: true` and `ls`
/// prefixes the disk column with `>`.
#[test]
fn ls_marks_disk_bytes_more_when_path_exceeds_path_max_through_binary() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path().canonicalize().unwrap();
    let paths = SandyardPaths::with_base(&base);

    let yard_dir = make_yard_fixture(
        &paths,
        "deep-yard",
        "/projects/deep",
        Some("/projects/deep"),
        "",
    );
    let seg = "d".repeat(200);
    let mut cur = fs::File::open(&yard_dir).unwrap();
    for _ in 0..30 {
        let fd_path = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&cur));
        let next = Path::new(&fd_path).join(&seg);
        fs::create_dir(&next).unwrap();
        cur = fs::File::open(&next).unwrap();
    }
    let deepest_fd = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&cur));
    fs::write(
        Path::new(&deepest_fd).join("payload.bin"),
        vec![b'x'; 256 * 1024],
    )
    .unwrap();

    let (code, json_out, err) = end(sandyard_in(&base).args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let (_, list) = validate_ls_json(&json_out);
    let entry = find_entry(&list, "deep-yard");
    assert_eq!(entry.state, YardState::Stopped);
    assert!(
        entry.disk_bytes_more,
        "ENAMETOOLONG path must set disk_bytes_more=true in ls --json: {entry:?}"
    );

    let (code, table_out, err) = end(sandyard_in(&base).arg("ls"));
    assert_eq!(code, Some(0), "{err}");
    assert_only_systemd_is_missing(&err);
    let row = row_for(&table_out, "deep-yard");
    assert!(
        row.contains('>'),
        "ENAMETOOLONG path must prefix disk size with '>' in table: {row}"
    );
}

/// Must-change cases via the real CLI binary: one broken yard (corrupt `copy-*.json`, mode 0755,
/// symlink yard, missing `identity`, unreachable user systemd with leftover `.lock`) must NEVER
/// break the rest of the list, and unsafe folders must never be read through.
#[test]
fn ls_isolates_broken_yards_and_never_reads_unsafe_folders() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path().canonicalize().unwrap();
    let paths = SandyardPaths::with_base(&base);

    // Healthy yards flanking the broken ones.
    make_yard_fixture(
        &paths,
        "a-good",
        "/projects/good-a",
        Some("/projects/good-a"),
        "",
    );
    make_yard_fixture(
        &paths,
        "z-good",
        "/projects/good-z",
        Some("/projects/good-z"),
        "",
    );

    // 1. Corrupt `copy-a.json`.
    let corrupt_dir = make_yard_fixture(
        &paths,
        "b-corrupt-copy",
        "/projects/corrupt-copy",
        Some("/projects/corrupt-copy"),
        "",
    );
    let bad_copy = corrupt_dir.join("copy-a.json");
    fs::write(&bad_copy, "{trunc").unwrap();
    fs::set_permissions(&bad_copy, fs::Permissions::from_mode(0o600)).unwrap();

    // 2. Mode 0755 yard folder holding a planted marker in identity that must NEVER be read.
    let unsafe_dir = make_yard_fixture(
        &paths,
        "c-unsafe-mode",
        "/projects/SECRET_0755_DO_NOT_READ",
        Some("/projects/SECRET_0755_DO_NOT_READ"),
        "",
    );
    fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o755)).unwrap();

    // 3. Yard folder without `identity` (half-deleted) still holding 128 KiB on disk.
    let no_id_dir = paths.yards_dir.join("d-no-identity");
    ensure_private_dir(&no_id_dir).unwrap();
    fs::write(no_id_dir.join("leftover.bin"), vec![b'd'; 128 * 1024]).unwrap();

    // 4. Left-behind `.lock` with a run name while user systemd is unreachable in `sandyard_in`.
    make_yard_fixture(
        &paths,
        "e-unreachable-systemd",
        "/projects/leftover-lock",
        Some("/projects/leftover-lock"),
        "run-leftover",
    );

    // 5. Symlink yard pointing outside with a planted marker that must NEVER be followed.
    let symlink_target = base.join("outside-yard");
    ensure_private_dir(&symlink_target).unwrap();
    fs::write(
        symlink_target.join("identity"),
        r#"{"project_id":"p","preset":null,"project":"/projects/SECRET_SYMLINK_DO_NOT_READ/.git"}"#,
    )
    .unwrap();
    fs::set_permissions(
        symlink_target.join("identity"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    symlink(&symlink_target, paths.yards_dir.join("f-symlink-yard")).unwrap();

    // Run `sandyard ls --json` and verify exit 0, valid schema, and every yard present.
    let (code, json_out, err) = end(sandyard_in(&base).args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert!(
        !json_out.contains("SECRET_0755_DO_NOT_READ"),
        "ls --json read through mode 0755 yard folder!"
    );
    assert!(
        !json_out.contains("SECRET_SYMLINK_DO_NOT_READ"),
        "ls --json followed symlink yard!"
    );
    let (_, list) = validate_ls_json(&json_out);
    assert_eq!(list.yards.len(), 7, "{list:?}");

    let a_good = find_entry(&list, "a-good");
    assert_eq!(a_good.state, YardState::Stopped);
    assert_eq!(a_good.reason, None);
    assert_eq!(a_good.project.as_deref(), Some("/projects/good-a"));

    let z_good = find_entry(&list, "z-good");
    assert_eq!(z_good.state, YardState::Stopped);
    assert_eq!(z_good.reason, None);
    assert_eq!(z_good.project.as_deref(), Some("/projects/good-z"));

    let b_corrupt = find_entry(&list, "b-corrupt-copy");
    assert_eq!(b_corrupt.state, YardState::Broken);
    assert_eq!(b_corrupt.project.as_deref(), Some("/projects/corrupt-copy"));
    assert!(b_corrupt.reason.as_deref().unwrap().contains("copy-a.json"));
    assert!(b_corrupt.disk_bytes.unwrap() > 0);

    let c_unsafe = find_entry(&list, "c-unsafe-mode");
    assert_eq!(c_unsafe.state, YardState::Broken);
    assert_eq!(c_unsafe.project, None);
    assert_eq!(c_unsafe.disk_bytes, None);
    assert!(!c_unsafe.disk_bytes_more);
    assert!(c_unsafe.reason.as_deref().unwrap().contains("0700"));

    let d_no_id = find_entry(&list, "d-no-identity");
    assert_eq!(d_no_id.state, YardState::Broken);
    assert_eq!(d_no_id.project, None);
    assert!(d_no_id.reason.as_deref().unwrap().contains("identity"));
    assert!(d_no_id.disk_bytes.unwrap() >= 128 * 1024);

    let e_systemd = find_entry(&list, "e-unreachable-systemd");
    assert_eq!(e_systemd.state, YardState::Broken);
    assert_eq!(
        e_systemd.project.as_deref(),
        Some("/projects/leftover-lock")
    );
    assert!(e_systemd.reason.as_deref().unwrap().contains("systemd"));
    assert!(e_systemd.disk_bytes.unwrap() > 0);

    let f_sym = find_entry(&list, "f-symlink-yard");
    assert_eq!(f_sym.state, YardState::Broken);
    assert_eq!(f_sym.project, None);
    assert_eq!(f_sym.disk_bytes, None);
    assert!(f_sym.reason.is_some());

    // Run plain `sandyard ls` and verify exit 0, REASON column, escaped reasons, and no secret leak.
    let (code, table_out, err) = end(sandyard_in(&base).arg("ls"));
    assert_eq!(code, Some(0), "{err}");
    assert_only_systemd_is_missing(&err);
    assert!(!table_out.contains("SECRET_0755_DO_NOT_READ"));
    assert!(!table_out.contains("SECRET_SYMLINK_DO_NOT_READ"));
    assert!(table_out.starts_with("YARD"), "{table_out}");
    assert!(table_out.lines().next().unwrap().contains("REASON"));
    let rows = table_out
        .strip_suffix("Sandyard cannot estimate how many more yards fit.\n")
        .expect("the table must say when its estimate is unknown");
    assert_eq!(rows.lines().count(), 8, "{table_out}");
    assert!(row_for(&table_out, "a-good").contains("stopped"));
    assert!(row_for(&table_out, "z-good").contains("stopped"));
    assert!(row_for(&table_out, "b-corrupt-copy").contains("broken"));
    assert!(row_for(&table_out, "c-unsafe-mode").contains("broken"));
    assert!(row_for(&table_out, "d-no-identity").contains("broken"));
    assert!(row_for(&table_out, "e-unreachable-systemd").contains("broken"));
    assert!(row_for(&table_out, "f-symlink-yard").contains("broken"));
}

/// Hostile names (control codes, OSC/CSI, bidi overrides, and 5,000-character paths) through the
/// real CLI binary: table has zero control/unseen bytes and stays compact; JSON keeps full paths
/// and escapes control/unseen code points on the wire.
#[test]
fn ls_escapes_hostile_names_and_cuts_long_names_through_binary() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path().canonicalize().unwrap();
    let paths = SandyardPaths::with_base(&base);

    let hostile_project = format!(
        "/projects/\x1b]0;pwn\x07\x1b[2J\u{009b}31m\u{202e}\u{2066}\r\t\n{}",
        "x".repeat(5_000)
    );
    let hostile_wt = format!("/worktrees/\x1b[31m\u{202e}{}", "y".repeat(5_000));
    make_yard_fixture(
        &paths,
        "yard-hostile",
        &hostile_project,
        Some(&hostile_wt),
        "",
    );
    make_yard_fixture(
        &paths,
        "yard-normal",
        "/projects/ok",
        Some("/projects/ok"),
        "",
    );

    let (code, table_out, err) = end(sandyard_in(&base).arg("ls"));
    assert_eq!(code, Some(0), "{err}");
    assert_only_systemd_is_missing(&err);
    assert!(
        table_out.len() < 2_500,
        "5000-char name inflated table output to {} bytes",
        table_out.len()
    );
    assert!(table_out.contains(r"\…("), "{table_out}");
    for b in table_out.bytes() {
        assert!(
            b == b'\n' || (0x20..0x7f).contains(&b) || b >= 0x80,
            "control byte 0x{b:02x} leaked into table output"
        );
    }
    for line in table_out.lines() {
        assert_eq!(
            escape_control_chars(line, false),
            line,
            "unescaped control/bidi char in table line: {line:?}"
        );
    }

    let (code, json_out, err) = end(sandyard_in(&base).args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let (_, list) = validate_ls_json(&json_out);
    let hostile = find_entry(&list, "yard-hostile");
    assert_eq!(hostile.project.as_deref(), Some(hostile_project.as_str()));
    assert_eq!(hostile.worktree.as_deref(), Some(hostile_wt.as_str()));
}

/// A corrupt copy whose name holds a joiner, a blank, a soft hyphen, a filler or a variation
/// selector: the table hides the sign, JSON keeps the raw file name.
#[test]
fn ls_hides_unseen_signs_in_a_copy_name_and_keeps_json() {
    let signs = [
        '\u{200d}', '\u{2800}', '\u{a0}', '\u{ad}', '\u{3164}', '\u{fe0f}',
    ];
    for sign in signs {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let base = dir.path().canonicalize().unwrap();
        let paths = SandyardPaths::with_base(&base);
        let yard_dir = make_yard_fixture(
            &paths,
            "broken-copy",
            "/projects/copy",
            Some("/projects/copy"),
            "",
        );
        let file = format!("copy-bad{sign}.json");
        fs::write(yard_dir.join(&file), "{trunc").unwrap();
        fs::set_permissions(yard_dir.join(&file), fs::Permissions::from_mode(0o600)).unwrap();

        let (code, table_out, err) = end(sandyard_in(&base).arg("ls"));
        assert_eq!(code, Some(0), "{err}");
        assert_only_systemd_is_missing(&err);
        assert!(
            !table_out.contains(sign),
            "leaked U+{:04X} in {table_out}",
            sign as u32
        );
        assert!(
            table_out.contains(&format!("\\u{{{:x}}}", sign as u32)),
            "{table_out}"
        );

        let (code, json_out, err) = end(sandyard_in(&base).args(["ls", "--json"]));
        assert_eq!((code, err.as_str()), (Some(0), ""));
        let (_, list) = validate_ls_json(&json_out);
        let entry = find_entry(&list, "broken-copy");
        assert!(
            entry.reason.as_deref().unwrap().contains(&file),
            "{:?}",
            entry.reason
        );
        assert!(json_out.contains(&file), "{json_out}");
    }
}

/// JSON of a worktree with a line break, an escape and a right-to-left mark keeps the raw UTF-8
/// path, as before this pull request.
#[test]
fn ls_json_of_a_worktree_with_a_break_escape_and_mark_is_unchanged() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path().canonicalize().unwrap();
    let paths = SandyardPaths::with_base(&base);
    let yard_dir = make_yard_fixture(&paths, "odd-wt", "/projects/odd", Some("/projects/odd"), "");
    let raw_utf8 = "/wt/n\n\u{1b}\u{202e}";
    let meta = CopyMetadata {
        offers: Vec::new(),
        review: None,
        branch: "main".into(),
        base_commit: "1111111111111111111111111111111111111111".into(),
        place: RecordedPlace {
            worktree: PathBuf::from(raw_utf8),
            git_dir: PathBuf::from("/projects/odd/.git"),
            common_dir: PathBuf::from("/projects/odd/.git"),
        },
        reviewed_commit: None,
        reviewed_base: None,
        reviewed_branch: None,
        places_left_behind: 0,
        landing_started: None,
        landing_unsure: None,
        landed: None,
        given: Vec::new(),
        taken_over: Vec::new(),
        told: Vec::new(),
        finished_review: None,
        uncommitted_excluded: Vec::new(),
        secret_warnings: Vec::new(),
        has_submodules: false,
        has_git_lfs: false,
        neutral_author: false,
        last_run: None,
        last_landing: None,
    };
    write_copy_metadata(&yard_dir.join("copy-main.json"), &meta).unwrap();

    let (code, table_out, err) = end(sandyard_in(&base).arg("ls"));
    assert_eq!(code, Some(0), "{err}");
    assert_only_systemd_is_missing(&err);
    assert!(table_out.contains(r"/wt/n\n\x1b\u{202e}"), "{table_out}");
    for line in table_out.lines() {
        assert!(!line.contains('\u{1b}'), "{line:?}");
        assert!(!line.contains('\u{202e}'), "{line:?}");
    }

    let (code, json_out, err) = end(sandyard_in(&base).args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let (_, list) = validate_ls_json(&json_out);
    assert_eq!(
        find_entry(&list, "odd-wt").worktree.as_deref(),
        Some(raw_utf8)
    );
    assert!(
        json_out.contains(r#""worktree":"/wt/n\n\u001b\u202e""#),
        "{json_out}"
    );
}

fn spawn_memory_holder(owner: &Owner, project: &Path, yard: Option<&str>, mib: usize) -> Child {
    let script = format!(
        "import os, time\n\
         buf = bytearray({mib} * 1024 * 1024)\n\
         for i in range(0, len(buf), 4096): buf[i] = 1\n\
         open(os.environ['HOME'] + '/ready', 'w').write(str(len(buf)))\n\
         while True: time.sleep(1)\n"
    );
    let mut cmd = owner.sandyard();
    cmd.args([
        "run",
        "--unattended",
        "--memory",
        "256M",
        "--max-processes",
        "64",
        "--cpus",
        "1.5",
        "--time-limit",
        "120s",
        "--project",
        project.to_str().unwrap(),
    ]);
    if let Some(yard) = yard {
        cmd.args(["--yard", yard]);
    }
    cmd.args(["--", "/usr/bin/python3", "-c", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    cmd.spawn().unwrap()
}

/// A yard whose first start was cut off has only its temporary name `.tmp-NAME`. `ls` shows it as
/// `interrupted` under `NAME`, the name that `sandyard delete --yard` takes, in the table and in
/// JSON, and says whether its command may have run. A first start that goes on holds its `.lock` and
/// is `starting`. One without a `.lock` may just begin and is not shown. The control is the same
/// first copy once its start lets go of the lock: then it is `interrupted`.
#[test]
fn ls_tells_a_cut_first_start_from_one_that_goes_on() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path().canonicalize().unwrap();
    let paths = SandyardPaths::with_base(&base);
    make_yard_fixture(&paths, "named", "/projects/named", None, "");
    let first = |name: &str| {
        let yard = make_yard_fixture(&paths, name, &format!("/projects/{name}"), None, "");
        let stage = paths.yards_dir.join(format!(".tmp-{name}"));
        fs::rename(yard, &stage).unwrap();
        stage
    };
    let entered = first("entered");
    fs::write(entered.join("entered"), "").unwrap();
    first("before");
    let going_on = first("going-on");
    let early = first("early");
    fs::remove_file(early.join(".lock")).unwrap();
    // A staging folder beside a yard of the same name is no yard of its own.
    first("twice");
    make_yard_fixture(&paths, "twice", "/projects/twice", None, "");

    let held = fs::File::open(going_on.join(".lock")).unwrap();
    held.lock().unwrap();
    let list = || {
        let (code, out, err) = end(sandyard_in(&base).args(["ls", "--json"]));
        assert_eq!((code, err.as_str()), (Some(0), ""));
        validate_ls_json(&out).1
    };
    let shown = |list: &LsOutput| {
        let mut names: Vec<_> = list
            .yards
            .iter()
            .map(|e| e.yard.as_str().to_owned())
            .collect();
        names.sort();
        names
    };
    let listed = list();
    let all = ["before", "entered", "going-on", "named", "twice"];
    assert_eq!(shown(&listed), all);
    let starting = find_entry(&listed, "going-on");
    assert_eq!(starting.state, YardState::Starting);
    let reason = starting.reason.as_deref().unwrap();
    assert!(reason.starts_with("its first start began "), "{reason}");
    assert!(reason.ends_with(" and still goes on"), "{reason}");
    // The marker comes before the reply, which can still be "command not found".
    fs::write(going_on.join("entered"), "").unwrap();
    let waiting = list();
    let yard = find_entry(&waiting, "going-on");
    assert_eq!(yard.state, YardState::Starting);
    let reason = yard.reason.as_deref().unwrap();
    assert!(reason.starts_with("its first start began "), "{reason}");
    assert!(reason.ends_with(" and still goes on"), "{reason}");
    for (name, reason) in [
        (
            "entered",
            "its first start was cut off, and its command may have run",
        ),
        // A deletion that stopped after the rename leaves the same folder.
        (
            "before",
            "its first start was cut off before its command ran, or its deletion stopped half-way",
        ),
    ] {
        let entry = find_entry(&listed, name);
        assert_eq!(entry.state, YardState::Interrupted);
        assert_eq!(entry.reason.as_deref(), Some(reason));
        let project = format!("/projects/{name}");
        assert_eq!(entry.project.as_deref(), Some(project.as_str()));
        assert!(entry.disk_bytes.is_some());
    }
    assert_eq!(find_entry(&listed, "twice").state, YardState::Stopped);
    assert_eq!(find_entry(&listed, "named").state, YardState::Stopped);

    let (code, table, err) = end(sandyard_in(&base).arg("ls"));
    assert_eq!(code, Some(0), "{err}");
    assert_only_systemd_is_missing(&err);
    for name in ["entered", "before"] {
        assert_row_matches_entry(&table, find_entry(&listed, name));
        assert!(row_for(&table, name).contains("interrupted"), "{table}");
    }
    assert!(row_for(&table, "going-on").contains("starting"), "{table}");
    assert!(!table.contains("early"), "{table}");

    held.unlock().unwrap();
    let listed = list();
    assert_eq!(shown(&listed), all);
    assert_eq!(
        find_entry(&listed, "going-on").state,
        YardState::Interrupted
    );
}

fn find_entry<'a>(list: &'a LsOutput, yard: &str) -> &'a YardEntry {
    list.yards
        .iter()
        .find(|entry| entry.yard.as_str() == yard)
        .unwrap_or_else(|| panic!("missing yard {yard} in {list:?}"))
}

fn row_for<'a>(table: &'a str, yard: &str) -> &'a str {
    table
        .lines()
        .find(|line| line.starts_with(&format!("{yard} ")) || *line == yard)
        .unwrap_or_else(|| panic!("missing row for {yard} in:\n{table}"))
}

fn unlanded_cell<'a>(table: &'a str, yard: &str) -> &'a str {
    let at = table
        .lines()
        .next()
        .unwrap()
        .find("UNLANDED")
        .unwrap_or_else(|| panic!("no UNLANDED column in:\n{table}"));
    row_for(table, yard)[at..]
        .split_whitespace()
        .next()
        .unwrap_or_else(|| panic!("no UNLANDED cell for {yard} in:\n{table}"))
}

fn assert_row_matches_entry(table: &str, entry: &YardEntry) {
    let row = row_for(table, entry.yard.as_str());
    assert!(row.contains(entry.state.as_str()), "{row}");
    assert!(row.contains(entry.kind.as_str()), "{row}");
    assert!(
        row.contains(entry.agent.map_or("none", |a| a.as_str())),
        "{row}"
    );
    if let Some(run) = &entry.run {
        assert!(row.contains(run.as_str()), "{row}");
    }
    if let Some(ts) = entry.started_at {
        assert!(row.contains(&ts.to_rfc3339()), "{row}");
    }
    if let Some(mem) = entry.memory_bytes {
        assert!(row.contains(&format_bytes(mem)), "{row}");
    }
    if let Some(disk) = entry.disk_bytes {
        assert!(row.contains(&format_bytes(disk)), "{row}");
    }
    if let Some(project) = &entry.project {
        assert!(row.contains(project), "{row}");
    }
    if let Some(wt) = &entry.worktree {
        assert!(row.contains(wt), "{row}");
    }
    let columns: Vec<&str> = row.split_whitespace().collect();
    let expected_unlanded = entry
        .unlanded_commits
        .map_or_else(|| "-".to_owned(), |n| n.to_string());
    assert!(
        columns.contains(&expected_unlanded.as_str()),
        "unlanded value {expected_unlanded} missing from {row}"
    );
}

fn wait_for_ready(child: &mut Child, ready_file: &Path, label: &str) {
    until(label, PATIENCE, || {
        if ready_file.exists() {
            return true;
        }
        if let Some(status) = child.try_wait().unwrap() {
            let mut err = String::new();
            if let Some(mut stderr) = child.stderr.take() {
                use std::io::Read;
                let _ = stderr.read_to_string(&mut err);
            }
            panic!("{label} exited early with {status}: {err}");
        }
        false
    });
}

/// A refused port records a run before its worktree has a copy in this yard.
#[test]
fn ls_and_result_agree_after_a_port_refusal_in_another_worktree() {
    let Some(owner) = Owner::new() else { return };
    let main = owner.base.join("project");
    let linked = owner.base.join("linked");
    let path = linked.to_str().unwrap();
    git(&main, &["worktree", "add", "-q", "-b", "linked", path]);
    let listed = || {
        let (code, out, err) = end(owner.sandyard().args(["ls", "--json"]));
        assert_eq!(code, Some(0), "{err}");
        let (_, list) = validate_ls_json(&out);
        let entry = find_entry(&list, "demo");
        assert_eq!(entry.state, YardState::Stopped);
        assert_eq!(entry.worktrees, [main.to_str().unwrap()]);
        entry.worktree.clone()
    };
    let (code, _, err) = end(&mut owner.run(&["--yard", "demo", "--", "/usr/bin/true"]));
    assert_eq!(code, Some(0), "{err}");
    owner.nothing_is_left();
    assert_eq!(listed().as_deref(), main.to_str());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (code, _, err) = end(&mut owner.run(&[
        "--yard",
        "demo",
        "--project",
        path,
        "-p",
        &format!("{port}:3000"),
        "--",
        "/usr/bin/true",
    ]));
    drop(listener);
    assert_eq!(code, Some(1), "{err}");
    assert!(
        err.contains(&format!("Could not listen on 127.0.0.1:{port}")),
        "{err}"
    );
    owner.nothing_is_left();
    let (code, _, err) = end(owner.sandyard().args(["result", "--yard", "demo"]));
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("another worktree"), "{err}");
    assert_eq!(listed(), None);
}

/// F47 + F90 end-to-end: two running yards (one with an unlanded commit and allocated memory, one
/// in a linked worktree) plus a stopped third yard in a second project; then stop, land, and delete.
#[test]
fn f47_lists_two_running_yards_and_one_stopped_yard_across_two_projects_and_drops_deleted_yard() {
    let Some(owner) = Owner::new() else { return };

    let project1 = owner.base.join("project");
    let wt2 = owner.base.join("project-wt2");
    git(
        &project1,
        &["worktree", "add", "-q", "-b", "wt2", wt2.to_str().unwrap()],
    );
    let project2 = owner.base.join("project-two");
    init_repo(&project2);

    // 1. Create yard-1 in project1 with one unlanded commit, then run `sandyard diff` so the
    //    receiving repository holds it.
    let commit_script = "\
        echo work > work.txt && \
        git add work.txt && \
        git -c user.name=Agent -c user.email=agent@example.invalid commit -qm 'agent work'";
    let (code, _, err) = end(&mut owner.script(commit_script));
    assert_eq!(code, Some(0), "commit run failed: {err}");
    owner.nothing_is_left();

    let (code, diff_out, err) = end(owner.sandyard().args(["diff", "--yard", "yard-1"]));
    assert_eq!((code, &*without_wait(err)), (Some(0), ""), "{diff_out}");
    assert!(diff_out.contains("agent work"), "{diff_out}");

    // 2. Create a stopped yard (yard-2) in project2.
    let (code, _, err) = end(&mut owner.run(&[
        "--project",
        project2.to_str().unwrap(),
        "--",
        "/usr/bin/true",
    ]));
    assert_eq!(code, Some(0), "project2 run failed: {err}");
    owner.nothing_is_left();

    // 3. Start yard-1 (project1, 1 unlanded commit, allocating 24 MiB) and a second running yard
    //    in project1's linked worktree wt2 (allocating 12 MiB).
    let mut child1 = spawn_memory_holder(&owner, &project1, Some("yard-1"), 24);
    wait_for_ready(
        &mut child1,
        &owner.home("yard-1").join("ready"),
        "yard-1 ready",
    );

    let mut child3 = spawn_memory_holder(&owner, &wt2, None, 12);
    wait_for_ready(
        &mut child3,
        &owner.home("yard-3").join("ready"),
        "yard-3 ready",
    );

    // 4. Inspect both `sandyard ls --json` and plain `sandyard ls`.
    let (code, json_out, err) = end(owner.sandyard().args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let (_, list) = validate_ls_json(&json_out);
    assert_eq!(list.yards.len(), 3, "{list:?}");

    let y1 = find_entry(&list, "yard-1");
    assert_eq!(
        y1.project.as_deref(),
        Some(project1.to_string_lossy().as_ref())
    );
    assert_eq!(
        y1.worktree.as_deref(),
        Some(project1.to_string_lossy().as_ref())
    );
    assert_eq!(y1.worktrees, vec![project1.to_string_lossy().into_owned()]);
    assert_eq!(y1.kind, YardKind::Ordinary);
    assert_eq!(y1.agent, None);
    assert_eq!(y1.state, YardState::Running);
    assert_eq!(y1.reason, None);
    let run1 = y1.run.as_ref().expect("yard-1 must report run name");
    let started1 = y1.started_at.expect("yard-1 must report start time");
    let mem1 = y1.memory_bytes.expect("yard-1 must report memory");
    assert!(
        mem1 >= 16 * 1024 * 1024,
        "expected yard-1 memory >= 16 MiB, got {mem1}"
    );
    assert_eq!(y1.unlanded_commits, Some(1));
    assert!(y1.disk_bytes.unwrap() > 0);

    // Cross-check yard-1's start time against its run log's Start event.
    let log1 = read_run_log(&owner.paths().run_log_path(run1)).unwrap();
    let logged_start = log1.events.iter().find_map(|event| match event {
        LogEvent::Start { time, .. } => Some(*time),
        _ => None,
    });
    assert_eq!(logged_start, Some(started1));

    let y2 = find_entry(&list, "yard-2");
    assert_eq!(
        y2.project.as_deref(),
        Some(project2.to_string_lossy().as_ref())
    );
    assert_eq!(
        y2.worktree.as_deref(),
        Some(project2.to_string_lossy().as_ref())
    );
    assert_eq!(y2.kind, YardKind::Ordinary);
    assert_eq!(y2.agent, None);
    assert_eq!(y2.state, YardState::Stopped);
    assert_eq!(y2.reason, None);
    assert_eq!(y2.run, None);
    assert_eq!(y2.started_at, None);
    assert_eq!(y2.memory_bytes, None);
    assert_eq!(y2.unlanded_commits, None);
    assert!(y2.disk_bytes.unwrap() > 0);

    let y3 = find_entry(&list, "yard-3");
    assert_eq!(
        y3.project.as_deref(),
        Some(project1.to_string_lossy().as_ref())
    );
    assert_eq!(y3.worktree.as_deref(), Some(wt2.to_string_lossy().as_ref()));
    assert_eq!(y3.worktrees, vec![wt2.to_string_lossy().into_owned()]);
    assert_eq!(y3.kind, YardKind::Ordinary);
    assert_eq!(y3.agent, None);
    assert_eq!(y3.state, YardState::Running);
    assert_eq!(y3.reason, None);
    assert!(y3.run.is_some());
    assert_ne!(y3.run, y1.run);
    assert!(y3.started_at.is_some());
    let mem3 = y3.memory_bytes.expect("yard-3 must report memory");
    assert!(
        mem3 >= 8 * 1024 * 1024,
        "expected yard-3 memory >= 8 MiB, got {mem3}"
    );
    assert_eq!(y3.unlanded_commits, None);
    assert!(y3.disk_bytes.unwrap() > 0);

    let (code, table_out, err) = end(owner.sandyard().arg("ls"));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert!(table_out.starts_with("YARD"), "{table_out}");
    assert_eq!(table_out.lines().count(), 5, "{table_out}");
    assert!(
        table_out.lines().last().unwrap().contains("more yard"),
        "{table_out}"
    );
    for (entry, is_running) in [(y1, true), (y2, false), (y3, true)] {
        let row = row_for(&table_out, entry.yard.as_str());
        assert!(row.contains(entry.state.as_str()), "{row}");
        assert!(row.contains("ordinary"), "{row}");
        assert!(row.contains("none"), "{row}");
        assert!(row.contains(entry.project.as_deref().unwrap()), "{row}");
        assert!(row.contains(entry.worktree.as_deref().unwrap()), "{row}");
        assert!(
            row.contains(&format_bytes(entry.disk_bytes.unwrap())),
            "{row}"
        );
        let expected_unlanded = entry
            .unlanded_commits
            .map_or_else(|| "-".to_owned(), |n| n.to_string());
        assert!(
            row.split_whitespace().any(|w| w == expected_unlanded),
            "unlanded value {expected_unlanded} missing from {row}"
        );
        if is_running {
            assert!(row.contains(entry.run.as_ref().unwrap().as_str()), "{row}");
            assert!(
                row.contains(&entry.started_at.unwrap().to_rfc3339()),
                "{row}"
            );
            assert!(row.contains("MiB"), "expected non-zero MiB memory in {row}");
        } else {
            assert_row_matches_entry(&table_out, entry);
        }
    }

    // 5. Stop both running yards and verify they transition to stopped cleanly.
    let (code, _, err) = end(owner.sandyard().args(["stop", "--yard", "yard-1"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let (code, _, err) = end(owner.sandyard().args([
        "stop",
        "--project",
        wt2.to_str().unwrap(),
        "--yard",
        "yard-3",
    ]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let _ = wait(child1);
    let _ = wait(child3);
    owner.nothing_is_left();

    let (code, json_out, err) = end(owner.sandyard().args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let (_, after_stop) = validate_ls_json(&json_out);
    for yard_name in ["yard-1", "yard-2", "yard-3"] {
        let entry = find_entry(&after_stop, yard_name);
        assert_eq!(entry.state, YardState::Stopped);
        assert_eq!(entry.reason, None);
        assert_eq!(entry.run, None);
        assert_eq!(entry.started_at, None);
        assert_eq!(entry.memory_bytes, None);
    }
    assert_eq!(find_entry(&after_stop, "yard-1").unlanded_commits, Some(1));

    // 6. Land yard-1's commit and confirm unlanded_commits drops to Some(0).
    let (code, _, err) = end(owner.sandyard().args(["land", "--yard", "yard-1"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let (code, json_out, err) = end(owner.sandyard().args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let (_, after_land) = validate_ls_json(&json_out);
    assert_eq!(find_entry(&after_land, "yard-1").unlanded_commits, Some(0));

    // 7. Delete yard-2 and confirm it disappears from both plain and JSON output.
    let (code, _, err) = end(owner.sandyard().args([
        "delete",
        "--project",
        project2.to_str().unwrap(),
        "--yard",
        "yard-2",
    ]));
    assert_eq!((code, &*without_wait(err)), (Some(0), ""));

    let (code, json_out, err) = end(owner.sandyard().args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let (_, after_delete) = validate_ls_json(&json_out);
    let names: Vec<&str> = after_delete.yards.iter().map(|y| y.yard.as_str()).collect();
    assert_eq!(names, vec!["yard-1", "yard-3"]);

    let (code, table_out, err) = end(owner.sandyard().arg("ls"));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert!(!table_out.contains("yard-2"), "{table_out}");
    assert!(table_out.contains("yard-1"), "{table_out}");
    assert!(table_out.contains("yard-3"), "{table_out}");
    assert_eq!(table_out.lines().count(), 4, "{table_out}");
    assert!(
        table_out.lines().last().unwrap().contains("more yard"),
        "{table_out}"
    );

    owner.nothing_is_left();
}

/// Drop guard that always stops and resets a transient systemd unit created for a stale-service test.
struct StaleUnitGuard {
    unit: String,
}

impl Drop for StaleUnitGuard {
    fn drop(&mut self) {
        for order in ["stop", "reset-failed"] {
            let _ = Command::new("/usr/bin/systemctl")
                .args(["--user", order, &self.unit])
                .stderr(Stdio::null())
                .status();
        }
    }
}

/// Real stale-service test (runs with user systemd in the Ubuntu VM): an active `sandyard-<run>`
/// service whose main process does NOT hold the yard's `.lock` file must be reported as `stale`
/// with its run name, reason, and live cgroup memory, rather than plainly `stopped`.
#[test]
fn f47_reports_stale_service_with_memory_and_reason() {
    let Some(owner) = Owner::new() else { return };

    // Create a stopped yard `yard-1`.
    let (code, _, err) = end(&mut owner.run(&["--", "/usr/bin/true"]));
    assert_eq!(code, Some(0), "initial run failed: {err}");
    owner.nothing_is_left();

    let run_name = format!("stale-ls-{}", std::process::id());
    let unit_name = format!("sandyard-{run_name}.service");
    let _guard = StaleUnitGuard {
        unit: unit_name.clone(),
    };
    let ready_file = owner.base.join("stale-ready");
    let script = format!(
        "import time\n\
         buf = bytearray(12 * 1024 * 1024)\n\
         for i in range(0, len(buf), 4096): buf[i] = 1\n\
         open({:?}, 'w').write('ok')\n\
         while True: time.sleep(1)\n",
        ready_file.to_str().unwrap()
    );
    let started = Command::new("/usr/bin/systemd-run")
        .args([
            "--user",
            &format!("--unit={unit_name}"),
            "--property=MemoryAccounting=yes",
            "--property=RuntimeMaxSec=60s",
            "--",
            "/usr/bin/python3",
            "-c",
            &script,
        ])
        .output()
        .unwrap();
    assert!(
        started.status.success(),
        "systemd-run failed: {}",
        String::from_utf8_lossy(&started.stderr)
    );
    until("stale unit allocated memory", PATIENCE, || {
        ready_file.exists()
    });

    // Point `yard-1/.lock` at the active unit that does NOT hold `.lock` open.
    let lock_path = owner
        .paths()
        .yard_dir(&YardId::new("yard-1").unwrap())
        .join(".lock");
    fs::write(&lock_path, &run_name).unwrap();
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).unwrap();

    // `sandyard ls --json` must report `stale`, NOT `stopped`, with run name, reason, and memory.
    let (code, json_out, err) = end(owner.sandyard().args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let (_, list) = validate_ls_json(&json_out);
    let y1 = find_entry(&list, "yard-1");
    assert_eq!(y1.state, YardState::Stale);
    assert_eq!(y1.run, Some(RunId::new(&run_name).unwrap()));
    assert!(
        y1.reason.as_deref().unwrap().contains("stale service"),
        "{y1:?}"
    );
    assert!(y1.reason.as_deref().unwrap().contains(&run_name), "{y1:?}");
    let mem = y1
        .memory_bytes
        .expect("stale service must report live cgroup memory");
    assert!(
        mem >= 8 * 1024 * 1024,
        "expected stale service memory >= 8 MiB, got {mem}"
    );

    // Plain table shows `stale`, the run name, memory, and the REASON column.
    let (code, table_out, err) = end(owner.sandyard().arg("ls"));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert!(table_out.lines().next().unwrap().contains("REASON"));
    let row = row_for(&table_out, "yard-1");
    assert!(row.contains("stale"), "{row}");
    assert!(row.contains(&run_name), "{row}");
    assert!(row.contains("MiB"), "{row}");

    // Stop the stale unit with `sandyard stop --run <run_name>` and verify yard-1 returns to stopped.
    let (code, _, err) = end(owner.sandyard().args(["stop", "--run", &run_name]));
    assert_eq!((code, err.as_str()), (Some(0), ""));

    let (code, json_out, err) = end(owner.sandyard().args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let (_, after_stop) = validate_ls_json(&json_out);
    let y1_after = find_entry(&after_stop, "yard-1");
    assert_eq!(y1_after.state, YardState::Stopped);
    assert_eq!(y1_after.run, None);
    assert_eq!(y1_after.memory_bytes, None);
    assert_eq!(y1_after.reason, None);

    owner.nothing_is_left();
}
