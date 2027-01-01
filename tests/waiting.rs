//! Real stopped yards. The list can read their work but cannot make it landable.
mod helpers;

use helpers::{
    failpoints::{self, git, until},
    owner::{LET_END, Owner, WAIT, end},
};
use sandyard::{siblings, types::*, yards};
use serde_json::Value;
#[cfg(debug_assertions)]
use std::time::Duration;
use std::{
    fs,
    path::PathBuf,
    process::{Child, Command, Stdio},
};

#[track_caller]
fn works(command: &mut Command) -> String {
    let (code, out, err) = end(command);
    assert_eq!(code, Some(0), "{out}{err}");
    out
}

fn layout(owner: &Owner, name: &str) -> YardLayout {
    let project = yards::identify_project(&owner.base.join("project")).unwrap();
    let id = YardId::new(name).unwrap();
    yards::find_existing_yard(&owner.paths(), &project, None, Some(&id)).unwrap()
}

fn note(owner: &Owner, name: &str) -> PathBuf {
    layout(owner, name).copy_dir.with_extension("looked")
}

fn run(owner: &Owner, name: &str, script: &str) -> Command {
    owner.run(&["--yard", name, "--", "/bin/sh", "-ec", script])
}

fn background(owner: &Owner, name: &str, script: &str) -> Child {
    let child = run(owner, name, script)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    until("the yard accepts commands", failpoints::GONE, || {
        end(owner
            .sandyard()
            .args(["exec", "--yard", name, "--", "/bin/true"]))
        .0 == Some(0)
    });
    child
}

fn data(owner: &Owner) -> Value {
    let out = works(owner.sandyard().args(["ls", "--waiting", "--json"]));
    let value = serde_json::from_str(&out).unwrap();
    assert!(validator().is_valid(&value), "{value}");
    value
}

const COMMIT: &str = "echo done > shared; git add shared; git commit -qm work";

#[test]
fn a_moved_project_gets_directions_from_the_new_folder() {
    let Some(owner) = Owner::new() else { return };
    works(&mut run(&owner, "work", COMMIT));
    let old = owner.base.join("project");
    let new = owner.base.join("new place");
    fs::rename(&old, &new).unwrap();
    let mut list = owner.sandyard();
    let text = works(list.current_dir(&owner.base).args(["ls", "--waiting"]));
    assert!(text.contains("new folder"), "{text}");
    assert!(text.contains(old.to_str().unwrap()), "{text}");
    let json: Value = serde_json::from_str(&works(list.arg("--json"))).unwrap();
    let row = &json["not_checked"][0];
    assert_eq!(row["next"], "sandyard diff", "{json}");
    let (code, _, err) = end(owner.sandyard().current_dir(&new).arg("diff"));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(err.contains("mv -T "), "{err}");
    fs::rename(&new, &old).unwrap();
    one_waits(&owner);
    owner.nothing_is_left();
}

#[test]
fn a_removed_linked_worktree_points_to_its_own_work() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let other = owner.base.join("other tree");
    let path = other.to_str().unwrap();
    git(&project, &["worktree", "add", "-qb", "side", path]);
    works(&mut run(&owner, "work", "true"));
    works(run(&owner, "work", COMMIT).current_dir(&other));
    works(&mut run(&owner, "another", "true"));
    git(&project, &["worktree", "remove", path]);
    let list = data(&owner);
    let row = &list["not_checked"][0];
    assert_eq!(row["worktree"], path, "{list}");
    let folder = sandyard::escape::shell_name(project.as_os_str().as_encoded_bytes());
    let next = format!("sandyard delete --dry-run --project {folder} --yard work");
    assert_eq!(row["next"], next, "{list}");
    let text = works(owner.sandyard().args(["ls", "--waiting"]));
    assert!(text.contains(path) && text.contains(&next), "{text}");
    let (code, _, err) = end(owner
        .sandyard()
        .current_dir(&owner.base)
        .args(["delete", "--dry-run", "--project"])
        .arg(&project)
        .args(["--yard", "work"]));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(err.contains("refused: unlanded-commits"), "{err}");
    assert!(err.contains("1 commit since the saved base"), "{err}");
    assert!(err.contains("worktree add --detach"), "{err}");
    assert!(err.contains(path), "{err}");
    owner.nothing_is_left();
}

#[test]
fn a_damaged_project_keeps_the_original_path_and_yard_in_the_step() {
    let Some(owner) = Owner::new() else { return };
    works(&mut run(&owner, "work", COMMIT));
    let project = owner.base.join("project");
    let head = project.join(".git/HEAD");
    let saved = fs::read(&head).unwrap();
    fs::write(&head, b"damaged\n").unwrap();
    let list = data(&owner);
    let folder = sandyard::escape::shell_name(project.as_os_str().as_encoded_bytes());
    let next = format!("sandyard diff --project {folder} --yard work");
    assert_eq!(list["not_checked"][0]["next"], next, "{list}");
    let (code, _, err) = end(owner
        .sandyard()
        .current_dir(&owner.base)
        .args(["diff", "--project"])
        .arg(&project)
        .args(["--yard", "work"]));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(err.contains("refused: not-a-git-repository"), "{err}");
    assert!(err.contains("HEAD"), "{err}");
    fs::write(&head, saved).unwrap();
    one_waits(&owner);
    owner.nothing_is_left();
}

#[test]
fn an_interrupted_run_points_to_its_result_even_after_landing() {
    let Some(owner) = Owner::new() else { return };
    works(&mut run(&owner, "work", COMMIT));
    // Keep this yard and its actual lock, but put back the record from before the stop.
    let file = layout(&owner, "work").yard_dir.join(yards::RECORD);
    let mut record: yards::Record = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    record.running = Some(record.stopped.take().unwrap().run);
    fs::write(&file, serde_json::to_vec(&record).unwrap()).unwrap();

    let project = owner.base.join("project");
    let check = |n| {
        let list = data(&owner);
        let row = &list["not_checked"][0];
        assert_eq!(row["reason"], "the last run has no reliable end", "{list}");
        let folder = sandyard::escape::shell_name(project.as_os_str().as_encoded_bytes());
        let command = format!("sandyard result --project {folder} --yard work");
        assert_eq!(row["next"], command, "{list}");
        let text = works(owner.sandyard().args(["ls", "--waiting"]));
        assert!(text.contains(&command), "{text}");
        let result = works(
            owner
                .sandyard()
                .current_dir(&owner.base)
                .args(["result", "--project"])
                .arg(&project)
                .args(["--yard", "work"]),
        );
        assert!(result.contains(&format!("commits  {n},")), "{result}");
    };
    check(1);
    works(&mut run(&owner, "other", "true"));
    check(1);
    works(owner.sandyard().args(["diff", "--yard", "work"]));
    works(owner.sandyard().args(["land", "--yard", "work"]));
    check(0);
    owner.nothing_is_left();
}

fn nothing_waits(owner: &Owner) {
    assert_eq!(
        works(owner.sandyard().args(["ls", "--waiting"])),
        "Nothing waits.\n"
    );
}

fn one_waits(owner: &Owner) {
    let list = data(owner);
    assert_eq!(list["with_commits"][0]["yard"], "work", "{list}");
    assert_eq!(list["with_commits"][0]["commits"], 1, "{list}");
    assert_eq!(list["with_commits"][0]["branch_moved"], false);
    assert_eq!(list["not_checked"], serde_json::json!([]));
}

fn land_work(owner: &Owner, script: &str) {
    works(&mut run(owner, "work", script));
    works(owner.sandyard().args(["diff", "--yard", "work"]));
    works(owner.sandyard().args(["land", "--yard", "work"]));
}

#[test]
fn a_reset_after_an_empty_list_brings_the_landing_back() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    land_work(&owner, COMMIT);
    nothing_waits(&owner);
    let yard = layout(&owner, "work");
    let cached = siblings::read_note(&yard).unwrap();
    assert_eq!(cached.commit_count, Some(0));
    git(&project, &["commit", "--allow-empty", "-qm", "owner"]);
    nothing_waits(&owner);
    git(&project, &["reset", "--hard", "HEAD~2"]);
    one_waits(&owner);
    // No proof that the owner still has this object must not look like zero: it leads to a new look.
    let mut missing = cached;
    missing.work.to = "1".repeat(40);
    missing.work.from = missing.work.to.clone();
    siblings::write_note(&yard, &missing).unwrap();
    one_waits(&owner);
    // And if there can be none, the row says so and has no count.
    siblings::write_note(&yard, &missing).unwrap();
    let git_dir = yard.copy_dir.join(".git");
    fs::rename(&git_dir, yard.copy_dir.join("gone")).unwrap();
    let list = data(&owner);
    fs::rename(yard.copy_dir.join("gone"), &git_dir).unwrap();
    let row = &list["not_checked"][0];
    assert_eq!(row["reason"], "the offline look failed", "{list}");
    assert!(row.get("commits").is_none());
    owner.nothing_is_left();
}

#[test]
fn a_reset_before_the_first_list_counts_without_a_bundle_and_after_diff() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    land_work(&owner, COMMIT);
    git(&project, &["reset", "--hard", "HEAD~1"]);
    // Require a fresh look even if land itself starts refreshing the note.
    fs::remove_file(note(&owner, "work")).unwrap();
    one_waits(&owner);
    let yard = layout(&owner, "work");
    let mut old = siblings::read_note(&yard).unwrap();
    assert_ne!(old.work.from, old.work.to);
    assert_eq!(old.commit_count, Some(1));
    old.commit_count = Some(0);
    siblings::write_note(&yard, &old).unwrap();
    one_waits(&owner);
    works(owner.sandyard().args(["diff", "--yard", "work"]));
    assert_eq!(siblings::read_note(&yard).unwrap().commit_count, Some(1));
    one_waits(&owner);
    owner.nothing_is_left();
}

#[test]
fn only_one_of_two_landed_commits_is_missing() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    land_work(
        &owner,
        &format!("{COMMIT}; echo second >> shared; git commit -qam two"),
    );
    nothing_waits(&owner);
    git(&project, &["reset", "--hard", "HEAD~1"]);
    one_waits(&owner);
    owner.nothing_is_left();
}

/// The count is of commits that the branch does not have. The list cannot tell whether the branch had one
/// of them before, so it says that one can be such a commit.
#[test]
fn a_counted_commit_can_be_one_that_the_branch_had_before() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let told = "With commits\n  Your branch does not have these commits now. \
                Some may be commits that it had before.\n  work  ";
    let says_so = || {
        let text = works(owner.sandyard().args(["ls", "--waiting"]));
        assert!(text.starts_with(told), "{text}");
        assert!(text.contains("  1 commit, "), "{text}");
        assert_eq!(data(&owner)["with_commits"][0]["commits"], 1);
    };
    git(&project, &["commit", "--allow-empty", "-qm", "owner"]);
    works(&mut run(&owner, "work", "true"));
    nothing_waits(&owner);
    // The agent has made no commit. The one that counts is the one that the owner takes back.
    git(&project, &["reset", "-q", "--hard", "HEAD~1"]);
    says_so();
    git(&project, &["reset", "-q", "--hard", "ORIG_HEAD"]);
    nothing_waits(&owner);
    // An ordinary new commit of the agent gets the same words.
    works(&mut run(&owner, "work", COMMIT));
    says_so();
    owner.nothing_is_left();
}

/// Exactly these files of `other`, from the row of `name`, which counts so many commits.
#[track_caller]
fn row(list: &Value, name: &str, commits: u64, moved: bool, other: &str, files: &[&str]) {
    let rows = list["with_commits"].as_array().unwrap();
    let row = rows.iter().find(|row| row["yard"] == name).expect(name);
    assert_eq!(row["commits"], commits, "{list}");
    assert_eq!(row["branch_moved"], moved, "{list}");
    assert_eq!(row["comparison_error"], Value::Null, "{list}");
    let next = row["next"].as_str().unwrap();
    assert_eq!(next.contains("--resolve"), moved, "{next}");
    let shared = row["shared"].as_array().unwrap();
    assert!(shared.iter().all(|row| row["reason"].is_null()), "{list}");
    let found = shared.iter().find(|row| row["yard"] == other);
    let found = found.map_or(Value::Null, |row| row["files"].clone());
    match files {
        [] => assert_eq!(found, Value::Null, "{list}"),
        _ => assert_eq!(found, serde_json::json!(files), "{list}"),
    }
}

/// The comparison of `diff`, and the numbers of `result`.
fn compared(owner: &Owner, name: &str) -> (Value, Value) {
    let json = |command: &str| -> Value {
        let args = [command, "--json", "--yard", name];
        serde_json::from_str(&works(owner.sandyard().args(args))).unwrap()
    };
    let result = json("result")["data"]["other_yards"].clone();
    (json("diff")["other_yards"].clone(), result)
}

/// `name` is the only other yard, and the owner has moved the branch since the look at it.
#[track_caller]
fn not_known(owner: &Owner, asks: &str, name: &str, why: &str, words: &str) {
    let (diff, result) = compared(owner, asks);
    assert_eq!(diff["no_other"], false, "{diff}");
    assert_eq!(diff["others"][0]["yard"], name, "{diff}");
    assert_eq!(diff["others"][0]["unknown"], why, "{diff}");
    let none = serde_json::json!({"yards": 0, "files": 0, "not_known": 1});
    assert_eq!(result, none);
    let text = works(owner.sandyard().args(["diff", "--yard", asks]));
    assert!(!text.contains("No other yard changed"), "{text}");
    assert!(text.contains(&format!("{name}: {words}")), "{text}");
}

#[track_caller]
fn both_share(owner: &Owner, asks: &str, name: &str, file: &str) {
    let (diff, result) = compared(owner, asks);
    let other = &diff["others"][0];
    assert_eq!(
        (&other["yard"], &other["unknown"]),
        (&name.into(), &Value::Null)
    );
    assert_eq!(other["committed"], serde_json::json!([file]), "{diff}");
    let one = serde_json::json!({"yards": 1, "files": 1, "not_known": 0});
    assert_eq!(result, one);
}

const GONE: &str = "continues a commit that its branch in your project does not have any more.";
const PARTLY: &str = "has commits of which its branch in your project has only some by now.";

/// The work of `work` begins at a commit that the owner takes back. It would bring it again.
#[test]
fn a_branch_that_goes_back_gives_no_all_clear() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    fs::write(project.join("shared"), "original\n").unwrap();
    git(&project, &["add", "shared"]);
    git(&project, &["commit", "-qm", "base"]);
    let other = "echo more > other; git add other; git commit -qm other";
    works(&mut run(&owner, "work", other));
    works(owner.sandyard().args(["diff", "--yard", "work"]));
    git(&project, &["reset", "-q", "--hard", "HEAD~1"]);
    works(&mut run(&owner, "peer", COMMIT));
    not_known(&owner, "peer", "work", "commit-gone", GONE);
    // The list looks again by itself, and then everybody knows.
    let list = data(&owner);
    row(&list, "work", 2, false, "peer", &["shared"]);
    row(&list, "peer", 1, false, "work", &["shared"]);
    both_share(&owner, "peer", "work", "shared");
    owner.nothing_is_left();
}

/// The owner takes one of two commits. The second one deletes what the first one has added, and the
/// difference between the ends does not show it.
#[test]
fn a_branch_that_has_only_a_part_gives_no_all_clear() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    works(&mut run(&owner, "work", COMMIT));
    works(owner.sandyard().args(["diff", "--yard", "work"]));
    let received = owner.paths().review_repo_dir(&YardId::new("work").unwrap());
    let from = [
        "fetch",
        "-q",
        received.to_str().unwrap(),
        "refs/heads/review",
    ];
    git(&project, &from);
    let part = git(&project, &["rev-parse", "FETCH_HEAD"]);
    let second = "git rm -q shared; echo two > second; git add second; git commit -qm second";
    works(&mut run(&owner, "work", second));
    let list = data(&owner);
    row(&list, "work", 2, false, "peer", &[]);
    git(&project, &["merge", "-q", "--ff-only", part.trim()]);
    let edit = "echo peer > shared; git commit -qam peer";
    works(&mut run(&owner, "peer", edit));
    not_known(&owner, "peer", "work", "partly-on-branch", PARTLY);
    let list = data(&owner);
    row(&list, "work", 1, false, "peer", &["shared"]);
    row(&list, "peer", 1, false, "work", &["shared"]);
    both_share(&owner, "peer", "work", "shared");
    // Nobody has run `land`, so nobody is told so.
    let reviewed = owner.sandyard().args(["diff", "--yard", "work"]).output();
    let said = String::from_utf8(reviewed.unwrap().stdout).unwrap();
    assert!(!said.contains("An earlier"), "{said}");
    let words = "Your branch \"main\" already contains the reviewed commit.\n";
    assert!(said.contains(words), "{said}");
    owner.nothing_is_left();
}

/// A fetch with a depth brings a part of the work, and hides the commit that adds `shared`.
#[test]
fn a_history_that_a_fetch_has_cut_gives_no_all_clear() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    works(&mut run(&owner, "work", COMMIT));
    let second = "echo two > second; git add second; git commit -qm second";
    works(&mut run(&owner, "work", second));
    let copy = layout(&owner, "work").copy_dir;
    let copy = copy.to_str().unwrap();
    let upstream = owner.base.join("upstream");
    let place = upstream.to_str().unwrap();
    git(&project, &["clone", "-q", "--no-local", ".", place]);
    git(&upstream, &["fetch", "-q", copy, "HEAD"]);
    for (key, value) in [("user.name", "Owner"), ("user.email", "owner@example.com")] {
        git(&upstream, &["config", key, value]);
    }
    let merge = ["merge", "-q", "--no-ff", "-m", "merge", "FETCH_HEAD"];
    git(&upstream, &merge);
    works(&mut run(
        &owner,
        "work",
        "git rm -q shared; git commit -qm third",
    ));
    let list = data(&owner);
    row(&list, "work", 3, false, "peer", &[]);
    let url = format!("file://{place}");
    git(&project, &["fetch", "-q", "--depth=2", &url, "HEAD"]);
    git(&project, &["merge", "-q", "--ff-only", "FETCH_HEAD"]);
    let edit = "echo peer > shared; git commit -qam peer";
    works(&mut run(&owner, "peer", edit));
    let cut = "cannot be compared, because your project has only a part of the history. Fetch the full \
               history with `git fetch --unshallow`.";
    not_known(&owner, "peer", "work", "history-cut", cut);
    let folder = sandyard::escape::shell_name(project.as_os_str().as_encoded_bytes());
    let fetch_here = format!("`git -C {folder} fetch --unshallow`");
    let from_elsewhere = works(
        owner
            .sandyard()
            .current_dir(&owner.base)
            .args(["diff", "--project"])
            .arg(&project)
            .args(["--yard", "peer"]),
    );
    assert!(from_elsewhere.contains(&fetch_here), "{from_elsewhere}");
    let list = data(&owner);
    let unknown = &list["not_checked"][0];
    assert_eq!(unknown["yard"], "work", "{list}");
    let reason = unknown["reason"].as_str().unwrap();
    assert!(reason.contains(&fetch_here), "{list}");
    let shared = &list["with_commits"][0]["shared"][0];
    assert_eq!(shared["yard"], "work", "{list}");
    assert!(!shared["reason"].is_null(), "{list}");
    // What it says helps, at the same commit of the branch.
    git(&project, &["fetch", "-q", "--unshallow", &url, "HEAD"]);
    not_known(&owner, "peer", "work", "partly-on-branch", PARTLY);
    let list = data(&owner);
    row(&list, "work", 1, true, "peer", &["shared"]);
    row(&list, "peer", 1, false, "work", &["shared"]);
    both_share(&owner, "peer", "work", "shared");
    owner.nothing_is_left();
}

/// The same after an own commit of the owner on top. Then `diff` refuses the work, and its look counts.
#[test]
fn a_part_with_a_commit_on_top_is_known_after_a_new_look() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    works(&mut run(&owner, "work", COMMIT));
    let copy = layout(&owner, "work").copy_dir;
    let from = ["fetch", "-q", copy.to_str().unwrap(), "HEAD"];
    git(&project, &from);
    let part = git(&project, &["rev-parse", "FETCH_HEAD"]);
    let second = "git rm -q shared; echo two > second; git add second; git commit -qm second";
    works(&mut run(&owner, "work", second));
    git(&project, &["merge", "-q", "--ff-only", part.trim()]);
    git(&project, &["commit", "-q", "--allow-empty", "-m", "owner"]);
    works(&mut run(
        &owner,
        "peer",
        "echo peer > shared; git commit -qam peer",
    ));
    not_known(&owner, "peer", "work", "partly-on-branch", PARTLY);
    let (code, _, said) = end(owner.sandyard().args(["diff", "--yard", "work"]));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{said}");
    assert!(said.contains("branch-moved"), "{said}");
    assert!(said.contains("Yard peer:\n    \"shared\""), "{said}");
    both_share(&owner, "peer", "work", "shared");
    let list = data(&owner);
    row(&list, "work", 1, true, "peer", &["shared"]);
    row(&list, "peer", 1, false, "work", &["shared"]);
    owner.nothing_is_left();
}

/// The agent has merged the owner's branch, and the owner a part of the work. A look alone never settles that.
#[test]
fn after_merges_in_both_directions_the_agent_has_to_merge_the_branch() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    works(&mut run(&owner, "work", COMMIT));
    let copy = layout(&owner, "work").copy_dir;
    let part = git(&copy, &["rev-parse", "HEAD"]);
    git(&project, &["commit", "-q", "--allow-empty", "-m", "owner"]);
    let merges = |then: &str| {
        let script = format!("git merge -q --no-edit yours/main || true; {then}");
        let words = ["--yard", "work", "--resolve", "--", "/bin/sh", "-ec"];
        works(&mut owner.run(&[&words[..], &[&*script]].concat()));
    };
    merges("echo two > second; git add second; git commit -qm second");
    assert_eq!(data(&owner)["not_checked"], serde_json::json!([]));
    git(&project, &["fetch", "-q", copy.to_str().unwrap(), "HEAD"]);
    let by_hand = ["merge", "-q", "--no-ff", "-m", "by hand", part.trim()];
    git(&project, &by_hand);
    let edit = "echo peer > other; git add other; git commit -qm peer";
    works(&mut run(&owner, "peer", edit));
    let words =
        "has commits of which its branch in your project has only some by now. `sandyard diff";
    not_known(&owner, "peer", "work", "partly-on-branch", words);
    let text = works(owner.sandyard().args(["diff", "--yard", "peer"]));
    let step = "its agent has to merge your branch first: start it again with `--resolve`.";
    assert!(text.contains(step), "{text}");
    for _ in 0..2 {
        let list = data(&owner);
        let unknown = &list["not_checked"][0];
        assert_eq!(unknown["yard"], "work", "{list}");
        let reason = unknown["reason"].as_str().unwrap();
        assert!(reason.contains("has to merge your branch"), "{list}");
        let next = unknown["next"].as_str().unwrap();
        assert!(next.contains("run --resolve"), "{list}");
    }
    merges("true");
    let list = data(&owner);
    assert_eq!(list["not_checked"], serde_json::json!([]), "{list}");
    assert_eq!(compared(&owner, "peer").0["no_other"], true);
    owner.nothing_is_left();
}

/// A landing is taken back, and the yard has worked on. The count, the files and the next step belong together.
#[test]
fn a_landing_taken_back_is_counted_again_with_the_later_work() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    land_work(&owner, COMMIT);
    let next = "echo next > next; git add next; git commit -qm next";
    works(&mut run(&owner, "work", next));
    one_waits(&owner);
    git(&project, &["reset", "-q", "--hard", "HEAD~1"]);
    let other = "echo different > shared; git add shared; git commit -qm peer";
    works(&mut run(&owner, "peer", other));
    let list = data(&owner);
    row(&list, "work", 2, false, "peer", &["shared"]);
    row(&list, "peer", 1, false, "work", &["shared"]);
    let raw = works(owner.sandyard().args(["diff", "--json", "--yard", "work"]));
    let diff: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(diff["commits_total"], 2, "{diff}");
    // With another line of commits on the branch, the list still counts what is missing there.
    git(&project, &["commit", "-q", "--allow-empty", "-m", "owner"]);
    let list = data(&owner);
    row(&list, "work", 2, true, "peer", &["shared"]);
    row(&list, "peer", 1, true, "work", &["shared"]);
    owner.nothing_is_left();
}

/// `git rm --cached` leaves the file, and Git gives it twice. And one of four ignored files is not most of them.
#[test]
fn one_file_counts_once_in_every_command() {
    let Some(owner) = Owner::new() else { return };
    let script = "echo memo > memo; echo '*.out' > .gitignore; git add .; git commit -qm memo; \
                  git rm -q --cached memo; mkdir build; touch a.out b.out c.out build/only.out";
    works(&mut run(&owner, "work", script));
    let list = data(&owner);
    assert_eq!(list["with_commits"][0]["uncommitted"], 1, "{list}");
    let text = works(owner.sandyard().args(["diff", "--yard", "work"]));
    assert!(
        text.contains("Left in the yard: 1 uncommitted file\n"),
        "{text}"
    );
    let ignored = "4 files that Git ignores, including those in \"build\" (1)\n";
    assert!(text.contains(ignored), "{text}");
    let json = |command: &str| -> Value {
        let args = [command, "--json", "--yard", "work"];
        serde_json::from_str(&works(owner.sandyard().args(args))).unwrap()
    };
    let diff = json("diff");
    assert_eq!(diff["uncommitted_in_yard"], 1, "{diff}");
    let result = json("result");
    assert_eq!(result["data"]["not_committed"]["files"], 1, "{result}");
    // The control: the commands that show each kind still have both.
    let (code, _, said) = end(owner.sandyard().args(["delete", "--yard", "work"]));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{said}");
    assert!(said.contains("1 file changed and not committed"), "{said}");
    assert!(said.contains("1 file new and not committed"), "{said}");
    owner.nothing_is_left();
}

/// The owner brings the reviewed commit to the branch with Git. No `land` has run.
#[test]
fn a_merge_by_hand_names_no_command() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    works(&mut run(&owner, "work", COMMIT));
    works(owner.sandyard().args(["diff", "--yard", "work"]));
    let before = git(&project, &["rev-parse", "HEAD"]);
    let received = owner.paths().review_repo_dir(&YardId::new("work").unwrap());
    let from = [
        "fetch",
        "-q",
        received.to_str().unwrap(),
        "refs/heads/review",
    ];
    git(&project, &from);
    git(&project, &["merge", "-q", "--ff-only", "FETCH_HEAD"]);
    let tip = git(&project, &["rev-parse", "HEAD"]);
    let said = works(owner.sandyard().args(["diff", "--yard", "work"]));
    let words = format!(
        "Your branch \"main\" already contains the reviewed commit.\n  after {}\n  up to {}\n",
        before.trim(),
        tip.trim()
    );
    assert!(said.starts_with(&words), "{said}");
    assert!(!said.contains("An earlier"), "{said}");
    // The owner takes more than the review, and nobody says that only the review is there.
    let later = "echo later > later; git add later; git commit -qm later";
    works(&mut run(&owner, "work", later));
    works(owner.sandyard().args(["diff", "--yard", "work"]));
    let more = "echo more > more; git add more; git commit -qm more";
    works(&mut run(&owner, "work", more));
    let copy = layout(&owner, "work").copy_dir;
    git(&project, &["fetch", "-q", copy.to_str().unwrap(), "HEAD"]);
    git(&project, &["merge", "-q", "--ff-only", "FETCH_HEAD"]);
    let reviewed = git(&project, &["rev-parse", "HEAD~1"]);
    let said = works(owner.sandyard().args(["diff", "--yard", "work"]));
    let range = format!("  after {}\n  up to {}\n", tip.trim(), reviewed.trim());
    assert!(said.contains(&range), "{said}");
    assert!(!said.contains("Only what"), "{said}");
    assert!(
        said.contains("If the agent has worked since then"),
        "{said}"
    );
    owner.nothing_is_left();
}

#[test]
fn a_manual_pull_also_takes_the_work_off_the_list() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    works(&mut run(&owner, "work", COMMIT));
    one_waits(&owner);
    let copy = layout(&owner, "work").copy_dir;
    git(
        &project,
        &["pull", "--ff-only", copy.to_str().unwrap(), "main"],
    );
    nothing_waits(&owner);
    git(&project, &["commit", "--allow-empty", "-qm", "owner"]);
    nothing_waits(&owner);
    owner.nothing_is_left();
}

#[test]
fn the_oldest_end_comes_first_and_the_list_grants_no_review() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    git(&project, &["branch", "other"]);
    let mut first = background(&owner, "a", &format!("{COMMIT}; {WAIT}; rm done"));
    works(&mut run(
        &owner,
        "z",
        r#"echo different > shared; git add shared; git commit -qm second; echo pending > "$(printf 'a\033b')""#,
    ));
    works(
        owner
            .sandyard()
            .args(["exec", "--yard", "a", "--"])
            .args(LET_END),
    );
    assert!(first.wait().unwrap().success());
    works(&mut run(
        &owner,
        "dirty",
        r#"echo work > shared; echo more > "$(printf 'a\033b')""#,
    ));
    works(&mut run(&owner, "empty", "true"));
    git(&project, &["switch", "-q", "other"]);
    works(&mut run(
        &owner,
        "elsewhere",
        "echo branch > branch; git add .; git commit -qm branch",
    ));
    git(&project, &["switch", "-q", "main"]);
    let mut active = background(&owner, "live", "sleep 100");
    let paths = owner.paths();
    let raw = |args: &[&str]| works(owner.sandyard().args(args));
    let plain = raw(&["ls"]);
    let stop = yards::history(&fs::File::open(layout(&owner, "z").yard_dir).unwrap()).unwrap();
    let output = paths
        .run_log_path(stop.last_run().unwrap())
        .with_extension("output");
    fs::write(&output, "not for the list").unwrap();
    // The shared owner's cleanup expects only JSONL logs. Remove this fixture
    // before checking either response, even if the command itself failed.
    let as_json = end(owner.sandyard().args(["ls", "--waiting", "--json"]));
    let as_text = end(owner.sandyard().args(["ls", "--waiting"]));
    fs::remove_file(&output).unwrap();
    assert_eq!(as_json.0, Some(0), "{}", as_json.2);
    assert_eq!(as_text.0, Some(0), "{}", as_text.2);
    let json: Value = serde_json::from_str(&as_json.1).unwrap();
    assert!(validator().is_valid(&json), "{json}");
    let ready = &json["with_commits"];
    assert_eq!(ready[0]["yard"], "z", "{json}");
    assert_eq!(ready[1]["yard"], "a");
    assert_eq!(ready[2]["yard"], "elsewhere");
    assert_eq!(ready.as_array().unwrap().len(), 3);
    assert_eq!(ready[0]["commits"], 1);
    assert_eq!(ready[0]["uncommitted"], 1);
    assert!(
        ready[0]["next"]
            .as_str()
            .unwrap()
            .starts_with("sandyard diff ")
    );
    assert!(
        ready[0]["shared"]
            .as_array()
            .unwrap()
            .iter()
            .any(|other| other["yard"] == "dirty"
                && other["files"] == serde_json::json!([r"a\x1bb", "shared"]))
    );
    assert_eq!(json["uncommitted_only"][0]["yard"], "dirty");
    assert_eq!(json["uncommitted_only"][0]["uncommitted"], 2);
    assert_eq!(json["uncommitted_only"].as_array().unwrap().len(), 1);
    assert_eq!(json["not_checked"], serde_json::json!([]));
    assert!(!json.to_string().contains(".output"));
    let text = as_text.1;
    assert!(
        text.contains("Uncommitted work only") && text.contains(".output"),
        "{text}"
    );
    assert!(!text.contains("not for the list"));
    // Said once, above the commits, and not above the uncommitted work.
    let told = "does not have these commits now";
    assert_eq!(text.matches(told).count(), 1, "{text}");
    assert!(
        text.find(told) < text.find("Uncommitted work only"),
        "{text}"
    );
    assert!(text.contains(r"a\x1bb"), "{text}");
    assert!(!text.contains('\x1b'));
    works(owner.sandyard().args(["stop", "--yard", "live"]));
    active.wait().unwrap();
    assert!(plain.contains("live"));
    // Use the same stopped yards without the user bus for both plain snapshots.
    // Otherwise other tests starting yards change the live capacity estimate.
    let without_bus = |args: &[&str]| {
        works(
            owner
                .sandyard()
                .env_remove("DBUS_SESSION_BUS_ADDRESS")
                .env("XDG_RUNTIME_DIR", owner.base.join("no-bus"))
                .args(args),
        )
    };
    let snapshot = || [without_bus(&["ls"]), without_bus(&["ls", "--json"])];
    let before = snapshot();
    assert!(before[0].contains("elsewhere"));
    assert!(before[1].contains(r#""more_yards_fit":null"#));
    let _ = data(&owner);
    assert_eq!(before, snapshot());
    let unavailable = without_bus(&["ls", "--waiting"]);
    assert!(unavailable.contains("cannot check the running services"));
    assert!(!unavailable.contains("Nothing waits"));
    for name in ["z", "a", "dirty", "empty", "elsewhere"] {
        if name == "elsewhere" {
            git(&project, &["switch", "-q", "other"]);
        }
        let (code, _, err) = end(owner.sandyard().args(["land", "--yard", name]));
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
        assert!(err.contains("sandyard diff"), "{err}");
        let meta = yards::read_copy_metadata(&layout(&owner, name).copy_meta_file).unwrap();
        assert_eq!(meta.reviewed_commit, None);
    }
    git(&project, &["switch", "-q", "main"]);
    works(owner.sandyard().args(["diff", "--yard", "a"]));
    works(owner.sandyard().args(["land", "--yard", "a"]));
    let after = data(&owner);
    let rows = after["with_commits"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{after}");
    assert_eq!(rows[0]["yard"], "z");
    assert_eq!(rows[0]["branch_moved"], true);
    assert!(rows[0]["next"].as_str().unwrap().contains("--resolve"));
    assert_eq!(rows[1]["branch_moved"], false);
    owner.nothing_is_left();
}

#[test]
fn a_failed_look_is_not_zero_and_a_failed_write_keeps_the_answer() {
    let Some(owner) = Owner::new() else { return };
    works(&mut run(&owner, "work", COMMIT));
    let yard = layout(&owner, "work");
    let file = note(&owner, "work");
    let _ = fs::remove_file(&file);
    // Block only the atomic replacement, not inspection or reading.
    let blocked = yard.yard_dir.join(format!(
        ".{}.new",
        file.file_name().unwrap().to_str().unwrap()
    ));
    fs::create_dir(&blocked).unwrap();
    let list = data(&owner);
    assert_eq!(list["with_commits"][0]["commits"], 1, "{list}");
    assert!(!file.exists());
    fs::remove_dir(blocked).unwrap();
    assert_eq!(data(&owner)["with_commits"][0]["commits"], 1);
    let mut old = siblings::read_note(&yard).unwrap();
    old.commit_count = None;
    siblings::write_note(&yard, &old).unwrap();
    assert_eq!(data(&owner)["with_commits"][0]["commits"], 1);
    assert_eq!(siblings::read_note(&yard).unwrap().commit_count, Some(1));
    // A previous Git read failed but the copy itself has not changed.
    let mut incomplete = siblings::read_note(&yard).unwrap();
    incomplete.extent = siblings::Extent::Unclear;
    siblings::write_note(&yard, &incomplete).unwrap();
    assert_eq!(data(&owner)["with_commits"][0]["commits"], 1);
    assert_eq!(
        siblings::read_note(&yard).unwrap().extent,
        siblings::Extent::Whole
    );
    fs::remove_file(file).unwrap();
    fs::rename(yard.copy_dir.join(".git"), yard.copy_dir.join("gone")).unwrap();
    let failed = data(&owner);
    let row = &failed["not_checked"][0];
    assert_eq!(row["yard"], "work", "{failed}");
    assert_eq!(row["reason"], "the offline look failed");
    assert!(row.get("commits").is_none());
    let text = works(owner.sandyard().args(["ls", "--waiting"]));
    assert!(
        text.contains("Not checked")
            && !text.contains("0 commits")
            && !text.contains("Nothing waits"),
        "{text}"
    );
    owner.nothing_is_left();
}

fn validator() -> jsonschema::Validator {
    let schema = serde_json::from_str(include_str!("../docs/schema/waiting.json")).unwrap();
    jsonschema::validator_for(&schema).unwrap()
}

#[test]
fn the_waiting_schema_keeps_unknown_counts_out() {
    let v = validator();
    let golden: Value =
        serde_json::from_str(include_str!("../docs/schema/waiting.golden.json")).unwrap();
    assert!(v.is_valid(&golden));
    for (group, key, value) in [
        ("not_checked", "commits", serde_json::json!(0)),
        ("with_commits", "commits", serde_json::json!(0)),
        ("uncommitted_only", "uncommitted", serde_json::json!(0)),
        ("with_commits", "output", serde_json::json!("log.output")),
    ] {
        let mut wrong = golden.clone();
        wrong[group][0][key] = value;
        assert!(!v.is_valid(&wrong));
    }
    let mut missing = golden;
    missing["not_checked"][0]
        .as_object_mut()
        .unwrap()
        .remove("reason");
    assert!(!v.is_valid(&missing));
}

// The test executable plays the launcher and offline role in these two tests.
// The installed program never reads any of these switches.
#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        #[cfg(debug_assertions)]
        if std::env::args_os()
            .nth(1)
            .is_some_and(|word| word == "ls" || word == "internal-offline")
        {
            let _ = sandyard::ls::WAITING_STEP.set(step);
        }
        failpoints::roles();
    }
    role
};

#[cfg(debug_assertions)]
fn step(at: &str) -> bool {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let base = std::env::home_dir().unwrap();
    let mode = fs::read_to_string(base.join("waiting-test")).unwrap_or_default();
    match (at, &*mode) {
        ("next", "three") => NEXT.fetch_add(1, Ordering::Relaxed) < 3,
        ("locked", "pause") => {
            fs::write(base.join("held"), "").unwrap();
            until("release the offline look", Duration::from_secs(20), || {
                base.join("release").exists()
            });
            true
        }
        ("write", "full") => {
            fs::write(base.join("tried"), "").unwrap();
            false
        }
        _ => true,
    }
}

#[cfg(debug_assertions)]
#[test]
fn a_killed_lists_stage_is_reaped_by_the_next_list_or_force_delete() {
    use std::os::unix::{fs::DirBuilderExt, process::ExitStatusExt};
    let Some(owner) = Owner::with_patience(120) else {
        return;
    };
    works(&mut run(&owner, "work", COMMIT));
    let reviews = owner.paths().reviews_dir;
    let mode = owner.base.join("waiting-test");
    let held = owner.base.join("held");
    for delete in [false, true] {
        let _ = fs::remove_file(note(&owner, "work"));
        let _ = fs::remove_file(&held);
        fs::write(&mode, "pause").unwrap();
        let mut list = owner
            .sandyard()
            .args(["ls", "--waiting"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        until("the look holds the lock", failpoints::GONE, || {
            held.exists()
        });
        let stage = reviews.join(format!(".waiting-{}-0", list.id()));
        let unit = format!("sandyard-offline-{}-0.service", list.id());
        let marker = stage.join("keep");
        fs::write(&marker, "still in use").unwrap();
        // A second list must leave the active stage alone.
        let busy = data(&owner);
        assert_eq!(busy["not_checked"][0]["yard"], "work", "{busy}");
        assert!(marker.is_file());
        list.kill().unwrap();
        assert_eq!(list.wait().unwrap().signal(), Some(libc::SIGKILL));
        until(
            "the service and its children are gone",
            failpoints::GONE,
            || helpers::owner::property(&unit, "LoadState") == "not-found",
        );
        assert!(marker.is_file());
        fs::write(&mode, "").unwrap();
        if delete {
            works(
                owner
                    .sandyard()
                    .args(["delete", "--force", "--yard", "work"]),
            );
        } else {
            // A different process has reused this number. Only the lock
            // on the folder, not the existence of that process, counts.
            let reused = reviews.join(format!(".waiting-{}-42", std::process::id()));
            fs::DirBuilder::new().mode(0o700).create(&reused).unwrap();
            let unrelated = reviews.join(".waiting-unrelated");
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&unrelated)
                .unwrap();
            one_waits(&owner);
            assert!(!reused.exists());
            assert!(unrelated.is_dir());
            fs::remove_dir(unrelated).unwrap();
        }
        assert!(!stage.exists());
    }
    owner.nothing_is_left();
}

#[cfg(debug_assertions)]
#[test]
fn a_start_waits_for_the_look_and_succeeds() {
    let Some(owner) = Owner::with_patience(120) else {
        return;
    };
    works(&mut run(&owner, "again", COMMIT));
    let file = note(&owner, "again");
    let _ = fs::remove_file(&file);
    let mode = owner.base.join("waiting-test");
    fs::write(&mode, "full").unwrap();
    let answer = data(&owner);
    assert_eq!(answer["with_commits"][0]["commits"], 1, "{answer}");
    assert!(owner.base.join("tried").exists() && !file.exists());

    fs::write(&mode, "pause").unwrap();
    let list = || {
        owner
            .sandyard()
            .args(["ls", "--waiting", "--json"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    let first = list();
    let held = owner.base.join("held");
    until("the offline role has the lock", failpoints::GONE, || {
        held.exists()
    });
    let mut start = run(&owner, "again", "echo new > later")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(350));
    assert!(start.try_wait().unwrap().is_none());
    fs::write(owner.base.join("release"), "").unwrap();
    let answer = first.wait_with_output().unwrap();
    assert!(answer.status.success(), "{answer:?}");
    let started = start.wait_with_output().unwrap();
    assert!(started.status.success(), "{started:?}");
    assert_eq!(
        owner
            .yards()
            .iter()
            .filter(|name| !name.starts_with('.'))
            .count(),
        1
    );

    // A second look never gets the release. The service must give up the
    // lock by itself. Its caller removes only the folder it made.
    for path in [held.clone(), owner.base.join("release"), file] {
        let _ = fs::remove_file(path);
    }
    let before = std::time::Instant::now();
    let timed = data(&owner);
    assert!(held.exists());
    // The service of the look has 4 seconds. The step that holds it would end only after 20.
    let took = before.elapsed();
    assert!(took < Duration::from_secs(12), "{took:?}");
    assert_eq!(timed["not_checked"][0]["yard"], "again", "{timed}");
    assert!(timed["not_checked"][0].get("commits").is_none());
    assert!(
        failpoints::names(&owner.paths().reviews_dir)
            .iter()
            .all(|name| !name.starts_with(".waiting-"))
    );
    drop(yards::try_lock_yard(&layout(&owner, "again").yard_dir).unwrap());
    owner.nothing_is_left();
}

#[cfg(debug_assertions)]
#[test]
fn after_three_of_ten_the_rest_are_not_checked() {
    let Some(owner) = Owner::with_patience(120) else {
        return;
    };
    let names = (0..10).map(|n| format!("copy-{n}")).collect::<Vec<_>>();
    for name in &names {
        works(&mut run(&owner, name, COMMIT));
        let file = note(&owner, name);
        let _ = fs::remove_file(&file);
        assert!(!file.exists());
    }
    let mode = owner.base.join("waiting-test");
    fs::write(&mode, "three").unwrap();
    let partial = data(&owner);
    assert_eq!(
        partial["with_commits"].as_array().unwrap().len(),
        3,
        "{partial}"
    );
    let unknown = partial["not_checked"].as_array().unwrap();
    assert_eq!(unknown.len(), 7);
    for (i, row) in unknown.iter().enumerate() {
        assert_eq!(row["yard"], names[i + 3]);
        assert_eq!(row["reason"], "the list ran out of time");
        assert!(row.get("commits").is_none());
    }
    fs::write(&mode, "").unwrap();
    let complete = data(&owner);
    assert_eq!(
        complete["with_commits"].as_array().unwrap().len(),
        10,
        "{complete}"
    );
    assert_eq!(complete["not_checked"], serde_json::json!([]));
    for name in &names {
        assert!(note(&owner, name).is_file());
    }
    assert_eq!(data(&owner), complete);
    owner.nothing_is_left();
}

#[test]
fn dash_yard_names_and_spaced_paths_replay_from_another_folder() {
    let Some(owner) = Owner::new() else { return };
    let shop = owner.base.join("my shop");
    fs::create_dir_all(&shop).unwrap();
    git(&shop, &["init", "-q", "-b", "main"]);
    git(&shop, &["config", "user.name", "Owner"]);
    git(&shop, &["config", "user.email", "owner@example.invalid"]);
    fs::write(shop.join("README"), "hello\n").unwrap();
    git(&shop, &["add", "README"]);
    git(&shop, &["commit", "-qm", "init"]);

    let elsewhere = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let bin = elsewhere.path().join("bin");
    fs::create_dir_all(&bin).unwrap();
    std::os::unix::fs::symlink(owner.sandyard().get_program(), bin.join("sandyard")).unwrap();
    let replay = |cmd: &str| {
        let base_cmd = owner.sandyard();
        let mut sh = Command::new("/bin/sh");
        sh.env_clear();
        for (k, v) in base_cmd.get_envs() {
            if let Some(v) = v {
                sh.env(k, v);
            }
        }
        sh.env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .current_dir(elsewhere.path())
            .stdin(Stdio::null())
            .args(["-c", cmd]);
        end(&mut sh)
    };
    let run_shop = |yard: &str, script: &str| {
        let mut cmd = owner.run(&[
            "--project",
            shop.to_str().unwrap(),
            &format!("--yard={yard}"),
            "--",
            "/bin/sh",
            "-ec",
            script,
        ]);
        works(&mut cmd);
    };

    // 1. Committed change -> `sandyard diff --project '...' --yard=-demo` replays from another folder.
    run_shop("-demo", COMMIT);
    let list = data(&owner);
    let diff_next = list["with_commits"][0]["next"].as_str().unwrap().to_owned();
    assert!(diff_next.contains("--yard=-demo"), "{diff_next}");
    assert!(!diff_next.contains("--yard -demo"), "{diff_next}");
    let text = works(owner.sandyard().args(["ls", "--waiting"]));
    assert!(text.contains(&diff_next), "{text}");
    let (code, out, err) = replay(&diff_next);
    assert_eq!(code, Some(0), "replaying {diff_next}: {out}{err}");

    // 2. Branch moved -> `sandyard run --resolve --project '...' --yard=-demo -- /bin/sh` replays.
    git(&shop, &["commit", "--allow-empty", "-qm", "owner moved"]);
    let list = data(&owner);
    let resolve_next = list["with_commits"][0]["next"].as_str().unwrap().to_owned();
    assert!(
        resolve_next.contains("--resolve") && resolve_next.contains("--yard=-demo"),
        "{resolve_next}"
    );
    let (code, out, err) = replay(&resolve_next);
    assert_eq!(code, Some(0), "replaying {resolve_next}: {out}{err}");

    // 3. Uncommitted-only change -> `sandyard run --project '...' --yard=-uncom -- /bin/sh` replays.
    run_shop("-uncom", "echo draft > draft");
    let list = data(&owner);
    let uncom_next = list["uncommitted_only"][0]["next"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(uncom_next.contains("--yard=-uncom"), "{uncom_next}");
    assert!(!uncom_next.contains("--yard -uncom"), "{uncom_next}");
    let (code, out, err) = replay(&uncom_next);
    assert_eq!(code, Some(0), "replaying {uncom_next}: {out}{err}");

    // The named target has not advanced, but a restart on feature would refuse.
    git(&shop, &["switch", "-q", "-c", "feature"]);
    let list = data(&owner);
    let row = &list["uncommitted_only"][0];
    assert_eq!(row["branch"], "main");
    assert_eq!(row["branch_moved"], false);
    assert_eq!(row["uncommitted"], 1);
    let next = row["next"].as_str().unwrap();
    assert!(
        next.starts_with("git -C ") && next.ends_with(&uncom_next),
        "{next}"
    );
    assert_eq!(git(&shop, &["branch", "--show-current"]).trim(), "feature");
    assert!(works(owner.sandyard().args(["ls", "--waiting"])).contains(next));
    let (code, out, err) = replay(next);
    assert_eq!(code, Some(0), "replaying {next}: {out}{err}");
    assert_eq!(git(&shop, &["branch", "--show-current"]).trim(), "main");

    // 4. Unchecked row with known worktree path -> `--yard=-uncom` formatted via `yard_option`.
    let shop_id = yards::identify_project(&shop).unwrap();
    let uncom_layout = yards::find_existing_yard(
        &owner.paths(),
        &shop_id,
        None,
        Some(&YardId::new("-uncom").unwrap()),
    )
    .unwrap();
    let _ = fs::remove_file(uncom_layout.copy_dir.with_extension("looked"));
    fs::rename(
        uncom_layout.copy_dir.join(".git"),
        uncom_layout.copy_dir.join("gone"),
    )
    .unwrap();
    let list = data(&owner);
    let unchk_next = list["not_checked"][0]["next"].as_str().unwrap().to_owned();
    assert!(unchk_next.contains("--yard=-uncom"), "{unchk_next}");
    assert!(!unchk_next.contains("--yard -uncom"), "{unchk_next}");
    let (code, _, err) = replay(&unchk_next);
    // The copy's `.git` is gone so `diff` refuses on Git, never on clap `--yard` parsing.
    assert_ne!(code, Some(2), "clap rejected {unchk_next}: {err}");
    assert!(!err.contains("unexpected argument"), "{err}");
    owner.nothing_is_left();
}

#[test]
fn interrupted_deletion_and_unreadable_tmp_match_ls_distinction() {
    use std::os::unix::fs::PermissionsExt;

    let Some(owner) = Owner::new() else { return };
    // Create both yards before renaming either to `.tmp-*`, because `sandyard run` reaps
    // unlocked `.tmp-*` leftovers before starting a new yard.
    works(&mut run(&owner, "gone", "true"));
    works(&mut run(&owner, "entered", "true"));
    let yards_dir = owner.paths().yards_dir;
    let tmp_gone = yards_dir.join(".tmp-gone");
    // Simulate a `delete --force` interrupted right after the rename, once locks have dropped.
    fs::rename(yards_dir.join("gone"), &tmp_gone).unwrap();

    // Also plant a first-start leftover whose command may have run (`entered` present).
    let tmp_entered = yards_dir.join(".tmp-entered");
    fs::rename(yards_dir.join("entered"), &tmp_entered).unwrap();
    fs::write(tmp_entered.join("entered"), "").unwrap();

    // And an unreadable / non-private `.tmp-bad` entry.
    let tmp_bad = yards_dir.join(".tmp-bad");
    fs::create_dir(&tmp_bad).unwrap();
    fs::set_permissions(&tmp_bad, fs::Permissions::from_mode(0o755)).unwrap();

    let ls_out = works(owner.sandyard().args(["ls", "--json"]));
    let ls_json: Value = serde_json::from_str(&ls_out).unwrap();
    let ls_reason = |name: &str| {
        ls_json["yards"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["yard"] == name)
            .unwrap()["reason"]
            .as_str()
            .unwrap()
            .to_owned()
    };

    let wait_json = data(&owner);
    let wait_text = works(owner.sandyard().args(["ls", "--waiting"]));
    let wait_reason = |name: &str| {
        wait_json["not_checked"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["yard"] == name)
            .unwrap()["reason"]
            .as_str()
            .unwrap()
            .to_owned()
    };

    let gone_ls = ls_reason("gone");
    let gone_wait = wait_reason("gone");
    assert_eq!(gone_wait, gone_ls);
    assert!(
        gone_wait.contains("or its deletion stopped half-way"),
        "{gone_wait}"
    );
    assert!(wait_text.contains(&gone_wait), "{wait_text}");

    let entered_ls = ls_reason("entered");
    let entered_wait = wait_reason("entered");
    assert_eq!(entered_wait, entered_ls);
    assert!(
        entered_wait.contains("command may have run"),
        "{entered_wait}"
    );

    let bad_wait = wait_reason("bad");
    assert_eq!(bad_wait, "could not read the yard or its record");

    fs::remove_dir_all(&tmp_gone).unwrap();
    fs::remove_dir_all(&tmp_entered).unwrap();
    fs::remove_dir_all(&tmp_bad).unwrap();
    owner.nothing_is_left();
}

#[test]
fn multi_worktree_waiting_uses_each_copys_own_run_end_and_output() {
    let Some(owner) = Owner::new() else { return };
    let project_a = owner.base.join("project");
    let project_b = owner.base.join("worktree-b");
    git(
        &project_a,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "side",
            project_b.to_str().unwrap(),
        ],
    );

    // 1. Leave a commit and saved task output in worktree A of yard `first`.
    let (code, task_a_out, task_a_err) = end(owner.sandyard().args([
        "task",
        "--memory",
        "512M",
        "--max-processes",
        "128",
        "--cpus",
        "1.5",
        "--time-limit",
        "120s",
        "--project",
        project_a.to_str().unwrap(),
        "--yard",
        "first",
        "--",
        "/bin/sh",
        "-ec",
        &format!("echo task-a-output; {COMMIT}"),
    ]));
    assert_eq!(code, Some(0), "{task_a_out}{task_a_err}");
    let task_a_json: Value = serde_json::from_str(&task_a_out).unwrap();
    let run_a = task_a_json["run"].as_str().unwrap().to_owned();
    let output_a = owner
        .paths()
        .run_log_path(&RunId::new(run_a.clone()).unwrap())
        .with_extension("output");
    assert!(
        output_a.is_file(),
        "expected task output at {}",
        output_a.display()
    );
    std::thread::sleep(std::time::Duration::from_millis(20));

    // 2. Leave a commit in a second yard `second` after A ended.
    works(&mut run(&owner, "second", COMMIT));
    std::thread::sleep(std::time::Duration::from_millis(20));

    // 3. Finish two successful no-op `sandyard task` runs (which save `.output` files) in
    // worktree B of `first`. After the second run, B's first run is no longer named by any copy
    // note or `stop.run`, yet its start log carries B's `worktree_id` so worktree A must keep
    // sorting before `second` with A's end time and A's `.output` link.
    let run_b_noop = |label: &str| {
        let (code, task_out, task_err) = end(owner.sandyard().args([
            "task",
            "--memory",
            "512M",
            "--max-processes",
            "128",
            "--cpus",
            "1.5",
            "--time-limit",
            "120s",
            "--project",
            project_b.to_str().unwrap(),
            "--yard",
            "first",
            "--",
            "/bin/sh",
            "-c",
            &format!("echo {label}"),
        ]));
        assert_eq!(code, Some(10), "{task_out}{task_err}");
        let task_json: Value = serde_json::from_str(&task_out).unwrap();
        let run_id = task_json["run"].as_str().unwrap().to_owned();
        let output = owner
            .paths()
            .run_log_path(&RunId::new(run_id.clone()).unwrap())
            .with_extension("output");
        assert!(
            output.is_file(),
            "expected task output at {}",
            output.display()
        );
        (run_id, output)
    };
    let (run_b, output_b) = run_b_noop("task-b-output-1");
    let check_a_kept = |other_runs: &[&str]| {
        let list = data(&owner);
        let rows = list["with_commits"].as_array().unwrap();
        assert_eq!(rows.len(), 2, "{list}");
        assert_eq!(rows[0]["yard"], "first", "{list}");
        assert_eq!(rows[1]["yard"], "second", "{list}");
        let end_a = rows[0]["ended_at"].as_str().unwrap();
        let end_second = rows[1]["ended_at"].as_str().unwrap();
        assert!(
            end_a < end_second,
            "expected A ({end_a}) before second ({end_second}): {list}"
        );
        assert_eq!(rows[0]["worktree"], project_a.to_str().unwrap());

        let text = works(owner.sandyard().args(["ls", "--waiting"]));
        assert!(
            text.contains(&run_a),
            "row for worktree A must keep A's task output ({run_a}):\n{text}"
        );
        for other in other_runs {
            assert!(
                !text.contains(other),
                "row for worktree A must not show worktree B's task output ({other}):\n{text}"
            );
        }
    };
    check_a_kept(&[&run_b]);
    let (run_b2, output_b2) = run_b_noop("task-b-output-2");
    check_a_kept(&[&run_b, &run_b2]);

    // 4. When copy A has no matching run (e.g. an older multi-copy note without `last_run`),
    // `ls --waiting` reports `ended_at: null` ("unknown" in text), sorts it after known ends,
    // and still never attaches B's `.output`.
    let layout_a = layout(&owner, "first");
    let mut meta_a = yards::read_copy_metadata(&layout_a.copy_meta_file).unwrap();
    meta_a.last_run = None;
    yards::write_copy_metadata(&layout_a.copy_meta_file, &meta_a).unwrap();

    let unknown_end = data(&owner);
    let rows = unknown_end["with_commits"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{unknown_end}");
    assert_eq!(rows[0]["yard"], "second", "{unknown_end}");
    assert_eq!(rows[1]["yard"], "first", "{unknown_end}");
    assert_eq!(rows[1]["ended_at"], Value::Null, "{unknown_end}");
    let text = works(owner.sandyard().args(["ls", "--waiting"]));
    assert!(text.contains("first  unknown  1 commit"), "{text}");
    assert!(!text.contains(&run_b), "{text}");

    // 5. Same for an unchecked row on copy A: `ended_at: null` and no B `.output`.
    let _ = fs::remove_file(layout_a.copy_dir.with_extension("looked"));
    fs::rename(
        layout_a.copy_dir.join(".git"),
        layout_a.copy_dir.join("gone"),
    )
    .unwrap();
    let unchecked_list = data(&owner);
    assert_eq!(
        unchecked_list["not_checked"][0]["yard"], "first",
        "{unchecked_list}"
    );
    assert_eq!(
        unchecked_list["not_checked"][0]["ended_at"],
        Value::Null,
        "{unchecked_list}"
    );
    let text = works(owner.sandyard().args(["ls", "--waiting"]));
    assert!(!text.contains(&run_b) && !text.contains(&run_b2), "{text}");

    // Clean up saved `.output` files before `owner.nothing_is_left()` (owner only expects jsonl logs).
    fs::remove_file(&output_a).unwrap();
    fs::remove_file(&output_b).unwrap();
    fs::remove_file(&output_b2).unwrap();
    owner.nothing_is_left();
}

#[test]
fn repeated_refusals_on_the_same_copy_keep_the_last_tasks_end_and_output() {
    let Some(owner) = Owner::new() else { return };
    let out = works(owner.sandyard().args([
        "task",
        "--memory",
        "512M",
        "--max-processes",
        "128",
        "--cpus",
        "1.5",
        "--time-limit",
        "120s",
        "--yard",
        "demo",
        "--",
        "/bin/sh",
        "-ec",
        &format!("echo saved; {COMMIT}"),
    ]));
    let task: Value = serde_json::from_str(&out).unwrap();
    let id = RunId::new(task["run"].as_str().unwrap()).unwrap();
    let output = owner.paths().run_log_path(&id).with_extension("output");
    assert!(output.is_file() && task["ended_at"].is_string(), "{task}");
    works(&mut run(&owner, "later", COMMIT));
    git(&owner.base.join("project"), &["switch", "-qc", "feature"]);
    let yard = fs::File::open(layout(&owner, "demo").yard_dir).unwrap();
    let mut last = id;
    for _ in 0..2 {
        let (code, _, err) = end(&mut run(&owner, "demo", "true"));
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
        assert!(err.contains("refused: unlanded-commits"), "{err}");
        let history = yards::history(&yard).unwrap();
        let refused = history.last_run().unwrap();
        assert_ne!(refused, &last);
        last = refused.clone();
        let list = data(&owner);
        let rows = &list["with_commits"];
        assert_eq!(rows[0]["yard"], "demo", "{list}");
        assert_eq!(rows[0]["ended_at"], task["ended_at"], "{list}");
        assert_eq!(rows[1]["yard"], "later", "{list}");
        let text = works(owner.sandyard().args(["ls", "--waiting"]));
        assert!(text.contains(output.to_str().unwrap()), "{text}");
    }
    owner.nothing_is_left();
}

#[test]
fn refused_start_in_linked_worktree_never_gives_legacy_copy_its_end_or_output() {
    use std::net::TcpListener;

    let Some(owner) = Owner::new() else { return };
    let project_a = owner.base.join("project");
    let project_b = owner.base.join("worktree-b");
    git(
        &project_a,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "side",
            project_b.to_str().unwrap(),
        ],
    );

    // 1. Leave an unlanded commit in `demo` (main worktree A) and omit `last_run` as in 0.5.
    works(&mut run(&owner, "demo", COMMIT));
    let demo_layout = layout(&owner, "demo");
    let mut demo_meta = yards::read_copy_metadata(&demo_layout.copy_meta_file).unwrap();
    demo_meta.last_run = None;
    yards::write_copy_metadata(&demo_layout.copy_meta_file, &demo_meta).unwrap();

    // 2. Leave work in another yard `known` so sorting against unknowns is verified.
    works(&mut run(&owner, "known", COMMIT));

    // 3. Refuse a start in linked worktree B on a busy port before B's copy is created.
    let busy = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = busy.local_addr().unwrap().port();
    let (code, _, err) = end(&mut owner.run(&[
        "--yard",
        "demo",
        "--project",
        project_b.to_str().unwrap(),
        "-p",
        &format!("{port}:3000"),
        "--",
        "/usr/bin/true",
    ]));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    drop(busy);

    // Plant an `.output` file beside the refused run's log to prove it never attaches to A.
    let stop = yards::history(&fs::File::open(&demo_layout.yard_dir).unwrap()).unwrap();
    let refused_run = stop.last_run().unwrap().clone();
    let refused_output = owner
        .paths()
        .run_log_path(&refused_run)
        .with_extension("output");
    fs::write(&refused_output, "refused-b-output").unwrap();

    let list = data(&owner);
    let rows = list["with_commits"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{list}");
    assert_eq!(rows[0]["yard"], "known", "{list}");
    assert_eq!(rows[1]["yard"], "demo", "{list}");
    assert_eq!(rows[1]["ended_at"], Value::Null, "{list}");
    let text = works(owner.sandyard().args(["ls", "--waiting"]));
    assert!(text.contains("demo  unknown  1 commit"), "{text}");
    assert!(!text.contains(refused_run.as_str()), "{text}");

    // Same for an unchecked row on A: `ended_at: null` and no `.output` from B's refused run.
    let _ = fs::remove_file(demo_layout.copy_dir.with_extension("looked"));
    fs::rename(
        demo_layout.copy_dir.join(".git"),
        demo_layout.copy_dir.join("gone"),
    )
    .unwrap();
    let unchecked_list = data(&owner);
    assert_eq!(
        unchecked_list["not_checked"][0]["yard"], "demo",
        "{unchecked_list}"
    );
    assert_eq!(
        unchecked_list["not_checked"][0]["ended_at"],
        Value::Null,
        "{unchecked_list}"
    );
    let text = works(owner.sandyard().args(["ls", "--waiting"]));
    assert!(!text.contains(refused_run.as_str()), "{text}");

    fs::remove_file(&refused_output).unwrap();
    owner.nothing_is_left();
}

#[test]
fn undo_keeps_latest_task_order_and_output_in_waiting_list() {
    let Some(owner) = Owner::new() else { return };

    let run_task = |yard: &str, script: &str| -> (String, PathBuf) {
        let (code, out, err) = end(owner.sandyard().args([
            "task",
            "--memory",
            "512M",
            "--max-processes",
            "128",
            "--cpus",
            "1.5",
            "--time-limit",
            "120s",
            "--yard",
            yard,
            "--",
            "/bin/sh",
            "-ec",
            script,
        ]));
        assert!(matches!(code, Some(0) | Some(10)), "{out}{err}");
        let json: Value = serde_json::from_str(&out).unwrap();
        let run_id = json["run"].as_str().unwrap().to_owned();
        let output = owner
            .paths()
            .run_log_path(&RunId::new(run_id.clone()).unwrap())
            .with_extension("output");
        assert!(
            output.is_file(),
            "expected task output at {}",
            output.display()
        );
        (run_id, output)
    };

    // 1. Task T1 commits work in `demo`, followed by a checkpoint.
    let (run_t1, output_t1) = run_task("demo", &format!("echo first; {COMMIT}"));
    works(owner.sandyard().args(["checkpoint", "--yard", "demo"]));
    std::thread::sleep(std::time::Duration::from_millis(20));

    // 2. Another yard `middle` finishes between T1 and T2.
    works(&mut run(&owner, "middle", COMMIT));
    std::thread::sleep(std::time::Duration::from_millis(20));

    // 3. Task T2 runs later in the same worktree of `demo`, keeping the commit in place.
    let (run_t2, output_t2) = run_task("demo", "echo second");

    // 4. Undo restores files to the checkpoint without rolling back run history.
    works(owner.sandyard().args(["undo", "--yard", "demo"]));

    let list = data(&owner);
    let rows = list["with_commits"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{list}");
    assert_eq!(rows[0]["yard"], "middle", "{list}");
    assert_eq!(rows[1]["yard"], "demo", "{list}");
    let end_middle = rows[0]["ended_at"].as_str().unwrap();
    let end_demo = rows[1]["ended_at"].as_str().unwrap();
    assert!(
        end_middle < end_demo,
        "expected middle ({end_middle}) before demo ({end_demo}): {list}"
    );

    let text = works(owner.sandyard().args(["ls", "--waiting"]));
    assert!(
        text.contains(&run_t2),
        "expected latest task output ({run_t2}):\n{text}"
    );
    assert!(
        !text.contains(&run_t1),
        "must not roll back to checkpoint task output ({run_t1}):\n{text}"
    );

    fs::remove_file(&output_t1).unwrap();
    fs::remove_file(&output_t2).unwrap();
    owner.nothing_is_left();
}

#[test]
fn undo_with_missing_current_last_run_keeps_waiting_order_unknown() {
    let Some(owner) = Owner::new() else { return };

    let run_task = |yard: &str, script: &str| -> (String, PathBuf) {
        let (code, out, err) = end(owner.sandyard().args([
            "task",
            "--memory",
            "512M",
            "--max-processes",
            "128",
            "--cpus",
            "1.5",
            "--time-limit",
            "120s",
            "--yard",
            yard,
            "--",
            "/bin/sh",
            "-ec",
            script,
        ]));
        assert!(matches!(code, Some(0) | Some(10)), "{out}{err}");
        let json: Value = serde_json::from_str(&out).unwrap();
        let run_id = json["run"].as_str().unwrap().to_owned();
        let output = owner
            .paths()
            .run_log_path(&RunId::new(run_id.clone()).unwrap())
            .with_extension("output");
        assert!(
            output.is_file(),
            "expected task output at {}",
            output.display()
        );
        (run_id, output)
    };

    // 1. Task T1 commits work in `demo`, followed by a checkpoint.
    let (run_t1, output_t1) = run_task("demo", &format!("echo first; {COMMIT}"));
    works(owner.sandyard().args(["checkpoint", "--yard", "demo"]));
    std::thread::sleep(std::time::Duration::from_millis(20));

    // 2. Another yard `middle` finishes between T1 and T2.
    works(&mut run(&owner, "middle", COMMIT));
    std::thread::sleep(std::time::Duration::from_millis(20));

    // 3. Task T2 runs later in `demo`, then `demo`'s copy loses its `last_run` (e.g., an
    // interrupted branch-change copy replacement before `note_copy` recorded the new run).
    let (run_t2, output_t2) = run_task("demo", "echo second");
    let demo_layout = layout(&owner, "demo");
    let mut demo_meta = yards::read_copy_metadata(&demo_layout.copy_meta_file).unwrap();
    demo_meta.last_run = None;
    yards::write_copy_metadata(&demo_layout.copy_meta_file, &demo_meta).unwrap();

    // 4. Undo must carry the empty `current.last_run` through and never revive T1's old end/output.
    works(owner.sandyard().args(["undo", "--yard", "demo"]));

    let list = data(&owner);
    let rows = list["with_commits"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{list}");
    assert_eq!(rows[0]["yard"], "middle", "{list}");
    assert!(rows[0]["ended_at"].is_string(), "{list}");
    assert_eq!(rows[1]["yard"], "demo", "{list}");
    assert!(
        rows[1]["ended_at"].is_null(),
        "undo must keep ended_at null when current copy had no last_run: {list}"
    );

    let text = works(owner.sandyard().args(["ls", "--waiting"]));
    assert!(
        !text.contains(&run_t1),
        "must not revive checkpoint task output ({run_t1}):\n{text}"
    );
    assert!(
        !text.contains(&run_t2),
        "must not guess unattributed task output ({run_t2}):\n{text}"
    );

    fs::remove_file(&output_t1).unwrap();
    fs::remove_file(&output_t2).unwrap();
    owner.nothing_is_left();
}
