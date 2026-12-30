//! Commands printed for the owner after the yard or its review has changed.

mod helpers;

use helpers::failpoints::git;
use helpers::owner::{Owner, end};
use sandyard::types::REFUSAL_EXIT_CODE;
use std::fs;
use std::process::Command;

fn success(command: &mut Command) -> String {
    let (code, out, err) = end(command);
    assert_eq!(code, Some(0), "{out}{err}");
    out
}

fn refused(command: &mut Command, why: &str) {
    let (code, out, err) = end(command);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
    assert!(err.contains(why), "{err}");
}

#[test]
fn the_pixi_command_names_its_yard_without_the_host_project_path() {
    let Some(owner) = Owner::new() else { return };
    success(&mut owner.run(&["--yard", "other", "--", "/bin/true"]));
    let project = owner.base.join("project");
    let out = success(&mut owner.run(&[
        "--project",
        project.to_str().unwrap(),
        "--yard=-tools",
        "--",
        "/bin/cat",
        "/run/sandyard/yard.json",
    ]));
    let guide: serde_json::Value = serde_json::from_str(&out).unwrap();
    let command = guide["pixi"].as_str().unwrap().split('`').nth(1).unwrap();
    assert_eq!(command, "sandyard allow conda.anaconda.org --yard=-tools");
    success(owner.sandyard().args(command.split_whitespace().skip(1)));
    owner.nothing_is_left();
}

#[test]
fn an_older_checkpoint_does_not_mean_the_commit_is_missing() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let commit = |script| success(&mut owner.run(&["--yard", "work", "--", "sh", "-ec", script]));
    commit("echo a > a; git add a; git commit -qm first");
    success(owner.sandyard().arg("checkpoint"));
    commit("echo b > b; git add b; git commit -qm second");
    success(owner.sandyard().arg("diff"));
    success(owner.sandyard().arg("land"));
    let first = git(&project, &["rev-parse", "HEAD^"]);
    success(owner.sandyard().arg("undo"));
    success(&mut owner.run(&["--yard", "other", "--", "/usr/bin/true"]));

    assert!(
        git(&project, &["log", "--format=%H"])
            .lines()
            .any(|id| id == first.trim())
    );
    let prune = success(owner.sandyard().arg("prune"));
    let (code, out, err) = end(owner
        .sandyard()
        .args(["delete", "--dry-run", "--yard", "work"]));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
    assert!(err.contains("refused: unlanded-commits"), "{err}");
    for text in [&prune, &err] {
        assert!(text.contains("1 checkpoint"), "{text}");
        assert!(text.contains("1 commit since the saved base"), "{text}");
        assert!(!text.contains("nowhere else"), "{text}");
    }
    assert!(!err.contains("sandyard result"), "{err}");
    assert!(err.contains("start the yard again"), "{err}");
    assert!(err.contains("may already be on your branch"), "{err}");
    refused(
        owner.sandyard().args(["delete", "--yard", "work"]),
        "refused: unlanded-commits",
    );
    commit("true");
    let (_, _, err) = end(owner
        .sandyard()
        .args(["delete", "--dry-run", "--yard", "work"]));
    assert!(err.contains("refused: uncommitted-work"), "{err}");
    assert!(err.contains("checkpoint"), "{err}");
    assert!(!err.contains("1 commit since the saved base"), "{err}");
    owner.nothing_is_left();
}

#[test]
fn deletion_points_to_the_older_copy_even_after_a_run_in_another_worktree() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let other = owner.base.join("other tree");
    git(
        &project,
        &["worktree", "add", "-qb", "side", other.to_str().unwrap()],
    );
    success(&mut owner.run(&[
        "--yard",
        "work",
        "--",
        "sh",
        "-ec",
        "echo change > first; git add first; git commit -qm first",
    ]));
    success(
        owner
            .run(&["--yard", "work", "--", "true"])
            .current_dir(&other),
    );
    success(&mut owner.run(&["--yard", "another", "--", "true"]));
    let (code, _, err) =
        end(owner
            .sandyard()
            .current_dir(&other)
            .args(["delete", "--dry-run", "--yard", "work"]));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(err.contains("refused: unlanded-commits"), "{err}");
    assert!(err.contains(project.to_str().unwrap()), "{err}");
    assert!(err.contains("`sandyard diff --yard work`"), "{err}");
    assert!(!err.contains("sandyard result"), "{err}");
    let diff = success(owner.sandyard().args(["diff", "--yard", "work"]));
    assert!(diff.contains("first"), "{diff}");
    owner.nothing_is_left();
}

#[test]
fn deletion_points_out_work_on_a_side_branch() {
    let Some(owner) = Owner::new() else { return };
    let script = "git checkout -qb feature; echo change > first; git add first; git commit -qm first; git checkout main";
    success(&mut owner.run(&["--yard", "work", "--", "sh", "-ec", script]));
    let (code, _, err) = end(owner.sandyard().args(["delete", "--dry-run"]));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(err.contains("refused: unlanded-commits"), "{err}");
    assert!(err.contains("\"feature\" (1)"), "{err}");
    assert!(!err.contains("sandyard result"), "{err}");
    assert!(err.contains("ask the agent"), "{err}");
    assert!(err.contains("`sandyard diff`"), "{err}");
    let diff = success(owner.sandyard().arg("diff"));
    assert!(diff.contains("\"feature\" (1 commit)"), "{diff}");
    owner.nothing_is_left();
}

#[test]
fn a_review_in_another_worktree_can_replace_the_first() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let other = owner.base.join("other tree");
    git(
        &project,
        &["worktree", "add", "-qb", "side", other.to_str().unwrap()],
    );
    for (dir, script) in [
        (&project, "echo a > a; git add a; git commit -qm first"),
        (&other, "echo b > b; git add b; git commit -qm second"),
    ] {
        success(
            owner
                .run(&["--yard", "work", "--", "sh", "-ec", script])
                .current_dir(dir),
        );
        success(owner.sandyard().arg("diff").current_dir(dir));
    }
    success(&mut owner.run(&["--yard", "other", "--", "/usr/bin/true"]));
    let (code, out, err) = end(owner.sandyard().args(["land", "--yard", "work"]));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
    assert!(err.contains("refused: unreviewed-commit"), "{err}");
    assert!(err.contains("another worktree"), "{err}");
    assert!(err.contains("`sandyard diff --yard work`"), "{err}");
    assert!(!project.join("a").exists());
    success(owner.sandyard().args(["diff", "--yard", "work"]));
    success(owner.sandyard().args(["land", "--yard", "work"]));
    assert!(project.join("a").exists());
    assert!(!project.join("b").exists());
    owner.nothing_is_left();
}

#[test]
fn saved_commands_after_the_same_project_uses_a_name_again() {
    let Some(owner) = Owner::new() else { return };
    let run = |script: &str| {
        let mut command = owner.run(&["--yard", "here", "--", "sh", "-ec", script]);
        success(&mut command);
        owner.nothing_is_left();
    };
    let command = |words: &[&str]| {
        let mut command = owner.sandyard();
        command.args(words).args(["--yard", "here"]);
        command
    };
    let undo = || command(&["undo", "--checkpoint", "000002"]);
    let branch_undo = || command(&["undo", "--checkpoint", "000003"]);
    let land = || command(&["land"]);
    let delete = |yard: &str| {
        let mut command = owner.sandyard();
        success(command.args(["delete", "--force", "--yard", yard]));
        assert!(!owner.paths().yards_dir.join(yard).exists());
    };
    let previous = "echo old > item && git add item && git commit -qm old";
    // With two yards the advice must include the name. Keep it explicit even after reuse.
    success(&mut owner.run(&["--yard", "other", "--", "/bin/true"]));
    owner.nothing_is_left();
    run("true");
    success(&mut command(&["checkpoint"]));
    run(previous);
    let said = success(&mut command(&["undo"]));
    assert!(said.contains("`sandyard land --yard here`"), "{said}");
    assert!(
        said.contains("`sandyard undo --checkpoint 000002 --yard here`"),
        "{said}"
    );
    // An automatic save must name its own number too, even alongside an ordinary checkpoint.
    let project = owner.base.join("project");
    run("mkdir plans");
    git(&project, &["switch", "-qc", "other-branch"]);
    let (code, out, err) = end(&mut owner.run(&["--yard", "here", "--", "/bin/true"]));
    assert_eq!(code, Some(0), "{out}{err}");
    owner.nothing_is_left();
    let way = "run `git switch --no-overwrite-ignore main` and then `sandyard undo --checkpoint 000003 --yard here`.";
    assert!(err.contains(way), "{err}");
    git(&project, &["switch", "-q", "main"]);
    // Leave the old yard with a review and both numbered copies.
    run(previous);
    success(&mut command(&["diff"]));
    delete("here");

    let item = owner.base.join("project/item");
    run("echo new > item && git add item && git commit -qm new");
    refused(&mut undo(), "has no checkpoint 000002 for this worktree");
    refused(
        &mut branch_undo(),
        "has no checkpoint 000003 for this worktree",
    );
    refused(&mut land(), "refused: unreviewed-commit");
    assert!(!item.exists());

    // The last number above the yards survived deletion. Neither old number is reused.
    for id in ["000004", "000005"] {
        let saved = success(&mut command(&["checkpoint"]));
        let expected = format!("Saved checkpoint {id}");
        assert!(saved.contains(&expected), "{saved}");
    }
    run("echo later > item && git commit -qam later");
    refused(&mut undo(), "has no checkpoint 000002 for this worktree");
    refused(
        &mut branch_undo(),
        "has no checkpoint 000003 for this worktree",
    );
    // Only an explicit choice to undo without a number takes the new yard's latest checkpoint.
    success(&mut command(&["diff"]));
    let current = success(&mut command(&["undo"]));
    assert!(current.contains("Restored checkpoint 000005"), "{current}");
    refused(&mut land(), "refused: unreviewed-commit");
    assert!(!item.exists());

    // A fresh review permits the old command to land exactly the new yard's restored tip.
    success(&mut command(&["diff"]));
    success(&mut land());
    assert_eq!(fs::read_to_string(item).unwrap(), "new\n");
    delete("here");
    delete("other");
    owner.nothing_is_left();
}
