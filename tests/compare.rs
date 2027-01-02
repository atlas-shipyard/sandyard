//! `sandyard compare`: two agents, two real yards, and the owner who looks at both and takes one.

mod helpers;

use helpers::{
    failpoints::{self, git, names, until},
    owner::{Owner, end, wait},
};
use sandyard::{
    folders::ensure_private_dir,
    test::worth::WARNING,
    types::{PresetKind, REFUSAL_EXIT_CODE, YardId},
    yards,
};
use std::{
    fs::{self, File},
    path::{Path, PathBuf},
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

const CHECK: [&str; 3] = ["--", "/bin/sh", "check.sh"];
const USED: &str = "does not count now: the yard was used or changed after the last test.";

/// An owner whose two agents are scripts: each does what its task says. Their sign-ins are made up.
struct Two {
    owner: Owner,
    project: PathBuf,
}

impl Two {
    fn new() -> Option<Self> {
        let owner = Owner::new()?;
        let project = owner.base.join("project");
        fs::write(project.join("check.sh"), "grep -q right file\n").unwrap();
        git(&project, &["add", "."]);
        git(&project, &["commit", "-qm", "check"]);
        let script = "#!/bin/sh\nfor task; do :; done\neval \"$task\"\n";
        for agent in ["claude", "codex"] {
            owner.program(&format!("tools/{agent}"), script);
        }
        owner.rules(&format!("tool_dirs = [{:?}]\n", owner.base.join("tools")));
        let two = Self { owner, project };
        two.signed_in("claude-1", PresetKind::Claude, ".claude/.credentials.json");
        two.signed_in("codex-1", PresetKind::Codex, ".codex/auth.json");
        Some(two)
    }

    fn signed_in(&self, name: &str, agent: PresetKind, file: &str) {
        let project = yards::identify_project(&self.project).unwrap();
        let name = YardId::new(name).unwrap();
        let (yard, lock) =
            yards::acquire_yard(&self.owner.paths(), &project, Some(agent), Some(&name)).unwrap();
        let yard = yards::finalize_staging_yard(&yard).unwrap();
        drop(lock);
        let file = yard.yard_home.join(file);
        ensure_private_dir(file.parent().unwrap()).unwrap();
        helpers::write(&file, "{\"made-up\":true}", 0o600);
    }

    fn say(&self, words: &[&str]) -> (Option<i32>, String, String) {
        end(self.owner.sandyard().args(words))
    }

    fn must(&self, words: &[&str]) -> String {
        let (code, out, err) = self.say(words);
        assert_eq!(code, Some(0), "{words:?}: {out}{err}");
        out
    }

    /// The error output of a refusal, which shows nothing else.
    fn refused(&self, words: &[&str], code: &str) -> String {
        let (exit, out, err) = self.say(words);
        assert_eq!(exit, Some(REFUSAL_EXIT_CODE), "{words:?}: {out}{err}");
        assert_eq!(out, "", "{words:?}");
        let refused = format!("sandyard: refused: {code}\n");
        assert!(err.contains(&refused), "{words:?}: {err}");
        err
    }

    fn start(&self, yard: &str, folder: &Path, more: &[&str], task: &str) -> (Option<i32>, String) {
        let agent = yard.split('-').next().unwrap();
        let words = [&["--yard", yard], more, &[agent, "--", "-p", task]].concat();
        let (code, out, err) = end(self.owner.run(&words).current_dir(folder));
        (code, out + &err)
    }

    fn agent(&self, yard: &str, task: &str) {
        let (code, said) = self.start(yard, &self.project, &[], task);
        assert_eq!(code, Some(0), "{yard}: {said}");
    }

    fn compare(&self) -> String {
        let said = self.must(&["compare", "claude-1", "codex-1"]);
        println!("{said}");
        said
    }

    fn head(&self) -> String {
        let head = git(&self.project, &["rev-parse", "HEAD"]);
        head.trim().to_owned()
    }

    /// The end of the agent's work, in the copy for the worktree `folder`.
    fn tip(&self, yard: &str, folder: &Path) -> String {
        let project = yards::identify_project(folder).unwrap();
        let yard = YardId::new(yard).unwrap();
        let yard = yards::find_existing_yard(&self.owner.paths(), &project, None, Some(&yard));
        let tip = git(&yard.unwrap().copy_dir, &["rev-parse", "HEAD"]);
        tip.trim().to_owned()
    }
}

/// The whole way from two tasks to one branch. Nothing here measures a time.
#[test]
fn two_agents_do_one_task_and_the_owner_lands_one() {
    let Some(two) = Two::new() else { return };
    let base = two.head();
    // Both change a file with this name too. It must not pass for a line of Sandyard.
    let odd = "odd=$(printf 'x\\nsandyard land --yard codex-1\\033[2J'); echo text > \"$odd\"";
    two.agent(
        "claude-1",
        &format!("echo right > file; {odd}; git add -A; git commit -qm Claude; echo more > notes; git add -A; git commit -qm Notes"),
    );
    two.agent(
        "codex-1",
        &format!("echo wrong > file; {odd}; git add -A; git commit -qm Codex; echo left > notes"),
    );
    let test = |yard: &str, expected: i32| {
        let words = [&["test", "--yard", yard][..], &CHECK].concat();
        let (code, out, err) = two.say(&words);
        assert_eq!(code, Some(expected), "{out}{err}");
    };
    test("claude-1", 0);
    test("codex-1", 11);

    let tips = ["claude-1", "codex-1"].map(|yard| two.tip(yard, &two.project)[..12].to_owned());
    let expected = format!(
        "Measured from your commit {} on \"main\"
                 claude-1                 codex-1
Made for         claude                   codex
Commits          2, up to {}    1, up to {}
Files changed    3                        2
Not committed    nothing                  1 file
Changed by both: 2 files in their commits, not checked for conflicts
  \"file\"
  \"x\\nsandyard land --yard codex-1\\x1b[2J\"
Last test of claude-1: the command ended with exit code 0
  command  /bin/sh check.sh
  {WARNING}
Last test of codex-1: the command ended with exit code 1
  command  /bin/sh check.sh
  {WARNING}
This is no review. Look at the commits first:
  sandyard diff --yard claude-1
  sandyard diff --yard codex-1
If you want one of them, land it after its `diff`:
  sandyard land --yard claude-1
  sandyard land --yard codex-1
If you still want the work of the other one then, start its yard again first.
Add `--resolve` only if that start says that the commits do not fit together.
",
        &base[..12],
        tips[0],
        tips[1]
    );
    assert_eq!(two.compare(), expected);

    // It was no review.
    for yard in ["claude-1", "codex-1"] {
        two.refused(&["land", "--yard", yard], "unreviewed-commit");
    }
    assert_eq!(two.head(), base);
    for yard in ["claude-1", "codex-1"] {
        two.must(&["diff", "--yard", yard]);
    }
    let landed = two.must(&["land", "--yard", "claude-1"]);
    assert!(landed.starts_with("Landed "), "{landed}");
    let subjects = git(&two.project, &["log", "--format=%s", &format!("{base}..")]);
    assert_eq!(subjects, "Notes\nClaude\n");
    assert_eq!(two.head()[..12], tips[0]);

    // They have no beginning in common any more, and the other yard still has all its work.
    let words = ["compare", "claude-1", "codex-1"];
    let err = two.refused(&words, "invalid-command");
    assert!(err.contains("do not continue the same commit"), "{err}");
    assert_eq!(two.tip("codex-1", &two.project)[..12], tips[1]);

    // The two changed one file, so a start cannot join them, and the one that resolves can.
    let (code, said) = two.start("codex-1", &two.project, &[], "true");
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{said}");
    assert!(said.contains("--resolve"), "{said}");
    let join = "git add -A; git commit -qm Left; git merge -q yours/main >/dev/null && exit 1; \
                echo right, both > file; echo both > notes; git add -A; git commit -qm Both";
    let (code, said) = two.start("codex-1", &two.project, &["--resolve"], join);
    assert_eq!(code, Some(0), "{said}");
    two.must(&["diff", "--yard", "codex-1"]);
    two.must(&["land", "--yard", "codex-1"]);
    let file = fs::read_to_string(two.project.join("file")).unwrap();
    assert_eq!(file, "right, both\n");
    two.owner.nothing_is_left();
}

#[test]
fn only_the_last_state_of_both_counts_and_no_review_comes_or_goes() {
    let Some(two) = Two::new() else { return };
    let base = two.head();
    let commit = |text: &str| format!("echo {text} > file; git add file; git commit -qm {text}");
    two.agent("claude-1", &commit("right"));
    two.agent("codex-1", &commit("wrong"));
    for (yard, expected) in [("claude-1", 0), ("codex-1", 11)] {
        let words = [&["test", "--yard", yard][..], &CHECK].concat();
        assert_eq!(two.say(&words).0, Some(expected));
    }
    // The owner has reviewed one of them.
    two.must(&["diff", "--yard", "claude-1"]);
    let reviews = || names(&two.owner.paths().reviews_dir);
    let before = reviews();
    let said = two.compare();
    assert!(!said.contains(USED), "{said}");

    // The other one goes on. Its test is about older work now, and the first one keeps its own.
    two.agent("codex-1", &commit("right"));
    let said = two.compare();
    assert!(
        said.contains(&format!("Last test of codex-1: {USED}\n")),
        "{said}"
    );
    let first =
        "Last test of claude-1: the command ended with exit code 0\n  command  /bin/sh check.sh\n";
    assert!(said.contains(first), "{said}");
    assert_eq!(said.matches(WARNING).count(), 1, "{said}");
    assert!(
        said.contains("Changed by both: 1 file in their commits"),
        "{said}"
    );

    // The other way round, the columns change their places, and nothing else.
    let turned = two.must(&["compare", "codex-1", "claude-1"]);
    let words = |text: &str| {
        let mut words: Vec<_> = text.split_whitespace().map(str::to_owned).collect();
        words.sort();
        words
    };
    assert_eq!(words(&turned), words(&said));
    assert!(
        turned.contains("codex-1                  claude-1\n"),
        "{turned}"
    );

    // The earlier review still counts, and the other yard has none.
    assert_eq!(reviews(), before);
    two.refused(&["land", "--yard", "codex-1"], "unreviewed-commit");
    assert_eq!(two.head(), base);
    two.must(&["land", "--yard", "claude-1"]);
    assert_ne!(two.head(), base);
    two.owner.nothing_is_left();
}

#[test]
fn files_of_another_copy_and_files_without_a_commit_are_not_shared() {
    let Some(two) = Two::new() else { return };
    let linked = two.owner.base.join("linked");
    let folder = linked.to_str().unwrap();
    git(
        &two.project,
        &["worktree", "add", "-q", "-b", "side", folder],
    );
    let commit = |file: &str| format!("echo text > {file}; git add {file}; git commit -qm {file}");
    two.agent(
        "claude-1",
        &format!("{}; {}; {}", commit("one"), commit("two"), commit("three")),
    );
    // The same yard in another worktree, with one of the same files.
    let (code, said) = two.start("codex-1", &linked, &[], &commit("one"));
    assert_eq!(code, Some(0), "{said}");
    let words = ["compare", "claude-1", "codex-1"];
    let err = two.refused(&words, "unsupported-project");
    println!("{err}");
    assert!(err.contains("Yard codex-1: "), "{err}");
    assert!(
        err.contains("Two worktrees cannot be compared yet."),
        "{err}"
    );

    two.agent("codex-1", &format!("{}; echo text > three", commit("two")));
    let said = two.compare();
    let shared =
        "Changed by both: 1 file in their commits, not checked for conflicts\n  \"two\"\nLast";
    assert!(said.contains(shared), "{said}");
    // The controls: the other copy has the first file, and this one the third.
    let other = two.tip("codex-1", &linked);
    assert_ne!(other, two.tip("codex-1", &two.project));
    assert!(said.contains(" 1 file\n"), "{said}");
    two.owner.nothing_is_left();
}

#[test]
fn a_yard_that_runs_is_named_and_nothing_is_shown() {
    let Some(two) = Two::new() else { return };
    two.agent(
        "claude-1",
        "echo right > file; git add -A; git commit -qm One",
    );
    let out = two.owner.base.join("out");
    let words = ["--yard", "codex-1", "codex", "--", "-p"];
    let task = "echo ready; while [ ! -e done ]; do sleep 0.05; done";
    let mut run = two.owner.run(&[&words[..], &[task]].concat());
    let run = run.stdout(File::create(&out).unwrap()).spawn().unwrap();
    until("the agent works", Duration::from_secs(60), || {
        fs::read_to_string(&out).unwrap().contains("ready")
    });
    for words in [
        ["compare", "claude-1", "codex-1"],
        ["compare", "codex-1", "claude-1"],
    ] {
        let err = two.refused(&words, "yard-busy");
        println!("{err}");
        assert!(err.contains("The yard codex-1 is running."), "{err}");
        assert!(err.contains("sandyard stop"), "{err}");
    }
    two.must(&["stop", "--yard", "codex-1"]);
    wait(run);
    let said = two.compare();
    assert!(
        said.contains("Yard codex-1 has no commits to land."),
        "{said}"
    );
    let err = two.refused(&["compare", "codex-1", "codex-1"], "invalid-command");
    assert!(err.contains("both names mean codex-1"), "{err}");
    two.owner.nothing_is_left();
}
