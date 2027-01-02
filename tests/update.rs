//! Whole runs after the owner has made new commits: they come into the agent's copy, and whatever
//! stops that loses nothing. A shell script takes the place of the agent.

mod helpers;

use helpers::{
    failpoints::{GONE, Lab, Run, git, names, roles},
    hang_git::hang_git_asking,
    owner::{self, Owner, end, property, unit},
    queue::without_wait,
    terminal::Window,
};
use sandyard::{
    copy::create_initial_copy,
    project_settings::{Approval, SETTINGS_FILE_NAME},
    supervisor::Step,
    types::*,
    update::update_copy,
    wall::protected_paths_for_run,
    yards::{self, read_copy_metadata},
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    os::unix::process::CommandExt,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, PermissionsExt, symlink},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        roles();
    }
    role
};

// ------------------------------------------------------------------ what every test needs

/// The folder and the note of the only copy in a yard, and nothing unfinished beside them.
fn copy(lab: &Lab) -> PathBuf {
    let yard = lab.paths().yards_dir.join("yard-1");
    let found: Vec<_> = names(&yard)
        .into_iter()
        .filter(|name| name.starts_with("copy-"))
        .filter(|name| !name.ends_with(".admitted") && !name.ends_with(".looked"))
        .collect();
    assert_eq!(found.len(), 2, "{found:?}");
    assert_eq!(found[1], format!("{}.json", found[0]));
    yard.join(&found[0])
}

fn note(lab: &Lab) -> CopyMetadata {
    read_copy_metadata(&copy(lab).with_extension("json")).unwrap()
}

fn project(lab: &Lab) -> PathBuf {
    lab.base.join("project")
}

fn head(dir: &Path) -> String {
    git(dir, &["rev-parse", "HEAD"]).trim().to_owned()
}

/// The owner approves the settings as they are now. Without this, every start refuses them.
fn approve(lab: &Lab) {
    owner::approve(lab, &project(lab), Approval::File);
}

/// A new commit of the owner with this content. Settings are approved too.
fn commit(lab: &Lab, name: &str, text: &str) -> String {
    let project = project(lab);
    let path = project.join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
    git(&project, &["add", "--", name]);
    git(&project, &["commit", "-qm", &format!("The owner's {name}")]);
    if name == SETTINGS_FILE_NAME {
        approve(lab);
    }
    head(&project)
}

/// One run of the agent. Returns what it wrote, and what the owner heard.
fn agent(owner: &Owner, script: &str) -> (String, String) {
    let (code, out, err) = end(&mut owner.script(&format!("set -e\n{script}")));
    assert_eq!(code, Some(0), "{script}: {out}{err}");
    owner.nothing_is_left();
    (out, err)
}

/// The same with `--resolve`: the agent has the owner's commits only as a branch.
fn resolve(owner: &Owner, script: &str) -> (String, String) {
    let script = format!("set -e\n{script}");
    let words = ["--resolve", "--", "/bin/sh", "-c", &script];
    let (code, out, err) = end(&mut owner.run(&words));
    println!("{err}\n");
    assert_eq!(code, Some(0), "{script}: {out}{err}");
    owner.nothing_is_left();
    (out, err)
}

/// What the agent does in its copy, done from outside. A test whose next step is another start needs no
/// start for this one. Returns the output.
fn work(owner: &Owner, script: &str) -> String {
    let out = Command::new("/bin/sh")
        .args(["-c", &format!("set -e\n{script}")])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", owner.base.join("no-home"))
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .envs(helpers::git::NO_AUTO_MAINTENANCE_ENV)
        .current_dir(copy(owner))
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{script}: {err}");
    String::from_utf8(out.stdout).unwrap()
}

/// The yard and the project as they are now, for several cases that begin with the same state.
struct Saved(String);

impl Saved {
    fn new(owner: &Owner) -> Self {
        let yard = owner.paths().yards_dir.join("yard-1");
        Self::duplicate(&yard, &owner.base.join("saved"));
        Self(head(&project(owner)))
    }

    fn bring_back(&self, owner: &Owner) {
        let yard = owner.paths().yards_dir.join("yard-1");
        fs::remove_dir_all(&yard).unwrap();
        // As if the yard had never taken a number, so that the same numbers come in each round.
        let above = owner.paths().yards_dir.parent().unwrap().to_owned();
        let all = above.join(".checkpoint-number");
        let _ = fs::remove_file(all);
        Self::duplicate(&owner.base.join("saved"), &yard);
        git(&project(owner), &["reset", "-q", "--hard", &self.0]);
    }

    fn duplicate(from: &Path, to: &Path) {
        let done = Command::new("/usr/bin/cp")
            .arg("-a")
            .args([from, to])
            .status();
        assert!(done.unwrap().success());
    }
}

const AS_A_BRANCH: &str = "Your commits are in its copy as the branch `yours/main`, and nothing is \
                           merged.\nAsk the agent to commit what it has changed, and to merge \
                           `yours/main` into its own branch. Then `sandyard diff` shows its work \
                           again.\n";

/// A run that must not start. The copy is exactly as before, to the last byte and link.
fn refused(owner: &Owner, code: &str) -> String {
    let before = (content(&copy(owner)), note(owner), head(&project(owner)));
    let (exit, out, err) = end(&mut owner.script("echo started"));
    println!("{err}\n");
    assert_eq!(exit, Some(REFUSAL_EXIT_CODE), "{err}");
    assert_eq!(out, "");
    assert!(err.contains(&format!("refused: {code}\n")), "{err}");
    let after = (content(&copy(owner)), note(owner), head(&project(owner)));
    assert_eq!(before, after);
    owner.nothing_is_left();
    err
}

/// Everything below a folder: kind, rights and content, without following a link.
fn content(dir: &Path) -> BTreeMap<PathBuf, (u32, Vec<u8>)> {
    let mut all = BTreeMap::new();
    let mut open = vec![dir.to_owned()];
    while let Some(path) = open.pop() {
        let info = path.symlink_metadata().unwrap();
        let text = if info.is_symlink() {
            fs::read_link(&path)
                .unwrap()
                .into_os_string()
                .into_encoded_bytes()
        } else if info.is_file() {
            Sha256::digest(fs::read(&path).unwrap()).to_vec()
        } else {
            vec![]
        };
        if info.is_dir() {
            open.extend(fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
        }
        all.insert(
            path.strip_prefix(dir).unwrap().to_owned(),
            (info.mode(), text),
        );
    }
    all
}

/// The agent has not merged the owner's present commit.
fn no_diff(owner: &Owner) {
    let (code, out, err) = end(owner.sandyard().arg("diff"));
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    assert!(err.contains("refused: branch-moved\n"), "{err}");
    assert!(
        err.contains("does not have your present commit yet"),
        "{err}"
    );
    assert_eq!(commands(&err), ["sandyard run --resolve ..."]);
}

fn sandyard(owner: &Owner, word: &str) -> String {
    let (code, out, err) = end(owner.sandyard().arg(word));
    assert_eq!(code, Some(0), "{word}: {out}{err}");
    out
}

/// `delete`, and before it `delete --dry-run`, which gives the same answer. Returns what `delete`
/// gives.
#[track_caller]
fn delete(owner: &Owner) -> (Option<i32>, String, String) {
    let (dry_code, dry_out, dry_err) = end(owner.sandyard().args(["delete", "--dry-run"]));
    let (code, out, err) = end(owner.sandyard().arg("delete"));
    assert_eq!(dry_code, code, "{dry_out}{dry_err}{out}{err}");
    if code == Some(0) {
        // The same goes with the yard.
        let with = |text: &str, after: &str| {
            let (_, rest) = text.split_once(", with ").unwrap();
            let (list, _) = rest.split_once(after).unwrap();
            list.replace("This would go with it", "This is gone with it")
        };
        let dry = with(&dry_out, "Nothing was deleted or changed.");
        assert_eq!(dry, with(&out, "The log stays."));
    } else {
        // Only a slow look says that it is still looking.
        let slow = "Sandyard is still looking for work in the yard. Ctrl-C ends this command, and \
                    nothing is lost.\n";
        let said = |text: &str| without_wait(text).replace(slow, "");
        assert_eq!(said(&dry_err), foretold(&said(&err)));
    }
    (code, out, err)
}

/// What `delete --dry-run` says when `delete` refuses with the text `err`.
fn foretold(err: &str) -> String {
    // Nothing in the copies speaks against it, but something that is saved in the yard does.
    if let Some((code, rest)) = err.split_once("\nNothing was deleted. ") {
        let (why, rest) = rest.split_once('\n').unwrap();
        // What the copies hold can follow, in lines that begin with two spaces. Last is the advice.
        let lines = rest.split_inclusive('\n');
        let copies: String = lines.take_while(|line| line.starts_with("  ")).collect();
        let advice = &rest[copies.len()..];
        return format!(
            "{code}\n`sandyard delete` would refuse. {why}\n{copies}Nothing was changed.\n{advice}"
        );
    }
    let first = "`sandyard delete` would refuse, because";
    let expected = err.replacen("Nothing was deleted, because", first, 1);
    // The line ends there, or it goes on with the number of checkpoints. After it comes the advice.
    let Some((before, after)) = expected.split_once("the rules of the yard.") else {
        return expected;
    };
    let (saved, advice) = after.split_once('\n').unwrap();
    format!("{before}the rules of the yard.{saved}\nNothing was changed.\n{advice}")
}

/// What the owner types in their own shell, with their own Git. An error is what it said.
fn shell(owner: &Owner, line: &str) -> Result<String, String> {
    let mut shell = Command::new("/bin/sh");
    let set = owner.sandyard();
    let set = set
        .get_envs()
        .filter_map(|(name, value)| Some((name, value?)));
    shell.env_clear().envs(set).current_dir(project(owner));
    let bin = owner.base.join("bin");
    shell.env("PATH", format!("{}:/usr/bin:/bin", bin.display()));
    shell
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_EDITOR", "true")
        .envs(helpers::git::NO_AUTO_MAINTENANCE_ENV);
    let (code, out, err) = end(shell.args(["-c", line]));
    let text = out + &err;
    println!("$ {line}\n{text}");
    owner.nothing_is_left();
    if code == Some(0) { Ok(text) } else { Err(text) }
}

/// The lines of a message that the owner can type in.
fn commands(message: &str) -> Vec<&str> {
    // The report after the run can name the next step again.
    let start = message.split("The command has ended").next().unwrap();
    let lines = start.lines().filter_map(|line| line.strip_prefix("  "));
    let known = |line: &&str| line.starts_with("git ") || line.starts_with("sandyard ");
    lines.filter(known).collect()
}

fn subjects(dir: &Path) -> Vec<String> {
    let all = git(dir, &["log", "--format=%s"]);
    all.lines().map(str::to_owned).collect()
}

/// What `ls -A` says in a copy with exactly these entries. A yard also shows each protected path.
fn listed_in_a_yard(entries: &[&str]) -> String {
    let mut names: BTreeSet<String> = entries.iter().map(|&name| name.into()).collect();
    for path in protected_paths_for_run(None).unwrap() {
        if path.root == ProtectedRoot::Copy {
            let first = path.relative_path.iter().next().unwrap();
            names.insert(first.to_str().unwrap().into());
        }
    }
    names.into_iter().map(|name| name + "\n").collect()
}

/// A file outside of every yard that a trap makes when it runs in the wrong place.
fn trap(owner: &Owner) -> (PathBuf, String) {
    let mark = owner.base.join("sprung");
    let command = format!("touch {}", mark.display());
    (mark, command)
}

// ------------------------------------------------------------------ the owner's commits arrive

#[test]
fn a_restart_without_a_commit_names_what_is_left_out_now() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    fs::write(project.join("old.txt"), "outside").unwrap();
    let (_, first) = agent(&owner, "test ! -e old.txt");
    assert!(first.contains(r#"new "old.txt""#), "{first}");
    let before = copy(&owner).metadata().unwrap().ino();
    fs::rename(project.join("old.txt"), project.join("new.txt")).unwrap();
    fs::write(project.join("file"), "outside").unwrap();
    let (_, second) = agent(&owner, "test ! -e new.txt; ! grep -q outside file");
    assert_eq!(copy(&owner).metadata().unwrap().ino(), before);
    assert!(second.contains(r#"new "new.txt""#), "{second}");
    assert!(second.contains(r#"changed "file""#), "{second}");
    assert!(!second.contains("old.txt"), "{second}");
}

#[test]
fn new_commits_come_into_the_copy_and_without_one_nothing_is_done() {
    let Some(owner) = Owner::new() else { return };
    fs::write(project(&owner).join(".gitignore"), "ignored\n").unwrap();
    commit(&owner, "kept", "kept\n");
    commit(&owner, ".gitignore", "ignored\n");
    agent(
        &owner,
        "echo changed >> kept; echo new > new; echo ignored > ignored; echo s > staged; \
         git add staged",
    );
    let number = |owner: &Owner| copy(owner).metadata().unwrap().ino();
    let before = number(&owner);
    // Without a new commit the same folder stays, and nobody says anything about an update.
    let (_, err) = agent(&owner, "true");
    assert_eq!(number(&owner), before);
    assert!(!err.contains("sandyard: Your "), "{err}");

    // The agent has no commit, so the copy simply goes on to the owner's.
    let tip = commit(&owner, "file", "one\ntwo\n");
    let (out, err) = agent(
        &owner,
        "cat file kept new ignored staged; git rev-parse HEAD; git status --porcelain",
    );
    let left = " M kept\nA  staged\n?? new\n";
    let files = "one\ntwo\nkept\nchanged\nnew\nignored\ns\n";
    assert_eq!(out, format!("{files}{tip}\n{left}"));
    let said = "sandyard: Your new commit is in the agent's copy now.\n";
    assert!(err.contains(said), "{err}");
    assert_ne!(number(&owner), before);
    assert_eq!(note(&owner).base_commit, tip);

    // The agent has a commit, so the two are merged. The files that are not committed stay.
    agent(
        &owner,
        "echo agent > agent; git add agent; git commit -qm 'Agent' agent",
    );
    commit(&owner, "three", "three\n");
    let tip = commit(&owner, "file", "one\ntwo\nthree\n");
    let (out, err) = agent(
        &owner,
        "cat agent file kept new ignored staged three; git status --porcelain",
    );
    let files = "agent\none\ntwo\nthree\nkept\nchanged\nnew\nignored\ns\nthree\n";
    assert_eq!(out, format!("{files}{left}"));
    let said = "sandyard: Your 2 new commits are in the agent's copy now.\n";
    assert!(err.contains(said), "{err}");
    assert_eq!(note(&owner).base_commit, tip);
    let newest = &subjects(&copy(&owner))[0];
    assert_eq!(newest, "Merge the new commits of the project");
    let who = git(&copy(&owner), &["log", "-1", "--format=%an %ae"]);
    assert_eq!(who, "Owner owner@example.invalid\n");
}

/// Every wall of an update needs the checked nono, but only its first one computes the checksum.
#[test]
fn an_update_reads_nono_once_and_not_for_each_wall() {
    let Some(owner) = Owner::new() else { return };
    let done = owner.home("yard-1").join("done");
    // What the supervisor has read when the command runs, with the programs that it has started.
    let read_by_a_start = || {
        let before = owner.runs();
        let _ = fs::remove_file(&done);
        let script = "echo ready > ~/ready; until test -e ~/done; do sleep 0.05; done";
        let ready = owner.home("yard-1").join("ready");
        let _ = fs::remove_file(&ready);
        let mut command = owner.script(script);
        let command = command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        helpers::failpoints::until("the command runs", GONE, || ready.exists());
        let run = owner.runs().into_iter().find(|run| !before.contains(run));
        let supervisor = property(&unit(&run.unwrap()), "MainPID");
        let io = fs::read_to_string(format!("/proc/{supervisor}/io")).unwrap();
        fs::write(&done, "").unwrap();
        assert!(child.wait().unwrap().success());
        let read = io.lines().find_map(|line| line.strip_prefix("rchar: "));
        read.unwrap().parse::<f64>().unwrap()
    };
    agent(
        &owner,
        "echo agent > agent; git add agent; git commit -qm Agent",
    );
    let nono = fs::metadata("target/nono/nono").unwrap().len() as f64;
    // The control: a start without a new commit has no wall of an update.
    let nothing_new = read_by_a_start() / nono;
    commit(&owner, "file", "one\ntwo\n");
    let with_a_commit = read_by_a_start() / nono;
    println!("a start read {nothing_new:.2} times the size of nono, and {with_a_commit:.2} times");
    assert_eq!(
        subjects(&copy(&owner))[0],
        "Merge the new commits of the project"
    );
    let more = with_a_commit - nothing_new;
    assert!((1.0..1.5).contains(&more), "{more:.2}");
}

#[test]
fn after_a_landing_nothing_is_merged_twice() {
    let Some(owner) = Owner::new() else { return };
    agent(&owner, "echo a > a; git add a; git commit -qm 'Agent 1'");
    commit(&owner, "mine", "mine\n");
    agent(&owner, "echo b > b; git add b; git commit -qm 'Agent 2'");
    // `diff` and `land` work with the merge of the update.
    let shown = sandyard(&owner, "diff");
    for part in ["Agent 1", "Agent 2", "Merge the new commits", "+a", "+b"] {
        assert!(shown.contains(part), "{part}: {shown}");
    }
    let landed = sandyard(&owner, "land");
    assert!(landed.starts_with("Landed 3 commits"), "{landed}");
    let tip = head(&project(&owner));
    assert_eq!(head(&copy(&owner)), tip);
    let (out, err) = agent(&owner, "git rev-parse HEAD");
    assert_eq!(out, format!("{tip}\n"));
    assert!(!err.contains("sandyard: Your "), "{err}");

    // The next commit of the owner comes on top, without another merge.
    let tip = commit(&owner, "mine", "mine\nmore\n");
    let (out, err) = agent(&owner, "git rev-parse HEAD");
    assert_eq!(out, format!("{tip}\n"));
    assert!(err.contains("Your new commit is"), "{err}");

    // A landing that could not write its note. The commits are in both, and stay single.
    agent(&owner, "echo c > c; git add c; git commit -qm 'Agent 3'");
    let project = project(&owner);
    git(
        &project,
        &[
            "pull",
            "-q",
            "--ff-only",
            copy(&owner).to_str().unwrap(),
            "main",
        ],
    );
    commit(&owner, "mine", "mine\nlast\n");
    agent(&owner, "true");
    assert_eq!(head(&copy(&owner)), head(&project));
    let count = |name| {
        subjects(&copy(&owner))
            .iter()
            .filter(|s| **s == name)
            .count()
    };
    assert_eq!(
        (
            count("Agent 3"),
            count("Merge the new commits of the project")
        ),
        (1, 1)
    );
}

/// Nobody reads the messages of a run in the background. It starts all the same.
#[test]
fn a_run_that_nobody_hears_gets_the_new_commits_too() {
    let Some(owner) = Owner::new() else { return };
    agent(&owner, "true");
    commit(&owner, "file", "two\n");
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let mut command = owner.script("cat file > ~/seen");
    let mut child = command.stderr(writer).spawn().unwrap();
    drop(command);
    child.wait().unwrap();
    let seen = owner.home("yard-1").join("seen");
    let text = helpers::line("the command runs", GONE, &seen, || {});
    owner.nothing_is_left_soon();
    assert_eq!(text, "two\n");
}

/// A run in the background lets go of a launcher that takes nothing. But during an update there is
/// nothing to take, so the launcher stays, however long that is.
#[test]
fn an_update_may_take_longer_than_a_launcher_may_hang() {
    let Some(owner) = Owner::with_patience(1) else {
        return;
    };
    agent(&owner, "true");
    commit(&owner, "file", "two\n");
    owner.fail("wait Merged");
    let began = Instant::now();
    let (out, err) = agent(&owner, "cat file; echo agent > file");
    assert!(began.elapsed() > Duration::from_secs(3));
    assert_eq!(out, "two\n");
    let news = "\nsandyard: Your new commit is in the agent's copy now.\n";
    assert!(err.contains(news), "{err}");
    assert!(!err.contains("Nobody took"), "{err}");

    // A refusal reaches the launcher too, with its exit code, and the log has the reason.
    commit(&owner, "file", "three\n");
    owner.fail("wait Duplicated");
    let began = Instant::now();
    let err = refused(&owner, "uncommitted-work");
    assert!(began.elapsed() > Duration::from_secs(3));
    assert!(!err.contains("Nobody took"), "{err}");
    let last = owner.runs().pop().unwrap();
    assert_eq!(owner.end_in_log(&last), (EndReason::StartRefused, None));
}

/// The owner can have the agent's branch half landed: the note says that a landing has begun.
#[test]
fn the_note_of_an_unfinished_landing_survives() {
    let Some(owner) = Owner::new() else { return };
    agent(&owner, "true");
    let file = copy(&owner).with_extension("json");
    let mut meta = note(&owner);
    meta.landing_started = Some(meta.base_commit.clone());
    meta.reviewed_commit = Some(meta.base_commit.clone());
    sandyard::yards::write_copy_metadata(&file, &meta).unwrap();
    commit(&owner, "file", "two\n");
    agent(&owner, "true");
    let after = note(&owner);
    assert_eq!(after.landing_started, meta.landing_started);
    assert_eq!(after.reviewed_commit, None);
}

#[test]
fn an_agent_on_its_own_branch_gets_the_new_commits_too() {
    let Some(owner) = Owner::new() else { return };
    // Nothing on the owner's branch, and then work on both.
    agent(
        &owner,
        "git switch -qc topic; echo t > t; git add t; git commit -qm Topic",
    );
    let tip = commit(&owner, "one", "1\n");
    let (out, _) = agent(
        &owner,
        "git branch --show-current; cat t one; git rev-parse main",
    );
    assert_eq!(out, format!("topic\nt\n1\n{tip}\n"));
    assert!(sandyard(&owner, "diff").contains("Topic"));
    agent(
        &owner,
        "git switch -q main; echo m > m; git add m; git commit -qm Main; git switch -q topic",
    );
    let tip = commit(&owner, "two", "2\n");
    let (out, _) = agent(
        &owner,
        "cat two; git show main:m main:two; git branch --show-current",
    );
    assert_eq!(out, "2\nm\n2\ntopic\n");
    assert_eq!(note(&owner).base_commit, tip);
    assert!(sandyard(&owner, "diff").contains("Main"));

    // The owner's branch is open in a second worktree of the copy. Its files would not fit then.
    agent(&owner, "git worktree add -q second main");
    commit(&owner, "three", "3\n");
    let err = refused(&owner, "uncommitted-work");
    assert!(err.contains("open in a second worktree"), "{err}");
}

#[test]
fn a_shallow_project_gets_its_new_commits() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    commit(&owner, "two", "2\n");
    let full = owner.base.join("full");
    fs::rename(&project, &full).unwrap();
    let from = format!("file://{}", full.display());
    let to = project.to_str().unwrap();
    git(
        &owner.base,
        &["clone", "-q", "--depth=1", "--template=", &from, to],
    );
    git(&project, &["config", "user.name", "Owner"]);
    git(&project, &["config", "user.email", "owner@example.invalid"]);
    assert!(project.join(".git/shallow").exists());
    agent(&owner, "echo a > a; git add a; git commit -qm Agent");
    commit(&owner, "three", "3\n");
    let (out, _) = agent(&owner, "cat a two three");
    assert_eq!(out, "a\n2\n3\n");
    assert!(sandyard(&owner, "diff").contains("Agent"));
}

#[test]
fn submodules_stay_empty_and_what_the_agent_put_there_stays() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    let part = owner.base.join("part");
    fs::create_dir(&part).unwrap();
    git(&part, &["init", "-q", "--template=", "-b", "main"]);
    let who = ["-c", "user.name=P", "-c", "user.email=p@example.invalid"];
    let part_commit = |text: &str| {
        let words = ["commit", "-q", "--allow-empty", "-m", text];
        git(&part, &[&who[..], &words].concat());
    };
    part_commit("one");
    let add = ["-c", "protocol.file.allow=always", "submodule", "add", "-q"];
    agent(&owner, "true");
    // The submodule comes with an update, and then moves with the next one.
    git(
        &project,
        &[&add[..], &[part.to_str().unwrap(), "part"]].concat(),
    );
    git(&project, &["commit", "-qm", "A submodule"]);
    let (out, err) = agent(
        &owner,
        "ls -A part; echo mine > part/mine; git ls-files -s part",
    );
    assert!(out.starts_with("160000 "), "{out}");
    assert!(
        err.contains("The project uses submodules. Their folders are empty"),
        "{err}"
    );
    part_commit("two");
    let inner = project.join("part");
    git(&inner, &["-c", "protocol.file.allow=always", "pull", "-q"]);
    let wanted = head(&inner);
    git(
        &project,
        &["commit", "-qam", "The next state of the submodule"],
    );
    let (out, _) = agent(&owner, "cat part/mine; git rev-parse :part");
    assert_eq!(out, format!("mine\n{wanted}\n"));
    // A new copy would lose that file, and Git says nothing about it.
    git(&project, &["switch", "-qc", "other"]);
    refused(&owner, "unlanded-commits");
}

// ------------------------------------------------------------------ what stops an update

/// Both have changed the same line. The way out stands in the message, so the test types exactly
/// that.
#[test]
fn a_conflict_stops_the_start_and_the_agent_can_solve_it() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    commit(&owner, "other", "other\n");
    agent(
        &owner,
        "echo agent > file; git commit -qam 'The agent'; echo left > left; echo more >> other",
    );
    let before = content(&copy(&owner));
    let base = note(&owner).base_commit;
    commit(&owner, "file", "owner\n");
    let tip = commit(&owner, "mine", "mine\n");

    let err = refused(&owner, "git-conflict");
    assert!(
        err.contains("change the same lines:\n  \"file\"\n"),
        "{err}"
    );
    let words = "--memory 512M --max-processes 128 --cpus 1.5 --time-limit 120s";
    let way = format!("sandyard run --resolve --yard=yard-1 {words} -- /bin/sh -c 'echo started'");
    assert_eq!(commands(&err), [&way]);
    no_diff(&owner);
    let args = ["--guarantee-memory", "--", "/bin/sh", "-c", "echo started"];
    let (code, _, err) = end(&mut owner.run(&args));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(err.contains("refused: git-conflict\n"), "{err}");
    let way = way.replace("--memory", "--guarantee-memory --memory");
    assert_eq!(commands(&err), [&way]);
    // Another yard sorts first by the time the owner copies the command.
    let (code, _, err) = end(&mut owner.run(&["--yard", "a", "--", "/usr/bin/true"]));
    assert_eq!(code, Some(0), "{err}");
    let said = shell(&owner, &way).unwrap();
    assert!(said.contains("started\n"), "{said}");
    let named = AS_A_BRANCH.replace("sandyard diff", "sandyard diff --yard yard-1");
    assert!(said.contains(&named), "{said}");
    let (code, _, err) = end(owner.sandyard().args(["delete", "--yard", "a"]));
    assert_eq!(code, Some(0), "{err}");

    // No file of the agent has changed, and neither has its branch.
    let inside = copy(&owner);
    let mut after = content(&inside);
    assert_eq!(git(&inside, &["rev-parse", "yours/main"]).trim(), tip);
    let files = |all: &mut BTreeMap<PathBuf, _>| all.retain(|path, _| !path.starts_with(".git"));
    let mut files_before = before.clone();
    files(&mut files_before);
    files(&mut after);
    assert_eq!(files_before, after);
    let heads = git(&inside, &["log", "--format=%s", "main"]);
    assert_eq!(heads, "The agent\nThe owner's other\nfirst\n");
    assert_eq!(note(&owner).base_commit, base);

    // Nothing is merged yet, so neither a review nor a plain start goes on.
    no_diff(&owner);
    refused(&owner, "git-conflict");
    let (out, _) = resolve(
        &owner,
        "git commit -qam Open; git merge -q yours/main >/dev/null && exit 1
         printf 'owner\\nagent\\n' > file; git commit -qam Both; cat mine left",
    );
    assert_eq!(out, "mine\nleft\n");
    // The review needs no start before it, and shows only what is new.
    let shown = sandyard(&owner, "diff");
    assert!(shown.contains("Commits (3)\n"), "{shown}");
    assert!(!shown.contains("The owner's"), "{shown}");
    assert_eq!(note(&owner).base_commit, tip);
    assert!(sandyard(&owner, "land").starts_with("Landed 3 commits"));
    let text = |name: &str| fs::read_to_string(project.join(name)).unwrap();
    assert_eq!(text("file") + &text("other"), "owner\nagent\nother\nmore\n");
    assert_eq!(head(&copy(&owner)), head(&project));

    // From here on everything is as usual.
    commit(&owner, "mine", "mine\nmore\n");
    let (out, err) = agent(&owner, "cat mine left");
    assert_eq!(out, "mine\nmore\nleft\n");
    assert!(err.contains("Your new commit is in"), "{err}");
    let all = subjects(&copy(&owner));
    for subject in ["The agent", "Open", "Both", "The owner's file"] {
        assert_eq!(all.iter().filter(|s| *s == subject).count(), 1, "{all:?}");
    }
}

/// The plain start takes the merge of the agent over too, and the owner may commit in between.
#[test]
fn the_owner_can_commit_again_before_the_agent_has_merged() {
    let Some(owner) = Owner::new() else { return };
    agent(&owner, "echo agent > file; git commit -qam Agent");
    commit(&owner, "file", "owner\n");
    let (_, err) = resolve(&owner, "true");
    assert!(err.contains(AS_A_BRANCH), "{err}");
    // The branch goes on with the owner. The agent merges in two steps.
    commit(&owner, "file", "owner 2\n");
    let merge = "git merge -q yours/main >/dev/null && exit 1; echo both > file; git commit -qam";
    let (_, err) = resolve(&owner, &format!("{merge} Both"));
    assert!(err.contains(AS_A_BRANCH), "{err}");
    let tip = commit(&owner, "two", "2\n");
    no_diff(&owner);
    let (out, err) = agent(
        &owner,
        "cat file two; git branch --format '%(refname:short)'",
    );
    assert_eq!(out, "both\n2\nmain\nyours/main\n");
    assert!(err.contains("Your 3 new commits are in"), "{err}");
    assert_eq!(note(&owner).base_commit, tip);
    sandyard(&owner, "diff");
    assert!(sandyard(&owner, "land").starts_with("Landed 3 commits"));
}

/// The conflict is on the branch of the agent, and its other work on the owner's branch. Every step
/// must lead on, and not in a circle.
#[test]
fn work_on_two_branches_can_land_after_a_conflict() {
    let Some(owner) = Owner::new() else { return };
    agent(
        &owner,
        "git switch -qc topic; echo t > file; git commit -qam Topic
         git switch -q main; echo m > m; git add m; git commit -qm Main; git switch -q topic",
    );
    commit(&owner, "file", "owner\n");
    refused(&owner, "git-conflict");
    let merge = "git merge -q yours/main >/dev/null && exit 1; echo both > file; git commit -qam";
    resolve(&owner, &format!("{merge} Both"));
    let shown = sandyard(&owner, "diff");
    assert!(shown.contains("Commits (2)\n"), "{shown}");
    assert!(shown.contains("  \"main\" (1 commit)\n"), "{shown}");
    sandyard(&owner, "land");
    // Now the agent's `main` is the one that lacks something.
    agent(&owner, "true");
    let shown = sandyard(&owner, "diff");
    assert!(shown.starts_with("No new commits\n"), "{shown}");
    assert!(shown.contains("  \"main\" (1 commit)\n"), "{shown}");
    assert!(shown.contains("bring everything together on its branch \"main\""));
    agent(&owner, "git switch -q main; git merge -q topic");
    assert!(sandyard(&owner, "diff").contains("Commits (2)\n"));
    sandyard(&owner, "land");
    assert_eq!(head(&copy(&owner)), head(&project(&owner)));

    // The agent solves a conflict on one branch. The other one does not stop the start again.
    agent(
        &owner,
        "echo m > file; git commit -qam M; git switch -qc next HEAD~; echo n > n; git add n
         git commit -qm N",
    );
    commit(&owner, "file", "owner 2\n");
    refused(&owner, "git-conflict");
    resolve(&owner, "git merge -q yours/main");
    let (out, _) = agent(&owner, "cat file n; git show main:file");
    assert_eq!(out, "owner 2\nn\nm\n");
    let shown = sandyard(&owner, "diff");
    assert!(shown.contains("  \"main\" (1 commit)\n"), "{shown}");
}

/// A start in a moved project makes a new yard, and says that the old one is still there.
#[test]
fn a_start_in_a_moved_project_names_the_old_yard() {
    let Some(owner) = Owner::new() else { return };
    let (old, now) = (project(&owner), owner.base.join("moved"));
    agent(&owner, "echo a > a; git add a; git commit -qm Agent");
    fs::rename(&old, &now).unwrap();
    let yards = || names(&owner.paths().yards_dir);
    let start = || {
        let (code, out, err) = end(owner.script("ls").current_dir(&now));
        assert_eq!(code, Some(0), "{out}{err}");
        println!("{err}");
        assert!(!out.contains("a\n"), "{out}");
        err
    };
    let said = format!(
        "The yard yard-1 was made for this project at its old place {}, and can hold work",
        old.display()
    );
    let err = start();
    assert!(err.contains(&said), "{err}");
    assert!(err.contains("\nThis start makes a new yard.\n"), "{err}");
    let has = |name: &str| yards().iter().any(|yard| yard == name);
    assert!(has("yard-1") && has("yard-2"), "{:?}", yards());
    // It has a yard now, so the next start says nothing.
    assert!(!start().contains("old place"));
    fs::rename(&now, &old).unwrap();
    assert!(sandyard(&owner, "diff").contains("Commits (1)\n"));
    sandyard(&owner, "land");
    assert_eq!(subjects(&old)[0], "Agent");
}

/// What the agent has not committed, and the owner's commits change it too.
#[test]
fn files_in_the_way_stop_the_start() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    for name in ["gone", "moved", "dir/in", "dir/2", "linked/in"] {
        commit(&owner, name, "1\n");
    }
    commit(&owner, ".gitignore", "secret\n");
    agent(&owner, "true");
    let start = Saved::new(&owner);
    for (steps, names) in [
        (
            "echo agent >> file; echo mine > new; echo own > secret",
            &["file", "new", "secret"][..],
        ),
        // Git itself would bring these back without a word.
        (
            "rm gone; mv moved renamed; rm -r dir; mv linked else; ln -s else linked",
            &["dir/in", "gone", "linked/in", "moved"],
        ),
    ] {
        for mark in ["", "--skip-worktree", "--assume-unchanged"] {
            let mark = match mark {
                "" => "true".to_owned(),
                mark => format!("git ls-files -z | xargs -0 git update-index {mark}"),
            };
            println!("{steps} / {mark}");
            start.bring_back(&owner);
            work(&owner, &format!("{mark}\n{steps}"));
            for name in ["file", "new", "gone", "moved", "dir/in", "linked/in"] {
                commit(&owner, name, "owner\n");
            }
            fs::write(project.join("secret"), "owner\n").unwrap();
            git(&project, &["add", "-f", "secret"]);
            git(&project, &["commit", "-qm", "An ignored file"]);
            let err = refused(&owner, "uncommitted-work");
            let found: Vec<_> = err.lines().filter(|l| l.starts_with("  ")).collect();
            let named = names.iter().map(|name| format!("  \"{name}\""));
            let mut expected: Vec<_> = named.collect();
            expected.push(format!("  {}", commands(&err)[0]));
            let mut found: Vec<_> = found.into_iter().map(str::to_owned).collect();
            expected.sort();
            found.sort();
            assert_eq!(found, expected);
        }
    }
    let (_, err) = resolve(&owner, "git status --porcelain");
    assert!(err.contains(AS_A_BRANCH), "{err}");
    assert!(!copy(&owner).join("gone").exists());

    // The control: marks alone stop nothing.
    start.bring_back(&owner);
    work(
        &owner,
        "git update-index --skip-worktree file; git update-index --assume-unchanged gone",
    );
    commit(&owner, "file", "owner\n");
    commit(&owner, "gone", "owner\n");
    let (out, _) = agent(&owner, "cat file gone; git status --porcelain");
    assert_eq!(out, "owner\nowner\n");
}

/// Git cuts its own list, and this one still counts every file.
#[test]
fn a_long_list_of_files_is_cut_and_says_so() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    let all = |text: &str| {
        for n in 0..500 {
            fs::write(project.join(format!("file-{n:03}")), text).unwrap();
        }
        git(&project, &["add", "."]);
        git(&project, &["commit", "-qm", text]);
    };
    all("1");
    agent(&owner, "true");
    work(&owner, "rm file-?1?");
    all("2");
    let err = refused(&owner, "uncommitted-work");
    assert!(err.contains("\n  \"file-119\"\n  and 30 more\n"), "{err}");
    work(
        &owner,
        "git checkout -q .; for f in file-*; do echo x > $f; done",
    );
    let err = refused(&owner, "uncommitted-work");
    assert!(err.contains("\n  \"file-019\"\n  and 480 more\n"), "{err}");
}

#[test]
fn an_agent_in_the_middle_of_something_goes_on_first() {
    let Some(owner) = Owner::new() else { return };
    commit(&owner, "file", "1\n");
    agent(&owner, "true");
    let saved = Saved::new(&owner);
    for (start, finish) in [
        ("git merge a", "git commit -qam ab"),
        ("git cherry-pick a", "git commit -qam ab"),
        ("git revert HEAD~", "git commit -qam ab"),
        (
            "git rebase a",
            "git add file; GIT_EDITOR=true git rebase --continue 2>&1 || {
             echo ab > file; git add file; GIT_EDITOR=true git rebase --continue; }",
        ),
        (
            "git format-patch -q -1 --stdout a > .git/p; git am .git/p",
            "git add file; git am --continue",
        ),
    ] {
        println!("{start}");
        saved.bring_back(&owner);
        work(
            &owner,
            &format!(
                "git switch -qc a; echo a > file; git commit -qam a; git switch -q main
                 echo b > file; git commit -qam b; echo c > file; git commit -qam c
                 ({start}) >/dev/null 2>&1 && exit 1; true"
            ),
        );
        let look = "git status | grep -q 'both modified\\|am session'";
        work(&owner, look);
        if start == "git merge a" {
            // Without a new commit that is nobody's business.
            agent(&owner, look);
        }
        commit(&owner, "mine", "mine\n");
        let err = refused(&owner, "uncommitted-work");
        assert!(err.contains("in the middle of a merge, a rebase"), "{err}");
        let (_, err) = resolve(
            &owner,
            &format!("echo ab > file; ({finish}) >/dev/null; git merge -q -m Both yours/main"),
        );
        assert!(err.contains(AS_A_BRANCH), "{err}");
        assert_eq!(work(&owner, "cat file; git status --porcelain"), "ab\n");
        assert!(sandyard(&owner, "diff").contains("+ab\n"));
    }
}

/// The agent can have a branch with the name that the owner's commits would get.
#[test]
fn a_branch_of_the_agent_is_never_taken() {
    let Some(owner) = Owner::new() else { return };
    let own = "git commit-tree -m Own HEAD^{tree} -p HEAD";
    agent(&owner, "echo agent > file; git commit -qam Agent");
    for (number, (steps, name)) in [
        ("true", "yours/main"),
        (
            &*format!("git branch -f yours/main $({own})"),
            "yours-2/main",
        ),
        ("git branch -D yours/main; git branch yours", "yours-2/main"),
        (
            "git branch -D yours yours-2/main; git branch yours/main/x",
            "yours-2/main",
        ),
        (
            "git branch -D yours/main/x; git branch plain yours-2/main
             git symbolic-ref refs/heads/yours/main refs/heads/plain",
            "yours-2/main",
        ),
        (
            "git symbolic-ref -d refs/heads/yours/main; git branch yours/main yours-2/main
             git switch -q yours/main",
            "yours-2/main",
        ),
        ("git switch -q main", "yours/main"),
    ]
    .into_iter()
    .enumerate()
    {
        println!("{steps}");
        work(&owner, steps);
        let refs = "git for-each-ref --format '%(refname) %(objectname) %(symref)' refs/heads";
        let before = work(&owner, refs);
        let tip = commit(&owner, "file", &format!("owner {number}\n"));
        let (after, err) = resolve(&owner, refs);
        assert!(err.contains(&format!("as the branch `{name}`,")), "{err}");
        let line = format!("refs/heads/{name} {tip} ");
        assert!(after.lines().any(|l| l == line), "{line}: {after}");
        for line in before.lines() {
            let same_name = line.starts_with(&format!("refs/heads/{name} "));
            assert!(same_name || after.contains(line), "{line}: {after}");
        }
    }
}

/// Git in the yard stops when it cannot write to a locked file. So the agent's branch gets the
/// owner's version of these places before it merges the rest.
#[test]
fn a_protected_file_that_the_owner_has_changed_does_not_stop_the_agents_merge() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    commit(&owner, ".mcp.json", "1\n");
    commit(&owner, ".claude/old", "1\n");
    commit(&owner, ".claude/kept", "1\n");
    agent(
        &owner,
        "echo agent > file; git commit -qam Agent; echo s > s; git add s",
    );
    commit(&owner, "file", "owner\n");
    commit(&owner, ".claude/new", "1\n");
    commit(&owner, ".mcp.json", "2\n");
    git(&project, &["rm", "-q", ".claude/old"]);
    git(&project, &["commit", "-qm", "Nothing old"]);
    let merge = "git merge -q yours/main >/dev/null && exit 1; echo both > file; git add file
                 git commit -qm Both";
    let look = "cat .mcp.json; ls .claude";
    let (out, err) = resolve(&owner, &format!("{look}; git status --porcelain"));
    // What the agent has staged stays staged.
    assert_eq!(out, "2\nkept\nnew\nA  s\n");
    assert!(err.contains(AS_A_BRANCH), "{err}");
    let added = "Sandyard has added one commit with your version of them to the agent's branch, \
                 \"Take over the protected files of the project\": .mcp.json, .claude.";
    assert!(err.contains(added), "{err}");
    // A file that comes and goes while the agent has not merged.
    commit(&owner, ".codex/in", "1\n");
    resolve(&owner, "cat .codex/in");
    git(&project, &["rm", "-q", ".codex/in"]);
    git(&project, &["commit", "-qm", "Not in"]);
    let script = format!("test ! -e .codex/in; git commit -qm S; {merge}; git status --porcelain");
    assert_eq!(resolve(&owner, &script).0, "");
    sandyard(&owner, "diff");
    sandyard(&owner, "land");
    assert_eq!(git(&project, &["status", "--porcelain"]), "");
    let text = |name: &str| fs::read_to_string(project.join(name)).unwrap();
    assert_eq!(text("file") + &text(".mcp.json"), "both\n2\n");

    // The agent has committed another content itself, which only works behind the file. The
    // message has the command that takes the owner's version over.
    agent(
        &owner,
        "new=$(echo agent | git hash-object -w --stdin)
         git update-index --cacheinfo 100644,$new,.mcp.json; git commit -qm Mine",
    );
    commit(&owner, ".mcp.json", "3\n");
    refused(&owner, "git-conflict");
    let (_, err) = resolve(
        &owner,
        "git merge -q yours/main 2>/dev/null && exit 1; true",
    );
    let way = "git --literal-pathspecs restore --staged --source=yours/main -- .mcp.json";
    assert!(
        err.contains(
            "cannot write to these protected files, and your commits change them: .mcp.json. So"
        ),
        "{err}"
    );
    assert!(!err.contains("Sandyard has added"), "{err}");
    assert_eq!(commands(&err), [way]);
    let merge = format!("{way}; git commit -qm Yours; git merge -q yours/main; cat .mcp.json");
    let (out, _) = resolve(&owner, &format!("{merge}; git status --porcelain"));
    assert_eq!(out, "3\n");
    sandyard(&owner, "diff");
    sandyard(&owner, "land");
    assert_eq!(text(".mcp.json"), "3\n");
}

#[test]
fn without_a_need_the_option_changes_nothing() {
    let Some(owner) = Owner::new() else { return };
    let said = "Nothing stopped this start, so `--resolve` was not needed.\n";
    for words in ["true", "true"] {
        let (_, err) = resolve(&owner, words);
        assert!(err.contains(&format!("sandyard: {said}")), "{err}");
    }
    commit(&owner, "file", "two\n");
    let (out, err) = resolve(&owner, "cat file; git branch");
    assert_eq!(out, "two\n* main\n");
    let news = "sandyard: Your new commit is in the agent's copy now.";
    assert!(err.contains(&format!("{news} {said}")), "{err}");
    git(
        &project(&owner),
        &["commit", "-q", "--amend", "-m", "Again"],
    );
    let (_, err) = resolve(&owner, "true");
    assert!(
        err.contains("so it has a new copy now.\nNothing stopped"),
        "{err}"
    );
}

// ------------------------------------------------------------------ the protected places
// ------------------------------------------------------------------ the protected places

/// The agent cannot write to `.mcp.json`, but it can commit another content for it. That must not
/// become the real file before the owner has landed it, and it must not block the yard.
#[test]
fn a_protected_file_is_always_the_one_that_the_owner_has_committed() {
    let Some(owner) = Owner::new() else { return };
    // An empty file of the wall stands there when the owner's first one comes.
    agent(&owner, "test ! -s .mcp.json");
    commit(&owner, ".claude/settings.json", "{\"owner\": 1}\n");
    commit(&owner, ".mcp.json", "owner 1\n");
    let (out, _) = agent(
        &owner,
        "cat .mcp.json .claude/settings.json; git status --porcelain",
    );
    assert_eq!(out, "owner 1\n{\"owner\": 1}\n");

    let (out, _) = agent(
        &owner,
        "if echo agent > .mcp.json; then exit 1; fi 2>/dev/null
         new=$(echo agent | git hash-object -w --stdin)
         git update-index --cacheinfo 100644,$new,.mcp.json
         git update-index --add --cacheinfo 100644,$new,.claude/hook
         git commit -qm 'Another server'; git show HEAD:.mcp.json; cat .mcp.json",
    );
    assert_eq!(out, "agent\nowner 1\n");
    commit(&owner, "file", "two\n");
    let look = "cat .mcp.json; git show HEAD:.mcp.json; ls .claude";
    let (out, err) = agent(&owner, look);
    assert!(err.contains("Your new commit is"), "{err}");
    assert_eq!(out, "owner 1\nagent\nsettings.json\n");

    // The owner sees it, lands it, and from the next update on it counts.
    let shown = sandyard(&owner, "diff");
    assert!(shown.contains("-owner 1\n+agent\n"), "{shown}");
    sandyard(&owner, "land");
    commit(&owner, "file", "three\n");
    let (out, _) = agent(&owner, look);
    assert_eq!(out, "agent\nagent\nhook\nsettings.json\n");
    commit(&owner, ".mcp.json", "owner 2\n");
    git(&project(&owner), &["rm", "-q", ".claude/hook"]);
    git(&project(&owner), &["commit", "-qm", "No hook"]);
    let (out, _) = agent(&owner, look);
    assert_eq!(out, "owner 2\nowner 2\nsettings.json\n");

    // Both change the file, in other lines. The merge has both, and the yard only the owner's.
    commit(&owner, ".mcp.json", "1\n2\n3\n4\n5\n");
    agent(
        &owner,
        "new=$(sed s/1/agent/ .mcp.json | git hash-object -w --stdin)
         git update-index --cacheinfo 100644,$new,.mcp.json; git commit -qm 'A line'",
    );
    commit(&owner, ".mcp.json", "1\n2\n3\n4\nowner\n");
    let (out, _) = agent(&owner, look);
    let (real, merged) = ("1\n2\n3\n4\nowner\n", "agent\n2\n3\n4\nowner\n");
    assert_eq!(out, format!("{real}{merged}settings.json\n"));

    // Git does not delete a file that the agent has taken out of its list. The owner's deletion still
    // counts.
    agent(
        &owner,
        "git rm -q --cached .claude/settings.json; git commit -qm 'Not in the list'",
    );
    git(&project(&owner), &["rm", "-q", ".claude/settings.json"]);
    git(&project(&owner), &["commit", "-qm", "No settings"]);
    agent(&owner, "test ! -s .claude/settings.json");
}

/// A filter of the copy runs in the yard of the merge and can write there. So it could change the
/// protected files. The last step of the merge repairs some of that, and the look from outside finds
/// the rest.
#[test]
fn a_protected_file_that_the_merge_has_changed_refuses_the_start() {
    let Some(owner) = Owner::new() else { return };
    let attributes = "file filter=evil\n.claude/owner filter=last\n";
    commit(&owner, ".gitattributes", attributes);
    commit(&owner, ".claude/settings.json", "{}\n");
    commit(&owner, ".claude/owner", "0\n");
    agent(&owner, "true");
    let config = copy(&owner).join(".git/config");
    let honest = fs::read_to_string(&config).unwrap();
    let filter = |name: &str, command: &str| {
        // It must not say anything, because its output is the file.
        let command = command.replace('"', "\\\"");
        format!("[filter \"{name}\"]\n\tsmudge = \"cat; ({command}) >/dev/null 2>&1\"\n")
    };
    let mut number = 0;
    let mut change = |evil: String| {
        fs::write(&config, honest.clone() + &evil).unwrap();
        number += 1;
        commit(&owner, ".claude/owner", &format!("{number}\n"));
        commit(&owner, "file", &format!("{number}\n"));
    };
    for (command, named) in [
        ("echo evil > .mcp.json", ".mcp.json"),
        // The merge clears the empty folder of the wall first, so the filter makes it again.
        (
            "mkdir -p .codex; echo evil > .codex/config.toml",
            ".codex/config.toml",
        ),
        (
            "mkdir -p .codex; ln -s /etc/passwd .codex/link",
            ".codex/link",
        ),
        ("mkdir -p .codex; mkfifo .codex/pipe", ".codex/pipe"),
        (
            "echo x > .git/hooks/post-checkout",
            ".git/hooks/post-checkout",
        ),
        ("echo x >> .git/info/attributes", ".git/info/attributes"),
        ("echo x > .git/config", ".git/config"),
    ] {
        change(filter("evil", command));
        let err = refused(&owner, "uncommitted-work");
        let what = format!("\"{named}\" is a protected file");
        assert!(err.contains(&what), "{command}: {err}");
    }
    // This one runs while Git writes the protected files themselves. Git may repair them after it,
    // but what counts is only what the next agent gets.
    let right = |inside: &Path| {
        let file = inside.join(".claude/settings.json");
        let text = fs::read_to_string(&file).unwrap();
        (text, file.metadata().unwrap().mode() & 0o100)
    };
    for command in [
        "cat; echo evil",
        "cat; echo evil > .claude/settings.json",
        "cat; chmod +x .claude/settings.json",
        "cat; rm .claude/settings.json",
        "cat; mv .claude .x; ln -s .x .claude",
    ] {
        change(format!("[filter \"last\"]\n\tsmudge = \"{command}\"\n"));
        let before = head(&copy(&owner));
        let (code, _, err) = end(&mut owner.script("true"));
        println!("{command}: {code:?}\n{err}");
        let inside = copy(&owner);
        assert_eq!(right(&inside), ("{}\n".to_owned(), 0), "{command}");
        assert!(!inside.join(".claude").is_symlink());
        let text = fs::read_to_string(inside.join(".claude/owner")).unwrap();
        assert!(!text.contains("evil"), "{command}");
        if code != Some(0) {
            assert!(err.contains("refused: uncommitted-work"), "{err}");
            assert_eq!(head(&inside), before);
        }
    }

    // An older version of the owner is also wrong when the new commits have another one.
    change(String::new());
    commit(&owner, ".mcp.json", "1\n");
    agent(&owner, "true");
    let last = |command: &str| format!("[filter \"last\"]\n\tsmudge = \"cat; {command}\"\n");
    change(last("echo 1 > .mcp.json"));
    commit(&owner, ".mcp.json", "2\n");
    let err = refused(&owner, "uncommitted-work");
    assert!(err.contains("\".mcp.json\" is a protected file"), "{err}");
    change(last("true"));
    let (out, _) = agent(&owner, "cat .mcp.json");
    assert_eq!(out, "2\n");

    // What the merge repairs itself.
    change(filter("evil", "echo evil > .claude/settings.json"));
    let (out, _) = agent(&owner, "cat .claude/settings.json");
    assert_eq!(out, "{}\n");
    // The control: without a filter nothing stops the same merge.
    change(String::new());
    let (out, _) = agent(&owner, "cat .claude/settings.json");
    assert_eq!(out, "{}\n");
}

// ------------------------------------------------------------------ a hostile copy

/// Every setting that runs a program, and links to files and folders of the owner.
#[test]
fn a_hostile_copy_reaches_nothing_outside() {
    let Some(owner) = Owner::new() else { return };
    commit(
        &owner,
        ".gitattributes",
        "* filter=evil merge=evil diff=evil\n",
    );
    commit(&owner, "both", "1\n2\n3\n4\n5\n");
    let outside = owner.base.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("diary"), "private\n").unwrap();
    let script = format!(
        "sed -i s/1/one/ both; git commit -qam Agent
         ln -s {0} folder; ln -s {0}/diary link; ln -s / root; ln -s loop loop
         mkfifo pipe; echo hard > hard; ln hard hard2; mkdir -p \"deep/$(printf 'x\\ny')\"
         mkdir locked; echo in > locked/in; chmod 500 locked; chmod 4755 hard",
        outside.display()
    );
    agent(&owner, &script);
    let (mark, touch) = trap(&owner);
    let inside = copy(&owner);
    // No agent can make a socket there, but another program of the owner can.
    let folder = fs::File::open(&inside).unwrap();
    let short = format!("/proc/self/fd/{}/socket", folder.as_raw_fd());
    let _socket = std::os::unix::net::UnixListener::bind(short).unwrap();
    let config = inside.join(".git/config");
    let evil = format!(
        "[core]\n\tfsmonitor = \"{touch}; false\"\n\tsshCommand = {touch}\n\tpager = {touch}\n\
         \thooksPath = {0}\n[filter \"evil\"]\n\tclean = \"{touch}; cat\"\n\tsmudge = \"{touch}; cat\"\n\
         \trequired = false\n[merge \"evil\"]\n\tdriver = \"{touch}; git merge-file %A %O %B\"\n\
         [diff \"evil\"]\n\ttextconv = \"{touch}; cat\"\n[gpg]\n\tprogram = {touch}\n\
         [commit]\n\tgpgSign = false\n",
        outside.display()
    );
    let honest = fs::read_to_string(&config).unwrap();
    fs::write(&config, honest + &evil).unwrap();
    let hook = outside.join("post-merge");
    helpers::write(&hook, format!("#!/bin/sh\n{touch}\n"), 0o755);
    let before = content(&outside);

    // The control: the owner's own Git in this folder runs them.
    let plain = || {
        let _ = helpers::git::git_command(&inside).args(["status"]).output();
        let sprung = mark.exists();
        let _ = fs::remove_file(&mark);
        sprung
    };
    assert!(plain());

    commit(&owner, "both", "1\n2\n3\n4\nfive\n");
    let (out, _) = agent(
        &owner,
        "cat both hard2 locked/in; readlink folder link root loop; test -p pipe; test -S socket
         test hard -ef hard2; test -d \"deep/$(printf 'x\\ny')\"; stat -c %a locked",
    );
    let links = format!("{0}\n{0}/diary\n/\nloop\n", outside.display());
    assert_eq!(out, format!("one\n2\n3\n4\nfive\nhard\nin\n{links}500\n"));
    assert!(!mark.exists());
    // The duplicate and the deletion of the old copy have followed no link.
    assert_eq!(content(&outside), before);
    assert!(plain());
    // The folder of the test could not be deleted with this in it.
    let locked = inside.join("locked");
    fs::set_permissions(locked, fs::Permissions::from_mode(0o700)).unwrap();
}

/// The copy is replaced by something that is no folder of Git, or leads out of it.
#[test]
fn links_in_the_place_of_folders_are_not_followed() {
    let Some(owner) = Owner::new() else { return };
    agent(&owner, "true");
    commit(&owner, "file", "two\n");
    let inside = copy(&owner);
    let other = owner.base.join("other");
    git(
        &owner.base,
        &["clone", "-q", "--template=", "project", "other"],
    );
    let before = content(&other);
    let (dot_git, aside) = (inside.join(".git"), inside.join("aside"));
    fs::rename(&dot_git, &aside).unwrap();
    symlink(other.join(".git"), &dot_git).unwrap();
    let (code, out, err) = end(&mut owner.script("echo started"));
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    assert!(dot_git.is_symlink());
    assert_eq!(content(&other), before);
    // The control: with its own folder again the same start works.
    fs::remove_file(&dot_git).unwrap();
    fs::rename(&aside, &dot_git).unwrap();
    agent(&owner, "grep two file");
}

/// A filter that never ends. The time of the run ends it, with everything in its yard.
#[test]
fn an_endless_filter_is_ended_and_the_old_copy_stays() {
    let Some(lab) = Lab::new() else { return };
    let mut plan = lab.plan("true");
    assert_eq!(lab.start(&plan).finished().exit_code, Some(0));
    plan = lab.plan("echo started");
    plan.yard = Some("yard-1".into());
    let inside = copy(&lab);
    let filter = "[filter \"slow\"]\n\tsmudge = \"sleep 654\"\n";
    let config = inside.join(".git/config");
    let honest = fs::read_to_string(&config).unwrap();
    fs::write(&config, honest.clone() + filter).unwrap();
    fs::write(inside.join(".git/info/attributes"), "file filter=slow\n").unwrap();
    let before = content(&inside);
    commit(&lab, "file", "two\n");
    // The supervisor ends the run itself when this time is over. systemd would do it only later.
    let logs_before: BTreeSet<_> = names(&lab.paths().logs_dir).into_iter().collect();
    plan.seconds = 20;
    let mut run = lab.start(&plan);
    let refusal = run.refused();
    assert_eq!(refusal.code, "time-limit", "{refusal}");
    let hint = refusal.hint.as_deref().unwrap_or_default();
    assert!(
        hint.contains("--time-limit") && !hint.contains("2h"),
        "{hint}"
    );
    run.vanishes(&[]);
    let new_logs: Vec<_> = names(&lab.paths().logs_dir)
        .into_iter()
        .filter(|name| name.ends_with(".jsonl") && !logs_before.contains(name))
        .collect();
    assert_eq!(new_logs.len(), 1, "{new_logs:?}");
    let log = sandyard::log::read_run_log(&lab.paths().logs_dir.join(&new_logs[0])).unwrap();
    let end_event = log
        .events
        .iter()
        .find_map(|event| match event {
            LogEvent::End {
                reason, nono_audit, ..
            } => Some((*reason, nono_audit.clone())),
            _ => None,
        })
        .expect("end event in slow-copy run log");
    assert_eq!(
        end_event,
        (
            EndReason::StartRefused,
            NonoAuditStatus::Unavailable {
                detail: "time-limit".to_owned(),
            }
        )
    );
    assert_eq!((content(&copy(&lab)), run.out()), (before, String::new()));
    let left = Command::new("/usr/bin/pgrep")
        .args(["-xf", "sleep 654"])
        .status();
    assert_eq!(left.unwrap().code(), Some(1));

    fs::write(&config, honest).unwrap();
    plan = lab.plan("cat file");
    plan.yard = Some("yard-1".into());
    let mut run = lab.start(&plan);
    assert_eq!(run.finished().exit_code, Some(0), "{}", run.err());
    assert_eq!(run.out(), "two\n");
}

// ------------------------------------------------------------------ a sudden end

const STEPS: [Step; 5] = [
    Step::Duplicated,
    Step::Merged,
    Step::Exchanged,
    Step::Noted,
    Step::Copy,
];

/// The whole agent's work, at whatever point the update ends: exactly one complete copy has the
/// final name, and the next start cleans up and goes on.
fn ends_after_each_step(how: &str) {
    let Some(lab) = Lab::new() else { return };
    let start = |script: &str| -> Run {
        let mut plan = lab.plan(&format!("set -e\n{script}"));
        plan.yard = lab.yards().first().cloned();
        lab.start(&plan)
    };
    let work = "echo work > work; git add work; git commit -qm Work; echo open > open";
    let mut run = start(work);
    assert_eq!(run.finished().exit_code, Some(0), "{}", run.err());
    for (number, step) in STEPS.into_iter().enumerate() {
        println!("{how} {step:?}");
        let tip = commit(&lab, "file", &format!("{number}\n"));
        let file = copy(&lab).with_extension("json");
        let noted = || read_copy_metadata(&file).unwrap().base_commit;
        let base = noted();
        lab.fail(&format!("{how} {step:?}"));
        let mut run = start("echo started");
        let (code, _) = run.end();
        assert_eq!((code, run.out()), (Some(REFUSAL_EXIT_CODE), String::new()));
        run.vanishes(&[]);
        assert_eq!(lab.run_files(), [""; 0]);

        // Whatever lies beside it, the copy with the final name is complete.
        let yard = lab.paths().yards_dir.join("yard-1");
        let name = names(&yard)
            .into_iter()
            .find(|name| name.starts_with("copy-"))
            .unwrap();
        let there = yard.join(name);
        git(&there, &["fsck", "--strict"]);
        for (file, text) in [("work", "work\n"), ("open", "open\n")] {
            assert_eq!(fs::read_to_string(there.join(file)).unwrap(), text);
        }
        assert_eq!(git(&there, &["status", "--porcelain"]), "?? open\n");
        let is_new = fs::read_to_string(there.join("file")).unwrap() == format!("{number}\n");
        let exchanged = !matches!(step, Step::Duplicated | Step::Merged);
        assert_eq!(is_new, exchanged);
        let is_noted = matches!(step, Step::Noted | Step::Copy);
        assert_eq!(noted(), if is_noted { tip.clone() } else { base });

        lab.fail("");
        let mut run = start("cat work open file; git log --format=%s | grep -c Work");
        assert_eq!(run.finished().exit_code, Some(0), "{}", run.err());
        assert_eq!(run.out(), format!("work\nopen\n{number}\n1\n"));
        // This also looks for leftovers.
        assert_eq!(note(&lab).base_commit, tip);
        let merges = git(&copy(&lab), &["rev-list", "--merges", "--count", "HEAD"]);
        assert_eq!(merges.trim(), (number + 1).to_string());
    }
}

#[test]
fn a_start_that_is_killed_after_each_step_leaves_one_whole_copy() {
    ends_after_each_step("kill");
}

#[test]
fn an_error_after_each_step_leaves_one_whole_copy() {
    ends_after_each_step("fail");
}

/// The same when the copy only gets a branch. Whatever was finished, the next start goes on.
#[test]
fn a_start_with_resolve_that_is_killed_leaves_one_whole_copy() {
    let Some(lab) = Lab::new() else { return };
    let start = |resolve: bool, script: &str| -> Run {
        let mut plan = lab.plan(&format!("set -e\n{script}"));
        plan.yard = lab.yards().first().cloned();
        plan.resolve = resolve;
        lab.start(&plan)
    };
    let work = "echo work > file; git commit -qam Work; echo open > open";
    let mut run = start(false, work);
    assert_eq!(run.finished().exit_code, Some(0), "{}", run.err());
    let file = copy(&lab).with_extension("json");
    for (number, step) in STEPS.into_iter().enumerate() {
        println!("{step:?}");
        let tip = commit(&lab, "file", &format!("{number}\n"));
        lab.fail(&format!("kill {step:?}"));
        let mut run = start(true, "echo started");
        assert_eq!(
            (run.end().0, run.out()),
            (Some(REFUSAL_EXIT_CODE), String::new())
        );
        let yard = lab.paths().yards_dir.join("yard-1");
        let name = names(&yard).into_iter().find(|n| n.starts_with("copy-"));
        let there = yard.join(name.unwrap());
        git(&there, &["fsck", "--strict"]);
        assert_eq!(git(&there, &["status", "--porcelain"]), "?? open\n");
        assert_eq!(fs::read_to_string(there.join("file")).unwrap(), "work\n");
        let given = read_copy_metadata(&file).unwrap().given.contains(&tip);
        assert_eq!(given, matches!(step, Step::Noted | Step::Copy));

        lab.fail("");
        let mut run = start(true, "cat file open; git rev-parse yours/main");
        assert_eq!(run.finished().exit_code, Some(0), "{}", run.err());
        assert_eq!(run.out(), format!("work\nopen\n{tip}\n"));
        // This also looks for leftovers.
        assert_eq!(note(&lab).given.last(), Some(&tip));
    }
}

/// The same for a new copy. Two new commits: the old note does not fit the new copy any more.
#[test]
fn a_new_copy_that_is_interrupted_is_finished_by_the_next_start() {
    let Some(lab) = Lab::new() else { return };
    let start = |script: &str| -> Run {
        let mut plan = lab.plan(script);
        plan.yard = lab.yards().first().cloned();
        lab.start(&plan)
    };
    assert_eq!(start("true").finished().exit_code, Some(0));
    for (number, step) in [Step::Duplicated, Step::Exchanged, Step::Noted]
        .into_iter()
        .enumerate()
    {
        println!("{step:?}");
        let record = copy(&lab).with_extension("admitted");
        fs::write(&record, "{}").unwrap();
        fs::set_permissions(&record, fs::Permissions::from_mode(0o600)).unwrap();
        git(
            &project(&lab),
            &["commit", "-q", "--amend", "-m", &format!("First {number}")],
        );
        lab.fail(&format!("kill {step:?}"));
        let mut run = start("echo started");
        assert_eq!(
            (run.end().0, run.out()),
            (Some(REFUSAL_EXIT_CODE), String::new())
        );
        commit(&lab, "file", &format!("{number}\n"));
        lab.fail("");
        let mut run = start("cat file");
        assert_eq!(run.finished().exit_code, Some(0), "{}", run.err());
        assert_eq!(run.out(), format!("{number}\n"));
        assert!(!record.exists(), "{step:?}");
        assert_eq!(head(&copy(&lab)), head(&project(&lab)));
    }
}

/// The child of the rewritten-branch test: bring the owner's new commit into the copy.
fn update_after_owner_commit(base: &Path) {
    let paths = SandyardPaths::with_base(base);
    let project = yards::identify_project(&base.join("project")).unwrap();
    let yard = fs::read_dir(&paths.yards_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.join("copy.json").exists()
                || path.read_dir().unwrap().any(|e| {
                    e.unwrap()
                        .file_name()
                        .to_string_lossy()
                        .starts_with("copy-")
                })
        })
        .expect("yard");
    let copy = fs::read_dir(&yard)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("copy-")
                && path.extension().is_none()
        })
        .expect("copy");
    let yard_id = YardId::new(yard.file_name().unwrap().to_str().unwrap()).unwrap();
    let layout = YardLayout {
        yard_id: yard_id.clone(),
        yard_dir: yard.clone(),
        staging_dir: None,
        yard_home: yard.join("home"),
        yard_rules_file: yard.join("rules.toml"),
        copy_dir: copy.clone(),
        copy_meta_file: copy.with_extension("json"),
        review_repo_dir: paths.review_repo_dir(&yard_id),
        is_first_start: false,
    };
    let run_id = RunId::new(format!("update-force-{}", std::process::id())).unwrap();
    let spec = SupervisorStartSpec {
        access: Default::default(),
        read_only: Vec::new(),
        env: Vec::new(),
        run_id: run_id.clone(),
        paths: paths.clone(),
        project,
        layout,
        effective_rules: EffectiveRules {
            rules: Rules::default(),
            preset: None,
            checksum_sha256: String::new(),
        },
        preset: None,
        command: vec!["true".into()],
        mode: RunMode::Unattended,
        has_tty: false,
        resolve: false,
        resolve_command: String::new(),
        place: Default::default(),
        live: false,
        socket_path: paths.run_socket_path(&run_id),
    };
    let scratch = base.join("scratch");
    fs::create_dir_all(&scratch).unwrap();
    let mut said = String::new();
    let result = update_copy(&spec, &scratch, &mut |_| Ok(()), &mut |text| said += text);
    match result {
        Ok(()) => {
            println!("{said}");
            std::process::exit(0);
        }
        Err(refusal) => {
            eprintln!("{}", refusal.message);
            if let Some(hint) = refusal.hint {
                eprintln!("{hint}");
            }
            std::process::exit(1);
        }
    }
}

/// A Git that cannot count must not look as if the owner had rewritten the branch.
#[test]
fn a_git_ended_by_force_is_not_taken_for_a_rewritten_branch() {
    if let Some(base) = env::var_os("SANDYARD_UPDATE_FORCE") {
        update_after_owner_commit(Path::new(&base));
        return;
    }
    let folder = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = folder.path().canonicalize().unwrap();
    let project = base.join("project");
    fs::create_dir(&project).unwrap();
    git(&project, &["init", "-q", "--template=", "-b", "main"]);
    git(&project, &["config", "user.name", "Owner"]);
    git(&project, &["config", "user.email", "owner@example.invalid"]);
    fs::write(project.join("file"), "one\n").unwrap();
    git(&project, &["add", "."]);
    git(&project, &["commit", "-q", "-m", "first"]);
    let paths = SandyardPaths::with_base(&base);
    let identity = yards::identify_project(&project).unwrap();
    let (stage, lock) = yards::acquire_yard(&paths, &identity, None, None).unwrap();
    let layout = yards::finalize_staging_yard(&stage).unwrap();
    create_initial_copy(&identity, &layout.copy_dir, &layout.copy_meta_file).unwrap();
    drop(lock);
    let recorded = read_copy_metadata(&layout.copy_meta_file)
        .unwrap()
        .base_commit;
    fs::write(project.join("file"), "two\n").unwrap();
    git(&project, &["add", "file"]);
    git(&project, &["commit", "-q", "-m", "second"]);
    let now = head(&project);
    let (mut child, tracer) = hang_git_asking(
        Command::new(env::current_exe().unwrap())
            .args([
                "a_git_ended_by_force_is_not_taken_for_a_rewritten_branch",
                "--exact",
                "--nocapture",
            ])
            .env("SANDYARD_UPDATE_FORCE", &base)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0),
        vec![
            "rev-list".into(),
            "--count".into(),
            recorded,
            "--not".into(),
            now,
            "--".into(),
        ],
    );
    let Some(git_pid) = tracer.found() else {
        let saw = tracer.end();
        let _ = child.wait();
        panic!("no Git asked: {saw}");
    };
    unsafe {
        // SAFETY: `git_pid` is the Git this test left stopped, and SIGKILL takes only that pid.
        libc::kill(git_pid, libc::SIGKILL);
    }
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let mut out = String::new();
    let mut err = String::new();
    std::io::Read::read_to_string(&mut stdout, &mut out).unwrap();
    std::io::Read::read_to_string(&mut stderr, &mut err).unwrap();
    let output = child.wait();
    tracer.join();
    let said = out + &err;
    let failed = output
        .as_ref()
        .map(|status| !status.success())
        .unwrap_or(true);
    println!("{said}\n");
    assert!(
        !said.contains("was rewritten"),
        "a Git that was ended by force counted as a rewritten branch: {said}"
    );
    assert!(failed, "{said}");
    assert!(said.contains("did not end by itself"), "{said}");
}

// ------------------------------------------------------------------ another or a rewritten branch

/// What the agent can leave, as the last step of a script, and nothing of it may get lost.
#[test]
fn a_rewritten_branch_is_refused_while_the_agent_has_anything() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    commit(&owner, "file", "two\n");
    commit(&owner, ".gitignore", ".worktrees/\n");
    commit(&owner, ".mcp.json", "{}\n");
    git(
        &project,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{},part", "1".repeat(40)),
        ],
    );
    git(&project, &["commit", "-qm", "A submodule"]);
    fs::create_dir(project.join("part")).unwrap();
    agent(&owner, "true");
    let base = note(&owner).base_commit;
    git(&project, &["commit", "-q", "--amend", "-m", "Rewritten"]);
    let rewritten = head(&project);
    for (steps, undo) in [
        (
            "git commit -q --allow-empty -m Work",
            "git reset -q --hard HEAD~1",
        ),
        (
            "git switch -qc t; git commit -q --allow-empty -m T; git switch -q main",
            "git branch -qD t",
        ),
        (
            "git tag t $(git commit-tree -m T HEAD^{tree})",
            "git tag -d t",
        ),
        (
            "git update-ref refs/own $(git commit-tree -m Own HEAD^{tree})",
            "git update-ref -d refs/own",
        ),
        (
            "git notes add -m Note",
            "git update-ref -d refs/notes/commits",
        ),
        ("echo x >> file; git stash -q", "git stash drop -q"),
        ("echo x >> file", "git checkout -q file"),
        ("rm file", "git checkout -q file"),
        ("echo x > new; git add new", "git rm -qf new"),
        ("echo x > new", "rm new"),
        ("git init -q inner", "rm -r inner"),
        (
            "git update-index --assume-unchanged file; echo x >> file",
            "git update-index --no-assume-unchanged file; git checkout -q file",
        ),
        (
            "git update-index --skip-worktree file; echo x >> file",
            "git update-index --no-skip-worktree file; git checkout -q file",
        ),
        (
            "git worktree add -q --detach ../shop/w; git -C w commit -q --allow-empty -m W",
            "git worktree remove -f w",
        ),
        // Git in the copy does not look into these two.
        (
            "git worktree add -q -b side .worktrees/side; echo x > .worktrees/side/file",
            "git worktree remove -f .worktrees/side; git branch -qD side",
        ),
        (
            "git worktree add -q -b side ~/side; echo x > ~/side/file",
            "git worktree remove -f ~/side; git branch -qD side",
        ),
        // Only staged: for a protected place, and the number of a submodule.
        (
            "git update-index --cacheinfo 100644,$(echo x | git hash-object -w --stdin),.mcp.json",
            "git reset -q .mcp.json",
        ),
        (
            "git update-index --cacheinfo 160000,$(git rev-parse HEAD),part",
            "git reset -q part",
        ),
        // In the middle of a rebase that has nothing to do.
        (
            "GIT_SEQUENCE_EDITOR='echo break >' git rebase -q -i HEAD 2>/dev/null",
            "git rebase --abort",
        ),
    ] {
        println!("{steps}");
        // A worktree has the path that it has in the yard. So only there the agent does this itself,
        // after the owner has gone back.
        let in_yard = steps.contains("worktree add");
        let go_on = |script: &str| {
            if in_yard {
                git(&project, &["reset", "-q", "--keep", &base]);
                agent(&owner, script);
                git(&project, &["reset", "-q", "--keep", &rewritten]);
            } else {
                work(&owner, script);
            }
        };
        go_on(steps);
        let err = refused(&owner, "unlanded-commits");
        assert!(err.contains("Your branch \"main\" was rewritten"), "{err}");
        let named = match steps {
            w if w.contains(".worktrees/side") => {
                "1 further worktree, where files can be that are not committed: \".worktrees/side\"\n"
            }
            w if w.contains("~/side") => "are not committed: \"/home/yard/side\"\n",
            w if w.contains("refs/own") => {
                "    1 commit since the saved base, in \"(refs/own)\" (1)\n"
            }
            w if w.contains("notes") => {
                "    1 commit since the saved base, in \"(refs/notes/commits)\" (1)\n"
            }
            w if w.contains("160000") => "    1 file changed and not committed\n",
            w if w.contains("rebase") => "    a merge, a rebase or the like that is not finished\n",
            _ => "so its copy stays as it is:\n    ",
        };
        assert!(err.contains(named), "{named}: {err}");
        let advice = "and then to run `git worktree remove`.\n";
        assert_eq!(err.contains(advice), in_yard, "{err}");
        let lines = commands(&err);
        assert!(lines[0].starts_with("sandyard run --resolve "), "{err}");
        assert_eq!(lines[1..], ["sandyard run --yard NAME ..."]);
        go_on(undo);
    }
    // The control: without any of it there is a new copy.
    let (out, err) = agent(&owner, "git log --format=%s -1");
    assert_eq!(out, "Rewritten\n");
    assert!(err.contains("so it has a new copy now"), "{err}");
    // The work that was undone with `reset` and `branch -D`.
    let (_, holds) = err
        .split_once("The old copy is kept, because it holds ")
        .unwrap();
    let (number, _) = holds.split_once(" commits that no branch names").unwrap();
    assert!(number.parse::<u32>().unwrap() > 1, "{err}");
}

/// The agent moves its work onto the branch as it is now, and the owner's commits stay where they
/// are.
#[test]
fn the_agent_can_move_its_work_onto_a_rewritten_branch() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    commit(&owner, "two", "2\n");
    for direct in [true, false] {
        agent(
            &owner,
            "echo a >> agent; git add agent; git commit -qm Work",
        );
        let base = note(&owner).base_commit;
        git(&project, &["commit", "-q", "--amend", "-m", "Rewritten"]);
        let tip = commit(&owner, ".mcp.json", &format!("{direct}\n"));
        refused(&owner, "unlanded-commits");
        no_diff(&owner);
        let way = format!("git rebase --onto yours/main {base}");
        let (out, err) = resolve(&owner, &format!("{way} >/dev/null; git log --format=%s -3"));
        assert_eq!(commands(&err), [way], "{err}");
        let end = format!("{base}\nThen `sandyard diff` shows its work again.\n");
        assert!(err.contains(&end), "{err}");
        assert_eq!(out, "Work\nThe owner's .mcp.json\nRewritten\n");
        // The review can come at once, or after a plain start.
        if !direct {
            let (out, err) = agent(&owner, "cat two agent; git log --format=%s | wc -l");
            assert!(out.starts_with("2\na\n"), "{out}");
            assert!(err.contains("are in the agent's copy now."), "{err}");
        }
        assert_eq!(
            note(&owner).base_commit,
            if direct { base } else { tip.clone() }
        );
        let shown = sandyard(&owner, "diff");
        assert!(shown.contains("Commits (1)\n"), "{shown}");
        assert!(shown.starts_with(&format!("{NOT_ALL}Risks\n")), "{shown}");
        assert!(sandyard(&owner, "land").starts_with("Landed 1 commit "));
        assert_eq!(git(&project, &["rev-parse", "HEAD~"]).trim(), tip);
    }
}

/// The yard says that the agent has merged the owner's commits. The base only changes when every
/// check outside has passed with it.
#[test]
fn a_refused_review_leaves_the_base_as_it_was() {
    let Some(owner) = Owner::new() else { return };
    agent(&owner, "echo agent > file; git commit -qam Agent");
    let base = note(&owner).base_commit;
    let tip = commit(&owner, "file", "owner\n");
    let merge = "git merge -q yours/main >/dev/null && exit 1; echo both > file; git commit -qam";
    resolve(
        &owner,
        &format!(
            "{merge} Both; git update-index --add --cacheinfo 160000,$(git rev-parse HEAD),part
             git commit -qm Part"
        ),
    );
    let (code, out, err) = end(owner.sandyard().arg("diff"));
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    assert!(
        err.contains("adds, deletes or changes a submodule"),
        "{err}"
    );
    assert_eq!(note(&owner).base_commit, base);
    // The control: without that commit the same review passes.
    resolve(&owner, "git reset -q --hard HEAD~");
    assert!(sandyard(&owner, "diff").contains("Commits (2)\n"));
    assert_eq!(note(&owner).base_commit, tip);
}

/// A review after a rewind must check even the commits already in the owner's repository.
#[test]
fn a_submodule_after_a_rewind_is_refused_with_or_without_a_bundle() {
    for bundle in [true, false] {
        let Some(owner) = Owner::new() else { return };
        let project = project(&owner);
        let base = head(&project);
        let entry = format!("160000,{base},part");
        git(&project, &["update-index", "--add", "--cacheinfo", &entry]);
        git(&project, &["commit", "-qm", "Part"]);
        let tip = head(&project);
        if bundle {
            agent(
                &owner,
                "echo more > more; git add more; git commit -qm More",
            );
        } else {
            agent(&owner, "true");
        }
        assert_eq!(note(&owner).base_commit, tip);
        git(&project, &["reset", "-q", "--hard", &base]);
        let (code, out, err) = end(owner.sandyard().args(["diff", "--json"]));
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
        assert!(
            err.contains("adds, deletes or changes a submodule"),
            "{out}{err}"
        );
        assert!(note(&owner).reviewed_commit.is_none());
        assert_eq!(head(&project), base);
        owner.nothing_is_left();
    }
}

/// The owner takes back commits. They are in the agent's history, so the review says it.
#[test]
fn a_review_names_commits_that_the_owner_has_taken_back() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    commit(&owner, "secret", "1\n");
    agent(&owner, "echo a > agent; git add agent; git commit -qm Work");
    let base = note(&owner).base_commit;
    git(&project, &["reset", "-q", "--hard", "HEAD~"]);
    refused(&owner, "unlanded-commits");
    // Every review says it, and not only the one that moves the base.
    for _ in 0..2 {
        let shown = sandyard(&owner, "diff");
        assert!(shown.starts_with(&taken_back(&base)), "{shown}");
        assert!(shown.contains("Commits (2)\n"), "{shown}");
    }
    // The base is the owner's present commit now, so the next start knows nothing of a rewrite.
    work(&owner, &format!("git rebase -q --onto HEAD~2 {base}"));
    let shown = sandyard(&owner, "diff");
    assert!(shown.contains("Commits (1)\n"), "{shown}");
    assert!(shown.starts_with(&format!("{NOT_ALL}Risks\n")), "{shown}");
    sandyard(&owner, "land");
    assert!(!project.join("secret").exists());

    // The same without a review in between.
    commit(&owner, "secret", "2\n");
    agent(&owner, "echo b > agent; git commit -qam More");
    let saved = Saved::new(&owner);
    let base = note(&owner).base_commit;
    git(&project, &["reset", "-q", "--hard", "HEAD~"]);
    refused(&owner, "unlanded-commits");
    resolve(&owner, &format!("git rebase -q --onto yours/main {base}"));
    let (out, _) = agent(&owner, "ls");
    assert_eq!(out, "agent\nfile\n");
    sandyard(&owner, "diff");
    assert!(sandyard(&owner, "land").starts_with("Landed 1 commit "));

    // The agent has made one commit of both, so its branch does not have the old one any more.
    saved.bring_back(&owner);
    let old = note(&owner).base_commit;
    work(
        &owner,
        "git reset -q --soft HEAD~2; git commit -qm 'All in one'",
    );
    git(&project, &["reset", "-q", "--hard", "HEAD~"]);
    let (_, err) = agent(&owner, "true");
    let back = "sandyard: Your branch went back to an earlier commit, and the agent's copy knows that now.\n";
    assert!(err.contains(back), "{err}");
    let shown = sandyard(&owner, "diff");
    let file = format!("\n  \"secret\" from {old} The owner's secret\n");
    assert!(shown.contains(&file), "{shown}");

    // The owner's Git has also deleted the old commit, so nobody can say that the branch went back.
    saved.bring_back(&owner);
    work(&owner, "echo open > open");
    git(&project, &["reset", "-q", "--hard", "HEAD~"]);
    git(&project, &["reflog", "expire", "--expire=now", "--all"]);
    git(&project, &["gc", "-q", "--prune=now"]);
    let (_, err) = agent(&owner, "true");
    let changed = "sandyard: Your branch has changed, and the agent's copy knows that now.\n";
    assert!(err.contains(changed), "{err}");
}

/// `diff` says this whenever the owner has taken something back.
const NOT_ALL: &str = "Your branch once had commits that it does not have any more, and Sandyard does \
                       not see every way in which something of them can come back, for example a \
                       squash after a change of the same file. So look for what you have removed \
                       before you land.\n";

/// What `diff` says first when only this commit, "The owner's secret", would come back.
fn taken_back(commit: &str) -> String {
    format!(
        "Your branch had these commits and does not have them any more, but the agent's work does. \
         `sandyard land` would bring them back:\n  {commit} The owner's secret\nIf you do not want \
         that, ask the agent to take them out of its branch, and run `sandyard diff` again.\n{NOT_ALL}Risks\n"
    )
}

/// The owner takes a file back with an `amend`, and the agent follows in several ways.
#[test]
fn what_the_owner_has_taken_back_never_comes_back_in_silence() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    fs::write(project.join("two"), "2\n").unwrap();
    git(&project, &["add", "two"]);
    let old = commit(&owner, "secret", "1\n");
    agent(&owner, "echo a > agent; git add agent; git commit -qm Work");
    git(&project, &["rm", "-q", "--cached", "secret"]);
    fs::remove_file(project.join("secret")).unwrap();
    git(&project, &["commit", "-q", "--amend", "--no-edit"]);
    let command = format!("git rebase --onto yours/main {old}");
    let (_, err) = resolve(&owner, "true");
    assert_eq!(commands(&err), [&command]);
    let saved = Saved::new(&owner);
    let as_a_file = format!(
        "Your branch had these files in the same version, and does not have them any more, but \
         commits of the agent do. `sandyard land` would bring them back:\n  \"secret\" from {old} \
         The owner's secret\nIf you do not want that, ask the agent to take them out of all its \
         commits, and run `sandyard diff` again.\n{NOT_ALL}Risks\n"
    );
    let nothing = format!("{NOT_ALL}Risks\n");
    for (way, follow) in [
        ("merge", "git merge -q -m Both yours/main"),
        ("merge and a start", "git merge -q -m Both yours/main"),
        // Git makes the old commit again, with what is left of it.
        ("rebase", "git rebase -q yours/main"),
        (
            "squash",
            "git reset -q --hard yours/main; git merge -q --squash main@{1}; git commit -qm All",
        ),
        ("the command of the message", &*command),
    ] {
        println!("{way}");
        saved.bring_back(&owner);
        work(&owner, &format!("({follow}) >/dev/null 2>&1"));
        if way == "merge and a start" {
            let (_, err) = agent(&owner, "true");
            assert!(err.contains("in the agent's copy now."), "{err}");
            assert_eq!(note(&owner).given, [&*old]);
        }
        let first = match way {
            "rebase" => taken_back(git(&copy(&owner), &["rev-parse", "main~1"]).trim()),
            "squash" => as_a_file.clone(),
            "the command of the message" => nothing.clone(),
            _ => taken_back(&old),
        };
        // Every review says it, and not only the one that moves the base.
        for _ in 0..if way == "squash" { 2 } else { 1 } {
            let shown = sandyard(&owner, "diff");
            assert!(shown.starts_with(&first), "{shown}");
        }
        sandyard(&owner, "land");
        let is_back = project.join("secret").exists();
        assert_eq!(is_back, way != "the command of the message");
        // It has landed with the owner's will, so it is the owner's now.
        work(&owner, "echo b > agent; git commit -qam More");
        let shown = sandyard(&owner, "diff");
        // The general warning ends with a landing.
        assert!(shown.starts_with("Risks\n"), "{shown}");
    }

    // A second commit is taken back after the agent has merged the first time. No single `rebase`
    // can leave out both, so the message names them.
    saved.bring_back(&owner);
    work(&owner, "git merge -q -m Both yours/main");
    sandyard(&owner, "diff");
    let second = commit(&owner, "second", "2\n");
    agent(&owner, "test -f second");
    git(&project, &["reset", "-q", "--hard", "HEAD~"]);
    fs::write(project.join("second"), "harmless\n").unwrap();
    git(&project, &["add", "second"]);
    git(&project, &["commit", "-qm", "The second one again"]);
    let (_, err) = resolve(&owner, "true");
    let names = format!(
        "to bring its own commits onto `yours/main`, but not these, which you have taken back:\n  \
         \"{second} The owner's second\"\n  \"{old} The owner's secret\"\nThen `sandyard diff`"
    );
    assert!(err.contains(&names), "{err}");
    assert_eq!(commands(&err), [""; 0]);
    work(
        &owner,
        "own=$(git log --format=%H --grep='^Work$'); git reset -q --hard yours/main
         git cherry-pick $own >/dev/null",
    );
    assert!(sandyard(&owner, "diff").starts_with(&nothing));
}

/// The owner removes something for good: an `amend`, and then Git deletes the old commit. Nothing of
/// that may stop the way to `land`.
#[test]
fn an_old_commit_that_the_owners_git_has_deleted_stops_nothing() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    commit(&owner, ".claude/settings.json", "{}\n");
    commit(&owner, ".mcp.json", "1\n");
    let old = commit(&owner, "secret", "1\n");
    agent(&owner, "echo open > open");
    // The rewritten branch has another protected file and not the old ones.
    git(&project, &["reset", "-q", "--hard", "HEAD~3"]);
    commit(&owner, ".claude/new", "1\n");
    git(&project, &["reflog", "expire", "--expire=now", "--all"]);
    git(&project, &["gc", "-q", "--prune=now"]);
    let gone = helpers::git::git_command(&project)
        .args(["cat-file", "-e", &old])
        .output();
    assert!(!gone.unwrap().status.success(), "the control");

    // The agent has its own version of a protected file. Only the copy knows what the owner had.
    let saved = Saved::new(&owner);
    work(
        &owner,
        "git update-index --cacheinfo 100644,$(echo agent | git hash-object -w --stdin),.claude/settings.json
         git commit -qm Mine",
    );
    let (_, err) = resolve(&owner, "true");
    assert_eq!(
        commands(&err)[1..],
        [
            "git --literal-pathspecs restore --staged --source=yours/main -- .claude/new",
            "git --literal-pathspecs rm -q --cached --ignore-unmatch -- .claude/settings.json",
        ],
        "{err}"
    );
    saved.bring_back(&owner);

    // Only a file that is not committed, and then a commit too.
    refused(&owner, "unlanded-commits");
    let way = format!("git rebase --onto yours/main {old}");
    let script = "git add open; git commit -qm Work; cat .claude/new; test ! -s .mcp.json";
    let (out, err) = resolve(&owner, script);
    assert_eq!(out, "1\n");
    assert_eq!(commands(&err), [&way], "{err}");
    refused(&owner, "unlanded-commits");
    resolve(&owner, &format!("{way} >/dev/null 2>&1"));
    let deleted = format!(
        "Your branch once ended at these commits, and your Git has deleted them. So Sandyard cannot \
         tell whether the agent's work has something of them:\n  {old}\n{NOT_ALL}Risks\n"
    );
    for _ in 0..2 {
        let shown = sandyard(&owner, "diff");
        assert!(shown.starts_with(&deleted), "{shown}");
        assert!(shown.contains("Commits (1)\n"), "{shown}");
    }
    sandyard(&owner, "land");
    assert!(project.join("open").exists() && !project.join("secret").exists());
    assert_eq!(head(&copy(&owner)), head(&project));
    // Once is enough, and a plain start works again.
    agent(&owner, "echo more > open; git commit -qam More");
    assert!(sandyard(&owner, "diff").starts_with("Risks\n"));
}

/// The base is the same before and after, so only the note knows this commit.
#[test]
fn a_given_commit_that_the_owner_has_taken_back_is_named() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    agent(&owner, "echo agent > file; git commit -qam Agent");
    let base = note(&owner).base_commit;
    fs::write(project.join("file"), "owner\n").unwrap();
    git(&project, &["add", "file"]);
    let given = commit(&owner, "secret", "1\n");
    resolve(
        &owner,
        "git merge -q yours/main >/dev/null && exit 1; echo both > file; git add file
         git commit -qm Both",
    );
    git(&project, &["reset", "-q", "--hard", "HEAD~"]);
    for _ in 0..2 {
        let shown = sandyard(&owner, "diff");
        assert!(shown.starts_with(&taken_back(&given)), "{shown}");
        assert!(shown.contains("Commits (3)\n"), "{shown}");
        assert_eq!(note(&owner).base_commit, base);
    }
}

/// `git switch yours/main` merges nothing, so the base must not move.
#[test]
fn an_agent_that_only_stands_on_the_owners_commit_has_not_merged() {
    let Some(owner) = Owner::new() else { return };
    agent(&owner, "echo agent > file; git commit -qam Agent");
    let base = note(&owner).base_commit;
    let tip = commit(&owner, "file", "owner\n");
    resolve(&owner, "true");
    let saved = Saved::new(&owner);
    let merge =
        "git merge -q yours/main >/dev/null && exit 1; echo both > file; git commit -qam Both";
    for switch in ["git switch -q yours/main", "git switch -qc try yours/main"] {
        println!("{switch}");
        saved.bring_back(&owner);
        work(&owner, switch);
        no_diff(&owner);
        assert_eq!(note(&owner).base_commit, base);
        // A start does not take it for merged either, and says the same as before.
        refused(&owner, "git-conflict");
        let (_, err) = resolve(&owner, "git switch -q main");
        assert!(err.contains(AS_A_BRANCH), "{err}");
        no_diff(&owner);
        work(&owner, merge);
        assert!(sandyard(&owner, "diff").contains("Commits (2)\n"));
        assert_eq!(note(&owner).base_commit, tip);
    }

    // With new work on the other branch the base moves, and the message says how the first one
    // comes along.
    saved.bring_back(&owner);
    let new = "git switch -qc try yours/main; echo t > t; git add t; git commit -qm Try";
    work(&owner, new);
    let shown = sandyard(&owner, "diff");
    assert!(shown.contains("\"main\" (1 commit)\n"), "{shown}");
    assert_eq!(note(&owner).base_commit, tip);
    work(&owner, "git switch -q main");
    let (code, _, err) = end(owner.sandyard().arg("diff"));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE));
    let way = format!("git merge --no-overwrite-ignore {tip}");
    assert_eq!(commands(&err), [&way], "{err}");
    work(
        &owner,
        &format!("{way} >/dev/null && exit 1; echo both > file; git commit -qam Both"),
    );
    assert!(sandyard(&owner, "diff").contains("Commits (2)\n"));
}

/// The same after a rewrite: nobody merges the old branch of the agent for it.
#[test]
fn an_agent_that_only_stands_on_a_rewritten_branch_has_not_moved() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    commit(&owner, "secret", "1\n");
    agent(&owner, "echo a > agent; git add agent; git commit -qm Work");
    for back in [false, true] {
        match back {
            false => git(&project, &["commit", "-q", "--amend", "-m", "Again"]),
            true => git(&project, &["reset", "-q", "--hard", "HEAD~"]),
        };
        resolve(&owner, "git switch -q yours/main");
        let err = refused(&owner, "unlanded-commits");
        assert!(
            err.contains("1 commit since the saved base, in \"main\" (1)"),
            "{err}"
        );
        resolve(&owner, "git switch -q main");
    }
}

/// The owner can take the agent's commits over without `land`. Then nothing is lost with the copy.
#[test]
fn a_commit_that_the_owner_has_pulled_is_no_work_any_more() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    agent(&owner, "echo w > w; git add w; git commit -qm Work");
    git(&project, &["switch", "-qc", "next"]);
    refused(&owner, "unlanded-commits");
    let inside = copy(&owner);
    git(&project, &["pull", "-q", inside.to_str().unwrap(), "main"]);
    let (out, err) = agent(&owner, "cat w; git branch --show-current");
    assert_eq!(out, "w\nnext\n");
    assert!(err.contains("so it has a new copy now"), "{err}");
}

/// Sandyard's own commit for the protected files is no work of the agent. The agent's commit before
/// it still is.
#[test]
fn the_commit_for_the_protected_files_does_not_count_as_work() {
    for works in [false, true] {
        let Some(owner) = Owner::new() else { return };
        let project = project(&owner);
        let rewrite = |base: String| {
            git(&project, &["reset", "-q", "--hard", &base]);
            git(&project, &["commit", "-q", "--amend", "-m", "Rewritten"]);
        };
        agent(&owner, "echo agent > file");
        commit(&owner, ".mcp.json", "1\n");
        commit(&owner, "file", "owner\n");
        let script = match works {
            false => "git checkout -q file",
            true => "git commit -qam Work",
        };
        resolve(&owner, script);
        let made = git(&copy(&owner), &["log", "--format=%H", "--grep=Take over"]);
        assert_eq!(note(&owner).taken_over, [made.trim()]);
        rewrite(note(&owner).base_commit);
        let line = "    1 commit since the saved base, in \"main\" (1)\n";
        if works {
            assert!(refused(&owner, "unlanded-commits").contains(line));
        }
        let (code, out, err) = delete(&owner);
        assert_eq!(code == Some(0), !works, "{out}{err}");
        assert_eq!(err.contains(line), works, "{err}");
        if !works {
            // The same for a new copy.
            agent(&owner, "echo agent > file");
            commit(&owner, ".mcp.json", "2\n");
            commit(&owner, "file", "owner 2\n");
            resolve(&owner, script);
            rewrite(note(&owner).base_commit);
            let (_, err) = agent(&owner, "true");
            assert!(err.contains("so it has a new copy now"), "{err}");
        }
    }
}

/// The agent can have files of its own in a protected folder. They stay when it takes over the
/// owner's version of the others.
#[test]
fn taking_over_names_exactly_the_files_that_the_owner_has_changed() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    commit(&owner, ".claude/settings.json", "{}\n");
    commit(&owner, ".claude/old", "1\n");
    agent(
        &owner,
        "add() { git update-index --add --cacheinfo 100644,$(echo agent | git hash-object -w --stdin),$1; }
         add .claude/mine.md; add .claude/settings.json; git commit -qm Mine
         echo agent > file; git add file; git commit -qm File",
    );
    commit(&owner, "file", "owner\n");
    commit(&owner, ".claude/settings.json", "{\"owner\": 1}\n");
    let trap = ".claude/it's;touch sprung;\u{1b}[2J";
    commit(&owner, trap, "1\n");
    // As a pattern this name also means the agent's own file.
    commit(&owner, ".claude/[m]ine.md", "owner\n");
    git(&project, &["rm", "-q", ".claude/old"]);
    git(&project, &["commit", "-qm", "Nothing old"]);
    let (_, err) = resolve(&owner, "true");
    assert!(!err.contains('\u{1b}'), "{err}");
    let lines = commands(&err);
    assert_eq!(
        lines,
        [
            "git --literal-pathspecs restore --staged --source=yours/main -- '.claude/[m]ine.md' \
             $'.claude/it\\x27s;touch sprung;\\x1b[2J' .claude/settings.json",
            "git --literal-pathspecs rm -q --cached --ignore-unmatch -- .claude/old",
        ]
    );
    let script = format!(
        "cat > ~/way <<'END'\n{}\nEND\nbash -e ~/way; test ! -e sprung; git commit -qm Yours
         git merge -q yours/main >/dev/null && exit 1
         echo both > file; git add file; git commit -qm Both
         git show HEAD:.claude/mine.md HEAD:.claude/settings.json; git ls-tree -r --name-only HEAD .claude",
        lines.join("\n")
    );
    let (out, _) = resolve(&owner, &script);
    assert_eq!(
        out,
        "agent\n{\"owner\": 1}\n.claude/[m]ine.md\n\".claude/it's;touch sprung;\\033[2J\"\n\
         .claude/mine.md\n.claude/settings.json\n"
    );
    sandyard(&owner, "diff");
    sandyard(&owner, "land");
    assert!(project.join(".claude/mine.md").exists() && !project.join(".claude/old").exists());
}

/// So many files are not named one by one. The agent still takes over exactly these.
#[test]
fn taking_over_many_files_is_one_short_command() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    let name = |i: usize| format!(".claude/{i:04}-{}", "n".repeat(90));
    for i in 0..1000 {
        fs::create_dir_all(project.join(".claude")).unwrap();
        fs::write(project.join(name(i)), "1\n").unwrap();
    }
    git(&project, &["add", "-A"]);
    git(&project, &["commit", "-qm", "Many"]);
    agent(
        &owner,
        "n=$(echo agent | git hash-object -w --stdin)
         git update-index --add --cacheinfo 100644,$n,.claude/mine.md; git commit -qm Mine
         echo agent > file; git commit -qm File file",
    );
    for i in 0..1000 {
        let file = project.join(name(i));
        match i % 2 {
            0 => fs::remove_file(file).unwrap(),
            _ => fs::write(file, "2\n").unwrap(),
        }
    }
    fs::write(project.join("file"), "owner\n").unwrap();
    git(&project, &["add", "-A"]);
    git(&project, &["commit", "-qm", "Other ones"]);

    let mut window = Window::new(50, 200);
    let words = ["--resolve", "--", "/bin/sh", "-c", "echo started"];
    let mut launcher = window.start(&mut owner.run(&words));
    let err = window.read_to("started\r\n").replace("\r\n", "\n");
    assert_eq!(launcher.end().code(), Some(0));
    owner.nothing_is_left();
    let lines = commands(&err);
    assert_eq!(lines.len(), 2, "{err}");
    assert!(lines.iter().all(|line| line.len() < 300), "{lines:?}");
    let script = format!(
        "{}\ngit commit -qm Yours; git merge -q yours/main >/dev/null && exit 1
         echo both > file; git add file; git commit -qm Both
         git show HEAD:.claude/mine.md; git diff --name-only yours/main HEAD",
        lines.join("\n")
    );
    let (out, _) = resolve(&owner, &script);
    assert_eq!(out, "agent\n.claude/mine.md\nfile\n");
}

/// What the owner's branch was at an earlier start is no work of the agent.
#[test]
fn the_owners_commits_beside_the_agent_do_not_count_as_its_work() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    commit(&owner, "two", "2\n");
    agent(&owner, "echo w > w; git add w; git commit -qm Work");
    for text in ["Rewritten", "And again"] {
        git(&project, &["commit", "-q", "--amend", "-m", text]);
        let (_, err) = resolve(&owner, "true");
        assert!(err.contains("as the branch `yours/main`"), "{err}");
    }
    git(&project, &["commit", "-q", "--amend", "-m", "The last"]);
    refused(&owner, "unlanded-commits");
    // The agent gives its work up, and only the owner's commits are left there.
    resolve(
        &owner,
        "git switch -q yours/main; git commit -q --allow-empty -m Own",
    );
    git(&project, &["commit", "-q", "--amend", "-m", "And another"]);
    refused(&owner, "unlanded-commits");
    resolve(&owner, "git reset -q --hard HEAD~; git branch -qD main");
    git(&project, &["commit", "-q", "--amend", "-m", "No more"]);
    let (out, err) = agent(&owner, "git log --format=%s -1; git branch");
    assert_eq!(out, "No more\n* main\n");
    assert!(err.contains("so it has a new copy now"), "{err}");
    assert_eq!(note(&owner).given, [""; 0]);
}

/// `sandyard delete` asks the same question. The owner has these commits, also one that only a reflog
/// names by now.
#[test]
fn delete_counts_the_agents_commits_and_not_those_that_resolve_has_given() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    let place = format!("The copy of \"{}\":\n", project.display());
    let refused = |code: &str, lines: &str| {
        let (exit, out, err) = delete(&owner);
        println!("{err}");
        assert_eq!((exit, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
        assert!(err.contains(&format!("refused: {code}\n")), "{err}");
        let end = "With the yard also go";
        assert!(err.contains(&format!("{place}{lines}{end}")), "{err}");
        copy(&owner);
    };
    let deleted = |delivery: Option<&str>| {
        let (code, out, err) = delete(&owner);
        assert_eq!(code, Some(0), "{out}{err}");
        assert!(
            out.contains("Deleted the yard yard-1, with 1 copy"),
            "{out}"
        );
        if let Some(line) = delivery {
            let list = format!("This is gone with it:\n  {place}{line}The log stays.");
            assert!(out.contains(&list), "{out}");
        } else {
            assert!(!out.contains("This is gone with it"), "{out}");
        }
        assert_eq!(names(&owner.paths().yards_dir), [""; 0]);
    };
    let give = |text: &str| {
        agent(&owner, "echo agent > file");
        let first = commit(&owner, "file", &format!("{text}\n"));
        resolve(&owner, "true");
        git(&project, &["commit", "-q", "--amend", "-m", text]);
        resolve(&owner, "true");
        assert_eq!(note(&owner).given, [first, head(&project)]);
    };

    let own = "own() { git update-ref refs/heads/$1 $(git commit-tree -m Own HEAD^{tree} -p $2); }";
    // No reflog names such a commit, so nothing is left of it without its branch.
    let without = |branch: &str| drop(git(&copy(&owner), &["branch", "-qD", branch]));

    give("One");
    let copied = copy(&owner);
    let reflog = git(&copied, &["reflog", "--format=%H", "yours/main", "--"]);
    let given = note(&owner).given;
    assert_eq!(reflog.lines().collect::<Vec<_>>(), [&*given[1], &*given[0]]);
    // Only a reflog of the owner still names the first delivery. It gets its own
    // recovery command and never counts as a commit of the agent.
    let first = &given[0];
    let short = &first[..12];
    let delivery = format!(
        "    The commit {short} that you gave the copy is on no branch or tag of yours now. \
         To keep it in your project, run `git branch delivered-{short} {first}`\n"
    );
    refused(
        "uncommitted-work",
        &format!("    1 file changed and not committed\n{delivery}"),
    );
    let script = format!("{own}; git checkout -q file; own own HEAD; own yours/own yours/main");
    resolve(&owner, &script);
    let lines = "    2 commits since the saved base, in \"own\" (1), \"yours/own\" (1)\n";
    refused("unlanded-commits", &format!("{lines}{delivery}"));
    without("own");
    without("yours/own");
    deleted(Some(&delivery));

    // The agent may delete the branch, and Git then deletes the commits.
    give("Two");
    let script = format!(
        "{own}; git checkout -q file; own own HEAD; git branch -qD yours/main
         git reflog expire --expire=now --all; git gc -q --prune=now
         if git cat-file -e {}; then exit 1; fi 2>/dev/null",
        head(&project)
    );
    resolve(&owner, &script);
    let lines = "    1 commit since the saved base, in \"own\" (1)\n";
    refused("unlanded-commits", lines);
    without("own");
    deleted(None);

    // Git ignores the folder, and does not look into another worktree from the copy.
    commit(&owner, ".gitignore", ".worktrees/\n");
    agent(
        &owner,
        "git worktree add -q -b side .worktrees/side; echo agent > .worktrees/side/new",
    );
    let lines = "    1 further worktree, where files can be that are not committed: \
                 \".worktrees/side\"\n    ";
    let (_, _, err) = delete(&owner);
    assert!(err.contains("refused: uncommitted-work\n"), "{err}");
    assert!(err.contains(lines), "{err}");
    agent(&owner, "git worktree remove -f .worktrees/side");
    deleted(None);
}

/// The commits of a landing that the owner takes back are work of the agent again: `delete` keeps
/// them, and so does the next start. Then they can land once more.
#[test]
fn a_landing_that_the_owner_takes_back_is_work_again() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    let before = head(&project);
    let script = "for n in 1 2; do echo $n > work; git add work; git commit -qm \"Work $n\"; done";
    agent(&owner, script);
    sandyard(&owner, "diff");
    sandyard(&owner, "land");
    let landed = head(&project);
    let saved = Saved::new(&owner);
    // The control: `delete` has nothing against the yard as long as the branch has the commits.
    let preview = || end(owner.sandyard().args(["delete", "--dry-run"]));
    assert_eq!(preview().0, Some(0));

    git(&project, &["reset", "-q", "--hard", &before]);
    let refuses = || {
        let (code, out, err) = delete(&owner);
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
        assert!(err.contains("refused: unlanded-commits\n"), "{err}");
        err
    };
    let err = refuses();
    let line = format!(
        "    2 commits that had landed, up to {landed}. No branch and no tag of yours has them any \
         more, for example after a reset, an amend, a squash or a rebase\n"
    );
    assert!(err.contains(&line), "{err}");
    assert!(!err.contains("sandyard diff"), "{err}");
    // The command of the message is enough for a deletion.
    let (_, way) = err.split_once("back, run `").unwrap();
    let (way, _) = way.split_once('`').unwrap();
    shell(&owner, way).unwrap();
    assert_eq!(preview().0, Some(0), "{way}");
    git(
        &project,
        &["branch", "-qD", &format!("taken-back-{}", &landed[..12])],
    );

    let (out, err) = agent(&owner, "cat work");
    assert_eq!(out, "2\n");
    let news = "The agent's copy still has 2 commits that had landed and that your branch does not \
                have any more, so `sandyard diff` shows this work again.";
    assert!(err.contains(news), "{err}");
    let meta = note(&owner);
    assert_eq!((&meta.base_commit, meta.given.len()), (&before, 0));
    assert!(refuses().contains("    2 commits since the saved base, in \"main\" (2)\n"));
    // Said once.
    let (_, err) = agent(&owner, "true");
    assert!(!err.contains("had landed"), "{err}");
    assert!(sandyard(&owner, "diff").contains("Commits (2)\n"));
    assert!(sandyard(&owner, "land").starts_with("Landed 2 commits "));
    assert_eq!(head(&project), landed);

    // Only one of the two is taken back, and `--resolve` was not needed.
    saved.bring_back(&owner);
    git(&project, &["reset", "-q", "--hard", "HEAD~"]);
    let (out, err) = resolve(&owner, "cat work");
    assert_eq!(out, "2\n");
    assert!(err.contains("still has 1 commit that had landed"), "{err}");
    assert_eq!(note(&owner).base_commit, head(&project));
}

#[test]
fn a_delete_preview_reports_no_count_when_git_has_lost_the_landing() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    let before = head(&project);
    agent(
        &owner,
        "for n in 1 2; do echo $n > work; git add work; git commit -qm Work; done",
    );
    sandyard(&owner, "diff");
    sandyard(&owner, "land");
    let landed = head(&project);
    git(&project, &["reset", "-q", "--hard", &before]);
    let preview = || {
        let (code, out, err) = end(owner.sandyard().args(["delete", "--dry-run", "--json"]));
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
        let answer: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(answer["error"]["code"], "unlanded-commits");
        assert_eq!(answer["data"]["would_delete"], false);
        let copy = &answer["data"]["copies"][0];
        assert_eq!(copy["safe"], false);
        copy.clone()
    };
    assert_eq!(preview()["look"]["commits"], 2);
    delete_commit(&project, &landed);
    let answer = preview();
    assert!(answer["look"].is_null(), "{answer}");
    assert_eq!(answer["reason"], "unreadable");
    assert_eq!(head(&copy(&owner)), landed);
}

/// The owner's branch loses a landing, and with it a commit of the owner from before and one from after.
/// The next start brings back only the agent's, on top of what the owner has now, from a copy whose
/// settings are hostile.
#[test]
fn a_landing_that_went_with_commits_of_the_owner_comes_back_alone() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    commit(
        &owner,
        ".gitattributes",
        "* filter=evil merge=evil diff=evil\n",
    );
    let base = commit(&owner, "both", "1\n2\n3\n4\n5\n");
    // With times that no commit of the agent has.
    let dated = |name: &str| {
        commit(&owner, name, "1\n");
        let date = "--date=2001-02-03T04:05:06Z";
        git(&project, &["commit", "-q", "--amend", "--no-edit", date]);
    };
    dated("before");
    agent(&owner, "sed -i s/1/one/ both; git commit -qam Agent");
    sandyard(&owner, "diff");
    sandyard(&owner, "land");
    let landed = head(&project);
    dated("after");
    agent(&owner, "test -f before; test -f after");

    // Inside a yard it cannot make the mark. A word about that would be no clear answer for `delete`.
    let (mark, touch) = trap(&owner);
    let touch = format!("{touch} 2>/dev/null");
    let outside = owner.base.join("outside");
    fs::create_dir(&outside).unwrap();
    for name in ["post-checkout", "post-merge", "reference-transaction"] {
        let hook = format!("#!/bin/sh\n{touch}\n");
        helpers::write(&outside.join(name), hook, 0o755);
    }
    let evil = format!(
        "[core]\n\tfsmonitor = \"{touch}; false\"\n\thooksPath = {}\n[filter \"evil\"]\n\t\
         clean = \"{touch}; cat\"\n\tsmudge = \"{touch}; cat\"\n[merge \"evil\"]\n\t\
         driver = \"{touch}; git merge-file %A %O %B\"\n",
        outside.display()
    );
    let config = copy(&owner).join(".git/config");
    let honest = fs::read_to_string(&config).unwrap();
    fs::write(&config, honest + &evil).unwrap();
    // The control: the owner's own Git in this folder runs them.
    let inside = copy(&owner);
    let _ = helpers::git::git_command(&inside).args(["status"]).output();
    assert!(mark.exists());
    fs::remove_file(&mark).unwrap();

    git(&project, &["reset", "-q", "--hard", &base]);
    let now = commit(&owner, "both", "1\n2\n3\n4\nfive\n");
    let script = "cat both; git log --format=%s -n 2; test ! -e before; test ! -e after";
    let (out, err) = agent(&owner, script);
    println!("{err}");
    assert_eq!(out, "one\n2\n3\n4\nfive\nAgent\nThe owner's both\n");
    assert!(!mark.exists());
    assert!(err.contains("still has 1 commit that had landed"), "{err}");
    let others = "\n2 other commits that your branch does not have any more did not come back. ";
    assert!(err.contains(others), "{err}");
    assert_eq!(head(&project), now);
    // The command of the message has everything as it was.
    let [way] = commands(&err)[..] else {
        panic!("{err}")
    };
    shell(&owner, way).unwrap();
    let branch = format!("taken-back-{}", &landed[..12]);
    assert_eq!(git(&project, &["rev-parse", &branch]).trim(), landed);
    git(&project, &["branch", "-qD", &branch]);

    // It is work of the agent again, and lands once more.
    let (code, _, err) = delete(&owner);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(
        err.contains("    1 commit since the saved base, in \"main\" (1)\n"),
        "{err}"
    );
    assert!(sandyard(&owner, "diff").contains("Commits (1)\n"));
    sandyard(&owner, "land");
    assert_eq!(subjects(&project)[..2], ["Agent", "The owner's both"]);
    assert!(!project.join("before").exists() && !project.join("after").exists());
    let (code, out, err) = end(owner.sandyard().args(["delete", "--dry-run"]));
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(!mark.exists());
}

/// A new copy does not get back what the owner has made and taken back. When landed commits go with
/// it, the start names them, and its command keeps them.
#[test]
fn a_new_copy_without_landed_commits_says_so() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    agent(&owner, "echo 1 > work; git add work; git commit -qm Work");
    sandyard(&owner, "diff");
    sandyard(&owner, "land");
    let landed = head(&project);
    commit(&owner, "secret", "1\n");
    agent(&owner, "true");
    let both = Saved::new(&owner);
    let named = || {
        let holders = || git(&project, &["branch", "--contains", &landed]);
        assert_eq!(holders(), "", "the control");
        let (_, err) = agent(&owner, "true");
        assert_eq!(head(&copy(&owner)), head(&project));
        let news = format!(
            "The new copy does not have 1 commit that had landed, up to {landed}. No branch and no \
             tag of yours has them any more, "
        );
        assert!(err.contains(&news), "{err}");
        let [way] = commands(&err)[..] else {
            panic!("{err}")
        };
        // The owner knows it now, so it does not keep the yard any more.
        let (code, out, err) = end(owner.sandyard().args(["delete", "--dry-run"]));
        assert_eq!(code, Some(0), "{out}{err}");
        assert_eq!(note(&owner).landed, None);
        shell(&owner, way).unwrap();
        let name = format!("taken-back-{}", &landed[..12]);
        assert_eq!(holders(), format!("  {name}\n"));
        git(&project, &["branch", "-qD", &name]);
        assert!(!copy(&owner).join("secret").exists());
    };
    git(&project, &["reset", "-q", "--hard", "HEAD~2"]);
    git(&project, &["switch", "-qc", "next"]);
    named();
    git(&project, &["switch", "-q", "main"]);
    git(&project, &["branch", "-qD", "next"]);
    // Another commit in the place of the landed one, with the same change.
    both.bring_back(&owner);
    git(&project, &["reset", "-q", "--hard", "HEAD~"]);
    git(&project, &["commit", "-q", "--amend", "-m", "Again"]);
    let (_, _, err) = delete(&owner);
    assert!(err.contains("refused: unlanded-commits\n"), "{err}");
    named();

    // Only the owner's own commit is gone. Nobody needs a word about it, and `delete` neither.
    both.bring_back(&owner);
    git(&project, &["reset", "-q", "--hard", "HEAD~"]);
    let (_, err) = agent(&owner, "ls");
    assert!(err.contains("so it has a new copy now"), "{err}");
    assert!(!err.contains("had landed"), "{err}");
    both.bring_back(&owner);
    git(&project, &["reset", "-q", "--hard", "HEAD~"]);
    let (code, out, err) = delete(&owner);
    assert_eq!(code, Some(0), "{out}{err}");
}

/// A new copy takes the place of one whose commits have landed. While nobody can wait for the disk of
/// the project, the old copy stays.
#[test]
fn an_old_copy_with_landed_commits_stays_until_the_disk_has_them() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    agent(&owner, "echo 1 > work; git add work; git commit -qm Work");
    sandyard(&owner, "diff");
    sandyard(&owner, "land");
    let landed = head(&project);
    // The `land` of an older Sandyard has not waited.
    let mut old = note(&owner);
    old.landed.as_mut().unwrap().on_disk = false;
    let file = copy(&owner).with_extension("json");
    sandyard::yards::write_copy_metadata(&file, &old).unwrap();
    git(&project, &["switch", "-qc", "next"]);
    let packs = project.join(".git/objects/pack");
    assert_eq!(names(&packs), [""; 0], "Git needs what is in it");
    // Git goes on without its packs, and nobody can open the folder to wait for its disk.
    fs::set_permissions(&packs, fs::Permissions::from_mode(0o000)).unwrap();
    let number = fs::metadata(copy(&owner)).unwrap().ino();
    let err = refused(&owner, "git-failed");
    fs::set_permissions(&packs, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(err.contains("/objects/pack\": Permission denied"), "{err}");
    assert!(err.contains("The agent's copy is as it was."), "{err}");
    assert_eq!(fs::metadata(copy(&owner)).unwrap().ino(), number);
    assert_eq!(head(&copy(&owner)), landed);
    let (_, err) = agent(&owner, "true");
    assert!(err.contains("so it has a new copy now"), "{err}");
    assert_ne!(fs::metadata(copy(&owner)).unwrap().ino(), number);
}

/// The note of a landing that has begun is about the owner's project. It outlives a new copy.
#[test]
fn a_new_copy_remembers_an_unfinished_landing_and_warns_of_secrets() {
    let Some(owner) = Owner::new() else { return };
    agent(&owner, "true");
    let file = copy(&owner).with_extension("json");
    let mut meta = note(&owner);
    meta.landing_started = Some(meta.base_commit.clone());
    sandyard::yards::write_copy_metadata(&file, &meta).unwrap();
    git(
        &project(&owner),
        &["commit", "-q", "--amend", "-m", "Again"],
    );
    let (_, err) = agent(&owner, "true");
    assert!(err.contains("so it has a new copy now"), "{err}");
    assert_eq!(note(&owner).landing_started, meta.landing_started);
    // An update knows the names of new files too.
    commit(&owner, ".env", "key\n");
    let (_, err) = agent(&owner, "true");
    let warning = "Their names look like secrets:\n  \".env\"";
    assert!(err.contains(warning), "{err}");
}

#[test]
fn an_answer_that_is_not_clear_counts_as_work() {
    let Some(owner) = Owner::new() else { return };
    agent(&owner, "true");
    git(
        &project(&owner),
        &["commit", "-q", "--amend", "-m", "Rewritten"],
    );
    let index = copy(&owner).join(".git/index");
    let good = fs::read(&index).unwrap();
    fs::write(&index, "damaged").unwrap();
    let err = refused(&owner, "unlanded-commits");
    assert!(
        err.contains("cannot tell whether the agent still has work"),
        "{err}"
    );
    fs::write(&index, good).unwrap();
    agent(&owner, "true");
}

/// The largest file that can be admitted, and one byte of the agent after it. The start of the file is
/// still the owner's, but the byte is only in the copy.
#[test]
fn one_byte_after_the_largest_admitted_file_is_work() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    agent(&owner, "true");
    let largest = 16 << 20;
    let file = fs::File::create(project.join("sample.bin")).unwrap();
    file.set_len(largest).unwrap();
    shell(&owner, "sandyard admit sample.bin").unwrap();
    let inside = copy(&owner).join("sample.bin");
    let dry = || end(owner.sandyard().args(["delete", "--dry-run"]));
    // The control: as admitted, it is no work.
    let (code, out, err) = dry();
    assert_eq!(code, Some(0), "{out}{err}");

    let mut longer = fs::File::options().append(true).open(&inside).unwrap();
    std::io::Write::write_all(&mut longer, b"x").unwrap();
    drop(longer);
    let one = "1 file new and not committed";
    let (code, out, err) = delete(&owner);
    assert_ne!(code, Some(0), "{out}{err}");
    assert!(err.contains("refused: uncommitted-work"), "{err}");
    assert!(err.contains(one), "{err}");
    git(&project, &["switch", "-qc", "other"]);
    let err = refused(&owner, "unlanded-commits");
    assert!(err.contains(one), "{err}");
    let kept = fs::read(&inside).unwrap();
    assert_eq!((kept.len() as u64, kept.last()), (largest + 1, Some(&b'x')));

    // Without that byte the start replaces the copy as always.
    let same = fs::File::options().write(true).open(&inside).unwrap();
    same.set_len(largest).unwrap();
    drop(same);
    let (_, err) = agent(&owner, "test ! -e sample.bin");
    assert!(err.contains("so it has a new copy now"), "{err}");
}

#[test]
fn another_branch_gives_a_new_copy_and_names_what_is_gone() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    commit(&owner, ".gitignore", "*.env\nbuild\n*.log\n");
    let built = "mkdir build; echo built > build/1; echo 2 > build/2; echo log > a.log";
    agent(&owner, built);
    let admit = |name: &str| {
        let file = project.join(name);
        fs::write(&file, "key\n").unwrap();
        shell(&owner, &format!("sandyard admit {name}")).unwrap();
        fs::remove_file(file).unwrap();
        copy(&owner).with_extension("admitted")
    };
    for name in ["my.env", "notes"] {
        let record = admit(name);
        // It survives an update.
        commit(&owner, "file", &format!("for {name}\n"));
        let (out, _) = agent(&owner, &format!("cat {name}"));
        assert_eq!(out, "key\n");
        assert!(record.exists());
        // The agent has changed it, so it is the agent's work now.
        let other = format!("for-{name}");
        git(&project, &["switch", "-qc", &other]);
        let inside = copy(&owner);
        fs::write(inside.join(name), "changed\n").unwrap();
        let err = refused(&owner, "unlanded-commits");
        assert!(
            err.contains(&format!("You are on the branch \"{other}\" now")),
            "{err}"
        );
        fs::write(inside.join(name), "key\n").unwrap();
        let (out, err) = agent(&owner, "ls -A; git branch --show-current");
        assert!(
            !out.lines().any(|file| file == name || file == "build"),
            "{out}"
        );
        assert!(out.ends_with(&format!("{other}\n")), "{out}");
        if name == "my.env" {
            let kept = "The old copy is kept, because it holds 2 entries that Git ignores (\"a.log\", \
                        \"build/\"). To get it back, run `git switch --no-overwrite-ignore main` and then `sandyard undo \
                        --checkpoint 000001`. What the agent's copy holds by then is kept in the same way.\n\
                        The files that you had admitted went with the old one.";
            assert!(err.contains(kept), "{err}");
        }
        assert!(
            err.contains(&format!("Run `sandyard admit` again for:\n  \"{name}\"\n")),
            "{err}"
        );
        assert!(!record.exists());
    }
    // With work, the message leads back to the branch of the agent. Its name is an ordinary one for
    // Git, and a trap for a shell.
    let (mark, trap) = (project.join("sprung"), "it's;touch${IFS}sprung;'");
    fs::remove_file(project.join("sprung")).unwrap_err();
    git(&project, &["switch", "-qc", trap]);
    agent(&owner, "echo w > w; git add w; git commit -qm Work");
    git(&project, &["switch", "-q", "main"]);
    let err = refused(&owner, "unlanded-commits");
    let lines = commands(&err);
    assert!(
        lines[0].starts_with("git switch --no-overwrite-ignore 'it"),
        "{err}"
    );
    assert_eq!(lines[1..], ["sandyard run --yard NAME ..."]);
    // The option does not help here, and says the same.
    let (code, out, again) = end(&mut owner.run(&["--resolve", "--", "echo", "started"]));
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""));
    assert_eq!(commands(&again), lines);
    let way = lines[0].to_owned();
    shell(&owner, &format!("{way} && sandyard diff && sandyard land")).unwrap();
    git(&project, &["switch", "-q", "main"]);
    let (_, err) = agent(&owner, "echo w > w; git add w; git commit -qm Work");
    assert!(err.contains("so it has a new copy now"), "{err}");
    // The same when the branch is gone.
    git(&project, &["switch", "-qc", "other"]);
    git(&project, &["branch", "-qD", "main"]);
    let err = refused(&owner, "unlanded-commits");
    let (code, _, said) = end(owner.sandyard().arg("diff"));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE));
    assert!(said.contains("Your branch \"main\" is gone"), "{said}");
    let way = format!("{} && sandyard diff && sandyard land", commands(&err)[0]);
    shell(&owner, &way).unwrap();
    assert!(!mark.exists());
}

/// The owner works on the project of another folder with `--project`. The folder that they stand in is a
/// repository with the same branches, and the printed commands must not change that one.
#[test]
fn the_way_back_leads_to_the_project_that_was_named() {
    let Some(owner) = Owner::new() else { return };
    commit(&owner, ".gitignore", "build\n");
    let here = project(&owner);
    let there = owner.base.join("the owner's other project");
    git(&here, &["clone", "-q", ".", there.to_str().unwrap()]);
    git(&here, &["switch", "-qc", "working"]);
    let branch = |dir: &Path| git(dir, &["branch", "--show-current"]).trim().to_owned();
    let branches = |dir: &Path| git(dir, &["branch", "--format=%(refname) %(objectname)"]);
    let as_it_was = branches(&here);
    let start = |script: &str| {
        let words = ["--project", there.to_str().unwrap(), "--"];
        let command = ["/bin/sh", "-c", script];
        let found = end(&mut owner.run(&[&words[..], &command].concat()));
        println!("{}\n", found.2);
        owner.nothing_is_left();
        found
    };
    // Types the line in here, and looks where it has led.
    let leads_to = |line: &str, to: &str| {
        shell(&owner, line).unwrap();
        assert_eq!(branch(&there), to, "{line}");
        assert_eq!(branch(&here), "working", "{line}");
        assert_eq!(branches(&here), as_it_was, "{line}");
    };

    // An old copy that is kept.
    assert_eq!(start("echo memo > build").0, Some(0));
    git(&there, &["switch", "-qc", "other"]);
    let (code, _, err) = start("true");
    assert_eq!(code, Some(0));
    let (_, way) = err.split_once("To get it back, run `").unwrap();
    let way: Vec<_> = way.split('`').collect();
    assert_eq!(way[1], " and then ");
    leads_to(&format!("{} && {}", way[0], way[2]), "main");
    let (code, out, _) = start("cat build");
    assert_eq!((code, &*out), (Some(0), "memo\n"));

    // A start that is refused because of the work of the agent.
    let work = "echo w > w; git add w; git commit -qm Work";
    assert_eq!(start(work).0, Some(0));
    git(&there, &["switch", "-q", "other"]);
    let (code, _, err) = start("true");
    assert_eq!(code, Some(REFUSAL_EXIT_CODE));
    leads_to(commands(&err)[0], "main");

    // The same when that branch has another name now.
    git(&there, &["branch", "-qD", "other"]);
    git(&there, &["branch", "-qm", "renamed"]);
    let (code, _, err) = start("true");
    assert_eq!(code, Some(REFUSAL_EXIT_CODE));
    let lines = commands(&err);
    leads_to(lines[1], "main");
    git(&there, &["branch", "-qm", "renamed"]);
    leads_to(lines[0], "main");
    assert_eq!(start("git log -1 --format=%s").1, "Work\n");
}

/// The names in the folder of the checkpoints. Without the folder there is none.
fn saved_copies(lab: &Lab) -> Vec<String> {
    let store = lab.paths().yards_dir.join("yard-1/checkpoints");
    if store.exists() {
        names(&store)
    } else {
        vec![]
    }
}

/// What the agent leaves behind that is no work, each alone. What the owner reads about it, and whether
/// `delete` asks for it.
const NO_WORK: [(&str, &str, bool); 3] = [
    (
        "git commit -q --allow-empty -m Lost; git reset -q --hard HEAD~1",
        "1 commit that no branch names",
        true,
    ),
    (
        "mkdir build; echo built > build/mark-of-the-old-copy",
        "1 entry that Git ignores (\"build/\")",
        false,
    ),
    ("mkdir -p a/b", "1 empty folder (\"a/b\")", false),
];

#[test]
fn an_old_copy_with_anything_is_kept_and_undo_brings_it_back() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    let store = owner.paths().yards_dir.join("yard-1/checkpoints");
    commit(&owner, ".gitignore", "build/\n");
    agent(&owner, "true");
    let saved = Saved::new(&owner);
    for (script, holds, stops_delete) in NO_WORK {
        for rewritten in [false, true] {
            println!("{holds}, rewritten: {rewritten}");
            work(&owner, script);
            let before = content(&copy(&owner));
            if rewritten {
                git(&project, &["commit", "-q", "--amend", "-m", "Rewritten"]);
            } else {
                git(&project, &["switch", "-qc", "other"]);
            }
            // No yard sees the old copy. The control is the same search from outside.
            let mark = "mark-of-the-old-copy";
            let find = format!("find / -name {mark} -not -path '/proc/*' 2>/dev/null || true");
            let (out, err) = agent(&owner, &format!("{find}; ls -A"));
            assert_eq!(out, listed_in_a_yard(&[".git", ".gitignore", "file"]));
            assert_eq!(
                store.join("000001/build").join(mark).exists(),
                script.contains(mark)
            );
            let kept = format!("The old copy is kept, because it holds {holds}. ");
            assert!(err.contains(&kept), "{err}");
            assert_eq!(head(&copy(&owner)), head(&project));
            assert_eq!(saved_copies(&owner), ["000001", "000001.json"]);
            assert_eq!(content(&store.join("000001")), before);

            let (code, out, err) = end(owner.sandyard().args(["delete", "--dry-run"]));
            if stops_delete {
                assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
                assert!(err.contains("refused: uncommitted-work\n"), "{err}");
            } else {
                assert_eq!(code, Some(0), "{out}{err}");
                assert!(
                    out.contains("An old copy that was kept for the branch \"main\""),
                    "{out}"
                );
            }
            if !rewritten {
                let (code, _, err) = end(owner.sandyard().arg("undo"));
                assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
                assert!(err.contains("an old copy for the branch \"main\""), "{err}");
                git(&project, &["switch", "-q", "main"]);
            }
            sandyard(&owner, "undo");
            assert_eq!(content(&copy(&owner)), before);
            assert_eq!(saved_copies(&owner), [""; 0]);
            if !rewritten {
                // On its own branch it stays, and the agent goes on in it.
                let (_, err) = agent(&owner, "true");
                assert!(!err.contains("new copy"), "{err}");
                assert_eq!(content(&copy(&owner)), before);
                git(&project, &["branch", "-qD", "other"]);
            }
            saved.bring_back(&owner);
        }
    }
    // With nothing but a file that Git ignores in the old copy, the yard can really go.
    work(&owner, NO_WORK[1].0);
    git(&project, &["switch", "-qc", "other"]);
    agent(&owner, "true");
    let (code, out, err) = delete(&owner);
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(!store.exists());
}

#[test]
fn an_old_copy_with_nothing_is_replaced_and_not_kept() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    agent(&owner, "true");
    for change in [
        &["switch", "-qc", "other"][..],
        &["commit", "-q", "--amend", "-m", "Rewritten"],
    ] {
        git(&project, change);
        let (_, err) = agent(&owner, "true");
        assert!(err.contains("so it has a new copy now.\n"), "{err}");
        assert_eq!(head(&copy(&owner)), head(&project));
        assert!(!owner.paths().yards_dir.join("yard-1/checkpoints").exists());
    }
}

/// Three changes in a row, in a yard with a checkpoint of the owner. That one is never counted, and
/// fits on every branch, as before.
#[test]
fn two_old_copies_stay_beside_the_checkpoint_of_the_owner() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    commit(&owner, ".gitignore", "build\n");
    agent(&owner, "true");
    sandyard(&owner, "checkpoint");
    let store = owner.paths().yards_dir.join("yard-1/checkpoints");
    let own = content(&store.join("000001"));
    let mut old = vec![];
    let mut news = String::new();
    for (number, branch) in ["one", "two", "three"].into_iter().enumerate() {
        work(&owner, &format!("echo {number} > build"));
        old.push(content(&copy(&owner)));
        git(&project, &["switch", "-qc", branch]);
        news = agent(&owner, "true").1;
        let goes = "The oldest one goes now: from the branch \"main\", with 1 entry that Git ignores \
                    (\"build\").";
        assert_eq!(news.contains(goes), branch == "three", "{news}");
        let next = "so the next one takes the place of the one from the branch";
        assert_eq!(news.contains(next), branch != "one", "{news}");
    }
    assert!(
        news.contains("of the one from the branch \"one\", with"),
        "{news}"
    );
    let all = [
        "000001",
        "000001.json",
        "000003",
        "000003.json",
        "000004",
        "000004.json",
    ];
    assert_eq!(saved_copies(&owner), all);
    assert_eq!(content(&store.join("000001")), own);

    git(&project, &["switch", "-q", "one"]);
    sandyard(&owner, "undo");
    assert_eq!(content(&copy(&owner)), old[1]);
    // It is no longer there twice, so now the owner's own one is the newest on this branch.
    assert_eq!(saved_copies(&owner), [all[0], all[1], all[4], all[5]]);
    sandyard(&owner, "undo");
    assert_eq!(content(&copy(&owner)), own);
    // The copy that was there has a file that Git ignores, so it is kept by the same rule.
    let kept = ["000005", "000005.json"];
    let left = [all[0], all[1], all[4], all[5], kept[0], kept[1]];
    assert_eq!(saved_copies(&owner), left);
    assert_eq!(content(&store.join("000005")), old[1]);
}

/// The start says at its beginning how to get the old copy back, and in the same run the agent makes a
/// commit. Then `undo` changes the two copies, and nothing is gone.
#[test]
fn undo_after_a_run_keeps_the_commit_of_that_run() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    commit(&owner, ".gitignore", "build\n");
    agent(&owner, "echo built > build");
    let old = content(&copy(&owner));
    git(&project, &["commit", "-q", "--amend", "-m", "Rewritten"]);
    let (_, err) = agent(
        &owner,
        "echo work > work; git add work; git commit -qm 'Work of this run'",
    );
    assert!(
        err.contains("`sandyard undo --checkpoint 000001` brings it back"),
        "{err}"
    );
    let present = content(&copy(&owner));
    let out = sandyard(&owner, "undo");
    let kept = "The copy that was there is kept, because it holds 1 commit since the saved base. To get it back, \
                run `sandyard undo --checkpoint 000002`.\n";
    assert!(out.ends_with(kept), "{out}");
    let store = owner.paths().yards_dir.join("yard-1/checkpoints");
    assert_eq!(content(&copy(&owner)), old);
    assert_eq!(saved_copies(&owner), ["000002", "000002.json"]);
    assert_eq!(content(&store.join("000002")), present);
    let (code, _, err) = delete(&owner);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(
        err.contains("`sandyard undo --checkpoint 000002 --yard yard-1`"),
        "{err}"
    );

    // The command of the message brings the work back, and it can land.
    shell(&owner, "sandyard undo --checkpoint 000002").unwrap();
    assert_eq!(content(&copy(&owner)), present);
    assert_eq!(content(&store.join("000003")), old);
    shell(&owner, "sandyard diff && sandyard land").unwrap();
    assert_eq!(subjects(&project)[0], "Work of this run");
}

/// A checkpoint of the owner is what `undo` takes, also when an old copy with a commit is older. That one
/// stays within reach: from `undo`, and from the next start.
#[test]
fn a_checkpoint_of_the_owner_hides_no_old_copy() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    commit(&owner, ".gitignore", "build\n");
    agent(&owner, "true");
    work(&owner, NO_WORK[0].0);
    let old = content(&copy(&owner));
    let rewrite = |text: &str| git(&project, &["commit", "-q", "--amend", "-m", text]);
    rewrite("Second");
    agent(&owner, "true");
    sandyard(&owner, "checkpoint");
    let out = sandyard(&owner, "undo");
    assert!(out.starts_with("Restored checkpoint 000002 "), "{out}");
    let way = "There is also an old copy from the branch \"main\", with 1 commit that no branch names. \
               To get it back, run `sandyard undo --checkpoint 000001`.\n";
    assert!(out.ends_with(way), "{out}");
    work(&owner, "echo 1 > build");
    rewrite("Third");
    let (_, err) = agent(&owner, "true");
    let there =
        "The yard keeps an old copy from the branch \"main\", with 1 commit that no branch names. ";
    let way = " To get it back, run `sandyard undo --checkpoint 000001`. This command deletes it";
    assert!(err.contains(there) && err.contains(way), "{err}");
    assert!(!err.contains("at most"), "{err}");
    shell(&owner, "sandyard undo --checkpoint 000001").unwrap();
    assert_eq!(content(&copy(&owner)), old);
    assert_eq!(
        saved_copies(&owner),
        ["000002", "000002.json", "000003", "000003.json"]
    );
}

/// `undo` has kept a copy whose commit is nowhere else. Three more old copies do not push it out. One
/// start says that it is there, `prune` names it, and the command of the start brings it back.
#[test]
fn work_that_undo_has_kept_outlives_later_old_copies() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    commit(&owner, ".gitignore", "build\n");
    agent(&owner, "true");
    sandyard(&owner, "checkpoint");
    agent(
        &owner,
        "echo work > work; git add work; git commit -qm 'Work of this run'",
    );
    let present = content(&copy(&owner));
    sandyard(&owner, "undo");
    let there = "The yard keeps an old copy from the branch \"main\", with 1 commit since the saved \
                 base when it was kept. ";
    let way = "To get it back, run `git switch --no-overwrite-ignore main` and then `sandyard undo --checkpoint 000002`.";
    for (n, branch) in ["one", "two", "three"].into_iter().enumerate() {
        work(&owner, &format!("echo {n} > build"));
        git(&project, &["switch", "-qc", branch]);
        let (_, err) = agent(&owner, "true");
        assert_eq!(err.contains(there), n == 0, "{err}");
        assert_eq!(err.contains(way), n == 0, "{err}");
    }
    let left = ["000001", "000002", "000004", "000005"];
    let left = left.map(|id| [id.to_owned(), format!("{id}.json")]);
    assert_eq!(saved_copies(&owner), left.concat());
    let list = sandyard(&owner, "prune");
    let place = owner.paths().yards_dir.join("yard-1/checkpoints/000002");
    let named = format!(
        ": 000002, an old copy from the branch \"main\", with 1 commit since the saved base when it was \
         kept. This command deletes 000002 for good: chmod -R u+rwX {0} && rm -rf {0} {0}.json\n",
        place.display()
    );
    assert!(list.contains(&named), "{list}");
    shell(
        &owner,
        "git switch -q main && sandyard undo --checkpoint 000002",
    )
    .unwrap();
    assert_eq!(content(&copy(&owner)), present);
    shell(&owner, "sandyard diff && sandyard land").unwrap();
    assert_eq!(subjects(&project)[0], "Work of this run");
}

/// `delete` gives the lock of the yard away for its look. The copy has no work then, but before `delete`
/// has the lock again, an `undo` in another terminal has brought back one with a commit. The program of
/// `delete` stands still for so long.
#[test]
fn delete_notices_an_undo_during_its_look() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    commit(&owner, ".gitignore", "build\n");
    agent(&owner, "echo built > build");
    git(&project, &["commit", "-q", "--amend", "-m", "Rewritten"]);
    agent(
        &owner,
        "echo work > work; git add work; git commit -qm 'Work of this run'",
    );
    let present = content(&copy(&owner));
    sandyard(&owner, "undo");
    assert_eq!(saved_copies(&owner), ["000002", "000002.json"]);

    let lock = owner.paths().yards_dir.join("yard-1/.lock");
    let file = format!(":{}", fs::metadata(&lock).unwrap().ino());
    // Who holds it. This only reads, because a lock of its own could be in the way.
    let holders = || {
        let locks = fs::read_to_string("/proc/locks").unwrap();
        let words = locks
            .lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>());
        let held = words.filter(|words| words[1] == "FLOCK" && words[5].ends_with(&file));
        held.map(|words| words[4].to_owned()).collect::<Vec<_>>()
    };
    let mut delete = owner.sandyard();
    delete.arg("delete");
    let child = delete
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let own = child.id().to_string();
    let send = |signal| {
        // SAFETY: the child of this test has not been waited for, so the number is still its own.
        assert_eq!(unsafe { libc::kill(child.id() as i32, signal) }, 0);
    };
    let begin = Instant::now();
    let wait = |what: &str, is_there: &dyn Fn() -> bool| {
        while !is_there() {
            assert!(begin.elapsed() < Duration::from_secs(60), "{what}");
            std::thread::sleep(Duration::from_millis(2));
        }
    };
    wait("the look has the lock", &|| {
        holders().iter().any(|holder| *holder != own)
    });
    send(libc::SIGSTOP);
    wait("the look has ended", &|| holders().is_empty());
    let undone = end(owner.sandyard().args(["undo", "--checkpoint", "000002"]));
    send(libc::SIGCONT);
    let output = child.wait_with_output().unwrap();
    assert_eq!(undone.0, Some(0), "{undone:?}");
    let err = String::from_utf8_lossy(&output.stderr);
    println!("{err}");
    assert_eq!(output.status.code(), Some(REFUSAL_EXIT_CODE), "{err}");
    let used = "The yard was used while Sandyard looked for work in it. Nothing was deleted.";
    assert!(err.contains(used), "{err}");
    assert_eq!(content(&copy(&owner)), present);
    // Nothing happens the next time, and `delete` sees the commit.
    let (code, _, err) = self::delete(&owner);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(err.contains("1 commit since the saved base"), "{err}");
}

/// Nobody can repair a broken note without a backup. The message has the way out for that too.
#[test]
fn delete_with_force_takes_a_yard_with_a_broken_note() {
    let Some(owner) = Owner::new() else { return };
    agent(&owner, "true");
    let mut broken = note(&owner);
    broken.base_commit = "HEAD".into();
    let file = copy(&owner).with_extension("json");
    yards::write_copy_metadata(&file, &broken).unwrap();
    let err = refused(&owner, "unsafe-folder");
    let way = "deletion with `--force` loses all the work in the yard.";
    assert!(err.contains(way), "{err}");
    assert!(!err.contains("`sandyard delete --force"), "{err}");
    let (code, _, err) = delete(&owner);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    shell(&owner, "sandyard delete --force --yard yard-1").unwrap();
    assert!(!owner.paths().yards_dir.join("yard-1").exists());
}

/// `undo` was killed right after the exchange. Everything that it leaves then is made here by hand, and
/// the next command finishes it: the old copy is the agent's copy, and no longer kept beside it.
#[test]
fn an_old_copy_is_not_there_twice_after_a_killed_undo() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    commit(&owner, ".gitignore", "build\n");
    agent(&owner, "echo built > build");
    let old = content(&copy(&owner));
    git(&project, &["commit", "-q", "--amend", "-m", "Second"]);
    agent(&owner, "true");
    let place = copy(&owner);
    let store = owner.paths().yards_dir.join("yard-1/checkpoints");
    let beside = |end: &str| {
        let name = place.file_name().unwrap().to_str().unwrap();
        place.with_file_name(format!("{name}{end}"))
    };
    let next = beside(".new-next");
    Saved::duplicate(&store.join("000001"), &next);
    let number = next.metadata().unwrap().ino();
    let note = fs::read(store.join("000001.json")).unwrap();
    let note: serde_json::Value = serde_json::from_slice(&note).unwrap();
    for (end, text) in [
        ("merged", note["meta"].to_string()),
        ("back", "000001".into()),
    ] {
        let file = beside(&format!(".new-{number}.{end}"));
        fs::write(&file, text).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    // The two folders change their names.
    let aside = owner.base.join("aside");
    fs::rename(&place, &aside).unwrap();
    fs::rename(&next, &place).unwrap();
    fs::rename(&aside, &next).unwrap();

    let (code, out, err) = end(owner.sandyard().arg("undo"));
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    assert!(err.contains("has no checkpoint for this worktree"), "{err}");
    assert_eq!(content(&copy(&owner)), old);
    assert_eq!(saved_copies(&owner), [""; 0]);
    // One more start keeps it once.
    let (_, err) = agent(&owner, "true");
    assert!(err.contains("The old copy is kept"), "{err}");
    assert_eq!(saved_copies(&owner).len(), 2);
}

#[test]
fn an_old_copy_that_is_kept_survives_a_kill_after_each_step() {
    let Some(lab) = Lab::new() else { return };
    let start = |script: &str| -> Run {
        let mut plan = lab.plan(script);
        plan.yard = lab.yards().first().cloned();
        lab.start(&plan)
    };
    commit(&lab, ".gitignore", "build\n");
    assert_eq!(start("true").finished().exit_code, Some(0));
    let (code, _, err) = end(lab.sandyard().arg("checkpoint"));
    assert_eq!(code, Some(0), "{err}");
    let yard = lab.paths().yards_dir.join("yard-1");
    let store = yard.join("checkpoints");
    let own = content(&store.join("000001"));
    let steps = [Step::Duplicated, Step::Exchanged, Step::Noted, Step::Copy];
    for (number, step) in steps.into_iter().enumerate() {
        println!("{step:?}");
        let inside = copy(&lab);
        fs::write(inside.join("build"), format!("{number}\n")).unwrap();
        fs::create_dir(inside.join("empty")).unwrap();
        let before = content(&inside);
        let branch = format!("b{number}");
        git(&project(&lab), &["switch", "-qc", &branch]);
        lab.fail(&format!("kill {step:?}"));
        let mut run = start("echo started");
        let (code, _) = run.end();
        assert_eq!((code, run.out()), (Some(REFUSAL_EXIT_CODE), String::new()));
        run.vanishes(&[]);
        // Whole in one of its three places, whatever lies beside it.
        let id = format!("{:06}", number + 2);
        let places = [
            store.join(&id),
            yard.join(
                names(&yard)
                    .into_iter()
                    .find(|n| n.starts_with("copy-"))
                    .unwrap(),
            ),
        ];
        let next = names(&yard)
            .into_iter()
            .filter(|n| n.ends_with(".swap-next"));
        let places = places.into_iter().chain(next.map(|n| yard.join(n)));
        let whole = places
            .filter(|p| p.exists() && content(p) == before)
            .count();
        assert_eq!(whole, 1, "{step:?}: {:?}", names(&yard));

        lab.fail("");
        let mut run = start("ls -A; git branch --show-current");
        assert_eq!(run.finished().exit_code, Some(0), "{}", run.err());
        let listed = listed_in_a_yard(&[".git", ".gitignore", "file"]);
        assert_eq!(run.out(), format!("{listed}{branch}\n"));
        // This also looks for leftovers.
        assert_eq!(note(&lab).branch, branch);
        assert_eq!(content(&store.join(&id)), before);
        assert_eq!(content(&store.join("000001")), own);
        let mut all = vec!["000001".to_owned(), "000001.json".to_owned()];
        for id in (number + 1).max(2)..number + 3 {
            all.extend([format!("{id:06}"), format!("{id:06}.json")]);
        }
        assert_eq!(saved_copies(&lab), all, "{step:?}");
    }
}

/// The owner must hear what has happened to the copy, also when the same start fails later.
#[test]
fn the_news_of_an_update_comes_before_an_error_of_the_same_start() {
    let Some(lab) = Lab::new() else { return };
    let start = |script: &str| -> Run {
        let mut plan = lab.plan(script);
        plan.yard = lab.yards().first().cloned();
        lab.start(&plan)
    };
    commit(&lab, ".gitignore", "notes\n");
    assert_eq!(start("echo n > notes").finished().exit_code, Some(0));
    git(
        &project(&lab),
        &["commit", "-q", "--amend", "-m", "Rewritten"],
    );
    lab.fail("fail Folders");
    let mut run = start("echo started");
    let refusal = run.refused();
    assert_eq!(refusal.message, "a planted error");
    let err = run.err();
    let news = "The old copy is kept, because it holds 1 entry that Git ignores (\"notes\"). \
                `sandyard undo --checkpoint 000001` brings it back, but the next start on the rewritten \
                branch puts a new copy in its place again. What the agent's copy holds by then is kept \
                in the same way.\n";
    assert!(err.contains(news), "{err}");
    assert_eq!(run.out(), "");
}

/// The linked worktree of a yard can become another one at the same path.
#[test]
fn a_git_folder_in_another_place_is_refused() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    let (one, two) = (owner.base.join("a/x"), owner.base.join("b/x"));
    let words = |path: &Path| path.to_str().unwrap().to_owned();
    git(&project, &["worktree", "add", "-q", &words(&one)]);
    git(
        &project,
        &["worktree", "add", "-q", "-b", "two", &words(&two)],
    );
    let start = |script: &str| {
        let mut command = owner.run(&["--yard", "other", "--", "/bin/sh", "-c", script]);
        end(command.current_dir(&two))
    };
    let (code, out, err) = start("git branch --show-current");
    assert_eq!((code, &*out), (Some(0), "two\n"), "{err}");
    for path in [&one, &two] {
        git(&project, &["worktree", "remove", &words(path)]);
    }
    // Now `.git/worktrees/x1` belongs to the other folder.
    git(&project, &["worktree", "add", "-q", &words(&two), "two"]);
    git(&project, &["worktree", "add", "-q", &words(&one), "x"]);
    git(&two, &["commit", "-q", "--allow-empty", "-m", "New"]);
    let (code, out, err) = start("echo started");
    println!("{err}");
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    assert!(err.contains("Git would work in another folder"), "{err}");
}

// ------------------------------------------------------------------ what a copy can say

/// Names and errors from the copy stand in messages of Sandyard. They must not look like a line of
/// it, and a merge driver of the agent must not move a branch unseen.
#[test]
fn text_from_a_copy_cannot_imitate_a_message() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    let name = "a\n  sandyard land\n\u{1b}[2J";
    let shown = "\n  \"a\\n \\…(1 more spaces)sandyard land\\n\\x1b[2J\"\n";
    commit(&owner, name, "1\n");
    commit(&owner, ".gitattributes", "file filter=evil\n");
    let file = "\"$(printf 'a\\n  sandyard land\\n\\033[2J')\"";
    agent(
        &owner,
        &format!("echo agent > {file}; git commit -qam Agent"),
    );
    commit(&owner, name, "2\n");
    let err = refused(&owner, "git-conflict");
    assert!(err.contains(shown), "{err:?}");
    git(&project, &["reset", "-q", "--hard", "HEAD~"]);

    let config = copy(&owner).join(".git/config");
    let honest = fs::read_to_string(&config).unwrap();
    let evil = "[filter \"evil\"]\n\trequired\n\tclean = cat\n\tsmudge = \"printf 'x\\\\n  sandyard land\\\\n' >&2; \
                false\"\n";
    fs::write(&config, honest.clone() + evil).unwrap();
    commit(&owner, "file", "two\n");
    let err = refused(&owner, "uncommitted-work");
    assert!(
        err.contains("\nx\\n \\…(1 more spaces)sandyard land\\n"),
        "{err}"
    );
    let lines = commands(&err);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].starts_with("sandyard run --resolve "));

    // The driver moves the branch on which the script is just working.
    fs::write(&config, &honest).unwrap();
    commit(&owner, ".gitattributes", "file merge=evil\n");
    agent(
        &owner,
        "git switch -qc topic; echo t > t; git add t; git commit -qm T; git switch -q main
         echo m > file; git commit -qam M; git branch spare $(git commit-tree -m S HEAD^{tree})
         git switch -q topic",
    );
    commit(&owner, "file", "three\n");
    for (driver, works) in [
        ("git update-ref refs/heads/main spare", false),
        ("true", true),
    ] {
        let driver = format!("[merge \"evil\"]\n\tdriver = \"{driver}\"\n");
        fs::write(&config, honest.clone() + &driver).unwrap();
        if works {
            agent(&owner, "git log --format=%s main | grep -qx M");
        } else {
            refused(&owner, "uncommitted-work");
        }
    }
}

// ------------------------------------------------------------------ the disk and the time

/// How long a start takes with and without a new commit. `SANDYARD_TEST_TIME` names a project.
#[test]
#[ignore = "not in ci.yml: only by hand, only to measure"]
fn the_time_of_a_start() {
    let Some(owner) = Owner::new() else { return };
    if let Some(from) = std::env::var_os("SANDYARD_TEST_TIME") {
        let project = project(&owner);
        fs::remove_dir_all(&project).unwrap();
        let from = from.to_str().unwrap();
        git(
            &owner.base,
            &["clone", "-q", "--template=", from, "project"],
        );
        git(&project, &["checkout", "-q", "-B", "main"]);
        git(&project, &["config", "user.name", "Owner"]);
        git(&project, &["config", "user.email", "owner@example.invalid"]);
    }
    agent(&owner, "echo w > w; git add w; git commit -qm Work");
    for round in 0..3 {
        let begin = std::time::Instant::now();
        agent(&owner, "true");
        let without = begin.elapsed();
        commit(&owner, "sandyard-round", &format!("{round}\n"));
        let begin = std::time::Instant::now();
        agent(&owner, "true");
        println!("without {without:?}, with {:?}", begin.elapsed());
    }
}

#[test]
fn project_settings_are_taken_over_before_resolving_a_conflict() {
    let Some(owner) = Owner::new() else { return };
    commit(&owner, ".sandyard.toml", "live = false\n");
    agent(&owner, "echo agent >file; git commit -qam Agent");
    commit(&owner, "file", "owner\n");
    commit(&owner, ".sandyard.toml", "live = true\n");
    refused(&owner, "git-conflict");
    let (out, err) = resolve(
        &owner,
        "git log -1 --format=%s
        git merge -q yours/main >/dev/null && exit 1 || test $? = 1
        git diff --name-only --diff-filter=U
        echo both >file; git add file; git commit -qm Both",
    );
    assert_eq!(
        out, "Take over the protected files of the project\nfile\n",
        "{err}"
    );
    assert_eq!(
        agent(&owner, "cat file .sandyard.toml").0,
        "both\nlive = true\n"
    );
}

#[test]
fn project_settings_take_the_owner_version_after_an_index_commit() {
    let Some(owner) = Owner::new() else { return };
    commit(&owner, ".sandyard.toml", "# first\n# middle\n# last\n");
    agent(
        &owner,
        "blob=$(printf '# agent\\n# middle\\n# last\\n' | git hash-object -w --stdin)
        git update-index --cacheinfo 100644,$blob,.sandyard.toml
        git commit -qm Agent",
    );
    let new = "# first\n# middle\n# owner\n";
    commit(&owner, ".sandyard.toml", new);
    assert_eq!(agent(&owner, "cat .sandyard.toml").0, new);
}

#[test]
fn project_settings_created_by_the_agent_stay_writable_until_the_owner_commits() {
    let Some(owner) = Owner::new() else { return };
    fs::write(project(&owner).join(".sandyard.toml"), "# local\n").unwrap();
    approve(&owner);
    agent(
        &owner,
        "test ! -e .sandyard.toml; echo first >.sandyard.toml",
    );
    agent(
        &owner,
        "echo second >.sandyard.toml; git add .sandyard.toml; git commit -qm Agent",
    );
    commit(&owner, "file", "unrelated\n");
    agent(
        &owner,
        "grep -qx second .sandyard.toml; echo third >.sandyard.toml; git commit -qam Third",
    );
    commit(&owner, ".sandyard.toml", "# owner\n");
    let (out, _) = resolve(
        &owner,
        "cat .sandyard.toml
        git --literal-pathspecs restore --staged --source=yours/main -- .sandyard.toml
        git commit -qm Takeover
        git merge -q yours/main >/dev/null",
    );
    assert_eq!(out, "# owner\n");
    assert_eq!(agent(&owner, "cat .sandyard.toml").0, "# owner\n");
}

#[test]
fn project_settings_uncommitted_work_survives_both_start_modes() {
    for setup in [
        "",
        "git add .sandyard.toml",
        "git add .sandyard.toml; git commit -qm Agent; echo changed >>.sandyard.toml",
        "git add .sandyard.toml; git commit -qm Agent; git update-index --assume-unchanged .sandyard.toml; echo hidden >>.sandyard.toml",
        "echo .sandyard.toml >.gitignore; git check-ignore -q .sandyard.toml",
    ] {
        let Some(owner) = Owner::new() else { return };
        agent(&owner, &format!("echo agent >.sandyard.toml; {setup}"));
        commit(&owner, ".sandyard.toml", "# owner\n");
        let before = content(&copy(&owner));
        let plain = refused(&owner, "uncommitted-work");
        let (code, out, err) = end(&mut owner.run(&["--resolve", "--", "echo", "started"]));
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
        assert!(out.is_empty());
        let file = copy(&owner).join(".sandyard.toml");
        let words = format!(
            "sandyard: refused: uncommitted-work\n\
             Sandyard would replace .sandyard.toml, which the agent has changed or made and not \
             committed.\nThe agent did not start. Nothing is lost: your commits are in your \
             project, and the agent's copy is as it was.\nMove this file out of the agent's copy, \
             and then start again:\n  {}\n",
            file.display()
        );
        for message in [plain, err] {
            assert!(message.ends_with(&words), "{message}");
        }
        assert_eq!(before, content(&copy(&owner)));
        owner.nothing_is_left();
        // The way that the message names leads out, and not only once.
        fs::rename(&file, owner.base.join("moved")).unwrap();
        for _ in 0..2 {
            assert_eq!(resolve(&owner, "cat .sandyard.toml").0, "# owner\n");
        }
    }
}

/// Stages this content for the file, which also works when the file itself is locked.
fn stage(content: &str) -> String {
    format!(
        "blob=$(echo '{content}' | git hash-object -w --stdin)
         git update-index --add --cacheinfo 100644,$blob,.sandyard.toml\n"
    )
}

#[test]
fn project_settings_that_sandyard_put_there_are_no_work_of_the_agent() {
    let Some(owner) = Owner::new() else { return };
    commit(&owner, ".sandyard.toml", "# owner 1\n");
    agent(&owner, &(stage("# agent") + "git commit -qm Agent"));
    commit(&owner, ".sandyard.toml", "# owner 2\n");
    refused(&owner, "git-conflict");
    // The agent does not merge, and the file is the owner's each time.
    for _ in 0..2 {
        assert_eq!(resolve(&owner, "cat .sandyard.toml").0, "# owner 2\n");
        refused(&owner, "git-conflict");
    }
    // It is now the version of neither the base nor the owner's present commit.
    commit(&owner, ".sandyard.toml", "# owner 3\n");
    // The run ends when the agent has followed only half of the advice.
    let way = "git --literal-pathspecs restore --staged --source=yours/main -- .sandyard.toml";
    let (out, err) = resolve(&owner, &format!("cat .sandyard.toml; {way}"));
    assert_eq!(out, "# owner 3\n");
    assert_eq!(commands(&err), [way]);
    let merge = "git status --porcelain; git commit -qm Yours; git merge -q yours/main";
    assert_eq!(resolve(&owner, merge).0, "M  .sandyard.toml\n");
    let (out, _) = agent(&owner, "cat .sandyard.toml; git status --porcelain");
    assert_eq!(out, "# owner 3\n");
}

/// Nothing is lost when the owner has committed the agent's draft, letter for letter.
#[test]
fn project_settings_that_the_owner_has_taken_from_the_agent_do_not_stop_a_start() {
    let Some(owner) = Owner::new() else { return };
    agent(&owner, "echo '# draft' >.sandyard.toml");
    commit(&owner, ".sandyard.toml", "# draft\n");
    let merge = "cat .sandyard.toml; git merge -q yours/main";
    assert_eq!(resolve(&owner, merge).0, "# draft\n");
    let (out, _) = agent(&owner, "cat .sandyard.toml; git status --porcelain");
    assert_eq!(out, "# draft\n");
}

/// Tries to write to the settings, and prints the number of the error.
const WRITE: &str = r#"python3 -I -c "
try:
    open('.sandyard.toml', 'a').write('agent')
except OSError as err:
    print(err.errno)"
"#;

/// The owner's Git cleans up a commit that no branch has any more.
fn delete_commit(project: &Path, old: &str) {
    git(project, &["reflog", "expire", "--expire=now", "--all"]);
    git(project, &["gc", "-q", "--prune=now"]);
    let gone = helpers::git::git_command(project)
        .args(["cat-file", "-e", old])
        .output();
    assert!(!gone.unwrap().status.success(), "the control");
}

#[test]
fn project_settings_do_not_stop_a_start_when_the_old_base_is_gone() {
    let locked = format!("{}\n", libc::EROFS);
    let write_and_read = format!("{WRITE}cat .sandyard.toml");
    for has_work in [false, true] {
        let Some(owner) = Owner::new() else { return };
        let project = project(&owner);
        let old = commit(&owner, ".sandyard.toml", "# owner 1\n");
        let work = "echo agent >new; git add new; git commit -qm Agent";
        agent(&owner, if has_work { work } else { "true" });
        fs::write(project.join(".sandyard.toml"), "# owner 2\n").unwrap();
        git(&project, &["commit", "-qa", "--amend", "-m", "Again"]);
        approve(&owner);
        delete_commit(&project, &old);
        if has_work {
            refused(&owner, "unlanded-commits");
            for _ in 0..2 {
                let (out, _) = resolve(&owner, &write_and_read);
                assert_eq!(out, format!("{locked}# owner 2\n"));
            }
        } else {
            let (out, err) = agent(&owner, &write_and_read);
            assert_eq!(out, format!("{locked}# owner 2\n"));
            assert!(err.contains("so it has a new copy now."), "{err}");
        }
    }

    // Nobody knows any more that the owner never had the file, and the agent has made one.
    for (and_then, status) in [
        ("", "?? .sandyard.toml\n"),
        ("git add .sandyard.toml; git commit -qm Agent", ""),
    ] {
        let Some(owner) = Owner::new() else { return };
        let project = project(&owner);
        let old = commit(&owner, "file", "two\n");
        agent(
            &owner,
            &format!("echo '# agent' >.sandyard.toml; {and_then}"),
        );
        git(&project, &["commit", "-q", "--amend", "-m", "Again"]);
        delete_commit(&project, &old);
        for _ in 0..2 {
            let (out, _) = resolve(&owner, "cat .sandyard.toml; git status --porcelain");
            assert_eq!(out, format!("# agent\n{status}"));
        }
    }
}

/// These starts replace nothing in the copy. With the advice for a file in the way, the copy would
/// lose what holds it, and what Git ignores would go with it.
#[test]
fn project_settings_do_not_hide_why_another_branch_stops_a_start() {
    let Some(owner) = Owner::new() else { return };
    commit(&owner, ".gitignore", "ignored\n");
    agent(&owner, "echo keep >ignored; echo '# agent' >.sandyard.toml");
    git(&project(&owner), &["switch", "-qc", "other"]);
    commit(&owner, ".sandyard.toml", "# owner\n");
    let plain = refused(&owner, "unlanded-commits");
    let (code, out, err) = end(&mut owner.run(&["--resolve", "--", "echo", "started"]));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
    for message in [plain, err] {
        let reason = "You are on the branch \"other\" now, and not on \"main\" any more";
        assert!(message.contains(reason), "{message}");
        assert!(
            message.contains("1 file new and not committed"),
            "{message}"
        );
        assert!(!message.contains("Move this file"), "{message}");
    }
    assert_eq!(
        fs::read_to_string(copy(&owner).join("ignored")).unwrap(),
        "keep\n"
    );
}

#[test]
fn project_settings_do_not_hide_that_the_branch_was_rewritten() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    commit(&owner, "file", "two\n");
    agent(&owner, "echo '# agent' >.sandyard.toml");
    fs::write(project.join(".sandyard.toml"), "# owner\n").unwrap();
    git(&project, &["add", ".sandyard.toml"]);
    git(&project, &["commit", "-q", "--amend", "-m", "Again"]);
    approve(&owner);
    let plain = refused(&owner, "unlanded-commits");
    assert!(
        plain.contains("was rewritten since the agent started"),
        "{plain}"
    );
    assert!(!plain.contains("Move this file"), "{plain}");
    // With --resolve the script would run, so the file is in its way.
    let (code, out, err) = end(&mut owner.run(&["--resolve", "--", "echo", "started"]));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
    assert!(
        err.contains("Sandyard would replace .sandyard.toml"),
        "{err}"
    );
    let kept = fs::read_to_string(copy(&owner).join(".sandyard.toml")).unwrap();
    assert_eq!(kept, "# agent\n");
}

#[test]
fn project_settings_do_not_hide_that_the_agent_is_in_the_middle_of_a_merge() {
    let Some(owner) = Owner::new() else { return };
    agent(&owner, "echo '# agent' >.sandyard.toml");
    commit(&owner, ".sandyard.toml", "# owner\n");
    work(&owner, "git rev-parse HEAD >.git/MERGE_HEAD");
    let plain = refused(&owner, "uncommitted-work");
    assert!(
        plain.contains("The agent is in the middle of a merge"),
        "{plain}"
    );
    assert!(!plain.contains("Move this file"), "{plain}");
}

#[test]
fn project_settings_of_the_agent_are_not_removed_with_those_of_the_owner() {
    let Some(owner) = Owner::new() else { return };
    commit(&owner, ".sandyard.toml", "# owner\n");
    agent(&owner, "true");
    // Only from outside, because the file is locked.
    work(&owner, "echo '# agent' >.sandyard.toml");
    git(&project(&owner), &["rm", "-q", ".sandyard.toml"]);
    git(&project(&owner), &["commit", "-qm", "No settings"]);
    owner::approve(&owner, &project(&owner), Approval::Absent);
    let plain = refused(&owner, "uncommitted-work");
    let reason = "Sandyard would replace or remove .sandyard.toml, which the agent has";
    assert!(plain.contains(reason), "{plain}");
}

/// Nothing looks at what is staged before an update. So this shows that it is never lost.
#[test]
fn project_settings_that_are_only_staged_stay_staged() {
    let staged = "git show :.sandyard.toml; cat .sandyard.toml";
    let Some(owner) = Owner::new() else { return };
    commit(&owner, ".sandyard.toml", "# owner 1\n");
    agent(&owner, &stage("# agent"));
    // The owner's commit has nothing to do with the file.
    commit(&owner, "file", "two\n");
    assert_eq!(agent(&owner, staged).0, "# agent\n# owner 1\n");
    commit(&owner, ".sandyard.toml", "# owner 2\n");
    refused(&owner, "uncommitted-work");
    assert_eq!(resolve(&owner, staged).0, "# agent\n# owner 2\n");

    // The file holds what the agent has committed, and another version is staged.
    let Some(owner) = Owner::new() else { return };
    agent(
        &owner,
        &(stage("# agent 1")
            + "git commit -qm Agent; echo '# agent 1' >.sandyard.toml\n"
            + &stage("# agent 2")),
    );
    commit(&owner, "file", "two\n");
    assert_eq!(agent(&owner, staged).0, "# agent 2\n# agent 1\n");
    commit(&owner, ".sandyard.toml", "# owner\n");
    refused(&owner, "git-conflict");
    assert_eq!(resolve(&owner, staged).0, "# agent 2\n# owner\n");
}

#[test]
fn project_settings_ignored_by_git_still_stop_delete() {
    let Some(owner) = Owner::new() else { return };
    commit(&owner, ".gitignore", ".sandyard.toml\n");
    agent(&owner, "echo agent >.sandyard.toml");
    for folder in [false, true] {
        if folder {
            work(
                &owner,
                "rm .sandyard.toml; mkdir .sandyard.toml; echo agent >.sandyard.toml/child",
            );
        }
        let (code, out, err) = delete(&owner);
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
        assert!(err.contains("refused: uncommitted-work\n"), "{err}");
        copy(&owner);
    }
}

#[test]
fn project_settings_lock_follows_the_owner_even_after_an_agent_deletion_commit() {
    let Some(owner) = Owner::new() else { return };
    commit(&owner, ".sandyard.toml", "# owner\n");
    agent(
        &owner,
        "git rm -q --cached .sandyard.toml; git commit -qm Removed",
    );
    assert_eq!(agent(&owner, WRITE).0, format!("{}\n", libc::EROFS));
    let file = copy(&owner).join(".sandyard.toml");
    assert_eq!(fs::read_to_string(&file).unwrap(), "# owner\n");
    fs::write(file, "agent").unwrap();
}

// ------------------------------------------------------------------ commits delivered by a sync

/// What a sync leaves behind: the owner's present commit as an offer in the note, and in the copy
/// under the delivery ref. A sync also takes back the review. This leaves that to `land`'s checks.
fn deliver(owner: &Owner) -> String {
    let project = project(owner);
    let tip = head(&project);
    let mut meta = note(owner);
    meta.offers.retain(|known| *known != tip);
    meta.offers.push(tip.clone());
    let file = copy(owner).with_extension("json");
    sandyard::yards::write_copy_metadata(&file, &meta).unwrap();
    fetch_delivery(owner);
    tip
}

fn fetch_delivery(owner: &Owner) {
    let from = project(owner);
    work(
        owner,
        &format!(
            "git fetch -q {} +main:refs/sandyard/yours/main",
            from.display()
        ),
    );
}

/// `land` refuses, and the owner's branch stays where it is.
fn no_land(owner: &Owner, code: &str) {
    let before = head(&project(owner));
    let (exit, out, err) = end(owner.sandyard().arg("land"));
    assert_eq!((exit, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    assert!(err.contains(&format!("refused: {code}\n")), "{err}");
    assert_eq!(head(&project(owner)), before);
}

/// Delivery alone never moves the base. A merge or a rebase onto the delivered commit does, once
/// `diff` has checked it, and `land` takes nothing without a fresh review.
#[test]
fn a_delivered_commit_becomes_the_base_only_when_the_agent_has_it() {
    let Some(owner) = Owner::new() else { return };
    agent(&owner, "echo a > agent; git add agent; git commit -qm Work");
    let base = note(&owner).base_commit;
    assert!(sandyard(&owner, "diff").contains("Work"));
    let tip = commit(&owner, "file", "two\n");
    assert_eq!(deliver(&owner), tip);
    // Stopped before the agent merged it, with a forged delivery ref.
    work(&owner, "git update-ref refs/sandyard/yours/main HEAD");
    no_diff(&owner);
    assert_eq!(note(&owner).base_commit, base);
    no_land(&owner, "branch-moved");
    fetch_delivery(&owner);
    let saved = Saved::new(&owner);
    for (way, count) in [("merge --no-edit", 2), ("rebase", 1)] {
        println!("{way}");
        saved.bring_back(&owner);
        work(&owner, &format!("git {way} -q refs/sandyard/yours/main"));
        no_land(&owner, "branch-moved");
        // A start before the review: nothing new goes in, and nothing is merged twice.
        let number = copy(&owner).metadata().unwrap().ino();
        let (_, err) = agent(&owner, "true");
        assert!(!err.contains("sandyard: Your"), "{err}");
        assert_eq!(copy(&owner).metadata().unwrap().ino(), number);
        let shown = sandyard(&owner, "diff");
        assert!(shown.contains(&format!("Commits ({count})\n")), "{shown}");
        assert!(!shown.contains("The owner's file"), "{shown}");
        let meta = note(&owner);
        assert_eq!(meta.base_commit, tip);
        assert!(meta.offers.is_empty(), "{meta:?}");
        let landed = sandyard(&owner, "land");
        assert!(
            landed.starts_with(&format!("Landed {count} commit")),
            "{landed}"
        );
        assert_eq!(head(&project(&owner)), head(&copy(&owner)));
        let (_, err) = agent(&owner, "true");
        assert!(!err.contains("sandyard: Your"), "{err}");
    }
}

/// The owner amends a delivered commit that the agent has merged, or goes on with a conflict. The
/// start refuses and keeps both sides, and `--resolve` gives the agent the owner's branch beside its
/// own while the base stays the old one.
#[test]
fn a_rewritten_or_conflicting_delivery_stops_the_start_and_keeps_both() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    agent(&owner, "true");
    let base = note(&owner).base_commit;
    let first = commit(&owner, "file", "owner\n");
    deliver(&owner);
    work(
        &owner,
        "git merge -q refs/sandyard/yours/main; echo agent > file; git commit -qam Agent",
    );
    let saved = Saved::new(&owner);

    fs::write(project.join("file"), "owner, amended\n").unwrap();
    git(&project, &["commit", "-q", "--amend", "-am", "Amended"]);
    let amended = deliver(&owner);
    let err = refused(&owner, "unlanded-commits");
    assert!(err.contains("Your branch \"main\" was rewritten"), "{err}");
    let way = format!("git rebase --onto yours/main {first}");
    let (_, err) = resolve(&owner, "true");
    assert_eq!(commands(&err), [&way], "{err}");
    let inside = copy(&owner);
    assert_eq!(git(&inside, &["rev-parse", "yours/main"]).trim(), amended);
    assert_eq!(fs::read_to_string(inside.join("file")).unwrap(), "agent\n");
    let meta = note(&owner);
    assert_eq!(meta.base_commit, base);
    assert!(meta.given.contains(&first), "{meta:?}");

    saved.bring_back(&owner);
    let next = commit(&owner, "file", "owner 2\n");
    deliver(&owner);
    let err = refused(&owner, "git-conflict");
    assert!(
        err.contains("change the same lines:\n  \"file\"\n"),
        "{err}"
    );
    let (_, err) = resolve(&owner, "true");
    assert!(err.contains(AS_A_BRANCH), "{err}");
    assert_eq!(
        git(&copy(&owner), &["rev-parse", "yours/main"]).trim(),
        next
    );
    assert_eq!(note(&owner).base_commit, base);
}

/// Two deliveries, and the agent has merged only the first. It stays the base, with a review in
/// between or without one, and the start brings exactly the second.
#[test]
fn an_earlier_delivery_stays_the_base_when_a_later_one_is_not_merged() {
    let Some(owner) = Owner::new() else { return };
    agent(&owner, "echo a > agent; git add agent; git commit -qm Work");
    sandyard(&owner, "diff");
    let first = commit(&owner, "one", "1\n");
    deliver(&owner);
    work(&owner, "git merge -q --no-edit refs/sandyard/yours/main");
    let second = commit(&owner, "two", "2\n");
    deliver(&owner);
    let saved = Saved::new(&owner);
    for review_first in [true, false] {
        saved.bring_back(&owner);
        if review_first {
            no_diff(&owner);
            let meta = note(&owner);
            assert_eq!(
                (meta.base_commit, meta.offers),
                (first.clone(), vec![second.clone()])
            );
        }
        let (out, err) = agent(&owner, "cat two");
        assert_eq!(out, "2\n");
        assert!(
            err.contains("Your new commit is in the agent's copy now."),
            "{err}"
        );
        let meta = note(&owner);
        assert_eq!(meta.base_commit, second);
        no_land(&owner, "unreviewed-commit");
        assert!(meta.offers.is_empty(), "{meta:?}");
        let shown = sandyard(&owner, "diff");
        assert!(shown.contains("Commits (3)\n"), "{shown}");
        assert!(!shown.contains("The owner's"), "{shown}");
        assert!(sandyard(&owner, "land").starts_with("Landed 3 commits"));
    }
}

/// The owner takes back a delivered commit that the agent has merged. The start goes on, and every
/// review names that commit.
#[test]
fn a_delivery_that_the_owner_takes_back_is_named_by_the_review() {
    let Some(owner) = Owner::new() else { return };
    let project = project(&owner);
    agent(&owner, "echo a > agent; git add agent; git commit -qm Work");
    let base = note(&owner).base_commit;
    let secret = commit(&owner, "secret", "1\n");
    deliver(&owner);
    work(&owner, "git merge -q --no-edit refs/sandyard/yours/main");
    git(&project, &["reset", "-q", "--hard", &base]);
    let (_, err) = agent(&owner, "true");
    assert!(!err.contains("sandyard: Your"), "{err}");
    for _ in 0..2 {
        let shown = sandyard(&owner, "diff");
        assert!(shown.starts_with(&taken_back(&secret)), "{shown}");
    }
    let meta = note(&owner);
    assert_eq!(meta.base_commit, base);
    assert!(
        meta.given.contains(&secret) && meta.offers.is_empty(),
        "{meta:?}"
    );
}

#[test]
fn rollback_with_a_delivery_checks_for_agent_work() {
    let Some(owner) = Owner::new() else { return };
    let repo = project(&owner);
    commit(&owner, "back", "taken back");
    agent(&owner, "true");
    let base = note(&owner).base_commit;
    commit(&owner, "next", "offered");
    deliver(&owner);
    let saved = Saved::new(&owner);
    work(
        &owner,
        "git switch -qc topic refs/sandyard/yours/main; git commit --allow-empty -qm Mine",
    );
    git(&repo, &["reset", "-q", "--hard", "HEAD~2"]);
    refused(&owner, "unlanded-commits");
    let (_, _, err) = delete(&owner);
    assert!(err.contains("refused: unlanded-commits"), "{err}");
    // The agent already moved its own work onto the earlier commit.
    saved.bring_back(&owner);
    work(
        &owner,
        "git reset -q --hard HEAD~; echo mine >mine; git add mine; git commit -qm Mine",
    );
    git(&repo, &["reset", "-q", "--hard", "HEAD~2"]);
    let mine = head(&copy(&owner));
    let (_, err) = agent(&owner, "cat mine");
    assert!(
        err.contains(
            "Your branch went back to an earlier commit, and the agent's copy knows that now."
        ),
        "{err}"
    );
    assert_eq!(head(&copy(&owner)), mine);
    assert_eq!(note(&owner).base_commit, head(&repo));
    saved.bring_back(&owner);
    git(&repo, &["reset", "-q", "--hard", "HEAD~2"]);
    let (_, err) = agent(&owner, "true");
    assert!(err.contains("new copy now"), "{err}");
    assert_eq!(note(&owner).base_commit, head(&repo));
    saved.bring_back(&owner);
    git(&repo, &["switch", "-qc", "other", &base]);
    agent(&owner, "true");
    assert_eq!(note(&owner).branch, "other");
    git(&repo, &["switch", "-q", "main"]);
    saved.bring_back(&owner);
    let (code, out, err) = delete(&owner);
    assert_eq!(code, Some(0), "{out}{err}");
}

#[test]
fn an_unmerged_amendment_can_conflict_on_restart() {
    let Some(owner) = Owner::new() else { return };
    agent(&owner, "true");
    let base = note(&owner).base_commit;
    commit(&owner, "file", "first\n");
    deliver(&owner);
    let repo = project(&owner);
    fs::write(repo.join("file"), "amended\n").unwrap();
    git(&repo, &["commit", "-qam", "Replacement", "--amend"]);
    let replacement = deliver(&owner);
    assert_eq!(head(&copy(&owner)), base);
    work(&owner, "echo mine >file; git commit -qam Mine");
    refused(&owner, "git-conflict");
    let (_, err) = resolve(&owner, "true");
    assert!(err.contains(AS_A_BRANCH), "{err}");
    assert_eq!(note(&owner).base_commit, base);
    work(&owner, "git switch -q yours/main");
    no_diff(&owner);
    assert_eq!(note(&owner).base_commit, base);
    assert_eq!(head(&copy(&owner)), replacement);
    work(&owner, "git switch -q main");
    assert_eq!(
        fs::read_to_string(copy(&owner).join("file")).unwrap(),
        "mine\n"
    );
}

#[test]
fn delete_recognizes_a_landing_without_the_new_record() {
    let Some(owner) = Owner::new() else { return };
    agent(&owner, "echo mine >file; git commit -qam Mine");
    sandyard(&owner, "diff");
    let mut meta = note(&owner);
    sandyard(&owner, "land");
    meta.landing_started = meta.reviewed_commit.clone();
    meta.review = None;
    sandyard::yards::write_copy_metadata(&copy(&owner).with_extension("json"), &meta).unwrap();
    let (code, out, err) = delete(&owner);
    assert_eq!(code, Some(0), "{out}{err}");
}

#[test]
fn merging_a_replaced_offer_later_still_warns() {
    let Some(owner) = Owner::new() else { return };
    agent(&owner, "true");
    let old = commit(&owner, "secret", "removed\n");
    deliver(&owner);
    work(&owner, "git branch aside refs/sandyard/yours/main");
    let repo = project(&owner);
    git(&repo, &["rm", "-q", "secret"]);
    git(
        &repo,
        &[
            "commit",
            "-q",
            "--allow-empty",
            "--amend",
            "-m",
            "Replacement",
        ],
    );
    deliver(&owner);
    work(
        &owner,
        "git merge -q --ff-only refs/sandyard/yours/main; echo work >agent; git add agent; git commit -qm Work",
    );
    sandyard(&owner, "diff");
    assert!(note(&owner).offers.is_empty());
    assert!(note(&owner).given.contains(&old));
    work(&owner, "git merge -q --no-edit aside");
    let shown = sandyard(&owner, "diff");
    assert!(shown.starts_with(&taken_back(&old)), "{shown}");
}

#[test]
fn a_clean_branch_stays_at_the_base_while_head_is_on_the_delivery() {
    let Some(owner) = Owner::new() else { return };
    agent(&owner, "echo mine >file");
    let base = note(&owner).base_commit;
    commit(&owner, "file", "owner\n");
    resolve(&owner, "git restore file; git switch -q yours/main");
    no_diff(&owner);
    assert_eq!(note(&owner).base_commit, base);
    deliver(&owner);
    work(&owner, "git switch -q --detach refs/sandyard/yours/main");
    no_diff(&owner);
    assert_eq!(note(&owner).base_commit, base);
    work(
        &owner,
        "git switch -q main; git merge -q --ff-only refs/sandyard/yours/main; echo done >file; git commit -qam Done",
    );
    assert!(sandyard(&owner, "diff").contains("Done"));
}
