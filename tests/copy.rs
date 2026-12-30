//! The first copy: what the agent gets, what stays outside, and what the owner is told.

mod helpers_git;

use helpers_git::{ROUGH_TRAPS, TRAPS, TrapProject, limited_git, run, text};
use sandyard::copy::{create_initial_copy, inspect_owner_repo, start_message};
use sandyard::folders::ensure_private_dir;
use sandyard::types::{CopyMetadata, ProjectIdentity, RefusalKind, SandyardResult};
use sandyard::yards::{identify_project, read_copy_metadata};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::Instant;

const NAME: &str = "Öwner of the project";
const ADDRESS: &str = "owner@example.invalid";

/// Gives this test program a home folder of its own, with a name, an address and a trap in its
/// Git settings. Temporary folders go below `target/`.
fn home() -> &'static Path {
    static HOME: OnceLock<PathBuf> = OnceLock::new();
    HOME.get_or_init(|| {
        let home = Path::new(env!("CARGO_TARGET_TMPDIR")).join("home-copy");
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        let hook = home.join("hook.sh");
        helpers_git::install::write(
            &hook,
            format!("#!/bin/sh\n: > '{}/ran'\nexec \"$@\"\n", home.display()),
            0o755,
        );
        let settings = format!(
            "[user]\n name = {NAME}\n email = {ADDRESS}\n[uploadpack]\n packObjectsHook = '{}'\n",
            hook.display()
        );
        fs::write(home.join(".gitconfig"), settings).unwrap();
        // SAFETY: all tests begin here, and nothing in this program reads the environment other
        // than through std, which has a lock for it.
        unsafe {
            std::env::set_var("HOME", &home);
            std::env::remove_var("XDG_CONFIG_HOME");
            std::env::set_var("TMPDIR", env!("CARGO_TARGET_TMPDIR"));
        }
        home
    })
}

/// An ordinary Git without any settings, for preparation and for the agent's work.
fn plain(cwd: &Path) -> Command {
    // `limited_git` disables `maintenance.auto` and `gc.auto` so a commit never starts background
    // work in `.git` while a test compares the folder.
    let mut git = limited_git();
    git.current_dir(cwd);
    git
}

fn git(cwd: &Path, args: &[&str]) -> String {
    let mut git = plain(cwd);
    for who in ["AUTHOR", "COMMITTER"] {
        git.env(format!("GIT_{who}_NAME"), "Test");
        git.env(format!("GIT_{who}_EMAIL"), "test@example.invalid");
    }
    let output = run(git.args(args));
    assert!(output.status.success(), "git {args:?}: {output:?}");
    text(&output.stdout)
}

/// A small project in `ROOT/shop`, and a private folder for the copy.
struct Case {
    _folder: tempfile::TempDir,
    root: PathBuf,
    project: PathBuf,
}

impl Case {
    fn new() -> Self {
        Self::at(&home().join(".."), "shop", "main")
    }

    fn at(disk: &Path, name: &str, branch: &str) -> Self {
        home();
        let folder = tempfile::tempdir_in(disk).unwrap();
        let root = folder.path().canonicalize().unwrap();
        let project = root.join(name);
        fs::create_dir_all(project.join("src/deep")).unwrap();
        git(&project, &["init", "-q", "-b", branch]);
        let case = Self {
            _folder: folder,
            root,
            project,
        };
        case.commit("src/deep/main.rs", "fn main() {}\n");
        case.commit(".gitignore", "*.log\n.env\nbuild/\n");
        case
    }

    fn write(&self, name: impl AsRef<OsStr>, content: &str) {
        let path = self.project.join(Path::new(name.as_ref()));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn commit(&self, name: &str, content: &str) {
        self.write(name, content);
        self.git(&["add", "-f", "--", name]);
        self.git(&["commit", "-q", "-m", name]);
    }

    fn git(&self, args: &[&str]) -> String {
        git(&self.project, args)
    }

    fn copy_dir(&self) -> PathBuf {
        self.root.join("yard/copy")
    }

    fn meta_file(&self) -> PathBuf {
        self.root.join("yard/copy.json")
    }

    fn copy(&self) -> SandyardResult<(ProjectIdentity, CopyMetadata)> {
        self.copy_from(&self.project)
    }

    fn copy_from(&self, folder: &Path) -> SandyardResult<(ProjectIdentity, CopyMetadata)> {
        let project = identify_project(folder)?;
        ensure_private_dir(&self.root.join("yard"))?;
        let meta = create_initial_copy(&project, &self.copy_dir(), &self.meta_file())?;
        assert_eq!(read_copy_metadata(&self.meta_file()).unwrap(), meta);
        assert_eq!(self.yard(), ["copy", "copy.json"]);
        Ok((project, meta))
    }

    /// The names of everything in the folder of the yard.
    fn yard(&self) -> Vec<String> {
        let entries = fs::read_dir(self.root.join("yard")).into_iter().flatten();
        let mut names: Vec<_> = entries
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// The copy is refused for this reason, and nothing is left of the attempt.
    fn refused(&self, kind: RefusalKind, reason: &str) {
        let refusal = self.copy().unwrap_err();
        assert_eq!(refusal.kind, kind, "{refusal}");
        assert!(refusal.message.contains(reason), "{refusal}");
        assert!(refusal.hint.is_some(), "{refusal}");
        assert!(self.yard().is_empty(), "{:?}", self.yard());
    }
}

/// Every file below a folder, with its content.
fn files(folder: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let (mut found, mut folders) = (BTreeMap::new(), vec![folder.to_owned()]);
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            let info = path.symlink_metadata().unwrap();
            if info.is_dir() {
                folders.push(path);
            } else if info.is_file() {
                let content = fs::read(&path).unwrap();
                found.insert(path, content);
            }
        }
    }
    found
}

/// The numbers on the disk of every file below a folder.
fn numbers(folder: &Path) -> HashSet<(u64, u64)> {
    let info = |path: &PathBuf| path.symlink_metadata().unwrap();
    files(folder)
        .keys()
        .map(info)
        .map(|i| (i.dev(), i.ino()))
        .collect()
}

// ------------------------------------------------------------------ the copy

#[test]
fn a_project_a_worktree_and_a_subfolder() {
    for start in ["", "src/deep", "../linked"] {
        let case = Case::new();
        case.git(&["branch", "side"]);
        // A plain clone of one branch takes the tags of its commits along.
        case.git(&["tag", "v1", "main"]);
        case.git(&["worktree", "add", "-q", "../linked", "side"]);
        fs::write(case.root.join("linked/side.txt"), "side\n").unwrap();
        let linked = case.root.join("linked");
        git(&linked, &["add", "side.txt"]);
        git(&linked, &["commit", "-q", "-m", "side"]);
        let owner = || {
            let mut all = files(&case.project);
            all.extend(files(&linked));
            all
        };
        let before = owner();

        let folder = case.project.join(start);
        let (project, meta) = case.copy_from(&folder).unwrap();
        let copy = case.copy_dir();
        let branch = if start == "../linked" { "side" } else { "main" };
        assert_eq!(meta.branch, branch);
        assert_eq!(meta.base_commit, case.git(&["rev-parse", branch]));
        assert_eq!(git(&copy, &["rev-parse", "HEAD"]), meta.base_commit);
        assert_eq!(
            git(&copy, &["symbolic-ref", "HEAD"]),
            format!("refs/heads/{branch}")
        );
        assert!(copy.join("src/deep/main.rs").is_file());
        assert_eq!(copy.join("side.txt").exists(), branch == "side");
        assert_eq!(meta.place.common_dir, case.project.join(".git"));
        assert_eq!(
            meta.place.worktree,
            folder
                .canonicalize()
                .unwrap()
                .ancestors()
                .find(|f| f.join(".git").exists())
                .unwrap()
        );
        let said = start_message(&project, &meta, &[]).contains("The copy has the whole project");
        assert_eq!(said, start == "src/deep");

        // Only this branch came along, and no remote.
        let refs = git(&copy, &["for-each-ref", "--format=%(refname)"]);
        assert_eq!(refs, format!("refs/heads/{branch}"));
        assert_eq!(git(&copy, &["remote"]), "");
        // Git 2.43 would leave a name behind that points at nothing.
        git(&copy, &["fsck", "--strict"]);
        if branch == "main" {
            let other = case.git(&["rev-parse", "side"]);
            let found = run(plain(&copy).args(["cat-file", "-e", &other]));
            assert!(!found.status.success(), "another branch is in the copy");
        }
        assert_eq!(git(&copy, &["tag"]), "");
        assert!(!copy.join(".git/hooks").exists(), "a template came along");
        assert_eq!(fs::metadata(&copy).unwrap().mode() & 0o7777, 0o700);

        // The agent commits with the settings of the copy only, under the name of the owner.
        fs::write(copy.join("src/deep/main.rs"), "agent\n").unwrap();
        fs::write(copy.join("new.txt"), "agent\n").unwrap();
        run(plain(&copy).args(["add", "-A"]));
        let commit = run(plain(&copy).args(["commit", "-q", "-m", "work"]));
        assert!(commit.status.success(), "{commit:?}");
        let who = git(&copy, &["log", "-1", "--format=%an <%ae> %cn <%ce>"]);
        assert_eq!(who, format!("{NAME} <{ADDRESS}> {NAME} <{ADDRESS}>"));
        assert!(!meta.neutral_author);
        // The log of the branch is on again for the agent.
        assert!(git(&copy, &["reflog"]).contains("work"));
        let after = owner();
        let both = before.iter().chain(&after);
        let changed = both.filter(|(file, _)| before.get(*file) != after.get(*file));
        let changed: BTreeSet<_> = changed.map(|(file, _)| file).collect();
        assert!(
            changed.is_empty(),
            "the owner's folder has changed: {changed:?}"
        );
    }
}

#[test]
fn no_file_on_the_disk_is_shared() {
    let case = Case::new();
    case.copy().unwrap();
    let owner = numbers(&case.project);
    let copy = case.copy_dir();
    assert!(numbers(&copy).is_disjoint(&owner));
    assert!(!copy.join(".git/objects/info/alternates").exists());
    // Control: an ordinary local clone does share.
    git(&case.root, &["clone", "-q", "shop", "plain"]);
    assert!(!numbers(&case.root.join("plain")).is_disjoint(&owner));

    // The path of the project is nowhere in the copy. The ordinary clone has it.
    let root = case.root.to_str().unwrap().as_bytes();
    let has_path = |folder: &Path| {
        files(folder)
            .values()
            .any(|content| content.windows(root.len()).any(|w| w == root))
    };
    assert!(!has_path(&copy));
    assert!(has_path(&case.root.join("plain")));
}

#[test]
fn no_trap_runs_while_the_copy_is_made() {
    let copy = |project: &TrapProject| {
        project.clear();
        let yard = project.root.join("yard");
        ensure_private_dir(&yard).unwrap();
        let identity = identify_project(&project.owner).unwrap();
        create_initial_copy(&identity, &yard.join("copy"), &yard.join("copy.json"))
    };
    home();
    let folder = tempfile::tempdir().unwrap();
    let project = TrapProject::new(folder.path());
    project.write("data.clean", "two\n");
    let meta = copy(&project).unwrap();
    assert!(project.ran().is_empty(), "{:?}", project.ran());
    assert!(meta.has_submodules);
    // Control: plain Git runs them, also the one of the submodule.
    project.must(&project.owner, &["status"]);
    for name in ["submodule-filter", "filter-clean", "file-monitor"] {
        assert!(project.did_run(name), "{name}: {:?}", project.ran());
    }

    for trap in TRAPS.iter().chain(ROUGH_TRAPS) {
        let folder = tempfile::tempdir().unwrap();
        let project = TrapProject::harmless(folder.path());
        project.arm(trap.name);
        let result = copy(&project);
        assert!(
            project.ran().is_empty(),
            "{}: {:?}",
            trap.name,
            project.ran()
        );
        let yard = project.root.join("yard");
        match result {
            Ok(_) => assert!(yard.join("copy/kept.txt").is_file(), "{}", trap.name),
            Err(refusal) => {
                let reason = match trap.name {
                    "missing-object" => "partial clone",
                    "address-to-shell" | "address-to-ssh" | "address-to-proxy" | "login-helper" => {
                        "not allowed"
                    }
                    other => panic!("{other}: {refusal}"),
                };
                assert!(refusal.message.contains(reason), "{}: {refusal}", trap.name);
                assert_eq!(fs::read_dir(yard).unwrap().count(), 0, "{}", trap.name);
            }
        }
    }
}

#[test]
fn settings_of_the_home_folder_stay_out() {
    let case = Case::new();
    case.copy().unwrap();
    let marker = home().join("ran");
    assert!(!marker.exists());
    // Control: an ordinary clone runs the program that the home folder names.
    let mut clone = plain(&case.root);
    clone.env("GIT_CONFIG_GLOBAL", home().join(".gitconfig"));
    let output = run(clone.args(["clone", "-q", "--no-local", "shop", "plain"]));
    assert!(output.status.success() && marker.exists(), "{output:?}");
    fs::remove_file(marker).unwrap();
}

#[test]
fn an_unfinished_copy_is_replaced_and_a_finished_one_is_never_deleted() {
    let case = Case::new();
    for name in ["copy.new", "copy.new-1-2"] {
        let unfinished = case.root.join("yard").join(name);
        ensure_private_dir(&unfinished).unwrap();
        fs::write(unfinished.join("half"), "").unwrap();
    }
    // `copy` checks that both are gone.
    case.copy().unwrap();
    assert!(!case.copy_dir().join("half").exists());

    let work = case.copy_dir().join("work of the agent");
    fs::write(&work, "").unwrap();
    for _ in 0..2 {
        let refusal = case.copy().unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::UnsafeFolder);
        assert!(refusal.message.contains("already exists"), "{refusal}");
        assert_eq!(
            refusal.hint.unwrap(),
            "Sandyard never replaces a copy, because it can hold work of the agent. Look at that \
             work first. Before deleting anything, run `sandyard ls` to inspect your yards, choose \
             the yard again, and run `sandyard delete --dry-run --yard=NAME` for a fresh preview."
        );
        assert!(work.exists());
        // The second time without its metadata.
        let _ = fs::remove_file(case.meta_file());
    }
}

/// The clone of a killed start goes on, fails later, and removes the folder that it has made.
#[test]
fn an_old_clone_cannot_remove_a_newer_one() {
    let case = Case::new();
    ensure_private_dir(&case.root.join("yard")).unwrap();
    let project = identify_project(&case.project).unwrap();
    let (stop, stopped) = std::sync::mpsc::channel::<()>();
    let yard = case.root.join("yard");
    // Writes down every name that an unfinished copy has.
    let watcher = std::thread::spawn(move || {
        let mut seen = BTreeSet::new();
        while stopped.try_recv().is_err() {
            for entry in fs::read_dir(&yard).unwrap().flatten() {
                seen.insert(entry.file_name().into_string().unwrap());
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        seen
    });
    for _ in 0..2 {
        create_initial_copy(&project, &case.copy_dir(), &case.meta_file()).unwrap();
        fs::remove_dir_all(case.copy_dir()).unwrap();
    }
    stop.send(()).unwrap();
    let seen = watcher.join().unwrap();
    let unfinished = seen.iter().filter(|n| n.starts_with("copy.new"));
    assert_eq!(unfinished.count(), 2, "{seen:?}");
}

// ------------------------------------------------------------------ what stays outside

#[test]
fn uncommitted_files_stay_out_and_are_named() {
    let case = Case::new();
    case.write(".env", "PASSWORD=marker\n");
    case.write("src/new \u{202e}\n.rs", "");
    case.write(OsStr::from_bytes(b"bad\xff"), "");
    case.write("src/deep/main.rs", "changed\n");
    case.write("build/a/b/c", "");
    case.write("build/d", "");
    for number in 0..200 {
        case.write(format!("src/{number}.log"), "");
    }
    case.write("src/.env", "PASSWORD=marker\n");
    // A setting of the owner that would make the list too short.
    case.git(&["config", "status.showUntrackedFiles", "no"]);
    assert!(
        !case
            .git(&["status", "--porcelain", "--ignored"])
            .contains("src/new")
    );
    // With a new time for a file, Git would like to write its list again.
    let file = fs::File::options()
        .write(true)
        .open(case.project.join(".gitignore"));
    file.unwrap().set_modified(std::time::UNIX_EPOCH).unwrap();
    let index = fs::read(case.project.join(".git/index")).unwrap();

    let (project, meta) = case.copy().unwrap();
    assert_eq!(
        meta.uncommitted_excluded,
        [
            r#"ignored ".env""#,
            r#"ignored "src/.env""#,
            r#"changed "src/deep/main.rs""#,
            r#"new "bad\xff""#,
            r#"new "src/new \u{202e}\n.rs""#,
            r#"ignored "build/""#,
            r#"ignored "src/" (200 entries)"#,
        ]
    );
    assert!(!case.copy_dir().join(".env").exists());
    assert!(
        !files(&case.copy_dir())
            .values()
            .any(|c| c.windows(6).any(|w| w == b"marker"))
    );
    assert_eq!(
        fs::read_to_string(case.copy_dir().join("src/deep/main.rs")).unwrap(),
        "fn main() {}\n"
    );
    assert!(meta.secret_warnings.is_empty());
    let message = start_message(&project, &meta, &[]);
    assert!(message.contains("\n  ignored \".env\"\n"), "{message}");
    assert!(!message.contains("secrets"), "{message}");
    assert!(message.contains("in when no run uses this yard: sandyard admit FILE\n"));
    // A file that was admitted is not missing.
    let message = start_message(&project, &meta, &[".env".into()]);
    assert!(!message.contains("ignored \".env\""), "{message}");
    assert!(message.contains("admitted, so the agent could read:\n  \".env\"\n"));
    // Looking has not changed the list that Git keeps for the owner.
    assert_eq!(fs::read(case.project.join(".git/index")).unwrap(), index);
}

#[test]
fn a_clean_project_has_a_short_message() {
    let case = Case::new();
    let (project, meta) = case.copy().unwrap();
    let message = start_message(&project, &meta, &[]);
    let commit = &meta.base_commit[..12];
    let expected =
        format!("The agent works in its own copy of \"shop\", branch \"main\", commit {commit}.\n");
    assert_eq!(message, expected);
}

#[test]
fn committed_secrets_are_named_also_in_older_commits() {
    let case = Case::new();
    case.commit("config/.env", "PASSWORD=1\n");
    case.commit(".env.example", "PASSWORD=\n");
    case.commit("server.PEM", "key\n");
    case.git(&["rm", "-q", "server.PEM"]);
    case.git(&["commit", "-q", "-m", "remove the key"]);
    // One on a branch that was merged, and one that only the merge itself has.
    case.git(&["checkout", "-q", "-b", "side"]);
    case.commit("side/id_rsa", "key\n");
    case.git(&["rm", "-q", "side/id_rsa"]);
    case.git(&["commit", "-q", "-m", "remove the key"]);
    case.git(&["checkout", "-q", "main"]);
    case.commit("other", "");
    case.git(&["merge", "-q", "--no-commit", "side"]);
    case.write("merge.key", "key\n");
    case.git(&["add", "merge.key"]);
    case.git(&["commit", "-q", "-m", "merge"]);
    case.git(&["rm", "-q", "merge.key"]);
    case.git(&["commit", "-q", "-m", "remove the key"]);
    // The agent does not get this branch.
    case.git(&["checkout", "-q", "-b", "elsewhere"]);
    case.commit("elsewhere.key", "key\n");
    case.git(&["checkout", "-q", "main"]);

    let (project, meta) = case.copy().unwrap();
    assert_eq!(
        meta.secret_warnings,
        [
            r#""config/.env""#,
            r#""merge.key" (only in an older commit)"#,
            r#""server.PEM" (only in an older commit)"#,
            r#""side/id_rsa" (only in an older commit)"#,
        ]
    );
    let message = start_message(&project, &meta, &[]);
    assert!(
        message.contains("the agent can read these files"),
        "{message}"
    );
    // It is true: the copy has the old key, and does not have the one of the other branch.
    assert_eq!(git(&case.copy_dir(), &["show", "HEAD~1:merge.key"]), "key");
    let objects = git(
        &case.copy_dir(),
        &["log", "--all", "--format=", "--name-only"],
    );
    assert!(objects.contains("server.PEM") && !objects.contains("elsewhere"));
}

/// More certificates than a list has lines, and then the file that matters.
#[test]
fn many_committed_secrets_hide_none() {
    let case = Case::new();
    for number in 0..250 {
        case.write(format!("certs/{number}.pem"), "");
    }
    let deep = format!("{}/{}/id_rsa", "d".repeat(200), "e".repeat(200));
    case.write(&deep, "key\n");
    case.commit("web/.env", "PASSWORD=1\n");
    case.git(&["add", "-A"]);
    case.git(&["commit", "-q", "-m", "all"]);
    let found = inspect_owner_repo(&identify_project(&case.project).unwrap()).unwrap();
    let list = found.secret_warnings;
    assert_eq!(list.len(), 252);
    assert!(list[250].ends_with("/id_rsa\""), "{}", list[250]);
    assert_eq!(list[251], "\"web/.env\"");
}

#[test]
fn a_private_branch_stays_out_when_a_grafts_file_joins_it() {
    let case = Case::new();
    case.git(&["checkout", "-q", "--orphan", "private"]);
    case.commit("private.txt", "only for the owner\n");
    let private = case.git(&["rev-parse", "HEAD"]);
    case.git(&["checkout", "-q", "main"]);
    let main = case.git(&["rev-parse", "HEAD"]);
    let (private, main) = (private.trim(), main.trim());
    let info = case.project.join(".git/info");
    fs::create_dir_all(&info).unwrap();
    // The commit keeps its own parents, and gets one more.
    let own = case.git(&["rev-list", "--parents", "--max-count=1", "main"]);
    fs::write(info.join("grafts"), format!("{} {private}\n", own.trim())).unwrap();
    // Ordinary Git follows the file, so there is something to find.
    assert!(case.git(&["rev-list", "main"]).contains(private));

    case.copy().unwrap();
    let list = [
        "cat-file",
        "--batch-all-objects",
        "--batch-check=%(objectname)",
    ];
    let objects = git(&case.copy_dir(), &list);
    assert!(objects.contains(main));
    assert!(!objects.contains(private));
}

#[test]
fn submodules_and_git_lfs_are_named() {
    let case = Case::new();
    git(&case.root, &["init", "-q", "-b", "main", "library"]);
    git(
        &case.root.join("library"),
        &["commit", "-q", "--allow-empty", "-m", "first"],
    );
    case.git(&[
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "--quiet",
        "add",
        "../library",
        "lib",
    ]);
    case.commit(
        "assets/.gitattributes",
        "*.png filter=lfs diff=lfs merge=lfs -text\n",
    );
    let pointer = "version https://git-lfs.github.com/spec/v1\noid sha256:00\nsize 3\n";
    case.commit("assets/a.png", pointer);
    let (project, meta) = case.copy().unwrap();
    assert!(meta.has_submodules && meta.has_git_lfs);
    let message = start_message(&project, &meta, &[]);
    assert!(
        message.contains("submodules") && message.contains("Git LFS"),
        "{message}"
    );
    assert_eq!(
        fs::read_dir(case.copy_dir().join("lib")).unwrap().count(),
        0
    );
    assert_eq!(
        fs::read_to_string(case.copy_dir().join("assets/a.png")).unwrap(),
        pointer
    );

    // A remark about it in the file is not enough.
    let case = Case::new();
    case.commit(".gitattributes", "# maybe later: *.png filter=lfs\n");
    let (_, meta) = case.copy().unwrap();
    assert!(!meta.has_submodules && !meta.has_git_lfs);
}

#[test]
fn a_missing_or_odd_name_for_commits() {
    for (settings, expected, neutral) in [
        ("name =\n", format!("Sandyard <{ADDRESS}>"), true),
        (
            "name = <>\n email =",
            "Sandyard <sandyard@localhost>".into(),
            true,
        ),
        ("name = --unset\n", format!("--unset <{ADDRESS}>"), false),
        (
            "name = \"A \\\"B\\\" # ; C\"\n",
            format!("A \"B\" # ; C <{ADDRESS}>"),
            false,
        ),
    ] {
        let case = Case::new();
        let file = case.project.join(".git/config");
        let old = fs::read_to_string(&file).unwrap();
        fs::write(&file, format!("{old}[user]\n {settings}")).unwrap();
        let (project, meta) = case.copy().unwrap();
        assert_eq!(meta.neutral_author, neutral, "{settings}");
        assert_eq!(
            start_message(&project, &meta, &[]).contains("neutral"),
            neutral
        );
        let copy = case.copy_dir();
        let commit = run(plain(&copy).args(["commit", "-q", "--allow-empty", "-m", "work"]));
        assert!(commit.status.success(), "{commit:?}");
        assert_eq!(git(&copy, &["log", "-1", "--format=%an <%ae>"]), expected);
    }
}

#[test]
fn the_copy_keeps_the_bytes_of_the_authors_name_and_email() {
    let case = Case::new();
    let mut config = fs::OpenOptions::new()
        .append(true)
        .open(case.project.join(".git/config"))
        .unwrap();
    config
        .write_all(b"[user]\n name = A\xff B ${HOME}\n email = a\xfe@example.invalid\n")
        .unwrap();
    let (_, meta) = case.copy().unwrap();
    assert!(!meta.neutral_author);
    let read = |key: &str| {
        let output = run(plain(&case.copy_dir()).args(["config", "--local", "-z", "--get", key]));
        assert!(output.status.success(), "{output:?}");
        output.stdout
    };
    assert_eq!(read("user.name"), b"A\xff B ${HOME}\0");
    assert_eq!(read("user.email"), b"a\xfe@example.invalid\0");
}

// ------------------------------------------------------------------ unusual projects

#[test]
fn odd_names_and_other_disks_work() {
    let shared = Path::new("/dev/shm");
    let here = home().join("..");
    assert_ne!(
        fs::metadata(shared).unwrap().dev(),
        fs::metadata(&here).unwrap().dev()
    );
    for (disk, name, branch) in [
        (&*here, "a \n b ' $(x) \" ü:", "main"),
        (&*here, "-c", "=x/ü\"$(y)'.a;b"),
        (shared, "shop", "main"),
    ] {
        // The yard is always on the first disk.
        let yard = Case::new();
        let case = Case::at(disk, name, branch);
        let (project, meta) = yard.copy_from(&case.project).unwrap();
        assert_eq!(meta.branch, branch);
        assert_eq!(
            git(&yard.copy_dir(), &["rev-parse", "HEAD"]),
            meta.base_commit
        );
        assert_eq!(start_message(&project, &meta, &[]).lines().count(), 1);
    }
}

#[test]
fn a_shortened_project_works() {
    let case = Case::new();
    case.commit("old.key", "key\n");
    case.git(&["rm", "-q", "old.key"]);
    case.git(&["commit", "-q", "-m", "remove the key"]);
    let url = format!("file://{}", case.project.display());
    git(&case.root, &["clone", "-q", "--depth=2", &url, "short"]);
    let short = case.root.join("short");
    let (_, meta) = case.copy_from(&short).unwrap();
    assert_eq!(git(&case.copy_dir(), &["rev-list", "--count", "HEAD"]), "2");
    assert_eq!(
        git(&case.copy_dir(), &["rev-parse", "HEAD"]),
        meta.base_commit
    );
    // The first commit here has no parent any more.
    assert_eq!(
        meta.secret_warnings,
        [r#""old.key" (only in an older commit)"#]
    );
    let commit = run(plain(&case.copy_dir()).args(["commit", "-q", "--allow-empty", "-m", "x"]));
    assert!(commit.status.success(), "{commit:?}");
}

#[test]
fn projects_that_cannot_work_are_refused_with_a_reason() {
    use RefusalKind::*;
    let case = Case::new();
    case.git(&["checkout", "-q", "--detach"]);
    case.refused(UnsupportedProject, "not on a branch");

    // Both ways in which Git can work on a rebase.
    for how in ["--merge", "--apply"] {
        let case = Case::new();
        case.git(&["checkout", "-q", "-b", "side", "HEAD~1"]);
        case.commit(".gitignore", "side\n");
        let rebase = run(plain(&case.project)
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
            .args(["rebase", "-q", how, "main"]));
        assert!(!rebase.status.success(), "{how}: {rebase:?}");
        case.refused(UnsupportedProject, "in the middle of a rebase");
        let hint = case.copy().unwrap_err().hint.unwrap();
        assert!(hint.contains("`git rebase --abort`"), "{hint}");
    }

    let case = Case::new();
    case.git(&["checkout", "-q", "--orphan", "empty"]);
    case.refused(UnsupportedProject, "The branch \"empty\" has no commit");

    let case = Case::new();
    case.git(&["config", "core.worktree", "/"]);
    case.refused(UnsafeFolder, "another folder");

    let case = Case::new();
    helpers_git::rename_branch(&case.project, OsStr::from_bytes(b"x\xff"));
    case.refused(UnsupportedProject, r#"The name of the branch "x\xff""#);

    let case = Case::new();
    let mut old = case.project.clone();
    old.set_file_name(OsStr::from_bytes(b"shop\xff"));
    fs::rename(&case.project, &old).unwrap();
    let refusal = case.copy_from(&old).unwrap_err();
    assert_eq!(refusal.kind, UnsupportedProject);
    assert!(refusal.message.contains(r"shop\xff"), "{refusal}");

    let case = Case::new();
    fs::remove_dir_all(case.project.join(".git")).unwrap();
    git(
        &case.project,
        &["init", "-q", "-b", "main", "--object-format=sha256"],
    );
    case.commit("file", "");
    case.refused(UnsupportedProject, "SHA-256");

    let case = Case::new();
    case.git(&["config", "uploadpack.allowFilter", "true"]);
    let url = format!("file://{}", case.project.display());
    git(
        &case.root,
        &["clone", "-q", "--filter=blob:none", &url, "partial"],
    );
    let refusal = case.copy_from(&case.root.join("partial")).unwrap_err();
    assert_eq!(refusal.kind, UnsupportedProject);
    assert!(refusal.message.contains("partial clone"), "{refusal}");

    let case = Case::new();
    git(&case.root, &["clone", "-q", "--bare", "shop", "bare"]);
    let refusal = case.copy_from(&case.root.join("bare")).unwrap_err();
    assert_eq!(refusal.kind, NotAGitRepository);

    // Below `target/` there is always a project further up, so this one is elsewhere.
    let none = tempfile::tempdir_in("/dev/shm").unwrap();
    assert_eq!(
        identify_project(none.path()).unwrap_err().kind,
        NotAGitRepository
    );
}

/// A name with a damaged object behind it. The copy must not look complete.
#[test]
fn a_damaged_project_is_refused_with_the_words_of_git() {
    let case = Case::new();
    let object = case.git(&["rev-parse", "HEAD:src/deep/main.rs"]);
    let (folder, rest) = object.split_at(2);
    fs::remove_file(case.project.join(".git/objects").join(folder).join(rest)).unwrap();
    case.refused(RefusalKind::GitFailed, "Git says: \"");
}

// ------------------------------------------------------------------ large projects

/// 50,000 commits, and 10,000 ignored files. Runs only on GitHub's machine.
#[test]
fn a_large_project() {
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        eprintln!("SKIPPED a_large_project: it makes 10,000 files and runs only on GitHub.");
        return;
    }
    let case = Case::new();
    let mut import = plain(&case.project)
        .args(["fast-import", "--quiet", "--force"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stream = String::new();
    let from = case.git(&["rev-parse", "main"]);
    for n in 0..50_000 {
        let parent = if n == 0 {
            format!("from {from}\n")
        } else {
            String::new()
        };
        let line = format!("{n}\n");
        stream += &format!(
            "commit refs/heads/main\ncommitter T <t@example.invalid> {n} +0000\ndata 1\nx\n{parent}\
             M 100644 inline folder{}/part{}/{}.txt\ndata {}\n{line}\n",
            n % 50,
            n % 40,
            n % 3000,
            line.len()
        );
        if n == 7 {
            stream += "M 100644 inline old/.env\ndata 1\nx\n";
        }
        if n == 8 {
            stream += "D old/.env\n";
        }
    }
    import
        .stdin
        .take()
        .unwrap()
        .write_all(stream.as_bytes())
        .unwrap();
    assert!(import.wait().unwrap().success());
    case.git(&["reset", "-q", "--hard"]);
    for n in 0..10_000 {
        case.write(format!("logs/{}/{n}.log", n % 3), "");
        if n < 300 {
            case.write(format!("{n}.log"), "");
        }
    }

    let project = identify_project(&case.project).unwrap();
    let start = Instant::now();
    let found = inspect_owner_repo(&project).unwrap();
    println!("50,000 commits: the inspection took {:?}", start.elapsed());
    assert!(start.elapsed().as_secs() < 60);
    assert_eq!(
        found.secret_warnings,
        [r#""old/.env" (only in an older commit)"#]
    );
    assert_eq!(found.uncommitted_excluded.len(), 200);
    assert_eq!(found.uncommitted_excluded[199], "and 102 more");

    let start = Instant::now();
    case.copy().unwrap();
    println!("50,000 commits: the copy took {:?}", start.elapsed());
}
