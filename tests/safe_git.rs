//! The safe Git command against the trap project. Every attempt has a control with plain Git.

mod helpers_git;

use helpers_git::{LoginServer, ROUGH_TRAPS, TRAPS, TrapProject, git_version, run, text};
use sandyard::safe_git::{Input, SafeGit, probe, record_place};
use sandyard::types::{RecordedPlace, RefusalKind, SandyardResult};
use sandyard::yards::identify_project;
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, File, Permissions};
use std::io::{Seek, SeekFrom};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

/// Tests that inspect or trigger the shared home-folder traps (`ran`, `monitor-ran`) serialize
/// here so one test's positive control cannot race another test's absence assertion.
static HOME_MARKERS: Mutex<()> = Mutex::new(());

fn home_markers() -> MutexGuard<'static, ()> {
    HOME_MARKERS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Gives this test program a home folder of its own, with a trap in its Git settings, and a
/// second trap in its environment. Temporary folders go below `target/`.
fn home() -> &'static Path {
    static HOME: OnceLock<PathBuf> = OnceLock::new();
    HOME.get_or_init(|| {
        let home = Path::new(env!("CARGO_TARGET_TMPDIR")).join("home-safe-git");
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        let script = |name: &str, marker: &str, then: &str| {
            let path = home.join(name);
            let line = format!("#!/bin/sh\n: > '{}/{marker}'\n{then}\n", home.display());
            helpers_git::install::write(&path, line, 0o755);
            path
        };
        let hook = script("hook.sh", "ran", "exec \"$@\"");
        let monitor = script("monitor.sh", "monitor-ran", "printf 'token\\0/\\0'");
        let settings = format!("[uploadpack]\n packObjectsHook = '{}'\n", hook.display());
        fs::write(home.join(".gitconfig"), settings).unwrap();
        // SAFETY: all tests begin here, and nothing in this program reads the environment other
        // than through std, which has a lock for it.
        unsafe {
            std::env::set_var("HOME", &home);
            // Git believes this more than the settings that the safe command passes.
            let line = format!("'core.fsmonitor'='{}'", monitor.display());
            std::env::set_var(PARAMETERS, line);
            std::env::remove_var("XDG_CONFIG_HOME");
            std::env::set_var("TMPDIR", env!("CARGO_TARGET_TMPDIR"));
        }
        home
    })
}

const PARAMETERS: &str = "GIT_CONFIG_PARAMETERS";

fn harmless() -> (tempfile::TempDir, TrapProject) {
    home();
    // `TrapProject::spring` replaces the word `OK` in its command lines, also inside of this path.
    let mut folders = std::iter::repeat_with(|| tempfile::tempdir().unwrap());
    let folder = folders.find(|f| !f.path().to_str().unwrap().contains("OK"));
    let folder = folder.unwrap();
    let project = TrapProject::harmless(folder.path());
    (folder, project)
}

fn place_of(folder: &Path) -> SandyardResult<RecordedPlace> {
    record_place(&identify_project(folder).unwrap())
}

const STATUS: [&str; 6] = [
    "status",
    "--porcelain=v1",
    "-z",
    "--ignored",
    "--ignore-submodules=all",
    "--untracked-files=normal",
];

/// The commands of a landing, as `sandyard land` runs them.
fn land(project: &TrapProject) -> SandyardResult<()> {
    // With a new time, Git reads these files again and gives them to their filter.
    for entry in fs::read_dir(&project.owner).unwrap() {
        let path = entry.unwrap().path();
        if path.file_stem() == Some(OsStr::new("data")) {
            let content = fs::read(&path).unwrap();
            fs::remove_file(&path).unwrap();
            fs::write(&path, content).unwrap();
        }
    }
    let tip = project.head(&project.agent);
    project.clear();
    let place = place_of(&project.owner)?;
    SafeGit::owner(&place).args(STATUS).read()?;
    SafeGit::owner_fetch(&place)
        .args(["fetch", "-q", "--no-tags", "--no-write-fetch-head"])
        .args([
            "--no-recurse-submodules",
            "--",
            project.agent.to_str().unwrap(),
            &tip,
        ])
        .read()?;
    SafeGit::owner(&place)
        .args([
            "merge",
            "--ff-only",
            "--no-overwrite-ignore",
            "--no-autostash",
        ])
        .args(["--no-squash", "--no-verify-signatures", "--no-stat", &tip])
        .setting("branch.main.mergeOptions", "")
        .only_from(
            &project.head(&project.owner),
            &project.root.join("land-hooks"),
        )?
        .read()?;
    let head = SafeGit::owner(&place).args(["rev-parse", "HEAD"]).read()?;
    assert_eq!(text(&head), tip);
    Ok(())
}

#[test]
fn no_trap_runs_in_the_owners_folder() {
    for trap in TRAPS.iter().chain(ROUGH_TRAPS) {
        let (_folder, project) = harmless();
        project.arm(trap.name);
        let result = land(&project);
        assert!(
            project.ran().is_empty(),
            "{}: {:?}",
            trap.name,
            project.ran()
        );
        match trap.name {
            "missing-object" => {
                let refusal = result.unwrap_err();
                assert_eq!(refusal.kind, RefusalKind::UnsupportedProject);
                assert!(refusal.message.contains("partial clone"), "{refusal}");
            }
            // Git would contact something else than a local path.
            "address-to-shell" | "address-to-ssh" | "address-to-proxy" | "login-helper" => {
                let refusal = result.unwrap_err();
                assert_eq!(refusal.kind, RefusalKind::GitFailed);
                assert!(refusal.message.contains("not allowed"), "{refusal}");
                assert!(refusal.hint.unwrap().contains("insteadof"));
            }
            _ => result.unwrap_or_else(|e| panic!("{}: {e}", trap.name)),
        }

        let (_folder, project) = harmless();
        project.arm(trap.name);
        let report = project.spring(trap);
        let expected = git_version() >= trap.since;
        assert_eq!(
            project.did_run(trap.name),
            expected,
            "{}: {report}",
            trap.name
        );
    }
}

#[test]
fn all_traps_together_do_not_run() {
    home();
    let folder = tempfile::tempdir().unwrap();
    let project = TrapProject::new(folder.path());
    land(&project).unwrap();
    assert!(project.ran().is_empty(), "{:?}", project.ran());
}

/// Every allowed command as its caller could write it without a thought for the traps. The last
/// word of a line is the trap that plain Git springs with it. `-` means that nobody knows one.
const CARELESS: &str = "\
bundle create FILE HEAD | -
status | submodule-filter
status | filter-clean
status | file-monitor
status --ignored --untracked-files=all | submodule-filter
cat-file --filters OK:data.plain | filter-smudge
check-attr filter -- data.clean | -
diff-index --cached HEAD | -
diff-tree -r OK~1 OK | -
for-each-ref --count=1 --contains=OK | -
grep one | -
hash-object --stdin --path=data.clean | filter-clean
index-pack --stdin | -
ls-files | -
ls-tree -r OK | -
pack-objects --revs --stdout | -
rev-list OK | -
rev-list --objects --quiet OK | -
rev-list --topo-order --reverse OK | -
rev-list --format=%T --ancestry-path --branches --not OK~2 -- | -
rev-parse HEAD | -
symbolic-ref HEAD | -
config --get core.fsmonitor | -
merge --ff-only OK | signature";

#[test]
fn no_allowed_command_needs_the_help_of_its_caller() {
    home();
    let folder = tempfile::tempdir().unwrap();
    let project = TrapProject::new(folder.path());
    let owner = &project.owner;
    let place = place_of(owner).unwrap();

    // The two commands of the other kinds, with nothing but what they need.
    let (agent, tip) = (
        project.agent.to_str().unwrap(),
        project.head(&project.agent),
    );
    project.clear();
    let fetch = SafeGit::owner_fetch(&place).args(["fetch", agent, &tip]);
    fetch.read().unwrap();
    let target = project.root.join("target");
    let clone = SafeGit::clone_of(&place).args([OsStr::new("clone"), owner.as_ref()]);
    clone.args([&target]).read().unwrap();
    assert!(project.ran().is_empty(), "{:?}", project.ran());

    project.write("data.clean", "two\n");
    let bundle = project.root.join("bundle");
    let bundle = bundle.to_str().unwrap();
    let pack = project.root.join("pack");
    let mut make = project.plain(owner);
    make.args(["pack-objects", "-q", "--all", "--stdout"]);
    make.stdin(Stdio::null())
        .stdout(File::create(&pack).unwrap());
    assert!(make.status().unwrap().success());
    let mut seen = BTreeSet::new();
    for line in CARELESS.lines() {
        let (words, trap) = line.split_once(" | ").unwrap();
        let words = words.replace("OK", &tip).replace("FILE", bundle);
        let words: Vec<_> = words.split(' ').collect();
        seen.insert(words[0].to_owned());
        // The control comes first, because the last line lands the commit.
        project.clear();
        let mut plain = project.plain(owner);
        plain.arg("--no-optional-locks").args(&words);
        let plain = match words[0] {
            "index-pack" => plain.stdin(File::open(&pack).unwrap()).output().unwrap(),
            _ => run(&mut plain),
        };
        let sprung = trap == "-" || project.did_run(trap);
        assert!(sprung, "{line}: {:?} {plain:?}", project.ran());

        if words[0] == "merge" {
            // The edit of the owner is in the way of the merge.
            project.must(owner, &["checkout", "-q", "HEAD", "--", "data.clean"]);
        }
        project.clear();
        let input = match words[0] {
            "index-pack" => Input::File(File::open(&pack).unwrap()),
            _ => Input::Nothing,
        };
        let safe = SafeGit::owner(&place).args(&words).input(input);
        let output = safe.run().unwrap();
        assert!(project.ran().is_empty(), "{line}: {:?}", project.ran());
        assert_eq!(output.status_code, 0, "{line}: {}", text(&output.stderr));
    }
    let main = fs::read(owner.join(".git/refs/heads/main")).unwrap();
    assert_eq!(text(&main), tip);

    // Whoever allows one more command adds a line above.
    let source = include_str!("../src/safe_git.rs");
    let list = source.split_once("const OWNER_COMMANDS:").unwrap().1;
    let list = list.split_once("\n];").unwrap().0.replace(['\n', ' '], "");
    let names = list.split("(\"").skip(1);
    let names = names.map(|rest| rest.split('"').next().unwrap().to_owned());
    assert_eq!(seen, names.collect());
}

/// The exact command lines of the first copy, of the handover, of `diff` and of `land`.
/// `diff` runs all of its commands in Sandyard's own repository, and none here. The fetch and the
/// merge are in [`land`].
#[test]
fn every_command_line_of_sandyard_passes() {
    home();
    let folder = tempfile::tempdir().unwrap();
    let project = TrapProject::new(folder.path());
    project.write("data.clean", "two\n");
    project.clear();
    let place = place_of(&project.owner).unwrap();
    let head = project.head(&project.owner);
    let blob = project.must(&project.owner, &["rev-parse", "HEAD:data.plain"]);
    let changed = "diff-tree -r -z --name-only --no-renames";
    let found = "--porcelain=v1 -z --no-renames --ignored --ignore-submodules=all";
    let added = "-r -z --name-only --no-renames --diff-filter=A";
    project.write("staged.txt", "staged\n");
    project.must(&project.owner, &["add", "staged.txt"]);
    project.clear();
    for (line, input) in [
        ("symbolic-ref -q HEAD".into(), String::new()),
        ("rev-parse -q --verify HEAD^{commit}".into(), String::new()),
        ("rev-parse --verify HEAD^{commit}".into(), String::new()),
        ("rev-parse --verify refs/heads/main".into(), String::new()),
        (
            "rev-parse HEAD^{commit} --symbolic-full-name HEAD".into(),
            String::new(),
        ),
        ("config --includes -z --get user.name".into(), String::new()),
        ("config --bool --get core.fileMode".into(), String::new()),
        ("check-attr -z --stdin filter".into(), "data.clean\0".into()),
        (
            "check-attr --cached -z --stdin filter".into(),
            "data.clean\0".into(),
        ),
        (
            "hash-object --stdin --path=data.clean".into(),
            "two\n".into(),
        ),
        (format!("ls-tree -r -z --full-tree {head}"), String::new()),
        (
            format!(
                "grep -q -G --no-textconv ^[^#].*filter=plain {head} -- :(glob)**/.gitattributes"
            ),
            String::new(),
        ),
        (
            format!("status {found} --untracked-files=normal"),
            String::new(),
        ),
        (
            "status --porcelain=v1 -z --no-renames --untracked-files=all".into(),
            String::new(),
        ),
        (
            format!(
                "diff-tree {added} 4b825dc642cb6eb9a060e54bf8d69288fbee4904 {head} -- :(glob,icase)**/*"
            ),
            String::new(),
        ),
        (
            format!("diff-tree {added} --stdin -m --root --no-commit-id -- :(glob,icase)**/*"),
            format!("{head}\n"),
        ),
        ("diff-index --cached --raw -z HEAD --".into(), String::new()),
        (
            format!(
                "for-each-ref --format=%(objectname):%(refname) --contains={head} -- refs/heads/main"
            ),
            String::new(),
        ),
        (
            format!(
                "for-each-ref --format=%(objectname):%(refname) --count=1 --contains={head} -- refs/heads refs/tags"
            ),
            String::new(),
        ),
        (
            "for-each-ref --format=%(objectname):%(refname) -- refs/heads/main".into(),
            String::new(),
        ),
        ("ls-files -v -z".into(), String::new()),
        (
            format!(
                "bundle create -q --version=2 {}/bundle HEAD~1..refs/heads/main",
                project.root.display()
            ),
            String::new(),
        ),
        (
            format!(
                "bundle create -q --version=2 {}/full.bundle refs/heads/main",
                project.root.display()
            ),
            String::new(),
        ),
        (
            "rev-parse -q --verify refs/heads/main^{commit}".into(),
            String::new(),
        ),
        (
            format!("rev-list --count --max-count=1 {head}~1 --not {head} --"),
            String::new(),
        ),
        (
            format!("ls-tree -r -z --full-tree {head} -- data.plain"),
            String::new(),
        ),
        (
            "cat-file -z --batch=%(objectname)".into(),
            format!("{}\0", blob.trim()),
        ),
        (format!("rev-list {head}"), String::new()),
        (format!("rev-parse --verify {head}^{{tree}}"), String::new()),
        (
            format!("rev-list --format=%T --ancestry-path --branches --not {head}~1 --"),
            String::new(),
        ),
        (
            format!("rev-list --max-count=1 {head} --not refs/heads/other --"),
            String::new(),
        ),
        (
            format!("rev-list --count {head} --not {head}~1 --"),
            String::new(),
        ),
        (
            format!("rev-list --count {head} --not {head}~1 --branches --tags --"),
            String::new(),
        ),
        (
            format!("rev-list --topo-order --reverse --ignore-missing {head} --not {head}~1 --"),
            String::new(),
        ),
        (
            format!("{changed} --diff-filter=d 4b825dc642cb6eb9a060e54bf8d69288fbee4904 {head} --"),
            String::new(),
        ),
        (
            format!("{changed} --diff-filter=D {head} 4b825dc642cb6eb9a060e54bf8d69288fbee4904 --"),
            String::new(),
        ),
        (
            "cat-file -z --filters --batch=%(objectname)".into(),
            format!("{blob} data.plain\0"),
        ),
        (
            format!("rev-list --objects --quiet {head} --not {head}~1 --"),
            String::new(),
        ),
    ] {
        let git = SafeGit::owner(&place).args(line.split(' '));
        let output = git.input(Input::Bytes(input.into_bytes())).read();
        let output = output.unwrap_or_else(|e| panic!("{line}: {e}"));
        let quiet = ["grep", "--stdin", "--quiet", "bundle"]
            .iter()
            .any(|w| line.contains(w));
        assert!(quiet || !output.is_empty(), "{line}");
        assert!(project.ran().is_empty(), "{line}: {:?}", project.ran());
    }
}

/// With the attributes of a commit of the project, `cat-file --filters` runs none of its filters
/// either. Only that command takes them, and only by a commit number.
#[test]
fn the_attributes_of_a_commit_start_no_filter() {
    home();
    let folder = tempfile::tempdir().unwrap();
    let project = TrapProject::new(folder.path());
    project.clear();
    let place = place_of(&project.owner).unwrap();
    let head = project.head(&project.owner);
    let blob = project.must(&project.owner, &["rev-parse", "HEAD:data.plain"]);
    let input = format!("{} data.plain\0", blob.trim());
    let git = SafeGit::owner(&place).attributes_of(&head);
    let git = git.args(["cat-file", "-z", "--filters", "--batch=%(objectname)"]);
    let output = git.input(Input::Bytes(input.into_bytes())).read().unwrap();
    assert!(!output.is_empty());
    assert!(project.ran().is_empty(), "{:?}", project.ran());
    for (commit, args) in [
        (&*head, &["ls-files", "-z"][..]),
        (
            "HEAD",
            &["cat-file", "-z", "--filters", "--batch=%(objectname)"][..],
        ),
    ] {
        let refusal = SafeGit::owner(&place)
            .attributes_of(commit)
            .args(args)
            .run();
        assert_eq!(
            refusal.unwrap_err().kind,
            RefusalKind::InternalError,
            "{args:?}"
        );
    }
}

#[test]
fn reading_index_flags_runs_no_monitor_filter_or_hook() {
    let (_folder, project) = harmless();
    let owner = &project.owner;
    let traps = [
        "file-monitor",
        "filter-clean",
        "filter-smudge",
        "hook-folder",
    ];
    for name in traps {
        project.arm(name);
    }
    // Ordinary Git reads and writes the same files with the traps on.
    project.write("data.clean", "another line\n");
    project.must(owner, &["add", "data.clean"]);
    fs::remove_file(owner.join("data.plain")).unwrap();
    project.must(owner, &["checkout", "--", "data.plain"]);
    for name in traps {
        assert!(project.did_run(name), "{name}: {:?}", project.ran());
    }
    project.must(owner, &["update-index", "--skip-worktree", "data.clean"]);
    project.must(owner, &["update-index", "--assume-unchanged", "data.plain"]);
    let place = place_of(owner).unwrap();
    let index = fs::read(owner.join(".git/index")).unwrap();
    project.clear();
    let list = SafeGit::owner(&place)
        .args(["ls-files", "-v", "-z"])
        .read()
        .unwrap();
    let mut names = list.split(|b| *b == 0);
    assert!(names.clone().any(|n| n == b"S data.clean"));
    assert!(names.any(|n| n == b"h data.plain"));
    assert!(project.ran().is_empty(), "{:?}", project.ran());
    assert_eq!(fs::read(owner.join(".git/index")).unwrap(), index);
}

/// Git lets some strategies win over `--ff-only`, and an option can keep the branch from moving.
#[test]
fn a_merge_lands_exactly_this_commit_or_nothing() {
    for setting in [
        "[pull]\n twohead = ours\n",
        "[pull]\n twohead = subtree\n",
        "[branch \"main\"]\n mergeOptions = -s ours\n",
        "[branch \"main\"]\n mergeOptions = -s subtree\n",
        "[branch \"main\"]\n mergeOptions = --squash\n",
        "[pull]\n twohead = ours\n[commit]\n gpgSign = true\n[gpg]\n format = ssh\n",
    ] {
        let mut plain_is_wrong = false;
        for (moved_on, plain) in [(false, false), (false, true), (true, false), (true, true)] {
            let (_folder, project) = harmless();
            project.arm("merge-driver");
            if moved_on {
                project.write("data.plain", "a new commit of the owner\n");
                project.commit(&project.owner, "moved on");
            }
            let key = project.script("key-command", "exit 1");
            project.settings(&format!(
                "{setting}[gpg \"ssh\"]\n defaultKeyCommand = {key}\n"
            ));
            let (tip, before) = (project.head(&project.agent), project.head(&project.owner));
            let place = place_of(&project.owner).unwrap();
            let agent = project.agent.to_str().unwrap();
            let fetch = SafeGit::owner_fetch(&place).args(["fetch", agent, &tip]);
            fetch.read().unwrap();
            project.clear();

            let merge = ["merge", "--ff-only", &tip];
            let succeeded = if plain {
                run(project.plain(&project.owner).args(merge))
                    .status
                    .success()
            } else {
                let output = SafeGit::owner(&place).args(merge).run().unwrap();
                output.status_code == 0
            };
            let file = fs::read_to_string(project.owner.join("data.plain")).unwrap();
            let right = project.ran().is_empty()
                && if moved_on {
                    !succeeded && project.head(&project.owner) == before
                } else {
                    succeeded && project.head(&project.owner) == tip && file == "agent\n"
                };
            if plain {
                plain_is_wrong |= !right;
            } else {
                assert!(right, "{setting} moved on: {moved_on}, {:?}", project.ran());
            }
        }
        assert!(plain_is_wrong, "{setting}");
    }
}

/// Git can load a "bundle" from an address in the settings before it fetches.
/// The owner can move the branch until Git has read it, so Git itself must refuse. No hook of the project
/// runs beside the one that does this.
#[test]
fn a_merge_begins_only_at_the_given_commit() {
    let (_folder, project) = harmless();
    project.arm("hook-folder");
    let (tip, base) = (project.head(&project.agent), project.head(&project.owner));
    let place = place_of(&project.owner).unwrap();
    let agent = project.agent.to_str().unwrap();
    let hooks = project.root.join("land-hooks");
    let fetch = || SafeGit::owner_fetch(&place).args(["fetch", agent, &tip]);
    fetch().read().unwrap();
    project.clear();
    let merge = || SafeGit::owner(&place).args(["merge", "--ff-only", &tip]);
    let file = || fs::read_to_string(project.owner.join("data.plain")).unwrap();
    let before = file();

    let output = merge().only_from(&tip, &hooks).unwrap().run().unwrap();
    assert_ne!(output.status_code, 0, "{output:?}");
    let said = text(&output.stderr);
    assert!(
        said.contains("sandyard: the branch does not stand where it was reviewed"),
        "{said}"
    );
    assert_eq!(
        (project.head(&project.owner), file()),
        (base.clone(), before)
    );
    assert!(!project.owner.join(".git/ORIG_HEAD").exists());

    // Only a commit number gets into the hook, and only `merge` gets the hook.
    for wrong in ["", "HEAD", "1; touch sprung", "1\n"] {
        assert!(merge().only_from(wrong, &hooks).is_err(), "{wrong:?}");
    }
    let status = SafeGit::owner(&place).args(STATUS);
    for git in [status, fetch()] {
        let refusal = git.only_from(&base, &hooks).unwrap().run().unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::InternalError, "{refusal}");
    }

    let output = merge().only_from(&base, &hooks).unwrap().run().unwrap();
    assert_eq!(output.status_code, 0, "{output:?}");
    assert_eq!(project.head(&project.owner), tip);
    assert_eq!(file(), "agent\n");
    assert!(project.ran().is_empty(), "{:?}", project.ran());
    // The control: the hook of the project would run.
    project.must(&project.owner, &["update-ref", "refs/heads/x", "HEAD"]);
    assert!(project.did_run("hook-folder"));
}

#[test]
fn a_fetch_contacts_nobody() {
    for setting in ["[credential]\n helper", "[core]\n askPass"] {
        let (_folder, project) = harmless();
        let agent = project.agent.to_str().unwrap();
        let place = place_of(&project.owner).unwrap();
        let password = project.script("password", "exit 1");
        let server = LoginServer::start();
        let address = |port| {
            project.settings(&format!(
                "{setting} = {password}\n[fetch]\n bundleURI = http://127.0.0.1:{port}/x\n"
            ));
        };
        address(server.port);
        let fetch = || SafeGit::owner_fetch(&place).args(["fetch", agent]);
        fetch().read().unwrap();
        assert!(project.ran().is_empty(), "{:?}", project.ran());
        run(project.plain(&project.owner).args(["fetch", agent]));
        assert!(project.did_run("password"), "{setting}");

        // This one never answers, so the limit is short.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        address(listener.local_addr().unwrap().port());
        let fetched = fetch().time_limit(Duration::from_secs(5)).run();
        let nobody = listener.accept().unwrap_err();
        assert_eq!(nobody.kind(), std::io::ErrorKind::WouldBlock);
        assert_eq!(fetched.unwrap().status_code, 0);
    }
}

#[test]
fn a_fetch_deletes_nothing() {
    let (_folder, project) = harmless();
    let owner = &project.owner;
    project.must(owner, &["tag", "mine"]);
    project.settings("[fetch]\n prune = true\n pruneTags = true\n");
    let before = project.must(owner, &["for-each-ref"]);
    let place = place_of(owner).unwrap();
    let agent = project.agent.to_str().unwrap();
    let fetch = SafeGit::owner_fetch(&place).args(["fetch", agent]);
    fetch.read().unwrap();
    assert_eq!(project.must(owner, &["for-each-ref"]), before);
    // Control: plain Git deletes the tags that the source does not have.
    project.must(owner, &["fetch", agent]);
    assert_ne!(project.must(owner, &["for-each-ref"]), before);
}

/// Git 2.43 crashes when it merges with this setting. So this test merges nothing.
#[test]
fn merge_options_without_a_value_are_refused() {
    let (_folder, project) = harmless();
    let place = place_of(&project.owner).unwrap();
    let status = || SafeGit::owner(&place).args(STATUS).run();
    project.settings("[branch \"b\x1b\"]\n mergeOptions =\n");
    status().unwrap();
    project.settings("[branch \"b\x1b\"]\n mergeOptions\n");
    let refusal = status().unwrap_err();
    assert_eq!(refusal.kind, RefusalKind::UnsupportedProject);
    let named = "`branch.b\\x1b.mergeoptions` has no value";
    assert!(refusal.message.contains(named), "{refusal}");
    assert!(refusal.hint.unwrap().contains("--show-origin"));
}

#[test]
fn a_caller_cannot_switch_a_protection_off() {
    let (_folder, project) = harmless();
    let place = place_of(&project.owner).unwrap();
    let monitor = project.script("monitor", "printf 'token\\0/\\0'");
    let git = SafeGit::owner(&place).args(STATUS);
    let git = git.setting("core.fsmonitor", monitor.to_str().unwrap());
    git.read().unwrap();
    assert!(!project.did_run("monitor"));
    let setting = format!("core.fsmonitor={monitor}");
    project.must(&project.owner, &["-c", &setting, "status"]);
    assert!(project.did_run("monitor"));

    // Also one that only the search finds by its name.
    let tip = project.head(&project.agent);
    let agent = project.agent.to_str().unwrap();
    let fetch = SafeGit::owner_fetch(&place).args(["fetch", agent, &tip]);
    fetch.read().unwrap();
    let merge = SafeGit::owner(&place).args(["merge", "--ff-only", &tip]);
    let merge = merge.setting("branch.main.mergeOptions", "-s ours");
    merge.read().unwrap();
    assert_eq!(project.head(&project.owner), tip);
}

#[test]
fn the_environment_of_the_caller_does_not_reach_git() {
    let _markers = home_markers();
    let (_folder, project) = harmless();
    let marker = home().join("monitor-ran");
    let place = place_of(&project.owner).unwrap();
    SafeGit::owner(&place).args(STATUS).read().unwrap();
    assert!(!marker.exists());

    let mut plain = project.plain(&project.owner);
    plain.env(PARAMETERS, std::env::var_os(PARAMETERS).unwrap());
    // Control: it even wins over a setting that is passed like those of the safe command.
    plain.envs([
        ("GIT_CONFIG_COUNT", "1"),
        ("GIT_CONFIG_KEY_0", "core.fsmonitor"),
        ("GIT_CONFIG_VALUE_0", "false"),
    ]);
    run(plain.arg("status"));
    assert!(marker.exists());
    fs::remove_file(marker).unwrap();
}

#[test]
fn a_merge_does_not_put_edits_back() {
    let (_folder, project) = harmless();
    project.arm("merge-driver");
    project.settings("[merge]\n autostash = true\n");
    let tip = project.head(&project.agent);
    let place = place_of(&project.owner).unwrap();
    let agent = project.agent.to_str().unwrap();
    let fetch = SafeGit::owner_fetch(&place).args(["fetch", agent, &tip]);
    fetch.read().unwrap();
    project.write("data.plain", "an edit\n");
    let merge = ["merge", "--ff-only", &tip];
    let output = SafeGit::owner(&place).args(merge).run().unwrap();
    assert_ne!(output.status_code, 0);
    assert!(project.ran().is_empty(), "{:?}", project.ran());
    let edit = fs::read_to_string(project.owner.join("data.plain")).unwrap();
    assert_eq!(edit, "an edit\n");
    // Control: plain Git stores the edit, and merges it back with the program.
    run(project.plain(&project.owner).args(merge));
    assert!(project.did_run("merge-driver"), "{:?}", project.ran());
}

/// In a repository of Sandyard there should be no such setting. This is a second lock.
#[test]
fn hooks_and_the_file_monitor_are_off_in_an_own_repository() {
    let (_folder, project) = harmless();
    project.arm("hook-folder");
    project.arm("file-monitor");
    let git_dir = project.owner.join(".git");
    project.settings(&format!(
        "[core]\n worktree = {}\n",
        project.owner.display()
    ));
    for (args, trap) in [
        (&["update-ref", "refs/heads/x", "HEAD"][..], "hook-folder"),
        (&["status", "--ignore-submodules=all"], "file-monitor"),
    ] {
        SafeGit::own(&git_dir).args(args).read().unwrap();
        assert!(project.ran().is_empty(), "{trap}: {:?}", project.ran());
        project.must(&project.owner, &["update-ref", "-d", "refs/heads/x"]);
        project.must(&project.owner, args);
        assert!(project.did_run(trap), "{trap}");
        project.clear();
    }
}

/// Git fetches for a submodule too when the new commits use another version of it.
#[test]
fn a_fetch_does_not_go_into_a_submodule() {
    for plain in [false, true] {
        let (_folder, project) = harmless();
        let run_by_git = project.script("upload-pack", "exec git-upload-pack \"$@\"");
        let agent = project.agent.to_str().unwrap();
        let module =
            "[submodule \"sub\"]\n path = sub\n url = ./x\n fetchRecurseSubmodules = true\n";
        project.write(".gitmodules", module);
        project.settings("[fetch]\n recurseSubmodules = true\n");
        for (key, value) in [
            ("remote.origin.url", agent),
            ("remote.origin.uploadpack", run_by_git.to_str().unwrap()),
        ] {
            project.must(&project.owner.join("sub"), &["config", key, value]);
        }
        let entry = format!("160000,{},sub", "1".repeat(40));
        project.must(&project.agent, &["update-index", "--cacheinfo", &entry]);
        project.must(&project.agent, &["commit", "-q", "-m", "submodule"]);
        let refs = "refs/heads/main:refs/heads/new";
        let place = place_of(&project.owner).unwrap();
        if plain {
            run(project.plain(&project.owner).args(["fetch", agent, refs]));
        } else {
            let fetch = SafeGit::owner_fetch(&place).args(["fetch", agent, refs]);
            fetch.read().unwrap();
        }
        assert_eq!(project.did_run("upload-pack"), plain, "{:?}", project.ran());
    }
}

#[test]
fn a_fetch_needs_an_absolute_path() {
    let (_folder, project) = harmless();
    let agent = project.agent.to_str().unwrap();
    let run_by_git = project.script("upload-pack", "exec git-upload-pack \"$@\"");
    project.settings(&format!(
        "[remote \"origin\"]\n url = {agent}\n uploadpack = {run_by_git}\n"
    ));
    let place = place_of(&project.owner).unwrap();
    for args in [
        &["fetch"][..],
        &["fetch", "origin"],
        &["fetch", "-q", "--", "origin", agent],
        &["fetch", "origin", "--", agent],
        &["fetch", "--"],
        &["fetch", "../agent"],
        // Neither the value of an option nor a program or a second source.
        &["fetch", "-o", agent, "origin"],
        &["fetch", "--server-option", agent, "origin"],
        &["fetch", "--upload-pack=x", agent],
        &["fetch", "--multiple", agent, "origin"],
        &["fetch", "--all", agent],
        &["fetch", "-qt", agent],
    ] {
        let refusal = SafeGit::owner_fetch(&place).args(args).run().unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::InternalError, "{args:?}");
    }
    for args in [&["fetch", "-q", agent][..], &["fetch", "-q", "--", agent]] {
        SafeGit::owner_fetch(&place).args(args).read().unwrap();
    }
    assert!(project.ran().is_empty(), "{:?}", project.ran());
    project.must(&project.owner, &["fetch", "-q"]);
    assert!(project.did_run("upload-pack"));
}

#[test]
fn after_a_landing_only_rev_parse_is_harmless() {
    let (_folder, project) = harmless();
    let place = place_of(&project.owner).unwrap();
    land(&project).unwrap();
    // The landed commit has changed a settings file that the project includes.
    let git = SafeGit::owner(&place).args(["rev-parse", "--verify", "HEAD^{commit}"]);
    assert_eq!(text(&git.read().unwrap()), project.head(&project.agent));
    assert!(project.ran().is_empty(), "{:?}", project.ran());
    run(project.plain(&project.owner).arg("status"));
    assert!(project.did_run("late-monitor"));
}

/// Git begins to clean up after a fetch or a merge, also when its hook for that cannot run.
#[test]
fn git_does_not_clean_up_by_itself() {
    let (_folder, project) = harmless();
    project.arm("cleaning");
    let packs = || {
        let files = fs::read_dir(project.owner.join(".git/objects/pack")).unwrap();
        let names = files.map(|f| f.unwrap().path());
        names
            .filter(|f| f.extension() == Some(OsStr::new("pack")))
            .count()
    };
    let before = packs();
    land(&project).unwrap();
    assert_eq!(
        packs(),
        before + 1,
        "the fetched pack is added, and all others stay"
    );
    project.must(
        &project.owner,
        &["commit", "-q", "--allow-empty", "-m", "x"],
    );
    run(project
        .plain(&project.owner)
        .args(["maintenance", "run", "--auto"]));
    assert!(packs() <= before, "plain Git puts them together");
}

#[test]
fn settings_of_the_home_folder_do_not_reach_a_fetch() {
    let _markers = home_markers();
    let marker = home().join("ran");
    let (_folder, project) = harmless();
    land(&project).unwrap();
    assert!(!marker.exists());

    let target = project.root.join("plain");
    let mut plain = project.plain(&project.root);
    plain.env("GIT_CONFIG_GLOBAL", home().join(".gitconfig"));
    run(plain
        .args(["clone", "-q", "--no-local", "owner"])
        .arg(target));
    assert!(marker.exists());
    fs::remove_file(marker).unwrap();
}

#[test]
fn other_commands_are_refused() {
    let (_folder, project) = harmless();
    let place = place_of(&project.owner).unwrap();
    for git in [
        SafeGit::owner(&place).args(["log"]),
        SafeGit::owner(&place).args(["clone", "a", "b"]),
        SafeGit::owner(&place).args(["-c", "core.hooksPath=x", "status"]),
        SafeGit::owner(&place),
        SafeGit::owner_fetch(&place).args(["merge"]),
        SafeGit::clone_of(&place).args(["fetch"]),
    ] {
        let refusal = git.run().unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::InternalError);
        assert!(refusal.message.contains("does not run"), "{refusal}");
    }
    // Each with a word that is not in the list of its subcommand, in many spellings.
    for line in [
        "log -1",
        "diff-files",
        "bundle create x HEAD",
        "bundle create HEAD /x",
        "bundle verify /x",
        "bundle unbundle /x create",
        "bundle unbundle /x",
        "bundle unbundle",
        "bundle unbundle -",
        "bundle create - HEAD",
        "bundle create /x -",
        "bundle create --all /x",
        "bundle create --progress /x HEAD",
        "cat-file --textconv HEAD:kept.txt",
        "cat-file --te HEAD:kept.txt",
        "cat-file -p HEAD",
        "cat-file --batch",
        "check-attr --all data.clean",
        "for-each-ref --contains=HEAD",
        "for-each-ref --contains=0123456789abcdef0123456789abcdef0123456",
        "for-each-ref --contains 0123456789abcdef0123456789abcdef01234567",
        "for-each-ref --format=%(contents)",
        "for-each-ref --sort=refname",
        "rev-list --contains=0123456789abcdef0123456789abcdef01234567",
        "index-pack /x",
        "index-pack --stdin /x",
        "index-pack --stdin -- /x",
        "index-pack --fix-thin --stdin",
        "index-pack",
        "pack-objects /x",
        "pack-objects --stdout /x",
        "pack-objects --stdout -- /x",
        "pack-objects --all --stdout",
        "pack-objects -q --revs",
        "hash-object --stdin --path=data.clean -w",
        "hash-object --stdin --path=data.clean -- data.clean",
        "hash-object --path=data.clean data.clean",
        "config -e",
        "config --edit",
        "config edit",
        "config user.name X",
        "config --unset user.name",
        "config set user.name X -- --get",
        "config --get --edit user.name",
        "config --file --get -e",
        "diff-index HEAD",
        "diff-index HEAD -- --cached",
        "diff-index --cached -p HEAD",
        "diff-index --cached --ignore-submodules=all HEAD",
        "diff-index --cached --submodule=diff HEAD",
        "diff-tree -p HEAD~1 HEAD",
        "diff-tree -rz HEAD~1 HEAD",
        "diff-tree --ext-diff HEAD~1 HEAD",
        "diff-tree --submodule=diff HEAD~1 HEAD",
        "grep -O one",
        "grep --textc one",
        "grep -e -- --textconv -- data.plain",
        "ls-files --refresh",
        "ls-files --recurse-submodules",
        "ls-tree -l HEAD",
        "merge HEAD",
        "merge --no-ff HEAD",
        "merge HEAD -- --ff-only",
        "merge -m --ff-only -m -- other",
        "merge --ff-only -s ours other",
        "merge --ff-only -qsours other",
        "merge --ff-only --strategy=subtree other",
        "merge --ff-only --strat=ours other",
        "merge --ff-only --squash other",
        "merge --ff-only --no-ff other",
        "rev-list --objects --missing=print HEAD",
        "rev-list --objects-edge HEAD",
        "rev-list --filter=blob:none --objects HEAD",
        "rev-list --format=%G? HEAD",
        "rev-list --max-count 1 HEAD",
        "rev-parse --sq HEAD",
        "status -v",
        "status --untracked-files=no",
        "symbolic-ref -d HEAD",
    ] {
        let refusal = SafeGit::owner(&place).args(line.split(' ')).run();
        let refusal = refusal.err().unwrap_or_else(|| panic!("{line}"));
        assert_eq!(refusal.kind, RefusalKind::InternalError, "{line}");
    }
    // After `--` it is a path, whatever it looks like.
    let path = SafeGit::owner(&place).args(["ls-tree", "HEAD", "--", "--textconv"]);
    path.read().unwrap();
}

// ------------------------------------------------------------------ the same place

/// Lets Git say what it finds in the recorded project.
fn top(place: &RecordedPlace) -> SandyardResult<Vec<u8>> {
    SafeGit::owner(place).args(["rev-parse", "HEAD"]).read()
}

#[test]
fn another_folder_is_refused() {
    type Change = fn(&TrapProject, &RecordedPlace);
    let cases: [(&str, bool, Change); 5] = [
        ("core.worktree", false, |p, _| {
            p.settings("[core]\n worktree = ../../agent\n")
        }),
        ("config.worktree", true, |p, place| {
            p.settings("[extensions]\n worktreeConfig = true\n");
            let line = format!("[core]\n worktree = {}\n", p.agent.display());
            fs::write(place.git_dir.join("config.worktree"), line).unwrap();
        }),
        (".git becomes a file", false, |p, place| {
            fs::rename(&place.git_dir, p.root.join("old")).unwrap();
            let line = format!("gitdir: {}/.git\n", p.agent.display());
            fs::write(&place.git_dir, line).unwrap();
        }),
        (".git becomes a link", false, |p, place| {
            fs::rename(&place.git_dir, p.root.join("old")).unwrap();
            std::os::unix::fs::symlink(p.agent.join(".git"), &place.git_dir).unwrap();
        }),
        ("commondir", true, |p, place| {
            let line = format!("{}/.git\n", p.agent.display());
            fs::write(place.git_dir.join("commondir"), line).unwrap();
        }),
    ];
    for (name, linked, change) in cases {
        let (_folder, project) = harmless();
        let mut worktree = project.owner.clone();
        if linked {
            project.must(
                &project.owner,
                &["worktree", "add", "-q", "../linked", "other"],
            );
            worktree = project.root.join("linked");
        }
        let place = place_of(&worktree).unwrap();
        top(&place).unwrap_or_else(|e| panic!("{name}: {e}"));

        change(&project, &place);
        let refusal = top(&place).unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::UnsafeFolder, "{name}: {refusal}");
        let agent = project.agent.to_str().unwrap();
        assert!(refusal.message.contains(agent), "{name}: {refusal}");
        // Control: plain Git follows.
        let question = [
            "rev-parse",
            "--path-format=absolute",
            "--show-toplevel",
            "--git-common-dir",
        ];
        assert!(project.must(&worktree, &question).contains(agent), "{name}");
    }
}

#[test]
fn a_project_in_the_wrong_place_is_refused_at_the_beginning() {
    let (_folder, project) = harmless();
    project.settings("[core]\n worktree = ../../agent\n");
    let refusal = place_of(&project.owner).unwrap_err();
    assert_eq!(refusal.kind, RefusalKind::UnsafeFolder);
    assert!(refusal.hint.unwrap().contains("core.worktree"));

    let (_folder, project) = harmless();
    project.settings("[core]\n bare = true\n");
    let refusal = place_of(&project.owner).unwrap_err();
    assert_eq!(refusal.kind, RefusalKind::GitFailed);
    assert!(refusal.message.contains("work tree"), "{refusal}");

    let mut foreign = identify_project(&project.agent).unwrap();
    foreign.worktree_root = "/usr".into();
    let refusal = record_place(&foreign).unwrap_err();
    assert_eq!(refusal.kind, RefusalKind::UnsupportedProject);
    assert!(refusal.message.contains("another user"), "{refusal}");
}

#[test]
fn one_object_used_twice_asks_again() {
    let (_folder, project) = harmless();
    let place = place_of(&project.owner).unwrap();
    let git = SafeGit::owner(&place).args(STATUS);
    git.read().unwrap();

    // A filter that did not exist the first time.
    project.arm("filter-clean");
    project.write("data.clean", "two\n");
    git.read().unwrap();
    assert!(project.ran().is_empty(), "{:?}", project.ran());
    project.must(&project.owner, &["status"]);
    assert!(project.did_run("filter-clean"));

    project.settings("[core]\n worktree = ../../agent\n");
    assert_eq!(git.run().unwrap_err().kind, RefusalKind::UnsafeFolder);
}

#[test]
fn files_that_look_like_a_repository_are_not_believed() {
    let (_folder, project) = harmless();
    let place = place_of(&project.owner).unwrap();
    // The project loses its `.git`, and its own files are a bare repository with a trap.
    fs::rename(project.owner.join(".git"), project.root.join("old")).unwrap();
    for name in ["HEAD", "config", "objects", "refs"] {
        let (from, to) = (
            project.agent.join(".git").join(name),
            project.owner.join(name),
        );
        fs::rename(from, to).unwrap();
    }
    let refusal = top(&place).unwrap_err();
    assert!(refusal.message.contains("safe.bareRepository"), "{refusal}");
    let found = project.must(&project.owner, &["rev-parse", "--absolute-git-dir"]);
    assert_eq!(found, project.owner.to_str().unwrap());
}

// ------------------------------------------------------------------ what Git compares and reads

#[test]
fn settings_cannot_hide_an_edit() {
    let same_size_and_time = |p: &TrapProject| {
        let file = p.owner.join("kept.txt");
        let time = fs::metadata(&file).unwrap().modified().unwrap();
        fs::write(&file, "ONE\n").unwrap();
        File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(time)
            .unwrap();
    };
    let executable = |p: &TrapProject| {
        let file = p.owner.join("kept.txt");
        fs::set_permissions(file, Permissions::from_mode(0o755)).unwrap();
    };
    type Edit<'a> = &'a dyn Fn(&TrapProject);
    let cases: [(&str, Edit); 3] = [
        ("checkStat = minimal", &same_size_and_time),
        ("trustctime = false", &same_size_and_time),
        ("fileMode = false", &executable),
    ];
    for (setting, edit) in cases {
        let (_folder, project) = harmless();
        // Git compares the content of files that are as new as its list, so make them older.
        let old = std::time::SystemTime::now() - Duration::from_secs(1000);
        let file = File::options()
            .write(true)
            .open(project.owner.join("kept.txt"))
            .unwrap();
        file.set_modified(old).unwrap();
        project.must(&project.owner, &["status"]);
        // It compares the other times in whole seconds.
        std::thread::sleep(Duration::from_millis(1100));

        project.settings(&format!("[core]\n {setting}\n"));
        edit(&project);
        let place = place_of(&project.owner).unwrap();
        let found = SafeGit::owner(&place).args(STATUS).read().unwrap();
        assert!(text(&found).contains(" M kept.txt"), "{setting}");
        let plain = project.must(
            &project.owner,
            &["--no-optional-locks", "status", "--porcelain"],
        );
        assert!(!plain.contains("kept.txt"), "{setting}: {plain}");
        // What Sandyard asks when it wants to know what the owner's Git says.
        let found = SafeGit::owner(&place).as_the_owner_compares().args(STATUS);
        let found = text(&found.read().unwrap());
        assert!(!found.contains("kept.txt"), "{setting}: {found}");
    }
    // No other command may overlook something.
    let (_folder, project) = harmless();
    let place = place_of(&project.owner).unwrap();
    let merge = ["merge", "--ff-only", "main"];
    SafeGit::owner(&place).args(merge).read().unwrap();
    let merge = SafeGit::owner(&place).as_the_owner_compares().args(merge);
    let refused = merge.read().unwrap_err();
    assert!(
        refused.message.contains("does not run `git merge`"),
        "{refused:?}"
    );
}

#[test]
fn every_number_shows_its_own_object() {
    let (_folder, project) = harmless();
    let git = |args: &[&str]| project.must(&project.owner, args);
    let tree = ["rev-parse", "HEAD^{tree}"];
    let place = place_of(&project.owner).unwrap();
    let real = git(&tree);
    let ask = || text(&SafeGit::owner(&place).args(tree).read().unwrap());

    git(&["replace", "main", "other"]);
    assert_ne!(git(&tree), real);
    assert_eq!(ask(), real);
    git(&["replace", "-d", "main"]);

    // A file that gives a commit other parents, here none at all.
    let count = ["rev-list", "--count", "HEAD"];
    let safe_count = || text(&SafeGit::owner(&place).args(count).read().unwrap());
    let all = safe_count();
    let grafts = project.owner.join(".git/info/grafts");
    fs::create_dir_all(grafts.parent().unwrap()).unwrap();
    fs::write(&grafts, format!("{}\n", git(&["rev-parse", "HEAD"]).trim())).unwrap();
    assert_eq!(git(&count).trim(), "1");
    assert_ne!(all.trim(), "1");
    assert_eq!(safe_count(), all);
    fs::remove_file(&grafts).unwrap();

    // A list of commits that says something else than the commits: the last one has no parent.
    git(&["commit-graph", "write", "--reachable"]);
    let number = |i: usize| u8::from_str_radix(&real[i..i + 2], 16).unwrap();
    let bytes: Vec<u8> = (0..40).step_by(2).map(number).collect();
    let file = project.owner.join(".git/objects/info/commit-graph");
    let mut content = fs::read(&file).unwrap();
    let parent = content.windows(20).position(|w| w == bytes).unwrap() + 20;
    content[parent..parent + 4].copy_from_slice(&0x7000_0000_u32.to_be_bytes());
    fs::remove_file(&file).unwrap();
    fs::write(&file, content).unwrap();
    let forged = git(&count);
    println!("plain Git {:?} counts {forged}", git_version());
    if git_version() != (2, 43) {
        assert_eq!(forged, "1");
    }
    assert_eq!(
        text(&SafeGit::owner(&place).args(count).read().unwrap()),
        "2"
    );
}

// ------------------------------------------------------------------ limits, input and errors

/// A command that is a shell script, with Git as its parent.
fn script(folder: &Path, line: &str) -> SafeGit<'static> {
    let repo: &'static Path = folder.join("script.git").leak();
    SafeGit::own(repo).args(["script"]).setting(
        "alias.script",
        format!("!cd '{}'; {line}", folder.display()),
    )
}

fn gone(pid_file: &Path) -> bool {
    let pid = fs::read_to_string(pid_file).unwrap();
    let process = Path::new("/proc").join(pid.trim());
    let end = Instant::now() + Duration::from_secs(5);
    while process.exists() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    !process.exists()
}

#[test]
fn a_hanging_git_ends_with_everything_it_started() {
    home();
    let folder = tempfile::tempdir().unwrap();
    let line = "trap '' TERM; sleep 60 & echo $! > pid; sleep 60; sleep 60";
    let start = Instant::now();
    let git = script(folder.path(), line).time_limit(Duration::from_secs(1));
    let refusal = git.run().unwrap_err();
    assert!(
        refusal.message.contains("time limit of 1 seconds"),
        "{refusal}"
    );
    assert!(start.elapsed() < Duration::from_secs(20));
    assert!(gone(&folder.path().join("pid")));

    // `timeout` counts in whole seconds. Its status must not pass for an answer of Git.
    let git = script(folder.path(), "sleep 60").time_limit(Duration::from_millis(1500));
    let refusal = git.run().unwrap_err();
    assert!(refusal.message.contains("time limit"), "{refusal}");
}

/// The questions about the settings and the folder have the same limit as the command after them. Nothing
/// but `timeout` watches it here, as when this program was stopped with Ctrl-Z.
#[test]
fn settings_that_never_come_end_with_the_time_limit() {
    let (_folder, project) = harmless();
    let place = place_of(&project.owner).unwrap();
    top(&place).unwrap();
    let pipe = project.root.join("settings");
    let name = std::ffi::CString::new(pipe.to_str().unwrap()).unwrap();
    // SAFETY: the name is a live string that ends with a zero.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    project.settings(&format!("[include]\n path = {}\n", pipe.display()));

    let start = Instant::now();
    let git = SafeGit::owner(&place).args(["rev-parse", "HEAD"]);
    let refusal = git.time_limit(Duration::from_secs(1)).run().unwrap_err();
    assert!(
        refusal.message.contains("time limit of 1 seconds"),
        "{refusal}"
    );
    assert!(start.elapsed() < Duration::from_secs(20));
}

/// The parent of `pid`, from `/proc/<pid>/stat`.
fn parent_of(pid: u32) -> u32 {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let rest = stat.rsplit_once(')').unwrap().1;
    rest.split_whitespace().nth(1).unwrap().parse().unwrap()
}

/// The child of this test that is an ancestor of `pid`.
fn timeout_of(pid: u32) -> u32 {
    let me = std::process::id();
    let mut current = pid;
    loop {
        let parent = parent_of(current);
        if parent == me {
            return current;
        }
        assert!(parent > 1, "no timeout above {pid}");
        current = parent;
    }
}

/// The shell creates `pid` and then writes into it, so a reader can see the file while it is
/// empty. Wait until the content is a number, then send SIGTERM to the timeout above that process.
fn watch_timeout(pid_file: PathBuf) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let end = Instant::now() + Duration::from_secs(5);
        let leaf = loop {
            if let Ok(text) = fs::read_to_string(&pid_file)
                && text.ends_with('\n')
                && let Ok(pid) = text.trim().parse::<u32>()
            {
                break pid;
            }
            assert!(Instant::now() < end, "no pid in {}", pid_file.display());
            std::thread::sleep(Duration::from_millis(20));
        };
        let timeout = timeout_of(leaf);
        assert!(
            Command::new("/usr/bin/kill")
                .args(["-TERM", &timeout.to_string()])
                .status()
                .unwrap()
                .success()
        );
    })
}

#[test]
fn a_signal_from_outside_is_not_an_answer_of_git() {
    home();
    let folder = tempfile::tempdir().unwrap();
    let pid_file = folder.path().join("pid");
    let line = format!("echo $$ > '{}'; exec sleep 60", pid_file.display());
    let git = script(folder.path(), &line).time_limit(Duration::from_secs(30));
    let killer = watch_timeout(pid_file.clone());
    let refusal = git.run().unwrap_err();
    killer.join().unwrap();
    assert!(
        refusal.message.contains("did not end by itself"),
        "{refusal}"
    );
    assert!(
        refusal.message.contains("124")
            || refusal.message.contains("137")
            || refusal.message.contains("signal"),
        "{refusal}"
    );
    assert!(!refusal.message.contains("time limit"), "{refusal}");
    assert!(gone(&pid_file));

    let folder = tempfile::tempdir().unwrap();
    let pid_file = folder.path().join("pid");
    let line = format!("echo $$ > '{}'; exec sleep 60", pid_file.display());
    let git = script(folder.path(), &line).time_limit(Duration::from_secs(30));
    let killer = watch_timeout(pid_file.clone());
    let refusal = git
        .stream(|pipe| {
            let mut text = Vec::new();
            pipe.read_to_end(&mut text).unwrap();
            Ok(())
        })
        .unwrap_err();
    killer.join().unwrap();
    assert!(
        refusal.message.contains("did not end by itself"),
        "{refusal}"
    );
    assert!(!refusal.message.contains("time limit"), "{refusal}");
    assert!(gone(&pid_file));
}

#[test]
fn what_git_leaves_behind_ends_too() {
    home();
    let folder = tempfile::tempdir().unwrap();
    let start = Instant::now();
    // It keeps the output open, and nobody waits for it.
    let output = script(folder.path(), "sleep 60 & echo $! > pid; echo done")
        .read()
        .unwrap();
    assert_eq!(output, b"done\n");
    assert!(start.elapsed() < Duration::from_secs(20));
    assert!(gone(&folder.path().join("pid")));
}

#[test]
fn too_much_output_is_refused() {
    home();
    let folder = tempfile::tempdir().unwrap();
    for line in ["yes", "yes >&2", "head -c 2000 /dev/zero"] {
        let refusal = script(folder.path(), line)
            .max_output(1000)
            .run()
            .unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::GitFailed);
        assert!(
            refusal.message.contains("limit of 1000 bytes"),
            "{line}: {refusal}"
        );
    }
    let just_enough = script(folder.path(), "head -c 1000 /dev/zero").max_output(1000);
    assert_eq!(just_enough.read().unwrap().len(), 1000);
}

#[test]
fn input_and_odd_errors() {
    let (_folder, project) = harmless();
    let place = place_of(&project.owner).unwrap();
    let git = || SafeGit::owner(&place).args(["cat-file", "--batch=%(objectname)"]);
    let blob = project.must(&project.owner, &["rev-parse", "HEAD:kept.txt"]);
    let one = format!("{blob}\none\n\n");
    let bytes = Input::Bytes(b"HEAD:kept.txt\nHEAD:kept.txt\n".to_vec());
    assert_eq!(git().input(bytes).read().unwrap(), one.repeat(2).as_bytes());
    assert_eq!(git().read().unwrap(), b"");
    // An open file continues where the caller has stopped to read.
    project.write("list", "not this\nHEAD:kept.txt\n");
    let mut file = File::open(project.owner.join("list")).unwrap();
    file.seek(SeekFrom::Start(9)).unwrap();
    let found = git().input(Input::File(file)).read().unwrap();
    assert_eq!(found, one.as_bytes());

    let refusal = SafeGit::owner(&place)
        .args(["ls-tree", "a\x1b[2J\nb"])
        .read()
        .unwrap_err();
    assert_eq!(refusal.kind, RefusalKind::GitFailed);
    assert!(
        refusal
            .message
            .contains("`git ls-tree` ended with status 128"),
        "{refusal}"
    );
    assert!(
        refusal.message.contains(r"a\x1b[2J\nb") || refusal.message.contains("a?[2J"),
        "{refusal}"
    );
    assert!(!refusal.message.contains(['\n', '\x1b']));
}

#[test]
fn the_probe_passes_here_and_leaves_nothing() {
    home();
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let runtime = dir.path().join("sandyard");
    let report = probe(&runtime);
    assert!(report.is_passed(), "{report:?}");
    assert_eq!(fs::read_dir(&runtime).unwrap().count(), 0);
}

// ------------------------------------------------------------------ one way in

/// Whether a line of Rust has a text that can start Git: the program, one of its parts such as
/// `git-upload-pack`, or a shell line with it. A command that a message shows to the owner stands
/// in backticks, and is not found.
///
/// This finds accidents and not bad intentions: a name in pieces or from a file is not found.
fn starts_git(line: &str) -> bool {
    !line.trim_start().starts_with("//")
        && line.split('"').skip(1).step_by(2).any(|text| {
            let mut words = text.split([' ', ';', '&', '|', '(']);
            words.any(|word| {
                let name = word.rsplit('/').next().unwrap_or(word);
                let program = ["git", "git-upload-pack", "git-receive-pack"].contains(&name);
                program || word.contains("git-core")
            })
        })
}

#[test]
fn only_the_safe_command_starts_git() {
    for bad in [
        r#"Command::new("git")"#,
        r#"let program = "/usr/bin/git";"#,
        r#"    .args(["-c", "cd x && git status"])"#,
        r#"Command::new("git-upload-pack")"#,
        r#"let folder = Path::new("/usr/lib/git-core");"#,
        r#"Command::new("/usr/libexec/git-core/git-receive-pack")"#,
    ] {
        assert!(starts_git(bad), "{bad}");
    }
    for good in [
        r#""Make one with `git switch --no-overwrite-ignore -c NAME`.""#,
        r#"join(".git")"#,
        r#"// Command::new("git")"#,
        r#"git_entry(&dir, "HEAD")"#,
    ] {
        assert!(!starts_git(good), "{good}");
    }

    // The name of a probe, which is shown and never started.
    let known = [
        ("types.rs", r#"Self::Git => "git","#),
        // The names of Git's services over HTTP, which the Git route of a yard passes on to
        // GitHub. It starts no program.
        (
            "guard.rs",
            r#"const UPLOAD_PACK: &str = "git-upload-pack";"#,
        ),
        (
            "guard.rs",
            r#"const RECEIVE_PACK: &str = "git-receive-pack";"#,
        ),
        // The name of a folder in the yard that the wall closes. It starts no program.
        (
            "wall.rs",
            r#"const HOME_DIRS: [&str; 2] = [".config/git", ".config/fish"];"#,
        ),
        // What the owner can copy from a message for the agent.
        (
            "update.rs",
            r#"let restore = format!("git --literal-pathspecs restore --staged --source={branch}");"#,
        ),
        (
            "update.rs",
            r#""git --literal-pathspecs rm -q --cached --ignore-unmatch","#,
        ),
        (
            "update.rs",
            r#""\n  git {list} {base} {branch} -- {} | {command} --pathspec-from-file=- \"#,
        ),
        // The start of every command that the owner can copy for the own project, see `git_here`.
        ("printed.rs", r#"format!("git {there}{words}")"#),
        // What the owner can copy for the own project.
        (
            "work.rs",
            r#"let command = format!("git branch taken-back-{short} {last}");"#,
        ),
        // What the owner can copy from the log. It stands without backticks, because a shell
        // would run what stands in them.
        (
            "log.rs",
            r#"" GitHub gave no answer that says it. To look: git ls-remote \"#,
        ),
    ];
    // The only other start of Git. `sandyard prove` has to show that an ordinary Git runs a planted
    // program, because `SafeGit` stops exactly that. It starts only in folders that `prove` has made.
    let ordinary = (
        "src/prove/attempts_life.rs",
        r#"let mut git = Command::new("/usr/bin/git");"#,
    );
    let mut ordinary_starts = 0;
    let (mut folders, mut files) = (vec![PathBuf::from("src")], 0);
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                folders.push(path);
                continue;
            }
            files += 1;
            if path == Path::new("src/safe_git.rs") {
                continue;
            }
            for (number, line) in fs::read_to_string(&path).unwrap().lines().enumerate() {
                let mut known = known
                    .iter()
                    .any(|(file, text)| path.ends_with(file) && line.trim() == *text);
                if path == Path::new(ordinary.0) && line.trim() == ordinary.1 {
                    ordinary_starts += 1;
                    // The same line once more would be another start.
                    known = ordinary_starts == 1;
                }
                assert!(
                    known || !starts_git(line),
                    "{}:{}: Git may only start in src/safe_git.rs. If this is only a message for \
                     the owner, put the command in backticks.\n{line}",
                    path.display(),
                    number + 1
                );
            }
        }
    }
    assert!(files > 30, "only {files} files found");
    assert!(
        Command::new("/usr/bin/git")
            .arg("version")
            .status()
            .unwrap()
            .success()
    );
}

// ------------------------------------------------------------------ owner bundle producer

mod owner_bundle {
    use super::*;
    use sandyard::folders::ensure_private_dir;
    use sandyard::sync::{
        DELIVERY_REF_PREFIX, MAX_OFFER_BUNDLE_BYTES, MAX_SHALLOW_BOUNDARY, OfferRequest,
        OfferRewrite, prepare_owner_offer,
    };
    use sandyard::types::{CopyMetadata, ProjectIdentity, Review, YardId};
    use sandyard::yards::{read_copy_metadata, write_copy_metadata};
    use sha2::{Digest, Sha256};
    use std::cell::Cell;
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::process::Stdio;
    use std::sync::{Mutex, MutexGuard, mpsc};

    /// `prepare_owner_offer` enforces one active sync per process via `try_lock`, so parallel test
    /// threads in this binary take this test lock unless testing concurrent `SyncBusy` rejection.
    static SERIAL: Mutex<()> = Mutex::new(());

    fn serial() -> MutexGuard<'static, ()> {
        SERIAL.lock().unwrap_or_else(|e| e.into_inner())
    }

    struct OfferHarness {
        _tmp: tempfile::TempDir,
        project: TrapProject,
        running_project: ProjectIdentity,
        meta_file: PathBuf,
        scratch_dir: PathBuf,
    }

    impl OfferHarness {
        fn new_trapped() -> Self {
            home();
            let mut folders = std::iter::repeat_with(|| {
                tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap()
            });
            let tmp = folders
                .find(|f| !f.path().to_str().unwrap().contains("OK"))
                .unwrap();
            let repo_root = tmp.path().join("project");
            fs::create_dir_all(&repo_root).unwrap();
            let project = TrapProject::new(&repo_root);
            Self::build(tmp, project)
        }

        fn new_harmless() -> Self {
            home();
            let mut folders = std::iter::repeat_with(|| {
                tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap()
            });
            let tmp = folders
                .find(|f| !f.path().to_str().unwrap().contains("OK"))
                .unwrap();
            let repo_root = tmp.path().join("project");
            fs::create_dir_all(&repo_root).unwrap();
            let project = TrapProject::harmless(&repo_root);
            Self::build(tmp, project)
        }

        fn build(tmp: tempfile::TempDir, project: TrapProject) -> Self {
            let state_dir = tmp.path().join("state");
            ensure_private_dir(&state_dir).unwrap();
            let scratch_dir = tmp.path().join("scratch");
            ensure_private_dir(&scratch_dir).unwrap();
            let meta_file = state_dir.join("copy.json");

            let running_project = identify_project(&project.owner).unwrap();
            let place = record_place(&running_project).unwrap();
            let base_commit = project.head(&project.owner);
            let meta = CopyMetadata {
                offers: Vec::new(),
                review: Some(Review {
                    copy: YardId::new("dev").unwrap(),
                    base: base_commit.clone(),
                    tip: "9".repeat(40),
                }),
                branch: "main".into(),
                base_commit: base_commit.clone(),
                place,
                reviewed_commit: Some("9".repeat(40)),
                reviewed_base: Some(base_commit),
                reviewed_branch: Some("main".into()),
                places_left_behind: 0,
                landing_started: None,
                landing_unsure: None,
                landed: None,
                given: vec!["8".repeat(40)],
                taken_over: Vec::new(),
                told: Vec::new(),
                finished_review: None,
                uncommitted_excluded: Vec::new(),
                secret_warnings: Vec::new(),
                has_submodules: true,
                has_git_lfs: false,
                neutral_author: false,
                last_run: None,
                last_landing: None,
            };
            write_copy_metadata(&meta_file, &meta).unwrap();
            project.clear();
            Self {
                _tmp: tmp,
                project,
                running_project,
                meta_file,
                scratch_dir,
            }
        }

        fn request<'a>(&'a self, requested: &'a ProjectIdentity) -> OfferRequest<'a> {
            OfferRequest {
                running_project: &self.running_project,
                requested_project: requested,
                requested_branch: Some("main"),
                copy_meta_file: &self.meta_file,
                scratch_dir: &self.scratch_dir,
                disk_path: &self.scratch_dir,
                disk_reserve_bytes: 1024,
                max_bundle_bytes: MAX_OFFER_BUNDLE_BYTES,
            }
        }

        fn meta(&self) -> CopyMetadata {
            read_copy_metadata(&self.meta_file).unwrap()
        }
    }

    /// Recursively snapshots every file and symlink below `dir` for exact host-unchanged checks.
    fn snapshot_tree(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut out = BTreeMap::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(current) = stack.pop() {
            for entry in fs::read_dir(&current).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                let rel = path.strip_prefix(dir).unwrap().to_path_buf();
                let meta = fs::symlink_metadata(&path).unwrap();
                if meta.file_type().is_symlink() {
                    let target = fs::read_link(&path).unwrap();
                    out.insert(
                        rel,
                        [b"link:", target.as_os_str().as_encoded_bytes()].concat(),
                    );
                } else if meta.is_dir() {
                    stack.push(path);
                } else {
                    out.insert(rel, fs::read(&path).unwrap());
                }
            }
        }
        out
    }

    fn drain_stream(offer: &mut sandyard::sync::PreparedOffer, chunk_size: usize) -> Vec<u8> {
        let expected = offer.identity().bundle_bytes();
        let mut bytes = Vec::new();
        let mut buf = vec![0u8; chunk_size];
        loop {
            let n = offer.stream_mut().read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            bytes.extend_from_slice(&buf[..n]);
        }
        assert_eq!(bytes.len() as u64, expected);
        bytes
    }

    fn unpack_into_fresh_bare_repo(project: &TrapProject, bundle_bytes: &[u8]) -> PathBuf {
        let repo = project.root.join(format!(
            "unpacked-{}.git",
            Sha256::digest(bundle_bytes)
                .iter()
                .take(6)
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        ));
        let bundle_file = repo.with_extension("bundle");
        fs::write(&bundle_file, bundle_bytes).unwrap();
        project.must(
            &project.root,
            &["init", "-q", "--bare", repo.to_str().unwrap()],
        );
        project.must(
            &repo,
            &["bundle", "unbundle", bundle_file.to_str().unwrap()],
        );
        fs::remove_file(&bundle_file).unwrap();
        repo
    }

    /// Dumps every single object stored anywhere in `repo` (including any unreachable object in a
    /// pack) via `git cat-file --batch-all-objects --batch`.
    fn dump_all_packed_objects(project: &TrapProject, repo: &Path) -> (usize, Vec<u8>) {
        let count_out = run(project.plain(repo).args([
            "cat-file",
            "--batch-all-objects",
            "--batch-check=%(objectname)",
        ]));
        assert!(count_out.status.success());
        let count = count_out
            .stdout
            .split(|&b| b == b'\n')
            .filter(|l| !l.is_empty())
            .count();

        let dump = run(project
            .plain(repo)
            .args(["cat-file", "--batch-all-objects", "--batch"]));
        assert!(dump.status.success());
        (count, dump.stdout)
    }

    fn hex_to_20(oid: &str) -> [u8; 20] {
        let mut raw = [0u8; 20];
        for (slot, pair) in raw.iter_mut().zip(oid.as_bytes().as_chunks::<2>().0) {
            *slot = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
        }
        raw
    }

    #[test]
    fn exports_only_pinned_branch_and_leaves_dirty_trapped_host_untouched() {
        let _serial = serial();
        let harness = OfferHarness::new_trapped();
        let owner = &harness.project.owner;
        let initial_base = harness.meta().base_commit;

        // Commit new host work on `main`.
        harness.project.write("synced.txt", "committed-on-main\n");
        harness.project.commit(owner, "host advance on main");
        let expected_tip = harness.project.head(owner);
        assert_ne!(expected_tip, initial_base);

        // Create unrelated branches, tags, notes, remote refs, custom refs, and a stash, each
        // carrying a distinct secret marker that must never enter the single-branch bundle.
        harness
            .project
            .must(owner, &["checkout", "-q", "-b", "secret-branch"]);
        harness
            .project
            .write("branch_secret.txt", "UNRELATED_BRANCH_MARKER\n");
        harness.project.commit(owner, "secret branch commit");
        let secret_branch_oid = harness.project.head(owner);

        harness.project.must(owner, &["checkout", "-q", "other"]);
        harness
            .project
            .write("tag_secret.txt", "TAG_SECRET_MARKER\n");
        harness.project.commit(owner, "tagged commit");
        harness.project.must(owner, &["tag", "v1-light"]);
        harness.project.must(
            owner,
            &["tag", "-a", "-m", "ANNOTATED_TAG_MARKER", "v2-ann"],
        );
        let other_oid = harness.project.head(owner);
        harness.project.must(
            owner,
            &["update-ref", "refs/remotes/origin/upstream", &other_oid],
        );
        harness.project.must(
            owner,
            &["update-ref", "refs/custom/hidden", &secret_branch_oid],
        );
        harness.project.must(owner, &["checkout", "-q", "main"]);
        harness.project.must(
            owner,
            &["notes", "add", "-m", "NOTES_SECRET_MARKER", &other_oid],
        );

        // Stash a marked change, then dirty the host worktree and index in every form.
        harness.project.write("kept.txt", "STASH_SECRET_MARKER\n");
        harness
            .project
            .must(owner, &["stash", "push", "-q", "-m", "STASH_MSG_MARKER"]);

        harness
            .project
            .write("staged_new.txt", "STAGED_NEW_MARKER\n");
        harness.project.write("kept.txt", "STAGED_EDIT_MARKER\n");
        harness
            .project
            .must(owner, &["add", "staged_new.txt", "kept.txt"]);
        harness.project.write("kept.txt", "UNSTAGED_EDIT_MARKER\n");
        harness
            .project
            .write("data.clean", "UNSTAGED_FILTER_MARKER\n");
        harness
            .project
            .write("untracked.txt", "UNTRACKED_HOST_MARKER\n");
        harness
            .project
            .write("secret.private", "IGNORED_HOST_MARKER\n");
        harness.project.write(".env", "DOTENV_HOST_MARKER\n");

        harness.project.clear();
        let _markers = home_markers();
        let home_ran = home().join("ran");
        let home_monitor = home().join("monitor-ran");
        let _ = fs::remove_file(&home_ran);
        let _ = fs::remove_file(&home_monitor);

        let before_tree = snapshot_tree(owner);
        let before_refs = harness.project.must(owner, &["for-each-ref"]);

        // Request from a subdirectory of the matching worktree to verify `invoked_in_subdir` works.
        let from_subdir = identify_project(&owner.join("tools")).unwrap();
        assert!(from_subdir.invoked_in_subdir.is_some());

        let mut prepared = prepare_owner_offer(&harness.request(&from_subdir), || Ok(())).unwrap();
        assert!(
            harness.project.ran().is_empty(),
            "traps ran: {:?}",
            harness.project.ran()
        );
        assert!(!home_ran.exists() && !home_monitor.exists());
        // Even while `prepared` is still holding the open bundle stream, no file or directory
        // name remains on disk in `scratch_dir`.
        assert_eq!(fs::read_dir(&harness.scratch_dir).unwrap().count(), 0);

        // Nothing in the owner's worktree, index, or `.git` changed.
        assert_eq!(snapshot_tree(owner), before_tree);
        assert_eq!(harness.project.must(owner, &["for-each-ref"]), before_refs);

        // Check immutable offer identity and persisted metadata invariants.
        let id = prepared.identity().clone();
        assert_eq!(id.project_id(), harness.running_project.project_id);
        assert_eq!(id.worktree_id(), harness.running_project.worktree_id);
        assert_eq!(id.worktree_root(), owner.as_path());
        assert_eq!(id.branch(), "main");
        assert_eq!(id.delivery_ref(), format!("{DELIVERY_REF_PREFIX}main"));
        assert_eq!(id.previous_commit(), initial_base);
        assert_eq!(id.tip_commit(), expected_tip);
        assert!(id.shallow_boundary().is_empty());
        assert!(!id.rewritten());
        assert!(id.rewrite().is_none());
        assert!(id.warning().is_none());

        let updated_meta = harness.meta();
        assert_eq!(
            updated_meta.base_commit, initial_base,
            "delivery must not advance trusted base_commit"
        );
        assert_eq!(
            updated_meta.given,
            vec!["8".repeat(40)],
            "offers must stay separate from given-history accounting"
        );
        assert_eq!(updated_meta.offers, vec![expected_tip.clone()]);
        assert!(
            updated_meta.review.is_none()
                && updated_meta.reviewed_commit.is_none()
                && updated_meta.reviewed_base.is_none()
                && updated_meta.reviewed_branch.is_none(),
            "prior review must be durably invalidated before transfer"
        );

        let streamed = drain_stream(&mut prepared, 2048);
        assert_eq!(streamed.len() as u64, id.bundle_bytes());

        // Header contains solely `# v2 git bundle` and `<tip> refs/heads/main`.
        let header_end = streamed
            .windows(2)
            .position(|w| w == b"\n\n")
            .expect("v2 bundle header terminator");
        let header_text = std::str::from_utf8(&streamed[..header_end]).unwrap();
        assert_eq!(
            header_text,
            format!("# v2 git bundle\n{expected_tip} refs/heads/main")
        );

        // Unpack into a fresh bare repo with no alternates and inspect EVERY object in the pack
        // directly via `cat-file --batch-all-objects`.
        let unpacked = unpack_into_fresh_bare_repo(&harness.project, &streamed);
        harness.project.must(&unpacked, &["fsck", "--full"]);
        let synced = harness
            .project
            .must(&unpacked, &["show", &format!("{expected_tip}:synced.txt")]);
        assert_eq!(synced, "committed-on-main");

        let reachable_count: usize = harness
            .project
            .must(
                &unpacked,
                &["rev-list", "--objects", "--count", &expected_tip, "--"],
            )
            .parse()
            .unwrap();
        let (all_packed_count, mut all_contents) =
            dump_all_packed_objects(&harness.project, &unpacked);
        assert_eq!(all_packed_count, reachable_count);
        all_contents.extend_from_slice(&streamed);

        let forbidden_markers = [
            "UNRELATED_BRANCH_MARKER",
            "TAG_SECRET_MARKER",
            "ANNOTATED_TAG_MARKER",
            "NOTES_SECRET_MARKER",
            "STASH_SECRET_MARKER",
            "STASH_MSG_MARKER",
            "STAGED_NEW_MARKER",
            "STAGED_EDIT_MARKER",
            "UNSTAGED_EDIT_MARKER",
            "UNSTAGED_FILTER_MARKER",
            "UNTRACKED_HOST_MARKER",
            "IGNORED_HOST_MARKER",
            "DOTENV_HOST_MARKER",
        ];
        for marker in forbidden_markers {
            assert!(
                !all_contents
                    .windows(marker.len())
                    .any(|w| w == marker.as_bytes()),
                "leaked {marker}"
            );
        }

        // Positive controls: plain Git in the same repo springs traps, and `bundle create --all`
        // packs the unrelated markers (seen by `cat-file --batch-all-objects`).
        run(harness.project.plain(owner).arg("status"));
        assert!(
            harness.project.did_run("file-monitor"),
            "control failed to spring file-monitor"
        );
        let all_bundle = harness.project.root.join("all-control.bundle");
        harness.project.must(
            owner,
            &[
                "bundle",
                "create",
                "-q",
                "--version=2",
                all_bundle.to_str().unwrap(),
                "--all",
            ],
        );
        let control_repo =
            unpack_into_fresh_bare_repo(&harness.project, &fs::read(&all_bundle).unwrap());
        let (_, control_dump) = dump_all_packed_objects(&harness.project, &control_repo);
        assert!(
            control_dump
                .windows(b"UNRELATED_BRANCH_MARKER".len())
                .any(|w| w == b"UNRELATED_BRANCH_MARKER")
        );
    }

    #[test]
    fn grafts_cannot_leak_commits_of_another_branch_or_cut_history() {
        let _serial = serial();
        let harness = OfferHarness::new_harmless();
        let owner = &harness.project.owner;

        harness
            .project
            .must(owner, &["checkout", "-q", "-b", "private-branch"]);
        harness
            .project
            .write("private.txt", "GRAFT_PRIVATE_MARKER\n");
        harness.project.commit(owner, "private work");
        let private_tip = harness.project.head(owner);
        harness.project.must(owner, &["checkout", "-q", "main"]);

        let main_tip = harness.project.head(owner);
        let real_parent = harness.project.must(owner, &["rev-parse", "HEAD~1"]);
        let grafts_file = owner.join(".git/info/grafts");
        fs::create_dir_all(grafts_file.parent().unwrap()).unwrap();

        // 1. Graft `private_tip` as a second parent of `main_tip`.
        fs::write(
            &grafts_file,
            format!("{main_tip} {real_parent} {private_tip}\n"),
        )
        .unwrap();

        // Control: plain `git bundle create` follows `.git/info/grafts` and smuggles
        // `GRAFT_PRIVATE_MARKER` into the single-branch pack!
        let plain_graft = harness.project.root.join("plain-graft.bundle");
        harness.project.must(
            owner,
            &[
                "bundle",
                "create",
                "-q",
                "--version=2",
                plain_graft.to_str().unwrap(),
                "refs/heads/main",
            ],
        );
        let plain_repo =
            unpack_into_fresh_bare_repo(&harness.project, &fs::read(&plain_graft).unwrap());
        let (_, plain_all) = dump_all_packed_objects(&harness.project, &plain_repo);
        assert!(
            plain_all
                .windows(b"GRAFT_PRIVATE_MARKER".len())
                .any(|w| w == b"GRAFT_PRIVATE_MARKER"),
            "control failed: plain Git did not pack grafted private branch"
        );

        // `prepare_owner_offer` never lets the grafted private branch leave: either `SafeGit`
        // ignored `.git/info/grafts` and packed only `main`, or the object-count verification
        // rejected the extra grafted objects!
        match prepare_owner_offer(&harness.request(&harness.running_project), || Ok(())) {
            Err(err) => {
                assert_eq!(err.kind, RefusalKind::SyncFailed);
                assert!(err.message.contains("objects, expected"), "{err}");
            }
            Ok(mut offer) => {
                let bytes = drain_stream(&mut offer, 4096);
                let repo = unpack_into_fresh_bare_repo(&harness.project, &bytes);
                let (packed_count, all_bytes) = dump_all_packed_objects(&harness.project, &repo);
                let reachable: usize = harness
                    .project
                    .must(
                        &repo,
                        &["rev-list", "--objects", "--count", &main_tip, "--"],
                    )
                    .parse()
                    .unwrap();
                assert_eq!(packed_count, reachable);
                assert!(
                    !all_bytes
                        .windows(b"GRAFT_PRIVATE_MARKER".len())
                        .any(|w| w == b"GRAFT_PRIVATE_MARKER")
                );
            }
        }

        // 2. Graft cutting off `main_tip`'s parent so `main_tip` claims zero parents.
        fs::write(&grafts_file, format!("{main_tip}\n")).unwrap();
        match prepare_owner_offer(&harness.request(&harness.running_project), || Ok(())) {
            Err(err) => {
                assert_eq!(err.kind, RefusalKind::SyncFailed);
                assert!(err.message.contains("completeness verification"), "{err}");
            }
            Ok(mut offer) => {
                let bytes = drain_stream(&mut offer, 4096);
                let repo = unpack_into_fresh_bare_repo(&harness.project, &bytes);
                assert_eq!(
                    harness
                        .project
                        .must(&repo, &["rev-list", "--count", &main_tip]),
                    "2"
                );
            }
        }
    }

    #[test]
    fn malformed_old_commits_and_trees_sync_cleanly() {
        let _serial = serial();
        for kind in [
            "zero_padded_mode",
            "missing_space_before_date",
            "missing_email",
        ] {
            let harness = OfferHarness::new_harmless();
            let owner = &harness.project.owner;
            let parent = harness.project.head(owner);

            let blob = harness.project.object(owner, "blob", b"historical\n");
            let sub_tree = harness.project.object(
                owner,
                "tree",
                &[b"100644 file.txt\0", &hex_to_20(&blob)[..]].concat(),
            );
            let tip = match kind {
                "zero_padded_mode" => {
                    let padded_tree = harness.project.object(
                        owner,
                        "tree",
                        &[b"040000 dir\0", &hex_to_20(&sub_tree)[..]].concat(),
                    );
                    let raw = format!(
                        "tree {padded_tree}\nparent {parent}\n\
                         author Old <old@example.invalid> 1200000000 +0000\n\
                         committer Old <old@example.invalid> 1200000000 +0000\n\n\
                         zero-padded directory mode\n"
                    );
                    harness.project.object(owner, "commit", raw.as_bytes())
                }
                "missing_space_before_date" => {
                    let raw = format!(
                        "tree {sub_tree}\nparent {parent}\n\
                         author Old <old@example.invalid>1200000000 +0000\n\
                         committer Old <old@example.invalid> 1200000000 +0000\n\n\
                         missing space before timestamp\n"
                    );
                    harness.project.object(owner, "commit", raw.as_bytes())
                }
                "missing_email" => {
                    let raw = format!(
                        "tree {sub_tree}\nparent {parent}\n\
                         author Old Author 1200000000 +0000\n\
                         committer Old <old@example.invalid> 1200000000 +0000\n\n\
                         author without email\n"
                    );
                    harness.project.object(owner, "commit", raw.as_bytes())
                }
                _ => unreachable!(),
            };
            harness
                .project
                .must(owner, &["update-ref", "refs/heads/main", &tip]);

            let mut offer =
                prepare_owner_offer(&harness.request(&harness.running_project), || Ok(()))
                    .unwrap_or_else(|e| panic!("{kind}: {e}"));
            assert_eq!(offer.identity().tip_commit(), tip);
            let streamed = drain_stream(&mut offer, 4096);
            let unpacked = unpack_into_fresh_bare_repo(&harness.project, &streamed);
            assert_eq!(
                harness.project.must(&unpacked, &["cat-file", "-t", &tip]),
                "commit"
            );
            assert_eq!(
                harness
                    .project
                    .must(&unpacked, &["rev-list", "--count", &tip]),
                "3"
            );

            // Control: `git index-pack --stdin --strict` rejects all three malformed histories!
            let pack_start = streamed.windows(2).position(|w| w == b"\n\n").unwrap() + 2;
            let strict_repo = harness.project.root.join(format!("strict-{kind}.git"));
            harness.project.must(
                &harness.project.root,
                &["init", "-q", "--bare", strict_repo.to_str().unwrap()],
            );
            let mut strict = harness
                .project
                .plain(&strict_repo)
                .args(["index-pack", "--stdin", "--strict"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            strict
                .stdin
                .take()
                .unwrap()
                .write_all(&streamed[pack_start..])
                .unwrap();
            let strict_out = strict.wait_with_output().unwrap();
            assert!(
                !strict_out.status.success(),
                "{kind} should have failed index-pack --strict"
            );
        }
    }

    #[test]
    fn shallow_project_syncs_with_exact_boundary_and_caps_at_one_thousand() {
        let _serial = serial();
        let base_harness = OfferHarness::new_harmless();
        let origin = &base_harness.project.owner;
        base_harness.project.write("more.txt", "three\n");
        base_harness.project.commit(origin, "third on main");

        // Clone `--depth=1 --no-single-branch` so `.git/shallow` holds BOTH `main`'s shallow
        // commit AND `other`'s unrelated shallow commit.
        let shallow_dir = base_harness.project.root.join("shallow-owner");
        let origin_url = format!("file://{}", origin.display());
        base_harness.project.must(
            &base_harness.project.root,
            &[
                "clone",
                "-q",
                "--depth=1",
                "--no-single-branch",
                "--template=",
                &origin_url,
                shallow_dir.to_str().unwrap(),
            ],
        );
        base_harness
            .project
            .must(&shallow_dir, &["config", "user.name", "Owner"]);
        base_harness.project.must(
            &shallow_dir,
            &["config", "user.email", "owner@example.invalid"],
        );
        let shallow_main_base = base_harness.project.head(&shallow_dir);

        // Also create an orphan true-root commit (0 parents) and add it to `.git/shallow` to prove
        // only reachable commits whose parents are actually missing enter `shallow_boundary`.
        let empty_tree = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
        let root_raw = format!(
            "tree {empty_tree}\n\
             author Owner <owner@example.invalid> 1200000000 +0000\n\
             committer Owner <owner@example.invalid> 1200000000 +0000\n\n\
             true root\n"
        );
        let true_root = base_harness
            .project
            .object(&shallow_dir, "commit", root_raw.as_bytes());
        let mut shallow_text = fs::read_to_string(shallow_dir.join(".git/shallow")).unwrap();
        assert!(
            shallow_text.lines().count() >= 2,
            "expected main and other in shallow: {shallow_text}"
        );
        shallow_text.push_str(&format!("{true_root}\n"));
        fs::write(shallow_dir.join(".git/shallow"), &shallow_text).unwrap();

        // Merge `true_root` (`--allow-unrelated-histories`) and commit on `shallow_dir` so
        // `true_root` IS reachable from `HEAD` (yet has 0 missing parents!).
        fs::write(shallow_dir.join("synced_shallow.txt"), "from-shallow\n").unwrap();
        base_harness
            .project
            .must(&shallow_dir, &["add", "synced_shallow.txt"]);
        let new_tree = base_harness.project.must(&shallow_dir, &["write-tree"]);
        let merged_raw = format!(
            "tree {new_tree}\nparent {shallow_main_base}\nparent {true_root}\n\
             author Owner <owner@example.invalid> 1200000001 +0000\n\
             committer Owner <owner@example.invalid> 1200000001 +0000\n\n\
             advance in shallow clone\n"
        );
        let shallow_tip =
            base_harness
                .project
                .object(&shallow_dir, "commit", merged_raw.as_bytes());
        base_harness.project.must(
            &shallow_dir,
            &["update-ref", "refs/heads/main", &shallow_tip],
        );

        let shallow_project = identify_project(&shallow_dir).unwrap();
        let shallow_place = record_place(&shallow_project).unwrap();
        let shallow_meta_file = base_harness.project.root.join("state-shallow/copy.json");
        ensure_private_dir(shallow_meta_file.parent().unwrap()).unwrap();
        let shallow_meta = CopyMetadata {
            branch: "main".into(),
            base_commit: shallow_main_base.clone(),
            place: shallow_place,
            ..base_harness.meta()
        };
        write_copy_metadata(&shallow_meta_file, &shallow_meta).unwrap();

        let req = OfferRequest {
            running_project: &shallow_project,
            requested_project: &shallow_project,
            requested_branch: Some("main"),
            copy_meta_file: &shallow_meta_file,
            scratch_dir: &base_harness.scratch_dir,
            disk_path: &base_harness.scratch_dir,
            disk_reserve_bytes: 1024,
            max_bundle_bytes: MAX_OFFER_BUNDLE_BYTES,
        };
        let mut offer = prepare_owner_offer(&req, || Ok(())).unwrap();
        assert_eq!(offer.identity().tip_commit(), shallow_tip);
        assert_eq!(
            offer.identity().shallow_boundary(),
            std::slice::from_ref(&shallow_main_base)
        );
        let _ = drain_stream(&mut offer, 4096);

        // Symlinked or oversized `.git/shallow` is refused.
        let saved_shallow = fs::read(shallow_dir.join(".git/shallow")).unwrap();
        fs::remove_file(shallow_dir.join(".git/shallow")).unwrap();
        let outside_shallow = base_harness.project.root.join("outside-shallow");
        fs::write(&outside_shallow, &saved_shallow).unwrap();
        std::os::unix::fs::symlink(&outside_shallow, shallow_dir.join(".git/shallow")).unwrap();
        let err = prepare_owner_offer(&req, || Ok(())).unwrap_err();
        assert_eq!(err.kind, RefusalKind::UnsafeFolder);
        fs::remove_file(shallow_dir.join(".git/shallow")).unwrap();

        let repeat_count = ((4 << 20) / saved_shallow.len()) + 2;
        fs::write(
            shallow_dir.join(".git/shallow"),
            saved_shallow.repeat(repeat_count),
        )
        .unwrap();
        let err = prepare_owner_offer(&req, || Ok(())).unwrap_err();
        assert_eq!(err.kind, RefusalKind::UnsupportedProject);
        assert!(
            err.hint
                .unwrap_or_default()
                .contains("git fetch --unshallow")
        );
        fs::write(shallow_dir.join(".git/shallow"), &saved_shallow).unwrap();

        // Cap of 1,000 missing-parent boundary commits: 1,000 succeeds, 1,001 refuses naming
        // `git fetch --unshallow`.
        let cap_harness = OfferHarness::new_harmless();
        let cap_owner = &cap_harness.project.owner;
        let tree_oid = cap_harness
            .project
            .must(cap_owner, &["rev-parse", "HEAD^{tree}"]);
        let missing_parent_raw = format!(
            "tree {tree_oid}\n\
             author Owner <owner@example.invalid> 1200000000 +0000\n\
             committer Owner <owner@example.invalid> 1200000000 +0000\n\n\
             soon missing\n"
        );
        let missing_parent =
            cap_harness
                .project
                .object(cap_owner, "commit", missing_parent_raw.as_bytes());

        let total = MAX_SHALLOW_BOUNDARY + 1;
        let marks_path = cap_harness.project.root.join("marks.txt");
        let mut import_script = String::new();
        for i in 1..=total {
            import_script.push_str(&format!(
                "commit refs/heads/tmp-shallow\nmark :{i}\n\
                 committer Owner <owner@example.invalid> 1200000000 +0000\n\
                 data 6\nb{i:04}\nfrom {missing_parent}\n"
            ));
        }
        // Commit `:2000` merges `1..=1000`; commit `:2001` merges `1..=1001`.
        for (mark, count) in [(2000usize, MAX_SHALLOW_BOUNDARY), (2001usize, total)] {
            import_script.push_str(&format!(
                "commit refs/heads/tmp-tip\nmark :{mark}\n\
                 committer Owner <owner@example.invalid> 1200000002 +0000\n\
                 data 4\ntip\nfrom :1\n"
            ));
            for i in 2..=count {
                import_script.push_str(&format!("merge :{i}\n"));
            }
        }
        import_script.push_str("done\n");
        let mut fi = cap_harness
            .project
            .plain(cap_owner)
            .args([
                "fast-import",
                "--quiet",
                "--done",
                &format!("--export-marks={}", marks_path.display()),
            ])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        fi.stdin
            .take()
            .unwrap()
            .write_all(import_script.as_bytes())
            .unwrap();
        assert!(fi.wait().unwrap().success());
        cap_harness
            .project
            .must(cap_owner, &["update-ref", "-d", "refs/heads/tmp-shallow"]);
        cap_harness
            .project
            .must(cap_owner, &["update-ref", "-d", "refs/heads/tmp-tip"]);

        // Remove the loose `missing_parent` object and record `:1..=:1001` in `.git/shallow`.
        let (dir2, rest38) = missing_parent.split_at(2);
        fs::remove_file(cap_owner.join(".git/objects").join(dir2).join(rest38)).unwrap();

        let marks_raw = fs::read_to_string(&marks_path).unwrap();
        let mut marks = BTreeMap::new();
        for line in marks_raw.lines() {
            let (m, oid) = line.split_once(' ').unwrap();
            let n: usize = m.trim_start_matches(':').parse().unwrap();
            marks.insert(n, oid.to_owned());
        }
        let shallow_list: String = (1..=total).map(|i| format!("{}\n", marks[&i])).collect();
        fs::write(cap_owner.join(".git/shallow"), shallow_list).unwrap();

        // Exactly 1,000 boundary commits succeeds.
        cap_harness
            .project
            .must(cap_owner, &["update-ref", "refs/heads/main", &marks[&2000]]);
        let mut at_cap = prepare_owner_offer(
            &cap_harness.request(&cap_harness.running_project),
            || Ok(()),
        )
        .unwrap();
        assert_eq!(
            at_cap.identity().shallow_boundary().len(),
            MAX_SHALLOW_BOUNDARY
        );
        let _ = drain_stream(&mut at_cap, 4096);

        // 1,001 boundary commits is refused and names `git fetch --unshallow`.
        cap_harness
            .project
            .must(cap_owner, &["update-ref", "refs/heads/main", &marks[&2001]]);
        let err = prepare_owner_offer(
            &cap_harness.request(&cap_harness.running_project),
            || Ok(()),
        )
        .unwrap_err();
        assert_eq!(err.kind, RefusalKind::UnsupportedProject);
        assert!(
            err.hint
                .as_deref()
                .unwrap_or_default()
                .contains("git fetch --unshallow"),
            "{err}"
        );
    }

    #[test]
    fn concurrent_sync_is_refused_with_sync_busy() {
        let _serial = serial();
        let harness = OfferHarness::new_harmless();
        let req = harness.request(&harness.running_project);

        std::thread::scope(|scope| {
            let (entered_tx, entered_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let first = scope.spawn(move || {
                let paused = Cell::new(false);
                prepare_owner_offer(&req, || {
                    if !paused.get() {
                        paused.set(true);
                        let _ = entered_tx.send(());
                        let _ = release_rx.recv_timeout(Duration::from_secs(5));
                    }
                    Ok(())
                })
            });

            entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let second_err =
                prepare_owner_offer(&harness.request(&harness.running_project), || Ok(()))
                    .unwrap_err();
            assert_eq!(second_err.kind, RefusalKind::SyncBusy);
            assert!(
                second_err.message.contains("already running"),
                "{second_err}"
            );

            let _ = release_tx.send(());
            let mut first_offer = first.join().unwrap().unwrap();
            let _ = drain_stream(&mut first_offer, 4096);
        });
    }

    #[test]
    fn leftover_offer_folders_shell_quoted_hints_and_metadata_guards() {
        let _serial = serial();
        let harness = OfferHarness::new_harmless();
        let owner = &harness.project.owner;

        // 1. Leftover `offer-*` directories and files from a killed sync are removed before a new
        // offer is created.
        let leftover_dir = harness.scratch_dir.join("offer-99999-1");
        fs::create_dir_all(leftover_dir.join("verify.git/objects")).unwrap();
        fs::write(leftover_dir.join("offer.bundle"), b"stale-history").unwrap();
        let mut clean_offer =
            prepare_owner_offer(&harness.request(&harness.running_project), || Ok(())).unwrap();
        assert!(!leftover_dir.exists());
        assert_eq!(fs::read_dir(&harness.scratch_dir).unwrap().count(), 0);
        let tip1 = clean_offer.identity().tip_commit().to_owned();
        let _ = drain_stream(&mut clean_offer, 4096);
        assert_eq!(harness.meta().offers, vec![tip1.clone()]);

        // 2. Syncing the exact same tip a second time deduplicates `offers` instead of repeating it.
        let mut repeat_offer =
            prepare_owner_offer(&harness.request(&harness.running_project), || Ok(())).unwrap();
        assert!(!repeat_offer.identity().rewritten());
        let _ = drain_stream(&mut repeat_offer, 4096);
        assert_eq!(harness.meta().offers, vec![tip1]);

        // 3. Shell-special characters in a valid branch name (`x;touch${IFS}pwned`) are quoted
        // with `shell_word` in BOTH `git switch` hints, and a multi-component branch name above
        // 255 bytes total (each component <= 255 bytes) syncs cleanly.
        // A name can also hold characters that turn the text around. The shell gets it as it is.
        for (dangerous_branch, word) in [
            ("x;touch${IFS}pwned", "'x;touch${IFS}pwned'"),
            ("x\u{202e}y", r"$'x\xe2\x80\xaey'"),
        ] {
            let command = format!("`git switch --no-overwrite-ignore --no-guess {word}`");
            harness
                .project
                .must(owner, &["checkout", "-q", "-b", dangerous_branch]);
            write_copy_metadata(
                &harness.meta_file,
                &CopyMetadata {
                    branch: dangerous_branch.into(),
                    ..harness.meta()
                },
            )
            .unwrap();

            let mut wrong_req = harness.request(&harness.running_project);
            wrong_req.requested_branch = Some("main");
            let err1 = prepare_owner_offer(&wrong_req, || Ok(())).unwrap_err();
            assert_eq!(err1.kind, RefusalKind::BranchMoved);
            assert!(
                err1.hint.as_deref().unwrap_or_default().contains(&command),
                "{err1}"
            );

            harness.project.must(owner, &["checkout", "-q", "main"]);
            let mut switched_req = harness.request(&harness.running_project);
            switched_req.requested_branch = None;
            let err2 = prepare_owner_offer(&switched_req, || Ok(())).unwrap_err();
            assert_eq!(err2.kind, RefusalKind::BranchMoved);
            assert!(
                err2.hint.as_deref().unwrap_or_default().contains(&command),
                "{err2}"
            );
        }

        let long_branch = format!(
            "{}/{}/{}",
            "a".repeat(110),
            "b".repeat(110),
            "c".repeat(110)
        );
        assert!(long_branch.len() > 255);
        harness
            .project
            .must(owner, &["checkout", "-q", "-b", &long_branch]);
        write_copy_metadata(
            &harness.meta_file,
            &CopyMetadata {
                branch: long_branch.clone(),
                ..harness.meta()
            },
        )
        .unwrap();
        let mut long_req = harness.request(&harness.running_project);
        long_req.requested_branch = Some(&long_branch);
        let mut long_offer = prepare_owner_offer(&long_req, || Ok(())).unwrap();
        assert_eq!(long_offer.identity().branch(), long_branch);
        let _ = drain_stream(&mut long_offer, 4096);

        // Restore `main`.
        harness.project.must(owner, &["checkout", "-q", "main"]);
        let good_meta = CopyMetadata {
            branch: "main".into(),
            offers: Vec::new(),
            ..harness.meta()
        };
        write_copy_metadata(&harness.meta_file, &good_meta).unwrap();

        // 4. `running_project` mismatch against recorded `CopyMetadata.place` (`worktree_root` and
        // `git_common_dir`), invalid `max_bundle_bytes`, and unborn branch are refused.
        for wrong_common in [false, true] {
            let mut mismatched_running = harness.running_project.clone();
            if wrong_common {
                mismatched_running.git_common_dir = harness.project.root.join("elsewhere.git");
            } else {
                mismatched_running.worktree_root = harness.project.root.join("elsewhere");
            }
            let bad_running_req = OfferRequest {
                running_project: &mismatched_running,
                ..harness.request(&harness.running_project)
            };
            let err = prepare_owner_offer(&bad_running_req, || Ok(())).unwrap_err();
            assert_eq!(err.kind, RefusalKind::UnsafeFolder);
            assert!(
                err.message.contains("do not match the running project"),
                "{err}"
            );
        }
        for bad_max in [0, MAX_OFFER_BUNDLE_BYTES + 1] {
            let bad_max_req = OfferRequest {
                max_bundle_bytes: bad_max,
                ..harness.request(&harness.running_project)
            };
            let err = prepare_owner_offer(&bad_max_req, || Ok(())).unwrap_err();
            assert_eq!(err.kind, RefusalKind::InvalidRules);
        }
        harness
            .project
            .must(owner, &["symbolic-ref", "HEAD", "refs/heads/unborn"]);
        write_copy_metadata(
            &harness.meta_file,
            &CopyMetadata {
                branch: "unborn".into(),
                ..good_meta.clone()
            },
        )
        .unwrap();
        let mut unborn_req = harness.request(&harness.running_project);
        unborn_req.requested_branch = Some("unborn");
        let err = prepare_owner_offer(&unborn_req, || Ok(())).unwrap_err();
        assert_eq!(err.kind, RefusalKind::UnsupportedProject);
        assert!(err.message.contains("has no commit"), "{err}");
        harness.project.must(owner, &["checkout", "-q", "main"]);
        write_copy_metadata(&harness.meta_file, &good_meta).unwrap();

        // 5. Invalid recorded values in `CopyMetadata` (`branch`, `base_commit`, `offers`) are
        // each refused before running Git.
        for (bad_meta, expected_kind) in [
            (
                CopyMetadata {
                    branch: "bad..branch".into(),
                    ..good_meta.clone()
                },
                RefusalKind::UnsupportedProject,
            ),
            (
                CopyMetadata {
                    base_commit: "not-a-hex-oid".into(),
                    ..good_meta.clone()
                },
                RefusalKind::SyncFailed,
            ),
            (
                CopyMetadata {
                    offers: vec!["not-a-hex-oid".into()],
                    ..good_meta.clone()
                },
                RefusalKind::SyncFailed,
            ),
        ] {
            write_copy_metadata(&harness.meta_file, &bad_meta).unwrap();
            let err = prepare_owner_offer(&harness.request(&harness.running_project), || Ok(()))
                .unwrap_err();
            assert_eq!(err.kind, expected_kind, "{err}");
        }
        write_copy_metadata(&harness.meta_file, &good_meta).unwrap();

        // 6. Concurrent `CopyMetadata` change before `record_offer` is refused without clobbering.
        let mutated = Cell::new(false);
        let concurrent_base = "7".repeat(40);
        let err = prepare_owner_offer(&harness.request(&harness.running_project), || {
            let verify_running = fs::read_dir(&harness.scratch_dir)
                .unwrap()
                .filter_map(Result::ok)
                .any(|e| e.path().join("verify.git").exists());
            if !mutated.get() && verify_running {
                mutated.set(true);
                write_copy_metadata(
                    &harness.meta_file,
                    &CopyMetadata {
                        base_commit: concurrent_base.clone(),
                        ..good_meta.clone()
                    },
                )
                .unwrap();
            }
            Ok(())
        })
        .unwrap_err();
        assert!(mutated.get());
        assert_eq!(err.kind, RefusalKind::SyncFailed);
        assert!(err.message.contains("changed concurrently"), "{err}");
        assert_eq!(harness.meta().base_commit, concurrent_base);
    }

    #[test]
    fn blocks_hooks_aliases_replacements_commit_graphs_and_rough_traps() {
        let _serial = serial();
        // 1. Every rough trap either succeeds without running any script or refuses partial clones.
        for trap in ROUGH_TRAPS {
            let harness = OfferHarness::new_harmless();
            harness.project.arm(trap.name);
            write_copy_metadata(
                &harness.meta_file,
                &CopyMetadata {
                    base_commit: harness.project.head(&harness.project.owner),
                    ..harness.meta()
                },
            )
            .unwrap();
            harness.project.clear();

            let outcome =
                prepare_owner_offer(&harness.request(&harness.running_project), || Ok(()));
            assert!(
                harness.project.ran().is_empty(),
                "{}: {:?}",
                trap.name,
                harness.project.ran()
            );
            if trap.name == "missing-object" {
                let err = outcome.unwrap_err();
                assert_eq!(err.kind, RefusalKind::UnsupportedProject);
                assert!(err.message.contains("partial clone"), "{err}");

                // Positive control: plain `git bundle create` invokes the promisor upload-pack!
                let plain_bundle = harness.project.root.join("promisor-control.bundle");
                let _ = run(harness.project.plain(&harness.project.owner).args([
                    "bundle",
                    "create",
                    plain_bundle.to_str().unwrap(),
                    "refs/heads/main",
                ]));
                assert!(
                    harness.project.did_run("missing-object"),
                    "plain bundle create must spring promisor upload-pack"
                );
            } else {
                let mut prepared = outcome.unwrap_or_else(|e| panic!("{}: {e}", trap.name));
                let bytes = drain_stream(&mut prepared, 4096);
                assert!(!bytes.is_empty());
                assert!(
                    harness.project.ran().is_empty(),
                    "{}: {:?}",
                    trap.name,
                    harness.project.ran()
                );

                // Positive control: plain Git springs the rough trap.
                let control = OfferHarness::new_harmless();
                control.project.arm(trap.name);
                let report = control.project.spring(trap);
                let expected = git_version() >= trap.since;
                assert_eq!(
                    control.project.did_run(trap.name),
                    expected,
                    "{}: {report}",
                    trap.name
                );
            }
        }

        // 2. Aliases, `core.useReplaceRefs = true` replacement commits, and forged commit-graph.
        let harness = OfferHarness::new_harmless();
        let owner = &harness.project.owner;
        let base = harness.meta().base_commit;
        harness.project.write("kept.txt", "AUTHENTIC_CONTENT\n");
        harness.project.commit(owner, "authentic advance");
        let real_tip = harness.project.head(owner);

        let alias_script = harness.project.script("alias-trap", "exit 0");
        harness.project.settings(&format!(
            "[alias]\n bundle = !{alias_script}\n rev-list = !{alias_script}\n \
             rev-parse = !{alias_script}\n symbolic-ref = !{alias_script}\n \
             custom-sync = !{alias_script}\n"
        ));

        harness.project.must(owner, &["checkout", "-q", "other"]);
        harness
            .project
            .write("kept.txt", "REPLACEMENT_FAKE_MARKER\n");
        harness.project.commit(owner, "replacement stand-in");
        let fake_oid = harness.project.head(owner);
        harness.project.must(owner, &["checkout", "-q", "main"]);
        harness
            .project
            .must(owner, &["replace", &real_tip, &fake_oid]);
        harness.project.settings("[core]\n useReplaceRefs = true\n");

        // Also forge `.git/objects/info/commit-graph` so `real_tip` claims zero parents even if
        // replacement refs were off.
        let real_tree = harness.project.must(
            owner,
            &[
                "--no-replace-objects",
                "rev-parse",
                &format!("{real_tip}^{{tree}}"),
            ],
        );
        harness.project.must(
            owner,
            &[
                "--no-replace-objects",
                "commit-graph",
                "write",
                "--reachable",
            ],
        );
        let tree_bytes: Vec<u8> = (0..40)
            .step_by(2)
            .map(|i| u8::from_str_radix(&real_tree[i..i + 2], 16).unwrap())
            .collect();
        let graph_path = owner.join(".git/objects/info/commit-graph");
        let mut graph = fs::read(&graph_path).unwrap();
        let parent_slot = graph
            .windows(20)
            .position(|w| w == tree_bytes.as_slice())
            .unwrap()
            + 20;
        graph[parent_slot..parent_slot + 4].copy_from_slice(&0x7000_0000_u32.to_be_bytes());
        fs::remove_file(&graph_path).unwrap();
        fs::write(&graph_path, graph).unwrap();
        if git_version() != (2, 43) {
            let forged_count = harness.project.must(
                owner,
                &["--no-replace-objects", "rev-list", "--count", &real_tip],
            );
            assert_eq!(forged_count, "1", "plain Git must read forged commit-graph");
        }

        // Positive controls: plain Git runs the custom alias and serves the replacement stand-in!
        harness.project.clear();
        run(harness.project.plain(owner).arg("custom-sync"));
        assert!(harness.project.did_run("alias-trap"));
        let plain_shown = harness.project.must(owner, &["show", "HEAD:kept.txt"]);
        assert_eq!(plain_shown, "REPLACEMENT_FAKE_MARKER");
        let plain_missing_base = harness.project.must(
            owner,
            &["rev-list", "--count", &base, "--not", &real_tip, "--"],
        );
        assert_ne!(
            plain_missing_base, "0",
            "plain Git must be fooled by replacement ancestry"
        );

        harness.project.clear();
        let mut prepared =
            prepare_owner_offer(&harness.request(&harness.running_project), || Ok(())).unwrap();
        assert!(
            harness.project.ran().is_empty(),
            "{:?}",
            harness.project.ran()
        );
        assert!(!prepared.identity().rewritten());
        assert_eq!(prepared.identity().tip_commit(), real_tip);

        let bytes = drain_stream(&mut prepared, 4096);
        let unpacked = unpack_into_fresh_bare_repo(&harness.project, &bytes);
        let authentic = harness
            .project
            .must(&unpacked, &["show", &format!("{real_tip}:kept.txt")]);
        assert_eq!(authentic, "AUTHENTIC_CONTENT");
        let (_, all_packed) = dump_all_packed_objects(&harness.project, &unpacked);
        assert!(
            !all_packed
                .windows(b"REPLACEMENT_FAKE_MARKER".len())
                .any(|w| w == b"REPLACEMENT_FAKE_MARKER")
        );
    }

    #[test]
    fn refuses_switched_branch_other_worktrees_and_mid_export_identity_races() {
        let _serial = serial();
        let harness = OfferHarness::new_harmless();
        let owner = &harness.project.owner;
        let meta_before = harness.meta();

        // 1. Caller requests a different branch name.
        let mut wrong_branch_req = harness.request(&harness.running_project);
        wrong_branch_req.requested_branch = Some("other");
        let err = prepare_owner_offer(&wrong_branch_req, || Ok(())).unwrap_err();
        assert_eq!(err.kind, RefusalKind::BranchMoved);
        assert!(err.message.contains("\"main\"") && err.message.contains("\"other\""));
        assert_eq!(harness.meta(), meta_before);

        // 2. Owner switches branch in the host worktree.
        harness.project.must(owner, &["checkout", "-q", "other"]);
        let err =
            prepare_owner_offer(&harness.request(&harness.running_project), || Ok(())).unwrap_err();
        assert_eq!(err.kind, RefusalKind::BranchMoved);
        assert!(
            err.message.contains("runs on the branch \"main\"")
                && err.message.contains("on the branch \"other\""),
            "{err}"
        );
        assert_eq!(harness.meta(), meta_before);

        // 3. Owner detaches HEAD in the host worktree.
        harness
            .project
            .must(owner, &["checkout", "-q", "--detach", "HEAD"]);
        let err =
            prepare_owner_offer(&harness.request(&harness.running_project), || Ok(())).unwrap_err();
        assert_eq!(err.kind, RefusalKind::BranchMoved);
        assert!(err.message.contains("not on a branch"), "{err}");
        assert_eq!(harness.meta(), meta_before);

        harness.project.must(owner, &["checkout", "-q", "main"]);

        // 4. Linked worktree of the SAME repository (same `project_id` and `git_common_dir`) is refused.
        let linked = harness.project.root.join("linked");
        harness.project.must(
            owner,
            &["worktree", "add", "-q", linked.to_str().unwrap(), "other"],
        );
        let linked_id = identify_project(&linked).unwrap();
        assert_eq!(linked_id.project_id, harness.running_project.project_id);
        assert_ne!(linked_id.worktree_id, harness.running_project.worktree_id);
        let mut from_linked = harness.request(&linked_id);
        from_linked.requested_branch = None;
        let err = prepare_owner_offer(&from_linked, || Ok(())).unwrap_err();
        assert_eq!(err.kind, RefusalKind::UnsafeFolder);
        assert!(err.message.contains("another worktree"), "{err}");
        harness
            .project
            .must(owner, &["worktree", "remove", linked.to_str().unwrap()]);
        assert_eq!(harness.meta(), meta_before);

        // 5. Separate clone (`project.agent`) is refused.
        let clone_id = identify_project(&harness.project.agent).unwrap();
        let err = prepare_owner_offer(&harness.request(&clone_id), || Ok(())).unwrap_err();
        assert_eq!(err.kind, RefusalKind::UnsafeFolder);
        assert!(err.message.contains("another project"), "{err}");
        assert_eq!(harness.meta(), meta_before);

        // 5b. Scratch directory inside the owner's project is refused before any bundle write.
        let inside_scratch = owner.join(".scratch-inside");
        ensure_private_dir(&inside_scratch).unwrap();
        let mut bad_scratch_req = harness.request(&harness.running_project);
        bad_scratch_req.scratch_dir = &inside_scratch;
        let err = prepare_owner_offer(&bad_scratch_req, || Ok(())).unwrap_err();
        assert_eq!(err.kind, RefusalKind::UnsafeFolder);
        assert!(err.message.contains("outside the owner's project"), "{err}");
        fs::remove_dir(&inside_scratch).unwrap();
        assert_eq!(harness.meta(), meta_before);

        // 5c. Redirected `core.worktree` after start is refused by `SafeGit::owner`.
        let config_path = owner.join(".git/config");
        let saved_config = fs::read(&config_path).unwrap();
        harness
            .project
            .settings("[core]\n worktree = ../../agent\n");
        let err =
            prepare_owner_offer(&harness.request(&harness.running_project), || Ok(())).unwrap_err();
        assert_eq!(err.kind, RefusalKind::UnsafeFolder);
        fs::write(&config_path, &saved_config).unwrap();
        assert_eq!(harness.meta(), meta_before);

        // 6. Mid-export branch switch caught by the pre-send identity recheck before metadata commit.
        let verify_active = || {
            fs::read_dir(&harness.scratch_dir)
                .unwrap()
                .filter_map(Result::ok)
                .any(|e| e.path().join("verify.git").exists())
        };
        let swapped = Cell::new(false);
        let err = prepare_owner_offer(&harness.request(&harness.running_project), || {
            if !swapped.get() && verify_active() {
                swapped.set(true);
                harness
                    .project
                    .must(owner, &["checkout", "-q", "-b", "switched-mid-export"]);
            }
            Ok(())
        })
        .unwrap_err();
        assert!(swapped.get(), "race hook did not trigger");
        assert_eq!(err.kind, RefusalKind::BranchMoved);
        assert_eq!(
            harness.meta(),
            meta_before,
            "mid-export branch switch must not record an offer or invalidate review"
        );
        assert_eq!(fs::read_dir(&harness.scratch_dir).unwrap().count(), 0);
        harness.project.must(owner, &["checkout", "-q", "main"]);

        // 7. Mid-export commit advance on the same branch caught by pre-send tip recheck.
        let advanced = Cell::new(false);
        let err = prepare_owner_offer(&harness.request(&harness.running_project), || {
            if !advanced.get() && verify_active() {
                advanced.set(true);
                harness
                    .project
                    .must(owner, &["commit", "-q", "--allow-empty", "-m", "raced"]);
            }
            Ok(())
        })
        .unwrap_err();
        assert!(advanced.get());
        assert_eq!(err.kind, RefusalKind::BranchMoved);
        assert_eq!(harness.meta(), meta_before);
        assert_eq!(fs::read_dir(&harness.scratch_dir).unwrap().count(), 0);

        // 8. Repository replaced at the exact same directory path (new `.git` inode -> new project_id).
        let moved_aside = harness.project.root.join("owner-old");
        fs::rename(owner, &moved_aside).unwrap();
        fs::create_dir_all(owner).unwrap();
        harness.project.must(owner, &["init", "-q", "-b", "main"]);
        harness
            .project
            .settings("[user]\n name = O\n email = o@e.invalid\n");
        harness
            .project
            .must(owner, &["commit", "-q", "--allow-empty", "-m", "impostor"]);
        let err =
            prepare_owner_offer(&harness.request(&harness.running_project), || Ok(())).unwrap_err();
        assert_eq!(err.kind, RefusalKind::UnsafeFolder);
        assert!(err.message.contains("identity"), "{err}");
        assert_eq!(harness.meta(), meta_before);
    }

    #[test]
    fn warns_and_delivers_replacement_history_on_amend_rollback_and_pruned_rewrite() {
        let _serial = serial();
        let harness = OfferHarness::new_harmless();
        let owner = &harness.project.owner;
        let c1 = harness.meta().base_commit;

        // Step 1: Fast-forward `c1 -> c2`.
        harness.project.write("feature.txt", "v1\n");
        harness.project.commit(owner, "add feature v1");
        let c2 = harness.project.head(owner);

        let mut offer1 =
            prepare_owner_offer(&harness.request(&harness.running_project), || Ok(())).unwrap();
        assert!(!offer1.identity().rewritten());
        assert!(offer1.identity().warning().is_none());
        let bytes1 = drain_stream(&mut offer1, 4096);
        let copy_sim = unpack_into_fresh_bare_repo(&harness.project, &bytes1);
        assert_eq!(
            harness
                .project
                .must(&copy_sim, &["show", &format!("{c2}:feature.txt")]),
            "v1"
        );
        assert_eq!(harness.meta().offers, vec![c2.clone()]);
        assert_eq!(harness.meta().base_commit, c1);

        // Step 2: Non-fast-forward `git commit --amend` (`c2 -> c2_amended`).
        harness.project.write("feature.txt", "v2-amended\n");
        harness.project.must(owner, &["add", "feature.txt"]);
        harness
            .project
            .must(owner, &["commit", "-q", "--amend", "-m", "add feature v2"]);
        let c2_amended = harness.project.head(owner);
        assert_ne!(c2_amended, c2);

        let mut offer2 =
            prepare_owner_offer(&harness.request(&harness.running_project), || Ok(())).unwrap();
        assert!(offer2.identity().rewritten());
        assert_eq!(offer2.identity().rewrite(), Some(OfferRewrite::Diverged));
        assert_eq!(offer2.identity().previous_commit(), c2);
        assert_eq!(offer2.identity().tip_commit(), c2_amended);
        let warn2 = offer2.identity().warning().unwrap();
        assert!(
            warn2.contains("rewritten")
                && warn2.contains(&c2)
                && warn2.contains(&c2_amended)
                && warn2.contains("refs/sandyard/yours/main"),
            "{warn2}"
        );
        let bytes2 = drain_stream(&mut offer2, 4096);
        let tmp_bundle2 = harness.project.root.join("amend.bundle");
        fs::write(&tmp_bundle2, &bytes2).unwrap();
        harness.project.must(
            &copy_sim,
            &["bundle", "unbundle", tmp_bundle2.to_str().unwrap()],
        );
        fs::remove_file(&tmp_bundle2).unwrap();
        assert_eq!(
            harness
                .project
                .must(&copy_sim, &["show", &format!("{c2_amended}:feature.txt")]),
            "v2-amended"
        );
        let fresh2 = unpack_into_fresh_bare_repo(&harness.project, &bytes2);
        assert_eq!(
            harness
                .project
                .must(&fresh2, &["show", &format!("{c2_amended}:feature.txt")]),
            "v2-amended"
        );
        assert_eq!(harness.meta().offers, vec![c2.clone(), c2_amended.clone()]);
        assert_eq!(harness.meta().base_commit, c1);

        // Step 3: Rollback (`git reset --hard c1`).
        harness.project.must(owner, &["reset", "-q", "--hard", &c1]);
        let mut offer3 =
            prepare_owner_offer(&harness.request(&harness.running_project), || Ok(())).unwrap();
        assert!(offer3.identity().rewritten());
        assert_eq!(offer3.identity().rewrite(), Some(OfferRewrite::Rollback));
        assert_eq!(offer3.identity().previous_commit(), c2_amended);
        assert_eq!(offer3.identity().tip_commit(), c1);
        let warn3 = offer3.identity().warning().unwrap();
        assert!(
            warn3.contains("rolled back") && warn3.contains(&c2_amended) && warn3.contains(&c1),
            "{warn3}"
        );
        let _ = drain_stream(&mut offer3, 4096);
        assert_eq!(
            harness.meta().offers,
            vec![c2.clone(), c2_amended.clone(), c1.clone()]
        );
        assert_eq!(harness.meta().base_commit, c1);

        // Step 4: Divergent rewrite where the previous offered commit was pruned by `git gc`.
        harness.project.write("ephemeral.txt", "gone-soon\n");
        harness.project.commit(owner, "ephemeral");
        let ephemeral = harness.project.head(owner);
        let mut offer_eph =
            prepare_owner_offer(&harness.request(&harness.running_project), || Ok(())).unwrap();
        assert!(!offer_eph.identity().rewritten());
        let _ = drain_stream(&mut offer_eph, 4096);

        harness.project.must(owner, &["reset", "-q", "--hard", &c1]);
        harness.project.write("replacement.txt", "survives\n");
        harness.project.commit(owner, "replacement after gc");
        let replacement = harness.project.head(owner);
        harness.project.must(
            owner,
            &[
                "reflog",
                "expire",
                "--expire=now",
                "--expire-unreachable=now",
                "--all",
            ],
        );
        harness.project.must(owner, &["gc", "-q", "--prune=now"]);
        assert!(
            !run(harness
                .project
                .plain(owner)
                .args(["cat-file", "-e", &ephemeral]))
            .status
            .success()
        );

        let mut offer4 =
            prepare_owner_offer(&harness.request(&harness.running_project), || Ok(())).unwrap();
        assert!(offer4.identity().rewritten());
        assert_eq!(offer4.identity().rewrite(), Some(OfferRewrite::Diverged));
        assert_eq!(offer4.identity().previous_commit(), ephemeral);
        assert_eq!(offer4.identity().tip_commit(), replacement);
        let bytes4 = drain_stream(&mut offer4, 4096);
        let fresh4 = unpack_into_fresh_bare_repo(&harness.project, &bytes4);
        assert_eq!(
            harness.project.must(
                &fresh4,
                &["show", &format!("{replacement}:replacement.txt")]
            ),
            "survives"
        );

        // Step 5: Previous offered commit (`d_child`) STILL exists in `.git/objects`, while its
        // parent commit (`d_parent`) was deleted after a rewrite — `rev-list` fails on `d_child`,
        // and `classify_history` treats it like a missing previous commit (`Diverged`)!
        let tree_oid = harness.project.must(owner, &["rev-parse", "HEAD^{tree}"]);
        let parent_raw = format!(
            "tree {tree_oid}\nparent {c1}\n\
             author Owner <owner@example.invalid> 1200000010 +0000\n\
             committer Owner <owner@example.invalid> 1200000010 +0000\n\n\
             middle parent\n"
        );
        let d_parent = harness
            .project
            .object(owner, "commit", parent_raw.as_bytes());
        let child_raw = format!(
            "tree {tree_oid}\nparent {d_parent}\n\
             author Owner <owner@example.invalid> 1200000011 +0000\n\
             committer Owner <owner@example.invalid> 1200000011 +0000\n\n\
             leaf child\n"
        );
        let d_child = harness
            .project
            .object(owner, "commit", child_raw.as_bytes());

        // Record `d_child` as the last offered commit, then delete `d_parent` while keeping `d_child`!
        let (p_dir, p_rest) = d_parent.split_at(2);
        fs::remove_file(owner.join(".git/objects").join(p_dir).join(p_rest)).unwrap();
        assert!(
            run(harness
                .project
                .plain(owner)
                .args(["cat-file", "-e", &d_child]))
            .status
            .success(),
            "d_child must still exist as a loose commit"
        );
        assert!(
            !run(harness.project.plain(owner).args([
                "rev-list",
                "--count",
                "--max-count=1",
                &d_child,
                "--not",
                &replacement,
                "--"
            ]))
            .status
            .success(),
            "rev-list on d_child must fail when d_parent is missing"
        );

        let mut meta_with_broken_prev = harness.meta();
        meta_with_broken_prev.offers.push(d_child.clone());
        write_copy_metadata(&harness.meta_file, &meta_with_broken_prev).unwrap();

        let mut offer5 =
            prepare_owner_offer(&harness.request(&harness.running_project), || Ok(())).unwrap();
        assert_eq!(offer5.identity().rewrite(), Some(OfferRewrite::Diverged));
        assert_eq!(offer5.identity().previous_commit(), d_child);
        let _ = drain_stream(&mut offer5, 4096);
    }

    #[test]
    fn enforces_disk_reserve_and_size_bounds_before_and_during_creation() {
        let _serial = serial();
        let harness = OfferHarness::new_harmless();
        let owner = &harness.project.owner;
        let meta_before = harness.meta();

        // 1. Real `fstatvfs` reserve check refuses before creation when reserve exceeds free space.
        let mut low_reserve_req = harness.request(&harness.running_project);
        low_reserve_req.disk_reserve_bytes = u64::MAX;
        let err = prepare_owner_offer(&low_reserve_req, || Ok(())).unwrap_err();
        assert_eq!(err.kind, RefusalKind::DiskReserveLow);
        assert_eq!(harness.meta(), meta_before);
        assert_eq!(fs::read_dir(&harness.scratch_dir).unwrap().count(), 0);

        // 2. Reserve drops low DURING `bundle create` and separately DURING bundle verification.
        for fail_at in ["during_bundle_create", "during_verification"] {
            let tripped = Cell::new(false);
            let err = prepare_owner_offer(&harness.request(&harness.running_project), || {
                let entries: Vec<_> = fs::read_dir(&harness.scratch_dir)
                    .unwrap()
                    .map(|e| e.unwrap().path())
                    .collect();
                if let Some(offer_dir) = entries.first() {
                    let has_verify = offer_dir.join("verify.git").exists();
                    let should_fail = match fail_at {
                        "during_bundle_create" => !has_verify,
                        "during_verification" => has_verify,
                        _ => false,
                    };
                    if should_fail {
                        tripped.set(true);
                        return sandyard::reserve::check_disk_above_reserve(
                            &harness.scratch_dir,
                            u64::MAX,
                        );
                    }
                }
                Ok(())
            })
            .unwrap_err();
            assert!(tripped.get(), "{fail_at} did not trigger");
            assert_eq!(err.kind, RefusalKind::DiskReserveLow, "{fail_at}: {err}");
            assert_eq!(
                harness.meta(),
                meta_before,
                "{fail_at} must leave CopyMetadata untouched"
            );
            assert_eq!(
                fs::read_dir(&harness.scratch_dir).unwrap().count(),
                0,
                "{fail_at} left temporary files behind"
            );
        }

        // 3. `SafeGit::check` stops a running Git process group mid-flight and cleans up children.
        let folder = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let pid_path = folder.path().join("pid");
        let line = "trap '' TERM; sleep 60 & echo $! > pid; sleep 60";
        let start = Instant::now();
        let polls = Cell::new(0u32);
        let check_fn = || {
            let n = polls.get() + 1;
            polls.set(n);
            if pid_path.exists() && n >= 3 {
                return Err(sandyard::types::Refusal::new(
                    RefusalKind::DiskReserveLow,
                    "reserve dropped during Git command",
                ));
            }
            Ok(())
        };
        let err = script(folder.path(), line)
            .check(&check_fn)
            .run()
            .unwrap_err();
        assert_eq!(err.kind, RefusalKind::DiskReserveLow);
        assert!(start.elapsed() < Duration::from_secs(5));
        assert!(gone(&pid_path));

        // 4. Oversized bundle stopped DURING Git write by `.max_file` (`prlimit --fsize`) reports
        // that the branch is too large to sync and advises stopping and restarting the yard.
        let incompressible: Vec<u8> = (0..16_384)
            .map(|i: u64| {
                let x = i
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (x >> 56) as u8
            })
            .collect();
        fs::write(owner.join("blob.bin"), &incompressible).unwrap();
        harness.project.commit(owner, "binary payload");

        let mut capped_req = harness.request(&harness.running_project);
        capped_req.max_bundle_bytes = 2048;
        let err = prepare_owner_offer(&capped_req, || Ok(())).unwrap_err();
        assert_eq!(err.kind, RefusalKind::SyncFailed);
        assert!(
            err.message.contains("too large to sync") && err.message.contains("2048 bytes"),
            "{err}"
        );
        let hint = err.hint.unwrap_or_default();
        assert!(
            hint.contains("sandyard stop") && hint.contains("sandyard run"),
            "{hint}"
        );
        assert_eq!(harness.meta(), meta_before);
        assert_eq!(fs::read_dir(&harness.scratch_dir).unwrap().count(), 0);

        // Control: raising `max_bundle_bytes` succeeds on the exact same repository.
        let mut ok_offer =
            prepare_owner_offer(&harness.request(&harness.running_project), || Ok(())).unwrap();
        assert!(ok_offer.identity().bundle_bytes() > 2048);
        let _ = drain_stream(&mut ok_offer, 4096);
    }

    #[test]
    fn an_offer_names_committed_files_whose_names_look_like_secrets() {
        let _serial = serial();
        // Without a new commit, the offer names nothing.
        let harness = OfferHarness::new_harmless();
        let prepared =
            prepare_owner_offer(&harness.request(&harness.running_project), || Ok(())).unwrap();
        assert!(prepared.identity().secrets().is_empty());

        // With a committed `.env`, the offer names it.
        let harness = OfferHarness::new_harmless();
        harness.project.write(".env", "SECRET=1\n");
        harness.project.commit(&harness.project.owner, "add .env");
        let first =
            prepare_owner_offer(&harness.request(&harness.running_project), || Ok(())).unwrap();
        assert_eq!(first.identity().secrets(), ["\".env\""]);
        // The first offer was prepared but not delivered: the second still names it,
        // because the names are taken against the base, not the first tip.
        let second =
            prepare_owner_offer(&harness.request(&harness.running_project), || Ok(())).unwrap();
        assert_eq!(second.identity().secrets(), ["\".env\""]);
    }
}
