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
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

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
            fs::write(&path, line).unwrap();
            fs::set_permissions(&path, Permissions::from_mode(0o755)).unwrap();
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
grep one | -
hash-object --stdin --path=data.clean | filter-clean
ls-files | -
ls-tree -r OK | -
rev-list OK | -
rev-list --objects --quiet OK | -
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
    let mut seen = BTreeSet::new();
    for line in CARELESS.lines() {
        let (words, trap) = line.split_once(" | ").unwrap();
        let words = words.replace("OK", &tip).replace("FILE", bundle);
        let words: Vec<_> = words.split(' ').collect();
        seen.insert(words[0].to_owned());
        // The control comes first, because the last line lands the commit.
        project.clear();
        let plain = run(project.plain(owner).arg("--no-optional-locks").args(&words));
        let sprung = trap == "-" || project.did_run(trap);
        assert!(sprung, "{line}: {:?} {plain:?}", project.ran());

        if words[0] == "merge" {
            // The edit of the owner is in the way of the merge.
            project.must(owner, &["checkout", "-q", "HEAD", "--", "data.clean"]);
        }
        project.clear();
        let output = SafeGit::owner(&place).args(&words).run().unwrap();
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
        ("ls-files -v -z".into(), String::new()),
        (
            format!(
                "bundle create -q --version=2 {}/bundle HEAD~1..refs/heads/main",
                project.root.display()
            ),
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
        (
            format!("rev-list --max-count=1 {head} --not refs/heads/other --"),
            String::new(),
        ),
        (
            format!("rev-list --count {head} --not {head}~1 --"),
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
        "bundle create --all /x",
        "bundle create --progress /x HEAD",
        "cat-file --textconv HEAD:kept.txt",
        "cat-file --te HEAD:kept.txt",
        "cat-file -p HEAD",
        "cat-file --batch",
        "check-attr --all data.clean",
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
        r#""Make one with `git switch -c NAME`.""#,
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
            "handover.rs",
            r#""Ask the agent to bring its work together with that commit:\n  git merge {base}""#,
        ),
        (
            "update.rs",
            r#"let restore = format!("git restore --staged --source={branch}");"#,
        ),
        (
            "update.rs",
            r#"("D", "git rm -q --cached --ignore-unmatch"),"#,
        ),
        (
            "update.rs",
            r#""\n  git {list} {base} {branch} -- {} | {command} --pathspec-from-file=- \"#,
        ),
    ];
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
                let known = known
                    .iter()
                    .any(|(file, text)| path.ends_with(file) && line.trim() == *text);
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
