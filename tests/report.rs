mod helpers;
use helpers::git as test_git;

use sandyard::{
    report::*,
    types::{RiskCategory::*, *},
};
use std::{
    ffi::OsStr,
    fs,
    os::unix::{
        ffi::OsStrExt,
        fs::{PermissionsExt, symlink},
    },
    path::Path,
    process::Command,
};

fn git(dir: &Path, args: &[&str]) -> String {
    let result = test_git::git_command(dir)
        .env("HOME", dir)
        .args([
            "-c",
            "user.name=Tester",
            "-c",
            "user.email=test@example.invalid",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{args:?} {}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap().trim().into()
}
fn fixture() -> (tempfile::TempDir, String) {
    let temp = tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
    let p = temp.path();
    git(p, &["init", "-qb", "main"]);
    git(p, &["commit", "--allow-empty", "-qm", "base"]);
    let base = git(p, &["rev-parse", "HEAD"]);
    (temp, base)
}
fn summary(p: &Path, base: &str) -> HandoverSummary {
    HandoverSummary {
        given: vec![],
        admitted: Default::default(),
        review_repo_dir: p.join(".git"),
        base_commit: base.into(),
        head_commit: git(p, &["rev-parse", "HEAD"]),
        commit_count: 1,
        uncommitted_count: 3,
        more_uncommitted: false,
        left_behind: vec![],
        other_branch_count: 0,
        worktrees: Default::default(),
        left: Default::default(),
        unpacked_bytes: 4,
        folder_mark: String::new(),
    }
}
fn read(p: &Path, base: &str) -> ReviewReport {
    build_review_report(&summary(p, base), "main").unwrap()
}
fn commit(p: &Path, message: &str) -> String {
    git(p, &["add", "-A"]);
    git(p, &["commit", "--allow-empty", "-qm", message]);
    git(p, &["rev-parse", "HEAD"])
}
/// Writes a file and the folders above it.
fn put(p: &Path, name: impl AsRef<OsStr>, text: impl AsRef<[u8]>) {
    let file = p.join(name.as_ref());
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(file, text).unwrap();
}
fn full(p: &Path, report: &ReviewReport) -> String {
    let mut out = vec![];
    write_diff(&p.join(".git"), report, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}
/// The details of one risk, or nothing when it is not listed.
fn risk(report: &ReviewReport, kind: RiskCategory, path: &str) -> Option<(String, usize)> {
    let found = |r: &&RiskItem| r.category == kind && r.path.to_string() == path;
    report.risks.iter().find(found).map(|r| {
        let details: Vec<_> = r.details.iter().map(ToString::to_string).collect();
        (details.join(", "), r.commit_count)
    })
}

#[test]
fn agent_start_files_are_named_as_risks_on_add_and_change() {
    let (temp, mut base) = fixture();
    let p = temp.path();
    let names = [
        (
            AgentSetting,
            "AGENTS.md",
            "Agents can read this as instructions",
        ),
        (Executable, ".venv/bin/python", "OMP can start this program"),
        (
            AgentSetting,
            "CLAUDE.local.md",
            "Claude can read this as instructions",
        ),
        (
            AgentSetting,
            "CLAUDE.md",
            "Claude can read this as instructions",
        ),
    ];
    for text in ["new", "changed"] {
        for (_, path, _) in names {
            put(p, path, text);
        }
        put(p, ".venv/bin/python-old", text);
        put(p, "notes/CLAUDE.local.md.old", text);
        let head = commit(p, text);
        let report = read(p, &base);
        let shown = format_review_report(&report);
        for (kind, path, detail) in names {
            assert_eq!(
                risk(&report, kind, path),
                Some((detail.into(), 1)),
                "{shown}"
            );
            assert!(
                shown.contains(&format!("\"{path}\" ({detail}, 1 commit)")),
                "{shown}"
            );
        }
        assert!(risk(&report, Executable, ".venv/bin/python-old").is_none());
        assert!(risk(&report, AgentSetting, "notes/CLAUDE.local.md.old").is_none());
        base = head;
    }
    for (_, path, _) in names {
        fs::remove_file(p.join(path)).unwrap();
    }
    commit(p, "removed");
    let removed = format_review_report(&read(p, &base));
    for (_, _, detail) in names {
        assert!(!removed.contains(detail), "{removed}");
    }
}

#[test]
fn a_link_above_the_program_of_omp_is_named_as_a_risk() {
    const THROUGH: &str = "OMP can start a program through this link";
    for (at, to, program) in [
        (".venv", "tools", "tools/bin/python"),
        (".venv/bin", "../tools", "tools/python"),
    ] {
        let (temp, base) = fixture();
        let p = temp.path();
        put(p, program, "other program");
        link(p, at, to);
        // The path that OMP starts leads to the program in the other folder.
        assert_eq!(text_at(p, ".venv/bin/python"), "other program", "{at}");
        let added = commit(p, "a link");
        let report = read(p, &base);
        let shown = format_review_report(&report);
        assert_eq!(
            risk(&report, Executable, at),
            Some((THROUGH.into(), 1)),
            "{shown}"
        );
        assert!(
            shown.contains(&format!("\"{at}\" ({THROUGH}, 1 commit)")),
            "{shown}"
        );
        // What is said about a `.venv` without this stays.
        assert!(risk(&report, DependencyFolder, ".venv").is_some());

        // A changed link is named too, also when it leaves the project.
        link(p, at, "../../elsewhere");
        let changed = commit(p, "another end");
        let report = read(p, &added);
        assert_eq!(risk(&report, Executable, at), Some((THROUGH.into(), 1)));
        assert_eq!(links(&report), [at]);

        fs::remove_file(p.join(at)).unwrap();
        commit(p, "removed");
        let removed = format_review_report(&read(p, &changed));
        assert!(!removed.contains(THROUGH), "{removed}");
    }

    // Folders without the program, and links in other places, give no line.
    let (temp, base) = fixture();
    let p = temp.path();
    put(p, ".venv/bin/activate", "");
    put(p, ".venv/lib/module.py", "");
    link(p, "sub/.venv", "../tools");
    link(p, ".venv-old", "tools");
    link(p, ".venv/lib64", "lib");
    commit(p, "ordinary folders");
    let report = read(p, &base);
    let shown = format_review_report(&report);
    assert!(!shown.contains(THROUGH), "{shown}");
    assert!(report.risks.iter().all(|r| r.category != Executable));
}

#[test]
fn a_later_change_behind_an_omp_link_is_a_startup_risk() {
    let (temp, _) = fixture();
    let p = temp.path();
    link(p, ".venv", "tools");
    link(p, "tools/bin", "../versions/current");
    link(p, "versions/current/python", "../python3");
    put(p, "versions/python3", "first");
    let base = commit(p, "links already on the branch");
    assert_eq!(text_at(p, ".venv/bin/python"), "first");
    put(p, "versions/python3", "second");
    commit(p, "replace the program");
    put(p, "versions/python3", "third");
    put(p, "versions/python3-old", "unrelated");
    let tip = commit(p, "replace it again");
    assert_eq!(text_at(p, ".venv/bin/python"), "third");
    // The reviewed tree decides, even if the worktree has a different link now.
    link(p, ".venv", "elsewhere");
    let report = read(p, &base);
    let detail = "OMP can start this program through .venv/bin/python";
    assert_eq!(
        risk(&report, Executable, "versions/python3"),
        Some((detail.into(), 2))
    );
    assert!(
        report
            .risks
            .iter()
            .any(|r| r.path.as_str() == "versions/python3" && r.runs_itself)
    );
    assert!(risk(&report, Executable, "versions/python3-old").is_none());
    assert!(risk(&report, Executable, ".venv").is_none());

    link(p, ".venv", "tools");
    link(p, "tools/bin", "../other");
    commit(p, "redirect the second link");
    let report = read(p, &tip);
    assert_eq!(
        risk(&report, Executable, "tools/bin"),
        Some(("OMP can start a program through this link".into(), 1))
    );
    assert!(risk(&report, Executable, "versions/python3").is_none());
}

/// `diff` says this whenever the owner has taken something back.
const NOT_ALL: &str = "Your branch once had commits that it does not have any more, and Sandyard does \
                       not see every way in which something of them can come back, for example a \
                       squash after a change of the same file. So look for what you have removed \
                       before you land.\n";

/// The owner has taken back a commit with a file, and the agent's work has the same version of it in
/// another commit, however that came.
#[test]
fn files_that_the_owner_has_taken_back_are_named() {
    let (temp, _) = fixture();
    let p = temp.path();
    let top = |text: &str| {
        let text = text.split_once("Risks\n").unwrap().0;
        text.to_owned()
    };
    put(p, "shared", "1\n");
    put(p, "older", "1\n");
    commit(p, "Start");
    for (name, text) in [
        ("secret \u{1b}", "key\n"),
        ("empty", ""),
        ("reworded", "r\n"),
        ("shared", "2\n"),
    ] {
        put(p, name, text);
    }
    let old = commit(p, "With a secret");
    git(p, &["branch", "old"]);
    git(p, &["reset", "-q", "--hard", "HEAD~"]);
    put(p, "reworded", "r\n");
    let base = commit(p, "Without it");
    let named = |files: &str| {
        format!(
            "Your branch had these files in the same version, and does not have them any more, but \
             commits of the agent do. `sandyard land` would bring them back:\n{files}If you do not \
             want that, ask the agent to take them out of all its commits, and run `sandyard diff` \
             again.\n{NOT_ALL}"
        )
    };
    let secret = format!("  \"secret \\x1b\" from {old} With a secret\n");
    let shown = || {
        let mut summary = summary(p, &base);
        summary.given = vec![old.clone()];
        top(&format_review_report(
            &build_review_report(&summary, "main").unwrap(),
        ))
    };
    let pick = ["cherry-pick", "-n", "old"];
    let mine = || commit(p, "Mine");

    // The same commit itself is named as a commit, and its files are not named once more.
    git(p, &["merge", "-q", "-m", "Both", "-X", "ours", "old"]);
    let itself = shown();
    assert!(
        itself.starts_with("Your branch had these commits"),
        "{itself}"
    );
    assert!(itself.contains(&format!("\n  {old} With a secret\n")));
    assert!(!itself.contains("these files"), "{itself}");

    // A squash, a pick without a commit, and one with another name and author.
    for way in ["squash", "pick", "other name", "deleted again"] {
        git(p, &["reset", "-q", "--hard", &base]);
        git(p, &["clean", "-qfd"]);
        match way {
            "squash" => drop(git(p, &["merge", "-q", "--squash", "-X", "ours", "old"])),
            _ => drop(git(p, &pick)),
        }
        put(p, "own", "own\n");
        if way == "other name" {
            git(p, &["mv", "secret \u{1b}", "harmless"]);
        }
        mine();
        if way == "deleted again" {
            fs::remove_file(p.join("secret \u{1b}")).unwrap();
            commit(p, "Not here");
        }
        let (empty, shared) = (
            format!("  \"empty\" from {old} With a secret\n"),
            format!("  \"shared\" from {old} With a secret\n"),
        );
        let files = match way {
            "other name" => format!(
                "{empty}{}{shared}",
                secret.replace("secret \\x1b", "harmless")
            ),
            _ => format!("{empty}{secret}{shared}"),
        };
        assert_eq!(shown(), named(&files), "{way}");
    }

    // The control: the agent's own files, also an empty one and one that the owner still has.
    git(p, &["reset", "-q", "--hard", &base]);
    git(p, &["clean", "-qfd"]);
    put(p, "own", "own\n");
    put(p, "other empty", "");
    put(p, "copy of reworded", "r\n");
    mine();
    assert_eq!(shown(), NOT_ALL);

    // Git has deleted the commit, so there is nothing to compare with.
    git(p, &["branch", "-qD", "old"]);
    git(p, &["reflog", "expire", "--expire=now", "--all"]);
    git(p, &["gc", "-q", "--prune=now"]);
    let deleted = format!(
        "Your branch once ended at these commits, and your Git has deleted them. So Sandyard cannot \
         tell whether the agent's work has something of them:\n  {old}\n{NOT_ALL}"
    );
    assert_eq!(shown(), deleted);
}

#[test]
fn each_restored_empty_file_matches_only_its_own_name() {
    for unrelated in [false, true] {
        let (temp, base) = fixture();
        let p = temp.path();
        let names = ["a/__init__.py", "b/__init__.py"];
        for name in names {
            put(p, name, "");
        }
        let old = commit(p, "markers");
        git(p, &["reset", "-q", "--hard", &base]);
        if unrelated {
            put(p, "unchanged", "");
        }
        let base = commit(p, "without markers");
        for name in names {
            put(p, name, "");
        }
        put(p, "another empty file", "");
        commit(p, "restored");
        let mut handover = summary(p, &base);
        handover.given.push(old.clone());
        let found = build_review_report(&handover, "main").unwrap().taken_back;
        assert!(found.commits.is_empty());
        let restored: Vec<_> = found
            .files
            .iter()
            .map(|(path, source)| {
                assert_eq!(source.oid, old);
                path.as_str()
            })
            .collect();
        assert_eq!(restored, names, "unrelated file in base: {unrelated}");
    }
}

/// The owner has taken back three commits and changed another line of the same file. The agent makes
/// them again, so each file has a version that nobody had before, or one that the owner has too.
#[test]
fn commits_that_the_agent_has_made_again_are_named() {
    let (temp, _) = fixture();
    let p = temp.path();
    let lines = |first: &str| format!("{first}\n{}", "line\n".repeat(9));
    put(p, "config", lines("one"));
    put(p, "script", "#!/bin/sh\n");
    put(p, "private", "key\n");
    let start = commit(p, "Start");
    put(p, "config", lines("one") + "TOKEN\n");
    commit(p, "Set the token");
    fs::set_permissions(p.join("script"), fs::Permissions::from_mode(0o755)).unwrap();
    commit(p, "Only the mode");
    git(p, &["mv", "private", "public"]);
    let old = commit(p, "Only a move");
    git(p, &["reset", "-q", "--hard", &start]);
    put(p, "config", lines("another one"));
    let base = commit(p, "Another line");
    let shown = || {
        let mut summary = summary(p, &base);
        summary.given = vec![old.clone()];
        let text = format_review_report(&build_review_report(&summary, "main").unwrap());
        text.split_once("Risks\n").unwrap().0.to_owned()
    };
    for way in ["rebase", "cherry-pick", "squash"] {
        match way {
            "rebase" => {
                git(p, &["reset", "-q", "--hard", &old]);
                put(p, "own", "own\n");
                commit(p, "Mine");
                git(p, &["rebase", "-q", &base]);
            }
            _ => {
                git(p, &["reset", "-q", "--hard", &base]);
                git(p, &["cherry-pick", &format!("{start}..{old}")]);
                if way == "squash" {
                    git(p, &["reset", "-q", "--soft", &base]);
                }
                put(p, "own", "own\n");
                commit(p, "Mine");
            }
        }
        let config = fs::read_to_string(p.join("config")).unwrap();
        assert_eq!(config, lines("another one") + "TOKEN\n", "the control");
        if way == "squash" {
            // This limit has a name, and the sentence is there without any finding.
            assert_eq!(shown(), NOT_ALL);
            continue;
        }
        let number = |at: &str| git(p, &["rev-parse", at]).trim().to_owned();
        let expected = format!(
            "Your branch had these commits and does not have them any more, but the agent's work \
             does. `sandyard land` would bring them back:\n  {} Only a move\n  {} Only the mode\n  \
             {} Set the token\nIf you do not want that, ask the agent to take them out of its \
             branch, and run `sandyard diff` again.\n{NOT_ALL}",
            number("HEAD~1"),
            number("HEAD~2"),
            number("HEAD~3")
        );
        assert_eq!(shown(), expected, "{way}");
    }
}

#[test]
fn history_includes_index_only_and_reverted_changes() {
    let (temp, base) = fixture();
    let p = temp.path();
    for name in [
        ".HuSkY/start",
        "a/.CoDeX/config",
        "a/.vscode/tasks.json",
        "a/.github/workflows/build.yml",
        "a/.cargo/config.toml",
        "node_modules/a",
        "node_modules/b",
        "package.json",
        "test",
        "a/Makefile",
        "a/.gitmodules",
        "a/.envrc",
        "a/CLAUDE.md",
        "a/.mcp.json",
        "a/.grok/settings",
    ] {
        fs::create_dir_all(p.join(name).parent().unwrap()).unwrap();
        fs::write(p.join(name), "ordinary").unwrap();
    }
    for (name, to) in [
        ("a/out", "../../other"),
        ("a/in", "../test"),
        ("a/git", "../.Git/config"),
        ("abs", "/example"),
    ] {
        symlink(to, p.join(name)).unwrap();
    }
    git(p, &["add", "."]);
    git(p, &["update-index", "--chmod=+x", "test"]);
    let blob = git(p, &["hash-object", "-w", "test"]);
    git(
        p,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("100644,{blob},AGENTS.md"),
        ],
    );
    git(p, &["commit", "-qm", "first"]);
    assert!(!p.join("AGENTS.md").exists());
    git(p, &["read-tree", &base]);
    git(p, &["commit", "-qm", "undo"]);
    let report = read(p, &base);
    assert_eq!(report.commits.len(), 2);
    for (category, path) in [
        (Executable, "test"),
        (GitHook, ".HuSkY/start"),
        (HookInstaller, "package.json"),
        (AgentSetting, "AGENTS.md"),
        (AgentSetting, "a/.CoDeX/config"),
        (AgentSetting, "a/.grok/settings"),
        (EditorTask, "a/.vscode/tasks.json"),
        (EditorTask, "a/.envrc"),
        (BuildScript, "a/.github/workflows/build.yml"),
        (BuildScript, "a/.cargo/config.toml"),
        (BuildScript, "a/Makefile"),
        (GitConfiguration, "a/.gitmodules"),
        (ExternalSymlink, "abs"),
        (ExternalSymlink, "a/git"),
        (ExternalSymlink, "a/out"),
    ] {
        assert!(
            risk(&report, category, path).is_some(),
            "{category:?} {path}"
        );
    }
    assert_eq!(risk(&report, ExternalSymlink, "a/in"), None);
    assert_eq!(
        risk(&report, DependencyFolder, "node_modules"),
        Some(("2 files, includes removed files".into(), 2))
    );
    let summary = format_review_report(&report);
    assert!(summary.starts_with("Risks\n  Git hooks"));
    assert!(summary.ends_with("Left in the yard: 3 uncommitted files\n"));
}

#[test]
fn merge_and_binary_contents_are_visible_and_escaped() {
    let (temp, base) = fixture();
    let p = temp.path();
    git(p, &["checkout", "-qb", "side"]);
    git(p, &["commit", "--allow-empty", "-qm", "side"]);
    git(p, &["checkout", "-q", "main"]);
    git(p, &["commit", "--allow-empty", "-qm", "main"]);
    assert!(format_review_report(&read(p, &base)).starts_with("Risks\n  none\n"));
    git(p, &["merge", "--no-commit", "side"]);
    fs::write(p.join(".gitattributes"), "* -diff -text\n").unwrap();
    fs::write(p.join("build.rs"), "merge only\n").unwrap();
    fs::write(p.join(OsStr::from_bytes(b"bad\n\xff")), b"\0binary\t\x1b").unwrap();
    git(p, &["add", "."]);
    git(p, &["commit", "-qm", "subject\x1b\u{202e}\u{200b}"]);
    let report = read(p, &base);
    assert_eq!(report.files_changed, 3);
    assert!(risk(&report, BuildScript, "build.rs").is_some());
    let short = format_review_report(&report);
    assert!(short.contains(r"subject\x1b\u{202e}\u{200b}"));
    assert!(!short.contains("merge only"));
    // Plain Git hides the merge, and shows no text of the marked file.
    let plain = git(p, &["log", "-p", "-1"]);
    assert!(!plain.contains("merge only"), "{plain}");
    let plain = git(p, &["show", "-m", "--format=", "HEAD"]);
    assert!(!plain.contains("merge only") && plain.contains("Binary files"));
    let full = full(p, &report);
    assert_eq!(full.matches("+merge only").count(), 2);
    assert!(full.contains("+\\x00binary\t\\x1b"));
    assert!(!full.contains(['\x1b', '\u{202e}', '\u{200b}']));
    let mut limited = vec![0; short.len() + 1];
    let err = write_diff(&p.join(".git"), &report, &mut limited.as_mut_slice()).unwrap_err();
    assert_eq!(err.code, "output-failed");
    assert!(err.message.contains("failed to write whole buffer"));
}

#[test]
fn quotes_in_the_patch_stay_as_they_are() {
    let (temp, base) = fixture();
    let p = temp.path();
    // A typed `\x1b` and `\"`, a real ESC, and a real U+202E, each on one line.
    put(
        p,
        "quotes",
        b"say \"hi\"\na typed \\x1b and \\\"\na\x1bb\na\xe2\x80\xaeb\n",
    );
    commit(p, "With quotes");
    let out = full(p, &read(p, &base));
    // The quotes of the patch are the quotes of the commit.
    assert!(out.contains("+say \"hi\"\n"), "{out}");
    // A typed backslash is still doubled, so the escapes below cannot pass for the
    // same letters typed in the file.
    assert!(out.contains(r#"+a typed \\x1b and \\""#), "{out}");
    // A real control or invisible character is still shown as an escape.
    assert!(out.contains(r"+a\x1bb"), "{out}");
    assert!(out.contains(r"+a\u{202e}b"), "{out}");
    assert!(!out.contains(['\x1b', '\u{202e}']), "{out}");
}

/// The line of Sandyard above the patch.
const SHOWN_TWICE: &str = r"Every backslash in the patch below is shown twice: read `\\` as one `\`. A single `\` begins an escape, such as `\x1b` for a control character.";

#[test]
fn a_doubled_backslash_is_announced_above_the_patch_where_no_work_can_say_it() {
    let (temp, base) = fixture();
    let p = temp.path();
    // The words of the line, once as they are and once so that they would look right when doubled.
    let halved = SHOWN_TWICE.replace(r"\\", r"\");
    let without = SHOWN_TWICE.replace('\\', "");
    let said = |out: &str| -> Vec<usize> {
        let own = "Every backslash in the patch";
        let lines = out.lines().enumerate();
        lines
            .filter(|(_, line)| line.starts_with(own))
            .map(|(n, _)| n)
            .collect()
    };

    // The control: a carriage return is shown as an escape, and Git has a word of its own about the
    // end of the file, but no backslash of the work was doubled. So there is no such line, whatever
    // the work says.
    put(p, "plain", format!("{without}\n\r{without}"));
    commit(p, &format!("{without}\n\n{without}\n"));
    let out = full(p, &read(p, &base));
    assert!(out.contains(&format!("\n+{without}\n")), "{out}");
    let end = format!("\n+\\r{without}\n\\\\ No newline at end of file\n");
    assert!(out.contains(&end), "{out}");
    assert_eq!(said(&out), [0; 0], "{out}");

    // One backslash, in the last line of the work.
    put(
        p,
        "code.py",
        format!("{}print('a\\b')\n", "x\n".repeat(100_000)),
    );
    let head = commit(p, "code");
    let out = full(p, &read(p, &base));
    assert!(out.contains("\n+print('a\\\\b')\n"));
    let border = format!("==== The report ends here. Below are the commits up to {head} ====");
    let lines: Vec<_> = out.lines().collect();
    let at = lines.iter().position(|line| *line == border).unwrap();
    assert_eq!(lines[at - 1], SHOWN_TWICE);
    assert_eq!(said(&out), [at - 1]);

    // The work says the same words everywhere that it can: they never stand alone in a line.
    for text in [SHOWN_TWICE, &halved] {
        put(p, text.replace('/', " "), format!("{text}\n"));
        put(p, "copy", format!("{text}\n{text}"));
        let author = format!("user.name={text}");
        git(p, &["add", "-A"]);
        let message = format!("{text}\n\n{text}\n{text}");
        git(p, &["-c", &author, "commit", "-qm", &message]);
    }
    let out = full(p, &read(p, &base));
    let lines: Vec<_> = out.lines().collect();
    let borders = |line: &&str| line.starts_with("==== The report ends here.");
    let at = lines.iter().position(borders).unwrap();
    assert_eq!(lines.iter().filter(|line| **line == SHOWN_TWICE).count(), 1);
    assert_eq!((lines[at - 1], said(&out)), (SHOWN_TWICE, vec![at - 1]));
    assert!(out.contains(&format!("\n+{}\n", SHOWN_TWICE.replace('\\', r"\\"))));
}

#[test]
fn the_backslash_note_counts_only_the_context_that_git_shows() {
    let (temp, _) = fixture();
    let p = temp.path();
    let start = "  one\\two\nfirst\nsecond\nthird\n";
    put(p, "notes", start);
    let base = commit(p, "base");

    // Just outside the three lines of context. The escape for a real control character
    // in the added line must not trigger the note either.
    let body = format!("{start}new\x1b\n");
    put(p, "notes", &body);
    let next = commit(p, "append");
    let out = full(p, &read(p, &base));
    assert!(
        out.contains("\n first\n second\n third\n+new\\x1b\n"),
        "{out}"
    );
    assert!(!out.contains('\x1b'));
    assert!(!out.contains("one\\\\two"), "{out}");
    assert!(!out.contains(SHOWN_TWICE), "{out}");

    // Change a line closer to the top. Only unchanged context has a backslash.
    put(p, "notes", body.replace("third", "three"));
    commit(p, "edit");
    let out = full(p, &read(p, &next));
    assert!(out.contains("\n   one\\\\two\n"), "{out}");
    assert!(out.contains(SHOWN_TWICE), "{out}");
}

#[test]
fn five_thousand_risks_are_counted() {
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        eprintln!("SKIPPED five_thousand_risks_are_counted: outside GitHub Actions");
        return;
    }
    let (temp, base) = fixture();
    let p = temp.path();
    fs::create_dir(p.join(".agents")).unwrap();
    for n in 0..5000 {
        fs::write(p.join(format!(".agents/{n}")), "").unwrap();
    }
    git(p, &["add", "."]);
    git(p, &["commit", "-qm", "many"]);
    let report = read(p, &base);
    assert_eq!(report.risks.len(), 5000);
    assert!(format_review_report(&report).contains("WARNING: 4800 more of the most"));
}

#[test]
fn hooks_cannot_crowd_out_other_kinds_or_count_one_commit_twice() {
    let (temp, _) = fixture();
    let p = temp.path();
    fs::write(p.join("run"), "old").unwrap();
    git(p, &["add", "run"]);
    git(p, &["update-index", "--chmod=+x", "run"]);
    git(p, &["commit", "-qm", "base script"]);
    let base = git(p, &["rev-parse", "HEAD"]);
    fs::create_dir(p.join(".husky")).unwrap();
    for n in 0..25 {
        fs::write(p.join(format!(".husky/{n}")), "").unwrap();
    }
    fs::write(p.join("AGENTS.md"), "first").unwrap();
    fs::write(p.join("run"), "new").unwrap();
    git(p, &["add", "."]);
    git(p, &["update-index", "--chmod=+x", "run"]);
    git(p, &["commit", "-qm", "change"]);
    git(p, &["rm", "AGENTS.md"]);
    git(p, &["commit", "-qm", "remove"]);
    let text = format_review_report(&read(p, &base));
    assert!(text.contains("Git hooks can run when you commit (25)"));
    assert!(text.contains("\n    5 more are not named\n"), "{text}");
    assert_eq!(text.matches("\".husky/").count(), 20);
    assert_eq!(text.matches("\"AGENTS.md\"").count(), 1);
    assert!(text.contains("removed, 2 commits"));
    assert!(text.contains("executable, changed, 1 commit"));
}

#[test]
fn only_complete_output_counts_for_this_head_base_and_branch() {
    use sandyard::yards::{read_copy_metadata, write_copy_metadata};
    use std::io::{self, Write};
    /// Takes everything, and breaks only at the flush after the last line.
    struct BrokenFlush(bool);
    impl Write for BrokenFlush {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0 |= String::from_utf8_lossy(bytes).contains("End of the commits");
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            let closed = io::Error::new(io::ErrorKind::BrokenPipe, "closed at flush");
            if self.0 { Err(closed) } else { Ok(()) }
        }
    }
    let (temp, base) = fixture();
    let p = temp.path();
    fs::write(p.join("file"), "test").unwrap();
    git(p, &["add", "file"]);
    git(p, &["commit", "-qm", "change"]);
    // The note lies in the folder of its yard, whose name goes into the review.
    let yard = p.join("yard-1");
    fs::create_dir(&yard).unwrap();
    let path = yard.join("metadata");
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&yard, fs::Permissions::from_mode(0o700)).unwrap();
    let mut summary = summary(p, &base);
    summary.folder_mark = "a".repeat(32);
    let meta = CopyMetadata {
        offers: Vec::new(),
        review: None,
        base_commit: base.clone(),
        branch: "main".into(),
        place: RecordedPlace {
            worktree: p.into(),
            git_dir: p.join(".git"),
            common_dir: p.join(".git"),
        },
        reviewed_commit: None,
        reviewed_base: None,
        reviewed_branch: None,
        places_left_behind: 0,
        landing_started: None,
        landing_unsure: None,
        landed: None,
        given: vec![],
        taken_over: vec![],
        told: vec![],
        finished_review: None,
        uncommitted_excluded: vec![],
        secret_warnings: vec![],
        has_submodules: false,
        has_git_lfs: false,
        neutral_author: false,
        last_run: None,
        last_landing: None,
    };
    write_copy_metadata(&path, &meta).unwrap();
    let mut buf = vec![];
    show_and_record(&path, &summary, &mut buf).unwrap();
    let mut seen = read_copy_metadata(&path).unwrap();
    let head = &summary.head_commit;
    assert!(review_matches(&seen, head));
    assert!(!review_matches(&seen, &meta.base_commit));
    // Only for `ls`, which compares its mark with the one that the folder has from the beginning. No
    // review counts because of it.
    let shown = FinishedReview {
        copy: "metadata".into(),
        branch: "main".into(),
        end: head.clone(),
        mark: summary.folder_mark.clone(),
    };
    assert_eq!(seen.finished_review.as_ref(), Some(&shown));
    let not_reviewed = CopyMetadata {
        finished_review: Some(shown.clone()),
        ..meta.clone()
    };
    seen.branch = "side".into();
    assert!(!review_matches(&seen, head));
    seen.branch = meta.branch.clone();
    seen.base_commit = head.clone();
    assert!(!review_matches(&seen, head));
    let mut short = vec![0; buf.len() - 1];
    let err = show_and_record(&path, &summary, &mut short.as_mut_slice()).unwrap_err();
    assert!(err.message.contains("failed to write whole buffer"));
    assert_eq!(read_copy_metadata(&path).unwrap(), not_reviewed);
    let err = show_and_record(&path, &summary, &mut BrokenFlush(false)).unwrap_err();
    assert!(err.message.contains("closed at flush"), "{err:?}");
    assert_eq!(err.code, "output-failed");
    assert_eq!(read_copy_metadata(&path).unwrap(), not_reviewed);

    // Another handover than the one that this copy began with.
    let other = CopyMetadata {
        base_commit: summary.head_commit.clone(),
        ..meta.clone()
    };
    write_copy_metadata(&path, &other).unwrap();
    let mut out = vec![];
    let err = show_and_record(&path, &summary, &mut out).unwrap_err();
    assert_eq!(err.message, "Review base changed.");
    assert!(out.is_empty());
    assert_eq!(read_copy_metadata(&path).unwrap(), other);

    // A head behind the base has no commits to show, and counts neither as empty nor as seen.
    let newer = CopyMetadata {
        base_commit: std::mem::replace(&mut summary.head_commit, base),
        ..meta
    };
    summary.base_commit = newer.base_commit.clone();
    write_copy_metadata(&path, &newer).unwrap();
    let mut out = vec![];
    let err = show_and_record(&path, &summary, &mut out).unwrap_err();
    assert_eq!(err.kind, RefusalKind::BranchMoved);
    assert!(out.is_empty());
    assert_eq!(read_copy_metadata(&path).unwrap(), newer);
    summary.head_commit = summary.base_commit.clone();
    summary.folder_mark = "b".repeat(32);
    show_and_record(&path, &summary, &mut out).unwrap();
    assert!(out.starts_with(b"No new commits\n"));
    // Nothing to land, and `ls` knows that it is nothing.
    let nothing = FinishedReview {
        end: newer.base_commit.clone(),
        mark: summary.folder_mark.clone(),
        ..shown.clone()
    };
    let expected = CopyMetadata {
        finished_review: Some(nothing),
        ..newer
    };
    assert_eq!(read_copy_metadata(&path).unwrap(), expected);
}

#[test]
fn nothing_from_a_commit_reaches_the_screen_unescaped() {
    const BAD: &str = "\u{1b}[?1049h\u{1b}[8m\r\nPLANTED\n\u{202e}\u{9b}\u{2028}\u{200b}";
    const SHOWN: &str = r"\x1b[?1049h\x1b[8m\r\nPLANTED\n\u{202e}\u{9b}\u{2028}\u{200b}";
    let (temp, _) = fixture();
    let p = temp.path();
    put(p, "was", "");
    let base = commit(p, "base");
    // One name of each kind, each in a folder with a bad name, and each way to name a risk.
    for name in [
        ".husky/BAD",
        "BAD/package.json",
        "BAD/.claude/BAD",
        "BAD.code-workspace",
        "BAD/.git-hooks/BAD",
        "BAD/Makefile",
        "BAD/.gitconfig",
        "BAD/node_modules/BAD",
        ".github/workflows/BAD",
        "BAD.instructions.md",
        ".huskyrcBAD",
        "BAD.txt",
    ] {
        put(p, name.replace("BAD", BAD), BAD);
    }
    symlink(format!("../../{BAD}out"), p.join(format!("{BAD}link"))).unwrap();
    symlink(format!("{BAD}link/x"), p.join("through")).unwrap();
    symlink(format!("/{BAD}first"), p.join("link")).unwrap();
    git(p, &["add", "-A"]);
    git(
        p,
        &["update-index", "--chmod=+x", &format!("{BAD}/Makefile")],
    );
    let author = format!("--author={BAD}author <{BAD}mail@example.invalid>");
    let message = format!("{BAD}subject\n\n{BAD}body");
    git(
        p,
        &[
            "commit",
            "-q",
            &author,
            "-m",
            &message,
            "--cleanup=verbatim",
        ],
    );

    let mut handover = summary(p, &base);
    // The handover has escaped these names, and nothing is escaped twice. The report does not rely
    // on it, so the second name is a raw one.
    let name = format!("{BAD}branch \"x");
    let name = sandyard::escape::escape_untrusted(name.as_bytes(), 180);
    handover.left_behind = vec![(name, 1), (format!("{BAD}raw"), 2)];
    let report = build_review_report(&handover, &format!("{BAD}own")).unwrap();
    let short = format_review_report(&report);
    let full = full(p, &report);
    assert!(full.starts_with(&short));
    for text in [&short, &full] {
        for c in text.chars() {
            let hidden = c.is_control() && !matches!(c, '\n' | '\t');
            let moves = matches!(c, '\u{2028}' | '\u{202e}' | '\u{200b}');
            assert!(!hidden && !moves, "{c:?} in {text}");
        }
        // Only text that has lines of its own keeps them, and these never begin with the text.
        assert!(!text.lines().any(|l| l.starts_with("PLANTED")), "{text}");
    }
    // The control: each text has arrived, in its escaped form.
    for name in [
        format!("\"{SHOWN}.code-workspace\""),
        format!("\"{SHOWN}/.claude/{SHOWN}\""),
        format!("\"{SHOWN}/node_modules\""),
        format!("to \"/{SHOWN}first\""),
        format!("to \"../../{SHOWN}out\""),
        format!("ends outside the project at \"../../{SHOWN}out"),
        format!("\"{SHOWN}branch \\\"x\" (1 commit)"),
        format!("\"{SHOWN}raw\" (2 commits)"),
        format!("its branch \"{SHOWN}own\""),
    ] {
        assert!(short.contains(&name), "{name} in {short}");
    }
    assert!(full.contains("author <"), "{full}");
    assert!(full.contains(r"+\x1b[?1049h\x1b[8m\r"), "{full}");
    assert!(
        full.contains(r"    \u{202e}\u{9b}\u{2028}\u{200b}body"),
        "{full}"
    );
}

#[test]
fn every_name_in_the_table_is_listed() {
    let (temp, _) = fixture();
    let p = temp.path();
    let names: &[(RiskCategory, &str)] = &[
        (GitHook, ".githooks/a .husky/a githooks/a .git-hooks/a"),
        (
            HookInstaller,
            "package.json .huskyrc .huskyrc.js lefthook.yml lefthook.toml .lefthook.toml .pre-commit-config.yaml .lintstagedrc .lintstagedrc.json lint-staged.config.js bunfig.toml .npmrc .yarnrc .yarnrc.yml .pnpmfile.cjs",
        ),
        (
            AgentSetting,
            "QWEN.md .kiro/steering/a.md .kiro/a CLAUDE.local.md AGENTS.override.md AGENTS.md CLAUDE.md .github/instructions/a.md .github/hooks/a.json a.instructions.md .github/copilot-instructions.md .clinerules .roo/a .roorules-code .aider.conf.yml opencode.json opencode.jsonc .opencode/a",
        ),
        (
            EditorTask,
            ".dir-locals.el .nvim.lua .nvimrc .exrc .zed/tasks.json mise.local.toml .mise.local.toml mise.toml pixi.toml .config/mise/config.toml .config/direnv/direnvrc .devcontainer.json .devcontainer/a x.code-workspace .vscode/a",
        ),
        (
            BuildScript,
            "composer.json Gemfile x.gemspec compose.yaml docker-compose.yml rules.mk flake.nix .justfile tox.ini noxfile.py gradle/wrapper/gradle-wrapper.properties Cargo.toml conftest.py settings.gradle settings.gradle.kts build.gradle .github/actions/a .github/workflows/a .cargo/config .cargo/config.toml build.rs Jenkinsfile .circleci/config.yml .travis.yml azure-pipelines.yml bitbucket-pipelines.yml .drone.yml",
        ),
        (GitConfiguration, ".gitconfig .gitattributes .gitmodules"),
    ];
    // Plain folders with the names of tools, and names that only look like one of the table.
    let plain = "src/mise/a src/direnv/a direnv mise .github/a.md instructions/a config.toml workflows/a lefthooks vendored/a my.npmrc kiro/a mk composer.lock package-lock.json Cargo.lock";
    let each = || {
        names
            .iter()
            .flat_map(|(kind, list)| list.split(' ').map(move |n| (*kind, n)))
    };
    for name in plain.split(' ').chain([".config/other"]) {
        put(p, Path::new("plain").join(name), "");
    }
    let base = git(p, &["rev-parse", "HEAD"]);
    commit(p, "plain");
    assert_eq!(read(p, &base).risks, []);
    for (n, (_, name)) in each().enumerate() {
        put(p, format!("deep/{n}/{name}"), "");
    }
    commit(p, "all");
    let report = read(p, &base);
    for (n, (kind, name)) in each().enumerate() {
        let path = format!("deep/{n}/{name}");
        assert!(risk(&report, kind, &path).is_some(), "{kind:?} {name}");
    }
}

/// Names of further tools, each with the mark of a file that runs or steers by itself. A manifest and a
/// file beside the known ones in a folder of the table do not have it.
#[test]
fn the_names_of_further_tools_are_listed_with_their_rank() {
    let (temp, _) = fixture();
    let p = temp.path();
    let names: &[(RiskCategory, bool, &str)] = &[
        (
            HookInstaller,
            true,
            ".lefthook/pre-commit/a.sh lefthook-local.yml .lefthook-local.yml .overcommit.yml prek.toml pnpm-workspace.yaml .pnp.cjs .pnp.loader.mjs .yarn/releases/yarn-4.cjs .yarn/plugins/a.cjs",
        ),
        (
            AgentSetting,
            true,
            ".qwen/a .junie/guidelines.md .amazonq/rules/a.md .goosehints .rules .github/prompts/a.md .github/agents/a.md .github/skills/a/SKILL.md a.prompt.md a.agent.md",
        ),
        (
            EditorTask,
            true,
            ".helix/languages.toml .lazy.lua .vimrc .gdbinit .lldbinit a.run.xml devbox.json .gitpod.yml",
        ),
        (
            BuildScript,
            true,
            ".forgejo/workflows/a.yml .gitea/workflows/a.yml .woodpecker/a.yml .woodpecker.yml .woodpecker.yaml .buildkite/pipeline.yml .cirrus.yml appveyor.yml .appveyor.yml azure-pipelines.yaml .drone.yaml .mvn/extensions.xml .mvn/maven.config .mvn/jvm.config .mvn/wrapper/maven-wrapper.properties a.gradle a.gradle.kts gradle.properties gradle/wrapper/gradle-wrapper.jar build.xml build.sbt project/build.properties rust-toolchain rust-toolchain.toml .bazelrc .bazeliskrc .bazelversion MODULE.bazel WORKSPACE.bazel BUILD.bazel a.bzl tools/bazel Directory.Build.props Directory.Build.targets NuGet.Config",
        ),
        (
            BuildScript,
            true,
            "vite.config.js a.config.cjs a.config.mjs a.config.ts a.config.mts a.config.cts .eslintrc.js .prettierrc.mjs .babelrc.js .mocharc.cjs gulpfile.js Gruntfile.js pytest.ini sitecustomize.py gems.rb a.rake Podfile Fastfile mix.exs Package.swift build.zig magefile.go configure configure.ac a.cmake CMakePresets.json meson.build conanfile.py SConstruct wscript Taskfile.yml Taskfile.yaml Containerfile Dockerfile.dev a.dockerfile docker-compose.override.yml compose.override.yaml compose.override.yml Tiltfile Vagrantfile shell.nix default.nix devenv.nix",
        ),
        (GitConfiguration, true, ".lfsconfig"),
        (
            BuildScript,
            false,
            "pom.xml setup.cfg Pipfile requirements.txt dev-requirements.txt go.mod go.work deno.json deno.jsonc a.csproj a.fsproj a.vbproj .config/dotnet-tools.json global.json locales/en/global.json buildSrc/src/a.kt .mvn/a/b .circleci/a/b",
        ),
    ];
    // Ordinary names that look like one of the table.
    let plain = "build/a workspace/a forgejo/workflows/a .gitea/a.md .yarn/a mvn/a pom.xml.md lfsconfig config.js app.config.json a.config requirements.md toolchain/a bazel/a a.props rules/a prompt.md agent.md configure.md go.sum";
    for name in plain.split(' ') {
        put(p, Path::new("plain").join(name), "");
    }
    let base = git(p, &["rev-parse", "HEAD"]);
    commit(p, "plain");
    assert_eq!(read(p, &base).risks, []);
    let each: Vec<_> = names
        .iter()
        .flat_map(|(kind, itself, list)| list.split(' ').map(move |name| (*kind, *itself, name)))
        .enumerate()
        .map(|(n, (kind, itself, name))| (kind, itself, format!("deep/{n}/{name}")))
        .collect();
    for (.., path) in &each {
        put(p, path, "");
    }
    commit(p, "all");
    let report = read(p, &base);
    let wrong: Vec<_> = each
        .iter()
        .filter(|(kind, itself, path)| {
            let mut risks = report.risks.iter();
            let found = risks.find(|r| r.category == *kind && r.path.to_string() == *path);
            found.map(|r| r.runs_itself) != Some(*itself)
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "{} of {}: {wrong:#?}",
        wrong.len(),
        each.len()
    );
}

/// A project beside a file that nobody in it may reach, and a way to make a link.
fn beside_a_secret() -> (tempfile::TempDir, std::path::PathBuf) {
    let temp = tempfile::tempdir_in("target").unwrap();
    let root = temp.path().canonicalize().unwrap();
    let p = root.join("project");
    fs::create_dir(&p).unwrap();
    fs::write(root.join("secret"), "outer").unwrap();
    git(&p, &["init", "-qb", "main"]);
    (temp, p)
}
fn link(p: &Path, at: &str, to: impl AsRef<Path>) {
    let _ = fs::remove_file(p.join(at)).or_else(|_| fs::remove_dir_all(p.join(at)));
    fs::create_dir_all(p.join(at).parent().unwrap()).unwrap();
    symlink(to, p.join(at)).unwrap();
}
fn text_at(p: &Path, name: &str) -> String {
    fs::read_to_string(p.join(name)).unwrap_or_else(|e| e.kind().to_string())
}
fn links(report: &ReviewReport) -> Vec<String> {
    let links = report
        .risks
        .iter()
        .filter(|r| r.category == ExternalSymlink);
    links.map(|r| r.path.to_string()).collect()
}
const LATER: &str =
    r#"would end, when a missing folder is there, outside the project at "../secret""#;
const SECRET: &str = r#"ends outside the project at "../secret""#;

#[test]
fn every_end_of_a_link_is_what_the_system_finds() {
    let (_temp, p) = beside_a_secret();
    let p = &p;
    for file in ["file", "d/e/f", "secret", "x/file"] {
        put(p, file, "inner");
    }
    link(p, "x/up", "../d");
    link(p, "d/top", "..");
    let base = commit(p, "base");
    let long = format!("{}file", "./".repeat(2045));
    let chain: Vec<_> = (0..41).map(|n| format!("chain/{n:02}")).collect();
    for (n, name) in chain.iter().enumerate() {
        link(
            p,
            name,
            if n == 40 {
                "../file".into()
            } else {
                format!("{:02}", n + 1)
            },
        );
    }
    let nothing = "ends at nothing that the commit has";
    let circle = "goes in a circle or through too many links";
    let outside = |at: &str| format!("ends outside the project at \"{at}\"");
    for (n, (to, end, read)) in [
        // Inside, whatever the words look like.
        ("file", "", "inner"),
        ("./file", "", "inner"),
        ("d/./e/../e//f", "", "inner"),
        ("d/e/../../file", "", "inner"),
        ("x/up/../file", "", "inner"),
        ("d/top/d/top/file", "", "inner"),
        (&long, "", "inner"),
        ("chain/02", "", "inner"),
        // Out of the project, also through a link that stays inside.
        ("../secret", SECRET, "outer"),
        ("./../secret", SECRET, "outer"),
        ("d/top/../secret", SECRET, "outer"),
        ("x/up/../../secret", SECRET, "outer"),
        ("d/e/.././../../secret", SECRET, "outer"),
        ("/dev/null", &outside("/dev/null"), ""),
        // The words alone lead out, also while a part is missing.
        ("cache/../../secret", LATER, "entity not found"),
        ("file/../../secret", LATER, "not a directory"),
        ("cache/.git/config", "goes into .git", "entity not found"),
        (".git/HEAD", "goes into .git", "ref: refs/heads/main\n"),
        ("d/top/.GIT/HEAD", "goes into .git", "entity not found"),
        // Behind `.git` the walk goes on, and the folder is there in every checkout.
        (".git/../file", "goes into .git", "inner"),
        (".git/../../secret", SECRET, "outer"),
        (".git/hooks/../../../secret", SECRET, "outer"),
        (".git/../d/top/../secret", SECRET, "outer"),
        (".git/../cache/../../secret", LATER, "entity not found"),
        ("missing", nothing, "entity not found"),
        ("cache/../file", nothing, "entity not found"),
        ("file/", nothing, "not a directory"),
        ("file/.", nothing, "not a directory"),
        ("d/e/f/../f", nothing, "not a directory"),
        (
            "itself",
            circle,
            "filesystem loop or indirection limit (e.g. symlink loop)",
        ),
        (
            // Linux follows 40 links, and this is one more than the case above.
            "chain/01",
            circle,
            "filesystem loop or indirection limit (e.g. symlink loop)",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let name = format!("l{n}");
        link(p, &name, if to == "itself" { &name } else { to });
        // The control: this is what the system does with the same link. Linux before 7.4 can count the
        // links of a way twice when it has to walk it again, for example because something was mounted
        // meanwhile, and then it calls 40 links a loop. So a loop that is not expected is asked again.
        let mut found = text_at(p, &name);
        for _ in 0..100 {
            if found == read || !found.starts_with("filesystem loop") {
                break;
            }
            found = text_at(p, &name);
        }
        assert_eq!(found, read, "{to}");
        let head = commit(p, to.get(..60).unwrap_or(to));
        // Compared with the base alone, and only this link.
        let found = risk(&read_range(p, &base, &head), ExternalSymlink, &name);
        let details = found.map(|f| f.0).unwrap_or_default();
        if end.is_empty() {
            assert_eq!(details, "", "{to}");
        } else {
            assert!(details.contains(end), "{to}: {details}");
        }
        fs::remove_file(p.join(&name)).unwrap();
    }
}

fn read_range(p: &Path, base: &str, head: &str) -> ReviewReport {
    let mut handover = summary(p, base);
    handover.head_commit = head.into();
    build_review_report(&handover, "main").unwrap()
}

#[test]
fn a_link_that_no_commit_touches_is_named_when_its_end_moves() {
    for (case, to) in ["./sub/r/../secret", "sub/r/../secret"]
        .into_iter()
        .enumerate()
    {
        let (_temp, p) = beside_a_secret();
        let p = &p;
        put(p, "sub/r/keep", "");
        put(p, "sub/secret", "inner");
        link(p, "w", to);
        link(p, "old", "../secret");
        link(p, "dead", "nowhere");
        let base = commit(p, "base");
        assert_eq!(text_at(p, "w"), "inner");
        link(p, "sub/r", "..");
        let first = commit(p, "a folder becomes a link");
        assert_eq!(text_at(p, "w"), "outer");
        let report = read(p, &base);
        assert_eq!(links(&report), ["w"], "{case}");
        let (details, commits) = risk(&report, ExternalSymlink, "w").unwrap();
        assert_eq!(details, format!("{SECRET}, to \"{to}\""));
        assert_eq!(commits, 0);
        let text = format_review_report(&report);
        assert!(
            text.contains("moved by a change of another file)"),
            "{text}"
        );
        // The base had these ends already, so nothing new is said about them.
        commit(p, "nothing");
        assert_eq!(links(&read(p, &first)), [""; 0]);
    }
    // No commit touches any link here.
    let (_temp, p) = beside_a_secret();
    let p = &p;
    link(p, "through", "real/../secret");
    link(p, "real", "a/b");
    put(p, "a/b/file", "");
    put(p, "a/secret", "inner");
    let base = commit(p, "base");
    assert_eq!(text_at(p, "through"), "inner");
    fs::remove_dir_all(p.join("a")).unwrap();
    commit(p, "remove a folder");
    let report = read(p, &base);
    assert_eq!(links(&report), ["real", "through"]);
    assert!(
        risk(&report, ExternalSymlink, "through")
            .unwrap()
            .0
            .starts_with("ends at nothing")
    );
}

#[test]
fn a_way_through_git_hides_nothing_behind_it() {
    // The commit changes the target, or only a folder on the way.
    for (to, folder) in [(".git/../d/k", false), (".git/../sub/r/../secret", true)] {
        let (_temp, p) = beside_a_secret();
        let p = &p;
        for file in ["d/k", "sub/r/keep", "sub/secret"] {
            put(p, file, "inner");
        }
        link(p, "w", to);
        let base = commit(p, "base");
        assert_eq!(text_at(p, "w"), "inner");
        if folder {
            link(p, "sub/r", "..");
        } else {
            link(p, "w", ".git/../../secret");
        }
        commit(p, "out");
        assert_eq!(text_at(p, "w"), "outer");
        let report = read(p, &base);
        assert_eq!(links(&report), ["w"]);
        let (details, commits) = risk(&report, ExternalSymlink, "w").unwrap();
        assert!(details.starts_with(SECRET), "{details}");
        assert_eq!(commits, usize::from(!folder));
    }
}

#[test]
fn one_bad_target_does_not_excuse_another() {
    let (_temp, p) = beside_a_secret();
    let p = &p;
    let cases = [
        ("hook", ".git/description", ".git/hooks/pre-commit"),
        ("run", "node_modules/.bin/tool", ".venv/bin/evil"),
        ("circle", "circle", "./circle"),
        ("same-place", "../secret", "./../secret"),
    ];
    for (name, old, _) in cases {
        link(p, name, old);
    }
    link(p, "stays", ".git/config");
    let base = commit(p, "base");
    for (name, _, new) in cases {
        link(p, name, new);
    }
    commit(p, "other targets");
    let report = read(p, &base);
    assert_eq!(links(&report), ["hook", "same-place", "circle", "run"]);
    for (name, _, new) in cases {
        let (details, commits) = risk(&report, ExternalSymlink, name).unwrap();
        assert!(details.ends_with(&format!("to \"{new}\"")), "{details}");
        assert_eq!(commits, 1);
    }
}

#[test]
fn a_link_into_a_missing_folder_leads_out_before_the_folder_is_there() {
    let (_temp, p) = beside_a_secret();
    let p = &p;
    let base = commit(p, "base");
    link(p, "latest", "cache/../../secret");
    let with_link = commit(p, "the link");
    assert_eq!(text_at(p, "latest"), "entity not found");
    let report = read(p, &base);
    let found = risk(&report, ExternalSymlink, "latest").unwrap();
    assert_eq!(found.1, 1);
    assert!(found.0.contains(LATER), "{found:?}");
    put(p, "cache/.keep", "");
    commit(p, "the folder");
    assert_eq!(text_at(p, "latest"), "outer");
    // It has one line, also now that both ends are known.
    let (details, commits) = risk(&read(p, &base), ExternalSymlink, "latest").unwrap();
    assert!(
        details.contains(SECRET) && details.contains(LATER),
        "{details}"
    );
    assert_eq!(commits, 1);
    // The same when only the folder is new. The owner's own link led nowhere before.
    let report = read(p, &with_link);
    assert_eq!(links(&report), ["latest"]);
    let found = risk(&report, ExternalSymlink, "latest").unwrap();
    assert_eq!(found, (format!("{SECRET}, to \"cache/../../secret\""), 0));
}

#[test]
fn a_later_commit_hides_no_link() {
    let (_temp, p) = beside_a_secret();
    let p = &p;
    put(p, "d/e/file", "");
    put(p, "d/secret", "inner");
    link(p, "stays", "d/e/../secret");
    let base = commit(p, "base");
    // The way out is there in one commit only, and the targets change.
    link(p, "l", "d/e/../secret");
    link(p, "d/e", "..");
    commit(p, "out");
    assert_eq!(text_at(p, "l"), "outer");
    link(p, "l", "/first");
    commit(p, "first");
    link(p, "l", "/second\0unseen".split('\0').next().unwrap());
    commit(p, "second");
    for name in ["l", "d/e"] {
        fs::remove_file(p.join(name)).unwrap();
    }
    put(p, "d/e/file", "");
    commit(p, "gone");
    let report = read(p, &base);
    assert_eq!(links(&report), ["l"]);
    let (details, commits) = risk(&report, ExternalSymlink, "l").unwrap();
    assert_eq!(commits, 3);
    for part in [
        SECRET,
        "to \"d/e/../secret\"",
        "to \"/first\"",
        "to \"/second\"",
    ] {
        assert!(details.contains(part), "{part} in {details}");
    }
    // The system reads a target up to a zero byte.
    let blob = p.join("blob");
    let long = format!("{}d/secret", "./".repeat(2100));
    let targets = [
        ("zero", "../secret\0/../file"),
        ("empty", ""),
        ("long", &long),
    ];
    for (name, target) in targets {
        fs::write(&blob, target).unwrap();
        let object = git(p, &["hash-object", "-w", "blob"]);
        let entry = format!("120000,{object},{name}");
        git(p, &["update-index", "--add", "--cacheinfo", &entry]);
    }
    fs::remove_file(blob).unwrap();
    git(p, &["commit", "-qm", "zero"]);
    git(p, &["checkout", "-q", "--", "zero"]);
    assert_eq!(text_at(p, "zero"), "outer");
    let report = read(p, &base);
    let details = |name| risk(&report, ExternalSymlink, name).unwrap().0;
    assert!(details("zero").contains(SECRET), "{}", details("zero"));
    // The system cannot make the other two.
    for name in ["empty", "long"] {
        let details = details(name);
        assert!(details.contains("ends at nothing"), "{details}");
    }
}

#[test]
fn the_most_dangerous_files_are_named_first() {
    let (temp, base) = fixture();
    let p = temp.path();
    for n in 0..30 {
        put(p, format!("crates/c{n:02}/Cargo.toml"), "");
    }
    put(p, "crates/c30/build.rs", "");
    for name in [
        "justfile",
        "z/Dockerfile",
        "z/Makefile",
        ".github/workflows/z.yml",
    ] {
        put(p, name, "");
    }
    for n in 0..20 {
        put(p, format!(".claude/a{n:02}"), "");
        put(p, format!(".github/workflows/deep/a{n:02}"), "");
    }
    let agent = [
        ".claude/settings.json",
        ".claude/hooks/format.sh",
        ".claude/rules/style.md",
        ".claude/skills/x/SKILL.md",
        ".claude/commands/fix.md",
        ".claude/agents/review.md",
        ".cursor/rules/z.mdc",
        "z/.kiro/steering/z.md",
    ];
    for name in agent {
        put(p, name, "");
    }
    commit(p, "many");
    let text = format_review_report(&read(p, &base));
    let place = |name: &str| text.find(&format!("\"{name}\"")).unwrap_or(usize::MAX);
    for name in [
        "crates/c30/build.rs",
        "justfile",
        "z/Dockerfile",
        "z/Makefile",
    ] {
        assert!(
            place(name) < place(".github/workflows/deep/a00"),
            "{name} in {text}"
        );
    }
    assert!(place(".github/workflows/z.yml") < place(".github/workflows/deep/a00"));
    // All files of an agent's folder are in the first group, so notes do not push out a hook.
    for name in agent.into_iter().chain([".claude/a19"]) {
        assert_ne!(place(name), usize::MAX, "{name} in {text}");
    }
    // Manifests come after everything else, and the line says how many have no name.
    assert!(!text.contains("Cargo.toml\""));
    assert!(text.contains("    30 more are not named\n"));
    assert!(!text.contains("WARNING"));

    let base = git(p, &["rev-parse", "HEAD"]);
    for n in 0..203 {
        put(p, format!("m/{n:03}/build.rs"), "");
    }
    put(p, "m/Cargo.toml", "");
    commit(p, "more than two hundred");
    let text = format_review_report(&read(p, &base));
    assert_eq!(text.matches("build.rs\"").count(), 200);
    assert!(text.contains("\"m/Cargo.toml\""));
    let warning = "    WARNING: 3 more of the most dangerous kind are not named here. Look for them in the whole change.\n";
    assert!(text.contains(warning), "{text}");
}

#[test]
fn the_main_files_of_an_agent_have_a_name_among_many() {
    let (temp, base) = fixture();
    let p = temp.path();
    for n in 0..250 {
        put(p, format!(".claude/a{n:03}"), "");
    }
    put(p, ".claude/settings.json", "");
    put(p, "z/CLAUDE.md", "");
    put(p, "z/.codex/config.toml", "");
    commit(p, "many");
    let text = format_review_report(&read(p, &base));
    for name in [
        ".claude/settings.json",
        "z/CLAUDE.md",
        "z/.codex/config.toml",
    ] {
        assert!(text.contains(&format!("\"{name}\"")), "{name} in {text}");
    }
    assert!(text.contains("WARNING: 53 more"), "{text}");
}

#[test]
fn a_dependency_folder_can_be_a_link_or_a_file() {
    let (temp, _) = fixture();
    let p = temp.path();
    put(p, "tools/run", "");
    let base = commit(p, "base");
    link(p, "node_modules", "tools");
    link(p, "a/.venv", "../tools");
    put(p, "vendor", "");
    commit(p, "links");
    let report = read(p, &base);
    for name in ["node_modules", "a/.venv", "vendor"] {
        let details = "1 file, a file or a link with the name of such a folder";
        assert_eq!(
            risk(&report, DependencyFolder, name),
            Some((details.into(), 1))
        );
    }
    assert_eq!(report.risks.len(), 3);
}

#[test]
fn a_long_subject_is_shortened() {
    let (temp, base) = fixture();
    let p = temp.path();
    put(p, "Makefile", "");
    put(p, "message", "x".repeat(1_100_000));
    git(p, &["add", "Makefile"]);
    git(p, &["commit", "-qF", "message"]);
    git(p, &["commit", "-qm", "next", "--allow-empty"]);
    let report = read(p, &base);
    assert_eq!(report.commits.len(), 2);
    let subject = report.commits[1].subject.to_string();
    assert!(
        subject.len() < 300 && subject.ends_with("more bytes)"),
        "{subject}"
    );
    assert!(risk(&report, BuildScript, "Makefile").is_some());
    assert!(full(p, &report).contains(&"x".repeat(1_100_000)));

    // A name must stay whole, so a too long one is refused.
    let object = git(p, &["hash-object", "-w", "Makefile"]);
    let list = format!("100644 blob {object}\t{}\n", "x".repeat(1_100_000));
    put(p, "list", list);
    let tree = test_git::git_command(p)
        .env("HOME", p)
        .arg("mktree")
        .stdin(fs::File::open(p.join("list")).unwrap())
        .output()
        .unwrap();
    let tree = String::from_utf8(tree.stdout).unwrap();
    let head = git(p, &["commit-tree", "-m", "long", "-p", "HEAD", tree.trim()]);
    git(p, &["update-ref", "HEAD", &head]);
    let refusal = build_review_report(&summary(p, &base), "main").unwrap_err();
    assert!(refusal.message.contains("too large"), "{}", refusal.message);
}

/// Blanks could fill the line of a terminal, and then the next word looks like a line of Sandyard.
/// The change itself stays as it is.
#[test]
fn the_agent_cannot_draw_a_line_with_blanks() {
    let (temp, base) = fixture();
    let p = temp.path();
    let wide = " ".repeat(60);
    put(
        p,
        &*format!(".vscode/a{wide}Risks/tasks.json"),
        "if x:\n        go\n",
    );
    let subject = format!("Fix\t \t{wide}Risks{wide}none\tone \\\\t");
    commit(p, &subject);
    git(p, &["branch", "-M", "main"]);
    let mut handover = summary(p, &base);
    handover.left_behind = vec![(format!("side{wide}Risks"), 1)];
    let report = build_review_report(&handover, "main").unwrap();
    let text = format_review_report(&report);
    for line in text.lines() {
        assert!(!line.trim_start().contains("  "), "{line:?}");
    }
    assert!(
        text.contains(r" Fix\t \t \…(59 more spaces)Risks \…(59 more spaces)none\tone \\\\t"),
        "{text}"
    );
    assert!(
        text.contains("\".vscode/a \\…(59 more spaces)Risks/tasks.json\""),
        "{text}"
    );
    assert!(text.contains("\"side \\…(59 more spaces)Risks\""), "{text}");
    assert!(full(p, &report).contains("\n+        go\n"));
}

/// The settings of a repository of Sandyard never hold any of this. The options stay off anyway.
#[test]
fn no_setting_changes_or_runs_anything() {
    let (temp, base) = fixture();
    let p = &temp.path().canonicalize().unwrap();
    let marker = p.join("ran");
    let trap = p.join("trap");
    let script = format!(
        "#!/bin/sh\necho ran >>'{}'\necho converted\n",
        marker.display()
    );
    helpers::write(&trap, script, 0o700);
    put(p, "file", "content\n");
    git(p, &["add", "file"]);
    git(p, &["commit", "-qm", "change"]);
    // A signature that only has to be there.
    let raw = git(p, &["cat-file", "commit", "HEAD"]);
    let (head, message) = raw.split_once("\n\n").unwrap();
    let signature = "gpgsig -----BEGIN PGP SIGNATURE-----\n \n x\n -----END PGP SIGNATURE-----";
    fs::write(
        p.join("signed"),
        format!("{head}\n{signature}\n\n{message}\n"),
    )
    .unwrap();
    let signed = git(p, &["hash-object", "-t", "commit", "-w", "signed"]);
    git(p, &["reset", "-q", &signed]);
    let names = p.join("names");
    fs::write(
        &names,
        "Somebody Else <else@example.invalid> <test@example.invalid>\n",
    )
    .unwrap();
    fs::write(p.join(".git/info/attributes"), "file diff=trap\n").unwrap();
    let trap = trap.to_str().unwrap();
    for (key, value) in [
        ("log.showSignature", "true"),
        ("gpg.program", trap),
        ("mailmap.file", names.to_str().unwrap()),
        ("diff.trap.textconv", trap),
        ("diff.trap.command", trap),
    ] {
        git(p, &["config", key, value]);
    }
    // The controls: plain Git believes each of them.
    let plain = |args: &[&str]| {
        let text = git(p, &[&["log", "-1"], args].concat());
        (text, fs::remove_file(&marker).is_ok())
    };
    let (text, ran) = plain(&["--no-patch"]);
    assert!(ran && text.contains("Somebody Else"), "{text}");
    let (text, ran) = plain(&["-p", "--no-show-signature"]);
    assert!(ran && text.contains("+converted"), "{text}");
    let (_, ran) = plain(&["-p", "--no-show-signature", "--no-textconv", "--ext-diff"]);
    assert!(ran);

    let text = full(p, &read(p, &base));
    assert!(!marker.exists());
    assert!(
        text.contains("Author: Tester <test@example.invalid>"),
        "{text}"
    );
    assert!(
        text.contains("+content") && !text.contains("converted"),
        "{text}"
    );
}

/// Somebody who reads in a pager may take hours. Only Git has a time limit.
#[test]
fn a_slow_reader_is_not_a_slow_git() {
    use sandyard::safe_git::SafeGit;
    use std::time::{Duration, Instant};
    let dir = tempfile::tempdir_in("target").unwrap();
    let run = |script: &str, pause: u64| {
        let git = SafeGit::own(dir.path())
            .setting("alias.trial", format!("!{script}"))
            .args(["--attr-source=HEAD", "trial"])
            .time_limit(Duration::from_secs(1));
        git.stream(|pipe| {
            std::thread::sleep(Duration::from_millis(pause));
            let mut text = vec![];
            pipe.read_to_end(&mut text).unwrap();
            Ok(text.len())
        })
    };
    // More than a pipe holds, so Git really waits for the reader.
    assert_eq!(run("head -c 300000 /dev/zero", 2500).unwrap(), 300_000);
    let start = Instant::now();
    for script in ["exec sleep 20", "exec >&- && exec sleep 20"] {
        let refusal = run(script, 0).unwrap_err();
        assert_eq!(refusal.message, "git trial passed its time limit.");
        assert!(refusal.hint.is_some());
    }
    assert!(start.elapsed() < Duration::from_secs(15));
}

#[test]
fn merges_roots_and_modes_are_counted_once() {
    let (temp, _) = fixture();
    let p = temp.path();
    let old: Vec<_> = (0..25).map(|n| format!("old-{n:02}")).collect();
    for name in old.iter().map(String::as_str).chain(["loses-x"]) {
        put(p, name, "");
        git(p, &["add", name]);
        git(p, &["update-index", "--chmod=+x", name]);
    }
    git(p, &["config", "core.fileMode", "false"]);
    git(p, &["commit", "-qm", "base"]);
    let base = git(p, &["rev-parse", "HEAD"]);
    // A history of its own adds a file and removes it again.
    git(p, &["checkout", "-q", "--orphan", "own"]);
    git(p, &["rm", "-rqf", "."]);
    put(p, "build.rs", "");
    commit(p, "own root");
    git(p, &["rm", "-qf", "build.rs"]);
    git(p, &["commit", "-qm", "remove"]);
    git(p, &["checkout", "-q", "main"]);
    let merge = ["merge", "-q", "--no-commit", "--allow-unrelated-histories"];
    git(p, &[&merge[..], &["own"]].concat());
    for name in ["node_modules/a", "node_modules/b", "z-new"] {
        put(p, name, "");
    }
    git(p, &["add", "-A"]);
    git(p, &["update-index", "--chmod=+x", "z-new"]);
    git(p, &["update-index", "--chmod=-x", "loses-x"]);
    git(p, &["commit", "-qm", "merge"]);
    // The same merge with its parents the other way round.
    let tree = git(p, &["rev-parse", "HEAD^{tree}"]);
    let turned = git(
        p,
        &[
            "commit-tree",
            &tree,
            "-p",
            "own",
            "-p",
            &base,
            "-m",
            "turned",
        ],
    );
    for head in ["HEAD", &turned] {
        git(p, &["reset", "-q", "--hard", head]);
        let report = read(p, &base);
        assert_eq!(report.commits.len(), 3);
        let root = risk(&report, BuildScript, "build.rs");
        assert_eq!(root, Some(("removed".into(), 2)));
        let folder = risk(&report, DependencyFolder, "node_modules");
        assert_eq!(folder, Some(("2 files".into(), 1)));
        let new = risk(&report, Executable, "z-new");
        assert_eq!(new, Some(("became executable".into(), 1)));
        let loses = risk(&report, Executable, "loses-x");
        assert_eq!(loses, Some(("was executable".into(), 1)));
        // The merge touches all old files, but only these two have changed.
        assert_eq!(
            report
                .risks
                .iter()
                .filter(|r| r.category == Executable)
                .count(),
            27
        );
        let text = format_review_report(&report);
        let place = |name: &str| text.find(&format!("\"{name}\"")).unwrap();
        assert!(place("loses-x") < place("z-new") && place("z-new") < place("old-00"));
        assert!(text.contains("\n    7 more are not named\n"), "{text}");
    }
}

/// An older commit of the owner has another version of a file. A merge with it can bring that version back,
/// and then one parent has the same file. The landing still changes it.
#[test]
fn a_merge_cannot_make_a_change_look_as_if_it_only_touched_the_file() {
    let (temp, _) = fixture();
    let p = temp.path();
    let back = [
        ".github/workflows/z.yml",
        ".claude/z/settings.json",
        "z-becomes-x",
        "z-loses-x",
        "z/node_modules/a",
    ];
    // Files that the owner has changed since then. The merge touches them all, and they stay.
    let touched: Vec<_> = (0..25)
        .flat_map(|n| {
            [
                format!(".github/workflows/a{n:02}.yml"),
                format!(".claude/a{n:02}"),
                format!("a{n:02}/node_modules/a"),
            ]
        })
        .collect();
    let write = |text: &str| {
        for name in back.iter().copied().chain(touched.iter().map(|n| &**n)) {
            put(p, name, text);
        }
    };
    let executable = |name: &str, yes: bool| {
        let mode = fs::Permissions::from_mode(if yes { 0o755 } else { 0o644 });
        fs::set_permissions(p.join(name), mode).unwrap();
    };
    write("old");
    executable("z-becomes-x", true);
    for n in 0..25 {
        put(p, format!("tool-{n:02}"), "old");
        executable(&format!("tool-{n:02}"), true);
    }
    let old = commit(p, "old");
    write("new");
    executable("z-becomes-x", false);
    executable("z-loses-x", true);
    for n in 0..25 {
        put(p, format!("tool-{n:02}"), "new");
    }
    let base = commit(p, "base");
    put(p, "work", "");
    let work = commit(p, "work");
    git(p, &[&["checkout", "-q", &old, "--"][..], &back].concat());
    git(p, &["add", "-A"]);
    let tree = git(p, &["write-tree"]);
    let make = |tree: &str, parents: &[&str]| {
        let parents = parents.iter().flat_map(|parent| ["-p", *parent]);
        let words = ["commit-tree", tree, "-m", "merge"].into_iter();
        git(p, &words.chain(parents).collect::<Vec<_>>())
    };
    // Without a merge, these files are changed like any other.
    let plain = make(&tree, &[&work]);
    // A child of the old commit that changes nothing has the old files too.
    let child = make(&format!("{old}^{{tree}}"), &[&old]);
    let twice = make(&format!("{work}^{{tree}}"), &[&work]);
    let merges = [
        ("two parents", make(&tree, &[&work, &old])),
        ("the other way round", make(&tree, &[&old, &work])),
        ("the base itself", make(&tree, &[&base, &old])),
        ("three parents", make(&tree, &[&work, &twice, &old])),
        ("through a commit of its own", make(&tree, &[&work, &child])),
        ("another commit behind it", {
            let merge = make(&tree, &[&work, &old]);
            make(&tree, &[&merge])
        }),
    ];
    for (case, head) in [("no merge", plain)].into_iter().chain(merges) {
        let report = read_range(p, &base, &head);
        let text = format_review_report(&report);
        let place = |name: &str| text.find(&format!("\"{name}\""));
        for name in [&back[..4], &["z/node_modules"]].concat() {
            let found = place(name).unwrap_or_else(|| panic!("{case}: {name} in {text}"));
            for other in [
                ".github/workflows/a00.yml",
                ".claude/a00",
                "tool-00",
                "a00/node_modules",
            ] {
                let kind = |name: &str| {
                    let mut risks = report.risks.iter();
                    risks
                        .find(|r| r.path.to_string() == name)
                        .map(|r| r.category)
                };
                if kind(name) == kind(other) {
                    assert!(
                        place(other).is_none_or(|p| found < p),
                        "{case}: {name} in {text}"
                    );
                }
            }
        }
        let first: Vec<_> = report.risks.iter().filter(|r| r.runs_itself).collect();
        let first: Vec<_> = first.iter().map(|r| r.path.to_string()).collect();
        assert_eq!(
            first,
            [".claude/z/settings.json", ".github/workflows/z.yml"],
            "{case}"
        );
    }
    // What ends as in the base is only touched, also when the merge has the old commit as a parent.
    let nothing = make(&format!("{work}^{{tree}}"), &[&work, &old]);
    let report = read_range(p, &base, &nothing);
    assert!(!report.risks.is_empty());
    assert!(report.risks.iter().all(|r| !r.runs_itself), "{report:?}");
}

/// In the older commit, the dependency folder was an ordinary file. The merge takes that file away,
/// which changes nothing for the owner, but the files in the folder are changed.
#[test]
fn a_merge_cannot_hide_a_dependency_folder_that_was_a_file() {
    let (temp, _) = fixture();
    let p = temp.path();
    put(p, "a/node_modules/a", "old");
    put(p, "z/node_modules", "a file");
    let old = commit(p, "old");
    put(p, "a/node_modules/a", "new");
    fs::remove_file(p.join("z/node_modules")).unwrap();
    put(p, "z/node_modules/a", "new");
    let base = commit(p, "base");
    put(p, "z/node_modules/a", "of the agent");
    let work = commit(p, "work");
    let tree = format!("{work}^{{tree}}");
    let words = ["commit-tree", &tree, "-m", "merge", "-p", &work, "-p", &old];
    let merge = git(p, &words);
    let folders = |head: &str| {
        let report = read_range(p, &base, head);
        let risks = report.risks.iter();
        let folders = risks.filter(|r| r.category == DependencyFolder);
        folders.map(|r| r.path.to_string()).collect::<Vec<_>>()
    };
    assert_eq!(folders(&work), ["z/node_modules"]);
    // The merge only touches the other folder, so that one comes last.
    assert_eq!(folders(&merge), ["z/node_modules", "a/node_modules"]);
}

/// The merge only touches the link, but a folder on its way has become a link, so it ends outside now.
#[test]
fn a_merge_cannot_hide_a_link_whose_end_moves() {
    let (_temp, p) = beside_a_secret();
    let p = &p;
    let many: Vec<_> = (0..25).map(|n| format!("a{n:02}")).collect();
    link(p, "w", "elsewhere");
    let old = commit(p, "old");
    put(p, "sub/r/keep", "");
    put(p, "sub/secret", "inner");
    link(p, "w", "sub/r/../secret");
    let base = commit(p, "base");
    link(p, "sub/r", "..");
    commit(p, "a folder becomes a link");
    assert_eq!(text_at(p, "w"), "outer");
    // Links with a bad end in a commit on the way, and not at the end.
    let tip = git(p, &["rev-parse", "HEAD"]);
    git(p, &["checkout", "-q", "--detach", &old]);
    for name in &many {
        link(p, name, "../secret");
    }
    let aside = commit(p, "aside");
    git(p, &["checkout", "-q", "--detach", &tip]);
    let tree = format!("{tip}^{{tree}}");
    let merge = git(
        p,
        &[
            "commit-tree",
            &tree,
            "-p",
            &tip,
            "-p",
            &aside,
            "-m",
            "merge",
        ],
    );
    let report = read_range(p, &base, &merge);
    let found: Vec<_> = report
        .risks
        .iter()
        .filter(|r| r.category == ExternalSymlink)
        .collect();
    let w = found.iter().find(|r| r.path.to_string() == "w").unwrap();
    assert!(w.runs_itself, "{found:?}");
}

#[test]
fn a_commit_cannot_imitate_the_end_of_the_report_or_choose_a_headline() {
    let (temp, base) = fixture();
    let p = temp.path();
    let code = |last| format!("start\n <h1>planted</h1>\n{}{last}\n", " x\n".repeat(9));
    put(p, "code", code("one"));
    let first = commit(p, "first");
    let one = full(p, &read(p, &base));
    let border = one
        .lines()
        .find(|l| l.contains("The report ends here"))
        .unwrap();
    let end = one.lines().last().unwrap();
    assert!(border.contains(&first) && end.contains(&first));
    // The next commit knows these lines and repeats them everywhere.
    put(p, "code", code("two"));
    put(p, "copy", format!("{border}\n{end}\n"));
    put(p, ".gitattributes", "* diff=html\n");
    let next = commit(p, &format!("{border}\n\n{border}\n{end}\nRisks\n  none"));
    // Git 2.43 reads the attributes from the last commit without this setting.
    git(p, &["config", "attr.tree", &next]);
    let two = full(p, &read(p, &first));
    for line in [border, end] {
        let own = line.replace(&first, &next);
        assert_eq!(two.lines().filter(|l| *l == own).count(), 1, "{two}");
        assert!(!two.lines().any(|l| l == line), "{two}");
        assert!(two.contains(line), "the control: the old line is there");
    }
    let (report, rest) = two.split_once(&border.replace(&first, &next)).unwrap();
    assert!(report.ends_with("Left in the yard: 3 uncommitted files\n\n"));
    assert!(rest.contains("\n    Risks\n"));

    // An attribute lets the commit choose the words behind the numbers of the lines.
    fs::remove_file(p.join(".gitattributes")).unwrap();
    let plain = git(p, &["log", "-p", "-1", "--", "code"]);
    assert!(
        plain.contains("@@ <h1>planted") || plain.contains("@@  <h1>planted"),
        "{plain}"
    );
    assert!(two.contains("@@ start\n"), "{two}");
}

#[test]
fn long_lines_keep_their_letters() {
    let (temp, base) = fixture();
    let p = temp.path();
    // The `+` is the first byte of the line, so the letters lie across byte 65,536.
    for (name, start, letter) in [
        ("a", 65_533, "漢"),
        ("b", 65_534, "漢"),
        ("c", 65_533, "😀"),
    ] {
        let text = format!(
            "{}{letter}{}{letter}\n",
            "x".repeat(start),
            "y".repeat(65_000)
        );
        put(p, name, text);
    }
    put(p, "broken", [&[b'x'; 65_534][..], b"\xe6\x1b\xe6"].concat());
    commit(p, "letters");
    let text = full(p, &read(p, &base));
    assert_eq!(text.matches("漢y").count(), 2);
    assert_eq!(text.matches("y漢\n").count(), 2);
    assert_eq!(text.matches('😀').count(), 2);
    assert!(text.contains(r"x\xe6\x1b\xe6"));
    assert_eq!(text.matches(r"\x").count(), 3);
}

#[test]
fn one_of_each_is_one() {
    let (temp, base) = fixture();
    let p = temp.path();
    put(p, "vendor/a", "");
    commit(p, "one");
    let mut handover = summary(p, &base);
    (handover.uncommitted_count, handover.more_uncommitted) = (1, false);
    let text = format_review_report(&build_review_report(&handover, "main").unwrap());
    assert!(text.contains("\"vendor\" (1 file, 1 commit)\n"), "{text}");
    assert!(text.contains("\n1 file changed\nLeft in the yard: 1 uncommitted file\n"));
    assert!(!text.contains("stays behind"));

    let names = ["(stash)", "(tag v1)", "(worktree b\\x1b)"].map(|name| (name.into(), 1));
    handover.left_behind = names.into();
    handover.left_behind.push(("side".into(), 2));
    (handover.uncommitted_count, handover.more_uncommitted) = (10_000, true);
    handover.other_branch_count = 4;
    handover.worktrees.names = vec!["../b\\x1b".into()];
    handover.worktrees.more = 1;
    let text = format_review_report(&build_review_report(&handover, "main").unwrap());
    assert!(
        text.ends_with(
            "Left in the yard: more than 10000 uncommitted files\n\
             Left in the yard: 2 further worktrees, where files can be that are not committed: \
             \"../b\\x1b\", 1 without a name here\n  \
             For each further worktree, ask the agent to commit its files there, to merge its branch, \
             and then to run `git worktree remove`.\n\
             Work that stays behind in the yard and is not in this review\n  \
             \"(stash)\" (1 commit)\n  \"(tag v1)\" (1 commit)\n  \
             \"(worktree b\\x1b)\" (1 commit)\n  \"side\" (2 commits)\n  and 4 more\n  \
             To see and land it, ask the agent to commit it and to bring everything together on its branch \"main\", and run `sandyard diff` again.\n"
        ),
        "{text}"
    );
}

#[test]
fn a_closed_output_is_refused_before_anything_else() {
    let temp = tempfile::tempdir_in("target").unwrap();
    let run = |output: &str| {
        let result = Command::new("/bin/sh")
            .args(["-c", &format!("exec \"$0\" diff {output}")])
            .arg(env!("CARGO_BIN_EXE_sandyard"))
            .env_clear()
            .env("HOME", temp.path())
            .env("XDG_RUNTIME_DIR", temp.path())
            .current_dir(temp.path())
            .output()
            .unwrap();
        String::from_utf8(result.stderr).unwrap()
    };
    for closed in [">&-", ">/dev/null", ">/dev/zero"] {
        assert!(run(closed).contains("output-failed"), "{closed}");
    }
    // The control: with an open output the command goes on, and misses a yard. So it does in a
    // terminal, which is a device too.
    let terminal = Command::new("/usr/bin/script")
        .args(["-qec", "test -t 1 && \"$SANDYARD\" diff", "/dev/null"])
        .env_clear()
        .env("SANDYARD", env!("CARGO_BIN_EXE_sandyard"))
        .env("SHELL", "/bin/sh")
        .env("HOME", temp.path())
        .env("XDG_RUNTIME_DIR", temp.path())
        .current_dir(temp.path())
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let text = String::from_utf8(terminal.stdout).unwrap();
    assert!(
        text.contains("refused:") && !text.contains("output-failed"),
        "{text}"
    );
    for open in ["", "| cat", ">file"] {
        assert!(!run(open).contains("output-failed"), "{open}");
    }
}

/// Writes commits after `base` without a file on the disk, and makes the last one the head.
fn import(p: &Path, base: &str, commits: impl Iterator<Item = String>) {
    use std::{io::Write, process::Stdio};
    let mut import = test_git::git_command(p)
        .env("HOME", p)
        .args(["fast-import", "--quiet", "--force"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = std::io::BufWriter::new(import.stdin.take().unwrap());
    for (n, changes) in commits.enumerate() {
        let from = [String::new(), format!("from {base}\n")][usize::from(n == 0)].clone();
        let time = 1_700_000_000 + n;
        write!(input, "commit refs/heads/many\ncommitter T <t@example.invalid> {time} +0000\ndata 1\nx\n{from}{changes}").unwrap();
    }
    drop(input);
    assert!(import.wait().unwrap().success());
    git(p, &["symbolic-ref", "HEAD", "refs/heads/many"]);
}

#[test]
fn one_git_process_reads_ten_thousand_commits() {
    let (temp, base) = fixture();
    let p = temp.path();
    let change = |n| format!("M 100644 inline build.rs\ndata 5\n{n:05}\n");
    import(p, &base, (0..10_001).map(change));
    let start = std::time::Instant::now();
    let report = read(p, &base);
    let time = start.elapsed();
    println!("10,001 commits took {time:?}");
    assert_eq!(report.commits.len(), 10_001);
    assert_eq!(risk(&report, BuildScript, "build.rs").unwrap().1, 10_001);
    // One process for each commit needed 16 seconds in a faster build.
    assert!(time.as_secs() < 8, "{time:?}");
}

/// A time limit that also holds on a slow computer: the time of 50,000 files is compared with that
/// of 10,000. A reading that grows with the files is about five times as long, one that grows with
/// their square 25 times.
#[test]
fn fifty_thousand_new_files_are_read_fast() {
    let read_new_files = |count: usize| {
        let (temp, base) = fixture();
        let p = temp.path();
        let files = (0..count).map(|n| {
            let name = match n % 5 {
                0 => format!("src/m{}/f{n}.rs", n / 1000),
                1 => format!("a/b/c/d{}/e{n}.txt", n / 1000),
                2 => format!("node_modules/p{n}/index.js"),
                3 => format!(".github/workflows/w{n}.yml"),
                _ => format!("docs/d{}/page{n}.md", n / 1000),
            };
            format!("M 100644 inline {name}\ndata 1\nx\n")
        });
        import(p, &base, std::iter::once(files.collect::<String>()));
        // The shorter of two, so that a moment of another program counts less.
        let time = (0..2)
            .map(|_| {
                let start = std::time::Instant::now();
                let report = read(p, &base);
                let time = start.elapsed();
                assert_eq!(report.files_changed, count);
                assert!(risk(&report, BuildScript, ".github/workflows/w3.yml").is_some());
                time
            })
            .min()
            .unwrap();
        println!("{count} new files took {time:?}");
        time
    };
    let few = read_new_files(10_000);
    let many = read_new_files(50_000);
    assert!(
        many < few * 12,
        "10,000 files took {few:?}, 50,000 {many:?}"
    );
}

#[test]
fn too_many_links_are_refused() {
    let refused = |commits: Vec<String>| {
        let (temp, base) = fixture();
        import(temp.path(), &base, commits.into_iter());
        let refusal = build_review_report(&summary(temp.path(), &base), "main").unwrap_err();
        assert!(refusal.message.contains("too many links"), "{refusal:?}");
        assert!(refusal.hint.unwrap().contains("fewer commits"));
    };
    let link = |at, to: &str| format!("M 120000 inline {at}\ndata {}\n{to}\n", to.len());
    refused((0..1_001).map(|n| link(0, &format!("{n:04}"))).collect());
    // Each one takes 40 times the longest way that a target can describe.
    let long = "a/".repeat(2047);
    let chain = (0..40).map(|n| link(n, &format!("{}{}", "./".repeat(2040), n + 1)));
    let far = (100..1_500)
        .map(|n| link(n, &format!("0/{long}")))
        .collect::<String>();
    refused(vec![chain.collect::<String>() + &far]);
    // Here the walk ends soon, outside the project, but each link puts 80,000 parts on the way.
    let rest = "/a".repeat(2000);
    let chain = (0..39).map(|n| {
        let next = if n == 38 {
            "/x".into()
        } else {
            format!("{}", n + 1)
        };
        link(n, &format!("{next}{rest}"))
    });
    let many = (100..20_100).map(|n| link(n, "0")).collect::<String>();
    refused(vec![chain.collect::<String>() + &many]);
}

#[test]
fn two_names_that_differ_by_a_space_stay_apart_in_the_risks() {
    let (temp, base) = fixture();
    let p = temp.path();
    put(p, "bin/x  y.sh", "#!/bin/sh\necho double\n");
    put(p, "bin/x y.sh", "#!/bin/sh\necho single\n");
    fs::set_permissions(p.join("bin/x  y.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(p.join("bin/x y.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    commit(p, "scripts");
    let report = read(p, &base);
    let text = format_review_report(&report);
    assert!(text.contains("\"bin/x \\…(1 more spaces)y.sh\""), "{text}");
    assert!(text.contains("\"bin/x y.sh\""), "{text}");
    assert_ne!(
        text.matches("\"bin/x y.sh\"").count(),
        text.matches("\"bin/x").count(),
        "{text}"
    );
}

#[test]
fn four_names_of_the_plain_risk_list_stay_apart() {
    let (temp, base) = fixture();
    let p = temp.path();
    let names = [
        "bin/x  y.sh",
        "bin/x   y.sh",
        "bin/x \ty.sh",
        "bin/x ...y.sh",
    ];
    for name in names {
        put(p, name, "#!/bin/sh\necho x\n");
        fs::set_permissions(p.join(name), fs::Permissions::from_mode(0o755)).unwrap();
    }
    commit(p, "scripts");
    let report = read(p, &base);
    let text = format_review_report(&report);
    let shown = [
        "\"bin/x \\…(1 more spaces)y.sh\"",
        "\"bin/x \\…(2 more spaces)y.sh\"",
        "\"bin/x \\ty.sh\"",
        "\"bin/x ...y.sh\"",
    ];
    for mark in shown {
        assert!(text.contains(mark), "{mark} missing in {text}");
    }
    for (i, left) in shown.iter().enumerate() {
        for right in shown.iter().skip(i + 1) {
            assert_ne!(left, right);
        }
    }
}

#[test]
fn files_changed_counts_what_a_landing_changes() {
    let (temp, base) = fixture();
    let p = temp.path();
    put(p, "kept.txt", "kept\n");
    commit(p, "kept");
    git(p, &["checkout", "-qb", "side"]);
    put(p, "build.rs", "fn main() {}\n");
    commit(p, "add build");
    git(p, &["checkout", "-q", "main"]);
    git(p, &["merge", "--no-ff", "-qm", "merge", "side"]);
    git(p, &["rm", "-q", "build.rs"]);
    commit(p, "remove build");
    let report = read(p, &base);
    assert_eq!(git(p, &["diff", "--name-only", &base, "HEAD"]), "kept.txt");
    assert_eq!(report.files_changed, 1);
    assert_eq!(report.files_touched, 2);
    let text = format_review_report(&report);
    assert!(
        text.contains("1 file changed; the commits touched 2 files\n"),
        "{text}"
    );
}

#[test]
fn a_renamed_file_shows_both_names_and_its_content() {
    let (temp, _) = fixture();
    let p = temp.path();
    put(p, "notes", "harmless\nas a note\n");
    let base = commit(p, "base");
    git(p, &["mv", "notes", "Makefile"]);
    commit(p, "rename");
    assert!(!git(p, &["log", "-p", "-1"]).contains("as a note"));
    let report = read(p, &base);
    assert_eq!(report.files_changed, 2);
    assert!(risk(&report, BuildScript, "Makefile").is_some());
    assert!(full(p, &report).contains("\n+as a note\n"));
}

#[test]
fn diff_through_both_walls() {
    use sandyard::yards;
    if helpers::needs::skip_until_the_rule() {
        return;
    }
    if helpers::needs::skip(&[
        helpers::needs::Need::Product,
        helpers::needs::Need::UserSession,
    ]) {
        return;
    }
    let (owner, _) = fixture();
    let tmp = tempfile::tempdir_in("target").unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let paths = SandyardPaths::with_base(&root);
    let id = yards::identify_project(owner.path()).unwrap();
    let (stage, lock) = yards::acquire_yard(&paths, &id, None, None).unwrap();
    let layout = yards::finalize_staging_yard(&stage).unwrap();
    sandyard::copy::create_initial_copy(&id, &layout.copy_dir, &layout.copy_meta_file).unwrap();
    let binary = root.join("sandyard");
    helpers::install(Path::new(env!("CARGO_BIN_EXE_sandyard")), &binary);
    helpers::install(
        Path::new(env!("CARGO_BIN_EXE_sandyard-wall")),
        &root.join("sandyard-wall"),
    );
    helpers::install(Path::new("target/nono/nono"), &root.join("nono"));
    helpers::install(Path::new("target/pixi/pixi"), &root.join("pixi"));
    for name in "dev etc home proc root run tmp usr var work".split_whitespace() {
        fs::create_dir_all(root.join("root").join(name)).unwrap();
    }
    for name in ["bin", "lib", "lib64", "sbin"] {
        symlink(format!("usr/{name}"), root.join("root").join(name)).unwrap();
    }
    let run = |output: &str| {
        Command::new("/bin/sh")
            .args(["-c", &format!("exec \"$0\" diff {output}")])
            .arg(&binary)
            .env_clear()
            .env("HOME", root.join("home"))
            .env(
                "XDG_RUNTIME_DIR",
                std::env::var_os("XDG_RUNTIME_DIR").unwrap(),
            )
            .env("XDG_DATA_HOME", root.join("share"))
            .env("PATH", "/usr/bin")
            .current_dir(owner.path())
            .output()
            .unwrap()
    };
    let copy = &layout.copy_dir;
    fs::write(copy.join("extra"), "keep").unwrap();
    let busy = run("");
    assert!(!busy.status.success() && busy.stdout.is_empty(), "{busy:?}");
    assert!(
        String::from_utf8_lossy(&busy.stderr).contains("yard-busy"),
        "{busy:?}"
    );
    drop(lock);
    helpers::locks::wait_until_lock_free(&layout.yard_dir.join(".lock"));
    let empty = run("");
    assert!(empty.status.success(), "{empty:?}");
    assert_eq!(
        empty.stdout,
        b"No new commits\nLeft in the yard: 1 uncommitted file\n"
    );
    let note = || yards::read_copy_metadata(&layout.copy_meta_file).unwrap();
    assert_eq!(note().reviewed_commit, None);
    fs::write(copy.join("AGENTS.md"), "fixture text\n").unwrap();
    git(copy, &["add", "AGENTS.md"]);
    git(copy, &["commit", "-qm", "instructions"]);
    let head = git(copy, &["rev-parse", "HEAD"]);
    git(copy, &["switch", "-qc", "other"]);
    git(copy, &["commit", "-qm", "left behind", "--allow-empty"]);
    for closed in [">&-", ">/dev/null", "1</dev/null", "1<\"$0\""] {
        let result = run(closed);
        assert!(!result.status.success(), "{closed} {result:?}");
        let reason = String::from_utf8_lossy(&result.stderr);
        assert!(reason.contains("output-failed"), "{closed} {reason}");
        assert_eq!(note().reviewed_commit, None, "{closed}");
    }
    let result = run("");
    assert!(result.status.success(), "{result:?}");
    let text = String::from_utf8(result.stdout).unwrap();
    assert!(
        text.starts_with("Risks\n")
            && text.contains("steer an agent")
            && text.contains("+fixture text")
            && text.contains("  \"other\" (1 commit)\n")
            && text.contains("bring everything together on its branch \"main\""),
        "{text}"
    );
    assert!(review_matches(&note(), &head));
}

#[test]
fn admitted_files_are_named_before_every_other_danger() {
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;

    let digest = |bytes: &[u8]| format!("{:x}", Sha256::digest(bytes));
    let report_with = |p: &Path, base: &str, admitted: BTreeMap<String, Vec<String>>| {
        let mut handover = summary(p, base);
        handover.admitted = admitted;
        build_review_report(&handover, "main").unwrap()
    };

    // 1. Not admitted (no warning), including unrelated empty file when an empty file is admitted.
    let (temp, base) = fixture();
    let p = temp.path();
    put(p, "normal.txt", "hello\n");
    put(p, "other_empty.txt", "");
    commit(p, "ordinary");
    let admitted = BTreeMap::from([
        (".env".to_owned(), vec![digest(b"SECRET=1\n")]),
        ("blank".to_owned(), vec![digest(b"")]),
    ]);
    let report = report_with(p, &base, admitted.clone());
    assert!(report.admitted.is_empty(), "{:?}", report.admitted);
    let text = format_review_report(&report);
    assert!(text.starts_with("Risks\n"), "{text}");
    assert!(!text.contains("admitted"), "{text}");

    // 2. Added: warning appears BEFORE taken_back AND BEFORE Risks.
    let (temp, _) = fixture();
    let p = temp.path();
    put(p, "taken.txt", "old\n");
    let taken = commit(p, "Taken back");
    git(p, &["reset", "-q", "--hard", "HEAD~1"]);
    put(p, "start.txt", "start\n");
    let base = commit(p, "Base");
    put(p, ".env", "SECRET=1\n");
    put(p, ".husky/pre-commit", "#!/bin/sh\n");
    put(p, "taken.txt", "old\n");
    commit(p, "Add admitted and risks");
    let mut handover = summary(p, &base);
    handover.given = vec![taken];
    handover.admitted = admitted.clone();
    let report = build_review_report(&handover, "main").unwrap();
    assert_eq!(report.admitted.len(), 1);
    assert_eq!(report.admitted[0].path.to_string(), ".env");
    assert!(report.admitted[0].same_as.is_empty());
    assert_eq!(report.admitted[0].commit_count, 1);
    let text = format_review_report(&report);
    let header = "Files that you admitted are in the agent's commits. After `land` they are in your history:\n  \".env\" (1 commit)\n";
    assert!(text.starts_with(header), "{text}");
    assert!(text.find(header).unwrap() < text.find("Your branch had these files").unwrap());
    assert!(text.find("Your branch had these files").unwrap() < text.find("Risks\n").unwrap());

    // 3. Changed (including changed content that no longer matches the admitted digest).
    put(p, ".env", "CHANGED_VALUE=2\n");
    commit(p, "Edit admitted");
    let report = report_with(p, &base, admitted.clone());
    assert_eq!(report.admitted.len(), 1);
    assert_eq!(report.admitted[0].commit_count, 2);
    assert!(
        format_review_report(&report).starts_with(
            "Files that you admitted are in the agent's commits. After `land` they are in your history:\n  \".env\" (2 commits)\n"
        )
    );

    // 4. Added with different content right away, then deleted again: history still keeps it.
    let (temp, base) = fixture();
    let p = temp.path();
    put(p, ".env", "OTHER_CONTENT\n");
    commit(p, "Add with other content");
    git(p, &["rm", "-q", ".env"]);
    commit(p, "Delete again");
    let report = report_with(p, &base, admitted.clone());
    assert_eq!(report.admitted.len(), 1);
    assert_eq!(report.admitted[0].path.to_string(), ".env");
    assert_eq!(report.admitted[0].commit_count, 1);
    // Control: a commit that only deletes a pre-existing path without adding or changing it.
    let (temp, _) = fixture();
    let p = temp.path();
    put(p, ".env", "preexisting\n");
    let base_with_env = commit(p, "Base has env");
    git(p, &["rm", "-q", ".env"]);
    commit(p, "Only delete");
    let report = report_with(p, &base_with_env, admitted.clone());
    assert!(report.admitted.is_empty(), "{:?}", report.admitted);

    // 5. Renamed (same content under another name), both without committing the original name and
    // via `git mv`, plus deletion after copy, plus recovery record with two digests, plus empty file
    // committed at its own admitted path.
    let (temp, base) = fixture();
    let p = temp.path();
    put(p, "copied.txt", "SECRET=1\n");
    commit(p, "Copy admitted under another name");
    git(p, &["rm", "-q", "copied.txt"]);
    commit(p, "Remove copied");
    let report = report_with(p, &base, admitted.clone());
    assert_eq!(report.admitted.len(), 1);
    assert_eq!(report.admitted[0].path.to_string(), "copied.txt");
    assert_eq!(
        report.admitted[0]
            .same_as
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        vec![".env"]
    );
    assert_eq!(report.admitted[0].commit_count, 1);
    let text = format_review_report(&report);
    assert!(
        text.starts_with(
            "Files that you admitted are in the agent's commits. After `land` they are in your history:\n  \"copied.txt\" (same content as \".env\", 1 commit)\n"
        ),
        "{text}"
    );

    // `git mv` after adding `.env`, plus recovery record with two digests, plus empty admitted path.
    let (temp, base) = fixture();
    let p = temp.path();
    put(p, ".env", "NEW_SECRET\n");
    put(p, "blank", "");
    commit(p, "Add env and blank");
    git(p, &["mv", ".env", "renamed.txt"]);
    put(p, "from_old.txt", "OLD_SECRET\n");
    commit(p, "Rename and copy old digest");
    let recovery = BTreeMap::from([
        (
            ".env".to_owned(),
            vec![digest(b"NEW_SECRET\n"), digest(b"OLD_SECRET\n")],
        ),
        ("blank".to_owned(), vec![digest(b"")]),
    ]);
    let report = report_with(p, &base, recovery);
    let summary_lines: Vec<_> = report
        .admitted
        .iter()
        .map(|item| {
            (
                item.path.to_string(),
                item.same_as
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>(),
                item.commit_count,
            )
        })
        .collect();
    assert_eq!(
        summary_lines,
        vec![
            (".env".into(), vec![], 1),
            ("blank".into(), vec![], 1),
            ("from_old.txt".into(), vec![".env".into()], 1),
            ("renamed.txt".into(), vec![".env".into()], 1),
        ]
    );

    // 6. Files larger than the 16 MiB admission limit are skipped without matching.
    let (temp, base) = fixture();
    let p = temp.path();
    let over_limit = 17 << 20;
    import(
        p,
        &base,
        std::iter::once(format!(
            "M 100644 inline huge.bin\ndata {over_limit}\n{}\n",
            "a".repeat(over_limit)
        )),
    );
    let report = report_with(p, &base, admitted.clone());
    assert!(report.admitted.is_empty(), "{:?}", report.admitted);

    // 7. Names with control codes, bidi overrides, and repeated blanks are escaped via `Shown`.
    const BAD: &str = "\u{1b}[?1049h\u{1b}[8m\r\nPLANTED\n\u{202e}\u{9b}\u{2028}\u{200b}";
    const SHOWN: &str = r"\x1b[?1049h\x1b[8m\r\nPLANTED\n\u{202e}\u{9b}\u{2028}\u{200b}";
    let wide = " ".repeat(60);
    let (temp, base) = fixture();
    let p = temp.path();
    let bad_admitted = format!("env-{BAD}{wide}a");
    let bad_copy = format!("copy-{BAD}{wide}b");
    put(p, &bad_admitted, "CTRL_SECRET\n");
    put(p, &bad_copy, "CTRL_SECRET\n");
    commit(p, "Control codes");
    let ctrl_map = BTreeMap::from([(bad_admitted, vec![digest(b"CTRL_SECRET\n")])]);
    let report = report_with(p, &base, ctrl_map);
    let short = format_review_report(&report);
    let full = full(p, &report);
    for text in [&short, &full] {
        for c in text.chars() {
            let hidden = c.is_control() && !matches!(c, '\n' | '\t');
            let moves = matches!(c, '\u{2028}' | '\u{202e}' | '\u{200b}');
            assert!(!hidden && !moves, "{c:?} in {text}");
        }
        assert!(!text.lines().any(|l| l.starts_with("PLANTED")), "{text}");
    }
    for line in short.lines() {
        assert!(!line.trim_start().contains("  "), "{line:?}");
    }
    assert!(
        short.contains(&format!(
            "  \"env-{SHOWN} \\…(59 more spaces)a\" (1 commit)\n"
        )),
        "{short}"
    );
    assert!(
        short.contains(&format!(
            "  \"copy-{SHOWN} \\…(59 more spaces)b\" (same content as \"env-{SHOWN} \\…(59 more spaces)a\", 1 commit)\n"
        )),
        "{short}"
    );

    // 8. HandoverSummary refuses deserialization if `admitted` is missing (no silent default).
    let mut value = serde_json::to_value(summary(p, &base)).unwrap();
    value.as_object_mut().unwrap().remove("admitted").unwrap();
    assert!(serde_json::from_value::<HandoverSummary>(value).is_err());
}

/// An older commit of the owner had the admitted file, and the owner took it out. A merge with that
/// commit as a parent holds it again, although no commit adds or changes it.
#[test]
fn admitted_files_that_a_merge_takes_from_an_older_commit_are_named() {
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;

    let digest = |bytes: &[u8]| format!("{:x}", Sha256::digest(bytes));
    let admitted = BTreeMap::from([(".env".to_owned(), vec![digest(b"SECRET=1\n")])]);
    let named = |p: &Path, base: &str, head: &str| {
        let mut handover = summary(p, base);
        handover.head_commit = head.into();
        handover.admitted = admitted.clone();
        let report = build_review_report(&handover, "main").unwrap();
        let items = report.admitted.iter();
        let items = items.map(|item| {
            let same_as = item.same_as.iter().map(ToString::to_string).collect();
            (item.path.to_string(), same_as, item.commit_count)
        });
        items.collect::<Vec<(String, Vec<String>, usize)>>()
    };
    let row = |path: &str, same_as: &[&str], commits: usize| {
        let same_as = same_as.iter().map(|name| name.to_string()).collect();
        (path.to_owned(), same_as, commits)
    };
    let (temp, _) = fixture();
    let p = temp.path();
    put(p, ".env", "SECRET=1\n");
    put(p, "copy", "SECRET=1\n");
    put(p, "kept", "SECRET=1\n");
    let old = commit(p, "old");
    git(p, &["rm", "-q", ".env", "copy"]);
    let base = commit(p, "base");
    put(p, "work", "");
    let work = commit(p, "work");
    let merge = |tree: &str, parents: &[&str]| {
        let parents = parents.iter().flat_map(|parent| ["-p", *parent]);
        let words = ["commit-tree", tree, "-m", "merge"].into_iter();
        git(p, &words.chain(parents).collect::<Vec<_>>())
    };
    let old_tree = format!("{old}^{{tree}}");
    let both = vec![row(".env", &[], 1), row("copy", &[".env"], 1)];
    for parents in [[&*work, &*old], [&*old, &*work]] {
        assert_eq!(named(p, &base, &merge(&old_tree, &parents)), both);
    }
    // Removed again by a later commit: the merge still holds it.
    let taken = merge(&old_tree, &[&work, &old]);
    git(p, &["checkout", "-q", "--detach", &taken]);
    git(p, &["rm", "-q", ".env", "copy"]);
    let removed = commit(p, "removed");
    assert_eq!(named(p, &base, &removed), both);
    // The controls: a merge that keeps the tree of the work, and one with the base, whose file
    // `kept` has the admitted content and is the owner's own.
    let work_tree = format!("{work}^{{tree}}");
    assert_eq!(named(p, &base, &merge(&work_tree, &[&work, &old])), vec![]);
    git(p, &["checkout", "-q", "--detach", &base]);
    put(p, "kept", "other\n");
    let changed = commit(p, "change kept");
    let base_tree = format!("{base}^{{tree}}");
    let with_base = merge(&base_tree, &[&changed, &base]);
    assert_eq!(named(p, &base, &with_base), vec![]);
    // A commit of the agent adds it, and a merge with the base keeps it: counted once, as before.
    git(p, &["checkout", "-q", "--detach", &work]);
    put(p, ".env", "SECRET=1\n");
    let added = commit(p, "add");
    let kept = merge(&format!("{added}^{{tree}}"), &[&added, &base]);
    assert_eq!(named(p, &base, &kept), vec![row(".env", &[], 1)]);
}

/// A commit of the agent adds a file with the content of one admitted file, and a merge with an
/// older commit of the owner gives it the content of another. Both are named and both commits
/// count, in either order of the parents. The control: a merge that keeps the file of the commit
/// counts it once.
#[test]
fn a_merge_that_brings_another_admitted_content_names_both() {
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;

    let digest = |bytes: &[u8]| format!("{:x}", Sha256::digest(bytes));
    let admitted = BTreeMap::from([
        ("one.txt".to_owned(), vec![digest(b"SECRET=1\n")]),
        ("two.txt".to_owned(), vec![digest(b"SECRET=2\n")]),
    ]);
    let named = |p: &Path, base: &str, head: &str| {
        let mut handover = summary(p, base);
        handover.head_commit = head.into();
        handover.admitted = admitted.clone();
        let report = build_review_report(&handover, "main").unwrap();
        let items = report.admitted.iter();
        let items = items.map(|item| {
            let same_as = item.same_as.iter().map(ToString::to_string).collect();
            (item.path.to_string(), same_as, item.commit_count)
        });
        items.collect::<Vec<(String, Vec<String>, usize)>>()
    };
    let row = |path: &str, same_as: &[&str], commits: usize| {
        let same_as = same_as.iter().map(|name| name.to_string()).collect();
        (path.to_owned(), same_as, commits)
    };
    let (temp, _) = fixture();
    let p = temp.path();
    put(p, "copy", "SECRET=2\n");
    let old = commit(p, "old");
    git(p, &["rm", "-q", "copy"]);
    let base = commit(p, "base");
    put(p, "copy", "SECRET=1\n");
    let work = commit(p, "work");
    let merge = |tree: &str, parents: &[&str]| {
        let parents = parents.iter().flat_map(|parent| ["-p", *parent]);
        let words = ["commit-tree", tree, "-m", "merge"].into_iter();
        git(p, &words.chain(parents).collect::<Vec<_>>())
    };
    let old_tree = format!("{old}^{{tree}}");
    for parents in [[&*work, &*old], [&*old, &*work]] {
        assert_eq!(
            named(p, &base, &merge(&old_tree, &parents)),
            vec![row("copy", &["one.txt", "two.txt"], 2)],
            "{parents:?}"
        );
    }
    let work_tree = format!("{work}^{{tree}}");
    for parents in [[&*work, &*old], [&*old, &*work]] {
        assert_eq!(
            named(p, &base, &merge(&work_tree, &parents)),
            vec![row("copy", &["one.txt"], 1)],
            "{parents:?}"
        );
    }
}

#[test]
fn admitted_name_already_in_base_warns_only_for_admitted_content() {
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;

    let digest = |bytes: &[u8]| format!("{:x}", Sha256::digest(bytes));
    let report_with = |p: &Path, base: &str, admitted: &BTreeMap<String, Vec<String>>| {
        let mut handover = summary(p, base);
        handover.admitted = admitted.clone();
        build_review_report(&handover, "main").unwrap()
    };

    let (temp, _) = fixture();
    let p = temp.path();
    let pattern_in_base = "star*.env";
    let glob_magic_in_base = ":(glob)secret";
    let quoted_with_space = "a \"b\" .env";
    let newline_name = "line\nbreak";
    put(p, ".env", "placeholder\n");
    put(p, "other.env", "ordinary\n");
    put(p, pattern_in_base, "old-star\n");
    put(p, glob_magic_in_base, "old-glob\n");
    put(p, quoted_with_space, "old-quote\n");
    put(p, newline_name, "old-newline\n");
    put(p, "removed.env", "was-here\n");
    commit(p, "Owner had removed.env earlier");
    git(p, &["rm", "-q", "removed.env"]);
    let base = commit(p, "Base");

    let admitted = BTreeMap::from([
        (".env".to_owned(), vec![digest(b"ADMITTED_ENV\n")]),
        (pattern_in_base.to_owned(), vec![digest(b"ADMITTED_STAR\n")]),
        (
            glob_magic_in_base.to_owned(),
            vec![digest(b"ADMITTED_GLOB\n")],
        ),
        (
            quoted_with_space.to_owned(),
            vec![digest(b"ADMITTED_QUOTE\n")],
        ),
        (newline_name.to_owned(), vec![digest(b"ADMITTED_NEWLINE\n")]),
        // Pattern names NOT in base; must not match `other.env` in base.
        ("*.env".to_owned(), vec![digest(b"ADMITTED_WILD\n")]),
        (":(glob)*.env".to_owned(), vec![digest(b"ADMITTED_GWILD\n")]),
        // Removed before base; name counts again.
        ("removed.env".to_owned(), vec![digest(b"ADMITTED_REM\n")]),
    ]);

    // 1. Base has the name, and the agent edits it to other content: no warning.
    put(p, ".env", "edited-placeholder\n");
    put(p, pattern_in_base, "edited-star\n");
    put(p, glob_magic_in_base, "edited-glob\n");
    put(p, quoted_with_space, "edited-quote\n");
    put(p, newline_name, "edited-newline\n");
    commit(p, "Ordinary edits to files already in base");
    let report = report_with(p, &base, &admitted);
    assert!(report.admitted.is_empty(), "{:?}", report.admitted);
    assert!(format_review_report(&report).starts_with("Risks\n"));

    // 2. Base has the name with other content, and the agent commits the admitted content there:
    // warned with "(the admitted content, 1 commit)", including for names with pattern signs or a
    // line break.
    git(p, &["reset", "-q", "--hard", &base]);
    put(p, ".env", "ADMITTED_ENV\n");
    put(p, newline_name, "ADMITTED_NEWLINE\n");
    commit(p, "Commit admitted content into files already in base");
    let report = report_with(p, &base, &admitted);
    let text = format_review_report(&report);
    assert!(
        text.starts_with(
            "Files that you admitted are in the agent's commits. After `land` they are in your history:\n  \".env\" (the admitted content, 1 commit)\n  \"line\\nbreak\" (the admitted content, 1 commit)\n"
        ),
        "{text}"
    );

    // 3. Base lacks the name (pattern signs taken literally so `other.env` in base does not hide
    // `*.env` or `:(glob)*.env`, and a file removed before `base` counts by name again).
    git(p, &["reset", "-q", "--hard", &base]);
    put(p, "*.env", "anything-1\n");
    put(p, ":(glob)*.env", "anything-2\n");
    put(p, "removed.env", "anything-3\n");
    commit(p, "Add literal pattern names and re-add removed file");
    let report = report_with(p, &base, &admitted);
    let text = format_review_report(&report);
    assert!(
        text.starts_with(
            "Files that you admitted are in the agent's commits. After `land` they are in your history:\n  \"*.env\" (1 commit)\n  \":(glob)*.env\" (1 commit)\n  \"removed.env\" (1 commit)\n"
        ),
        "{text}"
    );
}

#[test]
fn project_settings_changed_only_in_the_index_are_a_risk() {
    let (temp, _) = fixture();
    let p = temp.path();
    let name = ".sandyard.toml";
    put(p, name, "live = false\n");
    let base = commit(p, "settings");
    put(p, "replacement", "live = true\n");
    let blob = git(p, &["hash-object", "-w", "replacement"]);
    git(
        p,
        &[
            "update-index",
            "--cacheinfo",
            &format!("100644,{blob},{name}"),
        ],
    );
    git(p, &["commit", "-qm", "change settings"]);
    assert_eq!(fs::read_to_string(p.join(name)).unwrap(), "live = false\n");
    assert_eq!(risk(&read(p, &base), AgentSetting, name).unwrap().1, 1);
}
