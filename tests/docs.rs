//! The pages in `docs/` must name what the program really has.
mod helpers;

use sandyard::{
    model::tables::PAIRS,
    presets::{PASSED_MODEL_COMBINATIONS, checked_version, get_preset},
    project_settings::parse_settings,
    rules::parse_rules_toml,
    types::{AllowedServer, PresetKind, ProjectSettings, PublishSpec, Rules, RunOverrides},
    wall::protected_paths_for_run,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
    process::Command,
};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn page(name: &str) -> String {
    fs::read_to_string(root().join("docs").join(name)).unwrap()
}

/// Without a time of birth for folders, Sandyard cannot tell whether the copy is still the same one.
#[test]
fn test_and_task_say_what_a_disk_without_a_time_of_birth_does() {
    let page = page("commands.md");
    let section = |name: &str| {
        let (_, rest) = page.split_once(&format!("\n## sandyard {name}\n")).unwrap();
        rest.split_once("\n## ").unwrap().0.to_owned()
    };
    let words = |text: String| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let task = words(section("task"));
    assert!(
        task.contains("On a disk that keeps no time of birth for folders, a task whose command exited 0 always ends `not-known`"),
        "{task}"
    );
    let test = words(section("test"));
    assert!(
        test.contains(
            "On a disk that keeps no time of birth for folders, they always say `Not tested`"
        ),
        "{test}"
    );
}

#[test]
fn the_postgres_example_locates_the_server_on_ubuntu() {
    let problems = page("problems.md");
    assert!(problems.contains("/usr/lib/postgresql/16/bin"));
    assert!(problems.contains("postgres -D FOLDER -k '' -h 127.0.0.1"));
}

#[test]
fn the_pixi_wait_of_thirty_seconds_is_the_supervisors() {
    let refusals = page("refusals.md");
    assert!(
        refusals.contains("the supervisor waited 30 seconds"),
        "docs/refusals.md must say that the 30 seconds are the supervisor's"
    );
    assert!(
        refusals.contains("no such limit"),
        "docs/refusals.md must say that the look of sandyard check has no such limit"
    );
}

#[test]
fn the_install_page_lists_what_going_back_to_07_loses() {
    let page = page("install.md");
    let section = page
        .split_once("\n## Going back to 0.7\n")
        .map(|(_, rest)| rest)
        .and_then(|rest| rest.split("\n## ").next())
        .expect("docs/install.md has Going back to 0.7");
    for words in [
        "ls --waiting",
        "sandyard test",
        "</dev/null",
        "tools add",
        "--agent",
        "unfinished",
    ] {
        assert!(
            section.contains(words),
            "Going back to 0.7 does not say {words}"
        );
    }
}

#[test]
fn the_pages_say_that_a_task_is_not_warned_about_a_logout() {
    let install = page("install.md");
    let guide = page("guide.md");
    let commands = page("commands.md");
    for (file, text) in [
        ("docs/install.md", install.as_str()),
        ("docs/guide.md", guide.as_str()),
        ("docs/commands.md", commands.as_str()),
    ] {
        assert!(
            text.contains("`sandyard task`")
                && (text.contains("prints no such warning")
                    || text.contains("prints no warning about that")),
            "{file} must say that a task prints no logout warning"
        );
        assert!(
            text.contains("ends at that logout")
                || text.contains("ends at logout")
                || text.contains("ends when your last login session ends"),
            "{file} must say that a task still ends at logout"
        );
    }
}

#[test]
fn the_install_page_build_example_does_not_name_a_version_that_gets_old() {
    let install = page("install.md");
    let line = install
        .lines()
        .find(|line| line.contains("(source 0123456789ab)"))
        .expect("docs/install.md names the source example");
    assert!(
        line.contains("version of this page"),
        "the build example must follow the version of this page: {line}"
    );
    assert!(
        !line.contains("sandyard 0."),
        "the build example must not name a version number: {line}"
    );
}

#[test]
fn the_build_and_test_instructions_cover_both_ubuntu_versions() {
    let install = page("install.md");
    for step in [
        "rustup",
        ". \"$HOME/.cargo/env\"",
        "Ubuntu 24.04 and 26.04",
        "build-essential",
    ] {
        assert!(install.contains(step), "{step}");
    }
    let readme = fs::read_to_string(root().join("README.md")).unwrap();
    let workflow = fs::read_to_string(root().join(".github/workflows/ci.yml")).unwrap();
    for step in [
        "bash tests/bwrap.sh load",
        "bash tests/bwrap.sh remove",
        "Install the helper, nono, the empty root folder and the rule",
    ] {
        assert!(workflow.contains(step) && readme.contains(step), "{step}");
    }
}

#[test]
fn the_end_of_the_service_is_not_an_empty_group() {
    let limits = page("limits.md");
    let line = limits.lines().find(|s| s.contains("dead disk")).unwrap();
    for part in [
        "the service has ended",
        "the launcher can return",
        "the control group still holds a program",
        "five seconds",
        "`yard-busy`",
    ] {
        assert!(line.contains(part), "{part}: {line}");
    }
}

/// `-dev` stands in the number until the release, and packaging/release.py says what the release changes.
#[test]
fn the_version_says_whether_it_is_released() {
    let version = env!("CARGO_PKG_VERSION");
    let read = |file: &str| fs::read_to_string(root().join(file)).unwrap();
    let changes = read("CHANGELOG.md");
    let top = changes.lines().find_map(|line| line.strip_prefix("## "));
    let top = top.unwrap();
    let wanted = match top.strip_suffix(" (unreleased)") {
        Some(number) => format!("{number}-dev"),
        None => top.to_owned(),
    };
    assert_eq!(
        version, wanted,
        "Cargo.toml and the top section of CHANGELOG.md, \"{top}\", do not fit together"
    );
    // Some places name only the first two numbers, `{m}`.
    let minor = version.rsplit_once('.').unwrap().0;
    for (file, words) in [
        ("README.md", &["**Version {}.**"][..]),
        ("SECURITY.md", &["for version {m} ("]),
        (
            "docs/design.md",
            &[
                "Status: version {}, ",
                "| Layer | Version {m} on Linux |",
                "Planned after version {m}\n",
            ],
        ),
        ("docs/threat-model.md", &["Status: version {}, "]),
        (
            "docs/index.html",
            &["them. Version {}.", "agents. Version {}.", "Version {}</b>"],
        ),
        (
            "docs/_layouts/default.html",
            &["agents. Version {}.", "Sandyard / v{}<"],
        ),
    ] {
        let text = read(file);
        for words in words {
            let words = words.replace("{}", version).replace("{m}", minor);
            assert!(text.contains(&words), "{file} does not say \"{words}\"");
        }
    }
}

/// The page on installing says how to go back to the line of releases before this one, so a new
/// version number asks for a new section there.
#[test]
fn the_install_page_says_how_to_go_back_from_this_version() {
    let read = |file: &str| fs::read_to_string(root().join(file)).unwrap();
    let version = env!("CARGO_PKG_VERSION");
    let minor = version.rsplit_once('.').unwrap().0;
    let changes = read("CHANGELOG.md");
    let before = changes
        .lines()
        .filter_map(|line| line.strip_prefix("## "))
        .filter_map(|title| Some(title.split(' ').next()?.rsplit_once('.')?.0))
        .find(|line| *line != minor)
        .unwrap();
    let heading = format!("\n## Going back to {before}\n");
    let page = read("docs/install.md");
    let section = page.split_once(&heading).map(|(_, rest)| rest);
    let section = section.and_then(|rest| rest.split("\n## ").next());
    assert!(
        section.is_some_and(|section| section.contains(&format!("{minor} "))),
        "docs/install.md needs a section \"Going back to {before}\" that speaks of {minor}"
    );
}

fn help(words: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_sandyard"))
        .args(words)
        .output()
        .unwrap();
    assert!(output.status.success(), "{words:?}");
    String::from_utf8(output.stdout).unwrap()
}

/// All options in a text. The common ones stand only once on the page.
fn options(text: &str) -> BTreeSet<&str> {
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
        .filter(|word| word.len() > 2 && word.starts_with("--"))
        // The `---` of a markdown table separator is not an option.
        .filter(|word| word.chars().any(|c: char| c.is_ascii_alphanumeric()))
        .filter(|word| !["--help", "--version"].contains(word))
        .collect()
}

/// Equal decisions within a minute share one line of the log, and `--follow` shows only the
/// first. Its help says so where the owner meets the option.
#[test]
fn the_help_of_follow_says_that_a_repeat_is_shown_once() {
    let help_text = help(&["log", "--help"])
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let said = help_text.contains("A repeat within a minute is shown once");
    assert!(said, "{help_text}");
}

#[test]
fn both_detach_instructions_explain_when_doubling_works() {
    let guide = page("commands.md");
    for command in ["run", "attach"] {
        let heading = format!("## sandyard {command}\n");
        let section = guide
            .split_once(&heading)
            .unwrap()
            .1
            .split("\n## ")
            .next()
            .unwrap();
        assert!(
            section.contains("If the first two keys differ, press the first key twice"),
            "{command}"
        );
    }
}

#[test]
fn follow_needs_a_readable_start_before_it_can_give_up_on_systemd() {
    for file in ["docs/commands.md", "docs/orca.md"] {
        let text = fs::read_to_string(root().join(file)).unwrap();
        let words = text.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            words.contains("a readable start line for this run"),
            "{file}"
        );
        assert!(words.contains("can keep waiting"), "{file}");
    }
}

#[test]
fn the_log_guide_explains_when_follow_prefers_the_active_run() {
    let page = page("commands.md");
    let (_, log) = page.split_once("## sandyard log\n").unwrap();
    let rule = log
        .lines()
        .find(|s| s.starts_with("Without `--run`,"))
        .unwrap();
    let (first, _) = rule.split_once("latest readable start time").unwrap();
    assert!(
        first.contains("`log --follow` prefers the active run"),
        "{rule}"
    );
    assert!(first.contains("record of the yard"), "{rule}");
    assert!(first.contains("`no-log`"), "{rule}");
}

#[test]
fn diff_help_says_what_the_json_review_leaves_out() {
    let text = help(&["diff", "--help"]);
    let json = text
        .lines()
        .find(|s| s.trim_start().starts_with("--json"))
        .unwrap();
    for part in [
        "without the patch",
        "shortened lists",
        "counts as the review",
    ] {
        assert!(json.contains(part), "{json}");
    }
}

#[test]
fn prove_help_names_the_option_that_ten_needs_with_json() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let refused = Command::new(env!("CARGO_BIN_EXE_sandyard"))
        .env_clear()
        .env("HOME", dir.path())
        .current_dir(dir.path())
        .args(["prove", "--ten", "--json"])
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let report: serde_json::Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert_eq!(report["error"]["code"], "invalid-command");
    assert!(report["data"].is_null());
    let hint = report["error"]["hint"].as_str().unwrap();
    assert!(hint.contains("--yes"), "{hint}");

    let text = help(&["prove", "--help"]);
    let ten = text
        .lines()
        .find(|s| s.trim_start().starts_with("--ten"))
        .unwrap();
    assert!(ten.contains("With --json, give --yes"), "{ten}");
}

#[test]
fn the_page_of_commands_has_each_command_and_option() {
    let page = page("commands.md");
    let help_text = help(&["--help"]);
    let commands = commands_of(&help_text);
    let index = page.split_once("\n## sandyard ").unwrap().0;
    let listed: Vec<_> = index
        .lines()
        .filter_map(|s| s.strip_prefix("| `")?.split_once('`').map(|(name, _)| name))
        .collect();
    assert_eq!(listed, commands);
    let parts: Vec<(&str, &str)> = page
        .split("\n## sandyard ")
        .skip(1)
        .map(|part| part.split_once('\n').unwrap())
        .collect();
    assert!(commands.len() > 5, "{commands:?}");
    assert_eq!(
        parts.iter().map(|part| part.0).collect::<Vec<_>>(),
        commands
    );
    for (command, part) in parts {
        if command != "help" {
            let mut help_text = help(&[command, "--help"]);
            // `sandyard key add` has options of its own, and its page is the page of `key`.
            let more: Vec<String> = commands_of(&help_text)
                .into_iter()
                .filter(|c| *c != "help")
                .map(str::to_owned)
                .collect();
            for sub in more {
                help_text += &help(&[command, &sub, "--help"]);
            }
            // Other commands, such as `sandyard delete --dry-run`, are examples of the same part.
            assert_eq!(options(part), options(&help_text), "{command}");
        }
    }
}

fn first_commit(repo: &Path) {
    let git = |args: &[&str]| {
        let status = helpers::git::git_command(repo)
            .args([
                "-c",
                "user.name=Tester",
                "-c",
                "user.email=test@example.invalid",
            ])
            .args(args)
            .status()
            .unwrap();
        assert!(status.success(), "{args:?}");
    };
    git(&["init", "-q", "--template=", "-b", "main"]);
    git(&["commit", "--allow-empty", "-qm", "first"]);
}

#[test]
fn the_first_previews_work_without_an_installed_agent_or_a_yard() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let repo = dir.path().join("project");
    fs::create_dir(&repo).unwrap();
    first_commit(&repo);
    let folders = [
        "HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "XDG_RUNTIME_DIR",
    ]
    .map(|name| {
        let folder = dir.path().join(name);
        fs::create_dir(&folder).unwrap();
        (name, folder)
    });
    let run = |words: &str| {
        let output = Command::new(env!("CARGO_BIN_EXE_sandyard"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .envs(folders.clone())
            .current_dir(&repo)
            .args(words.split_whitespace().skip(1))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    assert!(run("sandyard --help").contains("check"));
    let readme = fs::read_to_string(root().join("README.md")).unwrap();
    assert!(
        readme
            .lines()
            .any(|line| line == "sandyard run --rm -- /usr/bin/true"),
        "README.md lacks smoke test sandyard run --rm -- /usr/bin/true"
    );
    let smoke_preview = run("sandyard run --dry-run --rm -- /usr/bin/true");
    assert!(
        smoke_preview.starts_with("Preview of new yard ")
            && smoke_preview.contains("Agent: raw command\n"),
        "{smoke_preview}"
    );
    assert!(!dir.path().join("XDG_DATA_HOME/sandyard/yards").exists());
    for (file, words, agent, whole_line) in [
        (
            "docs/commands.md",
            "sandyard run --dry-run claude",
            "claude",
            false,
        ),
        (
            "docs/install.md",
            "sandyard run --dry-run -- /usr/bin/true",
            "raw command",
            true,
        ),
    ] {
        let text = fs::read_to_string(root().join(file)).unwrap();
        let present = if whole_line {
            text.lines().any(|line| line == words)
        } else {
            text.contains(words)
        };
        assert!(present, "{file} lacks {words}");
        let out = run(words);
        assert!(
            out.starts_with("Preview of new yard ") && out.contains(&format!("Agent: {agent}\n")),
            "{out}"
        );
        assert!(!dir.path().join("XDG_DATA_HOME/sandyard/yards").exists());
    }
}

#[test]
fn the_command_guide_shows_both_cases_of_the_one_password_prefix() {
    let page = page("commands.md");
    let rule = page.lines().find(|line| line.contains("`OP_`")).unwrap();
    for name in ["1Password", "`OP_COUNT`", "`op_count`", "`OPX_A`"] {
        assert!(rule.contains(name), "{rule}");
    }
}

#[test]
fn the_preview_has_help_and_explains_its_shorter_refusals() {
    assert!(options(&help(&["run", "--help"])).contains("--dry-run"));
    for name in ["commands.md", "refusals.md"] {
        assert!(page(name).contains("sandyard run --dry-run"), "{name}");
    }
    let page = page("commands.md");
    assert!(page.contains("the disk reserve"), "{page}");
    assert!(
        page.contains("not on a branch") && page.contains("has no commit"),
        "{page}"
    );

    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let repo = dir.path().join("repo");
    let home = dir.path().join("home");
    fs::create_dir(&repo).unwrap();
    fs::create_dir(&home).unwrap();
    // `CARGO_TARGET_TMPDIR` sits inside this Git worktree, so a refusal folder under it would
    // still be a Git project. The system temporary folder is not.
    let outside = tempfile::tempdir().unwrap();
    first_commit(&repo);
    let preview = Command::new(env!("CARGO_BIN_EXE_sandyard"))
        .env_clear()
        .env("HOME", &home)
        .env("PATH", "/usr/bin:/bin")
        .current_dir(&repo)
        .args(["run", "--dry-run", "--", "/usr/bin/true"])
        .output()
        .unwrap();
    let out = String::from_utf8(preview.stdout).unwrap();
    let err = String::from_utf8(preview.stderr).unwrap();
    assert_eq!(preview.status.code(), Some(0), "{err}{out}");
    assert!(out.starts_with("Preview of "), "{out}");

    let refused = Command::new(env!("CARGO_BIN_EXE_sandyard"))
        .env_clear()
        .env("HOME", &home)
        .env("PATH", "/usr/bin:/bin")
        .current_dir(outside.path())
        .args(["run", "--dry-run", "--", "/usr/bin/true"])
        .output()
        .unwrap();
    let err = String::from_utf8(refused.stderr).unwrap();
    assert_eq!(refused.status.code(), Some(1), "{err}");
    assert!(
        err.starts_with("sandyard: refused: not-a-git-repository\n"),
        "{err}"
    );
    assert!(
        err.contains("Choose a Git worktree with `--project`."),
        "{err}"
    );
}

#[test]
fn the_page_of_commands_names_every_agent_that_run_takes() {
    let help_text = help(&["run", "--help"]);
    let (_, values) = help_text.split_once("[possible values: ").unwrap();
    let values: Vec<&str> = values.split(']').next().unwrap().split(", ").collect();
    assert!(values.len() >= 4, "{values:?}");
    let listed: Vec<String> = values.iter().map(|v| format!("`{v}`")).collect();
    assert!(
        page("commands.md").contains(&format!("(possible values: {})", listed.join(", "))),
        "{listed:?}"
    );
}

/// The names under `Commands:` in the help of a command.
fn commands_of(help_text: &str) -> Vec<&str> {
    help_text
        .lines()
        .skip_while(|line| *line != "Commands:")
        .skip(1)
        .take_while(|line| !line.is_empty())
        .map(|line| line.split_whitespace().next().unwrap())
        .collect()
}

#[test]
fn the_page_of_refusals_has_each_code_once() {
    let page = page("refusals.md");
    let codes: Vec<&str> = include_str!("../src/types.rs")
        .split_once("fn default_code")
        .unwrap()
        .1
        .lines()
        .take_while(|line| *line != "    }")
        .filter_map(|line| line.split('"').nth(1))
        .collect();
    assert!(codes.len() > 25, "{codes:?}");
    let rows: Vec<&str> = page
        .lines()
        .filter_map(|line| line.strip_prefix("| `")?.split('`').next())
        .collect();
    // `errno-NUMBER` stands for the codes that a failed start makes from a system error.
    // They are made in the terminal and the supervisor, and not in the list of the kinds.
    let (errno_rows, rows): (Vec<&str>, Vec<&str>) =
        rows.into_iter().partition(|row| row.starts_with("errno-"));
    assert_eq!(errno_rows, ["errno-NUMBER"]);
    assert!(include_str!("../src/terminal.rs").contains("\"errno-{errno}\""));
    assert!(include_str!("../src/supervisor.rs").contains("\"errno-{errno}\""));
    // These are written where the refusal is made, and not in the list of the kinds.
    let others = [
        ("failed-check", include_str!("../src/json/commands.rs")),
        ("failed-proof", include_str!("../src/json/commands.rs")),
        ("not-all-removed", include_str!("../src/json/commands.rs")),
        ("not-started", include_str!("../src/task.rs")),
        ("not-running", include_str!("../src/supervisor.rs")),
        ("no-log", include_str!("../src/log.rs")),
        ("interrupted-landing", include_str!("../src/land.rs")),
        ("work-unknown", include_str!("../src/delete.rs")),
        ("newer-version-needed", include_str!("../src/yards.rs")),
        ("not-all-deleted", include_str!("../src/delete.rs")),
        ("disk-reserve-unknown", include_str!("../src/supervisor.rs")),
        (
            "memory-limit-exceeded",
            include_str!("../src/supervisor.rs"),
        ),
        ("stopped", include_str!("../src/supervisor.rs")),
        ("terminal-closed", include_str!("../src/supervisor.rs")),
        ("time-limit", include_str!("../src/supervisor.rs")),
        ("yard-not-confirmed", include_str!("../src/control.rs")),
        ("version-mismatch", include_str!("../src/terminal.rs")),
        ("waited-for", include_str!("../src/terminal.rs")),
        ("closed-test", include_str!("../src/test.rs")),
        (
            "not-a-closed-test",
            include_str!("../src/supervisor/closed.rs"),
        ),
        ("sign-in-and-key", include_str!("../src/presets/grok.rs")),
        ("method-not-allowed", include_str!("../src/push/pr.rs")),
        ("path-not-allowed", include_str!("../src/push/pr.rs")),
        ("host-not-allowed", include_str!("../src/push/pr.rs")),
        ("headers-too-large", include_str!("../src/push/pr.rs")),
        ("invalid-request", include_str!("../src/push/pr.rs")),
        ("request-timeout", include_str!("../src/push/pr.rs")),
        (
            "transfer-encoding-refused",
            include_str!("../src/push/pr.rs"),
        ),
        (
            "content-encoding-refused",
            include_str!("../src/push/pr.rs"),
        ),
        ("expectation-failed", include_str!("../src/push/pr.rs")),
        (
            "content-type-not-allowed",
            include_str!("../src/push/pr.rs"),
        ),
        ("missing-content-length", include_str!("../src/push/pr.rs")),
        ("body-too-large", include_str!("../src/push/pr.rs")),
        ("truncated-body", include_str!("../src/push/pr.rs")),
        ("invalid-json", include_str!("../src/push/pr.rs")),
        ("duplicate-json-key", include_str!("../src/push/pr.rs")),
        ("unknown-field", include_str!("../src/push/pr.rs")),
        ("missing-field", include_str!("../src/push/pr.rs")),
        ("invalid-title", include_str!("../src/push/pr.rs")),
        ("invalid-body", include_str!("../src/push/pr.rs")),
        ("head-owner-mismatch", include_str!("../src/push/pr.rs")),
        ("invalid-head-branch", include_str!("../src/push/pr.rs")),
        ("head-branch-not-allowed", include_str!("../src/push/pr.rs")),
        ("invalid-base-branch", include_str!("../src/push/pr.rs")),
        ("invalid-repository", include_str!("../src/push/pr.rs")),
        ("pushing-config-invalid", include_str!("../src/push/pr.rs")),
        ("pushing-disabled", include_str!("../src/push/pr.rs")),
        ("repository-mismatch", include_str!("../src/push/pr.rs")),
        ("app-credentials-missing", include_str!("../src/push/pr.rs")),
        ("app-id-mismatch", include_str!("../src/push/pr.rs")),
        (
            "github-endpoint-unavailable",
            include_str!("../src/push/pr.rs"),
        ),
        ("token-mint-failed", include_str!("../src/push/pr.rs")),
        ("github-redirect-refused", include_str!("../src/push/pr.rs")),
        ("github-request-failed", include_str!("../src/push/pr.rs")),
        ("github-rejected", include_str!("../src/push/pr.rs")),
        ("github-error", include_str!("../src/push/pr.rs")),
        (
            "github-malformed-response",
            include_str!("../src/push/pr.rs"),
        ),
        (
            "result-unknown-after-post",
            include_str!("../src/push/pr.rs"),
        ),
        (
            "result-unknown-malformed-201",
            include_str!("../src/push/pr.rs"),
        ),
        ("key-request", include_str!("../src/routes.rs")),
        ("key-host", include_str!("../src/routes.rs")),
        ("key-placeholder", include_str!("../src/routes.rs")),
        ("key-header", include_str!("../src/routes.rs")),
        ("key-method", include_str!("../src/routes.rs")),
        ("key-path", include_str!("../src/routes.rs")),
        ("key-missing", include_str!("../src/routes.rs")),
        ("key-rebound", include_str!("../src/routes.rs")),
        ("key-server", include_str!("../src/routes.rs")),
        ("key-tls", include_str!("../src/routes.rs")),
        ("key-redirect", include_str!("../src/routes.rs")),
        ("key-answer", include_str!("../src/routes.rs")),
        ("key-sent-unknown", include_str!("../src/routes.rs")),
        ("key-internal", include_str!("../src/routes.rs")),
        (
            "other-method-or-path",
            include_str!("../src/model/request.rs"),
        ),
        ("too-large", include_str!("../src/model/request.rs")),
        ("other-model", include_str!("../src/model/request.rs")),
        ("field-twice", include_str!("../src/model/request.rs")),
        ("answer-cut-off", include_str!("../src/model/request.rs")),
        ("broken-head", include_str!("../src/model/request.rs")),
        ("busy", include_str!("../src/model/serve.rs")),
        ("agent-gone", include_str!("../src/model/serve.rs")),
    ];
    for (code, source) in others {
        let prefix = if code == "not-started" {
            "sandyard: refused: "
        } else {
            ""
        };
        assert!(source.contains(&format!("\"{prefix}{code}\"")), "{code}");
    }
    let all: Vec<&str> = codes
        .into_iter()
        .chain(others.map(|(code, _)| code))
        .collect();
    // These stand in the log only. The row of `network-blocked` names them.
    for (code, source) in [
        ("lookup-failed", include_str!("../src/address.rs")),
        ("lookup-timeout", include_str!("../src/address.rs")),
        ("lookup-busy", include_str!("../src/address.rs")),
        ("unclear-request", include_str!("../src/filter.rs")),
        ("bad-name", include_str!("../src/filter.rs")),
    ] {
        assert!(source.contains(&format!("\"{code}\"")), "{code}");
        assert!(page.contains(&format!("`{code}`")), "{code}");
    }
    let unique: BTreeSet<&str> = rows.iter().copied().collect();
    assert_eq!(
        unique.len(),
        rows.len(),
        "duplicate code in docs/refusals.md"
    );
    let mut sorted_rows = rows.clone();
    sorted_rows.sort_unstable();
    let mut sorted_all = all.clone();
    sorted_all.sort_unstable();
    assert_eq!(sorted_rows, sorted_all);
    let first_day: Vec<&str> = page
        .split_once("\n## First-day refusals\n")
        .unwrap()
        .1
        .split("\n## ")
        .next()
        .unwrap()
        .lines()
        .filter_map(|line| line.strip_prefix("| `")?.split('`').next())
        .collect();
    assert_eq!(
        first_day,
        [
            "setup-failed",
            "missing-protection",
            "sign-in-required",
            "unreviewed-commit",
            "branch-moved",
            "uncommitted-work",
            "unlanded-commits",
            "yard-busy",
            "yard-stopped",
            "disk-reserve-low",
            "shared-limit-exceeded",
            "network-blocked",
        ]
    );
    let confirmed = page
        .lines()
        .find(|line| line.starts_with("| `yard-not-confirmed`"))
        .unwrap();
    for command in ["allow", "deny", "model off"] {
        assert!(
            confirmed.contains(&format!("`sandyard {command}`")),
            "{confirmed}"
        );
    }
    for pair in &PAIRS {
        let target = pair.line.strip_suffix(" HTTP/1.1").unwrap();
        assert!(page.contains(&format!("`{target}`")), "{target}");
    }
    // A row about a model server names several codes. No code of the route is missing.
    for source in [
        include_str!("../src/model/request.rs"),
        include_str!("../src/model/serve.rs"),
    ] {
        let (_, codes) = source.split_once("fn as_str(self)").unwrap();
        let (codes, _) = codes.split_once("\n    }\n").unwrap();
        let codes: Vec<&str> = codes.split('"').skip(1).step_by(2).collect();
        assert!(codes.len() > 5, "{codes:?}");
        for code in codes {
            assert!(page.contains(&format!("`{code}`")), "{code}");
        }
    }
}

#[test]
fn the_page_of_agents_has_each_combination_that_has_passed() {
    let page = page("agents.md");
    let (_, part) = page.split_once("\n## Model servers of your own\n").unwrap();
    let (part, _) = part.split_once("\n## ").unwrap();
    let rows: Vec<String> = part
        .lines()
        .filter(|line| line.starts_with("| "))
        .skip(2)
        .map(|line| line.rsplitn(2, " | ").last().unwrap().to_owned())
        .collect();
    let passed: Vec<String> = PASSED_MODEL_COMBINATIONS
        .iter()
        .map(|entry| {
            let who = match (entry.preset, entry.checked_version) {
                (Some(kind), Some(version)) => {
                    format!("{} {version}", get_preset(kind).unwrap().display_name)
                }
                _ => "A raw command".to_owned(),
            };
            let (server, version) = (entry.server, entry.server_version);
            format!("| {who} | `{server}` {version} | `{}`", entry.place)
        })
        .collect();
    assert_eq!(rows, passed);
}

#[test]
fn the_page_of_agents_has_each_server_and_locked_place() {
    let page = page("agents.md");
    let (claude, rest) = page.split_once("\n## Codex\n").unwrap();
    let (codex, grok) = rest.split_once("\n## Grok Build\n").unwrap();
    let (grok, omp) = grok.split_once("\n## OMP\n").unwrap();
    let parts = [
        (PresetKind::Omp, omp),
        (PresetKind::Claude, claude),
        (PresetKind::Codex, codex),
        (PresetKind::Grok, grok),
    ];
    for (kind, part) in parts {
        let preset = get_preset(kind).unwrap();
        // The table of servers names exactly the servers of the preset, in its order.
        let servers: Vec<&str> = part
            .split("\n### Servers\n")
            .nth(1)
            .unwrap()
            .split("\n### ")
            .next()
            .unwrap()
            .lines()
            .filter_map(|line| line.strip_prefix("| `")?.split('`').next())
            .collect();
        let hosts: Vec<&str> = preset.default_servers.iter().map(|s| &*s.host).collect();
        assert_eq!(servers, hosts, "{kind}");
        for server in &preset.default_servers {
            assert_eq!(server.port, 443, "{kind}");
        }
        // Each locked place stands in its list with its whole path.
        let locked = part.split("\n### Locked\n").nth(1).unwrap();
        let locked = locked.split("\n### ").next().unwrap();
        for place in &preset.protected_paths {
            let path = place.relative_path.to_str().unwrap();
            let shown = locked
                .lines()
                .any(|line| line.starts_with(&format!("- `{path}`")));
            let name = place.relative_path.file_name().unwrap().to_str().unwrap();
            // The older parts name some places only in a sentence: files that are restored or
            // cleaned before each start, and Claude Code's folder `.claude/` above its list.
            assert!(
                shown
                    || (!matches!(kind, PresetKind::Grok | PresetKind::Omp) && part.contains(name)),
                "{path}"
            );
        }
        let sign_in = preset.sign_in_rel_path.to_str().unwrap();
        assert!(part.contains(&format!("`{sign_in}`")), "{sign_in}");
        let hint = &preset.blocked_hint_instruction;
        assert!(hint.contains("/run/sandyard/blocked"), "{kind}");
    }
    // The list of Grok's locked places has nothing else in it.
    let locked = grok.split("\n### Locked\n").nth(1).unwrap();
    let locked = locked.split("\n### ").next().unwrap();
    let listed: Vec<&str> = locked
        .lines()
        .filter_map(|line| line.strip_prefix("- `")?.split('`').next())
        .collect();
    let preset = get_preset(PresetKind::Grok).unwrap();
    let mut places: Vec<&str> = preset
        .protected_paths
        .iter()
        .map(|p| p.relative_path.to_str().unwrap())
        .collect();
    let mut listed_sorted = listed.clone();
    listed_sorted.sort_unstable();
    places.sort_unstable();
    assert_eq!(listed_sorted, places);
}

fn attrs<'a>(text: &'a str, name: &str) -> Vec<&'a str> {
    let pat = format!("{name}=\"");
    text.split(&pat)
        .skip(1)
        .filter_map(|s| s.split('"').next())
        .collect()
}

fn anchors(path: &Path) -> BTreeSet<String> {
    let text = fs::read_to_string(path).unwrap();
    let mut ids: BTreeSet<String> = attrs(&text, "id").into_iter().map(str::to_owned).collect();
    let mut seen = BTreeMap::<String, usize>::new();
    for line in text.split("\n```").step_by(2).flat_map(str::lines) {
        if let Some((h, title)) = line.trim_start().split_once(' ')
            && !h.is_empty()
            && h.bytes().all(|b| b == b'#')
        {
            let slug: String = title
                .trim()
                .chars()
                .filter_map(|c| match c {
                    ' ' => Some('-'),
                    c if c.is_alphanumeric() || matches!(c, '_' | '-') => {
                        Some(c.to_ascii_lowercase())
                    }
                    _ => None,
                })
                .collect();
            let n = seen.entry(slug.clone()).or_insert(0);
            ids.insert(if *n == 0 { slug } else { format!("{slug}-{n}") });
            *n += 1;
        }
    }
    ids
}

#[test]
fn every_relative_link_and_anchor_leads_to_something() {
    let mut files = vec![root().join("README.md"), root().join("SECURITY.md")];
    files.extend(
        fs::read_dir(root().join("docs"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| matches!(p.extension().and_then(|s| s.to_str()), Some("md" | "html"))),
    );
    let layout = root().join("docs/_layouts/default.html");
    files.push(layout.clone());
    files.push(root().join("docs/schema/inspection.md"));
    let mut count = 0;
    for file in &files {
        let text = fs::read_to_string(file).unwrap();
        let mut links = [attrs(&text, "href"), attrs(&text, "src")].concat();
        if file.extension().is_some_and(|e| e == "md") {
            let md = text
                .split("\n```")
                .step_by(2)
                .flat_map(|s| s.split("](").skip(1));
            links.extend(md.filter_map(|p| p.split(')').next()?.split_whitespace().next()));
        }
        for link in links
            .into_iter()
            .filter(|l| !l.starts_with("http://") && !l.starts_with("https://"))
        {
            assert!(!link.starts_with("//"), "{file:?}: {link}");
            let (rel, frag) = link.split_once('#').unwrap_or((link, ""));
            if file == &layout && link == "#{{ section_id }}" {
                // Liquid takes this fragment directly from the rendered heading's id.
                continue;
            }
            // The manual layout also serves schema/inspection.html. A bare link there
            // points into schema/ instead of the site root.
            let rel = if file == &layout && !rel.is_empty() {
                rel.strip_prefix("{{ '/")
                    .and_then(|path| path.strip_suffix("' | relative_url }}"))
                    .unwrap_or_else(|| panic!("not relative to the site root: {link}"))
            } else {
                rel
            };
            if file.extension().is_some_and(|ext| ext == "html") {
                assert!(!rel.ends_with(".md"), "{file:?}: raw Markdown link {link}");
            }
            let target = if rel.is_empty() {
                file.clone()
            } else if file == &layout {
                root().join("docs").join(rel)
            } else {
                file.parent().unwrap().join(rel)
            };
            // Jekyll publishes Markdown beside the static landing page as HTML.
            // Validate fragments against the source of that exact page.
            let target = if !target.exists()
                && target
                    .parent()
                    .is_some_and(|dir| dir == root().join("docs"))
                && target.extension().is_some_and(|ext| ext == "html")
            {
                target.with_extension("md")
            } else {
                target
            };
            assert!(target.exists(), "{file:?}: missing {link}");
            assert!(
                frag.is_empty() || anchors(&target).contains(frag),
                "{file:?}: #{frag}"
            );
            count += 1;
        }
    }
    assert!(count >= 20, "only checked {count} links");
}

/// An empty line ends a table, and the rows after it then show as plain text.
#[test]
fn every_row_of_a_table_belongs_to_one_with_a_head() {
    let mut tables = 0;
    for entry in fs::read_dir(root().join("docs")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|end| end != "md") {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap();
        let lines: Vec<_> = text.lines().collect();
        for (at, line) in lines.iter().enumerate() {
            let is_first = at == 0 || !lines[at - 1].starts_with('|');
            if line.starts_with('|') && is_first {
                let next = lines.get(at + 1).copied().unwrap_or_default();
                let is_head = next.starts_with('|') && next.chars().all(|c| "|-: ".contains(c));
                assert!(is_head, "{}:{}: {line}", path.display(), at + 1);
                tables += 1;
            }
        }
    }
    assert!(tables > 10, "{tables}");
}

#[test]
fn index_html_loads_nothing_from_outside() {
    let html = page("index.html").to_ascii_lowercase();
    let ext =
        |v: &str| v.starts_with("http://") || v.starts_with("https://") || v.starts_with("//");
    assert!(!attrs(&html, "src").into_iter().any(ext), "external src");
    for tag in html.split("<link").skip(1) {
        let head = tag.split('>').next().unwrap_or("");
        assert!(!attrs(head, "href").into_iter().any(ext), "external <link>");
    }
    for bad in
        "@import url(http url(// url(\"http url('http fetch( xmlhttprequest websocket".split(' ')
    {
        assert!(!html.contains(bad), "external load: {bad}");
    }
    for s in html.split("<script").skip(1) {
        let body = s.split("</script>").next().unwrap_or("");
        assert!(
            !body.contains("http://") && !body.contains("https://"),
            "URL in <script>"
        );
    }
}

/// The top of `src/reserve.rs` names two things that get past the watch over the disk. The owner
/// reads only this page.
#[test]
fn the_page_of_limits_names_both_gaps_of_the_watch_over_the_disk() {
    let text = page("limits.md");
    let about = "- **Disk space reserve is an early stop, not a hard quota.**";
    let line = text.lines().find(|line| line.starts_with(about)).unwrap();
    for gap in ["between two checks", "the disk itself hangs"] {
        assert!(line.contains(gap), "{gap}");
    }
    assert!(line.contains("the end of the run waits"));
    assert!(
        line.contains("only where the file system has a fixed number of them"),
        "{line}"
    );
    assert!(line.contains("A quota of the disk is not seen"), "{line}");
}

/// A caller with a large unread upload saw a reset at the end of the yard in most tries, not in all.
/// So the page says that the end can reset the connection, and not that it always does.
#[test]
fn the_page_of_limits_says_that_the_end_of_a_yard_can_reset_a_connection() {
    let text = page("limits.md");
    let line = text
        .lines()
        .find(|line| line.contains("beyond what the yard has read"));
    let line = line.expect("the published ports name the unread upload");
    assert!(
        line.contains(
            "the end of the yard can reset the connection: the caller then gets an error"
        ),
        "{line}"
    );
    assert!(
        !line.contains("the end of the yard resets the connection"),
        "{line}"
    );
}

/// A `deny` of a project or a yard gives a yard that follows the global list a list of its own, without
/// the server. The pages say so where they say how a yard gets a list of its own.
#[test]
fn the_pages_say_that_a_deny_can_give_a_yard_a_list_of_its_own() {
    let commands = page("commands.md");
    let row = commands.lines().find(|line| {
        line.starts_with("| `--global` | For all yards that have no list of their own.")
    });
    let row = row.expect("the option --global of allow");
    assert!(row.contains("and with a `sandyard deny NAME` of its project or of it while NAME is on the global list"), "{row}");
    assert!(commands.contains("(a yard without a list of its own gets one, the global list without the server, so a later `sandyard allow --global SERVER` adds nothing to it"));
    let settings = page("settings.md");
    assert!(settings.contains(
        "and so does `sandyard deny` of a project or a yard for a server that is on the global list"
    ));
}

#[test]
fn the_page_of_limits_names_what_pixi_does_not_solve() {
    let text = page("limits.md");
    let (_, rest) = text
        .split_once("\n## 15. What `pixi` does not solve\n")
        .expect("docs/limits.md must have section 15 naming what pixi does not solve");
    let section = rest.split("\n## ").next().unwrap().to_ascii_lowercase();
    let items: Vec<&str> = section
        .lines()
        .filter(|l| l.starts_with("1. ") || l.starts_with("2. ") || l.starts_with("3. "))
        .collect();
    assert_eq!(items.len(), 3, "expected 3 numbered items, got {items:?}");
    let joined = items.join("\n");
    assert!(
        joined.contains("system services")
            && joined.contains("named")
            && joined.contains("socket")
            && joined.contains("postgresql"),
        "must name system services and programs that talk over named sockets (such as PostgreSQL)"
    );
    assert!(joined.contains("docker"), "must name Docker");
    assert!(
        joined.contains("conda-forge")
            && joined.contains("packages")
            && joined.contains("does not have"),
        "must name packages that conda-forge does not have"
    );
}

#[test]
fn interrupted_landing_advice_uses_literal_file_names() {
    let problems = page("problems.md");
    for command in ["diff", "checkout"] {
        let literal = format!("`git --literal-pathspecs {command} -- FILE`");
        assert!(problems.contains(&literal), "{literal}");
        assert!(!problems.contains(&format!("`git {command} -- FILE`")));
    }
}

/// The report finds an admitted file under another name by the bytes that Git stored. The guide and
/// the page of commands say what that does not find.
#[test]
fn the_pages_say_what_the_search_for_an_admitted_file_does_not_find() {
    for name in ["guide.md", "commands.md"] {
        let text = page(name);
        let said = text
            .lines()
            .find(|line| line.contains("exactly the bytes that you admitted"))
            .unwrap_or_else(|| panic!("{name} does not say it"));
        assert!(
            said.contains("Under another name")
                && said.contains("line endings")
                && said.contains("Git LFS"),
            "{name}: {said}"
        );
    }
}

#[test]
fn the_refusal_table_distinguishes_the_two_waits_of_deny() {
    let text = page("refusals.md");
    let row = text
        .lines()
        .find(|row| row.starts_with("| `yard-busy`"))
        .unwrap();
    assert!(!row.contains("`deny` does not refuse"), "{row}");
    assert!(
        row.contains("three seconds") && row.contains("ten seconds"),
        "{row}"
    );
    assert!(row.contains("may have closed the server already"), "{row}");
}

/// `push on` stores the key of the App before it writes its record and the settings. The page
/// does not promise that a refusal leaves nothing stored.
#[test]
fn the_page_of_pushing_does_not_promise_that_a_refusal_stores_nothing() {
    let text = page("pushing.md");
    assert!(!text.contains("nothing was stored yet"));
    let said = text
        .lines()
        .find(|line| line.contains("If `sandyard push on` refuses"))
        .expect("what a refusal of `push on` leaves");
    assert!(
        said.contains("can leave the key in the secret store already")
            && said.contains("keep the `.pem` file until `sandyard push on` succeeds")
            && said.contains("can even leave pushing on")
            && said.contains("sandyard push off")
            && !said.contains("nothing was switched on"),
        "{said}"
    );
}

#[test]
fn the_first_settings_file_on_the_page_of_settings_is_one_that_sandyard_reads() {
    let page = page("settings.md");
    let (_, section) = page.split_once("\n## A first file\n").unwrap();
    let (_, rest) = section.split_once("\n```toml\n").unwrap();
    let example = rest.split_once("\n```\n").unwrap().0;
    let settings = parse_settings(example.as_bytes()).unwrap();
    assert_eq!(
        settings,
        ProjectSettings {
            preset: Some(PresetKind::Claude),
            allowed_servers: vec![
                AllowedServer {
                    host: "db.example.com".to_owned(),
                    port: 5433,
                },
                AllowedServer {
                    host: "registry.npmjs.org".to_owned(),
                    port: 443,
                },
            ],
            env: vec![("NODE_ENV".to_owned(), "development".to_owned())],
            limits: RunOverrides {
                memory_bytes: Some(6 << 30),
                max_processes: Some(512),
                cpu_quota_percent: Some(200),
                runtime_limit_secs: Some(4 * 3600),
            },
            tmpfs_size_bytes: Some(1 << 30),
            live: Some(true),
            publish: vec![
                PublishSpec {
                    host_port: Some(8080),
                    yard_port: 3000,
                },
                PublishSpec {
                    host_port: None,
                    yard_port: 5173,
                },
            ],
        }
    );
    // A misspelt key in the project settings example must be rejected.
    for (from, to) in [("preset =", "presett ="), ("tmp_size =", "tmp_sizes =")] {
        let broken = example.replacen(from, to, 1);
        assert_ne!(broken, example);
        assert!(parse_settings(broken.as_bytes()).is_err(), "{from} -> {to}");
    }
}

#[test]
fn the_rules_file_on_the_page_of_settings_is_one_that_sandyard_reads() {
    let page = page("settings.md");
    let (_, section) = page.split_once("\n## Your rules\n").unwrap();
    let (_, rest) = section.split_once("\n```toml\n").unwrap();
    let example = rest.split_once("\n```\n").unwrap().0;
    let expected = |rules: &Rules| {
        rules.limits
            == sandyard::types::YardLimits {
                memory_bytes: 6 << 30,
                guaranteed_memory_bytes: None,
                max_processes: 256,
                cpu_quota_percent: 150,
                runtime_limit_secs: 12 * 3600,
                tmpfs_size_bytes: 128 << 20,
            }
            && rules.disk_reserve_bytes == 5 << 30
            && rules.allowed_servers
                == vec![
                    AllowedServer {
                        host: "db.example.com".to_owned(),
                        port: 5433,
                    },
                    AllowedServer {
                        host: "registry.npmjs.org".to_owned(),
                        port: 443,
                    },
                ]
            && rules.own_addresses == vec![IpAddr::from([203, 0, 113, 7])]
            && rules.tool_dirs == vec![PathBuf::from("/home/you/.local/bin")]
            && rules.shared_memory_limit_bytes == Some(8 << 30)
            && rules.shared_cpu_quota_percent == Some(400)
    };
    let rules = parse_rules_toml(example).unwrap();
    assert!(expected(&rules), "{rules:?}");
    // A misspelt key in the rules example must be rejected.
    for (from, to) in [
        ("allowed_servers =", "allowed_server ="),
        ("disk_reserve =", "disk_reserves ="),
    ] {
        let broken = example.replacen(from, to, 1);
        assert_ne!(broken, example);
        assert!(parse_rules_toml(&broken).is_err(), "{from} -> {to}");
    }
    // A changed shared quota must not match the documented literal values.
    for (from, to) in [
        ("memory = \"8GiB\"", "memory = \"16GiB\""),
        ("cpus = 4", "cpus = 8"),
    ] {
        let changed = example.replacen(from, to, 1);
        assert_ne!(changed, example);
        let parsed = parse_rules_toml(&changed).unwrap();
        assert!(!expected(&parsed), "{from} -> {to}");
    }
}

/// The row of `allow --until-stop` does not start with a code, so the test of the codes above does
/// not count it. Its codes are the constants of the supervisor from `NOT_LIVE` on, and those with
/// which the filter keeps a server closed.
#[test]
fn the_page_of_refusals_has_each_code_of_temporary_access() {
    let supervisor = include_str!("../src/supervisor.rs");
    let filter = include_str!("../src/filter.rs");
    // The value of each constant whose definition starts like this.
    let values = |source: &'static str| -> Vec<&'static str> {
        let lines = source.lines().filter(|line| line.contains(": &str = "));
        lines.filter_map(|line| line.split('"').nth(1)).collect()
    };
    let (_, block) = supervisor.split_once("\npub const NOT_LIVE").unwrap();
    let block = block.split_once("\nconst FILTER_NOT_ON_LIST").unwrap().0;
    let mut codes = values(block);
    // Only an `allow` without `--until-stop` answers this.
    codes.retain(|code| *code != "not-on-this-list");
    for (source, name) in [
        (supervisor, "const ALLOW_FAILED"),
        (filter, "const DENIED"),
        (filter, "const RULES_NOT_WATCHED"),
        (filter, "const KEY_ROUTE_ONLY"),
    ] {
        let (_, rest) = source.split_once(&format!("{name}: ")).unwrap();
        codes.push(rest.split('"').nth(1).unwrap());
    }
    codes.sort_unstable();

    let page = page("refusals.md");
    let start = "| For `sandyard allow --until-stop --run NAME SERVER`:";
    let row = page.lines().find_map(|line| line.strip_prefix(start));
    let cell = row.unwrap().split('|').next().unwrap();
    let mut listed: Vec<&str> = cell.split('`').skip(1).step_by(2).collect();
    listed.sort_unstable();
    assert_eq!(listed, codes);
}

#[test]
fn the_page_of_agents_has_each_place_that_every_yard_locks() {
    let page = page("agents.md");
    let (_, section) = page.split_once("\n## What every yard locks\n").unwrap();
    let section = section.split("\n## ").next().unwrap();
    let mut listed = Vec::new();
    for line in section.lines().filter(|line| line.starts_with("- ")) {
        let root = match line.split_once(", the files ").unwrap().0 {
            "- In the copy of your project" => "Copy",
            "- In the home of the yard" => "YardHome",
            other => panic!("unknown place: {other}"),
        };
        let (files, folders) = line.split_once("and the folders ").unwrap();
        for (kind, names) in [("File", files), ("Directory", folders)] {
            for path in names.split('`').skip(1).step_by(2) {
                listed.push(format!("{root} {kind} {path}"));
            }
        }
    }
    let mut locked: Vec<String> = protected_paths_for_run(None)
        .unwrap()
        .iter()
        .map(|p| format!("{:?} {:?} {}", p.root, p.kind, p.relative_path.display()))
        .collect();
    listed.sort();
    locked.sort();
    assert_eq!(listed, locked);
}

/// Another version of an agent can have other settings, so the page says which one was checked.
#[test]
fn the_page_of_agents_names_the_version_of_each_agent_that_was_checked() {
    let page = page("agents.md");
    let workflow = fs::read_to_string(root().join(".github/workflows/ci.yml")).unwrap();
    for (kind, heading, said, download) in [
        (
            PresetKind::Claude,
            "Claude Code",
            "The preset was checked with Claude Code",
            "Claude Code",
        ),
        (
            PresetKind::Codex,
            "Codex",
            "The preset was checked with Codex",
            "Codex",
        ),
        (
            PresetKind::Grok,
            "Grok Build",
            "The preset was checked with Grok Build",
            "Grok Build",
        ),
        (PresetKind::Omp, "OMP", "The preset targets Oh My Pi", "OMP"),
    ] {
        let version = checked_version(kind);
        let (_, section) = page.split_once(&format!("\n## {heading}\n")).unwrap();
        let section = section.split("\n## ").next().unwrap();
        let sentence = format!("{said} {version}.");
        assert!(section.contains(&sentence), "docs/agents.md: {sentence}");
        for other in section.split(&format!("{heading} ")).skip(1) {
            let is_version = other.starts_with(|c: char| c.is_ascii_digit());
            assert!(
                !is_version || other.starts_with(version),
                "docs/agents.md: {heading} {other:.20}"
            );
        }
        let step = format!("Download and check {download} {version}\n");
        let (_, step) = workflow.split_once(&step).expect(&step);
        let step = step.split("- name:").next().unwrap();
        let address = step
            .split_whitespace()
            .find(|word| word.contains("https://"));
        let address = address.expect("the step has an address");
        assert!(address.contains(version), "ci.yml: {address}");
    }
}

#[test]
fn the_page_of_commands_and_refusals_separate_slow_start_and_runtime_time_limits() {
    let commands = page("commands.md");
    let line = commands
        .lines()
        .find(|line| line.contains("time-limit-exceeded"))
        .expect("time-limit paragraph in docs/commands.md");
    assert!(
        line.contains("`time-limit-exceeded`")
            && line.contains("`start-refused`")
            && line.contains("`time-limit`")
            && line.contains("if the log has opened"),
        "{line}"
    );
    let refusals = page("refusals.md");
    let row = refusals
        .lines()
        .find(|line| line.starts_with("| `time-limit` |"))
        .expect("time-limit row in docs/refusals.md");
    assert!(!row.contains("2h"), "{row}");
}

#[test]
fn the_page_of_commands_distinguishes_json_and_text_temporary_server_guides() {
    let commands = page("commands.md");
    let line = commands
        .lines()
        .find(|line| line.contains("until this run stops") && line.contains("yard.json"))
        .expect("until-stop guide paragraph in docs/commands.md");
    assert!(
        line.contains("always names it in `/run/sandyard/yard.json`")
            && line.contains("when the list fits")
            && line.contains("`until_stop_servers`"),
        "{line}"
    );
}

#[test]
fn the_page_of_settings_describes_the_sixteen_worktree_cap_and_displacement() {
    let settings = page("settings.md");
    let line = settings
        .lines()
        .find(|line| line.contains("--revoke-all --project FOLDER"))
        .expect("revoke-all paragraph in docs/settings.md");
    assert!(
        line.contains("16 remembered linked worktree paths in total")
            && line.contains("displace an older live linked worktree path"),
        "{line}"
    );
}

#[test]
fn the_page_of_limits_states_that_lock_holders_may_remain_unknown() {
    let limits = page("limits.md");
    let line = limits
        .lines()
        .find(|line| line.contains("/proc/locks"))
        .expect("lock-holder limit in docs/limits.md");
    assert!(
        line.contains("reads `/proc/locks` up to three times in total")
            && !line.contains("retry up to three")
            && line.contains("overlay")
            && line.contains("namespaces")
            && line.contains("remain unknown"),
        "{line}"
    );
}

#[test]
fn design_names_test_among_offline_service_commands() {
    let design = page("design.md");
    let line = design
        .lines()
        .find(|line| line.contains("start one offline service for their questions"))
        .expect("offline service sentence in docs/design.md");
    assert!(line.contains("`test`"), "{line}");
}
