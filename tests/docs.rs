//! The pages in `docs/` must name what the program really has.
mod helpers;

use sandyard::{
    presets::{checked_version, get_preset},
    rules::parse_rules_toml,
    types::{PresetKind, Rules},
    wall::protected_paths_for_run,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn page(name: &str) -> String {
    fs::read_to_string(root().join("docs").join(name)).unwrap()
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
    for (file, words) in [
        ("README.md", &["**Version {}.**"][..]),
        ("docs/design.md", &["Status: version {}, "]),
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
            let words = words.replace("{}", version);
            assert!(text.contains(&words), "{file} does not say \"{words}\"");
        }
    }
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

#[test]
fn the_page_of_commands_has_each_command_and_option() {
    let page = page("commands.md");
    let help_text = help(&["--help"]);
    let commands = commands_of(&help_text);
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
    for (file, words, agent) in [
        ("README.md", "sandyard run --dry-run claude", "claude"),
        (
            "docs/install.md",
            "sandyard run --dry-run -- /usr/bin/true",
            "raw command",
        ),
    ] {
        let text = fs::read_to_string(root().join(file)).unwrap();
        assert!(
            text.lines().any(|line| line == words),
            "{file} lacks {words}"
        );
        let out = run(words);
        assert!(
            out.starts_with("Preview of new yard ") && out.contains(&format!("Agent: {agent}\n")),
            "{out}"
        );
        assert!(!dir.path().join("XDG_DATA_HOME/sandyard/yards").exists());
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
        ("key-internal", include_str!("../src/routes.rs")),
    ];
    for (code, source) in others {
        assert!(source.contains(&format!("\"{code}\"")), "{code}");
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
    assert_eq!(rows, all);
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
            && said.contains("keep the `.pem` file until `sandyard push on` succeeds"),
        "{said}"
    );
}

#[test]
fn the_rules_file_on_the_page_of_settings_is_one_that_sandyard_reads() {
    let page = page("settings.md");
    let (_, section) = page.split_once("\n## Your rules\n").unwrap();
    let (_, rest) = section.split_once("\n```toml\n").unwrap();
    let example = rest.split_once("\n```\n").unwrap().0;
    let rules = parse_rules_toml(example).unwrap();
    let defaults = Rules::default();
    // The example fixes the limit for a 16 GB computer, including on smaller test machines.
    let mut expected = defaults.limits;
    expected.memory_bytes = 6 << 30;
    assert_eq!(rules.limits, expected);
    assert_eq!(rules.disk_reserve_bytes, defaults.disk_reserve_bytes);
    // And it shows every other key.
    assert!(!rules.allowed_servers.is_empty());
    assert!(!rules.own_addresses.is_empty());
    assert!(!rules.tool_dirs.is_empty());
    assert!(rules.shared_memory_limit_bytes.is_some());
    assert!(rules.shared_cpu_quota_percent.is_some());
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
    let start = "| For `sandyard allow --until-stop`:";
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
