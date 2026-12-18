//! The pages in `docs/` must name what the program really has.
use sandyard::{presets::get_preset, types::PresetKind};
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
    // These are written where the refusal is made, and not in the list of the kinds.
    let others = [
        ("not-running", include_str!("../src/supervisor.rs")),
        ("no-log", include_str!("../src/log.rs")),
        ("interrupted-landing", include_str!("../src/land.rs")),
        ("work-unknown", include_str!("../src/delete.rs")),
        ("not-all-deleted", include_str!("../src/delete.rs")),
        ("disk-reserve-unknown", include_str!("../src/supervisor.rs")),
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
