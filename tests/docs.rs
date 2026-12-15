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
    let (claude, codex) = page.split_once("\n## Codex\n").unwrap();
    for (kind, part) in [(PresetKind::Claude, claude), (PresetKind::Codex, codex)] {
        let preset = get_preset(kind).unwrap();
        for server in &preset.default_servers {
            assert!(part.contains(&server.host), "{}", server.host);
        }
        for place in &preset.protected_paths {
            let name = place.relative_path.file_name().unwrap().to_str().unwrap();
            assert!(part.contains(name), "{name}");
        }
        let sign_in = preset.sign_in_rel_path.to_str().unwrap();
        assert!(part.contains(sign_in), "{sign_in}");
    }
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
