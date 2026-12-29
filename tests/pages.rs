//! Pages must name command lines that the parser takes.
//!
//! Open, because this task does not change the refusals page:
//! - `docs/refusals.md`: `sandyard allow --until-stop`
//!
//! A quoted argument with spaces is split at those spaces.
//! The messages of the source are not checked here: that reader does not fit in 350 lines.

use clap::CommandFactory;
use clap::error::ErrorKind;
use sandyard::cli::{Cli, parse_args};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const TOKEN: &str = "v1.0123456789abcdef0123456789abcdef.1700000000000.00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const SKIP: &[(&str, &str)] = &[("docs/refusals.md", "sandyard allow --until-stop")];

fn placeholder(w: &str) -> &str {
    match w {
        "TOKEN" | "TOKEN..." => TOKEN,
        "[HOST_PORT:]PORT" | "HOST_PORT:PORT" => "8080:3000",
        "NAME:PORT" => "example.com:443",
        "NAME=VALUE" => "FOO=bar",
        "COMMAND" | "COMMAND..." => "run",
        "FOLDER" | "DIR" => "/example",
        "SERVER" => "example.com",
        "HEADER" => "x-api-key",
        "PREFIX" => "/v1/",
        "DIGEST" => DIGEST,
        "METHOD" => "POST",
        "AGENT" => "claude",
        "NAME" => "yard-1",
        "FILE" => "app.pem",
        "HOST" => "api.example.com",
        "PORT" => "443",
        "KEYS" => "ctrl-x",
        "ID" => "123456",
        _ => w,
    }
}

fn rel(path: &Path) -> String {
    path.strip_prefix(env!("CARGO_MANIFEST_DIR"))
        .unwrap()
        .display()
        .to_string()
}

fn walk(dir: &Path, ext: &str, skip: &[&str], out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            if !skip.iter().any(|s| p.file_name().is_some_and(|n| n == *s)) {
                walk(&p, ext, skip, out);
            }
        } else if p.extension().is_some_and(|x| x == ext) {
            out.push(p);
        }
    }
}

fn names() -> (BTreeSet<String>, BTreeSet<String>) {
    fn rec(
        cmd: &clap::Command,
        prefix: &str,
        vis: &mut BTreeSet<String>,
        hid: &mut BTreeSet<String>,
    ) {
        for sub in cmd.get_subcommands() {
            let name = if prefix.is_empty() {
                sub.get_name().into()
            } else {
                format!("{prefix} {}", sub.get_name())
            };
            if sub.is_hide_set() {
                hid.insert(sub.get_name().into());
            } else {
                vis.insert(name.clone());
            }
            rec(sub, &name, vis, hid);
        }
    }
    let (mut vis, mut hid) = (BTreeSet::new(), BTreeSet::new());
    rec(&Cli::command(), "", &mut vis, &mut hid);
    (vis, hid)
}

fn is_cmd(t: &str) -> bool {
    let mut w = t.split_whitespace();
    w.next() == Some("sandyard")
        && w.next()
            .is_some_and(|n| !n.starts_with(|c: char| c.is_ascii_digit()))
}

fn ticks(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let (mut rest, mut line) = (text, 1usize);
    while let Some(s) = rest.find('`') {
        line += rest[..s].bytes().filter(|&b| b == b'\n').count();
        rest = &rest[s + 1..];
        let Some(e) = rest.find('`') else { break };
        let inner = rest[..e].split_whitespace().collect::<Vec<_>>().join(" ");
        if is_cmd(&inner) {
            out.push((line, inner));
        }
        line += rest[..e].bytes().filter(|&b| b == b'\n').count();
        rest = &rest[e + 1..];
    }
    out
}

fn join_shell(rows: &[(usize, String)], file: &str, found: &mut Vec<(String, usize, String)>) {
    let mut i = 0;
    while i < rows.len() {
        let (start, mut text) = (rows[i].0, rows[i].1.clone());
        while text.trim_end().ends_with('\\') && i + 1 < rows.len() {
            text = format!(
                "{} {}",
                text.trim_end().trim_end_matches('\\').trim_end(),
                rows[i + 1].1.trim()
            );
            i += 1;
        }
        let line = text.trim().strip_prefix("$ ").unwrap_or(text.trim());
        let cand = is_cmd(line).then_some(line).or_else(|| {
            line.rsplit_once('|')
                .and_then(|(_, r)| is_cmd(r.trim()).then_some(r.trim()))
        });
        if let Some(c) = cand {
            found.push((
                file.into(),
                start,
                c.split_whitespace().collect::<Vec<_>>().join(" "),
            ));
        }
        i += 1;
    }
}

fn page_cmds(path: &Path) -> Vec<(String, usize, String)> {
    let text = fs::read_to_string(path).unwrap();
    let file = rel(path);
    let mut found: Vec<_> = ticks(&text)
        .into_iter()
        .map(|(n, t)| (file.clone(), n, t))
        .collect();
    if path.extension().is_some_and(|e| e == "html") {
        let low = text.to_ascii_lowercase();
        let mut from = 0;
        while let Some(at) = low[from..].find("<code") {
            let start = from + at;
            let Some(gt) = low[start..].find('>') else {
                break;
            };
            let ia = start + gt + 1;
            let Some(end) = low[ia..].find("</code>") else {
                break;
            };
            let mut inner = String::new();
            let mut hide = false;
            for c in text[ia..ia + end].chars() {
                match c {
                    '<' => hide = true,
                    '>' => hide = false,
                    _ if !hide => inner.push(c),
                    _ => {}
                }
            }
            let line = text[..start].bytes().filter(|&b| b == b'\n').count() + 1;
            let rows: Vec<_> = inner
                .lines()
                .enumerate()
                .map(|(n, r)| (line + n, r.to_owned()))
                .collect();
            join_shell(&rows, &file, &mut found);
            from = ia + end + 7;
        }
        return found;
    }
    let (mut fence, mut inf) = (Vec::new(), false);
    for (i, line) in text.lines().enumerate() {
        if line.trim_start().starts_with("```") {
            if inf {
                join_shell(&fence, &file, &mut found);
                fence.clear();
            }
            inf = !inf;
        } else if inf {
            fence.push((i + 1, line.to_owned()));
        }
    }
    found
}

fn mapped(text: &str) -> String {
    text.split_whitespace()
        .map(|w| {
            placeholder(
                w.strip_prefix('<')
                    .and_then(|s| s.strip_suffix('>'))
                    .unwrap_or(w),
            )
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn variants(text: &str) -> Result<Vec<String>, String> {
    let Some(at) = text.find('[') else {
        return Ok(vec![mapped(text)]);
    };
    let Some(end) = text[at + 1..].find(']') else {
        return Err("a square bracket is not closed".into());
    };
    let inner = text[at + 1..at + 1 + end].trim();
    let mut out = variants(&format!("{}{inner}{}", &text[..at], &text[at + 2 + end..]))?;
    out.extend(variants(&format!(
        "{}{}",
        &text[..at],
        &text[at + 2 + end..]
    ))?);
    Ok(out)
}

fn fill(text: &str) -> Result<Vec<String>, String> {
    let mut out = text.to_owned();
    if let Some((left, _)) = out.split_once(" < ") {
        out = left.to_owned();
    }
    variants(&out.replace("[HOST_PORT:]PORT", "8080:3000"))
}

fn parse(line: &str) -> Result<(), String> {
    match parse_args(line.split_whitespace()) {
        Ok(_) => Ok(()),
        Err(e) if matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

fn ok_line(text: &str, p: &str, vis: &BTreeSet<String>, hid: &BTreeSet<String>) -> bool {
    let parsed = p.replace("...", "");
    let args: Vec<&str> = p.split_whitespace().collect();
    let path_only = !text.contains('[')
        && args.first() == Some(&"sandyard")
        && args.len() >= 2
        && !args
            .iter()
            .skip(1)
            .any(|w| w.starts_with('-') || *w == "...")
        && vis.contains(&args[1..].join(" "));
    let hidden = |line: &str| {
        let a: Vec<&str> = line.split_whitespace().collect();
        a.iter().skip(1).any(|w| hid.contains(*w))
            || (a.get(1) == Some(&"prune")
                && a.iter()
                    .any(|w| *w == "--force" || w.starts_with("--force=")))
    };
    !hidden(p) && (path_only || parse(&parsed).is_ok()) && !hidden(&parsed)
}

fn check(found: &[(String, usize, String)]) {
    let (vis, hid) = names();
    let (mut fail, mut n, mut seen) = (Vec::new(), 0, BTreeSet::new());
    for (file, line, text) in found {
        if SKIP.iter().any(|(f, t)| f == file && t == text)
            || !seen.insert((file.clone(), *line, text.clone()))
        {
            continue;
        }
        n += 1;
        match fill(text) {
            Err(why) => fail.push(format!("{file}:{line}: `{text}` is not a command line that Sandyard takes. {why}. Repair it, or name that file and text in tests/pages.rs.")),
            Ok(prepared) if prepared.iter().all(|p| ok_line(text, p, &vis, &hid)) => {}
            Ok(prepared) => {
                let shown = prepared.first().cloned().unwrap_or_default();
                let why = parse(&shown.replace("...", "")).err().unwrap_or_else(|| "hidden command or flag that is always refused".into());
                fail.push(format!("{file}:{line}: `{text}` is not a command line that Sandyard takes. After filling placeholders it is `{shown}`. {}. Repair it, or name that file and text in tests/pages.rs. Unknown placeholders belong in placeholder.", why.lines().next().unwrap_or(&why)));
            }
        }
    }
    assert!(n > 20, "only checked {n} command lines");
    assert!(fail.is_empty(), "{}", fail.join("\n\n"));
}

#[test]
fn every_command_line_on_a_page_is_one_the_parser_takes() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut paths = vec![root.join("README.md"), root.join("docs/index.html")];
    walk(
        &root.join("docs"),
        "md",
        &["assets", "_layouts"],
        &mut paths,
    );
    paths.sort();
    check(&paths.iter().flat_map(|p| page_cmds(p)).collect::<Vec<_>>());
}
