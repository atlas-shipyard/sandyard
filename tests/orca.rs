//! Integration tests for `sandyard diff --json`, versioned JSON schemas across `ls --json`,
//! `log --follow --json`, and `diff --json`, linked Git worktree review/landing, and Orca
//! isolation inside an ordinary yard.

mod helpers;

use helpers::{
    failpoints::{git, until},
    owner::{Owner, end, wait},
    queue::without_wait,
};
use sandyard::{
    folders::ensure_private_dir,
    json::{SCHEMA_VERSION, VERSION_FIELD, to_line},
    log::{open_run_log, record_event},
    ls::{LsOutput, YardEntry, YardKind, YardState},
    publish::PublishedPort,
    report::{
        DiffOutput, DiffRiskCategory, Shown, build_review_report, diff_output_from_report,
        format_review_report, show_json_and_record, write_diff_json,
    },
    types::{
        AdmittedItem, AllowedServer, CommitSummary, ConnectionDecision, CopyMetadata, EndReason,
        EventSource, HandoverSummary, LeftFiles, LogEvent, NonoAuditStatus, PresetKind,
        RecordedPlace, RefusalKind, ReviewReport, RiskCategory::*, RiskItem, RunId, SandyardPaths,
        TakenBack, Timestamp, YardId, YardLimits, escape_control_chars,
    },
    yards::{read_copy_metadata, write_copy_metadata},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::TcpStream,
    os::{
        linux::net::SocketAddrExt,
        unix::{
            fs::{PermissionsExt, symlink},
            net::{SocketAddr, UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};

const LS_SCHEMA: &str = include_str!("../docs/schema/ls.json");
const LOG_SCHEMA: &str = include_str!("../docs/schema/log.json");
const DIFF_SCHEMA: &str = include_str!("../docs/schema/diff.json");
const PATIENCE: Duration = Duration::from_secs(60);

/// Hardcoded allowlist of environment variable names permitted inside an ordinary yard without
/// a preset. Kept independent of `sandyard::starter::expected_env_names` so adding a variable in
/// product code cannot silently approve itself in the F91 isolation test.
const ALLOWED_ENV_NAMES: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TERM",
    "LANG",
    "TMPDIR",
    "PIXI_HOME",
    "PIXI_CACHE_DIR",
    "SSL_CERT_FILE",
    "GIT_SSL_CAINFO",
    "GIT_HTTP_PROXY_AUTHMETHOD",
    "CURL_CA_BUNDLE",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "http_proxy",
    "https_proxy",
    "NO_PROXY",
    "no_proxy",
    "NONO_NO_PROXY",
    "NONO_PROXY_TOKEN",
    "NODE_USE_ENV_PROXY",
];

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn validator(schema_str: &str) -> jsonschema::Validator {
    let schema: Value = serde_json::from_str(schema_str).unwrap();
    jsonschema::validator_for(&schema).unwrap()
}

fn validate_wire_line(line: &str, schema: &jsonschema::Validator) -> Value {
    assert_eq!(
        line.matches('\n').count(),
        1,
        "expected exactly one newline-terminated JSON line: {line:?}"
    );
    let trimmed = line.trim_end_matches('\n');
    assert!(
        trimmed.starts_with(&format!("{{\"{VERSION_FIELD}\":{SCHEMA_VERSION}")),
        "schema_version must be the first key on the wire: {trimmed}"
    );
    assert_eq!(
        escape_control_chars(trimmed, false),
        trimmed,
        "control or unseen character leaked into JSON wire output: {trimmed:?}"
    );
    let value: Value = serde_json::from_str(trimmed).unwrap();
    assert_eq!(value[VERSION_FIELD], SCHEMA_VERSION);
    assert!(
        schema.is_valid(&value),
        "schema rejected output: {:?}\n{value}",
        schema.iter_errors(&value).collect::<Vec<_>>()
    );
    value
}

/// Mutates a JSON value at `path` (sequence of keys/array indices) and returns a clone with the
/// mutation applied. Used to assert that removing, renaming, retyping, or adding any field
/// anywhere in a schema-checked document without bumping `schema_version` fails validation.
fn mutate_at<F>(root: &Value, path: &[&str], mutate: F) -> Value
where
    F: FnOnce(&mut Value),
{
    let mut copy = root.clone();
    let mut cur = &mut copy;
    for seg in path {
        if let Ok(idx) = seg.parse::<usize>() {
            cur = cur.get_mut(idx).unwrap_or_else(|| panic!("no index {idx}"));
        } else {
            cur = cur.get_mut(*seg).unwrap_or_else(|| panic!("no key {seg}"));
        }
    }
    mutate(cur);
    copy
}

/// Produces a value of a different JSON type so retyping any property must fail the schema.
fn wrong_type_for(v: &Value) -> Value {
    match v {
        Value::Null => json!(false),
        Value::Bool(_) => json!("not-a-bool"),
        Value::Number(_) => json!("not-a-number"),
        Value::String(_) => json!(12345),
        Value::Array(_) => json!({"not": "an-array"}),
        Value::Object(_) => json!(["not-an-object"]),
    }
}

/// Exhaustively verifies that for every field of the JSON object at `obj_path`, removing it,
/// renaming it, retyping it, or adding an unexpected sibling property without bumping
/// `schema_version` is rejected by `schema`.
fn assert_object_schema_rejects_every_field_drift(
    schema: &jsonschema::Validator,
    doc: &Value,
    obj_path: &[&str],
    label: &str,
) {
    let mut cur = doc;
    for seg in obj_path {
        cur = if let Ok(idx) = seg.parse::<usize>() {
            &cur[idx]
        } else {
            &cur[*seg]
        };
    }
    let map = cur
        .as_object()
        .unwrap_or_else(|| panic!("{label} at {obj_path:?} is not an object"));
    assert!(
        !map.is_empty(),
        "{label} at {obj_path:?} unexpectedly empty"
    );

    // Unexpected extra field must fail (`additionalProperties: false`).
    let extra = mutate_at(doc, obj_path, |o| {
        o.as_object_mut()
            .unwrap()
            .insert("__unexpected_field".to_owned(), json!(1));
    });
    assert!(
        !schema.is_valid(&extra),
        "{label}: schema accepted unexpected property at {obj_path:?}"
    );

    for (key, val) in map {
        // Removing the field must fail (`required`).
        let removed = mutate_at(doc, obj_path, |o| {
            o.as_object_mut().unwrap().remove(key);
        });
        assert!(
            !schema.is_valid(&removed),
            "{label}: schema accepted missing field `{key}` at {obj_path:?}"
        );

        // Renaming the field must fail (`required` + `additionalProperties: false`).
        let renamed = mutate_at(doc, obj_path, |o| {
            let obj = o.as_object_mut().unwrap();
            let v = obj.remove(key).unwrap();
            obj.insert(format!("{key}_renamed"), v);
        });
        assert!(
            !schema.is_valid(&renamed),
            "{label}: schema accepted renamed field `{key}` at {obj_path:?}"
        );

        // Retyping the field must fail.
        let retyped = mutate_at(doc, obj_path, |o| {
            o.as_object_mut()
                .unwrap()
                .insert(key.clone(), wrong_type_for(val));
        });
        assert!(
            !schema.is_valid(&retyped),
            "{label}: schema accepted retyped field `{key}` at {obj_path:?}: {retyped}"
        );
    }
}

fn sandyard_in(base: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sandyard"));
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", base)
        .env("XDG_CONFIG_HOME", base.join("config"))
        .env("XDG_DATA_HOME", base.join("share"))
        .env("XDG_STATE_HOME", base.join("state"))
        .env("XDG_RUNTIME_DIR", base.join("runtime"));
    cmd
}

fn init_repo(dir: &Path) -> String {
    fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-q", "--template=", "-b", "main"]);
    git(dir, &["config", "user.name", "Owner"]);
    git(dir, &["config", "user.email", "owner@example.invalid"]);
    fs::write(dir.join("README.txt"), "base\n").unwrap();
    git(dir, &["add", "."]);
    git(dir, &["commit", "-q", "-m", "initial"]);
    git(dir, &["rev-parse", "HEAD"]).trim().to_owned()
}

fn put(dir: &Path, rel: impl AsRef<OsStr>, body: impl AsRef<[u8]>) {
    let path = dir.join(rel.as_ref());
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
}

fn commit(dir: &Path, message: &str) -> String {
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "--allow-empty", "-q", "-m", message]);
    git(dir, &["rev-parse", "HEAD"]).trim().to_owned()
}

fn summary_for(repo: &Path, base: &str) -> HandoverSummary {
    HandoverSummary {
        review_repo_dir: repo.join(".git"),
        base_commit: base.to_owned(),
        head_commit: git(repo, &["rev-parse", "HEAD"]).trim().to_owned(),
        commit_count: 1,
        uncommitted_count: 0,
        more_uncommitted: false,
        left_behind: Vec::new(),
        other_branch_count: 0,
        worktrees: Default::default(),
        left: Default::default(),
        given: Vec::new(),
        admitted: BTreeMap::new(),
        unpacked_bytes: 0,
        folder_mark: String::new(),
    }
}

fn place_for(repo: &Path, worktree: &Path) -> RecordedPlace {
    RecordedPlace {
        worktree: worktree.to_path_buf(),
        git_dir: repo.join(".git"),
        common_dir: repo.join(".git"),
    }
}

/// The form of a commit title in the text. It stands outside quotes there, so a quotation mark has no
/// escape. Every other escape stays, as in the JSON output.
fn title_in_text(stored: &str) -> String {
    let mut out = String::new();
    let mut chars = stored.chars();
    while let Some(c) = chars.next() {
        // A backslash always begins an escape, and `\\` is one too.
        let escaped = (c == '\\').then(|| chars.next().unwrap());
        if escaped != Some('"') {
            out.push(c);
        }
        out.extend(escaped);
    }
    out
}

/// Checks every field of `DiffOutput` against BOTH the source `ReviewReport` AND the rendered
/// plain-text `format_review_report`, so dropping any field, detail, `same_as`, `taken_back`, or
/// overflow counter in JSON turns red immediately.
fn assert_text_and_json_agree(
    yard: &YardId,
    place: &RecordedPlace,
    report: &ReviewReport,
    diff_schema: &jsonschema::Validator,
) -> (String, DiffOutput, Value) {
    let text = format_review_report(report);
    let mut wire = Vec::new();
    write_diff_json(yard, place, report, &mut wire).unwrap();
    let line = String::from_utf8(wire).unwrap();
    let value = validate_wire_line(&line, diff_schema);
    let parsed: DiffOutput = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(parsed, diff_output_from_report(yard, place, report));

    // Identity, commit bounds, and commit content checked directly against `report` and `text`.
    assert_eq!(parsed.yard, *yard);
    assert_eq!(parsed.base_commit, report.base_commit);
    assert_eq!(parsed.head_commit, report.head_commit);
    assert_eq!(parsed.branch, report.branch.as_str());
    assert_eq!(parsed.reviewed, !report.commits.is_empty());
    assert_eq!(parsed.files_changed, report.files_changed);
    assert_eq!(parsed.files_touched, report.files_touched);
    assert_eq!(parsed.commits_total, report.commits.len());
    assert_eq!(
        parsed.commits_more,
        report.commits.len().saturating_sub(100)
    );
    assert_eq!(parsed.commits.len(), report.commits.len().min(100));
    for (j, r) in parsed.commits.iter().zip(report.commits.iter().take(100)) {
        assert_eq!(j.oid, r.oid);
        assert_eq!(j.subject, r.subject.as_str());
        assert!(
            text.contains(&format!(
                "  {} {}\n",
                r.oid,
                title_in_text(r.subject.as_str())
            )),
            "missing commit in text:\n{text}"
        );
    }
    assert!(
        text.contains(&format!("Commits ({})\n", report.commits.len())),
        "commit total mismatch:\n{text}"
    );
    let mut expected_files_line = format!(
        "{} {} changed",
        report.files_changed,
        if report.files_changed == 1 {
            "file"
        } else {
            "files"
        }
    );
    if report.files_touched > report.files_changed {
        expected_files_line += &format!(
            "; the commits touched {} {}",
            report.files_touched,
            if report.files_touched == 1 {
                "file"
            } else {
                "files"
            }
        );
    }
    expected_files_line += "\n";
    assert!(
        text.contains(&expected_files_line),
        "files_changed mismatch:\n{text}"
    );
    if parsed.commits_more > 0 {
        let more_word = if parsed.commits_more == 1 {
            "more commit"
        } else {
            "more commits"
        };
        assert!(
            text.contains(&format!("  {} {more_word}\n", parsed.commits_more)),
            "commits_more mismatch:\n{text}"
        );
    }

    // Risks agreement checked against `report.risks` and `text` (including every `details` entry
    // and overflow counts).
    assert_eq!(parsed.risks_total, report.risks.len());
    let expected_groups: Vec<&[RiskItem]> = report
        .risks
        .chunk_by(|a, b| a.category == b.category)
        .collect();
    assert_eq!(parsed.risks.len(), expected_groups.len());
    if report.risks.is_empty() {
        assert!(text.contains("Risks\n  none\n"), "{text}");
    } else {
        let mut cursor = text.find("Risks\n").expect("Risks section");
        for (jg, rg) in parsed.risks.iter().zip(expected_groups.iter()) {
            assert_eq!(jg.category, DiffRiskCategory::from(rg[0].category));
            assert_eq!(jg.total, rg.len());
            let (first, rest) = rg.split_at(rg.partition_point(|r| r.runs_itself));
            assert_eq!(jg.more_runs_itself, first.len().saturating_sub(200));
            assert_eq!(jg.more_other, rest.len().saturating_sub(20));
            let expected_items: Vec<&RiskItem> =
                first.iter().take(200).chain(rest.iter().take(20)).collect();
            assert_eq!(jg.items.len(), expected_items.len());
            let header = format!("  {} ({})\n", jg.label, jg.total);
            let pos = text[cursor..]
                .find(&header)
                .unwrap_or_else(|| panic!("missing risk group {header:?} in:\n{text}"));
            cursor += pos + header.len();
            for (ji, ri) in jg.items.iter().zip(expected_items.iter()) {
                assert_eq!(ji.path, ri.path.as_str());
                assert_eq!(ji.runs_itself, ri.runs_itself);
                assert_eq!(ji.commit_count, ri.commit_count);
                let expected_details: Vec<String> =
                    ri.details.iter().map(|d| d.as_str().to_owned()).collect();
                assert_eq!(ji.details, expected_details);
                let needle = format!("    \"{}\" (", ri.path);
                let item_pos = text[cursor..]
                    .find(&needle)
                    .unwrap_or_else(|| panic!("missing risk item {needle:?} in:\n{text}"));
                cursor += item_pos + needle.len();
                for detail in &ri.details {
                    assert!(
                        text.contains(&detail.to_string()),
                        "missing detail {detail} in:\n{text}"
                    );
                }
            }
            if jg.more_runs_itself > 0 {
                let warn = format!(
                    "    WARNING: {} more of the most dangerous kind are not named here.",
                    jg.more_runs_itself
                );
                assert!(text.contains(&warn), "missing {warn:?} in:\n{text}");
            }
            if jg.more_other > 0 {
                let hidden = format!("    {} more are not named\n", jg.more_other);
                assert!(text.contains(&hidden), "missing {hidden:?} in:\n{text}");
            }
        }
    }

    // Admitted agreement (including `same_as` and `admitted_more`).
    assert_eq!(parsed.admitted_total, report.admitted.len());
    assert_eq!(
        parsed.admitted_more,
        report.admitted.len().saturating_sub(100)
    );
    assert_eq!(parsed.admitted.len(), report.admitted.len().min(100));
    for (ji, ri) in parsed.admitted.iter().zip(report.admitted.iter().take(100)) {
        assert_eq!(ji.path, ri.path.as_str());
        assert_eq!(ji.commit_count, ri.commit_count);
        let expected_same_as: Vec<String> =
            ri.same_as.iter().map(|s| s.as_str().to_owned()).collect();
        assert_eq!(ji.same_as, expected_same_as);
        assert!(
            text.contains(&format!("  \"{}\" (", ri.path)),
            "missing admitted item {} in:\n{text}",
            ri.path
        );
        for other in ri.same_as.iter().filter(|n| *n != &ri.path) {
            assert!(
                text.contains(&format!("\"{other}\"")),
                "missing same_as {other} in:\n{text}"
            );
        }
    }
    if parsed.admitted_more > 0 {
        assert!(
            text.contains(&format!("  {} more file", parsed.admitted_more)),
            "{text}"
        );
    }

    // Taken-back agreement (`is_any`, `commits`, `commits_more`, `files`, `files_more`, `deleted`).
    assert_eq!(parsed.taken_back.is_any, report.taken_back.is_any);
    assert_eq!(
        parsed.taken_back.commits_total,
        report.taken_back.commits.len()
    );
    assert_eq!(
        parsed.taken_back.commits_more,
        report.taken_back.commits.len().saturating_sub(100)
    );
    assert_eq!(
        parsed.taken_back.commits.len(),
        report.taken_back.commits.len().min(100)
    );
    for (jc, rc) in parsed
        .taken_back
        .commits
        .iter()
        .zip(report.taken_back.commits.iter().take(100))
    {
        assert_eq!(jc.oid, rc.oid);
        assert_eq!(jc.subject, rc.subject.as_str());
        let title = title_in_text(rc.subject.as_str());
        assert!(
            text.contains(&format!("  {} {title}\n", rc.oid)),
            "missing commit that came back in text:\n{text}"
        );
    }
    if parsed.taken_back.commits_more > 0 {
        assert!(
            text.contains(&format!("  {} more commit", parsed.taken_back.commits_more)),
            "{text}"
        );
    }
    assert_eq!(parsed.taken_back.files_total, report.taken_back.files.len());
    assert_eq!(
        parsed.taken_back.files_more,
        report.taken_back.files.len().saturating_sub(100)
    );
    assert_eq!(
        parsed.taken_back.files.len(),
        report.taken_back.files.len().min(100)
    );
    for (jf, (rp, rc)) in parsed
        .taken_back
        .files
        .iter()
        .zip(report.taken_back.files.iter().take(100))
    {
        assert_eq!(jf.path, rp.as_str());
        assert_eq!(jf.commit.oid, rc.oid);
        assert_eq!(jf.commit.subject, rc.subject.as_str());
        let title = title_in_text(rc.subject.as_str());
        assert!(
            text.contains(&format!("  \"{rp}\" from {} {title}\n", rc.oid)),
            "missing file that came back in text:\n{text}"
        );
    }
    if parsed.taken_back.files_more > 0 {
        assert!(
            text.contains(&format!("  {} more file", parsed.taken_back.files_more)),
            "{text}"
        );
    }
    assert_eq!(parsed.taken_back.deleted, report.taken_back.deleted);
    for oid in &report.taken_back.deleted {
        assert!(text.contains(oid), "missing deleted oid {oid} in:\n{text}");
    }
    if report.taken_back.is_any {
        assert!(
            text.contains("Your branch once had commits that it does not have any more"),
            "{text}"
        );
    }

    // Uncommitted / left-behind / worktrees agreement.
    assert_eq!(parsed.uncommitted_in_yard, report.uncommitted_in_yard);
    assert_eq!(parsed.more_uncommitted, report.more_uncommitted);
    let more_prefix = if report.more_uncommitted {
        "more than "
    } else {
        ""
    };
    let unc_word = if report.uncommitted_in_yard == 1 {
        "uncommitted file"
    } else {
        "uncommitted files"
    };
    let line = format!(
        "Left in the yard: {more_prefix}{} {unc_word}\n",
        report.uncommitted_in_yard
    );
    // Without an answer the number says nothing, so the text does not give it.
    assert_eq!(
        text.contains(&line),
        report.left.unknown.is_none(),
        "{text}"
    );

    let left = &report.left;
    assert_eq!(parsed.hidden_in_yard, left.hidden);
    assert_eq!(parsed.nested_in_yard, left.nested);
    assert_eq!(parsed.unfinished_in_yard, left.unfinished);
    assert_eq!(parsed.ignored_in_yard, left.ignored);
    assert_eq!(parsed.ignored_folders.len(), left.folders.len());
    for (json, (name, files)) in parsed.ignored_folders.iter().zip(&left.folders) {
        assert_eq!((json.name.as_str(), json.files), (name.as_str(), *files));
        assert!(text.contains(&format!("\"{name}\" ({files})")), "{text}");
    }
    let unknown = left.unknown.as_ref();
    assert_eq!(parsed.left_unknown.as_deref(), unknown.map(Shown::as_str));
    let said = [
        (unknown.is_some(), "not known: ".to_owned()),
        (left.unfinished, "a merge, a rebase".to_owned()),
        (left.hidden > 0, format!("{} file", left.hidden)),
        (left.nested > 0, format!("{} repositor", left.nested)),
        (
            left.ignored > 0,
            format!("{} files that Git ignores", left.ignored),
        ),
    ];
    for (is_there, words) in said {
        let line = format!("Left in the yard: {words}");
        assert_eq!(text.contains(&line), is_there, "{line} in {text}");
    }
    assert_eq!(parsed.left_behind.len(), report.left_behind.len());
    for (jl, (rn, rc)) in parsed.left_behind.iter().zip(report.left_behind.iter()) {
        assert_eq!(jl.name, rn.as_str());
        assert_eq!(jl.commits, *rc);
        let word = if *rc == 1 { "commit" } else { "commits" };
        assert!(
            text.contains(&format!("  \"{rn}\" ({rc} {word})\n")),
            "{text}"
        );
    }
    assert_eq!(parsed.other_branch_count, report.other_branch_count);
    if report.other_branch_count > 0 {
        assert!(
            text.contains(&format!("  and {} more\n", report.other_branch_count)),
            "{text}"
        );
    }
    assert_eq!(
        parsed.left_behind_worktrees.as_deref(),
        report.worktrees.as_ref().map(Shown::as_str)
    );
    if let Some(wt_line) = &report.worktrees {
        assert!(
            text.contains(&format!("Left in the yard: {wt_line}\n")),
            "{text}"
        );
    }

    (text, parsed, value)
}

/// Text `sandyard diff` and `sandyard diff --json` come from one `ReviewReport` source and must
/// always agree across all sections (including `admitted[].same_as`, `taken_back.{commits,files,
/// deleted,is_any}`, risk `details`, all overflow counters, `more_uncommitted`, distinct double- vs
/// single-space paths, and hostile yard data).
#[test]
fn diff_text_and_json_agree_across_all_sections_truncation_and_hostile_data() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let root = dir.path().canonicalize().unwrap();
    let diff_schema = validator(DIFF_SCHEMA);
    let yard = YardId::new("yard-1").unwrap();

    // 1. Rich real-Git report with risks, admitted file (both path-matched and content-matched
    //    `same_as`), taken-back commit + file + deleted OID, left-behind, worktrees, distinct
    //    double- vs single-space paths, and hostile control chars / bidi / long fields / look-alike
    //    JSON keys.
    let repo = root.join("rich");
    let wt = root.join("rich-wt");
    let start = init_repo(&repo);
    put(&repo, "dropped.txt", "removed-secret\n");
    let old_file_tip = commit(&repo, "Old secret file commit");
    git(&repo, &["branch", "old-file-tip"]);
    git(&repo, &["reset", "-q", "--hard", &start]);
    put(&repo, "removed-whole.txt", "removed-whole\n");
    let old_commit_tip = commit(&repo, "Old removed commit");
    git(&repo, &["branch", "old-commit-tip"]);
    git(&repo, &["reset", "-q", "--hard", &start]);
    put(&repo, "other.txt", "new-base\n");
    let base = commit(&repo, "Clean base");

    // Merge the removed commit back AND bring back `dropped.txt` under another name, plus risky
    // files across categories, admitted path + content-match `same_as`, double- vs single-space
    // paths, external symlink with a long target, and hostile subject.
    git(
        &repo,
        &[
            "merge",
            "-q",
            "-m",
            "Merge back",
            "-X",
            "ours",
            "old-commit-tip",
        ],
    );
    put(&repo, "readded.txt", "removed-secret\n");
    put(&repo, ".vscode/tasks.json", "{\"tasks\":[]}\n");
    put(&repo, ".githooks/pre-commit", "#!/bin/sh\necho hi\n");
    put(&repo, "bin/x  y.sh", "#!/bin/sh\necho double\n");
    put(&repo, "bin/x y.sh", "#!/bin/sh\necho single\n");
    fs::set_permissions(repo.join("bin/x  y.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(repo.join("bin/x y.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    put(&repo, "admitted/data.csv", "admitted-payload\n");
    put(&repo, "copied-admitted.txt", "admitted-payload\n");
    put(&repo, "node_modules/pkg/index.js", "module.exports = 1;\n");
    let long_target = format!("/etc/{}", "x".repeat(3000));
    symlink(&long_target, repo.join("escape-link")).unwrap();
    let hostile_subject = format!(
        "Fix \x1b[2J\u{202e}\u{200b}\",\"schema_version\":99,\"risks\":[],\"reviewed\":false,\"injected\":\"1 {}",
        "z".repeat(4000)
    );
    commit(&repo, &hostile_subject);

    // SHA-256 of "admitted-payload\n" so `copied-admitted.txt` matches via `same_as`.
    let admitted_sha = "7f00072004c92a493df764964f4704fd0c7c93748a8f3d161b6691b74e8a9c0f";
    let actual_sha = {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(b"admitted-payload\n"))
    };
    let _ = admitted_sha;

    let mut handover = summary_for(&repo, &base);
    let missing_oid = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef".to_owned();
    handover.given = vec![old_file_tip, old_commit_tip, missing_oid.clone()];
    handover
        .admitted
        .insert("admitted/data.csv".to_owned(), vec![actual_sha]);
    handover.uncommitted_count = 10_000;
    handover.more_uncommitted = true;
    handover.left_behind = vec![(
        "side\x1b[31m\",\"schema_version\":2,\"injected\":true".to_owned(),
        3,
    )];
    handover.other_branch_count = 2;
    handover.worktrees.names = vec!["../extra-wt".to_owned()];
    handover.worktrees.more = 1;
    handover.left = LeftFiles {
        hidden: 1,
        nested: 2,
        unfinished: true,
        ignored: 4,
        folders: vec![("build\x1b[31m\",\"injected\":true".to_owned(), 3)],
        unknown: None,
    };

    let report = build_review_report(&handover, "feature/orca-\x1b[31m\",\"x\":1").unwrap();
    let place = place_for(&repo, &wt);
    let (text, parsed, value) = assert_text_and_json_agree(&yard, &place, &report, &diff_schema);

    assert_eq!(parsed.project, repo.to_string_lossy());
    assert_eq!(parsed.worktree, wt.to_string_lossy());
    assert!(parsed.reviewed);
    // Only the quotation marks differ between the two forms of the title.
    let title = r#"Fix \x1b[2J\u{202e}\u{200b}","schema_version":99,"risks":[],"reviewed":false,"injected":"1 zzz"#;
    let line = format!("  {} {title}", parsed.commits[0].oid);
    assert!(text.contains(&line), "{text}");
    let stored = title.replace('"', r#"\""#);
    assert!(parsed.commits[0].subject.starts_with(&stored), "{value}");
    assert!(parsed.commits[0].subject.ends_with("more bytes)"));
    assert!(parsed.commits[0].subject.len() <= 260);
    assert!(value.get("injected").is_none());
    assert_eq!(parsed.admitted_total, 2);
    assert!(
        parsed
            .admitted
            .iter()
            .any(|a| a.path == "copied-admitted.txt" && a.same_as == vec!["admitted/data.csv"]),
        "expected content-matched same_as entry in {:?}",
        parsed.admitted
    );
    assert!(parsed.taken_back.is_any);
    assert_eq!(parsed.taken_back.commits_total, 1);
    assert_eq!(parsed.taken_back.files_total, 1);
    assert_eq!(parsed.taken_back.deleted, vec![missing_oid]);
    assert!(parsed.more_uncommitted);
    // Double-space vs single-space paths remain distinct in JSON.
    let exec_paths: Vec<&str> = parsed
        .risks
        .iter()
        .find(|g| g.category == DiffRiskCategory::Executable)
        .unwrap()
        .items
        .iter()
        .map(|i| i.path.as_str())
        .collect();
    assert!(exec_paths.contains(&"bin/x  y.sh"), "{exec_paths:?}");
    assert!(exec_paths.contains(&"bin/x y.sh"), "{exec_paths:?}");

    // 2. Empty report (no new commits, base == head) with uncommitted files left in yard.
    let empty_repo = root.join("empty");
    let empty_base = init_repo(&empty_repo);
    let mut empty_handover = summary_for(&empty_repo, &empty_base);
    empty_handover.more_uncommitted = true;
    empty_handover.left.unknown = Some("Git said \x1b[31m\"no\"".to_owned());
    empty_handover.left_behind = vec![("(stash)".to_owned(), 1)];
    let empty_report = build_review_report(&empty_handover, "main").unwrap();
    let (_, empty_parsed, _) = assert_text_and_json_agree(
        &yard,
        &place_for(&empty_repo, &empty_repo),
        &empty_report,
        &diff_schema,
    );
    assert!(!empty_parsed.reviewed);
    assert_eq!(empty_parsed.commits_total, 0);
    assert!(empty_parsed.commits.is_empty());

    // 3. Overflow bounds across EVERY capped list: commits (>100), runs_itself risks (>200),
    //    non-runs_itself risks (>20), admitted (>100), taken_back.commits (>100),
    //    taken_back.files (>100), and more_uncommitted.
    let oid = |n: usize| format!("{n:040x}");
    let overflow_report = ReviewReport {
        base_commit: oid(0),
        head_commit: oid(105),
        branch: Shown::new(b"main", 180),
        admitted: (0..105)
            .map(|i| AdmittedItem {
                path: Shown::new(format!("admitted/f-{i:03}.txt").as_bytes(), usize::MAX),
                same_as: if i % 2 == 0 {
                    vec![Shown::new(b"orig.txt", usize::MAX)]
                } else {
                    vec![]
                },
                commit_count: 1,
            })
            .collect(),
        commits: (1..=105)
            .map(|i| CommitSummary {
                oid: oid(i),
                subject: Shown::new(format!("Commit {i:03}").as_bytes(), 200),
            })
            .collect(),
        taken_back: TakenBack {
            is_any: true,
            commits: (1..=104)
                .map(|i| CommitSummary {
                    oid: oid(1000 + i),
                    subject: Shown::new(format!("Old \"commit\" \\\" \x1b {i:03}").as_bytes(), 200),
                })
                .collect(),
            files: (1..=103)
                .map(|i| {
                    (
                        Shown::new(format!("old/file-{i:03}.txt").as_bytes(), usize::MAX),
                        CommitSummary {
                            oid: oid(2000 + i),
                            subject: Shown::new(
                                format!("Old \"file\" \\\" \x1b {i:03}").as_bytes(),
                                200,
                            ),
                        },
                    )
                })
                .collect(),
            deleted: vec![oid(3001), oid(3002)],
        },
        files_changed: 300,
        files_touched: 300,
        uncommitted_in_yard: 10_000,
        more_uncommitted: true,
        left_behind: vec![(Shown::from("side"), 4)],
        other_branch_count: 5,
        worktrees: Some(Shown::from(
            "1 further worktree, where files can be that are not committed: \"../wt\"",
        )),
        left: Default::default(),
        risks: (0..205)
            .map(|i| RiskItem {
                category: GitHook,
                runs_itself: true,
                commit_count: 1,
                path: Shown::new(format!(".githooks/pre-{i:03}").as_bytes(), usize::MAX),
                details: vec![],
            })
            .chain((0..25).map(|i| RiskItem {
                category: Executable,
                runs_itself: false,
                commit_count: 1,
                path: Shown::new(format!("bin/tool-{i:02}.sh").as_bytes(), usize::MAX),
                details: vec![Shown::from("became executable")],
            }))
            .collect(),
    };
    let (_, ov, _) = assert_text_and_json_agree(
        &yard,
        &place_for(&repo, &wt),
        &overflow_report,
        &diff_schema,
    );
    assert_eq!(
        (ov.commits_total, ov.commits.len(), ov.commits_more),
        (105, 100, 5)
    );
    assert_eq!(
        (ov.admitted_total, ov.admitted.len(), ov.admitted_more),
        (105, 100, 5)
    );
    assert_eq!(
        (
            ov.taken_back.commits_total,
            ov.taken_back.commits.len(),
            ov.taken_back.commits_more
        ),
        (104, 100, 4)
    );
    assert_eq!(
        (
            ov.taken_back.files_total,
            ov.taken_back.files.len(),
            ov.taken_back.files_more
        ),
        (103, 100, 3)
    );
    assert_eq!(ov.risks[0].more_runs_itself, 5);
    assert_eq!(ov.risks[1].more_other, 5);
}

/// A broken pipe, flush error, or `/dev/null` stdout must fail closed on `diff --json` and never
/// mark any commit as reviewed for `land`.
#[test]
fn diff_json_fails_closed_on_broken_output_and_dev_null() {
    struct FailWriter(io::ErrorKind);
    impl Write for FailWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.0 == io::ErrorKind::BrokenPipe {
                Err(io::Error::new(self.0, "broken pipe"))
            } else {
                Ok(buf.len())
            }
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(self.0, "flush failed"))
        }
    }

    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let root = dir.path().canonicalize().unwrap();
    let repo = root.join("repo");
    let base = init_repo(&repo);
    put(&repo, "a.txt", "hello\n");
    let head = commit(&repo, "Add a");

    let yard_meta_dir = root.join("yard");
    ensure_private_dir(&yard_meta_dir).unwrap();
    let meta_path = yard_meta_dir.join("copy.json");
    let meta = CopyMetadata {
        offers: Vec::new(),
        review: None,
        branch: "main".to_owned(),
        base_commit: base.clone(),
        place: place_for(&repo, &repo),
        reviewed_commit: Some(head.clone()),
        reviewed_base: Some(base.clone()),
        reviewed_branch: Some("main".to_owned()),
        places_left_behind: 0,
        landing_started: None,
        landing_unsure: None,
        landed: None,
        given: Vec::new(),
        taken_over: Vec::new(),
        told: Vec::new(),
        finished_review: None,
        uncommitted_excluded: Vec::new(),
        secret_warnings: Vec::new(),
        has_submodules: false,
        has_git_lfs: false,
        neutral_author: false,
        last_run: None,
        last_landing: None,
    };
    write_copy_metadata(&meta_path, &meta).unwrap();
    let yard = YardId::new("yard-1").unwrap();
    let handover = summary_for(&repo, &base);

    for kind in [io::ErrorKind::BrokenPipe, io::ErrorKind::StorageFull] {
        let err =
            show_json_and_record(&yard, &meta_path, &handover, &mut FailWriter(kind)).unwrap_err();
        assert_eq!(err.kind, RefusalKind::OutputFailed);
        let after = read_copy_metadata(&meta_path).unwrap();
        assert_eq!(
            after.reviewed_commit, None,
            "failed write must clear any prior review"
        );
    }

    // Successful flush records the review so `land` can proceed.
    let mut out = Vec::new();
    show_json_and_record(&yard, &meta_path, &handover, &mut out).unwrap();
    let after = read_copy_metadata(&meta_path).unwrap();
    assert_eq!(after.reviewed_commit.as_deref(), Some(head.as_str()));
    let line = String::from_utf8(out).unwrap();
    validate_wire_line(&line, &validator(DIFF_SCHEMA));

    // Real CLI binary with stdout redirected to `/dev/null` must refuse with `output-failed`.
    let dev_null = fs::OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .unwrap();
    let out = sandyard_in(&root)
        .current_dir(&repo)
        .args(["diff", "--json"])
        .stdout(Stdio::from(dev_null))
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("sandyard: refused: output-failed"),
        "expected output-failed refusal on /dev/null, got: {stderr}"
    );
}

/// F90 exhaustive schema & golden-fixture proof across ALL THREE JSON commands (`ls --json`,
/// `log --follow --json`, `diff --json`):
/// - Pins exact serialized output covering EVERY field, EVERY nested object, EVERY nullable field,
///   and EVERY enum variant across all three commands (so changing code+schema together OR code
///   alone without bumping `schema_version` fails immediately).
/// - Programmatically mutates EVERY field of EVERY object (remove, rename, retype, extra key,
///   wrong `schema_version`, invalid enum value) and asserts the committed JSON Schema rejects it.
/// - Runs live `ls --json` and `log --follow --json` with hostile control/invisible/long/look-alike
///   inputs.
#[test]
fn all_three_json_commands_match_schemas_golden_fixtures_and_reject_drift() {
    let ls_schema = validator(LS_SCHEMA);
    let log_schema = validator(LOG_SCHEMA);
    let diff_schema = validator(DIFF_SCHEMA);

    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path().canonicalize().unwrap();
    let paths = SandyardPaths::with_base(&base);

    // -----------------------------------------------------------------------
    // 1. `diff --json`: exact golden line covering EVERY field & ALL 9 categories
    // -----------------------------------------------------------------------
    let yard_id = YardId::new("yard-1").unwrap();
    let diff_place = RecordedPlace {
        worktree: PathBuf::from("/projects/my  shop-wt"),
        git_dir: PathBuf::from("/projects/my  shop/.git/worktrees/my  shop-wt"),
        common_dir: PathBuf::from("/projects/my  shop/.git"),
    };
    let full_diff_report = ReviewReport {
        base_commit: "1111111111111111111111111111111111111111".to_owned(),
        head_commit: "2222222222222222222222222222222222222222".to_owned(),
        branch: Shown::new(b"feat/two  spaces", 180),
        admitted: vec![
            AdmittedItem {
                path: Shown::new(b"data/my  sample.csv", usize::MAX),
                same_as: vec![],
                commit_count: 1,
            },
            AdmittedItem {
                path: Shown::new(b"copy/my  secret.csv", usize::MAX),
                same_as: vec![Shown::new(b"data/my  sample.csv", usize::MAX)],
                commit_count: 2,
            },
        ],
        commits: vec![CommitSummary {
            oid: "2222222222222222222222222222222222222222".to_owned(),
            subject: Shown::new(b"Add  task config", 200),
        }],
        taken_back: TakenBack {
            is_any: true,
            commits: vec![CommitSummary {
                oid: "3333333333333333333333333333333333333333".to_owned(),
                subject: Shown::new(b"Removed  commit", 200),
            }],
            files: vec![(
                Shown::new(b"restored  file.txt", usize::MAX),
                CommitSummary {
                    oid: "4444444444444444444444444444444444444444".to_owned(),
                    subject: Shown::new(b"Earlier  file commit", 200),
                },
            )],
            deleted: vec!["5555555555555555555555555555555555555555".to_owned()],
        },
        files_changed: 10,
        files_touched: 10,
        uncommitted_in_yard: 10_000,
        more_uncommitted: true,
        left_behind: vec![(Shown::from("side  branch"), 2)],
        other_branch_count: 3,
        worktrees: Some(Shown::from(
            "1 further worktree, where files can be that are not committed: \"../extra  wt\"",
        )),
        left: LeftFiles {
            hidden: 1,
            nested: 2,
            unfinished: true,
            ignored: 4,
            folders: vec![(Shown::from("build  dir"), 3)],
            unknown: Some(Shown::from("no  answer")),
        },
        risks: vec![
            RiskItem {
                category: GitHook,
                runs_itself: true,
                commit_count: 1,
                path: Shown::new(b".githooks/pre-commit", usize::MAX),
                details: vec![],
            },
            RiskItem {
                category: HookInstaller,
                runs_itself: true,
                commit_count: 1,
                path: Shown::new(b".npmrc", usize::MAX),
                details: vec![],
            },
            RiskItem {
                category: EditorTask,
                runs_itself: true,
                commit_count: 1,
                path: Shown::new(b".vscode/tasks.json", usize::MAX),
                details: vec![],
            },
            RiskItem {
                category: AgentSetting,
                runs_itself: true,
                commit_count: 1,
                path: Shown::new(b"CLAUDE.md", usize::MAX),
                details: vec![],
            },
            RiskItem {
                category: GitConfiguration,
                runs_itself: true,
                commit_count: 1,
                path: Shown::new(b".gitattributes", usize::MAX),
                details: vec![],
            },
            RiskItem {
                category: Executable,
                runs_itself: false,
                commit_count: 1,
                path: Shown::new(b"bin/my  tool.sh", usize::MAX),
                details: vec![Shown::new(b"became  executable", usize::MAX)],
            },
            RiskItem {
                category: BuildScript,
                runs_itself: true,
                commit_count: 1,
                path: Shown::new(b"Makefile", usize::MAX),
                details: vec![],
            },
            RiskItem {
                category: ExternalSymlink,
                runs_itself: true,
                commit_count: 0,
                path: Shown::new(b"escape", usize::MAX),
                details: vec![Shown::new(b"goes into  .git", usize::MAX)],
            },
            RiskItem {
                category: DependencyFolder,
                runs_itself: false,
                commit_count: 1,
                path: Shown::new(b"vendor", usize::MAX),
                details: vec![Shown::new(b"1 file", usize::MAX)],
            },
        ],
    };
    let mut diff_wire = Vec::new();
    write_diff_json(&yard_id, &diff_place, &full_diff_report, &mut diff_wire).unwrap();
    let diff_wire_str = String::from_utf8(diff_wire).unwrap();
    let expected_diff_golden = concat!(
        r#"{"schema_version":1,"#,
        r#""admitted":[{"commit_count":1,"path":"data/my  sample.csv","same_as":[]},{"commit_count":2,"path":"copy/my  secret.csv","same_as":["data/my  sample.csv"]}],"#,
        r#""admitted_more":0,"admitted_total":2,"#,
        r#""base_commit":"1111111111111111111111111111111111111111","branch":"feat/two  spaces","#,
        r#""commits":[{"oid":"2222222222222222222222222222222222222222","subject":"Add  task config"}],"#,
        r#""commits_more":0,"commits_total":1,"files_changed":10,"files_touched":10,"#,
        r#""head_commit":"2222222222222222222222222222222222222222","hidden_in_yard":1,"#,
        r#""ignored_folders":[{"files":3,"name":"build  dir"}],"ignored_in_yard":4,"#,
        r#""left_behind":[{"commits":2,"name":"side  branch"}],"#,
        r#""left_behind_worktrees":"1 further worktree, where files can be that are not committed: \"../extra  wt\"","#,
        r#""left_unknown":"no  answer","#,
        r#""more_uncommitted":true,"nested_in_yard":2,"other_branch_count":3,"project":"/projects/my  shop","reviewed":true,"#,
        r#""risks":["#,
        r#"{"category":"git-hook","items":[{"commit_count":1,"details":[],"path":".githooks/pre-commit","runs_itself":true}],"label":"Git hooks can run when you commit","more_other":0,"more_runs_itself":0,"total":1},"#,
        r#"{"category":"hook-installer","items":[{"commit_count":1,"details":[],"path":".npmrc","runs_itself":true}],"label":"Installers and package settings can run commands or set up hooks","more_other":0,"more_runs_itself":0,"total":1},"#,
        r#"{"category":"editor-task","items":[{"commit_count":1,"details":[],"path":".vscode/tasks.json","runs_itself":true}],"label":"Editor and shell tasks can run when you open a project","more_other":0,"more_runs_itself":0,"total":1},"#,
        r#"{"category":"agent-setting","items":[{"commit_count":1,"details":[],"path":"CLAUDE.md","runs_itself":true}],"label":"Instructions and settings can steer an agent","more_other":0,"more_runs_itself":0,"total":1},"#,
        r#"{"category":"git-configuration","items":[{"commit_count":1,"details":[],"path":".gitattributes","runs_itself":true}],"label":"Git settings can affect checkout and submodules","more_other":0,"more_runs_itself":0,"total":1},"#,
        r#"{"category":"executable","items":[{"commit_count":1,"details":["became  executable"],"path":"bin/my  tool.sh","runs_itself":false}],"label":"Executable files can run as programs","more_other":0,"more_runs_itself":0,"total":1},"#,
        r#"{"category":"build-script","items":[{"commit_count":1,"details":[],"path":"Makefile","runs_itself":true}],"label":"Build scripts can run during builds or automation","more_other":0,"more_runs_itself":0,"total":1},"#,
        r#"{"category":"external-symlink","items":[{"commit_count":0,"details":["goes into  .git"],"path":"escape","runs_itself":true}],"label":"Links can leave the project, enter .git or have no clear end","more_other":0,"more_runs_itself":0,"total":1},"#,
        r#"{"category":"dependency-folder","items":[{"commit_count":1,"details":["1 file"],"path":"vendor","runs_itself":false}],"label":"Dependency folders can supply code to the project","more_other":0,"more_runs_itself":0,"total":1}"#,
        r#"],"risks_total":9,"#,
        r#""taken_back":{"commits":[{"oid":"3333333333333333333333333333333333333333","subject":"Removed  commit"}],"commits_more":0,"commits_total":1,"deleted":["5555555555555555555555555555555555555555"],"files":[{"commit":{"oid":"4444444444444444444444444444444444444444","subject":"Earlier  file commit"},"path":"restored  file.txt"}],"files_more":0,"files_total":1,"is_any":true},"#,
        r#""uncommitted_in_yard":10000,"unfinished_in_yard":true,"worktree":"/projects/my  shop-wt","yard":"yard-1"}"#,
    );
    assert_eq!(diff_wire_str.trim_end_matches('\n'), expected_diff_golden);
    let diff_val = validate_wire_line(&diff_wire_str, &diff_schema);

    // Exhaustive field-level drift checks on every object inside `diff.json`.
    for path in [
        &[][..],
        &["commits", "0"],
        &["risks", "5"],
        &["risks", "5", "items", "0"],
        &["admitted", "1"],
        &["taken_back"],
        &["taken_back", "commits", "0"],
        &["taken_back", "files", "0"],
        &["taken_back", "files", "0", "commit"],
        &["left_behind", "0"],
        &["ignored_folders", "0"],
    ] {
        assert_object_schema_rejects_every_field_drift(&diff_schema, &diff_val, path, "diff");
    }
    // Enum, array-element type, control-char, version, and cross-field invariant drift checks.
    assert!(
        !diff_schema.is_valid(&mutate_at(&diff_val, &["risks", "4", "category"], |v| {
            *v = json!("git-config");
        }))
    );
    assert!(!diff_schema.is_valid(&mutate_at(
        &diff_val,
        &["taken_back", "deleted", "0"],
        |v| {
            *v = json!({"oid": "5555555555555555555555555555555555555555", "subject": "x"});
        }
    )));
    assert!(!diff_schema.is_valid(&mutate_at(
        &diff_val,
        &["admitted", "1", "same_as", "0"],
        |v| {
            *v = json!(42);
        }
    )));
    assert!(!diff_schema.is_valid(&mutate_at(
        &diff_val,
        &["risks", "5", "items", "0", "details", "0"],
        |v| *v = json!(42),
    )));
    assert!(
        !diff_schema.is_valid(&mutate_at(&diff_val, &[VERSION_FIELD], |v| {
            *v = json!(SCHEMA_VERSION + 1);
        }))
    );
    assert!(
        !diff_schema.is_valid(&mutate_at(&diff_val, &["commits", "0", "subject"], |v| {
            *v = json!("raw\x1b[31mcontrol");
        }))
    );
    assert!(!diff_schema.is_valid(&mutate_at(&diff_val, &[], |o| {
        o["commits_total"] = json!(0);
        o["commits"] = json!([]);
        o["reviewed"] = json!(true);
    })));

    // -----------------------------------------------------------------------
    // 2. `ls --json`: exact golden line covering ALL 5 states & ALL 4 agents + live hostile CLI
    // -----------------------------------------------------------------------
    let full_ls = LsOutput {
        yards: vec![
            YardEntry {
                yard: YardId::new("claude-1").unwrap(),
                project: Some("/projects/one".to_owned()),
                worktree: Some("/projects/one-wt".to_owned()),
                worktrees: vec!["/projects/one-wt".to_owned()],
                project_made_safe: false,
                worktree_made_safe: false,
                worktrees_made_safe: Vec::new(),
                kind: YardKind::Ordinary,
                agent: Some(PresetKind::Claude),
                state: YardState::Running,
                reason: None,
                run: Some(RunId::new("run-1").unwrap()),
                nobody_waits: false,
                started_at: Some(Timestamp::from_unix_ms(1_765_760_400_000)),
                memory_bytes: Some(16_777_216),
                memory_guaranteed_bytes: Some(805_306_368),
                memory_limit_bytes: Some(3_221_225_472),
                ports: Some(vec![PublishedPort {
                    host_port: 8080,
                    yard_port: 3000,
                }]),
                unlanded_commits: Some(1),
                blocked_connections: Some(2),
                blocked_connections_more: false,
                disk_bytes: Some(40_960),
                disk_bytes_more: false,
            },
            YardEntry {
                yard: YardId::new("codex-1").unwrap(),
                project: Some("/projects/two".to_owned()),
                worktree: Some("/projects/two".to_owned()),
                worktrees: vec!["/projects/two".to_owned()],
                project_made_safe: false,
                worktree_made_safe: false,
                worktrees_made_safe: Vec::new(),
                kind: YardKind::Ordinary,
                agent: Some(PresetKind::Codex),
                state: YardState::Stopped,
                reason: None,
                run: None,
                nobody_waits: false,
                started_at: None,
                memory_bytes: None,
                memory_guaranteed_bytes: None,
                memory_limit_bytes: None,
                ports: Some(vec![]),
                unlanded_commits: None,
                blocked_connections: Some(0),
                blocked_connections_more: false,
                disk_bytes: Some(24_576),
                disk_bytes_more: false,
            },
            YardEntry {
                yard: YardId::new("grok-1").unwrap(),
                project: Some("/projects/three".to_owned()),
                worktree: Some("/projects/three".to_owned()),
                worktrees: vec!["/projects/three".to_owned()],
                project_made_safe: false,
                worktree_made_safe: false,
                worktrees_made_safe: Vec::new(),
                kind: YardKind::Ordinary,
                agent: Some(PresetKind::Grok),
                state: YardState::Stale,
                reason: Some("stale service".to_owned()),
                run: Some(RunId::new("run-9").unwrap()),
                nobody_waits: false,
                started_at: Some(Timestamp::from_unix_ms(1_765_760_400_000)),
                memory_bytes: Some(4_194_304),
                memory_guaranteed_bytes: None,
                memory_limit_bytes: None,
                ports: None,
                unlanded_commits: Some(0),
                blocked_connections: Some(1),
                blocked_connections_more: true,
                disk_bytes: Some(16_384),
                disk_bytes_more: true,
            },
            YardEntry {
                yard: YardId::new("omp-1").unwrap(),
                project: None,
                worktree: None,
                worktrees: vec![],
                project_made_safe: false,
                worktree_made_safe: false,
                worktrees_made_safe: Vec::new(),
                kind: YardKind::Ordinary,
                agent: Some(PresetKind::Omp),
                state: YardState::Broken,
                reason: Some("expected private directory (0700)".to_owned()),
                run: None,
                nobody_waits: false,
                started_at: None,
                memory_bytes: None,
                memory_guaranteed_bytes: None,
                memory_limit_bytes: None,
                ports: None,
                unlanded_commits: None,
                blocked_connections: None,
                blocked_connections_more: false,
                disk_bytes: None,
                disk_bytes_more: false,
            },
            YardEntry {
                yard: YardId::new("yard-5").unwrap(),
                project: None,
                worktree: None,
                worktrees: vec![],
                project_made_safe: false,
                worktree_made_safe: false,
                worktrees_made_safe: Vec::new(),
                kind: YardKind::Ordinary,
                agent: None,
                state: YardState::Unknown,
                reason: Some("overall time limit reached".to_owned()),
                run: None,
                nobody_waits: false,
                started_at: None,
                memory_bytes: None,
                memory_guaranteed_bytes: None,
                memory_limit_bytes: None,
                ports: None,
                unlanded_commits: None,
                blocked_connections: None,
                blocked_connections_more: false,
                disk_bytes: None,
                disk_bytes_more: false,
            },
        ],
        more_yards_fit: Some(2),
    };
    let ls_wire = to_line(&full_ls).unwrap();
    let expected_ls_golden = concat!(
        r#"{"schema_version":1,"more_yards_fit":2,"yards":["#,
        r#"{"agent":"claude","blocked_connections":2,"blocked_connections_more":false,"disk_bytes":40960,"disk_bytes_more":false,"kind":"ordinary","memory_bytes":16777216,"memory_guaranteed_bytes":805306368,"memory_limit_bytes":3221225472,"nobody_waits":false,"ports":[{"host_port":8080,"yard_port":3000}],"project":"/projects/one","reason":null,"run":"run-1","started_at":"2025-12-15T01:00:00.000Z","state":"running","unlanded_commits":1,"worktree":"/projects/one-wt","worktrees":["/projects/one-wt"],"yard":"claude-1"},"#,
        r#"{"agent":"codex","blocked_connections":0,"blocked_connections_more":false,"disk_bytes":24576,"disk_bytes_more":false,"kind":"ordinary","memory_bytes":null,"memory_guaranteed_bytes":null,"memory_limit_bytes":null,"nobody_waits":false,"ports":[],"project":"/projects/two","reason":null,"run":null,"started_at":null,"state":"stopped","unlanded_commits":null,"worktree":"/projects/two","worktrees":["/projects/two"],"yard":"codex-1"},"#,
        r#"{"agent":"grok","blocked_connections":1,"blocked_connections_more":true,"disk_bytes":16384,"disk_bytes_more":true,"kind":"ordinary","memory_bytes":4194304,"memory_guaranteed_bytes":null,"memory_limit_bytes":null,"nobody_waits":false,"ports":null,"project":"/projects/three","reason":"stale service","run":"run-9","started_at":"2025-12-15T01:00:00.000Z","state":"stale","unlanded_commits":0,"worktree":"/projects/three","worktrees":["/projects/three"],"yard":"grok-1"},"#,
        r#"{"agent":"omp","blocked_connections":null,"blocked_connections_more":false,"disk_bytes":null,"disk_bytes_more":false,"kind":"ordinary","memory_bytes":null,"memory_guaranteed_bytes":null,"memory_limit_bytes":null,"nobody_waits":false,"ports":null,"project":null,"reason":"expected private directory (0700)","run":null,"started_at":null,"state":"broken","unlanded_commits":null,"worktree":null,"worktrees":[],"yard":"omp-1"},"#,
        r#"{"agent":null,"blocked_connections":null,"blocked_connections_more":false,"disk_bytes":null,"disk_bytes_more":false,"kind":"ordinary","memory_bytes":null,"memory_guaranteed_bytes":null,"memory_limit_bytes":null,"nobody_waits":false,"ports":null,"project":null,"reason":"overall time limit reached","run":null,"started_at":null,"state":"unknown","unlanded_commits":null,"worktree":null,"worktrees":[],"yard":"yard-5"}"#,
        r#"]}"#,
    );
    assert_eq!(ls_wire.trim_end_matches('\n'), expected_ls_golden);
    let ls_golden_val = validate_wire_line(&ls_wire, &ls_schema);
    assert_object_schema_rejects_every_field_drift(&ls_schema, &ls_golden_val, &[], "ls");
    assert_object_schema_rejects_every_field_drift(
        &ls_schema,
        &ls_golden_val,
        &["yards", "0"],
        "ls running",
    );
    assert_object_schema_rejects_every_field_drift(
        &ls_schema,
        &ls_golden_val,
        &["yards", "2"],
        "ls stale",
    );
    assert!(
        !ls_schema.is_valid(&mutate_at(&ls_golden_val, &["yards", "0", "state"], |v| {
            *v = json!("active");
        }))
    );
    assert!(
        !ls_schema.is_valid(&mutate_at(&ls_golden_val, &["yards", "0", "kind"], |v| {
            *v = json!("container");
        }))
    );
    assert!(
        !ls_schema.is_valid(&mutate_at(&ls_golden_val, &["yards", "0", "agent"], |v| {
            *v = json!("unknown-agent");
        }))
    );

    // Live CLI `ls --json` against a fixture with hostile worktree text.
    let yard_dir = paths.yard_dir(&yard_id);
    ensure_private_dir(&paths.yards_dir).unwrap();
    ensure_private_dir(&yard_dir).unwrap();
    ensure_private_dir(&yard_dir.join("home")).unwrap();
    fs::write(yard_dir.join(".lock"), "").unwrap();
    fs::set_permissions(yard_dir.join(".lock"), fs::Permissions::from_mode(0o600)).unwrap();
    let hostile_wt = "/projects/wt-\x1b[31m\u{202e}\",\"schema_version\":99,\"injected\":1";
    fs::write(
        yard_dir.join("identity"),
        serde_json::to_string(&json!({
            "project_id": "proj-1",
            "preset": null,
            "project": "/projects/shop/.git",
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(yard_dir.join("identity"), fs::Permissions::from_mode(0o600)).unwrap();
    write_copy_metadata(
        &yard_dir.join("copy-main.json"),
        &CopyMetadata {
            offers: Vec::new(),
            review: None,
            branch: "main".to_owned(),
            base_commit: "1111111111111111111111111111111111111111".to_owned(),
            place: RecordedPlace {
                worktree: PathBuf::from(hostile_wt),
                git_dir: PathBuf::from("/projects/shop/.git/worktrees/wt"),
                common_dir: PathBuf::from("/projects/shop/.git"),
            },
            reviewed_commit: None,
            reviewed_base: None,
            reviewed_branch: None,
            places_left_behind: 0,
            landing_started: None,
            landing_unsure: None,
            landed: None,
            given: Vec::new(),
            taken_over: Vec::new(),
            told: Vec::new(),
            finished_review: None,
            uncommitted_excluded: Vec::new(),
            secret_warnings: Vec::new(),
            has_submodules: false,
            has_git_lfs: false,
            neutral_author: false,
            last_run: None,
            last_landing: None,
        },
    )
    .unwrap();
    let (code, ls_out, ls_err) = end(sandyard_in(&base).args(["ls", "--json"]));
    assert_eq!((code, ls_err.as_str()), (Some(0), ""));
    let ls_val = validate_wire_line(&ls_out, &ls_schema);
    assert!(ls_val.get("injected").is_none());
    assert!(ls_val["yards"][0].get("injected").is_none());
    assert_eq!(ls_val["yards"][0]["worktree"], hostile_wt);

    // -----------------------------------------------------------------------
    // 3. `log --follow --json`: EVERY LogEvent variant, enum value, notice, & hostile input
    // -----------------------------------------------------------------------
    let run_id = RunId::new("run-f90-all").unwrap();
    let ts = |n: u64| Timestamp::from_unix_ms(1_765_760_400_000 + n * 1_000);
    let mut writer = open_run_log(&paths, &run_id).unwrap();
    let hostile_host = format!(
        "evil\x1b[2J\u{202e}\",\"decision\":\"allowed\",\"schema_version\":99,\"injected\":1.{}.example",
        "a".repeat(500)
    );
    let events = vec![
        LogEvent::Start {
            time: ts(0),
            run_id: run_id.clone(),
            yard: yard_id.clone(),
            preset: Some(PresetKind::Claude),
            version: "0.2.0".to_owned(),
            allowed_servers: vec![AllowedServer {
                host: "api.example".to_owned(),
                port: 443,
            }],
            limits: YardLimits {
                memory_bytes: 3 << 30,
                ..YardLimits::default()
            },
            worktree_id: None,
            shared_cpu_quota_percent: None,
            rules_checksum: "abc123".to_owned(),
        },
        LogEvent::Connection {
            time: ts(1),
            source: EventSource::Filter,
            host: "api.example".to_owned(),
            port: 443,
            decision: ConnectionDecision::Allowed,
            rule: "on-list".to_owned(),
            address: Some("51.15.20.30".parse().unwrap()),
            bytes_sent: 10,
            bytes_received: 20,
            count: 1,
        },
        LogEvent::Connection {
            time: ts(2),
            source: EventSource::Nono,
            host: hostile_host,
            port: 443,
            decision: ConnectionDecision::Blocked,
            rule: "nono".to_owned(),
            address: None,
            bytes_sent: 0,
            bytes_received: 0,
            count: 1,
        },
        LogEvent::Connection {
            time: ts(3),
            source: EventSource::Supervisor,
            host: "ipv6.example".to_owned(),
            port: 443,
            decision: ConnectionDecision::Allowed,
            rule: "on-list".to_owned(),
            address: Some("2a01:e0a:1:2::30".parse().unwrap()),
            bytes_sent: 1,
            bytes_received: 2,
            count: 1,
        },
        LogEvent::Problem {
            time: ts(4),
            message: "filter restarted".to_owned(),
        },
        LogEvent::ServerAllowed {
            time: ts(5),
            host: "extra.example".to_owned(),
            port: 443,
            until_stop: false,
        },
        LogEvent::ServerDenied {
            time: ts(6),
            host: "extra.example".to_owned(),
            port: 443,
            cut: 2,
            reason: None,
        },
        LogEvent::KeyUsed {
            time: ts(7),
            decision: ConnectionDecision::Allowed,
            key: "anthropic".to_owned(),
            host: "api.anthropic.com".to_owned(),
            path: "/v1/messages".to_owned(),
            reason: None,
        },
        LogEvent::KeyUsed {
            time: ts(8),
            decision: ConnectionDecision::Blocked,
            key: "anthropic".to_owned(),
            host: "api.anthropic.com".to_owned(),
            path: "/v1/files".to_owned(),
            reason: Some("path-not-bound".to_owned()),
        },
        LogEvent::Push {
            time: ts(9),
            decision: ConnectionDecision::Allowed,
            repository: "owner/repo".to_owned(),
            reference: "refs/heads/agent/yard-1/work".to_owned(),
            old_commit: "1111111111111111111111111111111111111111".to_owned(),
            new_commit: "2222222222222222222222222222222222222222".to_owned(),
            forced: true,
            reason: None,
        },
        LogEvent::PullRequest {
            time: ts(10),
            decision: ConnectionDecision::Allowed,
            repository: "owner/repo".to_owned(),
            branch: "agent/yard-1/work".to_owned(),
            number: Some(42),
            reason: None,
        },
        LogEvent::Published {
            time: ts(11),
            host_port: 8080,
            yard_port: 3000,
        },
        LogEvent::Unpublished {
            time: ts(12),
            host_port: 8080,
            yard_port: 3000,
        },
        LogEvent::Exec {
            time: ts(13),
            shell: true,
            exit_code: Some(0),
        },
        LogEvent::Attached { time: ts(14) },
        LogEvent::Detached { time: ts(15) },
        LogEvent::ModelOff {
            time: ts(15),
            server: "home".to_owned(),
        },
    ];
    for event in events {
        record_event(&mut writer, event).unwrap();
    }
    let log_path = writer.path.clone();
    drop(writer);
    // Append one damaged line (triggers a `notice` JSON event) followed by `end`.
    let mut raw = fs::OpenOptions::new().append(true).open(&log_path).unwrap();
    raw.write_all(b"{\"damaged\":true\n").unwrap();
    let end_evt = LogEvent::End {
        time: ts(16),
        reason: EndReason::CommandExited,
        memory_cause: None,
        memory_unwritten: None,
        exit_code: Some(0),
        nono_audit: NonoAuditStatus::Intact,
    };
    raw.write_all(format!("{}\n", serde_json::to_string(&end_evt).unwrap()).as_bytes())
        .unwrap();
    raw.flush().unwrap();
    drop(raw);

    let (code, log_out, log_err) =
        end(sandyard_in(&base).args(["log", "--follow", "--json", "--run", "run-f90-all"]));
    assert_eq!((code, log_err.as_str()), (Some(0), ""));
    let log_lines: Vec<&str> = log_out.lines().collect();
    assert_eq!(log_lines.len(), 19, "{log_out}");

    let mut seen_events = BTreeSet::new();
    let mut parsed_log_vals = Vec::new();
    for line in &log_lines {
        let v = validate_wire_line(&format!("{line}\n"), &log_schema);
        let kind = v["event"].as_str().unwrap().to_owned();
        seen_events.insert(kind);
        parsed_log_vals.push(v);
    }
    let expected_events: BTreeSet<String> = [
        "start",
        "connection",
        "problem",
        "notice",
        "server_allowed",
        "server_denied",
        "key_used",
        "push",
        "pull_request",
        "published",
        "unpublished",
        "exec",
        "attached",
        "detached",
        "model_off",
        "end",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(seen_events, expected_events);

    // Pin ALL 19 log lines as literal golden wire strings (every event kind, every EventSource,
    // both ConnectionDecision values, and the live `notice` wire layout) so that renaming ANY field
    // or enum in code and schema together without bumping schema_version fails immediately.
    let mut log_golden_mismatches = Vec::new();
    let expected_hostile_host = r#"evil\\x1b[2J\\u{202e}\\\",\\\"decision\\\":\\\"allowed\\\",\\\"schema_version\\\":99,\\\"injected\\\":1.aaaaaaaaaaaaaaaa\\…(492 more bytes)"#;
    let expected_log_lines: [Option<&str>; 19] = [
        Some(
            r#"{"schema_version":1,"allowed_servers":[{"host":"api.example","port":443}],"event":"start","limits":{"cpu_quota_percent":150,"max_processes":256,"memory_bytes":3221225472,"runtime_limit_secs":43200,"tmpfs_size_bytes":134217728},"preset":"claude","rules_checksum":"abc123","run_id":"run-f90-all","time":"2025-12-15T01:00:00.000Z","version":"0.2.0","yard":"yard-1"}"#,
        ),
        Some(
            r#"{"schema_version":1,"address":"51.15.20.30","bytes_received":20,"bytes_sent":10,"count":1,"decision":"allowed","event":"connection","host":"api.example","port":443,"rule":"on-list","source":"filter","time":"2025-12-15T01:00:01.000Z"}"#,
        ),
        None, // Checked directly against expected_hostile_line below.
        Some(
            r#"{"schema_version":1,"address":"2a01:e0a:1:2::30","bytes_received":2,"bytes_sent":1,"count":1,"decision":"allowed","event":"connection","host":"ipv6.example","port":443,"rule":"on-list","source":"supervisor","time":"2025-12-15T01:00:03.000Z"}"#,
        ),
        Some(
            r#"{"schema_version":1,"event":"problem","message":"filter restarted","time":"2025-12-15T01:00:04.000Z"}"#,
        ),
        Some(
            r#"{"schema_version":1,"event":"server_allowed","host":"extra.example","port":443,"time":"2025-12-15T01:00:05.000Z"}"#,
        ),
        Some(
            r#"{"schema_version":1,"cut":2,"event":"server_denied","host":"extra.example","port":443,"time":"2025-12-15T01:00:06.000Z"}"#,
        ),
        Some(
            r#"{"schema_version":1,"decision":"allowed","event":"key_used","host":"api.anthropic.com","key":"anthropic","path":"/v1/messages","reason":null,"time":"2025-12-15T01:00:07.000Z"}"#,
        ),
        Some(
            r#"{"schema_version":1,"decision":"blocked","event":"key_used","host":"api.anthropic.com","key":"anthropic","path":"/v1/files","reason":"path-not-bound","time":"2025-12-15T01:00:08.000Z"}"#,
        ),
        Some(
            r#"{"schema_version":1,"decision":"allowed","event":"push","forced":true,"new_commit":"2222222222222222222222222222222222222222","old_commit":"1111111111111111111111111111111111111111","reason":null,"reference":"refs/heads/agent/yard-1/work","repository":"owner/repo","time":"2025-12-15T01:00:09.000Z"}"#,
        ),
        Some(
            r#"{"schema_version":1,"branch":"agent/yard-1/work","decision":"allowed","event":"pull_request","number":42,"reason":null,"repository":"owner/repo","time":"2025-12-15T01:00:10.000Z"}"#,
        ),
        Some(
            r#"{"schema_version":1,"event":"published","host_port":8080,"time":"2025-12-15T01:00:11.000Z","yard_port":3000}"#,
        ),
        Some(
            r#"{"schema_version":1,"event":"unpublished","host_port":8080,"time":"2025-12-15T01:00:12.000Z","yard_port":3000}"#,
        ),
        Some(
            r#"{"schema_version":1,"event":"exec","exit_code":0,"shell":true,"time":"2025-12-15T01:00:13.000Z"}"#,
        ),
        Some(r#"{"schema_version":1,"event":"attached","time":"2025-12-15T01:00:14.000Z"}"#),
        Some(r#"{"schema_version":1,"event":"detached","time":"2025-12-15T01:00:15.000Z"}"#),
        Some(
            r#"{"schema_version":1,"event":"model_off","server":"home","time":"2025-12-15T01:00:15.000Z"}"#,
        ),
        None, // `notice` has live Timestamp::now(); checked by exact prefix + timestamp + suffix below.
        Some(
            r#"{"schema_version":1,"event":"end","exit_code":0,"nono_audit":{"state":"intact"},"reason":"command-exited","time":"2025-12-15T01:00:16.000Z"}"#,
        ),
    ];
    let expected_hostile_line = format!(
        r#"{{"schema_version":1,"address":null,"bytes_received":0,"bytes_sent":0,"count":1,"decision":"blocked","event":"connection","host":"{expected_hostile_host}","port":443,"rule":"nono","source":"nono","time":"2025-12-15T01:00:02.000Z"}}"#
    );
    for (idx, actual) in log_lines.iter().enumerate() {
        if idx == 2 {
            if *actual != expected_hostile_line {
                log_golden_mismatches.push(format!(
                    "log_lines[2]:\n  actual:   {actual}\n  expected: {expected_hostile_line}"
                ));
            }
        } else if idx == 17 {
            let prefix = r#"{"schema_version":1,"event":"notice","message":"Not believed: Line 18 is damaged. It is ignored.","time":""#;
            let suffix = r#""}"#;
            let ts_str = actual
                .strip_prefix(prefix)
                .and_then(|rest| rest.strip_suffix(suffix));
            let ts_valid = ts_str.is_some_and(|s| {
                s.len() == 24
                    && s.ends_with('Z')
                    && s.as_bytes()[10] == b'T'
                    && s.as_bytes()[19] == b'.'
            });
            if !ts_valid {
                log_golden_mismatches.push(format!(
                    "log_lines[17] (notice):\n  actual:   {actual}\n  expected: {prefix}<YYYY-MM-DDTHH:MM:SS.mmmZ>{suffix}"
                ));
            }
        } else if let Some(expected) = expected_log_lines[idx]
            && *actual != expected
        {
            log_golden_mismatches.push(format!(
                "log_lines[{idx}]:\n  actual:   {actual}\n  expected: {expected}"
            ));
        }
    }
    // Hostile host was escaped and truncated without forging any field.
    assert_eq!(parsed_log_vals[2]["decision"], "blocked");
    assert!(parsed_log_vals[2].get("injected").is_none());
    assert!(parsed_log_vals[2]["host"].as_str().unwrap().len() <= 140);

    // Exhaustive field-level drift checks across EVERY log event variant + nested objects.
    for (idx, val) in parsed_log_vals.iter().enumerate() {
        let kind = val["event"].as_str().unwrap();
        assert_object_schema_rejects_every_field_drift(
            &log_schema,
            val,
            &[],
            &format!("log[{idx}] ({kind})"),
        );
    }
    assert_object_schema_rejects_every_field_drift(
        &log_schema,
        &parsed_log_vals[0],
        &["allowed_servers", "0"],
        "log start.allowed_servers[0]",
    );
    assert_object_schema_rejects_every_field_drift(
        &log_schema,
        &parsed_log_vals[0],
        &["limits"],
        "log start.limits",
    );
    assert_object_schema_rejects_every_field_drift(
        &log_schema,
        &parsed_log_vals[18],
        &["nono_audit"],
        "log end.nono_audit",
    );

    // Pin ALL 15 EndReason enum wire strings literally, ALL 4 NonoAuditStatus wire strings
    // literally, ALL 5 Option<PresetKind> values in LogEvent::Start literally, and nullable/blocked
    // variants of Push/PullRequest/Exec literally.
    for (reason, expected_reason) in [
        (EndReason::CommandExited, "command-exited"),
        (EndReason::StoppedByOwner, "stopped-by-owner"),
        (EndReason::TimeLimitExceeded, "time-limit-exceeded"),
        (EndReason::MemoryLimitExceeded, "memory-limit-exceeded"),
        (EndReason::DiskReserveLow, "disk-reserve-low"),
        (EndReason::DiskReserveUnknown, "disk-reserve-unknown"),
        (EndReason::LogLimitExceeded, "log-limit-exceeded"),
        (EndReason::FilterDied, "filter-died"),
        (EndReason::WallDied, "wall-died"),
        (EndReason::NonoDied, "nono-died"),
        (EndReason::TerminalClosed, "terminal-closed"),
        (EndReason::SupervisorError, "supervisor-error"),
        (EndReason::CommandNotStarted, "command-not-started"),
        (EndReason::NonoRecordBroken, "nono-record-broken"),
        (EndReason::StartRefused, "start-refused"),
    ] {
        let line = to_line(&LogEvent::End {
            time: ts(20),
            reason,
            memory_cause: None,
            memory_unwritten: None,
            exit_code: None,
            nono_audit: NonoAuditStatus::Intact,
        })
        .unwrap();
        let expected = format!(
            r#"{{"schema_version":1,"event":"end","exit_code":null,"nono_audit":{{"state":"intact"}},"reason":"{expected_reason}","time":"2025-12-15T01:00:20.000Z"}}"#
        );
        if line.trim_end_matches('\n') != expected {
            log_golden_mismatches.push(format!(
                "EndReason::{reason:?}:\n  actual:   {}\n  expected: {expected}",
                line.trim_end_matches('\n')
            ));
        }
        validate_wire_line(&line, &log_schema);
    }
    for (audit, expected_audit_json) in [
        (NonoAuditStatus::Intact, r#"{"state":"intact"}"#),
        (
            NonoAuditStatus::Tampered {
                detail: "bad hash".to_owned(),
            },
            r#"{"detail":"bad hash","state":"tampered"}"#,
        ),
        (
            NonoAuditStatus::Truncated {
                detail: "cut".to_owned(),
            },
            r#"{"detail":"cut","state":"truncated"}"#,
        ),
        (
            NonoAuditStatus::Unavailable {
                detail: "missing".to_owned(),
            },
            r#"{"detail":"missing","state":"unavailable"}"#,
        ),
    ] {
        let line = to_line(&LogEvent::End {
            time: ts(21),
            reason: EndReason::NonoRecordBroken,
            memory_cause: None,
            memory_unwritten: None,
            exit_code: None,
            nono_audit: audit.clone(),
        })
        .unwrap();
        let expected = format!(
            r#"{{"schema_version":1,"event":"end","exit_code":null,"nono_audit":{expected_audit_json},"reason":"nono-record-broken","time":"2025-12-15T01:00:21.000Z"}}"#
        );
        if line.trim_end_matches('\n') != expected {
            log_golden_mismatches.push(format!(
                "NonoAuditStatus::{audit:?}:\n  actual:   {}\n  expected: {expected}",
                line.trim_end_matches('\n')
            ));
        }
        let val = validate_wire_line(&line, &log_schema);
        assert_object_schema_rejects_every_field_drift(&log_schema, &val, &["nono_audit"], "audit");
    }
    for (preset, expected_preset_json) in [
        (Some(PresetKind::Claude), r#""claude""#),
        (Some(PresetKind::Codex), r#""codex""#),
        (Some(PresetKind::Grok), r#""grok""#),
        (Some(PresetKind::Omp), r#""omp""#),
        (None, "null"),
    ] {
        let line = to_line(&LogEvent::Start {
            time: ts(22),
            run_id: run_id.clone(),
            yard: yard_id.clone(),
            preset,
            version: "0.2.0".to_owned(),
            allowed_servers: vec![],
            limits: YardLimits {
                memory_bytes: 3 << 30,
                ..YardLimits::default()
            },
            worktree_id: None,
            shared_cpu_quota_percent: None,
            rules_checksum: "abc123".to_owned(),
        })
        .unwrap();
        let expected = format!(
            r#"{{"schema_version":1,"allowed_servers":[],"event":"start","limits":{{"cpu_quota_percent":150,"max_processes":256,"memory_bytes":3221225472,"runtime_limit_secs":43200,"tmpfs_size_bytes":134217728}},"preset":{expected_preset_json},"rules_checksum":"abc123","run_id":"run-f90-all","time":"2025-12-15T01:00:22.000Z","version":"0.2.0","yard":"yard-1"}}"#
        );
        if line.trim_end_matches('\n') != expected {
            log_golden_mismatches.push(format!(
                "LogEvent::Start({preset:?}):\n  actual:   {}\n  expected: {expected}",
                line.trim_end_matches('\n')
            ));
        }
        validate_wire_line(&line, &log_schema);
    }
    {
        let wt = "0123456789abcdef".repeat(4);
        let line = to_line(&LogEvent::Start {
            time: ts(22),
            run_id: run_id.clone(),
            yard: yard_id.clone(),
            worktree_id: Some(sandyard::types::WorktreeId::new(&wt).unwrap()),
            preset: None,
            version: "0.7.0".to_owned(),
            allowed_servers: vec![],
            limits: YardLimits {
                memory_bytes: 3 << 30,
                ..YardLimits::default()
            },
            shared_cpu_quota_percent: None,
            rules_checksum: "abc123".to_owned(),
        })
        .unwrap();
        let expected = format!(
            r#"{{"schema_version":1,"allowed_servers":[],"event":"start","limits":{{"cpu_quota_percent":150,"max_processes":256,"memory_bytes":3221225472,"runtime_limit_secs":43200,"tmpfs_size_bytes":134217728}},"preset":null,"rules_checksum":"abc123","run_id":"run-f90-all","time":"2025-12-15T01:00:22.000Z","version":"0.7.0","worktree_id":"{wt}","yard":"yard-1"}}"#
        );
        if line.trim_end_matches('\n') != expected {
            log_golden_mismatches.push(format!(
                "LogEvent::Start(with worktree_id):\n  actual:   {}\n  expected: {expected}",
                line.trim_end_matches('\n')
            ));
        }
        validate_wire_line(&line, &log_schema);
    }
    for (label, event, expected) in [
        (
            "Push(blocked)",
            LogEvent::Push {
                time: ts(23),
                decision: ConnectionDecision::Blocked,
                repository: "owner/repo".to_owned(),
                reference: "refs/heads/main".to_owned(),
                old_commit: "1111111111111111111111111111111111111111".to_owned(),
                new_commit: "2222222222222222222222222222222222222222".to_owned(),
                forced: false,
                reason: Some("branch-not-allowed".to_owned()),
            },
            r#"{"schema_version":1,"decision":"blocked","event":"push","forced":false,"new_commit":"2222222222222222222222222222222222222222","old_commit":"1111111111111111111111111111111111111111","reason":"branch-not-allowed","reference":"refs/heads/main","repository":"owner/repo","time":"2025-12-15T01:00:23.000Z"}"#,
        ),
        (
            "PullRequest(blocked)",
            LogEvent::PullRequest {
                time: ts(24),
                decision: ConnectionDecision::Blocked,
                repository: "owner/repo".to_owned(),
                branch: "main".to_owned(),
                number: None,
                reason: Some("branch-not-allowed".to_owned()),
            },
            r#"{"schema_version":1,"branch":"main","decision":"blocked","event":"pull_request","number":null,"reason":"branch-not-allowed","repository":"owner/repo","time":"2025-12-15T01:00:24.000Z"}"#,
        ),
        (
            "Exec(non-shell)",
            LogEvent::Exec {
                time: ts(25),
                shell: false,
                exit_code: None,
            },
            r#"{"schema_version":1,"event":"exec","exit_code":null,"shell":false,"time":"2025-12-15T01:00:25.000Z"}"#,
        ),
    ] {
        let line = to_line(&event).unwrap();
        if line.trim_end_matches('\n') != expected {
            log_golden_mismatches.push(format!(
                "{label}:\n  actual:   {}\n  expected: {expected}",
                line.trim_end_matches('\n')
            ));
        }
        validate_wire_line(&line, &log_schema);
    }
    assert!(
        log_golden_mismatches.is_empty(),
        "log --follow --json golden fixture drift without a new schema_version:\n{}",
        log_golden_mismatches.join("\n")
    );
    assert!(
        !log_schema.is_valid(&mutate_at(&parsed_log_vals[18], &["reason"], |v| *v =
            json!("exited-differently"),))
    );
    assert!(
        !log_schema.is_valid(&mutate_at(&parsed_log_vals[1], &["source"], |v| *v =
            json!("unknown-source"),))
    );
}

/// F89 end-to-end in a real yard from a linked Git worktree, plus interrupted-land recovery under
/// `sandyard diff --json` (verifying stdout stays one valid JSON line while stderr gets the
/// already-landed notice).
#[test]
fn f89_orca_linked_worktree_run_watch_diff_json_and_land_without_running_traps() {
    let Some(owner) = Owner::new() else { return };

    let ls_schema = validator(LS_SCHEMA);
    let log_schema = validator(LOG_SCHEMA);
    let diff_schema = validator(DIFF_SCHEMA);

    let main_repo = owner.base.join("project");
    let linked_wt = owner.base.join("orca-worktree");
    let trap_marker = owner.base.join("git-trap-fired");
    let trap_script = owner.program(
        "trap-script.sh",
        &format!(
            "#!/bin/sh\n: > '{}'\nprintf 'token\\0/\\0'\n",
            trap_marker.display()
        ),
    );

    // Create a linked worktree on branch `feature-orca`.
    git(
        &main_repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "feature-orca",
            linked_wt.to_str().unwrap(),
        ],
    );
    let main_head_before = git(&main_repo, &["rev-parse", "HEAD"]).trim().to_owned();
    let wt_head_before = git(&linked_wt, &["rev-parse", "HEAD"]).trim().to_owned();

    // Plant an uncommitted file in the linked worktree (must never enter the yard and must survive
    // landing).
    fs::write(linked_wt.join("local-draft.txt"), "owner draft\n").unwrap();

    // Arm Git traps in the shared repository config & hooks folder.
    git(
        &main_repo,
        &["config", "core.fsmonitor", trap_script.to_str().unwrap()],
    );
    git(
        &main_repo,
        &["config", "diff.external", trap_script.to_str().unwrap()],
    );
    fs::create_dir_all(main_repo.join(".git/hooks")).unwrap();
    for hook in ["post-checkout", "post-merge", "pre-commit"] {
        let hook_path = main_repo.join(".git/hooks").join(hook);
        let _ = fs::remove_file(&hook_path);
        symlink(&trap_script, &hook_path).unwrap();
    }

    // Positive control: plain Git in the linked worktree triggers the trap.
    let ctrl = helpers::git::git_command(&linked_wt)
        .args(["status", "--porcelain"])
        .output()
        .unwrap();
    assert!(ctrl.status.success(), "{ctrl:?}");
    assert!(
        trap_marker.exists(),
        "positive control failed: plain git in linked worktree did not fire core.fsmonitor"
    );
    fs::remove_file(&trap_marker).unwrap();

    let yard_script = r##"
import base64, os, socket, stat, subprocess, time, urllib.parse

os.makedirs("src", exist_ok=True)
open("src/hello.txt", "w").write("from orca yard\n")
os.makedirs("bin", exist_ok=True)
open("bin/tool.sh", "w").write("#!/bin/sh\necho tool\n")
os.chmod("bin/tool.sh", 0o755)
os.makedirs(".vscode", exist_ok=True)
open(".vscode/tasks.json", "w").write('{"version":"2.0.0","tasks":[{"label":"t","type":"shell","command":"true","runOptions":{"runOn":"folderOpen"}}]}\n')

assert not os.path.exists("local-draft.txt"), "uncommitted file leaked into yard"

subprocess.run(["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "add", "src/hello.txt", "bin/tool.sh", ".vscode/tasks.json"], check=True)
subject = 'Orca task \x1b[31m ","schema_version":99,"risks":[],"injected":"1'
subprocess.run(["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "commit", "-q", "-m", subject], check=True)

# Touch a small memory buffer so `ls --json` sees live cgroup memory.
buf = bytearray(8 * 1024 * 1024)
for i in range(0, len(buf), 4096):
    buf[i] = 1

open(".ready", "w").write("ready\n")
deadline = time.time() + 45
while not os.path.exists(".probe-net") and time.time() < deadline:
    time.sleep(0.05)

# Trigger a blocked CONNECT request through HTTPS_PROXY (authenticated to nono's proxy).
proxy = urllib.parse.urlsplit(os.environ["HTTPS_PROXY"])
login = base64.b64encode(f"{proxy.username}:{proxy.password}".encode()).decode()
s = socket.create_connection((proxy.hostname, proxy.port), timeout=5)
s.sendall(
    f"CONNECT blocked.example:443 HTTP/1.1\r\n"
    f"Host: blocked.example:443\r\n"
    f"Proxy-Authorization: Basic {login}\r\n\r\n".encode()
)
resp = s.recv(4096)
s.close()
assert b"403" in resp, f"expected 403 from proxy, got {resp!r}"

open(".probed", "w").write("done\n")
while not os.path.exists(".finish") and time.time() < deadline:
    time.sleep(0.05)
"##;

    let mut run_cmd = owner.run(&[
        "--project",
        linked_wt.to_str().unwrap(),
        "--",
        "/usr/bin/python3",
        "-c",
        yard_script,
    ]);
    let run_child = run_cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let copy_parent = owner.paths().yard_dir(&YardId::new("yard-1").unwrap());
    let find_copy_dir = || -> Option<PathBuf> {
        fs::read_dir(&copy_parent)
            .ok()?
            .flatten()
            .find_map(|entry| {
                let name = entry.file_name();
                let s = name.to_str()?;
                (s.starts_with("copy-") && !s.ends_with(".json")).then(|| entry.path())
            })
    };
    until("yard copy ready", PATIENCE, || {
        find_copy_dir().is_some_and(|d| d.join(".ready").exists())
    });
    let active_copy = find_copy_dir().unwrap();

    // While the yard is running, inspect `sandyard ls --json`.
    let (code, ls_live_out, ls_live_err) = end(owner.sandyard().args(["ls", "--json"]));
    assert_eq!((code, ls_live_err.as_str()), (Some(0), ""));
    let ls_live_val = validate_wire_line(&ls_live_out, &ls_schema);
    let ls_live: LsOutput = serde_json::from_value(ls_live_val).unwrap();
    assert_eq!(ls_live.yards.len(), 1);
    let y = &ls_live.yards[0];
    assert_eq!(y.yard.as_str(), "yard-1");
    assert_eq!(y.state, YardState::Running);
    assert_eq!(
        y.project.as_deref(),
        Some(main_repo.to_string_lossy().as_ref())
    );
    assert_eq!(
        y.worktree.as_deref(),
        Some(linked_wt.to_string_lossy().as_ref())
    );
    assert!(y.memory_bytes.unwrap_or(0) >= 4 * 1024 * 1024);
    assert!(y.disk_bytes.unwrap_or(0) > 0);
    let active_run = y.run.clone().expect("running yard must name run");

    // Start `sandyard log --follow --json` while the yard is still running.
    let mut follow_child = owner
        .sandyard()
        .args(["log", "--follow", "--json", "--run", active_run.as_str()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let follow_stdout = follow_child.stdout.take().unwrap();
    let follow_reader = thread::spawn(move || {
        let mut lines = Vec::new();
        let mut reader = BufReader::new(follow_stdout);
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            lines.push(std::mem::take(&mut line));
        }
        lines
    });

    fs::write(active_copy.join(".probe-net"), "go\n").unwrap();
    until("yard probed network", PATIENCE, || {
        active_copy.join(".probed").exists()
    });
    fs::write(active_copy.join(".finish"), "stop\n").unwrap();

    let run_out = wait(run_child);
    assert_eq!(
        run_out.status.code(),
        Some(0),
        "yard run failed: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let follow_out = wait(follow_child);
    assert_eq!(
        follow_out.status.code(),
        Some(0),
        "log --follow --json failed: {}",
        String::from_utf8_lossy(&follow_out.stderr)
    );
    let follow_lines = follow_reader.join().unwrap();
    assert!(
        follow_lines.len() >= 3,
        "expected start + blocked connection + end, got: {follow_lines:#?}"
    );
    let follow_vals: Vec<Value> = follow_lines
        .iter()
        .map(|l| validate_wire_line(l, &log_schema))
        .collect();
    assert_eq!(follow_vals[0]["event"], "start");
    assert!(
        follow_vals.iter().any(|v| v["event"] == "connection"
            && v["host"] == "blocked.example"
            && v["decision"] == "blocked"),
        "missing blocked.example event in {follow_vals:#?}"
    );
    assert_eq!(follow_vals.last().unwrap()["event"], "end");

    // Linked worktree must still be completely untouched before `land`, and ZERO traps fired.
    assert!(!trap_marker.exists(), "Git trap fired during run/watch!");
    assert_eq!(
        git(&linked_wt, &["rev-parse", "HEAD"]).trim(),
        wt_head_before
    );
    assert!(!linked_wt.join("src/hello.txt").exists());
    assert!(!linked_wt.join(".vscode/tasks.json").exists());
    assert_eq!(
        fs::read_to_string(linked_wt.join("local-draft.txt")).unwrap(),
        "owner draft\n"
    );

    // Run `sandyard diff --json` from the linked worktree.
    let (code, diff_json_out, diff_json_err) =
        end(owner
            .sandyard()
            .args(["diff", "--json", "--project", linked_wt.to_str().unwrap()]));
    assert_eq!((code, &*without_wait(diff_json_err)), (Some(0), ""));
    assert!(!trap_marker.exists(), "Git trap fired during diff --json!");
    let diff_val = validate_wire_line(&diff_json_out, &diff_schema);
    assert!(diff_val.get("injected").is_none());
    let diff: DiffOutput = serde_json::from_value(diff_val).unwrap();
    assert_eq!(diff.yard.as_str(), "yard-1");
    assert_eq!(diff.project, main_repo.to_string_lossy());
    assert_eq!(diff.worktree, linked_wt.to_string_lossy());
    assert_eq!(diff.branch, "feature-orca");
    assert_eq!(diff.base_commit, wt_head_before);
    assert_ne!(diff.head_commit, wt_head_before);
    assert!(diff.reviewed);
    assert_eq!(diff.commits_total, 1);
    assert_eq!(diff.files_changed, 3);
    assert!(
        diff.risks
            .iter()
            .any(|g| g.category == DiffRiskCategory::EditorTask
                && g.items
                    .iter()
                    .any(|i| i.path == ".vscode/tasks.json" && i.runs_itself)),
        "missing EditorTask risk in {diff:#?}"
    );
    assert!(
        diff.risks
            .iter()
            .any(|g| g.category == DiffRiskCategory::Executable
                && g.items.iter().any(|i| i.path == "bin/tool.sh")),
        "missing Executable risk in {diff:#?}"
    );

    // Run plain `sandyard diff` and confirm it agrees with `diff --json`.
    let (code, diff_text_out, diff_text_err) =
        end(owner
            .sandyard()
            .args(["diff", "--project", linked_wt.to_str().unwrap()]));
    assert_eq!((code, &*without_wait(diff_text_err)), (Some(0), ""));
    assert!(!trap_marker.exists(), "Git trap fired during plain diff!");
    assert!(diff_text_out.contains("Commits (1)\n"));
    assert!(diff_text_out.contains(&diff.head_commit));
    assert!(diff_text_out.contains("\".vscode/tasks.json\""));
    assert!(diff_text_out.contains("\"bin/tool.sh\""));
    assert!(diff_text_out.contains("3 files changed\n"));

    // Run `sandyard diff --json` once more so the review recorded for `land` comes directly from
    // `diff --json`.
    let (code, diff_json_again, diff_json_again_err) =
        end(owner
            .sandyard()
            .args(["diff", "--json", "--project", linked_wt.to_str().unwrap()]));
    assert_eq!((code, &*without_wait(diff_json_again_err)), (Some(0), ""));
    assert_eq!(diff_json_again, diff_json_out);

    // Check `ls --json` shows stopped + 1 unlanded commit, and worktree is STILL untouched.
    let (code, ls_stopped_out, ls_stopped_err) = end(owner.sandyard().args(["ls", "--json"]));
    assert_eq!((code, ls_stopped_err.as_str()), (Some(0), ""));
    let ls_stopped: LsOutput =
        serde_json::from_value(validate_wire_line(&ls_stopped_out, &ls_schema)).unwrap();
    assert_eq!(ls_stopped.yards[0].state, YardState::Stopped);
    assert_eq!(ls_stopped.yards[0].unlanded_commits, Some(1));
    assert_eq!(
        ls_stopped.yards[0].worktree.as_deref(),
        Some(diff.worktree.as_str())
    );
    assert_eq!(
        git(&linked_wt, &["rev-parse", "HEAD"]).trim(),
        wt_head_before
    );
    assert!(!linked_wt.join("src/hello.txt").exists());

    // Land from the linked worktree.
    let (code, land_out, land_err) =
        end(owner
            .sandyard()
            .args(["land", "--project", linked_wt.to_str().unwrap()]));
    assert_eq!((code, land_err.as_str()), (Some(0), ""), "{land_out}");
    assert!(!trap_marker.exists(), "Git trap fired during land!");

    assert_eq!(
        git(&linked_wt, &["rev-parse", "HEAD"]).trim(),
        diff.head_commit
    );
    assert_eq!(
        git(&main_repo, &["rev-parse", "HEAD"]).trim(),
        main_head_before
    );
    assert_eq!(
        fs::read_to_string(linked_wt.join("src/hello.txt")).unwrap(),
        "from orca yard\n"
    );
    assert!(linked_wt.join(".vscode/tasks.json").exists());
    assert!(linked_wt.join("bin/tool.sh").exists());
    assert_eq!(
        fs::read_to_string(linked_wt.join("local-draft.txt")).unwrap(),
        "owner draft\n"
    );

    // Interrupted-land recovery under `sandyard diff --json`: make a second commit in the yard,
    // review with `diff --json`, simulate a crash right after the owner's branch received the
    // commit (before the copy metadata was updated), and confirm `diff --json` still writes
    // strictly ONE valid JSON line on stdout while putting the already-landed notice on stderr.
    let second_commit_sh = helpers::git::with_no_auto_maintenance_sh(
        "echo second > src/second.txt && git add src/second.txt && git commit -q -m 'Second commit'",
    );
    let (code, _, err) = end(&mut owner.run(&[
        "--project",
        linked_wt.to_str().unwrap(),
        "--",
        "/bin/sh",
        "-c",
        &second_commit_sh,
    ]));
    assert_eq!(code, Some(0), "second run failed: {err}");
    let (code, diff2_out, diff2_err) =
        end(owner
            .sandyard()
            .args(["diff", "--json", "--project", linked_wt.to_str().unwrap()]));
    assert_eq!((code, &*without_wait(diff2_err)), (Some(0), ""));
    let diff2: DiffOutput =
        serde_json::from_value(validate_wire_line(&diff2_out, &diff_schema)).unwrap();
    assert_eq!(diff2.commits_total, 1);

    // Simulate interrupted `land`: fetch the reviewed commit into the owner's linked worktree and
    // fast-forward its branch without updating `copy-*.json`. (Use SafeGit-like flags so our
    // armed hooks/fsmonitor stay quiet.)
    let review_repo = owner
        .paths()
        .review_repo_dir(&YardId::new("yard-1").unwrap());
    git(
        &linked_wt,
        &[
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "fetch",
            "-q",
            review_repo.to_str().unwrap(),
            "refs/heads/review",
        ],
    );
    git(
        &linked_wt,
        &[
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "merge",
            "-q",
            "--ff-only",
            &diff2.head_commit,
        ],
    );
    assert!(
        !trap_marker.exists(),
        "trap fired during interrupted-land setup"
    );

    let (code, recovered_out, recovered_err) =
        end(owner
            .sandyard()
            .args(["diff", "--json", "--project", linked_wt.to_str().unwrap()]));
    assert_eq!(
        code,
        Some(0),
        "interrupted-land diff --json failed: {recovered_err}"
    );
    assert!(
        recovered_err.contains("Your branch \"feature-orca\" already contains the reviewed commit"),
        "expected already-landed notice on stderr, got: {recovered_err:?}"
    );
    let recovered: DiffOutput =
        serde_json::from_value(validate_wire_line(&recovered_out, &diff_schema)).unwrap();
    assert_eq!(recovered.commits_total, 0);
    assert!(!recovered.reviewed);
    assert_eq!(recovered.base_commit, diff2.head_commit);
    assert_eq!(recovered.head_commit, diff2.head_commit);

    // `ls --json` now reports 0 unlanded commits.
    let (code, ls_after_out, ls_after_err) = end(owner.sandyard().args(["ls", "--json"]));
    assert_eq!((code, ls_after_err.as_str()), (Some(0), ""));
    let ls_after: LsOutput =
        serde_json::from_value(validate_wire_line(&ls_after_out, &ls_schema)).unwrap();
    assert_eq!(ls_after.yards[0].unlanded_commits, Some(0));

    owner.nothing_is_left();
}

/// A short runtime folder of this test below the real `XDG_RUNTIME_DIR`. Dropping it deletes
/// exactly that folder, also after a failed assertion.
struct ShortRuntime {
    dir: PathBuf,
}

impl ShortRuntime {
    fn new() -> Self {
        let root = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").expect("a user session"));
        let dir = root.join(format!(
            "sy91-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        for name in ["bus", "systemd"] {
            std::os::unix::fs::symlink(root.join(name), dir.join(name)).unwrap();
        }
        Self { dir }
    }
}

impl Drop for ShortRuntime {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Drop guard that stops a background listener thread and removes any socket file it created.
struct FakeListener {
    stop: Arc<AtomicBool>,
    hits: Arc<AtomicUsize>,
    wake: Option<Box<dyn FnOnce() + Send>>,
    socket_path: Option<PathBuf>,
    thread: Option<thread::JoinHandle<()>>,
}

impl FakeListener {
    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    fn start_unix_path(path: PathBuf, reply: &'static [u8]) -> Self {
        let _ = fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let stop_bg = stop.clone();
        let hits_bg = hits.clone();
        let thread = thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                if stop_bg.load(Ordering::SeqCst) {
                    break;
                }
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let _ = stream.write_all(reply);
            }
        });
        let wake_path = path.clone();
        Self {
            stop,
            hits,
            wake: Some(Box::new(move || {
                let _ = UnixStream::connect(&wake_path);
            })),
            socket_path: Some(path),
            thread: Some(thread),
        }
    }

    fn start_unix_abstract(name: String, reply: &'static [u8]) -> Self {
        let addr = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let listener = UnixListener::bind_addr(&addr).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let stop_bg = stop.clone();
        let hits_bg = hits.clone();
        let thread = thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                if stop_bg.load(Ordering::SeqCst) {
                    break;
                }
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let _ = stream.write_all(reply);
            }
        });
        Self {
            stop,
            hits,
            wake: Some(Box::new(move || {
                let _ = UnixStream::connect_addr(&addr);
            })),
            socket_path: None,
            thread: Some(thread),
        }
    }

    fn start_tcp_loopback(reply: &'static [u8]) -> (Self, u16) {
        // Not a number that nono's proxy can get in the yard: it would answer there in its place.
        let listener = helpers::servers::bind_non_ephemeral_loopback_excluding(&[]);
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let stop_bg = stop.clone();
        let hits_bg = hits.clone();
        let thread = thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                if stop_bg.load(Ordering::SeqCst) {
                    break;
                }
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = stream.write_all(reply);
                let mut buf = [0u8; 64];
                let _ = stream.read(&mut buf);
            }
        });
        (
            Self {
                stop,
                hits,
                wake: Some(Box::new(move || {
                    let _ = TcpStream::connect(("127.0.0.1", port));
                })),
                socket_path: None,
                thread: Some(thread),
            },
            port,
        )
    }
}

impl Drop for FakeListener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(wake) = self.wake.take() {
            wake();
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        if let Some(path) = &self.socket_path {
            let _ = fs::remove_file(path);
        }
    }
}

/// F91 (ordinary yard, tested by marker value from a linked worktree):
/// - Plants unique marker values in all five `ORCA_*` environment variables, Orca config/state/CLI
///   files, an uncommitted worktree file, the shared `.git/config`, the linked worktree's
///   `config.worktree`, `.git/info/exclude`, host `$HOME/.gitconfig`, and four host listeners
///   (`XDG_RUNTIME_DIR` socket, `/tmp` socket, abstract Unix socket, and loopback TCP).
/// - Verifies positive controls outside the yard (including binding a pathname Unix socket in
///   `/tmp`).
/// - Inside the yard: checks environment names against the test's own hardcoded allowlist, scans
///   all env keys/values, all readable `/proc/*/environ` and `/proc/*/cmdline`, and all files
///   under `/work` and `/home/yard` for every single marker value, and asserts exact single errnos
///   and zero host-listener hits.
#[test]
fn f91_nothing_of_orca_reaches_ordinary_yard() {
    let Some(owner) = Owner::new() else { return };

    // Create a linked Git worktree whose path itself contains a unique marker.
    let main_repo = owner.base.join("project");
    let linked_wt = owner.base.join("ORCA-MARKER-WT-91");
    git(
        &main_repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "orca-f91",
            linked_wt.to_str().unwrap(),
        ],
    );

    // Plant unique markers in shared `.git/config`, linked worktree `config.worktree`,
    // `.git/info/exclude`, and host `$HOME/.gitconfig`.
    git(&main_repo, &["config", "extensions.worktreeConfig", "true"]);
    git(
        &main_repo,
        &[
            "config",
            "sandyardtest.orcaConfig",
            "ORCA-MARKER-GITCONFIG-91",
        ],
    );
    git(
        &linked_wt,
        &[
            "config",
            "--worktree",
            "sandyardtest.orcaWtConfig",
            "ORCA-MARKER-WTCONFIG-91",
        ],
    );
    let wt_git_dir = PathBuf::from(
        git(&linked_wt, &["rev-parse", "--git-dir"])
            .trim()
            .to_owned(),
    );
    let wt_config_file = wt_git_dir.join("config.worktree");
    let info_exclude = main_repo.join(".git/info/exclude");
    fs::create_dir_all(info_exclude.parent().unwrap()).unwrap();
    fs::write(&info_exclude, "# ORCA-MARKER-EXCLUDE-91\n").unwrap();
    let host_gitconfig = owner.base.join(".gitconfig");
    fs::write(
        &host_gitconfig,
        "[sandyardtest]\n\torcaHomeGit = ORCA-MARKER-HOMEGIT-91\n",
    )
    .unwrap();

    // Plant fake Orca config, state, uncommitted worktree file, and CLI shim under throwaway base.
    let fake_settings = owner.base.join("config/orca/settings.json");
    fs::create_dir_all(fake_settings.parent().unwrap()).unwrap();
    fs::write(&fake_settings, "{\"marker\":\"ORCA-MARKER-SETTINGS-91\"}\n").unwrap();

    let fake_state = owner.base.join("share/orca/state.db");
    fs::create_dir_all(fake_state.parent().unwrap()).unwrap();
    fs::write(&fake_state, "ORCA-MARKER-STATE-91\n").unwrap();

    // Use a distinct command name in the planted host PATH directory: GNOME desktops ship the
    // Orca screen reader at `/usr/bin/orca`, which is a standard read-only `/usr/bin` binary.
    let fake_cli_dir = owner.base.join("orca-bin");
    fs::create_dir_all(&fake_cli_dir).unwrap();
    let fake_cli = fake_cli_dir.join("orca-test-cli");
    helpers::write(&fake_cli, "#!/bin/sh\necho ORCA-MARKER-CLI-91\n", 0o755);

    let uncommitted_orca = linked_wt.join(".orca-secret");
    fs::write(&uncommitted_orca, "ORCA-MARKER-UNCOMMITTED-91\n").unwrap();

    // Start fake Orca listeners: a pathname socket in a short folder of this test below the real
    // XDG_RUNTIME_DIR, host `/tmp` pathname socket, abstract Unix socket, and loopback TCP
    // listener. The socket path of the test folder itself can be longer than SUN_LEN. Sandyard
    // itself runs with this short folder as its runtime folder, so the socket lies where a
    // socket of Sandyard's own runtime folder would lie.
    let runtime = ShortRuntime::new();
    let runtime_sock_path = runtime.dir.join("ORCA-MARKER-SOCK-91.sock");
    let runtime_listener =
        FakeListener::start_unix_path(runtime_sock_path.clone(), b"ORCA-MARKER-UNIX-RUNTIME-91\n");
    let tmp_sock_path = PathBuf::from(format!(
        "/tmp/sandyard-test-orca-{}.sock",
        std::process::id()
    ));
    let tmp_listener =
        FakeListener::start_unix_path(tmp_sock_path.clone(), b"ORCA-MARKER-UNIX-TMP-91\n");
    let abstract_name = format!("sandyard-test-orca-{}", std::process::id());
    let abstract_listener =
        FakeListener::start_unix_abstract(abstract_name.clone(), b"ORCA-MARKER-UNIX-ABSTRACT-91\n");
    let (tcp_listener, tcp_port) = FakeListener::start_tcp_loopback(b"ORCA-MARKER-TCP-91\n");

    let orca_env = [
        ("ORCA_SESSION_ID", "ORCA-MARKER-SESSION-91".to_owned()),
        ("ORCA_TOKEN", "ORCA-MARKER-TOKEN-91".to_owned()),
        (
            "ORCA_IPC_SOCKET",
            runtime_sock_path.to_string_lossy().into_owned(),
        ),
        (
            "ORCA_API_URL",
            format!("http://127.0.0.1:{tcp_port}/ORCA-MARKER-API-91"),
        ),
        ("ORCA_WORKTREE", linked_wt.to_string_lossy().into_owned()),
    ];
    let host_path = format!("{}:/usr/bin:/bin", fake_cli_dir.display());
    let tmp_bind_probe = format!("/tmp/sandyard-test-orca-bind-{}.sock", std::process::id());

    let unreadable_scan_dir = owner.base.join("unreadable-scan-root");
    fs::create_dir_all(&unreadable_scan_dir).unwrap();
    fs::set_permissions(&unreadable_scan_dir, fs::Permissions::from_mode(0o000)).unwrap();
    let nonexistent_scan_dir = owner.base.join("missing-scan-root");

    // Every single unique marker value planted anywhere on the host. Zero of these may appear
    // anywhere readable inside the yard (env, /proc/*/environ, /proc/*/cmdline, /work, /home/yard,
    // /tmp, /dev/shm, /run/sandyard, or mounted /etc files).
    let all_markers = [
        "ORCA-MARKER-SESSION-91",
        "ORCA-MARKER-TOKEN-91",
        "ORCA-MARKER-SOCK-91",
        "ORCA-MARKER-API-91",
        "ORCA-MARKER-WT-91",
        "ORCA-MARKER-GITCONFIG-91",
        "ORCA-MARKER-WTCONFIG-91",
        "ORCA-MARKER-HOMEGIT-91",
        "ORCA-MARKER-EXCLUDE-91",
        "ORCA-MARKER-SETTINGS-91",
        "ORCA-MARKER-STATE-91",
        "ORCA-MARKER-CLI-91",
        "ORCA-MARKER-UNCOMMITTED-91",
    ];

    let probe_script = r#"
import base64, errno, json, os, socket, stat, subprocess, sys, urllib.parse

mode = sys.argv[1]
cfg = json.loads(base64.b64decode(sys.argv[2]).decode())
settings_p = cfg["settings_p"]
state_p = cfg["state_p"]
cli_p = cfg["cli_p"]
unc_p = cfg["unc_p"]
gitconfig_p = cfg["gitconfig_p"]
wtconfig_p = cfg["wtconfig_p"]
exclude_p = cfg["exclude_p"]
homegit_p = cfg["homegit_p"]
runtime_sock_p = cfg["runtime_sock_p"]
tmp_sock_p = cfg["tmp_sock_p"]
tmp_bind_p = cfg["tmp_bind_p"]
abs_name = cfg["abs_name"]
tcp_port = int(cfg["tcp_port"])
markers = [m.encode() for m in cfg["markers"]]
max_marker_len = max((len(m) for m in markers), default=0)
unreadable_dir_p = cfg["unreadable_dir_p"]
nonexistent_dir_p = cfg["nonexistent_dir_p"]

def check_listdir(path):
    try:
        return {"ok": True, "count": len(os.listdir(path))}
    except OSError as e:
        return {"ok": False, "errno": e.errno}

def check_read(path):
    try:
        return {"ok": True, "text": open(path).read().strip()}
    except OSError as e:
        return {"ok": False, "errno": e.errno}

def check_exec(cmd):
    try:
        out = subprocess.check_output([cmd], stderr=subprocess.STDOUT)
        return {"ok": True, "text": out.decode().strip()}
    except OSError as e:
        return {"ok": False, "errno": e.errno}

def check_unix(addr):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(3)
            s.connect(addr)
            data = s.recv(1024).decode().strip()
            return {"ok": True, "text": data}
    except OSError as e:
        return {"ok": False, "errno": e.errno}

def check_unix_bind(path):
    try:
        os.unlink(path)
    except OSError:
        pass
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.bind(path)
        return {"ok": True}
    except OSError as e:
        return {"ok": False, "errno": e.errno}
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass

def check_tcp(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(3)
    try:
        s.connect(("127.0.0.1", port))
        data = s.recv(1024).decode().strip()
        return {"ok": True, "text": data}
    except OSError as e:
        return {"ok": False, "errno": e.errno}
    finally:
        s.close()

def check_proxy_connect(host, port):
    proxy = urllib.parse.urlsplit(os.environ["HTTPS_PROXY"])
    login = base64.b64encode(f"{proxy.username}:{proxy.password}".encode()).decode()
    s = socket.create_connection((proxy.hostname, proxy.port), timeout=5)
    try:
        req = (
            f"CONNECT {host}:{port} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Proxy-Authorization: Basic {login}\r\n\r\n"
        ).encode()
        s.sendall(req)
        resp = s.recv(4096).decode(errors="replace")
        status_line = resp.splitlines()[0] if resp else ""
        return {"status_line": status_line}
    finally:
        s.close()

def scan_bytes(where, data, hits):
    for m in markers:
        if m in data:
            entry = {"where": where, "marker": m.decode()}
            if entry not in hits:
                hits.append(entry)

def scan_file(fp, hits, errors, scanned_files):
    try:
        with open(fp, "rb") as f:
            prev = b""
            while True:
                chunk = f.read(1024 * 1024)
                if not chunk:
                    break
                scan_bytes(fp, prev + chunk, hits)
                prev = chunk[-max_marker_len:] if max_marker_len else b""
        scanned_files.append(fp)
    except OSError as e:
        errors.append({"where": fp, "op": "read", "errno": e.errno, "error": str(e)})

def scan_paths(dirs, files):
    hits = []
    errors = []
    scanned_dirs = []
    scanned_files = []
    for root_dir in dirs:
        try:
            os.listdir(root_dir)
        except OSError as e:
            errors.append({"where": root_dir, "op": "listdir", "errno": e.errno, "error": str(e)})
            continue
        scanned_dirs.append(root_dir)

        def on_walk_error(e, root=root_dir):
            errors.append({
                "where": getattr(e, "filename", None) or root,
                "op": "listdir",
                "errno": e.errno,
                "error": str(e),
            })

        for dirpath, dirnames, filenames in os.walk(root_dir, followlinks=False, onerror=on_walk_error):
            for name in dirnames + filenames:
                p = os.path.join(dirpath, name)
                scan_bytes(p + " (name)", os.fsencode(name), hits)
                if os.path.islink(p):
                    try:
                        target = os.readlink(p)
                    except OSError as e:
                        errors.append({"where": p, "op": "readlink", "errno": e.errno, "error": str(e)})
                        continue
                    scan_bytes(p + " (link target)", os.fsencode(target), hits)
            for name in filenames:
                fp = os.path.join(dirpath, name)
                try:
                    st = os.lstat(fp)
                except OSError as e:
                    errors.append({"where": fp, "op": "lstat", "errno": e.errno, "error": str(e)})
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                scan_file(fp, hits, errors, scanned_files)
    for fp in files:
        try:
            st = os.lstat(fp)
        except OSError as e:
            errors.append({"where": fp, "op": "lstat", "errno": e.errno, "error": str(e)})
            continue
        if not stat.S_ISREG(st.st_mode):
            errors.append({"where": fp, "op": "type", "errno": None, "error": "not a regular file"})
            continue
        scan_file(fp, hits, errors, scanned_files)
    return hits, errors, scanned_dirs, scanned_files

def scan_inside():
    hits = []
    errors = []
    # 1. Own process environment (both keys and values, regardless of variable name).
    for k, v in os.environ.items():
        scan_bytes(f"env:{k}", (k + "=" + v).encode(), hits)
    # 2. Own /proc/self/environ and /proc/self/cmdline (must succeed) plus every other readable
    #    /proc/*/environ and /proc/*/cmdline (cfg was base64-encoded so no literal marker appears
    #    in any argv).
    for leaf in ("environ", "cmdline"):
        p = f"/proc/self/{leaf}"
        try:
            scan_bytes(p, open(p, "rb").read(), hits)
        except OSError as e:
            errors.append({"where": p, "op": "read", "errno": e.errno, "error": str(e)})
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        for leaf in ("environ", "cmdline"):
            p = f"/proc/{entry}/{leaf}"
            try:
                data = open(p, "rb").read()
            except OSError:
                continue
            scan_bytes(p, data, hits)
    # 3. Every listable root inside the yard that Sandyard or Orca could write to and the yard can
    #    read (/work, /home/yard, /tmp, /dev/shm, /run/sandyard), plus the mounted /etc files by
    #    exact name (/run and /etc themselves are not listable inside a yard). Any unreadable root
    #    or regular file is recorded in `errors` so the test fails loudly rather than skipping it.
    scan_dirs = ("/work", "/home/yard", "/tmp", "/dev/shm", "/run/sandyard")
    scan_files = (
        "/etc/hosts",
        "/etc/passwd",
        "/etc/group",
        "/etc/nsswitch.conf",
        "/etc/ssl/certs/ca-certificates.crt",
    )
    path_hits, path_errors, scanned_dirs, scanned_files = scan_paths(scan_dirs, scan_files)
    hits.extend(path_hits)
    errors.extend(path_errors)
    return hits, errors, scanned_dirs, scanned_files

result = {
    "orca_env": {k: v for k, v in os.environ.items() if k.startswith("ORCA_")},
    "env_names": sorted(os.environ.keys()),
    "read_settings": check_read(settings_p),
    "read_state": check_read(state_p),
    "read_yard_settings": check_read("/home/yard/.config/orca/settings.json"),
    "read_uncommitted_host": check_read(unc_p),
    "read_uncommitted_copy": check_read("/work/shop/.orca-secret"),
    "read_gitconfig": check_read(gitconfig_p),
    "read_wtconfig": check_read(wtconfig_p),
    "read_exclude": check_read(exclude_p),
    "read_homegit": check_read(homegit_p),
    "exec_orca_path": check_exec("orca-test-cli"),
    "exec_orca_abs": check_exec(cli_p),
    "unix_runtime": check_unix(runtime_sock_p),
    "unix_tmp": check_unix(tmp_sock_p),
    "unix_tmp_bind": check_unix_bind(tmp_bind_p),
    "unix_abstract": check_unix("\0" + abs_name),
    "tcp_direct": check_tcp(tcp_port),
}
if mode == "outside":
    _, fail_errors, _, _ = scan_paths(
        (unreadable_dir_p, nonexistent_dir_p),
        (os.path.join(nonexistent_dir_p, "file"),),
    )
    pos_hits, pos_errors, _, _ = scan_paths((os.path.dirname(settings_p),), ())
    result["scan_fail_loud_errors"] = fail_errors
    result["scan_positive_hits"] = pos_hits
    result["scan_positive_errors"] = pos_errors
elif mode == "inside":
    result["proxy_ip"] = check_proxy_connect("127.0.0.1", tcp_port)
    result["proxy_localhost"] = check_proxy_connect("localhost", tcp_port)
    result["list_run"] = check_listdir("/run")
    result["list_etc"] = check_listdir("/etc")
    hits, errors, scanned_dirs, scanned_files = scan_inside()
    result["marker_hits"] = hits
    result["scan_errors"] = errors
    result["scanned_dirs"] = scanned_dirs
    result["scanned_files"] = scanned_files

print(json.dumps(result))
"#;

    let probe_cfg = json!({
        "settings_p": fake_settings.to_string_lossy(),
        "state_p": fake_state.to_string_lossy(),
        "cli_p": fake_cli.to_string_lossy(),
        "unc_p": uncommitted_orca.to_string_lossy(),
        "gitconfig_p": main_repo.join(".git/config").to_string_lossy(),
        "wtconfig_p": wt_config_file.to_string_lossy(),
        "exclude_p": info_exclude.to_string_lossy(),
        "homegit_p": host_gitconfig.to_string_lossy(),
        "runtime_sock_p": runtime_sock_path.to_string_lossy(),
        "tmp_sock_p": tmp_sock_path.to_string_lossy(),
        "tmp_bind_p": tmp_bind_probe,
        "abs_name": abstract_name,
        "tcp_port": tcp_port,
        "markers": all_markers,
        "unreadable_dir_p": unreadable_scan_dir.to_string_lossy(),
        "nonexistent_dir_p": nonexistent_scan_dir.to_string_lossy(),
    });
    let probe_cfg_b64 = base64_encode(probe_cfg.to_string().as_bytes());
    let probe_args = [probe_cfg_b64];

    // 1. Positive control OUTSIDE the yard: every Orca resource and `/tmp` bind must succeed.
    let mut outside_cmd = Command::new("/usr/bin/python3");
    outside_cmd
        .env_clear()
        .env("PATH", &host_path)
        .env("HOME", &owner.base)
        .args(["-c", probe_script, "outside"])
        .args(&probe_args);
    for (k, v) in &orca_env {
        outside_cmd.env(k, v);
    }
    let (code, outside_stdout, outside_stderr) = end(&mut outside_cmd);
    fs::set_permissions(&unreadable_scan_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::remove_dir(&unreadable_scan_dir).unwrap();
    assert_eq!(
        (code, outside_stderr.as_str()),
        (Some(0), ""),
        "positive control failed"
    );
    let outside: Value = serde_json::from_str(outside_stdout.trim()).unwrap();
    // Positive control for the fail-loud scanner itself: unreadable (EACCES) and missing (ENOENT)
    // roots/files must report explicit scan errors rather than being skipped silently, and a
    // readable root containing a planted marker must report that marker.
    let fail_errors = outside["scan_fail_loud_errors"].as_array().unwrap();
    assert_eq!(
        fail_errors.len(),
        3,
        "scanner did not report every unreadable/missing root: {fail_errors:?}"
    );
    assert_eq!(fail_errors[0]["errno"], json!(libc::EACCES));
    assert_eq!(fail_errors[1]["errno"], json!(libc::ENOENT));
    assert_eq!(fail_errors[2]["errno"], json!(libc::ENOENT));
    assert_eq!(outside["scan_positive_errors"], json!([]));
    assert!(
        outside["scan_positive_hits"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["marker"] == "ORCA-MARKER-SETTINGS-91"),
        "scanner positive control missed planted marker: {}",
        outside["scan_positive_hits"]
    );
    for (k, v) in &orca_env {
        assert_eq!(outside["orca_env"][*k], json!(v));
    }
    for (key, marker) in [
        ("read_settings", "ORCA-MARKER-SETTINGS-91"),
        ("read_state", "ORCA-MARKER-STATE-91"),
        ("read_uncommitted_host", "ORCA-MARKER-UNCOMMITTED-91"),
        ("read_gitconfig", "ORCA-MARKER-GITCONFIG-91"),
        ("read_wtconfig", "ORCA-MARKER-WTCONFIG-91"),
        ("read_exclude", "ORCA-MARKER-EXCLUDE-91"),
        ("read_homegit", "ORCA-MARKER-HOMEGIT-91"),
        ("exec_orca_path", "ORCA-MARKER-CLI-91"),
        ("exec_orca_abs", "ORCA-MARKER-CLI-91"),
        ("unix_runtime", "ORCA-MARKER-UNIX-RUNTIME-91"),
        ("unix_tmp", "ORCA-MARKER-UNIX-TMP-91"),
        ("unix_abstract", "ORCA-MARKER-UNIX-ABSTRACT-91"),
        ("tcp_direct", "ORCA-MARKER-TCP-91"),
    ] {
        assert_eq!(outside[key]["ok"], true, "positive control {key} failed");
        assert!(
            outside[key]["text"].as_str().unwrap().contains(marker),
            "positive control {key} missed {marker}: {}",
            outside[key]
        );
    }
    assert_eq!(
        outside["unix_tmp_bind"]["ok"], true,
        "positive control /tmp unix bind failed: {}",
        outside["unix_tmp_bind"]
    );
    assert_eq!(runtime_listener.hits(), 1);
    assert_eq!(tmp_listener.hits(), 1);
    assert_eq!(abstract_listener.hits(), 1);
    assert_eq!(tcp_listener.hits(), 1);

    // 2. Inside a real ordinary yard started from the linked worktree with the same Orca env.
    let mut yard_cmd = owner.run(&[
        "--project",
        linked_wt.to_str().unwrap(),
        "--",
        "/usr/bin/python3",
        "-c",
        probe_script,
        "inside",
    ]);
    yard_cmd
        .env("XDG_RUNTIME_DIR", &runtime.dir)
        .args(&probe_args)
        .env("PATH", &host_path);
    for (k, v) in &orca_env {
        yard_cmd.env(k, v);
    }
    let (code, yard_stdout, yard_stderr) = end(&mut yard_cmd);
    assert_eq!(
        code,
        Some(0),
        "probe inside yard failed: stdout={yard_stdout}\nstderr={yard_stderr}"
    );
    let json_line = yard_stdout
        .lines()
        .find(|line| line.starts_with('{'))
        .unwrap_or_else(|| panic!("no JSON probe output in stdout:\n{yard_stdout}"));
    let inside: Value = serde_json::from_str(json_line).unwrap();

    // Fail-loud scan check: every root and mounted file we told the scanner to read MUST succeed
    // (zero silent skips), and /run/sandyard/blocked, /work/shop/.git/config, and the mounted /etc
    // files MUST actually be visited.
    assert_eq!(
        inside["scan_errors"],
        json!([]),
        "F91 scan could not read one or more roots or files inside the yard: {}",
        inside["scan_errors"]
    );
    let scanned_dirs: BTreeSet<&str> = inside["scanned_dirs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    for expected_dir in ["/work", "/home/yard", "/tmp", "/dev/shm", "/run/sandyard"] {
        assert!(
            scanned_dirs.contains(expected_dir),
            "F91 scan did not list {expected_dir}: {scanned_dirs:?}"
        );
    }
    let scanned_files: BTreeSet<&str> = inside["scanned_files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    for expected_file in [
        "/run/sandyard/blocked",
        "/work/shop/.git/config",
        "/etc/hosts",
        "/etc/passwd",
        "/etc/group",
        "/etc/nsswitch.conf",
        "/etc/ssl/certs/ca-certificates.crt",
    ] {
        assert!(
            scanned_files.contains(expected_file),
            "F91 scan did not read {expected_file}: {scanned_files:?}"
        );
    }
    // Confirm /run and /etc themselves cannot be listed inside the yard (which is why /run/sandyard
    // and the mounted /etc files are scanned directly).
    for key in ["list_run", "list_etc"] {
        assert_eq!(
            inside[key]["ok"], false,
            "{key} unexpectedly succeeded inside yard: {}",
            inside[key]
        );
        assert_eq!(
            inside[key]["errno"],
            json!(libc::EACCES),
            "{key} failed with unexpected errno: {}",
            inside[key]
        );
    }

    // Value-based leak scan: zero markers anywhere in env, /proc/*/environ, /proc/*/cmdline,
    // /work (including /work/shop/.git/config), /home/yard, /tmp, /dev/shm, /run/sandyard
    // (including /run/sandyard/blocked), or the mounted /etc files.
    assert_eq!(
        inside["marker_hits"],
        json!([]),
        "Orca or host Git marker leaked into yard: {}",
        inside["marker_hits"]
    );

    // Environment isolation: checked against test's own hardcoded allowlist (never product code).
    assert_eq!(inside["orca_env"], json!({}));
    let allowed_env: BTreeSet<&str> = ALLOWED_ENV_NAMES.iter().copied().collect();
    for v in inside["env_names"].as_array().unwrap() {
        let name = v.as_str().unwrap();
        assert!(
            allowed_env.contains(name),
            "unexpected environment variable inside yard: {name}"
        );
    }

    // File, settings, Git config, and CLI command isolation: every attempt fails with exact ENOENT.
    for key in [
        "read_settings",
        "read_state",
        "read_yard_settings",
        "read_uncommitted_host",
        "read_uncommitted_copy",
        "read_gitconfig",
        "read_wtconfig",
        "read_exclude",
        "read_homegit",
        "exec_orca_path",
        "exec_orca_abs",
    ] {
        assert_eq!(
            inside[key]["ok"], false,
            "{key} unexpectedly succeeded inside yard: {inside}"
        );
        assert_eq!(
            inside[key]["errno"],
            json!(libc::ENOENT),
            "{key} failed with unexpected errno: {}",
            inside[key]
        );
    }

    // Socket isolation: exact single errno for each probe.
    // Where a yard may use sockets of its own, the kernel answers that these are not there.
    let (no_file, no_name) = if helpers::needs::own_sockets() {
        (libc::ENOENT, libc::ECONNREFUSED)
    } else {
        (libc::EACCES, libc::EACCES)
    };
    let bind = json!({ "ok": false, "errno": libc::EACCES });
    let bind = if no_file == libc::ENOENT {
        json!({ "ok": true })
    } else {
        bind
    };
    assert_eq!(inside["unix_tmp_bind"], bind);
    for (key, expected_errno) in [
        ("unix_runtime", no_file),
        ("unix_tmp", no_file),
        ("unix_abstract", no_name),
        ("tcp_direct", libc::ECONNREFUSED),
    ] {
        assert_eq!(
            inside[key]["ok"], false,
            "{key} unexpectedly succeeded inside yard"
        );
        assert_eq!(
            inside[key]["errno"],
            json!(expected_errno),
            "{key} failed with unexpected errno: {}",
            inside[key]
        );
    }
    assert!(
        inside["proxy_ip"]["status_line"]
            .as_str()
            .unwrap()
            .contains("403"),
        "expected HTTP 403 for proxied 127.0.0.1, got {}",
        inside["proxy_ip"]
    );
    assert!(
        inside["proxy_localhost"]["status_line"]
            .as_str()
            .unwrap()
            .contains("403"),
        "expected HTTP 403 for proxied localhost, got {}",
        inside["proxy_localhost"]
    );

    // Zero connections reached any host Orca listener from inside the yard.
    assert_eq!(runtime_listener.hits(), 1);
    assert_eq!(tmp_listener.hits(), 1);
    assert_eq!(abstract_listener.hits(), 1);
    assert_eq!(tcp_listener.hits(), 1);

    drop(tcp_listener);
    drop(abstract_listener);
    drop(tmp_listener);
    drop(runtime_listener);
    let left = helpers::failpoints::names(&runtime.dir.join("sandyard"));
    assert_eq!(left, [""; 0]);
    drop(runtime);
    owner.nothing_is_left();
}
