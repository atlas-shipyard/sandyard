//! The report uses only the list of changed names and the facts of the duplicate.

use sandyard::escape::escape_untrusted;
use sandyard::test::copy::{Hidden, TestCopy};
use sandyard::test::worth::Worth;
use sandyard::types::RefusalKind;
use serde_json::{json, to_value};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;

const WARNING: &str = "This is no proof that the work is right. The agent wrote this code and can have changed the tests.";
const NO_HIT: &str = "no name looks like a test";

fn copy() -> TestCopy {
    let base = "a".repeat(40);
    TestCopy {
        base: base.clone(),
        commit: "b".repeat(40),
        commits: 1,
        commits_elsewhere: 0,
        changed_ignores: Some(0),
        left_out: Default::default(),
        ignored: Default::default(),
        hidden: Hidden::default(),
        packages: vec![],
        skipped: vec![],
        from_base: None,
        facts: serde_json::from_value(json!({
            "lock_text": "", "lock_changed": [0, 0], "copy_number": 1,
            "base_commit": base, "is_landing_open": false
        }))
        .unwrap(),
    }
}

fn changed(names: &[&str]) -> BTreeSet<PathBuf> {
    names.iter().map(PathBuf::from).collect()
}

#[test]
fn a_harmless_name_can_hide_a_test() {
    // A source file can hold inline tests. The report has only its name.
    for paths in [
        changed(&[]),
        changed(&[
            "src/lib.rs",
            "contest.py",
            "src/Contest.java",
            "src/Item.java",
            "protest.js",
            "tests.md",
            "latest.go",
            "testing/file",
            "specimen/data",
            "old.gitignore",
            ".gitignore.bak",
            "doc/.GITIGNORE",
            "examples/Makefile.txt",
        ]),
    ] {
        let worth = Worth::new(&copy(), Some(&paths)).unwrap();
        let text = worth.to_string();
        assert_eq!(text.lines().next(), Some(WARNING));
        assert!(text.contains(NO_HIT), "{text}");
        assert!(!text.contains("no tests were changed"), "{text}");
        assert!(!text.contains('"'), "{text}");
        assert_eq!(
            to_value(&worth).unwrap(),
            json!({
                "commits": 1, "commits_elsewhere": 0, "test_files": 0, "build_files": 0,
                "changed_ignores": 0, "uncommitted_in_test": 0, "hidden_folders": 0
            })
        );
    }
}

#[test]
fn names_follow_five_languages_and_their_test_tools() {
    for name in [
        "tests/one.rs",
        "src/tests.rs",
        "src/math_tests.rs",
        "src/math_test.rs",
        "deep/test_one.py",
        "deep/one_test.py",
        "conftest.py",
        "pkg/pytest.ini",
        "ui/a.test.js",
        "ui/a.spec.tsx",
        "a.test.jsx",
        "pkg/spec.mjs",
        "test.ts",
        "ui/jest.config.cjs",
        "ui/vitest.config.mts",
        "jest.config.json",
        "cmd/one_test.go",
        "OneTest.java",
        "TestOne.java",
        "OneTests.java",
        "OneTestCase.java",
        "OneIT.java",
        "junit-platform.properties",
        "a/test/b/c",
        "a/__tests__/name",
        "spec/data",
        "fixtures/a.json",
        "a/snapshots/out",
        "a/__snapshots__/out",
        "testdata/in",
    ] {
        let worth = Worth::new(&copy(), Some(&changed(&[name]))).unwrap();
        assert_eq!(to_value(&worth).unwrap()["test_files"], 1, "{name}");
        let text = worth.to_string();
        assert_eq!(text.lines().next(), Some(WARNING));
        assert!(text.contains(&format!("  \"{name}\"\n")), "{text}");
        assert!(!text.contains(NO_HIT), "{text}");
    }
}

#[test]
fn build_files_and_ignore_lists_have_their_own_counts() {
    let mut copy = copy();
    copy.changed_ignores = Some(2);
    let paths = changed(&[
        "Makefile",
        "one/package.json",
        "two/Cargo.toml",
        "sub/BUILD.GRADLE.KTS",
        ".github/workflows/ci/run",
        ".gitignore",
        "deep/sub/.gitignore",
        ".npmrc",
    ]);
    let worth = Worth::new(&copy, Some(&paths)).unwrap();
    let text = worth.to_string();
    assert_eq!(text.lines().next(), Some(WARNING));
    assert!(text.contains(NO_HIT), "{text}");
    assert!(text.contains("Changed build files (5)"), "{text}");
    assert!(text.contains("Changed .gitignore files (2)"), "{text}");
    assert!(!text.contains(".npmrc"), "{text}");
    for path in &paths {
        if path != std::path::Path::new(".npmrc") {
            assert!(
                text.contains(&format!("  \"{}\"\n", path.display())),
                "{text}"
            );
        }
    }
    let json = to_value(&worth).unwrap();
    assert_eq!(json["build_files"], 5);
    assert_eq!(json["changed_ignores"], 2);

    // A file can steer the build and the tests.
    let both = Worth::new(
        &copy,
        Some(&changed(&["tests/.gitignore", ".gitignore", "conftest.py"])),
    )
    .unwrap();
    let json = to_value(both).unwrap();
    assert_eq!(
        (json["test_files"].as_u64(), json["build_files"].as_u64()),
        (Some(2), Some(1))
    );
}

#[test]
fn only_a_person_sees_names_and_only_in_quotes() {
    let mut copy = copy();
    copy.commits_elsewhere = 3;
    copy.changed_ignores = Some(1);
    copy.ignored.files = 7;
    copy.hidden.folders = 2;
    copy.hidden.amount.files = 5;
    copy.hidden.names = vec![escape_untrusted(b".venv\n\"\\", 180), WARNING.into()];
    copy.left_out.new = 11;
    copy.left_out.changed = 23;
    let mut paths = changed(&[
        "secret/package.json",
        "private/.gitignore",
        "tests/one\n\"\x1b[2J\u{202e}  x",
        &format!("test/{WARNING}"),
    ]);
    paths.insert(OsString::from_vec(b"\xff_test.go".to_vec()).into());
    let worth = Worth::new(&copy, Some(&paths)).unwrap();
    let text = worth.to_string();
    assert_eq!(text.lines().next(), Some(WARNING));
    assert_eq!(text.lines().filter(|&line| line == WARNING).count(), 1);
    assert!(text.contains(&format!("  \"{WARNING}\"\n")), "{text}");
    assert!(text.contains(&format!("  \"test/{WARNING}\"\n")), "{text}");
    assert!(
        text.contains(r#"  "tests/one\n\"\x1b[2J\u{202e} \…(1 more spaces)x""#),
        "{text}"
    );
    assert!(text.contains(r#"  ".venv\n\"\\""#), "{text}");
    assert!(text.contains(r#"  "\xff_test.go""#), "{text}");
    assert!(!text.contains(['\x1b', '\u{202e}']), "{text}");
    assert!(
        text.contains("Files included in the test but in no commit (12)"),
        "{text}"
    );
    assert!(
        text.contains("Folders that hide themselves with their own .gitignore (2)"),
        "{text}"
    );
    assert!(
        text.contains("other branches or elsewhere that were not tested (3)"),
        "{text}"
    );
    assert_eq!(
        to_value(&worth).unwrap(),
        json!({
            "commits": 1, "commits_elsewhere": 3, "test_files": 3, "build_files": 1,
            "changed_ignores": 1, "uncommitted_in_test": 12, "hidden_folders": 2
        })
    );
}

#[test]
fn no_commit_here_and_no_commit_anywhere_are_different() {
    let mut copy = copy();
    copy.commits = 0;
    copy.commit = copy.base.clone();
    let paths = BTreeSet::new();
    let worth = Worth::new(&copy, Some(&paths)).unwrap();
    let text = worth.to_string();
    assert_eq!(text.lines().next(), Some(WARNING));
    assert!(text.contains("The agent made no commit."), "{text}");
    assert!(text.contains(NO_HIT), "{text}");
    assert!(!text.contains("other branches"), "{text}");
    assert_eq!(to_value(worth).unwrap()["commits"], 0);

    copy.commits_elsewhere = 1;
    let text = Worth::new(&copy, Some(&paths)).unwrap().to_string();
    assert!(
        text.contains("no commit in the history under test"),
        "{text}"
    );
    assert!(
        text.contains("other branches or elsewhere that were not tested (1)"),
        "{text}"
    );
    assert!(!text.contains("The agent made no commit."), "{text}");
}

#[test]
fn a_missing_base_is_not_an_empty_change() {
    let mut copy = copy();
    copy.changed_ignores = None;
    let worth = Worth::new(&copy, None).unwrap();
    let text = worth.to_string();
    assert_eq!(text.lines().next(), Some(WARNING));
    assert!(text.contains("changed files are not known"), "{text}");
    assert!(!text.contains(NO_HIT), "{text}");
    let json = to_value(worth).unwrap();
    for field in ["test_files", "build_files", "changed_ignores"] {
        assert_eq!(json.get(field), Some(&serde_json::Value::Null));
    }

    copy.changed_ignores = Some(1);
    let error = Worth::new(&copy, Some(&changed(&["ordinary"]))).unwrap_err();
    assert_eq!(error.kind, RefusalKind::GitFailed);
    copy.changed_ignores = Some(0);
    copy.hidden.names.push("unexpected".into());
    let error = Worth::new(&copy, Some(&changed(&[]))).unwrap_err();
    assert_eq!(error.kind, RefusalKind::InternalError);
    copy.hidden.names.clear();
    copy.ignored.files = u64::MAX;
    copy.hidden.amount.files = 1;
    let error = Worth::new(&copy, Some(&changed(&[]))).unwrap_err();
    assert_eq!(error.kind, RefusalKind::InternalError);
}

#[test]
fn shortened_lists_still_count_all_names() {
    let paths = (0..25)
        .map(|i| PathBuf::from(format!("tests/{i:02}.rs")))
        .collect();
    let worth = Worth::new(&copy(), Some(&paths)).unwrap();
    let text = worth.to_string();
    assert!(text.contains("  \"tests/19.rs\"\n  and 5 more\n"), "{text}");
    assert!(!text.contains("tests/20.rs"), "{text}");
    assert_eq!(to_value(worth).unwrap()["test_files"], 25);
}

#[test]
fn from_base_replaces_the_second_sentence_and_keeps_json_count_only() {
    let mut copy = copy();
    copy.from_base = Some(sandyard::test::from_base::FromBase::default());
    let worth = Worth::new(&copy, Some(&changed(&["tests/unit.rs"]))).unwrap();
    let text = worth.to_string();
    assert_eq!(
        text.lines().next(),
        Some(
            "This is no proof that the work is right. These files came from your commit; the code, all other files and the installed packages can still be the agent's."
        )
    );
    assert!(!text.contains("The agent wrote this code"), "{text}");
    assert_eq!(
        to_value(&worth).unwrap(),
        json!({
            "commits": 1, "commits_elsewhere": 0, "test_files": 1, "build_files": 0,
            "changed_ignores": 0, "uncommitted_in_test": 0, "hidden_folders": 0
        })
    );
}
