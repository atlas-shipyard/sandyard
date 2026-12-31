//! What a test result can tell the owner. Only the counts go to JSON.

use super::copy::TestCopy;
use super::from_base::Wanted;
use crate::report::{PER_KIND, Shown, build_file};
use crate::types::{Refusal, RefusalKind, SandyardResult};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

/// First sentence of the warning, always shown before either the default or `--from-base` second sentence.
pub const WARNING_FIRST: &str = "This is no proof that the work is right.";

/// Also for a test that ended before the copy was ready.
pub const WARNING: &str = "This is no proof that the work is right. The agent wrote this code and can have changed the tests.";

/// What stands beside every end of a test, also when it is shown again.
pub fn warning(from_base: bool) -> String {
    match from_base {
        true => format!("{WARNING_FIRST} {}", super::from_base::SENTENCE),
        false => WARNING.into(),
    }
}

/// These names apply only to a test. They add no risks to `diff`.
fn test_file(raw: &[u8]) -> bool {
    let path = String::from_utf8_lossy(raw);
    let mut parts = path.rsplit('/');
    let name = parts.next().unwrap_or_default();
    if parts.any(|part| {
        matches!(
            part,
            "test"
                | "tests"
                | "__tests__"
                | "spec"
                | "specs"
                | "testdata"
                | "fixtures"
                | "__fixtures__"
                | "snapshots"
                | "__snapshots__"
        )
    }) {
        return true;
    }
    if matches!(
        name,
        "conftest.py"
            | "pytest.ini"
            | ".pytest.ini"
            | "pytest.toml"
            | ".pytest.toml"
            | "tox.ini"
            | "noxfile.py"
            | "nextest.toml"
            | "junit-platform.properties"
            | "testng.xml"
    ) {
        return true;
    }
    let Some((stem, extension)) = name.rsplit_once('.') else {
        return false;
    };
    match extension {
        "rs" | "py" => {
            matches!(stem, "test" | "tests")
                || stem.starts_with("test_")
                || stem.ends_with("_test")
                || stem.ends_with("_tests")
        }
        "go" => stem.ends_with("_test"),
        "java" => {
            ["Test", "IT"].iter().any(|word| stem.starts_with(word))
                || ["Test", "Tests", "TestCase", "IT", "ITCase"]
                    .iter()
                    .any(|word| stem.ends_with(word))
        }
        "snap" => true,
        "json" if stem == "jest.config" => true,
        "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "mts" | "cts" => {
            matches!(
                stem,
                "jest.config"
                    | "vitest.config"
                    | "vitest.workspace"
                    | "jest.setup"
                    | "vitest.setup"
                    | "playwright.config"
                    | "cypress.config"
            ) || matches!(stem.rsplit('.').next(), Some("test" | "spec"))
                || stem.starts_with("test-")
                || stem.ends_with("-test")
                || stem.ends_with("_test")
        }
        _ => false,
    }
}

/// Count before shortening the list or escaping the names. Two shortened names
/// can look the same even though Git gave us two different paths.
#[derive(Debug, Default, Serialize)]
#[serde(transparent)]
struct Names {
    count: u64,
    #[serde(skip)]
    shown: Vec<Shown>,
}

impl Names {
    fn matching(paths: &BTreeSet<PathBuf>, matches: impl Fn(&[u8]) -> bool) -> Self {
        let mut names = Self::default();
        for path in paths {
            let raw = path.as_os_str().as_bytes();
            if matches(raw) {
                names.count += 1;
                if names.shown.len() < PER_KIND {
                    names.shown.push(Shown::new(raw, 240));
                }
            }
        }
        names
    }

    fn show(&self, f: &mut fmt::Formatter<'_>, label: &str) -> fmt::Result {
        if self.count != 0 {
            writeln!(f, "{label} ({})", self.count)?;
            for name in &self.shown {
                writeln!(f, "  \"{name}\"")?;
            }
            let more = self.count - self.shown.len() as u64;
            if more > 0 {
                writeln!(f, "  and {more} more")?;
            }
        }
        Ok(())
    }
}

/// Internal IPC representation of [`Worth`] for crossing the `internal-offline` boundary while
/// keeping [`Worth`]'s own `Serialize` strictly count-only for `--json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct NamesWire {
    count: u64,
    shown: Vec<String>,
}

/// Internal IPC representation of [`Worth`]. Never emitted by `--json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct WorthWire {
    commits: u64,
    commits_elsewhere: u64,
    test_files: Option<NamesWire>,
    build_files: Option<NamesWire>,
    changed_ignores: Option<NamesWire>,
    uncommitted_in_test: u64,
    hidden_folders: NamesWire,
    from_base: bool,
}

impl Names {
    fn to_wire(&self) -> NamesWire {
        NamesWire {
            count: self.count,
            shown: self.shown.iter().map(|s| s.as_str().to_owned()).collect(),
        }
    }

    fn from_wire(wire: NamesWire) -> Self {
        Self {
            count: wire.count,
            shown: wire.shown.iter().map(|s| Shown::again(s)).collect(),
        }
    }
}

/// Count-only summary of [`Worth`], for the saved test record and JSON reports. Never holds file or
/// folder names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorthCounts {
    pub commits: u64,
    pub commits_elsewhere: u64,
    pub test_files: Option<u64>,
    pub build_files: Option<u64>,
    pub changed_ignores: Option<u64>,
    pub uncommitted_in_test: u64,
    pub hidden_folders: u64,
}

impl WorthCounts {
    /// Changed-file counts are all present when the base is known, and all `None` when it is lost.
    pub(crate) fn fits_together(&self) -> bool {
        self.test_files.is_some() == self.build_files.is_some()
            && self.build_files.is_some() == self.changed_ignores.is_some()
    }
}

/// Display for a person, serialize for `--json`. A missing comparison stays unknown.
#[derive(Debug, Serialize)]
pub struct Worth {
    commits: u64,
    commits_elsewhere: u64,
    test_files: Option<Names>,
    build_files: Option<Names>,
    changed_ignores: Option<Names>,
    uncommitted_in_test: u64,
    hidden_folders: Names,
    #[serde(skip)]
    from_base: bool,
}

impl Worth {
    /// Returns only the counts, without any file or folder names.
    pub fn counts(&self) -> WorthCounts {
        WorthCounts {
            commits: self.commits,
            commits_elsewhere: self.commits_elsewhere,
            test_files: self.test_files.as_ref().map(|n| n.count),
            build_files: self.build_files.as_ref().map(|n| n.count),
            changed_ignores: self.changed_ignores.as_ref().map(|n| n.count),
            uncommitted_in_test: self.uncommitted_in_test,
            hidden_folders: self.hidden_folders.count,
        }
    }

    /// Give the complete set of paths that differ between the base and the
    /// tested commit, as for `diff`. Only a copy without its base takes `None`.
    pub fn new(copy: &TestCopy, changed: Option<&BTreeSet<PathBuf>>) -> SandyardResult<Self> {
        Self::for_test(copy, changed, None)
    }

    pub(super) fn for_test(
        copy: &TestCopy,
        changed: Option<&BTreeSet<PathBuf>>,
        wanted: Option<&Wanted>,
    ) -> SandyardResult<Self> {
        // Compare raw names, including files removed on the way to a requested path.
        // The ignore check still covers the complete commit, which decided what came along.
        let agent = |raw: &[u8]| wanted.is_none_or(|files| !files.covers(raw));
        let changed_ignores = changed.map(|paths| {
            Names::matching(paths, |raw| {
                raw == b".gitignore" || raw.ends_with(b"/.gitignore")
            })
        });
        if changed_ignores.as_ref().map(|names| names.count) != copy.changed_ignores {
            return Err(Refusal::new(
                RefusalKind::GitFailed,
                "The changed files disagree with the copy for the test.",
            ));
        }

        let hidden = &copy.hidden;
        let invalid = || {
            Refusal::new(
                RefusalKind::InternalError,
                "The file counts for the test do not agree.",
            )
        };
        if hidden.names.len() as u64 > hidden.folders {
            return Err(invalid());
        }
        let uncommitted_in_test = copy
            .ignored
            .files
            .checked_add(hidden.amount.files)
            .ok_or_else(invalid)?;
        Ok(Self {
            commits: copy.commits,
            commits_elsewhere: copy.commits_elsewhere,
            test_files: changed.map(|paths| Names::matching(paths, |p| agent(p) && test_file(p))),
            build_files: changed.map(|paths| Names::matching(paths, |p| agent(p) && build_file(p))),
            changed_ignores,
            uncommitted_in_test,
            hidden_folders: Names {
                count: hidden.folders,
                // The copy has already escaped these, unlike the paths from Git.
                shown: hidden.names.iter().map(|name| Shown::again(name)).collect(),
            },
            from_base: copy.from_base.is_some(),
        })
    }

    pub(crate) fn to_wire(&self) -> WorthWire {
        WorthWire {
            commits: self.commits,
            commits_elsewhere: self.commits_elsewhere,
            test_files: self.test_files.as_ref().map(Names::to_wire),
            build_files: self.build_files.as_ref().map(Names::to_wire),
            changed_ignores: self.changed_ignores.as_ref().map(Names::to_wire),
            uncommitted_in_test: self.uncommitted_in_test,
            hidden_folders: self.hidden_folders.to_wire(),
            from_base: self.from_base,
        }
    }

    pub(crate) fn from_wire(wire: WorthWire) -> Self {
        Self {
            commits: wire.commits,
            commits_elsewhere: wire.commits_elsewhere,
            test_files: wire.test_files.map(Names::from_wire),
            build_files: wire.build_files.map(Names::from_wire),
            changed_ignores: wire.changed_ignores.map(Names::from_wire),
            uncommitted_in_test: wire.uncommitted_in_test,
            hidden_folders: Names::from_wire(wire.hidden_folders),
            from_base: wire.from_base,
        }
    }
}

impl fmt::Display for Worth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{}", warning(self.from_base))?;
        if let (Some(tests), Some(builds), Some(ignores)) =
            (&self.test_files, &self.build_files, &self.changed_ignores)
        {
            if tests.count == 0 {
                writeln!(f, "Among the changed files, no name looks like a test.")?;
            }
            tests.show(f, "Changed files with names that look like tests")?;
            builds.show(f, "Changed build files")?;
            ignores.show(f, "Changed .gitignore files")?;
        } else {
            writeln!(
                f,
                "The copy has lost its base, so the changed files are not known."
            )?;
        }
        writeln!(
            f,
            "Files included in the test but in no commit ({})",
            self.uncommitted_in_test
        )?;
        self.hidden_folders
            .show(f, "Folders that hide themselves with their own .gitignore")?;
        if self.commits == 0 {
            if self.commits_elsewhere == 0 {
                writeln!(f, "The agent made no commit.")?;
            } else {
                writeln!(f, "The agent made no commit in the history under test.")?;
            }
        }
        if self.commits_elsewhere > 0 {
            writeln!(
                f,
                "Commits on other branches or elsewhere that were not tested ({})",
                self.commits_elsewhere
            )?;
        }
        Ok(())
    }
}
