//! Read only the checked receiving repository, and show on the screen only [`Shown`] text from it.
use crate::{
    escape::escape_untrusted,
    nono::KeptNono,
    printed::{git_here, here, here_for},
    result::OtherYards,
    safe_git::{Input, SafeGit},
    siblings::{self, Comparison, Files, Looked, Mine, Why},
    test::record::{self, Last},
    types::{RiskCategory::*, *},
    work::REMOVE_WORKTREES,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    ffi::{OsStr, OsString},
    fmt::{self, Write as _},
    fs::File,
    io::{self, BufRead, BufReader, BufWriter, IsTerminal, Read, Write},
    os::{
        fd::AsFd,
        unix::{
            ffi::{OsStrExt, OsStringExt},
            fs::FileTypeExt,
        },
    },
    path::{Path, PathBuf},
    sync::OnceLock,
};

/// The attributes come from the empty tree, because a commit can bring some that hide its content.
const LOG: &str = "--attr-source=4b825dc642cb6eb9a060e54bf8d69288fbee4904 log --no-renames --diff-merges=separate --no-show-signature --no-mailmap";
/// The number of the content of every empty file.
pub(crate) const EMPTY_FILE: &str = "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391";
/// SHA-256 of an empty file. Empty files only match an admitted file under the same name.
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
/// Upper bound on uncompressed bytes hashed across unique candidate blobs in one review.
const MAX_ADMITTED_HASH_BYTES: u64 = 1 << 30;
const LIMIT: usize = 100;
pub(crate) const PER_KIND: usize = 20;
/// The same for files that run or steer by themselves.
const PER_KIND_FIRST: usize = 200;
/// Each commit that brings a link costs two Git processes.
const LINK_COMMITS: usize = 1000;
const LINK_STEPS: usize = 20_000_000;

/// Text that is safe on a screen. A report has no other field for text from a yard, and there are
/// only these ways to make one: a constant of Sandyard, or bytes that go through the escaping.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Shown(String);

impl Shown {
    pub fn new(text: &[u8], max_chars: usize) -> Self {
        Self(escape_untrusted(text, max_chars))
    }

    /// Escaped text without collapsing consecutive spaces (used for machine-readable JSON so
    /// distinct paths such as `x  y.sh` and `x y.sh` do not collide).
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The text in quotes after a word of Sandyard, so that it cannot pass for such a word.
    fn quoted(before: &'static str, text: &[u8]) -> Self {
        Self(format!("{before}\"{}\"", escape_untrusted(text, 240)))
    }

    /// For text already escaped by the handover or by the job that made a test copy.
    /// Backslashes and quotes stay, and every other letter goes through the escaping here too.
    pub(crate) fn again(text: &str) -> Self {
        let parts = text.split_inclusive(['\\', '"']).map(|part| {
            let end = part.len() - usize::from(part.ends_with(['\\', '"']));
            escape_untrusted(&part.as_bytes()[..end], usize::MAX) + &part[end..]
        });
        Self(parts.collect())
    }
}

impl From<&'static str> for Shown {
    fn from(own: &'static str) -> Self {
        Self(own.into())
    }
}

/// A name of a yard or a repository for a person: in quotes, and each run of spaces cut, as `diff` shows it.
pub(crate) fn quoted_name(name: &[u8], max_chars: usize) -> String {
    format!("\"{}\"", Shown::new(name, max_chars))
}

/// What Git has said about a copy, for a person. It can name files of the agent, so each run of spaces is cut.
pub(crate) fn said_by_git(stderr: &[u8], max_chars: usize) -> String {
    Shown::new(stderr.trim_ascii(), max_chars).to_string()
}

/// Several spaces become the first one, and a mark that no name can produce says how many were
/// left out. Otherwise the agent could fill the line of a terminal with them, and its next word
/// would look like a line of Sandyard. Tabs stay `\t` and never join a run of spaces. Without the
/// count, two names that differ only by a second space would look the same, and a name that holds
/// `...` itself would look like a dropped run.
impl fmt::Display for Shown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut letters = self.0.chars().peekable();
        while let Some(letter) = letters.next() {
            if letter == '\\' {
                f.write_char('\\')?;
                if let Some(escaped) = letters.next() {
                    f.write_char(escaped)?;
                }
                continue;
            }
            f.write_char(letter)?;
            if letter == ' ' {
                let mut dropped = 0usize;
                while letters.peek() == Some(&' ') {
                    letters.next();
                    dropped += 1;
                }
                if dropped > 0 {
                    write!(f, "\\…({dropped} more spaces)")?;
                }
            }
        }
        Ok(())
    }
}

fn label(kind: RiskCategory) -> &'static str {
    match kind {
        GitHook => "Git hooks can run when you commit",
        HookInstaller => "Installers and package settings can run commands or set up hooks",
        EditorTask => "Editor and shell tasks can run when you open a project",
        AgentSetting => "Instructions and settings can steer an agent",
        GitConfiguration => "Git settings can affect checkout and submodules",
        Executable => "Executable files can run as programs",
        BuildScript => "Build scripts can run during builds or automation",
        ExternalSymlink => "Links can leave the project, enter .git or have no clear end",
        DependencyFolder => "Dependency folders can supply code to the project",
    }
}

const OMP_PYTHON: &str = ".venv/bin/python";
const OMP_FOLDERS: [&str; 2] = [".venv", ".venv/bin"];
const OMP_LINK: &str = "OMP can start a program through this link";

/// Project-relative files that a preset can use on its own at startup. These are exact
/// paths, unlike the broader rules below. Both `diff` and `land` use this list, also for a link
/// in the place of a folder in such a path.
const AGENT_START_FILES: &[(&str, RiskCategory, &str)] = &[
    (
        "AGENTS.md",
        AgentSetting,
        "Agents can read this as instructions",
    ),
    (
        "CLAUDE.md",
        AgentSetting,
        "Claude can read this as instructions",
    ),
    (
        "CLAUDE.local.md",
        AgentSetting,
        "Claude can read this as instructions",
    ),
    (OMP_PYTHON, Executable, "OMP can start this program"),
];

/// Always name a link above the program, even when it points outside the project.
/// Also name changes behind links already present in the reviewed tree.
pub(crate) fn agent_start_risk(
    path: &[u8],
    link: bool,
    through_omp: &BTreeSet<Vec<u8>>,
) -> Option<(RiskCategory, &'static str)> {
    if link && OMP_FOLDERS.iter().any(|dir| dir.as_bytes() == path) {
        return Some((Executable, OMP_LINK));
    }
    AGENT_START_FILES
        .iter()
        .find(|(name, _, _)| name.as_bytes() == path)
        .map(|&(_, category, detail)| (category, detail))
        .or_else(|| {
            let detail = if link {
                OMP_LINK
            } else {
                "OMP can start this program through .venv/bin/python"
            };
            through_omp.contains(path).then_some((Executable, detail))
        })
}

/// Look only in the checked receiving repository. In the usual case no link on
/// the way to Python needs resolving, so leave the rest of the tree unread.
pub(crate) fn linked_omp_files(repo: &Path, tip: &str) -> SandyardResult<BTreeSet<Vec<u8>>> {
    let list = SafeGit::own(repo)
        .args(["ls-tree", "-z", "--full-tree", tip, "--"])
        .args(OMP_FOLDERS)
        .args([OMP_PYTHON])
        .read()?;
    let mut paths = BTreeSet::new();
    for entry in list
        .split(|&b| b == 0)
        .filter(|e| e.starts_with(b"120000 "))
    {
        let path = entry
            .splitn(2, |&b| b == b'\t')
            .nth(1)
            .ok_or_else(|| failed("Malformed Git tree"))?;
        if path != OMP_PYTHON.as_bytes() && !OMP_FOLDERS.iter().any(|dir| dir.as_bytes() == path) {
            continue;
        }
        let tree = Tree::read(repo, tip, &mut BTreeMap::new())?;
        let parts = OMP_PYTHON.as_bytes().rsplit(|&b| b == b'/').collect();
        tree.walk(Vec::new(), parts, &mut 0, |path| {
            paths.insert(path.to_vec());
        });
        break;
    }
    Ok(paths)
}

// A rule stands for the last parts of a path, or of a folder in it, and a `*` for any letters at one
// end. The number is the danger: 0 runs or steers by itself, 1 does not, 2 is a manifest. Any other
// file in a folder of the table has 1, but 0 in a folder of an agent, which loads rules, commands and
// skills from there. Manifests always count: their scripts can be removed, duplicated, or hidden
// behind JSON escapes.
const RULES: &[(RiskCategory, u8, &str)] = &[
    (
        GitHook,
        0,
        ".githooks .husky githooks .git-hooks .git/hooks .husky/pre-* .husky/post-* .husky/*-msg .githooks/pre-* .githooks/post-* .githooks/*-msg githooks/pre-* githooks/post-* githooks/*-msg .git-hooks/pre-* .git-hooks/post-* .git-hooks/*-msg",
    ),
    (
        HookInstaller,
        0,
        ".huskyrc* lefthook lefthook.* .lefthook.* .pre-commit-config.yaml .pre-commit-config.yml .simple-git-hooks.json .lintstagedrc* lint-staged.config.* .npmrc .yarnrc .yarnrc.yml .pnpmfile.* bunfig.toml .lefthook .lefthook/*/* lefthook-local.* .lefthook-local.* .overcommit.yml prek.toml pnpm-workspace.yaml .pnp.* .yarn/releases .yarn/releases/* .yarn/plugins .yarn/plugins/*",
    ),
    (HookInstaller, 2, "package.json"),
    (
        AgentSetting,
        0,
        ".sandyard.toml .omp .agent mcp.json .agents .claude .codex .cursor .gemini .grok .kiro .opencode .windsurf .continue .roo .clinerules .mcp.json agents.md agents.override.md claude.md claude.local.md gemini.md qwen.md .cursorrules .windsurfrules copilot-instructions.md .github/instructions .github/hooks *.instructions.md opencode.json opencode.jsonc .roorules* .aider.conf.yml .qwen .junie .amazonq .goosehints .rules .github/prompts .github/agents .github/skills *.prompt.md *.agent.md",
    ),
    (
        EditorTask,
        0,
        ".vscode .idea .zed .direnv .config/direnv .config/mise .mise .devcontainer .vscode/tasks.json .vscode/settings.json .vscode/launch.json .vscode/mcp.json .idea/workspace.xml .idea/runconfigurations/* .zed/tasks.json .zed/settings.json .config/direnv/direnvrc .config/mise/config.toml .mise/config.toml .envrc .mise.toml mise.toml pixi.toml .mise.local.toml mise.local.toml .tool-versions .devcontainer.json devcontainer.json .nvim.lua .nvimrc .exrc .dir-locals.el *.code-workspace .helix .helix/* .lazy.lua .vimrc .gdbinit .lldbinit *.run.xml devbox.json .gitpod.yml",
    ),
    (
        BuildScript,
        0,
        "makefile gnumakefile build.rs .cargo/config .cargo/config.toml setup.py conftest.py noxfile.py tox.ini cmakelists.txt *.gradle *.gradle.kts justfile .justfile rakefile gemfile dockerfile compose.yaml compose.yml docker-compose.yaml docker-compose.yml flake.nix .gitlab-ci.yml jenkinsfile .circleci/config.yml .travis.yml azure-pipelines.yml bitbucket-pipelines.yml .drone.yml .github/workflows .github/workflows/* .github/actions .github/actions/*/action.yml .github/actions/*/action.yaml",
    ),
    (
        BuildScript,
        0,
        ".forgejo/workflows .forgejo/workflows/* .gitea/workflows .gitea/workflows/* .woodpecker .woodpecker/* .woodpecker.yml .woodpecker.yaml .buildkite .buildkite/* .circleci .cirrus.yml appveyor.yml .appveyor.yml azure-pipelines.yaml .drone.yaml",
    ),
    (
        BuildScript,
        0,
        ".mvn .mvn/* .mvn/wrapper/* gradle.properties gradle-wrapper.jar buildsrc build.xml *.sbt project/build.properties rust-toolchain rust-toolchain.toml .bazelrc .bazeliskrc .bazelversion module.bazel workspace.bazel build.bazel *.bzl tools/bazel directory.build.props directory.build.targets nuget.config",
    ),
    (
        BuildScript,
        0,
        "*.config.js *.config.cjs *.config.mjs *.config.ts *.config.mts *.config.cts .eslintrc* .prettierrc* .babelrc* .mocharc* gulpfile.* gruntfile.* pytest.ini sitecustomize.py gems.rb *.rake podfile fastfile mix.exs package.swift build.zig magefile.go configure configure.ac *.cmake cmakepresets.json meson.build conanfile.py sconstruct wscript taskfile.yml taskfile.yaml containerfile dockerfile.* *.dockerfile docker-compose.* compose.override.yaml compose.override.yml tiltfile vagrantfile shell.nix default.nix devenv.nix",
    ),
    (BuildScript, 1, "*.mk *.gemspec"),
    (
        BuildScript,
        2,
        "cargo.toml pyproject.toml composer.json gradle-wrapper.properties pom.xml setup.cfg pipfile *requirements.txt go.mod go.work deno.json deno.jsonc *.csproj *.fsproj *.vbproj dotnet-tools.json global.json",
    ),
    (
        GitConfiguration,
        0,
        ".gitattributes .gitmodules .gitconfig .lfsconfig .git/info .git/config .git/config.worktree .git/commondir",
    ),
    (
        DependencyFolder,
        1,
        "node_modules vendor .venv venv bower_components .pixi",
    ),
];

// Names an agent loads or runs by itself, so they come first inside their kind and keep a name
// when an agent folder holds more files than the report can show.
const MAIN_FILES: [&str; 12] = [
    "claude.md",
    "claude.local.md",
    "agents.md",
    "agents.override.md",
    "gemini.md",
    "qwen.md",
    "settings.json",
    "settings.local.json",
    "config.toml",
    "hooks.json",
    ".mcp.json",
    "mcp.json",
];

/// The rules of [`RULES`], each split once into its parts from the end.
type SplitRules = Vec<(RiskCategory, u8, Vec<Vec<&'static str>>)>;

fn split_rules() -> &'static SplitRules {
    static SPLIT: OnceLock<SplitRules> = OnceLock::new();
    SPLIT.get_or_init(|| {
        let split = |rules: &'static str| rules.split(' ').map(|r| r.rsplit('/').collect());
        let rules = RULES
            .iter()
            .map(|&(category, danger, rules)| (category, danger, split(rules).collect()));
        rules.collect()
    })
}

fn matches(rule: &[&str], path: &[String]) -> bool {
    let part =
        |(&rule, name): (&&str, &String)| match (rule.strip_prefix('*'), rule.strip_suffix('*')) {
            (Some(end), _) => name.ends_with(end),
            (_, Some(start)) => name.starts_with(start),
            _ => name == rule,
        };
    rule.len() <= path.len() && rule.iter().zip(path.iter().rev()).all(part)
}

fn rule_parts(raw: &[u8]) -> Vec<String> {
    raw.split(|&b| b == b'/')
        .map(|part| String::from_utf8_lossy(part).to_ascii_lowercase())
        .collect()
}

/// The build rules of `diff`, including manifests. The manifest that can install
/// hooks is listed under HookInstaller. A rule can match a parent folder too.
pub(crate) fn build_file(raw: &[u8]) -> bool {
    let parts = rule_parts(raw);
    split_rules().iter().any(|&(category, danger, ref rules)| {
        matches!((category, danger), (BuildScript, _) | (HookInstaller, 2))
            && (1..=parts.len()).any(|end| rules.iter().any(|rule| matches(rule, &parts[..end])))
    })
}

fn failed(e: impl fmt::Display) -> Refusal {
    Refusal::new(RefusalKind::GitFailed, e.to_string())
}

fn broken(e: io::Error) -> Refusal {
    Refusal::new(
        RefusalKind::OutputFailed,
        format!("The output broke before everything was shown: {e}. Nothing counts as reviewed."),
    )
    .with_hint(format!(
        "Run `{}` again, and let it write to the end.",
        here("sandyard diff")
    ))
}

fn show(out: &mut impl Write, text: &str) -> SandyardResult<()> {
    let written = out.write_all(text.as_bytes()).and_then(|()| out.flush());
    written.map_err(broken)
}

fn count(n: usize, one: &'static str) -> String {
    format!("{n} {one}{}", if n == 1 { "" } else { "s" })
}

fn id(text: &[u8]) -> SandyardResult<String> {
    if text.len() != 40 || !text.iter().all(u8::is_ascii_hexdigit) {
        return Err(failed("Expected full commit IDs"));
    }
    String::from_utf8(text.into()).map_err(failed)
}

#[derive(Default)]
struct History {
    commits: BTreeSet<usize>,
    danger: u8,
    details: BTreeSet<Shown>,
    dependencies: BTreeSet<Shown>,
}

#[derive(Default)]
struct FileHistory {
    commit: usize,
    parents: usize,
    changed: bool,
}

#[derive(Default)]
struct AdmittedHistory {
    commits: BTreeSet<usize>,
    same_as: BTreeSet<Shown>,
    by_path: bool,
}

#[derive(Default)]
struct Changes {
    files: BTreeMap<Shown, FileHistory>,
    through_omp: BTreeSet<Vec<u8>>,
    /// The paths of the links that each commit adds or changes.
    links: BTreeMap<usize, BTreeSet<Vec<u8>>>,
    risks: BTreeMap<(RiskCategory, Shown), History>,
    admitted: BTreeMap<Shown, AdmittedHistory>,
    /// Admitted files that a merge takes from one of its parents, which can be an old commit of the
    /// owner. They count only when no commit adds or changes them.
    admitted_merged: BTreeMap<Shown, AdmittedHistory>,
    /// Unique blob OIDs of non-path-matched added/changed files, when admitted hashes exist, with the
    /// whole name when only a merge takes the file from a parent.
    admitted_candidates: BTreeMap<String, Vec<Candidate>>,
}

/// A path, its commit, and its whole name when only a merge takes the file from a parent.
type Candidate = (Shown, usize, Option<Vec<u8>>);

impl Changes {
    fn flag(
        &mut self,
        category: RiskCategory,
        path: &Shown,
        commit: Option<usize>,
        danger: u8,
        details: impl IntoIterator<Item = impl Into<Shown>>,
    ) -> &mut History {
        let history = self
            .risks
            .entry((category, path.clone()))
            .or_insert(History {
                danger,
                ..History::default()
            });
        // Several parents or files can contribute to one entry in this commit.
        history.commits.extend(commit);
        history.danger = history.danger.min(danger);
        history.details.extend(details.into_iter().map(Into::into));
        history
    }

    fn inspect(
        &mut self,
        commit: usize,
        parents: usize,
        header: &[u8],
        raw: &[u8],
        admitted_by_path: &HashSet<&str>,
        has_admitted_hashes: bool,
    ) -> SandyardResult<()> {
        let fields: Vec<_> = header.split(|&b| b == b' ').collect();
        let [old, new, _, new_oid, status] = fields[..] else {
            return Err(failed("Malformed raw Git change"));
        };
        let path = Shown::new(raw, usize::MAX);
        // A merge that keeps the file of one parent has not changed it.
        let file = self.files.entry(path.clone()).or_default();
        if file.commit != commit {
            (file.commit, file.parents) = (commit, 0);
        }
        file.parents += 1;
        let changed_here = file.parents == parents.max(1);
        file.changed |= changed_here;

        if new != b"000000" && (!admitted_by_path.is_empty() || has_admitted_hashes) {
            if std::str::from_utf8(raw).is_ok_and(|name| admitted_by_path.contains(name)) {
                let admitted = match changed_here {
                    true => &mut self.admitted,
                    false => &mut self.admitted_merged,
                };
                let entry = admitted.entry(path.clone()).or_default();
                entry.commits.insert(commit);
                entry.by_path = true;
            } else if has_admitted_hashes && new != b"160000" && new_oid != EMPTY_FILE.as_bytes() {
                self.admitted_candidates
                    .entry(id(new_oid)?)
                    .or_default()
                    .push((path.clone(), commit, (!changed_here).then(|| raw.to_vec())));
            }
        }

        let removed = (status == b"D").then_some("removed");
        if new != b"000000"
            && let Some((category, detail)) =
                agent_start_risk(raw, new == b"120000", &self.through_omp)
        {
            self.flag(category, &path, Some(commit), 0, [detail]);
        }
        let mode = match (old, new) {
            (b"100755", b"100755") => Some("executable, changed"),
            (_, b"100755") => Some("became executable"),
            (b"100755", _) => Some("was executable"),
            _ => None,
        };
        if mode.is_some() {
            let details = [mode, removed].into_iter().flatten();
            self.flag(Executable, &path, Some(commit), 1, details);
        }
        if new == b"120000" {
            self.links.entry(commit).or_default().insert(raw.into());
        }
        let parts = rule_parts(raw);
        for (category, danger, rules) in split_rules() {
            let (category, danger) = (*category, *danger);
            let mut length = 0;
            for (n, part) in raw.split(|&b| b == b'/').enumerate() {
                length += part.len() + usize::from(n > 0);
                if !rules.iter().any(|rule| matches(rule, &parts[..=n])) {
                    continue;
                }
                let itself = n + 1 == parts.len();
                if category != DependencyFolder {
                    let known = itself || category == AgentSetting;
                    let danger = if known { danger } else { 1 };
                    self.flag(category, &path, Some(commit), danger, removed);
                    continue;
                }
                let whole = Shown::new(&raw[..length], usize::MAX);
                let details = [
                    removed.map(|_| "includes removed files"),
                    itself.then_some("a file or a link with the name of such a folder"),
                ];
                let details = details.into_iter().flatten();
                let history = self.flag(category, &whole, Some(commit), danger, details);
                history.dependencies.insert(path.clone());
            }
        }
        Ok(())
    }

    /// Hashes unique candidate blobs up to the admission size limit and flags any whose SHA-256
    /// matches an admitted file under another name.
    fn match_admitted_contents(
        &mut self,
        repo: &Path,
        base: &str,
        admitted_hashes: &HashMap<String, BTreeSet<Shown>>,
    ) -> SandyardResult<()> {
        let mut candidates = std::mem::take(&mut self.admitted_candidates);
        if candidates.is_empty() || admitted_hashes.is_empty() {
            return Ok(());
        }
        // A merge with the base takes the owner's own files, which the owner has already.
        let merged: BTreeSet<&[u8]> = (candidates.values().flatten())
            .filter_map(|(_, _, raw)| raw.as_deref())
            .collect();
        if !merged.is_empty() {
            let in_base = blobs_in_base(repo, base, &merged.into_iter().collect::<Vec<_>>())?;
            for (oid, occurrences) in &mut candidates {
                occurrences.retain(|(_, _, raw)| {
                    raw.as_ref()
                        .is_none_or(|raw| !in_base.contains(&(raw.clone(), oid.clone())))
                });
            }
            candidates.retain(|_, occurrences| !occurrences.is_empty());
            if candidates.is_empty() {
                return Ok(());
            }
        }
        let oids: Vec<&String> = candidates.keys().collect();
        let size_input: Vec<u8> = oids
            .iter()
            .flat_map(|oid| format!("{oid}\n").into_bytes())
            .collect();
        let mut selected: Vec<(&String, u64)> = Vec::new();
        let mut total_bytes: u64 = 0;
        SafeGit::own(repo)
            .args(["cat-file", "--batch-check=%(objectsize)"])
            .input(Input::Bytes(size_input))
            .stream(|r| {
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                for &oid in &oids {
                    line.clear();
                    if (&mut reader)
                        .take(1024)
                        .read_line(&mut line)
                        .map_err(failed)?
                        == 0
                    {
                        return Err(failed("Incomplete Git object size answer"));
                    }
                    let size: u64 = line
                        .trim_end()
                        .parse()
                        .map_err(|_| failed("Malformed Git object size answer"))?;
                    if (1..=crate::admit::LIMIT).contains(&size) {
                        total_bytes = total_bytes.saturating_add(size);
                        if total_bytes > MAX_ADMITTED_HASH_BYTES {
                            return Err(failed(
                                "These commits change too much data to compare all files with admitted files.",
                            )
                            .with_hint(
                                "Ask the agent to leave large files out of its commits.",
                            ));
                        }
                        selected.push((oid, size));
                    }
                }
                Ok(())
            })?;
        if selected.is_empty() {
            return Ok(());
        }
        let batch_input: Vec<u8> = selected
            .iter()
            .flat_map(|(oid, _)| format!("{oid}\n").into_bytes())
            .collect();
        let mut matched: Vec<(&String, &BTreeSet<Shown>)> = Vec::new();
        SafeGit::own(repo)
            .args(["cat-file", "--batch=%(objectsize)"])
            .input(Input::Bytes(batch_input))
            .stream(|r| {
                let mut reader = BufReader::new(r);
                let mut header = String::new();
                let mut buf = [0u8; 65536];
                for &(oid, expected_size) in &selected {
                    header.clear();
                    if (&mut reader)
                        .take(1024)
                        .read_line(&mut header)
                        .map_err(failed)?
                        == 0
                    {
                        return Err(failed("Incomplete Git object answer"));
                    }
                    let size: u64 = header
                        .trim_end()
                        .parse()
                        .map_err(|_| failed("Malformed Git object answer"))?;
                    if size != expected_size {
                        return Err(failed("Unexpected Git object size"));
                    }
                    let mut hasher = Sha256::new();
                    let mut remaining = size;
                    while remaining > 0 {
                        let want = remaining.min(buf.len() as u64) as usize;
                        let n = reader.read(&mut buf[..want]).map_err(failed)?;
                        if n == 0 {
                            return Err(failed("Truncated Git object"));
                        }
                        hasher.update(&buf[..n]);
                        remaining -= n as u64;
                    }
                    let mut end = [0u8; 1];
                    reader.read_exact(&mut end).map_err(failed)?;
                    if end[0] != b'\n' {
                        return Err(failed("Malformed Git object end"));
                    }
                    let digest = format!("{:x}", hasher.finalize());
                    if let Some(names) = admitted_hashes.get(&digest) {
                        matched.push((oid, names));
                    }
                }
                Ok(())
            })?;
        for (oid, names) in matched {
            if let Some(occurrences) = candidates.get(oid) {
                for (path, commit, merged) in occurrences {
                    let admitted = match merged {
                        None => &mut self.admitted,
                        Some(_) => &mut self.admitted_merged,
                    };
                    let entry = admitted.entry(path.clone()).or_default();
                    entry.commits.insert(*commit);
                    entry.same_as.extend(names.iter().cloned());
                }
            }
        }
        Ok(())
    }

    /// Names each link with a bad end, unless the base has it with the same target and end: in the
    /// tree of every commit that adds or changes it, and in the last tree, which the owner gets, also
    /// when no commit has touched the link itself.
    fn follow(
        &mut self,
        repo: &Path,
        report: &HandoverSummary,
        commits: &[CommitSummary],
    ) -> SandyardResult<()> {
        let links = std::mem::take(&mut self.links);
        let too_many = || {
            failed("These commits have too many links to follow them all.")
                .with_hint("Ask the agent to use fewer links, and to change them in fewer commits.")
        };
        if links.len() > LINK_COMMITS {
            return Err(too_many());
        }
        let (mut targets, mut steps) = (BTreeMap::new(), 0);
        let mut before = BTreeMap::new();
        let mut trees = vec![(None, &report.base_commit)];
        trees.extend(links.keys().map(|n| (Some(*n), &commits[*n].oid)));
        trees.push((None, &report.head_commit));
        for (place, (n, commit)) in trees.into_iter().enumerate() {
            let tree = Tree::read(repo, commit, &mut targets)?;
            for (path, target) in &tree.0 {
                let Some(target) = target else { continue };
                if n.is_some_and(|n| !links[&n].contains(path)) {
                    continue;
                }
                let end = tree.end(path, &mut steps);
                if steps > LINK_STEPS {
                    return Err(too_many());
                }
                if place == 0 {
                    before.insert(path.clone(), (target.clone(), end));
                } else if end != (End::Inside, false)
                    && before
                        .get(path)
                        .is_none_or(|b| (&b.0, &b.1) != (target, &end))
                {
                    let danger = u8::from(matches!(end.0, End::Inside | End::Circle));
                    let end = match end {
                        (End::Inside, _) => "ends at nothing that the commit has".into(),
                        (End::Outside(place), false) => {
                            Shown::quoted("ends outside the project at ", &place)
                        }
                        (End::Outside(place), true) => Shown::quoted(
                            "would end, when a missing folder is there, outside the project at ",
                            &place,
                        ),
                        (End::Git, _) => "goes into .git".into(),
                        (End::Circle, _) => "goes in a circle or through too many links".into(),
                    };
                    let path = Shown::new(path, usize::MAX);
                    // It ends elsewhere than in the base. So a merge did not only touch it.
                    if let (None, Some(file)) = (n, self.files.get_mut(&path)) {
                        file.changed = true;
                    }
                    let details = [Shown::quoted("to ", target), end];
                    self.flag(ExternalSymlink, &path, n, danger, details);
                }
            }
        }
        Ok(())
    }
}

/// Where a link ends. A flag beside it says that a part of the way is missing in the commit.
#[derive(PartialEq, Eq)]
enum End {
    Inside,
    Outside(Vec<u8>),
    Git,
    Circle,
}

/// All files of one commit, and the target when the file is a link.
struct Tree(BTreeMap<Vec<u8>, Option<Vec<u8>>>);

impl Tree {
    /// `targets` remembers what Git has already read, by the number of the object.
    fn read(
        repo: &Path,
        commit: &str,
        targets: &mut BTreeMap<String, Vec<u8>>,
    ) -> SandyardResult<Self> {
        let list = SafeGit::own(repo).args(["ls-tree", "-r", "-z", "--full-tree", commit]);
        let list = list.read()?;
        let mut files = vec![];
        for entry in list.split(|&b| b == 0).filter(|e| !e.is_empty()) {
            let tab = entry.iter().position(|&b| b == b'\t');
            let (about, path) = entry.split_at(tab.ok_or_else(|| failed("Malformed Git tree"))?);
            let link = about.strip_prefix(b"120000 blob ").map(id).transpose()?;
            files.push((path[1..].to_vec(), link));
        }
        let new: BTreeSet<_> = (files.iter().filter_map(|(_, link)| link.clone()))
            .filter(|link| !targets.contains_key(link))
            .collect();
        if !new.is_empty() {
            let input = new.iter().flat_map(|link| format!("{link}\0").into_bytes());
            SafeGit::own(repo)
                .args(["cat-file", "--batch", "-Z", "--buffer"])
                .input(Input::Bytes(input.collect()))
                .stream(|r| {
                    let mut answers = BufReader::new(r);
                    for link in new {
                        targets.insert(link, target(&mut answers)?);
                    }
                    Ok(())
                })?;
        }
        let files = files.into_iter();
        Ok(Self(
            files
                .map(|(path, link)| (path, link.map(|l| targets[&l].clone())))
                .collect(),
        ))
    }

    fn is_folder(&self, path: &[u8]) -> bool {
        let start = [path, b"/"].concat();
        let mut inside = self.0.range(start.clone()..);
        path.is_empty()
            || inside
                .next()
                .is_some_and(|(file, _)| file.starts_with(&start))
    }

    fn end(&self, link: &[u8], steps: &mut usize) -> (End, bool) {
        let mut parts = link.rsplitn(2, |&b| b == b'/');
        let name = parts.next().unwrap_or_default();
        let parent = parts.next().unwrap_or_default();
        self.walk(parent.to_vec(), vec![name], steps, |_| {})
    }

    /// Walks part by part, naming each link and the final file. Behind a part that the commit
    /// does not have, the words alone count: the part can appear later, and `cache/../..` still
    /// goes up. They also count in `.git`, which is in no commit, but in every checkout.
    fn walk<'a>(
        &'a self,
        mut at: Vec<u8>,
        mut rest: Vec<&'a [u8]>,
        steps: &mut usize,
        mut visit: impl FnMut(&[u8]),
    ) -> (End, bool) {
        let up = |at: &mut Vec<u8>| at.truncate(at.iter().rposition(|&b| b == b'/').unwrap_or(0));
        let (mut links, mut missing, mut git) = (0, false, false);
        let there = |at: &[u8]| at == b".git" || at.starts_with(b".git/") || self.is_folder(at);
        while let Some(part) = rest.pop() {
            *steps += 1 + at.len() / 64;
            if matches!(part, b"" | b"." | b"..") {
                missing = missing || !there(&at);
                if part == b".." && at.is_empty() {
                    rest.push(part);
                    rest.reverse();
                    return (End::Outside(rest.join(&b'/')), missing);
                }
                if part == b".." {
                    up(&mut at);
                }
                continue;
            }
            git = git || part.eq_ignore_ascii_case(b".git");
            if !at.is_empty() {
                at.push(b'/');
            }
            at.extend(part);
            match self.0.get(&at) {
                Some(Some(target)) => {
                    visit(&at);
                    links += 1;
                    // Each part of a target is work, also when the walk ends before it.
                    *steps += target.len();
                    // Linux gives up at the same number.
                    if links > 40 {
                        return (End::Circle, missing);
                    }
                    if target.starts_with(b"/") {
                        rest.push(target);
                        rest.reverse();
                        return (End::Outside(rest.join(&b'/')), missing);
                    }
                    // The system cannot make a link like this.
                    missing = missing || target.is_empty() || target.len() > MAX_TARGET;
                    up(&mut at);
                    rest.extend(target.rsplit(|&b| b == b'/'));
                }
                Some(None) if rest.is_empty() => visit(&at),
                Some(None) => (),
                None => missing = missing || !there(&at),
            }
        }
        (if git { End::Git } else { End::Inside }, missing)
    }
}

/// The longest target of a link on Linux.
const MAX_TARGET: usize = 4095;

/// Reads one object, and keeps one byte more than a link can have. The system ends a target at a
/// zero byte, so the rest behind it does not count.
fn target(answers: &mut impl BufRead) -> SandyardResult<Vec<u8>> {
    let head = record(answers, false)?.unwrap_or_default();
    let size = head.rsplit(|&b| b == b' ').next().unwrap_or_default();
    let size = std::str::from_utf8(size).ok().and_then(|s| s.parse().ok());
    let size: u64 = size.ok_or_else(|| failed("Malformed Git answer"))?;
    let mut text = vec![];
    let mut all = answers.take(size + 1);
    let mut first = (&mut all).take(size.min(MAX_TARGET as u64 + 1));
    first.read_to_end(&mut text).map_err(failed)?;
    io::copy(&mut all, &mut io::sink()).map_err(failed)?;
    text.truncate(text.iter().position(|&b| b == 0).unwrap_or(text.len()));
    Ok(text)
}

/// Text up to a zero byte. Above 1 MiB it is refused, or `shorten` drops the rest.
fn record(input: &mut impl BufRead, shorten: bool) -> SandyardResult<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    let mut start = input.take(1 << 20);
    if start.read_until(0, &mut bytes).map_err(failed)? == 0 {
        return Ok(None);
    }
    if bytes.pop_if(|b| *b == 0).is_none() {
        if !shorten || bytes.len() < 1 << 20 {
            return Err(failed("Incomplete Git record or record too large"));
        }
        input.skip_until(0).map_err(failed)?;
    }
    Ok(Some(bytes))
}

/// Reads the history with two records at a time: what `about` asks for, which begins with the number
/// of the commit, and the subject. Or the header of a change, which begins with a colon, and the
/// path. A merge comes once for each parent.
fn read_log(
    repo: &Path,
    about: &str,
    range: &[&str],
    mut each: impl FnMut(&[u8], &[u8]) -> SandyardResult<()>,
) -> SandyardResult<()> {
    SafeGit::own(repo)
        .args(LOG.split(' '))
        .args(["-z", "--raw", "--no-abbrev"])
        .args([format!("--format={about}%x00%s")])
        .args(range)
        .args(["--"])
        .stream(|r| {
            let mut log = BufReader::new(r);
            while let Some(row) = record(&mut log, false)? {
                // The first change of a commit stands on a new line.
                let row = row.strip_prefix(b"\n").unwrap_or(&row);
                // Only a subject can be shortened, because a name must stay whole.
                let next = record(&mut log, !row.starts_with(b":"))?;
                let next = next.ok_or_else(|| failed("Incomplete Git record"))?;
                each(row.trim_ascii_end(), &next)?;
            }
            Ok(())
        })
}

/// Returns the admitted paths that already exist as non-directory entries in `base`.
fn admitted_in_base(
    repo: &Path,
    base: &str,
    admitted: &BTreeMap<String, Vec<String>>,
) -> SandyardResult<HashSet<String>> {
    let names: Vec<&str> = admitted
        .keys()
        .map(String::as_str)
        .filter(|name| !name.is_empty())
        .collect();
    if names.is_empty() {
        return Ok(HashSet::new());
    }
    let mut in_base = HashSet::new();
    let mut start = 0;
    while start < names.len() {
        let mut end = start;
        let mut bytes = 0usize;
        while end < names.len() && (end == start || bytes + names[end].len() < 512 << 10) {
            bytes += names[end].len() + 1;
            end += 1;
        }
        SafeGit::own(repo)
            .args([
                "--literal-pathspecs",
                "ls-tree",
                "-z",
                "--full-tree",
                base,
                "--",
            ])
            .args(&names[start..end])
            .stream(|r| {
                let mut reader = BufReader::new(r);
                while let Some(entry) = record(&mut reader, false)? {
                    if entry.starts_with(b"040000 ") {
                        continue;
                    }
                    let tab = entry
                        .iter()
                        .position(|&b| b == b'\t')
                        .ok_or_else(|| failed("Malformed Git tree"))?;
                    if let Ok(name) = std::str::from_utf8(&entry[tab + 1..])
                        && admitted.contains_key(name)
                    {
                        in_base.insert(name.to_owned());
                    }
                }
                Ok(())
            })?;
        start = end;
    }
    Ok(in_base)
}

/// Returns the names and blob OIDs that `base` has for the given names.
fn blobs_in_base(
    repo: &Path,
    base: &str,
    names: &[&[u8]],
) -> SandyardResult<HashSet<(Vec<u8>, String)>> {
    let mut in_base = HashSet::new();
    let mut start = 0;
    while start < names.len() {
        let mut end = start;
        let mut bytes = 0usize;
        while end < names.len() && (end == start || bytes + names[end].len() < 512 << 10) {
            bytes += names[end].len() + 1;
            end += 1;
        }
        SafeGit::own(repo)
            .args([
                "--literal-pathspecs",
                "ls-tree",
                "-z",
                "--full-tree",
                base,
                "--",
            ])
            .args(names[start..end].iter().map(|name| OsStr::from_bytes(name)))
            .stream(|r| {
                let mut reader = BufReader::new(r);
                while let Some(entry) = record(&mut reader, false)? {
                    let tab = entry
                        .iter()
                        .position(|&b| b == b'\t')
                        .ok_or_else(|| failed("Malformed Git tree"))?;
                    let Some(oid) = entry[..tab].rsplit(|&b| b == b' ').next() else {
                        continue;
                    };
                    in_base.insert((entry[tab + 1..].to_vec(), id(oid)?));
                }
                Ok(())
            })?;
        start = end;
    }
    Ok(in_base)
}

/// Inspect every parent, including the empty tree for an unrelated root.
pub fn build_review_report(
    handover: &HandoverSummary,
    branch: &str,
) -> SandyardResult<ReviewReport> {
    // Without the yard's current record, err on the side of warning by name.
    build_with_current(handover, branch, &handover.admitted)
}

fn build_with_current(
    handover: &HandoverSummary,
    branch: &str,
    current: &BTreeMap<String, Vec<String>>,
) -> SandyardResult<ReviewReport> {
    let repo = &handover.review_repo_dir;
    let [base, head] = [&handover.base_commit, &handover.head_commit];
    let range = format!("{}..{}", id(base.as_bytes())?, id(head.as_bytes())?);
    let in_base = if base != head && !current.is_empty() {
        admitted_in_base(repo, base, current)?
    } else {
        HashSet::new()
    };
    let admitted_by_path: HashSet<&str> = current
        .keys()
        .map(String::as_str)
        .filter(|name| !in_base.contains(*name))
        .collect();
    let mut admitted_hashes: HashMap<String, BTreeSet<Shown>> = HashMap::new();
    for (name, hashes) in &handover.admitted {
        let shown = Shown::new(name.as_bytes(), usize::MAX);
        for hash in hashes {
            let lower = hash.to_ascii_lowercase();
            if lower != EMPTY_SHA256 {
                admitted_hashes
                    .entry(lower)
                    .or_default()
                    .insert(shown.clone());
            }
        }
    }
    let has_admitted_hashes = !admitted_hashes.is_empty();
    let mut changes = Changes::default();
    if base != head {
        changes.through_omp = linked_omp_files(repo, head)?;
    }
    let mut commits: Vec<CommitSummary> = vec![];
    let mut parents = 0;
    read_log(repo, "%H %P", &[&range], |row, next| {
        if let Some(header) = row.strip_prefix(b":") {
            let commit = commits.len().checked_sub(1);
            let commit = commit.ok_or_else(|| failed("Missing Git commit ID"))?;
            return changes.inspect(
                commit,
                parents,
                header,
                next,
                &admitted_by_path,
                has_admitted_hashes,
            );
        }
        let ids = row.split(|&b| b == b' ').map(id);
        let ids = ids.collect::<SandyardResult<Vec<_>>>()?;
        // A merge comes once for each parent.
        if commits.last().is_none_or(|c| c.oid != ids[0]) {
            parents = ids.len() - 1;
            commits.push(CommitSummary {
                oid: ids[0].clone(),
                subject: Shown::new(next, 200),
            });
        }
        Ok(())
    })?;
    if commits.is_empty() && base != head {
        return Err(Refusal::new(
            RefusalKind::BranchMoved,
            "The reviewed branch has no commits after its base, but it ends at another commit.",
        )
        .with_hint(format!("Run `{}` again.", here("sandyard diff"))));
    }
    if !commits.is_empty() {
        changes.match_admitted_contents(repo, base, &admitted_hashes)?;
        for (path, history) in std::mem::take(&mut changes.admitted_merged) {
            let entry = changes.admitted.entry(path).or_default();
            // The same file that a merge keeps counts once, and another one that it brings too.
            if entry.commits.is_empty() || !history.same_as.is_subset(&entry.same_as) {
                entry.commits.extend(history.commits);
                entry.same_as.extend(history.same_as);
                entry.by_path |= history.by_path;
            }
        }
        changes.follow(repo, handover, &commits)?;
    }
    let Changes {
        mut files,
        risks,
        admitted,
        ..
    } = changes;
    let files_touched = files.len();
    // One parent of a merge can be an old commit that has the same file. The landing changes it.
    let files_changed = landing_files(repo, base, head, |name| {
        if let Some(file) = files.get_mut(&Shown::new(name, usize::MAX)) {
            file.changed = true;
        }
    })?;
    let mut admitted_items: Vec<_> = admitted.into_iter().collect();
    admitted_items.sort_by(|(pa, ha), (pb, hb)| (!ha.by_path, pa).cmp(&(!hb.by_path, pb)));
    let admitted = admitted_items
        .into_iter()
        .map(|(path, history)| AdmittedItem {
            path,
            same_as: if history.by_path {
                Vec::new()
            } else {
                history.same_as.into_iter().collect()
            },
            commit_count: history.commits.len(),
        })
        .collect();
    let changed = |path: &Shown| files.get(path).is_none_or(|f| f.changed);
    let mut risks: Vec<_> = risks.into_iter().collect();
    // What only a merge touches and what then ends as in the base comes last, whatever it is.
    let order = |path: &Shown, history: &History| {
        // For a dependency folder, only the files in it count: an older commit can have a file there.
        let folder = &history.dependencies;
        let first = match folder.is_empty() {
            true => changed(path),
            false => folder.iter().any(&changed),
        };
        if first { history.danger } else { 3 }
    };
    let main = |category: RiskCategory, path: &Shown, history: &History| {
        // Startup programs and links are the only executables that can run on their own.
        if (category == Executable && history.danger == 0)
            || AGENT_START_FILES
                .iter()
                .any(|(name, _, _)| *name == path.as_str())
        {
            return true;
        }
        category == RiskCategory::AgentSetting
            && MAIN_FILES.contains(
                &path
                    .0
                    .rsplit('/')
                    .next()
                    .unwrap_or_default()
                    .to_lowercase()
                    .as_str(),
            )
    };
    risks.sort_by_key(|((category, path), history)| {
        (
            *category,
            order(path, history),
            !main(*category, path, history),
        )
    });
    let risks = (risks.into_iter())
        .map(|((category, path), mut history)| {
            let runs_itself = order(&path, &history) == 0;
            if category == DependencyFolder {
                let files = count(history.dependencies.len(), "file");
                history.details.insert(Shown(files));
            }
            RiskItem {
                category,
                path,
                runs_itself,
                commit_count: history.commits.len(),
                details: history.details.into_iter().collect(),
            }
        })
        .collect();
    Ok(ReviewReport {
        base_commit: base.clone(),
        head_commit: head.clone(),
        branch: Shown::new(branch.as_bytes(), 180),
        admitted,
        taken_back: taken_back(repo, handover, &commits)?,
        commits,
        files_changed,
        files_touched,
        uncommitted_in_yard: handover.uncommitted_count,
        more_uncommitted: handover.more_uncommitted,
        left_behind: (handover.left_behind.iter())
            .map(|(name, n)| (Shown::again(name), *n))
            .collect(),
        other_branch_count: handover.other_branch_count,
        worktrees: handover.worktrees.line().map(|line| Shown::again(&line)),
        left: LeftFiles {
            hidden: handover.left.hidden,
            nested: handover.left.nested,
            unfinished: handover.left.unfinished,
            ignored: handover.left.ignored,
            folders: (handover.left.folders.iter())
                .map(|(name, n)| (Shown::again(name), *n))
                .collect(),
            unknown: handover.left.unknown.as_deref().map(Shown::again),
        },
        risks,
    })
}

/// The owner has taken commits off their branch. Landing the agent's work can bring them back, so
/// every review names such commits, also when the agent has made them again with the same author, time
/// and subject, as a rebase does. And it names each file that another commit of the agent has in the
/// very same version, for example after a squash. A squash after a change of the same file is not
/// found, so the review also says that it does not see everything.
fn taken_back(
    repo: &Path,
    handover: &HandoverSummary,
    commits: &[CommitSummary],
) -> SandyardResult<TakenBack> {
    let mut found = TakenBack::default();
    if handover.given.is_empty() || commits.is_empty() {
        return Ok(found);
    }
    let there = SafeGit::own(repo)
        .args(["cat-file", "--batch-check=%(objecttype)"])
        .input(Input::Bytes((handover.given.join("\n") + "\n").into()))
        .read()?;
    for (commit, kind) in handover.given.iter().zip(there.split(|&b| b == b'\n')) {
        if kind != b"commit" {
            found.deleted.push(commit.clone());
        }
    }
    // Empty files match only under the same name, also when excluding what
    // the owner still has or what another warning has already covered.
    let version = |number: String, path: &[u8]| {
        let name = (number == EMPTY_FILE).then(|| path.to_vec());
        (number, name)
    };
    // Each commit with its author and time, and each version of a file that one of them brings.
    let versions = |tips: &[String]| {
        let (mut all, mut files) = (vec![], vec![]);
        let mut words = vec!["--ignore-missing"];
        words.extend(tips.iter().map(|tip| &**tip));
        words.extend(["--not", &handover.base_commit]);
        read_log(repo, "%H %at %ae %an", &words, |row, next| {
            if let Some(header) = row.strip_prefix(b":") {
                let fields: Vec<_> = header.split(|&b| b == b' ').collect();
                let [_, new, _, number, _] = fields[..] else {
                    return Err(failed("Malformed raw Git change"));
                };
                if !matches!(new, b"000000" | b"160000") {
                    let at = all.len() - 1;
                    files.push((Shown::new(next, usize::MAX), version(id(number)?, next), at));
                }
                return Ok(());
            }
            let number = row.split(|&b| b == b' ').next().unwrap_or_default();
            let commit = CommitSummary {
                oid: id(number)?,
                subject: Shown::new(next, 200),
            };
            all.push((commit, [&row[number.len()..], b"\0", next].concat()));
            Ok(())
        })?;
        SandyardResult::Ok((all, files))
    };
    let (old, old_files) = versions(&handover.given)?;
    // A commit that has landed after all is on the owner's branch again.
    found.is_any = !old.is_empty() || !found.deleted.is_empty();
    let (new, new_files) = versions(std::slice::from_ref(&handover.head_commit))?;
    let made: HashSet<_> = old.iter().map(|(_, made)| made).collect();
    let same = new.iter().filter(|(_, how)| made.contains(how));
    let same: HashSet<_> = same.map(|(commit, _)| &commit.oid).collect();
    let is_same = |commit: &&CommitSummary| same.contains(&commit.oid);
    found.commits = commits.iter().filter(is_same).cloned().collect();
    // What such a commit brings is not named a second time.
    let covered = new_files.iter().filter(|(_, _, at)| is_same(&&new[*at].0));
    let covered: HashSet<_> = covered.map(|(_, number, _)| number).collect();
    // The newest commits come first, so the oldest one with this version stays.
    let mut from: HashMap<_, _> = old_files.iter().map(|(_, n, at)| (n, *at)).collect();
    from.retain(|number, _| !covered.contains(number));
    if from.is_empty() {
        return Ok(found);
    }
    // A version that the owner still has does not come back.
    SafeGit::own(repo)
        .args(["ls-tree", "-r", "-z", &handover.base_commit])
        .stream(|r| {
            let mut tree = BufReader::new(r);
            while let Some(entry) = record(&mut tree, false)? {
                let mut fields = entry.splitn(4, |&b| matches!(b, b' ' | b'\t'));
                let number = id(fields.nth(2).unwrap_or_default())?;
                let path = fields.next().ok_or_else(|| failed("Malformed Git tree"))?;
                from.remove(&version(number, path));
            }
            Ok(())
        })?;
    let mut seen = BTreeSet::new();
    for (path, number, _) in &new_files {
        if let Some(at) = from.get(number)
            && seen.insert(path.clone())
        {
            found.files.push((path.clone(), old[*at].0.clone()));
        }
    }
    Ok(found)
}

/// Kebab-case category identifier for a risk group in `sandyard diff --json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiffRiskCategory {
    GitHook,
    HookInstaller,
    EditorTask,
    AgentSetting,
    GitConfiguration,
    Executable,
    BuildScript,
    ExternalSymlink,
    DependencyFolder,
}

impl From<RiskCategory> for DiffRiskCategory {
    fn from(kind: RiskCategory) -> Self {
        match kind {
            GitHook => Self::GitHook,
            HookInstaller => Self::HookInstaller,
            EditorTask => Self::EditorTask,
            AgentSetting => Self::AgentSetting,
            GitConfiguration => Self::GitConfiguration,
            Executable => Self::Executable,
            BuildScript => Self::BuildScript,
            ExternalSymlink => Self::ExternalSymlink,
            DependencyFolder => Self::DependencyFolder,
        }
    }
}

/// One commit summary in `sandyard diff --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffCommit {
    pub oid: String,
    pub subject: String,
}

/// One risk item inside a category group in `sandyard diff --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffRiskItem {
    pub path: String,
    pub runs_itself: bool,
    pub commit_count: usize,
    pub details: Vec<String>,
}

/// One risk category group in `sandyard diff --json`, matching [`format_review_report`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffRiskGroup {
    pub category: DiffRiskCategory,
    pub label: String,
    pub total: usize,
    pub more_runs_itself: usize,
    pub more_other: usize,
    pub items: Vec<DiffRiskItem>,
}

/// One admitted-file match in `sandyard diff --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffAdmittedItem {
    pub path: String,
    pub same_as: Vec<String>,
    pub commit_count: usize,
}

/// One file from a commit previously removed from the owner's branch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffTakenBackFile {
    pub path: String,
    pub commit: DiffCommit,
}

/// Commits or files previously removed from the owner's branch that would return on `land`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffTakenBack {
    pub is_any: bool,
    pub commits_total: usize,
    pub commits_more: usize,
    pub commits: Vec<DiffCommit>,
    pub files_total: usize,
    pub files_more: usize,
    pub files: Vec<DiffTakenBackFile>,
    pub deleted: Vec<String>,
}

/// One branch, tag, stash, or worktree with commits left behind in the yard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffLeftBehind {
    pub name: String,
    pub commits: u64,
}

/// A folder at the top of the copy, with the number of files in it that Git ignores.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffIgnoredFolder {
    pub name: String,
    pub files: u64,
}

/// Maximum file names listed per yard or branch section in sibling comparison output.
const SIBLING_MAX_NAMES: usize = 20;

/// Stable kebab-case reason why a branch or other yard could not be compared completely.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiffOtherWhy {
    RunsNow,
    NeverLookedAt,
    ChangedSince,
    LandedSince,
    LandingOpen,
    CommitGone,
    PartlyOnBranch,
    #[serde(rename = "partly-on-this-branch")]
    PartlyHere,
    HistoryCut,
    ChangedDuring,
    CutShort,
    WorkElsewhere,
    Unfinished,
    CannotBeRead,
    LandingGone,
    EarlierLanding,
}

impl From<Why> for DiffOtherWhy {
    fn from(why: Why) -> Self {
        match why {
            Why::RunsNow => Self::RunsNow,
            Why::NeverLookedAt => Self::NeverLookedAt,
            Why::ChangedSince => Self::ChangedSince,
            Why::LandedSince => Self::LandedSince,
            Why::LandingOpen => Self::LandingOpen,
            Why::CommitGone => Self::CommitGone,
            Why::PartlyOnBranch => Self::PartlyOnBranch,
            Why::PartlyHere => Self::PartlyHere,
            Why::HistoryCut => Self::HistoryCut,
            Why::ChangedDuring => Self::ChangedDuring,
            Why::CutShort => Self::CutShort,
            Why::WorkElsewhere => Self::WorkElsewhere,
            Why::Unfinished => Self::Unfinished,
            Why::CannotBeRead => Self::CannotBeRead,
            Why::LandingGone => Self::LandingGone,
            Why::EarlierLanding => Self::EarlierLanding,
        }
    }
}

/// One other yard (or copy of a linked worktree) in [`DiffOtherYards`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffOtherYard {
    pub yard: YardId,
    pub worktree: Option<String>,
    pub committed: Vec<String>,
    pub committed_total: usize,
    pub committed_more: usize,
    pub uncommitted: Vec<String>,
    pub uncommitted_total: usize,
    pub uncommitted_more: usize,
    pub landed: Vec<String>,
    pub landed_total: usize,
    pub landed_more: usize,
    pub unknown: Option<DiffOtherWhy>,
}

/// Additive sibling comparison section in `sandyard diff --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffOtherYards {
    /// True only when [`siblings::Comparison::no_other`] returns `Some(NoOther)`.
    pub no_other: bool,
    pub mine_unknown: Option<DiffOtherWhy>,
    pub numbers: Option<OtherYards>,
    pub on_branch: Option<Vec<String>>,
    pub on_branch_total: Option<usize>,
    pub on_branch_more: Option<usize>,
    pub on_branch_unknown: Option<DiffOtherWhy>,
    pub others: Option<Vec<DiffOtherYard>>,
    pub others_unknown: Option<DiffOtherWhy>,
    pub by_programs: Option<Vec<String>>,
    pub by_programs_total: Option<usize>,
    pub by_programs_more: Option<usize>,
}

/// Complete report payload emitted by `sandyard diff --json` (wrapped with `schema_version` by
/// [`crate::json`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffOutput {
    pub yard: YardId,
    pub project: String,
    pub worktree: String,
    pub branch: String,
    pub base_commit: String,
    pub head_commit: String,
    pub reviewed: bool,
    pub files_changed: usize,
    pub files_touched: usize,
    pub commits_total: usize,
    pub commits_more: usize,
    pub commits: Vec<DiffCommit>,
    pub risks_total: usize,
    pub risks: Vec<DiffRiskGroup>,
    pub admitted_total: usize,
    pub admitted_more: usize,
    pub admitted: Vec<DiffAdmittedItem>,
    pub taken_back: DiffTakenBack,
    pub uncommitted_in_yard: usize,
    pub more_uncommitted: bool,
    pub left_behind: Vec<DiffLeftBehind>,
    pub other_branch_count: usize,
    pub left_behind_worktrees: Option<String>,
    pub hidden_in_yard: u64,
    pub nested_in_yard: u64,
    pub unfinished_in_yard: bool,
    pub ignored_in_yard: u64,
    /// Only those with the most files.
    pub ignored_folders: Vec<DiffIgnoredFolder>,
    /// Why Sandyard cannot tell what is not committed. Then the numbers say nothing.
    pub left_unknown: Option<String>,
    /// Sibling comparison for the reviewed commits. Omitted when no commits are reviewed, when
    /// the reviewed commits change no files, or when rendered without a comparison context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other_yards: Option<DiffOtherYards>,
    /// The last test of this commit and base, which is no review. No field when no test is recorded, `null`
    /// when the last one does not count now.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "record::there"
    )]
    pub last_test: Option<Option<record::LastTest>>,
}

struct RiskGroupView<'a> {
    category: RiskCategory,
    label: &'static str,
    total: usize,
    more_runs_itself: usize,
    more_other: usize,
    items: Vec<&'a RiskItem>,
}

/// Single shared truncation view for risk groups so plain text and JSON never disagree.
fn risk_groups(report: &ReviewReport) -> Vec<RiskGroupView<'_>> {
    report
        .risks
        .chunk_by(|a, b| a.category == b.category)
        .map(|group| {
            let (first, rest) = group.split_at(group.partition_point(|r| r.runs_itself));
            let items = first
                .iter()
                .take(PER_KIND_FIRST)
                .chain(rest.iter().take(PER_KIND))
                .collect();
            RiskGroupView {
                category: group[0].category,
                label: label(group[0].category),
                total: group.len(),
                more_runs_itself: first.len().saturating_sub(PER_KIND_FIRST),
                more_other: rest.len().saturating_sub(PER_KIND),
                items,
            }
        })
        .collect()
}

/// Single shared `LIMIT` slice helper so plain text and JSON always show the same count and tail.
fn capped<T>(items: &[T]) -> (&[T], usize) {
    let shown = items.len().min(LIMIT);
    (&items[..shown], items.len() - shown)
}

fn path_for_json(path: &Path) -> String {
    match path.to_str() {
        Some(valid) => valid.to_owned(),
        None => escape_untrusted(path.as_os_str().as_bytes(), usize::MAX),
    }
}

fn project_root_for_json(common_dir: &Path) -> String {
    if common_dir.file_name() == Some(OsStr::new(".git"))
        && let Some(parent) = common_dir.parent()
        && !parent.as_os_str().is_empty()
    {
        return path_for_json(parent);
    }
    path_for_json(common_dir)
}

fn diff_commit(commit: &CommitSummary) -> DiffCommit {
    DiffCommit {
        oid: commit.oid.clone(),
        subject: commit.subject.as_str().to_owned(),
    }
}

fn capped_paths_json(paths: &BTreeSet<PathBuf>) -> (Vec<String>, usize, usize) {
    let total = paths.len();
    let shown: Vec<String> = paths
        .iter()
        .take(SIBLING_MAX_NAMES)
        .map(|p| {
            Shown::new(p.as_os_str().as_bytes(), usize::MAX)
                .as_str()
                .to_owned()
        })
        .collect();
    let more = total.saturating_sub(shown.len());
    (shown, total, more)
}

fn diff_other_yards(
    comparison: &Comparison,
    mine_unknown: Option<Why>,
    has_mine_files: bool,
) -> DiffOtherYards {
    let no_other = comparison.no_other().is_some();
    let mine_unknown_json = mine_unknown.map(Into::into);
    if mine_unknown.is_some() && !has_mine_files {
        return DiffOtherYards {
            no_other: false,
            mine_unknown: mine_unknown_json,
            numbers: None,
            on_branch: None,
            on_branch_total: None,
            on_branch_more: None,
            on_branch_unknown: None,
            others: None,
            others_unknown: None,
            by_programs: None,
            by_programs_total: None,
            by_programs_more: None,
        };
    }
    let numbers = if mine_unknown.is_some() {
        None
    } else {
        crate::result::other_yard_numbers(comparison).ok()
    };
    let (on_branch, on_branch_total, on_branch_more, on_branch_unknown) =
        match &comparison.on_branch {
            Ok(paths) => {
                let (shown, total, more) = capped_paths_json(paths);
                (Some(shown), Some(total), Some(more), None)
            }
            Err(why) => (None, None, None, Some((*why).into())),
        };
    let (others, others_unknown) = match &comparison.others {
        Ok(list) => {
            let items = list
                .iter()
                .map(|other| {
                    let worktree = (!other.worktree.as_os_str().is_empty()).then(|| {
                        Shown::new(other.worktree.as_os_str().as_bytes(), usize::MAX)
                            .as_str()
                            .to_owned()
                    });
                    let (committed, committed_total, committed_more) =
                        capped_paths_json(&other.shared.committed);
                    let (uncommitted, uncommitted_total, uncommitted_more) =
                        capped_paths_json(&other.shared.uncommitted);
                    let (landed, landed_total, landed_more) =
                        capped_paths_json(&other.shared.landed);
                    DiffOtherYard {
                        yard: other.yard.clone(),
                        worktree,
                        committed,
                        committed_total,
                        committed_more,
                        uncommitted,
                        uncommitted_total,
                        uncommitted_more,
                        landed,
                        landed_total,
                        landed_more,
                        unknown: other.is_known.err().map(Into::into),
                    }
                })
                .collect();
            (Some(items), None)
        }
        Err(why) => (None, Some((*why).into())),
    };
    let (by_programs, by_programs_total, by_programs_more) =
        capped_paths_json(&comparison.by_programs);
    DiffOtherYards {
        no_other,
        mine_unknown: mine_unknown_json,
        numbers,
        on_branch,
        on_branch_total,
        on_branch_more,
        on_branch_unknown,
        others,
        others_unknown,
        by_programs: Some(by_programs),
        by_programs_total: Some(by_programs_total),
        by_programs_more: Some(by_programs_more),
    }
}

/// Builds the versioned JSON payload from the same [`ReviewReport`] that [`format_review_report`]
/// renders, so text and JSON always report the same commits, risks, counts, and warnings.
/// Untrusted strings from inside the yard preserve exact spaces via [`Shown::as_str`] while
/// keeping control/invisible characters, quotes, backslashes, and invalid UTF-8 escaped.
pub fn diff_output_from_report(
    yard: &YardId,
    place: &RecordedPlace,
    report: &ReviewReport,
) -> DiffOutput {
    diff_output_with_comparison(yard, place, report, None, None)
}

fn diff_output_with_comparison(
    yard: &YardId,
    place: &RecordedPlace,
    report: &ReviewReport,
    comparison: Option<(&Comparison, Option<Why>, bool)>,
    last_test: Option<&Last>,
) -> DiffOutput {
    let (commits_slice, commits_more) = capped(&report.commits);
    let (admitted_slice, admitted_more) = capped(&report.admitted);
    let (tb_commits_slice, tb_commits_more) = capped(&report.taken_back.commits);
    let (tb_files_slice, tb_files_more) = capped(&report.taken_back.files);
    DiffOutput {
        yard: yard.clone(),
        project: project_root_for_json(&place.common_dir),
        worktree: path_for_json(&place.worktree),
        branch: report.branch.as_str().to_owned(),
        base_commit: report.base_commit.clone(),
        head_commit: report.head_commit.clone(),
        reviewed: !report.commits.is_empty(),
        files_changed: report.files_changed,
        files_touched: report.files_touched,
        commits_total: report.commits.len(),
        commits_more,
        commits: commits_slice.iter().map(diff_commit).collect(),
        risks_total: report.risks.len(),
        risks: risk_groups(report)
            .into_iter()
            .map(|group| DiffRiskGroup {
                category: group.category.into(),
                label: group.label.to_owned(),
                total: group.total,
                more_runs_itself: group.more_runs_itself,
                more_other: group.more_other,
                items: group
                    .items
                    .into_iter()
                    .map(|item| DiffRiskItem {
                        path: item.path.as_str().to_owned(),
                        runs_itself: item.runs_itself,
                        commit_count: item.commit_count,
                        details: item.details.iter().map(|d| d.as_str().to_owned()).collect(),
                    })
                    .collect(),
            })
            .collect(),
        admitted_total: report.admitted.len(),
        admitted_more,
        admitted: admitted_slice
            .iter()
            .map(|item| DiffAdmittedItem {
                path: item.path.as_str().to_owned(),
                same_as: item.same_as.iter().map(|s| s.as_str().to_owned()).collect(),
                commit_count: item.commit_count,
            })
            .collect(),
        taken_back: DiffTakenBack {
            // A landing silences the general warning. Specific matches still count.
            is_any: report.taken_back.is_any
                || !report.taken_back.commits.is_empty()
                || !report.taken_back.files.is_empty()
                || !report.taken_back.deleted.is_empty(),
            commits_total: report.taken_back.commits.len(),
            commits_more: tb_commits_more,
            commits: tb_commits_slice.iter().map(diff_commit).collect(),
            files_total: report.taken_back.files.len(),
            files_more: tb_files_more,
            files: tb_files_slice
                .iter()
                .map(|(path, commit)| DiffTakenBackFile {
                    path: path.as_str().to_owned(),
                    commit: diff_commit(commit),
                })
                .collect(),
            deleted: report.taken_back.deleted.clone(),
        },
        uncommitted_in_yard: report.uncommitted_in_yard,
        more_uncommitted: report.more_uncommitted,
        left_behind: report
            .left_behind
            .iter()
            .map(|(name, commits)| DiffLeftBehind {
                name: name.as_str().to_owned(),
                commits: *commits,
            })
            .collect(),
        other_branch_count: report.other_branch_count,
        left_behind_worktrees: report
            .worktrees
            .as_ref()
            .map(|line| line.as_str().to_owned()),
        hidden_in_yard: report.left.hidden,
        nested_in_yard: report.left.nested,
        unfinished_in_yard: report.left.unfinished,
        ignored_in_yard: report.left.ignored,
        ignored_folders: (report.left.folders.iter())
            .map(|(name, files)| DiffIgnoredFolder {
                name: name.as_str().to_owned(),
                files: *files,
            })
            .collect(),
        left_unknown: (report.left.unknown.as_ref()).map(|why| why.as_str().to_owned()),
        other_yards: comparison
            .filter(|_| !report.commits.is_empty())
            .map(|(c, mine_unknown, has_mine)| diff_other_yards(c, mine_unknown, has_mine)),
        last_test: last_test.map(|last| last.facts(true)),
    }
}

/// Writes `sandyard diff --json` as one versioned JSON line through [`crate::json::to_line`].
/// Unlike `ls --json`, a broken pipe fails closed so an incomplete write never counts as reviewed.
pub fn write_diff_json(
    yard: &YardId,
    place: &RecordedPlace,
    report: &ReviewReport,
    out: &mut impl Write,
) -> SandyardResult<()> {
    write_diff_json_with_comparison(yard, place, report, None, None, out)
}

fn write_diff_json_with_comparison(
    yard: &YardId,
    place: &RecordedPlace,
    report: &ReviewReport,
    comparison: Option<(&Comparison, Option<Why>, bool)>,
    last_test: Option<&Last>,
    out: &mut impl Write,
) -> SandyardResult<()> {
    let payload = diff_output_with_comparison(yard, place, report, comparison, last_test);
    let line = crate::json::to_line(&payload)?;
    show(out, &line)
}

/// A title stands on its own, outside quotes. Keep every other escape, including doubled backslashes.
fn title(commit: &CommitSummary) -> String {
    commit.subject.to_string().replace("\\\"", "\"")
}

fn list(commits: &[CommitSummary]) -> String {
    let (shown, more) = capped(commits);
    let mut out = String::new();
    for c in shown {
        out += &format!("  {} {}\n", c.oid, title(c))
    }
    if more > 0 {
        out += &format!("  {}\n", count(more, "more commit"));
    }
    out
}

pub fn format_review_report(report: &ReviewReport) -> String {
    let mut out = String::new();
    if !report.admitted.is_empty() {
        out += "Files that you admitted are in the agent's commits. After `land` they are in your history:\n";
        let (shown, more) = capped(&report.admitted);
        for item in shown {
            let commits = count(item.commit_count, "commit");
            if item.same_as.is_empty() {
                out += &format!("  \"{}\" ({commits})\n", item.path);
            } else {
                let own = item.same_as.contains(&item.path);
                let others: Vec<_> = item
                    .same_as
                    .iter()
                    .filter(|n| *n != &item.path)
                    .map(|n| format!("\"{n}\""))
                    .collect();
                let reason = match (own, others.is_empty()) {
                    (true, true) => "the admitted content".to_owned(),
                    (true, false) => {
                        format!(
                            "the admitted content, same content as {}",
                            others.join(", ")
                        )
                    }
                    (false, _) => format!("same content as {}", others.join(", ")),
                };
                out += &format!("  \"{}\" ({reason}, {commits})\n", item.path);
            }
        }
        if more > 0 {
            out += &format!("  {}\n", count(more, "more file"));
        }
    }
    let TakenBack {
        is_any,
        commits,
        files,
        deleted,
    } = &report.taken_back;
    if !commits.is_empty() {
        out += &format!(
            "Your branch had these commits and does not have them any more, but the agent's work does. `sandyard land` would bring them back:\n{}If you do not want that, ask the agent to take them out of its branch, and run `{}` again.\n",
            list(commits),
            here("sandyard diff")
        );
    }
    if !files.is_empty() {
        out += "Your branch had these files in the same version, and does not have them any more, but commits of the agent do. `sandyard land` would bring them back:\n";
        let (shown, more) = capped(files);
        for (path, commit) in shown {
            out += &format!("  \"{path}\" from {} {}\n", commit.oid, title(commit));
        }
        if more > 0 {
            out += &format!("  {}\n", count(more, "more file"));
        }
        out += &format!(
            "If you do not want that, ask the agent to take them out of all its commits, and run `{}` again.\n",
            here("sandyard diff")
        );
    }
    if !deleted.is_empty() {
        out += &format!(
            "Your branch once ended at these commits, and your Git has deleted them. So Sandyard cannot tell whether the agent's work has something of them:\n  {}\n",
            deleted.join("\n  ")
        );
    }
    if *is_any {
        out += "Your branch once had commits that it does not have any more, and Sandyard does not see every way in which something of them can come back, for example a squash after a change of the same file. So look for what you have removed before you land.\n";
    }
    out += "Risks\n";
    if report.risks.is_empty() {
        out += "  none\n";
    }
    for group in risk_groups(report) {
        out += &format!("  {} ({})\n", group.label, group.total);
        for r in group.items {
            let details = r.details.iter().map(|detail| format!("{detail}, "));
            let commits = match r.commit_count {
                0 => "moved by a change of another file".into(),
                n => count(n, "commit"),
            };
            let details = details.collect::<String>();
            out += &format!("    \"{}\" ({details}{commits})\n", r.path);
        }
        if group.more_runs_itself > 0 {
            out += &format!(
                "    WARNING: {} more of the most dangerous kind are not named here. Look for them in the whole change.\n",
                group.more_runs_itself
            );
        }
        if group.more_other > 0 {
            out += &format!("    {} more are not named\n", group.more_other);
        }
    }
    out += &format!("Commits ({})\n", report.commits.len());
    out += &list(&report.commits);
    out + &changed_files(report) + &stays_behind(report)
}

/// What a landing changes, and when the commits on the way touched more, that number too.
fn changed_files(report: &ReviewReport) -> String {
    let mut line = count(report.files_changed, "file") + " changed";
    if report.files_touched > report.files_changed {
        line += &format!(
            "; the commits touched {}",
            count(report.files_touched, "file")
        );
    }
    line + "\n"
}

/// Counts the paths that `git diff` of the base against the end lists, and gives each to `found`.
/// A landing brings exactly those.
fn landing_files(
    repo: &Path,
    base: &str,
    head: &str,
    mut found: impl FnMut(&[u8]),
) -> SandyardResult<usize> {
    if base == head {
        return Ok(0);
    }
    let mut n = 0usize;
    SafeGit::own(repo)
        .args([
            "diff",
            "--name-only",
            "-z",
            "--no-renames",
            "--no-ext-diff",
            base,
            head,
            "--",
        ])
        .stream(|r| {
            let mut reader = BufReader::new(r);
            while let Some(name) = record(&mut reader, false)? {
                if !name.is_empty() {
                    n += 1;
                    found(&name);
                }
            }
            Ok(())
        })?;
    Ok(n)
}

/// What this review does not bring over, with the step that does.
fn stays_behind(report: &ReviewReport) -> String {
    let files = count(report.uncommitted_in_yard, "uncommitted file");
    let more = ["", "more than "][usize::from(report.more_uncommitted)];
    let mut out = match report.left.unknown {
        Some(_) => String::new(),
        None => format!("Left in the yard: {more}{files}\n"),
    };
    for line in report.left.lines() {
        out += &format!("Left in the yard: {line}\n");
    }
    other_places(report, out, true)
}

/// Worktrees and other branches are known even if Git could not check the files.
fn other_places(report: &ReviewReport, mut out: String, suggest_diff: bool) -> String {
    if let Some(worktrees) = &report.worktrees {
        out += &format!("Left in the yard: {worktrees}\n  {REMOVE_WORKTREES}\n");
    }
    if report.left_behind.is_empty() && report.other_branch_count == 0 {
        return out;
    }
    out += "Work that stays behind in the yard and is not in this review\n";
    for (name, n) in &report.left_behind {
        out += &format!("  \"{name}\" ({})\n", count(*n as usize, "commit"));
    }
    if report.other_branch_count > 0 {
        out += &format!("  and {} more\n", report.other_branch_count);
    }
    if !suggest_diff {
        return out;
    }
    out + &format!(
        "  To see and land it, ask the agent to commit it and to bring everything together on its branch \"{}\", and run `{}` again.\n",
        report.branch,
        here("sandyard diff")
    )
}

/// No commit can contain the number of the last commit, so no commit can imitate this line.
fn border(words: &'static str, report: &ReviewReport) -> String {
    format!("==== {words} {} ====\n", report.head_commit)
}

fn shown_path(path: &Path) -> String {
    format!(
        "\"{}\"",
        Shown::new(path.as_os_str().as_bytes(), usize::MAX)
    )
}

fn why_rank(why: Why) -> u8 {
    match why {
        Why::RunsNow => 0,
        Why::NeverLookedAt => 1,
        Why::ChangedSince => 2,
        Why::LandedSince => 3,
        Why::LandingOpen => 4,
        Why::CommitGone => 5,
        Why::PartlyOnBranch => 6,
        Why::PartlyHere => 15,
        Why::HistoryCut => 7,
        Why::ChangedDuring => 8,
        Why::CutShort => 9,
        Why::WorkElsewhere => 10,
        Why::Unfinished => 11,
        Why::CannotBeRead => 12,
        Why::LandingGone => 13,
        Why::EarlierLanding => 14,
    }
}

/// The same words as [`Why::says`] or [`Why::says_many`], but one reason is about the branch that is compared, and
/// here it has its name.
fn says(why: Why, plural: bool, comparison: &Comparison) -> String {
    let have = if plural { "have" } else { "has" };
    match why {
        Why::PartlyHere => format!(
            "{have} commits of which your branch {} has only some",
            crate::checkpoint::quoted(&comparison.branch)
        ),
        _ if plural => why.says_many().into(),
        _ => why.says().into(),
    }
}

fn group_helps(why: Why) -> String {
    let placeholder = YardId::new("NAME").expect("static placeholder yard id");
    let diff = here_for("sandyard diff", &placeholder);
    match why {
        Why::RunsNow => format!("When each has stopped, `{diff}` looks at it."),
        Why::NeverLookedAt | Why::ChangedSince | Why::LandedSince | Why::CommitGone => {
            format!("`{diff}` looks at each now.")
        }
        Why::PartlyOnBranch => format!(
            "`{diff}` looks at each now. If that refuses because your branch has moved, the agent has \
             to merge your branch first: start it again with `--resolve`."
        ),
        Why::PartlyHere => format!(
            "Their own branches in your project need these commits too: merge them there if they are \
             missing. Then `{diff}` looks at each."
        ),
        Why::HistoryCut => format!(
            "Fetch the full history with `{}`. Then `{diff}` looks at each again.",
            git_here("fetch --unshallow")
        ),
        Why::LandingOpen => format!(
            "`{}` finishes each, then `{diff}` looks at it.",
            here_for("sandyard land", &placeholder)
        ),
        Why::ChangedDuring => "Try again in a moment.".into(),
        Why::CutShort => format!(
            "If Git should ignore some of their files, such as a build folder, name them in \
             `.gitignore`. Then `{diff}` looks again."
        ),
        Why::WorkElsewhere => format!(
            "`{diff}` says where. Ask each agent to bring that work together on its branch, or to \
             remove it."
        ),
        Why::Unfinished => {
            format!("Ask each agent to finish or to abort it. Then `{diff}` looks again.")
        }
        Why::CannotBeRead => format!("`{diff}` looks again, or says what is in the way."),
        Why::LandingGone | Why::EarlierLanding => why.helps(&placeholder),
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum WorktreeKey {
    Same,
    Other(PathBuf),
    Unknown,
}

impl WorktreeKey {
    fn of(worktree: &Path, own_place: &RecordedPlace) -> Self {
        if worktree.as_os_str().is_empty() {
            Self::Unknown
        } else if worktree == own_place.worktree {
            Self::Same
        } else {
            Self::Other(worktree.to_path_buf())
        }
    }
}

fn help_unknown_folder(why: Why, yard: &YardId, plural: bool) -> String {
    let diff = crate::printed::without_project(|| here_for("sandyard diff", yard));
    let land = crate::printed::without_project(|| here_for("sandyard land", yard));
    let subject = if plural { "each" } else { "it" };
    let agent = if plural { "each agent" } else { "its agent" };
    let files = if plural { "their files" } else { "its files" };
    match why {
        Why::RunsNow => format!(
            "When {subject} has stopped, run `{diff}` from the project folder of that yard."
        ),
        Why::NeverLookedAt | Why::ChangedSince | Why::LandedSince | Why::CommitGone => {
            format!("Run `{diff}` from the project folder of that yard.")
        }
        Why::PartlyOnBranch => format!(
            "Run `{diff}` from the project folder of that yard. If that refuses because your branch \
             has moved, {agent} has to merge your branch first: start it again with `--resolve`."
        ),
        Why::PartlyHere => format!(
            "Merge these commits into the branch of that yard too, if they are missing there. Then run \
             `{diff}` from its project folder."
        ),
        Why::HistoryCut => format!(
            "Fetch the full history with `{}`. Then run `{diff}` from the project \
             folder of that yard.",
            git_here("fetch --unshallow")
        ),
        Why::LandingOpen => {
            format!("Run `{land}` and then `{diff}` from the project folder of that yard.")
        }
        Why::ChangedDuring => "Try again in a moment.".into(),
        Why::CutShort => format!(
            "If Git should ignore some of {files}, such as a build folder, name them in \
             `.gitignore`. Then run `{diff}` from the project folder of that yard."
        ),
        Why::WorkElsewhere => format!(
            "Run `{diff}` from the project folder of that yard to see where. Ask {agent} to bring \
             that work together on its branch, or to remove it."
        ),
        Why::Unfinished => format!(
            "Ask {agent} to finish or to abort it. Then run `{diff}` from the project folder of \
             that yard."
        ),
        Why::CannotBeRead => format!(
            "Run `{diff}` from the project folder of that yard to look again, or to see what is \
             in the way."
        ),
        Why::LandingGone | Why::EarlierLanding => why.helps(yard),
    }
}

fn landing_preview(other: &siblings::Other, own_place: &RecordedPlace) -> String {
    let preview = || {
        let mut command = here_for("sandyard delete --dry-run", &other.yard);
        if let Some(id) = &other.instance {
            command += &format!(" --instance {id}");
        }
        command
    };
    if other.worktree.as_os_str().is_empty() {
        let command = crate::printed::without_project(preview);
        format!("Preview from the project folder of that yard with `{command}`.")
    } else {
        // A preview inspects every copy of this yard. The project where
        // we are comparing still works if the linked worktree has gone.
        let folder = match other.worktree.symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => &own_place.worktree,
            _ => &other.worktree,
        };
        let command = crate::printed::in_project_path(folder, preview);
        format!("Preview what the yard holds with `{command}`.")
    }
}

fn help_one(why: Why, yard: &YardId, worktree: &Path, own_place: &RecordedPlace) -> String {
    match WorktreeKey::of(worktree, own_place) {
        WorktreeKey::Same => why.helps(yard),
        WorktreeKey::Other(wt) => crate::printed::in_project_path(&wt, || why.helps(yard)),
        WorktreeKey::Unknown => help_unknown_folder(why, yard, false),
    }
}

fn help_group(why: Why, key: &WorktreeKey) -> String {
    let placeholder = YardId::new("NAME").expect("static placeholder yard id");
    match key {
        WorktreeKey::Same => group_helps(why),
        WorktreeKey::Other(wt) => crate::printed::in_project_path(wt, || group_helps(why)),
        WorktreeKey::Unknown => help_unknown_folder(why, &placeholder, true),
    }
}

fn format_shared_tag(committed: bool, uncommitted: bool, landed: bool) -> String {
    match (committed, uncommitted, landed) {
        (true, false, false) => String::new(),
        (false, true, false) => " (uncommitted)".into(),
        (false, false, true) => " (landed, missing from this branch)".into(),
        _ => {
            let mut kinds = Vec::new();
            if committed {
                kinds.push("committed");
            }
            if uncommitted {
                kinds.push("uncommitted");
            }
            if landed {
                kinds.push("landed, missing from this branch");
            }
            format!(" ({})", kinds.join(", "))
        }
    }
}

type SharedPlaces<'a> = BTreeMap<&'a Path, (bool, bool, bool)>;

fn format_file_rows(
    out: &mut String,
    indent: &str,
    places: SharedPlaces<'_>,
    by_programs: &BTreeSet<PathBuf>,
) {
    let mut regular = Vec::new();
    let mut generated = Vec::new();
    for (path, flags) in places {
        if by_programs.contains(path) {
            generated.push((path, flags));
        } else {
            regular.push((path, flags));
        }
    }
    for &(path, (c, u, l)) in regular.iter().take(SIBLING_MAX_NAMES) {
        *out += &format!(
            "{indent}{}{}\n",
            shown_path(path),
            format_shared_tag(c, u, l)
        );
    }
    if regular.len() > SIBLING_MAX_NAMES {
        *out += &format!("{indent}and {} more\n", regular.len() - SIBLING_MAX_NAMES);
    }
    if !generated.is_empty() {
        let mut names: Vec<String> = generated
            .iter()
            .take(SIBLING_MAX_NAMES)
            .map(|&(p, (c, u, l))| format!("{}{}", shown_path(p), format_shared_tag(c, u, l)))
            .collect();
        if generated.len() > SIBLING_MAX_NAMES {
            names.push(format!("and {} more", generated.len() - SIBLING_MAX_NAMES));
        }
        *out += &format!(
            "{indent}Lock or generated ({}): {}\n",
            generated.len(),
            names.join(", ")
        );
    }
}

/// Formats a [`siblings::Comparison`] for `sandyard land`, stating that the check ran before
/// landing (or that the 5-second budget expired while the landing went on).
pub(crate) fn format_land_comparison(
    comparison: Option<&Comparison>,
    own_place: &RecordedPlace,
) -> String {
    let Some(comparison) = comparison else {
        return "Before landing, other yards were not checked in time.\n".to_owned();
    };
    if let Some(no_other) = comparison.no_other() {
        let text = no_other.to_string();
        let mut chars = text.chars();
        let lowered = match chars.next() {
            Some(first) => format!("{}{}", first.to_lowercase(), chars.as_str()),
            None => text,
        };
        return format!("Before landing, {lowered}.\n");
    }
    format!(
        "Before landing:\n{}",
        format_comparison(comparison, own_place, comparison.mine.err(), true)
    )
}

/// Formats a [`siblings::Comparison`] for `sandyard diff` (and as the body of
/// [`format_land_comparison`]).
///
/// The all-clear sentence is emitted exclusively from [`siblings::NoOther`] via
/// [`Comparison::no_other`]. Files changed on the owner's branch and proven overlapping work of
/// other yards are kept apart from last-seen files of unknown yards; lock and generated files stand
/// on a line of their own while staying in the counts; multiple unknown yards with the same reason
/// and worktree are grouped onto one line (never capping yard names, only files per yard); every
/// suggested command carries that yard's project folder; and every untrusted name passes through
/// [`Shown`] inside quotes.
pub(crate) fn format_comparison(
    comparison: &Comparison,
    own_place: &RecordedPlace,
    mine_unknown: Option<Why>,
    has_mine_files: bool,
) -> String {
    if let Some(no_other) = comparison.no_other() {
        return format!("{no_other}.\n");
    }
    if let Some(why) = mine_unknown
        && !has_mine_files
    {
        return format!("Other yards: not known (this yard {}).\n", why.says());
    }
    let mut out = String::new();
    match &comparison.on_branch {
        Ok(files) if !files.is_empty() => {
            let label = if mine_unknown.is_some() {
                format!("at least {}", count(files.len(), "file"))
            } else {
                count(files.len(), "file")
            };
            out += &format!("Changed on your branch since this yard began ({label}):\n");
            let mut regular = Vec::new();
            let mut generated = Vec::new();
            for path in files {
                if comparison.by_programs.contains(path) {
                    generated.push(path);
                } else {
                    regular.push(path);
                }
            }
            for path in regular.iter().take(SIBLING_MAX_NAMES) {
                out += &format!("  {}\n", shown_path(path));
            }
            if regular.len() > SIBLING_MAX_NAMES {
                out += &format!("  and {} more\n", regular.len() - SIBLING_MAX_NAMES);
            }
            if !generated.is_empty() {
                let mut names: Vec<String> = generated
                    .iter()
                    .take(SIBLING_MAX_NAMES)
                    .map(|p| shown_path(p))
                    .collect();
                if generated.len() > SIBLING_MAX_NAMES {
                    names.push(format!("and {} more", generated.len() - SIBLING_MAX_NAMES));
                }
                out += &format!(
                    "  Lock or generated ({}): {}\n",
                    generated.len(),
                    names.join(", ")
                );
            }
        }
        Ok(_) => {}
        Err(Why::ChangedDuring) => {
            out += "Changed on your branch since this yard began: not known (your branch changed \
                    during the look). Try again in a moment.\n";
        }
        Err(_) => {
            out += "Changed on your branch since this yard began: not known (your branch could not \
                    be read).\n";
        }
    }

    match &comparison.others {
        Err(_) => {
            out += "Other yards: not known (the list of yards could not be read).\n";
        }
        Ok(others) => {
            // Copies of one yard are grouped so every yard stands at most once: a proven overlap
            // in any copy (any shared file of a known copy, or confirmed missing `landed` files of
            // any copy) is shown under `Other yards also changed these files`, with any unknown
            // copy noted right beside it (keeping merely last-seen files separate). Purely unknown
            // yards stand under `Other yards not known`.
            struct YardGroup<'a> {
                proven: Vec<(&'a Path, SharedPlaces<'a>)>,
                unknown: Vec<(&'a Path, Why, SharedPlaces<'a>)>,
                preview: Option<&'a siblings::Other>,
            }
            let on_branch_set = comparison.on_branch.as_ref().ok();
            let mut by_yard: BTreeMap<&str, (&YardId, YardGroup<'_>)> = BTreeMap::new();
            for other in others {
                let (_, group) = by_yard.entry(other.yard.as_str()).or_insert_with(|| {
                    (
                        &other.yard,
                        YardGroup {
                            proven: Vec::new(),
                            unknown: Vec::new(),
                            preview: None,
                        },
                    )
                });
                match other.is_known {
                    Ok(()) => {
                        let mut places: SharedPlaces<'_> = BTreeMap::new();
                        for path in &other.shared.committed {
                            places.entry(path.as_path()).or_default().0 = true;
                        }
                        for path in &other.shared.uncommitted {
                            places.entry(path.as_path()).or_default().1 = true;
                        }
                        for path in &other.shared.landed {
                            places.entry(path.as_path()).or_default().2 = true;
                        }
                        if !places.is_empty() {
                            group.proven.push((other.worktree.as_path(), places));
                        }
                    }
                    Err(why) => {
                        if matches!(why, Why::LandingGone | Why::EarlierLanding)
                            && group
                                .preview
                                .is_none_or(|copy| copy.worktree.as_os_str().is_empty())
                        {
                            group.preview = Some(other);
                        }
                        let mut landed_places: SharedPlaces<'_> = BTreeMap::new();
                        for path in &other.shared.landed {
                            landed_places.entry(path.as_path()).or_default().2 = true;
                        }
                        if !landed_places.is_empty() {
                            group.proven.push((other.worktree.as_path(), landed_places));
                        }
                        let mut seen_places: SharedPlaces<'_> = BTreeMap::new();
                        for path in &other.shared.committed {
                            if !on_branch_set.is_some_and(|branch| branch.contains(path)) {
                                seen_places.entry(path.as_path()).or_default().0 = true;
                            }
                        }
                        for path in &other.shared.uncommitted {
                            if !on_branch_set.is_some_and(|branch| branch.contains(path)) {
                                seen_places.entry(path.as_path()).or_default().1 = true;
                            }
                        }
                        group
                            .unknown
                            .push((other.worktree.as_path(), why, seen_places));
                    }
                }
            }

            if by_yard.values().any(|(_, g)| !g.proven.is_empty()) {
                out += "Other yards also changed these files (not on your branch):\n";
                for &(yard, ref group) in by_yard.values() {
                    if group.proven.is_empty() {
                        continue;
                    }
                    let header_wt = if group.proven.len() == 1 {
                        let (wt, places) = &group.proven[0];
                        let diff_wt = !wt.as_os_str().is_empty() && *wt != own_place.worktree;
                        out += &format!("  Yard {yard}");
                        if diff_wt {
                            out += &format!(" (worktree {})", shown_path(wt));
                        }
                        out += ":\n";
                        format_file_rows(&mut out, "    ", places.clone(), &comparison.by_programs);
                        diff_wt.then_some(*wt)
                    } else {
                        out += &format!("  Yard {yard}:\n");
                        for (wt, places) in &group.proven {
                            if !wt.as_os_str().is_empty() && *wt != own_place.worktree {
                                out += &format!("    Worktree {}:\n", shown_path(wt));
                                format_file_rows(
                                    &mut out,
                                    "      ",
                                    places.clone(),
                                    &comparison.by_programs,
                                );
                            } else {
                                format_file_rows(
                                    &mut out,
                                    "    ",
                                    places.clone(),
                                    &comparison.by_programs,
                                );
                            }
                        }
                        None
                    };
                    for (wt, why, seen) in &group.unknown {
                        let helps = help_one(*why, yard, wt, own_place);
                        out += "    Not known";
                        if !wt.as_os_str().is_empty()
                            && header_wt != Some(*wt)
                            && (*wt != own_place.worktree || header_wt.is_some())
                        {
                            out += &format!(" (worktree {})", shown_path(wt));
                        }
                        out += &format!(": {}. {helps}\n", says(*why, false, comparison));
                        if !seen.is_empty() {
                            out += "      Files seen at the last look:\n";
                            format_file_rows(
                                &mut out,
                                "        ",
                                seen.clone(),
                                &comparison.by_programs,
                            );
                        }
                    }
                }
            }

            // Purely unknown yards without last-seen files (and with one unknown copy) are grouped
            // by (reason, worktree); purely unknown yards with last-seen files or multiple unknown
            // copies stand once on their own lines with those details below.
            let mut grouped_unknown: BTreeMap<(u8, WorktreeKey), (Why, BTreeMap<String, YardId>)> =
                BTreeMap::new();
            let mut detailed_unknown: Vec<(&YardId, &YardGroup<'_>)> = Vec::new();
            for &(yard, ref group) in by_yard.values() {
                if !group.proven.is_empty() || group.unknown.is_empty() {
                    continue;
                }
                if group.unknown.len() == 1 && group.unknown[0].2.is_empty() {
                    let (wt, why, _) = &group.unknown[0];
                    let wt_key = WorktreeKey::of(wt, own_place);
                    grouped_unknown
                        .entry((why_rank(*why), wt_key))
                        .or_insert_with(|| (*why, BTreeMap::new()))
                        .1
                        .entry(yard.as_str().to_owned())
                        .or_insert_with(|| (*yard).clone());
                } else {
                    detailed_unknown.push((yard, group));
                }
            }
            if !grouped_unknown.is_empty() || !detailed_unknown.is_empty() {
                out += "Other yards not known:\n";
                for (yard, group) in detailed_unknown {
                    if group.unknown.len() == 1 {
                        let (wt, why, seen) = &group.unknown[0];
                        let helps = help_one(*why, yard, wt, own_place);
                        out += &format!("  {yard}");
                        if !wt.as_os_str().is_empty() && *wt != own_place.worktree {
                            out += &format!(" (worktree {})", shown_path(wt));
                        }
                        out += &format!(": {}. {helps}\n", says(*why, false, comparison));
                        if !seen.is_empty() {
                            out += "    Files seen at the last look:\n";
                            format_file_rows(
                                &mut out,
                                "      ",
                                seen.clone(),
                                &comparison.by_programs,
                            );
                        }
                    } else {
                        out += &format!("  {yard}:\n");
                        for (wt, why, seen) in &group.unknown {
                            let helps = help_one(*why, yard, wt, own_place);
                            out += "    Not known";
                            if !wt.as_os_str().is_empty() && *wt != own_place.worktree {
                                out += &format!(" (worktree {})", shown_path(wt));
                            }
                            out += &format!(": {}. {helps}\n", says(*why, false, comparison));
                            if !seen.is_empty() {
                                out += "      Files seen at the last look:\n";
                                format_file_rows(
                                    &mut out,
                                    "        ",
                                    seen.clone(),
                                    &comparison.by_programs,
                                );
                            }
                        }
                    }
                }
                for ((_, wt_key), (why, yards)) in grouped_unknown {
                    if yards.len() == 1 {
                        let yard = yards.values().next().expect("non-empty map");
                        let helps = match &wt_key {
                            WorktreeKey::Same => why.helps(yard),
                            WorktreeKey::Other(wt) => {
                                crate::printed::in_project_path(wt, || why.helps(yard))
                            }
                            WorktreeKey::Unknown => help_unknown_folder(why, yard, false),
                        };
                        out += &format!("  {yard}: {}. {helps}\n", says(why, false, comparison));
                    } else {
                        let names: Vec<&str> = yards.keys().map(String::as_str).collect();
                        let helps = help_group(why, &wt_key);
                        out += &format!(
                            "  {}: {}. {helps}\n",
                            names.join(", "),
                            says(why, true, comparison)
                        );
                    }
                }
            }
            // Each yard needs its own instance, even when several share one explanation.
            for other in by_yard.values().filter_map(|(_, group)| group.preview) {
                out += &format!("{}\n", landing_preview(other, own_place));
            }
        }
    }

    if let Some(why) = mine_unknown {
        out += &format!(
            "This yard {}, so counts here are lower bounds and more files may overlap.\n",
            why.says()
        );
    } else if out.is_empty() {
        out += "Other yards: not known (this yard changed during the look). Try again in a \
                moment.\n";
    }
    out
}

/// Stands above the border, where nothing of the agent begins a line. A copy of it in the agent's
/// work comes out below the border, behind a sign of Git, and with its own backslashes doubled.
const SHOWN_TWICE: &str = "Every backslash in the patch below is shown twice: read `\\\\` as one `\\`. \
                           A single `\\` begins an escape, such as `\\x1b` for a control character.\n";

/// Write bounded pieces even when a binary blob has no line breaks.
pub fn write_diff(repo: &Path, report: &ReviewReport, out: &mut impl Write) -> SandyardResult<()> {
    write_diff_with_comparison(repo, report, None, out)
}

fn write_diff_with_comparison(
    repo: &Path,
    report: &ReviewReport,
    extra: Option<&str>,
    out: &mut impl Write,
) -> SandyardResult<()> {
    let range = format!("{}..{}", report.base_commit, report.head_commit);
    let patch = || {
        SafeGit::own(repo)
            .args(LOG.split(' '))
            .args(["-p", "--no-ext-diff", "--no-textconv", "--text"])
            .args([&range, "--"])
    };
    // At the start of a line it is Git's own, in `\ No newline at end of file`. Everything of the work
    // stands behind another sign.
    let has_backslash = patch().stream(|r| {
        let mut before = b'\n';
        for byte in BufReader::new(r).bytes() {
            let byte = byte.map_err(failed)?;
            if byte == b'\\' && before != b'\n' {
                return Ok(true);
            }
            before = byte;
        }
        Ok(false)
    })?;
    let note = if has_backslash { SHOWN_TWICE } else { "" };
    let top = border("The report ends here. Below are the commits up to", report);
    let extra = extra.unwrap_or("");
    show(
        out,
        &(format_review_report(report) + extra + "\n" + note + &top),
    )?;
    patch().stream(|r| {
        let mut reader = BufReader::new(r);
        let mut line = Vec::new();
        loop {
            let mut piece = (&mut reader).take(65536);
            let n = piece.read_until(b'\n', &mut line).map_err(failed)?;
            let end = line.pop_if(|b| *b == b'\n').is_some();
            // A letter can continue in the next piece.
            let last = line.utf8_chunks().last().map_or(0, |c| c.invalid().len());
            let keep = if n == 0 || end { 0 } else { last };
            let rest = line.split_off(line.len() - keep);
            for (i, part) in line.split(|&b| b == b'\t').enumerate() {
                if i > 0 {
                    out.write_all(b"\t").map_err(broken)?;
                }
                // The quote stays as it is, but a backslash still becomes `\\`:
                // otherwise a real invisible character shown as `\u{202e}` could
                // not be told from the same letters typed in the file.
                for (j, piece) in part.split(|&b| b == b'"').enumerate() {
                    if j > 0 {
                        out.write_all(b"\"").map_err(broken)?;
                    }
                    let piece = Shown::new(piece, usize::MAX);
                    out.write_all(piece.0.as_bytes()).map_err(broken)?;
                }
            }
            if end {
                out.write_all(b"\n").map_err(broken)?;
            }
            if n == 0 {
                return Ok(());
            }
            line = rest;
        }
    })?;
    show(out, &border("End of the commits up to", report))
}

/// Rust hides it when the output is closed, and opens `/dev/null` in its place. So this is a copy
/// of the descriptor itself, and a device that is not a terminal shows nothing to anybody.
fn screen() -> SandyardResult<BufWriter<File>> {
    let out = io::stdout().as_fd().try_clone_to_owned().map_err(broken)?;
    let out = File::from(out);
    let device = out.metadata().map_err(broken)?.file_type().is_char_device();
    if device && !out.is_terminal() {
        return Err(Refusal::new(
            RefusalKind::OutputFailed,
            "The output is closed or leads to a device that shows nothing, so nothing was reviewed.",
        )
        .with_hint(format!(
            "Run `{}` in a terminal, or send its output to a program or a file.",
            here("sandyard diff")
        )));
    }
    Ok(BufWriter::new(out))
}

/// Implements the `sandyard diff` CLI command and records the reviewed commit for `land`.
/// With `json`, writes one versioned JSON object built from the same report as plain `diff`.
pub fn run_diff_command(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
    json: bool,
) -> SandyardResult<ReviewReport> {
    diff_with_outcome(
        paths,
        project,
        yard,
        json,
        screen()?,
        crate::handover::export_and_import_outcome,
    )
}

#[cfg(test)]
fn diff_with(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
    json: bool,
    out: impl Write,
    export: impl FnOnce(&SandyardPaths, &YardLayout, &CopyMetadata) -> SandyardResult<HandoverSummary>,
) -> SandyardResult<ReviewReport> {
    diff_with_outcome(paths, project, yard, json, out, |p, l, m| {
        export(p, l, m).map(crate::handover::HandoverOutcome::Ready)
    })
}

fn diff_with_outcome(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
    json: bool,
    mut out: impl Write,
    export: impl FnOnce(
        &SandyardPaths,
        &YardLayout,
        &CopyMetadata,
    ) -> SandyardResult<crate::handover::HandoverOutcome>,
) -> SandyardResult<ReviewReport> {
    use crate::yards;
    let project = yards::identify_project_to_use(paths, project.unwrap_or(Path::new(".")))?;
    let layout = yards::find_existing_yard(paths, &project, None, yard)?;
    if json {
        let (locked, lock) =
            yards::lock_existing_yard(paths, &project, None, Some(&layout.yard_id))?;
        if let Some(there) = crate::land::finish_locked(&locked, &lock)? {
            let _ = io::stderr()
                .lock()
                .write_all(crate::land::already_landed(&there).as_bytes());
        }
    } else {
        crate::land::finish_interrupted(paths, &project, &layout.yard_id)?;
    }
    let mut before = yards::read_copy_metadata(&layout.copy_meta_file)?;
    let handover = match export(paths, &layout, &before)? {
        crate::handover::HandoverOutcome::Ready(handover) => handover,
        crate::handover::HandoverOutcome::BranchMoved {
            mut refusal,
            copy_name,
            facts,
            note_stamp,
            work,
        } => {
            if let Some(warning) = branch_moved_comparison(
                paths,
                &project,
                &layout.yard_id,
                &copy_name,
                facts.as_ref(),
                note_stamp,
                work.as_ref(),
            ) {
                refusal.message =
                    format!("{}\n{}", refusal.message, warning.trim_end_matches('\n'));
            }
            return Err(refusal);
        }
    };
    if before.base_commit != handover.base_commit {
        // The agent has merged the owner's branch as it is now, and the handover has noted that.
        before.base_commit = handover.base_commit.clone();
        before.invalidate_review();
    }
    // Commits of the owner that the agent has and the base does not, and the delivered ones that are
    // done now.
    before.given = handover.given.clone();

    // The service released its lock before returning. Pin the same yard again
    // and reject any intervening replacement of the copy or received history.
    // The handover may only have closed offers, never added one.
    let (locked, lock) = yards::lock_existing_yard(paths, &project, None, Some(&layout.yard_id))?;
    let (current, all) = crate::admit::warning_records(&locked)?;
    let now = yards::read_copy_metadata(&locked.copy_meta_file)?;
    // Another `diff` can have shown the same commits from another copy of the yard meanwhile. The folder is
    // its folder then.
    let folder = crate::folders::anchor(&locked.review_repo_dir)?;
    if locked.review_repo_dir != handover.review_repo_dir
        || crate::handover::folder_mark(&folder).as_ref() != Some(&handover.folder_mark)
        || !same_note(before, &now)
        || all != handover.admitted
        || SafeGit::own(&locked.review_repo_dir)
            .args(["rev-parse", "refs/heads/base", "refs/heads/review"])
            .read()?
            != format!("{}\n{}\n", handover.base_commit, handover.head_commit).as_bytes()
    {
        return Err(Refusal::new(
            RefusalKind::BranchMoved,
            format!(
                "The yard has changed while Sandyard read it, so nothing counts as reviewed. Run `{}` again.",
                here("sandyard diff")
            ),
        ));
    }
    // Of exactly what is shown here. It says nothing about the review.
    let last_test = record::last(
        &locked,
        siblings::Facts::of(&locked).ok().as_ref(),
        &handover.head_commit,
        &handover.base_commit,
    );
    let last_test = last_test.as_ref();
    let reviewed = reviewed_files_looked(
        &handover.review_repo_dir,
        &handover.base_commit,
        &handover.head_commit,
    );
    let no_own_files = matches!(
        &reviewed,
        Looked::Known(f) if f.committed.is_empty() && f.uncommitted.is_empty()
    );
    if no_own_files {
        return if json {
            show_json_and_record_with_comparison(
                &locked.yard_id,
                &locked.copy_meta_file,
                &handover,
                &current,
                None,
                last_test,
                &mut out,
            )
        } else {
            show_and_record_with_comparison(
                &locked.copy_meta_file,
                &handover,
                &current,
                None,
                last_test,
                &mut out,
            )
        };
    }
    let (mine_unknown, has_mine_files) = match &reviewed {
        Looked::Known(_) => (None, true),
        Looked::NotKnown { why, seen } => (
            Some(*why),
            !seen.committed.is_empty() || !seen.uncommitted.is_empty(),
        ),
    };
    let comparison = siblings::compare(
        paths,
        &Mine {
            layout: &locked,
            lock: Some(&lock),
            place: &now.place,
            branch: &now.branch,
            from: &handover.base_commit,
            files: &reviewed,
        },
    );
    let mine_unknown = mine_unknown.or(comparison.mine.err());
    if json {
        show_json_and_record_with_comparison(
            &locked.yard_id,
            &locked.copy_meta_file,
            &handover,
            &current,
            Some((&comparison, mine_unknown, has_mine_files)),
            last_test,
            &mut out,
        )
    } else {
        let mut sibling_text =
            format_comparison(&comparison, &now.place, mine_unknown, has_mine_files);
        let has_extra_work = handover.uncommitted_count > 0
            || handover.more_uncommitted
            || !handover.left_behind.is_empty()
            || handover.other_branch_count > 0
            || handover.left.unfinished
            || handover.left.unknown.is_some();
        if has_extra_work {
            sibling_text += "Only the committed files shown here were compared with other yards.\n";
        }
        show_and_record_with_comparison(
            &locked.copy_meta_file,
            &handover,
            &current,
            Some(sibling_text.as_str()),
            last_test,
            &mut out,
        )
    }
}

/// Exact files of the reviewed commit range (`base..head`) from the verified receiving repo.
fn reviewed_files_looked(repo: &Path, base: &str, head: &str) -> Looked {
    if base == head {
        return Looked::Known(Files {
            committed: BTreeSet::new(),
            uncommitted: BTreeSet::new(),
        });
    }
    let mut committed = BTreeSet::new();
    let ok = landing_files(repo, base, head, |name| {
        let name = name.strip_suffix(b"/").unwrap_or(name);
        committed.insert(PathBuf::from(OsString::from_vec(name.to_vec())));
    });
    match ok {
        Ok(_) => Looked::Known(Files {
            committed,
            uncommitted: BTreeSet::new(),
        }),
        Err(_) => Looked::NotKnown {
            why: Why::CannotBeRead,
            seen: Files {
                committed: BTreeSet::new(),
                uncommitted: BTreeSet::new(),
            },
        },
    }
}

/// When `sandyard diff` refuses because the owner's branch moved, `hand_over` has still written
/// this yard's note under its lock. Verify that the yard is still the exact copy, [`Facts`], note
/// file stamp, and commit range from that refused look before comparing; if anything changed, the
/// lock is busy, or the note could not be verified, report "not known" and never compare a
/// different copy or a rewritten note found under the same name. Returns `None` when the yard is
/// known to have no changed files of its own.
fn branch_moved_comparison(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: &YardId,
    service_copy_name: &str,
    service_facts: Option<&siblings::Facts>,
    service_stamp: Option<siblings::Stamp>,
    service_work: Option<&siblings::Commits>,
) -> Option<String> {
    let (Some(service_facts), Some(service_stamp), Some(service_work)) =
        (service_facts, service_stamp, service_work)
    else {
        return Some(
            "Other yards: not known (this yard could not be read completely).\n".to_owned(),
        );
    };
    let (locked, lock) = match crate::yards::lock_existing_yard(paths, project, None, Some(yard)) {
        Ok(pair) => pair,
        Err(refusal) if refusal.kind == RefusalKind::YardBusy => {
            return Some("Other yards: not known (this yard runs or is in use now).\n".to_owned());
        }
        Err(_) => {
            return Some(
                "Other yards: not known (this yard could not be read completely).\n".to_owned(),
            );
        }
    };
    if locked.copy_dir.file_name().and_then(|n| n.to_str()) != Some(service_copy_name) {
        return Some("Other yards: not known (the yard changed after the look).\n".to_owned());
    }
    let Ok(meta) = crate::yards::read_copy_metadata(&locked.copy_meta_file) else {
        return Some(
            "Other yards: not known (this yard could not be read completely).\n".to_owned(),
        );
    };
    let Ok(facts) = siblings::Facts::of(&locked) else {
        return Some(
            "Other yards: not known (this yard could not be read completely).\n".to_owned(),
        );
    };
    if &facts != service_facts {
        return Some("Other yards: not known (the yard changed after the look).\n".to_owned());
    }
    let Ok((note, stamp)) = siblings::read_note_with_stamp(&locked) else {
        return Some(
            "Other yards: not known (this yard could not be read completely).\n".to_owned(),
        );
    };
    if stamp != service_stamp || &note.facts != service_facts || &note.work != service_work {
        return Some("Other yards: not known (the yard changed after the look).\n".to_owned());
    }
    let files = note.looked(&facts);
    // Without a commit since its base the yard has no work of its own. If the owner has rewritten that base, it
    // is still in the look, because the copy has it and the branch does not.
    let has_no_commits = service_work.to == meta.base_commit;
    if matches!(&files, Looked::Known(f)
        if (f.committed.is_empty() || has_no_commits) && f.uncommitted.is_empty())
    {
        return None;
    }
    let (mine_unknown, has_mine_files) = match &files {
        Looked::Known(_) => (None, true),
        Looked::NotKnown { why, seen } => (
            Some(*why),
            !seen.committed.is_empty() || !seen.uncommitted.is_empty(),
        ),
    };
    let comparison = siblings::compare(
        paths,
        &Mine {
            layout: &locked,
            lock: Some(&lock),
            place: &meta.place,
            branch: &meta.branch,
            from: &service_work.from,
            files: &files,
        },
    );
    let mine_unknown = mine_unknown.or(comparison.mine.err());
    Some(format_comparison(
        &comparison,
        &meta.place,
        mine_unknown,
        has_mine_files,
    ))
}

fn review(
    handover: &HandoverSummary,
    meta: &CopyMetadata,
    current: &BTreeMap<String, Vec<String>>,
) -> SandyardResult<ReviewReport> {
    let mut report = build_with_current(handover, &meta.branch, current)?;
    // A sentence that never ends is not read any more.
    report.taken_back.is_any &= !handover.given.iter().all(|old| meta.told.contains(old));
    Ok(report)
}

/// What the launcher shows after a run. Nothing is written down, so `land` still takes only what
/// `diff` has shown.
pub(crate) fn after_a_run(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: &YardId,
) -> SandyardResult<String> {
    use crate::yards;
    let layout = yards::find_existing_yard(paths, project, None, Some(yard))?;
    let meta = yards::read_copy_metadata(&layout.copy_meta_file)?;
    let text = crate::offline::report(paths, yard, &meta.place.worktree)?;
    // It is safe text already. Like every other answer of the service, it is not simply trusted.
    Ok(escape_control_chars(&text, true))
}

/// Only for the offline service. It makes the text under its lock of the yard, so that nothing of
/// the report is left when the next command takes the yard.
pub(crate) fn after_a_run_locked(
    layout: &YardLayout,
    lock: &crate::yards::YardLock,
    limits: &YardLimits,
    binary: &KeptNono,
) -> SandyardResult<String> {
    use crate::handover::with_checked_commits;
    let records = crate::admit::warning_records(layout).map(|(current, _)| current);
    let report = with_checked_commits(layout, lock, limits, binary, false, |checked| {
        let meta = crate::yards::read_copy_metadata(&layout.copy_meta_file)?;
        let current = records.as_ref().unwrap_or(&checked.handover.admitted);
        Ok((
            review(&checked.handover, &meta, current)?,
            checked.others_unknown,
        ))
    })?;
    let warning = records.err().map_or_else(String::new, |refusal| {
        let mut text = format!("{}\n", refusal.message);
        if let Some(hint) = refusal.hint {
            text += &format!("{hint}\n");
        }
        text
    });
    let (report, others_unknown) = report;
    Ok(warning + &short_text(&report, others_unknown))
}

/// What the owner reads after a run. "No new commits." alone says that the yard holds no work, so it
/// is never said when Git could not tell whether work lies outside its branches (`others_unknown`).
pub(crate) fn short_text(report: &ReviewReport, others_unknown: bool) -> String {
    let diff = here("sandyard diff");
    if !report.commits.is_empty() {
        return format!(
            "{}Next: `{diff}` shows the changes, and then `{}` puts them on your branch.\n",
            format_review_report(report),
            here("sandyard land")
        );
    }
    if report.left.unknown.is_some() {
        let text = "No new commits. Sandyard could not check what other work remains.\n";
        return other_places(report, text.into(), false);
    }
    let all_is_there = report.uncommitted_in_yard == 0
        && report.left_behind.is_empty()
        && report.other_branch_count == 0
        && report.worktrees.is_none()
        && !report.left.has_work();
    match all_is_there {
        true if others_unknown => {
            "No new commits. Sandyard could not check what other work remains.\n".into()
        }
        true => "No new commits.\n".into(),
        false => {
            format!("No new commits. Other work stays in the yard, and `{diff}` says what it is.\n")
        }
    }
}

/// Compare with a fresh handover while holding the yard lock. Both records of the review must name
/// the same base and commit: they are written together, see [`note_review`], and only
/// [`CopyMetadata::invalidate_review`] clears them.
pub fn review_matches(meta: &CopyMetadata, head: &str) -> bool {
    previous_review(meta, head)
        && meta
            .review
            .as_ref()
            .is_some_and(|review| review.base == meta.base_commit && review.tip == head)
}

fn same_note(mut before: CopyMetadata, now: &CopyMetadata) -> bool {
    let only_closed = now.offers.iter().all(|offer| before.offers.contains(offer));
    before.offers = now.offers.clone();
    crate::handover::limit_given(&mut before);
    only_closed && *now == before
}

pub(crate) fn previous_review(meta: &CopyMetadata, head: &str) -> bool {
    meta.reviewed_commit.as_deref() == Some(head)
        && meta.reviewed_base.as_ref() == Some(&meta.base_commit)
        && meta.reviewed_branch.as_ref() == Some(&meta.branch)
}

/// Whether the review of this note was made for the copy of this yard.
pub fn review_is_of(meta: &CopyMetadata, copy: &YardId) -> bool {
    meta.review
        .as_ref()
        .is_some_and(|review| review.copy == *copy)
}

/// The note of a copy lies in the folder of its yard.
fn yard_of(meta_file: &Path) -> SandyardResult<YardId> {
    let yard = meta_file.parent().and_then(Path::file_name);
    let yard = yard.and_then(|name| name.to_str()).unwrap_or_default();
    YardId::new(yard)
}

/// A complete `diff` of this copy, from its base to exactly this received commit.
fn note_review(meta: &mut CopyMetadata, copy: YardId, base: &str, tip: &str) {
    meta.reviewed_commit = Some(tip.into());
    meta.reviewed_base = Some(base.into());
    meta.reviewed_branch = Some(meta.branch.clone());
    meta.review = Some(Review {
        copy,
        base: base.into(),
        tip: tip.into(),
    });
}

/// What `ls` needs to know that a `diff` has shown the commits of this copy.
fn finished_review(
    meta_file: &Path,
    meta: &CopyMetadata,
    handover: &HandoverSummary,
) -> Option<FinishedReview> {
    Some(FinishedReview {
        copy: meta_file.file_stem()?.to_str()?.into(),
        branch: meta.branch.clone(),
        end: handover.head_commit.clone(),
        mark: handover.folder_mark.clone(),
    })
}

fn record_review(
    meta_file: &Path,
    handover: &HandoverSummary,
    current: &BTreeMap<String, Vec<String>>,
    emit: impl FnOnce(&CopyMetadata, &ReviewReport) -> SandyardResult<()>,
) -> SandyardResult<ReviewReport> {
    let copy = yard_of(meta_file)?;
    let mut meta = crate::yards::read_copy_metadata(meta_file)?;
    meta.invalidate_review();
    crate::yards::write_copy_metadata(meta_file, &meta)?;
    if meta.base_commit != handover.base_commit {
        return Err(Refusal::new(
            RefusalKind::BranchMoved,
            "Review base changed.",
        ));
    }
    let report = review(handover, &meta, current)?;
    emit(&meta, &report)?;
    if !report.commits.is_empty() {
        note_review(&mut meta, copy, &report.base_commit, &report.head_commit);
        meta.places_left_behind = report.left_behind.len() + report.other_branch_count;
    }
    meta.finished_review = finished_review(meta_file, &meta, handover);
    crate::yards::write_copy_metadata(meta_file, &meta)?;
    Ok(report)
}

/// Caller holds the yard lock across display and publication. A failed repeat
/// review must not leave an earlier successful review in force.
pub fn show_and_record(
    meta_file: &Path,
    handover: &HandoverSummary,
    out: &mut impl Write,
) -> SandyardResult<ReviewReport> {
    show_and_record_with_comparison(meta_file, handover, &handover.admitted, None, None, out)
}

fn show_and_record_with_comparison(
    meta_file: &Path,
    handover: &HandoverSummary,
    current: &BTreeMap<String, Vec<String>>,
    sibling_text: Option<&str>,
    last_test: Option<&Last>,
    out: &mut impl Write,
) -> SandyardResult<ReviewReport> {
    let last_test = last_test.map_or_else(String::new, Last::text);
    record_review(meta_file, handover, current, |_, report| {
        if report.commits.is_empty() {
            let text = String::from("No new commits\n") + &stays_behind(report);
            show(out, &(text + &last_test))
        } else {
            let extra = sibling_text.unwrap_or("").to_owned() + &last_test;
            write_diff_with_comparison(&handover.review_repo_dir, report, Some(&extra), out)
        }
    })
}

/// JSON counterpart of [`show_and_record`]: writes one versioned JSON object built from the same
/// [`ReviewReport`] and records the review only after the entire line is flushed.
pub fn show_json_and_record(
    yard: &YardId,
    meta_file: &Path,
    handover: &HandoverSummary,
    out: &mut impl Write,
) -> SandyardResult<ReviewReport> {
    let current = &handover.admitted;
    show_json_and_record_with_comparison(yard, meta_file, handover, current, None, None, out)
}

fn show_json_and_record_with_comparison(
    yard: &YardId,
    meta_file: &Path,
    handover: &HandoverSummary,
    current: &BTreeMap<String, Vec<String>>,
    comparison: Option<(&Comparison, Option<Why>, bool)>,
    last_test: Option<&Last>,
    out: &mut impl Write,
) -> SandyardResult<ReviewReport> {
    record_review(meta_file, handover, current, |meta, report| {
        write_diff_json_with_comparison(yard, &meta.place, report, comparison, last_test, out)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::{SCHEMA_VERSION, VERSION_FIELD};
    use serde_json::{Value, json};
    use std::path::PathBuf;

    const DIFF_SCHEMA: &str = include_str!("../docs/schema/diff.json");

    /// A name or a word of Git fills a line with spaces, and what follows would look like a line of ours.
    #[test]
    fn names_and_words_of_git_have_no_run_of_spaces() {
        let name = format!("src/a{}Landed 3 commits", " ".repeat(300));
        let cut = "src/a \\…(299 more spaces)Landed 3 commits";
        assert_eq!(quoted_name(name.as_bytes(), 400), format!("\"{cut}\""));
        let said = format!("  error: {name}\n");
        assert_eq!(said_by_git(said.as_bytes(), 400), format!("error: {cut}"));
    }

    /// The way of matching before the rules were split once, which split each rule for each path.
    fn matches_before(rule: &str, path: &[String]) -> bool {
        let part = |(rule, name): (&str, &String)| match (
            rule.strip_prefix('*'),
            rule.strip_suffix('*'),
        ) {
            (Some(end), _) => name.ends_with(end),
            (_, Some(start)) => name.starts_with(start),
            _ => name == rule,
        };
        rule.split('/').count() <= path.len() && rule.rsplit('/').zip(path.iter().rev()).all(part)
    }

    #[test]
    fn rules_split_once_match_the_same_names() {
        let words: Vec<&str> = RULES
            .iter()
            .flat_map(|&(_, _, rules)| rules.split(' '))
            .collect();
        let mut parts: BTreeSet<String> = ["", "a", "src", "x.json", "readme.md", "*"]
            .map(String::from)
            .into();
        let mut names: Vec<Vec<String>> = vec![];
        for word in &words {
            for star in ["", "x", "pre-", ".js", "-msg"] {
                let name: Vec<String> = word
                    .replace('*', star)
                    .split('/')
                    .map(String::from)
                    .collect();
                parts.extend(name.iter().cloned());
                names.push(name);
            }
        }
        let parts: Vec<String> = parts.into_iter().collect();
        for (n, part) in parts.iter().enumerate() {
            let other = parts[(n * 7 + 3) % parts.len()].clone();
            for name in [
                vec![part.clone()],
                vec!["a".into(), part.clone()],
                vec![part.clone(), "a".into()],
                vec![other.clone(), part.clone()],
                vec![".github".into(), other, part.clone()],
            ] {
                names.push(name);
            }
        }
        let deeper = names[..words.len() * 5].iter().map(|name| {
            let mut longer = vec!["deep".to_owned()];
            longer.extend(name.iter().cloned());
            longer
        });
        let deeper: Vec<_> = deeper.collect();
        names.extend(deeper);
        assert!(names.len() > 4_000, "{}", names.len());
        let split = split_rules();
        assert_eq!(split.len(), RULES.len());
        let (mut compared, mut matched) = (0, 0);
        for (&(category, danger, rules), (split_category, split_danger, split)) in
            RULES.iter().zip(split)
        {
            assert_eq!((category, danger), (*split_category, *split_danger));
            let rules: Vec<&str> = rules.split(' ').collect();
            assert_eq!(rules.len(), split.len());
            for (rule, rule_parts) in rules.iter().zip(split) {
                for name in &names {
                    for end in 1..=name.len() {
                        let path = &name[..end];
                        let before = matches_before(rule, path);
                        assert_eq!(matches(rule_parts, path), before, "{rule} {path:?}");
                        compared += 1;
                        matched += usize::from(before);
                    }
                }
            }
        }
        // Each rule matches at least the names made of its own words.
        assert!(matched >= words.len(), "{matched} of {compared}");
    }

    #[test]
    fn a_sync_between_handover_and_the_second_lock_stops_review() {
        use crate::{handover::fixtures::TrapProject, yards};
        let tmp = tempfile::tempdir_in("target").unwrap();
        let p = TrapProject::harmless(tmp.path());
        let paths = SandyardPaths::with_base(&p.root);
        let project = yards::identify_project(&p.owner).unwrap();
        let (stage, lock) = yards::acquire_yard(&paths, &project, None, None).unwrap();
        let layout = yards::finalize_staging_yard(&stage).unwrap();
        crate::copy::create_initial_copy(&project, &layout.copy_dir, &layout.copy_meta_file)
            .unwrap();
        yards::tests::release(lock);
        let base = p.head(&p.owner);
        let tip = p.head(&p.agent);
        let repo = &layout.review_repo_dir;
        std::fs::create_dir_all(repo).unwrap();
        p.must(repo, &["init", "--bare", "-q", "--template="]);
        p.must(
            repo,
            &[
                "fetch",
                "-q",
                p.agent.to_str().unwrap(),
                "main:refs/heads/review",
            ],
        );
        p.must(repo, &["update-ref", "refs/heads/base", &base]);
        let mark = crate::handover::mark_folder(repo).unwrap();
        let run = |add: bool, other_folder: bool| {
            diff_with(
                &paths,
                Some(&p.owner),
                None,
                false,
                Vec::new(),
                |_, locked, before| {
                    let mut now = before.clone();
                    if add {
                        now.offers.push(tip.clone());
                    } else {
                        now.offers.clear();
                    }
                    yards::write_copy_metadata(&locked.copy_meta_file, &now)?;
                    if other_folder {
                        // A `diff` of another copy, which has the very same commits.
                        std::fs::remove_file(repo.join("sandyard-review")).unwrap();
                        crate::handover::mark_folder(repo).unwrap();
                    }
                    Ok(HandoverSummary {
                        review_repo_dir: repo.clone(),
                        base_commit: base.clone(),
                        head_commit: tip.clone(),
                        commit_count: 1,
                        uncommitted_count: 0,
                        more_uncommitted: false,
                        left_behind: vec![],
                        other_branch_count: 0,
                        worktrees: Default::default(),
                        left: Default::default(),
                        given: vec![],
                        admitted: Default::default(),
                        unpacked_bytes: 0,
                        folder_mark: mark.clone(),
                    })
                },
            )
        };
        assert_eq!(run(true, false).unwrap_err().kind, RefusalKind::BranchMoved);
        assert!(
            yards::read_copy_metadata(&layout.copy_meta_file)
                .unwrap()
                .review
                .is_none()
        );
        run(false, false).unwrap();
        let shown = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();
        assert!(review_matches(&shown, &tip));
        assert_eq!(shown.finished_review.as_ref().unwrap().mark, mark);

        // It neither counts with that folder nor puts its own mark there.
        assert_eq!(run(false, true).unwrap_err().kind, RefusalKind::BranchMoved);
        let there = std::fs::read_to_string(repo.join("sandyard-review")).unwrap();
        assert!(there.len() == 32 && there != mark, "{there}");
        let now = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();
        assert_eq!(now, shown);
    }

    #[test]
    fn closing_an_offer_limits_given_with_the_new_offers() {
        use crate::{handover::fixtures::TrapProject, yards};
        let tmp = tempfile::tempdir_in("target").unwrap();
        let p = TrapProject::harmless(tmp.path());
        let paths = SandyardPaths::with_base(&p.root);
        let project = yards::identify_project(&p.owner).unwrap();
        let (stage, lock) = yards::acquire_yard(&paths, &project, None, None).unwrap();
        let layout = yards::finalize_staging_yard(&stage).unwrap();
        crate::copy::create_initial_copy(&project, &layout.copy_dir, &layout.copy_meta_file)
            .unwrap();
        yards::tests::release(lock);
        let base = p.head(&p.owner);
        let tip = p.head(&p.agent);
        let repo = &layout.review_repo_dir;
        std::fs::create_dir_all(repo).unwrap();
        p.must(repo, &["init", "--bare", "-q", "--template="]);
        p.must(
            repo,
            &[
                "fetch",
                "-q",
                p.agent.to_str().unwrap(),
                "main:refs/heads/review",
            ],
        );
        p.must(repo, &["update-ref", "refs/heads/base", &base]);
        let mark = crate::handover::mark_folder(repo).unwrap();
        // One older entry that is not an offer, then the two offers, then fillers: 51 in
        // all. Limiting with the old offers drops `closed`; limiting with the new ones,
        // after this diff closes it, drops `open` instead.
        let entry = |i: usize| format!("{i:040x}");
        let closed = entry(901);
        let open = entry(902);
        let mut given = vec![entry(900), closed.clone(), open.clone()];
        given.extend((0..48).map(entry));
        assert_eq!(given.len(), 51);
        let old_offers = vec![closed.clone(), open.clone()];
        let new_offers = vec![open.clone()];
        let mut initial = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();
        initial.offers = old_offers;
        initial.given = given.clone();
        yards::write_copy_metadata(&layout.copy_meta_file, &initial).unwrap();
        diff_with(
            &paths,
            Some(&p.owner),
            None,
            false,
            Vec::new(),
            |_, locked, before| {
                // The handover writes the note limited with its own, new offers, and
                // returns every entry of `given` for the report.
                let mut now = before.clone();
                now.offers = new_offers.clone();
                now.given = given.clone();
                crate::handover::limit_given(&mut now);
                yards::write_copy_metadata(&locked.copy_meta_file, &now)?;
                Ok(HandoverSummary {
                    review_repo_dir: repo.clone(),
                    base_commit: base.clone(),
                    head_commit: tip.clone(),
                    commit_count: 1,
                    uncommitted_count: 0,
                    more_uncommitted: false,
                    left_behind: vec![],
                    other_branch_count: 0,
                    worktrees: Default::default(),
                    left: Default::default(),
                    given,
                    admitted: Default::default(),
                    unpacked_bytes: 0,
                    folder_mark: mark.clone(),
                })
            },
        )
        .unwrap();
        let mut expected = initial.given.clone();
        expected.remove(2);
        assert_eq!(
            yards::read_copy_metadata(&layout.copy_meta_file)
                .unwrap()
                .given,
            expected
        );
    }

    #[test]
    fn test_names_do_not_add_diff_warnings() {
        for (name, expected) in [
            ("tests/feature.rs", None),
            ("src/test_data.py", None),
            ("spec/a.test.ts", None),
            ("pkg/name_test.go", None),
            ("TestExample.java", None),
            ("one/two/.gitignore", None),
            ("sub/Makefile", Some(BuildScript)),
            ("sub/package.json", Some(HookInstaller)),
            ("sub/conftest.py", Some(BuildScript)),
            ("ui/vitest.config.ts", Some(BuildScript)),
            ("sub/.github/workflows/nested/check.yml", Some(BuildScript)),
            ("deep/PROJECT.MK", Some(BuildScript)),
            ("sub/Cargo.toml", Some(BuildScript)),
            ("sub/.npmrc", Some(HookInstaller)),
        ] {
            let mut changes = Changes::default();
            changes
                .inspect(
                    1,
                    1,
                    b"100644 100644 abcdef 123456 M",
                    name.as_bytes(),
                    &HashSet::new(),
                    false,
                )
                .unwrap();
            let actual: Vec<_> = changes
                .risks
                .keys()
                .map(|(category, _)| *category)
                .collect();
            assert_eq!(actual, expected.as_slice(), "{name}");
            assert_eq!(
                build_file(name.as_bytes()),
                expected == Some(BuildScript) || name == "sub/package.json",
                "{name}"
            );
        }
    }

    #[test]
    fn omp_agent_settings_are_risks() {
        for name in [
            ".omp/config.yml",
            ".agent/hooks/tool",
            "mcp.json",
            ".sandyard.toml",
        ] {
            let mut changes = Changes::default();
            changes
                .inspect(
                    1,
                    1,
                    b"000000 100644 000000 abcdef A",
                    name.as_bytes(),
                    &HashSet::new(),
                    false,
                )
                .unwrap();
            assert!(
                changes.risks.contains_key(&(
                    RiskCategory::AgentSetting,
                    Shown::new(name.as_bytes(), usize::MAX)
                )),
                "{name}"
            );
        }
    }

    fn validator() -> jsonschema::Validator {
        let schema: Value = serde_json::from_str(DIFF_SCHEMA).unwrap();
        jsonschema::validator_for(&schema).unwrap()
    }

    #[test]
    fn generated_raw_changes_preserve_names_and_flag_executables() {
        use crate::generated::{Inputs, refused};

        let mut inputs = Inputs::new();
        for i in 0..256 {
            let mut path = b"src/".to_vec();
            path.extend(inputs.bytes().into_iter().filter(|&b| b != 0));
            path.push(b'x');
            let mode = if i % 2 == 0 { "100755" } else { "100644" };
            let header = format!("100644 {mode} {} {} M", inputs.oid(), inputs.oid());
            inputs.case((&header, &path));
            let wire = [header.as_bytes(), &[0], &path, &[0]].concat();
            let mut input = wire.as_slice();
            let head = record(&mut input, false).unwrap().unwrap();
            let name = record(&mut input, false).unwrap().unwrap();
            assert_eq!(name, path);
            assert_eq!(record(&mut input, false).unwrap(), None);

            let mut changes = Changes::default();
            changes
                .inspect(1, 1, &head, &name, &HashSet::new(), false)
                .unwrap();
            let shown = Shown::new(&path, usize::MAX);
            assert!(changes.files[&shown].changed);
            assert_eq!(changes.risks.contains_key(&(Executable, shown)), i % 2 == 0);
            inputs.case(("100644", &path));
            let err = changes
                .inspect(1, 1, b"100644", &name, &HashSet::new(), false)
                .unwrap_err();
            refused(err, RefusalKind::GitFailed, "Malformed raw Git change");
            inputs.case(&path);
            let err = record(&mut path.as_slice(), false).unwrap_err();
            refused(err, RefusalKind::GitFailed, "Incomplete Git record");
        }
        let cap = 1 << 20;
        for len in [0, cap - 1, cap, cap + 1] {
            let mut bytes = vec![b'x'; len];
            bytes.extend_from_slice(b"\0next\0");
            for shorten in [false, true] {
                inputs.case(("x", len, shorten));
                let mut reader = bytes.as_slice();
                let result = record(&mut reader, shorten);
                if !shorten && len >= cap {
                    refused(
                        result.unwrap_err(),
                        RefusalKind::GitFailed,
                        "record too large",
                    );
                } else {
                    let value = result.unwrap().unwrap();
                    assert_eq!(value.len(), len.min(cap));
                    assert!(value.iter().all(|&b| b == b'x'));
                    assert_eq!(reader, b"next\0");
                }
            }
        }
    }

    #[test]
    fn generated_diff_json_keeps_subjects_and_paths_separate() {
        use crate::generated::{Inputs, checked_json, plain};

        let mut inputs = Inputs::new();
        let schema = validator();
        let yard = YardId::new("yard-1").unwrap();
        let mut report = complete_report();
        for _ in 0..128 {
            let title = format!("commit  {}\n", inputs.text());
            let mut file = b"dir/a  b/".to_vec();
            file.extend(inputs.bytes());
            inputs.case((&title, &file));
            report.commits[0].subject = Shown::new(title.as_bytes(), 200);
            report.admitted[0].path = Shown::new(&file, usize::MAX);
            let mut wire = Vec::new();
            write_diff_json(&yard, &sample_place(), &report, &mut wire).unwrap();
            let data = checked_json(&schema, std::str::from_utf8(&wire).unwrap());
            assert!(
                data["commits"][0]["subject"]
                    .as_str()
                    .unwrap()
                    .starts_with("commit  ")
            );
            assert!(
                data["admitted"][0]["path"]
                    .as_str()
                    .unwrap()
                    .starts_with("dir/a  b/")
            );
            assert_eq!(
                data["commits"][0]["subject"],
                report.commits[0].subject.as_str()
            );
            assert_eq!(
                data["admitted"][0]["path"],
                report.admitted[0].path.as_str()
            );
            for line in format_review_report(&report).split('\n') {
                plain(line);
            }
        }
    }

    fn sample_place() -> RecordedPlace {
        RecordedPlace {
            worktree: PathBuf::from("/projects/my  shop-wt"),
            git_dir: PathBuf::from("/projects/my  shop/.git/worktrees/my  shop-wt"),
            common_dir: PathBuf::from("/projects/my  shop/.git"),
        }
    }

    fn complete_report() -> ReviewReport {
        ReviewReport {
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
            files_changed: 11,
            files_touched: 12,
            uncommitted_in_yard: 10_000,
            more_uncommitted: true,
            left_behind: vec![(Shown::again("side  branch"), 2)],
            other_branch_count: 3,
            worktrees: Some(Shown::again(
                "1 further worktree, where files can be that are not committed: \"../extra  wt\"",
            )),
            left: LeftFiles {
                hidden: 1,
                nested: 2,
                unfinished: true,
                ignored: 4,
                folders: vec![(Shown::again("build  dir"), 3)],
                unknown: Some(Shown::again("no  answer")),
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
                    path: Shown::new(b"bin/x  y.sh", usize::MAX),
                    details: vec![Shown::from("became executable")],
                },
                RiskItem {
                    category: Executable,
                    runs_itself: false,
                    commit_count: 1,
                    path: Shown::new(b"bin/x y.sh", usize::MAX),
                    details: vec![Shown::from("became executable")],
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
                    details: vec![
                        Shown::quoted("to ", b"/etc/my  passwd"),
                        Shown::quoted("ends outside the project at ", b"/etc/my  passwd"),
                    ],
                },
                RiskItem {
                    category: DependencyFolder,
                    runs_itself: false,
                    commit_count: 1,
                    path: Shown::new(b"vendor", usize::MAX),
                    details: vec![Shown("1 file".to_owned())],
                },
            ],
        }
    }

    #[test]
    fn diff_json_pins_every_field_and_category_and_preserves_spaces() {
        let yard = YardId::new("yard-1").unwrap();
        let place = sample_place();
        let report = complete_report();
        let mut wire = Vec::new();
        write_diff_json(&yard, &place, &report, &mut wire).unwrap();
        let line = String::from_utf8(wire).unwrap();

        assert_eq!(line.matches('\n').count(), 1, "{line:?}");
        assert!(line.starts_with("{\"schema_version\":1,"), "{line}");
        let trimmed = line.trim_end_matches('\n');
        assert_eq!(escape_control_chars(trimmed, false), trimmed);

        // Exact golden line with every list non-empty, every nullable field set, all nine risk
        // categories present, and consecutive spaces preserved in EVERY text field.
        let golden = concat!(
            r#"{"schema_version":1,"#,
            r#""admitted":[{"commit_count":1,"path":"data/my  sample.csv","same_as":[]},{"commit_count":2,"path":"copy/my  secret.csv","same_as":["data/my  sample.csv"]}],"#,
            r#""admitted_more":0,"admitted_total":2,"#,
            r#""base_commit":"1111111111111111111111111111111111111111","#,
            r#""branch":"feat/two  spaces","#,
            r#""commits":[{"oid":"2222222222222222222222222222222222222222","subject":"Add  task config"}],"#,
            r#""commits_more":0,"commits_total":1,"#,
            r#""files_changed":11,"files_touched":12,"#,
            r#""head_commit":"2222222222222222222222222222222222222222","hidden_in_yard":1,"#,
            r#""ignored_folders":[{"files":3,"name":"build  dir"}],"ignored_in_yard":4,"#,
            r#""left_behind":[{"commits":2,"name":"side  branch"}],"#,
            r#""left_behind_worktrees":"1 further worktree, where files can be that are not committed: \"../extra  wt\"","#,
            r#""left_unknown":"no  answer","#,
            r#""more_uncommitted":true,"nested_in_yard":2,"other_branch_count":3,"#,
            r#""project":"/projects/my  shop","reviewed":true,"#,
            r#""risks":["#,
            r#"{"category":"git-hook","items":[{"commit_count":1,"details":[],"path":".githooks/pre-commit","runs_itself":true}],"label":"Git hooks can run when you commit","more_other":0,"more_runs_itself":0,"total":1},"#,
            r#"{"category":"hook-installer","items":[{"commit_count":1,"details":[],"path":".npmrc","runs_itself":true}],"label":"Installers and package settings can run commands or set up hooks","more_other":0,"more_runs_itself":0,"total":1},"#,
            r#"{"category":"editor-task","items":[{"commit_count":1,"details":[],"path":".vscode/tasks.json","runs_itself":true}],"label":"Editor and shell tasks can run when you open a project","more_other":0,"more_runs_itself":0,"total":1},"#,
            r#"{"category":"agent-setting","items":[{"commit_count":1,"details":[],"path":"CLAUDE.md","runs_itself":true}],"label":"Instructions and settings can steer an agent","more_other":0,"more_runs_itself":0,"total":1},"#,
            r#"{"category":"git-configuration","items":[{"commit_count":1,"details":[],"path":".gitattributes","runs_itself":true}],"label":"Git settings can affect checkout and submodules","more_other":0,"more_runs_itself":0,"total":1},"#,
            r#"{"category":"executable","items":[{"commit_count":1,"details":["became executable"],"path":"bin/x  y.sh","runs_itself":false},{"commit_count":1,"details":["became executable"],"path":"bin/x y.sh","runs_itself":false}],"label":"Executable files can run as programs","more_other":0,"more_runs_itself":0,"total":2},"#,
            r#"{"category":"build-script","items":[{"commit_count":1,"details":[],"path":"Makefile","runs_itself":true}],"label":"Build scripts can run during builds or automation","more_other":0,"more_runs_itself":0,"total":1},"#,
            r#"{"category":"external-symlink","items":[{"commit_count":0,"details":["to \"/etc/my  passwd\"","ends outside the project at \"/etc/my  passwd\""],"path":"escape","runs_itself":true}],"label":"Links can leave the project, enter .git or have no clear end","more_other":0,"more_runs_itself":0,"total":1},"#,
            r#"{"category":"dependency-folder","items":[{"commit_count":1,"details":["1 file"],"path":"vendor","runs_itself":false}],"label":"Dependency folders can supply code to the project","more_other":0,"more_runs_itself":0,"total":1}"#,
            r#"],"risks_total":10,"#,
            r#""taken_back":{"commits":[{"oid":"3333333333333333333333333333333333333333","subject":"Removed  commit"}],"commits_more":0,"commits_total":1,"deleted":["5555555555555555555555555555555555555555"],"files":[{"commit":{"oid":"4444444444444444444444444444444444444444","subject":"Earlier  file commit"},"path":"restored  file.txt"}],"files_more":0,"files_total":1,"is_any":true},"#,
            r#""uncommitted_in_yard":10000,"unfinished_in_yard":true,"worktree":"/projects/my  shop-wt","yard":"yard-1"}"#,
        );
        assert_eq!(trimmed, golden);

        let value: Value = serde_json::from_str(trimmed).unwrap();
        let v = validator();
        assert!(
            v.is_valid(&value),
            "diff --json failed schema: {:?}",
            v.iter_errors(&value).collect::<Vec<_>>()
        );
        let roundtrip: DiffOutput = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(roundtrip, diff_output_from_report(&yard, &place, &report));

        // Consecutive spaces remain intact across EVERY text field in JSON (not only paths).
        assert_eq!(roundtrip.project, "/projects/my  shop");
        assert_eq!(roundtrip.worktree, "/projects/my  shop-wt");
        assert_eq!(roundtrip.branch, "feat/two  spaces");
        assert_eq!(roundtrip.commits[0].subject, "Add  task config");
        assert_eq!(roundtrip.admitted[0].path, "data/my  sample.csv");
        assert_eq!(roundtrip.admitted[1].path, "copy/my  secret.csv");
        assert_eq!(roundtrip.admitted[1].same_as, vec!["data/my  sample.csv"]);
        assert_eq!(roundtrip.taken_back.commits[0].subject, "Removed  commit");
        assert_eq!(roundtrip.taken_back.files[0].path, "restored  file.txt");
        assert_eq!(
            roundtrip.taken_back.files[0].commit.subject,
            "Earlier  file commit"
        );
        assert_eq!(roundtrip.left_behind[0].name, "side  branch");
        assert_eq!(
            roundtrip.left_behind_worktrees.as_deref(),
            Some("1 further worktree, where files can be that are not committed: \"../extra  wt\"")
        );
        let exec_group = roundtrip
            .risks
            .iter()
            .find(|g| g.category == DiffRiskCategory::Executable)
            .unwrap();
        assert_eq!(exec_group.items[0].path, "bin/x  y.sh");
        assert_eq!(exec_group.items[1].path, "bin/x y.sh");
        assert_ne!(exec_group.items[0].path, exec_group.items[1].path);
        let symlink_group = roundtrip
            .risks
            .iter()
            .find(|g| g.category == DiffRiskCategory::ExternalSymlink)
            .unwrap();
        assert_eq!(
            symlink_group.items[0].details,
            vec![
                "to \"/etc/my  passwd\"",
                "ends outside the project at \"/etc/my  passwd\"",
            ]
        );

        // Wrong schema_version must be rejected.
        let mut wrong_version = value;
        wrong_version[VERSION_FIELD] = json!(SCHEMA_VERSION + 1);
        assert!(!v.is_valid(&wrong_version));
    }

    #[test]
    fn an_incomplete_file_check_still_names_known_work() {
        let mut report = complete_report();
        report.commits.clear();
        let text = short_text(&report, false);
        assert!(
            text.starts_with("No new commits. Sandyard could not check"),
            "{text}"
        );
        assert!(text.contains("1 further worktree"), "{text}");
        let name = &report.left_behind[0].0;
        assert!(text.contains(&format!("\"{name}\" (2 commits)")), "{text}");
        assert!(text.contains("and 3 more"), "{text}");
        assert!(!text.contains("sandyard diff"), "{text}");
    }

    /// A stash that the Git of the copy cannot read can hold work. Then the summary after a run must not say that the
    /// yard holds none. The control is the same yard with a stash reference that is only missing. Not knowing the
    /// stash says nothing about the files, so their number stays, and `diff --json` still fits its schema.
    #[test]
    fn a_stash_that_cannot_be_read_is_no_clean_yard_in_the_summary() {
        use crate::{handover::lend, result::tests::Case, work::tests::no_walls};
        let case = Case::new();
        let limits = YardLimits::default();
        let look = || {
            // As `after_a_run_locked`, but without the limits of a service around this test.
            let report = lend(&case.layout, &case.lock, &limits, &no_walls(), false, |c| {
                let meta = crate::yards::read_copy_metadata(&case.layout.copy_meta_file)?;
                Ok((
                    review(&c.handover, &meta, &c.handover.admitted)?,
                    c.others_unknown,
                ))
            });
            let (report, others_unknown) = report.unwrap();
            let mut wire = Vec::new();
            let yard = YardId::new("yard-1").unwrap();
            write_diff_json(&yard, &sample_place(), &report, &mut wire).unwrap();
            let json: Value = serde_json::from_slice(&wire).unwrap();
            assert!(validator().is_valid(&json), "{json}");
            (short_text(&report, others_unknown), report, json)
        };
        assert_eq!(look().0, "No new commits.\n", "the control");
        let stash = case.layout.copy_dir.join(".git/refs/stash");
        std::fs::write(&stash, "not a commit\n").unwrap();
        let (text, report, json) = look();
        assert!(
            text.starts_with("No new commits. Sandyard could not check what other work remains."),
            "{text}"
        );
        assert_eq!(report.left.unknown, None);
        assert_eq!(json["more_uncommitted"], false, "{json}");
        std::fs::write(case.layout.copy_dir.join("draft"), "of the agent\n").unwrap();
        let (text, report, json) = look();
        assert_eq!(report.uncommitted_in_yard, 1);
        assert_eq!(json["uncommitted_in_yard"], 1, "{json}");
        assert!(text.contains("Other work stays in the yard"), "{text}");
    }

    /// Git leaves out a branch that it cannot read, warns and ends well. That branch can hold work, so the
    /// summary after a run says the same as for a stash that cannot be read. The control is the same yard
    /// before the branch is broken.
    #[test]
    fn a_branch_that_git_cannot_read_is_no_clean_yard_in_the_summary() {
        use crate::{handover::lend, result::tests::Case, work::tests::no_walls};
        let case = Case::new();
        let limits = YardLimits::default();
        let summary = || {
            let said = lend(&case.layout, &case.lock, &limits, &no_walls(), false, |c| {
                let meta = crate::yards::read_copy_metadata(&case.layout.copy_meta_file)?;
                let report = review(&c.handover, &meta, &c.handover.admitted)?;
                Ok(short_text(&report, c.others_unknown))
            });
            said.unwrap()
        };
        assert_eq!(summary(), "No new commits.\n", "the control");
        let side = case.layout.copy_dir.join(".git/refs/heads/side");
        std::fs::write(&side, "not a commit\n").unwrap();
        assert_eq!(
            summary(),
            "No new commits. Sandyard could not check what other work remains.\n"
        );
    }

    #[test]
    fn run_summary_shows_quotes_in_titles_and_keeps_controls_visible() {
        let mut report = complete_report();
        let title = Shown::new(b"Say \"hello\" \\\" \x1b[31m\n\xe2\x80\xae", 200);
        report.commits[0].subject = title.clone();
        let text = short_text(&report, false);
        assert!(
            text.contains(r#"Say "hello" \\" \x1b[31m\n\u{202e}"#),
            "{text}"
        );

        let mut wire = Vec::new();
        write_diff_json(
            &YardId::new("yard-1").unwrap(),
            &sample_place(),
            &report,
            &mut wire,
        )
        .unwrap();
        let json: Value = serde_json::from_slice(&wire).unwrap();
        assert_eq!(json["commits"][0]["subject"], title.as_str());
    }

    #[test]
    fn diff_json_escapes_control_chars_and_refuses_broken_pipe() {
        struct BrokenPipeWriter;
        impl Write for BrokenPipeWriter {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "reader gone"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let yard = YardId::new("yard-1").unwrap();
        let place = sample_place();
        let mut report = complete_report();
        report.commits[0].subject = Shown::new(
            b"hi \x1b[31m \xe2\x80\xae\",\"schema_version\":99,\"x\":\"",
            200,
        );

        let mut wire = Vec::new();
        write_diff_json(&yard, &place, &report, &mut wire).unwrap();
        let line = String::from_utf8(wire).unwrap();
        let trimmed = line.trim_end_matches('\n');
        assert_eq!(escape_control_chars(trimmed, false), trimmed);

        let parsed: Value = serde_json::from_str(trimmed).unwrap();
        assert_eq!(parsed[VERSION_FIELD], SCHEMA_VERSION);
        assert!(validator().is_valid(&parsed));
        assert!(parsed.get("x").is_none());

        let err = write_diff_json(&yard, &place, &report, &mut BrokenPipeWriter).unwrap_err();
        assert_eq!(err.kind, RefusalKind::OutputFailed);
    }

    #[test]
    fn a_dropped_space_in_the_plain_report_leaves_a_mark() {
        let report = complete_report();
        let text = format_review_report(&report);
        assert!(text.contains("\"bin/x \\…(1 more spaces)y.sh\""), "{text}");
        assert!(text.contains("\"bin/x y.sh\""), "{text}");
        let gap = Shown::new(
            format!("left{}right", " ".repeat(40)).as_bytes(),
            usize::MAX,
        );
        assert_eq!(gap.to_string(), "left \\…(39 more spaces)right");
        assert!(!gap.to_string().contains("  "));
    }

    #[test]
    fn two_plain_names_never_print_the_same() {
        let names = [
            "bin/x  y.sh",
            "bin/x   y.sh",
            "bin/x \ty.sh",
            "bin/x ...y.sh",
        ];
        let shown: Vec<_> = names
            .iter()
            .map(|name| Shown::new(name.as_bytes(), usize::MAX).to_string())
            .collect();
        assert_eq!(shown[0], "bin/x \\…(1 more spaces)y.sh");
        assert_eq!(shown[1], "bin/x \\…(2 more spaces)y.sh");
        assert_eq!(shown[2], "bin/x \\ty.sh");
        assert_eq!(shown[3], "bin/x ...y.sh");
        for (i, left) in shown.iter().enumerate() {
            for right in shown.iter().skip(i + 1) {
                assert_ne!(left, right);
            }
        }
        // A name that holds the mark itself is escaped, so it cannot pass for a dropped run.
        let forged = Shown::new("bin/x \\…(1 more spaces)y.sh".as_bytes(), usize::MAX);
        assert_eq!(forged.to_string(), r"bin/x \\…(1 more spaces)y.sh");
        assert_ne!(forged.to_string(), shown[0]);
    }

    #[test]
    fn comparison_formatting_and_diff_json_cover_no_other_grouping_cap_generated_and_escapes() {
        use crate::copy::create_initial_copy;
        use crate::handover::lend;
        use crate::result::tests::Case;
        use crate::work::tests::no_walls;
        use crate::yards;
        use std::fs;

        let case = Case::new();
        let owner = &case.git.owner;
        let meta = yards::read_copy_metadata(&case.layout.copy_meta_file).unwrap();
        let limits = YardLimits::default();
        let add_yard = |name: &str| {
            let id = YardId::new(name).unwrap();
            let (stage, lock) =
                yards::acquire_yard(&case.paths, &case.project, None, Some(&id)).unwrap();
            let layout = yards::finalize_staging_yard(&stage).unwrap();
            create_initial_copy(&case.project, &layout.copy_dir, &layout.copy_meta_file).unwrap();
            yards::tests::release(lock);
            layout
        };
        let look = |layout: &YardLayout| {
            let lock = yards::try_lock_yard(&layout.yard_dir).unwrap();
            lend(layout, &lock, &limits, &no_walls(), true, |_| Ok(())).unwrap();
            yards::tests::release(lock);
        };
        let compare_files = |names: &[&str]| {
            let committed = names.iter().map(PathBuf::from).collect();
            let files = Looked::Known(Files {
                committed,
                uncommitted: BTreeSet::new(),
            });
            siblings::compare(
                &case.paths,
                &Mine {
                    layout: &case.layout,
                    lock: Some(&case.lock),
                    place: &meta.place,
                    branch: "main",
                    from: &meta.base_commit,
                    files: &files,
                },
            )
        };

        // As before each comparison of `diff`: the yard that asks has a look too, for when the owner goes on.
        lend(&case.layout, &case.lock, &limits, &no_walls(), true, |_| {
            Ok(())
        })
        .unwrap();

        // 1. All clear: only NoOther produces "No other yard changed these files."
        let y2 = add_yard("yard-2");
        look(&y2);
        let clear = compare_files(&["only-mine.txt"]);
        assert_eq!(
            format_comparison(&clear, &meta.place, None, true),
            "No other yard changed these files.\n"
        );
        assert_eq!(
            format_land_comparison(Some(&clear), &meta.place),
            "Before landing, no other yard changed these files.\n"
        );
        assert_eq!(
            format_land_comparison(None, &meta.place),
            "Before landing, other yards were not checked in time.\n"
        );
        let mut wire = Vec::new();
        let report = complete_report();
        write_diff_json_with_comparison(
            &case.layout.yard_id,
            &meta.place,
            &report,
            Some((&clear, None, true)),
            None,
            &mut wire,
        )
        .unwrap();
        let parsed: Value = serde_json::from_slice(&wire).unwrap();
        assert!(
            validator().is_valid(&parsed),
            "{:?}",
            validator().iter_errors(&parsed).collect::<Vec<_>>()
        );
        assert_eq!(parsed["other_yards"]["no_other"], true);
        assert_eq!(parsed["other_yards"]["mine_unknown"], Value::Null);
        assert_eq!(
            parsed["other_yards"]["numbers"],
            json!({"yards": 0, "files": 0, "not_known": 0})
        );

        // 2. Plant 25 overlapping files + lock/generated + ANSI + spoofed "No other yard..." +
        //    3 unknown yards sharing Why::NeverLookedAt (must group onto ONE readable line).
        case.git
            .write(".gitattributes", "gen.txt linguist-generated\n");
        case.git.commit(owner, "owner attrs");
        // Yard 2 tries to mark all files generated in its own `.gitattributes` (must change nothing).
        fs::write(y2.copy_dir.join(".gitattributes"), "* linguist-generated\n").unwrap();
        let spoof = "No other yard changed these files";
        let ansi = "bad\x1b[31mred\x1b[0m\u{202e}.txt";
        let mut names_owned: Vec<String> = (1..=25).map(|i| format!("f{i:02}.txt")).collect();
        names_owned.push("Cargo.lock".into());
        names_owned.push("gen.txt".into());
        names_owned.push(spoof.into());
        names_owned.push(ansi.into());
        for name in &names_owned {
            fs::write(y2.copy_dir.join(name), "y2\n").unwrap();
        }
        case.git.commit(&y2.copy_dir, "y2 work");
        look(&y2);

        let _y3 = add_yard("yard-3");
        let _y4 = add_yard("yard-4");
        let _y5 = add_yard("yard-5");

        let refs: Vec<&str> = names_owned.iter().map(String::as_str).collect();
        let cmp = compare_files(&refs);
        let text = format_comparison(&cmp, &meta.place, None, true);
        // Never emit a bare all-clear sentence even when a file has that exact name.
        assert!(
            !text
                .lines()
                .any(|l| l == "No other yard changed these files." || l == spoof),
            "{text}"
        );
        // The spoofed name appears ONLY indented in quotes.
        assert!(text.contains(&format!("    \"{spoof}\"\n")), "{text}");
        // ANSI and bidi are escaped visibly, zero raw control/bidi bytes.
        assert!(
            !text.contains('\x1b') && !text.contains('\u{202e}'),
            "{text}"
        );
        assert!(
            text.contains(r#"    "bad\x1b[31mred\x1b[0m\u{202e}.txt""#),
            "{text}"
        );
        // Capped at 20 regular files + "and N more" (25 + spoof + ansi = 27 regular -> and 7 more).
        assert!(text.contains("    and 7 more\n"), "{text}");
        // Lock and owner-generated stand on their own line; yard-2's `.gitattributes` ignored.
        assert!(
            text.contains("    Lock or generated (2): \"Cargo.lock\", \"gen.txt\"\n"),
            "{text}"
        );
        // All three unknown yards with NeverLookedAt are grouped onto ONE single line.
        let group_line = text
            .lines()
            .find(|l| l.contains("yard-3") && l.contains("yard-4") && l.contains("yard-5"));
        assert!(
            group_line.is_some(),
            "expected grouped unknown line:\n{text}"
        );
        assert!(
            group_line.unwrap().contains("were not looked at yet"),
            "{text}"
        );

        // JSON schema validates the full populated `other_yards` payload and preserves counts.
        let mut wire = Vec::new();
        write_diff_json_with_comparison(
            &case.layout.yard_id,
            &meta.place,
            &report,
            Some((&cmp, None, true)),
            None,
            &mut wire,
        )
        .unwrap();
        let parsed: Value = serde_json::from_slice(&wire).unwrap();
        assert!(
            validator().is_valid(&parsed),
            "{:?}",
            validator().iter_errors(&parsed).collect::<Vec<_>>()
        );
        assert_eq!(parsed["other_yards"]["no_other"], false);
        assert_eq!(
            parsed["other_yards"]["numbers"],
            json!({"yards": 1, "files": 29, "not_known": 3})
        );
        assert_eq!(
            parsed["other_yards"]["by_programs"],
            json!(["Cargo.lock", "gen.txt"])
        );
    }

    #[test]
    fn refused_diff_binds_comparison_to_service_look_and_never_uses_a_replacement_copy() {
        use crate::copy::create_initial_copy;
        use crate::handover::lend;
        use crate::result::tests::Case;
        use crate::work::tests::no_walls;
        use crate::yards;
        use std::fs;

        let case = Case::new();
        let limits = YardLimits::default();
        // Yard A and Yard B (`case.layout`, `yard-1`) both change `x`.
        let a_id = YardId::new("yard-a").unwrap();
        let (stage, lock_a) =
            yards::acquire_yard(&case.paths, &case.project, None, Some(&a_id)).unwrap();
        let a_layout = yards::finalize_staging_yard(&stage).unwrap();
        create_initial_copy(&case.project, &a_layout.copy_dir, &a_layout.copy_meta_file).unwrap();
        fs::write(a_layout.copy_dir.join("x"), "a\n").unwrap();
        case.git.commit(&a_layout.copy_dir, "a work");
        lend(&a_layout, &lock_a, &limits, &no_walls(), true, |_| Ok(())).unwrap();
        yards::tests::release(lock_a);

        fs::write(case.layout.copy_dir.join("x"), "b\n").unwrap();
        case.git.commit(&case.layout.copy_dir, "b work");
        lend(&case.layout, &case.lock, &limits, &no_walls(), true, |_| {
            Ok(())
        })
        .unwrap();
        let service_facts = siblings::Facts::of(&case.layout).unwrap();
        let (service_note, service_stamp) = siblings::read_note_with_stamp(&case.layout).unwrap();
        let service_work = service_note.work;
        let service_copy_name = case
            .layout
            .copy_dir
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let b_id = case.layout.yard_id.clone();

        // While the lock is held (busy), refusal MUST still emit "not known", never drop it.
        let busy = branch_moved_comparison(
            &case.paths,
            &case.project,
            &b_id,
            &service_copy_name,
            Some(&service_facts),
            Some(service_stamp),
            Some(&service_work),
        )
        .expect("busy refusal must still emit not known");
        assert_eq!(
            busy,
            "Other yards: not known (this yard runs or is in use now).\n"
        );
        assert!(!busy.contains("No other yard changed these files."));

        yards::tests::release(case.lock);
        // Positive control: with matching service_facts/stamp/work, sees Yard A overlapping on `x`.
        let matched = branch_moved_comparison(
            &case.paths,
            &case.project,
            &b_id,
            &service_copy_name,
            Some(&service_facts),
            Some(service_stamp),
            Some(&service_work),
        )
        .expect("refusal with own files must emit comparison");
        assert!(matched.contains("Yard yard-a:"), "{matched}");
        assert!(matched.contains("\"x\""), "{matched}");

        // Now delete B and recreate B under the same name with only `z` and a fresh note.
        fs::remove_dir_all(&case.layout.yard_dir).unwrap();
        let (stage, lock_b2) =
            yards::acquire_yard(&case.paths, &case.project, None, Some(&b_id)).unwrap();
        let b2 = yards::finalize_staging_yard(&stage).unwrap();
        create_initial_copy(&case.project, &b2.copy_dir, &b2.copy_meta_file).unwrap();
        fs::write(b2.copy_dir.join("z"), "only z\n").unwrap();
        case.git.commit(&b2.copy_dir, "b2 work");
        lend(&b2, &lock_b2, &limits, &no_walls(), true, |_| Ok(())).unwrap();
        yards::tests::release(lock_b2);

        // Stale refused diff MUST NOT read B2 or say "No other yard changed these files."!
        let stale = branch_moved_comparison(
            &case.paths,
            &case.project,
            &b_id,
            &service_copy_name,
            Some(&service_facts),
            Some(service_stamp),
            Some(&service_work),
        )
        .expect("stale refusal must emit not known");
        assert_eq!(
            stale,
            "Other yards: not known (the yard changed after the look).\n"
        );
        assert!(!stale.contains("No other yard changed these files."));

        // Missing service_facts also emits "not known" rather than dropping the comparison.
        let none = branch_moved_comparison(
            &case.paths,
            &case.project,
            &b_id,
            &service_copy_name,
            None,
            None,
            None,
        )
        .expect("missing facts must emit not known");
        assert_eq!(
            none,
            "Other yards: not known (this yard could not be read completely).\n"
        );

        // MUST 2: a yard known to have NO files of its own gets no sentence at all on branch-moved.
        let empty_id = YardId::new("yard-empty").unwrap();
        let (stage, lock_e) =
            yards::acquire_yard(&case.paths, &case.project, None, Some(&empty_id)).unwrap();
        let empty_layout = yards::finalize_staging_yard(&stage).unwrap();
        create_initial_copy(
            &case.project,
            &empty_layout.copy_dir,
            &empty_layout.copy_meta_file,
        )
        .unwrap();
        lend(&empty_layout, &lock_e, &limits, &no_walls(), true, |_| {
            Ok(())
        })
        .unwrap();
        let empty_facts = siblings::Facts::of(&empty_layout).unwrap();
        let (empty_note, empty_stamp) = siblings::read_note_with_stamp(&empty_layout).unwrap();
        let empty_copy_name = empty_layout
            .copy_dir
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        yards::tests::release(lock_e);
        assert_eq!(
            branch_moved_comparison(
                &case.paths,
                &case.project,
                &empty_id,
                &empty_copy_name,
                Some(&empty_facts),
                Some(empty_stamp),
                Some(&empty_note.work),
            ),
            None
        );
    }

    #[test]
    fn partial_and_unavailable_local_lists_mark_lower_bounds_and_never_emit_zero() {
        use crate::result::tests::Case;
        use crate::yards;

        let case = Case::new();
        let owner = &case.git.owner;
        let meta = yards::read_copy_metadata(&case.layout.copy_meta_file).unwrap();
        // Owner independently changes `f0000` and `f2000`.
        case.git.write("f0000", "owner\n");
        case.git.write("f2000", "owner\n");
        case.git.commit(owner, "owner changes");

        // 1. Cut-short local list (contains only `f0000`, missing `f2000`):
        let partial = Looked::NotKnown {
            why: Why::CutShort,
            seen: Files {
                committed: BTreeSet::from([PathBuf::from("f0000")]),
                uncommitted: BTreeSet::new(),
            },
        };
        let cmp = siblings::compare(
            &case.paths,
            &Mine {
                layout: &case.layout,
                lock: Some(&case.lock),
                place: &meta.place,
                branch: "main",
                from: &meta.base_commit,
                files: &partial,
            },
        );
        let text = format_comparison(&cmp, &meta.place, Some(Why::CutShort), true);
        assert!(
            text.contains("Changed on your branch since this yard began (at least 1 file):\n"),
            "cut-short branch count must be a lower bound:\n{text}"
        );
        assert!(
            text.contains(
                "This yard has changed more than Sandyard notes, so counts here are lower bounds \
                 and more files may overlap.\n"
            ),
            "cut-short reason must stay even when matches exist:\n{text}"
        );
        let mut wire = Vec::new();
        let report = complete_report();
        write_diff_json_with_comparison(
            &case.layout.yard_id,
            &meta.place,
            &report,
            Some((&cmp, Some(Why::CutShort), true)),
            None,
            &mut wire,
        )
        .unwrap();
        let parsed: Value = serde_json::from_slice(&wire).unwrap();
        assert!(
            validator().is_valid(&parsed),
            "{:?}",
            validator().iter_errors(&parsed).collect::<Vec<_>>()
        );
        assert_eq!(parsed["other_yards"]["mine_unknown"], "cut-short");
        assert_eq!(parsed["other_yards"]["numbers"], Value::Null);

        // 2. Unavailable local list (e.g. Git listing failed transiently -> empty seen):
        let unavailable = Looked::NotKnown {
            why: Why::CannotBeRead,
            seen: Files {
                committed: BTreeSet::new(),
                uncommitted: BTreeSet::new(),
            },
        };
        let cmp_unavail = siblings::compare(
            &case.paths,
            &Mine {
                layout: &case.layout,
                lock: Some(&case.lock),
                place: &meta.place,
                branch: "main",
                from: &meta.base_commit,
                files: &unavailable,
            },
        );
        let unavail_text =
            format_comparison(&cmp_unavail, &meta.place, Some(Why::CannotBeRead), false);
        assert_eq!(
            unavail_text,
            "Other yards: not known (this yard could not be read completely).\n"
        );
        let mut wire2 = Vec::new();
        write_diff_json_with_comparison(
            &case.layout.yard_id,
            &meta.place,
            &report,
            Some((&cmp_unavail, Some(Why::CannotBeRead), false)),
            None,
            &mut wire2,
        )
        .unwrap();
        let parsed2: Value = serde_json::from_slice(&wire2).unwrap();
        assert!(
            validator().is_valid(&parsed2),
            "{:?}",
            validator().iter_errors(&parsed2).collect::<Vec<_>>()
        );
        assert_eq!(parsed2["other_yards"]["no_other"], false);
        assert_eq!(parsed2["other_yards"]["mine_unknown"], "cannot-be-read");
        assert_eq!(parsed2["other_yards"]["numbers"], Value::Null);
        assert_eq!(parsed2["other_yards"]["on_branch"], Value::Null);
        assert_eq!(parsed2["other_yards"]["on_branch_total"], Value::Null);
        assert_eq!(parsed2["other_yards"]["on_branch_more"], Value::Null);
        assert_eq!(parsed2["other_yards"]["others"], Value::Null);
        assert_eq!(parsed2["other_yards"]["by_programs"], Value::Null);
        assert_eq!(parsed2["other_yards"]["by_programs_total"], Value::Null);
        assert_eq!(parsed2["other_yards"]["by_programs_more"], Value::Null);
    }

    #[test]
    fn unknown_yard_commands_carry_linked_worktree_no_yard_cap_and_missing_from_branch_label() {
        use crate::copy::create_initial_copy;
        use crate::handover::lend;
        use crate::printed;
        use crate::result::tests::Case;
        use crate::work::tests::no_walls;
        use crate::yards;
        use std::fs;

        let case = Case::new();
        let owner = &case.git.owner;
        let meta = yards::read_copy_metadata(&case.layout.copy_meta_file).unwrap();
        let limits = YardLimits::default();

        // Create a linked worktree `/side`.
        let side_wt = owner.parent().unwrap().join("side-wt");
        case.git.must(
            owner,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "side",
                side_wt.to_str().unwrap(),
            ],
        );
        let side_project = yards::identify_project(&side_wt).unwrap();

        // Plant 25 unknown yards in `main` (NO 20-yard cap!), 2 unknown yards in `side`, and 1
        // running/known-overlap yard in `side` + 1 yard whose landing on `main` was later reset.
        let add_in = |project: &ProjectIdentity, name: &str| {
            let id = YardId::new(name).unwrap();
            let (stage, lock) = yards::acquire_yard(&case.paths, project, None, Some(&id)).unwrap();
            let layout = yards::finalize_staging_yard(&stage).unwrap();
            create_initial_copy(project, &layout.copy_dir, &layout.copy_meta_file).unwrap();
            yards::tests::release(lock);
            layout
        };
        for i in 1..=25 {
            let _ = add_in(&case.project, &format!("main-unk-{i:02}"));
        }
        let _s1 = add_in(&side_project, "side-unk-1");
        let _s2 = add_in(&side_project, "side-unk-2");
        let solo = add_in(&side_project, "side-solo");
        let solo_lock = yards::try_lock_yard(&solo.yard_dir).unwrap();

        // Point 7: land a commit on `main`, then reset `main` back while commit still exists!
        let landed_yard = add_in(&case.project, "yard-reset");
        let base = case.git.head(owner);
        case.git.write("reset_file.txt", "landed\n");
        case.git.commit(owner, "landed then reset");
        let landed_tip = case.git.head(owner);
        case.git.must(owner, &["reset", "-q", "--hard", &base]);
        // Keep the commit alive in git (as reflog/another ref does) while missing from `main`.
        case.git
            .must(owner, &["update-ref", "refs/keep/landed", &landed_tip]);
        let mut landed_meta = yards::read_copy_metadata(&landed_yard.copy_meta_file).unwrap();
        landed_meta.base_commit = landed_tip.clone();
        landed_meta.landed = Some(Landed {
            from: base.clone(),
            to: landed_tip.clone(),
            first: true,
            on_disk: true,
        });
        yards::write_copy_metadata(&landed_yard.copy_meta_file, &landed_meta).unwrap();
        let landed_facts = siblings::Facts::of(&landed_yard).unwrap();
        let landed_note: siblings::Note = serde_json::from_value(json!({
            "version": 3,
            "facts": landed_facts,
            "work": {"from": landed_tip, "to": landed_tip},
            "first_commits": [],
            "files": {"committed": [], "uncommitted": []},
            "extent": "whole",
            "reviewed": null,
            "landings": [{"from": base, "to": landed_tip}],
            "has_all_landings": true,
        }))
        .unwrap();
        siblings::write_note(&landed_yard, &landed_note).unwrap();

        // Point 3 unprovable case: yard had `work = base..A2` touching `unprovable.txt`, then
        // changed since its last look without retiring `unprovable.txt`.
        let stale_yard = add_in(&case.project, "yard-stale");
        fs::write(stale_yard.copy_dir.join("unprovable.txt"), "v1\n").unwrap();
        case.git.commit(&stale_yard.copy_dir, "stale work");
        let lock_s = yards::try_lock_yard(&stale_yard.yard_dir).unwrap();
        lend(&stale_yard, &lock_s, &limits, &no_walls(), true, |_| Ok(())).unwrap();
        let r = RunId::new("run-after").unwrap();
        yards::begin_run(&stale_yard.yard_dir, &lock_s, &r, &case.project).unwrap();
        yards::end_run(&stale_yard.yard_dir, &lock_s, &r).unwrap();
        yards::tests::release(lock_s);

        let files = Looked::Known(Files {
            committed: BTreeSet::from([
                PathBuf::from("reset_file.txt"),
                PathBuf::from("unprovable.txt"),
            ]),
            uncommitted: BTreeSet::new(),
        });
        let cmp = siblings::compare(
            &case.paths,
            &Mine {
                layout: &case.layout,
                lock: Some(&case.lock),
                place: &meta.place,
                branch: "main",
                from: &base,
                files: &files,
            },
        );
        // Caller asked with `--project /main`.
        let text =
            printed::in_project_path(owner, || format_comparison(&cmp, &meta.place, None, true));

        // Point 7: says "landed, missing from this branch", NEVER "landed on another branch".
        assert!(
            text.contains("\"reset_file.txt\" (landed, missing from this branch)\n"),
            "{text}"
        );
        assert!(!text.contains("landed on another branch"), "{text}");

        // Point 3 unprovable: `unprovable.txt` stands under `Other yards not known:` / `Files seen at the last look:`,
        // NOT under proven `Other yards also changed these files (not on your branch):`!
        let (proven_part, unknown_part) = text.split_once("Other yards not known:\n").unwrap();
        assert!(!proven_part.contains("unprovable.txt"), "{text}");
        assert!(
            unknown_part.contains("Files seen at the last look:\n      \"unprovable.txt\"\n"),
            "{text}"
        );

        // Point 8: ALL 25 main unknown yards appear (no 20-yard cap!) with `--project /main`.
        let main_line = unknown_part
            .lines()
            .find(|l| l.contains("main-unk-01") && l.contains("main-unk-25"))
            .expect("all 25 main unknown yards must appear without a 20-yard cap");
        assert!(!main_line.contains("more"), "{main_line}");
        assert!(
            main_line.contains(&format!("--project {}", owner.display())),
            "{main_line}"
        );

        // Point 8: linked worktree `/side` unknown group AND solo yard carry `--project /side`, NOT `/main`!
        let side_group = unknown_part
            .lines()
            .find(|l| l.contains("side-unk-1") && l.contains("side-unk-2"))
            .expect("side unknown group missing");
        assert!(
            side_group.contains(&format!("--project {}", side_wt.display())),
            "{side_group}"
        );
        assert!(
            !side_group.contains(&format!("--project {}", owner.display())),
            "{side_group}"
        );
        let side_solo = unknown_part
            .lines()
            .find(|l| l.contains("side-solo"))
            .expect("side-solo missing");
        assert!(
            side_solo.contains(&format!(
                "sandyard diff --project {} --yard side-solo",
                side_wt.display()
            )),
            "{side_solo}"
        );
        yards::tests::release(solo_lock);
    }

    #[test]
    fn refused_diff_compares_after_an_unmerged_delivery() {
        use crate::handover::{HandoverOutcome, handover_outcome_for_test};
        use crate::result::tests::Case;
        use crate::work::tests::no_walls;
        use crate::yards;

        for (work, merged) in [(true, false), (true, true), (false, false)] {
            let case = Case::new();
            let copy = &case.layout.copy_dir;
            let owner = &case.git.owner;
            let file = &case.layout.copy_meta_file;
            let mut meta = yards::read_copy_metadata(file).unwrap();
            if work {
                std::fs::write(copy.join("x"), "agent").unwrap();
                case.git.commit(copy, "work");
            }
            if merged {
                let id = YardId::new("other").unwrap();
                let (stage, lock) =
                    yards::acquire_yard(&case.paths, &case.project, None, Some(&id)).unwrap();
                let other = yards::finalize_staging_yard(&stage).unwrap();
                crate::copy::create_initial_copy(
                    &case.project,
                    &other.copy_dir,
                    &other.copy_meta_file,
                )
                .unwrap();
                std::fs::write(other.copy_dir.join("x"), "other").unwrap();
                case.git.commit(&other.copy_dir, "other work");
                crate::handover::lend(
                    &other,
                    &lock,
                    &YardLimits::default(),
                    &no_walls(),
                    true,
                    |_| Ok(()),
                )
                .unwrap();
                yards::tests::release(lock);
                case.git.write("one", "one");
                case.git.commit(owner, "first");
                meta.offers.push(case.git.head(owner));
                case.git
                    .must(copy, &["fetch", "-q", owner.to_str().unwrap(), "main"]);
                case.git
                    .must(copy, &["merge", "-q", "-m", "both", "FETCH_HEAD"]);
            }
            case.git.write("two", "two");
            case.git.commit(owner, "pending");
            let pending = case.git.head(owner);
            let base = meta.offers.last().unwrap_or(&meta.base_commit).clone();
            meta.offers.push(pending.clone());
            case.git.must(
                copy,
                &[
                    "fetch",
                    "-q",
                    owner.to_str().unwrap(),
                    "main:refs/sandyard/yours/main",
                ],
            );
            yards::write_copy_metadata(file, &meta).unwrap();
            let outcome = handover_outcome_for_test(
                &case.layout,
                &case.lock,
                &YardLimits::default(),
                &no_walls(),
            )
            .unwrap();
            let HandoverOutcome::BranchMoved {
                refusal,
                copy_name,
                facts,
                note_stamp,
                work: range,
            } = outcome
            else {
                panic!("expected a refusal, got {outcome:?}");
            };
            assert_eq!(refusal.kind, RefusalKind::BranchMoved);
            let after = yards::read_copy_metadata(file).unwrap();
            assert_eq!(after.base_commit, base);
            assert_eq!(after.offers, [pending]);
            assert_eq!(after.reviewed_commit, None);
            yards::tests::release(case.lock);
            let comparison = branch_moved_comparison(
                &case.paths,
                &case.project,
                &case.layout.yard_id,
                &copy_name,
                facts.as_ref(),
                note_stamp,
                range.as_ref(),
            );
            if merged {
                let text = comparison.unwrap();
                assert!(
                    text.contains("Yard other:") && text.contains("\"x\""),
                    "{text}"
                );
            } else {
                assert_eq!(
                    comparison.as_deref(),
                    work.then_some("No other yard changed these files.\n")
                );
            }
        }
    }

    #[test]
    fn branch_moved_comparison_rejects_note_rewritten_with_another_range() {
        use crate::copy::create_initial_copy;
        use crate::handover::{HandoverOutcome, handover_outcome_for_test, lend};
        use crate::result::tests::Case;
        use crate::work::tests::no_walls;
        use crate::yards;
        use std::fs;

        let case = Case::new();
        let owner = &case.git.owner;
        let limits = YardLimits::default();

        // From S, Yard A (`case.layout`) commits X (changing `x`), then T (changing `y`).
        fs::write(case.layout.copy_dir.join("x"), "a-x\n").unwrap();
        case.git.commit(&case.layout.copy_dir, "commit X");
        let commit_x = case.git.head(&case.layout.copy_dir);
        fs::write(case.layout.copy_dir.join("y"), "a-y\n").unwrap();
        case.git.commit(&case.layout.copy_dir, "commit T");

        // Yard B commits `x` alone and has a current note.
        let b_id = YardId::new("yard-b").unwrap();
        let (stage, lock_b) =
            yards::acquire_yard(&case.paths, &case.project, None, Some(&b_id)).unwrap();
        let b_layout = yards::finalize_staging_yard(&stage).unwrap();
        create_initial_copy(&case.project, &b_layout.copy_dir, &b_layout.copy_meta_file).unwrap();
        fs::write(b_layout.copy_dir.join("x"), "b-x\n").unwrap();
        case.git.commit(&b_layout.copy_dir, "b work");
        lend(&b_layout, &lock_b, &limits, &no_walls(), true, |_| Ok(())).unwrap();
        yards::tests::release(lock_b);

        // Owner is at Z off S changing only `z`.
        case.git.write("z", "owner-z\n");
        case.git.commit(owner, "commit Z");
        let commit_z = case.git.head(owner);

        // Service refuses `diff A` (branch-moved) and writes A's note for S..T (covering `x` and `y`).
        let outcome = handover_outcome_for_test(&case.layout, &case.lock, &limits, &no_walls())
            .expect("branch-moved outcome");
        let HandoverOutcome::BranchMoved {
            copy_name,
            facts,
            note_stamp,
            work,
            ..
        } = outcome
        else {
            panic!("expected BranchMoved, got {outcome:?}");
        };
        assert!(facts.is_some() && note_stamp.is_some() && work.is_some());
        yards::tests::release(case.lock);

        // Positive control: before any substitution, comparison sees Yard B overlapping on `x`.
        let matched = branch_moved_comparison(
            &case.paths,
            &case.project,
            &case.layout.yard_id,
            &copy_name,
            facts.as_ref(),
            note_stamp,
            work.as_ref(),
        )
        .expect("refused diff with own files must emit comparison");
        assert!(matched.contains("Yard yard-b:"), "{matched}");
        assert!(matched.contains("\"x\""), "{matched}");

        // Temporarily put owner's branch at X (same commit from shared upstream) and run `result A`
        // (`LookAnyway`), which rewrites A's note to X..T (only `y`) while leaving `copy_name` and
        // `Facts` unchanged at S! Then restore owner's branch to Z.
        case.git.must(
            owner,
            &[
                "fetch",
                "-q",
                case.layout.copy_dir.to_str().unwrap(),
                "HEAD",
            ],
        );
        case.git.must(owner, &["reset", "-q", "--hard", &commit_x]);
        let lock_a2 = yards::try_lock_yard(&case.layout.yard_dir).unwrap();
        lend(&case.layout, &lock_a2, &limits, &no_walls(), true, |_| {
            Ok(())
        })
        .unwrap();
        yards::tests::release(lock_a2);
        case.git.must(owner, &["reset", "-q", "--hard", &commit_z]);

        // Prove copy_name and Facts are still identical (the old check alone would have passed!).
        assert_eq!(
            siblings::Facts::of(&case.layout).unwrap(),
            facts.clone().unwrap()
        );

        // Resumed refused diff MUST reject the substituted note and say "not known", NEVER all-clear!
        let substituted = branch_moved_comparison(
            &case.paths,
            &case.project,
            &case.layout.yard_id,
            &copy_name,
            facts.as_ref(),
            note_stamp,
            work.as_ref(),
        )
        .expect("substituted note must emit not known");
        assert_eq!(
            substituted,
            "Other yards: not known (the yard changed after the look).\n"
        );
        assert!(!substituted.contains("No other yard changed these files."));
    }

    #[test]
    fn grouped_yard_keeps_proven_overlap_when_another_copy_is_unknown() {
        use crate::copy::create_initial_copy;
        use crate::handover::lend;
        use crate::result::other_yard_numbers;
        use crate::result::tests::Case;
        use crate::types::{Landed, RunId};
        use crate::work::tests::no_walls;
        use crate::yards;
        use std::fs;

        let case = Case::new();
        let owner = &case.git.owner;
        let base_s = case.git.head(owner);
        let limits = YardLimits::default();

        // Create linked worktree `/side` on branch `side`.
        let side_wt = owner.parent().unwrap().join("side-wt");
        case.git.must(
            owner,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "side",
                side_wt.to_str().unwrap(),
            ],
        );
        let side_project = yards::identify_project_to_use(&case.paths, &side_wt).unwrap();

        // Yard A works first in `/side` on `z`, and looks.
        let a_id = YardId::new("yard-a").unwrap();
        let (stage_a, lock_a) =
            yards::acquire_yard(&case.paths, &side_project, None, Some(&a_id)).unwrap();
        let a_side = yards::finalize_staging_yard(&stage_a).unwrap();
        create_initial_copy(&side_project, &a_side.copy_dir, &a_side.copy_meta_file).unwrap();
        fs::write(a_side.copy_dir.join("z"), "a-side\n").unwrap();
        case.git.commit(&a_side.copy_dir, "a side work");
        lend(&a_side, &lock_a, &limits, &no_walls(), true, |_| Ok(())).unwrap();
        yards::tests::release(lock_a);

        // Yard A then runs and works in `/main` on `x` (advancing run history, so `/side` is now stale!).
        let (a_main, lock_a_main) =
            yards::lock_existing_yard(&case.paths, &case.project, None, Some(&a_id)).unwrap();
        create_initial_copy(&case.project, &a_main.copy_dir, &a_main.copy_meta_file).unwrap();
        let run2 = RunId::new("run-main").unwrap();
        yards::begin_run(&a_main.yard_dir, &lock_a_main, &run2, &case.project).unwrap();
        yards::end_run(&a_main.yard_dir, &lock_a_main, &run2).unwrap();
        fs::write(a_main.copy_dir.join("x"), "a-main\n").unwrap();
        case.git.commit(&a_main.copy_dir, "a main work");
        let a_tip = case.git.head(&a_main.copy_dir);
        let mut a_meta = yards::read_copy_metadata(&a_main.copy_meta_file).unwrap();
        a_meta.reviewed_commit = Some(a_tip.clone());
        yards::write_copy_metadata(&a_main.copy_meta_file, &a_meta).unwrap();
        lend(
            &a_main,
            &lock_a_main,
            &limits,
            &no_walls(),
            true,
            |_| Ok(()),
        )
        .unwrap();

        // Review and land A's `/main` commit onto `main`, keep `a_tip` on a spare branch, and
        // roll `main` back to S.
        case.git.must(
            owner,
            &["fetch", "-q", a_main.copy_dir.to_str().unwrap(), "HEAD"],
        );
        case.git.must(owner, &["branch", "keep-landed", &a_tip]);
        let before_land = siblings::snapshot_for_land(&a_main);
        assert!(
            before_land.is_some(),
            "snapshot_for_land must capture reviewed note"
        );
        a_meta.base_commit = a_tip.clone();
        a_meta.reviewed_commit = None;
        a_meta.landed = Some(Landed {
            from: base_s.clone(),
            to: a_tip.clone(),
            first: true,
            on_disk: true,
        });
        yards::write_copy_metadata(&a_main.copy_meta_file, &a_meta).unwrap();
        siblings::renew_after_land(&a_main, before_land, &a_tip);
        yards::tests::release(lock_a_main);

        // Yard B (`case.layout`, `yard-1`) commits `x` on `main` (which is back at S). It has a look too.
        lend(&case.layout, &case.lock, &limits, &no_walls(), true, |_| {
            Ok(())
        })
        .unwrap();
        let b_meta = yards::read_copy_metadata(&case.layout.copy_meta_file).unwrap();
        let cmp = siblings::compare(
            &case.paths,
            &Mine {
                layout: &case.layout,
                lock: Some(&case.lock),
                place: &b_meta.place,
                branch: "main",
                from: &base_s,
                files: &Looked::Known(Files {
                    committed: BTreeSet::from([PathBuf::from("x")]),
                    uncommitted: BTreeSet::new(),
                }),
            },
        );

        // Positive control: both `diff` and `land` MUST show Yard A's proven missing landing `"x"`
        // under `Other yards also changed these files`, with `/side`'s "Not known" right beside it,
        // and NEVER duplicate Yard A under `Other yards not known:`!
        let diff_text = format_comparison(&cmp, &b_meta.place, None, true);
        assert!(
            diff_text.contains("Other yards also changed these files (not on your branch):\n"),
            "{diff_text}"
        );
        assert!(
            diff_text.contains("  Yard yard-a:\n    \"x\" (landed, missing from this branch)\n"),
            "{diff_text}"
        );
        assert!(
            diff_text.contains(&format!(
                "    Not known (worktree \"{}\"): was used after the last look.",
                side_wt.display()
            )),
            "{diff_text}"
        );
        assert!(
            !diff_text.contains("Other yards not known:\n"),
            "yard-a must stand once with Not known beside its proven overlap:\n{diff_text}"
        );

        let land_text = format_land_comparison(Some(&cmp), &b_meta.place);
        assert!(land_text.contains("Before landing:\n"), "{land_text}");
        assert!(land_text.contains("\"x\""), "{land_text}");
        assert!(land_text.contains("Not known (worktree"), "{land_text}");

        // Both `result --json` and `diff --json` numbers MUST count Yard A's proven overlap!
        let nums = other_yard_numbers(&cmp).unwrap();
        assert_eq!(
            nums,
            OtherYards {
                yards: 1,
                files: 1,
                not_known: 1,
            },
            "proven overlap in one copy must not be hidden by another unknown copy"
        );
        let diff_json = diff_other_yards(&cmp, None, true);
        assert_eq!(diff_json.numbers, Some(nums));

        // Also verify Claude's non-landed two-worktree case: `yard-two` has `/side` unknown and
        // `/main` known with a plain committed file `f1`. Both `diff` and `land` must show `"f1"`!
        let two_id = YardId::new("yard-two").unwrap();
        let (stage_t, lock_t) =
            yards::acquire_yard(&case.paths, &side_project, None, Some(&two_id)).unwrap();
        let t_side = yards::finalize_staging_yard(&stage_t).unwrap();
        create_initial_copy(&side_project, &t_side.copy_dir, &t_side.copy_meta_file).unwrap();
        fs::write(t_side.copy_dir.join("z2"), "t-side\n").unwrap();
        case.git.commit(&t_side.copy_dir, "t side work");
        lend(&t_side, &lock_t, &limits, &no_walls(), true, |_| Ok(())).unwrap();
        yards::tests::release(lock_t);

        let (t_main, lock_t_main) =
            yards::lock_existing_yard(&case.paths, &case.project, None, Some(&two_id)).unwrap();
        create_initial_copy(&case.project, &t_main.copy_dir, &t_main.copy_meta_file).unwrap();
        let run_t = RunId::new("run-two-main").unwrap();
        yards::begin_run(&t_main.yard_dir, &lock_t_main, &run_t, &case.project).unwrap();
        yards::end_run(&t_main.yard_dir, &lock_t_main, &run_t).unwrap();
        fs::write(t_main.copy_dir.join("f1"), "t-main\n").unwrap();
        case.git.commit(&t_main.copy_dir, "t main work");
        lend(
            &t_main,
            &lock_t_main,
            &limits,
            &no_walls(),
            true,
            |_| Ok(()),
        )
        .unwrap();
        yards::tests::release(lock_t_main);

        let cmp_two = siblings::compare(
            &case.paths,
            &Mine {
                layout: &case.layout,
                lock: Some(&case.lock),
                place: &b_meta.place,
                branch: "main",
                from: &base_s,
                files: &Looked::Known(Files {
                    committed: BTreeSet::from([PathBuf::from("f1")]),
                    uncommitted: BTreeSet::new(),
                }),
            },
        );
        let diff_two = format_comparison(&cmp_two, &b_meta.place, None, true);
        assert!(
            diff_two.contains("  Yard yard-two:\n    \"f1\"\n"),
            "known copy's committed overlap f1 must be shown:\n{diff_two}"
        );
        assert!(
            diff_two.contains(&format!(
                "    Not known (worktree \"{}\"): was used after the last look.",
                side_wt.display()
            )),
            "{diff_two}"
        );
        let land_two = format_land_comparison(Some(&cmp_two), &b_meta.place);
        assert!(land_two.contains("\"f1\""), "{land_two}");
        assert_eq!(
            other_yard_numbers(&cmp_two).unwrap(),
            OtherYards {
                yards: 1,
                files: 1,
                not_known: 2, // yard-a (side stale, no overlap on f1) + yard-two (side stale + proven f1)
            }
        );

        // Control: a separate stale yard with ONLY last-seen `y` (no proven overlap) MUST still
        // stay out of `yards` and `files` while incrementing `not_known`, and a last-seen file
        // that is already on the branch need not be repeated under `Files seen at the last look:`.
        let stale_id = YardId::new("yard-stale").unwrap();
        let (stage_s, lock_s) =
            yards::acquire_yard(&case.paths, &case.project, None, Some(&stale_id)).unwrap();
        let s_layout = yards::finalize_staging_yard(&stage_s).unwrap();
        create_initial_copy(&case.project, &s_layout.copy_dir, &s_layout.copy_meta_file).unwrap();
        fs::write(s_layout.copy_dir.join("y"), "s\n").unwrap();
        fs::write(s_layout.copy_dir.join("on_main"), "s\n").unwrap();
        case.git.commit(&s_layout.copy_dir, "s work");
        lend(&s_layout, &lock_s, &limits, &no_walls(), true, |_| Ok(())).unwrap();
        let run_s = RunId::new("run-after").unwrap();
        yards::begin_run(&s_layout.yard_dir, &lock_s, &run_s, &case.project).unwrap();
        yards::end_run(&s_layout.yard_dir, &lock_s, &run_s).unwrap();
        yards::tests::release(lock_s);

        case.git.write("on_main", "owner\n");
        case.git.commit(owner, "owner on_main");

        let cmp2 = siblings::compare(
            &case.paths,
            &Mine {
                layout: &case.layout,
                lock: Some(&case.lock),
                place: &b_meta.place,
                branch: "main",
                from: &base_s,
                files: &Looked::Known(Files {
                    committed: BTreeSet::from([
                        PathBuf::from("x"),
                        PathBuf::from("y"),
                        PathBuf::from("on_main"),
                    ]),
                    uncommitted: BTreeSet::new(),
                }),
            },
        );
        assert_eq!(
            other_yard_numbers(&cmp2).unwrap(),
            OtherYards {
                yards: 1,
                files: 1,
                not_known: 3, // yard-a, yard-two, yard-stale
            },
            "merely last-seen files of yard-stale must stay separate from confirmed overlaps"
        );
        let text2 = format_comparison(&cmp2, &b_meta.place, None, true);
        let (_, unknown_part2) = text2.split_once("Other yards not known:\n").unwrap();
        assert!(
            unknown_part2.contains("Files seen at the last look:\n      \"y\"\n"),
            "{text2}"
        );
        assert!(
            !unknown_part2.contains("\"on_main\""),
            "last-seen file already on the branch should not be repeated under Files seen at the last look:\n{text2}"
        );
    }

    #[test]
    fn interrupted_landing_reports_landing_open_not_landed_since() {
        use crate::copy::create_initial_copy;
        use crate::handover::lend;
        use crate::result::tests::Case;
        use crate::types::Landed;
        use crate::work::tests::no_walls;
        use crate::yards;
        use std::fs;

        let case = Case::new();
        let limits = YardLimits::default();
        let base = case.git.head(&case.git.owner);
        let b_meta = yards::read_copy_metadata(&case.layout.copy_meta_file).unwrap();

        let a_id = YardId::new("yard-a").unwrap();
        let (stage_a, lock_a) =
            yards::acquire_yard(&case.paths, &case.project, None, Some(&a_id)).unwrap();
        let a_layout = yards::finalize_staging_yard(&stage_a).unwrap();
        create_initial_copy(&case.project, &a_layout.copy_dir, &a_layout.copy_meta_file).unwrap();
        fs::write(a_layout.copy_dir.join("x"), "a\n").unwrap();
        case.git.commit(&a_layout.copy_dir, "a work");
        lend(&a_layout, &lock_a, &limits, &no_walls(), true, |_| Ok(())).unwrap();
        yards::tests::release(lock_a);

        let compare_b = || {
            siblings::compare(
                &case.paths,
                &Mine {
                    layout: &case.layout,
                    lock: Some(&case.lock),
                    place: &b_meta.place,
                    branch: "main",
                    from: &base,
                    files: &Looked::Known(Files {
                        committed: BTreeSet::from([PathBuf::from("z")]),
                        uncommitted: BTreeSet::new(),
                    }),
                },
            )
        };

        // 1. Interrupted before fetch/merge (`landing_started` set, branch never moved).
        let orig_meta = yards::read_copy_metadata(&a_layout.copy_meta_file).unwrap();
        let mut started_meta = orig_meta.clone();
        started_meta.landing_started = Some("1".repeat(40));
        yards::write_copy_metadata(&a_layout.copy_meta_file, &started_meta).unwrap();

        let cmp_started = compare_b();
        let text_started = format_comparison(&cmp_started, &b_meta.place, None, true);
        assert!(
            text_started.contains("has a landing that has begun and may not have ended."),
            "{text_started}"
        );
        assert!(
            !text_started.contains("has landed since the last look"),
            "{text_started}"
        );
        let json_started = diff_other_yards(&cmp_started, None, true);
        assert_eq!(
            json_started.others.as_ref().unwrap()[0].unknown,
            Some(DiffOtherWhy::LandingOpen)
        );
        assert_eq!(
            serde_json::to_value(DiffOtherWhy::LandingOpen).unwrap(),
            serde_json::json!("landing-open")
        );

        // 2. Open `landing_unsure` mark also reports `LandingOpen`.
        let mut unsure_meta = orig_meta.clone();
        unsure_meta.landing_unsure = Some("1".repeat(40));
        yards::write_copy_metadata(&a_layout.copy_meta_file, &unsure_meta).unwrap();
        let cmp_unsure = compare_b();
        assert_eq!(
            cmp_unsure.others.as_ref().unwrap()[0].is_known,
            Err(Why::LandingOpen)
        );

        // 3. Only `base_commit` changed (no confirmed landing): `ChangedSince`, NOT `LandedSince`!
        let mut base_only = orig_meta.clone();
        base_only.base_commit = "2".repeat(40);
        yards::write_copy_metadata(&a_layout.copy_meta_file, &base_only).unwrap();
        let cmp_base = compare_b();
        assert_eq!(
            cmp_base.others.as_ref().unwrap()[0].is_known,
            Err(Why::ChangedSince)
        );
        let text_base = format_comparison(&cmp_base, &b_meta.place, None, true);
        assert!(
            !text_base.contains("has landed since the last look"),
            "{text_base}"
        );

        // 4. Positive control: confirmed landing (`meta.landed` set, no open mark) -> `LandedSince`.
        let mut confirmed = orig_meta;
        confirmed.landed = Some(Landed {
            from: base.clone(),
            to: "3".repeat(40),
            first: true,
            on_disk: true,
        });
        yards::write_copy_metadata(&a_layout.copy_meta_file, &confirmed).unwrap();
        let cmp_landed = compare_b();
        assert_eq!(
            cmp_landed.others.as_ref().unwrap()[0].is_known,
            Err(Why::LandedSince)
        );
        let text_landed = format_comparison(&cmp_landed, &b_meta.place, None, true);
        assert!(
            text_landed.contains("has landed since the last look."),
            "{text_landed}"
        );
    }

    #[test]
    fn unknown_worktree_omits_project_path_and_names_that_yards_folder() {
        use crate::printed;
        use crate::result::tests::Case;
        use crate::siblings::{Other, Shared};
        use crate::yards;

        let case = Case::new();
        let owner = &case.git.owner;
        let meta = yards::read_copy_metadata(&case.layout.copy_meta_file).unwrap();

        let make_other = |name: &str, worktree: PathBuf, why: Why| Other {
            yard: YardId::new(name).unwrap(),
            instance: None,
            worktree,
            shared: Shared::default(),
            is_known: Err(why),
        };

        // 1. Solo unknown-worktree yard (first start, `worktree` empty) while caller passes `--project /main`.
        let mut cmp = siblings::compare(
            &case.paths,
            &Mine {
                layout: &case.layout,
                lock: Some(&case.lock),
                place: &meta.place,
                branch: "main",
                from: &meta.base_commit,
                files: &Looked::Known(Files {
                    committed: BTreeSet::from([PathBuf::from("x")]),
                    uncommitted: BTreeSet::new(),
                }),
            },
        );
        cmp.on_branch = Ok(BTreeSet::new());
        cmp.others = Ok(vec![
            make_other("yard-first", PathBuf::new(), Why::RunsNow),
            make_other("yard-main", meta.place.worktree.clone(), Why::RunsNow),
        ]);
        cmp.by_programs = BTreeSet::new();
        let solo_text =
            printed::in_project_path(owner, || format_comparison(&cmp, &meta.place, None, true));
        let first_line = solo_text
            .lines()
            .find(|l| l.contains("yard-first:"))
            .expect("yard-first line missing");
        assert!(
            first_line.contains(
                "When it has stopped, run `sandyard diff --yard yard-first` from the project folder of that yard."
            ),
            "{first_line}"
        );
        assert!(
            !first_line.contains("--project") && !first_line.contains(&owner.display().to_string()),
            "unknown worktree must never inherit caller's --project:\n{first_line}"
        );
        // Positive control: `/main` running yard stays separate and carries `--project /main`.
        let main_line = solo_text
            .lines()
            .find(|l| l.contains("yard-main:"))
            .expect("yard-main line missing");
        assert!(
            main_line.contains(&format!("--project {}", owner.display())),
            "{main_line}"
        );

        // 2. Grouped unknown-worktree yards (two yards in first start) omit `--project` too.
        cmp.others = Ok(vec![
            make_other("yard-first-1", PathBuf::new(), Why::RunsNow),
            make_other("yard-first-2", PathBuf::new(), Why::RunsNow),
        ]);
        let group_text =
            printed::in_project_path(owner, || format_comparison(&cmp, &meta.place, None, true));
        let group_line = group_text
            .lines()
            .find(|l| l.contains("yard-first-1, yard-first-2:"))
            .expect("grouped unknown-worktree line missing");
        assert!(
            group_line.contains(
                "When each has stopped, run `sandyard diff --yard NAME` from the project folder of that yard."
            ),
            "{group_line}"
        );
        assert!(
            !group_line.contains("--project") && !group_line.contains(&owner.display().to_string()),
            "{group_line}"
        );
    }

    #[test]
    fn history_cut_hints_name_the_project_when_set() {
        use crate::printed;

        let yard = YardId::new("yard-a").unwrap();
        let plain = [
            printed::without_project(|| Why::HistoryCut.helps(&yard)),
            printed::without_project(|| group_helps(Why::HistoryCut)),
            printed::without_project(|| help_unknown_folder(Why::HistoryCut, &yard, false)),
        ];
        for text in &plain {
            assert!(text.contains("`git fetch --unshallow`"), "{text}");
        }
        let other = Path::new("/tmp/a b");
        let named = [
            printed::in_project_path(other, || Why::HistoryCut.helps(&yard)),
            printed::in_project_path(other, || group_helps(Why::HistoryCut)),
            printed::in_project_path(other, || help_unknown_folder(Why::HistoryCut, &yard, false)),
        ];
        for text in &named {
            assert!(
                text.contains("`git -C '/tmp/a b' fetch --unshallow`"),
                "{text}"
            );
        }
    }

    #[test]
    fn diff_json_omits_other_yards_on_zero_net_diff_as_schema_states() {
        use crate::{handover::fixtures::TrapProject, yards};

        let tmp = tempfile::tempdir().unwrap();
        let p = TrapProject::harmless(tmp.path());
        let paths = SandyardPaths::with_base(&p.root);
        let project = yards::identify_project(&p.owner).unwrap();
        let (stage, lock) = yards::acquire_yard(&paths, &project, None, None).unwrap();
        let layout = yards::finalize_staging_yard(&stage).unwrap();
        crate::copy::create_initial_copy(&project, &layout.copy_dir, &layout.copy_meta_file)
            .unwrap();
        yards::tests::release(lock);

        let base = p.head(&p.owner);
        p.must(&p.agent, &["reset", "-q", "--hard", &base]);
        p.must(
            &p.agent,
            &[
                "-c",
                "user.name=agent",
                "-c",
                "user.email=agent@example.invalid",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "empty commit",
            ],
        );
        let tip = p.head(&p.agent);
        assert_ne!(base, tip);

        let repo = &layout.review_repo_dir;
        std::fs::create_dir_all(repo).unwrap();
        p.must(repo, &["init", "--bare", "-q", "--template="]);
        p.must(
            repo,
            &[
                "fetch",
                "-q",
                p.agent.to_str().unwrap(),
                "main:refs/heads/review",
            ],
        );
        p.must(repo, &["update-ref", "refs/heads/base", &base]);
        let mark = crate::handover::mark_folder(repo).unwrap();

        let mut wire = Vec::new();
        diff_with(&paths, Some(&p.owner), None, true, &mut wire, |_, _, _| {
            Ok(HandoverSummary {
                review_repo_dir: repo.clone(),
                base_commit: base.clone(),
                head_commit: tip.clone(),
                commit_count: 1,
                uncommitted_count: 0,
                more_uncommitted: false,
                left_behind: vec![],
                other_branch_count: 0,
                worktrees: Default::default(),
                left: Default::default(),
                given: vec![],
                admitted: Default::default(),
                unpacked_bytes: 0,
                folder_mark: mark.clone(),
            })
        })
        .unwrap();

        let schema: serde_json::Value =
            serde_json::from_str(include_str!("../docs/schema/diff.json")).unwrap();
        let validator = jsonschema::validator_for(&schema).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&wire).unwrap();
        assert!(validator.is_valid(&parsed), "{parsed}");
        assert_eq!(parsed["reviewed"], true, "{parsed}");
        assert_eq!(parsed["commits_total"], 1, "{parsed}");
        assert_eq!(parsed["files_changed"], 0, "{parsed}");
        assert!(parsed.get("other_yards").is_none(), "{parsed}");
        let desc = schema["properties"]["other_yards"]["description"]
            .as_str()
            .unwrap();
        assert!(
            desc.contains("change no files"),
            "docs/schema/diff.json must state that other_yards is omitted when reviewed commits change no files: {desc}"
        );
    }
}
