//! Read only the checked receiving repository, and show on the screen only [`Shown`] text from it.
use crate::{
    escape::escape_untrusted,
    nono::KeptNono,
    printed::here,
    safe_git::{Input, SafeGit},
    types::{RiskCategory::*, *},
    work::REMOVE_WORKTREES,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    ffi::OsStr,
    fmt::{self, Write as _},
    fs::File,
    io::{self, BufRead, BufReader, BufWriter, IsTerminal, Read, Write},
    os::{
        fd::AsFd,
        unix::{ffi::OsStrExt, fs::FileTypeExt},
    },
    path::Path,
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
const PER_KIND: usize = 20;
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

    /// For text that the handover has escaped. Its backslashes and quotes stay, and every other
    /// letter goes through the escaping here too.
    fn again(text: &str) -> Self {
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

fn matches(rule: &str, path: &[String]) -> bool {
    let part =
        |(rule, name): (&str, &String)| match (rule.strip_prefix('*'), rule.strip_suffix('*')) {
            (Some(end), _) => name.ends_with(end),
            (_, Some(start)) => name.starts_with(start),
            _ => name == rule,
        };
    rule.split('/').count() <= path.len() && rule.rsplit('/').zip(path.iter().rev()).all(part)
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
    /// The paths of the links that each commit adds or changes.
    links: BTreeMap<usize, BTreeSet<Vec<u8>>>,
    risks: BTreeMap<(RiskCategory, Shown), History>,
    admitted: BTreeMap<Shown, AdmittedHistory>,
    /// Unique blob OIDs of non-path-matched added/changed files, when admitted hashes exist.
    admitted_candidates: BTreeMap<String, Vec<(Shown, usize)>>,
}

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

        if changed_here && new != b"000000" && (!admitted_by_path.is_empty() || has_admitted_hashes)
        {
            if std::str::from_utf8(raw).is_ok_and(|name| admitted_by_path.contains(name)) {
                let entry = self.admitted.entry(path.clone()).or_default();
                entry.commits.insert(commit);
                entry.by_path = true;
            } else if has_admitted_hashes && new != b"160000" && new_oid != EMPTY_FILE.as_bytes() {
                self.admitted_candidates
                    .entry(id(new_oid)?)
                    .or_default()
                    .push((path.clone(), commit));
            }
        }

        let removed = (status == b"D").then_some("removed");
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
        let parts: Vec<_> = raw
            .split(|&b| b == b'/')
            .map(|part| String::from_utf8_lossy(part).to_ascii_lowercase())
            .collect();
        for &(category, danger, rules) in RULES {
            let mut length = 0;
            for (n, part) in raw.split(|&b| b == b'/').enumerate() {
                length += part.len() + usize::from(n > 0);
                if !rules.split(' ').any(|rule| matches(rule, &parts[..=n])) {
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
        admitted_hashes: &HashMap<String, BTreeSet<Shown>>,
    ) -> SandyardResult<()> {
        let candidates = std::mem::take(&mut self.admitted_candidates);
        if candidates.is_empty() || admitted_hashes.is_empty() {
            return Ok(());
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
                for (path, commit) in occurrences {
                    let entry = self.admitted.entry(path.clone()).or_default();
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

    /// Walks from a link part by part, as the system does. Behind a part that the commit does not
    /// have, the words alone count: the part can appear later, and `cache/../..` still goes up. They
    /// also count in `.git`, which is in no commit, but in every checkout.
    fn end(&self, link: &[u8], steps: &mut usize) -> (End, bool) {
        let up = |at: &mut Vec<u8>| at.truncate(at.iter().rposition(|&b| b == b'/').unwrap_or(0));
        let mut at = link.to_vec();
        up(&mut at);
        let mut rest = vec![link.rsplit(|&b| b == b'/').next().unwrap_or_default()];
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

/// Inspect every parent, including the empty tree for an unrelated root.
pub fn build_review_report(
    handover: &HandoverSummary,
    branch: &str,
) -> SandyardResult<ReviewReport> {
    let repo = &handover.review_repo_dir;
    let [base, head] = [&handover.base_commit, &handover.head_commit];
    let range = format!("{}..{}", id(base.as_bytes())?, id(head.as_bytes())?);
    let in_base = if base != head && !handover.admitted.is_empty() {
        admitted_in_base(repo, base, &handover.admitted)?
    } else {
        HashSet::new()
    };
    let admitted_by_path: HashSet<&str> = handover
        .admitted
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
        changes.match_admitted_contents(repo, &admitted_hashes)?;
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
    let main = |category: RiskCategory, path: &Shown| {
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
        (*category, order(path, history), !main(*category, path))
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
    // Each commit with its author and time, and each version of a file that one of them brings: the
    // path, the number of the content, and the commit.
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
                    files.push((Shown::new(next, usize::MAX), id(number)?, at));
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
    let mut from: HashMap<_, _> = old_files.iter().map(|(p, n, at)| (n, (p, at))).collect();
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
                let number = entry.split(|&b| matches!(b, b' ' | b'\t')).nth(2);
                from.remove(&id(number.unwrap_or_default())?);
            }
            Ok(())
        })?;
    let mut seen = BTreeSet::new();
    for (path, number, _) in &new_files {
        // All empty files are the same version, so only one with the same name counts.
        if let Some((old_path, at)) = from.get(number)
            && (number != EMPTY_FILE || path == *old_path)
            && seen.insert(path.clone())
        {
            found.files.push((path.clone(), old[**at].0.clone()));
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

/// Builds the versioned JSON payload from the same [`ReviewReport`] that [`format_review_report`]
/// renders, so text and JSON always report the same commits, risks, counts, and warnings.
/// Untrusted strings from inside the yard preserve exact spaces via [`Shown::as_str`] while
/// keeping control/invisible characters, quotes, backslashes, and invalid UTF-8 escaped.
pub fn diff_output_from_report(
    yard: &YardId,
    place: &RecordedPlace,
    report: &ReviewReport,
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
            is_any: report.taken_back.is_any,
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
    let payload = diff_output_from_report(yard, place, report);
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

/// Write bounded pieces even when a binary blob has no line breaks.
pub fn write_diff(repo: &Path, report: &ReviewReport, out: &mut impl Write) -> SandyardResult<()> {
    let top = border("The report ends here. Below are the commits up to", report);
    show(out, &(format_review_report(report) + "\n" + &top))?;
    SafeGit::own(repo)
        .args(LOG.split(' '))
        .args(["-p", "--no-ext-diff", "--no-textconv", "--text"])
        .args([
            &format!("{}..{}", report.base_commit, report.head_commit),
            "--",
        ])
        .stream(|r| {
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
    diff_with(
        paths,
        project,
        yard,
        json,
        screen()?,
        crate::handover::export_and_import_bundle,
    )
}

fn diff_with(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
    json: bool,
    mut out: impl Write,
    export: impl FnOnce(&SandyardPaths, &YardLayout, &CopyMetadata) -> SandyardResult<HandoverSummary>,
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
    let handover = export(paths, &layout, &before)?;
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
    let (locked, _lock) = yards::lock_existing_yard(paths, &project, None, Some(&layout.yard_id))?;
    let current_admitted = crate::admit::read_admissions(&locked)?;
    let now = yards::read_copy_metadata(&locked.copy_meta_file)?;
    if locked.review_repo_dir != handover.review_repo_dir
        || !same_note(before, &now)
        || current_admitted != handover.admitted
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
    if json {
        show_json_and_record(&locked.yard_id, &locked.copy_meta_file, &handover, &mut out)
    } else {
        show_and_record(&locked.copy_meta_file, &handover, &mut out)
    }
}

fn review(handover: &HandoverSummary, meta: &CopyMetadata) -> SandyardResult<ReviewReport> {
    let mut report = build_review_report(handover, &meta.branch)?;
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
    let admitted_error = crate::admit::read_admissions(layout).err();
    let report = with_checked_commits(layout, lock, limits, binary, false, |checked| {
        let meta = crate::yards::read_copy_metadata(&layout.copy_meta_file)?;
        review(&checked.handover, &meta)
    })?;
    let warning = admitted_error.map_or_else(String::new, |refusal| {
        let mut text = format!("{}\n", refusal.message);
        if let Some(hint) = refusal.hint {
            text += &format!("{hint}\n");
        }
        text
    });
    Ok(warning + &short_text(&report))
}

/// What the owner reads after a run. "No new commits." alone says that the yard holds no work.
pub(crate) fn short_text(report: &ReviewReport) -> String {
    let diff = here("sandyard diff");
    if !report.commits.is_empty() {
        return format!(
            "{}Next: `{diff}` shows the changes, and then `{}` puts them on your branch.\n",
            format_review_report(report),
            here("sandyard land")
        );
    }
    let all_is_there = report.uncommitted_in_yard == 0
        && report.left_behind.is_empty()
        && report.other_branch_count == 0
        && report.worktrees.is_none()
        && !report.left.has_work();
    match all_is_there {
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

fn record_review(
    meta_file: &Path,
    handover: &HandoverSummary,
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
    let report = review(handover, &meta)?;
    emit(&meta, &report)?;
    if !report.commits.is_empty() {
        note_review(&mut meta, copy, &report.base_commit, &report.head_commit);
        meta.places_left_behind = report.left_behind.len() + report.other_branch_count;
        crate::yards::write_copy_metadata(meta_file, &meta)?;
    }
    Ok(report)
}

/// Caller holds the yard lock across display and publication. A failed repeat
/// review must not leave an earlier successful review in force.
pub fn show_and_record(
    meta_file: &Path,
    handover: &HandoverSummary,
    out: &mut impl Write,
) -> SandyardResult<ReviewReport> {
    record_review(meta_file, handover, |_, report| {
        if report.commits.is_empty() {
            let text = String::from("No new commits\n") + &stays_behind(report);
            show(out, &text)
        } else {
            write_diff(&handover.review_repo_dir, report, out)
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
    record_review(meta_file, handover, |meta, report| {
        write_diff_json(yard, &meta.place, report, out)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::{SCHEMA_VERSION, VERSION_FIELD};
    use serde_json::{Value, json};
    use std::path::PathBuf;

    const DIFF_SCHEMA: &str = include_str!("../docs/schema/diff.json");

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
        let run = |add: bool| {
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
                    })
                },
            )
        };
        assert_eq!(run(true).unwrap_err().kind, RefusalKind::BranchMoved);
        assert!(
            yards::read_copy_metadata(&layout.copy_meta_file)
                .unwrap()
                .review
                .is_none()
        );
        run(false).unwrap();
        assert!(review_matches(
            &yards::read_copy_metadata(&layout.copy_meta_file).unwrap(),
            &tip
        ));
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
    fn run_summary_shows_quotes_in_titles_and_keeps_controls_visible() {
        let mut report = complete_report();
        let title = Shown::new(b"Say \"hello\" \\\" \x1b[31m\n\xe2\x80\xae", 200);
        report.commits[0].subject = title.clone();
        let text = short_text(&report);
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
}
