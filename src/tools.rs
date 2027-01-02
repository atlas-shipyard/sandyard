//! The rule for tool folders and for the folders of `--read-only`: which folders of the owner a
//! yard may show, for reading only.
//!
//! In the home, a short list says what is allowed, because a list of forbidden names always
//! misses some. Every other hidden entry of the home counts as a secret place. Some owners keep
//! such entries as links into a folder of their own, so their real places are refused too.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use crate::folders::{Position, anchor, euid, open_checked_dir, owned, pinned, refuse, trusted};
use crate::rules::has_tool_dirs;
use crate::types::{
    CheckedDir, ProjectIdentity, Refusal, Rules, SandyardPaths, SandyardResult, shown_path,
};
use crate::wall::{own_folders, tool_place};

pub(crate) mod add;

/// The hidden folders of a home that are allowed, with everything below them. The folders above
/// the last three also hold settings and sign-ins.
const TOOLS: &str = ".local/bin .local/lib .local/opt .nvm .volta .asdf .bun .deno .npm-global \
     .pyenv .proto/tools .cargo/bin .rustup/toolchains";
/// The same below `~/.local/share` or `XDG_DATA_HOME`. uv keeps its sign-ins beside its tools.
const DATA: &str = "claude mise fnm nvm pnpm volta uv/tools uv/python";
/// The places of the system and of running programs, with their sockets and the secrets of
/// services. `--read-only` shows nothing that is, holds or lies in one of them.
const SYSTEM: [&str; 13] = [
    "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/run", "/sbin", "/sys", "/tmp",
    "/usr", "/var",
];
/// The file in `.git/worktrees/NAME` names one folder.
const MAX_GITDIR_BYTES: u64 = 64 * 1024;

/// The device and the inode, which are the same for every name of a folder.
type Id = (u64, u64);

/// A folder or file and all folders above it.
fn ids(real: &Path) -> io::Result<Vec<Id>> {
    let id = |p: &Path| p.metadata().map(|m| (m.dev(), m.ino()));
    real.ancestors().map(id).collect()
}

/// Without this place, nobody can say whether a tool folder holds a secret.
fn unknown(place: &Path, e: io::Error) -> Refusal {
    refuse(format!("{place:?} cannot be looked at: {e}"))
        .with_hint("Give yourself the rights to read it, or repair it.")
}

/// A place by its own name, and the folders that really hold it.
type Place = (PathBuf, Vec<Id>);

/// Which rule refuses a folder. The words after its name come with it, and the next step depends on
/// who asks: the owner has named a tool folder, and nobody has named a release of Codex.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Fault {
    Mount,
    /// It is missing, or belongs to others, or others can write to it.
    Unfit,
    Link,
    Mixed,
    Secret,
    /// A yard has no such place.
    Place,
    YardsOwn,
    SandyardsOwn,
}

pub(crate) type Refused = (Fault, String);

/// The refusal of a folder of `tool_dirs`.
pub(crate) fn no_tool_folder(dir: &Path, (fault, reason): Refused) -> Refusal {
    let step = match fault {
        Fault::Mount => "Unmount it, or choose a folder without a mount.",
        Fault::Unfit => {
            "Name a folder that exists and belongs to you. Nobody else may write to it or to a \
             folder above it: chmod go-w takes that right away."
        }
        Fault::Link => "Name the real folder, if it holds only tools.",
        Fault::Mixed => "Name only the folder that holds the tool.",
        Fault::Secret => {
            "Keys and sign-ins can lie there. Use a usual place such as ~/.local/bin, or a \
             folder of your home that does not begin with a dot, such as ~/tools."
        }
        Fault::Place => {
            "Use a folder below /home, /root, /var or /work. A yard has no other place for it."
        }
        Fault::YardsOwn => {
            "A yard has its own home at /home/yard and its copy at /work/shop. Install the \
             program in /usr/local/bin instead."
        }
        Fault::SandyardsOwn => "Choose a folder that neither contains them nor lies in them.",
    };
    refuse(format!("The tool folder {dir:?} {reason}")).with_hint(step)
}

/// What each tool folder is compared with, see [`Owner::add`], and Sandyard's own folders.
#[derive(Debug)]
pub struct Owner {
    /// The real place of `HOME`, where the owner's programs are installed. The home that the system
    /// knows can be another one, and only its secrets count.
    pub(crate) home: PathBuf,
    mixed: Vec<Place>,
    secrets: Vec<Place>,
    pub(crate) paths: SandyardPaths,
    /// Whether `sandyard tools add` would help the yard that this is about, so that a refusal may
    /// name it. Only [`owner_with_tools`] knows that.
    pub(crate) can_add: bool,
    /// The project of the start that this is about, which can change with landed work.
    project: Option<ProjectIdentity>,
}

impl Owner {
    /// The owner who has started this program.
    pub fn from_env(paths: &SandyardPaths) -> SandyardResult<Self> {
        Self::new(&account_home()?, |name| std::env::var_os(name), paths)
    }

    /// `account` is the home that the system knows, and `var` reads a variable. `HOME` can be
    /// another folder, and then both count.
    pub fn new(
        account: &Path,
        var: impl Fn(&str) -> Option<OsString>,
        paths: &SandyardPaths,
    ) -> SandyardResult<Self> {
        let mut owner = Self {
            home: PathBuf::new(),
            mixed: Vec::new(),
            secrets: Vec::new(),
            paths: paths.clone(),
            can_add: false,
            project: None,
        };
        let place = |name: &str| {
            let dir = PathBuf::from(var(name).unwrap_or_default());
            // Every program takes an empty variable as none, but there is always a home.
            // A relative XDG path counts as not set, as the XDG rules say.
            if name != "HOME" && (dir.as_os_str().is_empty() || !dir.is_absolute()) {
                return Ok(None);
            }
            if !dir.is_absolute() {
                let reason = format!("{name} is {dir:?}, which is no full path");
                let hint = format!("Set {name} to the full path of the folder.");
                return Err(refuse(reason).with_hint(hint));
            }
            Ok(Some(dir))
        };
        let mut usual = Vec::new();
        let mut add_usual = |dir: &Path, names: &str| {
            usual.extend(names.split(' ').map(|name| dir.join(name)));
        };
        let mut settings = Vec::from_iter(place("XDG_CONFIG_HOME")?);
        let data = place("XDG_DATA_HOME")?;
        if let Some(data) = &data {
            add_usual(data, DATA);
            // The name that it has below the real home.
            if let Ok(real) = fs::canonicalize(data) {
                add_usual(&real, DATA);
            }
        }
        let mut homes = Vec::new();
        for home in [Some(account.to_owned()), place("HOME")?].iter().flatten() {
            let home = fs::canonicalize(home).map_err(|e| unknown(home, e))?;
            settings.push(home.join(".config"));
            add_usual(&home, TOOLS);
            add_usual(&home.join(".local/share"), DATA);
            homes.push(home);
        }
        // `HOME` stands last.
        owner.home = homes.last().cloned().unwrap_or_default();
        for home in homes {
            owner.add(home, &usual, true)?;
        }
        data.map_or(Ok(()), |dir| owner.add(dir, &usual, false))?;
        for dir in settings {
            owner.add(dir.clone(), &[], false)?;
            if dir.is_dir() {
                let mut all = entries(&dir)?.into_iter();
                all.try_for_each(|entry| owner.add(entry, &[], false))?;
            }
        }
        for name in ["XDG_STATE_HOME", "XDG_CACHE_HOME"] {
            place(name)?.map_or(Ok(()), |dir| owner.add(dir, &[], false))?;
        }
        Ok(owner)
    }

    /// Counts a place as a secret one, unless it is a usual place for tools. A folder with a usual
    /// place somewhere below it is mixed, and there each entry counts in the same way. In a home
    /// these are only the hidden ones, and `snap`, where Ubuntu's own Firefox keeps passwords.
    fn add(&mut self, place: PathBuf, usual: &[PathBuf], is_home: bool) -> SandyardResult<()> {
        if usual.contains(&place) {
            return Ok(());
        }
        let real = match fs::canonicalize(&place).and_then(|real| ids(&real)) {
            Ok(real) => real,
            // A broken link or a circle leads to no secret.
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                return Ok(());
            }
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Ok(()),
            Err(e) => return Err(unknown(&place, e)),
        };
        if !place.is_dir() || !usual.iter().any(|usual| usual.starts_with(&place)) {
            self.secrets.push((place, real));
            return Ok(());
        }
        self.mixed.push((place.clone(), real));
        for entry in entries(&place)? {
            let name = entry.file_name().unwrap_or_default();
            if !is_home || name.as_bytes().starts_with(b".") || name == "snap" {
                self.add(entry, usual, false)?;
            }
        }
        Ok(())
    }

    /// Opens a tool folder, if the rule allows it.
    pub(crate) fn open(&self, dir: &Path) -> SandyardResult<CheckedDir> {
        self.open_in(dir, None)
            .map_err(|refused| no_tool_folder(dir, refused))
    }

    /// [`Owner::open`] for a folder that may lie in the secret place with the name `around`, and
    /// may still not be or hold it. All other rules stay. The caller says which folder there holds
    /// only a program: this is for [`crate::presets::codex::open_release`] alone.
    pub(crate) fn open_in(&self, dir: &Path, around: Option<&Path>) -> Result<CheckedDir, Refused> {
        let unfit = |reason: String| (Fault::Unfit, format!("cannot be used: {reason}"));
        // All of them come along, also one that holds a vault of the owner.
        if let Some(place) = mount_in(dir).map_err(|e| unfit(e.to_string()))? {
            let reason = format!("is a mount, or has one inside: {place}");
            return Err((Fault::Mount, reason));
        }
        let real = trusted(dir).map_err(|e| unfit(e.message))?;
        if real != dir {
            let reason = format!("lies behind a link or `..`, and is really {real:?}");
            return Err((Fault::Link, reason));
        }
        let own = ids(dir).map_err(|e| unfit(e.to_string()))?;
        let mut mixed = self.mixed.iter();
        if let Some((place, _)) = mixed.find(|(_, real)| real.contains(&own[0])) {
            let reason = format!("is or holds {place:?}, where more than tools can lie");
            return Err((Fault::Mixed, reason));
        }
        let touches = |(place, secret): &&Place| {
            let lies_in = own.contains(&secret[0]) && around != Some(place.as_path());
            lies_in || secret.contains(&own[0])
        };
        if let Some((place, _)) = self.secrets.iter().find(touches) {
            let reason = format!("is, holds or lies in the real place of {place:?}");
            return Err((Fault::Secret, reason));
        }
        tool_place(dir, &self.paths)?;
        let above = dir.parent().unwrap_or(dir);
        open_checked_dir(above, dir.file_name().unwrap_or_default().as_ref())
            .map_err(|e| unfit(e.message))
    }
}

impl Owner {
    /// Opens a folder of `--read-only` once, and decides about what is open: by its device and
    /// inode, and by its place in its file system, which no other name and no mount changes.
    /// `typed` is the full path as the owner gave it.
    pub(crate) fn open_read_only(
        &self,
        typed: &Path,
        project: &ProjectIdentity,
    ) -> SandyardResult<CheckedDir> {
        const OTHER: &str = "Name a folder that holds only what the agent may read, such as the \
             folder of another project.";
        let stop = |reason: String, step: &str| {
            Err(refuse(format!("The read-only folder {typed:?} {reason}")).with_hint(step))
        };
        let unfit = |reason: String| {
            const STEP: &str = "Name a folder that exists and belongs to you. Nobody else may \
                 write to it or to a folder above it: chmod go-w takes that right away.";
            refuse(format!(
                "The read-only folder {typed:?} cannot be used: {reason}"
            ))
            .with_hint(STEP)
        };
        let real = fs::canonicalize(typed).map_err(|e| unfit(e.to_string()))?;
        if real
            .to_str()
            .is_none_or(|name| name.chars().any(char::is_control))
        {
            return Err(unfit("its name is no plain text".into()));
        }
        // The one handle that is checked here, and that the yard gets.
        let dir = anchor(&real).map_err(|e| unfit(e.message))?;
        let meta = dir.metadata().map_err(|e| unfit(e.to_string()))?;
        let own = ids(&real).map_err(|e| unfit(e.to_string()))?;
        let shown = fs::read_link(pinned(&dir)).map_err(|e| unfit(e.to_string()))?;
        if shown != real || own[0] != (meta.dev(), meta.ino()) {
            return Err(unfit("it has been moved just now".into()));
        }
        let at = Position::of(&dir).map_err(|e| unfit(e.message))?;
        let lies = |place: &Path| Position::of_place(place).map_err(|error| unknown(place, error));

        for place in SYSTEM.map(Path::new) {
            let there = lies(place)?;
            if at.is_in(&there) || there.is_in(&at) {
                return stop(
                    format!("is, holds or lies in {place:?}, a folder of the system"),
                    OTHER,
                );
            }
        }
        for (place, real) in &self.mixed {
            if real.contains(&own[0]) || lies(place)?.is_in(&at) {
                return stop(
                    format!("is or holds {place:?}, where keys, sign-ins and settings lie"),
                    OTHER,
                );
            }
        }
        let mut sandyard = Vec::new();
        for place in own_folders(&self.paths) {
            sandyard.push((lies(&place)?, place));
        }
        if let Some((_, place)) = sandyard.iter().find(|(there, _)| at.is_in(there)) {
            return stop(
                format!("is or lies in Sandyard's own folder {place:?}"),
                OTHER,
            );
        }
        for (place, secret) in &self.secrets {
            let there = lies(place)?;
            let same = own.contains(&secret[0]) || secret.contains(&own[0]);
            if same || at.is_in(&there) || there.is_in(&at) {
                return stop(
                    format!("is, holds or lies in {place:?}, where keys and sign-ins can lie"),
                    OTHER,
                );
            }
        }
        if let Some((_, place)) = sandyard.iter().find(|(there, _)| there.is_in(&at)) {
            return stop(format!("holds Sandyard's own folder {place:?}"), OTHER);
        }
        const UNCOMMITTED: &str = "Files that you have not committed stay out of a yard. Commit \
             what the agent needs, or bring in one file with `sandyard admit FILE`.";
        let mut places = Vec::new();
        for place in project_places(project)? {
            places.push((lies(&place)?, place));
        }
        if let Some((_, place)) = places.iter().find(|(there, _)| at.is_in(there)) {
            return stop(
                format!("is or lies in {place:?}, which belongs to this project"),
                UNCOMMITTED,
            );
        }
        if let Some((_, place)) = places.iter().find(|(there, _)| there.is_in(&at)) {
            return stop(
                format!("holds {place:?}, which belongs to this project"),
                UNCOMMITTED,
            );
        }

        // The rules of the tool folders.
        if let Some(place) = mount_in(&real).map_err(|e| unfit(e.to_string()))? {
            return stop(
                format!("is a mount, or has one inside: {place}"),
                "Unmount it, or choose a folder without a mount.",
            );
        }
        trusted(&real).map_err(|e| unfit(e.message))?;
        owned(&meta).map_err(|e| unfit(e.message))?;
        // Words and disk differ only across a link: `..` through real folders changes nothing.
        if lexical(typed) != real {
            return stop(
                format!("is reached through a link, and is really {real:?}"),
                "Name the real folder, if the agent may read it.",
            );
        }
        Ok(CheckedDir::from_verified(
            dir.into(),
            real,
            meta.dev(),
            meta.ino(),
        ))
    }
}

/// The path as its words read, without a look at the disk: `a/b/..` is `a`.
fn lexical(path: &Path) -> PathBuf {
    let mut plain = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => (),
            Component::ParentDir => {
                plain.pop();
            }
            part => plain.push(part),
        }
    }
    plain
}

/// Every folder of this project: this worktree, the folder of Git, the main worktree and all
/// linked ones. Each of them can hold files that are not committed.
fn project_places(project: &ProjectIdentity) -> SandyardResult<Vec<PathBuf>> {
    let common = &project.git_common_dir;
    let mut places = vec![project.worktree_root.clone(), common.clone()];
    if common.file_name() == Some(OsStr::new(".git")) {
        places.extend(common.parent().map(Path::to_owned));
    }
    let linked = common.join("worktrees");
    let entries = match fs::read_dir(&linked) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(places),
        Err(e) => return Err(unknown(&linked, e)),
    };
    for entry in entries {
        let entry = entry.map_err(|e| unknown(&linked, e))?.path();
        let file = entry.join("gitdir");
        let text = match fs::symlink_metadata(&file) {
            // Another kind of file could make this wait forever.
            Ok(m) if m.is_file() && m.len() <= MAX_GITDIR_BYTES => {
                fs::read(&file).map_err(|e| unknown(&file, e))?
            }
            Ok(_) => return Err(unknown(&file, ErrorKind::InvalidData.into())),
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(unknown(&file, e)),
        };
        // It names the `.git` file of the worktree, also relative to its own folder.
        let named = entry.join(OsStr::from_bytes(text.trim_ascii_end()));
        let worktree = named.parent().unwrap_or(&named);
        // A worktree that is gone has nothing to read.
        if worktree.symlink_metadata().is_ok() {
            places.push(worktree.to_owned());
        }
    }
    Ok(places)
}

fn entries(dir: &Path) -> SandyardResult<Vec<PathBuf>> {
    let all = fs::read_dir(dir).and_then(|all| all.map(|entry| Ok(entry?.path())).collect());
    all.map_err(|e| unknown(dir, e))
}

/// The home of this user in the list of the system, also when `HOME` says something else.
fn account_home() -> SandyardResult<PathBuf> {
    let out = Command::new("/usr/bin/timeout")
        .args(["5", "/usr/bin/getent", "passwd", &euid().to_string()])
        .env_clear()
        .output()
        .map_err(refuse)?;
    let home = out.stdout.split(|&b| b == b':').nth(5);
    let home = home.filter(|home| home.starts_with(b"/"));
    home.map(|home| OsStr::from_bytes(home).into())
        .ok_or_else(|| {
            refuse("The system does not know your home folder")
                .with_hint("Look at the answer of: getent passwd $(id -u)")
        })
}

/// The first mount at this folder or below it.
fn mount_in(dir: &Path) -> io::Result<Option<String>> {
    // The kernel writes these two letters as numbers. The rules allow no tab and no line break.
    let dir = dir.to_string_lossy();
    let dir = dir.replace('\\', "\\134").replace(' ', "\\040");
    let mounts = fs::read("/proc/self/mountinfo")?;
    let mounts = String::from_utf8_lossy(&mounts);
    let mut places = mounts.lines().filter_map(|line| line.split(' ').nth(4));
    let place = places.find(|place| Path::new(place).starts_with(&dir));
    Ok(place.map(str::to_owned))
}

/// Opens each tool folder that the owner has listed, if the rule allows it. The wall compares the
/// open folders with their paths again and shows them for reading only.
pub fn validate_tool_dirs(dirs: &[PathBuf], owner: &Owner) -> SandyardResult<Vec<CheckedDir>> {
    dirs.iter().map(|dir| owner.open(dir)).collect()
}

/// Where a place really lies.
fn lies(place: &Path) -> SandyardResult<Position> {
    Position::of_place(place).map_err(|error| unknown(place, error))
}

/// The folders of the project of a start, and where they really lie. The home does not count as a
/// project, also when a Git folder lies in it: the usual tool folders are all there.
#[derive(Default)]
pub(crate) struct ProjectFolders(Vec<(Position, PathBuf)>);

impl ProjectFolders {
    fn of(project: &ProjectIdentity, owner: &Owner) -> SandyardResult<Self> {
        let home = lies(&owner.home)?;
        let mut folders = Vec::new();
        for place in project_places(project)? {
            let there = lies(&place)?;
            if !home.is_in(&there) {
                folders.push((there, place));
            }
        }
        Ok(Self(folders))
    }

    /// The one that `dir` is or lies in.
    pub(crate) fn around(&self, dir: &Path) -> SandyardResult<Option<&Path>> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let at = lies(dir)?;
        let found = self.0.iter().find(|(there, _)| at.is_in(there));
        Ok(found.map(|(_, place)| place.as_path()))
    }
}

impl Owner {
    /// For a start in this project.
    pub(crate) fn starting_in(mut self, project: &ProjectIdentity) -> Self {
        self.project = Some(project.clone());
        self
    }

    /// The project of the start that this is about, if any.
    pub(crate) fn project(&self) -> Option<&ProjectIdentity> {
        self.project.as_ref()
    }

    /// The folders of the project that this is about. There are none when it is about no project.
    pub(crate) fn project_folders(&self) -> SandyardResult<ProjectFolders> {
        let project = self.project.as_ref();
        project.map_or_else(
            || Ok(ProjectFolders::default()),
            |p| ProjectFolders::of(p, self),
        )
    }
}

/// The message of [`refuse_tools_in_the_project`]. It names no folder, so a preview can know it.
pub(crate) const TOOLS_IN_THE_PROJECT: &str = "A tool folder may not lie in the project. An agent could \
     commit another program there, and after `sandyard land` the next yard would start it.";

/// Refuses a tool folder in the project that the owner starts in, if there is one. An agent can commit
/// a program there, and once it is landed the next yard would start it, also as another agent with
/// another sign-in. A folder that only holds the project is no such one:
/// [`crate::presets::find_agent_program`] looks at the program.
pub(crate) fn refuse_tools_in_the_project(
    dirs: &[CheckedDir],
    owner: &Owner,
) -> SandyardResult<()> {
    if dirs.is_empty() {
        return Ok(());
    }
    let folders = owner.project_folders()?;
    for dir in dirs {
        if let Some(place) = folders.around(dir.path())? {
            return Err(refuse(TOOLS_IN_THE_PROJECT).with_hint(format!(
                "The tool folder {:?} is or lies in {place:?}, which belongs to this project. Delete it \
                 from `tool_dirs` in {}, or from the rules.toml of this yard if that has a list. \
                 Install the program in a folder outside the project, and list that one.",
                dir.path(),
                shown_path(&owner.paths.config_file)
            )));
        }
    }
    Ok(())
}

/// The owner, and the tool folders of `rules` as a yard shows them. A start and
/// `sandyard check --agent` both begin with this. `yard_rules_file` is the one of the yard, or
/// `None` for a new yard. With a list of its own there, the global one means nothing to the yard.
/// Without a `project`, nothing is compared with one.
pub(crate) fn owner_with_tools(
    paths: &SandyardPaths,
    rules: &Rules,
    yard_rules_file: Option<&Path>,
    project: Option<&ProjectIdentity>,
) -> SandyardResult<(Owner, Vec<CheckedDir>)> {
    let mut owner = Owner::from_env(paths)?;
    owner.can_add = yard_rules_file.is_none_or(|file| matches!(has_tool_dirs(file), Ok(false)));
    owner.project = project.cloned();
    let tool_dirs = validate_tool_dirs(&rules.tool_dirs, &owner)?;
    refuse_tools_in_the_project(&tool_dirs, &owner)?;
    Ok((owner, tool_dirs))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`crate::presets::codex::open_release`] asks for a folder in `~/.codex`. Neither `~/.codex`
    /// nor a folder that holds it is one.
    #[test]
    fn the_exception_is_only_for_what_lies_in_the_secret_place() {
        // Nobody else can write above it, as they can in `/tmp`.
        let base = tempfile::tempdir_in("target").unwrap();
        let home = fs::canonicalize(base.path()).unwrap();
        let (outer, around) = (home.join("settings"), home.join(".codex"));
        let real = outer.join("codex");
        for dir in [&real.join("release"), &home.join(".other/release")] {
            fs::create_dir_all(dir).unwrap();
        }
        std::os::unix::fs::symlink(&real, &around).unwrap();
        let var = |name: &str| (name == "HOME").then(|| home.clone().into());
        let paths = SandyardPaths::with_base(Path::new("/var/none"));
        let owner = Owner::new(&home, var, &paths).unwrap();
        let fault = |dir: &Path, around| owner.open_in(dir, around).map(drop).map_err(|e| e.0);

        let release = real.join("release");
        assert_eq!(fault(&release, Some(&around)), Ok(()));
        assert_eq!(fault(&release, None), Err(Fault::Secret));
        for dir in [&real, &outer, &home.join(".other/release")] {
            assert_eq!(fault(dir, Some(&around)), Err(Fault::Secret), "{dir:?}");
        }
    }
}
