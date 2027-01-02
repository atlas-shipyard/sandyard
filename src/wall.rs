//! Bubblewrap outer wall, protected file mounts, and placeholders for missing protected paths.
//!
//! The mounts have one order: the empty root, the system's folders, the temporary folders, the
//! writable folders, and the protected files last. Every folder or file of the owner enters and
//! leaves this module as a verified open handle (`CheckedDir`, `CheckedFile`, `VerifiedMount`,
//! `MountPlan`). Paths are used only to place it inside and to name it in messages.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;
use std::fs::{self, File, Permissions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use crate::folders::{
    anchor, at, check_no_protected_overlap, child, error, mkdir, only_ours, owned, pinned, refuse,
    remove_child, trusted,
};
use crate::presets::{Setting, codex::is_release, setting};
use crate::tools::{Fault, Refused, no_tool_folder};
use crate::types::{
    CheckedDir, CheckedFile, CheckedHandle, INSIDE_COPY_DIR, INSIDE_YARD_HOME, MountAccess,
    MountPlan, MountStep, PresetSpec, ProbeKind, ProbeReport, ProbeStatus, ProtectedEntryKind,
    ProtectedPath, ProtectedRoot, Refusal, RefusalKind, SandyardPaths, SandyardResult,
    VerifiedMount, WallInputs,
};

/// The certificates have this place in every yard.
pub const INSIDE_CA_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";
/// nono's own home, which the command cannot open.
pub const INSIDE_NONO_HOME: &str = "/run/nono-home";
/// nono's record. It has a size of its own, so that nothing else can fill it.
pub const INSIDE_NONO_STATE: &str = "/run/nono-state";
pub(crate) const NONO_STATE_BYTES: u64 = 64 * 1024 * 1024;

const BWRAP: &str = "/usr/bin/bwrap";

// The root folder holds these links into `/usr` and these empty places, and nothing else. The
// Ubuntu rule allows mounts only in these places.
const ROOT_LINKS: [&str; 4] = ["bin", "lib", "lib64", "sbin"];
const ROOT_PLACES: [&str; 10] = [
    "dev", "etc", "home", "proc", "root", "run", "tmp", "usr", "var", "work",
];
/// Places with a size that the command may fill. `/etc`, `/run` and `/work` are closed after they
/// have been prepared.
const TEMPORARY: [&str; 7] = ["/etc", "/home", "/root", "/run", "/tmp", "/var", "/work"];
/// Where a yard shows the folders of `--read-only`: on the fresh `/var` of the yard.
pub const INSIDE_READ_ONLY: &str = "/var/ro";
/// Where a tool folder of the owner may lie. `/tmp` is writable, and the other places could show
/// sockets and processes of the computer.
const TOOL_PLACES: [&str; 4] = ["/home", "/root", "/var", "/work"];
/// Where a yard looks for programs, in the order of its `PATH`.
pub(crate) const SYSTEM_BIN_DIRS: [&str; 3] = ["/usr/local/bin", "/usr/bin", "/bin"];

/// Every place of the system that a yard shows.
pub(crate) fn system_places() -> impl Iterator<Item = PathBuf> {
    let links = ROOT_LINKS.map(|link| Path::new("/").join(link));
    let files = ETC.map(PathBuf::from).into_iter();
    files.chain(links).chain(["/usr".into()])
}

/// Files of the computer that the yard sees in `/etc`. Ubuntu needs the last two: the list of
/// libraries, and a folder of links through which `awk` or `cc` are found.
const ETC: [&str; 7] = [
    "/etc/passwd",
    "/etc/group",
    "/etc/nsswitch.conf",
    "/etc/protocols",
    "/etc/services",
    "/etc/ld.so.cache",
    "/etc/alternatives",
];
const HOSTS: &[u8] = b"127.0.0.1 localhost\n::1 localhost\n";

/// Git reads this file in every Git folder, and takes hooks and settings from the folder that it
/// names. Git stops when the file is empty, so its placeholder names the same folder. With `.`
/// instead of `./`, libgit2 finds no repository, and `cargo new` makes one inside the copy.
const COMMONDIR: &str = ".git/commondir";
const SAME_FOLDER: &[u8] = b"./\n";
const EXCLUDE: &str = ".git/info/exclude";

pub(crate) const PROJECT_SETTINGS: &str = ".sandyard.toml";

const COPY_FILES: [&str; 4] = [
    ".git/config",
    ".git/config.worktree",
    COMMONDIR,
    ".mcp.json",
];
const COPY_DIRS: [&str; 10] = [
    ".git/hooks",
    ".git/info",
    ".agents",
    ".claude",
    ".codex",
    ".cursor",
    ".gemini",
    ".grok",
    ".opencode",
    ".windsurf",
];
const GITCONFIG: &str = ".gitconfig";
const HOME_FILES: [&str; 17] = [
    GITCONFIG,
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".inputrc",
    ".profile",
    ".zshenv",
    ".zprofile",
    ".zshrc",
    ".zlogin",
    ".zlogout",
    // zsh runs a compiled file instead of the one beside it when it is newer.
    ".zshenv.zwc",
    ".zprofile.zwc",
    ".zshrc.zwc",
    ".zlogin.zwc",
    ".zlogout.zwc",
];
const HOME_DIRS: [&str; 2] = [".config/git", ".config/fish"];

const MAX_EXCLUDE_BYTES: u64 = 1024 * 1024;
const MAX_CLEANED_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ENTRIES: usize = 10_000;

/// Returns the default protected paths for a yard, extended with any preset-specific paths.
pub fn protected_paths_for_run(preset: Option<&PresetSpec>) -> SandyardResult<Vec<ProtectedPath>> {
    use ProtectedEntryKind::{Directory, File};
    use ProtectedRoot::{Copy, YardHome};
    let list = |names: &[&str], root, kind| -> Vec<ProtectedPath> {
        let path = |name: &&str| ProtectedPath {
            root,
            relative_path: name.into(),
            kind,
        };
        names.iter().map(path).collect()
    };
    let mut all = [
        list(&COPY_FILES, Copy, File),
        list(&COPY_DIRS, Copy, Directory),
        list(&HOME_FILES, YardHome, File),
        list(&HOME_DIRS, YardHome, Directory),
    ]
    .concat();
    all.extend(preset.into_iter().flat_map(|p| p.protected_paths.clone()));
    Ok(all)
}

/// Copy-side protected paths for this run (`preset` or base only), as relative names.
pub(crate) fn copy_protected_places(preset: Option<&PresetSpec>) -> SandyardResult<Vec<String>> {
    Ok(protected_paths_for_run(preset)?
        .into_iter()
        .filter(|p| p.root == ProtectedRoot::Copy)
        .map(|p| p.relative_path.to_string_lossy().into_owned())
        .collect())
}

/// All copy-side protected paths across base Sandyard and every built-in preset, deduplicated in
/// stable order. One shared source for placeholder cleanup across preset switches.
pub(crate) fn all_copy_protected_paths() -> SandyardResult<Vec<ProtectedPath>> {
    let mut all: Vec<ProtectedPath> = Vec::new();
    let mut push = |p: ProtectedPath| {
        if p.root == ProtectedRoot::Copy
            && !all.iter().any(|seen| seen.relative_path == p.relative_path)
        {
            all.push(p);
        }
    };
    for p in protected_paths_for_run(None)? {
        push(p);
    }
    for preset in crate::presets::all_presets()? {
        for p in preset.protected_paths {
            push(p);
        }
    }
    Ok(all)
}

/// Relative names of [`all_copy_protected_paths`].
pub(crate) fn all_copy_protected_places() -> SandyardResult<Vec<String>> {
    Ok(all_copy_protected_paths()?
        .into_iter()
        .map(|p| p.relative_path.to_string_lossy().into_owned())
        .collect())
}

fn inside(root: ProtectedRoot) -> &'static Path {
    Path::new(match root {
        ProtectedRoot::Copy => INSIDE_COPY_DIR,
        ProtectedRoot::YardHome => INSIDE_YARD_HOME,
    })
}

/// The folders between a writable folder and a path in it, from the top.
fn parents(path: &Path) -> Vec<&Path> {
    let mut all: Vec<_> = path.ancestors().skip(1).collect();
    all.pop();
    all.reverse();
    all
}

/// Pin settings already in the copy without creating a file or a Git exclusion.
pub fn existing_project_settings(copy_dir: &CheckedDir) -> SandyardResult<Option<VerifiedMount>> {
    let Some(file) = project_settings_file(copy_dir)? else {
        return Ok(None);
    };
    // Only the owner's recorded base can establish that this is the agent's own file.
    // A missing note or an unreachable commit must leave the lock in place.
    let note = copy_dir.path().with_extension("json");
    let entries = crate::yards::read_copy_metadata(&note).and_then(|meta| {
        crate::safe_git::SafeGit::owner(&meta.place)
            .args([
                "ls-tree",
                "-z",
                "--full-tree",
                &meta.base_commit,
                "--",
                PROJECT_SETTINGS,
            ])
            .read()
    });
    if entries.is_ok_and(|list| list.is_empty()) {
        return Ok(None);
    }
    Ok(Some(VerifiedMount {
        source: handle(file, copy_dir.path().join(PROJECT_SETTINGS), Need::File)?,
        target: inside(ProtectedRoot::Copy).join(PROJECT_SETTINGS),
        access: MountAccess::ReadOnly,
    }))
}

pub(crate) fn project_settings_file(copy_dir: &CheckedDir) -> SandyardResult<Option<File>> {
    let copy = Tree::new(copy_dir)?;
    let path = Path::new(PROJECT_SETTINGS);
    copy.open(path, Need::File).map_err(|e| {
        if e.hint.as_deref() == Some(REPLACE) {
            e.with_hint(
                "Inspect it from outside the yard, then delete it. The yard starts without it.",
            )
        } else {
            e
        }
    })
}

/// Ensures every protected path exists (creating empty placeholder files or directories inside
/// the copy and listing them in `.git/info/exclude` when missing) and returns verified open
/// [`VerifiedMount`] handles ready for [`build_mount_plan`].
///
/// Only files that are reset or cleaned here, before each start, stay writable. Other protected
/// paths are read-only.
/// The folders between them and the copy or the home are in
/// the list too, writable: Linux refuses to rename or delete a folder that is a mount itself, but
/// it would rename the parent of one, and the agent could then make a new, open one.
pub fn prepare_placeholders(
    copy_dir: &CheckedDir,
    yard_home: &CheckedDir,
    protected: &[ProtectedPath],
) -> SandyardResult<Vec<VerifiedMount>> {
    prepare_placeholders_with_git_route(copy_dir, yard_home, protected, None)
}

/// The first line of the yard's `.gitconfig` that Sandyard writes for the Git route.
const GIT_ROUTE_MARK: &str =
    "# Written by Sandyard at each start: Git reaches GitHub only through the Git route.\n";
/// The first line of the `.gitconfig` that Sandyard writes for every other yard.
const GIT_PROXY_MARK: &str =
    "# Written by Sandyard at each start: Git signs in to the yard's proxy at once.\n";
/// The variable `GIT_HTTP_PROXY_AUTHMETHOD` of the yard says the same (see `starter`). It does not
/// reach a Git that a program starts with a cleaned environment, as Hugo does; this file does.
const GIT_PROXY_SETTING: &str = "[http]\n\tproxyAuthMethod = basic\n";

/// The yard's `.gitconfig` for a yard that pushes to `repository` (`OWNER/REPO`): every address of
/// that repository on GitHub leads to the Git route, which holds the push token outside of the
/// yard. `None` for a name that could not stand in a Git setting unchanged.
pub fn git_route_config(repository: &str) -> Option<String> {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-._".contains(&b);
    let (owner, repo) = repository.split_once('/')?;
    if owner.is_empty()
        || repo.is_empty()
        || !repository.bytes().all(|b| plain(b) || b == b'/')
        || repo.contains('/')
    {
        return None;
    }
    let route = crate::routes::GIT_ROUTE;
    let mut text =
        format!("{GIT_ROUTE_MARK}{GIT_PROXY_SETTING}[url \"http://{route}/{repository}\"]\n");
    for address in [
        format!("https://github.com/{repository}"),
        format!("http://github.com/{repository}"),
        format!("git@github.com:{repository}"),
        format!("ssh://git@github.com/{repository}"),
    ] {
        text.push_str(&format!("\tinsteadOf = {address}\n"));
    }
    Some(text)
}

/// [`prepare_placeholders`] for a run that may have a Git route. With `git_repository`, the
/// yard's `.gitconfig` gets [`git_route_config`] before it is mounted read-only, so the agent can
/// never point Git elsewhere during the run. Without, an empty `.gitconfig` and one that Sandyard
/// wrote for an earlier run get only the setting for the proxy, and any other one stays as it is.
pub fn prepare_placeholders_with_git_route(
    copy_dir: &CheckedDir,
    yard_home: &CheckedDir,
    protected: &[ProtectedPath],
    git_repository: Option<&str>,
) -> SandyardResult<Vec<VerifiedMount>> {
    let git_config = match git_repository {
        Some(repository) => Some(git_route_config(repository).ok_or_else(|| {
            refuse(format!(
                "the repository {repository:?} cannot be written into the yard's Git settings"
            ))
        })?),
        None => None,
    };
    let copy = Tree::new(copy_dir)?;
    let home = Tree::new(yard_home)?;
    for p in protected {
        let mut parts = p.relative_path.components().peekable();
        if parts.peek().is_none() || parts.any(|c| !matches!(c, Component::Normal(_))) {
            return Err(refuse(format!(
                "{:?} is no path that can be protected",
                p.relative_path
            )));
        }
    }
    // Without this the walk below would make an empty one.
    if copy.open(Path::new(".git"), Need::Parent)?.is_none() {
        return Err(copy.stop(Path::new(".git"), "is missing", "Delete this yard."));
    }
    list_placeholders(&copy, protected)?;

    let mut mounts = BTreeMap::new();
    let mut add = |p: &ProtectedPath, path: &Path, need: Need| {
        let tree = match p.root {
            ProtectedRoot::Copy => &copy,
            ProtectedRoot::YardHome => &home,
        };
        let preset = if need == Need::File { setting(p) } else { None };
        if let Some(Setting::Cleaned(clean)) = preset {
            return tree.clean_setting(path, clean);
        }
        let f = tree.take(path, need).map_err(|e| {
            if preset.is_some() && e.hint.as_deref() == Some(REPLACE) {
                e.with_hint(
                    "Inspect this file outside the yard and remove it. Sandyard restores \
                             its own contents at every start, overwriting any changes.",
                )
            } else {
                e
            }
        })?;
        if need == Need::Folder {
            tree.check_contents(path, protected, p.root)?;
        } else if p.root == ProtectedRoot::Copy && path == Path::new(COMMONDIR) {
            tree.fill_commondir(&f)?;
        } else if p.root == ProtectedRoot::YardHome && path == Path::new(GITCONFIG) {
            tree.set_git_route(&f, git_config.as_deref())?;
        } else if let Some(Setting::Locked(text) | Setting::ResetOnStart(text)) = preset {
            tree.restore_setting(path, &f, text.as_bytes())?;
            if matches!(preset, Some(Setting::ResetOnStart(_))) {
                return Ok(());
            }
        }
        let target = inside(p.root).join(path);
        let mount = VerifiedMount {
            source: handle(f, tree.host.join(path), need)?,
            target: target.clone(),
            access: match need {
                Need::Parent => MountAccess::ReadWrite,
                _ => MountAccess::ReadOnly,
            },
        };
        mounts.entry(target).or_insert(mount);
        SandyardResult::Ok(())
    };
    for p in protected {
        let need = match p.kind {
            ProtectedEntryKind::File => Need::File,
            ProtectedEntryKind::Directory => Need::Folder,
        };
        add(p, &p.relative_path, need)?;
    }
    // Last, so that a parent that is protected itself stays read-only.
    for p in protected {
        for path in parents(&p.relative_path) {
            add(p, path, Need::Parent)?;
        }
    }
    if let Some(settings) = existing_project_settings(copy_dir)? {
        mounts.insert(settings.target.clone(), settings);
    }
    // In this order every folder comes before what lies in it.
    Ok(mounts.into_values().collect())
}

/// Puts the missing paths of the copy on the list of files that Git ignores, once. This comes
/// before they are made, so that a start that fails in between leaves no unlisted file.
fn list_placeholders(copy: &Tree, protected: &[ProtectedPath]) -> SandyardResult<()> {
    let mut lines = Vec::new();
    for p in protected {
        let path = &p.relative_path;
        if p.root == ProtectedRoot::Copy
            && !path.starts_with(".git")
            && child(&copy.dir, path).is_err_and(|e| e.kind() == ErrorKind::NotFound)
        {
            lines.push([b"/", path.as_os_str().as_bytes()].concat());
        }
    }
    if lines.is_empty() {
        return Ok(());
    }
    let path = Path::new(EXCLUDE);
    let f = copy.take(path, Need::File)?;
    let failed = |e: io::Error| copy.stop(path, &e.to_string(), RIGHTS);
    if f.metadata().map_err(failed)?.len() > MAX_EXCLUDE_BYTES {
        return Err(copy.stop(path, "is larger than 1 MiB", REPLACE));
    }
    let mut old = Vec::new();
    File::open(pinned(&f))
        .and_then(|f| f.take(MAX_EXCLUDE_BYTES).read_to_end(&mut old))
        .map_err(failed)?;
    lines.retain(|line| !old.split(|&b| b == b'\n').any(|l| l == line));
    let mut new = Vec::new();
    for line in lines {
        if new.is_empty() && old.last().is_some_and(|&b| b != b'\n') {
            new.push(b'\n');
        }
        new.extend(line);
        new.push(b'\n');
    }
    File::options()
        .append(true)
        .open(pinned(&f))
        .and_then(|mut f| f.write_all(&new))
        .map_err(failed)
}

fn handle(f: File, path: PathBuf, need: Need) -> SandyardResult<CheckedHandle> {
    let m = f.metadata().map_err(error)?;
    let (dev, ino) = (m.dev(), m.ino());
    Ok(if need == Need::File {
        let (links, size) = (m.nlink(), m.len());
        CheckedHandle::File(CheckedFile::from_verified(
            f.into(),
            path,
            dev,
            ino,
            links,
            size,
        ))
    } else {
        CheckedHandle::Dir(CheckedDir::from_verified(f.into(), path, dev, ino))
    })
}

#[derive(Clone, Copy, PartialEq)]
enum Need {
    /// An ordinary file with one name.
    File,
    /// A folder that will be read-only.
    Folder,
    /// A folder that stays writable, because only something in it is protected.
    Parent,
}

const REPLACE: &str = "Look at it from outside the yard, then delete it or put an ordinary file or \
     folder of your own in its place. If it is missing, the next start makes an empty one.";
const CLEANED: &str = "Sandyard must look into this file before each start, because an earlier run can \
     leave settings in it. Look at it from outside the yard, then repair it or delete it. Without it, \
     the agent asks its first questions again.";
const RIGHTS: &str = "Give yourself the rights back with chmod u+rwX.";

/// The copy or the home of a yard. The agent may have prepared anything in it during the last
/// run, so nothing is opened through a link, and each folder on the way is looked at by itself.
struct Tree<'a> {
    dir: File,
    host: &'a Path,
}

impl<'a> Tree<'a> {
    fn new(dir: &'a CheckedDir) -> SandyardResult<Self> {
        let fd = dir.as_fd().try_clone_to_owned().map_err(error)?;
        Ok(Self {
            dir: fd.into(),
            host: dir.path(),
        })
    }

    fn stop(&self, path: &Path, reason: &str, hint: &str) -> Refusal {
        refuse(format!("{:?} {reason}", self.host.join(path))).with_hint(hint)
    }

    /// Opens what is at `path`, if anything, and refuses everything but the thing we need.
    fn open(&self, path: &Path, need: Need) -> SandyardResult<Option<File>> {
        let f = match child(&self.dir, path) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(match e.raw_os_error() {
                    Some(libc::ELOOP) => self.stop(path, "is a link", REPLACE),
                    Some(libc::EACCES) => self.stop(path, "cannot be opened", RIGHTS),
                    Some(libc::ENOSYS) => error(e),
                    _ => self.stop(path, &e.to_string(), REPLACE),
                });
            }
        };
        let m = f.metadata().map_err(error)?;
        owned(&m).map_err(|e| self.stop(path, &format!("has an {}", e.message), REPLACE))?;
        let rights = match need {
            Need::File if !m.is_file() => {
                return Err(self.stop(path, "is not an ordinary file", REPLACE));
            }
            Need::File if m.nlink() != 1 => {
                let reason = "has a second name (a hard link), through which it could be changed";
                return Err(self.stop(path, reason, REPLACE));
            }
            Need::Folder | Need::Parent if !m.is_dir() => {
                return Err(self.stop(path, "is not a folder", REPLACE));
            }
            Need::File => 0o400,
            Need::Folder => 0o500,
            Need::Parent => 0o700,
        };
        if m.mode() & rights != rights {
            return Err(self.stop(path, "has lost the rights of its owner", RIGHTS));
        }
        Ok(Some(f))
    }

    /// Opens `path`, after it has made whatever was missing.
    fn take(&self, path: &Path, need: Need) -> SandyardResult<File> {
        let mut dir = self.dir.try_clone().map_err(error)?;
        for parent in parents(path) {
            dir = self.entry(&dir, parent, Need::Parent)?;
        }
        self.entry(&dir, path, need)
    }

    fn entry(&self, dir: &File, path: &Path, need: Need) -> SandyardResult<File> {
        if let Some(f) = self.open(path, need)? {
            return Ok(f);
        }
        let name = Path::new(path.file_name().unwrap_or_default());
        let made = if need == Need::File {
            let mut new = File::options();
            new.write(true).create_new(true).mode(0o600);
            new.open(pinned(dir).join(name)).map(drop)
        } else {
            mkdir(dir, name)
        };
        made.map_err(|e| self.stop(path, &format!("cannot be made: {e}"), RIGHTS))?;
        self.open(path, need)?
            .ok_or_else(|| self.stop(path, "has vanished", REPLACE))
    }

    /// Use the checked, single-link file itself, both for a new placeholder
    /// and for an older yard. Never reopen a name supplied by the yard.
    fn restore_setting(&self, path: &Path, f: &File, expected: &[u8]) -> SandyardResult<()> {
        let failed = |e: io::Error| self.stop(path, &e.to_string(), RIGHTS);
        let mut current = Vec::new();
        File::open(pinned(f))
            .and_then(|file| {
                file.take(expected.len() as u64 + 1)
                    .read_to_end(&mut current)
            })
            .map_err(failed)?;
        if current != expected {
            File::options()
                .write(true)
                .truncate(true)
                .open(pinned(f))
                .and_then(|mut file| file.write_all(expected))
                .map_err(failed)?;
        }
        Ok(())
    }

    /// Takes the settings of an earlier run out of a file that the agent needs and may write.
    /// Its other content stays as it is, letter for letter. A new file takes the place of the old
    /// one in one step, so that a sudden end leaves one of them whole.
    fn clean_setting(
        &self,
        path: &Path,
        clean: fn(&str) -> serde_json::Result<String>,
    ) -> SandyardResult<()> {
        let advise = |e: Refusal| match e.hint.as_deref() {
            Some(REPLACE) => e.with_hint(CLEANED),
            _ => e,
        };
        let Some(f) = self.open(path, Need::File).map_err(advise)? else {
            return Ok(());
        };
        let failed = |e: io::Error| self.stop(path, &format!("cannot be cleaned: {e}"), RIGHTS);
        let mut old = Vec::new();
        File::open(pinned(&f))
            .and_then(|f| f.take(MAX_CLEANED_BYTES + 1).read_to_end(&mut old))
            .map_err(failed)?;
        if old.len() as u64 > MAX_CLEANED_BYTES {
            return Err(self.stop(path, "is larger than 16 MiB", CLEANED));
        }
        let no_json = |e: &dyn Display| self.stop(path, &format!("is no valid JSON: {e}"), CLEANED);
        let old = str::from_utf8(&old).map_err(|e| no_json(&e))?;
        let new = clean(old).map_err(|e| no_json(&e))?;
        if new == old {
            return Ok(());
        }

        let parent = path.parent().unwrap_or(Path::new(""));
        let dir = child(&self.dir, &Path::new(".").join(parent)).map_err(failed)?;
        // A run or a start that ended suddenly can have left anything at this name.
        let name = path.file_name().unwrap_or_default();
        let mut unfinished = name.to_owned();
        unfinished.push(".sandyard-new");
        let unfinished = Path::new(&unfinished);
        let temp = pinned(&dir).join(unfinished);
        if temp.symlink_metadata().is_ok() {
            remove_child(&dir, unfinished)?;
        }
        let replace = || {
            let mut f = File::options()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temp)?;
            // The umask can take rights away, and then the next start would refuse the file.
            f.set_permissions(Permissions::from_mode(0o600))?;
            f.write_all(new.as_bytes())?;
            f.sync_all()?;
            fs::rename(&temp, pinned(&dir).join(name))?;
            File::open(pinned(&dir))?.sync_all()
        };
        replace().map_err(|e| {
            let _ = fs::remove_file(&temp);
            failed(e)
        })
    }

    /// Writes the yard's `.gitconfig`: the Git route, or only the setting for the proxy. Without a
    /// route, a file that somebody else wrote stays. Uses the checked, single-link file itself.
    fn set_git_route(&self, f: &File, config: Option<&str>) -> SandyardResult<()> {
        let path = Path::new(GITCONFIG);
        if let Some(config) = config {
            return self.restore_setting(path, f, config.as_bytes());
        }
        let failed = |e: io::Error| self.stop(path, &e.to_string(), RIGHTS);
        let longest = GIT_ROUTE_MARK.len().max(GIT_PROXY_MARK.len()) as u64;
        let mut start = Vec::new();
        File::open(pinned(f))
            .and_then(|f| f.take(longest).read_to_end(&mut start))
            .map_err(failed)?;
        let ours = [GIT_ROUTE_MARK, GIT_PROXY_MARK]
            .iter()
            .any(|mark| start.starts_with(mark.as_bytes()));
        if ours || start.is_empty() {
            let text = format!("{GIT_PROXY_MARK}{GIT_PROXY_SETTING}");
            return self.restore_setting(path, f, text.as_bytes());
        }
        Ok(())
    }

    fn fill_commondir(&self, f: &File) -> SandyardResult<()> {
        let path = Path::new(COMMONDIR);
        let failed = |e: io::Error| self.stop(path, &e.to_string(), RIGHTS);
        let mut text = Vec::new();
        File::open(pinned(f))
            .and_then(|f| f.take(8).read_to_end(&mut text))
            .map_err(failed)?;
        if text.is_empty() {
            let mut f = File::options()
                .write(true)
                .open(pinned(f))
                .map_err(failed)?;
            return f.write_all(SAME_FOLDER).map_err(failed);
        }
        if text != SAME_FOLDER {
            let reason = "leads Git to the hooks and settings of another folder";
            return Err(self.stop(path, reason, REPLACE));
        }
        Ok(())
    }

    /// A read-only folder protects the names in it, but not a file with a second name elsewhere
    /// or the far end of a link. A link to another protected path is fine: projects use them to
    /// share one folder between several agents.
    fn check_contents(
        &self,
        top: &Path,
        protected: &[ProtectedPath],
        root: ProtectedRoot,
    ) -> SandyardResult<()> {
        let mut todo = vec![top.to_owned()];
        let mut seen = 0;
        while let Some(path) = todo.pop() {
            let Some(dir) = self.open(&path, Need::Folder)? else {
                continue;
            };
            for entry in fs::read_dir(pinned(&dir)).map_err(error)? {
                let entry = entry.map_err(error)?;
                seen += 1;
                if seen > MAX_ENTRIES {
                    let reason = format!("holds more than {MAX_ENTRIES} files and folders");
                    return Err(self.stop(top, &reason, REPLACE));
                }
                let path = path.join(entry.file_name());
                let kind = entry.file_type().map_err(error)?;
                if kind.is_symlink() {
                    let target = fs::read_link(entry.path()).map_err(error)?;
                    let end = end_of_link(&path, &target);
                    if !end.is_some_and(|end| {
                        protected.iter().any(|p| {
                            p.root == root
                                && end.starts_with(&p.relative_path)
                                && !setting(p).is_some_and(Setting::stays_writable)
                        })
                    }) {
                        let reason = "is a link to a place that is not protected";
                        return Err(self.stop(&path, reason, REPLACE));
                    }
                } else if kind.is_dir() {
                    todo.push(path);
                } else {
                    self.open(&path, Need::File)?;
                }
            }
        }
        Ok(())
    }
}

/// Where a link leads, as far as its text alone can say. After a name, `..` could start from
/// the far end of another link, so it is allowed only in front.
fn end_of_link(link: &Path, target: &Path) -> Option<PathBuf> {
    let mut end = link.parent()?.to_owned();
    let mut down = false;
    for part in target.components() {
        match part {
            Component::CurDir => (),
            Component::ParentDir if !down && end.pop() => (),
            Component::Normal(name) => {
                down = true;
                end.push(name);
            }
            _ => return None,
        }
    }
    Some(end)
}

/// Consumes verified [`WallInputs`] and builds a [`MountPlan`] that keeps every open handle
/// alive until the wall helper / `bwrap` has inherited those exact descriptors and started.
///
/// Writable mounts come first, protected read-only mounts come last, and `--size` precedes
/// each `--tmpfs` directly (compatible with bubblewrap 0.9+).
///
/// The kernel keyrings of the owner belong to no mount and no namespace: the wall helper forbids
/// `keyctl`, `add_key` and `request_key` before it becomes bubblewrap. Their names are in two files
/// of `/proc`, which are covered here. The helper also forbids the calls that open a mount which is
/// not yet attached (`fsopen`, `fspick`, `open_tree`, `open_tree_attr`).
pub fn build_mount_plan(inputs: WallInputs) -> SandyardResult<MountPlan> {
    build_mount_plan_showing(inputs, Vec::new())
}

/// [`build_mount_plan`] with the folders of `--read-only`, each at its place of
/// [`read_only_places`]. They must come from the rule for them in `tools`.
pub fn build_mount_plan_showing(
    inputs: WallInputs,
    read_only_dirs: Vec<CheckedDir>,
) -> SandyardResult<MountPlan> {
    let size = inputs.tmpfs_size_bytes.to_string();
    let state_size = NONO_STATE_BYTES.to_string();
    let args = |list: &[&str]| MountStep::Args(list.iter().map(Into::into).collect());

    let mut system = vec!["--die-with-parent"];
    // Hide membership in the delegated group even through /proc/self/cgroup.
    system.extend([
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup",
    ]);
    system.extend(["--hostname", "yard", "--chdir", INSIDE_COPY_DIR]);
    system.push("--clearenv");
    for (name, value) in &inputs.env {
        system.extend(["--setenv", name, value]);
    }
    system.extend(["--proc", "/proc"]);
    for list in ["/proc/keys", "/proc/key-users"] {
        system.extend(["--ro-bind", "/dev/null", list]);
    }
    // Bubblewrap gives `/dev` and its `shm` no size, so one is closed and the other replaced.
    system.extend(["--dev", "/dev"]);
    system.extend(["--size", &size, "--tmpfs", "/dev/shm"]);
    system.extend(["--remount-ro", "/dev", "--ro-bind", "/usr", "/usr"]);
    for place in TEMPORARY {
        system.extend(["--size", &size, "--tmpfs", place]);
    }
    for file in ETC {
        system.extend(["--ro-bind-try", file, file]);
    }
    let mut run = vec!["--remount-ro", "/etc"];
    run.extend(["--size", &size, "--tmpfs", INSIDE_NONO_HOME]);
    run.extend(["--size", &state_size, "--tmpfs", INSIDE_NONO_STATE]);
    let (hosts, mut writer) = io::pipe().map_err(error)?;
    writer.write_all(HOSTS).map_err(error)?;

    let (home, copy) = (inputs.yard_home, inputs.copy_dir);
    let tools = tool_mounts(inputs.tool_dirs, &inputs.paths)?;
    let shown = read_only_mounts(read_only_dirs)?;
    let mut mounts = inputs.run_files;
    let below_run = mounts.len();
    for m in &mounts {
        if !m.target.starts_with("/run") || m.access != MountAccess::ReadOnly {
            let reason = format!("{:?} must be read-only and below /run", m.target);
            return Err(refuse(reason));
        }
    }
    let settings = inside(ProtectedRoot::Copy).join(PROJECT_SETTINGS);
    if !inputs
        .protected_mounts
        .iter()
        .any(|m| m.target == settings && m.access == MountAccess::ReadOnly)
        && existing_project_settings(&copy)?.is_some()
    {
        return Err(overlap(format!("{settings:?} is not protected")));
    }
    for (dir, place) in [(home, INSIDE_YARD_HOME), (copy, INSIDE_COPY_DIR)] {
        mounts.push(VerifiedMount {
            access: MountAccess::ReadWrite,
            ..read_only(CheckedHandle::Dir(dir), place)
        });
    }
    check_protected(&inputs.protected_mounts, inputs.protected)?;
    mounts.extend(inputs.protected_mounts);
    check_order(tools.iter().chain(&shown).chain(&mounts))?;

    let mut steps = vec![
        MountStep::Bind(read_only(CheckedHandle::Dir(inputs.root), "/")),
        args(&system),
        MountStep::File {
            content: hosts.into(),
            target: "/etc/hosts".into(),
        },
        MountStep::Bind(read_only(
            CheckedHandle::File(inputs.ca_bundle),
            INSIDE_CA_BUNDLE,
        )),
        args(&run),
    ];
    steps.extend(tools.into_iter().chain(shown).map(MountStep::Bind));
    // Closed, so that no second worktree can be made there, which would be lost at the end.
    steps.push(args(&["--dir", INSIDE_COPY_DIR, "--remount-ro", "/work"]));
    let after_run = mounts.split_off(below_run);
    steps.extend(mounts.into_iter().map(MountStep::Bind));
    // Everything below `/run` has its place now. Only the two folders of nono there, which are mounts
    // of their own, stay writable, and nono keeps the command out of them.
    steps.push(args(&["--remount-ro", "/run"]));
    steps.extend(after_run.into_iter().map(MountStep::Bind));
    Ok(MountPlan::new(steps, inputs.inner_command))
}

fn read_only(source: CheckedHandle, target: impl Into<PathBuf>) -> VerifiedMount {
    VerifiedMount {
        source,
        target: target.into(),
        access: MountAccess::ReadOnly,
    }
}

/// Refuses a tool folder that has no place in a yard, or touches Sandyard's own folders. It looks at
/// the path only.
pub(crate) fn tool_place(dir: &Path, paths: &SandyardPaths) -> Result<(), Refused> {
    let stop = |fault, reason: &str| Err((fault, reason.to_owned()));
    if !TOOL_PLACES
        .iter()
        .any(|p| dir.starts_with(p) && dir != Path::new(p))
    {
        return stop(Fault::Place, "cannot appear in a yard");
    }
    let touches = |own: &[PathBuf]| check_no_protected_overlap(&[dir.to_owned()], own).is_err();
    if touches(&[INSIDE_YARD_HOME, INSIDE_COPY_DIR].map(PathBuf::from)) {
        let reason = "touches a place where each yard has a folder of its own";
        return stop(Fault::YardsOwn, reason);
    }
    if touches(&own_folders(paths)) {
        let reason = "touches the yard or Sandyard's own folders";
        return stop(Fault::SandyardsOwn, reason);
    }
    Ok(())
}

/// Sandyard's own folders, by their names and by their real places.
pub(crate) fn own_folders(paths: &SandyardPaths) -> Vec<PathBuf> {
    let mut own = Vec::new();
    let parents = [&paths.yards_dir, &paths.logs_dir, &paths.config_file];
    let parents = parents.into_iter().filter_map(|p| p.parent());
    for dir in parents.chain([paths.reviews_dir.as_path(), &paths.runtime_dir]) {
        own.push(dir.to_owned());
        own.extend(fs::canonicalize(dir));
    }
    own
}

/// The place of each folder of `--read-only` in the yard, `/var/ro/NAME`, in the order given.
/// NAME comes from the last name of the folder, holds only letters, numbers, `-`, `.` and `_`,
/// and no two folders of one run get the same.
pub fn read_only_places(folders: &[PathBuf]) -> Vec<PathBuf> {
    let mut taken = BTreeSet::new();
    let place = |folder: &PathBuf| {
        let last = folder.file_name().unwrap_or_default().to_string_lossy();
        let plain = |c: char| match c {
            c if c.is_ascii_alphanumeric() || "-._".contains(c) => c,
            _ => '_',
        };
        let mut name: String = last.chars().take(64).map(plain).collect();
        if matches!(name.as_str(), "" | "." | "..") {
            name = "folder".to_owned();
        }
        let (mut unique, mut number) = (name.clone(), 1);
        while !taken.insert(unique.clone()) {
            number += 1;
            unique = format!("{name}-{number}");
        }
        Path::new(INSIDE_READ_ONLY).join(unique)
    };
    folders.iter().map(place).collect()
}

/// The agent's own `~/env`, for reading, in the new home of a test. `env` was opened without following a
/// link, and a home that already has something there is not a new one.
pub(crate) fn env_for_a_test(env: CheckedDir, home: &CheckedDir) -> SandyardResult<VerifiedMount> {
    let place = Path::new(crate::conda::INSIDE_PIXI_HOME);
    let name = place.strip_prefix(INSIDE_YARD_HOME).map_err(refuse)?;
    mkdir(&File::open(home.fd_path()).map_err(error)?, name)
        .map_err(error)
        .map_err(at(&home.path().join(name)))?;
    Ok(read_only(CheckedHandle::Dir(env), place))
}

/// The folders of `--read-only`, read-only below `/var/ro`.
fn read_only_mounts(dirs: Vec<CheckedDir>) -> SandyardResult<Vec<VerifiedMount>> {
    let paths: Vec<_> = dirs.iter().map(|dir| dir.path().to_owned()).collect();
    let mut mounts = Vec::new();
    for (dir, place) in dirs.into_iter().zip(read_only_places(&paths)) {
        if fs::read_link(dir.fd_path()).map_err(error)? != dir.path() {
            let reason = format!("The read-only folder {:?} has been moved", dir.path());
            return Err(refuse(reason).with_hint("Start again."));
        }
        mounts.push(read_only(CheckedHandle::Dir(dir), place));
    }
    Ok(mounts)
}

/// The tool folders of the owner, read-only and under their own path.
/// Puts tool folders in the order in which [`tool_mounts`] takes them: an outer folder before the
/// folders in it. The list of the rules keeps its own order, which is the order of the search for
/// an agent.
pub(crate) fn in_mount_order(tool_dirs: &mut [CheckedDir]) {
    tool_dirs.sort_by(|a, b| a.path().cmp(b.path()));
}

fn tool_mounts(dirs: Vec<CheckedDir>, paths: &SandyardPaths) -> SandyardResult<Vec<VerifiedMount>> {
    let mut mounts: Vec<VerifiedMount> = Vec::new();
    for dir in dirs {
        let path = fs::read_link(dir.fd_path()).map_err(error)?;
        let stop = |reason: &str, hint: &str| {
            let what = match is_release(dir.path()) {
                true => "Codex release",
                false => "tool folder",
            };
            let reason = format!("The {what} {:?} {reason}", dir.path());
            Err(refuse(reason).with_hint(hint))
        };
        if path != dir.path() {
            return stop("has been moved", "Start again.");
        }
        tool_place(&path, paths).map_err(|refused| no_tool_folder(&path, refused))?;
        if mounts.iter().any(|m| m.target.starts_with(&path)) {
            return stop(
                "is listed twice, or after a folder that lies in it",
                "List each tool folder once, and an outer folder before the ones in it.",
            );
        }
        mounts.push(read_only(CheckedHandle::Dir(dir), path));
    }
    Ok(mounts)
}

fn overlap(reason: String) -> Refusal {
    Refusal::new(RefusalKind::ProtectedPathOverlap, reason)
        .with_hint("Choose another place for that folder.")
}

/// Refuses a list that leaves out a protected path or the folders above one.
fn check_protected(mounts: &[VerifiedMount], more: Vec<ProtectedPath>) -> SandyardResult<()> {
    let has = |path: &Path, access| {
        mounts
            .iter()
            .any(|m| m.target == path && (m.access == access || m.access == MountAccess::ReadOnly))
    };
    for p in protected_paths_for_run(None)?.into_iter().chain(more) {
        let path = inside(p.root).join(&p.relative_path);
        // Such a file lives in its writable parent without a file mount.
        if setting(&p).is_some_and(Setting::stays_writable) {
            continue;
        }
        if !has(&path, MountAccess::ReadOnly) {
            return Err(overlap(format!("{path:?} is not protected")));
        }
    }
    for m in mounts {
        let roots = [INSIDE_COPY_DIR, INSIDE_YARD_HOME].map(Path::new);
        let Some((root, path)) = roots
            .iter()
            .find_map(|r| Some((r, m.target.strip_prefix(r).ok()?)))
        else {
            return Err(overlap(format!("{:?} is not in the yard", m.target)));
        };
        for parent in parents(path) {
            if !has(&root.join(parent), MountAccess::ReadWrite) {
                let reason = format!("{parent:?} above {:?} could be renamed", m.target);
                return Err(overlap(reason));
            }
        }
    }
    Ok(())
}

/// Refuses a mount that would cover an earlier one, or open a place in a read-only one.
fn check_order<'a>(mounts: impl Iterator<Item = &'a VerifiedMount>) -> SandyardResult<()> {
    let fixed = ["/dev", "/etc", "/proc", "/usr", INSIDE_NONO_HOME];
    let fixed = fixed.into_iter().chain([INSIDE_NONO_STATE]);
    let mut earlier: Vec<_> = fixed
        .map(|p| (Path::new(p), MountAccess::ReadOnly))
        .chain(TEMPORARY.map(|p| (Path::new(p), MountAccess::ReadWrite)))
        .collect();
    for m in mounts {
        if m.target.components().any(|c| c == Component::ParentDir) {
            return Err(overlap(format!("{:?} is not a plain path", m.target)));
        }
        for (path, access) in &earlier {
            let opens = *access == MountAccess::ReadOnly && m.access == MountAccess::ReadWrite;
            if path.starts_with(&m.target) || (opens && m.target.starts_with(path)) {
                let reason = format!("a mount at {:?} would undo the one at {path:?}", m.target);
                return Err(overlap(reason));
            }
        }
        earlier.push((&m.target, m.access));
    }
    Ok(())
}

/// Opens the folder that becomes the root of every yard. It holds only the links into `/usr`
/// and empty folders to mount on, and nobody but root and the owner can change it.
pub fn open_root_dir(path: &Path) -> SandyardResult<CheckedDir> {
    let open = || {
        let dir = anchor(&trusted(path)?)?;
        let mut found = 0;
        for entry in fs::read_dir(pinned(&dir)).map_err(error)? {
            let entry = entry.map_err(error)?;
            let name = entry.file_name();
            let same = |n: &&str| name == **n;
            let expected = if ROOT_PLACES.iter().any(same) {
                let place = child(&dir, Path::new(&name)).map_err(error)?;
                only_ours(&place.metadata().map_err(error)?, None)
                    && fs::read_dir(pinned(&place))
                        .map_err(error)?
                        .next()
                        .is_none()
            } else {
                ROOT_LINKS.iter().any(same)
                    && fs::read_link(entry.path()).map_err(error)? == Path::new("usr").join(&name)
            };
            if !expected {
                return Err(refuse(format!("unexpected {name:?} in the empty root")));
            }
            found += 1;
        }
        if found != ROOT_PLACES.len() + ROOT_LINKS.len() {
            return Err(refuse("the empty root is not complete"));
        }
        let m = dir.metadata().map_err(error)?;
        let (dev, ino) = (m.dev(), m.ino());
        Ok(CheckedDir::from_verified(dir.into(), path.into(), dev, ino))
    };
    open().map_err(at(path))
}

/// Detects and safely opens the host's system CA bundle file (Arch or Ubuntu).
pub fn detect_ca_bundle() -> SandyardResult<CheckedFile> {
    // On Arch the first one is a link to the second.
    const PLACES: [&str; 2] = [
        INSIDE_CA_BUNDLE,
        "/etc/ca-certificates/extracted/tls-ca-bundle.pem",
    ];
    let Some(place) = PLACES.iter().map(Path::new).find(|p| p.exists()) else {
        return Err(
            refuse("No certificates found in /etc/ssl or /etc/ca-certificates")
                .with_hint("Install the package ca-certificates."),
        );
    };
    let open = || {
        // Also checks that only root or the owner can write to it.
        let path = trusted(place)?;
        let f = child(
            &anchor(Path::new("/"))?,
            path.strip_prefix("/").map_err(refuse)?,
        )
        .map_err(error)?;
        let m = f.metadata().map_err(error)?;
        if !m.is_file() || m.len() == 0 {
            return Err(refuse("expected a file with certificates"));
        }
        let (dev, ino, links, size) = (m.dev(), m.ino(), m.nlink(), m.len());
        let f = f.into();
        Ok(CheckedFile::from_verified(f, path, dev, ino, links, size))
    };
    open().map_err(at(place))
}

/// Protection probe checking kernel Landlock/seccomp/syscall support for the outer wall. It says
/// nothing about bubblewrap: that is [`check_bubblewrap`] and `doorway::probe`.
pub fn probe() -> ProbeReport {
    let status = match check_kernel() {
        Ok(()) => ProbeStatus::Pass {
            detail: "Landlock, seccomp and the system calls that Sandyard needs".to_owned(),
        },
        Err(e) => ProbeStatus::Fail {
            reason: e.message,
            hint: e.hint,
        },
    };
    ProbeReport {
        kind: ProbeKind::Kernel,
        status,
    }
}

fn missing(what: &str, hint: &str) -> Refusal {
    Refusal::new(RefusalKind::MissingProtection, what).with_hint(hint)
}

fn check_kernel() -> SandyardResult<()> {
    const HINT: &str = "Use Linux 6.8 or newer with this feature enabled. A container or another \
                        filter around Sandyard can also block it.";
    let action = libc::SECCOMP_RET_USER_NOTIF;
    let none = std::ptr::null::<libc::c_void>();
    // SAFETY: takes no structure and returns the version of Landlock.
    let landlock = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, none, 0usize, 1u32) };
    // SAFETY: only reads the live number `action`.
    let seccomp = unsafe {
        let ask = libc::SECCOMP_GET_ACTION_AVAIL;
        libc::syscall(libc::SYS_seccomp, ask, 0u32, &raw const action)
    };
    // SAFETY: plain numbers. No open file has the highest possible one, so nothing is closed.
    let close = unsafe { libc::syscall(libc::SYS_close_range, u32::MAX, u32::MAX, 0u32) };
    // SAFETY: plain numbers. The new handle is closed at once and used nowhere else.
    let pidfd = unsafe {
        let fd = libc::syscall(libc::SYS_pidfd_open, std::process::id(), 0u32);
        libc::close(fd as i32)
    };
    // Stands for openat2, with which Sandyard opens every folder.
    let folder = anchor(Path::new("/")).is_ok();
    let found = [
        // Linux 6.8 has version 4 of Landlock.
        (
            "Landlock",
            landlock >= 4,
            "keep a yard away from your files",
        ),
        (
            "seccomp",
            seccomp == 0,
            "limit what a program in a yard may ask of the kernel",
        ),
        (
            "close_range",
            close == 0,
            "keep your open files out of a yard",
        ),
        (
            "pidfd_open",
            pidfd == 0,
            "follow the programs that it starts",
        ),
        ("openat2", folder, "open folders safely"),
    ];
    match found.iter().find(|(_, ok, _)| !ok) {
        Some((name, _, purpose)) => Err(missing(
            &format!("The kernel has no usable {name}, which Sandyard needs to {purpose}."),
            HINT,
        )),
        None => Ok(()),
    }
}

/// Whether bubblewrap starts and can take an open folder.
#[doc(hidden)]
pub fn check_bubblewrap() -> SandyardResult<()> {
    let help = Command::new(BWRAP).arg("--help").env_clear().output();
    check_bwrap(help.map(|out| out.stdout))
}

/// Looks at the help text of bubblewrap. It does not start the program itself, so that its test
/// starts none either: a new process holds the locks of the other tests for a moment.
fn check_bwrap(help: io::Result<Vec<u8>>) -> SandyardResult<()> {
    let help = help.map_err(|e| {
        let hint = match e.kind() {
            ErrorKind::NotFound => "Install the package bubblewrap.",
            _ => "Check that you may run this file, or install the package bubblewrap again.",
        };
        missing(&format!("Cannot start {BWRAP}: {e}"), hint)
    })?;
    let text = String::from_utf8_lossy(&help);
    if ["--bind-fd FD", "--ro-bind-fd FD"]
        .iter()
        .all(|o| text.contains(o))
    {
        return Ok(());
    }
    Err(missing(
        "This bubblewrap is too old for Sandyard: it has no --bind-fd.",
        "Update the package bubblewrap. Ubuntu 24.04 needs 0.9.0-1ubuntu0.1 or newer.",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_tool_folder_lies_where_the_yard_has_its_own() {
        let paths = SandyardPaths::with_base(Path::new("/home/somebody"));
        for dir in [
            "/home/yard",
            "/home/yard/.codex/packages/standalone/releases/1",
            "/work/shop/tools",
        ] {
            let (fault, reason) = tool_place(Path::new(dir), &paths).unwrap_err();
            assert_eq!(fault, Fault::YardsOwn, "{dir}: {reason}");
        }
        tool_place(Path::new("/home/yardner/tools"), &paths).unwrap();
    }

    #[test]
    fn the_git_route_takes_every_address_of_the_one_repository() {
        let text = git_route_config("Owner/Repo.name_1").unwrap();
        assert_eq!(
            text,
            format!(
                "{GIT_ROUTE_MARK}[http]\n\tproxyAuthMethod = basic\n\
                 [url \"http://git.sandyard.internal/Owner/Repo.name_1\"]\n\
                 \tinsteadOf = https://github.com/Owner/Repo.name_1\n\
                 \tinsteadOf = http://github.com/Owner/Repo.name_1\n\
                 \tinsteadOf = git@github.com:Owner/Repo.name_1\n\
                 \tinsteadOf = ssh://git@github.com/Owner/Repo.name_1\n"
            )
        );
        for bad in [
            "", "owner", "/repo", "owner/", "o/r/x", "o/r\"]", "o/r\n[x]", "o r/x",
        ] {
            assert!(git_route_config(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn the_probe_names_what_is_missing() {
        check_kernel().unwrap();
        // Says nothing about open folders, like the older package of Ubuntu.
        let old = check_bwrap(Ok(b"    --bind SRC DEST\n".into())).unwrap_err();
        assert_eq!(old.kind, RefusalKind::MissingProtection);
        assert_eq!(
            old.message,
            "This bubblewrap is too old for Sandyard: it has no --bind-fd."
        );
        assert!(old.hint.unwrap().starts_with("Update the package"));
        for (error, advice) in [
            (ErrorKind::NotFound, "Install the package bubblewrap."),
            (
                ErrorKind::PermissionDenied,
                "Check that you may run this file, or install the package bubblewrap again.",
            ),
        ] {
            let none = check_bwrap(Err(error.into())).unwrap_err();
            assert!(none.message.starts_with("Cannot start"), "{none}");
            assert_eq!(none.hint.as_deref(), Some(advice));
        }
    }

    /// Makes one system call fail with `EPERM` for this thread and no other, as the filter of a
    /// container does.
    fn block(number: libc::c_long) {
        let step = |code: u32, jt, jf, k| libc::sock_filter {
            code: code as u16,
            jt,
            jf,
            k,
        };
        let refuse = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
        let mut program = [
            // The number of the call is the first word of what a filter sees.
            step(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 0),
            step(
                libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                0,
                1,
                number as u32,
            ),
            step(libc::BPF_RET | libc::BPF_K, 0, 0, refuse),
            step(libc::BPF_RET | libc::BPF_K, 0, 0, libc::SECCOMP_RET_ALLOW),
        ];
        let filter = libc::sock_fprog {
            len: program.len() as u16,
            filter: program.as_mut_ptr(),
        };
        // SAFETY: plain numbers. It only keeps this thread from gaining rights.
        assert_eq!(
            unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) },
            0
        );
        let set = libc::SECCOMP_SET_MODE_FILTER;
        // SAFETY: `filter` and `program` live during the call, and the kernel copies them.
        let done = unsafe { libc::syscall(libc::SYS_seccomp, set, 0u32, &raw const filter) };
        assert_eq!(done, 0);
    }

    #[test]
    fn each_kernel_part_that_is_blocked_is_named_with_what_it_is_for() {
        for (number, name, purpose) in [
            (
                libc::SYS_landlock_create_ruleset,
                "Landlock",
                "keep a yard away from your files",
            ),
            (
                libc::SYS_seccomp,
                "seccomp",
                "limit what a program in a yard may ask of the kernel",
            ),
            (
                libc::SYS_close_range,
                "close_range",
                "keep your open files out of a yard",
            ),
            (
                libc::SYS_pidfd_open,
                "pidfd_open",
                "follow the programs that it starts",
            ),
            (libc::SYS_openat2, "openat2", "open folders safely"),
        ] {
            let thread = std::thread::spawn(move || {
                block(number);
                check_kernel()
            });
            let refusal = thread.join().unwrap().unwrap_err();
            assert_eq!(
                refusal.message,
                format!("The kernel has no usable {name}, which Sandyard needs to {purpose}.")
            );
            assert_eq!(
                refusal.hint.as_deref(),
                Some(
                    "Use Linux 6.8 or newer with this feature enabled. A container or another \
                     filter around Sandyard can also block it."
                )
            );
        }
        // The control: the filters ended with their threads.
        check_kernel().unwrap();
    }

    #[test]
    fn the_place_of_a_read_only_folder_has_a_plain_name_of_its_own() {
        let folders = [
            "/a/lib",
            "/b/lib",
            "/c/lib-2",
            "/d/lib",
            "/e/.hidden",
            "/f/a b\"c",
            "/g/é",
            "/",
        ];
        let places = read_only_places(&folders.map(PathBuf::from));
        let names = [
            "lib", "lib-2", "lib-2-2", "lib-3", ".hidden", "a_b_c", "_", "folder",
        ];
        assert_eq!(
            places,
            names.map(|name| Path::new(INSIDE_READ_ONLY).join(name))
        );
        let long = read_only_places(&[Path::new("/x").join("n".repeat(200))]);
        assert_eq!(long[0].file_name().unwrap().len(), 64);
    }

    #[test]
    fn only_the_text_of_a_link_decides_where_it_leads() {
        for (link, target, end) in [
            (
                ".claude/skills/a",
                "../../.agents/skills/a",
                Some(".agents/skills/a"),
            ),
            (".claude/a", "./b", Some(".claude/b")),
            (".claude/a", "../b", Some("b")),
            (".claude/a", "../../b", None),
            (".claude/a", "/b", None),
            // `x` could be a link itself, and `..` then starts from its far end.
            (".claude/a", "x/../b", None),
        ] {
            let found = end_of_link(Path::new(link), Path::new(target));
            assert_eq!(found.as_deref(), end.map(Path::new), "{link} -> {target}");
        }
    }

    /// `tools add` of an outer folder after an inner one writes a list with the inner one first.
    /// A start mounts it, because it puts the folders in mount order first, as the supervisor does.
    /// The list itself keeps the order of the search. The control: without that order the same
    /// list is refused.
    #[test]
    fn a_list_with_an_inner_tool_folder_first_mounts() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let base = tempfile::tempdir_in(&target).unwrap();
        let home = fs::canonicalize(base.path()).unwrap();
        let paths = SandyardPaths::with_base(&home.join("sandyard-state"));
        let outer = home.join("tools");
        let inner = outer.join("sub");
        fs::create_dir_all(&inner).unwrap();
        let config = paths.config_file.parent().unwrap();
        fs::create_dir_all(config).unwrap();
        fs::set_permissions(config, Permissions::from_mode(0o700)).unwrap();
        let first = toml::Value::from(inner.to_str().unwrap());
        fs::write(&paths.config_file, format!("tool_dirs = [{first}]\n")).unwrap();
        fs::set_permissions(&paths.config_file, Permissions::from_mode(0o600)).unwrap();
        crate::rules::add_global_tool_dirs(
            &paths,
            std::slice::from_ref(&outer),
            std::slice::from_ref(&inner),
            || Ok(()),
        )
        .unwrap();
        let rules = crate::rules::load_rules_of_the_files(&paths, None).unwrap();
        assert_eq!(rules.tool_dirs, [inner.clone(), outer.clone()]);
        let var = |name: &str| (name == "HOME").then(|| home.clone().into());
        let owner = crate::tools::Owner::new(&home, var, &paths).unwrap();
        let checked = || crate::tools::validate_tool_dirs(&rules.tool_dirs, &owner).unwrap();
        let refused = tool_mounts(checked(), &paths).unwrap_err();
        assert!(
            refused.message.contains("after a folder that lies in it"),
            "{refused:?}"
        );
        let mut sorted = checked();
        in_mount_order(&mut sorted);
        let mounts = tool_mounts(sorted, &paths).unwrap();
        let targets: Vec<_> = mounts.iter().map(|m| m.target.clone()).collect();
        assert_eq!(targets, [outer, inner]);
    }
}
