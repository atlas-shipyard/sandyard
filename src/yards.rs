//! Project/worktree identification, yard locking, atomic staging, and metadata storage.

use crate::folders::{
    Position, anchor, at, check_removal, child, ensure_private_dir, error, euid, inode, mkdir,
    only_ours, optional_anchor, owned, pinned, private, real_place, refuse, remove_child, trusted,
};
use crate::offline::ROLE;
use crate::printed::{here, here_for, in_project, set_agent, set_yard};
use crate::types::RefusalKind;
use crate::update::finish_exchange;
use crate::wall::own_folders;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{self, File, Metadata, TryLockError};
use std::io::{self, Read, Write};
use std::os::unix::{
    ffi::OsStrExt,
    fs::{MetadataExt, OpenOptionsExt},
};

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::types::{
    CopyMetadata, GrantedProject, GrantedProjectStatus, PresetKind, ProjectIdentity, Refusal,
    RunId, SandyardPaths, SandyardResult, Timestamp, YardId, YardLayout, escape_control_chars,
    shown_path,
};

/// Exclusive `flock` lock held on a yard directory while a run owns it.
///
/// Lock survival when the launcher exits (for example in an unattended run):
/// 1. The launcher acquires `YardLock` on `<yard_or_staging>/.lock` in step 2.
/// 2. After starting the transient systemd service, the launcher gives away ownership via
///    `terminal::handoff_yard_lock(socket_path, yard_lock)` (by value), sending the open
///    file descriptor over `SCM_RIGHTS`, waiting for acknowledgement, and closing its own
///    copy without calling `flock(LOCK_UN)`.
/// 3. The supervisor must receive and verify the `YardLock` via
///    `TerminalSession::receive_yard_lock` before starting any yard work, and retain it
///    until teardown completes so the service alone controls the lock lifetime.
#[derive(Debug)]
pub struct YardLock {
    lock_fd: OwnedFd,
    lock_path: PathBuf,
}

impl YardLock {
    /// Returns the path of the lock file held by this lock.
    pub fn lock_path(&self) -> PathBuf {
        fs::read_link(pinned(&self.lock_fd)).unwrap_or_else(|_| self.lock_path.clone())
    }

    /// Consumes this lock and returns its underlying open descriptor for handoff.
    pub fn into_fd(self) -> OwnedFd {
        self.lock_fd
    }

    /// Wraps a lock file descriptor received by the supervisor over `SCM_RIGHTS` after
    /// verifying it refers to a valid regular lock file.
    pub fn from_received_fd(fd: OwnedFd, lock_path: PathBuf) -> SandyardResult<Self> {
        // Cloning also restores CLOEXEC if the receiver omitted MSG_CMSG_CLOEXEC.
        let f = File::from(fd)
            .try_clone()
            .map_err(error)
            .map_err(at(&lock_path))?;
        lock(f, lock_path)
    }
}
impl AsFd for YardLock {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.lock_fd.as_fd()
    }
}

pub(crate) fn optional(dir: &File, name: &str) -> SandyardResult<Option<File>> {
    match child(dir, Path::new(name)) {
        Ok(f) => Ok(Some(f)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(error(e)),
    }
}

fn invalid() -> Refusal {
    Refusal::new(
        RefusalKind::NotAGitRepository,
        "This folder is not a Git project that Sandyard can use. Sandyard needs a folder with its \
         own `.git` folder, or a linked working tree of that project (`git worktree`), with HEAD, \
         objects and refs in the Git folder.",
    )
}

fn git_entry(dir: &File, name: &str, is_dir: bool) -> SandyardResult<File> {
    let f = optional(dir, name)?.ok_or_else(invalid)?;
    let m = f.metadata().map_err(error)?;
    owned(&m)?;
    if !(if is_dir {
        m.is_dir()
    } else {
        m.is_file() && m.nlink() == 1
    }) {
        return Err(invalid());
    }
    Ok(f)
}

fn record(f: File) -> SandyardResult<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(pinned(&f))
        .map_err(error)?
        .take(8193)
        .read_to_end(&mut bytes)
        .map_err(error)?;
    if bytes.len() > 8192 {
        return Err(invalid());
    }
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    Ok(bytes)
}

// A gitfile alone is no authority to share a home. Require the main checkout's
// own registration to point back here, without accepting arbitrary commondirs.
fn linked(root: &Path, marker: File) -> SandyardResult<File> {
    let line = record(marker)?;
    let path = root.join(OsStr::from_bytes(
        line.strip_prefix(b"gitdir: ").ok_or_else(invalid)?,
    ));
    let registry = path.parent().ok_or_else(invalid)?;
    let common = registry.parent().ok_or_else(invalid)?;
    if !registry.ends_with("worktrees") || path.file_name().is_none() {
        return Err(invalid());
    }
    if !common.ends_with(".git") {
        return Err(Refusal::new(
            RefusalKind::NotAGitRepository,
            "Sandyard does not support the worktrees of a bare repository.",
        ));
    }
    let git = anchor(common)?;
    owned(&git.metadata().map_err(error)?)?;
    let dir = child(&git, path.strip_prefix(common).map_err(refuse)?).map_err(error)?;
    owned(&dir.metadata().map_err(error)?)?;
    if record(git_entry(&dir, "commondir", false)?)? != b"../.." {
        return Err(invalid());
    }
    let back = path.join(OsStr::from_bytes(&record(git_entry(
        &dir, "gitdir", false,
    )?)?));
    if !back.ends_with(".git")
        || inode(&anchor(back.parent().ok_or_else(invalid)?).map_err(|_| invalid())?)?
            != inode(&anchor(root)?)?
    {
        return Err(invalid());
    }
    head(&dir)?;
    Ok(git)
}

fn head(dir: &File) -> SandyardResult<()> {
    let bytes = record(git_entry(dir, "HEAD", false)?)?;
    if bytes
        .strip_prefix(b"ref:")
        .is_some_and(|r| r.trim_ascii_start().starts_with(b"refs/"))
        || bytes
            .get(..40)
            .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit))
    {
        Ok(())
    } else {
        Err(Refusal::new(
            RefusalKind::NotAGitRepository,
            "The file `HEAD` of this Git project is damaged.",
        ))
    }
}

fn digest(path: &Path) -> String {
    format!("{:x}", Sha256::digest(path.as_os_str().as_bytes()))
}

/// Reads the creation time (`STATX_BTIME`, seconds and nanoseconds) of a pinned descriptor, such as
/// `.git` or a yard's `.lock`, via `statx(AT_EMPTY_PATH)`. If the filesystem supplies no creation
/// time, returns `None`: `grant_id` then uses the plain project identifier, and a yard's identity
/// cannot tell a replacement from a reused inode.
fn btime(f: &File) -> Option<(i64, u32)> {
    use std::os::fd::AsRawFd;
    // SAFETY: `libc::statx` is a plain C output struct safe to zero-initialize.
    let mut stx: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: `f` is a live open descriptor, `c""` is NUL-terminated for `AT_EMPTY_PATH`,
    // and `stx` points to valid writable storage for `libc::statx`.
    let rc = unsafe {
        libc::statx(
            f.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
            libc::STATX_BTIME,
            &raw mut stx,
        )
    };
    if rc == 0 && (stx.stx_mask & libc::STATX_BTIME) != 0 {
        Some((stx.stx_btime.tv_sec, stx.stx_btime.tv_nsec))
    } else {
        None
    }
}

/// Computes `grant_id`: like `project_id`, with the `.git` folder's creation time (`STATX_BTIME`,
/// seconds and nanoseconds) mixed in. If the filesystem gives no creation time, uses the plain
/// `project_id` without it.
fn grant_digest(common: &Path, ino: u64, btime: Option<(i64, u32)>) -> String {
    match btime {
        Some((sec, nsec)) => digest(&common.join(format!("{ino}:{sec}.{nsec:09}"))),
        None => digest(&common.join(ino.to_string())),
    }
}

pub(crate) fn is_valid_grant_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Puts `grant` into `grants`, which go by grant identifier. One that is there keeps its record
/// and gets the worktree paths of `grant`. Returns whether `grant` is new.
pub fn put_grant(
    grants: &mut std::collections::BTreeMap<String, GrantedProject>,
    grant: GrantedProject,
) -> bool {
    match grants.get_mut(&grant.id) {
        Some(there) => {
            there.add_worktrees_of(&grant);
            false
        }
        None => {
            grants.insert(grant.id.clone(), grant);
            true
        }
    }
}

/// How many linked worktrees a grant records at most, beside the folder of the main checkout.
pub const MAX_GRANT_WORKTREES: usize = 16;

fn clean_path_no_follow(path: &Path) -> Option<PathBuf> {
    use std::path::Component;
    if path.as_os_str().is_empty() {
        return None;
    }
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let mut out = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = out.pop();
            }
            Component::Normal(part) => out.push(part),
        }
    }
    out.is_absolute().then_some(out)
}

impl GrantedProject {
    /// Builds a grant record from a [`ProjectIdentity`]. Refuses an empty or malformed `grant_id`.
    pub fn from_identity(project: &ProjectIdentity) -> SandyardResult<Self> {
        if !is_valid_grant_id(&project.grant_id) {
            return Err(Refusal::new(
                RefusalKind::InvalidRules,
                "Project identity has no valid grant identifier.",
            ));
        }
        let raw_folder = project
            .git_common_dir
            .parent()
            .unwrap_or(&project.worktree_root);
        let folder = clean_path_no_follow(raw_folder).ok_or_else(|| {
            Refusal::new(
                RefusalKind::InvalidRules,
                "Project folder must be a non-empty absolute path.",
            )
        })?;
        let worktree = clean_path_no_follow(&project.worktree_root).filter(|w| *w != folder);
        Ok(Self {
            id: project.grant_id.clone(),
            folder,
            worktrees: worktree.into_iter().collect(),
        })
    }

    /// Adds the worktree paths of `granted`, a grant of the same repository made just now, to
    /// this one, and returns whether it changed. Each path is there once. When the list is full,
    /// the oldest path that still holds this repository goes, because it still finds the grant by
    /// the repository itself, and the folder of the main checkout always does. If there is none,
    /// the new path is left out.
    pub fn add_worktrees_of(&mut self, granted: &GrantedProject) -> bool {
        if granted.id != self.id {
            return false;
        }
        let mut changed = false;
        for path in &granted.worktrees {
            if *path == self.folder || self.worktrees.contains(path) {
                continue;
            }
            if self.worktrees.len() >= MAX_GRANT_WORKTREES {
                let holds_it = |w: &PathBuf| {
                    identify_project(w)
                        .is_ok_and(|found| self.is_project(&found) && found.worktree_root == *w)
                };
                let Some(i) = self.worktrees.iter().position(holds_it) else {
                    continue;
                };
                self.worktrees.remove(i);
            }
            self.worktrees.push(path.clone());
            changed = true;
        }
        changed
    }

    /// Validates a stored [`GrantedProject`] loaded from disk.
    pub fn validate(&self) -> SandyardResult<()> {
        if !is_valid_grant_id(&self.id) {
            return Err(Refusal::new(
                RefusalKind::InvalidRules,
                "Stored project grant has an invalid grant identifier.",
            ));
        }
        let is_clean = |path: &PathBuf| {
            path.is_absolute() && clean_path_no_follow(path).as_ref() == Some(path)
        };
        if !is_clean(&self.folder) {
            return Err(Refusal::new(
                RefusalKind::InvalidRules,
                "Stored project grant folder must be a cleaned absolute path.",
            ));
        }
        let mut seen = std::collections::BTreeSet::from([&self.folder]);
        if self.worktrees.len() > MAX_GRANT_WORKTREES
            || !self.worktrees.iter().all(|w| is_clean(w) && seen.insert(w))
        {
            return Err(Refusal::new(
                RefusalKind::InvalidRules,
                format!(
                    "Stored project grant worktrees must be at most {MAX_GRANT_WORKTREES} \
                     different cleaned absolute paths."
                ),
            ));
        }
        Ok(())
    }

    /// Returns whether this grant belongs to `grant_id`. Empty identifiers never match anything.
    pub fn matches_grant_id(&self, grant_id: &str) -> bool {
        !self.id.is_empty() && is_valid_grant_id(&self.id) && self.id == grant_id
    }

    /// Returns whether this grant belongs to `project`.
    pub fn is_project(&self, project: &ProjectIdentity) -> bool {
        self.matches_grant_id(&project.grant_id)
    }

    /// Returns whether `path` names this grant's recorded folder or one of its recorded worktrees,
    /// also when it is gone. Compares absolute, lexically cleaned paths without following
    /// symbolic links. Only for taking a grant back or listing it, never for using it.
    pub fn names_path(&self, path: &Path) -> bool {
        let Some(candidate) = clean_path_no_follow(path) else {
            return false;
        };
        std::iter::once(&self.folder)
            .chain(&self.worktrees)
            .any(|recorded| clean_path_no_follow(recorded).as_ref() == Some(&candidate))
    }

    /// Checks whether the recorded folder currently holds the granted project, is gone, or now
    /// holds another project.
    pub fn status(&self) -> GrantedProjectStatus {
        match self.folder.symlink_metadata() {
            Err(e)
                if e.kind() == io::ErrorKind::NotFound
                    || e.raw_os_error() == Some(libc::ENOTDIR) =>
            {
                return GrantedProjectStatus::Gone;
            }
            Ok(m) if m.is_dir() => {}
            _ => return GrantedProjectStatus::AnotherProject,
        }
        match self.folder.join(".git").symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return GrantedProjectStatus::Gone,
            Err(_) => return GrantedProjectStatus::AnotherProject,
            Ok(_) => {}
        }
        match identify_project(&self.folder) {
            Ok(found)
                if self.is_project(&found)
                    && self.names_path(
                        found
                            .git_common_dir
                            .parent()
                            .unwrap_or(&found.worktree_root),
                    ) =>
            {
                GrantedProjectStatus::Present
            }
            _ => GrantedProjectStatus::AnotherProject,
        }
    }

    /// Formats the recorded folder for `ls` output, escaping control characters and noting when
    /// the folder is gone or now holds another project.
    pub fn display_for_ls(&self) -> String {
        let shown = escape_control_chars(&self.folder.to_string_lossy(), false);
        match self.status() {
            GrantedProjectStatus::Present => shown,
            GrantedProjectStatus::Gone => format!("{shown} (gone)"),
            GrantedProjectStatus::AnotherProject => format!("{shown} (another project)"),
        }
    }
}

/// Discover without executing Git, loading configuration or parsing line-oriented listings.
pub fn identify_project(cwd: &Path) -> SandyardResult<ProjectIdentity> {
    discover(cwd, None).map_err(at(cwd))
}

/// Like [`identify_project`], for a command that starts a yard, approves settings, moves work, or
/// gives a key or the right to push. `ls`, `log`, `stop`, `delete` and all that takes something
/// back use the other one: they must also reach what an earlier version did for the copy of a yard.
pub fn identify_project_to_use(
    paths: &SandyardPaths,
    cwd: &Path,
) -> SandyardResult<ProjectIdentity> {
    let project = identify_project(cwd)?;
    refuse_own_place(paths, &project)?;
    Ok(project)
}

/// Refuses a project of which the folder or the Git folder lies in Sandyard's own folders. The
/// agent of a yard can write everything in its copy, also what the Git of the owner obeys there.
pub(crate) fn refuse_own_place(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
) -> SandyardResult<()> {
    let Some((folder, place)) = own_place(paths, project)? else {
        return Ok(());
    };
    Err(refuse(format!(
        "The project {:?} is no project of yours: {folder:?} lies in Sandyard's own folder \
         {place:?}. The agent of a yard can change everything in its copy, also what Git does \
         there.",
        project.worktree_root
    ))
    .with_hint(
        "Use your project folder itself. `sandyard land` brings the work of the yard there. If an \
         earlier version made a yard for this copy, `sandyard ls` shows it, and only `sandyard \
         delete --force` with its name ends it.",
    ))
}

/// The message of [`refuse_home_as_project`]. It names no folder, so a preview can know it.
pub(crate) const HOME_AS_PROJECT: &str = "A yard cannot have your home for its project, nor a folder that \
     holds your home or a folder of Sandyard.";

/// Refuses to start in a project that is or holds the home of the owner, or that holds one of
/// Sandyard's own folders, also when a link or a mount leads there. It is found from every folder
/// below that has no `.git`. The agent would get what is committed there, and `land` could change
/// the settings of the owner. Only a start asks this: everything else goes on for an old yard.
pub(crate) fn refuse_home_as_project(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
) -> SandyardResult<()> {
    let root = &project.worktree_root;
    let home = std::env::var_os("HOME").filter(|home| !home.is_empty());
    let home = home.map(|home| (PathBuf::from(home), "is or holds your home folder"));
    // `paths` no longer holds the links of the owner's own part of the way.
    let written = SandyardPaths::as_written().ok();
    let own: BTreeSet<_> = (std::iter::once(paths).chain(&written))
        .flat_map(own_folders)
        .collect();
    let own = own
        .into_iter()
        .map(|own| (own, "holds Sandyard's own folder"));
    for (place, what) in home.into_iter().chain(own) {
        let found = way_into(&place, root).map_err(|(place, e)| {
            refuse(format!(
                "Sandyard cannot find out where {place:?} really lies: {e}."
            ))
            .with_hint("Check that you can open this folder, then try again.")
        })?;
        if found.is_some() {
            return Err(refuse(HOME_AS_PROJECT).with_hint(format!(
                "The project {root:?} {what} {place:?}. An agent would get everything that is \
                 committed there, and `sandyard land` could change your own settings. If your \
                 project is a folder below it, run `git init` in that folder and commit, or start \
                 in the folder of the right project. For an agent on your dotfiles, clone them \
                 into a folder of their own."
            )));
        }
    }
    Ok(())
}

/// The folder of the project that lies in one of Sandyard's own folders, and that one. Whatever is
/// unclear about the project is an error.
pub(crate) fn own_place(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
) -> SandyardResult<Option<(PathBuf, PathBuf)>> {
    let mut own = own_folders(paths);
    // Each can be a disk of its own, and then it does not lie in the folder above it.
    own.extend([paths.yards_dir.clone(), paths.reviews_dir.clone()]);
    let unclear = |place: &Path, e: io::Error| {
        refuse(format!(
            "Sandyard cannot find out where {place:?} really lies: {e}."
        ))
        .with_hint("Check that you can open this folder, then try again.")
    };
    for folder in [&project.worktree_root, &project.git_common_dir] {
        // The path finds what is mounted in there, and also counts where nobody can look.
        if let Some(place) = own.iter().find(|place| folder.starts_with(place)) {
            return Ok(Some((folder.clone(), place.clone())));
        }
        let at = Position::of_place(folder).map_err(|e| unclear(folder, e))?;
        // Through handles, like the look for the project itself.
        let above = folder.ancestors().map(|dir| inode(&anchor(dir)?));
        let above = above.collect::<SandyardResult<Vec<_>>>()?;
        for place in &own {
            let is_above = match place.metadata() {
                // The disk can take one name for another, for example in capital letters.
                Ok(m) => above.contains(&(m.dev(), m.ino())),
                // This process cannot enter it, and it has just opened the project.
                Err(e) if matches!(e.raw_os_error(), Some(libc::EACCES | libc::ELOOP)) => continue,
                // `of_place` says where it would be.
                Err(_) => false,
            };
            // The position finds what is mounted elsewhere.
            if is_above || at.is_in(&Position::of_place(place).map_err(|e| unclear(place, e))?) {
                return Ok(Some((folder.clone(), place.clone())));
            }
        }
    }
    Ok(None)
}

/// The message of [`refuse_own_folder_in_a_yard`]. It names no folder, so a preview can know it.
pub(crate) const OWN_FOLDER_IN_A_YARD: &str = "Neither your home nor the settings, data, logs and \
     sockets of Sandyard may lie where a yard can write.";

/// Refuses an environment of the owner in which the home or one of Sandyard's folders lies where a
/// yard can write, or in which the way there leads through such a place: an agent could write the
/// rules or the settings of the owner's Git, change the logs, take the place of a socket, or
/// exchange a link that it has in its yard. The command line asks this once, before a command does anything.
/// `is_delete` only chooses the advice.
pub(crate) fn refuse_own_folder_in_a_yard(
    paths: &SandyardPaths,
    is_delete: bool,
) -> SandyardResult<()> {
    let look = |place: &Path| {
        way_into(place, &paths.yards_dir).map_err(|(place, e)| {
            refuse(format!(
                "Sandyard cannot find out where {place:?} really lies: {e}."
            ))
            .with_hint("Check that you can open this folder, then try again.")
        })
    };
    let mut wrong = String::new();
    let mut add = |what: &str, name: &Path, there: &Path, advice: &str| {
        wrong += &format!(
            "The way to {what}, {name:?}, leads to where a yard can write: {there:?}. {advice}\n"
        );
    };
    // The Git of the owner reads its settings there, also when every other folder has a variable.
    // An empty one stands for the current folder, as in the paths.
    let home = std::env::var_os("HOME").filter(|home| !home.is_empty());
    let home = PathBuf::from(home.unwrap_or_else(|| ".".into()));
    let home_is_wrong = look(&home)?.map(|there| {
        add(
            "your home",
            &home,
            &there,
            "Set HOME to your own home folder.",
        );
    });
    // `paths` no longer holds the links of the owner's own part of the way.
    let written = SandyardPaths::as_written().ok();
    let session = format!(
        "Set XDG_RUNTIME_DIR to the folder of your session, usually /run/user/{}.",
        euid()
    );
    type Folder = fn(&SandyardPaths) -> &Path;
    for (what, variable, folder) in [
        (
            "the settings",
            "XDG_CONFIG_HOME",
            (|p| &p.config_file) as Folder,
        ),
        // The yards themselves lie in it.
        ("the data", "XDG_DATA_HOME", |p| {
            p.yards_dir.parent().unwrap_or(&p.yards_dir)
        }),
        ("the logs", "XDG_STATE_HOME", |p| &p.logs_dir),
        ("the sockets", "XDG_RUNTIME_DIR", |p| &p.runtime_dir),
    ] {
        let names = std::iter::once(paths).chain(&written).map(folder);
        for name in names {
            let Some(there) = look(name)? else {
                continue;
            };
            let advice = match SandyardPaths::set_by_owner(variable) {
                _ if variable == "XDG_RUNTIME_DIR" => session.clone(),
                Some(_) => format!("Set {variable} to a folder outside it, or unset it."),
                // It lies in the home, and that has its own line.
                None if home_is_wrong.is_some() => break,
                None => format!(
                    "A link or a mount leads there. Remove it, or set {variable} to another folder."
                ),
            };
            add(what, name, &there, &advice);
            break;
        }
    }
    if wrong.is_empty() {
        return Ok(());
    }
    wrong += &match is_delete {
        false => {
            "Then try again. `sandyard ls` and `log` also work with the environment as it is, \
                  and so does `stop` when XDG_RUNTIME_DIR is right."
                .to_owned()
        }
        true => format!(
            "Then try again. Until then an agent could change what `sandyard delete` reads there \
             before it decides, so nothing was deleted. `{}` goes on with the environment as it \
             is, and it also deletes work that is nowhere else.",
            here("sandyard delete --force")
        ),
    };
    Err(refuse(OWN_FOLDER_IN_A_YARD).with_hint(wrong))
}

/// The first folder on the way to `place` that is `yards`, lies in it, or is a yard of another
/// folder of yards. An error names the place that is unclear.
fn way_into(place: &Path, yards: &Path) -> Result<Option<PathBuf>, (PathBuf, io::Error)> {
    way_into_by(place, yards, Position::of_place)
}

fn way_into_by(
    place: &Path,
    yards: &Path,
    position_of: impl Fn(&Path) -> io::Result<Position>,
) -> Result<Option<PathBuf>, (PathBuf, io::Error)> {
    let unclear = |place: &Path| {
        let place = place.to_owned();
        move |e| (place, e)
    };
    let (yards, _) = walk(yards, |_| Ok(false)).map_err(unclear(yards))?;
    let position = position_of(&yards).map_err(unclear(&yards))?;
    let folder = there(yards.metadata()).map_err(unclear(&yards))?;
    let folder = folder.map(|m| (m.dev(), m.ino()));
    let is_in = |dir: &Path| {
        // The way by name always comes past the folder of the yards itself. That one is known by
        // its number, also in another spelling on a disk that takes both for one. The position
        // finds a part of it that is mounted elsewhere.
        let number = there(dir.metadata())?.map(|m| (m.dev(), m.ino()));
        Ok(folder.is_some() && number == folder
            || position_of(dir)?.is_in(&position)
            || is_a_yard(dir)?)
    };
    match walk(place, is_in) {
        Ok((end, is_there)) => Ok(is_there.then_some(end)),
        // The folder of another user, as after `su`, or a circle of links. Up to there nothing was
        // a yard's, and what this process cannot enter, it cannot believe. Its first use refuses.
        Err(e) if matches!(e.raw_os_error(), Some(libc::EACCES | libc::ELOOP)) => Ok(None),
        Err(e) => Err(unclear(place)(e)),
    }
}

/// Whether this is the folder of a yard, whatever the environment of its owner was. A `HOME` or an
/// `XDG_DATA_HOME` in a yard names another folder of yards, so only the yard itself tells. An agent
/// cannot take these files away: it writes only in the home and the copies below.
fn is_a_yard(dir: &Path) -> io::Result<bool> {
    let is_file = |name: &str| {
        Ok::<_, io::Error>(there(dir.join(name).symlink_metadata())?.is_some_and(|m| m.is_file()))
    };
    Ok(is_file(".lock")? && is_file("identity")?)
}

/// Follows every link on the way to `place`, and shows `stop` each folder there until it says yes.
/// What does not exist yet has its place too, also behind a link that leads nowhere so far: the
/// next one who makes a folder there makes it real. Returns where the walk ended, and whether
/// `stop` has ended it.
fn walk(
    place: &Path,
    mut stop: impl FnMut(&Path) -> io::Result<bool>,
) -> io::Result<(PathBuf, bool)> {
    // As many as the kernel follows.
    let mut links = 40;
    let parts = |p: &Path| -> Vec<_> { p.iter().rev().map(OsStr::to_owned).collect() };
    let mut rest = parts(&std::path::absolute(place)?);
    let mut done = PathBuf::from("/");
    while let Some(part) = rest.pop() {
        if part == ".." {
            done.pop();
            continue;
        }
        let next = done.join(&part);
        if there(next.symlink_metadata())?.is_some_and(|m| m.is_symlink()) {
            if links == 0 {
                return Err(io::Error::from_raw_os_error(libc::ELOOP));
            }
            links -= 1;
            rest.extend(parts(&fs::read_link(&next)?));
            continue;
        }
        done = next;
        if stop(&done)? {
            return Ok((done, true));
        }
    }
    Ok((done, false))
}

/// `None` for what does not exist.
fn there(found: io::Result<Metadata>) -> io::Result<Option<Metadata>> {
    match found {
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        found => found.map(Some),
    }
}

/// Test-only project identification overriding `.git` inode number and creation time so inode-reuse
/// and missing-`STATX_BTIME` cases are tested deterministically without relying on filesystem luck.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn identify_project_with_git_stat(
    cwd: &Path,
    ino: u64,
    btime: Option<(i64, u32)>,
) -> SandyardResult<ProjectIdentity> {
    discover(cwd, Some((ino, btime))).map_err(at(cwd))
}

pub(crate) const NO_PROJECT_ABOVE: &str =
    "Sandyard does not look for a project above its own folders. Change into your project folder.";

fn discover(
    cwd: &Path,
    override_stat: Option<(u64, Option<(i64, u32)>)>,
) -> SandyardResult<ProjectIdentity> {
    let cwd = fs::canonicalize(cwd).map_err(error)?;
    let mut own = Vec::new();
    for root in cwd.ancestors() {
        let dir = anchor(root)?;
        let Some(marker) = optional(&dir, ".git")? else {
            // A copy may have lost its .git. Never take the owner's home for its project.
            // A repository still present inside remains reachable for log and deletion.
            if own.is_empty() {
                let paths = SandyardPaths::as_written()?;
                own = own_folders(&paths);
                own.extend(fs::canonicalize(&paths.yards_dir));
            }
            if own.iter().any(|folder| folder == root) || is_a_yard(root).map_err(error)? {
                return Err(refuse(NO_PROJECT_ABOVE)
                    .with_hint("`sandyard ls` shows the project of each yard."));
            }
            if root.ends_with(".git")
                || (optional(&dir, "HEAD")?.is_some() && optional(&dir, "objects")?.is_some())
            {
                return Err(invalid());
            }
            continue;
        };
        let m = marker.metadata().map_err(error)?;
        owned(&m)?;
        let git = if m.is_dir() {
            marker
        } else if m.is_file() && m.nlink() == 1 {
            linked(root, marker)?
        } else {
            return Err(invalid());
        };
        let m = git.metadata().map_err(error)?;
        owned(&m)?;
        if optional(&git, "commondir")?.is_some() {
            return Err(invalid());
        }
        git_entry(&git, "objects", true)?;
        git_entry(&git, "refs", true)?;
        head(&git)?;
        let common = fs::read_link(pinned(&git)).map_err(error)?;
        let name = common
            .parent()
            .and_then(Path::file_name)
            .ok_or_else(invalid)?;
        let (ino, btime) = override_stat.unwrap_or_else(|| (m.ino(), btime(&git)));
        return Ok(ProjectIdentity {
            project_id: digest(&common.join(ino.to_string())),
            grant_id: grant_digest(&common, ino, btime),
            project_name: name.to_string_lossy().into_owned(),
            git_common_dir: common,
            worktree_root: root.into(),
            worktree_id: digest(root),
            invoked_in_subdir: (root != cwd).then(|| cwd.strip_prefix(root).unwrap().into()),
        });
    }
    Err(invalid())
}

fn recorded(paths: &SandyardPaths, yard: &YardId) -> Option<Identity> {
    let root = anchor(&resolved(paths).ok()?.yards_dir).ok()?;
    identity(&child(&root, Path::new(yard.as_str())).ok()?).ok()
}

/// The folder of the project that the yard records. `delete --dry-run` starts there: it deletes
/// nothing, so it does not matter where the owner stands. `None` if it cannot be opened, for
/// example because its path is no text.
pub(crate) fn recorded_root(paths: &SandyardPaths, yard: &YardId) -> Option<PathBuf> {
    let common = PathBuf::from(recorded(paths, yard)?.project);
    let root = common.parent().filter(|root| root.read_dir().is_ok());
    root.map(PathBuf::from)
}

/// Like [`identify_project`], for a command that the owner can also use when the project is gone:
/// then nobody can stand in it any more, and the name of the yard is enough. Only a recorded path
/// that does not exist counts as gone.
pub(crate) fn identify_project_of(
    paths: &SandyardPaths,
    cwd: &Path,
    yard: Option<&YardId>,
) -> SandyardResult<ProjectIdentity> {
    let here = identify_project(cwd);
    let Some(info) = yard.and_then(|yard| recorded(paths, yard)) else {
        return here;
    };
    let common = PathBuf::from(&info.project);
    let refuse_here = |why: &str| {
        refuse(format!(
            "The yard belongs to the project of {:?}{why}.",
            info.project
        ))
        .with_hint(
            "Run the command in that project. If you have moved the project, and a new clone or a \
             link is at this path now, move that aside for a moment, and run the command with \
             `--yard` again.",
        )
    };
    // A path that is no text was recorded with this sign in it, so it says nothing.
    let is_gone = !info.project.contains(char::REPLACEMENT_CHARACTER)
        && matches!(common.symlink_metadata(), Err(e) if e.kind() == io::ErrorKind::NotFound);
    match (here, common.parent()) {
        (_, Some(root)) if is_gone => Ok(ProjectIdentity {
            project_id: info.project_id.clone(),
            grant_id: String::new(),
            project_name: String::new(),
            worktree_id: digest(root),
            worktree_root: root.into(),
            git_common_dir: common.clone(),
            invoked_in_subdir: None,
        }),
        (Ok(here), _) if info.is_for(&here) => Ok(here),
        (Ok(_), _) => Err(refuse_here(", and this is another one")),
        (Err(e), _) => Err(refuse_here(&format!(
            ", and there is no project here ({})",
            e.message.trim_end_matches('.')
        ))),
    }
}

pub(crate) fn regular(f: &File) -> SandyardResult<Metadata> {
    let m = f.metadata().map_err(error)?;
    owned(&m)?;
    if !m.is_file() || m.nlink() != 1 || m.mode() & 0o7777 != 0o600 {
        return Err(refuse("expected private single-link regular file (0600)"));
    }
    Ok(m)
}

pub(crate) fn busy() -> Refusal {
    Refusal::new(RefusalKind::YardBusy, "The yard is in use.")
}

/// What the owner reads whenever a yard is not free, whatever the command is.
fn in_use_by_another(layout: &YardLayout) -> Refusal {
    let yard = &layout.yard_id;
    // `sandyard stop` finds a run in the same way, so it is named only when it can help.
    let (who, hint) = match crate::supervisor::running(&layout.yard_dir) {
        Ok(None) => (
            format!("Another command of Sandyard uses the yard {yard}, such as `sandyard diff`."),
            "Try again when that command has ended. Ctrl-C in its terminal ends it.".into(),
        ),
        _ => (
            format!("The yard {yard} is running."),
            format!(
                "`{}` ends the run. Then try again.",
                here_for("sandyard stop", yard)
            ),
        ),
    };
    Refusal::new(RefusalKind::YardBusy, who + " Nothing was changed.").with_hint(hint)
}

/// Whether nothing but Git holds this yard, which reads the copy for `diff`, `delete` or the report
/// after a run in a service of its own. It can also have ended since. The lock file does not say
/// it, because `delete` sees each change of it as a run.
fn is_read_by_git(yard: &File) -> bool {
    let Ok(file) = pinned(yard).join(".lock").metadata() else {
        return false;
    };
    // A line of the kernel: "1: FLOCK ADVISORY WRITE <process> <disk>:<inode> 0 EOF".
    let locks = fs::read_to_string("/proc/locks").unwrap_or_default();
    locks.lines().all(|line| {
        let words: Vec<_> = line.split_whitespace().collect();
        let [_, "FLOCK", _, _, process, place, ..] = words[..] else {
            return true;
        };
        // A process that ends has no words any more, and then it lets go of the lock.
        let is_git = |line: Vec<u8>| {
            line.is_empty() || line.split(|&b| b == 0).any(|w| w == ROLE.as_bytes())
        };
        place.rsplit(':').next() != Some(&file.ino().to_string())
            || fs::read(format!("/proc/{process}/cmdline")).is_ok_and(is_git)
    })
}

/// So long every command waits for such a look. There is one after each run, and a start would make
/// a new yard otherwise.
const WAIT_FOR_A_LOOK: Duration = Duration::from_secs(5);

/// The rest before the next try. Nobody may hold the lock of all yards meanwhile, because all other
/// projects need it too.
const REST: Duration = Duration::from_millis(50);

/// Whether to try it again after a [`REST`].
fn again<T>(begin: Instant, yard: &File, result: &SandyardResult<T>) -> bool {
    result
        .as_ref()
        .is_err_and(|e| e.kind == RefusalKind::YardBusy)
        && begin.elapsed() < WAIT_FOR_A_LOOK
        && is_read_by_git(yard)
}

fn lock(f: File, lock_path: PathBuf) -> SandyardResult<YardLock> {
    let verify = || {
        regular(&f)?;
        f.try_lock().map_err(|e| match e {
            TryLockError::WouldBlock => busy(),
            TryLockError::Error(e) => error(e),
        })?;
        let dir = anchor(
            lock_path
                .parent()
                .ok_or_else(|| refuse("missing lock parent"))?,
        )?;
        private(&dir)?;
        let expected = child(&dir, Path::new(".lock")).map_err(error)?;
        regular(&expected)?;
        if lock_path.file_name() != Some(OsStr::new(".lock")) || inode(&expected)? != inode(&f)? {
            return Err(refuse("wrong lock descriptor"));
        }
        Ok(())
    };
    verify().map_err(at(&lock_path))?;
    Ok(YardLock {
        lock_fd: f.into(),
        lock_path,
    })
}

fn create(path: &Path) -> SandyardResult<File> {
    let f = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(error)?;
    regular(&f)?;
    Ok(f)
}

fn take(dir: &File, path: &Path, allow_create: bool) -> SandyardResult<YardLock> {
    private(dir)?;
    let f = match optional(dir, ".lock")? {
        Some(fd) => {
            regular(&fd)?;
            File::open(pinned(&fd)).map_err(error)?
        }
        None if allow_create => create(&pinned(dir).join(".lock"))?,
        None => return Err(refuse("missing yard lock")),
    };
    lock(f, path.join(".lock"))
}

/// Low-level lock primitive. Use lock_existing_yard for project commands.
pub fn try_lock_yard(path: &Path) -> SandyardResult<YardLock> {
    take(&anchor(path)?, path, true).map_err(at(path))
}

pub(crate) fn wait_lock(file: &File, what: &str) -> SandyardResult<()> {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::Error(e)) => return Err(error(e)),
            Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20))
            }
            Err(_) => {
                return Err(Refusal::new(
                    RefusalKind::YardBusy,
                    format!("Another command of Sandyard still uses {what}."),
                )
                .with_hint("Try again in a moment."));
            }
        }
    }
}

// Serialize reservations, publication and collection, including the interval
// between mkdir and creating .lock. Never hold this lock across a run.
fn catalog(dir: File) -> SandyardResult<File> {
    private(&dir)?;
    let f = File::open(pinned(&dir)).map_err(error)?;
    wait_lock(&f, "the folder of all yards")?;
    Ok(f)
}

// Only the XDG prefix may contain aliases. The Sandyard subtree is strict.
pub(crate) fn resolved(paths: &SandyardPaths) -> SandyardResult<SandyardPaths> {
    let mut out = paths.clone();
    out.yards_dir = resolve_data_path(&paths.yards_dir)?;
    out.reviews_dir = resolve_data_path(&paths.reviews_dir)?;
    Ok(out)
}

fn resolve_data_path(path: &Path) -> SandyardResult<PathBuf> {
    let prefix = path
        .ancestors()
        .nth(2)
        .ok_or_else(|| refuse("invalid data directory"))?;
    let mut real = real_place(prefix)?;
    real.extend(path.strip_prefix(prefix).map_err(refuse)?);
    Ok(real)
}

pub(crate) fn names(dir: &File) -> SandyardResult<Vec<String>> {
    let mut names = Vec::new();
    for item in fs::read_dir(pinned(dir)).map_err(error)? {
        if let Ok(name) = item.map_err(error)?.file_name().into_string() {
            names.push(name)
        }
    }
    names.sort();
    Ok(names)
}

#[derive(Clone, serde::Serialize, serde::Deserialize, PartialEq)]
struct Identity {
    project_id: String,
    preset: Option<PresetKind>,
    project: String,
    /// The `grant_id` of the repository that the yard was made for. `project_id` alone comes back
    /// when a new repository at the same path gets the old inode number of `.git`. Yards of 0.2 to
    /// 0.4 have none: their first start after the update writes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    grant_id: Option<String>,
    /// The oldest Sandyard that can work with this yard, as the number of [`KNOWN`]. A later version
    /// writes it when it keeps something here that an older one would lose. This one only reads it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    needs: Option<u32>,
}

/// This Sandyard can work with every yard that needs no more than this version: 5 is 0.5, and 1002
/// would be 1.2.
const KNOWN: u32 = 5;
/// The code of the refusal of every other yard.
pub(crate) const NEEDS_NEWER: &str = "newer-version-needed";

impl Identity {
    fn needs_newer(&self) -> Option<u32> {
        self.needs.filter(|needs| *needs > KNOWN)
    }

    /// The refusal of a yard that needs a later version than this one.
    fn is_known(&self, yard: &YardId) -> SandyardResult<()> {
        let Some(needs) = self.needs_newer() else {
            return Ok(());
        };
        let what = format!(
            "The yard {yard} needs Sandyard {}.{} or newer, and this one is older.",
            needs / 1000,
            needs % 1000
        );
        Err(Refusal::with_code(
            RefusalKind::UnsafeFolder,
            NEEDS_NEWER,
            what,
        )
        .with_hint(format!(
            "Go on with that version, or take a new yard with `sandyard run --yard NAME`. With this \
             version you can still use `sandyard ls`, `sandyard log` and `{}`, and `{}` deletes the \
             yard with all its work.",
            here_for("sandyard stop", yard),
            here_for("sandyard delete --force", yard)
        )))
    }

    /// Whether the yard was made for this repository. A yard without a recorded `grant_id` goes by
    /// `project_id` alone, as before, and so does a project that is only known by its recorded path
    /// because it is gone. On a filesystem without creation time, `grant_id` too comes back with a
    /// reused inode number.
    fn is_for(&self, project: &ProjectIdentity) -> bool {
        self.project_id == project.project_id
            && match &self.grant_id {
                Some(recorded) if !project.grant_id.is_empty() => *recorded == project.grant_id,
                _ => true,
            }
    }
}

/// Writes the `grant_id` into the identity of a yard from before 0.5, under the yard's lock.
fn remember_grant(dir: &File, info: &Identity, project: &ProjectIdentity) -> SandyardResult<()> {
    if info.grant_id.is_some() || !is_valid_grant_id(&project.grant_id) {
        return Ok(());
    }
    let info = Identity {
        grant_id: Some(project.grant_id.clone()),
        ..info.clone()
    };
    let bytes = serde_json::to_vec(&info).map_err(refuse)?;
    replace(dir, Path::new("identity"), |f| f.write_all(&bytes))
}

/// The agent that the yard was made for.
pub(crate) fn preset_of(layout: &YardLayout) -> SandyardResult<Option<PresetKind>> {
    Ok(identity(&anchor(&layout.yard_dir)?)?.preset)
}

fn identity(dir: &File) -> SandyardResult<Identity> {
    let info = child(dir, Path::new("identity")).map_err(error)?;
    regular(&info)?;
    serde_json::from_reader(File::open(pinned(&info)).map_err(error)?.take(65536)).map_err(refuse)
}

fn layout(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    id: YardId,
    new: bool,
) -> SandyardResult<YardLayout> {
    let yard_dir = paths.yard_dir(&id);
    let staging_dir = new.then(|| paths.yards_dir.join(format!(".tmp-{id}")));
    let base = staging_dir.as_ref().unwrap_or(&yard_dir);
    let key = YardId::new(&project.worktree_id)?;
    Ok(YardLayout {
        yard_home: base.join("home"),
        yard_rules_file: base.join("rules.toml"),
        copy_dir: base.join(format!("copy-{key}")),
        copy_meta_file: base.join(format!("copy-{key}.json")),
        review_repo_dir: paths.review_repo_dir(&id),
        yard_id: id,
        yard_dir,
        staging_dir,
        is_first_start: new,
    })
}

struct Candidate {
    layout: YardLayout,
    identity: Identity,
    dir: File,
    has_copy: bool,
}

impl Candidate {
    /// Every command refuses a yard that needs a later version, except those that only look or stop its
    /// run, and `delete --force`. Before anything is cleaned up, because that can be the loss.
    fn unless_newer(self) -> SandyardResult<Self> {
        self.identity.is_known(&self.layout.yard_id)?;
        Ok(self)
    }

    fn take_lock(&self) -> SandyardResult<YardLock> {
        take(&self.dir, &self.layout.yard_dir, false)
    }

    fn lock_as_it_is(self) -> SandyardResult<(YardLayout, YardLock)> {
        let path = &self.layout.yard_dir;
        let lock = self.take_lock().map_err(|e| match e.kind {
            RefusalKind::YardBusy => in_use_by_another(&self.layout),
            _ => at(path)(e),
        })?;
        Ok((self.layout, lock))
    }

    fn lock(self) -> SandyardResult<(YardLayout, YardLock)> {
        self.lock_after(finish_exchange)
    }

    /// Takes the lock and does what comes before every command, with `exchange` for each copy.
    fn lock_after(
        self,
        exchange: impl Fn(&YardLayout) -> SandyardResult<()>,
    ) -> SandyardResult<(YardLayout, YardLock)> {
        let (layout, lock) = self.lock_as_it_is()?;
        finish_what_was_left(&layout, exchange)?;
        Ok((layout, lock))
    }

    /// Only for `delete --force`. Nobody here knows how to finish what a later version has begun. And an
    /// exchange of copies that cannot be finished must not keep the yard: all of its copies go. The rest
    /// stays as for every command. A landing that was cut off is no part of this: `delete` finishes it
    /// under this lock, from the note of the copy, which such an exchange has not replaced yet.
    fn lock_whatever_it_needs(self) -> SandyardResult<(YardLayout, YardLock)> {
        match self.identity.needs_newer() {
            Some(_) => self.lock_as_it_is(),
            None => self.lock_after(|copy| {
                let _ = finish_exchange(copy);
                Ok(())
            }),
        }
    }
}

/// What comes before every command that works with a yard. The caller holds its lock. This can delete a
/// whole old copy, so nobody holds the lock of all yards meanwhile.
fn finish_what_was_left(
    layout: &YardLayout,
    exchange: impl Fn(&YardLayout) -> SandyardResult<()>,
) -> SandyardResult<()> {
    let dir = anchor(&layout.yard_dir)?;
    // An update can have ended between a new copy and its note, and everything that a command
    // says about the copy comes from the note.
    for layout in copies(layout)? {
        exchange(&layout)?;
    }
    crate::admit::clean_temp(&dir)?;
    // What a supervisor left that died while it prepared a delivery. The lock says that none
    // works now.
    let _ = remove_child(&dir, Path::new(crate::sync::SCRATCH_DIR));
    Ok(())
}

/// The finished copies of a yard, one for each worktree. An unfinished one has a dot in its name, and
/// no agent has worked in it. Only Sandyard writes to this folder.
pub(crate) fn copies(layout: &YardLayout) -> SandyardResult<Vec<YardLayout>> {
    let names = names(&anchor(&layout.yard_dir)?)?;
    let names = names
        .into_iter()
        .filter(|name| name.starts_with("copy-") && !name.contains('.'));
    Ok(names
        .map(|name| YardLayout {
            copy_dir: layout.yard_dir.join(&name),
            copy_meta_file: layout.yard_dir.join(format!("{name}.json")),
            ..layout.clone()
        })
        .collect())
}

fn candidates(
    root: &File,
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    preset: Option<PresetKind>,
    explicit: Option<&YardId>,
    start: bool,
) -> SandyardResult<Vec<Candidate>> {
    let mut matches = Vec::new();
    for name in names(root)? {
        let Ok(id) = YardId::new(&name) else { continue };
        if explicit.is_some_and(|want| want != &id) {
            continue;
        }
        let path = paths.yard_dir(&id);
        let read = || {
            let dir = child(root, Path::new(&name)).map_err(error)?;
            let info = identity(&dir)?;
            Ok((dir, info))
        };
        let (dir, info) = match read() {
            Ok(pair) => pair,
            Err(_) if explicit.is_none() => continue,
            Err(e) => return Err(at(&path)(e)),
        };
        let check_preset = start || (explicit.is_none() && preset.is_some());
        if !info.is_for(project) || (check_preset && info.preset != preset) {
            if explicit.is_some() {
                return Err(refuse(format!(
                    "The yard {id} belongs to another project or another agent: {:?} ({}).",
                    info.project,
                    agent(info.preset)
                ))
                .with_hint(
                    yards_at_an_old_place(paths, project, Some(&id)).unwrap_or_else(|| {
                        "Run the command in that project, or choose another name with `--yard`."
                            .into()
                    }),
                ));
            }
            continue;
        }
        let layout = layout(paths, project, id, false)?;
        let has_copy = start
            && pinned(&dir)
                .join(layout.copy_dir.file_name().unwrap())
                .symlink_metadata()
                .is_ok();
        matches.push(Candidate {
            layout,
            identity: info,
            dir,
            has_copy,
        });
    }
    matches.sort_by_key(|c| !c.has_copy);
    Ok(matches)
}

fn agent(preset: Option<PresetKind>) -> &'static str {
    preset.map_or("no preset", PresetKind::as_str)
}

fn reserve(
    root: &File,
    result: YardLayout,
    project_id: &str,
    write: impl FnOnce(&mut File) -> SandyardResult<()>,
) -> SandyardResult<(YardLayout, YardLock)> {
    let stage = result.staging_dir.as_ref().unwrap();
    let name = Path::new(stage.file_name().unwrap());
    mkdir(root, name).map_err(error)?;
    let prepare = || {
        let dir = child(root, name).map_err(error)?;
        let lock = take(&dir, stage, true)?;
        let mut f = create(&pinned(&dir).join("identity"))?;
        write(&mut f)?;
        f.sync_all().map_err(error)?;
        // A missing record keeps the yard. A later start can upgrade it.
        let _ = reserve_record(&dir, &lock, project_id);
        mkdir(&dir, Path::new("home")).map_err(error)?;
        Ok(lock)
    };
    match prepare() {
        Ok(lock) => Ok((result, lock)),
        Err(e) => {
            remove_child(root, name)?;
            Err(at(stage)(e))
        }
    }
}

fn reserve_record(dir: &File, lock: &YardLock, project_id: &str) -> SandyardResult<()> {
    let record = Record {
        version: RECORD_VERSION,
        instance: new_instance()?,
        project_id: project_id.to_owned(),
        lock: LockIdentity::of(&held(lock)?)?,
        derived: false,
        copies: BTreeSet::new(),
        pending_copy: None,
        running: None,
        started_unix_ms: None,
        stopped: None,
    };
    write_record(dir, &record)
}

/// The yards that this start cannot use although they fit. All of them are in use.
pub(crate) fn yards_in_use(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    preset: Option<PresetKind>,
) -> SandyardResult<Vec<YardId>> {
    let paths = resolved(paths)?;
    let root = anchor(&paths.yards_dir)?;
    let all = candidates(&root, &paths, project, preset, None, true)?;
    Ok(all.into_iter().map(|c| c.layout.yard_id).collect())
}

/// The same for the ones whose first start goes on, without the yard of this start.
pub(crate) fn yards_not_ready(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    preset: Option<PresetKind>,
    mine: &YardId,
) -> SandyardResult<Vec<YardId>> {
    let root = anchor(&resolved(paths)?.yards_dir)?;
    let all = first_starts(&root, project, None)?.into_iter();
    let others = all.filter(|start| start.preset == preset && start.yard != *mine);
    Ok(others.map(|start| start.yard).collect())
}

/// A preview keeps an existing yard locked while its rules are read. The paths
/// of a first start are hypothetical and must never be used to start a run.
#[derive(Debug)]
pub struct YardPreview {
    pub layout: YardLayout,
    /// A start may remove or publish a staging directory before choosing.
    pub recovery_pending: bool,
    _lock: Option<YardLock>,
}

/// Select from the catalog as it stands. Leave recovery, service queries and
/// waiting for a Git reader to the real start. The catalog is released on return.
/// Drop the preview as soon as the yard rules have been read. Until then a
/// concurrent start sees the selected yard as busy and may choose another.
pub fn preview_yard(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    preset: Option<PresetKind>,
    explicit: Option<&YardId>,
    fresh: bool,
) -> SandyardResult<YardPreview> {
    if fresh && explicit.is_some() {
        return Err(refuse("`--rm` always takes a new yard."));
    }
    let inspect = || {
        let paths = resolved(paths)?;
        let root = preview_catalog(&paths.yards_dir)?;
        let entries = root.as_ref().map(names).transpose()?.unwrap_or_default();
        let recovery_pending = entries.iter().any(|name| name.starts_with(".tmp-"));
        let preview = |layout, lock| YardPreview {
            layout,
            recovery_pending,
            _lock: lock,
        };
        let selection = Selection {
            project,
            preset,
            explicit,
            fresh,
        };
        selection.choose(
            &paths,
            root.as_ref(),
            || Ok(entries),
            |candidate| {
                let lock = candidate
                    .take_lock()
                    .map_err(at(&candidate.layout.yard_dir))?;
                Ok(preview(candidate.layout, Some(lock)))
            },
            |layout| Ok(preview(layout, None)),
        )
    };
    inspect().map_err(at(&paths.yards_dir))
}

fn preview_catalog(path: &Path) -> SandyardResult<Option<File>> {
    // `resolved` checks the data prefix. Apply the parent check from
    // `trusted` even when the catalog has not been created yet.
    let parent = path
        .parent()
        .ok_or_else(|| refuse("missing catalog parent"))?;
    let Some(dir) = optional_anchor(parent)? else {
        return Ok(None);
    };
    // Both an existing private catalog and a prospective one belong to us.
    if !only_ours(&dir.metadata().map_err(error)?, Some(euid())) {
        return Err(refuse(format!("others can write to the folder {parent:?}")));
    }
    optional_anchor(path)?.map(catalog).transpose()
}

struct Selection<'a> {
    project: &'a ProjectIdentity,
    preset: Option<PresetKind>,
    explicit: Option<&'a YardId>,
    fresh: bool,
}

impl Selection<'_> {
    // The caller holds the catalog throughout. Only a real start can wait
    // for a Git reader, repair a copy or reserve the chosen name.
    fn choose<T>(
        &self,
        paths: &SandyardPaths,
        root: Option<&File>,
        entries: impl FnOnce() -> SandyardResult<Vec<String>>,
        existing: impl Fn(Candidate) -> SandyardResult<T>,
        new: impl FnOnce(YardLayout) -> SandyardResult<T>,
    ) -> SandyardResult<T> {
        if !self.fresh
            && let Some(root) = root
        {
            for candidate in
                candidates(root, paths, self.project, self.preset, self.explicit, true)?
            {
                match candidate.unless_newer().and_then(&existing) {
                    Err(e) if e.kind == RefusalKind::YardBusy && self.explicit.is_none() => {
                        continue;
                    }
                    result => return result,
                }
            }
        }
        if let (Some(root), Some(_)) = (root, self.explicit)
            && let Some(refusal) = not_ready(&first_starts(root, self.project, self.explicit)?)
        {
            return Err(refusal);
        }
        let id = free_name(&entries()?, self.preset, self.explicit)?;
        new(layout(paths, self.project, id, true)?)
    }
}

fn free_name(
    entries: &[String],
    preset: Option<PresetKind>,
    explicit: Option<&YardId>,
) -> SandyardResult<YardId> {
    for n in 1u64.. {
        let id = match explicit {
            Some(id) => id.clone(),
            None => YardId::new(format!("{}-{n}", preset.map_or("yard", PresetKind::as_str)))?,
        };
        let stage = format!(".tmp-{id}");
        if !entries.iter().any(|s| s == id.as_str() || s == &stage) {
            return Ok(id);
        }
        if explicit.is_some() {
            return Err(busy());
        }
    }
    unreachable!()
}

/// Layout paths are not mount authority. Pin the sources after updating the copy.
pub fn acquire_yard(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    preset: Option<PresetKind>,
    explicit: Option<&YardId>,
) -> SandyardResult<(YardLayout, YardLock)> {
    acquire(paths, project, preset, explicit, false)
}

/// Always a new yard, also when another one is free. For a run that removes its yard again.
pub(crate) fn acquire_fresh_yard(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    preset: Option<PresetKind>,
) -> SandyardResult<(YardLayout, YardLock)> {
    acquire(paths, project, preset, None, true)
}

fn acquire(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    preset: Option<PresetKind>,
    explicit: Option<&YardId>,
    is_fresh: bool,
) -> SandyardResult<(YardLayout, YardLock)> {
    let begin = Instant::now();
    let start = || {
        let paths = resolved(paths)?;
        let root = catalog(ensure_private_dir(&paths.yards_dir)?.into_fd().into())?;
        let selection = Selection {
            project,
            preset,
            explicit,
            fresh: is_fresh,
        };
        selection.choose(
            &paths,
            Some(&root),
            || names(&root),
            |candidate| {
                let dir = candidate.dir.try_clone().map_err(error)?;
                let info = candidate.identity.clone();
                let result = candidate.lock_as_it_is();
                // The rest comes outside, where the lock of all yards is free.
                if again(begin, &dir, &result) {
                    return Ok(None);
                }
                let (layout, lock) = result?;
                remember_grant(&dir, &info, project).map_err(at(&layout.yard_dir))?;
                Ok(Some((layout, lock)))
            },
            |layout| {
                // A new yard takes nothing over from an earlier one with its name, also when a
                // version before this one or a stopped command left the name in the settings.
                crate::push::apps::forget_yard(&paths, project, &layout.yard_id)
                    .map_err(|e| name_not_free(&layout.yard_id, &e))?;
                reserve(&root, layout, &project.project_id, |file| {
                    serde_json::to_writer(
                        file,
                        &Identity {
                            project_id: project.project_id.clone(),
                            preset,
                            project: project.git_common_dir.to_string_lossy().into_owned(),
                            grant_id: is_valid_grant_id(&project.grant_id)
                                .then(|| project.grant_id.clone()),
                            needs: None,
                        },
                    )
                    .map_err(refuse)
                })
                .map(Some)
            },
        )
    };
    loop {
        if let Some((layout, lock)) = start().map_err(at(&paths.yards_dir))? {
            if !layout.is_first_start {
                finish_what_was_left(&layout, finish_exchange).map_err(at(&paths.yards_dir))?;
            }
            return Ok((layout, lock));
        }
        std::thread::sleep(REST);
    }
}

/// The settings of pushing may hold this name from an earlier yard. A yard that got it now would
/// push with what was given to that one.
fn name_not_free(yard: &YardId, e: &Refusal) -> Refusal {
    let stop = if e.message.ends_with('.') { "" } else { "." };
    let message = format!(
        "Sandyard could not make sure that the settings of pushing hold nothing of an earlier \
         yard {yard}: {}{stop} No yard was made.",
        e.message
    );
    // Another name would not help: unreadable or busy settings stop every name.
    Refusal::new(e.kind, message).with_hint(format!(
        "Start again. If this stays, run `{}`: it takes the name out, or says what is wrong \
         with the settings of pushing.",
        here_for("sandyard push off", yard)
    ))
}

/// From here on, the commands in messages are about this yard. They name it only if the project has
/// another one too.
pub(crate) fn name_in_commands(paths: &SandyardPaths, project: &ProjectIdentity, yard: &YardId) {
    let all = resolved(paths).and_then(|paths| {
        let root = anchor(&paths.yards_dir)?;
        candidates(&root, &paths, project, None, None, false)
    });
    let several = all.is_ok_and(|all| all.iter().any(|c| c.layout.yard_id != *yard));
    set_yard(several.then(|| yard.clone()));
}

fn find(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    preset: Option<PresetKind>,
    explicit: Option<&YardId>,
) -> SandyardResult<Candidate> {
    let paths = resolved(paths)?;
    let missing = || missing_yard_refusal(&paths, project, explicit);
    // A link in this place is no missing folder, also when it leads nowhere.
    let root = optional_anchor(&paths.yards_dir)?.ok_or_else(missing)?;
    private(&root)?;
    let mut found = candidates(&root, &paths, project, preset, explicit, false)?;
    if found.is_empty()
        && let Some(refusal) = not_ready(&first_starts(&root, project, explicit)?)
    {
        return Err(refusal);
    }
    if found.len() > 1 {
        let choices = found
            .iter()
            .map(|c| format!("{} ({})", c.layout.yard_id, agent(c.identity.preset)))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(
            wrong_yard(format!("This project has several yards: {choices}."))
                .with_hint("Choose one with `--yard` and a name from that list."),
        );
    }
    let candidate = found.pop().ok_or_else(missing)?;
    private(&candidate.dir).map_err(at(&candidate.layout.yard_dir))?;
    name_in_commands(&paths, project, &candidate.layout.yard_id);
    set_agent(candidate.identity.preset);
    Ok(candidate)
}

/// What a folder `.tmp-NAME` is.
#[derive(Debug, PartialEq)]
pub(crate) enum Unnamed {
    /// The first start of the yard goes on. It holds the lock of the yard.
    FirstStart,
    /// A command deletes the yard, and holds its folder too.
    Removal,
    /// Nobody works on it.
    Rest,
}

pub(crate) fn unnamed(dir: &File) -> SandyardResult<Unnamed> {
    if !dir_is_locked(dir)? {
        return Ok(Unnamed::Rest);
    }
    match File::open(pinned(dir)).map_err(error)?.try_lock_shared() {
        // The removal can have ended since the first question.
        Ok(()) if dir.metadata().map_err(error)?.nlink() == 0 => Ok(Unnamed::Removal),
        Ok(()) => Ok(Unnamed::FirstStart),
        Err(TryLockError::WouldBlock) => Ok(Unnamed::Removal),
        Err(TryLockError::Error(e)) => Err(error(e)),
    }
}

/// What there is to say of a first start that goes on. It writes the identity of the yard at once.
pub(crate) fn first_start_goes_on(dir: &File) -> String {
    let age = child(dir, Path::new("identity"))
        .and_then(|file| file.metadata()?.modified())
        .map(|begin| begin.elapsed().unwrap_or_default().as_secs());
    match age {
        Ok(age) => format!(
            "first start began {} and still goes on",
            crate::prune::format_ago(age)
        ),
        Err(_) => "first start still goes on".into(),
    }
}

/// A yard of this project whose first start goes on. It gets its name when its command starts.
pub(crate) struct FirstStart {
    pub yard: YardId,
    preset: Option<PresetKind>,
    says: String,
}

fn first_starts(
    root: &File,
    project: &ProjectIdentity,
    explicit: Option<&YardId>,
) -> SandyardResult<Vec<FirstStart>> {
    let all = names(root)?.into_iter().filter_map(|name| {
        let yard = YardId::new(name.strip_prefix(".tmp-")?).ok()?;
        if explicit.is_some_and(|want| *want != yard) {
            return None;
        }
        let dir = child(root, Path::new(&name)).ok()?;
        let info = identity(&dir).ok()?;
        let goes_on = info.is_for(project) && unnamed(&dir).ok()? == Unnamed::FirstStart;
        goes_on.then(|| FirstStart {
            yard,
            preset: info.preset,
            says: first_start_goes_on(&dir),
        })
    });
    Ok(all.collect())
}

/// What every command says of a yard whose first start goes on. Who is told that there is no yard
/// starts another one.
fn not_ready(starts: &[FirstStart]) -> Option<Refusal> {
    let first = starts.first()?;
    let all = starts.iter().map(|start| {
        format!(
            "The yard {} is not ready yet: its {}.",
            start.yard, start.says
        )
    });
    let hint = format!(
        "Run the same command again when the command of that yard has started. `{}` ends this start.",
        here_for("sandyard stop", &first.yard)
    );
    let all = all.collect::<Vec<_>>().join(" ");
    Some(Refusal::new(RefusalKind::YardBusy, all).with_hint(hint))
}

/// The same for the yard with this name, whichever project it is for.
pub(crate) fn not_ready_yet(root: &File, yard: &YardId) -> Option<Refusal> {
    let dir = child(root, Path::new(&format!(".tmp-{yard}"))).ok()?;
    let goes_on = unnamed(&dir).ok()? == Unnamed::FirstStart;
    let start = goes_on.then(|| FirstStart {
        yard: yard.clone(),
        preset: None,
        says: first_start_goes_on(&dir),
    });
    not_ready(start.as_slice())
}

/// The yards of this project, or only the named one, whose first start goes on, with their folders.
pub(crate) fn find_first_starts(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    explicit: Option<&YardId>,
) -> SandyardResult<Vec<(YardId, PathBuf)>> {
    let paths = resolved(paths)?;
    let Some(root) = optional_anchor(&paths.yards_dir)? else {
        return Ok(vec![]);
    };
    let all = first_starts(&root, project, explicit)?.into_iter();
    let folder = |yard: &YardId| paths.yards_dir.join(format!(".tmp-{yard}"));
    Ok(all
        .map(|start| (start.yard.clone(), folder(&start.yard)))
        .collect())
}

/// Read-only lookup never takes the catalog or yard lock.
pub fn find_existing_yard(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    preset: Option<PresetKind>,
    explicit: Option<&YardId>,
) -> SandyardResult<YardLayout> {
    find(paths, project, preset, explicit)
        .and_then(Candidate::unless_newer)
        .map(|c| c.layout)
        .map_err(at(&paths.yards_dir))
}

/// The same for `stop` and `log`, which also work on a yard that needs a later version.
pub(crate) fn find_yard_to_look_at(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    explicit: Option<&YardId>,
) -> SandyardResult<YardLayout> {
    find(paths, project, None, explicit)
        .map(|c| c.layout)
        .map_err(at(&paths.yards_dir))
}

/// The folder of an existing yard. While it is open, no other folder has its number, so
/// [`check_same_yard`] can tell later whether the name still means this yard.
pub(crate) fn hold_existing_yard(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: &YardId,
) -> SandyardResult<File> {
    find(paths, project, None, Some(yard))
        .and_then(Candidate::unless_newer)
        .map(|c| c.dir)
        .map_err(at(&paths.yards_dir))
}

/// Refuses when the yard with this name is gone, or is another one than the one in `folder`.
pub(crate) fn check_same_yard(
    paths: &SandyardPaths,
    yard: &YardId,
    folder: &File,
) -> SandyardResult<()> {
    let now = optional_anchor(&resolved(paths)?.yard_dir(yard))?;
    let now = now.map(|now| inode(&now)).transpose()?;
    if now == Some(inode(folder)?) {
        return Ok(());
    }
    Err(wrong_yard(format!(
        "The yard {yard} was deleted while this command ran. Nothing was changed."
    ))
    .with_hint(
        "If there is a new yard with this name and you mean that one, run the command again.",
    ))
}

/// Use this for commands which need exclusivity, including delete and land.
pub fn lock_existing_yard(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    preset: Option<PresetKind>,
    explicit: Option<&YardId>,
) -> SandyardResult<(YardLayout, YardLock)> {
    lock_found(paths, project, preset, explicit, |found| {
        found.unless_newer()?.lock()
    })
}

/// The same for `delete --force`, which also takes a yard that needs a later version, as it is.
pub(crate) fn lock_yard_to_delete(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    explicit: Option<&YardId>,
) -> SandyardResult<(YardLayout, YardLock)> {
    lock_found(
        paths,
        project,
        None,
        explicit,
        Candidate::lock_whatever_it_needs,
    )
}

/// Whether this Sandyard is too old for the yard.
pub(crate) fn needs_newer(layout: &YardLayout) -> bool {
    let info = anchor(&layout.yard_dir).and_then(|dir| identity(&dir));
    info.is_ok_and(|info| info.needs_newer().is_some())
}

/// The names in the yard and in its checkpoints, before any command finishes what an earlier one has left.
/// The refusals are those of [`lock_existing_yard`].
pub(crate) fn names_as_they_are(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    explicit: Option<&YardId>,
) -> SandyardResult<BTreeSet<String>> {
    let (layout, _lock) = lock_found(paths, project, None, explicit, |found| {
        found.unless_newer()?.lock_as_it_is()
    })?;
    names_in(&layout)
}

/// Whoever counts the checkpoints says it when their folder cannot be read.
pub(crate) fn names_in(layout: &YardLayout) -> SandyardResult<BTreeSet<String>> {
    let yard = anchor(&layout.yard_dir)?;
    let mut all: BTreeSet<_> = names(&yard)?.into_iter().collect();
    let store = optional(&yard, crate::checkpoint::CHECKPOINTS_DIR);
    let saved = store.ok().flatten().and_then(|store| names(&store).ok());
    let saved = saved.into_iter().flatten();
    all.extend(saved.map(|name| format!("checkpoints/{name}")));
    Ok(all)
}

/// Takes the lock of the named yard as it is, for a look that changes nothing. Unlike
/// [`lock_existing_yard`] it finishes no exchange of a copy and removes no file that a command left
/// behind. The inspection that follows counts each of them as a reason to keep the yard.
pub(crate) fn lock_yard_as_it_is(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: &YardId,
) -> SandyardResult<(YardLayout, YardLock)> {
    lock_found(paths, project, None, Some(yard), |found| {
        found.unless_newer()?.lock_as_it_is()
    })
}

fn lock_found(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    preset: Option<PresetKind>,
    explicit: Option<&YardId>,
    lock: fn(Candidate) -> SandyardResult<(YardLayout, YardLock)>,
) -> SandyardResult<(YardLayout, YardLock)> {
    let begin = Instant::now();
    loop {
        let found = find(paths, project, preset, explicit).map_err(at(&paths.yards_dir))?;
        let dir = found.dir.try_clone().map_err(error)?;
        let result = lock(found);
        if !again(begin, &dir, &result) {
            return result.map_err(at(&paths.yards_dir));
        }
        std::thread::sleep(REST);
    }
}

/// Summary of an existing or actively starting yard matched for a live control command.
#[derive(Debug, Clone)]
pub(crate) struct MatchedYard {
    pub yard_id: YardId,
    /// Current directory on disk (either `.tmp-NAME` while staging or `NAME` once finalized).
    pub active_dir: PathBuf,
    /// Finalized directory path (`yards/NAME`), checked if staging finishes concurrently.
    pub yard_dir: PathBuf,
    pub preset: Option<PresetKind>,
    /// Outcome of updating this yard's `rules.toml` (`Ok(true)` if the file changed).
    pub changed_rules: SandyardResult<bool>,
}

/// Whether somebody holds the lock of this yard now. Nobody does when it has just been deleted.
pub(crate) fn is_in_use(yard_dir: &Path) -> SandyardResult<bool> {
    match optional_anchor(yard_dir)? {
        Some(dir) => dir_is_locked(&dir),
        None => Ok(false),
    }
}

/// For a yard that a start holds. Its own part is short, but the service may have much to copy.
pub(crate) const AGAIN_SOON: &str =
    "Run the same command again in a moment. A start that has much to copy takes longer.";

/// The refusal for a yard in which no run takes requests. It is `stopped`, unless somebody holds
/// the yard: a start takes it a moment before its service has it, and a second start would then
/// make another yard with a second agent.
pub(crate) fn stopped_or_in_use(layout: &YardLayout, stopped: Refusal) -> Refusal {
    match is_in_use(&layout.yard_dir) {
        Ok(false) => stopped,
        Ok(true) => Refusal::new(
            RefusalKind::YardStopped,
            format!(
                "The yard {} is in use: it is just starting or stopping, or another command works \
                 on it.",
                layout.yard_id
            ),
        )
        .with_hint(AGAIN_SOON),
        Err(e) => e,
    }
}

/// It shares the lock, so two questions at once do not see each other. A start in the few millionths
/// of a second that this takes sees a busy yard. By hand that is about 3 in a million, even when both
/// come within one second, and it does not pay to wait for it. `/proc/locks` can leave out a held lock.
fn dir_is_locked(dir: &File) -> SandyardResult<bool> {
    let Some(lock) = optional(dir, ".lock")? else {
        return Ok(false);
    };
    regular(&lock)?;
    match File::open(pinned(&lock)).map_err(error)?.try_lock_shared() {
        Ok(()) => Ok(false),
        Err(TryLockError::WouldBlock) => Ok(true),
        Err(TryLockError::Error(e)) => Err(error(e)),
    }
}

/// The command cannot know its yard: there is none, or not only one. No folder is unsafe then.
fn wrong_yard(message: String) -> Refusal {
    Refusal::new(RefusalKind::InvalidCommand, message)
}

fn missing_yard_refusal(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    explicit: Option<&YardId>,
) -> Refusal {
    let name = explicit.map_or("yard".into(), |yard| format!("yard {yard}"));
    let refusal = wrong_yard(format!(
        "There is no {name} for the project {}.",
        shown_path(&project.worktree_root)
    ));
    if let Some(moved) = yards_at_an_old_place(paths, project, None) {
        return refusal.with_hint(moved);
    }
    refusal.with_hint(format!(
        "A first `sandyard run` in that folder makes a yard, for example `{}` or `{} -- COMMAND`. For another project, go to its folder or use `--project`.",
        in_project("sandyard run claude"),
        in_project("sandyard run")
    ))
}

/// How many places and yards a message about a moved project looks at and names.
const MAX_OLD_PLACES: usize = 3;
const MAX_ASKED: usize = 20;

/// What the owner reads when this project had another place and yards were made for it there. Nobody
/// uses such a yard here: this only says where it is and what the owner can do.
///
/// It goes by what only Sandyard writes, the identity and the note beside the copy. No yard can see or
/// change them, so no agent can make its yard look like one of this project.
pub(crate) fn yards_at_an_old_place(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    only: Option<&YardId>,
) -> Option<String> {
    let paths = resolved(paths).ok()?;
    let root = optional_anchor(&paths.yards_dir).ok()??;
    let here = anchor(&project.git_common_dir).ok()?;
    let (inode_here, born) = (inode(&here).ok()?, btime(&here));
    let mut found = BTreeMap::<_, Vec<_>>::new();
    let mut asked = 0;
    for name in names(&root).ok()? {
        let Ok(id) = YardId::new(&name) else { continue };
        if only.is_some_and(|only| *only != id) {
            continue;
        }
        let info = child(&root, Path::new(&name)).ok();
        let Some(info) = info.and_then(|dir| identity(&dir).ok()) else {
            continue;
        };
        let old = PathBuf::from(&info.project);
        // A path that is no text was recorded with this sign in it, so it says nothing.
        if !old.is_absolute()
            || old == project.git_common_dir
            || info.project.contains(char::REPLACEMENT_CHARACTER)
        {
            continue;
        }
        let there = optional_anchor(&old);
        // The same folder under a second path has not moved.
        if matches!(&there, Ok(Some(dir)) if inode(dir).ok() == Some(inode_here)) {
            continue;
        }
        // The number of the folder and the time of its birth.
        let is_it = |ino: u64, born| {
            let grant = |grant: &String| *grant == grant_digest(&old, ino, born);
            info.project_id == digest(&old.join(ino.to_string()))
                && info.grant_id.as_ref().is_none_or(grant)
        };
        // The project is still there, and this is a snapshot or a clone of its disk.
        if matches!(&there, Ok(Some(dir)) if inode(dir).is_ok_and(|(_, ino)| is_it(ino, btime(dir))))
        {
            continue;
        }
        // Both together are enough on one disk, and only there `mv` keeps the folder as it is.
        let is_known = is_it(inode_here.1, born)
            && info.grant_id.is_some()
            && born.is_some()
            && disk_of(old.parent().unwrap_or(&old)) == Some(inode_here.0);
        // Otherwise only the history can say something, and only when the old place is empty.
        if !is_known && !matches!(there, Ok(None)) {
            continue;
        }
        let Ok(yard) = layout(&paths, project, id.clone(), false) else {
            continue;
        };
        // A yard without a copy has no work.
        if !is_known {
            asked += 1;
        }
        let copy = match is_known {
            true => copies(&yard)
                .ok()
                .and_then(|copies| copies.into_iter().next()),
            false if asked > MAX_ASKED => None,
            false => copy_from_here(&yard, project),
        };
        let Some(copy) = copy.map(|copy| copy.copy_dir) else {
            continue;
        };
        let old = old.parent().unwrap_or(&old).to_owned();
        found.entry((!is_known, old)).or_default().push((id, copy));
    }
    let text: Vec<_> = found
        .iter()
        .take(MAX_OLD_PLACES)
        .map(|((is_other, old), yards)| match is_other {
            false => moved_here(project, old, yards),
            true => maybe_moved_here(old, yards),
        })
        .collect();
    (!text.is_empty()).then(|| text.join("\n"))
}

/// The disk on which a folder would be that gets this place.
fn disk_of(place: &Path) -> Option<u64> {
    let above = place.ancestors().skip(1);
    let mut there = above.filter_map(|folder| fs::metadata(folder).ok());
    there.next().map(|folder| folder.dev())
}

/// The first copy in this yard that goes on from a commit of this project.
fn copy_from_here(yard: &YardLayout, project: &ProjectIdentity) -> Option<YardLayout> {
    let place = crate::safe_git::record_place(project).ok()?;
    copies(yard).ok()?.into_iter().find(|copy| {
        let base = read_copy_metadata(&copy.copy_meta_file).map(|note| note.base_commit);
        base.is_ok_and(|base| {
            let git = || {
                let commit = format!("{base}^{{commit}}");
                let git = crate::safe_git::SafeGit::owner(&place);
                git.args(["rev-parse", "-q", "--verify", &commit]).run()
            };
            crate::sync::is_commit_id(base.as_bytes())
                && git().is_ok_and(|there| there.status_code == 0)
        })
    })
}

fn listed(yards: &[(YardId, PathBuf)]) -> String {
    let names: Vec<_> = yards.iter().map(|(id, _)| id.to_string()).collect();
    match &names[..] {
        [one] => format!("The yard {one} was"),
        more => format!("The yards {} were", more.join(", ")),
    }
}

fn moved_here(project: &ProjectIdentity, old: &Path, yards: &[(YardId, PathBuf)]) -> String {
    let now = project.git_common_dir.parent();
    let now = now.unwrap_or(&project.worktree_root);
    let word = |path: &Path| crate::escape::shell_name(path.as_os_str().as_bytes());
    let is_free = |path: &Path| path.symlink_metadata().is_err();
    let first = match is_free(old) {
        true => "",
        false => "Something else is there now, so move that away first. ",
    };
    let folder = match old.parent() {
        Some(above) if is_free(above) => format!("  mkdir -p {}\n", word(above)),
        _ => String::new(),
    };
    format!(
        "{} made for this project at its old place {}, and can hold work that has not landed. Sandyard \
         knows a project by its place, so it uses nothing of that here. To get at that work, give the \
         project its old place back. {first}Then `{}` and `{}` work there as before:\n{folder}  mv -T {} {}",
        listed(yards),
        shown_path(old),
        // Not with `--project`, which can name the place that is empty after the `mv`.
        crate::printed::in_that_folder("sandyard diff"),
        crate::printed::in_that_folder("sandyard land"),
        word(now),
        word(old),
    )
}

fn maybe_moved_here(old: &Path, yards: &[(YardId, PathBuf)]) -> String {
    let copies: Vec<_> = yards
        .iter()
        .map(|(_, copy)| format!("\n  {}", shown_path(copy)))
        .collect();
    format!(
        "{} made for a project at {}, which is gone, and is based on a commit that this project has \
         too. If you have moved this project from there, for example to another disk, that yard can hold \
         work that has not landed. Sandyard does not use it here, because it knows a project by its place \
         and its Git folder. The agent's files are still there. Copy what you need by hand, and \
         run no Git in that folder:{}",
        listed(yards),
        shown_path(old),
        copies.concat()
    )
}

/// Runs `edit` in the opened folder of every yard of `project` (or only `explicit` when given),
/// including any actively locked `.tmp-NAME` staging yard of `project`, while holding the catalog
/// lock so no yard can be renamed or deleted mid-edit. Per-yard rule errors are recorded on each
/// [`MatchedYard`] so one damaged yard file never prevents updating and cutting the others.
pub(crate) fn edit_matching_yards(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    explicit: Option<&YardId>,
    seen: &std::collections::HashSet<YardId>,
    require_any: bool,
    mut edit: impl FnMut(&YardId, &File, &Path) -> SandyardResult<bool>,
) -> SandyardResult<Vec<MatchedYard>> {
    let mut run = || {
        let paths = resolved(paths)?;
        // A link in this place is no missing folder, also when it leads nowhere.
        let Some(root) = optional_anchor(&paths.yards_dir)? else {
            return if require_any {
                Err(missing_yard_refusal(&paths, project, explicit))
            } else {
                Ok(Vec::new())
            };
        };
        trusted(&paths.yards_dir)?;
        private(&root)?;
        let _lock = catalog(root.try_clone().map_err(error)?)?;

        let mut found = candidates(&root, &paths, project, None, explicit, false)?;
        for name in names(&root)? {
            let Some(raw_id) = name.strip_prefix(".tmp-") else {
                continue;
            };
            let Ok(id) = YardId::new(raw_id) else {
                continue;
            };
            if explicit.is_some_and(|want| want != &id) {
                continue;
            };
            if found.iter().any(|c| c.layout.yard_id == id) {
                continue;
            }
            let stage_path = paths.yards_dir.join(&name);
            let dir = match child(&root, Path::new(&name)) {
                Ok(d) => d,
                Err(_) if explicit.is_none() => continue,
                Err(e) => return Err(at(&stage_path)(error(e))),
            };
            if !dir_is_locked(&dir).unwrap_or(false) {
                continue;
            }
            let info = match identity(&dir) {
                Ok(i) => i,
                Err(_) if explicit.is_none() => continue,
                Err(e) => return Err(at(&stage_path)(e)),
            };
            if !info.is_for(project) {
                if explicit.is_some() {
                    return Err(refuse(format!(
                        "The yard {id} belongs to another project or another agent: {:?} ({}).",
                        info.project,
                        agent(info.preset)
                    ))
                    .with_hint(
                        "Run the command in that project, or choose another name with `--yard`.",
                    ));
                }
                continue;
            }
            found.push(Candidate {
                layout: layout(&paths, project, id, true)?,
                identity: info,
                dir,
                has_copy: false,
            });
        }

        found.sort_by(|a, b| a.layout.yard_id.as_str().cmp(b.layout.yard_id.as_str()));
        if found.is_empty() && require_any {
            return Err(missing_yard_refusal(&paths, project, explicit));
        }

        let mut out = Vec::new();
        for mut candidate in found {
            if seen.contains(&candidate.layout.yard_id) {
                continue;
            }
            // Whoever names this yard gets the refusal, and among others it is a yard with an error.
            if explicit.is_some() {
                candidate = candidate.unless_newer()?;
            }
            let active_dir = candidate
                .layout
                .staging_dir
                .clone()
                .unwrap_or_else(|| candidate.layout.yard_dir.clone());
            let changed_rules = private(&candidate.dir)
                .map_err(at(&active_dir))
                .and_then(|_| candidate.identity.is_known(&candidate.layout.yard_id))
                .and_then(|_| {
                    edit(
                        &candidate.layout.yard_id,
                        &candidate.dir,
                        &candidate.layout.yard_rules_file,
                    )
                });
            out.push(MatchedYard {
                yard_id: candidate.layout.yard_id,
                active_dir,
                yard_dir: candidate.layout.yard_dir,
                preset: candidate.identity.preset,
                changed_rules,
            });
        }
        Ok(out)
    };
    run().map_err(at(&paths.yards_dir))
}

/// Runs `edit` in the opened folder of every finalized or actively locked staging yard across all
/// projects (used by `sandyard deny --global SERVER` so per-yard `rules.toml` files cannot restore a
/// globally denied server on later starts).
pub(crate) fn edit_all_yards(
    paths: &SandyardPaths,
    seen: &std::collections::HashSet<YardId>,
    mut edit: impl FnMut(&YardId, &File, &Path) -> SandyardResult<bool>,
) -> SandyardResult<Vec<MatchedYard>> {
    let mut run = || {
        let paths = resolved(paths)?;
        let Some(root) = optional_anchor(&paths.yards_dir)? else {
            return Ok(Vec::new());
        };
        trusted(&paths.yards_dir)?;
        private(&root)?;
        let _lock = catalog(root.try_clone().map_err(error)?)?;

        let mut entries = Vec::new();
        for name in names(&root)? {
            if let Some(raw_id) = name.strip_prefix(".tmp-") {
                let Ok(id) = YardId::new(raw_id) else {
                    continue;
                };
                if seen.contains(&id) {
                    continue;
                }
                let Ok(dir) = child(&root, Path::new(&name)) else {
                    continue;
                };
                if !dir_is_locked(&dir).unwrap_or(false) {
                    continue;
                }
                let info = identity(&dir).ok();
                let is_known = info.as_ref().map_or(Ok(()), |info| info.is_known(&id));
                let preset = info.and_then(|i| i.preset);
                let active_dir = paths.yards_dir.join(&name);
                let yard_dir = paths.yard_dir(&id);
                entries.push((id, active_dir, yard_dir, preset, dir, is_known));
            } else if let Ok(id) = YardId::new(&name) {
                if seen.contains(&id) {
                    continue;
                }
                let Ok(dir) = child(&root, Path::new(&name)) else {
                    continue;
                };
                let Ok(info) = identity(&dir) else {
                    continue;
                };
                let yard_dir = paths.yard_dir(&id);
                let is_known = info.is_known(&id);
                entries.push((id, yard_dir.clone(), yard_dir, info.preset, dir, is_known));
            }
        }
        entries.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));

        let mut out = Vec::with_capacity(entries.len());
        for (yard_id, active_dir, yard_dir, preset, dir, is_known) in entries {
            if out.iter().any(|m: &MatchedYard| m.yard_id == yard_id) {
                continue;
            }
            let rules_file = active_dir.join("rules.toml");
            let changed_rules = private(&dir)
                .map_err(at(&active_dir))
                .and(is_known)
                .and_then(|_| edit(&yard_id, &dir, &rules_file));
            out.push(MatchedYard {
                yard_id,
                active_dir,
                yard_dir,
                preset,
                changed_rules,
            });
        }
        Ok(out)
    };
    run().map_err(at(&paths.yards_dir))
}

/// Runs a short edit in the opened folder of an existing yard, also while the yard runs.
/// Publication and deletion take the same lock, so the name cannot change during the edit.
pub fn edit_existing_yard<T>(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    explicit: Option<&YardId>,
    edit: impl FnOnce(&File, &YardLayout) -> SandyardResult<T>,
) -> SandyardResult<T> {
    edit_found(paths, project, explicit, Candidate::unless_newer, edit)
}

/// The same for `delete`, which holds the lock already and has decided whether it may take this yard.
pub(crate) fn edit_yard_to_delete<T>(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    explicit: Option<&YardId>,
    edit: impl FnOnce(&File, &YardLayout) -> SandyardResult<T>,
) -> SandyardResult<T> {
    edit_found(paths, project, explicit, Ok, edit)
}

fn edit_found<T>(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    explicit: Option<&YardId>,
    check: fn(Candidate) -> SandyardResult<Candidate>,
    edit: impl FnOnce(&File, &YardLayout) -> SandyardResult<T>,
) -> SandyardResult<T> {
    let run = || {
        // This lookup only gives the owner a clear answer when there is no yard.
        find(paths, project, None, explicit)?;
        let root = trusted(&paths.yards_dir)?;
        let _lock = catalog(anchor(&root)?)?;
        let found = check(find(paths, project, None, explicit)?)?;
        edit(&found.dir, &found.layout)
    };
    run().map_err(at(&paths.yards_dir))
}

pub fn finalize_staging_yard(layout: &YardLayout) -> SandyardResult<YardLayout> {
    publish(layout).map_err(at(&layout.yard_dir))
}

/// From here on, the command may have run in this first copy. So after a sudden end the cleanup gives
/// it its final name, and deletes nothing.
pub(crate) const ENTERED: &str = "entered";

/// Called just before the command can start for the first time in a new yard.
pub(crate) fn mark_entered(yard: &Path) -> SandyardResult<()> {
    let mark = || {
        let dir = anchor(yard)?;
        create(&pinned(&dir).join(ENTERED))?
            .sync_all()
            .map_err(error)?;
        File::open(pinned(&dir))
            .and_then(|dir| dir.sync_all())
            .map_err(error)
    };
    mark().map_err(at(yard))
}

/// Called when the command certainly did not run, or when the yard has its final name. A yard that
/// still has this mark is one more that is never removed without asking.
pub(crate) fn unmark_entered(yard: &File) -> SandyardResult<()> {
    match fs::remove_file(pinned(yard).join(ENTERED)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(error(e)),
        _ => Ok(()),
    }
}

fn publish(layout: &YardLayout) -> SandyardResult<YardLayout> {
    let Some(stage) = &layout.staging_dir else {
        return Ok(layout.clone());
    };
    let parent = layout
        .yard_dir
        .parent()
        .ok_or_else(|| refuse("missing yard parent"))?;
    let root = catalog(anchor(parent)?)?;
    let src = format!(".tmp-{}", layout.yard_id);
    if stage != &parent.join(&src) || layout.yard_dir != parent.join(layout.yard_id.as_str()) {
        return Err(refuse("invalid staging path"));
    }
    let dir = child(&root, Path::new(&src)).map_err(error)?;
    private(&dir)?;
    rename_first(&root, &src, layout.yard_id.as_str())?;
    let mut result = layout.clone();
    result.staging_dir = None;
    for path in [
        &mut result.yard_home,
        &mut result.yard_rules_file,
        &mut result.copy_dir,
        &mut result.copy_meta_file,
    ] {
        *path = result.yard_dir.join(path.file_name().unwrap());
    }
    Ok(result)
}

/// The caller holds the lock of all yards.
fn rename_first(root: &File, from: &str, to: &str) -> SandyardResult<()> {
    let old = std::ffi::CString::new(from).map_err(refuse)?;
    let new = std::ffi::CString::new(to).map_err(refuse)?;
    use std::os::fd::AsRawFd;
    let fd = root.as_raw_fd();
    // SAFETY: fd remains live and both validated components are NUL terminated.
    if unsafe { libc::renameat2(fd, old.as_ptr(), fd, new.as_ptr(), libc::RENAME_NOREPLACE) } != 0 {
        return Err(error(io::Error::last_os_error()));
    }
    Ok(())
}

/// Whether a run holds this yard or first copy. The catalog lock keeps a start away meanwhile,
/// which would otherwise see a busy yard and make a new one.
pub(crate) fn in_use(yards: &File, name: &str) -> SandyardResult<bool> {
    let _catalog = catalog(yards.try_clone().map_err(error)?)?;
    let Some(dir) = optional(yards, name)? else {
        return Ok(false);
    };
    dir_is_locked(&dir)
}

// The directory flock survives unlinking .lock during the walk. Only the
// initial inspection needs serialization with mkdir and publication.
///
/// A first copy in which the command may have run is not collected. It gets its final name instead.
pub(crate) fn collect(
    root: &File,
    path: &Path,
    remove: impl FnOnce(&File, &Path) -> SandyardResult<()>,
) -> SandyardResult<bool> {
    let catalog = catalog(root.try_clone().map_err(error)?)?;
    let name = Path::new(path.file_name().unwrap());
    let dir = match child(root, name) {
        Ok(dir) => dir,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(error(e)),
    };
    private(&dir)?;
    let guard = File::open(pinned(&dir)).map_err(error)?;
    guard.try_lock().map_err(|e| match e {
        TryLockError::WouldBlock => busy(),
        TryLockError::Error(e) => error(e),
    })?;
    // Another collector can finish between our open and try_lock.
    if dir.metadata().map_err(error)?.nlink() == 0 {
        return Ok(false);
    }
    let _lock = if optional(&dir, ".lock")?.is_some() {
        Some(take(&dir, path, false)?)
    } else {
        None
    };
    if optional(&dir, ENTERED)?.is_some()
        && let Some(id) = name.to_str().and_then(|name| name.strip_prefix(".tmp-"))
    {
        rename_first(root, &format!(".tmp-{id}"), id)?;
        // It is an ordinary yard now. A mark that stays does no harm there.
        let _ = unmark_entered(&dir);
        return Ok(false);
    }
    drop(catalog);
    remove(root, name)?;
    Ok(true)
}

/// Deletes a yard that has its temporary name. The repository for its review goes first: after a
/// sudden end, only this name still leads to it. An error there does not keep the sign-in.
pub(crate) fn remove_rest(paths: &SandyardPaths, root: &File, id: &YardId) -> SandyardResult<()> {
    with_review(paths, root, id, remove_child)
}

/// Whether [`remove_rest`] would work. This changes nothing.
pub(crate) fn check_rest(paths: &SandyardPaths, root: &File, id: &YardId) -> SandyardResult<()> {
    with_review(paths, root, id, check_removal)
}

fn with_review(
    paths: &SandyardPaths,
    root: &File,
    id: &YardId,
    remove: fn(&File, &Path) -> SandyardResult<()>,
) -> SandyardResult<()> {
    let review = paths.review_repo_dir(id);
    // With a yard of this name, the review is its own.
    let is_free =
        child(root, Path::new(id.as_str())).is_err_and(|e| e.kind() == io::ErrorKind::NotFound);
    let first = match is_free && review.symlink_metadata().is_ok() {
        true => anchor(&paths.reviews_dir)
            .and_then(|reviews| remove(&reviews, Path::new(id.as_str())))
            .map_err(|mut e| {
                e.message = format!("the repository for its review, {review:?}: {}", e.message);
                e
            }),
        false => Ok(()),
    };
    remove(root, Path::new(&format!(".tmp-{id}")))?;
    first
}

/// Deletes one rest by its name, unless another command uses it. Returns whether it was there.
pub(crate) fn collect_rest(
    paths: &SandyardPaths,
    root: &File,
    id: &YardId,
) -> SandyardResult<bool> {
    let path = paths.yards_dir.join(format!(".tmp-{id}"));
    collect(root, &path, |dir, _| remove_rest(paths, dir, id))
}

/// Gives a first copy its final name if the command may have run in it. Returns whether this is one.
pub(crate) fn name_entered(
    paths: &SandyardPaths,
    root: &File,
    id: &YardId,
) -> SandyardResult<bool> {
    let name = format!(".tmp-{id}");
    let Some(dir) = optional(root, &name)? else {
        return Ok(false);
    };
    if optional(&dir, ENTERED)?.is_none() {
        return Ok(false);
    }
    collect(root, &paths.yards_dir.join(name), |_, _| {
        Err(refuse("The yard changed. Nothing was deleted."))
    })?;
    Ok(true)
}

/// Best effort. Report failures to the owner without making startup depend on cleanup.
pub fn cleanup_abandoned_temp_dirs(paths: &SandyardPaths) -> SandyardResult<usize> {
    let cleanup = || {
        let paths = resolved(paths)?;
        if !paths.yards_dir.try_exists().map_err(error)? {
            return Ok(0);
        }
        let root = anchor(&paths.yards_dir)?;
        private(&root)?;
        let mut count = 0;
        let mut errors = Vec::new();
        for name in names(&root)? {
            let Some(id) = name.strip_prefix(".tmp-") else {
                continue;
            };
            let path = paths.yards_dir.join(&name);
            match YardId::new(id).and_then(|id| collect_rest(&paths, &root, &id)) {
                Ok(removed) => count += usize::from(removed),
                Err(e) if e.kind == RefusalKind::YardBusy => continue,
                Err(e) if path.symlink_metadata().is_ok() => errors.push(format!(
                    "The rest of an earlier yard is still there. A sign-in can still be in it. \
                     {path:?}: {}",
                    e.message
                )),
                Err(e) => errors.push(format!("The rest {path:?} is gone, but not {}", e.message)),
            }
        }
        if errors.is_empty() {
            Ok(count)
        } else {
            Err(refuse(errors.join("\n")))
        }
    };
    cleanup().map_err(at(&paths.yards_dir))
}

fn metadata_location(path: &Path) -> SandyardResult<(File, &Path)> {
    let dir = anchor(
        path.parent()
            .ok_or_else(|| refuse("missing metadata parent"))?,
    )?;
    private(&dir)?;
    Ok((
        dir,
        Path::new(
            path.file_name()
                .ok_or_else(|| refuse("missing metadata name"))?,
        ),
    ))
}

pub fn read_copy_metadata(path: &Path) -> SandyardResult<CopyMetadata> {
    read_private(path)
}

fn read_private<T: serde::de::DeserializeOwned>(path: &Path) -> SandyardResult<T> {
    let (dir, name) = metadata_location(path).map_err(at(path))?;
    let f = child(&dir, name).map_err(error).map_err(at(path))?;
    regular(&f).map_err(at(path))?;
    serde_json::from_reader(io::BufReader::new(
        File::open(pinned(&f)).map_err(error).map_err(at(path))?,
    ))
    .map_err(refuse)
    .map_err(at(path))
}

pub fn write_copy_metadata(path: &Path, meta: &CopyMetadata) -> SandyardResult<()> {
    let (dir, name) = metadata_location(path).map_err(at(path))?;
    let bytes = serde_json::to_vec(meta).map_err(refuse).map_err(at(path))?;
    replace(&dir, name, |f| f.write_all(&bytes)).map_err(at(path))
}

/// Writes the note of each copy of this yard anew that is still in the form of 0.4, so that 0.4 refuses
/// the yard from now on, see [`USED_BY_NEWER`]. Whoever changes a yard calls this before anything is
/// there that 0.4 does not know, and never somebody who only looks. The caller holds its lock.
///
/// A note that cannot be read stays as it is. 0.4 cannot read it either.
pub(crate) fn mark_used(layout: &YardLayout) -> SandyardResult<()> {
    let mut all = copies(layout)?;
    // `ls` names the worktree whose note is the newest.
    all.sort_by_key(|copy| copy.copy_dir.file_name() == layout.copy_dir.file_name());
    for copy in all {
        let file = &copy.copy_meta_file;
        let Ok(raw) = read_private::<serde_json::Value>(file) else {
            continue;
        };
        if raw["has_submodules"].is_boolean()
            && let Ok(note) = read_copy_metadata(file)
        {
            write_copy_metadata(file, &note)?;
        }
    }
    Ok(())
}

/// Writes a note as 0.4 does, for the tests of [`mark_used`]. Returns whether it had the sentence.
#[cfg(test)]
pub(crate) fn unmark(file: &Path) -> bool {
    let mut note: serde_json::Value = serde_json::from_slice(&fs::read(file).unwrap()).unwrap();
    let was_marked = note["has_submodules"] == crate::types::USED_BY_NEWER;
    if let Some(value) = note.as_object_mut().unwrap().remove("submodules") {
        note["has_submodules"] = value;
    }
    fs::write(file, note.to_string()).unwrap();
    was_marked
}

fn replace(
    dir: &File,
    name: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> SandyardResult<()> {
    let dest = pinned(dir).join(name);
    // The lock of the yard allows one writer. The same name each time, so that at most one such file
    // stays after a sudden end, and only until the next time.
    let tmp = pinned(dir).join(format!(".{}.new", name.display()));
    match fs::remove_file(&tmp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(error(e)),
        _ => (),
    }
    let mut f = create(&tmp)?;
    if let Err(e) = write(&mut f)
        .and_then(|_| f.sync_all())
        .and_then(|_| fs::rename(&tmp, dest))
    {
        fs::remove_file(tmp).map_err(error)?;
        return Err(error(e));
    }
    // What the caller does next can be on another disk, so the order of one disk is not enough.
    File::open(pinned(dir))
        .and_then(|dir| dir.sync_all())
        .map_err(error)
}

// ------------------------------------------------------------------ who a yard is

/// The private record of one yard instance, beside `identity` in the yard root. Nothing mounts the
/// yard root into a yard, and no copy holds it. Only the holder of the yard lock writes it, and
/// always by atomic replacement.
pub const RECORD: &str = "instance";
/// What an interrupted replacement of the record leaves behind (see [`replace_record`]).
pub(crate) const RECORD_NEW: &str = ".instance.new";
const RECORD_VERSION: u32 = 1;
const MAX_RECORD_BYTES: u64 = 65_536;

/// The `.lock` file that a record belongs to. A yard that replaced another under the same name has
/// another lock file, and so another identity.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LockIdentity {
    ino: u64,
    birth: Option<(i64, u32)>,
}

impl LockIdentity {
    fn of(lock: &File) -> SandyardResult<Self> {
        Ok(Self {
            ino: regular(lock)?.ino(),
            birth: btime(lock),
        })
    }
}

/// The last run of a yard whose end its supervisor recorded under the yard lock.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stop {
    pub run: RunId,
    pub ended_unix_ms: u64,
    /// A later start can change the lock even when the disk cannot create a record.
    lock_changed: Option<(i64, i64)>,
}

impl Stop {
    pub fn ended(&self) -> Timestamp {
        Timestamp::from_unix_ms(self.ended_unix_ms)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    version: u32,
    /// Random at reservation. Stays the same across runs.
    pub instance: String,
    project_id: String,
    lock: LockIdentity,
    /// The instance was derived from an older yard at its first run with a record.
    pub derived: bool,
    /// The copies that Sandyard made in this yard, for every worktree, including those that a yard
    /// from before the record had with a matching note at its first run with a record.
    pub copies: BTreeSet<String>,
    /// Which copy a supervisor might have finished just before it died.
    pending_copy: Option<String>,
    /// A run that may have started its command and whose end is not recorded.
    pub running: Option<RunId>,
    /// The start of the current run, or of the last stop when there is no current run.
    started_unix_ms: Option<u64>,
    pub stopped: Option<Stop>,
}

impl Record {
    fn plausible_stop(&self, end: u64) -> bool {
        // Timestamp::now maps times before the epoch to zero. Compare the kernel's
        // creation time at the same millisecond precision as the run times.
        self.started_unix_ms
            .is_some_and(|start| start != 0 && start <= end)
            && self.lock.birth.is_none_or(|(seconds, nanos)| {
                i128::from(seconds) * 1000 + i128::from(nanos / 1_000_000) <= i128::from(end)
            })
    }
}

/// What a yard says about itself, read without writing anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct History {
    pub instance: String,
    /// `None` for a yard from before the record: then `instance` is derived from its folder and
    /// lock file and nothing else is known.
    pub record: Option<Record>,
    /// Why its stop history cannot be relied on. Such a yard is never eligible for removal.
    pub uncertain: Option<&'static str>,
    /// A run may have come that the record does not name, because it could not be written then, for
    /// example on a full disk. Only a run writes into `.lock`.
    pub may_lack_a_run: bool,
}

impl History {
    /// The run that systemd must have ended, whatever `.lock` says now.
    pub fn last_run(&self) -> Option<&RunId> {
        let record = self.record.as_ref()?;
        let stopped = record.stopped.as_ref().map(|stop| &stop.run);
        record.running.as_ref().or(stopped)
    }
}

fn held(lock: &YardLock) -> SandyardResult<File> {
    Ok(File::from(
        lock.as_fd().try_clone_to_owned().map_err(error)?,
    ))
}

fn new_instance() -> SandyardResult<String> {
    let mut bytes = [0u8; 16];
    File::open("/dev/urandom")
        .and_then(|mut random| random.read_exact(&mut bytes))
        .map_err(error)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn is_instance(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_copy_name(name: &str) -> bool {
    name.strip_prefix("copy-")
        .is_some_and(|key| !key.contains('.') && YardId::new(key).is_ok())
}

/// For a yard from before the record: its folder and lock file with their creation times. Only
/// reading, so that a preview changes nothing. Without creation times a reused inode looks alike.
fn derived_instance(project_id: &str, dir: &File, lock: &LockIdentity) -> SandyardResult<String> {
    let folder = format!("{}:{:?}", dir.metadata().map_err(error)?.ino(), btime(dir));
    let lock = format!("{}:{:?}", lock.ino, lock.birth);
    let mut hash = Sha256::new();
    for part in ["sandyard-yard-1", project_id, &folder, &lock] {
        hash.update((part.len() as u64).to_le_bytes());
        hash.update(part.as_bytes());
    }
    Ok(format!("{:x}", hash.finalize())[..32].to_owned())
}

fn read_record(dir: &File) -> SandyardResult<Option<Record>> {
    let Some(f) = optional(dir, RECORD)? else {
        return Ok(None);
    };
    regular(&f)?;
    let mut bytes = Vec::new();
    File::open(pinned(&f))
        .and_then(|f| f.take(MAX_RECORD_BYTES + 1).read_to_end(&mut bytes))
        .map_err(error)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(refuse("The record of the yard is too large."));
    }
    let record: Record = serde_json::from_slice(&bytes).map_err(refuse)?;
    if record.version != RECORD_VERSION {
        return Err(refuse(format!(
            "The record of the yard has the unknown version {}.",
            record.version
        )));
    }
    if !is_instance(&record.instance)
        || !record
            .copies
            .iter()
            .chain(&record.pending_copy)
            .all(|name| is_copy_name(name))
    {
        return Err(refuse("The record of the yard is not valid."));
    }
    Ok(Some(record))
}

/// A record counts only for the yard that it was made for.
fn bound(record: &Record, dir: &File, lock: &LockIdentity) -> SandyardResult<()> {
    if record.lock != *lock {
        return Err(refuse(
            "The record of the yard belongs to another lock file.",
        ));
    }
    if record.project_id != identity(dir)?.project_id {
        return Err(refuse("The record of the yard belongs to another project."));
    }
    Ok(())
}

fn lock_of(dir: &File) -> SandyardResult<LockIdentity> {
    LockIdentity::of(&child(dir, Path::new(".lock")).map_err(error)?)
}

/// Whether the record of a yard, if it has one, is valid and belongs to it. A yard from before the
/// record passes.
pub(crate) fn check_record(yard: &File) -> SandyardResult<()> {
    match read_record(yard)? {
        Some(record) => bound(&record, yard, &lock_of(yard)?),
        None => Ok(()),
    }
}

fn empty_lock_stamp(file: &File) -> SandyardResult<Option<(i64, i64)>> {
    let m = regular(file)?;
    Ok((m.len() == 0).then_some((m.ctime(), m.ctime_nsec())))
}

/// The identity and the last stop of a yard. Writes nothing, takes no lock and repairs nothing.
pub fn history(yard: &File) -> SandyardResult<History> {
    let file = child(yard, Path::new(".lock")).map_err(error)?;
    history_with(yard, &file, LockIdentity::of(&file)?, btime(yard).is_some())
}

fn history_with(
    yard: &File,
    file: &File,
    lock: LockIdentity,
    folder_birth: bool,
) -> SandyardResult<History> {
    let Some(record) = read_record(yard)? else {
        let project_id = identity(yard)?.project_id;
        let uncertain = match lock.birth.is_some() && folder_birth {
            true => "It is from before Sandyard recorded its runs.",
            false => {
                "It is from before Sandyard recorded its runs, and its disk keeps no creation times."
            }
        };
        return Ok(History {
            instance: derived_instance(&project_id, yard, &lock)?,
            record: None,
            uncertain: Some(uncertain),
            may_lack_a_run: false,
        });
    };
    bound(&record, yard, &lock)?;
    let is_interrupted = optional(yard, RECORD_NEW)?.is_some();
    let lock_changed = match &record.stopped {
        Some(stop) if record.running.is_none() => {
            stop.lock_changed.is_none() || stop.lock_changed != empty_lock_stamp(file)?
        }
        _ => false,
    };
    let uncertain = if is_interrupted {
        Some("A change of its record was interrupted.")
    } else if lock.birth.is_none() || !folder_birth {
        Some("Its disk keeps no creation time for the yard or its lock.")
    } else if record.running.is_some() {
        Some("A run began in it and its end is not recorded.")
    } else {
        match &record.stopped {
            None => Some("No run has ended in it yet."),
            Some(stop) if !record.plausible_stop(stop.ended_unix_ms) => {
                Some("The time of its last stop cannot be verified.")
            }
            Some(_) if lock_changed => Some("The yard lock changed after its last stop."),
            Some(_) => None,
        }
    };
    Ok(History {
        instance: record.instance.clone(),
        record: Some(record),
        uncertain,
        may_lack_a_run: is_interrupted || lock_changed,
    })
}

fn write_record(dir: &File, record: &Record) -> SandyardResult<()> {
    let bytes = serde_json::to_vec(record).map_err(refuse)?;
    replace_record(dir, |f| f.write_all(&bytes))
}

fn replace_record(
    dir: &File,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> SandyardResult<()> {
    // Unlike copy metadata, the scratch file is evidence. Keep it on errors, even
    // ENOSPC. On retry the old marker stays until the new record is durable.
    let root = pinned(dir);
    let marker = root.join(RECORD_NEW);
    let retry = optional(dir, RECORD_NEW)?.is_some();
    let tmp = if retry {
        let path = root.join(".instance.retry");
        match fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(error(e)),
            _ => (),
        }
        path
    } else {
        marker.clone()
    };
    let mut file = create(&tmp)?;
    write(&mut file).map_err(error)?;
    file.sync_all().map_err(error)?;
    fs::rename(tmp, root.join(RECORD)).map_err(error)?;
    File::open(root)
        .and_then(|dir| dir.sync_all())
        .map_err(error)?;
    if retry {
        fs::remove_file(marker).map_err(error)?;
    }
    Ok(())
}

/// The first run of a yard from before the record keeps the derived instance, and takes as its
/// copies only those whose folder and note are both there.
fn upgraded(dir: &File, yard: &Path, lock: LockIdentity) -> SandyardResult<Record> {
    let project_id = identity(dir)?.project_id;
    let all = names(dir)?;
    let mut copies = BTreeSet::new();
    for name in all.iter().filter(|name| is_copy_name(name)) {
        let note = format!("{name}.json");
        let is_dir = child(dir, Path::new(name)).and_then(|f| f.metadata());
        if is_dir.is_ok_and(|m| m.is_dir())
            && all.contains(&note)
            && read_copy_metadata(&yard.join(&note)).is_ok()
        {
            copies.insert(name.clone());
        }
    }
    Ok(Record {
        version: RECORD_VERSION,
        instance: derived_instance(&project_id, dir, &lock)?,
        project_id,
        lock,
        derived: true,
        copies,
        pending_copy: None,
        running: None,
        started_unix_ms: None,
        stopped: None,
    })
}

/// Read, change and replace the record, while `lock` is held on this very yard. Without a record,
/// only `upgrade` makes one.
fn update_record(
    yard: &Path,
    lock: &YardLock,
    upgrade: bool,
    change: impl FnOnce(&File, &mut Record) -> SandyardResult<bool>,
) -> SandyardResult<()> {
    let work = || {
        let dir = anchor(yard)?;
        private(&dir)?;
        let held = held(lock)?;
        let there = child(&dir, Path::new(".lock")).map_err(error)?;
        if inode(&there)? != inode(&held)? {
            return Err(refuse("wrong lock descriptor"));
        }
        let lock = LockIdentity::of(&held)?;
        // A record is evidence for removal, never a condition for starting. Leave an
        // unreadable or misplaced record untouched so retention still refuses it.
        let mut record = match read_record(&dir) {
            Ok(Some(record)) if bound(&record, &dir, &lock).is_ok() => record,
            Ok(None) if upgrade => upgraded(&dir, yard, lock)?,
            _ => return Ok(()),
        };
        // Only a new start can supersede an interrupted change. A copy note or
        // stop by itself must not remove its marker.
        if !upgrade && optional(&dir, RECORD_NEW)?.is_some() {
            return Ok(());
        }
        if change(&dir, &mut record)? {
            write_record(&dir, &record)?;
        }
        Ok(())
    };
    work().map_err(at(yard))
}

/// Before publishing the run name or touching any copies. A yard from before the record gets one here.
pub(crate) fn begin_run(
    yard: &Path,
    lock: &YardLock,
    run: &RunId,
    project: &ProjectIdentity,
) -> SandyardResult<()> {
    begin_run_at(yard, lock, run, project, Timestamp::now().unix_ms())
}

fn begin_run_at(
    yard: &Path,
    lock: &YardLock,
    run: &RunId,
    project: &ProjectIdentity,
    now: u64,
) -> SandyardResult<()> {
    update_record(yard, lock, true, |dir, record| {
        // The next start may come from a different worktree. Recover only the copy
        // we were preparing, with both its directory and its matching private note.
        if let Some(name) = record.pending_copy.take()
            && let Ok(folder) = child(dir, Path::new(&name))
            && private(&folder).is_ok()
            && let Ok(note) = read_copy_metadata(&yard.join(format!("{name}.json")))
            && note.place.common_dir == project.git_common_dir
            && name == format!("copy-{}", digest(&note.place.worktree))
        {
            record.copies.insert(name);
        }
        let copy = format!("copy-{}", project.worktree_id);
        record.pending_copy = (!record.copies.contains(&copy)).then_some(copy);
        record.running = Some(run.clone());
        record.started_unix_ms = Some(now);
        Ok(true)
    })
}

/// After creating or updating a copy. A known copy costs no record write.
pub(crate) fn note_copy(yard: &Path, lock: &YardLock, copy: &str) -> SandyardResult<()> {
    update_record(yard, lock, false, |_, record| {
        if record.running.is_none() || !record.copies.insert(copy.to_owned()) {
            return Ok(false);
        }
        record.pending_copy = None;
        Ok(true)
    })
}

/// At the end of the run that [`begin_run`] recorded, after `.lock` loses its name.
pub(crate) fn end_run(yard: &Path, lock: &YardLock, run: &RunId) -> SandyardResult<()> {
    end_run_at(yard, lock, run, Timestamp::now().unix_ms())
}

fn end_run_at(yard: &Path, lock: &YardLock, run: &RunId, now: u64) -> SandyardResult<()> {
    update_record(yard, lock, false, |_, record| {
        if record.running.as_ref() != Some(run) {
            return Err(refuse("The record of the yard names another run."));
        }
        // Keep both the unmatched start and the previous stop on a bad clock.
        if !record.plausible_stop(now)
            || record
                .stopped
                .as_ref()
                .is_some_and(|stop| now < stop.ended_unix_ms)
        {
            return Err(refuse("The time of this stop cannot be verified."));
        }
        record.running = None;
        record.stopped = Some(Stop {
            run: run.clone(),
            ended_unix_ms: now,
            lock_changed: empty_lock_stamp(&held(lock)?)?,
        });
        Ok(true)
    })
}

// A concurrent fork can retain a flock until exec, even on close-on-exec files.
// Never wait for the admission lock while holding this, nor for a process that does: its holder
// asks for this guard in `manager`.
#[cfg(test)]
pub(crate) static FORK_GUARD: std::sync::RwLock<()> = std::sync::RwLock::new(());

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn soon(what: &str, mut question: impl FnMut() -> bool) {
        let end = Instant::now() + std::time::Duration::from_secs(5);
        while !question() {
            assert!(Instant::now() < end, "{what}");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// Lets go of a yard at once. Closing the file is not enough: a program that another test starts at
    /// this moment has a copy of it until it runs, and the yard stays locked as long.
    pub(crate) fn release(lock: YardLock) {
        File::from(lock.into_fd()).unlock().unwrap();
    }

    /// A yard with its final name that somebody has, as a start does.
    pub(crate) fn held_yard(folder: &Path) -> (SandyardPaths, YardLayout, YardLock) {
        let root = folder.canonicalize().unwrap();
        let paths = SandyardPaths::with_base(&root);
        let project = ProjectIdentity {
            project_id: "project".into(),
            grant_id: String::new(),
            project_name: "test".into(),
            git_common_dir: root.join("project/.git"),
            worktree_root: root.join("project"),
            worktree_id: "tree".into(),
            invoked_in_subdir: None,
        };
        let (stage, lock) = acquire_yard(&paths, &project, None, None).unwrap();
        ensure_private_dir(&paths.runtime_dir).unwrap();
        (paths, finalize_staging_yard(&stage).unwrap(), lock)
    }

    /// Asks while a run closes its door at this socket: it answers this one request as the
    /// supervisor does then.
    pub(crate) fn with_closing_door<T>(socket: &Path, ask: impl FnOnce() -> T) -> T {
        let door = std::os::unix::net::UnixListener::bind(socket).unwrap();
        fs::set_permissions(socket, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        let answer = std::thread::spawn(move || {
            let (stream, _) = door.accept().unwrap();
            let refusal = Refusal::new(RefusalKind::YardStopped, "The yard is no longer running.");
            // The request is read first, because the end of a connection with unread bytes takes
            // the answer with it.
            let mut head = [0; 1024];
            assert_ne!((&stream).read(&mut head).unwrap(), 0);
            crate::terminal::write_refusal_best_effort(&stream.into(), refusal);
        });
        let said = ask();
        answer.join().unwrap();
        fs::remove_file(socket).unwrap();
        said
    }

    pub(crate) fn private_file(path: &Path) {
        create(path).unwrap();
    }

    /// A number with `-dev` counts as the version that it becomes.
    #[test]
    fn known_is_the_version_of_this_program() {
        let number = |text: &str| text.parse::<u32>().unwrap();
        let major = number(env!("CARGO_PKG_VERSION_MAJOR"));
        assert_eq!(
            KNOWN,
            major * 1000 + number(env!("CARGO_PKG_VERSION_MINOR"))
        );
    }

    /// A disk that takes capital and small letters for the same gives one folder two places, and only
    /// its number says that it is one. Here every folder has another place than the yards.
    #[test]
    fn the_number_of_the_folder_shows_the_yards_too() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let yards = base.join("yards");
        fs::create_dir(&yards).unwrap();
        fs::create_dir(base.join("beside")).unwrap();
        let ask = |place: &str| {
            let is_first = std::cell::Cell::new(true);
            way_into_by(&base.join(place), &yards, |_| {
                let name = if is_first.replace(false) {
                    "yards"
                } else {
                    "beside"
                };
                Position::of_place(&base.join(name))
            })
            .unwrap()
        };
        assert_eq!(ask("yards/yard-1/home"), Some(yards.clone()));
        assert_eq!(ask("yards"), Some(yards.clone()));
        assert_eq!(ask("beside/home"), None);
    }

    #[test]
    fn two_questions_whether_a_yard_is_in_use_do_not_see_each_other() {
        let _guard = FORK_GUARD.write().unwrap();
        let folder = tempfile::tempdir().unwrap();
        let yard = folder.path().canonicalize().unwrap().join("yard");
        ensure_private_dir(&yard).unwrap();
        release(try_lock_yard(&yard).unwrap());

        // Two questions at once.
        let other = File::open(yard.join(".lock")).unwrap();
        other.try_lock_shared().unwrap();
        assert!(!is_in_use(&yard).unwrap());
        other.unlock().unwrap();
        // Many of them.
        let many = || (0..500).filter(|_| is_in_use(&yard).unwrap()).count();
        std::thread::scope(|all| {
            let asking = [all.spawn(many), all.spawn(many)];
            assert_eq!(asking.map(|one| one.join().unwrap()), [0, 0]);
        });

        // Somebody who has the yard is seen. A program of another test can have a copy of the last
        // question for a moment.
        let mut held = None;
        soon("the yard can be taken", || {
            held = try_lock_yard(&yard).ok();
            held.is_some()
        });
        let held = held.unwrap();
        assert!(is_in_use(&yard).unwrap());
        // As such a program has it.
        let copy = held.as_fd().try_clone_to_owned().unwrap();
        release(held);
        assert!(!is_in_use(&yard).unwrap());
        drop(copy);
        // Just deleted.
        assert!(!is_in_use(&yard.join("gone")).unwrap());
    }

    #[test]
    fn a_first_copy_that_the_command_has_entered_gets_its_name_instead() {
        let _guard = FORK_GUARD.write().unwrap();
        let folder = tempfile::tempdir().unwrap();
        let root = folder.path().canonicalize().unwrap();
        let paths = SandyardPaths::with_base(&root);
        let project = ProjectIdentity {
            project_id: "project".into(),
            grant_id: String::new(),
            project_name: "test".into(),
            git_common_dir: root.join("project/.git"),
            worktree_root: root.join("project"),
            worktree_id: "tree".into(),
            invoked_in_subdir: None,
        };
        let there = || names(&anchor(&paths.yards_dir).unwrap()).unwrap();
        let first = |mark: bool| {
            let (layout, lock) = acquire_fresh_yard(&paths, &project, None).unwrap();
            let stage = layout.staging_dir.unwrap();
            fs::write(stage.join("home/work"), "agent").unwrap();
            if mark {
                mark_entered(&stage).unwrap();
            }
            // A run that lives keeps it, with the mark or without.
            assert_eq!(cleanup_abandoned_temp_dirs(&paths).unwrap(), 0);
            assert!(stage.exists());
            drop(lock);
            layout.yard_id.to_string()
        };
        first(false);
        soon("the first copy is collected", || {
            cleanup_abandoned_temp_dirs(&paths).unwrap() == 1
        });
        assert_eq!(there(), [""; 0], "the control");

        assert_eq!(first(true), "yard-1");
        let yard = paths.yards_dir.join("yard-1");
        soon("the yard has its name", || {
            assert_eq!(cleanup_abandoned_temp_dirs(&paths).unwrap(), 0);
            yard.exists()
        });
        assert_eq!(fs::read(yard.join("home/work")).unwrap(), b"agent");
        assert!(!yard.join(ENTERED).exists());

        // This yard is free, and an ordinary start takes it. A fresh one never does.
        let id = YardId::new("yard-1").unwrap();
        soon("the yard is free", || {
            let mut free = false;
            if let Ok((layout, _lock)) = acquire_yard(&paths, &project, None, Some(&id)) {
                free = layout.staging_dir.is_none();
            }
            free
        });
        assert_eq!(first(false), "yard-2");
        let (layout, _lock) = acquire_yard(&paths, &project, None, None).unwrap();
        assert_eq!(layout.yard_id, id);
    }

    #[test]
    fn collection_releases_catalog_and_ignores_stale_names() {
        let _guard = FORK_GUARD.write().unwrap();
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("yards");
        let stage = root.join(".tmp-one");
        ensure_private_dir(&stage).unwrap();
        let dir = anchor(&root).unwrap();
        assert!(
            collect(&dir, &stage, |parent, name| {
                let catalog = File::open(&root).unwrap();
                // Only a lock that stays is wrong. A program that another test starts just now can
                // hold a copy of it for a moment.
                soon("the lock is free", || catalog.try_lock().is_ok());
                remove_child(parent, name)
            })
            .unwrap()
        );
        assert!(!stage.exists());
        assert!(!collect(&dir, &stage, remove_child).unwrap());
    }

    #[test]
    fn failed_preparation_and_replaced_yard() {
        let _guard = FORK_GUARD.write().unwrap();
        let d = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(d.path());
        let project = ProjectIdentity {
            project_id: "project".into(),
            grant_id: String::new(),
            project_name: "test".into(),
            git_common_dir: d.path().join(".git"),
            worktree_root: d.path().into(),
            worktree_id: "tree".into(),
            invoked_in_subdir: None,
        };
        let id = YardId::new("test").unwrap();
        let root = File::from(ensure_private_dir(&paths.yards_dir).unwrap().into_fd());
        let stage = layout(&paths, &project, id.clone(), true).unwrap();
        let err = reserve(&root, stage, "project", |file| {
            file.write_all(b"partial").unwrap();
            Err(error(io::Error::from_raw_os_error(libc::ENOSPC)))
        })
        .unwrap_err();
        assert_eq!(
            err.message,
            io::Error::from_raw_os_error(libc::ENOSPC).to_string()
        );
        assert!(names(&root).unwrap().is_empty());

        let (a, lock) = acquire_yard(&paths, &project, None, Some(&id)).unwrap();
        finalize_staging_yard(&a).unwrap();
        drop(lock);
        let found = find(&paths, &project, None, None).unwrap();
        let old = d.path().join("old");
        fs::rename(&a.yard_dir, &old).unwrap();
        let (b, _lock) = acquire_yard(&paths, &project, None, Some(&id)).unwrap();
        finalize_staging_yard(&b).unwrap();
        assert_eq!(found.lock().unwrap_err().message, "wrong lock descriptor");
    }

    fn record_project(root: &Path) -> ProjectIdentity {
        ProjectIdentity {
            project_id: "project".into(),
            grant_id: String::new(),
            project_name: "test".into(),
            git_common_dir: root.join("project/.git"),
            worktree_root: root.join("project"),
            worktree_id: "tree".into(),
            invoked_in_subdir: None,
        }
    }

    #[test]
    fn a_stop_must_follow_the_start_previous_stop_and_lock_birth() {
        let _guard = FORK_GUARD.write().unwrap();
        let d = tempfile::tempdir().unwrap();
        let root = d.path().canonicalize().unwrap();
        let paths = SandyardPaths::with_base(&root);
        let (layout, lock) = acquire_yard(&paths, &record_project(&root), None, None).unwrap();
        let yard = layout.staging_dir.unwrap();
        let dir = File::open(&yard).unwrap();
        let (sec, ns) = lock_of(&dir).unwrap().birth.unwrap();
        let birth = sec as u64 * 1000 + u64::from(ns / 1_000_000);
        let run = RunId::new("run-1").unwrap();
        let attempt = |start, end| {
            begin_run_at(&yard, &lock, &run, &record_project(&root), start).unwrap();
            let _ = end_run_at(&yard, &lock, &run, end);
            history(&dir).unwrap()
        };
        for (why, start, end) in [
            ("before birth", birth - 2, birth - 1),
            ("before start", birth + 3, birth + 2),
            ("before epoch", 0, 0),
        ] {
            assert!(attempt(start, end).uncertain.is_some(), "{why}");
        }
        assert_eq!(attempt(birth, birth + 5).uncertain, None);
        let backwards = attempt(birth + 1, birth + 4);
        assert!(backwards.uncertain.is_some(), "before previous stop");
        assert_eq!(
            backwards.record.unwrap().stopped.unwrap().ended_unix_ms,
            birth + 5
        );
        assert_eq!(attempt(birth + 5, birth + 5).uncertain, None);
    }

    #[test]
    fn a_full_disk_during_a_record_write_keeps_the_interruption_visible() {
        let _guard = FORK_GUARD.write().unwrap();
        let d = tempfile::tempdir().unwrap();
        let root = d.path().canonicalize().unwrap();
        let paths = SandyardPaths::with_base(&root);
        let (layout, lock) = acquire_yard(&paths, &record_project(&root), None, None).unwrap();
        let yard = layout.staging_dir.unwrap();
        let dir = File::open(&yard).unwrap();
        let run = RunId::new("run-1").unwrap();
        begin_run(&yard, &lock, &run, &record_project(&root)).unwrap();
        end_run(&yard, &lock, &run).unwrap();
        let old = history(&dir).unwrap();
        assert_eq!(old.uncertain, None);
        for _ in 0..2 {
            let full = || io::Error::from_raw_os_error(libc::ENOSPC);
            let err = replace_record(&dir, |file| {
                file.write_all(b"partial")?;
                Err(full())
            })
            .unwrap_err();
            assert_eq!(err.message, full().to_string());
            let interrupted = history(&dir).unwrap();
            assert_eq!(interrupted.record, old.record);
            assert_eq!(
                interrupted.uncertain,
                Some("A change of its record was interrupted.")
            );
        }
    }

    /// Two worktrees, a restart, an interrupted write and a replacement under the same name.
    #[test]
    fn a_yard_keeps_its_instance_and_records_each_stop() {
        let _guard = FORK_GUARD.write().unwrap();
        let d = tempfile::tempdir().unwrap();
        let root = d.path().canonicalize().unwrap();
        let paths = SandyardPaths::with_base(&root);
        let project = record_project(&root);
        let id = YardId::new("yard-1").unwrap();
        let of = |path: &Path| history(&File::open(path).unwrap());
        let run = |n: u32| RunId::new(format!("run-{n}")).unwrap();
        let stop = |h: &History| h.record.as_ref().unwrap().stopped.clone().unwrap();

        let (stage, lock) = acquire_yard(&paths, &project, None, Some(&id)).unwrap();
        let staged = stage.staging_dir.clone().unwrap();
        let mode = fs::metadata(staged.join(RECORD)).unwrap().mode();
        assert_eq!(mode & 0o777, 0o600);
        let fresh = of(&staged).unwrap();
        assert!(is_instance(&fresh.instance) && !fresh.record.as_ref().unwrap().derived);
        assert_eq!(fresh.uncertain, Some("No run has ended in it yet."));
        begin_run(&staged, &lock, &run(1), &project).unwrap();
        note_copy(&staged, &lock, "copy-a").unwrap();
        let began = of(&staged).unwrap();
        assert_eq!(
            began.uncertain,
            Some("A run began in it and its end is not recorded.")
        );
        assert_eq!(began.last_run(), Some(&run(1)));
        // Only the run that began can end.
        let e = end_run(&staged, &lock, &run(9)).unwrap_err();
        assert!(e.message.contains("names another run"), "{e:?}");
        assert_eq!(of(&staged).unwrap(), began);
        end_run(&staged, &lock, &run(1)).unwrap();
        let layout = finalize_staging_yard(&stage).unwrap();
        release(lock);
        let first = of(&layout.yard_dir).unwrap();
        assert_eq!((first.uncertain, &first.instance), (None, &fresh.instance));
        assert_eq!(stop(&first).run, run(1));

        // A restart from another worktree keeps the instance and the earlier copy.
        let (again, lock) = acquire_yard(&paths, &project, None, Some(&id)).unwrap();
        let yard = again.yard_dir.clone();
        assert!(again.staging_dir.is_none());
        begin_run(&yard, &lock, &run(2), &project).unwrap();
        note_copy(&yard, &lock, "copy-b").unwrap();
        end_run(&yard, &lock, &run(2)).unwrap();
        let second = of(&yard).unwrap();
        assert_eq!(
            (second.uncertain, &second.instance),
            (None, &fresh.instance)
        );
        let copies: Vec<_> = second.record.as_ref().unwrap().copies.iter().collect();
        assert_eq!(copies, ["copy-a", "copy-b"]);
        assert_eq!(stop(&second).run, run(2));
        assert!(stop(&second).ended() >= stop(&first).ended());

        // An interrupted replacement leaves the last record, and doubt until the next one.
        fs::write(yard.join(RECORD_NEW), "partial").unwrap();
        let interrupted = of(&yard).unwrap();
        assert_eq!(
            interrupted.uncertain,
            Some("A change of its record was interrupted.")
        );
        assert_eq!(interrupted.record, second.record);
        let _ = note_copy(&yard, &lock, "copy-c");
        assert_eq!(of(&yard).unwrap(), interrupted);
        begin_run(&yard, &lock, &run(3), &project).unwrap();
        end_run(&yard, &lock, &run(3)).unwrap();
        assert!(!yard.join(RECORD_NEW).exists());
        assert_eq!(of(&yard).unwrap().uncertain, None);
        release(lock);

        // A new yard under the same name is another instance, and the old record does not fit it.
        let old = root.join("old");
        fs::rename(&yard, &old).unwrap();
        let (other, lock) = acquire_yard(&paths, &project, None, Some(&id)).unwrap();
        let staged = other.staging_dir.unwrap();
        assert_ne!(of(&staged).unwrap().instance, fresh.instance);
        fs::copy(old.join(RECORD), staged.join(RECORD)).unwrap();
        let another = "The record of the yard belongs to another lock file.";
        assert_eq!(of(&staged).unwrap_err().message, another);
        assert_eq!(
            check_record(&File::open(&staged).unwrap())
                .unwrap_err()
                .message,
            another
        );
        begin_run(&staged, &lock, &run(4), &project).unwrap();
        assert_eq!(of(&staged).unwrap_err().message, another);
        // The control: where it was made, it still fits.
        check_record(&File::open(&old).unwrap()).unwrap();
        assert_eq!(of(&old).unwrap().instance, fresh.instance);
    }

    /// A yard from before the record is known only by its folder and lock file, and stays in doubt
    /// until a run records its end. A disk without creation times cannot tell a reused inode apart.
    #[test]
    fn an_older_yard_keeps_its_derived_instance() {
        let _guard = FORK_GUARD.write().unwrap();
        let d = tempfile::tempdir().unwrap();
        let root = d.path().canonicalize().unwrap();
        let paths = SandyardPaths::with_base(&root);
        let project = ProjectIdentity {
            project_id: "project".into(),
            grant_id: String::new(),
            project_name: "test".into(),
            git_common_dir: root.join("project/.git"),
            worktree_root: root.join("project"),
            worktree_id: "tree".into(),
            invoked_in_subdir: None,
        };
        let (stage, lock) = acquire_yard(&paths, &project, None, None).unwrap();
        let yard = finalize_staging_yard(&stage).unwrap().yard_dir;
        fs::remove_file(yard.join(RECORD)).unwrap();
        let dir = File::open(&yard).unwrap();
        let before = names(&dir).unwrap();
        let older = history(&dir).unwrap();
        assert!(older.record.is_none() && older.last_run().is_none());
        assert!(older.uncertain.unwrap().starts_with("It is from before"));
        assert!(is_instance(&older.instance));
        // Looking writes nothing and gives the same answer each time.
        assert_eq!(history(&dir).unwrap(), older);
        assert_eq!(names(&dir).unwrap(), before);
        check_record(&dir).unwrap();
        // Only a run makes the record, and keeps the instance.
        note_copy(&yard, &lock, "copy-a").unwrap();
        assert_eq!(names(&dir).unwrap(), before);
        let run = RunId::new("run-1").unwrap();
        begin_run(&yard, &lock, &run, &record_project(&root)).unwrap();
        end_run(&yard, &lock, &run).unwrap();
        let upgraded = history(&dir).unwrap();
        assert_eq!(
            (&upgraded.instance, upgraded.uncertain),
            (&older.instance, None)
        );
        assert!(upgraded.record.as_ref().unwrap().derived);

        let lock = lock_of(&dir).unwrap();
        let without = LockIdentity {
            birth: None,
            ..lock.clone()
        };
        let other_birth = LockIdentity {
            birth: Some((1, 2)),
            ..lock.clone()
        };
        let derived = |lock: &LockIdentity| derived_instance("project", &dir, lock).unwrap();
        assert_ne!(derived(&lock), derived(&other_birth));
        assert_ne!(derived(&without), derived(&other_birth));
        assert_ne!(
            derived(&lock),
            derived_instance("other", &dir, &lock).unwrap()
        );
        let file = File::open(yard.join(".lock")).unwrap();
        let missing = Some("Its disk keeps no creation time for the yard or its lock.");
        assert_eq!(
            history_with(&dir, &file, lock.clone(), false)
                .unwrap()
                .uncertain,
            missing
        );
        // A record made without a creation time does not fit a lock file that has one.
        if lock.birth.is_some() {
            let mut record = upgraded.record.unwrap();
            record.lock = without.clone();
            write_record(&dir, &record).unwrap();
            let no_birth = history_with(&dir, &file, without, true).unwrap();
            assert_eq!(no_birth.uncertain, missing);
            assert_eq!(no_birth.last_run(), Some(&run));
            let e = history(&dir).unwrap_err();
            assert_eq!(
                e.message,
                "The record of the yard belongs to another lock file."
            );
        }
    }

    #[test]
    fn disk_full_preserves_previous_metadata() {
        let d = tempfile::tempdir().unwrap();
        let dir = anchor(d.path()).unwrap();
        let name = Path::new("meta");
        replace(&dir, name, |f| f.write_all(b"old")).unwrap();
        let err = replace(&dir, name, |f| {
            f.write_all(b"partial")?;
            Err(io::Error::from_raw_os_error(libc::ENOSPC))
        })
        .unwrap_err();
        assert_eq!(
            err.message,
            io::Error::from_raw_os_error(libc::ENOSPC).to_string()
        );
        assert_eq!(fs::read(d.path().join(name)).unwrap(), b"old");
        assert_eq!(names(&dir).unwrap(), ["meta"]);
    }
}
