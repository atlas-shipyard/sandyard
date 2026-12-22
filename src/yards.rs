//! Project/worktree identification, yard locking, atomic staging, and metadata storage.

use crate::folders::{
    Position, anchor, at, check_removal, child, ensure_private_dir, error, inode, mkdir, owned,
    pinned, private, refuse, remove_child, trusted,
};
use crate::offline::ROLE;
use crate::printed::{here_for, in_project, set_yard};
use crate::types::RefusalKind;
use crate::update::finish_exchange;
use crate::wall::own_folders;
use sha2::{Digest, Sha256};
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
    CopyMetadata, PresetKind, ProjectIdentity, Refusal, SandyardPaths, SandyardResult, YardId,
    YardLayout,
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
        "There is no Git project here that Sandyard can use: a folder with its own `.git` folder, or \
         one of its worktrees.",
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

/// Discover without executing Git, loading configuration or parsing line-oriented listings.
pub fn identify_project(cwd: &Path) -> SandyardResult<ProjectIdentity> {
    discover(cwd).map_err(at(cwd))
}

/// Like [`identify_project`], for a command that starts a yard, moves work, or gives the right to
/// push. `ls`, `log`, `stop`, `delete` and `push off` use the other one: they must also reach what
/// an earlier version did for the copy of a yard.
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

fn discover(cwd: &Path) -> SandyardResult<ProjectIdentity> {
    let cwd = fs::canonicalize(cwd).map_err(error)?;
    for root in cwd.ancestors() {
        let dir = anchor(root)?;
        let Some(marker) = optional(&dir, ".git")? else {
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
        return Ok(ProjectIdentity {
            project_id: digest(&common.join(m.ino().to_string())),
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
            project_name: String::new(),
            worktree_id: digest(root),
            worktree_root: root.into(),
            git_common_dir: common.clone(),
            invoked_in_subdir: None,
        }),
        (Ok(here), _) if here.project_id == info.project_id => Ok(here),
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
    let mut prefix = path
        .ancestors()
        .nth(2)
        .ok_or_else(|| refuse("invalid data directory"))?;
    while !prefix.try_exists().map_err(error)? {
        prefix = prefix
            .parent()
            .ok_or_else(|| refuse("missing data directory"))?;
    }
    Ok(trusted(prefix)?.join(path.strip_prefix(prefix).unwrap()))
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

#[derive(serde::Serialize, serde::Deserialize, PartialEq)]
struct Identity {
    project_id: String,
    preset: Option<PresetKind>,
    project: String,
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
    fn lock(self) -> SandyardResult<(YardLayout, YardLock)> {
        let path = &self.layout.yard_dir;
        let lock = take(&self.dir, path, false).map_err(|e| match e.kind {
            RefusalKind::YardBusy => in_use_by_another(&self.layout),
            _ => at(path)(e),
        })?;
        // An update can have ended between a new copy and its note, and everything that a command
        // says about the copy comes from the note.
        for layout in copies(&self.layout)? {
            finish_exchange(&layout)?;
        }
        crate::admit::clean_temp(&self.dir)?;
        Ok((self.layout, lock))
    }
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
        if info.project_id != project.project_id || (check_preset && info.preset != preset) {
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

/// Layout paths are not mount authority. Pin the sources after updating the copy.
pub fn acquire_yard(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    preset: Option<PresetKind>,
    explicit: Option<&YardId>,
) -> SandyardResult<(YardLayout, YardLock)> {
    let begin = Instant::now();
    let start = || {
        let paths = resolved(paths)?;
        let root = catalog(ensure_private_dir(&paths.yards_dir)?.into_fd().into())?;
        for candidate in candidates(&root, &paths, project, preset, explicit, true)? {
            let dir = candidate.dir.try_clone().map_err(error)?;
            let result = candidate.lock();
            // The rest comes outside, where the lock of all yards is free.
            if again(begin, &dir, &result) {
                return Ok(None);
            }
            match result {
                Err(e) if e.kind == RefusalKind::YardBusy && explicit.is_none() => continue,
                result => return result.map(Some),
            }
        }
        let entries = names(&root)?;
        for n in 1u64.. {
            let id = match explicit {
                Some(id) => id.clone(),
                None => YardId::new(format!("{}-{n}", preset.map_or("yard", PresetKind::as_str)))?,
            };
            if !entries
                .iter()
                .any(|s| s == id.as_str() || s == &format!(".tmp-{id}"))
            {
                return reserve(&root, layout(&paths, project, id, true)?, |file| {
                    serde_json::to_writer(
                        file,
                        &Identity {
                            project_id: project.project_id.clone(),
                            preset,
                            project: project.git_common_dir.to_string_lossy().into_owned(),
                        },
                    )
                    .map_err(refuse)
                })
                .map(Some);
            }
            if explicit.is_some() {
                return Err(busy());
            }
        }
        unreachable!()
    };
    loop {
        if let Some(found) = start().map_err(at(&paths.yards_dir))? {
            return Ok(found);
        }
        std::thread::sleep(REST);
    }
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
    let missing = || {
        let name = explicit.map_or("yard".into(), |yard| format!("yard {yard}"));
        refuse(format!(
            "There is no {name} for the project {:?}.",
            project.worktree_root
        ))
        .with_hint(format!(
            "`{}` makes a yard. For another project, go to its folder or use `--project`.",
            in_project("sandyard run claude")
        ))
    };
    if !paths.yards_dir.try_exists().map_err(error)? {
        return Err(missing());
    }
    let root = anchor(&paths.yards_dir)?;
    private(&root)?;
    let mut found = candidates(&root, &paths, project, preset, explicit, false)?;
    if found.len() > 1 {
        let choices = found
            .iter()
            .map(|c| format!("{} ({})", c.layout.yard_id, agent(c.identity.preset)))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(
            refuse(format!("This project has several yards: {choices}."))
                .with_hint("Choose one with `--yard NAME`."),
        );
    }
    let candidate = found.pop().ok_or_else(missing)?;
    private(&candidate.dir).map_err(at(&candidate.layout.yard_dir))?;
    name_in_commands(&paths, project, &candidate.layout.yard_id);
    Ok(candidate)
}

/// Read-only lookup never takes the catalog or yard lock.
pub fn find_existing_yard(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    preset: Option<PresetKind>,
    explicit: Option<&YardId>,
) -> SandyardResult<YardLayout> {
    find(paths, project, preset, explicit)
        .map(|c| c.layout)
        .map_err(at(&paths.yards_dir))
}

/// Use this for commands which need exclusivity, including delete and land.
pub fn lock_existing_yard(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    preset: Option<PresetKind>,
    explicit: Option<&YardId>,
) -> SandyardResult<(YardLayout, YardLock)> {
    let begin = Instant::now();
    loop {
        let found = find(paths, project, preset, explicit).map_err(at(&paths.yards_dir))?;
        let dir = found.dir.try_clone().map_err(error)?;
        let result = found.lock();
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

fn dir_is_locked(dir: &File) -> SandyardResult<bool> {
    let Some(lock) = optional(dir, ".lock")? else {
        return Ok(false);
    };
    regular(&lock)?;
    match File::open(pinned(&lock)).map_err(error)?.try_lock() {
        Ok(()) => Ok(false),
        Err(TryLockError::WouldBlock) => Ok(true),
        Err(TryLockError::Error(e)) => Err(error(e)),
    }
}

fn missing_yard_refusal(project: &ProjectIdentity, explicit: Option<&YardId>) -> Refusal {
    let name = explicit.map_or("yard".into(), |yard| format!("yard {yard}"));
    refuse(format!(
        "There is no {name} for the project {:?}.",
        project.worktree_root
    ))
    .with_hint(format!(
        "`{}` makes a yard. For another project, go to its folder or use `--project`.",
        in_project("sandyard run claude")
    ))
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
        if !paths.yards_dir.try_exists().map_err(error)? {
            return if require_any {
                Err(missing_yard_refusal(project, explicit))
            } else {
                Ok(Vec::new())
            };
        }
        let root_path = trusted(&paths.yards_dir)?;
        let root = anchor(&root_path)?;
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
            if info.project_id != project.project_id {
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
            return Err(missing_yard_refusal(project, explicit));
        }

        let mut out = Vec::new();
        for candidate in found {
            if seen.contains(&candidate.layout.yard_id) {
                continue;
            }
            let active_dir = candidate
                .layout
                .staging_dir
                .clone()
                .unwrap_or_else(|| candidate.layout.yard_dir.clone());
            let changed_rules = private(&candidate.dir)
                .map_err(at(&active_dir))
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
/// projects (used by `sandyard deny --global` so per-yard `rules.toml` files cannot restore a
/// globally denied server on later starts).
pub(crate) fn edit_all_yards(
    paths: &SandyardPaths,
    seen: &std::collections::HashSet<YardId>,
    mut edit: impl FnMut(&YardId, &File, &Path) -> SandyardResult<bool>,
) -> SandyardResult<Vec<MatchedYard>> {
    let mut run = || {
        let paths = resolved(paths)?;
        if !paths.yards_dir.try_exists().map_err(error)? {
            return Ok(Vec::new());
        }
        let root_path = trusted(&paths.yards_dir)?;
        let root = anchor(&root_path)?;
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
                let preset = identity(&dir).ok().and_then(|i| i.preset);
                let active_dir = paths.yards_dir.join(&name);
                let yard_dir = paths.yard_dir(&id);
                entries.push((id, active_dir, yard_dir, preset, dir));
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
                entries.push((id, yard_dir.clone(), yard_dir, info.preset, dir));
            }
        }
        entries.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));

        let mut out = Vec::with_capacity(entries.len());
        for (yard_id, active_dir, yard_dir, preset, dir) in entries {
            if out.iter().any(|m: &MatchedYard| m.yard_id == yard_id) {
                continue;
            }
            let rules_file = active_dir.join("rules.toml");
            let changed_rules = private(&dir)
                .map_err(at(&active_dir))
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
    let run = || {
        // This lookup only gives the owner a clear answer when there is no yard.
        find(paths, project, None, explicit)?;
        let root = trusted(&paths.yards_dir)?;
        let _lock = catalog(anchor(&root)?)?;
        let found = find(paths, project, None, explicit)?;
        edit(&found.dir, &found.layout)
    };
    run().map_err(at(&paths.yards_dir))
}

pub fn finalize_staging_yard(layout: &YardLayout) -> SandyardResult<YardLayout> {
    publish(layout).map_err(at(&layout.yard_dir))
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
    let old = std::ffi::CString::new(src).unwrap();
    let new = std::ffi::CString::new(layout.yard_id.as_str()).unwrap();
    use std::os::fd::AsRawFd;
    let fd = root.as_raw_fd();
    // SAFETY: fd remains live and both validated components are NUL terminated.
    if unsafe { libc::renameat2(fd, old.as_ptr(), fd, new.as_ptr(), libc::RENAME_NOREPLACE) } != 0 {
        return Err(error(io::Error::last_os_error()));
    }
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

/// Whether a run holds this yard or first copy. The catalog lock keeps a start away meanwhile,
/// which would otherwise see a busy yard and make a new one.
pub(crate) fn in_use(yards: &File, name: &str) -> SandyardResult<bool> {
    let _catalog = catalog(yards.try_clone().map_err(error)?)?;
    let Some(dir) = optional(yards, name)? else {
        return Ok(false);
    };
    let Some(lock) = optional(&dir, ".lock")? else {
        return Ok(false);
    };
    regular(&lock)?;
    match File::open(pinned(&lock)).map_err(error)?.try_lock() {
        Ok(()) => Ok(false),
        Err(TryLockError::WouldBlock) => Ok(true),
        Err(TryLockError::Error(e)) => Err(error(e)),
    }
}

// The directory flock survives unlinking .lock during the walk. Only the
// initial inspection needs serialization with mkdir and publication.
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
    Ok(())
}

// A concurrent fork can retain a flock until exec, even on close-on-exec files.
// Never wait for the admission lock while holding this, nor for a process that does: its holder
// asks for this guard in `manager`.
#[cfg(test)]
pub(crate) static FORK_GUARD: std::sync::RwLock<()> = std::sync::RwLock::new(());

#[cfg(test)]
mod tests {
    use super::*;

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
                catalog.try_lock().unwrap();
                remove_child(parent, name)
            })
            .unwrap()
        );
        assert!(!stage.exists());
        assert!(!collect(&dir, &stage, remove_child).unwrap());
    }

    #[test]
    fn failed_preparation_and_replaced_yard() {
        let d = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(d.path());
        let project = ProjectIdentity {
            project_id: "project".into(),
            project_name: "test".into(),
            git_common_dir: d.path().join(".git"),
            worktree_root: d.path().into(),
            worktree_id: "tree".into(),
            invoked_in_subdir: None,
        };
        let id = YardId::new("test").unwrap();
        let root = File::from(ensure_private_dir(&paths.yards_dir).unwrap().into_fd());
        let stage = layout(&paths, &project, id.clone(), true).unwrap();
        let err = reserve(&root, stage, |file| {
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
