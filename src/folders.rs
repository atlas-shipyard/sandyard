//! Pin filesystem objects before inspecting or using them.
use crate::types::{CheckedDir, CheckedFile, Refusal, RefusalKind, SandyardResult, shown_path};
use std::ffi::{CString, OsStr};
use std::fs::{self, DirBuilder, File, Metadata, Permissions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::{
    ffi::OsStrExt,
    fs::{DirBuilderExt, MetadataExt, PermissionsExt},
};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

pub(crate) fn at(path: &Path) -> impl FnOnce(Refusal) -> Refusal + '_ {
    move |e| {
        let action = match e.kind {
            RefusalKind::NotAGitRepository => {
                "Go to the folder of your project, or run the same command with `--project` and that folder."
            }
            RefusalKind::YardBusy => {
                "Wait until the run or the other command has ended, or choose another yard."
            }
            RefusalKind::MissingProtection => "Use a kernel with openat2 enabled.",
            RefusalKind::ProtectedPathOverlap => "Choose a separate writable mount.",
            _ => "Check the path, owner, links and permissions before retrying.",
        };
        if e.hint.is_some() {
            e
        } else {
            let shown = if e.kind == RefusalKind::NotAGitRepository {
                shown_path(path)
            } else {
                format!("{path:?}")
            };
            e.with_hint(format!("{shown} — {action}"))
        }
    }
}

pub(crate) fn refuse(reason: impl ToString) -> Refusal {
    Refusal::new(RefusalKind::UnsafeFolder, reason.to_string())
}

pub(crate) fn error(e: io::Error) -> Refusal {
    if e.raw_os_error() == Some(libc::ENOSYS) {
        return Refusal::new(
            RefusalKind::MissingProtection,
            "openat2 is required but unavailable",
        );
    }
    refuse(e)
}

pub(crate) fn owned(m: &Metadata) -> SandyardResult<()> {
    check_owner(m, euid())
}

pub(crate) fn euid() -> u32 {
    // SAFETY: geteuid takes no arguments and has no preconditions.
    unsafe { libc::geteuid() }
}

fn check_owner(m: &Metadata, uid: u32) -> SandyardResult<()> {
    if m.uid() != uid {
        return Err(refuse("unexpected owner"));
    }
    Ok(())
}

/// The data folder itself has to belong to this user, even when root owns its parent.
pub(crate) fn owned_folder(dir: &Path, m: &Metadata) -> SandyardResult<()> {
    owned(m).map_err(|_| Untrusted::Owner(m.uid()).refusal(dir))
}

/// The same check as in `trusted`, for a folder we already have open.
pub(crate) fn trusted_parent(dir: &Path, m: &Metadata, next: Option<u32>) -> SandyardResult<()> {
    settled(euid(), m.uid(), m.gid(), m.mode(), next).map_err(|why| why.refusal(dir))
}

pub(crate) fn pinned(fd: &impl AsRawFd) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}

const BELOW: u64 = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_XDEV;

/// The most calls the strict openat2 call gets in all while the kernel answers `EAGAIN`.
const SETTLE_ATTEMPTS: usize = 100;

/// Calls the attempt again while the kernel answers `EAGAIN`, without sleeping. Any other
/// result, good or bad, is returned at once; after the last attempt the error is returned too.
fn until_settled(mut attempt: impl FnMut() -> io::Result<File>) -> io::Result<File> {
    let mut result = attempt();
    for _ in 1..SETTLE_ATTEMPTS {
        let eagain = result
            .as_ref()
            .err()
            .is_some_and(|e| e.raw_os_error() == Some(libc::EAGAIN));
        if !eagain {
            break;
        }
        result = attempt();
    }
    result
}

// Only the trusted prefix may cross mounts (including a separately mounted home).
// O_PATH avoids opening a device or waiting for a writer on a FIFO.
fn resolve(base: RawFd, path: &Path, flags: i32, restrictions: u64) -> io::Result<File> {
    let name = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: all fields of open_how are integers, zero denotes no options.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_CLOEXEC | flags) as u64;
    how.resolve = libc::RESOLVE_NO_SYMLINKS | restrictions;
    // `EAGAIN`: the kernel could not prove `..` stayed below the folder, something was renamed
    // or mounted meanwhile; the same strict call is made again, and we refuse if it never settles.
    // With RESOLVE_CACHED, EAGAIN means something else (the path is not in the cache), so
    // calling again would be wrong.
    debug_assert_eq!(restrictions & libc::RESOLVE_CACHED, 0);
    until_settled(|| {
        // SAFETY: name is NUL terminated and how is live for the indicated size.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                base,
                name.as_ptr(),
                &how,
                size_of_val(&how),
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat2 returned a fresh descriptor which is owned only here.
        Ok(unsafe { File::from_raw_fd(fd as RawFd) })
    })
}

pub(crate) fn optional_anchor(path: &Path) -> SandyardResult<Option<File>> {
    match resolve(libc::AT_FDCWD, path, libc::O_DIRECTORY, 0) {
        Ok(dir) => Ok(Some(dir)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(at(path)(error(e))),
    }
}

pub(crate) fn anchor(path: &Path) -> SandyardResult<File> {
    resolve(libc::AT_FDCWD, path, libc::O_DIRECTORY, 0)
        .map_err(error)
        .map_err(at(path))
}

pub(crate) fn child(dir: &File, path: &Path) -> io::Result<File> {
    resolve(dir.as_raw_fd(), path, 0, BELOW)
}

/// Waits until the disk has everything that was written to the filesystem of this open folder, also by
/// other programs: files, their names, and folders.
pub(crate) fn wait_for_disk(dir: &File) -> io::Result<()> {
    #[cfg(debug_assertions)]
    if only_noted(dir) {
        return Ok(());
    }
    // SAFETY: `dir` is an open folder, and `syncfs` takes only its number.
    match unsafe { libc::syncfs(dir.as_raw_fd()) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// The tests make a great many copies and landings, and each real wait holds up everybody who uses the
/// disk. So they ask a debug build with `SANDYARD_TEST_DISK` to `skip` it, or to note it in the file that
/// the variable names with its full path. Without the variable every build waits, and a release build does not know it. Only
/// the unit tests, which are no program that anybody uses, skip it until they ask for the `real` one.
#[cfg(debug_assertions)]
fn only_noted(dir: &File) -> bool {
    let unless_asked = if cfg!(test) { "skip" } else { "real" };
    let note = std::env::var_os("SANDYARD_TEST_DISK").unwrap_or(unless_asked.into());
    if note != "skip" && !Path::new(&note).is_absolute() {
        return false;
    }
    #[cfg(test)]
    tests::NOTED.with_borrow_mut(|noted| noted.push(dir.metadata().unwrap().dev()));
    if note != "skip" {
        let file = File::options().create(true).append(true).open(note);
        let place = fs::read_link(format!("/proc/self/fd/{}", dir.as_raw_fd()));
        writeln!(file.unwrap(), "{}", place.unwrap().display()).unwrap();
    }
    true
}

/// A process of its own that waits for one disk. The kernel looks at no signal during such a wait, so
/// Ctrl-C would not end a command that waits itself, and a disk that never answers would hold it for ever.
/// This one can stay behind: it has only the open folder, and no lock of a yard.
pub(crate) struct DiskWaiter {
    asks: UnixStream,
    child: libc::pid_t,
    #[cfg(debug_assertions)]
    dir: File,
}

impl DiskWaiter {
    /// It hears of the errors since `dir` was opened.
    pub(crate) fn of(dir: &File) -> io::Result<Self> {
        let (asks, answers) = UnixStream::pair()?;
        // SAFETY: after the fork the child makes only system calls that are allowed there in a program with
        // threads, with files that are open here, and ends.
        match unsafe { libc::fork() } {
            -1 => Err(io::Error::last_os_error()),
            0 => unsafe {
                // Not 0 or 1, which the connection and the folder get here. A program of Rust has opened
                // these at its start, but nothing says that they are still open.
                let dir = libc::fcntl(dir.as_raw_fd(), libc::F_DUPFD, 3);
                let answers = answers.as_raw_fd();
                let mut byte = [0_u8];
                if libc::dup2(answers, 0) == 0
                    && libc::dup2(dir, 1) == 1
                    && libc::close_range(2, libc::c_uint::MAX, 0) == 0
                {
                    while libc::read(0, byte.as_mut_ptr().cast(), 1) == 1 {
                        byte[0] = match libc::syncfs(1) {
                            0 => 0,
                            // The numbers of Linux end at 133.
                            _ => *libc::__errno_location() as u8,
                        };
                        libc::write(0, byte.as_ptr().cast(), 1);
                    }
                }
                libc::_exit(0)
            },
            child => Ok(Self {
                asks,
                child,
                #[cfg(debug_assertions)]
                dir: dir.try_clone()?,
            }),
        }
    }

    /// Waits until the disk has everything that was written to it, also by other programs. Calls `late`
    /// when that takes longer than a second.
    pub(crate) fn wait(&self, late: &mut dyn FnMut()) -> io::Result<()> {
        #[cfg(debug_assertions)]
        if only_noted(&self.dir) {
            return Ok(());
        }
        let mut asks = &self.asks;
        asks.write_all(&[1])?;
        asks.set_read_timeout(Some(Duration::from_secs(1)))?;
        let mut answer = [0];
        loop {
            match asks.read(&mut answer) {
                Ok(0) => return Err(io::Error::other("another program has ended the wait")),
                Ok(_) if answer == [0] => return Ok(()),
                Ok(_) => return Err(io::Error::from_raw_os_error(answer[0].into())),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => (),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    late();
                    asks.set_read_timeout(None)?;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

impl Drop for DiskWaiter {
    /// The end of the connection ends the process. It has answered, or nobody waits for it any more.
    fn drop(&mut self) {
        let _ = self.asks.shutdown(std::net::Shutdown::Both);
        // SAFETY: it is a child of this process, and nobody else asks for it.
        unsafe { libc::waitpid(self.child, std::ptr::null_mut(), 0) };
    }
}

pub(crate) fn open_root_no_follow() -> io::Result<File> {
    resolve(
        libc::AT_FDCWD,
        Path::new("/"),
        libc::O_DIRECTORY | libc::O_NOFOLLOW,
        libc::RESOLVE_NO_MAGICLINKS,
    )
}

pub(crate) fn open_in_root(root: &File, path: &Path) -> io::Result<File> {
    resolve(
        root.as_raw_fd(),
        path,
        libc::O_NOFOLLOW,
        libc::RESOLVE_IN_ROOT | libc::RESOLVE_NO_MAGICLINKS,
    )
}

/// Decides whether only the owner and root can write to a file or folder. In a folder it is
/// enough if others cannot exchange the next part of the path, which belongs to `next`.
pub(crate) fn only_ours(m: &Metadata, next: Option<u32>) -> bool {
    settled(euid(), m.uid(), m.gid(), m.mode(), next).is_ok()
}

enum Untrusted {
    Writable,
    Owner(u32),
}

impl Untrusted {
    fn refusal(self, dir: &Path) -> Refusal {
        match self {
            Self::Writable => refuse(format!("others can write to the folder {dir:?}")),
            Self::Owner(owner) => refuse(format!(
                "the owner {owner} can change the permissions of the folder {dir:?}"
            )),
        }
    }
}

fn settled(
    uid: u32,
    owner: u32,
    group: u32,
    mode: u32,
    next: Option<u32>,
) -> Result<(), Untrusted> {
    let ours = |id| id == 0 || id == uid;
    // Ubuntu and Arch make a private group with the same number for each user, and Ubuntu's
    // folders are often writable for it. Whoever an administrator adds there has this access
    // on purpose. The same is true for a name in an extended access list (ACL), which only the
    // owner or an administrator can add. Any other group counts as others.
    let others = if group == uid { 0o002 } else { 0o022 };
    let sticky = mode & 0o1000 != 0 && next.is_some_and(ours);
    if mode & others != 0 && !sticky {
        Err(Untrusted::Writable)
    } else if !ours(owner) {
        Err(Untrusted::Owner(owner))
    } else {
        Ok(())
    }
}

/// Resolves the links of a path that lies outside the reach of an agent. Checks every folder
/// on the way, also those that contain the links.
pub(crate) fn trusted(path: &Path) -> SandyardResult<PathBuf> {
    // Refuses broken links and circles, so that the walk below comes to an end.
    fs::canonicalize(path).map_err(error)?;
    let check = |dir: &Path, next: Option<u32>| {
        let m = dir.metadata().map_err(error)?;
        settled(euid(), m.uid(), m.gid(), m.mode(), next).map_err(|why| why.refusal(dir))
    };
    let parts = |p: &Path| -> Vec<_> { p.iter().rev().map(OsStr::to_owned).collect() };
    let mut rest = parts(&std::path::absolute(path).map_err(error)?);
    let mut done = PathBuf::from("/");
    while let Some(part) = rest.pop() {
        let next = done.join(&part);
        let m = next.symlink_metadata().map_err(error)?;
        check(&done, Some(m.uid()))?;
        if m.is_symlink() {
            rest.extend(parts(&fs::read_link(&next).map_err(error)?));
        } else if part == ".." {
            done.pop();
        } else {
            done = next;
        }
    }
    check(&done, None)?;
    Ok(done)
}

/// Where a folder of the owner really is. The way to it may lead over a link, for example to a
/// home on another disk, and this is the one place that follows it: give it the owner's part of a
/// path, never what Sandyard makes below, which is opened without any link. A part that does not
/// exist yet keeps its name. Refuses where others could exchange a folder.
pub(crate) fn real_place(dir: &Path) -> SandyardResult<PathBuf> {
    let mut there = dir;
    while !there.try_exists().map_err(error)? {
        there = there.parent().ok_or_else(|| refuse("missing folder"))?;
    }
    let mut real = trusted(there)?;
    real.extend(dir.strip_prefix(there).map_err(refuse)?);
    Ok(real)
}

fn inspect(base: &Path, path: &Path) -> SandyardResult<(File, Metadata)> {
    let dir = anchor(base)?;
    let f = child(&dir, path).map_err(error)?;
    let m = f.metadata().map_err(error)?;
    owned(&m)?;
    Ok((f, m))
}

pub fn open_checked_dir(base: &Path, path: &Path) -> SandyardResult<CheckedDir> {
    let (f, m) = inspect(base, path).map_err(at(&base.join(path)))?;
    if !m.is_dir() {
        return Err(at(&base.join(path))(refuse("expected directory")));
    }
    Ok(CheckedDir::from_verified(
        f.into(),
        base.join(path),
        m.dev(),
        m.ino(),
    ))
}

pub fn open_checked_file(
    base: &Path,
    path: &Path,
    reject_hardlinks: bool,
) -> SandyardResult<CheckedFile> {
    let (f, m) = inspect(base, path).map_err(at(&base.join(path)))?;
    if !m.is_file() {
        return Err(at(&base.join(path))(refuse("expected regular file")));
    }
    if reject_hardlinks && m.nlink() != 1 {
        return Err(at(&base.join(path))(refuse("expected single link")));
    }
    Ok(CheckedFile::from_verified(
        f.into(),
        base.join(path),
        m.dev(),
        m.ino(),
        m.nlink(),
        m.len(),
    ))
}

/// Compare mount destinations, which must be in the same path namespace.
pub fn check_no_protected_overlap(
    writable: &[PathBuf],
    protected: &[PathBuf],
) -> SandyardResult<()> {
    for p in writable.iter().chain(protected) {
        if p.as_os_str().is_empty()
            || p.components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        {
            return Err(refuse("ambiguous mount path").with_hint(format!(
                "{p:?} — Use a normalized mount path without . or .. components."
            )));
        }
    }
    for w in writable {
        for p in protected {
            if w.is_absolute() != p.is_absolute() || w.starts_with(p) || p.starts_with(w) {
                return Err(at(w)(Refusal::new(
                    RefusalKind::ProtectedPathOverlap,
                    format!("writable mount conflicts with {p:?}"),
                )));
            }
        }
    }
    Ok(())
}

pub(crate) fn private(f: &File) -> SandyardResult<Metadata> {
    let m = f.metadata().map_err(error)?;
    owned(&m)?;
    if !m.is_dir() || m.mode() & 0o7777 != 0o700 {
        return Err(refuse("expected private directory (0700)"));
    }
    Ok(m)
}

pub(crate) fn mkdir(dir: &File, name: &Path) -> io::Result<()> {
    DirBuilder::new()
        .mode(0o700)
        .create(pinned(dir).join(name))?;
    // The umask can take rights away.
    fs::set_permissions(pinned(&child(dir, name)?), Permissions::from_mode(0o700))
}

pub fn ensure_private_dir(path: &Path) -> SandyardResult<CheckedDir> {
    ensure(path).map_err(at(path))
}

fn ensure(path: &Path) -> SandyardResult<CheckedDir> {
    let mut dir = anchor(if path.is_absolute() {
        Path::new("/")
    } else {
        Path::new(".")
    })?;
    for part in path.components() {
        let name = match part {
            Component::Normal(n) => Path::new(n),
            Component::RootDir | Component::CurDir => continue,
            _ => return Err(refuse("unexpected parent component")),
        };
        match resolve(
            dir.as_raw_fd(),
            name,
            libc::O_DIRECTORY,
            libc::RESOLVE_BENEATH,
        ) {
            Ok(next) => dir = next,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if let Err(e) = mkdir(&dir, name)
                    && e.kind() != io::ErrorKind::AlreadyExists
                {
                    return Err(error(e));
                }
                dir = child(&dir, name).map_err(error)?;
                private(&dir)?;
            }
            Err(e) => return Err(error(e)),
        }
    }
    trusted(path)?;
    let m = private(&dir)?;
    Ok(CheckedDir::from_verified(
        dir.into(),
        path.into(),
        m.dev(),
        m.ino(),
    ))
}

/// Never chmod a non-directory, which could be a hard link outside the tree.
pub fn remove_dir_no_follow(path: &Path) -> SandyardResult<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| at(path)(refuse("expected directory name")))?;
    remove_child(&anchor(parent)?, Path::new(name)).map_err(at(path))
}

fn writable(f: &File, m: &Metadata) -> SandyardResult<()> {
    owned(m)?;
    // Btrfs reserves inode 256 for subvolume roots. Do not change flags
    // anywhere else, even on another inode in the same subvolume.
    if m.ino() == 256 && m.mode() & 0o400 != 0 {
        const GET: libc::Ioctl = libc::_IOR::<u64>(0x94, 25);
        const SET: libc::Ioctl = libc::_IOW::<u64>(0x94, 26);
        const READ_ONLY: u64 = 2;
        let dir = File::open(pinned(f)).map_err(error)?;
        let mut flags = 0u64;
        // SAFETY: the pinned directory and output u64 live across GETFLAGS.
        if unsafe { libc::ioctl(dir.as_raw_fd(), GET, &mut flags) } == 0 && flags & READ_ONLY != 0 {
            flags &= !READ_ONLY;
            // SAFETY: SETFLAGS reads one initialized u64 from this live address.
            if unsafe { libc::ioctl(dir.as_raw_fd(), SET, &flags) } != 0 {
                return Err(error(io::Error::last_os_error()));
            }
        }
    }
    if m.mode() & 0o700 != 0o700
        && let Err(e) = fs::set_permissions(pinned(f), Permissions::from_mode(0o700))
    {
        if e.raw_os_error() == Some(libc::EROFS) && m.ino() == 256 && m.mode() & 0o400 == 0 {
            let path = fs::read_link(pinned(f)).map_err(error)?;
            return Err(refuse(format!(
                "Unreadable read-only subvolume {path:?}. Ask the administrator to look inside it before removing it."
            )));
        }
        return Err(error(e));
    }
    Ok(())
}

/// Where a file or folder really lies: its file system, and its path inside that one. Every mount
/// shows the same position, so a bind mount of a part of a folder still lies in that folder, also
/// when no folder above the mount has the device and inode of it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Position {
    /// The number of the file system, `major:minor`, as the list of mounts has it.
    disk: Vec<u8>,
    inner: PathBuf,
}

impl Position {
    /// Of an open handle.
    pub(crate) fn of(f: &File) -> SandyardResult<Self> {
        let number = f.as_raw_fd();
        let info = fs::read(format!("/proc/self/fdinfo/{number}")).map_err(error)?;
        let shown = fs::read_link(pinned(f)).map_err(error)?;
        let mounts = fs::read("/proc/self/mountinfo").map_err(error)?;
        position(&info, &shown, &mounts)
            .ok_or_else(|| refuse(format!("the mount of {shown:?} cannot be found")))
    }

    /// Of a place that may not exist yet: then what exists of it says where it would be.
    pub(crate) fn of_place(place: &Path) -> io::Result<Self> {
        for above in place.ancestors() {
            let open =
                fs::canonicalize(above).and_then(|real| resolve(libc::AT_FDCWD, &real, 0, 0));
            match open {
                Ok(f) => {
                    let mut at = Self::of(&f).map_err(|e| io::Error::other(e.message))?;
                    let rest = place.strip_prefix(above).map_err(io::Error::other)?;
                    at.inner.extend(rest);
                    return Ok(at);
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) => {}
                Err(e) => return Err(e),
            }
        }
        Err(io::ErrorKind::NotFound.into())
    }

    /// Whether this is `other`, or lies in it.
    pub(crate) fn is_in(&self, other: &Self) -> bool {
        self.disk == other.disk && self.inner.starts_with(&other.inner)
    }
}

/// `info` is what the kernel says of the handle, `shown` the path that it has, and `mounts` the
/// list of all mounts.
fn position(info: &[u8], shown: &Path, mounts: &[u8]) -> Option<Position> {
    let lines = |bytes| <[u8]>::split(bytes, |&b| b == b'\n');
    let mut info = lines(info);
    let id = info.find_map(|line| line.strip_prefix(b"mnt_id:"))?;
    let id = id.trim_ascii();
    for line in lines(mounts) {
        let mut words = line.split(|&b| b == b' ');
        if words.next() != Some(id) {
            continue;
        }
        let disk = words.nth(1)?.to_vec();
        let (root, point) = (words.next()?, words.next()?);
        let rest = shown.strip_prefix(unescape(point)).ok()?;
        let mut inner = unescape(root);
        inner.extend(rest);
        return Some(Position { disk, inner });
    }
    None
}

/// The places of all mounts that this process can see.
pub(crate) fn mount_points() -> io::Result<Vec<PathBuf>> {
    let mounts = fs::read("/proc/self/mountinfo")?;
    let lines = mounts.split(|&b| b == b'\n');
    let points = lines.filter_map(|line| line.split(|&b| b == b' ').nth(4));
    Ok(points.map(unescape).collect())
}

/// The list of mounts writes a space, a tab, a line break and `\` as `\` and three digits.
fn unescape(word: &[u8]) -> PathBuf {
    let mut plain = Vec::with_capacity(word.len());
    let mut rest = word;
    while let Some((&first, after)) = rest.split_first() {
        let number = after
            .get(..3)
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 8).ok());
        match number {
            Some(byte) if first == b'\\' => {
                plain.push(byte);
                rest = &after[3..];
            }
            _ => {
                plain.push(first);
                rest = after;
            }
        }
    }
    OsStr::from_bytes(&plain).into()
}

pub(crate) fn inode(f: &File) -> SandyardResult<(u64, u64)> {
    let m = f.metadata().map_err(error)?;
    Ok((m.dev(), m.ino()))
}

// Linux supplies a resume cookie for each entry. Keep one bounded batch
// across the entire walk and discard unread names whenever we change folders.
const BATCH_BYTES: usize = 4096;
fn batch(dir: &File, cookie: u64) -> io::Result<Vec<(u64, PathBuf)>> {
    use std::io::{Seek, SeekFrom};
    use std::mem::offset_of;
    let mut stream = File::open(pinned(dir))?;
    if cookie != 0 {
        stream.seek(SeekFrom::Start(cookie))?;
    }
    let mut buffer = [0u8; BATCH_BYTES];
    // SAFETY: stream is live and the writable buffer spans exactly the requested bytes.
    let n = unsafe {
        libc::syscall(
            libc::SYS_getdents64,
            stream.as_raw_fd(),
            buffer.as_mut_ptr(),
            buffer.len(),
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut bytes = &buffer[..n as usize];
    let mut entries = Vec::new();
    const NAME: usize = offset_of!(libc::dirent64, d_name);
    const LEN: usize = offset_of!(libc::dirent64, d_reclen);
    const OFF: usize = offset_of!(libc::dirent64, d_off);
    while !bytes.is_empty() {
        if bytes.len() <= NAME {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let len = u16::from_ne_bytes(bytes[LEN..LEN + 2].try_into().unwrap()) as usize;
        let next = u64::from_ne_bytes(bytes[OFF..OFF + 8].try_into().unwrap());
        let name = bytes
            .get(NAME..len)
            .and_then(|b| std::ffi::CStr::from_bytes_until_nul(b).ok())
            .ok_or(io::ErrorKind::InvalidData)?
            .to_bytes();
        if name.is_empty() || name.contains(&b'/') {
            return Err(io::ErrorKind::InvalidData.into());
        }
        entries.push((next, PathBuf::from(std::ffi::OsStr::from_bytes(name))));
        bytes = &bytes[len..];
    }
    entries.reverse();
    Ok(entries)
}

/// What keeps the removal from this entry, as far as it shows without a change.
fn look(f: File, m: &Metadata) -> SandyardResult<Option<File>> {
    let refused = may_write(&f).err().and_then(|e| e.raw_os_error());
    let is_readable = m.mode() & 0o400 != 0;
    match refused {
        // The removal changes the mode, and it makes a read-only subvolume writable.
        None | Some(libc::EACCES) => (),
        Some(libc::EROFS) if m.ino() != 256 || is_readable => (),
        Some(number) => {
            let path = fs::read_link(pinned(&f)).map_err(error)?;
            let reason = io::Error::from_raw_os_error(number);
            return Err(refuse(format!("{path:?}: {reason}")));
        }
    }
    if !m.is_dir() {
        return Ok(None);
    }
    owned(m)?;
    Ok((m.mode() & 0o500 == 0o500).then_some(f))
}

fn may_write(f: &File) -> io::Result<()> {
    let path = CString::new(pinned(f).as_os_str().as_bytes())?;
    // SAFETY: the NUL-terminated path is live for this call, which only answers.
    match unsafe { libc::access(path.as_ptr(), libc::W_OK) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Whether this process may run the file behind `path`, as the system decides: by owner, group,
/// access list and the mount.
pub(crate) fn may_run(path: &Path) -> io::Result<()> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: the NUL-terminated path is live for this call, which only answers.
    let answer =
        unsafe { libc::faccessat(libc::AT_FDCWD, path.as_ptr(), libc::X_OK, libc::AT_EACCESS) };
    match answer {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Whether Linux would start this file, as Git asks it before a hook.
pub(crate) fn may_start(path: &Path) -> io::Result<bool> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: the NUL-terminated path is live for this call, which only answers.
    Ok(unsafe { libc::access(path.as_ptr(), libc::X_OK) } == 0)
}

/// Whether [`remove_child`] would work. This changes nothing. It cannot see what is in a folder that
/// nobody may read.
pub(crate) fn check_removal(parent: &File, name: &Path) -> SandyardResult<()> {
    may_write(parent).map_err(error)?;
    walk(parent, name, true)
}

fn enter(parent: &File, name: &Path, only_look: bool) -> SandyardResult<Option<File>> {
    let f = resolve(parent.as_raw_fd(), name, libc::O_NOFOLLOW, BELOW).map_err(error)?;
    let m = f.metadata().map_err(error)?;
    if only_look {
        return look(f, &m);
    }
    if !m.is_dir() {
        fs::remove_file(pinned(parent).join(name)).map_err(error)?;
        return Ok(None);
    }
    writable(&f, &m)?;
    Ok(Some(f))
}

pub(crate) fn remove_child(parent: &File, name: &Path) -> SandyardResult<()> {
    walk(parent, name, false)
}

// The upward step is always the literal ".." and may not cross mounts.
// Verify the reopened parent before using it, even after a child failed.
fn walk(parent: &File, name: &Path, only_look: bool) -> SandyardResult<()> {
    let Some(mut dir) = enter(parent, name, only_look)? else {
        return Ok(());
    };
    let mut stack = vec![(inode(parent)?, name.to_owned(), 0)];
    let mut pending = Vec::new();
    let mut cookie = 0;
    let mut failure = None;
    loop {
        crate::supervisor::check_start()?;
        if pending.is_empty() {
            pending = batch(&dir, cookie).map_err(error)?;
        }
        if let Some((next, name)) = pending.pop() {
            cookie = next;
            if name == Path::new(".") || name == Path::new("..") {
                continue;
            }
            match enter(&dir, &name, only_look) {
                Ok(Some(f)) => {
                    stack.push((inode(&dir)?, name, cookie));
                    dir = f;
                    cookie = 0;
                    pending.clear();
                }
                Ok(None) => (),
                Err(e) => {
                    failure.get_or_insert(e);
                }
            }
            continue;
        }
        let (expected, name, resume) = stack.pop().unwrap();
        let up = resolve(
            dir.as_raw_fd(),
            Path::new(".."),
            libc::O_DIRECTORY,
            libc::RESOLVE_NO_XDEV,
        )
        .map_err(error)?;
        if inode(&up)? != expected {
            return Err(refuse("directory moved during cleanup"));
        }
        if !only_look && let Err(e) = fs::remove_dir(pinned(&up).join(name)) {
            failure.get_or_insert_with(|| error(e));
        }
        if stack.is_empty() {
            return failure.map_or(Ok(()), Err);
        }
        dir = up;
        cookie = resume;
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    thread_local! {
        /// The disks that this thread would have waited for.
        pub(crate) static NOTED: std::cell::RefCell<Vec<u64>> = const { std::cell::RefCell::new(vec![]) };
    }

    #[test]
    fn a_file_without_the_right_to_run_cannot_start() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("hook");
        fs::write(&path, "#!/bin/sh\n").unwrap();
        for (mode, expected) in [(0o600, false), (0o700, true)] {
            fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
            assert_eq!(may_start(&path).unwrap(), expected, "{mode:o}");
        }
    }

    #[test]
    fn wide_directory_uses_bounded_batches() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("wide");
        fs::create_dir(&path).unwrap();
        let source = d.path().join("outside");
        fs::write(&source, b"marker").unwrap();
        for i in 0..2048 {
            fs::hard_link(&source, path.join(format!("{i:0200}"))).unwrap();
        }
        let dir = anchor(&path).unwrap();
        let names = batch(&dir, 0).unwrap();
        // At most eighteen 224-byte records plus the two dot entries.
        assert!(!names.is_empty() && names.len() <= 20);
        drop(names);
        remove_dir_no_follow(&path).unwrap();
        assert!(!path.exists());
        assert_eq!(fs::metadata(source).unwrap().nlink(), 1);
    }

    /// The folder and the connection can have the numbers 0 and 1 themselves, when somebody has closed those.
    /// This program runs itself again, because the numbers are one for all of its threads.
    #[test]
    fn the_wait_is_for_the_folder_also_when_the_first_numbers_are_free() {
        use std::os::unix::fs::OpenOptionsExt;
        const CLOSED: &str = "SANDYARD_TEST_CLOSED";
        let name =
            "folders::tests::the_wait_is_for_the_folder_also_when_the_first_numbers_are_free";
        if std::env::var_os(CLOSED).is_some() {
            // SAFETY: nobody in this program reads its input or needs the number.
            unsafe { libc::close(0) };
            // `syncfs` refuses such a file, and says of a connection that all is well.
            let dir = File::options()
                .read(true)
                .custom_flags(libc::O_PATH)
                .open("/")
                .unwrap();
            assert_eq!(dir.as_raw_fd(), 0);
            let e = DiskWaiter::of(&dir).unwrap().wait(&mut || ()).unwrap_err();
            assert_eq!(e.raw_os_error(), Some(libc::EBADF), "{e}");
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([name, "--exact", "--nocapture", "--test-threads=1"])
            .envs([(CLOSED, "1"), ("SANDYARD_TEST_DISK", "real")])
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && said.contains("1 passed"),
            "{output:?}"
        );
    }

    #[test]
    fn a_bind_mount_does_not_change_the_position() {
        let mounts = b"20 1 0:30 /@ / rw shared:1 - btrfs /dev/x rw\n\
            21 20 0:30 /@home /home rw - btrfs /dev/x rw\n\
            22 20 0:30 /@home/a/my\\040project/sub /mnt/x\\134y rw - btrfs /dev/x rw\n\
            23 20 8:1 / /mnt/disk rw - ext4 /dev/y rw\n";
        let at = |mount: u32, shown: &str| {
            let info = format!("pos:\t0\nflags:\t012\nmnt_id:\t{mount}\n");
            position(info.as_bytes(), Path::new(shown), mounts).unwrap()
        };
        let project = at(21, "/home/a/my project");
        // A part of the project, mounted at a place far from it, still lies in it.
        assert!(at(22, "/mnt/x\\y/deeper").is_in(&project));
        assert_eq!(at(22, "/mnt/x\\y"), at(21, "/home/a/my project/sub"));
        assert!(!project.is_in(&at(22, "/mnt/x\\y")) && at(22, "/mnt/x\\y").is_in(&project));
        // The same path inside another file system is another place.
        assert!(!at(23, "/mnt/disk/@home/a/my project").is_in(&project));
        assert!(!at(21, "/home/a/my project-2").is_in(&project));
        assert!(position(b"mnt_id:\t99\n", Path::new("/"), mounts).is_none());
    }

    #[test]
    fn a_missing_place_lies_below_what_exists_of_it() {
        let d = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(d.path()).unwrap();
        let here = Position::of_place(&base).unwrap();
        let later = Position::of_place(&base.join("not/yet")).unwrap();
        assert!(later.is_in(&here) && !here.is_in(&later));
        fs::create_dir_all(base.join("not/yet")).unwrap();
        assert_eq!(Position::of_place(&base.join("not/yet")).unwrap(), later);
    }

    #[test]
    fn private_rejects_another_owner_before_checking_mode() {
        let dir = File::open("/usr").unwrap();
        assert_eq!(private(&dir).unwrap_err().message, "unexpected owner");
    }

    #[test]
    fn others_must_not_be_able_to_exchange_a_trusted_folder() {
        use std::os::unix::fs::symlink;
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        let chmod = |name: &str, mode| {
            fs::set_permissions(p.join(name), Permissions::from_mode(mode)).unwrap();
        };
        fs::create_dir_all(p.join("way/base")).unwrap();
        fs::create_dir(p.join("links")).unwrap();
        symlink("../way/../links/second", p.join("links/first")).unwrap();
        symlink(p.join("way/base"), p.join("links/second")).unwrap();
        let base = fs::canonicalize(p.join("way/base")).unwrap();
        let passes = |path: &str| assert_eq!(trusted(&p.join(path)).unwrap(), base);
        let refused = |path: &str, folder: &str| {
            let e = trusted(&p.join(path)).unwrap_err();
            let folder = fs::canonicalize(p.join(folder)).unwrap();
            let expected = format!("others can write to the folder {folder:?}");
            assert_eq!(e.message, expected);
        };
        // A shared folder with the sticky bit is fine, like `/tmp` above this test.
        for (folder, mode) in [("way", 0o755), ("way", 0o1777), ("links", 0o1777)] {
            chmod(folder, mode);
            passes("way/base");
            passes("links/first");
            chmod(folder, 0o755);
        }
        for mode in [0o777, 0o757] {
            chmod("way", mode);
            refused("way/base", "way");
            refused("links/first", "way");
            let e = ensure_private_dir(&p.join("way/base/new")).unwrap_err();
            assert!(e.message.contains("others can write"), "{}", e.message);
            chmod("way", 0o755);

            // The folder that contains the links.
            chmod("links", mode);
            passes("way/base");
            refused("links/first", "links");
            chmod("links", 0o755);

            // The last folder itself. Nobody knows here what will be opened below it.
            chmod("way/base", mode);
            refused("way/base", "way/base");
            chmod("way/base", 0o755);
        }
        for (path, code) in [("links/loop", libc::ELOOP), ("links/broken", libc::ENOENT)] {
            symlink(
                if code == libc::ELOOP {
                    "loop"
                } else {
                    "nowhere"
                },
                p.join(path),
            )
            .unwrap();
            let e = trusted(&p.join(path)).unwrap_err();
            assert_eq!(e.message, io::Error::from_raw_os_error(code).to_string());
        }
    }

    #[test]
    fn who_can_exchange_a_folder_on_the_way() {
        let (me, other, root) = (1000, 1001, 0);
        for (ok, owner, group, mode, next) in [
            (true, me, me, 0o755, None),
            (true, root, root, 0o755, None),
            (false, other, other, 0o755, None),
            // The private group of the owner may write, every other group may not.
            (true, me, me, 0o775, None),
            (false, me, other, 0o775, None),
            (false, me, root, 0o775, None),
            (false, other, me, 0o775, None),
            // Everybody may write only with the sticky bit, and then the next part counts.
            (false, me, me, 0o757, Some(me)),
            (false, me, me, 0o777, Some(me)),
            (true, root, root, 0o1777, Some(me)),
            (true, root, root, 0o1777, Some(root)),
            (false, root, root, 0o1777, Some(other)),
            (false, root, root, 0o1777, None),
        ] {
            let case = format!("{owner}:{group} {mode:o} {next:?}");
            assert_eq!(settled(me, owner, group, mode, next).is_ok(), ok, "{case}");
        }
    }

    #[test]
    fn trusted_owner_only_refusal_names_the_owner() {
        let message = |group, mode, next| {
            let why = settled(1000, 1001, group, mode, next).unwrap_err();
            let refusal = why.refusal(Path::new("/some/folder"));
            assert_eq!(refusal.kind, RefusalKind::UnsafeFolder);
            refusal.message
        };
        let owner = "the owner 1001 can change the permissions of the folder \"/some/folder\"";
        let writable = "others can write to the folder \"/some/folder\"";
        assert_eq!(message(1001, 0o755, Some(1000)), owner);
        assert_eq!(message(1001, 0o777, Some(1000)), writable);
        assert_eq!(message(1000, 0o775, None), owner);
        assert_eq!(message(1001, 0o775, None), writable);
        assert_eq!(message(1001, 0o1777, Some(1000)), owner);
        assert_eq!(message(1001, 0o1777, Some(1001)), writable);
    }

    #[test]
    fn wrong_owner_and_missing_syscall() {
        let d = tempfile::tempdir().unwrap();
        let m = fs::metadata(d.path()).unwrap();
        owned(&m).unwrap();
        assert_eq!(
            check_owner(&m, m.uid() ^ 1).unwrap_err().message,
            "unexpected owner"
        );
        let e = error(io::Error::from_raw_os_error(libc::ENOSYS));
        assert_eq!(e.kind, RefusalKind::MissingProtection);
        assert!(e.message.contains("openat2"));
    }

    #[test]
    fn the_same_call_is_made_again_while_the_kernel_says_eagain() {
        // Two `EAGAIN`, then a file: the file comes back after exactly three calls.
        let mut calls = 0;
        let file = until_settled(|| {
            calls += 1;
            if calls <= 2 {
                return Err(io::Error::from_raw_os_error(libc::EAGAIN));
            }
            File::open("/usr")
        })
        .unwrap();
        assert_eq!(calls, 3);
        assert!(file.metadata().unwrap().is_dir());
        // Always `EAGAIN`: the error comes back after exactly one hundred calls.
        let mut calls = 0;
        let error = until_settled(|| {
            calls += 1;
            Err(io::Error::from_raw_os_error(libc::EAGAIN))
        })
        .unwrap_err();
        assert_eq!(calls, 100);
        assert_eq!(error.raw_os_error(), Some(libc::EAGAIN));
        // Another error, also `EXDEV` for "leaves the folder": back after exactly one call.
        for code in [libc::ENOENT, libc::EXDEV, libc::ELOOP] {
            let mut calls = 0;
            let error = until_settled(|| {
                calls += 1;
                Err(io::Error::from_raw_os_error(code))
            })
            .unwrap_err();
            assert_eq!(calls, 1);
            assert_eq!(error.raw_os_error(), Some(code));
        }
    }
}
