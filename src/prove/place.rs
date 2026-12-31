//! The folder of `prove`, and everything that `prove` ever deletes outside of a yard.
//!
//! **Only what it has made itself, in this very place.** `prove` makes its folder new and writes a
//! marker into it at once. The marker has the identity of the folder: the number and the moment that
//! the file system gave to it. A copy of the folder, a restored one or another one with the same
//! marker does not fit. Where the file system does not say when a folder was made, no folder that is
//! there is taken over. What was there before, a link and a mount are never used, also not when they
//! are empty. Then `prove` refuses, says what lies there, and changes nothing.
//!
//! **Before each removal** the folder is held open, and only entries of this open folder go. Their
//! names must be among those that `prove` makes, and no mount may lie below. The folders above go only
//! if the marker has their identity too, and the system itself removes only empty ones.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, Instant, UNIX_EPOCH};

use super::{LOOK, failed};
use crate::escape::escape_untrusted;
use crate::folders::{
    anchor, check_removal, child, euid, inode, mount_points, optional_anchor, pinned, private,
    remove_child, trusted,
};
use crate::types::{Refusal, RefusalKind, SandyardResult};

const MARKER: &str = "folder-of-sandyard-prove";
const HEAD: &str = "sandyard prove has made this folder and removes it again.";
const MAX_MARKER: u64 = 4096;
/// Another `prove` may just have made the folder and not yet written its marker, or remove it now.
const SETTLE_TIME: Duration = Duration::from_millis(500);
/// The last program of a launcher that was killed may still write here for a moment.
const LAST_WRITES: Duration = Duration::from_secs(30);

/// What tells a folder from every other one, now and after a restart. The number of the disk is not
/// in it, because that can change with each start of the computer. `None` when the file system does
/// not say when it was made: then the number alone could belong to a later folder.
fn identity(m: &Metadata) -> Option<String> {
    let born = born(m).filter(|born| !born.is_zero())?;
    Some(format!(
        "{} {}.{:09}",
        m.ino(),
        born.as_secs(),
        born.subsec_nanos()
    ))
}

fn born(m: &Metadata) -> Option<Duration> {
    #[cfg(test)]
    if let Some(born) = tests::BORN.get() {
        return born;
    }
    m.created().ok()?.duration_since(UNIX_EPOCH).ok()
}

fn identity_of(file: &File) -> SandyardResult<Option<String>> {
    Ok(identity(&file.metadata().map_err(failed(USE))?))
}

/// A folder above ours that `prove` has made.
enum Above {
    /// In this run. As long as it is open, no other folder can get its number.
    Open(File),
    /// By the run that has left the folder, as its marker says.
    Written(String),
}

impl Above {
    fn is(&self, there: &File) -> SandyardResult<bool> {
        Ok(match self {
            Self::Open(file) => inode(there)? == inode(file)?,
            Self::Written(identity) => identity_of(there)?.as_ref() == Some(identity),
        })
    }
}

const USE: &str = "use the folder of this command";

fn escaped(path: &Path) -> String {
    escape_untrusted(path.as_os_str().as_encoded_bytes(), 300)
}

/// Something that `prove` did not make.
fn foreign(path: &Path, why: &str) -> Refusal {
    let reason = format!(
        "{} is not from `sandyard prove`, so it stays as it is: {why}.",
        escaped(path)
    );
    Refusal::new(RefusalKind::UnsafeFolder, reason)
        .with_hint("Look at it, and move it away if you do not need it there. Then try again.")
}

/// A folder without a marker that nobody uses.
fn empty(path: &Path) -> Refusal {
    let reason = format!(
        "{} has no marker of `sandyard prove`, so it stays as it is. There is nothing in it, and a \
         stopped `sandyard prove` may have left it.",
        escaped(path)
    );
    Refusal::new(RefusalKind::UnsafeFolder, reason).with_hint("Remove this folder and try again.")
}

/// Why the way does not lead to this entry itself.
fn why_not_opened(e: &io::Error) -> Option<&'static str> {
    match e.raw_os_error() {
        Some(libc::ELOOP) => Some("it is a link"),
        Some(libc::EXDEV) => Some("it is a mount"),
        Some(libc::ENOTDIR) => Some("it is no folder"),
        _ => None,
    }
}

/// The open and locked folder of this `prove`. Dropping it removes nothing.
pub(super) struct Folder {
    path: PathBuf,
    parent: File,
    dir: File,
    /// The entries that `prove` makes in it. Another one is not ours.
    names: &'static [&'static str],
    /// The folders above it that `prove` has made, the nearest first.
    above: Vec<Above>,
}

impl Folder {
    /// Makes the folder, or finds the one that an earlier `prove` has left. Whatever else is there
    /// gives a refusal and stays as it is. One `prove` runs at a time.
    pub(super) fn open(path: &Path, names: &'static [&'static str]) -> SandyardResult<Self> {
        let by = Instant::now() + SETTLE_TIME;
        loop {
            let (parent, above) = folders_above(path)?;
            let name = Path::new(path.file_name().unwrap_or_default());
            let new = new_folder(&parent, name).map_err(failed(USE));
            let opened = match new {
                Ok(Some(dir)) => return Self::make(path, parent, dir, names, above),
                Ok(None) => Self::find(path, &parent, names),
                Err(e) => Err(e),
            };
            match opened {
                Ok(Ok(folder)) => return Ok(folder),
                Ok(Err(_)) if Instant::now() < by => (),
                Ok(Err(refusal)) | Err(refusal) => {
                    remove_above(path, &above);
                    return Err(refusal);
                }
            }
            sleep(LOOK);
        }
    }

    /// Takes a folder that was made a moment ago, and writes its marker.
    fn make(
        path: &Path,
        parent: File,
        dir: File,
        names: &'static [&'static str],
        above: Vec<Above>,
    ) -> SandyardResult<Self> {
        let write = || {
            // Another one can hold it only for the short look at a folder without a marker.
            dir.lock().map_err(failed(USE))?;
            let mut text = format!("{HEAD}\n{}\n", identity_of(&dir)?.unwrap_or_default());
            for above in &above {
                let Above::Open(above) = above else { continue };
                // Without an identity, nobody can recognize the next ones either.
                let Some(identity) = identity_of(above)? else {
                    break;
                };
                text += &format!("{identity}\n");
            }
            let marker = pinned(&dir).join(MARKER);
            let new = OpenOptions::new().write(true).create_new(true).open(marker);
            new.and_then(|mut file| file.write_all(text.as_bytes()))
                .map_err(failed(USE))
        };
        let written = write();
        let folder = Self {
            path: path.to_owned(),
            parent,
            dir,
            names,
            above,
        };
        if let Err(e) = written {
            // It is ours and without a marker, so nobody could remove it later.
            let _ = fs::remove_file(pinned(&folder.dir).join(MARKER));
            if folder.is_in_its_place()? {
                let _ = fs::remove_dir(pinned(&folder.parent).join(folder.name()));
                remove_above(path, &folder.above);
            }
            return Err(e);
        }
        Ok(folder)
    }

    /// The folder that is there, if its marker fits. Else with the refusal, whose reason may only be
    /// true for a moment.
    fn find(
        path: &Path,
        parent: &File,
        names: &'static [&'static str],
    ) -> SandyardResult<Result<Self, Refusal>> {
        let not_ours = |why: &str| Ok(Err(foreign(path, why)));
        let name = Path::new(path.file_name().unwrap_or_default());
        let there = match child(parent, name) {
            Ok(there) => there,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return not_ours("it goes and comes while this command looks at it");
            }
            Err(e) => {
                return match why_not_opened(&e) {
                    Some(why) => not_ours(why),
                    None => Err(failed(USE)(e)),
                };
            }
        };
        if !there.metadata().map_err(failed(USE))?.is_dir() {
            return not_ours("it is no folder");
        }
        if private(&there).is_err() {
            return not_ours("it is not a private folder of yours");
        }
        let dir = File::open(pinned(&there)).map_err(failed(USE))?;
        match dir.try_lock() {
            Ok(()) => (),
            Err(fs::TryLockError::Error(e)) => return Err(failed(USE)(e)),
            Err(fs::TryLockError::WouldBlock) => {
                // A program that somebody starts at this moment can hold the lock of one that has
                // ended, until it has closed what it does not need.
                let reason = "Another `sandyard prove` is running. Nothing was tried.";
                return Ok(Err(Refusal::new(RefusalKind::YardBusy, reason)
                    .with_hint("Wait until it has ended.")));
            }
        }
        if identity_of(&dir)?.is_none() {
            let why = "the file system does not say when it was made, so this command cannot \
                       recognize its own folder";
            return not_ours(why);
        }
        let Some(above) = read_marker(&dir)? else {
            let entries = fs::read_dir(pinned(&dir)).map_err(failed(USE))?;
            // A marker without a word is from a full disk or a computer that went off.
            let is_nothing = |entry: io::Result<fs::DirEntry>| {
                let entry = entry.ok().filter(|entry| entry.file_name() == MARKER);
                let m = entry.and_then(|entry| entry.metadata().ok());
                m.is_some_and(|m| m.is_file() && m.len() == 0)
            };
            if entries.into_iter().all(is_nothing) {
                return Ok(Err(empty(path)));
            }
            return not_ours("it has no marker of this command that fits it");
        };
        let folder = Self {
            path: path.to_owned(),
            parent: parent.try_clone().map_err(failed(USE))?,
            dir,
            names,
            above: above.into_iter().map(Above::Written).collect(),
        };
        // The other one may have removed it between the steps above.
        match folder.is_in_its_place()? {
            true => Ok(Ok(folder)),
            false => not_ours("it goes and comes while this command looks at it"),
        }
    }

    fn name(&self) -> &Path {
        Path::new(self.path.file_name().unwrap_or_default())
    }

    /// Whether the open folder is still the one in the place. No other one can get its number now.
    fn is_in_its_place(&self) -> SandyardResult<bool> {
        match child(&self.parent, self.name()) {
            Ok(there) => Ok(inode(&there)? == inode(&self.dir)?),
            Err(_) => Ok(false),
        }
    }

    /// Everything in the open folder but the marker. Refuses if one of the entries has a name that
    /// `prove` does not make, or if something is mounted here.
    pub(super) fn entries(&self) -> SandyardResult<Vec<PathBuf>> {
        let mounts = mount_points().map_err(failed("read the list of mounts"))?;
        if let Some(mount) = mounts.iter().find(|mount| mount.starts_with(&self.path)) {
            return Err(foreign(mount, "it is a mount"));
        }
        let mut entries = Vec::new();
        for entry in fs::read_dir(pinned(&self.dir)).map_err(failed(USE))? {
            let name = entry.map_err(failed(USE))?.file_name();
            if name == MARKER {
                continue;
            }
            if !self.names.iter().any(|known| *known == name) {
                let why = "this command makes nothing with this name";
                return Err(foreign(&self.path.join(name), why));
            }
            entries.push(name.into());
        }
        Ok(entries)
    }

    /// For the warning only. The next try checks both folders again before it removes anything.
    pub(super) fn can_retry(&self) -> bool {
        matches!(self.is_in_its_place(), Ok(true))
            && private(&self.dir).is_ok()
            && matches!(read_marker(&self.dir), Ok(Some(_)))
            && self.entries().is_ok()
    }

    /// Ends what still works here, and then empties the folder.
    pub(super) fn clear(
        &self,
        end_services: impl Fn() -> SandyardResult<()>,
    ) -> SandyardResult<()> {
        if self.entries()?.is_empty() {
            return Ok(());
        }
        end_services()?;
        self.empty_until(Instant::now)
    }

    fn empty_until(&self, mut now: impl FnMut() -> Instant) -> SandyardResult<()> {
        let by = now() + LAST_WRITES;
        loop {
            let entries = self.entries()?;
            if entries.is_empty() {
                return Ok(());
            }
            let each = |work: fn(&File, &Path) -> SandyardResult<()>| {
                entries.iter().try_for_each(|name| work(&self.dir, name))
            };
            // First a look at all of them, which changes nothing.
            let removed = each(check_removal).and_then(|()| each(remove_child));
            if now() >= by {
                // Even a successful last pass can take the whole time.
                if self.entries()?.is_empty() {
                    return Ok(());
                }
                let path = escaped(&self.path);
                let reason = format!("The contents of {path} could not be removed in time.");
                return Err(match removed {
                    Ok(()) => Refusal::new(RefusalKind::SetupFailed, reason),
                    Err(mut e) => {
                        e.message = format!("{reason} {}", e.message);
                        e
                    }
                });
            }
            if removed.is_err() {
                sleep(LOOK);
            }
        }
    }

    /// Removes the folder, and the new ones above it. It must be empty but for the marker.
    pub(super) fn remove(self) -> SandyardResult<()> {
        if !self.entries()?.is_empty() || !self.is_in_its_place()? {
            return Err(foreign(&self.path, "it has changed in the meantime"));
        }
        let failed = || failed("remove the folder of this command");
        fs::remove_file(pinned(&self.dir).join(MARKER)).map_err(failed())?;
        // The system removes only an empty folder, and neither a link nor a mount.
        fs::remove_dir(pinned(&self.parent).join(self.name())).map_err(failed())?;
        remove_above(&self.path, &self.above);
        Ok(())
    }
}

/// Makes a private folder and opens it. `None` when something is there, also when that came between
/// these two steps: what was made a moment ago is empty and closed to others. This changes only the
/// rights of such an empty folder.
fn new_folder(parent: &File, name: &Path) -> io::Result<Option<File>> {
    let new = pinned(parent).join(name);
    match fs::DirBuilder::new().mode(0o700).create(&new) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Ok(None),
        made => made?,
    }
    #[cfg(test)]
    tests::AFTER_MAKING.with_borrow_mut(|work| work.iter_mut().for_each(|work| work(name)));
    let Ok(there) = child(parent, name) else {
        return Ok(None);
    };
    // The umask can take rights away, and a folder above can add the bit for the group.
    let m = there.metadata()?;
    if !m.is_dir() || m.uid() != euid() || m.mode() & 0o077 != 0 {
        return Ok(None);
    }
    let Ok(dir) = File::open(pinned(&there)) else {
        return Ok(None);
    };
    if fs::read_dir(pinned(&dir))?.next().is_some() {
        return Ok(None);
    }
    fs::set_permissions(pinned(&dir), fs::Permissions::from_mode(0o700))?;
    Ok(Some(dir))
}

/// Opens the folder above `path` without following a link, and makes what is missing on the way. Gives
/// the new folders too, the nearest first.
fn folders_above(path: &Path) -> SandyardResult<(File, Vec<Above>)> {
    let mut ways: Vec<_> = path.ancestors().skip(1).collect();
    ways.reverse();
    let mut parent = anchor(Path::new("/"))?;
    let mut made = Vec::new();
    let mut at = Path::new("/");
    for way in ways {
        let refused = |e: Refusal| match way.symlink_metadata() {
            Ok(m) if m.is_symlink() => foreign(way, "it is a link"),
            Ok(m) if !m.is_dir() => foreign(way, "it is no folder"),
            _ => e,
        };
        if let Some(there) = optional_anchor(way).map_err(refused)? {
            (parent, at) = (there, way);
            continue;
        }
        if made.is_empty() {
            // Others must not be able to exchange what we make below.
            trusted(at)?;
        }
        let name = Path::new(way.file_name().unwrap_or_default());
        let new = new_folder(&parent, name).map_err(failed(USE))?;
        parent = child(&parent, name).map_err(failed(USE))?;
        if let Some(new) = new {
            made.insert(0, Above::Open(new));
        }
    }
    if made.is_empty() {
        trusted(at)?;
    }
    Ok((parent, made))
}

/// Removes these folders above `path`, as long as they are still in their place and empty.
fn remove_above(path: &Path, above: &[Above]) {
    for (dir, wanted) in path.ancestors().skip(1).zip(above) {
        let is_ours = anchor(dir).and_then(|there| wanted.is(&there));
        if !matches!(is_ours, Ok(true)) || fs::remove_dir(dir).is_err() {
            return;
        }
    }
}

/// The identities of the new folders above, if the marker in this open folder belongs to it.
fn read_marker(dir: &File) -> SandyardResult<Option<Vec<String>>> {
    let (Some(identity), Ok(marker)) = (identity_of(dir)?, child(dir, Path::new(MARKER))) else {
        return Ok(None);
    };
    let m = marker.metadata().map_err(failed(USE))?;
    if !m.is_file() || m.nlink() != 1 || m.uid() != euid() || m.len() > MAX_MARKER {
        return Ok(None);
    }
    let mut text = String::new();
    let read = File::open(pinned(&marker))
        .and_then(|file| file.take(MAX_MARKER).read_to_string(&mut text));
    let mut lines = text.lines().map(str::to_owned);
    let fits = read.is_ok()
        && text.ends_with('\n')
        && lines.next().as_deref() == Some(HEAD)
        && lines.next() == Some(identity);
    Ok(fits.then(|| lines.collect()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::folders::ensure_private_dir;
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;
    use std::os::unix::fs::symlink;
    use std::rc::Rc;

    const NAMES: [&str; 2] = ["home", "state"];

    type Work = Box<dyn FnMut(&Path)>;
    thread_local! {
        /// What the file system says of the moment in which a folder was made, for this test.
        pub(super) static BORN: Cell<Option<Option<Duration>>> = const { Cell::new(None) };
        /// Runs between the making of a folder and its opening.
        pub(super) static AFTER_MAKING: RefCell<Option<Work>> = const { RefCell::new(None) };
    }

    fn nothing_runs() -> SandyardResult<()> {
        Ok(())
    }

    /// As `prove` does it. `work` is only reached if the place is ours.
    fn prove(place: &Path, work: impl FnOnce()) -> SandyardResult<()> {
        let folder = Folder::open(place, &NAMES)?;
        folder.clear(nothing_runs)?;
        work();
        folder.clear(nothing_runs)?;
        folder.remove()
    }

    /// What a `prove` leaves that was killed at its work.
    fn killed(place: &Path) {
        let folder = Folder::open(place, &NAMES).unwrap();
        fs::create_dir(folder.path.join("home")).unwrap();
        fs::write(folder.path.join("home/planted"), "x").unwrap();
        symlink("/", folder.path.join("state")).unwrap();
    }

    /// Every entry with its kind, rights, times and content. Follows no link.
    fn all(root: &Path) -> BTreeMap<PathBuf, String> {
        let mut all = BTreeMap::new();
        let mut todo = vec![root.to_owned()];
        while let Some(path) = todo.pop() {
            let m = path.symlink_metadata().unwrap();
            let content = if m.is_dir() {
                todo.extend(fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
                String::new()
            } else if m.is_symlink() {
                format!("{:?}", fs::read_link(&path).unwrap())
            } else {
                fs::read_to_string(&path).unwrap()
            };
            let (changed, content_changed) = (m.ctime_nsec(), m.mtime_nsec());
            let times = (m.ctime(), changed, m.mtime(), content_changed);
            all.insert(
                path,
                format!("{} {:o} {times:?} {content}", m.ino(), m.mode()),
            );
        }
        all
    }

    fn false_home() -> (tempfile::TempDir, PathBuf) {
        fs::create_dir_all("target/tmp").unwrap();
        let dir = tempfile::tempdir_in("target/tmp").unwrap();
        let home = dir.path().canonicalize().unwrap();
        (dir, home)
    }

    /// Something of the user in the place, or on the way to it.
    #[test]
    fn what_prove_did_not_make_stays_as_it_is() {
        let vault = |home: &Path, at: &str| {
            ensure_private_dir(&home.join(at)).unwrap();
            fs::write(home.join(at).join("letter"), "only for the user").unwrap();
        };
        let marker = |home: &Path| home.join("lib/prove").join(MARKER);
        // A folder with the marker of another one.
        let copied = |home: &Path| {
            killed(&home.join("lib/other"));
            vault(home, "lib/prove");
            fs::copy(home.join("lib/other").join(MARKER), marker(home)).unwrap();
        };
        type Case<'a> = (&'a str, &'a str, &'a (dyn Fn(&Path) + Sync));
        let no_marker = "lib/prove is not from `sandyard prove`, so it stays as it is: it has no \
                         marker of this command that fits it.";
        let cases: [Case; 16] = [
            ("a link to a private folder", "it is a link", &|home| {
                vault(home, "vault");
                fs::create_dir(home.join("lib")).unwrap();
                symlink("../vault", home.join("lib/prove")).unwrap();
            }),
            ("a link on the way", "lib is not from", &|home| {
                vault(home, "vault/prove");
                symlink("vault", home.join("lib")).unwrap();
            }),
            (
                "a link to what a killed one left",
                "it is a link",
                &|home| {
                    killed(&home.join("lib/other"));
                    symlink("other", home.join("lib/prove")).unwrap();
                },
            ),
            ("a link to nothing", "it is a link", &|home| {
                fs::create_dir(home.join("lib")).unwrap();
                symlink("nothing", home.join("lib/prove")).unwrap();
            }),
            ("a private folder", no_marker, &|home| {
                vault(home, "lib/prove")
            }),
            (
                "an empty private folder",
                "lib/prove has no marker of `sandyard prove`",
                &|home| {
                    ensure_private_dir(&home.join("lib/prove")).unwrap();
                },
            ),
            ("a marker without a word", "may have left it", &|home| {
                ensure_private_dir(&home.join("lib/prove")).unwrap();
                fs::write(marker(home), "").unwrap();
            }),
            (
                "an open folder",
                "it is not a private folder of yours",
                &|home| {
                    killed(&home.join("lib/prove"));
                    let open = fs::Permissions::from_mode(0o755);
                    fs::set_permissions(home.join("lib/prove"), open).unwrap();
                },
            ),
            ("a file", "it is no folder", &|home| {
                fs::create_dir(home.join("lib")).unwrap();
                fs::write(home.join("lib/prove"), "x").unwrap();
            }),
            ("a file on the way", "lib is not from", &|home| {
                fs::write(home.join("lib"), "x").unwrap();
            }),
            ("the marker of another folder", no_marker, &copied),
            ("a link to a marker", no_marker, &|home| {
                killed(&home.join("lib/prove"));
                fs::rename(marker(home), home.join("marker")).unwrap();
                symlink("../../marker", marker(home)).unwrap();
            }),
            ("a marker with a second name", no_marker, &|home| {
                killed(&home.join("lib/prove"));
                fs::hard_link(marker(home), home.join("marker")).unwrap();
            }),
            ("a marker with another beginning", no_marker, &|home| {
                killed(&home.join("lib/prove"));
                let text = fs::read_to_string(marker(home)).unwrap();
                fs::write(marker(home), text.replace("has made", "made")).unwrap();
            }),
            ("half a marker", no_marker, &|home| {
                killed(&home.join("lib/prove"));
                fs::write(marker(home), HEAD).unwrap();
            }),
            (
                "a file of the user in our folder",
                "lib/prove/letter is not from `sandyard prove`, so it stays as it is: this \
                 command makes nothing with this name.",
                &|home| {
                    killed(&home.join("lib/prove"));
                    fs::write(home.join("lib/prove/letter"), "only for the user").unwrap();
                },
            ),
        ];
        // Each one waits for a moment, because another `prove` could just make the folder.
        let refused = |(what, why, make): Case| {
            let (dir, home) = false_home();
            make(&home);
            let before = all(&home);
            let e = prove(&home.join("lib/prove"), || panic!("{what}: it went on")).unwrap_err();
            assert_eq!(e.kind, RefusalKind::UnsafeFolder, "{what}");
            assert!(e.message.contains(why), "{what}: {}", e.message);
            assert!(e.message.contains(home.to_str().unwrap()), "{what}");
            assert_eq!(all(&home), before, "{what}");
            dir.close().unwrap();
        };
        std::thread::scope(|scope| {
            for case in cases {
                scope.spawn(move || refused(case));
            }
        });
    }

    /// The other direction: what a killed one has left does go, with the folders that it made.
    #[test]
    fn what_prove_has_made_goes_with_only_its_own_folders_above() {
        for (there, left) in [("", ""), ("a", "a"), ("a/b", "a/b")] {
            let (dir, home) = false_home();
            fs::create_dir_all(home.join(there)).unwrap();
            let before = all(&home).len();
            let place = home.join("a/b/prove");
            killed(&place);
            prove(&place, || {
                assert_eq!(fs::read_dir(&place).unwrap().count(), 1);
                fs::create_dir(place.join("home")).unwrap();
            })
            .unwrap();
            assert!(home.join(left).is_dir());
            assert_eq!(all(&home).len(), before, "{there}");
            dir.close().unwrap();
        }
        // A folder above that the user has made again has the name, and is not ours.
        let (dir, home) = false_home();
        let place = home.join("a/b/prove");
        prove(&place, || {
            fs::rename(home.join("a"), home.join("old")).unwrap();
            fs::create_dir(home.join("a")).unwrap();
            fs::rename(home.join("old/b"), home.join("a/b")).unwrap();
        })
        .unwrap();
        assert!(home.join("a").is_dir() && !home.join("a/b").exists());
        assert!(home.join("old").is_dir());
        // One of ours stays when something of the user is in it.
        fs::remove_dir(home.join("a")).unwrap();
        prove(&place, || {
            fs::write(home.join("a/letter"), "only for the user").unwrap();
        })
        .unwrap();
        assert!(home.join("a/letter").is_file() && !home.join("a/b").exists());
        dir.close().unwrap();
    }

    /// The rights of a new folder depend on the folder above it and on the umask. A test cannot set the
    /// umask for itself alone, so it takes the same rights away.
    #[test]
    fn a_new_folder_is_private_also_with_other_rights_at_its_birth() {
        for (above, born) in [(0o2700, None), (0o2755, None), (0o700, Some(0o500))] {
            let (dir, home) = false_home();
            fs::set_permissions(&home, fs::Permissions::from_mode(above)).unwrap();
            let seen = Rc::new(RefCell::new(Vec::new()));
            let (saw, top) = (seen.clone(), home.clone());
            AFTER_MAKING.set(Some(Box::new(move |name| {
                let ways = ["a", "a/b", "a/b/prove"].map(|way| top.join(way));
                let new = ways.iter().find(|way| way.ends_with(name)).unwrap();
                if let Some(mode) = born {
                    fs::set_permissions(new, fs::Permissions::from_mode(mode)).unwrap();
                }
                saw.borrow_mut()
                    .push(new.metadata().unwrap().mode() & 0o7777);
            })));
            let place = home.join("a/b/prove");
            let result = prove(&place, || {
                for way in [&place, &home.join("a/b"), &home.join("a")] {
                    assert_eq!(way.metadata().unwrap().mode() & 0o7777, 0o700);
                }
                fs::create_dir(place.join("home")).unwrap();
            });
            AFTER_MAKING.set(None);
            result.unwrap();
            // The first one shows that this test has made the case.
            assert_eq!(seen.borrow()[0], born.unwrap_or(0o2700));
            assert_eq!(seen.borrow().len(), 3);
            assert_eq!(all(&home).len(), 1, "{above:o}");
            dir.close().unwrap();
        }
    }

    /// Another thread that starts a program has a copy of each open file for a moment.
    #[test]
    fn a_lock_that_is_held_only_for_a_moment_is_no_other_prove() {
        let (dir, home) = false_home();
        let place = home.join("a/prove");
        killed(&place);
        let held = File::open(&place).unwrap();
        held.lock().unwrap();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                sleep(SETTLE_TIME / 5);
                drop(held);
            });
            prove(&place, || {}).unwrap();
        });
        assert_eq!(all(&home).len(), 1);
        dir.close().unwrap();
    }

    /// The folder can change while `prove` works. The new one in its place is not ours.
    #[test]
    fn what_comes_into_the_place_during_the_work_stays() {
        let (dir, home) = false_home();
        let place = home.join("lib/prove");
        let e = prove(&place, || {
            fs::write(place.join("letter"), "only for the user").unwrap();
            fs::create_dir(place.join("home")).unwrap();
        })
        .unwrap_err();
        assert!(e.message.contains("lib/prove/letter"), "{}", e.message);
        assert!(place.join("letter").is_file() && place.join("home").is_dir());
        fs::remove_file(place.join("letter")).unwrap();

        let mut before = None;
        let e = prove(&place, || {
            fs::rename(&place, home.join("aside")).unwrap();
            ensure_private_dir(&place).unwrap();
            before = Some(all(&place));
        })
        .unwrap_err();
        assert!(e.message.contains("it has changed"), "{}", e.message);
        assert_eq!(Some(all(&place)), before);
        dir.close().unwrap();
    }

    #[test]
    fn the_timeout_keeps_the_error_of_the_last_removal() {
        let (dir, home) = false_home();
        let place = home.join("prove");
        let folder = Folder::open(&place, &NAMES).unwrap();
        let file = place.join("state");
        fs::write(&file, "keep").unwrap();
        let start = Instant::now();
        let mut times = [start, start + LAST_WRITES].into_iter();
        fs::set_permissions(&place, fs::Permissions::from_mode(0o500)).unwrap();
        let end = folder.empty_until(|| times.next().unwrap());
        fs::set_permissions(&place, fs::Permissions::from_mode(0o700)).unwrap();
        let e = end.unwrap_err();
        let denied = io::Error::from_raw_os_error(libc::EACCES).to_string();
        assert!(e.message.contains(&denied), "{e}");
        assert!(e.message.contains("could not be removed in time"), "{e}");
        assert_eq!(fs::read_to_string(&file).unwrap(), "keep");
        folder.clear(nothing_runs).unwrap();
        folder.remove().unwrap();
        assert!(!place.exists());
        dir.close().unwrap();
    }

    /// The number alone could belong to another folder. So nothing is taken over, but one run removes
    /// what it has made itself and still holds open.
    #[test]
    fn without_the_moment_of_its_making_no_folder_is_taken_over() {
        for born in [None, Some(Duration::ZERO)] {
            let (dir, home) = false_home();
            BORN.set(Some(born));
            let place = home.join("a/b/prove");
            prove(&place, || fs::create_dir(place.join("home")).unwrap()).unwrap();
            assert_eq!(all(&home).len(), 1);

            killed(&place);
            let text = |second: &str| format!("{HEAD}\n{second}\n");
            let number = place.metadata().unwrap().ino();
            for second in ["", &format!("{number} -"), &format!("{number} 0.000000000")] {
                fs::write(place.join(MARKER), text(second)).unwrap();
                let before = all(&home);
                let e = prove(&place, || panic!("it went on")).unwrap_err();
                assert!(e.message.contains("does not say when it was made"), "{e:?}");
                assert_eq!(all(&home), before);
            }
            BORN.set(None);
            dir.close().unwrap();
        }
    }

    /// The first pass finishes after six seconds, with one new entry. The second finishes
    /// exactly at the deadline. The folder is then empty apart from its marker.
    #[test]
    fn the_last_removal_pass_can_finish_at_the_deadline() {
        let (dir, home) = false_home();
        let place = home.join("prove");
        let folder = Folder::open(&place, &NAMES).unwrap();
        let state = place.join("state");
        fs::write(&state, "first").unwrap();
        let start = Instant::now();
        let mut times = [0, 6, 30].into_iter();
        let end = folder.empty_until(|| {
            let seconds = times.next().unwrap();
            if seconds != 0 {
                assert!(!state.exists());
            }
            if seconds == 6 {
                fs::write(&state, "last").unwrap();
            }
            start + Duration::from_secs(seconds)
        });
        end.unwrap();
        assert_eq!(times.next(), None);
        assert!(!state.exists());
        folder.remove().unwrap();
        assert!(!place.exists());
        dir.close().unwrap();
    }

    #[test]
    fn a_timeout_names_what_remains_without_guessing_who_wrote_it() {
        for name in ["state", "letter"] {
            let (dir, home) = false_home();
            let place = home.join("prove");
            let folder = Folder::open(&place, &NAMES).unwrap();
            let state = place.join("state");
            fs::write(&state, "first").unwrap();
            let last = place.join(name);
            let start = Instant::now();
            let mut times = [0, 30].into_iter();
            let end = folder.empty_until(|| {
                let seconds = times.next().unwrap();
                if seconds == 30 {
                    assert!(!state.exists());
                    fs::write(&last, "last").unwrap();
                }
                start + Duration::from_secs(seconds)
            });
            let e = end.unwrap_err();
            assert!(!e.message.contains("Another program"), "{e}");
            if name == "state" {
                assert_eq!(e.kind, RefusalKind::SetupFailed);
                assert!(e.message.contains("could not be removed in time"), "{e}");
                assert!(e.message.contains(&escaped(&place)), "{e}");
            } else {
                assert_eq!(e.kind, RefusalKind::UnsafeFolder);
                assert!(e.message.contains(&escaped(&last)), "{e}");
            }
            assert_eq!(fs::read_to_string(&last).unwrap(), "last");
            fs::remove_file(last).unwrap();
            folder.remove().unwrap();
            assert!(!place.exists());
            dir.close().unwrap();
        }
    }

    /// A program of the user can put a folder over the new one, because that is still empty.
    #[test]
    fn what_comes_over_the_new_folder_stays_as_it_is() {
        for (mode, at, is_full) in [
            (0o700, "a/b/prove", true),
            (0o755, "a/b/prove", true),
            (0o2700, "a/b/prove", true),
            (0o755, "a/b/prove", false),
            (0o755, "a/b", true),
        ] {
            let what = format!("{mode:o} {at} {is_full}");
            let (dir, home) = false_home();
            let vault = home.join("vault");
            fs::create_dir(&vault).unwrap();
            if is_full {
                fs::create_dir(vault.join("home")).unwrap();
                fs::write(vault.join("home/letter"), "only for the user").unwrap();
            }
            fs::set_permissions(&vault, fs::Permissions::from_mode(mode)).unwrap();
            let (from, to) = (vault.clone(), home.join(at));
            let seen = Rc::new(RefCell::new(BTreeMap::new()));
            let saw = seen.clone();
            AFTER_MAKING.set(Some(Box::new(move |name| {
                if to.ends_with(name) && from.exists() {
                    fs::rename(&from, &to).unwrap();
                    *saw.borrow_mut() = all(&to);
                }
            })));
            let result = prove(&home.join("a/b/prove"), || {});
            AFTER_MAKING.set(None);
            let (mut before, mut after) = (seen.take(), all(&home.join(at)));
            assert!(!vault.exists() && !before.is_empty(), "{what}");
            if at == "a/b" {
                // The command has made its own folder in it and taken it away, so its times differ.
                result.unwrap();
                before.remove(&home.join(at)).unwrap();
                after.remove(&home.join(at)).unwrap();
            } else {
                assert_eq!(
                    result.unwrap_err().kind,
                    RefusalKind::UnsafeFolder,
                    "{what}"
                );
            }
            assert_eq!(after, before, "{what}");
            let m = home.join(at).metadata().unwrap();
            assert_eq!(m.mode() & 0o7777, mode, "{what}");
            dir.close().unwrap();
        }
    }

    /// Each system has a mount there. `tests/prove.rs` puts a real one into the place.
    #[test]
    fn a_mount_is_not_the_folder_that_was_made() {
        let e = child(&anchor(Path::new("/")).unwrap(), Path::new("proc")).unwrap_err();
        assert_eq!(why_not_opened(&e), Some("it is a mount"));
        assert!(mount_points().unwrap().contains(&PathBuf::from("/proc")));
    }
}
