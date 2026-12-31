//! The package folders that a test gets as copies: a fixed list, and never the whole home of the agent.
//!
//! Cargo, Go, uv, pnpm and Maven keep what they have downloaded in the home, and a test has a new one
//! and no network. Some of them stop when they cannot write there. So each folder is copied to its usual
//! place in the new home, and goes with the test. The agent's own is only read.
//!
//! What lies beside these folders can be a sign-in, such as `~/.cargo/credentials.toml`. So each folder
//! on the way is opened by its name, one after the other, and none through a link. Maven also writes the
//! addresses of its servers into notes between the packages, and an owner or an agent can have written a
//! sign-in into such an address. These notes do not come along, see [`is_note_of_maven`].

use std::ffi::OsStr;
use std::fs::{self, File, Permissions};
use std::io;
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};

use super::copy::{Amount, HOME, Job};
use crate::folders::{
    anchor, at, child, error, inode, mkdir, open_checked_dir, owned, pinned, refuse,
};
use crate::types::{CheckedDir, SandyardResult};
use crate::work;

/// By their names in the home of the yard. No setting makes this list longer.
pub const FOLDERS: [&str; 5] = [
    ".cargo/registry",
    "go/pkg/mod",
    ".cache/uv",
    ".local/share/pnpm",
    ".m2/repository",
];

const MAVEN: &str = ".m2/repository";

/// Where Maven has asked for something and when, also with which address. Without these notes it only
/// asks again.
fn is_note_of_maven(name: &OsStr) -> bool {
    name == "resolver-status.properties" || name.as_bytes().ends_with(b".lastUpdated")
}

/// A package folder that came along.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Package {
    pub folder: String,
    pub amount: Amount,
    /// Pipes, sockets and devices, which are not in the copy.
    pub special: u64,
}

/// A package folder that did not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Skipped {
    pub folder: String,
    pub why: Why,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Why {
    /// It is a link, or a folder above it is one.
    Link,
    /// It is a file or something else, or what is above it is.
    NoFolder,
    /// Another disk begins on the way.
    OtherDisk,
}

pub(super) struct Found {
    pub(super) folder: &'static str,
    pub(super) dir: CheckedDir,
}

/// Those that are there, and those that must not come along. One that is missing is in neither list.
pub(super) fn find(home: &Path) -> SandyardResult<(Vec<Found>, Vec<Skipped>)> {
    let (mut found, mut skipped) = (vec![], vec![]);
    let start = anchor(home)?;
    for folder in FOLDERS {
        match open(&start, Path::new(folder)).map_err(at(&home.join(folder)))? {
            Way::Missing => (),
            Way::Skip(why) => skipped.push(Skipped {
                folder: folder.into(),
                why,
            }),
            Way::There(seen) => {
                let dir = open_checked_dir(home, Path::new(folder))?;
                if inode(&seen)? != (dir.dev(), dir.ino()) {
                    return Err(at(&home.join(folder))(refuse("The folder has changed.")));
                }
                found.push(Found { folder, dir });
            }
        }
    }
    Ok((found, skipped))
}

enum Way {
    There(File),
    Missing,
    Skip(Why),
}

fn open(home: &File, folder: &Path) -> SandyardResult<Way> {
    let mut dir = home.try_clone().map_err(error)?;
    for name in folder.components() {
        dir = match child(&dir, name.as_os_str().as_ref()) {
            Ok(next) => next,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Way::Missing),
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Ok(Way::Skip(Why::Link)),
            Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
                return Ok(Way::Skip(Why::OtherDisk));
            }
            Err(e) => return Err(error(e)),
        };
        let info = dir.metadata().map_err(error)?;
        if !info.is_dir() {
            return Ok(Way::Skip(Why::NoFolder));
        }
        owned(&info)?;
    }
    Ok(Way::There(dir))
}

/// Copies one folder into the new home, in a yard that sees only this folder.
pub(super) fn copy(job: &Job, home: &CheckedDir, found: Found) -> SandyardResult<Package> {
    let folder = Path::new(found.folder);
    let mut dir = File::from(home.as_fd().try_clone_to_owned().map_err(error)?);
    for name in folder.components() {
        let Component::Normal(name) = name else {
            return Err(refuse("Wrong name of a package folder."));
        };
        let name = Path::new(name);
        match mkdir(&dir, name) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(error(e)),
            _ => dir = child(&dir, name).map_err(error)?,
        }
    }
    let shown = found.dir.path().to_path_buf();
    let to = open_checked_dir(&job.folder.join(HOME), folder)?;
    job.duplicate(found.dir, to, &shown)?;
    let mut package = Package {
        folder: found.folder.into(),
        amount: Amount::default(),
        special: 0,
    };
    settle(&dir, 0, &mut package).map_err(at(&shown))?;
    Ok(package)
}

/// Counts the copy, and takes out the notes of Maven and what is no file, no folder and no link.
fn settle(dir: &File, depth: usize, package: &mut Package) -> SandyardResult<()> {
    if depth > work::MAX_DEPTH {
        return Err(refuse("The package folder is too deep."));
    }
    for name in work::entries(dir)? {
        let path = pinned(dir).join(&name);
        let info = fs::symlink_metadata(&path).map_err(error)?;
        let kind = info.file_type();
        let is_note = package.folder == MAVEN && is_note_of_maven(&name);
        if kind.is_dir() {
            package.amount.add(&info);
            let inner = child(dir, Path::new(&name)).map_err(error)?;
            settle(&inner, depth + 1, package)?;
        } else if is_note
            || kind.is_fifo()
            || kind.is_socket()
            || kind.is_char_device()
            || kind.is_block_device()
        {
            // Go takes the right to write away from its folders, and they stay like that.
            let mode = dir.metadata().map_err(error)?.mode() & 0o7777;
            let may_write = |mode| fs::set_permissions(pinned(dir), Permissions::from_mode(mode));
            may_write(mode | 0o700).map_err(error)?;
            let removed = fs::remove_file(&path);
            may_write(mode).map_err(error)?;
            removed.map_err(error)?;
            package.special += u64::from(!is_note);
        } else {
            package.amount.add(&info);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkpoint::walk_usage;
    use crate::test::copy::tests::{folder, made, write};
    use crate::update::tests::{Case, tree};
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    fn home(case: &Case) -> PathBuf {
        case.spec.layout.yard_home.clone()
    }

    fn mode(path: &Path, mode: u32) {
        fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn each_package_folder_is_copied_whole_and_nothing_beside_it() {
        let case = Case::new();
        let home = home(&case);
        // Not taken from the list, so that a wrong name there does not change this test too.
        let five = [
            ".cargo/registry",
            "go/pkg/mod",
            ".cache/uv",
            ".local/share/pnpm",
            ".m2/repository",
        ];
        for name in five {
            write(home.join(name).join("pkg/file"), name);
        }
        for beside in [
            ".cargo/credentials.toml",
            ".npmrc",
            ".m2/settings.xml",
            "go/env",
            ".cache/x",
        ] {
            write(home.join(beside), "marker");
        }
        let go = home.join("go/pkg/mod/pkg");
        mode(&go.join("file"), 0o444);
        mode(&go, 0o555);
        // The link stays a link, and a second name of a file outside is a file of its own.
        symlink("../credentials.toml", home.join(".cargo/registry/link")).unwrap();
        fs::hard_link(home.join(".npmrc"), home.join(".cache/uv/hard")).unwrap();
        crate::work::tests::pipe(&home.join(".m2/repository/pkg/pipe"));
        let before = tree(&home);
        let test = made(&case);
        let new = folder(&case).join(HOME);
        // The control is in `before`: each marker is in the agent's home.
        let markers = |all: &std::collections::BTreeMap<_, (_, Vec<u8>)>| -> Vec<PathBuf> {
            let marked = all.iter().filter(|(_, (_, text))| text == b"marker");
            marked
                .map(|(path, _): (&PathBuf, _)| path.clone())
                .collect()
        };
        assert_eq!(markers(&before).len(), 6);
        // The second name of `.npmrc` that the agent has put into the folder of uv.
        assert_eq!(markers(&tree(&new)), [Path::new(".cache/uv/hard")]);
        let mut expected = vec![];
        for name in five {
            let mut agent = tree(&home.join(name));
            agent.remove(Path::new("pkg/pipe"));
            assert_eq!(tree(&new.join(name)), agent, "{name}");
            expected.push(name);
        }
        let folders: Vec<_> = test.packages.iter().map(|p| &*p.folder).collect();
        assert_eq!((folders, &*test.skipped), (expected, &[][..]));
        let special: Vec<_> = test.packages.iter().map(|p| p.special).collect();
        assert_eq!(special, [0, 0, 0, 0, 1]);
        assert_eq!(test.packages[0].amount.files, 2);
        // Only the five and what is above them.
        let all = tree(&new);
        let known = |path: &PathBuf| {
            let mut folders = five.iter().map(Path::new);
            folders.any(|name| path.starts_with(name) || name.starts_with(path))
        };
        assert!(all.keys().all(known), "{all:?}");
        let link = fs::read_link(new.join(".cargo/registry/link")).unwrap();
        assert_eq!(link, Path::new("../credentials.toml"));
        let number = |path: PathBuf| fs::metadata(path).unwrap().ino();
        assert_ne!(
            number(new.join(".cache/uv/hard")),
            number(home.join(".npmrc"))
        );
        assert_eq!(tree(&home), before);
        mode(&go, 0o755);
        mode(&new.join("go/pkg/mod/pkg"), 0o755);
    }

    /// Maven notes there which address it has asked. The same names in the folder of another tool are
    /// packages, and so is everything else of Maven.
    #[test]
    fn the_notes_of_maven_about_its_servers_stay_with_the_agent() {
        let case = Case::new();
        let home = home(&case);
        let address = "https\\://maker\\:made-up@packages.example/maven";
        let notes = [
            "resolver-status.properties",
            "org/a/1.0/a-1.0.jar.lastUpdated",
            "org/a/resolver-status.properties",
        ];
        let packages = [
            "org/a/1.0/a-1.0.jar",
            "org/a/1.0/_remote.repositories",
            "org/a/maven-metadata-central.xml",
            "org/lastUpdated/resolver-status.properties.jar",
            "org/b.lastUpdated/b.jar",
        ];
        for folder in [MAVEN, ".cargo/registry"] {
            for name in notes.iter().chain(&packages) {
                write(home.join(folder).join(name), address);
            }
        }
        // Nobody may write in this one.
        let locked = home.join(MAVEN).join("org/a/1.0");
        mode(&locked, 0o555);
        let before = tree(&home);
        let test = made(&case);
        let new = folder(&case).join(HOME);
        let files = |folder: &str| -> Vec<PathBuf> {
            let all = tree(&new.join(folder));
            let files = all.into_iter().filter(|(_, (_, text))| !text.is_empty());
            files.map(|(path, _)| path).collect()
        };
        let sorted = |mut names: Vec<&str>| -> Vec<PathBuf> {
            names.sort_by(|a, b| Path::new(a).cmp(Path::new(b)));
            names.into_iter().map(PathBuf::from).collect()
        };
        assert_eq!(files(MAVEN), sorted(packages.to_vec()));
        assert_eq!(
            files(".cargo/registry"),
            sorted([&notes[..], &packages].concat())
        );
        let counted: Vec<_> = test
            .packages
            .iter()
            .map(|p| (p.amount.files, p.special))
            .collect();
        assert_eq!(counted, [(8, 0), (5, 0)]);
        assert_eq!(tree(&home), before);
        for locked in [locked, new.join(MAVEN).join("org/a/1.0")] {
            assert_eq!(fs::metadata(&locked).unwrap().mode() & 0o777, 0o555);
            mode(&locked, 0o755);
        }
    }

    #[test]
    fn a_link_a_file_or_nothing_on_the_way_brings_nothing() {
        let case = Case::new();
        let home = home(&case);
        let outside = home.with_file_name("outside");
        write(outside.join("registry/marker"), "marker");
        write(outside.join("uv/marker"), "marker");
        symlink(&outside, home.join(".cargo")).unwrap();
        fs::create_dir_all(home.join(".cache")).unwrap();
        symlink(outside.join("uv"), home.join(".cache/uv")).unwrap();
        write(home.join("go/pkg"), "a file");
        fs::create_dir_all(home.join(".m2/repository")).unwrap();
        // Control: an ordinary program goes through these links.
        for name in [".cargo/registry/marker", ".cache/uv/marker"] {
            assert_eq!(fs::read_to_string(home.join(name)).unwrap(), "marker");
        }
        let test = made(&case);
        let skipped: Vec<_> = test.skipped.iter().map(|s| (&*s.folder, s.why)).collect();
        let expected = [
            (".cargo/registry", Why::Link),
            ("go/pkg/mod", Why::NoFolder),
            (".cache/uv", Why::Link),
        ];
        assert_eq!(skipped, expected);
        assert_eq!(test.packages.len(), 1);
        assert_eq!(test.packages[0].amount.files, 0);
        let new = tree(&folder(&case).join(HOME));
        let names: Vec<_> = new.keys().filter(|p| **p != PathBuf::new()).collect();
        assert_eq!(names, [Path::new(".m2"), Path::new(".m2/repository")]);
    }

    #[test]
    fn the_packages_count_for_the_free_disk() {
        let case = Case::new();
        let package = home(&case).join(".cache/uv/large");
        write(package.clone(), &"x".repeat(1 << 20));
        let (found, _) = find(&home(&case)).unwrap();
        let copy = open_checked_dir(
            &case.spec.layout.yard_dir,
            Path::new(case.copy().file_name().unwrap()),
        );
        let copy = copy.unwrap();
        let alone = walk_usage(&copy).unwrap();
        let all = crate::test::copy::usage(&copy, &found).unwrap();
        assert!(all.bytes >= alone.bytes + (1 << 20), "{alone:?} {all:?}");
        // The folder and the file.
        assert_eq!(all.entries, alone.entries + 2);
    }
}
