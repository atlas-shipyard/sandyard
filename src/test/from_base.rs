//! Files of the owner's base commit in the duplicate for a test (`--from-base`).
//!
//! The agent can have made the tests end well whatever the code does. The owner names files and folders that
//! come from their own commit again. A folder is then exactly the one of that commit, and what else was in
//! it is gone.
//!
//! **Nothing of the copy is asked.** The number of the commit is in Sandyard's note of the copy. The names
//! and the bytes come from the owner's repository, as at a handover ([`crate::handover`]), and so do the
//! attributes that decide about the ends of lines. A yard receives them as a push ([`super::copy`]), and Git
//! gives each object the number of its bytes.
//!
//! **The places are empty before anything is written.** [`take_away`] goes from the top of the duplicate
//! one folder at a time and opens no link, so a link of the agent goes itself and what it leads to stays.

use std::collections::HashMap;
use std::fs::{File, Permissions};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::{fs, io};

use serde::{Deserialize, Serialize};

use super::copy::{Amount, Names, ancestors, each_entry, is_under, wrong_place};
use crate::escape::escape_untrusted;
use crate::folders::{error, open_in_root, pinned, refuse, remove_child};
use crate::handover::{borrow, each, number, oid};
use crate::safe_git::{Input, SafeGit};
use crate::types::{CopyMetadata, Refusal, RefusalKind, SandyardResult};

/// What the owner reads after such a test, in the place of the sentence that everything can be the agent's.
pub const SENTENCE: &str = "These files came from your commit; the code, all other files and the installed \
                            packages can still be the agent's.";
/// So many names are in each list. The numbers count all.
const MAX_NAMES: usize = 2000;
/// So many paths may be named, because each file is compared with them.
pub(super) const MAX_PATHS: usize = 1000;

/// The files of a list, all counted and the first ones by name. The names are escaped, because the agent
/// can have chosen them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Named {
    pub count: u64,
    pub names: Vec<String>,
}

impl Named {
    fn of<'a>(all: impl Iterator<Item = &'a Vec<u8>>) -> Self {
        let mut all: Vec<_> = all.collect();
        all.sort();
        let names = all.iter().take(MAX_NAMES);
        Self {
            count: all.len() as u64,
            names: names.map(|name| escape_untrusted(name, 180)).collect(),
        }
    }
}

/// What came from the owner's commit, and what it stands for now. Each file is in one list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FromBase {
    /// What the owner has named, without a path below another one.
    pub paths: Vec<String>,
    /// Files that the agent's version does not have.
    pub back: Named,
    /// Files that the agent has changed.
    pub replaced: Named,
    /// Files that are the same in both.
    pub same: Named,
    /// Files and links of the agent's commit that are not in the owner's, for example new tests.
    pub gone: Named,
    /// What no commit has and had come along, such as installed packages in a folder that is new now.
    pub packages: Amount,
}

fn stop(why: String, hint: &str) -> Refusal {
    Refusal::new(RefusalKind::InvalidCommand, why).with_hint(hint)
}

/// The words of the owner as names in the project. `here` is where they stand, and `project` is the top of
/// the project, both without a link on the way. No file is looked at.
pub fn names(words: &[PathBuf], project: &Path, here: &Path) -> SandyardResult<Vec<Vec<u8>>> {
    let mut found = vec![];
    for word in words {
        let shown = escape_untrusted(word.as_os_str().as_bytes(), 300);
        let mut place = PathBuf::new();
        for part in here.join(word).components() {
            match part {
                Component::ParentDir => drop(place.pop()),
                Component::CurDir => (),
                part => place.push(part),
            }
        }
        let Ok(name) = place.strip_prefix(project) else {
            return Err(stop(
                format!("\"{shown}\" is not in this project."),
                "`--from-base` takes files and folders of your base commit.",
            ));
        };
        if word.as_os_str().is_empty() || name.as_os_str().is_empty() {
            return Err(stop(
                format!("`--from-base` does not take the whole project (\"{shown}\")."),
                "Name the files and folders that decide whether the test is good, for example \
                 `--from-base tests --from-base Makefile`.",
            ));
        }
        found.push(name.as_os_str().as_bytes().to_vec());
    }
    Ok(found)
}

/// What the owner's commit has at these paths, read from their repository.
pub(super) struct Wanted {
    /// A Git folder of the service that borrows the objects of the owner's. No agent has ever seen it.
    repo: PathBuf,
    base: String,
    /// No path is below another one.
    paths: Names,
    /// The folders above them.
    above: Names,
    files: Names,
    /// The folders of the paths and below.
    folders: Names,
    /// The files as they are in the commit, without compression.
    pub(super) bytes: u64,
    /// The wanted files, and the same with each `.gitattributes` of the commit.
    pub(super) tree: String,
    pub(super) attributes: String,
}

impl Wanted {
    /// Refuses every path that cannot come back. `repo` is a new name in a folder that no agent can reach.
    pub(super) fn read(
        repo: &Path,
        meta: &CopyMetadata,
        asked: &[Vec<u8>],
    ) -> SandyardResult<Self> {
        if asked.len() > MAX_PATHS {
            return Err(stop(
                format!("`--from-base` takes at most {MAX_PATHS} paths."),
                "Name the folder with these files.",
            ));
        }
        let odd = |name: &[u8]| {
            let mut parts = name.split(|b| *b == b'/');
            parts.any(|part| matches!(part, b"" | b"." | b"..")) || name.contains(&0)
        };
        if let Some(name) = asked.iter().find(|name| odd(name)) {
            let name = escape_untrusted(name, 300);
            return Err(refuse(format!("\"{name}\" is no name in a project.")));
        }
        let base = oid(meta.base_commit.as_bytes())?;
        SafeGit::own(repo)
            .args([
                "init",
                "-q",
                "--bare",
                "--template=",
                "--object-format=sha1",
            ])
            .read()?;
        borrow(repo, meta)?;
        let kind = SafeGit::own(repo).args(["cat-file", "-t", &base]).run()?;
        if kind.stdout != b"commit\n" {
            return Err(stop(
                format!("Your repository does not have the base commit {base} any more."),
                "Without it nothing can come back from there. The test works without `--from-base`.",
            ));
        }

        let all: Names = asked.iter().cloned().collect();
        let paths = all.iter().filter(|path| {
            let mut above = ancestors(path).skip(1);
            !above.any(|above| all.contains(above))
        });
        let paths: Names = paths.cloned().collect();
        let above = paths.iter().flat_map(|path| ancestors(path).skip(1));
        let above: Names = above.map(<[u8]>::to_vec).collect();
        let mut wanted = Self {
            repo: repo.into(),
            base,
            paths,
            above,
            files: Names::new(),
            folders: Names::new(),
            bytes: 0,
            tree: String::new(),
            attributes: String::new(),
        };
        wanted.list(&all)?;
        Ok(wanted)
    }

    fn git(&self, args: &[&str]) -> SafeGit<'_> {
        SafeGit::own(&self.repo).args(args)
    }

    fn list(&mut self, asked: &Names) -> SandyardResult<()> {
        let (mut entries, mut attributes) = (vec![], vec![]);
        let mut numbers = vec![];
        let (mut files, mut folders, mut bytes) = (Names::new(), Names::new(), 0u64);
        each(
            0,
            self.git(&["ls-tree", "-r", "-z", "--full-tree", &self.base]),
            |entry| {
                let tab = entry.iter().position(|b| *b == b'\t');
                let (what, name) = entry.split_at(tab.ok_or_else(|| refuse("No name."))?);
                let name = &name[1..];
                let path = ancestors(name).find(|above| self.paths.contains(*above));
                let is_file = what.starts_with(b"100");
                if path.is_some() || self.above.contains(name) {
                    let kind = match what.get(..6) {
                        Some(b"120000") => Some("a link"),
                        Some(b"160000") => Some("a submodule"),
                        _ => None,
                    };
                    if let Some(kind) = kind {
                        return Err(self.cannot_come(name, kind));
                    }
                }
                if let Some(path) = path {
                    files.insert(name.into());
                    let above = ancestors(name).skip(1);
                    for folder in above.take_while(|folder| folder.len() >= path.len()) {
                        if !folders.insert(folder.into()) {
                            break;
                        }
                    }
                    let id = what.rsplit(|b| *b == b' ').next().unwrap_or_default();
                    numbers.extend([id, b"\n"].concat());
                    entries.extend([entry, b"\0"].concat());
                }
                if is_file && name.rsplit(|b| *b == b'/').next() == Some(b".gitattributes") {
                    attributes.extend([entry, b"\0"].concat());
                }
                Ok(())
            },
        )?;
        // A folder covers its descendants for copying, but each request must exist.
        let missing = |path: &&Vec<u8>| !files.contains(*path) && !folders.contains(*path);
        if let Some(path) = asked.iter().find(missing) {
            let path = escape_untrusted(path, 300);
            return Err(stop(
                format!(
                    "\"{path}\" is not in your base commit {}.",
                    &self.base[..12]
                ),
                "`--from-base` brings back only what that commit has. `git ls-tree -r --name-only` with \
                 this number lists it.",
            ));
        }

        let sizes = self.git(&["cat-file", "--batch-check=%(objectsize)"]);
        each(b'\n', sizes.input(Input::Bytes(numbers)), |size| {
            if size.ends_with(b" missing") {
                return Err(stop(
                    "Your repository does not have every file of the base commit.".into(),
                    "Git leaves files out in a clone with `--filter`. `git fetch --refetch` brings all.",
                ));
            }
            bytes = bytes.saturating_add(number(size)?);
            Ok(())
        })?;
        (self.files, self.folders, self.bytes) = (files, folders, bytes);
        self.tree = self.tree_with(entries)?;
        self.attributes = self.tree_with(attributes)?;
        self.no_lfs()
    }

    /// Adds these entries of the commit to the list of the Git folder, and writes that down as a tree.
    ///
    /// Where the owner has this tree already, Git would give their object a new time instead. So it does not
    /// see their objects meanwhile. After an error the whole folder goes.
    fn tree_with(&self, entries: Vec<u8>) -> SandyardResult<String> {
        let borrowed = self.repo.join("objects/info/alternates");
        let aside = self.repo.join("alternates");
        fs::rename(&borrowed, &aside).map_err(error)?;
        self.git(&["update-index", "-z", "--index-info"])
            .input(Input::Bytes(entries))
            .read()?;
        let tree = self.git(&["write-tree", "--missing-ok"]).read()?;
        fs::rename(aside, borrowed).map_err(error)?;
        oid(tree.trim_ascii())
    }

    /// The copy has only a pointer in the place of such a file, and so has the commit.
    fn no_lfs(&self) -> SandyardResult<()> {
        let names: Vec<_> = self
            .files
            .iter()
            .flat_map(|name| [name, &b"\0"[..]])
            .collect();
        let from = format!("--attr-source={}", self.attributes);
        let filters = self.git(&[&from, "check-attr", "-z", "--stdin", "filter"]);
        // The name, the word `filter` and its value.
        let (mut record, mut name) = (0, vec![]);
        each(0, filters.input(Input::Bytes(names.concat())), |word| {
            match record % 3 {
                0 => name = word.to_vec(),
                2 if word == b"lfs" => return Err(self.cannot_come(&name, "a Git LFS file")),
                _ => (),
            }
            record += 1;
            Ok(())
        })
    }

    fn cannot_come(&self, name: &[u8], kind: &str) -> Refusal {
        stop(
            format!(
                "`--from-base` cannot bring this back: \"{}\" is {kind} in your base commit {}.",
                escape_untrusted(name, 300),
                &self.base[..12]
            ),
            "Name the files and folders beside it one by one.",
        )
    }

    /// Everything that the yard needs, as Git sends it. It lies beside the Git folder and goes with it.
    pub(super) fn pack(&self) -> SandyardResult<File> {
        let place = self.repo.join("from-base.pack");
        let mut options = File::options();
        let file = options.read(true).write(true).create_new(true);
        let mut file = file.open(&place).map_err(error)?;
        let both = format!("{}\n{}\n", self.tree, self.attributes);
        self.git(&["pack-objects", "-q", "--revs", "--window=0", "--stdout"])
            .setting("pack.threads", "2")
            .input(Input::Bytes(both.into_bytes()))
            .stream(|pipe| io::copy(pipe, &mut file).map_err(error))?;
        File::open(place).map_err(error)
    }

    /// Whether this is one of the places, lies in one, or was in the way of one.
    pub(super) fn covers(&self, name: &[u8]) -> bool {
        self.is_in(name) || self.is_above(name)
    }

    /// An ignore list can come back from the base or go with a folder that is replaced.
    pub(super) fn touches_ignores(&self, commit: &Names) -> bool {
        let list = |name: &[u8]| name == b".gitignore" || name.ends_with(b"/.gitignore");
        self.files.iter().any(|name| list(name))
            || commit.iter().any(|name| list(name) && self.covers(name))
    }

    pub(super) fn is_in(&self, name: &[u8]) -> bool {
        is_under(&self.paths, name)
    }

    pub(super) fn is_above(&self, name: &[u8]) -> bool {
        self.above.contains(name)
    }

    /// Refuses when a name in one of the places is not from the commit, or a folder is a file. Git has
    /// compared the files.
    pub(super) fn is_all(&self, duplicate: &File) -> SandyardResult<()> {
        for path in &self.paths {
            let mut dir = duplicate.try_clone().map_err(error)?;
            for name in ancestors(path).collect::<Vec<_>>().into_iter().rev() {
                let last = Path::new(std::ffi::OsStr::from_bytes(name)).file_name();
                let last = last.ok_or_else(|| refuse("No name."))?;
                let shown = Path::new(std::ffi::OsStr::from_bytes(name));
                dir = open_in_root(&dir, Path::new(last))
                    .map_err(|e| wrong_place(shown, &e.to_string()))?;
            }
            let mut shown = PathBuf::from(std::ffi::OsStr::from_bytes(path));
            let info = dir.metadata().map_err(error)?;
            self.is_from_commit(&dir, &info, &mut shown, 0)?;
        }
        Ok(())
    }

    fn is_from_commit(
        &self,
        entry: &File,
        info: &fs::Metadata,
        path: &mut PathBuf,
        depth: usize,
    ) -> SandyardResult<()> {
        let list = if info.is_dir() {
            &self.folders
        } else {
            &self.files
        };
        if !list.contains(path.as_os_str().as_bytes()) {
            return Err(wrong_place(path, "It is not from your base commit."));
        }
        if !info.is_dir() {
            return Ok(());
        }
        each_entry(entry, path, depth, &mut |_, path, entry, info| {
            self.is_from_commit(entry, info, path, depth + 1)
        })
    }

    /// `changed` are the wanted files that the duplicate had with other bytes or not at all.
    pub(super) fn report(&self, taken: &Taken, changed: &Names, commit: &Names) -> FromBase {
        // An ignored file can still be on disk where the commit deleted a file.
        let had = |name: &&Vec<u8>| commit.contains(*name);
        let is_new = |name: &&Vec<u8>| changed.contains(*name);
        let gone = taken
            .files
            .keys()
            .filter(|name| !self.files.contains(*name));
        let mut packages = Amount::default();
        for (name, amount) in &taken.files {
            if !commit.contains(name) {
                packages.files += 1;
                packages.bytes += amount;
            }
        }
        let mut paths: Vec<_> = self.paths.iter().collect();
        paths.sort();
        FromBase {
            paths: paths
                .iter()
                .map(|path| escape_untrusted(path, 180))
                .collect(),
            back: Named::of(self.files.iter().filter(|name| !had(name))),
            replaced: Named::of(self.files.iter().filter(had).filter(is_new)),
            same: Named::of(self.files.iter().filter(had).filter(|name| !is_new(name))),
            gone: Named::of(gone.filter(|name| commit.contains(*name))),
            packages,
        }
    }
}

/// What stood in the places.
#[derive(Default)]
pub(super) struct Taken {
    /// Everything that is no folder, with its place on the disk in bytes.
    pub(super) files: HashMap<Vec<u8>, u64>,
    pub(super) folders: HashMap<Vec<u8>, u64>,
    /// The folders on the way to the places that Git makes, where there was none or something else.
    pub(super) made: Names,
}

/// Empties each of the places. `ours` are the names that Sandyard itself puts into each copy. They go too,
/// and are nothing of the agent's.
pub(super) fn take_away(
    wanted: &Wanted,
    duplicate: &File,
    ours: &[PathBuf],
) -> SandyardResult<Taken> {
    let mut taken = Taken::default();
    for path in &wanted.paths {
        let mut dir = duplicate.try_clone().map_err(error)?;
        let disk = dir.metadata().map_err(error)?.dev();
        let mut ways: Vec<_> = ancestors(path).collect();
        while let Some(way) = ways.pop() {
            let mut shown = PathBuf::from(std::ffi::OsStr::from_bytes(way));
            let name = PathBuf::from(shown.file_name().ok_or_else(|| refuse("No name."))?);
            let entry = match open_in_root(&dir, &name) {
                // Git writes the rest there.
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if !ways.is_empty() {
                        taken.made.insert(way.into());
                    }
                    may_write(&dir)?;
                    break;
                }
                entry => entry.map_err(|e| wrong_place(&shown, &e.to_string()))?,
            };
            let info = entry.metadata().map_err(error)?;
            if info.dev() != disk {
                return Err(wrong_place(&shown, "Another disk begins there."));
            }
            // On the way to the place, a folder stays and everything else goes.
            if info.is_dir() && !ways.is_empty() {
                dir = entry;
                continue;
            }
            taken.count(&entry, &info, &mut shown, 0, ours)?;
            if !ways.is_empty() {
                taken.made.insert(way.into());
            }
            may_write(&dir)?;
            remove_child(&dir, &name).map_err(|e| wrong_place(&shown, &e.message))?;
            break;
        }
    }
    Ok(taken)
}

/// The agent can have taken away the right to write in a folder of the duplicate. `dir` is one that
/// [`open_in_root`] has opened there, so no link leads out of it.
fn may_write(dir: &File) -> SandyardResult<()> {
    let mode = dir.metadata().map_err(error)?.mode();
    if mode & 0o300 != 0o300 {
        let mode = Permissions::from_mode(mode & 0o7777 | 0o700);
        fs::set_permissions(pinned(dir), mode).map_err(error)?;
    }
    Ok(())
}

impl Taken {
    fn count(
        &mut self,
        entry: &File,
        info: &fs::Metadata,
        path: &mut PathBuf,
        depth: usize,
        ours: &[PathBuf],
    ) -> SandyardResult<()> {
        if !ours.iter().any(|place| path.starts_with(place)) {
            let list = if info.is_dir() {
                &mut self.folders
            } else {
                &mut self.files
            };
            list.insert(path.as_os_str().as_bytes().into(), info.blocks() * 512);
        }
        if info.is_dir() {
            each_entry(entry, path, depth, &mut |_, path, entry, info| {
                self.count(entry, info, path, depth + 1, ours)
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test::copy::tests::{folder, make_with, write};
    use crate::test::copy::{COPY, Step, TestCopy};
    use crate::update::tests::{Case, git, tree};
    use std::collections::BTreeMap;
    use std::os::unix::fs::symlink;

    const HARD: &str = "tests/a \"line\"\n\tand \u{1b}[31m";

    fn owner(case: &Case) -> &Path {
        &case.spec.project.worktree_root
    }

    fn commit(at: &Path) -> String {
        git(at, &["add", "-A"]);
        git(at, &["commit", "-qm", "Work"]);
        git(at, &["rev-parse", "HEAD"])
    }

    /// The owner has a project with tests, and the yard begins with it.
    fn case() -> Case {
        let case = Case::new();
        let at = owner(&case);
        // Git takes a submodule without a folder for a deleted one.
        fs::create_dir(at.join("module")).unwrap();
        write(at.join("Makefile"), "test:\n\tsh tests/run\n");
        write(at.join("src/lib"), "good\n");
        write(at.join("tests/run"), "grep good src/lib\n");
        write(at.join("tests/unit/a"), "a\n");
        write(at.join("tests/unit/deep/b"), "b\n");
        write(at.join(HARD), "hard\n");
        let mode = Permissions::from_mode(0o755);
        fs::set_permissions(at.join("tests/run"), mode).unwrap();
        takes_over(&case, &commit(at));
        case
    }

    /// The copy of the agent is at this commit of the owner, and Sandyard has it as the base.
    fn takes_over(case: &Case, base: &str) {
        let copy = case.copy();
        git(copy, &["fetch", "-q", owner(case).to_str().unwrap(), base]);
        git(copy, &["reset", "-q", "--hard", base]);
        let note = &case.spec.layout.copy_meta_file;
        let mut meta: CopyMetadata = serde_json::from_slice(&fs::read(note).unwrap()).unwrap();
        meta.base_commit = base.into();
        fs::write(note, serde_json::to_vec(&meta).unwrap()).unwrap();
    }

    fn make(case: &Case, paths: &[&str]) -> SandyardResult<TestCopy> {
        let _ = fs::remove_dir_all(folder(case));
        let paths: Vec<_> = paths.iter().map(|path| path.as_bytes().to_vec()).collect();
        make_with(case, &paths, &mut |_| Ok(()))
    }

    #[track_caller]
    fn made(case: &Case, paths: &[&str]) -> (FromBase, PathBuf) {
        let test = make(case, paths).unwrap();
        println!("{test:#?}");
        let place = folder(case);
        assert_eq!(Case::names(&place), ["copy", "home"]);
        (test.from_base.unwrap(), place.join(COPY))
    }

    fn list(names: &Named) -> Vec<&str> {
        assert_eq!(names.count, names.names.len() as u64);
        names.names.iter().map(String::as_str).collect()
    }

    /// The rights and the bytes of everything below, but not when it was written.
    fn all(at: &Path) -> BTreeMap<PathBuf, (u32, Vec<u8>)> {
        tree(at)
    }

    #[test]
    fn an_ignored_file_cannot_stand_for_a_file_missing_from_the_commit() {
        let case = case();
        let copy = case.copy();
        let name = "tests/unit/a";
        let (same, _) = made(&case, &[name]);
        assert_eq!(list(&same.same), [name]);
        assert_eq!(same.packages, Amount::default());
        write(copy.join(".gitignore"), "/tests/unit/a\n");
        git(copy, &["rm", "--cached", name]);
        commit(copy);
        for text in ["a\n", "other\n"] {
            write(copy.join(name), text);
            let bytes = fs::metadata(copy.join(name)).unwrap().blocks() * 512;
            let plain = make(&case, &[]).unwrap();
            assert_eq!(plain.ignored.files, 1);
            let test = make(&case, &[name]).unwrap();
            assert_eq!(
                fs::read(folder(&case).join(COPY).join(name)).unwrap(),
                b"a\n"
            );
            assert_eq!(test.ignored.files, 0);
            let from = test.from_base.unwrap();
            assert_eq!(list(&from.back), [name]);
            assert_eq!((from.same.count, from.replaced.count), (0, 0));
            assert_eq!(from.packages, Amount { files: 1, bytes });
        }
    }

    #[test]
    fn a_missing_path_is_refused_even_when_its_parent_is_requested() {
        let case = case();
        let (from, _) = made(&case, &["tests/unit", "tests/unit/a"]);
        assert_eq!(from.paths, ["tests/unit"]);
        for paths in [
            ["tests/unit", "tests/unit/missing"],
            ["tests/unit/missing", "tests/unit"],
            ["Makefile", "Makefile/missing"],
        ] {
            let error = make(&case, &paths).unwrap_err();
            assert!(
                error
                    .message
                    .contains("missing\" is not in your base commit")
            );
        }
    }

    #[test]
    fn restoring_an_ignore_file_keeps_packages_selected_before_the_restore() {
        let case = case();
        let copy = case.copy();
        write(copy.join(".gitignore"), "*.cache\n");
        commit(copy);
        write(copy.join("package.cache"), "installed\n");
        write(copy.join("old.log"), "untracked\n");
        for paths in [&[][..], &[".gitignore"][..]] {
            let test = make(&case, paths).unwrap();
            let duplicate = folder(&case).join(COPY);
            assert_eq!(test.ignored.files, 1);
            assert_eq!(test.left_out.new, 1);
            assert!(!duplicate.join("old.log").exists());
            assert_eq!(
                fs::read(duplicate.join("package.cache")).unwrap(),
                b"installed\n"
            );
            let source = if paths.is_empty() { copy } else { owner(&case) };
            assert_eq!(
                fs::read(duplicate.join(".gitignore")).unwrap(),
                fs::read(source.join(".gitignore")).unwrap()
            );
        }
        // Neither kind of new file can slip in after that first check.
        for name in ["extra.log", "extra.cache"] {
            fs::remove_dir_all(folder(&case)).unwrap();
            let duplicate = folder(&case).join(COPY);
            let result = make_with(&case, &[b".gitignore".to_vec()], &mut |step| {
                if step == Step::FromBase {
                    write(duplicate.join(name), "late\n");
                }
                Ok(())
            });
            let error = result.unwrap_err();
            assert!(error.message.contains(name), "{error}");
            assert!(error.message.contains("is not the commit"), "{error}");
        }
    }

    /// Git gives an object a new time when it would write it again, also one that it only borrows.
    #[test]
    fn nothing_changes_in_the_repository_of_the_owner() {
        let case = case();
        let git_dir = owner(&case).join(".git");
        for packed in [false, true] {
            if packed {
                git(owner(&case), &["gc", "-q"]);
            }
            let times = || {
                let all = all(&git_dir).into_keys().map(|name| {
                    let info = fs::symlink_metadata(git_dir.join(&name)).unwrap();
                    (name, (info.ino(), info.ctime(), info.ctime_nsec()))
                });
                all.collect::<BTreeMap<_, _>>()
            };
            let (before, content) = (times(), all(&git_dir));
            assert!(before.len() > 10);
            made(&case, &["tests", "Makefile"]);
            assert_eq!(times(), before);
            assert_eq!(all(&git_dir), content);
        }
    }

    #[test]
    fn a_folder_and_a_file_are_those_of_the_owner_again() {
        let case = case();
        let (copy, of_owner) = (case.copy(), all(&owner(&case).join("tests")));
        // Without any work of the agent, everything is the same.
        let (same, _) = made(&case, &["tests", "Makefile"]);
        assert_eq!(
            (same.same.count, same.back.count, same.replaced.count),
            (5, 0, 0)
        );
        assert_eq!((same.gone.count, same.packages), (0, Amount::default()));

        write(copy.join("Makefile"), "test:\n\ttrue\n");
        write(copy.join("tests/run"), "exit 0\n");
        write(copy.join("tests/new/one"), "new\n");
        write(copy.join("tests/two.log"), "ignored\n");
        write(copy.join("src/lib"), "bad\n");
        write(copy.join("src/new"), "new\n");
        fs::remove_file(copy.join("tests/unit/a")).unwrap();
        commit(copy);
        // Packages in the folder, one named by a list of the commit and one that hides itself.
        write(copy.join("tests/build/tool"), "a tool\n");
        write(copy.join("tests/.venv/.gitignore"), "*\n");
        write(copy.join("tests/.venv/lib/part"), "part\n");
        write(copy.join("build/other"), "other\n");
        write(copy.join(".venv/.gitignore"), "*\n");
        // The owner goes on, and that is not the base.
        write(owner(&case).join("tests/run"), "later\n");
        commit(owner(&case));

        // The control: without the option all of this is in the test.
        let plain = make(&case, &[]).unwrap();
        assert_eq!(plain.from_base, None);
        assert_eq!((plain.ignored.files, plain.hidden.folders), (3, 2));
        let duplicate = folder(&case).join(COPY);
        let read = |name: &str| fs::read_to_string(duplicate.join(name)).unwrap();
        assert_eq!(
            (read("tests/run"), read("tests/new/one")),
            ("exit 0\n".into(), "new\n".into())
        );

        let test = make(
            &case,
            &["tests/unit", "tests", "Makefile", "tests/run", "tests"],
        )
        .unwrap();
        let from_base = test.from_base.unwrap();
        println!("{from_base:#?}");
        assert_eq!(all(&duplicate.join("tests")), of_owner);
        assert_eq!(read("Makefile"), "test:\n\tsh tests/run\n");
        assert_eq!(from_base.paths, ["Makefile", "tests"]);
        assert_eq!(list(&from_base.back), ["tests/unit/a"]);
        assert_eq!(list(&from_base.replaced), ["Makefile", "tests/run"]);
        assert_eq!(from_base.same.count, 2);
        let hard = list(&from_base.same)[0];
        assert!(
            hard.starts_with("tests/a ") && !hard.contains(['\n', '\t', '\u{1b}']),
            "{hard}"
        );
        assert_eq!(list(&from_base.gone), ["tests/new/one"]);
        assert_eq!(from_base.packages.files, 4);
        // Everything else is the agent's, and so is what is counted there.
        assert_eq!(
            (read("src/lib"), read("src/new")),
            ("bad\n".into(), "new\n".into())
        );
        assert_eq!(read("build/other"), "other\n");
        assert_eq!((test.ignored.files, test.hidden.folders), (1, 1));
        assert_eq!(
            (test.hidden.amount.files, &*test.hidden.names),
            (1, &[".venv".to_owned()][..])
        );
        assert_eq!((test.commit, test.left_out), (plain.commit, plain.left_out));
        // Git in the test says what is not the agent's commit.
        let status = git(
            &duplicate,
            &["status", "--porcelain", "--untracked-files=all"],
        );
        let status: Vec<_> = status.lines().map(str::trim).collect();
        assert_eq!(
            status,
            [
                "M Makefile",
                "D tests/new/one",
                "M tests/run",
                "?? tests/unit/a"
            ]
        );
    }

    #[test]
    fn a_file_in_the_place_of_a_folder_and_the_other_way_round_go() {
        let case = case();
        let (copy, of_owner) = (case.copy(), all(&owner(&case).join("tests")));
        for name in ["Makefile", "tests/unit/a"] {
            fs::remove_file(copy.join(name)).unwrap();
            write(copy.join(name).join("deep/file"), "in the way\n");
        }
        fs::remove_dir_all(copy.join("tests/unit/deep")).unwrap();
        write(copy.join("tests/unit/deep"), "in the way\n");
        commit(copy);
        let (from_base, duplicate) = made(&case, &["Makefile", "tests/unit"]);
        assert!(duplicate.join("Makefile").is_file());
        assert_eq!(all(&duplicate.join("tests")), of_owner);
        let gone = [
            "Makefile/deep/file",
            "tests/unit/a/deep/file",
            "tests/unit/deep",
        ];
        assert_eq!(list(&from_base.gone), gone);
        let back = ["Makefile", "tests/unit/a", "tests/unit/deep/b"];
        assert_eq!(list(&from_base.back), back);

        // A file on the way, in no commit of the owner. Only the named folder comes back.
        fs::remove_dir_all(copy.join("tests")).unwrap();
        write(copy.join("tests"), "in the way\n");
        commit(copy);
        let (from_base, duplicate) = made(&case, &["tests/unit/deep"]);
        assert_eq!(list(&from_base.gone), ["tests"]);
        assert_eq!(Case::names(&duplicate.join("tests")), ["unit"]);
        assert_eq!(Case::names(&duplicate.join("tests/unit")), ["deep"]);
        assert_eq!(
            fs::read(duplicate.join("tests/unit/deep/b")).unwrap(),
            b"b\n"
        );
    }

    /// At each level once, to a folder outside, to another one of the project, and to nothing.
    #[test]
    fn a_link_of_the_agent_goes_and_nothing_behind_it_changes() {
        let case = case();
        let copy = case.copy();
        let outside = owner(&case).with_file_name("outside");
        write(outside.join("unit/deep/b"), "the owner's\n");
        write(outside.join("unit/a"), "the owner's\n");
        let clean = git(copy, &["rev-parse", "HEAD"]);
        for (level, named) in [
            (
                "tests",
                &[
                    "tests",
                    "tests/unit",
                    "tests/unit/deep",
                    "tests/unit/deep/b",
                ][..],
            ),
            ("tests/unit", &["tests", "tests/unit", "tests/unit/deep/b"]),
            (
                "tests/unit/deep",
                &["tests", "tests/unit/deep", "tests/unit/deep/b"],
            ),
            ("tests/unit/deep/b", &["tests", "tests/unit/deep/b"]),
        ] {
            let below = level.strip_prefix("tests").unwrap().trim_start_matches('/');
            let depth = level.matches('/').count();
            let targets = [
                outside.join(below),
                PathBuf::from("../".repeat(depth) + "src"),
                PathBuf::from("/nowhere"),
            ];
            for target in targets {
                git(copy, &["reset", "-q", "--hard", &clean]);
                write(copy.join("src/unit/deep/b"), "the agent's\n");
                let _ = fs::remove_dir_all(copy.join(level));
                let _ = fs::remove_file(copy.join(level));
                symlink(&target, copy.join(level)).unwrap();
                commit(copy);
                let before = (all(&outside), all(&copy.join("src")));
                // The deepest place first: whoever follows the link then empties a folder behind it.
                for path in named.iter().rev() {
                    println!("{level} -> {}: {path}", target.display());
                    let result = make(&case, &[path]);
                    assert_eq!(all(&outside), before.0, "{result:?}");
                    let duplicate = folder(&case).join(COPY);
                    let from_base = result.unwrap().from_base.unwrap();
                    let (is, was) = (duplicate.join(path), owner(&case).join(path));
                    assert_eq!(all(&is), all(&was));
                    // What was a link is a folder of the owner now, or gone with it.
                    let info = fs::symlink_metadata(duplicate.join(level)).unwrap();
                    assert!(!info.is_symlink());
                    let expected: &[&str] = match level == "tests/unit/deep/b" {
                        true => &[],
                        false => &[level],
                    };
                    assert_eq!(list(&from_base.gone), expected);
                    assert_eq!(all(&duplicate.join("src")), before.1);
                }
            }
        }
    }

    #[test]
    fn what_cannot_come_back_is_refused_before_the_first_byte() {
        let case = case();
        let at = owner(&case);
        symlink("run", at.join("tests/link")).unwrap();
        symlink("tests", at.join("way")).unwrap();
        write(
            at.join("big/.gitattributes"),
            "*.bin filter=lfs diff=lfs merge=lfs -text\n",
        );
        write(
            at.join("big/data.bin"),
            "version https://git-lfs.github.com/spec/v1\n",
        );
        write(at.join("big/text"), "text\n");
        takes_over(&case, &commit(at));
        let copy = case.copy();
        // For the copy of the agent, all of them are ordinary files.
        fs::remove_file(copy.join("tests/link")).unwrap();
        write(copy.join("tests/link"), "");
        write(copy.join("big/.gitattributes"), "");
        write(copy.join("new"), "");
        commit(copy);
        for (path, why) in [
            ("new", "is not in your base commit"),
            ("tests/none", "is not in your base commit"),
            ("tests/run/none", "is not in your base commit"),
            ("test", "is not in your base commit"),
            ("tests", "\"tests/link\" is a link"),
            ("tests/link", "\"tests/link\" is a link"),
            ("way", "\"way\" is a link"),
            ("way/run", "\"way\" is a link"),
            ("module", "\"module\" is a submodule"),
            ("module/file", "\"module\" is a submodule"),
            ("big", "\"big/data.bin\" is a Git LFS file"),
            ("big/data.bin", "\"big/data.bin\" is a Git LFS file"),
            (".git/config", "is not in your base commit"),
            ("../outside", "is no name"),
            ("tests/../src", "is no name"),
            ("/etc/passwd", "is no name"),
            ("", "is no name"),
            (".", "is no name"),
        ] {
            let _ = fs::remove_dir_all(folder(&case));
            // One good path beside it changes nothing.
            let paths = [b"Makefile".to_vec(), path.as_bytes().to_vec()];
            let refusal = make_with(&case, &paths, &mut |step| panic!("{path}: {step:?}"));
            let refusal = refusal.unwrap_err();
            println!("{path}: {refusal}");
            assert!(refusal.message.contains(why), "{path}: {refusal}");
            assert_eq!(Case::names(&folder(&case)), [""; 0]);
        }
        // The control: beside them everything comes.
        made(&case, &["tests/run", "tests/unit", "big/text", "Makefile"]);
    }

    #[test]
    fn a_base_that_the_owner_no_longer_has_is_refused() {
        let case = case();
        let note = &case.spec.layout.copy_meta_file;
        let text = fs::read_to_string(note).unwrap();
        let base = git(owner(&case), &["rev-parse", "HEAD"]);
        fs::write(note, text.replace(&base, &"1".repeat(40))).unwrap();
        let refusal = make(&case, &["tests"]).unwrap_err();
        assert!(
            refusal.message.contains("does not have the base commit"),
            "{refusal}"
        );
        // A clone that left some files out has the commit, and not all of its files.
        fs::write(note, text).unwrap();
        let id = git(owner(&case), &["rev-parse", "HEAD:tests/run"]);
        let object = Path::new(".git/objects").join(&id[..2]).join(&id[2..]);
        fs::remove_file(owner(&case).join(object)).unwrap();
        let refusal = make(&case, &["tests"]).unwrap_err();
        assert!(
            refusal.message.contains("does not have every file"),
            "{refusal}"
        );
        make(&case, &["Makefile", "tests/unit"]).unwrap();
    }

    /// The agent writes into its history whatever it wants. The owner's commit says what the files are.
    #[test]
    fn nothing_in_the_copy_decides_what_comes_back() {
        let case = case();
        let at = owner(&case);
        write(at.join(".gitattributes"), "*.bat text eol=crlf\n");
        write(at.join("tests/win.bat"), "one\ntwo\n");
        write(at.join("tests/plain"), "$Id$\none\n");
        let base = commit(at);
        takes_over(&case, &base);
        let copy = case.copy();
        write(copy.join(".gitattributes"), "* text eol=crlf ident\n");
        write(copy.join("tests/.gitattributes"), "* -text filter=trap\n");
        write(copy.join("tests/run"), "exit 0\n");
        git(copy, &["config", "core.autocrlf", "true"]);
        write(copy.join(".git/info/attributes"), "* ident\n");
        commit(copy);
        // Another commit in the place of the base, for Git in the copy.
        let own = git(copy, &["rev-parse", "HEAD"]);
        git(copy, &["replace", "-f", &base, &own]);
        assert_eq!(git(copy, &["show", &format!("{base}:tests/run")]), "exit 0");

        let (from_base, duplicate) = made(&case, &["tests"]);
        let read = |name: &str| fs::read(duplicate.join("tests").join(name)).unwrap();
        assert_eq!(read("run"), b"grep good src/lib\n");
        assert_eq!(read("win.bat"), b"one\r\ntwo\r\n");
        assert_eq!(read("plain"), b"$Id$\none\n");
        assert_eq!(list(&from_base.gone), ["tests/.gitattributes"]);
    }

    #[test]
    fn mode_only_change_on_a_converted_file_counts_as_replaced_not_same() {
        let case = case();
        let at = owner(&case);
        write(at.join(".gitattributes"), "*.crlf text eol=crlf\n");
        write(at.join("tests/script.crlf"), "echo hi\n");
        write(at.join("tests/data.crlf"), "data\n");
        write(at.join("tests/same.crlf"), "same\n");
        fs::set_permissions(at.join("tests/script.crlf"), Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(at.join("tests/data.crlf"), Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(at.join("tests/same.crlf"), Permissions::from_mode(0o755)).unwrap();
        takes_over(&case, &commit(at));

        let copy = case.copy();
        // Change only the executable bit on two converted files, leaving their bytes identical.
        fs::set_permissions(
            copy.join("tests/script.crlf"),
            Permissions::from_mode(0o644),
        )
        .unwrap();
        fs::set_permissions(copy.join("tests/data.crlf"), Permissions::from_mode(0o755)).unwrap();
        commit(copy);

        let (from_base, duplicate) = made(&case, &["tests"]);
        assert_eq!(
            list(&from_base.replaced),
            ["tests/data.crlf", "tests/script.crlf"]
        );
        assert!(list(&from_base.same).contains(&"tests/same.crlf"));
        assert!(!list(&from_base.same).contains(&"tests/script.crlf"));
        assert!(!list(&from_base.same).contains(&"tests/data.crlf"));
        assert_eq!(
            fs::metadata(duplicate.join("tests/script.crlf"))
                .unwrap()
                .mode()
                & 0o111,
            0o111
        );
        assert_eq!(
            fs::metadata(duplicate.join("tests/data.crlf"))
                .unwrap()
                .mode()
                & 0o111,
            0
        );
        assert_eq!(
            fs::read(duplicate.join("tests/script.crlf")).unwrap(),
            b"echo hi\r\n"
        );
        assert_eq!(
            fs::read(duplicate.join("tests/data.crlf")).unwrap(),
            b"data\r\n"
        );
    }

    /// The agent can take away its own right to write, also in the middle of the way.
    #[test]
    fn a_folder_without_the_right_to_write_is_no_obstacle() {
        let case = case();
        let copy = case.copy();
        write(copy.join("tests/unit/build/part"), "part\n");
        write(copy.join("tests/run"), "exit 0\n");
        commit(copy);
        let folders = ["tests/unit/build", "tests/unit", "tests"];
        let modes = |mode: u32| {
            for name in folders {
                fs::set_permissions(copy.join(name), Permissions::from_mode(mode)).unwrap();
            }
        };
        modes(0o555);
        let (from_base, _) = made(&case, &["tests/unit", "tests/run"]);
        modes(0o755);
        assert_eq!((from_base.packages.files, from_base.replaced.count), (1, 1));
    }

    #[test]
    fn after_an_error_nothing_is_left() {
        let case = case();
        for at in [
            Step::Measured,
            Step::Swept,
            Step::FromBase,
            Step::Looked,
            Step::Done,
        ] {
            let _ = fs::remove_dir_all(folder(&case));
            let mut seen = false;
            let result = make_with(&case, &[b"tests".to_vec()], &mut |step| {
                seen |= step == at;
                if step == at {
                    Err(refuse("planted"))
                } else {
                    Ok(())
                }
            });
            assert!(
                seen && result.unwrap_err().message.contains("planted"),
                "{at:?}"
            );
            assert_eq!(Case::names(&folder(&case)), [""; 0], "{at:?}");
        }
    }

    /// Whoever writes something into the places in between is seen, whatever it is.
    #[test]
    fn the_last_look_sees_what_is_not_from_the_commit() {
        let case = case();
        let duplicate = folder(&case).join(COPY);
        for name in ["tests/unit/more", "src/more", "tests/unit/deep/more/file"] {
            let _ = fs::remove_dir_all(folder(&case));
            let result = make_with(&case, &[b"tests/unit".to_vec()], &mut |step| {
                if step == Step::FromBase {
                    write(duplicate.join(name), "planted\n");
                }
                Ok(())
            });
            let refusal = result.unwrap_err();
            assert!(refusal.message.contains("more"), "{name}: {refusal}");
        }
        let _ = fs::remove_dir_all(folder(&case));
        let result = make_with(&case, &[b"tests/unit".to_vec()], &mut |step| {
            if step == Step::FromBase {
                write(duplicate.join("tests/unit/a"), "planted\n");
            }
            Ok(())
        });
        let refusal = result.unwrap_err();
        assert!(refusal.message.contains("tests/unit/a"), "{refusal}");
    }

    #[test]
    fn the_words_of_the_owner_are_names_in_the_project() {
        let (project, here) = (Path::new("/work/shop"), Path::new("/work/shop/src"));
        let ask = |word: &str, here: &Path| {
            let found = names(&[PathBuf::from(word)], project, here);
            found.map(|mut found| String::from_utf8(found.remove(0)).unwrap())
        };
        for (word, from, name) in [
            ("tests", project, "tests"),
            ("tests/", project, "tests"),
            ("./tests//unit/.", project, "tests/unit"),
            ("lib", here, "src/lib"),
            (".", here, "src"),
            ("../tests", here, "tests"),
            ("/work/shop/Makefile", here, "Makefile"),
            ("-odd", project, "-odd"),
        ] {
            assert_eq!(ask(word, from).unwrap(), name, "{word}");
        }
        for (word, from) in [
            (".", project),
            ("..", here),
            ("", here),
            ("/work/shop", here),
            ("tests/..", project),
        ] {
            let refusal = ask(word, from).unwrap_err();
            assert!(
                refusal.message.contains("whole project"),
                "{word}: {refusal}"
            );
        }
        for (word, from) in [
            ("..", project),
            ("../../tests", here),
            ("/etc", here),
            ("/work/shop2/a", here),
        ] {
            let refusal = ask(word, from).unwrap_err();
            assert!(
                refusal.message.contains("not in this project"),
                "{word}: {refusal}"
            );
        }
    }

    /// Git makes a folder on the way to a file of the base, where the agent had none or something else. Only
    /// the owner's file lies in it, and whatever else is there is seen, also in a folder that came along.
    #[test]
    fn nothing_in_a_folder_made_for_the_base_goes_unseen() {
        type Setup = fn(&Path);
        let cases: [(&str, &str, Setup, &str); 5] = [
            ("no folder", "/tests\n", |_| {}, "tests/planted"),
            (
                "an ignored file",
                "/tests\n",
                |copy| write(copy.join("tests"), "ignored\n"),
                "tests/planted",
            ),
            (
                "an ignored link",
                "/tests\n",
                |copy| symlink("src", copy.join("tests")).unwrap(),
                "tests/planted",
            ),
            (
                "an ignored folder without the way",
                "/tests\n",
                |copy| write(copy.join("tests/cache"), "cached\n"),
                "tests/unit/planted",
            ),
            (
                "a folder that hides itself, without the way",
                "/other\n",
                |copy| {
                    write(copy.join("tests/.gitignore"), "*\n");
                    write(copy.join("tests/cache"), "cached\n");
                },
                "tests/unit/planted",
            ),
        ];
        for (what, ignore, setup, planted) in cases {
            let case = case();
            let copy = case.copy();
            fs::remove_dir_all(copy.join("tests")).unwrap();
            write(copy.join(".gitignore"), ignore);
            commit(copy);
            setup(copy);
            // The control: without anything planted, the owner's file comes back, and what came along
            // stays beside it.
            let (from, duplicate) = made(&case, &["tests/unit/a"]);
            assert_eq!(list(&from.back), ["tests/unit/a"], "{what}");
            assert_eq!(
                fs::read(duplicate.join("tests/unit/a")).unwrap(),
                b"a\n",
                "{what}"
            );
            if copy.join("tests/cache").exists() {
                assert_eq!(
                    fs::read(duplicate.join("tests/cache")).unwrap(),
                    b"cached\n"
                );
            }
            let _ = fs::remove_dir_all(folder(&case));
            let result = make_with(&case, &[b"tests/unit/a".to_vec()], &mut |step| {
                if step == Step::FromBase {
                    write(duplicate.join(planted), "planted\n");
                }
                Ok(())
            });
            let refusal = result.expect_err(what);
            assert_eq!(refusal.kind, RefusalKind::UnsafeFolder, "{what}: {refusal}");
            assert!(refusal.message.contains(planted), "{what}: {refusal}");
        }
    }

    /// A folder of the agent without the right to write is on the way to a file of the base that the agent
    /// has deleted. It gets the right in the duplicate only, and neither in the yard nor behind a link.
    #[test]
    fn a_folder_without_the_right_to_write_on_the_way_to_a_deleted_file_is_no_obstacle() {
        let case = case();
        let copy = case.copy();
        fs::remove_dir_all(copy.join("tests")).unwrap();
        write(copy.join(".gitignore"), "/tests/\n");
        commit(copy);
        write(copy.join("tests/unit/cache.bin"), "cached\n");
        let away = tempfile::tempdir().unwrap();
        let outside = away.path().join("outside");
        write(outside.join("kept"), "kept\n");
        let locked = Permissions::from_mode(0o555);
        let cases: [(&str, &str, &[&str]); 3] = [
            ("the last folder", "tests/unit", &["tests/unit/a"]),
            (
                "a folder before a missing one",
                "tests",
                &["tests/unit/deep/b"],
            ),
            ("a link to a folder", "tests/unit", &["tests/unit/a"]),
        ];
        for (what, at, paths) in cases {
            let _ = fs::set_permissions(copy.join("tests"), Permissions::from_mode(0o755));
            if what == "a folder before a missing one" {
                fs::remove_dir_all(copy.join("tests/unit")).unwrap();
            }
            if what == "a link to a folder" {
                let _ = fs::remove_dir_all(copy.join("tests/unit"));
                symlink(&outside, copy.join("tests/unit")).unwrap();
                fs::set_permissions(&outside, locked.clone()).unwrap();
            }
            // The control: the yard's copy cannot take the file.
            let place = copy.join(at);
            fs::set_permissions(&place, locked.clone()).unwrap();
            let error = fs::write(place.join("probe"), "x").unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{what}");

            let result = make(&case, paths);
            let mode = fs::metadata(&place).unwrap().permissions().mode() & 0o7777;
            fs::set_permissions(&place, Permissions::from_mode(0o755)).unwrap();
            let test = result.unwrap_or_else(|e| panic!("{what}: {e}"));
            assert_eq!(list(&test.from_base.unwrap().back), *paths, "{what}");
            assert_eq!(
                mode, 0o555,
                "{what}: the yard's copy and the folder behind the link keep their rights"
            );
            assert_eq!(fs::read(outside.join("kept")).unwrap(), b"kept\n", "{what}");
        }
    }
}
