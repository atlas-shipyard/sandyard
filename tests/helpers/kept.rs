//! Everything that a test compares to say that a folder outside is untouched.

use std::{collections::BTreeMap, fs, os::unix::fs::MetadataExt, path::Path, path::PathBuf};

/// The content of a file outside. No message and no answer may have it.
pub const LETTER: &str = "only for the owner\n";

/// Each path at and below `root`, with its kind and rights, owner, number of names, size, the times of
/// its last changes, and its content, target or entries. Follows no link. Only the time of the last
/// reading is left out, because looking changes it.
pub fn kept(root: &Path) -> BTreeMap<PathBuf, String> {
    let mut all = BTreeMap::new();
    let mut todo = vec![root.to_owned()];
    while let Some(path) = todo.pop() {
        let info = path.symlink_metadata().unwrap();
        let content = if info.is_dir() {
            let mut entries: Vec<_> = fs::read_dir(&path)
                .unwrap()
                .map(|e| e.unwrap().path())
                .collect();
            entries.sort();
            let names = format!("{entries:?}");
            todo.extend(entries);
            names
        } else if info.is_symlink() {
            format!("{:?}", fs::read_link(&path).unwrap())
        } else if info.is_file() {
            format!("{:?}", fs::read(&path).unwrap())
        } else {
            // Reading a pipe would wait for somebody who writes. The rights name the kind.
            String::new()
        };
        let state = format!(
            "{:o} {}:{} {} {} {}.{:09} {}.{:09} {content}",
            info.mode(),
            info.uid(),
            info.gid(),
            info.nlink(),
            info.size(),
            info.mtime(),
            info.mtime_nsec(),
            info.ctime(),
            info.ctime_nsec(),
        );
        all.insert(path, state);
    }
    all
}
