use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Makes `to` a runnable copy of the file `from`.
///
/// The copy is made by a short-lived `cp`, so this process opens nothing for writing. A test
/// thread that forks while this process holds a file open for writing gives that file to its
/// child until the child execs, and an exec of the file then fails with `ETXTBSY`. The copy goes
/// under a temporary name and is renamed to `to`, so a file that is still running is never written.
pub fn install(from: &Path, to: &Path) {
    let mut partial = to.as_os_str().to_owned();
    partial.push(".partial");
    let partial = PathBuf::from(partial);
    let status = Command::new("cp")
        .arg("--")
        .arg(from)
        .arg(&partial)
        .status()
        .unwrap();
    assert!(status.success(), "cp could not copy {}", from.display());
    fs::set_permissions(&partial, fs::metadata(from).unwrap().permissions()).unwrap();
    fs::rename(&partial, to).unwrap();
}
