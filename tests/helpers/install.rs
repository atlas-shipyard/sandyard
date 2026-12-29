//! Some test files use only a part of this.
#![allow(dead_code)]
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// `tests/release/run.py` looks for these words in the output of a test.
pub const TEST_BUILD: &str = "TEST BUILD";

/// This test program, for a test that puts it in the place of Sandyard.
///
/// It says so past `cargo test`, which hides what a passing test prints. So the results of a release
/// name each test that did not use the installed program there, also a new one. No other code may put
/// `current_exe` in this place, and `tests/release/test_release.py` checks that.
pub fn test_build() -> PathBuf {
    let test = std::thread::current();
    let test = test.name().unwrap_or_default();
    writeln!(std::io::stdout(), "{TEST_BUILD} {test}").unwrap();
    std::env::current_exe().unwrap()
}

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

/// Writes `text` as the runnable program at `path`, with `mode`.
///
/// The bytes go to a sibling whose name ends in `.src`, which is never started. [`install`]
/// then copies that file onto `path`, so this process opens nothing for writing.
pub fn write(path: &Path, text: impl AsRef<[u8]>, mode: u32) {
    let mut src = path.as_os_str().to_owned();
    src.push(".src");
    let src = PathBuf::from(src);
    fs::write(&src, text).unwrap();
    fs::set_permissions(&src, fs::Permissions::from_mode(mode)).unwrap();
    install(&src, path);
    fs::remove_file(&src).unwrap();
}
