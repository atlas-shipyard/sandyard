//! Asks for the copy for a test in real yards, as a later command does. The test program plays Sandyard.

use super::{
    failpoints::{self, names},
    kept::kept,
    owner::{Owner, end},
};
use sandyard::{folders::ensure_private_dir, test::copy::TestCopy, types::*, yards};
use std::{
    collections::BTreeMap,
    fs,
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

/// The word for this program in the place of a later command.
const MAKE: &str = "make-a-test-copy";
/// Files of the owner: the step at which the service waits, and the steps that it has come to.
const HOLD_AT: &str = "hold-at";
const STEPS: &str = "steps";
/// A file of the owner: what comes from their own commit from here on, one path on each line.
const FROM_BASE: &str = "from-base";

/// Each test file with these yards calls it before `main`.
pub fn roles() {
    let word = std::env::args().nth(1).unwrap_or_default();
    #[cfg(debug_assertions)]
    if word == "internal-offline" {
        let _ = sandyard::test::copy::STEP.set(step);
    }
    if word == MAKE && std::env::var_os("SANDYARD_TEST_OWNER").is_some() {
        // A panic must not leave a function that C has called: that would end in a crash.
        std::process::exit(std::panic::catch_unwind(make).unwrap_or(101));
    }
    failpoints::roles();
}

fn make() -> i32 {
    let words: Vec<_> = std::env::args().skip(2).collect();
    let yard = YardId::new(&words[0]).unwrap();
    let project = std::env::current_dir().unwrap();
    let paths = SandyardPaths::from_env().unwrap();
    match copy(&paths, &yard, &project, Path::new(&words[1])) {
        Ok(made) => {
            println!("{}", serde_json::to_string(&made).unwrap());
            0
        }
        Err(e) => {
            let hint = e.hint.unwrap_or_default();
            eprintln!("{}\n{}\n{hint}", e.code, e.message);
            REFUSAL_EXIT_CODE
        }
    }
}

/// Asks as a later command does, with the paths of [`from_base`].
pub fn copy(
    paths: &SandyardPaths,
    yard: &YardId,
    project: &Path,
    folder: &Path,
) -> SandyardResult<TestCopy> {
    let words = fs::read_to_string(std::env::home_dir().unwrap().join(FROM_BASE));
    let words: Vec<_> = words.iter().flat_map(|words| words.lines()).collect();
    if words.is_empty() {
        return sandyard::offline::test_copy(paths, yard, project, folder);
    }
    let words: Vec<_> = words.iter().map(PathBuf::from).collect();
    let names = sandyard::test::from_base::names(&words, project, project)?;
    sandyard::offline::test_copy_from_base(paths, yard, project, folder, &names)
}

/// The next copies have these files and folders from the owner's commit. Without any, it is as before.
pub fn from_base(base: &Path, paths: &[&str]) {
    fs::write(base.join(FROM_BASE), paths.join("\n")).unwrap();
}

#[cfg(debug_assertions)]
fn step(at: sandyard::test::copy::Step) {
    use super::failpoints::until;
    use std::io::Write;
    let base = std::env::home_dir().unwrap();
    let steps = fs::File::options()
        .append(true)
        .create(true)
        .open(base.join(STEPS));
    writeln!(steps.unwrap(), "{at:?}").unwrap();
    if fs::read_to_string(base.join(HOLD_AT)).is_ok_and(|step| step == format!("{at:?}")) {
        fs::write(base.join("held"), "").unwrap();
        until(
            "the step may go on",
            std::time::Duration::from_secs(60),
            || base.join("release").exists(),
        );
    }
}

/// A folder for the duplicate, new and empty. It is not the one of a test, which goes with the next
/// command when nobody holds its lock.
pub fn folder(owner: &Owner) -> PathBuf {
    let folder = owner.base.join("share/place");
    ensure_private_dir(&folder).unwrap();
    assert_eq!(names(&folder), [""; 0]);
    folder
}

pub fn asks(owner: &Owner, yard: &str, folder: &Path) -> Command {
    let _ = fs::remove_file(owner.base.join(STEPS));
    let mut command = owner.sandyard();
    command.args([MAKE, yard]).arg(folder).stdin(Stdio::null());
    command
}

/// The names of the steps that the service has come to since the last call of [`asks`].
pub fn steps(owner: &Owner) -> Vec<String> {
    let steps = fs::read_to_string(owner.base.join(STEPS)).unwrap_or_default();
    steps.lines().map(Into::into).collect()
}

/// The next service waits after this step until [`Owner::release`].
pub fn hold_at(owner: &Owner, step: &str) {
    for name in ["held", "release"] {
        let _ = fs::remove_file(owner.base.join(name));
    }
    fs::write(owner.base.join(HOLD_AT), step).unwrap();
}

#[track_caller]
pub fn made(owner: &Owner, yard: &str, folder: &Path) -> TestCopy {
    let (code, out, err) = end(&mut asks(owner, yard, folder));
    assert_eq!(code, Some(0), "{out}{err}");
    println!("{out}");
    serde_json::from_str(&out).unwrap()
}

/// The refusal, after which nothing is left in the folder.
#[track_caller]
pub fn refused(owner: &Owner, yard: &str, folder: &Path) -> String {
    let (code, out, err) = end(&mut asks(owner, yard, folder));
    println!("{err}");
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    assert_eq!(names(folder), [""; 0], "{err}");
    err
}

/// Everything of the yard, with the times and the numbers of names of each file.
pub fn state(owner: &Owner, yard: &str) -> BTreeMap<PathBuf, String> {
    let mut all = kept(&owner.paths().yards_dir.join(yard));
    // Whoever takes the lock of the yard touches the folder.
    all.remove(&owner.paths().yards_dir.join(yard));
    all
}

/// The agent runs this script in the yard, which the first run makes.
#[track_caller]
pub fn agent(owner: &Owner, yard: &str, script: &str) -> String {
    let words = ["--yard", yard, "--", "/bin/sh", "-euc", script];
    let (code, out, err) = end(&mut owner.run(&words));
    assert_eq!(code, Some(0), "{out}{err}");
    out
}

/// How many bytes an owner can still use on this disk.
pub fn free(path: &Path) -> u64 {
    let (file, mut stat) = (
        fs::File::open(path).unwrap(),
        std::mem::MaybeUninit::uninit(),
    );
    // SAFETY: the file is open, and there is space for one record.
    assert_eq!(
        unsafe { libc::fstatvfs(file.as_raw_fd(), stat.as_mut_ptr()) },
        0
    );
    // SAFETY: the call has filled it.
    let stat = unsafe { stat.assume_init() };
    stat.f_bavail * stat.f_frsize
}

/// The rules of the owner from here on leave so many bytes of the free disk to the test.
pub fn leave(owner: &Owner, bytes: u64) {
    let reserve = free(&owner.paths().yards_dir).checked_sub(bytes).unwrap();
    owner.rules(&format!("[limits]\ndisk_reserve = \"{reserve}B\"\n"));
}

/// The agent's copy, and its home.
pub fn places(owner: &Owner, yard: &str) -> (PathBuf, PathBuf) {
    let project = yards::identify_project(&owner.base.join("project")).unwrap();
    let id = YardId::new(yard).unwrap();
    let layout = yards::find_existing_yard(&owner.paths(), &project, None, Some(&id)).unwrap();
    (layout.copy_dir, layout.yard_home)
}
