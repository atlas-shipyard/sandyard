//! Shared by integration crates, each of which may use only a subset.
#![allow(dead_code)]
pub mod capture;
pub mod cgroup;
pub mod failpoints;
pub mod git;
mod launch;
pub mod names;
mod observer;
pub mod owner;
pub mod servers;
pub mod terminal;
#[allow(unused_imports)]
pub use launch::*;
#[allow(unused_imports)]
pub use observer::*;

use std::{
    collections::HashMap,
    ffi::OsString,
    fs,
    io::Write,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    sync::{LazyLock, Mutex, OnceLock},
    thread,
    time::{Duration, Instant},
};

pub fn scratch() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("sandyard-test-")
        .tempdir()
        .unwrap()
}

// Keep expected bytes outside the tested filesystem.
#[derive(Clone)]
struct Plant {
    token: String,
    ctime: (i64, i64),
}
static PLANTED: LazyLock<Mutex<HashMap<PathBuf, Plant>>> = LazyLock::new(Default::default);

pub fn marker(dir: &Path) -> PathBuf {
    plant(dir, None)
}
pub fn named_marker(dir: &Path, name: &str) -> PathBuf {
    assert_eq!(
        Path::new(name).file_name(),
        Some(std::ffi::OsStr::new(name))
    );
    plant(dir, Some(name))
}

fn plant(dir: &Path, name: Option<&str>) -> PathBuf {
    let token = format!(
        "sandyard-marker-{}",
        fs::read_to_string("/proc/sys/kernel/random/uuid")
            .unwrap()
            .trim()
    );
    let path = dir.join(name.unwrap_or(&token));
    fs::File::create_new(&path)
        .unwrap()
        .write_all(token.as_bytes())
        .unwrap();
    let m = path.symlink_metadata().unwrap();
    let ctime = (m.ctime(), m.ctime_nsec());
    wait_for_clock(dir, &token, ctime);
    PLANTED
        .lock()
        .unwrap()
        .insert(path.clone(), Plant { token, ctime });
    path
}

fn wait_for_clock(dir: &Path, token: &str, planted: (i64, i64)) {
    let suffix = token.strip_prefix("sandyard-marker-").unwrap();
    let tick = dir.join(format!(".sandyard-tick-{suffix}"));
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        fs::File::create_new(&tick)
            .unwrap()
            .write_all(b"0")
            .unwrap();
        let m = tick.symlink_metadata().unwrap();
        let changed = (m.ctime(), m.ctime_nsec());
        fs::remove_file(&tick).unwrap();
        if changed > planted {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "filesystem clock did not advance after planting marker"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

fn image() -> &'static [u8] {
    static IMAGE: OnceLock<Vec<u8>> = OnceLock::new();
    IMAGE.get_or_init(|| {
        let dir = scratch();
        let binary = if let Some(path) = std::env::var_os("SANDYARD_TEST_PROBE") {
            PathBuf::from(path)
        } else {
            let out = dir.path().join("probe");
            assert!(
                Command::new("rustc")
                    .args([
                        "--edition=2024",
                        "-C",
                        "target-feature=+crt-static",
                        "tests/helpers/probe.rs",
                        "-o"
                    ])
                    .arg(&out)
                    .status()
                    .unwrap()
                    .success()
            );
            out
        };
        fs::read(binary).unwrap()
    })
}

const NAME: &str = "sandyard-test-probe";
pub fn probe(dir: &Path) -> PathBuf {
    let private = dir.join("payload");
    fs::create_dir(&private).unwrap();
    let out = private.join(NAME);
    fs::File::create_new(private.join("mount-check")).unwrap();
    // The bytes go to a staging file that nothing runs. The runnable copy is made by `install`,
    // so this process never holds the program open for writing.
    let staging = private.join(format!("{NAME}.staging"));
    fs::File::create_new(&staging)
        .unwrap()
        .write_all(image())
        .unwrap();
    fs::set_permissions(&staging, fs::Permissions::from_mode(0o555)).unwrap();
    install(&staging, &out);
    fs::remove_file(&staging).unwrap();
    out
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

fn verify_probe(argv: &[OsString]) {
    for arg in argv {
        let path = Path::new(arg);
        if path.file_name().is_some_and(|n| n == NAME) {
            assert!(
                path.symlink_metadata().unwrap().is_file() && fs::read(path).unwrap() == image(),
                "probe bytes changed"
            );
        }
    }
}

pub fn read_only(bin: &Path) -> [OsString; 3] {
    let dir = bin.parent().unwrap();
    ["--ro-bind".into(), dir.into(), dir.into()]
}

pub fn search_args(bin: &std::ffi::OsStr, path: &Path) -> [OsString; 7] {
    let Plant {
        token: secret,
        ctime: (sec, ns),
    } = planted(path);
    let meta = path.symlink_metadata().unwrap();
    assert!(
        meta.is_file() && meta.len() == secret.len() as u64,
        "not a planted marker"
    );

    [
        bin.into(),
        "search".into(),
        path.parent().unwrap().into(),
        path.file_name().unwrap().into(),
        format!("{}:{}@{sec}:{ns}", meta.dev(), meta.ino()).into(),
        home_ids(&std::env::home_dir().unwrap()),
        secret.into(),
    ]
}

// Send identities only. Never follow links or inspect the contents of
// directories or files within the home.
pub fn home_ids(home: &Path) -> OsString {
    let id = |m: fs::Metadata| format!("{}:{}", m.dev(), m.ino());
    let mut ids = id(home.metadata().unwrap());
    for entry in fs::read_dir(home).unwrap() {
        ids.push(',');
        ids.push_str(&id(entry.unwrap().metadata().unwrap()));
        assert!(
            ids.len() <= 65536,
            "home identity list exceeds argument limit"
        );
    }
    ids.into()
}

fn expected(path: &Path) -> String {
    planted(path).token
}
fn planted(path: &Path) -> Plant {
    let token = PLANTED.lock().unwrap().get(path).cloned();
    token.expect("not a planted marker")
}
