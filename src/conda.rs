//! Pinned `pixi` binary verification and yard environment constants.
//!
//! Sandyard never downloads `pixi`. Every check and start opens `pixi` once, checks permissions,
//! file type, and SHA-256 checksum through that descriptor (accepting hard links, like `nono`),
//! and mounts `/run/pixi/pixi` read-only from that descriptor.
//!
//! The checksum takes longer than everything else that a start does at this point. So the
//! supervisor opens `pixi` before the wall, as always, and a thread computes the checksum while the
//! wall is built, see [`PixiStart`]. Nothing in a yard runs `pixi` before the command, and the
//! command does not start before the answer is there and right.

use std::env;
use std::fs;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::thread;
use std::time::{Duration, Instant};

use crate::doorway::{BUSY, programs_dir};
use crate::folders::{error, euid, may_run};
use crate::nono::{check_pinned_sum, first_existing, open_pinned_binary};
use crate::types::{CheckedFile, Refusal, RefusalKind, SandyardResult};

pub const PIXI_REQUIRED_VERSION: &str = "0.87.0";
pub const PIXI_X86_64_ARCHIVE_NAME: &str = "pixi-x86_64-unknown-linux-musl.tar.gz";
pub const PIXI_AARCH64_ARCHIVE_NAME: &str = "pixi-aarch64-unknown-linux-musl.tar.gz";
/// The checksum of the x86-64 static musl `pixi` binary, not of the `.tar.gz` archive.
pub const PIXI_X86_64_BINARY_SHA256: &str =
    "51d801ebdaec6e04d8f3c50bc1d011b3781124314d9847ad46ce84034d9f4723";
/// The checksum of the Arm64 static musl `pixi` binary, not of the `.tar.gz` archive.
/// Verified from prefix-dev/pixi release v0.87.0 (`pixi-aarch64-unknown-linux-musl.tar.gz`,
/// archive SHA-256 `d30d089b12d00802d01cb5c87a5a74b2259feee045b4fef75956249910c08f34`).
pub const PIXI_AARCH64_BINARY_SHA256: &str =
    "39a8fd90434903cf8f6cdab1542129054071e9879eec0e88223c91fcc2f13ec0";

#[cfg(target_arch = "aarch64")]
pub const PIXI_ARCHIVE_NAME: &str = PIXI_AARCH64_ARCHIVE_NAME;
#[cfg(target_arch = "x86_64")]
pub const PIXI_ARCHIVE_NAME: &str = PIXI_X86_64_ARCHIVE_NAME;
/// The checksum of the static musl `pixi` binary, not of the `.tar.gz` archive.
#[cfg(target_arch = "aarch64")]
pub const PIXI_BINARY_SHA256: &str = PIXI_AARCH64_BINARY_SHA256;
/// The checksum of the static musl `pixi` binary, not of the `.tar.gz` archive.
#[cfg(target_arch = "x86_64")]
pub const PIXI_BINARY_SHA256: &str =
    "51d801ebdaec6e04d8f3c50bc1d011b3781124314d9847ad46ce84034d9f4723";
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("Sandyard pins pixi only for x86_64 and aarch64");

/// Returns `(archive_name, binary_sha256)` for the pinned `pixi` release on `arch`.
pub fn pixi_pin_for(arch: &str) -> Option<(&'static str, &'static str)> {
    match arch {
        "x86_64" => Some((PIXI_X86_64_ARCHIVE_NAME, PIXI_X86_64_BINARY_SHA256)),
        "aarch64" => Some((PIXI_AARCH64_ARCHIVE_NAME, PIXI_AARCH64_BINARY_SHA256)),
        _ => None,
    }
}
pub const PIXI_PROGRAM_LIMIT_BYTES: u64 = 128 * 1024 * 1024;

pub const INSIDE_PIXI_DIR: &str = "/run/pixi";
pub const INSIDE_PIXI_PATH: &str = "/run/pixi/pixi";
pub const INSIDE_PIXI_HOME: &str = "/home/yard/env";
pub const INSIDE_PIXI_CACHE_DIR: &str = "/home/yard/env/cache";
pub const INSIDE_PIXI_BIN: &str = "/home/yard/env/bin";
pub const CONDA_SERVER: &str = "conda.anaconda.org";

/// Finds `pixi` and checks it. The launcher and the service must find the same file, and the
/// service knows nothing of the owner's `PATH`. So only these places count: beside `sandyard`,
/// beside Sandyard's other programs, and `/usr/bin/pixi`.
pub fn locate_and_verify_pixi() -> SandyardResult<CheckedFile> {
    locate_verified_pixi(&places()?)
}

fn places() -> SandyardResult<Vec<PathBuf>> {
    let mut places = Vec::new();
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        places.push(dir.join("pixi"));
    }
    places.push(programs_dir()?.join("pixi"));
    places.push("/usr/bin/pixi".into());
    let mut unique = Vec::with_capacity(places.len());
    for path in places {
        if !unique.contains(&path) {
            unique.push(path);
        }
    }
    Ok(unique)
}

/// The first place that has a file counts, right or wrong.
pub fn locate_verified_pixi(places: &[PathBuf]) -> SandyardResult<CheckedFile> {
    verify_pixi_binary(first_place(places)?)
}

fn first_place(places: &[PathBuf]) -> SandyardResult<&PathBuf> {
    first_existing(places).ok_or_else(|| {
        let names: Vec<_> = places
            .iter()
            .map(|path| path.display().to_string())
            .collect();
        wrong(format!(
            "pixi is not installed. It must be one of these files: {}.",
            names.join(", ")
        ))
    })
}

/// Opens `path` once, checks permissions, file type, and checksum through that descriptor
/// (accepting hard links, like `nono`), and returns the handle so the mount comes from the same
/// descriptor.
pub fn verify_pixi_binary(path: &Path) -> SandyardResult<CheckedFile> {
    let pixi = open_pixi(path)?;
    judge_pixi(&pixi)?;
    Ok(pixi)
}

/// Checks everything that needs no byte of the file. The answer of [`judge_pixi`] is still missing.
fn open_pixi(path: &Path) -> SandyardResult<CheckedFile> {
    open_pinned_binary(path, PIXI_PROGRAM_LIMIT_BYTES).map_err(|e| not_pixi(path, &e))
}

fn not_pixi(path: &Path, why: &Refusal) -> Refusal {
    let reason = &why.message;
    wrong(format!(
        "{path:?} is not pixi {PIXI_REQUIRED_VERSION}: {reason}."
    ))
}

/// Whether the open file is the pinned one and can run.
fn judge_pixi(pixi: &CheckedFile) -> SandyardResult<()> {
    let path = pixi.path();
    check_pinned_sum(pixi, PIXI_BINARY_SHA256, PIXI_PROGRAM_LIMIT_BYTES)
        .map_err(|e| not_pixi(path, &e))?;
    // A yard gets the file with its mode. One that cannot run there leaves `pixi` to the next
    // program of that name in `PATH`.
    if let Err(e) = may_run(&pixi.fd_path()) {
        let info = fs::metadata(pixi.fd_path()).map_err(error)?;
        let mode = info.mode() & 0o7777;
        // `chmod` helps only with a file of your own that lacks the right. It does not work on one
        // of somebody else, and changes nothing on a disk from which no program may start.
        let repair = if info.uid() == euid() && mode & 0o100 == 0 {
            " `chmod 755` on it repairs that."
        } else {
            ""
        };
        return Err(wrong(format!(
            "{path:?} is pixi {PIXI_REQUIRED_VERSION}, but you cannot run it (its mode is \
             {mode:o}: {e}).{repair}"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The check beside the start of a yard
// ---------------------------------------------------------------------------

/// How long a start waits for this check in all: for the open file, for its checksum, and for a second
/// one. What it does meanwhile does not count. The launcher has read the whole file a moment before, so
/// this passes only when the file or the computer stands still.
const CHECK_TIME: Duration = Duration::from_secs(30);

/// Says whether the open file is the right one: [`judge_pixi`], or a stand-in of a unit test.
type Judge = fn(&CheckedFile) -> SandyardResult<()>;

/// What a write to a file changes: its size and the time of the last write. A hard link, which is
/// allowed here, changes neither. A program of the owner can set the time back, but such a program
/// can also change the file while the yard runs, like every other program of the owner.
type Written = (u64, i64, i64);

fn written(pixi: &CheckedFile) -> SandyardResult<Written> {
    let info = fs::metadata(pixi.fd_path()).map_err(error)?;
    Ok((info.len(), info.mtime(), info.mtime_nsec()))
}

/// The same open file once more.
fn same_file(pixi: &CheckedFile) -> SandyardResult<CheckedFile> {
    Ok(CheckedFile::from_verified(
        pixi.as_fd().try_clone_to_owned().map_err(error)?,
        pixi.path().into(),
        pixi.dev(),
        pixi.ino(),
        pixi.nlink(),
        pixi.size(),
    ))
}

/// The answer about the bytes, with [`Written`] from before the first of them was read.
type Answer = SandyardResult<Written>;

fn answer(pixi: &CheckedFile, judge: Judge) -> Answer {
    let before = written(pixi)?;
    judge(pixi)?;
    Ok(before)
}

/// `pixi` for a start of a yard. A thread opens it and computes its checksum. The thread is never
/// waited for: when the start is refused, it ends with the process.
#[derive(Debug)]
pub(crate) struct PixiStart {
    opened: Receiver<SandyardResult<CheckedFile>>,
    answer: Receiver<Answer>,
    judge: Judge,
    /// How long the start may still wait, see [`CHECK_TIME`].
    left: Duration,
}

impl PixiStart {
    pub(crate) fn begin() -> SandyardResult<Self> {
        let open = || open_pixi(first_place(&places()?)?);
        Self::begin_with(open, judge_pixi, CHECK_TIME)
    }

    fn begin_with(
        open: impl FnOnce() -> SandyardResult<CheckedFile> + Send + 'static,
        judge: Judge,
        limit: Duration,
    ) -> SandyardResult<Self> {
        let (tell_opened, opened) = channel();
        let (tell_answer, answers) = channel();
        beside(move || {
            let both = open().and_then(|pixi| Ok((same_file(&pixi)?, pixi)));
            let (own, pixi) = match both {
                Ok(both) => both,
                Err(refusal) => {
                    let _ = tell_opened.send(Err(refusal));
                    return;
                }
            };
            // An error only means that nobody waits any more.
            let _ = tell_opened.send(Ok(pixi));
            #[cfg(debug_assertions)]
            hold_for_a_test();
            let _ = tell_answer.send(answer(&own, judge));
        })?;
        Ok(Self {
            opened,
            answer: answers,
            judge,
            left: limit,
        })
    }

    /// Waits until the file is open. It is the one for the mount, and nobody has read it yet.
    pub(crate) fn opened(mut self) -> SandyardResult<OpenPixi> {
        Ok(OpenPixi {
            file: in_time(&self.opened, &mut self.left)??,
            answer: self.answer,
            judge: self.judge,
            left: self.left,
        })
    }
}

/// `pixi` that is open and may be mounted, but not yet used: [`Self::proven`] must say yes before
/// anything in the yard could run it.
#[derive(Debug)]
pub(crate) struct OpenPixi {
    file: CheckedFile,
    answer: Receiver<Answer>,
    judge: Judge,
    /// How long the start may still wait, see [`CHECK_TIME`].
    left: Duration,
}

impl OpenPixi {
    pub(crate) fn file(&self) -> &CheckedFile {
        &self.file
    }

    /// Waits for the answer about this open file. When somebody has written to the file since the
    /// first byte was read, the answer may be about other bytes than those that are there now. Then
    /// the whole file is read once more.
    pub(crate) fn proven(mut self) -> SandyardResult<()> {
        let mut answers = self.answer;
        let judge = self.judge;
        for again in [true, false] {
            let before = in_time(&answers, &mut self.left)??;
            if written(&self.file)? == before {
                return Ok(());
            }
            if again {
                let own = same_file(&self.file)?;
                let (tell, next) = channel();
                beside(move || {
                    let _ = tell.send(answer(&own, judge));
                })?;
                answers = next;
            }
        }
        Err(wrong(format!(
            "{:?} has changed twice while Sandyard checked it.",
            self.file.path()
        )))
    }
}

fn beside(work: impl FnOnce() + Send + 'static) -> SandyardResult<()> {
    let started = thread::Builder::new().name("pixi".into()).spawn(work);
    started.map(drop).map_err(|e| {
        Refusal::new(
            RefusalKind::InternalError,
            format!("Could not start the pixi check: {e}."),
        )
    })
}

/// Waits for the thread, but not after an order to stop, and not longer than what is `left` of the
/// time. The wait is taken off it. An answer that is there already always counts.
fn in_time<T>(from: &Receiver<T>, left: &mut Duration) -> SandyardResult<T> {
    let (begin, limit) = (Instant::now(), *left);
    loop {
        let said = from.recv_timeout(Duration::from_millis(10));
        *left = limit.saturating_sub(begin.elapsed());
        match said {
            Ok(said) => return Ok(said),
            Err(RecvTimeoutError::Disconnected) => {
                return Err(Refusal::new(
                    RefusalKind::InternalError,
                    "pixi check stopped unexpectedly.",
                ));
            }
            Err(RecvTimeoutError::Timeout) => crate::supervisor::check_start()?,
        }
        if left.is_zero() {
            return Err(Refusal::new(
                RefusalKind::PixiVerificationFailed,
                "The pixi check timed out.",
            )
            .with_hint(BUSY));
        }
    }
}

/// A debug build stands still here before it reads the first byte when a test has asked for it with
/// `pixi hangs`, until the test lets it go on or a minute has passed.
#[cfg(debug_assertions)]
fn hold_for_a_test() {
    let Some(home) = env::var_os("HOME").map(PathBuf::from) else {
        return;
    };
    let plan = fs::read_to_string(home.join("fail")).unwrap_or_default();
    if !plan.lines().any(|line| line == "pixi hangs") {
        return;
    }
    let _ = fs::write(home.join("pixi-held"), "");
    let end = Instant::now() + Duration::from_secs(60);
    while !home.join("pixi-release").exists() && Instant::now() < end {
        thread::sleep(Duration::from_millis(10));
    }
}

/// Environment variables that keep `pixi` environments and caches inside `/home/yard/env`.
pub fn pixi_environment() -> [(&'static str, &'static str); 2] {
    [
        ("PIXI_HOME", INSIDE_PIXI_HOME),
        ("PIXI_CACHE_DIR", INSIDE_PIXI_CACHE_DIR),
    ]
}

fn wrong(reason: impl Into<String>) -> Refusal {
    Refusal::new(RefusalKind::PixiVerificationFailed, reason).with_hint(format!(
        "Install Sandyard again, or get {PIXI_ARCHIVE_NAME} \
         (v{PIXI_REQUIRED_VERSION}) from prefix-dev/pixi on GitHub and put pixi \
         (SHA-256 {PIXI_BINARY_SHA256}) in the same folder as sandyard or in /usr/bin."
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nono::verify_pinned_binary;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn missing_link_writable_and_tampered_pixi_are_refused() {
        fs::create_dir_all("target/tmp").unwrap();
        let dir = tempfile::tempdir_in("target/tmp").unwrap();
        let base = dir.path().canonicalize().unwrap();

        let missing = base.join("missing/pixi");
        let err = locate_verified_pixi(std::slice::from_ref(&missing)).unwrap_err();
        assert_eq!(err.kind, RefusalKind::PixiVerificationFailed);
        assert!(err.message.contains("pixi is not installed."), "{err}");
        assert!(
            err.hint
                .as_deref()
                .is_some_and(|h| h.contains(PIXI_BINARY_SHA256)),
            "{err}"
        );

        let wrong = base.join("wrong-pixi");
        fs::write(&wrong, b"not pixi").unwrap();
        fs::set_permissions(&wrong, fs::Permissions::from_mode(0o755)).unwrap();
        let err = locate_verified_pixi(std::slice::from_ref(&wrong)).unwrap_err();
        assert_eq!(err.kind, RefusalKind::PixiVerificationFailed);
        assert!(err.message.contains("its checksum is"), "{err}");

        let writable = base.join("writable-pixi");
        fs::write(&writable, b"not pixi").unwrap();
        fs::set_permissions(&writable, fs::Permissions::from_mode(0o777)).unwrap();
        let err = locate_verified_pixi(std::slice::from_ref(&writable)).unwrap_err();
        assert_eq!(err.kind, RefusalKind::PixiVerificationFailed);
        assert!(err.message.contains("others can write to it"), "{err}");

        let link = base.join("link-pixi");
        symlink(&wrong, &link).unwrap();
        let err = locate_verified_pixi(std::slice::from_ref(&link)).unwrap_err();
        assert_eq!(err.kind, RefusalKind::PixiVerificationFailed);
        assert!(err.message.contains("link or cannot be opened"), "{err}");

        let subdir = base.join("dir-pixi");
        fs::create_dir(&subdir).unwrap();
        let err = locate_verified_pixi(&[subdir]).unwrap_err();
        assert_eq!(err.kind, RefusalKind::PixiVerificationFailed);
        assert!(err.message.contains("no ordinary file"), "{err}");
    }

    /// An open file with this text, which the owner alone can write, in a folder of its own. It is
    /// old enough that the next write gets another time.
    fn small_file(text: &str) -> (tempfile::TempDir, PathBuf) {
        fs::create_dir_all("target/tmp").unwrap();
        let dir = tempfile::tempdir_in("target/tmp").unwrap();
        let path = dir.path().canonicalize().unwrap().join("pixi");
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        thread::sleep(Duration::from_millis(50));
        (dir, path)
    }

    /// Stands for the checksum: the text of the right file is `right`.
    fn judge_text(pixi: &CheckedFile) -> SandyardResult<()> {
        match fs::read_to_string(pixi.fd_path()).unwrap().as_str() {
            "right" => Ok(()),
            other => Err(wrong(format!("the text is {other}"))),
        }
    }

    fn start(path: &Path, judge: Judge, limit: Duration) -> PixiStart {
        let path = path.to_owned();
        PixiStart::begin_with(move || open_pixi(&path), judge, limit).unwrap()
    }

    const LONG: Duration = Duration::from_secs(20);

    #[test]
    fn the_answer_about_pixi_comes_later_and_counts() {
        let (_dir, path) = small_file("right");
        // The control: the right file passes, and the open file is the one at the path.
        let pixi = start(&path, judge_text, LONG).opened().unwrap();
        assert_eq!(pixi.file().ino(), fs::metadata(&path).unwrap().ino());
        pixi.proven().unwrap();

        // The file is open and can be mounted, but the answer is no.
        let (_dir, path) = small_file("other");
        let pixi = start(&path, judge_text, LONG).opened().unwrap();
        let refused = pixi.proven().unwrap_err();
        assert_eq!(refused.kind, RefusalKind::PixiVerificationFailed);
        assert_eq!(refused.message, "the text is other");

        // What needs no byte of it refuses before the wall.
        let missing = path.with_file_name("missing");
        let refused = start(&missing, judge_text, LONG).opened().unwrap_err();
        assert_eq!(refused.kind, RefusalKind::PixiVerificationFailed);
        assert!(
            refused.message.contains("link or cannot be opened"),
            "{refused}"
        );

        // A thread that dies gives no answer, and that is no yes.
        let (_dir, path) = small_file("right");
        let dies = start(&path, |_| panic!("planted"), LONG);
        let refused = dies.opened().unwrap().proven().unwrap_err();
        assert_eq!(refused.message, "pixi check stopped unexpectedly.");
    }

    #[test]
    fn a_pixi_that_somebody_writes_to_is_read_once_more() {
        use std::sync::atomic::{AtomicU32, Ordering};
        static READ: AtomicU32 = AtomicU32::new(0);
        fn counted(pixi: &CheckedFile) -> SandyardResult<()> {
            let answer = judge_text(pixi);
            READ.fetch_add(1, Ordering::SeqCst);
            answer
        }
        let read_once = |path: &Path| {
            READ.store(0, Ordering::SeqCst);
            let pixi = start(path, counted, LONG).opened().unwrap();
            let end = Instant::now() + LONG;
            while READ.load(Ordering::SeqCst) == 0 {
                assert!(Instant::now() < end);
                thread::sleep(Duration::from_millis(1));
            }
            pixi
        };
        // The answer is there and says yes. Then the bytes change, and the size stays.
        let (_dir, path) = small_file("right");
        let pixi = read_once(&path);
        fs::write(&path, "wrong").unwrap();
        let refused = pixi.proven().unwrap_err();
        assert_eq!(refused.message, "the text is wrong");
        assert_eq!(READ.load(Ordering::SeqCst), 2);

        // Somebody has written the same bytes again.
        let (_dir, path) = small_file("right");
        let pixi = read_once(&path);
        fs::write(&path, "right").unwrap();
        pixi.proven().unwrap();
        assert_eq!(READ.load(Ordering::SeqCst), 2);

        // Another name for the file changes nothing in it. The open file counts, not the path.
        let (_dir, path) = small_file("right");
        let pixi = read_once(&path);
        fs::hard_link(&path, path.with_file_name("link")).unwrap();
        fs::remove_file(&path).unwrap();
        fs::write(&path, "wrong").unwrap();
        pixi.proven().unwrap();
        assert_eq!(READ.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_pixi_that_changes_all_the_time_is_refused() {
        fn changes(pixi: &CheckedFile) -> SandyardResult<()> {
            thread::sleep(Duration::from_millis(50));
            fs::write(pixi.path(), "right").unwrap();
            Ok(())
        }
        let (_dir, path) = small_file("right");
        let pixi = start(&path, changes, LONG).opened().unwrap();
        let refused = pixi.proven().unwrap_err();
        assert_eq!(refused.kind, RefusalKind::PixiVerificationFailed);
        assert_eq!(
            refused.message,
            format!("{path:?} has changed twice while Sandyard checked it.")
        );
    }

    #[test]
    fn a_pixi_check_that_stands_still_ends_at_its_time_limit() {
        fn slow(_: &CheckedFile) -> SandyardResult<()> {
            thread::sleep(Duration::from_secs(10));
            Ok(())
        }
        let limit = Duration::from_millis(200);
        let (_dir, path) = small_file("right");
        let begin = Instant::now();
        let pixi = start(&path, slow, limit).opened().unwrap();
        let in_the_check = pixi.proven().unwrap_err();
        // Also when already the open stands still.
        let open = || {
            thread::sleep(Duration::from_secs(10));
            Err(wrong("too late"))
        };
        let opening = PixiStart::begin_with(open, judge_text, limit).unwrap();
        let in_the_open = opening.opened().unwrap_err();
        for refused in [in_the_check, in_the_open] {
            assert_eq!(refused.kind, RefusalKind::PixiVerificationFailed);
            assert_eq!(refused.message, "The pixi check timed out.");
            assert_eq!(refused.hint.as_deref(), Some(BUSY));
        }
        assert!(begin.elapsed() < Duration::from_secs(9));
    }

    /// One limit for all waits, as `docs/refusals.md` says, and not one for each.
    #[test]
    fn all_waits_for_pixi_share_one_time_limit() {
        const EACH: Duration = Duration::from_millis(1500);
        fn slow(pixi: &CheckedFile) -> SandyardResult<()> {
            thread::sleep(EACH);
            judge_text(pixi)
        }
        fn slow_and_changed(pixi: &CheckedFile) -> SandyardResult<()> {
            thread::sleep(EACH);
            fs::write(pixi.path(), "right").unwrap();
            Ok(())
        }
        let slowly = |path: &Path, judge: Judge, limit: Duration| {
            let path = path.to_owned();
            let open = move || {
                thread::sleep(EACH);
                open_pixi(&path)
            };
            PixiStart::begin_with(open, judge, limit).unwrap()
        };
        let short = Duration::from_secs(2);
        let (_dir, path) = small_file("right");
        // The open file and the checksum.
        let pixi = slowly(&path, slow, short).opened().unwrap();
        let refused = pixi.proven().unwrap_err();
        assert_eq!(refused.message, "The pixi check timed out.");
        // The checksum and the second one.
        let pixi = start(&path, slow_and_changed, short).opened().unwrap();
        let refused = pixi.proven().unwrap_err();
        assert_eq!(refused.message, "The pixi check timed out.");
        // The control: with enough time, the same slow check says yes.
        let (_dir, path) = small_file("right");
        slowly(&path, slow, LONG)
            .opened()
            .unwrap()
            .proven()
            .unwrap();
    }

    #[test]
    fn pixi_env_places_home_and_cache_inside_yard_env() {
        assert_eq!(
            pixi_environment(),
            [
                ("PIXI_HOME", "/home/yard/env"),
                ("PIXI_CACHE_DIR", "/home/yard/env/cache"),
            ]
        );
    }

    #[test]
    fn pixi_pins_name_x86_64_and_arm64_and_refuse_wrong_checksum() {
        assert_eq!(
            pixi_pin_for("x86_64"),
            Some((PIXI_X86_64_ARCHIVE_NAME, PIXI_X86_64_BINARY_SHA256))
        );
        assert_eq!(
            pixi_pin_for("aarch64"),
            Some((PIXI_AARCH64_ARCHIVE_NAME, PIXI_AARCH64_BINARY_SHA256))
        );
        assert_eq!(
            PIXI_AARCH64_BINARY_SHA256,
            "39a8fd90434903cf8f6cdab1542129054071e9879eec0e88223c91fcc2f13ec0"
        );
        assert_ne!(PIXI_AARCH64_BINARY_SHA256, PIXI_X86_64_BINARY_SHA256);
        assert!(pixi_pin_for("riscv64").is_none());

        fs::create_dir_all("target/tmp").unwrap();
        let dir = tempfile::tempdir_in("target/tmp").unwrap();
        let fake = dir.path().canonicalize().unwrap().join("pixi");
        fs::write(&fake, b"not arm64 pixi").unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
        let err = verify_pinned_binary(&fake, PIXI_AARCH64_BINARY_SHA256, PIXI_PROGRAM_LIMIT_BYTES)
            .unwrap_err();
        assert!(err.message.contains("its checksum is"), "{err}");
    }
}
