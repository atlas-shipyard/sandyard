//! What keeps the commands of a yard from the socket files of other programs, decided once for
//! each start.
//!
//! There are two walls. With [`SocketWall::Blocked`], nono refuses every address that is a file, and
//! a list of the starter refuses every Unix socket that could be connected. This is the wall of
//! every yard, unless all of the following is true. With [`SocketWall::OwnOnly`], one layer of
//! Landlock refuses every socket that was not made inside this run of the yard, and the programs of
//! the yard can use their own.
//!
//! [`decide`] is the only place that asks this computer. The supervisor calls it once, before it
//! writes the profile, and gives the same answer to the profile for nono and to the starter. The
//! starter does not ask again: it puts the layer in place, tries it, and refuses the start when it
//! does not hold. It never goes on with a weaker wall, because the profile then leaves sockets to
//! the layer alone.
//!
//! No setting and no option chooses the wall. An agent that would open more with sockets than the
//! yard promises gets [`SocketWall::Blocked`] everywhere, before anything is asked. A system or a
//! kernel that nobody has tried, and an answer that is not clear, get [`SocketWall::Blocked`] too.

use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use crate::types::{INSIDE_COPY_DIR, INSIDE_YARD_HOME, PresetKind};

/// Tells the starter that nono leaves the socket files of this yard to it. A word of `internal-starter`.
pub const OWN_SOCKETS: &str = "--own-sockets";

/// Shown when a yard on this computer lets its own programs use socket files.
pub const SOCKETS_WORK: &str = "Socket files work in yards here";
/// Shown when a yard on this computer refuses every socket file.
pub const SOCKETS_BLOCKED: &str = "They are blocked here";
/// Added to the preview, which does nothing and cannot run the start's trial.
pub const ONLY_START_CONFIRMS: &str = "Only the start can confirm this.";
/// Short F197 tool-setting help shown whenever socket files are blocked.
pub const BLOCKED_HELP: &str = "Use single-process or non-daemon settings where available \
    (for example `node --import tsx FILE.ts`, Python `set_start_method(\"spawn\")`, \
    `postgres -k '' -h 127.0.0.1`, `black --workers 1`, `autoflake --jobs 1`, `isort --jobs 0`, \
    `manage.py test --parallel=1`, `NX_DAEMON=false NX_ISOLATE_PLUGINS=false`, plain `mypy`). \
    See \"A package that needs a local socket\" in the Common problems page of Sandyard's \
    documentation.";

/// Who keeps the commands of a yard from the socket files of others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketWall {
    /// nono and the list of the starter: no socket file at all, also none of the yard itself.
    Blocked(WhyBlocked),
    /// The layer of Landlock: only sockets that were made inside this run of the yard.
    OwnOnly,
}

/// Why a yard has the wall that refuses every socket file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhyBlocked {
    /// The yard is offline, or it is the one of a check. Neither has a starter.
    NoStarter,
    /// The agent would start more with sockets than without, see
    /// [`crate::presets::may_use_own_sockets`].
    Agent,
    /// Nobody has tried the layer on this system, processor or kernel.
    NotTried,
    /// The kernel does not have the right that the layer needs, or Landlock is off.
    NoRight,
    /// The kernel says that it has the right, but the layer did not hold when it was tried here.
    NotHeld,
}

impl SocketWall {
    /// Whether the layer alone decides.
    pub fn is_own_only(self) -> bool {
        self == Self::OwnOnly
    }

    /// One-byte wire tag carried from the supervisor to the launcher before `Ready`.
    pub(crate) fn encode(self) -> u8 {
        match self {
            Self::OwnOnly => 1,
            Self::Blocked(WhyBlocked::NoStarter) => 2,
            Self::Blocked(WhyBlocked::NotTried) => 3,
            Self::Blocked(WhyBlocked::NoRight) => 4,
            Self::Blocked(WhyBlocked::NotHeld) => 5,
            Self::Blocked(WhyBlocked::Agent) => 6,
        }
    }

    pub(crate) fn decode(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::OwnOnly),
            2 => Some(Self::Blocked(WhyBlocked::NoStarter)),
            3 => Some(Self::Blocked(WhyBlocked::NotTried)),
            4 => Some(Self::Blocked(WhyBlocked::NoRight)),
            5 => Some(Self::Blocked(WhyBlocked::NotHeld)),
            6 => Some(Self::Blocked(WhyBlocked::Agent)),
            _ => None,
        }
    }
}

/// Formats the tried kernel versions from [`TRIED`] so messages never drift from the table.
fn tried_kernels_text(tried: &[Tried]) -> String {
    let mut versions: Vec<String> = tried
        .iter()
        .flat_map(|entry| entry.kernels.iter())
        .map(|(major, minor)| format!("{major}.{minor}"))
        .collect();
    versions.dedup();
    match versions.as_slice() {
        [] => "none".to_owned(),
        [one] => one.clone(),
        [first, second] => format!("{first} or {second}"),
        [head @ .., last] => format!("{} or {last}", head.join(", ")),
    }
}

/// Plain-language status, reason, and optional F197 help for a [`SocketWall`] decision when the
/// agent or command is known (preview).
pub fn describe(wall: SocketWall) -> (&'static str, String, Option<&'static str>) {
    match wall {
        SocketWall::OwnOnly => (
            SOCKETS_WORK,
            format!(
                "This system (ID=arch on x86_64) runs a tried standard Arch kernel ({}) with \
                 Landlock ABI {FIRST_VERSION} or newer, so the starter's Landlock layer keeps \
                 outside sockets out while programs in the yard use their own.",
                tried_kernels_text(TRIED)
            ),
            None,
        ),
        SocketWall::Blocked(WhyBlocked::Agent) => (
            SOCKETS_BLOCKED,
            "This yard runs OMP, which keeps the strict socket filter on every system because OMP \
             would otherwise start a worker daemon that reads files of earlier runs."
                .to_owned(),
            Some(BLOCKED_HELP),
        ),
        SocketWall::Blocked(WhyBlocked::NotTried) => (
            SOCKETS_BLOCKED,
            format!(
                "Only x86_64 systems with ID=arch running a tried standard Arch kernel ({}) allow \
                 a yard's own sockets; every other system and kernel keeps the strict filter.",
                tried_kernels_text(TRIED)
            ),
            Some(BLOCKED_HELP),
        ),
        SocketWall::Blocked(WhyBlocked::NoRight) => (
            SOCKETS_BLOCKED,
            format!(
                "This kernel does not provide Landlock ABI {FIRST_VERSION} or newer (or Landlock \
                 is disabled), so Sandyard keeps the strict socket filter."
            ),
            Some(BLOCKED_HELP),
        ),
        SocketWall::Blocked(WhyBlocked::NotHeld) => (
            SOCKETS_BLOCKED,
            "Sandyard could not confirm the kernel's Landlock socket layer in its self-test, so \
             it keeps the strict socket filter."
                .to_owned(),
            Some(BLOCKED_HELP),
        ),
        SocketWall::Blocked(WhyBlocked::NoStarter) => (
            SOCKETS_BLOCKED,
            "This yard runs without a starter, so Sandyard keeps the strict socket filter."
                .to_owned(),
            Some(BLOCKED_HELP),
        ),
    }
}

/// Plain-language status, reason, and optional F197 help for `sandyard check` (text and JSON).
/// Because `check` does not know which agent a future start will run, it never promises sockets
/// for OMP yards, and notes that socket files are optional.
pub fn describe_for_check(wall: SocketWall) -> (&'static str, String, Option<&'static str>) {
    match wall {
        SocketWall::OwnOnly => (
            SOCKETS_WORK,
            format!(
                "This system (ID=arch on x86_64) runs a tried standard Arch kernel ({}) with \
                 Landlock ABI {FIRST_VERSION} or newer, so the starter's Landlock layer keeps \
                 outside sockets out while programs in the yard use their own (except in yards \
                 with OMP, which always keep the strict filter). This is optional.",
                tried_kernels_text(TRIED)
            ),
            None,
        ),
        other => {
            let (summary, reason, help) = describe(other);
            (
                summary,
                format!("{reason} This is optional; nothing is broken."),
                help,
            )
        }
    }
}

/// One short line printed at each start; the full tool-setting help stays in `sandyard check`,
/// documentation, and the yard's agent guide.
pub fn start_line(wall: SocketWall) -> String {
    match wall {
        SocketWall::OwnOnly => {
            format!("Socket files: {SOCKETS_WORK} (only sockets made inside this yard).")
        }
        SocketWall::Blocked(WhyBlocked::Agent) => format!(
            "Socket files: {SOCKETS_BLOCKED} (OMP keeps the strict socket filter on every \
             system). See \"A package that needs a local socket\" in the Common problems page of \
             Sandyard's documentation."
        ),
        SocketWall::Blocked(WhyBlocked::NotTried) => format!(
            "Socket files: {SOCKETS_BLOCKED} (only Arch with a tried kernel allows them). \
             `sandyard check` shows what helps."
        ),
        SocketWall::Blocked(WhyBlocked::NoRight) => format!(
            "Socket files: {SOCKETS_BLOCKED} (this kernel lacks Landlock ABI {FIRST_VERSION} or \
             newer). `sandyard check` shows what helps."
        ),
        SocketWall::Blocked(WhyBlocked::NotHeld) => format!(
            "Socket files: {SOCKETS_BLOCKED} (Sandyard could not confirm the kernel's Landlock \
             socket layer in its self-test). `sandyard check` shows what helps."
        ),
        SocketWall::Blocked(WhyBlocked::NoStarter) => format!(
            "Socket files: {SOCKETS_BLOCKED} (this yard runs without a starter). \
             `sandyard check` shows what helps."
        ),
    }
}

/// One system on which the layer was tried in whole yards, and passed.
struct Tried {
    /// `ID` in os-release.
    system: &'static str,
    processor: &'static str,
    /// The first two numbers of the kernel.
    kernels: &'static [(u32, u32)],
    /// What the system writes behind the three numbers of its standard kernel, before a number.
    build: &'static str,
}

/// Arch with Linux 7.1.11, 7.2.15 and 7.3.10, each in whole yards with nono 0.83.0, in December
/// 2026. Every other system keeps [`SocketWall::Blocked`], also when its kernel has the right.
const TRIED: &[Tried] = &[Tried {
    system: "arch",
    processor: "x86_64",
    kernels: &[(7, 1), (7, 2), (7, 3)],
    build: "arch",
}];

/// The first version of Landlock with [`RESOLVE_UNIX`].
const FIRST_VERSION: i64 = 9;

/// Decides for one start with this agent, or with a plain command. `dir` is a folder of this start
/// in which nobody else can write. The layer is tried there in a thread of its own, which ends at
/// once.
pub(crate) fn decide(agent: Option<PresetKind>, dir: &File) -> SocketWall {
    let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    decide_on(
        agent,
        Path::new("/etc/os-release"),
        std::env::consts::ARCH,
        release.trim_end(),
        || held_in_a_thread(dir),
    )
}

/// Runs the exact same decision rule as [`decide`] for an explicit agent, `os-release`,
/// architecture, kernel release, and trial callback. Used by `sandyard check` and preview so
/// neither can promise more than a real start.
pub(crate) fn decide_on(
    agent: Option<PresetKind>,
    os_release: &Path,
    processor: &str,
    release: &str,
    try_held: impl FnOnce() -> io::Result<()>,
) -> SocketWall {
    if agent.is_some_and(|kind| !crate::presets::may_use_own_sockets(kind)) {
        return SocketWall::Blocked(WhyBlocked::Agent);
    }
    choose(
        TRIED,
        crate::check::system_id(os_release).as_deref(),
        processor,
        release,
        landlock_version,
        try_held,
    )
}

/// Side-effect-free check for `sandyard run --dry-run`: runs the exact same agent, system,
/// processor, kernel-family, and read-only Landlock ABI check as [`decide`], without creating
/// files, binding sockets, or installing a Landlock layer. The preview always adds
/// [`ONLY_START_CONFIRMS`].
pub(crate) fn preview_on(
    agent: Option<PresetKind>,
    os_release: &Path,
    processor: &str,
) -> SocketWall {
    let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    decide_on(agent, os_release, processor, release.trim_end(), || Ok(()))
}

/// Runs the live Landlock socket-layer trial in a private thread using an existing private
/// directory `dir`. Leaves no files behind and does not alter the calling thread.
pub(crate) fn try_layer_in(dir: &File) -> io::Result<()> {
    held_in_a_thread(dir)
}

/// The rule of [`decide`]. Each question is asked only when the ones before it were answered well,
/// and none is asked twice.
fn choose(
    tried: &[Tried],
    system: Option<&str>,
    processor: &str,
    release: &str,
    version: impl FnOnce() -> i64,
    held: impl FnOnce() -> io::Result<()>,
) -> SocketWall {
    let known = |t: &Tried| {
        system == Some(t.system)
            && processor == t.processor
            && family(release, t.build).is_some_and(|family| t.kernels.contains(&family))
    };
    if !tried.iter().any(known) {
        SocketWall::Blocked(WhyBlocked::NotTried)
    } else if version() < FIRST_VERSION {
        SocketWall::Blocked(WhyBlocked::NoRight)
    } else if held().is_err() {
        SocketWall::Blocked(WhyBlocked::NotHeld)
    } else {
        SocketWall::OwnOnly
    }
}

/// The first two numbers of a kernel like `7.3.10-arch1-1`, when `build` is `arch`. Any other form
/// is another kernel, for example `7.3.10-zen1-1-zen` or one that the owner has built.
fn family(release: &str, build: &str) -> Option<(u32, u32)> {
    let number = |text: &str| -> Option<u32> {
        let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
        digits.then(|| text.parse().ok())?
    };
    let (numbers, rest) = release.split_once('-')?;
    let (first, second) = rest.strip_prefix(build)?.split_once('-')?;
    number(first).and(number(second))?;
    let mut numbers = numbers.split('.').map(number);
    let family = (numbers.next()??, numbers.next()??);
    numbers.next()??;
    numbers.next().is_none().then_some(family)
}

// ---------------------------------------------------------------------------
// The layer
// ---------------------------------------------------------------------------

/// `LANDLOCK_CREATE_RULESET_VERSION`
const ASK_VERSION: u32 = 1;
/// `LANDLOCK_RULE_PATH_BENEATH`
const BELOW_A_FOLDER: u32 = 1;
/// `LANDLOCK_ACCESS_FS_REFER`: to move or link a file into another folder.
const REFER: u64 = 1 << 13;
/// `LANDLOCK_ACCESS_FS_RESOLVE_UNIX`: to reach the socket behind a file, when it was made outside of
/// the layer.
const RESOLVE_UNIX: u64 = 1 << 16;

/// `LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF`: no line in the log of the system when this program
/// itself is refused, as in each trial. The commands of a yard never write such lines.
const QUIET_TRIAL: u32 = 1;

/// The places in which a yard can write. nono allows moving files there, and in no other place.
const WRITABLE: [&str; 4] = [INSIDE_YARD_HOME, INSIDE_COPY_DIR, "/tmp", "/dev/shm"];

/// `struct landlock_ruleset_attr`
#[repr(C)]
struct Ruleset {
    files: u64,
    network: u64,
    scoped: u64,
}

/// `struct landlock_path_beneath_attr`
#[repr(C, packed)]
struct BelowFolder {
    allowed: u64,
    folder: libc::c_int,
}

fn answer(result: libc::c_long) -> io::Result<libc::c_long> {
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(result)
}

/// The version of Landlock, or a negative number when the kernel has none or it is off.
fn landlock_version() -> i64 {
    let none = std::ptr::null::<Ruleset>();
    // SAFETY: with this flag the kernel takes no structure and only answers with a number.
    unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, none, 0usize, ASK_VERSION) }
}

/// Puts one layer on this thread and on everything that it starts from now on. The layer takes the
/// rights `handled` away, and gives `granted` back below `places`.
///
/// Every layer of Landlock takes the right to move files between folders away, also when it does not
/// name it, so that right has to be given back where the yard can write. This opens nothing: a layer
/// can only narrow what the ones before it allow.
fn put_layer(handled: u64, granted: u64, places: &[PathBuf]) -> io::Result<()> {
    let rights = Ruleset {
        files: handled,
        network: 0,
        scoped: 0,
    };
    // SAFETY: `rights` has the form that the kernel expects, and its size stands beside it.
    let layer = answer(unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &raw const rights,
            size_of::<Ruleset>(),
            0u32,
        )
    })?;
    // SAFETY: the kernel has just made this file for us, and nobody else has it.
    let layer = unsafe { OwnedFd::from_raw_fd(layer as libc::c_int) };
    for place in places {
        let folder = File::options()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
            .open(place)?;
        let rule = BelowFolder {
            allowed: granted,
            folder: folder.as_raw_fd(),
        };
        // SAFETY: both files are open, and `rule` has the form that belongs to this kind of rule.
        answer(unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                layer.as_raw_fd(),
                BELOW_A_FOLDER,
                &raw const rule,
                0u32,
            )
        })?;
    }
    // SAFETY: takes plain numbers. In a yard nono has set this already, and Landlock wants it.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: takes an open file and a number.
    answer(unsafe {
        libc::syscall(
            libc::SYS_landlock_restrict_self,
            layer.as_raw_fd(),
            QUIET_TRIAL,
        )
    })
    .map(drop)
}

/// A listening socket whose file goes away with it.
struct Planted {
    _listener: UnixListener,
    file: PathBuf,
}

impl Planted {
    fn new(dir: &Path, name: &str) -> io::Result<Self> {
        let file = dir.join(name);
        Ok(Self {
            _listener: UnixListener::bind(&file)?,
            file,
        })
    }

    fn call(&self) -> io::Result<()> {
        UnixStream::connect(&self.file).map(drop)
    }
}

impl Drop for Planted {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.file);
    }
}

/// Puts the layer of [`SocketWall::OwnOnly`] on this thread and on everything that it starts, and
/// tries it: a socket from before the layer can be reached until then and not afterwards, and one
/// from inside of it can. `dir` is a folder for these two sockets.
fn hold(places: &[PathBuf], dir: &Path) -> io::Result<()> {
    let wrong = |what: &str| Err(io::Error::other(what));
    let outside = Planted::new(dir, ".sandyard-socket-1")?;
    outside.call()?;
    put_layer(RESOLVE_UNIX | REFER, REFER, places)?;
    match outside.call() {
        Err(e) if e.raw_os_error() == Some(libc::EACCES) => {}
        Err(e) => return Err(e),
        Ok(()) => return wrong("a socket from outside can still be reached"),
    }
    Planted::new(dir, ".sandyard-socket-2")?.call()
}

fn held_in_a_thread(dir: &File) -> io::Result<()> {
    let dir = crate::folders::pinned(dir);
    // A layer, and the promise before it, count for one thread and end with it.
    let trial =
        std::thread::Builder::new().spawn(move || hold(std::slice::from_ref(&dir), &dir))?;
    trial
        .join()
        .unwrap_or_else(|_| Err(io::Error::other("the trial of the layer stopped")))
}

/// For the starter, before it starts anything. After an error the start must be refused: the layer
/// may be there or not, and nothing else keeps this yard from sockets.
pub(crate) fn hold_in_the_yard() -> io::Result<()> {
    hold(&WRITABLE.map(PathBuf::from), Path::new("/tmp"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn only_the_standard_kernel_of_a_tried_family_counts() {
        for (release, expected) in [
            ("7.3.10-arch1-1", Some((7, 3))),
            ("7.1.0-arch12-34", Some((7, 1))),
            ("7.3.10-arch1-1-custom", None),
            ("7.3.10-arch1", None),
            ("7.3.10-arch-1", None),
            ("7.3.10-arch1-", None),
            ("7.3-arch1-1", None),
            ("7.3.10.1-arch1-1", None),
            ("7.3.rc1-arch1-1", None),
            ("7.3.0-rc1-arch1-1", None),
            ("+7.3.10-arch1-1", None),
            ("7.+3.10-arch1-1", None),
            ("7.3.10-zen1-1-zen", None),
            ("7.3.10-hardened1-1-hardened", None),
            ("6.18.71-2-lts", None),
            ("7.0.0-48-generic", None),
            ("7.3.10", None),
            ("", None),
            ("7.99999999999.1-arch1-1", None),
        ] {
            assert_eq!(family(release, "arch"), expected, "{release:?}");
        }
    }

    /// The answer for OMP comes before every question, so it is the same on each system. For the
    /// others the system decides, and here that is never about the agent.
    #[test]
    fn omp_gets_no_sockets_on_any_system() {
        let dir = tempfile::tempdir().unwrap();
        let dir = File::open(dir.path()).unwrap();
        let no = SocketWall::Blocked(WhyBlocked::Agent);
        assert_eq!(decide(Some(PresetKind::Omp), &dir), no);
        let others = [PresetKind::Claude, PresetKind::Codex, PresetKind::Grok];
        for agent in others.map(Some).into_iter().chain([None]) {
            assert_ne!(decide(agent, &dir), no, "{agent:?}");
        }
    }

    /// Changes one answer at a time. The first case is the control: all of them are good.
    #[test]
    fn every_doubt_keeps_the_wall_of_today() {
        use WhyBlocked::*;
        let good = (Some("arch"), "x86_64", "7.3.10-arch1-1", 9, true);
        let blocked = SocketWall::Blocked;
        let cases = [
            (good, SocketWall::OwnOnly, (1, 1)),
            (
                (good.0, good.1, good.2, 11, true),
                SocketWall::OwnOnly,
                (1, 1),
            ),
            ((None, good.1, good.2, 9, true), blocked(NotTried), (0, 0)),
            (
                (Some("omarchy"), good.1, good.2, 9, true),
                blocked(NotTried),
                (0, 0),
            ),
            (
                (Some("ubuntu"), good.1, good.2, 9, true),
                blocked(NotTried),
                (0, 0),
            ),
            (
                (good.0, "aarch64", good.2, 9, true),
                blocked(NotTried),
                (0, 0),
            ),
            (
                (good.0, good.1, "7.0.9-arch1-1", 10, true),
                blocked(NotTried),
                (0, 0),
            ),
            (
                (good.0, good.1, "7.4.1-arch1-1", 12, true),
                blocked(NotTried),
                (0, 0),
            ),
            (
                (good.0, good.1, "6.18.71-2-lts", 9, true),
                blocked(NotTried),
                (0, 0),
            ),
            ((good.0, good.1, "", 9, true), blocked(NotTried), (0, 0)),
            ((good.0, good.1, good.2, 8, true), blocked(NoRight), (1, 0)),
            ((good.0, good.1, good.2, -1, true), blocked(NoRight), (1, 0)),
            ((good.0, good.1, good.2, 9, false), blocked(NotHeld), (1, 1)),
        ];
        for ((system, processor, release, version, held), wanted, questions) in cases {
            let (asked, tried) = (Cell::new(0), Cell::new(0));
            let got = choose(
                TRIED,
                system,
                processor,
                release,
                || {
                    asked.set(asked.get() + 1);
                    version
                },
                || {
                    tried.set(tried.get() + 1);
                    held.then_some(())
                        .ok_or_else(|| io::Error::other("planted"))
                },
            );
            let case = (system, processor, release, version, held);
            assert_eq!(got, wanted, "{case:?}");
            assert_eq!((asked.get(), tried.get()), questions, "{case:?}");
        }
    }

    /// The list names what was tried in whole yards, and with which nono.
    #[test]
    fn only_arch_with_its_tried_kernels_is_on_the_list() {
        assert_eq!(crate::nono::NONO_REQUIRED_VERSION, "0.83.0");
        for system in ["arch", "omarchy", "debian", "ubuntu"] {
            for processor in ["x86_64", "aarch64"] {
                for (release, tried) in [
                    ("7.1.11-arch1-1", true),
                    ("7.2.15-arch1-1", true),
                    ("7.3.10-arch1-1", true),
                    ("7.0.9-arch1-1", false),
                    ("7.4.0-arch1-1", false),
                    ("8.1.0-arch1-1", false),
                    ("6.18.71-2-lts", false),
                    ("7.3.10-zen1-1-zen", false),
                    ("7.0.0-48-generic", false),
                    ("7.3.8+deb13-amd64", false),
                ] {
                    let got = choose(TRIED, Some(system), processor, release, || 11, || Ok(()));
                    let own = tried && system == "arch" && processor == "x86_64";
                    assert_eq!(got.is_own_only(), own, "{system} {processor} {release}");
                }
            }
        }
    }

    /// Why the layer has exactly these rights. Each other rule either lets a yard reach a socket of
    /// the owner, or breaks moving files across folders.
    #[test]
    fn only_the_rule_of_a_yard_stops_sockets_and_moves_files() {
        const NO: i32 = libc::EACCES;
        const OTHER_DISK: i32 = libc::EXDEV;
        let base = tempfile::tempdir_in("target").unwrap();
        let base = base.path().canonicalize().unwrap();
        for folder in ["one", "two"] {
            fs::create_dir(base.join(folder)).unwrap();
        }
        // The whole name could be too long for the address of a socket.
        let folder = File::open(&base).unwrap();
        let owner = Planted::new(&crate::folders::pinned(&folder), "owner").unwrap();
        let error = |done: io::Result<()>| done.err().and_then(|e| e.raw_os_error());
        let work = |name: &str| {
            fs::write(base.join("one").join(name), name).unwrap();
            let moved = fs::rename(base.join("one").join(name), base.join("two").join(name));
            (error(owner.call()), error(moved))
        };
        // The control: without a layer everything works.
        assert_eq!(work("none"), (None, None));
        let both = RESOLVE_UNIX | REFER;
        for (name, handled, granted, wanted) in [
            ("yard", both, REFER, (Some(NO), None)),
            (
                "nothing-granted",
                RESOLVE_UNIX,
                0,
                (Some(NO), Some(OTHER_DISK)),
            ),
            ("sockets-granted", both, both, (None, None)),
            ("sockets-not-handled", REFER, REFER, (None, None)),
        ] {
            let places = [base.clone()];
            // The kernel refuses a rule that grants nothing.
            let places = if granted == 0 { &[][..] } else { &places[..] };
            let under = || put_layer(handled, granted, places).map(|()| work(name));
            let got = std::thread::scope(|scope| scope.spawn(under).join().unwrap());
            if handled & RESOLVE_UNIX != 0 && landlock_version() < FIRST_VERSION {
                // This kernel does not know the right, and then puts no layer at all.
                assert!(got.is_err(), "{name}: {got:?}");
            } else if landlock_version() >= 7 {
                // The first version that can keep its refusals out of the log.
                assert_eq!(got.unwrap(), wanted, "{name}");
            }
        }
        assert_eq!(work("after"), (None, None));
    }

    /// The trial says what this kernel can do, leaves nothing behind, and binds only its thread.
    #[test]
    fn the_trial_in_a_thread_follows_the_kernel_and_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let held = held_in_a_thread(&File::open(dir.path()).unwrap());
        assert_eq!(
            held.is_ok(),
            landlock_version() >= FIRST_VERSION,
            "{held:?}"
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        let here = Planted::new(dir.path(), "here").unwrap();
        std::thread::spawn(move || here.call())
            .join()
            .unwrap()
            .unwrap();
        // SAFETY: takes plain numbers.
        assert_eq!(
            unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) },
            0
        );
    }

    #[test]
    fn describe_and_wire_encoding_cover_every_socket_wall_state() {
        // Kernel versions come directly from the TRIED table, not a separate hand-written list.
        assert_eq!(tried_kernels_text(&[]), "none");
        assert_eq!(
            tried_kernels_text(&[Tried {
                system: "arch",
                processor: "x86_64",
                kernels: &[(7, 1)],
                build: "arch",
            }]),
            "7.1"
        );
        assert_eq!(
            tried_kernels_text(&[Tried {
                system: "arch",
                processor: "x86_64",
                kernels: &[(7, 1), (7, 2)],
                build: "arch",
            }]),
            "7.1 or 7.2"
        );
        let kernels = tried_kernels_text(TRIED);
        assert_eq!(kernels, "7.1, 7.2 or 7.3");

        assert!(
            !BLOCKED_HELP.contains("docs/problems.md"),
            "must not expose a repo path: {BLOCKED_HELP}"
        );
        assert!(
            BLOCKED_HELP.contains("A package that needs a local socket")
                && BLOCKED_HELP.contains("Common problems"),
            "{BLOCKED_HELP}"
        );

        let all = [
            SocketWall::OwnOnly,
            SocketWall::Blocked(WhyBlocked::NoStarter),
            SocketWall::Blocked(WhyBlocked::Agent),
            SocketWall::Blocked(WhyBlocked::NotTried),
            SocketWall::Blocked(WhyBlocked::NoRight),
            SocketWall::Blocked(WhyBlocked::NotHeld),
        ];
        for wall in all {
            assert_eq!(SocketWall::decode(wall.encode()), Some(wall));
            let (summary, reason, help) = describe(wall);
            let (chk_summary, chk_reason, chk_help) = describe_for_check(wall);
            let line = start_line(wall);
            assert!(!reason.is_empty(), "{wall:?}");
            assert!(!line.contains('\n'), "start line must be one line: {line}");
            assert!(!line.contains(BLOCKED_HELP), "{line}");
            if wall.is_own_only() {
                assert_eq!(summary, SOCKETS_WORK);
                assert_eq!(help, None);
                assert!(reason.contains("ID=arch") && reason.contains(&kernels));
                assert_eq!(chk_summary, SOCKETS_WORK);
                assert_eq!(chk_help, None);
                assert!(
                    chk_reason.contains("except in yards with OMP")
                        && chk_reason.contains("This is optional."),
                    "{chk_reason}"
                );
                assert_eq!(
                    line,
                    "Socket files: Socket files work in yards here (only sockets made inside this \
                     yard)."
                );
            } else {
                assert_eq!(summary, SOCKETS_BLOCKED);
                assert_eq!(help, Some(BLOCKED_HELP));
                assert_eq!(chk_summary, SOCKETS_BLOCKED);
                assert_eq!(chk_help, Some(BLOCKED_HELP));
                assert_eq!(
                    chk_reason,
                    format!("{reason} This is optional; nothing is broken.")
                );
                if wall == SocketWall::Blocked(WhyBlocked::Agent) {
                    assert!(
                        line.starts_with(&format!("Socket files: {SOCKETS_BLOCKED} (OMP "))
                            && line.contains("A package that needs a local socket")
                            && !line.contains("sandyard check"),
                        "{line}"
                    );
                } else {
                    assert!(
                        line.starts_with(&format!("Socket files: {SOCKETS_BLOCKED} ("))
                            && line.ends_with("`sandyard check` shows what helps."),
                        "{line}"
                    );
                }
                assert_eq!(
                    reason.contains("OMP"),
                    wall == SocketWall::Blocked(WhyBlocked::Agent)
                );
                assert_eq!(
                    line.contains("OMP"),
                    wall == SocketWall::Blocked(WhyBlocked::Agent)
                );
            }
        }
        let (_, not_held_reason, _) = describe(SocketWall::Blocked(WhyBlocked::NotHeld));
        assert_eq!(
            not_held_reason,
            "Sandyard could not confirm the kernel's Landlock socket layer in its self-test, so \
             it keeps the strict socket filter."
        );
        for bad in [0u8, 7, 255] {
            assert_eq!(SocketWall::decode(bad), None, "{bad}");
        }
    }

    /// Proves `decide` passes the real Landlock trial on (not an always-passing stub): an
    /// unwritable directory causes the trial to fail and forces `Blocked(NotHeld)` even on a
    /// qualifying Arch kernel.
    #[test]
    fn decide_uses_real_trial_and_fails_closed_when_dir_unwritable() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let ro_path = dir.path().join("ro");
        let rw_path = dir.path().join("rw");
        fs::create_dir(&ro_path).unwrap();
        fs::create_dir(&rw_path).unwrap();
        let rw_handle = File::open(&rw_path).unwrap();
        let ro_handle = File::open(&ro_path).unwrap();
        fs::set_permissions(&ro_path, fs::Permissions::from_mode(0o500)).unwrap();

        let arch_os = dir.path().join("os-release");
        fs::write(&arch_os, "ID=arch\n").unwrap();
        let via_decide_on = decide_on(None, &arch_os, "x86_64", "7.3.10-arch1-1", || {
            try_layer_in(&ro_handle)
        });
        let real_decide_ro = decide(None, &ro_handle);
        let real_decide_rw = decide(None, &rw_handle);
        let trial_ro = try_layer_in(&ro_handle);

        // Always restore permissions before asserting so tempdir cleanup succeeds on failure.
        let _ = fs::set_permissions(&ro_path, fs::Permissions::from_mode(0o700));

        assert!(
            trial_ro.is_err(),
            "try_layer_in must fail in a 0500 directory"
        );
        if landlock_version() >= FIRST_VERSION {
            assert_eq!(via_decide_on, SocketWall::Blocked(WhyBlocked::NotHeld));
        } else {
            assert_eq!(via_decide_on, SocketWall::Blocked(WhyBlocked::NoRight));
        }
        // When running on a qualifying Arch host, `decide` itself must distinguish a writable
        // directory (OwnOnly) from an unwritable one (Blocked(NotHeld)).
        let host_qualifies = decide_on(
            None,
            Path::new("/etc/os-release"),
            std::env::consts::ARCH,
            fs::read_to_string("/proc/sys/kernel/osrelease")
                .unwrap_or_default()
                .trim_end(),
            || Ok(()),
        ) == SocketWall::OwnOnly;
        if host_qualifies {
            assert_eq!(real_decide_rw, SocketWall::OwnOnly);
            assert_eq!(real_decide_ro, SocketWall::Blocked(WhyBlocked::NotHeld));
        } else {
            assert!(!real_decide_ro.is_own_only());
        }
    }

    #[test]
    fn check_and_preview_never_promise_more_than_decide() {
        let dir = tempfile::tempdir().unwrap();
        for (os_text, arch, release, expected_without_trial) in [
            (
                "ID=ubuntu\nVERSION_ID=24.04\n",
                "x86_64",
                "6.8.0-51-generic",
                false,
            ),
            (
                "ID=ubuntu\nVERSION_ID=26.04\n",
                "x86_64",
                "7.0.0-48-generic",
                false,
            ),
            (
                "ID=debian\nVERSION_ID=13\n",
                "x86_64",
                "6.12.10-amd64",
                false,
            ),
            (
                "ID=omarchy\nID_LIKE=arch\n",
                "x86_64",
                "7.3.10-arch1-1",
                false,
            ),
            ("ID=arch\n", "x86_64", "6.18.71-2-lts", false),
            ("ID=arch\n", "x86_64", "7.3.10-zen1-1-zen", false),
            ("ID=arch\n", "aarch64", "7.3.10-arch1-1", false),
            ("ID=arch\n", "x86_64", "7.3.10-arch1-1", true),
        ] {
            let os_file = dir.path().join("os-release");
            fs::write(&os_file, os_text).unwrap();
            // OMP is blocked by agent on every system and kernel, even when Claude qualifies.
            assert_eq!(
                decide_on(Some(PresetKind::Omp), &os_file, arch, release, || Ok(())),
                SocketWall::Blocked(WhyBlocked::Agent)
            );
            for agent in [None, Some(PresetKind::Claude)] {
                let passing = decide_on(agent, &os_file, arch, release, || Ok(()));
                let failing = decide_on(agent, &os_file, arch, release, || {
                    Err(io::Error::other("no"))
                });
                if !expected_without_trial {
                    assert_eq!(passing, SocketWall::Blocked(WhyBlocked::NotTried));
                    assert_eq!(failing, SocketWall::Blocked(WhyBlocked::NotTried));
                } else if landlock_version() >= FIRST_VERSION {
                    assert_eq!(passing, SocketWall::OwnOnly);
                    assert_eq!(failing, SocketWall::Blocked(WhyBlocked::NotHeld));
                } else {
                    assert_eq!(passing, SocketWall::Blocked(WhyBlocked::NoRight));
                    assert_eq!(failing, SocketWall::Blocked(WhyBlocked::NoRight));
                }
            }
        }
    }
}
