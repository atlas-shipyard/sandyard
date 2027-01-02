//! One set of protection checks for the launcher and the owner.

use std::ffi::OsString;
use std::fs::{self, DirBuilder, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{Duration, Instant};

use crate::escape::escape_untrusted;
use crate::presets::{AgentProgram, agent_program, get_preset};
use crate::terminal::{LateEnd, asked_to_end, end_if_asked};
use crate::tools::owner_with_tools;
use crate::types::*;
use crate::{doorway, folders, nono, wall};

fn missing(reason: impl Into<String>) -> Refusal {
    Refusal::new(RefusalKind::MissingProtection, reason)
}

fn problem(error: io::Error) -> Refusal {
    missing(error.to_string())
}

fn report(kind: ProbeKind, result: SandyardResult<String>) -> ProbeReport {
    let status = match result {
        Ok(detail) => ProbeStatus::Pass { detail },
        Err(e) => ProbeStatus::Fail {
            reason: e.message,
            hint: e.hint,
        },
    };
    ProbeReport { kind, status }
}

const fn flag_enabled(value: Option<&'static str>) -> bool {
    match value {
        Some(v) => matches!(v.as_bytes(), b"1"),
        None => false,
    }
}

/// Arm64 support stays off until the trial on a real Arm64 server passes.
/// Build with `SANDYARD_ARM64_SUPPORTED=1` to accept Ubuntu 24.04 (4 KiB pages) on Arm64.
pub const ARM64_SUPPORTED: bool = flag_enabled(option_env!("SANDYARD_ARM64_SUPPORTED"));

/// The Arm64 machine that Sandyard is tested on. `check` names it before and after the trial there.
pub const ARM64_TESTED_MACHINE: &str = "Google Cloud c4a-standard-8";

pub(crate) const PC_SYSTEM_HINT: &str =
    "Use Arch, Omarchy, Debian 13, Ubuntu 24.04 or Ubuntu 26.04 on a 64-bit PC.";

pub(crate) const ARM64_SYSTEM_HINT: &str = "Use Ubuntu 24.04 with 4 KiB pages on 64-bit Arm64, or Arch, Omarchy, Debian 13, Ubuntu 24.04 or Ubuntu 26.04 on a 64-bit PC.";

pub(crate) const SYSTEM_HINT: &str = system_hint(ARM64_SUPPORTED);

pub const fn system_hint(arm64_supported: bool) -> &'static str {
    if arm64_supported {
        ARM64_SYSTEM_HINT
    } else {
        PC_SYSTEM_HINT
    }
}

/// Host properties that decide whether this computer is supported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemFacts<'a> {
    pub arch: &'a str,
    pub pointer_bits: u32,
    pub page_size: usize,
    pub arm64_supported: bool,
}

impl SystemFacts<'static> {
    pub fn current() -> Self {
        Self {
            arch: std::env::consts::ARCH,
            pointer_bits: usize::BITS,
            page_size: host_page_size(),
            arm64_supported: ARM64_SUPPORTED,
        }
    }
}

fn host_page_size() -> usize {
    // SAFETY: `sysconf(_SC_PAGESIZE)` takes no pointers and has no preconditions.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(size).unwrap_or(0)
}

/// For a failure that names no cause with a repair of its own.
pub(crate) const REPORT: &str =
    "Run `sandyard check` again. If it fails the same way, report the problem with this message.";

pub(crate) const WSL_REFUSAL: &str = "Sandyard does not support Linux inside Windows (WSL 2).";

/// Microsoft names `/proc/sys/kernel/osrelease` and `/proc/version` as the files that hold
/// "Microsoft" or "WSL" (https://github.com/microsoft/WSL/issues/423). systemd reads osrelease
/// and treats those two strings as WSL, and not the lowercase "microsoft" of some cloud kernels
/// (`src/basic/virt.c`, systemd-detect-virt). systemd recognises Hyper-V by the processor and
/// the firmware tables, not by osrelease. When the kernel files contradict each other, this is
/// not WSL.
fn says_wsl(text: &str) -> bool {
    text.contains("Microsoft") || text.contains("WSL")
}

fn read_sign(path: &Path) -> Option<String> {
    const LIMIT: u64 = 65536;
    let mut text = String::new();
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    file.take(LIMIT + 1).read_to_string(&mut text).ok()?;
    (text.len() as u64 <= LIMIT).then_some(text)
}

fn linux_inside_windows(osrelease: &Path, version: &Path) -> bool {
    let Some(release) = read_sign(osrelease) else {
        return false;
    };
    let Some(version) = read_sign(version) else {
        return false;
    };
    let release_wsl = says_wsl(&release);
    let version_wsl = says_wsl(&version);
    // Both kernel files must agree.
    if release_wsl != version_wsl {
        return false;
    }
    release_wsl
}

pub(crate) fn refuse_wsl() -> SandyardResult<()> {
    refuse_wsl_at(
        Path::new("/proc/sys/kernel/osrelease"),
        Path::new("/proc/version"),
    )
}

pub(crate) fn refuse_wsl_at(osrelease: &Path, version: &Path) -> SandyardResult<()> {
    refuse_wsl_with(osrelease, version, ARM64_SUPPORTED)
}

pub fn refuse_wsl_with(
    osrelease: &Path,
    version: &Path,
    arm64_supported: bool,
) -> SandyardResult<()> {
    if linux_inside_windows(osrelease, version) {
        Err(Refusal::new(RefusalKind::UnsupportedSystem, WSL_REFUSAL)
            .with_hint(system_hint(arm64_supported)))
    } else {
        Ok(())
    }
}

pub fn check_supported_system(path: &Path) -> ProbeReport {
    report(
        ProbeKind::System,
        check_system_with(path, SystemFacts::current()),
    )
}

/// Stops before any probe, sign-in or change on processors other than `x86_64` when the system is
/// not supported. PCs (`x86_64`) keep their existing per-command behaviour.
pub fn require_early_system_support() -> SandyardResult<()> {
    require_early_system_support_with(Path::new("/etc/os-release"), SystemFacts::current())
}

/// The same early stop for an explicit `os-release` path and host facts.
pub fn require_early_system_support_with(
    path: &Path,
    facts: SystemFacts<'_>,
) -> SandyardResult<()> {
    if facts.arch == "x86_64" {
        return Ok(());
    }
    check_system_with(path, facts).map(|_| ())
}

/// `ID` in os-release, or nothing when the file is damaged or unclear.
pub(crate) fn system_id(path: &Path) -> Option<String> {
    read_system(path).ok().map(|(id, _)| id)
}

/// `ID` and `VERSION_ID` in os-release, as they stand there.
fn read_system(path: &Path) -> SandyardResult<(String, String)> {
    const LIMIT: u64 = 65536;
    let damaged = |reason: String| {
        Refusal::new(RefusalKind::UnsupportedSystem, reason)
            .with_hint("Restore /etc/os-release from the package of your system.")
    };
    let mut text = String::new();
    // Without this flag, opening a pipe would wait for ever.
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path);
    file.and_then(|file| match file.metadata()?.is_file() {
        true => file.take(LIMIT + 1).read_to_string(&mut text),
        false => Err(io::Error::other("it is no ordinary file")),
    })
    .map_err(|e| damaged(format!("Cannot read os-release ({e}).")))?;
    if text.len() as u64 > LIMIT {
        return Err(damaged("os-release is too large.".into()));
    }
    let unquoted = |value: &str| -> Option<String> {
        ['"', '\'']
            .into_iter()
            .find_map(|q| value.strip_prefix(q)?.strip_suffix(q))
            .map(Into::into)
    };
    let valid_quoted_other = |value: &str| -> bool {
        if let Some(inner) = value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')) {
            return !inner.contains('\'');
        }
        let Some(rest) = value.strip_prefix('"') else {
            return false;
        };
        let mut chars = rest.chars();
        while let Some(ch) = chars.next() {
            match ch {
                '\\' => {
                    if chars.next().is_none() {
                        return false;
                    }
                }
                '"' => return chars.next().is_none(),
                _ => {}
            }
        }
        false
    };
    // A shell could read any other line in its own way and find another system in it.
    let plain = |line: &str| {
        line.is_empty()
            || line.starts_with('#')
            || line.split_once('=').is_some_and(|(name, value)| {
                if !name.bytes().all(|b| b == b'_' || b.is_ascii_alphanumeric()) {
                    return false;
                }
                if matches!(name, "ID" | "VERSION_ID") {
                    let inside = unquoted(value);
                    (inside.is_some() || !value.contains([' ', '\t', ';', '&']))
                        && !inside
                            .as_deref()
                            .unwrap_or(value)
                            .contains(['"', '\'', '\\'])
                } else {
                    valid_quoted_other(value)
                        || !value.contains([' ', '\t', ';', '&', '"', '\'', '\\'])
                }
            })
    };
    if let Some(line) = text.lines().find(|line| !plain(line)) {
        return Err(damaged(format!("Unclear line in os-release: {line}")));
    }
    let field = |key: &str| {
        let mut values = text.lines().filter_map(|line| line.strip_prefix(key));
        let value = values.next().unwrap_or("");
        if values.next().is_some() {
            return Err(damaged(format!("Repeated {key} in os-release.")));
        }
        Ok(unquoted(value).unwrap_or(value.into()))
    };
    Ok((field("ID=")?, field("VERSION_ID=")?))
}

pub fn check_system_with(path: &Path, facts: SystemFacts<'_>) -> SandyardResult<String> {
    const SUPPORTED_PAGE_SIZE: usize = 4096;
    let (id, raw_version) = read_system(path)?;
    let version = if raw_version.chars().any(char::is_control) {
        "unknown".to_owned()
    } else {
        raw_version
    };
    let name = if id.is_empty() { "unknown" } else { &id };
    let space = if version.is_empty() { "" } else { " " };
    let mut details = vec![facts.arch.to_owned()];
    if facts.pointer_bits != 64 && facts.arch == "aarch64" {
        details.push(format!("{}-bit", facts.pointer_bits));
    }
    if facts.page_size != SUPPORTED_PAGE_SIZE {
        let pages = match facts.page_size {
            0 => "unknown page size".to_owned(),
            n if n.is_multiple_of(1024) => format!("{} KiB pages", n / 1024),
            n => format!("{n} B pages"),
        };
        details.push(pages);
    }
    let description = format!("{name}{space}{version} ({})", details.join(", "));
    let pc_supported = facts.arch == "x86_64"
        && facts.pointer_bits == 64
        && facts.page_size == SUPPORTED_PAGE_SIZE
        && (matches!(id.as_str(), "arch" | "omarchy")
            || (id == "debian" && version == "13")
            || (id == "ubuntu" && matches!(version.as_str(), "24.04" | "26.04")));
    if pc_supported {
        return Ok(description);
    }
    let arm64_supported = facts.arm64_supported
        && facts.arch == "aarch64"
        && facts.pointer_bits == 64
        && facts.page_size == SUPPORTED_PAGE_SIZE
        && id == "ubuntu"
        && version == "24.04";
    if arm64_supported {
        return Ok(format!(
            "{name}{space}{version} (aarch64, 4 KiB pages; test machine: {ARM64_TESTED_MACHINE})"
        ));
    }
    let reason = if !facts.arm64_supported && facts.arch == "aarch64" {
        format!("Unsupported system {description}. Arm64 Linux is not supported in this build.")
    } else {
        format!("Unsupported system {description}.")
    };
    Err(Refusal::new(RefusalKind::UnsupportedSystem, reason)
        .with_hint(system_hint(facts.arm64_supported)))
}

/// The probes of one check use the same folder in turn. A killed check leaves it behind. The next
/// one removes it, but only when the name is exact and no process has that number, or this one.
pub(crate) fn with_probe_dir<T>(
    runtime: &Path,
    probe: impl FnOnce(&Path) -> SandyardResult<T>,
) -> SandyardResult<T> {
    let _new = NewFolders::above(runtime);
    in_probe_dir(runtime, "", probe)
}

/// The same for the probe of Git, which runs beside the others and so has a folder of its own.
pub(crate) fn with_git_probe_dir<T>(
    runtime: &Path,
    probe: impl FnOnce(&Path) -> SandyardResult<T>,
) -> SandyardResult<T> {
    let _new = NewFolders::above(runtime);
    in_probe_dir(runtime, OF_GIT, probe)
}

/// The end of the name of that folder.
const OF_GIT: &str = "-git";

/// The folders down to Sandyard's runtime folder that are not there yet, the lowest first. Dropping
/// this takes them away again if there is no session.
struct NewFolders(Vec<PathBuf>);

impl NewFolders {
    fn above(runtime: &Path) -> Self {
        let missing = |dir: &&Path| matches!(dir.try_exists(), Ok(false));
        let made = runtime.ancestors().take_while(missing);
        Self(made.map(Path::to_owned).collect())
    }
}

impl Drop for NewFolders {
    fn drop(&mut self) {
        // The runtime folder of a session is always there. Without one, everything down to
        // Sandyard's folder is new, and no yard can start, so nothing else would take it away again.
        // In a session Sandyard's folder stays: another start may be about to use it.
        if self.0.len() > 1 {
            for dir in &self.0 {
                // Only an empty folder goes. One that is not there does not keep the one above it.
                let _ = fs::remove_dir(dir);
            }
        }
    }
}

fn in_probe_dir<T>(
    runtime: &Path,
    of: &str,
    probe: impl FnOnce(&Path) -> SandyardResult<T>,
) -> SandyardResult<T> {
    folders::ensure_private_dir(runtime)?;
    let problem = |e: io::Error| {
        missing(format!("Cannot use the folder {runtime:?}: {e}."))
            .with_hint("Check that it belongs to you and that its disk has space left.")
    };
    let own = std::process::id();
    let base = runtime.join(format!("probe-{own}{of}"));
    if base.try_exists().map_err(problem)? {
        folders::remove_dir_no_follow(&base)?;
    }
    for entry in fs::read_dir(runtime).map_err(problem)? {
        let entry = entry.map_err(problem)?;
        let name = entry.file_name();
        let Some((pid, of)) = name.to_str().and_then(|name| {
            let name = name.strip_prefix("probe-")?;
            let (pid, of) = match name.strip_suffix(OF_GIT) {
                Some(pid) => (pid, OF_GIT),
                None => (name, ""),
            };
            Some((pid.parse::<u32>().ok()?, of))
        }) else {
            continue;
        };
        // The other folder of this check can come and go at any moment.
        if pid != 0
            && pid != own
            && name == format!("probe-{pid}{of}").as_str()
            && entry.file_type().map_err(problem)?.is_dir()
            && !Path::new("/proc")
                .join(pid.to_string())
                .try_exists()
                .map_err(problem)?
        {
            // Only one of several checks gets it. For the others it is gone, as it should be.
            match fs::rename(entry.path(), &base) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                renamed => {
                    renamed.map_err(problem)?;
                    folders::remove_dir_no_follow(&base)?;
                }
            }
        }
    }
    DirBuilder::new()
        .mode(0o700)
        .create(&base)
        .map_err(problem)?;
    let result = probe(&base);
    folders::remove_dir_no_follow(&base)?;
    result
}

fn check_pixi() -> SandyardResult<String> {
    let _ = crate::conda::locate_and_verify_pixi()?;
    Ok(format!(
        "pixi {} checksum matched",
        crate::conda::PIXI_REQUIRED_VERSION
    ))
}

/// True when a debug test asked this probe to fail or to hang, with a line like `probe nono hangs`.
pub(crate) fn planted(probe: ProbeKind, how: &str) -> bool {
    #[cfg(debug_assertions)]
    if let Some(home) = std::env::var_os("HOME") {
        let plan = fs::read_to_string(Path::new(&home).join("fail")).unwrap_or_default();
        return plan.lines().any(|l| l == format!("probe {probe} {how}"));
    }
    let _ = (probe, how);
    false
}

fn probe_yard(base: &Path, binary: CheckedFile) -> SandyardResult<()> {
    let programs = doorway::programs_dir()?;
    let home = folders::ensure_private_dir(&base.join("home"))?;
    let copy = folders::ensure_private_dir(&base.join("copy"))?;
    folders::ensure_private_dir(&base.join("copy/.git"))?;
    let protected = wall::protected_paths_for_run(None)?;
    let protected_mounts = wall::prepare_placeholders(&copy, &home, &protected)?;
    let rules = EffectiveRules {
        rules: Rules::default(),
        preset: None,
        checksum_sha256: String::new(),
    };
    let profile = Path::new("/run/profile.json");
    nono::write_profile(&base.join("profile.json"), &rules, &[], true)?;
    let mount = |file, target| VerifiedMount {
        source: CheckedHandle::File(file),
        target,
        access: MountAccess::ReadOnly,
    };
    let mut run_files = vec![mount(
        folders::open_checked_file(base, Path::new("profile.json"), true)?,
        profile.into(),
    )];
    let program = nono::place_in_yard(&binary);
    if program.starts_with("/run/") {
        run_files.push(mount(binary, program.into()));
    }
    let mut inner_command = vec![program.into()];
    inner_command.extend(nono::build_nono_args(
        profile,
        true,
        &nono::PROBE_COMMAND.map(OsString::from),
    ));
    let plan = wall::build_mount_plan(WallInputs {
        root: doorway::open_root(&programs)?,
        yard_home: home,
        copy_dir: copy,
        ca_bundle: wall::detect_ca_bundle()?,
        run_files,
        tool_dirs: vec![],
        protected_mounts,
        protected,
        paths: SandyardPaths::with_base(base),
        tmpfs_size_bytes: 4 << 20,
        env: nono::nono_environment()
            .map(|(k, v)| (k.into(), v.into()))
            .into(),
        inner_command,
    })?;
    let (ours, theirs) = doorway::create_handoff_socketpair()?;
    let (out, writer) = io::pipe().map_err(problem)?;
    let (err, errors) = io::pipe().map_err(problem)?;
    let mut yard = doorway::spawn_wall_with_outputs(
        &programs.join("sandyard-wall"),
        plan,
        theirs,
        writer.into(),
        errors.into(),
    )?;
    let handoff = UnixStream::from(ours);
    let port = doorway::receive_and_verify_doorway(&handoff, yard.pid()).and_then(move |port| {
        doorway::accept_doorway(handoff).map_err(problem)?;
        Ok(port)
    });
    if planted(ProbeKind::Nono, "hangs") {
        // SAFETY: the helper is not waited for yet, so its group still has this number.
        unsafe { libc::kill(-(yard.pid() as i32), libc::SIGSTOP) };
    }
    // The guard stops and reaps the helper on every early return, including a full pipe.
    let end = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = yard.try_wait()? {
            break status;
        }
        asked_to_end()?;
        if Instant::now() >= end {
            return Err(missing("The nono check timed out.").with_hint(doorway::BUSY));
        }
        std::thread::sleep(Duration::from_millis(2));
    };
    let read = |pipe: io::PipeReader| {
        let mut bytes = vec![];
        pipe.take(4097).read_to_end(&mut bytes).map_err(problem)?;
        if bytes.len() > 4096 {
            return Err(missing("Too much output from nono."));
        }
        Ok(bytes)
    };
    if planted(ProbeKind::Nono, "fails") {
        return Err(missing("Planted by a test."));
    }
    let stderr = read(err)?;
    let said = String::from_utf8_lossy(&stderr).into_owned();
    // After the handover, the helper or bubblewrap can still fail before nono starts.
    let outside = ["sandyard-wall: ", "bwrap: "];
    if port.is_err() || outside.iter().any(|name| said.starts_with(name)) {
        return Err(doorway::not_started(port.err(), &said));
    }
    nono::judge_probe(&Output {
        status,
        stdout: read(out)?,
        stderr,
    })
}

/// Lets a debug test say that this probe has failed, whatever it has found.
fn unless_planted(probe: ProbeReport) -> ProbeReport {
    match planted(probe.kind, "fails") {
        true => report(probe.kind, Err(missing("Planted by a test."))),
        false => probe,
    }
}

/// What `check` says about nono. `setup` is the advice for a nono that is missing or wrong, on
/// Ubuntu where `sandyard setup` installs it. A right one that fails in a yard keeps the advice of
/// `probe`, and `checked` replaces it when the setup is not complete.
fn nono_report<T>(
    found: SandyardResult<T>,
    setup: Option<impl FnOnce() -> String>,
    probe: impl FnOnce(T) -> SandyardResult<()>,
    checked: impl Fn(ProbeReport) -> ProbeReport,
) -> ProbeReport {
    let result = match found {
        Ok(binary) => probe(binary).map(|()| "nono protected a folder in an offline yard".into()),
        Err(error) if error.kind == RefusalKind::NonoVerificationFailed => match setup {
            Some(advice) => return report(ProbeKind::Nono, Err(error.with_hint(advice()))),
            None => Err(error),
        },
        Err(error) => Err(error),
    };
    checked(report(ProbeKind::Nono, result))
}

/// The line `bubblewrap`. What the program itself lacks comes first and keeps its advice: a yard
/// that does not start names it less well, and `sandyard setup` installs no bubblewrap.
fn bubblewrap_report(
    program: SandyardResult<()>,
    yard: impl FnOnce() -> ProbeReport,
) -> ProbeReport {
    match program {
        Ok(()) => yard(),
        Err(refusal) => report(ProbeKind::Bubblewrap, Err(refusal)),
    }
}

pub fn run_all_probes(paths: &SandyardPaths, rules: Option<&Rules>) -> CheckReport {
    run_all_probes_on(
        paths,
        rules,
        Path::new("/etc/os-release"),
        SystemFacts::current(),
    )
}

fn run_all_probes_on(
    paths: &SandyardPaths,
    rules: Option<&Rules>,
    os_release: &Path,
    facts: SystemFacts<'_>,
) -> CheckReport {
    let defaults = Rules::default();
    let rules = rules.unwrap_or(&defaults);
    let system = report(ProbeKind::System, check_system_with(os_release, facts));
    let ubuntu =
        matches!(&system.status, ProbeStatus::Pass {detail} if detail.starts_with("ubuntu "));
    let problem = crate::setup::installation_problem();
    // Keep genuine startup errors and still run both probes. Even a working old
    // installation must be updated if its policy or helper differs from this release.
    let checked = |mut probe: ProbeReport| {
        if let Some(problem) = &problem {
            match &mut probe.status {
                ProbeStatus::Fail { hint, .. } => hint.clone_from(&problem.hint),
                _ => return report(probe.kind, Err(problem.clone())),
            }
        }
        probe
    };
    // Every probe puts away what it has started, also when somebody presses Ctrl-C.
    let _late = LateEnd::hold();
    // Two probes make folders at the same time. So the folder above them is there before the first
    // one looks, and goes after the last one. Each probe that needs it says itself what is wrong.
    let _new = NewFolders::above(&paths.runtime_dir);
    let _ = folders::ensure_private_dir(&paths.runtime_dir);
    std::thread::scope(|scope| {
        // The probes of the limits wait for systemd and the kernel most of their time, and the one
        // of Git for Git, so they run beside the others. Each keeps its own time limit. All of them
        // must end before the report. A refusal names them in the order of
        // `ProbeKind::ALL_REQUIRED`, whichever failed first.
        let services = scope.spawn(|| crate::service::probe_limits_of_both(rules));
        let git = scope.spawn(|| crate::safe_git::probe(&paths.runtime_dir));
        let nono_binary = scope.spawn(nono::locate_and_verify_nono);
        let pixi = scope.spawn(check_pixi);
        let wall_probe = unless_planted(wall::probe());
        let doorway_probe = unless_planted(bubblewrap_report(wall::check_bubblewrap(), || {
            checked(doorway::probe_at(&paths.runtime_dir))
        }));
        let own_addresses = unless_planted(crate::address::probe(&rules.own_addresses));
        let disk_reserve = unless_planted(crate::reserve::probe(
            &paths.yards_dir,
            rules.disk_reserve_bytes,
        ));
        let nono_res = nono_report(
            nono_binary
                .join()
                .unwrap_or_else(|_| Err(missing("The nono check stopped before finishing."))),
            ubuntu.then_some(|| {
                if crate::setup::can_install_nono() {
                    crate::setup::advice()
                } else {
                    crate::setup::nono_advice()
                }
            }),
            |binary| with_probe_dir(&paths.runtime_dir, |base| probe_yard(base, binary)),
            checked,
        );
        let pixi_res = pixi
            .join()
            .unwrap_or_else(|_| Err(missing("The pixi check stopped before finishing.")));
        let [service_probe, shared_limit] = services.join().unwrap_or_else(|_| {
            let stopped = || Err(missing("The service check stopped before finishing."));
            [ProbeKind::Limits, ProbeKind::SharedLimit].map(|kind| report(kind, stopped()))
        });
        let safe_git_probe = git.join().unwrap_or_else(|_| {
            let stopped = missing("The Git check stopped before finishing.");
            report(ProbeKind::Git, Err(stopped))
        });
        let mut report = CheckReport {
            probes: vec![
                unless_planted(system),
                wall_probe,
                doorway_probe,
                nono_res,
                unless_planted(report(ProbeKind::Pixi, pixi_res)),
                service_probe,
                safe_git_probe,
                own_addresses,
                shared_limit,
                disk_reserve,
            ],
        };
        ask_for_no_report_elsewhere(&mut report.probes);
        report
    })
}

/// On a system that is not supported a failed check is expected, so its advice asks for no report.
fn ask_for_no_report_elsewhere(probes: &mut [ProbeReport]) {
    let failed = |p: &ProbeReport| matches!(p.status, ProbeStatus::Fail { .. });
    if probes
        .iter()
        .any(|p| p.kind == ProbeKind::System && failed(p))
    {
        for probe in probes {
            let Some(advice) = explanation(probe).1 else {
                continue;
            };
            if let ProbeStatus::Fail { hint, .. } = &mut probe.status {
                *hint = Some(without_the_request(&advice));
            }
        }
    }
}

/// `advice` without its request for a report, which is a sentence or the second half of one.
fn without_the_request(advice: &str) -> String {
    let sentences = advice.split_inclusive(". ").filter_map(|sentence| {
        match sentence.to_ascii_lowercase().contains("report the problem") {
            false => Some(sentence.to_owned()),
            true => sentence
                .split_once(", and report")
                .map(|(rest, _)| format!("{rest}.")),
        }
    });
    sentences.collect::<String>().trim_end().to_owned()
}

pub fn require_all_protections(
    paths: &SandyardPaths,
    rules: Option<&Rules>,
) -> SandyardResult<CheckReport> {
    require_early_system_support()?;
    let report = run_all_probes(paths, rules);
    asked_to_end()?;
    require(report)
}

fn require(report: CheckReport) -> SandyardResult<CheckReport> {
    let failed = report.missing_or_failed();
    let Some(first) = failed.first() else {
        return Ok(report);
    };
    let names = failed
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let probe = report.probes.iter().find(|p| p.kind == *first);
    let reason = probe
        .map(line)
        .unwrap_or_else(|| format!("{first} was not checked."));
    let setup = probe
        .and_then(|p| explanation(p).1)
        .is_some_and(|help| help.contains("`sandyard setup`"));
    let next = match setup {
        true => {
            "`sandyard setup` asks for your password. After it, run `sandyard check` for the \
             full list."
        }
        false => "Run `sandyard check` for the full list.",
    };
    let message = format!("These checks of this computer failed: {names}. {reason}");
    // A full disk alone has its own code, as for the same stop while a yard runs.
    let refusal = match failed[..] {
        [ProbeKind::DiskReserve] if probe.is_some_and(crate::reserve::measured_low) => {
            Refusal::new(RefusalKind::DiskReserveLow, message)
        }
        _ => missing(message),
    };
    Err(refusal.with_hint(next))
}

fn line(probe: &ProbeReport) -> String {
    let (detail, advice) = explanation(probe);
    match advice {
        Some(help) => format!("{}: failed\n  {detail}\n  {help}", probe.kind),
        None => format!("{}: passed ({detail})", probe.kind),
    }
}

pub(crate) fn explanation(probe: &ProbeReport) -> (String, Option<String>) {
    use ProbeKind::*;
    let kind = probe.kind;
    // Sandyard's own sentences have the names in quotes, so these two signs stay as they are.
    let safe = |s: &str| {
        let shown = escape_untrusted(s.as_bytes(), 300);
        shown.replace("\\\"", "\"").replace("\\\\", "\\")
    };
    match &probe.status {
        ProbeStatus::Pass { detail } => (safe(detail), None),
        ProbeStatus::Fail { reason, hint } => {
            // A failure with a repair of its own says it where it is made. What stands here must
            // be true for every other failure of the line.
            let help = hint.as_deref().unwrap_or(match kind {
                System => SYSTEM_HINT,
                OwnAddresses => "Do not use Sandyard here, and report the problem.",
                Kernel | Bubblewrap | Nono | Pixi | Limits | Git | SharedLimit | DiskReserve => {
                    REPORT
                }
            });
            (safe(reason), Some(safe(help)))
        }
    }
}

/// Runs `sandyard check`'s probes, stopping before any probe on unsupported non-`x86_64` systems.
pub fn collect_on(
    paths: &SandyardPaths,
    os_release: &Path,
    facts: SystemFacts<'_>,
) -> SandyardResult<CheckReport> {
    collect_with_sockets_on(paths, os_release, facts).map(|(report, _)| report)
}

pub(crate) fn collect_with_sockets(
    paths: &SandyardPaths,
) -> SandyardResult<(CheckReport, crate::socket_wall::SocketWall)> {
    collect_with_sockets_on(paths, Path::new("/etc/os-release"), SystemFacts::current())
}

/// Runs `sandyard check`'s required probes and evaluates optional socket-file support using the
/// single [`crate::socket_wall`] decision rule (including the live self-test inside a private
/// probe folder when the system, processor, kernel family, and Landlock ABI qualify).
pub fn collect_with_sockets_on(
    paths: &SandyardPaths,
    os_release: &Path,
    facts: SystemFacts<'_>,
) -> SandyardResult<(CheckReport, crate::socket_wall::SocketWall)> {
    require_early_system_support_with(os_release, facts)?;
    let rules = crate::rules::load_rules_of_the_files(paths, None)?;
    let report = run_all_probes_on(paths, Some(&rules), os_release, facts);
    let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let sockets = socket_wall_on(paths, os_release, facts.arch, release.trim_end());
    end_if_asked();
    Ok((report, sockets))
}

/// Evaluates [`crate::socket_wall::decide_on`] for `sandyard check` using a temporary private
/// folder below `paths.runtime_dir` only when the system, processor, kernel, and Landlock ABI
/// qualify. Leaves no folder behind and fails closed if the folder cannot be created.
pub(crate) fn socket_wall_on(
    paths: &SandyardPaths,
    os_release: &Path,
    arch: &str,
    release: &str,
) -> crate::socket_wall::SocketWall {
    let _late = LateEnd::hold();
    crate::socket_wall::decide_on(None, os_release, arch, release, || {
        with_probe_dir(&paths.runtime_dir, |base| {
            let dir = File::open(base).map_err(problem)?;
            crate::socket_wall::try_layer_in(&dir).map_err(problem)
        })
        .map_err(|e| io::Error::other(e.message))
    })
}

/// Formats the optional `socket-files:` block printed after the required probes in `sandyard check`.
pub(crate) fn socket_files_lines(wall: crate::socket_wall::SocketWall) -> String {
    let (summary, reason, help) = crate::socket_wall::describe_for_check(wall);
    match help {
        Some(help) => format!("socket-files: {summary}\n  {reason}\n  {help}"),
        None => format!("socket-files: {summary}\n  {reason}"),
    }
}

/// A run writes its log in this folder and stops where it cannot, and no probe of the list looks
/// at it. Opened as a run opens it.
pub(crate) fn log_folder(paths: &SandyardPaths) -> SandyardResult<()> {
    // Says why a link on the way is not followed, where the walk would only name the link. Only
    // of the owner's part, above `sandyard/logs`.
    if let Some(owners) = paths.logs_dir.ancestors().nth(2) {
        folders::real_place(owners).map_err(folders::at(&paths.logs_dir))?;
    }
    folders::ensure_private_dir(&paths.logs_dir).map(drop)
}

/// What `sandyard check --agent` says: the program that a new yard starts for this agent, or the
/// refusal that `sandyard run` would give.
#[derive(Debug)]
pub(crate) struct AgentReport {
    pub kind: PresetKind,
    /// Whether the program was compared with the project of the current folder.
    pub in_a_project: bool,
    /// Why the project of the current folder was not used, when it or the folder could not be read.
    pub unread_project: Option<String>,
    pub found: SandyardResult<AgentProgram>,
}

/// How the current folder stands to a project, for `check --agent`.
#[derive(Debug)]
enum ProjectLook {
    Found(crate::types::ProjectIdentity),
    None,
    Unreadable(String),
}

/// A `.git` on the way up means this folder belongs to a project, even when that project cannot be read.
fn git_marker_above(here: &Path) -> bool {
    let start = fs::canonicalize(here).unwrap_or_else(|_| here.to_path_buf());
    start
        .ancestors()
        .any(|root| root.join(".git").symlink_metadata().is_ok())
}

fn look_for_project(here: &Path) -> ProjectLook {
    match crate::yards::identify_project(here) {
        Ok(project) => ProjectLook::Found(project),
        Err(refusal) => {
            if git_marker_above(here) || refusal.kind != RefusalKind::NotAGitRepository {
                ProjectLook::Unreadable(refusal.message)
            } else {
                ProjectLook::None
            }
        }
    }
}

/// Asks what a start in the current folder asks, with the rules of a new yard. A yard whose own rules
/// file has `tool_dirs` can find another program. Nothing is started.
pub(crate) fn find_agent(paths: &SandyardPaths, kind: PresetKind) -> AgentReport {
    let look = crate::cli::resolve_project_dir(None).map(|here| look_for_project(&here));
    let (project, unread_project) = match look {
        Ok(ProjectLook::Found(project)) => (Some(project), None),
        Ok(ProjectLook::Unreadable(why)) => (None, Some(why)),
        Ok(ProjectLook::None) => (None, None),
        Err(refusal) => (None, Some(refusal.message)),
    };
    let find = || {
        let rules = crate::rules::load_rules_of_the_files(paths, None)?;
        let (owner, tool_dirs) = owner_with_tools(paths, &rules, None, project.as_ref())?;
        agent_program(&get_preset(kind)?, &tool_dirs, &owner)
    };
    AgentReport {
        kind,
        in_a_project: project.is_some(),
        unread_project,
        found: find(),
    }
}

impl AgentReport {
    /// The detail and the further lines: advice for a refusal, a note for another program.
    pub(crate) fn explanation(&self) -> (String, Option<String>) {
        // The advice can have a line to copy, so nothing here is cut short.
        let shown = |text: &str| escape_control_chars(text, true);
        match &self.found {
            Ok(program) => {
                let mut detail = format!(
                    "a new yard starts {:?}; it was not started here",
                    program.path
                );
                if let Some(why) = &self.unread_project {
                    detail += ", and not compared with a project, because ";
                    detail += &shown(why);
                } else if !self.in_a_project {
                    detail +=
                        ", and not compared with a project, because the current folder is in none";
                }
                let warning = program
                    .warning
                    .as_deref()
                    .map(|text| format!("sandyard: warning: {text}"));
                let notes: Vec<_> = warning
                    .iter()
                    .map(String::as_str)
                    .chain(program.other.as_deref())
                    .map(shown)
                    .collect();
                let more = (!notes.is_empty()).then(|| notes.join("\n"));
                (detail, more)
            }
            Err(refusal) => (shown(&refusal.message), refusal.hint.as_deref().map(shown)),
        }
    }

    fn lines(&self) -> String {
        let (detail, more) = self.explanation();
        let mut text = match self.found {
            Ok(_) => format!("agent {}: passed ({detail})", self.kind),
            Err(_) => format!("agent {}: failed\n{detail}", self.kind),
        };
        if let Some(more) = more {
            text += "\n";
            text += &more;
        }
        text.replace('\n', "\n  ")
    }
}

/// The exit code of `sandyard check`: 0 only if every check passed, and the one of the agent too.
pub(crate) fn status(report: &CheckReport, agent: Option<&AgentReport>) -> i32 {
    match agent {
        Some(agent) if agent.found.is_err() => REFUSAL_EXIT_CODE,
        _ => crate::cli::check_status(report),
    }
}

pub fn run_check_command(paths: &SandyardPaths, agent: Option<PresetKind>) -> SandyardResult<i32> {
    let (report, sockets) = collect_with_sockets(paths)?;
    let agent = agent.map(|kind| find_agent(paths, kind));
    let mut out = io::stdout().lock();
    let written = report
        .probes
        .iter()
        .try_for_each(|probe| writeln!(out, "{}", line(probe)))
        .and_then(|()| writeln!(out, "{}", socket_files_lines(sockets)))
        .and_then(|()| match &agent {
            Some(agent) => writeln!(out, "{}", agent.lines()),
            None => Ok(()),
        })
        .and_then(|()| out.flush());
    crate::printed::output(written, "the check results")?;
    log_folder(paths)?;
    Ok(status(&report, agent.as_ref()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_leaves_live_probes_and_unrelated_entries_alone() {
        fs::create_dir_all("target/tmp").unwrap();
        let dir = tempfile::tempdir_in("target/tmp").unwrap();
        let runtime = dir.path().join("sandyard");
        folders::ensure_private_dir(&runtime).unwrap();
        let keep = [
            "probe-1",
            "probe-other",
            "probe-04194305",
            "probe-1-git",
            "probe-4194305-other",
            "probe-04194305-git",
        ];
        let killed = ["probe-4194305", "probe-4194305-git"];
        for name in keep.into_iter().chain(killed) {
            fs::create_dir_all(runtime.join(name).join("home")).unwrap();
        }
        // A killed check that had the number of this one.
        let own = format!("probe-{}", std::process::id());
        let of_git = format!("{own}-git");
        for name in [&own, &of_git] {
            fs::create_dir_all(runtime.join(name).join("home")).unwrap();
        }
        // The one of Git can be in use now, so only the probe of Git takes it away.
        with_probe_dir(&runtime, |base| {
            assert_eq!(base, runtime.join(&own));
            assert_eq!(fs::read_dir(base).unwrap().count(), 0);
            Ok(())
        })
        .unwrap();
        assert!(!runtime.join(&own).exists());
        assert!(runtime.join(&of_git).join("home").exists());
        with_git_probe_dir(&runtime, |base| {
            assert_eq!(base, runtime.join(&of_git));
            assert_eq!(fs::read_dir(base).unwrap().count(), 0);
            Ok(())
        })
        .unwrap();
        for name in keep {
            assert!(runtime.join(name).join("home").exists());
        }
        assert_eq!(fs::read_dir(&runtime).unwrap().count(), keep.len());
        dir.close().unwrap();
    }

    /// Without a session the folder above them is new for both, and neither may take it from the
    /// other.
    #[test]
    fn two_probes_at_once_each_keep_a_folder_and_leave_none() {
        fs::create_dir_all("target/tmp").unwrap();
        let dir = tempfile::tempdir_in("target/tmp").unwrap();
        let state = dir.path().join("state");
        let runtime = state.join("run/sandyard");
        for _ in 0..100 {
            let _new = NewFolders::above(&runtime);
            folders::ensure_private_dir(&runtime).unwrap();
            let look = |base: &Path| {
                fs::write(base.join("file"), "").map_err(problem)?;
                std::thread::yield_now();
                fs::remove_file(base.join("file")).map_err(problem)
            };
            std::thread::scope(|scope| {
                let git = scope.spawn(|| with_git_probe_dir(&runtime, look));
                with_probe_dir(&runtime, look).unwrap();
                git.join().unwrap().unwrap();
            });
            assert_eq!(fs::read_dir(&runtime).unwrap().count(), 0);
        }
        assert!(!state.exists());
        dir.close().unwrap();
    }

    #[test]
    fn a_look_without_a_session_leaves_no_folder_behind() {
        fs::create_dir_all("target/tmp").unwrap();
        let dir = tempfile::tempdir_in("target/tmp").unwrap();
        let state = dir.path().join("state");
        let runtime = state.join("run/sandyard");
        let look = |ends: bool| {
            let seen = with_probe_dir(&runtime, |base| {
                assert!(base.is_dir());
                ends.then_some(()).ok_or_else(|| missing("no"))
            });
            assert_eq!(seen.is_ok(), ends);
        };
        for ends in [true, false] {
            look(ends);
            assert!(!state.exists());
        }
        // One of the new folders is already gone. The one above it goes all the same.
        let gone = with_probe_dir(&runtime, |_| {
            fs::remove_dir_all(&runtime).unwrap();
            Ok(())
        });
        assert!(gone.is_err() && !state.exists());
        // What was there before stays, also when it is empty.
        fs::create_dir(&state).unwrap();
        look(true);
        assert_eq!(fs::read_dir(&state).unwrap().count(), 0);
        // In a session only the last folder is new.
        fs::create_dir(state.join("run")).unwrap();
        look(true);
        assert_eq!(fs::read_dir(&runtime).unwrap().count(), 0);
        dir.close().unwrap();
    }

    #[test]
    fn a_reason_is_shown_as_it_was_written() {
        let reason = "\"/a\\b\": unexpected \"etc\x1b\" in the empty root";
        let refusal = Refusal::new(RefusalKind::UnsafeFolder, reason).with_hint("Do \"it\".");
        assert_eq!(
            line(&report(ProbeKind::Bubblewrap, Err(refusal))),
            "bubblewrap: failed\n  \"/a\\b\": unexpected \"etc\\x1b\" in the empty root\n  Do \"it\"."
        );
    }

    fn passing() -> CheckReport {
        CheckReport {
            probes: ProbeKind::ALL_REQUIRED
                .map(|kind| report(kind, Ok("working".into())))
                .into(),
        }
    }

    #[test]
    fn inspection_matches_every_plain_probe_and_its_status() {
        let mut checks = passing();
        for i in 0..=checks.probes.len() {
            if i > 0 {
                let probe = &mut checks.probes[i - 1];
                *probe = report(
                    probe.kind,
                    Err(Refusal::new(RefusalKind::MissingProtection, "missing")),
                );
            }
            for sockets in [
                crate::socket_wall::SocketWall::Blocked(crate::socket_wall::WhyBlocked::NotTried),
                crate::socket_wall::SocketWall::OwnOnly,
            ] {
                let data = crate::json_commands::check_data(&checks, sockets, None);
                assert_eq!(crate::cli::check_status(&checks) == 0, i == 0);
                let rows = data["checks"].as_array().unwrap();
                assert_eq!(rows.len(), checks.probes.len());
                for (probe, row) in checks.probes.iter().zip(rows) {
                    assert_eq!(row["passed"], probe.is_passed());
                    let name = row["name"].as_str().unwrap();
                    let detail = row["detail"].as_str().unwrap();
                    let rendered = match row["advice"].as_str() {
                        None => format!("{name}: passed ({detail})"),
                        Some(help) => format!("{name}: failed\n  {detail}\n  {help}"),
                    };
                    assert_eq!(rendered, line(probe));
                }
                let sf = &data["socket_files"];
                assert_eq!(sf["allowed"], sockets.is_own_only());
                let summary = sf["summary"].as_str().unwrap();
                let reason = sf["reason"].as_str().unwrap();
                let rendered_sf = match sf["help"].as_str() {
                    Some(help) => format!("socket-files: {summary}\n  {reason}\n  {help}"),
                    None => format!("socket-files: {summary}\n  {reason}"),
                };
                assert_eq!(rendered_sf, socket_files_lines(sockets));
            }
        }
    }

    /// The text and the JSON say the same about the agent, and a yard that cannot start it makes
    /// the whole check fail, also when every protection works.
    #[test]
    fn the_agent_counts_for_the_result_and_reads_alike_in_both_forms() {
        let sockets =
            crate::socket_wall::SocketWall::Blocked(crate::socket_wall::WhyBlocked::NotTried);
        let schema: serde_json::Value =
            serde_json::from_str(include_str!("../docs/schema/check.json")).unwrap();
        let agent = |found| AgentReport {
            kind: PresetKind::Claude,
            in_a_project: true,
            unread_project: None,
            found,
        };
        let found = |other: Option<&str>| {
            Ok(AgentProgram {
                path: "/usr/local/bin/claude".into(),
                other: other.map(str::to_owned),
                warning: None,
            })
        };
        let refusal = Refusal::new(RefusalKind::SetupFailed, "It is not\u{1b} there.")
            .with_hint("Write this line:\ntool_dirs = [\"/home/you/.local/bin\"]");
        let starts = "a new yard starts \"/usr/local/bin/claude\"; it was not started here";
        for (report, passed, lines) in [
            (
                agent(found(None)),
                true,
                format!("agent claude: passed ({starts})"),
            ),
            (
                agent(found(Some("Another one\nis first."))),
                true,
                format!("agent claude: passed ({starts})\n  Another one\n  is first."),
            ),
            (
                agent(Err(refusal)),
                false,
                "agent claude: failed\n  It is not\\x1b there.\n  Write this line:\n  \
                 tool_dirs = [\"/home/you/.local/bin\"]"
                    .to_owned(),
            ),
        ] {
            assert_eq!(report.lines(), lines);
            assert_eq!(status(&passing(), Some(&report)) == 0, passed);
            let mut checks = passing();
            checks.probes[0].status = ProbeStatus::Fail {
                reason: "removed".into(),
                hint: None,
            };
            assert_ne!(status(&checks, Some(&report)), 0);

            let data = crate::json_commands::check_data(&passing(), sockets, Some(&report));
            let whole = serde_json::json!({"schema_version": 1, "data": data, "error": null});
            assert!(jsonschema::is_valid(&schema, &whole), "{whole}");
            let row = &data["agent"];
            assert_eq!(row["name"], "claude");
            assert_eq!(row["passed"], passed);
            assert_eq!(row["program"].is_string(), passed);
            let (detail, more) = report.explanation();
            assert_eq!(row["detail"], detail);
            let text = if passed { "note" } else { "advice" };
            assert_eq!(row[text], serde_json::json!(more));
            assert!(row[if passed { "advice" } else { "note" }].is_null());
        }
        // Landed work can change what lies in a project, and a start there looks at that.
        let outside = AgentReport {
            in_a_project: false,
            ..agent(found(None))
        };
        let more = "and not compared with a project, because the current folder is in none";
        assert_eq!(
            outside.lines(),
            format!("agent claude: passed ({starts}, {more})")
        );
        let unread = AgentReport {
            unread_project: Some("This folder is not a Git project that Sandyard can use.".into()),
            ..outside
        };
        let said = unread.lines();
        assert!(
            said.contains("This folder is not a Git project that Sandyard can use."),
            "{said}"
        );
        assert!(!said.contains("current folder is in none"), "{said}");
        // Without the option nothing is new: a program that reads the old answer still can.
        assert_eq!(status(&passing(), None), 0);
        let data = crate::json_commands::check_data(&passing(), sockets, None);
        assert!(data.get("agent").is_none(), "{data}");
    }

    /// A folder with a damaged `.git` is not "in none". The look names why the project could not be read.
    #[test]
    fn a_project_that_cannot_be_read_is_not_called_none() {
        // The default temporary folder can sit under a `.git` of its own, so these folders are made
        // where no Git marker stands above them.
        let empty = tempfile::tempdir_in("/var/tmp").unwrap();
        assert!(
            !git_marker_above(empty.path()),
            "the empty folder sits under a .git"
        );
        match look_for_project(empty.path()) {
            ProjectLook::None => {}
            other => panic!("{other:?}"),
        }

        let damaged = tempfile::tempdir_in("/var/tmp").unwrap();
        fs::create_dir(damaged.path().join(".git")).unwrap();
        match look_for_project(damaged.path()) {
            ProjectLook::Unreadable(why) => {
                assert!(
                    why.contains("not a Git project") || why.contains(".git"),
                    "{why}"
                );
            }
            other => panic!("{other:?}"),
        }
    }

    /// Somebody has removed the current folder. Whether it was in a project is not known, so the answer
    /// does not say that it is in none. The folder belongs to a whole process, so a second one asks.
    #[test]
    fn a_current_folder_that_is_gone_is_not_called_none() {
        const GONE: &str = "SANDYARD_TEST_GONE_FOLDER";
        if let Some(base) = std::env::var_os(GONE) {
            fs::remove_dir(std::env::current_dir().unwrap()).unwrap();
            let base = Path::new(&base);
            let paths = SandyardPaths {
                config_file: base.join("config_file"),
                yards_dir: base.join("yards_dir"),
                reviews_dir: base.join("reviews_dir"),
                logs_dir: base.join("logs_dir"),
                runtime_dir: base.join("runtime_dir"),
            };
            let report = AgentReport {
                found: Ok(AgentProgram {
                    path: "/usr/local/bin/claude".into(),
                    other: None,
                    warning: None,
                }),
                ..find_agent(&paths, PresetKind::Claude)
            };
            let said = report.lines();
            assert!(
                said.contains(
                    "because Could not determine current working directory: No such file"
                ),
                "{said}"
            );
            assert!(!said.contains("current folder is in none"), "{said}");
            return;
        }
        let base = tempfile::tempdir().unwrap();
        let here = base.path().join("here");
        fs::create_dir(&here).unwrap();
        let asked = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "check::tests::a_current_folder_that_is_gone_is_not_called_none",
            ])
            .env(GONE, base.path())
            .current_dir(&here)
            .output()
            .unwrap();
        let out = String::from_utf8_lossy(&asked.stdout);
        assert!(asked.status.success() && out.contains("1 passed"), "{out}");
        assert!(!here.exists());
    }

    fn start(report: CheckReport, marker: &Path) -> SandyardResult<()> {
        require(report)?;
        let status = std::process::Command::new("/usr/bin/touch")
            .env_clear()
            .arg(marker)
            .status()
            .unwrap();
        assert!(status.success());
        Ok(())
    }

    #[test]
    fn each_failed_protection_alone_prevents_a_start() {
        std::fs::create_dir_all("target/tmp").unwrap();
        let dir = tempfile::tempdir_in("target/tmp").unwrap();
        let marker = dir.path().join("started");
        for (index, kind) in ProbeKind::ALL_REQUIRED.into_iter().enumerate() {
            start(passing(), &marker).unwrap();
            std::fs::remove_file(&marker).unwrap();
            let mut checks = passing();
            checks.probes[index] = report(kind, Err(missing("removed")));
            let refusal = start(checks, &marker).unwrap_err();
            assert_eq!(refusal.kind, RefusalKind::MissingProtection, "{kind}");
            assert_eq!(
                refusal.message.split_once(". ").unwrap().0,
                format!("These checks of this computer failed: {kind}")
            );
            assert!(refusal.message.contains("removed"));
            assert!(!marker.exists());
        }
        dir.close().unwrap();
    }

    #[test]
    fn absent_duplicate_and_failed_protections_are_all_named() {
        let mut checks = passing();
        checks.probes[1].kind = ProbeKind::Git;
        for probe in &mut checks.probes[8..] {
            *probe = report(probe.kind, Err(missing("removed")));
        }
        assert!(require(checks).unwrap_err().message.starts_with(
            "These checks of this computer failed: kernel, git, shared-limit, disk-reserve."
        ));
    }

    #[test]
    fn the_system_refusal_reaches_the_gate_and_is_safe_to_print() {
        std::fs::create_dir_all("target/tmp").unwrap();
        let dir = tempfile::tempdir_in("target/tmp").unwrap();
        let file = dir.path().join("os-release");
        let marker = dir.path().join("started");
        let pc_facts = SystemFacts {
            arch: "x86_64",
            pointer_bits: 64,
            page_size: 4096,
            arm64_supported: false,
        };
        let check = |text: &str| {
            std::fs::write(&file, text).unwrap();
            let mut checks = passing();
            checks.probes[0] = report(ProbeKind::System, check_system_with(&file, pc_facts));
            start(checks, &marker)
        };
        assert_eq!(
            system_hint(false),
            "Use Arch, Omarchy, Debian 13, Ubuntu 24.04 or Ubuntu 26.04 on a 64-bit PC."
        );
        assert_eq!(
            system_hint(true),
            "Use Ubuntu 24.04 with 4 KiB pages on 64-bit Arm64, or Arch, Omarchy, Debian 13, Ubuntu 24.04 or Ubuntu 26.04 on a 64-bit PC."
        );
        assert_eq!(SYSTEM_HINT, system_hint(ARM64_SUPPORTED));
        for text in [
            "ID=ubuntu\nVERSION_ID=24.04",
            "ID=ubuntu\nVERSION_ID=\"26.04\"",
        ] {
            check(text).unwrap();
            std::fs::remove_file(&marker).unwrap();
        }
        // The same Debian file must fail on other targets, including the x32 ABI.
        for (arch, bits, expected) in [
            ("aarch64", 64, "Unsupported system debian 13 (aarch64)."),
            ("x86", 32, "Unsupported system debian 13 (x86)."),
            ("x86_64", 32, "Unsupported system debian 13 (x86_64)."),
        ] {
            check("ID=debian\nVERSION_ID=13").unwrap();
            std::fs::remove_file(&marker).unwrap();
            let mut checks = passing();
            let facts = SystemFacts {
                arch,
                pointer_bits: bits,
                page_size: 4096,
                arm64_supported: false,
            };
            checks.probes[0] = report(ProbeKind::System, check_system_with(&file, facts));
            assert_eq!(
                explanation(&checks.probes[0]).1.as_deref(),
                Some(system_hint(false))
            );
            let refusal = start(checks, &marker).unwrap_err();
            assert_eq!(refusal.kind, RefusalKind::MissingProtection);
            assert!(refusal.message.contains(expected), "{refusal}");
            assert!(!marker.exists());
        }
        for (text, name) in [
            ("ID=debian", "Unsupported system debian ("),
            ("ID=debian\nVERSION_ID=12", "Unsupported system debian 12 ("),
            ("ID=debian\nVERSION_ID=14", "Unsupported system debian 14 ("),
            ("ID_LIKE=debian\nVERSION_ID=13", "unknown 13"),
            ("ID=debian\nID=debian\nVERSION_ID=13", "Repeated ID="),
            (
                "ID=debian\nVERSION_ID=13\nVERSION_ID=13",
                "Repeated VERSION_ID=",
            ),
            ("ID=ubuntu\nVERSION_ID=\"26.10\"", "ubuntu 26.10"),
            ("ID=ubuntu\nVERSION_ID=26.04.1", "ubuntu 26.04.1"),
            ("ID=ubuntu\nVERSION_ID=24.10", "ubuntu 24.10"),
            ("ID=ubuntu", "Unsupported system ubuntu ("),
            ("ID_LIKE=ubuntu\nVERSION_ID=26.04", "unknown 26.04"),
            ("ID=ubuntu\nID=ubuntu\nVERSION_ID=26.04", "Repeated ID="),
            (
                "ID=ubuntu\nVERSION_ID=26.04\nVERSION_ID=26.04",
                "Repeated VERSION_ID=",
            ),
            ("ID=another\nID_LIKE=arch", "another"),
            ("ID=evil\x1b\nID_LIKE=ubuntu", "evil\\x1b"),
        ] {
            check("ID=omarchy").unwrap();
            std::fs::remove_file(&marker).unwrap();
            let refusal = check(text).unwrap_err();
            assert_eq!(refusal.kind, RefusalKind::MissingProtection);
            assert!(refusal.message.contains(name), "{refusal}");
            assert!(!marker.exists());
        }
        dir.close().unwrap();
    }

    #[test]
    fn setup_is_advised_for_nono_only_where_it_can_help() {
        let setup = || Some(|| "Run `sandyard setup`.".to_owned());
        // What a right nono says where it cannot work, with a complete installation.
        let output = Output {
            status: std::os::unix::process::ExitStatusExt::from_raw(1 << 8),
            stdout: vec![],
            stderr: b"nono: Sandbox initialization failed: this kernel".to_vec(),
        };
        let complete = |probe| probe;
        let refused = |()| nono::judge_probe(&output);
        let shown = line(&nono_report(Ok(()), setup(), refused, complete));
        assert!(shown.contains("this kernel"), "{shown}");
        assert!(shown.ends_with(nono::NO_KNOWN_REPAIR), "{shown}");
        // A missing or wrong program: setup installs the right one.
        let wrong = Refusal::new(RefusalKind::NonoVerificationFailed, "wrong checksum")
            .with_hint("Install the program.");
        let unused = |()| unreachable!();
        let found = Err(wrong.clone());
        let shown = line(&nono_report(found, setup(), unused, complete));
        assert!(shown.ends_with("\n  Run `sandyard setup`."), "{shown}");
        // Without `sandyard setup`, the advice of the check of the program stays.
        let none = None::<fn() -> String>;
        let shown = line(&nono_report(Err(wrong), none, unused, complete));
        assert!(shown.ends_with("\n  Install the program."), "{shown}");
    }

    #[test]
    fn missing_controller_keeps_its_systemd_advice() {
        let missing_pids = report(
            ProbeKind::Limits,
            Err(
                Refusal::new(RefusalKind::LimitsNotEnforced, "Cannot read pids.max.")
                    .with_hint(crate::service::controller_hint("pids")),
            ),
        );
        let shown = line(&missing_pids);
        assert!(shown.contains("DisableControllers"), "{shown}");
        assert!(shown.contains("Save your work"), "{shown}");
        assert!(!shown.contains("oot option"), "{shown}");

        let missing_memory = report(
            ProbeKind::Limits,
            Err(Refusal::new(
                RefusalKind::LimitsNotEnforced,
                "The control group of the probe has no memory.max.",
            )
            .with_hint(crate::service::controller_hint("memory"))),
        );
        let shown = line(&missing_memory);
        assert!(shown.contains("DisableControllers"), "{shown}");
        assert!(shown.contains("boot option"), "{shown}");
        assert!(!shown.contains("boot options"), "{shown}");

        // A failure without advice of its own gets none that guesses a cause.
        let other = report(
            ProbeKind::Limits,
            Err(Refusal::new(
                RefusalKind::LimitsNotEnforced,
                "Invalid systemd reply.",
            )),
        );
        let shown = line(&other);
        assert!(shown.ends_with(&format!("\n  {REPORT}")), "{shown}");
    }

    #[test]
    fn a_system_that_is_not_supported_is_not_asked_to_report() {
        use ProbeKind::*;
        let failed =
            |kind, hint: &str| report(kind, Err(missing("It failed.").with_hint(hint.to_owned())));
        let hints = |probes: &[ProbeReport]| -> Vec<String> {
            probes.iter().filter_map(|p| explanation(p).1).collect()
        };
        // Every form in which Sandyard asks for a report, and one advice without it.
        let checks = |system| {
            vec![
                system,
                report(Bubblewrap, Err(missing("It failed."))),
                report(OwnAddresses, Err(missing("It failed."))),
                failed(Nono, crate::nono::NO_KNOWN_REPAIR),
                failed(
                    Git,
                    "Do not use Sandyard with this Git, and report the problem with what \
                     `git --version` says.",
                ),
                failed(
                    Limits,
                    "Run `systemctl --user status` to see whether the systemd of your user works. \
                     If it does, report the problem with this message.",
                ),
                failed(Pixi, "Repair it."),
            ]
        };
        let mut probes = checks(failed(System, "Use another system."));
        ask_for_no_report_elsewhere(&mut probes);
        assert_eq!(
            hints(&probes),
            [
                "Use another system.",
                "Run `sandyard check` again.",
                "Do not use Sandyard here.",
                "No repair of this is known.",
                "Do not use Sandyard with this Git.",
                "Run `systemctl --user status` to see whether the systemd of your user works.",
                "Repair it.",
            ]
        );
        // On a supported system every line keeps its advice.
        let mut probes = checks(report(System, Ok("debian 13 (x86_64)".to_owned())));
        let before = hints(&probes);
        ask_for_no_report_elsewhere(&mut probes);
        assert_eq!(hints(&probes), before);
    }

    #[test]
    fn a_failure_without_advice_of_its_own_gets_none_that_guesses_a_cause() {
        use ProbeKind::*;
        for kind in [
            Kernel,
            Bubblewrap,
            Nono,
            Pixi,
            Limits,
            Git,
            SharedLimit,
            DiskReserve,
        ] {
            let probe = report(kind, Err(missing("The check stopped before finishing.")));
            assert_eq!(explanation(&probe).1.as_deref(), Some(REPORT), "{kind}");
        }
    }

    #[test]
    fn a_missing_bubblewrap_is_said_on_its_own_line_with_its_own_advice() {
        let yard = || {
            report(
                ProbeKind::Bubblewrap,
                Err(missing("A yard does not start.")),
            )
        };
        let shown = line(&bubblewrap_report(Ok(()), yard));
        assert!(shown.contains("A yard does not start."), "{shown}");
        let gone = missing("Cannot start /usr/bin/bwrap: gone")
            .with_hint("Install the package bubblewrap.");
        let probe = bubblewrap_report(Err(gone), || unreachable!());
        assert_eq!(
            line(&probe),
            "bubblewrap: failed\n  Cannot start /usr/bin/bwrap: gone\n  Install the package bubblewrap."
        );
    }

    #[test]
    fn a_start_that_needs_setup_says_that_setup_asks_for_the_password() {
        let next = |hint: &str| {
            let mut checks = passing();
            checks.probes[2] = report(ProbeKind::Bubblewrap, Err(missing("no").with_hint(hint)));
            require(checks).unwrap_err().hint.unwrap()
        };
        let other = next("Install the package bubblewrap.");
        assert_eq!(other, "Run `sandyard check` for the full list.");
        for hint in [
            "Run `sandyard setup`.",
            "Switch it on. Then run `sandyard setup`.",
        ] {
            assert_eq!(
                next(hint),
                "`sandyard setup` asks for your password. After it, run `sandyard check` for the \
                 full list."
            );
        }
    }

    fn answer(dir: &Path, osrelease: &str, version: &str) -> SandyardResult<()> {
        let place = tempfile::tempdir_in(dir).unwrap();
        let release = place.path().join("osrelease");
        let proc_version = place.path().join("version");
        fs::write(&release, osrelease).unwrap();
        fs::write(&proc_version, version).unwrap();
        let result = refuse_wsl_at(&release, &proc_version);
        place.close().unwrap();
        result
    }

    fn refused_as_wsl(result: SandyardResult<()>) {
        let refusal = result.unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::UnsupportedSystem);
        assert_eq!(refusal.message, WSL_REFUSAL);
        assert_eq!(refusal.hint.as_deref(), Some(SYSTEM_HINT));
    }

    #[test]
    fn wsl_is_recognised_only_when_the_kernel_signs_agree() {
        fs::create_dir_all("target/tmp").unwrap();
        let dir = tempfile::tempdir_in("target/tmp").unwrap();
        let wsl1_release = "4.4.0-22621-Microsoft\n";
        let wsl1_version = "Linux version 4.4.0-22621-Microsoft (Microsoft@Microsoft.com)\n";
        refused_as_wsl(answer(dir.path(), wsl1_release, wsl1_version));
        answer(
            dir.path(),
            "4.4.0-22621-generic\n",
            "Linux version 4.4.0-22621-generic (buildd@lcy01)\n",
        )
        .unwrap();

        let wsl2_release = "6.6.87.2-microsoft-standard-WSL2\n";
        let wsl2_version = "Linux version 6.6.87.2-microsoft-standard-WSL2 (oe-user@oe-host)\n";
        refused_as_wsl(answer(dir.path(), wsl2_release, wsl2_version));
        answer(
            dir.path(),
            "6.6.87.2-generic\n",
            "Linux version 6.6.87.2-generic (buildd@lcy01)\n",
        )
        .unwrap();

        // A renamed WSL 2 kernel that still carries WSL, as Microsoft asked for that mark.
        refused_as_wsl(answer(
            dir.path(),
            "6.6.87.2-custom-WSL2\n",
            "Linux version 6.6.87.2-custom-WSL2 (owner@host)\n",
        ));
        answer(
            dir.path(),
            "6.6.87.2-custom\n",
            "Linux version 6.6.87.2-custom (owner@host)\n",
        )
        .unwrap();

        // Hyper-V as a normal virtual machine keeps the distribution kernel.
        answer(
            dir.path(),
            "6.8.0-51-generic\n",
            "Linux version 6.8.0-51-generic (buildd@lcy02-amd64-051)\n",
        )
        .unwrap();
        refused_as_wsl(answer(dir.path(), wsl2_release, wsl2_version));

        // systemd left lowercase "microsoft" out, because some cloud kernels carry it.
        answer(
            dir.path(),
            "6.8.0-1018-azure\n",
            "Linux version 6.8.0-1018-azure (buildd@bos02-amd64-021)\n",
        )
        .unwrap();
        answer(
            dir.path(),
            "5.4.0-microsoft-cloud\n",
            "Linux version 5.4.0-microsoft-cloud (buildd@cloud)\n",
        )
        .unwrap();
        refused_as_wsl(answer(dir.path(), wsl1_release, wsl1_version));

        answer(
            dir.path(),
            "6.8.0-51-generic\n",
            "Linux version 6.8.0-51-generic (buildd@lcy02-amd64-051) #1 SMP KVM\n",
        )
        .unwrap();
        refused_as_wsl(answer(dir.path(), wsl2_release, wsl2_version));

        answer(
            dir.path(),
            "7.0.0-48-generic\n",
            "Linux version 7.0.0-48-generic (buildd@lcy02-amd64-070)\n",
        )
        .unwrap();
        refused_as_wsl(answer(dir.path(), wsl1_release, wsl1_version));

        // Signs that contradict each other: not WSL.
        answer(dir.path(), wsl2_release, "Linux version 6.8.0-51-generic\n").unwrap();
        answer(dir.path(), "6.8.0-51-generic\n", wsl2_version).unwrap();
        answer(
            dir.path(),
            "6.8.0-51-generic\n",
            "Linux version 6.8.0-51-generic\n",
        )
        .unwrap();
        refuse_wsl().unwrap();
        dir.close().unwrap();
    }

    /// When `check` cannot create or open its probe folder (for example a `0500` runtime folder),
    /// `socket_wall_on` must fail closed (`Blocked(NotHeld)` on a qualifying kernel, never
    /// `OwnOnly`) and `describe_for_check` must use the repaired sentence without blaming the
    /// kernel for a self-test that did not run.
    #[test]
    fn socket_wall_on_unwritable_runtime_dir_blocks_with_repaired_sentence() {
        use std::os::unix::fs::PermissionsExt;

        fs::create_dir_all("target/tmp").unwrap();
        let dir = tempfile::tempdir_in("target/tmp").unwrap();
        let os_file = dir.path().join("os-release");
        fs::write(&os_file, "ID=arch\n").unwrap();

        let mut paths = SandyardPaths::with_base(dir.path());
        let ro_runtime = dir.path().join("ro-runtime");
        fs::create_dir(&ro_runtime).unwrap();
        fs::set_permissions(&ro_runtime, fs::Permissions::from_mode(0o500)).unwrap();
        paths.runtime_dir = ro_runtime.clone();

        let wall_ro = socket_wall_on(&paths, &os_file, "x86_64", "7.3.10-arch1-1");
        let _ = fs::set_permissions(&ro_runtime, fs::Permissions::from_mode(0o700));

        let file_runtime = dir.path().join("file-runtime");
        fs::write(&file_runtime, "not a folder").unwrap();
        paths.runtime_dir = file_runtime;
        let wall_file = socket_wall_on(&paths, &os_file, "x86_64", "7.3.10-arch1-1");

        let abi_qualifies =
            crate::socket_wall::decide_on(None, &os_file, "x86_64", "7.3.10-arch1-1", || Ok(()))
                == crate::socket_wall::SocketWall::OwnOnly;
        for wall in [wall_ro, wall_file] {
            assert!(!wall.is_own_only(), "{wall:?}");
            if abi_qualifies {
                assert_eq!(
                    wall,
                    crate::socket_wall::SocketWall::Blocked(
                        crate::socket_wall::WhyBlocked::NotHeld
                    )
                );
            } else {
                assert_eq!(
                    wall,
                    crate::socket_wall::SocketWall::Blocked(
                        crate::socket_wall::WhyBlocked::NoRight
                    )
                );
            }
        }
        let (summary, reason, help) = crate::socket_wall::describe_for_check(
            crate::socket_wall::SocketWall::Blocked(crate::socket_wall::WhyBlocked::NotHeld),
        );
        assert_eq!(summary, crate::socket_wall::SOCKETS_BLOCKED);
        assert_eq!(
            reason,
            "Sandyard could not confirm the kernel's Landlock socket layer in its self-test, so \
             it keeps the strict socket filter. This is optional; nothing is broken."
        );
        assert_eq!(help, Some(crate::socket_wall::BLOCKED_HELP));
        dir.close().unwrap();
    }

    #[test]
    /// A start that only the disk reserve stops says `disk-reserve-low`, as the refusals page
    /// promises, and names where the reserve is set. The control: with another failed check too,
    /// the code stays `missing-protection`.
    fn a_start_stopped_by_the_disk_reserve_alone_says_so_and_names_the_setting() {
        let low_disk = || {
            let mut checks = passing();
            let disk = checks
                .probes
                .iter_mut()
                .find(|p| p.kind == ProbeKind::DiskReserve)
                .unwrap();
            let refusal = crate::reserve::Trouble::Low {
                bytes: 1 << 30,
                entries: 100_000,
                reserve: 5 << 30,
            }
            .refusal();
            *disk = report(ProbeKind::DiskReserve, Err(refusal));
            checks
        };
        let err = require(low_disk()).unwrap_err();
        let full = format!("{}\n{}", err.message, err.hint.as_deref().unwrap_or(""));
        assert_eq!(err.kind, RefusalKind::DiskReserveLow, "{full}");
        assert!(
            full.contains("disk_reserve under [limits] in ~/.config/sandyard/config.toml"),
            "{full}"
        );
        // Where the disk could not be measured, or the monitor did not answer in time, nothing
        // says that it is full.
        for (what, refusal) in [
            (
                "an error",
                crate::reserve::Trouble::Unreadable(libc::EIO).refusal(),
            ),
            (
                "a timeout",
                crate::reserve::heard_low(Err(std::sync::mpsc::RecvTimeoutError::Timeout))
                    .unwrap_err(),
            ),
        ] {
            let mut checks = passing();
            let disk = checks
                .probes
                .iter_mut()
                .find(|p| p.kind == ProbeKind::DiskReserve)
                .unwrap();
            *disk = report(ProbeKind::DiskReserve, Err(refusal));
            let err = require(checks).unwrap_err();
            assert_eq!(err.kind, RefusalKind::MissingProtection, "{what}: {err:?}");
        }
        let mut both = low_disk();
        let other = both
            .probes
            .iter_mut()
            .find(|p| p.kind != ProbeKind::DiskReserve)
            .unwrap();
        *other = report(
            other.kind,
            Err(Refusal::new(RefusalKind::MissingProtection, "off")),
        );
        assert_eq!(
            require(both).unwrap_err().kind,
            RefusalKind::MissingProtection
        );
    }
}
