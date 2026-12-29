//! One set of protection checks for the launcher and the owner.

use std::ffi::OsString;
use std::fs::{self, DirBuilder, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Output;
use std::time::{Duration, Instant};

use crate::escape::escape_untrusted;
use crate::terminal::{LateEnd, asked_to_end, end_if_asked};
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

pub(crate) const SYSTEM_HINT: &str =
    "Use Arch, Omarchy, Debian 13, Ubuntu 24.04 or Ubuntu 26.04 on a 64-bit PC.";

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
    if linux_inside_windows(osrelease, version) {
        Err(Refusal::new(RefusalKind::UnsupportedSystem, WSL_REFUSAL).with_hint(SYSTEM_HINT))
    } else {
        Ok(())
    }
}

pub fn check_supported_system(path: &Path) -> ProbeReport {
    report(
        ProbeKind::System,
        system(path, std::env::consts::ARCH, usize::BITS),
    )
}

fn system(path: &Path, arch: &str, pointer_bits: u32) -> SandyardResult<String> {
    const LIMIT: u64 = 65536;
    let damaged = |reason: String| {
        missing(reason).with_hint("Restore /etc/os-release from the package of your system.")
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
    // A shell could read any other line in its own way and find another system in it.
    let plain = |line: &str| {
        line.is_empty()
            || line.starts_with('#')
            || line.split_once('=').is_some_and(|(name, value)| {
                let inside = unquoted(value);
                name.bytes().all(|b| b == b'_' || b.is_ascii_alphanumeric())
                    && (inside.is_some() || !value.contains([' ', '\t', ';', '&']))
                    && !inside
                        .as_deref()
                        .unwrap_or(value)
                        .contains(['"', '\'', '\\'])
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
    let (id, version) = (field("ID=")?, field("VERSION_ID=")?);
    let name = if id.is_empty() { "unknown" } else { &id };
    let space = if version.is_empty() { "" } else { " " };
    let description = format!("{name}{space}{version} ({arch})");
    if arch == "x86_64"
        && pointer_bits == 64
        && (matches!(id.as_str(), "arch" | "omarchy")
            || (id == "debian" && version == "13")
            || (id == "ubuntu" && matches!(version.as_str(), "24.04" | "26.04")))
    {
        Ok(description)
    } else {
        Err(missing(format!("Unsupported system {description}.")))
    }
}

/// The probes of one check use the same folder in turn. A killed check leaves it behind. The next
/// one removes it, but only when the name is exact and no process has that number, or this one.
pub(crate) fn with_probe_dir<T>(
    runtime: &Path,
    probe: impl FnOnce(&Path) -> SandyardResult<T>,
) -> SandyardResult<T> {
    let missing = |dir: &&Path| matches!(dir.try_exists(), Ok(false));
    let made: Vec<_> = runtime.ancestors().take_while(missing).collect();
    let result = in_probe_dir(runtime, probe);
    // The runtime folder of a session is always there. Without one, everything down to Sandyard's
    // folder is new, and no yard can start, so nothing else would take it away again. In a session
    // Sandyard's folder stays: another start may be about to use it.
    if made.len() > 1 {
        for dir in made {
            // Only an empty folder goes. One that is not there does not keep the one above it.
            let _ = fs::remove_dir(dir);
        }
    }
    result
}

fn in_probe_dir<T>(
    runtime: &Path,
    probe: impl FnOnce(&Path) -> SandyardResult<T>,
) -> SandyardResult<T> {
    folders::ensure_private_dir(runtime)?;
    let problem = |e: io::Error| {
        missing(format!("Cannot use the folder {runtime:?}: {e}."))
            .with_hint("Check that it belongs to you and that its disk has space left.")
    };
    let base = runtime.join(format!("probe-{}", std::process::id()));
    if base.try_exists().map_err(problem)? {
        folders::remove_dir_no_follow(&base)?;
    }
    for entry in fs::read_dir(runtime).map_err(problem)? {
        let entry = entry.map_err(problem)?;
        let name = entry.file_name();
        let Some(pid) = name
            .to_str()
            .and_then(|n| n.strip_prefix("probe-"))
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        if pid != 0
            && name == format!("probe-{pid}").as_str()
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
    let defaults = Rules::default();
    let rules = rules.unwrap_or(&defaults);
    let system = check_supported_system(Path::new("/etc/os-release"));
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
    std::thread::scope(|scope| {
        // The service probes wait for systemd and the kernel most of their time, so they run beside
        // the others. Each keeps its own time limit. All of them must end before the report. A
        // refusal names them in the order of `ProbeKind::ALL_REQUIRED`, whichever failed first.
        let services = scope.spawn(|| (crate::service::probe(rules), crate::budget::probe(rules)));
        let nono_binary = scope.spawn(nono::locate_and_verify_nono);
        let pixi = scope.spawn(check_pixi);
        let wall_probe = wall::probe();
        let doorway_probe = bubblewrap_report(wall::check_bubblewrap(), || {
            checked(doorway::probe_at(&paths.runtime_dir))
        });
        let safe_git_probe = crate::safe_git::probe(&paths.runtime_dir);
        let own_addresses = crate::address::probe(&rules.own_addresses);
        let disk_reserve = crate::reserve::probe(&paths.yards_dir, rules.disk_reserve_bytes);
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
        let (service_probe, shared_limit) = services.join().unwrap_or_else(|_| {
            let stopped = || Err(missing("The service check stopped before finishing."));
            let kinds = [ProbeKind::Limits, ProbeKind::SharedLimit];
            kinds.map(|kind| report(kind, stopped())).into()
        });
        CheckReport {
            probes: vec![
                system,
                wall_probe,
                doorway_probe,
                nono_res,
                report(ProbeKind::Pixi, pixi_res),
                service_probe,
                safe_git_probe,
                own_addresses,
                shared_limit,
                disk_reserve,
            ],
        }
    })
}

pub fn require_all_protections(
    paths: &SandyardPaths,
    rules: Option<&Rules>,
) -> SandyardResult<CheckReport> {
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
    Err(missing(format!(
        "These checks of this computer failed: {names}. {reason}"
    ))
    .with_hint(next))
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

pub(crate) fn collect(paths: &SandyardPaths) -> SandyardResult<CheckReport> {
    let rules = crate::rules::load_rules_of_the_files(paths, None)?;
    let report = run_all_probes(paths, Some(&rules));
    end_if_asked();
    Ok(report)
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

pub fn run_check_command(paths: &SandyardPaths) -> SandyardResult<CheckReport> {
    let report = collect(paths)?;
    for probe in &report.probes {
        // A closed output must not hide the result, which is also the exit code.
        let _ = writeln!(io::stdout(), "{}", line(probe));
    }
    log_folder(paths)?;
    Ok(report)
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
        let keep = ["probe-1", "probe-other", "probe-04194305"];
        for name in keep.into_iter().chain(["probe-4194305"]) {
            fs::create_dir_all(runtime.join(name).join("home")).unwrap();
        }
        // A killed check that had the number of this one.
        let own = format!("probe-{}", std::process::id());
        fs::create_dir_all(runtime.join(own).join("home")).unwrap();
        with_probe_dir(&runtime, |_| Ok(())).unwrap();
        for name in keep {
            assert!(runtime.join(name).join("home").exists());
        }
        assert_eq!(fs::read_dir(&runtime).unwrap().count(), keep.len());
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
            let data = crate::json_commands::check_data(&checks);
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
        }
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
            assert_eq!(refusal.kind, RefusalKind::MissingProtection);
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
        let check = |text: &str| {
            std::fs::write(&file, text).unwrap();
            let mut checks = passing();
            checks.probes[0] = check_supported_system(&file);
            start(checks, &marker)
        };
        assert_eq!(
            SYSTEM_HINT,
            "Use Arch, Omarchy, Debian 13, Ubuntu 24.04 or Ubuntu 26.04 on a 64-bit PC."
        );
        for text in [
            "ID=ubuntu\nVERSION_ID=24.04",
            "ID=ubuntu\nVERSION_ID=\"26.04\"",
        ] {
            check(text).unwrap();
            std::fs::remove_file(&marker).unwrap();
        }
        // The same Debian file must fail on other targets, including the x32 ABI.
        for (arch, bits) in [("aarch64", 64), ("x86", 32), ("x86_64", 32)] {
            check("ID=debian\nVERSION_ID=13").unwrap();
            std::fs::remove_file(&marker).unwrap();
            let mut checks = passing();
            checks.probes[0] = report(ProbeKind::System, system(&file, arch, bits));
            assert_eq!(
                explanation(&checks.probes[0]).1.as_deref(),
                Some(SYSTEM_HINT)
            );
            let refusal = start(checks, &marker).unwrap_err();
            assert_eq!(refusal.kind, RefusalKind::MissingProtection);
            assert!(
                refusal
                    .message
                    .contains(&format!("Unsupported system debian 13 ({arch}).")),
                "{refusal}"
            );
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
}
