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

pub fn check_supported_system(path: &Path) -> ProbeReport {
    report(ProbeKind::System, system(path))
}

fn system(path: &Path) -> SandyardResult<String> {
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
    let description = format!("{name}{space}{version} ({})", std::env::consts::ARCH);
    if cfg!(all(target_arch = "x86_64", target_pointer_width = "64"))
        && (matches!(id.as_str(), "arch" | "omarchy") || (id == "ubuntu" && version == "24.04"))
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
    // The guard stops and reaps the helper on every early return, including a full pipe.
    let end = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = yard.try_wait()? {
            break status;
        }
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
    .map_err(|e| e.with_hint(doorway::advice(&said)))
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
    let inner = |result: SandyardResult<String>| {
        if ubuntu
            && let Err(error) = &result
            && error.kind == RefusalKind::NonoVerificationFailed
        {
            let hint = if crate::setup::can_install_nono() {
                "Run `sandyard setup`.".into()
            } else {
                crate::setup::nono_advice()
            };
            return report(ProbeKind::Nono, result.map_err(|e| e.with_hint(hint)));
        }
        checked(report(ProbeKind::Nono, result))
    };
    std::thread::scope(|scope| {
        let nono_binary = scope.spawn(nono::locate_and_verify_nono);
        let pixi = scope.spawn(check_pixi);
        let wall_probe = wall::probe();
        let doorway_probe = checked(doorway::probe_at(&paths.runtime_dir));
        let service_probe = crate::service::probe(rules);
        let safe_git_probe = crate::safe_git::probe(&paths.runtime_dir);
        let own_addresses = crate::address::probe(&rules.own_addresses);
        let shared_limit = crate::budget::probe(rules);
        let disk_reserve = crate::reserve::probe(&paths.yards_dir, rules.disk_reserve_bytes);
        let nono_res = nono_binary
            .join()
            .unwrap_or_else(|_| Err(missing("The nono check stopped before finishing.")))
            .and_then(|binary| {
                with_probe_dir(&paths.runtime_dir, |base| probe_yard(base, binary))?;
                Ok("nono protected a folder in an offline yard".into())
            });
        let pixi_res = pixi
            .join()
            .unwrap_or_else(|_| Err(missing("The pixi check stopped before finishing.")));
        CheckReport {
            probes: vec![
                system,
                wall_probe,
                doorway_probe,
                inner(nono_res),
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
    require(run_all_probes(paths, rules))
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
    let reason = report
        .probes
        .iter()
        .find(|p| p.kind == *first)
        .map(line)
        .unwrap_or_else(|| format!("{first} was not checked."));
    Err(missing(format!("Missing protections: {names}. {reason}"))
        .with_hint("Run `sandyard check`."))
}

fn line(probe: &ProbeReport) -> String {
    use ProbeKind::*;
    let kind = probe.kind;
    // Sandyard's own sentences have the names in quotes, so these two signs stay as they are.
    let safe = |s: &str| {
        let shown = escape_untrusted(s.as_bytes(), 300);
        shown.replace("\\\"", "\"").replace("\\\\", "\\")
    };
    match &probe.status {
        ProbeStatus::Pass { detail } => format!("{kind}: passed ({})", safe(detail)),
        ProbeStatus::Fail { reason, hint } => {
            let help = hint.as_deref().unwrap_or(match kind {
                System => "Use Arch, Omarchy or Ubuntu 24.04 on a 64-bit PC.",
                Kernel => "Use Linux 6.8 or newer.",
                Bubblewrap | Nono | Pixi => "Install Sandyard again.",
                Limits => {
                    "Remove boot options that switch off cgroup version 2 or its memory controller, \
                     and restart the computer."
                }
                Git => "Do not use Sandyard with this version of Git, and report the problem.",
                OwnAddresses => "Do not use Sandyard here, and report the problem.",
                SharedLimit => crate::budget::OTHER_LIMITS,
                DiskReserve => crate::reserve::MAKE_ROOM,
            });
            format!("{kind}: failed\n  {}\n  {}", safe(reason), safe(help))
        }
    }
}

pub fn run_check_command(paths: &SandyardPaths) -> SandyardResult<CheckReport> {
    let rules = crate::rules::load_effective_rules(paths, None, None, &RunOverrides::default())?;
    let report = run_all_probes(paths, Some(&rules.rules));
    for probe in &report.probes {
        // A closed output must not hide the result, which is also the exit code.
        let _ = writeln!(io::stdout(), "{}", line(probe));
    }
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
                format!("Missing protections: {kind}")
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
        assert!(
            require(checks)
                .unwrap_err()
                .message
                .starts_with("Missing protections: kernel, git, shared-limit, disk-reserve.")
        );
    }

    #[test]
    fn the_system_refusal_reaches_the_gate_and_is_safe_to_print() {
        std::fs::create_dir_all("target/tmp").unwrap();
        let dir = tempfile::tempdir_in("target/tmp").unwrap();
        let file = dir.path().join("os-release");
        let marker = dir.path().join("started");
        for (text, name) in [
            ("ID=debian", "debian"),
            ("ID=ubuntu\nVERSION_ID=\"26.04\"", "ubuntu 26.04"),
            ("ID=another\nID_LIKE=arch", "another"),
            ("ID=evil\x1b\nID_LIKE=ubuntu", "evil\\x1b"),
        ] {
            std::fs::write(&file, "ID=omarchy").unwrap();
            let mut checks = passing();
            checks.probes[0] = check_supported_system(&file);
            start(checks.clone(), &marker).unwrap();
            std::fs::remove_file(&marker).unwrap();
            std::fs::write(&file, text).unwrap();
            checks.probes[0] = check_supported_system(&file);
            let refusal = start(checks, &marker).unwrap_err();
            assert_eq!(refusal.kind, RefusalKind::MissingProtection);
            assert!(refusal.message.contains(name), "{refusal}");
            assert!(!marker.exists());
        }
        dir.close().unwrap();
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

        let no_cgroup = report(
            ProbeKind::Limits,
            Err(Refusal::new(
                RefusalKind::LimitsNotEnforced,
                "No live probe cgroup.",
            )),
        );
        let shown = line(&no_cgroup);
        assert!(shown.contains("boot options"), "{shown}");
    }
}
