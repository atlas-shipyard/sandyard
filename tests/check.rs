mod helpers;

use sandyard::{
    check::check_supported_system,
    types::{ProbeKind, ProbeStatus, REFUSAL_EXIT_CODE},
};
use std::{
    fs,
    os::unix::{
        fs::{PermissionsExt, symlink},
        process::ExitStatusExt,
    },
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

fn scratch() -> tempfile::TempDir {
    fs::create_dir_all("target/tmp").unwrap();
    tempfile::tempdir_in(Path::new("target/tmp").canonicalize().unwrap()).unwrap()
}

#[test]
fn only_exact_system_ids_and_versions_pass() {
    let dir = scratch();
    let path = dir.path().join("os-release");
    let check = |text: &str| {
        fs::write(&path, text).unwrap();
        check_supported_system(&path).status
    };
    for text in [
        "ID=arch",
        "ID='omarchy'\nID_LIKE=arch",
        "ID=\"ubuntu\"\nVERSION_ID='24.04'",
        "# ID=debian\n\nNAME=\"Arch Linux\"\nID=arch",
    ] {
        assert!(matches!(check(text), ProbeStatus::Pass { .. }));
    }
    for (text, reason) in [
        ("ID=ubuntu", "Unsupported system ubuntu"),
        (
            "ID=ubuntu\nVERSION_ID=24.04.1",
            "Unsupported system ubuntu 24.04.1",
        ),
        ("ID_LIKE=arch", "Unsupported system unknown"),
        ("ID=arch\nID=debian", "Repeated ID="),
        (
            "ID=ubuntu\nVERSION_ID=24.04\nVERSION_ID=26.04",
            "Repeated VERSION_ID=",
        ),
        (
            &format!("ID=arch\n{}", " ".repeat(65536)),
            "os-release is too large.",
        ),
        ("ID=arch\n ID=debian", "Unclear line"),
        ("ID=arch\nexport ID=debian", "Unclear line"),
        ("ID=arch\nNAME=x;ID=debian", "Unclear line"),
        ("NAME=x\\\nID=arch", "Unclear line"),
        ("NAME=\"x\nID=arch\n\"", "Unclear line"),
        ("ID=arch # or not", "Unclear line"),
    ] {
        assert!(matches!(check(text),ProbeStatus::Fail{reason:r,..} if r.starts_with(reason)));
    }
    // Nobody writes into this pipe, and the check must not wait for it.
    let pipe = dir.path().join("pipe");
    assert!(
        Command::new("/usr/bin/mkfifo")
            .arg(&pipe)
            .status()
            .unwrap()
            .success()
    );
    let (done, result) = std::sync::mpsc::channel();
    std::thread::spawn(move || done.send(check_supported_system(&pipe).status));
    let status = result.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(
        matches!(status, ProbeStatus::Fail { reason, .. } if reason.contains("no ordinary file"))
    );
    dir.close().unwrap();
}

#[test]
fn check_shows_all_nine_lines_outside_a_git_project() {
    let dir = scratch();
    let base = dir.path();
    let tmp = base.join("tmp");
    let runtime = base.join("run");
    fs::create_dir(&tmp).unwrap();
    fs::create_dir(&runtime).unwrap();
    let outside = Path::new("/");
    assert!(sandyard::yards::identify_project(outside).is_err());

    let output = Command::new(env!("CARGO_BIN_EXE_sandyard"))
        .current_dir(outside)
        .env_clear()
        .env("HOME", base)
        .env("TMPDIR", &tmp)
        .env("XDG_RUNTIME_DIR", &runtime)
        .env("PATH", "/usr/bin")
        .arg("check")
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        output.status.code(),
        Some(REFUSAL_EXIT_CODE),
        "{:?}",
        output.stderr
    );
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let mut lines = text.lines();
    for kind in ProbeKind::ALL_REQUIRED {
        let header = lines
            .next()
            .unwrap_or_else(|| panic!("missing {kind} in:\n{text}"));
        if header == format!("{kind}: failed") {
            assert!(!lines.next().unwrap().trim().is_empty());
            assert!(!lines.next().unwrap().trim().is_empty());
        } else {
            assert!(
                header.starts_with(&format!("{kind}: passed (")),
                "unexpected line for {kind}: {header}"
            );
        }
    }
    assert_eq!(lines.next(), None);

    let rejected = Command::new(env!("CARGO_BIN_EXE_sandyard"))
        .current_dir(outside)
        .env_clear()
        .env("HOME", base)
        .args(["check", "--project", "/"])
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8(rejected.stderr)
            .unwrap()
            .contains("--project")
    );
    let help = Command::new(env!("CARGO_BIN_EXE_sandyard"))
        .env_clear()
        .env("HOME", base)
        .args(["check", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    assert!(
        !String::from_utf8(help.stdout)
            .unwrap()
            .contains("--project")
    );

    assert_eq!(fs::read_dir(&tmp).unwrap().count(), 0);
    if runtime.join("sandyard").exists() {
        assert_eq!(fs::read_dir(runtime.join("sandyard")).unwrap().count(), 0);
    }
    dir.close().unwrap();
}

/// The line must speak of the disk and the reserve of the owner, and not of any others.
#[test]
fn the_disk_line_is_about_the_disk_of_the_yards_and_the_owners_reserve() {
    let dir = scratch();
    let base = dir.path();
    let config = base.join(".config/sandyard/config.toml");
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    fs::create_dir(base.join("run")).unwrap();
    fs::write(base.join("file"), "").unwrap();
    let disk = |reserve: &str, data: &str| {
        fs::write(&config, format!("[limits]\ndisk_reserve = \"{reserve}\"\n")).unwrap();
        // Without systemd and without the other programs. Their lines do not matter here.
        let output = Command::new(env!("CARGO_BIN_EXE_sandyard"))
            .current_dir("/")
            .env_clear()
            .env("HOME", base)
            .env("XDG_RUNTIME_DIR", base.join("run"))
            .env("XDG_DATA_HOME", base.join(data))
            .env("PATH", "/usr/bin")
            .arg("check")
            .output()
            .unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        let lines = text.lines().skip_while(|l| !l.starts_with("disk-reserve:"));
        lines.take(2).collect::<Vec<_>>().join("\n")
    };
    let passed = disk("1MB", "share");
    assert!(
        passed.contains("passed (Disk has at least 1 MiB free"),
        "{passed}"
    );
    let reserve = disk("1000000GB", "share");
    assert!(
        reserve.contains("failed") && reserve.contains("Keep at least 1024000000 MiB"),
        "{reserve}"
    );
    // No yard can be made below a file.
    let place = disk("1MB", "file");
    assert!(
        place.contains("failed") && place.contains("Cannot monitor the yard filesystem. Not a dir"),
        "{place}"
    );
    dir.close().unwrap();
}

#[test]
fn whole_command() {
    let Some(mode) = std::env::var_os("SANDYARD_CHECK_TRIAL") else {
        eprintln!("SKIPPED whole command outside its own step in ci.yml");
        return;
    };
    let dir = scratch();
    let base = dir.path();
    let tmp = base.join("tmp");
    fs::create_dir(&tmp).unwrap();
    let binary = base.join("sandyard");
    helpers::install(Path::new(env!("CARGO_BIN_EXE_sandyard")), &binary);
    helpers::install(
        Path::new(env!("CARGO_BIN_EXE_sandyard-wall")),
        &base.join("sandyard-wall"),
    );
    let root = base.join("root");
    for name in "dev etc home proc root run tmp usr var work".split_whitespace() {
        fs::create_dir_all(root.join(name)).unwrap();
    }
    for name in ["bin", "lib", "lib64", "sbin"] {
        std::os::unix::fs::symlink(format!("usr/{name}"), root.join(name)).unwrap();
    }
    let [program, file, folder] = sandyard::nono::PROBE_COMMAND;
    let outside = Command::new(program)
        .env_clear()
        .args([file, folder])
        .output()
        .unwrap();
    assert!(outside.status.success() && outside.stderr.is_empty());
    // Keep even the recovery scan away from any real Sandyard runtime files.
    let runtime = base.join("run");
    fs::create_dir(&runtime).unwrap();
    let session = std::env::var_os("XDG_RUNTIME_DIR").unwrap();
    symlink(Path::new(&session).join("bus"), runtime.join("bus")).unwrap();
    symlink(Path::new(&session).join("systemd"), runtime.join("systemd")).unwrap();
    let nono = Path::new("target/nono").canonicalize().unwrap();
    let pixi = Path::new("target/pixi").canonicalize().unwrap();
    helpers::install(&pixi.join("pixi"), &base.join("pixi"));
    // On Ubuntu the helper is installed, and then Sandyard's folder is that one.
    let lib = Path::new("/usr/lib/sandyard");
    let installed = lib.join("sandyard-wall").exists();
    let beside = if installed { lib } else { base }.join("nono");
    if !beside.exists() {
        helpers::install(&nono.join("nono"), &beside);
    }
    let command = || {
        let mut cmd = Command::new(&binary);
        cmd.env_clear()
            .env("HOME", base)
            .env("TMPDIR", &tmp)
            .env("XDG_RUNTIME_DIR", &runtime)
            .env("PATH", "/usr/bin")
            .arg("check");
        cmd
    };
    use ProbeKind::*;
    match mode.to_str().unwrap() {
        "normal" => {
            check(&mut command(), &tmp, &[]);
            fs::remove_file(runtime.join("bus")).unwrap();
            fs::remove_file(runtime.join("systemd")).unwrap();
            fs::remove_dir(runtime.join("sandyard")).unwrap();
            check(
                &mut command(),
                &tmp,
                &[Limits, SharedLimit].map(|kind| {
                    let reason = "User systemd refused the operation or is unavailable.";
                    (kind, reason)
                }),
            );
        }
        "wide" => check(
            &mut command(),
            &tmp,
            &[(Bubblewrap, "can get rights in a new namespace")],
        ),
        "path" => {
            check(&mut command(), &tmp, &[]);
            // The service never sees the owner's `PATH`, so the check must not believe it either.
            fs::remove_file(&beside).unwrap();
            let mut cmd = command();
            cmd.env("PATH", format!("{}:/usr/bin", nono.display()));
            let place = "It must be one of these files: /usr/lib/sandyard/nono, ";
            check(&mut cmd, &tmp, &[(Nono, place)]);
            let mut bytes = fs::read(nono.join("nono")).unwrap();
            bytes[0] ^= 1;
            let src = beside.with_extension("src");
            fs::write(&src, bytes).unwrap();
            fs::set_permissions(&src, fs::Permissions::from_mode(0o700)).unwrap();
            helpers::install(&src, &beside);
            fs::remove_file(&src).unwrap();
            check(&mut cmd, &tmp, &[(Nono, "its checksum is")]);
            fs::remove_file(&beside).unwrap();

            // Same for pixi: PATH is ignored, missing or tampered pixi fails the check.
            helpers::install(&nono.join("nono"), &beside);
            let pixi_beside = base.join("pixi");
            fs::remove_file(&pixi_beside).unwrap();
            let mut pixi_cmd = command();
            pixi_cmd.env("PATH", format!("{}:/usr/bin", pixi.display()));
            check(
                &mut pixi_cmd,
                &tmp,
                &[(
                    Pixi,
                    "pixi is not installed. It must be one of these files: ",
                )],
            );
            let mut bytes = fs::read(pixi.join("pixi")).unwrap();
            bytes[0] ^= 1;
            let src = pixi_beside.with_extension("src");
            fs::write(&src, bytes).unwrap();
            fs::set_permissions(&src, fs::Permissions::from_mode(0o700)).unwrap();
            helpers::install(&src, &pixi_beside);
            fs::remove_file(&src).unwrap();
            check(&mut pixi_cmd, &tmp, &[(Pixi, "its checksum is")]);
            helpers::install(&pixi.join("pixi"), &pixi_beside);
            fs::remove_file(&beside).unwrap();
        }
        "helper" => {
            let helper = base.join("sandyard-wall");
            fs::remove_file(&helper).unwrap();
            check(
                &mut command(),
                &tmp,
                &[
                    (
                        Bubblewrap,
                        "does not start: No such file or directory (os error 2)",
                    ),
                    (
                        Nono,
                        "does not start: No such file or directory (os error 2)",
                    ),
                ],
            );
            // Hold the check at the second handoff until the parent's socket closes.
            let src = helper.with_extension("src");
            fs::write(
                &src,
                r#"#!/usr/bin/python3
import os, sys
if '/run/profile.json' in sys.argv:
    open(os.path.join(os.path.dirname(__file__), 'waiting'), 'x').close()
    os.read(int(sys.argv[1]), 1)
    open(os.path.join(os.path.dirname(__file__), 'closed'), 'x').close()
    sys.exit(0)
sys.exit('planted wall refusal')
"#,
            )
            .unwrap();
            fs::set_permissions(&src, fs::Permissions::from_mode(0o700)).unwrap();
            helpers::install(&src, &helper);
            fs::remove_file(&src).unwrap();
            let mut child = command().spawn().unwrap();
            let stale = runtime.join(format!("sandyard/probe-{}", child.id()));
            let until = Instant::now() + Duration::from_secs(5);
            while !base.join("waiting").exists() && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(5));
            }
            child.kill().unwrap();
            assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
            assert!(base.join("waiting").exists() && stale.join("profile.json").exists());
            while !base.join("closed").exists() && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(base.join("closed").exists());
            let src = helper.with_extension("src");
            fs::write(
                &src,
                "#!/bin/sh\necho 'planted wall refusal' >&2\nexit 125\n",
            )
            .unwrap();
            fs::set_permissions(&src, fs::Permissions::from_mode(0o700)).unwrap();
            helpers::install(&src, &helper);
            fs::remove_file(&src).unwrap();
            check(
                &mut command(),
                &tmp,
                &[
                    (Bubblewrap, "planted wall refusal"),
                    (Nono, "planted wall refusal"),
                ],
            );
            assert!(!stale.exists());
            // Two checks at once find what several killed ones left. Nothing else may fail.
            for number in 0..4 {
                for folder in 0..100 {
                    let old = format!("sandyard/probe-{}/home/{folder}", 4194305 + number);
                    fs::create_dir_all(runtime.join(old)).unwrap();
                }
            }
            let refused = [(Bubblewrap, "planted wall"), (Nono, "planted wall")];
            std::thread::scope(|scope| {
                for _ in 0..2 {
                    scope.spawn(|| check(&mut command(), &tmp, &refused));
                }
            });
            // A good end without the handover of the port is no yard.
            let src = helper.with_extension("src");
            fs::write(&src, "#!/bin/sh\necho hello >&2\n").unwrap();
            fs::set_permissions(&src, fs::Permissions::from_mode(0o700)).unwrap();
            helpers::install(&src, &helper);
            fs::remove_file(&src).unwrap();
            let hello = "ended before it handed over its port. hello";
            check(&mut command(), &tmp, &[(Bubblewrap, hello), (Nono, hello)]);
            // A reader that has gone away.
            let mut closed = command();
            let (reader, writer) = std::io::pipe().unwrap();
            drop(reader);
            let output = closed.stdout(writer).output().unwrap();
            assert_eq!(output.status.code(), Some(REFUSAL_EXIT_CODE));
            assert!(output.stderr.is_empty(), "{:?}", output.stderr);
        }
        _ => panic!("unexpected trial"),
    }
    assert_eq!(fs::read_dir(runtime.join("sandyard")).unwrap().count(), 0);
    dir.close().unwrap();
    assert!(!tmp.exists());
}

fn check(cmd: &mut Command, tmp: &Path, failed: &[(ProbeKind, &str)]) {
    let start = Instant::now();
    let output = cmd.output().unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    println!("Check took {:?}\n{text}", start.elapsed());
    let code = if failed.is_empty() {
        0
    } else {
        REFUSAL_EXIT_CODE
    };
    assert_eq!(output.status.code(), Some(code), "{:?}", output.stderr);
    assert_eq!(fs::read_dir(tmp).unwrap().count(), 0);
    let mut lines = text.lines();
    for kind in ProbeKind::ALL_REQUIRED {
        let line = lines.next().unwrap();
        if let Some((_, reason)) = failed.iter().find(|(k, _)| *k == kind) {
            assert_eq!(line, format!("{kind}: failed"));
            assert!(
                lines.next().unwrap().contains(reason),
                "{kind} expected {reason}"
            );
            assert!(!lines.next().unwrap().trim().is_empty());
        } else {
            assert!(line.starts_with(&format!("{kind}: passed (")), "{line}");
        }
    }
    assert_eq!(lines.next(), None);
}
