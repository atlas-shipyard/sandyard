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
        "ID=ubuntu\nVERSION_ID=\"26.04\"",
        "ID=ubuntu\nVERSION_ID=26.04",
        "ID=debian\nVERSION_ID=\"13\"",
        "ID='debian'\nVERSION_ID=13\nVERSION_CODENAME=trixie",
        "# ID=debian\n\nNAME=\"Arch Linux\"\nID=arch",
    ] {
        assert!(matches!(check(text), ProbeStatus::Pass { .. }));
    }
    for (text, reason) in [
        ("ID=debian", "Unsupported system debian ("),
        ("VERSION_ID=13", "Unsupported system unknown 13 ("),
        ("ID=debian\nVERSION_ID=12", "Unsupported system debian 12 ("),
        ("ID=debian\nVERSION_ID=14", "Unsupported system debian 14 ("),
        (
            "ID=debian\nVERSION_ID=13.0",
            "Unsupported system debian 13.0 (",
        ),
        (
            "ID=debian-like\nID_LIKE=debian\nVERSION_ID=13",
            "Unsupported system debian-like 13 (",
        ),
        (
            "ID_LIKE=debian\nVERSION_ID=13",
            "Unsupported system unknown 13 (",
        ),
        ("ID=debian\nID=debian\nVERSION_ID=13", "Repeated ID="),
        (
            "ID=debian\nVERSION_ID=13\nVERSION_ID=13",
            "Repeated VERSION_ID=",
        ),
        ("ID=ubuntu", "Unsupported system ubuntu"),
        (
            "ID=ubuntu\nVERSION_ID=24.10",
            "Unsupported system ubuntu 24.10",
        ),
        (
            "ID=ubuntu\nVERSION_ID=26.10",
            "Unsupported system ubuntu 26.10",
        ),
        (
            "ID=ubuntu\nVERSION_ID=26.04.1",
            "Unsupported system ubuntu 26.04.1",
        ),
        (
            "ID_LIKE=ubuntu\nVERSION_ID=26.04",
            "Unsupported system unknown 26.04",
        ),
        ("ID=ubuntu\nID=ubuntu\nVERSION_ID=26.04", "Repeated ID="),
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
        lines.take(3).collect::<Vec<_>>().join("\n")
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
    assert!(place.contains("that you can open this folder"), "{place}");
    assert!(!place.contains("Free space"), "{place}");
    dir.close().unwrap();
}

/// A start needs the systemd of the user, and finds it through `XDG_RUNTIME_DIR`. Without that
/// variable the look at the protections makes folders below the state of the owner.
#[test]
fn a_start_without_a_session_leaves_no_runtime_folder() {
    let dir = scratch();
    let base = dir.path();
    let project = base.join("project");
    fs::create_dir(&project).unwrap();
    let identity = [
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
    ];
    for words in [
        &["init", "-q", "-b", "main"][..],
        &["commit", "-q", "--allow-empty", "-m", "first"],
    ] {
        let mut git = helpers::git::git_command(&project);
        assert!(git.args(identity).args(words).status().unwrap().success());
    }
    let state = base.join(".local/state");
    fs::create_dir_all(&state).unwrap();
    let sandyard = |words: &[&str], runtime: Option<&Path>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_sandyard"));
        command
            .env_clear()
            .env("HOME", base)
            .env("PATH", "/usr/bin");
        command.envs(runtime.map(|dir| ("XDG_RUNTIME_DIR", dir)));
        let output = command.current_dir(&project).args(words).output().unwrap();
        let said = [output.stdout, output.stderr].concat();
        let said = String::from_utf8(said).unwrap();
        assert_eq!(output.status.code(), Some(REFUSAL_EXIT_CODE), "{said}");
        said
    };
    // The control: the same start makes Sandyard's folder where a session has its folder.
    let session = base.join("session");
    fs::create_dir(&session).unwrap();
    let start = ["run", "--", "true"];
    // Both starts end because systemd does not answer, whatever else this computer lacks.
    let no_systemd = |said: String| {
        let start = "sandyard: refused: missing-protection\nThese checks of this computer failed: ";
        let names = said.strip_prefix(start).expect(&said);
        let mut names = names.split('.').next().unwrap().split(", ");
        assert!(names.any(|name| name == "limits"), "{said}");
    };
    no_systemd(sandyard(&start, Some(&session)));
    assert!(session.join("sandyard").is_dir());

    no_systemd(sandyard(&start, None));
    assert!(!state.join("run").exists());
    let said = sandyard(&["check"], None);
    assert!(
        said.contains("User systemd refused the operation or is unavailable."),
        "{said}"
    );
    assert!(!state.join("run").exists());
    dir.close().unwrap();
}

/// The way to the state folder is the owner's own affair. What Sandyard makes below it is not.
#[test]
fn a_link_on_the_way_to_the_state_folder_is_followed_and_one_below_it_is_not() {
    let dir = scratch();
    let base = dir.path();
    // Without a session, so the runtime folder lies in the state folder too.
    let check = |home: &Path, words: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_sandyard"))
            .current_dir("/")
            .env_clear()
            .env("HOME", home)
            .env("PATH", "/usr/bin")
            .args(words)
            .output()
            .unwrap();
        let said = [&output.stdout[..], &output.stderr[..]].concat();
        let refused = String::from_utf8(output.stderr).unwrap();
        (
            output.status.code(),
            String::from_utf8(said).unwrap(),
            refused,
        )
    };

    // A home that was moved, with a link left in its place.
    fs::create_dir(base.join("disk")).unwrap();
    symlink("disk", base.join("home")).unwrap();
    // Only the state folder was moved.
    let owner = base.join("owner");
    fs::create_dir_all(owner.join(".local")).unwrap();
    fs::create_dir(base.join("state")).unwrap();
    symlink(base.join("state"), owner.join(".local/state")).unwrap();
    for (home, logs) in [
        (
            base.join("home"),
            base.join("disk/.local/state/sandyard/logs"),
        ),
        (owner, base.join("state/sandyard/logs")),
    ] {
        let (_, said, refused) = check(&home, &["check"]);
        assert!(!said.contains("symbolic links"), "{said}");
        assert_eq!(refused, "");
        assert!(logs.is_dir(), "{said}");
    }

    // A link that stands where Sandyard makes a folder of its own leads nowhere.
    for planted in ["sandyard", "sandyard/logs"] {
        let owner = base.join(planted.replace('/', "-"));
        let link = owner.join(".local/state").join(planted);
        let elsewhere = owner.join("elsewhere");
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        fs::create_dir(&elsewhere).unwrap();
        // Anybody may write there, and still the answer is about the link: nobody looks behind it.
        fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o777)).unwrap();
        symlink(&elsewhere, &link).unwrap();
        let (code, said, refused) = check(&owner, &["check"]);
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{said}");
        assert!(
            refused.starts_with("sandyard: refused: unsafe-folder\n")
                && refused.contains("symbolic links")
                && refused.contains("sandyard/logs"),
            "{said}"
        );
        // The checks are still shown, and nothing was made behind the link.
        assert!(said.contains("disk-reserve: "), "{said}");
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0, "{planted}");

        let (code, said, _) = check(&owner, &["check", "--json"]);
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{said}");
        let report = said.lines().find(|line| line.starts_with('{')).unwrap();
        let report: serde_json::Value = serde_json::from_str(report).unwrap();
        assert_eq!(report["error"]["code"], "unsafe-folder", "{said}");
        assert!(report["data"]["checks"].as_array().unwrap().len() > 1);
    }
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
            compare_check_json(command());
            check(&mut command(), &tmp, &[]);
            fs::remove_file(runtime.join("bus")).unwrap();
            fs::remove_file(runtime.join("systemd")).unwrap();
            fs::remove_dir(runtime.join("sandyard")).unwrap();
            compare_check_json(command());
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
            helpers::write(&beside, bytes, 0o700);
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
            helpers::write(&pixi_beside, bytes, 0o700);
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
            helpers::write(
                &helper,
                r#"#!/usr/bin/python3
import os, sys
if '/run/profile.json' in sys.argv:
    open(os.path.join(os.path.dirname(__file__), 'waiting'), 'x').close()
    os.read(int(sys.argv[1]), 1)
    open(os.path.join(os.path.dirname(__file__), 'closed'), 'x').close()
    sys.exit(0)
sys.exit('planted wall refusal')
"#,
                0o700,
            );
            // Its probe service is there at the same time.
            let fail = base.join("fail");
            helpers::write(&fail, "probe limits hangs\n", 0o600);
            let mut child = command().spawn().unwrap();
            let process = child.id();
            let stale = runtime.join(format!("sandyard/probe-{process}"));
            let until = Instant::now() + Duration::from_secs(5);
            while (!base.join("waiting").exists() || probe_services(process).is_empty())
                && Instant::now() < until
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            child.kill().unwrap();
            fs::remove_file(fail).unwrap();
            assert_ne!(probe_services(process), "");
            assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
            assert!(base.join("waiting").exists() && stale.join("profile.json").exists());
            while !base.join("closed").exists() && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(base.join("closed").exists());
            helpers::write(
                &helper,
                "#!/bin/sh\necho 'planted wall refusal' >&2\nexit 125\n",
                0o700,
            );
            check(
                &mut command(),
                &tmp,
                &[
                    (Bubblewrap, "planted wall refusal"),
                    (Nono, "planted wall refusal"),
                ],
            );
            assert!(!stale.exists());
            // Nobody can stop the service of a killed check, but after 14 seconds it ends by
            // itself. The checks before and after this do not wait for it.
            let until = Instant::now() + Duration::from_secs(20);
            while !probe_services(process).is_empty() && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(50));
            }
            assert_eq!(probe_services(process), "");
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
            helpers::write(&helper, "#!/bin/sh\necho hello >&2\n", 0o700);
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

/// What systemd lists of the services that the probes of this check started.
fn probe_services(check: u32) -> String {
    let mut list = Command::new("/usr/bin/systemctl");
    list.args(["--user", "list-units", "--all", "--plain", "--no-legend"]);
    list.args(["", "hold-"].map(|kind| format!("sandyard-probe:{kind}{check}-*")));
    let list = list.output().unwrap();
    assert!(list.status.success(), "{list:?}");
    String::from_utf8(list.stdout).unwrap()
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

fn compare_check_json(mut plain: Command) {
    let before = plain.output().unwrap();
    let out = plain.arg("--json").output().unwrap();
    assert_eq!(before.status, out.status);
    assert_eq!(before.stderr, out.stderr);
    let line = String::from_utf8(out.stdout).unwrap();
    assert_eq!(line.lines().count(), 1);
    let result: serde_json::Value = serde_json::from_str(&line).unwrap();
    let schema = serde_json::from_str(include_str!("../docs/schema/check.json")).unwrap();
    assert!(jsonschema::is_valid(&schema, &result));
    assert_eq!(result["error"].is_null(), before.status.success());
    let probes = result["data"]["checks"].as_array().unwrap();
    assert_eq!(probes.len(), ProbeKind::ALL_REQUIRED.len());
    let text = String::from_utf8(before.stdout).unwrap();
    let mut lines = text.lines();
    for (kind, probe) in ProbeKind::ALL_REQUIRED.into_iter().zip(probes) {
        assert_eq!(probe["name"], kind.to_string());
        let detail = probe["detail"].as_str().unwrap();
        let header = lines.next().unwrap();
        if probe["passed"] == true {
            assert!(probe["advice"].is_null());
            // Available space can change between invocations.
            assert!(header.starts_with(&format!("{kind}: passed (")));
            assert!(!detail.is_empty());
        } else {
            assert_eq!(header, format!("{kind}: failed"));
            assert_eq!(lines.next().unwrap(), format!("  {detail}"));
            assert_eq!(
                lines.next().unwrap(),
                format!("  {}", probe["advice"].as_str().unwrap())
            );
        }
    }
    assert_eq!(lines.next(), None);
}
