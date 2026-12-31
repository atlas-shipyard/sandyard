mod helpers;

use sandyard::{
    check::{
        ARM64_SUPPORTED, SystemFacts, check_system_with, collect_on, refuse_wsl_with, system_hint,
    },
    run::{plan_launch_on_system, run_command_on_system},
    types::{
        PresetKind, ProbeKind, ProbeStatus, REFUSAL_EXIT_CODE, RefusalKind, RunOptions,
        RunOverrides, RunRequest, SandyardPaths,
    },
};
use std::{
    fs,
    io::Read,
    os::unix::{
        fs::{PermissionsExt, symlink},
        process::ExitStatusExt,
    },
    path::Path,
    process::{Command, Stdio},
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

fn scratch() -> tempfile::TempDir {
    fs::create_dir_all("target/tmp").unwrap();
    tempfile::tempdir_in(Path::new("target/tmp").canonicalize().unwrap()).unwrap()
}

/// Serializes tests that invoke `sandyard check` against `/usr/lib/sandyard/nono` while
/// `whole_command` installs, tampers with, and removes it in `SANDYARD_CHECK_TRIAL=path`.
fn host_install_lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[test]
fn only_exact_system_ids_and_versions_pass() {
    let dir = scratch();
    let path = dir.path().join("os-release");
    let pc_facts = SystemFacts {
        arch: "x86_64",
        pointer_bits: 64,
        page_size: 4096,
        arm64_supported: false,
    };
    let check = |text: &str| {
        fs::write(&path, text).unwrap();
        check_system_with(&path, pc_facts)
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
        "ID=ubuntu\nVERSION_ID=\"24.04\"\nVARIANT=\"Lab \\\"A\\\"\"\nPRETTY_NAME=\"Bob's \\\"Box\\\" \\\\\"",
    ] {
        assert!(check(text).is_ok(), "{text}");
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
        (
            "ID=ubuntu\nVERSION_ID=\"24.04\textra\"",
            "Unsupported system ubuntu unknown (",
        ),
        (
            "ID=ubuntu\nVERSION_ID=\"24.04\x1b\"",
            "Unsupported system ubuntu unknown (",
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
        (
            "ID=ubuntu\nVERSION_ID=\"24.04\"\nVARIANT=\"unclosed\\\"",
            "Unclear line",
        ),
        ("ID=arch # or not", "Unclear line"),
    ] {
        let err = check(text).unwrap_err();
        assert!(
            err.message.starts_with(reason),
            "{text:?}: got {}",
            err.message
        );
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
    std::thread::spawn(move || done.send(check_system_with(&pipe, pc_facts)));
    let err = result
        .recv_timeout(Duration::from_secs(5))
        .unwrap()
        .unwrap_err();
    assert!(err.message.contains("no ordinary file"), "{err}");
    dir.close().unwrap();
}

#[test]
fn full_output_is_reported_even_for_help_and_version() {
    let _guard = host_install_lock();
    let dir = scratch();
    for args in [
        &["--version"][..],
        &["--help"],
        &["check", "--help"],
        &["key", "ls"],
        &["check"],
    ] {
        let full = fs::File::options().write(true).open("/dev/full").unwrap();
        let result = Command::new(env!("CARGO_BIN_EXE_sandyard"))
            .env_clear()
            .env("HOME", dir.path())
            .env("PATH", "/usr/bin")
            .env("TMPDIR", dir.path())
            .env("XDG_RUNTIME_DIR", dir.path())
            .args(args)
            .stdout(full)
            .output()
            .unwrap();
        let err = String::from_utf8(result.stderr).unwrap();
        assert_eq!(
            result.status.code(),
            Some(REFUSAL_EXIT_CODE),
            "{args:?}: {err}"
        );
        assert!(err.contains("refused: output-failed"), "{args:?}: {err}");
    }
}

#[test]
fn a_closed_pipe_after_enough_lines_ends_like_the_other_commands() {
    let _guard = host_install_lock();
    let dir = scratch();
    let command = |args: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_sandyard"));
        command
            .env_clear()
            .env("HOME", dir.path())
            .env("PATH", "/usr/bin")
            .env("TMPDIR", dir.path())
            .env("XDG_RUNTIME_DIR", dir.path())
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    };
    let ended = |args: &[&str], first_line_only: bool| {
        let mut child = command(args).spawn().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();
        if first_line_only {
            let head = Command::new("/usr/bin/head")
                .args(["-n", "1"])
                .stdin(stdout)
                .stdout(Stdio::null())
                .status()
                .unwrap();
            assert!(head.success(), "{args:?}");
        } else {
            let mut sink = Vec::new();
            stdout.read_to_end(&mut sink).unwrap();
        }
        let status = child.wait().unwrap();
        let mut err = String::new();
        stderr.read_to_string(&mut err).unwrap();
        (status.code(), err)
    };
    let (key_code, key_err) = ended(&["key", "ls"], true);
    assert_eq!(key_code, Some(0), "key ls: {key_err}");
    for args in [
        &["--version"][..],
        &["--help"],
        &["check", "--help"],
        &["check"],
        &["key", "ls"],
    ] {
        let (full_code, full_err) = ended(args, false);
        let (code, err) = ended(args, true);
        assert_eq!(code, full_code, "{args:?}: {err} / {full_err}");
        assert!(!err.contains("output-failed"), "{args:?}: {err}");
        // A short output is whole in the pipe before `head` ends. Here nobody reads from the start.
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let closed = command(args).stdout(writer).output().unwrap();
        let err = String::from_utf8_lossy(&closed.stderr);
        assert_eq!(closed.status.code(), full_code, "{args:?}: {err}");
        assert!(!err.contains("output-failed"), "{args:?}: {err}");
    }
}

#[test]
fn check_shows_all_nine_lines_outside_a_git_project() {
    let _guard = host_install_lock();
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
    let expected_header = if helpers::needs::own_sockets() {
        format!("socket-files: {}", sandyard::socket_wall::SOCKETS_WORK)
    } else {
        format!("socket-files: {}", sandyard::socket_wall::SOCKETS_BLOCKED)
    };
    assert_eq!(lines.next(), Some(expected_header.as_str()), "{text}");
    assert!(!lines.next().unwrap().trim().is_empty(), "{text}");
    if !helpers::needs::own_sockets() {
        assert_eq!(
            lines.next(),
            Some(format!("  {}", sandyard::socket_wall::BLOCKED_HELP).as_str()),
            "{text}"
        );
    }
    assert_eq!(lines.next(), None, "{text}");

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
    let _guard = host_install_lock();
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
    let _guard = host_install_lock();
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
    let _guard = host_install_lock();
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
    let _guard = host_install_lock();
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
    let expected_header = if helpers::needs::own_sockets() {
        format!("socket-files: {}", sandyard::socket_wall::SOCKETS_WORK)
    } else {
        format!("socket-files: {}", sandyard::socket_wall::SOCKETS_BLOCKED)
    };
    assert_eq!(lines.next(), Some(expected_header.as_str()), "{text}");
    assert!(!lines.next().unwrap().trim().is_empty(), "{text}");
    if !helpers::needs::own_sockets() {
        assert_eq!(
            lines.next(),
            Some(format!("  {}", sandyard::socket_wall::BLOCKED_HELP).as_str()),
            "{text}"
        );
    }
    assert_eq!(lines.next(), None, "{text}");
}

/// `check --agent` finds what a start finds. In each place the same owner asks both, so a second way
/// of looking would show itself in the words or in the path.
#[test]
fn check_says_of_an_agent_what_a_start_says() {
    let _guard = host_install_lock();
    let dir = scratch();
    let home = dir.path();
    let (tmp, runtime) = (home.join("tmp"), home.join("run"));
    let project = home.join("project");
    let (bin, versions) = (
        home.join(".local/bin"),
        home.join(".local/share/claude/versions"),
    );
    for folder in [&tmp, &project, &bin, &versions] {
        fs::create_dir_all(folder).unwrap();
    }
    fs::create_dir(&runtime).unwrap();
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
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
    let sandyard = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_sandyard"))
            .current_dir(&project)
            .env_clear()
            .env("HOME", home)
            .env("TMPDIR", &tmp)
            .env("XDG_RUNTIME_DIR", &runtime)
            .env(
                "PATH",
                std::env::join_paths([bin.as_path(), Path::new("/usr/bin")]).unwrap(),
            )
            .args(args)
            .output()
            .unwrap();
        let text = |bytes| String::from_utf8(bytes).unwrap();
        (out.status.code(), text(out.stdout), text(out.stderr))
    };
    let config = home.join(".config/sandyard/config.toml");
    let admit = |folders: &[&Path]| {
        fs::create_dir_all(config.parent().unwrap()).unwrap();
        fs::write(&config, format!("tool_dirs = {folders:?}\n")).unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    };
    let schema = serde_json::from_str(include_str!("../docs/schema/check.json")).unwrap();
    // The path that a new yard starts, or the refusal of the start, which `check` has to repeat.
    let ask = |place: &str| -> Result<String, String> {
        let (code, out, err) = sandyard(&["check", "--agent", "grok", "--json"]);
        let answer: serde_json::Value =
            serde_json::from_str(&out).unwrap_or_else(|e| panic!("{place}: {e}: {out}{err}"));
        assert!(jsonschema::is_valid(&schema, &answer), "{place}: {answer}");
        let agent = &answer["data"]["agent"];
        assert_eq!(agent["name"], "grok", "{place}");
        // Nobody can sign in here, so a start that has found the program ends there.
        let (_, _, refused) = sandyard(&["run", "--yard", "agent", "grok"]);
        if agent["passed"] == true {
            let head = "sandyard: refused: sign-in-required\n";
            assert!(refused.contains(head), "{place}: {refused}");
            return Ok(agent["program"].as_str().unwrap().to_owned());
        }
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{place}");
        assert_eq!(answer["error"]["code"], "failed-check", "{place}");
        let detail = agent["detail"].as_str().unwrap();
        let said = format!("{detail}\n{}", agent["advice"].as_str().unwrap());
        assert!(refused.contains(&said), "{place}: {said}\nrun: {refused}");
        Err(said)
    };

    let said = ask("nowhere").unwrap_err();
    assert!(said.contains("is not installed where a yard can start it"));

    let real = versions.join("1.0.0");
    let started = home.join("started");
    fs::write(&real, format!("#!/bin/sh\n: > {started:?}\n")).unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();
    let link = bin.join("grok");
    symlink(&real, &link).unwrap();
    let both = [bin.as_path(), versions.as_path()];
    let line = format!(
        "sandyard tools add -- {} {}",
        bin.display(),
        versions.display()
    );
    let said = ask("on the PATH only").unwrap_err();
    assert!(said.contains(&line), "{said}");
    // Only half of the way is in the yard.
    admit(&both[..1]);
    let line = format!("sandyard tools add -- {}", versions.display());
    let said = ask("a link that leads out").unwrap_err();
    assert!(said.contains(&line), "{said}");
    // The text has that line too, whole and ready to copy.
    let (code, out, _) = sandyard(&["check", "--agent", "grok"]);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE));
    assert!(out.contains("\nagent grok: failed\n  "), "{out}");
    assert!(out.ends_with(&format!("\n  {line}\n")), "{out}");

    admit(&both);
    assert_eq!(ask("both folders").unwrap(), link.to_str().unwrap());
    let (_, out, _) = sandyard(&["check", "--agent", "grok"]);
    let last =
        format!("\nagent grok: passed (a new yard starts {link:?}; it was not started here)\n");
    assert!(out.ends_with(&last), "{out}");
    // Nobody has started the program until now. It would have left a file.
    assert!(!started.exists());
    assert!(Command::new(&link).status().unwrap().success());
    assert!(started.exists());

    // What lies in the project of the current folder is no program for a yard, and no tool folder.
    let inside = project.join("grok");
    fs::copy(&real, &inside).unwrap();
    fs::remove_file(&link).unwrap();
    symlink(&inside, &link).unwrap();
    let said = ask("a link into the project").unwrap_err();
    assert!(said.contains("which belongs to this project."), "{said}");
    assert!(!said.contains("tool_dirs"), "{said}");
    admit(&[&project]);
    let said = ask("a tool folder in the project").unwrap_err();
    assert!(said.contains("may not lie in the project."), "{said}");

    // A folder of the list that is gone stops every start.
    admit(&[&bin, &versions, &home.join("gone")]);
    let said = ask("a missing folder").unwrap_err();
    assert!(
        said.contains("gone") && said.contains("cannot be used"),
        "{said}"
    );

    // Without the option there is no word about an agent.
    let (_, out, _) = sandyard(&["check", "--json"]);
    assert!(!out.contains("\"agent\""), "{out}");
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
            assert!(
                header.starts_with(&format!("{kind}: passed (")),
                "{kind}: text={header:?} json={probe}"
            );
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
    let sf = &result["data"]["socket_files"];
    assert_eq!(sf["allowed"], helpers::needs::own_sockets());
    let summary = sf["summary"].as_str().unwrap();
    let reason = sf["reason"].as_str().unwrap();
    if helpers::needs::own_sockets() {
        // `check` does not know the agent, so it must not promise sockets for OMP.
        assert!(
            reason.contains("except in yards with OMP") && reason.contains("This is optional."),
            "{reason}"
        );
    } else {
        assert!(
            !reason.contains("OMP") && reason.contains("This is optional; nothing is broken."),
            "{reason}"
        );
    }
    assert_eq!(
        lines.next(),
        Some(format!("socket-files: {summary}").as_str())
    );
    assert_eq!(lines.next(), Some(format!("  {reason}").as_str()));
    match sf["help"].as_str() {
        Some(help) => assert_eq!(lines.next(), Some(format!("  {help}").as_str())),
        None => assert_eq!(sf["allowed"], true),
    }
    assert_eq!(lines.next(), None);
}

struct SystemCase {
    name: String,
    os_release: String,
    machine: String,
    page_size: usize,
    is_32bit: bool,
    check_default: String,
    run_default: String,
    arm64_on: String,
    found: String,
    kernel: String,
}

fn kernel_signs(kind: &str) -> (&'static str, &'static str) {
    match kind {
        "normal" => (
            "6.8.0-51-generic\n",
            "Linux version 6.8.0-51-generic (buildd@lcy02)\n",
        ),
        "cloud" => (
            "5.4.0-microsoft-cloud\n",
            "Linux version 5.4.0-microsoft-cloud (buildd@cloud)\n",
        ),
        "wsl_mismatch" => (
            "6.6.87.2-microsoft-standard-WSL2\n",
            "Linux version 6.8.0-51-generic (buildd@lcy02)\n",
        ),
        "wsl2" => (
            "6.6.87.2-microsoft-standard-WSL2\n",
            "Linux version 6.6.87.2-microsoft-standard-WSL2 (oe-user@oe-host)\n",
        ),
        other => panic!("unexpected kernel kind {other:?}"),
    }
}

fn load_system_cases() -> Vec<SystemCase> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/systems.tsv");
    let text = fs::read_to_string(&path).unwrap();
    let mut cases = Vec::new();
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 11, "bad row in systems.tsv: {line}");
        cases.push(SystemCase {
            name: cols[0].to_owned(),
            os_release: cols[1].replace("\\n", "\n").replace("\\t", "\t"),
            machine: cols[2].to_owned(),
            page_size: cols[3].parse().unwrap(),
            is_32bit: match cols[4] {
                "0" => false,
                "1" => true,
                other => panic!("unexpected is_32bit {other:?} in {line}"),
            },
            check_default: cols[5].to_owned(),
            run_default: cols[6].to_owned(),
            arm64_on: cols[8].to_owned(),
            found: cols[9].to_owned(),
            kernel: cols[10].to_owned(),
        });
    }
    assert_eq!(cases.len(), 28, "expected 28 cases in tests/systems.tsv");
    cases
}

fn expected_refusal_message(case: &SystemCase, arm64_supported: bool) -> String {
    if !arm64_supported && case.machine == "aarch64" {
        format!(
            "Unsupported system {}. Arm64 Linux is not supported in this build.",
            case.found
        )
    } else {
        format!("Unsupported system {}.", case.found)
    }
}

#[test]
fn twenty_systems_agree_across_check_and_run_before_sign_in() {
    // Arm64 support stays off behind the build switch until the server trial passes.
    let expected_arm64 = option_env!("SANDYARD_ARM64_SUPPORTED") == Some("1");
    assert_eq!(ARM64_SUPPORTED, expected_arm64);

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
    // Put a dummy `claude` program in an allowed tool_dir so that any system without an early stop
    // reaches the non-TTY sign-in check (`SignInRequired`), serving as the positive control.
    let tools = base.join("tools");
    fs::create_dir(&tools).unwrap();
    let fake_claude = tools.join("claude");
    fs::write(&fake_claude, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&fake_claude, fs::Permissions::from_mode(0o755)).unwrap();
    let config_toml = format!("tool_dirs = [\"{}\"]\n", tools.display());

    let cases = load_system_cases();
    for arm64_supported in [false, true] {
        for case in &cases {
            let check_mode = match (arm64_supported, case.arm64_on.as_str()) {
                (true, "pass") => "pass",
                (true, "refuse_wsl") => "refuse_wsl",
                _ => case.check_default.as_str(),
            };
            let run_mode = match (arm64_supported, case.arm64_on.as_str()) {
                (true, "pass") => "sign_in",
                (true, "refuse_wsl") => "refuse_wsl",
                _ => case.run_default.as_str(),
            };
            let facts = SystemFacts {
                arch: &case.machine,
                pointer_bits: if case.is_32bit { 32 } else { 64 },
                page_size: case.page_size,
                arm64_supported,
            };
            let case_dir = base.join(format!(
                "{}-{}",
                case.name,
                if arm64_supported { "on" } else { "off" }
            ));
            fs::create_dir_all(&case_dir).unwrap();
            let os_file = case_dir.join("os-release");
            fs::write(&os_file, &case.os_release).unwrap();
            let (k_rel, k_ver) = kernel_signs(&case.kernel);
            let wsl_rel = case_dir.join("kernel-osrelease");
            let wsl_ver = case_dir.join("proc-version");
            fs::write(&wsl_rel, k_rel).unwrap();
            fs::write(&wsl_ver, k_ver).unwrap();

            let wsl_res = refuse_wsl_with(&wsl_rel, &wsl_ver, arm64_supported);
            if check_mode == "refuse_wsl" {
                let err = wsl_res.unwrap_err();
                assert_eq!(err.kind, RefusalKind::UnsupportedSystem, "{}", case.name);
                assert_eq!(
                    err.message, "Sandyard does not support Linux inside Windows (WSL 2).",
                    "{}",
                    case.name
                );
                assert_eq!(
                    err.hint.as_deref(),
                    Some(system_hint(arm64_supported)),
                    "{}",
                    case.name
                );
                assert_eq!(run_mode, "refuse_wsl", "{}", case.name);
                continue;
            }
            wsl_res.unwrap_or_else(|e| {
                panic!("{}: unexpected WSL refusal: {e}", case.name);
            });

            let paths = SandyardPaths::with_base(&case_dir.join("state"));
            fs::create_dir_all(paths.config_file.parent().unwrap()).unwrap();
            fs::set_permissions(
                paths.config_file.parent().unwrap(),
                fs::Permissions::from_mode(0o700),
            )
            .unwrap();
            fs::write(&paths.config_file, &config_toml).unwrap();
            fs::set_permissions(&paths.config_file, fs::Permissions::from_mode(0o600)).unwrap();

            let make_request = |preset: Option<PresetKind>, command: Vec<String>| RunRequest {
                project_dir: project.clone(),
                preset,
                command,
                yard: None,
                unattended_flag: false,
                overrides: RunOverrides::default(),
                resolve: false,
                resolve_command: String::new(),
                live: false,
                options: RunOptions::default(),
                read_only: vec![],
                env: vec![],
                detach_keys: None,
            };

            let check_res = check_system_with(&os_file, facts);
            let run_res = run_command_on_system(
                &paths,
                make_request(Some(PresetKind::Claude), vec![]),
                &os_file,
                facts,
            );
            let preview_res = plan_launch_on_system(
                &paths,
                make_request(None, vec!["/bin/true".into()]),
                &os_file,
                facts,
            );

            match check_mode {
                "pass" => {
                    let detail = check_res.unwrap_or_else(|e| {
                        panic!(
                            "{} (arm64={arm64_supported}): expected pass, got {e}",
                            case.name
                        )
                    });
                    if case.machine == "aarch64" {
                        assert_eq!(
                            detail,
                            "ubuntu 24.04 (aarch64, 4 KiB pages; test machine: Google Cloud c4a-standard-8)",
                            "{}",
                            case.name
                        );
                        assert!(!detail.contains("tested on"), "{detail}");
                    } else {
                        assert_eq!(detail, case.found, "{}", case.name);
                    }
                    assert!(preview_res.is_ok(), "{}: preview failed", case.name);
                }
                "probe_fail" => {
                    // Unsupported PCs keep exact base behaviour: `check` still runs all 10 probes
                    // (failing only `system`), and `run --dry-run` still produces a preview.
                    let want_msg = expected_refusal_message(case, arm64_supported);
                    let want_hint = system_hint(arm64_supported);
                    let check_err = check_res.unwrap_err();
                    assert_eq!(
                        check_err.kind,
                        RefusalKind::UnsupportedSystem,
                        "{}",
                        case.name
                    );
                    assert_eq!(check_err.message, want_msg, "{}", case.name);
                    assert_eq!(check_err.hint.as_deref(), Some(want_hint), "{}", case.name);

                    let report = collect_on(&paths, &os_file, facts).unwrap_or_else(|e| {
                        panic!(
                            "{}: PC check must still return all probes, got {e}",
                            case.name
                        )
                    });
                    assert_eq!(
                        report.probes.len(),
                        ProbeKind::ALL_REQUIRED.len(),
                        "{}",
                        case.name
                    );
                    assert_eq!(report.probes[0].kind, ProbeKind::System, "{}", case.name);
                    assert!(
                        matches!(
                            &report.probes[0].status,
                            ProbeStatus::Fail { reason, hint }
                                if reason == &want_msg && hint.as_deref() == Some(want_hint)
                        ),
                        "{}: {:?}",
                        case.name,
                        report.probes[0]
                    );
                    assert!(
                        preview_res.is_ok(),
                        "{}: PC preview must still succeed as on base",
                        case.name
                    );
                }
                "early_refuse" => {
                    let want_msg = expected_refusal_message(case, arm64_supported);
                    let want_hint = system_hint(arm64_supported);

                    let check_err = check_res.unwrap_err();
                    assert_eq!(
                        check_err.kind,
                        RefusalKind::UnsupportedSystem,
                        "{}",
                        case.name
                    );
                    assert_eq!(check_err.message, want_msg, "{}", case.name);
                    assert_eq!(check_err.hint.as_deref(), Some(want_hint), "{}", case.name);

                    // `collect_on` stops immediately without running any probe or creating folders.
                    let collect_err = collect_on(&paths, &os_file, facts).unwrap_err();
                    assert_eq!(
                        collect_err.kind,
                        RefusalKind::UnsupportedSystem,
                        "{}",
                        case.name
                    );
                    assert_eq!(collect_err.message, want_msg, "{}", case.name);
                    assert_eq!(
                        collect_err.hint.as_deref(),
                        Some(want_hint),
                        "{}",
                        case.name
                    );
                    assert!(
                        !paths.runtime_dir.exists() && !paths.logs_dir.exists(),
                        "{}: check created runtime or log folders despite unsupported system",
                        case.name
                    );

                    // `plan_launch_on_system` also stops immediately with the same refusal.
                    let preview_err = preview_res.unwrap_err();
                    assert_eq!(
                        preview_err.kind,
                        RefusalKind::UnsupportedSystem,
                        "{}",
                        case.name
                    );
                    assert_eq!(preview_err.message, want_msg, "{}", case.name);
                    assert_eq!(
                        preview_err.hint.as_deref(),
                        Some(want_hint),
                        "{}",
                        case.name
                    );
                }
                other => panic!("unexpected check mode {other:?}"),
            }

            match run_mode {
                "sign_in" => {
                    let run_err = run_res.unwrap_err();
                    assert_eq!(
                        run_err.kind,
                        RefusalKind::SignInRequired,
                        "{} (arm64={arm64_supported}): expected SignInRequired, got {run_err}",
                        case.name
                    );
                }
                "early_refuse" => {
                    let want_msg = expected_refusal_message(case, arm64_supported);
                    let want_hint = system_hint(arm64_supported);
                    let run_err = run_res.unwrap_err();
                    assert_eq!(
                        run_err.kind,
                        RefusalKind::UnsupportedSystem,
                        "{} (arm64={arm64_supported}): expected UnsupportedSystem before sign-in, got {run_err}",
                        case.name
                    );
                    assert_eq!(run_err.message, want_msg, "{}", case.name);
                    assert_eq!(run_err.hint.as_deref(), Some(want_hint), "{}", case.name);
                    assert!(
                        !paths.yards_dir.exists()
                            && !paths.runtime_dir.exists()
                            && !paths.logs_dir.exists(),
                        "{}: run made folders despite unsupported system",
                        case.name
                    );
                }
                other => panic!("unexpected run mode {other:?}"),
            }
        }
    }
    dir.close().unwrap();
}

#[test]
fn shell_installer_and_rust_share_the_arm64_rule_and_hints() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let check_rs = fs::read_to_string(root.join("src/check.rs")).unwrap();
    let install_sh = fs::read_to_string(root.join("packaging/install.sh")).unwrap();
    let install_md = fs::read_to_string(root.join("docs/install.md")).unwrap();
    for arm64 in [false, true] {
        let hint = system_hint(arm64);
        assert!(check_rs.contains(hint), "src/check.rs missing hint: {hint}");
        assert!(
            install_sh.contains(hint),
            "packaging/install.sh missing hint: {hint}"
        );
    }
    assert!(install_sh.contains("ubuntu:24.04)"));
    assert!(check_rs.contains("id == \"ubuntu\"") && check_rs.contains("version == \"24.04\""));
    assert!(
        install_md.contains("Arm64 Linux is not supported in this build."),
        "docs/install.md must document the ordinary build Arm64 refusal"
    );
    assert!(
        install_md.contains("\nsandyard setup\n"),
        "docs/install.md example should call sandyard setup directly"
    );
    assert!(
        !install_md.contains("grep -qx 'ID=ubuntu'"),
        "docs/install.md example must not use literal grep for ID=ubuntu"
    );
}

#[test]
fn check_reports_socket_files_apart_from_required_checks() {
    let _guard = host_install_lock();
    let dir = scratch();
    let base = dir.path();
    let tmp = base.join("tmp");
    let runtime = base.join("run");
    fs::create_dir(&tmp).unwrap();
    fs::create_dir(&runtime).unwrap();

    let mut plain = Command::new(env!("CARGO_BIN_EXE_sandyard"));
    plain
        .current_dir("/")
        .env_clear()
        .env("HOME", base)
        .env("TMPDIR", &tmp)
        .env("XDG_RUNTIME_DIR", &runtime)
        .env("PATH", "/usr/bin")
        .arg("check");
    compare_check_json(plain);

    // Non-Arch systems stay blocked regardless of the host kernel, and never alter required probes.
    let paths = SandyardPaths::with_base(base);
    let facts = SystemFacts {
        arch: "x86_64",
        pointer_bits: 64,
        page_size: 4096,
        arm64_supported: false,
    };
    for os_text in [
        "ID=ubuntu\nVERSION_ID=24.04\n",
        "ID=ubuntu\nVERSION_ID=26.04\n",
        "ID=debian\nVERSION_ID=13\n",
        "ID=omarchy\nID_LIKE=arch\n",
    ] {
        let os_file = base.join("os-release");
        fs::write(&os_file, os_text).unwrap();
        let (report, sockets) =
            sandyard::check::collect_with_sockets_on(&paths, &os_file, facts).unwrap();
        assert_eq!(report.probes.len(), ProbeKind::ALL_REQUIRED.len());
        assert_eq!(
            sockets,
            sandyard::socket_wall::SocketWall::Blocked(sandyard::socket_wall::WhyBlocked::NotTried)
        );
    }
    dir.close().unwrap();
}
