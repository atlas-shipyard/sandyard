//! Ubuntu installation only runs in the disposable setup job, never in an ordinary cargo test.

mod helpers;

use sandyard::{doorway::probe_in, types::ProbeStatus};
use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::Path,
    process::{Command, Output},
};
const PROGRAM: &str = env!("CARGO_BIN_EXE_sandyard");
const LIB: &str = "/usr/lib/sandyard";
const RULE: &str = "/etc/apparmor.d/sandyard";
const ENABLED: &str = "/sys/module/apparmor/parameters/enabled";
fn setup(remove: bool) {
    let mut cmd = Command::new(PROGRAM);
    cmd.arg("setup");
    if remove {
        cmd.arg("--remove");
    }
    let result = cmd.output().unwrap();
    assert!(result.status.success(), "{result:?}");
    let said = String::from_utf8_lossy(&result.stderr);
    let notice = if remove {
        "This removes"
    } else {
        "This installs"
    };
    assert!(said.starts_with(notice), "{said}");
    if remove {
        assert!(
            String::from_utf8(result.stderr)
                .unwrap()
                .trim_end()
                .ends_with("Sandyard setup removed.")
        );
    }
}
fn profiles() -> String {
    let result = Command::new("/usr/bin/sudo")
        .args([
            "-n",
            "/usr/bin/cat",
            "/sys/kernel/security/apparmor/profiles",
        ])
        .output()
        .unwrap();
    assert!(result.status.success());
    String::from_utf8(result.stdout).unwrap()
}
fn restricted(installed: bool) {
    assert_eq!(
        fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").unwrap(),
        "1\n"
    );
    let result = Command::new("/usr/bin/unshare")
        .env("LC_ALL", "C")
        .args(["-Ur", "/usr/bin/true"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    let reason = String::from_utf8(result.stderr).unwrap();
    assert!(
        reason.contains("Operation not permitted") || reason.contains("Permission denied"),
        "{reason}"
    );
    let list = profiles();
    for name in [
        "sandyard",
        "sandyard-wall",
        "sandyard-work",
        "sandyard-nono",
    ] {
        assert_eq!(
            list.lines().any(|line| line == format!("{name} (enforce)")),
            installed,
            "{name}"
        );
    }
    for path in [
        "/usr/lib/.sandyard.setup",
        "/etc/apparmor.d/.sandyard.setup",
    ] {
        assert!(!Path::new(path).exists());
    }
}
fn protected(path: &Path) {
    let m = path.symlink_metadata().unwrap();
    assert_eq!(m.uid(), 0, "{path:?}");
    if m.is_symlink() {
        return;
    }
    assert_eq!(m.mode() & 0o022, 0, "{path:?}");
    if m.is_dir() {
        for entry in path.read_dir().unwrap() {
            protected(&entry.unwrap().path());
        }
    }
}
fn check(repair: bool) {
    check_with(Path::new(PROGRAM), repair)
}
fn check_output(program: &Path) -> String {
    let dir = tempfile::tempdir_in("target").unwrap();
    let home = dir.path().canonicalize().unwrap();
    let output = Command::new(program)
        .arg("check")
        .env_clear()
        .env("HOME", &home)
        .env("XDG_RUNTIME_DIR", home.join("run"))
        .env("TMPDIR", &home)
        .output()
        .unwrap();
    String::from_utf8(output.stdout).unwrap()
}

fn check_with(program: &Path, repair: bool) {
    let text = check_output(program);
    for name in ["bubblewrap", "nono"] {
        let mut lines = text
            .lines()
            .skip_while(|line| !line.starts_with(&format!("{name}:")));
        let line = lines.next().unwrap_or("");
        if repair {
            assert_eq!(line, format!("{name}: failed"), "{text}");
            assert_eq!(lines.nth(1), Some("  Run `sandyard setup`."), "{text}");
        } else {
            assert!(line.starts_with(&format!("{name}: passed ")), "{text}");
        }
    }
}

fn sudo(args: &[&str]) {
    let out = Command::new("/usr/bin/sudo")
        .arg("-n")
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
}

fn refused(remove: bool) -> String {
    let mut command = Command::new(PROGRAM);
    command.arg("setup");
    if remove {
        command.arg("--remove");
    }
    let out = command.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(sandyard::types::REFUSAL_EXIT_CODE),
        "{out:?}"
    );
    String::from_utf8(out.stderr).unwrap()
}

fn missing_nono() {
    let scratch = tempfile::tempdir_in("target").unwrap();
    let launcher = scratch.path().join("sandyard");
    helpers::install(Path::new(PROGRAM), &launcher);
    for action in ["check", "setup"] {
        let output = Command::new(&launcher)
            .arg(action)
            .env_clear()
            .env("HOME", scratch.path().canonicalize().unwrap())
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(sandyard::types::REFUSAL_EXIT_CODE)
        );
        let text = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
        for part in [
            "Install Sandyard again, or get nono-v0.83.0",
            sandyard::nono::NONO_ARCHIVE_NAME,
            sandyard::nono::NONO_BINARY_SHA256,
            "/usr/lib/sandyard",
            "in the same folder as sandyard",
            "/usr/bin",
        ] {
            assert!(text.contains(part), "{text}");
        }
        // Setup stops before it says what it would install.
        assert!(!text.contains("This installs"), "{text}");
    }
}

/// What `setup` and `check` say on a computer without AppArmor, or without securityfs. A mount
/// namespace of their own hides these from them.
/// Runs the program as this user with files of AppArmor hidden from it, in a mount namespace.
fn hidden(hide: Hide, action: &str) -> Output {
    let scratch = tempfile::tempdir_in("target").unwrap();
    let base = scratch.path().canonicalize().unwrap();
    let off = base.join("off");
    fs::write(&off, "N\n").unwrap();
    let owner = base.metadata().unwrap();
    let securityfs = "/usr/bin/mount -t tmpfs none /sys/kernel/security";
    let mounts = match hide {
        Hide::Module => format!(
            "/usr/bin/mount --bind '{}' {ENABLED} && {securityfs}",
            off.display()
        ),
        Hide::Securityfs => securityfs.into(),
        Hide::Folder => format!("{securityfs}/apparmor"),
    };
    let script = format!(
        "{mounts} && exec /usr/bin/setpriv --reuid={} --regid={} --init-groups -- \
         /usr/bin/env -i HOME=\"$1\" XDG_RUNTIME_DIR=\"$1/run\" TMPDIR=\"$1\" \"$0\" {action}",
        owner.uid(),
        owner.gid()
    );
    Command::new("/usr/bin/sudo")
        .args([
            "-n",
            "/usr/bin/unshare",
            "--mount",
            "/bin/sh",
            "-c",
            &script,
            PROGRAM,
        ])
        .arg(&base)
        .output()
        .unwrap()
}

#[derive(Clone, Copy)]
enum Hide {
    /// The kernel says that AppArmor is off.
    Module,
    Securityfs,
    /// securityfs is mounted, without a folder of AppArmor.
    Folder,
}

fn without_apparmor() {
    let run = |hide, action| {
        let out = hidden(hide, action);
        assert_eq!(
            out.status.code(),
            Some(sandyard::types::REFUSAL_EXIT_CODE),
            "{out:?}"
        );
        String::from_utf8([out.stdout, out.stderr].concat()).unwrap()
    };
    let profiles = "/sys/kernel/security/apparmor/profiles";
    for (hide, file, found, step) in [
        (
            Hide::Module,
            ENABLED,
            "AppArmor is off",
            "apparmor=1 security=apparmor",
        ),
        (
            Hide::Securityfs,
            profiles,
            "securityfs is not mounted",
            "mount -t securityfs",
        ),
        (
            Hide::Folder,
            profiles,
            "AppArmor is off",
            "apparmor=1 security=apparmor",
        ),
    ] {
        let said = run(hide, "setup");
        for part in ["Setup failed: ", file, found, step] {
            assert!(said.contains(part), "{part}: {said}");
        }
        let said = run(hide, "check");
        let mut lines = said
            .lines()
            .skip_while(|line| *line != "bubblewrap: failed");
        let advice = lines.nth(2).unwrap_or_default();
        for part in [found, step, "Then run `sandyard setup`."] {
            assert!(advice.contains(part), "{part}: {said}");
        }
    }
    assert!(!Path::new(LIB).exists() && !Path::new(RULE).exists());
}

/// After a finished setup the yard still starts, and `check` says which limit is not there.
fn installed_without_apparmor() {
    for (hide, missing) in [
        (Hide::Module, true),
        (Hide::Folder, true),
        // Not mounted says nothing about AppArmor.
        (Hide::Securityfs, false),
    ] {
        let said = String::from_utf8(hidden(hide, "check").stdout).unwrap();
        let line = said
            .lines()
            .find(|line| line.starts_with("bubblewrap: passed ("))
            .unwrap_or_else(|| panic!("{said}"));
        assert_eq!(line.contains("AppArmor is off"), missing, "{said}");
    }
}

fn unsafe_destinations() {
    let temp = tempfile::tempdir_in("target").unwrap();
    let target = temp.path().canonicalize().unwrap();
    let marker = target.join("marker");
    fs::write(&marker, "untouched").unwrap();
    let uid = target.metadata().unwrap().uid().to_string();
    for place in [
        LIB,
        "/usr/lib/.sandyard.setup",
        RULE,
        "/etc/apparmor.d/.sandyard.setup",
    ] {
        let path = Path::new(place);
        assert_eq!(
            path.symlink_metadata().unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        sudo(&["/usr/bin/ln", "-s", target.to_str().unwrap(), place]);
        for remove in [true, false] {
            let error = refused(remove);
            assert!(
                error.contains("Unsafe setup destination") && error.contains(place),
                "{error}"
            );
            assert_eq!(fs::read_link(path).unwrap(), target);
            assert_eq!(fs::read_to_string(&marker).unwrap(), "untouched");
        }
        sudo(&["/usr/bin/unlink", place]);
        sudo(&["/usr/bin/mkdir", place]);
        sudo(&["/usr/bin/chown", &uid, place]);
        for remove in [true, false] {
            let error = refused(remove);
            assert!(
                error.contains("Unsafe setup destination") && error.contains(place),
                "{error}"
            );
            assert_eq!(path.metadata().unwrap().uid().to_string(), uid);
        }
        sudo(&["/usr/bin/rmdir", place]);
    }
}

// Pause validation after setup's first process scan, in a private mount
// namespace. Neither the installed parser nor setup needs a test switch.
fn waiting_helper() {
    use sandyard::{
        doorway::*,
        folders::ensure_private_dir,
        types::{SandyardPaths, WallInputs},
        wall::*,
    };
    use std::{
        io::{self, Read},
        os::unix::net::UnixStream,
        process::Stdio,
        time::{Duration, Instant},
    };
    let dir = tempfile::tempdir_in("target").unwrap();
    let base = dir.path().canonicalize().unwrap();
    // The same namespace request works outside with the necessary privilege.
    sudo(&["/usr/bin/unshare", "--user", "--net", "/usr/bin/true"]);
    helpers::install(Path::new("/usr/sbin/apparmor_parser"), &base.join("real"));
    let wrapper = base.join("pause");
    helpers::write(
        &wrapper,
        r#"#!/bin/sh
set -eu
if [ "$2" = -Q ]; then
    touch /mnt/ready
    timeout 60 sh -c 'until test -e /mnt/resume; do sleep 0.02; done'
fi
exec /mnt/real "$@"
"#,
        0o755,
    );
    let mut installer = Command::new("/usr/bin/sudo")
        .args([
            "-n",
            "/usr/bin/unshare",
            "--mount",
            "--propagation",
            "private",
            "/bin/sh",
            "-ec",
            r#"mount --bind "$1" /mnt
               mount --bind /mnt/pause /usr/sbin/apparmor_parser
               exec "$2" setup"#,
            "test",
        ])
        .arg(&base)
        .arg(PROGRAM)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let end = Instant::now() + Duration::from_secs(60);
    while !base.join("ready").exists() {
        if installer.try_wait().unwrap().is_some() || Instant::now() > end {
            panic!(
                "No pause at validation: {:?}",
                installer.wait_with_output().unwrap()
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    // Use the same plan as the ordinary check. Receive the port but withhold
    // the acknowledgement, keeping the helper just before bubblewrap.
    let home = ensure_private_dir(&base.join("home")).unwrap();
    let copy = ensure_private_dir(&base.join("copy")).unwrap();
    ensure_private_dir(&base.join("copy/.git")).unwrap();
    let protected = protected_paths_for_run(None).unwrap();
    let plan = build_mount_plan(WallInputs {
        root: open_root_dir(&Path::new(LIB).join("root")).unwrap(),
        protected_mounts: prepare_placeholders(&copy, &home, &protected).unwrap(),
        protected,
        yard_home: home,
        copy_dir: copy,
        ca_bundle: detect_ca_bundle().unwrap(),
        run_files: vec![],
        tool_dirs: vec![],
        paths: SandyardPaths::with_base(&base),
        tmpfs_size_bytes: 4 << 20,
        env: vec![],
        inner_command: ["/usr/bin/unshare", "--user", "--net", "/usr/bin/true"]
            .map(Into::into)
            .to_vec(),
    })
    .unwrap();
    let (ours, theirs) = create_handoff_socketpair().unwrap();
    let (mut output, writer) = io::pipe().unwrap();
    let mut helper = spawn_doorway_wall(plan, theirs, writer.into()).unwrap();
    let pid = helper.pid();
    let handoff = UnixStream::from(ours);
    let port = receive_and_verify_doorway(&handoff, pid).unwrap();
    let label = || fs::read_to_string(format!("/proc/{pid}/attr/current")).unwrap();
    assert_eq!(label().trim(), "sandyard (enforce)");
    fs::write(base.join("resume"), "").unwrap();
    let result = installer.wait_with_output().unwrap();
    let error = String::from_utf8(result.stderr).unwrap();
    assert_eq!(
        result.status.code(),
        Some(sandyard::types::REFUSAL_EXIT_CODE),
        "{error}"
    );
    assert!(
        error.contains(&format!("Process {pid} of user"))
            && error.contains("Wait for a check to finish.")
            && error.contains("For a running yard, use `sandyard stop --run NAME`"),
        "{error}"
    );
    assert_eq!(label().trim(), "sandyard (enforce)");
    accept_doorway(handoff).unwrap();
    let status = helper.wait().unwrap();
    drop(port);
    let mut said = String::new();
    output.read_to_string(&mut said).unwrap();
    assert_eq!(status.code(), Some(1), "{said}");
    assert!(
        matches!(
            said.trim(),
            "unshare: unshare failed: Permission denied"
                | "unshare: unshare failed: Operation not permitted"
        ),
        "{said}"
    );
    assert!(!Path::new(&format!("/proc/{pid}")).exists());
    restricted(true);
}

fn active_profile() {
    use std::{
        process::Stdio,
        time::{Duration, Instant},
    };
    let mut child = Command::new("/usr/bin/aa-exec")
        .args(["-p", "sandyard-work", "--", "/usr/bin/cat"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    let path = format!("/proc/{pid}/attr/current");
    // Ubuntu 26.04 stacks a profile that an ordinary user asks for with aa-exec
    // on unconfined. The label is then `sandyard-work//&unconfined (enforce)`.
    let expected =
        match fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_unconfined") {
            Ok(value) if value.trim() == "1" => "sandyard-work//&unconfined (enforce)",
            _ => "sandyard-work (enforce)",
        };
    let end = Instant::now() + Duration::from_secs(20);
    while fs::read_to_string(&path).unwrap().trim() != expected {
        assert!(Instant::now() < end && child.try_wait().unwrap().is_none());
        std::thread::sleep(Duration::from_millis(10));
    }
    let owner = fs::metadata("/proc/self").unwrap().uid();
    let before = fs::metadata(LIB).unwrap().ino();
    for remove in [false, true] {
        let e = refused(remove);
        assert!(
            e.contains(&format!("Process {pid} of user {owner}"))
                && e.contains("sandyard stop --run NAME"),
            "{e}"
        );
        assert!(!e.contains(&format!("PID {pid}.")), "{e}");
        restricted(true);
        assert_eq!(fs::metadata(LIB).unwrap().ino(), before);
        assert_eq!(fs::read_to_string(&path).unwrap().trim(), expected);
    }
    drop(child.stdin.take());
    assert!(child.wait().unwrap().success());
    assert!(!Path::new(&path).exists());
}

fn etc_mount_refused() {
    use sandyard::{
        doorway::{accept_doorway, create_handoff_socketpair, receive_and_verify_doorway},
        folders::ensure_private_dir,
        types::{SandyardPaths, WallInputs},
        wall::{
            build_mount_plan, detect_ca_bundle, open_root_dir, prepare_placeholders,
            protected_paths_for_run,
        },
    };
    use std::{
        ffi::OsString,
        fs::File,
        io::{self, Read},
        os::fd::{AsRawFd, RawFd},
        os::unix::{fs::symlink, net::UnixStream, process::CommandExt},
        process::Stdio,
    };

    let dir = tempfile::tempdir_in("target").unwrap();
    let base = dir.path().canonicalize().unwrap();
    let home = ensure_private_dir(&base.join("home")).unwrap();
    let copy = ensure_private_dir(&base.join("copy")).unwrap();
    ensure_private_dir(&base.join("copy/.git")).unwrap();
    fs::create_dir(base.join("home/sub")).unwrap();
    symlink("../../etc", base.join("home/to_etc")).unwrap();
    symlink("../../etc/ld.so.cache", base.join("home/to_cache")).unwrap();
    let fake_etc = base.join("etcfake");
    fs::create_dir(&fake_etc).unwrap();
    fs::write(
        fake_etc.join("ld.so.preload"),
        "/nonexistent-preload-marker.so\n",
    )
    .unwrap();
    let fake_cache = base.join("cachefake");
    fs::write(&fake_cache, "FAKE_CACHE").unwrap();

    let run = |extra_flag: &str, extra_fd: RawFd, extra_target: &str| -> (Option<i32>, String) {
        let protected = protected_paths_for_run(None).unwrap();
        let home_dir = ensure_private_dir(&base.join("home")).unwrap();
        let copy_dir = ensure_private_dir(&base.join("copy")).unwrap();
        let plan = build_mount_plan(WallInputs {
            root: open_root_dir(&Path::new(LIB).join("root")).unwrap(),
            protected_mounts: prepare_placeholders(&copy_dir, &home_dir, &protected).unwrap(),
            protected,
            yard_home: home_dir,
            copy_dir,
            ca_bundle: detect_ca_bundle().unwrap(),
            run_files: vec![],
            tool_dirs: vec![],
            paths: SandyardPaths::with_base(&base),
            tmpfs_size_bytes: 4 << 20,
            env: vec![],
            inner_command: ["/usr/bin/unshare", "--user", "--net", "/usr/bin/true"]
                .map(Into::into)
                .to_vec(),
        })
        .unwrap();
        let mut args: Vec<OsString> = plan.bwrap_args().to_vec();
        let sep = args.iter().position(|a| a == "--").unwrap();
        args.splice(
            sep..sep,
            [
                OsString::from(extra_flag),
                OsString::from(extra_fd.to_string()),
                OsString::from(extra_target),
            ],
        );
        let (ours, theirs) = create_handoff_socketpair().unwrap();
        let mut keep: Vec<RawFd> = plan.inherited_fds();
        keep.push(theirs.as_raw_fd());
        keep.push(extra_fd);
        let (mut output, writer) = io::pipe().unwrap();
        let mut cmd = Command::new(Path::new(LIB).join("sandyard-wall"));
        cmd.arg(theirs.as_raw_fd().to_string())
            .args(&args)
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(writer));
        // SAFETY: pre_exec runs only async-signal-safe fcntl on inherited FDs.
        unsafe {
            cmd.pre_exec(move || {
                for &fd in &keep {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn().unwrap();
        drop(theirs);
        drop(cmd);
        let handoff = UnixStream::from(ours);
        let port = receive_and_verify_doorway(&handoff, child.id()).unwrap();
        accept_doorway(handoff).unwrap();
        let status = child.wait().unwrap();
        drop(port);
        drop(plan);
        let mut stderr = String::new();
        output.read_to_string(&mut stderr).unwrap();
        (status.code(), stderr)
    };

    let fake_etc_fd = File::open(&fake_etc).unwrap();
    let fake_cache_fd = File::open(&fake_cache).unwrap();

    // Positive control: mounting the same directory onto a real subfolder inside /home/yard works
    // and reaches the inner command (which AppArmor refuses to unshare).
    let (code, control) = run("--bind-fd", fake_etc_fd.as_raw_fd(), "/home/yard/sub");
    assert_eq!(code, Some(1), "{control}");
    assert!(control.contains("unshare:"), "control failed: {control}");
    assert!(!control.contains("bwrap:"), "control failed: {control}");

    // Attack 1: mounting over /etc via a symlink in /home/yard must be refused by AppArmor.
    let (code, to_etc) = run("--bind-fd", fake_etc_fd.as_raw_fd(), "/home/yard/to_etc");
    assert_eq!(code, Some(1), "{to_etc}");
    assert!(
        to_etc.contains("bwrap:") && to_etc.contains("Permission denied"),
        "expected bwrap Permission denied for to_etc, got: {to_etc}"
    );
    assert!(
        !to_etc.contains("ld.so.preload") && !to_etc.contains("unshare:"),
        "inner command ran after to_etc mount: {to_etc}"
    );

    // Attack 2: replacing /etc/ld.so.cache via a symlink in /home/yard must also be refused.
    let (code, to_cache) = run(
        "--ro-bind-fd",
        fake_cache_fd.as_raw_fd(),
        "/home/yard/to_cache",
    );
    assert_eq!(code, Some(1), "{to_cache}");
    assert!(
        to_cache.contains("bwrap:") && to_cache.contains("Permission denied"),
        "expected bwrap Permission denied for to_cache, got: {to_cache}"
    );
    assert!(
        !to_cache.contains("unshare:"),
        "inner command ran after to_cache mount: {to_cache}"
    );

    let _ = (home, copy);
}

fn check_interrupted() {
    let dir = tempfile::tempdir_in("target").unwrap();
    let exe = dir.path().join("sandyard");
    helpers::install(Path::new(PROGRAM), &exe);
    let marker = "/usr/lib/sandyard/.loading";
    sudo(&["/usr/bin/touch", marker]);
    check_with(&exe, true);
    sudo(&["/usr/bin/unlink", marker]);
    let rule = dir.path().join("old");
    fs::write(
        &rule,
        [
            include_bytes!("../packaging/apparmor/sandyard").as_slice(),
            b"\n# earlier release\n",
        ]
        .concat(),
    )
    .unwrap();
    sudo(&["/usr/bin/install", "-m644", rule.to_str().unwrap(), RULE]);
    check_with(&exe, true);
    setup(false);
    check_with(&exe, false);
}

#[test]
fn setup_and_remove() {
    let os = fs::read_to_string("/etc/os-release").unwrap();
    if os.lines().any(|l| matches!(l, "ID=omarchy" | "ID=arch")) {
        for remove in [false, true] {
            let mut cmd = Command::new(PROGRAM);
            cmd.arg("setup");
            if remove {
                cmd.arg("--remove");
            }
            let output = cmd.output().unwrap();
            assert!(output.status.success(), "{output:?}");
            assert!(
                String::from_utf8(output.stdout)
                    .unwrap()
                    .contains("Nothing to do")
            );
        }
    }
    if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true")
        || std::env::var("SANDYARD_DISPOSABLE_SETUP").as_deref() != Ok("1")
    {
        eprintln!("SKIPPED Ubuntu install outside the disposable setup job");
        return;
    }
    assert!(os.lines().any(|l| l == "ID=ubuntu"));
    assert_ne!(fs::metadata("/proc/self").unwrap().uid(), 0);
    let lib = Path::new(LIB);
    assert!(!lib.exists() && !Path::new(RULE).exists());
    restricted(false);
    missing_nono();
    without_apparmor();
    unsafe_destinations();
    check(true);
    setup(false);
    installed_without_apparmor();
    let lock = Path::new("/run/sandyard-setup.lock");
    assert_eq!(lock.metadata().unwrap().uid(), 0);
    assert_eq!(lock.metadata().unwrap().mode() & 0o777, 0o600);
    assert_eq!(
        fs::File::open(lock).unwrap_err().raw_os_error(),
        Some(libc::EACCES)
    );
    let uid = fs::metadata("/proc/self").unwrap().uid().to_string();
    sudo(&["/usr/bin/chown", &uid, lock.to_str().unwrap()]);
    let denied = refused(true);
    assert!(denied.contains("Unsafe setup lock"), "{denied}");
    sudo(&["/usr/bin/chown", "0", lock.to_str().unwrap()]);
    waiting_helper();
    active_profile();
    etc_mount_refused();
    sudo(&["/usr/bin/truncate", "-s", "+1", "/usr/lib/sandyard/nono"]);
    let damaged = check_output(Path::new(PROGRAM));
    let mut lines = damaged
        .lines()
        .skip_while(|line| !line.starts_with("nono:"));
    assert_eq!(lines.next(), Some("nono: failed"), "{damaged}");
    assert!(lines.next().unwrap().contains("checksum"), "{damaged}");
    assert_eq!(lines.next(), Some("  Run `sandyard setup`."), "{damaged}");
    setup(false);
    check_interrupted();
    // A different release can still execute successfully. Checking the file
    // catches a mismatch that a yard alone cannot detect.
    assert!(
        Command::new("/usr/bin/sudo")
            .args([
                "-n",
                "/usr/bin/truncate",
                "-s",
                "+1",
                "/usr/lib/sandyard/sandyard-wall"
            ])
            .status()
            .unwrap()
            .success()
    );
    check(true);
    setup(false);
    check(false);
    protected(lib);
    protected(Path::new(RULE));
    assert_eq!(
        fs::read(RULE).unwrap(),
        include_bytes!("../packaging/apparmor/sandyard")
    );
    restricted(true);
    let report = probe_in(lib);
    assert!(report.is_passed(), "{report:?}");
    assert!(
        Command::new("/usr/bin/sudo")
            .args(["-n", "/usr/sbin/apparmor_parser", "-R", RULE])
            .status()
            .unwrap()
            .success()
    );
    restricted(false);
    let ProbeStatus::Fail { reason, hint } = probe_in(lib).status else {
        panic!("yard started without the rule")
    };
    assert!(
        reason.contains("Permission denied") || reason.contains("not permitted"),
        "{reason}"
    );
    assert_eq!(hint.as_deref(), Some("Run `sandyard setup`."));
    setup(false);
    restricted(true);
    setup(true);
    restricted(false);
    setup(false);
    restricted(true);
    // Leave only the other three profiles, as after an interrupted unload.
    let scratch = tempfile::tempdir_in("target").unwrap();
    let entry = scratch.path().join("entry");
    fs::write(&entry, "profile sandyard { }\n").unwrap();
    assert!(
        Command::new("/usr/bin/sudo")
            .args(["-n", "/usr/sbin/apparmor_parser", "-R"])
            .arg(entry)
            .status()
            .unwrap()
            .success()
    );
    let list = profiles();
    assert!(!list.contains("sandyard (enforce)") && list.contains("sandyard-wall (enforce)"));
    setup(true);
    setup(true);
    assert!(!lib.exists() && !Path::new(RULE).exists());
    restricted(false);
    assert!(matches!(probe_in(lib).status,ProbeStatus::Fail{reason,..} if reason.contains("root")));
}

#[test]
fn nono_advice_names_the_archive_and_checksum_for_each_architecture() {
    let x86 = sandyard::setup::nono_advice_for("x86_64").unwrap();
    assert!(
        x86.contains("nono-v0.83.0-x86_64-unknown-linux-gnu.tar.gz"),
        "{x86}"
    );
    assert!(
        x86.contains(sandyard::nono::NONO_X86_64_BINARY_SHA256),
        "{x86}"
    );
    assert!(x86.contains("/usr/lib/sandyard"), "{x86}");

    let arm = sandyard::setup::nono_advice_for("aarch64").unwrap();
    assert!(
        arm.contains("nono-v0.83.0-aarch64-unknown-linux-gnu.tar.gz"),
        "{arm}"
    );
    assert!(
        arm.contains(sandyard::nono::NONO_AARCH64_BINARY_SHA256),
        "{arm}"
    );
    assert!(!arm.contains("x86_64"), "{arm}");
    assert!(arm.contains("/usr/lib/sandyard"), "{arm}");

    assert!(sandyard::setup::nono_advice_for("riscv64").is_none());
}

#[test]
fn setup_system_check_preserves_precise_reason_and_hint() {
    fs::create_dir_all("target/tmp").unwrap();
    let dir = tempfile::tempdir_in("target/tmp").unwrap();
    let pc = sandyard::check::SystemFacts {
        arch: "x86_64",
        pointer_bits: 64,
        page_size: 4096,
        arm64_supported: false,
    };

    // Missing os-release keeps the exact read error and restore hint.
    let missing = dir.path().join("missing-os-release");
    let err = sandyard::setup::check_setup_system(&missing, pc).unwrap_err();
    assert_eq!(err.kind, sandyard::types::RefusalKind::UnsupportedSystem);
    assert!(err.message.contains("Cannot read os-release"), "{err}");
    assert!(
        err.hint
            .as_deref()
            .unwrap_or("")
            .contains("Restore /etc/os-release"),
        "{err}"
    );

    // Unsupported system keeps its exact description and hint.
    let os = dir.path().join("os-release");
    fs::write(&os, "ID=debian\nVERSION_ID=12\n").unwrap();
    let err = sandyard::setup::check_setup_system(&os, pc).unwrap_err();
    assert_eq!(err.kind, sandyard::types::RefusalKind::UnsupportedSystem);
    assert_eq!(err.message, "Unsupported system debian 12 (x86_64).");
    assert_eq!(
        err.hint.as_deref(),
        Some(sandyard::check::system_hint(false))
    );

    // Supported non-Ubuntu PC reports false (nothing to do); Ubuntu reports true.
    fs::write(&os, "ID=debian\nVERSION_ID=\"13\"\n").unwrap();
    assert!(!sandyard::setup::check_setup_system(&os, pc).unwrap());
    fs::write(&os, "ID=\"ubuntu\"\nVERSION_ID=\"24.04\"\n").unwrap();
    assert!(sandyard::setup::check_setup_system(&os, pc).unwrap());

    // Arm64 Ubuntu 24.04 refuses with switch off and needs setup with switch on.
    let arm_off = sandyard::check::SystemFacts {
        arch: "aarch64",
        pointer_bits: 64,
        page_size: 4096,
        arm64_supported: false,
    };
    let arm_on = sandyard::check::SystemFacts {
        arm64_supported: true,
        ..arm_off
    };
    let err = sandyard::setup::check_setup_system(&os, arm_off).unwrap_err();
    assert!(
        err.message
            .contains("Arm64 Linux is not supported in this build."),
        "{err}"
    );
    assert!(sandyard::setup::check_setup_system(&os, arm_on).unwrap());
}
