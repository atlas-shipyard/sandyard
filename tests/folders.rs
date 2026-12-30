use sandyard::{folders::*, types::RefusalKind};
use std::{
    fs,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink},
    path::Path,
};

#[test]
fn exchanged_names_do_not_redirect_handles() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path();
    for name in ["home", "outside"] {
        fs::create_dir(p.join(name)).unwrap();
        fs::write(p.join(name).join("marker"), name).unwrap();
    }
    let dir = open_checked_dir(p, Path::new("home")).unwrap();
    let file = open_checked_file(p, Path::new("home/marker"), true).unwrap();
    fs::rename(p.join("home"), p.join("old")).unwrap();
    symlink("outside", p.join("home")).unwrap();
    assert_eq!(fs::read(p.join("home/marker")).unwrap(), b"outside");
    assert_eq!(fs::read(dir.fd_path().join("marker")).unwrap(), b"home");
    assert_eq!(fs::read(file.fd_path()).unwrap(), b"home");
    for e in [
        open_checked_dir(p, Path::new("home")).unwrap_err(),
        open_checked_dir(&p.join("home"), Path::new(".")).unwrap_err(),
        open_checked_file(&p.join("home"), Path::new("marker"), true).unwrap_err(),
        open_checked_file(p, Path::new("home/marker"), true).unwrap_err(),
        ensure_private_dir(&p.join("home/new")).unwrap_err(),
    ] {
        assert_eq!(
            e.message,
            std::io::Error::from_raw_os_error(libc::ELOOP).to_string()
        );
    }
    assert!(!p.join("outside/new").exists());
    assert_eq!(
        fs::read(p.join("old/../outside/marker")).unwrap(),
        b"outside"
    );
    assert_eq!(
        open_checked_file(&p.join("old"), Path::new("../outside/marker"), true)
            .unwrap_err()
            .message,
        std::io::Error::from_raw_os_error(libc::EXDEV).to_string()
    );
}

#[test]
fn aliases_and_fifo() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path();
    fs::write(p.join("file"), "a").unwrap();
    fs::hard_link(p.join("file"), p.join("alias")).unwrap();
    fs::write(p.join("alias"), "b").unwrap();
    assert_eq!(fs::read(p.join("file")).unwrap(), b"b");
    assert_eq!(
        open_checked_file(p, Path::new("file"), true)
            .unwrap_err()
            .message,
        "expected single link"
    );
    open_checked_file(p, Path::new("file"), false).unwrap();
    let fifo = p.join("pipe");
    assert!(
        std::process::Command::new("/usr/bin/mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    fs::File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(fifo)
        .unwrap();
    assert_eq!(
        open_checked_file(p, Path::new("pipe"), true)
            .unwrap_err()
            .message,
        "expected regular file"
    );
}

#[test]
fn private_mode_and_mount_overlap() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("home");
    let q = p.join("config");
    let child = q.join("child");
    fs::create_dir_all(&child).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        ensure_private_dir(&p).unwrap_err().message,
        "expected private directory (0700)"
    );
    for w in [&p, &q, &child] {
        fs::write(w.join("test"), "").unwrap();
        assert_eq!(
            check_no_protected_overlap(std::slice::from_ref(w), std::slice::from_ref(&q))
                .unwrap_err()
                .kind,
            RefusalKind::ProtectedPathOverlap
        );
    }
    check_no_protected_overlap(&[p.join("config2")], &[q]).unwrap();
}

#[test]
fn deep_unreadable_tree() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("remove");
    let mut p = root.clone();
    fs::create_dir(&root).unwrap();
    for _ in 0..200 {
        p.push("deep");
        fs::create_dir(&p).unwrap();
    }
    fs::set_permissions(&root, fs::Permissions::from_mode(0o000)).unwrap();
    remove_dir_no_follow(&root).unwrap();
    assert!(!root.exists());
}

#[test]
fn mounted_proc_and_foreign_owners() {
    let proc = format!("proc/{}", std::process::id());
    let root = Path::new("/");
    fs::File::open(root.join(&proc)).unwrap();
    let e = open_checked_dir(root, Path::new(&proc)).unwrap_err();
    assert_eq!(
        e.message,
        std::io::Error::from_raw_os_error(libc::EXDEV).to_string()
    );
    let usr = Path::new("/usr");
    fs::File::open(usr).unwrap();
    // A link would be refused before the owner is checked.
    let bash = Path::new("bin/bash");
    let path = usr.join(bash);
    let meta = path
        .symlink_metadata()
        .expect("this test needs /usr/bin/bash");
    assert!(meta.is_file(), "{path:?} must be a regular file");
    assert_eq!(meta.uid(), 0, "{path:?} must belong to root");
    fs::File::open(&path).unwrap();
    for e in [
        open_checked_dir(usr, Path::new(".")).unwrap_err(),
        open_checked_file(usr, bash, false).unwrap_err(),
    ] {
        assert_eq!(e.message, "unexpected owner");
        assert!(e.hint.unwrap().contains("/usr"));
    }
}

#[test]
fn directory_type_and_unambiguous_paths() {
    let d = tempfile::tempdir().unwrap();
    fs::write(d.path().join("file"), "data").unwrap();
    fs::File::open(d.path().join("file")).unwrap();
    assert_eq!(
        open_checked_dir(d.path(), Path::new("file"))
            .unwrap_err()
            .message,
        "expected directory"
    );
    for w in ["", "a/../b", "./child"] {
        assert_eq!(
            check_no_protected_overlap(&[w.into()], &["other".into()])
                .unwrap_err()
                .message,
            "ambiguous mount path"
        );
    }
    assert_eq!(
        check_no_protected_overlap(&["relative".into()], &["/other".into()])
            .unwrap_err()
            .kind,
        RefusalKind::ProtectedPathOverlap
    );
}

#[test]
fn bounded_descriptors() {
    use std::os::fd::AsRawFd;
    if std::env::var_os("B02_LIMITED").is_none() {
        assert!(
            std::process::Command::new("/usr/bin/prlimit")
                .arg("--nofile=16")
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", "bounded_descriptors"])
                .env("B02_LIMITED", "yes")
                .status()
                .unwrap()
                .success()
        );
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("root");
    fs::create_dir(&root).unwrap();
    let mut dir = fs::File::open(&root).unwrap();
    for _ in 0..5000 {
        let next = format!("/proc/self/fd/{}/a", dir.as_raw_fd());
        fs::create_dir(&next).unwrap();
        dir = fs::File::open(next).unwrap();
    }
    drop(dir);
    remove_dir_no_follow(&root).unwrap();
    assert!(!root.exists());
}

#[test]
fn read_only_subvolume() {
    use std::process::Command;
    let d = tempfile::tempdir_in(".").unwrap();
    let p = d.path();
    if std::env::var_os("GITHUB_ACTIONS").is_some() && std::env::var_os("B02_BTRFS").is_none() {
        // The test runs unprivileged on a disposable loop filesystem.
        let script = r#"
set -eu
truncate -s 256M volume
mkfs.btrfs -q volume
mkdir mount
sudo mount -o loop,nodev,nosuid,noexec volume mount
trap 'sudo umount mount' EXIT
sudo chown "$(id -u):$(id -g)" mount
(cd mount && B02_BTRFS=1 "$1" --exact read_only_subvolume --nocapture)
"#;
        assert!(
            Command::new("/bin/sh")
                .current_dir(p)
                .args(["-c", script, "test"])
                .arg(std::env::current_exe().unwrap())
                .status()
                .unwrap()
                .success()
        );
        return;
    }
    let kind = Command::new("stat")
        .args(["-f", "-c", "%T"])
        .arg(p)
        .output()
        .unwrap();
    assert!(kind.status.success());
    if kind.stdout != b"btrfs\n" {
        use std::io::Write;
        assert!(std::env::var_os("GITHUB_ACTIONS").is_none());
        writeln!(
            std::io::stdout(),
            "SKIPPED read_only_subvolume requires a btrfs checkout"
        )
        .unwrap();
        return;
    }
    let sub = p.join("sub");
    assert!(
        Command::new("btrfs")
            .args(["subvolume", "create"])
            .arg(&sub)
            .status()
            .unwrap()
            .success()
    );
    let marker = sub.join("marker");
    fs::write(&marker, "before").unwrap();
    assert!(
        Command::new("btrfs")
            .args(["property", "set"])
            .arg(&sub)
            .args(["ro", "true"])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(
        fs::write(marker, "after").unwrap_err().raw_os_error(),
        Some(libc::EROFS)
    );
    remove_dir_no_follow(&sub).unwrap();
    assert!(!sub.exists());
    println!("Removed read-only btrfs subvolume");

    // Keep our original descriptor to undo both changes before asserting.
    use std::os::fd::AsRawFd;
    let tree = p.join("tree");
    let nested = tree.join("nested");
    fs::create_dir_all(&nested).unwrap();
    let blocked = nested.join("blocked");
    assert!(
        Command::new("btrfs")
            .args(["subvolume", "create"])
            .arg(&blocked)
            .status()
            .unwrap()
            .success()
    );
    let fd = fs::File::open(&blocked).unwrap();
    let set_flags = |flags: u64| {
        // SAFETY: the subvolume descriptor and the u64 input stay live for SETFLAGS.
        assert_eq!(
            unsafe { libc::ioctl(fd.as_raw_fd(), libc::_IOW::<u64>(0x94, 26), &flags) },
            0
        );
    };
    let outside = p.join("control");
    fs::write(&outside, b"fake sign-in").unwrap();
    for dir in [&tree, &nested] {
        for i in 0..256 {
            fs::hard_link(&outside, dir.join(i.to_string())).unwrap();
        }
    }
    fd.set_permissions(fs::Permissions::from_mode(0o000))
        .unwrap();
    set_flags(2);
    let result = remove_dir_no_follow(&tree);
    set_flags(0);
    fd.set_permissions(fs::Permissions::from_mode(0o700))
        .unwrap();
    let e = result.unwrap_err();
    assert!(e.message.contains("administrator to look inside"), "{e}");
    assert!(!e.message.contains("subvolume delete"), "{e}");
    assert!(
        e.message
            .contains(fs::canonicalize(&blocked).unwrap().to_str().unwrap()),
        "{e}"
    );
    assert_eq!(fs::metadata(outside).unwrap().nlink(), 1);
    remove_dir_no_follow(&tree).unwrap();
    assert!(!tree.exists());
    println!("Removed siblings of an unreadable read-only subvolume");
}
