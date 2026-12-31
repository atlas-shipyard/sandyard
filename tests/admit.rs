//! End-to-end admission with a private home, project and copy.

#[path = "helpers/locks.rs"]
mod locks;
#[path = "helpers/git.rs"]
mod test_git;

use locks::wait_until_lock_free;
use sandyard::{admit::read_admissions, copy::create_initial_copy, types::SandyardPaths, yards};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink},
    path::Path,
    process::Command,
};

fn git(dir: &Path, args: &[&str]) -> String {
    let out = test_git::git_command(dir)
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "{args:?} {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

fn fifo(path: &Path) {
    assert!(
        Command::new("/usr/bin/mkfifo")
            .arg(path)
            .status()
            .unwrap()
            .success()
    );
    let _open = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .unwrap();
}

#[test]
fn admission() {
    // Run setup as well as the CLI without inheriting the developer's Git settings.
    if std::env::var_os("ADMIT_TEST_CHILD").is_none() {
        let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let home = tmp.path().to_owned();
        let status = Command::new("/usr/bin/timeout")
            .args(["45"])
            .arg(std::env::current_exe().unwrap())
            .arg("--nocapture")
            .env_clear()
            .env("HOME", &home)
            .env("PATH", "/usr/bin:/bin")
            .env("TMPDIR", &home)
            .env("ADMIT_TEST_CHILD", "1")
            .current_dir(&home)
            .status()
            .unwrap();
        tmp.close().unwrap();
        assert!(!home.exists());
        assert!(status.success(), "{status}");
        return;
    }
    let paths = SandyardPaths::from_env().unwrap();
    let root = std::env::current_dir().unwrap();
    assert!(
        root.starts_with(
            Path::new(env!("CARGO_TARGET_TMPDIR"))
                .canonicalize()
                .unwrap()
        )
    );
    let owner = root.join("project");
    fs::create_dir(&owner).unwrap();
    git(&owner, &["init", "-qb", "main"]);
    fs::write(owner.join(".gitignore"), ".env\n").unwrap();
    fs::write(owner.join("tracked"), "old").unwrap();
    git(&owner, &["add", "."]);
    git(&owner, &["commit", "-qm", "base"]);
    fs::write(owner.join(".env"), "fake-one").unwrap();
    fs::write(owner.join("other"), "fake-two").unwrap();
    let cli = |file: &str, reason: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_sandyard"))
            .current_dir(&owner)
            .args(["admit", "--", file])
            .output()
            .unwrap();
        let stdout = String::from_utf8(out.stdout).unwrap();
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(!format!("{stdout}{stderr}").contains("fake-"));
        if reason.is_empty() {
            assert!(out.status.success(), "{file} {stderr}");
            assert!(stdout.contains(file.trim_start_matches("./")), "{stdout}");
            if !file.ends_with(".env") {
                assert!(stdout.contains("sandyard diff"));
            }
            for phrase in ["read", "allowed servers", "commit"] {
                assert!(stdout.contains(phrase), "{stdout}");
            }
        } else {
            assert!(
                !out.status.success() && stderr.contains(reason) && stderr.contains(file),
                "{file} expected {reason}, got {stderr}"
            );
        }
    };
    cli(".env", "There is no yard");
    let project = yards::identify_project(&owner).unwrap();
    let (stage, lock) = yards::acquire_yard(&paths, &project, None, None).unwrap();
    let layout = yards::finalize_staging_yard(&stage).unwrap();
    let copy = &layout.copy_dir;
    create_initial_copy(&project, copy, &layout.copy_meta_file).unwrap();
    cli(".env", "Another command of Sandyard uses the yard");
    drop(lock);
    wait_until_lock_free(&layout.yard_dir.join(".lock"));
    assert!(!copy.join(".env").exists());
    let temp = layout.yard_dir.join(".admit-tmp");
    // Every command that takes the lock of the yard clears it, also a start.
    for start in [false, true] {
        fs::write(&temp, "private leftover").unwrap();
        match start {
            true => drop(yards::acquire_yard(&paths, &project, None, None).unwrap()),
            false => drop(yards::lock_existing_yard(&paths, &project, None, None).unwrap()),
        }
        assert!(!temp.exists());
    }
    wait_until_lock_free(&layout.yard_dir.join(".lock"));
    fs::write(&temp, "private leftover").unwrap();
    cli("-missing file.csv", "sandyard admit -- '-missing file.csv'");
    cli(".env/", "end with a file name");
    assert!(!temp.exists());
    cli(".env/.", "end with a file name");
    fs::write(owner.join(".claude"), "marker").unwrap();
    cli(".claude", "protects this path");
    fs::remove_file(owner.join(".claude")).unwrap();
    fs::write(copy.join("work"), "agent").unwrap();
    git(copy, &["add", "work"]);
    let staged = || git(copy, &["diff", "--cached", "--name-only"]);
    assert_eq!(staged(), "work\n");
    fs::set_permissions(owner.join(".env"), fs::Permissions::from_mode(0o777)).unwrap();
    cli(".env", "");
    let env = copy.join(".env");
    assert_eq!(fs::read(&env).unwrap(), b"fake-one");
    assert_eq!(env.metadata().unwrap().permissions().mode() & 0o7777, 0o600);
    assert!(!copy.join("other").exists());
    fs::write(owner.join(".env"), "fake-new").unwrap();
    cli("./.env", "");
    let masked = Command::new("/bin/sh")
        .current_dir(&owner)
        .args([
            "-c",
            r#"umask 0777 && exec "$0" admit .env"#,
            env!("CARGO_BIN_EXE_sandyard"),
        ])
        .output()
        .unwrap();
    assert!(masked.status.success(), "{masked:?}");
    assert_eq!(fs::read(&env).unwrap(), b"fake-new");
    assert_eq!(
        read_admissions(&layout).unwrap()[".env"],
        [format!("{:x}", Sha256::digest(b"fake-new"))]
    );
    fs::create_dir(owner.join("nested")).unwrap();
    fs::write(owner.join("nested/[a]"), "marker").unwrap();
    cli("nested/[a]", "");
    assert_eq!(staged(), "work\n");
    git(copy, &["commit", "-qm", "agent work"]);
    assert_eq!(
        git(copy, &["diff", "--name-only", "HEAD^", "HEAD"]),
        "work\n"
    );
    assert_eq!(
        git(
            copy,
            &[
                "status",
                "--porcelain",
                "-z",
                "--untracked-files=all",
                "--no-renames",
                "--ignore-submodules=all"
            ]
        ),
        "?? nested/[a]\0"
    );
    fs::set_permissions(&env, fs::Permissions::from_mode(0o644)).unwrap();
    cli(".env", "");
    assert_eq!(env.metadata().unwrap().permissions().mode() & 0o7777, 0o600);
    fs::write(&env, "agent").unwrap();
    cli(".env", "did not come from admit");
    assert_eq!(fs::read(&env).unwrap(), b"agent");
    fs::remove_file(&env).unwrap();
    cli(".env", "");
    assert_eq!(fs::read(&env).unwrap(), b"fake-new");
    fs::remove_dir_all(copy.join("nested")).unwrap();
    cli("nested/[a]", "");
    assert_eq!(fs::read(copy.join("nested/[a]")).unwrap(), b"marker");
    let from_subdir = Command::new(env!("CARGO_BIN_EXE_sandyard"))
        .current_dir(owner.join("nested"))
        .args(["admit", "../.env"])
        .output()
        .unwrap();
    assert!(from_subdir.status.success(), "{from_subdir:?}");
    fs::write(copy.join("other"), "agent").unwrap();
    fs::set_permissions(copy.join("other"), fs::Permissions::from_mode(0o600)).unwrap();
    cli("other", "did not come from admit");
    assert_eq!(fs::read(copy.join("other")).unwrap(), b"agent");
    cli("tracked", "does not admit it");
    fs::write(owner.join("tracked"), "modified").unwrap();
    cli("tracked", "does not admit it");
    git(&owner, &["rm", "--cached", "tracked"]);
    cli("tracked", "does not admit it");
    git(&owner, &["add", "other"]);
    cli("other", "Ask the agent to delete or rename");
    fs::remove_file(copy.join("other")).unwrap();
    cli("other", "");
    assert_eq!(fs::read(copy.join("other")).unwrap(), b"fake-two");
    git(&owner, &["mv", "other", "renamed"]);
    cli("renamed", "");
    fs::write(owner.join("intent"), "intent").unwrap();
    git(&owner, &["add", "-N", "intent"]);
    cli("intent", "");
    assert_eq!(fs::read(copy.join("intent")).unwrap(), b"intent");
    fs::create_dir_all(owner.join("repo/.git")).unwrap();
    fs::write(owner.join("repo/item"), "marker").unwrap();
    cli("repo/item", "cannot bring it into this yard");
    let other_tree = root.join("linked");
    git(
        &owner,
        &[
            "worktree",
            "add",
            "--detach",
            other_tree.to_str().unwrap(),
            "HEAD",
        ],
    );
    fs::write(other_tree.join("new"), "marker").unwrap();
    let absent = Command::new(env!("CARGO_BIN_EXE_sandyard"))
        .current_dir(&other_tree)
        .args(["admit", "new"])
        .output()
        .unwrap();
    assert!(!absent.status.success());
    assert!(
        String::from_utf8_lossy(&absent.stderr).contains("no copy of this worktree"),
        "{absent:?}"
    );
    let head = git(&owner, &["rev-parse", "HEAD"]);
    git(
        &owner,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{},module", head.trim()),
        ],
    );
    git(&owner, &["commit", "-qm", "gitlink"]);
    fs::create_dir_all(owner.join("module")).unwrap();
    fs::write(owner.join("module/item"), "marker").unwrap();
    cli("module/item", "cannot bring it into this yard");
    let record = copy.with_extension("admitted");
    let valid = fs::read(&record).unwrap();
    assert!(!String::from_utf8_lossy(&valid).contains("fake-"));
    fs::write(&record, b"{").unwrap();
    cli(".env", record.to_str().unwrap());
    fs::write(&record, br#"{".env":["bad"]}"#).unwrap();
    cli(".env", "Invalid path or checksum");
    fs::write(&record, &valid).unwrap();
    fs::set_permissions(&record, fs::Permissions::from_mode(0o644)).unwrap();
    cli(".env", "expected private single-link");
    fs::set_permissions(&record, fs::Permissions::from_mode(0o600)).unwrap();
    cli(".env", "");
    // The way out of the refusal, step by step. Without the record a file that is the same in both places is
    // in the way too, and it stays until the agent has moved it.
    fs::write(&record, b"{").unwrap();
    cli(
        ".env",
        "Only if the copy still exists and the file is still untracked, ask the agent to move \
         its file aside. Then you can admit yours again.",
    );
    fs::remove_file(&record).unwrap();
    assert_eq!(
        fs::read(&env).unwrap(),
        fs::read(owner.join(".env")).unwrap()
    );
    cli(".env", "did not come from admit");
    assert_eq!(fs::read(&env).unwrap(), b"fake-new");
    let moved = copy.join("moved.env");
    fs::rename(&env, &moved).unwrap();
    cli(".env", "");
    assert_eq!(fs::read(&env).unwrap(), b"fake-new");
    assert_eq!(fs::read(&moved).unwrap(), b"fake-new");
    fs::remove_file(&moved).unwrap();
    fs::write(&record, &valid).unwrap();
    fs::write(root.join("outside"), "marker").unwrap();
    assert_eq!(fs::read(owner.join("../outside")).unwrap(), b"marker");
    cli("sub/../.env", "The path goes up again after a folder name.");
    cli("../outside", "The file must be inside the project.");
    cli(root.join("outside").to_str().unwrap(), "inside the project");
    for name in [".claude/settings.json", ".mcp.json", ".git/extra"] {
        let path = owner.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "marker").unwrap();
        assert_eq!(fs::read(path).unwrap(), b"marker");
        cli(name, "protects this path");
    }
    for (side, other) in [(&owner, copy), (copy, &owner)] {
        let prefix = if side == copy {
            "destination"
        } else {
            "source"
        };
        for kind in ["link", "folder", "pipe", "ancestor", "parent-pipe", "hard"] {
            let name = format!("{prefix}-{kind}");
            let path = side.join(&name);
            let file = if kind == "ancestor" || kind == "parent-pipe" {
                format!("{name}/outside")
            } else {
                name
            };
            let control = other.join(&file);
            fs::create_dir_all(control.parent().unwrap()).unwrap();
            fs::write(control, "marker").unwrap();
            let reason = match kind {
                "ancestor" | "link" => {
                    symlink(
                        if kind == "ancestor" {
                            root.clone()
                        } else {
                            root.join("outside")
                        },
                        &path,
                    )
                    .unwrap();
                    assert_eq!(fs::read(side.join(&file)).unwrap(), b"marker");
                    "symbolic link"
                }
                "folder" => {
                    fs::create_dir(&path).unwrap();
                    fs::read_dir(&path).unwrap();
                    "selection is a folder"
                }
                "parent-pipe" => {
                    fifo(&path);
                    "parent is not a folder"
                }
                "hard" => {
                    fs::hard_link(root.join("outside"), &path).unwrap();
                    assert_eq!(fs::read(path).unwrap(), b"marker");
                    "ordinary file with one name"
                }
                _ => {
                    fifo(&path);
                    "ordinary file with one name"
                }
            };
            cli(&file, reason);
            assert_eq!(fs::read(root.join("outside")).unwrap(), b"marker");
        }
    }
    fs::File::create(owner.join("large"))
        .unwrap()
        .set_len((16 << 20) + 1)
        .unwrap();
    cli("large", "exceeds 16 MiB");
    assert!(!copy.join("large").exists());
}
