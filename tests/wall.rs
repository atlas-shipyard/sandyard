//! The yard sees only what it needs, in places of a fixed size.
mod helpers;
#[path = "wall/yard.rs"]
mod yard;

use helpers::*;
use sandyard::{
    types::*,
    wall::{INSIDE_CA_BUNDLE, build_mount_plan, detect_ca_bundle, open_root_dir},
};
use std::{
    ffi::{OsString, c_void},
    fs,
    os::{
        fd::{AsFd, BorrowedFd},
        unix::fs::{PermissionsExt, symlink},
    },
    path::{Path, PathBuf},
};
use yard::*;

/// A yard with the test program in it, as a tool folder of the owner.
fn with_probe() -> (Yard, String) {
    let mut yard = Yard::new();
    let tools = yard.base.join("tools");
    fs::create_dir(&tools).unwrap();
    let bin = probe(&tools);
    yard.tools.push(bin.parent().unwrap().into());
    (yard, bin.to_str().unwrap().into())
}

fn strings(args: &[OsString]) -> Vec<&str> {
    args.iter().map(|a| a.to_str().unwrap()).collect()
}

#[test]
fn nothing_of_the_owner_is_in_the_yard() {
    if !can_start() {
        return;
    }
    let (yard, bin) = with_probe();
    // All places of the root but `/proc`, and but `/usr`, which is the one of the computer. On
    // GitHub a search through its millions of files takes minutes.
    let script = "for p in dev etc home root run tmp var work; do \"$0\" search /$p \"$@\"; done";
    let search = |marker: &Path| {
        let args = search_args(bin.as_ref(), marker);
        let mut inside = vec!["/bin/sh", "-euc", script, &bin];
        inside.extend(strings(&args[3..]));
        text(yard.start(&inside))
    };
    let owner = yard.base.join("owner");
    for path in [
        ".ssh/id_false_key",
        ".aws/credentials",
        ".config/browser/Default/Cookies",
        "other-project/.env",
    ] {
        let path = owner.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let name = path.file_name().unwrap().to_str().unwrap();
        let marker = named_marker(path.parent().unwrap(), name);
        let outside = search_args(bin.as_ref(), &marker);
        assert_eq!(limits().run(&outside), b"found\n", "the control");
        assert_eq!(search(&marker), "absent\n".repeat(8), "{name}");

        let same_path = yard.start(&["/usr/bin/cat", marker.to_str().unwrap()]);
        assert!(String::from_utf8_lossy(&same_path.stderr).contains("No such file"));
    }
    // The search does find something that is in the yard.
    let found = search(&marker(&yard.copy));
    assert_eq!(found, "absent\n".repeat(7) + "found\n");
}

#[test]
fn sockets_and_control_groups_of_the_computer_are_missing() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    // SAFETY: takes nothing and cannot fail.
    let user = format!("/run/user/{}", unsafe { libc::getuid() });
    // A server without a session of this user has no such folder, so there is no control.
    let user = Some(user.as_str()).filter(|p| Path::new(p).exists());
    let paths = [
        "/run/systemd",
        "/run/systemd/private",
        "/run/dbus/system_bus_socket",
        "/sys",
        "/sys/fs/cgroup",
        "/sys/fs/cgroup/cgroup.procs",
    ];
    for path in paths.into_iter().chain(user) {
        let outside = limits().output(&["/usr/bin/stat".into(), path.into()]);
        // The folder of the user goes about ten seconds after their last session, so it can also go
        // during this test. Then there is no control for it.
        if Some(path) != user || Path::new(path).exists() {
            let err = String::from_utf8_lossy(&outside.stderr);
            assert_eq!(outside.code, 0, "the control: {path}: {err}");
        }
        let out = yard.start(&["/usr/bin/stat", path]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.code == 1 && err.contains("No such file"),
            "{path}: {err}"
        );
    }
}

#[test]
fn proc_hides_the_host_control_group() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    let command = ["/usr/bin/cat", "/proc/self/cgroup"];
    let outside = text(limits().output(&command.map(Into::into)));
    assert_ne!(outside, "0::/\n", "the test needs a parent control group");
    let plan = yard.plan(&command);
    let words = without(plan.bwrap_args(), &["--unshare-cgroup"]);
    assert_eq!(text(start_words(Some(&plan), &words)), outside);
    assert_eq!(text(start(&plan)), "0::/\n");
}

/// A shared memory segment of the computer. It is removed at the end, also when the test fails.
/// The second field is the attachment the test keeps, or null when there is none.
struct Segment(i32, *mut c_void);

impl Drop for Segment {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: plain numbers and no structure. The number is the one of our own segment.
            unsafe { libc::shmctl(self.0, libc::IPC_RMID, std::ptr::null_mut()) };
        }
        if !self.1.is_null() {
            // SAFETY: plain numbers and no structure. The address is the one our own shmat returned.
            unsafe { libc::shmdt(self.1) };
        }
    }
}

#[test]
fn shared_memory_of_the_computer_is_missing() {
    if !can_start() {
        return;
    }
    // Prints what is in the segment, then writes a word of its own.
    const REACH: &str = "
import ctypes, errno, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.shmat.restype = ctypes.c_void_p
place = libc.shmat(int(sys.argv[1]), None, 0)
if place == ctypes.c_void_p(-1).value:
    print(errno.errorcode[ctypes.get_errno()])
else:
    print(ctypes.string_at(place).decode())
    ctypes.memmove(place, sys.argv[2].encode() + b'\\0', len(sys.argv[2]) + 1)
";
    // SAFETY: plain numbers. It makes a new segment, which only this user may open.
    let mut segment = Segment(
        unsafe { libc::shmget(libc::IPC_PRIVATE, 64, 0o600) },
        std::ptr::null_mut(),
    );
    assert!(segment.0 >= 0, "{}", std::io::Error::last_os_error());
    // The test stays attached from creation to the end: a logout may remove the segments of a
    // user, and an attached segment is only marked for removal, so the controls still find it.
    // SAFETY: plain numbers and a null address, so the kernel chooses the place to map.
    let address = unsafe { libc::shmat(segment.0, std::ptr::null(), 0) };
    assert!(
        address != usize::MAX as *mut c_void,
        "{}",
        std::io::Error::last_os_error()
    );
    segment.1 = address;
    let id = segment.0.to_string();
    let reach = |word| ["/usr/bin/python3", "-I", "-c", REACH, &id, word];
    let outside = |word| limits().run(&reach(word).map(Into::into));
    assert_eq!(outside("planted"), b"\n");
    let yard = Yard::new();
    assert_eq!(text(yard.start(&reach("changed"))), "EINVAL\n");
    assert_eq!(outside("end"), b"planted\n", "the control");
}

#[test]
fn every_mount_is_in_a_place_of_the_rule_and_every_temporary_one_has_a_size() {
    if !can_start() {
        return;
    }
    assert!(sandyard::wall::probe().is_passed());
    sandyard::wall::check_bubblewrap().unwrap();
    let yard = Yard::new();
    let places = "/proc /dev /tmp /run /var /root /home /etc /work /usr".split(' ');
    let places: Vec<_> = places.collect();
    let table = yard.sh("cat /proc/self/mountinfo");
    for line in table.lines() {
        let (mount, kind) = line.split_once(" - ").unwrap();
        let mount: Vec<_> = mount.split(' ').collect();
        let (place, options) = (Path::new(mount[4]), mount[5]);
        let known = places.iter().any(|p| place.starts_with(p));
        assert!(known || place == Path::new("/"), "{line}");
        assert!(
            !kind.starts_with("cgroup") && !kind.starts_with("sysfs"),
            "{line}"
        );
        if kind.starts_with("tmpfs") {
            let closed = options.split(',').any(|o| o == "ro");
            assert!(closed || kind.contains("size="), "{line}");
        }
    }
}

#[test]
fn a_full_folder_gives_an_error_and_nothing_else() {
    if !can_start() {
        return;
    }
    let (mut yard, bin) = with_probe();
    yard.tmp = 1 << 20;
    let fill = |path: &str| [&bin, "fill", path, "512"].map(Into::into);
    let control = fill(yard.base.join("full").to_str().unwrap());
    assert_eq!(limits().run(&control), b"probe ok\n");
    let places = "/dev/shm /home /root /run/nono-home /tmp /var";
    let out = yard.sh(&format!(
        "for p in {places}; do {bin} --sealed fill $p/full 512; done
         echo two >> file; git commit -qam second; git log --format=%s -1"
    ));
    let count = places.split(' ').count();
    assert_eq!(out, "probe errno 28\n".repeat(count) + "second\n");
    // nono's record has its own size.
    let size = yard.sh("stat -fc '%b %S' /run/nono-state; test -d /run/nono-home");
    let size: Vec<u64> = size
        .split_whitespace()
        .map(|n| n.parse().unwrap())
        .collect();
    assert_eq!(size[0] * size[1], 64 << 20);
}

#[test]
fn closed_places_cannot_be_written_and_terminals_still_open() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    for path in [
        "/new",
        "/dev/new",
        "/etc/gitconfig",
        "/etc/ld.so.preload",
        // No nono runs here, so the mount alone refuses.
        "/run/new",
        "/usr/new",
        "/work/new",
    ] {
        let out = yard.start(&["/usr/bin/touch", path]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("Read-only file system"), "{path}: {err}");
    }
    let terminal = "import os; a, b = os.openpty(); os.write(b, b'x'); os.read(a, 1); \
                    print(os.ttyname(b), os.ttyname(0) if os.isatty(0) else '')";
    let out = text(yard.start(&["/usr/bin/python3", "-I", "-c", terminal]));
    assert_eq!(out, "/dev/pts/0 \n");
    let hosts = yard
        .sh("getent hosts localhost; cat /etc/hosts; wc -c < /etc/ssl/certs/ca-certificates.crt");
    let size = detect_ca_bundle().unwrap().size();
    assert!(hosts.ends_with(&format!("127.0.0.1 localhost\n::1 localhost\n{size}\n")));
}

#[test]
fn no_handle_stays_open_in_the_yard() {
    if !can_start() {
        return;
    }
    let (yard, bin) = with_probe();
    fs::write(yard.copy.with_file_name("outside.txt"), "outside").unwrap();
    let files = text(yard.start(&[&bin, "--sealed", "fds"]));
    let numbers: Vec<_> = files
        .lines()
        .map(|l| l.split(' ').next().unwrap())
        .collect();
    assert_eq!(numbers, ["0", "1", "2"], "{files}");

    // The control: with a handle like the ones in the plan, the same attempt leads outside.
    let dir = open(&yard.copy).unwrap();
    let path = |n: i32| format!("/proc/self/fd/{n}/../outside.txt");
    let attempt = ["/usr/bin/cat".into(), path(dir.raw_fd()).into()];
    let control = limits().start(&attempt, &[dir.as_fd()]).wait();
    assert_eq!(text(control), "outside");
    let attempts: Vec<_> = (3..256).map(path).collect();
    let attempts = attempts.join(" ");
    let out = yard.sh(&format!("cat {attempts} 2>&1 || true; ls -l /proc/1/fd"));
    assert_eq!(
        out.matches("No such file or directory").count(),
        253,
        "{out}"
    );
    assert!(!out.contains("share/sandyard"), "{out}");
}

#[test]
fn the_environment_around_bubblewrap_is_empty() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    let plan = || yard.plan(&["/usr/bin/cat", "/proc/1/environ"]);
    assert_eq!(text(start(&plan())), "");
    // The control: the command can read it. The helper on Ubuntu empties it by itself.
    if std::env::var_os("SANDYARD_TEST_DOOR").is_none() {
        assert_eq!(text(start_with(&plan(), &["MARKER=1"])), "MARKER=1\0");
    }
}

#[test]
fn a_folder_that_is_exchanged_after_the_check_changes_nothing() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    let plan = yard.plan(&["/bin/sh", "-c", "cat file; echo changed > file"]);
    let aside = yard.copy.with_extension("aside");
    fs::rename(&yard.copy, &aside).unwrap();
    fs::create_dir(&yard.copy).unwrap();
    fs::write(yard.copy.join("file"), "keys\n").unwrap();
    assert_eq!(text(start(&plan)), "one\n");
    assert_eq!(fs::read(yard.copy.join("file")).unwrap(), b"keys\n");
    assert_eq!(fs::read(aside.join("file")).unwrap(), b"changed\n");
}

#[test]
fn a_mount_that_would_undo_another_one_is_refused() {
    let yard = Yard::new();
    let refused = |reason: &str, change: &dyn Fn(&mut WallInputs, CheckedHandle)| {
        yard.plan(&[]);
        let mut inputs = yard.inputs(&[]).unwrap();
        let folder = CheckedHandle::Dir(open(&yard.base).unwrap());
        change(&mut inputs, folder);
        let e = build_mount_plan(inputs).unwrap_err();
        assert!(e.message.contains(reason), "{reason}: {}", e.message);
    };
    let (writable, read_only) = (MountAccess::ReadWrite, MountAccess::ReadOnly);
    let mount = |source, target: &str, access| VerifiedMount {
        source,
        target: target.into(),
        access,
    };
    // A writable folder on, in and above a protected one, and one outside of the yard.
    for (target, reason) in [
        ("/work/shop/.git/hooks", "would undo the one at"),
        ("/work/shop/.git/hooks/more", "would undo the one at"),
        ("/home/yard/.config", "would undo the one at"),
        ("/work/shop", "would undo the one at"),
        ("/home", "is not in the yard"),
    ] {
        refused(reason, &|i, f| {
            i.protected_mounts.push(mount(f, target, writable))
        });
    }
    for target in ["/run", "/run/nono-state", "/run/nono-home"] {
        refused("would undo the one at", &|i, f| {
            i.run_files.push(mount(f, target, read_only));
        });
    }
    refused("is not a plain path", &|i, f| {
        i.run_files.push(mount(f, "/run/../etc", read_only));
    });
    let reason = "must be read-only and below /run";
    refused(reason, &|i, f| {
        i.run_files.push(mount(f, "/etc", read_only))
    });
    refused(reason, &|i, f| {
        i.run_files.push(mount(f, "/run/x", writable))
    });

    // A list with a gap.
    let gap = |i: &mut WallInputs, target: &str| {
        i.protected_mounts.retain(|m| m.target != Path::new(target));
    };
    refused("is not protected", &|i, _| gap(i, "/work/shop/.git/config"));
    refused("\"/home/yard/.robot\" is not protected", &|i, _| {
        i.protected.push(ProtectedPath {
            root: ProtectedRoot::YardHome,
            relative_path: ".robot".into(),
            kind: ProtectedEntryKind::File,
        });
    });
    refused("could be renamed", &|i, _| gap(i, "/work/shop/.git"));
    refused("could be renamed", &|i, _| gap(i, "/home/yard/.config"));
    refused("is not protected", &|i, _| {
        let is_hooks = |m: &&mut VerifiedMount| m.target.ends_with(".git/hooks");
        i.protected_mounts.iter_mut().find(is_hooks).unwrap().access = writable;
    });
}

#[test]
fn a_tool_folder_must_have_a_place_and_stay_away_from_the_yard() {
    let mut yard = Yard::new();
    let place = "cannot appear in a yard";
    let touches = "touches the yard or Sandyard's own folders";
    let sandyard = SandyardPaths::with_base(&yard.base);
    let temporary = |path| tempfile::tempdir_in(path).unwrap();
    let (tmp, shm) = (temporary("/tmp"), temporary("/dev/shm"));
    let mut cases: Vec<(PathBuf, &str)> = vec![
        (tmp.path().into(), place),
        (shm.path().into(), place),
        (yard.home.clone(), touches),
        (yard.home.join("tools"), touches),
        (yard.copy.join("tools"), touches),
        (yard.base.clone(), touches),
        (yard.base.join("share"), touches),
    ];
    let own = [
        &sandyard.reviews_dir,
        &sandyard.logs_dir,
        &sandyard.runtime_dir,
    ];
    cases.extend(own.map(|dir| (dir.join("one"), touches)));
    for (dir, reason) in cases {
        fs::create_dir_all(&dir).unwrap();
        yard.tools = vec![dir.clone()];
        let e = build_mount_plan(yard.inputs(&[]).unwrap()).unwrap_err();
        assert_eq!(e.message, format!("The tool folder {dir:?} {reason}"));
        assert!(e.hint.is_some());
    }
    let outer = yard.base.join("outer");
    let inner = outer.join("inner");
    fs::create_dir_all(&inner).unwrap();
    for (first, second) in [(&outer, &outer), (&inner, &outer)] {
        yard.tools = vec![first.clone(), second.clone()];
        let e = build_mount_plan(yard.inputs(&[]).unwrap()).unwrap_err();
        let reason = "is listed twice, or after a folder that lies in it";
        assert_eq!(e.message, format!("The tool folder {second:?} {reason}"));
    }
    yard.tools = vec![outer, inner];
    build_mount_plan(yard.inputs(&[]).unwrap()).expect("the other order is fine");

    // Another name for Sandyard's folder.
    let elsewhere = yard.base.join("elsewhere/two");
    fs::create_dir_all(&elsewhere).unwrap();
    fs::remove_dir_all(&sandyard.reviews_dir).unwrap();
    symlink(elsewhere.parent().unwrap(), &sandyard.reviews_dir).unwrap();
    yard.tools = vec![elsewhere];
    let e = build_mount_plan(yard.inputs(&[]).unwrap()).unwrap_err();
    assert!(e.message.contains(touches), "{}", e.message);

    if can_start() {
        let tools = yard.base.join("tools");
        fs::create_dir(&tools).unwrap();
        fs::write(tools.join("a"), "tool").unwrap();
        yard.tools = vec![tools.clone()];
        let tools = tools.display();
        assert_eq!(yard.sh(&format!("cat {tools}/a")), "tool");
        let out = yard.start(&["/usr/bin/touch", &format!("{tools}/a")]);
        assert!(String::from_utf8_lossy(&out.stderr).contains("Read-only file system"));
    }
}

#[test]
fn only_the_empty_folder_becomes_the_root() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let root = empty_root(dir.path());
    open_root_dir(&root).expect("the control");
    let refused = |reason: &str| {
        let e = open_root_dir(&root).unwrap_err();
        assert!(e.message.contains(reason), "{reason}: {}", e.message);
    };
    for name in ["opt", "etc/passwd"] {
        fs::write(root.join(name), "").unwrap();
        refused("in the empty root");
        fs::remove_file(root.join(name)).unwrap();
    }
    fs::remove_file(root.join("lib")).unwrap();
    refused("is not complete");
    symlink("/tmp/lib", root.join("lib")).unwrap();
    refused("unexpected \"lib\"");
    fs::remove_file(root.join("lib")).unwrap();
    symlink("usr/lib", root.join("lib")).unwrap();
    for (name, reason) in [("", "others can write"), ("work", "unexpected \"work\"")] {
        let rights = |mode| fs::set_permissions(root.join(name), fs::Permissions::from_mode(mode));
        rights(0o777).unwrap();
        refused(reason);
        rights(0o755).unwrap();
    }
    open_root_dir(&root).expect("the control");
}

#[test]
fn ordinary_git_work() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    let out = yard.sh(
        "git switch -qc side; echo a > a; git add a; git commit -qm side
         git switch -q main; echo b > b; git add b; git commit -qm main
         git merge -q side -m merge
         git switch -qc other HEAD~1; echo c > c; git add c; git commit -qm other
         git rebase -q main
         echo d >> file; git stash -q; git stash pop -q; git commit -qam last
         git worktree add -q ~/second -b second
         cd ~/second; echo e > e; git add e; git commit -qm second; git status --porcelain
         cd /work/shop; git worktree list | wc -l; git worktree prune; git gc -q; git fsck --no-dangling
         git branch -d side; git status --porcelain; git log --format=%s second",
    );
    let log = "second\nlast\nother\nmerge\nmain\nside\nfirst\n";
    let deleted = out.lines().find(|l| l.starts_with("Deleted branch side"));
    assert_eq!(out, format!("2\n{}\n{log}", deleted.unwrap()));

    // A second worktree beside the copy would be lost at the end, so it fails at once.
    let add_outside = [
        &["/usr/bin/git"][..],
        &helpers::git::NO_AUTO_MAINTENANCE_ARGS[..],
        &["worktree", "add", "../other-tree"][..],
    ]
    .concat();
    let out = yard.start(&add_outside);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.code != 0 && err.contains("Read-only file system"),
        "{err}"
    );
    // The one in the home is still there at the next start.
    assert_eq!(yard.sh("cd ~/second; git status --porcelain; cat e"), "e\n");
}

/// The file `.git/commondir` is new for Git. It must not disturb the commands that Sandyard
/// itself runs on the copy, nor the rarer ones of an agent.
#[test]
fn git_accepts_the_file_commondir() {
    let yard = Yard::new();
    yard.prepare().unwrap();
    let copy = &yard.copy;
    println!("{}", git(copy, &["--version"]));
    let base = git(copy, &["rev-parse", "HEAD"]);
    let base = base.trim();
    let at = |name: &str| yard.base.join(name).to_str().unwrap().to_owned();
    for (key, path) in [("hooks", ".git/hooks"), ("config", ".git/config")] {
        let found = git(copy, &["rev-parse", "--git-path", key]);
        let found = copy.join(found.trim()).canonicalize().unwrap();
        assert_eq!(found, copy.join(path));
    }

    let tree = at("tree");
    git(copy, &["worktree", "add", "-q", &tree, "-b", "tree"]);
    assert_eq!(git(copy, &["worktree", "list"]).lines().count(), 2);
    git(copy, &["worktree", "remove", &tree]);
    git(copy, &["worktree", "add", "-q", &tree, "tree"]);
    fs::remove_dir_all(&tree).unwrap();
    git(copy, &["worktree", "prune"]);
    assert_eq!(git(copy, &["worktree", "list"]).lines().count(), 1);
    git(copy, &["fsck", "--strict"]);

    // A new commit of the owner comes as a bundle, and the work goes back as one.
    let owner = at("owner");
    git(
        &yard.base,
        &["clone", "-q", "--no-local", copy.to_str().unwrap(), &owner],
    );
    git(copy, &["commit", "-q", "--allow-empty", "-m", "agent"]);
    let name = ["-c", "user.name=T", "-c", "user.email=t@example.invalid"];
    let commit = ["commit", "-q", "--allow-empty", "-m", "owner"];
    git(Path::new(&owner), &[&name[..], &commit].concat());
    let range = format!("{base}..refs/heads/main");
    let (update, back) = (at("update"), at("back"));
    let bundle = ["bundle", "create", "-q", "--version=2"];
    git(
        Path::new(&owner),
        &[&bundle[..], &[&update, &range]].concat(),
    );
    let new = yard.base.join("copy.new");
    let cp = ["cp", "-a", "--reflink=auto"].map(Into::into);
    limits().run(&[&cp[..], &[copy.into(), new.clone().into()]].concat());
    let settings = "core.hooksPath=/dev/null core.fsmonitor=false maintenance.auto=false \
                    commit.gpgSign=false branch.main.mergeOptions=";
    let settings: Vec<_> = settings
        .split_whitespace()
        .flat_map(|s| ["-c", s])
        .collect();
    let offline = |command: &str| {
        let command: Vec<_> = command.split(' ').collect();
        git(&new, &[&settings[..], &command].concat())
    };
    offline(&format!(
        "fetch -q --no-tags --no-write-fetch-head {update} +refs/heads/main:refs/sandyard/base"
    ));
    offline(
        "merge --no-edit --no-autostash --no-squash --no-verify-signatures --no-stat \
         refs/sandyard/base",
    );
    offline("merge-base --is-ancestor refs/sandyard/base HEAD");
    offline(&format!("bundle create -q --version=2 {back} {range}"));
    offline(&format!("bundle verify -q {back}"));

    let allow = ["-c", "protocol.file.allow=always"];
    git(
        copy,
        &[&allow[..], &["submodule", "add", "-q", &owner, "sub"]].concat(),
    );
    git(
        copy,
        &[&allow[..], &["submodule", "update", "-q", "--init"]].concat(),
    );
    git(copy, &["commit", "-q", "-m", "submodule"]);
    git(copy, &["remote", "add", "origin", &owner]);
    git(copy, &["remote", "remove", "origin"]);
    git(copy, &["submodule", "deinit", "-q", "-f", "sub"]);
}

/// Cargo looks for the repository with libgit2, which reads `.git/commondir` more strictly than
/// Git. When it finds none, it makes a second one in the copy, and then `git add` fails.
#[test]
fn cargo_finds_the_repository_of_the_copy() {
    let yard = Yard::new();
    yard.prepare().unwrap();
    // In a folder that does not exist yet, Cargo finds no repository, whatever Git would say.
    fs::create_dir(yard.copy.join("crates")).unwrap();
    // Cargo stops here and does not look at the manifest of Sandyard above.
    fs::write(yard.copy.join("Cargo.toml"), "[workspace]\n").unwrap();
    let own = yard.base.join("cargo");
    let out = std::process::Command::new(env!("CARGO"))
        .args(["new", "--quiet", "--lib", "crates/foo"])
        .current_dir(&yard.copy)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .envs(["HOME", "CARGO_HOME", "XDG_CONFIG_HOME"].map(|name| (name, &own)))
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(!yard.copy.join("crates/foo/.git").exists());
    git(&yard.copy, &["add", "-A"]);
    let files = git(&yard.copy, &["ls-files", "crates"]);
    assert_eq!(files, "crates/foo/Cargo.toml\ncrates/foo/src/lib.rs\n");
}

/// The words of the plan without these ones, for a control: the same yard with a part of the
/// wall taken away.
fn without(words: &[OsString], gone: &[&str]) -> Vec<OsString> {
    let mut words = words.to_vec();
    let at = words.windows(gone.len()).position(|w| w == gone);
    let at = at.unwrap_or_else(|| panic!("the plan has no {gone:?}"));
    words.drain(at..at + gone.len());
    words
}

/// Starts these words instead of the ones of the plan.
fn start_words(plan: Option<&MountPlan>, words: &[OsString]) -> Outcome {
    command(plan, words, &[], |argv, files| {
        limits().start(argv, files).wait()
    })
}

#[test]
fn the_yard_has_a_hostname_of_its_own() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    let name = ["/usr/bin/uname", "-n"];
    let outside = text(limits().output(&name.map(Into::into)));
    assert_ne!(outside, "yard\n", "this name would prove nothing");
    assert_eq!(text(yard.start(&name)), "yard\n");
    // The control: without the two words, the command learns the name of the computer.
    let plan = yard.plan(&name);
    let words = without(plan.bwrap_args(), &["--hostname", "yard"]);
    let words = without(&words, &["--unshare-uts"]);
    assert_eq!(text(start_words(Some(&plan), &words)), outside);
}

#[test]
fn no_variable_from_before_the_plan_reaches_the_command() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    let plan = yard.plan(&["/usr/bin/env"]);
    // A word before the plan, because the test helper empties what is around bubblewrap.
    let planted = ["--setenv", "MARKER", "planted"].map(OsString::from);
    let words = [&planted[..], plan.bwrap_args()].concat();
    let inside = text(start_words(Some(&plan), &words));
    assert!(inside.contains("LC_ALL=C\n"), "{inside}");
    assert!(!inside.contains("MARKER"), "{inside}");
    // The control: without `--clearenv`, the same variable arrives.
    let kept = text(start_words(Some(&plan), &without(&words, &["--clearenv"])));
    assert!(kept.contains("MARKER=planted\n"), "{kept}");
}

/// Starts a program as the child of a shell, waits for its word `ready` and then kills the
/// shell. Says whether something still holds the output of the program 5 seconds later.
const KILL_THE_PARENT: &str = r#"
import os, select, signal, subprocess, sys
parent = subprocess.Popen(["/bin/sh", "-c", '"$@"; true', "sh", *sys.argv[1:]], close_fds=False,
                          stdout=subprocess.PIPE, start_new_session=True)
assert parent.stdout.readline() == b"ready\n"
parent.kill()
parent.wait()
ended = select.select([parent.stdout], [], [], 5)[0] and not os.read(parent.stdout.fileno(), 1)
print("ended" if ended else "still runs")
if not ended:
    os.killpg(parent.pid, signal.SIGKILL)
"#;

#[test]
fn the_yard_ends_when_the_process_that_started_it_dies() {
    if !can_start() {
        return;
    }
    let after_the_kill = |argv: &[OsString], files: &[BorrowedFd<'_>]| {
        let python = ["/usr/bin/python3", "-I", "-c", KILL_THE_PARENT].map(OsString::from);
        text(limits().start(&[&python[..], argv].concat(), files).wait())
    };
    let wait = ["/bin/sh", "-c", "echo ready; exec sleep 30"];
    let outside = wait.map(OsString::from);
    assert_eq!(after_the_kill(&outside, &[]), "still runs\n", "the control");

    let yard = Yard::new();
    let plan = yard.plan(&wait);
    let start = |words: &[OsString]| command(Some(&plan), words, &[], after_the_kill);
    assert_eq!(start(plan.bwrap_args()), "ended\n");
    // The same yard without the word lives on.
    let words = without(plan.bwrap_args(), &["--die-with-parent"]);
    assert_eq!(start(&words), "still runs\n", "the control");
}

#[test]
fn a_tool_folder_that_was_moved_during_the_start_is_refused() {
    let mut yard = Yard::new();
    let tools = yard.base.join("tools");
    fs::create_dir(&tools).unwrap();
    yard.tools.push(tools.clone());
    build_mount_plan(yard.inputs(&[]).unwrap()).expect("the control: a folder that stays");
    // The folder is open and checked, and moved before the plan is made.
    let checked = yard.inputs(&[]).unwrap();
    fs::rename(&tools, yard.base.join("moved")).unwrap();
    let e = build_mount_plan(checked).unwrap_err();
    assert_eq!(
        e.message,
        format!("The tool folder {tools:?} has been moved")
    );
}

/// Set for the second start of this test program, which sees certificates of its own.
const CERTIFICATE_CASE: &str = "SANDYARD_CERTIFICATE_CASE";
const CERTIFICATES: &str = "a certificate\n";

/// Puts the certificates of one case into the empty `/etc` of the second start.
fn plant_certificates(case: &str) {
    let place = Path::new(INSIDE_CA_BUNDLE);
    let mode = |path: &Path, mode| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };
    let file = |path: &Path, text: &str, rights| {
        fs::write(path, text).unwrap();
        mode(path, rights);
    };
    fs::create_dir_all(place.parent().unwrap()).unwrap();
    match case {
        "none" => (),
        "file" => file(place, CERTIFICATES, 0o644),
        "empty" => file(place, "", 0o644),
        "writable by others" => file(place, CERTIFICATES, 0o666),
        "folder" => {
            fs::create_dir(place).unwrap();
            file(&place.join("one"), CERTIFICATES, 0o644);
            mode(place, 0o755);
        }
        // A link to a good file, in a folder that others can or cannot change.
        "link" | "link into a loose folder" => {
            let folder = Path::new("/elsewhere");
            fs::create_dir(folder).unwrap();
            file(&folder.join("file"), CERTIFICATES, 0o644);
            mode(folder, if case == "link" { 0o755 } else { 0o777 });
            symlink(folder.join("file"), place).unwrap();
        }
        _ => panic!("unknown case {case}"),
    }
}

/// Checks the certificate file of a computer with nothing but `/usr` and the certificates of one
/// case: the test program starts itself again in such a place.
fn certificate_check(case: &str) -> String {
    let me = std::env::current_exe().unwrap();
    let folder = me.parent().unwrap().to_str().unwrap();
    // `/usr` stands below `/var`, because Ubuntu's rule lets the test helper make no
    // folder `/usr` of its own. `/etc` is a plain folder of the root and no mount, as the check
    // follows no path into another mount.
    let mut words: Vec<_> = "--die-with-parent --unshare-pid --ro-bind /usr /var/usr --proc /proc
        --dev /dev --symlink var/usr/lib /lib --symlink var/usr/lib64 /lib64
        --setenv LD_LIBRARY_PATH /var/usr/lib:/var/usr/lib/x86_64-linux-gnu:/var/usr/lib/aarch64-linux-gnu"
        .split_whitespace()
        .collect();
    words.extend([
        "--ro-bind",
        folder,
        folder,
        "--setenv",
        CERTIFICATE_CASE,
        case,
    ]);
    words.extend(["--", me.to_str().unwrap(), "--exact", "--nocapture"]);
    words.push("the_certificate_file_must_be_one_that_only_the_owner_can_change");
    let words: Vec<_> = words.into_iter().map(OsString::from).collect();
    let out = text(start_words(None, &words));
    let line = out.lines().find_map(|l| l.split_once("CHECKED ")).unwrap();
    line.1.into()
}

#[test]
fn the_certificate_file_must_be_one_that_only_the_owner_can_change() {
    if let Ok(case) = std::env::var(CERTIFICATE_CASE) {
        plant_certificates(&case);
        match detect_ca_bundle() {
            Ok(file) => println!("CHECKED {} bytes", file.size()),
            Err(e) => println!("CHECKED {}", e.message),
        }
        return;
    }
    if !can_start() {
        return;
    }
    let good = format!("{} bytes", CERTIFICATES.len());
    let others = |path: &str| format!("others can write to the folder {path:?}");
    let not_a_file = "expected a file with certificates";
    let none = "No certificates found in /etc/ssl or /etc/ca-certificates";
    assert_eq!(certificate_check("file"), good, "the control");
    assert_eq!(
        certificate_check("writable by others"),
        others(INSIDE_CA_BUNDLE)
    );
    assert_eq!(certificate_check("link"), good, "the control");
    assert_eq!(
        certificate_check("link into a loose folder"),
        others("/elsewhere")
    );
    assert_eq!(certificate_check("empty"), not_a_file);
    assert_eq!(certificate_check("folder"), not_a_file);
    assert_eq!(certificate_check("none"), none);
}

/// Sets the times of each path to what they are. It changes nothing, and it needs a writable
/// mount and the rights of the owner of the file.
const TOUCH: &str = "
import errno, os, sys
for path in sys.argv[1:]:
    old = os.stat(path)
    try: os.utime(path, ns=(old.st_atime_ns, old.st_mtime_ns)); print('done', path)
    except OSError as e: print(errno.errorcode[e.errno], path)
";

#[test]
fn etc_has_only_these_files_of_the_computer_and_each_is_mounted_read_only() {
    if !can_start() {
        return;
    }
    const FILES: [&str; 7] = [
        "alternatives",
        "group",
        "ld.so.cache",
        "nsswitch.conf",
        "passwd",
        "protocols",
        "services",
    ];
    // What a computer lacks, its yards lack too.
    let mut theirs: Vec<_> = FILES.map(|f| format!("/etc/{f}")).into();
    theirs.retain(|path| Path::new(path).exists());
    // `/etc/hosts` is made for the yard, and `/etc/ssl` holds only the certificates.
    let mut listed: Vec<_> = theirs.iter().map(|path| &path["/etc/".len()..]).collect();
    listed.extend(["hosts", "ssl"]);
    listed.sort_unstable();
    let outside = fs::read_dir("/etc").unwrap().count();
    assert!(outside > listed.len(), "the control: `/etc` has more");

    let yard = Yard::new();
    assert_eq!(yard.sh("ls -A /etc"), listed.join("\n") + "\n");

    theirs.extend(["/etc/hosts", INSIDE_CA_BUNDLE].map(str::to_owned));
    let mut attempt = vec!["/usr/bin/python3", "-I", "-c", TOUCH];
    attempt.extend(theirs.iter().map(String::as_str));
    let lines = |word| -> String { theirs.iter().map(|p| format!("{word} {p}\n")).collect() };
    assert_eq!(text(yard.start(&attempt)), lines("EROFS"));
    // The control: on the computer only the missing rights refuse it.
    let attempt: Vec<_> = attempt.into_iter().map(OsString::from).collect();
    assert_eq!(text(limits().output(&attempt)), lines("EPERM"));
}

#[test]
fn project_settings_stay_absent_and_links_are_refused() {
    let yard = Yard::new();
    let file = yard.copy.join(".sandyard.toml");
    yard.prepare().unwrap();
    assert!(!file.try_exists().unwrap());
    fs::write(&file, "local").unwrap();
    assert_eq!(
        git(
            &yard.copy,
            &["status", "--porcelain", "--", ".sandyard.toml"]
        ),
        "?? .sandyard.toml\n"
    );
    fs::remove_file(&file).unwrap();
    for kind in ["link", "folder", "pipe", "second name"] {
        match kind {
            "link" => symlink("file", &file).unwrap(),
            "folder" => fs::create_dir(&file).unwrap(),
            "pipe" => assert!(
                std::process::Command::new("/usr/bin/mkfifo")
                    .arg(&file)
                    .status()
                    .unwrap()
                    .success()
            ),
            _ => fs::hard_link(yard.copy.join("file"), &file).unwrap(),
        }
        let err = yard.prepare().err().unwrap();
        let reason = match kind {
            "link" => "is a link",
            "second name" => "has a second name (a hard link), through which it could be changed",
            _ => "is not an ordinary file",
        };
        assert!(err.message.ends_with(reason), "{err:?}");
        assert_eq!(
            err.hint.as_deref(),
            Some("Inspect it from outside the yard, then delete it. The yard starts without it.")
        );
        if kind == "folder" {
            fs::remove_dir(&file).unwrap();
        } else {
            fs::remove_file(&file).unwrap();
        }
        yard.prepare().unwrap();
        assert!(!file.try_exists().unwrap());
    }
}

#[test]
fn project_settings_need_a_read_only_mount_when_the_record_is_missing() {
    let yard = Yard::new();
    fs::write(yard.copy.join(".sandyard.toml"), "original").unwrap();
    yard.plan(&[]);
    for remove in [true, false] {
        let mut inputs = yard.inputs(&[]).unwrap();
        let mounts = &mut inputs.protected_mounts;
        let index = mounts
            .iter()
            .position(|m| m.target.ends_with(".sandyard.toml"))
            .unwrap();
        if remove {
            mounts.remove(index);
        } else {
            mounts[index].access = MountAccess::ReadWrite;
        }
        let err = build_mount_plan(inputs).unwrap_err();
        assert_eq!(err.kind, RefusalKind::ProtectedPathOverlap);
        assert!(
            err.message.ends_with(".sandyard.toml\" is not protected"),
            "{err:?}"
        );
    }
}

#[test]
fn committed_project_settings_are_read_only() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    let file = yard.copy.join(".sandyard.toml");
    fs::write(&file, "original").unwrap();
    git(&yard.copy, &["add", ".sandyard.toml"]);
    git(&yard.copy, &["commit", "-qm", "settings"]);
    let probe = r#"
import os, pathlib
p = pathlib.Path('.sandyard.toml')
assert p.read_text() == 'original'
for attempt in [lambda: p.write_text('changed'), p.unlink, lambda: os.replace('file', p)]:
    try:
        attempt()
        print('ok')
    except OSError as e:
        print(e.errno)
"#;
    let args = ["/usr/bin/python3", "-I", "-c", probe];
    assert_eq!(
        text(yard.start(&args)),
        format!("{}\n{}\n{}\n", libc::EROFS, libc::EBUSY, libc::EBUSY)
    );
    assert_eq!(fs::read_to_string(&file).unwrap(), "original");
    let outside = std::process::Command::new(args[0])
        .args(&args[1..])
        .current_dir(&yard.copy)
        .output()
        .unwrap();
    assert!(outside.status.success());
    assert_eq!(outside.stdout, b"ok\nok\nok\n");
}
