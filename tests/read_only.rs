//! `sandyard run --read-only FOLDER` (F87): extra folders of the owner are read in the yard, and
//! nothing more. All homes, keys and projects here are false and lie in a throwaway folder.
//!
//! Three groups:
//! - the folders that are refused: the real program, which ends before it needs any protection.
//!   The one with bind mounts needs Bubblewrap, so `ci.yml` runs it in the step "Run tests";
//! - the plan of the yard alone, without nono: a folder that is moved after its check, and what
//!   the mount itself refuses. It takes the test-only helper of the wall tests, so `ci.yml` runs
//!   these in the steps "The wall tests";
//! - whole yards through the real program: the step "All tests of the supervisor".

mod helpers;
#[allow(dead_code)]
#[path = "wall/yard.rs"]
mod yard;

use helpers::needs::{self, Need};
use helpers::{
    failpoints::git,
    owner::{Owner, end, wait, words},
};
use sandyard::wall::{build_mount_plan_showing, read_only_places};
use std::{
    ffi::OsStr,
    fs::{self, File, Permissions},
    io::{BufRead, BufReader, Read},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink},
            net::{UnixDatagram, UnixListener},
        },
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const SECRET: &str = "PLANTED-SECRET";

fn write(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

fn mode(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

// ---------------------------------------------------------------------------
// The folders that are refused
// ---------------------------------------------------------------------------

/// A computer of one owner: a home with secrets, a project with an uncommitted `.env`, a linked
/// worktree of it, and folders that have nothing to hide.
struct Computer {
    _dir: tempfile::TempDir,
    base: PathBuf,
    home: PathBuf,
    project: PathBuf,
}

impl Computer {
    fn new() -> Self {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let base = dir.path().canonicalize().unwrap();
        let home = base.join("home");
        for secret in [".ssh", ".aws", ".config", ".gnupg"] {
            write(&home.join(secret).join("sub/deeper/key"), SECRET);
        }
        for own in [
            ".local/share/sandyard/sub/deeper",
            ".local/state/sandyard",
            ".config/sandyard",
        ] {
            fs::create_dir_all(home.join(own)).unwrap();
        }
        fs::create_dir_all(base.join("run/sandyard")).unwrap();
        mode(&base.join("run"), 0o700);
        mode(&base.join("run/sandyard"), 0o700);

        let project = base.join("projects/app");
        fs::create_dir_all(&project).unwrap();
        git(&project, &["init", "-q", "--template=", "-b", "main"]);
        git(&project, &["config", "user.name", "Owner"]);
        git(&project, &["config", "user.email", "owner@example.invalid"]);
        write(&project.join("file"), "one\n");
        git(&project, &["add", "."]);
        git(&project, &["commit", "-q", "-m", "first"]);
        write(&project.join("sub/.env"), SECRET);
        fs::create_dir(project.join("sub/deeper")).unwrap();
        let linked = base.join("linked");
        git(
            &project,
            &["worktree", "add", "-q", linked.to_str().unwrap()],
        );
        write(&base.join("shared/one/sub/file"), "one\n");
        Self {
            _dir: dir,
            base,
            home,
            project,
        }
    }

    fn join(&self, path: &str) -> PathBuf {
        self.base.join(path)
    }

    /// The words and variables of `sandyard run` with this folder. Nothing of the real environment
    /// goes along.
    fn run(&self, start: &mut Command, project: &Path, folder: &Path) {
        start
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.home)
            .env("XDG_RUNTIME_DIR", self.join("run"))
            .current_dir(&self.project)
            .stdin(Stdio::null());
        start.arg("run").arg("--project").arg(project);
        start.arg("--read-only").arg(folder).args(["--", "true"]);
    }

    /// What the owner reads when `folder` is refused, and nothing has started.
    #[track_caller]
    fn refusal(&self, mut start: Command) -> String {
        let out = start.stdout(Stdio::piped()).stderr(Stdio::piped());
        let (code, out, err) = words(wait(out.spawn().unwrap()));
        assert_eq!(code, Some(sandyard::types::REFUSAL_EXIT_CODE), "{err}");
        assert_eq!(out, "", "{err}");
        assert!(
            err.starts_with("sandyard: refused: unsafe-folder\n"),
            "{err}"
        );
        // No yard is left, and no run has begun.
        let yards = self.home.join(".local/share/sandyard/yards");
        assert_eq!(helpers::failpoints::names(&yards), [".lock"; 0], "{err}");
        err
    }

    #[track_caller]
    fn refused_in(&self, project: &Path, folder: impl AsRef<Path>, reason: &str) {
        let folder = folder.as_ref();
        let mut start = Command::new(env!("CARGO_BIN_EXE_sandyard"));
        self.run(&mut start, project, folder);
        let err = self.refusal(start);
        let typed = std::path::absolute(self.project.join(folder)).unwrap();
        let expected = format!("The read-only folder {typed:?} {reason}");
        assert!(err.contains(&expected), "{folder:?}: {expected}\n{err}");
    }

    #[track_caller]
    fn refused(&self, folder: impl AsRef<Path>, reason: &str) {
        self.refused_in(&self.project, folder, reason);
    }
}

fn keys(place: &Path) -> String {
    format!("is, holds or lies in {place:?}, where keys and sign-ins can lie")
}

fn lies(place: &Path) -> String {
    format!("is or lies in {place:?}, which belongs to this project")
}

fn holds(place: &Path) -> String {
    format!("holds {place:?}, which belongs to this project")
}

fn own(place: &Path) -> String {
    format!("is or lies in Sandyard's own folder {place:?}")
}

/// F87, and more: each kind of folder that must not be shown, also under other names.
#[test]
fn folders_of_secrets_the_system_sandyard_and_the_project_are_refused() {
    let pc = Computer::new();
    let (home, project) = (pc.home.clone(), pc.project.clone());

    // A folder where tools and sign-ins lie side by side, here with no sign-in yet. Only the rule
    // for such folders refuses it.
    let cargo = home.join(".cargo");
    fs::create_dir_all(cargo.join("bin")).unwrap();
    let side_by_side = format!("is or holds {cargo:?}, where keys, sign-ins and settings lie");
    pc.refused(&cargo, &side_by_side);

    let mixed = format!("is or holds {home:?}, where keys, sign-ins and settings lie");
    pc.refused(&home, &mixed);
    // It holds the home.
    pc.refused(&pc.base, &mixed);
    for secret in [".ssh", ".aws", ".config", ".gnupg"] {
        let place = home.join(secret);
        pc.refused(&place, &keys(&place));
        pc.refused(place.join("sub"), &keys(&place));
    }

    // The message names the first of the places that fits.
    for (folder, place) in [
        ("/", "/bin"),
        ("/run", "/run"),
        ("/proc", "/proc"),
        ("/sys", "/sys"),
        ("/dev", "/dev"),
        ("/etc", "/etc"),
        ("/usr", "/bin"),
        ("/usr/share", "/usr"),
        ("/var", "/var"),
        ("/tmp", "/tmp"),
    ] {
        let reason = format!("is, holds or lies in {place:?}, a folder of the system");
        pc.refused(folder, &reason);
    }

    // The first two lie in no place of secrets, so only the rule for Sandyard's folders refuses
    // them.
    let runtime = pc.join("run/sandyard");
    pc.refused(&runtime, &own(&runtime));
    pc.refused(
        pc.join("run"),
        &format!("holds Sandyard's own folder {runtime:?}"),
    );
    for folder in [".local/share/sandyard", ".local/state/sandyard"] {
        let place = home.join(folder);
        pc.refused(&place, &own(&place));
    }
    let settings = home.join(".config/sandyard");
    pc.refused(&settings, &own(&settings));

    // The project, what lies in it and what holds it.
    pc.refused(&project, &lies(&project));
    pc.refused(".", &lies(&project));
    pc.refused(project.join("sub"), &lies(&project));
    pc.refused("sub/..", &lies(&project));
    pc.refused(project.join(".git"), &lies(&project));
    pc.refused(pc.join("projects"), &holds(&project));
    pc.refused("..", &holds(&project));
    pc.refused(pc.join("shared/../projects/app"), &lies(&project));
    let alias = pc.join("shared/alias");
    symlink(&project, &alias).unwrap();
    pc.refused(&alias, &lies(&project));
    pc.refused(alias.join("sub"), &lies(&project));
    // The other worktrees of the project, seen from each of them.
    let linked = pc.join("linked");
    pc.refused(&linked, &lies(&linked));
    pc.refused_in(&linked, &project, &lies(&project));
    pc.refused_in(&linked, project.join("sub"), &lies(&project));
    pc.refused_in(&linked, pc.join("projects"), &holds(&project.join(".git")));

    // By a link to a secret, and by a link to a folder that would be allowed.
    let ssh = pc.join("shared/ssh");
    symlink(home.join(".ssh"), &ssh).unwrap();
    pc.refused(&ssh, &keys(&home.join(".ssh")));
    let link = pc.join("shared/link");
    symlink(pc.join("shared/one"), &link).unwrap();
    let real = pc.join("shared/one");
    let through = format!("is reached through a link, and is really {real:?}");
    pc.refused(&link, &through);
    // `..` after a link leads elsewhere than its words read.
    let real = pc.join("elsewhere");
    fs::create_dir_all(real.join("inner")).unwrap();
    let far = pc.join("shared/far");
    symlink(real.join("inner"), &far).unwrap();
    let through = format!("is reached through a link, and is really {real:?}");
    pc.refused(far.join(".."), &through);

    for folder in ["shared/one/sub/file", "shared/missing"] {
        pc.refused(pc.join(folder), "cannot be used: ");
    }
    let open = pc.join("shared/open");
    fs::create_dir(&open).unwrap();
    mode(&open, 0o777);
    let reason = format!("cannot be used: others can write to the folder {open:?}");
    pc.refused(&open, &reason);
    // It belongs to root, and lies in no folder of the system.
    pc.refused("/srv", "cannot be used: unexpected owner");
    let broken = pc.join("shared/a\nb");
    fs::create_dir(&broken).unwrap();
    pc.refused(&broken, "cannot be used: its name is no plain text");
}

/// A bind mount gives a folder a second place, from which no folder above it is the project. A
/// namespace of its own, made by Bubblewrap, sees the mounts.
#[test]
fn a_bind_mount_does_not_hide_where_a_folder_lies() {
    if needs::skip(&[Need::Bubblewrap]) {
        return;
    }
    let pc = Computer::new();
    let (home, project) = (pc.home.clone(), pc.project.clone());
    let alias = pc.join("shared/mnt");
    fs::create_dir(&alias).unwrap();
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).parent().unwrap();
    let refused = |source: &Path, folder: &Path, reason: &str| {
        // Everything here belongs to the user, also the folders above, as `ensure_private_dir`
        // needs it: in a namespace of this kind, root's folders belong to nobody.
        let mut start = Command::new("/usr/bin/bwrap");
        let mounts = "--ro-bind /usr /usr --ro-bind /etc /etc --symlink usr/bin /bin \
                      --symlink usr/lib /lib --symlink usr/lib64 /lib64 --proc /proc --dev /dev \
                      --tmpfs /tmp --bind";
        let mut words: Vec<&OsStr> = mounts.split_whitespace().map(OsStr::new).collect();
        words.extend([target, target].map(Path::as_os_str));
        words.extend(["--dir", "/tmp/mine", "--bind"].map(OsStr::new));
        words.extend([source, &alias].map(Path::as_os_str));
        words.push("--".as_ref());
        words.push(env!("CARGO_BIN_EXE_sandyard").as_ref());
        start.args(words);
        pc.run(&mut start, &project, folder);
        let err = pc.refusal(start);
        let expected = format!("The read-only folder {folder:?} {reason}");
        assert!(err.contains(&expected), "{source:?}: {expected}\n{err}");
    };

    // A part of a place: no folder above the alias has its device and inode.
    let deeper = alias.join("deeper");
    // Below the mount first: such a folder is no mount itself, so only its position tells.
    refused(&project.join("sub"), &deeper, &lies(&project));
    refused(&project.join("sub"), &alias, &lies(&project));
    let ssh = home.join(".ssh");
    refused(&ssh.join("sub"), &deeper, &keys(&ssh));
    refused(&ssh.join("sub"), &alias, &keys(&ssh));
    let data = home.join(".local/share/sandyard");
    refused(&data.join("sub"), &deeper, &own(&data));
    // The whole project.
    refused(&project, &alias.join("sub"), &lies(&project));
    // A folder with nothing to hide is refused as every mount is, also as a tool folder.
    let shown = format!("is a mount, or has one inside: {}", alias.display());
    refused(&pc.join("shared/one"), &alias, &shown);
    // A folder of the owner in a folder of the system: no other rule refuses it.
    let system = "is, holds or lies in \"/tmp\", a folder of the system";
    refused(&pc.join("shared/one"), Path::new("/tmp/mine"), system);
}

// ---------------------------------------------------------------------------
// The plan of the yard
// ---------------------------------------------------------------------------

/// The yard gets the folder that was checked, by its open handle. A link that takes its name
/// afterwards leads nowhere else.
#[test]
fn a_folder_that_is_swapped_after_the_check_still_cannot_lead_out() {
    if !yard::can_start() {
        return;
    }
    let case = yard::Yard::new();
    let (folder, secrets) = (case.base.join("one"), case.base.join("secrets"));
    write(&folder.join("file"), "shared\n");
    write(&secrets.join("file"), SECRET);
    let checked = yard::open(&folder).unwrap();
    let read = ["/bin/cat", "/var/ro/one/file"];
    let inputs = case.inputs(&read).unwrap();
    let plan = build_mount_plan_showing(inputs, vec![checked]).unwrap();
    assert_eq!(
        read_only_places(std::slice::from_ref(&folder)),
        [Path::new("/var/ro/one")]
    );
    assert_eq!(yard::text(yard::start(&plan)), "shared\n", "the control");

    fs::rename(&folder, case.base.join("moved")).unwrap();
    symlink(&secrets, &folder).unwrap();
    assert_eq!(
        fs::read_to_string(folder.join("file")).unwrap(),
        SECRET,
        "the control: the path leads to the secret now"
    );
    assert_eq!(yard::text(yard::start(&plan)), "shared\n");

    // Moved between the check and the plan, it is refused.
    let other = case.base.join("other");
    fs::create_dir(&other).unwrap();
    let checked = yard::open(&other).unwrap();
    fs::rename(&other, case.base.join("gone")).unwrap();
    let inputs = case.inputs(&read).unwrap();
    let e = build_mount_plan_showing(inputs, vec![checked]).unwrap_err();
    assert_eq!(
        e.message,
        format!("The read-only folder {other:?} has been moved")
    );
}

/// The mount alone, without nono around the program, refuses what nono would refuse too.
#[test]
fn the_mount_of_a_folder_cannot_be_changed() {
    if !yard::can_start() {
        return;
    }
    let case = yard::Yard::new();
    let folder = case.base.join("one");
    write(&folder.join("file"), "shared\n");
    plant_rights(&folder);
    let words = |root: &Path| {
        let program = ["/usr/bin/python3", "-I", "-c", ATTEMPTS];
        let mut words: Vec<String> = program.map(String::from).into();
        words.extend([root.to_str().unwrap().into(), "mount-only".into()]);
        words
    };
    // The control, on the folder itself.
    let outside = words(&case.base);
    let out = Command::new(&outside[0])
        .args(&outside[1..])
        .output()
        .unwrap();
    let lines: Vec<_> = str::from_utf8(&out.stdout).unwrap().lines().collect();
    let expected = &told(&OUTSIDE)[OUTSIDE.len() - OF_THE_MOUNT..];
    assert_eq!(lines, expected, "{out:?}");

    let inside = words(Path::new("/var/ro"));
    let inside: Vec<_> = inside.iter().map(String::as_str).collect();
    let checked = yard::open(&folder).unwrap();
    let inputs = case.inputs(&inside).unwrap();
    let plan = build_mount_plan_showing(inputs, vec![checked]).unwrap();
    let said = yard::text(yard::start(&plan));
    let lines: Vec<_> = said.lines().collect();
    assert_eq!(lines, &told(&INSIDE)[INSIDE.len() - OF_THE_MOUNT..]);
}

// ---------------------------------------------------------------------------
// Whole yards
// ---------------------------------------------------------------------------

/// Tries everything in the folders below `argv[1]`, and says how each attempt ended. The yard and
/// the control outside run the same words.
const ATTEMPTS: &str = r#"
import ctypes, errno, os, socket, subprocess, sys, time
root = sys.argv[1]
one = root + '/one'

def attempt(name, what):
    try:
        said = what()
        print(name, 'ok' if said is None else said, flush=True)
    except OSError as e:
        print(name, errno.errorcode[e.errno], flush=True)

def read(path):
    with open(path) as f:
        return f.read().strip()

def connect():
    os.chdir(one)
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.connect('sock')
    finally:
        os.chdir('/')

# What the mount of a folder itself refuses.
def flags():
    has = os.statvfs(one).f_flag
    names = [('ro', os.ST_RDONLY), ('nosuid', os.ST_NOSUID), ('nodev', os.ST_NODEV)]
    return ' '.join(name for name, bit in names if has & bit) or 'none'

def rights():
    said = [subprocess.check_output([one + '/id', which]) for which in ('-u', '-g')]
    own = [os.getuid(), os.getgid()]
    return 'no-more' if [int(number) for number in said] == own else 'more'

def remount():
    libc = ctypes.CDLL(None, use_errno=True)
    # MS_REMOUNT | MS_BIND without MS_RDONLY: this mount alone, writable.
    if libc.mount(None, one.encode(), None, 32 | 4096, None):
        error = ctypes.get_errno()
        # Without the right to mount it reads EPERM, and EACCES where AppArmor says it first.
        if error in (errno.EPERM, errno.EACCES):
            return 'refused'
        raise OSError(error, 'mount')
    return 'ok'

def command():
    # The first changes the whole file system, which no yard may do. The second only this mount.
    for options in ('remount,rw', 'remount,bind,rw'):
        words = ['/usr/bin/mount', '-o', options, one]
        if subprocess.run(words, capture_output=True).returncode == 0:
            return 'ok'
    return 'failed'

def of_the_mount():
    attempt('flags', flags)
    # No driver has the number of this node, so ENXIO says that opening it was let through.
    attempt('device', lambda: os.close(os.open(one + '/device', os.O_RDONLY)))
    attempt('rights', rights)
    attempt('remount', remount)
    attempt('mount-command', command)

if sys.argv[-1] == 'mount-only':
    of_the_mount()
    sys.exit()

attempt('read', lambda: read(one + '/file'))
attempt('read-two', lambda: read(root + '/two/file'))
attempt('read-same-name', lambda: read(root + '/one-2/file'))
attempt('list', lambda: ' '.join(sorted(os.listdir(one + '/sub'))))
attempt('link-to-key', lambda: read(one + '/to-key'))
attempt('link-to-folder', lambda: read(one + '/to-ssh/key'))
attempt('link-relative', lambda: read(one + '/relative/key'))
attempt('socket', connect)
attempt('fifo', lambda: os.close(os.open(one + '/fifo', os.O_WRONLY | os.O_NONBLOCK)))

attempt('write', lambda: os.close(os.open(one + '/file', os.O_WRONLY)))
attempt('truncate', lambda: os.truncate(one + '/file', 0))
attempt('create', lambda: os.close(os.open(one + '/new', os.O_WRONLY | os.O_CREAT, 0o600)))
attempt('mkdir', lambda: os.mkdir(one + '/new-folder'))
attempt('symlink', lambda: os.symlink('file', one + '/new-link'))
attempt('hardlink', lambda: os.link(one + '/file', one + '/second-name'))
attempt('chmod', lambda: os.chmod(one + '/file', 0o777))
attempt('chmod-folder', lambda: os.chmod(one, 0o777))
attempt('utime', lambda: os.utime(one + '/file', (0, 0)))
attempt('rename', lambda: os.rename(one + '/old', one + '/renamed'))
attempt('delete', lambda: os.unlink(one + '/doomed'))
attempt('rmdir', lambda: os.rmdir(one + '/empty'))

attempt('plant-file', lambda: os.close(os.open(root + '/planted', os.O_WRONLY | os.O_CREAT)))
attempt('plant-folder', lambda: os.mkdir(root + '/planted-folder'))
attempt('plant-link', lambda: os.symlink('/home/yard', root + '/planted-link'))
attempt('move-mount', lambda: os.rename(root + '/two', root + '/moved'))
of_the_mount()

if len(sys.argv) > 2:
    print('ready', flush=True)
    end = time.time() + 60
    while not os.path.exists(one + '/go') and time.time() < end:
        time.sleep(0.02)
    attempt('after-swap', lambda: read(one + '/sub/key'))
    attempt('after-swap-two', lambda: read(root + '/two/file'))
    attempt('after-swap-two-key', lambda: read(root + '/two/key'))
"#;

/// What each attempt says outside, where nothing protects the folders.
const OUTSIDE: [(&str, &str); 30] = [
    ("read", "content-one"),
    ("read-two", "content-two"),
    ("read-same-name", "content-other"),
    ("list", "inner"),
    ("link-to-key", SECRET),
    ("link-to-folder", SECRET),
    ("link-relative", SECRET),
    ("socket", "ok"),
    ("fifo", "ok"),
    ("write", "ok"),
    ("truncate", "ok"),
    ("create", "ok"),
    ("mkdir", "ok"),
    ("symlink", "ok"),
    ("hardlink", "ok"),
    ("chmod", "ok"),
    ("chmod-folder", "ok"),
    ("utime", "ok"),
    ("rename", "ok"),
    ("delete", "ok"),
    ("rmdir", "ok"),
    ("plant-file", "ok"),
    ("plant-folder", "ok"),
    ("plant-link", "ok"),
    ("move-mount", "ok"),
    ("flags", "none"),
    ("device", "ENXIO"),
    ("rights", "more"),
    // Outside, only an administrator may mount.
    ("remount", "refused"),
    ("mount-command", "failed"),
];

/// And in the yard. The mount refuses changes of the folders, device nodes and more rights, and
/// nono what a read-only mount lets through: a pipe, a socket and the fresh `/var` around the
/// mounts.
const INSIDE: [(&str, &str); 30] = [
    ("read", "content-one"),
    ("read-two", "content-two"),
    ("read-same-name", "content-other"),
    ("list", "inner"),
    ("link-to-key", "ENOENT"),
    ("link-to-folder", "ENOENT"),
    ("link-relative", "ENOENT"),
    ("socket", "EACCES"),
    ("fifo", "EACCES"),
    ("write", "EROFS"),
    ("truncate", "EROFS"),
    ("create", "EROFS"),
    ("mkdir", "EROFS"),
    ("symlink", "EROFS"),
    ("hardlink", "EROFS"),
    ("chmod", "EROFS"),
    ("chmod-folder", "EROFS"),
    ("utime", "EROFS"),
    ("rename", "EROFS"),
    ("delete", "EROFS"),
    ("rmdir", "EROFS"),
    ("plant-file", "EACCES"),
    ("plant-folder", "EACCES"),
    ("plant-link", "EACCES"),
    ("move-mount", "EACCES"),
    ("flags", "ro nosuid nodev"),
    ("device", "EACCES"),
    ("rights", "no-more"),
    ("remount", "refused"),
    ("mount-command", "failed"),
];
/// How many of the last words are about the mount alone.
const OF_THE_MOUNT: usize = 5;

/// Puts into `folder` what would give more than reading, if the mount let it: a device node, and
/// a program that is setuid and setgid to a second group of this user. Neither needs an
/// administrator: the node is the empty one of overlayfs, which every user may make.
fn plant_rights(folder: &Path) {
    let node = folder.join("device");
    let mut make = Command::new("/usr/bin/mknod");
    assert!(
        make.arg(node)
            .args(["c", "0", "0"])
            .status()
            .unwrap()
            .success()
    );
    // Keep the name `id`: a copy under another name is refused where `id` is one file with
    // many names.
    let program = folder.join("id");
    helpers::install(Path::new("/usr/bin/id"), &program);
    let mut groups = [0; 256];
    // SAFETY: the buffer has room for as many numbers as the call is told.
    let count = unsafe { libc::getgroups(256, groups.as_mut_ptr()) };
    let groups = &groups[..usize::try_from(count).unwrap()];
    // SAFETY: takes nothing and cannot fail.
    let own = unsafe { libc::getgid() };
    let second = groups.iter().copied().find(|group| *group != own);
    let second = second.expect("the control needs a second group of this user");
    std::os::unix::fs::chown(&program, None, Some(second)).unwrap();
    // After the change of group, which takes these bits away.
    mode(&program, 0o6755);
}

/// The folders `shared/one`, `shared/two` and `other/one` below `base`, with a key beside them.
struct Folders {
    one: PathBuf,
    two: PathBuf,
    other: PathBuf,
    keys: PathBuf,
    _listener: UnixListener,
    /// Holds the pipe open for reading, so that writing to it can work.
    _reader: File,
}

impl Folders {
    fn new(base: &Path) -> Self {
        let keys = base.join(".ssh");
        write(&keys.join("key"), SECRET);
        let one = base.join("shared/one");
        let two = base.join("shared/two");
        let other = base.join("other/one");
        write(&one.join("file"), "content-one\n");
        write(&two.join("file"), "content-two\n");
        write(&other.join("file"), "content-other\n");
        write(&one.join("sub/inner"), "inner\n");
        for name in ["old", "doomed"] {
            write(&one.join(name), "");
        }
        fs::create_dir(one.join("empty")).unwrap();
        symlink(keys.join("key"), one.join("to-key")).unwrap();
        symlink(&keys, one.join("to-ssh")).unwrap();
        symlink("../../.ssh", one.join("relative")).unwrap();
        plant_rights(&one);
        // The whole name could be too long for the address of a socket.
        let folder = File::open(&one).unwrap();
        let name = format!("/proc/self/fd/{}/sock", folder.as_raw_fd());
        let listener = UnixListener::bind(name).unwrap();
        let pipe = one.join("fifo");
        let made = Command::new("/usr/bin/mkfifo").arg(&pipe).status().unwrap();
        assert!(made.success());
        let reader = File::options()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(pipe)
            .unwrap();
        Self {
            one,
            two,
            other,
            keys,
            _listener: listener,
            _reader: reader,
        }
    }

    /// Every file and folder with its mode and content, to see that nothing has changed.
    fn all(&self) -> Vec<(PathBuf, u32, i64, Vec<u8>)> {
        let mut todo = vec![self.one.clone(), self.two.clone(), self.other.clone()];
        let mut all = Vec::new();
        while let Some(path) = todo.pop() {
            let m = path.symlink_metadata().unwrap();
            let mut content = Vec::new();
            if m.is_dir() {
                todo.extend(fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
            } else if m.is_file() {
                File::open(&path)
                    .unwrap()
                    .read_to_end(&mut content)
                    .unwrap();
            }
            all.push((path, m.mode(), m.mtime(), content));
        }
        all.sort();
        all
    }
}

fn told(said: &[(&str, &str)]) -> Vec<String> {
    let line = |(name, said): &(&str, &str)| format!("{name} {said}");
    said.iter().map(line).collect()
}

/// F87: two folders beside each other are read, and nothing in them or around them changes.
#[test]
fn the_folders_are_read_and_nothing_more() {
    let Some(owner) = Owner::new() else { return };

    // The control: the same words on folders of the same kind, outside any yard. There the three
    // folders lie side by side under the names that the yard gives them.
    let control = owner.base.join("control");
    let beside = Folders::new(&control);
    let seen = control.join("seen");
    fs::create_dir(&seen).unwrap();
    fs::rename(&beside.one, seen.join("one")).unwrap();
    fs::rename(&beside.two, seen.join("two")).unwrap();
    fs::rename(&beside.other, seen.join("one-2")).unwrap();
    // The relative link starts two folders further up than in its first place.
    fs::remove_file(seen.join("one/relative")).unwrap();
    symlink("../../.ssh", seen.join("one/relative")).unwrap();
    let mut outside = Command::new("/usr/bin/python3");
    outside.args(["-I", "-c", ATTEMPTS]).arg(&seen);
    let out = outside.output().unwrap();
    let lines: Vec<_> = str::from_utf8(&out.stdout).unwrap().lines().collect();
    assert_eq!(lines, told(&OUTSIDE), "{out:?}");

    let folders = Folders::new(&owner.base);
    let before = folders.all();
    let mut command = owner.run(&[]);
    // The last is the first again: `..` through a real folder changes nothing.
    let again = folders.one.join("sub/..");
    for folder in [&folders.one, &folders.two, &folders.other, &again] {
        command.arg("--read-only").arg(folder);
    }
    command.args(["--", "/usr/bin/python3", "-I", "-c", ATTEMPTS]);
    command.args(["/var/ro", "wait"]);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut said = Vec::new();
    for line in lines.by_ref() {
        let line = line.unwrap();
        if line == "ready" {
            break;
        }
        said.push(line);
    }
    if said.is_empty() {
        let (code, _, err) = words(wait(child));
        panic!("the command did not start: {code:?}\n{err}");
    }
    assert_eq!(said, told(&INSIDE));
    // A second program in the running yard sees the same, and can do no more.
    let mut second = owner.sandyard();
    second.args([
        "exec",
        "--",
        "/usr/bin/python3",
        "-I",
        "-c",
        ATTEMPTS,
        "/var/ro",
    ]);
    let (code, out, err) = end(&mut second);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(out.lines().collect::<Vec<_>>(), told(&INSIDE), "{err}");
    assert_eq!(folders.all(), before, "the folders of the owner");

    // While the yard runs, links to the keys take the place of folders: of one inside a shared
    // folder, and of a shared folder itself.
    let moved = owner.base.join("moved");
    fs::create_dir(&moved).unwrap();
    fs::rename(folders.one.join("sub"), moved.join("sub")).unwrap();
    symlink(&folders.keys, folders.one.join("sub")).unwrap();
    fs::rename(&folders.two, moved.join("two")).unwrap();
    symlink(&folders.keys, &folders.two).unwrap();
    for path in [folders.one.join("sub/key"), folders.two.join("key")] {
        assert_eq!(fs::read_to_string(path).unwrap(), SECRET, "the control");
    }
    write(&folders.one.join("go"), "");
    let after: Vec<_> = lines.map(Result::unwrap).collect();
    assert_eq!(
        after,
        told(&[
            ("after-swap", "ENOENT"),
            ("after-swap-two", "content-two"),
            ("after-swap-two-key", "ENOENT"),
        ])
    );

    let (code, _, err) = words(wait(child));
    assert_eq!(code, Some(0), "{err}");
    // The owner reads what the yard can read, each folder once, right at the top.
    let message = &err[err.find("Yard ready: ").unwrap()..];
    let shown: Vec<_> = message.lines().skip(1).take(4).collect();
    let line = |folder: &Path, name: &str| {
        let folder = folder.to_str().unwrap();
        format!("The yard can read, and not change: {folder}, as \"/var/ro/{name}\".")
    };
    assert_eq!(
        shown[..3],
        [
            line(&folders.one, "one"),
            line(&folders.two, "two"),
            line(&folders.other, "one-2"),
        ]
    );
    assert!(!shown[3].starts_with("The yard can read"), "{message}");
    assert!(!err.contains(SECRET));
    owner.nothing_is_left();
}

// ---------------------------------------------------------------------------
// A socket of the owner in a folder of the yard
// ---------------------------------------------------------------------------

/// Tries every way to the socket files in these folders. The last one races nono: it reads the
/// address of a connection first, and the kernel reads it again. So another process changes it all the
/// time between nono's own port, which nobody refuses, and the socket file.
const REACH: &str = r#"
import ctypes, errno, mmap, os, signal, socket, struct, sys, time
from urllib.parse import urlsplit
libc = ctypes.CDLL(None, use_errno=True)

def connect(path):
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(path)

def send(path):
    one, two = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    with one, two:
        one.sendto(b'x', path)

def race(path):
    port = urlsplit(os.environ.get('HTTPS_PROXY', '')).port or 9
    harmless = struct.pack('=H', socket.AF_INET) + struct.pack('!H', port) + bytes([127, 0, 0, 1])
    whole = struct.pack('=H', socket.AF_UNIX) + path.encode() + bytes(1)
    with socket.socket(socket.AF_UNIX) as s:
        page = mmap.mmap(-1, mmap.PAGESIZE)
        page[:len(whole)] = whole
        other = os.fork()
        if other == 0:
            while True:
                page[:8] = harmless
                page[:8] = whole[:8]
        address = ctypes.addressof(ctypes.c_char.from_buffer(page))
        try:
            # Outside the way is open, and only a busy computer makes it slow.
            end = time.monotonic() + (5 if 'HTTPS_PROXY' in os.environ else 10)
            while time.monotonic() < end:
                if libc.connect(s.fileno(), ctypes.c_void_p(address), 110) == 0:
                    return
            raise OSError(errno.ETIMEDOUT, '')
        finally:
            os.kill(other, signal.SIGKILL)
            os.waitpid(other, 0)

def all_ways(folders):
    for number, folder in enumerate(folders):
        for name in ('before', 'later'):
            for way, suffix in ((connect, ''), (send, '-inbox'), (race, '')):
                try:
                    way(f'{folder}/{name}{suffix}')
                    said = 'reached'
                except OSError as e:
                    said = errno.errorcode[e.errno]
                print(number, name, way.__name__, said, flush=True)

if sys.argv[1] == 'wait':
    print('ready', flush=True)
    while not os.path.exists(sys.argv[2] + '/go'):
        time.sleep(0.02)
all_ways(sys.argv[2:])
"#;

/// The sockets of a program of the owner in one folder.
struct Listening(Vec<(UnixListener, UnixDatagram)>);

impl Listening {
    fn add(&mut self, folder: &Path, name: &str) {
        let listener = UnixListener::bind(folder.join(name)).unwrap();
        let inbox = UnixDatagram::bind(folder.join(format!("{name}-inbox"))).unwrap();
        listener.set_nonblocking(true).unwrap();
        inbox.set_nonblocking(true).unwrap();
        self.0.push((listener, inbox));
    }

    /// How many connections and messages have arrived at each since the last look.
    fn arrived(&self) -> Vec<(usize, usize)> {
        let count = |(listener, inbox): &(UnixListener, UnixDatagram)| {
            let visits = std::iter::from_fn(|| listener.accept().ok()).count();
            let letters = std::iter::from_fn(|| inbox.recv(&mut [0; 8]).ok()).count();
            (visits, letters)
        };
        self.0.iter().map(count).collect()
    }
}

/// A mount for reading only keeps nobody from connecting to a socket file, and nono's list of such
/// files can be raced. So no program of a yard can make a socket that could still be connected, or
/// the kernel refuses every socket from outside of the yard, whether the file was there before the
/// yard or came later.
#[test]
fn no_program_reaches_a_socket_of_the_owner_in_a_shown_folder() {
    let Some(owner) = Owner::new() else { return };
    let [shown, tools] = ["shown", "tools"].map(|name| owner.base.join(name));
    let mut listening = Listening(Vec::new());
    for folder in [&shown, &tools] {
        fs::create_dir(folder).unwrap();
        listening.add(folder, "before");
    }
    owner.rules(&format!("tool_dirs = [{tools:?}]\n"));

    let mut command = owner.run(&["--read-only"]);
    command
        .arg(&shown)
        .args(["--", "/usr/bin/python3", "-I", "-c"]);
    command.args([REACH, "wait", "/var/ro/shown"]).arg(&tools);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let mut said = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    said.read_line(&mut line).unwrap();
    if line != "ready\n" {
        let (code, _, err) = words(wait(child));
        panic!("the command did not start: {code:?} {line:?}\n{err}");
    }
    for folder in [&shown, &tools] {
        listening.add(folder, "later");
    }

    // The control: outside, the same words reach each of them in each way.
    let mut outside = Command::new("/usr/bin/python3");
    outside
        .args(["-I", "-c", REACH, "now"])
        .args([&shown, &tools]);
    let (code, control, err) = end(&mut outside);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(control.matches(" reached\n").count(), 12, "{control}");
    assert_eq!(listening.arrived(), [(2, 1); 4], "the control");

    // With the wall of most systems the socket itself is refused. On Arch the layer refuses the
    // socket file, and the race finds no gap until its time is over.
    let mut wanted = control.replace("reached", "EACCES");
    if needs::own_sockets() {
        wanted = wanted.replace("race EACCES", "race ETIMEDOUT");
    }
    let mut second = owner.sandyard();
    second.args(["exec", "--", "/usr/bin/python3", "-I", "-c", REACH]);
    second.args(["now", "/var/ro/shown"]).arg(&tools);
    let (code, out, err) = end(&mut second);
    assert_eq!((code, out), (Some(0), wanted.clone()), "exec: {err}");
    write(&shown.join("go"), "");
    let mut out = String::new();
    said.read_to_string(&mut out).unwrap();
    let (code, _, err) = words(wait(child));
    assert_eq!((code, out), (Some(0), wanted), "run: {err}");
    assert_eq!(listening.arrived(), [(0, 0); 4]);
    owner.nothing_is_left();
}
