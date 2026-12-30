//! The import of the owner's commits into the copy of a yard: the process alone, and then behind
//! the real starter. No yard starts here, so all of this has the rights of the test.
mod helpers;

use helpers::git::git_command;
use helpers::terminal::{Guard, close_others, pipe, send_files, until};
use sandyard::{
    frames::{Frame, FrameLink},
    starter::*,
    types::*,
};
use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    ffi::CString,
    fs::{self, File},
    io::{Read, Write},
    os::{
        fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
        linux::net::SocketAddrExt,
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, PermissionsExt, symlink},
            net::{SocketAddr, UnixListener, UnixStream},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

const PROGRAM: &str = env!("CARGO_BIN_EXE_sandyard");
const PATIENCE: Duration = Duration::from_secs(30);
const REF: &str = "refs/sandyard/yours/main";

// The answers of the process.
const READY: u8 = b'R';
const NEW: u8 = b'n';
const SAME: u8 = b'=';
const ANCESTOR: u8 = b'a';
const OTHER: u8 = b'o';
const BUSY: u8 = b'b';
const UNSAFE: u8 = b'p';
const NO_BOUNDARY: u8 = b's';
const DAMAGED: u8 = b'x';
const FOREIGN: u8 = b'j';
const UNKNOWN: u8 = b'?';

fn git(dir: &Path, args: &[&str]) -> String {
    let out = git_command(dir).args(args).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "git {args:?}: {err}");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn commit(dir: &Path, file: &str, text: &str) -> String {
    fs::write(dir.join(file), text).unwrap();
    git(dir, &["add", file]);
    git(dir, &["commit", "-q", "-m", text.lines().next().unwrap()]);
    git(dir, &["rev-parse", "HEAD"])
}

/// A project, the copy that an agent works in, and a place for temporary files.
struct Lab {
    _dir: tempfile::TempDir,
    base: PathBuf,
    owner: PathBuf,
    copy: PathBuf,
    scratch: PathBuf,
}

impl Lab {
    fn new() -> Self {
        Self::in_dir(Path::new(env!("CARGO_TARGET_TMPDIR")), &[])
    }

    fn in_dir(parent: &Path, clone: &[&str]) -> Self {
        let dir = tempfile::tempdir_in(parent).unwrap();
        let base = dir.path().canonicalize().unwrap();
        let [owner, copy, scratch] = ["owner", "copy", "scratch"].map(|n| base.join(n));
        for folder in [&owner, &scratch] {
            fs::create_dir(folder).unwrap();
        }
        git(&owner, &["init", "-q", "--template=", "-b", "main"]);
        for (key, value) in [("user.name", "Owner"), ("user.email", "o@example.invalid")] {
            git(&owner, &["config", key, value]);
        }
        commit(&owner, "file", "one\n");
        commit(&owner, "file", "two\n");
        let mut args = vec![
            "clone",
            "-q",
            "--no-local",
            "--template=",
            "--single-branch",
        ];
        args.extend(clone);
        args.extend(["--", owner.to_str().unwrap(), copy.to_str().unwrap()]);
        git(&base, &args);
        for (key, value) in [("user.name", "Agent"), ("user.email", "a@example.invalid")] {
            git(&copy, &["config", key, value]);
        }
        Self {
            _dir: dir,
            base,
            owner,
            copy,
            scratch,
        }
    }

    /// Both repositories end at the commit that is the newest one now.
    fn shallow() -> Self {
        let lab = Self::new();
        let newest = git(&lab.owner, &["rev-parse", "HEAD"]);
        for dir in [&lab.owner, &lab.copy] {
            fs::write(dir.join(".git/shallow"), format!("{newest}\n")).unwrap();
        }
        lab
    }

    fn git_dir(&self) -> PathBuf {
        self.copy.join(".git")
    }

    fn offer(&self) -> Offer {
        let file = self.base.join("offer.bundle");
        let path = file.to_str().unwrap();
        git(
            &self.owner,
            &[
                "bundle",
                "create",
                "-q",
                "--version=2",
                path,
                "refs/heads/main",
            ],
        );
        let bundle = fs::read(&file).unwrap();
        fs::remove_file(file).unwrap();
        let shallow = fs::read_to_string(self.owner.join(".git/shallow")).unwrap_or_default();
        let request = ImportRequest {
            copy_dir: self.copy.clone(),
            scratch_root: self.scratch.clone(),
            branch: "main".into(),
            tip: git(&self.owner, &["rev-parse", "main"]),
            bundle_bytes: bundle.len() as u64,
            shallow_boundary: shallow.lines().map(str::to_owned).collect(),
        };
        Offer { request, bundle }
    }

    fn delivered(&self) -> Option<String> {
        let out = git_command(&self.copy)
            .args(["rev-parse", "-q", "--verify", REF])
            .output()
            .unwrap();
        out.status
            .success()
            .then(|| String::from_utf8(out.stdout).unwrap().trim().to_owned())
    }

    /// Everything in the copy except for what a delivery adds.
    fn work(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut files = BTreeMap::new();
        walk(&self.copy, &mut |path, m| {
            let name = path.strip_prefix(&self.copy).unwrap().to_owned();
            let delivered = [".git/objects/pack", ".git/refs/sandyard"];
            if m.is_file() && !delivered.iter().any(|d| name.starts_with(d)) {
                files.insert(name, fs::read(path).unwrap());
            }
        });
        files
    }

    /// No lock, no journal, no `.keep`, no pack without its index, and nothing temporary.
    fn assert_clean(&self) {
        let mut left = Vec::new();
        walk(&self.git_dir(), &mut |path, _| {
            let name = path.file_name().unwrap().to_str().unwrap();
            if name.ends_with(".lock") || name.ends_with(".keep") || name.starts_with("sandyard-") {
                left.push(path.to_owned());
            }
            if name.ends_with(".pack") && !path.with_extension("idx").exists() {
                left.push(path.to_owned());
            }
        });
        assert_eq!(left, Vec::<PathBuf>::new());
        assert_eq!(fs::read_dir(&self.scratch).unwrap().count(), 0);
    }

    fn fsck(&self) {
        let out = git_command(&self.copy)
            .args(["fsck", "--full", "--strict"])
            .output()
            .unwrap();
        let said = [out.stdout, out.stderr].concat();
        let said = String::from_utf8_lossy(&said);
        let bad = said.lines().find(|l| !l.starts_with("dangling "));
        assert!(out.status.success() && bad.is_none(), "{said}");
    }

    fn packs(&self) -> usize {
        fs::read_dir(self.git_dir().join("objects/pack"))
            .unwrap()
            .count()
    }
}

fn walk(dir: &Path, look: &mut impl FnMut(&Path, &fs::Metadata)) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let info = fs::symlink_metadata(&path).unwrap();
        look(&path, &info);
        if info.is_dir() {
            walk(&path, look);
        }
    }
}

struct Offer {
    request: ImportRequest,
    bundle: Vec<u8>,
}

// ---------------------------------------------------------------------------
// The process alone
// ---------------------------------------------------------------------------

struct Process {
    child: Guard,
    socket: Option<UnixStream>,
}

impl Process {
    fn start(request: &ImportRequest) -> Self {
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        ours.set_read_timeout(Some(PATIENCE)).unwrap();
        let child = Command::new(PROGRAM)
            .args(["internal-starter", "--", "--sandyard-internal-import"])
            .env_clear()
            .env("HOME", "/nonexistent")
            .stdin(OwnedFd::from(theirs))
            .spawn()
            .unwrap();
        let text = serde_json::to_vec(request).unwrap();
        ours.write_all(&(text.len() as u32).to_be_bytes()).unwrap();
        ours.write_all(&text).unwrap();
        Self {
            child: Guard(child),
            socket: Some(ours),
        }
    }

    /// The process may end before it has read everything.
    fn send(&mut self, bytes: &[u8]) {
        let _ = self.socket.as_mut().unwrap().write_all(bytes);
    }

    fn answer(&mut self) -> u8 {
        let mut code = [0];
        let socket = self.socket.as_mut().unwrap();
        socket.read_exact(&mut code).expect("an answer");
        code[0]
    }

    fn ready(offer: &Offer) -> Self {
        let mut process = Self::start(&offer.request);
        process.send(&offer.bundle);
        assert_eq!(process.answer() as char, READY as char);
        process
    }

    fn go(mut self) -> u8 {
        self.send(b"G");
        let code = self.answer();
        assert!(self.child.end().success());
        code
    }
}

/// One whole delivery, with "go" as soon as the process is ready.
fn deliver(offer: &Offer) -> u8 {
    let mut process = Process::start(&offer.request);
    process.send(&offer.bundle);
    match process.answer() {
        READY => process.go(),
        code => {
            assert!(process.child.end().success());
            code
        }
    }
}

#[track_caller]
fn assert_code(got: u8, expected: u8) {
    assert_eq!(got as char, expected as char);
}

#[test]
fn each_delivery_says_how_it_relates_to_what_the_copy_really_had() {
    let lab = Lab::new();
    let first = lab.offer();
    assert_code(deliver(&first), NEW);
    assert_eq!(lab.delivered().unwrap(), first.request.tip);
    // Its history is already there, so the second pack is not kept.
    let packs = lab.packs();
    assert_code(deliver(&first), SAME);
    assert_eq!(lab.packs(), packs);

    // This one never arrives, so it must not count as the one before.
    commit(&lab.owner, "file", "never arrived\n");
    let never = lab.offer();
    git(&lab.owner, &["reset", "-q", "--hard", "HEAD~"]);

    commit(&lab.owner, "file", "three\n");
    let ahead = lab.offer();
    // Git moves the ref into its packed list, and the next delivery goes beside it.
    git(&lab.copy, &["pack-refs", "--all", "--prune"]);
    assert!(!lab.git_dir().join(REF).exists());
    assert_code(deliver(&ahead), ANCESTOR);
    assert_eq!(lab.delivered().unwrap(), ahead.request.tip);

    git(&lab.owner, &["commit", "-q", "--amend", "-m", "other"]);
    let amended = lab.offer();
    assert_code(deliver(&amended), OTHER);
    assert_eq!(lab.delivered().unwrap(), amended.request.tip);
    let log = git(&lab.copy, &["rev-list", REF]);
    assert_eq!(log, git(&lab.owner, &["rev-list", "main"]));
    assert!(!log.contains(&never.request.tip));
    lab.assert_clean();
    lab.fsck();
}

#[test]
fn a_lock_of_another_git_command_stays_and_the_delivery_is_busy() {
    let lab = Lab::new();
    let first = lab.offer();
    assert_code(deliver(&first), NEW);
    commit(&lab.owner, "file", "three\n");
    let offer = lab.offer();
    let before = lab.packs();

    let lock = lab.git_dir().join(format!("{REF}.lock"));
    fs::write(&lock, "somebody works here").unwrap();
    // The ref holds the first offer already, so nothing is written and nobody is in the way.
    assert_code(deliver(&first), SAME);
    let inode = fs::metadata(&lock).unwrap().ino();
    // Git itself takes it for a lock too.
    let out = git_command(&lab.copy)
        .args(["update-ref", REF, "HEAD"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stderr).contains("File exists"));

    assert_code(deliver(&offer), BUSY);
    assert_eq!(fs::read(&lock).unwrap(), b"somebody works here");
    assert_eq!(fs::metadata(&lock).unwrap().ino(), inode);
    assert_eq!(lab.delivered().unwrap(), first.request.tip);
    assert_eq!(lab.packs(), before);

    fs::remove_file(&lock).unwrap();
    lab.assert_clean();
    assert_code(deliver(&offer), ANCESTOR);
}

#[test]
fn a_symbolic_ref_is_refused_and_its_target_stays() {
    let lab = Lab::new();
    commit(&lab.owner, "file", "three\n");
    let offer = lab.offer();
    git(&lab.copy, &["branch", "victim"]);
    git(&lab.copy, &["branch", "control"]);
    let old = git(&lab.copy, &["rev-parse", "victim"]);
    // An ordinary update of such a ref moves the branch behind it.
    git(&lab.copy, &["symbolic-ref", REF, "refs/heads/control"]);
    let other = git(&lab.copy, &["rev-parse", "HEAD~"]);
    git(&lab.copy, &["update-ref", REF, &other]);
    assert_eq!(git(&lab.copy, &["rev-parse", "control"]), other);

    git(&lab.copy, &["symbolic-ref", REF, "refs/heads/victim"]);
    assert_code(deliver(&offer), UNSAFE);
    assert_eq!(git(&lab.copy, &["rev-parse", "victim"]), old);
    assert_eq!(git(&lab.copy, &["symbolic-ref", REF]), "refs/heads/victim");
    lab.assert_clean();

    // Also when it appears after the check, while the supervisor decides.
    git(&lab.copy, &["symbolic-ref", "--delete", REF]);
    let process = Process::ready(&offer);
    git(&lab.copy, &["symbolic-ref", REF, "refs/heads/victim"]);
    assert_code(process.go(), UNSAFE);
    assert_eq!(git(&lab.copy, &["rev-parse", "victim"]), old);
    lab.assert_clean();
}

/// Puts a link to `outside` at `path` below `.git`, and what was there back afterwards.
fn with_link(lab: &Lab, path: &str, outside: &Path, act: impl FnOnce()) {
    let place = lab.git_dir().join(path);
    fs::create_dir_all(place.parent().unwrap()).unwrap();
    let aside = lab.base.join("aside");
    let was_there = fs::rename(&place, &aside).is_ok();
    symlink(outside, &place).unwrap();
    act();
    assert_eq!(fs::read_link(&place).unwrap(), outside, "{path}");
    fs::remove_file(&place).unwrap();
    if was_there {
        fs::rename(&aside, &place).unwrap();
    }
}

#[test]
fn links_in_the_place_of_the_ref_or_the_packs_are_never_followed() {
    let lab = Lab::new();
    let first = lab.offer();
    assert_code(deliver(&first), NEW);
    commit(&lab.owner, "file", "three\n");
    let offer = lab.offer();
    let outside = lab.base.join("outside");
    let empty = || fs::read_dir(&outside).unwrap().count() == 0;

    for path in [
        "refs/sandyard",
        "refs/sandyard/yours",
        "objects/pack",
        "objects",
    ] {
        fs::create_dir(&outside).unwrap();
        with_link(&lab, path, &outside, || {
            // Who follows the link does write outside.
            let through = lab.git_dir().join(path).join("control");
            fs::write(&through, "").unwrap();
            fs::remove_file(outside.join("control")).unwrap();
            assert_code(deliver(&offer), UNSAFE);
            assert!(empty(), "{path}");
        });
        // The same after the check, while the supervisor decides.
        let process = Process::ready(&offer);
        with_link(&lab, path, &outside, || {
            let code = process.go();
            assert!([UNSAFE, BUSY].contains(&code), "{path}: {}", code as char);
            assert!(empty(), "{path}");
        });
        fs::remove_dir(&outside).unwrap();
        assert_eq!(lab.delivered().unwrap(), first.request.tip, "{path}");
        lab.assert_clean();
    }

    // The ref itself, which leads to a file.
    let target = lab.base.join("target");
    fs::write(&target, &first.request.tip).unwrap();
    with_link(&lab, REF, &target, || {
        assert_eq!(lab.delivered().unwrap(), first.request.tip);
        assert_code(deliver(&offer), UNSAFE);
    });
    let process = Process::ready(&offer);
    with_link(&lab, REF, &target, || assert_code(process.go(), UNSAFE));
    assert_eq!(fs::read_to_string(&target).unwrap(), first.request.tip);

    // The whole Git folder of another repository.
    let process = Process::ready(&offer);
    let (real, moved) = (lab.git_dir(), lab.base.join("moved"));
    fs::rename(&real, &moved).unwrap();
    symlink(lab.owner.join(".git"), &real).unwrap();
    assert_code(process.go(), BUSY);
    assert!(!lab.owner.join(".git").join(REF).exists());
    fs::remove_file(&real).unwrap();
    fs::rename(&moved, &real).unwrap();
    assert_eq!(lab.delivered().unwrap(), first.request.tip);
    lab.assert_clean();
    assert_code(deliver(&offer), ANCESTOR);
    lab.fsck();
}

/// Here nothing is mounted on `.git`, so only the open itself can refuse.
#[test]
fn a_git_folder_that_is_a_link_or_a_file_is_refused() {
    let lab = Lab::new();
    let offer = lab.offer();
    let (real, moved) = (lab.git_dir(), lab.base.join("moved"));
    fs::rename(&real, &moved).unwrap();
    symlink(&moved, &real).unwrap();
    assert_code(deliver(&offer), UNSAFE);
    fs::remove_file(&real).unwrap();
    fs::write(&real, "gitdir: ../moved\n").unwrap();
    assert_code(deliver(&offer), UNSAFE);
    fs::remove_file(&real).unwrap();
    fs::rename(&moved, &real).unwrap();
    assert_code(deliver(&offer), NEW);
}

#[test]
fn a_ref_in_the_way_and_another_format_of_refs_are_refused() {
    let lab = Lab::new();
    let offer = lab.offer();
    let tip = &offer.request.tip;
    git(&lab.copy, &["update-ref", &format!("{REF}/below"), tip]);
    assert_code(deliver(&offer), UNSAFE);
    git(&lab.copy, &["pack-refs", "--all", "--prune"]);
    let _ = fs::remove_dir(lab.git_dir().join(REF));
    assert_code(deliver(&offer), UNSAFE);
    git(&lab.copy, &["update-ref", "-d", &format!("{REF}/below")]);

    let reftable = lab.git_dir().join("reftable");
    fs::create_dir(&reftable).unwrap();
    assert_code(deliver(&offer), UNSAFE);
    fs::remove_dir(&reftable).unwrap();
    lab.assert_clean();
    assert_code(deliver(&offer), NEW);

    // A branch with a slash below that one.
    let mut below = lab.offer();
    below.request.branch = "main/below".into();
    assert_code(deliver(&below), UNSAFE);
    assert_eq!(&lab.delivered().unwrap(), tip);
    lab.assert_clean();
}

#[test]
fn a_ref_that_changed_after_the_check_is_busy_and_keeps_its_value() {
    let lab = Lab::new();
    let offer = lab.offer();
    let process = Process::ready(&offer);
    let other = git(&lab.copy, &["rev-parse", "HEAD~"]);
    git(&lab.copy, &["update-ref", REF, &other]);
    assert_code(process.go(), BUSY);
    assert_eq!(lab.delivered().unwrap(), other);
    lab.assert_clean();
    assert_code(deliver(&offer), ANCESTOR);

    // Also when there would have been nothing to change.
    let process = Process::ready(&offer);
    git(&lab.copy, &["update-ref", REF, &other]);
    assert_code(process.go(), BUSY);
    assert_eq!(lab.delivered().unwrap(), other);
}

/// The folders of the ref are new in the first delivery, and go again when it fails.
#[test]
fn a_first_delivery_that_fails_at_the_end_leaves_no_folder() {
    let lab = Lab::new();
    let offer = lab.offer();
    let journal = lab.git_dir().join("sandyard-import");
    let process = Process::ready(&offer);
    fs::write(&journal, "a file of the agent").unwrap();
    assert_code(process.go(), FOREIGN);
    assert_eq!(fs::read(&journal).unwrap(), b"a file of the agent");
    // One that cannot be read may be a true one, so the text does not deny that.
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o000)).unwrap();
    assert_code(deliver(&lab.offer()), FOREIGN);
    let refusal = ImportOutcome::ForeignJournal.refusal("main").unwrap();
    assert!(refusal.message.contains("that cannot be read, or that no"));
    assert!(refusal.hint.unwrap().contains("readable for itself"));
    assert!(!lab.git_dir().join("refs/sandyard").exists());
    fs::remove_file(&journal).unwrap();
    lab.assert_clean();
    assert_code(deliver(&offer), NEW);
    assert!(lab.git_dir().join(REF).exists());
}

#[test]
fn only_folders_with_the_exact_name_of_an_import_are_cleared_away() {
    let lab = Lab::new();
    let offer = lab.offer();
    let outside = lab.base.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("keep.txt"), "mine").unwrap();
    let hex = |digit: &str| format!("sandyard-import-{}", digit.repeat(40));
    let old = lab.scratch.join(hex("a"));
    fs::create_dir(&old).unwrap();
    fs::write(old.join("pack"), "").unwrap();
    symlink(&outside, old.join("link")).unwrap();

    let folders = [
        "sandyard-import-notes".to_owned(),
        "sandyard-import-".to_owned(),
        format!("{}0", hex("a")),
        hex("A"),
        hex("g"),
    ];
    for name in &folders {
        fs::create_dir(lab.scratch.join(name)).unwrap();
        fs::write(lab.scratch.join(name).join("keep.txt"), "mine").unwrap();
    }
    let files = ["sandyard-import-todo.md".to_owned(), hex("b")];
    for name in &files {
        fs::write(lab.scratch.join(name), "mine").unwrap();
    }
    symlink(&outside, lab.scratch.join(hex("c"))).unwrap();

    assert_code(deliver(&offer), NEW);
    assert!(!old.exists());
    for name in &folders {
        let kept = lab.scratch.join(name).join("keep.txt");
        assert_eq!(fs::read(&kept).unwrap(), b"mine", "{name}");
    }
    for name in &files {
        assert_eq!(fs::read(lab.scratch.join(name)).unwrap(), b"mine", "{name}");
    }
    assert_eq!(fs::read_link(lab.scratch.join(hex("c"))).unwrap(), outside);
    assert_eq!(fs::read(outside.join("keep.txt")).unwrap(), b"mine");
}

#[test]
fn the_internal_process_starts_only_in_the_way_of_the_starter() {
    let pair = || OwnedFd::from(UnixStream::pair().unwrap().0);
    let refused = |words: &[&str], variable: Option<&str>, stdin: OwnedFd| {
        let mut command = Command::new(PROGRAM);
        command.args(["internal-starter", "--", "--sandyard-internal-import"]);
        command.args(words).env_clear().env("HOME", "/nonexistent");
        if let Some(name) = variable {
            command.env(name, "1");
        }
        let out = command.stdin(stdin).output().unwrap();
        let said = String::from_utf8_lossy(&out.stderr);
        let refused = said.contains("Invalid internal import invocation.");
        assert_eq!(refused, !out.status.success(), "{said}");
        refused
    };
    // The control: the other end has closed, so the process ends at once.
    assert!(!refused(&[], None, pair()));
    assert!(refused(&["more"], None, pair()));
    assert!(refused(&[], Some("GIT_DIR"), pair()));
    assert!(refused(&[], None, pipe().0.into()));
    let name = format!("sandyard-import-test-{}", std::process::id());
    let address = SocketAddr::from_abstract_name(name).unwrap();
    let _listener = UnixListener::bind_addr(&address).unwrap();
    let named = UnixStream::connect_addr(&address).unwrap();
    assert!(refused(&[], None, named.into()));
}

/// The agent has the same user as the process. The kernel gives the files of a closed one to root.
#[test]
fn the_memory_of_the_process_is_closed_for_its_own_user() {
    let lab = Lab::new();
    let offer = lab.offer();
    let process = Process::ready(&offer);
    let memory = |pid: u32| fs::metadata(format!("/proc/{pid}/mem")).unwrap().uid();
    let mine = fs::metadata(&lab.base).unwrap().uid();
    assert_ne!(mine, 0, "this test cannot tell anything as root");
    assert_eq!(memory(std::process::id()), mine);
    assert_ne!(memory(process.child.0.id()), mine);
    assert_code(process.go(), NEW);
}

#[test]
fn a_boundary_that_the_copy_does_not_have_is_refused_before_anything_changes() {
    let lab = Lab::new();
    let head = git(&lab.copy, &["rev-parse", "HEAD"]);
    // The owner's repository becomes shallow only after the copy was made.
    commit(&lab.owner, "file", "three\n");
    let deep = lab.base.join("deep");
    fs::rename(&lab.owner, &deep).unwrap();
    let source = format!("file://{}", deep.display());
    let (source, place) = (source.as_str(), lab.owner.to_str().unwrap());
    git(&lab.base, &["clone", "-q", "--depth=1", source, place]);
    let offer = lab.offer();
    assert_eq!(offer.request.shallow_boundary.join(" "), offer.request.tip);

    // The refusal comes before the transfer.
    let before = lab.work();
    let mut process = Process::start(&offer.request);
    assert_code(process.answer(), NO_BOUNDARY);
    assert_eq!((lab.delivered(), lab.work()), (None, before));
    lab.assert_clean();
    let refusal = ImportOutcome::MissingBoundary.refusal("main").unwrap();
    assert!(refusal.hint.unwrap().contains("`git fetch --unshallow`"));

    // A bundle that does not name its boundary is not whole, and is refused too.
    let mut silent = lab.offer();
    silent.request.shallow_boundary.clear();
    assert_code(deliver(&silent), DAMAGED);

    // With the same boundary, the history is whole for Git in the copy.
    let shallow = lab.git_dir().join("shallow");
    fs::write(&shallow, format!("{}\n", offer.request.tip)).unwrap();
    let process = Process::ready(&offer);
    fs::remove_file(&shallow).unwrap();
    assert_code(process.go(), NO_BOUNDARY);
    assert_eq!(lab.delivered(), None);
    fs::write(&shallow, format!("{}\n", offer.request.tip)).unwrap();
    let lock = lab.git_dir().join("shallow.lock");
    fs::write(&lock, "").unwrap();
    assert_code(deliver(&offer), BUSY);
    fs::remove_file(&lock).unwrap();
    assert_code(deliver(&offer), NEW);
    assert_eq!(git(&lab.copy, &["rev-parse", "HEAD"]), head);
    lab.assert_clean();
    lab.fsck();
}

#[test]
fn a_bundle_that_is_not_exactly_the_announced_one_is_refused() {
    let lab = Lab::new();
    let good = lab.offer();
    let old = git(&lab.owner, &["rev-parse", "main~"]);
    let before = lab.work();
    let changed = |change: &dyn Fn(&mut Offer)| {
        let mut offer = lab.offer();
        change(&mut offer);
        offer.request.bundle_bytes = offer.bundle.len() as u64;
        assert_code(deliver(&offer), DAMAGED);
        assert_eq!(lab.delivered(), None);
        assert_eq!(lab.work(), before);
        lab.assert_clean();
    };
    // Another tip than the announced one, in the header or behind it.
    changed(&|o| o.request.tip.clone_from(&old));
    changed(&|o| {
        o.request.tip.clone_from(&old);
        let text = format!("# v2 git bundle\n{old} refs/heads/main\n\n");
        o.bundle.splice(..text.len(), text.bytes());
    });
    changed(&|o| o.request.branch = "other".into());
    // As long as the true name, so that only the header tells.
    changed(&|o| o.request.branch = "mine".into());
    assert!(!lab.git_dir().join("refs/sandyard").exists());
    changed(&|o| {
        let middle = o.bundle.len() - 30;
        o.bundle[middle] ^= 1;
    });
    changed(&|o| o.bundle.truncate(o.bundle.len() - 25));
    changed(&|o| o.bundle.extend(b"more"));
    changed(&|o| o.bundle.truncate(70));

    // One object is missing, and another one that has nothing to do with it makes up for it in
    // the number.
    let blob = git(&lab.owner, &["rev-parse", "main~:file"]);
    fs::write(lab.base.join("unrelated"), "unrelated\n").unwrap();
    let unrelated = lab.base.join("unrelated");
    let args = ["hash-object", "-w", "--", unrelated.to_str().unwrap()];
    let unrelated = git(&lab.owner, &args);
    let all = git(
        &lab.owner,
        &["rev-list", "--objects", "--no-object-names", "main"],
    );
    assert!(all.contains(&blob));
    let by_hand = |ids: &str| {
        let mut child = git_command(&lab.owner)
            .args(["pack-objects", "-q", "--stdout"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(format!("{ids}\n").as_bytes()).unwrap();
        drop(stdin);
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        let head = format!("# v2 git bundle\n{} refs/heads/main\n\n", good.request.tip);
        [head.into_bytes(), out.stdout].concat()
    };
    changed(&|o| o.bundle = by_hand(&all.replace(&blob, &unrelated)));
    // The control: the same way of packing, with every object.
    let mut whole = lab.offer();
    whole.bundle = by_hand(&all);
    whole.request.bundle_bytes = whole.bundle.len() as u64;
    assert_code(deliver(&whole), NEW);
}

#[test]
fn a_cancelled_or_killed_import_leaves_the_ref_and_no_file() {
    let lab = Lab::new();
    let first = lab.offer();
    assert_code(deliver(&first), NEW);
    commit(&lab.owner, "file", "three\n");
    let offer = lab.offer();
    let (packs, work) = (lab.packs(), lab.work());
    let untouched = || {
        assert_eq!(lab.delivered().unwrap(), first.request.tip);
        assert_eq!((lab.packs(), lab.work()), (packs, work.clone()));
    };

    let half = offer.bundle.len() / 2;
    for sent in [0, 20, half, offer.bundle.len()] {
        let mut process = Process::start(&offer.request);
        process.send(&offer.bundle[..sent]);
        if sent == offer.bundle.len() {
            assert_code(process.answer(), READY);
        }
        process.socket = None;
        process.child.end();
        untouched();
        lab.assert_clean();
    }

    // "go" and then the end of the connection before the process has read it.
    let mut process = Process::ready(&offer);
    process.child.signal(libc::SIGSTOP);
    until("the process is stopped", || process.child.stopped());
    process.send(b"G");
    process.socket = None;
    process.child.signal(libc::SIGCONT);
    process.child.end();
    untouched();
    lab.assert_clean();

    // A sudden death leaves nothing in the copy. The temporary space of a yard ends with it, and
    // while the yard goes on, the next delivery cleans up.
    let mut process = Process::ready(&offer);
    process.child.signal(libc::SIGKILL);
    process.child.end();
    untouched();
    assert_code(deliver(&offer), ANCESTOR);
    lab.assert_clean();
}

/// What the process writes down about a file.
fn journal_line(lab: &Lab, path: &str) -> serde_json::Value {
    let info = fs::metadata(lab.git_dir().join(path)).unwrap();
    let born = info.created().unwrap();
    let born = born.duration_since(std::time::UNIX_EPOCH).unwrap();
    serde_json::json!({
        "path": path, "inode": info.ino(), "born": born.as_nanos() as u64,
    })
}

#[test]
fn the_next_delivery_takes_back_what_a_death_between_go_and_the_rename_left() {
    let lab = Lab::new();
    let first = lab.offer();
    assert_code(deliver(&first), NEW);
    commit(&lab.owner, "file", "three\n");
    let offer = lab.offer();
    let packs = lab.packs();
    let journal = lab.git_dir().join("sandyard-import");
    let name = format!("objects/pack/pack-{}", "a".repeat(40));
    let lock = format!("{REF}.lock");
    let names = [
        "shallow.lock".to_owned(),
        lock.clone(),
        format!("{name}.keep"),
        format!("{name}.pack"),
    ];
    let leave = || {
        for path in &names {
            fs::write(lab.git_dir().join(path), "").unwrap();
        }
        let lines: Vec<_> = names.iter().map(|path| journal_line(&lab, path)).collect();
        fs::write(&journal, serde_json::to_vec(&lines).unwrap()).unwrap();
    };
    leave();
    assert_code(deliver(&offer), ANCESTOR);
    assert_eq!(lab.packs(), packs + 2);
    lab.assert_clean();

    // The lock now belongs to somebody else, so the rename may have happened. Then the pack and
    // that lock stay, and only what nobody can use goes.
    leave();
    fs::rename(lab.git_dir().join(&lock), lab.base.join("old-lock")).unwrap();
    fs::write(lab.git_dir().join(&lock), "another command").unwrap();
    commit(&lab.owner, "file", "four\n");
    assert_code(deliver(&lab.offer()), BUSY);
    assert_eq!(
        fs::read(lab.git_dir().join(&lock)).unwrap(),
        b"another command"
    );
    assert!(lab.git_dir().join(format!("{name}.pack")).exists());
    assert!(!lab.git_dir().join(format!("{name}.keep")).exists());
    assert!(!lab.git_dir().join("shallow.lock").exists());
    fs::remove_file(lab.git_dir().join(&lock)).unwrap();
    fs::remove_file(lab.git_dir().join(format!("{name}.pack"))).unwrap();
    lab.assert_clean();

    // Not a list of an import: nothing in it counts, and it stays.
    let held = lab.git_dir().join("refs/heads/main.lock");
    fs::write(&held, "another command").unwrap();
    let keep = format!("{name}.keep");
    fs::write(lab.git_dir().join(&keep), "").unwrap();
    let absolute = lab.git_dir().join(&keep);
    let mut texts = vec![String::new(), "{}".to_owned()];
    for path in [
        "HEAD",
        "refs/heads/main.lock",
        "refs/sandyard/yours/../../heads/main.lock",
        "refs/sandyard/yours/../../../shallow.lock/../refs/heads/main.lock",
        &keep.replace("pack/", "pack/../pack/"),
        &keep.replace("pack/", "pack/./"),
        &keep.replace("pack/", "pack//"),
        &format!("{keep}/"),
        absolute.to_str().unwrap(),
    ] {
        // As true as it can be, so that only the path is wrong.
        let file = match path {
            _ if path.contains(".keep") => &keep,
            "HEAD" => "HEAD",
            _ => "refs/heads/main.lock",
        };
        let mut line = journal_line(&lab, file);
        line["path"] = path.into();
        texts.push(serde_json::to_string(&[line]).unwrap());
    }
    for text in &texts {
        fs::write(&journal, text).unwrap();
        assert_code(deliver(&offer), FOREIGN);
        assert_eq!(&fs::read_to_string(&journal).unwrap(), text);
        assert!(lab.git_dir().join("HEAD").exists());
        assert!(held.exists() && absolute.exists(), "{text}");
    }
    fs::remove_file(&journal).unwrap();
    // The control: the same file under its ordinary name goes.
    let line = journal_line(&lab, &keep);
    fs::write(&journal, serde_json::to_vec(&[&line]).unwrap()).unwrap();
    assert_code(deliver(&offer), SAME);
    assert!(held.exists() && !absolute.exists());

    // A link is no journal either, also when it leads to a good one.
    let elsewhere = lab.base.join("journal");
    fs::write(&elsewhere, "[]").unwrap();
    symlink(&elsewhere, &journal).unwrap();
    assert_code(deliver(&offer), FOREIGN);
    assert!(elsewhere.exists());
    fs::remove_file(&journal).unwrap();
    assert_code(deliver(&offer), SAME);
}

/// Tells in the order of the kernel which names appear in the places of a delivery, and which go.
struct Bell {
    file: File,
    heard: VecDeque<String>,
}

impl Bell {
    fn new(lab: &Lab) -> Self {
        // SAFETY: the call takes no pointers, and the new descriptor belongs to nobody else.
        let file = unsafe {
            let fd = libc::inotify_init1(libc::IN_CLOEXEC);
            assert!(fd >= 0);
            File::from_raw_fd(fd)
        };
        for folder in ["", "objects/pack", "refs/sandyard/yours"] {
            let path = lab.git_dir().join(folder);
            let path = CString::new(path.as_os_str().as_bytes()).unwrap();
            let events = libc::IN_CREATE | libc::IN_MOVED_TO | libc::IN_DELETE;
            // SAFETY: the path is a live C string.
            let watch = unsafe { libc::inotify_add_watch(file.as_raw_fd(), path.as_ptr(), events) };
            assert!(watch > 0);
        }
        let heard = VecDeque::new();
        Self { file, heard }
    }

    /// Like `+main.lock` or `-.keep`: of a pack only the kind.
    fn next(&mut self) -> String {
        while self.heard.is_empty() {
            let mut ready = libc::pollfd {
                fd: self.file.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one live `pollfd`.
            let count = unsafe { libc::poll(&mut ready, 1, PATIENCE.as_millis() as i32) };
            assert_eq!(count, 1, "nothing happened in the copy");
            let mut bytes = [0; 4096];
            let end = self.file.read(&mut bytes).unwrap();
            let mut rest = &bytes[..end];
            while !rest.is_empty() {
                let number = |at: usize| u32::from_ne_bytes(rest[at..at + 4].try_into().unwrap());
                let (mask, length) = (number(4), number(12) as usize);
                let name = String::from_utf8(rest[16..16 + length].to_vec()).unwrap();
                let name = name.trim_end_matches('\0');
                let name = match name.strip_prefix("pack-") {
                    Some(pack) => &pack[pack.find('.').unwrap()..],
                    None => name,
                };
                let sign = if mask & libc::IN_DELETE != 0 {
                    '-'
                } else {
                    '+'
                };
                self.heard.push_back(format!("{sign}{name}"));
                rest = &rest[16 + length..];
            }
        }
        self.heard.pop_front().unwrap()
    }

    fn until(&mut self, event: &str) {
        while self.next() != event {}
    }
}

/// What one delivery to a shallow copy that already has the ref does, from "go" to the end.
const STEPS: [&str; 7] = [
    "+sandyard-import",
    "+shallow.lock",
    "+main.lock",
    "+.keep",
    "+.pack",
    "+.idx",
    "+main",
];

/// The journal comes before everything that it names, and goes last.
#[test]
fn the_journal_is_there_as_long_as_anything_that_it_names() {
    let lab = Lab::shallow();
    assert_code(deliver(&lab.offer()), NEW);
    commit(&lab.owner, "file", "three\n");
    let offer = lab.offer();
    let mut bell = Bell::new(&lab);
    assert_code(deliver(&offer), ANCESTOR);
    let mut heard = vec![bell.next()];
    while heard.last().unwrap() != "-sandyard-import" {
        heard.push(bell.next());
    }
    assert_eq!(heard[..STEPS.len()], STEPS);
    let mut gone = heard[STEPS.len()..].to_vec();
    gone.sort();
    assert_eq!(gone, ["-.keep", "-sandyard-import", "-shallow.lock"]);
    lab.assert_clean();
    lab.fsck();
}

/// The true journal of a process that is killed, also right after the ref has got its new value.
#[test]
fn a_kill_at_any_step_leaves_a_whole_ref_and_the_next_delivery_cleans_up() {
    let lab = Lab::shallow();
    assert_code(deliver(&lab.offer()), NEW);
    let mut round = 0;
    for step in STEPS {
        // The process may be faster than the signal. Then this was only a whole delivery.
        let mut in_time = false;
        for _ in 0..40 {
            round += 1;
            commit(&lab.owner, "file", &format!("round {round}\n"));
            let offer = lab.offer();
            let (old, packs) = (lab.delivered().unwrap(), lab.packs());
            let mut process = Process::ready(&offer);
            let mut bell = Bell::new(&lab);
            process.send(b"G");
            bell.until(step);
            process.child.signal(libc::SIGKILL);
            process.child.end();
            in_time = lab.git_dir().join("sandyard-import").exists();

            let now = lab.delivered().unwrap();
            git(&lab.copy, &["rev-list", "--objects", REF]);
            let published = now == offer.request.tip;
            assert!(published || now == old, "{step}: {now}");
            assert!(published || step != "+main");
            assert_code(deliver(&offer), if published { SAME } else { ANCESTOR });
            assert_eq!(lab.delivered().unwrap(), offer.request.tip);
            // Only the pack that the ref needs is there.
            assert_eq!(lab.packs(), packs + 2, "{step}");
            lab.assert_clean();
            if in_time {
                break;
            }
        }
        assert!(in_time, "no process was killed in time at {step}");
    }
    lab.fsck();
}

/// The answer says only what is still true at the end.
#[test]
fn a_ref_that_changes_right_after_the_rename_is_reported_as_unknown() {
    let lab = Lab::new();
    assert_code(deliver(&lab.offer()), NEW);
    let other = git(&lab.copy, &["rev-parse", "HEAD~"]);
    let mut seen = false;
    for round in 0..40 {
        commit(&lab.owner, "file", &format!("round {round}\n"));
        let offer = lab.offer();
        let process = Process::ready(&offer);
        let mut bell = Bell::new(&lab);
        let code = thread::scope(|s| {
            let end = s.spawn(|| process.go());
            bell.until("+main");
            fs::write(lab.git_dir().join(REF), format!("{other}\n")).unwrap();
            end.join().unwrap()
        });
        assert_eq!(lab.delivered().unwrap(), other);
        lab.assert_clean();
        // The process may be faster than this test.
        if code == UNKNOWN {
            seen = true;
            break;
        }
        assert_code(code, ANCESTOR);
    }
    assert!(seen, "the change never came in time");
}

#[test]
fn deliveries_beside_fetch_commit_and_gc_publish_only_whole_tips() {
    beside_other_git_commands(&["gc", "-q"], true);
}

/// Without the agent's commits, because this `gc` can also delete a commit that Git is just
/// making, with or without a delivery.
#[test]
fn deliveries_beside_a_gc_that_keeps_nothing_unused_lose_no_object() {
    beside_other_git_commands(&["gc", "-q", "--prune=now"], false);
}

fn beside_other_git_commands(gc: &[&str], agent_works: bool) {
    let lab = Lab::new();
    let offers: Vec<Offer> = (0..3)
        .map(|n| {
            commit(&lab.owner, "file", &format!("delivery {n}\n"));
            lab.offer()
        })
        .collect();
    let tips: HashSet<_> = offers
        .iter()
        .map(|o| format!("{}\n", o.request.tip))
        .collect();
    let side = lab.base.join("side");
    git(
        &lab.base,
        &[
            "clone",
            "-q",
            lab.owner.to_str().unwrap(),
            side.to_str().unwrap(),
        ],
    );
    let done = AtomicBool::new(false);
    // A collision of two Git commands is not our question here, so their own failures are fine.
    let quietly = |args: &[&str]| {
        let status = git_command(&lab.copy)
            .args(args)
            .stderr(Stdio::null())
            .status();
        status.unwrap().success()
    };
    let end = Instant::now() + Duration::from_secs(8);
    let (mut published, mut busy) = (0, 0);
    thread::scope(|scope| {
        scope.spawn(|| {
            let mut gcs = 0;
            while !done.load(Ordering::Relaxed) {
                gcs += usize::from(quietly(gc));
            }
            assert!(gcs > 0);
        });
        scope.spawn(|| {
            let mut commits = 0;
            while agent_works && !done.load(Ordering::Relaxed) {
                commits += usize::from(quietly(&["commit", "-q", "--allow-empty", "-m", "work"]));
                quietly(&[
                    "fetch",
                    "-q",
                    side.to_str().unwrap(),
                    "main:refs/heads/side",
                ]);
            }
            assert!(commits > 0 || !agent_works);
        });
        scope.spawn(|| {
            let mut seen = 0;
            while !done.load(Ordering::Relaxed) {
                // Between its two places, Git has the ref in the packed list.
                if let Ok(text) = fs::read_to_string(lab.git_dir().join(REF)) {
                    assert!(tips.contains(&text), "{text:?}");
                    seen += 1;
                }
                thread::sleep(Duration::from_millis(1));
            }
            assert!(seen > 0);
        });
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            for offer in offers.iter().cycle() {
                match deliver(offer) {
                    NEW | SAME | ANCESTOR | OTHER => {
                        published += 1;
                        // Packed or loose, Git finds the tip at once and with its whole history.
                        assert_eq!(lab.delivered().unwrap(), offer.request.tip);
                        git(&lab.copy, &["rev-list", "--objects", "--quiet", REF]);
                    }
                    BUSY => busy += 1,
                    code => panic!("unexpected answer {}", code as char),
                }
                if Instant::now() > end && published >= 5 {
                    break;
                }
            }
        }));
        done.store(true, Ordering::Relaxed);
        result.unwrap();
    });
    println!("published {published}, busy {busy}");
    lab.assert_clean();
    lab.fsck();
    let last = git(&lab.copy, &["log", "--format=%s", "-1"]);
    assert_eq!(last == "work", agent_works, "{last}");
    // And nothing is missing after everything unused is gone.
    git(&lab.copy, &["gc", "-q", "--prune=now"]);
    lab.fsck();
}

#[test]
fn folders_that_are_swapped_all_the_time_never_lead_a_delivery_outside() {
    let lab = Lab::new();
    let offer = lab.offer();
    assert_code(deliver(&offer), NEW);
    let outside = lab.base.join("outside");
    fs::create_dir(&outside).unwrap();
    let yours = lab.git_dir().join("refs/sandyard/yours");
    let [link, aside] = ["link", "aside"].map(|n| lab.git_dir().join("refs/sandyard").join(n));
    let done = AtomicBool::new(false);
    thread::scope(|scope| {
        let swapper = scope.spawn(|| {
            let mut swaps = 0;
            while !done.load(Ordering::Relaxed) {
                symlink(&outside, &link).unwrap();
                fs::rename(&yours, &aside).unwrap();
                fs::rename(&link, &yours).unwrap();
                thread::sleep(Duration::from_micros(200));
                // A delivery can have made the folder again in the meantime.
                fs::rename(&yours, &link).unwrap();
                let _ = fs::remove_file(&link);
                let _ = fs::remove_dir_all(&link);
                let _ = fs::remove_dir_all(&yours);
                fs::rename(&aside, &yours).unwrap();
                swaps += 1;
                // Long enough for some deliveries, and for others it ends in the middle.
                thread::sleep(Duration::from_millis(swaps % 16));
            }
            swaps
        });
        let mut answers = String::new();
        for _ in 0..60 {
            answers.push(deliver(&offer) as char);
            if swapper.is_finished() {
                break;
            }
        }
        done.store(true, Ordering::Relaxed);
        assert!(swapper.join().unwrap() > 25);
        println!("answers {answers}");
        assert!(
            answers.chars().all(|c| "=nbp?".contains(c)),
            "unexpected answers {answers}"
        );
    });
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    assert_code(deliver(&offer), SAME);
    lab.assert_clean();
    lab.fsck();
}

// ---------------------------------------------------------------------------
// Behind the starter
// ---------------------------------------------------------------------------

struct Run {
    starter: StarterLink,
    process: Guard,
    events: Vec<StarterEvent>,
    _agent_input: File,
}

impl Run {
    /// The real starter outside a yard, with an agent that only waits for its input. `path` comes
    /// first in the `PATH` of both.
    fn new(path: &Path) -> Self {
        let mut link = StartLink::new().unwrap();
        let mut command = Command::new(PROGRAM);
        command
            .args(["internal-starter", "--expected-env", "PATH"])
            .args(["--expected-env", "HOME", "--", "cat"])
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", path.display()))
            .env("HOME", "/");
        close_others(&mut command);
        let output = link.take_yard_output().unwrap();
        command
            .stdin(Stdio::null())
            .stdout(output.try_clone().unwrap())
            .stderr(output);
        let process = Guard(command.spawn().unwrap());
        drop(command);
        link.wait_until_checked(PATIENCE).unwrap();
        let (theirs, input) = UnixStream::pair().unwrap();
        let null = || OwnedFd::from(File::options().write(true).open("/dev/null").unwrap());
        let files = (theirs.into(), null(), null());
        let (start, starter) = link.start_command_framed(files, PATIENCE).unwrap();
        assert_eq!(start, CommandStart::Running);
        Self {
            starter,
            process,
            events: Vec::new(),
            _agent_input: File::from(OwnedFd::from(input)),
        }
    }

    fn turn(&mut self) {
        let mut files = Vec::new();
        let (start, watched) = self.starter.push_poll_fds(&mut files);
        let limit = Duration::from_millis(100);
        let limit = self.starter.next_timeout().map_or(limit, |t| t.min(limit));
        // SAFETY: `files` is a live list of that length.
        unsafe {
            libc::poll(
                files.as_mut_ptr(),
                files.len() as _,
                limit.as_millis() as i32,
            )
        };
        self.events
            .extend(self.starter.drive(&watched, &files[start..]).unwrap());
    }

    fn news(&mut self) -> ImportProgress {
        let end = Instant::now() + PATIENCE;
        loop {
            if let Some(news) = self.starter.import_progress() {
                return news;
            }
            assert!(Instant::now() < end, "{:?}", self.starter);
            self.turn();
        }
    }

    fn begin(&mut self, offer: &Offer) -> u32 {
        let bundle = std::io::Cursor::new(offer.bundle.clone());
        self.starter.start_import(&offer.request, bundle).unwrap()
    }

    fn ready(&mut self, offer: &Offer) -> u32 {
        let channel = self.begin(offer);
        assert_eq!(self.news(), ImportProgress::Ready { channel });
        channel
    }

    fn end(&mut self, channel: u32) -> ImportOutcome {
        match self.news() {
            ImportProgress::Finished {
                channel: ended,
                outcome,
            } if ended == channel => outcome,
            other => panic!("{other:?}"),
        }
    }

    /// Waits until the agent is the only child. One that has ended counts until it is collected.
    fn until_collected(&self) {
        let children = format!("/proc/{0}/task/{0}/children", self.process.0.id());
        until("the import process is collected", || {
            let list = fs::read_to_string(&children).unwrap();
            list.split_whitespace().count() == 1
        });
    }

    fn importers(&self) -> Vec<i32> {
        importers(self.process.0.id())
    }
}

/// The numbers of the import processes below this starter.
fn importers(starter: u32) -> Vec<i32> {
    let mut found = Vec::new();
    let tasks = format!("/proc/{starter}/task/{starter}/children");
    for pid in fs::read_to_string(tasks).unwrap().split_whitespace() {
        let line = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        if String::from_utf8_lossy(&line).contains("--sandyard-internal-import") {
            found.push(pid.parse().unwrap());
        }
    }
    found
}

#[test]
fn a_delivery_runs_nothing_of_the_copy_and_leaves_the_work_of_the_agent() {
    let lab = Lab::new();
    let marker = lab.base.join("marker");
    let script = format!("#!/bin/sh\necho \"$0\" >> '{}'\nexit 0\n", marker.display());
    let program = |path: PathBuf| {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        helpers::write(&path, &script, 0o755);
        path.to_str().unwrap().to_owned()
    };
    let hooks = lab.git_dir().join("hooks");
    for hook in ["reference-transaction", "post-update", "post-index-change"] {
        program(hooks.join(hook));
    }
    let bin = lab.base.join("bin");
    for name in ["git", "timeout", "env", "sandyard"] {
        program(bin.join(name));
    }
    // The agent's own work, committed, staged, changed and new.
    commit(&lab.copy, "agent", "agent\n");
    fs::write(lab.copy.join("agent"), "staged\n").unwrap();
    git(&lab.copy, &["add", "agent"]);
    fs::write(lab.copy.join("file"), "changed\n").unwrap();
    fs::write(lab.copy.join("new"), "new\n").unwrap();
    let monitor = program(lab.base.join("monitor"));
    git(&lab.copy, &["config", "core.fsmonitor", &monitor]);

    // Ordinary Git in the copy runs them.
    git(&lab.copy, &["update-ref", "refs/control", "HEAD"]);
    git(&lab.copy, &["update-ref", "-d", "refs/control"]);
    assert!(
        fs::read_to_string(&marker)
            .unwrap()
            .contains("reference-transaction")
    );
    let found = Command::new("sh")
        .args(["-c", "git version"])
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .status();
    assert!(found.unwrap().success());
    assert!(fs::read_to_string(&marker).unwrap().contains("bin/git"));
    fs::remove_file(&marker).unwrap();

    commit(&lab.owner, "file", "three\n");
    fs::write(lab.owner.join("untracked-owner-file"), "private\n").unwrap();
    let offer = lab.offer();
    let before = lab.work();
    let mut run = Run::new(&bin);
    let channel = run.ready(&offer);
    assert_eq!(lab.delivered(), None);
    assert_eq!(lab.work(), before);
    run.starter.confirm_import(channel).unwrap();
    assert_eq!(
        run.end(channel),
        ImportOutcome::Reported(DeliveredOver::Nothing)
    );
    assert_eq!(lab.work(), before);
    assert!(!marker.exists(), "{:?}", fs::read_to_string(&marker));
    lab.assert_clean();
    git(&lab.copy, &["config", "--unset", "core.fsmonitor"]);
    fs::remove_dir_all(&hooks).unwrap();
    assert_eq!(lab.delivered().unwrap(), offer.request.tip);
    lab.fsck();
    assert!(run.starter.is_usable());
}

#[test]
fn commands_and_ports_go_on_while_a_delivery_runs() {
    let lab = Lab::new();
    // Random bytes do not get smaller.
    let mut big = Vec::new();
    File::open("/dev/urandom")
        .unwrap()
        .take(24 << 20)
        .read_to_end(&mut big)
        .unwrap();
    fs::write(lab.owner.join("big"), &big).unwrap();
    git(&lab.owner, &["add", "big"]);
    git(&lab.owner, &["commit", "-q", "-m", "big"]);
    let offer = lab.offer();
    assert!(offer.bundle.len() > 20 << 20);

    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut caller in server.incoming().flatten() {
            let mut word = [0; 4];
            if caller.read_exact(&mut word).is_ok() {
                let _ = caller.write_all(&word);
            }
        }
    });
    let mut run = Run::new(&lab.base);
    let channel = run.begin(&offer);
    let (mut rounds, mut slowest) = (0, Duration::ZERO);
    let news = loop {
        let began = Instant::now();
        let (mut text, theirs) = pipe();
        let null = || OwnedFd::from(File::open("/dev/null").unwrap());
        let exec = run
            .starter
            .open_exec(&["echo".into(), "here".into()], (null(), theirs, null()))
            .unwrap();
        let (mut caller, theirs) = UnixStream::pair().unwrap();
        caller.write_all(b"ping").unwrap();
        caller.set_nonblocking(true).unwrap();
        run.starter.open_port(port, theirs.into()).unwrap();
        let (mut ended, mut pong) = (false, Vec::new());
        while !ended || pong.len() < 4 {
            assert!(
                began.elapsed() < Duration::from_secs(5),
                "{:?}",
                run.starter
            );
            run.turn();
            ended |= run.events.drain(..).any(|event| {
                event
                    == StarterEvent::ExecExited {
                        channel: exec,
                        code: 0,
                    }
            });
            let mut part = [0; 4];
            if let Ok(n) = caller.read(&mut part) {
                pong.extend(&part[..n]);
            }
        }
        let mut said = String::new();
        text.read_to_string(&mut said).unwrap();
        assert_eq!((said.as_str(), &pong[..]), ("here\n", &b"ping"[..]));
        slowest = slowest.max(began.elapsed());
        match run.starter.import_progress() {
            Some(news) => break news,
            None => rounds += 1,
        }
    };
    println!("{rounds} rounds beside the delivery, the slowest took {slowest:?}");
    assert!(rounds >= 1);
    assert_eq!(news, ImportProgress::Ready { channel });
    run.starter.confirm_import(channel).unwrap();
    assert!(matches!(run.end(channel), ImportOutcome::Reported(_)));
    assert_eq!(lab.delivered().unwrap(), offer.request.tip);
    lab.assert_clean();
}

/// The process refuses without reading the bundle, while the supervisor still sends it.
#[test]
fn a_refusal_in_the_middle_of_the_transfer_arrives_and_the_link_goes_on() {
    let lab = Lab::new();
    let mut offer = lab.offer();
    offer.request.shallow_boundary = vec![offer.request.tip.clone()];
    offer.request.bundle_bytes = 64 << 20;
    let mut run = Run::new(&lab.base);
    for _ in 0..10 {
        let channel = run
            .starter
            .start_import(&offer.request, std::io::repeat(7))
            .unwrap();
        assert_eq!(run.end(channel), ImportOutcome::MissingBoundary);
        run.until_collected();
    }
    assert_eq!(lab.delivered(), None);
    lab.assert_clean();
    offer.request = lab.offer().request;
    run.ready(&offer);
}

#[test]
fn one_delivery_at_a_time_and_a_stopped_process_blocks_the_next_only_shortly() {
    let lab = Lab::new();
    let offer = lab.offer();
    let mut run = Run::new(&lab.base);
    let first = run.ready(&offer);
    let again = run
        .starter
        .start_import(&offer.request, std::io::Cursor::new(offer.bundle.clone()))
        .unwrap_err();
    assert_eq!(again.kind, RefusalKind::SyncBusy);

    let pids = run.importers();
    let [pid] = pids[..] else { panic!("{pids:?}") };
    // SAFETY: the process belongs to the starter of this test, which has not collected it.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGSTOP) }, 0);
    run.starter.cancel_import(first);
    assert_eq!(run.end(first), ImportOutcome::Cancelled);
    // The old process still has its files, so the starter takes no second one yet.
    let second = run.begin(&offer);
    assert_eq!(run.end(second), ImportOutcome::PreviousEnding);
    let end = Instant::now() + PATIENCE;
    while Path::new(&format!("/proc/{pid}")).exists() {
        assert!(Instant::now() < end, "the stopped process is still there");
        run.turn();
    }
    let third = run.ready(&offer);
    run.starter.confirm_import(third).unwrap();
    assert_eq!(
        run.end(third),
        ImportOutcome::Reported(DeliveredOver::Nothing)
    );
    lab.assert_clean();
}

#[test]
fn an_import_process_that_dies_or_a_run_that_ends_is_a_failure_with_the_old_ref() {
    let lab = Lab::new();
    let offer = lab.offer();
    let mut run = Run::new(&lab.base);
    let channel = run.ready(&offer);
    // SAFETY: as above.
    assert_eq!(unsafe { libc::kill(run.importers()[0], libc::SIGKILL) }, 0);
    assert_eq!(run.end(channel), ImportOutcome::Lost);
    assert_eq!(lab.delivered(), None);
    assert!(run.starter.is_usable());

    // Losing the connection can precede collection of the killed importer.
    // Until then a second import would correctly report PreviousEnding.
    run.until_collected();
    let channel = run.ready(&offer);
    run.process.signal(libc::SIGKILL);
    run.process.end();
    assert_eq!(run.end(channel), ImportOutcome::Lost);
    assert_eq!(ImportOutcome::Lost.status(), DeliveryStatus::Failed);
    until("the import process is gone", || {
        fs::read_dir(&lab.scratch).unwrap().count() == 0
    });
    assert_eq!(lab.delivered(), None);
    lab.assert_clean();
}

/// GitHub's runner and other callers leave files open in what they start. These two tests start the
/// starter in the two ways of this file, so here they get such files.
#[test]
fn files_that_the_caller_left_open_do_not_reach_the_starter() {
    let tests = [
        "a_refusal_in_the_middle_of_the_transfer_arrives_and_the_link_goes_on",
        "only_the_starter_holds_its_two_connections",
    ];
    let file = tempfile::NamedTempFile::new_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let left_open = |program: &Path, words: &[&str]| {
        let (reader, writer) = pipe();
        let mut command = Command::new(program);
        command.args(words);
        let files = [(file.as_raw_fd(), 200), (writer.as_raw_fd(), 201)];
        let leave = move || {
            for (from, to) in files {
                // SAFETY: takes plain numbers. The new number stays open in the program.
                if unsafe { libc::dup2(from, to) } < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        };
        // SAFETY: the function makes only system calls.
        unsafe { command.pre_exec(leave) };
        let out = command.output().unwrap();
        drop((reader, writer));
        let text = [out.stdout, out.stderr].concat();
        (out.status, String::from_utf8_lossy(&text).into_owned())
    };
    // The control: what is started this way has both files.
    let look = "readlink /proc/self/fd/200 && test -p /proc/self/fd/201";
    let (status, text) = left_open(Path::new("/bin/sh"), &["-c", look]);
    let name = fs::canonicalize(file.path()).unwrap();
    assert!(
        status.success() && Path::new(text.trim_end()) == name,
        "{text}"
    );
    let words = ["--exact", tests[0], tests[1]];
    let (status, text) = left_open(&std::env::current_exe().unwrap(), &words);
    assert!(status.success() && text.contains("2 passed"), "{text}");
}

/// Here the test is the supervisor, so it has the other end of both connections. Each closes with
/// the starter, although the command and the import process go on.
#[test]
fn only_the_starter_holds_its_two_connections() {
    let lab = Lab::new();
    let offer = lab.offer();
    let (channel, output) = UnixStream::pair().unwrap();
    let (mut ready, ready_in) = pipe();
    let (mounts, mounts_in) = pipe();
    send_files(&channel, b"r", [ready_in.as_fd(), mounts.as_fd()]);
    drop(ready_in);
    let root = fs::metadata("/").unwrap();
    let mut list = [b"SYMT".as_slice(), &1u32.to_le_bytes()].concat();
    list.extend([root.dev().to_le_bytes(), root.ino().to_le_bytes()].concat());
    list.extend([0, 1, 0, 0, 0, b'/']);
    File::from(mounts_in).write_all(&list).unwrap();
    let mut command = Command::new(PROGRAM);
    command
        .args(["internal-starter", "--expected-env", "PATH"])
        .args(["--expected-env", "HOME", "--", "cat"])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(OwnedFd::from(output));
    close_others(&mut command);
    let mut process = Guard(command.spawn().unwrap());
    drop(command);
    let mut word = [0; 8];
    ready.read_exact(&mut word).unwrap();
    assert_eq!(&word, b"checked\n");

    let (input, _agent_input) = pipe();
    let null = File::options().write(true).open("/dev/null").unwrap();
    let (link, theirs) = UnixStream::pair().unwrap();
    let (mut exits, their_exits) = UnixStream::pair().unwrap();
    let (null, link_end, exits_end) = (null.as_fd(), theirs.as_fd(), their_exits.as_fd());
    send_files(
        &channel,
        b"f",
        [input.as_fd(), null, null, link_end, exits_end],
    );
    drop((theirs, their_exits, input));
    let link_too = link.try_clone().unwrap();
    let mut frames = FrameLink::new(link).unwrap();
    let request = serde_json::to_vec(&offer.request).unwrap();
    let channel = 1;
    let open = Frame::OpenImport { channel, request };
    frames.enqueue(open).unwrap();
    frames.flush().unwrap();
    let mut opened = None;
    until("the import process runs", || {
        frames.read_available().unwrap();
        opened = frames.next_frame().unwrap();
        opened.is_some()
    });
    assert!(matches!(opened, Some(Frame::Opened { channel: 1 })));

    let importers = importers(process.0.id());
    let [importer] = importers[..] else {
        panic!("{importers:?}")
    };
    let send = |signal| {
        // SAFETY: the process belongs to the starter of this test, and stands still until the end.
        assert_eq!(unsafe { libc::kill(importer, signal) }, 0);
    };
    // As long as the starter runs, they are open.
    exits.set_nonblocking(true).unwrap();
    let nothing = exits.read(&mut [0]).unwrap_err();
    assert_eq!(nothing.kind(), std::io::ErrorKind::WouldBlock);

    let stat = || fs::read_to_string(format!("/proc/{importer}/stat")).unwrap();
    send(libc::SIGSTOP);
    // The order comes back before the process stands still.
    until("the import process stands still", || {
        stat().contains(") T ")
    });
    process.signal(libc::SIGKILL);
    process.end();
    let closed = [exits, link_too].map(|mut connection| {
        connection.set_nonblocking(false).unwrap();
        let limit = Duration::from_secs(5);
        connection.set_read_timeout(Some(limit)).unwrap();
        connection.read(&mut [0]).ok()
    });
    let stat = stat();
    // Nothing that stands still may stay behind when this fails.
    send(libc::SIGCONT);
    assert!(stat.contains(") T "), "{stat}");
    assert_eq!(closed, [Some(0); 2]);
    until("the import process is gone", || {
        fs::read_dir(&lab.scratch).unwrap().count() == 0
    });
}

// ---------------------------------------------------------------------------
// A small file system, only in the throwaway machine
// ---------------------------------------------------------------------------

struct Mounted(PathBuf);

impl Mounted {
    fn new(base: &Path, megabytes: u64) -> Self {
        assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
        let (place, image) = (base.join("mount"), base.join("disk.img"));
        fs::create_dir(&place).unwrap();
        let file = File::create_new(&image).unwrap();
        file.set_len(megabytes << 20).unwrap();
        let owner = fs::metadata(&place).unwrap();
        let root = format!("root_owner={}:{}", owner.uid(), owner.gid());
        let make = Command::new("mkfs.ext4")
            .args(["-q", "-m", "0", "-E", &root])
            .arg(&image)
            .status();
        assert!(make.unwrap().success());
        let mount = Command::new("sudo")
            .args(["-n", "mount", "-o", "loop,nosuid,nodev"])
            .args([&image, &place])
            .status();
        assert!(mount.unwrap().success());
        Self(place)
    }

    /// Leaves about this many bytes free.
    fn fill(&self, leave: u64) -> PathBuf {
        let path = self.0.join("filler");
        let mut file = File::create(&path).unwrap();
        let block = vec![1u8; 64 << 10];
        let mut full = 0;
        // ext4 says "full" too early while it has not yet given the blocks to the data. So this goes
        // on until nothing more fits after a sync.
        loop {
            for size in [block.len(), 512] {
                while file.write_all(&block[..size]).is_ok() {}
            }
            file.sync_all().ok();
            let now = file.metadata().unwrap().len();
            if now == full {
                break;
            }
            full = now;
        }
        file.set_len(full - leave).unwrap();
        file.sync_all().unwrap();
        path
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        let end = Command::new("sudo")
            .args(["-n", "umount"])
            .arg(&self.0)
            .status();
        if !end.is_ok_and(|s| s.success()) && !thread::panicking() {
            panic!("the small file system is still mounted");
        }
    }
}

#[test]
fn a_full_disk_and_full_temporary_space_leave_the_old_ref_and_no_file() {
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        let reason = "a full disk needs a small file system, only in the throwaway machine";
        println!("SKIPPED a_full_disk_and_full_temporary_space: {reason}");
        return;
    }
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let disk = Mounted::new(dir.path(), 64);
    let mut lab = Lab::new();
    let small = Lab::in_dir(&disk.0, &[]);
    lab.copy = small.copy.clone();
    // Two projects that are made in the same second have the same commits. This one is not in `lab`.
    commit(&small.owner, "file", "only here\n");
    let first = small.offer();
    assert_code(deliver(&first), NEW);
    // The scratch folder is not on the small disk from here on, and the bundle comes from outside.
    let mut random = vec![0u8; 4 << 20];
    File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut random)
        .unwrap();
    fs::write(lab.owner.join("big"), &random).unwrap();
    git(&lab.owner, &["add", "big"]);
    git(&lab.owner, &["commit", "-q", "-m", "big"]);
    let offer = lab.offer();
    let (packs, work) = (lab.packs(), lab.work());

    let filler = disk.fill(1 << 20);
    assert_code(deliver(&offer), b'd');
    assert_eq!(lab.delivered().unwrap(), first.request.tip);
    assert_eq!((lab.packs(), lab.work()), (packs, work));
    lab.assert_clean();
    fs::remove_file(&filler).unwrap();
    // The control: with room, the same offer arrives.
    assert_code(deliver(&offer), OTHER);
    lab.fsck();

    // Now only the temporary space is on the full disk. Not even a folder fits.
    let mut other = Lab::new();
    other.scratch = disk.0.join("tmp");
    fs::create_dir(&other.scratch).unwrap();
    let _filler = disk.fill(0);
    let folder = fs::create_dir(disk.0.join("folder")).unwrap_err();
    assert_eq!(folder.raw_os_error(), Some(libc::ENOSPC));
    commit(&other.owner, "file", "three\n");
    let offer = other.offer();
    assert_code(deliver(&offer), b't');
    assert_eq!(other.delivered(), None);
    other.assert_clean();
}
