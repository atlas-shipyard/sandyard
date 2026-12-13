//! `packaging/archive.sh` and `packaging/install.sh`, always in a throwaway home below `target/`.
//!
//! The two tests that need administrator rights, a fresh user account or a small disk of their own
//! run only with `SANDYARD_DISPOSABLE_INSTALL=1`, on a machine that may be thrown away. They say
//! SKIPPED otherwise. `ci.yml` sets it.

use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{Read, Write},
    net::TcpListener,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::{PoisonError, RwLock, RwLockReadGuard},
    thread,
    time::{Duration, Instant, SystemTime},
};

use sandyard::nono::{NONO_BINARY_SHA256, NONO_REQUIRED_VERSION};
use sandyard::wall::open_root_dir;
use tempfile::TempDir;

const SOURCE: &str = env!("CARGO_MANIFEST_DIR");
const ARCHIVE: &str = "sandyard-x86_64-linux.tar.gz";
const SYSTEM_PATH: &str = "/usr/bin:/bin";

fn script(name: &str) -> PathBuf {
    Path::new(SOURCE).join("packaging").join(name)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The test with a real `sandyard setup` changes what a removal does in every other test, and what
/// the script says about nono. So it runs while no test removes anything or reads about nono.
static ADMINISTRATOR: RwLock<()> = RwLock::new(());

fn without_setup() -> RwLockReadGuard<'static, ()> {
    ADMINISTRATOR.read().unwrap_or_else(PoisonError::into_inner)
}

/// Writes a program that a test starts. Another process writes it: tests beside this one start
/// programs, and a child of theirs would keep a handle of our own open for a moment ("Text file
/// busy").
fn executable(path: &Path, content: &str) {
    let mut writer = Command::new("/bin/sh")
        .args(["-c", "cat >\"$0\" && chmod 755 \"$0\""])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut pipe = writer.stdin.take().unwrap();
    pipe.write_all(content.as_bytes()).unwrap();
    drop(pipe);
    assert!(writer.wait().unwrap().success());
}

/// Everything of one test lies in one folder below `target/`.
struct Home {
    dir: TempDir,
}

impl Home {
    fn new() -> Self {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        fs::create_dir(dir.path().join("home")).unwrap();
        Self { dir }
    }
    fn base(&self) -> PathBuf {
        self.dir.path().canonicalize().unwrap()
    }
    fn home(&self) -> PathBuf {
        self.base().join("home")
    }
    fn lib(&self) -> PathBuf {
        self.home().join(".local/lib/sandyard")
    }
    fn link(&self) -> PathBuf {
        self.home().join(".local/bin/sandyard")
    }
    fn data(&self) -> PathBuf {
        self.home().join("xdg/data/sandyard")
    }

    /// A command that sees nothing of the owner's home and settings.
    fn command(&self, program: impl AsRef<std::ffi::OsStr>) -> Command {
        let mut command = Command::new(program);
        command
            .env_clear()
            .current_dir(self.base())
            .env("HOME", self.home())
            .env("PATH", SYSTEM_PATH);
        for name in ["CONFIG", "DATA", "STATE", "CACHE"] {
            let folder = self.home().join("xdg").join(name.to_lowercase());
            command.env(format!("XDG_{name}_HOME"), folder);
        }
        command.env("XDG_RUNTIME_DIR", self.home().join("xdg/runtime"));
        command
    }

    fn installer(&self) -> Command {
        let mut command = self.command("/bin/sh");
        command.arg(script("install.sh"));
        command
    }
    fn install(&self, from: impl AsRef<std::ffi::OsStr>) -> Output {
        self.installer().arg(from).output().unwrap()
    }
    fn remove(&self) -> Output {
        self.installer().arg("--remove").output().unwrap()
    }

    /// The version that counts. Both programs, the empty root and the rest must belong to it.
    fn version(&self) -> Option<String> {
        let current = self.lib().join("current");
        current.symlink_metadata().ok()?;
        let read = |name: &str| fs::read_to_string(current.join(name)).unwrap();
        let version = read("sandyard")
            .split_whitespace()
            .nth(4)
            .unwrap()
            .to_owned();
        assert_eq!(read("sandyard-wall"), fake("sandyard-wall", &version));
        assert_eq!(read("sandyard"), fake("sandyard", &version));
        for name in ["sandyard", "sandyard-wall"] {
            let mode = fs::metadata(current.join(name))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o7777, 0o755);
        }
        for name in [
            "LICENSE",
            "README.md",
            "THIRD-PARTY-LICENSES.txt",
            "nono-needed",
        ] {
            assert!(current.join(name).is_file(), "{name}");
        }
        open_root_dir(&current.join("root")).unwrap();
        Some(version)
    }

    fn folders(&self) -> usize {
        fs::read_dir(self.lib())
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with("v.")
            })
            .count()
    }

    fn started(&self) -> bool {
        self.home().join("started").exists()
    }

    /// A folder for stand-ins of programs, and the PATH that finds them first.
    fn stand_in(&self, name: &str, script: &str) -> String {
        let bin = self.base().join("bin");
        fs::create_dir_all(&bin).unwrap();
        executable(&bin.join(name), &format!("#!/bin/sh\n{script}\n"));
        format!("{}:{SYSTEM_PATH}", bin.display())
    }
}

fn names(folder: &Path) -> Vec<String> {
    let entries = fs::read_dir(folder).unwrap();
    let mut names: Vec<_> = entries
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn ok(output: Output) -> String {
    assert!(output.status.success(), "{output:?}");
    text(&output.stdout)
}

fn refused(output: Output, reason: &str) {
    let said = text(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(said.contains("sandyard: refused: "), "{said}");
    assert!(said.contains(reason), "{said}");
}

/// A program that only leaves a mark when something starts it. For `delete` it answers what the
/// test has put into the file `answers`. The last line is for `archive.sh`, which wants to know the
/// C library that a program needs.
fn fake(name: &str, version: &str) -> String {
    format!(
        "#!/bin/sh\necho {name} of {version} >>\"$HOME/started\"\n\
         [ \"$1\" != delete ] || . \"$HOME/answers\"\n# GLIBC_2.34\n"
    )
}

fn programs(folder: &Path, version: &str) -> PathBuf {
    let programs = folder.join(format!("programs-{version}"));
    fs::create_dir_all(&programs).unwrap();
    for name in ["sandyard", "sandyard-wall"] {
        fs::write(programs.join(name), fake(name, version)).unwrap();
        fs::set_permissions(programs.join(name), fs::Permissions::from_mode(0o755)).unwrap();
    }
    programs
}

fn pack(out: &Path, programs: &Path) -> PathBuf {
    ok(Command::new("/bin/sh")
        .arg(script("archive.sh"))
        .args([out, programs])
        .env("SOURCE_DATE_EPOCH", "1700000000")
        .output()
        .unwrap());
    out.join(ARCHIVE)
}

/// The archive of a version with fake programs.
fn release(home: &Home, version: &str) -> PathBuf {
    let out = home.base().join(format!("release-{version}"));
    pack(&out, &programs(&home.base(), version))
}

fn sha256(file: &Path) -> String {
    let out = Command::new("/usr/bin/sha256sum")
        .arg(file)
        .output()
        .unwrap();
    ok(out)[..64].to_owned()
}

fn checksum_file(archive: &Path) -> PathBuf {
    let mut name = archive.as_os_str().to_owned();
    name.push(".sha256");
    name.into()
}

#[test]
fn the_same_commit_gives_the_same_archive() {
    let home = Home::new();
    let base = home.base();
    let programs_a = programs(&base, "a");
    let first = fs::read(pack(&base.join("one"), &programs_a)).unwrap();
    // Other times and another umask.
    for name in ["sandyard", "sandyard-wall"] {
        let file = File::options()
            .write(true)
            .open(programs_a.join(name))
            .unwrap();
        file.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(5))
            .unwrap();
    }
    ok(Command::new("/bin/sh")
        .args(["-c", "umask 077; exec /bin/sh \"$@\"", "sh"])
        .arg(script("archive.sh"))
        .args([&base.join("two"), &programs_a])
        .env("SOURCE_DATE_EPOCH", "1700000000")
        .output()
        .unwrap());
    let second = base.join("two").join(ARCHIVE);
    assert_eq!(first, fs::read(&second).unwrap());
    // The comparison can see a difference.
    let other = pack(&base.join("three"), &programs(&base, "b"));
    assert_ne!(first, fs::read(other).unwrap());

    let listed = ok(Command::new("/usr/bin/tar")
        .args(["--numeric-owner", "--utc", "-tvzf"])
        .arg(&second)
        .output()
        .unwrap());
    let lines: Vec<Vec<&str>> = listed
        .lines()
        .map(|l| l.split_whitespace().collect())
        .collect();
    let names: Vec<_> = lines.iter().map(|l| l[5]).collect();
    assert_eq!(
        names,
        [
            "LICENSE",
            "README.md",
            "THIRD-PARTY-LICENSES.txt",
            "nono-needed",
            "sandyard",
            "sandyard-wall"
        ]
    );
    for line in lines {
        assert_eq!((line[1], line[3], line[4]), ("0/0", "2023-11-14", "22:13"));
    }
    // One source for the version and the checksum of nono.
    let needed = ok(Command::new("/usr/bin/tar")
        .arg("-xzOf")
        .arg(&second)
        .arg("nono-needed")
        .output()
        .unwrap());
    assert_eq!(
        needed,
        format!("{NONO_REQUIRED_VERSION} {NONO_BINARY_SHA256}\n")
    );
    // The checksum file names the archive and not a folder of this computer.
    let sum = fs::read_to_string(checksum_file(&second)).unwrap();
    assert_eq!(sum, format!("{}  {ARCHIVE}\n", sha256(&second)));
}

#[test]
fn installs_for_one_user_with_the_real_programs() {
    let _guard = without_setup();
    let home = Home::new();
    let built = home.base().join("built");
    fs::create_dir(&built).unwrap();
    for (name, path) in [
        ("sandyard", env!("CARGO_BIN_EXE_sandyard")),
        ("sandyard-wall", env!("CARGO_BIN_EXE_sandyard-wall")),
    ] {
        fs::copy(path, built.join(name)).unwrap();
    }
    let archive = pack(&home.base().join("out"), &built);
    for name in [".profile", ".bashrc", ".zshrc"] {
        fs::write(home.home().join(name), "the owner's\n").unwrap();
    }
    let said = ok(home.install(&archive));

    // The program is found through both links, with the helper beside it.
    let version = ok(home.command(home.link()).arg("--version").output().unwrap());
    assert!(version.starts_with("sandyard "), "{version}");
    let installed = fs::canonicalize(home.link()).unwrap();
    let folder = installed.parent().unwrap();
    assert!(folder.starts_with(home.lib()));
    assert_eq!(
        fs::read(folder.join("sandyard-wall")).unwrap(),
        fs::read(env!("CARGO_BIN_EXE_sandyard-wall")).unwrap()
    );
    open_root_dir(&folder.join("root")).unwrap();

    let bin = home.home().join(".local/bin");
    assert!(
        said.contains(&format!("Add {} to your PATH.", bin.display())),
        "{said}"
    );
    for part in [
        format!("Sandyard needs nono {NONO_REQUIRED_VERSION}."),
        format!("https://github.com/nolabs-ai/nono/releases/tag/v{NONO_REQUIRED_VERSION}"),
        NONO_BINARY_SHA256.to_owned(),
        format!("install -m755 nono '{}/current/nono'", home.lib().display()),
    ] {
        assert!(said.contains(&part), "{part}: {said}");
    }
    let ubuntu = fs::read_to_string("/etc/os-release")
        .unwrap()
        .lines()
        .any(|line| line == "ID=ubuntu");
    assert_eq!(said.contains("'sandyard setup'"), ubuntu, "{said}");

    // Nothing else in the home, and no file of the shell has changed.
    assert_eq!(
        names(&home.home()),
        [".bashrc", ".local", ".profile", ".zshrc"]
    );
    assert_eq!(names(&home.home().join(".local")), ["bin", "lib"]);
    for name in [".profile", ".bashrc", ".zshrc"] {
        let content = fs::read_to_string(home.home().join(name)).unwrap();
        assert_eq!(content, "the owner's\n");
    }

    // With the folder in PATH there is nothing to say about it.
    let path = format!("{}:{SYSTEM_PATH}", bin.display());
    let said = ok(home
        .installer()
        .arg(&archive)
        .env("PATH", path)
        .output()
        .unwrap());
    assert!(!said.contains("to your PATH"), "{said}");
    assert!(
        said.contains("Your yards, settings and logs are as before."),
        "{said}"
    );
}

#[test]
fn a_changed_byte_is_refused_before_anything_is_started() {
    let home = Home::new();
    ok(home.install(release(&home, "old")));
    let good = release(&home, "new");
    let original = fs::read(&good).unwrap();
    let changed = home.base().join(ARCHIVE);
    let sum = fs::read(checksum_file(&good)).unwrap();

    let mut byte = original.clone();
    let middle = byte.len() / 2;
    byte[middle] ^= 1;
    let short = original[..original.len() - 1].to_vec();
    let mut long = original.clone();
    long.push(0);
    for (bytes, sum) in [
        (&byte, sum.clone()),
        (&short, sum.clone()),
        (&long, sum.clone()),
        (&original, b"0".repeat(64)),
        (&original, Vec::new()),
    ] {
        fs::write(&changed, bytes).unwrap();
        fs::write(checksum_file(&changed), sum).unwrap();
        refused(home.install(&changed), "does not have the checksum");
        assert_eq!(home.version().as_deref(), Some("old"));
        assert_eq!(home.folders(), 1);
    }
    // No checksum is no match, also when the program that computes it fails.
    fs::write(&changed, &original).unwrap();
    let path = home.stand_in("sha256sum", "exit 1");
    fs::write(checksum_file(&changed), "").unwrap();
    let output = home.installer().arg(&changed).env("PATH", path).output();
    refused(output.unwrap(), "does not have the checksum");
    assert_eq!(home.version().as_deref(), Some("old"));
    fs::remove_file(checksum_file(&changed)).unwrap();
    assert!(!home.install(&changed).status.success());
    assert_eq!(home.version().as_deref(), Some("old"));
    assert!(!home.started(), "something of an archive was started");

    // The control: the unchanged archive installs, and even then nothing has been started.
    ok(home.install(&good));
    assert_eq!(home.version().as_deref(), Some("new"));
    assert!(!home.started());
    // And the mark would have shown it.
    ok(home.command(home.link()).output().unwrap());
    assert!(home.started());
}

#[test]
fn a_foreign_archive_is_refused() {
    let home = Home::new();
    ok(home.install(release(&home, "old")));
    let victim = home.base().join("victim");
    fs::write(&victim, "untouched").unwrap();

    // The content of a good archive, to change one thing at a time.
    let good = home.base().join("good");
    fs::create_dir(&good).unwrap();
    ok(Command::new("/usr/bin/tar")
        .arg("-xzf")
        .arg(release(&home, "new"))
        .arg("-C")
        .arg(&good)
        .output()
        .unwrap());
    let names = [
        "LICENSE",
        "README.md",
        "THIRD-PARTY-LICENSES.txt",
        "nono-needed",
        "sandyard",
        "sandyard-wall",
    ];

    let make = |label: &str, change: &dyn Fn(&Path), args: &[&str]| -> PathBuf {
        let stage = home.base().join(label);
        fs::create_dir(&stage).unwrap();
        for name in names {
            fs::copy(good.join(name), stage.join(name)).unwrap();
        }
        change(&stage);
        let archive = home.base().join(format!("{label}.tar.gz"));
        ok(Command::new("/usr/bin/tar")
            .current_dir(&stage)
            .args(["-P", "-czf"])
            .arg(&archive)
            .args(args)
            .output()
            .unwrap());
        fs::write(checksum_file(&archive), sha256(&archive)).unwrap();
        archive
    };
    let all = |more: &[&'static str]| -> Vec<&str> { [&names[..], more].concat() };
    let victim_name = victim.to_str().unwrap().to_owned();
    let cases: Vec<(&str, PathBuf)> = vec![
        (
            "absolute",
            make(
                "absolute",
                &|_| (),
                &[&all(&[])[..], &[&victim_name]].concat(),
            ),
        ),
        ("parent", make("parent", &|_| (), &all(&["../victim"]))),
        (
            "symbolic-link",
            make(
                "symbolic-link",
                &|stage| {
                    fs::remove_file(stage.join("sandyard")).unwrap();
                    symlink(&victim, stage.join("sandyard")).unwrap();
                },
                &names,
            ),
        ),
        (
            "hard-link",
            make(
                "hard-link",
                &|stage| {
                    fs::remove_file(stage.join("sandyard-wall")).unwrap();
                    fs::hard_link(stage.join("sandyard"), stage.join("sandyard-wall")).unwrap();
                },
                &names,
            ),
        ),
        (
            "foreign-name",
            make(
                "foreign-name",
                &|stage| fs::write(stage.join("extra"), "x").unwrap(),
                &all(&["extra"]),
            ),
        ),
        (
            "twice",
            make("twice", &|_| (), &all(&["--hard-dereference", "sandyard"])),
        ),
        ("missing", make("missing", &|_| (), &names[..4])),
        (
            "folder",
            make(
                "folder",
                &|stage| {
                    fs::remove_file(stage.join("LICENSE")).unwrap();
                    fs::create_dir(stage.join("LICENSE")).unwrap();
                },
                &names,
            ),
        ),
    ];
    for (label, archive) in cases {
        refused(home.install(&archive), "holds something else than Sandyard");
        assert_eq!(home.version().as_deref(), Some("old"), "{label}");
        assert_eq!(home.folders(), 1, "{label}");
        assert_eq!(fs::read_to_string(&victim).unwrap(), "untouched", "{label}");
    }
    // The control: the same hand-made archive with nothing changed installs.
    ok(home.install(make("unchanged", &|_| (), &names)));
    assert_eq!(home.version().as_deref(), Some("new"));
}

#[test]
fn your_nono_stays_only_while_it_is_the_right_one() {
    let _guard = without_setup();
    let home = Home::new();
    // An archive that asks for a stand-in of nono, because the real one is not on every computer.
    let asked = home.base().join("nono");
    fs::write(&asked, "stand-in of nono\n").unwrap();
    let stage = home.base().join("stage");
    fs::create_dir(&stage).unwrap();
    let good = release(&home, "one");
    ok(Command::new("/usr/bin/tar")
        .arg("-xzf")
        .arg(&good)
        .arg("-C")
        .arg(&stage)
        .output()
        .unwrap());
    fs::write(
        stage.join("nono-needed"),
        format!("9.9.9 {}\n", sha256(&asked)),
    )
    .unwrap();
    let archive = home.base().join("asks.tar.gz");
    ok(Command::new("/usr/bin/tar")
        .current_dir(&stage)
        .arg("-czf")
        .arg(&archive)
        .args([
            "LICENSE",
            "README.md",
            "THIRD-PARTY-LICENSES.txt",
            "nono-needed",
            "sandyard",
            "sandyard-wall",
        ])
        .output()
        .unwrap());
    fs::write(checksum_file(&archive), sha256(&archive)).unwrap();

    ok(home.install(&archive));
    let beside = home.lib().join("current/nono");
    fs::copy(&asked, &beside).unwrap();
    let said = ok(home.install(&archive));
    assert_eq!(fs::read(&beside).unwrap(), fs::read(&asked).unwrap());
    assert!(!said.contains("needs nono"), "{said}");
    // /usr/lib/sandyard comes first, as in the program.
    if !Path::new("/usr/lib/sandyard/nono").exists() {
        assert!(said.contains("nono 9.9.9 is there: "), "{said}");
    }
    // The next release wants another one.
    let said = ok(home.install(&good));
    assert!(!beside.exists());
    assert!(
        said.contains(&format!("needs nono {NONO_REQUIRED_VERSION}")),
        "{said}"
    );
}

/// Answers on this computer only. `claimed` is the length that the answer promises.
fn serve(files: Vec<(&'static str, Vec<u8>, usize)>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut request = [0; 4096];
            let read = stream.read(&mut request).unwrap();
            let request = text(&request[..read]);
            let path = request.split_whitespace().nth(1).unwrap_or("");
            let answer = match files.iter().find(|f| f.0 == path) {
                Some((_, body, claimed)) => {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {claimed}\r\nConnection: close\r\n\r\n"
                    );
                    [head.into_bytes(), body.clone()].concat()
                }
                None => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_vec(),
            };
            let _ = stream.write_all(&answer);
        }
    });
    address
}

#[test]
fn a_download_that_breaks_off_leaves_the_old_version() {
    let home = Home::new();
    ok(home.install(release(&home, "old")));
    let archive = release(&home, "new");
    let bytes = fs::read(&archive).unwrap();
    let sum = fs::read(checksum_file(&archive)).unwrap();
    let half = bytes[..bytes.len() / 2].to_vec();
    let address = serve(vec![
        ("/cut", half.clone(), bytes.len()),
        ("/cut.sha256", sum.clone(), sum.len()),
        ("/short", half.clone(), half.len()),
        ("/short.sha256", sum.clone(), sum.len()),
        ("/no-sum", bytes.clone(), bytes.len()),
        ("/whole", bytes.clone(), bytes.len()),
        ("/whole.sha256", sum.clone(), sum.len()),
    ]);
    // Instead of curl: it notes what the script asks for. https://release.test/ is the server of
    // the test, which the real curl then asks with plain http.
    let path = home.stand_in(
        "curl",
        r#"echo "$*" >>"$HOME/asked"
for arg; do
    shift
    case $arg in
    =https) arg='=http' ;;
    https://release.test/*) arg="$SERVER/${arg#https://release.test/}" ;;
    https://*) exit 7 ;;
    esac
    set -- "$@" "$arg"
done
exec /usr/bin/curl --noproxy '*' "$@""#,
    );
    let download = |args: &[&str]| {
        let mut command = home.installer();
        command
            .args(args)
            .env("PATH", &path)
            .env("SERVER", &address);
        command.output().unwrap()
    };
    for (name, reason) in [
        ("cut", "The download failed."),
        ("short", "does not have the checksum"),
        ("no-sum", "The download failed."),
        ("nothing", "The download failed."),
    ] {
        let output = download(&[&format!("https://release.test/{name}")]);
        refused(output, reason);
        assert_eq!(home.version().as_deref(), Some("old"), "{name}");
        assert_eq!(home.folders(), 1, "{name}");
    }
    // Only https, without an exception.
    let port = address.rsplit(':').next().unwrap();
    for plain in [
        format!("{address}/whole"),
        format!("http://127.0.0.1:x@127.0.0.1:{port}/whole"),
        format!("ftp://127.0.0.1:{port}/whole"),
    ] {
        refused(download(&[&plain]), "Only an https address");
    }
    refused(download(&[""]), "The name of the archive is empty.");
    assert_eq!(home.version().as_deref(), Some("old"));
    // Only no argument at all asks the release page.
    let asked = || fs::read_to_string(home.home().join("asked")).unwrap();
    assert!(!asked().contains("github.com"));
    refused(download(&[]), "The download failed.");
    let release = "https://github.com/atlas-shipyard/sandyard/releases/latest/download/";
    assert!(asked().contains(release), "{}", asked());
    ok(download(&["https://release.test/whole"]));
    assert_eq!(home.version().as_deref(), Some("new"));
    for line in asked().lines() {
        for part in [
            "--proto =https --proto-redir =https",
            "--connect-timeout 30 --speed-limit 1000 --speed-time 60",
        ] {
            assert!(line.contains(part), "{part}: {line}");
        }
    }
}

/// The commands through which the script changes something or reads the archive.
const STEPS: [&str; 10] = [
    "mkdir",
    "mktemp",
    "cp",
    "sha256sum",
    "tar",
    "rm",
    "chmod",
    "ln",
    "mv",
    "sync",
];

/// Puts a program before each of them. At the call with the number `AT` it kills the script, or
/// fails as on a full disk.
fn stand_ins(folder: &Path) {
    fs::create_dir(folder).unwrap();
    for name in STEPS {
        let code = format!(
            "#!/bin/sh\n\
             echo {name} >>\"$STEPS\"\n\
             [ \"$(/usr/bin/wc -l <\"$STEPS\")\" -eq \"$AT\" ] || exec /usr/bin/{name} \"$@\"\n\
             case $HOW in\n\
             before) kill -KILL \"$SCRIPT\" ;;\n\
             after) /usr/bin/{name} \"$@\"; kill -KILL \"$SCRIPT\" ;;\n\
             fail) echo '{name}: No space left on device' >&2 ;;\n\
             esac\n\
             exit 1\n"
        );
        executable(&folder.join(name), &code);
    }
}

#[test]
fn after_a_kill_or_a_failed_command_the_old_or_the_new_version_is_whole() {
    let _guard = without_setup();
    let releases = Home::new();
    let old = release(&releases, "old");
    let new = release(&releases, "new");
    stand_ins(&releases.base().join("bin"));
    let path = format!("{}:{SYSTEM_PATH}", releases.base().join("bin").display());

    for (how, update) in [
        ("before", true),
        ("after", true),
        ("fail", true),
        ("before", false),
    ] {
        let mut seen = BTreeSet::new();
        for at in 1.. {
            assert!(at < 100, "the script never finished");
            let home = Home::new();
            if update {
                ok(home.install(&old));
            }
            let steps = home.base().join("steps");
            // The shell gives its own number to the script, so that only the script is killed.
            let output = home
                .command("/bin/sh")
                .args(["-c", "SCRIPT=$$; export SCRIPT; exec /bin/sh \"$@\"", "sh"])
                .arg(script("install.sh"))
                .arg(&new)
                .envs([("PATH", path.as_str()), ("HOW", how)])
                .env("AT", at.to_string())
                .env("STEPS", &steps)
                .output()
                .unwrap();
            let count = fs::read_to_string(&steps).unwrap().lines().count();
            let version = home.version();
            let case = format!("{how} {at}, update {update}: {output:?}");
            if count < at {
                ok(output);
                assert_eq!(version.as_deref(), Some("new"), "{case}");
                break;
            }
            assert!(!output.status.success(), "{case}");
            match version.as_deref() {
                Some("new") => (),
                Some("old") => assert!(update, "{case}"),
                None => assert!(!update, "{case}"),
                _ => panic!("{case}"),
            }
            if version.is_some() && update {
                // The command in PATH works all the way through the switch.
                assert!(fs::metadata(home.link()).unwrap().is_file(), "{case}");
            }
            seen.insert(version);
            // The same script again finishes the work and clears away what was left.
            ok(home.install(&new));
            assert_eq!(home.version().as_deref(), Some("new"), "{case}");
            assert!(home.folders() <= 2, "{case}");
            assert!(!home.lib().join("next").exists(), "{case}");
            ok(home.command(home.link()).output().unwrap());
        }
        // Some of the kills came before the exchange and some after it.
        assert!(seen.len() == 2, "{how}: {seen:?}");
    }
}

#[test]
fn a_program_that_the_script_did_not_put_there_stays() {
    let _guard = without_setup();
    let home = Home::new();
    let archive = release(&home, "new");
    fs::create_dir_all(home.link().parent().unwrap()).unwrap();
    for make in [
        (|link| fs::write(link, "mine").unwrap()) as fn(&Path),
        |link| symlink("/usr/bin/true", link).unwrap(),
    ] {
        make(&home.link());
        let before = home.link().symlink_metadata().unwrap().file_type();
        refused(home.install(&archive), "was not made by this script");
        assert!(!home.lib().exists());
        ok(home.remove());
        assert_eq!(home.link().symlink_metadata().unwrap().file_type(), before);
        fs::remove_file(home.link()).unwrap();
    }
}

/// `sandyard setup` on this computer would be called by a removal. The tests with fake programs
/// cannot do that part.
fn has_administrator_part() -> bool {
    Path::new("/usr/lib/sandyard").exists() || Path::new("/etc/apparmor.d/sandyard").exists()
}

#[test]
fn nothing_changes_while_a_yard_runs() {
    let _guard = without_setup();
    let home = Home::new();
    ok(home.install(release(&home, "old")));
    let new = release(&home, "new");

    // While one installation or removal runs, no other one starts.
    let lock = File::open(home.lib()).unwrap();
    lock.lock().unwrap();
    for output in [home.install(&new), home.remove()] {
        refused(output, "Another installation or removal is running.");
    }
    lock.unlock().unwrap();
    assert_eq!(home.version().as_deref(), Some("old"));

    // A run holds the lock of its yard. An unfinished first start has a dot in its name.
    for yard in ["claude-1", ".tmp-codex-1"] {
        let folder = home.data().join("yards").join(yard);
        fs::create_dir_all(&folder).unwrap();
        let lock = File::create(folder.join(".lock")).unwrap();
        lock.lock().unwrap();
        let reason = format!("A yard is running or in use: {}.", folder.display());
        refused(home.remove(), &reason);
        refused(home.install(&new), &reason);
        assert_eq!(home.version().as_deref(), Some("old"));
        assert!(home.link().exists());
        lock.unlock().unwrap();
    }

    // A process of this installation, whatever folders its yard is in.
    let program = home.lib().join("current/sandyard");
    fs::remove_file(&program).unwrap();
    let copied = Command::new("/usr/bin/cp")
        .args([Path::new("/usr/bin/sleep"), &program])
        .status();
    assert!(copied.unwrap().success());
    let mut running = home.command(home.link()).arg("60").spawn().unwrap();
    let reason = "Sandyard is running ('pgrep -af sandyard' shows it).";
    let removal = home.remove();
    let update = home.install(&new);
    running.kill().unwrap();
    running.wait().unwrap();
    refused(removal, reason);
    refused(update, reason);
    assert_eq!(
        fs::read(&program).unwrap(),
        fs::read("/usr/bin/sleep").unwrap()
    );

    // The control: now both work.
    ok(home.install(&new));
    assert_eq!(home.version().as_deref(), Some("new"));
    if has_administrator_part() {
        println!("SKIPPED: the removal, because `sandyard setup` has run on this computer");
        return;
    }
    ok(home
        .installer()
        .args(["--remove", "--yes"])
        .output()
        .unwrap());
    assert!(!home.lib().exists());
}

/// The answers of the fake `sandyard delete --dry-run`, by the name of the yard.
const ANSWERS: &str = r#"
(IFS="|"; echo "$*") >>"$HOME/asked"
case $4 in
claude-1) echo 'sandyard: refused: unlanded-commits' >&2; echo '2 commits not landed' >&2; exit 1 ;;
codex-1) echo 'sandyard: refused: uncommitted-work' >&2; exit 1 ;;
odd-1) echo 'sandyard: refused: work-unknown' >&2; exit 1 ;;
slow-1) echo $$ >"$HOME/slow"; exec sleep 60 ;;
*) echo '`sandyard delete` would delete the yard' ;;
esac
"#;

/// What the script says about one yard: everything up to the next one.
fn about<'a>(said: &'a str, yard: &str) -> Vec<&'a str> {
    let mut lines = said.lines().skip_while(|l| *l != format!("{yard}:"));
    let first = lines.next().unwrap_or_else(|| panic!("{yard}: {said}"));
    let more = lines.take_while(|l| l.starts_with("  "));
    std::iter::once(first).chain(more).collect()
}

/// With a terminal, as the owner has it. `script` makes one and types `answer` into it.
fn remove_in_a_terminal(home: &Home, answer: &str) -> Output {
    let mut child = home
        .command("/usr/bin/script")
        .args([
            "-q",
            "-e",
            "-c",
            "exec /bin/sh \"$INSTALLER\" --remove",
            "/dev/null",
        ])
        .env("INSTALLER", script("install.sh"))
        .env("SANDYARD_LOOK_SECONDS", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut keys = child.stdin.take().unwrap();
    writeln!(keys, "{answer}").unwrap();
    let output = child.wait_with_output().unwrap();
    drop(keys);
    output
}

#[test]
fn removing_shows_the_work_in_each_yard_and_asks_first() {
    let _guard = without_setup();
    if has_administrator_part() {
        println!("SKIPPED: `sandyard setup` has run on this computer");
        return;
    }
    let home = Home::new();
    let archive = release(&home, "new");
    ok(home.install(&archive));
    fs::write(home.home().join("answers"), ANSWERS).unwrap();
    // It notes which unit of systemd the script asks to stop.
    let path = home.stand_in("systemctl", "echo \"$*\" >>\"$HOME/stopped\"");

    let yards = home.data().join("yards");
    let names = ["claude-1", "codex-1", "odd-1", "slow-1", "yard-1"];
    let mut kept = vec![
        home.data().join("reviews/claude-1/HEAD"),
        home.home().join("xdg/config/sandyard/config.toml"),
        home.home().join("xdg/state/sandyard/logs/run.jsonl"),
    ];
    for name in names {
        kept.push(yards.join(name).join("copy-abc/work.txt"));
    }
    for file in &kept {
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, "not landed yet").unwrap();
    }
    File::create(yards.join("claude-1/.lock")).unwrap();
    // A rest of a deletion, and a folder whose name could send something to the terminal.
    for odd in [".tmp-old-1", "odd\u{9b}31m"] {
        let file = yards.join(odd).join("home/sign-in");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "not landed yet").unwrap();
        kept.push(file);
    }
    let untouched = || {
        assert_eq!(home.version().as_deref(), Some("new"));
        assert!(home.link().exists() && !home.lib().join("look").exists());
        for file in &kept {
            assert_eq!(fs::read_to_string(file).unwrap(), "not landed yet");
        }
    };

    // Without a terminal nothing happens without --yes.
    let output = home
        .installer()
        .arg("--remove")
        .env("PATH", &path)
        .env("SANDYARD_LOOK_SECONDS", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let said = text(&output.stdout);
    refused(output, "Nothing was removed. Without a terminal");
    untouched();
    assert_eq!(
        about(&said, "claude-1")[1..],
        [
            "  sandyard: refused: unlanded-commits",
            "  2 commits not landed"
        ]
    );
    assert_eq!(
        about(&said, "codex-1")[1..],
        ["  sandyard: refused: uncommitted-work"]
    );
    assert_eq!(
        about(&said, "odd-1")[1..],
        [
            "  Could not find out what work is in it:",
            "  sandyard: refused: work-unknown"
        ]
    );
    assert_eq!(
        about(&said, "slow-1")[1..],
        ["  Could not find out what work is in it: the look took too long."]
    );
    assert_eq!(
        about(&said, "yard-1")[1..],
        ["  `sandyard delete` would delete the yard"]
    );
    for part in [
        format!("In {}:", yards.display()),
        "'sandyard delete' works only while Sandyard is installed.".to_owned(),
        "'sandyard delete --yard NAME' in the folder of its project.".to_owned(),
        "installing Sandyard again brings it back.".to_owned(),
        "old-1: a rest of a yard, from a command that did not finish. It can hold a sign-in.\n  \
         'sandyard delete --yard old-1' deletes it.\n"
            .to_owned(),
        "A folder that is no yard of Sandyard.\n".to_owned(),
    ] {
        assert!(said.contains(&part), "{part}: {said}");
    }
    assert!(!said.contains('\u{9b}'), "{said:?}");
    // Each yard was asked about by name. The look that took too long was stopped.
    let asked = fs::read_to_string(home.home().join("asked")).unwrap();
    assert_eq!(asked.lines().count(), names.len(), "{asked}");
    for (line, name) in asked.lines().zip(names) {
        assert_eq!(line, format!("delete|--dry-run|--yard|{name}"));
    }
    let pid = fs::read_to_string(home.home().join("slow")).unwrap();
    let stopped = fs::read_to_string(home.home().join("stopped")).unwrap();
    let unit = format!("--user stop sandyard-offline@{}.service\n", pid.trim());
    assert_eq!(stopped, unit);
    assert!(!Path::new("/proc").join(pid.trim()).exists());

    // With a terminal it asks once, and only yes goes on.
    let output = remove_in_a_terminal(&home, "n");
    let said = text(&output.stdout);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(said.matches("keep these yards? [y/N]").count(), 1, "{said}");
    assert!(said.contains("Nothing was removed."), "{said}");
    untouched();
    let said = ok(remove_in_a_terminal(&home, "y"));
    assert!(said.contains("Sandyard is removed"), "{said}");
    assert!(!home.lib().exists() && home.link().symlink_metadata().is_err());
    for file in &kept {
        assert_eq!(fs::read_to_string(file).unwrap(), "not landed yet");
    }

    // --yes asks nothing, and says where the yards stay.
    ok(home.install(&archive));
    let said = ok(home
        .installer()
        .args(["--remove", "--yes"])
        .env("PATH", &path)
        .env("SANDYARD_LOOK_SECONDS", "1")
        .output()
        .unwrap());
    let stay = format!("Your yards stay in {}.", yards.display());
    assert!(said.ends_with(&format!("{stay}\n")), "{said}");
    assert!(!said.contains("[y/N]"), "{said}");
    assert!(!home.lib().exists());
}

#[test]
fn without_yards_removing_asks_nothing() {
    let _guard = without_setup();
    if has_administrator_part() {
        println!("SKIPPED: `sandyard setup` has run on this computer");
        return;
    }
    let home = Home::new();
    ok(home.install(release(&home, "new")));
    refused(
        home.installer().args(["--yes"]).output().unwrap(),
        "Usage: ",
    );
    let said = ok(home
        .installer()
        .arg("--remove")
        .stdin(Stdio::null())
        .output()
        .unwrap());
    assert_eq!(
        said,
        "Sandyard is removed, with a nono beside it. Your settings and logs stay.\n"
    );
    assert!(!home.started() && !home.lib().exists());
    assert!(home.link().symlink_metadata().is_err());
    // Once more is no error.
    ok(home.remove());
    // With only the rest of a deletion it asks, too.
    ok(home.install(release(&home, "new")));
    let rest = home.data().join("yards/.tmp-old-1");
    fs::create_dir_all(&rest).unwrap();
    let output = home
        .installer()
        .arg("--remove")
        .stdin(Stdio::null())
        .output();
    refused(output.unwrap(), "Nothing was removed.");
    assert!(rest.exists() && home.link().exists());
}

#[test]
fn only_what_the_script_made_is_deleted() {
    let _guard = without_setup();
    if has_administrator_part() {
        println!("SKIPPED: `sandyard setup` has run on this computer");
        return;
    }
    let home = Home::new();
    let archive = release(&home, "new");
    let lib = home.lib();
    let both = |reason: &str| {
        for output in [home.install(&archive), home.remove()] {
            refused(output, reason);
        }
        assert!(!home.link().exists());
    };
    // A folder of something else, a file, and a link to a folder: nothing is touched.
    let thesis = lib.join("mine/thesis.txt");
    fs::create_dir_all(thesis.parent().unwrap()).unwrap();
    fs::write(&thesis, "mine").unwrap();
    both("holds files that this script did not make");
    assert_eq!(names(&lib), ["mine"]);
    assert_eq!(fs::read_to_string(&thesis).unwrap(), "mine");
    fs::remove_dir_all(&lib).unwrap();
    fs::write(&lib, "mine").unwrap();
    both("is not a folder.");
    assert_eq!(fs::read_to_string(&lib).unwrap(), "mine");
    fs::remove_file(&lib).unwrap();
    let elsewhere = home.base().join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    symlink(&elsewhere, &lib).unwrap();
    both("is not a folder.");
    assert!(names(&elsewhere).is_empty() && lib.is_symlink());
    fs::remove_file(&lib).unwrap();

    // Beside a version of ours, the rest stays through updates and the removal. `v.notebook` has
    // the form of a name of ours, and no mark.
    ok(home.install(&archive));
    let mine = [
        ".hidden",
        "mine/thesis.txt",
        "odd\u{9b}31m",
        "v.notebook/a",
        "v.notes/a",
    ];
    for name in mine {
        fs::create_dir_all(lib.join(name).parent().unwrap()).unwrap();
        fs::write(lib.join(name), "mine").unwrap();
    }
    // Empty folders with one character less or more than a name of ours, and a link with such a
    // name to a folder that has the mark.
    for name in ["v.1234567", "v.123456789"] {
        fs::create_dir(lib.join(name)).unwrap();
    }
    let marked = home.base().join("marked");
    fs::create_dir(&marked).unwrap();
    for name in [".sandyard", "work"] {
        fs::write(marked.join(name), "mine").unwrap();
    }
    symlink(&marked, lib.join("v.abcdefgh")).unwrap();
    ok(home.install(&archive));
    ok(home.install(&archive));
    let kept = || {
        for name in mine {
            assert_eq!(
                fs::read_to_string(lib.join(name)).unwrap(),
                "mine",
                "{name}"
            );
        }
        assert_eq!(names(&marked), [".sandyard", "work"]);
    };
    kept();
    let said = ok(home.remove());
    kept();
    assert_eq!(
        names(&lib),
        [
            ".hidden",
            "mine",
            "odd\u{9b}31m",
            "v.1234567",
            "v.123456789",
            "v.abcdefgh",
            "v.notebook",
            "v.notes"
        ]
    );
    assert!(home.link().symlink_metadata().is_err());
    // What is left is named, without what could steer the terminal.
    let stay = format!("These stay in {}, because", lib.display());
    for part in [&stay, "\nmine\n", "\nv.notebook\n", "\nodd??31m\n"] {
        assert!(said.contains(part), "{part:?}: {said:?}");
    }
    assert!(!said.contains('\u{9b}'), "{said:?}");
}

#[test]
fn the_command_works_also_when_bin_is_a_link_elsewhere() {
    let _guard = without_setup();
    let home = Home::new();
    let dotfiles = home.home().join("dotfiles/bin");
    fs::create_dir_all(&dotfiles).unwrap();
    fs::create_dir(home.home().join(".local")).unwrap();
    symlink("../dotfiles/bin", home.home().join(".local/bin")).unwrap();
    for version in ["old", "new"] {
        ok(home.install(release(&home, version)));
        assert_eq!(
            fs::canonicalize(home.link()).unwrap(),
            fs::canonicalize(home.lib().join("current/sandyard")).unwrap()
        );
    }
    // The script looks whether the command leads to the new program. Here its link is not made.
    fs::remove_file(home.link()).unwrap();
    let path = home.stand_in(
        "ln",
        "case \"$*\" in */.local/bin/sandyard) exit 0 ;; esac\nexec /usr/bin/ln \"$@\"",
    );
    let archive = release(&home, "third");
    let output = home.installer().arg(&archive).env("PATH", path).output();
    refused(output.unwrap(), "does not lead to the new program");

    ok(home.install(&archive));
    if has_administrator_part() {
        println!("SKIPPED: the removal, because `sandyard setup` has run on this computer");
        return;
    }
    ok(home.remove());
    assert!(names(&dotfiles).is_empty());
}

#[test]
fn the_version_before_stays_until_the_next_one() {
    let home = Home::new();
    ok(home.install(release(&home, "old")));
    // A yard that starts during a download keeps its two programs.
    let old = fs::canonicalize(home.lib().join("current")).unwrap();
    ok(home.install(release(&home, "new")));
    assert_eq!(
        fs::read_to_string(old.join("sandyard")).unwrap(),
        fake("sandyard", "old")
    );
    assert_eq!(home.folders(), 2);
    ok(home.install(release(&home, "third")));
    assert!(!old.exists());
    assert_eq!(home.folders(), 2);
}

#[test]
fn nobody_else_can_write_into_the_installation() {
    let home = Home::new();
    // An archive from elsewhere, with modes that are none of ours.
    let stage = home.base().join("stage");
    fs::create_dir(&stage).unwrap();
    ok(Command::new("/usr/bin/tar")
        .arg("-xzf")
        .arg(release(&home, "new"))
        .arg("-C")
        .arg(&stage)
        .output()
        .unwrap());
    let modes = [
        ("LICENSE", 0o600),
        ("README.md", 0o777),
        ("THIRD-PARTY-LICENSES.txt", 0o666),
        ("nono-needed", 0o666),
        ("sandyard", 0o4711),
        ("sandyard-wall", 0o700),
    ];
    for (name, mode) in modes {
        fs::set_permissions(stage.join(name), fs::Permissions::from_mode(mode)).unwrap();
    }
    let archive = home.base().join("modes.tar.gz");
    ok(Command::new("/usr/bin/tar")
        .current_dir(&stage)
        .arg("-czf")
        .arg(&archive)
        .args(modes.map(|(name, _)| name))
        .output()
        .unwrap());
    fs::write(checksum_file(&archive), sha256(&archive)).unwrap();
    ok(home
        .command("/bin/sh")
        .args(["-c", "umask 000; exec /bin/sh \"$@\"", "sh"])
        .arg(script("install.sh"))
        .arg(&archive)
        .output()
        .unwrap());

    let mut todo = vec![home.home().join(".local")];
    let mut programs = 0;
    while let Some(path) = todo.pop() {
        let info = path.symlink_metadata().unwrap();
        if info.is_symlink() {
            continue;
        }
        let name = path.file_name().unwrap().to_str().unwrap();
        let is_program = info.is_file() && matches!(name, "sandyard" | "sandyard-wall");
        programs += usize::from(is_program);
        let wanted = if info.is_dir() || is_program {
            0o755
        } else {
            0o644
        };
        assert_eq!(info.permissions().mode() & 0o7777, wanted, "{path:?}");
        if info.is_dir() {
            todo.extend(fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
        }
    }
    assert_eq!(programs, 2);
}

#[test]
fn a_yard_that_starts_at_the_last_moment_keeps_its_programs() {
    let _guard = without_setup();
    if has_administrator_part() {
        println!("SKIPPED: `sandyard setup` has run on this computer");
        return;
    }
    let home = Home::new();
    ok(home.install(release(&home, "new")));
    let yard = home.data().join("yards/claude-1");
    fs::create_dir_all(&yard).unwrap();
    File::create(yard.join(".lock")).unwrap();
    fs::write(home.home().join("answers"), "echo nothing\n").unwrap();
    // The yard starts while `current` is taken away: a program of its own holds its lock.
    let path = home.stand_in(
        "rm",
        "case \"$*\" in */current)\n\
         exec 8<\"$XDG_DATA_HOME/sandyard/yards/claude-1/.lock\"\n\
         flock 8\n\
         sleep 60 >/dev/null 2>&1 9<&- &\n\
         echo $! >\"$HOME/holder\" ;;\n\
         esac\n\
         exec /usr/bin/rm \"$@\"",
    );
    let output = home
        .installer()
        .args(["--remove", "--yes"])
        .env("PATH", path)
        .output()
        .unwrap();
    let holder = fs::read_to_string(home.home().join("holder")).unwrap();
    let stopped = Command::new("/usr/bin/kill").arg(holder.trim()).status();
    assert!(stopped.unwrap().success());
    refused(output, "A yard is running or in use: ");
    assert_eq!(home.version().as_deref(), Some("new"));
    assert!(fs::metadata(home.link()).unwrap().is_file());
    // The control: once it has ended, the removal goes through.
    wait("the lock", || {
        File::open(yard.join(".lock")).unwrap().try_lock().is_ok()
    });
    ok(home
        .installer()
        .args(["--remove", "--yes"])
        .output()
        .unwrap());
    assert!(!home.lib().exists());
}

/// A version folder that is only half cleared away is still known, so nothing is refused for ever.
#[test]
fn a_clearing_up_that_is_broken_off_can_be_finished() {
    let home = Home::new();
    let archive = release(&home, "new");
    let wrong = home.base().join(ARCHIVE);
    fs::copy(&archive, &wrong).unwrap();
    fs::write(checksum_file(&wrong), "0".repeat(64)).unwrap();
    // This `rm` ends after the first file. Of a folder it takes the mark first, as on btrfs.
    let path = home.stand_in(
        "rm",
        "for arg; do\n\
         case $arg in -*) continue ;; esac\n\
         if [ -f \"$arg/.sandyard\" ]; then arg=$arg/.sandyard; fi\n\
         /usr/bin/rm -rf -- \"$arg\"\n\
         exit 1\n\
         done",
    );
    let output = home.installer().arg(&wrong).env("PATH", path).output();
    refused(output.unwrap(), "does not have the checksum");
    assert_eq!(home.folders(), 1, "nothing was left to finish");
    ok(home.install(&archive));
    assert_eq!(home.version().as_deref(), Some("new"));
    assert_eq!(home.folders(), 1);
}

/// Runs a removal whose `rm` sends the script a signal after it has deleted what `at` matches.
fn remove_with_a_signal(home: &Home, at: &str, signal: &str) -> Output {
    let path = home.stand_in(
        "rm",
        &format!(
            "/usr/bin/rm \"$@\"\n\
             case \"$*\" in {at}) kill -{signal} \"$SCRIPT\" ;; esac"
        ),
    );
    home.command("/bin/sh")
        .args(["-c", "SCRIPT=$$; export SCRIPT; exec /bin/sh \"$@\"", "sh"])
        .arg(script("install.sh"))
        .arg("--remove")
        .env("PATH", path)
        .output()
        .unwrap()
}

#[test]
fn a_removal_that_is_cut_short_leaves_the_command_whole_or_gone() {
    let _guard = without_setup();
    if has_administrator_part() {
        println!("SKIPPED: `sandyard setup` has run on this computer");
        return;
    }
    let home = Home::new();
    ok(home.install(release(&home, "new")));
    // Right after `current` is gone, a signal puts it back.
    for signal in ["TERM", "HUP"] {
        let output = remove_with_a_signal(&home, "*/current", signal);
        assert_eq!(output.status.code(), Some(1), "{signal}: {output:?}");
        assert_eq!(home.version().as_deref(), Some("new"), "{signal}");
        assert!(fs::metadata(home.link()).unwrap().is_file(), "{signal}");
    }
    // The link goes before the version folders: at the first mark, it is gone already.
    let output = remove_with_a_signal(&home, "*/.sandyard", "KILL");
    assert!(!output.status.success(), "{output:?}");
    assert!(home.link().symlink_metadata().is_err(), "{output:?}");
    fs::remove_dir_all(home.base().join("bin")).unwrap();
    ok(home.remove());
    assert!(!home.lib().exists());
}

#[test]
fn another_spelling_of_the_home_leaves_no_link_unnamed() {
    let _guard = without_setup();
    if has_administrator_part() {
        println!("SKIPPED: `sandyard setup` has run on this computer");
        return;
    }
    let home = Home::new();
    let archive = release(&home, "new");
    ok(home.install(&archive));
    // With a slash at the end it is the same home.
    let mut slash = home.home().into_os_string();
    slash.push("/");
    let output = home
        .installer()
        .arg("--remove")
        .env("HOME", &slash)
        .output();
    let said = ok(output.unwrap());
    assert!(!said.contains("stays, because"), "{said}");
    assert!(home.link().symlink_metadata().is_err());
    // A home that was moved: its link leads to the old place. It stays, and the script says so.
    ok(home.install(&archive));
    let moved = home.base().join("moved");
    fs::rename(home.home(), &moved).unwrap();
    let output = home
        .installer()
        .arg("--remove")
        .env("HOME", &moved)
        .output();
    let said = ok(output.unwrap());
    let link = moved.join(".local/bin/sandyard");
    assert!(link.is_symlink(), "{said}");
    let stays = format!("The link {} stays, because", link.display());
    assert!(said.contains(&stays), "{said}");
}

#[test]
fn a_signal_during_the_look_stops_its_service() {
    let _guard = without_setup();
    if has_administrator_part() {
        println!("SKIPPED: `sandyard setup` has run on this computer");
        return;
    }
    let home = Home::new();
    ok(home.install(release(&home, "new")));
    fs::create_dir_all(home.data().join("yards/slow-1")).unwrap();
    fs::write(home.home().join("answers"), ANSWERS).unwrap();
    let path = home.stand_in("systemctl", "echo \"$*\" >>\"$HOME/stopped\"");
    let slow = home.home().join("slow");
    for signal in ["INT", "TERM", "HUP"] {
        let _ = fs::remove_file(&slow);
        let _ = fs::remove_file(home.home().join("stopped"));
        // Whoever starts the tests may have switched Ctrl-C off.
        let child = home
            .command("/usr/bin/env")
            .args(["--default-signal=INT", "/bin/sh"])
            .arg(script("install.sh"))
            .args(["--remove", "--yes"])
            .env("PATH", &path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let read = || fs::read_to_string(&slow).unwrap_or_default();
        wait("the look", || read().ends_with('\n'));
        let pid = read().trim().to_owned();
        let sent = Instant::now();
        let kill = Command::new("/usr/bin/kill")
            .args(["-s", signal, &child.id().to_string()])
            .status();
        assert!(kill.unwrap().success());
        let output = child.wait_with_output().unwrap();
        // The look sleeps for 60 seconds.
        assert!(sent.elapsed() < Duration::from_secs(30), "{signal}");
        assert_eq!(output.status.code(), Some(1), "{signal}: {output:?}");
        wait("the end of the look", || {
            !Path::new("/proc").join(&pid).exists()
        });
        let stopped = fs::read_to_string(home.home().join("stopped")).unwrap();
        assert_eq!(
            stopped,
            format!("--user stop sandyard-offline@{pid}.service\n"),
            "{signal}"
        );
        assert_eq!(home.version().as_deref(), Some("new"), "{signal}");
    }
}

#[test]
fn programs_that_ubuntu_cannot_run_are_not_packed() {
    let home = Home::new();
    let built = programs(&home.base(), "new");
    let out = home.base().join("out");
    let pack_with = |named: &str| {
        for name in ["sandyard", "sandyard-wall"] {
            fs::write(built.join(name), format!("#!/bin/sh\n{named}\n")).unwrap();
        }
        Command::new("/bin/sh")
            .arg(script("archive.sh"))
            .args([&out, &built])
            .env("SOURCE_DATE_EPOCH", "1700000000")
            .output()
            .unwrap()
    };
    for (named, reason) in [
        ("# GLIBC_2.4 GLIBC_2.41", "The programs need GLIBC_2.41, "),
        ("# GLIBC_PRIVATE", "name no version of the C library"),
    ] {
        let output = pack_with(named);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(text(&output.stderr).contains(reason), "{output:?}");
        assert!(names(&out).is_empty(), "{named}");
    }
    ok(pack_with("# GLIBC_2.4 GLIBC_2.39"));
}

#[test]
fn the_archive_carries_third_party_licences_for_all_libraries() {
    let _guard = without_setup();
    let home = Home::new();
    let archive = release(&home, "new");

    let licences = ok(Command::new("/usr/bin/tar")
        .arg("-xzOf")
        .arg(&archive)
        .arg("THIRD-PARTY-LICENSES.txt")
        .output()
        .unwrap());

    let tree = ok(Command::new("cargo")
        .current_dir(SOURCE)
        .args([
            "tree",
            "--offline",
            "--locked",
            "-e",
            "normal,no-proc-macro",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--prefix",
            "none",
            "--format",
            "{p}",
        ])
        .output()
        .unwrap());
    let mut checked = 0usize;
    for line in tree.lines() {
        let mut parts = line.split_whitespace();
        let (Some(name), Some(ver)) = (parts.next(), parts.next()) else {
            continue;
        };
        if name == "sandyard" {
            continue;
        }
        let version = ver.strip_prefix('v').unwrap_or(ver);
        let needle = format!("{name} {version} (");
        assert!(
            licences.contains(&needle),
            "THIRD-PARTY-LICENSES.txt is missing {needle}"
        );
        checked += 1;
    }
    assert!(checked > 0, "cargo tree returned no libraries");
    assert!(licences.contains("rust-std "), "missing rust-std");
    assert!(licences.contains("Unicode-3.0"), "missing Unicode-3.0");

    ok(home.install(&archive));
    let installed = home.lib().join("current/THIRD-PARTY-LICENSES.txt");
    assert_eq!(fs::read_to_string(&installed).unwrap(), licences);
    let mode = fs::metadata(&installed).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o644);

    if !has_administrator_part() {
        ok(home
            .installer()
            .args(["--remove", "--yes"])
            .output()
            .unwrap());
        assert!(!home.lib().exists(), "lib dir left behind after remove");
        assert!(!home.link().exists(), "bin link left behind after remove");
    }
}

#[test]
fn a_library_without_a_licence_text_stops_the_script() {
    let home = Home::new();
    let project = home.base().join("proj");
    let dep = project.join("no-licence-dep");
    fs::create_dir_all(project.join("src")).unwrap();
    fs::create_dir_all(dep.join("src")).unwrap();
    fs::write(
        project.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nno-licence-dep = { path = \"no-licence-dep\" }\n",
    )
    .unwrap();
    fs::write(project.join("src/main.rs"), "fn main() {}\n").unwrap();
    fs::write(
        dep.join("Cargo.toml"),
        "[package]\nname = \"no-licence-dep\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense = \"MIT\"\n",
    )
    .unwrap();
    fs::write(dep.join("src/lib.rs"), "").unwrap();

    let out = home.base().join("THIRD-PARTY-LICENSES.txt");
    let output = Command::new("python3")
        .arg(script("licences.py"))
        .args([&out, &project])
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    let stderr = text(&output.stderr);
    assert!(stderr.contains("no-licence-dep"), "{stderr}");
    assert!(!out.exists(), "output file should not be written on error");
}

#[test]
fn choose_licence_handles_or_slash_and_compound_expressions() {
    let check = r#"
import importlib.util, sys
spec = importlib.util.spec_from_file_location("licences", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
assert mod.choose_licence("MIT OR Apache-2.0") == "MIT"
assert mod.choose_licence("MIT/Apache-2.0") == "MIT"
assert mod.choose_licence("(MIT OR Apache-2.0) AND Unicode-3.0") == "(MIT OR Apache-2.0) AND Unicode-3.0"
"#;
    ok(Command::new("python3")
        .args(["-c", check])
        .arg(script("licences.py"))
        .output()
        .unwrap());
}

// ------------------------------------------------------------------ on a throwaway machine only

fn disposable() -> bool {
    let yes = std::env::var_os("SANDYARD_DISPOSABLE_INSTALL").is_some();
    if !yes {
        println!("SKIPPED: needs SANDYARD_DISPOSABLE_INSTALL=1 on a machine to throw away");
    }
    yes
}

fn sudo(args: &[&str]) -> Output {
    Command::new("/usr/bin/sudo")
        .arg("-n")
        .args(args)
        .output()
        .unwrap()
}

struct Mounted(PathBuf);
impl Drop for Mounted {
    fn drop(&mut self) {
        sudo(&["/usr/bin/umount", self.0.to_str().unwrap()]);
    }
}

#[test]
fn a_full_disk_leaves_the_old_version() {
    if !disposable() {
        return;
    }
    let home = Home::new();
    // The programs are on a small disk of their own.
    let disk = home.home().join(".local/lib");
    fs::create_dir_all(&disk).unwrap();
    // SAFETY: Neither call takes a pointer or can fail.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let options = format!("size=1m,mode=755,uid={uid},gid={gid}");
    ok(sudo(&[
        "/usr/bin/mount",
        "-t",
        "tmpfs",
        "-o",
        &options,
        "tmpfs",
        disk.to_str().unwrap(),
    ]));
    let _mounted = Mounted(disk.clone());
    ok(home.install(release(&home, "old")));

    // One archive does not fit, the other one only fits until it is unpacked.
    let random = |length: usize| {
        let mut bytes = vec![0; length];
        File::open("/dev/urandom")
            .unwrap()
            .read_exact(&mut bytes)
            .unwrap();
        bytes
    };
    for (label, filling) in [("random", random(2 << 20)), ("zeros", vec![b'\n'; 2 << 20])] {
        let programs = programs(&home.base(), label);
        let mut program = File::options()
            .append(true)
            .open(programs.join("sandyard"))
            .unwrap();
        program.write_all(&filling).unwrap();
        let archive = pack(&home.base().join(label), &programs);
        let output = home.install(&archive);
        assert!(!output.status.success(), "{label}: {output:?}");
        let said = text(&output.stderr);
        assert!(said.contains("No space left on device"), "{label}: {said}");
        assert_eq!(home.version().as_deref(), Some("old"), "{label}");
        assert_eq!(home.folders(), 1, "{label}");
    }
    // The control: with room, the same archive installs.
    ok(sudo(&[
        "/usr/bin/mount",
        "-o",
        "remount,size=32m",
        disk.to_str().unwrap(),
    ]));
    ok(home.install(home.base().join("zeros").join(ARCHIVE)));
}

const USER: &str = "sandyard-fresh";

/// A new account, gone again at the end.
struct Account {
    uid: String,
    share: PathBuf,
}

impl Account {
    fn new() -> Self {
        ok(sudo(&["/usr/sbin/useradd", "-m", "-s", "/bin/bash", USER]));
        let out = Command::new("/usr/bin/id")
            .args(["-u", USER])
            .output()
            .unwrap();
        let uid = ok(out).trim().to_owned();
        let share = PathBuf::from(format!("/var/tmp/sandyard-d01-{}", std::process::id()));
        fs::create_dir(&share).unwrap();
        fs::set_permissions(&share, fs::Permissions::from_mode(0o755)).unwrap();
        // Its own services, as after a sign-in.
        ok(sudo(&["/usr/bin/loginctl", "enable-linger", USER]));
        let bus = format!("/run/user/{uid}/bus");
        wait("the user's systemd", || {
            sudo(&["/usr/bin/test", "-S", &bus]).status.success()
        });
        Self { uid, share }
    }

    /// A shell line of this user, with nothing of ours.
    fn command(&self, line: &str) -> Command {
        let mut command = Command::new("/usr/bin/sudo");
        command
            .current_dir("/")
            .stdin(Stdio::null())
            .args(["-n", "-u", USER, "--", "/usr/bin/env", "-i"])
            .arg(format!("HOME=/home/{USER}"))
            .arg(format!("PATH=/home/{USER}/.local/bin:{SYSTEM_PATH}"))
            .arg(format!("XDG_RUNTIME_DIR=/run/user/{}", self.uid))
            .args(["/bin/sh", "-c", line]);
        command
    }
    fn run(&self, line: &str) -> Output {
        self.command(line).output().unwrap()
    }

    /// Whether `sandyard setup` may get administrator rights without a password.
    fn may_administer(&self, yes: bool) {
        let file = format!("/etc/sudoers.d/{USER}");
        if yes {
            let line = format!("echo '{USER} ALL=(ALL) NOPASSWD: ALL' > {file}");
            ok(sudo(&["/bin/sh", "-c", &format!("umask 227; {line}")]));
        } else {
            ok(sudo(&["/usr/bin/rm", "-f", &file]));
        }
    }
}

impl Drop for Account {
    fn drop(&mut self) {
        self.may_administer(false);
        sudo(&["/usr/bin/loginctl", "disable-linger", USER]);
        sudo(&["/usr/bin/loginctl", "terminate-user", USER]);
        for _ in 0..100 {
            if sudo(&["/usr/sbin/userdel", "-r", USER]).status.success() {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        let _ = fs::remove_dir_all(&self.share);
    }
}

fn wait(what: &str, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(30);
    while !done() {
        assert!(Instant::now() < end, "waiting for {what}");
        thread::sleep(Duration::from_millis(100));
    }
}

/// The whole way on Ubuntu: install, set up, run a yard, remove.
#[test]
fn a_fresh_user_installs_runs_a_yard_and_removes() {
    if !disposable() {
        return;
    }
    let _alone = ADMINISTRATOR
        .write()
        .unwrap_or_else(PoisonError::into_inner);
    assert!(!has_administrator_part(), "this machine is not fresh");
    let user = Account::new();
    let built = Home::new();
    let folder = built.base().join("built");
    fs::create_dir(&folder).unwrap();
    fs::copy(env!("CARGO_BIN_EXE_sandyard"), folder.join("sandyard")).unwrap();
    fs::copy(
        env!("CARGO_BIN_EXE_sandyard-wall"),
        folder.join("sandyard-wall"),
    )
    .unwrap();
    let archive = pack(&built.base().join("out"), &folder);
    let share = |from: &Path, name: &str| {
        let to = user.share.join(name);
        fs::copy(from, &to).unwrap();
        fs::set_permissions(&to, fs::Permissions::from_mode(0o755)).unwrap();
        to.to_str().unwrap().to_owned()
    };
    let installer = share(&script("install.sh"), "install.sh");
    let checksum = share(&checksum_file(&archive), &format!("{ARCHIVE}.sha256"));
    let archive = share(&archive, ARCHIVE);
    let nono = share(&Path::new(SOURCE).join("target/nono/nono"), "nono");
    assert!(checksum.starts_with(&archive));

    refused(sudo(&["/bin/sh", &installer, "--remove"]), "without sudo");
    let install = format!("sh {installer} {archive}");
    let remove = format!("sh {installer} --remove");
    let said = ok(user.run(&install));
    assert!(said.contains("needs nono"), "{said}");
    assert!(said.contains("'sandyard setup'"), "{said}");
    ok(user.run(&format!(
        "install -m755 {nono} ~/.local/lib/sandyard/current/nono"
    )));
    assert!(!user.run("sandyard check").status.success());
    user.may_administer(true);
    ok(user.run("sandyard setup"));
    ok(user.run("sandyard check"));

    let git = "git -c user.name=Test -c user.email=test@example.invalid";
    ok(user.run(&format!(
        "git init -q -b main ~/shop && cd ~/shop && {git} commit -q --allow-empty -m base"
    )));
    let mut yard = user
        .command(&format!(
            "cd ~/shop && exec sandyard run -- /bin/sh -c \
             '{git} commit -q --allow-empty -m agent && exec /usr/bin/sleep 300'"
        ))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait("the command in the yard", || {
        assert!(yard.try_wait().unwrap().is_none(), "the run has ended");
        let pgrep = Command::new("/usr/bin/pgrep")
            .args(["-u", USER, "-f", "^/usr/bin/sleep 300$"])
            .output()
            .unwrap();
        pgrep.status.success()
    });
    let everything = "test -x ~/.local/bin/sandyard -a -x /usr/lib/sandyard/sandyard-wall \
                      -a -f /etc/apparmor.d/sandyard";
    for line in [&remove, &install] {
        refused(user.run(line), "A yard is running or in use: ");
        ok(user.run(everything));
    }
    ok(user.run("cd ~/shop && sandyard stop"));
    yard.wait_with_output().unwrap();

    // The removal shows the work, and goes on only with a yes.
    let output = user.run(&remove);
    let said = text(&output.stdout);
    refused(output, "Nothing was removed. Without a terminal");
    let yard = about(&said, "yard-1").join("\n");
    let project = format!("  Project: \"/home/{USER}/shop\"");
    assert!(yard.contains(&project), "{said}");
    assert!(
        yard.contains("sandyard: refused: unlanded-commits"),
        "{said}"
    );
    assert!(yard.contains("1 commit not landed"), "{said}");
    assert!(!said.contains("Could not find out"), "{said}");
    ok(user.run(everything));
    // From a terminal, where the look with the real program runs beside the script.
    let typed = text(
        &user
            .run(&format!("printf 'n\\n' | script -qec '{remove}' /dev/null"))
            .stdout,
    );
    for part in [
        "1 commit not landed",
        "keep these yards? [y/N]",
        "Nothing was removed.",
    ] {
        assert!(typed.contains(part), "{part}: {typed}");
    }
    assert!(!typed.contains("Could not find out"), "{typed}");
    ok(user.run(everything));

    // Without the program the administrator's files cannot be taken away, so nothing goes.
    let program = "~/.local/lib/sandyard/current/sandyard";
    ok(user.run(&format!("mv {program} {program}.aside")));
    refused(
        user.run(&format!("{remove} --yes")),
        "Install Sandyard again, then remove it.",
    );
    ok(user.run(&format!("mv {program}.aside {program}")));
    ok(user.run(everything));

    // Without the administrator's password nothing is removed.
    user.may_administer(false);
    let yes = format!("{remove} --yes");
    refused(user.run(&yes), "nothing of yours was removed");
    ok(user.run(everything));
    ok(user.run("sandyard check"));

    // With it, everything of the programs goes and the yard stays.
    user.may_administer(true);
    let said = ok(user.run(&yes));
    assert!(said.contains("1 commit not landed"), "{said}");
    assert!(said.contains("Your yards stay in "), "{said}");
    ok(user.run(
        "test ! -e ~/.local/lib/sandyard -a ! -e ~/.local/bin/sandyard \
         -a -d ~/.local/share/sandyard/yards/yard-1",
    ));
    let gone = || {
        for path in [
            "/usr/lib/sandyard",
            "/usr/lib/.sandyard.setup",
            "/etc/apparmor.d/sandyard",
            "/etc/apparmor.d/.sandyard.setup",
        ] {
            assert!(!Path::new(path).exists(), "{path}");
        }
        let profiles = ok(sudo(&[
            "/usr/bin/cat",
            "/sys/kernel/security/apparmor/profiles",
        ]));
        assert!(!profiles.lines().any(|line| line.starts_with("sandyard")));
    };
    gone();

    // Installing again brings everything back.
    ok(user.run(&install));
    ok(user.run(&format!(
        "install -m755 {nono} ~/.local/lib/sandyard/current/nono && sandyard setup"
    )));
    refused(
        user.run("cd ~/shop && sandyard delete --dry-run"),
        "1 commit not landed",
    );
    ok(user.run("cd ~/shop && sandyard delete --force"));
    let said = ok(user.run(&remove));
    assert!(!said.contains("Your yards"), "{said}");
    gone();
}
