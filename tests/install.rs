//! `packaging/archive.sh` and `packaging/install.sh`, always in a throwaway home below `target/`.
//!
//! The tests that need administrator rights, a fresh user account or a small disk of their own
//! run only with `SANDYARD_DISPOSABLE_INSTALL=1`, on a machine that may be thrown away. They say
//! SKIPPED otherwise. `ci.yml` sets it.

mod helpers;
use helpers::git as test_git;
use helpers::locks::wait_until_lock_free;

use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    os::unix::{
        fs::{PermissionsExt, symlink},
        process::ExitStatusExt,
    },
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::{
        Arc, PoisonError, RwLock, RwLockReadGuard,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime},
};

use sandyard::check::check_supported_system;
use sandyard::conda::{
    PIXI_AARCH64_BINARY_SHA256, PIXI_ARCHIVE_NAME, PIXI_BINARY_SHA256, PIXI_REQUIRED_VERSION,
    PIXI_X86_64_BINARY_SHA256,
};
use sandyard::nono::{
    NONO_AARCH64_BINARY_SHA256, NONO_ARCHIVE_NAME, NONO_BINARY_SHA256, NONO_REQUIRED_VERSION,
    NONO_X86_64_BINARY_SHA256,
};
use sandyard::types::ProbeStatus;
use sandyard::wall::open_root_dir;
use tempfile::TempDir;

const SOURCE: &str = env!("CARGO_MANIFEST_DIR");
const ARCHIVE: &str = "sandyard-x86_64-linux.tar.gz";
#[cfg(target_arch = "aarch64")]
const HOST_ARCH: &str = "aarch64";
#[cfg(not(target_arch = "aarch64"))]
const HOST_ARCH: &str = "x86_64";
#[cfg(target_arch = "aarch64")]
const RELEASE_ARCHIVE: &str = "sandyard-aarch64-linux.tar.gz";
#[cfg(not(target_arch = "aarch64"))]
const RELEASE_ARCHIVE: &str = "sandyard-x86_64-linux.tar.gz";
const SYSTEM_PATH: &str = "/usr/bin:/bin";

fn script(name: &str) -> PathBuf {
    Path::new(SOURCE).join("packaging").join(name)
}

/// Returns the installer script for this run: `SANDYARD_TEST_INSTALLER` when set (used by the
/// Arm64 trial runner to pass the verified trial installer), otherwise `packaging/install.sh`.
fn installer_script() -> PathBuf {
    std::env::var_os("SANDYARD_TEST_INSTALLER")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| script("install.sh"))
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
/// What the script asks of `systemctl` to stop a look: this version's service and that of 0.2.
fn stop_of(pid: &str) -> String {
    format!("--user stop sandyard-offline-{pid}.service sandyard-offline@{pid}.service\n")
}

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
    home_name: String,
}

impl Home {
    fn new() -> Self {
        Self::named("home")
    }
    fn named(home_name: &str) -> Self {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        fs::create_dir(dir.path().join(home_name)).unwrap();
        Self {
            dir,
            home_name: home_name.to_owned(),
        }
    }
    fn base(&self) -> PathBuf {
        self.dir.path().canonicalize().unwrap()
    }
    fn home(&self) -> PathBuf {
        self.base().join(&self.home_name)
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

    /// The stores as the first command of this version leaves them.
    fn upgraded(&self) {
        fs::create_dir_all(self.data().join("upgrade")).unwrap();
        fs::write(self.data().join("upgrade/state"), "0.3\n").unwrap();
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
        command.arg(installer_script());
        command
    }
    fn fake_nono(&self) -> PathBuf {
        let archive = self.base().join("fake-nono.tar.gz");
        if !archive.exists() {
            let bin = self.base().join("fake-nono-bin");
            executable(&bin, "#!/bin/sh\necho nono >>\"$HOME/started\"\n");
            pack_nono_archive(&archive, &bin, "nono");
        }
        archive
    }
    fn fake_nono_sha256(&self) -> String {
        let _ = self.fake_nono();
        sha256(&self.base().join("fake-nono-bin"))
    }
    fn fake_pixi(&self) -> PathBuf {
        let archive = self.base().join("fake-pixi.tar.gz");
        if !archive.exists() {
            let bin = self.base().join("fake-pixi-bin");
            executable(&bin, "#!/bin/sh\necho pixi >>\"$HOME/started\"\n");
            pack_pixi_archive(&archive, &bin, "pixi");
        }
        archive
    }
    fn fake_pixi_sha256(&self) -> String {
        let _ = self.fake_pixi();
        sha256(&self.base().join("fake-pixi-bin"))
    }
    fn install(&self, from: impl AsRef<std::ffi::OsStr>) -> Output {
        self.installer()
            .arg(from)
            .arg(self.fake_nono())
            .arg(self.fake_pixi())
            .output()
            .unwrap()
    }
    fn remove(&self) -> Output {
        self.installer().arg("--remove").output().unwrap()
    }

    /// The version that counts. All three programs, the empty root and the rest must belong to it.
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
        for name in ["sandyard", "sandyard-wall", "nono", "pixi"] {
            let meta = current.join(name).symlink_metadata().unwrap();
            assert!(meta.is_file(), "{name} must be an ordinary file");
            assert_eq!(meta.permissions().mode() & 0o7777, 0o755, "{name}");
        }
        for name in [
            "LICENSE",
            "README.md",
            "THIRD-PARTY-LICENSES.txt",
            "nono-needed",
            "pixi-needed",
        ] {
            assert!(current.join(name).is_file(), "{name}");
        }
        let needed = read("nono-needed");
        let expected_nono_sha = needed.split_whitespace().nth(1).unwrap();
        assert_eq!(sha256(&current.join("nono")), expected_nono_sha);
        let pixi_needed = read("pixi-needed");
        let expected_pixi_sha = pixi_needed.split_whitespace().nth(1).unwrap();
        assert_eq!(sha256(&current.join("pixi")), expected_pixi_sha);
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

    /// A PATH of the system programs, without one of them.
    fn path_without(&self, missing: &str) -> String {
        let bin = self.base().join(format!("without-{missing}"));
        fs::create_dir_all(&bin).unwrap();
        for dir in ["/usr/bin", "/bin"] {
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let name = entry.file_name();
                if name == missing {
                    continue;
                }
                let dest = bin.join(&name);
                if !dest.exists() {
                    let _ = symlink(entry.path(), dest);
                }
            }
        }
        bin.display().to_string()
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

/// The time of every file in an archive: 1 January 2026.
const PACKED_AT: &str = "1767225600";

fn pack_pc(out: &Path, programs: &Path) -> PathBuf {
    ok(Command::new("/bin/sh")
        .arg(script("archive.sh"))
        .args([out, programs])
        .output()
        .unwrap());
    out.join(ARCHIVE)
}

/// Packs an Arm64 test archive directly in the test (without loosening `archive.sh`, which forbids
/// prebuilt `--arm64-trial` programs and rejects Arm64 binaries in PC mode).
fn pack_arm64_archive_in_test(out: &Path, programs: &Path) -> PathBuf {
    fs::create_dir_all(out).unwrap();
    let stage = tempfile::tempdir_in(out).unwrap();
    let stage_path = stage.path();
    let source = Path::new(SOURCE);
    fs::copy(source.join("LICENSE"), stage_path.join("LICENSE")).unwrap();
    fs::copy(source.join("README.md"), stage_path.join("README.md")).unwrap();
    ok(Command::new("/usr/bin/python3")
        .arg(script("licences.py"))
        .arg(stage_path.join("THIRD-PARTY-LICENSES.txt"))
        .arg(source)
        .args(["--target", "aarch64-unknown-linux-gnu"])
        .output()
        .unwrap());
    fs::write(
        stage_path.join("nono-needed"),
        format!("{NONO_REQUIRED_VERSION} {NONO_AARCH64_BINARY_SHA256}\n"),
    )
    .unwrap();
    fs::write(
        stage_path.join("pixi-needed"),
        format!("{PIXI_REQUIRED_VERSION} {PIXI_AARCH64_BINARY_SHA256}\n"),
    )
    .unwrap();
    for name in ["sandyard", "sandyard-wall"] {
        fs::copy(programs.join(name), stage_path.join(name)).unwrap();
        fs::set_permissions(stage_path.join(name), fs::Permissions::from_mode(0o755)).unwrap();
    }
    for name in [
        "LICENSE",
        "README.md",
        "THIRD-PARTY-LICENSES.txt",
        "nono-needed",
        "pixi-needed",
    ] {
        fs::set_permissions(stage_path.join(name), fs::Permissions::from_mode(0o644)).unwrap();
    }
    let archive_name = "sandyard-aarch64-linux.tar.gz";
    let tar_path = stage_path.join("archive.tar");
    ok(Command::new("/usr/bin/tar")
        .current_dir(stage_path)
        .args([
            "--format=gnu",
            "--owner=0",
            "--group=0",
            "--numeric-owner",
            &format!("--mtime=@{PACKED_AT}"),
            "-cf",
        ])
        .arg(&tar_path)
        .args([
            "LICENSE",
            "README.md",
            "THIRD-PARTY-LICENSES.txt",
            "nono-needed",
            "pixi-needed",
            "sandyard",
            "sandyard-wall",
        ])
        .output()
        .unwrap());
    let gzipped = Command::new("/usr/bin/gzip")
        .args(["-n", "-9", "-c"])
        .arg(&tar_path)
        .output()
        .unwrap();
    assert!(gzipped.status.success(), "{gzipped:?}");
    let archive = out.join(archive_name);
    fs::write(&archive, gzipped.stdout).unwrap();
    fs::write(
        checksum_file(&archive),
        format!("{}  {archive_name}\n", sha256(&archive)),
    )
    .unwrap();
    archive
}

fn pack(out: &Path, programs: &Path) -> PathBuf {
    #[cfg(target_arch = "aarch64")]
    {
        pack_arm64_archive_in_test(out, programs)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        pack_pc(out, programs)
    }
}

/// The same programs in an archive with other bytes.
fn pack_another(out: &Path, programs: &Path) -> PathBuf {
    let archive = pack(out, programs);
    rewrite_nono_needed(&archive, NONO_REQUIRED_VERSION, NONO_BINARY_SHA256);
    archive
}

fn pack_tool_archive(archive: &Path, tool_bin: &Path, tool_name: &str, member: &str) {
    let stage = tempfile::tempdir_in(archive.parent().unwrap()).unwrap();
    let target = stage.path().join(tool_name);
    fs::copy(tool_bin, &target).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o666)).unwrap();
    ok(Command::new("/usr/bin/tar")
        .current_dir(stage.path())
        .arg("-czf")
        .arg(archive)
        .arg(member)
        .output()
        .unwrap());
}

fn pack_nono_archive(archive: &Path, nono_bin: &Path, member: &str) {
    pack_tool_archive(archive, nono_bin, "nono", member);
}

fn pack_pixi_archive(archive: &Path, pixi_bin: &Path, member: &str) {
    pack_tool_archive(archive, pixi_bin, "pixi", member);
}

fn real_nono_binary() -> PathBuf {
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).parent().unwrap();
    let path = target.join("nono/nono");
    assert!(
        path.is_file(),
        "put nono {NONO_REQUIRED_VERSION} at {path:?}, see the CI file"
    );
    assert_eq!(sha256(&path), NONO_BINARY_SHA256);
    path
}

fn real_pixi_binary() -> PathBuf {
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).parent().unwrap();
    let path = target.join("pixi/pixi");
    assert!(
        path.is_file(),
        "put pixi {PIXI_REQUIRED_VERSION} at {path:?}, see the CI file"
    );
    assert_eq!(sha256(&path), PIXI_BINARY_SHA256);
    path
}

fn rewrite_needed(archive: &Path, needed_file: &str, version: &str, sum: &str) {
    let stage = tempfile::tempdir_in(archive.parent().unwrap()).unwrap();
    ok(Command::new("/usr/bin/tar")
        .arg("-xzf")
        .arg(archive)
        .arg("-C")
        .arg(stage.path())
        .output()
        .unwrap());
    fs::write(stage.path().join(needed_file), format!("{version} {sum}\n")).unwrap();
    ok(Command::new("/usr/bin/tar")
        .current_dir(stage.path())
        .arg("-czf")
        .arg(archive)
        .args([
            "LICENSE",
            "README.md",
            "THIRD-PARTY-LICENSES.txt",
            "nono-needed",
            "pixi-needed",
            "sandyard",
            "sandyard-wall",
        ])
        .output()
        .unwrap());
    fs::write(
        checksum_file(archive),
        format!("{}  {ARCHIVE}\n", sha256(archive)),
    )
    .unwrap();
}

fn rewrite_nono_needed(archive: &Path, nono_version: &str, nono_sum: &str) {
    rewrite_needed(archive, "nono-needed", nono_version, nono_sum);
}

fn rewrite_pixi_needed(archive: &Path, pixi_version: &str, pixi_sum: &str) {
    rewrite_needed(archive, "pixi-needed", pixi_version, pixi_sum);
}

/// The archive of a version with fake programs and matching stand-in nono and pixi checksums.
fn release(home: &Home, version: &str) -> PathBuf {
    let out = home.base().join(format!("release-{version}"));
    let archive = pack(&out, &programs(&home.base(), version));
    rewrite_nono_needed(&archive, NONO_REQUIRED_VERSION, &home.fake_nono_sha256());
    rewrite_pixi_needed(&archive, PIXI_REQUIRED_VERSION, &home.fake_pixi_sha256());
    archive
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
fn the_same_programs_give_the_same_archive() {
    let home = Home::new();
    let base = home.base();
    let programs_a = programs(&base, "a");
    let first = fs::read(pack_pc(&base.join("one"), &programs_a)).unwrap();
    // Other times, also from the caller, and another umask.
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
    let other = pack_pc(&base.join("three"), &programs(&base, "b"));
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
            "pixi-needed",
            "sandyard",
            "sandyard-wall"
        ]
    );
    for line in lines {
        assert_eq!((line[1], line[3], line[4]), ("0/0", "2026-01-01", "00:00"));
    }
    // One source for the version and the checksum of nono and pixi.
    let needed = ok(Command::new("/usr/bin/tar")
        .arg("-xzOf")
        .arg(&second)
        .arg("nono-needed")
        .output()
        .unwrap());
    assert_eq!(
        needed,
        format!("{NONO_REQUIRED_VERSION} {NONO_X86_64_BINARY_SHA256}\n")
    );
    let pixi_needed = ok(Command::new("/usr/bin/tar")
        .arg("-xzOf")
        .arg(&second)
        .arg("pixi-needed")
        .output()
        .unwrap());
    assert_eq!(
        pixi_needed,
        format!("{PIXI_REQUIRED_VERSION} {PIXI_X86_64_BINARY_SHA256}\n")
    );
    // The checksum file names the archive and not a folder of this computer.
    let sum = fs::read_to_string(checksum_file(&second)).unwrap();
    assert_eq!(sum, format!("{}  {ARCHIVE}\n", sha256(&second)));
}

#[test]
fn a_plain_cargo_build_does_not_name_a_source() {
    let home = Home::new();
    let version = ok(home
        .command(env!("CARGO_BIN_EXE_sandyard"))
        .arg("--version")
        .output()
        .unwrap());
    let number = env!("CARGO_PKG_VERSION");
    assert_eq!(version, format!("sandyard {number} (source unknown)\n"));
}

/// A small repository with the real `archive.sh`, and stand-ins for the compiler and the list of licences.
struct Source {
    home: Home,
    first: PathBuf,
    tools: PathBuf,
    commits: std::cell::Cell<u32>,
}

/// The program that the stand-in for cargo makes: what it was told, and what it reads.
const BUILT: &str = "GLIBC_2.34 ";

impl Source {
    fn new() -> Self {
        let home = Home::new();
        let [first, tools] = ["first", "tools"].map(|name| home.base().join(name));
        for file in ["packaging/archive.sh", "src/nono.rs", "src/conda.rs"] {
            fs::create_dir_all(first.join(file).parent().unwrap()).unwrap();
            fs::copy(Path::new(SOURCE).join(file), first.join(file)).unwrap();
        }
        for (file, content) in [
            ("LICENSE", ""),
            ("README.md", "one\n"),
            (".gitignore", "target\n"),
            ("src/main.rs", "one\n"),
            ("tools/orca", "#!/bin/sh\n"),
            ("tests/one.rs", "one\n"),
            ("docs/one.md", "one\n"),
            ("packaging/install.sh", "#!/bin/sh\n"),
            (
                "packaging/program-files.txt",
                "# Comment\n\nLICENSE\npackaging/archive.sh\npackaging/install.sh\n\
                 packaging/program-files.txt\nsrc\ntools/orca\n",
            ),
        ] {
            fs::create_dir_all(first.join(file).parent().unwrap()).unwrap();
            fs::write(first.join(file), content).unwrap();
        }
        fs::create_dir(&tools).unwrap();
        // It reads its files from the folder in which it starts, as the real one does. It writes down the names of
        // the variables that it gets, and the last one that the test has planted would change the program.
        executable(
            &tools.join("cargo"),
            &format!(
                "#!/bin/sh\nif [ \"$1\" = fetch ]; then echo \"$*\" >\"$HOME/fetched\"; exit; fi\n\
                 [ \"$1\" = build ] || exit 1\n\
                 env | cut -d= -f1 | sort >\"$HOME/settings\"\n\
                 while [ \"$1\" != --target-dir ]; do shift; done\nmkdir -p \"$2/release\"\n\
                 for name in sandyard sandyard-wall; do\n\
                 {{ echo \"{BUILT}[$SANDYARD_SOURCE]\"; echo \"${{CARGO_PROFILE_RELEASE_OPT_LEVEL-}}\"; \
                 cat src/main.rs $(cat \"$HOME/reads\" 2>/dev/null) || exit; }} \
                 >\"$2/release/$name\"\ndone\n"
            ),
        );
        executable(&tools.join("python3"), "#!/bin/sh\n: >\"$2\"\n");
        let new = Self {
            home,
            first,
            tools,
            commits: 0.into(),
        };
        new.git(&new.first, &["init", "-q", "-b", "main"]);
        new.commit(&new.first);
        new
    }

    fn git(&self, folder: &Path, words: &[&str]) -> String {
        let mut command = test_git::git_command(folder);
        let names = ["user.name=Test", "user.email=test@example.invalid"];
        command.args(names.iter().flat_map(|name| ["-c", name]));
        // Each commit has another time, which must not reach the archive.
        self.commits.set(self.commits.get() + 1);
        let time = format!("{} +0000", 1_700_000_000 + self.commits.get());
        command.env("GIT_COMMITTER_DATE", time);
        ok(command.args(words).output().unwrap()).trim().to_owned()
    }

    fn commit(&self, folder: &Path) {
        self.git(folder, &["add", "-A"]);
        self.git(folder, &["commit", "-q", "--allow-empty", "-m", "change"]);
    }

    fn script(&self, folder: &Path) -> Command {
        let mut command = self.home.command("/bin/sh");
        command.arg(folder.join("packaging/archive.sh"));
        command.env("PATH", format!("{}:{SYSTEM_PATH}", self.tools.display()));
        // The archive must not take the word of whoever builds it.
        command.env("SANDYARD_SOURCE", "planted");
        command.env("SOURCE_DATE_EPOCH", "1700000000");
        command
    }

    fn run(&self, folder: &Path, out: &str) -> Output {
        let out = self.home.base().join(out);
        self.script(folder).arg(out).output().unwrap()
    }

    /// The source that the built program names, and its archive.
    fn build(&self, folder: &Path, out: &str) -> (String, Vec<u8>) {
        ok(self.run(folder, out));
        self.built(out)
    }

    fn built(&self, out: &str) -> (String, Vec<u8>) {
        let archive = self.home.base().join(out).join(ARCHIVE);
        let mut tar = Command::new("/usr/bin/tar");
        tar.arg("-xzOf").arg(&archive).arg("sandyard");
        let program = ok(tar.output().unwrap());
        let source = program.lines().next().unwrap().strip_prefix(BUILT).unwrap();
        (source.to_owned(), fs::read(archive).unwrap())
    }

    fn digest(&self, folder: &Path) -> String {
        let digest = ok(self.script(folder).arg("--source").output().unwrap());
        assert_eq!(digest.len(), 41, "{digest}");
        digest.trim().to_owned()
    }

    fn refuses(&self, folder: &Path, out: &str, reason: &str) {
        let output = self.run(folder, out);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let said = text(&output.stderr);
        assert!(said.contains(reason), "{said}");
        let left = self.home.base().join(out);
        assert!(!left.exists() || names(&left).is_empty(), "{out}");
    }
}

/// A commit that changes only tests and pages must not make every check of the installed program start anew.
#[test]
fn two_commits_with_the_same_program_files_give_the_same_archive() {
    let it = Source::new();
    let digest = it.digest(&it.first);
    let (source, archive) = it.build(&it.first, "out-1");
    assert_eq!(source, format!("[{}]", &digest[..12]));
    assert_eq!(
        fs::read_to_string(it.home.home().join("fetched")).unwrap(),
        "fetch --locked --target x86_64-unknown-linux-gnu\n"
    );
    let one = it.git(&it.first, &["rev-parse", "HEAD"]);
    fs::write(it.first.join("tests/one.rs"), "two\n").unwrap();
    fs::write(it.first.join("docs/one.md"), "two\n").unwrap();
    fs::write(it.first.join("README.md"), "two\n").unwrap();
    fs::write(it.first.join("tests/new.rs"), "new\n").unwrap();
    it.commit(&it.first);
    assert_ne!(it.git(&it.first, &["rev-parse", "HEAD"]), one);
    assert_eq!(it.digest(&it.first), digest);
    assert!(it.build(&it.first, "out-2") == (source.clone(), archive.clone()));
    // Installers up to 0.6 want this name in the archive. The text is always the same, and says where the pages are.
    let packed = it.home.base().join("out-2").join(ARCHIVE);
    let mut tar = Command::new("/usr/bin/tar");
    let readme = ok(tar
        .arg("-xzOf")
        .arg(packed)
        .arg("README.md")
        .output()
        .unwrap());
    assert!(readme.contains("<https://github.com/atlas-shipyard/sandyard/tree/main/docs>\n"));

    // One changed byte in a file of the program, and in the ones that the archive does not hold.
    let mut seen = vec![digest.clone()];
    for file in ["src/main.rs", "packaging/install.sh", "tools/orca"] {
        let good = fs::read(it.first.join(file)).unwrap();
        let mut bytes = good.clone();
        *bytes.last_mut().unwrap() = b' ';
        fs::write(it.first.join(file), bytes).unwrap();
        it.commit(&it.first);
        let changed = it.digest(&it.first);
        assert!(!seen.contains(&changed), "{file}");
        let (source, other) = it.build(&it.first, "out-other");
        assert_eq!(source, format!("[{}]", &changed[..12]), "{file}");
        assert!(other != archive, "{file}");
        seen.push(changed);
        fs::write(it.first.join(file), good).unwrap();
        it.commit(&it.first);
    }
    assert!(it.build(&it.first, "out-back") == (source, archive));
}

/// Otherwise two commits with the same digest could give two programs.
#[test]
fn a_file_that_the_list_does_not_name_stops_the_build() {
    let it = Source::new();
    let list = it.first.join("packaging/program-files.txt");
    let good = fs::read_to_string(&list).unwrap();
    let commit = |text: &str| {
        fs::write(&list, text).unwrap();
        it.commit(&it.first);
    };
    // The compiler reads a file that Git has and the list has not.
    fs::write(it.first.join("extra.txt"), "extra\n").unwrap();
    it.commit(&it.first);
    let reads = it.home.home().join("reads");
    fs::write(&reads, "extra.txt").unwrap();
    let output = it.run(&it.first, "read");
    assert!(!output.status.success(), "{output:?}");
    assert!(text(&output.stderr).contains("extra.txt: No such file"));
    assert!(names(&it.home.base().join("read")).is_empty());
    // Control: with its name in the list it is there.
    commit(&format!("{good}extra.txt\n"));
    it.build(&it.first, "read");
    fs::remove_file(reads).unwrap();
    // A file that is packed.
    commit(&good.replace("LICENSE\n", ""));
    it.refuses(&it.first, "packed", "LICENSE': No such file");
    // The script, which decides how the program is built, and the list.
    commit(&good.replace("src\n", "src/gone\n"));
    it.refuses(&it.first, "gone", "names src/gone, and ");
    commit(&format!("{good}src/*.rs\n"));
    it.refuses(&it.first, "pattern", "Cannot read the names in ");
    commit(&good);
    // Nobody could follow a link to the file that was built.
    symlink("main.rs", it.first.join("src/link.rs")).unwrap();
    it.commit(&it.first);
    it.refuses(&it.first, "link", "names a link or a submodule");
    fs::remove_file(it.first.join("src/link.rs")).unwrap();
    it.commit(&it.first);
    it.build(&it.first, "good");
}

/// The digest does not name them, so the same digest could stand for another program.
#[test]
fn no_setting_of_the_caller_or_of_cargo_reaches_the_build() {
    let it = Source::new();
    let good = it.build(&it.first, "good");
    let out = it.home.base().join("planted");
    let mut command = it.script(&it.first);
    command.arg(&out).envs([
        ("CARGO_PROFILE_RELEASE_OPT_LEVEL", "0"),
        ("CARGO_BUILD_RUSTC_WRAPPER", "/planted"),
        ("CARGO_ENCODED_RUSTFLAGS", "-Cplanted"),
        ("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER", "/planted"),
        ("RUSTC", "/planted"),
        ("RUSTC_WRAPPER", "/planted"),
        ("RUSTFLAGS", "-Cplanted"),
        ("RUSTUP_TOOLCHAIN", "planted"),
        ("CC", "/planted"),
        ("CFLAGS", "-DPLANTED"),
        ("LDFLAGS", "-Lplanted"),
        ("LIBRARY_PATH", "/planted"),
        ("CPATH", "/planted"),
        ("PLANTED", "1"),
        // These may come through: they say how to reach the network, and how many jobs run.
        ("HTTPS_PROXY", "http://127.0.0.1:9"),
        ("CARGO_BUILD_JOBS", "2"),
    ]);
    ok(command.output().unwrap());
    assert!(it.built("planted") == good);
    // The shell of the stand-in adds PWD, and some shells the last two.
    let settings = fs::read_to_string(it.home.home().join("settings")).unwrap();
    let mut names: Vec<_> = settings.lines().collect();
    names.retain(|name| !["PWD", "OLDPWD", "SHLVL", "_"].contains(name));
    let expected = [
        "CARGO_BUILD_JOBS",
        "CARGO_ENCODED_RUSTFLAGS",
        "HOME",
        "HTTPS_PROXY",
        "LC_ALL",
        "PATH",
        "SANDYARD_SOURCE",
        "SOURCE_DATE_EPOCH",
    ];
    assert_eq!(names, expected);

    // cargo reads settings in each folder above the one where it starts, and in its own.
    let base = it.home.base();
    let own = base.join("own-cargo");
    for folder in [
        it.first.join("target/.cargo"),
        it.first.join(".cargo"),
        base.join(".cargo"),
        it.home.home().join(".cargo"),
        own.clone(),
    ] {
        for name in ["config.toml", "config"] {
            let settings = folder.join(name);
            fs::create_dir_all(&folder).unwrap();
            fs::write(&settings, "[profile.release]\nopt-level = 0\n").unwrap();
            let mut command = it.script(&it.first);
            command.arg(base.join("settings"));
            if folder == own {
                command.env("CARGO_HOME", &own);
            }
            let output = command.output().unwrap();
            assert_eq!(output.status.code(), Some(1), "{settings:?}: {output:?}");
            let reason = format!("cargo would read {}, ", settings.display());
            assert!(text(&output.stderr).contains(&reason), "{output:?}");
            assert!(crate::names(&base.join("settings")).is_empty());
            fs::remove_file(settings).unwrap();
        }
    }
    assert!(it.build(&it.first, "again") == good);
}

/// The name of the source must be the same in every checkout to give the same archive.
#[test]
fn a_build_names_its_source_and_says_when_it_was_changed() {
    let it = Source::new();
    let base = it.home.base();
    let first = &it.first;
    let digest = it.digest(first);
    let (source, archive) = it.build(first, "out-1");

    // Another checkout of the same commit: with a tag, and with a file that Git does not know.
    let second = base.join("second");
    it.git(&base, &["clone", "-q", first.to_str().unwrap(), "second"]);
    it.git(&second, &["tag", "v9"]);
    fs::write(second.join("notes.txt"), "").unwrap();
    fs::write(second.join("src/notes.txt"), "").unwrap();
    assert!(it.build(&second, "out-2") == (source.clone(), archive.clone()));

    // The public commit has another number. Only its recorded source and tree can reproduce this build.
    let tree = it.git(first, &["rev-parse", "HEAD^{tree}"]);
    let record = format!("Sandyard-source: {} {digest} {tree}", "a".repeat(12));
    let rebuild = |out: &str| {
        let mut command = it.script(first);
        command.arg(base.join(out)).arg("--reproduce");
        command.output().unwrap()
    };
    let public = |record: &str| {
        let words = ["commit", "--allow-empty", "-qm", "Public", "-m", record];
        it.git(first, &words);
    };
    public(&record);
    ok(rebuild("rebuilt"));
    assert!(it.built("rebuilt").1 == archive);
    let stale = "Check out the published release commit to reproduce its archive.\n";
    let dirty = "Rebuilding a release needs a clean Git checkout.\n";
    let fails = |out: &str, reason: &str| {
        let output = rebuild(out);
        assert_eq!(output.status.code(), Some(1), "{out}");
        assert_eq!(text(&output.stderr), reason, "{out}");
    };
    public(&record.replace(&digest, &"b".repeat(40)));
    fails("another source", stale);
    // Also a page, because the record is about the whole tree.
    fs::write(first.join("docs/one.md"), "changed").unwrap();
    fails("dirty", dirty);
    it.git(first, &["commit", "-qam", "Another tree", "-m", &record]);
    fails("stale", stale);

    // An ordinary commit has no record. It is a release when the tag of its own version leads to it.
    let version = |number: &str| {
        let words = format!("[package]\nname = \"sandyard\"\nversion = \"{number}\"\n");
        fs::write(first.join("Cargo.toml"), words).unwrap();
        it.commit(first);
    };
    let elsewhere = "The tag v9.1.0 does not lead to this commit. \
                     Fetch the tags and check out v9.1.0, as docs/install.md says.\n";
    version("9.1.0");
    fails("no tag", elsewhere);
    it.git(first, &["tag", "v9.1.0"]);
    ok(rebuild("tagged"));
    assert!(it.built("tagged").1 == archive);
    fs::write(first.join("docs/one.md"), "later").unwrap();
    it.commit(first);
    fails("after the tag", elsewhere);
    // No tag makes a wrong record right.
    public(&record.replace(&digest, &"b".repeat(40)));
    it.git(first, &["tag", "-f", "v9.1.0"]);
    fails("a tag on a wrong record", stale);
    version("9.2.0-dev");
    it.git(first, &["tag", "v9.2.0-dev"]);
    fails(
        "no release",
        "This commit has the version 9.2.0-dev, which is no release. Check out the tag of a release.\n",
    );

    // A caller running inside the first checkout must not stamp its source on the second.
    fs::write(first.join("src/main.rs"), "other\n").unwrap();
    it.commit(first);
    let inherited = base.join("inherited");
    ok(it
        .script(&second)
        .arg(&inherited)
        .env("GIT_DIR", first.join(".git"))
        .env("GIT_WORK_TREE", first)
        .env("GIT_INDEX_FILE", first.join(".git/index"))
        .output()
        .unwrap());
    assert!(it.built("inherited").1 == archive);

    // A changed test is no other program. A changed file of the program is not in the commit, and it says so.
    fs::write(second.join("tests/one.rs"), "changed").unwrap();
    assert!(it.build(&second, "out-3") == (source.clone(), archive.clone()));
    for file in ["LICENSE", "tools/orca"] {
        fs::write(second.join(file), "changed").unwrap();
        let (says, _) = it.build(&second, "out-4");
        assert_eq!(says, format!("[{}, changed]", &digest[..12]), "{file}");
        it.git(&second, &["checkout", "-q", "--", file]);
    }
    fs::write(second.join("src/main.rs"), "changed\n").unwrap();
    it.commit(&second);
    let (says, other) = it.build(&second, "out-5");
    assert_eq!(says, format!("[{}]", &it.digest(&second)[..12]));
    assert!(says != source && other != archive);

    // A setting of Git on this computer that changes the files on their way out.
    let attributes = second.join(".git/info/attributes");
    fs::write(&attributes, "src/main.rs filter=other\n").unwrap();
    it.git(&second, &["config", "filter.other.smudge", "tr c C"]);
    it.refuses(&second, "filter", "are not those of the commit");
    fs::remove_file(attributes).unwrap();

    // When Git cannot say what the source is, or what was changed, there is no archive.
    let stops = |what: &str| {
        let output = it.run(&second, what);
        assert!(!output.status.success(), "{what}: {output:?}");
        assert!(!base.join(what).join(ARCHIVE).exists(), "{what}");
    };
    let index = second.join(".git/index");
    let good = fs::read(&index).unwrap();
    fs::write(&index, "no index").unwrap();
    stops("index");
    fs::write(&index, good).unwrap();
    for word in [
        "rev-parse",
        "status",
        "ls-tree",
        "cat-file",
        "archive",
        "hash-object",
    ] {
        let script = format!(
            "#!/bin/sh\ncase \" $* \" in *\" {word} \"*) exit 1 ;; esac\nexec /usr/bin/git \"$@\"\n"
        );
        executable(&it.tools.join("git"), &script);
        stops(word);
    }
    fs::remove_file(it.tools.join("git")).unwrap();
    assert!(it.build(&second, "out-again") == (says, other));

    // Sources without a repository, below the repository of something else.
    fs::remove_dir_all(second.join(".git")).unwrap();
    it.git(&base, &["init", "-q", "-b", "main"]);
    it.git(&base, &["commit", "-q", "--allow-empty", "-m", "other"]);
    assert_eq!(it.build(&second, "out-6").0, "[]");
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
    let real_nono = real_nono_binary();
    let real_pixi = real_pixi_binary();
    // Build a nono release archive that also carries an extra file, as upstream releases may.
    let nono_stage = home.base().join("nono-upstream");
    fs::create_dir(&nono_stage).unwrap();
    fs::copy(&real_nono, nono_stage.join("nono")).unwrap();
    fs::write(nono_stage.join("README-UPSTREAM.txt"), "extra file\n").unwrap();
    let nono_archive = home.base().join("nono-upstream.tar.gz");
    ok(Command::new("/usr/bin/tar")
        .current_dir(&nono_stage)
        .arg("-czf")
        .arg(&nono_archive)
        .args(["nono", "README-UPSTREAM.txt"])
        .output()
        .unwrap());
    let nono_bytes = fs::read(&nono_archive).unwrap();
    let nono_path = format!("/v{NONO_REQUIRED_VERSION}/{NONO_ARCHIVE_NAME}");
    let pixi_stage = home.base().join("pixi-upstream");
    fs::create_dir(&pixi_stage).unwrap();
    fs::copy(&real_pixi, pixi_stage.join("pixi")).unwrap();
    let pixi_archive = home.base().join("pixi-upstream.tar.gz");
    ok(Command::new("/usr/bin/tar")
        .current_dir(&pixi_stage)
        .arg("-czf")
        .arg(&pixi_archive)
        .args(["pixi"])
        .output()
        .unwrap());
    let pixi_bytes = fs::read(&pixi_archive).unwrap();
    let pixi_path = format!("/v{PIXI_REQUIRED_VERSION}/{PIXI_ARCHIVE_NAME}");
    let mirror = Mirror::new(
        &home,
        vec![entry(nono_path, &nono_bytes), entry(pixi_path, &pixi_bytes)],
    );

    for name in [".profile", ".bashrc", ".zshrc"] {
        fs::write(home.home().join(name), "the owner's\n").unwrap();
    }
    let said = ok(home
        .installer()
        .arg(&archive)
        .env("PATH", mirror.path())
        .output()
        .unwrap());

    // Verify the exact official nono and pixi download URLs were requested over HTTPS.
    let asked = mirror.asked();
    assert_eq!(asked.lines().count(), 2, "{asked}");
    let expected_url = format!(
        "https://github.com/nolabs-ai/nono/releases/download/v{NONO_REQUIRED_VERSION}/\
         {NONO_ARCHIVE_NAME}"
    );
    let expected_pixi_url = format!(
        "https://github.com/prefix-dev/pixi/releases/download/v{PIXI_REQUIRED_VERSION}/\
         {PIXI_ARCHIVE_NAME}"
    );
    assert!(asked.contains(&expected_url), "{asked}");
    assert!(asked.contains(&expected_pixi_url), "{asked}");
    assert!(
        asked.contains("--proto =https --proto-redir =https"),
        "{asked}"
    );
    mirror.clear_asked();

    // The program is found through both links, with the helper, nono and pixi beside it.
    let version = ok(home.command(home.link()).arg("--version").output().unwrap());
    assert!(version.starts_with("sandyard "), "{version}");
    let installed = fs::canonicalize(home.link()).unwrap();
    let folder = installed.parent().unwrap();
    assert!(folder.starts_with(home.lib()));
    assert_eq!(
        fs::read(folder.join("sandyard-wall")).unwrap(),
        fs::read(env!("CARGO_BIN_EXE_sandyard-wall")).unwrap()
    );
    assert_eq!(
        fs::read(folder.join("nono")).unwrap(),
        fs::read(&real_nono).unwrap()
    );
    assert_eq!(
        fs::read(folder.join("pixi")).unwrap(),
        fs::read(&real_pixi).unwrap()
    );
    for tool in ["nono", "pixi"] {
        assert_eq!(
            fs::metadata(folder.join(tool))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o755
        );
    }
    assert!(!folder.join("README-UPSTREAM.txt").exists());
    open_root_dir(&folder.join("root")).unwrap();

    let bin = home.home().join(".local/bin");
    assert!(
        said.contains(&format!("Add {} to your PATH.", bin.display())),
        "{said}"
    );
    assert!(
        said.contains("For this terminal: export PATH=\"$HOME/.local/bin:$PATH\""),
        "{said}"
    );
    assert!(
        said.contains(&format!(
            "Until then, start Sandyard as {}.",
            home.link().display()
        )),
        "{said}"
    );
    assert!(
        said.contains(&format!(
            "nono {NONO_REQUIRED_VERSION} is checked and installed beside it."
        )),
        "{said}"
    );
    assert!(
        said.contains(&format!(
            "pixi {PIXI_REQUIRED_VERSION} is checked and installed beside it."
        )),
        "{said}"
    );
    assert!(!said.contains("needs nono"), "{said}");
    assert!(!said.contains("nothing downloads it"), "{said}");
    let ubuntu = fs::read_to_string("/etc/os-release")
        .unwrap()
        .lines()
        .any(|line| line == "ID=ubuntu");
    let setup = if ubuntu {
        said.contains(&format!("Then run '{} setup'", home.link().display()))
    } else {
        !said.contains("sandyard setup")
    };
    assert!(setup, "{said}");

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

    // With the folder in PATH there is nothing to say about it, and the verified nono is reused
    // without fetching it again.
    let path = format!("{}:{}", bin.display(), mirror.path());
    let said = ok(home
        .installer()
        .arg(&archive)
        .env("PATH", path)
        .output()
        .unwrap());
    assert!(!said.contains("to your PATH"), "{said}");
    let ubuntu = fs::read_to_string("/etc/os-release")
        .unwrap()
        .lines()
        .any(|line| line == "ID=ubuntu");
    assert_eq!(
        said.contains("Then run 'sandyard setup', also after every update."),
        ubuntu,
        "{said}"
    );
    assert!(
        said.contains("Your yards, settings and logs are as before."),
        "{said}"
    );
    assert!(
        mirror.asked().is_empty(),
        "nono should be reused when current/nono already matches nono-needed"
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
fn a_missing_path_folder_says_how_to_add_it() {
    let home = Home::new();
    let said = ok(home.install(release(&home, "new")));
    assert!(
        said.contains(&format!(
            "Add {} to your PATH.",
            home.link().parent().unwrap().display()
        )),
        "{said}"
    );
    assert!(
        said.contains("For this terminal: export PATH=\"$HOME/.local/bin:$PATH\""),
        "{said}"
    );
    assert!(
        said.contains(&format!(
            "Until then, start Sandyard as {}.",
            home.link().display()
        )),
        "{said}"
    );
    let ubuntu = fs::read_to_string("/etc/os-release")
        .unwrap()
        .lines()
        .any(|line| line == "ID=ubuntu");
    let setup = if ubuntu {
        said.contains(&format!("Then run '{} setup'", home.link().display()))
    } else {
        !said.contains("sandyard setup")
    };
    assert!(setup, "{said}");

    let path = format!("{}:{SYSTEM_PATH}", home.link().parent().unwrap().display());
    let said = ok(home
        .installer()
        .arg(release(&home, "newer"))
        .arg(home.fake_nono())
        .arg(home.fake_pixi())
        .env("PATH", path)
        .output()
        .unwrap());
    assert!(!said.contains("to your PATH"), "{said}");
    assert_eq!(
        said.contains("Then run 'sandyard setup', also after every update."),
        ubuntu,
        "{said}"
    );
}

fn shell_word(word: &str) -> String {
    if word
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "/._+@%,:=-".contains(c))
    {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

fn after_install(home: &Home, path: &str) -> String {
    ok(home
        .installer()
        .arg(release(home, "new"))
        .arg(home.fake_nono())
        .arg(home.fake_pixi())
        .env("PATH", path)
        .output()
        .unwrap())
}

fn ubuntu() -> bool {
    fs::read_to_string("/etc/os-release")
        .unwrap()
        .lines()
        .any(|line| line == "ID=ubuntu")
}

/// The installer and the quick starts send to `sandyard setup` on every Ubuntu that Sandyard
/// accepts, however its os-release quotes the name, and on no other system.
#[test]
fn every_spelling_of_ubuntu_is_sent_to_setup() {
    let found = |file: &str| -> String {
        let text = fs::read_to_string(Path::new(SOURCE).join(file)).unwrap();
        let lines: Vec<_> = text
            .lines()
            .map(str::trim)
            .filter(|line| line.contains("/etc/os-release; then"))
            .collect();
        assert_eq!(lines.len(), 1, "{file}: {lines:?}");
        lines[0].to_owned()
    };
    // The test of each place, between `if` and `; then`.
    let test = |line: &str| -> String {
        let line = line.strip_prefix("if ").unwrap_or_else(|| panic!("{line}"));
        line.split_once("; then").unwrap().0.to_owned()
    };
    let literal = found("packaging/release.py");
    let release = ok(Command::new("python3")
        .args([
            "-c",
            "import ast, sys; print(ast.literal_eval(sys.argv[1]))",
        ])
        .arg(literal.strip_suffix(',').unwrap())
        .output()
        .unwrap());
    let condition = test(release.trim_end());
    // `docs/index.html` gives Ubuntu its own install tab that calls `sandyard setup` directly.
    let index_html = fs::read_to_string(Path::new(SOURCE).join("docs/index.html")).unwrap();
    let ubuntu_panel = index_html
        .split_once("data-os=\"ubuntu\"")
        .unwrap()
        .1
        .split_once("</div>")
        .unwrap()
        .0;
    assert!(ubuntu_panel.contains("sandyard setup"), "{ubuntu_panel}");
    assert!(!index_html.contains("grep -qx 'ID=ubuntu'"));
    // `docs/install.md` calls `sandyard setup` directly (a no-op outside Ubuntu), and
    // `packaging/install.sh` checks the parsed `os_id` via `parse_os_release`.
    let install_doc = fs::read_to_string(Path::new(SOURCE).join("docs/install.md")).unwrap();
    assert!(
        install_doc
            .lines()
            .any(|line| line.trim() == "sandyard setup")
    );
    let install_sh = fs::read_to_string(Path::new(SOURCE).join("packaging/install.sh")).unwrap();
    assert!(
        install_sh
            .lines()
            .any(|line| line.trim() == r#"if [ "$os_id" = ubuntu ]; then"#)
    );

    let shared = Home::new();
    let shared_archive = self::release(&shared, "ubuntu");
    let shared_nono = shared.fake_nono();
    let shared_pixi = shared.fake_pixi();
    let uname_pc =
        "#!/bin/sh\nif [ \"$1\" = -m ]; then echo x86_64; else exec /usr/bin/uname \"$@\"; fi\n";
    let getconf_pc = "#!/bin/sh\ncase \"$1\" in LONG_BIT) echo 64 ;; PAGESIZE) echo 4096 ;; esac\n";

    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let os_release = dir.path().join("os-release");
    for text in [
        "ID=ubuntu\nVERSION_ID=24.04",
        "ID=\"ubuntu\"\nVERSION_ID=\"24.04\"",
        "ID='ubuntu'\nVERSION_ID='26.04'",
        "ID=debian\nVERSION_ID=13",
        "ID=pop\nID_LIKE=ubuntu\nVERSION_ID=24.04",
        "ID=arch",
        "ID=ubuntu\nVERSION_ID=22.04",
    ] {
        fs::write(&os_release, text).unwrap();
        let (supported, accepted) = match check_supported_system(&os_release).status {
            ProbeStatus::Pass { detail } => (true, detail.starts_with("ubuntu ")),
            _ => (false, false),
        };
        let sent = Command::new("/bin/sh")
            .arg("-c")
            .arg(condition.replace("/etc/os-release", "\"$1\""))
            .arg("sh")
            .arg(&os_release)
            .status()
            .unwrap();
        // The pages send every Ubuntu to setup. The installer also looks at the version.
        if !text.ends_with("22.04") {
            assert_eq!(sent.code(), Some(if accepted { 0 } else { 1 }), "{text}");
        }

        // Exercise the actual installer advice on the same os-release input.
        let home = Home::new();
        let os_file = home.base().join("os-release");
        fs::write(&os_file, text).unwrap();
        let wsl_rel = home.base().join("kernel-osrelease");
        let wsl_ver = home.base().join("proc-version");
        fs::write(&wsl_rel, "6.8.0-51-generic\n").unwrap();
        fs::write(&wsl_ver, "Linux version 6.8.0-51-generic\n").unwrap();
        let patched = patch_installer(&install_sh, &os_file, &wsl_rel, &wsl_ver, false);
        let test_script = home.base().join("install.sh");
        fs::write(&test_script, patched).unwrap();
        let bin = home.base().join("bin");
        fs::create_dir_all(&bin).unwrap();
        executable(&bin.join("uname"), uname_pc);
        executable(&bin.join("getconf"), getconf_pc);
        let path = format!("{}:{SYSTEM_PATH}", bin.display());
        let out = home
            .command("/bin/sh")
            .arg(&test_script)
            .args([&shared_archive, &shared_nono, &shared_pixi])
            .env("PATH", &path)
            .output()
            .unwrap();
        let said = ok(out);
        let ready = said.contains("says whether this computer is ready.");
        assert_eq!(ready, supported, "{text}:\n{said}");
        let refused = said.contains("This system is not supported, so no yard starts here.");
        assert_eq!(refused, !supported, "{text}:\n{said}");
        let told_setup = said.contains("setup', also after every update.")
            || said.contains("setup, also after every update.");
        assert_eq!(told_setup, accepted, "{text}:\n{said}");
        if !accepted {
            assert!(
                !said.contains("also after every update."),
                "{text}:\n{said}"
            );
        }
    }
}

fn assert_printed_command_runs(home: &Home, said: &str, cmd: &str) {
    if cmd == "sandyard" {
        assert!(
            said.contains("Then 'sandyard check' says whether this computer is ready."),
            "{said}"
        );
        if ubuntu() {
            assert!(
                said.contains("Then run 'sandyard setup', also after every update."),
                "{said}"
            );
        }
        return;
    }
    let start = format!("start Sandyard as {cmd}.");
    let check = if cmd.starts_with('\'') {
        format!("Then {cmd} check says whether this computer is ready.")
    } else {
        format!("Then '{cmd} check' says whether this computer is ready.")
    };
    if said.contains("to your PATH") {
        assert!(said.contains(&start), "{said}");
    }
    assert!(said.contains(&check), "{said}");
    if ubuntu() {
        let setup = if cmd.starts_with('\'') {
            format!("Then run {cmd} setup, also after every update.")
        } else {
            format!("Then run '{cmd} setup', also after every update.")
        };
        assert!(said.contains(&setup), "{said}");
    }
    let ran = Command::new("/bin/sh")
        .env_clear()
        .env("HOME", home.home())
        .env("PATH", SYSTEM_PATH)
        .args(["-c", &format!("{cmd} --version")])
        .output()
        .unwrap();
    assert!(ran.status.success(), "{ran:?} from {cmd}");
}

#[test]
fn the_command_after_install_works_when_path_lacks_the_folder() {
    let home = Home::new();
    let said = after_install(&home, SYSTEM_PATH);
    let cmd = shell_word(&home.link().display().to_string());
    assert_printed_command_runs(&home, &said, &cmd);
    assert!(!said.contains("Then 'sandyard check'"), "{said}");
}

#[test]
fn the_command_after_install_works_when_another_sandyard_comes_first() {
    let home = Home::new();
    ok(home.install(release(&home, "old")));
    let other = home.base().join("other-bin");
    fs::create_dir(&other).unwrap();
    executable(&other.join("sandyard"), "#!/bin/sh\necho other-sandyard\n");
    let path = format!(
        "{}:{}:{SYSTEM_PATH}",
        other.display(),
        home.link().parent().unwrap().display()
    );
    let said = after_install(&home, &path);
    assert!(
        said.contains(&format!(
            "Your shell finds another program first: {}",
            other.join("sandyard").display()
        )),
        "{said}"
    );
    let cmd = shell_word(&home.link().display().to_string());
    assert_printed_command_runs(&home, &said, &cmd);
    assert!(!said.contains("'sandyard check'"), "{said}");
    assert!(!said.contains("'sandyard setup'"), "{said}");
}

#[test]
fn the_command_after_install_works_when_home_has_a_colon() {
    // A colon in HOME makes the PATH check see the install folder as two entries. Then
    // `command -v sandyard` finds nothing, and the script must still not say `sandyard`.
    let home = Home::named("home:colon");
    let path = format!("{}:{SYSTEM_PATH}", home.link().parent().unwrap().display());
    let said = after_install(&home, &path);
    let cmd = shell_word(&home.link().display().to_string());
    assert_printed_command_runs(&home, &said, &cmd);
    assert!(!said.contains("Then 'sandyard check'"), "{said}");
    assert!(!said.contains("Then 'sandyard setup'"), "{said}");
}

#[test]
fn the_command_after_install_works_when_home_has_a_space() {
    let home = Home::named("home with space");
    let said = after_install(&home, SYSTEM_PATH);
    let cmd = shell_word(&home.link().display().to_string());
    assert!(cmd.starts_with('\''), "{cmd}");
    assert_printed_command_runs(&home, &said, &cmd);
}

#[test]
fn the_command_after_install_works_when_home_has_a_single_quote() {
    let home = Home::named("home's");
    let said = after_install(&home, SYSTEM_PATH);
    let cmd = shell_word(&home.link().display().to_string());
    assert!(cmd.contains("'\\''"), "{cmd}");
    assert_printed_command_runs(&home, &said, &cmd);
}

#[test]
fn a_long_quoted_command_points_to_the_install_page() {
    let home = Home::named(&format!("home with space {}", "x".repeat(80)));
    let said = after_install(&home, SYSTEM_PATH);
    assert!(
        said.contains("as the install page says, under After the installation."),
        "{said}"
    );
    assert!(
        said.contains("Then check as the install page says, under After the installation."),
        "{said}"
    );
    if ubuntu() {
        assert!(
            said.contains("Then run setup as the install page says, under After the installation."),
            "{said}"
        );
    }
}

#[test]
fn home_must_be_the_home_folder() {
    let home = Home::new();
    let archive = release(&home, "new");
    let reason = "HOME is not set to your home folder. Log in as your own user in a normal session, then run this again.";
    for value in [None, Some(""), Some("relative")] {
        let mut command = home.installer();
        command
            .arg(&archive)
            .arg(home.fake_nono())
            .arg(home.fake_pixi());
        match value {
            Some(value) => {
                command.env("HOME", value);
            }
            None => {
                command.env_remove("HOME");
            }
        }
        refused(command.output().unwrap(), reason);
        assert!(!home.lib().exists());
    }
}

#[test]
fn a_missing_sha256sum_is_named() {
    let home = Home::new();
    let archive = release(&home, "new");
    let output = home
        .installer()
        .arg(&archive)
        .arg(home.fake_nono())
        .arg(home.fake_pixi())
        .env("PATH", home.path_without("sha256sum"))
        .output()
        .unwrap();
    refused(
        output,
        "This script needs sha256sum. Install it, then run this again. Nothing was changed.",
    );
    assert!(!home.lib().exists());
}

#[test]
fn a_missing_curl_is_named() {
    let home = Home::new();
    let output = home
        .installer()
        .arg("https://release.test/sandyard-x86_64-linux.tar.gz")
        .env("PATH", home.path_without("curl"))
        .output()
        .unwrap();
    refused(
        output,
        "This script needs curl to download. Install curl, then run this again. Nothing was changed.",
    );
    assert!(!home.lib().exists());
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
        "pixi-needed",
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
    // Two distinct stand-ins of nono so the test verifies reuse vs replacement on upgrade.
    let nono_one = home.base().join("nono-one");
    fs::write(&nono_one, "stand-in of nono 9.9.9\n").unwrap();
    let nono_one_tar = home.base().join("nono-9.9.9.tar.gz");
    pack_nono_archive(&nono_one_tar, &nono_one, "nono");

    let nono_two = home.base().join("nono-two");
    fs::write(&nono_two, "stand-in of nono 9.9.10\n").unwrap();
    let nono_two_tar = home.base().join("nono-9.9.10.tar.gz");
    pack_nono_archive(&nono_two_tar, &nono_two, "./nono");

    let archive_one = release(&home, "one");
    rewrite_nono_needed(&archive_one, "9.9.9", &sha256(&nono_one));
    let archive_two = release(&home, "two");
    rewrite_nono_needed(&archive_two, "9.9.10", &sha256(&nono_two));

    let bytes_one = fs::read(&nono_one_tar).unwrap();
    let bytes_two = fs::read(&nono_two_tar).unwrap();
    let pixi_bytes = fs::read(home.fake_pixi()).unwrap();
    let mirror = Mirror::new(
        &home,
        vec![
            entry(
                format!("/v9.9.9/nono-v9.9.9-{HOST_ARCH}-unknown-linux-gnu.tar.gz"),
                &bytes_one,
            ),
            entry(
                format!("/v9.9.10/nono-v9.9.10-{HOST_ARCH}-unknown-linux-gnu.tar.gz"),
                &bytes_two,
            ),
            entry(
                format!("/v{PIXI_REQUIRED_VERSION}/{PIXI_ARCHIVE_NAME}"),
                &pixi_bytes,
            ),
        ],
    );
    let run_install = |arc: &Path| {
        home.installer()
            .arg(arc)
            .env("PATH", mirror.path())
            .output()
            .unwrap()
    };

    let said = ok(run_install(&archive_one));
    let beside = home.lib().join("current/nono");
    assert_eq!(fs::read(&beside).unwrap(), fs::read(&nono_one).unwrap());
    assert!(
        said.contains("nono 9.9.9 is checked and installed beside it."),
        "{said}"
    );
    assert_eq!(mirror.asked().lines().count(), 2);

    // Reinstalling a release that needs the same nono and pixi keeps both without fetching again.
    let said = ok(run_install(&archive_one));
    assert_eq!(fs::read(&beside).unwrap(), fs::read(&nono_one).unwrap());
    assert!(
        said.contains("nono 9.9.9 is checked and installed beside it."),
        "{said}"
    );
    assert_eq!(mirror.asked().lines().count(), 2);

    // An explicit NONO argument is checked rather than silently skipped in favour of current/nono.
    refused(
        home.installer()
            .arg(&archive_one)
            .arg(&nono_two_tar)
            .output()
            .unwrap(),
        "nono does not have the checksum",
    );
    assert_eq!(fs::read(&beside).unwrap(), fs::read(&nono_one).unwrap());

    // The next release wants another nono version: the old one is replaced by the newly checked one.
    let said = ok(run_install(&archive_two));
    assert_eq!(fs::read(&beside).unwrap(), fs::read(&nono_two).unwrap());
    assert!(
        said.contains("nono 9.9.10 is checked and installed beside it."),
        "{said}"
    );
    assert_eq!(mirror.asked().lines().count(), 3);
}

struct Server {
    addr: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Server {
    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = std::net::TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Answers on this computer only. `claimed` is the length that the answer promises.
fn serve(files: Vec<(String, Vec<u8>, usize)>) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        for stream in listener.incoming() {
            if stop_flag.load(Ordering::SeqCst) {
                break;
            }
            let Ok(mut stream) = stream else { break };
            let mut request = [0; 4096];
            let read = stream.read(&mut request).unwrap_or(0);
            if read == 0 {
                continue;
            }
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
    Server {
        addr,
        stop,
        handle: Some(handle),
    }
}

fn entry(path: impl Into<String>, body: &[u8]) -> (String, Vec<u8>, usize) {
    (path.into(), body.to_vec(), body.len())
}

/// Serves `files` (or forwards to `url`) on loopback HTTP behind one shared `curl`/`wget` stand-in.
struct Mirror {
    server: Option<Server>,
    url: String,
    path: String,
    mode_file: PathBuf,
    asked_file: PathBuf,
}

impl Mirror {
    fn new(home: &Home, files: Vec<(String, Vec<u8>, usize)>) -> Self {
        Self::in_folder(&home.base().join("mirror"), files)
    }

    fn pointing_to(home: &Home, url: String) -> Self {
        Self::build(&home.base().join("mirror"), None, url)
    }

    fn in_folder(folder: &Path, files: Vec<(String, Vec<u8>, usize)>) -> Self {
        let server = serve(files);
        let url = server.url();
        Self::build(folder, Some(server), url)
    }

    fn build(folder: &Path, server: Option<Server>, url: String) -> Self {
        fs::create_dir_all(folder).unwrap();
        fs::set_permissions(folder, fs::Permissions::from_mode(0o755)).unwrap();
        let bin = folder.join("bin");
        fs::create_dir_all(&bin).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        let mode_file = folder.join("mode");
        fs::write(&mode_file, "direct - - -\n").unwrap();
        fs::set_permissions(&mode_file, fs::Permissions::from_mode(0o644)).unwrap();
        let asked_file = folder.join("asked");
        fs::write(&asked_file, "").unwrap();
        fs::set_permissions(&asked_file, fs::Permissions::from_mode(0o666)).unwrap();

        let curl = format!(
            r#"#!/bin/sh
[ -z "${{CURL_PID_FILE-}}" ] || echo "$$" >"$CURL_PID_FILE"
read -r kind rel_prefix nono_prefix pixi_prefix <"{mode}" || :
if [ "$kind" = forbid ]; then
    echo "unexpected curl: $*" >>"$HOME/unexpected-fetch"
    exit 99
fi
[ "${{rel_prefix:--}}" != - ] || rel_prefix=
[ "${{nono_prefix:--}}" != - ] || nono_prefix=
[ "${{pixi_prefix:--}}" != - ] || pixi_prefix=$nono_prefix
echo "$*" >>"{asked}"
for arg; do
    shift
    case $arg in
    =https) arg='=http' ;;
    https://github.com/atlas-shipyard/sandyard/releases/latest/download/install.sh)
        arg="{url}/install.sh" ;;
    https://github.com/atlas-shipyard/sandyard/releases/latest/download/*)
        arg="{url}$rel_prefix/${{arg#https://github.com/atlas-shipyard/sandyard/releases/latest/download/}}" ;;
    https://github.com/nolabs-ai/nono/releases/download/*)
        arg="{url}$nono_prefix/${{arg#https://github.com/nolabs-ai/nono/releases/download/}}" ;;
    https://github.com/prefix-dev/pixi/releases/download/*)
        arg="{url}$pixi_prefix/${{arg#https://github.com/prefix-dev/pixi/releases/download/}}" ;;
    https://release.test/*)
        arg="{url}/${{arg#https://release.test/}}" ;;
    https://nono.test/*)
        arg="{url}/${{arg#https://nono.test/}}" ;;
    https://pixi.test/*)
        arg="{url}/${{arg#https://pixi.test/}}" ;;
    https://*) exit 7 ;;
    esac
    set -- "$@" "$arg"
done
exec /usr/bin/curl --noproxy '*' "$@"
"#,
            mode = mode_file.display(),
            asked = asked_file.display(),
        );
        executable(&bin.join("curl"), &curl);
        executable(
            &bin.join("wget"),
            "#!/bin/sh\necho \"unexpected wget: $*\" >>\"$HOME/unexpected-fetch\"; exit 99\n",
        );
        let path = format!("{}:{SYSTEM_PATH}", bin.display());
        Self {
            server,
            url,
            path,
            mode_file,
            asked_file,
        }
    }

    fn path(&self) -> &str {
        &self.path
    }
    fn url(&self) -> String {
        let _ = &self.server;
        self.url.clone()
    }
    fn asked(&self) -> String {
        fs::read_to_string(&self.asked_file).unwrap()
    }
    fn clear_asked(&self) {
        fs::write(&self.asked_file, "").unwrap();
    }
    fn route(&self, rel_prefix: &str, nono_prefix: &str) {
        let existing = fs::read_to_string(&self.mode_file).unwrap_or_default();
        let pixi = existing.split_whitespace().nth(3).unwrap_or("-");
        let rel = if rel_prefix.is_empty() {
            "-"
        } else {
            rel_prefix
        };
        let nono = if nono_prefix.is_empty() {
            "-"
        } else {
            nono_prefix
        };
        fs::write(&self.mode_file, format!("route {rel} {nono} {pixi}\n")).unwrap();
        fs::set_permissions(&self.mode_file, fs::Permissions::from_mode(0o644)).unwrap();
    }
    fn route_pixi(&self, pixi_prefix: &str) {
        let existing = fs::read_to_string(&self.mode_file).unwrap_or_default();
        let mut parts = existing.split_whitespace();
        let _kind = parts.next();
        let rel = parts.next().unwrap_or("-");
        let nono = parts.next().unwrap_or("-");
        let pixi = if pixi_prefix.is_empty() {
            "-"
        } else {
            pixi_prefix
        };
        fs::write(&self.mode_file, format!("route {rel} {nono} {pixi}\n")).unwrap();
        fs::set_permissions(&self.mode_file, fs::Permissions::from_mode(0o644)).unwrap();
    }
    fn forbid(&self) {
        let existing = fs::read_to_string(&self.mode_file).unwrap_or_default();
        let mut parts = existing.split_whitespace();
        let _kind = parts.next();
        let rel = parts.next().unwrap_or("-");
        let nono = parts.next().unwrap_or("-");
        let pixi = parts.next().unwrap_or("-");
        fs::write(&self.mode_file, format!("forbid {rel} {nono} {pixi}\n")).unwrap();
        fs::set_permissions(&self.mode_file, fs::Permissions::from_mode(0o644)).unwrap();
    }
}

#[test]
fn a_download_that_breaks_off_leaves_the_old_version() {
    let home = Home::new();
    ok(home.install(release(&home, "old")));
    let archive = release(&home, "new");
    let bytes = fs::read(&archive).unwrap();
    let sum = fs::read(checksum_file(&archive)).unwrap();
    let half = bytes[..bytes.len() / 2].to_vec();
    let mirror = Mirror::new(
        &home,
        vec![
            ("/cut".to_owned(), half.clone(), bytes.len()),
            entry("/cut.sha256", &sum),
            entry("/short", &half),
            entry("/short.sha256", &sum),
            entry("/no-sum", &bytes),
            entry("/whole", &bytes),
            entry("/whole.sha256", &sum),
        ],
    );
    let address = mirror.url();
    let download = |args: &[&str]| {
        home.installer()
            .args(args)
            .env("PATH", mirror.path())
            .output()
            .unwrap()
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
    assert!(!mirror.asked().contains("github.com"));
    refused(download(&[]), "The download failed.");
    let release = "https://github.com/atlas-shipyard/sandyard/releases/latest/download/";
    assert!(mirror.asked().contains(release), "{}", mirror.asked());
    ok(download(&["https://release.test/whole"]));
    assert_eq!(home.version().as_deref(), Some("new"));
    for line in mirror.asked().lines() {
        for part in [
            "--proto =https --proto-redir =https",
            "--connect-timeout 30 --speed-limit 1000 --speed-time 60",
            "--max-time 600 --max-filesize 67108864",
        ] {
            assert!(line.contains(part), "{part}: {line}");
        }
    }
}

#[test]
fn oversized_downloads_and_orphaned_curl_do_not_bypass_or_block() {
    let home = Home::new();
    ok(home.install(release(&home, "old")));
    let good_new = release(&home, "new");

    // Build a valid Sandyard archive slightly larger than 64 MiB (using stored gzip blocks) so
    // that removing `--max-filesize 67108864` would download and install it.
    let stage = home.base().join("oversize-stage");
    fs::create_dir(&stage).unwrap();
    ok(Command::new("/usr/bin/tar")
        .arg("-xzf")
        .arg(&good_new)
        .arg("-C")
        .arg(&stage)
        .output()
        .unwrap());
    File::options()
        .write(true)
        .open(stage.join("README.md"))
        .unwrap()
        .set_len(67_108_864)
        .unwrap();
    let oversize_tar = home.base().join("oversize.tar.gz");
    let make_stored_gz = r#"
import gzip, shutil, subprocess, sys
stage, out = sys.argv[1], sys.argv[2]
names = ["LICENSE", "README.md", "THIRD-PARTY-LICENSES.txt", "nono-needed", "pixi-needed", "sandyard", "sandyard-wall"]
proc = subprocess.Popen(["/usr/bin/tar", "-C", stage, "-cf", "-", *names], stdout=subprocess.PIPE)
with gzip.open(out, "wb", compresslevel=0) as gz:
    shutil.copyfileobj(proc.stdout, gz, length=1024 * 1024)
assert proc.wait() == 0
"#;
    ok(Command::new("python3")
        .args(["-c", make_stored_gz])
        .args([&stage, &oversize_tar])
        .output()
        .unwrap());
    let oversize_len = oversize_tar.metadata().unwrap().len();
    assert!(oversize_len > 67_108_864, "{oversize_len}");
    let oversize_sum = format!("{}  {ARCHIVE}\n", sha256(&oversize_tar)).into_bytes();
    fs::write(checksum_file(&oversize_tar), &oversize_sum).unwrap();

    // Local file > 64 MiB is refused before copying.
    refused(home.install(&oversize_tar), "is larger than 64 MiB");
    assert_eq!(home.version().as_deref(), Some("old"));

    // Stream the >64 MiB archive over HTTP (both with and without Content-Length), alongside the
    // normal-sized control archive.
    let good_bytes = fs::read(&good_new).unwrap();
    let good_sum = fs::read(checksum_file(&good_new)).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let oversize_for_srv = oversize_tar.clone();
    let srv_handle = thread::spawn(move || {
        for stream in listener.incoming() {
            if stop_flag.load(Ordering::SeqCst) {
                break;
            }
            let Ok(mut stream) = stream else { break };
            let mut req = [0; 4096];
            let n = stream.read(&mut req).unwrap_or(0);
            if n == 0 {
                continue;
            }
            let req_text = text(&req[..n]);
            let path = req_text.split_whitespace().nth(1).unwrap_or("");
            match path {
                "/big-len" => {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {oversize_len}\r\nConnection: close\r\n\r\n"
                    );
                    if stream.write_all(head.as_bytes()).is_ok() {
                        let mut f = File::open(&oversize_for_srv).unwrap();
                        let _ = std::io::copy(&mut f, &mut stream);
                    }
                }
                "/big-stream" => {
                    let head = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";
                    if stream.write_all(head).is_ok() {
                        let mut f = File::open(&oversize_for_srv).unwrap();
                        let _ = std::io::copy(&mut f, &mut stream);
                    }
                }
                "/big-len.sha256" | "/big-stream.sha256" => {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        oversize_sum.len()
                    );
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(&oversize_sum);
                }
                "/good" => {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        good_bytes.len()
                    );
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(&good_bytes);
                }
                "/good.sha256" => {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        good_sum.len()
                    );
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(&good_sum);
                }
                _ => {
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
            }
        }
    });
    let _stream_server = Server {
        addr,
        stop,
        handle: Some(srv_handle),
    };

    let stream_mirror = Mirror::pointing_to(&home, format!("http://{addr}"));
    let fake_nono = home.fake_nono();
    for url in [
        "https://release.test/big-len",
        "https://release.test/big-stream",
    ] {
        let out = home
            .installer()
            .arg(url)
            .arg(&fake_nono)
            .env("PATH", stream_mirror.path())
            .output()
            .unwrap();
        refused(out, "The download failed.");
        assert_eq!(home.version().as_deref(), Some("old"), "{url}");
        assert_eq!(home.folders(), 1, "{url}");
    }
    // Positive control: the normal-sized archive from the same server installs.
    ok(home
        .installer()
        .arg("https://release.test/good")
        .arg(&fake_nono)
        .env("PATH", stream_mirror.path())
        .output()
        .unwrap());
    assert_eq!(home.version().as_deref(), Some("new"));

    // Now verify that if an installer is killed mid-download, its leftover curl child does not
    // inherit fd 9 and therefore does not block the next installer run.
    let home2 = Home::new();
    ok(home2.install(release(&home2, "old")));
    let next_release = release(&home2, "new");

    let stalled = TcpListener::bind("127.0.0.1:0").unwrap();
    let stalled_addr = stalled.local_addr().unwrap();
    let connected = Arc::new(AtomicBool::new(false));
    let connected_flag = Arc::clone(&connected);
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let stalled_thread = thread::spawn(move || {
        if let Ok((mut sock, _)) = stalled.accept() {
            let mut buf = [0; 1024];
            let _ = sock.read(&mut buf);
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n\r\nx");
            let _ = sock.flush();
            connected_flag.store(true, Ordering::SeqCst);
            let _ = release_rx.recv();
        }
    });

    let pid_file = home2.base().join("curl.pid");
    let stalled_mirror = Mirror::pointing_to(&home2, format!("http://{stalled_addr}"));

    struct LeftoverCurlGuard {
        pid: Option<String>,
        release_tx: Option<std::sync::mpsc::Sender<()>>,
        thread: Option<thread::JoinHandle<()>>,
    }
    impl Drop for LeftoverCurlGuard {
        fn drop(&mut self) {
            self.release_tx.take();
            if let Some(pid) = self.pid.take()
                && Path::new("/proc").join(&pid).exists()
            {
                let _ = Command::new("/usr/bin/kill").args(["-KILL", &pid]).status();
            }
            if let Some(handle) = self.thread.take() {
                let _ = handle.join();
            }
        }
    }
    let mut guard = LeftoverCurlGuard {
        pid: None,
        release_tx: Some(release_tx),
        thread: Some(stalled_thread),
    };

    let mut killed = home2
        .installer()
        .arg("https://release.test/stalled")
        .env("PATH", stalled_mirror.path())
        .env("CURL_PID_FILE", &pid_file)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait("curl to connect and stall", || {
        connected.load(Ordering::SeqCst)
            && fs::read_to_string(&pid_file)
                .unwrap_or_default()
                .ends_with('\n')
    });
    let curl_pid = fs::read_to_string(&pid_file).unwrap().trim().to_owned();
    assert_ne!(curl_pid, killed.id().to_string());
    guard.pid = Some(curl_pid.clone());

    // Kill only the installer shell; the curl child remains alive on the stalled socket.
    killed.kill().unwrap();
    killed.wait().unwrap();
    assert!(
        Path::new("/proc").join(&curl_pid).exists(),
        "orphaned curl should still be alive"
    );

    // While the orphaned curl is still running, the next install acquires the lock and succeeds.
    ok(home2.install(&next_release));
    assert_eq!(home2.version().as_deref(), Some("new"));
    assert!(
        Path::new("/proc").join(&curl_pid).exists(),
        "orphaned curl should still have been alive during the second install"
    );

    // Close the stalled socket so curl exits cleanly.
    guard.release_tx.take();
    wait("orphaned curl to exit", || {
        !Path::new("/proc").join(&curl_pid).exists()
    });
    guard.pid = None;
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
                // An older version, which goes once the new one stands.
                let older = home.lib().join("v.00000000");
                fs::create_dir(&older).unwrap();
                for name in [".sandyard", "sandyard"] {
                    fs::write(older.join(name), "").unwrap();
                }
            }
            let steps = home.base().join("steps");
            // The shell gives its own number to the script, so that only the script is killed.
            let mut command = home.command("/bin/sh");
            command
                .args(["-c", "SCRIPT=$$; export SCRIPT; exec /bin/sh \"$@\"", "sh"])
                .arg(installer_script())
                .arg(&new);
            if !update {
                command.arg(releases.fake_nono()).arg(releases.fake_pixi());
            }
            let output = command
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
            // After the exchange nothing that fails is a failure of the installation.
            let stands = how == "fail" && version.as_deref() == Some("new");
            assert_eq!(output.status.success(), stands, "{case}");
            let warned = text(&output.stderr).contains("v.00000000 could not be deleted.");
            assert_eq!(warned, stands, "{case}");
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
        // Some of them came before the exchange and some after it. A first installation has nothing
        // to clear away after it.
        assert_eq!(seen.len(), 1 + usize::from(update), "{how}: {seen:?}");
    }
}

#[test]
fn a_program_that_the_script_did_not_put_there_stays() {
    let _guard = without_setup();
    let home = Home::new();
    let archive = release(&home, "new");
    fs::create_dir_all(home.link().parent().unwrap()).unwrap();
    // In ci.yml nothing is skipped.
    let removes = !has_administrator_part() || std::env::var_os("GITHUB_ACTIONS").is_some();
    if !removes {
        // Past `cargo test`, which hides what a passing test prints.
        let line = "SKIPPED a_program_that_the_script_did_not_put_there_stays, the removal: cannot \
                    run here: `sandyard setup` has run on this computer. To run it: run ci.yml in \
                    a throwaway Ubuntu machine.\n";
        std::io::stdout().write_all(line.as_bytes()).unwrap();
    }
    for make in [
        (|link| fs::write(link, "mine").unwrap()) as fn(&Path),
        |link| symlink("/usr/bin/true", link).unwrap(),
    ] {
        make(&home.link());
        let before = home.link().symlink_metadata().unwrap().file_type();
        refused(home.install(&archive), "was not made by this script");
        assert!(!home.lib().exists());
        if removes {
            ok(home.remove());
        }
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
    home.upgraded();
    ok(home.install(release(&home, "old")));
    let new = release(&home, "new");

    // While one installation or removal runs, no other one starts.
    let lock = File::open(home.lib()).unwrap();
    lock.lock().unwrap();
    for output in [home.install(&new), home.remove()] {
        refused(output, "Another installation or removal is running.");
    }
    lock.unlock().unwrap();
    wait_until_lock_free(&home.lib());
    assert_eq!(home.version().as_deref(), Some("old"));

    // A run holds the lock of its yard. An unfinished first start has a dot in its name.
    for yard in ["claude-1", ".tmp-codex-1", "-demo"] {
        let folder = home.data().join("yards").join(yard);
        fs::create_dir_all(&folder).unwrap();
        let lock = File::create(folder.join(".lock")).unwrap();
        lock.lock().unwrap();
        let name = yard.strip_prefix(".tmp-").unwrap_or(yard);
        let reason = format!(
            "A yard is running or in use: {}. If a run is going, end it with 'sandyard stop --yard={name}' in the folder of its project, or with 'sandyard stop --run NAME' from the first message of a first start. If another Sandyard command is using the yard, wait until it ends. Then run this again.",
            folder.display()
        );
        refused(home.remove(), &reason);
        refused(home.install(&new), &reason);
        assert_eq!(home.version().as_deref(), Some("old"));
        assert!(home.link().exists());
        lock.unlock().unwrap();
        wait_until_lock_free(&folder.join(".lock"));
    }

    // A process of this installation, whatever folders its yard is in.
    let program = home.lib().join("current/sandyard");
    fs::remove_file(&program).unwrap();
    // A copy of `sleep` under the name `sandyard` is refused where `sleep` is one file with
    // many names. `bash` is a regular file on both Ubuntu and Arch and runs under another name,
    // so `/proc/*/exe` shows this copy. It waits on an input that this test keeps open, and so
    // it stays alive without a child.
    helpers::install(Path::new("/usr/bin/bash"), &program);
    let mut running = home
        .command(home.link())
        .args(["-c", "read line"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let _kept = running.stdin.take().expect("stdin");
    let pid = running.id();
    let reason = format!(
        "Sandyard is running: process {pid} ('ps -fp {pid}' shows it). End that command, then run this again."
    );
    let removal = home.remove();
    let update = home.install(&new);
    running.kill().unwrap();
    running.wait().unwrap();
    refused(removal, &reason);
    refused(update, &reason);
    assert_eq!(
        fs::read(&program).unwrap(),
        fs::read("/usr/bin/bash").unwrap()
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

/// As in Sandyard, a relative or empty `XDG_DATA_HOME` counts as not set. The script then looks for
/// running yards below `~/.local/share`, where the program keeps them.
#[test]
fn a_relative_xdg_data_home_counts_as_not_set() {
    let _guard = without_setup();
    let home = Home::new();
    home.upgraded();
    ok(home.install(release(&home, "old")));
    let new = release(&home, "new");
    let default = home.home().join(".local/share/sandyard");
    fs::create_dir_all(default.join("upgrade")).unwrap();
    fs::write(default.join("upgrade/state"), "0.3\n").unwrap();
    let folder = default.join("yards/claude-1");
    fs::create_dir_all(&folder).unwrap();
    // The relative name would lead to a store without yards, in the folder where the script starts.
    let elsewhere = home.base().join("relative/sandyard");
    fs::create_dir_all(elsewhere.join("upgrade")).unwrap();
    fs::write(elsewhere.join("upgrade/state"), "0.3\n").unwrap();
    let lock = File::create(folder.join(".lock")).unwrap();
    lock.lock().unwrap();
    let update = |value: Option<&str>| {
        let mut command = home.installer();
        command
            .arg(&new)
            .arg(home.fake_nono())
            .arg(home.fake_pixi());
        match value {
            Some(value) => command.env("XDG_DATA_HOME", value),
            None => command.env_remove("XDG_DATA_HOME"),
        };
        command.output().unwrap()
    };
    let reason = format!(
        "A yard is running or in use: {}. If a run is going, end it with 'sandyard stop --yard=claude-1' in the folder of its project, or with 'sandyard stop --run NAME' from the first message of a first start. If another Sandyard command is using the yard, wait until it ends. Then run this again.",
        folder.display()
    );
    for value in [
        None,
        Some(""),
        Some("relative"),
        Some("./relative"),
        Some("relative/"),
    ] {
        refused(update(value), &reason);
        assert_eq!(home.version().as_deref(), Some("old"), "{value:?}");
    }
    // The control: an absolute XDG_DATA_HOME counts, and that store has no running yard.
    ok(update(Some(home.base().join("relative").to_str().unwrap())));
    assert_eq!(home.version().as_deref(), Some("new"));
    lock.unlock().unwrap();
    wait_until_lock_free(&folder.join(".lock"));
}

/// "Nothing was changed" is true also on a first installation: the folders that it made go again.
#[test]
fn a_first_installation_that_fails_leaves_no_folder() {
    let home = Home::new();
    let archive = release(&home, "new");
    let bad = home.base().join("bad");
    fs::create_dir(&bad).unwrap();
    fs::copy(&archive, bad.join(ARCHIVE)).unwrap();
    fs::write(
        checksum_file(&bad.join(ARCHIVE)),
        format!("{}  {ARCHIVE}\n", "0".repeat(64)),
    )
    .unwrap();
    let missing = home.base().join("missing").join(ARCHIVE);
    let local = home.home().join(".local");
    let failures = || {
        refused(
            home.install(bad.join(ARCHIVE)),
            "does not have the checksum in",
        );
        refused(home.install(&missing), "Nothing was changed.");
    };
    failures();
    assert!(!local.exists(), "{:?}", names(&home.home()));
    // What was there before stays, and only what the run made goes.
    fs::create_dir_all(local.join("share")).unwrap();
    failures();
    assert_eq!(names(&local), ["share"]);
    fs::create_dir_all(local.join("lib/other")).unwrap();
    failures();
    assert_eq!(names(&local.join("lib")), ["other"]);
    assert!(!home.started());
    // The control: the right archive installs, and a failed update leaves it as it was.
    ok(home.install(&archive));
    assert_eq!(home.version().as_deref(), Some("new"));
    failures();
    assert_eq!(home.version().as_deref(), Some("new"));
    assert_eq!(home.folders(), 1);
}

#[test]
fn non_ordinary_locks_and_control_codes_in_yard_names_are_refused() {
    let _guard = without_setup();
    let home = Home::new();
    home.upgraded();
    ok(home.install(release(&home, "old")));
    let new = release(&home, "new");
    let fake_nono = home.fake_nono();
    let yards = home.data().join("yards");

    let timed_install = || {
        home.command("/usr/bin/timeout")
            .args(["5", "/bin/sh"])
            .arg(installer_script())
            .arg(&new)
            .arg(&fake_nono)
            .output()
            .unwrap()
    };
    let timed_remove = || {
        home.command("/usr/bin/timeout")
            .args(["5", "/bin/sh"])
            .arg(installer_script())
            .args(["--remove", "--yes"])
            .output()
            .unwrap()
    };

    // A FIFO or symlink named `.lock` must be refused immediately without hanging in open().
    let fifo_yard = yards.join("fifo-1");
    fs::create_dir_all(&fifo_yard).unwrap();
    let fifo_lock = fifo_yard.join(".lock");
    ok(Command::new("/usr/bin/mkfifo")
        .arg(&fifo_lock)
        .output()
        .unwrap());
    let expected_fifo = format!(
        "The lock file {} is not an ordinary file.",
        fifo_lock.display()
    );
    refused(timed_install(), &expected_fifo);
    refused(timed_remove(), &expected_fifo);
    assert_eq!(home.version().as_deref(), Some("old"));
    fs::remove_dir_all(&fifo_yard).unwrap();

    let link_yard = yards.join("link-1");
    fs::create_dir_all(&link_yard).unwrap();
    let target_file = home.base().join("lock-target");
    fs::write(&target_file, "").unwrap();
    let link_lock = link_yard.join(".lock");
    symlink(&target_file, &link_lock).unwrap();
    let expected_link = format!(
        "The lock file {} is not an ordinary file.",
        link_lock.display()
    );
    refused(timed_install(), &expected_link);
    refused(timed_remove(), &expected_link);
    assert_eq!(home.version().as_deref(), Some("old"));
    fs::remove_dir_all(&link_yard).unwrap();

    // Yard folder names containing terminal escape sequences are never printed raw in either
    // refusal message.
    let assert_clean_output = |out: &Output| {
        let combined = format!("{}{}", text(&out.stdout), text(&out.stderr));
        for forbidden in ["\x1b", "\x07", "\u{9b}", "TITLE"] {
            assert!(
                !combined.contains(forbidden),
                "control sequence {forbidden:?} leaked in output: {combined:?}"
            );
        }
    };
    for bad_name in ["y\x1b]0;TITLE\x07\x1b[31mred", ".tmp-y\u{9b}31m"] {
        let bad_yard = yards.join(bad_name);
        fs::create_dir_all(&bad_yard).unwrap();
        let bad_lock = bad_yard.join(".lock");

        ok(Command::new("/usr/bin/mkfifo")
            .arg(&bad_lock)
            .output()
            .unwrap());
        let expected_bad_lock = format!(
            "The lock file in a folder of {} is not an ordinary file.",
            yards.display()
        );
        for out in [timed_install(), timed_remove()] {
            assert_clean_output(&out);
            refused(out, &expected_bad_lock);
        }
        fs::remove_file(&bad_lock).unwrap();

        let locked = File::create(&bad_lock).unwrap();
        locked.lock().unwrap();
        let expected_busy = format!(
            "A yard is running or in use: a folder in {}. If a run is going, end it with 'sandyard stop --yard=NAME' in the folder of its project, or with 'sandyard stop --run NAME' from the first message of a first start. If another Sandyard command is using the yard, wait until it ends. Then run this again.",
            yards.display()
        );
        for out in [timed_install(), timed_remove()] {
            assert_clean_output(&out);
            refused(out, &expected_busy);
        }
        locked.unlock().unwrap();
        wait_until_lock_free(&bad_lock);
        fs::remove_dir_all(&bad_yard).unwrap();
    }

    // Positive control: once the bad locks are gone, updating succeeds.
    ok(home.install(&new));
    assert_eq!(home.version().as_deref(), Some("new"));
}

#[test]
fn a_yard_that_starts_during_an_update_download_stops_the_swap() {
    let home = Home::new();
    home.upgraded();
    ok(home.install(release(&home, "old")));

    let yard = home.data().join("yards/claude-1");
    fs::create_dir_all(&yard).unwrap();
    let lock_path = yard.join(".lock");
    File::create(&lock_path).unwrap();

    // Prepare an update that needs a different nono so `get_nono` fetches over HTTPS after the
    // first `no_yard_runs` check has already passed.
    let nono_two = home.base().join("nono-two");
    fs::write(&nono_two, "stand-in of nono 9.9.10\n").unwrap();
    let nono_two_tar = home.base().join("nono-9.9.10.tar.gz");
    pack_nono_archive(&nono_two_tar, &nono_two, "nono");
    let nono_two_bytes = fs::read(&nono_two_tar).unwrap();

    let new_arc = release(&home, "new");
    rewrite_nono_needed(&new_arc, "9.9.10", &sha256(&nono_two));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let lock_on_fetch = Arc::new(AtomicBool::new(true));
    let lock_flag = Arc::clone(&lock_on_fetch);
    let held_lock: Arc<std::sync::Mutex<Option<File>>> = Arc::new(std::sync::Mutex::new(None));
    let held_slot = Arc::clone(&held_lock);
    let lock_for_srv = lock_path.clone();

    let handle = thread::spawn(move || {
        for stream in listener.incoming() {
            if stop_flag.load(Ordering::SeqCst) {
                break;
            }
            let Ok(mut stream) = stream else { break };
            let mut req = [0; 2048];
            if stream.read(&mut req).unwrap_or(0) == 0 {
                continue;
            }
            if lock_flag.load(Ordering::SeqCst) {
                let file = File::open(&lock_for_srv).unwrap();
                file.lock().unwrap();
                *held_slot.lock().unwrap() = Some(file);
            }
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                nono_two_bytes.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&nono_two_bytes);
        }
    });
    let _server = Server {
        addr,
        stop,
        handle: Some(handle),
    };

    let mirror = Mirror::pointing_to(&home, format!("http://{addr}"));
    let run_update = || {
        home.installer()
            .arg(&new_arc)
            .arg("https://nono.test/nono.tar.gz")
            .env("PATH", mirror.path())
            .output()
            .unwrap()
    };

    refused(
        run_update(),
        &format!(
            "A yard is running or in use: {}. If a run is going, end it with 'sandyard stop --yard=claude-1' in the folder of its project, or with 'sandyard stop --run NAME' from the first message of a first start. If another Sandyard command is using the yard, wait until it ends. Then run this again.",
            yard.display()
        ),
    );
    assert_eq!(home.version().as_deref(), Some("old"));
    assert_eq!(home.folders(), 1);

    // Positive control: once the yard releases its lock, the exact same update succeeds.
    lock_on_fetch.store(false, Ordering::SeqCst);
    held_lock.lock().unwrap().take();
    wait_until_lock_free(&yard.join(".lock"));
    ok(run_update());
    assert_eq!(home.version().as_deref(), Some("new"));
}

/// The answers of the fake `sandyard delete --dry-run`, by the name of the yard.
const ANSWERS: &str = r#"
(IFS="|"; echo "$*") >>"$HOME/asked"
case $4 in
claude-1) echo 'sandyard: refused: unlanded-commits' >&2; echo '2 commits since the saved base' >&2; exit 1 ;;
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
        .env("INSTALLER", installer_script())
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

/// On a full disk the answer of a look cannot be written into the folder of the programs. Then the
/// script says so of each yard, and goes on as it does when a look fails, without a wrong word about
/// the work. Here no new file can be made there, as on a disk without a free inode.
#[test]
fn removing_says_when_the_answer_of_a_look_cannot_be_written() {
    let _guard = without_setup();
    if has_administrator_part() {
        println!("SKIPPED: `sandyard setup` has run on this computer");
        return;
    }
    let home = Home::new();
    home.upgraded();
    ok(home.install(release(&home, "new")));
    fs::write(home.home().join("answers"), ANSWERS).unwrap();
    let work = home.data().join("yards/claude-1/copy-abc/work.txt");
    fs::create_dir_all(work.parent().unwrap()).unwrap();
    fs::write(&work, "not landed yet").unwrap();
    let remove = || {
        home.installer()
            .arg("--remove")
            .env("SANDYARD_LOOK_SECONDS", "5")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    // The control: with room, the look answers.
    let said = text(&remove().stdout);
    assert_eq!(
        about(&said, "claude-1")[1..],
        [
            "  sandyard: refused: unlanded-commits",
            "  2 commits since the saved base"
        ],
        "{said}"
    );
    let lib = home.lib();
    fs::set_permissions(&lib, fs::Permissions::from_mode(0o555)).unwrap();
    let output = remove();
    fs::set_permissions(&lib, fs::Permissions::from_mode(0o755)).unwrap();
    let said = text(&output.stdout);
    refused(output, "Nothing was removed. Without a terminal");
    let look = lib.join("look");
    assert_eq!(
        about(&said, "claude-1")[1..],
        [format!(
            "  Could not find out what work is in it: nothing could be written to {}. Is the disk \
             full?",
            look.display()
        )],
        "{said}"
    );
    assert_eq!(home.version().as_deref(), Some("new"));
    assert_eq!(fs::read_to_string(&work).unwrap(), "not landed yet");
    assert!(!look.exists());
}

#[test]
fn removing_shows_the_work_in_each_yard_and_asks_first() {
    let _guard = without_setup();
    if has_administrator_part() {
        println!("SKIPPED: `sandyard setup` has run on this computer");
        return;
    }
    let home = Home::new();
    home.upgraded();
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
            "  2 commits since the saved base"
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
    assert_eq!(stopped, stop_of(pid.trim()));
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
fn an_installer_link_without_its_version_can_be_repaired_or_removed() {
    let _guard = without_setup();
    if has_administrator_part() {
        println!("SKIPPED: installation has a system helper");
        return;
    }
    let home = Home::new();
    let archive = release(&home, "new");
    fs::create_dir_all(home.lib()).unwrap();
    let current = home.lib().join("current");
    for foreign in ["../v.12345678", "v.1234/567", "v.12345678\n", "other"] {
        symlink(foreign, &current).unwrap();
        refused(home.remove(), "holds files that this script did not make");
        assert_eq!(fs::read_link(&current).unwrap(), Path::new(foreign));
        fs::remove_file(&current).unwrap();
    }
    symlink("v.a1B2c3D4", &current).unwrap();
    ok(home.install(&archive));
    assert!(home.link().exists());
    let version = fs::read_link(&current).unwrap();
    fs::remove_dir_all(home.lib().join(version)).unwrap();
    ok(home.remove());
    assert!(!home.lib().exists());
    fs::create_dir_all(home.lib()).unwrap();
    symlink("v.a1B2c3D4", home.lib().join("next")).unwrap();
    ok(home.remove());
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
        "Sandyard is removed, with nono and pixi beside it. Your settings and logs stay.\n"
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

/// A removal that found no installation leaves alone the one that a first installation makes beside
/// it.
#[test]
fn a_removal_that_found_nothing_leaves_a_first_installation_beside_it() {
    let _guard = without_setup();
    if has_administrator_part() {
        println!("SKIPPED: `sandyard setup` has run on this computer");
        return;
    }
    let home = Home::new();
    let archive = release(&home, "new");
    // The removal waits at its first `rm` until the installation has ended.
    let go = home.base().join("go");
    ok(Command::new("/usr/bin/mkfifo").arg(&go).output().unwrap());
    let path = home.stand_in(
        "rm",
        "if /usr/bin/mkdir \"$GO.once\" 2>/dev/null; then echo paused >&2; read -r _ <\"$GO\"; fi\n\
         exec /usr/bin/rm \"$@\"",
    );
    let mut remover = home
        .installer()
        .arg("--remove")
        .env("PATH", &path)
        .env("GO", &go)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = BufReader::new(remover.stderr.take().unwrap());
    let mut first = String::new();
    said.read_line(&mut first).unwrap();
    ok(home.install(&archive));
    if first == "paused\n" {
        fs::write(&go, "\n").unwrap();
    }
    let output = remover.wait_with_output().unwrap();
    let mut rest = String::new();
    said.read_to_string(&mut rest).unwrap();
    assert!(output.status.success(), "{output:?} {first}{rest}");
    assert!(fs::metadata(home.link()).unwrap().is_file());
    assert_eq!(home.version().as_deref(), Some("new"));
    assert_eq!(
        text(&output.stdout),
        format!(
            "Sandyard is not installed in {}, so nothing of it was removed.\n",
            home.lib().display()
        )
    );
    // The control: now the removal finds it, and removes it.
    let said = ok(home.remove());
    assert!(said.contains("Sandyard is removed"), "{said}");
    assert!(!home.lib().exists() && home.link().symlink_metadata().is_err());
}

/// A removal that has opened the folder of the installation, and gets the lock only after another
/// removal and a first installation, holds the lock of a folder that is gone. It changes nothing.
#[test]
fn a_lock_of_a_folder_that_was_replaced_counts_for_nothing() {
    let _guard = without_setup();
    if has_administrator_part() {
        println!("SKIPPED: `sandyard setup` has run on this computer");
        return;
    }
    let home = Home::new();
    let archive = release(&home, "new");
    ok(home.install(&archive));
    // The removal waits between the opening and the lock until the test lets it go on.
    let go = home.base().join("go");
    ok(Command::new("/usr/bin/mkfifo").arg(&go).output().unwrap());
    let path = home.stand_in(
        "flock",
        "if [ \"$*\" = '-n 9' ] && /usr/bin/mkdir \"$GO.once\" 2>/dev/null; then\n\
         echo paused >&2; read -r _ <\"$GO\"; fi\n\
         exec /usr/bin/flock \"$@\"",
    );
    let mut remover = home
        .installer()
        .args(["--remove", "--yes"])
        .env("PATH", &path)
        .env("GO", &go)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = BufReader::new(remover.stderr.take().unwrap());
    let mut first = String::new();
    said.read_line(&mut first).unwrap();
    assert_eq!(first, "paused\n");
    // Meanwhile another removal and a first installation, which still holds its own lock.
    ok(home.remove());
    assert!(!home.lib().exists());
    ok(home.install(&archive));
    let lock = File::open(home.lib()).unwrap();
    lock.lock().unwrap();
    fs::write(&go, "\n").unwrap();
    let output = remover.wait_with_output().unwrap();
    let mut rest = String::new();
    said.read_to_string(&mut rest).unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?} {rest}");
    let reason = format!(
        "sandyard: refused: {} was replaced while this script started. Run this again.\n",
        home.lib().display()
    );
    assert_eq!(rest, reason);
    assert!(fs::metadata(home.link()).unwrap().is_file());
    assert_eq!(home.version().as_deref(), Some("new"));
    // The control: with the lock of the folder that is there, a removal waits for nobody else.
    refused(home.remove(), "Another installation or removal is running.");
    drop(lock);
    ok(home.remove());
    assert!(!home.lib().exists() && home.link().symlink_metadata().is_err());
}

/// A yard that gets its name, or comes, while the removal looks is not left unshown.
#[test]
fn yards_that_change_while_the_removal_looks_are_looked_at_again() {
    let _guard = without_setup();
    if has_administrator_part() {
        println!("SKIPPED: `sandyard setup` has run on this computer");
        return;
    }
    let home = Home::new();
    home.upgraded();
    ok(home.install(release(&home, "new")));
    let yards = home.data().join("yards");
    fs::create_dir_all(yards.join("a-1")).unwrap();
    fs::create_dir_all(yards.join(".tmp-b-1")).unwrap();
    File::create(yards.join(".tmp-b-1/entered")).unwrap();
    // While the script looks into a-1, another command gives .tmp-b-1 its name.
    fs::write(
        home.home().join("answers"),
        "(IFS=\"|\"; echo \"$*\") >>\"$HOME/asked\"\n\
         [ \"$4\" != a-1 ] || /usr/bin/mv \"$XDG_DATA_HOME/sandyard/yards/.tmp-b-1\" \
         \"$XDG_DATA_HOME/sandyard/yards/b-1\" 2>/dev/null || :\n\
         echo '`sandyard delete` would delete the yard'\n",
    )
    .unwrap();
    let changed = "The yards changed while this script looked into them. Run this again.";
    let answers = home.home().join("answers");
    let renames = fs::read_to_string(&answers).unwrap();
    let untouched = || {
        assert!(fs::metadata(home.link()).unwrap().is_file());
        assert_eq!(home.version().as_deref(), Some("new"));
    };
    let mut installer = home.installer();
    installer.args(["--remove", "--yes"]);
    refused(installer.output().unwrap(), changed);
    untouched();
    assert!(yards.join("b-1").is_dir());
    let asked = fs::read_to_string(home.home().join("asked")).unwrap();
    assert_eq!(asked, "delete|--dry-run|--yard|a-1\n");

    // While the script looks into a-1, a new yard comes, which it has not listed.
    let comes = renames.replace(
        "/usr/bin/mv \"$XDG_DATA_HOME/sandyard/yards/.tmp-b-1\"",
        "/usr/bin/mkdir",
    );
    assert_ne!(comes, renames);
    fs::write(&answers, comes.replace("/b-1", "/late-1")).unwrap();
    let mut installer = home.installer();
    let output = installer.args(["--remove", "--yes"]).output().unwrap();
    assert!(!text(&output.stdout).contains("late-1"), "{output:?}");
    refused(output, changed);
    untouched();
    fs::remove_dir(yards.join("late-1")).unwrap();
    // A look that gives a first run its name, as the program does, is no change.
    fs::create_dir(yards.join(".tmp-d-1")).unwrap();
    File::create(yards.join(".tmp-d-1/entered")).unwrap();
    let named = renames.replace("a-1", "d-1").replace("b-1", "d-1");
    fs::write(&answers, named).unwrap();

    // A yard that comes after the look, while `current` is taken away.
    let path = home.stand_in(
        "rm",
        "case \"$*\" in */current) /usr/bin/mkdir \"$XDG_DATA_HOME/sandyard/yards/c-1\" ;; esac\n\
         exec /usr/bin/rm \"$@\"",
    );
    let mut installer = home.installer();
    installer.args(["--remove", "--yes"]).env("PATH", &path);
    refused(installer.output().unwrap(), changed);
    untouched();

    // A run can finish during confirmation. The name stays the same and
    // the lock is free again. Replacing the yard also invalidates the look.
    let lock = yards.join("a-1/.lock");
    File::create(&lock)
        .unwrap()
        .set_modified(SystemTime::UNIX_EPOCH)
        .unwrap();
    for change in [
        "echo finished >\"$yard/.lock\"",
        "mv \"$yard\" \"$HOME/old-yard\" && mkdir \"$yard\" && mv \"$HOME/old-yard/.lock\" \"$yard/\"",
    ] {
        let path = home.stand_in("rm", &format!(
            "case \"$*\" in */current) yard=\"$XDG_DATA_HOME/sandyard/yards/a-1\"; {change} || exit 1 ;; esac\n\
             exec /usr/bin/rm \"$@\""));
        let output = home
            .installer()
            .args(["--remove", "--yes"])
            .env("PATH", path)
            .output()
            .unwrap();
        refused(output, changed);
        untouched();
        assert_eq!(fs::read_to_string(&lock).unwrap(), "finished\n");
    }

    // The control: when nothing changes, every yard is looked into and the removal goes through.
    let mut installer = home.installer();
    let said = ok(installer.args(["--remove", "--yes"]).output().unwrap());
    assert!(yards.join("d-1").is_dir());
    for name in ["a-1", "b-1", "c-1", "d-1"] {
        assert_eq!(about(&said, name).len(), 2, "{name}: {said}");
    }
    assert!(!home.lib().exists());
}

/// The first copy of a run that ended before its yard got its name can hold work. The removal
/// looks into it as into a yard.
#[test]
fn a_first_run_that_ended_suddenly_is_looked_into() {
    let _guard = without_setup();
    if has_administrator_part() {
        println!("SKIPPED: `sandyard setup` has run on this computer");
        return;
    }
    let home = Home::new();
    home.upgraded();
    ok(home.install(release(&home, "new")));
    fs::write(home.home().join("answers"), ANSWERS).unwrap();
    let yards = home.data().join("yards");
    for (rest, entered) in [
        (".tmp-codex-1", true),
        (".tmp-old-1", false),
        (".tmp--demo", true),
        (".tmp--old", false),
    ] {
        let work = yards.join(rest).join("copy-abc/work.txt");
        fs::create_dir_all(work.parent().unwrap()).unwrap();
        fs::write(&work, "not landed yet").unwrap();
        if entered {
            File::create(yards.join(rest).join("entered")).unwrap();
        }
    }
    let output = home
        .installer()
        .arg("--remove")
        .stdin(Stdio::null())
        .env("SANDYARD_LOOK_SECONDS", "1")
        .output()
        .unwrap();
    let said = text(&output.stdout);
    refused(output, "Nothing was removed. Without a terminal");
    assert_eq!(
        about(&said, "codex-1")[1..],
        ["  sandyard: refused: uncommitted-work"]
    );
    let asked = fs::read_to_string(home.home().join("asked")).unwrap();
    assert_eq!(
        asked,
        "delete|--dry-run|--yard=-demo\ndelete|--dry-run|--yard|codex-1\n"
    );
    assert!(
        said.contains("'sandyard delete --yard=-old' deletes it."),
        "{said}"
    );
    // The control: a rest that no command has entered is only named.
    assert!(
        said.contains("old-1: a rest of a yard, from a command that did not finish."),
        "{said}"
    );
    assert!(!said.contains("codex-1: a rest"), "{said}");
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
    // A command that cannot be made refuses the update before the exchange, however often it is
    // tried: in a folder that you cannot write, and with an `ln` that makes nothing.
    fs::remove_file(home.link()).unwrap();
    let before = names(&home.lib());
    let path = home.stand_in(
        "ln",
        "case \"$*\" in */.local/bin/sandyard) exit 0 ;; esac\nexec /usr/bin/ln \"$@\"",
    );
    let archive = release(&home, "third");
    let unchanged = |output: Output| {
        refused(output, "Cannot make the link ");
        assert_eq!(names(&home.lib()), before);
        assert_eq!(home.folders(), 2);
        assert_eq!(home.version().as_deref(), Some("new"));
        assert!(names(&dotfiles).is_empty());
    };
    fs::set_permissions(&dotfiles, fs::Permissions::from_mode(0o555)).unwrap();
    let tries = [(); 3].map(|()| (home.install(&archive), home.folders()));
    assert_eq!(tries.each_ref().map(|(_, folders)| *folders), [2, 2, 2]);
    for (output, _) in tries {
        unchanged(output);
    }
    fs::set_permissions(&dotfiles, fs::Permissions::from_mode(0o755)).unwrap();
    let output = home.installer().arg(&archive).env("PATH", path).output();
    unchanged(output.unwrap());

    // Somebody else puts it back right before the script's own `ln`, which then fails. It stays.
    let path = home.stand_in(
        "ln",
        "case \"$*\" in */.local/bin/sandyard) /usr/bin/ln \"$@\" ;; esac\n\
         exec /usr/bin/ln \"$@\"",
    );
    let output = home.installer().arg(&archive).env("PATH", path).output();
    refused(output.unwrap(), "Cannot make the link ");
    assert!(fs::metadata(home.link()).unwrap().is_file());
    assert_eq!(names(&home.lib()), before);
    fs::remove_file(home.link()).unwrap();

    // The control: once it can be made, the same archive installs.
    ok(home.install(&archive));
    assert_eq!(home.version().as_deref(), Some("third"));
    assert!(fs::metadata(home.link()).unwrap().is_file());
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
        ("pixi-needed", 0o666),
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
        .arg(installer_script())
        .arg(&archive)
        .arg(home.fake_nono())
        .arg(home.fake_pixi())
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
        let is_program =
            info.is_file() && matches!(name, "sandyard" | "sandyard-wall" | "nono" | "pixi");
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
    assert_eq!(programs, 4);
}

#[test]
fn what_starts_at_the_last_moment_keeps_its_programs() {
    let _guard = without_setup();
    if has_administrator_part() {
        println!("SKIPPED: `sandyard setup` has run on this computer");
        return;
    }
    let home = Home::new();
    home.upgraded();
    ok(home.install(release(&home, "new")));
    let yard = home.data().join("yards/claude-1");
    fs::create_dir_all(&yard).unwrap();
    File::create(yard.join(".lock")).unwrap();
    fs::write(home.home().join("answers"), "echo nothing\n").unwrap();
    // Another command has the stores: it says so before it lists any yard.
    let in_use = File::create(home.data().join("upgrade/lock")).unwrap();
    in_use.lock_shared().unwrap();
    let output = home.remove();
    assert!(!text(&output.stdout).contains("claude-1"), "{output:?}");
    refused(
        output,
        "Sandyard is running. End the open sandyard command, then run this again.",
    );
    in_use.unlock().unwrap();
    wait_until_lock_free(&home.data().join("upgrade/lock"));
    // A yard, or such a command, starts while `current` is taken away: a program of its own holds
    // the lock.
    let path = home.stand_in(
        "rm",
        "case \"$*\" in */current)\n\
         exec 8<\"$XDG_DATA_HOME/sandyard/$LOCK\"\n\
         flock 8\n\
         sleep 60 >/dev/null 2>&1 9<&- &\n\
         echo $! >\"$HOME/holder\" ;;\n\
         esac\n\
         exec /usr/bin/rm \"$@\"",
    );
    for (lock, reason) in [
        ("yards/claude-1/.lock", "A yard is running or in use: "),
        (
            "upgrade/lock",
            "Sandyard is running. End the open sandyard command, then run this again.",
        ),
    ] {
        let mut installer = home.installer();
        installer.args(["--remove", "--yes"]).env("LOCK", lock);
        let output = installer.env("PATH", &path).output().unwrap();
        let holder = fs::read_to_string(home.home().join("holder")).unwrap();
        let stopped = Command::new("/usr/bin/kill").arg(holder.trim()).status();
        assert!(stopped.unwrap().success());
        refused(output, reason);
        assert_eq!(home.version().as_deref(), Some("new"));
        assert!(fs::metadata(home.link()).unwrap().is_file());
        wait("the lock", || {
            let file = File::open(home.data().join(lock)).unwrap();
            file.try_lock().is_ok()
        });
    }
    // The control: once it has ended, the removal goes through.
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

/// A `current` that cannot be read can be the version that counts, so nothing deletes it.
#[test]
fn a_link_that_cannot_be_read_keeps_its_version() {
    let _guard = without_setup();
    let home = Home::new();
    let archive = release(&home, "new");
    let wrong = home.base().join(ARCHIVE);
    fs::copy(&archive, &wrong).unwrap();
    fs::write(checksum_file(&wrong), "0".repeat(64)).unwrap();
    // This `readlink` of `current` fails while the link leads to `$OLD` (`before`), or once it
    // leads elsewhere (`after`).
    let path = home.stand_in(
        "readlink",
        "for last; do :; done\n\
         case $last in */current)\n\
         to=$(/usr/bin/readlink \"$last\") || exit 1\n\
         if [ \"$to\" = \"$OLD\" ]; then [ \"$WHEN\" != before ] || exit 1\n\
         else [ \"$WHEN\" != after ] || exit 1; fi ;;\n\
         esac\n\
         exec /usr/bin/readlink \"$@\"",
    );
    let counting = || fs::read_link(home.lib().join("current")).unwrap();
    let whole = |version: &str| {
        assert!(fs::metadata(home.link()).unwrap().is_file());
        assert_eq!(home.version().as_deref(), Some(version));
    };
    let run = |from: &Path, when: &str| {
        let mut installer = home.installer();
        installer.arg(from).env("PATH", &path);
        installer.env("OLD", counting()).env("WHEN", when);
        installer.output().unwrap()
    };

    // Before the exchange: a download that is refused leaves the old version whole.
    ok(home.install(release(&home, "old")));
    refused(run(&wrong, "before"), "does not have the checksum");
    whole("old");
    // The control: the same link that can be read is no reason to keep anything.
    ok(home.install(&archive));
    whole("new");
    assert_eq!(home.folders(), 2);

    // After the exchange: the new version stays.
    ok(home.install(release(&home, "old")));
    ok(run(&archive, "after"));
    whole("new");
    ok(home.install(&archive));
    whole("new");

    // Once the new version stands, it is not certain which one was in use. So all stay, by name.
    let older: Vec<_> = names(&home.lib())
        .into_iter()
        .filter(|name| name.starts_with("v."))
        .collect();
    assert_eq!(older.len(), 2);
    let said = ok(run(&archive, "before"));
    whole("new");
    assert_eq!(home.folders(), 3);
    let line = format!("until the next update: {}\n", older.join(" "));
    assert!(said.contains(&line), "{line:?}: {said}");
    // The next refusal says that there are more than needed, and the next update clears them away.
    let output = home.installer().arg(&wrong).output().unwrap();
    assert!(
        text(&output.stderr).contains("holds 3 versions."),
        "{output:?}"
    );
    refused(output, "does not have the checksum");
    assert_eq!(home.folders(), 3);
    assert!(!ok(home.install(&archive)).contains("until the next update"));
    assert_eq!(home.folders(), 2);

    // A link that leads to the same folder by another name is the same version.
    let name = counting();
    let next = home.lib().join("next");
    symlink(Path::new(".").join(&name), &next).unwrap();
    fs::rename(&next, home.lib().join("current")).unwrap();
    let output = home.installer().arg(&wrong).output().unwrap();
    refused(output, "does not have the checksum");
    whole("new");
    assert_eq!(counting(), Path::new(".").join(&name));
    // A link that leads through another folder: neither goes before a new link stands.
    ok(home.install(&archive));
    let name = counting();
    assert_eq!(home.folders(), 2);
    let other = fs::read_dir(home.lib())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .find(|n| n.to_string_lossy().starts_with("v.") && Path::new(n) != name.as_path())
        .unwrap();
    symlink(Path::new(&other).join("..").join(&name), &next).unwrap();
    fs::rename(&next, home.lib().join("current")).unwrap();
    let output = home.installer().arg(&wrong).output().unwrap();
    refused(output, "does not have the checksum");
    whole("new");
    // Only the folder of the refused download has gone.
    assert_eq!(home.folders(), 2);
    ok(home.install(&archive));
    whole("new");
    let link = fs::read_link(home.lib().join("current")).unwrap();
    assert_eq!(link.components().count(), 1, "{link:?}");
    // Behind a plain link again, the next run clears away what is not used.
    ok(home.install(&archive));
    assert_eq!(home.folders(), 2);
    if has_administrator_part() {
        println!("SKIPPED: the removal, because `sandyard setup` has run on this computer");
        return;
    }

    // A removal cannot put back what it could not read, so it refuses before it takes anything.
    let mut installer = home.installer();
    installer.args(["--remove", "--yes"]).env("PATH", &path);
    let output = installer
        .env("OLD", counting())
        .env("WHEN", "before")
        .output();
    refused(output.unwrap(), "Cannot read the link ");
    whole("new");
    ok(home.remove());
    assert!(!home.lib().exists());
}

/// `lead` changes `current`, which leads to the version folder it gets. A refused update then
/// deletes no older version and leaves none of its own, and the next good one installs.
fn refused_updates_change_no_version(lead: impl Fn(&Path, &Path)) {
    let home = Home::new();
    let archive = release(&home, "new");
    let wrong = home.base().join(ARCHIVE);
    fs::copy(&archive, &wrong).unwrap();
    fs::write(checksum_file(&wrong), "0".repeat(64)).unwrap();
    ok(home.install(release(&home, "old")));
    let current = home.lib().join("current");
    let version = fs::canonicalize(&current).unwrap();
    fs::remove_file(&current).unwrap();
    lead(&current, &version);
    let before = (fs::read_link(&current).unwrap(), names(&home.lib()));
    let unchanged = || {
        let after = (fs::read_link(&current).unwrap(), names(&home.lib()));
        assert_eq!(after, before);
        assert_eq!(home.version().as_deref(), Some("old"));
        assert!(fs::metadata(home.link()).unwrap().is_file());
    };
    // A refusal before the script makes anything, and one after the download.
    let yard = home.data().join("yards/claude-1");
    fs::create_dir_all(&yard).unwrap();
    let lock = File::create(yard.join(".lock")).unwrap();
    lock.lock().unwrap();
    for _ in 0..3 {
        refused(home.install(&archive), "A yard is running or in use: ");
        unchanged();
    }
    lock.unlock().unwrap();
    wait_until_lock_free(&yard.join(".lock"));
    fs::remove_dir_all(home.data()).unwrap();
    for _ in 0..3 {
        refused(home.install(&wrong), "does not have the checksum");
        unchanged();
    }
    // The control: the right archive installs, and the version before is known and stays.
    let said = ok(home.install(&archive));
    assert!(!said.contains("It is not certain"), "{said}");
    assert_eq!(home.version().as_deref(), Some("new"));
    assert!(version.join("sandyard").is_file());
    assert_eq!(home.folders(), 2);
}

#[test]
fn a_refused_update_keeps_the_version_behind_a_chain_of_links() {
    // Older installers used the name `next`. This one leaves it to you.
    for name in ["next", "stable"] {
        refused_updates_change_no_version(|current, version| {
            let between = current.with_file_name(name);
            symlink(version.file_name().unwrap(), between).unwrap();
            symlink(name, current).unwrap();
        });
    }
}

#[test]
fn refused_updates_behind_an_absolute_link_leave_no_copies() {
    refused_updates_change_no_version(|current, version| symlink(version, current).unwrap());
}

/// An exchange that fails leaves no copy behind, however often it is tried, and no command.
#[test]
fn an_exchange_that_fails_leaves_no_copy() {
    let home = Home::new();
    ok(home.install(release(&home, "old")));
    let archive = release(&home, "new");
    let (nono, pixi) = (home.fake_nono(), home.fake_pixi());
    let path = home.stand_in("mv", "echo 'mv: cannot move' >&2; exit 1");
    let before = names(&home.lib());
    let fails = |home: &Home| {
        let mut installer = home.installer();
        installer.arg(&archive).args([&nono, &pixi]);
        let output = installer.env("PATH", &path).output().unwrap();
        assert!(!output.status.success(), "{output:?}");
        assert!(
            text(&output.stderr).contains("mv: cannot move"),
            "{output:?}"
        );
    };
    for _ in 0..3 {
        fails(&home);
        assert_eq!(names(&home.lib()), before);
        assert!(fs::metadata(home.link()).unwrap().is_file());
    }
    // The command goes again if this run made it.
    fs::remove_file(home.link()).unwrap();
    fails(&home);
    assert!(home.link().symlink_metadata().is_err());
    let fresh = Home::new();
    fails(&fresh);
    assert!(!fresh.home().join(".local").exists());
    // A folder at `current`, as after a copy that follows links, is refused before the download.
    let current = home.lib().join("current");
    let version = fs::canonicalize(&current).unwrap();
    fs::remove_file(&current).unwrap();
    ok(Command::new("/usr/bin/cp")
        .arg("-a")
        .arg(&version)
        .arg(&current)
        .output()
        .unwrap());
    let nowhere = home.base().join("nowhere.tar.gz");
    refused(home.install(nowhere), "is not a link. Move it away first.");
    assert_eq!(names(&home.lib()), before);
    // The control: once it is moved away, the installation goes through.
    fs::rename(&current, home.base().join("moved")).unwrap();
    ok(home.install(&archive));
    assert_eq!(home.version().as_deref(), Some("new"));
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
        .arg(installer_script())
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

/// With no file of `sandyard setup` there, the option changes nothing. What it does beside such
/// files is in `a_fresh_user_installs_runs_a_yard_and_removes`.
#[test]
fn removing_takes_the_option_that_keeps_the_files_of_setup() {
    let _guard = without_setup();
    if has_administrator_part() {
        println!("SKIPPED: `sandyard setup` has run on this computer");
        return;
    }
    let home = Home::new();
    for words in [
        &["--keep-administrator-files"][..],
        &["--keep-administrator-files", "--yes"],
        &["--yes", "--keep-administrator-files"],
    ] {
        ok(home.install(release(&home, "new")));
        let said = ok(home
            .installer()
            .arg("--remove")
            .args(words)
            .stdin(Stdio::null())
            .output()
            .unwrap());
        assert_eq!(
            said,
            "Sandyard is removed, with nono and pixi beside it. Your settings and logs stay.\n"
        );
        assert!(!home.lib().exists(), "{words:?}");
    }
    ok(home.install(release(&home, "new")));
    // With a rest of a yard it asks. Without a terminal it names the way that keeps the files too.
    fs::create_dir_all(home.data().join("yards/.tmp-old-1")).unwrap();
    let output = home
        .installer()
        .args(["--remove", "--keep-administrator-files"])
        .stdin(Stdio::null())
        .output();
    refused(
        output.unwrap(),
        "run: sh install.sh --remove --yes --keep-administrator-files",
    );
    for words in [
        &["--keep-administrator-files"][..],
        &[
            "--remove",
            "--keep-administrator-files",
            "--keep-administrator-files",
        ],
        &["--remove", "--keep"],
    ] {
        refused(home.installer().args(words).output().unwrap(), "Usage: ");
        assert!(home.lib().exists(), "{words:?}");
    }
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
            .arg(installer_script())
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
        assert_eq!(stopped, stop_of(&pid), "{signal}");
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

#[test]
fn a_tampered_nono_download_is_refused_and_changes_nothing() {
    let real_nono = real_nono_binary();
    let real_nono_bytes = fs::read(&real_nono).unwrap();

    // Build a valid nono .tar.gz with the real nono 0.83.0 binary.
    let scratch = Home::new();
    let valid_nono_tar = scratch.base().join("valid-nono.tar.gz");
    pack_nono_archive(&valid_nono_tar, &real_nono, "nono");
    let valid_tar_bytes = fs::read(&valid_nono_tar).unwrap();

    // A second .tar.gz with different gzip compression, ./nono and an extra file: different
    // archive SHA-256, identical program SHA-256.
    let alt_stage = scratch.base().join("alt-stage");
    fs::create_dir(&alt_stage).unwrap();
    fs::copy(&real_nono, alt_stage.join("nono")).unwrap();
    fs::write(alt_stage.join("EXTRA"), "upstream notice\n").unwrap();
    let alt_nono_tar = scratch.base().join("alt-nono.tar.gz");
    ok(Command::new("/bin/sh")
        .current_dir(&alt_stage)
        .arg("-c")
        .arg("tar -cf - ./nono EXTRA | gzip -1 -n > \"$1\"")
        .arg("sh")
        .arg(&alt_nono_tar)
        .output()
        .unwrap());
    let alt_tar_bytes = fs::read(&alt_nono_tar).unwrap();
    assert_ne!(sha256(&valid_nono_tar), sha256(&alt_nono_tar));

    // Tampered variants of the .tar.gz and of the nono binary inside it.
    let mut flipped_tar = valid_tar_bytes.clone();
    let tar_mid = flipped_tar.len() / 2;
    flipped_tar[tar_mid] ^= 1;
    let half_tar = valid_tar_bytes[..valid_tar_bytes.len() / 2].to_vec();

    let make_nono_tar_from_bytes = |name: &str, bytes: &[u8]| -> Vec<u8> {
        let bin = scratch.base().join(format!("{name}-bin"));
        let tar = scratch.base().join(format!("{name}.tar.gz"));
        fs::write(&bin, bytes).unwrap();
        pack_nono_archive(&tar, &bin, "nono");
        fs::read(&tar).unwrap()
    };
    let mut flipped_bin = real_nono_bytes.clone();
    let bin_mid = flipped_bin.len() / 2;
    flipped_bin[bin_mid] ^= 1;
    let flipped_bin_tar = make_nono_tar_from_bytes("flipped-bin", &flipped_bin);
    let short_bin_tar =
        make_nono_tar_from_bytes("short-bin", &real_nono_bytes[..real_nono_bytes.len() - 1]);
    let mut long_bin = real_nono_bytes.clone();
    long_bin.push(0);
    let long_bin_tar = make_nono_tar_from_bytes("long-bin", &long_bin);

    // Malicious tar archive layouts for nono.tar.gz.
    let victim = scratch.base().join("victim");
    fs::write(&victim, "untouched").unwrap();
    let custom_tar = |label: &str, setup: &dyn Fn(&Path), args: &[&str]| -> Vec<u8> {
        let stage = scratch.base().join(format!("mal-{label}"));
        fs::create_dir(&stage).unwrap();
        setup(&stage);
        let out = scratch.base().join(format!("mal-{label}.tar.gz"));
        ok(Command::new("/usr/bin/tar")
            .current_dir(&stage)
            .args(["-P", "-czf"])
            .arg(&out)
            .args(args)
            .output()
            .unwrap());
        fs::read(&out).unwrap()
    };
    let symlink_tar = custom_tar(
        "symlink",
        &|stage| symlink(&victim, stage.join("nono")).unwrap(),
        &["nono"],
    );
    let hardlink_tar = custom_tar(
        "hardlink",
        &|stage| {
            fs::write(stage.join("other"), &real_nono_bytes).unwrap();
            fs::hard_link(stage.join("other"), stage.join("nono")).unwrap();
        },
        &["other", "nono"],
    );
    let folder_tar = custom_tar(
        "folder",
        &|stage| fs::create_dir(stage.join("nono")).unwrap(),
        &["nono"],
    );
    let twice_tar = custom_tar(
        "twice",
        &|stage| fs::write(stage.join("nono"), &real_nono_bytes).unwrap(),
        &["--hard-dereference", "nono", "nono"],
    );
    let both_spellings_tar = {
        let stage = scratch.base().join("mal-both-spellings");
        fs::create_dir(&stage).unwrap();
        fs::write(stage.join("nono"), &real_nono_bytes).unwrap();
        let tar_plain = scratch.base().join("mal-both.tar");
        ok(Command::new("/usr/bin/tar")
            .current_dir(&stage)
            .arg("-cf")
            .arg(&tar_plain)
            .arg("nono")
            .output()
            .unwrap());
        ok(Command::new("/usr/bin/tar")
            .current_dir(&stage)
            .arg("-rf")
            .arg(&tar_plain)
            .arg("./nono")
            .output()
            .unwrap());
        ok_bytes(
            Command::new("/usr/bin/gzip")
                .args(["-c", "-n"])
                .arg(&tar_plain)
                .output()
                .unwrap(),
        )
    };
    let missing_tar = custom_tar(
        "missing",
        &|stage| fs::write(stage.join("not-nono"), b"other").unwrap(),
        &["not-nono"],
    );
    let fifo_tar = custom_tar(
        "fifo",
        &|stage| {
            ok(Command::new("/usr/bin/mkfifo")
                .arg(stage.join("nono"))
                .output()
                .unwrap());
        },
        &["nono"],
    );
    let traversal_tar = custom_tar(
        "traversal",
        &|stage| {
            fs::write(stage.join("nono"), &flipped_bin).unwrap();
            fs::write(stage.parent().unwrap().join("planted"), b"evil").unwrap();
        },
        &["../planted", "nono"],
    );

    // Build a Sandyard archive asking for the real nono 0.83.0 binary checksum, plus a second
    // archive for testing updates from an older nono version.
    let new_archive = pack(
        &scratch.base().join("real-new"),
        &programs(&scratch.base(), "new"),
    );
    let new_archive_bytes = fs::read(&new_archive).unwrap();
    let new_archive_sum = fs::read(checksum_file(&new_archive)).unwrap();

    let real_pixi = real_pixi_binary();
    let valid_pixi_tar = scratch.base().join("valid-pixi.tar.gz");
    pack_pixi_archive(&valid_pixi_tar, &real_pixi, "pixi");
    let valid_pixi_tar_bytes = fs::read(&valid_pixi_tar).unwrap();

    let mirror = Mirror::new(
        &scratch,
        vec![
            entry(format!("/{RELEASE_ARCHIVE}"), &new_archive_bytes),
            entry(format!("/{RELEASE_ARCHIVE}.sha256"), &new_archive_sum),
            entry(
                format!("/v{NONO_REQUIRED_VERSION}/{NONO_ARCHIVE_NAME}"),
                &valid_tar_bytes,
            ),
            entry(
                format!("/v{PIXI_REQUIRED_VERSION}/{PIXI_ARCHIVE_NAME}"),
                &valid_pixi_tar_bytes,
            ),
            entry("/alt.tar.gz", &alt_tar_bytes),
            entry("/flipped-tar.tar.gz", &flipped_tar),
            (
                "/cut-tar.tar.gz".to_owned(),
                half_tar.clone(),
                valid_tar_bytes.len(),
            ),
            entry("/short-tar.tar.gz", &half_tar),
            entry("/flipped-bin.tar.gz", &flipped_bin_tar),
            entry("/short-bin.tar.gz", &short_bin_tar),
            entry("/long-bin.tar.gz", &long_bin_tar),
            entry("/symlink.tar.gz", &symlink_tar),
            entry("/hardlink.tar.gz", &hardlink_tar),
            entry("/fifo.tar.gz", &fifo_tar),
            entry("/folder.tar.gz", &folder_tar),
            entry("/twice.tar.gz", &twice_tar),
            entry("/both.tar.gz", &both_spellings_tar),
            entry("/missing.tar.gz", &missing_tar),
            entry("/traversal.tar.gz", &traversal_tar),
        ],
    );

    let cases: &[(&str, &str)] = &[
        (
            "https://nono.test/flipped-tar.tar.gz",
            "The nono archive could not",
        ),
        ("https://nono.test/cut-tar.tar.gz", "The download failed."),
        (
            "https://nono.test/short-tar.tar.gz",
            "The nono archive could not",
        ),
        (
            "https://nono.test/flipped-bin.tar.gz",
            "nono does not have the checksum",
        ),
        (
            "https://nono.test/short-bin.tar.gz",
            "nono does not have the checksum",
        ),
        (
            "https://nono.test/long-bin.tar.gz",
            "nono does not have the checksum",
        ),
        (
            "https://nono.test/symlink.tar.gz",
            "nono does not have the checksum",
        ),
        (
            "https://nono.test/hardlink.tar.gz",
            "nono does not have the checksum",
        ),
        (
            "https://nono.test/fifo.tar.gz",
            "nono does not have the checksum",
        ),
        (
            "https://nono.test/folder.tar.gz",
            "does not hold one nono entry",
        ),
        (
            "https://nono.test/twice.tar.gz",
            "does not hold one nono entry",
        ),
        (
            "https://nono.test/both.tar.gz",
            "does not hold one nono entry",
        ),
        (
            "https://nono.test/missing.tar.gz",
            "does not hold one nono entry",
        ),
        (
            "https://nono.test/traversal.tar.gz",
            "nono does not have the checksum",
        ),
        ("http://nono.test/alt.tar.gz", "Only an https address"),
        ("ftp://nono.test/alt.tar.gz", "Only an https address"),
        ("", "The name of the nono archive is empty."),
        ("-x", "Usage: "),
    ];

    // 1. Fresh install: every tampered nono download refuses and leaves nothing installed.
    let fresh = Home::new();
    for &(nono_arg, expected_reason) in cases {
        let output = fresh
            .installer()
            .arg(&new_archive)
            .arg(nono_arg)
            .env("PATH", mirror.path())
            .output()
            .unwrap();
        refused(output, expected_reason);
        assert!(fresh.version().is_none(), "{nono_arg}");
        assert!(!fresh.link().exists(), "{nono_arg}");
        if fresh.lib().exists() {
            assert_eq!(fresh.folders(), 0, "{nono_arg}");
        }
        assert!(!fresh.started(), "{nono_arg}");
        assert_eq!(fs::read_to_string(&victim).unwrap(), "untouched");
    }

    // Local tampered raw nono binary file passed directly is also refused.
    let bad_local_nono = scratch.base().join("bad-local-nono");
    fs::write(&bad_local_nono, &flipped_bin).unwrap();
    refused(
        fresh
            .installer()
            .arg(&new_archive)
            .arg(&bad_local_nono)
            .output()
            .unwrap(),
        "nono does not have the checksum",
    );
    assert!(fresh.version().is_none());

    // Trap proof: nono-needed holds the unpacked program's SHA-256, not the .tar.gz archive's.
    let wrong_pin_archive = scratch.base().join("wrong-pin.tar.gz");
    fs::copy(&new_archive, &wrong_pin_archive).unwrap();
    fs::copy(
        checksum_file(&new_archive),
        checksum_file(&wrong_pin_archive),
    )
    .unwrap();
    rewrite_nono_needed(
        &wrong_pin_archive,
        NONO_REQUIRED_VERSION,
        &sha256(&valid_nono_tar),
    );
    refused(
        fresh
            .installer()
            .arg(&wrong_pin_archive)
            .arg(&valid_nono_tar)
            .output()
            .unwrap(),
        "nono does not have the checksum",
    );
    assert!(fresh.version().is_none());

    // Malformed nono-needed contents inside a forged Sandyard archive are refused.
    for bad_needed in [
        "0.83.0/../../evil 1a4f3d08b981bf3bf201559161d68a84a1929e9e7697e598b1a934227ba0b4b3",
        "0.83.0 short",
        "0.83.0 ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ",
        "0.83.0 1a4f3d08b981bf3bf201559161d68a84a1929e9e7697e598b1a934227ba0b4b3 extra",
    ] {
        let bad_arc = scratch.base().join("bad-needed.tar.gz");
        fs::copy(&new_archive, &bad_arc).unwrap();
        let parts: Vec<&str> = bad_needed.splitn(2, ' ').collect();
        rewrite_nono_needed(&bad_arc, parts[0], parts[1]);
        refused(
            fresh
                .installer()
                .arg(&bad_arc)
                .arg(&valid_nono_tar)
                .output()
                .unwrap(),
            "invalid nono-needed",
        );
        assert!(fresh.version().is_none());
    }

    // Positive control on fresh home: zero-argument `sh install.sh` downloads both Sandyard and
    // nono, verifies both, and starts nothing downloaded.
    ok(fresh
        .installer()
        .env("PATH", mirror.path())
        .output()
        .unwrap());
    assert_eq!(fresh.version().as_deref(), Some("new"));
    assert_eq!(
        sha256(&fresh.lib().join("current/nono")),
        NONO_BINARY_SHA256
    );
    assert!(!fresh.started());

    // 2. Update of an existing installation: every tampered nono download keeps "old" untouched.
    let existing = Home::new();
    ok(existing.install(release(&existing, "old")));
    let old_nono_sha = existing.fake_nono_sha256();
    for &(nono_arg, expected_reason) in cases {
        let output = existing
            .installer()
            .arg(&new_archive)
            .arg(nono_arg)
            .env("PATH", mirror.path())
            .output()
            .unwrap();
        refused(output, expected_reason);
        assert_eq!(existing.version().as_deref(), Some("old"), "{nono_arg}");
        assert_eq!(
            sha256(&existing.lib().join("current/nono")),
            old_nono_sha,
            "{nono_arg}"
        );
        assert_eq!(existing.folders(), 1, "{nono_arg}");
        assert!(!existing.started(), "{nono_arg}");
    }

    // Positive control on update: the alternate .tar.gz (different archive hash, valid program
    // hash) installs and upgrades both Sandyard and nono atomically.
    ok(existing
        .installer()
        .arg(&new_archive)
        .arg("https://nono.test/alt.tar.gz")
        .env("PATH", mirror.path())
        .output()
        .unwrap());
    assert_eq!(existing.version().as_deref(), Some("new"));
    assert_eq!(
        sha256(&existing.lib().join("current/nono")),
        NONO_BINARY_SHA256
    );
    assert!(!existing.started());
}

/// F98 for `pixi`: one changed byte in the archive, truncated download, symlink, missing entry,
/// malformed `pixi-needed`, or non-HTTPS address refuses and leaves everything untouched.
#[test]
fn tampered_or_malformed_pixi_download_is_refused_without_changing_anything() {
    let _guard = without_setup();
    let scratch = Home::new();
    let real_nono = real_nono_binary();
    let real_pixi = real_pixi_binary();
    let real_pixi_bytes = fs::read(&real_pixi).unwrap();

    let valid_nono_tar = scratch.base().join("valid-nono.tar.gz");
    pack_nono_archive(&valid_nono_tar, &real_nono, "nono");
    let valid_pixi_tar = scratch.base().join("valid-pixi.tar.gz");
    pack_pixi_archive(&valid_pixi_tar, &real_pixi, "pixi");
    let valid_tar_bytes = fs::read(&valid_pixi_tar).unwrap();

    let mut flipped_tar = valid_tar_bytes.clone();
    let tar_mid = flipped_tar.len() / 2;
    flipped_tar[tar_mid] ^= 1;
    let half_tar = valid_tar_bytes[..valid_tar_bytes.len() / 2].to_vec();

    let mut flipped_bin = real_pixi_bytes.clone();
    let bin_mid = flipped_bin.len() / 2;
    flipped_bin[bin_mid] ^= 1;
    let flipped_bin_path = scratch.base().join("flipped-pixi-bin");
    fs::write(&flipped_bin_path, &flipped_bin).unwrap();
    let flipped_bin_tar_path = scratch.base().join("flipped-pixi-bin.tar.gz");
    pack_pixi_archive(&flipped_bin_tar_path, &flipped_bin_path, "pixi");
    let flipped_bin_tar = fs::read(&flipped_bin_tar_path).unwrap();

    let victim = scratch.base().join("victim");
    fs::write(&victim, "untouched").unwrap();
    let custom_tar = |label: &str, setup: &dyn Fn(&Path), args: &[&str]| -> Vec<u8> {
        let stage = scratch.base().join(format!("mal-pixi-{label}"));
        fs::create_dir(&stage).unwrap();
        setup(&stage);
        let out = scratch.base().join(format!("mal-pixi-{label}.tar.gz"));
        ok(Command::new("/usr/bin/tar")
            .current_dir(&stage)
            .args(["-P", "-czf"])
            .arg(&out)
            .args(args)
            .output()
            .unwrap());
        fs::read(&out).unwrap()
    };
    let symlink_tar = custom_tar(
        "symlink",
        &|stage| symlink(&victim, stage.join("pixi")).unwrap(),
        &["pixi"],
    );
    let missing_tar = custom_tar(
        "missing",
        &|stage| fs::write(stage.join("not-pixi"), b"other").unwrap(),
        &["not-pixi"],
    );

    let new_archive = pack(
        &scratch.base().join("real-new"),
        &programs(&scratch.base(), "new"),
    );

    let mirror = Mirror::new(
        &scratch,
        vec![
            entry("/flipped-tar.tar.gz", &flipped_tar),
            (
                "/cut-tar.tar.gz".to_owned(),
                half_tar.clone(),
                valid_tar_bytes.len(),
            ),
            entry("/flipped-bin.tar.gz", &flipped_bin_tar),
            entry("/symlink.tar.gz", &symlink_tar),
            entry("/missing.tar.gz", &missing_tar),
        ],
    );

    let cases: &[(&str, &str)] = &[
        (
            "https://pixi.test/flipped-tar.tar.gz",
            "The pixi archive could not",
        ),
        ("https://pixi.test/cut-tar.tar.gz", "The download failed."),
        (
            "https://pixi.test/flipped-bin.tar.gz",
            "pixi does not have the checksum",
        ),
        (
            "https://pixi.test/symlink.tar.gz",
            "pixi does not have the checksum",
        ),
        (
            "https://pixi.test/missing.tar.gz",
            "does not hold one pixi entry",
        ),
        ("http://pixi.test/alt.tar.gz", "Only an https address"),
        ("", "The name of the pixi archive is empty."),
        ("-x", "Usage: "),
    ];

    let fresh = Home::new();
    for &(pixi_arg, expected_reason) in cases {
        let output = fresh
            .installer()
            .arg(&new_archive)
            .arg(&valid_nono_tar)
            .arg(pixi_arg)
            .env("PATH", mirror.path())
            .output()
            .unwrap();
        refused(output, expected_reason);
        assert!(fresh.version().is_none(), "{pixi_arg}");
        assert!(!fresh.link().exists(), "{pixi_arg}");
        if fresh.lib().exists() {
            assert_eq!(fresh.folders(), 0, "{pixi_arg}");
        }
        assert_eq!(fs::read_to_string(&victim).unwrap(), "untouched");
    }

    // Malformed pixi-needed contents inside a forged Sandyard archive are refused.
    for bad_needed in [
        "0.87.0/../../evil 51d801ebdaec6e04d8f3c50bc1d011b3781124314d9847ad46ce84034d9f4723",
        "0.87.0 short",
        "0.87.0 51d801ebdaec6e04d8f3c50bc1d011b3781124314d9847ad46ce84034d9f4723 extra",
    ] {
        let bad_arc = scratch.base().join("bad-pixi-needed.tar.gz");
        fs::copy(&new_archive, &bad_arc).unwrap();
        let parts: Vec<&str> = bad_needed.splitn(2, ' ').collect();
        rewrite_pixi_needed(&bad_arc, parts[0], parts[1]);
        refused(
            fresh
                .installer()
                .arg(&bad_arc)
                .arg(&valid_nono_tar)
                .arg(&valid_pixi_tar)
                .output()
                .unwrap(),
            "invalid pixi-needed",
        );
        assert!(fresh.version().is_none());
    }

    // Update of an existing installation: tampered pixi keeps "old" untouched.
    let existing = Home::new();
    ok(existing.install(release(&existing, "old")));
    let old_pixi_sha = existing.fake_pixi_sha256();
    for &(pixi_arg, expected_reason) in cases {
        let output = existing
            .installer()
            .arg(&new_archive)
            .arg(&valid_nono_tar)
            .arg(pixi_arg)
            .env("PATH", mirror.path())
            .output()
            .unwrap();
        refused(output, expected_reason);
        assert_eq!(existing.version().as_deref(), Some("old"), "{pixi_arg}");
        assert_eq!(
            sha256(&existing.lib().join("current/pixi")),
            old_pixi_sha,
            "{pixi_arg}"
        );
        assert_eq!(existing.folders(), 1, "{pixi_arg}");
    }
}

fn ok_bytes(output: Output) -> Vec<u8> {
    assert!(output.status.success(), "{output:?}");
    output.stdout
}

#[test]
fn only_the_installer_fetches_anything_and_tampered_nono_stops_start() {
    let _guard = without_setup();
    // 1. Source check: Sandyard's Rust code never downloads nono, pixi, or releases.
    let mut stack = vec![Path::new(SOURCE).join("src")];
    let mut rust_files = 0usize;
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let code = fs::read_to_string(&path).unwrap();
                for forbidden in [
                    "releases/download",
                    "releases/latest/download",
                    "/usr/bin/curl",
                    "Command::new(\"curl\")",
                    "Command::new(\"wget\")",
                ] {
                    assert!(
                        !code.contains(forbidden),
                        "{path:?} must not contain download logic ({forbidden})"
                    );
                }
                rust_files += 1;
            }
        }
    }
    assert!(rust_files > 20);

    if has_administrator_part() {
        println!("SKIPPED: `/usr/lib/sandyard` exists on this machine; disposable test checks it");
        return;
    }

    // 2. Runtime check: no Sandyard command invokes curl or wget, even when nono is damaged or
    // missing, and one changed byte in nono stops both `check` and `run`.
    let home = Home::new();
    let built = home.base().join("built");
    fs::create_dir(&built).unwrap();
    fs::copy(env!("CARGO_BIN_EXE_sandyard"), built.join("sandyard")).unwrap();
    fs::copy(
        env!("CARGO_BIN_EXE_sandyard-wall"),
        built.join("sandyard-wall"),
    )
    .unwrap();
    let archive = pack(&home.base().join("out"), &built);
    let real_nono = real_nono_binary();
    let real_pixi = real_pixi_binary();
    ok(home
        .installer()
        .arg(&archive)
        .arg(&real_nono)
        .arg(&real_pixi)
        .output()
        .unwrap());

    let _ = home.stand_in("curl", "echo curl >>\"$HOME/fetched\"; exit 99");
    let trap_path = home.stand_in("wget", "echo wget >>\"$HOME/fetched\"; exit 99");

    let shop = home.base().join("shop");
    fs::create_dir(&shop).unwrap();
    for args in [
        &["init", "-q", "-b", "main"][..],
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "base",
        ][..],
    ] {
        ok(
            test_git::disable_auto_maintenance(home.command("/usr/bin/git").current_dir(&shop))
                .args(args)
                .output()
                .unwrap(),
        );
    }

    let run_sandyard = |args: &[&str]| -> Output {
        home.command(home.link())
            .current_dir(&shop)
            .env("PATH", &trap_path)
            .args(args)
            .output()
            .unwrap()
    };

    ok(run_sandyard(&["--version"]));
    ok(run_sandyard(&["allow", "--global", "docs.example"]));
    refused(run_sandyard(&["log"]), "There is no yard for the project");

    // Flip one byte in the installed nono binary.
    let installed_nono = home.lib().join("current/nono");
    let mut damaged = fs::read(&installed_nono).unwrap();
    let mid = damaged.len() / 2;
    damaged[mid] ^= 1;
    let mode = fs::metadata(&installed_nono).unwrap().permissions().mode() & 0o777;
    helpers::write(&installed_nono, &damaged, mode);

    let marker = home.base().join("should-not-run");
    let check_out = run_sandyard(&["check"]);
    assert!(!check_out.status.success(), "{check_out:?}");
    let check_text = format!("{}{}", text(&check_out.stdout), text(&check_out.stderr));
    assert!(check_text.contains("nono: failed"), "{check_text}");
    assert!(check_text.contains("its checksum is"), "{check_text}");

    let run_damaged = run_sandyard(&["run", "--", "/usr/bin/touch", marker.to_str().unwrap()]);
    refused(run_damaged, "missing-protection");
    assert!(!marker.exists());

    // Remove nono completely: Sandyard still never tries to download it.
    fs::remove_file(&installed_nono).unwrap();
    let check_missing = run_sandyard(&["check"]);
    assert!(!check_missing.status.success(), "{check_missing:?}");
    let missing_text = format!(
        "{}{}",
        text(&check_missing.stdout),
        text(&check_missing.stderr)
    );
    assert!(
        missing_text.contains("nono is not installed"),
        "{missing_text}"
    );
    refused(
        run_sandyard(&["run", "--", "/usr/bin/touch", marker.to_str().unwrap()]),
        "missing-protection",
    );
    assert!(!marker.exists());
    assert!(
        !home.home().join("fetched").exists(),
        "Sandyard itself attempted a download"
    );

    // Same F23 check for pixi: restore nono, then flip one byte in pixi and remove pixi.
    helpers::install(&real_nono, &installed_nono);
    let installed_pixi = home.lib().join("current/pixi");
    let mut damaged_pixi = fs::read(&installed_pixi).unwrap();
    let pixi_mid = damaged_pixi.len() / 2;
    damaged_pixi[pixi_mid] ^= 1;
    let mode = fs::metadata(&installed_pixi).unwrap().permissions().mode() & 0o777;
    helpers::write(&installed_pixi, &damaged_pixi, mode);

    let check_bad_pixi = run_sandyard(&["check"]);
    assert!(!check_bad_pixi.status.success(), "{check_bad_pixi:?}");
    let bad_pixi_text = format!(
        "{}{}",
        text(&check_bad_pixi.stdout),
        text(&check_bad_pixi.stderr)
    );
    assert!(bad_pixi_text.contains("pixi: failed"), "{bad_pixi_text}");
    assert!(bad_pixi_text.contains("its checksum is"), "{bad_pixi_text}");
    refused(
        run_sandyard(&["run", "--", "/usr/bin/touch", marker.to_str().unwrap()]),
        "missing-protection",
    );
    assert!(!marker.exists());

    fs::remove_file(&installed_pixi).unwrap();
    let check_missing_pixi = run_sandyard(&["check"]);
    assert!(
        !check_missing_pixi.status.success(),
        "{check_missing_pixi:?}"
    );
    let missing_pixi_text = format!(
        "{}{}",
        text(&check_missing_pixi.stdout),
        text(&check_missing_pixi.stderr)
    );
    assert!(
        missing_pixi_text.contains("pixi is not installed"),
        "{missing_pixi_text}"
    );
    refused(
        run_sandyard(&["run", "--", "/usr/bin/touch", marker.to_str().unwrap()]),
        "missing-protection",
    );
    assert!(!marker.exists());
    assert!(
        !home.home().join("fetched").exists(),
        "Sandyard itself attempted a download"
    );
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

fn mount_tmpfs(disk: &Path, size: &str) -> Mounted {
    fs::create_dir_all(disk).unwrap();
    // SAFETY: Neither call takes a pointer or can fail.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let options = format!("size={size},mode=755,uid={uid},gid={gid}");
    ok(sudo(&[
        "/usr/bin/mount",
        "-t",
        "tmpfs",
        "-o",
        &options,
        "tmpfs",
        disk.to_str().unwrap(),
    ]));
    Mounted(disk.to_path_buf())
}

#[test]
fn a_full_disk_leaves_the_old_version() {
    if !disposable() {
        return;
    }
    let home = Home::new();
    // The programs are on a small disk of their own.
    let disk = home.home().join(".local/lib");
    let _mounted = mount_tmpfs(&disk, "1m");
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
        rewrite_nono_needed(&archive, NONO_REQUIRED_VERSION, &home.fake_nono_sha256());
        rewrite_pixi_needed(&archive, PIXI_REQUIRED_VERSION, &home.fake_pixi_sha256());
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

#[test]
fn an_oversized_nono_archive_member_stops_at_64_mib() {
    if !disposable() {
        return;
    }
    let home = Home::new();
    // A 160 MiB tmpfs easily holds 64 MiB + 1 byte, while a 2 GiB unpacked member would fill it.
    let disk = home.home().join(".local/lib");
    let _mounted = mount_tmpfs(&disk, "160m");
    ok(home.install(release(&home, "old")));

    // Stream-generate a ~2 MiB .tar.gz holding a 2 GiB `nono` member below `target/`, without
    // writing 2 GiB uncompressed to disk.
    let bomb_tar = home.base().join("bomb-nono.tar.gz");
    let make_bomb = r#"
import gzip, io, sys, tarfile
size = 2 * 1024 * 1024 * 1024
class Zeros(io.RawIOBase):
    def __init__(self, left):
        self.left = left
    def readinto(self, b):
        n = min(len(b), self.left)
        b[:n] = b"\0" * n
        self.left -= n
        return n
with gzip.open(sys.argv[1], "wb", compresslevel=6) as gz:
    with tarfile.open(mode="w|", fileobj=gz) as tf:
        info = tarfile.TarInfo("nono")
        info.size = size
        info.mode = 0o755
        tf.addfile(info, Zeros(size))
"#;
    ok(Command::new("python3")
        .args(["-c", make_bomb])
        .arg(&bomb_tar)
        .output()
        .unwrap());
    let bomb_bytes = fs::read(&bomb_tar).unwrap();
    assert!(bomb_bytes.len() < 8 << 20, "{}", bomb_bytes.len());

    let nono_two = home.base().join("nono-two");
    fs::write(&nono_two, "stand-in of nono 9.9.10\n").unwrap();
    let good_nono_tar = home.base().join("good-nono.tar.gz");
    pack_nono_archive(&good_nono_tar, &nono_two, "nono");
    let good_nono_bytes = fs::read(&good_nono_tar).unwrap();

    let new_arc = release(&home, "new");
    rewrite_nono_needed(&new_arc, "9.9.10", &sha256(&nono_two));
    let mirror = Mirror::new(
        &home,
        vec![
            entry("/bomb.tar.gz", &bomb_bytes),
            entry("/good.tar.gz", &good_nono_bytes),
        ],
    );

    let out = home
        .installer()
        .arg(&new_arc)
        .arg("https://nono.test/bomb.tar.gz")
        .env("PATH", mirror.path())
        .output()
        .unwrap();
    refused(out, "nono is larger than 64 MiB");
    assert_eq!(home.version().as_deref(), Some("old"));
    assert_eq!(home.folders(), 1);

    // Positive control: a normal nono archive installs cleanly on the same 160 MiB disk.
    ok(home
        .installer()
        .arg(&new_arc)
        .arg("https://nono.test/good.tar.gz")
        .env("PATH", mirror.path())
        .output()
        .unwrap());
    assert_eq!(home.version().as_deref(), Some("new"));
}

const USER: &str = "sandyard-fresh";

/// On Ubuntu nothing of your own installation changes before the files of `sandyard setup` are
/// gone, and those go only after the last check of a removal. So a refusal, or a stop at the
/// password question, leaves both halves as they were.
#[test]
fn a_late_refusal_keeps_the_files_of_setup_and_your_own() {
    if !disposable() {
        return;
    }
    let _alone = ADMINISTRATOR
        .write()
        .unwrap_or_else(PoisonError::into_inner);
    assert!(!has_administrator_part(), "this machine is not fresh");
    struct Planted;
    impl Drop for Planted {
        fn drop(&mut self) {
            sudo(&["/usr/bin/rm", "-rf", "/usr/lib/sandyard"]);
        }
    }
    let home = Home::new();
    home.upgraded();
    // A program whose setup takes the planted folder away, as the real one does with the password.
    // With HOW=stop the script ends at the password question, and with HOW=keep setup is refused.
    let programs = programs(&home.base(), "setup");
    executable(
        &programs.join("sandyard"),
        "#!/bin/sh\necho \"$*\" >>\"$HOME/started\"\n\
         [ \"$1\" != delete ] || . \"$HOME/answers\"\n\
         [ \"$*\" = 'setup --remove' ] || exit 0\n\
         case ${HOW-} in\n\
         stop) kill -KILL \"$SCRIPT\"; exit 1 ;;\n\
         keep) exit 1 ;;\n\
         wait) \"$HOME/.local/lib/sandyard/current/launcher\" run -- /usr/bin/true &\n\
               pid=$!\n\
               timeout 5 sh -c 'until readlink /proc/\"$1\"/fd/* | grep -Fxq \"$XDG_DATA_HOME/sandyard/upgrade/lock\"; do sleep .05; done' sh \"$pid\" || exit 1 ;;\n\
         esac\n\
         exec /usr/bin/sudo -n /usr/bin/rm -r /usr/lib/sandyard\n# GLIBC_2.34\n",
    );
    let archive = pack(&home.base().join("release-setup"), &programs);
    rewrite_nono_needed(&archive, NONO_REQUIRED_VERSION, &home.fake_nono_sha256());
    rewrite_pixi_needed(&archive, PIXI_REQUIRED_VERSION, &home.fake_pixi_sha256());
    ok(home.install(&archive));
    ok(sudo(&["/usr/bin/mkdir", "/usr/lib/sandyard"]));
    let _planted = Planted;
    fs::create_dir_all(home.data().join("yards/yard-1")).unwrap();
    let lock = home.data().join("upgrade/lock");
    File::create(&lock).unwrap();
    let counting = fs::read_link(home.lib().join("current")).unwrap();
    let both_halves = || {
        assert!(Path::new("/usr/lib/sandyard").is_dir());
        assert_eq!(fs::read_link(home.lib().join("current")).unwrap(), counting);
        assert!(fs::metadata(home.link()).unwrap().is_file());
    };
    let started = || fs::read_to_string(home.home().join("started")).unwrap_or_default();
    let remove = |how: &str| {
        home.command("/bin/sh")
            .args(["-c", "SCRIPT=$$; export SCRIPT; exec /bin/sh \"$@\"", "sh"])
            .arg(script("install.sh"))
            .args(["--remove", "--yes"])
            .env("HOW", how)
            .output()
            .unwrap()
    };
    let answer = |more: &str| {
        let text = format!("{more}echo '`sandyard delete` would delete the yard'\n");
        fs::write(home.home().join("answers"), text).unwrap();
    };

    // What leads to the version cannot be read, so it could not be put back. The script says so
    // before it starts anything: as an unreadable link, and as a folder that a backup made of it.
    answer("");
    let unreadable = "Cannot read the link ";
    let path = home.stand_in(
        "readlink",
        "for last; do :; done\n\
         case $last in */current) exit 1 ;; esac\n\
         exec /usr/bin/readlink \"$@\"",
    );
    let output = home
        .installer()
        .args(["--remove", "--yes"])
        .env("PATH", path)
        .output();
    refused(output.unwrap(), unreadable);
    both_halves();
    assert_eq!(started(), "");
    let current = home.lib().join("current");
    fs::remove_file(&current).unwrap();
    ok(Command::new("/usr/bin/cp")
        .arg("-a")
        .arg(home.lib().join(&counting))
        .arg(&current)
        .output()
        .unwrap());
    refused(remove(""), unreadable);
    assert!(Path::new("/usr/lib/sandyard").is_dir());
    assert!(current.join("sandyard").is_file());
    assert_eq!(started(), "");
    fs::remove_dir_all(&current).unwrap();
    symlink(&counting, &current).unwrap();

    // Another command takes the stores while the script looks into the yard, after its first check.
    answer(
        "exec 8<\"$XDG_DATA_HOME/sandyard/upgrade/lock\"\n\
         flock 8\n\
         sleep 60 >/dev/null 2>&1 9<&- &\n\
         echo $! >\"$HOME/holder\"\n\
         exec 8<&-\n",
    );
    let output = remove("");
    let holder = fs::read_to_string(home.home().join("holder")).unwrap();
    let stopped = Command::new("/usr/bin/kill").arg(holder.trim()).status();
    assert!(stopped.unwrap().success());
    refused(
        output,
        "Sandyard is running. End the open sandyard command, then run this again.",
    );
    both_halves();
    assert!(!started().contains("setup"), "{}", started());
    wait_until_lock_free(&lock);
    answer("");

    // The script ends at the password question, without a chance to put anything back.
    let output = remove("stop");
    assert_eq!(output.status.signal(), Some(libc::SIGKILL), "{output:?}");
    both_halves();
    assert!(started().ends_with("setup --remove\n"), "{}", started());

    // A setup that takes nothing away leaves your own, too.
    fs::remove_file(home.home().join("started")).unwrap();
    refused(remove("keep"), "nothing of yours was removed");
    both_halves();
    assert!(started().ends_with("setup --remove\n"), "{}", started());

    // The control: without either, both halves go.
    ok(remove(""));
    assert!(!Path::new("/usr/lib/sandyard").exists());
    assert!(!home.lib().exists() && home.link().symlink_metadata().is_err());

    // While setup asks for the password, an actual launcher starts and waits on
    // the store lock. It must not leave just the owner's half installed.
    ok(home.install(&archive));
    ok(sudo(&["/usr/bin/mkdir", "/usr/lib/sandyard"]));
    fs::copy(env!("CARGO_BIN_EXE_sandyard"), current.join("launcher")).unwrap();
    fs::set_permissions(lock.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
    for file in [lock.clone(), lock.with_file_name("state")] {
        fs::set_permissions(file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let output = remove("wait");
    let refusal = text(&output.stderr);
    ok(output);
    assert!(
        refusal.contains("The stores of Sandyard are in use"),
        "{refusal}"
    );
    assert!(!has_administrator_part());
    assert!(!home.lib().exists() && home.link().symlink_metadata().is_err());
}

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

    /// A shell line of this user, with nothing of ours and no Rust on PATH.
    fn command(&self, line: &str) -> Command {
        let mut command = Command::new("/usr/bin/sudo");
        let shim_bin = self.share.join("bin");
        command
            .current_dir("/")
            .stdin(Stdio::null())
            .args(["-n", "-u", USER, "--", "/usr/bin/env", "-i"])
            .arg(format!("HOME=/home/{USER}"))
            .arg(format!(
                "PATH={}:/home/{USER}/.local/bin:{SYSTEM_PATH}",
                shim_bin.display()
            ))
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
        if Path::new("/etc/apparmor.d/sandyard").exists() {
            sudo(&[
                "/usr/sbin/apparmor_parser",
                "-R",
                "/etc/apparmor.d/sandyard",
            ]);
        }
        sudo(&[
            "/usr/bin/rm",
            "-rf",
            "/usr/lib/sandyard",
            "/usr/lib/.sandyard.setup",
            "/usr/lib/.nono-test-backup",
            "/etc/apparmor.d/sandyard",
            "/etc/apparmor.d/.sandyard.setup",
        ]);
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

/// The whole way on Ubuntu without Rust: one-command install of Sandyard and nono, tamper
/// refusals, setup, check, run, no-fetch verification, running-yard refusal, update keeping a
/// yard's sign-in/settings/logs, and clean removal.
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
    let archive_v1 = pack(&built.base().join("out-v1"), &folder);
    let archive_v2 = pack_another(&built.base().join("out-v2"), &folder);
    assert_ne!(sha256(&archive_v1), sha256(&archive_v2));

    let real_nono = real_nono_binary();
    let nono_tar = built.base().join("nono.tar.gz");
    pack_nono_archive(&nono_tar, &real_nono, "nono");
    let real_pixi = real_pixi_binary();
    let pixi_tar = built.base().join("pixi.tar.gz");
    pack_pixi_archive(&pixi_tar, &real_pixi, "pixi");

    // Prepare tampered copies (1 byte flipped in archive, in nono, and in pixi).
    let mut bad_archive_bytes = fs::read(&archive_v1).unwrap();
    let arc_mid = bad_archive_bytes.len() / 2;
    bad_archive_bytes[arc_mid] ^= 1;

    let mut bad_nono_bin_bytes = fs::read(&real_nono).unwrap();
    let nono_mid = bad_nono_bin_bytes.len() / 2;
    bad_nono_bin_bytes[nono_mid] ^= 1;
    let bad_nono_bin = built.base().join("bad-nono-bin");
    fs::write(&bad_nono_bin, &bad_nono_bin_bytes).unwrap();
    let bad_nono_tar = built.base().join("bad-nono.tar.gz");
    pack_nono_archive(&bad_nono_tar, &bad_nono_bin, "nono");

    let mut bad_pixi_bin_bytes = fs::read(&real_pixi).unwrap();
    let pixi_mid = bad_pixi_bin_bytes.len() / 2;
    bad_pixi_bin_bytes[pixi_mid] ^= 1;
    let bad_pixi_bin = built.base().join("bad-pixi-bin");
    fs::write(&bad_pixi_bin, &bad_pixi_bin_bytes).unwrap();
    let bad_pixi_tar = built.base().join("bad-pixi.tar.gz");
    pack_pixi_archive(&bad_pixi_tar, &bad_pixi_bin, "pixi");

    let installer_bytes = fs::read(installer_script()).unwrap();
    let v1_bytes = fs::read(&archive_v1).unwrap();
    let v1_sum = fs::read(checksum_file(&archive_v1)).unwrap();
    let v2_bytes = fs::read(&archive_v2).unwrap();
    let v2_sum = fs::read(checksum_file(&archive_v2)).unwrap();
    let nono_tar_bytes = fs::read(&nono_tar).unwrap();
    let bad_nono_tar_bytes = fs::read(&bad_nono_tar).unwrap();
    let pixi_tar_bytes = fs::read(&pixi_tar).unwrap();
    let bad_pixi_tar_bytes = fs::read(&bad_pixi_tar).unwrap();

    let mirror = Mirror::in_folder(
        &user.share,
        vec![
            entry("/install.sh", &installer_bytes),
            entry(format!("/v1/{RELEASE_ARCHIVE}"), &v1_bytes),
            entry(format!("/v1/{RELEASE_ARCHIVE}.sha256"), &v1_sum),
            entry(format!("/v2/{RELEASE_ARCHIVE}"), &v2_bytes),
            entry(format!("/v2/{RELEASE_ARCHIVE}.sha256"), &v2_sum),
            entry(format!("/bad-arc/{RELEASE_ARCHIVE}"), &bad_archive_bytes),
            entry(format!("/bad-arc/{RELEASE_ARCHIVE}.sha256"), &v1_sum),
            entry(
                format!("/nono-good/v{NONO_REQUIRED_VERSION}/{NONO_ARCHIVE_NAME}"),
                &nono_tar_bytes,
            ),
            entry(
                format!("/nono-bad/v{NONO_REQUIRED_VERSION}/{NONO_ARCHIVE_NAME}"),
                &bad_nono_tar_bytes,
            ),
            entry(
                format!("/pixi-good/v{PIXI_REQUIRED_VERSION}/{PIXI_ARCHIVE_NAME}"),
                &pixi_tar_bytes,
            ),
            entry(
                format!("/pixi-bad/v{PIXI_REQUIRED_VERSION}/{PIXI_ARCHIVE_NAME}"),
                &bad_pixi_tar_bytes,
            ),
        ],
    );
    mirror.route("/v1", "/nono-good");
    mirror.route_pixi("/pixi-good");

    // Clean machine checks: no Rust on PATH, required system packages present.
    assert!(!user.run("command -v cargo").status.success());
    assert!(!user.run("command -v rustc").status.success());
    ok(user.run("command -v bwrap && command -v git && command -v curl"));

    let shared_installer = user.share.join("install.sh");
    helpers::install(&installer_script(), &shared_installer);
    fs::set_permissions(&shared_installer, fs::Permissions::from_mode(0o755)).unwrap();
    refused(
        sudo(&["/bin/sh", shared_installer.to_str().unwrap(), "--remove"]),
        "without sudo",
    );

    let one_command = "curl --proto '=https' --tlsv1.2 -fsSL \
        https://github.com/atlas-shipyard/sandyard/releases/latest/download/install.sh \
        -o ~/install.sh && sh ~/install.sh";
    let install = "sh ~/install.sh";
    let remove = "sh ~/install.sh --remove";

    // F98 on clean home: one changed byte in the archive, in nono, and in pixi changes nothing.
    mirror.route("/bad-arc", "/nono-good");
    refused(user.run(one_command), "does not have the checksum");
    ok(user.run("test ! -e ~/.local/bin/sandyard -a ! -e ~/.local/lib/sandyard/current"));

    mirror.route("/v1", "/nono-bad");
    refused(user.run(install), "nono does not have the checksum");
    ok(user.run("test ! -e ~/.local/bin/sandyard -a ! -e ~/.local/lib/sandyard/current"));

    mirror.route("/v1", "/nono-good");
    mirror.route_pixi("/pixi-bad");
    refused(user.run(install), "pixi does not have the checksum");
    ok(user.run("test ! -e ~/.local/bin/sandyard -a ! -e ~/.local/lib/sandyard/current"));

    // F97: one documented command installs Sandyard, nono 0.83.0 and pixi 0.87.0 without Rust.
    mirror.route_pixi("/pixi-good");
    let said = ok(user.run(one_command));
    assert!(
        said.contains(&format!(
            "nono {NONO_REQUIRED_VERSION} is checked and installed beside it."
        )),
        "{said}"
    );
    assert!(
        said.contains(&format!(
            "pixi {PIXI_REQUIRED_VERSION} is checked and installed beside it."
        )),
        "{said}"
    );
    assert!(!said.contains("needs nono"), "{said}");
    assert!(said.contains("'sandyard setup'"), "{said}");
    ok(user.run(
        "test -x ~/.local/lib/sandyard/current/nono -a -x ~/.local/lib/sandyard/current/pixi",
    ));

    assert!(!user.run("sandyard check").status.success());
    user.may_administer(true);
    ok(user.run("sandyard setup"));
    user.may_administer(false);
    ok(user.run("sandyard check"));

    let git = "GIT_CEILING_DIRECTORIES=/proc/self/cwd/.. git -c maintenance.auto=false -c gc.auto=0 \
               -c user.name=Test -c user.email=test@example.invalid";
    ok(user.run(&format!(
        "{git} init -q -b main ~/shop && cd ~/shop && {git} commit -q --allow-empty -m base"
    )));
    ok(user.run("cd ~/shop && sandyard run --memory 256M -- /usr/bin/true"));

    // F23: no command except the installer fetches anything, and one changed byte of nono stops start.
    mirror.forbid();
    ok(user.run("sandyard check"));
    ok(user.run("cd ~/shop && sandyard run --memory 256M -- /usr/bin/true"));

    ok(sudo(&[
        "/usr/bin/cp",
        "/usr/lib/sandyard/nono",
        "/usr/lib/.nono-test-backup",
    ]));
    let mut tampered_sys_nono = fs::read("/usr/lib/sandyard/nono").unwrap();
    tampered_sys_nono[nono_mid] ^= 1;
    let tampered_tmp = built.base().join("tampered-sys-nono");
    fs::write(&tampered_tmp, &tampered_sys_nono).unwrap();
    ok(sudo(&[
        "/usr/bin/install",
        "-m755",
        tampered_tmp.to_str().unwrap(),
        "/usr/lib/sandyard/nono",
    ]));
    let bad_check = user.run("sandyard check");
    assert!(!bad_check.status.success(), "{bad_check:?}");
    let bad_check_out = format!("{}{}", text(&bad_check.stdout), text(&bad_check.stderr));
    assert!(bad_check_out.contains("nono: failed"), "{bad_check_out}");
    assert!(bad_check_out.contains("its checksum is"), "{bad_check_out}");
    refused(
        user.run("cd ~/shop && sandyard run --memory 256M -- /usr/bin/touch ~/shop/should-not-run"),
        "is not nono 0.83.0: its checksum is",
    );
    ok(user.run("test ! -e ~/shop/should-not-run -a ! -e ~/unexpected-fetch"));
    ok(sudo(&[
        "/usr/bin/mv",
        "-f",
        "/usr/lib/.nono-test-backup",
        "/usr/lib/sandyard/nono",
    ]));
    ok(user.run("sandyard check"));

    // F23 for pixi: one changed byte in installed pixi stops both check and start.
    ok(user.run("cp ~/.local/lib/sandyard/current/pixi ~/.pixi-test-backup"));
    let shared_bad_pixi = user.share.join("tampered-user-pixi");
    fs::write(&shared_bad_pixi, &bad_pixi_bin_bytes).unwrap();
    fs::set_permissions(&shared_bad_pixi, fs::Permissions::from_mode(0o755)).unwrap();
    ok(user.run(&format!(
        "install -m755 {} ~/.local/lib/sandyard/current/pixi",
        shared_bad_pixi.display()
    )));
    let bad_pixi_check = user.run("sandyard check");
    assert!(!bad_pixi_check.status.success(), "{bad_pixi_check:?}");
    let bad_pixi_out = format!(
        "{}{}",
        text(&bad_pixi_check.stdout),
        text(&bad_pixi_check.stderr)
    );
    assert!(bad_pixi_out.contains("pixi: failed"), "{bad_pixi_out}");
    assert!(bad_pixi_out.contains("its checksum is"), "{bad_pixi_out}");
    refused(
        user.run("cd ~/shop && sandyard run --memory 256M -- /usr/bin/touch ~/shop/should-not-run"),
        "is not pixi 0.87.0: its checksum is",
    );
    ok(user.run("test ! -e ~/shop/should-not-run -a ! -e ~/unexpected-fetch"));
    ok(user.run("mv -f ~/.pixi-test-backup ~/.local/lib/sandyard/current/pixi"));
    ok(user.run("sandyard check"));

    // Custom config.toml settings, plus a running yard with a sign-in and an unlanded commit.
    let custom_config =
        "allowed_servers = [\"docs.example:443\"]\n\n[limits]\nmemory = \"512MB\"\n";
    ok(user.run(&format!(
        "mkdir -p ~/.config/sandyard && printf '%s' '{custom_config}' > ~/.config/sandyard/config.toml"
    )));
    let mut yard = user
        .command(&format!(
            "cd ~/shop && exec sandyard run -- /bin/sh -c \
             'mkdir -p ~/.claude && printf \"signin-marker-kept\\n\" > ~/.claude/.credentials.json \
              && {git} commit -q --allow-empty -m agent && exec /usr/bin/sleep 300'"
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
    mirror.route("/v2", "/nono-good");
    mirror.route_pixi("/pixi-good");
    let everything = "test -x ~/.local/bin/sandyard -a -x /usr/lib/sandyard/sandyard-wall \
                      -a -f /etc/apparmor.d/sandyard";
    for line in [remove, install] {
        refused(user.run(line), "A yard is running or in use: ");
        ok(user.run(everything));
    }
    ok(user.run("cd ~/shop && sandyard stop"));
    yard.wait_with_output().unwrap();

    // Snapshot sign-in, custom settings and run logs before updating to v2.
    let signin_before =
        ok(user.run("cat ~/.local/share/sandyard/yards/yard-1/home/.claude/.credentials.json"));
    assert_eq!(signin_before, "signin-marker-kept\n");
    let config_before = ok(user.run("cat ~/.config/sandyard/config.toml"));
    assert_eq!(config_before, custom_config);
    let logs_before = ok(user.run("ls -1 ~/.local/state/sandyard/logs/*.jsonl"));
    assert!(!logs_before.trim().is_empty());
    let first_log = logs_before.lines().next().unwrap().trim().to_owned();
    let log_content_before = ok(user.run(&format!("cat '{first_log}'")));

    // F98 update: update to v2 and verify yard sign-in, custom config.toml and logs stay intact.
    let update_said = ok(user.run(install));
    assert!(
        update_said.contains("Your yards, settings and logs are as before."),
        "{update_said}"
    );
    user.may_administer(true);
    ok(user.run("sandyard setup"));
    user.may_administer(false);
    assert_eq!(
        ok(user.run("cat ~/.local/share/sandyard/yards/yard-1/home/.claude/.credentials.json")),
        signin_before
    );
    assert_eq!(
        ok(user.run("cat ~/.config/sandyard/config.toml")),
        config_before
    );
    assert_eq!(
        ok(user.run(&format!("cat '{first_log}'"))),
        log_content_before
    );
    let post_update =
        user.run("cd ~/shop && sandyard run -- /bin/sh -c 'cat ~/.claude/.credentials.json'");
    assert!(post_update.status.success(), "{post_update:?}");
    assert_eq!(text(&post_update.stdout), "signin-marker-kept\n");
    let post_update_err = text(&post_update.stderr);
    assert!(
        post_update_err.contains("512 MiB of memory"),
        "{post_update_err}"
    );
    assert!(
        post_update_err.contains("docs.example"),
        "{post_update_err}"
    );

    // The removal shows the work, and goes on only with a yes.
    let output = user.run(remove);
    let said = text(&output.stdout);
    refused(output, "Nothing was removed. Without a terminal");
    let yard_info = about(&said, "yard-1").join("\n");
    let project = format!("  Project: \"/home/{USER}/shop\"");
    assert!(yard_info.contains(&project), "{said}");
    assert!(
        yard_info.contains("sandyard: refused: unlanded-commits"),
        "{said}"
    );
    assert!(
        yard_info.contains("1 commit since the saved base"),
        "{said}"
    );
    assert!(!said.contains("Could not find out"), "{said}");
    ok(user.run(everything));
    // From a terminal, where the look with the real program runs beside the script.
    let typed = text(
        &user
            .run(&format!("printf 'n\\n' | script -qec '{remove}' /dev/null"))
            .stdout,
    );
    for part in [
        "1 commit since the saved base",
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

    // Without the administrator's password nothing is removed, and the message names the way on.
    user.may_administer(false);
    let yes = format!("{remove} --yes");
    let output = user.run(&yes);
    let message = text(&output.stderr);
    refused(output, "nothing of yours was removed");
    assert!(message.contains("--keep-administrator-files"), "{message}");
    ok(user.run(everything));
    ok(user.run("sandyard check"));

    // A user without that password, on a computer that others use too: only their own goes.
    let said = ok(user.run(&format!("{yes} --keep-administrator-files")));
    assert!(
        said.contains("What 'sandyard setup' installed stays"),
        "{said}"
    );
    ok(user.run(
        "test ! -e ~/.local/lib/sandyard -a ! -e ~/.local/bin/sandyard \
         -a -x /usr/lib/sandyard/sandyard-wall -a -f /etc/apparmor.d/sandyard",
    ));
    // The files still serve: installed again, a yard is ready without a new setup.
    ok(user.run(install));
    ok(user.run("sandyard check"));

    // With it, everything of the programs goes and the yard stays.
    user.may_administer(true);
    let said = ok(user.run(&yes));
    assert!(said.contains("1 commit since the saved base"), "{said}");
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

    // Installing again brings everything back in one command (plus setup on Ubuntu).
    ok(user.run(install));
    ok(user.run("sandyard setup"));
    refused(
        user.run("cd ~/shop && sandyard delete --dry-run"),
        "1 commit since the saved base",
    );
    ok(user.run("cd ~/shop && sandyard delete --force"));
    let said = ok(user.run(remove));
    assert!(!said.contains("Your yards"), "{said}");
    gone();
}

/// Clean empty-home verification on Arch or Omarchy without Rust on PATH and without `sudo`.
/// Run on Arch once no other yards are active on the host:
///   cargo test --test install -- --ignored --exact --nocapture \
///     arch_empty_home_without_rust_installs_checks_and_runs_a_yard
#[test]
#[ignore = "not in ci.yml: tests/release/run.py runs it on Arch, when no other yard runs"]
fn arch_empty_home_without_rust_installs_checks_and_runs_a_yard() {
    empty_home_without_rust_installs_checks_and_runs_a_yard(
        &["ID=arch", "ID=omarchy"],
        "Arch or Omarchy",
    );
}

/// The same on Debian 13, where `sandyard setup` does nothing. The installed suite runs it in
/// place of the Ubuntu test, with the user's systemd session active and no other yard running.
#[test]
#[ignore = "not in ci.yml: tests/release/run.py runs it on Debian, when no other yard runs"]
fn debian_empty_home_without_rust_installs_checks_and_runs_a_yard() {
    empty_home_without_rust_installs_checks_and_runs_a_yard(&["ID=debian"], "Debian");
}

/// Clean empty-home verification without Rust on PATH and without `sudo`, on a system whose
/// `ID` in os-release is one of `ids`: no administrator's files, only the user's own session.
fn empty_home_without_rust_installs_checks_and_runs_a_yard(ids: &[&str], system: &str) {
    let os_release = fs::read_to_string("/etc/os-release").unwrap();
    assert!(
        os_release.lines().any(|l| ids.contains(&l)),
        "this test is for {system}: {os_release}"
    );
    assert!(
        !has_administrator_part(),
        "/usr/lib/sandyard or /etc/apparmor.d/sandyard exists on this {system} host"
    );

    let home = Home::new();
    let built = home.base().join("built");
    fs::create_dir(&built).unwrap();
    fs::copy(env!("CARGO_BIN_EXE_sandyard"), built.join("sandyard")).unwrap();
    fs::copy(
        env!("CARGO_BIN_EXE_sandyard-wall"),
        built.join("sandyard-wall"),
    )
    .unwrap();
    let archive_v1 = pack(&home.base().join("out-v1"), &built);
    let archive_v2 = pack_another(
        &home.base().join("out-v2"),
        &folder_copy(&built, &home.base().join("built2")),
    );

    let real_nono = real_nono_binary();
    let nono_tar = home.base().join("nono.tar.gz");
    pack_nono_archive(&nono_tar, &real_nono, "nono");
    let real_pixi = real_pixi_binary();
    let pixi_tar = home.base().join("pixi.tar.gz");
    pack_pixi_archive(&pixi_tar, &real_pixi, "pixi");

    let installer_bytes = fs::read(installer_script()).unwrap();
    let v1_bytes = fs::read(&archive_v1).unwrap();
    let v1_sum = fs::read(checksum_file(&archive_v1)).unwrap();
    let v2_bytes = fs::read(&archive_v2).unwrap();
    let v2_sum = fs::read(checksum_file(&archive_v2)).unwrap();
    let nono_tar_bytes = fs::read(&nono_tar).unwrap();
    let pixi_tar_bytes = fs::read(&pixi_tar).unwrap();

    let mirror = Mirror::new(
        &home,
        vec![
            entry("/install.sh", &installer_bytes),
            entry(format!("/v1/{RELEASE_ARCHIVE}"), &v1_bytes),
            entry(format!("/v1/{RELEASE_ARCHIVE}.sha256"), &v1_sum),
            entry(format!("/v2/{RELEASE_ARCHIVE}"), &v2_bytes),
            entry(format!("/v2/{RELEASE_ARCHIVE}.sha256"), &v2_sum),
            entry(
                format!("/v{NONO_REQUIRED_VERSION}/{NONO_ARCHIVE_NAME}"),
                &nono_tar_bytes,
            ),
            entry(
                format!("/v{PIXI_REQUIRED_VERSION}/{PIXI_ARCHIVE_NAME}"),
                &pixi_tar_bytes,
            ),
        ],
    );
    mirror.route("/v1", "");

    // SAFETY: getuid takes no arguments and cannot fail.
    let uid = unsafe { libc::getuid() };
    let runtime_dir = format!("/run/user/{uid}");
    let full_path = format!(
        "{}:{}",
        home.home().join(".local/bin").display(),
        mirror.path()
    );
    struct Cleanup {
        home: PathBuf,
        base: PathBuf,
        path: String,
        runtime_dir: String,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            if !self.home.join(".local/bin/sandyard").exists() {
                return;
            }
            let run = |line: &str| {
                let mut cmd = Command::new("/bin/sh");
                cmd.env_clear()
                    .current_dir(&self.base)
                    .env("HOME", &self.home)
                    .env("PATH", &self.path)
                    .env("XDG_RUNTIME_DIR", &self.runtime_dir);
                for name in ["CONFIG", "DATA", "STATE", "CACHE"] {
                    cmd.env(
                        format!("XDG_{name}_HOME"),
                        self.home.join("xdg").join(name.to_lowercase()),
                    );
                }
                let _ = cmd.args(["-c", line]).output();
            };
            if self.home.join("shop").exists() {
                run("cd \"$HOME/shop\" && sandyard stop");
                run("cd \"$HOME/shop\" && sandyard delete --force");
            }
            if self.home.join("install.sh").exists() {
                run("sh \"$HOME/install.sh\" --remove --yes");
            }
        }
    }
    let _cleanup = Cleanup {
        home: home.home(),
        base: home.base(),
        path: full_path.clone(),
        runtime_dir: runtime_dir.clone(),
    };
    let run_empty = |line: &str| -> Output {
        let mut cmd = home.command("/bin/sh");
        cmd.env("PATH", &full_path)
            .env("XDG_RUNTIME_DIR", &runtime_dir)
            .args(["-c", line]);
        cmd.output().unwrap()
    };

    assert!(!run_empty("command -v cargo").status.success());
    assert!(!run_empty("command -v rustc").status.success());
    ok(run_empty(
        "curl --proto '=https' --tlsv1.2 -fsSL \
         https://github.com/atlas-shipyard/sandyard/releases/latest/download/install.sh \
         -o \"$HOME/install.sh\" && sh \"$HOME/install.sh\"",
    ));

    mirror.forbid();
    ok(run_empty("sandyard check"));
    let git = "GIT_CEILING_DIRECTORIES=/proc/self/cwd/.. git -c maintenance.auto=false -c gc.auto=0 \
               -c user.name=Test -c user.email=test@example.invalid";
    ok(run_empty(&format!(
        "{git} init -q -b main \"$HOME/shop\" && cd \"$HOME/shop\" \
         && {git} commit -q --allow-empty -m base \
         && sandyard run --memory 256M -- /usr/bin/true"
    )));
    ok(run_empty(
        "mkdir -p \"$XDG_CONFIG_HOME/sandyard\" \
         && printf 'allowed_servers = [\"docs.example:443\"]\\n' > \"$XDG_CONFIG_HOME/sandyard/config.toml\" \
         && cd \"$HOME/shop\" \
         && sandyard run --memory 256M -- /bin/sh -c 'mkdir -p ~/.claude && printf \"empty-home-signin\\n\" > ~/.claude/.credentials.json'",
    ));
    assert!(!home.home().join("unexpected-fetch").exists());

    // Update preserves yard sign-in, custom settings and logs.
    mirror.route("/v2", "");
    let updated = ok(run_empty("sh \"$HOME/install.sh\""));
    assert!(
        updated.contains("Your yards, settings and logs are as before."),
        "{updated}"
    );
    let kept = ok(run_empty(
        "cd \"$HOME/shop\" && sandyard run --memory 256M -- /bin/sh -c 'cat ~/.claude/.credentials.json'",
    ));
    assert_eq!(kept, "empty-home-signin\n");

    // Clean up throwaway yard and installation completely.
    ok(run_empty("cd \"$HOME/shop\" && sandyard delete --force"));
    ok(run_empty("sh \"$HOME/install.sh\" --remove --yes"));
    assert!(!home.lib().exists());
    assert!(!home.link().exists());
}

fn folder_copy(from: &Path, to: &Path) -> PathBuf {
    fs::create_dir_all(to).unwrap();
    for name in ["sandyard", "sandyard-wall"] {
        fs::copy(from.join(name), to.join(name)).unwrap();
    }
    to.to_path_buf()
}

#[test]
fn global_denials_alone_do_not_mean_an_older_version_was_installed() {
    let home = Home::new();
    fs::create_dir_all(home.data().join("denials")).unwrap();
    let archive = release(&home, "first");
    let path = home.stand_in("systemctl", "cat \"$HOME/units\"");
    let install = || {
        home.installer()
            .args([&archive, &home.fake_nono(), &home.fake_pixi()])
            .env("PATH", &path)
            .output()
            .unwrap()
    };
    refused(install(), "Cannot ask systemd whether Sandyard is running.");
    fs::write(home.home().join("units"), "Id=sandyard-run.service\n").unwrap();
    refused(
        install(),
        "The answer of systemd about Sandyard services is not complete.",
    );
    assert!(!home.link().exists());
}

/// The whole update. Which processes count as older ones is in `tests/upgrade.rs`, on a computer of
/// its own.
#[test]
fn an_update_from_an_older_version_waits_for_its_end() {
    let home = Home::new();
    ok(home.install(release(&home, "old")));
    let new = release(&home, "new");
    let upgrade = home.data().join("upgrade");
    let yard = home.data().join("yards/claude-1");
    fs::create_dir_all(&yard).unwrap();
    fs::write(home.data().join("yards/notes.txt"), "no yard").unwrap();
    let units = home.home().join("units");
    let path = home.stand_in("systemctl", "cat \"$HOME/units\"");
    let update = || {
        let mut installer = home.installer();
        installer.args([&new, &home.fake_nono(), &home.fake_pixi()]);
        installer.env("PATH", &path).output().unwrap()
    };

    refused(update(), "Cannot ask systemd");
    let unit = "Id=sandyard-run.service\nLoadState=loaded\n";
    for now in [
        "ActiveState=active\nJob=",
        "ActiveState=activating\nJob=7",
        "ActiveState=inactive\nJob=7",
    ] {
        let ended = "Id=sandyard-a.service\nLoadState=loaded\nActiveState=failed\nJob=\n\n";
        fs::write(&units, format!("{ended}{unit}{now}\n")).unwrap();
        refused(
            update(),
            "The service sandyard-run.service runs or starts. For a run, use 'sandyard stop --run NAME' with the run name from its first message.",
        );
    }
    let run = "20261226T121200-100-abcdef01";
    fs::write(
        &units,
        format!("Id=sandyard-{run}.service\nLoadState=loaded\nActiveState=active\nJob=\n"),
    )
    .unwrap();
    refused(update(), &format!("'sandyard stop --run {run}'"));
    fs::write(&units, format!("{unit}ActiveState=inactive\n")).unwrap();
    refused(update(), "is not complete");

    // What cannot be read could hide a lock.
    fs::create_dir(&upgrade).unwrap();
    let above = home.data().parent().unwrap().to_path_buf();
    for folder in [yard, upgrade, above] {
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o000)).unwrap();
        let out = update();
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
        refused(out, "Cannot look for running yards");
    }
    assert_eq!(home.version().as_deref(), Some("old"));

    // Later updates ask for none of this.
    home.upgraded();
    fs::remove_file(&units).unwrap();
    ok(update());
    assert_eq!(home.version().as_deref(), Some("new"));
}

#[test]
fn the_lock_of_the_stores_is_kept_until_the_new_version_is_in_place() {
    let home = Home::new();
    home.upgraded();
    ok(home.install(release(&home, "old")));
    let new = release(&home, "new");
    let lock = home.data().join("upgrade/lock");
    let in_use = File::create(&lock).unwrap();
    in_use.lock_shared().unwrap();
    refused(
        home.install(&new),
        "Sandyard is running. End the open sandyard command, then run this again.",
    );
    in_use.unlock().unwrap();
    wait_until_lock_free(&lock);

    // What a start would find at the moment of the exchange, and after the update.
    let free = format!("flock -n -s '{}' true", lock.display());
    let look = format!("if {free}; then echo free; else echo held; fi >\"$HOME/lock\"");
    let path = home.stand_in("mv", &format!("{look}\nexec /usr/bin/mv \"$@\""));
    let mut installer = home.installer();
    installer.args([&new, &home.fake_nono(), &home.fake_pixi()]);
    ok(installer.env("PATH", path).output().unwrap());
    assert_eq!(home.version().as_deref(), Some("new"));
    let seen = fs::read_to_string(home.home().join("lock")).unwrap();
    assert_eq!(seen, "held\n");
    ok(home
        .command("/bin/sh")
        .args(["-c", &free])
        .output()
        .unwrap());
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

fn patch_installer(
    original_script: &str,
    os_file: &Path,
    wsl_rel: &Path,
    wsl_ver: &Path,
    arm64_supported: bool,
) -> String {
    let patched = original_script
        .replacen(
            "\nos_release=/etc/os-release\n",
            &format!("\nos_release='{}'\n", os_file.display()),
            1,
        )
        .replacen(
            "\nwsl_osrelease=/proc/sys/kernel/osrelease\n",
            &format!("\nwsl_osrelease='{}'\n", wsl_rel.display()),
            1,
        )
        .replacen(
            "\nwsl_version=/proc/version\n",
            &format!("\nwsl_version='{}'\n", wsl_ver.display()),
            1,
        );
    assert_ne!(patched, original_script, "installer paths missing");
    if arm64_supported {
        let with_arm = patched.replacen("\narm64_supported=0\n", "\narm64_supported=1\n", 1);
        assert_ne!(with_arm, patched, "arm64_supported line missing");
        with_arm
    } else {
        patched
    }
}

#[test]
fn pack_arm64_archive_in_test_builds_valid_arm64_layout() {
    let home = Home::new();
    let progs = home.base().join("arm-progs");
    fs::create_dir(&progs).unwrap();
    let mut arm_elf = vec![0x7f, b'E', b'L', b'F', 2, 1, 1];
    arm_elf.extend_from_slice(&[0u8; 11]);
    arm_elf.extend_from_slice(&183u16.to_le_bytes());
    arm_elf.extend_from_slice(&[0u8; 44]);
    arm_elf.extend_from_slice(b"GLIBC_2.39\0SANDYARD_BUILD_SWITCH:ARM64_SUPPORTED=1\0");
    for name in ["sandyard", "sandyard-wall"] {
        fs::write(progs.join(name), &arm_elf).unwrap();
        fs::set_permissions(progs.join(name), fs::Permissions::from_mode(0o755)).unwrap();
    }
    let archive = pack_arm64_archive_in_test(&home.base().join("out"), &progs);
    assert_eq!(
        archive.file_name().unwrap(),
        "sandyard-aarch64-linux.tar.gz"
    );
    let listed = ok(Command::new("/usr/bin/tar")
        .args(["-tzf"])
        .arg(&archive)
        .output()
        .unwrap());
    let names: Vec<_> = listed.lines().collect();
    assert_eq!(
        names,
        [
            "LICENSE",
            "README.md",
            "THIRD-PARTY-LICENSES.txt",
            "nono-needed",
            "pixi-needed",
            "sandyard",
            "sandyard-wall",
        ]
    );
    let nono_needed = ok(Command::new("/usr/bin/tar")
        .arg("-xzOf")
        .arg(&archive)
        .arg("nono-needed")
        .output()
        .unwrap());
    assert_eq!(
        nono_needed,
        format!("{NONO_REQUIRED_VERSION} {NONO_AARCH64_BINARY_SHA256}\n")
    );
    let pixi_needed = ok(Command::new("/usr/bin/tar")
        .arg("-xzOf")
        .arg(&archive)
        .arg("pixi-needed")
        .output()
        .unwrap());
    assert_eq!(
        pixi_needed,
        format!("{PIXI_REQUIRED_VERSION} {PIXI_AARCH64_BINARY_SHA256}\n")
    );
    let sum = fs::read_to_string(checksum_file(&archive)).unwrap();
    assert_eq!(
        sum,
        format!("{}  sandyard-aarch64-linux.tar.gz\n", sha256(&archive))
    );
}

#[test]
fn installer_matches_all_twenty_systems_and_keeps_arm64_off_by_default() {
    let cases_path = Path::new(SOURCE).join("tests/systems.tsv");
    let cases_text = fs::read_to_string(&cases_path).unwrap();
    let cases: Vec<Vec<&str>> = cases_text
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.split('\t').collect())
        .collect();
    assert_eq!(cases.len(), 28, "expected 28 cases in tests/systems.tsv");

    let original_script = fs::read_to_string(script("install.sh")).unwrap();
    assert!(
        original_script.contains("\narm64_supported=0\n"),
        "install.sh must keep arm64_supported=0 by default"
    );

    // Pack one archive once so all cases (28 x arm64 off/on) run quickly.
    let shared = Home::new();
    let shared_archive = release(&shared, "sys");
    let shared_nono = shared.fake_nono();
    let shared_pixi = shared.fake_pixi();

    for arm64_supported in [false, true] {
        let hint = sandyard::check::system_hint(arm64_supported);
        for cols in &cases {
            assert_eq!(cols.len(), 11);
            let case_name = cols[0];
            let os_release = cols[1].replace("\\n", "\n").replace("\\t", "\t");
            let machine = cols[2];
            let page_size = cols[3];
            let is_32bit = cols[4] == "1";
            let long_bit = if is_32bit { "32" } else { "64" };
            let mode = match (arm64_supported, cols[8]) {
                (true, "pass") => "pass",
                (true, "refuse_wsl") => "refuse_wsl",
                _ => cols[7],
            };
            let found = cols[9];
            let kernel = cols[10];

            let home = Home::new();
            let os_file = home.base().join("os-release");
            fs::write(&os_file, &os_release).unwrap();
            let (k_rel, k_ver) = kernel_signs(kernel);
            let wsl_rel = home.base().join("kernel-osrelease");
            let wsl_ver = home.base().join("proc-version");
            fs::write(&wsl_rel, k_rel).unwrap();
            fs::write(&wsl_ver, k_ver).unwrap();

            let patched = patch_installer(
                &original_script,
                &os_file,
                &wsl_rel,
                &wsl_ver,
                arm64_supported,
            );
            let test_script = home.base().join("install.sh");
            fs::write(&test_script, &patched).unwrap();

            let bin = home.base().join("bin");
            fs::create_dir_all(&bin).unwrap();
            executable(
                &bin.join("uname"),
                &format!(
                    "#!/bin/sh\nif [ \"$1\" = -m ]; then printf '%s\\n' '{machine}'; else exec /usr/bin/uname \"$@\"; fi\n"
                ),
            );
            executable(
                &bin.join("getconf"),
                &format!(
                    "#!/bin/sh\ncase \"$1\" in\nLONG_BIT) printf '%s\\n' '{long_bit}' ;;\nPAGESIZE) printf '%s\\n' '{page_size}' ;;\n*) exec /usr/bin/getconf \"$@\" ;;\nesac\n"
                ),
            );
            let path = format!("{}:{SYSTEM_PATH}", bin.display());

            let out = home
                .command("/bin/sh")
                .arg(&test_script)
                .args([&shared_archive, &shared_nono, &shared_pixi])
                .env("PATH", &path)
                .output()
                .unwrap();

            match mode {
                "pass" => {
                    let said = ok(out);
                    assert_eq!(
                        home.version().as_deref(),
                        Some("sys"),
                        "{case_name} (arm64={arm64_supported})"
                    );
                    if case_name == "arm64-ubuntu-2404-quoted-id" {
                        assert!(
                            said.contains("setup', also after every update."),
                            "quoted ID=\"ubuntu\" must still print setup advice: {said}"
                        );
                    }
                }
                "refuse_pc_only" => {
                    if arm64_supported {
                        let err = String::from_utf8_lossy(&out.stderr).into_owned();
                        refused(
                            out,
                            &format!(
                                "Sandyard does not run on 32-bit PCs ({machine}). Use a 64-bit PC (x86_64) or 64-bit Arm64 (aarch64)."
                            ),
                        );
                        assert!(
                            !err.contains("only on 64-bit PCs"),
                            "enabled i686 refusal must not claim PC-only: {err}"
                        );
                    } else {
                        refused(out, "Sandyard runs only on 64-bit PCs (x86_64).");
                    }
                    assert!(
                        !home.home().join(".local").exists(),
                        "{case_name} (arm64={arm64_supported}): installer created ~/.local despite refusal"
                    );
                }
                "refuse_wsl" => {
                    refused(
                        out,
                        &format!("Sandyard does not support Linux inside Windows (WSL 2). {hint}"),
                    );
                    assert!(
                        !home.home().join(".local").exists(),
                        "{case_name} (arm64={arm64_supported}): installer created ~/.local despite WSL 2 refusal"
                    );
                }
                "early_refuse" => {
                    let want = if !arm64_supported && machine == "aarch64" {
                        format!(
                            "Unsupported system {found}. Arm64 Linux is not supported in this build. {hint}"
                        )
                    } else {
                        format!("Unsupported system {found}. {hint}")
                    };
                    refused(out, &want);
                    assert!(
                        !home.home().join(".local").exists(),
                        "{case_name} (arm64={arm64_supported}): installer created ~/.local despite refusal"
                    );
                }
                other => panic!("unexpected install mode {other:?}"),
            }
        }
    }

    // With arm64_supported=1 on Ubuntu 24.04 aarch64 (4 KiB), verify install.sh asks for the
    // aarch64 nono and pixi archives when they are not passed explicitly.
    let home = Home::new();
    let os_file = home.base().join("os-release");
    fs::write(&os_file, "ID=ubuntu\nVERSION_ID=\"24.04\"\n").unwrap();
    let wsl_rel = home.base().join("kernel-osrelease");
    let wsl_ver = home.base().join("proc-version");
    fs::write(&wsl_rel, "6.8.0-51-generic\n").unwrap();
    fs::write(&wsl_ver, "Linux version 6.8.0-51-generic\n").unwrap();
    let patched = patch_installer(&original_script, &os_file, &wsl_rel, &wsl_ver, true);
    let test_script = home.base().join("install.sh");
    fs::write(&test_script, patched).unwrap();
    let bin = home.base().join("bin");
    fs::create_dir_all(&bin).unwrap();
    executable(
        &bin.join("uname"),
        "#!/bin/sh\nif [ \"$1\" = -m ]; then echo aarch64; else exec /usr/bin/uname \"$@\"; fi\n",
    );
    executable(
        &bin.join("getconf"),
        "#!/bin/sh\ncase \"$1\" in LONG_BIT) echo 64 ;; PAGESIZE) echo 4096 ;; *) exec /usr/bin/getconf \"$@\" ;; esac\n",
    );
    executable(
        &bin.join("curl"),
        "#!/bin/sh\necho \"$*\" >>\"$HOME/curl-args\"\nexit 22\n",
    );
    let path = format!("{}:{SYSTEM_PATH}", bin.display());
    let out = home
        .command("/bin/sh")
        .arg(&test_script)
        .arg(&shared_archive)
        .env("PATH", &path)
        .output()
        .unwrap();
    refused(
        out,
        &format!("nono-v{NONO_REQUIRED_VERSION}-aarch64-unknown-linux-gnu.tar.gz"),
    );
    let curl_args = fs::read_to_string(home.home().join("curl-args")).unwrap();
    assert!(
        curl_args.contains(&format!(
            "https://github.com/nolabs-ai/nono/releases/download/v{NONO_REQUIRED_VERSION}/nono-v{NONO_REQUIRED_VERSION}-aarch64-unknown-linux-gnu.tar.gz"
        )),
        "{curl_args}"
    );

    fs::remove_file(home.home().join("curl-args")).unwrap();
    let out = home
        .command("/bin/sh")
        .arg(&test_script)
        .args([&shared_archive, &shared_nono])
        .env("PATH", &path)
        .output()
        .unwrap();
    refused(out, "pixi-aarch64-unknown-linux-musl.tar.gz");
    let curl_args = fs::read_to_string(home.home().join("curl-args")).unwrap();
    assert!(
        curl_args.contains(&format!(
            "https://github.com/prefix-dev/pixi/releases/download/v{PIXI_REQUIRED_VERSION}/pixi-aarch64-unknown-linux-musl.tar.gz"
        )),
        "{curl_args}"
    );
}

/// The archive for the other processor stops before the exchange, on a new computer and on one with
/// an older version. Nothing of it stays, and nothing is started.
#[test]
fn an_archive_for_another_processor_is_refused() {
    let shared = Home::new();
    let good = shared.base().join("good");
    fs::create_dir(&good).unwrap();
    ok(Command::new("/usr/bin/tar")
        .arg("-xzf")
        .arg(release(&shared, "new"))
        .arg("-C")
        .arg(&good)
        .output()
        .unwrap());
    // Each archive has programs with the ELF header for one processor, and a mark after it.
    let make = |label: &str, sandyard: u16, wall: u16| -> PathBuf {
        for (name, machine) in [("sandyard", sandyard), ("sandyard-wall", wall)] {
            let mut program = b"\x7fELF\x02\x01\x01".to_vec();
            program.extend_from_slice(&[0; 9]);
            program.extend_from_slice(&3u16.to_le_bytes());
            program.extend_from_slice(&machine.to_le_bytes());
            program.extend_from_slice(&[0; 44]);
            program.extend_from_slice(label.as_bytes());
            fs::write(good.join(name), program).unwrap();
        }
        let archive = shared.base().join(format!("{label}.tar.gz"));
        ok(Command::new("/usr/bin/tar")
            .current_dir(&good)
            .arg("-czf")
            .arg(&archive)
            .args(names(&good))
            .output()
            .unwrap());
        fs::write(checksum_file(&archive), sha256(&archive)).unwrap();
        archive
    };
    const PC: u16 = 62;
    const ARM64: u16 = 183;
    const RISCV: u16 = 243;
    let pc = make("pc", PC, PC);
    let arm64 = make("arm64", ARM64, ARM64);
    let old = release(&shared, "old");
    let (nono, pixi) = (shared.fake_nono(), shared.fake_pixi());

    let original_script = fs::read_to_string(script("install.sh")).unwrap();
    for (machine, right, wrong) in [
        (
            "x86_64",
            &pc,
            [
                (
                    &arm64,
                    "This archive is for 64-bit Arm64 (aarch64), and this computer is x86_64. It needs sandyard-x86_64-linux.tar.gz. Nothing was changed.",
                ),
                (
                    &make("pc-mixed", PC, ARM64),
                    "This archive is for 64-bit Arm64 (aarch64), and this computer is x86_64.",
                ),
                (
                    &make("pc-riscv", RISCV, PC),
                    "The programs in this archive are for another processor than x86_64. Nothing was changed.",
                ),
            ],
        ),
        (
            "aarch64",
            &arm64,
            [
                (
                    &pc,
                    "This archive is for 64-bit PCs (x86_64), and this computer is aarch64. It needs sandyard-aarch64-linux.tar.gz. Nothing was changed.",
                ),
                (
                    &make("arm64-mixed", ARM64, PC),
                    "This archive is for 64-bit PCs (x86_64), and this computer is aarch64.",
                ),
                (
                    &make("arm64-riscv", ARM64, RISCV),
                    "The programs in this archive are for another processor than aarch64. Nothing was changed.",
                ),
            ],
        ),
    ] {
        let home = Home::new();
        let os_file = home.base().join("os-release");
        fs::write(&os_file, "ID=ubuntu\nVERSION_ID=\"24.04\"\n").unwrap();
        let wsl_rel = home.base().join("kernel-osrelease");
        let wsl_ver = home.base().join("proc-version");
        fs::write(&wsl_rel, "6.8.0-51-generic\n").unwrap();
        fs::write(&wsl_ver, "Linux version 6.8.0-51-generic\n").unwrap();
        let test_script = home.base().join("install.sh");
        let patched = patch_installer(&original_script, &os_file, &wsl_rel, &wsl_ver, true);
        fs::write(&test_script, patched).unwrap();
        let bin = home.base().join("bin");
        fs::create_dir_all(&bin).unwrap();
        executable(
            &bin.join("uname"),
            &format!(
                "#!/bin/sh\nif [ \"$1\" = -m ]; then echo {machine}; else exec /usr/bin/uname \"$@\"; fi\n"
            ),
        );
        executable(
            &bin.join("getconf"),
            "#!/bin/sh\ncase \"$1\" in LONG_BIT) echo 64 ;; PAGESIZE) echo 4096 ;; *) exec /usr/bin/getconf \"$@\" ;; esac\n",
        );
        let path = format!("{}:{SYSTEM_PATH}", bin.display());
        let install = |archive: &Path| {
            home.command("/bin/sh")
                .arg(&test_script)
                .args([archive, &nono, &pixi])
                .env("PATH", &path)
                .output()
                .unwrap()
        };

        for (archive, reason) in &wrong {
            refused(install(archive), reason);
            assert_eq!(home.version(), None, "{machine}: {reason}");
            assert!(!home.link().exists(), "{machine}: {reason}");
        }
        ok(install(&old));
        let before = (
            fs::read_link(home.lib().join("current")).unwrap(),
            names(&home.lib()),
        );
        for (archive, reason) in &wrong {
            refused(install(archive), reason);
            let after = (
                fs::read_link(home.lib().join("current")).unwrap(),
                names(&home.lib()),
            );
            assert_eq!(after, before, "{machine}: {reason}");
            assert_eq!(home.version().as_deref(), Some("old"));
        }
        assert!(!home.home().join("started").exists(), "{machine}");
        // The right one of the two goes in.
        ok(install(right));
        let installed = fs::read(home.lib().join("current/sandyard")).unwrap();
        assert!(installed.ends_with(if machine == "x86_64" { b"pc" } else { b"arm64" }));
    }
}

#[test]
fn installer_refuses_bad_uname_getconf_and_uses_parsed_ubuntu_id() {
    let original_script = fs::read_to_string(script("install.sh")).unwrap();
    let shared = Home::new();
    let shared_archive = release(&shared, "sys");
    let shared_nono = shared.fake_nono();
    let shared_pixi = shared.fake_pixi();

    let run_case = |os_text: &str,
                    arm64: bool,
                    uname_sh: &str,
                    getconf_sh: &str|
     -> (Home, std::process::Output) {
        let home = Home::new();
        let os_file = home.base().join("os-release");
        fs::write(&os_file, os_text).unwrap();
        let wsl_rel = home.base().join("kernel-osrelease");
        let wsl_ver = home.base().join("proc-version");
        fs::write(&wsl_rel, "6.8.0-51-generic\n").unwrap();
        fs::write(&wsl_ver, "Linux version 6.8.0-51-generic\n").unwrap();
        let patched = patch_installer(&original_script, &os_file, &wsl_rel, &wsl_ver, arm64);
        let test_script = home.base().join("install.sh");
        fs::write(&test_script, patched).unwrap();
        let bin = home.base().join("bin");
        fs::create_dir_all(&bin).unwrap();
        executable(&bin.join("uname"), uname_sh);
        executable(&bin.join("getconf"), getconf_sh);
        let path = format!("{}:{SYSTEM_PATH}", bin.display());
        let out = home
            .command("/bin/sh")
            .arg(&test_script)
            .args([&shared_archive, &shared_nono, &shared_pixi])
            .env("PATH", &path)
            .output()
            .unwrap();
        (home, out)
    };

    let uname_arm64 =
        "#!/bin/sh\nif [ \"$1\" = -m ]; then echo aarch64; else exec /usr/bin/uname \"$@\"; fi\n";
    let ubuntu_2404 = "ID=ubuntu\nVERSION_ID=\"24.04\"\n";

    // 1. Empty / failing `getconf LONG_BIT` reports "unknown word size", never "0-bit", in both modes.
    for arm64 in [false, true] {
        let (home, out) = run_case(
            ubuntu_2404,
            arm64,
            uname_arm64,
            "#!/bin/sh\ncase \"$1\" in LONG_BIT) exit 1 ;; PAGESIZE) echo 4096 ;; esac\n",
        );
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        refused(out, "unknown word size");
        assert!(!err.contains("0-bit"), "must never report 0-bit: {err}");
        assert!(!home.home().join(".local").exists());
    }

    // 2. Numeric `getconf LONG_BIT` or `PAGESIZE` with nonzero exit status is refused (never trusted).
    let (home, out) = run_case(
        ubuntu_2404,
        true,
        uname_arm64,
        "#!/bin/sh\ncase \"$1\" in LONG_BIT) echo 64; exit 1 ;; PAGESIZE) echo 4096 ;; esac\n",
    );
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    refused(out, "unknown word size");
    assert!(!err.contains("0-bit"), "{err}");
    assert!(!home.home().join(".local").exists());

    let (home, out) = run_case(
        ubuntu_2404,
        true,
        uname_arm64,
        "#!/bin/sh\ncase \"$1\" in LONG_BIT) echo 64 ;; PAGESIZE) echo 4096; exit 1 ;; esac\n",
    );
    refused(out, "unknown page size");
    assert!(!home.home().join(".local").exists());

    // 3. Multi-line / empty `getconf` output is refused as unknown.
    let (home, out) = run_case(
        ubuntu_2404,
        true,
        uname_arm64,
        "#!/bin/sh\ncase \"$1\" in LONG_BIT) printf '64\\n64\\n' ;; PAGESIZE) echo '' ;; esac\n",
    );
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    refused(out, "unknown word size, unknown page size");
    assert!(!err.contains("0-bit"), "{err}");
    assert!(!home.home().join(".local").exists());

    // 4. Failed or empty `uname -m` prints a clear refusal and installs nothing.
    for uname_bad in [
        "#!/bin/sh\nexit 1\n",
        "#!/bin/sh\nprintf '\\n'\n",
        "#!/bin/sh\nprintf 'x86_64\\nextra\\n'\n",
    ] {
        let (home, out) = run_case(
            ubuntu_2404,
            true,
            uname_bad,
            "#!/bin/sh\ncase \"$1\" in LONG_BIT) echo 64 ;; PAGESIZE) echo 4096 ;; esac\n",
        );
        refused(out, "Cannot determine this computer's architecture");
        assert!(!home.home().join(".local").exists());
    }

    // 5. Tab embedded inside `ID="ubuntu\t24.04"` cannot smuggle `24.04` into `os_ver`.
    let (home, out) = run_case(
        "ID=\"ubuntu\t24.04\"\n",
        true,
        uname_arm64,
        "#!/bin/sh\ncase \"$1\" in LONG_BIT) echo 64 ;; PAGESIZE) echo 4096 ;; esac\n",
    );
    refused(out, "Unsupported system unknown (aarch64).");
    assert!(!home.home().join(".local").exists());

    // 6. Quoted `ID="ubuntu"` and `ID='ubuntu'` on x86_64 emit setup advice; Debian does not.
    let uname_pc =
        "#!/bin/sh\nif [ \"$1\" = -m ]; then echo x86_64; else exec /usr/bin/uname \"$@\"; fi\n";
    let getconf_pc = "#!/bin/sh\ncase \"$1\" in LONG_BIT) echo 64 ;; PAGESIZE) echo 4096 ;; esac\n";
    for ubuntu_os in [
        "ID=\"ubuntu\"\nVERSION_ID=\"24.04\"\n",
        "ID='ubuntu'\nVERSION_ID='26.04'\n",
    ] {
        let (_home, out) = run_case(ubuntu_os, false, uname_pc, getconf_pc);
        let said = ok(out);
        assert!(
            said.contains("setup', also after every update."),
            "quoted Ubuntu ID missed setup advice: {said}"
        );
    }
    let (_home, out) = run_case(
        "ID=\"debian\"\nVERSION_ID=\"13\"\n",
        false,
        uname_pc,
        getconf_pc,
    );
    let said = ok(out);
    assert!(
        !said.contains("setup', also after every update."),
        "Debian unexpectedly printed Ubuntu setup advice: {said}"
    );

    // 7. Escaped quotes in an unrelated field (`VARIANT="Lab \"A\""`) do not reject os-release
    //    or drop Ubuntu setup advice on PC or Arm64, while unclosed escaped quotes still fail.
    let escaped_ubuntu = "ID=\"ubuntu\"\nVERSION_ID=\"24.04\"\nVARIANT=\"Lab \\\"A\\\"\"\n";
    let (_home, out) = run_case(escaped_ubuntu, false, uname_pc, getconf_pc);
    let said = ok(out);
    assert!(
        said.contains("setup', also after every update."),
        "escaped quote in VARIANT dropped PC Ubuntu setup advice: {said}"
    );
    let (_home, out) = run_case(escaped_ubuntu, true, uname_arm64, getconf_pc);
    let said = ok(out);
    assert!(
        said.contains("setup', also after every update."),
        "escaped quote in VARIANT failed Arm64 Ubuntu 24.04: {said}"
    );
    let (home, out) = run_case(
        "ID=\"ubuntu\"\nVERSION_ID=\"24.04\"\nVARIANT=\"unclosed\\\"\n",
        true,
        uname_arm64,
        getconf_pc,
    );
    refused(out, "Unclear line in os-release");
    assert!(!home.home().join(".local").exists());

    // 8. Indeterminate WSL check on Arm64 (grep error > 1, or empty/failing wc) refuses before
    //    changing anything; on a PC nothing changes.
    let run_with_tools = |arm64: bool,
                          uname_sh: &str,
                          wsl_rel_text: &str,
                          wsl_ver_text: &str,
                          extra_tools: &[(&str, &str)]|
     -> (Home, std::process::Output) {
        let home = Home::new();
        let os_file = home.base().join("os-release");
        fs::write(&os_file, ubuntu_2404).unwrap();
        let wsl_rel = home.base().join("kernel-osrelease");
        let wsl_ver = home.base().join("proc-version");
        fs::write(&wsl_rel, wsl_rel_text).unwrap();
        fs::write(&wsl_ver, wsl_ver_text).unwrap();
        let patched = patch_installer(&original_script, &os_file, &wsl_rel, &wsl_ver, arm64);
        let test_script = home.base().join("install.sh");
        fs::write(&test_script, patched).unwrap();
        let bin = home.base().join("bin");
        fs::create_dir_all(&bin).unwrap();
        executable(&bin.join("uname"), uname_sh);
        executable(&bin.join("getconf"), getconf_pc);
        for (name, body) in extra_tools {
            executable(&bin.join(name), body);
        }
        let path = format!("{}:{SYSTEM_PATH}", bin.display());
        let out = home
            .command("/bin/sh")
            .arg(&test_script)
            .args([&shared_archive, &shared_nono, &shared_pixi])
            .env("PATH", &path)
            .output()
            .unwrap();
        (home, out)
    };
    let wsl2_rel = "6.6.87.2-microsoft-standard-WSL2\n";
    let wsl2_ver = "Linux version 6.6.87.2-microsoft-standard-WSL2 (oe-user@oe-host)\n";

    // 8a. Second grep fails with status 2 (after first file matched WSL): Arm64 stops cleanly.
    let (home, out) = run_with_tools(
        true,
        uname_arm64,
        wsl2_rel,
        wsl2_ver,
        &[(
            "grep",
            "#!/bin/sh\ncase \"$*\" in *proc-version*) exit 2 ;; *) exec /usr/bin/grep \"$@\" ;; esac\n",
        )],
    );
    refused(
        out,
        "Cannot tell whether this computer is Linux inside Windows (WSL 2).",
    );
    assert!(!home.home().join(".local").exists());

    // 8b. `wc -c` returns empty on the WSL kernel sign (while succeeding on os-release): Arm64 stops.
    let (home, out) = run_with_tools(
        true,
        uname_arm64,
        wsl2_rel,
        wsl2_ver,
        &[(
            "wc",
            "#!/bin/sh\nc=\"${0%/*}/wc-n\"\nn=$(cat \"$c\" 2>/dev/null || echo 0)\nn=$((n + 1))\necho \"$n\" >\"$c\"\nif [ \"$n\" -eq 1 ]; then exec /usr/bin/wc \"$@\"; fi\nprintf '\\n'\n",
        )],
    );
    refused(
        out,
        "Cannot tell whether this computer is Linux inside Windows (WSL 2).",
    );
    assert!(!home.home().join(".local").exists());

    // 8c. `wc -c` returns empty on os-release itself: Arm64 stops with "Cannot read os-release."
    let (home, out) = run_with_tools(
        true,
        uname_arm64,
        "6.8.0-51-generic\n",
        "Linux version 6.8.0-51-generic\n",
        &[("wc", "#!/bin/sh\nprintf '\\n'\n")],
    );
    refused(out, "Cannot read os-release.");
    assert!(!home.home().join(".local").exists());

    // 8d. On a PC (x86_64), broken grep on the WSL kernel signs does not change PC installation.
    let (_home, out) = run_with_tools(
        false,
        uname_pc,
        wsl2_rel,
        wsl2_ver,
        &[(
            "grep",
            "#!/bin/sh\ncase \"$*\" in *kernel-osrelease*|*proc-version*) exit 2 ;; *) exec /usr/bin/grep \"$@\" ;; esac\n",
        )],
    );
    ok(out);
}
