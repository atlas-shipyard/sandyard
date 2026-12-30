//! Ubuntu's one-time installation. Only the setup and remove verbs cross sudo.
use crate::{check, folders::euid, nono::NONO_BINARY_SHA256, types::*};
use sha2::{Digest, Sha256};
use std::{
    env,
    ffi::CString,
    fs::{self, DirBuilder, File, Permissions},
    io::{self, Read, Seek, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const RULE: &[u8] = include_bytes!("../packaging/apparmor/sandyard");
const HEADER: &[u8] = b"# Sandyard\n";
const LEGACY_HEADER: &[u8] = b"abi <abi/4.0>,\n\n@{SANDYARD}=/usr/lib/sandyard\n";
// Replacing the entry preserves the label on a helper waiting for its filter.
// Until the second scan, no helper may set up a namespace or execute bubblewrap.
const BLOCK_ENTRY: &[u8] = b"profile sandyard /usr/lib/sandyard/sandyard-wall { }\n";
const WALL: &str = "sandyard-wall";
const MARKER: &str = ".loading";
const PLACES: [&str; 10] = [
    "usr", "proc", "dev", "tmp", "run", "var", "root", "home", "etc", "work",
];
const LINKS: [&str; 4] = ["bin", "sbin", "lib", "lib64"];
const PROFILES: [&str; 4] = [
    "sandyard",
    "sandyard-wall",
    "sandyard-nono",
    "sandyard-work",
];
const LIMIT: u64 = 128 << 20;
const APPARMOR_ENABLED: &str = "/sys/module/apparmor/parameters/enabled";
const APPARMOR_PROFILES: &str = "/sys/kernel/security/apparmor/profiles";
const PARSER: &str = "/usr/sbin/apparmor_parser";

/// The system names no file in its errors.
fn at<T>(path: impl AsRef<Path>, result: io::Result<T>) -> io::Result<T> {
    result.map_err(|e| io::Error::new(e.kind(), format!("{:?}: {e}", path.as_ref())))
}

/// What shows that AppArmor is off.
fn apparmor_off(enabled: &Path, profiles: &Path) -> Option<String> {
    let on = fs::read_to_string(enabled);
    if on
        .as_ref()
        .map_or_else(is_missing, |text| text.trim() != "Y")
    {
        let why = on.map_or_else(|e| e.to_string(), |_| "it does not say Y".into());
        return Some(format!("AppArmor is off ({enabled:?}: {why})."));
    }
    let error = fs::metadata(profiles).err().filter(is_missing)?;
    // A mounted securityfs has the file `lsm`, and a folder of AppArmor only while it runs.
    let mounted = profiles.parent()?.parent()?.join("lsm").exists();
    mounted.then(|| {
        format!("AppArmor is off ({profiles:?}: {error}, although securityfs is mounted).")
    })
}

fn is_missing(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound
}

/// Why no rule for AppArmor can be loaded here: what was found, and what the owner does. Any other
/// trouble with these files is named where they are read.
fn no_apparmor(enabled: &Path, profiles: &Path) -> Option<[String; 2]> {
    if let Some(found) = apparmor_off(enabled, profiles) {
        return Some([
            found,
            "Switch it on, for example with the kernel options `apparmor=1 security=apparmor`, \
             and restart the computer."
                .into(),
        ]);
    }
    let error = fs::metadata(profiles).err().filter(is_missing)?;
    Some([
        format!("Cannot read {profiles:?} ({error}): securityfs is not mounted."),
        "Mount it with `sudo mount -t securityfs securityfs /sys/kernel/security`, also after \
         each restart if nothing else does."
            .into(),
    ])
}

/// Whether this Ubuntu runs without AppArmor, so that nothing keeps a command in a yard from rights
/// in a new namespace.
pub(crate) fn ubuntu_without_apparmor() -> bool {
    is_ubuntu() && apparmor_off(APPARMOR_ENABLED.as_ref(), APPARMOR_PROFILES.as_ref()).is_some()
}

fn is_ubuntu() -> bool {
    let system = check::check_supported_system(Path::new("/etc/os-release")).status;
    matches!(system, ProbeStatus::Pass { detail } if detail.starts_with("ubuntu "))
}

/// The advice for what `sandyard setup` repairs, or for what stops setup itself.
pub(crate) fn advice() -> String {
    match no_apparmor(APPARMOR_ENABLED.as_ref(), APPARMOR_PROFILES.as_ref()) {
        Some([found, step]) => format!("{found} {step} Then run `sandyard setup`."),
        None => "Run `sandyard setup`.".into(),
    }
}

/// What the owner reads before the password question.
fn notice(remove: bool) -> String {
    let (first, note) = match remove {
        true => ("This removes", ""),
        false => (
            "This installs",
            "\nOther programs of yours could use Sandyard's rule to get around that limit, as they \
             can with Ubuntu's own rules.",
        ),
    };
    format!(
        "{first} Sandyard's helper, nono and an empty folder in /usr/lib/sandyard,
and the rule /etc/apparmor.d/sandyard. Ubuntu's own limit on user namespaces,
which sandboxes use, stays on.{note}"
    )
}

/// Checks whether `sandyard setup` should run on this system, preserving the exact refusal reason
/// and hint when `os-release` cannot be read or the system is unsupported.
pub fn check_setup_system(
    os_release: &Path,
    facts: check::SystemFacts<'_>,
) -> SandyardResult<bool> {
    let detail = check::check_system_with(os_release, facts)?;
    Ok(detail.starts_with("ubuntu "))
}

pub fn run_setup_command(remove: bool) -> SandyardResult<()> {
    if !check_setup_system(Path::new("/etc/os-release"), check::SystemFacts::current())? {
        println!("Nothing to do. Only Ubuntu needs Sandyard setup.");
        return Ok(());
    }
    setup(remove).map_err(|e| setup_failed(e, remove))
}

fn setup_failed(e: io::Error, remove: bool) -> Refusal {
    let again = if remove {
        "sandyard setup --remove"
    } else {
        "sandyard setup"
    };
    if e.kind() == io::ErrorKind::NotFound && e.to_string().starts_with("\"/usr/bin/sudo\":") {
        return Refusal::new(
            RefusalKind::SetupFailed,
            "Setup needs `sudo` at /usr/bin/sudo, and that program is missing.",
        )
        .with_hint(format!(
            "Install the sudo package, then run `{again}` again."
        ));
    }
    if e.kind() == io::ErrorKind::NotFound && e.to_string().starts_with(&format!("{PARSER:?}:")) {
        return Refusal::new(
            RefusalKind::SetupFailed,
            format!("Setup needs `apparmor_parser` at {PARSER}, and that program is missing."),
        )
        .with_hint(format!(
            "Install the package apparmor (`sudo apt-get install apparmor`), then run `{again}` \
             again."
        ));
    }
    Refusal::new(RefusalKind::SetupFailed, format!("Setup failed: {e}")).with_hint(format!(
        "When that is repaired, run `{again}` again. `sandyard check` says whether this computer \
         is ready."
    ))
}

/// Whether an older `sandyard setup` on Ubuntu must be repeated before anything uses its helper.
pub(crate) fn installation_problem() -> Option<Refusal> {
    let reason = is_ubuntu().then(old_installation).flatten()?;
    Some(Refusal::new(RefusalKind::MissingProtection, reason).with_hint(advice()))
}

/// Compare with the release beside this launcher. When there is no bundled helper, setup cannot
/// repair it. Keep the normal probe's advice.
fn old_installation() -> Option<&'static str> {
    let layout = Layout::system();
    if layout.programs.join(MARKER).try_exists().unwrap_or(true) {
        return Some("The last setup was interrupted.");
    }
    // The previous release had exactly the same policy without the identifying comment.
    if !fs::read(&layout.rule)
        .is_ok_and(|bytes| bytes == RULE || Some(bytes.as_slice()) == RULE.strip_prefix(HEADER))
    {
        return Some("The installed AppArmor rule is missing or outdated.");
    }
    let mut shipped = source(&env::current_exe().ok()?.with_file_name(WALL)).ok()?;
    let mut installed = match source(&layout.programs.join(WALL)) {
        Ok(file) => file,
        Err(_) => return Some("The installed wall helper is missing or unusable."),
    };
    let expected = digest(&mut shipped).ok()?;
    if digest(&mut installed).ok() != Some(expected) {
        return Some("The installed wall helper does not match this version of Sandyard.");
    }
    None
}

fn setup(remove: bool) -> io::Result<()> {
    let exe = env::current_exe()?;
    let bundle = exe
        .parent()
        .ok_or(io::Error::other("Missing program directory"))?;
    let layout = Layout::system();
    let apparmor = [APPARMOR_ENABLED, APPARMOR_PROFILES].map(Path::new);
    before_password(remove, apparmor, Path::new(PARSER))?;
    let replaced = match remove {
        false => layout.replaced(bundle, NONO_BINARY_SHA256, &today()),
        true => layout.kept(),
    };
    if euid() != 0 {
        if !remove {
            find_nono(bundle, &layout.programs, NONO_BINARY_SHA256)?;
        }
        writeln!(io::stderr(), "{}", notice(remove))?;
        for line in &replaced {
            writeln!(io::stderr(), "{line}")?;
        }
        let mut sudo = Command::new("/usr/bin/sudo");
        sudo.env_clear().arg("--").arg(exe).arg("setup");
        if remove {
            sudo.arg("--remove");
        }
        return at("/usr/bin/sudo", Err(sudo.exec()));
    }
    for name in ["/", "/usr", "/usr/lib", "/run", "/etc", "/etc/apparmor.d"] {
        protected(Path::new(name), true)?;
    }
    // Without sudo nobody has read it yet.
    if env::var_os("SUDO_UID").is_none() {
        for line in &replaced {
            writeln!(io::stderr(), "{line}")?;
        }
    }
    let lock = Path::new("/run/sandyard-setup.lock");
    let _lock = at(lock, setup_lock(lock))?;
    let kept = layout.run(remove, bundle)?;
    let message = if remove {
        "Sandyard setup removed."
    } else {
        "Sandyard setup complete."
    };
    let _ = writeln!(io::stderr(), "{message}");
    for old in kept {
        let _ = writeln!(
            io::stderr(),
            "The one that was there before is kept as {old:?}."
        );
    }
    Ok(())
}

/// Before the password question: nothing in setup works without AppArmor, and setup runs
/// `parser` at its first step.
fn before_password(remove: bool, [enabled, profiles]: [&Path; 2], parser: &Path) -> io::Result<()> {
    if let Some([found, step]) = no_apparmor(enabled, profiles) {
        return Err(io::Error::other(format!("{found} {step}")));
    }
    if !remove {
        at(parser, fs::metadata(parser))?;
    }
    Ok(())
}

fn setup_lock(path: &Path) -> io::Result<File> {
    let file = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = file.metadata()?;
    if !m.is_file() || m.uid() != euid() || m.nlink() != 1 || m.mode() & 0o7777 != 0o600 {
        return Err(io::Error::other("Unsafe setup lock"));
    }
    file.try_lock().map_err(|e| match e {
        fs::TryLockError::WouldBlock => io::Error::other("Another setup is running."),
        fs::TryLockError::Error(e) => e,
    })?;
    Ok(file)
}

fn protected(path: &Path, dir: bool) -> io::Result<()> {
    let m = at(path, path.symlink_metadata())?;
    if m.uid() != euid()
        || m.mode() & 0o022 != 0
        || !(if dir {
            m.is_dir()
        } else {
            m.is_file() && m.nlink() == 1
        })
    {
        return Err(io::Error::other(format!(
            "Unsafe setup destination {path:?}"
        )));
    }
    Ok(())
}

fn present(path: &Path, dir: bool) -> io::Result<bool> {
    match protected(path, dir) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn source(path: &Path) -> io::Result<File> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = file.metadata()?;
    if !m.is_file()
        || m.len() == 0
        || m.len() > LIMIT
        || m.mode() & 0o002 != 0
        || m.mode() & 0o100 == 0
    {
        return Err(io::Error::other(format!("Invalid setup program {path:?}")));
    }
    Ok(file)
}

fn digest(file: &mut File) -> io::Result<String> {
    file.rewind()?;
    let mut hash = Sha256::new();
    if io::copy(&mut file.take(LIMIT + 1), &mut hash)? > LIMIT {
        return Err(io::Error::other("Program too large"));
    }
    Ok(format!("{:x}", hash.finalize()))
}

fn copy(mut file: File, dest: &Path, expected: Option<&str>) -> io::Result<()> {
    let hash = digest(&mut file)?;
    if expected.is_some_and(|pin| pin != hash) {
        return Err(io::Error::other("Wrong nono checksum"));
    }
    file.rewind()?;
    let out = File::options()
        .create_new(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(dest);
    let mut out = at(dest, out)?;
    at(dest, io::copy(&mut file.take(LIMIT + 1), &mut out))?;
    at(dest, out.set_permissions(Permissions::from_mode(0o755)))?;
    at(dest, out.sync_all())?;
    if digest(&mut out)? != hash {
        return Err(io::Error::other("Installed checksum changed"));
    }
    Ok(())
}

fn directory(path: &Path, mode: u32) -> io::Result<()> {
    at(path, DirBuilder::new().mode(0o700).create(path))?;
    at(
        path,
        fs::set_permissions(path, Permissions::from_mode(mode)),
    )
}

pub(crate) fn nono_advice() -> String {
    nono_advice_for(std::env::consts::ARCH).unwrap_or_else(|| {
        format!(
            "Install Sandyard again, or install the pinned nono {} for {}.",
            crate::nono::NONO_REQUIRED_VERSION,
            std::env::consts::ARCH
        )
    })
}

/// Advice naming the pinned `nono` release archive and checksum for `arch`.
pub fn nono_advice_for(arch: &str) -> Option<String> {
    let (archive, sha256) = crate::nono::nono_pin_for(arch)?;
    Some(format!(
        "Install Sandyard again, or get {archive} from nolabs-ai/nono on GitHub and put nono (SHA-256 {sha256}) in the same folder as sandyard or in /usr/bin. Setup also checks /usr/lib/sandyard first."
    ))
}

pub(crate) fn can_install_nono() -> bool {
    env::current_exe()
        .ok()
        .and_then(|exe| {
            find_nono(
                exe.parent()?,
                &Layout::system().programs,
                NONO_BINARY_SHA256,
            )
            .ok()
        })
        .is_some()
}

fn find_nono(bundle: &Path, installed: &Path, pin: &str) -> io::Result<File> {
    for folder in [installed, bundle, Path::new("/usr/bin")] {
        if let Ok(mut file) = source(&folder.join("nono"))
            && digest(&mut file).ok().as_deref() == Some(pin)
        {
            return Ok(file);
        }
    }
    Err(io::Error::other(nono_advice()))
}

fn stage(bundle: &Path, installed: &Path, next: &Path, pin: &str) -> io::Result<()> {
    let shipped = bundle.join(WALL);
    let helper = at(&shipped, source(&shipped))?;
    // The helper is part of the same trusted release as the executable run via sudo.
    let m = helper.metadata()?;
    if m.uid() != fs::metadata("/proc/self/exe")?.uid()
        || (m.mode() & 0o020 != 0 && m.gid() != m.uid())
    {
        return Err(io::Error::other(
            "Unexpected wall helper owner or permissions",
        ));
    }
    let nono = find_nono(bundle, installed, pin)?;
    directory(next, 0o700)?;
    let marker = next.join(MARKER);
    let made = File::options()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&marker);
    at(&marker, made.and_then(|file| file.sync_all()))?;
    copy(helper, &next.join(WALL), None)?;
    copy(nono, &next.join("nono"), Some(pin))?;
    let root = next.join("root");
    directory(&root, 0o755)?;
    for name in PLACES {
        let place = root.join(name);
        directory(&place, 0o755)?;
        sync(&place)?;
    }
    for name in LINKS {
        let link = root.join(name);
        at(&link, symlink(Path::new("usr").join(name), &link))?;
    }
    sync(&root)?;
    at(
        next,
        fs::set_permissions(next, Permissions::from_mode(0o755)),
    )?;
    sync(next)
}

fn sync(path: &Path) -> io::Result<()> {
    at(path, File::open(path).and_then(|file| file.sync_all()))
}

fn moved(from: &Path, to: &Path, result: io::Result<()>) -> io::Result<()> {
    result.map_err(|e| io::Error::new(e.kind(), format!("{from:?} to {to:?}: {e}")))
}

// When there was a previous version, the same operation also puts it back.
fn publish(from: &Path, to: &Path, exchange: bool) -> io::Result<()> {
    if !exchange {
        return moved(from, to, fs::rename(from, to));
    }
    let a = CString::new(from.as_os_str().as_bytes())?;
    let b = CString::new(to.as_os_str().as_bytes())?;
    // SAFETY: Both NUL-terminated paths remain live for the call.
    if unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            a.as_ptr(),
            libc::AT_FDCWD,
            b.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    } != 0
    {
        return moved(from, to, Err(io::Error::last_os_error()));
    }
    Ok(())
}

fn process_uses_wall(label: &str) -> bool {
    label.trim_end().split("//&").any(|part| {
        let name = part.split_once(" (").map_or(part, |(name, _)| name);
        PROFILES.contains(&name)
    })
}

/// `caller` is the user who asked for setup: only that one can stop its own yards.
fn no_running_yard(proc_root: &Path, caller: &str) -> io::Result<()> {
    for entry in at(proc_root, fs::read_dir(proc_root))? {
        let entry = at(proc_root, entry)?;
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let dir = entry.path();
        let read = || -> io::Result<Option<String>> {
            let label = fs::read_to_string(dir.join("attr/current"))?;
            if label.trim().is_empty() {
                return Err(io::Error::other("Empty process label"));
            }
            if process_uses_wall(&label) {
                let status = fs::read_to_string(dir.join("status"))?;
                let uid = status
                    .lines()
                    .find_map(|line| line.strip_prefix("Uid:"))
                    .and_then(|line| line.split_whitespace().next())
                    .ok_or(io::Error::other("Missing process user"))?;
                return Ok(Some(uid.to_owned()));
            }
            Ok(None)
        };
        match read() {
            Ok(None) => (),
            Ok(Some(_)) if !dir.try_exists()? => continue,
            Ok(Some(uid)) => {
                let step = match uid == caller {
                    true => {
                        "Wait for a check to finish. For a running yard, use \
                             `sandyard stop --run NAME`. Then try again."
                    }
                    false => {
                        "It belongs to another user, who must stop it, or wait until it ends. Then \
                         try again."
                    }
                };
                return Err(io::Error::other(format!(
                    "Process {pid} of user {uid} uses Sandyard. {step}"
                )));
            }
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) || !dir.try_exists()? => continue,
            Err(e) => {
                return Err(io::Error::other(format!(
                    "Cannot proceed while checking PID {pid}. {e}"
                )));
            }
        }
    }
    Ok(())
}

fn unexpected(path: &Path) -> io::Error {
    io::Error::other(format!(
        "Unexpected setup item {path:?}. Nothing else may be stored here."
    ))
}

// Check the entire tree before changing policy. When deleting, visit only the
// known names again and use rmdir so a later addition cannot be swept up.
fn tree(dir: &Path, depth: u8, delete: bool) -> io::Result<()> {
    protected(dir, true)?;
    for entry in at(dir, fs::read_dir(dir))? {
        let entry = at(dir, entry)?;
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_str().ok_or_else(|| unexpected(&path))?;
        match depth {
            0 if name == "root" => tree(&path, 1, delete)?,
            1 if PLACES.contains(&name) => tree(&path, 2, delete)?,
            1 if LINKS.contains(&name)
                && at(&path, entry.file_type())?.is_symlink()
                && at(&path, fs::read_link(&path))? == Path::new("usr").join(name) =>
            {
                if delete {
                    at(&path, fs::remove_file(&path))?;
                }
            }
            0 if matches!(name, WALL | "nono" | MARKER) => {
                protected(&path, false)?;
                if delete {
                    at(&path, fs::remove_file(&path))?;
                }
            }
            _ => return Err(unexpected(&path)),
        }
    }
    if delete {
        at(dir, fs::remove_dir(dir))?;
    }
    Ok(())
}

fn policy_file(path: &Path, pending: bool) -> io::Result<Option<Vec<u8>>> {
    if !present(path, false)? {
        return Ok(None);
    }
    let damaged = || {
        if pending {
            unexpected(path)
        } else {
            io::Error::other(format!(
                "Unexpected or damaged rule {path:?}. Inspect the file, move it aside and run the command again."
            ))
        }
    };
    if at(path, path.metadata())?.len() > 1024 * 1024 {
        return Err(damaged());
    }
    let bytes = at(path, fs::read(path))?;
    // Rollback can move the marker before removing this partial write. Its
    // body may come from another release. Never load a staging fragment.
    if pending
        && [HEADER, LEGACY_HEADER]
            .iter()
            .any(|header| header.starts_with(&bytes) || bytes.starts_with(header))
    {
        return Ok(Some(bytes));
    }
    if !whole_rule(&bytes) {
        return Err(damaged());
    }
    Ok(Some(bytes))
}

/// Whether `bytes` are a whole rule of Sandyard, of this release or of another.
fn whole_rule(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|text| {
        text.contains("@{SANDYARD}=/usr/lib/sandyard\n")
            && PROFILES.iter().all(|name| {
                text.lines()
                    .any(|line| line.starts_with(&format!("profile {name} ")))
            })
    })
}

/// Whether these are the bytes of this version's rule, or of the release before it, which had the
/// same rule without its first line.
fn is_this_rule(bytes: &[u8]) -> bool {
    bytes == RULE || Some(bytes) == RULE.strip_prefix(HEADER)
}

/// The date of today, as it stands in the name of what setup keeps.
fn today() -> String {
    Timestamp::now().to_rfc3339()[..10].to_owned()
}

/// The first name beside `place` for what setup keeps of it on `date`: `.NAME.old-DATE`, and a
/// number after it when that is taken. A name that starts with a dot is never loaded by AppArmor.
fn beside(place: &Path, date: &str) -> io::Result<PathBuf> {
    let name = place.file_name().unwrap_or_default().to_string_lossy();
    let first = place.with_file_name(format!(".{name}.old-{date}"));
    for n in 1..100 {
        let candidate = match n {
            1 => first.clone(),
            n => PathBuf::from(format!("{}-{n}", first.display())),
        };
        match candidate.symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(candidate),
            other => {
                at(&candidate, other)?;
            }
        }
    }
    Err(io::Error::other(format!(
        "Too many older copies beside {place:?}. Delete those that you do not need."
    )))
}

/// What setup has kept beside `place` before: every `.NAME.old-…`.
fn kept_beside(place: &Path) -> Vec<PathBuf> {
    let name = place.file_name().unwrap_or_default().to_string_lossy();
    let prefix = format!(".{name}.old-");
    let dir = place.parent().unwrap_or(Path::new("/"));
    let mut kept: Vec<_> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
        .map(|entry| entry.path())
        .collect();
    kept.sort();
    kept
}

// The preceding release removes the staging file on sight. Keep the old rule
// outside staging, and make sure it is there before exchanging the two rules.
fn save_rule(rule: &Path, date: &str, bytes: &[u8]) -> io::Result<PathBuf> {
    let path = beside(rule, date)?;
    let mut file = at(
        &path,
        File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path),
    )?;
    let mut save = || -> io::Result<()> {
        at(&path, file.write_all(bytes))?;
        at(&path, file.set_permissions(Permissions::from_mode(0o644)))?;
        at(&path, file.sync_all())?;
        if at(&path, fs::read(&path))? != bytes {
            return Err(io::Error::other(format!(
                "Damaged copy of the rule at {path:?}"
            )));
        }
        sync(path.parent().unwrap())
    };
    if let Err(e) = save() {
        at(&path, fs::remove_file(&path))?;
        return Err(e);
    }
    Ok(path)
}

/// Whether the programs in `dir` are others than those that this version installs.
/// The look before the password question, by a user who is not root: the rule and the folder are
/// root's and readable by everybody. Follows no link, and takes only what root or this user owns
/// and nobody else may write. `None` when it is not there.
fn looked(path: &Path, dir: bool) -> io::Result<Option<File>> {
    let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK | if dir { libc::O_DIRECTORY } else { 0 };
    let file = match File::options().read(true).custom_flags(flags).open(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        file => at(path, file)?,
    };
    let m = at(path, file.metadata())?;
    let kind = if dir {
        m.is_dir()
    } else {
        m.is_file() && m.nlink() == 1
    };
    if ![0, euid()].contains(&m.uid()) || m.mode() & 0o022 != 0 || !kind {
        return Err(io::Error::other(format!(
            "Unsafe setup destination {path:?}"
        )));
    }
    Ok(Some(file))
}

/// The rule at `path` as [`looked`] finds it, at most 1 MiB of it.
fn looked_rule(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let Some(file) = looked(path, false)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    at(path, file.take(1024 * 1024 + 1).read_to_end(&mut bytes))?;
    Ok(Some(bytes))
}

fn other_programs(dir: &Path, bundle: &Path, pin: &str) -> io::Result<bool> {
    let hash = |path: &Path| match source(path).and_then(|mut file| digest(&mut file)) {
        Ok(sum) => Ok(Some(sum)),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Err(e),
        // A missing or invalid program still makes the folder different.
        Err(_) => Ok(None),
    };
    let shipped = hash(&bundle.join(WALL))?;
    Ok(shipped.is_none()
        || hash(&dir.join(WALL))? != shipped
        || hash(&dir.join("nono"))?.as_deref() != Some(pin))
}

fn recovery_error(first: io::Error, second: io::Error) -> io::Error {
    io::Error::other(format!(
        "{first}. Restoration also failed ({second}). The system is not as before. Run `sandyard setup` or `sandyard setup --remove` to clean up."
    ))
}

// AppArmor removes profiles one at a time. After an interruption, ask the
// parser to remove only the remaining names, starting with the entry point.
fn removal_rule() -> io::Result<String> {
    let profiles = at(APPARMOR_PROFILES, fs::read_to_string(APPARMOR_PROFILES))?;
    let mut rule = String::new();
    for name in PROFILES {
        if profiles.lines().any(|line| {
            line.split_once(' ')
                .is_some_and(|(profile, _)| profile == name)
        }) {
            rule.push_str(&format!("profile {name} {{ }}\n"));
        }
    }
    Ok(rule)
}

fn parser(action: &str, rule: &[u8]) -> io::Result<()> {
    let program = PARSER;
    let child = Command::new(program)
        .env_clear()
        .current_dir("/")
        .args(["-K", action])
        .stdin(Stdio::piped())
        .spawn();
    let mut child = at(program, child)?;
    let sent = child.stdin.take().unwrap().write_all(rule);
    let status = child.wait()?;
    sent?;
    if !status.success() {
        return Err(io::Error::other(format!(
            "AppArmor {action} failed ({status})"
        )));
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Step {
    Validate,
    CloseEntry,
    Recheck,
    UnloadEntry,
    Clean,
    Build,
    Exchange,
    Write,
    Publish,
    Load,
    Finish,
    Unload,
    HideRule,
    HidePrograms,
}
use Step::*;
const INSTALL: &[Step] = &[
    Validate,
    CloseEntry,
    Recheck,
    UnloadEntry,
    Clean,
    Build,
    Exchange,
    Write,
    Publish,
    Load,
    Finish,
];
const REMOVE: &[Step] = &[
    CloseEntry,
    Recheck,
    UnloadEntry,
    Clean,
    Unload,
    HideRule,
    HidePrograms,
];

struct Layout {
    programs: PathBuf,
    next: PathBuf,
    rule: PathBuf,
    pending: PathBuf,
    #[cfg(test)]
    test: Option<tests::Trial>,
}
impl Layout {
    fn system() -> Self {
        Self {
            programs: "/usr/lib/sandyard".into(),
            next: "/usr/lib/.sandyard.setup".into(),
            rule: "/etc/apparmor.d/sandyard".into(),
            pending: "/etc/apparmor.d/.sandyard.setup".into(),
            #[cfg(test)]
            test: None,
        }
    }
    /// Before the password question: what setup replaces because it differs from this version,
    /// and where it keeps the old one.
    fn replaced(&self, bundle: &Path, pin: &str, date: &str) -> Vec<String> {
        let mut lines = Vec::new();
        // `None`: it cannot be looked at before the password question.
        let rule = match looked_rule(&self.rule) {
            Ok(rule) => Some(rule.is_some_and(|old| !is_this_rule(&old))),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => None,
            Err(_) => Some(false),
        };
        let programs = match looked(&self.programs, true) {
            Ok(Some(_)) => other_programs(&self.programs, bundle, pin).ok(),
            Ok(None) => Some(false),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => None,
            Err(_) => Some(false),
        };
        for (differs, place, what) in [
            (rule, &self.rule, "rule"),
            (programs, &self.programs, "folder"),
        ] {
            let Ok(old) = beside(place, date) else {
                continue;
            };
            match differs {
                Some(true) => lines.push(format!(
                    "The {what} {place:?} differs from the one of this version. Setup replaces it, \
                     and keeps the old one beside it as {old:?}."
                )),
                None => lines.push(format!(
                    "Setup cannot look at the {what} {place:?} before it has your password. If it \
                     differs from the one of this version, setup replaces it, and keeps the old one \
                     beside it as {old:?}."
                )),
                Some(false) => (),
            }
        }
        lines
    }

    /// Before the password question of `--remove`: what an earlier setup has kept, which stays.
    fn kept(&self) -> Vec<String> {
        let kept = kept_beside(&self.rule).into_iter();
        let kept = kept.chain(kept_beside(&self.programs));
        kept.map(|old| {
            format!(
                "An older rule or folder that setup kept stays at {old:?}. `sandyard setup \
                 --remove` does not put it back. Delete it when you do not need it."
            )
        })
        .collect()
    }

    /// [`Self::clean`] for an installation: an old rule at `pending` or old programs at `next`
    /// that differ from this version's are kept beside them, under a name with `date`. For
    /// `remove` only those that an interrupted installation has put there, beside the new one:
    /// what removal itself has hidden there goes.
    fn clean_keeping(
        &self,
        bundle: &Path,
        pin: &str,
        date: &str,
        remove: bool,
        saved: Option<PathBuf>,
    ) -> io::Result<Vec<PathBuf>> {
        let mut kept = Vec::new();
        if present(&self.pending, false)? && (!remove || present(&self.rule, false)?) {
            // What cannot be read stays where it is: it can be the only copy of the old rule.
            let read = || {
                #[cfg(test)]
                if let Some(t) = &self.test
                    && t.unreadable.get()
                {
                    return at(&self.pending, Err(io::Error::from_raw_os_error(libc::EIO)));
                }
                at(&self.pending, fs::read(&self.pending))
            };
            let bytes = read().map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!(
                        "{e}. Setup cannot read it and leaves it where it is: it can be the \
                         rule that was there before."
                    ),
                )
            })?;
            if whole_rule(&bytes) && !is_this_rule(&bytes) {
                // After an interruption find the dated copy again. Older
                // setups may have left the only copy in staging.
                let matches =
                    |path: &PathBuf| looked_rule(path).ok().flatten().as_deref() == Some(&bytes);
                if let Some(old) = saved
                    .filter(matches)
                    .or_else(|| kept_beside(&self.rule).into_iter().find(matches))
                {
                    kept.push(old);
                } else {
                    let old = beside(&self.rule, date)?;
                    moved(&self.pending, &old, fs::rename(&self.pending, &old))?;
                    kept.push(old);
                }
            }
        }
        // With the mark it is a tree of this setup that was not finished, and before the mark an
        // empty one.
        if present(&self.next, true)?
            && (!remove || present(&self.programs, true)?)
            && !present(&self.next.join(MARKER), false)?
            && at(&self.next, fs::read_dir(&self.next))?.next().is_some()
            && other_programs(&self.next, bundle, pin)?
        {
            tree(&self.next, 0, false)?;
            let old = beside(&self.programs, date)?;
            moved(&self.next, &old, fs::rename(&self.next, &old))?;
            kept.push(old);
        }
        self.clean()?;
        Ok(kept)
    }

    fn clean(&self) -> io::Result<()> {
        if present(&self.pending, false)? {
            at(&self.pending, fs::remove_file(&self.pending))?;
        }
        if present(&self.next, true)? {
            tree(&self.next, 0, true)?;
        }
        Ok(())
    }
    fn loaded(&self) -> io::Result<bool> {
        #[cfg(test)]
        if let Some(t) = &self.test {
            return Ok(t.text.borrow().is_some());
        }
        Ok(!removal_rule()?.is_empty())
    }
    fn policy(&self, action: &str, bytes: &[u8]) -> io::Result<()> {
        #[cfg(test)]
        if let Some(t) = &self.test {
            return t.policy(action, bytes);
        }
        if action == "-R" {
            return parser(action, removal_rule()?.as_bytes());
        }
        parser(action, bytes)
    }
    fn idle(&self) -> io::Result<()> {
        #[cfg(test)]
        if let Some(t) = &self.test {
            if t.fail.get() == Some(Recheck) && t.blocked.get() {
                return Err(io::Error::other("concurrent yard"));
            }
            return Ok(());
        }
        // sudo names the user who asked for it.
        let caller = env::var("SUDO_UID").unwrap_or_else(|_| euid().to_string());
        no_running_yard(Path::new("/proc"), &caller)
    }
    fn entry_loaded(&self) -> io::Result<bool> {
        #[cfg(test)]
        if let Some(t) = &self.test {
            return Ok(t.entry.get());
        }
        Ok(removal_rule()?.starts_with("profile sandyard {"))
    }
    fn unload_entry(&self) -> io::Result<()> {
        #[cfg(test)]
        if let Some(t) = &self.test {
            t.blocked.set(false);
            t.entry.set(false);
            return Ok(());
        }
        parser("-R", b"profile sandyard { }\n")
    }

    /// Returns where an old rule or old programs that differ from this version's are kept.
    fn run(&self, remove: bool, bundle: &Path) -> io::Result<Vec<PathBuf>> {
        let had_programs = present(&self.programs, true)?;
        if had_programs {
            tree(&self.programs, 0, false)?;
        }
        if present(&self.next, true)? {
            tree(&self.next, 0, false)?;
        }
        policy_file(&self.pending, true)?;
        let previous = policy_file(&self.rule, false)?;
        let had_rule = previous.is_some();
        let old = previous.as_deref().unwrap_or(RULE);
        self.idle()?;
        let loaded = self.loaded()?;
        let entry = self.entry_loaded()?;
        let pin = NONO_BINARY_SHA256;
        #[cfg(test)]
        let pin = self.test.as_ref().map_or(pin, |t| t.pin.as_str());
        let date = today();
        let mut kept = Vec::new();
        let mut done = Vec::new();
        let mut saved = None;
        let steps = if remove { REMOVE } else { INSTALL };
        for &step in steps {
            let result = (|| {
                match step {
                    Validate => self.policy("-Q", RULE)?,
                    CloseEntry if entry => self.policy("-r", BLOCK_ENTRY)?,
                    Recheck => self.idle()?,
                    UnloadEntry if entry => self.unload_entry()?,
                    Clean => kept.extend(self.clean_keeping(bundle, pin, &date, remove, None)?),
                    Build => stage(bundle, &self.programs, &self.next, pin)?,
                    Exchange => publish(&self.next, &self.programs, had_programs)?,
                    Write => {
                        let file = File::options()
                            .write(true)
                            .create_new(true)
                            .mode(0o600)
                            .open(&self.pending);
                        let mut file = at(&self.pending, file)?;
                        #[cfg(test)]
                        if let Some(t) = &self.test
                            && t.fail.get() == Some(Write)
                        {
                            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
                        }
                        at(&self.pending, file.write_all(RULE))?;
                        let mode = Permissions::from_mode(0o644);
                        at(&self.pending, file.set_permissions(mode))?;
                        at(&self.pending, file.sync_all())?;
                        if at(&self.pending, fs::read(&self.pending))? != RULE {
                            return Err(io::Error::other("Damaged AppArmor rule"));
                        }
                        if !is_this_rule(old) {
                            saved = Some(save_rule(&self.rule, &date, old)?);
                        }
                    }
                    Publish => publish(&self.pending, &self.rule, had_rule)?,
                    Load => self.policy("-r", RULE)?,
                    Finish => {
                        let marker = self.programs.join(MARKER);
                        at(&marker, fs::remove_file(&marker))?;
                    }
                    Unload if self.loaded()? => self.policy("-R", RULE)?,
                    HideRule if had_rule => publish(&self.rule, &self.pending, false)?,
                    HidePrograms if had_programs => publish(&self.programs, &self.next, false)?,
                    _ => (),
                }
                Ok::<_, io::Error>(())
            })();
            if let Err(error) = result {
                // After a successful load a new yard may already use this tree.
                if step == Finish {
                    return Err(io::Error::other(format!(
                        "Cannot clear setup marker ({error}). Run `sandyard setup` again."
                    )));
                }
                let rollback = || -> io::Result<()> {
                    for prior in done.iter().rev() {
                        match prior {
                            Publish => publish(&self.rule, &self.pending, had_rule)?,
                            Exchange => publish(&self.programs, &self.next, had_programs)?,
                            HideRule if had_rule => publish(&self.pending, &self.rule, false)?,
                            _ => (),
                        }
                    }
                    if loaded && matches!(step, Load | Unload | HideRule | HidePrograms) {
                        self.policy("-r", old)?;
                    } else if !loaded && step == Load && self.loaded()? {
                        self.policy("-R", RULE)?;
                    } else if entry && (step == CloseEntry || done.contains(&CloseEntry)) {
                        // A concurrent starter may now be using the other profiles.
                        // Only restore the entry, never replace the rest under it.
                        let end = old
                            .windows(3)
                            .position(|w| w == b"\n}\n")
                            .ok_or(io::Error::other("Missing entry profile"))?;
                        self.policy("-r", &old[..end + 3])?;
                    }
                    if done.contains(&Clean) {
                        self.clean()?;
                    }
                    // Only this attempt's copy is redundant after restoration.
                    // If rollback failed, keep it for recovery.
                    if let Some(path) = &saved
                        && policy_file(&self.rule, false)?.as_deref() == Some(old)
                    {
                        at(path, fs::remove_file(path))?;
                    }
                    Ok(())
                };
                return Err(match rollback() {
                    Ok(()) => error,
                    Err(second) => recovery_error(error, second),
                });
            }
            done.push(step);
            #[cfg(test)]
            if let Some(t) = &self.test
                && t.stop == Some(step)
            {
                return Ok(kept);
            }
        }
        if !remove {
            kept.extend(self.clean_keeping(bundle, pin, &date, false, saved)?);
        }
        self.clean()?;
        Ok(kept)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    #[test]
    fn the_notice_before_the_password_says_what_changes() {
        let install = notice(false);
        assert_eq!(
            install,
            "This installs Sandyard's helper, nono and an empty folder in /usr/lib/sandyard,\n\
             and the rule /etc/apparmor.d/sandyard. Ubuntu's own limit on user namespaces,\n\
             which sandboxes use, stays on.\n\
             Other programs of yours could use Sandyard's rule to get around that limit, as they can \
             with Ubuntu's own rules."
        );
        let remove = notice(true);
        assert!(
            remove.starts_with("This removes Sandyard's helper,"),
            "{remove}"
        );
        assert!(!remove.contains("get around"), "{remove}");
    }
    pub(super) struct Trial {
        pub pin: String,
        pub entry: Cell<bool>,
        pub blocked: Cell<bool>,
        pub text: RefCell<Option<Vec<u8>>>,
        pub stop: Option<Step>,
        pub fail: Cell<Option<Step>>,
        /// The rule at `pending` cannot be read where setup decides whether to keep it.
        pub unreadable: Cell<bool>,
    }
    impl Trial {
        pub fn policy(&self, action: &str, bytes: &[u8]) -> io::Result<()> {
            if action == "-r" && bytes == BLOCK_ENTRY {
                assert!(self.entry.get());
                self.blocked.set(true);
                return Ok(());
            }
            if action == "-R" && self.fail.get() == Some(Unload) {
                self.fail.set(Some(Load));
                return Err(io::Error::other("unload failed"));
            }
            if matches!(
                (action, self.fail.get()),
                ("-r", Some(Load)) | ("-Q", Some(Validate))
            ) {
                self.fail.set(None);
                return Err(io::Error::other("parser refused"));
            }
            match action {
                "-Q" => assert_eq!(bytes, RULE),
                "-R" => {
                    self.entry.set(false);
                    self.text.replace(None);
                }
                "-r" => {
                    self.blocked.set(false);
                    self.entry.set(true);
                    if std::str::from_utf8(bytes)
                        .unwrap()
                        .contains("profile sandyard-work ")
                    {
                        self.text.replace(Some(bytes.to_vec()));
                    } else {
                        assert!(self.text.borrow().as_ref().unwrap().starts_with(bytes));
                    }
                }
                _ => unreachable!(),
            }
            Ok(())
        }
    }
    // Setup refuses what others can write to, and the rights of a new file depend
    // on the umask of whoever runs the tests. Folders use `directory` for this.
    fn write(path: &Path, bytes: impl AsRef<[u8]>) {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, Permissions::from_mode(0o644)).unwrap();
    }
    fn fixture() -> (tempfile::TempDir, Layout) {
        fs::create_dir_all("target").unwrap();
        let dir = tempfile::tempdir_in("target").unwrap();
        let root = dir.path();
        for name in [WALL, "nono"] {
            let path = root.join(name);
            fs::write(&path, name).unwrap();
            fs::set_permissions(path, Permissions::from_mode(0o755)).unwrap();
        }
        let layout = Layout {
            programs: root.join("programs"),
            next: root.join("next"),
            rule: root.join("rule"),
            pending: root.join("pending"),
            test: Some(Trial {
                pin: format!("{:x}", Sha256::digest(b"nono")),
                entry: Cell::new(false),
                blocked: Cell::new(false),
                text: RefCell::new(None),
                stop: None,
                fail: Cell::new(None),
                unreadable: Cell::new(false),
            }),
        };
        (dir, layout)
    }
    fn verify(layout: &Layout, installed: bool) {
        assert_eq!(layout.loaded().unwrap(), installed);
        assert_eq!(layout.programs.exists(), installed);
        assert_eq!(layout.rule.exists(), installed);
        assert!(!layout.next.exists() && !layout.pending.exists());
        if installed {
            assert!(!layout.programs.join(MARKER).exists());
            assert!(layout.test.as_ref().unwrap().entry.get());
            assert_eq!(fs::read(&layout.rule).unwrap(), RULE);
            assert_eq!(fs::read(layout.programs.join("nono")).unwrap(), b"nono");
            assert_eq!(fs::read(layout.programs.join(WALL)).unwrap(), b"updated");
        }
    }
    #[test]
    fn every_interruption_can_be_completed_or_removed() {
        for (remove, steps) in [(false, INSTALL), (true, REMOVE)] {
            for &step in steps {
                for existing in [true, false] {
                    for finish_remove in [true, false] {
                        let (dir, mut layout) = fixture();
                        let base = dir.path();
                        if existing {
                            layout.run(false, base).unwrap();
                        }
                        fs::write(base.join(WALL), "updated").unwrap();
                        layout.test.as_mut().unwrap().stop = Some(step);
                        layout.run(remove, base).unwrap();
                        if existing {
                            let trial = layout.test.as_ref().unwrap();
                            if matches!(step, CloseEntry | Recheck) {
                                assert!(trial.entry.get() && trial.blocked.get());
                            }
                            if step == UnloadEntry {
                                assert!(!trial.entry.get() && !trial.blocked.get());
                            }
                        }
                        if matches!(step, Exchange | Write | Publish | Load) {
                            assert!(layout.programs.join(MARKER).exists());
                        }
                        if layout.rule.exists() {
                            assert_eq!(fs::read(&layout.rule).unwrap(), RULE);
                        }
                        if layout.programs.exists() {
                            assert_eq!(fs::read(layout.programs.join("nono")).unwrap(), b"nono");
                            let wall = fs::read_to_string(layout.programs.join(WALL)).unwrap();
                            assert!(wall == WALL || wall == "updated");
                            assert_eq!(
                                fs::read_dir(layout.programs.join("root")).unwrap().count(),
                                14
                            );
                        }
                        if layout.loaded().unwrap() {
                            assert!(layout.programs.exists() && layout.rule.exists());
                        }
                        layout.test.as_mut().unwrap().stop = None;
                        layout.run(finish_remove, base).unwrap();
                        verify(&layout, !finish_remove);
                        layout.run(true, base).unwrap();
                        verify(&layout, false);
                    }
                }
            }
        }
    }
    /// A rule that the owner has changed and programs of another version are kept beside, under
    /// a name with the date, and setup says so before the password question. `--remove` leaves
    /// them and names them. The control: the same version again keeps nothing.
    #[test]
    fn a_rule_or_folder_that_differs_is_kept_beside_and_named() {
        let (dir, layout) = fixture();
        let base = dir.path();
        let pin = layout.test.as_ref().unwrap().pin.clone();
        let date = today();
        assert_eq!(layout.run(false, base).unwrap(), Vec::<PathBuf>::new());
        assert_eq!(layout.replaced(base, &pin, &date), Vec::<String>::new());
        assert_eq!(layout.run(false, base).unwrap(), Vec::<PathBuf>::new());
        assert_eq!(layout.kept(), Vec::<String>::new());

        let adjusted = [RULE, b"\n# adjusted by the owner\n"].concat();
        write(&layout.rule, &adjusted);
        fs::write(base.join(WALL), "updated").unwrap();
        let old_rule = base.join(format!(".rule.old-{date}"));
        let old_programs = base.join(format!(".programs.old-{date}"));
        let said = layout.replaced(base, &pin, &date);
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(said[0].contains(&format!("{old_rule:?}")), "{said:?}");
        assert!(said[1].contains(&format!("{old_programs:?}")), "{said:?}");
        assert!(
            said.iter().all(|line| line.contains("Setup replaces it")),
            "{said:?}"
        );
        let kept = layout.run(false, base).unwrap();
        assert_eq!(kept, [old_rule.clone(), old_programs.clone()]);
        assert_eq!(fs::read(&old_rule).unwrap(), adjusted);
        assert_eq!(fs::read(old_programs.join(WALL)).unwrap(), WALL.as_bytes());
        verify(&layout, true);
        // A second one of the same day gets a number.
        write(&layout.rule, &adjusted);
        let kept = layout.run(false, base).unwrap();
        assert_eq!(kept, [base.join(format!(".rule.old-{date}-2"))]);
        // The same version once more keeps nothing, and a third one that differs its own copy.
        assert_eq!(layout.run(false, base).unwrap(), Vec::<PathBuf>::new());
        write(&layout.rule, &adjusted);
        let kept = layout.run(false, base).unwrap();
        assert_eq!(kept, [base.join(format!(".rule.old-{date}-3"))]);
        for old in [&old_rule, &base.join(format!(".rule.old-{date}-2"))] {
            assert_eq!(fs::read(old).unwrap(), adjusted);
        }

        let named = layout.kept();
        assert_eq!(named.len(), 4, "{named:?}");
        assert!(
            named
                .iter()
                .all(|line| line.contains("does not put it back"))
        );
        layout.run(true, base).unwrap();
        verify(&layout, false);
        assert!(old_rule.exists() && old_programs.join(WALL).exists());
    }

    #[test]
    fn an_edited_rule_is_safe_before_the_exchange_even_if_the_previous_setup_cleans_up() {
        for step in [Write, Publish] {
            let (dir, mut layout) = fixture();
            layout.run(false, dir.path()).unwrap();
            let adjusted = [RULE, b"\n# local edit\n"].concat();
            write(&layout.rule, &adjusted);
            let old = beside(&layout.rule, &today()).unwrap();
            layout.test.as_mut().unwrap().stop = Some(step);
            layout.run(false, dir.path()).unwrap();
            assert_eq!(
                fs::read(&layout.rule).unwrap(),
                if step == Write { &adjusted[..] } else { RULE }
            );
            // 0.5 removes both staging places on the next setup.
            layout.clean().unwrap();
            assert_eq!(fs::read(&old).unwrap(), adjusted, "{step:?}");
            assert_eq!(fs::metadata(&old).unwrap().mode() & 0o777, 0o644);
        }
    }

    #[test]
    fn no_place_for_the_dated_rule_leaves_the_edit_in_use() {
        let (dir, layout) = fixture();
        layout.run(false, dir.path()).unwrap();
        let adjusted = [RULE, b"\n# local edit\n"].concat();
        write(&layout.rule, &adjusted);
        let date = today();
        for _ in 1..100 {
            write(&beside(&layout.rule, &date).unwrap(), b"previous");
        }
        let err = layout.run(false, dir.path()).unwrap_err();
        assert!(err.to_string().contains("Too many older copies"), "{err}");
        assert_eq!(fs::read(&layout.rule).unwrap(), adjusted);
        assert!(!layout.pending.exists() && !layout.next.exists());
    }

    /// An update promises to keep what it replaces. Interrupted once it has replaced the folder or
    /// the rule, `--remove` keeps the old one beside it as well and names it. The controls: a
    /// removal without an interruption, and the completion of an interrupted removal, keep
    /// nothing.
    #[test]
    fn removal_after_an_interrupted_update_keeps_what_it_replaced() {
        let adjusted = [RULE, b"\n# adjusted by the owner\n"].concat();
        let date = today();
        for step in [Exchange, Write, Publish, Load, Finish] {
            let (dir, mut layout) = fixture();
            let base = dir.path();
            layout.run(false, base).unwrap();
            write(&layout.rule, &adjusted);
            fs::write(base.join(WALL), "updated").unwrap();
            layout.test.as_mut().unwrap().stop = Some(step);
            layout.run(false, base).unwrap();
            layout.test.as_mut().unwrap().stop = None;
            let kept = layout.run(true, base).unwrap();
            verify(&layout, false);
            let old_rule = base.join(format!(".rule.old-{date}"));
            let old_programs = base.join(format!(".programs.old-{date}"));
            let replaced_rule = matches!(step, Publish | Load | Finish);
            let expected = match replaced_rule {
                true => vec![old_rule.clone(), old_programs.clone()],
                false => vec![old_programs.clone()],
            };
            assert_eq!(kept, expected, "{step:?}");
            if replaced_rule {
                assert_eq!(fs::read(&old_rule).unwrap(), adjusted, "{step:?}");
            }
            assert_eq!(
                fs::read(old_programs.join(WALL)).unwrap(),
                WALL.as_bytes(),
                "{step:?}"
            );
        }
        for stop in [None, Some(HideRule), Some(HidePrograms)] {
            let (dir, mut layout) = fixture();
            let base = dir.path();
            layout.run(false, base).unwrap();
            write(&layout.rule, &adjusted);
            fs::write(base.join(WALL), "updated").unwrap();
            layout.test.as_mut().unwrap().stop = stop;
            assert_eq!(layout.run(true, base).unwrap(), Vec::<PathBuf>::new());
            layout.test.as_mut().unwrap().stop = None;
            assert_eq!(layout.run(true, base).unwrap(), Vec::<PathBuf>::new());
            verify(&layout, false);
            assert_eq!(kept_beside(&layout.rule), Vec::<PathBuf>::new(), "{stop:?}");
            assert_eq!(kept_beside(&layout.programs), Vec::<PathBuf>::new());
        }
    }

    /// Before the password question setup has said that it keeps the old rule and the old folder.
    /// When it cannot read the old rule at the end, it leaves it where it is and says so, and the
    /// next setup keeps it. An old folder without the helper is kept as well.
    #[test]
    fn what_setup_said_it_keeps_is_kept_also_when_unreadable_or_incomplete() {
        let (dir, layout) = fixture();
        let base = dir.path();
        let pin = layout.test.as_ref().unwrap().pin.clone();
        let date = today();
        let old_rule = base.join(format!(".rule.old-{date}"));
        let old_programs = base.join(format!(".programs.old-{date}"));
        layout.run(false, base).unwrap();
        let adjusted = [RULE, b"\n# adjusted by the owner\n"].concat();
        write(&layout.rule, &adjusted);
        fs::write(base.join(WALL), "updated").unwrap();
        assert_eq!(layout.replaced(base, &pin, &date).len(), 2);
        let t = layout.test.as_ref().unwrap();
        t.unreadable.set(true);
        let e = layout.run(false, base).unwrap_err().to_string();
        assert!(e.contains(&format!("{:?}", layout.pending)), "{e}");
        assert!(e.contains("os error 5"), "{e}");
        assert!(e.contains("leaves it where it is"), "{e}");
        assert_eq!(fs::read(&layout.pending).unwrap(), adjusted);
        assert_eq!(fs::read(&old_rule).unwrap(), adjusted);
        t.unreadable.set(false);
        let kept = layout.run(false, base).unwrap();
        assert_eq!(kept, [old_rule.clone(), old_programs.clone()]);
        assert_eq!(fs::read(&old_rule).unwrap(), adjusted);
        assert_eq!(fs::read(old_programs.join(WALL)).unwrap(), WALL.as_bytes());
        verify(&layout, true);

        let (dir, layout) = fixture();
        let base = dir.path();
        let old_programs = base.join(format!(".programs.old-{date}"));
        layout.run(false, base).unwrap();
        fs::remove_file(layout.programs.join(WALL)).unwrap();
        write(&layout.programs.join("nono"), b"older nono");
        let said = layout.replaced(base, &pin, &date);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].contains(&format!("{old_programs:?}")), "{said:?}");
        let kept = layout.run(false, base).unwrap();
        assert_eq!(kept, vec![old_programs.clone()]);
        assert_eq!(fs::read(old_programs.join("nono")).unwrap(), b"older nono");
        assert!(!old_programs.join(WALL).exists());
    }

    /// Before the password question the rule and the folder are root's. The look takes them all
    /// the same, follows no link, and says when it cannot read one. The control: the look of the
    /// installation itself refuses a file of another owner.
    #[test]
    fn the_look_before_the_password_reads_what_root_owns() {
        let (dir, mut layout) = fixture();
        let base = dir.path();
        let pin = layout.test.as_ref().unwrap().pin.clone();
        let date = today();
        // A file of root that everybody can read, as the rule of an older version is: one name,
        // no link. `/usr/bin/env` is no such file on Ubuntu 26.04, and the look rightly refuses it
        // there.
        let of_root = Path::new("/usr/lib/os-release");
        let info = fs::symlink_metadata(of_root).unwrap();
        assert!(
            info.is_file() && info.nlink() == 1 && info.mode() & 0o022 == 0,
            "{info:?}"
        );
        let owner = info.uid();
        layout.rule = of_root.to_owned();
        let said = layout.replaced(base, &pin, &date);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].starts_with("The rule \"/usr/lib/os-release\" differs"),
            "{said:?}"
        );
        assert!(
            said[0].contains(&format!("\"/usr/lib/.os-release.old-{date}\"")),
            "{said:?}"
        );
        if owner != euid() {
            assert!(protected(of_root, false).is_err());
        }
        // A link is not followed.
        let link = base.join("link");
        symlink(of_root, &link).unwrap();
        layout.rule = link;
        assert_eq!(layout.replaced(base, &pin, &date), Vec::<String>::new());
        // One that cannot be read is named.
        let closed = base.join("closed");
        write(&closed, b"old rule");
        fs::set_permissions(&closed, Permissions::from_mode(0o000)).unwrap();
        layout.rule = closed.clone();
        let said = layout.replaced(base, &pin, &date);
        if File::open(&closed).is_err() {
            assert_eq!(said.len(), 1, "{said:?}");
            assert!(
                said[0].starts_with("Setup cannot look at the rule"),
                "{said:?}"
            );
        }
    }

    #[test]
    fn an_unreadable_program_makes_the_preview_conditional() {
        let (dir, layout) = fixture();
        let base = dir.path();
        layout.run(false, base).unwrap();
        let pin = &layout.test.as_ref().unwrap().pin;
        let preview = || layout.replaced(base, pin, &today());
        let installed = layout.programs.join("nono");
        assert!(preview().is_empty());
        fs::set_permissions(&installed, Permissions::from_mode(0o000)).unwrap();
        if euid() != 0 {
            assert_eq!(
                File::open(&installed).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            let lines = preview();
            assert_eq!(lines.len(), 1);
            assert!(
                lines[0].starts_with("Setup cannot look at the folder"),
                "{lines:?}"
            );
            assert!(lines[0].contains("If it differs"), "{lines:?}");
        }
        fs::set_permissions(&installed, Permissions::from_mode(0o700)).unwrap();
        assert!(preview().is_empty());
        assert!(layout.run(false, base).unwrap().is_empty());
    }

    #[test]
    fn repeated_parser_refusals_do_not_accumulate_dated_rules() {
        let (dir, layout) = fixture();
        let base = dir.path();
        layout.run(false, base).unwrap();
        let edit = [RULE, b"\n# local edit\n"].concat();
        let previous = beside(&layout.rule, &today()).unwrap();
        write(&previous, &edit);
        write(&layout.rule, &edit);
        for _ in 0..3 {
            layout.test.as_ref().unwrap().fail.set(Some(Load));
            let error = layout.run(false, base).unwrap_err();
            assert_eq!(error.to_string(), "parser refused");
            assert_eq!(fs::read(&layout.rule).unwrap(), edit);
            assert_eq!(kept_beside(&layout.rule), std::slice::from_ref(&previous));
            assert_eq!(fs::read(&previous).unwrap(), edit);
            assert!(!layout.pending.exists() && !layout.next.exists());
        }
        let saved = layout.run(false, base).unwrap();
        assert_eq!(saved.len(), 1);
        assert_ne!(saved[0], previous);
        assert_eq!(fs::read(&saved[0]).unwrap(), edit);
        assert_eq!(fs::read(&layout.rule).unwrap(), RULE);
    }

    #[test]
    fn rollback_after_parser_or_disk_failure() {
        for existing in [true, false] {
            for step in [Validate, Write, Load] {
                let (dir, layout) = fixture();
                let old = [RULE, b"\n# previous version\n"].concat();
                if existing {
                    layout.run(false, dir.path()).unwrap();
                    fs::write(&layout.rule, &old).unwrap();
                    layout.policy("-r", &old).unwrap();
                }
                fs::write(dir.path().join(WALL), "updated").unwrap();
                layout.test.as_ref().unwrap().fail.set(Some(step));
                let e = layout.run(false, dir.path()).unwrap_err();
                if step == Write {
                    assert_eq!(e.raw_os_error(), Some(libc::ENOSPC));
                } else {
                    assert_eq!(e.to_string(), "parser refused");
                }
                if existing {
                    assert_eq!(
                        fs::read_to_string(layout.programs.join(WALL)).unwrap(),
                        WALL
                    );
                } else {
                    verify(&layout, false);
                }
                let t = layout.test.as_ref().unwrap();
                assert_eq!(t.entry.get(), existing);
                assert_eq!(*t.text.borrow(), existing.then_some(old));
                assert_eq!(layout.loaded().unwrap(), existing);
                assert!(!layout.next.exists() && !layout.pending.exists());
            }
        }
    }
    #[test]
    fn only_the_pinned_copy_is_published() {
        let (dir, layout) = fixture();
        let file = dir.path().join("nono");
        let dest = dir.path().join("checked");
        let pin = &layout.test.as_ref().unwrap().pin;
        copy(source(&file).unwrap(), &dest, Some(pin)).unwrap();
        fs::remove_file(&dest).unwrap();
        fs::write(&file, "changed").unwrap();
        let error = copy(source(&file).unwrap(), &dest, Some(pin)).unwrap_err();
        assert_eq!(error.to_string(), "Wrong nono checksum");
        assert!(!dest.exists());
    }

    #[test]
    fn source_exchange_does_not_change_the_copy() {
        let (dir, _) = fixture();
        let path = dir.path().join(WALL);
        let opened = source(&path).unwrap();
        fs::remove_file(&path).unwrap();
        fs::write(&path, "replacement").unwrap();
        let dest = dir.path().join("installed");
        copy(opened, &dest, None).unwrap();
        assert_eq!(fs::read_to_string(dest).unwrap(), WALL);
    }
    #[test]
    fn failed_recovery_reports_both_errors() {
        let (dir, layout) = fixture();
        layout.run(false, dir.path()).unwrap();
        layout.test.as_ref().unwrap().fail.set(Some(Unload));
        let error = layout.run(true, dir.path()).unwrap_err().to_string();
        for detail in [
            "unload failed",
            "parser refused",
            "not as before",
            "sandyard setup --remove",
        ] {
            assert!(error.contains(detail), "{error}");
        }
        layout.run(true, dir.path()).unwrap();
        verify(&layout, false);
    }

    #[test]
    fn stacked_profiles_and_a_start_between_scans() {
        for name in PROFILES {
            assert!(process_uses_wall(&format!("{name} (enforce)\n")));
            assert!(process_uses_wall(&format!(
                "other//&{name}//&third (enforce)"
            )));
        }
        assert!(!process_uses_wall("sandyard-test (enforce)"));
        for remove in [false, true] {
            let (dir, layout) = fixture();
            layout.run(false, dir.path()).unwrap();
            let t = layout.test.as_ref().unwrap();
            t.fail.set(Some(Recheck));
            let e = layout.run(remove, dir.path()).unwrap_err();
            assert_eq!(e.to_string(), "concurrent yard");
            assert!(t.entry.get());
            assert!(!t.blocked.get());
            assert_eq!(t.text.borrow().as_deref(), Some(RULE));
            assert_eq!(fs::read(&layout.rule).unwrap(), RULE);
        }
    }

    #[test]
    fn lock_and_source_links() {
        let (dir, _) = fixture();
        let path = dir.path().join("lock");
        let held = setup_lock(&path).unwrap();
        assert_eq!(held.metadata().unwrap().mode() & 0o777, 0o600);
        assert_eq!(
            setup_lock(&path).unwrap_err().to_string(),
            "Another setup is running."
        );
        drop(held);
        // A parallel test can briefly inherit the locked descriptor before exec.
        let end = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while let Err(error) = setup_lock(&path) {
            assert_eq!(error.to_string(), "Another setup is running.");
            assert!(std::time::Instant::now() < end, "lock was not released");
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let link = dir.path().join("link");
        symlink(WALL, &link).unwrap();
        source(&dir.path().join(WALL)).unwrap();
        assert_eq!(source(&link).unwrap_err().raw_os_error(), Some(libc::ELOOP));
        assert_eq!(
            setup_lock(&link).unwrap_err().raw_os_error(),
            Some(libc::ELOOP)
        );
    }

    #[test]
    fn unrelated_items_survive_both_commands() {
        for remove in [false, true] {
            let (dir, layout) = fixture();
            layout.run(false, dir.path()).unwrap();
            for path in [&layout.rule, &layout.pending] {
                write(path, b"foreign policy");
                let e = layout.run(remove, dir.path()).unwrap_err();
                assert!(e.to_string().contains(&format!("{path:?}")));
                assert_eq!(fs::read(path).unwrap(), b"foreign policy");
                fs::remove_file(path).unwrap();
                write(&layout.rule, RULE);
            }
            directory(&layout.next, 0o755).unwrap();
            for folder in [layout.programs.join("root/usr"), layout.next.clone()] {
                let path = folder.join("administrator");
                write(&path, b"keep");
                let e = layout.run(remove, dir.path()).unwrap_err();
                assert!(e.to_string().contains("administrator"));
                assert_eq!(fs::read(&path).unwrap(), b"keep");
                fs::remove_file(path).unwrap();
            }
            layout.run(remove, dir.path()).unwrap();
        }
    }

    #[test]
    fn an_empty_or_unreadable_label_blocks_setup() {
        let (dir, _) = fixture();
        let attr = dir.path().join("42/attr");
        fs::create_dir_all(&attr).unwrap();
        let path = attr.join("current");
        fs::write(&path, "unconfined\n").unwrap();
        no_running_yard(dir.path(), "1000").unwrap();
        fs::write(&path, "").unwrap();
        let err = no_running_yard(dir.path(), "1000").unwrap_err().to_string();
        assert!(
            err.contains("PID 42") && err.contains("Empty process label"),
            "{err}"
        );
        fs::remove_file(&path).unwrap();
        let err = no_running_yard(dir.path(), "1000").unwrap_err().to_string();
        assert!(
            err.contains("PID 42") && err.contains("os error 2"),
            "{err}"
        );
        fs::rename(dir.path().join("42"), dir.path().join("gone")).unwrap();
        no_running_yard(dir.path(), "1000").unwrap();
    }

    #[test]
    fn a_yard_of_another_user_is_named_as_such() {
        let (dir, _) = fixture();
        let process = dir.path().join("42");
        fs::create_dir_all(process.join("attr")).unwrap();
        fs::write(process.join("attr/current"), "sandyard-wall (enforce)\n").unwrap();
        fs::write(
            process.join("status"),
            "Name:\tbwrap\nUid:\t1001\t1001\t1001\t1001\n",
        )
        .unwrap();
        let said = |caller| no_running_yard(dir.path(), caller).unwrap_err().to_string();
        assert_eq!(
            said("1001"),
            "Process 42 of user 1001 uses Sandyard. Wait for a check to finish. For a running \
             yard, use `sandyard stop --run NAME`. Then try again."
        );
        assert_eq!(
            said("1000"),
            "Process 42 of user 1001 uses Sandyard. It belongs to another user, who must stop it, \
             or wait until it ends. Then try again."
        );
    }

    #[test]
    fn a_missing_apparmor_or_securityfs_is_named_with_the_step_that_helps() {
        let (dir, _) = fixture();
        let [enabled, lsm] = ["enabled", "lsm"].map(|name| dir.path().join(name));
        let profiles = dir.path().join("apparmor/profiles");
        let said = || no_apparmor(&enabled, &profiles).map(|parts| parts.join(" "));
        for text in [None, Some("N\n")] {
            if let Some(text) = text {
                fs::write(&enabled, text).unwrap();
            }
            let said = said().unwrap();
            assert!(said.starts_with("AppArmor is off"), "{said}");
            assert!(said.contains(&format!("{enabled:?}")), "{said}");
            assert!(said.contains("apparmor=1 security=apparmor"), "{said}");
        }
        fs::write(&enabled, "Y\n").unwrap();
        let found = said().unwrap();
        assert!(found.contains(&format!("{profiles:?}")), "{found}");
        assert!(found.contains("No such file or directory"), "{found}");
        assert!(found.contains("securityfs is not mounted"), "{found}");
        assert!(found.contains("mount -t securityfs"), "{found}");
        assert_eq!(apparmor_off(&enabled, &profiles), None);
        // With securityfs mounted, a folder that is not there means AppArmor is off.
        fs::write(&lsm, "capability").unwrap();
        let found = said().unwrap();
        assert!(found.starts_with("AppArmor is off"), "{found}");
        assert!(found.contains(&format!("{profiles:?}")), "{found}");
        assert!(!found.contains("mount -t securityfs"), "{found}");
        fs::create_dir(profiles.parent().unwrap()).unwrap();
        fs::write(&profiles, "").unwrap();
        assert_eq!(said(), None);
    }

    #[test]
    fn an_error_of_the_system_names_its_file() {
        let (dir, layout) = fixture();
        let missing = dir.path().join("missing");
        let error = protected(&missing, true).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(
            error.to_string().starts_with(&format!("{missing:?}: ")),
            "{error}"
        );
        let error = no_running_yard(&missing, "1000").unwrap_err().to_string();
        assert!(error.starts_with(&format!("{missing:?}: ")), "{error}");
        fs::remove_file(dir.path().join(WALL)).unwrap();
        let error = layout.run(false, dir.path()).unwrap_err().to_string();
        assert!(
            error.starts_with(&format!("{:?}: ", dir.path().join(WALL))),
            "{error}"
        );
    }

    #[test]
    fn a_fifo_cannot_be_a_lock() {
        let (dir, _) = fixture();
        let path = dir.path().join("lock");
        assert!(
            Command::new("/usr/bin/mkfifo")
                .arg(&path)
                .status()
                .unwrap()
                .success()
        );
        fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            setup_lock(&path).unwrap_err().to_string(),
            "Unsafe setup lock"
        );
        fs::remove_file(&path).unwrap();
        setup_lock(&path).unwrap();
    }

    #[test]
    fn recover_hidden_fragments_only() {
        assert!(RULE.starts_with(HEADER));
        let earlier = [LEGACY_HEADER, b"# Earlier version\nprofile sand"].concat();
        let later = [HEADER, b"abi <abi/5.0>,\n@{SAN"].concat();
        for remove in [false, true] {
            for fragment in [b"".as_slice(), &HEADER[..3], &RULE[..900], &earlier, &later] {
                let (dir, layout) = fixture();
                layout.run(false, dir.path()).unwrap();
                write(&layout.pending, fragment);
                directory(&layout.next, 0o755).unwrap();
                write(&layout.next.join(MARKER), "");
                layout.run(remove, dir.path()).unwrap();
                assert!(!layout.pending.exists() && !layout.next.exists());
                assert_eq!(layout.loaded().unwrap(), !remove);
                write(&layout.rule, fragment);
                let e = layout.run(remove, dir.path()).unwrap_err().to_string();
                assert!(
                    e.contains("Inspect the file, move it aside and run the command again"),
                    "{e}"
                );
                assert_eq!(fs::read(&layout.rule).unwrap(), fragment);
            }
        }
    }

    #[test]
    fn a_missing_sudo_is_named() {
        let missing = io::Error::new(
            io::ErrorKind::NotFound,
            "\"/usr/bin/sudo\": No such file or directory",
        );
        let refusal = setup_failed(missing, false);
        assert_eq!(refusal.kind, RefusalKind::SetupFailed);
        assert_eq!(
            refusal.message,
            "Setup needs `sudo` at /usr/bin/sudo, and that program is missing."
        );
        assert_eq!(
            refusal.hint.as_deref(),
            Some("Install the sudo package, then run `sandyard setup` again.")
        );
        let missing = io::Error::new(
            io::ErrorKind::NotFound,
            "\"/usr/bin/sudo\": No such file or directory",
        );
        let removal = setup_failed(missing, true);
        assert_eq!(
            removal.hint.as_deref(),
            Some("Install the sudo package, then run `sandyard setup --remove` again.")
        );
    }

    #[test]
    fn a_missing_apparmor_parser_names_its_package() {
        let missing = || {
            at(
                PARSER,
                Err::<(), _>(io::Error::from(io::ErrorKind::NotFound)),
            )
        };
        let refusal = setup_failed(missing().unwrap_err(), false);
        assert_eq!(refusal.kind, RefusalKind::SetupFailed);
        assert_eq!(
            refusal.message,
            "Setup needs `apparmor_parser` at /usr/sbin/apparmor_parser, and that program is missing."
        );
        assert_eq!(
            refusal.hint.as_deref(),
            Some(
                "Install the package apparmor (`sudo apt-get install apparmor`), then run \
                 `sandyard setup` again."
            )
        );
        // The same error from another program keeps the general words.
        let other = at(
            "/usr/sbin/other",
            Err::<(), _>(io::Error::from(io::ErrorKind::NotFound)),
        );
        let refusal = setup_failed(other.unwrap_err(), false);
        assert!(refusal.message.starts_with("Setup failed: "), "{refusal:?}");
    }

    /// Without the parser, setup stops before the password question, with the error that
    /// [`setup_failed`] turns into the advice with the package. The controls: `--remove` and a
    /// computer with the parser go on to the question.
    #[test]
    fn a_missing_apparmor_parser_is_named_before_the_password() {
        let (dir, _) = fixture();
        let enabled = dir.path().join("enabled");
        let profiles = dir.path().join("apparmor/profiles");
        fs::write(&enabled, "Y\n").unwrap();
        fs::create_dir(profiles.parent().unwrap()).unwrap();
        fs::write(&profiles, "").unwrap();
        let apparmor = [enabled.as_path(), profiles.as_path()];
        let missing = dir.path().join("apparmor_parser");
        let e = before_password(false, apparmor, &missing).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
        assert!(e.to_string().starts_with(&format!("{missing:?}: ")), "{e}");
        before_password(true, apparmor, &missing).unwrap();
        before_password(false, apparmor, &dir.path().join(WALL)).unwrap();
    }

    #[test]
    fn another_setup_failure_keeps_the_old_wrap() {
        let other = io::Error::other("Unsafe setup lock");
        let refusal = setup_failed(other, false);
        assert_eq!(refusal.kind, RefusalKind::SetupFailed);
        assert_eq!(refusal.message, "Setup failed: Unsafe setup lock");
        assert_eq!(
            refusal.hint.as_deref(),
            Some(
                "When that is repaired, run `sandyard setup` again. `sandyard check` says whether this computer is ready."
            )
        );
        let other = io::Error::other("Unsafe setup lock");
        let removal = setup_failed(other, true);
        assert_eq!(
            removal.hint.as_deref(),
            Some(
                "When that is repaired, run `sandyard setup --remove` again. `sandyard check` says whether this computer is ready."
            )
        );
    }
}
