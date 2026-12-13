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

pub fn run_setup_command(remove: bool) -> SandyardResult<()> {
    match check::check_supported_system(Path::new("/etc/os-release")).status {
        ProbeStatus::Pass { detail } if !detail.starts_with("ubuntu ") => {
            println!("Nothing to do on Arch or Omarchy.");
            return Ok(());
        }
        ProbeStatus::Pass { .. } => (),
        _ => {
            return Err(Refusal::new(
                RefusalKind::UnsupportedSystem,
                "Sandyard does not support this system, so there is nothing to set up.",
            )
            .with_hint("Use Arch, Omarchy or Ubuntu 24.04 on a 64-bit PC."));
        }
    }
    setup(remove).map_err(|e| {
        Refusal::new(RefusalKind::SetupFailed, format!("Setup failed: {e}")).with_hint(
            "When that is repaired, run `sandyard setup` again. `sandyard check` says whether this \
             computer is ready.",
        )
    })
}

/// Whether an older `sandyard setup` on Ubuntu must be repeated before anything uses its helper.
pub(crate) fn installation_problem() -> Option<Refusal> {
    let system = check::check_supported_system(Path::new("/etc/os-release")).status;
    let is_ubuntu = matches!(system, ProbeStatus::Pass { detail } if detail.starts_with("ubuntu "));
    let reason = is_ubuntu.then(old_installation).flatten()?;
    Some(Refusal::new(RefusalKind::MissingProtection, reason).with_hint("Run `sandyard setup`."))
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
    if euid() != 0 {
        if !remove {
            find_nono(bundle, &layout.programs, NONO_BINARY_SHA256)?;
        }
        let verb = if remove { "Remove" } else { "Install" };
        let note = if remove {
            ""
        } else {
            "\nOther programs of yours could use Sandyard's rule to get around it, as they can with Ubuntu's own rules."
        };
        writeln!(
            io::stderr(),
            "{verb} the wall helper, nono and empty root in /usr/lib/sandyard
and the rule /etc/apparmor.d/sandyard. Ubuntu's namespace protection stays on.{note}"
        )?;
        let mut sudo = Command::new("/usr/bin/sudo");
        sudo.env_clear().arg("--").arg(exe).arg("setup");
        if remove {
            sudo.arg("--remove");
        }
        return Err(sudo.exec());
    }
    for name in ["/", "/usr", "/usr/lib", "/run", "/etc", "/etc/apparmor.d"] {
        protected(Path::new(name), true)?;
    }
    let _lock = setup_lock(Path::new("/run/sandyard-setup.lock"))?;
    layout.run(remove, bundle)?;
    let message = if remove {
        "Sandyard setup removed."
    } else {
        "Sandyard setup complete."
    };
    let _ = writeln!(io::stderr(), "{message}");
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
    let m = path.symlink_metadata()?;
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
    let mut out = File::options()
        .create_new(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(dest)?;
    io::copy(&mut file.take(LIMIT + 1), &mut out)?;
    out.set_permissions(Permissions::from_mode(0o755))?;
    out.sync_all()?;
    if digest(&mut out)? != hash {
        return Err(io::Error::other("Installed checksum changed"));
    }
    Ok(())
}

fn directory(path: &Path, mode: u32) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(path)?;
    fs::set_permissions(path, Permissions::from_mode(mode))
}

pub(crate) fn nono_advice() -> String {
    format!(
        "Get nono-v{}-x86_64-unknown-linux-gnu.tar.gz from nolabs-ai/nono. Put nono (SHA-256 {NONO_BINARY_SHA256}) beside sandyard or in /usr/bin. Setup also checks /usr/lib/sandyard first.",
        crate::nono::NONO_REQUIRED_VERSION
    )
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
    let helper = source(&bundle.join(WALL))?;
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
    File::options()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(next.join(MARKER))?
        .sync_all()?;
    copy(helper, &next.join(WALL), None)?;
    copy(nono, &next.join("nono"), Some(pin))?;
    let root = next.join("root");
    directory(&root, 0o755)?;
    for name in PLACES {
        let place = root.join(name);
        directory(&place, 0o755)?;
        File::open(place)?.sync_all()?;
    }
    for name in LINKS {
        symlink(Path::new("usr").join(name), root.join(name))?;
    }
    File::open(root)?.sync_all()?;
    fs::set_permissions(next, Permissions::from_mode(0o755))?;
    File::open(next)?.sync_all()
}

// When there was a previous version, the same operation also puts it back.
fn publish(from: &Path, to: &Path, exchange: bool) -> io::Result<()> {
    if !exchange {
        return fs::rename(from, to);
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
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn process_uses_wall(label: &str) -> bool {
    label.trim_end().split("//&").any(|part| {
        let name = part.split_once(" (").map_or(part, |(name, _)| name);
        PROFILES.contains(&name)
    })
}

fn no_running_yard(proc_root: &Path) -> io::Result<()> {
    for entry in fs::read_dir(proc_root)? {
        let entry = entry?;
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
                return Err(io::Error::other(format!(
                    "Process {pid} of user {uid} uses Sandyard. Run `sandyard stop` first."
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
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_str().ok_or_else(|| unexpected(&path))?;
        match depth {
            0 if name == "root" => tree(&path, 1, delete)?,
            1 if PLACES.contains(&name) => tree(&path, 2, delete)?,
            1 if LINKS.contains(&name)
                && entry.file_type()?.is_symlink()
                && fs::read_link(&path)? == Path::new("usr").join(name) =>
            {
                if delete {
                    fs::remove_file(path)?;
                }
            }
            0 if matches!(name, WALL | "nono" | MARKER) => {
                protected(&path, false)?;
                if delete {
                    fs::remove_file(path)?;
                }
            }
            _ => return Err(unexpected(&path)),
        }
    }
    if delete {
        fs::remove_dir(dir)?;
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
    if path.metadata()?.len() > 1024 * 1024 {
        return Err(damaged());
    }
    let bytes = fs::read(path)?;
    // Rollback can move the marker before removing this partial write. Its
    // body may come from another release. Never load a staging fragment.
    if pending
        && [HEADER, LEGACY_HEADER]
            .iter()
            .any(|header| header.starts_with(&bytes) || bytes.starts_with(header))
    {
        return Ok(Some(bytes));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| damaged())?;
    if !text.contains("@{SANDYARD}=/usr/lib/sandyard\n")
        || !PROFILES.iter().all(|name| {
            text.lines()
                .any(|line| line.starts_with(&format!("profile {name} ")))
        })
    {
        return Err(damaged());
    }
    Ok(Some(bytes))
}

fn recovery_error(first: io::Error, second: io::Error) -> io::Error {
    io::Error::other(format!(
        "{first}. Restoration also failed ({second}). The system is not as before. Run `sandyard setup` or `sandyard setup --remove` to clean up."
    ))
}

// AppArmor removes profiles one at a time. After an interruption, ask the
// parser to remove only the remaining names, starting with the entry point.
fn removal_rule() -> io::Result<String> {
    let profiles = fs::read_to_string("/sys/kernel/security/apparmor/profiles")?;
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
    let mut child = Command::new("/usr/sbin/apparmor_parser")
        .env_clear()
        .current_dir("/")
        .args(["-K", action])
        .stdin(Stdio::piped())
        .spawn()?;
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
    fn clean(&self) -> io::Result<()> {
        if present(&self.pending, false)? {
            fs::remove_file(&self.pending)?;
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
        no_running_yard(Path::new("/proc"))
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

    fn run(&self, remove: bool, bundle: &Path) -> io::Result<()> {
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
        let mut done = Vec::new();
        let steps = if remove { REMOVE } else { INSTALL };
        for &step in steps {
            let result = (|| {
                match step {
                    Validate => self.policy("-Q", RULE)?,
                    CloseEntry if entry => self.policy("-r", BLOCK_ENTRY)?,
                    Recheck => self.idle()?,
                    UnloadEntry if entry => self.unload_entry()?,
                    Clean => self.clean()?,
                    Build => stage(bundle, &self.programs, &self.next, pin)?,
                    Exchange => publish(&self.next, &self.programs, had_programs)?,
                    Write => {
                        let mut file = File::options()
                            .write(true)
                            .create_new(true)
                            .mode(0o600)
                            .open(&self.pending)?;
                        #[cfg(test)]
                        if let Some(t) = &self.test
                            && t.fail.get() == Some(Write)
                        {
                            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
                        }
                        file.write_all(RULE)?;
                        file.set_permissions(Permissions::from_mode(0o644))?;
                        file.sync_all()?;
                        if fs::read(&self.pending)? != RULE {
                            return Err(io::Error::other("Damaged AppArmor rule"));
                        }
                    }
                    Publish => publish(&self.pending, &self.rule, had_rule)?,
                    Load => self.policy("-r", RULE)?,
                    Finish => fs::remove_file(self.programs.join(MARKER))?,
                    Unload if self.loaded()? => self.policy("-R", RULE)?,
                    HideRule if had_rule => fs::rename(&self.rule, &self.pending)?,
                    HidePrograms if had_programs => fs::rename(&self.programs, &self.next)?,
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
                            HideRule if had_rule => fs::rename(&self.pending, &self.rule)?,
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
                return Ok(());
            }
        }
        self.clean()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    pub(super) struct Trial {
        pub pin: String,
        pub entry: Cell<bool>,
        pub blocked: Cell<bool>,
        pub text: RefCell<Option<Vec<u8>>>,
        pub stop: Option<Step>,
        pub fail: Cell<Option<Step>>,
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
                fs::write(path, b"foreign policy").unwrap();
                let e = layout.run(remove, dir.path()).unwrap_err();
                assert!(e.to_string().contains(&format!("{path:?}")));
                assert_eq!(fs::read(path).unwrap(), b"foreign policy");
                fs::remove_file(path).unwrap();
                fs::write(&layout.rule, RULE).unwrap();
            }
            fs::create_dir(&layout.next).unwrap();
            for folder in [layout.programs.join("root/usr"), layout.next.clone()] {
                let path = folder.join("administrator");
                fs::write(&path, b"keep").unwrap();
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
        no_running_yard(dir.path()).unwrap();
        fs::write(&path, "").unwrap();
        let err = no_running_yard(dir.path()).unwrap_err().to_string();
        assert!(
            err.contains("PID 42") && err.contains("Empty process label"),
            "{err}"
        );
        fs::remove_file(&path).unwrap();
        let err = no_running_yard(dir.path()).unwrap_err().to_string();
        assert!(
            err.contains("PID 42") && err.contains("os error 2"),
            "{err}"
        );
        fs::rename(dir.path().join("42"), dir.path().join("gone")).unwrap();
        no_running_yard(dir.path()).unwrap();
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
                fs::write(&layout.pending, fragment).unwrap();
                fs::create_dir(&layout.next).unwrap();
                fs::write(layout.next.join(MARKER), "").unwrap();
                layout.run(remove, dir.path()).unwrap();
                assert!(!layout.pending.exists() && !layout.next.exists());
                assert_eq!(layout.loaded().unwrap(), !remove);
                fs::write(&layout.rule, fragment).unwrap();
                let e = layout.run(remove, dir.path()).unwrap_err().to_string();
                assert!(
                    e.contains("Inspect the file, move it aside and run the command again"),
                    "{e}"
                );
                assert_eq!(fs::read(&layout.rule).unwrap(), fragment);
            }
        }
    }
}
