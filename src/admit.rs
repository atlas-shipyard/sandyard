//! Copy a single owner-selected file while the yard is stopped.
use crate::escape::escape_untrusted;
use crate::folders::{anchor, child, error, inode, owned, pinned, refuse};
use crate::printed::{here, start_first};
use crate::safe_git::SafeGit;
use crate::types::{
    RecordedPlace, Refusal, RefusalKind, SandyardPaths, SandyardResult, YardId, YardLayout,
};
use crate::{wall, yards};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

pub(crate) const LIMIT: u64 = 16 << 20;
// The yard lock serializes all admissions, including those for other worktrees.
const TEMP: &str = ".admit-tmp";
type Records = BTreeMap<String, Vec<String>>;

fn copy_name(layout: &YardLayout) -> SandyardResult<&str> {
    layout
        .copy_dir
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| refuse("Invalid copy name."))
}

fn record_name(layout: &YardLayout) -> SandyardResult<String> {
    Ok(format!("{}.admitted", copy_name(layout)?))
}

/// Relative names and SHA-256 digests outside the agent's mounts. During recovery either
/// digest may describe the file in the copy.
pub fn read_admissions(layout: &YardLayout) -> SandyardResult<BTreeMap<String, Vec<String>>> {
    let name = record_name(layout)?;
    let dir = anchor(&layout.yard_dir)?;
    read_record(&dir, &name).map_err(|e| record_error(layout, &name, e))
}

fn record_error(layout: &YardLayout, name: &str, e: Refusal) -> Refusal {
    let path = layout.yard_dir.join(name);
    let next = if name.starts_with('.') {
        "This is an earlier record. Check each commit for those contents before landing."
    } else {
        "Only if the copy still exists and the file is still untracked, ask the agent to move \
         its file aside. Then you can admit yours again."
    };
    refuse(format!(
        "Cannot use the admission record {path:?} ({})",
        e.message
    ))
    .with_hint(format!(
        "If the yard was deleted, these steps no longer apply. Otherwise check the record again. \
         If the copy {:?} still exists, check the admitted files, including ignored ones. \
         Save any edits outside the yard. Only if the record is still damaged, move it out of the yard. \
         Without it Sandyard may no longer warn about admitted contents in commits. {next}",
        layout.copy_dir
    ))
}

fn read_record(dir: &File, name: &str) -> SandyardResult<Records> {
    let Some(file) = yards::optional(dir, name)? else {
        return Ok(Records::new());
    };
    yards::regular(&file)?;
    let records: Records = serde_json::from_reader(io::BufReader::new(
        File::open(pinned(&file)).map_err(error)?,
    ))
    .map_err(refuse)?;
    for (key, hashes) in &records {
        let path = Path::new(key);
        if key.is_empty()
            || !path.components().all(|c| matches!(c, Component::Normal(_)))
            || !(1..=2).contains(&hashes.len())
            || hashes
                .iter()
                .any(|h| h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(refuse("Invalid path or checksum list."));
        }
    }
    Ok(records)
}

/// Keep the superseded checksums in the same private record format. They are evidence for
/// warnings only, never permission to overwrite a file or to discard it as the owner's work.
pub(crate) fn remember(state: &File, layout: &YardLayout, old: &Records) -> SandyardResult<()> {
    if old.is_empty() {
        return Ok(());
    }
    let bytes = serde_json::to_vec(old).map_err(refuse)?;
    let name = format!(".{}-{}", record_name(layout)?, digest(&bytes));
    let damaged = |e| record_error(layout, &name, e);
    if yards::optional(state, &name).map_err(damaged)?.is_some() {
        if read_record(state, &name).map_err(damaged)? != *old {
            return Err(damaged(refuse(
                "The earlier admission record does not match its name.",
            )));
        }
    } else {
        publish(state, state, &name, &bytes, false, || Ok(()))?;
    }
    sync_dir(state)
}

/// For reports only. Keep the current digests first so that a replacement
/// between the two locks of `diff` still changes the list, even with the same historical matches.
pub(crate) fn for_warnings(layout: &YardLayout) -> SandyardResult<Records> {
    with_history(layout, read_admissions(layout)?)
}

/// Only the names in this copy's record count by name. Keep the same combined
/// list of checksums as the handover, including every earlier admission.
pub(crate) fn warning_records(layout: &YardLayout) -> SandyardResult<(Records, Records)> {
    let current = read_admissions(layout)?;
    let all = with_history(layout, current.clone())?;
    Ok((current, all))
}

fn with_history(layout: &YardLayout, mut all: Records) -> SandyardResult<Records> {
    let state = anchor(&layout.yard_dir)?;
    let prefix = format!(".{}-", record_name(layout)?);
    for name in yards::names(&state)? {
        let Some(expected) = name.strip_prefix(&prefix) else {
            continue;
        };
        let damaged = |e| record_error(layout, &name, e);
        let old = read_record(&state, &name).map_err(damaged)?;
        if old.is_empty() || digest(&serde_json::to_vec(&old).map_err(refuse)?) != expected {
            return Err(damaged(refuse(
                "The earlier admission record does not match its name.",
            )));
        }
        for (key, hashes) in old {
            all.entry(key).or_default().extend(hashes);
        }
    }
    Ok(all)
}

fn changed() -> Refusal {
    refuse("The yard already has a file with this name that did not come from admit, or that the agent has changed.")
        .with_hint("Ask the agent to delete or rename its file, then admit yours again.")
}

fn lookup(dir: &File, name: &str) -> SandyardResult<Option<File>> {
    match child(dir, Path::new(name)) {
        Ok(f) => {
            owned(&f.metadata().map_err(error)?)?;
            Ok(Some(f))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            Err(refuse("The path contains a symbolic link.")
                .with_hint("Choose a path without links."))
        }
        Err(e) => Err(error(e)),
    }
}

#[derive(Clone, Copy)]
enum Walk {
    Source,
    Create,
    Verify,
}

fn parent(mut dir: File, path: &Path, walk: Walk) -> SandyardResult<File> {
    for part in path.iter() {
        let name = part.to_str().unwrap();
        dir = match lookup(&dir, name)? {
            Some(next) => next,
            None if matches!(walk, Walk::Create) => {
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(pinned(&dir).join(name))
                    .map_err(error)?;
                lookup(&dir, name)?.ok_or_else(changed)?
            }
            None => return Err(refuse("A folder is missing.")),
        };
        if !dir.metadata().map_err(error)?.is_dir() {
            return Err(refuse("A parent is not a folder.")
                .with_hint("Choose a path through ordinary folders."));
        }
        if matches!(walk, Walk::Source) {
            match child(&dir, Path::new(".git")) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) if e.raw_os_error() != Some(libc::ELOOP) => return Err(error(e)),
                _ => return Err(other_project()),
            }
        }
    }
    Ok(dir)
}

fn contents(file: File) -> SandyardResult<Vec<u8>> {
    let meta = file.metadata().map_err(error)?;
    if meta.is_dir() {
        return Err(refuse("The selection is a folder.").with_hint("Choose one file inside it."));
    }
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(refuse("Admission requires an ordinary file with one name.")
            .with_hint("Choose a regular file without links."));
    }
    let large = || refuse("The file exceeds 16 MiB.").with_hint("Choose a smaller file.");
    if meta.len() > LIMIT {
        return Err(large());
    }
    // Reopen only the verified O_PATH descriptor. In particular, never open a FIFO for reading.
    let mut bytes = Vec::new();
    File::open(pinned(&file))
        .map_err(error)?
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(error)?;
    if bytes.len() as u64 > LIMIT {
        return Err(large());
    }
    Ok(bytes)
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

// The exclusive yard lock excludes agent writes through publication. For a new file also
// require the kernel to reject a collision at the instant of the rename.
fn publish(
    state: &File,
    dir: &File,
    name: &str,
    bytes: &[u8],
    replace: bool,
    check: impl FnOnce() -> SandyardResult<()>,
) -> SandyardResult<()> {
    let path = pinned(state).join(TEMP);
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(error)?;
    let result = (|| {
        out.set_permissions(Permissions::from_mode(0o600))
            .map_err(error)?;
        out.write_all(bytes).map_err(error)?;
        out.sync_all().map_err(error)?;
        if inode(&out)? != inode(&child(state, Path::new(TEMP)).map_err(error)?)? {
            return Err(changed());
        }
        yards::regular(&out)?;
        check()?;
        let fd = dir.as_raw_fd();
        let from = CString::new(TEMP).map_err(refuse)?;
        let to = CString::new(name).map_err(refuse)?;
        let flags = if replace { 0 } else { libc::RENAME_NOREPLACE };
        // SAFETY: both names are live NUL-terminated components relative to live directory descriptors.
        if unsafe { libc::renameat2(state.as_raw_fd(), from.as_ptr(), fd, to.as_ptr(), flags) } != 0
        {
            let e = io::Error::last_os_error();
            return Err(if e.kind() == io::ErrorKind::AlreadyExists {
                changed()
            } else {
                error(e)
            });
        }
        Ok(())
    })();
    if result.is_err() {
        fs::remove_file(path).map_err(error)?;
    }
    result
}

fn other_project() -> Refusal {
    refuse("This file belongs to another project or a submodule, and Sandyard cannot bring it into this yard.")
        .with_hint("Choose a file of this project.")
}

fn check_head(place: &RecordedPlace, path: &Path) -> SandyardResult<()> {
    // The index can contain a new file or omit an existing one. Check HEAD itself, including
    // gitlinks above the path even when the submodule has no checkout.
    let tree = SafeGit::owner(place)
        .args(["ls-tree", "-r", "-z", "--full-tree", "HEAD"])
        .read()?;
    for entry in tree.split(|b| *b == 0).filter(|e| !e.is_empty()) {
        let tab = entry
            .iter()
            .position(|b| *b == b'\t')
            .ok_or_else(|| refuse("Invalid Git tree entry."))?;
        let name = &entry[tab + 1..];
        let selected = path.as_os_str().as_encoded_bytes();
        if entry.starts_with(b"160000 ")
            && (name == selected
                || selected
                    .strip_prefix(name)
                    .is_some_and(|tail| tail.starts_with(b"/")))
        {
            return Err(other_project());
        }
        if name == selected {
            return Err(refuse(
                "Your last commit already contains this file, so Sandyard does not admit it.",
            ).with_hint("A yard gets committed files from your commits. Commit your change if there is one."));
        }
    }
    Ok(())
}

fn selection(
    root: &Path,
    subdir: Option<&Path>,
    file: &Path,
    preset: Option<&crate::types::PresetSpec>,
) -> SandyardResult<PathBuf> {
    let invalid = || {
        refuse("The file must be inside the project.")
            .with_hint("Choose a path from the current folder that stays in the project.")
    };
    let again = || {
        refuse("The path goes up again after a folder name.")
            .with_hint("Write the path without .. after a folder name.")
    };
    let bytes = file.as_os_str().as_encoded_bytes();
    if bytes.ends_with(b"/") || bytes.ends_with(b"/.") || file.file_name().is_none() {
        return Err(refuse("The path must end with a file name.")
            .with_hint("Give the file name without a trailing folder separator or dot."));
    }
    let (mut path, rest) = if file.is_absolute() {
        (
            PathBuf::new(),
            file.strip_prefix(root).map_err(|_| invalid())?,
        )
    } else {
        (subdir.unwrap_or(Path::new("")).to_owned(), file)
    };
    // Only leading parent steps may consume the already resolved working directory. Never
    // normalize away a user-supplied component, which could hide a symlink.
    let mut descending = false;
    for c in rest.components() {
        match c {
            Component::Normal(part) => {
                descending = true;
                path.push(part);
            }
            Component::CurDir => (),
            Component::ParentDir if descending => return Err(again()),
            Component::ParentDir if !descending && path.pop() => (),
            _ => return Err(invalid()),
        }
    }
    if path.file_name().is_none() {
        return Err(invalid());
    }
    if path.iter().any(|part| part == ".git")
        || path.starts_with(wall::PROJECT_SETTINGS)
        || wall::copy_protected_places(preset)?
            .iter()
            .any(|p| path.starts_with(p) || Path::new(p).starts_with(&path))
    {
        return Err(Refusal::new(
            RefusalKind::ProtectedPathOverlap,
            "Sandyard protects this path.",
        )
        .with_hint("Choose a file outside the locked settings."));
    }
    Ok(path)
}

fn sync_dir(dir: &File) -> SandyardResult<()> {
    // The checked descriptor is O_PATH. Reopen that exact directory for fsync.
    File::open(pinned(dir))
        .and_then(|f| f.sync_all())
        .map_err(error)
}

/// It can hold a copy of a secret of the owner. Whoever takes the lock of the yard calls this, so no
/// other `admit` is at work.
pub(crate) fn clean_temp(state: &File) -> SandyardResult<()> {
    match fs::remove_file(pinned(state).join(TEMP)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(error(e)),
    }
}

fn retry(file: &Path) -> String {
    let name = crate::escape::shell_name(file.as_os_str().as_encoded_bytes());
    format!("{} -- {name}", here("sandyard admit"))
}

fn install(
    state: &File,
    layout: &YardLayout,
    key: &str,
    data: &[u8],
    original: &Path,
) -> SandyardResult<()> {
    let path = Path::new(key);
    let name = path.file_name().unwrap().to_str().unwrap();
    let folders = path.parent().unwrap();
    let copy_path = Path::new(copy_name(layout)?);
    let mut records = read_admissions(layout)?;
    let copy = child(state, copy_path).map_err(error)?;
    owned(&copy.metadata().map_err(error)?)?;
    let in_copy = |mut e: Refusal| {
        e.message = format!("In the agent's copy: {}", e.message);
        e.with_hint("Ask the agent to delete or rename its file, then admit yours again.")
    };
    let dest = parent(copy, folders, Walk::Create).map_err(in_copy)?;
    let inspect = || {
        let current = child(state, copy_path).map_err(error)?;
        if inode(&parent(current, folders, Walk::Verify)?)? != inode(&dest)? {
            return Err(changed());
        }
        lookup(&dest, name)
            .map_err(in_copy)?
            .map(|f| contents(f).map(|bytes| digest(&bytes)))
            .transpose()
            .map_err(in_copy)
    };
    let old = inspect()?;
    if let Some(hash) = &old
        && !records.get(key).is_some_and(|known| known.contains(hash))
    {
        return Err(changed());
    }

    let record = record_name(layout)?;
    let save = |records: &Records| {
        let bytes = serde_json::to_vec(records).map_err(refuse)?;
        publish(state, state, &record, &bytes, true, || Ok(()))?;
        sync_dir(state)
    };
    // On a retry the copy may hold either digest from the interrupted operation. Only
    // carry forward the one actually observed, so repeated interruptions stay recoverable.
    let new = digest(data);
    let mut pending = vec![new.clone()];
    if let Some(hash) = &old
        && hash != &new
    {
        pending.push(hash.clone());
    }
    if let Some(earlier) = records.get(key)
        && earlier.iter().any(|hash| hash != &new)
    {
        let previous = Records::from([(key.to_owned(), earlier.clone())]);
        remember(state, layout, &previous)?;
    }
    records.insert(key.into(), pending);
    save(&records).map_err(|e| record_error(layout, &record, e))?;
    #[cfg(test)]
    tests::interrupt("prepared");
    publish(state, &dest, name, data, old.is_some(), || {
        #[cfg(test)]
        tests::interrupt("staged");
        if inspect()? != old {
            return Err(changed());
        }
        Ok(())
    })?;
    #[cfg(test)]
    tests::interrupt("published");
    records.insert(key.into(), vec![new]);
    // Persist the destination rename before dropping the old checksum.
    let finish =
        sync_dir(&dest).and_then(|_| save(&records).map_err(|e| record_error(layout, &record, e)));
    finish.map_err(|mut e| {
        e.message = format!(
            "The agent can read and send this file to allowed servers, but finalizing admission failed. {}",
            e.message
        );
        e.with_hint(format!(
            "Run `{}` again to finish recording this file.",
            retry(original)
        ))
    })
}

fn admit(
    paths: &SandyardPaths,
    file: &Path,
    project: Option<&Path>,
    yard: Option<&YardId>,
) -> SandyardResult<()> {
    let project = yards::identify_project_to_use(paths, project.unwrap_or(Path::new(".")))?;
    let (layout, _lock) = yards::lock_existing_yard(paths, &project, None, yard)?;
    let state = anchor(&layout.yard_dir)?;
    let root = &project.worktree_root;
    let preset = yards::preset_of(&layout)?
        .map(crate::presets::get_preset)
        .transpose()?;
    let path = selection(
        root,
        project.invoked_in_subdir.as_deref(),
        file,
        preset.as_ref(),
    )?;
    let key = path
        .to_str()
        .ok_or_else(|| refuse("The name is not UTF-8.").with_hint("Rename the file."))?;
    if yards::optional(&state, copy_name(&layout)?)?.is_none() {
        return Err(refuse("This yard has no copy of this worktree.").with_hint(start_first()));
    }
    let meta = yards::read_copy_metadata(&layout.copy_meta_file)?;
    if meta.place.worktree != *root {
        return Err(refuse("The copy belongs to another worktree."));
    }
    check_head(&meta.place, &path)?;
    let source = parent(anchor(root)?, path.parent().unwrap(), Walk::Source)?;
    let input = lookup(&source, path.file_name().unwrap().to_str().unwrap())?
        .ok_or_else(|| refuse("The source file is missing."))?;
    let data = contents(input)?;
    install(&state, &layout, key, &data, file)?;
    let shown = escape_untrusted(key.as_bytes(), usize::MAX);
    // The reader may be gone, and the file is admitted.
    let _ = writeln!(
        io::stdout(),
        "The agent can now read \"{shown}\" and send it to allowed servers.\nThe agent can commit it, \
         even if Git ignores it. Then `{}` shows it, and your own file can block `{}`.",
        here("sandyard diff"),
        here("sandyard land")
    );
    Ok(())
}

/// Admit one file without staging it or running Git in the agent's copy.
pub fn run_admit_command(
    paths: &SandyardPaths,
    file: &Path,
    project: Option<&Path>,
    yard: Option<&YardId>,
) -> SandyardResult<()> {
    admit(paths, file, project, yard).map_err(|mut e| {
        let shown = escape_untrusted(file.as_os_str().as_encoded_bytes(), usize::MAX);
        e.message = format!("\"{shown}\" — {}", e.message);
        if e.hint.is_some() {
            e
        } else {
            e.with_hint(format!(
                "Look at the file, and then run `{}` again.",
                retry(file)
            ))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::process::{Command, Stdio};

    #[test]
    fn project_settings_cannot_be_admitted() {
        let root = Path::new("/project");
        assert!(selection(root, None, Path::new("ordinary.toml"), None).is_ok());
        for name in [".sandyard.toml", ".sandyard.toml/child"] {
            assert_eq!(
                selection(root, None, Path::new(name), None)
                    .unwrap_err()
                    .kind,
                RefusalKind::ProtectedPathOverlap
            );
        }
    }

    #[test]
    fn preset_copy_protected_paths_cannot_be_admitted() {
        let root = Path::new("/project");
        let omp = crate::presets::get_preset(crate::types::PresetKind::Omp).unwrap();
        let claude = crate::presets::get_preset(crate::types::PresetKind::Claude).unwrap();
        let codex = crate::presets::get_preset(crate::types::PresetKind::Codex).unwrap();
        assert!(selection(root, None, Path::new("README.md"), Some(&omp)).is_ok());
        for name in [
            "AGENTS.md",
            "CLAUDE.md",
            "mcp.json",
            "ssh.json",
            ".ssh.json",
            "opencode.json",
            "opencode.jsonc",
            ".omp/settings.json",
            ".agent/rules.md",
        ] {
            assert_eq!(
                selection(root, None, Path::new(name), Some(&omp))
                    .unwrap_err()
                    .kind,
                RefusalKind::ProtectedPathOverlap,
                "{name}"
            );
            for other in [None, Some(&claude), Some(&codex)] {
                assert!(
                    selection(root, None, Path::new(name), other).is_ok(),
                    "{name} should be allowed without OMP"
                );
            }
        }
    }

    // Only the dedicated child of this test has this variable. No fault injection is
    // compiled into the launcher. Ignore SIGXFSZ there so a short disk write returns EFBIG.
    pub(super) fn interrupt(point: &str) {
        let Ok(fault) = std::env::var("ADMIT_TEST_FAULT") else {
            return;
        };
        let pid = std::process::id().to_string();
        if fault == point {
            let err = Command::new("/usr/bin/kill").args(["-KILL", &pid]).exec();
            panic!("{err}");
        }
        if fault == format!("write-{point}") {
            let out = Command::new("/usr/bin/prlimit")
                .args(["--pid", &pid, "--fsize=0"])
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "prlimit failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    fn layout(root: &Path) -> YardLayout {
        YardLayout {
            yard_id: YardId::new("trial").unwrap(),
            yard_dir: root.into(),
            copy_dir: root.join("copy-test"),
            staging_dir: None,
            yard_home: root.join("home"),
            yard_rules_file: root.join("rules"),
            copy_meta_file: root.join("copy-test.json"),
            review_repo_dir: root.join("review"),
            is_first_start: false,
        }
    }

    #[test]
    fn interrupted() {
        if std::env::var_os("ADMIT_TEST_FAULT").is_some() {
            let root = std::env::current_dir().unwrap();
            let target = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("target")
                .canonicalize()
                .unwrap();
            assert_eq!(root.parent(), Some(target.as_path()));
            let state = anchor(&root).unwrap();
            clean_temp(&state).unwrap();
            let err = install(
                &state,
                &layout(&root),
                ".env",
                &fs::read("input").unwrap(),
                Path::new(".env"),
            )
            .unwrap_err();
            assert!(err.message.contains("File too large"), "{err}");
            return;
        }
        if std::env::var_os("GITHUB_ACTIONS").is_none() {
            eprintln!("SKIPPED admission interruption test outside Ubuntu CI");
            return;
        }
        let tmp = tempfile::tempdir_in("target").unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let layout = layout(&root);
        fs::create_dir(&layout.copy_dir).unwrap();
        let target = layout.copy_dir.join(".env");
        let state = anchor(&root).unwrap();
        let run = |fault: &str, bytes: &[u8]| {
            fs::write(root.join("input"), bytes).unwrap();
            let _guard = crate::yards::FORK_GUARD.read().unwrap();
            let output = Command::new("/usr/bin/env")
                .env_clear()
                .arg("--ignore-signal=XFSZ")
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", "admit::tests::interrupted", "--nocapture"])
                .current_dir(&root)
                .env("HOME", &root)
                .env("ADMIT_TEST_FAULT", fault)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            drop(_guard);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            if fault.starts_with("write-") {
                assert!(
                    output.status.success(),
                    "{fault}: {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
                    output.status
                );
            } else {
                assert_eq!(
                    output.status.signal(),
                    Some(libc::SIGKILL),
                    "{fault}: {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
                    output.status
                );
            }
        };
        let retry = |bytes: &[u8]| {
            clean_temp(&state).unwrap();
            install(&state, &layout, ".env", bytes, Path::new(".env")).unwrap();
            assert_eq!(fs::read(&target).unwrap(), bytes);
            assert_eq!(read_admissions(&layout).unwrap()[".env"], [digest(bytes)]);
            assert!(!root.join(TEMP).exists());
        };
        // Search and write still work, but opening the state directory for fsync fails.
        fs::set_permissions(&root, Permissions::from_mode(0o300)).unwrap();
        let failure = install(&state, &layout, ".env", b"sync", Path::new(".env"));
        fs::set_permissions(&root, Permissions::from_mode(0o700)).unwrap();
        assert!(failure.unwrap_err().message.contains("Permission denied"));
        assert_eq!(read_admissions(&layout).unwrap()[".env"], [digest(b"sync")]);
        assert!(!target.exists());
        run("staged", b"first");
        assert_eq!(fs::read(root.join(TEMP)).unwrap(), b"first");
        assert_eq!(fs::read_dir(&layout.copy_dir).unwrap().count(), 0);
        retry(b"second");
        run("published", b"third");
        assert_eq!(fs::read(&target).unwrap(), b"third");
        run("staged", b"fourth");
        let known = read_admissions(&layout).unwrap();
        assert_eq!(known[".env"], [digest(b"fourth"), digest(b"third")]);
        assert_eq!(fs::read_dir(&layout.copy_dir).unwrap().count(), 1);
        run("staged", b"fourth again");
        assert_eq!(
            read_admissions(&layout).unwrap()[".env"],
            [digest(b"fourth again"), digest(b"third")]
        );
        retry(b"fifth");
        retry(b"sixth");
        run("write-prepared", b"not published");
        assert!(!root.join(TEMP).exists());
        assert_eq!(fs::read(&target).unwrap(), b"sixth");
        run("write-published", b"seventh");
        assert!(!root.join(TEMP).exists());
        assert_eq!(fs::read(&target).unwrap(), b"seventh");
        assert_eq!(
            read_admissions(&layout).unwrap()[".env"],
            [digest(b"seventh"), digest(b"sixth")]
        );
        retry(b"eighth");
        retry(b"ninth");
        tmp.close().unwrap();
        assert!(!root.exists());
    }
}
