//! nono 0.83.0: the checked program, Sandyard's own profile, the command line and the record.
//!
//! Sandyard never downloads nono. Nothing but the pinned file starts: every function here that
//! starts nono takes the open file that was measured, and not a path.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde::de::IgnoredAny;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::doorway::programs_dir;
use crate::folders::{
    anchor, at, child, ensure_private_dir, only_ours, pinned, refuse, remove_dir_no_follow, trusted,
};
use crate::nono_words::{AFTER_PROFILE, BEFORE_PROFILE, PROGRAM, TO_THE_FILTER};
use crate::rules::validate_server_target;
use crate::types::{
    CheckedFile, ConnectionDecision, EffectiveRules, EventSource, LogEvent, NonoAuditStatus,
    Refusal, RefusalKind, SandyardResult, Timestamp,
};

pub const NONO_REQUIRED_VERSION: &str = "0.83.0";
/// The checksum of the program, not of the archive.
pub const NONO_BINARY_SHA256: &str =
    "1a4f3d08b981bf3bf201559161d68a84a1929e9e7697e598b1a934227ba0b4b3";
const PROGRAM_LIMIT_BYTES: u64 = 64 * 1024 * 1024;

/// nono's own folders in a yard. The command can neither read nor write them.
pub const NONO_HOME: &str = "/run/nono-home";
pub const NONO_STATE: &str = "/run/nono-state";
/// Holds the starter and the list of what was blocked. The command can read all of it, so the
/// profile and nono itself lie elsewhere below `/run`.
pub const FOR_THE_COMMAND: &str = "/run/sandyard";

/// The yard ends when the record reaches this size.
pub const NONO_RECORD_LIMIT_BYTES: u64 = 16 * 1024 * 1024;
const AUDIT: &str = "nono/audit";
const RECORD: &str = "audit-events.ndjson";

/// How long the check of the record may take.
const SECONDS: &str = if cfg!(test) { "1" } else { "10" };

// ---------------------------------------------------------------------------
// The program
// ---------------------------------------------------------------------------

/// Finds nono and checks it. The launcher and the service must find the same file, and the service
/// knows nothing of the owner's `PATH`. So only these places count: the installed one, then the
/// one beside Sandyard's other programs, then the one of the system.
pub fn locate_and_verify_nono() -> SandyardResult<CheckedFile> {
    let beside = programs_dir()?.join("nono");
    let mut places = vec![PROGRAM[0].into(), beside, "/usr/bin/nono".into()];
    places.dedup();
    locate_verified_nono(&places)
}

/// The first place that has a file counts, right or wrong.
pub fn locate_verified_nono(places: &[PathBuf]) -> SandyardResult<CheckedFile> {
    for path in places {
        match path.symlink_metadata() {
            Err(e) if not_there(&e) => (),
            _ => return verify_nono_binary(path),
        }
    }
    let names: Vec<_> = places
        .iter()
        .map(|path| path.display().to_string())
        .collect();
    Err(wrong(format!(
        "nono is not installed. It must be one of these files: {}.",
        names.join(", ")
    )))
}

/// Opens the file once, measures it and returns the open file. Whoever mounts or starts this
/// file gets what was measured, also when somebody exchanges the path afterwards.
pub fn verify_nono_binary(path: &Path) -> SandyardResult<CheckedFile> {
    measure(path).map_err(|e| {
        let reason = e.message;
        wrong(format!(
            "{path:?} is not nono {NONO_REQUIRED_VERSION}: {reason}."
        ))
    })
}

fn measure(path: &Path) -> SandyardResult<CheckedFile> {
    let dir = anchor(&trusted(path.parent().unwrap_or(path))?)?;
    // A link is refused here. Nothing is read before the kind of the file is known.
    let found = child(&dir, Path::new(path.file_name().unwrap_or_default()))
        .map_err(|e| refuse(format!("it is a link or cannot be opened ({e})")))?;
    let m = found.metadata().map_err(refuse)?;
    if !m.is_file() || m.len() > PROGRAM_LIMIT_BYTES {
        return Err(refuse("it is no ordinary file, or too large"));
    }
    if !only_ours(&m, None) {
        return Err(refuse("others can write to it"));
    }
    let file = File::open(pinned(&found)).map_err(refuse)?;
    let mut hash = Sha256::new();
    io::copy(&mut (&file).take(PROGRAM_LIMIT_BYTES), &mut hash).map_err(refuse)?;
    let sum = format!("{:x}", hash.finalize());
    if sum != NONO_BINARY_SHA256 {
        return Err(refuse(format!("its checksum is {sum}")));
    }
    let (dev, ino, links, size) = (m.dev(), m.ino(), m.nlink(), m.len());
    Ok(CheckedFile::from_verified(
        file.into(),
        path.into(),
        dev,
        ino,
        links,
        size,
    ))
}

/// Where nono is in a yard. The Ubuntu rule names the installed place, which every yard sees
/// below `/usr`. Any other file is mounted at the second place.
pub fn place_in_yard(nono: &CheckedFile) -> &'static str {
    let installed = nono.path() == Path::new(PROGRAM[0]);
    PROGRAM[usize::from(!installed)]
}

// ---------------------------------------------------------------------------
// The profile and the start
// ---------------------------------------------------------------------------

/// The profile. It names every protection, also where nono has the same default.
fn profile(rules: &EffectiveRules, allow_vars: &[String], offline: bool) -> SandyardResult<Value> {
    let mut names = Vec::new();
    for server in &rules.rules.allowed_servers {
        // nono gives names with a star or a leading dot a wider meaning.
        names.push(validate_server_target(&server.to_string())?.host);
    }
    names.sort();
    names.dedup();
    let network = match names.is_empty() {
        _ if offline => json!({ "block": true }),
        // Behind another proxy, nono takes an empty list as "every name".
        true => json!({ "allow_domain": [], "deny_domain": ["*"] }),
        false => json!({ "allow_domain": names }),
    };
    let mut read = vec!["/usr", FOR_THE_COMMAND];
    for dir in &rules.rules.tool_dirs {
        read.push(
            dir.to_str()
                .ok_or_else(|| refuse("a tool folder has no plain name"))
                .map_err(at(dir))?,
        );
    }
    Ok(json!({
        "meta": { "name": "sandyard", "version": "1" },
        "filesystem": {
            "allow": ["/home/yard", "/work", "/tmp", "/dev/shm"],
            "read": read,
            "deny": [NONO_HOME, NONO_STATE],
        },
        "environment": { "allow_vars": allow_vars },
        "network": network,
        "linux": {
            "af_unix_mediation": "pathname",
            "isolate": { "network": true, "ipc": true, "uts": true, "mounts": false, "loopback": true },
        },
    }))
}

/// Writes the profile as a new file that only the owner can read. An existing name is refused,
/// also when it is a link.
pub fn write_profile(
    path: &Path,
    rules: &EffectiveRules,
    allow_vars: &[String],
    offline: bool,
) -> SandyardResult<()> {
    let text = profile(rules, allow_vars, offline)?.to_string();
    let dir = anchor(&trusted(path.parent().unwrap_or(path))?)?;
    let name = path.file_name().unwrap_or_default();
    new_file(&pinned(&dir).join(name))
        .and_then(|mut file| file.write_all(text.as_bytes()))
        .map_err(refuse)
        .map_err(at(path))
}

fn new_file(path: &Path) -> io::Result<File> {
    let mut new = File::options();
    let file = new.write(true).create_new(true).mode(0o600).open(path)?;
    // The umask can take rights away.
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

/// The words after the program. Whatever `command` holds stands behind `--`, where nono reads
/// no options.
pub fn build_nono_args(profile: &Path, offline: bool, command: &[OsString]) -> Vec<OsString> {
    let [proxy @ .., end] = TO_THE_FILTER;
    let mut args: Vec<OsString> = BEFORE_PROFILE.map(Into::into).into();
    args.push(profile.into());
    args.extend(AFTER_PROFILE.map(Into::into));
    if !offline {
        args.extend(proxy.map(Into::into));
    }
    args.push(end.into());
    args.extend_from_slice(command);
    args
}

/// The variables of nono itself in a yard. The starter sets `HOME` and `TMPDIR` again for the
/// command.
pub fn nono_environment() -> [(&'static str, &'static str); 3] {
    own_places(NONO_HOME, NONO_STATE, "/tmp")
}

fn own_places<T>(home: T, state: T, tmp: T) -> [(&'static str, T); 3] {
    [("HOME", home), ("XDG_STATE_HOME", state), ("TMPDIR", tmp)]
}

/// Runs nono outside a yard for a short time, without input or any other variable. Its own
/// files go into `dir`, which belongs to this run alone.
fn run(nono: &CheckedFile, dir: &Path, args: &[OsString]) -> SandyardResult<Output> {
    let places = ["home", "state", "tmp"].map(|name| dir.join(name));
    for place in &places {
        ensure_private_dir(place)?;
    }
    let [home, state, tmp] = places;
    // `timeout` is another process, so the path to the open file needs our number.
    let program = format!("/proc/{}/fd/{}", std::process::id(), nono.raw_fd());
    Command::new("/usr/bin/timeout")
        .args(["--kill-after=1", SECONDS, &program])
        .args(args)
        .env_clear()
        .envs(own_places(home, state, tmp))
        .current_dir("/")
        // `output` passes no input on.
        .output()
        .map_err(refuse)
}

// ---------------------------------------------------------------------------
// The record
// ---------------------------------------------------------------------------

/// nono's record of one run, read from outside the yard.
///
/// It also holds the arguments of the command, and the path and query of plain requests. Only
/// the name, the port, the time and the decision of a connection leave this type. The name is
/// text from the agent, so it can be anything.
///
/// Call [`drain`](Self::drain) at least every 100 milliseconds while the yard runs, then
/// [`finish`](Self::finish) when nono has ended, and [`verify`](Self::verify) at the end.
#[derive(Debug)]
pub struct NonoRecord {
    state: File,
    open: Option<(OsString, File)>,
    read: u64,
    rest: Vec<u8>,
    events: Vec<LogEvent>,
}

impl NonoRecord {
    /// `state` is the open folder [`NONO_STATE`] of the yard. It stays readable after the end.
    pub fn new(state: OwnedFd) -> Self {
        Self {
            state: state.into(),
            open: None,
            read: 0,
            rest: Vec::new(),
            events: Vec::new(),
        }
    }

    /// The connections since the last call. It does not wait. Every error must end the yard, and
    /// [`left_over`](Self::left_over) then has the connections before it.
    pub fn drain(&mut self) -> SandyardResult<Vec<LogEvent>> {
        // The search goes on after the first record, because a second one is an error.
        let found = self.find()?;
        if self.open.is_none() {
            self.open = found;
        }
        let Some((_, file)) = &self.open else {
            return Ok(Vec::new());
        };
        if file.metadata().map_err(broken)?.len() < self.read {
            return Err(broken("it became shorter"));
        }
        let left = NONO_RECORD_LIMIT_BYTES - self.read;
        let new = file.take(left).read_to_end(&mut self.rest);
        self.read += new.map_err(broken)? as u64;
        let end = self.rest.iter().rposition(|&b| b == b'\n');
        let rest = self.rest.split_off(end.map_or(0, |end| end + 1));
        let lines = std::mem::replace(&mut self.rest, rest);
        for line in lines.split_inclusive(|&b| b == b'\n') {
            self.events.extend(event(line)?);
        }
        if self.read == NONO_RECORD_LIMIT_BYTES {
            let reason = "nono's record is full, so later blocked names may be missing.";
            return Err(Refusal::new(RefusalKind::LogLimitExceeded, reason));
        }
        Ok(self.left_over())
    }

    /// The last connections. Call it once, after nono has ended.
    pub fn finish(&mut self) -> SandyardResult<Vec<LogEvent>> {
        let events = self.drain()?;
        if !self.rest.is_empty() {
            self.events = events;
            return Err(broken("its last line has no end"));
        }
        Ok(events)
    }

    /// The connections that were read before [`drain`](Self::drain) or [`finish`](Self::finish)
    /// failed. They belong into the log too: a killed yard leaves a half line.
    pub fn left_over(&mut self) -> Vec<LogEvent> {
        std::mem::take(&mut self.events)
    }

    /// Lets nono check the chain of its record. nono needs a folder with a path, so it gets a
    /// copy in `run_dir`, the private folder of this run in memory. The copy is deleted at once.
    pub fn verify(&self, nono: &CheckedFile, run_dir: &Path) -> NonoAuditStatus {
        let dir = run_dir.join("nono-record");
        let code = self.verify_copy(nono, &dir);
        let deleted = remove_dir_no_follow(&dir);
        let detail = match code.and_then(|code| deleted.map(|()| code)) {
            Ok(Some(0)) => return NonoAuditStatus::Intact,
            Ok(Some(1)) => {
                let detail = "nono says that its record was changed.".to_owned();
                return NonoAuditStatus::Tampered { detail };
            }
            Ok(_) => "nono did not finish the check.".to_owned(),
            Err(e) => e.message,
        };
        NonoAuditStatus::Unavailable { detail }
    }

    fn verify_copy(&self, nono: &CheckedFile, dir: &Path) -> SandyardResult<Option<i32>> {
        let (session, _) = self.open.as_ref().ok_or_else(|| broken("there is none"))?;
        let copy = dir.join("state").join(AUDIT);
        ensure_private_dir(&copy.join(session))?;
        let mut left = NONO_RECORD_LIMIT_BYTES;
        for name in ["ledger.ndjson", "session.json", RECORD] {
            let name = match name {
                "ledger.ndjson" => PathBuf::from(name),
                _ => Path::new(session).join(name),
            };
            // nono writes the first two at its end, so a killed yard has none.
            let from = self.file(&name).map_err(broken)?;
            let mut text = Vec::new();
            left -= from.take(left).read_to_end(&mut text).map_err(broken)? as u64;
            if left == 0 {
                return Err(broken("it is too large to be checked"));
            }
            // For nono, a file that a killed yard left empty or cut is the same as a changed one.
            let mut values = serde_json::Deserializer::from_slice(&text).into_iter::<IgnoredAny>();
            if text.is_empty() || values.any(|value| value.is_err_and(|e| e.is_eof())) {
                return Err(broken("nono did not finish it"));
            }
            let mut to = new_file(&copy.join(&name)).map_err(broken)?;
            to.write_all(&text).map_err(broken)?;
        }
        let mut args = ["audit", "verify", "--silent", "--"]
            .map(OsString::from)
            .to_vec();
        args.push(session.clone());
        Ok(run(nono, dir, &args)?.status.code())
    }

    /// nono makes one folder with a name of its own for each run.
    fn find(&self) -> SandyardResult<Option<(OsString, File)>> {
        let names = child(&self.state, Path::new(AUDIT)).and_then(|dir| fs::read_dir(pinned(&dir)));
        let mut found = None;
        for entry in match names {
            Err(e) if not_there(&e) => return Ok(None),
            names => names.map_err(broken)?,
        } {
            let session = entry.map_err(broken)?.file_name();
            match self.file(&Path::new(&session).join(RECORD)) {
                Err(e) if not_there(&e) => (),
                Ok(_) if found.is_some() => return Err(broken("there are two")),
                file => found = Some((session, file.map_err(broken)?)),
            }
        }
        Ok(found)
    }

    /// Opens a file of the record, never through a link.
    fn file(&self, name: &Path) -> io::Result<File> {
        let file = child(&self.state, &Path::new(AUDIT).join(name))?;
        if !file.metadata()?.is_file() {
            return Err(ErrorKind::InvalidData.into());
        }
        File::open(pinned(&file))
    }
}

/// For `https://TOKEN@name/`, some clients ask for `TOKEN@name`, and nono records all of it. What
/// stands before the name can be a secret, so nothing but the name may leave this module. No name
/// of a server has one of these signs.
fn without_sign_in(target: &str) -> &str {
    let ends = ["@", "%40"].map(|sign| target.rfind(sign).map(|at| at + sign.len()));
    &target[ends.into_iter().flatten().max().unwrap_or(0)..]
}

/// One line of the record. Lines without a port are no connections that the owner could allow:
/// refused local sockets, their summary, and a plain request that the filter has logged already.
fn event(line: &[u8]) -> SandyardResult<Option<LogEvent>> {
    let line: Value = serde_json::from_slice(line).map_err(|_| broken("a line is damaged"))?;
    let kind = line["event"]["type"].as_str();
    let event = &line["event"]["event"];
    if kind.ok_or_else(|| broken("a line is damaged"))? != "network" || event["port"].is_null() {
        return Ok(None);
    }
    let read = || {
        Some(LogEvent::Connection {
            time: Timestamp::from_unix_ms(event["timestamp_unix_ms"].as_u64()?),
            source: EventSource::Nono,
            host: without_sign_in(event["target"].as_str()?).to_owned(),
            port: event["port"].as_u64()?.try_into().ok()?,
            decision: match event["decision"].as_str()? {
                "allow" => ConnectionDecision::Allowed,
                "deny" => ConnectionDecision::Blocked,
                _ => return None,
            },
            rule: "nono".to_owned(),
            address: None,
            bytes_sent: 0,
            bytes_received: 0,
            count: 1,
        })
    };
    read()
        .map(Some)
        .ok_or_else(|| broken("a connection is incomplete"))
}

// ---------------------------------------------------------------------------
// The probe
// ---------------------------------------------------------------------------

pub use crate::nono_words::PROBE_COMMAND;

/// Passes only when [`PROBE_COMMAND`] ran, showed the name, and was refused the folder.
pub fn judge_probe(output: &Output) -> SandyardResult<()> {
    let shown = String::from_utf8_lossy(&output.stdout);
    let errors = String::from_utf8_lossy(&output.stderr);
    let refusal = "ls: cannot open directory '/': Permission denied";
    let refused = errors.lines().count() == 1 && errors.trim().ends_with(refusal);
    if output.status.code() != Some(2) || shown.trim() != PROBE_COMMAND[1] || !refused {
        let said: String = errors.escape_debug().take(400).collect();
        return Err(Refusal::new(
            RefusalKind::NonoVerificationFailed,
            format!("nono did not protect a test folder. It said: {said}"),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

fn not_there(e: &io::Error) -> bool {
    [ErrorKind::NotFound, ErrorKind::NotADirectory].contains(&e.kind())
}

fn wrong(reason: impl Into<String>) -> Refusal {
    Refusal::new(RefusalKind::NonoVerificationFailed, reason).with_hint(format!(
        "Install the program from nono-v{NONO_REQUIRED_VERSION}-x86_64-unknown-linux-gnu.tar.gz, \
         a release of nolabs-ai/nono on GitHub. Its checksum is {NONO_BINARY_SHA256}."
    ))
}

fn broken(reason: impl std::fmt::Display) -> Refusal {
    let reason = format!("nono's record cannot be read: {reason}.");
    Refusal::new(RefusalKind::NonoVerificationFailed, reason)
        .with_hint("The list of blocked names may be incomplete.")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The open file of a program whose path now belongs to another one, which does nothing.
    fn exchanged(program: &str, path: &str) -> CheckedFile {
        let file = File::open(program).unwrap().into();
        CheckedFile::from_verified(file, path.into(), 0, 0, 1, 0)
    }

    #[test]
    fn a_program_that_hangs_is_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let sleep = exchanged("/usr/bin/sleep", "/usr/bin/true");
        let output = run(&sleep, dir.path(), &["30".into()]).unwrap();
        assert_eq!(output.status.code(), Some(124));
    }

    /// The probe and the check of the record both start nono like this.
    #[test]
    fn the_open_file_starts_without_input_or_other_variables() {
        // This test starts itself again, with an input and a variable that could be passed on.
        const INNER: &str = "SANDYARD_TEST_INNER";
        if std::env::var_os(INNER).is_none() {
            let (input, mut more) = io::pipe().unwrap();
            more.write_all(b"planted").unwrap();
            drop(more);
            let name = "nono::tests::the_open_file_starts_without_input_or_other_variables";
            let again = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", name])
                .env(INNER, "1")
                .stdin(input)
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&again.stdout);
            assert!(
                said.contains("1 passed") && again.status.success(),
                "{said}"
            );
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let env = exchanged("/usr/bin/env", "/usr/bin/true");
        let says = |word: &str| {
            let output = run(&env, dir.path(), &[word.into()]).unwrap();
            String::from_utf8_lossy(&output.stdout).into_owned()
        };
        let place = |name| dir.path().join(name).display().to_string();
        let [home, state, tmp] = ["home", "state", "tmp"].map(place);
        let expected = format!("HOME={home}\0TMPDIR={tmp}\0XDG_STATE_HOME={state}\0");
        let values = says("--null");
        // Only the names may appear when this fails: the values could be real secrets.
        let names = values.split_terminator('\0');
        let names: Vec<_> = names.map(|v| v.split('=').next().unwrap()).collect();
        assert!(
            values == expected,
            "another value, or another name: {names:?}"
        );
        assert_eq!(says("/usr/bin/cat"), "");
    }

    #[test]
    fn the_installed_program_keeps_its_place_in_a_yard() {
        let installed = exchanged("/usr/bin/true", PROGRAM[0]);
        assert_eq!(place_in_yard(&installed), PROGRAM[0]);
    }
}
