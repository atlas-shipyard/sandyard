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
use crate::routes::is_route_name;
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
/// A profile is a few KiB. The check reads no more than this of it again.
const PROFILE_LIMIT_BYTES: u64 = 1024 * 1024;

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
pub(crate) fn first_existing(places: &[PathBuf]) -> Option<&PathBuf> {
    places
        .iter()
        .find(|path| !matches!(path.symlink_metadata(), Err(e) if not_there(&e)))
}

/// The first place that has a file counts, right or wrong.
pub fn locate_verified_nono(places: &[PathBuf]) -> SandyardResult<CheckedFile> {
    if let Some(path) = first_existing(places) {
        return verify_nono_binary(path);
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
    verify_pinned_binary(path, NONO_BINARY_SHA256, PROGRAM_LIMIT_BYTES).map_err(|e| {
        let reason = e.message;
        wrong(format!(
            "{path:?} is not nono {NONO_REQUIRED_VERSION}: {reason}."
        ))
    })
}

/// Opens `path` without following symlinks, checks ownership/permissions and size, hashes it,
/// verifies `expected_sha256`, and returns the open `CheckedFile` descriptor.
pub(crate) fn verify_pinned_binary(
    path: &Path,
    expected_sha256: &str,
    limit_bytes: u64,
) -> SandyardResult<CheckedFile> {
    let dir = anchor(&trusted(path.parent().unwrap_or(path))?)?;
    // A link is refused here. Nothing is read before the kind of the file is known.
    let found = child(&dir, Path::new(path.file_name().unwrap_or_default()))
        .map_err(|e| refuse(format!("it is a link or cannot be opened ({e})")))?;
    let m = found.metadata().map_err(refuse)?;
    if !m.is_file() || m.len() > limit_bytes {
        return Err(refuse("it is no ordinary file, or too large"));
    }
    if !only_ours(&m, None) {
        return Err(refuse("others can write to it"));
    }
    let file = File::open(pinned(&found)).map_err(refuse)?;
    let mut hash = Sha256::new();
    let mut reader = (&file).take(limit_bytes);
    // Larger chunks avoid thousands of read syscalls on 76 MiB binaries.
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = reader.read(&mut buf).map_err(refuse)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    let sum = format!("{:x}", hash.finalize());
    if sum != expected_sha256 {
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

/// Who checks the names of servers in a yard. Only a yard started with `--live` gets
/// [`NameCheck::FilterAlone`]; every other way to write a profile names one of the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameCheck {
    /// No network at all.
    Offline,
    /// nono checks the same list as the filter, so every name passes two checks. Every yard that
    /// was not started with `--live`.
    Listed,
    /// nono's list is open and Sandyard's filter alone decides, so that `allow` works while the
    /// yard runs. Only a yard started with `--live`.
    FilterAlone,
}

impl NameCheck {
    /// The kind of a yard that is not offline.
    pub fn of_run(live: bool) -> Self {
        if live {
            Self::FilterAlone
        } else {
            Self::Listed
        }
    }
}

/// The profile. It names every protection, also where nono has the same default.
///
/// `shown` are the places of the folders of `--read-only` in the yard, which are read and nothing
/// else.
///
/// `routes` are the route names of the run (below `sandyard.internal`). nono sends plain HTTP to
/// a listed name on as `CONNECT name:80`, so a route needs its name on nono's list in a yard
/// without `--live`. Routes are fixed at the start, so this needs no live change.
fn profile(
    rules: &EffectiveRules,
    allow_vars: &[String],
    check: NameCheck,
    routes: &[String],
    shown: &[PathBuf],
) -> SandyardResult<Value> {
    let mut names = Vec::new();
    for server in &rules.rules.allowed_servers {
        // nono gives names with a star or a leading dot a wider meaning.
        names.push(validate_server_target(&server.to_string())?.host);
    }
    for route in routes {
        let name = validate_server_target(route)?.host;
        if !is_route_name(&name) || name != *route {
            return Err(refuse("a route of the run has no route name"));
        }
        names.push(name);
    }
    names.sort();
    names.dedup();
    let network = match check {
        NameCheck::Offline => json!({ "block": true }),
        // Behind another proxy, nono takes an empty list as "every name". That is wanted only
        // here, where the filter checks every name alone.
        NameCheck::FilterAlone => json!({ "allow_domain": [] }),
        NameCheck::Listed if names.is_empty() => {
            json!({ "allow_domain": [], "deny_domain": ["*"] })
        }
        NameCheck::Listed => json!({ "allow_domain": names }),
    };
    let mut read = vec!["/usr", FOR_THE_COMMAND, crate::conda::INSIDE_PIXI_DIR];
    for dir in rules.rules.tool_dirs.iter().chain(shown) {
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

/// Writes the profile of an ordinary yard (`offline` false) or of an offline one, as a new file
/// that only the owner can read. An existing name is refused, also when it is a link. nono checks
/// every name here: it never gets an open list from this function.
pub fn write_profile(
    path: &Path,
    rules: &EffectiveRules,
    allow_vars: &[String],
    offline: bool,
) -> SandyardResult<()> {
    let check = if offline {
        NameCheck::Offline
    } else {
        NameCheck::Listed
    };
    write_profile_for(path, rules, allow_vars, check)
}

/// The same for each kind of yard. The file is read again afterwards, and its network part must
/// be the one of `check`: an open list in any yard but one with [`NameCheck::FilterAlone`] is an
/// error, whatever wrote it.
pub fn write_profile_for(
    path: &Path,
    rules: &EffectiveRules,
    allow_vars: &[String],
    check: NameCheck,
) -> SandyardResult<()> {
    write_profile_with_routes(path, rules, allow_vars, check, &[], &[])
}

/// [`write_profile_for`] for a run with routes, whose names go onto nono's list as well, and with
/// folders of `--read-only`, whose places in the yard go onto its list of what can be read.
pub fn write_profile_with_routes(
    path: &Path,
    rules: &EffectiveRules,
    allow_vars: &[String],
    check: NameCheck,
    routes: &[String],
    shown: &[PathBuf],
) -> SandyardResult<()> {
    let text = profile(rules, allow_vars, check, routes, shown)?.to_string();
    let dir = anchor(&trusted(path.parent().unwrap_or(path))?)?;
    let name = path.file_name().unwrap_or_default();
    new_file(&pinned(&dir).join(name))
        .and_then(|mut file| file.write_all(text.as_bytes()))
        .map_err(refuse)
        .map_err(at(path))?;
    let mut written = Vec::new();
    // A link is refused here as well.
    child(&dir, Path::new(name))
        .and_then(|found| File::open(pinned(&found)))
        .and_then(|file| file.take(PROFILE_LIMIT_BYTES).read_to_end(&mut written))
        .map_err(refuse)
        .map_err(at(path))?;
    check_written_profile(&written, check).map_err(at(path))
}

/// Whether the network part of a written profile is the one of `check`. nono passes every name
/// through when `allow_domain` is empty or missing and nothing is denied, so this accepts an
/// open list only for [`NameCheck::FilterAlone`], and nothing else there.
pub fn check_written_profile(written: &[u8], check: NameCheck) -> SandyardResult<()> {
    let wrong = |what: &str| {
        Err(Refusal::new(
            RefusalKind::InternalError,
            format!("The profile for nono that was written {what}. The yard does not start."),
        ))
    };
    let Ok(profile) = serde_json::from_slice::<Value>(written) else {
        return wrong("cannot be read again");
    };
    let Some(network) = profile.get("network").and_then(Value::as_object) else {
        return wrong("has no network part");
    };
    let domains = |key: &str| network.get(key).and_then(Value::as_array);
    // Each name in the plain form that the rules give, so that nono reads no star, no leading
    // dot and no empty name with a wider meaning.
    let plain = |name: &str| validate_server_target(name).is_ok_and(|server| server.host == name);
    let names = |list: &Vec<Value>| list.iter().all(|name| name.as_str().is_some_and(plain));
    let fits = match check {
        NameCheck::Offline => {
            network.len() == 1 && network.get("block") == Some(&Value::Bool(true))
        }
        NameCheck::FilterAlone => {
            network.len() == 1 && domains("allow_domain").is_some_and(Vec::is_empty)
        }
        NameCheck::Listed => match (domains("allow_domain"), domains("deny_domain")) {
            (Some(allow), None) => network.len() == 1 && !allow.is_empty() && names(allow),
            (Some(allow), Some(deny)) => {
                network.len() == 2 && allow.is_empty() && deny == &[Value::from("*")]
            }
            _ => false,
        },
    };
    match (fits, check) {
        (true, _) => Ok(()),
        (false, NameCheck::Listed) => wrong("would let nono pass names that are not on the list"),
        (false, NameCheck::FilterAlone) => wrong("is not the one of a `--live` yard"),
        (false, NameCheck::Offline) => wrong("would let an offline yard reach the network"),
    }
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
    use std::os::unix::process::CommandExt;
    let fd = nono.raw_fd();
    let program = format!("/proc/self/fd/{fd}");
    let mut command = Command::new("/usr/bin/timeout");
    // SAFETY: only async-signal-safe fcntl runs after fork. The checked file
    // stays open through spawn and only the child's descriptor flags change.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command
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

/// The rule for a deny whose `denial_category` is `authentication_failed`. nono writes that
/// down when the first request comes without the sign-in of its proxy; the program asks again
/// with it, so no server has been refused yet.
pub(crate) const NO_SIGN_IN_RULE: &str = "no-sign-in";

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
        let decision = match event["decision"].as_str()? {
            "allow" => ConnectionDecision::Allowed,
            "deny" => ConnectionDecision::Blocked,
            _ => return None,
        };
        let rule = if decision == ConnectionDecision::Blocked
            && event["denial_category"].as_str() == Some("authentication_failed")
        {
            NO_SIGN_IN_RULE
        } else {
            "nono"
        };
        Some(LogEvent::Connection {
            time: Timestamp::from_unix_ms(event["timestamp_unix_ms"].as_u64()?),
            source: EventSource::Nono,
            host: without_sign_in(event["target"].as_str()?).to_owned(),
            port: event["port"].as_u64()?.try_into().ok()?,
            decision,
            rule: rule.to_owned(),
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
    fn a_read_only_folder_is_read_and_nothing_more() {
        let shown = [PathBuf::from("/var/ro/lib")];
        let whole = profile(&listing(&[]), &[], NameCheck::Listed, &[], &shown).unwrap();
        let files = &whole["filesystem"];
        assert_eq!(
            files["read"],
            json!([
                "/usr",
                FOR_THE_COMMAND,
                crate::conda::INSIDE_PIXI_DIR,
                "/var/ro/lib"
            ])
        );
        let written = files["allow"].as_array().unwrap();
        assert!(
            written
                .iter()
                .all(|path| !path.as_str().unwrap().starts_with("/var"))
        );
    }

    #[test]
    fn a_program_that_hangs_is_stopped() {
        crate::secrets::make_process_non_dumpable().unwrap();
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

    fn listing(servers: &[&str]) -> EffectiveRules {
        let mut rules = EffectiveRules {
            rules: Default::default(),
            preset: None,
            checksum_sha256: String::new(),
        };
        for server in servers {
            let server = validate_server_target(server).unwrap();
            rules.rules.allowed_servers.push(server);
        }
        rules
    }

    /// The network part of the profile that is really on the disk.
    fn written(dir: &Path, name: &str, servers: &[&str], check: NameCheck) -> Value {
        let path = dir.join(name);
        write_profile_for(&path, &listing(servers), &[], check).unwrap();
        let profile: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        profile["network"].clone()
    }

    /// The trap of `--live`: behind another proxy, nono takes an empty list as "every name". Only
    /// the kind of a `--live` yard may have it.
    #[test]
    fn only_a_live_yard_gets_an_open_list() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let dir = dir.path();
        let names = ["b.test", "a.test:8443", "a.test"];
        let listed = json!({ "allow_domain": ["a.test", "b.test"] });
        let nobody = json!({ "allow_domain": [], "deny_domain": ["*"] });
        let open = json!({ "allow_domain": [] });
        let offline = json!({ "block": true });
        assert_eq!(written(dir, "1", &names, NameCheck::Listed), listed);
        assert_eq!(written(dir, "2", &[], NameCheck::Listed), nobody);
        assert_eq!(written(dir, "3", &names, NameCheck::FilterAlone), open);
        assert_eq!(written(dir, "4", &[], NameCheck::FilterAlone), open);
        assert_eq!(written(dir, "5", &names, NameCheck::Offline), offline);
        // The function of every other caller never names the open kind.
        for (name, offline) in [("6", false), ("7", true)] {
            let path = dir.join(name);
            write_profile(&path, &listing(&[]), &[], offline).unwrap();
            let text = fs::read(&path).unwrap();
            let kind = if offline {
                NameCheck::Offline
            } else {
                NameCheck::Listed
            };
            check_written_profile(&text, kind).unwrap();
            assert!(check_written_profile(&text, NameCheck::FilterAlone).is_err());
        }
        assert_eq!(NameCheck::of_run(true), NameCheck::FilterAlone);
        assert_eq!(NameCheck::of_run(false), NameCheck::Listed);
    }

    /// The routes of a run are on nono's list beside its servers, so that nono sends plain HTTP
    /// to them on to the filter. A live yard keeps its open list, and an offline one its block.
    #[test]
    fn the_routes_of_a_run_are_on_the_list_of_nono() {
        let rules = listing(&["shop.example"]);
        let routes = [
            "git.sandyard.internal".to_owned(),
            "pulls.sandyard.internal".to_owned(),
        ];
        let network = |check| profile(&rules, &[], check, &routes, &[]).unwrap()["network"].clone();
        let listed = json!({
            "allow_domain": ["git.sandyard.internal", "pulls.sandyard.internal", "shop.example"]
        });
        assert_eq!(network(NameCheck::Listed), listed);
        assert_eq!(
            network(NameCheck::FilterAlone),
            json!({ "allow_domain": [] })
        );
        assert_eq!(network(NameCheck::Offline), json!({ "block": true }));
        // Routes alone are a list too, and never the open one.
        let only = profile(&listing(&[]), &[], NameCheck::Listed, &routes, &[]).unwrap();
        let text = only.to_string().into_bytes();
        check_written_profile(&text, NameCheck::Listed).unwrap();
        // Only route names, written as the plan writes them.
        for wrong in [
            "shop.example",
            "GIT.sandyard.internal",
            "*.sandyard.internal",
            "",
        ] {
            let routes = [wrong.to_owned()];
            assert!(
                profile(&rules, &[], NameCheck::Listed, &routes, &[]).is_err(),
                "{wrong}"
            );
        }
    }

    /// F5 and F12: a `--live` yard loses only nono's check on names. Its walls around files, the
    /// variables, the local sockets and the isolation are those of every other yard.
    #[test]
    fn a_live_profile_differs_only_in_its_names() {
        let mut rules = listing(&["a.test"]);
        rules.rules.tool_dirs = vec!["/opt/tools".into()];
        let vars = ["PATH".to_owned(), "HOME".to_owned()];
        let of = |check| {
            let mut whole = profile(&rules, &vars, check, &[], &[]).unwrap();
            let network = whole.as_object_mut().unwrap().remove("network").unwrap();
            (whole, network)
        };
        let (listed, listed_names) = of(NameCheck::Listed);
        let (live, live_names) = of(NameCheck::FilterAlone);
        assert_eq!(listed, live);
        assert_ne!(listed_names, live_names);
        assert_eq!(live["linux"]["af_unix_mediation"], "pathname");
        assert_eq!(live["filesystem"]["deny"], json!([NONO_HOME, NONO_STATE]));
    }

    /// The check after writing refuses every network part that does not fit the kind, so that a
    /// mistake in [`profile`] cannot open nono's list in an ordinary yard.
    #[test]
    fn a_written_profile_must_fit_its_kind() {
        let with = |network: Value| json!({ "network": network }).to_string().into_bytes();
        let open = with(json!({ "allow_domain": [] }));
        let missing = with(json!({}));
        let only_deny = with(json!({ "deny_domain": ["*"] }));
        let narrow_deny = with(json!({ "allow_domain": [], "deny_domain": ["x.test"] }));
        let wider = with(json!({ "allow_domain": ["a.test"], "deny_domain": ["*"] }));
        let nobody = with(json!({ "allow_domain": [], "deny_domain": ["*"] }));
        let listed = with(json!({ "allow_domain": ["a.test"] }));
        let blocked = with(json!({ "block": true }));
        let both = with(json!({ "block": true, "allow_domain": [] }));
        // Names that nono reads more widely than the rules allow, or that are no names.
        let star = with(json!({ "allow_domain": ["a.test", "*"] }));
        let empty = with(json!({ "allow_domain": [""] }));
        let dot = with(json!({ "allow_domain": [".a.test"] }));
        let suffix = with(json!({ "allow_domain": ["*.a.test"] }));
        let upper = with(json!({ "allow_domain": ["A.test"] }));
        let port = with(json!({ "allow_domain": ["a.test:443"] }));
        let number = with(json!({ "allow_domain": [1] }));
        let fits = |text: &[u8], check| check_written_profile(text, check).is_ok();
        use NameCheck::*;
        for wrong in [
            &open,
            &missing,
            &only_deny,
            &narrow_deny,
            &wider,
            &blocked,
            &both,
            &star,
            &empty,
            &dot,
            &suffix,
            &upper,
            &port,
            &number,
        ] {
            assert!(!fits(wrong, Listed), "{}", String::from_utf8_lossy(wrong));
        }
        assert!(fits(&nobody, Listed) && fits(&listed, Listed));
        assert!(fits(&open, FilterAlone));
        for wrong in [&missing, &nobody, &listed, &blocked, &both] {
            assert!(
                !fits(wrong, FilterAlone),
                "{}",
                String::from_utf8_lossy(wrong)
            );
        }
        assert!(fits(&blocked, Offline));
        for wrong in [&open, &nobody, &listed, &both] {
            assert!(!fits(wrong, Offline), "{}", String::from_utf8_lossy(wrong));
        }
        assert!(!fits(b"not json", Listed));
        let e = check_written_profile(&open, Listed).unwrap_err();
        assert!(e.message.contains("not on the list"), "{e}");
    }

    #[test]
    fn the_installed_program_keeps_its_place_in_a_yard() {
        let installed = exchanged("/usr/bin/true", PROGRAM[0]);
        assert_eq!(place_in_yard(&installed), PROGRAM[0]);
    }
}
