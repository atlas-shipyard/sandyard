//! The last step before the agent: the starter in the yard and the supervisor's link to it.
//!
//! nono closes every open file above 2 before it starts a command. So the link goes over the
//! yard's error output, which is one end of a private connection to the supervisor:
//!
//! 1. The supervisor sends a pipe through the connection. Only the starter takes it.
//! 2. The starter compares its open files and its variables with what it expects, and writes
//!    `checked` into the pipe.
//! 3. The supervisor opens the folder with nono's record, and sends the real input and output.
//! 4. The starter writes `started` and becomes the command, which closes the pipe.
//!
//! When the pipe closes before `started`, the command has not run, whatever the cause.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, PipeReader, Read, Write};
use std::mem::ManuallyDrop;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::nono::{NONO_STATE, nono_environment};
use crate::terminal::{check, receive_files, send_files, wait, watch};
use crate::types::{
    INSIDE_YARD_HOME, PresetSpec, Refusal, RefusalKind, SandyardResult, StarterRoleArgs,
};
use crate::wall::NONO_STATE_BYTES;

const CHECKED: &[u8] = b"checked\n";
const STARTED: &[u8] = b"checked\nstarted\n";
/// How much of the text from the helper, bubblewrap and nono is kept for a refusal.
const REASON: usize = 4096;
/// How long to wait for the rest of that text when the start has failed.
const LAST_WORDS: Duration = Duration::from_secs(2);

/// In the yard's home, so that large temporary files do not use up the memory of the yard.
const YARD_TMP: &str = "/home/yard/.tmp";
/// These two come from nono itself. The command does not get them.
const ONLY_FOR_NONO: [&str; 2] = ["BROWSER", "NONO_CAP_FILE"];
/// nono puts a folder with this beginning in front of `PATH`.
const NONO_PATH_ENTRY: &str = "/tmp/nono-browser-";
/// How nono tells the command about its proxy.
const PROXY_NAMES: [&str; 9] = [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "http_proxy",
    "https_proxy",
    "NO_PROXY",
    "no_proxy",
    "NONO_NO_PROXY",
    "NONO_PROXY_TOKEN",
    "NODE_USE_ENV_PROXY",
];

fn refused(reason: impl Into<String>) -> Refusal {
    Refusal::new(RefusalKind::InternalError, reason)
}

fn failed(what: &str) -> impl Fn(io::Error) -> Refusal {
    move |e| refused(format!("Could not {what}: {e}."))
}

// ---------------------------------------------------------------------------
// Variables
// ---------------------------------------------------------------------------

/// The variables of the command, with fixed values. Nothing comes from the owner's environment.
fn command_env(
    ca_bundle: &str,
    preset: Option<&PresetSpec>,
) -> SandyardResult<Vec<(String, String)>> {
    let base = [
        ("PATH", "/usr/local/bin:/usr/bin:/bin"),
        ("HOME", INSIDE_YARD_HOME),
        ("USER", "yard"),
        ("LOGNAME", "yard"),
        ("SHELL", "/bin/bash"),
        ("TERM", "xterm-256color"),
        ("LANG", "C.UTF-8"),
        ("TMPDIR", YARD_TMP),
        ("SSL_CERT_FILE", ca_bundle),
        ("GIT_SSL_CAINFO", ca_bundle),
        ("CURL_CA_BUNDLE", ca_bundle),
    ];
    let mut env: Vec<(String, String)> = Vec::new();
    let extra = preset.map_or(&[][..], |p| &p.extra_env);
    let base = base.map(|(name, value)| (name.to_owned(), value.to_owned()));
    for (name, value) in base.iter().chain(extra) {
        let taken = env.iter().any(|(other, _)| other == name)
            || PROXY_NAMES.contains(&name.as_str())
            || ONLY_FOR_NONO.contains(&name.as_str());
        if taken {
            return Err(refused(format!("The preset may not set {name}.")));
        }
        env.push((name.clone(), value.clone()));
    }
    Ok(env)
}

/// Returns the exact list of environment variable names allowed inside the yard.
///
/// nono's profile and the starter both need this list.
pub fn expected_env_names(
    preset: Option<&PresetSpec>,
    offline: bool,
) -> SandyardResult<Vec<String>> {
    let env = command_env("", preset)?;
    let proxy = PROXY_NAMES.iter().filter(|_| !offline);
    let names = env.into_iter().map(|(name, _)| name);
    Ok(names.chain(proxy.map(|n| n.to_string())).collect())
}

/// Builds the clean environment passed into the yard (no inherited host secrets).
///
/// nono starts with it, so `HOME`, `TMPDIR` and the folders for its state are nono's own. With
/// the yard's `TMPDIR`, nono would leave a large copy of itself in the agent's home. The starter
/// gives the command its own two values. nono adds the variables of its proxy itself.
pub fn build_clean_env(
    ca_bundle: &Path,
    preset: Option<&PresetSpec>,
    _offline: bool,
) -> SandyardResult<Vec<(String, String)>> {
    let ca_bundle = ca_bundle
        .to_str()
        .ok_or_else(|| refused("The path of the certificates is not plain text."))?;
    let mut env = command_env(ca_bundle, preset)?;
    let own = nono_environment();
    env.retain(|(name, _)| own.iter().all(|(own, _)| name != own));
    env.extend(own.map(|(name, value)| (name.to_owned(), value.to_owned())));
    Ok(env)
}

// ---------------------------------------------------------------------------
// The supervisor's side
// ---------------------------------------------------------------------------

/// How the start of the command ended when nothing was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandStart {
    Running,
    /// The command does not exist or cannot be run. The owner has seen the reason in the
    /// output, and the yard ends by itself with the exit code 127 or 126.
    NotStarted {
        errno: i32,
    },
}

/// The supervisor's link to the starter of one yard.
#[derive(Debug)]
pub struct StartLink {
    channel: UnixStream,
    yard_output: Option<OwnedFd>,
    ready: PipeReader,
    words: Vec<u8>,
    /// What the helper, bubblewrap and nono have written so far.
    text: Vec<u8>,
}

impl StartLink {
    pub fn new() -> SandyardResult<Self> {
        let setup = failed("prepare the start of the yard");
        let (channel, yard_output) = UnixStream::pair().map_err(&setup)?;
        let (ready, ready_in) = io::pipe().map_err(&setup)?;
        send_files(&channel, b"r", &[ready_in.as_fd()]).map_err(&setup)?;
        Ok(Self {
            channel,
            yard_output: Some(yard_output.into()),
            ready,
            words: Vec::new(),
            text: Vec::new(),
        })
    }

    /// The output and the error output of the yard. Its input must be `/dev/null`.
    ///
    /// The supervisor must not keep a copy, or it learns of a failed start only after the
    /// time limit.
    pub fn take_yard_output(&mut self) -> SandyardResult<OwnedFd> {
        self.yard_output
            .take()
            .ok_or_else(|| refused("The yard already has its output."))
    }

    /// Waits until the starter has found nothing wrong.
    pub fn wait_until_checked(&mut self, limit: Duration) -> SandyardResult<()> {
        self.listen(limit, |words| words == CHECKED)
    }

    /// Opens the folder with nono's record. It stays readable after the yard has ended.
    ///
    /// `wall_pid` is the process that the supervisor started and has not waited for: the
    /// helper, which has become bubblewrap. Call this after [`Self::wait_until_checked`], when
    /// the yard is complete, and before [`Self::start_command`].
    pub fn open_record_folder(&self, wall_pid: u32) -> SandyardResult<OwnedFd> {
        let setup = failed("open the folder with nono's record");
        let child = only_child(wall_pid)?;
        let folder = File::options()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(format!("/proc/{child}/root{NONO_STATE}"))
            .map_err(&setup)?;
        // SAFETY: the structure holds only numbers, for which zero is a valid value.
        let mut found: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: the descriptor is open and `found` is live.
        check(unsafe { libc::fstatfs(folder.as_raw_fd(), &raw mut found) }).map_err(&setup)?;
        if !is_record_fs(&found) {
            return Err(refused(
                "The folder with nono's record is not the expected one.",
            ));
        }
        // The number could have been given to another program before the folder was opened.
        if only_child(wall_pid)? != child {
            return Err(refused("The first process of the yard has changed."));
        }
        Ok(folder.into())
    }

    /// Gives the starter the input and the output of the command, and lets it go on.
    ///
    /// From here on, everything that nono writes is read and dropped in a thread, so that nono
    /// never waits. Its text can contain paths and links.
    pub fn start_command(
        mut self,
        (stdin, stdout, stderr): (OwnedFd, OwnedFd, OwnedFd),
        limit: Duration,
    ) -> SandyardResult<CommandStart> {
        // The thread exists before the command, which could use up all processes.
        let (hand_over, rest) = mpsc::channel::<UnixStream>();
        let read_and_drop = move || match rest.recv() {
            Ok(mut channel) => io::copy(&mut channel, &mut io::sink()).map(drop),
            // The start was refused.
            Err(_) => Ok(()),
        };
        thread::Builder::new()
            .spawn(read_and_drop)
            .map_err(failed("make a thread for the output of nono"))?;

        let files = [stdin.as_fd(), stdout.as_fd(), stderr.as_fd()];
        // If the yard has just ended, the reason is found below.
        let _ = send_files(&self.channel, b"f", &files);
        drop((stdin, stdout, stderr));
        self.listen(limit, |_| false)?;
        let errno = self.words.strip_prefix(STARTED).unwrap_or_default();
        let start = if errno.is_empty() {
            CommandStart::Running
        } else {
            let errno = str::from_utf8(errno)
                .ok()
                .and_then(|n| n.trim().parse().ok());
            let errno = errno.ok_or_else(|| refused("The starter sent an unknown word."))?;
            CommandStart::NotStarted { errno }
        };
        // It cannot fail, because the thread waits for exactly this.
        let _ = hand_over.send(self.channel);
        Ok(start)
    }

    /// Reads until `enough`, or until the pipe closes after `started`. Everything else is a
    /// refusal, with the text that has come from the yard.
    fn listen(&mut self, limit: Duration, enough: fn(&[u8]) -> bool) -> SandyardResult<()> {
        let end = Instant::now() + limit;
        let mut buffer = [0; 1024];
        while !enough(&self.words) {
            if !self.wait_for_both(end)? {
                return Err(self.refusal("The command did not start in time."));
            }
            match self.ready.read(&mut buffer) {
                Ok(0) if self.words.starts_with(STARTED) => return Ok(()),
                Ok(0) => {
                    let last_words = Instant::now() + LAST_WORDS;
                    while self.wait_for_text(last_words)? {}
                    return Err(self.refusal("The yard ended before the command started."));
                }
                Ok(n) if self.words.len() + n <= buffer.len() => {
                    self.words.extend(&buffer[..n]);
                }
                _ => return Err(refused("The starter sent too much.")),
            }
        }
        Ok(())
    }

    /// Waits for the pipe and reads the text meanwhile. Returns false when the time is over.
    fn wait_for_both(&mut self, end: Instant) -> SandyardResult<bool> {
        let mut text = true;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let mut files = [
                watch(Some(&self.ready), libc::POLLIN),
                watch(text.then_some(&self.channel), libc::POLLIN),
            ];
            wait(&mut files, Some(left), None)?;
            if files[1].revents != 0 {
                text = self.read_text();
            }
            if files[0].revents != 0 {
                return Ok(true);
            }
            if left.is_zero() {
                return Ok(false);
            }
        }
    }

    /// Returns false at the end of the text or when the time is over.
    fn wait_for_text(&mut self, end: Instant) -> SandyardResult<bool> {
        let left = end.saturating_duration_since(Instant::now());
        let mut files = [watch(Some(&self.channel), libc::POLLIN)];
        wait(&mut files, Some(left), None)?;
        Ok(match files[0].revents {
            0 => !left.is_zero(),
            _ => self.read_text(),
        })
    }

    fn read_text(&mut self) -> bool {
        let mut buffer = [0; REASON];
        let Ok(n @ 1..) = self.channel.read(&mut buffer) else {
            return false;
        };
        let room = REASON - self.text.len();
        self.text.extend(&buffer[..n.min(room)]);
        true
    }

    /// The text is for the owner's eyes only and never goes into the log. [`Refusal`] escapes
    /// it when it is shown.
    fn refusal(&self, what: &str) -> Refusal {
        let text = String::from_utf8_lossy(&self.text);
        let refusal = RefusalKind::MissingProtection;
        Refusal::new(refusal, format!("{what}\n{}", text.trim()).trim_end())
    }
}

/// bubblewrap has exactly one child: the first process of the yard.
fn only_child(pid: u32) -> SandyardResult<u32> {
    let list = fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
        .map_err(failed("find the first process of the yard"))?;
    let mut children = list.split_whitespace().map(str::parse);
    match (children.next(), children.next()) {
        (Some(Ok(child)), None) => Ok(child),
        _ => Err(refused("The yard does not have exactly one first process.")),
    }
}

// ---------------------------------------------------------------------------
// The starter in the yard
// ---------------------------------------------------------------------------

/// Entry point for the hidden `internal-starter` role running inside `nono`.
///
/// On success it never returns, because the process becomes the command. It returns an exit
/// code when the command itself does not exist or cannot be run. A refusal goes to the error
/// output, which at that moment still leads to the supervisor.
pub fn run_starter_role(args: &StarterRoleArgs) -> SandyardResult<i32> {
    let [program, arguments @ ..] = args.command.as_slice() else {
        return Err(refused("There is no command to start."));
    };
    check_files()?;
    let env = checked_env(std::env::vars_os().collect(), &args.expected_env)?;

    let lost = failed("reach the supervisor");
    // SAFETY: 2 is open, or the first use fails. `ManuallyDrop` leaves it open.
    let channel = ManuallyDrop::new(unsafe { UnixStream::from_raw_fd(2) });
    let (_, [ready]) = receive_files(&channel, &mut [0]).map_err(&lost)?;
    let mut ready = File::from(ready);
    ready.write_all(CHECKED).map_err(&lost)?;
    let (_, files) = receive_files::<3>(&channel, &mut [0]).map_err(&lost)?;

    // Also with pipes, because the caller could have a terminal.
    // SAFETY: takes nothing.
    check(unsafe { libc::setsid() }).map_err(failed("leave the old terminal"))?;
    if files.iter().all(io::IsTerminal::is_terminal) {
        // SAFETY: the descriptor is open, and the call takes a plain number.
        check(unsafe { libc::ioctl(files[0].as_raw_fd(), libc::TIOCSCTTY, 0) })
            .map_err(failed("take the new terminal"))?;
    }
    // Everything above 2 closes in the moment in which the command begins: the pipe, which is
    // how the supervisor learns of it, and nono's own connection.
    // SAFETY: takes plain numbers.
    check(unsafe {
        libc::close_range(
            3,
            libc::c_uint::MAX,
            libc::CLOSE_RANGE_CLOEXEC as libc::c_int,
        )
    })
    .map_err(failed("close the other files"))?;
    // From here on a refusal could not reach the supervisor as text any more, so nothing but
    // the command itself may fail.
    for (place, file) in (0..).zip(&files) {
        // SAFETY: both are plain numbers of open files.
        check(unsafe { libc::dup2(file.as_raw_fd(), place) }).map_err(&lost)?;
    }
    ready.write_all(&STARTED[CHECKED.len()..]).map_err(&lost)?;

    let error = Command::new(program)
        .args(arguments)
        .env_clear()
        .envs(env)
        .exec();
    let errno = error.raw_os_error().unwrap_or(libc::EINVAL);
    let _ = writeln!(ready, "{errno}");
    let name = program.to_string_lossy();
    let _ = writeln!(io::stderr(), "sandyard: could not start {name:?}: {error}");
    Ok(if errno == libc::ENOENT { 127 } else { 126 })
}

/// Besides the input and the two outputs, only nono's own connection may be open.
fn check_files() -> SandyardResult<()> {
    let look = failed("look at the open files");
    let mut numbers = Vec::new();
    for entry in fs::read_dir("/proc/self/fd").map_err(&look)? {
        let name = entry.map_err(&look)?.file_name();
        let number: Option<RawFd> = name.to_str().and_then(|n| n.parse().ok());
        numbers.push(number.ok_or_else(|| refused("An open file has no number."))?);
    }
    let mut connections = 0;
    for number in numbers.into_iter().filter(|n| *n > 2) {
        // SAFETY: takes plain numbers.
        if unsafe { libc::fcntl(number, libc::F_GETFD) } < 0 {
            // It was the list itself.
            continue;
        }
        if !nameless_connection(number) || connections > 0 {
            return Err(Refusal::new(
                RefusalKind::MissingProtection,
                "A file that does not belong to the yard was open before the command started.",
            ));
        }
        connections += 1;
    }
    Ok(())
}

/// True for a local connection that was made as a pair, so that it leads to no path.
fn nameless_connection(number: RawFd) -> bool {
    let nameless = |ask: unsafe extern "C" fn(_, _, _) -> libc::c_int| {
        // SAFETY: the structure holds only numbers, for which zero is a valid value.
        let mut name: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        let mut length = size_of_val(&name) as libc::socklen_t;
        // SAFETY: `name` and `length` are live, and `length` is the size of `name`.
        let result = unsafe { ask(number, (&raw mut name).cast(), &raw mut length) };
        result == 0
            && libc::c_int::from(name.sun_family) == libc::AF_UNIX
            && length as usize == size_of::<libc::sa_family_t>()
    };
    nameless(libc::getsockname) && nameless(libc::getpeername)
}

/// Compares the variables with the list and returns the ones of the command.
fn checked_env(
    mut found: Vec<(OsString, OsString)>,
    expected: &[String],
) -> SandyardResult<Vec<(OsString, OsString)>> {
    // Under Ubuntu's rule the system removes `TMPDIR` when nono starts. So it may be missing,
    // and its value is never used.
    found.retain(|(name, _)| name != "TMPDIR" && !ONLY_FOR_NONO.iter().any(|own| name == own));
    let mut names: Vec<_> = found.iter().map(|(name, _)| name.clone()).collect();
    let own_tmp = expected.iter().any(|name| name == "TMPDIR");
    let expected = expected.iter().filter(|name| *name != "TMPDIR");
    let mut expected: Vec<_> = expected.map(OsString::from).collect();
    names.sort();
    expected.sort();
    if names != expected {
        // Only names, because a value can be a secret.
        let differs = |a: &[OsString], b: &[OsString]| {
            let only_in_a = a.iter().filter(|name| !b.contains(name));
            let list: Vec<_> = only_in_a.map(|name| name.to_string_lossy()).collect();
            list.join(", ")
        };
        return Err(Refusal::new(
            RefusalKind::MissingProtection,
            format!(
                "The variables of the yard are not the expected ones. Not expected: [{}]. \
                 Missing: [{}].",
                differs(&names, &expected),
                differs(&expected, &names)
            ),
        ));
    }
    for (name, value) in &mut found {
        if name == "HOME" {
            *value = INSIDE_YARD_HOME.into();
        } else if name == "PATH" {
            let entries = std::env::split_paths(value)
                .filter(|dir| !dir.to_string_lossy().starts_with(NONO_PATH_ENTRY));
            *value = std::env::join_paths(entries)
                .map_err(|_| refused("The variable PATH cannot be read."))?;
        }
    }
    if own_tmp {
        found.push(("TMPDIR".into(), YARD_TMP.into()));
    }
    Ok(found)
}

fn is_record_fs(found: &libc::statfs) -> bool {
    let bytes = found.f_blocks.saturating_mul(found.f_bsize as u64);
    found.f_type == libc::TMPFS_MAGIC && bytes == NONO_STATE_BYTES
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|n| n.to_string()).collect()
    }

    fn env(list: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
        list.iter().map(|(n, v)| (n.into(), v.into())).collect()
    }

    #[test]
    fn the_command_gets_its_own_home_and_path() {
        let found = env(&[
            ("HOME", "/run/nono-home"),
            ("PATH", "/tmp/nono-browser-1:/usr/bin:/bin"),
            ("BROWSER", "x"),
            ("NONO_CAP_FILE", "y"),
        ]);
        let want = env(&[
            ("HOME", "/home/yard"),
            ("PATH", "/usr/bin:/bin"),
            ("TMPDIR", "/home/yard/.tmp"),
        ]);
        // With Ubuntu's rule and without it.
        for more in [vec![], env(&[("TMPDIR", "/tmp")])] {
            let found = [found.clone(), more].concat();
            let got = checked_env(found, &names(&["PATH", "HOME", "TMPDIR"])).unwrap();
            assert_eq!(got, want);
        }
    }

    #[test]
    fn another_missing_or_double_variable_is_refused_by_name_only() {
        let check = |found: &[(&str, &str)]| {
            checked_env(env(found), &names(&["A", "B"]))
                .unwrap_err()
                .message
        };
        let more = check(&[("A", ""), ("B", ""), ("AWS_SECRET", "planted")]);
        assert!(more.contains("Not expected: [AWS_SECRET]"), "{more}");
        assert!(!more.contains("planted"), "{more}");
        assert!(check(&[("A", "")]).contains("Missing: [B]"));
        check(&[("A", ""), ("A", ""), ("B", "")]);
    }

    #[test]
    fn a_preset_cannot_replace_a_variable() {
        let mut preset = PresetSpec {
            kind: crate::types::PresetKind::Claude,
            display_name: String::new(),
            default_servers: Vec::new(),
            command: Vec::new(),
            protected_paths: Vec::new(),
            sign_in_rel_path: Default::default(),
            blocked_hint_instruction: String::new(),
            extra_env: vec![("EXTRA".to_owned(), "1".to_owned())],
        };
        let online = expected_env_names(Some(&preset), false).unwrap();
        let offline = expected_env_names(Some(&preset), true).unwrap();
        assert_eq!((online.len(), offline.len()), (21, 12));
        let env = build_clean_env(Path::new("/ca"), Some(&preset), false).unwrap();
        assert!(env.contains(&("EXTRA".to_owned(), "1".to_owned())));
        for name in ["PATH", "HTTPS_PROXY", "BROWSER"] {
            preset.extra_env = vec![(name.to_owned(), String::new())];
            assert!(expected_env_names(Some(&preset), false).is_err(), "{name}");
        }
    }

    #[test]
    fn a_folder_on_another_file_system_is_refused() {
        // SAFETY: `libc::statfs` holds only plain numeric fields.
        let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
        fs.f_type = libc::TMPFS_MAGIC;
        fs.f_bsize = 4096;
        fs.f_blocks = NONO_STATE_BYTES / 4096;
        assert!(is_record_fs(&fs));

        // Same size, but another filesystem type must still be refused.
        let mut ext4 = fs;
        ext4.f_type = libc::EXT4_SUPER_MAGIC;
        assert!(!is_record_fs(&ext4));

        // Tmpfs with another size must also be refused.
        let mut smaller = fs;
        smaller.f_blocks = NONO_STATE_BYTES / 4096 / 2;
        assert!(!is_record_fs(&smaller));
    }
}
