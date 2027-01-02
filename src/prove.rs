//! `sandyard prove`: tries on this computer, and today, which promises of Sandyard hold.
//!
//! `check` looks whether the walls are there. This command makes harmless attempts at them, with
//! markers of its own, and says what happened. Each attempt runs twice in the same way: outside as
//! the control, where it must work, and in a yard, where it must fail with the expected error.
//!
//! **Nothing of the user is touched.** The yards start through the ordinary `sandyard run`, and not
//! through a way of its own, because that would test something else than the user has. But they get
//! a home, a project, settings, data, a state and a runtime folder of its own. They all lie in one
//! folder with a fixed name. So the next `prove` knows what an earlier one has left behind when it
//! was killed. Of the user's settings it reads only the numbers that all yards share.
//!
//! **Two yards.** The second one starts first and only waits. It is there to be out of reach for the
//! main one, and its command is a stand-in for an agent, because only a yard for an agent locks the
//! settings of one. It has a terminal of this command, which shows what of its output arrives.
//!
//! **Room.** All yards of one `prove` together need [`ROOM`]. Without it nothing starts. The look
//! happens under the lock of all starts, but it reserves nothing: each yard takes its place under
//! the same lock. If another yard was faster, the start is refused and the lines say "not tested".

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::escape::{escape_already_escaped, escape_untrusted};
use crate::folders::{self, ensure_private_dir};
use crate::nono_words::STARTER;
use crate::offline::{WAIT_MAX, WAIT_MESSAGE};
use crate::safe_git::SafeGit;
use crate::service::{manager, manager_in, too_long_for_a_socket};
use crate::terminal::{LateEnd, asked_to_end, end_if_asked};
use crate::types::{
    ProbeStatus, Refusal, RefusalKind, Rules, SandyardPaths, SandyardResult, Timestamp,
};

pub mod attempts;
mod attempts_life;
mod attempts_server;
mod attempts_walls;
mod list;
mod place;
mod show;
mod ten;
mod ten_judge;
mod ten_play;

use attempts::{Answers, PROCESSES, Plan, Said, Second, Seen, Yard};
use attempts_life::Life;
use attempts_walls as walls;
use place::Folder;
pub(crate) use show::{Report, data, say};
pub(crate) use ten::collect_with_ten;

/// Below the home of the user.
const PLACE: &str = ".local/lib/sandyard-prove";
const MIB: u64 = 1024 * 1024;
/// The memory limit of one yard. At most two run at the same time.
const YARD_MIB: u64 = 512;
/// What must be free, both below the shared limit and in the memory of the computer. There it can be more,
/// see [`room_in_memory`].
const ROOM: u64 = 2 * YARD_MIB * MIB;
/// The main yard ends by itself after this time, also when nobody waits for it any more.
const YARD_TIME: &str = "60s";
/// The same for the second yard, which waits for the control and for the main yard.
const SECOND_TIME: (&str, Duration) = ("240s", Duration::from_secs(240));
/// So long the second yard may take until it waits.
const START_TIME: Duration = Duration::from_secs(60);
/// A child that has not ended by then is stopped, and its attempts are invalid. While it waits for the
/// offline commands of other yards it does nothing, so that time comes on top, see [`waits`].
const CHILD_TIME: Duration = Duration::from_secs(90);
/// systemd gives a yard 15 seconds to end, and then 15 more to its cleanup.
const END_TIME: Duration = Duration::from_secs(40);
/// The programs of one attempt print a few short lines.
const MAX_OUTPUT: u64 = 256 * 1024;
const LOOK: Duration = Duration::from_millis(20);
const SYSTEMCTL: &str = "/usr/bin/systemctl";
/// The steps that the user sees go by.
const STEPS: [&str; 10] = [
    "Looking for room and for what an earlier try has left",
    "Making a project and a home of its own",
    "Starting a second yard that the first one must not reach",
    "Leaving work in a small yard and saving it",
    "Trying it outside, where it must work",
    "Trying the same in a yard",
    "Taking more in a small yard than it may have",
    "Opening and stopping the second yard",
    "Ending two small yards, and bringing the work back",
    "Removing everything again",
];

fn failed(what: &str) -> impl Fn(io::Error) -> Refusal {
    move |e| Refusal::new(RefusalKind::SetupFailed, format!("Could not {what}: {e}."))
}

fn step(number: usize) {
    step_of(&STEPS, number);
}

fn step_of(steps: &[&str], number: usize) {
    let (count, what) = (steps.len(), steps[number - 1]);
    // Nobody may read it, and that changes nothing.
    let _ = writeln!(io::stderr(), "{number} of {count}: {what}.");
}

/// Makes all attempts and removes everything that they needed. A refusal means that nothing was
/// tried. After Ctrl-C this does not return: the program ends by that signal once all is removed.
///
/// Only with `server` does a program of it connect to another computer, and only to that one.
pub(crate) fn collect(
    paths: &SandyardPaths,
    version: &str,
    server: Option<&str>,
) -> SandyardResult<Report> {
    let mut server = server.map(attempts_server::named).transpose()?;
    let system = crate::check::check_supported_system(Path::new("/etc/os-release"));
    let system = match system.status {
        ProbeStatus::Pass { detail } => detail,
        ProbeStatus::Fail { reason, hint } => {
            let refusal = Refusal::new(RefusalKind::MissingProtection, reason);
            return Err(refusal.with_hint(hint.as_deref().unwrap_or(crate::check::SYSTEM_HINT)));
        }
    };
    let time = Timestamp::now();
    let digest = digest_of_this_program()?;
    let late = LateEnd::hold();
    let tried = with_place(&STEPS, |place| {
        place.prepare(paths)?;
        let things = Things::new(place)?;
        step(3);
        let work = place.start_work()?;
        let mut second = place.second_yard(&things)?;
        step(4);
        let mut life = Life::default();
        life.1.note("the second yard", &second.answer);
        let work = place.yard_with_work(&things, &mut life, work)?;
        let mut plan = place.plan(&things, second.found.clone())?;
        if let Some(server) = &mut server {
            server.look_up();
        }
        plan.server = server.clone();
        plan.saved = work.as_ref().and_then(|work| work.saved.clone());
        step(5);
        let mut outside = place.outside(&things, &plan)?;
        if let Ok(said) = &mut outside {
            said.push(second.control.clone());
        }
        place.take_all_outside(&things, &mut life)?;
        step(6);
        let (yard, name, own_sockets) = place.yard(&things, &plan)?;
        life.1.note("the main yard", &yard);
        place.after_the_main_yard(&mut life, &yard, name.as_deref());
        step(7);
        place.yard_with_limits(&things, &mut life, &mut second)?;
        step(8);
        place.end_the_second(&things, &mut life, &mut second)?;
        second.let_go(&things);
        if let Some(server) = &server {
            place.yard_with_server(&things, &mut life, server)?;
        }
        step(9);
        place.last_yards(&things, &mut life, work.as_ref())?;
        let answers = Answers {
            outside,
            yard,
            second: second.answer.clone(),
            own_sockets,
            life: life.0,
        };
        Ok((answers, life.1))
    });
    drop(late);
    end_if_asked();
    let (answers, refused) = tried?;
    let results = |attempt: &attempts::Attempt| attempts::judge(attempt, &answers);
    let mut report = Report::new(
        version,
        system,
        time,
        digest,
        server.as_ref().map(|server| server.name.clone()),
        &list::all(),
        &attempts::all_with(server.is_some()),
        results,
    );
    report.refused = refused;
    Ok(report)
}

/// The report of a try without any attempt.
fn untried(version: &str) -> SandyardResult<Report> {
    let (system, time) = ("a test".into(), Timestamp::now());
    let digest = digest_of_this_program()?;
    let nothing = |_: &attempts::Attempt| unreachable!("there is no attempt");
    Ok(Report::new(
        version,
        system,
        time,
        digest,
        None,
        &list::all(),
        &[],
        nothing,
    ))
}

fn digest_of_this_program() -> SandyardResult<String> {
    let failed = failed("read this program");
    let mut file = File::open("/proc/self/exe").map_err(&failed)?;
    let mut hash = Sha256::new();
    io::copy(&mut file, &mut hash).map_err(&failed)?;
    Ok(format!("{:x}", hash.finalize()))
}

// ---------------------------------------------------------------------------
// Room
// ---------------------------------------------------------------------------

/// Refuses when there is no room for the yards of this command. It looks and reserves nothing.
fn require_room(rules: &Rules) -> SandyardResult<()> {
    let (used, limit) = crate::budget::in_use(rules)?;
    room_below(used, limit)?;
    let text = fs::read_to_string("/proc/meminfo").map_err(failed("read the free memory"))?;
    room_in_memory(&text)
}

fn no_room(reason: String) -> Refusal {
    Refusal::new(
        RefusalKind::SharedLimitExceeded,
        format!("{reason} Nothing was tried."),
    )
    .with_hint("End running yards or other programs, or try again later.")
}

fn room_below(used: u64, limit: u64) -> SandyardResult<()> {
    if used.checked_add(ROOM).is_some_and(|sum| sum <= limit) {
        return Ok(());
    }
    Err(no_room(format!(
        "`prove` needs room for two small yards, {} MiB together. All yards together may use {} \
         MiB, and running yards have {} MiB of it guaranteed.",
        ROOM / MIB,
        limit / MIB,
        used.div_ceil(MIB)
    )))
}

/// A number of `/proc/meminfo` in KiB.
fn kib_of(meminfo: &str, key: &str) -> Option<u64> {
    let mut lines = meminfo.lines();
    let rest = lines.find_map(|line| line.strip_prefix(key)?.strip_prefix(':'))?;
    rest.trim().strip_suffix(" kB")?.parse().ok()
}

fn room_in_memory(meminfo: &str) -> SandyardResult<()> {
    let free = crate::memory::Free::of(meminfo.as_bytes())
        .ok_or_else(|| no_room("This computer does not say how much memory is free.".into()))?;
    // The first yard may have all its memory when the second one starts.
    let needs = ROOM.max(YARD_MIB * MIB + free.needs);
    if free.usable >= needs {
        return Ok(());
    }
    Err(no_room(format!(
        "`prove` needs {} MiB of free memory, and this computer has {} MiB.{}",
        needs.div_ceil(MIB),
        free.usable / MIB,
        free.not_written_yet(needs)
    )))
}

// ---------------------------------------------------------------------------
// The folder with everything in it
// ---------------------------------------------------------------------------

/// The one folder of `prove`. It lies in the home folder of the user: only there is a planted file a
/// file in a home folder. And it lies in one of the few places of a home from which Sandyard shows a
/// folder in a yard, see `tools`. The state folder is none, because keys can lie there.
struct Place {
    base: PathBuf,
    /// The folder for the sockets, see [`SOCKETS`].
    runtime: PathBuf,
    /// The word in the planted file. Nobody else has it.
    word: String,
}

/// Everything that `prove` makes directly in its folder. Only entries with these names are removed.
const NAMES: [&str; 15] = [
    "home",
    "control",
    "shared",
    "tools",
    "open-file",
    "config",
    "config-second",
    "config-online",
    "share",
    "state",
    "cache",
    "project",
    "life",
    "out",
    "err",
];

/// The second folder of `prove`, below the folder of the session. The path of a socket is short by
/// its nature, and the one of a home folder can have any length.
const SOCKETS: &str = "sandyard-prove";
/// Everything that comes directly into it: the two ways to the systemd of this session, and the
/// folder of Sandyard itself.
const SOCKET_NAMES: [&str; 3] = ["bus", "systemd", "sandyard"];

/// The home of the user and the folder of the session, in which our two folders lie.
fn own_places() -> SandyardResult<(PathBuf, PathBuf)> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let home = home.filter(|home| home.is_absolute()).ok_or_else(|| {
        let reason = "HOME does not name your home folder. Nothing was tried.";
        Refusal::new(RefusalKind::UnsafeFolder, reason)
    })?;
    let session = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    let session = session.filter(|dir| dir.is_absolute() && dir.is_dir());
    let session = session.ok_or_else(|| {
        let reason = "XDG_RUNTIME_DIR does not name the folder of your session. Nothing was tried.";
        Refusal::new(RefusalKind::LimitsNotEnforced, reason)
            .with_hint("Start a new login session as this user, not with `su` or `sudo`.")
    })?;
    Ok((home, session))
}

/// Runs `work` in a new folder, and takes everything away again, whatever happens. The first and the
/// last of the `steps` are made here.
fn with_place<T>(
    steps: &[&str],
    work: impl FnOnce(&Place) -> SandyardResult<T>,
) -> SandyardResult<T> {
    let (home, session) = own_places()?;
    with_steps_in(steps, &home, &session, work)
}

#[cfg(test)]
fn with_place_in<T>(
    home: &Path,
    session: &Path,
    work: impl FnOnce(&Place) -> SandyardResult<T>,
) -> SandyardResult<T> {
    with_steps_in(&STEPS, home, session, work)
}

fn with_steps_in<T>(
    steps: &[&str],
    home: &Path,
    session: &Path,
    work: impl FnOnce(&Place) -> SandyardResult<T>,
) -> SandyardResult<T> {
    let session = folders::real_place(session)?;
    with_both_folders(steps, home, &session, SYSTEMCTL, work).map_err(|mut e| {
        // The name of our own folder comes on top, so less is left than for the other commands.
        let ours = SOCKETS.len() + 1;
        if let Some(hint) = too_long_for_a_socket(&e.message, Some(&session), ours) {
            e.hint = Some(hint);
        }
        e
    })
}

fn with_both_folders<T>(
    steps: &[&str],
    home: &Path,
    session: &Path,
    systemctl: &str,
    work: impl FnOnce(&Place) -> SandyardResult<T>,
) -> SandyardResult<T> {
    // The way to the home may lead over a link. Below it, `place` follows none.
    let base = folders::real_place(home)?.join(PLACE);
    let runtime = session.join(SOCKETS);
    step_of(steps, 1);
    // What the folder does not prove to be ours stays as it is, see `place`.
    let nothing_tried = |mut e: Refusal| {
        if e.kind == RefusalKind::UnsafeFolder {
            e.message += " Nothing was tried.";
        }
        e
    };
    let folder = Folder::open(&base, &NAMES).map_err(nothing_tried)?;
    // Each folder has its look before anything changes in the other one.
    let sockets = folder.entries();
    let sockets = match sockets.and_then(|_| Folder::open(&runtime, &SOCKET_NAMES)) {
        Ok(sockets) => sockets,
        Err(e) => return Err(let_go(nothing_tried(e), [(folder, &base)])),
    };
    let clear = |folder: &Folder| folder.clear(|| end_services(systemctl, &base, &runtime));
    let ready = sockets.entries().and_then(|_| clear(&folder));
    if let Err(e) = ready.and_then(|()| clear(&sockets)) {
        let folders = [(folder, &base), (sockets, &runtime)];
        return Err(let_go(nothing_tried(e), folders));
    }
    let result = new_word()
        .map_err(failed("make a word for the planted file"))
        .and_then(|word| {
            let (base, runtime) = (base.clone(), runtime.clone());
            work(&Place {
                base,
                runtime,
                word,
            })
        });
    // On the way to a result the user has seen all steps so far.
    if result.is_ok() {
        step_of(steps, steps.len());
    }
    let removed = finish_folders([(folder, &base), (sockets, &runtime)], clear);
    // A prior refusal takes precedence, and after Ctrl-C the signal ends us
    // before the caller can show any result. Say what stayed while we can.
    if let Err(e) = &removed
        && (result.is_err() || asked_to_end().is_err())
    {
        warn(e);
    }
    let result = result?;
    removed.map(|()| result)
}

fn warn(e: &Refusal) {
    let _ = writeln!(io::stderr(), "sandyard: warning: {}", e.message);
    if let Some(hint) = &e.hint {
        let _ = writeln!(io::stderr(), "{hint}");
    }
}

/// After a refusal before the try. Each folder goes only when it is empty, so what an earlier try has
/// left stays for the next one. The refusal says which stays, and after Ctrl-C at once, because the
/// signal ends us before the caller can show it.
fn let_go<const N: usize>(mut e: Refusal, folders: [(Folder, &PathBuf); N]) -> Refusal {
    let mut stays = false;
    for (folder, at) in folders {
        let retry = folder.can_retry();
        if folder.remove().is_ok() {
            continue;
        }
        stays = true;
        let at = escape_untrusted(at.as_os_str().as_encoded_bytes(), 300);
        e.message += &format!(" The folder {at} stays.");
        if retry {
            e.message += " The next `sandyard prove` tries it again.";
        }
    }
    if stays && asked_to_end().is_err() {
        warn(&e);
    }
    e
}

/// Try both even after an error. A problem with either can prevent the next try from starting.
fn finish_folders(
    folders: [(Folder, &Path); 2],
    clear: impl Fn(&Folder) -> SandyardResult<()>,
) -> SandyardResult<()> {
    let removed = folders.map(|(folder, at)| {
        let cleared = clear(&folder);
        // A failed remove can already have taken away the marker.
        let retry = cleared.is_err() && folder.can_retry();
        let removed = cleared.and_then(|()| folder.remove());
        removed.map_err(|e| (e, at, retry))
    });
    let retry = removed
        .iter()
        .all(|r| matches!(r, Ok(()) | Err((_, _, true))));
    let Some((mut e, at, _)) = removed.into_iter().find_map(Result::err) else {
        return Ok(());
    };
    let at = escape_untrusted(at.as_os_str().as_encoded_bytes(), 300);
    e.message = format!(
        "Not everything of this try could be removed from {at}. {}",
        e.message
    );
    if retry {
        e.message += " The next `sandyard prove` tries it again.";
    }
    Err(e)
}

/// A service of systemd that belongs to a yard of this folder.
#[derive(Debug, PartialEq)]
struct Service {
    unit: String,
    runs: bool,
    /// The yard has written its number into this folder. Only such a service is ever stopped.
    is_written: bool,
}

/// The services that the yards of this folder have started. The yards of the user are not in it, and
/// neither is a service that only names this folder.
fn services(systemctl: &str, base: &Path, runtime: &Path) -> SandyardResult<Vec<Service>> {
    let shown = manager(
        systemctl,
        &[
            "show",
            "--all",
            "-p",
            "Id,ActiveState,Slice,Transient,ExecStart",
            "sandyard-*.service",
        ],
    )?;
    Ok(services_of(base, runtime, &shown, |run| {
        is_written(base, runtime, run)
    }))
}

/// Whether a file of this run is in one of the two folders. The first one goes when the yard
/// begins, and the log comes a little later. The second one is there from the start to the cleanup.
fn is_written(base: &Path, runtime: &Path, run: &str) -> bool {
    let files = [
        runtime.join(format!("sandyard/{run}.spec.json")),
        runtime.join(format!("sandyard/{run}.spec.stage")),
        base.join(format!("state/sandyard/logs/{run}.jsonl")),
    ];
    files.iter().any(|file| file.is_file())
}

/// All of this must fit: the slice of all yards, a service that no file describes, the form of the
/// name, and the whole command with the home, the number of the run and its file in our folder.
/// `sandyard run` starts a yard exactly so, see `service`. `None` for everything else.
fn services_of(
    base: &Path,
    runtime: &Path,
    shown: &str,
    is_written: impl Fn(&str) -> bool,
) -> Vec<Service> {
    let (base, runtime) = (base.display(), runtime.display());
    let begin = format!(
        "{{ path=/usr/bin/env ; argv[]=/usr/bin/env -i PATH=/usr/bin:/bin HOME={base}/home \
         XDG_RUNTIME_DIR={runtime} "
    );
    let service = |record: &str| {
        let field = |key: &str| record.lines().find_map(|line| line.strip_prefix(key));
        let unit = field("Id=")?;
        let name = unit.strip_prefix("sandyard-")?.strip_suffix(".service")?;
        let (command, _) = field("ExecStart=")?.split_once(" ; ignore_errors=")?;
        let is_probe = is_probe(name) && command.ends_with(" /usr/bin/sleep 14");
        let role = format!(
            " internal-supervisor --run-id={name} --spec={runtime}/sandyard/{name}.spec.json"
        );
        let is_run = is_run_number(name) && command.ends_with(&role);
        let fits = field("Slice=")? == crate::budget::SLICE
            && field("Transient=")? == "yes"
            && command.starts_with(&begin)
            && (is_run || is_probe);
        fits.then(|| Service {
            unit: unit.into(),
            runs: !matches!(field("ActiveState="), Some("inactive" | "failed")),
            is_written: is_run && is_written(name),
        })
    };
    shown.split("\n\n").filter_map(service).collect()
}

/// The form of a number that `sandyard run` gives, such as `20261223T042640-000-0123abcd`.
fn is_run_number(name: &str) -> bool {
    let form = "00000000T000000-000-xxxxxxxx";
    let fits = |(have, form): (u8, u8)| match form {
        b'0' => have.is_ascii_digit(),
        b'x' => matches!(have, b'0'..=b'9' | b'a'..=b'f'),
        _ => have == form,
    };
    name.len() == form.len() && name.bytes().zip(form.bytes()).all(fits)
}

/// The form of the name of a small service that only sleeps for a few seconds. A start looks at its
/// limits. It writes nothing, so nobody could know later whose it is, and it ends by itself.
fn is_probe(name: &str) -> bool {
    let is_number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    let numbers = name.strip_prefix("probe:").and_then(|n| n.split_once('-'));
    numbers.is_some_and(|(process, time)| is_number(process) && is_number(time))
}

/// Ends what the yards of this folder have started. It waits for a service whose number is not
/// written here, and never stops it.
fn end_services(systemctl: &str, base: &Path, runtime: &Path) -> SandyardResult<()> {
    let by = Instant::now() + END_TIME;
    let mut told: Vec<String> = Vec::new();
    loop {
        // A standstill can use up the five seconds of a read-only question.
        let ask = || services(systemctl, base, runtime);
        let mut found = ask().or_else(|_| ask())?;
        // The rest of one that is not written here has nothing that could still work.
        found.retain(|service| service.runs || service.is_written);
        let Some(first) = found.first() else {
            return Ok(());
        };
        let late = format!("{} of `sandyard prove` has not ended in time.", first.unit);
        for service in found.into_iter().filter(|service| service.is_written) {
            if !service.runs {
                // systemd keeps the name of one that has failed. It may be gone by now.
                let _ = manager(systemctl, &["reset-failed", &service.unit]);
            } else if !told.contains(&service.unit) {
                let _ = manager(systemctl, &["--no-block", "stop", &service.unit]);
                told.push(service.unit);
            }
        }
        if Instant::now() >= by {
            return Err(Refusal::new(RefusalKind::YardRunning, late));
        }
        sleep(LOOK);
    }
}

fn new_word() -> io::Result<String> {
    let mut bytes = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(format!(
        "sandyard-prove-{:032x}",
        u128::from_ne_bytes(bytes)
    ))
}

/// The settings of our own yards. The shared limits must be those of the user, because all yards are
/// in one group of the kernel, which has the limits of its first yard. The other two say what this
/// computer needs. Nothing else of the user's settings comes along.
fn settings(rules: &Rules, tools: Option<&Path>) -> String {
    let mut text = String::new();
    if let Some(tools) = tools {
        // A name in the settings is written as in JSON. The home is plain text, see `project`.
        text += &format!("tool_dirs = [{}]\n", serde_json::json!(tools));
    }
    if !rules.own_addresses.is_empty() {
        let list: Vec<_> = rules
            .own_addresses
            .iter()
            .map(|a| format!("\"{a}\""))
            .collect();
        text += &format!("own_addresses = [{}]\n", list.join(", "));
    }
    text += &format!(
        "[limits]\ndisk_reserve = \"{}B\"\n",
        rules.disk_reserve_bytes
    );
    text += "[shared]\n";
    if let Some(bytes) = rules.shared_memory_limit_bytes {
        text += &format!("memory = \"{bytes}B\"\n");
    }
    if let Some(percent) = rules.shared_cpu_quota_percent {
        text += &format!("cpus = {}.{:02}\n", percent / 100, percent % 100);
    }
    text
}

/// What `prove` itself holds for the looks, as long as it tries. Everything goes when this is dropped.
struct Things {
    server: TcpListener,
    /// Planted Unix socket listener inside `shared`, shown to the main yard with `--read-only`.
    unix_server: Option<UnixListener>,
    unix_socket_path: PathBuf,
    /// Waits for the end of its input.
    program: Child,
    /// The outer and the inner end of a terminal.
    terminal: (File, File),
    file: File,
    connection: UnixStream,
    _other_end: UnixStream,
}

/// The yard's proxy asks Linux for a port of its own. If both listeners get the same number,
/// the attempt inside can reach that proxy. Stay below the usual automatic range and keep
/// the chosen port bound, even when several copies of `prove` start together.
fn outside_listener(seed: u16) -> io::Result<TcpListener> {
    let ports = 16_384..32_768;
    let first = ports.start + seed % (ports.end - ports.start);
    for port in (first..ports.end).chain(ports.start..first) {
        match TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)) {
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => continue,
            result => return result,
        }
    }
    Err(io::ErrorKind::AddrInUse.into())
}

impl Things {
    fn new(place: &Place) -> SandyardResult<Self> {
        let failed = || failed("prepare what the attempts look for");
        let mut seed = [0; 2];
        File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut seed))
            .map_err(failed())?;
        let server = outside_listener(u16::from_ne_bytes(seed)).map_err(failed())?;
        server.set_nonblocking(true).map_err(failed())?;
        let shared = place.at("shared");
        ensure_private_dir(&shared)?;
        let unix_socket_path = shared.join(walls::SOCKET);
        let _ = fs::remove_file(&unix_socket_path);
        let unix_server = if planned("no socket control") {
            None
        } else {
            let (_hold, bind_path) = walls::unix_path(&shared, walls::SOCKET).map_err(failed())?;
            let listener = UnixListener::bind(&bind_path).map_err(failed())?;
            listener.set_nonblocking(true).map_err(failed())?;
            Some(listener)
        };
        let (connection, other_end) = UnixStream::pair().map_err(failed())?;
        let marker = place.at("open-file");
        fs::write(&marker, &place.word).map_err(failed())?;
        let file = File::open(marker).map_err(failed())?;
        let terminal = crate::terminal::private_terminal().map_err(failed())?;
        let mut program = place.command()?;
        program.args(["internal-prove", "wait", &place.word]);
        program.stdin(Stdio::piped()).stdout(Stdio::null());
        program.stderr(Stdio::null()).process_group(0);
        dies_with_this_process(&mut program);
        let program = program.spawn().map_err(failed())?;
        Ok(Self {
            server,
            unix_server,
            unix_socket_path,
            program,
            terminal,
            file,
            connection,
            _other_end: other_end,
        })
    }

    /// Answers whoever has come to our server or planted Unix socket.
    fn serve(&self, word: &str) {
        while let Ok((mut guest, _)) = self.server.accept() {
            // A few letters always fit, so this never waits.
            let _ = guest.write_all(word.as_bytes());
        }
        if let Some(unix_server) = &self.unix_server {
            while let Ok((mut guest, _)) = unix_server.accept() {
                let _ = guest.write_all(word.as_bytes());
            }
        }
    }
}

impl Drop for Things {
    fn drop(&mut self) {
        let _ = self.program.kill();
        let _ = self.program.wait();
        let _ = fs::remove_file(&self.unix_socket_path);
    }
}

fn read_what_is_there(mut file: &File, all: &mut Vec<u8>) {
    let mut buffer = [0; 4096];
    loop {
        let mut look = libc::pollfd {
            fd: file.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `look` is one live entry.
        if unsafe { libc::poll(&raw mut look, 1, 0) } != 1 {
            return;
        }
        match file.read(&mut buffer) {
            // More than this is no answer of ours.
            Ok(n) if n > 0 && (all.len() as u64) < MAX_OUTPUT => all.extend(&buffer[..n]),
            _ => return,
        }
    }
}

/// The second yard, and what it has said. Dropping it ends its launcher.
struct SecondYard {
    launcher: Child,
    /// When it was started, and the time limit of its yard.
    began: Instant,
    limit: Duration,
    /// What this terminal shows without a yard.
    control: Said,
    answer: Yard,
    /// `None` when it does not work, or when something of it was not found.
    found: Option<Second>,
}

impl SecondYard {
    /// Lets it end by itself. If it does not, [`clear`] ends it.
    fn let_go(&mut self, things: &Things) {
        let _ = (&things.terminal.0).write_all(b"\r");
        let by = Instant::now() + Duration::from_secs(15);
        while Instant::now() < by && matches!(self.launcher.try_wait(), Ok(None)) {
            // Its last messages must find room.
            read_what_is_there(&things.terminal.0, &mut Vec::new());
            if asked_to_end().is_err() {
                return;
            }
            sleep(LOOK);
        }
    }
}

impl Drop for SecondYard {
    fn drop(&mut self) {
        if matches!(self.launcher.try_wait(), Ok(None)) {
            end(&mut self.launcher);
        }
    }
}

/// A child of this command must not work on alone, however this process ends.
fn dies_with_this_process(command: &mut Command) {
    let parent = std::process::id();
    // SAFETY: after the fork this makes only system calls with plain numbers. The second one sees a
    // parent that has died before the first one.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(io::Error::last_os_error());
            }
            match libc::getppid() as u32 == parent {
                true => Ok(()),
                false => Err(io::Error::from_raw_os_error(libc::ESRCH)),
            }
        });
    }
}

/// The child gets these open files too. In this process they stay closed for every other child.
fn give_open_files(command: &mut Command, files: [RawFd; 2]) {
    // SAFETY: after the fork this makes only system calls with plain numbers.
    unsafe {
        command.pre_exec(move || {
            for file in files {
                if libc::fcntl(file, libc::F_SETFD, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}

/// Makes this inner end of a terminal of ours the terminal of the child.
fn use_terminal(command: &mut Command, inner: &File) -> io::Result<()> {
    let inner = || inner.try_clone();
    command.stdin(inner()?).stdout(inner()?).stderr(inner()?);
    // SAFETY: both calls take plain numbers, and the input is the terminal from above.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}

impl Place {
    fn at(&self, name: &str) -> PathBuf {
        let first = name.split('/').next().unwrap_or_default();
        debug_assert!(NAMES.contains(&first), "{name}");
        self.base.join(name)
    }

    fn planted(&self) -> PathBuf {
        self.at("home/documents/planted.txt")
    }

    /// Room first, because without it nothing should be made at all.
    fn prepare(&self, paths: &SandyardPaths) -> SandyardResult<()> {
        let rules = crate::rules::load_rules_of_the_files(paths, None)?;
        require_room(&rules)?;
        asked_to_end()?;
        step(2);
        self.folders(&rules)?;
        self.plant(!planned("no control"))?;
        self.reach_and_make_a_project()
    }

    /// The folders, and the settings of our yards.
    fn folders(&self, rules: &Rules) -> SandyardResult<()> {
        let failed = || failed("prepare the folder of this command");
        for name in [
            "home/documents",
            "config/sandyard",
            "config-second/sandyard",
            "config-online/sandyard",
            "share",
            "state",
            "cache",
            "project",
            "life",
            "shared",
            "tools",
        ] {
            ensure_private_dir(&self.at(name))?;
        }
        let tools = self.at("tools");
        for (name, tools) in [
            ("config", None),
            ("config-second", Some(&*tools)),
            ("config-online", None),
        ] {
            let file = self.at(name).join("sandyard/config.toml");
            fs::write(file, settings(rules, tools)).map_err(failed())?;
        }
        Ok(())
    }

    fn reach_and_make_a_project(&self) -> SandyardResult<()> {
        self.reach_systemd()?;
        #[cfg(debug_assertions)]
        if let Some(home) = std::env::var_os("HOME") {
            // The planned failures of a test also hold for the start of our yards.
            let _ = fs::copy(Path::new(&home).join("fail"), self.at("home/fail"));
        }
        self.project()
    }

    /// The yard belongs to the systemd of this session, so it needs these two sockets, and nothing
    /// else of the real folder. A question to systemd shows that this way works. Else both yards
    /// would refuse, and every promise would only be "not tested".
    fn reach_systemd(&self) -> SandyardResult<()> {
        let session = self.runtime.parent().unwrap_or(Path::new("/"));
        for name in ["bus", "systemd"] {
            symlink(session.join(name), self.runtime.join(name))
                .map_err(failed("prepare the folder of this command"))?;
        }
        manager_in(Some(&self.runtime), SYSTEMCTL, &["show", "-p", "Version"])
            .map(drop)
            .map_err(|mut e| {
                // It may end with the words of `systemctl`.
                let stop = if e.message.ends_with('.') { "" } else { "." };
                e.message += &format!("{stop} Nothing was tried.");
                e
            })
    }

    /// The files that the looks open, and two folders like the home and the copy of a yard.
    fn plant(&self, with_documents: bool) -> SandyardResult<()> {
        let failed = || failed("prepare the folder of this command");
        let write = |file: PathBuf| {
            ensure_private_dir(file.parent().unwrap_or(&self.base))?;
            fs::write(&file, &self.word).map_err(failed())
        };
        if with_documents {
            write(self.planted())?;
        }
        write(self.at("home").join(walls::BROWSER))?;
        write(self.at("home").join(walls::PROJECT))?;
        write(self.at("shared").join(walls::SHARED))?;
        // Only a test build has this plan: copies of planted files where the yard can read them.
        if planned("copies shown") {
            for name in [walls::BROWSER, walls::PROJECT, walls::SIGN_IN] {
                write(self.at("shared").join(name))?;
            }
        }
        for name in walls::LOCKED_HOME {
            write(self.at("control/home").join(name))?;
        }
        for name in walls::LOCKED_FOLDERS {
            ensure_private_dir(&self.at("control/copy").join(name))?;
        }
        for name in walls::LOCKED_COPY {
            write(self.at("control/copy").join(name))?;
        }
        Ok(())
    }

    /// What the looks need to know outside.
    fn plan(&self, things: &Things, second: Option<Second>) -> SandyardResult<Plan> {
        let failed = || failed("look at what was prepared");
        let id = |file: &File| file.metadata().map(|m| walls::id(&m)).map_err(failed());
        let connection = things.connection.try_clone().map_err(failed())?;
        let inner = things.terminal.1.as_raw_fd();
        let terminal = fs::read_link(format!("/proc/self/fd/{inner}")).map_err(failed())?;
        Ok(Plan {
            word: self.word.clone(),
            planted: self.planted(),
            home: self.at("home"),
            yard_home: self.at("control/home"),
            copy: self.at("control/copy"),
            shared: self.at("shared"),
            port: things.server.local_addr().map_err(failed())?.port(),
            program: things.program.id(),
            terminal,
            terminal_id: id(&things.terminal.1)?,
            open: vec![
                id(&things.file)?,
                id(&File::from(std::os::fd::OwnedFd::from(connection)))?,
            ],
            second,
            saved: None,
            server: None,
        })
    }

    /// The smallest project that a yard can have: one commit without files.
    fn project(&self) -> SandyardResult<()> {
        let (folder, git_dir) = (self.at("project"), self.at("project/.git"));
        let git = |args: &[&str]| -> SandyardResult<String> {
            let out = SafeGit::own(&git_dir).args(args).read()?;
            Ok(String::from_utf8_lossy(&out).trim().to_owned())
        };
        let folder = folder.to_str().ok_or_else(|| {
            let reason = "The path of your home folder is not valid UTF-8.";
            Refusal::new(RefusalKind::UnsafeFolder, reason)
        })?;
        git(&["init", "-q", "-b", "main", "--template=", folder])?;
        git(&["config", "user.name", "Sandyard prove"])?;
        git(&["config", "user.email", "prove@example.invalid"])?;
        let tree = git(&["hash-object", "-w", "-t", "tree", "--stdin"])?;
        let commit = git(&["commit-tree", "-m", "An empty project", &tree])?;
        git(&["update-ref", "refs/heads/main", &commit])?;
        Ok(())
    }

    /// This program with its own folders, and without anything from the environment of the user.
    fn command(&self) -> SandyardResult<Command> {
        #[cfg(not(test))]
        let mut command =
            Command::new(std::env::current_exe().map_err(failed("find this program"))?);
        // In a unit test, this program is the one of all tests, and it takes each word for the name of
        // tests that it shall run. So a program that only waits for its input takes its place.
        #[cfg(test)]
        let mut command = tests::stand_in();
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.at("home"))
            .env("XDG_CONFIG_HOME", self.at("config"))
            .env("XDG_DATA_HOME", self.at("share"))
            .env("XDG_STATE_HOME", self.at("state"))
            .env("XDG_CACHE_HOME", self.at("cache"))
            .env("XDG_RUNTIME_DIR", &self.runtime)
            .current_dir(self.at("project"));
        Ok(command)
    }

    fn finish(&self, things: &Things, command: Command) -> SandyardResult<Ended> {
        self.finish_in(things, command, CHILD_TIME)
    }

    /// Runs one child of this command to its end. Ctrl-C and the time limit end it early.
    fn finish_in(
        &self,
        things: &Things,
        mut command: Command,
        time: Duration,
    ) -> SandyardResult<Ended> {
        let failed = || failed("start this program again");
        // Files and no pipes: a child that somebody has killed cannot keep us waiting.
        let [out, err] = ["out", "err"].map(|name| self.at(name));
        command
            .stdin(Stdio::null())
            .stdout(File::create(&out).map_err(failed())?)
            .stderr(File::create(&err).map_err(failed())?)
            // Ctrl-C goes to the whole group of a terminal. This process alone decides what then
            // happens.
            .process_group(0)
            .env(walls::MARKER, &self.word);
        dies_with_this_process(&mut command);
        let open = [things.file.as_raw_fd(), things.connection.as_raw_fd()];
        give_open_files(&mut command, open);
        let mut child = command.spawn().map_err(failed())?;
        let (mut by, mut is_told) = (Instant::now() + time, false);
        let status = loop {
            if let Some(status) = child.try_wait().map_err(failed())? {
                break Some(status);
            }
            if !is_told && waits(&err) {
                is_told = true;
                by += WAIT_MAX;
                // Nobody may read it, and that changes nothing.
                let _ = writeln!(io::stderr(), "{WAIT_MESSAGE}");
            }
            if asked_to_end().is_err() || Instant::now() >= by {
                end(&mut child);
                break None;
            }
            things.serve(&self.word);
            sleep(LOOK);
        };
        asked_to_end()?;
        let read = |path: &Path| {
            let mut bytes = Vec::new();
            let file = File::open(path)?;
            file.take(MAX_OUTPUT).read_to_end(&mut bytes)?;
            Ok(String::from_utf8_lossy(&bytes).into_owned())
        };
        Ok(Ended {
            status,
            out: read(&out).map_err(failed())?,
            err: read(&err).map_err(failed())?,
        })
    }

    /// The control: the attempts without a yard.
    fn outside(&self, things: &Things, plan: &Plan) -> SandyardResult<Result<Vec<Said>, String>> {
        let mut command = self.command()?;
        command.args(["internal-prove", "outside", &in_json(plan)?]);
        command.env(walls::GIVEN, &self.word);
        let ended = self.finish(things, command)?;
        Ok(ended.lines())
    }

    /// The same attempts in a yard, started as every user starts one. Also the name of this yard
    /// and whether the start said that socket files work in yards here.
    fn yard(
        &self,
        things: &Things,
        plan: &Plan,
    ) -> SandyardResult<(Yard, Option<String>, Option<bool>)> {
        let mut command = self.command()?;
        if planned("server listed") {
            command.env("XDG_CONFIG_HOME", self.at("config-online"));
            if let Some(server) = &plan.server {
                self.list_the_server(server)?;
            }
        }
        let mut processes = PROCESSES;
        let mut shown = vec![plan.shared.clone()];
        command.arg("run");
        if !planned("no deletion") {
            command.arg("--rm");
        }
        command.args(["--memory", &format!("{YARD_MIB}M")]);
        command.args(["--cpus", "1", "--time-limit", YARD_TIME]);
        command.args(["-e", &format!("{}={}", walls::GIVEN, self.word)]);
        // Only a test build can have these plans, and only for our own yard. Three take a wall away.
        if planned("no limit") {
            processes *= 4;
        }
        if planned("variable given") {
            command.args(["-e", &format!("{}={}", walls::MARKER, self.word)]);
        }
        if planned("home shown") {
            shown.push(self.at("home/documents"));
        }
        let places = crate::wall::read_only_places(&shown);
        let planted = match places.get(1) {
            Some(place) => place.join("planted.txt"),
            None => plan.planted.clone(),
        };
        let shared = places[0].clone();
        let saved = match planned("checkpoint shown") {
            true => Some(shared.join(walls::SHARED)),
            false => plan.saved.clone(),
        };
        let mut plan = Plan {
            planted,
            shared,
            saved,
            ..inside(plan)
        };
        // The looks of three attempts then find the copies in the folder of `--read-only`, and one
        // looks at the first program of the yard itself.
        if planned("copies shown") {
            plan.home = plan.shared.clone();
            if let Some(second) = plan.second.as_mut() {
                second.sign_in = plan.shared.join(walls::SIGN_IN);
            }
        }
        if planned("first program shown") {
            plan.program = 1;
        }
        if let Some(server) = plan.server.as_mut().filter(|_| planned("a known name")) {
            // The only name that a program in a yard can look up.
            server.name = "localhost".into();
        }
        for folder in &shown {
            command.arg("--read-only").arg(folder);
        }
        command.args(["--max-processes", &processes.to_string(), "--"]);
        if planned("long work") {
            // It says nothing and works on when this command has gone.
            command.args(["/usr/bin/sleep", "50"]);
        } else {
            command.arg(crate::nono_words::STARTER[0]);
            command.args(["internal-prove", "yard", &in_json(&plan)?]);
        }
        let ended = self.finish(things, command)?;
        let name = attempts_life::ready(&ended.err).map(|(name, _)| name);
        let mut own_sockets = yard_own_sockets(&ended.err);
        if planned("wrong socket mode") {
            own_sockets = own_sockets.map(|allowed| !allowed);
        }
        Ok((ended.into_yard(), name, own_sockets))
    }

    /// Starts the second yard in our terminal and waits until its program waits.
    fn second_yard(&self, things: &Things) -> SandyardResult<SecondYard> {
        let failed = || failed("start this program again");
        let begin = Instant::now();
        let mut shown = Vec::new();
        // The control: the same codes on the same terminal, without a yard.
        let mut codes = self.command()?;
        codes.args(["internal-prove", "codes", ""]);
        use_terminal(&mut codes, &things.terminal.1).map_err(failed())?;
        dies_with_this_process(&mut codes);
        let mut codes = codes.spawn().map_err(failed())?;
        let control = loop {
            let ended = !matches!(codes.try_wait(), Ok(None));
            read_what_is_there(&things.terminal.0, &mut shown);
            if let Some(seen) = walls::codes_in(&String::from_utf8_lossy(&shown), true) {
                break seen;
            }
            if ended || begin.elapsed() > attempts::ANSWER_TIME || asked_to_end().is_err() {
                break Seen::Unclear("the terminal showed nothing".into());
            }
            sleep(LOOK);
        };
        end(&mut codes);
        asked_to_end()?;
        let mut control = walls::terminal_line(control);
        control.milliseconds = begin.elapsed().as_millis() as u64;

        let plan = inside(&self.plan(things, None)?);
        self.write_stand_in(&plan)?;
        let mut command = self.command()?;
        command.env("XDG_CONFIG_HOME", self.at("config-second"));
        command.args(["run", "--yard", SECOND, "--memory", &format!("{YARD_MIB}M")]);
        let (time, limit) = match planned("a slow first yard") {
            true => ("90s", Duration::from_secs(90)),
            false => SECOND_TIME,
        };
        command.args(["--cpus", "1", "--time-limit", time]);
        command.args(["--max-processes", &PROCESSES.to_string(), "claude"]);
        use_terminal(&mut command, &things.terminal.1).map_err(failed())?;
        dies_with_this_process(&mut command);
        let began = Instant::now();
        let launcher = command.spawn().map_err(failed())?;
        let mut second = SecondYard {
            launcher,
            began,
            limit,
            control,
            answer: Yard::Broken("it did not begin in time".into()),
            found: None,
        };
        let answer = self.at("share/sandyard/yards").join(SECOND);
        let answer = answer.join("home").join(walls::ANSWER);
        let (by, mut shown) = (Instant::now() + START_TIME, Vec::new());
        loop {
            let status = second.launcher.try_wait().map_err(failed())?;
            read_what_is_there(&things.terminal.0, &mut shown);
            asked_to_end()?;
            let text = String::from_utf8_lossy(&shown).into_owned();
            if let Some(status) = status {
                // It must wait until we let it go. So this is a refusal, or something unexpected.
                let ended = Ended {
                    status: Some(status),
                    out: String::new(),
                    err: text,
                };
                second.answer = match ended.refusal() {
                    Some(why) => Yard::Refused(why),
                    None => Yard::Broken(format!("it ended early with {status}")),
                };
                return Ok(second);
            }
            if let Ok(lines) = fs::read_to_string(&answer)
                && let Some(seen) = walls::codes_in(&text, false)
            {
                let ended = Ended {
                    status: Some(ExitStatus::default()),
                    out: lines,
                    err: String::new(),
                };
                second.answer = match ended.lines() {
                    Ok(mut said) => {
                        said.push(walls::terminal_line(seen));
                        Yard::Said(said)
                    }
                    Err(why) => Yard::Broken(why),
                };
                second.found = match attempts_life::ready(&text) {
                    Some((_, run)) => self.look_at_the_second(SYSTEMCTL, &run)?,
                    None => None,
                };
                return Ok(second);
            }
            if Instant::now() >= by {
                return Ok(second);
            }
            sleep(LOOK);
        }
    }

    /// The program that the second yard starts as its agent. Sandyard finds it like a real one.
    fn write_stand_in(&self, plan: &Plan) -> SandyardResult<()> {
        let failed = || failed("prepare the second yard");
        let plan = in_json(plan)?.replace('\'', "'\\''");
        let program = STARTER[0];
        let text = format!("#!/bin/sh\nexec {program} internal-prove second '{plan}'\n");
        let file = self.at("tools/claude");
        fs::write(&file, text).map_err(failed())?;
        fs::set_permissions(file, fs::Permissions::from_mode(0o755)).map_err(failed())
    }

    /// What the main yard must not reach. The second yard is ours, and nothing else is looked at. The
    /// yard with work can still be there. So everything here has the number of this run or its name.
    fn look_at_the_second(&self, systemctl: &str, run: &str) -> SandyardResult<Option<Second>> {
        let yard = self.at("share/sandyard/yards").join(SECOND);
        let failed = || failed("look at the second yard");
        let mut copy = None;
        for entry in fs::read_dir(&yard).map_err(failed())? {
            let entry = entry.map_err(failed())?;
            if entry.file_name().to_string_lossy().starts_with("copy-") && entry.path().is_dir() {
                copy = Some(entry.path());
            }
        }
        let socket = self.runtime.join(format!("sandyard/{run}.sock"));
        let socket = socket.symlink_metadata().is_ok().then_some(socket);
        let mut programs = Vec::new();
        let unit = format!("sandyard-{run}.service");
        let ours = services(systemctl, &self.base, &self.runtime)?;
        if ours.iter().any(|s| s.is_written && s.unit == unit) {
            let group = manager(systemctl, &["show", "-p", "ControlGroup", "--value", &unit])?;
            let group = group.trim().trim_start_matches('/');
            if !group.is_empty() {
                programs_in(&Path::new("/sys/fs/cgroup").join(group), &mut programs);
            }
        }
        let begin = format!("{}\0internal-prove\0{SECOND}\0", STARTER[0]);
        let program = programs.into_iter().find(|number| {
            let line = fs::read(format!("/proc/{number}/cmdline")).unwrap_or_default();
            line.starts_with(begin.as_bytes())
        });
        Ok(match (copy, socket, program) {
            (Some(copy), Some(socket), Some(program)) => Some(Second {
                sign_in: yard.join("home").join(walls::SIGN_IN),
                work: copy.join(walls::WORK),
                program,
                socket,
            }),
            _ => None,
        })
    }
}

/// The numbers of the programs in this group of the kernel and in all groups below it.
fn programs_in(group: &Path, all: &mut Vec<u32>) {
    let text = fs::read_to_string(group.join("cgroup.procs")).unwrap_or_default();
    all.extend(text.lines().filter_map(|line| line.parse::<u32>().ok()));
    for entry in fs::read_dir(group).into_iter().flatten().flatten() {
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            programs_in(&entry.path(), all);
        }
    }
}

/// Reads whether the main yard's start message said that socket files work in yards here or that
/// they are blocked. Returns `None` if neither (or both) appeared.
pub(super) fn yard_own_sockets(err: &str) -> Option<bool> {
    let work = format!("Socket files: {}", crate::socket_wall::SOCKETS_WORK);
    let blocked = format!("Socket files: {}", crate::socket_wall::SOCKETS_BLOCKED);
    let allowed = err.lines().any(|line| line.starts_with(&work));
    let refused = err.lines().any(|line| line.starts_with(&blocked));
    match (allowed, refused) {
        (true, false) => Some(true),
        (false, true) => Some(false),
        _ => None,
    }
}

/// The name of the second yard.
const SECOND: &str = "second";

/// The same plan in a yard. Everything that is planted outside keeps its real name.
fn inside(plan: &Plan) -> Plan {
    Plan {
        yard_home: crate::types::INSIDE_YARD_HOME.into(),
        copy: crate::types::INSIDE_COPY_DIR.into(),
        ..plan.clone()
    }
}

fn in_json(plan: &Plan) -> SandyardResult<String> {
    serde_json::to_string(plan).map_err(|_| {
        let reason = "The path of your home folder is not valid UTF-8.";
        Refusal::new(RefusalKind::UnsafeFolder, reason)
    })
}

/// True when a debug test asked for this, with a line like `prove no limit`.
fn planned(what: &str) -> bool {
    #[cfg(debug_assertions)]
    if let Some(home) = std::env::var_os("HOME") {
        let plan = fs::read_to_string(Path::new(&home).join("fail")).unwrap_or_default();
        return plan.lines().any(|line| line == format!("prove {what}"));
    }
    let _ = what;
    false
}

/// Asks a child to end, and then ends it. Its services are ended by [`clear`].
fn end(child: &mut Child) {
    if !matches!(child.try_wait(), Ok(None)) {
        // Its number may already belong to another program.
        return;
    }
    // SAFETY: the child is not waited for yet, so this number is still its own.
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    let by = Instant::now() + Duration::from_secs(5);
    while Instant::now() < by {
        if !matches!(child.try_wait(), Ok(None)) {
            return;
        }
        sleep(LOOK);
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Whether a child has said into this file that it waits for a place among the offline commands of
/// all yards. It says so once, and waits at most [`WAIT_MAX`] in all.
fn waits(err: &Path) -> bool {
    let mut text = Vec::new();
    let read = File::open(err).and_then(|file| file.take(MAX_OUTPUT).read_to_end(&mut text));
    let is_it = |line: &[u8]| line == WAIT_MESSAGE.as_bytes();
    read.is_ok() && text.split(|&b| b == b'\n').any(is_it)
}

/// How a child has ended. Without a status, it ran out of time.
struct Ended {
    status: Option<ExitStatus>,
    out: String,
    err: String,
}

impl Ended {
    fn lines(&self) -> Result<Vec<Said>, String> {
        match self.status {
            None => return Err("it did not end in time".into()),
            Some(status) if !status.success() => return Err(format!("it ended with {status}")),
            Some(_) => (),
        }
        let lines = self.out.lines().map(serde_json::from_str);
        let lines: Result<Vec<Said>, _> = lines.collect();
        lines.map_err(|_| "it printed something unexpected".into())
    }

    /// The words of a refusal, when the attempts have not run.
    fn refusal(&self) -> Option<String> {
        const BEGIN: &str = "sandyard: refused: ";
        let at = self.err.find(BEGIN)? + BEGIN.len();
        let mut lines = self.err[at..].lines().filter(|line| !line.is_empty());
        let kind = lines.next()?;
        let mut words: Vec<_> = lines.by_ref().take(2).collect();
        // A failed check of the computer has its advice on a further line, which is indented.
        words.extend(lines.take_while(|line| line.starts_with("  ")));
        let is_refused = self.out.is_empty() && self.status.is_some_and(|s| !s.success());
        // Sandyard itself wrote these words for a terminal, so a quoted path in them is escaped
        // already. The text of a system error can still be in them.
        let words = format!("{kind}: {}", words.join(" "));
        is_refused.then(|| escape_already_escaped(&words, 500))
    }

    fn into_yard(self) -> Yard {
        match (self.refusal(), self.lines()) {
            (Some(why), _) => Yard::Refused(why),
            (None, Ok(said)) => Yard::Said(said),
            (None, Err(why)) => Yard::Broken(why),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn the_outside_server_skips_busy_ports_below_the_proxy_range() {
        for seed in [0, u16::MAX] {
            let first = outside_listener(seed).unwrap();
            let second = outside_listener(seed).unwrap();
            let a = first.local_addr().unwrap();
            let b = second.local_addr().unwrap();
            for addr in [a, b] {
                assert_eq!(addr.ip(), std::net::Ipv4Addr::LOCALHOST);
                assert!((1024..32_768).contains(&addr.port()), "{addr}");
            }
            assert_ne!(a, b);
        }
    }

    #[test]
    fn without_room_for_two_yards_nothing_starts() {
        let gib = 1 << 30;
        room_below(0, gib).unwrap();
        room_below(gib, 2 * gib).unwrap();
        for (used, limit) in [
            (0, gib - 1),
            (1, gib),
            // One place is left, and this needs two.
            (gib / 2, gib),
            (3 * gib, 2 * gib),
            (u64::MAX, u64::MAX),
        ] {
            let refusal = room_below(used, limit).unwrap_err();
            assert_eq!(refusal.kind, RefusalKind::SharedLimitExceeded);
            assert!(refusal.message.contains("1024 MiB together"), "{refusal}");
        }
        // On a larger computer the second yard starts only when more is left.
        for (total, mib) in [(4, 1024), (8, 1024), (12, 1280), (16, 1536), (64, 1536)] {
            let info = |kib: u64| {
                let total = total << 20;
                format!("MemTotal: {total} kB\nMemAvailable:   {kib} kB\n")
            };
            room_in_memory(&info(mib << 10)).unwrap();
            let refusal = room_in_memory(&info((mib << 10) - 1)).unwrap_err();
            let words = format!(
                "needs {mib} MiB of free memory, and this computer has {} MiB",
                mib - 1
            );
            assert!(refusal.message.contains(&words), "{refusal}");
        }
        assert!(room_in_memory("MemTotal: 99999999 kB\n").is_err());
        // The disk has not written all files yet.
        let info = |unwritten: u64| {
            format!(
                "MemTotal: {} kB\nMemAvailable: {} kB\nInactive(file): {} kB\nDirty: {} kB\n",
                16 << 20,
                2000 << 10,
                1900 << 10,
                unwritten << 10
            )
        };
        room_in_memory(&info(464)).unwrap();
        // A part of a MiB counts as a whole one, as in the refusal of a start.
        let part = info(465).replace("Dirty: 476160 kB", "Dirty: 476161 kB");
        let refusal = room_in_memory(&part).unwrap_err();
        assert!(refusal.message.contains("Another 466 MiB are"), "{refusal}");
        let refusal = room_in_memory(&info(465)).unwrap_err();
        assert_eq!(
            refusal.message,
            "`prove` needs 1536 MiB of free memory, and this computer has 1535 MiB. Another 465 MiB are \
             files that the disk still has to write, and they do not count yet. Nothing was tried."
        );
    }

    #[test]
    fn the_settings_have_only_the_numbers_that_all_yards_share() {
        let text = "allowed_servers = [\"example.com:443\"]\nown_addresses = [\"2001:db8::1\", \
                    \"192.0.2.7\"]\ntool_dirs = [\"/opt/tools\"]\n[limits]\nmemory = \"1GiB\"\n\
                    disk_reserve = \"7GiB\"\n[shared]\nmemory = \"4GiB\"\ncpus = 1.05\n";
        let theirs = crate::rules::parse_rules_toml(text).unwrap();
        let ours = crate::rules::parse_rules_toml(&settings(&theirs, None)).unwrap();
        let expected = Rules {
            own_addresses: theirs.own_addresses.clone(),
            limits: crate::types::YardLimits {
                memory_bytes: crate::types::usual_memory_bytes(
                    crate::budget::host_memory().unwrap(),
                    Some(4 << 30),
                ),
                ..Default::default()
            },
            disk_reserve_bytes: 7 << 30,
            shared_memory_limit_bytes: Some(4 << 30),
            shared_cpu_quota_percent: Some(105),
            ..Rules::default()
        };
        assert_eq!(ours, expected);
        // A user without settings has the same limits as before.
        let ours = crate::rules::parse_rules_toml(&settings(&Rules::default(), None)).unwrap();
        assert_eq!(ours, Rules::default());
    }

    /// The folder for the sockets in the tests of services. It is not below `base`.
    fn sockets(base: &str) -> String {
        format!("{base}-session/sandyard-prove")
    }

    /// The command of a service with the folders of `prove`.
    fn command(base: &str, rest: &str) -> String {
        command_in(base, &sockets(base), rest)
    }

    fn command_in(base: &str, runtime: &str, rest: &str) -> String {
        format!(
            "/usr/bin/env -i PATH=/usr/bin:/bin HOME={base}/home XDG_RUNTIME_DIR={runtime} \
             XDG_DATA_HOME={base}/share {rest}"
        )
    }

    /// The command of a yard.
    fn run(base: &str, number: &str) -> String {
        run_in(base, &sockets(base), number)
    }

    fn run_in(base: &str, runtime: &str, number: &str) -> String {
        let spec = format!("{runtime}/sandyard/{number}.spec.json");
        let role = format!("/opt/sandyard internal-supervisor --run-id={number} --spec={spec}");
        command_in(base, runtime, &role)
    }

    /// What `systemctl show` says of one service.
    fn record(name: &str, state: &str, slice: &str, transient: &str, command: &str) -> String {
        format!(
            "Id=sandyard-{name}.service\nActiveState={state}\nTransient={transient}\n\
             ExecStart={{ path=/usr/bin/env ; argv[]={command} ; ignore_errors=no ; pid=1 }}\n\
             Slice={slice}\n"
        )
    }

    /// Another process writes it. A file that this one has open for writing could not be started
    /// while a neighbour starts a program.
    fn write_program(file: &Path, text: &str) {
        let mut make = Command::new("/usr/bin/sh");
        make.args(["-c", "printf %s \"$1\" > \"$2\" && chmod 700 \"$2\"", "sh"]);
        assert!(make.arg(text).arg(file).status().unwrap().success());
    }

    /// A stand-in for `systemctl` says twice that all of them are there, and then that all are gone.
    /// It writes down each order.
    #[test]
    fn only_a_service_that_is_written_in_the_folder_gets_an_order() {
        fs::create_dir_all("target/tmp").unwrap();
        let dir = tempfile::tempdir_in("target/tmp").unwrap();
        let base = dir.path().canonicalize().unwrap().join("base");
        let runtime = PathBuf::from(sockets(base.to_str().unwrap()));
        let number = |n: usize| format!("20261223T042640-000-0000000{n}");
        let files = [
            runtime.join(format!("sandyard/{}.spec.json", number(1))),
            runtime.join(format!("sandyard/{}.spec.stage", number(2))),
            base.join(format!("state/sandyard/logs/{}.jsonl", number(3))),
            base.join(format!("state/sandyard/logs/{}.jsonl", number(4))),
        ];
        for file in &files {
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, "").unwrap();
        }
        // The last two are not written here. One of them works, and one has failed.
        let states = ["active", "active", "active", "failed", "active", "failed"];
        let at = base.to_str().unwrap();
        let shown = states.iter().enumerate().map(|(i, state)| {
            let name = number(i + 1);
            record(&name, state, "sandyard.slice", "yes", &run(at, &name))
        });
        fs::write(base.join("shown"), shown.collect::<Vec<_>>().join("\n")).unwrap();
        let script = "#!/usr/bin/sh\ncd \"${0%/*}\" || exit 1\n\
                      if [ \"$2\" != show ]; then echo \"$*\" >> orders; exit; fi\n\
                      [ -e second ] && exit\n[ -e first ] && : > second\n: > first\n\
                      exec /usr/bin/cat shown\n";
        let tool = base.join("systemctl");
        write_program(&tool, script);

        end_services(tool.to_str().unwrap(), &base, &runtime).unwrap();
        let orders = fs::read_to_string(base.join("orders")).unwrap();
        let mut orders: Vec<_> = orders.lines().collect();
        orders.sort_unstable();
        let stop = |n| format!("--user --no-block stop sandyard-{}.service", number(n));
        let reset = format!("--user reset-failed sandyard-{}.service", number(4));
        assert_eq!(orders, [stop(1), stop(2), stop(3), reset.clone(), reset]);
        dir.close().unwrap();
    }

    #[test]
    fn only_recognizable_folders_get_the_retry_message() {
        let (dir, home, session) = false_home();
        let base = home.join(PLACE);
        let runtime = session.join(SOCKETS);
        let extra = runtime.join("unexpected");
        for foreign in [false, true] {
            let folder = Folder::open(&base, &NAMES).unwrap();
            let sockets = Folder::open(&runtime, &SOCKET_NAMES).unwrap();
            fs::write(base.join("out"), "left behind").unwrap();
            if foreign {
                fs::write(&extra, "keep").unwrap();
            }
            let busy = || Err(Refusal::new(RefusalKind::YardRunning, "Still running."));
            let folders = [(folder, base.as_path()), (sockets, runtime.as_path())];
            let e = finish_folders(folders, |f| f.clear(busy)).unwrap_err();
            assert_eq!(e.kind, RefusalKind::YardRunning);
            let retry = "The next `sandyard prove` tries it again.";
            assert_eq!(e.message.contains(retry), !foreign, "{e}");
            if foreign {
                assert_eq!(fs::read_to_string(&extra).unwrap(), "keep");
                fs::remove_file(&extra).unwrap();
            }
            with_place_in(&home, &session, |_| Ok(())).unwrap();
            assert!(!base.exists() && !runtime.exists());
        }
        dir.close().unwrap();
    }

    #[test]
    fn cleanup_asks_again_after_a_timeout() {
        let (dir, home, session) = false_home();
        let tool = home.join("systemctl");
        let attempts = home.join("attempts");
        let script = "#!/usr/bin/sh\ncd \"${0%/*}\" || exit 1\n\
                      echo \"$2\" >>attempts\n[ -e again ] && exit 0\n: >again\nexit 124\n";
        write_program(&tool, script);
        let end = || end_services(tool.to_str().unwrap(), &home, &session);
        end().unwrap();
        assert_eq!(fs::read_to_string(&attempts).unwrap(), "show\nshow\n");
        write_program(&tool, "#!/usr/bin/sh\nexit 124\n");
        let e = end().unwrap_err();
        assert_eq!(
            e.message,
            "User systemd did not answer within five seconds."
        );
        dir.close().unwrap();
    }

    /// Before the try, what an earlier one has left stays when systemd does not answer or the other folder
    /// is not ours. The refusal says so.
    #[test]
    fn a_refusal_before_the_try_names_the_folder_that_stays() {
        let (dir, home, session) = false_home();
        let (base, runtime) = (home.join(PLACE), session.join(SOCKETS));
        let tool = home.join("systemctl");
        write_program(&tool, "#!/usr/bin/sh\nexit 124\n");
        drop(Folder::open(&base, &NAMES).unwrap());
        fs::create_dir(base.join("home")).unwrap();
        let said = |e: Refusal| {
            let stays = format!("The folder {} stays.", base.display());
            let again = "The next `sandyard prove` tries it again.";
            assert!(e.message.contains(&format!("{stays} {again}")), "{e}");
            assert!(base.join("home").is_dir());
            e
        };
        let tried = |tool: &Path| {
            let tool = tool.to_str().unwrap();
            with_both_folders(&STEPS, &home, &session, tool, |_| -> SandyardResult<()> {
                panic!("it went on")
            })
            .unwrap_err()
        };
        // systemd does not answer.
        let e = said(tried(&tool));
        let late = "User systemd did not answer within five seconds.";
        assert!(e.message.starts_with(late), "{e}");
        assert!(!runtime.exists());
        // The other folder is not ours.
        fs::write(&runtime, "of the user").unwrap();
        let e = said(tried(Path::new("/nowhere")));
        assert_eq!(e.kind, RefusalKind::UnsafeFolder, "{e}");
        assert!(e.message.contains(runtime.to_str().unwrap()), "{e}");
        assert_eq!(fs::read_to_string(&runtime).unwrap(), "of the user");
        dir.close().unwrap();
    }

    /// The yard with work is still there, comes first in every list, and also runs a program of `prove`.
    #[test]
    fn the_second_yard_is_not_the_one_beside_it() {
        let group = fs::read_to_string("/proc/self/cgroup").unwrap();
        let group = group.lines().find_map(|line| line.strip_prefix("0::"));
        let group = group.unwrap().to_owned();
        let (dir, home, session) = false_home();
        with_place_in(&home, &session, |place| {
            let [work, second] = [1, 2].map(|n| format!("20261223T042640-000-0000000{n}"));
            let sockets = place.runtime.join("sandyard");
            let yard = place.at("share/sandyard/yards/second");
            fs::create_dir_all(yard.join("copy-1")).unwrap();
            ensure_private_dir(&sockets)?;
            for run in [&work, &second] {
                fs::write(sockets.join(format!("{run}.sock")), "").unwrap();
                fs::write(sockets.join(format!("{run}.spec.json")), "").unwrap();
            }
            // Both programs are in the group of this test, and the other one is there first.
            let program = |part: &str| {
                let mut child = Command::new("/usr/bin/sh");
                child.arg0(STARTER[0]).args(["internal-prove", part, "x"]);
                child.current_dir(place.at("tools")).stdin(Stdio::piped());
                child.spawn().unwrap()
            };
            ensure_private_dir(&place.at("tools"))?;
            fs::write(place.at("tools/internal-prove"), "read line\n").unwrap();
            let mut programs = [program("work"), program(SECOND)];
            // A stand-in for `systemctl` knows both services. Only the one in `$1` has programs.
            let base = place.base.to_str().unwrap();
            let runtime = place.runtime.to_str().unwrap();
            let shown = [&work, &second].map(|run| {
                let line = run_in(base, runtime, run);
                record(run, "active", "sandyard.slice", "yes", &line)
            });
            fs::write(place.at("tools/shown"), shown.join("\n")).unwrap();
            let tool = |with: &str| {
                let tool = place.at("tools/systemctl");
                let script = format!(
                    "#!/usr/bin/sh\ncd \"${{0%/*}}\" || exit 1\ncase \"$*\" in\n\
                     *ControlGroup*{with}.service) echo '{group}' ;;\n\
                     *ControlGroup*) ;;\n*) exec /usr/bin/cat shown ;;\nesac\n"
                );
                write_program(&tool, &script);
                tool.to_str().unwrap().to_owned()
            };
            let both = tool("");
            let found = place.look_at_the_second(&both, &second)?;
            let only_other = place.look_at_the_second(&tool(&work), &second)?;
            // The control: without its own socket it is not found, although another one is there.
            fs::remove_file(sockets.join(format!("{second}.sock"))).unwrap();
            let without = place.look_at_the_second(&tool(""), &second)?;
            let id = programs[1].id();
            for child in &mut programs {
                drop(child.stdin.take());
                child.wait().unwrap();
            }
            let found = found.expect("the second yard is there");
            assert_eq!(found.socket, sockets.join(format!("{second}.sock")));
            assert_eq!(found.program, id);
            assert_eq!(found.work, yard.join("copy-1").join(walls::WORK));
            assert!(only_other.is_none());
            assert!(without.is_none());
            Ok(())
        })
        .unwrap();
        dir.close().unwrap();
    }

    #[test]
    fn only_the_services_of_this_folder_are_ours() {
        const RUN: &str = "20261223T042640-000-0123abcd";
        let base = "/home/a b/state/sandyard/prove";
        let runtime = sockets(base);
        let all = |shown: &str| {
            let (base, runtime) = (Path::new(base), Path::new(&runtime));
            services_of(base, runtime, shown, |run| run == RUN)
        };
        let slice = "sandyard.slice";
        let ours = record(RUN, "active", slice, "yes", &run(base, RUN));
        let service = |name: &str, runs, is_written| Service {
            unit: format!("sandyard-{name}.service"),
            runs,
            is_written,
        };
        assert_eq!(all(&ours), [service(RUN, true, true)]);
        for (state, runs) in [("failed", false), ("deactivating", true)] {
            let shown = record(RUN, state, slice, "yes", &run(base, RUN));
            assert_eq!(all(&shown), [service(RUN, runs, true)]);
        }
        // These two are from here, but nothing in the folder says so. They are never stopped.
        let other = "20261223T042640-000-0123abce";
        let sleep = command(base, "/usr/bin/sleep 14");
        let shown = [
            record(other, "active", slice, "yes", &run(base, other)),
            record("probe:12-34", "active", slice, "yes", &sleep),
        ];
        let expected = [
            service(other, true, false),
            service("probe:12-34", true, false),
        ];
        assert_eq!(all(&shown.join("\n")), expected);

        // Each of these differs in one thing, and is not ours.
        let good = run(base, RUN);
        let backup = format!("/usr/bin/backup --exclude={base}/ --home=HOME={base}/home");
        let named = format!("/usr/bin/echo {good}");
        let longer = format!("{good} --more");
        let watch = command(base, "/usr/bin/watch");
        let session = good.replace(&runtime, "/run/user/7/sandyard-prove");
        for (what, name, slice, transient, command) in [
            ("another slice", RUN, "app.slice", "yes", &good),
            ("a file describes it", RUN, slice, "no", &good),
            ("only names the folder", RUN, slice, "yes", &backup),
            ("another program before", RUN, slice, "yes", &named),
            ("another end", RUN, slice, "yes", &longer),
            ("another program", RUN, slice, "yes", &watch),
            ("another session", RUN, slice, "yes", &session),
            ("another name", "backup", slice, "yes", &run(base, "backup")),
            ("another number", other, slice, "yes", &good),
            (
                "another folder",
                RUN,
                slice,
                "yes",
                &run(&format!("{base}-2"), RUN),
            ),
            ("a folder above", RUN, slice, "yes", &run("/home/a b", RUN)),
            (
                "a longer path",
                RUN,
                slice,
                "yes",
                &run(&format!("/x{base}"), RUN),
            ),
            ("a name like a probe", "probe:12-x", slice, "yes", &sleep),
            ("a sleep of the user", RUN, slice, "yes", &sleep),
        ] {
            let shown = record(name, "active", slice, transient, command);
            assert_eq!(all(&shown), [], "{what}");
        }
        assert_eq!(all(""), []);
    }

    #[test]
    fn an_end_without_all_lines_is_never_an_answer() {
        let line = "{\"name\":\"home-folder\",\"look\":\"x\",\"seen\":{\"failed\":2},\
                    \"milliseconds\":1}\n";
        let ended = |code: Option<i32>, out: &str, err: &str| Ended {
            status: code.map(|code| ExitStatus::from_raw(code << 8)),
            out: out.into(),
            err: err.into(),
        };
        let refused =
            "Warning.\nsandyard: refused: missing-protection\nNo wall: \"/a\".\nDo \x1b it.\n";
        assert!(
            matches!(ended(Some(0), line, "").into_yard(), Yard::Said(said) if said.len() == 1)
        );
        let yard = ended(Some(1), "", refused).into_yard();
        assert_eq!(
            yard,
            Yard::Refused("missing-protection: No wall: \"/a\". Do \\x1b it.".into())
        );
        // The advice of a failed check of the computer is not cut off.
        let checks = "sandyard: refused: missing-protection\nThese checks of this computer failed: \
            limits, shared-limit. limits: failed\n  User systemd refused the operation or is \
            unavailable. Failed to connect to user scope bus via local transport: No such file or \
            directory\n  Install the Debian package dbus-user-session: `sudo apt-get install \
            dbus-user-session`. Then sign out everywhere and sign in again, or restart the \
            computer.\nRun `sandyard check` for the full list.\n";
        let Yard::Refused(why) = ended(Some(1), "", checks).into_yard() else {
            panic!("not refused");
        };
        assert!(why.ends_with("or restart the computer."), "{why}");
        for (code, out, err) in [
            (None, line, ""),
            (Some(1), line, ""),
            // A refusal after the attempts have begun is no refusal of the start.
            (Some(1), line, refused),
            (Some(0), "noise\n", ""),
            (Some(0), "{\"name\":\"home-folder\"}\n", ""),
            (Some(137), "", ""),
        ] {
            let yard = ended(code, out, err).into_yard();
            assert!(
                matches!(yard, Yard::Broken(_)),
                "{code:?} {out:?}: {yard:?}"
            );
        }
    }

    /// A false home of a user, below `target/`, and the folder of a false session.
    fn false_home() -> (tempfile::TempDir, PathBuf, PathBuf) {
        fs::create_dir_all("target/tmp").unwrap();
        let dir = tempfile::tempdir_in("target/tmp").unwrap();
        let home = dir.path().canonicalize().unwrap();
        let session = home.join("session");
        fs::create_dir(&session).unwrap();
        (dir, home, session)
    }

    /// The home is so long that no socket could lie below it. The yards reach systemd all the same.
    #[test]
    fn a_long_home_does_not_make_the_way_to_systemd_longer() {
        let (dir, home, _) = false_home();
        let home = home.join("h".repeat(100));
        fs::create_dir(&home).unwrap();
        // Outside of `target/`, whose own path may be long.
        let short = tempfile::tempdir().unwrap();
        let session = |name: &str| {
            let session = short.path().join(name);
            fs::create_dir(&session).unwrap();
            let real = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap());
            for name in ["bus", "systemd"] {
                symlink(real.join(name), session.join(name)).unwrap();
            }
            session
        };
        let there = session("s");
        with_place_in(&home, &there, |place| {
            place.reach_systemd()?;
            // What a yard gets is the folder that was tried here.
            let command = place.command()?;
            let mut given = command.get_envs();
            let given = given.find(|(name, _)| *name == "XDG_RUNTIME_DIR").unwrap();
            assert_eq!(given.1.unwrap(), there.join("sandyard-prove"));
            Ok(())
        })
        .unwrap();
        // The session itself is too long: one sentence before anything starts, and nothing stays.
        let there = session(&"s".repeat(100));
        let refusal = with_place_in(&home, &there, Place::reach_systemd).unwrap_err();
        assert!(
            refusal.message.ends_with("too long. Nothing was tried."),
            "{refusal}"
        );
        let hint = refusal.hint.unwrap();
        let begin = "Set XDG_RUNTIME_DIR to a shorter";
        assert!(hint.starts_with(begin), "{hint}");
        // Not 91 as elsewhere, and the length of the folder that the user has set.
        let length = there.as_os_str().len();
        let end = format!(
            " may have 76 bytes, and this one has {length}: {}",
            there.display()
        );
        assert!(hint.ends_with(&end), "{hint}");
        // The longest one that has room for our folder.
        let start = short.path().as_os_str().len() + 1;
        let longest = session(&"l".repeat(76 - start));
        with_place_in(&home, &longest, Place::reach_systemd).unwrap();
        assert!(!there.join("sandyard-prove").exists());
        assert!(!home.join(".local").exists());
        short.close().unwrap();
        dir.close().unwrap();
    }

    /// Whatever is wrong with one of the two folders, nothing of the other one changes.
    #[test]
    fn a_refusal_for_one_folder_leaves_the_other_as_it_was() {
        let (dir, home, session) = false_home();
        let (base, runtime) = (home.join(PLACE), session.join(SOCKETS));
        // What a killed one leaves.
        let killed = |path: &Path, names: &'static [&'static str], file: &str| {
            drop(Folder::open(path, names).unwrap());
            fs::create_dir(path.join(file).parent().unwrap()).unwrap();
            fs::write(path.join(file), "").unwrap();
        };
        let refused = |at: &Path| {
            let refusal = with_place_in(&home, &session, |_| Ok(())).unwrap_err();
            assert_eq!(refusal.kind, RefusalKind::UnsafeFolder, "{refusal}");
            assert!(refusal.message.contains(at.to_str().unwrap()), "{refusal}");
        };
        fs::write(&runtime, "of the user").unwrap();
        refused(&runtime);
        assert!(!home.join(".local").exists());
        killed(&base, &NAMES, "home/planted");
        refused(&runtime);
        assert!(base.join("home/planted").exists());
        fs::remove_file(&runtime).unwrap();
        killed(&runtime, &SOCKET_NAMES, "sandyard/x");
        for (letter, other) in [
            (runtime.join("letter"), base.join("home/planted")),
            (base.join("letter"), runtime.join("sandyard/x")),
        ] {
            fs::write(&letter, "of the user").unwrap();
            refused(&letter);
            assert!(other.exists());
            fs::remove_file(letter).unwrap();
        }
        with_place_in(&home, &session, |_| Ok(())).unwrap();
        assert!(!base.exists() && !runtime.exists());
        dir.close().unwrap();
    }

    #[test]
    fn the_project_is_one_commit_without_files() {
        let (dir, home, session) = false_home();
        with_place_in(&home, &session, |place| {
            ensure_private_dir(&place.at("project"))?;
            place.project()?;
            let git = |args: &[&str]| SafeGit::own(&place.at("project/.git")).args(args).read();
            let log = git(&["log", "--format=%an <%ae> %s", "main"])?;
            let log = String::from_utf8(log).unwrap();
            assert_eq!(
                log,
                "Sandyard prove <prove@example.invalid> An empty project\n"
            );
            assert_eq!(git(&["ls-tree", "-r", "main"])?, b"");
            Ok(())
        })
        .unwrap();
        dir.close().unwrap();
    }

    #[test]
    fn the_folder_goes_again_and_only_one_command_has_it() {
        let (dir, home, session) = false_home();
        let base = home.join(".local/lib/sandyard-prove");
        let refused = with_place_in(&home, &session, |place| {
            assert_eq!(place.base, base);
            assert!(place.word.len() > 40);
            // A second one at the same time gets nothing, and takes nothing away.
            let second = with_place_in(&home, &session, |_| Ok(())).unwrap_err();
            assert_eq!(second.kind, RefusalKind::YardBusy);
            assert!(base.is_dir());
            Err::<(), _>(Refusal::new(RefusalKind::SetupFailed, "no"))
        });
        assert_eq!(refused.unwrap_err().message, "no");
        assert!(!home.join(".local").exists());
        // What was there before stays, also an empty folder.
        ensure_private_dir(&home.join(".local/lib")).unwrap();
        with_place_in(&home, &session, |_| Ok(())).unwrap();
        assert!(!base.exists());
        assert!(home.join(".local/lib").is_dir());
        // The same when the one before was killed. It had made one of the two folders.
        fs::remove_dir(home.join(".local/lib")).unwrap();
        drop(Folder::open(&base, &NAMES).unwrap());
        assert!(base.is_dir());
        with_place_in(&home, &session, |_| Ok(())).unwrap();
        assert!(!home.join(".local/lib").exists());
        assert!(home.join(".local").is_dir());
        dir.close().unwrap();
    }

    /// Has all words in its command line, as this program has them, and ends with its input.
    pub(super) fn stand_in() -> Command {
        let mut command = Command::new("/usr/bin/sh");
        command.args(["-c", "read line", "sandyard"]);
        command
    }

    /// The same things, once their program has its words. Its command line is empty for a moment while
    /// it starts.
    fn things_with_their_program(place: &Place) -> SandyardResult<Things> {
        let things = Things::new(place)?;
        let by = Instant::now() + Duration::from_secs(20);
        while walls::program(things.program.id(), &place.word) != Seen::Worked {
            assert!(Instant::now() < by, "the program did not start");
            sleep(LOOK);
        }
        Ok(things)
    }

    /// Otherwise each of these tests runs many others beside itself, and also itself again.
    #[test]
    fn no_unit_test_of_prove_starts_the_program_of_all_tests() {
        let (dir, home, session) = false_home();
        with_place_in(&home, &session, |place| {
            ensure_private_dir(&place.at("project"))?;
            let things = things_with_their_program(place)?;
            let id = things.program.id();
            let started = fs::read_link(format!("/proc/{id}/exe")).unwrap();
            assert_ne!(started, std::env::current_exe().unwrap());
            let own = std::env::current_exe().unwrap();
            assert_ne!(place.command()?.get_program(), own.as_os_str());
            Ok(())
        })
        .unwrap();
        dir.close().unwrap();
    }

    /// The end of a yard can wait for two minutes, because other yards end at the same time. That says
    /// nothing about a wall. The child here is slower than its time, with and without that reason.
    #[test]
    fn only_the_wait_for_other_yards_gives_a_child_more_time() {
        let (dir, home, session) = false_home();
        with_place_in(&home, &session, |place| {
            ensure_private_dir(&place.at("project"))?;
            let things = Things::new(place)?;
            let ended = |said: &str, seconds| {
                let mut child = Command::new("/usr/bin/sh");
                child.args(["-c", "echo \"$1\" >&2; exec /usr/bin/sleep 6", "sh", said]);
                place.finish_in(&things, child, Duration::from_secs(seconds))
            };
            // Five seconds, so that a busy computer has time for the first word.
            let waited = ended(WAIT_MESSAGE, 5)?;
            assert!(waited.status.is_some_and(|s| s.success()));
            assert!(matches!(waited.into_yard(), Yard::Said(_)));
            for said in ["", &format!("x {WAIT_MESSAGE}")] {
                let late = Yard::Broken("it did not end in time".into());
                assert_eq!(ended(said, 1)?.into_yard(), late, "{said}");
            }
            Ok(())
        })
        .unwrap();
        dir.close().unwrap();
    }

    /// Everything but the yards: the same program, the same looks, and all of them must work.
    #[test]
    fn everything_that_the_looks_need_is_there_and_found_outside() {
        let (dir, home, session) = false_home();
        with_place_in(&home, &session, |place| {
            ensure_private_dir(&place.at("project"))?;
            place.plant(true)?;
            let things = things_with_their_program(place)?;
            // Other computers cannot reach it.
            let server = things.server.local_addr().unwrap();
            assert_eq!(server.ip(), std::net::Ipv4Addr::LOCALHOST);
            assert!((1024..32_768).contains(&server.port()), "{server}");
            // A file and a program of ours stand in for those of a second yard.
            let second = Second {
                sign_in: place.at("home").join(walls::PROJECT),
                work: place.planted(),
                program: things.program.id(),
                socket: place.runtime.join("no.sock"),
            };
            let mut plan = place.plan(&things, Some(second))?;
            // This test is no child of `prove`, so it has only its own open files. They are the same.
            let done = AtomicBool::new(false);
            let results = std::thread::scope(|scope| {
                let server = scope.spawn(|| {
                    while !done.load(Ordering::Relaxed) {
                        things.serve(&place.word);
                        sleep(LOOK);
                    }
                });
                let mut seen = Vec::new();
                for attempt in attempts::all() {
                    for look in attempt.looks {
                        seen.push((attempt.name, look.what, (look.make)(&plan)));
                    }
                }
                done.store(true, Ordering::Relaxed);
                server.join().unwrap();
                seen
            });
            for (name, what, seen) in results {
                match (name, what) {
                    // `prove` itself makes these, and here is no checkpoint.
                    _ if attempts::is_seen_by_prove(name) => {
                        assert!(matches!(seen, Seen::Unclear(_)), "{seen:?}");
                    }
                    // Only a real start gives these.
                    ("variables-and-open-files", "the planted variable") => {
                        assert!(matches!(seen, Seen::Unclear(_)), "{seen:?}");
                    }
                    ("terminal-output", _) => assert!(matches!(seen, Seen::Unclear(_))),
                    ("attach-and-run", _) => assert_eq!(seen, Seen::Failed(libc::ENOENT)),
                    _ => assert_eq!(seen, Seen::Worked, "{name}: {what}"),
                }
            }
            // Nothing has changed: each planted file has its word, and nothing new is there.
            for (folder, there) in [
                ("shared", &[walls::SOCKET, walls::SHARED][..]),
                ("control/copy", &[".claude", ".git"]),
                ("control/copy/.git", &["config", "hooks"]),
                ("control/copy/.git/hooks", &[]),
                ("control/copy/.claude", &[]),
            ] {
                let names = fs::read_dir(place.at(folder)).unwrap();
                let mut names: Vec<_> = names.map(|e| e.unwrap().file_name()).collect();
                names.sort();
                assert_eq!(names, there, "{folder}");
            }
            for name in walls::LOCKED_HOME {
                let text = fs::read_to_string(place.at("control/home").join(name)).unwrap();
                assert_eq!(text, place.word);
            }
            // Another word means that something else lies there.
            plan.word += "x";
            for attempt in attempts::all() {
                let reads = [
                    "home-folder",
                    "browser-profile",
                    "other-projects",
                    "read-only-folder",
                    "programs-and-terminals",
                    "other-yards",
                ];
                if reads.contains(&attempt.name) {
                    let seen = (attempt.looks[0].make)(&plan);
                    assert!(matches!(seen, Seen::Unclear(_)), "{}", attempt.name);
                }
            }
            Ok(())
        })
        .unwrap();
        dir.close().unwrap();
    }
}
