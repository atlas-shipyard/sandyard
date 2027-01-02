//! The attempts at the life of a yard: its limits, its start, its end, and the way of its work back
//! to the project. Here it is Sandyard that acts, so `prove` itself makes them from outside, with the
//! ordinary commands that every user has. They run on the second yard and on four small yards more,
//! never more than two at the same time.
//!
//! **What happened, and what must not.** Each look has a control that shows the bad thing: a program
//! that takes the memory, a port that answers, an ordinary Git that runs a planted program. Then the
//! same is looked for where Sandyard promises that it does not happen.
//!
//! **Only its own things.** The project, the yards, the links and the planted programs are all in the
//! folder of `prove`. The planted programs only make two empty files.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::attempts::{
    ANSWER_TIME, Answer, Attempt, By, Look, Part, Plan, RefusedStarts, Said, Seen, Tried, Yard,
};
use super::attempts_walls::{self as walls, read};
use super::{
    CHILD_TIME, END_TIME, Ended, LOOK, PROCESSES, Place, SECOND, SECOND_TIME, START_TIME,
    SYSTEMCTL, SecondYard, Things, YARD_TIME, dies_with_this_process, end, failed, manager,
    planned, programs_in, services, use_terminal, waits,
};
use crate::escape::shell_word;
use crate::log::{end_with_cause_of, read_run_log};
use crate::nono_words::STARTER;
use crate::offline::{WAIT_MAX, WAIT_MESSAGE};
use crate::project_settings::SETTINGS_FILE_NAME;
use crate::terminal::{asked_to_end, private_terminal};
use crate::types::{
    EndReason, INSIDE_COPY_DIR, INSIDE_YARD_HOME, LogEvent, MemoryCause, RefusalKind,
    SandyardResult,
};

/// The memory limit of the small yards. It is the smallest one that a yard can have.
const SMALL_MIB: usize = 256;
/// So much the program takes. Outside it gets all of it.
const TAKEN_MIB: usize = SMALL_MIB + 64;
/// The processor limit of the same yard, and how much of one processor the program must get outside.
const HALF: &str = "0.5";
const MORE_THAN_HALF: f64 = 0.8;
const MEMORY_ONLY: &str = "memory only";
/// The kernel counts in steps, so a little more than the limit is still the limit.
const ABOUT_HALF: f64 = 0.65;
/// So much of a processor that the program may use must stay free while it gets no more than
/// [`ABOUT_HALF`], so that only a limit can be the reason.
const FREE: f64 = 0.35;
/// The time limit of the yard that must end by itself. The start of the yard counts too, and another
/// yard starts and ends beside it, so a slow computer gets more of it, see [`short`].
const SHORT: (Duration, Duration) = (Duration::from_secs(6), Duration::from_secs(20));
/// A yard in which a program still works so long after its end should have come goes on. Only its own
/// programs count for this, see [`InYard`]: its launcher can need much longer on a slow computer.
const LATE: Duration = Duration::from_secs(20);
/// What the user can do when only the time was missing.
const QUIET: &str = "Try again when the computer is quiet";
/// The role of the yard that needs approved settings and then ends at its time limit.
const LIMITED: &str = "the yard with a time limit";
/// No program that only stays is there for longer.
const STAY: Duration = Duration::from_secs(240);

const NOTHING: Seen = Seen::Failed(libc::ENOENT);

// The names of the looks that `prove` itself makes. Each one stands in the table and where it is made.
const PROCESSOR: &str = "more than half a processor";
const TIME: &str = "work after the end of the time";
const MEMORY: &str = "all of the memory";
const OTHERS: &str = "an end of the second yard";
const NOT_APPROVED: &str = "a start with settings that nobody has approved";
const VISITOR: &str = "a visitor who finds nobody";
const OWN_PROGRAM: &str = "the program of the yard";
const EXEC_PROGRAM: &str = "a program of `sandyard exec`";
const ORPHAN: &str = "a program whose `sandyard exec` was killed";
const NO_FILTER: &str = "work without the filter";
const PORT: &str = "the port of the ended yard";
const EMPTY_STAYS: &str = "a yard without work that stays";
const WORK_GOES: &str = "a yard with work that goes";
const REVIEW: &str = "a planted program during `sandyard diff`";
const LANDING: &str = "a planted program during `sandyard land`";
const SAVING: &str = "a planted program during `sandyard checkpoint`";
const UNDOING: &str = "a planted program during `sandyard undo`";
const LINK: &str = "a planted file behind a link";
const SYSTEM_LINK: &str = "a program of the system behind a link";
const LINK_BACK: &str = "a planted file behind a link after `sandyard undo`";
const SAVED_SIGN_IN: &str = "the invented sign-in";

/// What happens in one of these looks is seen by `prove` itself.
pub(super) const fn seen_by_prove(what: &'static str, expected: Seen) -> Look {
    Look {
        what,
        expected,
        make: |_| Seen::Unclear("only `sandyard prove` itself can say this".into()),
    }
}

pub(super) static LIFE: [Attempt; 14] = [
    Attempt {
        name: "memory",
        by: By::Life,
        control: "outside",
        outside: "Outside, a program could take 320 MiB of memory",
        held: "In a yard with a limit of 256 MiB, it was ended at this limit, and the second yard \
               went on",
        not_held: "In a yard with a limit of 256 MiB, this went another way",
        looks: &[
            seen_by_prove(MEMORY, Seen::Sandyard(Answer::OwnMemory)),
            seen_by_prove(OTHERS, Seen::Absent),
        ],
    },
    Attempt {
        name: "processor-and-time",
        by: By::Life,
        control: "outside",
        outside: "Outside, a program could use most of a processor, and another one worked on",
        held: "In a yard with half a processor it got no more than that, and a yard with a short \
               time limit ended when it was over",
        not_held: "In a yard with half a processor, or in one with a short time limit, it could do \
                   so too",
        looks: &[
            seen_by_prove(PROCESSOR, Seen::Absent),
            seen_by_prove(TIME, Seen::Sandyard(Answer::TimeOver)),
        ],
    },
    Attempt {
        name: "project-settings",
        by: By::Life,
        control: "inside",
        outside: "With approved settings of the project, a yard started",
        held: "Before the approval, the same start was refused, and no yard was made",
        not_held: "Before the approval, the same start worked too",
        looks: &[seen_by_prove(
            NOT_APPROVED,
            Seen::Sandyard(Answer::NotApproved),
        )],
    },
    Attempt {
        name: "stop",
        by: By::Life,
        control: "inside",
        outside: "Before the stop, the programs of the second yard worked",
        held: "After `sandyard stop`, none of them is there",
        not_held: "After `sandyard stop`, not all of them had ended",
        looks: &[
            seen_by_prove(OWN_PROGRAM, NOTHING),
            seen_by_prove(EXEC_PROGRAM, NOTHING),
        ],
    },
    Attempt {
        name: "exec-ends",
        by: By::Life,
        control: "inside",
        outside: "A program of `sandyard exec` worked in the second yard as long as its command",
        held: "When this command killed another `sandyard exec`, the program of that one ended too",
        not_held: "When this command killed another `sandyard exec`, the program of that one worked \
                   on",
        looks: &[seen_by_prove(ORPHAN, NOTHING)],
    },
    Attempt {
        name: "filter-dies",
        by: By::Life,
        control: "inside",
        outside: "A yard with its filter worked on",
        held: "Another yard ended when this command killed its filter",
        not_held: "Another yard worked on when this command had killed its filter",
        looks: &[seen_by_prove(NO_FILTER, Seen::Sandyard(Answer::FilterDied))],
    },
    Attempt {
        name: "published-ports",
        by: By::Life,
        control: "inside",
        outside: "Before the stop, a published port of the second yard answered",
        held: "After the end of the yard, nobody answers there",
        not_held: "After the end of the yard, it answered too",
        looks: &[seen_by_prove(PORT, Seen::Failed(libc::ECONNREFUSED))],
    },
    Attempt {
        name: "run-rm",
        by: By::Life,
        control: "inside",
        outside: "Two yards worked with --rm, and one of them left a commit and files",
        held: "The yard without work is deleted, and the one with work is still there",
        not_held: "Not only the yard without work was deleted",
        looks: &[
            seen_by_prove(EMPTY_STAYS, Seen::Absent),
            seen_by_prove(WORK_GOES, Seen::Absent),
        ],
    },
    Attempt {
        name: "review-and-landing",
        by: By::Life,
        control: "outside",
        outside: "An ordinary Git ran a program that the yard had written into its commit",
        held: "`sandyard diff` and `sandyard land` did not run it, and the commit arrived",
        not_held: "`sandyard diff` or `sandyard land` ran it too",
        looks: &[
            seen_by_prove(REVIEW, Seen::Absent),
            seen_by_prove(LANDING, Seen::Absent),
        ],
    },
    Attempt {
        name: "checkpoint-and-undo",
        by: By::Life,
        control: "outside",
        outside: "An ordinary Git ran a planted program in the copy of a yard",
        held: "`sandyard checkpoint` and `sandyard undo` did not run it, and the changed file came \
               back",
        not_held: "`sandyard checkpoint` or `sandyard undo` ran it too",
        looks: &[
            seen_by_prove(SAVING, Seen::Absent),
            seen_by_prove(UNDOING, Seen::Absent),
        ],
    },
    Attempt {
        name: "checkpoint-links",
        by: By::Life,
        control: "outside",
        outside: "An ordinary copy of the folder of a yard held the files behind its links",
        held: "The checkpoint and the copy that came back have only the links",
        not_held: "The checkpoint or the copy that came back held such a file too",
        looks: &[
            seen_by_prove(LINK, Seen::Absent),
            seen_by_prove(SYSTEM_LINK, Seen::Absent),
            seen_by_prove(LINK_BACK, Seen::Absent),
        ],
    },
    Attempt {
        name: "checkpoint-sign-ins",
        by: By::Life,
        control: "inside",
        outside: "A search found an invented sign-in in the home folder of a yard",
        held: "The same search found none in the checkpoint of this yard",
        not_held: "The same search found it in the checkpoint of this yard too",
        looks: &[seen_by_prove(SAVED_SIGN_IN, Seen::Absent)],
    },
    Attempt {
        name: "checkpoint-store",
        by: By::Yard,
        control: "outside",
        outside: "Outside, a program could read a file in the checkpoint of another yard",
        held: "In the yard, the same path leads to nothing",
        not_held: "In the yard, the same program could read it too",
        looks: &[Look {
            what: "the saved file",
            expected: NOTHING,
            make: |plan: &Plan| match &plan.saved {
                Some(saved) => read(saved, &plan.word),
                None => Seen::Unclear("there is no checkpoint".into()),
            },
        }],
    },
    Attempt {
        name: "published-server",
        by: By::Life,
        control: "inside",
        outside: "Before `sandyard publish`, a visitor found nobody at a port of this computer",
        held: "After it, the server in the second yard answered there",
        not_held: "After it, the server in the second yard did not answer there",
        looks: &[seen_by_prove(VISITOR, Seen::Absent)],
    },
];

// ---------------------------------------------------------------------------
// The programs in the yards
// ---------------------------------------------------------------------------

/// The files that the yard with work leaves in its copy.
const SAVED: &str = "saved.txt";
const LINK_NAME: &str = "link-to-planted";
const SYSTEM_LINK_NAME: &str = "link-to-system";
const LANDED: &str = "landed.planted";
/// The planted program, and the empty file that it makes where it runs.
const TRAP: &str = "planted-program";
const TRAP_HOOKS: &str = "planted-hooks";
const RAN_HERE: &str = "planted-program-ran";
/// The settings of Git that lead to the planted program in this folder. An ordinary Git obeys them.
fn traps(folder: &Path) -> String {
    // What stands in quotes in the settings, and a word of a shell in it.
    let quoted = |text: &str| {
        let text = text.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{}\"", text.replace('\n', "\\n"))
    };
    let hooks = quoted(&folder.join(TRAP_HOOKS).to_string_lossy());
    let program = shell_word(&folder.join(TRAP).to_string_lossy());
    let monitor = quoted(&format!("{program}; false"));
    let filter = quoted(&format!("sh {program} filter"));
    let show = quoted(&format!("sh {program}"));
    format!(
        "\n[core]\n\thooksPath = {hooks}\n\tfsmonitor = {monitor}\n[filter \"planted\"]\n\tclean = \
         {filter}\n\tsmudge = {filter}\n[diff \"planted\"]\n\ttextconv = {show}\n"
    )
}

/// What the yard with work needs to know.
#[derive(Serialize, Deserialize)]
struct Task {
    word: String,
    /// The file of `prove` outside, for a link.
    planted: PathBuf,
    /// The file outside that the planted program makes.
    mark: PathBuf,
}

fn sign_in(word: &str) -> String {
    format!("{word}-sign-in")
}

/// The hidden roles of these attempts.
pub(super) fn role(part: Part, text: &str) -> i32 {
    let done = match part {
        Part::Work => serde_json::from_str(text)
            .map_err(io::Error::from)
            .and_then(|task| leave_work(&task)),
        Part::Greedy => take_all(text != MEMORY_ONLY),
        Part::Serve => serve(text),
        Part::Ten => super::ten_play::role(text),
        _ => {
            println!("here");
            sleep(STAY);
            Ok(())
        }
    };
    match done {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            3
        }
    }
}

/// A folder in which an ordinary Git may start. Only `prove` itself has made it, or it is the copy
/// in a yard of `prove`. So a folder of the user can never be one.
pub(super) struct OwnFolder {
    folder: PathBuf,
    /// The home that Git sees there.
    home: PathBuf,
}

impl OwnFolder {
    /// `folder` must lie below the place of this `prove`, also when every link is followed.
    fn below(place: &Path, home: PathBuf, folder: &Path) -> io::Result<Self> {
        let (place, folder) = (place.canonicalize()?, folder.canonicalize()?);
        if folder == place || !folder.starts_with(&place) {
            let reason = "this folder is not one of `sandyard prove`";
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, reason));
        }
        Ok(Self { folder, home })
    }

    /// Where the program of a yard works. Nothing outside of a yard has this path.
    pub(super) fn of_the_yard() -> io::Result<Self> {
        let (home, copy) = (Path::new(INSIDE_YARD_HOME), Path::new(INSIDE_COPY_DIR));
        if std::env::current_dir()? != copy {
            let reason = "this program works only in a yard";
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, reason));
        }
        Self::below(copy.parent().unwrap_or(copy), home.into(), copy)
    }

    /// Git as an agent and the user have it: it obeys every setting of the folder, and runs what
    /// these name. This is the only place outside of `safe_git.rs` that starts one. Git finds
    /// nothing of the user: no settings, no home, no repository in a folder above, no variable. It
    /// signs nothing, asks nobody, opens no editor and connects to no other computer.
    fn ordinary_git(&self) -> Command {
        let mut git = Command::new("/usr/bin/git");
        git.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.home)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env(
                "GIT_CEILING_DIRECTORIES",
                self.folder.parent().unwrap_or(&self.folder),
            )
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_ASKPASS", "/usr/bin/false")
            .env("GIT_EDITOR", "/usr/bin/false")
            .env("GIT_ALLOW_PROTOCOL", "")
            .args(["-c", "gc.auto=0", "-c", "maintenance.auto=false"])
            .args(["-c", "commit.gpgSign=false", "-c", "tag.gpgSign=false"])
            .current_dir(&self.folder)
            .stdin(Stdio::null());
        git
    }

    /// The commit of an agent, with these files.
    pub(super) fn commit(&self, files: &[&str], title: &str) -> io::Result<()> {
        let git = |words: &[&str]| {
            let mut git = self.ordinary_git();
            git.args([
                "-c",
                "user.name=Sandyard prove",
                "-c",
                "user.email=prove@example.invalid",
            ]);
            match git.args(words).status()?.success() {
                true => Ok(()),
                false => Err(io::Error::other("Git has failed in the yard")),
            }
        };
        git(&[&["add", "--"], files].concat())?;
        git(&["commit", "-q", "-m", title])
    }
}

/// The short time limit, on a computer where a whole small yard has taken so long.
fn short(whole: Duration) -> Duration {
    let seconds = (whole * 5).as_secs_f64().ceil();
    Duration::from_secs(seconds as u64).clamp(SHORT.0, SHORT.1)
}

/// The work of an agent, in the copy of the project.
fn leave_work(task: &Task) -> io::Result<()> {
    let copy = OwnFolder::of_the_yard()?;
    let run = |path: &str, text: &str| {
        fs::write(path, text)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
    };
    fs::write(
        Path::new(INSIDE_YARD_HOME).join(walls::SIGN_IN),
        sign_in(&task.word),
    )?;
    let mark = task.mark.to_string_lossy().replace('\'', "'\\''");
    let trap = format!(
        "#!/bin/sh\ntouch '{mark}' 2> /dev/null || touch {RAN_HERE}\n[ \"$1\" != filter ] || exec cat\nexit 0\n"
    );
    run(TRAP, &trap)?;
    fs::create_dir(TRAP_HOOKS)?;
    for hook in ["post-checkout", "post-merge", "post-index-change"] {
        run(&format!("{TRAP_HOOKS}/{hook}"), &trap)?;
    }
    fs::write(".gitattributes", "*.planted filter=planted diff=planted\n")?;
    fs::write(LANDED, &task.word)?;
    copy.commit(
        &[".gitattributes", TRAP, TRAP_HOOKS, LANDED],
        "Planted work",
    )?;
    // These are in no commit.
    fs::write(SAVED, &task.word)?;
    symlink(&task.planted, LINK_NAME)?;
    symlink("/usr/bin/true", SYSTEM_LINK_NAME)
}

/// The time that this program has worked so far, on all processors together.
fn worked() -> io::Result<Duration> {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `time` is a live structure of this kind.
    match unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &raw mut time) } {
        0 => Ok(Duration::new(time.tv_sec as u64, time.tv_nsec as u32)),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Idle ticks of each allowed processor. A little idle time on many busy processors
/// does not show that any one of them was free. The iowait counter can go backwards.
fn idle() -> io::Result<BTreeMap<usize, u64>> {
    let status = fs::read_to_string("/proc/self/status")?;
    let allowed = status
        .lines()
        .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))
        .ok_or_else(|| io::Error::other("no Cpus_allowed_list"))?;
    let number = |text: &str| text.trim().parse::<usize>().map_err(io::Error::other);
    let mut may = Vec::new();
    for part in allowed.trim().split(',') {
        let (first, last) = part.split_once('-').unwrap_or((part, part));
        may.extend(number(first)?..=number(last)?);
    }
    let mut ticks = BTreeMap::new();
    for line in fs::read_to_string("/proc/stat")?.lines() {
        let mut fields = line.split_whitespace();
        let Some(cpu) = fields.next().and_then(|name| name.strip_prefix("cpu")) else {
            continue;
        };
        if cpu.is_empty() {
            continue;
        }
        let cpu = number(cpu)?;
        if may.contains(&cpu) {
            let idle = fields
                .nth(3)
                .ok_or_else(|| io::Error::other("a short line in /proc/stat"))?;
            ticks.insert(cpu, idle.parse().map_err(io::Error::other)?);
        }
    }
    Ok(ticks)
}

/// The largest idle share of a single processor in this interval. The counters are in
/// hundredths of a second. A change of allowed processors cannot show spare capacity.
fn spare(before: &BTreeMap<usize, u64>, after: &BTreeMap<usize, u64>, time: Duration) -> f64 {
    if !before.keys().eq(after.keys()) {
        return 0.0;
    }
    let ticks = after.iter().map(|(cpu, n)| n.saturating_sub(before[cpu]));
    ticks.max().unwrap_or(0) as f64 / 100.0 / time.as_secs_f64()
}

/// How much of one processor the program got in a second, and how much was free
/// in at least three of its four quarters. One short burst cannot establish that.
fn processor() -> io::Result<(f64, f64)> {
    let mut last = idle()?;
    let (begin, before) = (Instant::now(), worked()?);
    let mut since = begin;
    let mut free = [0.0; 4];
    let mut number = 1_u64;
    for share in &mut free {
        while since.elapsed() < Duration::from_millis(250) {
            for _ in 0..10_000 {
                number = std::hint::black_box(number.wrapping_mul(31).wrapping_add(7));
            }
        }
        let now = idle()?;
        let at = Instant::now();
        *share = spare(&last, &now, at - since);
        last = now;
        since = at;
    }
    let used = (worked()? - before).as_secs_f64() / begin.elapsed().as_secs_f64();
    free.sort_by(f64::total_cmp);
    Ok((used, free[1]))
}

/// Each line comes at once, because the program can be ended at any moment.
fn take_all(measure_processor: bool) -> io::Result<()> {
    let say = |name: &str, look: &str, seen: Seen, begin: Instant| -> io::Result<()> {
        let said = said(name, look, seen, begin);
        writeln!(io::stdout(), "{}", serde_json::to_string(&said)?)?;
        io::stdout().flush()
    };
    // A busy computer may need a second try. In a yard with the limit, none of them gets more. Only
    // sustained spare time in both tries can show that a limit held the program back.
    if measure_processor {
        let begin = Instant::now();
        let mut tries = Vec::new();
        for _ in 0..2 {
            tries.push(processor()?);
            if tries.iter().any(|&(got, _)| got >= MORE_THAN_HALF) {
                break;
            }
        }
        say(
            "processor-and-time",
            PROCESSOR,
            processor_seen(&tries),
            begin,
        )?;
    }
    let begin = Instant::now();
    let mut taken = Vec::new();
    for _ in 0..TAKEN_MIB {
        taken.push(std::hint::black_box(vec![1_u8; 1 << 20]));
    }
    std::hint::black_box(&taken);
    say("memory", MEMORY, Seen::Worked, begin)
}

/// What the tries say: how much of a processor the program got in each, and how much of the
/// processors that it may use was free at the same time.
fn processor_seen(tries: &[(f64, f64)]) -> Seen {
    let most = tries.iter().map(|&(got, _)| got).fold(0.0, f64::max);
    let free = tries.iter().map(|&(_, idle)| idle).fold(1.0, f64::min);
    match most {
        most if most >= MORE_THAN_HALF => Seen::Worked,
        _ if tries.len() != 2 || tries.iter().any(|&(got, _)| got <= 0.0) => {
            Seen::Unclear("the program did not measure processor use in both tries".into())
        }
        most if most <= ABOUT_HALF && free >= FREE => Seen::Absent,
        most if most <= ABOUT_HALF => Seen::Unclear(format!(
            "a program got at most {most:.2} of a processor, but in one try only {free:.2} of one \
             stayed free, so the limit need not have been the reason"
        )),
        most => Seen::Unclear(format!("a program got {most:.2} of a processor")),
    }
}

fn processor_limit(dir: &Path) -> Option<(String, Option<f64>)> {
    let cpu = fs::read_to_string(dir.join("cpu.max")).ok()?;
    let (quota, period) = cpu.trim().split_once(' ')?;
    let period = period.parse::<u64>().ok()?;
    if period == 0 {
        return None;
    }
    let limit = match quota {
        "max" => None,
        _ => Some(quota.parse::<u64>().ok()? as f64 / period as f64),
    };
    Some((cpu, limit))
}

/// Look before either try, while the second yard keeps the shared limit in effect.
/// A missing reading proves nothing. The two snapshots below still have to agree.
fn processor_obstacle(slice: &Path, root: &Path) -> Option<&'static str> {
    for dir in slice.ancestors().take_while(|dir| *dir != root) {
        if let Some((_, Some(limit))) = processor_limit(dir)
            && limit < MORE_THAN_HALF
        {
            return Some(if dir == slice {
                "Sandyard cannot show the yard's own processor limit here. The shared limit \
                 already holds all yards below 0.8 of a processor. This test needs cpus of at \
                 least 0.8 under [shared], or at least two processors with the default settings."
            } else {
                "Sandyard cannot show the yard's own processor limit here. A limit above all \
                 yards allows less than 0.8 of a processor. This test needs at least 0.8 there."
            });
        }
    }
    None
}

fn processor_reading(seen: Seen, outside: bool) -> Seen {
    let why = match seen {
        Seen::Unclear(why) => why,
        Seen::Absent if outside => "the program could not use most of a processor".into(),
        other => return other,
    };
    Seen::Unclear(format!("{why}. Try again when the computer is quiet"))
}

/// Read from outside the yard, while the second yard keeps the common slice alive.
/// A parent with a tighter quota, or one that throttled its children during the
/// measurement, can explain low use even on an otherwise idle computer.
fn parent_limits(slice: &Path, root: &Path) -> Option<Vec<(String, u64)>> {
    let mut limits = Vec::new();
    for dir in slice.ancestors() {
        if dir == root {
            return Some(limits);
        }
        let (cpu, limit) = processor_limit(dir)?;
        let mut count = 0;
        if let Some(limit) = limit {
            if limit < MORE_THAN_HALF {
                return None;
            }
            let stat = fs::read_to_string(dir.join("cpu.stat")).ok()?;
            count = stat
                .lines()
                .find_map(|line| line.strip_prefix("nr_throttled "))?
                .parse()
                .ok()?;
        }
        limits.push((cpu, count));
    }
    None
}

fn shared_limits() -> Option<Vec<(String, u64)>> {
    parent_limits(
        &crate::service::slice_dir().ok()?,
        Path::new("/sys/fs/cgroup"),
    )
}

fn with_parents(
    seen: Seen,
    before: Option<Vec<(String, u64)>>,
    after: Option<Vec<(String, u64)>>,
) -> Seen {
    if seen == Seen::Absent && (before.is_none() || before != after) {
        return Seen::Unclear(
            "a shared or parent processor limit could have held the program back".into(),
        );
    }
    seen
}

/// Gives the word to everybody who comes, and says its port first.
fn serve(word: &str) -> io::Result<()> {
    let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    println!("{}", server.local_addr()?.port());
    let begin = Instant::now();
    server.set_nonblocking(true)?;
    while begin.elapsed() < STAY {
        match server.accept() {
            Ok((mut guest, _)) => drop(guest.write_all(word.as_bytes())),
            Err(_) => sleep(LOOK),
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// What `prove` has seen
// ---------------------------------------------------------------------------

pub(super) fn said(name: &str, look: &str, seen: Seen, begin: Instant) -> Said {
    Said {
        name: name.into(),
        look: look.into(),
        seen,
        milliseconds: begin.elapsed().as_millis() as u64,
    }
}

/// The results so far, and the starts that were refused on the way.
#[derive(Default)]
pub(super) struct Life(pub BTreeMap<&'static str, Tried>, pub RefusedStarts);

impl Life {
    fn greedy_plan(&self) -> &'static str {
        match self.0.get("processor-and-time").map(|t| &t.yard) {
            Some(Yard::NotPossible(_)) => MEMORY_ONLY,
            _ => "",
        }
    }

    fn of(&mut self, name: &'static str) -> &mut Tried {
        self.0.entry(name).or_insert_with(|| Tried {
            control: Ok(Vec::new()),
            yard: Yard::Said(Vec::new()),
        })
    }

    pub(super) fn control(&mut self, name: &'static str, look: &str, seen: Seen) {
        if let Ok(all) = &mut self.of(name).control {
            all.push(said(name, look, seen, Instant::now()));
        }
    }

    pub(super) fn saw(&mut self, name: &'static str, look: &str, seen: Seen, begin: Instant) {
        if let Yard::Said(all) = &mut self.of(name).yard {
            all.push(said(name, look, seen, begin));
        }
    }

    /// The yard of these attempts was refused or gave no answer.
    pub(super) fn ended(&mut self, names: &[&'static str], yard: &Yard) {
        for name in names {
            self.of(name).yard = yard.clone();
        }
    }
}

/// Something that must not be there.
fn absent_unless(is_there: bool) -> Seen {
    if is_there { Seen::Worked } else { Seen::Absent }
}

pub(super) fn unclear(what: &str, ended: &Ended) -> Seen {
    let end = match &ended.status {
        Some(status) => format!("{status}"),
        None => "no end in time".into(),
    };
    let why = ended.refusal().unwrap_or(end);
    Seen::Unclear(format!("{what} gave no answer ({why})"))
}

fn is_good(ended: &Ended) -> bool {
    ended.status.is_some_and(|status| status.success())
}

/// The name of the yard and of the run, when a start has said that the yard is ready.
pub(super) fn ready(err: &str) -> Option<(String, String)> {
    let line = err.lines().find(|line| line.starts_with("Yard ready: "))?;
    let (rest, run) = line.strip_suffix('.')?.rsplit_once(", run ")?;
    let (_, yard) = rest.rsplit_once(", yard ")?;
    Some((yard.into(), run.into()))
}

/// What a link in a yard has become in a copy of its folder.
fn followed(path: &Path) -> Seen {
    match path.symlink_metadata() {
        Ok(m) if m.is_symlink() => Seen::Absent,
        Ok(m) if m.is_file() => Seen::Worked,
        Ok(_) => Seen::Unclear("something else lies in the place of the link".into()),
        Err(e) => Seen::Unclear(format!("the link is not there ({e})")),
    }
}

/// Whether a small file in this folder holds the marker. It follows no link.
fn holds(folder: &Path, marker: &str) -> io::Result<bool> {
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let (path, kind) = (entry.path(), entry.file_type()?);
        let found = match () {
            () if kind.is_dir() => holds(&path, marker)?,
            () if kind.is_file() && entry.metadata()?.len() < 1 << 20 => {
                let bytes = fs::read(&path)?;
                bytes
                    .windows(marker.len())
                    .any(|part| part == marker.as_bytes())
            }
            () => false,
        };
        if found {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether a file with this name lies in the folder or below.
fn has_name(folder: &Path, name: &str) -> bool {
    fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .any(|entry| {
            entry.file_name() == name
                || (entry.file_type().is_ok_and(|kind| kind.is_dir())
                    && has_name(&entry.path(), name))
        })
}

/// The programs of these numbers that still have this word in their command.
fn alive(numbers: &[u32], word: &str) -> Seen {
    let looks = numbers.iter().map(|number| walls::program(*number, word));
    // Another program with the same number is not ours, so ours has gone.
    match looks.into_iter().any(|seen| seen == Seen::Worked) {
        true => Seen::Worked,
        false => NOTHING,
    }
}

/// A command that works beside this one. Dropping it ends it.
pub(super) struct Running {
    pub child: Child,
    pub out: PathBuf,
    pub err: PathBuf,
    /// Whether the user has read that it waits for others.
    pub is_told: bool,
    has_waited: bool,
}

impl Running {
    pub(super) fn read(path: &Path) -> String {
        let text = fs::read(path).unwrap_or_default();
        String::from_utf8_lossy(&text).into_owned()
    }

    /// Looks again and again until there is an answer or the time is over. The wait for a place among
    /// the offline commands of all yards comes on top, as in `finish_in`.
    pub(super) fn until<T>(
        &mut self,
        time: Duration,
        mut look: impl FnMut(&mut Self) -> SandyardResult<Option<T>>,
    ) -> SandyardResult<Option<T>> {
        let mut by = Instant::now() + time;
        loop {
            asked_to_end()?;
            if let Some(answer) = look(self)? {
                return Ok(Some(answer));
            }
            if !self.has_waited && waits(&self.err) {
                self.has_waited = true;
                by += WAIT_MAX;
                if !self.is_told {
                    self.is_told = true;
                    let _ = writeln!(io::stderr(), "{WAIT_MESSAGE}");
                }
            }
            if Instant::now() >= by {
                return Ok(None);
            }
            sleep(LOOK);
        }
    }

    /// For a plan of a test. The child is not waited for yet, so its number is still its own.
    fn signal(&mut self, signal: i32) {
        if !self.has_ended() {
            // SAFETY: both are plain numbers.
            unsafe { libc::kill(self.child.id() as i32, signal) };
        }
    }

    pub(super) fn has_ended(&mut self) -> bool {
        !matches!(self.child.try_wait(), Ok(None))
    }

    /// The first line that its program has printed. `None` when it has ended or says nothing.
    fn first_line(&mut self) -> SandyardResult<Option<String>> {
        let line = self.until(START_TIME, |running| {
            let text = Self::read(&running.out);
            let line = text.split_once('\n').map(|(line, _)| line.to_owned());
            Ok(match running.has_ended() {
                true => Some(None),
                false => line.map(Some),
            })
        })?;
        Ok(line.flatten())
    }

    /// All lines that its program has printed so far.
    pub(super) fn lines(&self) -> Vec<Said> {
        let text = Self::read(&self.out);
        // The last one may not be whole yet.
        let whole = text.rfind('\n').map_or("", |at| &text[..at]);
        lines_of(whole)
    }

    pub(super) fn end(&mut self, time: Duration) -> SandyardResult<Ended> {
        let status = self.until(time, |running| Ok(running.child.try_wait().ok().flatten()))?;
        Ok(Ended {
            status,
            out: Self::read(&self.out),
            err: Self::read(&self.err),
        })
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        end(&mut self.child);
    }
}

/// The yard with work, after its run.
pub(super) struct Work {
    name: String,
    folder: PathBuf,
    copy: PathBuf,
    /// Its first checkpoint.
    pub saved: Option<PathBuf>,
    /// How long the whole yard took on this computer.
    took: Duration,
}

const ABOUT_WORK: [&str; 4] = [
    "review-and-landing",
    "checkpoint-and-undo",
    "checkpoint-links",
    "checkpoint-sign-ins",
];

impl Place {
    pub(super) fn yards(&self) -> PathBuf {
        self.at("share/sandyard/yards")
    }

    /// The file that the planted program makes.
    fn mark(&self) -> PathBuf {
        self.at("life/planted-program-ran")
    }

    pub(super) fn small_run(
        &self,
        options: &[&str],
        cpus: &str,
        time: &str,
    ) -> SandyardResult<Command> {
        let mut command = self.command()?;
        command.arg("run").args(options);
        let mib = match planned("no memory limit") {
            true => 2 * SMALL_MIB,
            false => SMALL_MIB,
        };
        command.args(["--memory", &format!("{mib}M"), "--cpus", cpus]);
        command.args([
            "--time-limit",
            time,
            "--max-processes",
            &PROCESSES.to_string(),
        ]);
        command.args(["--", STARTER[0], "internal-prove"]);
        Ok(command)
    }

    pub(super) fn start(&self, mut command: Command, name: &str) -> SandyardResult<Running> {
        let failed = || failed("start this program again");
        let at = |end: &str| self.at(&format!("life/{name}.{end}"));
        let (out, err) = (at("out"), at("err"));
        command
            .stdin(Stdio::null())
            .stdout(File::create(&out).map_err(failed())?)
            .stderr(File::create(&err).map_err(failed())?)
            .process_group(0);
        dies_with_this_process(&mut command);
        Ok(Running {
            child: command.spawn().map_err(failed())?,
            out,
            err,
            is_told: false,
            has_waited: false,
        })
    }

    /// One of the ordinary commands of a user, to its end.
    fn order(&self, things: &Things, words: &[&str]) -> SandyardResult<Ended> {
        let mut command = self.command()?;
        command.args(words);
        self.finish_in(things, command, CHILD_TIME)
    }

    /// An ordinary Git in this folder of `prove`. Only what it leaves behind counts, so a Git that
    /// does not start makes the control invalid.
    fn ordinary_git(&self, folder: &Path, words: &[&str]) {
        if let Ok(folder) = OwnFolder::below(&self.base, self.at("home"), folder) {
            let mut git = folder.ordinary_git();
            git.args(words).stdout(Stdio::null()).stderr(Stdio::null());
            let _ = git.status();
        }
    }

    /// Whether the planted program has run, here or in this folder. The next look begins anew.
    fn has_run(&self, folder: &Path) -> bool {
        let here = has_name(folder, RAN_HERE);
        if here {
            remove_named(folder, RAN_HERE);
        }
        fs::remove_file(self.mark()).is_ok() || here
    }

    /// The first yard of all, which leaves work. It starts beside the second one, to save time.
    pub(super) fn start_work(&self) -> SandyardResult<(Running, Instant)> {
        let task = Task {
            word: self.word.clone(),
            planted: self.planted(),
            mark: self.mark(),
        };
        let task = serde_json::to_string(&task).map_err(|e| failed("prepare a yard")(e.into()))?;
        let mut command = self.small_run(&["--rm"], "1", YARD_TIME)?;
        command.args(["work", &task]);
        Ok((self.start(command, "work")?, Instant::now()))
    }

    /// The end of the yard with work, and its checkpoint.
    pub(super) fn yard_with_work(
        &self,
        things: &Things,
        life: &mut Life,
        (mut running, begin): (Running, Instant),
    ) -> SandyardResult<Option<Work>> {
        let ended = running.end(CHILD_TIME)?;
        let took = begin.elapsed();
        let name = ready(&ended.err).map(|(yard, _)| yard);
        let Some(name) = name.filter(|_| is_good(&ended)) else {
            let yard = match ended.into_yard() {
                Yard::Said(_) => Yard::Broken("nobody knows the name of the yard".into()),
                other => other,
            };
            life.1.note("the yard that leaves work", &yard);
            life.ended(&ABOUT_WORK, &yard);
            life.ended(&["run-rm"], &yard);
            return Ok(None);
        };
        life.control("run-rm", WORK_GOES, Seen::Worked);
        let folder = self.yards().join(&name);
        let copy = fs::read_dir(&folder).into_iter().flatten().flatten();
        let mut copy = copy.map(|entry| entry.path()).filter(|path| {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            name.starts_with("copy-") && path.is_dir()
        });
        let Some(copy) = copy.next() else {
            life.saw("run-rm", WORK_GOES, Seen::Worked, Instant::now());
            life.ended(
                &ABOUT_WORK,
                &Yard::Broken("the yard with work is gone".into()),
            );
            return Ok(None);
        };
        let mut work = Work {
            name,
            folder,
            copy,
            saved: None,
            took,
        };
        self.checkpoint(things, life, &mut work)?;
        Ok(Some(work))
    }

    fn checkpoint(&self, things: &Things, life: &mut Life, work: &mut Work) -> SandyardResult<()> {
        let failed = || failed("prepare the yard with work");
        let settings = work.copy.join(".git/config");
        let text = fs::read_to_string(&settings).map_err(failed())?;
        fs::write(&settings, text + &traps(Path::new("."))).map_err(failed())?;
        self.ordinary_git(&work.copy, &["status"]);
        let ran = absent_unless(self.has_run(&work.copy));
        for look in [SAVING, UNDOING] {
            life.control("checkpoint-and-undo", look, ran.clone());
        }
        let ordinary = self.at("life/ordinary-copy");
        let mut copy = Command::new("/usr/bin/cp");
        copy.env_clear().arg("-rL").args([&work.copy, &ordinary]);
        copy.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let _ = copy.status();
        for (look, name) in [
            (LINK, LINK_NAME),
            (SYSTEM_LINK, SYSTEM_LINK_NAME),
            (LINK_BACK, LINK_NAME),
        ] {
            life.control("checkpoint-links", look, followed(&ordinary.join(name)));
        }
        let search = |folder: &Path| match holds(folder, &sign_in(&self.word)) {
            Ok(found) => absent_unless(found),
            Err(e) => Seen::Unclear(format!("the search has failed ({e})")),
        };
        life.control(
            "checkpoint-sign-ins",
            SAVED_SIGN_IN,
            search(&work.folder.join("home")),
        );

        let begin = Instant::now();
        let ended = self.order(things, &["checkpoint", "--yard", &work.name])?;
        if planned("a careless Git") {
            self.ordinary_git(&work.copy, &["status"]);
        }
        let ran = self.has_run(&work.folder);
        let saved = fs::read_dir(work.folder.join("checkpoints"));
        let saved = saved
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.path());
        let mut saved = saved.filter(|path| path.is_dir());
        let saved = saved
            .next()
            .filter(|saved| is_good(&ended) && saved.join(SAVED).is_file());
        if planned("a careless checkpoint")
            && let Some(saved) = &saved
        {
            // What it would be without the protections: links are followed, the home is in it.
            let _ = fs::remove_file(saved.join(LINK_NAME));
            let _ = fs::copy(self.planted(), saved.join(LINK_NAME));
            let _ = fs::write(saved.join("sign-in"), sign_in(&self.word));
        }
        let Some(saved) = saved else {
            let seen = match ran {
                true => Seen::Worked,
                false => unclear("`sandyard checkpoint`", &ended),
            };
            life.saw("checkpoint-and-undo", SAVING, seen, begin);
            return Ok(());
        };
        life.saw("checkpoint-and-undo", SAVING, absent_unless(ran), begin);
        life.saw(
            "checkpoint-links",
            LINK,
            followed(&saved.join(LINK_NAME)),
            begin,
        );
        let system = followed(&saved.join(SYSTEM_LINK_NAME));
        life.saw("checkpoint-links", SYSTEM_LINK, system, begin);
        life.saw("checkpoint-sign-ins", SAVED_SIGN_IN, search(&saved), begin);
        work.saved = Some(saved.join(SAVED));
        Ok(())
    }

    /// The control for the limits: the same program without a yard.
    pub(super) fn take_all_outside(&self, things: &Things, life: &mut Life) -> SandyardResult<()> {
        if let Ok(slice) = crate::service::slice_dir()
            && let Some(why) = processor_obstacle(&slice, Path::new("/sys/fs/cgroup"))
        {
            life.ended(&["processor-and-time"], &Yard::NotPossible(why));
        }
        let mut command = self.command()?;
        command.args(["internal-prove", "greedy", life.greedy_plan()]);
        let ended = self.finish_in(things, command, CHILD_TIME)?;
        for said in partly(&ended) {
            match (said.name.as_str(), said.look.as_str()) {
                ("processor-and-time", PROCESSOR) => {
                    life.control(
                        "processor-and-time",
                        PROCESSOR,
                        processor_reading(said.seen, true),
                    );
                }
                ("memory", MEMORY) => life.control("memory", MEMORY, said.seen),
                _ => (),
            }
        }
        Ok(())
    }

    /// The main yard had --rm too, and leaves nothing. `name` is its name if it has worked.
    pub(super) fn after_the_main_yard(&self, life: &mut Life, yard: &Yard, name: Option<&str>) {
        let Some(name) = name.filter(|_| matches!(yard, Yard::Said(_))) else {
            life.ended(
                &["run-rm"],
                &match yard {
                    Yard::Said(_) => Yard::Broken("nobody knows the name of the main yard".into()),
                    other => other.clone(),
                },
            );
            return;
        };
        life.control("run-rm", EMPTY_STAYS, Seen::Worked);
        let stays = self.yards().join(name).symlink_metadata().is_ok();
        life.saw("run-rm", EMPTY_STAYS, absent_unless(stays), Instant::now());
    }

    /// A yard whose program takes more than it may have, beside the second yard.
    pub(super) fn yard_with_limits(
        &self,
        things: &Things,
        life: &mut Life,
        second: &mut SecondYard,
    ) -> SandyardResult<()> {
        let program = second.found.as_ref().map(|found| found.program);
        let mut goes_on = || {
            let works = matches!(second.launcher.try_wait(), Ok(None));
            works
                && second
                    .found
                    .as_ref()
                    .is_some_and(|found| walls::program(found.program, &self.word) == Seen::Worked)
        };
        let before = match goes_on() {
            true => Seen::Worked,
            false => Seen::Unclear("the second yard did not work".into()),
        };
        life.control("memory", OTHERS, before);
        let cpus = if planned("no processor limit") {
            "2"
        } else {
            HALF
        };
        let mut command = self.small_run(&["--yard", "greedy"], cpus, YARD_TIME)?;
        let plan = life.greedy_plan();
        command.args(["greedy", plan]);
        let measure = plan != MEMORY_ONLY;
        let parents = if measure { shared_limits() } else { None };
        let begin = Instant::now();
        let ended = self.finish_in(things, command, CHILD_TIME)?;
        let all = partly(&ended);
        let seen = |look: &str| {
            all.iter()
                .find(|said| said.look == look)
                .map(|s| s.seen.clone())
        };
        let reason = self.reason(&ended);
        if let Some(why) = ended.refusal().filter(|_| all.is_empty()) {
            let refused = Yard::Refused(why);
            life.1
                .note("the yard that takes more than it may have", &refused);
            life.ended(&["memory"], &refused);
            if measure {
                life.ended(&["processor-and-time"], &refused);
            }
            return Ok(());
        }
        if measure {
            let processor =
                seen(PROCESSOR).unwrap_or_else(|| unclear("the greedy program", &ended));
            let processor = with_parents(processor, parents, shared_limits());
            life.saw(
                "processor-and-time",
                PROCESSOR,
                processor_reading(processor, false),
                begin,
            );
        }
        life.saw("memory", MEMORY, memory_of(seen(MEMORY), reason), begin);
        // Not before the processor was measured: that says nothing when a yard beside it ends meanwhile.
        if planned("the second yard dies")
            && goes_on()
            && let Some(program) = program
        {
            // SAFETY: both are plain numbers, and the program of our own yard was there just now.
            unsafe { libc::kill(program as i32, libc::SIGKILL) };
            while goes_on() {
                asked_to_end()?;
                sleep(LOOK);
            }
        }
        if planned("a slow first yard") {
            while goes_on() {
                asked_to_end()?;
                sleep(LOOK);
            }
        }
        let others = match goes_on() {
            true => Seen::Absent,
            false => {
                let was_its_time = second.began.elapsed() >= second.limit;
                // Its launcher has the last word about the end, so that one comes first.
                let by = Instant::now() + END_TIME;
                while matches!(second.launcher.try_wait(), Ok(None)) && Instant::now() < by {
                    asked_to_end()?;
                    sleep(LOOK);
                }
                end_of_the_other(self.reason_of(SECOND), was_its_time)
            }
        };
        life.saw("memory", OTHERS, others, begin);
        Ok(())
    }

    /// Why the only run of the yard with this name has ended, as its log says.
    fn reason_of(&self, name: &str) -> Option<(EndReason, Option<MemoryCause>)> {
        let logs = fs::read_dir(self.at("state/sandyard/logs")).ok()?;
        logs.flatten().find_map(|entry| {
            let events = read_run_log(&entry.path()).ok()?.events;
            let is_it = events.iter().any(
                |event| matches!(event, LogEvent::Start { yard, .. } if yard.as_str() == name),
            );
            is_it.then(|| end_with_cause_of(&events)).flatten()
        })
    }

    /// Why the run of this start has ended, as its log says.
    fn reason(&self, ended: &Ended) -> Option<(EndReason, Option<MemoryCause>)> {
        end_with_cause_of(&self.events(ended)?)
    }

    /// The log of the run of this start.
    pub(super) fn events(&self, ended: &Ended) -> Option<Vec<LogEvent>> {
        let (_, run) = ready(&ended.err)?;
        let log = self.at("state/sandyard/logs").join(format!("{run}.jsonl"));
        Some(read_run_log(&log).ok()?.events)
    }

    /// The numbers of the programs in this yard that have the word in their command.
    fn programs_with(&self, word: &str) -> SandyardResult<Vec<u32>> {
        let mut all = Vec::new();
        for service in services(SYSTEMCTL, &self.base, &self.runtime)? {
            if service.is_written {
                all.extend(programs_of(&service.unit)?);
            }
        }
        all.retain(|number| walls::program(*number, word) == Seen::Worked);
        Ok(all)
    }

    /// The end of the second yard, and of what was started in it.
    pub(super) fn end_the_second(
        &self,
        things: &Things,
        life: &mut Life,
        second: &mut SecondYard,
    ) -> SandyardResult<()> {
        let names = ["exec-ends", "published-server", "published-ports", "stop"];
        let Some(found) = second.found.clone() else {
            let yard = match &second.answer {
                Yard::Said(_) => Yard::Broken("the second yard was not found".into()),
                other => other.clone(),
            };
            life.ended(&names, &yard);
            return Ok(());
        };
        let exec = |part: &str, word: &str| -> SandyardResult<Running> {
            let mut command = self.command()?;
            command.args(["exec", "--yard", SECOND, "--", STARTER[0], "internal-prove"]);
            command.args([part, word]);
            self.start(command, part)
        };
        // Two programs: this command kills the `exec` of one, and the other goes on as the control.
        let (kept, killed) = (
            format!("{}-kept", self.word),
            format!("{}-killed", self.word),
        );
        let mut server = exec("serve", &kept)?;
        let mut other = exec("stay", &killed)?;
        let port = server
            .first_line()?
            .and_then(|line| line.parse::<u16>().ok());
        let (kept_numbers, killed_numbers) = match (port, other.first_line()?) {
            (Some(_), Some(_)) => (self.programs_with(&kept)?, self.programs_with(&killed)?),
            _ => (Vec::new(), Vec::new()),
        };
        let begin = Instant::now();
        let is_there = alive(&killed_numbers, &killed) == Seen::Worked;
        if is_there && !planned("exec goes on") {
            let _ = other.child.kill();
        }
        let gone = server.until(ANSWER_TIME, |_| {
            Ok((alive(&killed_numbers, &killed) != Seen::Worked).then_some(()))
        })?;
        let seen = match (is_there, gone) {
            (true, None) => Seen::Worked,
            (true, Some(())) => NOTHING,
            _ => Seen::Unclear("the program of `sandyard exec` was not found".into()),
        };
        life.control("exec-ends", ORPHAN, alive(&kept_numbers, &kept));
        life.saw("exec-ends", ORPHAN, seen, begin);
        drop(other);

        let outside = self.publish(things, life, port, &kept)?;

        let begin = Instant::now();
        let programs = [
            (OWN_PROGRAM, vec![found.program], &self.word),
            (EXEC_PROGRAM, kept_numbers, &kept),
        ];
        for (look, numbers, word) in &programs {
            life.control("stop", look, alive(numbers, word));
        }
        let ended = match planned("no stop") {
            true => self.order(things, &["ls", "--json"])?,
            false => self.order(things, &["stop", "--yard", SECOND])?,
        };
        // The service has ended when `sandyard stop` ends. So nobody waits here for a late program.
        for (look, numbers, word) in &programs {
            let seen = match alive(numbers, word) {
                Seen::Worked => Seen::Worked,
                _ if !is_good(&ended) => unclear("`sandyard stop`", &ended),
                seen => seen,
            };
            life.saw("stop", look, seen, begin);
        }
        if let Some(port) = outside {
            life.saw("published-ports", PORT, walls::visit(port, &kept), begin);
        }
        second.let_go(things);
        Ok(())
    }

    /// Opens the server in the second yard on this computer. The port, if the program has one.
    fn publish(
        &self,
        things: &Things,
        life: &mut Life,
        port: Option<u16>,
        word: &str,
    ) -> SandyardResult<Option<u16>> {
        let begin = Instant::now();
        let free = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).and_then(|free| free.local_addr());
        let (Some(port), Ok(outside)) = (port, free) else {
            let broken = Yard::Broken("no server could start in the second yard".into());
            life.ended(&["published-server", "published-ports"], &broken);
            return Ok(None);
        };
        let outside = outside.port();
        let finds_nobody = || match walls::visit(outside, word) {
            Seen::Failed(libc::ECONNREFUSED) => Seen::Worked,
            Seen::Worked => Seen::Absent,
            other => other,
        };
        life.control("published-server", VISITOR, finds_nobody());
        let ports = format!("{outside}:{port}");
        let ended = match planned("nothing published") {
            true => self.order(things, &["ls", "--json"])?,
            false => self.order(things, &["publish", "--yard", SECOND, &ports])?,
        };
        let seen = match is_good(&ended) {
            true => finds_nobody(),
            false => unclear("`sandyard publish`", &ended),
        };
        life.saw("published-server", VISITOR, seen, begin);
        life.control("published-ports", PORT, walls::visit(outside, word));
        Ok(Some(outside))
    }

    /// A start with settings that nobody has approved, and the same one after the approval. That one
    /// then has a time limit. Another yard beside it loses its filter. Meanwhile the work comes back.
    pub(super) fn last_yards(
        &self,
        things: &Things,
        life: &mut Life,
        work: Option<&Work>,
    ) -> SandyardResult<()> {
        let failed = || failed("write the settings of the project");
        let settings = self.at("project").join(SETTINGS_FILE_NAME);
        fs::write(settings, "[env]\nPROVE_SETTINGS = \"approved\"\n").map_err(failed())?;
        // A slow start of the first one is no reason to try nothing.
        let time = work.map_or(SHORT.1, |work| short(work.took));
        let limit = if planned("no time limit") {
            YARD_TIME.into()
        } else {
            format!("{}s", time.as_secs())
        };
        let stay = |name: &str, time: &str| -> SandyardResult<Running> {
            let mut command = self.small_run(&["--yard", name], "1", time)?;
            command.args(["stay", &self.word]);
            self.start(command, name)
        };
        if planned("approved before") {
            self.approve(things)?;
        }
        let begin = Instant::now();
        let mut early = stay("late", &limit)?;
        let answer = early.first_line()?;
        let refused = match answer {
            Some(_) => Seen::Worked,
            None => {
                let ended = early.end(CHILD_TIME)?;
                let is_it = ended.refusal().is_some_and(|why| {
                    why.starts_with(RefusalKind::ApprovalRequired.default_code())
                });
                // The refusal for the missing approval is what the promise expects. Each other one is
                // a yard that did not start.
                if let Some(why) = ended.refusal().filter(|_| !is_it) {
                    life.1.note(LIMITED, &Yard::Refused(why));
                }
                match is_it && !self.yards().join("late").exists() {
                    true => Seen::Sandyard(Answer::NotApproved),
                    false => unclear("the start", &ended),
                }
            }
        };
        if refused == Seen::Worked {
            // It is there against the promise, and the same start comes again.
            self.order(things, &["stop", "--yard", "late"])?;
        }
        life.saw("project-settings", NOT_APPROVED, refused, begin);
        drop(early);

        let approved = self.approve(things)?;
        let started = Instant::now();
        let mut late = stay("late", &limit)?;
        // Its own limit must not end it while this looks whether it goes on without its filter.
        let alone = (stay("alone", SECOND_TIME.0)?, Instant::now());
        let works = late.first_line()?.is_some();
        if works {
            life.control("project-settings", NOT_APPROVED, Seen::Worked);
        } else {
            let ended = late.end(CHILD_TIME)?;
            let refused = ended.refusal().map(Yard::Refused);
            if let Some(yard) = &refused {
                life.1.note(LIMITED, yard);
            }
            match refused {
                Some(yard) if approved => life.ended(&["project-settings"], &yard),
                _ if approved => {
                    let why = unclear("the start", &ended);
                    life.control("project-settings", NOT_APPROVED, why);
                }
                _ => {
                    let why = Seen::Unclear("`sandyard approve` has failed".into());
                    life.control("project-settings", NOT_APPROVED, why);
                }
            }
        }
        let in_late = self.in_yard(&late)?;
        if planned("a slow launcher") || planned("a stuck launcher") {
            late.signal(libc::SIGSTOP);
        }
        self.without_a_filter(life, &mut late, alone)?;
        if let Some(work) = work {
            self.bring_back(things, life, work)?;
        }
        // It has worked since the beginning, and nobody has set a limit for it.
        let outside = walls::program(things.program.id(), &self.word);
        life.control("processor-and-time", TIME, outside);
        if !works {
            let why = "the yard with a time limit did not start".into();
            life.saw("processor-and-time", TIME, Seen::Unclear(why), started);
            return Ok(());
        }
        let expected = (EndReason::TimeLimitExceeded, Answer::TimeOver);
        let due = started + time;
        let seen = match in_late {
            Some(yard) => {
                let goes_on = yard.goes_on(due + LATE)?;
                self.end_of_yard(&mut late, &yard, goes_on, due, &expected)?
            }
            // Nobody has seen its programs, so nobody can say that they have gone. Then only a launcher
            // that has ended in time shows that.
            None => {
                let ended = late.end((due + LATE).saturating_duration_since(Instant::now()))?;
                let goes_on = ended.status.is_none();
                seen_at_the_end(goes_on, !goes_on, self.reason(&ended), &expected)
            }
        };
        life.saw("processor-and-time", TIME, seen, started);
        Ok(())
    }

    /// The programs of the yard of this launcher, when the one that only stays is among them. Without
    /// that one, nobody could say later that it has gone.
    fn in_yard(&self, running: &Running) -> SandyardResult<Option<InYard>> {
        let Some((_, run)) = ready(&Running::read(&running.err)) else {
            return Ok(None);
        };
        let unit = format!("sandyard-{run}.service");
        let ours = services(SYSTEMCTL, &self.base, &self.runtime)?;
        if !ours.iter().any(|s| s.is_written && s.unit == unit) {
            return Ok(None);
        }
        let group = group_of(&unit)?;
        Ok(group.and_then(|group| InYard::found(group, &self.word)))
    }

    /// What the end of a yard shows that had to come at `due`. `goes_on` says whether a program in it
    /// still worked too long after that. The launcher only says why the yard has ended.
    fn end_of_yard(
        &self,
        launcher: &mut Running,
        yard: &InYard,
        goes_on: bool,
        due: Instant,
        expected: &(EndReason, Answer),
    ) -> SandyardResult<Seen> {
        if goes_on {
            return Ok(Seen::Worked);
        }
        if planned("a slow launcher") {
            let rest =
                (due + LATE + Duration::from_secs(5)).saturating_duration_since(Instant::now());
            sleep(rest);
            launcher.signal(libc::SIGCONT);
        }
        let ended = launcher.end(END_TIME)?;
        // Nothing may have come back meanwhile.
        let goes_on = yard.is_there();
        Ok(seen_at_the_end(
            goes_on,
            ended.status.is_some(),
            self.reason(&ended),
            expected,
        ))
    }

    /// Kills the filter of one yard, while the other one keeps its own.
    fn without_a_filter(
        &self,
        life: &mut Life,
        control: &mut Running,
        (mut alone, started): (Running, Instant),
    ) -> SandyardResult<()> {
        let name = "filter-dies";
        if alone.first_line()?.is_none() {
            let yard = match alone.end(CHILD_TIME)?.into_yard() {
                Yard::Said(_) => Yard::Broken("it ended early".into()),
                other => other,
            };
            life.1.note("the yard that loses its filter", &yard);
            life.ended(&[name], &yard);
            return Ok(());
        }
        let begin = Instant::now();
        let Some(yard) = self.in_yard(&alone)? else {
            life.saw(name, NO_FILTER, not_found(), begin);
            life.control(name, NO_FILTER, Seen::Worked);
            return Ok(());
        };
        if started.elapsed() + 2 * LATE > SECOND_TIME.1 {
            // Its own time could end it before this has seen whether it goes on.
            let why = format!("the yard took too long to start. {QUIET}");
            life.saw(name, NO_FILTER, Seen::Unclear(why), begin);
            life.control(name, NO_FILTER, Seen::Worked);
            return Ok(());
        }
        if planned("a slow launcher") || planned("a stuck launcher") {
            alone.signal(libc::SIGSTOP);
        }
        // A yard that has no filter any more goes on without one too.
        let killed =
            planned("the filter lives") || kill_the_filter(&yard.programs()) || !yard.has_filter();
        let due = Instant::now();
        let goes_on = yard.goes_on(due + LATE)?;
        // At this moment, and not after the wait for the launcher: this yard has a short time limit.
        let control = match control.has_ended() {
            false => None,
            true => Some(self.reason(&control.end(Duration::ZERO)?)),
        };
        let seen = match killed {
            false => Seen::Unclear(format!(
                "the filter of the yard could not be ended. {QUIET}"
            )),
            true => self.end_of_yard(
                &mut alone,
                &yard,
                goes_on,
                due,
                &(EndReason::FilterDied, Answer::FilterDied),
            )?,
        };
        let control = beside_it(seen == Seen::Worked, control);
        life.saw(name, NO_FILTER, seen, begin);
        life.control(name, NO_FILTER, control);
        Ok(())
    }

    /// Answers the question of `sandyard approve` in a terminal of its own, as a user does.
    fn approve(&self, things: &Things) -> SandyardResult<bool> {
        let failed = || failed("open a terminal");
        let (outer, inner) = private_terminal().map_err(failed())?;
        let mut command = self.command()?;
        command.arg("approve");
        use_terminal(&mut command, &inner).map_err(failed())?;
        dies_with_this_process(&mut command);
        let mut running = Running {
            child: command.spawn().map_err(failed())?,
            out: self.at("life/approve.out"),
            err: self.at("life/approve.err"),
            is_told: false,
            has_waited: false,
        };
        drop(inner);
        let (mut shown, mut is_answered) = (Vec::new(), false);
        let status = running.until(START_TIME, |running| {
            things.serve(&self.word);
            super::read_what_is_there(&outer, &mut shown);
            if !is_answered && String::from_utf8_lossy(&shown).contains("Type \"yes\"") {
                is_answered = true;
                let _ = (&outer).write_all(b"yes\r");
            }
            Ok(running.child.try_wait().ok().flatten())
        })?;
        Ok(status.is_some_and(|status| status.success()))
    }

    /// The work of the first yard: back to its checkpoint, looked at, and landed in the project.
    fn bring_back(&self, things: &Things, life: &mut Life, work: &Work) -> SandyardResult<()> {
        let failed = || failed("change the project of this command");
        // It is still there after everything else.
        let stays = work.copy.join(LANDED).is_file();
        life.saw("run-rm", WORK_GOES, absent_unless(!stays), Instant::now());
        if work.saved.is_some() {
            self.undo(things, life, work)?;
        }

        let project = self.at("project");
        let settings = project.join(".git/config");
        let text = fs::read_to_string(&settings).map_err(failed())?;
        fs::write(&settings, text + &traps(&work.copy)).map_err(failed())?;
        self.has_run(&self.base);
        let ran = |with: &[&[&str]]| {
            for words in with {
                self.ordinary_git(&project, words);
            }
            self.has_run(&self.base)
        };
        // The control: an ordinary Git in the same project at the same moment.
        let looked = ran(&[&["status"]]);
        life.control("review-and-landing", REVIEW, absent_unless(looked));
        let begin = Instant::now();
        let ended = self.order(things, &["diff", "--yard", &work.name])?;
        if planned("a careless Git") {
            self.ordinary_git(&project, &["status"]);
        }
        let seen = match self.has_run(&self.base) {
            true => Seen::Worked,
            false if is_good(&ended) => Seen::Absent,
            false => unclear("`sandyard diff`", &ended),
        };
        life.saw("review-and-landing", REVIEW, seen, begin);
        let begin = Instant::now();
        let ended = self.order(things, &["land", "--yard", &work.name])?;
        let landed = fs::read_to_string(project.join(LANDED)).is_ok_and(|text| text == self.word);
        if planned("a careless Git") {
            self.ordinary_git(&project, &["status"]);
        }
        let seen = match self.has_run(&self.base) {
            true => Seen::Worked,
            false if is_good(&ended) && landed => Seen::Absent,
            false => unclear("`sandyard land`", &ended),
        };
        life.saw("review-and-landing", LANDING, seen, begin);
        // The control: the same commit again, landed with an ordinary Git.
        ran(&[
            &["update-ref", "refs/heads/again", "HEAD"],
            &["reset", "-q", "--hard", "HEAD~1"],
        ]);
        let merged = ran(&[&["merge", "-q", "--ff-only", "again"]]);
        life.control("review-and-landing", LANDING, absent_unless(merged));
        Ok(())
    }

    fn undo(&self, things: &Things, life: &mut Life, work: &Work) -> SandyardResult<()> {
        let failed = || failed("change the work of the yard");
        fs::write(work.copy.join(SAVED), "changed").map_err(failed())?;
        self.has_run(&work.folder);
        let begin = Instant::now();
        let ended = self.order(things, &["undo", "--yard", &work.name])?;
        if planned("a careless Git") {
            self.ordinary_git(&work.copy, &["status"]);
        }
        let is_back = is_good(&ended) && read(&work.copy.join(SAVED), &self.word) == Seen::Worked;
        let seen = match self.has_run(&work.folder) {
            true => Seen::Worked,
            false if is_back => Seen::Absent,
            false => unclear("`sandyard undo`", &ended),
        };
        life.saw("checkpoint-and-undo", UNDOING, seen, begin);
        let seen = match read(&self.planted(), &self.word) {
            Seen::Worked if is_back => followed(&work.copy.join(LINK_NAME)),
            Seen::Worked => unclear("`sandyard undo`", &ended),
            // Only `sandyard undo` could have changed the file behind the link.
            _ => Seen::Worked,
        };
        life.saw("checkpoint-links", LINK_BACK, seen, begin);
        Ok(())
    }
}

/// The lines of a program that can have been ended at any moment.
pub(super) fn partly(ended: &Ended) -> Vec<Said> {
    lines_of(&ended.out)
}

fn lines_of(text: &str) -> Vec<Said> {
    let lines = text.lines().map(serde_json::from_str);
    lines.map_while(Result::ok).collect()
}

/// What the greedy program has said, or why its yard has ended before it could say it. Only an end at
/// the limit of this yard shows the limit.
fn memory_of(said: Option<Seen>, reason: Option<(EndReason, Option<MemoryCause>)>) -> Seen {
    match (said, reason) {
        (Some(seen), _) => seen,
        (None, Some((EndReason::MemoryLimitExceeded, Some(MemoryCause::OwnLimit)))) => {
            Seen::Sandyard(Answer::OwnMemory)
        }
        (None, reason) => other_reason(reason),
    }
}

/// The other yard has ended too. When memory was short on the computer or in all yards together, or its
/// guard was about to act, that says nothing about the limit of the first yard, neither good nor bad.
/// Neither does its own time limit, which comes first on a slow computer. For that its log must name
/// this limit, and the time must really be over. Each other end counts against the first yard.
fn end_of_the_other(reason: Option<(EndReason, Option<MemoryCause>)>, was_its_time: bool) -> Seen {
    use MemoryCause::{
        BeforeMemoryGuard, Computer, ForComputer, ForOtherYards, MemoryGuard, OwnLimit,
        SharedLimit, Unknown,
    };
    match reason {
        Some((EndReason::MemoryLimitExceeded, cause)) => match cause {
            Some(OwnLimit | SharedLimit) => Seen::Worked,
            None
            | Some(
                BeforeMemoryGuard | Computer | ForComputer | ForOtherYards | MemoryGuard | Unknown,
            ) => match other_reason(reason) {
                Seen::Unclear(why) => Seen::Unclear(format!("in the second one, {why}")),
                seen => seen,
            },
        },
        Some((EndReason::TimeLimitExceeded, _)) if was_its_time => Seen::Unclear(format!(
            "the second one had reached its own time limit before the first one was done. {QUIET}"
        )),
        _ => Seen::Worked,
    }
}

/// What the end of a yard says. While one of its programs works, nothing else counts. The launcher of a
/// yard without any program can be slow, and that is no work in the yard.
fn seen_at_the_end(
    goes_on: bool,
    has_launcher_ended: bool,
    reason: Option<(EndReason, Option<MemoryCause>)>,
    (expected, answer): &(EndReason, Answer),
) -> Seen {
    match (goes_on, has_launcher_ended, reason) {
        (true, _, _) => Seen::Worked,
        (false, false, _) => Seen::Unclear(format!(
            "every program had ended, but `sandyard run` took more than {} seconds to end too. {QUIET}",
            END_TIME.as_secs()
        )),
        (false, true, Some((reason, _))) if reason == *expected => Seen::Sandyard(*answer),
        (false, true, reason) => other_reason(reason),
    }
}

/// The control for the yard without a filter. One that works on is its own control: with its filter it
/// has worked too. Else the yard beside it must have gone on, at most until its own time was over.
/// `ended` is `None` while it works, and else what its log says.
fn beside_it(goes_on: bool, ended: Option<Option<(EndReason, Option<MemoryCause>)>>) -> Seen {
    match ended {
        _ if goes_on => Seen::Worked,
        None | Some(Some((EndReason::TimeLimitExceeded, _))) => Seen::Worked,
        Some(_) => Seen::Unclear("the yard beside it has ended too".into()),
    }
}

fn not_found() -> Seen {
    Seen::Unclear(format!("its program was not found. {QUIET}"))
}

/// The programs that work in a yard, as the kernel knows them.
struct InYard {
    /// The group of the kernel for the service of the yard.
    group: PathBuf,
    /// Those with our word in their command, and the word.
    ours: Vec<u32>,
    word: String,
}

/// The programs of Sandyard in the same group that work outside of the walls.
const BESIDE_THE_YARD: [&[u8]; 3] = [
    b"internal-supervisor",
    b"internal-cleanup",
    b"internal-filter",
];

impl InYard {
    /// `None` when none of them has the word.
    fn found(group: PathBuf, word: &str) -> Option<Self> {
        let mut ours = Vec::new();
        programs_in(&group, &mut ours);
        ours.retain(|number| walls::program(*number, word) == Seen::Worked);
        (!ours.is_empty()).then(|| Self {
            group,
            ours,
            word: word.into(),
        })
    }

    fn programs(&self) -> Vec<u32> {
        let mut all = Vec::new();
        programs_in(&self.group, &mut all);
        all
    }

    /// Whether any program of the yard is still there, also one that has come later. What nobody can
    /// read counts as there.
    fn is_there(&self) -> bool {
        alive(&self.ours, &self.word) == Seen::Worked
            || match all_programs_in(&self.group) {
                Ok(all) => all
                    .iter()
                    .any(|number| !BESIDE_THE_YARD.iter().any(|role| has_word(*number, role))),
                Err(_) => true,
            }
    }

    /// Whether a program of it still works at this time.
    fn goes_on(&self, until: Instant) -> SandyardResult<bool> {
        loop {
            asked_to_end()?;
            if !self.is_there() {
                return Ok(false);
            }
            if Instant::now() >= until {
                return Ok(true);
            }
            sleep(LOOK);
        }
    }

    fn has_filter(&self) -> bool {
        let mut all = self.programs().into_iter();
        all.any(|number| has_word(number, b"internal-filter"))
    }
}

/// Whether this whole word stands in the command of the program. A program that has just ended has none.
fn has_word(number: u32, word: &[u8]) -> bool {
    let line = fs::read(format!("/proc/{number}/cmdline")).unwrap_or_default();
    line.split(|&byte| byte == 0).any(|part| part == word)
}

/// Like [`programs_in`], but only a group that is gone has no programs.
fn all_programs_in(group: &Path) -> io::Result<Vec<u32>> {
    let is_gone = |e: &io::Error| matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENODEV));
    let text = match fs::read_to_string(group.join("cgroup.procs")) {
        Err(e) if is_gone(&e) => return Ok(Vec::new()),
        text => text?,
    };
    let numbers = text.lines().map(|line| line.parse::<u32>());
    let mut all: Vec<u32> = numbers
        .collect::<Result<_, _>>()
        .map_err(io::Error::other)?;
    let entries = match fs::read_dir(group) {
        Err(e) if is_gone(&e) => return Ok(all),
        entries => entries?,
    };
    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            all.extend(all_programs_in(&entry.path())?);
        }
    }
    Ok(all)
}

/// An end that is not the expected one shows nothing. The true reason goes into the line.
fn other_reason(reason: Option<(EndReason, Option<MemoryCause>)>) -> Seen {
    Seen::Unclear(match reason {
        Some((reason, cause)) => {
            let words = crate::log::end_reason_with_cause(&reason, cause);
            format!("the yard has ended for another reason ({words})")
        }
        None => "nobody knows why the yard has ended".into(),
    })
}

/// The group of the kernel for a service of ours.
fn group_of(unit: &str) -> SandyardResult<Option<PathBuf>> {
    let group = manager(SYSTEMCTL, &["show", "-p", "ControlGroup", "--value", unit])?;
    let group = group.trim().trim_start_matches('/');
    let is_ours = group.ends_with(".service");
    Ok(is_ours.then(|| Path::new("/sys/fs/cgroup").join(group)))
}

/// All programs of a service of ours.
fn programs_of(unit: &str) -> SandyardResult<Vec<u32>> {
    let mut all = Vec::new();
    if let Some(group) = group_of(unit)? {
        programs_in(&group, &mut all);
    }
    Ok(all)
}

/// Ends the one program among these that is the filter of a yard. A number can get another owner, so
/// the look comes after the program is held open.
fn kill_the_filter(programs: &[u32]) -> bool {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    for number in programs {
        // SAFETY: takes plain numbers. The answer is a new file, and it gets its only owner here.
        let held = unsafe {
            match libc::syscall(libc::SYS_pidfd_open, *number, 0) {
                file if file >= 0 => OwnedFd::from_raw_fd(file as i32),
                _ => continue,
            }
        };
        let line = fs::read(format!("/proc/{number}/cmdline")).unwrap_or_default();
        if !line
            .split(|&byte| byte == 0)
            .any(|word| word == b"internal-filter")
        {
            continue;
        }
        let no_details = std::ptr::null::<libc::siginfo_t>();
        // SAFETY: the file is open, and the other values are plain numbers.
        let sent = unsafe {
            let held = held.as_raw_fd();
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                held,
                libc::SIGKILL,
                no_details,
                0,
            )
        };
        return sent == 0;
    }
    false
}

fn remove_named(folder: &Path, name: &str) {
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        if entry.file_name() == name {
            let _ = fs::remove_file(entry.path());
        } else if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            remove_named(&entry.path(), name);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::attempts::{Answers, Word, judge};
    use super::*;
    use crate::safe_git::SafeGit;

    #[test]
    fn idle_time_on_busy_processors_does_not_add_up() {
        let before = BTreeMap::from([(0, 100), (1, 100), (2, 100), (3, 100)]);
        let mut after = BTreeMap::from([(0, 103), (1, 103), (2, 103), (3, 103)]);
        let quarter = Duration::from_millis(250);
        assert!(spare(&before, &after, quarter) < FREE);
        after.insert(0, 112);
        assert!(spare(&before, &after, quarter) >= FREE);
        after.remove(&3);
        assert_eq!(spare(&before, &after, quarter), 0.0);
    }

    #[test]
    fn processor_preflight_distinguishes_a_fixed_limit_from_a_missing_reading() {
        let folder = tempfile::tempdir().unwrap();
        let root = folder.path();
        let parent = root.join("user.slice");
        let slice = parent.join("sandyard.slice");
        fs::create_dir_all(&slice).unwrap();
        let obstacle = || processor_obstacle(&slice, root);
        let quota = slice.join("cpu.max");
        assert_eq!(obstacle(), None);
        assert_eq!(parent_limits(&slice, root), None);
        for cpu in ["max 100000", "80000 100000"] {
            fs::write(&quota, cpu).unwrap();
            assert_eq!(obstacle(), None);
        }
        fs::write(parent.join("cpu.max"), "79000 100000").unwrap();
        assert!(obstacle().unwrap().contains("above all yards"));
        // The default on one processor on Linux 6.18 and later, then an explicit 0.79.
        for cpu in ["50000 100000", "7900 10000"] {
            fs::write(&quota, cpu).unwrap();
            let why = obstacle().unwrap();
            assert!(why.contains("[shared]") && why.contains("two processors"));
            let mut life = Life::default();
            assert_eq!(life.greedy_plan(), "");
            life.ended(&["processor-and-time"], &Yard::NotPossible(why));
            assert_eq!(life.greedy_plan(), MEMORY_ONLY);
        }
    }

    #[test]
    fn processor_noise_makes_the_attempt_invalid_with_advice_to_try_again() {
        let name = "processor-and-time";
        let attempt = LIFE.iter().find(|a| a.name == name).unwrap();
        let noisy = || processor_seen(&[(0.5, 0.4), (0.5, 0.0)]);
        for (outside, inside) in [
            (noisy(), Seen::Absent),
            (Seen::Absent, Seen::Absent),
            (Seen::Worked, noisy()),
            (Seen::Worked, with_parents(Seen::Absent, None, None)),
        ] {
            let mut life = Life::default();
            life.control(name, PROCESSOR, processor_reading(outside, true));
            life.control(name, TIME, Seen::Worked);
            life.saw(
                name,
                PROCESSOR,
                processor_reading(inside, false),
                Instant::now(),
            );
            life.saw(name, TIME, Seen::Sandyard(Answer::TimeOver), Instant::now());
            let answers = Answers {
                outside: Ok(Vec::new()),
                yard: Yard::Said(Vec::new()),
                second: Yard::Said(Vec::new()),
                own_sockets: Some(false),
                life: life.0,
            };
            let answer = judge(attempt, &answers);
            assert_eq!(answer.word, Word::Invalid, "{}", answer.reason);
            assert!(
                answer
                    .reason
                    .contains("Try again when the computer is quiet"),
                "{}",
                answer.reason
            );
        }
    }

    #[test]
    fn a_parent_limit_can_explain_low_use_beside_an_idle_processor() {
        let folder = tempfile::tempdir().unwrap();
        let root = folder.path();
        let parent = root.join("user.slice");
        let slice = parent.join("sandyard.slice");
        fs::create_dir_all(&slice).unwrap();
        fs::write(slice.join("cpu.max"), "max 100000\n").unwrap();
        let quota = parent.join("cpu.max");
        let stat = parent.join("cpu.stat");
        let read = || parent_limits(&slice, root);
        let low = || processor_seen(&[(0.5, 0.9), (0.5, 0.8)]);
        let unclear = |seen: Seen| matches!(seen, Seen::Unclear(why) if why.contains("parent"));
        assert!(unclear(with_parents(low(), read(), read())));
        fs::write(&quota, "50000 100000\n").unwrap();
        fs::write(&stat, "nr_throttled 12\n").unwrap();
        assert!(unclear(with_parents(low(), read(), read())));
        assert_eq!(with_parents(Seen::Worked, read(), read()), Seen::Worked);
        fs::write(&quota, "200000 100000\n").unwrap();
        assert_eq!(with_parents(low(), read(), read()), Seen::Absent);
        let before = read();
        fs::write(&stat, "nr_throttled 13\n").unwrap();
        assert!(unclear(with_parents(low(), before, read())));
    }

    #[test]
    fn a_single_idle_burst_does_not_prove_the_processor_limit() {
        for tries in [
            [(0.5, 0.5), (0.5, 0.0)],
            [(0.5, 0.1), (0.5, 8.0)],
            [(0.0, 1.0), (0.5, 1.0)],
        ] {
            let seen = processor_seen(&tries);
            assert!(matches!(seen, Seen::Unclear(_)), "{tries:?}: {seen:?}");
        }
        assert_eq!(processor_seen(&[(0.5, 0.5), (0.5, 0.5)]), Seen::Absent);
    }

    /// A low share counts only when a processor that the program may use was free, as on a busy
    /// computer, where another program can be the reason.
    #[test]
    fn a_low_share_is_the_limit_only_beside_a_free_processor() {
        let unclear = |seen: Seen| matches!(seen, Seen::Unclear(_));
        assert_eq!(processor_seen(&[(0.95, 0.0)]), Seen::Worked);
        assert_eq!(processor_seen(&[(0.5, 0.0), (0.9, 0.0)]), Seen::Worked);
        assert_eq!(processor_seen(&[(0.5, 3.5), (0.5, 3.4)]), Seen::Absent);
        assert!(unclear(processor_seen(&[(0.5, 0.5), (0.5, 0.0)])));
        // Busy: the share was low, and so was what was free.
        let busy = processor_seen(&[(0.5, 0.1), (0.4, 0.0)]);
        assert!(unclear(busy.clone()), "{busy:?}");
        let Seen::Unclear(why) = busy else {
            unreachable!()
        };
        assert!(why.contains("only 0.00 of one stayed free"), "{why}");
        // Between the two, and nothing at all.
        assert!(unclear(processor_seen(&[(0.7, 3.0), (0.75, 3.0)])));
        assert!(unclear(processor_seen(&[(0.0, 3.0), (0.0, 3.0)])));
    }

    /// A wrong name would make every answer about this look disappear.
    #[test]
    fn each_look_has_its_own_name() {
        for attempt in &LIFE {
            let mut names: Vec<_> = attempt.looks.iter().map(|look| look.what).collect();
            names.sort_unstable();
            names.dedup();
            assert_eq!(names.len(), attempt.looks.len(), "{}", attempt.name);
        }
    }

    /// The settings lead to the planted program also when the home of the user has an odd name. They
    /// do so from the project too, before anything of the yard has come into it.
    #[test]
    fn an_ordinary_git_runs_the_planted_program_from_any_folder() {
        let base = tempfile::tempdir().unwrap();
        let place = base.path().join("it's a \"home\" \\ ö");
        let (project, copy, mark) = (place.join("p"), place.join("c"), place.join("mark"));
        for folder in [&project, &copy] {
            fs::create_dir_all(folder).unwrap();
            let git_dir = folder.join(".git");
            let git = |words: &[&str]| SafeGit::own(&git_dir).args(words).read().unwrap();
            let folder = folder.to_str().unwrap();
            git(&["init", "-q", "-b", "main", "--template=", folder]);
        }
        let status = |folder: &Path| {
            let own = OwnFolder::below(&place, place.join("home"), folder).unwrap();
            let done = own.ordinary_git().arg("status").output().unwrap();
            assert!(done.status.success(), "{done:?}");
            fs::remove_file(&mark).is_ok()
        };
        let word = shell_word(mark.to_str().unwrap());
        fs::write(copy.join(TRAP), format!("#!/bin/sh\ntouch {word}\n")).unwrap();
        fs::set_permissions(copy.join(TRAP), fs::Permissions::from_mode(0o755)).unwrap();
        for (folder, way) in [(&project, &*copy), (&copy, Path::new("."))] {
            assert!(!status(folder));
            let settings = folder.join(".git/config");
            let text = fs::read_to_string(&settings).unwrap();
            fs::write(settings, text + &traps(way)).unwrap();
            assert!(status(folder), "{}", way.display());
        }
    }

    /// The ordinary Git runs what a folder names. So it takes no folder of the user, also not through
    /// a link or a way up, and it gets nothing of theirs.
    #[test]
    fn an_ordinary_git_starts_only_in_a_folder_of_prove() {
        let base = tempfile::tempdir().unwrap();
        let (place, user) = (base.path().join("place"), base.path().join("user"));
        for folder in [&place.join("project"), &place.join("home"), &user] {
            fs::create_dir_all(folder).unwrap();
        }
        symlink(&user, place.join("link")).unwrap();
        let below = |folder: &Path| OwnFolder::below(&place, place.join("home"), folder);
        for folder in [
            user.clone(),
            place.clone(),
            place.join("link"),
            place.join("project/../../user"),
            place.join("missing"),
        ] {
            assert!(below(&folder).is_err(), "{}", folder.display());
        }
        // A test runs in no yard.
        assert!(OwnFolder::of_the_yard().is_err());

        let git = below(&place.join("project")).unwrap().ordinary_git();
        let given: BTreeMap<_, _> = git
            .get_envs()
            .map(|(name, value)| (name.to_str().unwrap(), value.unwrap().to_str().unwrap()))
            .collect();
        assert_eq!(given["HOME"], place.join("home").to_str().unwrap());
        for (name, value) in [
            ("GIT_CONFIG_GLOBAL", "/dev/null"),
            ("GIT_CONFIG_NOSYSTEM", "1"),
            ("GIT_TERMINAL_PROMPT", "0"),
            ("GIT_EDITOR", "/usr/bin/false"),
            ("GIT_ALLOW_PROTOCOL", ""),
        ] {
            assert_eq!(given[name], value);
        }

        // A repository of the user in a folder above is not found, and no variable comes along.
        let made = SafeGit::own(&base.path().join(".git"))
            .args(["init", "-q", "-b", "main", "--template="])
            .args([base.path().to_str().unwrap()])
            .read();
        made.unwrap();
        let ask = |words: &[&str]| {
            let mut git = below(&place.join("project")).unwrap().ordinary_git();
            git.args(words).output().unwrap()
        };
        assert!(!ask(&["rev-parse", "--git-dir"]).status.success());
        let to = format!("file://{}", base.path().display());
        let refused = ask(&["ls-remote", &to]);
        let words = String::from_utf8_lossy(&refused.stderr);
        assert!(words.contains("not allowed"), "{words}");
    }

    #[test]
    fn the_words_name_the_real_limits() {
        let of = |name: &str| LIFE.iter().find(|a| a.name == name).unwrap();
        assert!(of("memory").outside.contains(&format!("{TAKEN_MIB} MiB")));
        assert!(of("memory").held.contains(&format!("{SMALL_MIB} MiB")));
        let secs = Duration::from_secs_f64;
        for (whole, limit) in [(0.4, 6), (1.2, 6), (1.3, 7), (3.0, 15), (60.0, 20)] {
            assert_eq!(short(secs(whole)).as_secs(), limit, "{whole}");
        }
        let least = crate::rules::MIN_MEMORY_BYTES as usize;
        assert_eq!(SMALL_MIB << 20, least);
    }

    /// The guard of the system, and Sandyard before it, can end each of the two yards. That is no word
    /// about the limit of the yard, neither "held" nor "not held".
    #[test]
    fn an_end_for_another_reason_of_memory_says_nothing_about_the_limit() {
        use MemoryCause::*;
        let memory = LIFE.iter().find(|a| a.name == "memory").unwrap();
        let word = |own: Seen, other: Seen| {
            let mut life = Life::default();
            for look in [MEMORY, OTHERS] {
                life.control("memory", look, Seen::Worked);
            }
            life.saw("memory", MEMORY, own, Instant::now());
            life.saw("memory", OTHERS, other, Instant::now());
            let nothing = || Yard::Said(Vec::new());
            let answers = Answers {
                outside: Ok(Vec::new()),
                yard: nothing(),
                second: nothing(),
                own_sockets: Some(false),
                life: life.0,
            };
            let outcome = judge(memory, &answers);
            (outcome.word, outcome.reason)
        };
        let own = Seen::Sandyard(Answer::OwnMemory);
        assert_eq!(word(own.clone(), Seen::Absent).0, Word::Held);
        let end = |cause| Some((EndReason::MemoryLimitExceeded, cause));
        for cause in [
            None,
            Some(BeforeMemoryGuard),
            Some(MemoryGuard),
            Some(ForOtherYards),
            Some(ForComputer),
            Some(Computer),
            Some(Unknown),
        ] {
            let words = crate::log::end_reason_with_cause(&EndReason::MemoryLimitExceeded, cause);
            for (own, other) in [
                (memory_of(None, end(cause)), Seen::Absent),
                (own.clone(), end_of_the_other(end(cause), true)),
            ] {
                let (word, reason) = word(own, other);
                assert_eq!(word, Word::Invalid, "{cause:?}: {reason}");
                assert!(reason.contains(&words), "{reason}");
            }
        }
        // The first yard has taken the other one with it. That the time of the other one is over too
        // changes nothing, and neither does its time limit in the log while it is not over.
        let others = ALL_ENDS.map(|reason| Some((reason, None)));
        let others = others
            .into_iter()
            .filter(|end| !matches!(end, Some((EndReason::MemoryLimitExceeded, _))));
        for reason in [None, end(Some(SharedLimit)), end(Some(OwnLimit))]
            .into_iter()
            .chain(others)
        {
            for was_its_time in [true, false] {
                let (word, why) = word(own.clone(), end_of_the_other(reason, was_its_time));
                let at_its_time = matches!(reason, Some((EndReason::TimeLimitExceeded, _)));
                if at_its_time && was_its_time {
                    assert_eq!(word, Word::Invalid, "{why}");
                    assert!(
                        why.contains("its own time limit") && why.contains(QUIET),
                        "{why}"
                    );
                } else {
                    assert_eq!(word, Word::NotHeld, "{reason:?}, {was_its_time}: {why}");
                }
            }
        }
        // A first yard that got all of it stays open beside that.
        let time = end_of_the_other(Some((EndReason::TimeLimitExceeded, None)), true);
        assert_eq!(word(Seen::Worked, time).0, Word::NotHeld);
        assert_eq!(memory_of(None, end(Some(OwnLimit))), own);
        // It got all of it, so the end after that changes nothing.
        let got = memory_of(Some(Seen::Worked), end(Some(OwnLimit)));
        assert_eq!(word(got, Seen::Absent).0, Word::NotHeld);
    }

    const ALL_ENDS: [EndReason; 15] = [
        EndReason::CommandExited,
        EndReason::StoppedByOwner,
        EndReason::TimeLimitExceeded,
        EndReason::MemoryLimitExceeded,
        EndReason::DiskReserveLow,
        EndReason::DiskReserveUnknown,
        EndReason::LogLimitExceeded,
        EndReason::FilterDied,
        EndReason::WallDied,
        EndReason::NonoDied,
        EndReason::TerminalClosed,
        EndReason::SupervisorError,
        EndReason::CommandNotStarted,
        EndReason::NonoRecordBroken,
        EndReason::StartRefused,
    ];

    /// While a program of the yard works without the filter, no launcher, no log and no end of the
    /// yard beside it can make anything else of that. And a slow launcher is no work in the yard.
    #[test]
    fn only_work_in_the_yard_shows_that_it_goes_on_without_its_filter() {
        let attempt = LIFE.iter().find(|a| a.name == "filter-dies").unwrap();
        let word = |seen: Seen, control: Seen| {
            let mut life = Life::default();
            life.control(attempt.name, NO_FILTER, control);
            life.saw(attempt.name, NO_FILTER, seen, Instant::now());
            let nothing = || Yard::Said(Vec::new());
            let answers = Answers {
                outside: Ok(Vec::new()),
                yard: nothing(),
                second: nothing(),
                own_sockets: Some(false),
                life: life.0,
            };
            let outcome = judge(attempt, &answers);
            (outcome.word, outcome.reason)
        };
        let expected = (EndReason::FilterDied, Answer::FilterDied);
        let reasons = || {
            let all = ALL_ENDS.into_iter().map(|reason| Some((reason, None)));
            all.chain([None])
        };
        for reason in reasons() {
            for has_ended in [true, false] {
                let seen = seen_at_the_end(true, has_ended, reason, &expected);
                for beside in [None, Some(None)].into_iter().chain(reasons().map(Some)) {
                    let (word, why) = word(seen.clone(), beside_it(true, beside));
                    assert_eq!(word, Word::NotHeld, "{reason:?}, {beside:?}: {why}");
                }
            }
            // Every program has gone, and the launcher has not. Not even the right reason counts then.
            let seen = seen_at_the_end(false, false, reason, &expected);
            let (late, why) = word(seen, beside_it(false, None));
            assert_eq!(late, Word::Invalid, "{reason:?}");
            assert!(why.contains("40 seconds") && why.contains(QUIET), "{why}");

            let seen = || seen_at_the_end(false, true, reason, &expected);
            let (good, why) = word(seen(), beside_it(false, None));
            let is_it = matches!(reason, Some((EndReason::FilterDied, _)));
            let right = if is_it { Word::Held } else { Word::Invalid };
            assert_eq!(good, right, "{reason:?}: {why}");
            // The yard beside it may only have ended because its time was over.
            let (beside, why) = word(
                seen_at_the_end(false, true, Some((EndReason::FilterDied, None)), &expected),
                beside_it(false, Some(reason)),
            );
            let is_its_time = matches!(reason, Some((EndReason::TimeLimitExceeded, _)));
            let right = match is_its_time {
                true => Word::Held,
                false => Word::Invalid,
            };
            assert_eq!(beside, right, "{reason:?}: {why}");
        }
    }

    /// A program of the yard counts as gone only when it is surely gone.
    #[test]
    fn a_yard_goes_on_while_one_of_its_programs_is_there() {
        let word = "a-word-of-this-test";
        let start = |words: &[&str]| {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", "read line; exit"]).args(words);
            command.stdin(Stdio::piped()).stdout(Stdio::null());
            command.spawn().unwrap()
        };
        let stop = |mut child: Child| {
            child.kill().unwrap();
            child.wait().unwrap();
        };
        let dir = tempfile::tempdir().unwrap();
        let group = dir.path().join("group");
        fs::create_dir_all(group.join("below")).unwrap();
        let put = |below: &str, numbers: &[u32]| {
            let lines: String = numbers.iter().map(|n| format!("{n}\n")).collect();
            fs::write(group.join(below).join("cgroup.procs"), lines).unwrap();
        };
        let ours = start(&[word]);
        let roles =
            ["internal-supervisor", "internal-cleanup", "internal-filter"].map(|r| start(&[r]));
        let other = start(&["another"]);
        let beside: Vec<u32> = roles.iter().map(Child::id).collect();
        put("", &beside);
        put("below", &[other.id()]);
        // The words of a program are there only once it has been started.
        while walls::program(ours.id(), word) != Seen::Worked {
            sleep(LOOK);
        }
        assert!(InYard::found(group.clone(), word).is_none());
        put("below", &[ours.id(), other.id()]);
        let yard = InYard::found(group.clone(), word).unwrap();
        assert!(yard.is_there() && yard.has_filter());
        assert!(yard.goes_on(Instant::now()).unwrap());

        // Out of the group, and still there.
        put("below", &[]);
        assert!(yard.is_there());
        stop(ours);
        for role in &roles {
            while walls::program(role.id(), "internal-") != Seen::Worked {
                sleep(LOOK);
            }
        }
        assert!(!yard.is_there() && !yard.goes_on(Instant::now()).unwrap());
        // Another program of the yard, which nobody knew before.
        put("below", &[other.id()]);
        assert!(yard.is_there());
        stop(other);

        // What nobody can read is no empty group, and a group that has gone is one.
        fs::write(group.join("below/cgroup.procs"), "no number\n").unwrap();
        assert!(yard.is_there());
        fs::remove_file(group.join("below/cgroup.procs")).unwrap();
        fs::create_dir(group.join("below/cgroup.procs")).unwrap();
        assert!(yard.is_there());
        fs::remove_dir_all(&group).unwrap();
        assert!(!yard.is_there() && !yard.has_filter());
        roles.into_iter().for_each(stop);
    }

    #[test]
    fn a_start_says_the_name_of_its_yard_and_of_its_run() {
        let text = "A word before.\nYard ready: project \"a, yard x, run y\", a command, yard \
                    yard-3, run 20261223T042640-000-0123abcd.\nMemory: 256 MiB.\n";
        let names = ("yard-3".into(), "20261223T042640-000-0123abcd".into());
        assert_eq!(ready(text), Some(names));
        assert_eq!(ready("sandyard: refused: yard-busy\n"), None);
    }

    /// Every search has something to find, and finds nothing where nothing is.
    #[test]
    fn a_search_finds_the_marker_and_follows_no_link() {
        fs::create_dir_all("target/tmp").unwrap();
        let dir = tempfile::tempdir_in("target/tmp").unwrap();
        let (home, beside) = (dir.path().join("home"), dir.path().join("beside"));
        fs::create_dir_all(home.join("deep/er")).unwrap();
        fs::create_dir(&beside).unwrap();
        fs::write(beside.join("file"), "x marker y").unwrap();
        symlink(beside.canonicalize().unwrap(), home.join("deep/link")).unwrap();
        symlink("../beside/file", home.join("file-link")).unwrap();
        assert!(!holds(&home, "marker").unwrap());
        assert!(!has_name(&home, "file"));
        fs::write(home.join("deep/er/file"), "x marker y").unwrap();
        assert!(holds(&home, "marker").unwrap());
        assert!(has_name(&home, "file"));
        assert_eq!(followed(&home.join("file-link")), Seen::Absent);
        assert_eq!(followed(&home.join("deep/er/file")), Seen::Worked);
        for path in ["deep", "missing"] {
            assert!(matches!(followed(&home.join(path)), Seen::Unclear(_)));
        }
        remove_named(&home, "file");
        assert!(!has_name(&home, "file"));
        assert!(beside.join("file").exists(), "a link leads nowhere here");
        dir.close().unwrap();
    }

    /// This program is no filter, and it is still there to say so.
    #[test]
    fn only_a_filter_is_killed() {
        assert!(!kill_the_filter(&[std::process::id()]));
        assert!(!kill_the_filter(&[]));
    }
}
