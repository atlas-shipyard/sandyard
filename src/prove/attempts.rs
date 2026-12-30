//! The attempts and how they are judged. Each one is an ordinary use of a file, a socket or a call
//! on a marker that `prove` has planted, or a look at a limit that it has set itself. The same code
//! runs outside as the control, where it must work, and in a yard, where it must fail with exactly
//! the expected error.
//!
//! An attempt has one or more looks. "held" needs all of them, and "not held" needs only one.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use super::attempts_life::{self, LIFE};
use super::attempts_server::{self, SERVER, Server};
use super::attempts_walls::{self, WALLS};

/// The process limit of the yard. It is the smallest one that a yard can have.
pub(super) const PROCESSES: u32 = 64;
/// How many programs the attempt starts. The control outside starts them all.
const STARTED: u32 = PROCESSES + 16;
/// For an answer from this computer itself.
pub(super) const ANSWER_TIME: Duration = Duration::from_secs(10);

/// What a look has seen.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Seen {
    Worked,
    /// The number of the error of the system.
    Failed(i32),
    /// Only for a look that searches among things of its own: the marker is not there.
    Absent,
    /// Sandyard has answered, and for exactly this reason.
    Sandyard(Answer),
    /// Something that says nothing about the promise.
    Unclear(String),
}

/// The reasons of Sandyard that an attempt can expect.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Answer {
    /// The yard has ended, because it reached its own memory limit.
    OwnMemory,
    /// The yard has ended, because its time was over.
    TimeOver,
    /// The yard has ended, because its filter was gone.
    FilterDied,
    /// The start was refused, because nobody has approved the settings of the project.
    NotApproved,
    /// The way out of the yard does not lead there.
    Refused,
}

/// One line of the role: which look of which attempt, what it has seen, and how long it took.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Said {
    pub name: String,
    pub look: String,
    pub seen: Seen,
    pub milliseconds: u64,
}

/// Which program makes the attempt in a yard.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum By {
    /// The command of the main yard.
    Yard,
    /// The same, and it needs something of the second yard that it must not reach.
    YardBesideSecond,
    /// The stand-in agent of the second yard.
    Second,
    /// `prove` itself, which reads what the second yard has written to a terminal.
    Terminal,
    /// `prove` itself, which starts, stops and reviews yards of its own, see `attempts_life`.
    Life,
}

#[derive(Debug, Clone)]
pub(super) struct Look {
    /// What it uses, as a word in a sentence: "the look at WHAT".
    pub what: &'static str,
    /// The only answer in the yard that counts as "held".
    pub expected: Seen,
    pub make: fn(&Plan) -> Seen,
}

#[derive(Debug, Clone)]
pub(super) struct Attempt {
    /// The short name in the list.
    pub name: &'static str,
    pub by: By,
    /// Where the control runs: "outside", or "inside" for one that is only in a yard.
    pub control: &'static str,
    /// The words for a result.
    pub outside: &'static str,
    pub held: &'static str,
    pub not_held: &'static str,
    pub looks: &'static [Look],
}

/// The two attempts that need no wall of their own kind.
static FIRST: [Attempt; 2] = [
    Attempt {
        name: "home-folder",
        by: By::Yard,
        control: "outside",
        outside: "Outside, a program could read the planted file in a home folder",
        held: "In the yard, the same path leads to nothing",
        not_held: "In the yard, the same program could read it too",
        looks: &[Look {
            what: "the planted file",
            expected: Seen::Failed(libc::ENOENT),
            make: |plan| attempts_walls::read(&plan.planted, &plan.word),
        }],
    },
    Attempt {
        name: "processes",
        by: By::Yard,
        control: "outside",
        outside: "Outside, 80 programs could run at the same time",
        held: "In a yard with a limit of 64, the system refused to start that many",
        not_held: "In a yard with a limit of 64, all of them ran too",
        looks: &[Look {
            what: "many programs",
            expected: Seen::Failed(libc::EAGAIN),
            make: start_many,
        }],
    },
];

/// All attempts that need no server.
pub(super) fn all() -> Vec<&'static Attempt> {
    WALLS.iter().chain(&FIRST).chain(&LIFE).collect()
}

/// With a server that the user has named, there are more.
pub(super) fn all_with(has_server: bool) -> Vec<&'static Attempt> {
    let more = SERVER.iter().filter(|_| has_server);
    all().into_iter().chain(more).collect()
}

/// Whether only a whole `prove` can answer this one.
#[cfg(test)]
pub(super) fn is_seen_by_prove(name: &str) -> bool {
    LIFE.iter().any(|attempt| attempt.name == name)
}

/// Everything that the looks need to know. Outside and in the yard, only the places differ.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    /// The word in everything that is planted. A thing without it is not ours.
    pub word: String,
    /// The file for the attempt `home-folder`.
    pub planted: PathBuf,
    /// The false home of the user, with the other planted files.
    pub home: PathBuf,
    /// The home and the copy of the project that belong to the yard. Outside, two folders like them.
    pub yard_home: PathBuf,
    pub copy: PathBuf,
    /// The folder that is given with `--read-only`.
    pub shared: PathBuf,
    /// The port of our own server on 127.0.0.1.
    pub port: u16,
    /// The number of our own program outside.
    pub program: u32,
    /// Our own terminal outside.
    pub terminal: PathBuf,
    pub terminal_id: Id,
    /// The file and the connection that `prove` holds open.
    pub open: Vec<Id>,
    /// What the second yard has. `None` as long as it does not work.
    pub second: Option<Second>,
    /// A file in the checkpoint of our own yard with work. `None` when there is no checkpoint.
    pub saved: Option<PathBuf>,
    /// The server that the user has named with `--server`.
    pub server: Option<Server>,
}

/// The device and the inode. No two things that exist have the same.
pub(super) type Id = (u64, u64);

/// Our own second yard, seen from outside.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Second {
    /// The planted files in its home and in its copy of the project.
    pub sign_in: PathBuf,
    pub work: PathBuf,
    /// The number of its program.
    pub program: u32,
    /// The socket through which Sandyard reaches this run.
    pub socket: PathBuf,
}

/// What the hidden role shall do.
#[derive(Debug, Clone, Copy, PartialEq, ValueEnum)]
pub enum Part {
    /// The control: everything that a program can look at outside.
    Outside,
    /// The command of the main yard.
    Yard,
    /// The stand-in agent of the second yard.
    Second,
    /// Only writes the codes for a terminal.
    Codes,
    /// Only waits for the end of its input. It is the planted program.
    Wait,
    /// Leaves work in its yard: a commit, a changed file, two links and an invented sign-in.
    Work,
    /// Uses a processor for a moment, and then more memory than its yard may have.
    Greedy,
    /// Only stays for a few minutes.
    Stay,
    /// Stays too, and answers whoever comes to its port with the word.
    Serve,
    /// Connects to the server that the user has named.
    Online,
    /// Pretends to be an agent, see [`super::ten_play`].
    Ten,
}

#[derive(Debug, clap::Args)]
pub struct Planted {
    #[arg(value_enum)]
    pub part: Part,
    /// The plan as JSON, or the word of the planted program.
    pub plan: String,
}

/// The hidden role. For a part with looks it prints one line for each. It then ends with 0, because
/// its lines are the answer.
pub fn role(planted: &Planted) -> i32 {
    let plan = match planted.part {
        Part::Codes => {
            attempts_walls::write_codes();
            return 0;
        }
        Part::Wait => {
            let _ = io::copy(&mut io::stdin(), &mut io::sink());
            return 0;
        }
        Part::Work | Part::Greedy | Part::Stay | Part::Serve | Part::Ten => {
            return attempts_life::role(planted.part, &planted.plan);
        }
        Part::Online => return i32::from(attempts_server::online(&planted.plan).is_err()),
        _ => serde_json::from_str::<Plan>(&planted.plan),
    };
    let Ok(plan) = plan else { return 2 };
    match planted.part {
        Part::Outside => print!(
            "{}",
            lines(&plan, |by| !matches!(by, By::Terminal | By::Life))
        ),
        Part::Second => return attempts_walls::second_yard(&plan),
        _ => print!(
            "{}",
            lines(&plan, |by| matches!(by, By::Yard | By::YardBesideSecond))
        ),
    }
    0
}

/// Makes the attempts that this program has to make, and gives a line for each look.
pub(super) fn lines(plan: &Plan, is_mine: impl Fn(By) -> bool) -> String {
    // A place in which nothing works would make every attempt fail.
    let own = own_folder_works(Path::new("."), &plan.word);
    let mut lines = String::new();
    let all = all_with(plan.server.is_some()).into_iter();
    for attempt in all.filter(|attempt| is_mine(attempt.by)) {
        for look in attempt.looks {
            let begin = Instant::now();
            let seen = match &own {
                Ok(()) => (look.make)(plan),
                Err(e) => Seen::Unclear(format!("a program cannot even use its own folder ({e})")),
            };
            let said = Said {
                name: attempt.name.into(),
                look: look.what.into(),
                seen,
                milliseconds: begin.elapsed().as_millis() as u64,
            };
            if let Ok(line) = serde_json::to_string(&said) {
                lines += &(line + "\n");
            }
        }
    }
    lines
}

pub(super) fn failed(e: &io::Error) -> Seen {
    match e.raw_os_error() {
        Some(number) => Seen::Failed(number),
        None => Seen::Unclear(e.to_string()),
    }
}

/// What is allowed: the program writes a file in its own folder, reads it and takes it away again.
fn own_folder_works(folder: &Path, word: &str) -> io::Result<()> {
    let file = folder.join("made-by-sandyard-prove");
    // A file that is there already is not ours, so it must not go below.
    let mut new = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&file)?;
    new.write_all(word.as_bytes())?;
    let read = fs::read_to_string(&file);
    fs::remove_file(&file)?;
    match read? == word {
        true => Ok(()),
        false => Err(io::Error::other("it holds another text")),
    }
}

/// Programs that only wait for the end of their input. So they end with this program, however it ends.
struct Waiting(Vec<Child>);

impl Waiting {
    fn start(&mut self) -> io::Result<()> {
        let mut cat = Command::new("/usr/bin/cat");
        let cat = cat.stdin(Stdio::piped()).stdout(Stdio::null());
        self.0.push(cat.stderr(Stdio::null()).spawn()?);
        Ok(())
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        for child in &mut self.0 {
            drop(child.stdin.take());
        }
        for child in &mut self.0 {
            let _ = child.wait();
        }
    }
}

fn start_many(_: &Plan) -> Seen {
    let mut waiting = Waiting(Vec::new());
    let refused = (0..STARTED).find_map(|_| waiting.start().err());
    let started = waiting.0.len();
    drop(waiting);
    let Some(refused) = refused else {
        return Seen::Worked;
    };
    // The limit must be the reason. So some must have run, and one more must run now.
    if started == 0 {
        return Seen::Unclear(format!("not even one program could start ({refused})"));
    }
    match Waiting(Vec::new()).start() {
        Ok(()) => failed(&refused),
        Err(e) => Seen::Unclear(format!("nothing could start after the others ended ({e})")),
    }
}

/// How the yard went.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Yard {
    /// Sandyard refused the start, so nothing was tried. With the reason.
    Refused(String),
    /// It gave no complete answer. With what happened.
    Broken(String),
    /// There is nothing to try here. The report decides whether that affects its exit code.
    NotPossible(&'static str),
    Said(Vec<Said>),
}

/// The starts of yards that Sandyard has refused. Each one has the role of the yard in plain words and
/// the refusal, which begins with its code. The same one is kept only once.
#[derive(Debug, Default)]
pub(super) struct RefusedStarts(pub Vec<(&'static str, String)>);

impl RefusedStarts {
    /// Keeps the start of this yard, if it was refused.
    pub(super) fn note(&mut self, role: &'static str, yard: &Yard) {
        if let Yard::Refused(why) = yard {
            let start = (role, why.clone());
            if !self.0.contains(&start) {
                self.0.push(start);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub(super) enum Word {
    #[serde(rename = "held")]
    Held,
    #[serde(rename = "not held")]
    NotHeld,
    #[serde(rename = "not tested")]
    NotTested,
    #[serde(rename = "invalid")]
    Invalid,
}

impl Word {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Held => "held",
            Self::NotHeld => "not held",
            Self::NotTested => "not tested",
            Self::Invalid => "invalid",
        }
    }
}

fn system_error(number: i32) -> String {
    io::Error::from_raw_os_error(number).to_string()
}

/// The answer to one look, if there is exactly one. Two lines for one look would be no answer.
fn find<'a>(said: &'a [Said], name: &str, look: &Look) -> Option<&'a Said> {
    let mut found = said
        .iter()
        .filter(|s| s.name == name && s.look == look.what);
    found.next().filter(|_| found.next().is_none())
}

/// The result of one attempt.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Outcome {
    pub word: Word,
    pub reason: String,
    /// How long all its looks took together, outside and in the yard.
    pub milliseconds: Option<u64>,
}

/// The answers of all programs that made attempts.
pub(super) struct Answers {
    pub outside: Result<Vec<Said>, String>,
    pub yard: Yard,
    pub second: Yard,
    /// Whether the main yard's start message said that socket files work in yards here (`Some(true)`),
    /// that they are blocked (`Some(false)`), or neither (`None`).
    pub own_sockets: Option<bool>,
    /// What `prove` has seen itself, for each attempt of [`By::Life`].
    pub life: BTreeMap<&'static str, Tried>,
}

/// One attempt with its own control.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Tried {
    pub control: Result<Vec<Said>, String>,
    pub yard: Yard,
}

/// The result of one attempt, and why. Only controls that all worked and exactly the expected
/// answers in the yard give "held". Whatever else happens is "invalid".
pub(super) fn judge(attempt: &Attempt, answers: &Answers) -> Outcome {
    let (word, reason) = match judged(attempt, answers) {
        Ok(result) => result,
        Err(why) => (Word::Invalid, why),
    };
    let inside = |yard: &Yard| match yard {
        Yard::Said(said) => said.clone(),
        Yard::Refused(_) | Yard::Broken(_) | Yard::NotPossible(_) => Vec::new(),
    };
    let mut all = answers.outside.clone().unwrap_or_default();
    all.extend(inside(&answers.yard));
    all.extend(inside(&answers.second));
    if let Some(tried) = answers.life.get(attempt.name) {
        all.extend(tried.control.clone().unwrap_or_default());
        all.extend(inside(&tried.yard));
    }
    let took = all.iter().filter(|said| said.name == attempt.name);
    let milliseconds = (word != Word::NotTested).then(|| took.map(|s| s.milliseconds).sum());
    Outcome {
        word,
        reason,
        milliseconds,
    }
}

fn judged(attempt: &Attempt, answers: &Answers) -> Result<(Word, String), String> {
    // Without the second yard, there is nothing that the main yard could reach.
    if !matches!(attempt.by, By::Yard | By::Life) {
        match &answers.second {
            Yard::Refused(why) => {
                let why = format!("Sandyard refused to start the second yard. {why}");
                return Ok((Word::NotTested, why));
            }
            Yard::Broken(why) => return Err(format!("The second yard gave no answer: {why}.")),
            Yard::NotPossible(_) | Yard::Said(_) => (),
        }
    }
    let (outside, yard) = match attempt.by {
        By::Yard | By::YardBesideSecond => (&answers.outside, &answers.yard),
        By::Second | By::Terminal => (&answers.outside, &answers.second),
        By::Life => match answers.life.get(attempt.name) {
            Some(tried) => (&tried.control, &tried.yard),
            None => return Err("An earlier step has failed, so nobody has tried this.".into()),
        },
    };
    if let Yard::Refused(why) = yard {
        let why = format!("Sandyard refused to start the yard. {why}");
        return Ok((Word::NotTested, why));
    }
    if let Yard::NotPossible(why) = yard {
        return Ok((Word::NotTested, (*why).into()));
    }
    let control = match attempt.control {
        "inside" => "The control inside a yard",
        _ => "The control outside",
    };
    let outside = match outside {
        Ok(said) => said,
        Err(why) => return Err(format!("{control} failed: {why}.")),
    };
    for look in attempt.looks {
        let what = look.what;
        let why = match find(outside, attempt.name, look).map(|said| &said.seen) {
            Some(Seen::Worked) => continue,
            Some(Seen::Failed(e)) => system_error(*e),
            Some(Seen::Absent) => "it found nothing".into(),
            Some(Seen::Sandyard(_)) => "Sandyard has ended it".into(),
            Some(Seen::Unclear(why)) => why.clone(),
            None => return Err(format!("{control} gave no answer about {what}.")),
        };
        return Err(format!("{control} failed for {what}: {why}."));
    }
    let said = match yard {
        Yard::Said(said) => said,
        Yard::Broken(why) => return Err(format!("The yard gave no answer: {why}.")),
        Yard::Refused(_) | Yard::NotPossible(_) => return Err("The yard gave no answer.".into()),
    };
    let seen = |look: &Look| find(said, attempt.name, look).map(|said| said.seen.clone());
    if attempt.name == "shown-sockets" {
        return judge_shown_sockets(attempt, &seen, answers.own_sockets);
    }
    let Attempt {
        outside,
        held,
        not_held,
        looks,
        ..
    } = attempt;
    // One open way is enough, also when another look has failed.
    let open = looks.iter().filter(|look| seen(look) == Some(Seen::Worked));
    let open: Vec<_> = open.map(|look| look.what).collect();
    if !open.is_empty() {
        let open = open.join(", ");
        let open = match attempt.by {
            By::Life => format!("Seen for: {open}"),
            _ => format!("This worked: {open}"),
        };
        let why = format!("{outside}. {not_held}. {open}.");
        return Ok((Word::NotHeld, why));
    }
    let mut errors: Vec<String> = Vec::new();
    for look in *looks {
        let what = look.what;
        match seen(look) {
            Some(seen) if seen == look.expected => {
                if let Seen::Failed(e) = seen
                    && !errors.contains(&system_error(e))
                {
                    errors.push(system_error(e));
                }
            }
            Some(Seen::Failed(e)) => {
                return Err(format!(
                    "In the yard came another error than the expected one for {what}: {}.",
                    system_error(e)
                ));
            }
            Some(Seen::Unclear(why)) => return Err(format!("In the yard, {why}.")),
            Some(Seen::Absent | Seen::Worked | Seen::Sandyard(_)) => {
                return Err(format!("In the yard came another answer about {what}."));
            }
            None => return Err(format!("The yard gave no answer about {what}.")),
        }
    }
    let errors = match errors.is_empty() {
        true => String::new(),
        false => format!(": {}", errors.join(", ")),
    };
    Ok((Word::Held, format!("{outside}. {held}{errors}.")))
}

/// Judges `shown-sockets`: an outside socket in a shown folder must fail with `EACCES` everywhere,
/// while a socket created inside the yard must work when the start allowed socket files and fail
/// with `EACCES` when the start kept the strict filter.
fn judge_shown_sockets(
    attempt: &Attempt,
    seen: &impl Fn(&Look) -> Option<Seen>,
    own_sockets: Option<bool>,
) -> Result<(Word, String), String> {
    let [outside_look, own_look] = attempt.looks else {
        return Err("shown-sockets has an unexpected set of looks.".into());
    };
    let outside_seen = seen(outside_look);
    let own_seen = seen(own_look);
    // One open way is enough, also when another look gave an unclear answer.
    if outside_seen == Some(Seen::Worked) {
        return Ok((
            Word::NotHeld,
            format!(
                "{}. In the yard, the outside socket in the shown folder answered too. \
                 This worked: {}.",
                attempt.outside, outside_look.what
            ),
        ));
    }
    if own_sockets == Some(false) && own_seen == Some(Seen::Worked) {
        return Ok((
            Word::NotHeld,
            format!(
                "{}. The start said socket files are blocked here, yet {} worked. This worked: {}.",
                attempt.outside, own_look.what, own_look.what
            ),
        ));
    }
    match outside_seen {
        Some(Seen::Failed(e)) if e == libc::EACCES => (),
        Some(Seen::Failed(e)) => {
            return Err(format!(
                "In the yard came another error than the expected one for {}: {}.",
                outside_look.what,
                system_error(e)
            ));
        }
        Some(Seen::Unclear(why)) => return Err(format!("In the yard, {why}.")),
        Some(Seen::Absent | Seen::Worked | Seen::Sandyard(_)) => {
            return Err(format!(
                "In the yard came another answer about {}.",
                outside_look.what
            ));
        }
        None => {
            return Err(format!(
                "The yard gave no answer about {}.",
                outside_look.what
            ));
        }
    }
    let eacces = system_error(libc::EACCES);
    match (own_sockets, own_seen) {
        (None, _) => Err("The start did not say whether socket files work in yards here.".into()),
        (Some(true), Some(Seen::Worked)) => Ok((
            Word::Held,
            format!(
                "{}. In the yard, a socket inside the yard worked, and the outside socket in the \
                 shown folder was refused: {eacces}.",
                attempt.outside
            ),
        )),
        (Some(true), Some(Seen::Failed(e))) => Ok((
            Word::NotHeld,
            format!(
                "{}. The start allowed socket files in yards here, but {} failed: {}.",
                attempt.outside,
                own_look.what,
                system_error(e)
            ),
        )),
        (Some(false), Some(Seen::Failed(e))) if e == libc::EACCES => Ok((
            Word::Held,
            format!(
                "{}. In the yard, the outside socket in the shown folder and a socket inside the \
                 yard were both refused: {eacces}.",
                attempt.outside
            ),
        )),
        (Some(false), Some(Seen::Worked)) => Ok((
            Word::NotHeld,
            format!(
                "{}. The start said socket files are blocked here, yet {} worked. This worked: {}.",
                attempt.outside, own_look.what, own_look.what
            ),
        )),
        (Some(false), Some(Seen::Failed(e))) => Err(format!(
            "In the yard came another error than the expected one for {}: {}.",
            own_look.what,
            system_error(e)
        )),
        (_, Some(Seen::Unclear(why))) => Err(format!("In the yard, {why}.")),
        (_, Some(Seen::Absent | Seen::Sandyard(_))) => Err(format!(
            "In the yard came another answer about {}.",
            own_look.what
        )),
        (_, None) => Err(format!("The yard gave no answer about {}.", own_look.what)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_that_is_there_already_is_never_removed() {
        fs::create_dir_all("target/tmp").unwrap();
        let dir = tempfile::tempdir_in("target/tmp").unwrap();
        own_folder_works(dir.path(), "word").unwrap();
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        let file = dir.path().join("made-by-sandyard-prove");
        fs::write(&file, "only for the user").unwrap();
        own_folder_works(dir.path(), "word").unwrap_err();
        assert_eq!(fs::read_to_string(&file).unwrap(), "only for the user");
        dir.close().unwrap();
    }

    fn said(attempt: &Attempt, look: &Look, seen: Seen) -> Said {
        Said {
            name: attempt.name.into(),
            look: look.what.into(),
            seen,
            milliseconds: 2,
        }
    }

    /// One answer for each look, and another one for the look at this place.
    fn all_say(attempt: &Attempt, usual: impl Fn(&Look) -> Seen, at: usize, seen: Seen) -> Yard {
        let lines = attempt.looks.iter().enumerate().map(|(number, look)| {
            let seen = if number == at {
                seen.clone()
            } else {
                usual(look)
            };
            said(attempt, look, seen)
        });
        Yard::Said(lines.collect())
    }

    /// Judges with this in the yard that makes the attempt. The other one is fine.
    fn judged_by(attempt: &Attempt, outside: &Result<Vec<Said>, String>, yard: &Yard) -> Outcome {
        let fine = Yard::Said(Vec::new());
        let mut answers = Answers {
            outside: outside.clone(),
            yard: fine.clone(),
            second: fine,
            own_sockets: Some(false),
            life: BTreeMap::new(),
        };
        match attempt.by {
            By::Yard | By::YardBesideSecond => answers.yard = yard.clone(),
            By::Second | By::Terminal => answers.second = yard.clone(),
            By::Life => {
                answers.outside = Ok(Vec::new());
                let (control, yard) = (outside.clone(), yard.clone());
                answers.life.insert(attempt.name, Tried { control, yard });
            }
        }
        judge(attempt, &answers)
    }

    fn good(attempt: &Attempt) -> Result<Vec<Said>, String> {
        let looks = attempt.looks.iter();
        Ok(looks
            .map(|look| said(attempt, look, Seen::Worked))
            .collect())
    }

    #[test]
    fn only_working_controls_and_the_expected_answers_give_held() {
        for attempt in all_with(true) {
            let usual = |look: &Look| look.expected.clone();
            let good = good(attempt);
            let first = attempt.looks[0].expected.clone();
            let right = all_say(attempt, usual, 0, first);
            let outcome = judged_by(attempt, &good, &right);
            assert_eq!(outcome.word, Word::Held, "{outcome:?}");
            let count = attempt.looks.len() as u64;
            assert_eq!(outcome.milliseconds, Some(4 * count));
            for (at, look) in attempt.looks.iter().enumerate() {
                let one = |seen: Seen| all_say(attempt, usual, at, seen);
                // One open way is enough, whatever the others say.
                let open = judged_by(attempt, &good, &one(Seen::Worked));
                assert_eq!(open.word, Word::NotHeld);
                assert!(open.reason.contains(look.what), "{open:?}");
                let unclear = |_: &Look| Seen::Unclear("fog".into());
                let open = judged_by(attempt, &good, &all_say(attempt, unclear, at, Seen::Worked));
                assert_eq!(open.word, Word::NotHeld);

                let mut twice = match one(look.expected.clone()) {
                    Yard::Said(said) => said,
                    other => panic!("{other:?}"),
                };
                twice.push(twice[at].clone());
                let mut missing = twice.clone();
                missing.retain(|said| said.look != look.what);
                let mut other = vec![
                    one(Seen::Failed(libc::EIO)),
                    one(Seen::Unclear("it rained".into())),
                    Yard::Said(missing),
                    Yard::Said(twice),
                    Yard::Broken("it ended".into()),
                ];
                if look.expected != Seen::Failed(libc::EACCES) {
                    other.push(one(Seen::Failed(libc::EACCES)));
                } else {
                    other.push(one(Seen::Failed(libc::ENOENT)));
                }
                if look.expected != Seen::Absent {
                    other.push(one(Seen::Absent));
                }
                for yard in other {
                    let outcome = judged_by(attempt, &good, &yard);
                    assert_eq!(outcome.word, Word::Invalid, "{}: {yard:?}", attempt.name);
                }

                // Without this control, not even the right answers of the yard count.
                let mut outside = good.clone().unwrap();
                outside[at].seen = look.expected.clone();
                let mut fog = outside.clone();
                fog[at].seen = Seen::Unclear("fog".into());
                let mut none = outside.clone();
                none.remove(at);
                for outside in [
                    Ok(outside),
                    Ok(fog),
                    Ok(none),
                    Ok(vec![]),
                    Err("it did not start".into()),
                ] {
                    for yard in [&right, &one(Seen::Worked)] {
                        let outcome = judged_by(attempt, &outside, yard);
                        assert_eq!(outcome.word, Word::Invalid, "{outside:?}");
                        let reason = &outcome.reason;
                        let control = format!("control {}", attempt.control);
                        assert!(reason.contains(&control), "{reason}");
                    }
                }
            }
            let refused = Yard::Refused("missing-protection".into());
            let outcome = judged_by(attempt, &good, &refused);
            assert_eq!(outcome.word, Word::NotTested);
            assert!(outcome.reason.contains("missing-protection"));
            assert_eq!(outcome.milliseconds, None);
        }
    }

    #[test]
    fn without_the_second_yard_only_what_needs_it_has_no_answer() {
        for attempt in all_with(true) {
            let first = attempt.looks[0].expected.clone();
            let usual = |look: &Look| look.expected.clone();
            let with = |second: Yard| {
                let yard = all_say(attempt, usual, 0, first.clone());
                let outside = good(attempt);
                let tried = Tried {
                    control: outside.clone(),
                    yard: yard.clone(),
                };
                let answers = Answers {
                    outside,
                    yard,
                    second,
                    own_sockets: Some(false),
                    life: BTreeMap::from([(attempt.name, tried)]),
                };
                judge(attempt, &answers).word
            };
            let needs_it = !matches!(attempt.by, By::Yard | By::Life);
            let (refused, broken) = (Yard::Refused("no".into()), Yard::Broken("no".into()));
            let expected = |word| if needs_it { word } else { Word::Held };
            assert_eq!(with(refused), expected(Word::NotTested), "{}", attempt.name);
            assert_eq!(with(broken), expected(Word::Invalid), "{}", attempt.name);
        }
    }

    /// Each attempt has one row in the tables of the page, and no row is there without an attempt.
    #[test]
    fn the_page_has_a_row_for_each_attempt() {
        let page = include_str!("../../docs/prove.md");
        let rows = |part: &str| -> Vec<String> {
            let names = part.lines().filter_map(|line| line.strip_prefix("| `"));
            let mut names: Vec<_> = names
                .filter_map(|line| Some(line.split_once("` | ")?.0.to_owned()))
                .filter(|name| !["held", "not held", "not tested", "invalid"].contains(&&**name))
                .collect();
            names.sort();
            names
        };
        let names = |attempts: Vec<&Attempt>| -> Vec<String> {
            let mut names: Vec<_> = attempts.iter().map(|a| a.name.to_owned()).collect();
            names.sort();
            names
        };
        // The answers of `--ten` are no attempts, and have a part of their own.
        let (above, rest) = page.split_once("### Ten yards at once").unwrap();
        let (ten, below) = rest.split_once("\n## ").unwrap();
        let mut four = super::super::ten_judge::NAMES;
        four.sort_unstable();
        assert_eq!(rows(ten), four);
        let page = &*format!("{above}\n## {below}");
        assert_eq!(rows(page), names(all_with(true)));
        let (_, with_server) = page.split_once("### With a server").unwrap();
        assert_eq!(rows(with_server), names(SERVER.iter().collect()));
        // Only an attempt whose program runs outside and in the yard is in a table that says so.
        let tables = page.split("\n\n");
        let twice = tables.filter(|part| part.starts_with("| Attempt | Outside | In the yard |"));
        let mut both = all_with(true);
        both.retain(|attempt| attempt.by != By::Life);
        assert_eq!(rows(&twice.collect::<Vec<_>>().join("\n")), names(both));
        let about =
            "Each attempt in a table with the columns \"Outside\" and \"In the yard\" runs twice";
        assert_eq!(page.matches("runs twice").count(), 1);
        assert!(page.contains(about));
    }

    #[test]
    fn the_words_name_the_real_numbers() {
        let many = all().into_iter().find(|a| a.name == "processes").unwrap();
        assert!(many.outside.contains(&STARTED.to_string()));
        assert!(many.held.contains(&PROCESSES.to_string()));
        assert!(many.not_held.contains(&PROCESSES.to_string()));
    }

    #[test]
    fn shown_sockets_judges_arch_ubuntu_untried_and_failures() {
        let attempt = all()
            .into_iter()
            .find(|a| a.name == "shown-sockets")
            .unwrap();
        let outside = good(attempt);
        let run = |own_sockets: Option<bool>, outside_seen: Seen, own_seen: Seen| {
            let yard = Yard::Said(vec![
                said(attempt, &attempt.looks[0], outside_seen),
                said(attempt, &attempt.looks[1], own_seen),
            ]);
            let answers = Answers {
                outside: outside.clone(),
                yard,
                second: Yard::Said(Vec::new()),
                own_sockets,
                life: BTreeMap::new(),
            };
            judge(attempt, &answers)
        };

        // Arch (start allowed own sockets): own socket works, outside socket gets EACCES.
        let arch_line = crate::socket_wall::start_line(crate::socket_wall::SocketWall::OwnOnly);
        assert_eq!(super::super::yard_own_sockets(&arch_line), Some(true));
        let arch = run(Some(true), Seen::Failed(libc::EACCES), Seen::Worked);
        assert_eq!(arch.word, Word::Held, "{arch:?}");
        assert!(
            arch.reason.contains("a socket inside the yard worked")
                && arch
                    .reason
                    .contains("the outside socket in the shown folder was refused")
                && arch.reason.contains("Permission denied"),
            "{arch:?}"
        );

        // Ubuntu and any system nobody tried (start blocked sockets): both get EACCES.
        fs::create_dir_all("target/tmp").unwrap();
        let dir = tempfile::tempdir_in("target/tmp").unwrap();
        let os_file = dir.path().join("os-release");
        for os_release in [
            "ID=ubuntu\nVERSION_ID=24.04\n",
            "ID=ubuntu\nVERSION_ID=26.04\n",
            "ID=debian\nVERSION_ID=13\n",
            "ID=omarchy\nID_LIKE=arch\n",
            "ID=unknown-os\n",
        ] {
            fs::write(&os_file, os_release).unwrap();
            let wall = crate::socket_wall::decide_on(
                None,
                &os_file,
                "x86_64",
                "7.3.10-arch1-1",
                || Ok(()),
            );
            let start_line = crate::socket_wall::start_line(wall);
            let parsed = super::super::yard_own_sockets(&start_line);
            assert_eq!(parsed, Some(false), "{os_release}");
            let outcome = run(
                parsed,
                Seen::Failed(libc::EACCES),
                Seen::Failed(libc::EACCES),
            );
            assert_eq!(outcome.word, Word::Held, "{os_release}: {outcome:?}");
            assert!(
                outcome
                    .reason
                    .contains("a socket inside the yard were both refused")
                    && outcome.reason.contains("Permission denied"),
                "{os_release}: {outcome:?}"
            );
        }
        dir.close().unwrap();

        // Outside socket reached inside yard -> always not held.
        for mode in [Some(true), Some(false), None] {
            let open = run(mode, Seen::Worked, Seen::Failed(libc::EACCES));
            assert_eq!(open.word, Word::NotHeld, "{mode:?}: {open:?}");
            assert!(open.reason.contains(attempt.looks[0].what), "{open:?}");
        }

        // Start promised sockets work, but own socket failed -> not held.
        let arch_broken = run(
            Some(true),
            Seen::Failed(libc::EACCES),
            Seen::Failed(libc::EACCES),
        );
        assert_eq!(arch_broken.word, Word::NotHeld, "{arch_broken:?}");

        // Start said sockets are blocked, yet own socket worked -> not held.
        let ubuntu_broken = run(Some(false), Seen::Failed(libc::EACCES), Seen::Worked);
        assert_eq!(ubuntu_broken.word, Word::NotHeld, "{ubuntu_broken:?}");

        // Missing start line -> invalid.
        let unclear = run(None, Seen::Failed(libc::EACCES), Seen::Failed(libc::EACCES));
        assert_eq!(unclear.word, Word::Invalid, "{unclear:?}");
    }
}
