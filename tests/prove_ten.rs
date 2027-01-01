//! `sandyard prove --ten`, as a user runs it: ten real yards that hold real memory. These tests look at
//! what it says before it starts, at what it says about a try that went wrong, and at what is left.
//!
//! The ten work only for a short time here, and most tests leave out the plain `prove`. Only a test
//! build can do that. One more test is as long as for a user and runs only when it is named, see
//! [`as_long_as_for_a_user`].
#![cfg(debug_assertions)]

mod helpers;

use helpers::{
    failpoints::{roles, until},
    memory::{free_mib, wait_for_memory},
    owner::{Owner, property},
    prove::{LastOrder, Work, nothing_is_left, place, services, traced},
    terminal::{Guard, Window},
};
use sandyard::types::REFUSAL_EXIT_CODE;
use serde_json::Value;
use std::{
    fs,
    os::unix::process::ExitStatusExt,
    path::Path,
    process::{Command, Stdio},
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        roles();
    }
    role
};

const PATIENCE: Duration = Duration::from_secs(120);
const WHOLE_TRY: Duration = Duration::from_secs(600);
/// Without the plain `prove`, and with little work. Also without the look at the swap: what other programs
/// move there meanwhile ends the ten at once, and a try that was broken off shows nothing of what a test
/// looks for.
const SHORT: &str = "prove ten alone\nprove short work\nprove no look at the swap\n";
const PRETEND: &str = "These were pretend agents, not real ones.\n";
const NAMES: [&str; 4] = [
    "ten-at-once",
    "greedy-yard",
    "delay-outside",
    "nothing-left",
];

/// The room is shared by all yards of a user, so these tests run one after the other.
fn turn() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock().unwrap_or_else(|e| e.into_inner())
}

fn ten(owner: &Owner, options: &[&str]) -> Command {
    let mut command = owner.sandyard();
    command.args(["prove", "--ten"]).args(options);
    command.stdin(Stdio::null());
    command
}

/// One try that runs, and what it has said so far.
struct Try {
    child: Guard,
    out: tempfile::NamedTempFile,
    err: tempfile::NamedTempFile,
}

impl Try {
    fn start(command: &mut Command) -> Self {
        let file = || tempfile::NamedTempFile::new_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let (out, err) = (file(), file());
        command.stdout(out.reopen().unwrap());
        command.stderr(err.reopen().unwrap());
        let child = Guard(command.spawn().unwrap());
        Self { child, out, err }
    }

    fn said(&self) -> String {
        fs::read_to_string(self.err.path()).unwrap()
    }

    /// Waits until this step of the ten has begun.
    #[track_caller]
    fn comes_to(&mut self, step: usize) {
        let words = format!("{step} of 7: ");
        until("the next step", PATIENCE, || {
            let ended = self.child.0.try_wait().unwrap();
            assert!(ended.is_none(), "{ended:?} {}{}", self.said(), self.out());
            self.said().contains(&words)
        });
    }

    fn out(&self) -> String {
        fs::read_to_string(self.out.path()).unwrap()
    }

    #[track_caller]
    fn end(&mut self) -> (Option<i32>, String, String) {
        let mut status = None;
        until("the whole try ends", WHOLE_TRY, || {
            status = self.child.0.try_wait().unwrap();
            status.is_some()
        });
        println!("{}", self.out().rsplit("\n\n").next().unwrap());
        (status.unwrap().code(), self.out(), self.said())
    }

    /// The four answers of a try with `--json`.
    #[track_caller]
    fn answers(&mut self) -> [(String, String); 4] {
        let (code, out, err) = self.end();
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
        let value: Value = serde_json::from_str(&out).unwrap();
        fits_the_schema(&value);
        let results = value["data"]["ten"]["results"].as_array().unwrap();
        let text = |value: &Value| value.as_str().unwrap().to_owned();
        let answer = |(result, name): (&Value, &str)| {
            assert_eq!(result["name"], name);
            (text(&result["result"]), text(&result["reason"]))
        };
        let answers: Vec<_> = results.iter().zip(NAMES).map(answer).collect();
        println!("{answers:#?}");
        answers.try_into().unwrap()
    }
}

#[track_caller]
fn fits_the_schema(value: &Value) {
    let schema = include_str!("../docs/schema/prove.json");
    let schema = jsonschema::validator_for(&serde_json::from_str(schema).unwrap()).unwrap();
    assert!(schema.is_valid(value), "{value}");
}

fn words(answers: &[(String, String); 4]) -> [&str; 4] {
    [0, 1, 2, 3].map(|i| &*answers[i].0)
}

/// The services of this folder that still work.
fn active(place: &Path) -> Vec<(String, String)> {
    let state = |unit: String| {
        let state = property(&unit, "ActiveState");
        (unit, state)
    };
    let all = services(place).into_iter().map(state);
    all.filter(|(_, state)| !matches!(&**state, "failed" | "inactive"))
        .collect()
}

/// The service of this yard of the ten.
fn unit_of(place: &Path, yard: &str) -> String {
    let ready = fs::read_to_string(place.join(format!("life/{yard}.err"))).unwrap();
    let ready = ready.lines().find(|l| l.starts_with("Yard ready: "));
    let (_, run) = ready.unwrap().rsplit_once(", run ").unwrap();
    let unit = format!("sandyard-{}.service", run.trim_end_matches('.'));
    assert!(services(place).contains(&unit));
    unit
}

fn stop(unit: &str) {
    let mut stop = Command::new("/usr/bin/systemctl");
    stop.args(["--user", "stop", unit]);
    assert!(stop.status().unwrap().success());
}

/// The number of the pretend agent in this service.
fn agent_in(unit: &str) -> i32 {
    let entries = fs::read_dir("/proc").unwrap().flatten();
    let numbers = entries.filter_map(|entry| entry.file_name().to_str()?.parse().ok());
    let read = |number: &i32, file| {
        let text = fs::read(format!("/proc/{number}/{file}")).unwrap_or_default();
        String::from_utf8_lossy(&text).into_owned()
    };
    // The programs around it have these words too, but not as their first ones.
    let is_it = |number: &i32| {
        let words = read(number, "cmdline");
        let mut words = words.split('\0').skip(1);
        (words.next(), words.next()) == (Some("internal-prove"), Some("ten"))
            && read(number, "cgroup").contains(unit)
    };
    let found: Vec<i32> = numbers.filter(is_it).collect();
    let [agent] = found[..] else {
        panic!("{unit}: {found:?}");
    };
    agent
}

/// Memory that a program outside of all yards really uses, until this is dropped.
fn hold_memory(mib: u64) -> Guard {
    let program = format!(
        "import time\nheld = bytearray(b'x') * ({mib} << 20)\nprint('held', flush=True)\n\
         time.sleep(600)"
    );
    let mut command = Command::new("/usr/bin/python3");
    command.args(["-I", "-c", &program]).stdout(Stdio::piped());
    let mut child = Guard(command.spawn().unwrap());
    let mut line = String::new();
    let mut out = std::io::BufReader::new(child.0.stdout.take().unwrap());
    std::io::BufRead::read_line(&mut out, &mut line).unwrap();
    assert_eq!(line, "held\n");
    child
}

/// The plain part, the ten and the summary, as every user has them. Nothing goes to another computer.
#[test]
fn a_user_sees_ten_yards_and_the_greedy_one_stopped_for_the_others() {
    whole_try("prove short work\nprove no look at the swap\n", 15);
}

/// About five minutes: `cargo test --test prove_ten -- --ignored`.
#[test]
#[ignore = "not in ci.yml: tests/release/run.py runs it, because it takes five minutes"]
fn as_long_as_for_a_user() {
    whole_try("", 160);
}

#[track_caller]
fn whole_try(plan: &str, seconds: u32) {
    let _turn = turn();
    let Some(owner) = Owner::new() else { return };
    fs::write(owner.base.join("fail"), plan).unwrap();
    let place = place(&owner);
    let _last = LastOrder(&place);
    let trace = tempfile::NamedTempFile::new_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let begin = Instant::now();
    let mut whole = Try::start(&mut traced(&ten(&owner, &["--yes"]), trace.path()));
    let (code, out, err) = whole.end();
    println!("{:?}\n{err}\n{out}", begin.elapsed());
    assert_eq!(code, Some(0), "{err}{out}");
    let first = out.lines().next().unwrap();
    assert!(first.starts_with("30 held, 0 not held, "), "{first}");
    assert!(
        first.contains(" Ten yards at once: 4 of 4 held. "),
        "{first}"
    );
    let (_, summary) = out.split_once("\nTen yards at once\n").unwrap();
    let lines: Vec<_> = summary.lines().collect();
    assert_eq!(lines.len(), 5, "{summary}");
    for (line, name) in lines.iter().zip(NAMES) {
        assert!(line.starts_with("  held  "), "{line}");
        assert!(line.ends_with(&format!(" [{name}]")), "{line}");
    }
    for part in [
        &*format!("Ten yards worked at the same time for {seconds} seconds"),
        "The greedy yard (t4) took 100 MiB more each second and was stopped for the others after ",
        "The other nine went on. Its files are still there.",
        "The longest delay was ",
    ] {
        assert!(summary.contains(part), "{part}: {summary}");
    }
    assert!(summary.ends_with(PRETEND), "{summary}");
    // The plan comes before the first step.
    let (plan, steps) = err.split_once("1 of 10: ").unwrap();
    for part in ["GiB of memory", "about 1 minute", "Together about "] {
        assert!(plan.contains(part), "{part}: {plan}");
    }
    assert!(steps.contains("7 of 7: Removing everything again."));
    // Only sockets of this computer. The plain part has one server of its own on it.
    let trace = fs::read_to_string(trace.path()).unwrap();
    assert!(trace.contains("connect("), "the trace has nothing");
    let far = |line: &&str| {
        line.contains("sin_addr") && !line.contains("\"127.") && !line.contains("\"0.0.0.0\"")
            || line.contains("sin6_addr") && !line.contains("\"::1\"")
    };
    // The control for this look.
    let one =
        "7 connect(3, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr(\"192.0.2.7\")}";
    assert!(far(&one));
    assert_eq!(trace.lines().find(far), None);
    nothing_is_left(&owner);
    assert_eq!((owner.yards(), owner.runs()), (vec![], vec![]));
}

#[test]
fn without_a_yes_nothing_starts() {
    let _turn = turn();
    let Some(owner) = Owner::new() else { return };
    fs::write(owner.base.join("fail"), SHORT).unwrap();
    // Nobody is there to answer.
    let (code, out, err) = Try::start(&mut ten(&owner, &[])).end();
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    assert!(err.contains("use `sandyard prove --ten --yes`"), "{err}");
    assert!(err.contains("no network is used"), "{err}");
    // With a server, the plain part does use the network. Nothing starts here either.
    let server = ["--server", "example.com"];
    let (_, _, err) = Try::start(&mut ten(&owner, &server)).end();
    assert!(!err.contains("no network is used"), "{err}");
    assert!(err.contains("connects to example.com"), "{err}");
    let (code, out, _) = Try::start(&mut ten(&owner, &["--json"])).end();
    let value: Value = serde_json::from_str(&out).unwrap();
    fits_the_schema(&value);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE));
    assert!(value["data"].is_null() && value["error"]["code"] == "invalid-command");
    // Also with a yes, a disk without room refuses it.
    owner.rules("[limits]\ndisk_reserve = \"900GiB\"\n");
    let (code, out, err) = Try::start(&mut ten(&owner, &["--yes"])).end();
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    for part in ["2 GiB more than the reserve", "Nothing was started."] {
        assert!(err.contains(part), "{part}: {err}");
    }
    owner.rules("");
    // `--yes` alone has no meaning.
    let mut alone = owner.sandyard();
    alone.args(["prove", "--yes"]).stdin(Stdio::null());
    let (code, out, err) = Try::start(&mut alone).end();
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    assert!(err.contains("--ten"), "{err}");

    for (answer, starts) in [
        ("no\r", false),
        ("\r", false),
        ("y\r", false),
        ("yes\r", true),
    ] {
        let mut window = Window::new(40, 100);
        let mut command = owner.sandyard();
        command.args(["prove", "--ten"]);
        let mut child = window.start(&mut command);
        let shown = window.read_to("to confirm: ");
        assert!(shown.contains("GiB of memory"), "{shown}");
        assert!(!place(&owner).exists());
        window.type_in(answer);
        if starts {
            window.read_to("1 of 7: ");
            child.signal(libc::SIGINT);
            assert_eq!(child.end().signal(), Some(libc::SIGINT));
        } else {
            window.read_to("Nothing was started.");
            assert_eq!(child.end().code(), Some(REFUSAL_EXIT_CODE), "{answer:?}");
            assert!(!place(&owner).exists());
        }
        nothing_is_left(&owner);
    }
}

/// The user's own yard is never in danger: with one, nothing starts, and one that starts later ends the
/// ten.
#[test]
fn a_yard_of_the_user_goes_first() {
    let _turn = turn();
    let Some(owner) = Owner::new() else { return };
    let place = place(&owner);
    let _last = LastOrder(&place);
    fs::write(owner.base.join("fail"), SHORT).unwrap();
    let mut work = Work::start(&owner, &["512M"]);
    let [run] = &owner.runs()[..] else {
        panic!("{:?}", owner.runs());
    };
    let [yard] = &owner.yards()[..] else {
        panic!("{:?}", owner.yards());
    };
    let (code, out, err) = Try::start(&mut ten(&owner, &["--yes"])).end();
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    for part in [
        &*format!("The yard {yard} is running."),
        &format!("End it with `sandyard stop --run {run}`"),
        "Nothing was started.",
    ] {
        assert!(err.contains(part), "{part}: {err}");
    }
    assert!(!err.contains("GiB of memory") && !place.exists(), "{err}");
    work.ends(&owner);
    let mut delete = owner.sandyard();
    delete.args(["delete", "--yard", yard]);
    let deleted = delete.output().unwrap();
    assert!(deleted.status.success(), "{deleted:?}");

    let mut late = Try::start(&mut ten(&owner, &["--yes", "--json"]));
    // Once all ten are there, a yard more would find no room on most computers.
    late.comes_to(3);
    let mut work = Work::start(&owner, &["512M"]);
    let answers = late.answers();
    assert_eq!(words(&answers), ["invalid", "not tested", "held", "held"]);
    assert!(answers[0].1.contains("Another yard has started meanwhile"));
    nothing_is_left(&owner);
    work.ends(&owner);
}

/// Returns true when `/proc/swaps` lists at least one active swap area below its header line.
fn has_swap_in(proc_swaps: &str) -> bool {
    proc_swaps
        .lines()
        .skip(1)
        .any(|line| !line.trim().is_empty())
}

fn has_swap() -> bool {
    fs::read_to_string("/proc/swaps")
        .ok()
        .is_some_and(|text| has_swap_in(&text))
}

fn is_swap_reason(why: &str) -> bool {
    let Some(rest) = why.strip_prefix("Linux moved ") else {
        return false;
    };
    let Some((mib, tail)) =
        rest.split_once(" MiB of memory to the swap meanwhile, so the ten were ended at once.")
    else {
        return false;
    };
    tail.is_empty() && mib.parse::<u64>().is_ok_and(|n| n > 64)
}

fn outside_memory_reason_ok(why: &str, has_swap: bool) -> bool {
    why.contains("Other programs needed memory") || (has_swap && is_swap_reason(why))
}

#[test]
fn swap_reason_is_accepted_only_with_active_swap() {
    let header = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n";
    assert!(!has_swap_in(""));
    assert!(!has_swap_in(header));
    assert!(!has_swap_in(&format!("{header}\n   \n")));
    assert!(has_swap_in(&format!(
        "{header}/swap.img                               file\t\t2097148\t\t0\t\t-2\n"
    )));

    let short = "Other programs needed memory: only 620 MiB were left, and this leaves them at least 1024. So the ten were ended at once.";
    let swap = "Linux moved 68 MiB of memory to the swap meanwhile, so the ten were ended at once.";
    assert!(outside_memory_reason_ok(short, false));
    assert!(outside_memory_reason_ok(short, true));
    assert!(!outside_memory_reason_ok(swap, false));
    assert!(outside_memory_reason_ok(swap, true));

    // Nothing else is accepted, even with swap active.
    for other in [
        "Linux moved 0 MiB of memory to the swap meanwhile, so the ten were ended at once.",
        "Linux moved 64 MiB of memory to the swap meanwhile, so the ten were ended at once.",
        "Linux moved 68 MiB of memory to the swap meanwhile, so the ten were ended at once. extra",
        "Another yard has started meanwhile (y1), so the ten were ended at once, to leave it alone.",
        "Nobody could see how much memory the yards held, because their group was not found. So the ten were ended at once.",
        "The yard t7 was stopped by somebody else.",
        "",
    ] {
        assert!(!outside_memory_reason_ok(other, true), "{other}");
        assert!(!outside_memory_reason_ok(other, false), "{other}");
    }
}

/// Other programs need the memory, before it starts and while the ten work.
#[test]
fn memory_that_is_held_outside_comes_first() {
    let _turn = turn();
    let Some(owner) = Owner::new() else { return };
    let place = place(&owner);
    let _last = LastOrder(&place);
    // With the look at the swap: this test makes the memory short itself, and it takes either reason.
    fs::write(
        owner.base.join("fail"),
        "prove ten alone\nprove short work\n",
    )
    .unwrap();
    // On a large computer the test would have to take too much.
    let (available, usable_before) = free_mib();
    if available > 20_000 {
        return println!("this computer has too much memory for this test");
    }
    let held = hold_memory(available - 1_600);
    let (code, out, err) = Try::start(&mut ten(&owner, &["--yes"])).end();
    drop(held);
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    assert!(err.contains("MiB of free memory here, and this computer has"));
    assert!(err.contains("Nothing was started.") && !place.exists());

    wait_for_memory(usable_before);
    let mut late = Try::start(&mut ten(&owner, &["--yes", "--json"]));
    late.comes_to(4);
    // Below what the ten leave, and above what would end anything of the system.
    let (available, _) = free_mib();
    let held = hold_memory(available - 620);
    let answers = late.answers();
    drop(held);
    // The next test needs this memory, and some of it can come back after the program has ended.
    wait_for_memory(usable_before);
    assert_eq!(words(&answers)[0], "invalid");
    assert_eq!(words(&answers)[1], "not tested");
    let why = &answers[0].1;
    assert!(outside_memory_reason_ok(why, has_swap()), "{why}");
    nothing_is_left(&owner);
}

/// Somebody stops one of the ten, once a mark comes late, and once a program is left.
#[test]
fn a_yard_ended_by_hand_and_a_late_mark_are_in_the_summary() {
    let _turn = turn();
    let Some(owner) = Owner::new() else { return };
    let place = place(&owner);
    let _last = LastOrder(&place);
    let plan = format!("{SHORT}prove late mark\n");
    fs::write(owner.base.join("fail"), plan).unwrap();
    let whole = Try::start(&mut ten(&owner, &["--yes", "--json"])).answers();
    assert_eq!(words(&whole), ["held", "held", "invalid", "held"]);
    let why = &whole[2].1;
    assert!(why.contains("more than 1 second"), "{why}");

    // The control for the last answer: this time one program stays.
    let plan = format!("{SHORT}prove leave a program\n");
    fs::write(owner.base.join("fail"), plan).unwrap();
    let mut late = Try::start(&mut ten(&owner, &["--yes", "--json"]));
    late.comes_to(4);
    stop(&unit_of(&place, "t7"));
    let answers = late.answers();
    let left = &answers[3].1;
    let number = left.strip_prefix("A program of this try still works: ");
    let number = number.unwrap_or_else(|| panic!("{left}"));
    let number: i32 = number.trim_end_matches('.').parse().unwrap();
    let line = fs::read_to_string(format!("/proc/{number}/cmdline")).unwrap();
    assert!(
        line.contains("internal-prove\0stay\0sandyard-prove-"),
        "{line:?}"
    );
    // SAFETY: takes plain numbers, and the program is the one from above.
    assert_eq!(unsafe { libc::kill(number, libc::SIGKILL) }, 0);
    assert_eq!(
        words(&answers),
        ["invalid", "not tested", "held", "not held"]
    );
    let why = &answers[0].1;
    assert!(
        why.contains("The yard t7 was stopped by somebody else"),
        "{why}"
    );
    nothing_is_left(&owner);
}

/// Waits for the end, and says whether a yard was started to look at the files of the greedy one.
fn looks_at_files(whole: &mut Try, place: &Path) -> bool {
    let mut has_looked = false;
    until("the whole try ends", PATIENCE, || {
        has_looked |= place.join("life/result.err").exists();
        whole.child.0.try_wait().unwrap().is_some()
    });
    has_looked
}

/// The greedy yard is ended and says no last word, and its standstill is named all the same.
#[test]
fn a_standstill_of_the_greedy_yard_is_named() {
    let _turn = turn();
    let Some(owner) = Owner::new() else { return };
    let place = place(&owner);
    let _last = LastOrder(&place);
    fs::write(owner.base.join("fail"), SHORT).unwrap();
    let mut whole = Try::start(&mut ten(&owner, &["--yes", "--json"]));
    whole.comes_to(4);
    let agent = agent_in(&unit_of(&place, "t4"));
    // SAFETY: takes plain numbers, and the program is the one from above.
    assert_eq!(unsafe { libc::kill(agent, libc::SIGSTOP) }, 0);
    std::thread::sleep(Duration::from_secs(7));
    // SAFETY: as above. It cannot have ended, because it does nothing.
    assert_eq!(unsafe { libc::kill(agent, libc::SIGCONT) }, 0);
    let has_looked = looks_at_files(&mut whole, &place);
    let answers = whole.answers();
    // The control for the test below. The answers say why, if nobody looked.
    assert!(has_looked, "{answers:#?}");
    assert_eq!(words(&answers), ["invalid", "held", "held", "held"]);
    let why = &answers[0].1;
    assert!(why.contains("The yard t4 did nothing for "), "{why}");
    assert!(why.contains("Try again when the computer is quiet"));
    nothing_is_left(&owner);
}

/// When the try was broken off, nobody starts one more yard to look at files.
#[test]
fn after_trouble_no_other_yard_starts() {
    let _turn = turn();
    let Some(owner) = Owner::new() else { return };
    let place = place(&owner);
    let _last = LastOrder(&place);
    fs::write(owner.base.join("fail"), SHORT).unwrap();
    let mut whole = Try::start(&mut ten(&owner, &["--yes", "--json"]));
    whole.comes_to(5);
    // The greedy one begins after three seconds.
    std::thread::sleep(Duration::from_secs(4));
    stop(&unit_of(&place, "t7"));
    let has_looked = looks_at_files(&mut whole, &place);
    let answers = whole.answers();
    assert_eq!(
        (words(&answers), has_looked),
        (["held", "invalid", "held", "held"], false)
    );
    let why = &answers[1].1;
    assert!(
        why.contains("The yard t7 was stopped by somebody else"),
        "{why}"
    );
    nothing_is_left(&owner);
}

/// The control for the whole: without the watch of Sandyard nobody stops the greedy yard.
#[test]
fn without_the_watch_nothing_is_called_stopped() {
    let _turn = turn();
    let Some(owner) = Owner::new() else { return };
    let _last_place = place(&owner);
    let _last = LastOrder(&_last_place);
    let plan = format!("{SHORT}prove no watch\n");
    fs::write(owner.base.join("fail"), plan).unwrap();
    let answers = Try::start(&mut ten(&owner, &["--yes", "--json"])).answers();
    assert_eq!(words(&answers), ["held", "not held", "held", "held"]);
    let why = &answers[1].1;
    assert!(why.contains("nobody stopped it"), "{why}");
    assert!(!why.contains("stopped for the others"), "{why}");
    nothing_is_left(&owner);
}

#[test]
fn ctrl_c_reports_a_folder_that_could_not_be_removed() {
    let _turn = turn();
    let Some(owner) = Owner::new() else { return };
    let place = place(&owner);
    let _last = LastOrder(&place);
    fs::write(owner.base.join("fail"), SHORT).unwrap();
    let mut started = Try::start(&mut ten(&owner, &["--yes"]));
    started.comes_to(3);
    let extra = place.join("unexpected");
    fs::write(&extra, "keep").unwrap();
    started.child.signal(libc::SIGINT);
    assert_eq!(started.child.end().signal(), Some(libc::SIGINT));
    assert_eq!(fs::read_to_string(&extra).unwrap(), "keep");
    fs::remove_file(extra).unwrap();
    let mut next = Try::start(&mut ten(&owner, &["--yes"]));
    next.comes_to(3);
    next.child.signal(libc::SIGINT);
    assert_eq!(next.child.end().signal(), Some(libc::SIGINT));
    nothing_is_left(&owner);
    let text = started.said();
    assert!(
        text.contains("Not everything of this try could be removed from"),
        "{text}"
    );
    assert!(text.contains(place.to_str().unwrap()), "{text}");
    assert!(text.contains("Look at it, and move it away"), "{text}");
    assert!(!text.contains("The next `sandyard prove`"), "{text}");
}

/// In each part of the try, Ctrl-C leaves nothing. After a kill the yards end by themselves, and the
/// next try removes the rest.
#[test]
fn a_stop_in_the_middle_leaves_nothing() {
    let _turn = turn();
    let Some(owner) = Owner::new() else { return };
    let place = place(&owner);
    let _last = LastOrder(&place);
    fs::write(owner.base.join("fail"), SHORT).unwrap();
    for (step, signal) in [
        (2, libc::SIGINT),
        (3, libc::SIGTERM),
        (4, libc::SIGINT),
        (5, libc::SIGINT),
        (6, libc::SIGHUP),
        (4, libc::SIGKILL),
    ] {
        let mut started = Try::start(&mut ten(&owner, &["--yes"]));
        started.comes_to(step);
        let begin = Instant::now();
        started.child.signal(signal);
        assert_eq!(started.child.end().signal(), Some(signal), "{step}");
        println!("step {step}, {signal}: over after {:?}", begin.elapsed());
        if signal != libc::SIGKILL {
            nothing_is_left(&owner);
            continue;
        }
        assert!(place.join("project").exists());
        // Nobody writes orders any more, so the programs end, and their yards with them.
        // systemd can keep the names of those that ended with an error, until the next try.
        let begin = Instant::now();
        let mut states = active(&place);
        assert_eq!(states.len(), 10);
        while !states.is_empty() {
            assert!(begin.elapsed() < Duration::from_secs(40), "{states:?}");
            std::thread::sleep(Duration::from_millis(100));
            states = active(&place);
        }
        println!("the yards ended alone after {:?}", begin.elapsed());
        assert!(Path::exists(&place));
        let mut next = Try::start(&mut ten(&owner, &["--yes"]));
        next.comes_to(4);
        next.child.signal(libc::SIGINT);
        assert_eq!(next.child.end().signal(), Some(libc::SIGINT));
        nothing_is_left(&owner);
    }
}
