//! `sandyard sync` from the owner's side: the request and the answers on the socket of a run.
//!
//! A test plays the supervisor behind the real socket here, so no yard starts. Only the last test
//! needs a whole yard.
mod helpers;

use helpers::{
    failpoints::git,
    git::git_command,
    kept::{LETTER, kept},
    needs::own_sockets,
    owner::{LET_END, Owner, WAIT, branch, end},
    terminal::{Guard, Place as Folders, until},
};
use sandyard::{frames::*, printed::Place, starter::*, sync::*, terminal::*, types::*, yards::*};
use std::{
    cell::Cell,
    collections::BTreeMap,
    fs::{File, Permissions},
    io::{BufRead, BufReader, Read, Write},
    os::{
        fd::{AsRawFd, BorrowedFd},
        unix::{
            fs::{PermissionsExt, symlink},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, channel},
    },
    thread,
    time::{Duration, Instant},
};

const RUN: &str = "run-1";
const OLD: &str = "1111111111111111111111111111111111111111";
const TIP: &str = "2222222222222222222222222222222222222222";
const REF: &str = "`refs/sandyard/yours/main`";
/// The bytes for the kinds of messages on the socket.
const OUTPUT: u8 = 5;
const REQUEST: u8 = 9;
const PORT_OPENED: u8 = 10;
/// Long enough for a busy computer. No test here waits for it.
const PATIENT: SyncLimits = SyncLimits {
    answer: Duration::from_secs(30),
    prepare: Duration::from_secs(30),
    transfer: Duration::from_secs(30),
    silence: Duration::from_secs(30),
};
const SAME_COMMAND: &str = "Start the yard again with the same `sandyard run` command as before";
const SHORT: Duration = Duration::from_millis(300);

/// The request of a delivery to `socket`.
fn asked<'a>(
    socket: &'a Path,
    ids: &'a (RunId, YardId),
    limits: SyncLimits,
    still_runs: &'a dyn Fn() -> SandyardResult<bool>,
) -> Delivery<'a> {
    Delivery {
        socket_path: socket,
        run: &ids.0,
        yard: &ids.1,
        project: project(),
        branch: "main".into(),
        limits,
        still_runs,
    }
}

fn ids() -> (RunId, YardId) {
    (run_id(), YardId::new("yard-1").unwrap())
}

fn run_id() -> RunId {
    RunId::new(RUN).unwrap()
}

fn project() -> ProjectIdentity {
    ProjectIdentity {
        project_id: "project".into(),
        grant_id: String::new(),
        project_name: "repo".into(),
        git_common_dir: "/repo/.git".into(),
        worktree_root: "/repo".into(),
        worktree_id: "tree".into(),
        invoked_in_subdir: None,
    }
}

fn offer(rewrite: Option<OfferRewrite>) -> SyncOffer {
    SyncOffer {
        project_id: "project".into(),
        worktree_id: "tree".into(),
        branch: "main".into(),
        previous_commit: OLD.into(),
        tip_commit: TIP.into(),
        bundle_bytes: 2048,
        rewrite,
        secrets: Vec::new(),
    }
}

fn offer_with_secrets(lines: &[&str]) -> SyncOffer {
    let mut offer = offer(None);
    offer.secrets = lines.iter().map(|line| (*line).to_owned()).collect();
    offer
}

fn frame(kind: u8, content: &[u8]) -> Vec<u8> {
    let length = (content.len() as u32).to_be_bytes();
    [&[kind][..], &length, content].concat()
}

fn news(news: &SyncNews) -> Vec<u8> {
    frame(OUTPUT, &serde_json::to_vec(news).unwrap())
}

fn accepted() -> Vec<u8> {
    news(&SyncNews::Accepted { run: run_id() })
}

fn offered() -> Vec<u8> {
    news(&SyncNews::Offered { offer: offer(None) })
}

fn reported() -> SyncNews {
    SyncNews::Ended {
        tip_commit: TIP.into(),
        reply: SyncReply {
            status: DeliveryStatus::Reported,
            rewritten: false,
        },
    }
}

/// The socket of a run that takes requests, with the test as its supervisor.
struct Run {
    session: TerminalSession,
    place: Folders,
    _lock: YardLock,
    _launcher: LauncherChannel,
}

impl Run {
    fn new() -> Self {
        let place = Folders::new();
        let mut session = place.session(false);
        let lock = try_lock_yard(&place.yard()).unwrap();
        let path = place.socket();
        let launcher = thread::spawn(move || handoff_yard_lock(&path, lock).unwrap());
        let lock = session.receive_yard_lock(&place.lock()).unwrap();
        let launcher = launcher.join().unwrap();
        session.enable_requests().unwrap();
        let mut run = Self {
            session,
            place,
            _lock: lock,
            _launcher: launcher,
        };
        // The thread behind the socket takes the order above in its own time.
        let mut visitor = run.visit();
        until("the socket takes requests", || {
            visitor.set_nonblocking(true).unwrap();
            if !matches!(visitor.read(&mut [0; 64]), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
            {
                visitor = run.visit();
            }
            let _ = visitor.write_all(&frame(REQUEST, br#"{"op":"open_port","port":1}"#));
            thread::sleep(Duration::from_millis(10));
            run.session.try_recv_request().is_some()
        });
        run
    }

    fn visit(&self) -> UnixStream {
        let dir = File::open(self.place.socket().parent().unwrap()).unwrap();
        UnixStream::connect(format!("/proc/self/fd/{}/socket", dir.as_raw_fd())).unwrap()
    }

    /// The next request for a delivery.
    fn request(&mut self) -> (UnixStream, ProjectIdentity, String) {
        let mut found = None;
        until("a request for a delivery arrives", || {
            found = self.session.try_recv_request();
            found.is_some()
        });
        let found = found.unwrap();
        let RunSocketRequest::Sync {
            project, branch, ..
        } = found.request
        else {
            panic!("{:?}", found.request)
        };
        (found.stream, project, branch)
    }
}

fn next(said: &Receiver<String>) -> String {
    said.recv_timeout(Duration::from_secs(30)).unwrap()
}

/// One delivery. `play` is the supervisor, and it can see what the owner has read so far. The whole
/// text for the owner comes back with the end.
fn delivery(
    limits: SyncLimits,
    still_runs: bool,
    play: impl FnOnce(UnixStream, &Receiver<String>),
) -> SandyardResult<String> {
    let mut run = Run::new();
    let socket = run.place.socket();
    let (say, said) = channel();
    let owner = thread::spawn(move || {
        let news = |text: &str| say.send(text.to_owned()).unwrap();
        let runs = || Ok(still_runs);
        deliver(asked(&socket, &ids(), limits, &runs), &news)
    });
    let (stream, asked, branch) = run.request();
    assert_eq!((asked, &*branch), (project(), "main"));
    play(stream, &said);
    owner.join().unwrap()
}

/// The same with fixed bytes from a supervisor that then keeps the connection open.
fn answered(bytes: Vec<u8>) -> SandyardResult<String> {
    let mut held = None;
    delivery(PATIENT, true, |mut stream, _| {
        // The owner's side may let go in the middle.
        let _ = stream.write_all(&bytes);
        held = Some(stream);
    })
}

fn accept(stream: UnixStream) -> SyncSession {
    accept_for(stream, SYNC_PREPARE_TIME)
}

fn accept_for(stream: UnixStream, prepare: Duration) -> SyncSession {
    SyncSession::accept(stream, &run_id(), "main", Place::default(), prepare).unwrap()
}

fn readable(fd: BorrowedFd, limit: Duration) -> bool {
    let mut file = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one live entry.
    unsafe { libc::poll(&raw mut file, 1, limit.as_millis() as i32) == 1 }
}

#[track_caller]
fn assert_unknown(end: SandyardResult<String>) -> Refusal {
    let refusal = end.unwrap_err();
    assert_eq!(refusal.kind, RefusalKind::SyncFailed);
    let unknown = format!("It is unknown whether {REF} in the yard holds the new commits");
    assert!(refusal.message.contains(&unknown), "{refusal}");
    assert!(!refusal.message.contains("Nothing was"), "{refusal}");
    refusal
}

#[track_caller]
fn assert_names(refusal: &Refusal, command: &str) {
    let hint = refusal.hint.as_ref().unwrap();
    assert!(hint.contains(&format!("`{command}`")), "{refusal}");
}

#[track_caller]
fn assert_names_the_start(refusal: &Refusal) {
    let hint = refusal.hint.as_ref().unwrap();
    assert!(hint.contains(SAME_COMMAND), "{refusal}");
}

// ---------------------------------------------------------------------------
// What the owner reads
// ---------------------------------------------------------------------------

#[test]
fn the_owner_sees_each_step_at_once_and_an_end_that_only_the_yard_reports() {
    let end = delivery(PATIENT, true, |stream, said| {
        let mut session = accept(stream);
        assert_eq!(
            next(said),
            "The yard has the request. Checking your commits."
        );
        session.check().unwrap();
        session.offer(offer(None)).unwrap();
        assert_eq!(
            next(said),
            "Sending your commits up to 222222222222 to the yard (2.0 KiB)."
        );
        session.check().unwrap();
        session.finish(ImportOutcome::Reported(DeliveredOver::Ancestor));
    })
    .unwrap();
    assert!(
        end.starts_with(&format!(
            "The yard reports the delivery of 222222222222 to {REF}."
        )),
        "{end}"
    );
    assert!(
        end.contains("once it has, `sandyard diff` after the run shows the agent's work on top"),
        "{end}"
    );
    assert!(end.contains("Nobody outside has checked that."), "{end}");
}

#[test]
fn the_warning_of_a_changed_branch_comes_before_the_transfer() {
    for (rewrite, how) in [
        (OfferRewrite::Diverged, "was rewritten"),
        (OfferRewrite::Rollback, "rolled back"),
    ] {
        delivery(PATIENT, true, |stream, said| {
            let mut session = accept(stream);
            next(said);
            session.offer(offer(Some(rewrite))).unwrap();
            // Nothing of the transfer has happened yet when the owner reads this.
            let warning = next(said);
            let expected = format!("Warning: your branch \"main\" {how} from {OLD} to {TIP}");
            assert!(warning.starts_with(&expected), "{warning}");
            assert!(next(said).starts_with("Sending your commits"));
            session.finish(ImportOutcome::Reported(DeliveredOver::OtherHistory));
        })
        .unwrap();
    }
}

#[test]
fn the_names_of_secret_files_come_before_the_transfer() {
    delivery(PATIENT, true, |stream, said| {
        let mut session = accept(stream);
        next(said);
        session
            .offer(offer_with_secrets(&["\".env\"", "\"server.key\""]))
            .unwrap();
        assert_eq!(
            next(said),
            "Committed, so the agent can read these files. Their names look like secrets:\n  \".env\"\n  \"server.key\""
        );
        assert!(next(said).starts_with("Sending your commits"));
        session.finish(ImportOutcome::Reported(DeliveredOver::Ancestor));
    })
    .unwrap();
}

#[test]
fn an_offer_without_secret_names_says_nothing_of_them() {
    delivery(PATIENT, true, |stream, said| {
        let mut session = accept(stream);
        next(said);
        session.offer(offer(None)).unwrap();
        assert!(next(said).starts_with("Sending your commits"));
        session.finish(ImportOutcome::Reported(DeliveredOver::Ancestor));
    })
    .unwrap();
}

#[test]
fn a_failed_delivery_has_its_reason_and_a_next_step_and_an_unknown_one_says_so() {
    for outcome in [
        ImportOutcome::Busy,
        ImportOutcome::DiskFull,
        ImportOutcome::UnsafePlace,
        ImportOutcome::Cancelled,
        ImportOutcome::Lost,
    ] {
        let end = delivery(PATIENT, true, |stream, _| {
            let mut session = accept(stream);
            session.offer(offer(None)).unwrap();
            session.finish(outcome);
        });
        assert_eq!(end.unwrap_err(), outcome.refusal("main").unwrap());
    }
    let end = delivery(PATIENT, true, |stream, _| {
        let mut session = accept(stream);
        session.offer(offer(None)).unwrap();
        session.finish(ImportOutcome::Unknown);
    });
    assert_names(&assert_unknown(end), "sandyard sync");
    // A refusal without a next step gets one.
    for kind in [RefusalKind::SyncBusy, RefusalKind::SyncFailed] {
        let end = delivery(PATIENT, true, |stream, _| {
            accept(stream).refuse(Refusal::new(kind, "No."));
        });
        let refusal = end.unwrap_err();
        assert_eq!((refusal.kind, &*refusal.message), (kind, "No."));
        assert_names(&refusal, "sandyard sync");
    }
}

#[test]
fn a_refusal_cannot_steer_the_terminal_and_a_very_long_one_is_shortened() {
    let end = delivery(PATIENT, true, |stream, _| {
        let text = format!("\x1b]0;planted\x07{}", "\u{9b}x".repeat(400_000));
        accept(stream).refuse(Refusal::new(RefusalKind::BranchMoved, &*text).with_hint(text));
    });
    let refusal = end.unwrap_err();
    assert_eq!(refusal.kind, RefusalKind::BranchMoved);
    let shown = refusal.to_string();
    assert!(shown.contains("\\x1b]0;planted\\x07"), "{shown}");
    assert!(!shown.contains(['\x1b', '\x07', '\u{9b}']));
    assert!(shown.len() < 20_000);
}

// ---------------------------------------------------------------------------
// A yard that has stopped, or that does not know the request
// ---------------------------------------------------------------------------

#[test]
fn a_yard_that_does_not_run_names_the_command_that_starts_it() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path().canonicalize().unwrap();
    let repo = base.join("project");
    let init = git_command(&base)
        .args(["init", "-q", "--template=", "project"])
        .status();
    assert!(init.unwrap().success());
    let sync = || {
        end(Command::new(env!("CARGO_BIN_EXE_sandyard"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &base)
            .env("XDG_CONFIG_HOME", base.join("config"))
            .env("XDG_DATA_HOME", base.join("share"))
            .env("XDG_STATE_HOME", base.join("state"))
            .env("XDG_RUNTIME_DIR", base.join("runtime"))
            .current_dir(&repo)
            .arg("sync"))
    };
    let (code, out, err) = sync();
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    assert!(err.contains("There is no yard for the project"), "{err}");

    let paths = SandyardPaths::with_base(&base);
    let project = identify_project(&repo).unwrap();
    let stopped = || {
        let (code, out, err) = sync();
        assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
        assert!(
            err.starts_with("sandyard: refused: yard-stopped\n"),
            "{err}"
        );
        err
    };
    for agent in [Some(PresetKind::Codex), None] {
        let (layout, lock) = acquire_yard(&paths, &project, agent, None).unwrap();
        finalize_staging_yard(&layout).unwrap();
        // A start has the yard already, and its service does not run yet. Another start would now
        // make a second yard.
        let err = stopped();
        assert!(err.contains("is in use: it is just starting"), "{err}");
        assert!(
            err.contains("Run `sandyard sync` again in a moment."),
            "{err}"
        );
        assert!(!err.contains("tart the yard again"), "{err}");
        drop(lock);
        helpers::locks::wait_until_lock_free(&layout.yard_dir.join(".lock"));
        let err = stopped();
        assert!(
            err.contains("does not run, so nothing was delivered"),
            "{err}"
        );
        assert!(err.contains(SAME_COMMAND), "{err}");
        assert!(err.contains("or says what is in the way"), "{err}");
        // Any other example would start another agent in another yard.
        let example = err.contains("for example `sandyard run codex`.");
        assert_eq!(example, agent.is_some(), "{err}");
        assert_eq!(err.contains("`sandyard run "), agent.is_some(), "{err}");
        std::fs::remove_dir_all(&layout.yard_dir).unwrap();
    }
}

/// A socket takes requests only between the start of the command and its end.
#[test]
fn a_yard_that_is_starting_or_stopping_is_not_told_to_start() {
    let folders = Folders::new();
    let mut session = folders.session(false);
    let lock = try_lock_yard(&folders.yard()).unwrap();
    let path = folders.socket();
    let launcher = thread::spawn(move || handoff_yard_lock(&path, lock).unwrap());
    let _lock = session.receive_yard_lock(&folders.lock()).unwrap();
    let _launcher = launcher.join().unwrap();
    let news = |_: &str| panic!("there is no news");
    let ask = |still_runs| {
        let runs = || Ok(still_runs);
        deliver(asked(&folders.socket(), &ids(), PATIENT, &runs), &news).unwrap_err()
    };
    let check = |refusal: Refusal| {
        assert_eq!(refusal.kind, RefusalKind::YardStopped);
        assert!(refusal.message.contains("just starting or stopping"));
        assert_names(&refusal, "sandyard sync");
        assert!(!refusal.to_string().contains("sandyard run"), "{refusal}");
    };
    check(ask(true));
    // The socket is gone, and the service is not yet.
    drop(session);
    check(ask(true));
    assert_names_the_start(&ask(false));
}

#[test]
fn a_yard_that_stops_just_before_the_request_names_the_start() {
    let Run { session, place, .. } = Run::new();
    drop(session);
    let news = |_: &str| panic!("there is no news");
    let end = deliver(
        asked(&place.socket(), &ids(), PATIENT, &|| Ok(false)),
        &news,
    );
    let refusal = end.unwrap_err();
    assert_eq!(refusal.kind, RefusalKind::YardStopped);
    assert_names_the_start(&refusal);
}

#[test]
fn a_yard_that_stops_in_the_middle_leaves_nothing_before_the_transfer_and_is_unknown_after() {
    let stopped = delivery(PATIENT, false, |stream, _| drop(stream)).unwrap_err();
    let checking = delivery(PATIENT, false, |stream, _| drop(accept(stream))).unwrap_err();
    for refusal in [stopped, checking] {
        assert_eq!(refusal.kind, RefusalKind::YardStopped);
        assert!(refusal.message.contains("nothing was delivered"));
        assert_names_the_start(&refusal);
    }
    let refusal = delivery(PATIENT, true, |stream, _| drop(accept(stream))).unwrap_err();
    assert_eq!(refusal.kind, RefusalKind::SyncFailed);
    assert!(refusal.message.contains("before your commits were sent"));
    assert_names(&refusal, "sandyard sync");
    // After the offer it makes no difference whether the supervisor still says that the yard stopped.
    let says = || Refusal::new(RefusalKind::YardStopped, "The yard is no longer running.");
    for (still_runs, refusal) in [
        (false, None),
        (true, None),
        (false, Some(says())),
        (true, Some(says())),
    ] {
        let end = delivery(PATIENT, still_runs, |stream, _| {
            let mut session = accept(stream);
            session.offer(offer(None)).unwrap();
            if let Some(refusal) = refusal {
                session.refuse(refusal);
            }
        });
        let refusal = assert_unknown(end);
        match still_runs {
            true => assert_names(&refusal, "sandyard sync"),
            false => assert_names_the_start(&refusal),
        }
        assert_eq!(refusal.message.starts_with("The yard stopped"), !still_runs);
    }
}

/// A supervisor that does not know the request can close the connection just as a stopping one can.
#[test]
fn no_answer_does_not_tell_which_version_started_the_yard() {
    let refusal = delivery(PATIENT, true, |stream, _| drop(stream)).unwrap_err();
    assert_eq!(refusal.kind, RefusalKind::SyncFailed);
    assert_eq!(
        refusal.message,
        "The yard gave no answer, so nothing was delivered. It may be stopping or \
         may not understand `sandyard sync`."
    );
    // It may only be stopping, so the first step is to ask again, and the last one names the yard.
    let hint = refusal.hint.as_ref().unwrap();
    assert!(hint.starts_with(
        "Run `sandyard sync` again in a moment. Only if the yard still gives no answer, \
         end this run with"
    ));
    assert_names(&refusal, "sandyard stop --yard yard-1");
    assert_names_the_start(&refusal);
}

// ---------------------------------------------------------------------------
// Answers that make no sense
// ---------------------------------------------------------------------------

/// The same bytes without a mistake are a delivery. Each test below changes one thing.
#[test]
fn the_right_answers_in_one_piece_are_a_delivery() {
    let all = [accepted(), offered(), news(&reported())].concat();
    assert!(answered(all).unwrap().starts_with("The yard reports"));
}

#[test]
fn an_answer_that_is_too_long_is_not_read() {
    // Spaces at the end change nothing in JSON, so only the length is wrong.
    let padded = |news: &SyncNews, length: usize| {
        let mut content = serde_json::to_vec(news).unwrap();
        content.resize(length, b' ');
        frame(OUTPUT, &content)
    };
    let begin = [accepted(), offered()].concat();
    let end = answered([&begin[..], &padded(&reported(), 32 * 1024)].concat());
    assert!(end.is_ok(), "{end:?}");
    assert_unknown(answered(
        [&begin[..], &padded(&reported(), 32 * 1024 + 1)].concat(),
    ));
}

#[test]
fn an_answer_that_comes_twice_never_moves_the_delivery_on() {
    let end = news(&reported());
    assert_unknown(answered(
        [accepted(), accepted(), offered(), end.clone()].concat(),
    ));
    assert_unknown(answered([accepted(), offered(), offered(), end].concat()));
}

#[test]
fn only_the_first_end_counts() {
    let refused = |text: &str| {
        let mut bytes = Vec::new();
        let refusal = Refusal::new(RefusalKind::BranchMoved, text);
        write_supervisor_message(&mut bytes, &SupervisorMessage::Refused { refusal }).unwrap();
        bytes
    };
    let begin = [accepted(), offered()].concat();
    let end = news(&reported());
    let reported = answered([&begin[..], &end, &refused("No.")].concat());
    assert!(reported.unwrap().starts_with("The yard reports"));
    let failed = answered([&begin[..], &refused("No."), &end].concat());
    assert_eq!(failed.unwrap_err().message, "No.");
}

#[test]
fn an_answer_out_of_order_is_no_delivery() {
    let end = news(&reported());
    assert_unknown(answered(end.clone()));
    assert_unknown(answered([accepted(), end.clone()].concat()));
    assert_unknown(answered([offered(), end].concat()));
}

/// Only a refusal says that a delivery has failed, because only that has the reason.
#[test]
fn an_end_that_says_failed_makes_no_sense() {
    for (status, expected) in [
        (DeliveryStatus::Unknown, "The yard did not confirm"),
        (
            DeliveryStatus::Failed,
            "The answer of the yard does not fit",
        ),
    ] {
        let reply = SyncReply {
            status,
            rewritten: false,
        };
        let tip_commit = TIP.to_owned();
        let end = news(&SyncNews::Ended { tip_commit, reply });
        let refusal = assert_unknown(answered([accepted(), offered(), end].concat()));
        assert!(refusal.message.starts_with(expected), "{refusal}");
    }
}

#[test]
fn nothing_is_read_after_an_answer_that_makes_no_sense() {
    let mut run = Run::new();
    let (run_id, _) = ids();
    let socket = run.place.socket();
    let mut call = SyncCall::open(&socket, &run_id, project(), "main".into(), PATIENT).unwrap();
    let (mut stream, ..) = run.request();
    let all = [offered(), accepted(), offered(), news(&reported())].concat();
    stream.write_all(&all).unwrap();
    assert!(matches!(call.next_news(), Err(SyncFault::Nonsense)));
    for _ in 0..3 {
        assert!(matches!(call.next_news(), Err(SyncFault::Closed)));
    }
}

#[test]
fn an_answer_for_another_request_is_no_delivery() {
    let other = |change: &dyn Fn(&mut SyncOffer)| {
        let mut offer = offer(None);
        change(&mut offer);
        [
            accepted(),
            news(&SyncNews::Offered { offer }),
            news(&reported()),
        ]
        .concat()
    };
    let end = |tip: &str, rewritten| {
        let reply = SyncReply {
            status: DeliveryStatus::Reported,
            rewritten,
        };
        let tip_commit = tip.to_owned();
        let end = news(&SyncNews::Ended { tip_commit, reply });
        [accepted(), offered(), end].concat()
    };
    assert!(answered(other(&|_| ())).is_ok());
    assert!(answered(end(TIP, false)).is_ok());
    let another_run = news(&SyncNews::Accepted {
        run: RunId::new("run-2").unwrap(),
    });
    let published = br#"{"reply":"published","port":{"host_port":8080,"yard_port":80}}"#;
    for bytes in [
        [another_run, offered(), news(&reported())].concat(),
        other(&|offer| offer.project_id = "other".into()),
        other(&|offer| offer.worktree_id = "other".into()),
        other(&|offer| offer.branch = "other".into()),
        other(&|offer| offer.previous_commit = "\x1b]0;planted\x07".into()),
        other(&|offer| offer.tip_commit = "2222".into()),
        news(&SyncNews::Working),
        end(OLD, false),
        end(TIP, true),
        frame(PORT_OPENED, b""),
        frame(OUTPUT, published),
    ] {
        assert_unknown(answered(bytes));
    }
}

// ---------------------------------------------------------------------------
// Time and cancellation
// ---------------------------------------------------------------------------

#[test]
fn each_step_has_its_own_time_and_single_bytes_do_not_make_it_longer() {
    let limits = |which: usize| {
        let mut all = [PATIENT.answer; 3];
        all[which] = SHORT;
        let [answer, prepare, transfer] = all;
        SyncLimits {
            answer,
            prepare,
            transfer,
            ..PATIENT
        }
    };
    let steps = [accepted(), offered(), news(&reported())];
    for (step, late) in steps.iter().enumerate() {
        let took = Cell::new(Duration::ZERO);
        let end = delivery(limits(step), true, |mut stream, _| {
            stream.write_all(&steps[..step].concat()).unwrap();
            let begin = Instant::now();
            // It would take more than five seconds in this way.
            for byte in late.iter().cycle().take(100) {
                if stream.write_all(&[*byte]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
            took.set(begin.elapsed());
        });
        assert!(took.get() < Duration::from_secs(4), "{:?}", took.get());
        if step == 2 {
            let refusal = assert_unknown(end);
            assert!(refusal.message.contains("did not answer in time"));
            continue;
        }
        let refusal = end.unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::SyncFailed);
        assert_eq!(
            refusal.message,
            "The yard did not answer in time, so the delivery was cancelled."
        );
        assert_names(&refusal, "sandyard sync");
    }
}

#[test]
fn without_a_sign_of_life_each_step_ends_early_and_with_it_only_at_its_limit() {
    let working = news(&SyncNews::Working);
    let quiet = Duration::from_millis(1500);
    let alive = |mut stream: &UnixStream, count: usize| {
        for _ in 0..count {
            if stream.write_all(&working).is_err() {
                return;
            }
            thread::sleep(quiet / 5);
        }
    };
    let silent = SyncLimits {
        silence: quiet,
        ..PATIENT
    };
    // Both steps take longer than the silence may, and the owner reads nothing of the signs.
    delivery(silent, true, |mut stream, said| {
        stream.write_all(&accepted()).unwrap();
        alive(&stream, 7);
        stream.write_all(&offered()).unwrap();
        alive(&stream, 7);
        stream.write_all(&news(&reported())).unwrap();
        assert_eq!(said.try_iter().count(), 2);
    })
    .unwrap();
    for begin in [accepted(), [accepted(), offered()].concat()] {
        let start = Instant::now();
        let end = delivery(silent, true, |mut stream, _| {
            stream.write_all(&begin).unwrap();
            let mut rest = Vec::new();
            stream.set_nonblocking(false).unwrap();
            stream.read_to_end(&mut rest).unwrap();
        });
        assert!(end.unwrap_err().message.contains("did not answer in time"));
        assert!(start.elapsed() < Duration::from_secs(15));
    }
    let short = SyncLimits {
        prepare: SHORT,
        ..silent
    };
    let end = delivery(short, true, |mut stream, _| {
        stream.write_all(&accepted()).unwrap();
        alive(&stream, 30);
    });
    let refusal = end.unwrap_err();
    assert!(refusal.message.contains("so the delivery was cancelled"));
}

/// The yard's end of a delivery that waits for the go-ahead.
fn ready_to_publish() -> (StarterLink, FrameLink, u32) {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let mut starter = StarterLink::new(ours).unwrap();
    let mut yard = FrameLink::new(theirs).unwrap();
    let request = ImportRequest {
        copy_dir: "/work/shop".into(),
        scratch_root: "/tmp".into(),
        branch: "main".into(),
        tip: TIP.into(),
        bundle_bytes: 1,
        shallow_boundary: Vec::new(),
    };
    let channel = starter.start_import(&request, &b"x"[..]).unwrap();
    let ready = Frame::Data {
        channel,
        data: b"R".to_vec(),
    };
    for frame in [Frame::Opened { channel }, ready] {
        yard.enqueue(frame).unwrap();
        yard.flush().unwrap();
        starter.poll_incoming().unwrap();
    }
    let ready = Some(ImportProgress::Ready { channel });
    assert_eq!(starter.import_progress(), ready);
    (starter, yard, channel)
}

#[test]
fn the_yard_gets_its_go_ahead_only_while_the_owners_program_is_there() {
    let went = |yard: &mut FrameLink| {
        yard.read_available().unwrap();
        let mut frames = std::iter::from_fn(|| yard.next_frame().unwrap());
        let is_go = |frame: Frame| matches!(frame, Frame::Data { data, .. } if data == b"G");
        frames.any(is_go)
    };
    for (offers, stays) in [(true, true), (true, false), (false, true)] {
        let (mut starter, mut yard, channel) = ready_to_publish();
        let (stream, owner) = UnixStream::pair().unwrap();
        let mut session = accept(stream);
        if offers {
            session.offer(offer(None)).unwrap();
        }
        let _owner = stays.then_some(owner);
        let confirmed = session.confirm(&mut starter, channel);
        assert_eq!(confirmed.is_ok(), offers && stays, "{confirmed:?}");
        assert_eq!(went(&mut yard), offers && stays);
        let outcome = ImportOutcome::Cancelled;
        let cancelled = Some(ImportProgress::Finished { channel, outcome });
        let expected = (!(offers && stays)).then_some(cancelled).flatten();
        assert_eq!(starter.import_progress(), expected);
    }
}

#[test]
fn the_supervisor_sees_that_the_owners_side_gave_up() {
    let limits = SyncLimits {
        prepare: SHORT,
        ..PATIENT
    };
    let end = delivery(limits, true, |stream, _| {
        let mut session = accept(stream);
        session.check().unwrap();
        assert!(readable(session.poll_fd(), Duration::from_secs(30)));
        assert_eq!(session.check().unwrap_err().kind, RefusalKind::SyncFailed);
        // So the transfer cannot begin any more.
        session.offer(offer(None)).unwrap_err();
    });
    assert_eq!(end.unwrap_err().kind, RefusalKind::SyncFailed);
}

#[test]
fn a_killed_program_of_the_owner_cancels_its_delivery() {
    const ASK: &str = "import os, socket, sys, time
os.chdir(sys.argv[1])
s = socket.socket(socket.AF_UNIX)
s.connect('socket')
s.sendall(bytes.fromhex(sys.argv[2]))
print('asked', flush=True)
time.sleep(60)";
    let mut run = Run::new();
    let mut owner = Command::new("/usr/bin/python3");
    owner.args(["-I", "-c", ASK]);
    owner.arg(run.place.socket().parent().unwrap());
    owner.arg(hex(&whole_request())).stdout(Stdio::piped());
    let mut owner = Guard(owner.spawn().unwrap());
    let mut said = String::new();
    let mut out = BufReader::new(owner.0.stdout.take().unwrap());
    out.read_line(&mut said).unwrap();
    assert_eq!(said, "asked\n");
    let (stream, ..) = run.request();
    let mut session = accept(stream);
    session.offer(offer(None)).unwrap();
    assert!(!readable(session.poll_fd(), SHORT));
    session.check().unwrap();
    owner.signal(libc::SIGKILL);
    owner.end();
    assert!(readable(session.poll_fd(), Duration::from_secs(30)));
    let refusal = session.check().unwrap_err();
    assert_eq!(refusal.kind, RefusalKind::SyncFailed);
    assert!(refusal.message.contains("has ended, so the delivery was"));
    // Nobody reads the end any more, and that is no problem.
    session.finish(ImportOutcome::Cancelled);
}

#[test]
fn the_supervisors_end_takes_one_request_one_offer_and_a_limited_time() {
    let pair = || UnixStream::pair().unwrap();
    // A second request on the same connection.
    let (stream, mut owner) = pair();
    let session = accept(stream);
    session.check().unwrap();
    owner.write_all(&whole_request()).unwrap();
    let refusal = session.check().unwrap_err();
    assert!(refusal.message.contains("more than its one request"));

    let (stream, _owner) = pair();
    let mut session = accept(stream);
    session.offer(offer(None)).unwrap();
    session.offer(offer(None)).unwrap_err();

    let (stream, _owner) = pair();
    let mut session = accept_for(stream, SHORT);
    session.check().unwrap();
    thread::sleep(SHORT);
    let refusal = session.check().unwrap_err();
    assert!(refusal.message.contains("could not be prepared in time"));
    session.offer(offer(None)).unwrap_err();

    // An end without an offer is never a delivery.
    let end = delivery(PATIENT, true, |stream, _| {
        accept(stream).finish(ImportOutcome::Reported(DeliveredOver::Nothing));
    });
    assert_eq!(end.unwrap_err().kind, RefusalKind::InternalError);
}

// ---------------------------------------------------------------------------
// Who may ask
// ---------------------------------------------------------------------------

fn whole_request() -> Vec<u8> {
    let request = RunSocketRequest::Sync {
        project: project(),
        branch: "main".into(),
        place: Place::default(),
    };
    frame(REQUEST, &serde_json::to_vec(&request).unwrap())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Sends a request and prints what comes back: the number of bytes and the first one.
const ASK: &str = r#"
import errno, os, socket, sys
path, request, other = sys.argv[1:]
if other == "other":
    os.unshare(os.CLONE_NEWUSER)
try:
    # A yard makes no such socket at all, so this says whether it sees the file.
    os.stat(path)
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(5)
    os.chdir(os.path.dirname(path) or ".")
    s.connect(os.path.basename(path))
    s.sendall(bytes.fromhex(request))
    got = s.recv(64)
    print("answer", len(got), got[:1].hex())
except (BrokenPipeError, ConnectionResetError):
    print("answer 0")
except OSError as e:
    print(errno.errorcode.get(e.errno, e))
"#;

fn ask(socket: &Path, request: &[u8], namespace: &str) -> String {
    let mut command = Command::new("/usr/bin/python3");
    command.args(["-I", "-c", ASK]).arg(socket);
    let (code, out, err) = end(command.args([&hex(request), namespace]));
    assert_eq!(code, Some(0), "{err}");
    out.trim().to_owned()
}

#[test]
fn another_user_namespace_gets_no_answer_and_its_request_goes_nowhere() {
    let mut run = Run::new();
    let socket = run.place.socket();
    assert_eq!(ask(&socket, &whole_request(), "other"), "answer 0");
    assert!(run.session.try_recv_request().is_none());
    // The same program with the same bytes in the owner's own namespace.
    let owner = thread::spawn(move || ask(&socket, &whole_request(), "own"));
    let (stream, ..) = run.request();
    let _session = accept(stream);
    let answer = owner.join().unwrap();
    assert!(
        answer.starts_with("answer ") && answer.ends_with(" 05"),
        "{answer}"
    );
}

/// Runs the test `name` once more as a program of its own, whose home and settings are in an empty
/// folder. Returns that folder inside it, and nothing outside.
fn in_an_own_home(name: &str) -> Option<PathBuf> {
    const FOLDER: &str = "SANDYARD_TEST_OWN_HOME";
    if let Some(root) = std::env::var_os(FOLDER) {
        return Some(root.into());
    }
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--nocapture"])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", root.join("home"))
        .env("XDG_CONFIG_HOME", root.join("home/.config"))
        .env("TMPDIR", &root)
        .env(FOLDER, &root)
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{output:?}");
    assert!(said.contains("1 passed"), "{said}");
    None
}

/// A project of the owner with a yard, whose next sync works in `scratch`, and a folder of the
/// owner with one file beside them.
struct Offering {
    owner: ProjectIdentity,
    layout: YardLayout,
    _lock: YardLock,
    scratch: PathBuf,
    letters: PathBuf,
    before: BTreeMap<PathBuf, String>,
}

impl Offering {
    fn new(root: &Path) -> Self {
        let (owner, letters) = (root.join("owner"), root.join("letters"));
        for folder in [&owner, &letters, &root.join("home")] {
            std::fs::create_dir_all(folder).unwrap();
        }
        // Private like the folders of Sandyard, so that nothing but a link is wrong.
        std::fs::set_permissions(&letters, Permissions::from_mode(0o700)).unwrap();
        std::fs::write(letters.join("letter.txt"), LETTER).unwrap();
        std::fs::write(letters.join("offer-mine"), LETTER).unwrap();
        let git = |args: &[&str]| {
            let mut git = git_command(&owner);
            git.args(["-c", "user.name=Owner"]);
            git.args(["-c", "user.email=owner@example.invalid"]);
            let output = git.args(args).output().unwrap();
            assert!(output.status.success(), "git {args:?}: {output:?}");
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["commit", "-qm", "first", "--allow-empty"]);
        let identity = identify_project(&owner).unwrap();
        let paths = SandyardPaths::with_base(&root.join("yards"));
        let (layout, lock) = acquire_yard(&paths, &identity, None, None).unwrap();
        sandyard::copy::create_initial_copy(&identity, &layout.copy_dir, &layout.copy_meta_file)
            .unwrap();
        git(&["commit", "-qm", "second", "--allow-empty"]);
        let scratch = root.join("scratch");
        sandyard::folders::ensure_private_dir(&scratch).unwrap();
        Self {
            owner: identity,
            layout,
            _lock: lock,
            scratch,
            before: kept(&letters),
            letters,
        }
    }

    fn sync(&self) -> SandyardResult<()> {
        let request = OfferRequest {
            running_project: &self.owner,
            requested_project: &self.owner,
            requested_branch: Some("main"),
            copy_meta_file: &self.layout.copy_meta_file,
            scratch_dir: &self.scratch,
            disk_path: self.scratch.parent().unwrap(),
            disk_reserve_bytes: 1024,
            max_bundle_bytes: MAX_OFFER_BUNDLE_BYTES,
        };
        let result = prepare_owner_offer(&request, || Ok(())).map(drop);
        // Whatever the end is: nothing outside has changed, and no message shows it.
        assert!(self.is_kept());
        let said = format!("{result:?}");
        assert!(!said.contains(LETTER.trim()), "{said}");
        result
    }

    fn is_kept(&self) -> bool {
        kept(&self.letters) == self.before
    }
}

/// A sync that was killed has left folders behind, with links that lead to the owner's files.
#[test]
fn leftover_folders_with_links_take_nothing_outside_with_them() {
    let Some(root) = in_an_own_home("leftover_folders_with_links_take_nothing_outside_with_them")
    else {
        return;
    };
    let offering = Offering::new(&root);
    let plant = || {
        let folder = offering.scratch.join("offer-1-1");
        std::fs::create_dir_all(folder.join("deep")).unwrap();
        for link in ["offer-1-1/all", "offer-1-1/deep/all", "offer-1-2"] {
            symlink(&offering.letters, offering.scratch.join(link)).unwrap();
        }
        let letter = offering.letters.join("letter.txt");
        symlink(letter, offering.scratch.join("offer-1-3")).unwrap();
    };
    plant();
    offering.sync().unwrap();
    assert_eq!(std::fs::read_dir(&offering.scratch).unwrap().count(), 0);

    // Control: who deletes what the names lead to deletes the file of the owner.
    plant();
    std::fs::remove_file(offering.scratch.join("offer-1-2/letter.txt")).unwrap();
    assert!(!offering.is_kept());
}

/// The folder in which a sync works is a link to a folder of the owner, in which a name begins like
/// a leftover.
#[test]
fn a_sync_does_not_clean_up_behind_a_link() {
    let Some(root) = in_an_own_home("a_sync_does_not_clean_up_behind_a_link") else {
        return;
    };
    let offering = Offering::new(&root);
    std::fs::remove_dir(&offering.scratch).unwrap();
    symlink(&offering.letters, &offering.scratch).unwrap();
    let refusal = offering.sync().unwrap_err();
    assert_eq!(refusal.kind, RefusalKind::UnsafeFolder, "{refusal}");
    assert!(refusal.message.contains("symbolic links"), "{refusal}");

    // With a folder of its own the same sync works.
    let link = root.join("link");
    std::fs::rename(&offering.scratch, &link).unwrap();
    sandyard::folders::ensure_private_dir(&offering.scratch).unwrap();
    offering.sync().unwrap();
    // Control: the name of the leftover does lead there.
    std::fs::remove_file(link.join("offer-mine")).unwrap();
    assert!(!offering.is_kept());
}

/// Only the request decides who is heard. The delivery itself is in `tests/live_sync.rs`.
/// The owner names a project and stands in another repository. The Git commands of a refused delivery work
/// on the project that was named, also when the refusal comes from the service of the yard.
#[test]
fn the_git_commands_of_a_refused_delivery_are_about_the_named_project() {
    let Some(owner) = Owner::new() else { return };
    let there = owner.second_project();
    let there_word = there.to_str().unwrap();
    let mut agent = owner.run(&["--project", there_word, "--", "/bin/sh", "-c", WAIT]);
    let mut agent = Guard(agent.stdout(Stdio::piped()).spawn().unwrap());
    let mut ready = String::new();
    let mut out = BufReader::new(agent.0.stdout.take().unwrap());
    out.read_line(&mut ready).unwrap();
    assert_eq!(ready, "ready\n");
    let sync = || end(owner.sandyard().args(["sync", "--project", there_word]));
    let refused = |why: &str| {
        let (code, _, err) = sync();
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
        assert!(err.contains(why), "{err}");
        err
    };

    git(&there, &["switch", "-q", "--detach"]);
    let err = refused("not on a branch");
    owner.types(&err, "the branch of the yard with ", "main");
    assert_eq!(branch(&there), "main");

    git(&there, &["switch", "-qc", "other"]);
    owner.types(&refused("branch-moved"), "Switch back with ", "");
    assert_eq!(branch(&there), "main");

    let mut rename = git_command(&there);
    let strange: &std::ffi::OsStr = std::os::unix::ffi::OsStrExt::from_bytes(b"x\xff");
    let rename = rename.args(["branch", "-m"]).arg(strange).status();
    assert!(rename.unwrap().success());
    owner.types(&refused("is not UTF-8"), "Rename the branch with ", "main");
    let (code, _, err) = sync();
    assert_eq!(code, Some(0), "{err}");

    let mut last = owner.sandyard();
    last.args(["exec", "--project", there_word, "--"]);
    let (code, _, err) = end(last.args(LET_END).stdin(Stdio::null()));
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(agent.end().code(), Some(0));
    owner.nothing_is_left();
}

#[test]
fn in_a_real_run_only_the_owner_outside_reaches_the_supervisor() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    std::fs::write(project.join("ask.py"), ASK).unwrap();
    for args in [&["add", "ask.py"][..], &["commit", "-q", "-m", "ask"]] {
        let out = git_command(&project)
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
    }
    let sync = || end(owner.sandyard().arg("sync"));
    let mut agent = Guard(owner.script(WAIT).stdout(Stdio::piped()).spawn().unwrap());
    let mut ready = String::new();
    let mut out = BufReader::new(agent.0.stdout.take().unwrap());
    out.read_line(&mut ready).unwrap();
    assert_eq!(ready, "ready\n");

    let (code, out, err) = sync();
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(err.starts_with("Asking the yard yard-1 to take"), "{err}");
    assert!(
        format!("{out}{err}").contains("The yard reports the delivery"),
        "{out}{err}"
    );

    let runs = owner.runs();
    let socket: PathBuf = owner
        .paths()
        .run_socket_path(&RunId::new(&runs[0]).unwrap());
    let request = whole_request();
    let outside = ask(&socket, &request, "own");
    assert!(
        outside.starts_with("answer ") && outside.ends_with(" 05"),
        "{outside}"
    );
    assert_eq!(ask(&socket, &request, "other"), "answer 0");
    // Plant an owner-created socket inside the yard's home so that even on systems where
    // SocketWall::OwnOnly allows pathname lookups (Arch with a tried kernel), a missing socket
    // rule turns the test red.
    let yard_home = owner.home("yard-1");
    let home_dir = File::open(&yard_home).unwrap();
    let pinned_outside = PathBuf::from(format!(
        "/proc/self/fd/{}/outside.sock",
        home_dir.as_raw_fd()
    ));
    let outside_listener = UnixListener::bind(&pinned_outside).unwrap();
    outside_listener.set_nonblocking(true).unwrap();
    let stop_outside = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop_outside);
    let acceptor = thread::spawn(move || {
        while !stop_flag.load(Ordering::Relaxed) {
            match outside_listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut buf = [0u8; 256];
                    let _ = stream.read(&mut buf);
                    let _ = stream.write_all(b"ok");
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    let host_outside = yard_home.join("outside.sock");
    assert_eq!(ask(&host_outside, &request, "own"), "answer 2 6f");

    // The yard does not see the supervisor socket. On systems with SocketWall::Blocked, even a
    // regular file it sees fails with EACCES before S_ISSOCK; on Arch (SocketWall::OwnOnly), the
    // regular file returns ECONNREFUSED, while a real visible outside socket still fails with
    // EACCES under Landlock RESOLVE_UNIX.
    let regular_file_answer = if own_sockets() {
        "ECONNREFUSED"
    } else {
        "EACCES"
    };
    for (path, answer) in [
        (&*socket, "ENOENT"),
        (Path::new("ask.py"), regular_file_answer),
        (Path::new("/home/yard/outside.sock"), "EACCES"),
    ] {
        let mut inside = owner.sandyard();
        inside.args(["exec", "--", "/usr/bin/python3", "ask.py"]);
        inside.arg(path).args([&hex(&request), "own"]);
        let (code, out, err) = end(inside.stdin(Stdio::null()));
        assert_eq!((code, out.trim()), (Some(0), answer), "{err}");
    }
    stop_outside.store(true, Ordering::Relaxed);
    acceptor.join().unwrap();
    std::fs::remove_file(&host_outside).unwrap();

    let (code, _, err) = end(owner
        .sandyard()
        .args(["exec", "--"])
        .args(LET_END)
        .stdin(Stdio::null()));
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(agent.end().code(), Some(0));
    let (code, _, err) = sync();
    assert_eq!(code, Some(REFUSAL_EXIT_CODE));
    assert!(
        err.starts_with("sandyard: refused: yard-stopped\n"),
        "{err}"
    );
    assert!(err.contains(SAME_COMMAND), "{err}");
    assert!(!err.contains("for example"), "{err}");
    owner.nothing_is_left();
}
