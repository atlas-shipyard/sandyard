//! One delivery in the supervisor, without a yard: the real preparation of real commits, the real
//! session with the owner's program and the real link. The test plays the owner's program and the
//! starter, and the starter can lie.

mod helpers;

use helpers::git::git_command;
use sandyard::{
    copy::create_initial_copy,
    folders::ensure_private_dir,
    frames::{Frame, FrameLink},
    starter::StarterLink,
    supervisor::delivery::{Delivery, End, Next, Source, begin, stopped},
    terminal::{SyncNews, SyncOffer},
    types::*,
    yards::{identify_project, read_copy_metadata},
};
use std::{
    fs,
    io::Read,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

const REFERENCE: &str = "refs/sandyard/yours/main";
const PATIENCE: Duration = Duration::from_secs(60);
const RESERVE: u64 = 1 << 20;

/// One process prepares one delivery at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn git(dir: &Path, args: &[&str]) -> String {
    let out = git_command(dir)
        .args([
            "-c",
            "user.name=Owner",
            "-c",
            "user.email=o@example.invalid",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "{args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

/// The owner's project, the note of the copy, and a yard that the test plays.
struct Desk {
    _dir: tempfile::TempDir,
    base: PathBuf,
    paths: SandyardPaths,
    starter: StarterLink,
    yard: FrameLink,
    /// What the yard has got as a bundle.
    received: Vec<u8>,
    /// The `bundle_bytes` of the offer, from the last `sent`.
    bundle_bytes: usize,
    last_offer: Option<SyncOffer>,
    _serial: MutexGuard<'static, ()>,
}

impl Desk {
    fn new() -> Self {
        let serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let base = dir.path().canonicalize().unwrap();
        ensure_private_dir(&base.join("yard")).unwrap();
        fs::create_dir(base.join("project")).unwrap();
        let (ours, theirs) = UnixStream::pair().unwrap();
        let desk = Self {
            _dir: dir,
            paths: SandyardPaths::with_base(&base),
            base,
            starter: StarterLink::new(ours).unwrap(),
            yard: FrameLink::new(theirs).unwrap(),
            received: Vec::new(),
            bundle_bytes: 0,
            last_offer: None,
            _serial: serial,
        };
        git(
            &desk.project(),
            &["init", "-q", "--template=", "-b", "main"],
        );
        desk.commit("first");
        create_initial_copy(&desk.identity(), &desk.base.join("yard/copy"), &desk.note()).unwrap();
        desk.commit("second");
        desk
    }

    fn project(&self) -> PathBuf {
        self.base.join("project")
    }

    fn note(&self) -> PathBuf {
        self.base.join("yard/copy.json")
    }

    fn scratch(&self) -> PathBuf {
        self.base.join("yard/sync")
    }

    fn identity(&self) -> ProjectIdentity {
        identify_project(&self.project()).unwrap()
    }

    fn commit(&self, text: &str) -> String {
        fs::write(self.project().join("file"), text).unwrap();
        git(&self.project(), &["add", "file"]);
        git(&self.project(), &["commit", "-q", "-m", text]);
        git(&self.project(), &["rev-parse", "HEAD"])
    }

    /// A commit that takes a while to pack and to send.
    fn large_commit(&self, megabytes: usize) {
        let mut content = vec![0; megabytes << 20];
        fs::File::open("/dev/urandom")
            .unwrap()
            .read_exact(&mut content)
            .unwrap();
        fs::write(self.project().join("large"), content).unwrap();
        git(&self.project(), &["add", "large"]);
        git(&self.project(), &["commit", "-q", "-m", "large"]);
    }

    fn begin_as(&self, requested: ProjectIdentity, branch: &str, place: &str) -> (Next, OwnerEnd) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let source = Source {
            paths: self.paths.clone(),
            run: RunId::new("run-1").unwrap(),
            project: self.identity(),
            copy_meta_file: self.note(),
            scratch_dir: self.scratch(),
            disk_path: self.base.clone(),
            disk_reserve_bytes: RESERVE,
        };
        let place = serde_json::from_str(place).unwrap();
        (
            begin(ours, requested, branch.to_owned(), place, source),
            OwnerEnd(theirs),
        )
    }

    fn begin(&self) -> (Delivery, OwnerEnd) {
        let (next, owner) = self.begin_as(self.identity(), "main", "{}");
        (under_way(next), owner)
    }

    /// What an honest starter does while a bundle comes: it opens the channel, takes everything and
    /// makes room again. Returns the channel of a new import.
    fn take_bundle(&mut self) -> Option<u32> {
        self.yard.read_available().unwrap();
        let mut opened = None;
        while let Some(frame) = self.yard.next_frame().unwrap() {
            match frame {
                Frame::OpenImport { channel, .. } => {
                    opened = Some(channel);
                    self.yard.enqueue(Frame::Opened { channel }).unwrap();
                }
                Frame::Data { channel, data } => {
                    self.received.extend_from_slice(&data);
                    let credit = data.len() as u32;
                    self.yard
                        .enqueue(Frame::Window { channel, credit })
                        .unwrap();
                }
                other => panic!("{other:?}"),
            }
        }
        self.yard.flush().unwrap();
        self.starter.poll_incoming().unwrap();
        opened
    }

    /// Refuses every new import, because the last one is still ending. Returns how many came.
    fn still_ending(&mut self) -> usize {
        self.yard.read_available().unwrap();
        let mut asked = 0;
        while let Some(frame) = self.yard.next_frame().unwrap() {
            let Frame::OpenImport { channel, .. } = frame else {
                panic!("{frame:?}")
            };
            let errno = libc::EBUSY;
            self.yard
                .enqueue(Frame::OpenFailed { channel, errno })
                .unwrap();
            asked += 1;
        }
        self.yard.flush().unwrap();
        self.starter.poll_incoming().unwrap();
        asked
    }

    /// A delivery that the yard has refused at least twice, and that still goes on.
    fn waiting(&mut self) -> (Delivery, OwnerEnd) {
        let (mut delivery, owner) = self.begin();
        let end = Instant::now() + PATIENCE;
        let mut asked = 0;
        while asked < 2 {
            assert!(Instant::now() < end, "the yard is not asked again");
            delivery = under_way(delivery.tend(&mut self.starter));
            asked += self.still_ending();
            std::thread::sleep(Duration::from_millis(1));
        }
        // The last answer is read, and nothing is outstanding.
        (under_way(delivery.tend(&mut self.starter)), owner)
    }

    fn says(&mut self, channel: u32, bytes: &[u8]) {
        let data = bytes.to_vec();
        self.yard.enqueue(Frame::Data { channel, data }).unwrap();
        self.yard.flush().unwrap();
        self.starter.poll_incoming().unwrap();
    }

    /// The frames that came since the last look.
    fn frames(&mut self) -> Vec<String> {
        self.starter.poll_incoming().unwrap();
        self.yard.read_available().unwrap();
        std::iter::from_fn(|| self.yard.next_frame().unwrap())
            .map(|frame| match frame {
                Frame::Close { channel } => close(channel),
                Frame::Data { data, .. } if data == b"G" => GO.to_owned(),
                Frame::Data { .. } => "data".to_owned(),
                other => format!("{other:?}"),
            })
            .collect()
    }

    /// Until the yard has its channel.
    fn opened(&mut self, mut delivery: Delivery) -> (Delivery, u32) {
        let end = Instant::now() + PATIENCE;
        loop {
            assert!(Instant::now() < end, "nothing arrives");
            delivery = under_way(delivery.tend(&mut self.starter));
            if let Some(channel) = self.take_bundle() {
                return (delivery, channel);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Until the yard has the whole bundle.
    fn sent(&mut self, delivery: Delivery, owner: &mut OwnerEnd) -> (Delivery, u32) {
        // `opened` can already take bundle bytes, so clear before it, not after.
        self.received.clear();
        let (mut delivery, channel) = self.opened(delivery);
        let offer = owner.offered();
        let size = offer.bundle_bytes as usize;
        self.last_offer = Some(offer);
        self.bundle_bytes = size;
        let end = Instant::now() + PATIENCE;
        while self.received.len() < size {
            assert!(Instant::now() < end, "{} of {size}", self.received.len());
            delivery = under_way(delivery.tend(&mut self.starter));
            self.take_bundle();
        }
        (delivery, channel)
    }

    /// Until the yard waits for the go-ahead.
    fn ready(&mut self) -> (Delivery, OwnerEnd, u32) {
        let (delivery, mut owner) = self.begin();
        let (delivery, channel) = self.sent(delivery, &mut owner);
        self.says(channel, b"R");
        let Next::LastLook(delivery) = delivery.tend(&mut self.starter) else {
            panic!("the last look is missing")
        };
        assert_eq!(self.frames(), [""; 0]);
        (delivery, owner, channel)
    }

    fn confirmed(&mut self) -> (Delivery, OwnerEnd, u32) {
        let (delivery, owner, channel) = self.ready();
        let delivery = under_way(delivery.go_ahead(&mut self.starter, Ok(())));
        assert!(goes(&self.frames()));
        (delivery, owner, channel)
    }
}

const GO: &str = "go";

fn close(channel: u32) -> String {
    format!("close {channel}")
}

fn goes(frames: &[String]) -> bool {
    frames.iter().any(|frame| frame == GO)
}

fn under_way(next: Next) -> Delivery {
    match next {
        Next::Wait(delivery) => delivery,
        Next::LastLook(_) => panic!("already checked"),
        Next::Ended(end) => panic!("ended as {:?}", end.status),
    }
}

fn ended(next: Next) -> End {
    match next {
        Next::Ended(end) => end,
        _ => panic!("it goes on"),
    }
}

/// The owner's program at the other end of the connection.
struct OwnerEnd(UnixStream);

#[derive(Debug)]
enum Heard {
    News(SyncNews),
    Refused(Refusal),
}

impl OwnerEnd {
    /// `None` at the end of the connection.
    fn next(&mut self) -> Option<Heard> {
        self.0.set_read_timeout(Some(PATIENCE)).unwrap();
        let mut head = [0; 5];
        self.0.read_exact(&mut head).ok()?;
        let length = u32::from_be_bytes(head[1..].try_into().unwrap());
        let mut content = vec![0; length as usize];
        self.0.read_exact(&mut content).unwrap();
        if let Ok(news) = serde_json::from_slice(&content) {
            return Some(Heard::News(news));
        }
        match serde_json::from_slice(&content).unwrap() {
            SupervisorMessage::Refused { refusal } => Some(Heard::Refused(refusal)),
            other => panic!("{other:?}"),
        }
    }

    fn offered(&mut self) -> sandyard::terminal::SyncOffer {
        loop {
            match self.next() {
                Some(Heard::News(SyncNews::Offered { offer })) => return offer,
                Some(Heard::News(_)) => (),
                other => panic!("{other:?}"),
            }
        }
    }

    /// The one end, and then nothing more.
    fn end(mut self) -> Heard {
        let end = loop {
            match self.next().expect("an end") {
                Heard::News(SyncNews::Ended { tip_commit, reply }) => {
                    break Heard::News(SyncNews::Ended { tip_commit, reply });
                }
                Heard::News(_) => (),
                refused => break refused,
            }
        };
        assert!(self.next().is_none(), "something follows {end:?}");
        end
    }

    fn refusal(self) -> Refusal {
        match self.end() {
            Heard::Refused(refusal) => refusal,
            other => panic!("{other:?}"),
        }
    }

    fn status(self) -> (String, DeliveryStatus) {
        match self.end() {
            Heard::News(SyncNews::Ended { tip_commit, reply }) => (tip_commit, reply.status),
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn a_delivery_has_its_order_one_end_and_moves_no_base() {
    let mut desk = Desk::new();
    let before = read_copy_metadata(&desk.note()).unwrap();
    let tip = git(&desk.project(), &["rev-parse", "HEAD"]);
    let (delivery, owner, channel) = desk.confirmed();
    let offered = fs::read(desk.note()).unwrap();
    desk.says(channel, b"n");
    let end = ended(delivery.tend(&mut desk.starter));
    assert_eq!(end.status, DeliveryStatus::Reported);
    assert_eq!(end.reference.as_deref(), Some(REFERENCE));
    end.tell();
    assert_eq!(owner.status(), (tip.clone(), DeliveryStatus::Reported));
    // The yard's word changes nothing in the note. The offer was there before the transfer.
    assert_eq!(fs::read(desk.note()).unwrap(), offered);
    let after = read_copy_metadata(&desk.note()).unwrap();
    assert_eq!(after.offers, [tip]);
    assert_eq!(after.base_commit, before.base_commit);
    assert_eq!(after.review, None);
    assert!(!desk.scratch().exists());
}

#[test]
fn a_success_before_the_go_ahead_is_a_failure() {
    let mut desk = Desk::new();
    // While the bundle still comes, after it, and when the yard already waits.
    for moment in ["sending", "checking", "ready"] {
        let (delivery, mut owner) = desk.begin();
        let (delivery, channel) = match moment {
            "sending" => desk.opened(delivery),
            _ => desk.sent(delivery, &mut owner),
        };
        if moment == "ready" {
            desk.says(channel, b"Rn");
        } else {
            desk.says(channel, b"n");
        }
        let end = ended(delivery.tend(&mut desk.starter));
        assert_eq!(end.status, DeliveryStatus::Failed, "{moment}");
        end.tell();
        let refusal = owner.refusal();
        assert_eq!(
            refusal.kind,
            RefusalKind::SyncFailed,
            "{moment}: {refusal:?}"
        );
        assert!(!goes(&desk.frames()), "{moment}");
        desk.yard.enqueue(Frame::Close { channel }).unwrap();
        desk.yard.flush().unwrap();
        desk.starter.poll_incoming().unwrap();
    }
}

#[test]
fn after_the_go_ahead_a_missing_or_wrong_answer_is_unknown() {
    for lie in ["nothing", "nonsense", "too long", "closed"] {
        let mut desk = Desk::new();
        if lie == "nothing" {
            desk.starter
                .set_import_limits(Duration::from_secs(2), PATIENCE);
        }
        let (mut delivery, owner, channel) = desk.confirmed();
        match lie {
            "nothing" => (),
            "nonsense" => desk.says(channel, b"G"),
            "too long" => desk.says(channel, b"nn"),
            _ => {
                desk.yard.enqueue(Frame::Close { channel }).unwrap();
                desk.yard.flush().unwrap();
            }
        }
        let until = Instant::now() + PATIENCE;
        let end = loop {
            assert!(Instant::now() < until, "{lie}");
            desk.starter.poll_incoming().unwrap();
            match delivery.tend(&mut desk.starter) {
                Next::Wait(still) => delivery = still,
                next => break ended(next),
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(end.status, DeliveryStatus::Unknown, "{lie}");
        end.tell();
        assert_eq!(owner.status().1, DeliveryStatus::Unknown, "{lie}");
    }
}

#[test]
fn an_unknown_delivery_warns_on_a_rewrite_of_either_possible_tip() {
    use sandyard::sync::OfferRewrite;

    let transfer = |desk: &mut Desk, reply: &[u8], status| {
        let (delivery, owner, channel) = desk.confirmed();
        let offer = desk.last_offer.take().unwrap();
        desk.says(channel, reply);
        ended(delivery.tend(&mut desk.starter)).tell();
        assert_eq!(owner.status(), (offer.tip_commit.clone(), status));
        assert_eq!(desk.frames(), [close(channel)]);
        desk.yard.enqueue(Frame::Close { channel }).unwrap();
        offer
    };
    for rollback in [false, true] {
        let mut desk = Desk::new();
        let first = transfer(&mut desk, b"n", DeliveryStatus::Reported).tip_commit;

        if rollback {
            git(&desk.project(), &["reset", "--hard", "HEAD^"]);
        } else {
            desk.commit("third");
        }
        let second = transfer(&mut desk, b"?", DeliveryStatus::Unknown).tip_commit;

        // Both possibilities are real. In each case offer the older commit again.
        let newer = if rollback {
            first
        } else {
            git(&desk.project(), &["reset", "--hard", &first]);
            second
        };
        let offer = transfer(&mut desk, b"n", DeliveryStatus::Reported);
        assert_eq!(offer.rewrite, Some(OfferRewrite::Rollback), "{offer:?}");
        assert_eq!(offer.previous_commit, newer);
        let again = transfer(&mut desk, b"=", DeliveryStatus::Reported);
        assert_eq!(again.rewrite, None);
    }
}

/// The late answer to a delivery that was given up, and an answer on a channel that never was one.
#[test]
fn an_answer_for_another_delivery_ends_nothing() {
    let mut desk = Desk::new();
    let (first, owner, old) = desk.confirmed();
    let end = first.give_up(&mut desk.starter, || stopped(EndReason::StoppedByOwner));
    assert_eq!(end.status, DeliveryStatus::Unknown);
    end.tell();
    assert_eq!(owner.status().1, DeliveryStatus::Unknown);
    let closed = desk.frames();
    assert_eq!(closed, [close(old)]);

    let tip = desk.commit("third");
    let (second, owner, channel) = desk.confirmed();
    assert_ne!(old, channel);
    desk.says(old, b"n");
    let second = under_way(second.tend(&mut desk.starter));
    desk.says(channel, b"a");
    let end = ended(second.tend(&mut desk.starter));
    assert_eq!(end.status, DeliveryStatus::Reported);
    end.tell();
    assert_eq!(owner.status(), (tip, DeliveryStatus::Reported));
}

#[test]
fn a_last_look_that_refuses_gives_no_go_ahead() {
    let mut desk = Desk::new();
    let (delivery, owner, channel) = desk.ready();
    let low = Refusal::new(RefusalKind::DiskReserveLow, "The disk is low.");
    let end = ended(delivery.go_ahead(&mut desk.starter, Err(low.clone())));
    assert_eq!(end.status, DeliveryStatus::Failed);
    end.tell();
    assert_eq!(owner.refusal(), low);
    assert_eq!(desk.frames(), [close(channel)]);
}

/// The yard can refuse by itself while the supervisor takes its last looks, and then its reason
/// says more.
#[test]
fn a_refusal_of_the_yard_in_the_last_moment_keeps_its_reason() {
    let mut desk = Desk::new();
    let (delivery, owner, channel) = desk.ready();
    desk.says(channel, b"b");
    let end = ended(delivery.go_ahead(&mut desk.starter, Ok(())));
    assert_eq!(end.status, DeliveryStatus::Failed);
    end.tell();
    assert_eq!(owner.refusal().kind, RefusalKind::SyncBusy);
    assert!(!goes(&desk.frames()));
}

#[test]
fn the_end_of_the_owners_program_cancels_only_before_the_go_ahead() {
    let mut desk = Desk::new();
    let (delivery, owner, channel) = desk.ready();
    drop(owner);
    let end = ended(delivery.go_ahead(&mut desk.starter, Ok(())));
    assert_eq!(end.status, DeliveryStatus::Failed);
    end.tell();
    assert_eq!(desk.frames(), [close(channel)]);
    desk.yard.enqueue(Frame::Close { channel }).unwrap();

    // In the middle of the transfer.
    let (delivery, owner) = desk.begin();
    let (delivery, channel) = desk.opened(delivery);
    drop(owner);
    let end = ended(delivery.tend(&mut desk.starter));
    assert_eq!(end.status, DeliveryStatus::Failed);
    end.tell();
    let frames = desk.frames();
    assert!(frames.contains(&close(channel)) && !goes(&frames));
    desk.yard.enqueue(Frame::Close { channel }).unwrap();

    // While the commits are prepared.
    let (mut delivery, owner) = desk.begin();
    drop(owner);
    let end = loop {
        match delivery.tend(&mut desk.starter) {
            Next::Wait(still) => delivery = still,
            next => break ended(next),
        }
    };
    assert_eq!(
        (end.status, &end.reference),
        (DeliveryStatus::Failed, &None)
    );
    assert!(!desk.scratch().exists());

    // The yard still says how it ended, and the log gets that.
    let (delivery, owner, channel) = desk.confirmed();
    drop(owner);
    let delivery = under_way(delivery.tend(&mut desk.starter));
    desk.says(channel, b"n");
    let end = ended(delivery.tend(&mut desk.starter));
    assert_eq!(end.status, DeliveryStatus::Reported);
    end.tell();
}

#[test]
fn a_stop_never_says_that_a_confirmed_delivery_failed() {
    let mut desk = Desk::new();
    let why = || stopped(EndReason::StoppedByOwner);
    let (delivery, owner, channel) = desk.ready();
    let end = delivery.give_up(&mut desk.starter, why);
    assert_eq!(end.status, DeliveryStatus::Failed);
    end.tell();
    let refusal = owner.refusal();
    assert_eq!(refusal.code, "yard-stopped");
    // With that kind, the owner's side would show the end as unknown.
    assert_eq!(refusal.kind, RefusalKind::SyncFailed);
    assert!(refusal.message.contains("Nothing was delivered."));
    assert!(refusal.hint.unwrap().starts_with("Start the yard again"));
    assert_eq!(desk.frames(), [close(channel)]);
    desk.yard.enqueue(Frame::Close { channel }).unwrap();

    let (delivery, owner, channel) = desk.confirmed();
    let end = delivery.give_up(&mut desk.starter, why);
    assert_eq!(end.status, DeliveryStatus::Unknown);
    end.tell();
    assert_eq!(owner.status().1, DeliveryStatus::Unknown);
    desk.frames();
    desk.yard.enqueue(Frame::Close { channel }).unwrap();

    // An answer that has come already counts.
    let (delivery, owner, channel) = desk.confirmed();
    let data = b"n".to_vec();
    desk.yard.enqueue(Frame::Data { channel, data }).unwrap();
    desk.yard.flush().unwrap();
    let end = delivery.give_up(&mut desk.starter, why);
    assert_eq!(end.status, DeliveryStatus::Reported);
    end.tell();
    assert_eq!(owner.status().1, DeliveryStatus::Reported);
}

#[test]
fn while_the_last_delivery_ends_the_yard_is_asked_again() {
    let mut desk = Desk::new();
    let (delivery, mut owner) = desk.waiting();
    // The whole bundle comes, from its first byte, and the owner hears of one offer and one end.
    let (delivery, channel) = desk.sent(delivery, &mut owner);
    assert!(
        desk.received.starts_with(b"# v2 git bundle\n"),
        "the bundle does not start at its first byte"
    );
    assert_eq!(desk.received.len(), desk.bundle_bytes);
    desk.says(channel, b"R");
    let Next::LastLook(delivery) = delivery.tend(&mut desk.starter) else {
        panic!("the last look is missing")
    };
    let delivery = under_way(delivery.go_ahead(&mut desk.starter, Ok(())));
    assert!(goes(&desk.frames()));
    desk.says(channel, b"n");
    let end = ended(delivery.tend(&mut desk.starter));
    assert_eq!(end.status, DeliveryStatus::Reported);
    end.tell();
    assert_eq!(owner.status().1, DeliveryStatus::Reported);
}

#[test]
fn a_yard_that_is_still_ending_for_ever_is_not_asked_for_ever() {
    let mut desk = Desk::new();
    let (mut delivery, owner) = desk.waiting();
    let began = Instant::now();
    let (mut asked, mut longest) = (0, Duration::ZERO);
    let end = loop {
        assert!(began.elapsed() < Duration::from_secs(10), "no end");
        let turn = Instant::now();
        let next = delivery.tend(&mut desk.starter);
        longest = longest.max(turn.elapsed());
        match next {
            Next::Ended(end) => break end,
            next => delivery = under_way(next),
        }
        asked += desk.still_ending();
        std::thread::sleep(Duration::from_millis(1));
    };
    println!(
        "ended after {:?}, asked {asked} times, longest turn {longest:?}",
        began.elapsed()
    );
    assert!(longest < Duration::from_millis(500), "{longest:?}");
    // A pause between two tries.
    assert!((5..100).contains(&asked), "{asked}");
    assert_eq!(end.status, DeliveryStatus::Failed);
    end.tell();
    let refusal = owner.refusal();
    assert_eq!(refusal.kind, RefusalKind::SyncBusy);
    assert!(refusal.message.contains("still ending"), "{refusal}");
    assert!(
        refusal.hint.unwrap().contains("again in a few seconds"),
        "no next step"
    );
}

#[test]
fn a_stop_and_the_end_of_the_owners_program_end_the_waiting_at_once() {
    let mut desk = Desk::new();
    let (delivery, owner) = desk.waiting();
    let began = Instant::now();
    let end = delivery.give_up(&mut desk.starter, || stopped(EndReason::StoppedByOwner));
    assert!(began.elapsed() < Duration::from_millis(100));
    assert_eq!(end.status, DeliveryStatus::Failed);
    assert!(end.reference.is_some());
    end.tell();
    assert_eq!(owner.refusal().code, "yard-stopped");
    assert_eq!(desk.frames(), [""; 0]);

    let (delivery, owner) = desk.waiting();
    drop(owner);
    let end = ended(delivery.tend(&mut desk.starter));
    assert_eq!(end.status, DeliveryStatus::Failed);
    end.tell();
    assert_eq!(desk.frames(), [""; 0]);
}

#[test]
fn a_stop_ends_the_preparation_at_once_and_leaves_no_file() {
    let mut desk = Desk::new();
    desk.large_commit(128);
    let began = Instant::now();
    let (delivery, mut owner) = desk.begin();
    let (delivery, channel) = desk.opened(delivery);
    let whole = began.elapsed();
    owner.offered();
    drop(owner);
    let end = delivery.give_up(&mut desk.starter, || stopped(EndReason::StoppedByOwner));
    drop(end);
    assert_eq!(desk.frames().last(), Some(&close(channel)));
    desk.yard.enqueue(Frame::Close { channel }).unwrap();

    let (delivery, owner) = desk.begin();
    while !fs::read_dir(desk.scratch()).is_ok_and(|mut list| list.next().is_some()) {
        std::thread::sleep(Duration::from_millis(1));
    }
    let delivery = under_way(delivery.tend(&mut desk.starter));
    let began = Instant::now();
    let end = delivery.give_up(&mut desk.starter, || stopped(EndReason::DiskReserveLow));
    let stop = began.elapsed();
    println!("a whole preparation takes {whole:?}, its stop {stop:?}");
    assert!(
        stop < whole / 2 && stop < Duration::from_secs(2),
        "{stop:?}"
    );
    assert_eq!(
        (end.status, &end.reference),
        (DeliveryStatus::Failed, &None)
    );
    assert!(!desk.scratch().exists());
    end.tell();
    let refusal = owner.refusal();
    assert_eq!(refusal.code, "disk-reserve-low");
    assert!(refusal.hint.unwrap().contains("Free space on this disk."));
}

#[test]
fn only_the_worktree_and_the_branch_of_the_run_are_delivered() {
    let mut desk = Desk::new();
    git(
        &desk.project(),
        &["worktree", "add", "-q", "-b", "other", "../other"],
    );
    let other = identify_project(&desk.base.join("other")).unwrap();
    let place = r#"{"project":"/the/shop","yard":"yard-2","agent":"codex"}"#;
    let note = fs::read(desk.note()).unwrap();
    for (project, branch) in [(other, "main"), (desk.identity(), "other")] {
        let (next, owner) = desk.begin_as(project, branch, place);
        let mut delivery = under_way(next);
        let end = loop {
            match delivery.tend(&mut desk.starter) {
                Next::Wait(still) => delivery = still,
                next => break ended(next),
            }
        };
        assert_eq!(
            (end.status, &end.reference),
            (DeliveryStatus::Failed, &None)
        );
        end.tell();
        println!("{:?}", owner.refusal());
        assert_eq!(desk.frames(), [""; 0]);
        assert_eq!(fs::read(desk.note()).unwrap(), note);
    }

    // The commands in the texts are for the one who asked, about the agent of the yard.
    let (next, owner) = desk.begin_as(desk.identity(), "main", place);
    let delivery = under_way(next);
    let end = delivery.give_up(&mut desk.starter, || stopped(EndReason::StoppedByOwner));
    end.tell();
    let hint = owner.refusal().hint.unwrap();
    let command = "`sandyard run codex --project /the/shop --yard yard-2`";
    assert!(hint.contains(command), "{hint}");
}

/// The running yard looks at the place itself, whatever the owner's side has seen.
#[test]
fn the_copy_of_a_yard_delivers_nothing() {
    let mut desk = Desk::new();
    desk.paths.yards_dir = desk.base.clone();
    let note = fs::read(desk.note()).unwrap();
    let (next, owner) = desk.begin_as(desk.identity(), "main", "{}");
    let mut delivery = under_way(next);
    let stop = Instant::now() + PATIENCE;
    let end = loop {
        assert!(Instant::now() < stop, "the delivery goes on");
        match delivery.tend(&mut desk.starter) {
            Next::Wait(still) => delivery = still,
            next => break ended(next),
        }
        desk.take_bundle();
    };
    end.tell();
    let refusal = owner.refusal();
    let expected = "lies in Sandyard's own folder";
    assert!(refusal.message.contains(expected), "{refusal}");
    assert_eq!(fs::read(desk.note()).unwrap(), note);
}

/// The loop of the supervisor calls nothing of a delivery but this, so this is how long it stands
/// still.
#[test]
fn the_loop_of_the_supervisor_never_waits_for_a_large_bundle() {
    let mut desk = Desk::new();
    desk.large_commit(40);
    let began = Instant::now();
    let (next, mut owner) = desk.begin_as(desk.identity(), "main", "{}");
    let mut turns = vec![began.elapsed()];
    let mut delivery = under_way(next);
    let mut size = None;
    let mut channel = None;
    while size.is_none_or(|size| desk.received.len() < size) {
        assert!(began.elapsed() < PATIENCE, "{} bytes", desk.received.len());
        let turn = Instant::now();
        delivery = under_way(delivery.tend(&mut desk.starter));
        desk.starter.poll_incoming().unwrap();
        turns.push(turn.elapsed());
        channel = desk.take_bundle().or(channel);
        if size.is_none() && channel.is_some() {
            size = Some(owner.offered().bundle_bytes as usize);
            println!("prepared after {:?}", began.elapsed());
        } else if size.is_none() {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    turns.sort();
    let (middle, longest) = (turns[turns.len() / 2], turns[turns.len() - 1]);
    println!(
        "{} MiB sent after {:?}; {} turns, middle {middle:?}, longest {longest:?}",
        desk.received.len() >> 20,
        began.elapsed(),
        turns.len()
    );
    assert!(desk.received.len() >= 40 << 20);
    assert!(longest < Duration::from_secs(1), "{longest:?}");
}

#[test]
fn the_owner_hears_from_the_supervisor_while_the_starter_is_silent() {
    let mut desk = Desk::new();
    let (mut delivery, mut owner, channel) = desk.confirmed();
    // SYNC_SIGN_OF_LIFE is ten seconds.
    let began = Instant::now();
    while began.elapsed() < Duration::from_secs(11) {
        delivery = under_way(delivery.tend(&mut desk.starter));
        std::thread::sleep(Duration::from_millis(20));
    }
    desk.says(channel, b"n");
    let end = ended(delivery.tend(&mut desk.starter));
    end.tell();
    assert!(matches!(owner.next(), Some(Heard::News(SyncNews::Working))));
}

#[test]
fn losing_the_owner_interrupts_preparation() {
    let mut desk = Desk::new();
    desk.large_commit(40);
    let began = Instant::now();
    let (delivery, mut owner) = desk.begin();
    let (delivery, channel) = desk.opened(delivery);
    let whole = began.elapsed();
    owner.offered();
    drop(delivery.give_up(&mut desk.starter, || stopped(EndReason::StoppedByOwner)));
    assert_eq!(desk.frames().last(), Some(&close(channel)));
    desk.yard.enqueue(Frame::Close { channel }).unwrap();

    let (mut delivery, owner) = desk.begin();
    let began = Instant::now();
    while !fs::read_dir(desk.scratch()).is_ok_and(|mut list| list.next().is_some()) {
        assert!(began.elapsed() < PATIENCE);
        std::thread::sleep(Duration::from_millis(1));
    }
    drop(owner);
    let gone = Instant::now();
    loop {
        assert!(gone.elapsed() < whole / 2, "whole preparation {whole:?}");
        match delivery.tend(&mut desk.starter) {
            Next::Ended(end) => {
                assert_eq!(end.status, DeliveryStatus::Failed);
                assert!(!desk.scratch().exists());
                println!("prepared in {whole:?}, cancelled in {:?}", gone.elapsed());
                break;
            }
            next => delivery = under_way(next),
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}
