//! One delivery of the owner's commits to the running yard, from the accepted request to its one
//! end.
//!
//! [`SyncSession`] talks to the owner's program, [`prepare_run_offer`] reads the commits, and
//! [`StarterLink`] moves them. This joins the three. The preparation has a thread of its own, and
//! the loop of the supervisor only asks [`Delivery::tend`] how far it is, so the loop never waits
//! for a delivery.
//!
//! - **One end.** Only [`End::tell`] answers the owner, and it takes the session with it.
//! - **After the go-ahead nobody here can say that a delivery has failed.** Only the yard can, or
//!   the end is unknown. So [`Delivery::give_up`] has a reason of its own only before it.
//! - **Nothing from the yard is believed.** An end changes the log, the guide of the yard and what
//!   the owner reads. It never touches the note of the copy.

use std::fs::{self, File};
use std::io::{Read, Seek};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::printed::{Place, start_again};
use crate::starter::{ImportOutcome, ImportProgress, ImportRequest, StarterLink};
use crate::sync::{MAX_OFFER_BUNDLE_BYTES, OfferRequest, PreparedOffer, prepare_run_offer};
use crate::terminal::{SYNC_PREPARE_TIME, SyncSession};
use crate::types::{
    DeliveryStatus, EndReason, ProjectIdentity, Refusal, RefusalKind, RunId, SandyardPaths,
    SandyardResult,
};
use crate::yards::identify_project_to_use;

/// How long the yard is asked again while the process of the last delivery is still ending.
const STILL_ENDING_TIME: Duration = Duration::from_secs(5);
const STILL_ENDING_PAUSE: Duration = Duration::from_millis(100);

/// What the supervisor knows about its own run. Nothing of it comes from the request.
pub struct Source {
    pub paths: SandyardPaths,
    pub run: RunId,
    pub project: ProjectIdentity,
    pub copy_meta_file: PathBuf,
    /// Of this yard alone. It goes away with the preparation.
    pub scratch_dir: PathBuf,
    pub disk_path: PathBuf,
    pub disk_reserve_bytes: u64,
}

type Prepared = (SyncSession, SandyardResult<PreparedOffer>);

/// The one delivery of a yard that is under way.
pub enum Delivery {
    Preparing {
        worker: JoinHandle<Prepared>,
        cancelled: Arc<AtomicBool>,
    },
    /// The process of the last delivery is still ending, so the yard is asked again in a moment.
    Waiting {
        session: SyncSession,
        transfer: Transfer,
        again_at: Instant,
    },
    Sending {
        session: SyncSession,
        transfer: Transfer,
        channel: u32,
        /// The yard has its go-ahead.
        confirmed: bool,
    },
}

/// What goes to the yard.
pub struct Transfer {
    request: ImportRequest,
    bundle: File,
    /// The ref in the yard's copy.
    reference: String,
    /// The last moment to ask again. The first "still ending" sets it.
    ends_at: Option<Instant>,
}

impl Transfer {
    /// Begins to send the bundle, each time from its start.
    fn start(mut self, session: SyncSession, starter: &mut StarterLink) -> Next {
        let begun = session.in_place(|| {
            let bundle = self.bundle.rewind().and_then(|()| self.bundle.try_clone());
            let bundle = bundle.map_err(|e| {
                let message = format!("Cannot read the prepared commits: {e}.");
                Refusal::new(RefusalKind::SyncFailed, message)
            })?;
            let bundle = bundle.take(self.request.bundle_bytes);
            starter.start_import(&self.request, bundle)
        });
        match begun {
            Ok(channel) => Next::Wait(Delivery::Sending {
                session,
                transfer: self,
                channel,
                confirmed: false,
            }),
            Err(refusal) => Next::Ended(End::offered(session, self.reference, refusal)),
        }
    }
}

/// What the supervisor does next.
pub enum Next {
    Wait(Delivery),
    /// The yard has checked everything. Only [`Delivery::go_ahead`] is missing.
    LastLook(Delivery),
    Ended(End),
}

enum Answer {
    Refused(Refusal),
    Outcome(ImportOutcome),
}

/// The end of one delivery. It is in the log before the owner hears it with [`Self::tell`].
pub struct End {
    pub status: DeliveryStatus,
    /// Once the owner was told that the transfer begins. A refusal before it never reached the yard.
    pub reference: Option<String>,
    /// `None` when the connection is gone already.
    answer: Option<(SyncSession, Answer)>,
}

impl End {
    fn refused(session: SyncSession, refusal: Refusal) -> Self {
        Self {
            status: DeliveryStatus::Failed,
            reference: None,
            answer: Some((session, Answer::Refused(refusal))),
        }
    }

    /// A refusal after the owner was told that the transfer begins.
    fn offered(session: SyncSession, reference: String, refusal: Refusal) -> Self {
        Self {
            reference: Some(reference),
            ..Self::refused(session, refusal)
        }
    }

    fn without_answer() -> Self {
        Self {
            status: DeliveryStatus::Failed,
            reference: None,
            answer: None,
        }
    }

    pub fn tell(self) {
        match self.answer {
            Some((session, Answer::Refused(refusal))) => session.refuse(refusal),
            Some((session, Answer::Outcome(outcome))) => session.finish(outcome),
            None => (),
        }
    }
}

/// Accepts the request and begins to prepare the commits.
pub fn begin(
    stream: UnixStream,
    requested: ProjectIdentity,
    branch: String,
    place: Place,
    source: Source,
) -> Next {
    let session = SyncSession::accept(stream, &source.run, &branch, place, SYNC_PREPARE_TIME);
    let Ok(session) = session else {
        return Next::Ended(End::without_answer());
    };
    let cancelled = Arc::new(AtomicBool::new(false));
    let stop = cancelled.clone();
    let worker = thread::Builder::new()
        .name("sync".to_owned())
        .spawn(move || {
            let offer = session.in_place(|| {
                // An earlier version can have started this yard for the copy of another one.
                identify_project_to_use(&source.paths, &source.project.worktree_root)?;
                let request = OfferRequest {
                    running_project: &source.project,
                    requested_project: &requested,
                    requested_branch: Some(&branch),
                    copy_meta_file: &source.copy_meta_file,
                    scratch_dir: &source.scratch_dir,
                    disk_path: &source.disk_path,
                    disk_reserve_bytes: source.disk_reserve_bytes,
                    max_bundle_bytes: MAX_OFFER_BUNDLE_BYTES,
                };
                let check = || match stop.load(Ordering::Relaxed) {
                    true => Err(Refusal::new(RefusalKind::SyncFailed, "The yard stops.")),
                    false => session.check(),
                };
                prepare_run_offer(&request, Some(&source.run), check)
            });
            // The bundle is open and has no name any more.
            let _ = fs::remove_dir(&source.scratch_dir);
            (session, offer)
        });
    match worker {
        Ok(worker) => Next::Wait(Delivery::Preparing { worker, cancelled }),
        // The session has gone with the thread, and the owner's side sees the connection end.
        Err(_) => Next::Ended(End::without_answer()),
    }
}

impl Delivery {
    /// Goes on as far as it can without waiting. The supervisor calls this at least every 30
    /// seconds, because it also gives the owner's program its sign of life.
    pub fn tend(self, starter: &mut StarterLink) -> Next {
        match self {
            Self::Preparing { worker, cancelled } if !worker.is_finished() => {
                Next::Wait(Self::Preparing { worker, cancelled })
            }
            Self::Preparing { worker, .. } => match worker.join() {
                Ok((session, Ok(offer))) => send(session, offer, starter),
                Ok((session, Err(refusal))) => Next::Ended(End::refused(session, refusal)),
                Err(_) => Next::Ended(End::without_answer()),
            },
            Self::Waiting {
                session,
                transfer,
                again_at,
            } => match session.check() {
                Err(refusal) => Next::Ended(End::offered(session, transfer.reference, refusal)),
                Ok(()) if Instant::now() < again_at => Next::Wait(Self::Waiting {
                    session,
                    transfer,
                    again_at,
                }),
                Ok(()) => transfer.start(session, starter),
            },
            Self::Sending { channel, .. } => match starter.import_progress() {
                Some(ImportProgress::Ready { channel: of }) if of == channel => {
                    Next::LastLook(self)
                }
                Some(ImportProgress::Finished {
                    channel: of,
                    outcome,
                }) if of == channel => match outcome {
                    ImportOutcome::PreviousEnding => self.ask_again(),
                    _ => Next::Ended(self.ended(outcome)),
                },
                _ => self.watch_owner(starter),
            },
        }
    }

    /// The yard has refused before the transfer, so nothing of this delivery is there.
    fn ask_again(mut self) -> Next {
        let now = Instant::now();
        if let Self::Sending { transfer, .. } = &mut self
            && now >= *transfer.ends_at.get_or_insert(now + STILL_ENDING_TIME)
        {
            return Next::Ended(self.ended(ImportOutcome::PreviousEnding));
        }
        match self {
            Self::Sending {
                session, transfer, ..
            } => Next::Wait(Self::Waiting {
                session,
                transfer,
                again_at: now + STILL_ENDING_PAUSE,
            }),
            other => Next::Wait(other),
        }
    }

    /// After the go-ahead the yard goes on also when the owner's program has ended.
    fn watch_owner(self, starter: &mut StarterLink) -> Next {
        match &self {
            Self::Sending {
                session, confirmed, ..
            } => match session.check() {
                Err(refusal) if !confirmed => Next::Ended(self.give_up(starter, || refusal)),
                _ => Next::Wait(self),
            },
            Self::Preparing { .. } | Self::Waiting { .. } => Next::Wait(self),
        }
    }

    /// The yard may publish now, unless `last_look` refuses or the owner's program has ended.
    ///
    /// The starter can already have closed the delivery when this runs. A reason the yard itself
    /// reported still wins. A lost delivery is told as [`tend`](Self::tend) tells it. After the
    /// go-ahead this is not called: there the outcome is the yard's or unknown.
    pub fn go_ahead(mut self, starter: &mut StarterLink, last_look: SandyardResult<()>) -> Next {
        if !matches!(self, Self::Sending { .. }) {
            return Next::Wait(self);
        }
        if let Err(refusal) = last_look {
            return Next::Ended(self.give_up(starter, || refusal));
        }
        starter.look();
        if Self::finished_before_go_ahead(starter) {
            return self.tend(starter);
        }
        let Self::Sending {
            session,
            channel,
            confirmed,
            ..
        } = &mut self
        else {
            return Next::Wait(self);
        };
        if let Err(refusal) = session.confirm(starter, *channel) {
            starter.look();
            if Self::finished_before_go_ahead(starter) {
                return self.tend(starter);
            }
            return Next::Ended(self.give_up(starter, || refusal));
        }
        *confirmed = true;
        Next::Wait(self)
    }

    /// True when the starter has already finished this delivery with something other than a
    /// cancel. A cancel stays for [`Self::give_up`], because the owner's program may have ended
    /// and [`SyncSession::confirm`] then cancelled the import.
    fn finished_before_go_ahead(starter: &StarterLink) -> bool {
        matches!(
            starter.finished_import(),
            Some(outcome) if outcome != ImportOutcome::Cancelled
        )
    }

    /// Tells the preparation to end, and does not wait for that.
    pub fn cancel(&self) {
        if let Self::Preparing { cancelled, .. } = self {
            cancelled.store(true, Ordering::Relaxed);
        }
    }

    /// Ends the delivery now. `why` counts only when the yard never had its go-ahead and has not
    /// refused by itself. After the go-ahead the end is what the yard has already said, or unknown.
    /// A preparation first ends its Git, which takes a moment.
    pub fn give_up(self, starter: &mut StarterLink, why: impl FnOnce() -> Refusal) -> End {
        self.cancel();
        let channel = match self {
            Self::Preparing { worker, .. } => {
                return match worker.join() {
                    Ok((session, _)) => {
                        let refusal = session.in_place(why);
                        End::refused(session, refusal)
                    }
                    Err(_) => End::without_answer(),
                };
            }
            Self::Waiting {
                session, transfer, ..
            } => {
                let refusal = session.in_place(why);
                return End::offered(session, transfer.reference, refusal);
            }
            Self::Sending { channel, .. } => channel,
        };
        // The answer may have come already.
        starter.look();
        starter.cancel_import(channel);
        let outcome = match starter.import_progress() {
            Some(ImportProgress::Finished { outcome, .. }) => outcome,
            _ => ImportOutcome::Unknown,
        };
        match (self, outcome) {
            (
                Self::Sending {
                    session,
                    transfer,
                    confirmed: false,
                    ..
                },
                ImportOutcome::Cancelled | ImportOutcome::Lost,
            ) => {
                let refusal = session.in_place(why);
                End::offered(session, transfer.reference, refusal)
            }
            (sending, outcome) => sending.ended(outcome),
        }
    }

    fn ended(self, outcome: ImportOutcome) -> End {
        match self {
            Self::Waiting {
                session, transfer, ..
            }
            | Self::Sending {
                session, transfer, ..
            } => {
                let status = outcome.status();
                crate::sync::delivery_ended(status, transfer.request.tip);
                End {
                    status,
                    reference: Some(transfer.reference),
                    answer: Some((session, Answer::Outcome(outcome))),
                }
            }
            Self::Preparing { .. } => End::without_answer(),
        }
    }
}

/// Tells the owner what goes to the yard, with the warning of a rewritten branch, and begins to
/// send it.
fn send(mut session: SyncSession, offer: PreparedOffer, starter: &mut StarterLink) -> Next {
    let identity = offer.identity().clone();
    if let Err(refusal) = session.offer((&identity).into()) {
        return Next::Ended(End::refused(session, refusal));
    }
    let transfer = Transfer {
        request: ImportRequest::new(&identity),
        bundle: offer.into_file(),
        reference: identity.delivery_ref().to_owned(),
        ends_at: None,
    };
    transfer.start(session, starter)
}

/// Why a delivery ends with the run, for a yard that never had its go-ahead.
pub fn stopped(reason: EndReason) -> Refusal {
    let (code, why) = match reason {
        EndReason::DiskReserveLow => (
            "disk-reserve-low",
            "The disk had too little free space left, so the yard was stopped",
        ),
        _ => ("yard-stopped", "The yard has stopped"),
    };
    // With the kind `yard-stopped`, the owner's side would not know what had reached the yard.
    let message = format!("{why} before the delivery took effect. Nothing was delivered.");
    let room = match reason {
        EndReason::DiskReserveLow => "Free space on this disk. ",
        _ => "",
    };
    Refusal::with_code(RefusalKind::SyncFailed, code, message).with_hint(format!(
        "{room}{} That start brings your commits into its copy, or says what is in the way.",
        start_again()
    ))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::frames::{Frame, FrameLink};
    use crate::printed::Place;
    use crate::starter::{ImportProgress, ImportRequest};
    use crate::terminal::{SYNC_PREPARE_TIME, SyncOffer};
    use crate::types::RunId;
    use std::io::{Seek, Write};
    use std::os::unix::net::UnixStream;

    const TIP: &str = "1111111111111111111111111111111111111111";

    fn request(bytes: u64) -> ImportRequest {
        ImportRequest {
            copy_dir: "/work/shop".into(),
            scratch_root: "/tmp".into(),
            branch: "main".into(),
            tip: TIP.into(),
            bundle_bytes: bytes,
            shallow_boundary: Vec::new(),
        }
    }

    fn offer(bytes: u64) -> SyncOffer {
        SyncOffer {
            project_id: "project".into(),
            worktree_id: "tree".into(),
            branch: "main".into(),
            previous_commit: TIP.into(),
            tip_commit: TIP.into(),
            bundle_bytes: bytes,
            rewrite: None,
            secrets: Vec::new(),
        }
    }

    /// The two ends of one delivery that the yard has already checked, without a yard.
    pub(in crate::supervisor) fn ready() -> (Delivery, UnixStream, StarterLink, FrameLink, u32) {
        let (ours, owner) = UnixStream::pair().unwrap();
        let run = RunId::new("run-1").unwrap();
        let mut session =
            SyncSession::accept(ours, &run, "main", Place::default(), SYNC_PREPARE_TIME).unwrap();
        session.offer(offer(4)).unwrap();

        let (link, peer) = UnixStream::pair().unwrap();
        let mut starter = StarterLink::new(link).unwrap();
        let mut yard = FrameLink::new(peer).unwrap();
        let mut bundle = tempfile::tempfile().unwrap();
        bundle.write_all(&[7u8; 4]).unwrap();
        bundle.rewind().unwrap();
        let channel = starter
            .start_import(&request(4), bundle.try_clone().unwrap())
            .unwrap();
        yard.read_available().unwrap();
        assert!(matches!(
            yard.next_frame().unwrap(),
            Some(Frame::OpenImport { channel: of, .. }) if of == channel
        ));
        yard.enqueue(Frame::Opened { channel }).unwrap();
        yard.flush().unwrap();
        starter.poll_incoming().unwrap();
        yard.read_available().unwrap();
        let mut sent = 0;
        while let Some(frame) = yard.next_frame().unwrap() {
            let Frame::Data { data, .. } = frame else {
                panic!("{frame:?}");
            };
            sent += data.len();
            yard.enqueue(Frame::Window {
                channel,
                credit: data.len() as u32,
            })
            .unwrap();
        }
        assert_eq!(sent, 4);
        yard.enqueue(Frame::Data {
            channel,
            data: vec![b'R'],
        })
        .unwrap();
        yard.flush().unwrap();
        starter.poll_incoming().unwrap();
        assert_eq!(
            starter.import_progress(),
            Some(ImportProgress::Ready { channel })
        );

        let delivery = Delivery::Sending {
            session,
            transfer: Transfer {
                request: request(4),
                bundle,
                reference: "refs/sandyard/yours/main".into(),
                ends_at: None,
            },
            channel,
            confirmed: false,
        };
        (delivery, owner, starter, yard, channel)
    }

    fn refusal_of(end: End) -> Refusal {
        match end.answer {
            Some((_, Answer::Refused(refusal))) => refusal,
            Some((_, Answer::Outcome(outcome))) => outcome.refusal("main").unwrap(),
            None => panic!("no answer"),
        }
    }

    /// The starter can close the delivery before the go-ahead, while the wall is still running.
    /// The owner must then hear the lost delivery, not the starter's internal go-ahead refusal.
    #[test]
    fn a_lost_import_before_the_go_ahead_is_not_an_internal_error() {
        let (delivery, _owner, mut starter, mut yard, channel) = ready();
        yard.enqueue(Frame::Close { channel }).unwrap();
        yard.flush().unwrap();
        starter.poll_incoming().unwrap();
        assert_eq!(starter.finished_import(), Some(ImportOutcome::Lost));
        let next = delivery.go_ahead(&mut starter, Ok(()));
        let Next::Ended(end) = next else {
            panic!("the go-ahead went on after the import was lost");
        };
        let refusal = refusal_of(end);
        assert_ne!(refusal.code, "internal-error", "{refusal:?}");
        assert!(
            !refusal
                .message
                .contains("No delivery of commits waits for a go-ahead."),
            "{refusal:?}"
        );
        assert_eq!(
            refusal.message,
            "The yard or its import ended before the delivery took effect."
        );
        assert!(!refusal.message.contains("Nothing was delivered."));
    }

    #[test]
    fn a_yard_refusal_before_the_go_ahead_still_wins() {
        let (delivery, _owner, mut starter, mut yard, channel) = ready();
        yard.enqueue(Frame::Data {
            channel,
            data: b"b".to_vec(),
        })
        .unwrap();
        yard.flush().unwrap();
        starter.poll_incoming().unwrap();
        let next = delivery.go_ahead(&mut starter, Ok(()));
        let Next::Ended(end) = next else {
            panic!("the go-ahead went on after the yard refused");
        };
        let refusal = refusal_of(end);
        assert_eq!(refusal.kind, RefusalKind::SyncBusy);
    }

    /// An `exec` of its own is on the same link. Its answers come once, and whoever drives the
    /// delivery must get them, however the delivery goes on.
    #[test]
    fn the_answers_of_an_exec_outlive_every_step_of_a_delivery() {
        use crate::starter::StarterEvent;
        for step in ["goes on", "no room", "owner gone", "yard refuses", "stop"] {
            let (delivery, owner, mut starter, mut yard, import) = ready();
            let null = || std::fs::File::open("/dev/null").unwrap().into();
            let mut exec = || {
                let files = (null(), null(), null());
                starter.open_exec(&["true".into()], files).unwrap()
            };
            let (ran, failed) = (exec(), exec());
            let (code, errno) = (5, libc::EMFILE);
            for frame in [
                Frame::Opened { channel: ran },
                Frame::OpenFailed {
                    channel: failed,
                    errno,
                },
                Frame::Exit { channel: ran, code },
            ] {
                yard.enqueue(frame).unwrap();
            }
            if step == "yard refuses" {
                let data = b"b".to_vec();
                let channel = import;
                yard.enqueue(Frame::Data { channel, data }).unwrap();
            }
            yard.flush().unwrap();
            let next = match step {
                "no room" => {
                    delivery.go_ahead(&mut starter, Err(stopped(EndReason::CommandExited)))
                }
                "owner gone" => {
                    // Not a drop: a child of another test can still hold the socket for a moment.
                    owner.shutdown(std::net::Shutdown::Both).unwrap();
                    delivery.tend(&mut starter)
                }
                "stop" => Next::Ended(
                    delivery.give_up(&mut starter, || stopped(EndReason::CommandExited)),
                ),
                _ => delivery.go_ahead(&mut starter, Ok(())),
            };
            assert_eq!(matches!(next, Next::Wait(_)), step == "goes on", "{step}");
            // The control: the delivery has read them, so nobody else can.
            assert_eq!(starter.poll_incoming().unwrap(), [], "{step}");
            let events = [
                StarterEvent::Opened { channel: ran },
                StarterEvent::OpenFailed {
                    channel: failed,
                    errno,
                },
                StarterEvent::ExecExited { channel: ran, code },
            ];
            assert_eq!(starter.take_unheard(), events, "{step}");
            assert_eq!(starter.take_unheard(), [], "{step}: each only once");
        }
    }

    /// The owner's program has ended, and `go_ahead` hears it only from the refused confirmation. It
    /// reads the link once before that and once after it, and [`Delivery::give_up`] reads a third
    /// time. With a buffer for one frame, each of them takes one answer of an `exec`, and none may
    /// drop it.
    #[test]
    fn each_look_of_a_refused_go_ahead_keeps_the_answers_of_an_exec() {
        use crate::starter::StarterEvent;
        let (delivery, owner, mut starter, mut yard, _) = ready();
        let null = || std::fs::File::open("/dev/null").unwrap().into();
        let execs: Vec<u32> = (0..4)
            .map(|_| {
                let files = (null(), null(), null());
                starter.open_exec(&["true".into()], files).unwrap()
            })
            .collect();
        for &channel in &execs {
            yard.enqueue(Frame::Opened { channel }).unwrap();
        }
        yard.flush().unwrap();
        starter.set_read_cap(crate::frames::HEADER_BYTES);
        // Not a drop: a child of another test can still hold the socket for a moment.
        owner.shutdown(std::net::Shutdown::Both).unwrap();
        assert!(matches!(
            delivery.go_ahead(&mut starter, Ok(())),
            Next::Ended(_)
        ));
        let opened = |channels: &[u32]| -> Vec<_> {
            let events = channels.iter();
            events
                .map(|&channel| StarterEvent::Opened { channel })
                .collect()
        };
        assert_eq!(starter.take_unheard(), opened(&execs[..3]));
        // The control: each look has taken only one.
        assert_eq!(starter.poll_incoming().unwrap(), opened(&execs[3..]));
    }

    /// When the yard has already stopped, its reason still wins over a lost import.
    #[test]
    fn a_stop_after_a_lost_import_still_says_that_the_yard_stopped() {
        let (delivery, _owner, mut starter, mut yard, channel) = ready();
        yard.enqueue(Frame::Close { channel }).unwrap();
        yard.flush().unwrap();
        starter.poll_incoming().unwrap();
        let end = delivery.give_up(&mut starter, || stopped(EndReason::CommandExited));
        let refusal = refusal_of(end);
        assert_eq!(refusal.code, "yard-stopped");
        assert!(refusal.message.contains("Nothing was delivered."));
    }
}
