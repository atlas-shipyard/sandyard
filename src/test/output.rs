//! Shows the output of a test to whoever reads it, without letting the reader decide how long the yard is
//! taken.
//!
//! A pager that shows its first page reads nothing more. The launcher must still hear the end of the test,
//! write it down and let the yard go. So one thread writes and may wait for ever, while the launcher only
//! puts pieces in a row for it.
//!
//! The row is short on purpose: a command that writes more than somebody reads has to wait, as with every
//! pipe, until it goes on or its time is over. Once the wall has ended, nobody can write any more. Then the
//! launcher takes the little that is left, whatever the reader does.

use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::time::Duration;

use super::BarWriter;
use crate::task::TaskOutput;
use crate::terminal::{wait, watch, yard_has_stopped};
use crate::types::RunId;

/// So many bytes may wait for the reader while the command runs.
const MAX_WAITING: usize = 4 << 20;
/// What each piece costs beside its bytes, so that single letters cannot fill the memory.
const PIECE: usize = 64;
/// How often a launcher whose row is full looks whether the test has ended.
const LOOK: Duration = Duration::from_millis(50);

pub(super) enum Piece {
    /// Raw bytes of the command.
    Output { is_error: bool, bytes: Vec<u8> },
    /// Whole lines of Sandyard for the error output.
    Say(String),
}

impl Piece {
    fn size(&self) -> usize {
        PIECE
            + match self {
                Self::Output { bytes, .. } => bytes.len(),
                Self::Say(text) => text.len(),
            }
    }
}

/// Where the output of the command goes: to a person, or into the file beside the log.
pub(super) enum Place {
    Person(BarWriter),
    File(Box<TaskOutput>, RunId),
}

/// The beginning of the row, for the launcher.
pub(super) struct Row<'a> {
    pub pieces: Sender<Piece>,
    pub waiting: &'a AtomicUsize,
    /// The socket of the run. Its entry goes when the wall has ended.
    pub door: &'a Path,
}

impl Row<'_> {
    /// Never waits.
    pub fn put(&self, piece: Piece) {
        self.waiting.fetch_add(piece.size(), Ordering::Relaxed);
        let _ = self.pieces.send(piece);
    }

    /// Waits until the reader has taken enough, or until the test has ended. No answer of the reader is
    /// needed for the second one.
    pub fn make_room(&self, supervisor: &UnixStream) {
        while self.waiting.load(Ordering::Relaxed) > MAX_WAITING && !yard_has_stopped(self.door) {
            // Without any wish this hears only that the other end is gone, for example after a kill.
            let mut files = [watch(Some(supervisor), 0)];
            if wait(&mut files, Some(LOOK), None).is_err() || files[0].revents != 0 {
                return;
            }
        }
    }
}

/// Shows every piece, and returns when the launcher has dropped its [`Row`] and all is written.
pub(super) fn show(
    mut place: Place,
    pieces: &Receiver<Piece>,
    waiting: &AtomicUsize,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Place {
    let mut queued: Option<Piece> = None;
    loop {
        // A slow reader makes half a line old, but its rest may wait here already.
        let next = match queued.take() {
            Some(piece) => Ok(piece),
            None => pieces.try_recv().or_else(|e| {
                let limit = match (e, &mut place) {
                    (TryRecvError::Disconnected, _) => return Err(RecvTimeoutError::Disconnected),
                    (TryRecvError::Empty, Place::Person(bars)) => bars.before_wait(stdout, stderr),
                    (TryRecvError::Empty, Place::File(..)) => None,
                };
                match limit {
                    Some(limit) => pieces.recv_timeout(limit),
                    None => pieces.recv().map_err(|_| RecvTimeoutError::Disconnected),
                }
            }),
        };
        let piece = match next {
            Ok(piece) => piece,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        match (&piece, &mut place) {
            (Piece::Output { is_error, bytes }, Place::Person(bars)) => {
                if queued.is_none() {
                    queued = pieces.try_recv().ok();
                }
                let more_same_stream = matches!(
                    &queued,
                    Some(Piece::Output { is_error: next_err, .. }) if next_err == is_error
                );
                bars.write_chunk_maybe_flush(*is_error, bytes, stdout, stderr, !more_same_stream);
            }
            (Piece::Output { is_error, bytes }, Place::File(file, run)) => {
                file.write_chunk(run, *is_error, bytes, stderr);
            }
            (Piece::Say(text), Place::Person(bars)) => {
                bars.finish(stdout, stderr);
                let _ = stderr.write_all(text.as_bytes());
                let _ = stderr.flush();
            }
            // A program gets only the fixed words.
            (Piece::Say(_), Place::File(..)) => {}
        }
        waiting.fetch_sub(piece.size(), Ordering::Relaxed);
    }
    match &mut place {
        Place::Person(bars) => bars.finish(stdout, stderr),
        Place::File(file, _) => file.finish(stderr),
    }
    place
}

#[cfg(test)]
mod tests {
    use super::super::MAX_BAR_LINE_AGE;
    use super::*;
    use std::sync::{Arc, Mutex, mpsc::channel};
    use std::time::Instant;
    use std::{fs, io, thread};

    const LATER: Duration = Duration::from_millis(300);

    /// A reader that takes nothing before it is told to.
    #[derive(Clone, Default)]
    struct Reader(Arc<Mutex<Vec<u8>>>);

    impl Write for Reader {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_slow_reader_gets_whole_lines_when_the_rest_waits_already() {
        for chunks in [
            &["one\ntw", "o\n", "three\n"][..],
            &["one\nt", "w", "o\n", "three\n"][..],
        ] {
            let (waiting, reader) = (AtomicUsize::new(0), Reader::default());
            let (pieces, taken) = channel();
            thread::scope(|scope| {
                let nobody_reads = reader.0.lock().unwrap();
                let mut out = reader.clone();
                let (door, waiting) = (Path::new("unused"), &waiting);
                let row = Row {
                    pieces,
                    waiting,
                    door,
                };
                let writer = scope.spawn(move || {
                    let place = Place::Person(BarWriter::new());
                    show(place, &taken, waiting, &mut out, &mut io::sink())
                });
                for bytes in chunks {
                    row.put(Piece::Output {
                        is_error: false,
                        bytes: (*bytes).into(),
                    });
                }
                thread::sleep(MAX_BAR_LINE_AGE + LATER);
                drop(nobody_reads);
                drop(row);
                writer.join().unwrap();
            });
            let all = reader.0.lock().unwrap();
            assert_eq!(
                str::from_utf8(&all).unwrap(),
                "| one\n| two\n| three\n",
                "{chunks:?}"
            );
        }
    }

    #[test]
    fn a_reader_that_takes_nothing_holds_the_launcher_only_until_the_test_has_ended() {
        let dir = tempfile::tempdir().unwrap();
        let door = dir.path().join("run.sock");
        for how in ["the wall has ended", "the supervisor is gone"] {
            fs::write(&door, "").unwrap();
            let (launcher, supervisor) = UnixStream::pair().unwrap();
            let mut supervisor = Some(supervisor);
            let (waiting, reader) = (AtomicUsize::new(0), Reader::default());
            let (pieces, taken) = channel();
            let row = Row {
                pieces,
                waiting: &waiting,
                door: &door,
            };
            let line = [vec![b'x'; 1023], b"\n".to_vec()].concat();
            let one = || Piece::Output {
                is_error: false,
                bytes: line.clone(),
            };
            thread::scope(|scope| {
                let nobody_reads = reader.0.lock().unwrap();
                let mut out = reader.clone();
                let waiting = &waiting;
                let writer = scope.spawn(move || {
                    let place = Place::Person(BarWriter::new());
                    show(place, &taken, waiting, &mut out, &mut io::sink())
                });
                // There is room for all of this, and nothing waits.
                let few = MAX_WAITING / (line.len() + PIECE);
                for _ in 0..few {
                    row.make_room(&launcher);
                    row.put(one());
                }
                assert!(waiting.load(Ordering::Relaxed) <= MAX_WAITING);
                row.put(one());
                row.put(one());
                // Now it is full, so the command has to wait until something happens.
                let begin = Instant::now();
                scope.spawn(|| {
                    thread::sleep(LATER);
                    match how {
                        "the wall has ended" => fs::remove_file(&door).unwrap(),
                        _ => drop(supervisor.take()),
                    }
                });
                row.make_room(&launcher);
                assert!(begin.elapsed() >= LATER, "{how}");
                // From now on it takes everything at once.
                for _ in 0..few {
                    row.make_room(&launcher);
                    row.put(one());
                }
                assert!(waiting.load(Ordering::Relaxed) > MAX_WAITING, "{how}");
                row.put(Piece::Say("not for this stream".into()));
                drop(row);
                assert!(!writer.is_finished());
                drop(nobody_reads);
                writer.join().unwrap();
                assert_eq!(waiting.load(Ordering::Relaxed), 0);
                let all = reader.0.lock().unwrap();
                assert_eq!(all.len(), (2 * few + 2) * (line.len() + 2), "{how}");
            });
        }
    }
}
