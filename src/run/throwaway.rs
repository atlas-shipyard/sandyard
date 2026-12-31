//! `sandyard run --rm`: a new yard for one run, which goes again when nothing in it is left to keep.
//!
//! **Only the launcher that has seen the whole run asks for the removal**, and only after the service
//! of the run has ended. It asks once. Everything else keeps the yard: an end that is not the own end
//! of the command, a launcher that is gone, and each state that gives no clear answer.
//! [`crate::delete::retention`] then decides, in a service of its own.
//!
//! **Two small files for each run**, beside the logs. The launcher writes `RUN.json` before anything
//! runs, and holds its lock as long as it lives. With it, the next command of the owner can tell of a
//! yard whose launcher is gone. It can only tell, because these files alone never lead to a removal.
//! The supervisor writes `RUN.left` as its last work in the yard: how the command has ended, and the
//! state of the lock file, so that a later run in the same yard is noticed.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{failed, warn};
use crate::delete::retention::{AfterRun, KeepReason, Retention};
use crate::delete::{Stamp, file_name};
use crate::folders::{child, ensure_private_dir, inode, optional_anchor, pinned, private, refuse};
use crate::log::{note_retained, read_run_log};
use crate::offline;
use crate::printed::{self, Place, here_for};
use crate::service::service_result;
use crate::types::{
    AgentStatus, EndReason, LogEvent, NonoAuditStatus, RunEnd, RunId, RunOutcome, SandyardPaths,
    SandyardResult, SupervisorStartSpec, YardId, escape_control_chars,
};
use crate::yards::{YardLock, names, regular, resolved};

/// What the launcher knows before the run.
#[derive(Serialize, Deserialize)]
struct Note {
    run: RunId,
    yard: YardId,
    /// The lock file, because a later yard can have the same name.
    lock: (u64, u64),
    project: PathBuf,
    place: Place,
}

/// What the supervisor knows after it.
#[derive(Debug, Serialize, Deserialize)]
struct Left {
    /// Only if the command has ended by itself.
    exit_code: Option<i32>,
    lock: Stamp,
}

fn folder(paths: &SandyardPaths) -> SandyardResult<PathBuf> {
    let parent = paths.logs_dir.parent();
    Ok(parent
        .ok_or_else(|| refuse("missing state folder"))?
        .join("throwaway"))
}

fn write(path: &Path, value: &impl Serialize) -> SandyardResult<File> {
    let failed = || failed("write the note about the yard of this run");
    let new = path.with_extension("new");
    let mut options = File::options();
    options.write(true).create_new(true).mode(0o600);
    let mut file = options.open(&new).map_err(failed())?;
    // Before it has its name, so that nobody can take this note for one without a launcher.
    file.try_lock().map_err(|e| failed()(e.into()))?;
    serde_json::to_writer(&mut file, value).map_err(|e| failed()(e.into()))?;
    file.sync_all().map_err(failed())?;
    fs::rename(new, path).map_err(failed())?;
    Ok(file)
}

fn read<T: serde::de::DeserializeOwned>(dir: &File, name: &str) -> SandyardResult<(File, T)> {
    let failed = || failed("read the note about the yard of a run");
    let entry = child(dir, Path::new(name)).map_err(failed())?;
    regular(&entry)?;
    let file = File::open(pinned(&entry)).map_err(failed())?;
    let value = serde_json::from_reader(io::BufReader::new(&file));
    Ok((file, value.map_err(|e| failed()(e.into()))?))
}

/// The last work of the supervisor in the yard, while it still holds the lock. Without this note the
/// yard stays.
pub(crate) fn note_left(
    paths: &SandyardPaths,
    run: &RunId,
    status: Option<AgentStatus>,
    lock: &YardLock,
) -> SandyardResult<()> {
    let exit_code = match status {
        Some(AgentStatus::Exited(code)) => Some(code),
        Some(AgentStatus::Signaled(_) | AgentStatus::Unknown) | None => None,
    };
    let lock = Stamp::of(lock)?;
    let path = folder(paths)?.join(format!("{run}.left"));
    write(&path, &Left { exit_code, lock }).map(drop)
}

/// What the launcher knows about the service after its wait.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Service {
    /// It goes on, or nobody knows.
    GoesOn,
    /// Nobody can say whether it has ended, see [`super::nobody_knows_the_end`].
    NotKnown,
    Ended,
    /// It has ended, and the cleanup after it has failed.
    NotCleaned,
}

/// Where the yard of a note is now.
#[derive(Debug, PartialEq)]
enum There {
    Yard,
    /// It still has the name of a first copy that nobody has finished.
    First,
    Gone,
}

pub(super) struct Throwaway {
    /// Keeps the lock of the note.
    _file: File,
    folder: PathBuf,
    note: Note,
}

impl Throwaway {
    /// Before anything runs, and while this launcher has the lock of the yard.
    pub(super) fn begin(start: &SupervisorStartSpec, lock: &YardLock) -> SandyardResult<Self> {
        let folder = folder(&start.paths)?;
        ensure_private_dir(&folder)?;
        let note = Note {
            run: start.run_id.clone(),
            yard: start.layout.yard_id.clone(),
            lock: Stamp::of(lock)?.file,
            project: start.project.worktree_root.clone(),
            place: printed::place(),
        };
        let file = write(&folder.join(format!("{}.json", note.run)), &note)?;
        Ok(Self {
            _file: file,
            folder,
            note,
        })
    }

    /// The first words about it, before the start.
    pub(super) fn warn(&self) {
        warn(&format!(
            "This run gets a new yard only for itself, {}. When the command ends by itself and \
             leaves no work in its copy, Sandyard deletes the yard. Its home goes with it, and so \
             does every sign-in that you make in it. The log stays.",
            self.note.yard
        ));
    }

    /// This launcher ends now, and the run goes on. The next command tells what has become of it.
    pub(super) fn goes_on(&self) {
        tell(&format!(
            "The yard {} stays after the run, because nobody waits here for its end. When the run \
             has ended, {NEXT} names it once more.\n",
            self.note.yard
        ));
    }

    /// After everything that the owner reads about the end. Nothing here changes how the run ended.
    pub(super) fn finish(
        self,
        start: &SupervisorStartSpec,
        outcome: &SandyardResult<RunOutcome>,
        service: Service,
        is_cut: bool,
    ) {
        if service == Service::GoesOn {
            return self.goes_on();
        }
        let paths = &start.paths;
        match self.note.find(paths) {
            There::Yard => (),
            There::First => {
                tell(&format!(
                    "The yard {} has only its first name so far. If the command may have run in it, \
                     {NEXT} gives it its own name and says why it stays. Otherwise that command \
                     deletes it.\n",
                    self.note.yard
                ));
                return;
            }
            // The command never ran, so the new yard is gone as after every such start.
            There::Gone => return self.note.forget(&self.folder),
        }
        let left = optional_anchor(&self.folder).and_then(|dir| {
            let dir = dir.ok_or_else(|| refuse("missing folder"))?;
            read::<Left>(&dir, &format!("{}.left", self.note.run))
        });
        let left = left.map(|(_, left)| left).ok();
        let doubt = match outcome {
            Ok(RunOutcome::Finished(end)) => doubt(end, left.as_ref(), service, is_cut),
            _ => Some("the start has failed, and the command may have run".into()),
        };
        let why = match (doubt, left) {
            (Some(doubt), _) => doubt,
            (None, None) => NOT_CLEAR.into(),
            (None, Some(left)) => {
                let after = AfterRun {
                    // The run has made this one copy in its new yard.
                    copies: vec![file_name(&start.layout.copy_dir)],
                    left: left.lock,
                };
                match self.ask(start, after) {
                    Some(why) => why,
                    None => return,
                }
            }
        };
        self.note.stays(paths, &self.folder, &why);
    }

    /// Returns why the yard stays, or nothing if everything is said. The report before it already
    /// holds Ctrl-C back, until this program ends.
    fn ask(&self, start: &SupervisorStartSpec, after: AfterRun) -> Option<String> {
        let Note { run, yard, .. } = &self.note;
        let (send, answer) = std::sync::mpsc::channel();
        let (paths, project) = (start.paths.clone(), start.project.worktree_root.clone());
        let (asked, place) = (yard.clone(), printed::place());
        std::thread::spawn(move || {
            printed::set(place);
            send.send(offline::remove_after_run(&paths, &asked, &project, after))
        });
        let not_finished = || {
            tell(&format!(
                "The yard {yard} may already be deleted. If a part of it is still there, {NEXT} \
                 finishes it.\n"
            ));
        };
        let (answer, interrupted) = offline::wait_or_stop(&answer);
        let Some(answer) = answer else {
            not_finished();
            return None;
        };
        let deleted = format!(
            "Deleted the yard {yard} with its home. The log stays. To see it: sandyard log --run \
             {run}\n"
        );
        match answer {
            Ok(Retention::Removed) => tell(&deleted),
            Ok(Retention::NotAllRemoved(e)) => {
                let hint = e.hint.map(|hint| format!("\n{hint}")).unwrap_or_default();
                warn(&format!("{}{hint}", e.message));
                true
            }
            Ok(Retention::Kept(reasons)) => return Some(all(&reasons)),
            Err(_) if self.note.find(&start.paths) == There::Gone => tell(&deleted),
            // The service has ended in the middle of the deletion.
            Err(_) if self.note.find(&start.paths) == There::First => {
                not_finished();
                return None;
            }
            Err(_) if interrupted => return Some(INTERRUPTED.into()),
            Err(e) => {
                let text = escape_control_chars(&e.message.replace('\n', " "), false);
                return Some(format!(
                    "Sandyard could not find out whether it holds work: {text}"
                ));
            }
        };
        // Otherwise it stays until the next command has finished the deletion.
        if self.note.find(&start.paths) == There::Gone {
            self.note.forget(&self.folder);
        }
        None
    }
}

const NOT_CLEAR: &str = "it is not clear how the command ended";
const NOT_NOTED: &str = "Sandyard could not write the note about the end of the command";
const INTERRUPTED: &str =
    "you ended the last look at it with Ctrl-C, so nobody knows whether it holds work";
/// The commands that call [`tell_of_lost_runs`].
const NEXT: &str = "the next `sandyard run`, `diff`, `land`, `admit`, `delete`, `checkpoint` or \
                    `undo`";

/// Why nobody may even ask whether this yard can go. The starter in the yard has sent the status, so
/// it only counts together with what was seen from outside.
fn doubt(end: &RunEnd, left: Option<&Left>, service: Service, is_cut: bool) -> Option<String> {
    let text = match end.reason {
        EndReason::CommandExited => None,
        EndReason::StoppedByOwner => Some("the run was stopped"),
        EndReason::TimeLimitExceeded => Some("the time of the run was over"),
        EndReason::TerminalClosed => Some("the terminal was closed"),
        _ => Some("the run did not come to its own end"),
    };
    if let Some(text) = text {
        return Some(text.into());
    }
    if let Some(signal) = end.signal {
        return Some(format!("the signal {signal} ended the command"));
    }
    let text = if service != Service::Ended {
        "the cleanup after the run has failed"
    } else if end.nono_audit != NonoAuditStatus::Intact {
        "the record of nono is not intact"
    } else if is_cut || end.log_path.is_none() {
        "the connection to the run was lost, or a part of its output"
    } else if end.exit_code.is_some() && left.is_none() {
        NOT_NOTED
    } else if end.exit_code.is_none() || left.and_then(|left| left.exit_code) != end.exit_code {
        NOT_CLEAR
    } else {
        return None;
    };
    Some(text.into())
}

/// Every reason comes first, because the log cuts a long line. Such a yard has one copy, so its place
/// is named once. What is known beyond that comes last.
fn all(reasons: &[KeepReason]) -> String {
    let what: Vec<_> = reasons.iter().map(KeepReason::what).collect();
    let places: BTreeSet<_> = reasons
        .iter()
        .filter_map(|reason| reason.copy.as_ref()?.worktree.as_deref())
        .collect();
    let places: Vec<_> = places.into_iter().collect();
    let details: Vec<_> = reasons
        .iter()
        .filter_map(|reason| Some(reason.detail.as_ref()?.replace('"', "'")))
        .collect();
    let mut text = what.join("; ");
    if !places.is_empty() {
        text += &format!(", in the copy of {}", places.join(" and "));
    }
    if !details.is_empty() {
        text += &format!(": {}", details.join("; "));
    }
    text
}

/// Whether the owner can have read it.
fn tell(text: &str) -> bool {
    io::stderr().write_all(text.as_bytes()).is_ok()
}

impl Note {
    /// A state that cannot be read counts as a yard, and so does a folder without a lock file: a
    /// deletion can end when only that is gone. With another lock file it is another yard.
    fn find(&self, paths: &SandyardPaths) -> There {
        // The way to the data can lead over a link, as for every other reader of the yards.
        let Ok(paths) = resolved(paths) else {
            return There::Yard;
        };
        let yard = paths.yard_dir(&self.yard);
        let first = paths.yards_dir.join(format!(".tmp-{}", self.yard));
        for (place, there) in [(yard, There::Yard), (first, There::First)] {
            let is_it = optional_anchor(&place).and_then(|dir| match dir {
                None => Ok(false),
                Some(dir) => match child(&dir, Path::new(".lock")) {
                    Err(e) => Err(crate::folders::error(e)),
                    Ok(lock) => Ok(inode(&lock)? == self.lock),
                },
            });
            if is_it.unwrap_or(true) {
                return there;
            }
        }
        There::Gone
    }

    /// In the log and for the owner. Only what the owner has heard needs no second time.
    fn stays(&self, paths: &SandyardPaths, folder: &Path, why: &str) {
        let Self { run, yard, .. } = self;
        if let Err(e) = note_retained(paths, run, why) {
            warn(&format!(
                "The log of the run {run} does not say why its yard stays: {}",
                e.message
            ));
        }
        let heard = tell(&format!(
            "The yard {yard} stays, because of this: {why}.\n\
             To see the work in it: {}\n\
             To see the log: sandyard log --run {run}\n\
             {}\n",
            here_for("sandyard diff", yard),
            crate::printed::CHOOSE_AGAIN
        ));
        if heard {
            self.forget(folder);
        }
    }

    /// Through a handle, because with a wrong `XDG_STATE_HOME` an agent can put a link to another
    /// folder in the place of this one at any time.
    fn forget(&self, folder: &Path) {
        let dir = match optional_anchor(folder) {
            Ok(Some(dir)) => dir,
            Ok(None) => return,
            Err(e) => return warn(&format!("Could not delete the notes: {}", e.message)),
        };
        for kind in ["left", "json"] {
            let name = format!("{}.{kind}", self.run);
            match fs::remove_file(pinned(&dir).join(&name)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => {
                    warn(&format!("Could not delete {:?}: {e}", folder.join(name)));
                }
                _ => (),
            }
        }
    }
}

/// Names each yard that has stayed while nobody was there to hear it. Nothing is removed here. A
/// problem never stops the command that calls this.
pub(super) fn tell_of_lost_runs(paths: &SandyardPaths) {
    let work = || -> SandyardResult<()> {
        let folder = folder(paths)?;
        let Some(dir) = optional_anchor(&folder)? else {
            return Ok(());
        };
        private(&dir)?;
        for name in names(&dir)? {
            if name.ends_with(".json")
                && let Err(e) = tell_of(paths, &folder, &dir, &name)
            {
                warn(&format!("{:?}: {e}.", folder.join(&name)));
            }
        }
        Ok(())
    };
    if let Err(e) = work() {
        warn(&e.message);
    }
}

fn tell_of(
    paths: &SandyardPaths,
    folder: &Path,
    dir: &File,
    name: &str,
) -> Result<(), &'static str> {
    let (file, note): (_, Note) = read(dir, name).map_err(|_| {
        "This note about the yard of a run cannot be read. To see your yards, run `sandyard ls`. \
         Then delete this file"
    })?;
    // Its launcher is still there, and it tells the owner itself.
    if file.try_lock().is_err() || name != format!("{}.json", note.run) {
        return Ok(());
    }
    // It goes on, it waits for its start, or nobody knows.
    if service_result(&note.run).is_err() {
        return Ok(());
    }
    match note.find(paths) {
        There::Yard => (),
        There::First => return Ok(()),
        There::Gone => {
            note.forget(folder);
            return Ok(());
        }
    }
    // Somebody may have asked, and then the log has the answer.
    let log = read_run_log(&paths.run_log_path(&note.run)).ok();
    let why = match log.and_then(|mut log| log.events.pop()) {
        Some(LogEvent::Retained { detail, .. }) => detail,
        _ => "after the end of its run, nobody has found out whether it may go".into(),
    };
    printed::in_place(note.place.clone(), || {
        printed::set_project(Some(&note.project));
        note.stays(paths, folder, &why);
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_own_end_of_the_command_with_a_whole_record_leads_to_the_question() {
        let end = |reason| RunEnd {
            reason,
            memory_cause: None,
            memory_held: None,
            memory_unwritten: None,
            exit_code: Some(7),
            signal: None,
            nono_audit: NonoAuditStatus::Intact,
            log_path: Some("log".into()),
            blocked_hints: vec![],
        };
        let left = |exit_code| {
            let lock = serde_json::from_str(r#"{"file":[1,2],"changed":[3,4]}"#).unwrap();
            Some(Left { exit_code, lock })
        };
        let clean = end(EndReason::CommandExited);
        let is_asked = |end: &RunEnd, left: Option<Left>, is_cut| {
            let why = doubt(end, left.as_ref(), Service::Ended, is_cut);
            assert!(why.as_ref().is_none_or(|why| !why.is_empty()));
            why.is_none()
        };
        assert!(is_asked(&clean, left(Some(7)), false), "the control");

        use EndReason::*;
        for reason in [
            StoppedByOwner,
            TimeLimitExceeded,
            MemoryLimitExceeded,
            DiskReserveLow,
            DiskReserveUnknown,
            LogLimitExceeded,
            FilterDied,
            WallDied,
            NonoDied,
            TerminalClosed,
            SupervisorError,
            CommandNotStarted,
            NonoRecordBroken,
            StartRefused,
        ] {
            assert!(!is_asked(&end(reason), left(Some(7)), false), "{reason:?}");
        }
        let detail = String::new;
        for nono_audit in [
            NonoAuditStatus::Tampered { detail: detail() },
            NonoAuditStatus::Truncated { detail: detail() },
            NonoAuditStatus::Unavailable { detail: detail() },
        ] {
            let end = RunEnd {
                nono_audit,
                ..clean.clone()
            };
            assert!(!is_asked(&end, left(Some(7)), false), "{end:?}");
        }
        for end in [
            RunEnd {
                signal: Some(9),
                ..clean.clone()
            },
            RunEnd {
                exit_code: None,
                ..clean.clone()
            },
            RunEnd {
                log_path: None,
                ..clean.clone()
            },
        ] {
            let same = left(end.exit_code);
            assert!(!is_asked(&end, same, false), "{end:?}");
        }
        assert!(!is_asked(&clean, left(Some(7)), true), "a lost launcher");
        for service in [Service::GoesOn, Service::NotKnown, Service::NotCleaned] {
            assert!(doubt(&clean, left(Some(7)).as_ref(), service, false).is_some());
        }
        // The supervisor has not said how the command ended, or it has said something else.
        assert!(!is_asked(&clean, left(None), false));
        assert!(!is_asked(&clean, left(Some(0)), false));
        assert!(!is_asked(&clean, None, false));
        let why = doubt(&clean, None, Service::Ended, false);
        assert_eq!(why.as_deref(), Some(NOT_NOTED));
    }

    #[test]
    fn a_note_is_forgotten_only_in_its_own_folder() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let note = Note {
            run: RunId::new("package").unwrap(),
            yard: YardId::new("yard-1").unwrap(),
            lock: (0, 0),
            project: base.clone(),
            place: Place::default(),
        };
        let own = base.join("throwaway");
        let other = base.join("other");
        for folder in [&own, &other] {
            fs::create_dir(folder).unwrap();
            fs::write(folder.join("package.json"), "").unwrap();
            fs::write(folder.join("package.left"), "").unwrap();
        }
        note.forget(&own);
        assert_eq!(fs::read_dir(&own).unwrap().count(), 0);
        // What an agent does between the first look at the folder and this.
        fs::remove_dir(&own).unwrap();
        std::os::unix::fs::symlink(&other, &own).unwrap();
        note.forget(&own);
        assert_eq!(fs::read_dir(&other).unwrap().count(), 2);
    }

    #[test]
    fn a_long_place_hides_no_reason() {
        use crate::delete::retention::{KeepKind::*, KeptCopy};
        let place = format!("/home/owner/{}", "long/".repeat(40));
        let kinds = [
            Unlanded,
            Staged,
            Unstaged,
            Untracked,
            Ignored,
            NotAsCommitted,
            NestedRepository,
        ];
        let reasons = kinds.map(|kind| KeepReason {
            kind,
            copy: Some(KeptCopy {
                folder: "copy-1".into(),
                worktree: Some(place.clone()),
            }),
            count: 1,
            detail: Some("\"new\"".into()),
        });
        let text = all(&reasons);
        assert_eq!(text.matches(&place).count(), 1, "{text}");
        assert!(!text.contains('"'), "{text}");
        let cut = crate::escape::escape_untrusted(text.as_bytes(), 300);
        for reason in &reasons {
            assert!(cut.contains(&reason.what()), "{cut}");
        }
        assert_eq!(
            all(&reasons[..1]),
            format!("1 commit to check, in the copy of {place}: 'new'")
        );
    }

    #[test]
    fn a_yard_is_gone_only_when_nothing_of_it_is_there() {
        let folder = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(&folder.path().canonicalize().unwrap());
        let [yard, first] = ["yard-1", ".tmp-yard-1"].map(|name| paths.yards_dir.join(name));
        ensure_private_dir(&yard).unwrap();
        ensure_private_dir(&yard.join("home")).unwrap();
        let lock = yard.join(".lock");
        crate::yards::tests::private_file(&lock);
        let note = Note {
            run: RunId::new("run-1").unwrap(),
            yard: YardId::new("yard-1").unwrap(),
            lock: inode(&File::open(&lock).unwrap()).unwrap(),
            project: "/".into(),
            place: printed::place(),
        };
        assert_eq!(note.find(&paths), There::Yard);
        fs::rename(&yard, &first).unwrap();
        assert_eq!(note.find(&paths), There::First);
        // The deletion has come to the lock file, and not to the home.
        fs::remove_file(first.join(".lock")).unwrap();
        assert_eq!(note.find(&paths), There::First);
        // The next yard with this name.
        crate::yards::tests::private_file(&first.join(".lock"));
        fs::rename(&first, &yard).unwrap();
        let other = Note {
            lock: (0, 0),
            ..note
        };
        assert_eq!(other.find(&paths), There::Gone);
        fs::remove_dir_all(&yard).unwrap();
        assert_eq!(other.find(&paths), There::Gone);
    }

    #[test]
    fn only_a_known_exit_is_noted_as_one() {
        let folder = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(&folder.path().canonicalize().unwrap());
        let place = super::folder(&paths).unwrap();
        ensure_private_dir(&place).unwrap();
        let yard = paths.yards_dir.join("yard-1");
        ensure_private_dir(&yard).unwrap();
        crate::yards::tests::private_file(&yard.join(".lock"));
        let lock = crate::yards::try_lock_yard(&yard).unwrap();
        for (n, (status, expected)) in [
            (Some(AgentStatus::Exited(137)), Some(137)),
            (Some(AgentStatus::Signaled(9)), None),
            (Some(AgentStatus::Unknown), None),
            (None, None),
        ]
        .into_iter()
        .enumerate()
        {
            let run = RunId::new(format!("run-{n}")).unwrap();
            note_left(&paths, &run, status, &lock).unwrap();
            let dir = crate::folders::anchor(&place).unwrap();
            let (_, left) = read::<Left>(&dir, &format!("{run}.left")).unwrap();
            assert_eq!(left.exit_code, expected, "{status:?}");
            assert!(left.lock == Stamp::of(&lock).unwrap());
        }
    }
}
