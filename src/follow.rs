//! `sandyard log --follow`: follows a run's log as it grows, from a held open file.
//!
//! Never prints half a line: bytes are buffered up to [`MAX_LINE_BYTES`] until a newline arrives,
//! validated with the same rules as [`crate::log`], and emitted in plain text (with untrusted text
//! escaped) or as versioned JSON lines through [`crate::json`]. Connection counters patched in
//! place by [`crate::log::LogWriter`] within the 60-second merge window are not re-emitted.
//!
//! Stops when the run's end record arrives, when the run ends without an end record, when
//! downstream closes the pipe (`BrokenPipe`), or with an error if the log is deleted or replaced.
//! Rewinds cleanly if the log shrinks (for example after a failed write).

use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use crate::folders::{open_checked_dir, open_checked_file, optional_anchor};
use crate::hints::Moment;
use crate::json::write_line;
use crate::log::{RunLog, ServerState, show, show_seeded};
use crate::service::service_result;
use crate::supervisor::running;
use crate::types::{
    CheckedFile, DEFAULT_LOG_MAX_BYTES, EndReason, LogEvent, NonoAuditStatus, Refusal, RefusalKind,
    RunId, SandyardPaths, SandyardResult, Timestamp, YardId, count,
};
use crate::yards::{find_yard_to_look_at, identify_project};
use serde::Serialize;

/// Maximum number of line problems reported individually (matches `src/log.rs`).
const MAX_PROBLEMS: usize = 100;
/// Maximum size of one log line in bytes (matches `src/log.rs::newest_log`'s `1 << 20` limit and
/// bounds per-line memory well above any legal `LogEvent` line).
const MAX_LINE_BYTES: usize = 1 << 20;
/// Poll interval when waiting for new bytes on the held open file.
const POLL_INTERVAL: Duration = Duration::from_millis(50);
/// How often idle waiting checks run liveness and whether the path still points to the same file.
const LIVENESS_CHECK_INTERVAL: Duration = Duration::from_millis(500);
/// Consecutive idle checks without the yard, its recovery record or a reply from systemd.
const UNANSWERED_LIMIT: u8 = 4;
/// Grace window after a run's unit ends while a living launcher finishes writing `End`.
const END_RECORD_GRACE: Duration = Duration::from_millis(1200);
/// How long to wait for an active run's log file to appear right after start.
const ACTIVE_LOG_WAIT: Duration = Duration::from_secs(2);
const ACTIVE_LOG_POLL: Duration = Duration::from_millis(20);
const READ_CHUNK: usize = 8192;

fn internal(reason: impl Into<String>) -> Refusal {
    Refusal::new(RefusalKind::InternalError, reason)
}

fn failed(what: &str) -> impl Fn(io::Error) -> Refusal {
    move |e| internal(format!("Could not {what}: {e}."))
}

fn no_log(reason: &str) -> Refusal {
    Refusal::with_code(RefusalKind::InternalError, "no-log", reason)
}

fn missing_log(run_id: Option<&RunId>) -> Refusal {
    match run_id {
        Some(run_id) => no_log(&format!("There is no log of run {run_id}.")).with_hint(
            "Check the name in the start message. A stopped yard keeps its runs in the folder of the logs; `sandyard ls` shows a run name only while that yard runs.",
        ),
        None => no_log("There is no log of this run.")
            .with_hint("Without `--run`, `sandyard log` shows the last run of the yard."),
    }
}

/// Shows each event as it is written, and ends when the run's end record arrives (or when the run
/// ends without one). With `json`, writes one JSON object per line through [`crate::json`].
pub fn run_follow_command(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
    run_id: Option<&RunId>,
    json: bool,
) -> SandyardResult<()> {
    // A link that leads nowhere is no missing folder, whichever log is asked for.
    optional_anchor(&paths.logs_dir)?;
    let (path, strange, target_yard, target_run) = resolve_log_path(paths, project, yard, run_id)?;
    if path.symlink_metadata().is_err() {
        return Err(missing_log(run_id));
    }
    // As `sandyard log`: a `--project` of another project is refused before anything is shown.
    let of_log = || {
        let log = crate::log::read_run_log(&path).ok()?;
        match log.events.into_iter().next()? {
            LogEvent::Start { yard, run_id, .. } if paths.run_log_path(&run_id) == path => {
                Some((yard, run_id))
            }
            _ => None,
        }
    };
    // Only the first line says whose run it is, also with `--yard`.
    if project.is_some()
        && let Some((yard, run)) = of_log()
    {
        crate::log::name_the_yard(paths, project, &yard, &run)?;
    }
    let checked = open_log(&path)?;
    let file = File::open(checked.fd_path()).map_err(failed("open the log"))?;
    let mut source = RealLogFile {
        file,
        path,
        dev: checked.dev(),
        ino: checked.ino(),
    };
    let mut tracker = RunTracker::new(
        paths.clone(),
        project.map(Path::to_path_buf),
        target_yard,
        target_run,
    );
    tracker.file_run = source
        .path
        .file_name()
        .and_then(|name| name.to_str()?.strip_suffix(".jsonl"))
        .and_then(|run| RunId::new(run).ok());
    let mut stdout = io::stdout().lock();
    follow_source(
        &mut source,
        &mut stdout,
        json,
        strange,
        POLL_INTERVAL,
        LIVENESS_CHECK_INTERVAL,
        END_RECORD_GRACE,
        &mut tracker,
    )
}

fn resolve_log_path(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
    run_id: Option<&RunId>,
) -> SandyardResult<(PathBuf, usize, Option<YardId>, Option<RunId>)> {
    match (run_id, yard) {
        (Some(run_id), _) => Ok((paths.run_log_path(run_id), 0, None, Some(run_id.clone()))),
        (None, Some(yard)) => {
            let (path, strange, active_run) = active_or_newest_log(paths, yard)?;
            Ok((path, strange, Some(yard.clone()), active_run))
        }
        (None, None) => {
            let project = identify_project(project.unwrap_or(Path::new(".")))?;
            let layout = find_yard_to_look_at(paths, &project, None)?;
            let (path, strange, active_run) = active_or_newest_log(paths, &layout.yard_id)?;
            Ok((path, strange, Some(layout.yard_id), active_run))
        }
    }
}

/// The way to the data may lead over a link, and the look into a yard follows none. A way that
/// cannot be trusted stays as it is, and that look refuses it.
fn with_real_data(paths: &SandyardPaths) -> SandyardPaths {
    crate::yards::resolved(paths).unwrap_or_else(|_| paths.clone())
}

fn active_or_newest_log(
    paths: &SandyardPaths,
    yard: &YardId,
) -> SandyardResult<(PathBuf, usize, Option<RunId>)> {
    let yard_dir = with_real_data(paths).yard_dir(yard);
    if yard_dir.exists()
        && let Ok(Some(active_run)) = running(&yard_dir)
    {
        let active_path = paths.run_log_path(&active_run);
        let deadline = Instant::now() + ACTIVE_LOG_WAIT;
        while active_path.symlink_metadata().is_err() && Instant::now() < deadline {
            thread::sleep(ACTIVE_LOG_POLL);
        }
        if active_path.symlink_metadata().is_err() {
            return Err(missing_log(Some(&active_run)));
        }
        return Ok((active_path, 0, Some(active_run)));
    }
    let (path, strange) = newest_log(paths, yard)?;
    Ok((path, strange, None))
}

fn open_log(path: &Path) -> SandyardResult<CheckedFile> {
    let (dir, name) = (path.parent(), path.file_name());
    let (Some(dir), Some(name)) = (dir, name) else {
        return Err(internal("This is no path of a log."));
    };
    open_checked_file(dir, name.as_ref(), true)
}

fn read_start(path: &Path, limit: u64) -> SandyardResult<Vec<u8>> {
    let file = open_log(path)?;
    let mut bytes = Vec::new();
    File::open(file.fd_path())
        .and_then(|file| file.take(limit).read_to_end(&mut bytes))
        .map_err(failed("read the log"))?;
    Ok(bytes)
}

pub(crate) fn newest_log(paths: &SandyardPaths, yard: &YardId) -> SandyardResult<(PathBuf, usize)> {
    let none =
        || no_log("There is no log of this yard yet.").with_hint("Its first run writes one.");
    if !paths.logs_dir.exists() {
        let run = crate::log::recorded_last_run(paths, yard);
        return Err(run.map_or_else(none, |run| missing_log(Some(&run))));
    }
    let (parent, name) = (paths.logs_dir.parent(), paths.logs_dir.file_name());
    let (parent, name) = parent.zip(name).ok_or_else(none)?;
    let dir = open_checked_dir(parent, name.as_ref())?;
    let (mut newest, mut strange) = (None, 0);
    for entry in fs::read_dir(dir.fd_path()).map_err(failed("read the folder of the logs"))? {
        let name = entry.map_err(failed("read the folder of the logs"))?;
        if crate::log::task_output_run_id(&dir, &name.file_name()).is_some() {
            continue;
        }
        let path = paths.logs_dir.join(name.file_name());
        let first = read_start(&path, 1 << 20).unwrap_or_default();
        let end = first.iter().position(|b| *b == b'\n').unwrap_or(0);
        match believed(&first[..end]) {
            Some(_) if crate::log::is_of_a_test(&first[..end]) => (),
            Some(LogEvent::Start {
                time,
                run_id,
                yard: owner,
                ..
            }) if path == paths.run_log_path(&run_id) => {
                if owner == *yard && newest.as_ref().is_none_or(|(t, _)| time > *t) {
                    newest = Some((time, path));
                }
            }
            _ => strange += 1,
        }
    }
    // As for `sandyard log`: the record of the yard knows which run came last.
    if let Some(path) = crate::log::recorded_last_log(paths, yard)? {
        return Ok((path, strange));
    }
    newest.map(|(_, path)| (path, strange)).ok_or_else(none)
}

#[derive(Debug)]
enum FileStatus {
    Same { len: u64 },
    Unknown,
    Deleted,
    Replaced(Refusal),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunStatus {
    Alive,
    Ended,
    Unknown,
    Unverifiable,
}

trait FollowSource: Read {
    fn current_len(&self) -> SandyardResult<Option<u64>> {
        Ok(None)
    }

    fn check_file(&mut self) -> SandyardResult<FileStatus> {
        Ok(FileStatus::Unknown)
    }

    fn seek_to(&mut self, pos: u64) -> SandyardResult<()> {
        let _ = pos;
        Ok(())
    }
}

struct RealLogFile {
    file: File,
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl Read for RealLogFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read(buf)
    }
}

impl FollowSource for RealLogFile {
    fn current_len(&self) -> SandyardResult<Option<u64>> {
        let meta = self.file.metadata().map_err(failed("inspect the log"))?;
        Ok(Some(meta.len()))
    }

    fn check_file(&mut self) -> SandyardResult<FileStatus> {
        let meta = self.file.metadata().map_err(failed("inspect the log"))?;
        match open_log(&self.path) {
            Ok(current) if current.dev() == self.dev && current.ino() == self.ino => {
                if meta.nlink() == 0 {
                    Ok(FileStatus::Deleted)
                } else {
                    Ok(FileStatus::Same { len: meta.len() })
                }
            }
            Ok(_) => Ok(FileStatus::Replaced(Refusal::new(
                RefusalKind::UnsafeFolder,
                "The log file was replaced while following.",
            ))),
            Err(e) => {
                if self
                    .path
                    .symlink_metadata()
                    .is_err_and(|err| err.kind() == ErrorKind::NotFound)
                    || meta.nlink() == 0
                {
                    Ok(FileStatus::Deleted)
                } else {
                    Ok(FileStatus::Replaced(e))
                }
            }
        }
    }

    fn seek_to(&mut self, pos: u64) -> SandyardResult<()> {
        self.file
            .seek(SeekFrom::Start(pos))
            .map_err(failed("seek the log"))?;
        Ok(())
    }
}

trait RunMonitor {
    fn on_data(&mut self) {}
    fn on_start(&mut self, _yard_id: &YardId, _run_id: &RunId) {}
    /// Just before the text of a blocked server, which can name a command to allow it.
    fn before_advice(&mut self) {}
    fn status(&mut self) -> RunStatus {
        RunStatus::Unknown
    }
}

struct RunTracker {
    paths: SandyardPaths,
    project: Option<PathBuf>,
    yard: Option<YardId>,
    run_id: Option<RunId>,
    saw_real_run: bool,
    /// The first line of the log has come. The supervisor writes it, so the service has started.
    saw_start: bool,
    started: Instant,
    unanswered: u8,
    /// The run whose log this is, by the name of its file. Only a start line of that run proves a yard.
    file_run: Option<RunId>,
    /// The yard and the run of that start line, for asking again before advice is printed.
    advice_for: Option<(YardId, RunId)>,
}

impl RunTracker {
    fn new(
        paths: SandyardPaths,
        project: Option<PathBuf>,
        yard: Option<YardId>,
        run_id: Option<RunId>,
    ) -> Self {
        let file_run = run_id.clone();
        Self {
            file_run,
            paths: with_real_data(&paths),
            project,
            yard,
            run_id,
            saw_real_run: false,
            saw_start: false,
            started: Instant::now(),
            unanswered: 0,
            advice_for: None,
        }
    }
}

impl RunTracker {
    // A temporary loss of systemd alone must never cut short a live view. Check both
    // names of the yard in publication order and distinguish absence from a read error.
    fn only_log_left(&self, run: &RunId) -> bool {
        let absent = |path: PathBuf| {
            path.symlink_metadata()
                .is_err_and(|e| e.kind() == ErrorKind::NotFound)
        };
        self.saw_start
            && self.yard.as_ref().is_some_and(|yard| {
                absent(self.paths.yards_dir.join(format!(".tmp-{yard}")))
                    && absent(self.paths.yard_dir(yard))
                    && absent(self.paths.run_spec_path(run).with_extension("stage"))
            })
    }

    fn status_with(
        &mut self,
        check_yard: impl FnOnce(&Path) -> SandyardResult<Option<RunId>>,
        check_service: impl FnOnce(&RunId) -> Option<bool>,
    ) -> RunStatus {
        let unanswered = std::mem::take(&mut self.unanswered);
        let mut lock_empty = false;
        if let Some(yard_id) = &self.yard {
            let yard_dir = self.paths.yard_dir(yard_id);
            if yard_dir.symlink_metadata().is_ok() {
                self.saw_real_run = true;
                match check_yard(&yard_dir) {
                    Ok(Some(active)) => {
                        return if self.run_id.as_ref().is_some_and(|r| *r != active) {
                            RunStatus::Ended
                        } else {
                            RunStatus::Alive
                        };
                    }
                    // Supervisor process is gone, though its unit (`ExecStopPost`) and launcher
                    // may still be settling and writing the `End` record.
                    Ok(None) => lock_empty = true,
                    Err(_) => {}
                }
            } else if self
                .paths
                .yards_dir
                .join(format!(".tmp-{yard_id}"))
                .symlink_metadata()
                .is_ok()
            {
                self.saw_real_run = true;
            }
        }
        if let Some(run_id) = &self.run_id
            && (self.saw_real_run
                // The log can outlive both the yard and the runtime folder. Give a new run
                // time to start, then ask its service even when neither folder is there.
                || self.started.elapsed() >= ACTIVE_LOG_WAIT
                || self
                    .paths
                    .run_spec_path(run_id)
                    .with_extension("stage")
                    .symlink_metadata()
                    .is_ok())
        {
            self.saw_real_run = true;
            return match check_service(run_id) {
                Some(true) => RunStatus::Alive,
                Some(false) => RunStatus::Ended,
                None if lock_empty => RunStatus::Ended,
                None if self.only_log_left(run_id) => {
                    self.unanswered = unanswered.saturating_add(1);
                    if self.unanswered >= UNANSWERED_LIMIT {
                        RunStatus::Unverifiable
                    } else {
                        RunStatus::Unknown
                    }
                }
                None => RunStatus::Unknown,
            };
        }
        if self.saw_real_run || lock_empty {
            return RunStatus::Ended;
        }
        // Neither the yard nor a record of the run is there, as when the yard was deleted after a
        // power cut. Then only systemd can say that nobody writes the last line any more.
        match &self.run_id {
            Some(run_id) if self.saw_start && check_service(run_id) == Some(false) => {
                RunStatus::Ended
            }
            _ => RunStatus::Unknown,
        }
    }
}

impl RunMonitor for RunTracker {
    fn on_data(&mut self) {
        self.unanswered = 0;
    }

    fn on_start(&mut self, yard_id: &YardId, run_id: &RunId) {
        self.yard.get_or_insert_with(|| yard_id.clone());
        self.run_id.get_or_insert_with(|| run_id.clone());
        self.saw_start |= self.run_id.as_ref() == Some(run_id);
        self.advice_for =
            (self.file_run.as_ref() == Some(run_id)).then(|| (yard_id.clone(), run_id.clone()));
        crate::printed::withhold(Some(crate::log::NO_START));
        self.before_advice();
    }

    /// Asked again before each command: a yard that is being made records its run a moment after the
    /// first line, and a project can be replaced while the run goes on.
    fn before_advice(&mut self) {
        // Also after an earlier command: the project can have been replaced since.
        let Some((yard, run)) = &self.advice_for else {
            return;
        };
        // A refusal came before the first line. If the yard has changed since, no command is named.
        if crate::log::name_the_yard(&self.paths, self.project.as_deref(), yard, run).is_err() {
            crate::printed::withhold(Some(crate::log::OTHER_PROJECT));
        }
    }

    fn status(&mut self) -> RunStatus {
        self.status_with(running, |run_id| match service_result(run_id) {
            Err(r) if r.kind == RefusalKind::YardRunning => Some(true),
            Ok(_) => Some(false),
            Err(_) => None,
        })
    }
}

/// Validates that `line` parses as a `LogEvent` and all untrusted text fields match [`crate::log`]
/// escaping invariants.
fn believed(line: &[u8]) -> Option<LogEvent> {
    crate::log::believed(line)
}

/// Where `follow` writes. A pipe whose reader has gone says so only when something is written, and
/// a quiet run can write nothing for hours, so it is also asked while nothing comes.
trait Output: Write {
    fn reader_is_gone(&self) -> bool {
        false
    }
}

impl Output for io::StdoutLock<'_> {
    fn reader_is_gone(&self) -> bool {
        reader_is_gone(std::os::fd::AsFd::as_fd(self))
    }
}

impl Output for Vec<u8> {}

#[cfg(test)]
impl Output for io::PipeWriter {
    fn reader_is_gone(&self) -> bool {
        reader_is_gone(std::os::fd::AsFd::as_fd(self))
    }
}

/// The write end of a pipe without a reader has an error. A terminal, a file or a pipe that is still
/// read has none.
fn reader_is_gone(output: std::os::fd::BorrowedFd<'_>) -> bool {
    use std::os::fd::AsRawFd;
    let mut look = libc::pollfd {
        fd: output.as_raw_fd(),
        events: 0,
        revents: 0,
    };
    // SAFETY: `look` is one valid `pollfd` for the duration of `poll`, which does not wait.
    let ready = unsafe { libc::poll(&raw mut look, 1, 0) };
    ready == 1 && look.revents & libc::POLLERR != 0
}

/// Tracks whether the downstream writer closed the pipe so `follow` exits cleanly at once.
struct PipeAware<'a, W> {
    inner: &'a mut W,
    broken_pipe: bool,
}

impl<W: Write> Write for PipeAware<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self.inner.write(buf) {
            Err(e) if e.kind() == ErrorKind::BrokenPipe => {
                self.broken_pipe = true;
                Err(e)
            }
            other => other,
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.inner.flush() {
            Err(e) if e.kind() == ErrorKind::BrokenPipe => {
                self.broken_pipe = true;
                Err(e)
            }
            other => other,
        }
    }
}

fn dummy_end() -> LogEvent {
    LogEvent::End {
        time: Timestamp::from_unix_ms(0),
        reason: EndReason::CommandExited,
        memory_cause: None,
        memory_unwritten: None,
        exit_code: None,
        nono_audit: NonoAuditStatus::Intact,
    }
}

struct TextFormatter {
    dummy_end_text: String,
    /// The servers of the run, from the start event and every `allow` and `deny` so far.
    state: ServerState,
}

impl TextFormatter {
    fn new() -> Self {
        let dummy_end_text = show(&RunLog {
            events: vec![dummy_end()],
            problems: Vec::new(),
        });
        Self {
            dummy_end_text,
            state: ServerState::default(),
        }
    }

    fn format_event(&mut self, event: LogEvent) -> String {
        if matches!(event, LogEvent::End { .. }) {
            return show(&RunLog {
                events: vec![event],
                problems: Vec::new(),
            });
        }
        if matches!(event, LogEvent::Start { .. }) {
            self.state = ServerState::default();
            self.state.apply(&event);
            let full = show(&RunLog {
                events: vec![event, dummy_end()],
                problems: Vec::new(),
            });
            return full
                .strip_suffix(&self.dummy_end_text)
                .unwrap_or(&full)
                .to_owned();
        }
        let seed = self.state.clone();
        self.state.apply(&event);
        // Follow prints while the run goes on, until the End. A live Access then opens a name at once.
        let live = seed.live() || matches!(&event, LogEvent::Access { live: true, .. });
        let moment = Moment::of_run(live);
        show_seeded(
            &RunLog {
                events: vec![event],
                problems: Vec::new(),
            },
            &seed,
            moment,
        )
    }
}

fn write_text<W: Write>(out: &mut PipeAware<'_, W>, text: &str) -> SandyardResult<()> {
    if text.is_empty() {
        return Ok(());
    }
    crate::printed::output(out.write_all(text.as_bytes()), "the log")
}

fn flush_out<W: Write>(out: &mut PipeAware<'_, W>) -> SandyardResult<()> {
    crate::printed::output(out.flush(), "the log")
}

/// Notice emitted by `log --follow` itself rather than read from a supervisor log event.
#[derive(Serialize)]
struct FollowNotice<'a> {
    event: &'static str,
    time: Timestamp,
    message: &'a str,
}

fn write_note<W: Write>(out: &mut PipeAware<'_, W>, json: bool, text: &str) -> SandyardResult<()> {
    if json {
        write_line(
            out,
            &FollowNotice {
                event: "notice",
                time: Timestamp::now(),
                message: text,
            },
        )
    } else {
        write_text(out, &format!("{text}\n"))
    }
}

struct FollowState<'a, W: Write> {
    out: PipeAware<'a, W>,
    json: bool,
    strange: usize,
    formatter: TextFormatter,
    pending: Vec<u8>,
    discarding_long_line: bool,
    read_offset: u64,
    last_complete_offset: u64,
    total_read: u64,
    line_number: usize,
    problems: usize,
    extra_problems: u64,
    ended: bool,
    ended_at: Option<Instant>,
    hit_max_bytes: bool,
    /// The sentence that no command is shown has been said.
    said_withheld: bool,
}

impl<'a, W: Write> FollowState<'a, W> {
    fn new(out: &'a mut W, json: bool, strange: usize) -> Self {
        Self {
            out: PipeAware {
                inner: out,
                broken_pipe: false,
            },
            json,
            strange,
            formatter: TextFormatter::new(),
            pending: Vec::new(),
            discarding_long_line: false,
            read_offset: 0,
            last_complete_offset: 0,
            total_read: 0,
            line_number: 0,
            problems: 0,
            extra_problems: 0,
            ended: false,
            ended_at: None,
            hit_max_bytes: false,
            said_withheld: false,
        }
    }

    fn report_problem(&mut self, number: usize, what: &str) -> SandyardResult<bool> {
        if self.problems < MAX_PROBLEMS {
            self.problems += 1;
            write_note(
                &mut self.out,
                self.json,
                &format!("Not believed: Line {number} {what}. It is ignored."),
            )?;
            return Ok(true);
        }
        self.extra_problems += 1;
        Ok(false)
    }

    fn finish_summary(&mut self) -> SandyardResult<()> {
        if self.extra_problems > 0 {
            write_note(
                &mut self.out,
                self.json,
                &format!("Not believed: {}", more_ignored(self.extra_problems)),
            )?;
        }
        if self.strange > 0 {
            write_note(&mut self.out, self.json, &strange_files(self.strange))?;
        }
        flush_out(&mut self.out)
    }

    fn rewind(&mut self, source: &mut impl FollowSource, new_len: u64) -> SandyardResult<()> {
        let target = self.last_complete_offset.min(new_len);
        source.seek_to(target)?;
        self.read_offset = target;
        self.last_complete_offset = target;
        self.pending.clear();
        self.discarding_long_line = false;
        Ok(())
    }

    fn process_line(&mut self, line: &[u8], monitor: &mut impl RunMonitor) -> SandyardResult<()> {
        self.line_number += 1;
        match believed(line) {
            Some(event)
                if matches!(event, LogEvent::Start { .. }) == (self.line_number == 1)
                    && !matches!(event, LogEvent::Retained { .. }) =>
            {
                if let LogEvent::Start { yard, run_id, .. } = &event {
                    monitor.on_start(yard, run_id);
                }
                let is_blocked = matches!(
                    event,
                    LogEvent::Connection {
                        decision: crate::types::ConnectionDecision::Blocked,
                        ..
                    }
                );
                // Only the text names a command, and the question reads every yard.
                if is_blocked && !self.json {
                    monitor.before_advice();
                }
                let is_end = matches!(event, LogEvent::End { .. });
                if self.json {
                    write_line(&mut self.out, &event)?;
                } else {
                    let text = self.formatter.format_event(event);
                    write_text(&mut self.out, &text)?;
                    // Said once, after the first blocked server that gets no command.
                    if is_blocked
                        && !self.said_withheld
                        && let Some(line) = crate::log::withheld_line()
                    {
                        self.said_withheld = true;
                        write_text(&mut self.out, &line)?;
                    }
                }
                if is_end {
                    self.ended = true;
                }
            }
            Some(_) => {
                self.report_problem(self.line_number, "stands in the wrong place")?;
            }
            None => {
                self.report_problem(self.line_number, "is damaged")?;
            }
        }
        Ok(())
    }

    fn process_chunk(
        &mut self,
        chunk: &[u8],
        chunk_start_offset: u64,
        monitor: &mut impl RunMonitor,
    ) -> SandyardResult<bool> {
        monitor.on_data();
        let mut emitted = false;
        let mut pos = 0;
        while pos < chunk.len() {
            let nl = chunk[pos..].iter().position(|&b| b == b'\n');
            if self.discarding_long_line {
                match nl {
                    Some(rel_nl) => {
                        pos += rel_nl + 1;
                        self.discarding_long_line = false;
                        self.last_complete_offset = chunk_start_offset + pos as u64;
                    }
                    None => pos = chunk.len(),
                }
                continue;
            }
            match nl {
                Some(rel_nl) => {
                    let end_pos = pos + rel_nl + 1;
                    if self.pending.len() + (end_pos - pos) > MAX_LINE_BYTES {
                        self.pending.clear();
                        self.pending.shrink_to(READ_CHUNK);
                        self.line_number += 1;
                        emitted |= self.report_problem(self.line_number, "is too long")?;
                        self.last_complete_offset = chunk_start_offset + end_pos as u64;
                        pos = end_pos;
                    } else {
                        self.pending.extend_from_slice(&chunk[pos..end_pos]);
                        let line = std::mem::take(&mut self.pending);
                        self.last_complete_offset = chunk_start_offset + end_pos as u64;
                        pos = end_pos;
                        self.process_line(&line, monitor)?;
                        emitted = true;
                    }
                    if self.out.broken_pipe || self.ended {
                        break;
                    }
                }
                None => {
                    let rest = &chunk[pos..];
                    if self.pending.len() + rest.len() > MAX_LINE_BYTES {
                        self.pending.clear();
                        self.pending.shrink_to(READ_CHUNK);
                        self.line_number += 1;
                        emitted |= self.report_problem(self.line_number, "is too long")?;
                        self.discarding_long_line = true;
                    } else {
                        self.pending.extend_from_slice(rest);
                    }
                    pos = chunk.len();
                    if self.out.broken_pipe {
                        break;
                    }
                }
            }
        }
        Ok(emitted)
    }

    fn drain(
        &mut self,
        source: &mut impl FollowSource,
        monitor: &mut impl RunMonitor,
    ) -> SandyardResult<()> {
        let mut buf = [0_u8; READ_CHUNK];
        while !self.ended && !self.out.broken_pipe {
            // Length-only shrink check assumes no truncate-then-regrow past `read_offset` within
            // one 50 ms poll.
            if let Some(len) = source.current_len()?
                && len < self.read_offset
            {
                self.rewind(source, len)?;
            }
            let remaining = (DEFAULT_LOG_MAX_BYTES + 1).saturating_sub(self.total_read);
            if remaining == 0 {
                self.hit_max_bytes = true;
                return Ok(());
            }
            let max_read = READ_CHUNK.min(remaining as usize);
            match source.read(&mut buf[..max_read]) {
                Ok(0) => return Ok(()),
                Ok(n) => {
                    let chunk_start = self.read_offset;
                    self.read_offset += n as u64;
                    self.total_read += n as u64;
                    let emitted = self.process_chunk(&buf[..n], chunk_start, monitor)?;
                    if emitted && !self.out.broken_pipe && !self.ended {
                        flush_out(&mut self.out)?;
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
                Err(e) => return Err(failed("read the log")(e)),
            }
        }
        Ok(())
    }
}

enum IdleAction {
    Continue,
    Sleep,
    Done,
}

fn check_file_status<W: Write>(
    state: &mut FollowState<'_, W>,
    source: &mut impl FollowSource,
    monitor: &mut impl RunMonitor,
) -> SandyardResult<Option<IdleAction>> {
    match source.check_file()? {
        FileStatus::Same { len } if len < state.read_offset => {
            state.rewind(source, len)?;
            Ok(Some(IdleAction::Continue))
        }
        FileStatus::Same { .. } | FileStatus::Unknown => Ok(None),
        FileStatus::Deleted => {
            state.drain(source, monitor)?;
            if state.out.broken_pipe {
                return Ok(Some(IdleAction::Done));
            }
            if state.ended {
                state.finish_summary()?;
                return Ok(Some(IdleAction::Done));
            }
            flush_out(&mut state.out)?;
            Err(no_log("The log file was deleted while following."))
        }
        FileStatus::Replaced(refusal) => {
            flush_out(&mut state.out)?;
            Err(refusal)
        }
    }
}

fn finish_without_end<W: Write>(state: &mut FollowState<'_, W>) -> SandyardResult<IdleAction> {
    if state.out.broken_pipe {
        return Ok(IdleAction::Done);
    }
    if state.ended {
        state.finish_summary()?;
        return Ok(IdleAction::Done);
    }
    if state.hit_max_bytes {
        write_note(
            &mut state.out,
            state.json,
            "Not believed: The file is larger than any log, so only its beginning was read.",
        )?;
    } else {
        write_note(
            &mut state.out,
            state.json,
            "This log has no last line. The run ended without an end record.",
        )?;
    }
    if !state.out.broken_pipe {
        state.finish_summary()?;
    }
    Ok(IdleAction::Done)
}

fn handle_idle<W: Output>(
    state: &mut FollowState<'_, W>,
    source: &mut impl FollowSource,
    liveness_interval: Duration,
    end_grace: Duration,
    next_check: &mut Instant,
    monitor: &mut impl RunMonitor,
) -> SandyardResult<IdleAction> {
    if state.ended {
        state.finish_summary()?;
        return Ok(IdleAction::Done);
    }
    if state.out.inner.reader_is_gone() {
        state.out.broken_pipe = true;
        return Ok(IdleAction::Done);
    }
    if let Some(len) = source.current_len()?
        && len < state.read_offset
    {
        state.rewind(source, len)?;
        return Ok(IdleAction::Continue);
    }
    if let Some(deadline) = state.ended_at
        && Instant::now() >= deadline
    {
        if let Some(action) = check_file_status(state, source, monitor)? {
            return Ok(action);
        }
        state.drain(source, monitor)?;
        return finish_without_end(state);
    }
    if Instant::now() >= *next_check {
        *next_check = Instant::now() + liveness_interval;
        if let Some(action) = check_file_status(state, source, monitor)? {
            return Ok(action);
        }
        if state.ended_at.is_none() {
            let status = monitor.status();
            if matches!(status, RunStatus::Alive | RunStatus::Unknown) {
                return Ok(IdleAction::Sleep);
            }
            let before = state.total_read;
            state.drain(source, monitor)?;
            if state.ended || state.out.broken_pipe || state.hit_max_bytes {
                return finish_without_end(state);
            }
            if status == RunStatus::Unverifiable {
                if state.total_read != before {
                    return Ok(IdleAction::Continue);
                }
                let message = "The yard and its run record are gone. The systemd of your user does \
                               not answer, so Sandyard cannot tell whether the run has ended.";
                state.finish_summary()?;
                if state.json && !state.out.broken_pipe {
                    write_note(&mut state.out, true, message)?;
                }
                return if state.out.broken_pipe {
                    Ok(IdleAction::Done)
                } else {
                    Err(internal(message))
                };
            }
            if end_grace.is_zero() {
                return finish_without_end(state);
            }
            state.ended_at = Some(Instant::now() + end_grace);
        }
    }
    Ok(IdleAction::Sleep)
}

#[allow(clippy::too_many_arguments)]
fn follow_source(
    source: &mut impl FollowSource,
    out: &mut impl Output,
    json: bool,
    strange: usize,
    poll_interval: Duration,
    liveness_interval: Duration,
    end_grace: Duration,
    monitor: &mut impl RunMonitor,
) -> SandyardResult<()> {
    // No command names a yard before a start line of this run proves it.
    crate::printed::withhold(Some(crate::log::NO_START));
    let mut state = FollowState::new(out, json, strange);
    let mut buf = [0_u8; READ_CHUNK];
    let mut next_check = Instant::now() + liveness_interval;

    loop {
        if let Some(len) = source.current_len()?
            && len < state.read_offset
        {
            state.rewind(source, len)?;
        }
        let remaining = (DEFAULT_LOG_MAX_BYTES + 1).saturating_sub(state.total_read);
        if remaining == 0 {
            write_note(
                &mut state.out,
                state.json,
                "Not believed: The file is larger than any log, so only its beginning was read.",
            )?;
            if state.out.broken_pipe {
                return Ok(());
            }
            state.finish_summary()?;
            return Ok(());
        }
        let max_read = READ_CHUNK.min(remaining as usize);
        match source.read(&mut buf[..max_read]) {
            Ok(0) => match handle_idle(
                &mut state,
                source,
                liveness_interval,
                end_grace,
                &mut next_check,
                monitor,
            )? {
                IdleAction::Continue => continue,
                IdleAction::Sleep => thread::sleep(poll_interval),
                IdleAction::Done => return Ok(()),
            },
            Ok(n) => {
                let chunk_start = state.read_offset;
                state.read_offset += n as u64;
                state.total_read += n as u64;
                let emitted = state.process_chunk(&buf[..n], chunk_start, monitor)?;
                if state.out.broken_pipe {
                    return Ok(());
                }
                if state.ended {
                    state.finish_summary()?;
                    return Ok(());
                }
                if emitted {
                    flush_out(&mut state.out)?;
                    if state.out.broken_pipe {
                        return Ok(());
                    }
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => match handle_idle(
                &mut state,
                source,
                liveness_interval,
                end_grace,
                &mut next_check,
                monitor,
            )? {
                IdleAction::Continue => continue,
                IdleAction::Sleep => thread::sleep(poll_interval),
                IdleAction::Done => return Ok(()),
            },
            Err(e) => return Err(failed("read the log")(e)),
        }
    }
}

fn more_ignored(more: u64) -> String {
    let noun = count(more, "line", "lines");
    let noun = noun
        .split_once(' ')
        .map(|(_, word)| word)
        .unwrap_or("lines");
    let verb = if more == 1 { "is" } else { "are" };
    format!("{more} more {noun} {verb} ignored as well.")
}

fn strange_files(strange: usize) -> String {
    let (says, belongs) = match strange {
        1 => ("does not say", "it belongs"),
        _ => ("do not say", "they belong"),
    };
    format!(
        "Not believed: {} in the folder of the logs {says} whose run {belongs} to. \
         To see one: sandyard log --run NAME",
        count(strange as u64, "file", "files")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::folders::ensure_private_dir;
    use crate::json::{SCHEMA_VERSION, VERSION_FIELD, to_line};
    use crate::log::{open_run_log, read_run_log, record_event};
    use crate::types::{AllowedServer, ConnectionDecision, EventSource, PresetKind, YardLimits};
    use serde_json::{Value, json};
    use std::collections::VecDeque;
    use std::os::unix::fs::symlink;
    use std::sync::mpsc;

    #[test]
    fn one_ignored_line_and_one_strange_file_use_the_singular() {
        assert_eq!(more_ignored(1), "1 more line is ignored as well.");
        assert_eq!(more_ignored(2), "2 more lines are ignored as well.");
        let one = strange_files(1);
        let said = "1 file in the folder of the logs does not say whose run it belongs to. ";
        assert!(one.contains(said), "{one}");
        assert!(!one.contains("1 files"), "{one}");
        let two = strange_files(2);
        let said = "2 files in the folder of the logs do not say whose run they belong to. ";
        assert!(two.contains(said), "{two}");
    }

    fn test_dir() -> tempfile::TempDir {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        fs::create_dir_all(&base).unwrap();
        tempfile::tempdir_in(base).unwrap()
    }

    const LOG_SCHEMA: &str = include_str!("../docs/schema/log.json");

    fn schema_validator() -> jsonschema::Validator {
        let schema: Value = serde_json::from_str(LOG_SCHEMA).unwrap();
        jsonschema::validator_for(&schema).unwrap()
    }

    fn sample_start() -> LogEvent {
        LogEvent::Start {
            time: Timestamp::from_unix_ms(1_765_760_523_456),
            run_id: RunId::new("run-1").unwrap(),
            yard: YardId::new("yard-1").unwrap(),
            preset: Some(PresetKind::Claude),
            version: "0.1.0".to_owned(),
            allowed_servers: vec![AllowedServer {
                host: "shop.example".to_owned(),
                port: 443,
            }],
            limits: YardLimits::default(),
            worktree_id: None,
            shared_cpu_quota_percent: None,
            rules_checksum: "c0ffee".to_owned(),
        }
    }

    fn all_valid_events() -> Vec<LogEvent> {
        let t = Timestamp::from_unix_ms;
        vec![
            sample_start(),
            LogEvent::Connection {
                time: t(1),
                source: EventSource::Filter,
                host: "shop.example".to_owned(),
                port: 443,
                decision: ConnectionDecision::Allowed,
                rule: "on-list".to_owned(),
                address: Some("51.15.20.30".parse().unwrap()),
                bytes_sent: 100,
                bytes_received: 200,
                count: 1,
            },
            LogEvent::Connection {
                time: t(2),
                source: EventSource::Nono,
                host: r"bad\x1b[31m\u{202e}.example".to_owned(),
                port: 443,
                decision: ConnectionDecision::Blocked,
                rule: "nono".to_owned(),
                address: None,
                bytes_sent: 0,
                bytes_received: 0,
                count: 1,
            },
            LogEvent::Connection {
                time: t(2),
                source: EventSource::Filter,
                host: "v6.example".to_owned(),
                port: 443,
                decision: ConnectionDecision::Allowed,
                rule: "on-list".to_owned(),
                address: Some("2001:db8::1".parse().unwrap()),
                bytes_sent: 1,
                bytes_received: 2,
                count: 1,
            },
            LogEvent::Problem {
                time: t(3),
                message: "disk low".to_owned(),
            },
            LogEvent::ServerAllowed {
                time: t(4),
                host: "extra.example".to_owned(),
                port: 443,
                until_stop: false,
            },
            LogEvent::ServerDenied {
                time: t(5),
                host: "extra.example".to_owned(),
                port: 443,
                cut: 2,
                reason: None,
            },
            LogEvent::KeyUsed {
                time: t(6),
                decision: ConnectionDecision::Allowed,
                key: "anthropic".to_owned(),
                host: "api.anthropic.com".to_owned(),
                path: "/v1/messages".to_owned(),
                reason: None,
            },
            LogEvent::KeyUsed {
                time: t(7),
                decision: ConnectionDecision::Blocked,
                key: "anthropic".to_owned(),
                host: "api.anthropic.com".to_owned(),
                path: "/v1/files".to_owned(),
                reason: Some("unbound path".to_owned()),
            },
            LogEvent::Push {
                time: t(8),
                decision: ConnectionDecision::Allowed,
                repository: "owner/repo".to_owned(),
                reference: "refs/heads/agent/yard-1/work".to_owned(),
                old_commit: "0000000".to_owned(),
                new_commit: "abcdef1".to_owned(),
                forced: true,
                reason: None,
            },
            LogEvent::PullRequest {
                time: t(9),
                decision: ConnectionDecision::Allowed,
                repository: "owner/repo".to_owned(),
                branch: "agent/yard-1/work".to_owned(),
                number: Some(42),
                reason: None,
            },
            LogEvent::Published {
                time: t(10),
                host_port: 8080,
                yard_port: 3000,
            },
            LogEvent::Unpublished {
                time: t(11),
                host_port: 8080,
                yard_port: 3000,
            },
            LogEvent::Exec {
                time: t(12),
                shell: false,
                exit_code: Some(-1),
            },
            LogEvent::Access {
                time: t(13),
                live: true,
                variables: vec!["COLOR".into()],
                routes: vec!["git.sandyard.internal".into()],
                ports: vec![crate::publish::PublishedPort {
                    host_port: 8080,
                    yard_port: 80,
                }],
                settings: None,
            },
            LogEvent::Sync {
                time: t(13),
                status: crate::types::DeliveryStatus::Reported,
            },
            LogEvent::Retained {
                time: t(13),
                reason: EndReason::CommandExited,
                detail: "Uncommitted work remains.".into(),
            },
            LogEvent::Attached { time: t(13) },
            LogEvent::Detached { time: t(14) },
            LogEvent::End {
                time: t(15),
                reason: EndReason::CommandExited,
                memory_cause: None,
                memory_unwritten: None,
                exit_code: Some(0),
                nono_audit: NonoAuditStatus::Intact,
            },
            LogEvent::End {
                time: t(16),
                reason: EndReason::StartRefused,
                memory_cause: None,
                memory_unwritten: None,
                exit_code: None,
                nono_audit: NonoAuditStatus::Unavailable {
                    detail: "not-started".to_owned(),
                },
            },
        ]
    }

    #[test]
    fn cli_accepts_log_follow_and_json() {
        assert!(matches!(
            crate::cli::parse_args(["sandyard", "log", "--follow"])
                .unwrap()
                .command,
            crate::cli::Command::Log {
                follow: true,
                json: false,
                ..
            }
        ));
        assert!(matches!(
            crate::cli::parse_args(["sandyard", "log", "--follow", "--json"])
                .unwrap()
                .command,
            crate::cli::Command::Log {
                follow: true,
                json: true,
                ..
            }
        ));
        assert!(matches!(
            crate::cli::parse_args(["sandyard", "log", "--json"])
                .unwrap()
                .command,
            crate::cli::Command::Log {
                json: true,
                follow: false,
                ..
            }
        ));
    }

    /// `log --follow` of a stopped yard takes the same log as `sandyard log`: the one of the last
    /// run that the record names, and without a record the one with the greatest start time.
    #[test]
    fn follow_takes_the_log_of_the_last_run_also_after_the_clock_went_back() {
        let target = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        for (record, linked) in [(true, false), (true, true), (false, false)] {
            let dir = tempfile::tempdir_in(&target).unwrap();
            let (paths, yard, [first, second]) =
                crate::log::runs_across_a_clock_step(dir.path(), record, linked);
            let (path, strange, active) = active_or_newest_log(&paths, &yard).unwrap();
            assert_eq!((strange, active), (0, None));
            let expected = if record { second } else { first };
            assert_eq!(path, expected, "{record}, {linked}");
            // The look for the end of the run takes the real folder, because it follows no link.
            let real = paths.yards_dir.canonicalize().unwrap();
            let mut tracker = RunTracker::new(paths, None, Some(yard), None);
            let mut looked = None;
            let look = |dir: &Path| {
                looked = dir.parent().map(Path::to_path_buf);
                Ok(None)
            };
            tracker.status_with(look, |_| None);
            assert_eq!(looked, Some(real), "{linked}");
        }
    }

    #[test]
    fn follow_uses_start_times_when_the_record_may_lack_a_run() {
        for marker in [true, false] {
            let dir = test_dir();
            let (paths, yard, [first, second]) =
                crate::log::runs_across_a_clock_step(dir.path(), true, false);
            let newest = || active_or_newest_log(&paths, &yard).unwrap();
            assert_eq!(newest(), (second, 0, None));
            let folder = paths.yard_dir(&yard);
            if marker {
                fs::write(folder.join(crate::yards::RECORD_NEW), "partial").unwrap();
            } else {
                thread::sleep(Duration::from_millis(50));
                fs::write(folder.join(".lock"), "third").unwrap();
                fs::write(folder.join(".lock"), "").unwrap();
            }
            assert_eq!(newest(), (first, 0, None), "{marker}");
        }
    }

    #[test]
    fn follow_never_substitutes_an_earlier_log_for_a_missing_one() {
        let dir = test_dir();
        let (paths, yard, [first, second]) =
            crate::log::runs_across_a_clock_step(dir.path(), true, false);
        fs::remove_file(second).unwrap();
        let error = active_or_newest_log(&paths, &yard).unwrap_err();
        assert_eq!(error.code, "no-log");
        assert!(error.message.contains("second"), "{error:?}");
        assert!(first.is_file());
    }

    #[test]
    fn retention_detail_is_checked_before_display() {
        let event = LogEvent::Retained {
            time: Timestamp::from_unix_ms(1),
            reason: EndReason::CommandExited,
            detail: "Keep this yard.\nInjected".into(),
        };
        let bytes = serde_json::to_vec(&event).unwrap();
        assert!(believed(&bytes).is_none());
        let dir = tempfile::tempdir_in("target").unwrap();
        let paths = crate::types::SandyardPaths::with_base(dir.path());
        let run = RunId::new("run-1").unwrap();
        let mut writer = crate::log::open_run_log(&paths, &run).unwrap();
        crate::log::record_event(&mut writer, sample_start()).unwrap();
        // Only after the end is it known whether the yard stays.
        assert!(crate::log::record_event(&mut writer, event).is_err());
        let path = writer.path.clone();
        drop(writer);
        crate::log::finish_run_log(&paths, &run, EndReason::CommandExited, Some(0)).unwrap();
        crate::log::note_retained(&paths, &run, "Keep this yard.\nInjected").unwrap();
        let log = crate::log::read_run_log(&path).unwrap();
        assert!(log.problems.is_empty());
        let shown = crate::log::show(&log);
        assert!(
            shown.contains("Keep this yard.") && !shown.contains("\nInjected"),
            "{shown}"
        );
        let event = &log.events[2];
        assert!(believed(&serde_json::to_vec(&event).unwrap()).is_some());
    }

    #[test]
    fn every_log_event_variant_passes_committed_schema() {
        let validator = schema_validator();
        for event in all_valid_events() {
            let line = to_line(&event).unwrap();
            assert_eq!(line.matches('\n').count(), 1);
            let value: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(value[VERSION_FIELD], SCHEMA_VERSION);
            assert!(
                validator.is_valid(&value),
                "schema rejected {event:?}: {:?}",
                validator.iter_errors(&value).collect::<Vec<_>>()
            );
        }

        // FileBlock is forbidden in logs and must be rejected by the schema too.
        let file_block = to_line(&LogEvent::FileBlock {
            time: Timestamp::from_unix_ms(0),
            path: "/secret".to_owned(),
            count: 1,
        })
        .unwrap();
        let value: Value = serde_json::from_str(&file_block).unwrap();
        assert!(!validator.is_valid(&value));
    }

    #[test]
    fn golden_fixtures_match_schema_and_exact_json() {
        let validator = schema_validator();
        let conn = LogEvent::Connection {
            time: Timestamp::parse_rfc3339("2026-12-15T01:02:03.456Z").unwrap(),
            source: EventSource::Filter,
            host: "shop.example".to_owned(),
            port: 443,
            decision: ConnectionDecision::Allowed,
            rule: "on-list".to_owned(),
            address: Some("51.15.20.30".parse().unwrap()),
            bytes_sent: 12,
            bytes_received: 345,
            count: 1,
        };
        let line = to_line(&conn).unwrap();
        let expected = concat!(
            r#"{"schema_version":1,"address":"51.15.20.30","bytes_received":345,"bytes_sent":12,"#,
            r#""count":1,"decision":"allowed","event":"connection","host":"shop.example","#,
            r#""port":443,"rule":"on-list","source":"filter","time":"2026-12-15T01:02:03.456Z"}"#,
            "\n"
        );
        assert_eq!(line, expected);
        let value: Value = serde_json::from_str(&line).unwrap();
        assert!(validator.is_valid(&value));

        let start = sample_start();
        let start_line = to_line(&start).unwrap();
        let start_val: Value = serde_json::from_str(&start_line).unwrap();
        assert_eq!(start_val[VERSION_FIELD], SCHEMA_VERSION);
        assert_eq!(start_val["event"], "start");
        assert!(validator.is_valid(&start_val));

        let end = LogEvent::End {
            time: Timestamp::parse_rfc3339("2026-12-15T01:02:04.000Z").unwrap(),
            reason: EndReason::CommandExited,
            memory_cause: None,
            memory_unwritten: None,
            exit_code: Some(0),
            nono_audit: NonoAuditStatus::Intact,
        };
        let end_line = to_line(&end).unwrap();
        assert_eq!(
            end_line,
            concat!(
                r#"{"schema_version":1,"event":"end","exit_code":0,"#,
                r#""nono_audit":{"state":"intact"},"reason":"command-exited","#,
                r#""time":"2026-12-15T01:02:04.000Z"}"#,
                "\n"
            )
        );
        let end_val: Value = serde_json::from_str(&end_line).unwrap();
        assert!(validator.is_valid(&end_val));
    }

    /// F90: removing or retyping any field without bumping `schema_version` must fail validation,
    /// and loose values (oversized text, raw control/bidi/C1 chars, bad IPs, limit overflow) must
    /// also be rejected.
    #[test]
    fn schema_rejects_removed_or_retyped_fields_and_loose_values() {
        let validator = schema_validator();
        let conn = LogEvent::Connection {
            time: Timestamp::parse_rfc3339("2026-12-15T01:02:03.456Z").unwrap(),
            source: EventSource::Filter,
            host: "shop.example".to_owned(),
            port: 443,
            decision: ConnectionDecision::Allowed,
            rule: "on-list".to_owned(),
            address: Some("51.15.20.30".parse().unwrap()),
            bytes_sent: 12,
            bytes_received: 345,
            count: 1,
        };
        let base: Value = serde_json::from_str(&to_line(&conn).unwrap()).unwrap();
        assert!(validator.is_valid(&base));

        let mut missing_version = base.clone();
        missing_version
            .as_object_mut()
            .unwrap()
            .remove(VERSION_FIELD);
        assert!(!validator.is_valid(&missing_version));

        let mut wrong_version = base.clone();
        wrong_version[VERSION_FIELD] = json!(SCHEMA_VERSION + 1);
        assert!(!validator.is_valid(&wrong_version));

        let mut extra = base.clone();
        extra["extra"] = json!(1);
        assert!(!validator.is_valid(&extra));

        for (field, wrong_type) in [
            ("event", json!("unknown")),
            ("time", json!("bad-time")),
            ("source", json!("unknown-source")),
            ("host", json!(123)),
            ("port", json!(70_000)),
            ("decision", json!("maybe")),
            ("rule", json!(false)),
            ("address", json!(99)),
            ("bytes_sent", json!(-1)),
            ("bytes_received", json!("345")),
            ("count", json!("1")),
        ] {
            let mut removed = base.clone();
            removed.as_object_mut().unwrap().remove(field);
            assert!(!validator.is_valid(&removed), "missing {field}");

            let mut retyped = base.clone();
            retyped[field] = wrong_type;
            assert!(!validator.is_valid(&retyped), "retyped {field}");
        }

        // Negative tests for tightened value constraints.
        let mut too_long_host = base.clone();
        too_long_host["host"] = json!("x".repeat(141));
        assert!(!validator.is_valid(&too_long_host));

        for bad_text in [
            "bad\x1b[31m.example",
            "bad\u{0085}.example",
            "bad\u{202e}.example",
            "bad\u{1d173}.example",
            "bad\u{e0001}.example",
        ] {
            let mut bad_host = base.clone();
            bad_host["host"] = json!(bad_text);
            assert!(
                !validator.is_valid(&bad_host),
                "control/unseen in host: {bad_text:?}"
            );
        }

        for bad_ip in ["not-an-ip", "999.0.0.1", "1.2.3", "zzzz::1", ""] {
            let mut bad_addr = base.clone();
            bad_addr["address"] = json!(bad_ip);
            assert!(
                !validator.is_valid(&bad_addr),
                "invalid address: {bad_ip:?}"
            );
        }

        let start_val: Value = serde_json::from_str(&to_line(&sample_start()).unwrap()).unwrap();
        assert!(validator.is_valid(&start_val));

        let mut bad_cpu = start_val.clone();
        bad_cpu["limits"]["cpu_quota_percent"] = json!(102_401);
        assert!(!validator.is_valid(&bad_cpu));

        let mut bad_procs = start_val.clone();
        bad_procs["limits"]["max_processes"] = json!(5_000_000_000_u64);
        assert!(!validator.is_valid(&bad_procs));

        let problem_val: Value = serde_json::from_str(
            &to_line(&LogEvent::Problem {
                time: Timestamp::from_unix_ms(1),
                message: "ok".to_owned(),
            })
            .unwrap(),
        )
        .unwrap();
        let mut long_msg = problem_val.clone();
        long_msg["message"] = json!("m".repeat(341));
        assert!(!validator.is_valid(&long_msg));
        let mut ctrl_msg = problem_val;
        ctrl_msg["message"] = json!("line1\nline2");
        assert!(!validator.is_valid(&ctrl_msg));

        let notice_line = to_line(&FollowNotice {
            event: "notice",
            time: Timestamp::from_unix_ms(1),
            message: "Not believed: Line 2 is damaged. It is ignored.",
        })
        .unwrap();
        let notice_val: Value = serde_json::from_str(&notice_line).unwrap();
        assert!(validator.is_valid(&notice_val));
        let mut long_notice = notice_val.clone();
        long_notice["message"] = json!("m".repeat(341));
        assert!(!validator.is_valid(&long_notice));
        let mut ctrl_notice = notice_val;
        ctrl_notice["message"] = json!("line1\nline2");
        assert!(!validator.is_valid(&ctrl_notice));

        let mut long_rule = base.clone();
        long_rule["rule"] = json!("r".repeat(141));
        assert!(!validator.is_valid(&long_rule));
        let mut ctrl_rule = base.clone();
        ctrl_rule["rule"] = json!("bad\x1brule");
        assert!(!validator.is_valid(&ctrl_rule));

        let key_val: Value = serde_json::from_str(
            &to_line(&LogEvent::KeyUsed {
                time: Timestamp::from_unix_ms(6),
                decision: ConnectionDecision::Allowed,
                key: "anthropic".to_owned(),
                host: "api.anthropic.com".to_owned(),
                path: "/v1/messages".to_owned(),
                reason: None,
            })
            .unwrap(),
        )
        .unwrap();
        assert!(validator.is_valid(&key_val));
        let mut long_path = key_val.clone();
        long_path["path"] = json!("p".repeat(341));
        assert!(!validator.is_valid(&long_path));
        let mut ctrl_path = key_val;
        ctrl_path["path"] = json!("/v1/\x1b[31m");
        assert!(!validator.is_valid(&ctrl_path));

        let mut ctrl_server = start_val;
        ctrl_server["allowed_servers"][0]["host"] = json!("bad\u{202e}.example");
        assert!(!validator.is_valid(&ctrl_server));

        let push_val: Value = serde_json::from_str(
            &to_line(&LogEvent::Push {
                time: Timestamp::from_unix_ms(8),
                decision: ConnectionDecision::Allowed,
                repository: "owner/repo".to_owned(),
                reference: "refs/heads/main".to_owned(),
                old_commit: "0000000".to_owned(),
                new_commit: "abcdef1".to_owned(),
                forced: false,
                reason: None,
            })
            .unwrap(),
        )
        .unwrap();
        let mut ctrl_repo = push_val;
        ctrl_repo["repository"] = json!("owner\n/repo");
        assert!(!validator.is_valid(&ctrl_repo));

        let end_unavail: Value = serde_json::from_str(
            &to_line(&LogEvent::End {
                time: Timestamp::from_unix_ms(16),
                reason: EndReason::StartRefused,
                memory_cause: None,
                memory_unwritten: None,
                exit_code: None,
                nono_audit: NonoAuditStatus::Unavailable {
                    detail: "not-started".to_owned(),
                },
            })
            .unwrap(),
        )
        .unwrap();
        let mut ctrl_detail = end_unavail;
        ctrl_detail["nono_audit"]["detail"] = json!("bad\u{0085}detail");
        assert!(!validator.is_valid(&ctrl_detail));
    }

    struct PieceReader {
        chunks: VecDeque<Vec<u8>>,
    }

    impl Read for PieceReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let Some(front) = self.chunks.front_mut() else {
                return Err(io::Error::from(ErrorKind::WouldBlock));
            };
            if front.is_empty() {
                self.chunks.pop_front();
                return Ok(0);
            }
            let n = buf.len().min(front.len());
            buf[..n].copy_from_slice(&front.drain(..n).collect::<Vec<_>>());
            if front.is_empty() {
                self.chunks.pop_front();
            }
            Ok(n)
        }
    }

    impl FollowSource for PieceReader {}

    struct NoMonitor;
    impl RunMonitor for NoMonitor {}

    fn follow_reader_for_test(
        source: &mut impl FollowSource,
        out: &mut impl Output,
        json: bool,
        strange: usize,
        poll_interval: Duration,
    ) -> SandyardResult<()> {
        follow_source(
            source,
            out,
            json,
            strange,
            poll_interval,
            Duration::from_millis(50),
            Duration::from_millis(10),
            &mut NoMonitor,
        )
    }

    #[test]
    fn text_output_matches_log_show_byte_for_byte_even_when_split_and_cut() {
        let dir = test_dir();
        let paths = SandyardPaths::with_base(&dir.path().canonicalize().unwrap());
        let mut writer = open_run_log(&paths, &RunId::new("run-1").unwrap()).unwrap();
        record_event(&mut writer, sample_start()).unwrap();
        record_event(
            &mut writer,
            LogEvent::ServerDenied {
                time: Timestamp::from_unix_ms(5),
                host: "shop.example".to_owned(),
                port: 443,
                cut: 1,
                reason: None,
            },
        )
        .unwrap();
        record_event(
            &mut writer,
            LogEvent::Connection {
                time: Timestamp::from_unix_ms(6),
                source: EventSource::Nono,
                host: "shop.example".to_owned(),
                port: 443,
                decision: ConnectionDecision::Blocked,
                rule: "nono".to_owned(),
                address: None,
                bytes_sent: 0,
                bytes_received: 0,
                count: 1,
            },
        )
        .unwrap();
        record_event(
            &mut writer,
            LogEvent::ServerAllowed {
                time: Timestamp::from_unix_ms(7),
                host: "extra.example".to_owned(),
                port: 443,
                until_stop: false,
            },
        )
        .unwrap();
        record_event(
            &mut writer,
            LogEvent::Connection {
                time: Timestamp::from_unix_ms(8),
                source: EventSource::Nono,
                host: "extra.example".to_owned(),
                port: 443,
                decision: ConnectionDecision::Blocked,
                rule: "nono".to_owned(),
                address: None,
                bytes_sent: 0,
                bytes_received: 0,
                count: 1,
            },
        )
        .unwrap();
        record_event(
            &mut writer,
            LogEvent::Connection {
                time: Timestamp::from_unix_ms(10),
                source: EventSource::Nono,
                host: "blocked\x1b[31m\n\u{202e}.example".to_owned(),
                port: 443,
                decision: ConnectionDecision::Blocked,
                rule: "nono".to_owned(),
                address: None,
                bytes_sent: 0,
                bytes_received: 0,
                count: 1,
            },
        )
        .unwrap();
        record_event(
            &mut writer,
            LogEvent::End {
                time: Timestamp::from_unix_ms(20),
                reason: EndReason::CommandExited,
                memory_cause: None,
                memory_unwritten: None,
                exit_code: Some(0),
                nono_audit: NonoAuditStatus::Intact,
            },
        )
        .unwrap();

        let shown = || show(&read_run_log(&writer.path).unwrap());
        let with_command = shown();
        assert!(
            with_command.contains("To allow it from the next start: sandyard allow shop.example"),
            "{with_command}"
        );
        // No yard records this run, so `follow` names no command, and neither does `show` then.
        crate::printed::withhold(Some(crate::log::NO_START));
        let expected = shown();
        crate::printed::set(crate::printed::Place::default());
        let raw = fs::read(&writer.path).unwrap();
        let chunks = raw.chunks(7).map(|c| c.to_vec()).collect();
        let mut reader = PieceReader { chunks };
        let mut out = Vec::new();
        follow_reader_for_test(&mut reader, &mut out, false, 0, Duration::from_millis(1)).unwrap();
        crate::printed::set(crate::printed::Place::default());
        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains("On the list, but refused."), "{rendered}");
        let note = "No command to allow a blocked server is shown, because the log does not say whose run it was. Such a command could change another project.\n";
        assert_eq!(rendered.matches(note).count(), 1, "{rendered}");
        assert_eq!(rendered.replacen(note, "", 1), expected);
    }

    #[test]
    fn never_prints_half_a_line_and_handles_cut_line_in_text_and_json() {
        let dir = test_dir();
        let paths = SandyardPaths::with_base(&dir.path().canonicalize().unwrap());
        let mut writer = open_run_log(&paths, &RunId::new("run-1").unwrap()).unwrap();
        record_event(&mut writer, sample_start()).unwrap();
        let start_bytes = fs::read(&writer.path).unwrap();
        record_event(
            &mut writer,
            LogEvent::Connection {
                time: Timestamp::from_unix_ms(10),
                source: EventSource::Nono,
                host: "cut.example".to_owned(),
                port: 443,
                decision: ConnectionDecision::Blocked,
                rule: "nono".to_owned(),
                address: None,
                bytes_sent: 0,
                bytes_received: 0,
                count: 1,
            },
        )
        .unwrap();
        let with_conn = fs::read(&writer.path).unwrap();
        let conn_line = &with_conn[start_bytes.len()..];
        let half = conn_line.len() / 2;

        record_event(
            &mut writer,
            LogEvent::End {
                time: Timestamp::from_unix_ms(20),
                reason: EndReason::CommandExited,
                memory_cause: None,
                memory_unwritten: None,
                exit_code: Some(0),
                nono_audit: NonoAuditStatus::Intact,
            },
        )
        .unwrap();
        let all = fs::read(&writer.path).unwrap();
        let end_line = &all[with_conn.len()..];

        struct ChannelReader {
            rx: mpsc::Receiver<Vec<u8>>,
            buf: Vec<u8>,
        }
        impl Read for ChannelReader {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                while self.buf.is_empty() {
                    match self.rx.try_recv() {
                        Ok(more) => self.buf.extend_from_slice(&more),
                        Err(mpsc::TryRecvError::Empty) | Err(mpsc::TryRecvError::Disconnected) => {
                            return Ok(0);
                        }
                    }
                }
                let n = out.len().min(self.buf.len());
                out[..n].copy_from_slice(&self.buf.drain(..n).collect::<Vec<_>>());
                Ok(n)
            }
        }
        impl FollowSource for ChannelReader {}

        struct SharedOut(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl Output for SharedOut {}
        impl Write for SharedOut {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let (tx, rx) = mpsc::channel();
        tx.send(start_bytes.clone()).unwrap();
        tx.send(conn_line[..half].to_vec()).unwrap();
        let shared = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let out_handle = SharedOut(shared.clone());
        let handle = thread::spawn(move || {
            let mut r = ChannelReader {
                rx,
                buf: Vec::new(),
            };
            let mut w = out_handle;
            follow_reader_for_test(&mut r, &mut w, true, 0, Duration::from_millis(5)).unwrap();
        });

        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let s = String::from_utf8(shared.lock().unwrap().clone()).unwrap();
            if s.lines().count() == 1 {
                assert!(s.contains("\"start\""));
                assert!(!s.contains("cut.example"), "half line leaked: {s}");
                break;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        }
        thread::sleep(Duration::from_millis(30));
        assert_eq!(
            String::from_utf8(shared.lock().unwrap().clone())
                .unwrap()
                .lines()
                .count(),
            1
        );

        tx.send(conn_line[half..].to_vec()).unwrap();
        tx.send(end_line.to_vec()).unwrap();
        handle.join().unwrap();

        let validator = schema_validator();
        let emitted = String::from_utf8(shared.lock().unwrap().clone()).unwrap();
        let lines: Vec<_> = emitted.lines().collect();
        assert_eq!(lines.len(), 3, "{emitted}");
        for line in lines {
            let v: Value = serde_json::from_str(line).unwrap();
            assert!(validator.is_valid(&v));
        }

        // Case 2: a line cut mid-way and terminated by `\n` (damaged), followed by `End`.
        let damaged = [&start_bytes[..], &conn_line[..half], b"\n", end_line].concat();
        for json_mode in [false, true] {
            let mut r = PieceReader {
                chunks: VecDeque::from([damaged.clone()]),
            };
            let mut out = Vec::new();
            follow_reader_for_test(&mut r, &mut out, json_mode, 0, Duration::from_millis(1))
                .unwrap();
            let text = String::from_utf8(out).unwrap();
            if json_mode {
                let lines: Vec<_> = text.lines().collect();
                assert_eq!(lines.len(), 3, "{text}");
                let notice: Value = serde_json::from_str(lines[1]).unwrap();
                assert_eq!(notice["event"], "notice");
                assert!(
                    notice["message"]
                        .as_str()
                        .unwrap()
                        .contains("Line 2 is damaged. It is ignored.")
                );
                for l in lines {
                    let v: Value = serde_json::from_str(l).unwrap();
                    assert!(validator.is_valid(&v));
                }
            } else {
                assert!(text.contains("Not believed: Line 2 is damaged. It is ignored.\n"));
                assert!(text.contains("  end    command-exited"));
            }
        }
    }

    /// Ensures `believed()`'s escaping and length checks are actively enforced and turn red if
    /// removed.
    #[test]
    fn rejects_unescaped_control_bidi_and_oversized_text_lines() {
        let dir = test_dir();
        let paths = SandyardPaths::with_base(&dir.path().canonicalize().unwrap());
        let mut writer = open_run_log(&paths, &RunId::new("run-1").unwrap()).unwrap();
        record_event(&mut writer, sample_start()).unwrap();
        let start_bytes = fs::read(&writer.path).unwrap();
        record_event(
            &mut writer,
            LogEvent::End {
                time: Timestamp::from_unix_ms(20),
                reason: EndReason::CommandExited,
                memory_cause: None,
                memory_unwritten: None,
                exit_code: Some(0),
                nono_audit: NonoAuditStatus::Intact,
            },
        )
        .unwrap();
        let all = fs::read(&writer.path).unwrap();
        let end_line = &all[start_bytes.len()..];

        let raw_ctrl = serde_json::to_vec(&LogEvent::Connection {
            time: Timestamp::from_unix_ms(5),
            source: EventSource::Nono,
            host: "evil\x1b]0;title\x07\u{0085}\u{202e}.example".to_owned(),
            port: 443,
            decision: ConnectionDecision::Blocked,
            rule: "nono".to_owned(),
            address: None,
            bytes_sent: 0,
            bytes_received: 0,
            count: 1,
        })
        .unwrap();
        let too_long = serde_json::to_vec(&LogEvent::Connection {
            time: Timestamp::from_unix_ms(6),
            source: EventSource::Nono,
            host: "x".repeat(200),
            port: 443,
            decision: ConnectionDecision::Blocked,
            rule: "nono".to_owned(),
            address: None,
            bytes_sent: 0,
            bytes_received: 0,
            count: 1,
        })
        .unwrap();

        let bytes = [
            &start_bytes[..],
            &raw_ctrl,
            b"\n",
            &too_long,
            b"\n",
            end_line,
        ]
        .concat();

        let mut text_reader = PieceReader {
            chunks: VecDeque::from([bytes.clone()]),
        };
        let mut text_out = Vec::new();
        follow_reader_for_test(
            &mut text_reader,
            &mut text_out,
            false,
            0,
            Duration::from_millis(1),
        )
        .unwrap();
        let text = String::from_utf8(text_out).unwrap();
        assert!(text.contains("Not believed: Line 2 is damaged. It is ignored.\n"));
        assert!(text.contains("Not believed: Line 3 is damaged. It is ignored.\n"));
        assert!(!text.contains("evil") && !text.contains('\x1b') && !text.contains('\u{202e}'));

        let validator = schema_validator();
        let mut json_reader = PieceReader {
            chunks: VecDeque::from([bytes]),
        };
        let mut json_out = Vec::new();
        follow_reader_for_test(
            &mut json_reader,
            &mut json_out,
            true,
            0,
            Duration::from_millis(1),
        )
        .unwrap();
        let json_str = String::from_utf8(json_out).unwrap();
        let lines: Vec<_> = json_str.lines().collect();
        assert_eq!(lines.len(), 4, "{json_str}");
        assert!(!json_str.contains("\"connection\""));
        for l in lines {
            let v: Value = serde_json::from_str(l).unwrap();
            assert!(validator.is_valid(&v));
        }
    }

    #[test]
    fn broken_pipe_stops_cleanly_without_error() {
        struct Broken;
        impl Output for Broken {}
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::from(ErrorKind::BrokenPipe))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let dir = test_dir();
        let paths = SandyardPaths::with_base(&dir.path().canonicalize().unwrap());
        let mut writer = open_run_log(&paths, &RunId::new("run-1").unwrap()).unwrap();
        record_event(&mut writer, sample_start()).unwrap();
        let bytes = fs::read(&writer.path).unwrap();
        for json_mode in [false, true] {
            let mut r = PieceReader {
                chunks: VecDeque::from([bytes.clone()]),
            };
            follow_reader_for_test(&mut r, &mut Broken, json_mode, 0, Duration::from_secs(60))
                .unwrap();
        }
    }

    #[test]
    fn refuses_symlink_hardlink_and_missing_log() {
        let dir = test_dir();
        let paths = SandyardPaths::with_base(&dir.path().canonicalize().unwrap());
        let mut writer = open_run_log(&paths, &RunId::new("real").unwrap()).unwrap();
        record_event(&mut writer, sample_start()).unwrap();
        drop(writer);

        let missing = RunId::new("missing").unwrap();
        assert_eq!(
            run_follow_command(&paths, None, None, Some(&missing), false)
                .unwrap_err()
                .code,
            "no-log"
        );

        let link = paths.run_log_path(&RunId::new("linked").unwrap());
        symlink(paths.run_log_path(&RunId::new("real").unwrap()), &link).unwrap();
        assert_eq!(
            run_follow_command(
                &paths,
                None,
                None,
                Some(&RunId::new("linked").unwrap()),
                false
            )
            .unwrap_err()
            .code,
            "unsafe-folder"
        );

        let hard = paths.run_log_path(&RunId::new("hard").unwrap());
        fs::hard_link(paths.run_log_path(&RunId::new("real").unwrap()), &hard).unwrap();
        assert_eq!(
            run_follow_command(
                &paths,
                None,
                None,
                Some(&RunId::new("hard").unwrap()),
                false
            )
            .unwrap_err()
            .code,
            "unsafe-folder"
        );
    }

    #[test]
    fn waits_for_delayed_start_and_reports_strange_files() {
        let dir = test_dir();
        let paths = SandyardPaths::with_base(&dir.path().canonicalize().unwrap());
        let mut writer = open_run_log(&paths, &RunId::new("delayed").unwrap()).unwrap();
        record_event(&mut writer, sample_start()).unwrap();
        record_event(
            &mut writer,
            LogEvent::ServerAllowed {
                time: Timestamp::from_unix_ms(15),
                host: "extra.example".to_owned(),
                port: 443,
                until_stop: false,
            },
        )
        .unwrap();
        record_event(
            &mut writer,
            LogEvent::ServerDenied {
                time: Timestamp::from_unix_ms(16),
                host: "extra.example".to_owned(),
                port: 443,
                cut: 1,
                reason: None,
            },
        )
        .unwrap();
        record_event(
            &mut writer,
            LogEvent::End {
                time: Timestamp::from_unix_ms(20),
                reason: EndReason::CommandExited,
                memory_cause: None,
                memory_unwritten: None,
                exit_code: Some(0),
                nono_audit: NonoAuditStatus::Intact,
            },
        )
        .unwrap();

        let expected = show(&read_run_log(&writer.path).unwrap());
        let raw = fs::read(&writer.path).unwrap();
        let half = raw.len() / 2;
        let mut reader = PieceReader {
            chunks: VecDeque::from([
                Vec::new(),
                Vec::new(),
                raw[..half].to_vec(),
                Vec::new(),
                raw[half..].to_vec(),
            ]),
        };
        let mut out = Vec::new();
        follow_reader_for_test(&mut reader, &mut out, false, 2, Duration::from_millis(1)).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with(&expected), "{text}");
        assert!(text.contains(
            "Not believed: 2 files in the folder of the logs do not say whose run they belong to."
        ));
    }

    /// Finding 3: a 2 MiB unterminated line must drop past `MAX_LINE_BYTES` with one short note,
    /// keep memory bounded, scan in linear time, and resynchronise at the next `\n`.
    #[test]
    fn oversized_unterminated_line_drops_fast_and_resynchronises() {
        let dir = test_dir();
        let paths = SandyardPaths::with_base(&dir.path().canonicalize().unwrap());
        let mut writer = open_run_log(&paths, &RunId::new("long").unwrap()).unwrap();
        record_event(&mut writer, sample_start()).unwrap();
        let start_bytes = fs::read(&writer.path).unwrap();
        record_event(
            &mut writer,
            LogEvent::End {
                time: Timestamp::from_unix_ms(20),
                reason: EndReason::CommandExited,
                memory_cause: None,
                memory_unwritten: None,
                exit_code: Some(0),
                nono_audit: NonoAuditStatus::Intact,
            },
        )
        .unwrap();
        let all = fs::read(&writer.path).unwrap();
        let end_line = &all[start_bytes.len()..];

        let mut huge = Vec::with_capacity((2 << 20) + 1024);
        huge.extend_from_slice(&start_bytes);
        huge.extend(std::iter::repeat_n(b'a', 2 << 20));
        huge.push(b'\n');
        huge.extend_from_slice(end_line);

        let started = Instant::now();
        let mut reader = PieceReader {
            chunks: huge.chunks(READ_CHUNK).map(|c| c.to_vec()).collect(),
        };
        let mut out = Vec::new();
        follow_reader_for_test(&mut reader, &mut out, false, 0, Duration::from_millis(1)).unwrap();
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(1),
            "2 MiB line took too long: {elapsed:?}"
        );
        let text = String::from_utf8(out).unwrap();
        assert_eq!(
            text.matches("Not believed: Line 2 is too long. It is ignored.\n")
                .count(),
            1,
            "{text}"
        );
        assert!(text.contains("  end    command-exited, exit code 0\n"));

        // Also verify an unterminated 2 MiB line emits its note immediately before any `\n` arrives,
        // when the run ends without an end record.
        let mut unterminated = Vec::with_capacity((2 << 20) + 512);
        unterminated.extend_from_slice(&start_bytes);
        unterminated.extend(std::iter::repeat_n(b'b', 2 << 20));
        let mut reader2 = PieceReader {
            chunks: unterminated
                .chunks(READ_CHUNK)
                .map(|c| c.to_vec())
                .collect(),
        };
        let mut out2 = Vec::new();
        struct AfterTwoChecks(usize);
        impl RunMonitor for AfterTwoChecks {
            fn status(&mut self) -> RunStatus {
                self.0 += 1;
                if self.0 >= 2 {
                    RunStatus::Ended
                } else {
                    RunStatus::Alive
                }
            }
        }
        follow_source(
            &mut reader2,
            &mut out2,
            true,
            0,
            Duration::from_millis(1),
            Duration::from_millis(5),
            Duration::from_millis(10),
            &mut AfterTwoChecks(0),
        )
        .unwrap();
        let json_out = String::from_utf8(out2).unwrap();
        let lines: Vec<_> = json_out.lines().collect();
        assert_eq!(lines.len(), 3, "{json_out}");
        assert!(
            lines[1].contains("\"notice\"")
                && lines[1].contains("Line 2 is too long. It is ignored.")
        );
        assert!(
            lines[2].contains("\"notice\"") && lines[2].contains("ended without an end record")
        );
    }

    /// Finding 2: if the log shrinks (for example after `LogWriter::set_len`), `follow` must discard
    /// the stale partial line, seek back to the last complete line boundary, and read the next
    /// record cleanly.
    #[test]
    fn log_shrink_rewinds_and_reads_replacement_end_record() {
        let dir = test_dir();
        let paths = SandyardPaths::with_base(&dir.path().canonicalize().unwrap());
        let mut writer = open_run_log(&paths, &RunId::new("rewind").unwrap()).unwrap();
        record_event(&mut writer, sample_start()).unwrap();
        record_event(
            &mut writer,
            LogEvent::Connection {
                time: Timestamp::from_unix_ms(10),
                source: EventSource::Filter,
                host: "shop.example".to_owned(),
                port: 443,
                decision: ConnectionDecision::Allowed,
                rule: "on-list".to_owned(),
                address: Some("51.15.20.30".parse().unwrap()),
                bytes_sent: 10,
                bytes_received: 20,
                count: 1,
            },
        )
        .unwrap();
        let good_len = fs::metadata(&writer.path).unwrap().len();

        // Append 60 bytes of a partial connection line (no '\n').
        let mut appender = fs::OpenOptions::new()
            .append(true)
            .open(&writer.path)
            .unwrap();
        appender
            .write_all(br#"{"event":"connection","host":"stale-half-line.example","p"#)
            .unwrap();
        appender.flush().unwrap();

        let checked = open_log(&writer.path).unwrap();
        let file = File::open(checked.fd_path()).unwrap();
        let mut source = RealLogFile {
            file,
            path: writer.path.clone(),
            dev: checked.dev(),
            ino: checked.ino(),
        };

        let shared = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        struct SharedOut(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl Output for SharedOut {}
        impl Write for SharedOut {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let out_copy = SharedOut(shared.clone());
        struct AlwaysAlive;
        impl RunMonitor for AlwaysAlive {
            fn status(&mut self) -> RunStatus {
                RunStatus::Alive
            }
        }
        let (done_tx, done_rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            let mut out = out_copy;
            follow_source(
                &mut source,
                &mut out,
                false,
                0,
                Duration::from_millis(5),
                Duration::from_millis(20),
                Duration::from_millis(50),
                &mut AlwaysAlive,
            )
            .unwrap();
            let _ = done_tx.send(());
        });

        // Wait until Start + Connection1 have been emitted (meaning the 60-byte partial line was read too).
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let s = String::from_utf8(shared.lock().unwrap().clone()).unwrap();
            if s.contains("  allowed  shop.example, port 443.") {
                break;
            }
            assert!(Instant::now() < deadline, "{s}");
            thread::sleep(Duration::from_millis(5));
        }
        thread::sleep(Duration::from_millis(40));

        // Truncate back to `good_len` (rewinding the partial line), wait briefly, then append End.
        let trunc = fs::OpenOptions::new()
            .write(true)
            .open(&writer.path)
            .unwrap();
        trunc.set_len(good_len).unwrap();
        drop(trunc);
        thread::sleep(Duration::from_millis(40));

        let end_json = serde_json::to_string(&LogEvent::End {
            time: Timestamp::from_unix_ms(30),
            reason: EndReason::CommandExited,
            memory_cause: None,
            memory_unwritten: None,
            exit_code: Some(0),
            nono_audit: NonoAuditStatus::Intact,
        })
        .unwrap()
            + "\n";
        let mut end_appender = fs::OpenOptions::new()
            .append(true)
            .open(&writer.path)
            .unwrap();
        end_appender.write_all(end_json.as_bytes()).unwrap();
        end_appender.flush().unwrap();

        done_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("follow hung after log shrink");
        handle.join().unwrap();
        let text = String::from_utf8(shared.lock().unwrap().clone()).unwrap();
        assert!(!text.contains("Not believed:"), "{text}");
        assert!(!text.contains("stale-half-line"), "{text}");
        assert!(
            text.contains("  end    command-exited, exit code 0\n"),
            "{text}"
        );
    }

    #[test]
    fn waits_through_end_grace_for_delayed_end_record_and_notes_when_missing() {
        struct ImmediateEnded;
        impl RunMonitor for ImmediateEnded {
            fn status(&mut self) -> RunStatus {
                RunStatus::Ended
            }
        }
        struct SharedReader {
            rx: mpsc::Receiver<Vec<u8>>,
            buf: Vec<u8>,
        }
        impl Read for SharedReader {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                while self.buf.is_empty() {
                    match self.rx.try_recv() {
                        Ok(more) => self.buf.extend_from_slice(&more),
                        Err(mpsc::TryRecvError::Empty | mpsc::TryRecvError::Disconnected) => {
                            return Ok(0);
                        }
                    }
                }
                let n = out.len().min(self.buf.len());
                out[..n].copy_from_slice(&self.buf.drain(..n).collect::<Vec<_>>());
                Ok(n)
            }
        }
        impl FollowSource for SharedReader {}

        let start_bytes = serde_json::to_vec(&sample_start()).unwrap();
        let start_line = [start_bytes.as_slice(), b"\n"].concat();
        let end_bytes = serde_json::to_vec(&LogEvent::End {
            time: Timestamp::from_unix_ms(30),
            reason: EndReason::SupervisorError,
            memory_cause: None,
            memory_unwritten: None,
            exit_code: None,
            nono_audit: NonoAuditStatus::Unavailable {
                detail: "The supervisor of the yard was killed.".to_owned(),
            },
        })
        .unwrap();
        let end_line = [end_bytes.as_slice(), b"\n"].concat();
        let validator = schema_validator();

        // Case 1: `RunMonitor` says `Ended` right away while `End` arrives 200 ms later.
        for json_mode in [false, true] {
            let (tx, rx) = mpsc::channel();
            tx.send(start_line.clone()).unwrap();
            let end_to_send = end_line.clone();
            let appender = thread::spawn(move || {
                thread::sleep(Duration::from_millis(200));
                let _ = tx.send(end_to_send);
            });

            let mut reader = SharedReader {
                rx,
                buf: Vec::new(),
            };
            let mut out = Vec::new();
            follow_source(
                &mut reader,
                &mut out,
                json_mode,
                0,
                Duration::from_millis(10),
                Duration::from_millis(20),
                END_RECORD_GRACE,
                &mut ImmediateEnded,
            )
            .unwrap();
            appender.join().unwrap();

            let s = String::from_utf8(out).unwrap();
            assert!(!s.contains("ended without an end record"), "{s}");
            if json_mode {
                let lines: Vec<_> = s.lines().collect();
                assert_eq!(lines.len(), 2, "{s}");
                let v: Value = serde_json::from_str(lines[1]).unwrap();
                assert_eq!(v["event"], "end");
                assert_eq!(v["reason"], "supervisor-error");
                assert!(validator.is_valid(&v));
            } else {
                assert!(s.contains("  end    supervisor-error\n"), "{s}");
            }
        }

        // Case 2: `End` never arrives within grace -> emits the missing-end notice.
        for json_mode in [false, true] {
            let mut reader = PieceReader {
                chunks: VecDeque::from([start_line.clone()]),
            };
            let mut out = Vec::new();
            follow_source(
                &mut reader,
                &mut out,
                json_mode,
                0,
                Duration::from_millis(10),
                Duration::from_millis(20),
                Duration::from_millis(80),
                &mut ImmediateEnded,
            )
            .unwrap();
            let s = String::from_utf8(out).unwrap();
            assert!(s.contains("ended without an end record"), "{s}");
            if json_mode {
                let lines: Vec<_> = s.lines().collect();
                assert_eq!(lines.len(), 2, "{s}");
                let v: Value = serde_json::from_str(lines[1]).unwrap();
                assert_eq!(v["event"], "notice");
                assert!(validator.is_valid(&v));
            }
        }
    }

    #[test]
    fn drains_end_record_when_log_is_deleted_and_handles_max_bytes_and_strange_notice() {
        let dir = test_dir();
        let paths = SandyardPaths::with_base(&dir.path().canonicalize().unwrap());
        let mut writer = open_run_log(&paths, &RunId::new("deleted-with-end").unwrap()).unwrap();
        record_event(&mut writer, sample_start()).unwrap();
        let log_path = writer.path.clone();

        let checked = open_log(&log_path).unwrap();
        let file = File::open(checked.fd_path()).unwrap();
        let inner = RealLogFile {
            file,
            path: log_path.clone(),
            dev: checked.dev(),
            ino: checked.ino(),
        };

        // Append `End` and unlink the log only after follow reaches idle at EOF, so
        // `FileStatus::Deleted` is genuinely entered and drains the held FD.
        struct DeleteAndAppendOnCheck {
            inner: RealLogFile,
            writer: Option<(crate::log::LogWriter, PathBuf)>,
        }
        impl Read for DeleteAndAppendOnCheck {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.inner.read(buf)
            }
        }
        impl FollowSource for DeleteAndAppendOnCheck {
            fn current_len(&self) -> SandyardResult<Option<u64>> {
                self.inner.current_len()
            }
            fn check_file(&mut self) -> SandyardResult<FileStatus> {
                if let Some((mut writer, log_path)) = self.writer.take() {
                    record_event(
                        &mut writer,
                        LogEvent::End {
                            time: Timestamp::from_unix_ms(20),
                            reason: EndReason::CommandExited,
                            memory_cause: None,
                            memory_unwritten: None,
                            exit_code: Some(0),
                            nono_audit: NonoAuditStatus::Intact,
                        },
                    )
                    .unwrap();
                    drop(writer);
                    fs::remove_file(log_path).unwrap();
                }
                self.inner.check_file()
            }
            fn seek_to(&mut self, pos: u64) -> SandyardResult<()> {
                self.inner.seek_to(pos)
            }
        }
        struct AlwaysAlive;
        impl RunMonitor for AlwaysAlive {
            fn status(&mut self) -> RunStatus {
                RunStatus::Alive
            }
        }
        let mut source = DeleteAndAppendOnCheck {
            inner,
            writer: Some((writer, log_path)),
        };
        let mut out = Vec::new();
        follow_source(
            &mut source,
            &mut out,
            false,
            0,
            Duration::from_millis(5),
            Duration::from_millis(10),
            Duration::from_millis(10),
            &mut AlwaysAlive,
        )
        .unwrap();
        assert!(source.writer.is_none());
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains("  end    command-exited, exit code 0\n"), "{s}");

        // `strange > 0` and extra ignored lines in `--json` emit schema-valid `"notice"` records.
        let validator = schema_validator();
        let start_line = serde_json::to_vec(&sample_start()).unwrap();
        let mut many_bad = [start_line.as_slice(), b"\n"].concat();
        for _ in 0..(MAX_PROBLEMS + 2) {
            many_bad.extend_from_slice(b"bad\n");
        }
        many_bad.extend_from_slice(&serde_json::to_vec(&dummy_end()).unwrap());
        many_bad.push(b'\n');
        let mut bad_reader = PieceReader {
            chunks: VecDeque::from([many_bad]),
        };
        let mut bad_out = Vec::new();
        follow_reader_for_test(
            &mut bad_reader,
            &mut bad_out,
            true,
            3,
            Duration::from_millis(1),
        )
        .unwrap();
        let bad_json = String::from_utf8(bad_out).unwrap();
        let bad_lines: Vec<_> = bad_json.lines().collect();
        assert_eq!(bad_lines.len(), 1 + MAX_PROBLEMS + 1 + 2, "{bad_json}");
        assert!(
            bad_lines[MAX_PROBLEMS + 2].contains("\"notice\"")
                && bad_lines[MAX_PROBLEMS + 2].contains("2 more lines")
        );
        assert!(
            bad_lines[MAX_PROBLEMS + 3].contains("\"notice\"")
                && bad_lines[MAX_PROBLEMS + 3].contains("3 files in the folder")
        );
        for l in bad_lines {
            let v: Value = serde_json::from_str(l).unwrap();
            assert!(validator.is_valid(&v));
        }

        // Hit the 16 MiB cap inside `drain()` deterministically when `RunMonitor` triggers `Ended`.
        let triggered = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        struct DrainCapSource {
            triggered: std::sync::Arc<std::sync::atomic::AtomicBool>,
            start: Vec<u8>,
        }
        impl Read for DrainCapSource {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if !self.start.is_empty() {
                    let n = buf.len().min(self.start.len());
                    buf[..n].copy_from_slice(&self.start.drain(..n).collect::<Vec<_>>());
                    return Ok(n);
                }
                if !self.triggered.load(std::sync::atomic::Ordering::Relaxed) {
                    return Err(io::Error::from(ErrorKind::WouldBlock));
                }
                let n = buf.len();
                buf[..n].fill(b'a');
                Ok(n)
            }
        }
        impl FollowSource for DrainCapSource {}
        struct EndedTrigger(std::sync::Arc<std::sync::atomic::AtomicBool>);
        impl RunMonitor for EndedTrigger {
            fn status(&mut self) -> RunStatus {
                self.0.store(true, std::sync::atomic::Ordering::Relaxed);
                RunStatus::Ended
            }
        }
        let mut cap_source = DrainCapSource {
            triggered: triggered.clone(),
            start: [serde_json::to_vec(&sample_start()).unwrap(), b"\n".to_vec()].concat(),
        };
        let mut cap_out = Vec::new();
        follow_source(
            &mut cap_source,
            &mut cap_out,
            true,
            0,
            Duration::from_millis(1),
            Duration::from_millis(5),
            Duration::from_millis(50),
            &mut EndedTrigger(triggered),
        )
        .unwrap();
        let cap_text = String::from_utf8(cap_out).unwrap();
        assert!(
            cap_text.contains("\"notice\"")
                && cap_text
                    .contains("The file is larger than any log, so only its beginning was read."),
            "{cap_text}"
        );
        for l in cap_text.lines() {
            let v: Value = serde_json::from_str(l).unwrap();
            assert!(validator.is_valid(&v));
        }
    }

    /// The start line survived, but the yard and runtime folder did not.
    #[test]
    fn follow_of_a_run_with_only_its_log_left_asks_the_service() {
        let dir = test_dir();
        let paths = SandyardPaths::with_base(&dir.path().canonicalize().unwrap());
        let run = RunId::new("run-1").unwrap();
        let mut writer = open_run_log(&paths, &run).unwrap();
        record_event(&mut writer, sample_start()).unwrap();
        drop(writer);
        let log = crate::log::read_run_log(&paths.run_log_path(&run)).unwrap();
        let [LogEvent::Start { yard, run_id, .. }] = &log.events[..] else {
            panic!("expected just the start");
        };
        let mut tracker = RunTracker::new(paths, None, None, Some(run.clone()));
        tracker.on_start(yard, run_id);
        let deadline = Instant::now() + Duration::from_secs(5);
        let absent = |_: &Path| panic!("there is no yard");
        while tracker.status_with(absent, |_| Some(true)) != RunStatus::Alive {
            assert!(Instant::now() < deadline, "the service was never asked");
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(tracker.status_with(absent, |_| None), RunStatus::Unknown);
        let status = tracker.status_with(absent, |id| {
            assert_eq!(id, &run);
            Some(false)
        });
        assert_eq!(status, RunStatus::Ended);
    }

    #[test]
    fn follow_bounds_silence_only_when_the_run_and_its_records_are_missing() {
        struct Seen(RunTracker, Option<bool>);
        impl RunMonitor for Seen {
            fn on_data(&mut self) {
                self.0.on_data();
            }
            fn on_start(&mut self, yard: &YardId, run: &RunId) {
                self.0.on_start(yard, run);
            }
            fn before_advice(&mut self) {
                self.0.before_advice();
            }
            fn status(&mut self) -> RunStatus {
                self.0.status_with(|_| unreachable!(), |_| self.1)
            }
        }
        let dir = test_dir();
        let paths = SandyardPaths::with_base(dir.path());
        let run = RunId::new("run-1").unwrap();
        let follow = |service, json| {
            let mut tracker = RunTracker::new(paths.clone(), None, None, Some(run.clone()));
            tracker.started -= ACTIVE_LOG_WAIT;
            let line = |event| {
                let mut bytes = serde_json::to_vec(&event).unwrap();
                bytes.push(b'\n');
                bytes
            };
            // A finite input keeps the test itself from hanging if every idle check waits.
            let mut chunks = VecDeque::from([line(sample_start())]);
            chunks.extend(std::iter::repeat_n(vec![], 20));
            chunks.push_back(line(dummy_end()));
            let mut out = Vec::new();
            let result = follow_source(
                &mut PieceReader { chunks },
                &mut out,
                json,
                0,
                Duration::ZERO,
                Duration::ZERO,
                Duration::ZERO,
                &mut Seen(tracker, service),
            );
            (result, String::from_utf8(out).unwrap())
        };
        let (result, text) = follow(Some(true), true);
        result.unwrap();
        assert!(text.contains(r#""event":"end""#), "{text}");
        let (result, text) = follow(Some(false), true);
        result.unwrap();
        assert!(text.contains("ended without an end record"), "{text}");

        // New data or a live service interrupts a string of unanswered checks.
        let mut tracker = RunTracker::new(paths.clone(), None, None, Some(run.clone()));
        tracker.on_start(&YardId::new("yard-1").unwrap(), &run);
        tracker.started -= ACTIVE_LOG_WAIT;
        let absent = |_: &Path| unreachable!();
        for _ in 0..3 {
            for _ in 1..UNANSWERED_LIMIT {
                assert_eq!(tracker.status_with(absent, |_| None), RunStatus::Unknown);
            }
            tracker.on_data();
            for _ in 1..UNANSWERED_LIMIT {
                assert_eq!(tracker.status_with(absent, |_| None), RunStatus::Unknown);
            }
            assert_eq!(
                tracker.status_with(absent, |_| Some(true)),
                RunStatus::Alive
            );
        }

        let (result, text) = follow(None, true);
        let refusal = result.unwrap_err();
        assert_eq!(refusal.code, "internal-error");
        let notice: Value = serde_json::from_str(text.lines().nth(1).unwrap()).unwrap();
        assert!(schema_validator().is_valid(&notice));
        assert_eq!(notice["event"], "notice");
        assert_eq!(notice["message"], refusal.message);
        assert!(
            refusal
                .message
                .contains("cannot tell whether the run has ended")
        );
        assert_eq!(follow(None, false).0.unwrap_err().message, refusal.message);

        // A run that is still starting has a recovery record even before its yard gets its name.
        ensure_private_dir(&paths.runtime_dir).unwrap();
        fs::write(paths.run_spec_path(&run).with_extension("stage"), "").unwrap();
        let (result, text) = follow(None, true);
        result.unwrap();
        assert!(text.contains(r#""event":"end""#), "{text}");
    }

    #[test]
    fn run_tracker_handles_empty_lock_and_staging_paths() {
        let dir = test_dir();
        let paths = SandyardPaths::with_base(&dir.path().canonicalize().unwrap());
        let yard_id = YardId::new("yard-1").unwrap();
        let run_id = RunId::new("run-1").unwrap();
        let other_run = RunId::new("run-other").unwrap();

        let mut tracker = RunTracker::new(
            paths.clone(),
            Some(dir.path().to_path_buf()),
            Some(yard_id.clone()),
            Some(run_id.clone()),
        );
        // Neither yard folder nor stage file exists yet -> Unknown.
        assert_eq!(tracker.status(), RunStatus::Unknown);

        // Only a clear answer of systemd proves the end of a deleted yard's run,
        // and before the first line not even that.
        let gone = |_: &Path| panic!("there is no yard");
        tracker.started = Instant::now();
        assert_eq!(
            tracker.status_with(gone, |_| Some(false)),
            RunStatus::Unknown
        );
        let mut deleted = RunTracker::new(
            paths.clone(),
            Some(dir.path().to_path_buf()),
            None,
            Some(run_id.clone()),
        );
        deleted.on_start(&yard_id, &run_id);
        for (service, expected) in [
            (None, RunStatus::Unknown),
            (Some(true), RunStatus::Unknown),
            (Some(false), RunStatus::Ended),
        ] {
            deleted.started = Instant::now();
            assert_eq!(deleted.status_with(gone, |_| service), expected);
        }

        // Staging folder marks `saw_real_run = true`; unit running keeps Alive, finished -> Ended.
        let stage_dir = paths.yards_dir.join(format!(".tmp-{yard_id}"));
        ensure_private_dir(&stage_dir).unwrap();
        assert_eq!(
            tracker.status_with(|_| Ok(None), |_| Some(true)),
            RunStatus::Alive
        );
        assert_eq!(
            tracker.status_with(|_| Ok(None), |_| Some(false)),
            RunStatus::Ended
        );

        // Existing yard dir: `Ok(None)` keeps `Alive` while systemd unit still runs, `Ended` once done.
        let yard_dir = paths.yard_dir(&yard_id);
        fs::rename(&stage_dir, &yard_dir).unwrap();
        fs::write(yard_dir.join(".lock"), b"").unwrap();
        assert_eq!(
            tracker.status_with(|_| Ok(None), |_| Some(true)),
            RunStatus::Alive
        );
        assert_eq!(
            tracker.status_with(|_| Ok(None), |_| Some(false)),
            RunStatus::Ended
        );
        assert_eq!(
            tracker.status_with(|_| Ok(None), |_| None),
            RunStatus::Ended
        );
        // Another run owning `.lock` -> Ended immediately; same run owning `.lock` -> Alive.
        assert_eq!(
            tracker.status_with(|_| Ok(Some(other_run)), |_| Some(true)),
            RunStatus::Ended
        );
        assert_eq!(
            tracker.status_with(|_| Ok(Some(run_id)), |_| Some(false)),
            RunStatus::Alive
        );
        assert_eq!(tracker.status(), RunStatus::Ended);
    }

    #[test]
    fn the_live_view_follows_the_until_stop_mark_through_all_four_rules() {
        let allowed = |host: &str, until_stop: bool| LogEvent::ServerAllowed {
            time: Timestamp::from_unix_ms(1),
            host: host.into(),
            port: 443,
            until_stop,
        };
        let mut formatter = TextFormatter::new();
        let start = formatter.format_event(sample_start());
        assert!(start.contains("servers  shop.example:443"), "{start}");

        // `until_stop: true` for a server that is not on the list: added and marked.
        let text = formatter.format_event(allowed("extra.example", true));
        assert!(
            text.contains("allow  extra.example, port 443, until this run stops."),
            "{text}"
        );
        assert!(
            text.contains(
                "Open only until this run stops: extra.example:443. This access ends when the run stops."
            ),
            "{text}"
        );
        // The run goes on: no end and nothing about nono's record, which only the real end has.
        let end = formatter.format_event(dummy_end());
        assert!(end.contains("record of nono: intact"), "{end}");
        assert!(!text.contains("  end  "), "{text}");
        assert!(!text.contains("record of nono"), "{text}");

        // An ordinary `allow` for a marked server: the mark goes, the server stays.
        let text = formatter.format_event(allowed("extra.example", false));
        assert!(
            text.contains("allow  extra.example, port 443, while the yard runs."),
            "{text}"
        );
        assert!(!text.contains("Open only until this run stops"), "{text}");

        // `until_stop: true` for a server already on the list without a mark: no mark.
        let text = formatter.format_event(allowed("shop.example", true));
        assert!(!text.contains("Open only until this run stops"), "{text}");

        // Marked again, then denied: the server and its mark go.
        let text = formatter.format_event(allowed("other.example", true));
        assert!(
            text.contains("Open only until this run stops: other.example:443."),
            "{text}"
        );
        let text = formatter.format_event(LogEvent::ServerDenied {
            time: Timestamp::from_unix_ms(2),
            host: "other.example".into(),
            port: 443,
            cut: 1,
            reason: None,
        });
        assert!(!text.contains("Open only until this run stops"), "{text}");
        // The denial is on the list no more: a later blocked decision says so.
        let text = formatter.format_event(LogEvent::Connection {
            time: Timestamp::from_unix_ms(3),
            source: EventSource::Nono,
            host: "other.example".into(),
            port: 443,
            decision: ConnectionDecision::Blocked,
            rule: "nono".into(),
            address: None,
            bytes_sent: 0,
            bytes_received: 0,
            count: 1,
        });
        assert!(text.contains("Not on the list."), "{text}");
    }

    #[test]
    fn follow_of_a_live_run_says_allow_opens_the_name_at_once() {
        let mut formatter = TextFormatter::new();
        let _ = formatter.format_event(sample_start());
        let _ = formatter.format_event(LogEvent::Access {
            time: Timestamp::from_unix_ms(2),
            live: true,
            variables: vec![],
            routes: vec![],
            ports: vec![],
            settings: None,
        });
        let text = formatter.format_event(LogEvent::Connection {
            time: Timestamp::from_unix_ms(3),
            source: EventSource::Filter,
            host: "other.example".into(),
            port: 443,
            decision: ConnectionDecision::Blocked,
            rule: "not-on-list".into(),
            address: None,
            bytes_sent: 0,
            bytes_received: 0,
            count: 1,
        });
        assert!(
            text.contains(
                "To allow it at once, while this --live yard runs: sandyard allow other.example"
            ),
            "{text}"
        );
        assert!(!text.contains("from the next start"), "{text}");
    }

    #[test]
    fn believed_rejects_memory_cause_on_non_memory_end() {
        let bogus = serde_json::to_vec(&LogEvent::End {
            time: Timestamp::from_unix_ms(2_000),
            reason: EndReason::StoppedByOwner,
            memory_cause: Some(crate::types::MemoryCause::OwnLimit),
            memory_unwritten: None,
            exit_code: None,
            nono_audit: NonoAuditStatus::Intact,
        })
        .unwrap();
        assert!(believed(&bogus).is_none());

        // Positive controls: non-memory end without cause, and memory end with cause.
        let plain_stop = serde_json::to_vec(&LogEvent::End {
            time: Timestamp::from_unix_ms(2_000),
            reason: EndReason::StoppedByOwner,
            memory_cause: None,
            memory_unwritten: None,
            exit_code: None,
            nono_audit: NonoAuditStatus::Intact,
        })
        .unwrap();
        assert!(believed(&plain_stop).is_some());

        let mem_end = serde_json::to_vec(&LogEvent::End {
            time: Timestamp::from_unix_ms(2_000),
            reason: EndReason::MemoryLimitExceeded,
            memory_cause: Some(crate::types::MemoryCause::OwnLimit),
            memory_unwritten: None,
            exit_code: None,
            nono_audit: NonoAuditStatus::Intact,
        })
        .unwrap();
        assert!(believed(&mem_end).is_some());
    }

    #[test]
    fn follow_ends_when_the_reader_of_its_pipe_has_gone_while_the_run_is_quiet() {
        use std::io::BufRead;
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
            mpsc,
        };

        struct SingleStartSource {
            data: Vec<u8>,
            pos: usize,
        }
        impl Read for SingleStartSource {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let left = &self.data[self.pos..];
                if left.is_empty() {
                    return Ok(0);
                }
                let n = left.len().min(buf.len());
                buf[..n].copy_from_slice(&left[..n]);
                self.pos += n;
                Ok(n)
            }
        }
        impl FollowSource for SingleStartSource {}

        struct AliveUntilStopped(Arc<AtomicBool>);
        impl RunMonitor for AliveUntilStopped {
            fn status(&mut self) -> RunStatus {
                if self.0.load(Ordering::Relaxed) {
                    RunStatus::Ended
                } else {
                    RunStatus::Alive
                }
            }
        }

        let mut start_line = serde_json::to_vec(&sample_start()).unwrap();
        start_line.push(b'\n');
        let (read_end, mut write_end) = io::pipe().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let (tx, rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            let mut source = SingleStartSource {
                data: start_line,
                pos: 0,
            };
            let mut monitor = AliveUntilStopped(stop_bg);
            let res = follow_source(
                &mut source,
                &mut write_end,
                true,
                0,
                Duration::from_millis(20),
                Duration::from_millis(50),
                Duration::ZERO,
                &mut monitor,
            );
            let _ = tx.send(res);
        });

        let mut reader = io::BufReader::new(read_end);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.contains("\"start\""), "{line}");
        // The control: while somebody reads, `follow` goes on with the quiet run.
        assert!(rx.recv_timeout(Duration::from_millis(200)).is_err());
        // Downstream reader exits (like `| head -n 1`) while the yard stays alive and idle.
        drop(reader);

        let waited = rx.recv_timeout(Duration::from_millis(600));
        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();
        assert!(
            waited.is_ok(),
            "follow_source hung after downstream pipe closed while the run stayed idle"
        );
    }

    /// `log --follow` names the project of the yard in the command that it prints when the yard records the run
    /// of the log's first line as running or as its last run, and the project that the yard records is still
    /// there. Both are asked again before each command, also after an earlier one was shown. So a yard that is
    /// being made, one that runs and one that has ended get it, and a project that is replaced meanwhile does
    /// not. Without proof, no command, and the reason once: after a damaged first line or a gone yard.
    #[test]
    fn follow_names_the_project_of_the_yard_or_no_command() {
        type Hook = Box<dyn FnOnce()>;
        /// Runs the next hook just before each advice, as the world changes while the run goes on.
        struct Ends(RunTracker, VecDeque<Option<Hook>>);
        impl RunMonitor for Ends {
            fn on_start(&mut self, yard: &YardId, run: &RunId) {
                self.0.on_start(yard, run);
            }
            fn before_advice(&mut self) {
                if let Some(Some(hook)) = self.1.pop_front() {
                    hook();
                }
                self.0.before_advice();
            }
            fn status(&mut self) -> RunStatus {
                RunStatus::Ended
            }
        }
        let dir = test_dir();
        let base = dir.path().canonicalize().unwrap();
        let paths = SandyardPaths::with_base(&base);
        let make = |name: &str| {
            let project = base.join(name);
            for part in [".git/objects", ".git/refs"] {
                fs::create_dir_all(project.join(part)).unwrap();
            }
            fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
            project
        };
        let line = |event: LogEvent| {
            let mut bytes = serde_json::to_vec(&event).unwrap();
            bytes.push(b'\n');
            bytes
        };
        let start = |run: &RunId, yard: &YardId| LogEvent::Start {
            time: Timestamp::now(),
            run_id: run.clone(),
            yard: yard.clone(),
            worktree_id: None,
            preset: None,
            version: "0.9.0".into(),
            allowed_servers: Vec::new(),
            limits: crate::types::YardLimits::default(),
            shared_cpu_quota_percent: None,
            rules_checksum: String::new(),
        };
        let blocked = line(LogEvent::Connection {
            time: Timestamp::now(),
            source: crate::types::EventSource::Nono,
            host: "api.example.com".into(),
            port: 443,
            decision: crate::types::ConnectionDecision::Blocked,
            rule: "not-on-list".into(),
            address: None,
            bytes_sent: 0,
            bytes_received: 0,
            count: 1,
        });
        // Two blocked servers, with a hook before each.
        let follow = |first: Vec<u8>, run: &RunId, hooks: [Option<Hook>; 2]| {
            crate::printed::set(crate::printed::Place::default());
            let chunks =
                VecDeque::from([first, blocked.clone(), blocked.clone(), line(dummy_end())]);
            let tracker = RunTracker::new(paths.clone(), None, None, Some(run.clone()));
            let mut out = Vec::new();
            let result = follow_source(
                &mut PieceReader { chunks },
                &mut out,
                false,
                0,
                Duration::ZERO,
                Duration::ZERO,
                Duration::ZERO,
                &mut Ends(tracker, VecDeque::from(hooks)),
            );
            crate::printed::set(crate::printed::Place::default());
            result.unwrap();
            String::from_utf8(out).unwrap()
        };
        let command = |project: &Path| {
            let root = crate::escape::shell_name(project.as_os_str().as_encoded_bytes());
            format!("sandyard allow api.example.com --project {root}\n")
        };
        let no_command =
            |why: &str| format!("No command to allow a blocked server is shown, because {why}.");

        // A yard that is being made: its run is recorded as running in the folder with the first name.
        let shop = make("shop");
        let identity = identify_project(&shop).unwrap();
        let yard = YardId::new("shop-1").unwrap();
        let (stage, lock) =
            crate::yards::acquire_yard(&paths, &identity, None, Some(&yard)).unwrap();
        let run = RunId::new("run-1").unwrap();
        let first = paths.yards_dir.join(format!(".tmp-{yard}"));
        assert!(first.is_dir());
        crate::yards::begin_run(&first, &lock, &run, &identity).unwrap();
        let text = follow(line(start(&run, &yard)), &run, [None, None]);
        assert_eq!(
            text.matches(&command(&shop)).count(),
            2,
            "being made: {text}"
        );
        // The same run in the yard with its own name.
        let layout = crate::yards::finalize_staging_yard(&stage).unwrap();
        let text = follow(line(start(&run, &yard)), &run, [None, None]);
        assert_eq!(text.matches(&command(&shop)).count(), 2, "running: {text}");
        assert!(!text.contains("No command"), "{text}");
        // Ended.
        crate::yards::end_run(&layout.yard_dir, &lock, &run).unwrap();
        let text = follow(line(start(&run, &yard)), &run, [None, None]);
        assert_eq!(text.matches(&command(&shop)).count(), 2, "ended: {text}");

        // The project is replaced after the first command: the second one is withheld.
        let aside = base.join("shop-old");
        let (from, to) = (shop.clone(), aside.clone());
        let replace: Hook = Box::new(move || {
            fs::rename(&from, &to).unwrap();
            for part in [".git/objects", ".git/refs"] {
                fs::create_dir_all(from.join(part)).unwrap();
            }
            fs::write(from.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        });
        let text = follow(line(start(&run, &yard)), &run, [None, Some(replace)]);
        assert_eq!(text.matches(&command(&shop)).count(), 1, "{text}");
        let why = no_command("its project is no longer in the folder that the yard records");
        assert_eq!(text.matches(&why).count(), 1, "{text}");
        fs::remove_dir_all(&shop).unwrap();
        fs::rename(&aside, &shop).unwrap();

        // A damaged first line proves nothing.
        let text = follow(b"{\"event\":\"start\",\n".to_vec(), &run, [None, None]);
        assert!(!text.contains("sandyard allow"), "{text}");
        let why = no_command("the log does not say whose run it was");
        assert_eq!(text.matches(&why).count(), 1, "{text}");

        drop(lock);
        fs::remove_dir_all(&layout.yard_dir).unwrap();
        let text = follow(line(start(&run, &yard)), &run, [None, None]);
        assert!(!text.contains("sandyard allow"), "{text}");
        let why = no_command("its yard is gone or cannot be read");
        assert_eq!(text.matches(&why).count(), 1, "{text}");
    }

    /// The text can name a command for each blocked server, so the yard is asked for before each. The JSON
    /// names none, and a run can have thousands of these lines, so there it is not asked at all.
    #[test]
    fn only_the_text_asks_for_the_yard_before_a_blocked_server() {
        struct Asked(usize);
        impl RunMonitor for Asked {
            fn before_advice(&mut self) {
                self.0 += 1;
            }
        }
        let blocked = |event: &LogEvent| {
            matches!(
                event,
                LogEvent::Connection {
                    decision: ConnectionDecision::Blocked,
                    ..
                }
            )
        };
        let mut events = vec![sample_start()];
        let all = all_valid_events();
        for _ in 0..3 {
            events.extend(all.iter().filter(|event| blocked(event)).cloned());
        }
        let expected = events.len() - 1;
        assert!(expected >= 3, "the control");
        events.push(dummy_end());
        for json in [false, true] {
            let lines = events.iter().map(|event| {
                let mut line = serde_json::to_vec(event).unwrap();
                line.push(b'\n');
                line
            });
            let mut source = PieceReader {
                chunks: lines.collect(),
            };
            let mut out = Vec::new();
            let mut asked = Asked(0);
            follow_source(
                &mut source,
                &mut out,
                json,
                0,
                Duration::ZERO,
                Duration::ZERO,
                Duration::ZERO,
                &mut asked,
            )
            .unwrap();
            assert_eq!(asked.0, if json { 0 } else { expected }, "json: {json}");
            let out = String::from_utf8(out).unwrap();
            if json {
                assert_eq!(out.lines().count(), events.len(), "{out}");
            }
        }
    }

    /// The look at the output while nothing comes: the write end of a pipe says that its reader has gone
    /// only after the reader has closed it. A file and a pipe that is still read never say so.
    #[test]
    fn the_look_at_the_output_sees_only_a_pipe_whose_reader_has_gone() {
        use std::os::fd::AsFd;
        let (reader, writer) = io::pipe().unwrap();
        assert!(
            !reader_is_gone(writer.as_fd()),
            "the control: somebody reads"
        );
        drop(reader);
        assert!(reader_is_gone(writer.as_fd()));
        let dir = test_dir();
        let file = File::create(dir.path().join("out")).unwrap();
        assert!(!reader_is_gone(file.as_fd()));
    }

    #[test]
    fn log_json_and_follow_json_validate_against_schema_with_replacement_char() {
        let dir = test_dir();
        let paths = SandyardPaths::with_base(dir.path());
        let run = RunId::new("run-fffd").unwrap();
        let mut writer = open_run_log(&paths, &run).unwrap();
        record_event(&mut writer, sample_start()).unwrap();
        record_event(
            &mut writer,
            LogEvent::Problem {
                time: Timestamp::from_unix_ms(2),
                message: "bad \u{fffd} and \u{fffc}".to_owned(),
            },
        )
        .unwrap();
        record_event(
            &mut writer,
            LogEvent::Connection {
                time: Timestamp::from_unix_ms(3),
                source: EventSource::Filter,
                host: "bad\u{fffd}.example".to_owned(),
                port: 443,
                decision: ConnectionDecision::Blocked,
                rule: "not-on-list".to_owned(),
                address: None,
                bytes_sent: 0,
                bytes_received: 0,
                count: 1,
            },
        )
        .unwrap();
        record_event(
            &mut writer,
            LogEvent::End {
                time: Timestamp::from_unix_ms(4),
                reason: EndReason::CommandExited,
                memory_cause: None,
                memory_unwritten: None,
                exit_code: Some(0),
                nono_audit: NonoAuditStatus::Intact,
            },
        )
        .unwrap();
        let log_path = writer.path.clone();
        drop(writer);

        let log_validator = schema_validator();
        let log_schema: Value =
            serde_json::from_str(include_str!("../docs/schema/log.json")).unwrap();
        let registry = jsonschema::Registry::new()
            .add("https://example.invalid/log.json", log_schema)
            .unwrap()
            .prepare()
            .unwrap();
        let summary_validator = jsonschema::options()
            .with_registry(&registry)
            .with_base_uri("https://example.invalid/summary.json")
            .build(&serde_json::from_str(include_str!("../docs/schema/summary.json")).unwrap())
            .unwrap();

        // Adjacent unseen code points stay forbidden in both name_text and other_text.
        for bad in ["\u{fffb}", "\u{fffe}", "\u{ffff}"] {
            let mut bad_problem: Value = serde_json::from_str(
                &to_line(&LogEvent::Problem {
                    time: Timestamp::from_unix_ms(2),
                    message: "ok".to_owned(),
                })
                .unwrap(),
            )
            .unwrap();
            bad_problem["message"] = json!(format!("bad {bad}"));
            assert!(!log_validator.is_valid(&bad_problem), "other_text: {bad:?}");
        }

        // 1. `sandyard log --follow --json` emits U+FFFD/U+FFFC events verbatim and matches log.json.
        let mut source = PieceReader {
            chunks: VecDeque::from([fs::read(&log_path).unwrap()]),
        };
        let mut follow_out = Vec::new();
        follow_reader_for_test(
            &mut source,
            &mut follow_out,
            true,
            0,
            Duration::from_millis(5),
        )
        .unwrap();
        let follow_text = String::from_utf8(follow_out).unwrap();
        let follow_lines: Vec<Value> = follow_text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(follow_lines.len(), 4, "{follow_text}");
        assert_eq!(follow_lines[1]["message"], "bad \u{fffd} and \u{fffc}");
        assert_eq!(follow_lines[2]["host"], "bad\u{fffd}.example");
        for (i, val) in follow_lines.iter().enumerate() {
            assert!(
                log_validator.is_valid(val),
                "follow --json line {i} rejected by docs/schema/log.json: {:?}",
                log_validator.iter_errors(val).collect::<Vec<_>>()
            );
        }

        // 2. `sandyard log --json` summary payload validates against docs/schema/summary.json.
        let log = crate::log::read_run_log(&log_path).unwrap();
        assert!(log.problems.is_empty(), "{:?}", log.problems);
        let events: Vec<Value> = log
            .events
            .iter()
            .map(|ev| {
                let mut v = json!(ev);
                v[VERSION_FIELD] = json!(SCHEMA_VERSION);
                v
            })
            .collect();
        let summary = json!({
            "schema_version": SCHEMA_VERSION,
            "error": null,
            "data": {
                "run_id": events[0]["run_id"],
                "yard": events[0]["yard"],
                "preset": events[0]["preset"],
                "start": events[0]["time"],
                "end": events[3]["time"],
                "reason": events[3]["reason"],
                "exit_code": events[3]["exit_code"],
                "problems": log.problems,
                "unbelieved_files": 0,
                "events": events,
            }
        });
        assert!(
            summary_validator.is_valid(&summary),
            "log --json summary rejected by docs/schema/summary.json: {:?}",
            summary_validator.iter_errors(&summary).collect::<Vec<_>>()
        );
    }

    #[test]
    fn believed_rejects_schema_invalid_start_fields() {
        let validator = schema_validator();
        let base: Value = serde_json::from_str(&to_line(&sample_start()).unwrap()).unwrap();
        assert!(validator.is_valid(&base), "positive control must pass");

        // Positive controls: a minimal v0.5-style Start line (without newer optional fields)
        // and a Start line right at the 102400 CPU quota cap must both stay believed.
        let legacy_start = json!({
            "event": "start",
            "time": "2025-12-15T01:02:03.456Z",
            "run_id": "run-old",
            "yard": "yard-1",
            "preset": null,
            "version": "0.5.0",
            "allowed_servers": [],
            "limits": {
                "memory_bytes": 1_073_741_824_u64,
                "max_processes": 128,
                "cpu_quota_percent": 102_400,
                "runtime_limit_secs": 3_600,
                "tmpfs_size_bytes": 67_108_864_u64
            },
            "rules_checksum": ""
        });
        let legacy_raw = serde_json::to_vec(&legacy_start).unwrap();
        assert!(
            believed(&legacy_raw).is_some(),
            "older-version Start line must stay believed"
        );
        let mut legacy_with_ver = legacy_start.clone();
        legacy_with_ver[VERSION_FIELD] = json!(SCHEMA_VERSION);
        assert!(validator.is_valid(&legacy_with_ver));

        let mut at_cap = base.clone();
        at_cap["limits"]["cpu_quota_percent"] = json!(102_400);
        at_cap["shared_cpu_quota_percent"] = json!(102_400);
        assert!(validator.is_valid(&at_cap));
        let mut at_cap_disk = at_cap;
        at_cap_disk.as_object_mut().unwrap().remove(VERSION_FIELD);
        assert!(believed(&serde_json::to_vec(&at_cap_disk).unwrap()).is_some());

        let mut empty_version = base.clone();
        empty_version["version"] = json!("");

        let mut empty_host = base.clone();
        empty_host["allowed_servers"] = json!([{"host": "", "port": 443}]);

        let mut huge_cpu = base.clone();
        huge_cpu["limits"]["cpu_quota_percent"] = json!(102_401);

        let mut huge_shared_cpu = base.clone();
        huge_shared_cpu["shared_cpu_quota_percent"] = json!(102_401);

        let dir = test_dir();
        for (label, case) in [
            ("empty version", empty_version),
            ("empty allowed_servers host", empty_host),
            ("cpu_quota_percent > 102400", huge_cpu),
            ("shared_cpu_quota_percent > 102400", huge_shared_cpu),
        ] {
            assert!(
                !validator.is_valid(&case),
                "schema must reject {label}: {case}"
            );
            let mut on_disk = case.clone();
            on_disk.as_object_mut().unwrap().remove(VERSION_FIELD);
            let raw = serde_json::to_vec(&on_disk).unwrap();

            assert!(
                believed(&raw).is_none(),
                "follow::believed accepted schema-invalid Start ({label}): {on_disk}"
            );

            // `log::read_run_log` marks the damaged Start line as a problem and emits no Start event.
            let mut line = raw;
            line.push(b'\n');
            let path = dir
                .path()
                .join(format!("{}.jsonl", label.replace(' ', "_")));
            fs::write(&path, &line).unwrap();
            let parsed = crate::log::read_run_log(&path).unwrap();
            assert!(
                !parsed.problems.is_empty() && parsed.events.is_empty(),
                "log::believed accepted schema-invalid Start ({label}): {on_disk}"
            );

            // `log --follow --json` never emits the damaged Start line as an event.
            let mut stream = line;
            stream.extend_from_slice(
                &serde_json::to_vec(&LogEvent::End {
                    time: Timestamp::from_unix_ms(2_000),
                    reason: EndReason::CommandExited,
                    memory_cause: None,
                    memory_unwritten: None,
                    exit_code: Some(0),
                    nono_audit: NonoAuditStatus::Intact,
                })
                .unwrap(),
            );
            stream.push(b'\n');
            let mut source = PieceReader {
                chunks: VecDeque::from([stream]),
            };
            let mut out = Vec::new();
            follow_reader_for_test(&mut source, &mut out, true, 0, Duration::from_millis(5))
                .unwrap();
            let out_text = String::from_utf8(out).unwrap();
            assert!(
                out_text.contains("\"event\":\"notice\"")
                    && out_text.contains("Line 1 is damaged. It is ignored.")
                    && !out_text.contains("\"event\":\"start\""),
                "follow --json emitted damaged Start ({label}): {out_text}"
            );
            for out_line in out_text.lines() {
                let parsed_line: Value = serde_json::from_str(out_line).unwrap();
                assert!(validator.is_valid(&parsed_line), "{out_line}");
            }
        }
    }
}
