//! `sandyard test`: run one command on the agent's last commit in a closed duplicate of a stopped
//! yard.

pub mod copy;
pub mod from_base;
mod output;
pub mod packages;
pub mod record;
pub mod report;
pub mod worth;

use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::panic::resume_unwind;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicUsize;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::budget::SLICE;
use crate::check::require_all_protections;
use crate::cli::{parse_run_overrides, resolve_project_dir};
use crate::folders::{anchor, child, error, pinned, refuse};
use crate::offline;
use crate::printed;
use crate::project_settings::{self, ApprovedSettings};
use crate::rules::{DENIALS_LOCK_WAIT, check_limits, reload_effective_rules};
use crate::run::{self, Service};
use crate::service::{run_cleanup_role, start_yard_service, write_start_spec};
use crate::siblings::Facts;
use crate::supervisor::closed::{Stated, start_message};
use crate::task::{MAX_OUTPUT_BYTES, TaskOutput, escape_stream_chunk, fixed_code};
use crate::terminal::{Heard, StopLine, WaitEvent, wait_for_output};
use crate::test::copy::TestCopy;
use crate::test::output::{Piece, Place, Row};
use crate::test::report::{
    TestEnd, TestReport, build_test_report, deliver_human_report, deliver_json_report,
    format_human_report,
};
use crate::types::{
    ProjectRules, REFUSAL_EXIT_CODE, Refusal, RefusalKind, Rules, RunId, RunOutcome, SandyardPaths,
    SandyardResult, ServiceSpec, YardId, YardLayout, YardLimits, duration,
};
use crate::yards;

/// Default maximum runtime of a test when `--time-limit` is omitted (30 minutes).
pub const DEFAULT_TIME_LIMIT_SECS: u64 = 30 * 60;

/// Maximum bytes read from `.git/HEAD` or a loose ref when verifying the commit after the gap.
const MAX_REF_BYTES: u64 = 512;
/// Maximum bytes read from `.git/packed-refs` when verifying the commit after the gap.
const MAX_PACKED_REFS_BYTES: u64 = 16 << 20;

/// Debug-only hook called right after `offline::test_copy_with_worth` returns and before the
/// launcher takes the yard lock back, so integration tests can deterministically mutate the yard
/// in that gap.
#[doc(hidden)]
#[cfg(debug_assertions)]
pub static AFTER_COPY: std::sync::OnceLock<fn(&Path, &YardId)> = std::sync::OnceLock::new();

/// Command-line arguments for `sandyard test`.
#[derive(Debug, clap::Args)]
pub struct TestArgs {
    /// The folder of your project. Without it, the current folder.
    #[arg(long, value_name = "FOLDER")]
    pub(crate) project: Option<PathBuf>,

    /// The name of the yard. Needed when the project has several.
    #[arg(long, value_name = "NAME", value_parser = crate::cli::yard_name)]
    yard: Option<YardId>,

    /// Limit the test service to this time, for example 30m or 45s (at most 30m when left out).
    /// The clock starts with the test service. Waiting for a slot and making the duplicate take extra time.
    #[arg(long)]
    time_limit: Option<String>,

    /// Put this file or folder of your base commit into the duplicate (may be repeated).
    #[arg(long, value_name = "PATH")]
    from_base: Vec<PathBuf>,

    /// Give one facts-only JSON report on standard output; test output goes into RUN.output.
    #[arg(long)]
    pub(crate) json: bool,

    /// The command to run in the test.
    #[arg(last = true, required = true, value_name = "COMMAND")]
    command: Vec<String>,
}

impl TestArgs {
    /// Checks command-line syntax without touching the filesystem or `HOME`, so invalid invocations
    /// stay ordinary CLI refusals even when pre-dispatch checks (`HOME`, WSL, own folder) refuse.
    pub(crate) fn check_cli_only(&self) -> SandyardResult<()> {
        if self.command.is_empty() {
            return Err(Refusal::new(
                RefusalKind::InvalidCommand,
                "Give a command to run after `--`.",
            )
            .with_hint("For example: sandyard test -- make test"));
        }
        let _ = parse_run_overrides(None, None, None, self.time_limit.clone())?;
        Ok(())
    }
}

/// The answer to everybody who wants to open something for a test that runs, or to join in.
pub(crate) fn always_closed(run: Option<&RunId>) -> Refusal {
    let refusal = Refusal::with_code(
        RefusalKind::InvalidCommand,
        "closed-test",
        "This run is a test, and a test is always closed. Nobody can open something for it or join in.",
    );
    match run {
        Some(run) => refusal.with_hint(format!("To end it: {}", printed::stop_run(run))),
        None => refusal,
    }
}

/// RAII guard restoring `run::set_nobody_reads` on drop.
struct QuietRun(bool);

impl QuietRun {
    fn new(silent: bool) -> Self {
        Self(run::set_nobody_reads(silent))
    }
}

impl Drop for QuietRun {
    fn drop(&mut self) {
        run::set_nobody_reads(self.0);
    }
}

/// Maximum bytes buffered on one unfinished line before `BarWriter` emits a cut `| ` line.
const MAX_BAR_LINE_BYTES: usize = 4096;
/// Maximum age of an unfinished line, even if no further output arrives.
const MAX_BAR_LINE_AGE: Duration = Duration::from_millis(500);

/// State of one stream inside [`BarWriter`].
struct StreamLine {
    pending: Vec<u8>,
    buf: String,
    started_at: Option<Instant>,
    broken: bool,
    write_error: bool,
}

impl StreamLine {
    fn new() -> Self {
        Self {
            pending: Vec::new(),
            buf: String::new(),
            started_at: None,
            broken: false,
            write_error: false,
        }
    }

    fn emit_line(&mut self, dest: &mut impl Write, wrote_any: &mut bool) {
        if self.broken {
            self.buf.clear();
            self.started_at = None;
            return;
        }
        let mut line = String::with_capacity(self.buf.len() + 3);
        line.push_str("| ");
        line.push_str(&self.buf);
        line.push('\n');
        self.buf.clear();
        self.started_at = None;
        *wrote_any = true;
        let res = dest.write_all(line.as_bytes()).and_then(|()| dest.flush());
        if let Err(err) = res {
            self.broken = true;
            if err.kind() != ErrorKind::BrokenPipe {
                self.write_error = true;
            }
        }
    }

    fn flush_partial(&mut self, dest: &mut impl Write, wrote_any: &mut bool) {
        if !self.buf.is_empty() {
            self.emit_line(dest, wrote_any);
        }
    }

    fn feed_escaped(
        &mut self,
        escaped: &str,
        dest: &mut impl Write,
        wrote_any: &mut bool,
        clock: &mut impl FnMut() -> Instant,
        flush_aged: bool,
    ) {
        if escaped.is_empty() || self.broken {
            return;
        }
        for ch in escaped.chars() {
            if ch == '\n' {
                self.emit_line(dest, wrote_any);
                if self.broken {
                    return;
                }
            } else {
                if self.buf.is_empty() {
                    self.started_at = Some(clock());
                }
                self.buf.push(ch);
                if self.buf.len() >= MAX_BAR_LINE_BYTES {
                    self.emit_line(dest, wrote_any);
                    if self.broken {
                        return;
                    }
                }
            }
        }
        if flush_aged
            && !self.buf.is_empty()
            && self
                .started_at
                .is_some_and(|at| clock().saturating_duration_since(at) >= MAX_BAR_LINE_AGE)
        {
            self.emit_line(dest, wrote_any);
        }
    }

    fn finish(&mut self, dest: &mut impl Write, wrote_any: &mut bool, now: Instant) {
        if self.broken {
            self.pending.clear();
            self.buf.clear();
            self.started_at = None;
            return;
        }
        let tail = escape_stream_chunk(&mut self.pending, &[], true);
        if !tail.is_empty() {
            let mut fixed = || now;
            self.feed_escaped(&tail, dest, wrote_any, &mut fixed, true);
        }
        self.flush_partial(dest, wrote_any);
    }
}

/// Coordinates both standard output and standard error of a test so every written line starts
/// with `| ` and ends with `\n`. Never leaves an open partial line on either stream, so mixing
/// stdout and stderr on a terminal or with `2>&1` can never put a test line bare at column 0.
pub(crate) struct BarWriter {
    out: StreamLine,
    err: StreamLine,
    wrote_any: bool,
}

impl BarWriter {
    pub(crate) fn new() -> Self {
        Self {
            out: StreamLine::new(),
            err: StreamLine::new(),
            wrote_any: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn write_chunk(
        &mut self,
        is_error: bool,
        bytes: &[u8],
        stdout: &mut impl Write,
        stderr: &mut impl Write,
    ) {
        self.write_chunk_with_clock(is_error, bytes, stdout, stderr, &mut Instant::now, true);
    }

    pub(crate) fn write_chunk_maybe_flush(
        &mut self,
        is_error: bool,
        bytes: &[u8],
        stdout: &mut impl Write,
        stderr: &mut impl Write,
        flush_aged: bool,
    ) {
        self.write_chunk_with_clock(
            is_error,
            bytes,
            stdout,
            stderr,
            &mut Instant::now,
            flush_aged,
        );
    }

    #[cfg(test)]
    fn write_chunk_at(
        &mut self,
        is_error: bool,
        bytes: &[u8],
        stdout: &mut impl Write,
        stderr: &mut impl Write,
        now: Instant,
    ) {
        let mut fixed = || now;
        self.write_chunk_with_clock(is_error, bytes, stdout, stderr, &mut fixed, true);
    }

    fn write_chunk_with_clock(
        &mut self,
        is_error: bool,
        bytes: &[u8],
        stdout: &mut impl Write,
        stderr: &mut impl Write,
        clock: &mut impl FnMut() -> Instant,
        flush_aged: bool,
    ) {
        if bytes.is_empty() {
            return;
        }
        if is_error {
            self.out.flush_partial(stdout, &mut self.wrote_any);
            if self.err.broken {
                return;
            }
            let escaped = escape_stream_chunk(&mut self.err.pending, bytes, false);
            self.err
                .feed_escaped(&escaped, stderr, &mut self.wrote_any, clock, flush_aged);
        } else {
            self.err.flush_partial(stderr, &mut self.wrote_any);
            if self.out.broken {
                return;
            }
            let escaped = escape_stream_chunk(&mut self.out.pending, bytes, false);
            self.out
                .feed_escaped(&escaped, stdout, &mut self.wrote_any, clock, flush_aged);
        }
    }

    pub(crate) fn finish(&mut self, stdout: &mut impl Write, stderr: &mut impl Write) {
        let now = Instant::now();
        self.out.finish(stdout, &mut self.wrote_any, now);
        self.err.finish(stderr, &mut self.wrote_any, now);
    }

    fn before_wait(
        &mut self,
        stdout: &mut impl Write,
        stderr: &mut impl Write,
    ) -> Option<Duration> {
        let now = Instant::now();
        // Even a lone, incomplete UTF-8 character needs a deadline.
        for line in [&mut self.out, &mut self.err] {
            if !line.pending.is_empty() && !line.broken {
                line.started_at.get_or_insert(now);
            }
        }
        let first = self
            .out
            .started_at
            .into_iter()
            .chain(self.err.started_at)
            .min()?;
        let left = MAX_BAR_LINE_AGE.saturating_sub(now.duration_since(first));
        if left.is_zero() {
            self.finish(stdout, stderr);
            None
        } else {
            Some(left)
        }
    }

    pub(crate) fn wrote_any(&self) -> bool {
        self.wrote_any
    }

    pub(crate) fn had_stdout_write_error(&self) -> bool {
        self.out.write_error
    }
}

/// Writes a CLI-syntax refusal without emitting JSON.
pub(crate) fn write_cli_refusal(refusal: &Refusal, json: bool, stderr: &mut impl Write) {
    if json {
        let code = fixed_code(&refusal.code);
        let _ = writeln!(stderr, "sandyard: refused: {code}");
    } else {
        let _ = crate::cli::write_refusal(refusal, stderr);
    }
}

/// Handles a refusal that happened before a run began (for example unset `HOME`, WSL, own folder
/// inside a yard, wrong yard name, or missing copy).
pub(crate) fn refused_before_start(
    json: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    refusal: &Refusal,
) -> i32 {
    if json {
        write_json_refusal(stderr, refusal);
        let report = TestReport::not_started(None, None);
        deliver_json_report(stdout, stderr, &report)
    } else {
        deliver_human_report(stderr, &format!("{refusal}\n"), TestEnd::NotStarted)
    }
}

fn write_json_refusal(stderr: &mut impl Write, refusal: &Refusal) {
    let code = fixed_code(&refusal.code);
    let _ = writeln!(stderr, "sandyard: refused: {code}");
}

/// Runs `sandyard test`: validates the existing yard (never creating one), makes a clean duplicate,
/// verifies the yard did not change across the gap, runs the command in closed mode, and emits the
/// report (human text or one JSON line).
pub fn run_test_command(
    paths: &SandyardPaths,
    args: TestArgs,
    stdout: &mut (impl Write + Send),
    stderr: &mut (impl Write + Send),
) -> SandyardResult<i32> {
    if let Err(refusal) = args.check_cli_only() {
        write_cli_refusal(&refusal, args.json, stderr);
        return Ok(REFUSAL_EXIT_CODE);
    }
    let json = args.json;
    let _quiet = QuietRun::new(json);
    match run_test_inner(paths, args, stdout, stderr) {
        Ok(code) => Ok(code),
        Err((yard, refusal)) => {
            if refusal.code == "stopped" {
                let report = TestReport::stopped_before_start(yard);
                if json {
                    Ok(deliver_json_report(stdout, stderr, &report))
                } else {
                    let text = format_human_report(&report, None, &[], &[], 0, None);
                    Ok(deliver_human_report(stderr, &text, report.end))
                }
            } else if json {
                write_json_refusal(stderr, &refusal);
                let report = TestReport::not_started(yard, None);
                Ok(deliver_json_report(stdout, stderr, &report))
            } else {
                Ok(deliver_human_report(
                    stderr,
                    &format!("{refusal}\n"),
                    TestEnd::NotStarted,
                ))
            }
        }
    }
}

type EarlyErr = (Option<YardId>, Refusal);

fn run_test_inner(
    paths: &SandyardPaths,
    args: TestArgs,
    stdout: &mut (impl Write + Send),
    stderr: &mut (impl Write + Send),
) -> Result<i32, EarlyErr> {
    let json = args.json;
    let early = |e: Refusal| (None, e);
    crate::check::require_early_system_support_with(
        Path::new("/etc/os-release"),
        crate::check::SystemFacts::current(),
    )
    .map_err(early)?;
    let _guard = crate::upgrade::before(paths, crate::upgrade::Operation::Launch).map_err(early)?;
    let project_dir = resolve_project_dir(args.project).map_err(early)?;
    let project = yards::identify_project(&project_dir).map_err(early)?;
    yards::refuse_own_place(paths, &project).map_err(early)?;
    yards::refuse_home_as_project(paths, &project).map_err(early)?;
    if project
        .git_common_dir
        .as_os_str()
        .as_bytes()
        .iter()
        .any(|b| matches!(b, b'\r' | b'\n'))
    {
        return Err(early(
            Refusal::new(
                RefusalKind::UnsupportedProject,
                "Git cannot lend objects for diff and land from this project path.",
            )
            .with_hint("Use a project path without line breaks."),
        ));
    }
    let from_base_names = if args.from_base.is_empty() {
        Vec::new()
    } else {
        let here = std::fs::canonicalize(&project_dir)
            .map_err(error)
            .map_err(early)?;
        from_base::names(&args.from_base, &project.worktree_root, &here).map_err(early)?
    };
    let approved = project_settings::capture(paths, &project).map_err(early)?;

    if json {
        run::clean_up_quietly(paths);
    } else {
        run::clean_up(paths);
    }

    // Find an existing yard (as in `diff`), NEVER creating one.
    let layout = if json {
        yards::find_existing_yard_without_names(paths, &project, None, args.yard.as_ref())
    } else {
        yards::find_existing_yard(paths, &project, None, args.yard.as_ref())
    }
    .map_err(early)?;
    let yard_id = layout.yard_id.clone();
    let with_yard = |e: Refusal| (Some(yard_id.clone()), e);

    let before_yard_fd = yards::hold_existing_yard(paths, &project, &yard_id).map_err(with_yard)?;
    refuse_reftable_copy(&layout.copy_dir).map_err(with_yard)?;
    if !json {
        yards::name_in_commands(paths, &project, &yard_id);
    }

    let (limits, rules, notices) = resolve_test_limits(
        paths,
        &layout,
        approved.as_ref(),
        args.time_limit.as_deref(),
    )
    .map_err(with_yard)?;
    require_all_protections(paths, Some(&rules)).map_err(with_yard)?;

    // Install signal protection before making the test folder so Ctrl-C always cleans up.
    let mut stop_line = StopLine::open().map_err(with_yard)?;
    let run_id = run::new_run_id(paths).map_err(with_yard)?;
    let (test_folder, test_lock) = yards::make_test_folder(paths, &run_id).map_err(with_yard)?;

    let (copy, worth) = match offline::test_copy_with_worth(
        paths,
        &yard_id,
        &project.worktree_root,
        &test_folder,
        &from_base_names,
    ) {
        Ok(both) => both,
        Err(refusal) => {
            drop(test_lock);
            let _ = yards::cleanup_test_folders(paths);
            return Err((Some(yard_id), refusal));
        }
    };

    #[cfg(debug_assertions)]
    if let Some(hook) = AFTER_COPY.get() {
        hook(&project.worktree_root, &yard_id);
    }

    if StopLine::was_asked() {
        drop(test_lock);
        let _ = yards::cleanup_test_folders(paths);
        return Err((
            Some(yard_id),
            Refusal::with_code(
                RefusalKind::InternalError,
                "stopped",
                "The test was stopped before it started.",
            ),
        ));
    }

    // Re-take the yard lock and verify nothing changed in the gap between duplicate and start.
    let (after_layout, agent_lock) =
        match yards::lock_existing_yard(paths, &project, None, Some(&yard_id)) {
            Ok(pair) => pair,
            Err(refusal) => {
                drop(test_lock);
                let _ = yards::cleanup_test_folders(paths);
                return Err((Some(yard_id), refusal));
            }
        };
    if let Err(refusal) = verify_unchanged_after_gap(
        paths,
        &project,
        &yard_id,
        &before_yard_fd,
        &after_layout,
        &copy,
        approved.as_ref(),
        &limits,
        &rules,
        args.time_limit.as_deref(),
    ) {
        drop(agent_lock);
        drop(test_lock);
        let _ = yards::cleanup_test_folders(paths);
        return Err((Some(yard_id), refusal));
    }
    if StopLine::was_asked() {
        drop(agent_lock);
        drop(test_lock);
        let _ = yards::cleanup_test_folders(paths);
        return Err((
            Some(yard_id),
            Refusal::with_code(
                RefusalKind::InternalError,
                "stopped",
                "The test was stopped before it started.",
            ),
        ));
    }

    let start = match start_message(Stated {
        run_id: run_id.clone(),
        paths: paths.clone(),
        project: project.clone(),
        yard_id: yard_id.clone(),
        command: args.command,
        limits: limits.clone(),
        place: printed::place(),
    }) {
        Ok(spec) => spec,
        Err(refusal) => {
            drop(agent_lock);
            drop(test_lock);
            let _ = yards::cleanup_test_folders(paths);
            return Err((Some(yard_id), refusal));
        }
    };
    // From here on the review says nothing about an earlier test. This also keeps the lock of the yard.
    let pending = match record::begin(
        &after_layout,
        &agent_lock,
        &copy,
        &worth,
        &run_id,
        &start.command,
    ) {
        Ok(pending) => pending,
        Err(refusal) => {
            drop(agent_lock);
            drop(test_lock);
            let _ = yards::cleanup_test_folders(paths);
            return Err((Some(yard_id), refusal));
        }
    };
    let service = ServiceSpec {
        run_id: run_id.clone(),
        slice_name: SLICE.to_owned(),
        limits: start.effective_rules.rules.limits.clone(),
        supervisor_spec_path: paths.run_spec_path(&run_id),
        socket_path: start.socket_path.clone(),
    };
    if let Err(refusal) = crate::folders::ensure_private_dir(&paths.runtime_dir)
        .and_then(|_| write_start_spec(&start, &service.supervisor_spec_path))
        .and_then(|()| start_yard_service(&service))
    {
        drop(agent_lock);
        drop(test_lock);
        let _ = run_cleanup_role(&run_id);
        let _ = yards::cleanup_test_folders(paths);
        let was_asked = StopLine::was_asked();
        if pending.cancel().is_err() {
            let _ = writeln!(
                stderr,
                "sandyard: warning: The review may still show a test that did not start."
            );
        }
        if was_asked {
            return Err((
                Some(yard_id),
                Refusal::with_code(
                    RefusalKind::InternalError,
                    "stopped",
                    "The test was stopped before it started.",
                ),
            ));
        }
        return Err((Some(yard_id), refusal));
    }

    let place = match json {
        true => {
            let file = TaskOutput::new_for(paths.clone(), MAX_OUTPUT_BYTES, "test");
            Place::File(Box::new(file), run_id.clone())
        }
        false => Place::Person(BarWriter::new()),
    };
    let short = &copy.commit[..copy.commit.len().min(12)];
    let limit = duration(start.effective_rules.rules.limits.runtime_limit_secs);
    let mut begin: String = (notices.iter())
        .map(|notice| format!("sandyard: warning: {notice}\n"))
        .collect();
    begin += &format!(
        "Test started: yard {yard_id}, commit {short}, run {run_id}, limit {limit}.\nTo stop it: {}\n",
        printed::stop_run(&run_id)
    );
    let mut begin = Some(begin);

    let waiting = AtomicUsize::new(0);
    let (pieces, taken) = mpsc::channel();
    let ended = thread::scope(|scope| {
        // Nobody may read the output. Only this thread waits for that, and it holds nothing of the yard.
        let (stdout, stderr, waiting) = (&mut *stdout, &mut *stderr, &waiting);
        let writer = scope.spawn(move || output::show(place, &taken, waiting, stdout, stderr));
        let row = Row {
            pieces,
            waiting,
            door: &service.socket_path,
        };
        let raw_outcome = stop_line
            .hand_over_test(&service.socket_path, test_lock, agent_lock)
            .and_then(|channel| {
                wait_for_output(channel, &mut |heard| match heard {
                    WaitEvent::BeforeWait(supervisor) => row.make_room(supervisor),
                    WaitEvent::Notice(text) => row.put(Piece::Say(text.to_owned())),
                    WaitEvent::Message(Heard::Started) => {
                        if let Some(begin) = begin.take() {
                            row.put(Piece::Say(begin));
                        }
                    }
                    WaitEvent::Message(Heard::Output { is_error, bytes }) => {
                        let bytes = bytes.to_vec();
                        row.put(Piece::Output { is_error, bytes });
                    }
                    WaitEvent::Message(_) => (),
                })
            });
        drop(row);

        let ((mut outcome, settled), warnings) =
            run::keep_words(|| run::settle(&start, raw_outcome));
        let mut outcome_from_log = false;
        if settled != Service::GoesOn
            && let Some(end) = run::end_that_was_not_told(&paths.run_log_path(&run_id), &outcome)
        {
            outcome = Ok(RunOutcome::Finished(end));
            outcome_from_log = true;
        }
        if matches!(settled, Service::Ended | Service::NotCleaned) {
            let _ = yards::cleanup_test_folders(paths);
        }
        let (report, blocked_servers, blocked_servers_more) = build_test_report(
            paths,
            Some(yard_id),
            Some(run_id),
            Some(&copy),
            Some(worth),
            &outcome,
            outcome_from_log,
            StopLine::was_asked(),
        );
        // First the end is written, and with that the yard is free. Only then somebody has to read.
        let is_kept = pending.end(&report).is_ok();
        // Everything of the yard and its record is done, so from here on Ctrl-C ends this program
        // as usual, both while queued output drains and while the final report is written.
        drop(stop_line);
        Ended {
            place: writer.join().unwrap_or_else(|e| resume_unwind(e)),
            outcome,
            settled,
            warnings,
            is_kept,
            report,
            blocked_servers,
            blocked_servers_more,
        }
    });
    let Ended {
        place,
        outcome,
        settled,
        warnings,
        is_kept,
        report,
        blocked_servers,
        blocked_servers_more,
    } = ended;
    let _ = stderr.write_all(warnings.as_bytes());
    if !is_kept {
        warn_not_kept(stderr);
    }

    let exit_code = if json {
        if let Some(warning) = format_unit_wait_warning(settled, true, report.run.as_ref()) {
            let _ = write!(stderr, "{warning}");
        }
        if report.end == TestEnd::NotStarted {
            match &outcome {
                Ok(RunOutcome::Refused(refusal)) | Err(refusal) => {
                    write_json_refusal(stderr, refusal);
                }
                Ok(RunOutcome::Finished(_)) => {
                    let _ = writeln!(stderr, "sandyard: refused: not-started");
                }
            }
        }
        deliver_json_report(stdout, stderr, &report)
    } else {
        let bars = match &place {
            Place::Person(bars) => Some(bars),
            Place::File(..) => None,
        };
        if bars.is_some_and(BarWriter::wrote_any) {
            let _ = writeln!(stderr);
        }
        if bars.is_some_and(BarWriter::had_stdout_write_error) {
            let _ = writeln!(
                stderr,
                "sandyard: warning: some test output could not be written."
            );
        }
        let refusal = match &outcome {
            Ok(RunOutcome::Refused(r)) | Err(r) => Some(r),
            Ok(RunOutcome::Finished(_)) => None,
        };
        let mut text = format_human_report(
            &report,
            copy.from_base.as_ref(),
            &copy.skipped,
            &blocked_servers,
            blocked_servers_more,
            refusal,
        );
        if let Some(warning) = format_unit_wait_warning(settled, false, report.run.as_ref()) {
            text.push_str(&warning);
        }
        deliver_human_report(stderr, &text, report.end)
    };
    Ok(exit_code)
}

/// What is known when a test has ended, its end is written down and its output is shown.
struct Ended {
    place: Place,
    outcome: SandyardResult<RunOutcome>,
    settled: Service,
    /// What Sandyard had to say while the yard was still taken.
    warnings: String,
    /// The record for `diff`, `land` and `result` has the end.
    is_kept: bool,
    report: TestReport,
    blocked_servers: Vec<String>,
    blocked_servers_more: usize,
}

/// The end of the test stays as it is, whether the disk takes the record or not.
fn warn_not_kept(stderr: &mut impl Write) {
    let _ = writeln!(
        stderr,
        "sandyard: warning: Could not confirm that the end of this test was saved for the review."
    );
}

/// Clear warning sentence when the test systemd unit did not finish ending within the wait limit
/// (so systemd may still hold the agent yard's lock until the unit stops).
pub(crate) fn format_unit_wait_warning(
    settled: Service,
    json: bool,
    run: Option<&RunId>,
) -> Option<String> {
    if !matches!(settled, Service::GoesOn | Service::NotKnown) {
        return None;
    }
    if json {
        Some(
            "sandyard: warning: the test service did not finish ending within the wait limit; the yard may stay busy until it stops.\n"
                .to_owned(),
        )
    } else if let Some(run) = run {
        Some(format!(
            "The test service did not finish ending within the wait limit; the yard may stay busy until it stops. To stop it: {}\n",
            printed::stop_run(run)
        ))
    } else {
        Some(
            "The test service did not finish ending within the wait limit; the yard may stay busy until it stops.\n"
                .to_owned(),
        )
    }
}

/// Resolves the test's resource limits from global config, approved project settings, the yard's
/// own rules, and an optional `--time-limit`. When `--time-limit` is omitted, the runtime limit is
/// the smaller of the yard/project run limit and 30 minutes.
fn resolve_test_limits(
    paths: &SandyardPaths,
    layout: &YardLayout,
    approved: Option<&ApprovedSettings>,
    time_limit: Option<&str>,
) -> SandyardResult<(YardLimits, Rules, Vec<String>)> {
    let project_rules = match approved {
        Some(approved) => ProjectRules {
            servers: Vec::new(),
            limits: approved.settings.limits.clone(),
            tmpfs_size_bytes: approved.settings.tmpfs_size_bytes,
        },
        None => ProjectRules::default(),
    };
    let overrides = parse_run_overrides(None, None, None, time_limit.map(str::to_owned))?;
    let (mut effective, _) = reload_effective_rules(
        paths,
        Some(&layout.yard_rules_file),
        None,
        &project_rules,
        &overrides,
        DENIALS_LOCK_WAIT,
    )?;
    effective.rules.allowed_servers.clear();
    if time_limit.is_none() {
        effective.rules.limits.runtime_limit_secs = effective
            .rules
            .limits
            .runtime_limit_secs
            .min(DEFAULT_TIME_LIMIT_SECS);
    }
    let shared = crate::budget::limits(&effective.rules)?;
    let mut notices = Vec::new();
    let cpu = effective.rules.limits.cpu_quota_percent;
    if let Some(notice) = run::texts::shared_cpus_not_used(&effective.rules, &shared) {
        notices.push(notice);
    }
    if let Some(notice) = run::texts::small_cpus(cpu, crate::budget::harmless_yard_cpu()?) {
        notices.push(notice);
    }
    let limits = &mut effective.rules.limits;
    let most = crate::types::most_of_one_yard(shared.max_memory_bytes);
    if limits.memory_bytes > most {
        notices.push(run::texts::memory_capped(
            limits.memory_bytes,
            shared.max_memory_bytes,
            most,
        ));
        limits.memory_bytes = most;
    }
    limits.guaranteed_memory_bytes = Some(shared.part_of(limits.memory_bytes));
    check_limits(&effective.rules)?;
    Ok((effective.rules.limits.clone(), effective.rules, notices))
}

/// Verifies under the re-acquired yard lock that neither the yard nor the test's approved
/// settings and limits changed across the gap between `offline::test_copy_with_worth` and
/// starting the test service.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_unchanged_after_gap(
    paths: &SandyardPaths,
    project: &crate::types::ProjectIdentity,
    yard_id: &YardId,
    before_yard_fd: &File,
    after_layout: &YardLayout,
    copy: &TestCopy,
    before_approved: Option<&ApprovedSettings>,
    before_limits: &YardLimits,
    before_rules: &Rules,
    time_limit: Option<&str>,
) -> SandyardResult<()> {
    let changed = || {
        Refusal::new(
            RefusalKind::YardBusy,
            format!(
                "The yard {yard_id} changed while the copy for the test was made. Nothing has started."
            ),
        )
        .with_hint("Try again once nobody changes the yard.")
    };
    let settings_changed = || {
        Refusal::new(
            RefusalKind::YardBusy,
            "The settings for the test changed while the copy for the test was made. Nothing has started.",
        )
        .with_hint("Try again once nobody changes the settings.")
    };
    yards::check_same_yard(paths, yard_id, before_yard_fd).map_err(|_| changed())?;
    let after_facts = Facts::of(after_layout).map_err(|_| changed())?;
    if after_facts != copy.facts {
        return Err(changed());
    }
    let after_meta =
        yards::read_copy_metadata(&after_layout.copy_meta_file).map_err(|_| changed())?;
    if after_meta.base_commit != copy.base {
        return Err(changed());
    }
    let after_commit = read_head_commit(&after_layout.copy_dir).map_err(|_| changed())?;
    if after_commit != copy.commit {
        return Err(changed());
    }
    let after_approved = project_settings::capture(paths, project)?;
    if after_approved.as_ref() != before_approved {
        return Err(settings_changed());
    }
    let (after_limits, after_rules, _) =
        resolve_test_limits(paths, after_layout, after_approved.as_ref(), time_limit)?;
    if after_limits != *before_limits || after_rules != *before_rules {
        return Err(settings_changed());
    }
    Ok(())
}

/// Refuses a yard copy whose `.git/reftable` exists (Git's reftable reference format) before
/// creating a test folder or copying any bytes, because gap verification reads only `files` refs.
pub(crate) fn refuse_reftable_copy(copy_dir: &Path) -> SandyardResult<()> {
    let Ok(root) = anchor(copy_dir) else {
        return Ok(());
    };
    let Ok(git_dir) = child(&root, Path::new(".git")) else {
        return Ok(());
    };
    match child(&git_dir, Path::new("reftable")) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        _ => Err(Refusal::new(
            RefusalKind::InvalidCommand,
            "This yard's copy has an unfinished change to its Git references or uses the reftable format, which `sandyard test` cannot read.",
        )
        .with_hint("Start a new yard or repair the copy.")),
    }
}

/// Safely resolves the 40-hex commit of `HEAD` inside `copy_dir` using `openat2`-checked handles
/// without spawning `git` on untrusted repository files.
pub(crate) fn read_head_commit(copy_dir: &Path) -> SandyardResult<String> {
    let root = anchor(copy_dir)?;
    let git_dir = child(&root, Path::new(".git")).map_err(error)?;
    let head = read_bounded_regular(&git_dir, Path::new("HEAD"), MAX_REF_BYTES)?;
    let line = head.trim_end_matches(['\r', '\n']);
    if is_sha1_hex(line) {
        return Ok(line.to_ascii_lowercase());
    }
    let Some(first) = line.strip_prefix("ref: ") else {
        return Err(refuse("HEAD does not name a commit or branch."));
    };
    let mut ref_name = first.to_owned();
    // A branch can name another branch in turn. Git reads at most five names, `HEAD`
    // included (`SYMREF_MAXDEPTH`), so a longer chain or a loop ends here as it does there.
    let mut hops = 0;
    loop {
        if !is_plain_ref_name(&ref_name) {
            return Err(refuse("HEAD names an invalid ref."));
        }
        // Loose ref takes precedence over packed-refs, matching Git.
        let Ok(loose) = read_loose_ref(&git_dir, &ref_name) else {
            break;
        };
        let trimmed = loose.trim_end_matches(['\r', '\n']);
        if is_sha1_hex(trimmed) {
            return Ok(trimmed.to_ascii_lowercase());
        }
        match trimmed.strip_prefix("ref: ") {
            Some(next) if hops < 3 => {
                ref_name = next.to_owned();
                hops += 1;
            }
            _ => return Err(refuse("The branch ref does not hold a commit hash.")),
        }
    }
    let ref_name = ref_name.as_str();
    let packed = read_bounded_regular(&git_dir, Path::new("packed-refs"), MAX_PACKED_REFS_BYTES)?;
    for entry in packed.lines() {
        if entry.starts_with('#') || entry.starts_with('^') {
            continue;
        }
        if let Some((hash, name)) = entry.split_once(' ')
            && name == ref_name
            && is_sha1_hex(hash)
        {
            return Ok(hash.to_ascii_lowercase());
        }
    }
    Err(refuse("HEAD ref was not found in loose or packed refs."))
}

/// A name below `refs/` of whole parts only, so that reading it never leaves the folder of Git.
fn is_plain_ref_name(name: &str) -> bool {
    name.starts_with("refs/")
        && !name.contains('\0')
        && !name
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
}

fn read_loose_ref(git_dir: &File, ref_name: &str) -> SandyardResult<String> {
    let mut parts = ref_name.split('/').peekable();
    let mut dir = git_dir.try_clone().map_err(error)?;
    while let Some(part) = parts.next() {
        if parts.peek().is_some() {
            dir = child(&dir, Path::new(part)).map_err(error)?;
        } else {
            return read_bounded_regular(&dir, Path::new(part), MAX_REF_BYTES);
        }
    }
    Err(refuse("Empty ref name."))
}

fn read_bounded_regular(dir: &File, name: &Path, limit: u64) -> SandyardResult<String> {
    let entry = child(dir, name).map_err(error)?;
    let meta = entry.metadata().map_err(error)?;
    if !meta.is_file() {
        return Err(refuse("Expected a regular file."));
    }
    let file = File::open(pinned(&entry)).map_err(error)?;
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(error)?;
    if bytes.len() as u64 > limit {
        return Err(refuse("Git ref file exceeds size limit."));
    }
    String::from_utf8(bytes).map_err(|_| refuse("Git ref file is not UTF-8."))
}

fn is_sha1_hex(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_save_warning_allows_for_an_end_already_visible_in_the_review() {
        let mut text = Vec::new();
        warn_not_kept(&mut text);
        assert_eq!(
            String::from_utf8(text).unwrap(),
            "sandyard: warning: Could not confirm that the end of this test was saved for the review.\n"
        );
    }

    #[test]
    fn bar_writer_prefixes_every_line_escapes_controls_and_closes_partial_last_line() {
        let mut bar = BarWriter::new();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        bar.write_chunk(false, b"first ", &mut out, &mut err);
        bar.write_chunk(
            false,
            "line\n\n\x1b[2J\rfake report\u{202e}".as_bytes(),
            &mut out,
            &mut err,
        );
        bar.finish(&mut out, &mut err);
        let text = String::from_utf8(out).unwrap();
        assert_eq!(
            text,
            "| first line\n| \n| \\x1b[2J\\rfake report\\u{202e}\n"
        );
        assert!(err.is_empty());
        for line in text.lines() {
            assert!(line.starts_with("| "), "missing bar: {line:?}");
        }
        assert!(!text.contains(['\x1b', '\r', '\u{202e}']));
    }

    #[test]
    fn bar_writer_keeps_bar_on_every_line_when_stdout_and_stderr_interleave() {
        use std::cell::RefCell;
        use std::rc::Rc;

        #[derive(Clone)]
        struct Shared(Rc<RefCell<Vec<u8>>>);
        impl Write for Shared {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.borrow_mut().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let combined = Shared(Rc::new(RefCell::new(Vec::new())));
        let (mut out, mut err) = (combined.clone(), combined.clone());
        let mut bar = BarWriter::new();

        // Exact spoofing sequence: partial stdout, stderr newline, forged report line on stdout.
        bar.write_chunk(false, b"x", &mut out, &mut err);
        bar.write_chunk(true, b"y\n", &mut out, &mut err);
        bar.write_chunk(
            false,
            b"Test finished (yard work, commit 123456789012, run 1): the command ended with exit code 0.\n",
            &mut out,
            &mut err,
        );
        // Progress dots without newline interrupted by a stderr warning, then completion text.
        bar.write_chunk(false, b"...", &mut out, &mut err);
        bar.write_chunk(true, b"warn\n", &mut out, &mut err);
        bar.write_chunk(false, b" [100%]\n", &mut out, &mut err);
        bar.finish(&mut out, &mut err);

        let text = String::from_utf8(combined.0.borrow().clone()).unwrap();
        assert_eq!(
            text,
            "| x\n\
             | y\n\
             | Test finished (yard work, commit 123456789012, run 1): the command ended with exit code 0.\n\
             | ...\n\
             | warn\n\
             |  [100%]\n"
        );
        for line in text.lines() {
            assert!(line.starts_with("| "), "bare line without bar: {line:?}");
        }
    }

    #[test]
    fn bar_writer_breaks_long_and_aged_unfinished_lines_with_bars() {
        let mut bar = BarWriter::new();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let t0 = Instant::now();
        let long = vec![b'a'; MAX_BAR_LINE_BYTES + 25];
        bar.write_chunk_at(false, &long, &mut out, &mut err, t0);
        bar.write_chunk_at(false, b"dot", &mut out, &mut err, t0);
        bar.write_chunk_at(
            false,
            b".",
            &mut out,
            &mut err,
            t0 + MAX_BAR_LINE_AGE + Duration::from_millis(10),
        );
        bar.finish(&mut out, &mut err);

        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert_eq!(lines[0].len(), 2 + MAX_BAR_LINE_BYTES);
        assert_eq!(lines[1], format!("| {}dot.", "a".repeat(25)));
        for line in lines {
            assert!(line.starts_with("| "), "missing bar: {line:?}");
        }
    }

    #[test]
    fn bar_writer_wakes_for_a_partial_line_and_then_sleeps_until_output() {
        let mut bar = BarWriter::new();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        bar.write_chunk(true, b"waiting", &mut out, &mut err);
        assert!(bar.before_wait(&mut out, &mut err).unwrap() <= Duration::from_millis(500));
        assert!(err.is_empty());
        bar.err.started_at = Some(Instant::now() - Duration::from_millis(500));
        assert_eq!(bar.before_wait(&mut out, &mut err), None);
        assert_eq!(err, b"| waiting\n");
        bar.finish(&mut out, &mut err);
        assert_eq!(err, b"| waiting\n");
    }

    #[test]
    fn bar_writer_handles_split_utf8_and_trailing_invalid_byte() {
        let mut bar = BarWriter::new();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        // 'é' is 0xC3 0xA9, split across chunks, followed by a lone trailing 0xC3 on a new line.
        bar.write_chunk(false, b"caf\xc3", &mut out, &mut err);
        bar.write_chunk(false, b"\xa9\n\xc3", &mut out, &mut err);
        bar.finish(&mut out, &mut err);
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text, "| café\n| \\xc3\n");
    }

    #[test]
    fn bar_writer_distinguishes_broken_pipe_from_full_disk_error() {
        let mut bar = BarWriter::new();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        bar.finish(&mut out, &mut err);
        assert!(out.is_empty());
        assert!(!bar.wrote_any());
        assert!(!bar.had_stdout_write_error());

        struct Failing(ErrorKind);
        impl Write for Failing {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from(self.0))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut bar = BarWriter::new();
        let mut closed = Failing(ErrorKind::BrokenPipe);
        bar.write_chunk(false, b"hello\n", &mut closed, &mut err);
        bar.finish(&mut closed, &mut err);
        assert!(bar.out.broken);
        assert!(!bar.had_stdout_write_error());

        let mut bar = BarWriter::new();
        let mut full = Failing(ErrorKind::StorageFull);
        bar.write_chunk(false, b"hello\n", &mut full, &mut err);
        bar.finish(&mut full, &mut err);
        assert!(bar.out.broken);
        assert!(bar.had_stdout_write_error());
    }

    #[test]
    fn read_head_commit_handles_detached_loose_packed_and_refuses_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let git = dir.path().join(".git");
        std::fs::create_dir_all(git.join("refs/heads")).unwrap();
        let sha1 = "1".repeat(40);
        let sha2 = "2".repeat(40);
        let sha3 = "3".repeat(40);

        // Detached HEAD
        std::fs::write(git.join("HEAD"), format!("{sha1}\n")).unwrap();
        assert_eq!(read_head_commit(dir.path()).unwrap(), sha1);

        // Loose branch ref
        std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(git.join("refs/heads/main"), format!("{sha2}\n")).unwrap();
        assert_eq!(read_head_commit(dir.path()).unwrap(), sha2);

        // Loose takes precedence over packed-refs
        std::fs::write(git.join("packed-refs"), format!("{sha3} refs/heads/main\n")).unwrap();
        assert_eq!(read_head_commit(dir.path()).unwrap(), sha2);

        // Packed-refs fallback when loose ref is absent
        std::fs::remove_file(git.join("refs/heads/main")).unwrap();
        assert_eq!(read_head_commit(dir.path()).unwrap(), sha3);

        // Symlink HEAD is refused
        std::fs::remove_file(git.join("HEAD")).unwrap();
        std::os::unix::fs::symlink("packed-refs", git.join("HEAD")).unwrap();
        assert!(read_head_commit(dir.path()).is_err());

        // Reftable copy is refused cleanly before starting anything
        assert!(refuse_reftable_copy(dir.path()).is_ok());
        std::fs::create_dir(git.join("reftable")).unwrap();
        let err = refuse_reftable_copy(dir.path()).unwrap_err();
        assert!(err.message.contains("reftable"), "{err}");
        assert!(
            err.message
                .contains("unfinished change to its Git references"),
            "{err}"
        );
        assert_eq!(
            err.hint.as_deref(),
            Some("Start a new yard or repair the copy.")
        );
    }

    #[test]
    fn unit_wait_warning_is_clear_for_both_human_and_json() {
        let run = RunId::new("run-42").unwrap();
        assert_eq!(
            format_unit_wait_warning(Service::Ended, false, Some(&run)),
            None
        );
        assert_eq!(
            format_unit_wait_warning(Service::NotCleaned, true, Some(&run)),
            None
        );
        for settled in [Service::GoesOn, Service::NotKnown] {
            let human = format_unit_wait_warning(settled, false, Some(&run)).unwrap();
            assert!(human.contains("wait limit"), "{human}");
            assert!(human.contains("yard may stay busy"), "{human}");
            assert!(human.contains("run-42"), "{human}");
            let json = format_unit_wait_warning(settled, true, Some(&run)).unwrap();
            assert!(json.starts_with("sandyard: warning: "), "{json}");
            assert!(json.contains("wait limit"), "{json}");
            assert!(json.contains("yard may stay busy"), "{json}");
        }
    }

    #[test]
    fn test_limits_enforce_upper_bounds_for_time_and_processes() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let paths = SandyardPaths::with_base(&base);
        let yard_id = YardId::new("work").unwrap();
        let yard_dir = paths.yards_dir.join(yard_id.as_str());
        crate::folders::ensure_private_dir(&yard_dir).unwrap();
        let identity = yard_dir.join("identity");
        std::fs::write(
            &identity,
            format!(
                r#"{{"project_id":"{}","preset":null,"project":"/p"}}"#,
                "0".repeat(64)
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&identity, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let layout = YardLayout {
            yard_id,
            yard_home: yard_dir.join("home"),
            yard_rules_file: yard_dir.join("rules.toml"),
            copy_dir: yard_dir.join("copy"),
            copy_meta_file: yard_dir.join("copy.json"),
            review_repo_dir: paths.reviews_dir.join("work"),
            yard_dir,
            staging_dir: None,
            is_first_start: false,
        };
        let max_secs = u64::MAX / 1_000_000 - crate::service::END_ROOM_SECS;

        let (limits, _, _) =
            resolve_test_limits(&paths, &layout, None, Some(&format!("{max_secs}s"))).unwrap();
        assert_eq!(limits.runtime_limit_secs, max_secs);

        let err = resolve_test_limits(&paths, &layout, None, Some(&format!("{}s", max_secs + 1)))
            .unwrap_err();
        assert_eq!(err.kind, RefusalKind::InvalidRules);
        assert_eq!(err.message, crate::rules::largest_limits());

        crate::folders::ensure_private_dir(paths.config_file.parent().unwrap()).unwrap();
        std::fs::write(&paths.config_file, "[limits]\nmax_processes = 4194305\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&paths.config_file, std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        let err = resolve_test_limits(&paths, &layout, None, None).unwrap_err();
        assert_eq!(err.kind, RefusalKind::InvalidRules);
        assert_eq!(err.message, crate::rules::largest_limits());
    }

    #[test]
    fn test_write_failures_report_their_exit_codes() {
        struct FailingWriter;
        impl Write for FailingWriter {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("disk full"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::Error::other("disk full"))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let mut help_err = Vec::new();
        let code = crate::cli::run_with_args(
            ["sandyard", "test", "--help"],
            &paths,
            &mut FailingWriter,
            &mut help_err,
        );
        assert_eq!(code, REFUSAL_EXIT_CODE);
        assert!(
            String::from_utf8_lossy(&help_err).contains("output-failed"),
            "{}",
            String::from_utf8_lossy(&help_err)
        );

        let refusal = Refusal::new(RefusalKind::InvalidCommand, "bad");
        assert_eq!(
            refused_before_start(false, &mut Vec::new(), &mut FailingWriter, &refusal),
            crate::task::report::EXIT_REPORT_WRITE_FAILED
        );
        assert_eq!(
            refused_before_start(true, &mut FailingWriter, &mut Vec::new(), &refusal),
            crate::task::report::EXIT_REPORT_WRITE_FAILED
        );
    }

    #[test]
    fn test_refuses_project_path_with_line_break() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let paths = SandyardPaths::with_base(&base.join("state"));
        let project = base.join("line1\nline2");
        std::fs::create_dir_all(&project).unwrap();
        crate::update::tests::git(&project, &["init", "-q", "--template="]);

        let args = |json| TestArgs {
            yard: Some(YardId::new("work").unwrap()),
            project: Some(project.clone()),
            time_limit: None,
            json,
            from_base: Vec::new(),
            command: vec!["/usr/bin/true".into()],
        };

        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_test_command(&paths, args(false), &mut out, &mut err).unwrap();
        let err_text = String::from_utf8(err).unwrap();
        assert_eq!(code, crate::task::report::EXIT_NOT_STARTED, "{err_text}");
        assert!(err_text.contains("unsupported-project"), "{err_text}");
        assert!(err_text.contains("line breaks"), "{err_text}");

        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_test_command(&paths, args(true), &mut out, &mut err).unwrap();
        let out_text = String::from_utf8(out).unwrap();
        let err_text = String::from_utf8(err).unwrap();
        assert_eq!(
            code,
            crate::task::report::EXIT_NOT_STARTED,
            "{out_text}{err_text}"
        );
        assert!(err_text.contains("unsupported-project"), "{err_text}");
        let json: serde_json::Value = serde_json::from_str(out_text.trim()).unwrap();
        assert_eq!(json["end"], "not-started");
    }

    #[test]
    fn read_head_commit_resolves_chained_symbolic_ref() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        crate::update::tests::git(repo, &["init", "-q", "-b", "main", "--template="]);
        crate::update::tests::git(repo, &["config", "user.name", "Test"]);
        crate::update::tests::git(repo, &["config", "user.email", "test@example.invalid"]);
        std::fs::write(repo.join("a.txt"), "hi\n").unwrap();
        crate::update::tests::git(repo, &["add", "a.txt"]);
        crate::update::tests::git(repo, &["commit", "-qm", "init"]);
        crate::update::tests::git(
            repo,
            &["symbolic-ref", "refs/heads/alias", "refs/heads/main"],
        );
        crate::update::tests::git(repo, &["symbolic-ref", "HEAD", "refs/heads/alias"]);

        // Positive control: Git itself (and `clean_in_yard.sh`) resolves chained symbolic HEAD.
        let expected = crate::update::tests::git(repo, &["rev-parse", "-q", "--verify", "HEAD"])
            .trim()
            .to_owned();
        assert_eq!(expected.len(), 40);

        let resolved = read_head_commit(repo).unwrap_or_else(|e| {
            panic!("read_head_commit should resolve chained symbolic ref {expected}, got: {e}")
        });
        assert_eq!(resolved, expected);

        // The longest chain that Git follows: `HEAD` and four more names.
        let sure = |args: &[&str]| {
            use crate::handover::fixtures::{git_program, test_git};
            let _guard = crate::yards::FORK_GUARD.read().unwrap();
            let out = test_git::git_command_with(repo, &git_program())
                .args(args)
                .output()
                .unwrap();
            (out.status.success(), String::from_utf8(out.stdout).unwrap())
        };
        for (name, target) in [("b", "main"), ("a", "b")] {
            crate::update::tests::git(
                repo,
                &[
                    "symbolic-ref",
                    &format!("refs/heads/{name}"),
                    &format!("refs/heads/{target}"),
                ],
            );
        }
        crate::update::tests::git(repo, &["symbolic-ref", "refs/heads/alias", "refs/heads/a"]);
        assert_eq!(
            sure(&["rev-parse", "-q", "--verify", "HEAD"]),
            (true, format!("{expected}\n"))
        );
        assert_eq!(read_head_commit(repo).unwrap(), expected);

        // One name more, and Git gives up; so does Sandyard, with the words it has for this.
        crate::update::tests::git(repo, &["symbolic-ref", "refs/heads/b", "refs/heads/c"]);
        crate::update::tests::git(repo, &["symbolic-ref", "refs/heads/c", "refs/heads/main"]);
        assert!(!sure(&["rev-parse", "-q", "--verify", "HEAD"]).0);
        let err = read_head_commit(repo).unwrap_err();
        assert_eq!(err.kind, RefusalKind::UnsafeFolder, "{err}");
        assert!(err.message.contains("does not hold a commit hash"), "{err}");

        // A loop of names ends, as it does in Git.
        crate::update::tests::git(repo, &["symbolic-ref", "refs/heads/a", "refs/heads/alias"]);
        assert!(!sure(&["rev-parse", "-q", "--verify", "HEAD"]).0);
        let err = read_head_commit(repo).unwrap_err();
        assert!(err.message.contains("does not hold a commit hash"), "{err}");

        // A name on the way that leads out of the folder of Git is refused before it is read.
        std::fs::write(
            repo.join(".git/refs/heads/alias"),
            "ref: refs/../../a.txt\n",
        )
        .unwrap();
        let err = read_head_commit(repo).unwrap_err();
        assert!(err.message.contains("HEAD names an invalid ref."), "{err}");
        std::fs::write(repo.join(".git/refs/heads/alias"), "ref: HEAD\n").unwrap();
        let err = read_head_commit(repo).unwrap_err();
        assert!(err.message.contains("HEAD names an invalid ref."), "{err}");
    }
}
