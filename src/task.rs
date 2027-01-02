//! `sandyard task`: one task for a yard, for a program that waits until it has ended.
//!
//! The run is a [`crate::types::RunMode::WaitedFor`]. When this program is asked to end, it orders the
//! supervisor to stop the yard, and reports the end. When it is killed so hard that it can say nothing,
//! the supervisor sees that, `sandyard ls` tells it, and the run goes on until its time limit.
//!
//! Standard output receives exactly one versioned JSON report ([`report::TaskReport`]) containing
//! only facts observed outside the yard. Standard error receives only fixed sentences of ours.
//! Both output streams of the agent are escaped and written to `RUN.output` (`0600`) beside the
//! run's log, capped at [`MAX_OUTPUT_BYTES`].

pub mod report;

use std::io::Write;
use std::path::PathBuf;

use crate::cli::{Typed, parse_run_overrides, resolve_project_dir, with_resolve};
use crate::log::open_task_output_file;
use crate::run::{Waiting, wait_for_run};
use crate::task::report::{EXIT_REPORT_WRITE_FAILED, TaskEnd, TaskReport, build_report};
use crate::terminal::StopLine;
use crate::types::{
    PresetKind, REFUSAL_EXIT_CODE, Refusal, RefusalKind, RunId, RunOutcome, RunRequest,
    SandyardPaths, SandyardResult, YardId,
};

/// Maximum size of one task's captured agent output file (`RUN.output`): 64 MiB (first value).
pub const MAX_OUTPUT_BYTES: u64 = 64 * 1024 * 1024;

const TRUNCATED_MARKER: &[u8] = b"\n[sandyard: output truncated at 64 MiB]\n";
const INPUT_FAILED: &str =
    "sandyard: error: could not read the input of the task and sent no end of it to the command.";
const REPORT_WRITE_FAILED: &str = "sandyard: error: could not write the task report.";

/// The words of `sandyard run` that mean something without a terminal.
#[derive(Debug, clap::Args)]
#[command(mut_arg("rm", |arg| arg.help("Refused, because the files of a task stay")))]
pub struct TaskArgs {
    /// The most memory for this run, at least 256MiB, for example 6G or 512MiB.
    #[arg(long)]
    memory: Option<String>,

    /// The most processes and threads for this run, at least 64.
    #[arg(long)]
    max_processes: Option<u32>,

    /// The most processors for this run, from 0.1 to 1024, for example 1.5.
    #[arg(long, allow_negative_numbers = true)]
    cpus: Option<f64>,

    /// The run ends after this time, for example 2h, 30m or 45s, also when nobody waits for it any more. The start of the yard counts too.
    #[arg(long, required = true)]
    time_limit: String,

    /// The folder of your project. Without it, the current folder.
    #[arg(long, value_name = "FOLDER")]
    pub(crate) project: Option<PathBuf>,

    /// The name of the yard. Selects that yard, or makes it if it is missing, also when the project has none or one.
    #[arg(long, value_name = "NAME", value_parser = crate::cli::yard_name)]
    yard: Option<YardId>,

    /// Start the agent also when your new commits do not fit its work. It gets them as a
    /// branch `yours/BRANCH`, so that it can merge them.
    #[arg(long)]
    resolve: bool,

    /// Let `sandyard allow` open a server while this yard runs. Only Sandyard's filter then
    /// decides about names.
    #[arg(long)]
    live: bool,

    #[command(flatten)]
    options: Box<crate::types::RunOptions>,

    /// Show this folder in the yard, and let nothing in it change. Can be given again.
    #[arg(long, value_name = "FOLDER")]
    read_only: Vec<PathBuf>,

    /// Give the agent one more variable, with its value written out. Can be given again.
    #[arg(short = 'e', value_name = "NAME=VALUE")]
    env: Vec<String>,

    /// The agent. Without it, give a command after `--`.
    #[arg(value_name = "AGENT")]
    preset: Option<PresetKind>,

    /// The command to run in the yard, or more words for the agent.
    #[arg(last = true)]
    command: Vec<String>,
}

impl TaskArgs {
    /// Even if HOME, WSL or the owner's folders prevent a start, use the same refusal
    /// for these arguments as an ordinary start would.
    pub(crate) fn refuse_early(
        &self,
        refusal: Refusal,
        stdout: &mut impl Write,
        stderr: &mut impl Write,
    ) -> i32 {
        let reason = self.check_cli_only().err().unwrap_or(refusal);
        refused_before_start(stdout, stderr, &reason)
    }

    pub(crate) fn check_cli_only(&self) -> SandyardResult<()> {
        if self.options.rm {
            return Err(Refusal::new(
                RefusalKind::InvalidCommand,
                "`sandyard task` does not take `--rm`, because the files of a task stay.",
            )
            .with_hint("Leave it out. To delete the yard after the task: sandyard delete"));
        }
        let _ = parse_run_overrides(
            self.memory.clone(),
            self.max_processes,
            self.cpus,
            Some(self.time_limit.clone()),
        )?;
        Ok(())
    }

    fn request(self) -> SandyardResult<RunRequest> {
        self.check_cli_only()?;
        let whole = |p: &PathBuf| std::path::absolute(p).unwrap_or(p.clone()).into_os_string();
        let resolve_command = with_resolve(Typed {
            start: "sandyard task --resolve",
            run_options: &self.options,
            options: [
                ("--memory", self.memory.clone().map(Into::into)),
                (
                    "--max-processes",
                    self.max_processes.map(|n| n.to_string().into()),
                ),
                ("--cpus", self.cpus.map(|n| n.to_string().into())),
                ("--time-limit", Some(self.time_limit.clone().into())),
                ("--project", self.project.as_ref().map(whole)),
                ("--yard", self.yard.as_ref().map(|y| y.to_string().into())),
                ("--detach-keys", None),
            ],
            unattended: false,
            live: self.live,
            read_only: self.read_only.iter().map(|p| whole(p).into()).collect(),
            env: &self.env,
            preset: self.preset,
            command: &self.command,
        });
        Ok(RunRequest {
            project_dir: resolve_project_dir(self.project)?,
            preset: self.preset,
            command: self.command,
            yard: self.yard,
            unattended_flag: false,
            overrides: parse_run_overrides(
                self.memory,
                self.max_processes,
                self.cpus,
                Some(self.time_limit),
            )?,
            resolve: self.resolve,
            resolve_command,
            live: self.live,
            options: *self.options,
            read_only: self.read_only,
            env: self.env,
            detach_keys: None,
        })
    }
}

/// Runs the task, captures agent output into `RUN.output`, waits for its end, and writes one
/// facts-only JSON report to `stdout`. Only fixed sentences of ours are written to `stderr`.
pub fn run_task_command(
    paths: &SandyardPaths,
    args: TaskArgs,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> SandyardResult<i32> {
    let request = match args.request() {
        Ok(request) => request,
        Err(refusal) => {
            return Ok(refused_before_start(stdout, stderr, &refusal));
        }
    };
    let mut capture = TaskOutput::new(paths.clone(), MAX_OUTPUT_BYTES);
    // Move the active `StopLine` out of `Waiting` so signal protection stays installed across
    // output flushing, offline inspection, and writing+flushing the JSON report.
    let (
        outcome,
        outcome_from_log,
        input_failed,
        project,
        yard,
        run,
        start_tips,
        start_facts,
        stop_facts,
        _stop_line,
        asked_by_the_end,
    ) = {
        let mut on_output = |run_id: &RunId, is_error: bool, bytes: &[u8]| {
            capture.write_chunk(run_id, is_error, bytes, stderr);
        };
        let mut waiting = Waiting::new(&mut on_output);
        let outcome = wait_for_run(paths, request, &mut waiting);
        // Each request to stop up to here belongs to the run. One that comes later, also while the
        // output is still written, ends the look at the work.
        let asked_by_the_end = StopLine::times_asked();
        let line = waiting.take_line();
        (
            outcome,
            waiting.outcome_from_log,
            waiting.input_failed,
            waiting.project,
            waiting.yard,
            waiting.run,
            waiting.start_tips,
            waiting.start_facts,
            waiting.stop_facts,
            line,
            asked_by_the_end,
        )
    };
    capture.finish(stderr);
    let was_asked = StopLine::was_asked();
    let mut report = build_report(
        paths,
        project.as_ref(),
        yard,
        run,
        start_tips,
        start_facts,
        stop_facts,
        &outcome,
        outcome_from_log,
        was_asked,
        asked_by_the_end,
    );
    if input_failed {
        report.end = report.end.without_whole_input();
        let _ = writeln!(stderr, "{INPUT_FAILED}");
    }
    if report.end == TaskEnd::NotStarted {
        match &outcome {
            Ok(RunOutcome::Refused(refusal)) | Err(refusal) => {
                write_start_refusal(stderr, refusal, report.run.is_some());
            }
            Ok(RunOutcome::Finished(end)) => {
                let _ = writeln!(stderr, "sandyard: refused: not-started");
                if end.reason == crate::types::EndReason::CommandNotStarted {
                    let _ = writeln!(stderr, "{TRY_RUN}");
                }
            }
        }
    }
    let exit_code = deliver_report(stdout, stderr, &report);
    drop(_stop_line);
    Ok(exit_code)
}

/// Strictly delivers one JSON report line to `stdout` and flushes it. Any write or flush error
/// (including a closed pipe) fails closed with [`EXIT_REPORT_WRITE_FAILED`], writes one fixed
/// line to `stderr`, and never retries or emits a second line.
pub(crate) fn deliver_report(
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    report: &TaskReport,
) -> i32 {
    let Ok(line) = crate::json::to_line(report) else {
        let _ = writeln!(stderr, "{REPORT_WRITE_FAILED}");
        return EXIT_REPORT_WRITE_FAILED;
    };
    if stdout.write_all(line.as_bytes()).is_err() || stdout.flush().is_err() {
        let _ = writeln!(stderr, "{REPORT_WRITE_FAILED}");
        return EXIT_REPORT_WRITE_FAILED;
    }
    report.end.exit_code()
}

/// Only a command-line error leaves stdout empty. A parsed limit outside the rules
/// gets the same `not-started` report as other refused starts.
fn refused_before_start(
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    refusal: &Refusal,
) -> i32 {
    if refusal.kind == RefusalKind::InvalidCommand {
        write_cli_refusal(refusal, stderr);
        return REFUSAL_EXIT_CODE;
    }
    write_start_refusal(stderr, refusal, false);
    let report = TaskReport::not_started(None, None);
    deliver_report(stdout, stderr, &report)
}

const TRY_RUN: &str =
    "To see why, use `sandyard run` with the same arguments (this can start the command).";

/// Never copy a message or hint into the task's output. A preview leaves out the details of
/// most refusals and does not check the agent's program or sign-in at all.
fn write_start_refusal(stderr: &mut impl Write, refusal: &Refusal, has_run: bool) {
    use crate::presets::{MODEL_NOT_PASSED_HINT, MODEL_PRESET_UNSUPPORTED_HINT};
    use crate::types::RefusalKind::*;

    let code = fixed_code(&refusal.code);
    let _ = writeln!(stderr, "sandyard: refused: {code}");
    match (refusal.kind, refusal.hint.as_deref()) {
        (SignInRequired, _) => {
            if let Some(agent) = crate::printed::agent() {
                let _ = writeln!(
                    stderr,
                    "Sign in once in a terminal with `sandyard run {agent}` for the same project \
                     and yard."
                );
            }
        }
        (UnsupportedSystem | NotAGitRepository | ApprovalRequired, _)
        | (InvalidCommand, Some(crate::routes::MODEL_AMBIGUOUS_HINT))
        | (
            InvalidRules,
            Some(
                MODEL_NOT_PASSED_HINT
                | MODEL_PRESET_UNSUPPORTED_HINT
                | crate::model::MODEL_SERVER_MISSING_HINT
                | crate::cli::CPU_MINIMUM,
            ),
        ) => {
            let _ = writeln!(
                stderr,
                "To see why, use `sandyard run --dry-run` with the same arguments."
            );
        }
        // A fault in the waiting program itself need not happen with `run`.
        (InternalError | OutputFailed, _) if has_run => {}
        _ => {
            let _ = writeln!(stderr, "{TRY_RUN}");
        }
    }
}

pub(crate) fn fixed_code(code: &str) -> &str {
    let valid = !code.is_empty()
        && code.len() <= 64
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if valid { code } else { "refused" }
}

fn write_cli_refusal(refusal: &Refusal, stderr: &mut impl Write) {
    let code = fixed_code(&refusal.code);
    if refusal.message.contains("the files of a task stay") {
        let _ = writeln!(
            stderr,
            "sandyard: refused: {code}\n`sandyard task` does not take `--rm`, because the files of a task stay."
        );
    } else {
        let _ = writeln!(stderr, "sandyard: refused: {code}");
    }
}

/// Captures both stdout and stderr of the agent into `RUN.output` (`0600` in `0700` `logs_dir`),
/// escaping control and invisible characters while preserving ordinary newlines and tabs, and
/// capping the file at `limit` bytes. Once full or on any write error (such as a full disk),
/// silently discards further bytes so the agent never hangs.
pub(crate) struct TaskOutput {
    paths: SandyardPaths,
    limit: u64,
    noun: &'static str,
    file: Option<Box<dyn Write + Send>>,
    written: u64,
    stopped: bool,
    warned_write: bool,
    pending_out: Vec<u8>,
    pending_err: Vec<u8>,
}

impl TaskOutput {
    pub(crate) fn new(paths: SandyardPaths, limit: u64) -> Self {
        Self::new_for(paths, limit, "task")
    }

    pub(crate) fn new_for(paths: SandyardPaths, limit: u64, noun: &'static str) -> Self {
        Self {
            paths,
            limit,
            noun,
            file: None,
            written: 0,
            stopped: false,
            warned_write: false,
            pending_out: Vec::new(),
            pending_err: Vec::new(),
        }
    }

    pub(crate) fn write_chunk(
        &mut self,
        run_id: &RunId,
        is_error: bool,
        bytes: &[u8],
        stderr: &mut impl Write,
    ) {
        if self.stopped || bytes.is_empty() {
            return;
        }
        if self.file.is_none() && !self.open_file(run_id, stderr) {
            self.stopped = true;
            return;
        }
        let escaped = {
            let pending = if is_error {
                &mut self.pending_err
            } else {
                &mut self.pending_out
            };
            escape_stream_chunk(pending, bytes, false)
        };
        self.write_escaped(escaped.as_bytes(), stderr);
    }

    /// Flushes any trailing incomplete UTF-8 bytes at the end of the run.
    pub(crate) fn finish(&mut self, stderr: &mut impl Write) {
        if self.stopped || self.file.is_none() {
            self.pending_out.clear();
            self.pending_err.clear();
            return;
        }
        let tail_out = escape_stream_chunk(&mut self.pending_out, &[], true);
        if !tail_out.is_empty() {
            self.write_escaped(tail_out.as_bytes(), stderr);
        }
        let tail_err = escape_stream_chunk(&mut self.pending_err, &[], true);
        if !tail_err.is_empty() {
            self.write_escaped(tail_err.as_bytes(), stderr);
        }
        let flush_err = self.file.as_mut().is_some_and(|file| file.flush().is_err());
        if flush_err {
            self.stopped = true;
            self.warn_write_once(stderr);
        }
    }

    fn open_file(&mut self, run_id: &RunId, stderr: &mut impl Write) -> bool {
        match open_task_output_file(&self.paths, run_id, stderr) {
            Some(file) => {
                self.file = Some(Box::new(file));
                true
            }
            None => {
                let _ = writeln!(
                    stderr,
                    "sandyard: warning: this {} has no output file.",
                    self.noun
                );
                false
            }
        }
    }

    fn write_escaped(&mut self, bytes: &[u8], stderr: &mut impl Write) {
        if self.stopped || bytes.is_empty() {
            return;
        }
        let Some(file) = &mut self.file else {
            self.stopped = true;
            return;
        };
        let marker = if self.limit >= TRUNCATED_MARKER.len() as u64 {
            TRUNCATED_MARKER
        } else {
            b""
        };
        let room_for_body = self.limit.saturating_sub(marker.len() as u64);
        if self.written + bytes.len() as u64 <= room_for_body {
            if file.write_all(bytes).is_err() {
                self.stopped = true;
                self.warn_write_once(stderr);
                return;
            }
            self.written += bytes.len() as u64;
            return;
        }
        // Exceeding limit: write as much as fits on a UTF-8 character boundary before the
        // truncation marker, append the marker, and stop writing (draining all subsequent chunks
        // without hanging the agent).
        let mut take = (room_for_body.saturating_sub(self.written) as usize).min(bytes.len());
        while take > 0 && take < bytes.len() && (bytes[take] & 0xC0) == 0x80 {
            take -= 1;
        }
        if take > 0 && file.write_all(&bytes[..take]).is_err() {
            self.stopped = true;
            self.warn_write_once(stderr);
            return;
        }
        if (!marker.is_empty() && file.write_all(marker).is_err()) || file.flush().is_err() {
            self.stopped = true;
            self.warn_write_once(stderr);
            return;
        }
        self.written = self.limit;
        self.stopped = true;
    }

    fn warn_write_once(&mut self, stderr: &mut impl Write) {
        if !self.warned_write {
            let _ = writeln!(
                stderr,
                "sandyard: warning: could not write the output of the {}.",
                self.noun
            );
            self.warned_write = true;
        }
    }
}

/// Escapes one chunk of agent stdout/stderr for a person reading `RUN.output`.
/// Ordinary newlines (`\n`) and tabs (`\t`) stay readable; carriage returns (`\r`), ESC (`\x1b`),
/// all other control codes, invisible/bidi Unicode characters, and invalid UTF-8 bytes become
/// visible escape sequences. Incomplete trailing UTF-8 sequences are held in `pending` until the
/// next chunk arrives (or flushed as `\xNN` when `eof` is true).
pub(crate) fn escape_stream_chunk(pending: &mut Vec<u8>, bytes: &[u8], eof: bool) -> String {
    let mut input = Vec::with_capacity(pending.len() + bytes.len());
    input.extend_from_slice(pending);
    input.extend_from_slice(bytes);
    pending.clear();

    let mut out = String::with_capacity(input.len());
    let mut pos = 0;
    while pos < input.len() {
        match std::str::from_utf8(&input[pos..]) {
            Ok(valid) => {
                push_escaped_str(&mut out, valid);
                break;
            }
            Err(err) => {
                let valid_len = err.valid_up_to();
                if valid_len > 0 {
                    // SAFETY: `from_utf8` verified `input[pos..pos + valid_len]` is valid UTF-8.
                    let valid = std::str::from_utf8(&input[pos..pos + valid_len]).unwrap();
                    push_escaped_str(&mut out, valid);
                    pos += valid_len;
                }
                match err.error_len() {
                    Some(bad_len) => {
                        for &b in &input[pos..pos + bad_len] {
                            out += &format!("\\x{b:02x}");
                        }
                        pos += bad_len;
                    }
                    None => {
                        if eof {
                            for &b in &input[pos..] {
                                out += &format!("\\x{b:02x}");
                            }
                        } else {
                            pending.extend_from_slice(&input[pos..]);
                        }
                        break;
                    }
                }
            }
        }
    }
    out
}

fn push_escaped_str(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '\n' | '\t' | ' ' => out.push(c),
            '\r' => out.push_str("\\r"),
            _ if c.is_ascii_control() => out.push_str(&format!("\\x{:02x}", c as u32)),
            _ if is_output_unseen(c) => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            _ => out.push(c),
        }
    }
}

fn is_output_unseen(c: char) -> bool {
    c.is_control()
        || c.is_whitespace()
        || matches!(
            c,
            '\u{ad}'
                | '\u{34f}'
                | '\u{61c}'
                | '\u{70f}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff0}'..='\u{fffb}'
                | '\u{fffe}'..='\u{ffff}'
                | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::folders::ensure_private_dir;
    use crate::log::run_output_path;
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_failure_of_the_waiter_does_not_suggest_starting_the_command_again() {
        for kind in [RefusalKind::InternalError, RefusalKind::OutputFailed] {
            let refusal = Refusal::new(kind, "private details").with_hint("private hint");
            let mut err = Vec::new();
            write_start_refusal(&mut err, &refusal, true);
            let expected = format!("sandyard: refused: {}\n", kind.default_code());
            assert_eq!(err, expected.as_bytes());
        }
    }

    #[test]
    fn task_retry_names_the_chosen_yard_once() {
        use crate::cli::{Command, parse_args};
        for name in ["other", "-demo"] {
            let chosen = YardId::new(name).unwrap();
            for explicit in [false, true] {
                let option = format!("--yard={name}");
                let words = ["sandyard", "task", "--time-limit", "45s"]
                    .into_iter()
                    .chain(explicit.then_some(option.as_str()))
                    .chain(["--", "/usr/bin/true"]);
                let Command::Task(args) = parse_args(words).unwrap().command else {
                    unreachable!()
                };
                let request = args.request().unwrap();
                let retry =
                    crate::run::resolve_in(request.resolve_command, request.yard.as_ref(), &chosen);
                let Command::Task(again) = parse_args(retry.split_whitespace()).unwrap().command
                else {
                    panic!("{retry}")
                };
                assert_eq!(again.yard.as_ref(), Some(&chosen), "{retry}");
                assert_eq!(retry.matches("--yard").count(), 1, "{retry}");
                assert!(again.resolve);
                assert_eq!(again.time_limit, "45s");
                assert_eq!(again.command, request.command);
            }
        }
    }

    #[test]
    fn stream_escaping_makes_control_and_bidi_visible_across_chunk_boundaries() {
        let mut pending = Vec::new();
        // Split U+202E (E2 80 AE) across two chunks, plus ESC, CR, NUL, and invalid 0xFF.
        let part1 = b"hello\x1b[2J\r\x00\xff\xe2\x80";
        let part2 = b"\xaeworld\n\tok\n";
        let mut out = escape_stream_chunk(&mut pending, part1, false);
        assert_eq!(pending, b"\xe2\x80");
        out += &escape_stream_chunk(&mut pending, part2, false);
        out += &escape_stream_chunk(&mut pending, &[], true);
        assert_eq!(out, "hello\\x1b[2J\\r\\x00\\xff\\u{202e}world\n\tok\n");
    }

    #[test]
    fn task_output_creates_0600_file_caps_size_and_drains_without_error() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(tmp.path());
        let run = RunId::new("20261226T080000-001-00000001").unwrap();
        let limit = 256u64;
        let mut cap = TaskOutput::new(paths.clone(), limit);
        let mut err = Vec::new();
        for _ in 0..10 {
            cap.write_chunk(&run, false, &[b'A'; 100], &mut err);
        }
        cap.finish(&mut err);
        assert!(err.is_empty(), "{}", String::from_utf8_lossy(&err));
        let path = run_output_path(&paths, &run);
        let meta = fs::symlink_metadata(&path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert!(meta.len() <= limit, "len {} > {limit}", meta.len());
        let body = fs::read_to_string(&path).unwrap();
        assert!(body.contains("output truncated"), "{body:?}");
    }

    #[test]
    fn task_output_truncates_on_utf8_character_boundary() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(tmp.path());
        let run = RunId::new("20261226T080000-001-00000002").unwrap();
        // Room for body = 5 bytes, while "ééé" is 6 UTF-8 bytes (2 bytes each).
        let limit = TRUNCATED_MARKER.len() as u64 + 5;
        let mut cap = TaskOutput::new(paths.clone(), limit);
        let mut err = Vec::new();
        cap.write_chunk(&run, false, "ééé".as_bytes(), &mut err);
        cap.finish(&mut err);
        assert!(err.is_empty(), "{}", String::from_utf8_lossy(&err));
        let raw = fs::read(run_output_path(&paths, &run)).unwrap();
        let text = String::from_utf8(raw).expect("truncated output must stay valid UTF-8");
        assert!(
            text.starts_with("éé\n[sandyard: output truncated"),
            "{text:?}"
        );
    }

    #[test]
    fn task_output_handles_unwritable_logs_dir_without_panicking() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(tmp.path());
        ensure_private_dir(&paths.logs_dir).unwrap();
        fs::set_permissions(&paths.logs_dir, Permissions::from_mode(0o500)).unwrap();
        let run = RunId::new("20261226T080000-001-00000003").unwrap();
        let mut cap = TaskOutput::new(paths.clone(), 1024);
        let mut err = Vec::new();
        cap.write_chunk(&run, false, b"agent words", &mut err);
        cap.write_chunk(&run, true, b"more agent words", &mut err);
        cap.finish(&mut err);
        fs::set_permissions(&paths.logs_dir, Permissions::from_mode(0o700)).unwrap();
        let err_text = String::from_utf8(err).unwrap();
        assert_eq!(
            err_text,
            "sandyard: warning: this task has no output file.\n"
        );
        assert!(!run_output_path(&paths, &run).exists());
        assert!(!err_text.contains("agent words"), "{err_text:?}");
    }

    #[test]
    fn task_output_handles_full_disk_mid_stream_and_keeps_draining() {
        struct FullAfter {
            left: usize,
            saved: Vec<u8>,
        }
        impl Write for FullAfter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if self.left == 0 {
                    return Err(std::io::Error::from(std::io::ErrorKind::StorageFull));
                }
                let n = buf.len().min(self.left);
                self.saved.extend_from_slice(&buf[..n]);
                self.left -= n;
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(tmp.path());
        let run = RunId::new("20261226T080000-001-00000004").unwrap();
        let mut cap = TaskOutput::new(paths, 1024);
        cap.file = Some(Box::new(FullAfter {
            left: 10,
            saved: Vec::new(),
        }));
        let mut err = Vec::new();
        cap.write_chunk(&run, false, b"0123456789overflow-secret-words", &mut err);
        cap.write_chunk(&run, true, b"more-secret-words-after-full", &mut err);
        cap.finish(&mut err);
        assert!(cap.stopped);
        let err_text = String::from_utf8(err).unwrap();
        assert_eq!(
            err_text.matches("could not write the output").count(),
            1,
            "should warn exactly once: {err_text:?}"
        );
        assert!(!err_text.contains("secret-words"), "{err_text:?}");
        assert!(!err_text.contains("no output file"), "{err_text:?}");
    }

    #[test]
    fn deliver_report_fails_closed_on_write_or_flush_error_without_retry() {
        struct FailWriter {
            allow_bytes: usize,
            fail_flush: bool,
            kind: std::io::ErrorKind,
            writes: usize,
            written: Vec<u8>,
        }
        impl Write for FailWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.writes += 1;
                if self.allow_bytes == 0 {
                    return Err(std::io::Error::from(self.kind));
                }
                let n = buf.len().min(self.allow_bytes);
                self.written.extend_from_slice(&buf[..n]);
                self.allow_bytes -= n;
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                if self.fail_flush {
                    return Err(std::io::Error::from(self.kind));
                }
                Ok(())
            }
        }

        let report = TaskReport {
            end: TaskEnd::WithCommits,
            commits: Some(1),
            files_changed: Some(1),
            exit_code: Some(0),
            ..TaskReport::not_started(
                Some(YardId::new("yard-1").unwrap()),
                Some(RunId::new("20261226T080000-001-00000005").unwrap()),
            )
        };

        // Control: healthy writer delivers one line and returns 0.
        let mut ok_out = Vec::new();
        let mut ok_err = Vec::new();
        assert_eq!(deliver_report(&mut ok_out, &mut ok_err, &report), 0);
        assert!(ok_err.is_empty());
        assert_eq!(String::from_utf8(ok_out).unwrap().lines().count(), 1);

        for (name, allow_bytes, fail_flush, kind) in [
            ("broken-pipe", 0, false, std::io::ErrorKind::BrokenPipe),
            ("partial-enospc", 12, false, std::io::ErrorKind::StorageFull),
            (
                "flush-error",
                usize::MAX,
                true,
                std::io::ErrorKind::StorageFull,
            ),
        ] {
            let mut out = FailWriter {
                allow_bytes,
                fail_flush,
                kind,
                writes: 0,
                written: Vec::new(),
            };
            let mut err = Vec::new();
            let code = deliver_report(&mut out, &mut err, &report);
            assert_eq!(code, 16, "{name}");
            assert_ne!(code, 0, "{name}");
            let err_text = String::from_utf8(err).unwrap();
            assert_eq!(
                err_text, "sandyard: error: could not write the task report.\n",
                "{name}"
            );
            // Must never retry with a second report line.
            assert!(
                out.written.iter().filter(|&&b| b == b'\n').count() <= 1,
                "{name}: {:?}",
                String::from_utf8_lossy(&out.written)
            );
            if allow_bytes == 0 {
                assert_eq!(out.writes, 1, "{name}");
            }
        }
    }
}
