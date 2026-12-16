//! `sandyard run`: the owner's side of a run, from the first look at the yard to the reason for
//! the end.
//!
//! **Nothing starts before every protection has passed.** The launcher holds the lock of the yard
//! meanwhile, and gives it to the service. From then on the service alone decides, and the
//! launcher shows what it says.

use std::fs::{self, File};
use std::io::{self, IsTerminal, Read, Write};
use std::path::Path;
use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant};

use crate::budget::SLICE;
use crate::check::require_all_protections;
use crate::folders::ensure_private_dir;
use crate::land::{already_landed, finish_locked};
use crate::log::{finish_run_log, read_run_log};
use crate::presets::{find_agent_program, get_preset, has_sign_in, passed_over};
use crate::printed;
use crate::report::after_a_run;
use crate::rules::load_effective_rules;
use crate::service::{
    clean_dead_runs, forget_yard_service, run_cleanup_role, service_result, start_yard_service,
    stop_yard_service, write_start_spec,
};
use crate::starter::expected_env_names;
use crate::terminal::{
    connect_launcher_channel, handoff_yard_lock, hold_interrupts, was_interrupted,
};
use crate::tools::{Owner, validate_tool_dirs};
use crate::types::{
    EndReason, LogEvent, PresetSpec, ProjectIdentity, Refusal, RefusalKind, RunEnd, RunId, RunMode,
    RunOutcome, RunRequest, SandyardPaths, SandyardResult, ServiceSpec, SupervisorStartSpec,
    Timestamp, YardLayout,
};
use crate::unattended::{detect_run_mode, logout_warning};
use crate::yards::{
    YardLock, acquire_yard, cleanup_abandoned_temp_dirs, identify_project, name_in_commands,
    read_copy_metadata, yards_in_use,
};

pub(crate) mod texts;

/// systemd gives a yard 15 seconds to end, and then 15 more to its cleanup.
const END_TIME: Duration = Duration::from_secs(35);

fn failed(what: &str) -> impl Fn(io::Error) -> Refusal {
    move |e| {
        Refusal::new(
            RefusalKind::InternalError,
            format!("Could not {what}: {e}."),
        )
    }
}

/// Says something to the owner, who may be gone.
fn tell(text: &str) {
    let _ = io::stderr().write_all(text.as_bytes());
}

fn warn(message: &str) {
    tell(&texts::warning(message));
}

/// Runs an agent preset or arbitrary command inside a yard.
///
/// An error and [`RunOutcome::Refused`] both mean that the command has not run.
pub fn run_command(paths: &SandyardPaths, request: RunRequest) -> SandyardResult<RunOutcome> {
    if request.preset.is_none() && request.command.is_empty() {
        return Err(texts::nothing_to_run());
    }
    let preset = request.preset.map(get_preset).transpose()?;
    clean_up(paths);
    let project = identify_project(&request.project_dir)?;
    let yard = request.yard.as_ref();
    let (layout, lock) = acquire_yard(paths, &project, request.preset, yard)?;
    if layout.staging_dir.is_some() && yard.is_none() {
        let in_use = yards_in_use(paths, &project, request.preset).unwrap_or_default();
        tell(&texts::another_yard(&in_use));
    }
    name_in_commands(paths, &project, &layout.yard_id);
    match prepare(paths, &request, preset, project, layout, &lock) {
        Ok(ready) => match launch(ready, lock) {
            Ok(RunOutcome::Refused(refusal)) => Ok(RunOutcome::Refused(with_next_step(refusal))),
            outcome => outcome.map_err(with_next_step),
        },
        Err(refusal) => {
            // A new yard is only an empty folder so far.
            drop(lock);
            delete_unfinished_yards(paths);
            Err(with_next_step(refusal))
        }
    }
}

/// Most refusals know better what helps.
fn with_next_step(refusal: Refusal) -> Refusal {
    match refusal.hint {
        None => refusal.with_hint(texts::TRY_AGAIN),
        Some(_) => refusal,
    }
}

/// Puts away what runs have left that ended without their launcher. Nothing here stops a start.
pub(crate) fn clean_up(paths: &SandyardPaths) {
    match clean_dead_runs(paths) {
        Ok(sweep) => {
            for run in sweep.cleaned {
                add_last_line(paths, &run.run_id, run.result.and_then(|r| r.reason));
            }
            sweep.problems.iter().for_each(|problem| warn(problem));
        }
        Err(e) => warn(&e.message),
    }
    delete_unfinished_yards(paths);
}

fn delete_unfinished_yards(paths: &SandyardPaths) {
    if let Err(e) = cleanup_abandoned_temp_dirs(paths) {
        warn(&e.message);
    }
}

/// A run that was killed early has no log, and one that ended by itself has its last line.
fn add_last_line(paths: &SandyardPaths, run: &RunId, reason: Option<EndReason>) {
    if fs::symlink_metadata(paths.run_log_path(run)).is_ok() {
        let reason = reason.unwrap_or(EndReason::SupervisorError);
        if let Err(e) = finish_run_log(paths, run, reason, None) {
            warn(&texts::no_last_line(run, &e.message));
        }
    }
}

/// A start that nothing has refused, and what only its message needs.
struct Ready {
    start: SupervisorStartSpec,
    has_sign_in: bool,
    /// The names of everything that the command finds in its environment.
    variables: Vec<String>,
    /// About another program of the same name, see [`passed_over`].
    other_program: Option<String>,
}

/// Everything that can refuse the start before there is a service. The strict check comes last,
/// because the other answers are quicker.
fn prepare(
    paths: &SandyardPaths,
    request: &RunRequest,
    preset: Option<PresetSpec>,
    project: ProjectIdentity,
    layout: YardLayout,
    lock: &YardLock,
) -> SandyardResult<Ready> {
    // If an earlier `land` ended before its note, the note comes before anything else looks at the
    // copy. A new yard has no copy, and neither has another worktree in an old one.
    if layout.copy_meta_file.symlink_metadata().is_ok()
        && let Some(there) = finish_locked(&layout, lock)?
    {
        tell(&already_landed(&there));
    }

    let rules = Some(&*layout.yard_rules_file);
    let effective_rules = load_effective_rules(paths, rules, preset.as_ref(), &request.overrides)?;
    let owner = Owner::from_env(paths)?;
    let tool_dirs = validate_tool_dirs(&effective_rules.rules.tool_dirs, &owner)?;
    let (mut command, mut other_program) = (Vec::new(), None);
    if let Some(preset) = &preset {
        let search = std::env::var_os("PATH");
        let program = find_agent_program(preset, &tool_dirs, &owner, search.as_deref())?;
        other_program = passed_over(preset, &tool_dirs, &owner, search.as_deref(), &program);
        let program = program.into_os_string().into_string().map_err(|_| {
            let reason = format!("The path of {} is not valid UTF-8.", preset.display_name);
            Refusal::new(RefusalKind::SetupFailed, reason)
        })?;
        command.push(program);
        command.extend_from_slice(&preset.command[1..]);
    }
    command.extend_from_slice(&request.command);

    let terminals = [
        io::stdin().is_terminal(),
        io::stdout().is_terminal(),
        io::stderr().is_terminal(),
    ];
    // An agent can be answered only when its input and its output are the terminal.
    let has_tty = terminals.iter().all(|t| *t);
    let mode = detect_run_mode(request.unattended_flag, terminals.contains(&true));
    let mut signed_in = true;
    if let Some(preset) = &preset {
        signed_in = has_sign_in(preset, &layout.yard_home)?;
        if !signed_in && !has_tty {
            let is_explicit = request.yard.is_some();
            return Err(texts::no_sign_in(preset, &layout.yard_id, is_explicit));
        }
    }

    let variables = expected_env_names(preset.as_ref(), false)?;
    require_all_protections(paths, Some(&effective_rules.rules))?;
    let run_id = new_run_id(paths)?;
    let start = SupervisorStartSpec {
        socket_path: paths.run_socket_path(&run_id),
        run_id,
        paths: paths.clone(),
        project,
        layout,
        effective_rules,
        preset,
        command,
        mode,
        has_tty,
        resolve: request.resolve,
        resolve_command: request.resolve_command.clone(),
        place: printed::place(),
        live: request.live,
    };
    Ok(Ready {
        start,
        has_sign_in: signed_in,
        variables,
        other_program,
    })
}

/// The time, so that the names sort, and a random part for two starts at once. The logs stay, so
/// a name that has one is never used again.
fn new_run_id(paths: &SandyardPaths) -> SandyardResult<RunId> {
    let mut random = File::open("/dev/urandom").map_err(failed("make a name for the run"))?;
    loop {
        let mut bytes = [0; 4];
        let read = random.read_exact(&mut bytes);
        read.map_err(failed("make a name for the run"))?;
        let time = Timestamp::now().to_rfc3339().replace(['-', ':'], "");
        let time = time.trim_end_matches('Z').replace('.', "-");
        let name = format!("{time}-{:08x}", u32::from_ne_bytes(bytes));
        let run_id = RunId::new(name)?;
        if fs::symlink_metadata(paths.run_log_path(&run_id)).is_err() {
            return Ok(run_id);
        }
    }
}

/// Starts the service, gives it the lock, and carries the input and the output until the end.
fn launch(ready: Ready, lock: YardLock) -> SandyardResult<RunOutcome> {
    let start = &ready.start;
    // Nothing runs yet, so there is still time to change it.
    if let Some(warning) = logout_warning(start.mode) {
        warn(&warning);
    }
    let service = ServiceSpec {
        run_id: start.run_id.clone(),
        slice_name: SLICE.to_owned(),
        limits: start.effective_rules.rules.limits.clone(),
        supervisor_spec_path: start.paths.run_spec_path(&start.run_id),
        socket_path: start.socket_path.clone(),
    };
    let run = || {
        ensure_private_dir(&start.paths.runtime_dir)?;
        write_start_spec(start, &service.supervisor_spec_path)?;
        start_yard_service(&service)?;
        let channel = handoff_yard_lock(&service.socket_path, lock)?;
        connect_launcher_channel(channel, || tell(&start_message(&ready)))
    };
    let mut outcome = run();
    let mut dropped = None;
    if was_cut_off(start, &outcome) {
        let (run, log) = (&start.run_id, start.paths.run_log_path(&start.run_id));
        // Only a clear answer means that the run has ended.
        let found = search_log(&log, END_TIME, || service_result(run).is_ok());
        dropped = found.dropped;
        match (found.end, &dropped) {
            (Some(end), _) => outcome = Ok(RunOutcome::Finished(end)),
            (None, Some(Dropped::During)) if !found.service_ended => {
                tell(&texts::goes_on_alone(run));
                return outcome;
            }
            _ => (),
        }
    }
    let mut outcome = settle(start, outcome);
    if let Ok(RunOutcome::Finished(end)) = &mut outcome {
        match &dropped {
            Some(Dropped::During) => tell(&texts::went_on_alone()),
            Some(Dropped::AtTheEnd) => tell(&texts::rest_is_gone()),
            Some(Dropped::Perhaps) => tell(texts::output_may_be_missing()),
            None => (),
        }
        let is_cut = dropped.is_some();
        tell(&texts::end(&start.run_id, start.mode, end, is_cut));
        let nothing_to_show = matches!(
            end.reason,
            EndReason::StartRefused | EndReason::CommandNotStarted | EndReason::TerminalClosed
        );
        if !nothing_to_show && dropped != Some(Dropped::During) {
            short_report(start);
        }
        if is_cut {
            // Without a code of its own, the launcher ends with 1. A script that saw a 0 would take
            // the shortened output for the whole one. The message and the log have the true code.
            end.exit_code = None;
        }
    }
    outcome
}

/// Shows what the yard has for the owner. The run is over with its limits, so the launcher asks for it,
/// and whatever happens here changes nothing about how the run has ended.
fn short_report(start: &SupervisorStartSpec) {
    // Ctrl-C ends only the report. The service in it ends when this program does.
    hold_interrupts();
    let (send, report) = std::sync::mpsc::channel();
    let (paths, project) = (start.paths.clone(), start.project.clone());
    let yard = start.layout.yard_id.clone();
    let place = printed::place();
    std::thread::spawn(move || {
        printed::set(place);
        send.send(after_a_run(&paths, &project, &yard))
    });
    let text = loop {
        match report.recv_timeout(Duration::from_millis(20)) {
            Ok(Ok(text)) => break text,
            Ok(Err(e)) => break texts::refused_report(&e),
            Err(RecvTimeoutError::Disconnected) => break texts::no_report("It has failed."),
            Err(RecvTimeoutError::Timeout) if was_interrupted() => {
                break texts::no_report("You have ended it.");
            }
            Err(RecvTimeoutError::Timeout) => (),
        }
    };
    tell(&format!("\n{text}"));
}

fn start_message(ready: &Ready) -> String {
    let start = &ready.start;
    let layout = &start.layout;
    // The supervisor has made the copy, and has given a new yard its final name by now.
    let name = layout.copy_meta_file.file_name().unwrap_or_default();
    let copy = read_copy_metadata(&layout.yard_dir.join(name));
    // Without a readable list, the message names such a file with the others that are not committed.
    let admitted = crate::admit::read_admissions(layout).unwrap_or_default();
    texts::start(&texts::Start {
        run: &start.run_id,
        yard: &layout.yard_id,
        is_first: layout.staging_dir.is_some(),
        project: &start.project,
        copy: copy.ok().as_ref(),
        admitted: admitted.into_keys().collect(),
        preset: start
            .preset
            .as_ref()
            .map(|preset| (preset, &*start.command[0])),
        other_program: ready.other_program.as_deref(),
        has_sign_in: ready.has_sign_in,
        rules: &start.effective_rules.rules,
        variables: &ready.variables,
        mode: start.mode,
        live: start.live,
    })
}

// ---------------------------------------------------------------------------
// The end
// ---------------------------------------------------------------------------

/// Whether an unattended run ended the connection without a last message. Then its supervisor was
/// killed, or it has let go of this launcher, because nobody took the output.
fn was_cut_off(start: &SupervisorStartSpec, outcome: &SandyardResult<RunOutcome>) -> bool {
    start.mode == RunMode::Unattended
        && matches!(
            outcome,
            Ok(RunOutcome::Finished(end))
                if end.reason == EndReason::SupervisorError && end.log_path.is_none()
        )
}

#[derive(Debug, PartialEq)]
enum Dropped {
    During,
    AtTheEnd,
    /// The supervisor could not write everything into the log, so a line about it may be missing.
    Perhaps,
}

/// What the log says about a run that has cut off its launcher.
#[derive(Debug)]
struct Found {
    dropped: Option<Dropped>,
    end: Option<RunEnd>,
    service_ended: bool,
}

/// Waits until the log explains why the connection ended, until the service has ended without an
/// explanation, or until the time is over. The supervisor writes its line a moment after it has
/// let go.
fn search_log(log: &Path, limit: Duration, mut service_ended: impl FnMut() -> bool) -> Found {
    let by = Instant::now() + limit;
    loop {
        // In this order: what an ended service has written is there.
        let service_ended = service_ended();
        let events = read_run_log(log).map_or(Vec::new(), |log| log.events);
        let mut dropped = events.iter().find_map(|event| match event {
            LogEvent::Problem { message, .. } if message == texts::OUTPUT_DROPPED => {
                Some(Dropped::During)
            }
            LogEvent::Problem { message, .. } if message == texts::REST_DROPPED => {
                Some(Dropped::AtTheEnd)
            }
            _ => None,
        });
        let end = events.into_iter().find_map(|event| match event {
            LogEvent::End {
                reason,
                exit_code,
                nono_audit,
                ..
            } => Some(RunEnd {
                reason,
                exit_code,
                signal: None,
                nono_audit,
                log_path: Some(log.to_owned()),
                blocked_hints: Vec::new(),
            }),
            _ => None,
        });
        if let Some(end) = &end
            && matches!(
                end.reason,
                EndReason::LogLimitExceeded | EndReason::SupervisorError
            )
        {
            dropped = dropped.or(Some(Dropped::Perhaps));
        }
        let explained = dropped == Some(Dropped::During) || end.is_some();
        if explained || service_ended || Instant::now() >= by {
            return Found {
                dropped,
                end,
                service_ended,
            };
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Waits for the end of the service, because until then it holds the yard. Then this asks systemd
/// for the reason that a killed supervisor could not give, and lets the service go.
///
/// A problem here is a warning. The outcome stays, because the command has run or not.
fn settle(
    start: &SupervisorStartSpec,
    mut outcome: SandyardResult<RunOutcome>,
) -> SandyardResult<RunOutcome> {
    let (run, paths) = (&start.run_id, &start.paths);
    let unattended = start.mode == RunMode::Unattended;
    // Only this launcher has lost its terminal. The run goes on without it.
    if unattended
        && let Ok(RunOutcome::Finished(end)) = &outcome
        && end.reason == EndReason::TerminalClosed
    {
        return outcome;
    }
    let mut result = wait_for_the_end(run);
    // Nobody would see what happens in it any more. An unattended run is made for that.
    if (outcome.is_err() || !unattended)
        && result
            .as_ref()
            .is_err_and(|e| e.kind == RefusalKind::YardRunning)
    {
        result = stop_yard_service(run).and_then(|()| wait_for_the_end(run));
    }
    let reason = match result {
        Ok(reason) => reason,
        Err(e) => {
            warn(&texts::not_ended(run, &e.message));
            return outcome;
        }
    };
    if !matches!(
        &outcome,
        Ok(RunOutcome::Finished(RunEnd {
            log_path: Some(_),
            ..
        }) | RunOutcome::Refused(_))
    ) {
        // The supervisor has said nothing, so nobody has written the last line.
        add_last_line(paths, run, reason);
        match (&mut outcome, reason) {
            (Ok(RunOutcome::Finished(end)), Some(reason)) => end.reason = reason,
            (Err(refusal), Some(reason)) => texts::ended_before_the_start(refusal, reason),
            // The service was asked to start, and nobody had heard whether it did.
            (Err(refusal), None) => {
                let doubt = format!("Run {run} may still start.");
                let known = "It has ended, and the command has not run.";
                refusal.message = refusal.message.replace(&doubt, known);
            }
            _ => (),
        }
    }
    // In this order: what a sudden death in between leaves still has its record, and so the next
    // command finds it.
    for done in [forget_yard_service(run), run_cleanup_role(run)] {
        if let Err(e) = done {
            warn(&e.message);
        }
    }
    if outcome.is_err() {
        // Without a record of the run, the cleanup knows nothing of its new yard.
        delete_unfinished_yards(paths);
    }
    outcome
}

/// The reason, if only systemd knows it.
fn wait_for_the_end(run: &RunId) -> SandyardResult<Option<EndReason>> {
    let end = Instant::now() + END_TIME;
    loop {
        match service_result(run) {
            Err(e) if e.kind == RefusalKind::YardRunning && Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(10));
            }
            result => return Ok(result?.and_then(|result| result.reason)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::{open_run_log, record_event};
    use crate::types::{NonoAuditStatus, YardId};

    /// The launcher can wake up before the supervisor has written why.
    #[test]
    fn the_launcher_waits_for_the_line_that_explains_the_end() {
        let dir = tempfile::tempdir().unwrap();
        let place = |name: &str| dir.path().join(name);
        let paths = SandyardPaths {
            config_file: place("config.toml"),
            yards_dir: place("yards"),
            reviews_dir: place("reviews"),
            logs_dir: place("logs"),
            runtime_dir: place("runtime"),
        };
        let time = Timestamp::now();
        let problem = |message: &str| LogEvent::Problem {
            time,
            message: message.to_owned(),
        };
        let last = |reason| LogEvent::End {
            time,
            reason,
            exit_code: Some(7),
            nono_audit: NonoAuditStatus::Intact,
        };
        let stopped = |end: &Option<RunEnd>| end.as_ref().map(|end| (end.reason, end.exit_code));
        let seven = Some((EndReason::CommandExited, Some(7)));
        let full = Some((EndReason::LogLimitExceeded, Some(7)));
        let broken = Some((EndReason::SupervisorError, Some(7)));
        let limit = Duration::from_secs(20);

        for (number, (lines, dropped, end)) in [
            (vec![texts::OUTPUT_DROPPED], Some(Dropped::During), None),
            (
                vec![texts::REST_DROPPED, ""],
                Some(Dropped::AtTheEnd),
                seven,
            ),
            (vec!["something else", ""], None, seven),
            // The line about the output may be what the log had no room for.
            (vec!["something else", "full"], Some(Dropped::Perhaps), full),
            // The same when the line could not be written for another reason.
            (
                vec!["something else", "broken"],
                Some(Dropped::Perhaps),
                broken,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let run_id = RunId::new(format!("run-{number}")).unwrap();
            let mut log = open_run_log(&paths, &run_id).unwrap();
            let start = LogEvent::Start {
                time,
                run_id: run_id.clone(),
                yard: YardId::new("yard-1").unwrap(),
                preset: None,
                version: "1".into(),
                allowed_servers: Vec::new(),
                limits: Default::default(),
                rules_checksum: "0".into(),
            };
            record_event(&mut log, start).unwrap();
            // One more line at each look, from the third one on.
            let (mut looks, mut lines) = (0, lines.into_iter());
            let found = search_log(&paths.run_log_path(&run_id), limit, || {
                looks += 1;
                if looks > 2 {
                    match lines.next() {
                        Some("") => {
                            record_event(&mut log, last(EndReason::CommandExited)).unwrap();
                        }
                        Some("full") => {
                            record_event(&mut log, last(EndReason::LogLimitExceeded)).unwrap();
                        }
                        Some("broken") => {
                            record_event(&mut log, last(EndReason::SupervisorError)).unwrap();
                        }
                        Some(line) => record_event(&mut log, problem(line)).unwrap(),
                        None => panic!("it looks too often"),
                    }
                }
                false
            });
            assert_eq!((found.dropped, stopped(&found.end)), (dropped, end));
            assert!(!found.service_ended);
        }

        // Without any line, a service that has ended is the end of the search.
        let found = search_log(&place("nothing"), limit, || true);
        assert!(found.dropped.is_none() && found.end.is_none() && found.service_ended);
    }
}
