//! `sandyard exec` and `sandyard shell`: the launcher's side of a second program in a running
//! yard.
//!
//! **The launcher only asks.** Over `RUN.sock` it sends the words of the command and nothing else.
//! The supervisor of the run makes new input and output outside the yard, and the starter inside
//! the yard starts the words as they are, with no shell in between and with the variables of the
//! run. So no variable and no open file of the owner's terminal goes along, and the command has
//! the walls and limits of the agent. What it prints passes the same output filter as the agent's.

use std::io::{self, IsTerminal, Write};
use std::path::Path;

use crate::cli::outcome_exit_code;
use crate::printed::start_again;
use crate::supervisor::running;
use crate::terminal::{connect_launcher_channel, open_exec_session};
use crate::types::{
    EndReason, Refusal, RefusalKind, RunOutcome, SandyardPaths, SandyardResult, YardId, YardLayout,
};
use crate::yards::{find_existing_yard, identify_project, stopped_or_in_use};

/// The shell of every yard, the one that `SHELL` names inside. It is the command itself.
const YARD_SHELL: &str = "/bin/bash";

/// Runs `command` in the running yard of the place and returns its exit code. It refuses with
/// `yard-stopped` when no run works.
pub fn run_exec_command(
    paths: &SandyardPaths,
    command: &[String],
    project: Option<&Path>,
    yard: Option<&YardId>,
) -> SandyardResult<i32> {
    second_program(paths, command, project, yard, false)
}

/// The same with a shell of the yard, for the owner to type in.
pub fn run_shell_command(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
) -> SandyardResult<i32> {
    second_program(paths, &[YARD_SHELL.to_owned()], project, yard, true)
}

/// `shell` only says in the log which of the two commands the owner gave.
fn second_program(
    paths: &SandyardPaths,
    command: &[String],
    project: Option<&Path>,
    yard: Option<&YardId>,
    shell: bool,
) -> SandyardResult<i32> {
    let project = identify_project(project.unwrap_or(Path::new(".")))?;
    let layout = find_existing_yard(paths, &project, None, yard)?;
    let Some(run) = running(&layout.yard_dir)? else {
        let reason = format!("The yard {} does not run.", layout.yard_id);
        let stopped = Refusal::new(RefusalKind::YardStopped, reason);
        return Err(with_next_step(stopped_or_in_use(&layout, stopped)));
    };
    // As for `run`: a terminal of its own in the yard only when all three are one.
    let has_tty =
        io::stdin().is_terminal() && io::stdout().is_terminal() && io::stderr().is_terminal();
    let socket = paths.run_socket_path(&run);
    let outcome = in_run(&layout, &socket, command, has_tty, shell)?;
    // The connection ended without the code of the command.
    if matches!(&outcome, RunOutcome::Finished(end) if end.reason == EndReason::SupervisorError) {
        let stopped = matches!(running(&layout.yard_dir), Ok(None));
        let _ = io::stderr().write_all(lost(stopped).as_bytes());
    }
    Ok(outcome_exit_code(outcome, &mut io::stderr()))
}

/// Runs this command in the run behind this socket. The run can have closed its door already and still
/// hold the yard. While it is just starting it says so itself, with a hint.
fn in_run(
    layout: &YardLayout,
    socket: &Path,
    command: &[String],
    has_tty: bool,
    shell: bool,
) -> SandyardResult<RunOutcome> {
    let refused = |refusal: Refusal| {
        with_next_step(match refusal.kind {
            RefusalKind::YardStopped if refusal.hint.is_none() => {
                stopped_or_in_use(layout, refusal)
            }
            _ => refusal,
        })
    };
    let channel = open_exec_session(socket, command, has_tty, shell).map_err(refused)?;
    match connect_launcher_channel(channel, || ())? {
        RunOutcome::Refused(refusal) => Err(refused(refusal)),
        outcome => Ok(outcome),
    }
}

fn with_next_step(refusal: Refusal) -> Refusal {
    if refusal.kind != RefusalKind::YardStopped || refusal.hint.is_some() {
        return refusal;
    }
    refusal.with_hint(format!(
        "{} Or name the one that runs with `--yard`. `sandyard ls` shows which yards run.",
        start_again()
    ))
}

fn lost(stopped: bool) -> &'static str {
    if stopped {
        "\nsandyard: the yard has stopped, and this command with it.\n"
    } else {
        "\nsandyard: the yard let go of this command, so its exit code and the rest of its output \
         are lost.\n"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::starter::build_clean_env;
    use crate::types::RunId;
    use crate::yards::FORK_GUARD;
    use crate::yards::tests::{held_yard, release, with_closing_door};

    #[test]
    fn the_shell_is_the_one_that_the_variables_of_a_yard_name() {
        let env = build_clean_env(Path::new("/ca"), None, false).unwrap();
        assert!(env.contains(&("SHELL".to_owned(), YARD_SHELL.to_owned())));
    }

    #[test]
    fn a_run_that_has_closed_its_door_is_started_again_only_when_nobody_has_the_yard() {
        let _guard = FORK_GUARD.write().unwrap();
        let folder = tempfile::tempdir().unwrap();
        let (paths, layout, lock) = held_yard(folder.path());
        let socket = paths.run_socket_path(&RunId::new("run-1").unwrap());
        let ask = || in_run(&layout, &socket, &["true".into()], false, false).unwrap_err();
        // Without a door, and with a request that came in just before it closed.
        let both = |said: &str, never: &str| {
            for refusal in [ask(), with_closing_door(&socket, ask)] {
                assert_eq!(refusal.kind, RefusalKind::YardStopped);
                let all = format!("{} {}", refusal.message, refusal.hint.unwrap());
                assert!(all.contains(said) && !all.contains(never), "{all}");
            }
        };
        both("in a moment", "sandyard run");
        release(lock);
        both("sandyard run", "in a moment");
    }

    #[test]
    fn a_stopped_yard_has_a_next_step_and_another_refusal_stays() {
        let stopped = with_next_step(Refusal::new(RefusalKind::YardStopped, "No."));
        let hint = stopped.hint.unwrap();
        assert!(
            hint.starts_with(
                "Start the yard again with the same `sandyard run` command as before."
            )
        );
        // A yard that is just starting says itself what to do.
        let starting = Refusal::new(RefusalKind::YardStopped, "No.").with_hint("Wait.");
        assert_eq!(with_next_step(starting).hint.unwrap(), "Wait.");
        let other = with_next_step(Refusal::new(RefusalKind::InternalError, "No."));
        assert_eq!(other.hint, None);
    }
}
