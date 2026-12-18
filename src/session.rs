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
use crate::supervisor::running;
use crate::terminal::{connect_launcher_channel, open_exec_session};
use crate::types::{
    EndReason, Refusal, RefusalKind, RunOutcome, SandyardPaths, SandyardResult, YardId,
};
use crate::yards::{find_existing_yard, identify_project};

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
        return Err(with_next_step(Refusal::new(
            RefusalKind::YardStopped,
            reason,
        )));
    };
    // As for `run`: a terminal of its own in the yard only when all three are one.
    let has_tty =
        io::stdin().is_terminal() && io::stdout().is_terminal() && io::stderr().is_terminal();
    let socket = paths.run_socket_path(&run);
    let channel = open_exec_session(&socket, command, has_tty, shell).map_err(with_next_step)?;
    match connect_launcher_channel(channel, || ())? {
        RunOutcome::Refused(refusal) => Err(with_next_step(refusal)),
        outcome => {
            // The connection ended without the code of the command.
            if matches!(&outcome, RunOutcome::Finished(end) if end.reason == EndReason::SupervisorError)
            {
                let stopped = matches!(running(&layout.yard_dir), Ok(None));
                let _ = io::stderr().write_all(lost(stopped).as_bytes());
            }
            Ok(outcome_exit_code(outcome, &mut io::stderr()))
        }
    }
}

fn with_next_step(refusal: Refusal) -> Refusal {
    if refusal.kind != RefusalKind::YardStopped || refusal.hint.is_some() {
        return refusal;
    }
    refusal.with_hint(
        "Start the yard with `sandyard run`, or name the one that runs with `--yard`. \
         `sandyard ls` shows which yards run.",
    )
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

    #[test]
    fn the_shell_is_the_one_that_the_variables_of_a_yard_name() {
        let env = build_clean_env(Path::new("/ca"), None, false).unwrap();
        assert!(env.contains(&("SHELL".to_owned(), YARD_SHELL.to_owned())));
    }

    #[test]
    fn a_stopped_yard_has_a_next_step_and_another_refusal_stays() {
        let stopped = with_next_step(Refusal::new(RefusalKind::YardStopped, "No."));
        assert!(stopped.hint.unwrap().contains("sandyard run"));
        let other = with_next_step(Refusal::new(RefusalKind::InternalError, "No."));
        assert_eq!(other.hint, None);
    }
}
