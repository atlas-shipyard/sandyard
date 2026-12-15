//! `sandyard exec` and `sandyard shell`: the launcher's side of a second program in a running
//! yard. Only the command line is here so far.

use std::path::Path;

use crate::types::{Refusal, SandyardPaths, SandyardResult, YardId};

/// Runs `command` in the running yard of the place and returns its exit code. It refuses with
/// `yard-stopped` when no run works.
pub fn run_exec_command(
    _paths: &SandyardPaths,
    _command: &[String],
    _project: Option<&Path>,
    _yard: Option<&YardId>,
) -> SandyardResult<i32> {
    Err(Refusal::not_built("`sandyard exec`"))
}

/// The same with a shell of the yard, for the owner to type in.
pub fn run_shell_command(
    _paths: &SandyardPaths,
    _project: Option<&Path>,
    _yard: Option<&YardId>,
) -> SandyardResult<i32> {
    Err(Refusal::not_built("`sandyard shell`"))
}

/// Take this test away when the code is built. Nothing else needs to change.
#[cfg(test)]
mod tests {
    use crate::cli::assert_not_built;

    #[test]
    fn exec_and_shell_say_that_they_are_not_built() {
        assert_not_built(&["exec", "--", "ls"], "`sandyard exec`");
        assert_not_built(&["shell"], "`sandyard shell`");
    }
}
