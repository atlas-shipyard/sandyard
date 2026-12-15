//! Leaving a run and coming back: the replay buffer, the detach key and `sandyard attach`. Only
//! the command line is here so far.

use std::path::Path;

use crate::types::{Refusal, SandyardPaths, SandyardResult, YardId};

/// Takes the session of the running yard of the place, and returns the exit code of the run when
/// it ends while attached.
pub fn run_attach_command(
    _paths: &SandyardPaths,
    _detach_keys: Option<&str>,
    _project: Option<&Path>,
    _yard: Option<&YardId>,
) -> SandyardResult<i32> {
    Err(Refusal::not_built("`sandyard attach`"))
}

/// Take this test away when the code is built. Nothing else needs to change.
#[cfg(test)]
mod tests {
    use crate::cli::assert_not_built;

    #[test]
    fn attach_says_that_it_is_not_built() {
        assert_not_built(&["attach"], "`sandyard attach`");
        assert_not_built(&["attach", "--detach-keys", "ctrl-p"], "`sandyard attach`");
    }
}
