//! `sandyard log --follow`: the log of a running yard as it grows. Only the command line is here so far.

use std::path::Path;

use crate::types::{Refusal, RunId, SandyardPaths, SandyardResult, YardId};

/// Shows each event as it is written, and ends two seconds after the end of the run. With `json`,
/// one object on each line, written by [`crate::json`].
pub fn run_follow_command(
    _paths: &SandyardPaths,
    _project: Option<&Path>,
    _yard: Option<&YardId>,
    _run_id: Option<&RunId>,
    _json: bool,
) -> SandyardResult<()> {
    Err(Refusal::not_built("`sandyard log --follow`"))
}

/// Take this test away when the code is built. Nothing else needs to change.
#[cfg(test)]
mod tests {
    use crate::cli::assert_not_built;

    #[test]
    fn log_follow_says_that_it_is_not_built() {
        assert_not_built(&["log", "--follow"], "`sandyard log --follow`");
        assert_not_built(&["log", "--follow", "--json"], "`sandyard log --follow`");
    }
}
