//! `sandyard checkpoint` and `sandyard undo`. Only the command line is here so far.

use std::path::Path;

use crate::types::{Refusal, SandyardPaths, SandyardResult, YardId};

/// Saves the copy of the yard of the place.
pub fn run_checkpoint_command(
    _paths: &SandyardPaths,
    _project: Option<&Path>,
    _yard: Option<&YardId>,
) -> SandyardResult<()> {
    Err(Refusal::not_built("`sandyard checkpoint`"))
}

/// Brings the newest checkpoint back, exactly.
pub fn run_undo_command(
    _paths: &SandyardPaths,
    _project: Option<&Path>,
    _yard: Option<&YardId>,
) -> SandyardResult<()> {
    Err(Refusal::not_built("`sandyard undo`"))
}

/// Take this test away when the code is built. Nothing else needs to change.
#[cfg(test)]
mod tests {
    use crate::cli::assert_not_built;

    #[test]
    fn checkpoint_and_undo_say_that_they_are_not_built() {
        assert_not_built(&["checkpoint"], "`sandyard checkpoint`");
        assert_not_built(&["undo"], "`sandyard undo`");
    }
}
