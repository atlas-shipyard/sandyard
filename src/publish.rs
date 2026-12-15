//! `sandyard publish` and `unpublish`: a server of the yard on the loopback address of this
//! computer. Only the command line is here so far.

use std::path::Path;

use crate::types::{PublishSpec, Refusal, SandyardPaths, SandyardResult, YardId};

/// Opens the port of the spec for the running yard of the place.
pub fn run_publish_command(
    _paths: &SandyardPaths,
    _spec: PublishSpec,
    _project: Option<&Path>,
    _yard: Option<&YardId>,
) -> SandyardResult<()> {
    Err(Refusal::not_built("`sandyard publish`"))
}

/// Closes it again, and cuts the open connections.
pub fn run_unpublish_command(
    _paths: &SandyardPaths,
    _spec: PublishSpec,
    _project: Option<&Path>,
    _yard: Option<&YardId>,
) -> SandyardResult<()> {
    Err(Refusal::not_built("`sandyard unpublish`"))
}

/// Take this test away when the code is built. Nothing else needs to change.
#[cfg(test)]
mod tests {
    use crate::cli::assert_not_built;

    #[test]
    fn publish_and_unpublish_say_that_they_are_not_built() {
        assert_not_built(&["publish", "3000"], "`sandyard publish`");
        assert_not_built(&["publish", "8080:3000"], "`sandyard publish`");
        assert_not_built(&["unpublish", "3000"], "`sandyard unpublish`");
    }
}
