//! The control channel of a run, `RUN.ctl`, and `sandyard deny`. Only the command line is here so far.

use std::path::Path;

use crate::types::{Refusal, SandyardPaths, SandyardResult, YardId};

/// Takes `target` (`NAME` or `NAME:PORT`) away from the rules, and from every running yard that
/// the place names, `--live` or not.
pub fn run_deny_command(
    _paths: &SandyardPaths,
    _target: &str,
    _global: bool,
    _project: Option<&Path>,
    _yard: Option<&YardId>,
) -> SandyardResult<()> {
    Err(Refusal::not_built("`sandyard deny`"))
}

/// Take this test away when the code is built. Nothing else needs to change.
#[cfg(test)]
mod tests {
    use crate::cli::assert_not_built;

    #[test]
    fn deny_says_that_it_is_not_built() {
        assert_not_built(&["deny", "example.com"], "`sandyard deny`");
        assert_not_built(&["deny", "--global", "example.com:8443"], "`sandyard deny`");
    }
}
