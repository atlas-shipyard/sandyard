//! The GitHub App: its tokens, the rule check and `sandyard push on|off`. Only the command
//! line is here so far.

use std::path::Path;

use crate::types::{Refusal, SandyardPaths, SandyardResult, YardId};

/// Switches pushing on for the place: asks for what is missing, stores the key, and refuses unless
/// the rule check passes.
pub fn run_push_on(
    _paths: &SandyardPaths,
    _app_id: Option<&str>,
    _key_file: Option<&Path>,
    _project: Option<&Path>,
    _yard: Option<&YardId>,
) -> SandyardResult<()> {
    Err(Refusal::not_built("`sandyard push on`"))
}

/// Switches pushing off for the place.
pub fn run_push_off(
    _paths: &SandyardPaths,
    _project: Option<&Path>,
    _yard: Option<&YardId>,
) -> SandyardResult<()> {
    Err(Refusal::not_built("`sandyard push off`"))
}

/// The rule check for `repository` (`OWNER/REPO`), for step 4 of a start. It must refuse
/// unless an active rule restricts updates of the default branch and the App cannot bypass it. This
/// stub always refuses, so that a start that needs it can never pass by accident.
pub fn check_rule(_paths: &SandyardPaths, _repository: &str) -> SandyardResult<()> {
    Err(Refusal::not_built("The check of the branch rule"))
}

/// Take this test away when the code is built. Nothing else needs to change.
#[cfg(test)]
mod tests {
    use crate::cli::assert_not_built;

    #[test]
    fn push_says_that_it_is_not_built() {
        assert_not_built(&["push", "on"], "`sandyard push on`");
        assert_not_built(
            &["push", "on", "--app-id", "7", "--key-file", "k.pem"],
            "`sandyard push on`",
        );
        assert_not_built(&["push", "off"], "`sandyard push off`");
    }
}
