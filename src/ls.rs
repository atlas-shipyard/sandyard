//! `sandyard ls`: every yard on this computer. Only the command line is here so far.

use crate::types::{Refusal, SandyardPaths, SandyardResult};

/// Lists every yard, as a table or, with `json`, as data from [`crate::json`].
pub fn run_ls_command(_paths: &SandyardPaths, _json: bool) -> SandyardResult<()> {
    Err(Refusal::not_built("`sandyard ls`"))
}

/// Take this test away when the code is built. Nothing else needs to change.
#[cfg(test)]
mod tests {
    use crate::cli::assert_not_built;

    #[test]
    fn ls_says_that_it_is_not_built() {
        assert_not_built(&["ls"], "`sandyard ls`");
        assert_not_built(&["ls", "--json"], "`sandyard ls`");
    }
}
