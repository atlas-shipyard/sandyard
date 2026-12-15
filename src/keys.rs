//! `sandyard key`: keys that are bound to one service and kept outside every yard. Only the
//! command line is here so far.

use crate::types::{KeyBinding, Refusal, SandyardPaths, SandyardResult};

/// Stores a key that is read from the standard input, never from an option, bound to `binding`.
pub fn run_key_add(_paths: &SandyardPaths, _binding: &KeyBinding) -> SandyardResult<()> {
    Err(Refusal::not_built("`sandyard key add`"))
}

/// Takes the key of that name and its binding away.
pub fn run_key_rm(_paths: &SandyardPaths, _name: &str) -> SandyardResult<()> {
    Err(Refusal::not_built("`sandyard key rm`"))
}

/// Lists the names and bindings of the keys. Never a key.
pub fn run_key_ls(_paths: &SandyardPaths) -> SandyardResult<()> {
    Err(Refusal::not_built("`sandyard key ls`"))
}

/// Take this test away when the code is built. Nothing else needs to change.
#[cfg(test)]
mod tests {
    use crate::cli::assert_not_built;

    #[test]
    fn key_says_that_it_is_not_built() {
        assert_not_built(
            &[
                "key",
                "add",
                "model",
                "--host",
                "api.example.com",
                "--header",
                "x-api-key",
                "--path",
                "/v1/",
            ],
            "`sandyard key add`",
        );
        assert_not_built(&["key", "rm", "model"], "`sandyard key rm`");
        assert_not_built(&["key", "ls"], "`sandyard key ls`");
    }
}
