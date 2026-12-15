//! The preset for Grok Build. Only a refusal is here so far.

use crate::types::{PresetSpec, Refusal, SandyardResult};

/// Refuses until the preset is built: a preset that is not built must not start an agent.
pub fn preset() -> SandyardResult<PresetSpec> {
    Err(Refusal::not_built("The preset `grok`"))
}

/// Take this test away when the code is built. Nothing else needs to change.
#[cfg(test)]
mod tests {
    use crate::cli::assert_not_built;

    #[test]
    fn the_grok_preset_says_that_it_is_not_built() {
        assert_not_built(&["run", "grok"], "The preset `grok`");
    }
}
