//! The preset for the second new agent, OMP. Only a refusal is here so far.

use crate::types::{PresetSpec, Refusal, SandyardResult};

/// Refuses until the preset is built: a preset that is not built must not start an agent.
pub fn preset() -> SandyardResult<PresetSpec> {
    Err(Refusal::not_built("The preset `omp`"))
}

/// Take this test away when the code is built. Nothing else needs to change.
#[cfg(test)]
mod tests {
    use crate::cli::assert_not_built;

    #[test]
    fn the_omp_preset_says_that_it_is_not_built() {
        assert_not_built(&["run", "omp"], "The preset `omp`");
    }
}
