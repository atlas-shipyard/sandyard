//! The route process: names below `sandyard.internal` that the filter hands over, with the keys
//! and tokens that never enter a yard. Only the role itself is here so far.

use crate::types::{Refusal, RouteRoleArgs, SandyardResult};

/// The role `internal-route`, started by the supervisor inside the limits of the yard.
pub fn run_route_role(_args: &RouteRoleArgs) -> SandyardResult<()> {
    Err(Refusal::not_built("The route process"))
}

/// Take this test away when the code is built. Nothing else needs to change.
#[cfg(test)]
mod tests {
    use crate::cli::assert_not_built;

    #[test]
    fn the_route_role_says_that_it_is_not_built() {
        assert_not_built(
            &[
                "internal-route",
                "--spec",
                "/nowhere/route.json",
                "--handoff-fd",
                "3",
                "--event-fd",
                "4",
            ],
            "The route process",
        );
    }
}
