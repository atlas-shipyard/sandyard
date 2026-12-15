//! The Git route: fetching one repository, and pushing only the branches of the yard. Only a
//! refusal is here so far.

use std::os::unix::net::UnixStream;

use crate::types::{Refusal, SandyardResult};

/// Serves one connection that the route process has handed over. The exact form of what is
/// handed over is still open.
pub fn serve(_connection: UnixStream) -> SandyardResult<()> {
    Err(Refusal::not_built("The Git route"))
}
