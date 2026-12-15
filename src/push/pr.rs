//! The pull-request route. Only a refusal is here so far.

use std::os::unix::net::UnixStream;

use crate::types::{Refusal, SandyardResult};

/// Serves one connection that the route process has handed over.
pub fn serve(_connection: UnixStream) -> SandyardResult<()> {
    Err(Refusal::not_built("The pull-request route"))
}
