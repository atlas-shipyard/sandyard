//! Owner commands for GitHub App grants.
use std::io;
use std::path::{Path, PathBuf};

use crate::push::apps::{change_app_grant, held, note_leftovers};
use crate::push::github::parse_app_id;
use crate::types::{GrantChange, Refusal, RefusalKind, SandyardPaths, SandyardResult};

fn resolve_project_dir(project: Option<&Path>) -> SandyardResult<PathBuf> {
    match project {
        Some(p) => Ok(p.to_path_buf()),
        None => std::env::current_dir().map_err(|err| {
            Refusal::new(
                RefusalKind::InternalError,
                format!("Could not determine current working directory: {err}"),
            )
        }),
    }
}

/// `sandyard push grant` and `sandyard push revoke`, with the upgrade guard of the command.
pub(crate) fn change_with_guard(
    paths: &SandyardPaths,
    guard: Option<&crate::upgrade::Guard>,
    app_id: &str,
    project: Option<&Path>,
    change: GrantChange,
) -> SandyardResult<i32> {
    held(guard)?;
    let app_id = parse_app_id(app_id)?;
    let project_dir = resolve_project_dir(project)?;
    note_leftovers(paths, &mut io::stderr());
    change_app_grant(paths, app_id, &project_dir, change, &mut io::stdout())?;
    Ok(0)
}
