//! Owner commands for project-scoped keys.

use std::path::{Path, PathBuf};

use crate::types::{GrantChange, KeyBinding, SandyardPaths, SandyardResult};

pub fn add(
    paths: &SandyardPaths,
    binding: &KeyBinding,
    projects: &[PathBuf],
) -> SandyardResult<()> {
    crate::keys::run_key_add_scoped(paths, binding, projects)
}

pub fn change(
    paths: &SandyardPaths,
    name: &str,
    project: Option<&Path>,
    change: GrantChange,
) -> SandyardResult<()> {
    crate::keys::run_key_grant_change(paths, name, project, change)
}

#[cfg(test)]
mod tests {
    use crate::cli::run_with_args;
    use crate::types::{REFUSAL_EXIT_CODE, SandyardPaths};

    #[test]
    fn key_commands_refuse_a_key_that_is_not_there() {
        for args in [
            "key grant model",
            "key revoke model --project .",
            "key add model --host api.example.com --header x-api-key --path /v1/ --project a",
        ] {
            let dir = tempfile::tempdir_in("target").unwrap();
            let paths = SandyardPaths::with_base(dir.path());
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let status = run_with_args(
                std::iter::once("sandyard").chain(args.split_whitespace()),
                &paths,
                &mut out,
                &mut err,
            );
            let text = String::from_utf8(err).unwrap();
            assert!(out.is_empty(), "{args}");
            assert_eq!(status, REFUSAL_EXIT_CODE, "{args}: {text}");
        }
    }
}
