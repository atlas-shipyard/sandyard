//! Shared Git configuration and command constructors for tests so no test Git call — on the host
//! or inside a yard — spawns a detached `git maintenance` or `git gc` background daemon.
#![allow(dead_code)]

use std::path::Path;
use std::process::Command;

/// Stop before searching the parent, even if the test's own .git just disappeared.
/// Git resolves this link after changing directory (also with -C). The value has
/// no spaces or colons, even when the path of the test contains them.
pub const CEILING: (&str, &str) = ("GIT_CEILING_DIRECTORIES", "/proc/self/cwd/..");

/// Git `-c` arguments that switch off automatic background maintenance and garbage collection.
pub const NO_AUTO_MAINTENANCE_ARGS: [&str; 4] = ["-c", "maintenance.auto=false", "-c", "gc.auto=0"];

/// Environment pairs that switch off automatic background maintenance and garbage collection via
/// Git's command-scope `GIT_CONFIG_COUNT` mechanism without changing `.git/config`.
pub const NO_AUTO_MAINTENANCE_ENV: [(&str, &str); 6] = [
    CEILING,
    ("GIT_CONFIG_COUNT", "2"),
    ("GIT_CONFIG_KEY_0", "maintenance.auto"),
    ("GIT_CONFIG_VALUE_0", "false"),
    ("GIT_CONFIG_KEY_1", "gc.auto"),
    ("GIT_CONFIG_VALUE_1", "0"),
];

/// Global `.gitconfig` text for trap-project fixtures where a local `.git/config` trap must remain
/// able to re-enable `maintenance.auto` / `gc.auto` synchronously (`autoDetach = false`).
pub const NO_AUTO_MAINTENANCE_GITCONFIG: &str = "\
[maintenance]
 auto = false
 autoDetach = false
[gc]
 auto = 0
 autoDetach = false
";

/// Shell prologue for in-yard test scripts so `git` commands inside a yard inherit the same
/// command-scope `GIT_CONFIG_COUNT` switches without changing `.git/config`.
pub const NO_AUTO_MAINTENANCE_SH: &str = "\
export GIT_CEILING_DIRECTORIES=/proc/self/cwd/.. GIT_CONFIG_COUNT=2 \
GIT_CONFIG_KEY_0=maintenance.auto GIT_CONFIG_VALUE_0=false \
GIT_CONFIG_KEY_1=gc.auto GIT_CONFIG_VALUE_1=0";

/// Prepends [`NO_AUTO_MAINTENANCE_SH`] to a shell script executed by `/bin/sh -c` inside a yard.
pub fn with_no_auto_maintenance_sh(script: &str) -> String {
    format!("{NO_AUTO_MAINTENANCE_SH}\n{script}")
}

/// Applies [`NO_AUTO_MAINTENANCE_ARGS`] to an existing Git [`Command`] before the subcommand.
pub fn disable_auto_maintenance(cmd: &mut Command) -> &mut Command {
    cmd.envs([CEILING]).args(NO_AUTO_MAINTENANCE_ARGS)
}

/// Constructs a clean `/usr/bin/git` [`Command`] rooted in `dir` with a cleared environment,
/// `PATH=/usr/bin:/bin`, `HOME=/nonexistent`, `GIT_CONFIG_GLOBAL=/dev/null`,
/// `GIT_CONFIG_NOSYSTEM=1`, and automatic maintenance / garbage collection switched off.
pub fn git_command(dir: &Path) -> Command {
    git_command_with(dir, Path::new("/usr/bin/git"))
}

/// As above, for tests that also exercise another version of Git.
pub fn git_command_with(dir: &Path, program: &Path) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/nonexistent")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .current_dir(dir);
    disable_auto_maintenance(&mut cmd);
    cmd
}
