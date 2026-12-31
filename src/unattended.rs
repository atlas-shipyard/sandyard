//! Runs that go on without their terminal, and the setting of the computer that would end them.
//!
//! The service of a run belongs to systemd, so a closed terminal does not end it. But systemd ends
//! all services of a user some seconds after the last logout, unless "linger" is on for this user.
//! Sandyard only reads that setting, for which nobody needs administrator rights. Changing it is
//! up to the owner, because it is about every program of this user.

use std::process::Command;

use crate::folders::euid;
use crate::run::texts;
use crate::types::{LingerStatus, Refusal, RefusalKind, RunMode, SandyardResult};

const LOGINCTL: &str = "/usr/bin/loginctl";

/// Determines whether a run ends with its launcher (interactive) or goes on without it
/// (unattended). `has_terminal` says whether the input, the output or the errors are a terminal.
/// Then somebody is there, who expects that Ctrl-C ends the run.
pub fn detect_run_mode(unattended_flag: bool, has_terminal: bool) -> RunMode {
    if unattended_flag || !has_terminal {
        RunMode::Unattended
    } else {
        RunMode::Interactive
    }
}

/// What the owner has to know before an unattended run starts, if a logout would end it.
///
/// An interactive run ends with its terminal unless the owner detaches, so it is not warned at
/// start; see [`logout_warning_for_detached`] for the warning printed when detaching. When nobody
/// can say how the setting is, the owner is warned too.
pub(crate) fn logout_warning(mode: RunMode) -> Option<String> {
    match mode {
        // A test ends with its launcher too.
        RunMode::Interactive | RunMode::Test => None,
        RunMode::Unattended | RunMode::WaitedFor => warning_for(euid(), ask(LOGINCTL, euid())),
    }
}

/// F43's logout warning for a session that was detached and now goes on like an unattended run.
pub(crate) fn logout_warning_for_detached() -> Option<String> {
    warning_for(euid(), ask(LOGINCTL, euid()))
}

fn warning_for(uid: u32, answer: SandyardResult<LingerStatus>) -> Option<String> {
    match answer {
        Ok(LingerStatus::Enabled) => None,
        Ok(LingerStatus::Disabled) => Some(texts::ends_at_logout(uid)),
        Err(e) => Some(texts::may_end_at_logout(uid, &e.message)),
    }
}

fn unknown(reason: impl Into<String>) -> Refusal {
    Refusal::new(RefusalKind::InternalError, reason)
}

/// Asks whether the services of this user go on after the last logout.
/// Nothing of the owner's environment goes along, and an answer that does not come is no answer.
fn ask(loginctl: &str, uid: u32) -> SandyardResult<LingerStatus> {
    let mut command = Command::new("/usr/bin/timeout");
    command
        .env_clear()
        .args(["--foreground", "--signal=KILL", "5", loginctl, "show-user"])
        .args(["--property=Linger", &uid.to_string()]);
    #[cfg(test)]
    let _guard = crate::yards::FORK_GUARD.read().unwrap();
    let answer = command
        .output()
        .map_err(|e| unknown(format!("Could not start loginctl: {e}.")))?;
    let said = String::from_utf8_lossy(&answer.stdout);
    match said.trim() {
        "Linger=yes" if answer.status.success() => Ok(LingerStatus::Enabled),
        "Linger=no" if answer.status.success() => Ok(LingerStatus::Disabled),
        _ => Err(match String::from_utf8_lossy(&answer.stderr).trim() {
            "" => unknown("loginctl gave no answer."),
            why => unknown(format!("loginctl says: {why}.")),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::time::{Duration, Instant};

    #[test]
    fn only_a_terminal_without_the_flag_is_interactive() {
        use RunMode::{Interactive, Unattended};
        assert_eq!(detect_run_mode(false, true), Interactive);
        for (flag, terminal) in [(true, true), (true, false), (false, false)] {
            assert_eq!(detect_run_mode(flag, terminal), Unattended);
        }
    }

    /// Asks a script in the place of loginctl.
    fn answer(dir: &Path, script: &str) -> Option<String> {
        let program = dir.join("loginctl");
        // Another program writes the file. While this one had it open for writing, a test beside
        // this one could start a program, which would hold a copy, and Linux starts no file that
        // is open for writing ("Text file busy").
        let written = Command::new("/bin/sh")
            .args([
                "-c",
                "printf '#!/bin/sh\\n%s\\n' \"$1\" > \"$0\" && chmod 755 \"$0\"",
            ])
            .arg(&program)
            .arg(script)
            .status();
        assert!(written.unwrap().success());
        warning_for(4321, ask(program.to_str().unwrap(), 4321))
    }

    #[test]
    fn only_a_clear_yes_needs_no_warning() {
        let dir = tempfile::tempdir().unwrap();
        let said = |script: &str| answer(dir.path(), script);

        let question = "[ \"$*\" = 'show-user --property=Linger 4321' ] || exit 1";
        assert_eq!(said(&format!("{question}; echo Linger=yes")), None);
        let no = said("echo Linger=no").unwrap();
        assert_eq!(no, texts::ends_at_logout(4321));
        // A number needs no quotes, whatever the name of the user is.
        assert!(no.ends_with(": loginctl enable-linger 4321"), "{no}");

        for (script, why) in [
            (":", "loginctl gave no answer."),
            ("echo Linger=perhaps", "gave no answer."),
            ("echo Linger=yes; exit 1", "gave no answer."),
            (
                "echo 'User ID 4321 is not logged in or lingering' >&2; exit 1",
                "loginctl says: User ID 4321 is not logged in or lingering",
            ),
            // Nothing that it says can change the terminal of the owner.
            (
                "printf 'a\\033[2Jb\\rc' >&2; exit 1",
                "loginctl says: a\\x1b[2Jb\\rc.",
            ),
        ] {
            let warning = said(script).unwrap_or_else(|| panic!("no warning: {script}"));
            assert!(warning.contains(why), "{warning}");
            assert!(
                warning.ends_with(": loginctl enable-linger 4321"),
                "{warning}"
            );
            assert!(!warning.contains(char::is_control), "{warning:?}");
        }
        let missing = warning_for(4321, ask("/nothing/loginctl", 4321)).unwrap();
        assert!(missing.contains("No such file"), "{missing}");
    }

    #[test]
    fn loginctl_gets_nothing_of_the_owners_environment() {
        // The control: Cargo has set this for the tests.
        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
        let dir = tempfile::tempdir().unwrap();
        let script = "[ -z \"$CARGO_MANIFEST_DIR$HOME\" ] && echo Linger=yes";
        assert_eq!(answer(dir.path(), script), None);
        assert!(Path::new(LOGINCTL).is_absolute(), "PATH must not matter");
    }

    #[test]
    fn a_loginctl_that_hangs_does_not_stop_the_start() {
        let dir = tempfile::tempdir().unwrap();
        let began = Instant::now();
        let warning = answer(dir.path(), "exec sleep 60").unwrap();
        assert!(warning.contains("loginctl gave no answer."), "{warning}");
        assert!(began.elapsed() < Duration::from_secs(30));
    }

    #[test]
    fn nobody_is_warned_about_a_run_that_ends_with_its_terminal() {
        assert_eq!(logout_warning(RunMode::Interactive), None);
    }
}
