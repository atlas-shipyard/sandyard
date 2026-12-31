//! Runs that go on without their terminal, and the setting of the computer that would end them.
//!
//! The service of a run belongs to systemd, so a closed terminal does not end it. But systemd ends
//! all services of a user some seconds after the last logout, unless "linger" is on for this user.
//! Sandyard only reads that setting, for which nobody needs administrator rights. Changing it is
//! up to the owner, because it is about every program of this user.

use std::ffi::OsStr;
use std::io;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

use crate::folders::euid;
use crate::run::texts;
use crate::safe_git::signal_group;
use crate::terminal::{LateEnd, asked_to_end};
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

/// Whether such a run goes on after its launcher, and somebody reads what is said at its start.
///
/// An interactive run ends with its terminal unless the owner detaches, so it is not warned at
/// start; see [`logout_warning_for_detached`] for the warning printed when detaching. A test ends
/// with its launcher too. A program that waits for a run gets only the report.
fn is_warned_at_start(mode: RunMode) -> bool {
    mode == RunMode::Unattended
}

/// Does `work`, which is the checks of this computer, and says what the owner has to know before an
/// unattended run starts, if a logout would end it. When nobody can say how the setting is, the owner
/// is warned too.
///
/// The question to loginctl is open while the work runs. The answer decides nothing about the start,
/// so an error of `work` comes back at once and ends the question, and so does an order to stop.
pub(crate) fn logout_warning_beside<T>(
    mode: RunMode,
    work: impl FnOnce() -> SandyardResult<T>,
) -> SandyardResult<(T, Option<String>)> {
    // The work holds one of its own, but the question begins before it and can end after it.
    let late = LateEnd::hold();
    let question = is_warned_at_start(mode).then(|| Question::open(loginctl(), euid()));
    let done = beside(question, work);
    drop(late);
    let done = done?;
    asked_to_end()?;
    Ok(done)
}

fn beside<T>(
    question: Option<SandyardResult<Question>>,
    work: impl FnOnce() -> SandyardResult<T>,
) -> SandyardResult<(T, Option<String>)> {
    let done = work()?;
    let answer = question.map(|question| question.and_then(Question::answer));
    Ok((done, answer.and_then(|answer| warning_for(euid(), answer))))
}

/// The program to ask. A debug test can put one of its own there: `loginctl` in its `HOME`, while its
/// orders have the line `own loginctl`.
fn loginctl() -> PathBuf {
    #[cfg(debug_assertions)]
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        let plan = std::fs::read_to_string(home.join("fail")).unwrap_or_default();
        if plan.lines().any(|line| line == "own loginctl") {
            return home.join("loginctl");
        }
    }
    LOGINCTL.into()
}

/// A question to loginctl that nobody waits for yet. Dropping it ends loginctl.
struct Question(Option<Child>);

impl Question {
    fn open(loginctl: impl AsRef<OsStr>, uid: u32) -> SandyardResult<Self> {
        let mut command = question(loginctl, uid);
        // In a group of its own, so that both programs can be ended together.
        command.process_group(0).stdin(Stdio::null());
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        #[cfg(test)]
        let _guard = crate::yards::FORK_GUARD.read().unwrap();
        command.spawn().map(|child| Self(Some(child))).map_err(lost)
    }

    fn answer(mut self) -> SandyardResult<LingerStatus> {
        while let Some(child) = &mut self.0
            && child.try_wait().map_err(lost)?.is_none()
        {
            asked_to_end()?;
            std::thread::sleep(Duration::from_millis(5));
        }
        let ended = self.0.take().map(Child::wait_with_output);
        understood(
            &ended
                .unwrap_or_else(|| Err(io::ErrorKind::NotFound.into()))
                .map_err(lost)?,
        )
    }
}

impl Drop for Question {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            if matches!(child.try_wait(), Ok(None)) {
                signal_group(child, libc::SIGKILL);
            }
            let _ = child.wait();
        }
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

fn lost(e: io::Error) -> Refusal {
    unknown(format!("Could not start loginctl: {e}."))
}

/// Asks whether the services of this user go on after the last logout.
/// Nothing of the owner's environment goes along, and an answer that does not come is no answer.
fn question(loginctl: impl AsRef<OsStr>, uid: u32) -> Command {
    let mut command = Command::new("/usr/bin/timeout");
    command
        .env_clear()
        .args(["--foreground", "--signal=KILL", "5"])
        .arg(loginctl)
        .args(["show-user", "--property=Linger", &uid.to_string()]);
    command
}

fn ask(loginctl: &str, uid: u32) -> SandyardResult<LingerStatus> {
    #[cfg(test)]
    let _guard = crate::yards::FORK_GUARD.read().unwrap();
    understood(&question(loginctl, uid).output().map_err(lost)?)
}

fn understood(answer: &Output) -> SandyardResult<LingerStatus> {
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
    use std::fs;
    use std::path::Path;
    use std::time::Instant;

    #[test]
    fn only_a_terminal_without_the_flag_is_interactive() {
        use RunMode::{Interactive, Unattended};
        assert_eq!(detect_run_mode(false, true), Interactive);
        for (flag, terminal) in [(true, true), (true, false), (false, false)] {
            assert_eq!(detect_run_mode(flag, terminal), Unattended);
        }
    }

    /// A script in the place of loginctl.
    fn stand_in(dir: &Path, script: &str) -> PathBuf {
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
        program
    }

    fn answer(dir: &Path, script: &str) -> Option<String> {
        let program = stand_in(dir, script);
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

    fn until(what: &str, mut is_so: impl FnMut() -> bool) {
        let end = Instant::now() + Duration::from_secs(4);
        while !is_so() {
            assert!(Instant::now() < end, "{what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn the_question_beside_the_checks_changes_neither_answer() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let asks = |script: &str| Some(Question::open(stand_in(dir, script), 4321));
        assert_eq!(beside(asks("echo Linger=yes"), || Ok(7)), Ok((7, None)));
        let warned = Some(texts::ends_at_logout(euid()));
        assert_eq!(beside(asks("echo Linger=no"), || Ok(7)), Ok((7, warned)));
        // A question without an answer is no yes. One that nobody asks is no warning.
        let warning = beside(asks("exit 1"), || Ok(7)).unwrap().1;
        assert!(warning.unwrap().contains("loginctl gave no answer."));
        let missing = Some(Question::open(dir.join("missing"), 4321));
        let warning = beside(missing, || Ok(7)).unwrap().1;
        assert!(warning.unwrap().contains("No such file"));
        assert_eq!(beside(None, || Ok(7)), Ok((7, None)));

        // They really run beside each other: each waits for the other one.
        let place = dir.display();
        let script = format!(
            "echo > '{place}/asked'; until [ -e '{place}/worked' ]; do sleep 0.05; done; echo Linger=yes"
        );
        let work = || {
            until("the question is open", || dir.join("asked").exists());
            fs::write(dir.join("worked"), "").unwrap();
            Ok(())
        };
        assert_eq!(beside(asks(&script), work), Ok(((), None)));
    }

    /// loginctl can take five seconds. A refusal of the checks does not wait for it, stands alone and
    /// leaves no program behind.
    #[test]
    fn a_refusal_of_the_checks_ends_the_question() {
        let dir = tempfile::tempdir().unwrap();
        let number = dir.path().join("number");
        let script = format!("echo $$ > '{}'; exec sleep 60", number.display());
        let question = Question::open(stand_in(dir.path(), &script), 4321);
        let refusal = Refusal::new(RefusalKind::MissingProtection, "a check failed");
        let mut pid = String::new();
        let state = |pid: &str| {
            let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
            stat.rsplit_once(") ")
                .and_then(|(_, rest)| rest.chars().next())
        };
        let mut began = Instant::now();
        let refused = beside(Some(question), || {
            until("loginctl runs", || {
                pid = fs::read_to_string(&number)
                    .unwrap_or_default()
                    .trim()
                    .to_owned();
                !pid.is_empty()
            });
            // The control: it hangs.
            assert!(state(&pid).is_some_and(|state| state != 'Z'));
            began = Instant::now();
            Err::<(), _>(refusal.clone())
        });
        assert_eq!(refused, Err(refusal));
        until("loginctl has ended", || {
            state(&pid).is_none_or(|state| matches!(state, 'Z' | 'X'))
        });
        assert!(
            began.elapsed() < Duration::from_secs(3),
            "{:?}",
            began.elapsed()
        );
    }

    #[test]
    fn nobody_is_warned_about_a_run_that_ends_with_its_terminal() {
        for mode in [RunMode::Interactive, RunMode::Test, RunMode::WaitedFor] {
            assert!(!is_warned_at_start(mode));
        }
        assert!(is_warned_at_start(RunMode::Unattended));
    }
}
