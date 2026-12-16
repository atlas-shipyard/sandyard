//! What Sandyard tells the owner around a run, in one place: short, plain, and the same words
//! each time. All of it goes to the error output, so that the output stays the one of the command.

use std::fmt::Write;
use std::sync::atomic::Ordering;

use crate::copy;
use crate::escape::escape_untrusted;
use crate::hints::{MAX_HINTS, format_owner_hint};
use crate::presets::accepted_for_the_owner;
use crate::printed::{here, in_project};
use crate::terminal::{LAST_OUTPUT, LET_GO_SECS};
use crate::types::{
    AllowedServer, CopyMetadata, EndReason, NonoAuditStatus, PresetSpec, ProjectIdentity, Refusal,
    RefusalKind, Rules, RunEnd, RunId, RunMode, YardId, escape_control_chars,
};

/// Every start says this.
pub const OTHER_PROGRAMS: &str = "Other programs that you run can reach into this yard.";
/// The first start of a yard also says the rest of what a yard is no protection against.
pub const LIMITS_OF_A_YARD: [&str; 3] = [
    "Shared servers. An allowed server can also hold pages and files of other people, and the \
     agent can send data there.",
    "Harmful use of what you allow. The agent can misuse its sign-in, the allowed servers and its \
     copy of the project.",
    "Flaws in Linux. The yard is no separate computer, and a flaw in the kernel can open it.",
];

/// The start of a yard started with `--live` says this, so that the owner knows that one check
/// on names is gone.
pub const LIVE_YARD: &str = "This yard runs with --live: only Sandyard's filter checks the names \
    of servers, and `allow` opens a name at once. nono's list is open here, so nono does not check \
    them a second time; it still keeps its walls around files, programs and local sockets, and \
    its record.\n";
/// Every other start.
pub const ORDINARY_YARD: &str = "Both nono and Sandyard's filter check each name, and nono reads \
    its list only at the start, so `allow` works from the next start. To add names while a yard \
    runs, start it with --live; then only the filter checks them.\n";

pub fn warning(message: &str) -> String {
    format!("sandyard: warning: {message}\n")
}

/// The first warning of an unattended run, before it starts. `user` is the number of the owner. A
/// name can need quotes, and a number never does.
pub fn ends_at_logout(user: u32) -> String {
    format!(
        "This run will end when you log out everywhere, also when your last connection closes. \
         systemd then ends everything that runs for you. {}",
        linger_command(user)
    )
}

/// The same when the setting could not be read.
pub fn may_end_at_logout(user: u32, why: &str) -> String {
    format!(
        "This run may end when you log out everywhere, because nobody could say whether this \
         computer lets it go on. {} {}",
        escape_control_chars(why, false),
        linger_command(user)
    )
}

/// Sandyard never runs this by itself, because it is about every program of the user.
fn linger_command(user: u32) -> String {
    format!("To let your programs go on after a logout: loginctl enable-linger {user}")
}

// ---------------------------------------------------------------------------
// The start
// ---------------------------------------------------------------------------

/// Nobody has asked for a second yard, and its agent has to sign in again.
pub fn another_yard(in_use: &[YardId]) -> String {
    let names: Vec<_> = in_use.iter().map(|yard| yard.to_string()).collect();
    let verb = match &names[..] {
        [] => return String::new(),
        [_] => "is",
        _ => "are",
    };
    format!(
        "{} {verb} in use, so this is a new yard with a home and sign-ins of its own.\n",
        names.join(", ")
    )
}

/// What the message at the start needs to know.
pub struct Start<'a> {
    pub run: &'a RunId,
    pub yard: &'a YardId,
    pub is_first: bool,
    pub project: &'a ProjectIdentity,
    pub copy: Option<&'a CopyMetadata>,
    /// The files that the owner has let into this copy.
    pub admitted: Vec<String>,
    /// The agent, and its program with the full path, because there can be several of this name.
    pub preset: Option<(&'a PresetSpec, &'a str)>,
    /// Why this program is not the one of the owner's shell. Only the first start says it.
    pub other_program: Option<&'a str>,
    pub has_sign_in: bool,
    pub rules: &'a Rules,
    pub variables: &'a [String],
    pub mode: RunMode,
    /// `--live`: only Sandyard's filter checks names, and `allow` works while the yard runs.
    pub live: bool,
}

pub fn start(start: &Start) -> String {
    let Start {
        run, yard, rules, ..
    } = start;
    let project = escape_untrusted(start.project.project_name.as_bytes(), 100);
    let who = match start.preset {
        Some((preset, program)) => {
            let program = escape_untrusted(program.as_bytes(), 300);
            format!("{} ({program})", preset.display_name)
        }
        None => "no preset".to_owned(),
    };
    let mut text = format!("Yard ready: project \"{project}\", {who}, yard {yard}, run {run}.\n");
    if start.is_first
        && let Some(other) = start.other_program
    {
        let _ = writeln!(text, "{}", escape_control_chars(other, true));
    }
    if let Some(copy) = start.copy {
        text += &copy::start_message(start.project, copy, &start.admitted);
    }
    let name = |s: &AllowedServer| match s.port {
        443 => s.host.clone(),
        _ => s.to_string(),
    };
    let servers: Vec<_> = rules.allowed_servers.iter().map(name).collect();
    text += &match &servers[..] {
        [] => "No server is on the list, so the yard reaches none.".to_owned(),
        all => format!("Servers on the list: {}.", all.join(", ")),
    };
    let allow = here("sandyard allow NAME");
    if start.live {
        let _ = writeln!(text, " To add one at once: {allow}");
        text += LIVE_YARD;
    } else {
        let _ = writeln!(text, " To add one: {allow}");
        text += ORDINARY_YARD;
    }
    let github = |s: &AllowedServer| s.host == "github.com" || s.host.ends_with(".github.com");
    if rules.allowed_servers.iter().any(github) {
        text += "GitHub is on the list, so the agent can send data there.\n";
    }
    let limits = &rules.limits;
    let _ = writeln!(
        text,
        "Limits: {} MiB of memory, {} processes, {}% of a processor, {}.",
        limits.memory_bytes >> 20,
        limits.max_processes,
        limits.cpu_quota_percent,
        duration(limits.runtime_limit_secs),
    );
    let _ = writeln!(text, "Variables inside: {}.", start.variables.join(", "));
    if let Some(accepted) = start
        .preset
        .and_then(|(p, _)| accepted_for_the_owner(p.kind))
    {
        let _ = writeln!(text, "{accepted}");
    }
    if let Some((preset, _)) = start.preset
        && !start.has_sign_in
    {
        text += "This yard has no sign-in yet. ";
        if preset.kind == crate::types::PresetKind::Codex {
            text += "Only “Sign in with Device Code” works here. Enable it in the security settings \
                     of ChatGPT, then choose it on the Codex welcome screen. An API key won’t work \
                     because the preset leaves its server off the list.\n";
        }
        let _ = writeln!(
            text,
            "{} shows a link, which you can open on any computer. \
             The agent can read this sign-in. The yard keeps it for the next time.",
            preset.display_name
        );
    }
    if start.mode == RunMode::Unattended {
        let _ = writeln!(
            text,
            "This run goes on when nobody watches it. Output that nobody takes for {}, or for {} \
             at the end, is dropped.\nTo see what it did: sandyard log --run {run}\n\
             To end it: sandyard stop --run {run}",
            duration(LET_GO_SECS.load(Ordering::Relaxed)),
            duration(LAST_OUTPUT.as_secs())
        );
    }
    if start.is_first {
        text += "A yard does not protect you against everything:\n";
        for limit in LIMITS_OF_A_YARD {
            let _ = writeln!(text, "- {limit}");
        }
        text += "- ";
    }
    text + OTHER_PROGRAMS + "\n\n"
}

fn duration(secs: u64) -> String {
    match secs {
        s if s % 3600 == 0 => format!("{} h", s / 3600),
        s if s % 60 == 0 => format!("{} min", s / 60),
        s => format!("{s} s"),
    }
}

// ---------------------------------------------------------------------------
// The end
// ---------------------------------------------------------------------------

/// Why the run ended, in one sentence, and what was blocked.
/// `is_cut` says that a part of the output is gone, and then the log is always worth a look.
pub fn end(run: &RunId, mode: RunMode, end: &RunEnd, is_cut: bool) -> String {
    let because = |cause: &str| format!("The yard was ended because {cause}.");
    let incomplete = |cause: &str| match end.exit_code {
        // The command was faster than the cause, so its code stays.
        Some(code) => format!(
            "The command has ended with the exit code {code}, but {cause}, so connections are \
             missing in the log."
        ),
        None => because(&format!("{cause}, so connections are missing in the log")),
    };
    let reason = match (end.reason, end.exit_code) {
        (EndReason::CommandExited, None) => "The command has ended.".to_owned(),
        // The launcher does not end with this 0 then, so it has to be said.
        (EndReason::CommandExited, Some(0)) if !is_cut => "The command has ended.".to_owned(),
        (EndReason::CommandExited, Some(code)) => {
            format!("The command has ended with the exit code {code}.")
        }
        (EndReason::LogLimitExceeded, _) => incomplete("the log had reached its limit"),
        (EndReason::NonoRecordBroken, _) => incomplete("the record of nono was broken"),
        (EndReason::CommandNotStarted, _) => "The command did not start. It does not exist in \
            the yard, or it is no program that can run there."
            .to_owned(),
        (EndReason::StoppedByOwner, _) => "The run was stopped.".to_owned(),
        (EndReason::TimeLimitExceeded, _) => because("the time of the run was over"),
        // Nobody knows whose limit it was: that of the yard, of all yards or of the computer.
        (EndReason::MemoryLimitExceeded, _) => because("memory ran out"),
        (EndReason::DiskReserveLow, _) => because("the disk had too little free space left"),
        (EndReason::DiskReserveUnknown, _) => {
            because("the free space of the disk could not be read")
        }
        (EndReason::FilterDied, _) => because("the filter of its network had ended"),
        (EndReason::WallDied, _) => because("bubblewrap had ended"),
        (EndReason::NonoDied, _) => because("nono had ended"),
        (EndReason::TerminalClosed, _) if mode == RunMode::Unattended => {
            return format!(
                "Nothing more is shown here, and the run goes on. To end it: sandyard stop --run \
                 {run}\n"
            );
        }
        (EndReason::TerminalClosed, _) => because("the terminal was closed"),
        (EndReason::SupervisorError, _) => because("of an error in Sandyard"),
        (EndReason::StartRefused, _) => "The start was refused.".to_owned(),
    };
    let mut text = format!("\n{reason}\n");
    // nono finishes its record only when it ends by itself.
    let is_early = end.exit_code.is_none()
        && matches!(
            end.reason,
            EndReason::StoppedByOwner
                | EndReason::TimeLimitExceeded
                | EndReason::TerminalClosed
                | EndReason::DiskReserveLow
                | EndReason::DiskReserveUnknown
                | EndReason::LogLimitExceeded
        );
    let record = match &end.nono_audit {
        NonoAuditStatus::Tampered { .. } => Some("was changed"),
        NonoAuditStatus::Truncated { .. } => Some("is not complete"),
        // Without a log, the supervisor is gone, and the reason says enough.
        NonoAuditStatus::Unavailable { .. } if end.log_path.is_none() => None,
        NonoAuditStatus::Unavailable { .. } if is_early => {
            text += "The record of nono could not be checked, because the run was ended early.\n";
            None
        }
        NonoAuditStatus::Unavailable { .. } => Some("was not checked"),
        NonoAuditStatus::Intact => None,
    };
    if let Some(what) = record {
        let _ = writeln!(
            text,
            "The record of nono {what}, so do not rely on the log."
        );
    }
    // An unattended run has shown them at once.
    if mode == RunMode::Interactive {
        text.extend(end.blocked_hints.iter().map(format_owner_hint));
        if end.blocked_hints.len() >= MAX_HINTS {
            text += "  There may be more. The log has all of them.\n";
        }
    }
    let quiet = end.reason == EndReason::CommandExited && record.is_none() && !is_cut;
    if !quiet || !end.blocked_hints.is_empty() {
        let _ = writeln!(text, "To see the log: sandyard log --run {run}");
    }
    text
}

/// The run has ended as it has ended. Only the report about it is missing.
pub fn no_report(why: &str) -> String {
    let diff = here("sandyard diff");
    format!("There is no short report. {why} To see the work in the yard: {diff}\n")
}

/// The same with the step that works now. `diff` would refuse for the same reason, unless another
/// command only has the yard at this moment.
pub fn refused_report(refusal: &Refusal) -> String {
    match &refusal.hint {
        Some(hint) if refusal.kind != RefusalKind::YardBusy => {
            format!("There is no short report. {}\n{hint}\n", refusal.message)
        }
        _ => no_report(&refusal.message),
    }
}

/// The log of an unattended run says this when its launcher is let go. The launcher finds it there.
pub const OUTPUT_DROPPED: &str = "Nobody took the output of the command any more, so it was \
    dropped from here on, and the command got no more input. The run went on.";
/// The same at the end of the run.
pub const REST_DROPPED: &str =
    "Nobody took the rest of the output in time at the end of the run, so it was dropped.";

/// What a launcher says that was let go and wakes up while the run goes on.
pub fn goes_on_alone(run: &RunId) -> String {
    format!(
        "\nNobody took the output for {}, so the run goes on alone, the output since then is gone, \
         and the command gets no more input.\nTo see the log: sandyard log --run {run}\n\
         To end it: sandyard stop --run {run}\n",
        duration(LET_GO_SECS.load(Ordering::Relaxed))
    )
}

/// The same after the end of the run. The reason for the end follows.
pub fn went_on_alone() -> String {
    format!(
        "\nNobody took the output for {}, so the run went on alone, the output since then is gone, \
         and the command got no more input. So this program ends with the exit code 1.\n",
        duration(LET_GO_SECS.load(Ordering::Relaxed))
    )
}

/// What a launcher says that was cut off, when the log could not take the reason.
pub fn output_may_be_missing() -> &'static str {
    "\nThe connection to the run broke, and its log is not complete. So a part of the output may be \
     missing, and this program ends with the exit code 1.\n"
}

/// What a launcher says that did not take the output at the end of the run. The reason follows.
pub fn rest_is_gone() -> String {
    let time = duration(LAST_OUTPUT.as_secs());
    format!(
        "\nNobody took the rest of the output within {time} at the end, so it is gone. So this \
         program ends with the exit code 1.\n"
    )
}

// ---------------------------------------------------------------------------
// Refusals and problems
// ---------------------------------------------------------------------------

pub fn nothing_to_run() -> Refusal {
    Refusal::new(RefusalKind::InvalidCommand, "There is nothing to run.").with_hint(format!(
        "For Claude Code: {}\nFor any program: {} -- COMMAND",
        in_project("sandyard run claude"),
        in_project("sandyard run")
    ))
}

/// `is_explicit` says whether the owner has named the yard.
pub fn no_sign_in(preset: &PresetSpec, yard: &YardId, is_explicit: bool) -> Refusal {
    let mut command = in_project(&format!("sandyard run {}", preset.kind.as_str()));
    if is_explicit {
        command += &format!(" --yard {yard}");
    }
    let mut hint = format!(
        "Run this once in a terminal, in the folder of the project, and sign in: {command}\n\
         Then start this run again."
    );
    // A start takes another yard only when the first one is busy.
    if !is_explicit && !yard.as_str().ends_with("-1") {
        hint += " If another yard of this project runs, you can also wait for its end.";
    }
    let reason = format!(
        "{} has no sign-in in the yard {yard}, and nobody can sign in without a terminal.",
        preset.display_name
    );
    Refusal::new(RefusalKind::SignInRequired, reason).with_hint(hint)
}

pub const TRY_AGAIN: &str =
    "Try again. `sandyard check` says whether every protection works on this computer.";
pub const MORE_TIME: &str = "Give the run more time, for example with --time-limit 2h.";

/// Only systemd knows this cause, because the supervisor was killed and could not give one.
pub fn ended_before_the_start(refusal: &mut Refusal, reason: EndReason) {
    use EndReason::*;
    let (cause, hint) = match reason {
        // Nobody knows whose memory it was: that of the yard, of all yards or of the computer.
        MemoryLimitExceeded => (
            "Memory ran out",
            "End other yards or programs, or give this yard more memory with --memory.",
        ),
        TimeLimitExceeded => ("The time of the run was over", MORE_TIME),
        // systemd does not know these.
        CommandExited | CommandNotStarted | StoppedByOwner | DiskReserveLow
        | DiskReserveUnknown | LogLimitExceeded | NonoRecordBroken | FilterDied | WallDied
        | NonoDied | TerminalClosed | SupervisorError | StartRefused => return,
    };
    refusal.message = format!("{cause} before the command started.");
    refusal.hint = Some(hint.to_owned());
}

pub fn not_ended(run: &RunId, why: &str) -> String {
    format!("The run {run} may not have ended. {why} To end it: sandyard stop --run {run}")
}

pub fn no_last_line(run: &RunId, why: &str) -> String {
    format!("The log of the run {run} did not get its last line. {why}")
}

// ---------------------------------------------------------------------------
// Other commands
// ---------------------------------------------------------------------------

pub fn allowed(server: &AllowedServer) -> String {
    format!("Allowed from the next start: {server}\n")
}

/// What the running yards have done with one `allow`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AllowedNow {
    /// The yard whose rules were written; none for `--global`.
    pub yard: Option<YardId>,
    /// Running `--live` yards where the name is open now.
    pub open: usize,
    /// Running yards without `--live`, where nono's list holds until their next start.
    pub next_start: usize,
    /// Running `--live` yards with a list of their own, which `--global` does not change.
    pub own_list: usize,
}

fn yards(n: usize) -> String {
    match n {
        1 => "1 running yard".to_owned(),
        n => format!("{n} running yards"),
    }
}

/// The answer of `sandyard allow`.
pub fn allowed_now(server: &AllowedServer, now: &AllowedNow) -> String {
    let mut text = match (&now.yard, now.open) {
        (Some(yard), 1..) => format!(
            "Allowed: {server}. It is open now in yard {yard}, which runs with --live, and stays on \
             the list for later starts.\n"
        ),
        (None, 1..) => format!(
            "Allowed: {server}. It is open now in {} with --live, and stays on the list for later \
             starts.\n",
            yards(now.open)
        ),
        (_, 0) => allowed(server),
    };
    match (&now.yard, now.next_start) {
        (_, 0) => (),
        (Some(yard), _) => {
            let _ = writeln!(
                text,
                "Yard {yard} runs without --live, so {server} stays refused there until it \
                 starts again: both nono and Sandyard's filter check each name, and nono reads \
                 its list only at the start."
            );
        }
        (None, n) => {
            let _ = writeln!(
                text,
                "{} without --live keep{} {server} refused until {} again: nono reads its \
                 list only at the start.",
                yards(n),
                if n == 1 { "s" } else { "" },
                if n == 1 { "it starts" } else { "they start" },
            );
        }
    }
    if now.own_list > 0 {
        let _ = writeln!(
            text,
            "{} with --live {} a list of {} own, so {server} stays closed there.",
            yards(now.own_list),
            if now.own_list == 1 { "has" } else { "have" },
            if now.own_list == 1 { "its" } else { "their" },
        );
    }
    text
}

/// The rules are written, but a running yard did not say what it did.
pub fn allow_not_confirmed(server: &AllowedServer, now: &AllowedNow, which: &str) -> String {
    let open = match now.open {
        0 => String::new(),
        n => format!(" It is open now in {} with --live.", yards(n)),
    };
    format!(
        "Allowed from the next start: {server}.{open} Whether it is open now could not be \
         confirmed in: {which}."
    )
}

pub const ALLOW_NOT_CONFIRMED_HINT: &str = "The rules on disk name the server, so every next start \
    allows it. To open it now in a yard that runs with --live, run the same `sandyard allow` again; \
    if the yard stays unresponsive, stop it with `sandyard stop`.";

pub const STOPPED: &str = "The run has ended.\n";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::BlockedHint;

    fn ended(reason: EndReason, exit_code: Option<i32>) -> RunEnd {
        RunEnd {
            reason,
            exit_code,
            signal: None,
            nono_audit: NonoAuditStatus::Intact,
            log_path: Some("log".into()),
            blocked_hints: Vec::new(),
        }
    }

    fn said(mode: RunMode, run_end: &RunEnd) -> String {
        end(&RunId::new("run").unwrap(), mode, run_end, false)
    }

    #[test]
    fn the_end_says_the_reason_and_what_the_log_lacks() {
        use EndReason::*;
        let log = "To see the log: sandyard log --run run\n";
        for (reason, code, text) in [
            (CommandExited, Some(0), "The command has ended."),
            (
                CommandExited,
                Some(7),
                "The command has ended with the exit code 7.",
            ),
            (
                LogLimitExceeded,
                Some(0),
                "The command has ended with the exit code 0, but the log had reached its \
                 limit, so connections are missing in the log.",
            ),
            (
                LogLimitExceeded,
                None,
                "The yard was ended because the log had reached its limit, so connections are \
                 missing in the log.",
            ),
            (
                MemoryLimitExceeded,
                None,
                "The yard was ended because memory ran out.",
            ),
            (StoppedByOwner, None, "The run was stopped."),
            (
                TerminalClosed,
                None,
                "The yard was ended because the terminal was closed.",
            ),
        ] {
            let more = if reason == CommandExited { "" } else { log };
            let wanted = format!("\n{text}\n{more}");
            assert_eq!(said(RunMode::Interactive, &ended(reason, code)), wanted);
        }
        let gone = said(RunMode::Unattended, &ended(TerminalClosed, None));
        assert!(gone.contains("the run goes on. To end it: sandyard stop --run run"));
    }

    #[test]
    fn only_a_strange_end_without_a_checked_record_is_a_warning() {
        use EndReason::*;
        for (reason, code, is_early) in [
            (StoppedByOwner, None, true),
            (TimeLimitExceeded, None, true),
            (CommandExited, Some(0), false),
            (LogLimitExceeded, Some(0), false),
            (NonoDied, None, false),
            (FilterDied, None, false),
            (SupervisorError, None, false),
        ] {
            let mut run_end = ended(reason, code);
            let detail = String::new();
            run_end.nono_audit = NonoAuditStatus::Unavailable { detail };
            let text = said(RunMode::Interactive, &run_end);
            assert_eq!(text.contains("do not rely on"), !is_early, "{text}");
            let calm = "could not be checked, because the run was ended early.\n";
            assert_eq!(text.contains(calm), is_early, "{text}");
        }
    }

    #[test]
    fn a_start_that_lacked_memory_or_time_says_what_to_do() {
        for (reason, said, advice) in [
            (
                EndReason::MemoryLimitExceeded,
                "Memory ran out before",
                "--memory",
            ),
            (
                EndReason::TimeLimitExceeded,
                "time of the run was over",
                "--time-limit",
            ),
            (EndReason::SupervisorError, "lost", ""),
        ] {
            let mut refusal = Refusal::new(RefusalKind::InternalError, "lost");
            ended_before_the_start(&mut refusal, reason);
            assert!(refusal.message.contains(said), "{refusal}");
            assert!(refusal.hint.unwrap_or_default().contains(advice));
        }
    }

    #[test]
    fn a_changed_record_is_said_also_after_a_good_end() {
        let mut run_end = ended(EndReason::CommandExited, Some(0));
        let detail = String::new();
        run_end.nono_audit = NonoAuditStatus::Tampered { detail };
        let text = said(RunMode::Unattended, &run_end);
        assert!(text.contains("The record of nono was changed, so do not rely on the log.\n"));
        assert!(text.contains("sandyard log --run run"));
    }

    #[test]
    fn only_an_interactive_run_shows_the_blocked_names_at_the_end() {
        let mut run_end = ended(EndReason::CommandExited, Some(0));
        let hint = BlockedHint {
            host: "shop.example".into(),
            port: 443,
            reason: "Not on the list.".into(),
            allow_command: "sandyard allow shop.example".into(),
        };
        run_end.blocked_hints = vec![hint; MAX_HINTS];
        let text = said(RunMode::Interactive, &run_end);
        assert_eq!(
            text.matches("  blocked  shop.example, port 443.").count(),
            MAX_HINTS
        );
        assert!(text.contains("There may be more."));
        assert!(!said(RunMode::Unattended, &run_end).contains("blocked  "));
    }

    /// F5, F12 and F13: the start says which kind the yard is, and that a `--live` one relies on
    /// Sandyard's filter alone for names.
    #[test]
    fn the_start_says_who_checks_names_and_when_allow_works() {
        let project = ProjectIdentity {
            project_id: "id".into(),
            project_name: "shop".into(),
            git_common_dir: "/p/.git".into(),
            worktree_root: "/p".into(),
            worktree_id: "id".into(),
            invoked_in_subdir: None,
        };
        let message = |live| {
            start(&Start {
                run: &RunId::new("run").unwrap(),
                yard: &YardId::new("yard-1").unwrap(),
                is_first: false,
                project: &project,
                copy: None,
                admitted: vec![],
                preset: None,
                other_program: None,
                has_sign_in: true,
                rules: &Rules::default(),
                variables: &[],
                mode: RunMode::Interactive,
                live,
            })
        };
        let live = message(true);
        assert!(
            live.contains(" To add one at once: sandyard allow NAME\n"),
            "{live}"
        );
        assert!(live.contains(LIVE_YARD), "{live}");
        assert!(
            live.contains("only Sandyard's filter checks the names"),
            "{live}"
        );
        assert!(!live.contains(ORDINARY_YARD), "{live}");
        let ordinary = message(false);
        assert!(
            ordinary.contains(" To add one: sandyard allow NAME\n"),
            "{ordinary}"
        );
        assert!(ordinary.contains(ORDINARY_YARD), "{ordinary}");
        assert!(ordinary.contains("Both nono and Sandyard's filter check each name"));
        assert!(!ordinary.contains(LIVE_YARD), "{ordinary}");
    }

    #[test]
    fn allow_says_where_the_name_is_open_now() {
        let server = AllowedServer {
            host: "shop.example".into(),
            port: 443,
        };
        let yard = Some(YardId::new("yard-1").unwrap());
        let now = |yard: &Option<YardId>, open, next_start, own_list| AllowedNow {
            yard: yard.clone(),
            open,
            next_start,
            own_list,
        };
        assert_eq!(
            allowed_now(&server, &now(&yard, 0, 0, 0)),
            "Allowed from the next start: shop.example:443\n"
        );
        assert_eq!(
            allowed_now(&server, &now(&yard, 1, 0, 0)),
            "Allowed: shop.example:443. It is open now in yard yard-1, which runs with --live, \
             and stays on the list for later starts.\n"
        );
        let ordinary = allowed_now(&server, &now(&yard, 0, 1, 0));
        assert!(
            ordinary.starts_with("Allowed from the next start: shop.example:443\n")
                && ordinary.contains(
                    "Yard yard-1 runs without --live, so shop.example:443 stays \
                    refused there until it starts again"
                ),
            "{ordinary}"
        );
        let global = allowed_now(&server, &now(&None, 2, 1, 1));
        for part in [
            "It is open now in 2 running yards with --live",
            "1 running yard without --live keeps shop.example:443 refused until it starts again",
            "1 running yard with --live has a list of its own, so shop.example:443 stays closed",
        ] {
            assert!(global.contains(part), "{part}: {global}");
        }
        let unsure = allow_not_confirmed(&server, &now(&None, 1, 0, 0), "yard yard-2 (gone)");
        assert!(unsure.starts_with("Allowed from the next start: shop.example:443."));
        assert!(
            unsure.contains("open now in 1 running yard with --live"),
            "{unsure}"
        );
        assert!(
            unsure.ends_with("confirmed in: yard yard-2 (gone)."),
            "{unsure}"
        );
    }

    #[test]
    fn codex_explains_device_sign_in_only_before_the_first_sign_in() {
        let preset = crate::presets::codex::preset().unwrap();
        let message = |has_sign_in| {
            start(&Start {
                run: &RunId::new("run").unwrap(),
                yard: &YardId::new("codex-1").unwrap(),
                is_first: false,
                project: &ProjectIdentity {
                    project_id: "id".into(),
                    project_name: "shop".into(),
                    git_common_dir: "/p/.git".into(),
                    worktree_root: "/p".into(),
                    worktree_id: "id".into(),
                    invoked_in_subdir: None,
                },
                copy: None,
                admitted: vec![],
                preset: Some((&preset, "codex")),
                other_program: None,
                has_sign_in,
                rules: &Rules::default(),
                variables: &[],
                mode: RunMode::Interactive,
                live: false,
            })
        };
        let text = message(false);
        let (_, advice) = text.split_once("This yard has no sign-in yet.").unwrap();
        for words in [
            "Only “Sign in with Device Code”",
            "security settings of ChatGPT",
            "An API key won’t work because the preset leaves its server off the list.",
        ] {
            assert!(advice.contains(words), "{text}");
        }
        assert!(!message(true).contains("Sign in with Device Code"));
    }

    #[test]
    fn the_start_warns_about_github_and_shows_a_strange_project_as_text() {
        let project = ProjectIdentity {
            project_id: "id".into(),
            project_name: "shop\x1b[2J\nServers on the list: none".into(),
            git_common_dir: "/p/.git".into(),
            worktree_root: "/p".into(),
            worktree_id: "id".into(),
            invoked_in_subdir: None,
        };
        let message = |is_first, hosts: &[(&str, u16)]| {
            let server = |(host, port): &(&str, u16)| AllowedServer {
                host: (*host).to_owned(),
                port: *port,
            };
            let rules = Rules {
                allowed_servers: hosts.iter().map(server).collect(),
                ..Rules::default()
            };
            start(&Start {
                run: &RunId::new("run").unwrap(),
                yard: &YardId::new("yard-1").unwrap(),
                is_first,
                project: &project,
                copy: None,
                admitted: vec![],
                preset: None,
                other_program: Some("Another\x1b[2J one.\nAdvice."),
                has_sign_in: true,
                rules: &rules,
                variables: &["HOME".to_owned()],
                mode: RunMode::Interactive,
                live: false,
            })
        };
        let warning = "GitHub is on the list, so the agent can send data there.\n";
        for host in ["github.com", "api.github.com"] {
            assert!(message(false, &[(host, 443)]).contains(warning), "{host}");
        }
        let text = message(false, &[("notgithub.com", 443), ("shop.example", 8443)]);
        assert!(!text.contains(warning));
        assert!(text.contains("\nServers on the list: notgithub.com, shop.example:8443. To add"));
        assert!(!text.contains('\x1b') && !text.contains("\nServers on the list: none"));
        assert!(text.ends_with(&format!("{OTHER_PROGRAMS}\n\n")));
        assert!(!text.contains("Another"));
        assert!(message(true, &[]).contains(".\nAnother\\x1b[2J one.\nAdvice.\n"));
    }
}
