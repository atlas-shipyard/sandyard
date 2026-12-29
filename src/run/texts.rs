//! What Sandyard tells the owner around a run, in one place: short, plain, and the same words
//! each time. All of it goes to the error output, so that the output stays the one of the command.

use std::fmt::Write;
use std::sync::atomic::Ordering;

use crate::copy;
use crate::escape::escape_untrusted;
use crate::hints::{MAX_HINTS, format_owner_hint};
use crate::presets::accepted_for_the_owner;
use crate::printed::{here, here_for, in_project, start_again};
use crate::project_settings::{SETTINGS_FILE_NAME, format_cpus};
use crate::routes::{PresetKeyRoute, SkippedKey};
use crate::terminal::{LAST_OUTPUT, LET_GO_SECS};
use crate::types::{
    AllowedServer, CopyMetadata, EndReason, MemoryCause, NonoAuditStatus, PresetSpec,
    ProjectIdentity, Refusal, RefusalKind, Rules, RunEnd, RunId, RunMode, SharedLimits, YardId,
    YardLimits, duration, escape_control_chars, shown_bytes,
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

pub fn memory_capped(requested: u64, shared: u64) -> String {
    format!(
        "You asked for {} of memory. The shared limit (`memory` under `[shared]`) caps this yard at {}.",
        shown_bytes(requested),
        shown_bytes(shared)
    )
}

/// Only for an owner who has set this number, and it still holds. `harmless` is the smallest one that
/// needs no word, in percent.
pub fn small_cpus(percent: u32, harmless: Option<u32>) -> Option<String> {
    let harmless = harmless.filter(|harmless| percent < *harmless)?;
    if percent == YardLimits::default().cpu_quota_percent {
        return None;
    }
    Some(format!(
        "`cpus` of {} is so small that a busy yard can hold up everything that writes to the disk for a \
         second or longer, because this Linux is older than 6.18. From {} on, it should be less than a \
         second on this computer.",
        format_cpus(percent),
        format_cpus(harmless)
    ))
}

/// Only for an owner who has set this limit, on a Linux where it is not used.
pub fn shared_cpus_not_used(rules: &Rules, shared: &SharedLimits) -> Option<String> {
    let nobody_expects_it = rules.shared_cpu_quota_percent.is_none();
    if nobody_expects_it || shared.cpu_quota_percent.is_some() {
        return None;
    }
    Some(
        "Your limit `cpus` under `[shared]` is not used, because before Linux 6.18 such a limit can stop \
         everything that writes to the disk for many seconds. Busy yards together can use all \
         processors, but your own programs go first."
            .to_owned(),
    )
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

/// For each `--skip-key`: what this run does without the key.
pub fn key_skipped(name: &str, skipped: &SkippedKey) -> String {
    match skipped {
        SkippedKey::NotUsed => format!(
            "This run would not use the key `{name}` anyway, so leaving it out changes nothing."
        ),
        SkippedKey::NoOther(server) => format!(
            "This run does not use the key `{name}`, and no other key serves {server}. The agent \
             may use a sign-in that is stored in the yard instead."
        ),
        SkippedKey::Others(server, others) => format!(
            "This run does not use the key `{name}`. {server} is served by the key `{}`.",
            others.join("` and the key `")
        ),
    }
}

/// Pushing is switched on for this project, but the App of its settings has no grant for it.
/// `has_record` says whether the App is still stored; without a record there is no grant to
/// give. The command names the folder of the project with `--project`, as the neighbours do.
pub fn push_without_grant(app_id: u64, has_record: bool) -> String {
    match has_record {
        true => format!(
            "Pushing is switched on for this project, but it has no permission to use GitHub \
             App {app_id}, so this yard cannot push. To allow it: {}",
            in_project(&format!("sandyard push grant --app-id {app_id}"))
        ),
        false => format!(
            "Pushing is switched on for this project, but GitHub App {app_id} is not stored \
             any more, so this yard cannot push. To store it again: {}",
            in_project(&format!(
                "sandyard push on --app-id {app_id} --key-file FILE"
            ))
        ),
    }
}

/// Nobody has asked for a second yard, and its agent has to sign in again. Beside one whose first
/// start goes on, this can be the same command twice by mistake.
pub fn another_yard(yard: &YardId, in_use: &[YardId], not_ready: &[YardId]) -> String {
    let all = |yards: &[YardId], what: &str| {
        let names: Vec<_> = yards.iter().map(|yard| yard.to_string()).collect();
        let verb = if names.len() == 1 { "is" } else { "are" };
        (!names.is_empty()).then(|| format!("{} {verb} {what}", names.join(", ")))
    };
    let why = [all(in_use, "in use"), all(not_ready, "just being made")];
    let why: Vec<_> = why.into_iter().flatten().collect();
    if why.is_empty() {
        return String::new();
    }
    let end = match not_ready {
        [] => String::new(),
        _ => format!(
            "If you did not want another one, `{}` ends it.\n",
            here_for("sandyard stop", yard)
        ),
    };
    format!(
        "{}, so this is a new yard with a home and sign-ins of its own.\n{end}",
        why.join(" and ")
    )
}

/// The yard cannot use more of a processor than all yards together.
fn cpu_the_yard_gets(release: &str, rules: &Rules) -> u32 {
    let yard = rules.limits.cpu_quota_percent;
    crate::budget::limits_on(release, rules).map_or(yard, |shared| shared.cpu_for(yard))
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
    /// A stored key route serving this preset's model API host, if one is active.
    pub preset_key: Option<&'a PresetKeyRoute>,
    /// All active key routes `(key_name, target_server)` for this run.
    pub key_routes: &'a [(String, AllowedServer)],
    /// Whether the GitHub push route (`sandyard push on`) is active for this run.
    pub push_route: bool,
    /// Allowed servers after removing any closed by a route (`F69`/`F78`).
    pub allowed_servers: &'a [AllowedServer],
    pub rules: &'a Rules,
    pub variables: &'a [String],
    pub mode: RunMode,
    /// `--live`: only Sandyard's filter checks names, and `allow` works while the yard runs.
    pub live: bool,
    /// The listed servers that the owner's exclusions took off this list, as one line. The start
    /// says it, so that the owner sees what the yard does not reach.
    pub excluded_notice: Option<&'a str>,
}

pub fn start(start: &Start) -> String {
    start_on(&crate::budget::release(), start)
}

/// `release` is the version of the running Linux.
fn start_on(release: &str, start: &Start) -> String {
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
    let servers: Vec<_> = start.allowed_servers.iter().map(name).collect();
    text += &match &servers[..] {
        [] if start.key_routes.is_empty() && !start.push_route => {
            "No server is on the list, so the yard reaches none.".to_owned()
        }
        [] => "No server is open for direct connections.".to_owned(),
        all => format!("Servers on the list: {}.", all.join(", ")),
    };
    let allow = here("sandyard allow NAME");
    let _ = writeln!(
        text,
        " To add one{}: {allow}",
        if start.live { " at once" } else { "" }
    );
    if let Some(line) = start.excluded_notice {
        let _ = writeln!(text, "{line}");
    }
    text += if start.live { LIVE_YARD } else { ORDINARY_YARD };
    let github = |s: &AllowedServer| s.host == "github.com" || s.host.ends_with(".github.com");
    if start.push_route
        || start.allowed_servers.iter().any(github)
        || start.key_routes.iter().any(|(_, s)| github(s))
    {
        text += "GitHub is on the list, so the agent can send data there.\n";
    }
    if start
        .allowed_servers
        .iter()
        .any(|s| s.host == crate::conda::CONDA_SERVER)
    {
        text.push_str(CONDA_CHANNEL_NOTE);
    }
    let mut preset_key_named = false;
    for (key_name, server) in start.key_routes {
        let host = escape_control_chars(&name(server), false);
        let key_name_escaped = escape_control_chars(key_name, false);
        let is_preset_key = start.preset_key.is_some_and(|pk| {
            pk.key_name == *key_name && pk.host == server.host && pk.port == server.port
        });
        if is_preset_key && let Some((preset, _)) = start.preset {
            preset_key_named = true;
            let _ = writeln!(
                text,
                "Key \"{key_name_escaped}\" serves {} for {host} through a key route; direct \
                 connections to {host} stay closed.",
                preset.display_name,
            );
        } else {
            let _ = writeln!(
                text,
                "Key \"{key_name_escaped}\" serves {host} through a key route; direct connections \
                 to {host} stay closed.",
            );
        }
    }
    if !preset_key_named && let (Some((preset, _)), Some(key)) = (start.preset, start.preset_key) {
        let host = match key.port {
            443 => key.host.clone(),
            port => format!("{}:{port}", key.host),
        };
        let key_name = escape_control_chars(&key.key_name, false);
        let host = escape_control_chars(&host, false);
        let _ = writeln!(
            text,
            "Key \"{key_name}\" serves {} for {host} through a key route; direct connections to \
             {host} stay closed.",
            preset.display_name,
        );
    }
    if start.push_route {
        text += "Push route serves github.com for pushing and pull requests; \
                 direct Git over SSH stays closed.\n";
    }
    let limits = &rules.limits;
    let _ = writeln!(
        text,
        "Limits: {} of memory, {} processes, {}% of a processor, {}.",
        shown_bytes(limits.memory_bytes),
        limits.max_processes,
        cpu_the_yard_gets(release, rules),
        duration(limits.runtime_limit_secs),
    );
    if let Some(part) = limits.guaranteed_part_mib() {
        let _ = writeln!(
            text,
            "{part} MiB of this memory are guaranteed. The rest is there while other yards leave it."
        );
    }
    let _ = writeln!(text, "Variables inside: {}.", start.variables.join(", "));
    if let Some(accepted) = start
        .preset
        .and_then(|(p, _)| accepted_for_the_owner(p.kind))
    {
        let _ = writeln!(text, "{accepted}");
    }
    if let Some((preset, _)) = start.preset
        && preset.kind != crate::types::PresetKind::Omp
        && !start.has_sign_in
        && start.preset_key.is_none()
    {
        text += "This yard has no sign-in yet. ";
        if preset.kind == crate::types::PresetKind::Codex {
            text += "Only “Sign in with Device Code” works here. Enable it in the security settings \
                     of ChatGPT, then choose it on the Codex welcome screen. An API key typed in \
                     inside the yard does not work, because the preset leaves its server off the \
                     list. A key stored outside with `sandyard key add` bound to api.openai.com \
                     does.\n";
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

// ---------------------------------------------------------------------------
// The end
// ---------------------------------------------------------------------------

/// Why the run ended, in one sentence, and what was blocked.
/// `is_cut` says that a part of the output is gone, and then the log is always worth a look.
pub fn end(
    run: &RunId,
    mode: RunMode,
    end: &RunEnd,
    limits: Option<&YardLimits>,
    shared: Option<u64>,
    is_cut: bool,
) -> String {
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
        // Whose limit it was stands in the next sentence, as far as anybody knows.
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
    if end.reason == EndReason::MemoryLimitExceeded {
        // Not in the sentence itself: a new yard that ends before it confirms its start is not kept.
        let _ = writeln!(
            text,
            "{} {WORK_STAYS}",
            memory_cause_sentence_for(end.memory_cause, limits, shared)
        );
    }
    // nono finishes its record only when it ends by itself.
    let is_early = end.exit_code.is_none()
        && matches!(
            end.reason,
            EndReason::StoppedByOwner
                | EndReason::TimeLimitExceeded
                | EndReason::MemoryLimitExceeded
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

/// Said while the last writes of a run take long, and only after its wall has ended.
pub(crate) const END_IS_BEING_WRITTEN: &str = "\nThe yard has stopped, and nothing in it runs any \
    more. Sandyard is still writing the end.\n";

/// The owner has waited long enough. The end comes into the log all the same, if there is still a
/// systemd that can let somebody write it.
pub(crate) fn end_is_not_written(run: &RunId, systemd_answers: bool) -> String {
    if !systemd_answers {
        return format!(
            "\nThe yard has stopped, but the systemd of your user does not answer any more, so why \
             it ended may never be written. The yard and its copy stay.\n\
             To see the log: sandyard log --run {run}\n"
        );
    }
    format!(
        "\nThe end is still not written, and this program waits no longer.\n\
         To see it later: sandyard log --run {run}\n"
    )
}

/// The supervisor and the systemd of the user are both gone, as when a desktop ends with all its
/// programs.
pub(crate) fn end_is_not_known(run: &RunId) -> String {
    format!(
        "\nWhether and how the run has ended is not known: the connection to it broke, and the systemd \
         of your user does not answer. So this program ends with the exit code 1. The yard and its \
         copy stay.\n\
         When systemd answers again, for example after a new login, look at the log: \
         sandyard log --run {run}\n{}\n",
        start_again()
    )
}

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

/// What a viewer says when the connection broke at the end, and the reason comes from the log.
pub fn end_was_not_told() -> &'static str {
    "\nThe connection to the run broke before the run could tell its end. So a part of the output may \
     be missing, and this program ends with the exit code 1.\n"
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
        "Name an agent: {}, {}, {}, or {}.\nFor any program: {} -- COMMAND",
        in_project("sandyard run claude"),
        in_project("sandyard run codex"),
        in_project("sandyard run grok"),
        in_project("sandyard run omp"),
        in_project("sandyard run")
    ))
}

/// The line of the start message about the settings file that this run has used.
pub fn project_settings(digest: &str) -> String {
    format!("Settings of the project: {SETTINGS_FILE_NAME}, approved as {digest}.\n")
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

/// With `--rm` an earlier sign-in never helps.
pub const RM_SIGN_IN: &str = "With `--rm` every run begins in a new yard without a sign-in. Start it \
     in a terminal and sign in there, give the agent a key with `sandyard key add`, or start it \
     without `--rm`.";
pub const TRY_AGAIN: &str =
    "Try again. `sandyard check` says whether every protection works on this computer.";
const WORK_STAYS: &str = "Its copy, commits and files stay.";

/// A suggestion for the next run must fit both the computer and the owner's shared limit.
pub(crate) fn advice_limit(rules: &Rules) -> Option<u64> {
    let host = crate::budget::host_memory().ok()?;
    Some(
        rules
            .shared_memory_limit_bytes
            .unwrap_or_else(|| crate::types::shared_memory(host))
            .min(host),
    )
}

/// One sentence for each cause of a memory end, telling the owner what happened and what helps,
/// without suggesting a `--memory` value at or below the yard's current limit or `--guarantee-memory`
/// when the yard already had its full limit guaranteed.
pub(crate) fn memory_cause_sentence_for(
    cause: Option<MemoryCause>,
    limits: Option<&YardLimits>,
    shared: Option<u64>,
) -> String {
    const SIX_GIB: u64 = 6 * 1024 * 1024 * 1024;
    let already_guaranteed = limits.is_some_and(|l| l.guaranteed_part_mib().is_none());
    let mem_advice = match (limits.map(|l| l.memory_bytes), shared) {
        (Some(own), Some(all)) if own >= all => "run fewer build jobs at once.",
        (Some(own), Some(all)) if own < SIX_GIB && SIX_GIB <= all => {
            "give it a higher limit, for example with --memory 6G."
        }
        _ => "give it a higher limit with --memory.",
    };
    match cause {
        Some(MemoryCause::OwnLimit) => format!(
            "This yard reached its own memory limit. If this yard alone needs more, {mem_advice}"
        ),
        Some(MemoryCause::ForOtherYards) => {
            if already_guaranteed {
                "All yards together had too little memory, and this one used more than its \
                 guaranteed part. Run fewer yards at once."
                    .to_owned()
            } else {
                "All yards together had too little memory, and this one used more than its \
                 guaranteed part. Run fewer yards at once, or start this one with \
                 --guarantee-memory."
                    .to_owned()
            }
        }
        Some(MemoryCause::ForComputer) => {
            if already_guaranteed {
                "This computer had too little memory left, and this yard used more than its \
                 guaranteed part, so Sandyard ended it for the other programs. A slow disk that \
                 still has much to write can be a reason too. Close other programs, or run fewer \
                 yards at once."
                    .to_owned()
            } else {
                "This computer had too little memory left, and this yard used more than its \
                 guaranteed part, so Sandyard ended it for the other programs. A slow disk that \
                 still has much to write can be a reason too. Close other programs, run fewer \
                 yards at once, or start this one with --guarantee-memory."
                    .to_owned()
            }
        }
        Some(MemoryCause::BeforeMemoryGuard) => {
            "Programs waited too long for memory. Sandyard ended this yard before the memory guard of \
             this system (systemd-oomd) could end other programs too, or your whole desktop. Most \
             likely this yard needed the memory, but it can also be one within its guaranteed part, \
             or one that did little. Run fewer yards at once. If this yard needs much memory, give it \
             a higher limit with --memory, or let fewer programs work at once in it, for example with \
             fewer build jobs."
                .to_owned()
        }
        Some(MemoryCause::SharedLimit) => {
            if already_guaranteed {
                "All yards together reached their shared memory limit, and Linux ended this yard. \
                 Run fewer yards at once, or raise the shared limit under [shared] in your rules."
                    .to_owned()
            } else {
                "All yards together reached their shared memory limit, and Linux ended this yard. \
                 Run fewer yards at once, raise the shared limit under [shared] in your rules, or \
                 start this one with --guarantee-memory."
                    .to_owned()
            }
        }
        Some(MemoryCause::MemoryGuard) => {
            "The memory guard of this system (systemd-oomd) ended this yard because programs \
             waited too long for memory. Close other programs, or run fewer yards at once."
                .to_owned()
        }
        Some(MemoryCause::Computer) => {
            "This computer ran out of memory, and Linux ended this yard. Close other programs, or \
             run fewer yards at once."
                .to_owned()
        }
        Some(MemoryCause::Unknown) | None => {
            let other = if already_guaranteed {
                "If other yards or programs have the memory, end some of them."
            } else {
                "If other yards or programs have the memory, end some of them, or start this yard \
                 with --guarantee-memory."
            };
            format!(
                "Which limit was reached cannot be known. If this yard alone needs more, \
                 {mem_advice} {other}"
            )
        }
    }
}

pub const MORE_TIME: &str = "Give the run more time, for example with --time-limit 2h.";

/// Said after a start that was never confirmed, when the new yard is gone.
const NEW_YARD_GONE: &str = " A new yard is not kept in this case.";

/// Only systemd knows this cause, because the supervisor was killed and could not give one.
pub fn ended_before_the_start(
    refusal: &mut Refusal,
    reason: EndReason,
    memory_cause: Option<MemoryCause>,
    limits: Option<&YardLimits>,
    shared: Option<u64>,
    new_yard_deleted: bool,
) {
    use EndReason::*;
    let (cause, hint) = match reason {
        MemoryLimitExceeded => (
            "Memory ran out",
            memory_cause_sentence_for(memory_cause, limits, shared),
        ),
        TimeLimitExceeded => ("The time of the run was over", MORE_TIME.to_owned()),
        // systemd does not know these.
        CommandExited | CommandNotStarted | StoppedByOwner | DiskReserveLow
        | DiskReserveUnknown | LogLimitExceeded | NonoRecordBroken | FilterDied | WallDied
        | NonoDied | TerminalClosed | SupervisorError | StartRefused => return,
    };
    let kept = if new_yard_deleted { NEW_YARD_GONE } else { "" };
    refusal.message =
        format!("{cause} before the yard confirmed the start. The command may have run.{kept}");
    refusal.hint = Some(hint);
}

/// The supervisor was killed, and systemd names no cause that the owner could act on.
pub fn lost_before_the_start(refusal: &mut Refusal, new_yard_deleted: bool) {
    if new_yard_deleted
        && refusal
            .message
            .contains("The yard ended before it confirmed the start.")
    {
        refusal.message.push_str(NEW_YARD_GONE);
    }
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
    /// Running yards without `--live`. Whether the yard already reaches the name is not known
    /// here.
    pub next_start: usize,
    /// Running `--live` yards with a list of their own, which `--global` does not change.
    pub own_list: usize,
    /// Running yards where a key route or pushing closes the direct way for the whole run.
    pub only_route: usize,
    /// What the `allow` wrote when "Allowed" would be wrong for at least one yard. The first line
    /// says this then, and the yards where the name stays closed are in
    /// [`AllowedNow::stays_closed`].
    pub written: Option<Written>,
    /// Every yard where the name stays closed after the `allow`, each with the command that opens
    /// it there.
    pub stays_closed: Vec<(YardId, String)>,
}

/// What an `allow` wrote, in the words of the first line of its answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Written {
    /// `allow NAME` took the project exclusion back. The name is open now in `now`, and from the
    /// next start in `later`.
    Project {
        now: Vec<YardId>,
        later: Vec<YardId>,
    },
    /// `allow --global NAME` put the name on the global list, and the name stays closed in a yard.
    GlobalList,
}

/// `a`, `a and b`, `a, b and c`.
fn joined(parts: &[String]) -> String {
    match parts {
        [] => String::new(),
        [one] => one.clone(),
        [a, b] => format!("{a} and {b}"),
        [head @ .., last] => format!("{} and {last}", head.join(", ")),
    }
}

fn yards_named<'a>(yards: impl IntoIterator<Item = &'a YardId>) -> Vec<String> {
    yards
        .into_iter()
        .map(|yard| format!("yard {yard}"))
        .collect()
}

/// The first line of the answer of `allow`. It says "Allowed" only for what is open.
fn lead(server: &AllowedServer, now: &AllowedNow, confirmed: bool) -> String {
    if let Some(written) = &now.written {
        match written {
            // Nothing is open now, and a yard stays closed: say what was written.
            Written::GlobalList if now.open == 0 => {
                return format!("{server} is on the global list from the next start.\n");
            }
            Written::Project {
                now: open_now,
                later,
            } => {
                let mut where_open = Vec::new();
                if !open_now.is_empty() {
                    where_open.push(format!("now in {}", joined(&yards_named(open_now))));
                }
                if !later.is_empty() {
                    where_open.push(format!(
                        "from the next start in {}",
                        joined(&yards_named(later))
                    ));
                }
                if where_open.is_empty() {
                    let no_list = if confirmed && now.stays_closed.is_empty() && now.only_route == 0
                    {
                        " No list names it yet."
                    } else {
                        ""
                    };
                    return format!("The exclusion of {server} is taken back.{no_list}\n");
                }
                return format!(
                    "The exclusion of {server} is taken back. Allowed {}.\n",
                    joined(&where_open)
                );
            }
            // The name is open now in running yards; the other lines say where it stays closed.
            Written::GlobalList => (),
        }
    }
    match (&now.yard, now.open) {
        (Some(yard), 1..) => format!(
            "Allowed: {server}. It is open now in yard {yard}, which runs with --live, and \
             stays on the list for later starts.\n"
        ),
        (None, 1..) => format!(
            "Allowed: {server}. It is open now in {} with --live, and stays on the list for \
             later starts.\n",
            yards(now.open)
        ),
        // "Allowed" would promise a direct way that the route keeps closed, as long as it is there.
        (Some(yard), 0) if now.only_route > 0 || !confirmed => {
            format!("{server} is on the list of yard {yard}.\n")
        }
        (_, 0) => allowed(server),
    }
}

/// The line for the yards where the name stays closed after the `allow`. Nothing when there are
/// none.
fn stays_closed(now: &AllowedNow) -> String {
    if now.stays_closed.is_empty() {
        return String::new();
    }
    let names = joined(&yards_named(now.stays_closed.iter().map(|(yard, _)| yard)));
    let commands = joined(
        &now.stays_closed
            .iter()
            .map(|(_, command)| format!("`{command}`"))
            .collect::<Vec<_>>(),
    );
    format!("It stays closed in {names}: to open it there, run {commands}.\n")
}

fn yards(n: usize) -> String {
    match n {
        1 => "1 running yard".to_owned(),
        n => format!("{n} running yards"),
    }
}

const CONDA_CHANNEL_NOTE: &str = "Note: conda.anaconda.org holds every channel stored there, \
    not only conda-forge, and the rule cannot tell them apart.\n";

/// The answer of `sandyard allow`.
pub fn allowed_now(server: &AllowedServer, now: &AllowedNow) -> String {
    let mut text = lead(server, now, true);
    append_allow_details(&mut text, server, now);
    text
}

fn append_allow_details(text: &mut String, server: &AllowedServer, now: &AllowedNow) {
    text.push_str(&stays_closed(now));
    match (&now.yard, now.next_start) {
        (_, 0) => (),
        (Some(yard), _) => {
            let _ = writeln!(
                text,
                "Yard {yard} runs without --live, so this takes effect there from the next \
                 start: both nono and Sandyard's filter check each name, and nono reads its \
                 list only at the start."
            );
        }
        // True for a yard that follows the list and for one with a list of its own.
        (None, n) => {
            let _ = writeln!(
                text,
                "This changes nothing in {} without --live while {}: nono reads its list \
                 only at the start.",
                yards(n),
                if n == 1 { "it runs" } else { "they run" },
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
    if now.only_route > 0 {
        let _ = writeln!(
            text,
            "In {} {server} stays closed for direct connections while {}, because of a key route \
             or pushing.",
            yards(now.only_route),
            if now.only_route == 1 {
                "it runs"
            } else {
                "they run"
            },
        );
    }
    if server.host == crate::conda::CONDA_SERVER {
        text.push_str(CONDA_CHANNEL_NOTE);
    }
}

/// The rules are written, but a running yard did not say what it did.
pub fn allow_not_confirmed(server: &AllowedServer, now: &AllowedNow, which: &str) -> String {
    let mut text = lead(server, now, false);
    let _ = writeln!(
        text,
        "Whether it is open now could not be confirmed in: {which}."
    );
    append_allow_details(&mut text, server, now);
    text.pop();
    text
}

pub fn allow_not_confirmed_hint(server: &AllowedServer, now: &AllowedNow) -> String {
    let retry = if matches!(now.written, Some(Written::Project { .. })) {
        format!(
            "To add it to one yard's list, run `sandyard allow --yard NAME {server}` in the project."
        )
    } else if now.yard.is_some() {
        "To ask the yard again, repeat the same `sandyard allow` command.".to_owned()
    } else {
        format!("To ask running yards again, repeat `sandyard allow --global {server}`.")
    };
    format!("{retry} If a yard stays unresponsive, stop it with `sandyard stop`.")
}

pub const STOPPED: &str = "The run has ended.\n";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{BlockedHint, Rules, YardLimits};

    fn start_text(memory_bytes: u64) -> String {
        text_of(Rules {
            limits: YardLimits {
                memory_bytes,
                ..YardLimits::default()
            },
            ..Rules::default()
        })
    }

    fn text_of(rules: Rules) -> String {
        let project = ProjectIdentity {
            project_id: "p".into(),
            grant_id: String::new(),
            project_name: "shop".into(),
            git_common_dir: "/shop/.git".into(),
            worktree_root: "/shop".into(),
            worktree_id: "w".into(),
            invoked_in_subdir: None,
        };
        start(&Start {
            run: &RunId::new("run").unwrap(),
            yard: &YardId::new("yard-1").unwrap(),
            is_first: false,
            project: &project,
            copy: None,
            admitted: vec![],
            preset: None,
            other_program: None,
            has_sign_in: false,
            preset_key: None,
            key_routes: &[],
            push_route: false,
            allowed_servers: &[],
            rules: &rules,
            variables: &[],
            mode: RunMode::Interactive,
            live: false,
            excluded_notice: None,
        })
    }

    #[test]
    fn a_new_yard_says_why_the_other_one_was_not_taken() {
        let [one, two, mine] =
            ["claude-1", "claude-2", "claude-3"].map(|n| YardId::new(n).unwrap());
        let new = "so this is a new yard with a home and sign-ins of its own.\n";
        assert_eq!(another_yard(&mine, &[], &[]), "");
        assert_eq!(
            another_yard(&mine, &[one.clone(), two.clone()], &[]),
            format!("claude-1, claude-2 are in use, {new}")
        );
        let end = "If you did not want another one, `sandyard stop --yard claude-3` ends it.\n";
        assert_eq!(
            another_yard(&mine, &[], std::slice::from_ref(&one)),
            format!("claude-1 is just being made, {new}{end}")
        );
        assert_eq!(
            another_yard(&mine, &[one], &[two]),
            format!("claude-1 is in use and claude-2 is just being made, {new}{end}")
        );
    }

    #[test]
    fn the_start_text_never_prints_less_memory_than_was_set() {
        let text = start_text(3 * 1024 * 1024 * 1024);
        assert!(text.contains("Limits: 3 GiB of memory,"), "{text}");
        let plus = 256 * 1024 * 1024 + 1024;
        let text = start_text(plus);
        assert!(text.contains("Limits: 262145 KiB of memory,"), "{text}");
        assert!(!text.contains("256 MiB of memory"), "{text}");
    }

    /// The first number is no promise since ten yards share one limit, so the second one is said.
    #[test]
    fn the_start_text_says_which_part_of_the_memory_is_guaranteed() {
        let said = |part: Option<u64>| {
            let mut rules = Rules::default();
            rules.limits.guaranteed_memory_bytes = part;
            text_of(rules)
        };
        let text = said(Some(768 << 20));
        assert!(
            text.contains(
                "\n768 MiB of this memory are guaranteed. The rest is there while other yards \
                 leave it.\n"
            ),
            "{text}"
        );
        // All of it is guaranteed.
        for all in [None, Some(YardLimits::default().memory_bytes)] {
            assert!(!said(all).contains("guaranteed"), "{all:?}");
        }
    }

    #[test]
    fn only_an_owner_who_set_the_shared_cpus_hears_that_they_are_not_used() {
        let mut shared = SharedLimits::from_host_capacity(8 << 30, 4, None, None).unwrap();
        let mut rules = Rules::default();
        let said = |rules: &Rules, shared: &SharedLimits| shared_cpus_not_used(rules, shared);
        assert_eq!(said(&rules, &shared), None);
        rules.shared_cpu_quota_percent = Some(200);
        assert_eq!(said(&rules, &shared), None);
        shared.cpu_quota_percent = None;
        let text = said(&rules, &shared).unwrap();
        assert!(
            text.contains("`cpus` under `[shared]` is not used"),
            "{text}"
        );
        assert!(text.contains("before Linux 6.18") && !text.contains('\n'));
        rules.shared_cpu_quota_percent = None;
        assert_eq!(said(&rules, &shared), None);
    }

    #[test]
    fn only_a_very_small_number_of_cpus_on_an_older_linux_gives_a_line() {
        // The last one is the number of an owner who has set none, on a very large computer.
        for (percent, harmless) in [(1, None), (4, Some(4)), (150, Some(4)), (150, Some(400))] {
            assert_eq!(
                small_cpus(percent, harmless),
                None,
                "{percent} {harmless:?}"
            );
        }
        let text = small_cpus(3, Some(4)).unwrap();
        assert!(text.contains("`cpus` of 0.03 is so small"), "{text}");
        assert!(text.contains("for a second or longer"), "{text}");
        assert!(text.contains("older than 6.18"), "{text}");
        assert!(
            text.contains("From 0.04 on") && !text.contains('\n'),
            "{text}"
        );
        let text = small_cpus(149, Some(200)).unwrap();
        assert!(
            text.contains(" of 1.49 ") && text.contains("From 2 on"),
            "{text}"
        );
    }

    #[test]
    fn the_start_text_says_the_cpu_the_yard_really_gets() {
        let project = ProjectIdentity {
            project_id: "p".into(),
            grant_id: String::new(),
            project_name: "shop".into(),
            git_common_dir: "/shop/.git".into(),
            worktree_root: "/shop".into(),
            worktree_id: "w".into(),
            invoked_in_subdir: None,
        };
        let rules = Rules {
            shared_cpu_quota_percent: Some(50),
            ..Rules::default()
        };
        assert_eq!(rules.limits.cpu_quota_percent, 150);
        let start = Start {
            run: &RunId::new("run").unwrap(),
            yard: &YardId::new("yard-1").unwrap(),
            is_first: false,
            project: &project,
            copy: None,
            admitted: vec![],
            preset: None,
            other_program: None,
            has_sign_in: false,
            preset_key: None,
            key_routes: &[],
            push_route: false,
            allowed_servers: &[],
            rules: &rules,
            variables: &[],
            mode: RunMode::Interactive,
            live: false,
            excluded_notice: None,
        };
        // The limit of all yards is the smaller one, where there is one.
        for (release, percent) in [("7.0.0-48-generic", 50), ("6.8.0-163-generic", 150)] {
            let text = start_on(release, &start);
            let line = format!(" processes, {percent}% of a processor, ");
            assert!(text.contains(&line), "{text}");
        }
    }

    fn ended(reason: EndReason, exit_code: Option<i32>) -> RunEnd {
        RunEnd {
            reason,
            memory_cause: None,
            exit_code,
            signal: None,
            nono_audit: NonoAuditStatus::Intact,
            log_path: Some("log".into()),
            blocked_hints: Vec::new(),
        }
    }

    fn said(mode: RunMode, run_end: &RunEnd) -> String {
        let default_yard = YardLimits {
            memory_bytes: 3 << 30,
            guaranteed_memory_bytes: Some(768 << 20),
            ..YardLimits::default()
        };
        end(
            &RunId::new("run").unwrap(),
            mode,
            run_end,
            Some(&default_yard),
            Some(8 << 30),
            false,
        )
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
                "The yard was ended because memory ran out.\nWhich limit was reached cannot be \
                 known. If this yard alone needs more, give it a higher limit, for example with \
                 --memory 6G. If other yards or programs have the memory, end some of them, or \
                 start this yard with --guarantee-memory. Its copy, commits and files stay.",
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
            (MemoryLimitExceeded, None, true),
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
        for (reason, expected, advice) in [
            (
                EndReason::MemoryLimitExceeded,
                "Memory ran out before the yard confirmed the start. The command may have run.",
                "--memory",
            ),
            (
                EndReason::TimeLimitExceeded,
                "The time of the run was over before the yard confirmed the start. The command may have run.",
                "--time-limit",
            ),
            (EndReason::SupervisorError, "lost", ""),
        ] {
            for new_yard_deleted in [false, true] {
                let mut refusal = Refusal::new(RefusalKind::InternalError, "lost");
                ended_before_the_start(&mut refusal, reason, None, None, None, new_yard_deleted);
                let want = if expected != "lost" && new_yard_deleted {
                    format!("{expected} A new yard is not kept in this case.")
                } else {
                    expected.to_owned()
                };
                assert_eq!(refusal.message, want, "{reason:?} {new_yard_deleted}");
                assert!(refusal.hint.unwrap_or_default().contains(advice));
            }
        }
    }

    #[test]
    fn a_start_that_was_lost_says_that_a_new_yard_is_gone() {
        for (message, new_yard_deleted, want) in [
            (
                "The yard ended before it confirmed the start. The command may have run.",
                true,
                "The yard ended before it confirmed the start. The command may have run. A new yard is not kept in this case.",
            ),
            (
                "The yard ended before it confirmed the start. The command may have run.",
                false,
                "The yard ended before it confirmed the start. The command may have run.",
            ),
            ("lost", true, "lost"),
        ] {
            let mut refusal = Refusal::new(RefusalKind::InternalError, message);
            lost_before_the_start(&mut refusal, new_yard_deleted);
            assert_eq!(refusal.message, want, "{new_yard_deleted}");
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
            grant_id: String::new(),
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
                preset_key: None,
                key_routes: &[],
                push_route: false,
                allowed_servers: &[],
                rules: &Rules::default(),
                variables: &[],
                mode: RunMode::Interactive,
                live,
                excluded_notice: None,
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

    /// The start says in one line what the owner's exclusions took off its list, right after the
    /// sentence that says how to add a server. With nothing taken off, it says nothing.
    #[test]
    fn the_start_says_what_the_exclusions_took_off() {
        let project = ProjectIdentity {
            project_id: "id".into(),
            grant_id: String::new(),
            project_name: "shop".into(),
            git_common_dir: "/p/.git".into(),
            worktree_root: "/p".into(),
            worktree_id: "id".into(),
            invoked_in_subdir: None,
        };
        let message = |excluded_notice| {
            start(&Start {
                run: &RunId::new("run").unwrap(),
                yard: &YardId::new("yard-1").unwrap(),
                is_first: true,
                project: &project,
                copy: None,
                admitted: vec![],
                preset: None,
                other_program: None,
                has_sign_in: false,
                preset_key: None,
                key_routes: &[],
                push_route: false,
                allowed_servers: &[],
                rules: &Rules::default(),
                variables: &[],
                mode: RunMode::Interactive,
                live: false,
                excluded_notice,
            })
        };
        let notice =
            "Excluded by owner denial: api.example:443 (project), cdn.example:443 (global, yard).";
        let text = message(Some(notice));
        assert!(
            text.contains(&format!(" To add one: sandyard allow NAME\n{notice}\n")),
            "{text}"
        );
        assert_eq!(text.matches(notice).count(), 1, "{text}");
        let text = message(None);
        assert!(!text.contains("Excluded by owner denial"), "{text}");
    }

    /// An exclusion closes the direct way to a server. A key route to it stays open, and the line
    /// of the start says that too, so that nobody takes the server for closed.
    #[test]
    fn the_start_names_a_key_that_still_reaches_an_excluded_server() {
        use crate::rules::{DenialScope, ExcludedServer, start_notice};
        let server = |host: &str| AllowedServer {
            host: host.into(),
            port: 443,
        };
        let excluded = [ExcludedServer {
            server: server("api.example"),
            scopes: vec![DenialScope::Project],
        }];
        let key = |name: &str, host| (name.to_owned(), server(host));
        assert_eq!(
            start_notice(&excluded, &[key("other", "cdn.example")]).unwrap(),
            "Excluded by owner denial: api.example:443 (project)."
        );
        assert_eq!(
            start_notice(
                &excluded,
                &[key("other", "cdn.example"), key("shop", "api.example")]
            )
            .unwrap(),
            "Excluded by owner denial: api.example:443 (project). This yard still reaches \
             api.example:443 through the key route of key shop, until you run `sandyard key rm \
             shop`."
        );
        assert_eq!(start_notice(&[], &[key("shop", "api.example")]), None);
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
            ..AllowedNow::default()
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
                    "Yard yard-1 runs without --live, so this takes effect there from the next \
                    start"
                )
                && !ordinary.contains("stays refused"),
            "{ordinary}"
        );
        let global = allowed_now(&server, &now(&None, 2, 1, 1));
        for part in [
            "It is open now in 2 running yards with --live",
            "This changes nothing in 1 running yard without --live while it runs: ",
            "1 running yard with --live has a list of its own, so shop.example:443 stays closed",
        ] {
            assert!(global.contains(part), "{part}: {global}");
        }
        for (running, keeps) in [
            (
                1,
                "This changes nothing in 1 running yard without --live while it runs: ",
            ),
            (
                2,
                "This changes nothing in 2 running yards without --live while they run: ",
            ),
        ] {
            let own_list = allowed_now(
                &server,
                &AllowedNow {
                    written: Some(Written::GlobalList),
                    stays_closed: vec![(yard.clone().unwrap(), "COMMAND".to_owned())],
                    ..now(&None, 0, running, 0)
                },
            );
            assert!(
                own_list
                    .starts_with("shop.example:443 is on the global list from the next start.\n")
                    && own_list.contains("It stays closed in yard yard-1: ")
                    && own_list.contains(keeps),
                "{own_list}"
            );
        }
        let only_route = |yard, open, only_route| AllowedNow {
            only_route,
            ..now(yard, open, 0, 0)
        };
        assert_eq!(
            allowed_now(&server, &only_route(&yard, 0, 1)),
            "shop.example:443 is on the list of yard yard-1.\nIn 1 running yard \
             shop.example:443 stays closed for direct connections while it runs, because of a \
             key route or pushing.\n"
        );
        let several = allowed_now(&server, &only_route(&None, 1, 2));
        assert!(
            several.contains("It is open now in 1 running yard with --live")
                && several.contains(
                    "\nIn 2 running yards shop.example:443 stays closed for direct connections \
                     while they run,"
                ),
            "{several}"
        );
        // `--global`, and an exclusion that is taken back in a project with several yards.
        let closed = "In 1 running yard shop.example:443 stays closed for direct connections";
        let taken_back = Written::Project {
            now: vec![],
            later: vec![],
        };
        for (written, first) in [
            (
                Written::GlobalList,
                "shop.example:443 is on the global list from the next start.",
            ),
            (
                taken_back,
                "The exclusion of shop.example:443 is taken back.",
            ),
        ] {
            let now = AllowedNow {
                written: Some(written),
                ..only_route(&None, 0, 1)
            };
            let text = allowed_now(&server, &now);
            assert!(text.starts_with(&format!("{first}\n{closed}")), "{text}");
        }
        let unsure = allow_not_confirmed(&server, &now(&None, 1, 0, 0), "yard yard-2 (gone)");
        assert_eq!(
            unsure,
            "Allowed: shop.example:443. It is open now in 1 running yard with --live, and stays \
             on the list for later starts.\nWhether it is open now could not be confirmed in: yard yard-2 (gone)."
        );

        let conda = AllowedServer {
            host: crate::conda::CONDA_SERVER.into(),
            port: 443,
        };
        let conda_out = allowed_now(&conda, &now(&yard, 0, 0, 0));
        assert!(
            conda_out.contains("holds every channel stored there, not only conda-forge"),
            "{conda_out}"
        );
        assert!(conda_out.contains("cannot tell them apart"), "{conda_out}");
        assert_eq!(conda_out.lines().count(), 2, "{conda_out}");
    }

    #[test]
    fn codex_explains_device_sign_in_only_before_the_first_sign_in() {
        let preset = crate::presets::codex::preset().unwrap();
        let openai_key = PresetKeyRoute {
            key_name: "openai".into(),
            route_name: "openai.key.sandyard.internal".into(),
            url: "http://openai.key.sandyard.internal".into(),
            env_var: "SANDYARD_KEY_OPENAI".into(),
            host: "api.openai.com".into(),
            port: 443,
            header: "Authorization".into(),
        };
        let message = |has_sign_in, preset_key: Option<&PresetKeyRoute>| {
            let allowed = preset.default_servers.clone();
            start(&Start {
                run: &RunId::new("run").unwrap(),
                yard: &YardId::new("codex-1").unwrap(),
                is_first: false,
                project: &ProjectIdentity {
                    project_id: "id".into(),
                    grant_id: String::new(),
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
                preset_key,
                key_routes: &[],
                push_route: false,
                allowed_servers: &allowed,
                rules: &Rules::default(),
                variables: &[],
                mode: RunMode::Interactive,
                live: false,
                excluded_notice: None,
            })
        };
        let text = message(false, None);
        let (_, advice) = text.split_once("This yard has no sign-in yet.").unwrap();
        for words in [
            "Only “Sign in with Device Code”",
            "security settings of ChatGPT",
            "An API key typed in inside the yard does not work, because the preset leaves its server off the list.",
            "A key stored outside with `sandyard key add` bound to api.openai.com does.",
        ] {
            assert!(advice.contains(words), "{text}");
        }
        assert!(!message(true, None).contains("Sign in with Device Code"));
        let with_key = message(false, Some(&openai_key));
        assert!(!with_key.contains("This yard has no sign-in yet."));
        assert!(!with_key.contains("An API key typed in inside the yard"));
        assert!(
            with_key.contains(
                "Key \"openai\" serves Codex for api.openai.com through a key route; \
                 direct connections to api.openai.com stay closed.\n"
            ),
            "{with_key}"
        );
        let servers_line = with_key
            .lines()
            .find(|line| line.starts_with("Servers on the list: "))
            .unwrap();
        assert!(!servers_line.contains("api.openai.com"), "{servers_line}");
        assert!(servers_line.contains("chatgpt.com"), "{servers_line}");

        let claude = crate::presets::claude::preset().unwrap();
        let anthropic_key = PresetKeyRoute {
            key_name: "anthropic".into(),
            route_name: "anthropic.key.sandyard.internal".into(),
            url: "http://anthropic.key.sandyard.internal".into(),
            env_var: "SANDYARD_KEY_ANTHROPIC".into(),
            host: "api.anthropic.com".into(),
            port: 443,
            header: "x-api-key".into(),
        };
        let claude_allowed: Vec<_> = claude
            .default_servers
            .iter()
            .filter(|s| s.host != "api.anthropic.com")
            .cloned()
            .collect();
        let claude_text = start(&Start {
            run: &RunId::new("run").unwrap(),
            yard: &YardId::new("claude-1").unwrap(),
            is_first: false,
            project: &ProjectIdentity {
                project_id: "id".into(),
                grant_id: String::new(),
                project_name: "shop".into(),
                git_common_dir: "/p/.git".into(),
                worktree_root: "/p".into(),
                worktree_id: "id".into(),
                invoked_in_subdir: None,
            },
            copy: None,
            admitted: vec![],
            preset: Some((&claude, "claude")),
            other_program: None,
            has_sign_in: false,
            preset_key: Some(&anthropic_key),
            key_routes: &[(
                "anthropic".into(),
                AllowedServer {
                    host: "api.anthropic.com".into(),
                    port: 443,
                },
            )],
            push_route: false,
            allowed_servers: &claude_allowed,
            rules: &Rules::default(),
            variables: &[],
            mode: RunMode::Interactive,
            live: false,
            excluded_notice: None,
        });
        let claude_servers = claude_text
            .lines()
            .find(|line| line.starts_with("Servers on the list: "))
            .unwrap();
        assert!(
            !claude_servers.contains("api.anthropic.com"),
            "{claude_servers}"
        );
        assert!(
            claude_servers.contains("platform.claude.com"),
            "{claude_servers}"
        );
        assert!(
            claude_text.contains(
                "Key \"anthropic\" serves Claude Code for api.anthropic.com through a key route; \
                 direct connections to api.anthropic.com stay closed.\n"
            ),
            "{claude_text}"
        );
    }

    #[test]
    fn the_start_warns_about_github_and_shows_a_strange_project_as_text() {
        let project = ProjectIdentity {
            project_id: "id".into(),
            grant_id: String::new(),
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
                preset_key: None,
                key_routes: &[],
                push_route: false,
                allowed_servers: &rules.allowed_servers,
                rules: &rules,
                variables: &["HOME".to_owned()],
                mode: RunMode::Interactive,
                live: false,
                excluded_notice: None,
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

    #[test]
    fn a_skipped_key_names_the_keys_that_serve_its_server() {
        let server = crate::types::AllowedServer {
            host: "api.example.com".to_owned(),
            port: 443,
        };
        let others = |keys: &[&str]| {
            let keys = keys.iter().map(|key| (*key).to_owned()).collect();
            key_skipped("x", &SkippedKey::Others(server.clone(), keys))
        };
        let start = "This run does not use the key `x`. api.example.com:443 is served by the key";
        assert_eq!(others(&["a"]), format!("{start} `a`."));
        assert_eq!(others(&["a", "b"]), format!("{start} `a` and the key `b`."));
    }

    #[test]
    fn push_without_grant_names_the_step_for_a_missing_grant_or_record() {
        assert_eq!(
            push_without_grant(9, true),
            "Pushing is switched on for this project, but it has no permission to use GitHub \
             App 9, so this yard cannot push. To allow it: sandyard push grant --app-id 9"
        );
        assert_eq!(
            push_without_grant(9, false),
            "Pushing is switched on for this project, but GitHub App 9 is not stored any more, \
             so this yard cannot push. To store it again: sandyard push on --app-id 9 \
             --key-file FILE"
        );
    }

    #[test]
    fn start_message_names_non_preset_key_routes_and_keeps_github_warning() {
        let project = ProjectIdentity {
            project_id: "id".into(),
            grant_id: String::new(),
            project_name: "shop".into(),
            git_common_dir: "/p/.git".into(),
            worktree_root: "/p".into(),
            worktree_id: "id".into(),
            invoked_in_subdir: None,
        };
        let routes = [
            (
                "stripe".to_owned(),
                AllowedServer {
                    host: "api.stripe.com".into(),
                    port: 443,
                },
            ),
            (
                "gh".to_owned(),
                AllowedServer {
                    host: "api.github.com".into(),
                    port: 443,
                },
            ),
        ];
        let text = start(&Start {
            run: &RunId::new("run").unwrap(),
            yard: &YardId::new("yard-1").unwrap(),
            is_first: false,
            project: &project,
            copy: None,
            admitted: vec![],
            preset: None,
            other_program: None,
            has_sign_in: true,
            preset_key: None,
            key_routes: &routes,
            push_route: false,
            allowed_servers: &[],
            rules: &Rules::default(),
            variables: &[],
            mode: RunMode::Interactive,
            live: false,
            excluded_notice: None,
        });
        assert!(
            !text.contains("No server is on the list, so the yard reaches none."),
            "{text}"
        );
        assert!(
            text.contains("No server is open for direct connections."),
            "{text}"
        );
        assert!(
            text.contains("GitHub is on the list, so the agent can send data there.\n"),
            "{text}"
        );
        assert!(
            text.contains(
                "Key \"stripe\" serves api.stripe.com through a key route; \
                 direct connections to api.stripe.com stay closed.\n"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "Key \"gh\" serves api.github.com through a key route; \
                 direct connections to api.github.com stay closed.\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn start_message_names_push_route_and_keeps_github_warning() {
        let project = ProjectIdentity {
            project_id: "id".into(),
            grant_id: String::new(),
            project_name: "shop".into(),
            git_common_dir: "/p/.git".into(),
            worktree_root: "/p".into(),
            worktree_id: "id".into(),
            invoked_in_subdir: None,
        };
        let text = start(&Start {
            run: &RunId::new("run").unwrap(),
            yard: &YardId::new("yard-1").unwrap(),
            is_first: false,
            project: &project,
            copy: None,
            admitted: vec![],
            preset: None,
            other_program: None,
            has_sign_in: true,
            preset_key: None,
            key_routes: &[],
            push_route: true,
            allowed_servers: &[],
            rules: &Rules::default(),
            variables: &[],
            mode: RunMode::Interactive,
            live: false,
            excluded_notice: None,
        });
        assert!(
            !text.contains("No server is on the list, so the yard reaches none."),
            "{text}"
        );
        assert!(
            text.contains("No server is open for direct connections."),
            "{text}"
        );
        assert!(
            text.contains("GitHub is on the list, so the agent can send data there.\n"),
            "{text}"
        );
        assert!(
            text.contains(
                "Push route serves github.com for pushing and pull requests; \
                 direct Git over SSH stays closed.\n"
            ),
            "{text}"
        );

        let non_conda_text = start(&Start {
            run: &RunId::new("run").unwrap(),
            yard: &YardId::new("yard-1").unwrap(),
            is_first: false,
            project: &project,
            copy: None,
            admitted: vec![],
            preset: None,
            other_program: None,
            has_sign_in: true,
            preset_key: None,
            key_routes: &[],
            push_route: false,
            allowed_servers: &[
                AllowedServer {
                    host: "anaconda.org".into(),
                    port: 443,
                },
                AllowedServer {
                    host: "xconda.anaconda.org".into(),
                    port: 443,
                },
            ],
            rules: &Rules::default(),
            variables: &[],
            mode: RunMode::Interactive,
            live: false,
            excluded_notice: None,
        });
        assert!(
            !non_conda_text.contains(CONDA_CHANNEL_NOTE),
            "{non_conda_text}"
        );

        let conda_text = start(&Start {
            run: &RunId::new("run").unwrap(),
            yard: &YardId::new("yard-1").unwrap(),
            is_first: false,
            project: &project,
            copy: None,
            admitted: vec![],
            preset: None,
            other_program: None,
            has_sign_in: true,
            preset_key: None,
            key_routes: &[],
            push_route: false,
            allowed_servers: &[AllowedServer {
                host: "conda.anaconda.org".into(),
                port: 8443,
            }],
            rules: &Rules::default(),
            variables: &[],
            mode: RunMode::Interactive,
            live: false,
            excluded_notice: None,
        });
        assert!(conda_text.contains(CONDA_CHANNEL_NOTE), "{conda_text}");
    }

    #[test]
    fn every_memory_cause_has_its_own_sentence_in_end_and_before_start() {
        use MemoryCause::*;
        let cases = [
            (
                Some(OwnLimit),
                "If this yard alone needs more, give it a higher limit, for example with --memory 6G.",
            ),
            (
                Some(ForOtherYards),
                "All yards together had too little memory, and this one used more than its guaranteed part. Run fewer yards at once, or start this one with --guarantee-memory.",
            ),
            (
                Some(ForComputer),
                "A slow disk that still has much to write can be a reason too. Close other programs",
            ),
            (
                Some(BeforeMemoryGuard),
                "or one that did little. Run fewer yards at once. If this yard needs much memory, give it a higher limit with --memory, or let fewer programs work at once",
            ),
            (Some(SharedLimit), "shared memory limit"),
            (Some(MemoryGuard), "systemd-oomd"),
            (Some(Computer), "This computer ran out of memory"),
            (Some(Unknown), "cannot be known"),
            (None, "cannot be known"),
        ];
        let default_yard = YardLimits {
            memory_bytes: 3 << 30,
            guaranteed_memory_bytes: Some(768 << 20),
            ..YardLimits::default()
        };
        let mut seen = std::collections::HashSet::new();
        for (cause, needle) in cases {
            let mut run_end = ended(EndReason::MemoryLimitExceeded, None);
            run_end.memory_cause = cause;
            let text = said(RunMode::Interactive, &run_end);
            assert!(
                text.contains("\nThe yard was ended because memory ran out.\n"),
                "{cause:?}: {text}"
            );
            assert!(text.contains(needle), "{cause:?}: {text}");
            assert!(
                text.contains(". Its copy, commits and files stay.\n"),
                "{cause:?}: {text}"
            );
            if cause.is_some() {
                assert!(
                    seen.insert(memory_cause_sentence_for(
                        cause,
                        Some(&default_yard),
                        Some(8 << 30)
                    )),
                    "duplicate sentence for {cause:?}"
                );
            }
            let mut refusal = Refusal::new(RefusalKind::InternalError, "lost");
            ended_before_the_start(
                &mut refusal,
                EndReason::MemoryLimitExceeded,
                cause,
                Some(&default_yard),
                Some(8 << 30),
                false,
            );
            assert!(
                refusal.hint.as_deref().unwrap_or("").contains(needle),
                "{cause:?}: {refusal:?}"
            );
            // A new yard may be gone here.
            assert!(!format!("{refusal:?}").contains("stay"), "{refusal:?}");
        }

        // Advice must never suggest a `--memory` value at or below the yard's current limit.
        let large_yard = YardLimits {
            memory_bytes: 8 << 30,
            guaranteed_memory_bytes: Some(768 << 20),
            ..YardLimits::default()
        };
        let own_large =
            memory_cause_sentence_for(Some(OwnLimit), Some(&large_yard), Some(12 << 30));
        assert!(own_large.contains("with --memory."), "{own_large}");
        assert!(!own_large.contains("--memory 6G"), "{own_large}");
        let unknown_large =
            memory_cause_sentence_for(Some(Unknown), Some(&large_yard), Some(12 << 30));
        assert!(!unknown_large.contains("--memory 6G"), "{unknown_large}");
        // Positive control: a 3 GiB yard still gets the concrete `--memory 6G` example.
        assert!(
            memory_cause_sentence_for(Some(OwnLimit), Some(&default_yard), Some(6 << 30))
                .contains("--memory 6G")
        );
        for cause in [OwnLimit, Unknown] {
            for shared in [None, Some(4 << 30), Some((6 << 30) - 1)] {
                let text = memory_cause_sentence_for(Some(cause), Some(&default_yard), shared);
                assert!(text.contains("with --memory."), "{text}");
                assert!(!text.contains("--memory 6G"), "{text}");
            }
            let six = YardLimits {
                memory_bytes: 6 << 30,
                ..default_yard.clone()
            };
            let text = memory_cause_sentence_for(Some(cause), Some(&six), Some(8 << 30));
            assert!(!text.contains("--memory 6G"), "{text}");
            let full = memory_cause_sentence_for(Some(cause), Some(&six), Some(6 << 30));
            assert!(full.contains("fewer build jobs"), "{full}");
        }

        // Advice must never suggest `--guarantee-memory` when the yard already had it.
        let guaranteed_yard = YardLimits {
            memory_bytes: 3 << 30,
            guaranteed_memory_bytes: Some(3 << 30),
            ..YardLimits::default()
        };
        let shared_guaranteed =
            memory_cause_sentence_for(Some(SharedLimit), Some(&guaranteed_yard), Some(8 << 30));
        assert!(
            !shared_guaranteed.contains("--guarantee-memory"),
            "{shared_guaranteed}"
        );
        let unknown_guaranteed =
            memory_cause_sentence_for(Some(Unknown), Some(&guaranteed_yard), Some(8 << 30));
        assert!(
            !unknown_guaranteed.contains("--guarantee-memory"),
            "{unknown_guaranteed}"
        );
        // Positive control: a yard with a partial guarantee still gets `--guarantee-memory`.
        assert!(
            memory_cause_sentence_for(Some(SharedLimit), Some(&default_yard), Some(8 << 30))
                .contains("--guarantee-memory")
        );
    }
}
