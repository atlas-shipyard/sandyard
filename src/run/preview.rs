//! The text view of a launch plan. No command, variable value or retry hint belongs here.

use super::{LaunchPlan, plan_launch, texts};
use crate::escape::escape_untrusted;
use crate::types::{
    Refusal, RefusalKind, RunRequest, SandyardPaths, SandyardResult, SharedLimits, YardLimits,
    duration, shown_bytes,
};
use crate::yards::{HOME_AS_PROJECT, NEEDS_NEWER, NO_PROJECT_ABOVE, OWN_FOLDER_IN_A_YARD};
use std::io::{self, Write};

/// Replace the whole diagnostic, including any hint. In particular an approval refusal can
/// contain a diff of the settings file, and a parser can quote any part of the command line.
pub(crate) fn refusal(error: Refusal) -> Refusal {
    let message = match error.kind {
        RefusalKind::InvalidCommand => "Check the options and command with `sandyard run --help`.",
        RefusalKind::InvalidRules => "Check the settings, server rules and limits for this run.",
        RefusalKind::SharedLimitExceeded => "The memory to guarantee exceeds the shared limit.",
        RefusalKind::ApprovalRequired => "Review the project settings with `sandyard approve`.",
        RefusalKind::KeyUnassigned => "A matching key needs a project. Check `sandyard key ls`.",
        RefusalKind::YardBusy => "Wait for the yard or its settings to become free.",
        RefusalKind::UpgradeBlocked
            if error.message == "An upgrade of the stores was interrupted." =>
        {
            "An upgrade was interrupted. A preview cannot resume it."
        }
        RefusalKind::UpgradeBlocked => "A preview needs current stores and cannot upgrade them.",
        RefusalKind::UnsupportedProject => return error,
        RefusalKind::NotAGitRepository => "Choose a Git worktree with `--project`.",
        RefusalKind::UnsafeFolder if error.message == NO_PROJECT_ABOVE => NO_PROJECT_ABOVE,
        RefusalKind::UnsafeFolder if error.message == HOME_AS_PROJECT => {
            "A yard cannot have your home for its project, nor a folder that holds your home or a \
             folder of Sandyard. Run `git init` in the folder of your project, or start in the right \
             one."
        }
        RefusalKind::UnsafeFolder if error.message == OWN_FOLDER_IN_A_YARD => {
            "Neither your home nor the settings, data, logs and sockets of Sandyard may lie where a \
             yard can write. `sandyard check` says what leads there."
        }
        RefusalKind::UnsafeFolder if error.code == NEEDS_NEWER => {
            "The yard needs a newer version of Sandyard. Any other command says which one."
        }
        RefusalKind::UnsafeFolder => {
            "Check the folders and their permissions. The project cannot be the copy of a yard."
        }
        RefusalKind::OutputFailed => "Could not write the whole preview.",
        _ => "Sandyard could not preview this run.",
    };
    Refusal::with_code(error.kind, error.code, message)
}

pub(crate) fn show(
    paths: &SandyardPaths,
    request: RunRequest,
    out: &mut impl Write,
) -> SandyardResult<i32> {
    let plan = plan_launch(paths, request)?;
    preview_written(write_plan(out, &plan).and_then(|()| out.flush()))
}

fn preview_written(written: io::Result<()>) -> SandyardResult<i32> {
    match written {
        Ok(()) => Ok(0),
        // The reader has seen enough, for example `head`.
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(0),
        Err(_) => Err(Refusal::new(RefusalKind::OutputFailed, "")),
    }
}

fn write_plan(out: &mut impl Write, plan: &LaunchPlan) -> io::Result<()> {
    let yard = if plan.new_yard { "new" } else { "existing" };
    writeln!(
        out,
        "Preview of {yard} yard {}. Nothing reserved.",
        plan.yard_id
    )?;
    if plan.recovery_pending {
        writeln!(out, "Recovery at start may change the choice of yard.")?;
    }
    writeln!(
        out,
        "Approved settings: {}",
        plan.settings_digest.as_deref().unwrap_or("none")
    )?;
    writeln!(
        out,
        "Agent: {}",
        plan.preset.map_or("raw command", |p| p.as_str())
    )?;
    let on = |yes| if yes { "on" } else { "off" };
    writeln!(out, "Live: {}", on(plan.live))?;
    write!(
        out,
        "{}",
        if plan.live {
            texts::LIVE_YARD
        } else {
            texts::ORDINARY_YARD
        }
    )?;

    let list = |items: Vec<String>| {
        if items.is_empty() {
            "none".to_owned()
        } else {
            items.join(", ")
        }
    };
    writeln!(
        out,
        "Direct servers: {}",
        list(
            plan.allowed_servers
                .iter()
                .map(ToString::to_string)
                .collect()
        )
    )?;
    writeln!(
        out,
        "{}",
        plan.excluded_notice
            .as_deref()
            .unwrap_or("Exclusions: none")
    )?;
    if plan.key_routes.is_empty() {
        writeln!(out, "Key routes: none")?;
    }
    for (key, server) in &plan.key_routes {
        writeln!(out, "Key route: {key} -> {server}")?;
    }
    for (key, reason) in &plan.skipped_keys {
        writeln!(out, "{}", texts::key_skipped(key, reason))?;
    }
    writeln!(out, "Push: {}", on(plan.push))?;
    writeln!(out, "Pull requests: {}", on(plan.pulls))?;
    if let Some(grant) = plan.push_without_grant {
        let missing = if grant.has_record {
            "has no grant for this project"
        } else {
            "is missing"
        };
        writeln!(out, "GitHub App {} {missing}.", grant.app_id)?;
    }

    let limits = &plan.limits;
    let cpu = plan
        .shared_limits
        .as_ref()
        .map_or(limits.cpu_quota_percent, |shared| {
            shared.cpu_for(limits.cpu_quota_percent)
        });
    writeln!(out, "{}", yard_limits_line(limits, cpu))?;
    for notice in plan.memory_notice.iter().chain(&plan.cpu_notices) {
        writeln!(out, "{notice}")?;
    }
    if let Some(part) = limits.guaranteed_part_mib() {
        writeln!(out, "Guaranteed memory: {part} MiB")?;
    }
    if let Some(shared) = &plan.shared_limits {
        writeln!(out, "{}", shared_limits_line(shared))?;
    }
    writeln!(
        out,
        "Disk reserve: {}",
        shown_bytes(plan.disk_reserve_bytes)
    )?;
    let variables = plan.given_variables.iter().chain(&plan.route_variables);
    writeln!(
        out,
        "Supplied and route variables: {}",
        list(variables.cloned().collect())
    )?;
    writeln!(out, "Variables inside: {}", list(plan.variables.clone()))?;
    // The folders of `tool_dirs` are shown too, each under its own path.
    if plan.read_only.is_empty() && plan.tool_dirs.is_empty() {
        writeln!(out, "Read-only folders: none")?;
    }
    let path = |p: &std::path::Path| escape_untrusted(p.as_os_str().as_encoded_bytes(), usize::MAX);
    for folder in &plan.tool_dirs {
        writeln!(out, "Tool folder, read-only: \"{}\"", path(folder.path()))?;
    }
    for (source, destination) in &plan.read_only {
        writeln!(
            out,
            "Read-only: \"{}\" -> \"{}\"",
            path(source),
            path(destination)
        )?;
    }
    // The one folder of the owner that a yard shows although nobody has named it.
    let search = std::env::var_os("PATH");
    let release = plan.preset.and_then(|preset| {
        crate::presets::codex_release(preset, &plan.tool_dirs, &plan.owner, search.as_deref())
    });
    if let Some(release) = release {
        let path = escape_untrusted(release.as_os_str().as_encoded_bytes(), usize::MAX);
        writeln!(
            out,
            "Codex from its own installer, shown read-only: \"{path}\""
        )?;
    }
    if plan.ports.is_empty() {
        writeln!(out, "Published ports: none")?;
    }
    for port in &plan.ports {
        let host = port
            .host_port
            .map_or_else(|| "automatic".to_owned(), |n| n.to_string());
        writeln!(
            out,
            "Host port {host} -> yard port {} (binding pending)",
            port.yard_port
        )?;
    }
    writeln!(
        out,
        "Pending at start: port binding, sign-in, executable, protections, capacity and live service checks."
    )
}

fn shared_limits_line(shared: &SharedLimits) -> String {
    let cpu = shared
        .cpu_quota_percent
        .map_or("no CPU limit".to_owned(), |percent| {
            format!("{percent}% CPU")
        });
    let memory = shown_bytes(shared.max_memory_bytes);
    format!("Shared limits: {memory} of memory, {cpu}")
}

fn yard_limits_line(limits: &YardLimits, cpu: u32) -> String {
    format!(
        "Yard limits: {} of memory, {} processes, {}% CPU, {}, {} of temporary space",
        shown_bytes(limits.memory_bytes),
        limits.max_processes,
        cpu,
        duration(limits.runtime_limit_secs),
        shown_bytes(limits.tmpfs_size_bytes)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_preview_of_one_second_uses_the_start_form() {
        let limits = YardLimits {
            runtime_limit_secs: 1,
            ..YardLimits::default()
        };
        let line = yard_limits_line(&limits, 150);
        assert!(line.contains("1 s"), "{line}");
        assert!(!line.contains("1 seconds"), "{line}");
        assert!(!line.contains("1 second"), "{line}");
    }

    #[test]
    fn the_shared_line_says_when_there_is_no_cpu_limit() {
        let mut shared = SharedLimits::from_host_capacity(8 << 30, 4, None, None).unwrap();
        let line = shared_limits_line(&shared);
        assert_eq!(line, "Shared limits: 4 GiB of memory, 200% CPU");
        assert_eq!((shared.cpu_for(150), shared.cpu_for(300)), (150, 200));
        shared.cpu_quota_percent = None;
        let line = shared_limits_line(&shared);
        assert_eq!(line, "Shared limits: 4 GiB of memory, no CPU limit");
        assert_eq!(shared.cpu_for(300), 300);
    }

    #[test]
    fn a_preview_whose_reader_has_gone_is_success() {
        let gone = io::Error::from(io::ErrorKind::BrokenPipe);
        assert_eq!(preview_written(Err(gone)).unwrap(), 0);
        let full = io::Error::other("disk full");
        let failed = preview_written(Err(full)).unwrap_err();
        assert_eq!(failed.kind, RefusalKind::OutputFailed);
    }
}
