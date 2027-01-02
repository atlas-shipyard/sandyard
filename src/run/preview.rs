//! The text view of a launch plan. No command, variable value or retry hint belongs here.

use super::{LaunchPlan, ONE_PASSWORD_HINT, plan_launch, texts};
use crate::escape::escape_untrusted;
use crate::model::{
    MODEL_KEY_UNUSABLE_HINT, MODEL_RECORD_DAMAGED_HINT_PREFIX, MODEL_SERVER_MISSING_HINT,
    MODEL_STORE_STRAY_HINT,
};
use crate::presets::{MODEL_NOT_PASSED_HINT, MODEL_PRESET_UNSUPPORTED_HINT};
use crate::project_settings::{PROJECT_CPU_MINIMUM, SETTINGS_LINK};
use crate::publish::RESERVED_MODEL_PORT_HINT;
use crate::routes::{MODEL_AMBIGUOUS_HINT, MODEL_MEMORY_HINT_PREFIX, MODEL_UNKNOWN_HINT_PREFIX};
use crate::rules::{GLOBAL_CPU_MINIMUM, YARD_CPU_MINIMUM};
use crate::tools::TOOLS_IN_THE_PROJECT;
use crate::types::{
    Refusal, RefusalKind, RunRequest, SandyardPaths, SandyardResult, SharedLimits, YardLimits,
    duration, shown_bytes,
};
use crate::yards::{
    HOME_AS_PROJECT, NEEDS_NEWER, NO_PROJECT_ABOVE, NOT_ALL_DELETED, OWN_FOLDER_IN_A_YARD,
};
use std::io::{self, Write};

/// Replace the whole diagnostic, including any hint. In particular an approval refusal can
/// contain a diff of the settings file, and a parser can quote any part of the command line.
pub(crate) fn refusal(error: Refusal) -> Refusal {
    let message = match error.kind {
        RefusalKind::MissingProtection
            if error.hint.as_deref() == Some(MODEL_KEY_UNUSABLE_HINT) =>
        {
            return Refusal::with_code(error.kind, error.code, error.message);
        }
        RefusalKind::InvalidCommand if error.hint.as_deref() == Some(ONE_PASSWORD_HINT) => {
            ONE_PASSWORD_HINT
        }
        RefusalKind::InvalidCommand
            if matches!(
                error.hint.as_deref(),
                Some(RESERVED_MODEL_PORT_HINT | MODEL_AMBIGUOUS_HINT)
            ) =>
        {
            return Refusal::with_code(error.kind, error.code, error.message);
        }
        RefusalKind::InvalidRules if error.hint.as_deref() == Some(ONE_PASSWORD_HINT) => {
            return Refusal::with_code(
                error.kind,
                error.code,
                format!("Check .sandyard.toml. {ONE_PASSWORD_HINT}"),
            );
        }
        RefusalKind::InvalidRules
            if matches!(
                error.hint.as_deref(),
                Some(
                    MODEL_NOT_PASSED_HINT
                        | MODEL_PRESET_UNSUPPORTED_HINT
                        | MODEL_SERVER_MISSING_HINT
                )
            ) || error.hint.as_deref().is_some_and(|hint| {
                hint.starts_with(MODEL_UNKNOWN_HINT_PREFIX)
                    || hint.starts_with(MODEL_RECORD_DAMAGED_HINT_PREFIX)
            }) =>
        {
            return Refusal::with_code(error.kind, error.code, error.message);
        }
        RefusalKind::LimitsNotEnforced
            if error
                .hint
                .as_deref()
                .is_some_and(|hint| hint.starts_with(MODEL_MEMORY_HINT_PREFIX)) =>
        {
            return error;
        }
        RefusalKind::InvalidCommand => "Check the options and command with `sandyard run --help`.",
        RefusalKind::InvalidRules if error.message == crate::rules::largest_limits() => {
            return Refusal::with_code(error.kind, error.code, error.message);
        }
        RefusalKind::InvalidRules => match error.hint.as_deref() {
            Some(crate::cli::CPU_MINIMUM) => "Give `--cpus` a value of at least 0.1.",
            Some(PROJECT_CPU_MINIMUM) => PROJECT_CPU_MINIMUM,
            Some(hint) if hint.starts_with(GLOBAL_CPU_MINIMUM) => GLOBAL_CPU_MINIMUM,
            Some(hint) if hint.starts_with(YARD_CPU_MINIMUM) => YARD_CPU_MINIMUM,
            _ => "Check the settings, server rules and limits for this run.",
        },
        RefusalKind::SharedLimitExceeded => "The memory to guarantee exceeds the shared limit.",
        RefusalKind::ApprovalRequired => {
            let approve = crate::printed::in_project("sandyard approve");
            let message = format!("Review the project settings with `{approve}`.");
            return Refusal::with_code(error.kind, error.code, message);
        }
        RefusalKind::KeyUnassigned => "A matching key needs a project. Check `sandyard key ls`.",
        RefusalKind::YardBusy => "Wait for the yard or its settings to become free.",
        RefusalKind::UpgradeBlocked
            if error.message == "An upgrade of the stores was interrupted." =>
        {
            "An upgrade was interrupted. A preview cannot resume it."
        }
        RefusalKind::UpgradeBlocked => "A preview needs current stores and cannot upgrade them.",
        RefusalKind::UnsupportedSystem | RefusalKind::UnsupportedProject => return error,
        RefusalKind::NotAGitRepository => "Choose a Git worktree with `--project`.",
        RefusalKind::UnsafeFolder if error.message == NO_PROJECT_ABOVE => NO_PROJECT_ABOVE,
        RefusalKind::UnsafeFolder if error.message == HOME_AS_PROJECT => {
            "A yard cannot have your home for its project, nor a folder that holds your home or a \
             folder of Sandyard. Run `git init` in the folder of your project, or start in the right \
             one."
        }
        RefusalKind::UnsafeFolder if error.message == TOOLS_IN_THE_PROJECT => {
            "A folder in `tool_dirs` lies in the project. An agent could commit another program there, \
             and after `sandyard land` the next yard would start it. Take the folder out of \
             `tool_dirs`, and install the program outside the project."
        }
        RefusalKind::UnsafeFolder if error.message == OWN_FOLDER_IN_A_YARD => {
            "Neither your home nor the settings, data, logs and sockets of Sandyard may lie where a \
             yard can write. `sandyard check` says what leads there."
        }
        RefusalKind::UnsafeFolder if error.code == NOT_ALL_DELETED => {
            "An earlier yard of this name left its review behind, which a new yard would take \
             over. A start without the preview names the folder."
        }
        RefusalKind::UnsafeFolder if error.message == SETTINGS_LINK => SETTINGS_LINK,
        RefusalKind::UnsafeFolder if error.code == NEEDS_NEWER => {
            "The yard needs a newer version of Sandyard. Any other command says which one."
        }
        RefusalKind::UnsafeFolder
            if error.hint.as_deref() == Some(MODEL_STORE_STRAY_HINT)
                || error
                    .hint
                    .as_deref()
                    .is_some_and(|hint| hint.starts_with(MODEL_RECORD_DAMAGED_HINT_PREFIX)) =>
        {
            return Refusal::with_code(error.kind, error.code, error.message);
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
            texts::live_yard(plan.sockets.is_own_only())
        } else {
            texts::ORDINARY_YARD
        }
    )?;
    let (socket_summary, socket_reason, socket_help) = crate::socket_wall::describe(plan.sockets);
    writeln!(
        out,
        "Socket files: {socket_summary}. {socket_reason} {}",
        crate::socket_wall::ONLY_START_CONFIRMS
    )?;
    if let Some(help) = socket_help {
        writeln!(out, "Socket files help: {help}")?;
    }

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
        match plan.unusable_keys.iter().find(|(name, _)| name == key) {
            Some((_, line)) => writeln!(out, "{line}")?,
            None => writeln!(out, "Key route: {key} -> {server}")?,
        }
    }
    if let Some(model) = &plan.model_route {
        let trial = match model.passed_with {
            None => "trial build (not yet passed)".to_owned(),
            Some(version) => format!("passed with {} {version}", model.program),
        };
        let models = model.models.join(", ");
        writeln!(
            out,
            "Model server: {} ({}, {}, {} as you named it) — models: {models}; max request: {} bytes ({trial})",
            model.server, model.address, model.place, model.program, model.max_request_bytes
        )?;
        if !model.closed_servers.is_empty() {
            let closed: Vec<_> = model
                .closed_servers
                .iter()
                .map(ToString::to_string)
                .collect();
            writeln!(out, "Preset servers closed: {}", closed.join(", "))?;
        }
    }
    for (key, reason) in &plan.skipped_keys {
        writeln!(out, "{}", texts::key_skipped(key, reason))?;
    }
    writeln!(out, "Push: {}", on(plan.push))?;
    writeln!(out, "Pull requests: {}", on(plan.pulls))?;
    if plan.push
        && let Some(message) = crate::push::github::branch_name_warning(&plan.yard_id)
    {
        writeln!(out, "Warning: {message}")?;
    }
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
    // The one folder of the owner that a yard shows although nobody has named it.
    let search = std::env::var_os("PATH");
    let release = plan.preset.and_then(|preset| {
        crate::presets::codex_release(preset, &plan.tool_dirs, &plan.owner, search.as_deref())
    });
    // The folders of `tool_dirs` are shown too, each under its own path.
    if plan.read_only.is_empty() && plan.tool_dirs.is_empty() && release.is_none() {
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

    /// A name that the review of an earlier yard holds has its own words, and not those about
    /// the rights of folders, which the control gets.
    #[test]
    fn a_preview_says_when_a_review_holds_the_name() {
        let left = Refusal::with_code(RefusalKind::UnsafeFolder, NOT_ALL_DELETED, "/home/x");
        let said = refusal(left);
        assert_eq!(said.code, NOT_ALL_DELETED);
        assert!(said.message.contains("left its review"), "{said}");
        assert!(!said.message.contains("/home/x"), "{said}");
        let other = refusal(Refusal::new(RefusalKind::UnsafeFolder, "/home/x"));
        assert!(other.message.starts_with("Check the folders"), "{other}");
    }

    /// A settings file that is a link is named with the reason, as a start names it. The control:
    /// other folder refusals get the words about rights.
    #[test]
    fn a_preview_names_a_settings_file_that_is_a_link() {
        let link = Refusal::new(RefusalKind::UnsafeFolder, SETTINGS_LINK).with_hint("/home/x");
        let said = refusal(link);
        assert_eq!(said.kind, RefusalKind::UnsafeFolder);
        assert_eq!(said.message, SETTINGS_LINK);
        assert!(said.hint.is_none(), "{said}");
        let other = refusal(Refusal::new(RefusalKind::UnsafeFolder, "/home/x"));
        assert!(other.message.starts_with("Check the folders"), "{other}");
    }

    #[test]
    fn a_preview_preserves_an_unsupported_system_refusal() {
        let err = Refusal::new(
            RefusalKind::UnsupportedSystem,
            "Unsupported system ubuntu 26.04 (aarch64).",
        )
        .with_hint(crate::check::system_hint(true));
        let shown = refusal(err.clone());
        assert_eq!(shown, err);
    }

    #[test]
    fn a_preview_whose_reader_has_gone_is_success() {
        let gone = io::Error::from(io::ErrorKind::BrokenPipe);
        assert_eq!(preview_written(Err(gone)).unwrap(), 0);
        let full = io::Error::other("disk full");
        let failed = preview_written(Err(full)).unwrap_err();
        assert_eq!(failed.kind, RefusalKind::OutputFailed);
    }

    /// A project whose run reaches `api.example.com`, and a made-up key for it.
    fn project_with_a_key() -> (tempfile::TempDir, SandyardPaths) {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(base).unwrap();
        let paths = SandyardPaths::with_base(&dir.path().canonicalize().unwrap());
        let git = dir.path().join("work/.git");
        std::fs::create_dir_all(git.join("objects")).unwrap();
        std::fs::create_dir(git.join("refs")).unwrap();
        std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::create_dir_all(paths.config_file.parent().unwrap()).unwrap();
        std::fs::write(
            &paths.config_file,
            "allowed_servers = ['api.example.com']\n",
        )
        .unwrap();
        let binding = crate::types::KeyBinding {
            name: "model".into(),
            host: "api.example.com".into(),
            port: 443,
            header: "x-api-key".into(),
            methods: vec!["POST".into()],
            paths: vec!["/v1/".into()],
        };
        crate::keys::run_key_add_scoped_with(
            &paths,
            &binding,
            &[dir.path().join("work")],
            false,
            &mut &b"made-up-key\n"[..],
            &mut Vec::new(),
            &mut Vec::new(),
            Some(std::path::Path::new("/nonexistent/systemd-creds")),
            None,
        )
        .unwrap();
        (dir, paths)
    }

    /// What `--dry-run` says of a plain command in the project of `dir`.
    fn shown(
        dir: &tempfile::TempDir,
        paths: &SandyardPaths,
        model_server: Option<&str>,
    ) -> SandyardResult<String> {
        let mut request = RunRequest {
            project_dir: dir.path().join("work"),
            preset: None,
            command: vec!["true".into()],
            yard: None,
            unattended_flag: false,
            overrides: Default::default(),
            resolve: false,
            resolve_command: String::new(),
            live: false,
            options: Default::default(),
            read_only: vec![],
            env: vec![],
            detach_keys: None,
        };
        request.options.model_server = model_server.map(str::to_owned);
        let asked = super::super::Asked::read(paths, request)?;
        let yard = crate::yards::preview_yard(paths, &asked.project, None, None, false)?;
        let plan = super::super::resolve(paths, &asked, &yard.layout, None, || ())?;
        let mut out = Vec::new();
        write_plan(&mut out, &plan).unwrap();
        Ok(String::from_utf8(out).unwrap())
    }

    fn private_file(path: &std::path::Path, bytes: &[u8]) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, bytes).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn a_preview_does_not_say_that_a_key_serves_which_no_request_can_use() {
        let route = "Key route: model -> api.example.com:443";
        let add = "sandyard key add model";
        let binding = "--host api.example.com --header x-api-key --method POST --path /v1/";
        let secrets = |paths: &SandyardPaths| crate::secrets::secrets_dir_path(paths).unwrap();
        for (state, why) in [
            ("plain", "it is not encrypted"),
            ("gone", "its secret is missing"),
            ("pending", "its last update was interrupted"),
            // An earlier version stored it with a header that no binding takes now.
            ("header", "its header can no longer carry a key"),
        ] {
            let (dir, paths) = project_with_a_key();
            let readable = shown(&dir, &paths, None).unwrap();
            assert!(readable.contains(route), "{readable}");
            assert!(!readable.contains("cannot be read"), "{readable}");
            match state {
                // The store has encrypted since.
                "plain" => private_file(&secrets(&paths).join(".backend"), b"systemd-creds-user\n"),
                "gone" => std::fs::remove_file(secrets(&paths).join("api-key.model")).unwrap(),
                "header" => {
                    let record = crate::keys::scoped_keys_dir_path(&paths)
                        .unwrap()
                        .join("model.json");
                    let text = std::fs::read_to_string(&record).unwrap();
                    let old = text.replace("\"x-api-key\"", "\"Range\"");
                    assert_ne!(old, text);
                    private_file(&record, old.as_bytes());
                }
                _ => private_file(
                    &crate::keys::keys_dir_path(&paths)
                        .unwrap()
                        .join(".pending.model"),
                    b"",
                ),
            }
            let text = shown(&dir, &paths, None).unwrap();
            assert!(!text.contains(route), "{text}");
            assert!(text.contains(why), "{text}");
            assert!(text.contains("--skip-key model"), "{text}");
            let project = dir.path().canonicalize().unwrap().join("work");
            let command = match state {
                // Without its secret the key keeps no project.
                "gone" => format!("`{add} --project {} {binding}`", project.display()),
                "header" => format!("`{add} {}`", binding.replace("x-api-key", "HEADER")),
                _ => format!("`{add} {binding}`"),
            };
            assert!(text.contains(&command), "{command}\n{text}");
        }
    }

    #[test]
    fn a_model_server_whose_key_no_request_can_use_starts_no_run() {
        let (dir, paths) = project_with_a_key();
        let certificate = dir.path().join("cert.pem");
        std::fs::write(&certificate, CERTIFICATE).unwrap();
        crate::model::run_model_add_with(
            &paths,
            "local",
            crate::model::ModelProgram::LlamaServer,
            "127.0.0.1:8443",
            &certificate,
            &["m".into()],
            true,
            false,
            &mut &b"made-up-key\n"[..],
            &mut Vec::new(),
            &mut Vec::new(),
            Some(std::path::Path::new("/nonexistent/systemd-creds")),
        )
        .unwrap();
        let readable = shown(&dir, &paths, Some("local")).unwrap();
        assert!(readable.contains("Model server: local"), "{readable}");
        let secrets = crate::secrets::secrets_dir_path(&paths).unwrap();
        private_file(&secrets.join(".backend"), b"systemd-creds-user\n");
        let said = refusal(shown(&dir, &paths, Some("local")).unwrap_err());
        assert_eq!(said.kind, RefusalKind::MissingProtection, "{said}");
        let command = "sandyard model add local --server llama-server --address 127.0.0.1:8443 \
                       --certificate FILE --model m --key";
        assert!(said.message.contains("it is not encrypted"), "{said}");
        assert!(said.message.contains(command), "{said}");
    }

    const CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----\n\
         MIIBkjCCATigAwIBAgIUZybzzirJFz8JG6n0/+nywuZrwuowCgYIKoZIzj0EAwIw\n\
         FTETMBEGA1UEAwwKbW9kZWwudGVzdDAgFw0yNzAxMDExNTEyMDJaGA8yMTI2MTIw\n\
         ODE1MTIwMlowFTETMBEGA1UEAwwKbW9kZWwudGVzdDBZMBMGByqGSM49AgEGCCqG\n\
         SM49AwEHA0IABEJlQv1CGJ8y5e3ngFhu1yGNvP38D3akbIhCisxykiTMv5fWMmeS\n\
         npFj1NDB+oFYTEicYkGpSPRUK4xKYpC66l+jZDBiMB0GA1UdDgQWBBTLoZ+SuMQX\n\
         dutb6Ecxa8aZ9CBzzjAfBgNVHSMEGDAWgBTLoZ+SuMQXdutb6Ecxa8aZ9CBzzjAP\n\
         BgNVHRMBAf8EBTADAQH/MA8GA1UdEQQIMAaHBH8AAAEwCgYIKoZIzj0EAwIDSAAw\n\
         RQIhAIwZgb8ohkYPlhITRmsz/E25GUovtGcw90Q6e8Si4ANaAiBJChYbNmcvLsYl\n\
         lR6bPREVt2G9Gt96sXVykdLPebv1Hg==\n\
         -----END CERTIFICATE-----\n";
}
