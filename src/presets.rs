//! Built-in agent presets (`claude`, `codex`, `grok` and `omp`) and
//! sign-in presence checks.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::folders::{anchor, child, error, owned, pinned, refuse};
use crate::routes::{PresetKeyRoute, RoutePlan};
use crate::rules::parse_rules_toml;
use crate::tools::{Owner, ProjectFolders, add};
use crate::types::{
    AllowedServer, CheckedDir, PresetKind, PresetSpec, ProtectedEntryKind, ProtectedPath,
    ProtectedRoot, Refusal, RefusalKind, SandyardPaths, SandyardResult, YardId,
    escape_control_chars, shown_path,
};
use crate::wall::{SYSTEM_BIN_DIRS, system_places};

pub mod claude;
pub mod codex;
pub mod grok;
pub mod omp;

#[derive(Clone, Copy)]
pub(crate) enum Setting {
    Locked(&'static str),
    ResetOnStart(&'static str),
    /// A file of the agent that stays writable. The function gives its JSON back without the
    /// settings that an earlier run could have left for this start.
    Cleaned(fn(&str) -> serde_json::Result<String>),
}

impl Setting {
    pub(crate) fn stays_writable(self) -> bool {
        !matches!(self, Setting::Locked(_))
    }
}

/// Settings are restored only in the yard home, never in the project.
pub(crate) fn setting(path: &ProtectedPath) -> Option<Setting> {
    if path.root != ProtectedRoot::YardHome || path.kind != ProtectedEntryKind::File {
        return None;
    }
    let cleaned = claude::STATE.map(|name| (name, Setting::Cleaned(claude::without_switches)));
    let mut all = codex::FILES
        .into_iter()
        .chain(grok::FILES)
        .chain(omp::FILES.iter().copied())
        .chain(cleaned);
    all.find_map(|(name, setting)| (path.relative_path == Path::new(name)).then_some(setting))
}

/// The version of each agent that its preset was checked with. `docs/agents.md` names it, and
/// `ci.yml` downloads it.
pub fn checked_version(kind: PresetKind) -> &'static str {
    match kind {
        PresetKind::Claude => claude::CHECKED_VERSION,
        PresetKind::Codex => codex::CHECKED_VERSION,
        PresetKind::Grok => grok::CHECKED_VERSION,
        PresetKind::Omp => omp::CHECKED_VERSION,
    }
}

/// Returns the preset specification for `kind`.
pub fn get_preset(kind: PresetKind) -> SandyardResult<PresetSpec> {
    match kind {
        PresetKind::Claude => claude::preset(),
        PresetKind::Codex => codex::preset(),
        PresetKind::Grok => grok::preset(),
        PresetKind::Omp => omp::preset(),
    }
}

/// What the preset accepts in the owner's name. The start message must show this text.
pub fn accepted_for_the_owner(kind: PresetKind) -> Option<&'static str> {
    match kind {
        PresetKind::Claude => Some(claude::ACCEPTED_WARNING),
        // Codex still asks the owner to open the folder in restricted mode.
        // The preset neither trusts the folder nor accepts a warning.
        PresetKind::Codex => None,
        PresetKind::Grok | PresetKind::Omp => None,
    }
}

/// Whether the programs of a yard with this agent may use sockets of their own, on a system where a
/// yard can have them at all.
///
/// OMP 19.6.1 starts a background process as soon as it can reach the socket of it. That process
/// reads files in the home and in the copy that an earlier run could have written, and OMP has no
/// switch for running without it. `OMP_DAEMON_DIR` only moves its folder. So OMP gets the same wall
/// everywhere.
pub fn may_use_own_sockets(kind: PresetKind) -> bool {
    match kind {
        PresetKind::Claude | PresetKind::Codex | PresetKind::Grok => true,
        PresetKind::Omp => false,
    }
}

/// The model API server that `kind` uses when a key is bound to it.
///
/// When a stored key matches this server, a preset run sets up its key route automatically even
/// if the server is not in `default_servers` (for example `api.openai.com:443` for Codex), while
/// keeping direct `CONNECT` to that server closed (`F69`). For Grok this is `api.x.ai:443`.
pub fn key_server(kind: PresetKind) -> Option<AllowedServer> {
    let host = match kind {
        PresetKind::Claude => claude::KEY_HOST,
        PresetKind::Codex => codex::KEY_HOST,
        PresetKind::Grok => grok::KEY_HOST,
        PresetKind::Omp => "api.openai.com",
    };
    Some(AllowedServer {
        host: host.to_owned(),
        port: 443,
    })
}

/// Extra agent-specific environment variables added alongside `SANDYARD_KEY_<NAME>` when a key
/// route serves `kind`.
pub fn key_route_env(
    kind: PresetKind,
    url: &str,
    header: &str,
    placeholder: &str,
) -> SandyardResult<Vec<(String, String)>> {
    match kind {
        PresetKind::Claude => claude::key_route_env(url, header, placeholder),
        // Codex reads `SANDYARD_KEY_<NAME>` directly via its provider's `env_key` /
        // `env_http_headers`.
        PresetKind::Codex => Ok(Vec::new()),
        PresetKind::Grok => grok::key_route_env(url, header, placeholder),
        PresetKind::Omp => Ok(Vec::new()),
    }
}

/// Applies command-line flags or settings overrides needed by `kind` when a key route serves it.
pub fn apply_key_route_command(
    kind: PresetKind,
    command: &mut Vec<String>,
    key: &PresetKeyRoute,
) -> SandyardResult<()> {
    match kind {
        PresetKind::Claude => claude::apply_key_route_args(command, &key.url),
        PresetKind::Codex => {
            codex::apply_key_route_args(command, &key.url, &key.env_var, &key.header)
        }
        // Grok reads the route from `GROK_XAI_API_BASE_URL` and `XAI_API_KEY` alone.
        PresetKind::Grok | PresetKind::Omp => Ok(()),
    }
}

/// Pins this run's ephemeral placeholder into command-line settings inside the supervisor so
/// project-local settings files cannot unset the credential variable and fall back to a stored
/// subscription sign-in. Never writes any real key or persists the placeholder on disk.
pub fn pin_key_route_command(
    kind: PresetKind,
    command: &mut [String],
    key: &PresetKeyRoute,
    placeholder: &str,
) -> SandyardResult<()> {
    match kind {
        PresetKind::Claude => {
            claude::pin_key_in_settings(command, &key.url, &key.header, placeholder)
        }
        PresetKind::Codex | PresetKind::Grok | PresetKind::Omp => Ok(()),
    }
}

/// Prepares yard-local agent state for an active key route (for example, pre-approving Claude
/// Code's ephemeral `ANTHROPIC_API_KEY` placeholder in the yard's own `.claude.json`).
pub fn prepare_key_route_home(
    kind: PresetKind,
    home: &CheckedDir,
    key: &PresetKeyRoute,
    placeholder: &str,
) -> SandyardResult<()> {
    match kind {
        PresetKind::Claude if key.header.eq_ignore_ascii_case("x-api-key") => {
            claude::approve_api_key_in_yard_home(home, placeholder)
        }
        _ => Ok(()),
    }
}

/// Marker embedded only in private trial builds (`--features model-trial`).
/// `packaging/release.py` refuses any archive whose binary contains these bytes.
#[cfg(feature = "model-trial")]
#[used]
static TRIAL_BUILD_MARKER: &[u8] = b"SANDYARD_PRIVATE_TRIAL_BUILD_DO_NOT_RELEASE\0";

/// Whether this binary is a private trial build (`--features model-trial`).
pub const IS_MODEL_TRIAL_BUILD: bool = cfg!(feature = "model-trial");

/// A combination of agent, model server and place that has passed the real-task trial.
///
/// The agent and its checked version, the server program as the owner named it, and the place that
/// follows from the address must all match. The version of the server is the one of the trial. It is
/// only shown, because nothing asks the server for its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PassedModelCombination {
    pub preset: Option<PresetKind>,
    pub checked_version: Option<&'static str>,
    pub server: crate::model::ModelProgram,
    pub server_version: &'static str,
    pub place: crate::model::ModelPlace,
}

/// Combinations that have passed the real-task trial: a real task from its start to a commit, judged
/// from outside of the yard. Each trial ran on ordinary processors, without a graphics card. An
/// ordinary start refuses every other combination and names it. `docs/agents.md` has the same rows.
/// The versions of the agents are written out, so a new checked version needs a new trial.
pub const PASSED_MODEL_COMBINATIONS: &[PassedModelCombination] = &[
    PassedModelCombination {
        preset: Some(PresetKind::Claude),
        checked_version: Some("2.1.346"),
        server: crate::model::ModelProgram::LlamaServer,
        server_version: "b13368",
        place: crate::model::ModelPlace::ThisComputer,
    },
    PassedModelCombination {
        preset: Some(PresetKind::Claude),
        checked_version: Some("2.1.346"),
        server: crate::model::ModelProgram::LlamaServer,
        server_version: "b13368",
        place: crate::model::ModelPlace::PrivateNetwork,
    },
    PassedModelCombination {
        preset: Some(PresetKind::Claude),
        checked_version: Some("2.1.346"),
        server: crate::model::ModelProgram::LlamaServer,
        server_version: "b13368",
        place: crate::model::ModelPlace::Tailscale,
    },
    PassedModelCombination {
        preset: Some(PresetKind::Claude),
        checked_version: Some("2.1.346"),
        server: crate::model::ModelProgram::Vllm,
        server_version: "0.23.0+cpu",
        place: crate::model::ModelPlace::ThisComputer,
    },
    PassedModelCombination {
        preset: Some(PresetKind::Codex),
        checked_version: Some("0.177.3"),
        server: crate::model::ModelProgram::LlamaServer,
        server_version: "b13368",
        place: crate::model::ModelPlace::ThisComputer,
    },
    PassedModelCombination {
        preset: Some(PresetKind::Codex),
        checked_version: Some("0.177.3"),
        server: crate::model::ModelProgram::LlamaServer,
        server_version: "b13368",
        place: crate::model::ModelPlace::PrivateNetwork,
    },
    PassedModelCombination {
        preset: Some(PresetKind::Codex),
        checked_version: Some("0.177.3"),
        server: crate::model::ModelProgram::LlamaServer,
        server_version: "b13368",
        place: crate::model::ModelPlace::Tailscale,
    },
    PassedModelCombination {
        preset: None,
        checked_version: None,
        server: crate::model::ModelProgram::LlamaServer,
        server_version: "b13368",
        place: crate::model::ModelPlace::ThisComputer,
    },
    PassedModelCombination {
        preset: None,
        checked_version: None,
        server: crate::model::ModelProgram::LlamaServer,
        server_version: "b13368",
        place: crate::model::ModelPlace::PrivateNetwork,
    },
    PassedModelCombination {
        preset: None,
        checked_version: None,
        server: crate::model::ModelProgram::LlamaServer,
        server_version: "b13368",
        place: crate::model::ModelPlace::Tailscale,
    },
    PassedModelCombination {
        preset: None,
        checked_version: None,
        server: crate::model::ModelProgram::Vllm,
        server_version: "0.23.0+cpu",
        place: crate::model::ModelPlace::ThisComputer,
    },
];

/// Prefix of the refusal hint for unpassed model-server combinations so preview can keep the
/// safe combination-naming diagnostic without leaking values.
pub(crate) const MODEL_NOT_PASSED_HINT: &str =
    "\"Model servers of your own\" in docs/agents.md lists what has passed.";

/// Dedicated hint for presets without a checked model request table (`grok`, `omp`) so preview
/// can preserve this refusal without substring matching on error messages.
pub(crate) const MODEL_PRESET_UNSUPPORTED_HINT: &str =
    "Use `claude`, `codex`, or a raw command after `--` with `--model-server`.";

/// Outcome of checking whether a `(agent, server, place)` combination may start with
/// `--model-server`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelCombinationStatus {
    /// With this version of the server.
    Passed(&'static str),
    TrialBuild,
}

/// Every cloud and sign-in server belonging to `kind` (`default_servers` plus `key_server`), all
/// of which stay closed whenever `--model-server` is active.
pub(crate) fn model_server_closed_servers(kind: PresetKind) -> SandyardResult<Vec<AllowedServer>> {
    let mut closed = get_preset(kind)?.default_servers;
    if let Some(key_host) = key_server(kind)
        && !closed.contains(&key_host)
    {
        closed.push(key_host);
    }
    Ok(closed)
}

/// The entry of `list` for exactly this combination.
fn passed(
    list: &[PassedModelCombination],
    preset: Option<PresetKind>,
    version: Option<&str>,
    server: crate::model::ModelProgram,
    place: crate::model::ModelPlace,
) -> Option<PassedModelCombination> {
    list.iter()
        .find(|entry| {
            entry.preset == preset
                && entry.checked_version == version
                && entry.server == server
                && entry.place == place
        })
        .copied()
}

/// Checks whether `(preset, server, selected_models)` is allowed to start with `--model-server`.
/// Presets without a checked request table (`grok`, `omp`) are always refused. An ordinary build
/// starts what stands in [`PASSED_MODEL_COMBINATIONS`], and refuses and names everything else. Only a
/// private trial build (`--features model-trial`) can try an unpassed one.
pub(crate) fn check_model_combination(
    paths: &SandyardPaths,
    preset: Option<PresetKind>,
    server: &crate::model::ModelServer,
    selected_models: &[String],
) -> SandyardResult<ModelCombinationStatus> {
    if let Some(kind @ (PresetKind::Grok | PresetKind::Omp)) = preset {
        let name = get_preset(kind)?.display_name;
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "{name} cannot use `--model-server`: Sandyard has no checked request table for it."
            ),
        )
        .with_hint(MODEL_PRESET_UNSUPPORTED_HINT));
    }
    let version = preset.map(checked_version);
    if let Some(entry) = passed(
        PASSED_MODEL_COMBINATIONS,
        preset,
        version,
        server.program(),
        server.place(),
    ) {
        return Ok(ModelCombinationStatus::Passed(entry.server_version));
    }
    #[cfg(feature = "model-trial")]
    {
        let _ = (paths, selected_models);
        let _ = std::hint::black_box(TRIAL_BUILD_MARKER);
        Ok(ModelCombinationStatus::TrialBuild)
    }
    #[cfg(not(feature = "model-trial"))]
    {
        let _ = paths;
        let who = match preset {
            Some(kind) => format!(
                "{} {}",
                get_preset(kind)?.display_name,
                checked_version(kind)
            ),
            None => "raw command".to_owned(),
        };
        let models = selected_models.join(", ");
        let model_part = if selected_models.len() == 1 {
            format!("model `{models}`")
        } else {
            format!("models `{models}`")
        };
        Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "This combination has not passed the real-task trial: {who} with model server \
                 `{}` ({}, {} as you named it) and {model_part}.",
                server.name(),
                server.place(),
                server.program(),
            ),
        )
        .with_hint(MODEL_NOT_PASSED_HINT))
    }
}

/// Extra agent-specific environment variables when `--model-server` serves `kind`.
pub fn model_route_env(
    kind: PresetKind,
    url: &str,
    model: &str,
    placeholder: &str,
) -> SandyardResult<Vec<(String, String)>> {
    match kind {
        PresetKind::Claude => claude::model_route_env(url, model, placeholder),
        PresetKind::Codex => Ok(codex::model_route_env(placeholder)),
        PresetKind::Grok | PresetKind::Omp => Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!("`{kind}` does not support `--model-server`."),
        )),
    }
}

/// Applies command-line flags or settings overrides needed by `kind` when `--model-server` is
/// active.
pub fn apply_model_route_command(
    kind: PresetKind,
    command: &mut Vec<String>,
    url: &str,
    model: &str,
) -> SandyardResult<()> {
    match kind {
        PresetKind::Claude => claude::apply_model_route_args(command, url, model),
        PresetKind::Codex => codex::apply_model_route_args(command, url, model),
        PresetKind::Grok | PresetKind::Omp => Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!("`{kind}` does not support `--model-server`."),
        )),
    }
}

/// Pins the run's ephemeral model-route placeholder into command-line settings inside the
/// supervisor so project-local settings files cannot override or redirect the model route.
pub fn pin_model_route_command(
    kind: PresetKind,
    command: &mut [String],
    url: &str,
    model: &str,
    placeholder: &str,
) -> SandyardResult<()> {
    match kind {
        PresetKind::Claude => claude::pin_model_in_settings(command, url, model, placeholder),
        PresetKind::Codex | PresetKind::Grok | PresetKind::Omp => Ok(()),
    }
}

/// Context passed to a preset's pre-start check hook (used for checks such as refusing when a
/// stored subscription sign-in would silently win over an active key route).
#[derive(Debug, Clone, Copy)]
pub struct PresetStartCheck<'a> {
    pub paths: &'a SandyardPaths,
    pub preset: &'a PresetSpec,
    pub yard_id: &'a YardId,
    pub yard_home: &'a Path,
    pub has_sign_in: bool,
    pub routes: &'a RoutePlan,
}

/// Hook signature for preset-specific pre-start checks.
pub type StartCheckHook = fn(&PresetStartCheck<'_>) -> SandyardResult<()>;

/// Returns the pre-start check hook for `kind`.
pub fn start_check_hook(kind: PresetKind) -> StartCheckHook {
    match kind {
        PresetKind::Claude => claude::check_start,
        PresetKind::Codex => codex::check_start,
        PresetKind::Grok => grok::check_start,
        PresetKind::Omp => omp::check_start,
    }
}

/// Runs the pre-start check hook for `check.preset.kind`.
pub fn check_preset_start(check: &PresetStartCheck<'_>) -> SandyardResult<()> {
    start_check_hook(check.preset.kind)(check)?;
    #[cfg(any(test, debug_assertions))]
    test_start_check(check)?;
    Ok(())
}

/// Debug-only test hook mirroring `test-routes` and `test-github`: if a `test-start-check` file
/// exists beside `config.toml`, refuse the preset start with its text so tests can verify that
/// both the launcher (`prepare`) and the supervisor (`Supervisor::plan`) actually call
/// [`check_preset_start`]. Compiled out of release builds.
#[cfg(any(test, debug_assertions))]
fn test_start_check(check: &PresetStartCheck<'_>) -> SandyardResult<()> {
    let file = check.paths.config_file.with_file_name("test-start-check");
    let text = match fs::read_to_string(&file) {
        Ok(text) => text,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(Refusal::new(
                RefusalKind::InternalError,
                format!("Could not read test-start-check: {e}."),
            ));
        }
    };
    let reason = text.trim();
    if reason.is_empty() {
        return Ok(());
    }
    Err(Refusal::new(
        RefusalKind::InvalidRules,
        format!(
            "Test preset start check refused {}: {}.",
            check.preset.display_name,
            escape_control_chars(reason, false)
        ),
    ))
}

/// Whether the yard has a sign-in for this preset. For OMP nobody can tell, and this says no.
pub fn has_sign_in(preset: &PresetSpec, yard_home: &Path) -> SandyardResult<bool> {
    // OMP creates the same database with and without a sign-in. Never parse it here.
    if preset.kind == PresetKind::Omp {
        return Ok(false);
    }
    has_sign_in_file(preset, yard_home)
}

/// Checks whether the preset's sign-in file already exists inside `yard_home`.
///
/// It asks only for the kind of the file and never opens it. The agent could have put a link
/// there, which would say something about a file outside the yard, so a link is refused.
pub(crate) fn has_sign_in_file(preset: &PresetSpec, yard_home: &Path) -> SandyardResult<bool> {
    let path = &preset.sign_in_rel_path;
    let stop = |reason: &str| {
        refuse(format!("{:?} {reason}", yard_home.join(path)))
            .with_hint("Look at it from outside the yard, delete it, and sign in again.")
    };
    let home = anchor(yard_home)?;
    let folder = Path::new(".").join(path.parent().unwrap_or(Path::new("")));
    let found = child(&home, &folder).and_then(|folder| {
        let name = path.file_name().unwrap_or_default();
        fs::symlink_metadata(pinned(&folder).join(name))
    });
    match found {
        Ok(m) if m.is_file() => owned(&m).map(|()| true),
        Ok(_) => Err(stop("is not an ordinary file")),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) if e.raw_os_error() == Some(libc::ENOSYS) => Err(error(e)),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => Err(stop("lies behind a link")),
        Err(e) => Err(stop(&format!("cannot be checked: {e}"))),
    }
}

/// Linux itself gives up after as many links.
const MAX_LINKS: usize = 40;

/// Version managers whose links and scripts stand in for a program, and the command that names
/// the real one. The yard has neither their settings nor their other programs.
const MANAGERS: [(&str, &str); 8] = [
    ("mise", "mise which"),
    ("asdf", "asdf which"),
    ("volta", "volta which"),
    ("volta-shim", "volta which"),
    ("fnm", "fnm exec --using=default which"),
    ("proto", "proto bin"),
    ("proto-shim", "proto bin"),
    ("pyenv", "pyenv which"),
];

/// Why a yard cannot start a program, and what would help.
struct Problem {
    reason: String,
    help: Help,
    weight: Weight,
}

/// What a problem means for the other places where the program could be.
#[derive(Clone, Copy, PartialEq)]
enum Weight {
    /// The first one of these is the answer, if no place has a program that can start.
    Usual,
    /// Only if there is no usual one either, because no setting would help.
    Last,
    /// No other place counts, because a yard would start this program.
    Decides,
}

enum Help {
    /// The owner admits the folders `dirs`. `way` has also those that lie in them and hold a part of
    /// the way to the program.
    Admit {
        dirs: Vec<PathBuf>,
        way: Vec<PathBuf>,
    },
    /// This command names the real program.
    Ask(String),
    /// The next step in whole sentences.
    Say(String),
    Install,
}

/// Finds the agent's program before a yard starts, and returns the path that starts it there.
///
/// It looks in each listed tool folder and its `bin` subfolder in their order, and then where
/// every yard looks. A program counts only if the yard shows everything on the way to it, see
/// [`walk`].
/// The one exception is a release of Codex's own installer, see [`codex::open_release`]. A yard
/// shows it without any setting, and starts it by its real path.
/// If the first program that counts leads into the project of the start, nothing starts, because
/// landed work could put another program there. A tool folder can hold the project, so the rule for
/// tool folders alone does not see that.
/// `search` is the `PATH` of the owner, which only helps to say what is missing. Nothing is started.
pub fn find_agent_program(
    preset: &PresetSpec,
    tool_dirs: &[CheckedDir],
    owner: &Owner,
    search: Option<&OsStr>,
) -> SandyardResult<PathBuf> {
    let name = preset.command.first().map_or("", String::as_str);
    let agent = &preset.display_name;
    let shown = shown_places(tool_dirs);
    let project = owner.project_folders()?;
    let mut places: Vec<_> = tool_dirs
        .iter()
        .map(CheckedDir::path)
        .flat_map(|dir| [dir.to_owned(), dir.join("bin")])
        .collect();
    places.extend(SYSTEM_BIN_DIRS.map(PathBuf::from));
    places.extend(places_in(search));
    if preset.kind == PresetKind::Codex {
        places.extend(codex::current_places(owner));
    }

    let (mut first, mut last) = (None, None);
    for program in places.iter().map(|place| place.join(name)) {
        let problem = match look(&program, &shown, owner, &project) {
            Ok(None) => continue,
            Ok(Some(start)) => return Ok(start),
            Err(problem) => problem,
        };
        let hint = advice(problem.help, agent, name, tool_dirs, owner);
        let refusal = cannot_start(agent, &program, &problem.reason, hint);
        match problem.weight {
            Weight::Usual => _ = first.get_or_insert(refusal),
            Weight::Last => _ = last.get_or_insert(refusal),
            Weight::Decides => return Err(refusal),
        }
    }
    Err(first.or(last).unwrap_or_else(|| {
        let hint = advice(Help::Install, agent, name, tool_dirs, owner);
        let reason = format!("{agent} ({name}) is not installed where a yard can start it.");
        Refusal::new(RefusalKind::SetupFailed, reason).with_hint(hint)
    }))
}

fn cannot_start(agent: &str, program: &Path, reason: &str, hint: String) -> Refusal {
    let reason = format!("A yard cannot start {agent}, because {program:?} {reason}.");
    Refusal::new(RefusalKind::SetupFailed, reason).with_hint(hint)
}

/// What [`find_agent_program`] says about the project, once more for the program that it has found:
/// the owner's files can have changed since. `tool_dirs` is everything that this yard shows.
pub(crate) fn refuse_program_in_the_project(
    preset: &PresetSpec,
    program: &Path,
    tool_dirs: &[CheckedDir],
    owner: &Owner,
) -> SandyardResult<()> {
    let project = owner.project_folders()?;
    match look(program, &shown_places(tool_dirs), owner, &project) {
        Err(problem) if problem.weight != Weight::Usual => {
            let agent = &preset.display_name;
            let hint = advice(problem.help, agent, "", tool_dirs, owner);
            Err(cannot_start(agent, program, &problem.reason, hint))
        }
        // Everything else shows when the yard starts it.
        _ => Ok(()),
    }
}

/// The program that a yard starts for an agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AgentProgram {
    /// Its path in the yard.
    pub path: String,
    /// About another program of the same name, see [`passed_over`].
    pub other: Option<String>,
}

/// The answer of [`find_agent_program`] and [`passed_over`] for the `PATH` of this process. A start
/// takes the program from here, and `sandyard check --agent` tells of it. Nothing is started.
pub(crate) fn agent_program(
    preset: &PresetSpec,
    tool_dirs: &[CheckedDir],
    owner: &Owner,
) -> SandyardResult<AgentProgram> {
    let search = std::env::var_os("PATH");
    let program = find_agent_program(preset, tool_dirs, owner, search.as_deref())?;
    let other = passed_over(preset, tool_dirs, owner, search.as_deref(), &program);
    let path = program.into_os_string().into_string().map_err(|_| {
        let reason = format!("The path of {} is not valid UTF-8.", preset.display_name);
        Refusal::new(RefusalKind::SetupFailed, reason)
    })?;
    Ok(AgentProgram { path, other })
}

/// The release of Codex's own installer that a start would show and start now. A preview names it,
/// because no setting of the owner does. Nothing is started.
pub(crate) fn codex_release(
    preset: PresetKind,
    tool_dirs: &[CheckedDir],
    owner: &Owner,
    search: Option<&OsStr>,
) -> Option<PathBuf> {
    // Only Codex has such a release, and nothing is looked for otherwise.
    let found = (preset == PresetKind::Codex)
        .then(|| get_preset(preset))?
        .ok()?;
    let program = find_agent_program(&found, tool_dirs, owner, search).ok()?;
    let tools = tool_dirs.iter().map(CheckedDir::path);
    codex::release_to_show(preset, &program, tools, &owner.home)
}

/// Says why the agent that the owner's shell starts is not the one in the yard, and what would
/// let it in. `chosen` is the answer of [`find_agent_program`]. If a tool folder has decided, or
/// nothing is certain, there is nothing to say. Nothing is started.
pub fn passed_over(
    preset: &PresetSpec,
    tool_dirs: &[CheckedDir],
    owner: &Owner,
    search: Option<&OsStr>,
    chosen: &Path,
) -> Option<String> {
    if tool_dirs.iter().any(|dir| chosen.starts_with(dir.path())) {
        return None;
    }
    let name = preset.command.first()?;
    // A shell takes the first one that it can start.
    let can_start = |program: &PathBuf| {
        fs::metadata(program).is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0)
    };
    let program = places_in(search)
        .map(|dir| dir.join(name))
        .find(can_start)?;
    if fs::canonicalize(&program).ok()? == fs::canonicalize(chosen).ok()? {
        return None;
    }
    let is_release = |start: &Path| {
        let tools = tool_dirs.iter().map(CheckedDir::path);
        codex::release_to_show(preset.kind, start, tools, &owner.home).is_some()
    };
    let project = owner.project_folders().ok()?;
    let problem = match look(&program, &shown_places(tool_dirs), owner, &project) {
        // The yard could show this release of Codex too.
        Ok(Some(start)) if is_release(&start) => {
            return Some(format!(
                "The first {name} in your PATH is not the one in the yard, because a yard takes \
                 {chosen:?} first.\nUninstall that one if a yard should start {start:?}."
            ));
        }
        Ok(_) => return None,
        Err(problem) => problem,
    };
    Some(format!(
        "The first {name} in your PATH is not the one in the yard, because {program:?} {}.\n{}",
        problem.reason,
        advice(problem.help, &preset.display_name, name, tool_dirs, owner)
    ))
}

/// Everything that the yard shows of the owner's programs.
fn shown_places(tool_dirs: &[CheckedDir]) -> Vec<PathBuf> {
    let tools = tool_dirs.iter().map(|dir| dir.path().to_owned());
    tools.chain(system_places()).collect()
}

/// The real folders of a `PATH`, because the owner can admit no other ones.
fn places_in(search: Option<&OsStr>) -> impl Iterator<Item = PathBuf> {
    let all = std::env::split_paths(search.unwrap_or_default()).filter(|dir| dir.is_absolute());
    all.filter_map(|dir| fs::canonicalize(dir).ok())
}

fn advice(help: Help, agent: &str, name: &str, tool_dirs: &[CheckedDir], owner: &Owner) -> String {
    let install = format!(
        "Install {agent} so that `{name}` is in /usr/bin, /usr/local/bin or /bin. If it is in another folder, put that folder in `tool_dirs` in {}.",
        shown_path(&owner.paths.config_file)
    );
    match help {
        Help::Admit { dirs, way } => admit(&dirs, &way, tool_dirs, owner)
            .unwrap_or_else(|e| format!("{}. {install}", e.message)),
        Help::Ask(command) => format!(
            "Run `{command}` outside the yard, and list the folder of the program that it names \
             in tool_dirs."
        ),
        Help::Say(step) => step,
        Help::Install => install,
    }
}

/// How the owner admits `dirs`: with a command that asks, or else with the line of the settings that
/// has them beside the folders that are there already.
fn admit(
    dirs: &[PathBuf],
    way: &[PathBuf],
    tool_dirs: &[CheckedDir],
    owner: &Owner,
) -> SandyardResult<String> {
    let mut all: Vec<_> = tool_dirs.iter().map(CheckedDir::path).collect();
    for dir in dirs {
        owner.open(dir)?;
        // The new folder can hold another copy of an agent already in use.
        all.push(dir);
    }
    if owner.can_add
        && let Some(command) = add::command(dirs, way, owner)
    {
        return Ok(format!(
            "The command below shows what lies there and asks you. After a yes, every yard can \
             read it from its next start.\n{command}"
        ));
    }
    let line = toml::to_string(&BTreeMap::from([("tool_dirs", &all)])).map_err(refuse)?;
    // A message shows some letters in another way, and then the line would name another folder.
    let line = escape_control_chars(line.trim_end(), false);
    if !parse_rules_toml(&line).is_ok_and(|rules| rules.tool_dirs == all) {
        return Err(refuse(format!(
            "A name in {all:?} has letters that cannot be shown"
        )));
    }
    Ok(format!(
        "Write this line at the top of {:?}, in place of an older tool_dirs line. If the rules of \
         this yard have such a line, change that one instead.\n{line}",
        owner.paths.config_file
    ))
}

/// The path that starts `program` in the yard. `None` means that there is no such program.
fn look(
    program: &Path,
    shown: &[PathBuf],
    owner: &Owner,
    project: &ProjectFolders,
) -> Result<Option<PathBuf>, Problem> {
    let Some(walked) = walk(program, shown)? else {
        return Ok(None);
    };
    let interpreter = run_by(&walked.file, shown);
    let script = interpreter.as_ref().map(|(_, found)| found.as_ref());
    leads_into_the_project(&walked, script, project)?;
    let mut start = program.to_owned();
    if program.ends_with("codex")
        && !walked.hidden.is_empty()
        && let Some(bin) = codex::npm_bin(&walked.file)
    {
        return Err(problem(
            "is a Node launcher from npm and its package is outside the yard. The native Codex program can run directly",
            Help::Admit {
                dirs: vec![codex::whole_package(bin)],
                way: walked.hidden,
            },
        ));
    }
    let Walked {
        file, mut hidden, ..
    } = walked;
    if program.ends_with("codex")
        && let Some(home) = codex::home_on_the_way(owner, &hidden)
    {
        check_release(owner, &home, &file)?;
        // The yard shows the release, and needs none of the links that lead to it.
        hidden.clear();
        start = file.clone();
    }
    let mut script = String::new();
    if let Some((name, found)) = interpreter {
        let what = format!("is a script for {name:?}, which ");
        let found = found.map_err(|e| problem(format!("{what}{}", e.reason), e.help))?;
        if !found.hidden.is_empty() {
            script = what;
            hidden.extend(found.hidden);
        }
    }
    if hidden.is_empty() {
        return Ok(Some(start));
    }
    let way = hidden.clone();
    if program.ends_with("codex") {
        hidden = hidden.into_iter().map(codex::whole_package).collect();
    }
    // A folder brings everything in it along.
    hidden.sort();
    hidden.dedup_by(|dir, outer| dir.starts_with(outer));
    let reason = format!("{script}needs folders that the yard does not show: {hidden:?}");
    Err(problem(reason, Help::Admit { dirs: hidden, way }))
}

/// The program that runs `file`, if it is a script, and the way to it.
fn run_by(file: &Path, shown: &[PathBuf]) -> Option<(String, Result<Walked, Problem>)> {
    let name = interpreter(file)?;
    // A full path replaces the folder in front of it.
    let places = SYSTEM_BIN_DIRS.map(|dir| Path::new(dir).join(&name));
    let found = places.iter().find_map(|path| walk(path, shown).transpose());
    let found = found.unwrap_or_else(|| Err(problem("the yard does not have", Help::Install)));
    Some((name, found))
}

/// The real folders on the way to a program, and to the one that runs it as a script. Who can write to
/// one of them can change what starts.
pub(crate) fn way_to(program: &Path) -> Vec<PathBuf> {
    let Ok(Some(mut walked)) = walk(program, &[]) else {
        return Vec::new();
    };
    if let Some((_, Ok(more))) = run_by(&walked.file, &[]) {
        walked.way.extend(more.way);
    }
    walked.way
}

/// Refuses a program that landed work could replace: a folder on the way to it, or to the program that
/// runs it as a script (`script`), is or lies in the project. What the program itself opens later
/// is not known here.
fn leads_into_the_project(
    walked: &Walked,
    script: Option<Result<&Walked, &Problem>>,
    project: &ProjectFolders,
) -> Result<(), Problem> {
    let can_start =
        walked.hidden.is_empty() && script.is_none_or(|w| w.is_ok_and(|w| w.hidden.is_empty()));
    let script = script.and_then(Result::ok);
    let weight = match can_start {
        true => Weight::Decides,
        false => Weight::Last,
    };
    for dir in std::iter::once(walked).chain(script).flat_map(|w| &w.way) {
        let (reason, help) = match project.around(dir) {
            Ok(None) => continue,
            Ok(Some(place)) => (
                format!("leads into {place:?}, which belongs to this project"),
                "An agent could commit another program there, and after `sandyard land` the next \
                 yard would start it. Install the program in a folder outside the project."
                    .to_owned(),
            ),
            Err(e) => (
                format!("cannot be compared with the project: {}", e.message),
                e.hint.unwrap_or_default(),
            ),
        };
        return Err(Problem {
            weight,
            ..problem(reason, Help::Say(help))
        });
    }
    Ok(())
}

/// Whether `file`, to which a way through the owner's `~/.codex` leads, is the program of a release
/// that a yard may show.
fn check_release(owner: &Owner, home: &Path, file: &Path) -> Result<(), Problem> {
    let release = codex::release_of(file).filter(|release| release.starts_with(home));
    let Some(release) = release else {
        let reason = format!(
            "leads through {home:?} to {file:?}, which is not the program of a release there. A \
             yard shows nothing else of that folder, because your sign-in lies in it"
        );
        return Err(problem(reason, Help::Say(codex::REPAIR.to_owned())));
    };
    let refused = |e: Refusal| {
        let reason = format!("is a Codex that a yard may not show. {}", e.message);
        let step = e.hint.unwrap_or_else(|| codex::REPAIR.to_owned());
        problem(reason, Help::Say(step))
    };
    codex::open_release(owner, &release)
        .map(drop)
        .map_err(refused)
}

fn problem(reason: impl Into<String>, help: Help) -> Problem {
    Problem {
        reason: reason.into(),
        help,
        weight: Weight::Usual,
    }
}

/// The way to a program.
struct Walked {
    /// Where it ends.
    file: PathBuf,
    /// The folders on it that the yard would have to show too.
    hidden: Vec<PathBuf>,
    /// The real folders in which its parts lie. Who can write to one of them can change where it ends.
    way: Vec<PathBuf>,
}

/// Walks to `program` part by part, as Linux does, also through links in the middle and `..`
/// after them. `None` means that there is no such program.
fn walk(program: &Path, shown: &[PathBuf]) -> Result<Option<Walked>, Problem> {
    if program.symlink_metadata().is_err() {
        return Ok(None);
    }
    let parts = |path: &Path| -> Vec<_> { path.iter().rev().map(OsStr::to_owned).collect() };
    let mut rest = parts(program);
    let (mut done, mut hidden, mut links) = (PathBuf::from("/"), Vec::new(), 0);
    let mut way = Vec::new();
    while let Some(part) = rest.pop() {
        let next = done.join(&part);
        if !way.contains(&done) {
            way.push(done.clone());
        }
        let is_shown = if part == ".." {
            // The folders above a tool folder are in the yard too, but nothing else in them.
            shown
                .iter()
                .any(|s| done.starts_with(s) || s.starts_with(&done))
        } else {
            shown.iter().any(|s| next.starts_with(s))
        };
        let m = match next.symlink_metadata() {
            Ok(m) => m,
            Err(e) => {
                let reason = format!("leads to {next:?}, which cannot be opened: {e}");
                return Err(problem(reason, Help::Install));
            }
        };
        if !is_shown && (m.is_symlink() || part == ".." || rest.is_empty()) {
            hidden.push(done.clone());
        }
        if rest.is_empty()
            && let Some(problem) = manager(program, &part, &done, links > 0)
        {
            return Err(problem);
        }
        if m.is_symlink() {
            links += 1;
            if links > MAX_LINKS {
                return Err(problem("is a circle of links", Help::Install));
            }
            // If the link has vanished, the walk ends at its folder, which is no program.
            rest.extend(parts(&fs::read_link(&next).unwrap_or_default()));
        } else if part == ".." {
            done.pop();
        } else {
            done = next;
        }
    }
    let can_start = |m: fs::Metadata| m.is_file() && m.mode() & 0o111 != 0;
    if !done.symlink_metadata().is_ok_and(can_start) {
        let reason = format!("leads to {done:?}, which is no program that can be started");
        return Err(problem(reason, Help::Install));
    }
    Ok(Some(Walked {
        file: done,
        hidden,
        way,
    }))
}

/// Refuses a version manager in the place of `program`. Some put a link to themselves there, and
/// others a script in a folder named `shims`.
fn manager(program: &Path, name: &OsStr, dir: &Path, is_target: bool) -> Option<Problem> {
    let is_shim = dir.ends_with("shims");
    // Its folder is `mise`, or `.asdf` in the home.
    let owns = |part: &OsStr, manager| part.to_string_lossy().trim_start_matches('.') == manager;
    let found = MANAGERS.iter().find(|(manager, _)| {
        (is_target && name == *manager) || (is_shim && dir.iter().any(|part| owns(part, *manager)))
    });
    if let Some((manager, command)) = found {
        let program = program.file_name().unwrap_or_default().to_string_lossy();
        let reason = format!("only calls the version manager {manager}");
        return Some(problem(reason, Help::Ask(format!("{command} {program}"))));
    }
    let reason = "is in a folder of shims, which only call a version manager";
    is_shim.then(|| problem(reason, Help::Install))
}

/// The program that a script names in its first line. With `env`, this is the name after it.
fn interpreter(file: &Path) -> Option<String> {
    let mut start = Vec::new();
    // Linux itself reads as much.
    let mut file = File::open(file).ok()?.take(256);
    file.read_to_end(&mut start).ok()?;
    let line = start.strip_prefix(b"#!")?.split(|b| *b == b'\n').next()?;
    let line = String::from_utf8_lossy(line);
    let mut words = line.split_whitespace();
    let program = words.next()?;
    let name = match program.ends_with("/env") {
        true => words.find(|word| !word.starts_with('-') && !word.contains('=')),
        false => None,
    };
    Some(name.unwrap_or(program).to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ModelPlace, ModelProgram};

    /// An entry counts for its own combination and for no neighbour of it.
    #[test]
    fn a_passed_combination_counts_only_as_a_whole() {
        let list = [PassedModelCombination {
            preset: Some(PresetKind::Claude),
            checked_version: Some("2.1.346"),
            server: ModelProgram::LlamaServer,
            server_version: "b13368",
            place: ModelPlace::ThisComputer,
        }];
        let ask = |preset, version, server, place| passed(&list, preset, version, server, place);
        let claude = Some(PresetKind::Claude);
        let version = Some("2.1.346");
        let llama = ModelProgram::LlamaServer;
        let here = ModelPlace::ThisComputer;
        assert_eq!(ask(claude, version, llama, here), Some(list[0]));
        for (preset, version, server, place) in [
            (Some(PresetKind::Codex), version, llama, here),
            (None, None, llama, here),
            (claude, Some("2.1.347"), llama, here),
            (claude, version, ModelProgram::Vllm, here),
            (claude, version, llama, ModelPlace::PrivateNetwork),
            (claude, version, llama, ModelPlace::Tailscale),
        ] {
            assert_eq!(ask(preset, version, server, place), None);
        }
    }

    /// Each entry can really be reached: with the version that is checked today, and only once.
    #[test]
    fn the_passed_list_fits_the_checked_versions() {
        for (at, entry) in PASSED_MODEL_COMBINATIONS.iter().enumerate() {
            assert_eq!(entry.checked_version, entry.preset.map(checked_version));
            let (server, place) = (entry.server, entry.place);
            let found = passed(
                PASSED_MODEL_COMBINATIONS,
                entry.preset,
                entry.checked_version,
                server,
                place,
            );
            assert_eq!(found, Some(*entry));
            assert!(!PASSED_MODEL_COMBINATIONS[..at].contains(entry));
        }
    }
}
