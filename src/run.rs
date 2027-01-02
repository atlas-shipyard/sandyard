//! `sandyard run`: the owner's side of a run, from the first look at the yard to the reason for
//! the end.
//!
//! **Nothing starts before every protection has passed.** The launcher holds the lock of the yard
//! meanwhile, and gives it to the service. From then on the service alone decides, and the
//! launcher shows what it says.

use std::cell::RefCell;
use std::fs::{self, File};
use std::io::{self, IsTerminal, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::attach::{self, DetachKeys};
use crate::budget::SLICE;
use crate::check::require_all_protections;
use crate::escape::escape_untrusted;
use crate::folders::{ensure_private_dir, refuse};
use crate::land::{already_landed, finish_locked};
use crate::log::{finish_run_log_with_cause, read_run_log};
use crate::presets::{
    PresetStartCheck, StartCheckHook, agent_program, apply_key_route_command,
    apply_model_route_command, check_preset_start, get_preset, has_sign_in,
};
use crate::printed;
use crate::project_settings::{self, ApprovedSettings, SETTINGS_FILE_NAME, launch_inputs};
use crate::publish::check_startup_ports;
use crate::push::apps::NoPushGrant;
use crate::report::after_a_run;
use crate::routes::{
    PresetKeyRoute, PresetModelRoute, RouteKind, RoutePlan, SkippedKey, plan_routes_of_start,
};
use crate::rules::{ExcludedServer, load_rules_of_a_start};
use crate::service::{
    clean_dead_runs, forget_yard_service, run_cleanup_role, service_is_active, service_result,
    start_yard_service, start_yard_service_with, stop_yard_service, write_start_spec,
};
use crate::starter::{self, plan_env_names_with};
use crate::terminal::{
    AfterBrokenInput, ChannelOutcome, Heard, ReadyState, StopLine,
    connect_launcher_channel_detachable, end_if_asked, handoff_yard_lock, hold_interrupts,
    wait_for_outcome, yard_has_stopped,
};
use crate::tools::{Owner, owner_with_tools};
use crate::types::{
    AllowedServer, CheckedDir, EffectiveRules, EndReason, LogEvent, MemoryCause, NonoAuditStatus,
    PresetKind, PresetSpec, ProjectIdentity, ProjectRules, PublishSpec, Refusal, RefusalKind,
    RunEnd, RunId, RunMode, RunOutcome, RunRequest, SandyardPaths, SandyardResult, ServiceSpec,
    SharedLimits, SupervisorStartSpec, Timestamp, YardId, YardLayout, YardLimits,
};
use crate::unattended::{detect_run_mode, logout_warning_beside, logout_warning_for_detached};
use crate::wall::read_only_places;
use crate::yards::{
    YardLock, acquire_fresh_yard, acquire_yard, cleanup_abandoned_temp_dirs, cleanup_test_folders,
    identify_project, name_in_commands, read_copy_metadata, refuse_home_as_project,
    refuse_own_place, yards_in_use, yards_not_ready,
};

pub(crate) mod preview;
pub(crate) mod texts;
pub(crate) mod throwaway;
pub(crate) use throwaway::Service;
use throwaway::Throwaway;

/// systemd gives a yard 15 seconds to end, and then 15 more to its cleanup.
/// A static, so that a test can wait for a shorter time. Nothing else changes it.
pub static END_SECS: AtomicU64 = AtomicU64::new(35);
/// How long the log may take to explain why the supervisor let go of a terminal. An attached one
/// hears only then that the run goes on.
const LET_GO_TIME: Duration = Duration::from_secs(3);

fn end_time() -> Duration {
    Duration::from_secs(END_SECS.load(Ordering::Relaxed))
}

fn failed(what: &str) -> impl Fn(io::Error) -> Refusal {
    move |e| {
        Refusal::new(
            RefusalKind::InternalError,
            format!("Could not {what}: {e}."),
        )
    }
}

/// A program waits for the run, and only its report counts. What is said to an owner names the project,
/// the yard and its servers, and none of that may reach such a program.
static NOBODY_READS: AtomicBool = AtomicBool::new(false);

pub(crate) fn set_nobody_reads(silent: bool) -> bool {
    NOBODY_READS.swap(silent, Ordering::Relaxed)
}

thread_local! {
    /// What this thread would have said to the owner, while [`keep_words`] runs.
    static KEPT: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// Does the work without a word, and returns what it would have said. Nobody may read the error output, and
/// work that lets a yard go must not wait for that.
pub(crate) fn keep_words<T>(work: impl FnOnce() -> T) -> (T, String) {
    KEPT.set(Some(String::new()));
    let done = work();
    (done, KEPT.take().unwrap_or_default())
}

/// Says something to the owner, who may be gone.
fn tell(text: &str) {
    if NOBODY_READS.load(Ordering::Relaxed) {
        return;
    }
    let is_kept = KEPT.with_borrow_mut(|kept| kept.as_mut().map(|kept| kept.push_str(text)));
    if is_kept.is_some() {
        return;
    }
    let _ = io::stderr().write_all(text.as_bytes());
}

fn warn(message: &str) {
    tell(&texts::warning(message));
}

/// Runs an agent preset or arbitrary command inside a yard.
///
/// [`RunOutcome::Refused`] means that the command has not run. An error (`Err`) usually means the
/// same, except when the yard ended before confirming the start (then the message says that the
/// command may have run).
pub fn run_command(paths: &SandyardPaths, request: RunRequest) -> SandyardResult<RunOutcome> {
    run_command_on_system(
        paths,
        request,
        Path::new("/etc/os-release"),
        crate::check::SystemFacts::current(),
    )
}

/// Runs [`run_command`] after the early non-`x86_64` system check, before any yard, sign-in or
/// probe is touched.
pub fn run_command_on_system(
    paths: &SandyardPaths,
    request: RunRequest,
    os_release: &Path,
    facts: crate::check::SystemFacts<'_>,
) -> SandyardResult<RunOutcome> {
    crate::check::require_early_system_support_with(os_release, facts)?;
    start_run(paths, request, None)
}

/// What a program knows that waits for a run, see [`wait_for_run`].
pub(crate) struct Waiting<'a> {
    /// As soon as the run has a name. A run that is refused before that has none.
    pub(crate) run: Option<RunId>,
    /// The yard chosen for this task, as soon as it is acquired.
    pub(crate) yard: Option<YardId>,
    /// The project chosen for this task, as soon as it is identified.
    pub(crate) project: Option<ProjectIdentity>,
    /// `HEAD` and all local branch tips of the copy before the command began. `None` when unknown.
    pub(crate) start_tips: Option<crate::offline::TaskStartTips>,
    /// The copy's verified state recorded under the yard lock before the command began.
    pub(crate) start_facts: Option<crate::siblings::Facts>,
    /// The copy's verified state recorded under the yard lock at the end of the run.
    pub(crate) stop_facts: Option<crate::siblings::Facts>,
    /// True when `RunOutcome::Finished` was reconstructed from the public log after losing the
    /// supervisor's live reply, rather than received directly from the supervisor.
    pub(crate) outcome_from_log: bool,
    /// The input could not be read before this program heard of the end. Then no end counts as a good one.
    pub(crate) input_failed: bool,
    /// Gets what the command prints, raw, with this run's ID and true for its errors.
    output: &'a mut dyn FnMut(&RunId, bool, &[u8]),
    /// Held until the report is written and flushed, so that a late signal does not end this
    /// program before delivery completes.
    line: Option<StopLine>,
}

impl<'a> Waiting<'a> {
    pub(crate) fn new(output: &'a mut dyn FnMut(&RunId, bool, &[u8])) -> Self {
        Self {
            run: None,
            yard: None,
            project: None,
            start_tips: None,
            start_facts: None,
            stop_facts: None,
            outcome_from_log: false,
            input_failed: false,
            output,
            line: None,
        }
    }

    /// Takes ownership of the active [`StopLine`] so the caller can keep signal protection in place
    /// after dropping `Waiting` (and its output closure) until the report is written and flushed.
    pub(crate) fn take_line(&mut self) -> Option<StopLine> {
        self.line.take()
    }

    /// Until this is called, a signal ends this program, as it ends `sandyard run`. From then on it is
    /// an order for the supervisor. That begins before any file of the run is written, so no signal
    /// leaves one behind.
    fn listen(&mut self) -> SandyardResult<()> {
        self.line = Some(StopLine::open()?);
        Ok(())
    }

    /// Only after [`Self::listen`].
    fn start_and_wait(
        &mut self,
        start: &SupervisorStartSpec,
        service: &ServiceSpec,
        lock: YardLock,
    ) -> SandyardResult<RunOutcome> {
        let no_line = || Refusal::new(RefusalKind::InternalError, "Nobody listens for a stop.");
        let line = self.line.as_mut().ok_or_else(no_line)?;
        // Only from the request on can a service have started, also when nobody answers. Before it, the
        // checks of the shared limit can still refuse the start.
        start_yard_service_with(service, || self.run = Some(start.run_id.clone()))?;
        let channel = line.hand_over(&service.socket_path, lock)?;
        let run_id = start.run_id.clone();
        let outcome = wait_for_outcome(channel, &mut |heard| match heard {
            Heard::StartCommit(commit) => {
                self.start_tips = crate::offline::TaskStartTips::parse(commit);
            }
            Heard::StartFacts(facts) => self.start_facts = Some(*facts),
            Heard::StopFacts(facts) => self.stop_facts = Some(*facts),
            Heard::InputFailed => self.input_failed = true,
            Heard::Started => (),
            Heard::Output { is_error, bytes } => (self.output)(&run_id, is_error, bytes),
        })?;
        self.input_failed |= line.input_lost();
        // The order to stop still has its own pipe. Wait for the end even if the output was cut.
        if let RunOutcome::Finished(end) = &outcome
            && end.reason == EndReason::SupervisorError
            && end.log_path.is_none()
        {
            let log = start.paths.run_log_path(&start.run_id);
            let goes_on =
                || service_result(&start.run_id).is_err_and(|e| e.kind == RefusalKind::YardRunning);
            while goes_on()
                && search_log(&log, Viewer::First, Duration::ZERO, || false)
                    .end
                    .is_none()
            {
                std::thread::sleep(Duration::from_millis(200));
            }
        }
        Ok(outcome)
    }
}

/// [`run_command`] for a program that waits: nothing is shown, the run has no terminal, and it stops
/// when this program is asked to end.
pub(crate) fn wait_for_run(
    paths: &SandyardPaths,
    request: RunRequest,
    waiting: &mut Waiting,
) -> SandyardResult<RunOutcome> {
    NOBODY_READS.store(true, Ordering::Relaxed);
    crate::check::require_early_system_support_with(
        Path::new("/etc/os-release"),
        crate::check::SystemFacts::current(),
    )?;
    start_run(paths, request, Some(waiting))
}

fn start_run(
    paths: &SandyardPaths,
    request: RunRequest,
    mut waiting: Option<&mut Waiting>,
) -> SandyardResult<RunOutcome> {
    let _guard = crate::upgrade::before(paths, crate::upgrade::Operation::Launch)?;
    let asked = Asked::read(paths, request)?;
    clean_up(paths);
    let (request, project) = (&asked.request, &asked.project);
    if let Some(waiting) = &mut waiting {
        waiting.project = Some(project.clone());
    }
    let (yard, rm) = (request.yard.as_ref(), request.options.rm);
    let (layout, lock) = match rm {
        true => acquire_fresh_yard(paths, project, request.preset)?,
        false => acquire_yard(paths, project, request.preset, yard)?,
    };
    if let Some(waiting) = &mut waiting {
        waiting.yard = Some(layout.yard_id.clone());
    }
    if layout.staging_dir.is_some() && yard.is_none() && !rm {
        let in_use = yards_in_use(paths, project, request.preset).unwrap_or_default();
        let not_ready = yards_not_ready(paths, project, request.preset, &layout.yard_id);
        let not_ready = not_ready.unwrap_or_default();
        tell(&texts::another_yard(&layout.yard_id, &in_use, &not_ready));
    }
    if layout.staging_dir.is_some()
        && !rm
        && let Some(moved) = crate::yards::yards_at_an_old_place(paths, project, None)
    {
        tell(&format!("{moved}\nThis start makes a new yard.\n"));
    }
    name_in_commands(paths, project, &layout.yard_id);
    printed::set_agent(request.preset);
    let kept = layout.clone();
    let explained = |refusal| with_next_step(with_old_copies(refusal, &kept));
    let ready = prepare(paths, asked, layout, &lock, waiting.is_some());
    let ready = ready.and_then(|ready| {
        let throwaway = rm.then(|| Throwaway::begin(&ready.start, &lock));
        Ok((ready, throwaway.transpose()?))
    });
    match ready {
        Ok((ready, throwaway)) => match launch(ready, lock, throwaway, waiting) {
            Ok(RunOutcome::Refused(refusal)) => Ok(RunOutcome::Refused(explained(refusal))),
            outcome => outcome.map_err(explained),
        },
        Err(refusal) => {
            // A new yard is only an empty folder so far.
            drop(lock);
            delete_unfinished_yards(paths);
            end_if_asked();
            Err(explained(refusal))
        }
    }
}

/// With too little room on the disk, the owner hears which old copies the yard keeps. The check before a
/// start names what is missing only in its message.
fn with_old_copies(refusal: Refusal, layout: &YardLayout) -> Refusal {
    let check = crate::types::ProbeKind::DiskReserve.to_string();
    match refusal.code == RefusalKind::DiskReserveLow.default_code()
        || refusal.message.contains(&check)
    {
        true => crate::checkpoint::name_kept(refusal, layout, None),
        false => refusal,
    }
}

/// What the same invocation would allow, from the configuration alone. Nothing is reserved,
/// created, repaired or started, and no service, helper or GitHub is asked: binding, sign-in,
/// programs, protections, capacity and the live service are left to the real start, which decides
/// everything again from its own reading. A plan is never input to a start.
///
/// The yard is chosen as a start would choose it now, see [`crate::yards::preview_yard`]. The
/// refusals are those of a real start with the same inputs.
pub fn plan_launch(paths: &SandyardPaths, request: RunRequest) -> SandyardResult<LaunchPlan> {
    plan_launch_on_system(
        paths,
        request,
        Path::new("/etc/os-release"),
        crate::check::SystemFacts::current(),
    )
}

/// Runs [`plan_launch`] with explicit `os-release` and host facts.
pub fn plan_launch_on_system(
    paths: &SandyardPaths,
    request: RunRequest,
    os_release: &Path,
    facts: crate::check::SystemFacts<'_>,
) -> SandyardResult<LaunchPlan> {
    crate::check::require_early_system_support_with(os_release, facts)?;
    let _guard = crate::upgrade::inspect(paths)?;
    let asked = Asked::read(paths, request)?;
    let request = &asked.request;
    let yard = request.yard.as_ref();
    let preview = crate::yards::preview_yard(
        paths,
        &asked.project,
        request.preset,
        yard,
        request.options.rm,
    )?;
    let layout = preview.layout.clone();
    let recovery_pending = preview.recovery_pending;
    // A yard that does not exist yet has no rules of its own. Its project still has exclusions.
    let rules = layout
        .staging_dir
        .is_none()
        .then_some(&*layout.yard_rules_file);
    // The lock of an existing yard goes as soon as its rules are read, so that a start at the same
    // time does not take the yard for busy.
    let mut plan = resolve(paths, &asked, &layout, rules, || drop(preview))?;
    plan.recovery_pending = recovery_pending;
    plan.sockets = crate::socket_wall::preview_on(plan.preset, os_release, facts.arch);
    // A start checks these last: the service the shared bounds, then the supervisor the ports.
    check_startup_ports(paths, &plan.ports)?;
    // Last, as a start does after the yard, the rules and the ports: the branch and the commit.
    let place = crate::safe_git::record_place(&asked.project)?;
    crate::copy::branch_and_commit(&place)?;
    Ok(plan)
}

/// What a start of this invocation would allow, as far as configuration decides it. Every public
/// field can be shown to the owner: names, servers, numbers and folders. What can hold a value
/// (the variables, the placeholders of key routes, the command and its arguments) stays private
/// and is only for the real start.
pub struct LaunchPlan {
    pub yard_id: YardId,
    /// The yard does not exist yet: a start makes it with this name, unless another start or a
    /// recovery takes the name first.
    pub new_yard: bool,
    /// A start may first finish or remove a yard that an earlier start left unfinished, and that
    /// can change the choice.
    pub recovery_pending: bool,
    /// The checksum of the approved settings of the project, if they take part.
    pub settings_digest: Option<String>,
    /// `None`: the raw command after `--`.
    pub preset: Option<PresetKind>,
    /// Only the filter checks names, see `--live`.
    pub live: bool,
    /// The socket-file wall that `preview_on` expects for this system and kernel. Only a real
    /// start confirms this.
    pub sockets: crate::socket_wall::SocketWall,
    /// The servers that the yard reaches directly, after exclusions and key routes.
    pub allowed_servers: Vec<AllowedServer>,
    /// What the owner's exclusions took off the list.
    pub excluded: Vec<ExcludedServer>,
    /// `(key name, server)` of each key route.
    pub key_routes: Vec<(String, AllowedServer)>,
    /// `(key name, what is said of it)` for the routes whose key no request can use.
    unusable_keys: Vec<(String, String)>,
    /// The active `--model-server` route metadata, if this invocation names one.
    pub model_route: Option<PresetModelRoute>,
    /// `sandyard push on` gives this run a route for pushing.
    pub push: bool,
    /// The run has the route for pull requests.
    pub pulls: bool,
    /// Pushing is on for the project, but its GitHub App has no grant for it.
    pub push_without_grant: Option<NoPushGrant>,
    /// What each name of `--skip-key` does in this run.
    pub skipped_keys: Vec<(String, SkippedKey)>,
    pub limits: YardLimits,
    /// Free disk space below which a yard stops.
    pub disk_reserve_bytes: u64,
    /// The bounds that all yards share, always there in a plan. Whether this run fits is decided
    /// at the start.
    pub shared_limits: Option<SharedLimits>,
    /// `(folder of the owner, place in the yard)` of each `--read-only` folder.
    pub read_only: Vec<(PathBuf, PathBuf)>,
    /// The names of everything that the command finds in its environment.
    pub variables: Vec<String>,
    /// The names of the variables of the settings and of `-e`, in that order.
    pub given_variables: Vec<String>,
    /// How many of `given_variables` are the settings'.
    pub settings_variables: usize,
    /// The names of the variables of the routes: of the keys, and of pull requests.
    pub route_variables: Vec<String>,
    /// The requested port mappings. Whether a host port is free is decided at the start.
    pub ports: Vec<PublishSpec>,
    /// The line of a start about the exclusions.
    pub excluded_notice: Option<String>,
    /// Why the yard gets less memory than requested, if it does.
    memory_notice: Option<String>,
    cpu_notices: Vec<String>,
    effective_rules: EffectiveRules,
    routes: RoutePlan,
    given: Vec<(String, String)>,
    /// The preset's program stands first by its bare name, until the start finds it.
    command: Vec<String>,
    owner: Owner,
    tool_dirs: Vec<CheckedDir>,
}

impl LaunchPlan {
    /// What a start says before anything else.
    fn warnings(&self) -> Vec<String> {
        let skipped = self.skipped_keys.iter();
        let mut all: Vec<_> = skipped
            .map(|(key, skipped)| texts::key_skipped(key, skipped))
            .collect();
        all.extend(self.memory_notice.iter().chain(&self.cpu_notices).cloned());
        if self.push {
            all.extend(crate::push::github::branch_name_warning(&self.yard_id));
        }
        if let Some(no_grant) = &self.push_without_grant {
            all.push(texts::push_without_grant(
                no_grant.app_id,
                no_grant.has_record,
            ));
        }
        all
    }
}

impl std::fmt::Debug for LaunchPlan {
    /// Only what can be shown.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LaunchPlan")
            .field("yard_id", &self.yard_id)
            .field("new_yard", &self.new_yard)
            .field("recovery_pending", &self.recovery_pending)
            .field("settings_digest", &self.settings_digest)
            .field("preset", &self.preset)
            .field("live", &self.live)
            .field("allowed_servers", &self.allowed_servers)
            .field("excluded", &self.excluded)
            .field("key_routes", &self.key_routes)
            .field("model_route", &self.model_route)
            .field("push", &self.push)
            .field("pulls", &self.pulls)
            .field("push_without_grant", &self.push_without_grant)
            .field("skipped_keys", &self.skipped_keys)
            .field("limits", &self.limits)
            .field("disk_reserve_bytes", &self.disk_reserve_bytes)
            .field("shared_limits", &self.shared_limits)
            .field("read_only", &self.read_only)
            .field("variables", &self.variables)
            .field("given_variables", &self.given_variables)
            .field("settings_variables", &self.settings_variables)
            .field("route_variables", &self.route_variables)
            .field("ports", &self.ports)
            .field("excluded_notice", &self.excluded_notice)
            .finish_non_exhaustive()
    }
}

/// The configuration part of a start, shared by [`plan_launch`] and the real start. `rules` is the
/// yard's rules file, or `None` for a yard that does not exist yet. `rules_read` is called as soon
/// as nothing of the yard is read any more. Nothing here prints, writes, reserves or contacts
/// anything.
fn resolve(
    paths: &SandyardPaths,
    asked: &Asked,
    layout: &YardLayout,
    rules: Option<&Path>,
    rules_read: impl FnOnce(),
) -> SandyardResult<LaunchPlan> {
    let Asked {
        request,
        settings,
        project,
        preset,
        ..
    } = asked;
    let options = &request.options;
    // With `--model-server`, all own cloud and sign-in servers of the preset stay closed: do not
    // seed them from `preset.default_servers` or treat prior denials on them as blocking.
    let rules_preset = options
        .model_server
        .is_none()
        .then_some(preset.as_ref())
        .flatten();
    let (mut effective_rules, excluded) = load_rules_of_a_start(
        paths,
        rules,
        rules_preset,
        &settings.rules,
        &request.overrides,
        project,
        &options.skip_key,
    )?;
    effective_rules.preset = preset.as_ref().map(|p| p.kind);
    rules_read();
    let shared = crate::budget::limits(&effective_rules.rules)?;
    let cpu = effective_rules.rules.limits.cpu_quota_percent;
    let small = texts::small_cpus(cpu, crate::budget::harmless_yard_cpu()?);
    let cpu_notices = texts::shared_cpus_not_used(&effective_rules.rules, &shared)
        .into_iter()
        .chain(small)
        .collect();
    let limits = &mut effective_rules.rules.limits;
    let mut memory_notice = None;
    if options.guarantee_memory {
        if limits.memory_bytes > shared.max_memory_bytes {
            return Err(Refusal::new(
                RefusalKind::SharedLimitExceeded,
                format!(
                    "This yard asks for {} guaranteed, but all yards together may use only {}.",
                    crate::types::shown_bytes(limits.memory_bytes),
                    crate::types::shown_bytes(shared.max_memory_bytes)
                ),
            )
            .with_hint("Give it less memory with --memory, or leave out --guarantee-memory."));
        }
    } else {
        let most = crate::types::most_of_one_yard(shared.max_memory_bytes);
        if limits.memory_bytes > most {
            memory_notice = Some(texts::memory_capped(
                limits.memory_bytes,
                shared.max_memory_bytes,
                most,
            ));
            limits.memory_bytes = most;
        }
    }
    limits.guaranteed_memory_bytes = Some(if options.guarantee_memory {
        limits.memory_bytes
    } else {
        shared.part_of(limits.memory_bytes)
    });
    effective_rules.checksum_sha256 =
        crate::rules::checksum_effective_rules(&effective_rules.rules)?;
    let is_new = layout.staging_dir.is_some();
    // The same plan as the supervisor's, so that the list shown is the one that the starter takes.
    let routes = plan_routes_of_start(
        paths,
        project,
        &layout.yard_id,
        &effective_rules.rules,
        preset.as_ref().map(|p| p.kind),
        &options.skip_key,
        is_new,
        options.model_server.as_deref(),
        options.model.as_deref(),
    )?;
    let push_without_grant = match routes.pushing_target {
        Some(_) => None,
        None => crate::push::apps::push_without_grant_for_start(
            paths,
            project,
            &layout.yard_id,
            is_new,
        )?,
    };
    let (owner, tool_dirs) = owner_with_tools(paths, &effective_rules.rules, rules, Some(project))?;
    let read_only = read_only_folders(&request.read_only, &owner, project)?;
    let given = given_variables(&request.env)?;
    let mut command = Vec::new();
    if let Some(preset) = preset {
        command.extend_from_slice(&preset.command);
        if let Some(model) = routes.model_route() {
            if let Some(model_id) = model.selected_model.as_deref() {
                apply_model_route_command(preset.kind, &mut command, &model.url, model_id)?;
            }
        } else if let Some(key) = routes.preset_key() {
            apply_key_route_command(preset.kind, &mut command, key)?;
            if preset.kind == crate::types::PresetKind::Omp {
                crate::presets::omp::select_model(&mut command, &request.command);
            }
        }
    }
    command.extend_from_slice(&request.command);
    // The names of `-e` stand in this list too. `given_lines` names them again, with their values.
    let variables = plan_env_names_with(preset.as_ref(), false, &routes.variables, &given)?;
    let allowed_servers = routes.without_bound(&effective_rules.rules.allowed_servers);
    let key_routes: Vec<(String, AllowedServer)> = routes
        .routes
        .iter()
        .filter_map(|route| match &route.kind {
            RouteKind::Key {
                key, host, port, ..
            } => Some((
                key.clone(),
                AllowedServer {
                    host: host.clone(),
                    port: *port,
                },
            )),
            _ => None,
        })
        .collect();
    let (unusable_keys, skipped_keys) =
        unusable_keys(paths, project, &key_routes, &routes.skipped)?;
    let pulls = routes
        .routes
        .iter()
        .any(|route| matches!(route.kind, RouteKind::Pulls(_)));
    let places = read_only_places(&read_only);
    Ok(LaunchPlan {
        yard_id: layout.yard_id.clone(),
        new_yard: is_new,
        recovery_pending: false,
        settings_digest: settings.digest.clone(),
        preset: preset.as_ref().map(|p| p.kind),
        live: request.live,
        sockets: crate::socket_wall::SocketWall::Blocked(crate::socket_wall::WhyBlocked::NotTried),
        allowed_servers,
        excluded_notice: crate::rules::start_notice(
            &excluded,
            &usable(&key_routes, &unusable_keys),
        ),
        excluded,
        key_routes,
        unusable_keys,
        model_route: routes.model_route().cloned(),
        push: routes.pushing_target.is_some(),
        pulls,
        push_without_grant,
        skipped_keys,
        memory_notice,
        cpu_notices,
        limits: effective_rules.rules.limits.clone(),
        disk_reserve_bytes: effective_rules.rules.disk_reserve_bytes,
        shared_limits: Some(shared),
        read_only: read_only.iter().cloned().zip(places).collect(),
        given_variables: given.iter().map(|(name, _)| name.clone()).collect(),
        settings_variables: settings.variables,
        route_variables: routes.variables.iter().map(|(n, _)| n.clone()).collect(),
        variables,
        ports: options.publish.clone(),
        effective_rules,
        routes,
        given,
        command,
        owner,
        tool_dirs,
    })
}

/// `(key name, what is said of it)`.
type UnusableKeys = Vec<(String, String)>;

/// The keys of `key_routes` that no request can use, each with what is said of it in place of a
/// line that says it serves; and `skipped` without the claim that such a key serves a server.
fn unusable_keys(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    key_routes: &[(String, AllowedServer)],
    skipped: &[(String, SkippedKey)],
) -> SandyardResult<(UnusableKeys, Vec<(String, SkippedKey)>)> {
    if key_routes.is_empty() {
        return Ok((Vec::new(), skipped.to_vec()));
    }
    let names: Vec<&str> = key_routes.iter().map(|(name, _)| name.as_str()).collect();
    let lines: UnusableKeys = crate::keys::unusable_keys(paths, &names, &project.worktree_root)?
        .into_iter()
        .filter_map(|key| {
            let (_, server) = key_routes.iter().find(|(name, _)| *name == key.name)?;
            let server = match server.port {
                443 => server.host.clone(),
                _ => server.to_string(),
            };
            let line = texts::key_unusable(&key, &server);
            Some((key.name, line))
        })
        .collect();
    let skipped = skipped
        .iter()
        .map(|(name, what)| {
            let what = match what {
                SkippedKey::Others(server, others) => {
                    let mut others = others.clone();
                    others.retain(|other| !lines.iter().any(|(name, _)| name == other));
                    match others.is_empty() {
                        true => SkippedKey::NoUsable(server.clone()),
                        false => SkippedKey::Others(server.clone(), others),
                    }
                }
                other => other.clone(),
            };
            (name.clone(), what)
        })
        .collect();
    Ok((lines, skipped))
}

/// `key_routes` without those whose key no request can use.
fn usable(
    key_routes: &[(String, AllowedServer)],
    unusable: &[(String, String)],
) -> Vec<(String, AllowedServer)> {
    let mut routes = key_routes.to_vec();
    routes.retain(|(key, _)| !unusable.iter().any(|(name, _)| name == key));
    routes
}

/// What of a start comes from the approved settings of the project, next to what
/// [`with_settings`] has put into the request.
#[derive(Debug, Default)]
struct FromSettings {
    rules: ProjectRules,
    /// How many of the variables in the request are the project's. They stand before the others.
    variables: usize,
    digest: Option<String>,
}

/// The request as the command line and the approved settings of the project make it together.
fn with_settings(
    request: RunRequest,
    approved: Option<&ApprovedSettings>,
) -> SandyardResult<(RunRequest, FromSettings)> {
    let inputs = launch_inputs(&request, approved);
    let variables = inputs.env.len() - request.env.len();
    if variables > 0 && inputs.env.len() > MAX_GIVEN {
        let (typed, all) = (request.env.len(), inputs.env.len());
        let message = format!(
            "The variables of {SETTINGS_FILE_NAME} ({variables}) and of `-e` ({typed}) are {all} \
             together, and a run can have at most {MAX_GIVEN}."
        );
        return Err(Refusal::new(RefusalKind::InvalidCommand, message));
    }
    let settings = FromSettings {
        rules: inputs.rules,
        variables,
        digest: inputs.settings_digest,
    };
    let options = crate::types::RunOptions {
        publish: inputs.publish,
        ..request.options
    };
    let request = RunRequest {
        options,
        preset: inputs.preset,
        env: inputs.env,
        live: inputs.live,
        ..request
    };
    Ok((request, settings))
}

/// Most refusals know better what helps.
fn with_next_step(refusal: Refusal) -> Refusal {
    match refusal.hint {
        None => refusal.with_hint(texts::TRY_AGAIN),
        Some(_) => refusal,
    }
}

/// Puts away what runs have left that ended without their launcher. Nothing here stops a start.
pub(crate) fn clean_up(paths: &SandyardPaths) {
    clean_up_quietly(paths);
    // It tells of each such run once, so it waits for a command whose owner reads that.
    if !NOBODY_READS.load(Ordering::Relaxed) {
        throwaway::tell_of_lost_runs(paths);
    }
}

/// The same without the one reminder of a yard that stayed, for `result`: a tool can read its output
/// and throw away what it says beside.
pub(crate) fn clean_up_quietly(paths: &SandyardPaths) {
    match clean_dead_runs(paths) {
        Ok(sweep) => {
            for run in sweep.cleaned {
                add_last_line(
                    paths,
                    &run.run_id,
                    run.result
                        .and_then(|r| r.reason.map(|reason| (reason, r.memory_cause))),
                );
            }
            sweep.problems.iter().for_each(|problem| warn(problem));
        }
        Err(e) => warn(&e.message),
    }
    delete_unfinished_yards(paths);
    delete_test_folders(paths);
}

fn delete_unfinished_yards(paths: &SandyardPaths) {
    if let Err(e) = cleanup_abandoned_temp_dirs(paths) {
        warn(&e.message);
    }
}

/// Most of them go with the record of their run. A restart of the computer takes that away, and an
/// older Sandyard cleans it up without the folder.
fn delete_test_folders(paths: &SandyardPaths) {
    if let Err(e) = cleanup_test_folders(paths) {
        warn(&e.message);
    }
}

/// A run that was killed early has no log, and one that ended by itself has its last line.
pub(crate) fn add_last_line(
    paths: &SandyardPaths,
    run: &RunId,
    reason: Option<(EndReason, Option<MemoryCause>)>,
) {
    if fs::symlink_metadata(paths.run_log_path(run)).is_ok() {
        let (reason, cause) = reason.unwrap_or((EndReason::SupervisorError, None));
        if let Err(e) = finish_run_log_with_cause(paths, run, reason, cause, None, None) {
            warn(&texts::no_last_line(run, &e.message));
        }
    }
}

/// What the owner asks for, read from the command line and the settings of the project, once per
/// invocation.
struct Asked {
    request: RunRequest,
    settings: FromSettings,
    detach_keys: DetachKeys,
    project: ProjectIdentity,
    preset: Option<PresetSpec>,
}

impl Asked {
    /// The checks of the options, the project and its approved settings that a preview and a
    /// start share. Nothing is made on disk.
    fn read(paths: &SandyardPaths, request: RunRequest) -> SandyardResult<Self> {
        let detach_keys = DetachKeys::parse_or_default(request.detach_keys.as_deref())?;
        // Before the first file is made. `resolve` reads the same list again, and then also
        // knows the names that the preset and the routes set.
        given_variables(&request.env)?;
        let project = identify_project(&request.project_dir)?;
        refuse_own_place(paths, &project)?;
        refuse_home_as_project(paths, &project)?;
        // Git's objects/info/alternates must name this folder on one line at handover.
        if project
            .git_common_dir
            .as_os_str()
            .as_bytes()
            .iter()
            .any(|b| matches!(b, b'\r' | b'\n'))
        {
            return Err(Refusal::new(
                RefusalKind::UnsupportedProject,
                "Git cannot lend objects for diff and land from this project path.",
            )
            .with_hint("Use a project path without line breaks."));
        }
        // The one look at the settings of the project. What it finds holds for the whole run.
        let approved = project_settings::capture(paths, &project)?;
        let (request, settings) = with_settings(request, approved.as_ref())?;
        if request.preset.is_none() && request.command.is_empty() {
            return Err(texts::nothing_to_run());
        }
        let preset = request.preset.map(get_preset).transpose()?;
        if request.options.rm && (request.yard.is_some() || request.resolve) {
            return Err(refuse("`--rm` always takes a new yard."));
        }
        Ok(Self {
            request,
            settings,
            detach_keys,
            project,
            preset,
        })
    }
}

/// A start that nothing has refused, and what only its message needs.
struct Ready {
    start: SupervisorStartSpec,
    /// How many of the variables come from the project's settings, see [`FromSettings`].
    settings_variables: usize,
    detach_keys: DetachKeys,
    has_sign_in: bool,
    preset_key: Option<PresetKeyRoute>,
    model_route: Option<PresetModelRoute>,
    /// All active key routes `(key_name, target_server)` for the start message.
    key_routes: Vec<(String, AllowedServer)>,
    unusable_keys: UnusableKeys,
    /// Whether the GitHub push route (`sandyard push on`) is active for this run.
    push_route: bool,
    /// The run's allowed servers after removing any closed by a route (`F69`/`F78`), matching
    /// what nono and the filter actually allow.
    allowed_servers: Vec<AllowedServer>,
    /// The names of everything that the command finds in its environment.
    variables: Vec<String>,
    /// About another program of the same name, see [`crate::presets::passed_over`].
    other_program: Option<String>,
    /// Warning when the agent program leads into a Git project where agents work.
    program_warning: Option<String>,
    /// What the owner's exclusions took off the list.
    excluded: Vec<ExcludedServer>,
    /// What the owner has to know before the run starts, if a logout would end it.
    logout_warning: Option<String>,
}

/// A different yard could be free by the time the owner copies the retry.
pub(crate) fn resolve_in(mut command: String, asked: Option<&YardId>, chosen: &YardId) -> String {
    if asked.is_none()
        && let Some(prefix) = ["sandyard run --resolve ", "sandyard task --resolve "]
            .into_iter()
            .find(|&prefix| command.starts_with(prefix))
    {
        command.insert_str(prefix.len(), &format!("--yard={chosen} "));
    }
    command
}

/// Everything that can refuse the start before there is a service. The strict check comes last,
/// because the other answers are quicker.
fn prepare(
    paths: &SandyardPaths,
    asked: Asked,
    layout: YardLayout,
    lock: &YardLock,
    is_waited_for: bool,
) -> SandyardResult<Ready> {
    // If an earlier `land` ended before its note, the note comes before anything else looks at the
    // copy. A new yard has no copy, and neither has another worktree in an old one.
    if layout.copy_meta_file.symlink_metadata().is_ok()
        && let Some(there) = finish_locked(&layout, lock)?
    {
        tell(&already_landed(&there));
    }
    let plan = resolve(paths, &asked, &layout, Some(&layout.yard_rules_file), || ())?;
    let Asked {
        request,
        settings,
        detach_keys,
        project,
        preset,
    } = asked;
    for warning in plan.warnings() {
        warn(&warning);
    }
    let LaunchPlan {
        allowed_servers,
        key_routes,
        unusable_keys,
        model_route,
        push: push_route,
        variables,
        excluded,
        effective_rules,
        routes,
        given,
        mut command,
        owner,
        tool_dirs,
        read_only,
        ..
    } = plan;
    let mut other_program = None;
    let mut program_warning = None;
    if let Some(preset) = &preset {
        let program = agent_program(preset, &tool_dirs, &owner)?;
        other_program = program.other;
        program_warning = program.warning;
        command[0] = program.path;
    }
    let read_only = read_only.into_iter().map(|(folder, _)| folder).collect();

    let terminals = [
        io::stdin().is_terminal(),
        io::stdout().is_terminal(),
        io::stderr().is_terminal(),
    ];
    // An agent can be answered only when its input and its output are the terminal.
    let has_tty = !is_waited_for && terminals.iter().all(|t| *t);
    let mode = match is_waited_for {
        true => RunMode::WaitedFor,
        false => detect_run_mode(request.unattended_flag, terminals.contains(&true)),
    };
    let signed_in = check_preset_start_and_sign_in(
        paths,
        preset.as_ref(),
        &layout,
        request.yard.is_some(),
        has_tty,
        &routes,
        check_preset_start,
    )
    .map_err(|refusal| match refusal.kind {
        RefusalKind::SignInRequired if request.options.rm => refusal.with_hint(texts::RM_SIGN_IN),
        _ => refusal,
    })?;

    let preset_key = routes.preset_key().cloned();
    let (_, logout_warning) = logout_warning_beside(mode, || {
        require_all_protections(paths, Some(&effective_rules.rules))
    })?;
    let run_id = new_run_id(paths)?;
    let resolve_command = resolve_in(
        request.resolve_command,
        request.yard.as_ref(),
        &layout.yard_id,
    );
    let start = SupervisorStartSpec {
        access: crate::types::StartAccess {
            skip_keys: request.options.skip_key.clone(),
            routes: routes.told(),
            publish: request.options.publish.clone(),
            rm: request.options.rm,
            settings_digest: settings.digest,
            project_servers: settings.rules.servers,
            model_server: request.options.model_server.clone(),
            model: request.options.model.clone(),
        },
        socket_path: paths.run_socket_path(&run_id),
        run_id,
        paths: paths.clone(),
        project,
        layout,
        effective_rules,
        preset,
        command,
        mode,
        has_tty,
        resolve: request.resolve,
        resolve_command,
        place: printed::place(),
        live: request.live,
        read_only,
        env: given,
    };
    Ok(Ready {
        start,
        settings_variables: settings.variables,
        detach_keys,
        has_sign_in: signed_in,
        preset_key,
        model_route,
        excluded,
        key_routes,
        unusable_keys,
        push_route,
        allowed_servers,
        variables,
        other_program,
        program_warning,
        logout_warning,
    })
}

/// Runs the preset's pre-start check hook and enforces the non-TTY subscription sign-in refusal
/// when no key route serves the preset.
fn check_preset_start_and_sign_in(
    paths: &SandyardPaths,
    preset: Option<&PresetSpec>,
    layout: &YardLayout,
    is_explicit_yard: bool,
    has_tty: bool,
    routes: &RoutePlan,
    start_check: StartCheckHook,
) -> SandyardResult<bool> {
    let Some(preset) = preset else {
        return Ok(true);
    };
    let signed_in = has_sign_in(preset, &layout.yard_home)?;
    let check = PresetStartCheck {
        paths,
        preset,
        yard_id: &layout.yard_id,
        yard_home: &layout.yard_home,
        has_sign_in: signed_in,
        routes,
    };
    start_check(&check)?;
    if preset.kind != crate::types::PresetKind::Omp
        && !signed_in
        && routes.preset_key().is_none()
        && routes.model_route().is_none()
        && !has_tty
    {
        return Err(texts::no_sign_in(
            preset,
            &layout.yard_id,
            is_explicit_yard,
            &routes.skipped,
        ));
    }
    Ok(signed_in)
}

// ---------------------------------------------------------------------------
// `-e NAME=VALUE`
// ---------------------------------------------------------------------------

/// How many variables `-e` can give, and how long a name and a value can be. Names and values
/// stand in the command line of bubblewrap, so there is a limit.
const MAX_GIVEN: usize = 32;
const MAX_NAME: usize = 128;
const MAX_VALUE: usize = 4096;
/// Part of an argument that a refusal may show.
const SHOWN: usize = 64;

/// One kind of name that `-e` refuses. A name is compared in upper case, so `npm_config_x` and
/// `NPM_CONFIG_X` are the same name here.
struct RefusedNames {
    /// Why, as the end of the sentence "The variable X cannot be given with -e: it ...".
    why: &'static str,
    exact: &'static [&'static str],
    prefixes: &'static [&'static str],
}

impl RefusedNames {
    fn includes(&self, upper: &str) -> bool {
        self.exact.contains(&upper) || self.prefixes.iter().any(|prefix| upper.starts_with(prefix))
    }
}

// Sandyard reserves the whole prefix. Only some of these names are in nono's list.
const ONE_PASSWORD: RefusedNames = RefusedNames {
    why: "names starting with OP_ belong to 1Password",
    exact: &[],
    prefixes: &["OP_"],
};
// A preview can give this advice without repeating anything the owner typed.
const ONE_PASSWORD_HINT: &str =
    "Leave out all OP_ variables. Your 1Password sign-in must never go into a yard.";

const REFUSED_NAMES: &[RefusedNames] = &[
    RefusedNames {
        why: "it changes how programs are loaded and started (the dynamic loader, plugins and \
              modules of libraries, locale, name lookup and memory allocator settings)",
        exact: &[
            "GCONV_PATH",
            "GLIBC_TUNABLES",
            "LOCPATH",
            "NLSPATH",
            "HOSTALIASES",
            "RES_OPTIONS",
            "LOCALDOMAIN",
            "TZDIR",
            "LD",
            "GETCONF_DIR",
            "RESOLV_HOST_CONF",
            "GTK_MODULES",
            "GTK_PATH",
            "GIO_MODULE_DIR",
            "GIO_EXTRA_MODULES",
            "QT_PLUGIN_PATH",
            "QT_QPA_PLATFORM_PLUGIN_PATH",
            "QML_IMPORT_PATH",
            "QML2_IMPORT_PATH",
        ],
        prefixes: &["LD_", "DYLD_", "MALLOC_"],
    },
    RefusedNames {
        why: "it changes how a shell starts or what a shell runs",
        exact: &[
            "ENV",
            "PROMPT_COMMAND",
            "PS0",
            "PS1",
            "PS2",
            "PS3",
            "PS4",
            "ZDOTDIR",
            "SHELLOPTS",
            "BASHOPTS",
            "CDPATH",
            "IFS",
            "FPATH",
            "GLOBIGNORE",
            "HISTFILE",
            "INPUTRC",
            "PWD",
            "OLDPWD",
            "SHLVL",
            "_",
            "TMOUT",
        ],
        prefixes: &["BASH_"],
    },
    RefusedNames {
        why: "it names or changes a program that other programs start (editor, pager, browser, \
              git, ssh, rsync)",
        exact: &[
            "EDITOR",
            "VISUAL",
            "PAGER",
            "MANPAGER",
            "SUDO_ASKPASS",
            "ASKPASS",
            "GH_EDITOR",
            "GH_PAGER",
            "GH_BROWSER",
            "GH_PATH",
            "RSYNC_RSH",
            "RSYNC_CONNECT_PROG",
            "EXINIT",
            "VIMINIT",
            "VIM",
            "VIMRUNTIME",
        ],
        prefixes: &["LESS", "GIT_", "SSH_", "GPG_"],
    },
    RefusedNames {
        why: "it changes how an interpreter, a runtime or a build tool loads code or starts \
              (Node, Python, Perl, Ruby, Java, Lua, PHP, Go, Rust, .NET, Erlang, R and the \
              package managers)",
        exact: &[
            "NODE_OPTIONS",
            "NODE_PATH",
            "NODE_PRESERVE_SYMLINKS",
            "NODE_PRESERVE_SYMLINKS_MAIN",
            "NODE_COMPILE_CACHE",
            "NPM_EXECPATH",
            "NPM_NODE_EXECPATH",
            "NODE_REPL_EXTERNAL_MODULE",
            "PYTHONPATH",
            "PYTHONSTARTUP",
            "PYTHONHOME",
            "PYTHONINSPECT",
            "PYTHONUSERBASE",
            "PYTHONEXECUTABLE",
            "PYTHONBREAKPOINT",
            "PYTHONPYCACHEPREFIX",
            "PYTHONPLATLIBDIR",
            "PYTHONSAFEPATH",
            "JAVA_HOME",
            "JAVA_TOOL_OPTIONS",
            "JDK_JAVA_OPTIONS",
            "CLASSPATH",
            "DOTNET_STARTUP_HOOKS",
            "DOTNET_ADDITIONAL_DEPS",
            "DOTNET_SHARED_STORE",
            "ERL_FLAGS",
            "ERL_AFLAGS",
            "ERL_ZFLAGS",
            "ERL_LIBS",
            "ELIXIR_ERL_OPTIONS",
            "R_PROFILE",
            "R_PROFILE_USER",
            "R_ENVIRON",
            "R_ENVIRON_USER",
            "R_LIBS",
            "R_LIBS_USER",
            "R_LIBS_SITE",
            "PHPRC",
            "PHP_INI_SCAN_DIR",
            "GOFLAGS",
            "GOROOT",
            "GOPATH",
            "GOBIN",
            "GOENV",
            "GOPROXY",
            "GOTOOLCHAIN",
            "GOCACHEPROG",
            "GOPRIVATE",
            "GONOSUMDB",
            "GOINSECURE",
            "GOFIPS140",
            "RUSTFLAGS",
            "RUSTC",
            "RUSTDOC",
            "RUSTDOCFLAGS",
            "MAKEFLAGS",
            "MAKEFILES",
            "CONDARC",
        ],
        prefixes: &[
            "PERL",
            "RUBY",
            "LUA_",
            "CORECLR_",
            "COR_PROFILER",
            "COR_ENABLE_",
            "GEM_",
            "BUNDLE_",
            "_JAVA",
            "NPM_CONFIG_",
            "YARN_",
            "PNPM_",
            "BUN_",
            "DENO_",
            "PIP_",
            "UV_",
            "CARGO_",
            "RUSTC_",
            "RUSTUP_",
            "CGO_",
            "COMPOSER_",
            "POETRY_",
            "PIXI_",
            "CONDA_",
            "RATTLER_",
            "ANACONDA_",
        ],
    },
    RefusedNames {
        why: "it changes the proxy, the certificates or the encryption settings that Sandyard \
              sets for the yard",
        exact: &[
            "SSLKEYLOGFILE",
            "PYTHONHTTPSVERIFY",
            "PGSSLCERT",
            "PGSSLKEY",
            "PGSSLROOTCERT",
        ],
        prefixes: &[
            "SSL_",
            "TLS_",
            "CURL_",
            "OPENSSL_",
            "NODE_TLS_",
            "NODE_EXTRA_CA_",
        ],
    },
    RefusedNames {
        why: "it points a program at a server, a socket or sign-ins that the yard does not give it",
        exact: &[
            "GNUPGHOME",
            "NETRC",
            "PGPASSFILE",
            "GOAUTH",
            "GH_HOST",
            "GH_CONFIG_DIR",
            "DISPLAY",
            "WAYLAND_DISPLAY",
            "XAUTHORITY",
            "KUBECONFIG",
            "DOCKER_HOST",
            "DOCKER_CONFIG",
            "DOCKER_CONTEXT",
        ],
        prefixes: &["DBUS_"],
    },
    RefusedNames {
        why: "it is a setting of an agent that Sandyard manages (sign-in, address, telemetry, \
              updates), and a change could send the agent's traffic elsewhere",
        exact: &[
            "DISABLE_TELEMETRY",
            "DISABLE_ERROR_REPORTING",
            "DISABLE_UPDATES",
            "DISABLE_AUTOUPDATER",
            "ENABLE_CLAUDEAI_MCP_SERVERS",
            // OMP's provider and local discovery addresses outside the PI_* family.
            "AIAND_BASE_URL",
            "BIFROST_BASE_URL",
            "FIRECRAWL_BASE_URL",
            "FUGU_BASE_URL",
            "LITELLM_BASE_URL",
            "LLAMA_CPP_BASE_URL",
            "LM_STUDIO_BASE_URL",
            "MODAL_BASE_URL",
            "MOONSHOT_BASE_URL",
            "OLLAMA_BASE_URL",
            "OLLAMA_HOST",
            "OTARI_BASE_URL",
            "SAKANA_BASE_URL",
            "TYPESAFE_BASE_URL",
        ],
        prefixes: &[
            "CLAUDE",
            "ANTHROPIC",
            "CODEX",
            "OPENAI",
            "GROK",
            "XAI_",
            "OPENCODE",
            "OMP_",
            "PI_",
            "OTEL_",
            "GEMINI",
            "GOOGLE_API",
            "GOOGLE_GEMINI_",
            "GOOGLE_GENAI_",
            "GOOGLE_VERTEX_",
            "AZURE_OPENAI_",
            "XDG_",
        ],
    },
];

/// The names that nono drops from the environment of every yard, also when its profile lets them
/// through: `is_dangerous_env_var` in `exec_strategy/env_sanitization.rs` of nono 0.83.0. A yard
/// started with one of them would lack it, and the starter would refuse the start with a list of
/// names that differ. So `-e` refuses them first. Most are refused by [`REFUSED_NAMES`] too, with
/// their own reason. Read for the programs with [`NONO_DROPS_READ_FOR`].
const NONO_DROPS: RefusedNames = RefusedNames {
    why: "nono, which starts every yard, drops it from the environment of the yard, so the agent \
          would never get it",
    exact: &[
        "BASH_ENV",
        "ENV",
        "CDPATH",
        "GLOBIGNORE",
        "PROMPT_COMMAND",
        "IFS",
        "PYTHONSTARTUP",
        "PYTHONPATH",
        "NODE_OPTIONS",
        "NODE_PATH",
        "PERL5OPT",
        "PERL5LIB",
        "RUBYOPT",
        "RUBYLIB",
        "GEM_PATH",
        "GEM_HOME",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "DOTNET_STARTUP_HOOKS",
        "GOFLAGS",
        "OP_SERVICE_ACCOUNT_TOKEN",
        "OP_CONNECT_TOKEN",
        "OP_CONNECT_HOST",
    ],
    prefixes: &["LD_", "DYLD_", "BASH_FUNC_", "OP_SESSION_"],
};
/// The checksums of the nono programs whose list [`NONO_DROPS`] is: for x86-64 and for Arm64. Both are
/// built from the same source, and nothing in that list asks for the processor.
#[cfg(test)]
const NONO_DROPS_READ_FOR: [&str; 2] = [
    "1a4f3d08b981bf3bf201559161d68a84a1929e9e7697e598b1a934227ba0b4b3",
    "60bcd7192048e11ea586064e3d2c7cb224a1502b3c99387849ec5b4ab0963b20",
];

/// Words in a name that say it holds a secret. [`name_words`] cuts a name, so that `API_KEY`,
/// `apiKey`, `SSHKey` and `MY_KEYS` all show the word.
const SECRET_WORDS: &[&str] = &[
    "KEY",
    "KEYS",
    "TOKEN",
    "TOKENS",
    "SECRET",
    "SECRETS",
    "PASSWORD",
    "PASSWORDS",
    "PASSWD",
    "PASS",
    "PASSPHRASE",
    "CREDENTIAL",
    "CREDENTIALS",
    "CRED",
    "CREDS",
    "AUTH",
    "AUTHORIZATION",
    "BEARER",
    "COOKIE",
    "COOKIES",
    "JWT",
    "OAUTH",
    "APIKEY",
    "PRIVATE",
    "SIGNATURE",
];
/// Names of passwords that neither list sees: the one of the MySQL client, and the one that
/// scripts for PostgreSQL use.
const SECRET_NAMES: &[&str] = &["MYSQL_PWD", "PGPASS"];
/// Parts of a name that say it holds a secret, wherever they stand.
const SECRET_PARTS: &[&str] = &[
    "PASSWORD",
    "PASSWD",
    "SECRET",
    "CREDENTIAL",
    "APIKEY",
    "PRIVATEKEY",
    "ACCESSKEY",
];
/// Words that say a name is about certificates.
const CERTIFICATE_WORDS: &[&str] = &[
    "CERT",
    "CERTS",
    "CERTIFICATE",
    "CERTIFICATES",
    "CA",
    "CAINFO",
    "CAFILE",
    "CAPATH",
    "CABUNDLE",
];
/// Starts of values that are keys or tokens of well-known services.
const SECRET_STARTS: &[&str] = &[
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "sk-",
    "sk_live_",
    "rk_live_",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xoxs-",
    "AIza",
    "npm_",
    "pypi-",
    "hf_",
    "eyJ",
];

fn plain_name_byte(first: bool, byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_' || (!first && byte.is_ascii_digit())
}

/// The words of a name, in upper case. A name is cut at `_` and before a capital letter that
/// follows a small one. It is read a second time with a cut also before the last of several
/// capitals, as in `APIToken` and `SSHKey`, and the words of both readings count.
fn name_words(name: &str) -> Vec<String> {
    let mut words = words_of_name(name, false);
    words.extend(words_of_name(name, true));
    words
}

fn words_of_name(name: &str, after_capitals: bool) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut before = ' ';
    let mut letters = name.chars().peekable();
    while let Some(letter) = letters.next() {
        let starts = letter.is_ascii_uppercase()
            && (before.is_ascii_lowercase()
                || after_capitals
                    && before.is_ascii_uppercase()
                    && letters.peek().is_some_and(char::is_ascii_lowercase));
        if letter == '_' || starts {
            words.push(String::new());
        }
        if letter != '_' {
            words
                .last_mut()
                .expect("one word")
                .push(letter.to_ascii_uppercase());
        }
        before = letter;
    }
    words
}

/// Whether a value looks like a key, a token or a password. It is a guess, and a refusal does
/// not say which part of the value was seen.
fn looks_like_a_secret(value: &str) -> bool {
    // `=` ends a word, so that the key in `key=ghp_...` is seen.
    let word_letter = |c: char| c.is_ascii_alphanumeric() || "_-+/.".contains(c);
    let words = || {
        value
            .split(|c: char| !word_letter(c))
            .filter(|word| !word.is_empty())
    };
    let starts_as_a_key = |word: &str| {
        SECRET_STARTS.iter().any(|start| word.starts_with(start))
            || (word.len() == 20
                && (word.starts_with("AKIA") || word.starts_with("ASIA"))
                && word
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()))
    };
    // `/` ends a word too, for a key in a URL or a path. A part after a `/` counts only when
    // 16 letters and digits stand in a row, so that a folder such as `sk-SK` passes.
    let long_run = |part: &str| {
        part.split(|c: char| !c.is_ascii_alphanumeric())
            .any(|run| run.len() >= 16)
    };
    let known_start = words().any(|word| {
        starts_as_a_key(word)
            || word
                .split('/')
                .skip(1)
                .any(|part| starts_as_a_key(part) && long_run(part))
    });
    let lower = value.to_ascii_lowercase();
    // `://user:password@host` after each `://` of the value, and `Bearer x`.
    let userinfo = lower.split("://").skip(1).any(|rest| {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        authority
            .rsplit_once('@')
            .is_some_and(|(user, _)| user.contains(':'))
    });
    // A long mixed string of letters and digits is far more likely a key than a setting. Plain
    // hexadecimal (a commit, a checksum) passes.
    let long_mix = value.len() >= 32
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=_-".contains(&b))
        && value.bytes().any(|b| b.is_ascii_uppercase())
        && value.bytes().any(|b| b.is_ascii_lowercase())
        && value.bytes().any(|b| b.is_ascii_digit());
    known_start
        || userinfo
        || long_mix
        || value.contains("-----BEGIN ")
        || lower.contains("bearer ")
}

/// The single place that decides whether `-e` may give a variable. The launcher asks it for
/// every pair before it has a yard, and the supervisor asks it again for every pair of the
/// start file before it uses one. A refusal names the variable and the reason, and never the
/// value, which can be a secret.
pub fn refuse_variable(name: &str, value: &str) -> SandyardResult<()> {
    let shown = escape_untrusted(name.as_bytes(), SHOWN);
    let refuse = |why: &str, hint: &str| {
        let message = format!("The variable {shown} cannot be given with -e: {why}.");
        Err(Refusal::new(RefusalKind::InvalidCommand, message).with_hint(hint))
    };
    if name.is_empty() {
        return refuse("its name is empty", "Give a name.");
    }
    let plain = name.len() <= MAX_NAME
        && name
            .bytes()
            .enumerate()
            .all(|(at, b)| plain_name_byte(at == 0, b));
    if !plain {
        return refuse(
            "its name is not a plain one (up to 128 letters, digits and `_`, not starting with \
             a digit)",
            "Use a plain name: up to 128 letters, digits and `_`, not starting with a digit.",
        );
    }
    let upper = name.to_ascii_uppercase();
    if ONE_PASSWORD.includes(&upper) {
        // Keep the explanation for the names that nono itself drops.
        let why = if NONO_DROPS.includes(&upper) {
            NONO_DROPS.why
        } else {
            ONE_PASSWORD.why
        };
        return refuse(why, ONE_PASSWORD_HINT);
    }
    if value.len() > MAX_VALUE {
        return refuse(
            "its value is longer than 4096 bytes",
            "Give a value of at most 4096 bytes.",
        );
    }
    if value.chars().any(char::is_control) {
        return refuse(
            "its value has a control character, such as a newline",
            "Give a value without a line break or other control character.",
        );
    }
    if starter::own_names()
        .iter()
        .any(|own| own.to_ascii_uppercase() == upper)
    {
        return refuse(
            "Sandyard or nono sets it itself, and the yard's own value always stays",
            "Leave that name out. Sandyard or nono sets it in the yard.",
        );
    }
    if ["SANDYARD_", "NONO_"]
        .iter()
        .any(|prefix| upper.starts_with(prefix))
    {
        return refuse(
            "the names that start with SANDYARD_ or NONO_ belong to Sandyard and nono",
            "Leave names that start with SANDYARD_ or NONO_ out.",
        );
    }
    if upper.contains("PROXY") {
        return refuse(
            "it is about the proxy that Sandyard sets for the yard",
            "Leave proxy names out. Sandyard sets the proxy of the yard.",
        );
    }
    let words = name_words(name);
    if words
        .iter()
        .any(|word| CERTIFICATE_WORDS.contains(&word.as_str()))
    {
        return refuse(
            "it is about the certificates that Sandyard sets for the yard",
            "Leave certificate names out. Sandyard sets the certificates of the yard.",
        );
    }
    for kind in REFUSED_NAMES.iter().chain([&NONO_DROPS]) {
        if kind.includes(&upper) {
            return refuse(kind.why, "Leave that name out.");
        }
    }
    let squeezed = upper.replace('_', "");
    let secret_name = words
        .iter()
        .any(|word| SECRET_WORDS.contains(&word.as_str()))
        || SECRET_PARTS.iter().any(|part| squeezed.contains(part))
        || SECRET_NAMES.contains(&upper.as_str());
    if secret_name {
        return refuse(
            "its name says that it holds a key, a token or a password",
            "A key for a server goes in with `sandyard key add`, outside the yard. It is never \
             given as a variable.",
        );
    }
    if looks_like_a_secret(value) {
        return refuse(
            "its value looks like a key, a token or a password",
            "A key for a server goes in with `sandyard key add`, outside the yard. It is never \
             given as a variable.",
        );
    }
    Ok(())
}

/// Reads what the owner typed after `-e` and refuses it unless every argument is a plain
/// `NAME=VALUE` that [`refuse_variable`] allows. A bare `NAME` is refused even when the owner's
/// environment has it: nothing of the owner's environment goes into a yard, and a value that
/// is not typed here cannot be seen in the start message.
pub fn given_variables(typed: &[String]) -> SandyardResult<Vec<(String, String)>> {
    let mut given: Vec<(String, String)> = Vec::new();
    for argument in typed {
        let Some((name, value)) = argument.split_once('=') else {
            // Without `=` the argument may be a secret itself, so it is shown only as a name.
            let name = if argument.len() <= MAX_NAME
                && !looks_like_a_secret(argument)
                && argument
                    .bytes()
                    .enumerate()
                    .all(|(at, b)| plain_name_byte(at == 0, b))
                && !argument.is_empty()
            {
                format!("The variable {argument} was given without a value.")
            } else {
                "An argument of `-e` has no `=` and no value.".to_owned()
            };
            let message = format!("{name} Nothing is copied from your environment into a yard.");
            let refusal = Refusal::new(RefusalKind::InvalidCommand, message);
            let hint = if argument.len() <= MAX_NAME
                && ONE_PASSWORD.includes(&argument.to_ascii_uppercase())
            {
                ONE_PASSWORD_HINT
            } else {
                "Give the value: `-e NAME=VALUE`."
            };
            return Err(refusal.with_hint(hint));
        };
        given.push((name.to_owned(), value.to_owned()));
    }
    check_variables(&given).map_err(hint_for_e)?;
    Ok(given)
}

/// The shared checks name no option. `-e` adds how to type the pair.
fn hint_for_e(mut err: Refusal) -> Refusal {
    let hint = err.hint.clone();
    err.hint = match hint.as_deref() {
        Some("Give a name.") => Some("Give a name, as `-e NAME=VALUE`.".into()),
        Some(text) if text.starts_with("Use a plain name:") => Some(format!(
            "{}, as `-e NAME=VALUE`.",
            text.trim_end_matches('.')
        )),
        Some(text) if text == format!("Give at most {MAX_GIVEN} variables.") => {
            Some(format!("Give at most {MAX_GIVEN} variables with `-e`."))
        }
        Some("Give each name once.") => Some("Give each name once, as `-e NAME=VALUE`.".into()),
        _ => return err,
    };
    err
}

/// Every pair through [`refuse_variable`], and the number and the names of all of them. The
/// supervisor runs this on the pairs of the start file before it uses one, so an edited file
/// cannot bring in a name or a value that the launcher would have refused.
pub fn check_variables(given: &[(String, String)]) -> SandyardResult<()> {
    if given.len() > MAX_GIVEN {
        let message = format!(
            "`-e` was given {} times. At most {MAX_GIVEN} variables.",
            given.len()
        );
        return Err(Refusal::new(RefusalKind::InvalidCommand, message)
            .with_hint(format!("Give at most {MAX_GIVEN} variables.")));
    }
    for (at, (name, value)) in given.iter().enumerate() {
        refuse_variable(name, value)?;
        if given[..at]
            .iter()
            .any(|(other, _)| other.eq_ignore_ascii_case(name))
        {
            let shown = escape_untrusted(name.as_bytes(), SHOWN);
            let message =
                format!("The variable {shown} cannot be given with -e: it is given twice.");
            return Err(Refusal::new(RefusalKind::InvalidCommand, message)
                .with_hint("Give each name once."));
        }
    }
    Ok(())
}

/// The lines that tell the owner which variables the project's settings and `-e` gave, with their
/// values: what the yard has is what the owner has approved or typed. The first `from_settings`
/// pairs are the project's.
fn given_lines(given: &[(String, String)], from_settings: usize) -> Vec<String> {
    let line = |source: &str, pairs: &[(String, String)]| {
        let shown: Vec<_> = pairs
            .iter()
            // Never cut short: `refuse_variable` limits the bytes, and a byte can be written as
            // several characters.
            .map(|(name, value)| {
                format!("{name}={}", escape_untrusted(value.as_bytes(), usize::MAX))
            })
            .collect();
        (!pairs.is_empty()).then(|| format!("{source}: {}.", shown.join(", ")))
    };
    let (project, typed) = given.split_at(from_settings.min(given.len()));
    let lines = [
        line("Given by the project settings", project),
        line("Given with -e", typed),
    ];
    lines.into_iter().flatten().collect()
}

/// The real paths of the folders of `--read-only`, each once, after the rule for them. The
/// supervisor opens and checks each one again, and gives the yard what it has opened then.
fn read_only_folders(
    typed: &[PathBuf],
    owner: &Owner,
    project: &ProjectIdentity,
) -> SandyardResult<Vec<PathBuf>> {
    let mut all = Vec::new();
    for folder in typed {
        // From the folder of the owner, with every word as it was typed.
        let whole = std::path::absolute(folder).map_err(|e| {
            let reason = format!("The read-only folder {folder:?} cannot be used: {e}");
            Refusal::new(RefusalKind::UnsafeFolder, reason).with_hint("Name a folder.")
        })?;
        let real = owner.open_read_only(&whole, project)?.path().to_owned();
        if !all.contains(&real) {
            all.push(real);
        }
    }
    Ok(all)
}

/// The time, so that the names sort, and a random part for two starts at once. The logs stay, so
/// a name that has one is never used again.
pub(crate) fn new_run_id(paths: &SandyardPaths) -> SandyardResult<RunId> {
    let mut random = File::open("/dev/urandom").map_err(failed("make a name for the run"))?;
    loop {
        let mut bytes = [0; 4];
        let read = random.read_exact(&mut bytes);
        read.map_err(failed("make a name for the run"))?;
        let time = Timestamp::now().to_rfc3339().replace(['-', ':'], "");
        let time = time.trim_end_matches('Z').replace('.', "-");
        let name = format!("{time}-{:08x}", u32::from_ne_bytes(bytes));
        let run_id = RunId::new(name)?;
        if fs::symlink_metadata(paths.run_log_path(&run_id)).is_err() {
            return Ok(run_id);
        }
    }
}

/// Starts the service, gives it the lock, and carries the input and the output until the end.
fn launch(
    ready: Ready,
    lock: YardLock,
    throwaway: Option<Throwaway>,
    mut waiting: Option<&mut Waiting>,
) -> SandyardResult<RunOutcome> {
    let is_waited_for = waiting.is_some();
    let start = &ready.start;
    let goes_on = || throwaway.iter().for_each(Throwaway::goes_on);
    let taken_over = || {
        goes_on();
        taken_over_run_outcome(start)
    };
    throwaway.iter().for_each(Throwaway::warn);
    // Nothing runs yet, so there is still time to change it.
    if let Some(warning) = &ready.program_warning {
        match waiting {
            // A program that waits hears nothing that is said to an owner, but this it hears, and
            // now: after its run it would be hours late.
            Some(_) => {
                let _ = io::stderr().write_all(texts::warning(warning).as_bytes());
            }
            None => warn(warning),
        }
    }
    if let Some(warning) = &ready.logout_warning {
        warn(warning);
    }
    let service = ServiceSpec {
        run_id: start.run_id.clone(),
        slice_name: SLICE.to_owned(),
        limits: start.effective_rules.rules.limits.clone(),
        supervisor_spec_path: start.paths.run_spec_path(&start.run_id),
        socket_path: start.socket_path.clone(),
    };
    let mut input_failed = false;
    let mut output_lost = false;
    let run = || {
        if let Some(waiting) = waiting.as_deref_mut() {
            waiting.listen()?;
        }
        ensure_private_dir(&start.paths.runtime_dir)?;
        write_start_spec(start, &service.supervisor_spec_path)?;
        if let Some(waiting) = waiting.as_deref_mut() {
            let outcome = waiting.start_and_wait(start, &service, lock);
            return outcome.map(ChannelOutcome::Outcome);
        }
        start_yard_service(&service)?;
        let channel = handoff_yard_lock(&service.socket_path, lock)?;
        connect_launcher_channel_detachable(
            channel,
            &ready.detach_keys,
            |state| tell(&start_message(&ready, &state)),
            |e| {
                input_failed = true;
                Ok(AfterBrokenInput {
                    words: texts::input_failed(e),
                    tell_supervisor: true,
                })
            },
            // The supervisor stops the run then, so that the end says what happened and not that
            // the terminal was closed. A run that goes on without its launcher goes on.
            || {
                output_lost = true;
                start.mode == RunMode::Interactive
            },
        )
    };
    let connected = run();
    let mut outcome = match connected {
        Ok(ChannelOutcome::Detached) => {
            tell(&attach::detached_message(&start.run_id));
            goes_on();
            // An unattended run already printed F43's warning before starting; an interactive
            // run that detaches now goes on like an unattended one, so it prints it here.
            if start.mode == RunMode::Interactive
                && let Some(warning) = logout_warning_for_detached()
            {
                warn(&warning);
            }
            return Ok(RunOutcome::Finished(RunEnd {
                reason: EndReason::TerminalClosed,
                memory_cause: None,
                memory_held: None,
                memory_unwritten: None,
                exit_code: Some(0),
                signal: None,
                nono_audit: NonoAuditStatus::Unavailable {
                    detail: "Detached while the run continues.".to_owned(),
                },
                log_path: Some(start.paths.run_log_path(&start.run_id)),
                blocked_hints: Vec::new(),
            }));
        }
        Ok(ChannelOutcome::TakenOver) => {
            return Ok(taken_over());
        }
        Ok(ChannelOutcome::Outcome(outcome)) => Ok(outcome),
        Err(refusal) => Err(refusal),
    };
    if let Ok(RunOutcome::Finished(end)) = &outcome
        && end.log_path.is_none()
        && matches!(
            end.reason,
            EndReason::SupervisorError | EndReason::TerminalClosed
        )
        && was_taken_over(
            &start.paths.run_log_path(&start.run_id),
            &start.run_id,
            start.mode,
            end.reason == EndReason::SupervisorError,
        )
    {
        return Ok(taken_over());
    }
    let mut dropped = None;
    let was_cut_off = was_cut_off(start, &outcome);
    if was_cut_off {
        let run = &start.run_id;
        let found = search_end(&start.paths, run, Viewer::First);
        dropped = found.dropped;
        // The supervisor still writes or the yard still runs, so nothing may be taken away.
        let goes_on_without = match dropped {
            _ if !found.is_open() => None,
            _ if found.stopped => Some(texts::end_is_not_written(run, found.systemd_answers)),
            Some(Dropped::During) => Some(texts::goes_on_alone(run)),
            _ => None,
        };
        if let Some(text) = goes_on_without {
            tell(&text);
            goes_on();
            return outcome;
        }
        if let Some(end) = found.end {
            outcome = Ok(RunOutcome::Finished(end));
            if let Some(waiting) = waiting.as_deref_mut() {
                waiting.outcome_from_log = true;
            }
        }
    }
    let (mut outcome, service) = settle(start, outcome);
    if service == Service::NotKnown {
        tell(&texts::end_is_not_known(&start.run_id));
        goes_on();
        return outcome;
    }
    if service != Service::GoesOn
        && let Some(end) = end_that_was_not_told(&start.paths.run_log_path(&start.run_id), &outcome)
    {
        outcome = Ok(RunOutcome::Finished(end));
        dropped.get_or_insert(Dropped::NotTold);
        if let Some(waiting) = waiting {
            waiting.outcome_from_log = true;
        }
    }
    if let Ok(RunOutcome::Finished(end)) = &mut outcome {
        if let Some(dropped) = dropped {
            tell(&dropped.text());
        }
        // What could not be written is missing too.
        let is_cut = dropped.is_some() || output_lost;
        tell(&texts::end(
            &start.run_id,
            start.mode,
            end,
            Some(&start.effective_rules.rules.limits),
            (end.reason == EndReason::MemoryLimitExceeded)
                .then(|| texts::advice_limit(&start.effective_rules.rules))
                .flatten(),
            is_cut,
        ));
        let nothing_to_show = matches!(
            end.reason,
            EndReason::StartRefused | EndReason::CommandNotStarted | EndReason::TerminalClosed
        );
        if !nothing_to_show && !is_waited_for && dropped != Some(Dropped::During) {
            short_report(&start.paths, &start.project, &start.layout.yard_id);
        }
        if (is_cut && !is_waited_for) || input_failed {
            // Without a code of its own, the launcher ends with 1. A script that saw a 0 would take
            // the shortened output for the whole one, or work on a part of the input for the whole
            // work. The message and the log have the true code.
            // A program that waits for a run asks how it ended, and its output is no part of that.
            end.exit_code = None;
        }
    }
    if let Some(throwaway) = throwaway {
        throwaway.finish(start, &outcome, service, was_cut_off || dropped.is_some());
    }
    outcome
}

/// Reports a session takeover for `sandyard run`, prints F43's logout warning when an interactive
/// run becomes detached-capable without lingering, and leaves the service alive with a non-zero
/// exit code so waiting scripts do not treat a takeover as the command finishing with `0`.
fn taken_over_run_outcome(start: &SupervisorStartSpec) -> RunOutcome {
    tell(attach::TAKEN_OVER_MESSAGE);
    if start.mode == RunMode::Interactive
        && let Some(warning) = logout_warning_for_detached()
    {
        warn(&warning);
    }
    RunOutcome::Finished(RunEnd {
        reason: EndReason::TerminalClosed,
        memory_cause: None,
        memory_held: None,
        memory_unwritten: None,
        exit_code: Some(attach::TAKEN_OVER_EXIT_CODE),
        signal: None,
        nono_audit: NonoAuditStatus::Unavailable {
            detail: "Taken over by another terminal while the run continues.".to_owned(),
        },
        log_path: Some(start.paths.run_log_path(&start.run_id)),
        blocked_hints: Vec::new(),
    })
}

/// Second line of defence if the first launcher ever misses the `TakenOver` frame: check whether
/// the supervisor logged `Attached`, so `settle` never stops another terminal's yard and the
/// first launcher never claims that terminal's output was complete.
fn was_taken_over(log: &Path, run: &RunId, mode: RunMode, lost_connection: bool) -> bool {
    let deadline = Instant::now()
        + if lost_connection {
            Duration::from_secs(2)
        } else {
            Duration::ZERO
        };
    loop {
        let running = service_result(run).is_err_and(|e| e.kind == RefusalKind::YardRunning);
        let events = read_run_log(log).map_or(Vec::new(), |entry| entry.events);
        let ended = events.iter().any(|e| matches!(e, LogEvent::End { .. }));
        let attached = events
            .iter()
            .any(|e| matches!(e, LogEvent::Attached { .. }));
        let dropped = events.iter().any(|e| {
            matches!(
                e,
                LogEvent::Problem { message, .. } if message == texts::OUTPUT_DROPPED
            )
        });
        if !running || ended {
            // An unattended launcher can wake up to EOF after the new viewer got the end.
            // When the supervisor had already let it go, keep the dropped-output report.
            return mode == RunMode::Unattended && lost_connection && attached && !dropped;
        }
        if attached {
            return true;
        }
        if dropped || Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Shows what the yard has for the owner. The run is over with its limits, so the launcher asks for it,
/// and whatever happens here changes nothing about how the run has ended.
pub(crate) fn short_report(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: &crate::types::YardId,
) {
    // Ctrl-C ends only the report. Its service ends too, because `--rm` still has a question.
    hold_interrupts();
    let (send, report) = std::sync::mpsc::channel();
    let (paths, project, yard) = (paths.clone(), project.clone(), yard.clone());
    let place = printed::place();
    std::thread::spawn(move || {
        printed::set(place);
        send.send(after_a_run(&paths, &project, &yard))
    });
    let text = match crate::offline::wait_or_stop(&report) {
        (Some(Ok(text)), _) => text,
        (_, true) => texts::no_report("You have ended it."),
        (Some(Err(e)), false) => texts::refused_report(&e),
        (None, false) => texts::no_report("It has failed."),
    };
    tell(&format!("\n{text}"));
}

/// The list of servers is the one of the supervisor when it has changed since this command read it.
fn start_message(ready: &Ready, state: &ReadyState) -> String {
    let start = &ready.start;
    let layout = &start.layout;
    // The supervisor has made the copy, and has given a new yard its final name by now.
    let name = layout.copy_meta_file.file_name().unwrap_or_default();
    let copy = read_copy_metadata(&layout.yard_dir.join(name)).ok();
    // Without a readable list, the start message omits the admitted list and leaves any file from
    // the copy metadata's excluded list among the uncommitted files.
    let admitted = crate::admit::read_admissions(layout).unwrap_or_default();
    let allowed_servers = state.servers.as_ref().unwrap_or(&ready.allowed_servers);
    // An `allow` during the start can have cleared an exclusion, and then the list has the server.
    let mut excluded = ready.excluded.clone();
    excluded.retain(|entry| !allowed_servers.contains(&entry.server));
    let reached = usable(&ready.key_routes, &ready.unusable_keys);
    let excluded_notice = crate::rules::start_notice(&excluded, &reached);
    let details = texts::Start {
        run: &start.run_id,
        yard: &layout.yard_id,
        is_first: layout.staging_dir.is_some(),
        project: &start.project,
        copy: copy.as_ref(),
        admitted: admitted.into_keys().collect(),
        preset: start
            .preset
            .as_ref()
            .map(|preset| (preset, &*start.command[0])),
        other_program: ready.other_program.as_deref(),
        has_sign_in: ready.has_sign_in,
        preset_key: ready.preset_key.as_ref(),
        model_route: ready.model_route.as_ref(),
        model_turned_off: state.model_turned_off,
        key_routes: &ready.key_routes,
        unusable_keys: &ready.unusable_keys,
        push_route: ready.push_route,
        allowed_servers,
        rules: &start.effective_rules.rules,
        variables: &ready.variables,
        mode: start.mode,
        live: start.live,
        sockets: state.sockets,
        excluded_notice: excluded_notice.as_deref(),
    };
    let mut text = texts::start(&details, start.access.rm);
    // Right below the first line, so that the owner sees what the yard can read.
    let after_first = text.find('\n').map_or(text.len(), |end| end + 1);
    text.insert_str(after_first, &read_only_lines(&start.read_only));
    if let Some(digest) = &start.access.settings_digest {
        text.insert_str(after_first, &texts::project_settings(digest));
    }
    let given = given_lines(&start.env, ready.settings_variables);
    add_given_lines(&mut text, &given);
    text
}

/// The values of the variables stand right below the list of names, always written out.
fn add_given_lines(text: &mut String, given: &[String]) {
    // The last line that starts so: a path or a name above it can hold the same words.
    if let Some(at) = text.rfind("\nVariables inside: ").map(|at| at + 1) {
        let end = text[at..].find('\n').map_or(text.len(), |end| at + end + 1);
        let lines: String = given.iter().map(|line| format!("{line}\n")).collect();
        text.insert_str(end, &lines);
    }
}

/// One line for each folder of `--read-only`: where it is, and where the yard has it.
fn read_only_lines(folders: &[PathBuf]) -> String {
    let places = folders.iter().zip(read_only_places(folders));
    let line = |(folder, place): (&PathBuf, PathBuf)| {
        let folder = escape_untrusted(folder.as_os_str().as_bytes(), 300);
        format!("The yard can read, and not change: {folder}, as {place:?}.\n")
    };
    places.map(line).collect()
}

// ---------------------------------------------------------------------------
// The end
// ---------------------------------------------------------------------------

/// Whether a run that goes on alone ended the connection without a last message. Then its supervisor was
/// killed, or it has let go of this launcher, because nobody took the output.
fn was_cut_off(start: &SupervisorStartSpec, outcome: &SandyardResult<RunOutcome>) -> bool {
    start.mode.goes_on_alone()
        && matches!(
            outcome,
            Ok(RunOutcome::Finished(end))
                if end.reason == EndReason::SupervisorError && end.log_path.is_none()
        )
}

/// The end in the log, when the supervisor could not tell it and systemd gives another reason, or
/// another cause for the lack of memory. The last line that was written first counts, as for `log`
/// and `result`.
pub(crate) fn end_that_was_not_told(
    log: &Path,
    outcome: &SandyardResult<RunOutcome>,
) -> Option<RunEnd> {
    let Ok(RunOutcome::Finished(known)) = outcome else {
        return None;
    };
    if known.log_path.is_some() || known.reason == EndReason::TerminalClosed {
        return None;
    }
    let found = search_log(log, Viewer::First, Duration::ZERO, || true);
    (found.end).filter(|end| (end.reason, end.memory_cause) != (known.reason, known.memory_cause))
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Dropped {
    During,
    AtTheEnd,
    /// The supervisor could not write everything into the log, so a line about it may be missing.
    Perhaps,
    /// The supervisor was killed after the last line of the log and before its last message.
    NotTold,
}

impl Dropped {
    pub(crate) fn text(self) -> String {
        match self {
            Self::During => texts::went_on_alone(),
            Self::AtTheEnd => texts::rest_is_gone(),
            Self::Perhaps => texts::output_may_be_missing().to_owned(),
            Self::NotTold => texts::end_was_not_told().to_owned(),
        }
    }
}

/// What the log says about a run that has cut off its launcher.
#[derive(Debug)]
pub(crate) struct Found {
    pub dropped: Option<Dropped>,
    pub end: Option<RunEnd>,
    pub service_ended: bool,
    /// The yard has stopped, and the owner has heard so.
    pub stopped: bool,
    /// The last question about the service had an answer.
    pub systemd_answers: bool,
}

impl Found {
    /// Neither an end in the log nor the end of the service.
    pub(crate) fn is_open(&self) -> bool {
        self.end.is_none() && !self.service_ended
    }
}

/// Whose output was perhaps cut off.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Viewer {
    /// The terminal that has started the run.
    First,
    /// The last one that was attached. What was dropped before it came is not its own output.
    Attached,
}

/// Waits until the log explains why the connection ended, until the service has ended without an
/// explanation, or until the time is over. The supervisor writes its line a moment after it has
/// let go.
pub(crate) fn search_log(
    log: &Path,
    viewer: Viewer,
    limit: Duration,
    mut service_ended: impl FnMut() -> bool,
) -> Found {
    let by = Instant::now() + limit;
    loop {
        // In this order: what an ended service has written is there.
        let service_ended = service_ended();
        let mut events = read_run_log(log).map_or(Vec::new(), |log| log.events);
        if viewer == Viewer::Attached
            && let Some(came) = events
                .iter()
                .rposition(|event| matches!(event, LogEvent::Attached { .. }))
        {
            events.drain(..came);
        }
        let mut dropped = events.iter().find_map(|event| match event {
            LogEvent::Problem { message, .. } if message == texts::OUTPUT_DROPPED => {
                Some(Dropped::During)
            }
            LogEvent::Problem { message, .. } if message == texts::REST_DROPPED => {
                Some(Dropped::AtTheEnd)
            }
            _ => None,
        });
        let end = events.into_iter().find_map(|event| match event {
            LogEvent::End {
                reason,
                memory_cause,
                memory_unwritten,
                exit_code,
                nono_audit,
                ..
            } => Some(RunEnd {
                reason,
                memory_cause,
                memory_held: None,
                memory_unwritten,
                exit_code,
                signal: None,
                nono_audit,
                log_path: Some(log.to_owned()),
                blocked_hints: Vec::new(),
            }),
            _ => None,
        });
        if let Some(end) = &end
            && matches!(
                end.reason,
                EndReason::LogLimitExceeded | EndReason::SupervisorError
            )
        {
            dropped = dropped.or(Some(Dropped::Perhaps));
        }
        let explained = dropped == Some(Dropped::During) || end.is_some();
        if explained || service_ended || Instant::now() >= by {
            return Found {
                dropped,
                end,
                service_ended,
                stopped: false,
                systemd_answers: true,
            };
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// [`search_log`] for a short time. Then this waits on for the end, but not when the run goes on
/// without this viewer. As soon as the yard has stopped and only its end is missing, the owner hears
/// so. This is the whole wait for an end: whoever finds none does not wait again.
pub(crate) fn search_end(paths: &SandyardPaths, run: &RunId, viewer: Viewer) -> Found {
    let log = paths.run_log_path(run);
    let mut systemd_answers = true;
    // Only a clear answer means that the run has ended.
    let mut ended = || {
        let result = service_result(run);
        systemd_answers = !matches!(&result, Err(e) if e.kind != RefusalKind::YardRunning);
        result.is_ok()
    };
    let mut found = search_log(&log, viewer, LET_GO_TIME, &mut ended);
    let by = Instant::now() + end_time();
    let mut stopped = false;
    while found.is_open() && Instant::now() < by {
        if !stopped && yard_has_stopped(&paths.run_socket_path(run)) {
            tell(texts::END_IS_BEING_WRITTEN);
            stopped = true;
        }
        let can_go_on = viewer == Viewer::Attached || found.dropped == Some(Dropped::During);
        // A service that is ending is not active any more.
        if !stopped && can_go_on && service_is_active(run) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
        found = search_log(&log, viewer, Duration::ZERO, &mut ended);
    }
    found.stopped = stopped;
    found.systemd_answers = systemd_answers;
    found
}

/// A test gives its own warning with the result, including when the yard may still be busy.
fn wait_warning(mode: RunMode, run: &RunId, why: &str) -> Option<String> {
    (mode != RunMode::Test).then(|| texts::not_ended(run, why))
}

/// Waits for the end of the service, because until then it holds the yard. Then this asks systemd
/// for the reason that a killed supervisor could not give, and lets the service go.
///
/// A problem here is a warning. The outcome stays (including an error before confirmation, where
/// the command may already have run).
pub(crate) fn settle(
    start: &SupervisorStartSpec,
    mut outcome: SandyardResult<RunOutcome>,
) -> (SandyardResult<RunOutcome>, Service) {
    let (run, paths) = (&start.run_id, &start.paths);
    let unattended = start.mode.goes_on_alone();
    // Only this launcher has lost its terminal. The run goes on without it.
    if unattended
        && let Ok(RunOutcome::Finished(end)) = &outcome
        && end.reason == EndReason::TerminalClosed
    {
        return (outcome, Service::GoesOn);
    }
    let mut result = wait_for_the_end(run);
    // Nobody would see what happens in it any more. An unattended run is made for that.
    if (outcome.is_err() || !unattended)
        && result
            .as_ref()
            .is_err_and(|e| e.kind == RefusalKind::YardRunning)
    {
        result = stop_yard_service(run).and_then(|()| wait_for_the_end(run));
    }
    let reason = match result {
        Ok(reason) => reason,
        Err(e)
            if let Ok(RunOutcome::Finished(end)) = &outcome
                && nobody_knows_the_end(&paths.run_log_path(run), end, &e) =>
        {
            return (outcome, Service::NotKnown);
        }
        Err(e) => {
            if let Some(warning) = wait_warning(start.mode, run, &e.message) {
                warn(&warning);
            }
            return (outcome, Service::GoesOn);
        }
    };
    if !matches!(
        &outcome,
        Ok(RunOutcome::Finished(RunEnd {
            log_path: Some(_),
            ..
        }) | RunOutcome::Refused(_))
    ) {
        // Cleanup can already have written the last line before a concurrent stop.
        let reason = reason.or_else(|| crate::service::logged_memory_death(paths, run));
        add_last_line(paths, run, reason);
        let new_yard_deleted =
            start.layout.staging_dir.is_some() && !start.layout.yard_dir.exists();
        match (&mut outcome, reason) {
            (Ok(RunOutcome::Finished(end)), Some((reason, memory_cause))) => {
                end.reason = reason;
                end.memory_cause = memory_cause;
                end.memory_unwritten = crate::log::unwritten_in(&paths.run_log_path(run));
            }
            (Err(refusal), Some((reason, memory_cause))) => {
                texts::ended_before_the_start(
                    refusal,
                    reason,
                    memory_cause,
                    Some(&start.effective_rules.rules.limits),
                    texts::advice_limit(&start.effective_rules.rules),
                    new_yard_deleted,
                );
            }
            // The service was asked to start, and nobody had heard whether it did.
            (Err(refusal), None) => {
                let doubt = format!("Run {run} may still start.");
                let known = "It has ended, and the command has not run.";
                refusal.message = refusal.message.replace(&doubt, known);
                texts::lost_before_the_start(refusal, new_yard_deleted);
            }
            _ => (),
        }
    }
    // In this order: what a sudden death in between leaves still has its record, and so the next
    // command finds it.
    let mut service = Service::Ended;
    for done in [forget_yard_service(run), run_cleanup_role(run)] {
        if let Err(e) = done {
            warn(&e.message);
            service = Service::NotCleaned;
        }
    }
    if outcome.is_err() {
        // Without a record of the run, the cleanup knows nothing of its new yard.
        delete_unfinished_yards(paths);
    }
    (outcome, service)
}

/// The connection to the run broke without a last message, systemd does not answer, and the log has no
/// last line. An error in Sandyard is then only one of the things that can have happened.
pub(crate) fn nobody_knows_the_end(log: &Path, end: &RunEnd, no_answer: &Refusal) -> bool {
    end.reason == EndReason::SupervisorError
        && end.log_path.is_none()
        && no_answer.kind != RefusalKind::YardRunning
        && (search_log(log, Viewer::First, Duration::ZERO, || true).end).is_none()
}

/// The reason, and memory cause if any, when only systemd knows it.
pub(crate) fn wait_for_the_end(
    run: &RunId,
) -> SandyardResult<Option<(EndReason, Option<MemoryCause>)>> {
    let end = Instant::now() + end_time();
    loop {
        match service_result(run) {
            Err(e) if e.kind == RefusalKind::YardRunning && Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(10));
            }
            result => {
                return Ok(result?
                    .and_then(|result| result.reason.map(|reason| (reason, result.memory_cause))));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::{open_run_log, record_event};
    use crate::types::{NonoAuditStatus, YardId};

    #[test]
    fn giving_up_the_wait_warns_once_in_a_test_and_in_an_ordinary_run() {
        let run = RunId::new("run-42").unwrap();
        let warning = |mode| wait_warning(mode, &run, "Still active.");
        assert_eq!(
            warning(RunMode::Interactive),
            Some(texts::not_ended(&run, "Still active."))
        );
        let report = crate::test::format_unit_wait_warning(Service::GoesOn, false, Some(&run));
        let warnings: Vec<_> = warning(RunMode::Test).into_iter().chain(report).collect();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("yard may stay busy"));
    }

    #[test]
    fn resolution_keeps_the_captured_settings_when_the_file_changes() {
        let base = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(base.path());
        let project = base.path().join("work");
        let git = project.join(".git");
        fs::create_dir_all(git.join("objects")).unwrap();
        fs::create_dir(git.join("refs")).unwrap();
        fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        let file = project.join(SETTINGS_FILE_NAME);
        fs::write(
            &file,
            "allowed_servers = ['one.example']\n[env]\nMODE = 'first'\n",
        )
        .unwrap();
        project_settings::run_approve_with(
            &paths,
            Some(&project),
            project_settings::Approval::File,
            true,
            &mut &b"yes\n"[..],
            &mut io::sink(),
        )
        .unwrap();
        let request = RunRequest {
            project_dir: project,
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
        let asked = Asked::read(&paths, request.clone()).unwrap();
        let yard = crate::yards::preview_yard(&paths, &asked.project, None, None, false).unwrap();
        let mut plan = resolve(&paths, &asked, &yard.layout, None, || {
            fs::write(&file, "live = true\n[env]\nMODE = 'second'\n").unwrap();
        })
        .unwrap();
        assert_eq!(plan.allowed_servers[0].host, "one.example");
        assert_eq!(plan.given, [("MODE".into(), "first".into())]);
        assert!(plan.warnings().is_empty(), "{:?}", plan.warnings());
        plan.memory_notice = Some("memory".into());
        plan.cpu_notices = vec!["shared cpus".into(), "small cpus".into()];
        assert_eq!(plan.warnings(), ["memory", "shared cpus", "small cpus"]);
        assert!(!plan.live);
        assert!(
            matches!(Asked::read(&paths, request), Err(e) if e.kind == RefusalKind::ApprovalRequired)
        );
    }

    fn empty_request(project: PathBuf) -> RunRequest {
        RunRequest {
            project_dir: project,
            preset: None,
            command: vec![],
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
        }
    }

    fn fake_git(project: &Path) {
        let git = project.join(".git");
        fs::create_dir_all(git.join("objects")).unwrap();
        fs::create_dir(git.join("refs")).unwrap();
        fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    }

    const NOT_A_GIT: &str = "This folder is not a Git project that Sandyard can use. Sandyard needs a folder with its own `.git` folder, or a linked working tree of that project (`git worktree`), with HEAD, objects and refs in the Git folder.";

    fn not_a_git_hint(path: &Path) -> String {
        format!(
            "{} — Go to the folder of your project, or run the same command with `--project` and that folder.",
            crate::types::shown_path(path)
        )
    }

    #[test]
    fn run_with_nothing_named_says_there_is_no_git_project() {
        let base = tempfile::tempdir_in("/tmp").unwrap();
        let paths = SandyardPaths::with_base(base.path());
        let project = base.path().join("plain");
        fs::create_dir(&project).unwrap();
        let Err(refusal) = Asked::read(&paths, empty_request(project.clone())) else {
            panic!("a folder that is not a Git project must refuse");
        };
        assert_eq!(refusal.kind, RefusalKind::NotAGitRepository);
        assert_eq!(refusal.message, NOT_A_GIT);
        assert_eq!(
            refusal.hint.as_deref(),
            Some(not_a_git_hint(&project).as_str())
        );
    }

    #[test]
    fn run_with_nothing_named_says_when_git_is_damaged() {
        let base = tempfile::tempdir_in("/tmp").unwrap();
        let paths = SandyardPaths::with_base(base.path());
        let project = base.path().join("broken");
        fs::create_dir_all(project.join(".git")).unwrap();
        let Err(refusal) = Asked::read(&paths, empty_request(project.clone())) else {
            panic!("a damaged Git folder must refuse");
        };
        assert_eq!(refusal.kind, RefusalKind::NotAGitRepository);
        assert_eq!(refusal.message, NOT_A_GIT);
        assert_eq!(
            refusal.hint.as_deref(),
            Some(not_a_git_hint(&project).as_str())
        );
    }

    #[test]
    fn run_with_nothing_named_in_a_git_project_says_there_is_nothing_to_run() {
        let base = tempfile::tempdir_in("/tmp").unwrap();
        let paths = SandyardPaths::with_base(base.path());
        let project = base.path().join("work");
        fs::create_dir(&project).unwrap();
        fake_git(&project);
        let Err(refusal) = Asked::read(&paths, empty_request(project)) else {
            panic!("a Git project with nothing named must refuse");
        };
        assert_eq!(refusal.kind, RefusalKind::InvalidCommand);
        assert_eq!(refusal.message, "There is nothing to run.");
        assert_eq!(
            refusal.hint.as_deref(),
            Some(
                "Name an agent: `sandyard run claude`, `sandyard run codex`, `sandyard run grok`, or `sandyard run omp`.\nFor any program: sandyard run -- COMMAND"
            )
        );
    }

    #[test]
    fn a_refused_variable_says_what_to_give_instead() {
        let empty = refuse_variable("", "1").unwrap_err();
        assert_eq!(empty.hint.as_deref(), Some("Give a name."));
        let typed = given_variables(&["=1".to_owned()]).unwrap_err();
        assert_eq!(
            typed.hint.as_deref(),
            Some("Give a name, as `-e NAME=VALUE`.")
        );
        let plain = given_variables(&["1BAD=1".to_owned()]).unwrap_err();
        assert_eq!(
            plain.hint.as_deref(),
            Some(
                "Use a plain name: up to 128 letters, digits and `_`, not starting with a digit, as `-e NAME=VALUE`."
            )
        );
        let secret = refuse_variable("API_TOKEN", "1").unwrap_err();
        assert_eq!(
            secret.hint.as_deref(),
            Some(
                "A key for a server goes in with `sandyard key add`, outside the yard. It is never given as a variable."
            )
        );
    }

    fn refused_reason(name: &str, value: &str) -> String {
        let refusal = refuse_variable(name, value).expect_err(name);
        assert_eq!(refusal.kind, RefusalKind::InvalidCommand, "{name}");
        // The reason names the variable and never shows the value.
        let shown = escape_untrusted(name.as_bytes(), SHOWN);
        assert!(
            refusal.message.contains(&shown) || name.is_empty(),
            "{name}"
        );
        if value.len() > 4 {
            assert!(
                !refusal.message.contains(value),
                "{name}: {}",
                refusal.message
            );
            assert!(
                !refusal.hint.clone().unwrap_or_default().contains(value),
                "{name}"
            );
        }
        refusal.message
    }

    #[test]
    fn plain_settings_pass() {
        for (name, value) in [
            ("RUST_LOG", "debug"),
            ("RUST_BACKTRACE", "1"),
            ("NODE_ENV", "test"),
            ("PYTHONUNBUFFERED", "1"),
            ("DEBUG", "app:*"),
            ("CI", "true"),
            ("TZ", "UTC"),
            ("MY_FLAG", ""),
            ("TOKENIZERS_PARALLELISM", "false"),
            ("build_sha", "0123456789abcdef0123456789abcdef01234567"),
            ("GREETING", "hello world, it is fine"),
        ] {
            refuse_variable(name, value).unwrap_or_else(|e| panic!("{name}: {}", e.message));
        }
    }

    /// One variable of each kind that is refused, each with the word that its reason must have.
    #[test]
    fn every_refused_kind_is_refused_with_its_reason() {
        let cases = [
            ("LD_PRELOAD", "/x.so", "loaded and started"),
            ("ld_library_path", "/x", "loaded and started"),
            (
                "GLIBC_TUNABLES",
                "glibc.malloc.check=3",
                "loaded and started",
            ),
            ("MALLOC_PERTURB_", "1", "loaded and started"),
            ("BASH_ENV", "/x", "shell starts"),
            ("PROMPT_COMMAND", "id", "shell starts"),
            ("ZDOTDIR", "/x", "shell starts"),
            ("BASH_FUNC_x%%", "() { id; }", "not a plain"),
            ("EDITOR", "vi", "other programs start"),
            ("GIT_SSH_COMMAND", "id", "other programs start"),
            ("NODE_OPTIONS", "--require /x", "interpreter"),
            ("PYTHONPATH", "/x", "interpreter"),
            ("PERL5OPT", "-Mx", "interpreter"),
            ("RUBYOPT", "-rx", "interpreter"),
            ("JAVA_TOOL_OPTIONS", "-javaagent:/x", "interpreter"),
            ("npm_config_registry", "http://x", "interpreter"),
            ("CARGO_HOME", "/x", "interpreter"),
            ("RUSTFLAGS", "-C x", "interpreter"),
            ("HTTPS_PROXY", "http://x", "sets it itself"),
            ("ALL_PROXY", "http://x", "proxy"),
            ("REQUESTS_CA_BUNDLE", "/x", "certificates"),
            ("NODE_EXTRA_CA_CERTS", "/x", "certificates"),
            ("SSL_CERT_DIR", "/x", "certificates"),
            ("SSLKEYLOGFILE", "/x", "proxy, the certificates"),
            ("OPENSSL_CONF", "/x", "proxy, the certificates"),
            (
                "ANTHROPIC_BASE_URL",
                "http://x",
                "agent that Sandyard manages",
            ),
            ("CLAUDE_CONFIG_DIR", "/x", "agent that Sandyard manages"),
            ("DISABLE_TELEMETRY", "0", "agent that Sandyard manages"),
            ("XDG_CONFIG_HOME", "/x", "agent that Sandyard manages"),
            ("PATH", "/x", "sets it itself"),
            ("HOME", "/x", "sets it itself"),
            ("USER", "x", "sets it itself"),
            ("TERM", "dumb", "sets it itself"),
            ("TMPDIR", "/x", "sets it itself"),
            ("BROWSER", "x", "sets it itself"),
            ("NONO_CAP_FILE", "/x", "sets it itself"),
            ("SANDYARD_ANYTHING", "1", "SANDYARD_ or NONO_"),
            ("nono_x", "1", "SANDYARD_ or NONO_"),
            ("API_KEY", "1", "holds a key"),
            ("apiKey", "1", "holds a key"),
            ("MY_TOKEN", "1", "holds a key"),
            ("DB_PASSWORD", "1", "holds a key"),
            ("CLIENT_SECRET", "1", "holds a key"),
            ("DB_PASS", "1", "holds a key"),
            ("AWS_SECRET_ACCESS_KEY", "1", "holds a key"),
        ];
        for (name, value, word) in cases {
            let message = refused_reason(name, value);
            assert!(message.contains(word), "{name}: {message}");
        }
    }

    /// The value is not in the refusal, whichever rule refuses.
    #[test]
    fn a_refusal_never_shows_the_value() {
        for name in [
            "LD_PRELOAD",
            "PATH",
            "MY_TOKEN",
            "NODE_OPTIONS",
            "A B",
            "",
            "HTTP_PROXY",
        ] {
            refused_reason(name, "marker-value-7");
        }
        let long = "marker-value-8".repeat(400);
        refused_reason("OK_NAME", &long);
        refused_reason("OK_NAME", "marker\nvalue-9");
    }

    #[test]
    fn names_and_values_that_cannot_be_given_are_refused() {
        assert!(refused_reason("", "x").contains("empty"));
        for name in ["1A", "A B", "A-B", "A.B", "A\nB", "A\0B", "É", "A=B"] {
            assert!(
                refused_reason(name, "x").contains("not a plain"),
                "{name:?}"
            );
        }
        assert!(refused_reason(&"A".repeat(129), "x").contains("not a plain"));
        for value in ["a\nb", "a\0b", "a\tb", "a\x1bb", "a\rb", "\x7f"] {
            assert!(
                refused_reason("OK_NAME", value).contains("control character"),
                "{value:?}"
            );
        }
        assert!(refused_reason("OK_NAME", &"v".repeat(4097)).contains("longer"));
        refuse_variable("OK_NAME", &"v".repeat(4096)).unwrap();
    }

    #[test]
    fn a_value_that_looks_like_a_key_is_refused_and_not_shown() {
        // False keys, shaped like the real ones.
        for value in [
            "ghp_0123456789abcdefghijklmnopqrstuvwxyz",
            "github_pat_11AAAAAAA0abcdefghijkl_mnopqr",
            "sk-ant-api03-notarealkey",
            "AKIAABCDEFGHIJKLMNOP",
            "xoxb-123-456-notreal",
            "glpat-notarealtoken",
            "eyJhbGciOiJub25lIn0.eyJ4IjoxfQ.sig",
            "-----BEGIN PRIVATE KEY-----",
            "Authorization: Bearer abc",
            "https://user:pass@example.com/x",
            "Zm9vYmFyMTIzNDU2Nzg5MEFCQ0RFRkdISUpLTE1O",
        ] {
            let message = refused_reason("SETTING", value);
            assert!(message.contains("looks like a key"), "{message}");
        }
        refuse_variable("SETTING", "https://example.com/path").unwrap();
        refuse_variable("SETTING", "https://example.com:8443/a@b").unwrap();
    }

    /// Names that a first list let through: each runs code, loads a library, changes a server
    /// or a certificate that is trusted, or points at sockets and sign-ins.
    #[test]
    fn names_that_reach_code_servers_or_sign_ins_are_refused() {
        let loader = "loaded and started";
        let program = "other programs start";
        let code = "interpreter, a runtime or a build tool";
        let tls = "encryption settings";
        let reach = "a server, a socket or sign-ins";
        let agent = "agent that Sandyard manages";
        let secret = "holds a key";
        let cases: &[(&str, &[&str])] = &[
            (
                loader,
                &[
                    "GETCONF_DIR",
                    "RESOLV_HOST_CONF",
                    "GTK_MODULES",
                    "GTK_PATH",
                    "GIO_MODULE_DIR",
                    "GIO_EXTRA_MODULES",
                    "QT_PLUGIN_PATH",
                    "QT_QPA_PLATFORM_PLUGIN_PATH",
                    "QML_IMPORT_PATH",
                    "QML2_IMPORT_PATH",
                ],
            ),
            (
                program,
                &[
                    "GH_EDITOR",
                    "GH_PAGER",
                    "GH_BROWSER",
                    "GH_PATH",
                    "RSYNC_RSH",
                    "RSYNC_CONNECT_PROG",
                    "EXINIT",
                    "VIMINIT",
                    "VIM",
                    "VIMRUNTIME",
                ],
            ),
            (
                code,
                &[
                    "LUA_INIT_5_4",
                    "LUA_PATH_5_4",
                    "LUA_CPATH_5_4",
                    "LUA_INIT",
                    "NODE_COMPILE_CACHE",
                    "NODE_PRESERVE_SYMLINKS_MAIN",
                    "npm_execpath",
                    "npm_node_execpath",
                    "DOTNET_STARTUP_HOOKS",
                    "DOTNET_ADDITIONAL_DEPS",
                    "DOTNET_SHARED_STORE",
                    "CORECLR_PROFILER",
                    "CORECLR_ENABLE_PROFILING",
                    "COR_PROFILER_PATH",
                    "COR_ENABLE_PROFILING",
                    "ERL_FLAGS",
                    "ERL_AFLAGS",
                    "ERL_ZFLAGS",
                    "ERL_LIBS",
                    "ELIXIR_ERL_OPTIONS",
                    "R_PROFILE",
                    "R_PROFILE_USER",
                    "R_ENVIRON",
                    "R_ENVIRON_USER",
                    "R_LIBS",
                    "R_LIBS_USER",
                    "R_LIBS_SITE",
                    "PIXI_NO_CONFIG",
                    "PIXI_CONFIG_FILE",
                    "CONDA_CHANNELS",
                    "CONDARC",
                    "RATTLER_AUTH_FILE",
                    "RATTLER_HOME",
                    "ANACONDA_API_TOKEN",
                    "ANACONDA_CONFIG",
                ],
            ),
            (
                tls,
                &[
                    "PYTHONHTTPSVERIFY",
                    "PGSSLCERT",
                    "PGSSLKEY",
                    "PGSSLROOTCERT",
                ],
            ),
            (
                reach,
                &[
                    "GNUPGHOME",
                    "NETRC",
                    "PGPASSFILE",
                    "GOAUTH",
                    "GH_HOST",
                    "GH_CONFIG_DIR",
                    "DISPLAY",
                    "WAYLAND_DISPLAY",
                    "XAUTHORITY",
                    "DBUS_SESSION_BUS_ADDRESS",
                    "DBUS_SYSTEM_BUS_ADDRESS",
                    "KUBECONFIG",
                    "DOCKER_HOST",
                    "DOCKER_CONFIG",
                    "DOCKER_CONTEXT",
                ],
            ),
            (
                agent,
                &[
                    "OMP_PROFILE",
                    "OMP_DAEMON_DIR",
                    "PI_CONFIG_FILES",
                    "PI_CODING_AGENT_DIR",
                    "PI_AI_CODEX_CLIENT_VERSION",
                    "PI_AUTO_QA",
                    "OTEL_EXPORTER_OTLP_ENDPOINT",
                    "OLLAMA_HOST",
                    "LM_STUDIO_BASE_URL",
                    "LITELLM_BASE_URL",
                    // What Grok Build reads: its servers, its key and its switches.
                    "GROK_XAI_API_BASE_URL",
                    "GROK_DISABLE_AUTOUPDATER",
                    "GROK_DISABLE_EXPERIMENTS",
                    "XAI_API_KEY",
                    "XAI_ANYTHING",
                    "GOOGLE_GEMINI_BASE_URL",
                    "GOOGLE_GENAI_USE_VERTEXAI",
                    "GOOGLE_VERTEX_BASE_URL",
                    "AZURE_OPENAI_ENDPOINT",
                ],
            ),
            (secret, &["MYSQL_PWD", "PGPASS"]),
            // Grok's own too: the rule about the proxy sees it first.
            ("about the proxy", &["GROK_CLI_CHAT_PROXY_BASE_URL"]),
        ];
        let mut through = Vec::new();
        for (word, names) in cases {
            for name in *names {
                match refuse_variable(name, "1") {
                    Err(e) if e.message.contains(word) => {}
                    other => through.push((*name, other.map_err(|e| e.message))),
                }
            }
        }
        assert!(through.is_empty(), "{through:#?}");
        // What a build normally needs stays.
        for name in [
            "CC",
            "CFLAGS",
            "LDFLAGS",
            "GOCACHE",
            "GOMODCACHE",
            "PKG_CONFIG_PATH",
        ] {
            refuse_variable(name, "1").unwrap_or_else(|e| panic!("{name}: {}", e.message));
        }
    }

    /// `APIToken` and `SSHKey` are two words each.
    #[test]
    fn a_secret_word_after_capitals_is_seen() {
        for name in [
            "APIToken",
            "IDToken",
            "SSHKey",
            "AWSKey",
            "TOKENs",
            "MyAPIKeys",
        ] {
            let through = refuse_variable(name, "1");
            assert!(
                through.is_err_and(|e| e.message.contains("holds a key")),
                "{name}"
            );
        }
        refuse_variable("TOKENIZERS_PARALLELISM", "false").unwrap();
        refuse_variable("HTMLParser", "1").unwrap();
    }

    #[test]
    fn a_key_inside_a_longer_value_is_seen() {
        let mut through = Vec::new();
        for value in [
            "key=ghp_0123456789abcdefghij",
            "tok=sk-notarealkey",
            "t=eyJhbGciOiJub25lIn0.e30.x",
            "a=b=AKIAABCDEFGHIJKLMNOP",
            "https://example.com https://user:pass@example.com",
            "see https://a.example/x, then ftp://user:pass@b.example",
            "https://user@mail.example:pass@example.com",
            "https://ghp_0123456789abcdefghij@host.example/x.git",
            "https://host.example/sk-0123456789abcdefghij",
            "/srv/x/glpat-0123456789abcdefghij/y",
        ] {
            if refuse_variable("SETTING", value).is_ok() {
                through.push(value);
            }
        }
        assert!(through.is_empty(), "{through:#?}");
        // Paths and plain addresses pass, also with a folder that starts as a key does.
        for value in [
            "/usr/share/locale/sk-SK/LC_MESSAGES",
            "/var/cache/npm_config/pypi-mirror-for-the-project/hf_hub_cache_of_the_team",
            "https://example.com/a/b?x=1",
            "https://user@host.example/repo.git",
            "/usr/local/share/an/ordinary/path/to/a/file.txt",
        ] {
            refuse_variable("SETTING", value).unwrap_or_else(|e| panic!("{value}: {}", e.message));
        }
    }

    /// The longest value that is allowed, made of the characters that are written with more
    /// than one, is shown whole.
    #[test]
    fn a_long_value_is_shown_whole() {
        for (letter, count, written) in [
            ("\\", 4096, "\\\\"),
            ("\"", 4096, "\\\""),
            ("\u{202e}", 1365, "\\u{202e}"),
        ] {
            let value = letter.repeat(count);
            refuse_variable("SETTING", &value).unwrap();
            let lines = given_lines(&[("SETTING".to_owned(), value)], 0);
            let whole = format!("Given with -e: SETTING={}.", written.repeat(count));
            assert_eq!(lines, [whole], "{written}");
        }
    }

    /// Nothing that is named above the list, such as a path, can move the lines of `-e`.
    #[test]
    fn the_lines_of_e_stand_below_the_line_of_the_list() {
        let above = "The project is /x/Variables inside: none.\nVariables inside: A, B.\nLast.\n";
        let mut text = above.to_owned();
        add_given_lines(&mut text, &["Given with -e: B=1.".to_owned()]);
        assert_eq!(
            text,
            "The project is /x/Variables inside: none.\nVariables inside: A, B.\n\
             Given with -e: B=1.\nLast.\n"
        );
    }

    #[test]
    fn a_name_without_a_value_is_refused_even_when_the_owner_has_it() {
        // SAFETY of the test: only reads the variable that the process already has.
        let name = "PATH";
        assert!(std::env::var_os(name).is_some());
        for typed in [name, "NOT_SET_ANYWHERE_X", "ghp_0123456789abcdef", ""] {
            let refusal = given_variables(&[typed.to_owned()]).expect_err(typed);
            assert_eq!(refusal.kind, RefusalKind::InvalidCommand);
            assert!(
                refusal.message.contains("no value") || refusal.message.contains("without a value")
            );
            assert!(refusal.hint.unwrap().contains("-e NAME=VALUE"));
            if typed.starts_with("ghp_") {
                assert!(!refusal.message.contains(typed), "{}", refusal.message);
            }
        }
    }

    /// Every name that nono drops is refused before anything starts, and the 1Password names of
    /// nono with the reason that nono drops them. The control: a name beside them passes.
    #[test]
    fn every_name_that_nono_drops_is_refused_first() {
        for name in NONO_DROPS.exact {
            let refused = refuse_variable(name, "1").unwrap_err();
            assert!(refused.message.contains(name), "{}", refused.message);
        }
        for prefix in NONO_DROPS.prefixes {
            let name = format!("{prefix}X");
            assert!(refuse_variable(&name, "1").is_err(), "{name}");
        }
        for name in ["OP_CONNECT_HOST", "OP_SESSION_my", "op_session_x"] {
            let refused = refuse_variable(name, "x.example").unwrap_err();
            assert_eq!(
                refused.message,
                format!(
                    "The variable {name} cannot be given with -e: nono, which starts every yard, \
                     drops it from the environment of the yard, so the agent would never get it."
                )
            );
        }
        for name in ["OP_", "OP_A", "OP_VAULT", "op_vault", "oP_A", "OP_PROXY"] {
            let refused = refuse_variable(name, "marker-private").unwrap_err();
            assert!(refused.message.contains("1Password"), "{refused}");
            assert!(!refused.to_string().contains("marker-private"));
            assert_eq!(refused.hint.as_deref(), Some(ONE_PASSWORD_HINT));
        }
        for name in ["OPX_A", "OPTIONS", "SESSION_ID"] {
            refuse_variable(name, "x").unwrap();
        }
    }

    /// The list of [`NONO_DROPS`] was read in the source of one nono. Another one can drop more:
    /// read `is_dangerous_env_var` of that version again, and then change the checksums here.
    #[test]
    fn the_names_that_nono_drops_were_read_for_the_pinned_nono() {
        use crate::nono::*;
        let again = "read its list of dropped variables again";
        // Both on every computer, so that no pin changes unseen.
        assert_eq!(
            [NONO_X86_64_BINARY_SHA256, NONO_AARCH64_BINARY_SHA256],
            NONO_DROPS_READ_FOR,
            "nono {NONO_REQUIRED_VERSION} is pinned: {again}"
        );
        assert!(NONO_DROPS_READ_FOR.contains(&NONO_BINARY_SHA256), "{again}");
    }

    #[test]
    fn given_variables_keep_their_order_and_refuse_a_name_twice() {
        let typed = |words: &[&str]| words.iter().map(|w| w.to_string()).collect::<Vec<_>>();
        let given = given_variables(&typed(&["B_VAR=2", "A_VAR=a=b", "C_VAR="])).unwrap();
        let want = [("B_VAR", "2"), ("A_VAR", "a=b"), ("C_VAR", "")];
        assert_eq!(given, want.map(|(n, v)| (n.to_owned(), v.to_owned())));
        let twice = given_variables(&typed(&["A_VAR=1", "a_var=2"])).unwrap_err();
        assert!(twice.message.contains("given twice"), "{}", twice.message);
        assert_eq!(
            twice.hint.as_deref(),
            Some("Give each name once, as `-e NAME=VALUE`.")
        );
        let many: Vec<_> = (0..=MAX_GIVEN).map(|n| format!("V{n}=1")).collect();
        let too_many = given_variables(&many).unwrap_err();
        assert!(too_many.message.contains("At most"), "{}", too_many.message);
        assert_eq!(
            too_many.hint.as_deref(),
            Some("Give at most 32 variables with `-e`.")
        );
        assert_eq!(
            given_variables(&many[..MAX_GIVEN]).unwrap().len(),
            MAX_GIVEN
        );
    }

    #[test]
    fn the_lines_for_the_owner_show_the_values() {
        assert!(given_lines(&[], 0).is_empty());
        let given = [
            ("A_VAR".to_owned(), "x y".to_owned()),
            ("B_VAR".to_owned(), String::new()),
        ];
        assert_eq!(
            given_lines(&given, 0),
            ["Given with -e: A_VAR=x y, B_VAR=."]
        );
    }

    /// The supervisor has ended the yard for the other yards, and was killed before it could say so.
    #[test]
    fn an_end_that_was_not_told_counts_also_when_only_the_cause_is_another() {
        let dir = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let (time, run_id) = (Timestamp::now(), RunId::new("run-1").unwrap());
        let (reason, nono_audit) = (EndReason::MemoryLimitExceeded, NonoAuditStatus::Intact);
        let written = Some(MemoryCause::ForOtherYards);
        let mut log = open_run_log(&paths, &run_id).unwrap();
        let start = LogEvent::Start {
            time,
            run_id: run_id.clone(),
            yard: YardId::new("yard-1").unwrap(),
            preset: None,
            version: "1".into(),
            allowed_servers: Vec::new(),
            limits: Default::default(),
            worktree_id: None,
            shared_cpu_quota_percent: None,
            rules_checksum: "0".into(),
        };
        record_event(&mut log, start).unwrap();
        let last = LogEvent::End {
            time,
            reason,
            memory_cause: written,
            memory_unwritten: None,
            exit_code: None,
            nono_audit: nono_audit.clone(),
        };
        record_event(&mut log, last).unwrap();
        for (memory_cause, counts) in [(Some(MemoryCause::MemoryGuard), true), (written, false)] {
            let known = Ok(RunOutcome::Finished(RunEnd {
                reason,
                memory_cause,
                memory_held: None,
                memory_unwritten: None,
                exit_code: None,
                signal: None,
                nono_audit: nono_audit.clone(),
                log_path: None,
                blocked_hints: Vec::new(),
            }));
            let end = end_that_was_not_told(&paths.run_log_path(&run_id), &known);
            let cause = end.map(|end| end.memory_cause);
            assert_eq!(cause, counts.then_some(written), "{memory_cause:?}");
        }
    }

    #[test]
    fn an_unattended_launcher_that_missed_takeover_cannot_claim_the_final_answer() {
        let dir = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let time = Timestamp::now();
        // The launcher woke up to EOF after the service had already gone away.
        for attached in [false, true] {
            let run = new_run_id(&paths).unwrap();
            let mut log = open_run_log(&paths, &run).unwrap();
            let start = LogEvent::Start {
                time,
                run_id: run.clone(),
                yard: YardId::new("yard-1").unwrap(),
                preset: None,
                version: "1".into(),
                allowed_servers: Vec::new(),
                limits: Default::default(),
                worktree_id: None,
                shared_cpu_quota_percent: None,
                rules_checksum: "0".into(),
            };
            record_event(&mut log, start).unwrap();
            if attached {
                record_event(&mut log, LogEvent::Attached { time }).unwrap();
            }
            let end = LogEvent::End {
                time,
                reason: EndReason::CommandExited,
                memory_cause: None,
                memory_unwritten: None,
                exit_code: Some(0),
                nono_audit: NonoAuditStatus::Intact,
            };
            record_event(&mut log, end).unwrap();
            assert_eq!(
                was_taken_over(&log.path, &run, RunMode::Unattended, true),
                attached
            );
            assert!(!was_taken_over(&log.path, &run, RunMode::WaitedFor, true));
        }
    }

    /// The launcher can wake up before the supervisor has written why.
    #[test]
    fn the_launcher_waits_for_the_line_that_explains_the_end() {
        let dir = tempfile::tempdir().unwrap();
        let place = |name: &str| dir.path().join(name);
        let paths = SandyardPaths {
            config_file: place("config.toml"),
            yards_dir: place("yards"),
            reviews_dir: place("reviews"),
            logs_dir: place("logs"),
            runtime_dir: place("runtime"),
        };
        let time = Timestamp::now();
        let problem = |message: &str| LogEvent::Problem {
            time,
            message: message.to_owned(),
        };
        let last = |reason| LogEvent::End {
            time,
            reason,
            memory_cause: None,
            memory_unwritten: None,
            exit_code: Some(7),
            nono_audit: NonoAuditStatus::Intact,
        };
        let stopped = |end: &Option<RunEnd>| end.as_ref().map(|end| (end.reason, end.exit_code));
        let seven = Some((EndReason::CommandExited, Some(7)));
        let full = Some((EndReason::LogLimitExceeded, Some(7)));
        let broken = Some((EndReason::SupervisorError, Some(7)));
        let limit = Duration::from_secs(20);

        for (number, (lines, dropped, end)) in [
            (vec![texts::OUTPUT_DROPPED], Some(Dropped::During), None),
            (
                vec![texts::REST_DROPPED, ""],
                Some(Dropped::AtTheEnd),
                seven,
            ),
            (vec!["something else", ""], None, seven),
            // The line about the output may be what the log had no room for.
            (vec!["something else", "full"], Some(Dropped::Perhaps), full),
            // The same when the line could not be written for another reason.
            (
                vec!["something else", "broken"],
                Some(Dropped::Perhaps),
                broken,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let run_id = RunId::new(format!("run-{number}")).unwrap();
            let mut log = open_run_log(&paths, &run_id).unwrap();
            let start = LogEvent::Start {
                time,
                run_id: run_id.clone(),
                yard: YardId::new("yard-1").unwrap(),
                preset: None,
                version: "1".into(),
                allowed_servers: Vec::new(),
                limits: Default::default(),
                worktree_id: None,
                shared_cpu_quota_percent: None,
                rules_checksum: "0".into(),
            };
            record_event(&mut log, start).unwrap();
            // One more line at each look, from the third one on.
            let (mut looks, mut lines) = (0, lines.into_iter());
            let found = search_log(&paths.run_log_path(&run_id), Viewer::First, limit, || {
                looks += 1;
                if looks > 2 {
                    match lines.next() {
                        Some("") => {
                            record_event(&mut log, last(EndReason::CommandExited)).unwrap();
                        }
                        Some("full") => {
                            record_event(&mut log, last(EndReason::LogLimitExceeded)).unwrap();
                        }
                        Some("broken") => {
                            record_event(&mut log, last(EndReason::SupervisorError)).unwrap();
                        }
                        Some(line) => record_event(&mut log, problem(line)).unwrap(),
                        None => panic!("it looks too often"),
                    }
                }
                false
            });
            assert_eq!((found.dropped, stopped(&found.end)), (dropped, end));
            assert!(!found.service_ended);
        }

        // What was dropped before a terminal was attached is not missing in that terminal.
        let run_id = RunId::new("run-0").unwrap();
        let mut log = crate::log::open_run_log(&paths, &RunId::new("again").unwrap()).unwrap();
        let bytes = std::fs::read(paths.run_log_path(&run_id)).unwrap();
        assert!(!bytes.is_empty());
        std::fs::write(&log.path, &bytes).unwrap();
        log.bytes_written = bytes.len() as u64;
        record_event(&mut log, LogEvent::Attached { time }).unwrap();
        record_event(&mut log, last(EndReason::CommandExited)).unwrap();
        for (viewer, dropped) in [
            (Viewer::First, Some(Dropped::During)),
            (Viewer::Attached, None),
        ] {
            let found = search_log(&log.path, viewer, limit, || false);
            assert_eq!((found.dropped, stopped(&found.end)), (dropped, seven));
        }

        // Without any line, a service that has ended is the end of the search.
        let found = search_log(&place("nothing"), Viewer::First, limit, || true);
        assert!(found.dropped.is_none() && found.end.is_none() && found.service_ended);
    }

    #[test]
    fn preset_start_check_hook_is_called_and_key_route_allows_non_tty_without_sign_in() {
        use std::sync::atomic::{AtomicBool, Ordering};

        use crate::folders::ensure_private_dir;
        use crate::presets::get_preset;
        use crate::routes::PresetKeyRoute;
        use crate::types::PresetKind;

        static HOOK_CALLED: AtomicBool = AtomicBool::new(false);

        fn refuse_when_both_present(check: &PresetStartCheck<'_>) -> SandyardResult<()> {
            HOOK_CALLED.store(true, Ordering::SeqCst);
            if check.has_sign_in && check.routes.preset_key().is_some() {
                return Err(Refusal::new(
                    RefusalKind::InvalidRules,
                    format!(
                        "Conflicting sign-in and key route in yard {} ({:?}).",
                        check.yard_id, check.yard_home
                    ),
                ));
            }
            Ok(())
        }

        let dir = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let home = dir.path().join("home");
        ensure_private_dir(&home).unwrap();
        let layout = YardLayout {
            yard_id: YardId::new("claude-1").unwrap(),
            yard_dir: dir.path().to_path_buf(),
            staging_dir: None,
            yard_home: home.clone(),
            yard_rules_file: dir.path().join("rules.toml"),
            copy_dir: dir.path().join("copy"),
            copy_meta_file: dir.path().join("copy.json"),
            review_repo_dir: dir.path().join("review"),
            is_first_start: true,
        };
        let preset = get_preset(PresetKind::Claude).unwrap();
        let no_routes = RoutePlan::default();
        let with_key = RoutePlan {
            preset_key: Some(PresetKeyRoute {
                key_name: "anthropic".into(),
                route_name: "anthropic.key.sandyard.internal".into(),
                url: "http://anthropic.key.sandyard.internal".into(),
                env_var: "SANDYARD_KEY_ANTHROPIC".into(),
                host: "api.anthropic.com".into(),
                port: 443,
                header: "x-api-key".into(),
            }),
            ..RoutePlan::default()
        };

        // Without sign-in and without a key route, non-TTY is refused as in 0.1.
        HOOK_CALLED.store(false, Ordering::SeqCst);
        let err = check_preset_start_and_sign_in(
            &paths,
            Some(&preset),
            &layout,
            false,
            false,
            &no_routes,
            refuse_when_both_present,
        )
        .unwrap_err();
        assert!(HOOK_CALLED.load(Ordering::SeqCst));
        assert_eq!(err.kind, RefusalKind::SignInRequired);

        // Without sign-in, an active key route allows a non-TTY start.
        HOOK_CALLED.store(false, Ordering::SeqCst);
        let signed_in = check_preset_start_and_sign_in(
            &paths,
            Some(&preset),
            &layout,
            false,
            false,
            &with_key,
            refuse_when_both_present,
        )
        .unwrap();
        assert!(HOOK_CALLED.load(Ordering::SeqCst));
        assert!(!signed_in);

        // With both a sign-in file and a key route, a failing hook refuses before start
        // even when a TTY is available (F94 pattern).
        ensure_private_dir(&home.join(".claude")).unwrap();
        fs::write(home.join(&preset.sign_in_rel_path), "{}").unwrap();
        HOOK_CALLED.store(false, Ordering::SeqCst);
        let err = check_preset_start_and_sign_in(
            &paths,
            Some(&preset),
            &layout,
            false,
            true,
            &with_key,
            refuse_when_both_present,
        )
        .unwrap_err();
        assert!(HOOK_CALLED.load(Ordering::SeqCst));
        assert_eq!(err.kind, RefusalKind::InvalidRules);
        assert!(err.message.contains("Conflicting sign-in and key route"));
    }
}
