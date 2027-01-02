//! Routes: names below `sandyard.internal` that the filter hands over to the route process.
//!
//! An agent reaches a route with plain HTTP, such as `http://git.sandyard.internal/OWNER/REPO`.
//! nono sends that request on as `CONNECT git.sandyard.internal:80` and then the plain request,
//! as it does for all plain traffic. The filter recognises a route name after it has read and
//! checked the request, and before its port-80 and list checks: it accepts only port 80 and only
//! a route of this run, and never looks such a name up. It hands the connection to the route
//! process of the run over a private pair of sockets.
//!
//! The route process is a role of the one program. The supervisor starts it inside the limits of
//! the yard, without any secret in its arguments or its environment. It is not dumpable. The
//! routes that need a key or a token read it at each use, outside of the yard.
//!
//! A key route (Part 3) is `NAME.key.sandyard.internal` for a key that `sandyard key add` keeps
//! outside every yard. The yard gets a placeholder, fresh for each run, and the route puts the real
//! key in only after it has checked, at that moment and for that one request, the placeholder of
//! this run and this key, and the project's grant and the binding of the key as they are stored
//! now. It sends the request over HTTPS that it has verified itself, and nothing else.
//!
//! The model route, `model.sandyard.internal`, is served by [`crate::model::serve`] in a process of
//! its own, which has no other route.
//!
//! What a run has is its plan ([`RoutePlan`]): the routes, the variables that tell the agent
//! about them, and the servers that only a key route may reach. The plan is made in the same way
//! by the launcher, which prints the variables, and by the supervisor, which starts the yard
//! with them.

use std::fmt;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};

use crate::escape::escape_untrusted;
use crate::keys;
use crate::model::serve::{ModelRoute, Service};
use crate::presets;
use crate::push;
use crate::push::guard::{GitRoute, GitState};
use crate::terminal::{receive_files, send_files};
use crate::types::{
    AllowedServer, ConnectionDecision, EventSource, KeyBinding, LogEvent, PresetKind,
    ProjectIdentity, Refusal, RefusalKind, RouteRoleArgs, Rules, RunId, SandyardPaths,
    SandyardResult, StartAccess, StoredKey, Timestamp, ToldKey, ToldModel, ToldPush, ToldRoutes,
    YardId,
};

/// The ending of every route name. `.internal` is reserved for private use and never exists on
/// the internet.
pub const ROUTE_DOMAIN: &str = "sandyard.internal";
/// The one port of a route. The request is plain HTTP inside the yard's loopback path only.
pub const ROUTE_PORT: u16 = 80;
/// The Git route of a yard with pushing (Part 4).
pub const GIT_ROUTE: &str = "git.sandyard.internal";
/// The pull-request route of a yard with pushing (Part 4).
pub const PULLS_ROUTE: &str = "pulls.sandyard.internal";
/// The route to the model server of the owner.
pub const MODEL_ROUTE: &str = "model.sandyard.internal";
/// Environment variable given to a raw command when `--model-server` is active.
pub const MODEL_URL_ENV: &str = "SANDYARD_MODEL_URL";
/// Refusal hint prefix when a yard's guaranteed memory is too small for a model server.
pub(crate) const MODEL_MEMORY_HINT_PREFIX: &str =
    "Raise `memory` under `[shared]` in `~/.config/sandyard/config.toml`";
/// Dedicated hint when a named model server lists multiple models and `--model` was omitted, so
/// preview can preserve this refusal without substring matching on error messages.
pub(crate) const MODEL_AMBIGUOUS_HINT: &str = "Pass `--model ID` to pick one model for this run.";
/// Dedicated hint prefix when `--model` names an ID not listed on the chosen model server.
pub(crate) const MODEL_UNKNOWN_HINT_PREFIX: &str =
    "Choose one of the listed models with `--model ID`";
/// The ending of every key route (Part 3): `NAME.key.sandyard.internal`.
pub const KEY_ROUTE_DOMAIN: &str = "key.sandyard.internal";
/// The beginning of the two variables of a key route: `SANDYARD_KEY_NAME` holds the placeholder,
/// and `SANDYARD_KEY_NAME_URL` the address of the route.
pub const KEY_VARIABLE_PREFIX: &str = "SANDYARD_KEY_";

/// The servers that a yard with pushing never reaches directly (F78): Git over SSH.
pub const PUSHING_CLOSED: [(&str, u16); 3] = [
    ("github.com", 22),
    ("ssh.github.com", 443),
    ("ssh.github.com", 22),
];

/// Connections that the route process serves at the same moment. The next one is closed, with
/// a line in the log that has the rule [`ROUTE_BUSY`].
pub const MAX_ROUTE_CONNECTIONS: usize = 64;
/// The rule in the log for a connection that the route process closed unanswered, because it
/// has no room for one more.
pub const ROUTE_BUSY: &str = "route-busy";
/// The longest route name that the filter hands over.
const MAX_NAME: usize = 253;
/// What the route process reads of a request head before it answers on its own.
const MAX_HEAD: usize = 64 * 1024;
const HEAD_TIME: Duration = Duration::from_secs(5);
const READY_TIME: Duration = Duration::from_secs(10);
const MAX_SPEC: u64 = 1024 * 1024;
const READY: &[u8] = b"ready\n";
/// A line of the events is written at once, so that it never mixes with one of the filter.
const MAX_EVENT_LINE: usize = 4096;

/// Whether `host` is a route name: `sandyard.internal` itself or any name below it. Neither a
/// capital letter nor a dot at the end changes that.
pub fn is_route_name(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let host = host.strip_suffix('.').unwrap_or(&host);
    host == ROUTE_DOMAIN
        || host
            .strip_suffix(ROUTE_DOMAIN)
            .is_some_and(|above| above.ends_with('.'))
}

// ---------------------------------------------------------------------------
// The plan of a run
// ---------------------------------------------------------------------------

/// What a route does with a connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum RouteKind {
    /// `git.sandyard.internal`, served by [`push::guard`]. The yard pushes only its own
    /// branches; the project and the owner's folders tell the route where the App is stored.
    Git {
        /// The number of the permission that the start took over. Without it nothing is allowed.
        #[serde(default)]
        generation: Option<u64>,
        repository: String,
        yard: YardId,
        project_id: String,
        /// The grant that the start check found. A route without it does not start.
        grant_id: String,
        paths: SandyardPaths,
        #[serde(default)]
        app_id: Option<u64>,
    },
    /// `pulls.sandyard.internal`, served by [`push::pr`].
    Pulls(push::pr::PullRequestRoute),
    /// `NAME.key.sandyard.internal`: puts in the key `key`, bound to `host` and `port` when the run
    /// started, in place of `placeholder`, after the checks at the moment of insertion.
    Key {
        key: String,
        host: String,
        port: u16,
        placeholder: Placeholder,
        yard: YardId,
        /// The project that needs the key's grant at every use. A route without it does not start.
        grant_id: String,
        paths: SandyardPaths,
        /// The run's `own_addresses`: the addresses of this computer that only the rules know,
        /// for example a public address behind NAT. As for the filter, the server is never one
        /// of them, nor one of the addresses that the computer has itself.
        own_addresses: Vec<IpAddr>,
    },
    /// `model.sandyard.internal`, served by [`crate::model::serve`]. It is alone in its process.
    Model(ModelRoute),
    /// Only in a test build: answers every request with a fixed text, and holds nothing.
    #[cfg(any(test, debug_assertions))]
    Text { text: String },
}

/// One route of a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    /// The full name, for example `git.sandyard.internal`.
    pub name: String,
    pub kind: RouteKind,
}

/// Non-secret metadata for the key route serving a preset's model API host.
/// Never stores the real key or the run's placeholder value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresetKeyRoute {
    pub key_name: String,
    pub route_name: String,
    pub url: String,
    pub env_var: String,
    pub host: String,
    pub port: u16,
    pub header: String,
}

/// Non-secret metadata for an active `--model-server` route.
/// Never stores any real server key or the run's placeholder value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresetModelRoute {
    pub server: String,
    /// The server program, as the owner named it.
    pub program: crate::model::ModelProgram,
    pub address: String,
    pub place: crate::model::ModelPlace,
    pub certificate_sha256: String,
    pub models: Vec<String>,
    pub selected_model: Option<String>,
    pub max_request_bytes: usize,
    /// The version of the server with which this combination passed the real-task trial. None in a
    /// private trial build that tries another combination.
    pub passed_with: Option<&'static str>,
    pub url: String,
    pub closed_servers: Vec<AllowedServer>,
}

/// The routes of one run, and what follows from them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoutePlan {
    pub routes: Vec<Route>,
    /// The variables that the agent gets for its routes. They are part of the list that the
    /// starter expects, and nothing else may be there.
    pub variables: Vec<(String, String)>,
    /// Servers that this run reaches only through a key route (F69), or that stay closed for
    /// pushing (F78) or a model server (F182). They are taken out of the list of nono and of the
    /// filter, whatever the rules say.
    pub bound_servers: Vec<AllowedServer>,
    /// The resolved pushing target (including its GitHub App ID and repository/installation IDs).
    pub pushing_target: Option<push::github::PushTarget>,
    /// The key route serving the run's preset model API host, if one is bound.
    pub preset_key: Option<PresetKeyRoute>,
    /// The active `--model-server` route, if this run was started with `--model-server`.
    pub preset_model: Option<PresetModelRoute>,
    /// Per-run stand-in key given to a preset using `--model-server` (never the real server key).
    pub model_placeholder: Option<Placeholder>,
    /// What each name of `--skip-key` does in this run.
    pub skipped: Vec<(String, SkippedKey)>,
    /// The header of each key route, in the order of the key routes.
    pub key_headers: Vec<String>,
}

/// What it means for a run to do without a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkippedKey {
    /// The run would not have used it.
    NotUsed,
    /// No other key serves its server.
    NoOther(AllowedServer),
    /// These keys of the run serve its server.
    Others(AllowedServer, Vec<String>),
    /// Other keys of the run are for its server, but no request can use one of them.
    NoUsable(AllowedServer),
}

impl RoutePlan {
    /// The key route serving the run's preset model API host, if one is bound.
    pub fn preset_key(&self) -> Option<&PresetKeyRoute> {
        self.preset_key.as_ref()
    }

    /// The active `--model-server` route metadata, if any.
    pub fn model_route(&self) -> Option<&PresetModelRoute> {
        self.preset_model.as_ref()
    }

    /// The run's ephemeral stand-in key for [`Self::model_route`], if a preset uses it.
    pub fn model_placeholder(&self) -> Option<&str> {
        self.model_placeholder.as_ref().map(Placeholder::as_str)
    }

    /// The run's ephemeral placeholder for [`Self::preset_key`], if active.
    pub fn preset_key_placeholder(&self) -> Option<&str> {
        let preset_key = self.preset_key.as_ref()?;
        self.routes.iter().find_map(|route| match &route.kind {
            RouteKind::Key {
                key, placeholder, ..
            } if *key == preset_key.key_name => Some(placeholder.as_str()),
            _ => None,
        })
    }

    /// The route names, for nono's list and for the filter.
    pub fn names(&self) -> Vec<String> {
        self.routes.iter().map(|route| route.name.clone()).collect()
    }

    /// The names of the variables, in the order of [`RoutePlan::variables`].
    pub fn variable_names(&self) -> Vec<String> {
        self.variables
            .iter()
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// `servers` without the ones that only a key route may reach.
    pub fn without_bound(&self, servers: &[AllowedServer]) -> Vec<AllowedServer> {
        let bound = |server: &AllowedServer| self.bound_servers.contains(server);
        servers.iter().filter(|s| !bound(s)).cloned().collect()
    }

    /// What this plan makes the launcher say, for the start file.
    pub fn told(&self) -> ToldRoutes {
        let keys = self.routes.iter().filter_map(|route| match &route.kind {
            RouteKind::Key {
                key, host, port, ..
            } => Some((key, host, *port)),
            _ => None,
        });
        let keys = keys.zip(&self.key_headers);
        ToldRoutes {
            keys: keys
                .map(|((key, host, port), header)| ToldKey {
                    key: key.clone(),
                    host: host.clone(),
                    port,
                    header: header.clone(),
                })
                .collect(),
            variables: self.variable_names(),
            push: self.pushing_target.as_ref().map(|target| ToldPush {
                repository: target.repository.clone(),
                app_id: target.app_id,
                generation: target.generation,
            }),
            model: self.preset_model.as_ref().map(|model| ToldModel {
                server: model.server.clone(),
                program: model.program,
                address: model.address.clone(),
                certificate_sha256: model.certificate_sha256.clone(),
                models: model.models.clone(),
                closed_servers: model.closed_servers.clone(),
            }),
        }
    }

    /// Refuses when this plan of the supervisor is not the one that the owner was told.
    pub fn check_told(&self, told: &ToldRoutes) -> SandyardResult<()> {
        let ours = self.told();
        if ours == *told {
            return Ok(());
        }
        if let Some(model) = &told.model
            && ours.model.as_ref() != Some(model)
        {
            return Err(crate::model::changed_while_starting(&model.server));
        }
        Err(Refusal::new(
            RefusalKind::YardBusy,
            "The keys or the permission to push changed while this run started, so its first \
             message is no longer true. The agent has not started.",
        )
        .with_hint("Start it again."))
    }

    /// Step 4 of a start: a yard with pushing starts only when the rule check passes for the
    /// planned route's GitHub App. Gives how many short-lived tokens of the check GitHub did not
    /// revoke when asked.
    pub fn check_pushing(
        &self,
        paths: &SandyardPaths,
        check: impl FnOnce(&SandyardPaths, u64, &str, Option<(u64, u64)>) -> SandyardResult<u32>,
    ) -> SandyardResult<u32> {
        match &self.pushing_target {
            Some(target) => check(
                paths,
                target.app_id,
                &target.repository,
                (target.installation_id > 0 && target.repository_id > 0)
                    .then_some((target.installation_id, target.repository_id)),
            ),
            None => Ok(0),
        }
    }

    fn add(&mut self, name: &str, kind: RouteKind) -> SandyardResult<()> {
        if !is_route_name(name) || name.len() > MAX_NAME || name != name.to_ascii_lowercase() {
            return Err(internal(format!("{name:?} is no name of a route.")));
        }
        if self.routes.iter().any(|route| route.name == name) {
            return Err(internal(format!("The route {name} is there twice.")));
        }
        self.routes.push(Route {
            name: name.to_owned(),
            kind,
        });
        Ok(())
    }
}

impl ToldRoutes {
    /// `servers` without the ones that this run reaches only through a route, or with pushing on
    /// not at all: what [`RoutePlan::without_bound`] says of the plan that this was told of.
    pub fn without_bound(&self, servers: &[AllowedServer]) -> Vec<AllowedServer> {
        let of_a_key = |s: &AllowedServer| {
            let mut keys = self.keys.iter();
            keys.any(|key| key.host == s.host && key.port == s.port)
        };
        let of_pushing = |s: &AllowedServer| {
            self.push.is_some() && PUSHING_CLOSED.contains(&(s.host.as_str(), s.port))
        };
        let of_model = |s: &AllowedServer| {
            self.model
                .as_ref()
                .is_some_and(|model| model.closed_servers.contains(s))
        };
        let bound = |s: &&AllowedServer| of_a_key(s) || of_pushing(s) || of_model(s);
        servers.iter().filter(|s| !bound(s)).cloned().collect()
    }
}

fn attach_push_routes(
    plan: &mut RoutePlan,
    paths: &SandyardPaths,
    project_id: &str,
    yard: &YardId,
    target: push::github::PushTarget,
) -> SandyardResult<()> {
    let repository = target.repository.clone();
    let app_id = Some(target.app_id);
    plan.add(
        GIT_ROUTE,
        RouteKind::Git {
            generation: target.generation,
            repository: repository.clone(),
            yard: yard.clone(),
            project_id: project_id.to_owned(),
            grant_id: target.grant_id.clone(),
            paths: paths.clone(),
            app_id,
        },
    )?;
    plan.add(
        PULLS_ROUTE,
        RouteKind::Pulls(push::pr::PullRequestRoute {
            generation: target.generation,
            repository: repository.clone(),
            project_id: project_id.to_owned(),
            grant_id: target.grant_id.clone(),
            yard_id: yard.clone(),
            paths: paths.clone(),
            app_id,
        }),
    )?;
    plan.variables.push((
        push::pr::PULLS_URL_ENV.to_owned(),
        format!("http://{PULLS_ROUTE}/"),
    ));
    plan.pushing_target = Some(target);
    // F78: no way to GitHub but the route. Git over SSH, on port 22 or GitHub's port 443 for
    // SSH, is taken out of nono's list and the filter's, whatever the rules say.
    for (host, port) in PUSHING_CLOSED {
        plan.bound_servers.push(AllowedServer {
            host: host.to_owned(),
            port,
        });
    }
    Ok(())
}

/// The routes of the yard `yard` of `project`, read from the settings outside of every yard, under
/// the upgrade guard that the start already has. Nothing is sent anywhere: the rule check of a yard
/// with pushing is [`RoutePlan::check_pushing`].
///
/// `rules` are the run's effective rules, with its preset. A key gets a route only when the project
/// has its grant and its server is on their `allowed_servers` or is the model API host of `preset`.
/// That server is then taken out of the list of nono and of the filter (F69). The route refuses the
/// server's address as the filter does, with the same `own_addresses`. The preset's own variables
/// (such as `ANTHROPIC_BASE_URL` and `ANTHROPIC_API_KEY` for Claude Code) get the placeholder that
/// the route process checks. Each call makes new placeholders; the launcher uses only the names.
///
/// A key of 0.2 that belongs to no project yet refuses the start that it matches. `skip_keys` are
/// the names that this run does without, as if they were not stored.
pub fn plan_project_routes(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: &YardId,
    rules: &Rules,
    preset: Option<PresetKind>,
    skip_keys: &[String],
) -> SandyardResult<RoutePlan> {
    plan_routes_of_start(
        paths, project, yard, rules, preset, skip_keys, false, None, None,
    )
}

/// The same for a yard that may be a new one, which takes no pushing over from an earlier yard with
/// its name, and optionally attaches a per-run `--model-server` route.
#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_routes_of_start(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: &YardId,
    rules: &Rules,
    preset: Option<PresetKind>,
    skip_keys: &[String],
    is_new: bool,
    model_server: Option<&str>,
    model: Option<&str>,
) -> SandyardResult<RoutePlan> {
    let mut plan = RoutePlan::default();
    let grant_id = &project.grant_id;
    let closed_preset_servers = match (model_server, preset) {
        (Some(_), Some(kind)) => presets::model_server_closed_servers(kind)?,
        _ => Vec::new(),
    };
    let key_preset = model_server.is_none().then_some(preset).flatten();
    let run_keys = keys_of_run(
        paths,
        grant_id,
        rules,
        key_preset,
        skip_keys,
        &closed_preset_servers,
        &mut plan.skipped,
    )?;
    for binding in &run_keys {
        if rules.allowed_servers.contains(&server_of(binding)) {
            add_key_route(paths, grant_id, yard, rules, binding, &mut plan)?;
        }
    }
    if let Some(target) = push::apps::push_target_for_start(paths, project, yard, is_new)? {
        attach_push_routes(&mut plan, paths, &project.project_id, yard, target)?;
    }
    #[cfg(any(test, debug_assertions))]
    {
        test_routes(paths, &mut plan)?;
        if model_server.is_none() {
            test_model(paths, rules, &mut plan)?;
        }
    }
    if let Some(server_name) = model_server {
        attach_model_route(
            paths,
            rules,
            preset,
            server_name,
            model,
            closed_preset_servers,
            &mut plan,
        )?;
    } else if let Some(kind) = preset {
        attach_preset_key_route(paths, grant_id, yard, rules, kind, &run_keys, &mut plan)?;
    }
    Ok(plan)
}

/// The supervisor's own plan. It refuses the start when the launcher has told the owner another one,
/// for example because a grant was given or taken away since.
pub fn plan_told_routes(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: &YardId,
    rules: &Rules,
    preset: Option<PresetKind>,
    access: &StartAccess,
) -> SandyardResult<RoutePlan> {
    let plan = plan_routes_of_start(
        paths,
        project,
        yard,
        rules,
        preset,
        &access.skip_keys,
        false,
        access.model_server.as_deref(),
        access.model.as_deref(),
    )?;
    plan.check_told(&access.routes)?;
    Ok(plan)
}

fn model_lines_for_preset(preset: Option<PresetKind>) -> Vec<String> {
    let mut lines: Vec<String> = match preset {
        Some(PresetKind::Claude) => crate::model::tables::PAIRS
            .iter()
            .filter(|pair| pair.line.contains("/v1/messages"))
            .map(|pair| pair.line.to_owned())
            .collect(),
        Some(PresetKind::Codex) => crate::model::tables::PAIRS
            .iter()
            .filter(|pair| pair.line.contains("/v1/responses"))
            .map(|pair| pair.line.to_owned())
            .collect(),
        _ => crate::model::tables::lines(),
    };
    lines.dedup();
    lines
}

fn unknown_model_hint(server_name: &str) -> String {
    if crate::model::validate_new_model_name(server_name).is_ok() {
        format!(
            "{MODEL_UNKNOWN_HINT_PREFIX}, or update the server with \
             `sandyard model add {server_name} ... --model ID`."
        )
    } else {
        format!(
            "{MODEL_UNKNOWN_HINT_PREFIX}. {}",
            crate::printed::model_add_hint(server_name, String::new())
        )
    }
}

/// Attaches the `--model-server` route for this one run, closing all cloud and sign-in servers of
/// `preset`, verifying the model selection, passed-combination gate, and guaranteed memory limit.
fn attach_model_route(
    paths: &SandyardPaths,
    rules: &Rules,
    preset: Option<PresetKind>,
    server_name: &str,
    requested_model: Option<&str>,
    closed_servers: Vec<AllowedServer>,
    plan: &mut RoutePlan,
) -> SandyardResult<()> {
    let server = crate::model::load_model_server_checked(paths, server_name)?;
    // The owner has chosen this server, so a run without a key for it is no use.
    if server.has_key() {
        crate::model::require_usable_key(paths, server.name())?;
    }
    let (selected_models, selected_model) = match requested_model {
        Some(id) => {
            crate::model::validate_model_id(id)?;
            if !server.models().iter().any(|m| m == id) {
                return Err(Refusal::new(
                    RefusalKind::InvalidRules,
                    format!(
                        "Model `{}` is not listed on model server `{}` (available: {}).",
                        escape_untrusted(id.as_bytes(), 64),
                        server.name(),
                        server.models().join(", "),
                    ),
                )
                .with_hint(unknown_model_hint(server.name())));
            }
            (vec![id.to_owned()], Some(id.to_owned()))
        }
        None => {
            if preset.is_some() && server.models().len() != 1 {
                return Err(Refusal::new(
                    RefusalKind::InvalidCommand,
                    format!(
                        "Model server `{}` lists more than one model ({}), so Sandyard cannot \
                         choose one for this agent.",
                        server.name(),
                        server.models().join(", "),
                    ),
                )
                .with_hint(MODEL_AMBIGUOUS_HINT));
            }
            let sole = (server.models().len() == 1).then(|| server.models()[0].clone());
            (server.models().to_vec(), sole)
        }
    };
    let status = presets::check_model_combination(paths, preset, &server, &selected_models)?;
    let guaranteed = rules.limits.guaranteed();
    let store = crate::model::serve::store(guaranteed);
    let route = ModelRoute {
        paths: paths.clone(),
        server: server.name().to_owned(),
        program: server.program(),
        address: server.address(),
        certificate_sha256: server.certificate_sha256().to_owned(),
        models: selected_models.clone(),
        max_tokens: 32_000,
        lines: model_lines_for_preset(preset),
        store,
        times: crate::model::serve::Times::default(),
    };
    let limits = route.limits().map_err(|_| {
        let min_guaranteed = crate::model::serve::min_guaranteed_bytes();
        let min_guaranteed_mib = min_guaranteed.div_ceil(1024 * 1024);
        let min_shared_mib =
            (min_guaranteed * crate::types::GUARANTEED_PARTS).div_ceil(1024 * 1024);
        Refusal::new(
            RefusalKind::LimitsNotEnforced,
            format!(
                "This yard has only {} MiB of guaranteed memory, which leaves {} MiB for \
                 model-server requests; a yard with a model server needs at least \
                 {min_guaranteed_mib} MiB of guaranteed memory (by default at least \
                 {min_shared_mib}MiB of shared memory for all yards together).",
                guaranteed >> 20,
                store >> 20,
            ),
        )
        .with_hint(format!(
            "{MODEL_MEMORY_HINT_PREFIX} (for example 1280MiB), or start this yard with \
             `--guarantee-memory`."
        ))
    })?;

    for closed in &closed_servers {
        if !plan.bound_servers.contains(closed) {
            plan.bound_servers.push(closed.clone());
        }
    }
    let url = format!("http://{MODEL_ROUTE}");
    let mut placeholder = None;
    if let Some(kind) = preset {
        let model_id = selected_model.as_deref().ok_or_else(|| {
            internal("A preset model route was planned without a model ID.".to_owned())
        })?;
        let token = Placeholder::new(MODEL_ROUTE)?;
        let extra_vars = presets::model_route_env(kind, &url, model_id, token.as_str())?;
        for (var_name, var_value) in extra_vars {
            if plan.variables.iter().any(|(other, _)| other == &var_name) {
                return Err(Refusal::new(
                    RefusalKind::InvalidRules,
                    format!(
                        "The model server route gives the variable {var_name} twice. Remove the \
                         conflicting route or key."
                    ),
                ));
            }
            plan.variables.push((var_name, var_value));
        }
        placeholder = Some(token);
    } else {
        if plan
            .variables
            .iter()
            .any(|(other, _)| other == MODEL_URL_ENV)
        {
            return Err(Refusal::new(
                RefusalKind::InvalidRules,
                format!("The model server route gives the variable {MODEL_URL_ENV} twice."),
            ));
        }
        plan.variables.push((MODEL_URL_ENV.to_owned(), url.clone()));
    }
    plan.add(MODEL_ROUTE, RouteKind::Model(route))?;
    plan.model_placeholder = placeholder;
    plan.preset_model = Some(PresetModelRoute {
        server: server.name().to_owned(),
        program: server.program(),
        address: server.address().to_string(),
        place: server.place(),
        certificate_sha256: server.certificate_sha256().to_owned(),
        models: selected_models,
        selected_model,
        max_request_bytes: limits.bytes,
        passed_with: match status {
            presets::ModelCombinationStatus::Passed(version) => Some(version),
            presets::ModelCombinationStatus::TrialBuild => None,
        },
        url,
        closed_servers,
    });
    Ok(())
}

/// Only in a test build: the routes of the file `test-routes` beside the owner's `config.toml`.
/// Each line is `LABEL VARIABLE TEXT`: the route `LABEL.sandyard.internal` answers with `TEXT`,
/// and the agent gets `VARIABLE=http://LABEL.sandyard.internal/`. A release build never reads
/// this file.
#[cfg(any(test, debug_assertions))]
fn test_routes(paths: &SandyardPaths, plan: &mut RoutePlan) -> SandyardResult<()> {
    let file = paths.config_file.with_file_name("test-routes");
    let text = match std::fs::read_to_string(&file) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(internal(format!("The test routes cannot be read: {e}."))),
    };
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let mut words = line.splitn(3, ' ');
        let (Some(label), Some(variable), Some(answer)) =
            (words.next(), words.next(), words.next())
        else {
            return Err(internal(format!(
                "A test route is not LABEL VARIABLE TEXT: {line:?}"
            )));
        };
        let label_ok = (1..=30).contains(&label.len())
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        let variable_ok = variable.starts_with("SANDYARD_TEST_")
            && variable
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
        if !label_ok || !variable_ok || answer.len() > 1024 {
            return Err(internal(format!(
                "A test route is not LABEL VARIABLE TEXT: {line:?}"
            )));
        }
        let name = format!("{label}.{ROUTE_DOMAIN}");
        plan.variables
            .push((variable.to_owned(), format!("http://{name}/")));
        plan.add(
            &name,
            RouteKind::Text {
                text: answer.to_owned(),
            },
        )?;
    }
    Ok(())
}

/// Only in a test build: the model route of the file `test-model` beside the owner's `config.toml`.
/// Its one line is `SERVER MODEL...`: a server of the owner's list, and the models that the run may
/// use. The agent gets `SANDYARD_TEST_MODEL_URL`. A test build is not optimized, so a very large
/// request gets more time. A release build never reads this file.
#[cfg(any(test, debug_assertions))]
fn test_model(paths: &SandyardPaths, rules: &Rules, plan: &mut RoutePlan) -> SandyardResult<()> {
    let file = paths.config_file.with_file_name("test-model");
    let text = match std::fs::read_to_string(&file) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(internal(format!("The test model cannot be read: {e}."))),
    };
    let mut words = text.split_whitespace().map(str::to_owned);
    let name = words.next().unwrap_or_default();
    let server = crate::model::load_model_server(paths, &name)?;
    let route = ModelRoute {
        paths: paths.clone(),
        server: name,
        program: server.program(),
        address: server.address(),
        certificate_sha256: server.certificate_sha256().to_owned(),
        models: words.collect(),
        max_tokens: 32_000,
        lines: crate::model::tables::lines(),
        store: crate::model::serve::store(rules.limits.guaranteed()),
        times: crate::model::serve::Times {
            check: Duration::from_secs(300),
            place: Duration::from_secs(300),
            ..Default::default()
        },
    };
    plan.variables.push((
        "SANDYARD_TEST_MODEL_URL".to_owned(),
        format!("http://{MODEL_ROUTE}"),
    ));
    plan.add(MODEL_ROUTE, RouteKind::Model(route))
}

// ---------------------------------------------------------------------------
// The supervisor's side
// ---------------------------------------------------------------------------

/// What `internal-route` reads from its spec file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteSpec {
    pub run_id: RunId,
    pub routes: Vec<Route>,
}

/// A private pair of sockets for handing over connections: one message for each, with the route
/// name and one open file. The filter gets one end, and the route process the other.
pub fn route_link() -> SandyardResult<(OwnedFd, OwnedFd)> {
    let mut ends = [0 as RawFd; 2];
    let kind = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC;
    // SAFETY: `ends` has room for the two numbers that the call writes.
    let made = unsafe { libc::socketpair(libc::AF_UNIX, kind, 0, ends.as_mut_ptr()) };
    if made != 0 {
        return Err(internal(format!(
            "The link to the route process cannot be made: {}.",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: the call above returned two new descriptors, and nothing else owns them.
    Ok(unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) })
}

/// Sends one connection over the link: the route name and the open file. The filter calls this
/// for each route connection.
pub fn hand_over(link: &UnixStream, name: &str, connection: &impl AsFd) -> io::Result<()> {
    if name.is_empty() || name.len() > MAX_NAME {
        return Err(io::Error::other("no route name"));
    }
    send_files(link, name.as_bytes(), &[connection.as_fd()])
}

/// The running route process of one yard. Dropping it ends the process.
#[derive(Debug)]
pub struct RouteHandle {
    child: Child,
}

impl RouteHandle {
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Whether the process has ended, without waiting.
    pub fn has_ended(&mut self) -> bool {
        !matches!(self.child.try_wait(), Ok(None))
    }
}

impl Drop for RouteHandle {
    fn drop(&mut self) {
        let _ = crate::supervisor::end_group(&mut self.child);
    }
}

/// Starts the route process of a run. `link` is its end of [`route_link`], and `event_fd` the
/// writing end of the pipe for the events of the log. As for the filter, the kernel ends the
/// process when the calling **thread** ends.
pub fn spawn_route_process(
    program: &Path,
    spec: &RouteSpec,
    link: OwnedFd,
    event_fd: OwnedFd,
) -> SandyardResult<RouteHandle> {
    let failed = |e: io::Error| internal(format!("The route process could not be started: {e}."));
    let json = serde_json::to_vec(spec).map_err(|e| failed(e.into()))?;
    let (spec_end, mut spec_writer) = io::pipe().map_err(failed)?;
    let (mut ready, routes_end) = UnixStream::pair().map_err(failed)?;
    let given = [link.as_raw_fd(), event_fd.as_raw_fd()];
    let mut command = Command::new(program);
    command
        .args(["internal-route", "--spec", "/dev/stdin"])
        .args(["--handoff-fd", &given[0].to_string()])
        .args(["--event-fd", &given[1].to_string()])
        // No secret, and nothing of the owner's environment.
        .env_clear()
        .env("HOME", "/nonexistent")
        .current_dir("/")
        .stdin(spec_end)
        .stdout(OwnedFd::from(routes_end))
        .stderr(Stdio::null())
        .process_group(0);
    // The Git, pull-request, key, and model routes read a secret at each use.
    let reads_secrets = |r: &Route| {
        matches!(
            r.kind,
            RouteKind::Git { .. }
                | RouteKind::Pulls(..)
                | RouteKind::Key { .. }
                | RouteKind::Model(..)
        )
    };
    if spec.routes.iter().any(reads_secrets) {
        command.envs(runtime_dir());
    }
    // A key route looks its server up itself, with the same checks as the filter, which refuse a
    // search domain of the system's resolver.
    if spec
        .routes
        .iter()
        .any(|r| matches!(r.kind, RouteKind::Key { .. }))
    {
        command.env("LOCALDOMAIN", "");
    }
    // SAFETY: between fork and exec the closure only makes two kinds of system call, both
    // async-signal-safe, on numbers copied before the fork. Both files are open until `spawn`
    // has returned.
    unsafe {
        command.pre_exec(move || {
            let all = libc::CLOSE_RANGE_CLOEXEC as libc::c_int;
            if libc::close_range(3, libc::c_uint::MAX, all) < 0 {
                return Err(io::Error::last_os_error());
            }
            for fd in given {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let child = command.spawn().map_err(failed)?;
    drop((command, link, event_fd));
    let mut handle = RouteHandle { child };
    spec_writer.write_all(&json).map_err(failed)?;
    drop(spec_writer);
    // The route process says `ready`, or why not, before the yard starts.
    let said = first_line(&mut ready);
    if said == READY {
        return Ok(handle);
    }
    let _ = crate::supervisor::end_group(&mut handle.child);
    Err(serde_json::from_slice(&said)
        .unwrap_or_else(|_| internal("The route process ended before it was ready.".to_owned())))
}

/// `XDG_RUNTIME_DIR` of the supervisor, which `systemd-creds --user` needs to read the App's
/// key at each use. It names a folder and holds no secret.
fn runtime_dir() -> Option<(&'static str, std::ffi::OsString)> {
    std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|dir| !dir.is_empty())
        .map(|dir| ("XDG_RUNTIME_DIR", dir))
}

/// The first line that the route process says: [`READY`], or its refusal as JSON. Its end of the
/// pair stays open while it runs, so this reads up to the end of the line and never waits for the
/// end of the process. At most [`READY_TIME`] in all.
fn first_line(ready: &mut UnixStream) -> Vec<u8> {
    let end = Instant::now() + READY_TIME;
    let (mut said, mut buffer) = (Vec::new(), [0u8; 4096]);
    while !said.contains(&b'\n') && (said.len() as u64) < MAX_SPEC {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() || ready.set_read_timeout(Some(left)).is_err() {
            break;
        }
        match ready.read(&mut buffer) {
            Ok(0) => break,
            Ok(size) => said.extend_from_slice(&buffer[..size]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    said
}

// ---------------------------------------------------------------------------
// The route process
// ---------------------------------------------------------------------------

/// The role `internal-route`. It serves connections until the filter closes its end of the
/// link.
pub fn run_route_role(args: &RouteRoleArgs) -> SandyardResult<()> {
    // SAFETY: both options take plain numbers and no pointer.
    unsafe {
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0
            || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0
        {
            return Err(internal(
                "The route process cannot protect itself.".to_owned(),
            ));
        }
    }
    let mut told = UnixStream::from(
        io::stdout()
            .as_fd()
            .try_clone_to_owned()
            .map_err(io_error)?,
    );
    let prepared = prepare(args).and_then(|(spec, link, events)| {
        let guard = route_guard(&spec)?;
        let model = model_service(&spec)?;
        Ok((spec, link, events, guard, model))
    });
    let line = match &prepared {
        Ok(_) => READY.to_vec(),
        Err(refusal) => {
            let mut line = serde_json::to_vec(refusal).unwrap_or_default();
            line.push(b'\n');
            line
        }
    };
    let _ = told.write_all(&line);
    drop(told);
    let (spec, link, events, _guard, model) = prepared?;
    match model {
        Some(model) => serve_model_link(&model, &link, events),
        None => serve_link(&spec, &link, events),
    }
    Ok(())
}

/// The model route of a process that has nothing else.
fn model_service(spec: &RouteSpec) -> SandyardResult<Option<Arc<Service>>> {
    let is_model = |route: &Route| matches!(route.kind, RouteKind::Model(_));
    match spec.routes.as_slice() {
        [
            Route {
                name,
                kind: RouteKind::Model(route),
            },
        ] if name == MODEL_ROUTE => Ok(Some(Arc::new(Service::new(route)?))),
        routes if routes.iter().any(is_model) => Err(internal(
            "The model route needs a process of its own.".to_owned(),
        )),
        _ => Ok(None),
    }
}

/// [`serve_link`] for the process of the model route.
fn serve_model_link(model: &Arc<Service>, link: &UnixStream, events: File) {
    let events = Arc::new(Mutex::new(events));
    let mut name = [0u8; MAX_NAME];
    loop {
        let (size, [connection]) = match receive_files::<1>(link, &mut name) {
            Ok(received) => received,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        if &name[..size] != MODEL_ROUTE.as_bytes() {
            continue;
        }
        let (log, busy) = (Arc::clone(&events), Arc::clone(&events));
        let served = model.take(
            UnixStream::from(connection),
            move |event| write_event(&log, event),
            move || {
                write_event(&busy, &busy_event(MODEL_ROUTE));
            },
        );
        if !served {
            write_event(&events, &busy_event(MODEL_ROUTE));
        }
    }
}

/// Serves the connections that come over `link`, until its other end is closed.
fn serve_link(spec: &RouteSpec, link: &UnixStream, events: File) {
    // The Git route keeps its push token in memory, for every connection of the run.
    let git = spec.routes.iter().find_map(|route| match &route.kind {
        RouteKind::Git {
            generation,
            repository,
            yard,
            project_id,
            grant_id,
            paths,
            app_id,
        } => Some(Arc::new(GitState::new(GitRoute {
            generation: *generation,
            repository: repository.clone(),
            yard: yard.clone(),
            project_id: project_id.clone(),
            grant_id: grant_id.clone(),
            paths: paths.clone(),
            app_id: *app_id,
        }))),
        _ => None,
    });
    let busy = Arc::new(AtomicUsize::new(0));
    let events = Arc::new(Mutex::new(events));
    let mut name = [0u8; MAX_NAME];
    loop {
        // Ends when the filter is gone, or sends something that is not one name and one file.
        let (size, [connection]) = match receive_files::<1>(link, &mut name) {
            Ok(received) => received,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        let name = String::from_utf8_lossy(&name[..size]).into_owned();
        let connection = UnixStream::from(connection);
        let Some(route) = spec.routes.iter().find(|route| route.name == name).cloned() else {
            // The filter hands over only the routes of this run.
            continue;
        };
        if busy.fetch_add(1, Ordering::SeqCst) >= MAX_ROUTE_CONNECTIONS {
            busy.fetch_sub(1, Ordering::SeqCst);
            // Closed unanswered, but not without its line: the filter has logged it as allowed.
            write_event(&events, &busy_event(&name));
            continue;
        }
        let (done, for_lines, git) = (Arc::clone(&busy), Arc::clone(&events), git.clone());
        let started = thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || {
                serve(&route, git.as_deref(), connection, &for_lines);
                done.fetch_sub(1, Ordering::SeqCst);
                // Its place is free again, so a line that waits for the end of a minute holds
                // none of them.
                if let (RouteKind::Git { .. }, Some(git)) = (&route.kind, git.as_deref()) {
                    push::guard::log_held_back(git, &|event| write_event(&for_lines, event));
                }
            });
        // The service has no room for another thread just now, for example because the agent
        // has all its processes: this one connection ends unanswered, and the next may be served.
        // The closure with the connection was dropped, so the yard sees the connection close.
        if started.is_err() {
            busy.fetch_sub(1, Ordering::SeqCst);
            write_event(&events, &busy_event(&name));
        }
    }
}

/// The line for a connection to `route` that is closed unanswered for lack of room. It is a
/// refused connection like those of the filter, whose pipe it goes through. So the log joins
/// equal lines of a minute into one line with a count, and a yard that asks again and again
/// makes the log no longer.
fn busy_event(route: &str) -> LogEvent {
    LogEvent::Connection {
        time: Timestamp::now(),
        source: EventSource::Filter,
        host: route.to_owned(),
        port: ROUTE_PORT,
        decision: ConnectionDecision::Blocked,
        rule: ROUTE_BUSY.to_owned(),
        address: None,
        bytes_sent: 0,
        bytes_received: 0,
        count: 1,
    }
}

fn route_guard(spec: &RouteSpec) -> SandyardResult<Option<crate::upgrade::Guard>> {
    let mut owner = None;
    for route in &spec.routes {
        let paths = match &route.kind {
            RouteKind::Git { paths, .. } | RouteKind::Key { paths, .. } => paths,
            RouteKind::Pulls(pr) => &pr.paths,
            RouteKind::Model(model) => &model.paths,
            #[cfg(any(test, debug_assertions))]
            RouteKind::Text { .. } => continue,
        };
        if owner.is_some_and(|previous| previous != paths) {
            return Err(internal("The routes have different owner folders.".into()));
        }
        owner = Some(paths);
    }
    match owner {
        Some(paths) => crate::upgrade::before(paths, crate::upgrade::Operation::RouteHelper),
        None => Ok(None),
    }
}

fn prepare(args: &RouteRoleArgs) -> SandyardResult<(RouteSpec, UnixStream, File)> {
    let mut json = Vec::new();
    File::open(&args.spec_path)
        .and_then(|file| file.take(MAX_SPEC).read_to_end(&mut json))
        .map_err(io_error)?;
    let spec: RouteSpec = serde_json::from_slice(&json)
        .map_err(|e| internal(format!("The plan of the routes cannot be read: {e}.")))?;
    for route in &spec.routes {
        if !is_route_name(&route.name) {
            return Err(internal(format!("{:?} is no name of a route.", route.name)));
        }
        // A short repository name keeps every event of the route within one write to the pipe.
        match &route.kind {
            RouteKind::Git { repository, .. } => {
                push::github::parse_repository_slug(repository)?;
            }
            RouteKind::Pulls(pr) => {
                push::github::parse_repository_slug(&pr.repository)?;
            }
            RouteKind::Key { .. } | RouteKind::Model(_) => {}
            #[cfg(any(test, debug_assertions))]
            RouteKind::Text { .. } => {}
        }
        if let RouteKind::Key {
            key,
            host,
            port,
            placeholder,
            grant_id,
            ..
        } = &route.kind
        {
            check_planned_key(key, grant_id, host, *port, placeholder)?;
        }
    }
    let link = UnixStream::from(take_fd(args.handoff_fd)?);
    let events = File::from(take_fd(args.event_fd)?);
    Ok((spec, link, events))
}

fn take_fd(fd: RawFd) -> SandyardResult<OwnedFd> {
    // SAFETY: `F_GETFD` only asks whether the number is open.
    if fd < 3 || unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
        return Err(internal(format!(
            "The route process was not given the file {fd}."
        )));
    }
    // SAFETY: the number is open. It was passed to this process for this one use, and each of the
    // two numbers is taken once, before anything else could own it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Serves one connection. A part that returns an error has not answered: then the route process
/// answers with the refusal, and logs it.
///
/// **For the routes of Part 4:** `serve` of [`push::guard`] and [`push::pr`] returns an error
/// only before it has written anything to the yard.
fn serve(route: &Route, git: Option<&GitState>, connection: UnixStream, events: &Mutex<File>) {
    let answer = connection.try_clone();
    let result = match (&route.kind, git) {
        (RouteKind::Git { .. }, Some(git)) => {
            push::guard::serve(connection, git, &|event| write_event(events, event))
        }
        (RouteKind::Git { .. }, None) => Err(internal("The Git route has no state.".to_owned())),
        (RouteKind::Pulls(pr), _) => {
            push::pr::serve(connection, pr, |event| write_event(events, event))
        }
        // A key route answers and logs every refusal itself.
        (RouteKind::Key { .. }, _) => {
            serve_key(route, connection, events);
            Ok(())
        }
        // Its process never comes here, see `run_route_role`.
        (RouteKind::Model(_), _) => Err(internal("The model route is elsewhere.".to_owned())),
        #[cfg(any(test, debug_assertions))]
        (RouteKind::Text { text }, _) => answer_text(connection, text),
    };
    let (Err(refusal), Ok(mut answer)) = (result, answer) else {
        return;
    };
    let time = Timestamp::now();
    let reason = Some(refusal.code.clone());
    let event = match &route.kind {
        RouteKind::Git { repository, .. } => Some(LogEvent::Push {
            time,
            decision: ConnectionDecision::Blocked,
            repository: repository.clone(),
            reference: String::new(),
            old_commit: String::new(),
            new_commit: String::new(),
            forced: false,
            reason,
        }),
        RouteKind::Pulls(pr) => Some(LogEvent::PullRequest {
            time,
            decision: ConnectionDecision::Blocked,
            repository: pr.repository.clone(),
            branch: String::new(),
            number: None,
            reason,
        }),
        RouteKind::Key { .. } | RouteKind::Model(_) => None,
        #[cfg(any(test, debug_assertions))]
        RouteKind::Text { .. } => None,
    };
    // No answer without its event: a refusal that cannot be logged ends the connection.
    if let Some(event) = event
        && !write_event(events, &event)
    {
        return;
    }
    let _ = read_head(&mut answer);
    let status = match refusal.kind {
        RefusalKind::NotBuilt => "501 Not Implemented",
        _ => "403 Forbidden",
    };
    let body = format!("sandyard: refused: {}\n", refusal.code);
    let _ = write!(
        answer,
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
}

/// Writes one event as one line, in one write of at most `PIPE_BUF` bytes, so that it never mixes
/// with a line of the filter in the same pipe. Returns whether the line is in the pipe.
///
/// The filter's end of the pipe is the same open file, and Tokio makes it non-blocking for both
/// processes. A full pipe then answers `WouldBlock`, and this waits until the supervisor has read
/// enough. It gives up only when nobody can read the pipe any more.
fn write_event(events: &Mutex<File>, event: &LogEvent) -> bool {
    let Ok(mut line) = serde_json::to_vec(event) else {
        return false;
    };
    line.push(b'\n');
    if line.len() > MAX_EVENT_LINE {
        return false;
    }
    let mut events = events.lock().unwrap_or_else(|e| e.into_inner());
    loop {
        match events.write(&line) {
            // A pipe writes a line of at most `PIPE_BUF` bytes whole or not at all.
            Ok(size) => return size == line.len(),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if !wait_for_room(&events) {
                    return false;
                }
            }
            Err(_) => return false,
        }
    }
}

/// Waits until the pipe can take a line again, or has no reader any more.
fn wait_for_room(pipe: &File) -> bool {
    let mut wanted = libc::pollfd {
        fd: pipe.as_raw_fd(),
        events: libc::POLLOUT,
        revents: 0,
    };
    loop {
        // SAFETY: `wanted` is one valid `pollfd` for an open file that `pipe` keeps open.
        let ready = unsafe { libc::poll(&raw mut wanted, 1, -1) };
        if ready < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return ready > 0 && wanted.revents & (libc::POLLERR | libc::POLLHUP) == 0;
    }
}

/// Reads a request head, up to its empty line, at most [`MAX_HEAD`] bytes and for at most
/// [`HEAD_TIME`]. Returns its first line.
fn read_head(connection: &mut UnixStream) -> io::Result<String> {
    connection.set_read_timeout(Some(HEAD_TIME))?;
    head_from(connection)
}

/// The end of a neighbour's child or another signal can interrupt a read with a time limit. That is no
/// end of the request: without the rest of it, the yard would get a reset and not the refusal.
fn head_from(connection: &mut impl Read) -> io::Result<String> {
    let mut head = Vec::with_capacity(1024);
    let mut buffer = [0u8; 4096];
    while head.len() < MAX_HEAD && !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let size = match connection.read(&mut buffer) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            read => read?,
        };
        if size == 0 {
            break;
        }
        head.extend_from_slice(&buffer[..size]);
    }
    let first = head.split(|b| *b == b'\r').next().unwrap_or_default();
    Ok(escape_untrusted(first, 200))
}

/// The test route: reads the request head and answers with the text and the request line.
#[cfg(any(test, debug_assertions))]
fn answer_text(mut connection: UnixStream, text: &str) -> SandyardResult<()> {
    let line = read_head(&mut connection).map_err(io_error)?;
    let body = format!("{text}\n{line}\n");
    let answer = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    connection.write_all(answer.as_bytes()).map_err(io_error)?;
    let _ = connection.shutdown(std::net::Shutdown::Write);
    Ok(())
}

// ---------------------------------------------------------------------------
// Key routes (Part 3)
// ---------------------------------------------------------------------------

/// The random part of a placeholder: 128 bits.
const PLACEHOLDER_BYTES: usize = 16;
/// The beginning of a placeholder for the servers whose programs look at it, and for all others.
const PLACEHOLDER_PREFIXES: &[(&str, &str)] = &[
    ("api.anthropic.com", "sk-ant-api03-"),
    ("api.openai.com", "sk-proj-"),
    ("api.x.ai", "xai-"),
];
const PLACEHOLDER_PREFIX: &str = "sandyard-key-";
/// The most of a request body that a key route reads (an API call, never a stream).
const MAX_KEY_BODY: usize = 1024 * 1024;
/// How long a key route waits for the rest of a request, and for room in the yard's socket.
const KEY_YARD_TIME: Duration = Duration::from_secs(30);
/// How long a key route waits for the server, for the connection and for each part of the
/// answer. A model can think for minutes before it answers.
const KEY_SERVER_CONNECT_TIME: Duration = Duration::from_secs(15);
const KEY_SERVER_IDLE_TIME: Duration = Duration::from_secs(600);
/// Informational answers (`100 Continue` and the like) that a server may send before its answer.
const MAX_INFORMATIONAL: usize = 8;
/// A key whose base64 form is shorter than this is masked only as it is.
const MIN_MASKED_FORM: usize = 8;
/// The end of an answer is masked when it is at least this much of the beginning of a form of the
/// key: a cut answer must not end with the first part of the key.
const MIN_MASKED_PREFIX: usize = 4;

/// The placeholder of one key in one run: what the yard sends in place of the key. It is no
/// secret of the owner, but it is the yard's, so it is never shown in `Debug` or in a log.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Placeholder(String);

impl Placeholder {
    /// A new placeholder for a key bound to `host`: 128 random bits as hex, after the beginning
    /// that the agent of that server expects.
    pub fn new(host: &str) -> SandyardResult<Self> {
        let mut random = [0u8; PLACEHOLDER_BYTES];
        File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut random))
            .map_err(|e| internal(format!("A placeholder cannot be made: {e}.")))?;
        let prefix = PLACEHOLDER_PREFIXES
            .iter()
            .find(|(server, _)| *server == host)
            .map_or(PLACEHOLDER_PREFIX, |(_, prefix)| prefix);
        let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
        Ok(Self(format!("{prefix}{hex}")))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether `other` is this placeholder, in a time that does not depend on where they differ.
    fn is(&self, other: &[u8]) -> bool {
        same_bytes(self.0.as_bytes(), other)
    }
}

impl fmt::Debug for Placeholder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Placeholder(..)")
    }
}

fn same_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let differ = a.iter().zip(b).fold(0u8, |all, (x, y)| all | (x ^ y));
    std::hint::black_box(differ) == 0
}

/// The label of the route of the key `name`: `name` in small letters, with `-` for `_` and `.`.
/// A name that gives no DNS label has no route.
fn key_label(name: &str) -> SandyardResult<String> {
    let label: String = name
        .chars()
        .map(|c| match c {
            '_' | '.' => '-',
            c => c.to_ascii_lowercase(),
        })
        .collect();
    let fits = (1..=63).contains(&label.len())
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !label.starts_with('-')
        && !label.ends_with('-');
    if !fits {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "The key `{name}` has no route: its name gives no name of a server. Store it \
                 again under a name of at most 63 letters, digits and `-`."
            ),
        ));
    }
    Ok(label)
}

/// The two variables of the key `name`: `SANDYARD_KEY_` and the name in capitals, with `_` for `-`
/// and `.`, and the same with `_URL`. An old name without a route has them too.
pub(crate) fn key_variables(name: &str) -> [String; 2] {
    let upper: String = name
        .chars()
        .map(|c| match c {
            '-' | '.' => '_',
            c => c.to_ascii_uppercase(),
        })
        .collect();
    let variable = format!("{KEY_VARIABLE_PREFIX}{upper}");
    let url = format!("{variable}_URL");
    [variable, url]
}

/// What a run makes of the name of a key.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct KeyNames {
    /// The first part of the route.
    pub label: String,
    /// Holds the placeholder.
    pub variable: String,
    /// Holds the address of the route.
    pub url: String,
}

/// Why a run cannot use a key under its name.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum KeyNameFault {
    /// The name gives no label of a route.
    NoRoute(Refusal),
    /// Something else gives this variable already.
    Taken(String),
}

/// The one rule for the name of a key and its two variables. A run asks it for each key that gets
/// a route, and `sandyard key add` before it stores one, so that no key is stored under a new name
/// that no run takes. `is_taken` says which variables are given already.
pub(crate) fn key_names(
    name: &str,
    is_taken: impl Fn(&str) -> bool,
) -> Result<KeyNames, KeyNameFault> {
    let label = key_label(name).map_err(KeyNameFault::NoRoute)?;
    let [variable, url] = key_variables(name);
    for own in [&variable, &url] {
        if is_taken(own) {
            return Err(KeyNameFault::Taken(own.clone()));
        }
    }
    Ok(KeyNames {
        label,
        variable,
        url,
    })
}

/// Adds one stored key binding as a key route in `plan`, returning its route name and placeholder.
fn add_key_route(
    paths: &SandyardPaths,
    grant_id: &str,
    yard: &YardId,
    rules: &Rules,
    binding: &KeyBinding,
    plan: &mut RoutePlan,
) -> SandyardResult<(String, Placeholder)> {
    let server = server_of(binding);
    let given = |name: &str| plan.variables.iter().any(|(other, _)| other == name);
    let KeyNames {
        label,
        variable,
        url,
    } = key_names(&binding.name, given).map_err(|fault| match fault {
        KeyNameFault::NoRoute(refusal) => refusal,
        KeyNameFault::Taken(_) => {
            let [variable, url] = key_variables(&binding.name);
            Refusal::new(
                RefusalKind::InvalidRules,
                format!(
                    "The keys of this run give the variable {variable} or {url} twice. \
                     Store one of them again under another name."
                ),
            )
        }
    })?;
    let name = format!("{label}.{KEY_ROUTE_DOMAIN}");
    let placeholder = Placeholder::new(&binding.host)?;
    plan.add(
        &name,
        RouteKind::Key {
            key: binding.name.clone(),
            host: binding.host.clone(),
            port: binding.port,
            placeholder: placeholder.clone(),
            yard: yard.clone(),
            grant_id: grant_id.to_owned(),
            paths: paths.clone(),
            own_addresses: rules.own_addresses.clone(),
        },
    )?;
    plan.key_headers.push(binding.header.clone());
    plan.variables.push((url, format!("http://{name}")));
    plan.variables.push((variable, placeholder.0.clone()));
    // F69: the yard reaches this server only through the route.
    if !plan.bound_servers.contains(&server) {
        plan.bound_servers.push(server);
    }
    Ok((name, placeholder))
}

fn server_of(binding: &KeyBinding) -> AllowedServer {
    AllowedServer {
        host: binding.host.clone(),
        port: binding.port,
    }
}

/// The keys that this run may use: granted to its project, and bound to a listed server or to the
/// model API host of its preset. The keys of other projects count nowhere, so they take neither a
/// server nor a variable from this run, and never make the choice for a preset unclear.
fn keys_of_run(
    paths: &SandyardPaths,
    grant_id: &str,
    rules: &Rules,
    preset: Option<PresetKind>,
    skip_keys: &[String],
    closed_servers: &[AllowedServer],
    skipped: &mut Vec<(String, SkippedKey)>,
) -> SandyardResult<Vec<KeyBinding>> {
    let stored = keys::list_stored_keys(paths)?;
    for name in skip_keys {
        // After a wrong name the run would use the very key that it must not use.
        let is_stored = stored.iter().any(|key| key.binding.name == *name);
        if !is_stored && !keys::is_key_listed(paths, name)? {
            return Err(Refusal::new(
                RefusalKind::InvalidCommand,
                format!(
                    "There is no key `{}` to skip.",
                    escape_untrusted(name.as_bytes(), 64)
                ),
            )
            .with_hint("See the names with `sandyard key ls`."));
        }
    }
    let preset_server = preset.and_then(presets::key_server);
    let (mut found, mut left_out) = (Vec::new(), Vec::new());
    for key in stored {
        let server = server_of(&key.binding);
        let matches = !closed_servers.contains(&server)
            && (rules.allowed_servers.contains(&server) || preset_server.as_ref() == Some(&server));
        match key_use(&key, matches, grant_id, skip_keys) {
            KeyUse::None => (),
            KeyUse::Skipped => left_out.push(key.binding),
            KeyUse::Unassigned => return Err(unassigned(paths, &key.binding.name)),
            KeyUse::Granted => found.push(key.binding),
        }
    }
    for name in skip_keys {
        if skipped.iter().any(|(done, _)| done == name) {
            continue;
        }
        let what = match left_out.iter().find(|key| key.name == *name) {
            None => SkippedKey::NotUsed,
            Some(key) => {
                let server = server_of(key);
                let others = found.iter().filter(|other| server_of(other) == server);
                let others: Vec<_> = others.map(|other| other.name.clone()).collect();
                match others.is_empty() {
                    true => SkippedKey::NoOther(server),
                    false => SkippedKey::Others(server, others),
                }
            }
        };
        skipped.push((name.clone(), what));
    }
    Ok(found)
}

/// What a stored key is to a run, for a server that the run reaches or would reach.
enum KeyUse {
    /// Not for this server, or granted to other projects only.
    None,
    /// The run does without it, as if it were not stored.
    Skipped,
    /// It belongs to no project yet, so the run would have to assign it first.
    Unassigned,
    /// Granted to the run's project: the run uses it.
    Granted,
}

fn key_use(key: &StoredKey, matches: bool, grant_id: &str, skip_keys: &[String]) -> KeyUse {
    let is_unassigned = key.projects.is_none();
    if !matches || !(is_unassigned || keys::key_allows_project(key, grant_id)) {
        KeyUse::None
    } else if skip_keys.contains(&key.binding.name) {
        KeyUse::Skipped
    } else if is_unassigned {
        KeyUse::Unassigned
    } else {
        KeyUse::Granted
    }
}

/// A stored key that a run of `grant_id` without `skip_keys` would use for `server`, so that
/// opening `server` directly would put a key in play.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KeyOfServer {
    /// Granted to the project.
    Granted(String),
    /// It belongs to no project yet and would have to be assigned first.
    Unassigned(String),
}

/// The first key of `stored` that a run would use for `server`, as a start decides it: the same
/// grants and the same `skip_keys`. The keys of other projects and skipped keys count nowhere.
pub(crate) fn key_of_server(
    stored: &[StoredKey],
    grant_id: &str,
    skip_keys: &[String],
    server: &AllowedServer,
) -> Option<KeyOfServer> {
    stored.iter().find_map(|key| {
        let matches = server_of(&key.binding) == *server;
        let name = || key.binding.name.clone();
        match key_use(key, matches, grant_id, skip_keys) {
            KeyUse::None | KeyUse::Skipped => None,
            KeyUse::Unassigned => Some(KeyOfServer::Unassigned(name())),
            KeyUse::Granted => Some(KeyOfServer::Granted(name())),
        }
    })
}

/// The refusal for a key without a project. After an interrupted update `key grant` would be
/// refused too, so it then names what finishes the update.
fn unassigned(paths: &SandyardPaths, name: &str) -> Refusal {
    let refusal = keys::unassigned_key_refusal(name);
    match keys::load_stored_key(paths, name).map_err(|stopped| stopped.hint) {
        Err(Some(finish)) => refusal.with_hint(format!(
            "Its last update was interrupted. {finish} Or pass `{}` for one run.",
            crate::printed::name_option("--skip-key", name)
        )),
        _ => refusal,
    }
}

/// The model server of `preset`, when this run reaches it through a key: exactly one key is bound
/// to it that the run may use. [`attach_preset_key_route`] then makes the route.
pub(crate) fn server_of_preset_key(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    preset: PresetKind,
    skip_keys: &[String],
) -> SandyardResult<Option<AllowedServer>> {
    // Without a listed server, only the keys for the preset's server are left.
    let (no_list, skipped) = (Rules::default(), &mut Vec::new());
    let grant_id = &project.grant_id;
    let keys = keys_of_run(
        paths,
        grant_id,
        &no_list,
        Some(preset),
        skip_keys,
        &[],
        skipped,
    )?;
    Ok(match &*keys {
        [key] => Some(server_of(key)),
        _ => None,
    })
}

/// Attaches the key route and preset-specific environment variables for `preset`'s model API host.
fn attach_preset_key_route(
    paths: &SandyardPaths,
    grant_id: &str,
    yard: &YardId,
    rules: &Rules,
    preset: PresetKind,
    run_keys: &[KeyBinding],
    plan: &mut RoutePlan,
) -> SandyardResult<()> {
    let Some(target) = presets::key_server(preset) else {
        return Ok(());
    };
    let matching: Vec<&KeyBinding> = run_keys.iter().filter(|b| server_of(b) == target).collect();
    let binding = match matching.as_slice() {
        [] => return Ok(()),
        [one] => *one,
        many => {
            let names: Vec<&str> = many.iter().map(|b| b.name.as_str()).collect();
            return Err(Refusal::new(
                RefusalKind::InvalidRules,
                format!(
                    "More than one key is bound to {target} ({}), so Sandyard cannot choose one \
                     for the `{preset}` preset. Revoke one with `sandyard key revoke`, or leave it out of this run \
                     with `--skip-key`.",
                    names.join(", ")
                ),
            ));
        }
    };
    let existing = plan.routes.iter().find_map(|route| match &route.kind {
        RouteKind::Key {
            key, placeholder, ..
        } if *key == binding.name => Some((route.name.clone(), placeholder.clone())),
        _ => None,
    });
    let (route_name, placeholder) = match existing {
        Some(found) => found,
        None => add_key_route(paths, grant_id, yard, rules, binding, plan)?,
    };
    let route_url = format!("http://{route_name}");
    let skip = crate::printed::name_option("--skip-key", &binding.name);
    let extra_vars =
        presets::key_route_env(preset, &route_url, &binding.header, placeholder.as_str()).map_err(
            |refused| {
                match refused.hint {
            Some(_) => refused,
            None => refused.with_hint(format!(
                "Store the key again with such a header, or leave it out of this run with `{skip}`."
            )),
        }
            },
        )?;
    for (var_name, var_value) in extra_vars {
        if plan.variables.iter().any(|(other, _)| other == &var_name) {
            return Err(Refusal::new(
                RefusalKind::InvalidRules,
                format!(
                    "The preset key route gives the variable {var_name} twice. Remove the \
                     conflicting route or key."
                ),
            ));
        }
        plan.variables.push((var_name, var_value));
    }
    let [env_var, _] = key_variables(&binding.name);
    plan.preset_key = Some(PresetKeyRoute {
        key_name: binding.name.clone(),
        route_name,
        url: route_url,
        env_var,
        host: binding.host.clone(),
        port: binding.port,
        header: binding.header.clone(),
    });
    Ok(())
}

/// What the route process checks of a key route in its plan, before it says `ready`.
fn check_planned_key(
    key: &str,
    grant_id: &str,
    host: &str,
    port: u16,
    placeholder: &Placeholder,
) -> SandyardResult<()> {
    keys::validate_key_name(key)?;
    keys::validate_project_id(grant_id)?;
    let random = PLACEHOLDER_BYTES * 2;
    let text = placeholder.as_str();
    let random_part = text.get(text.len().saturating_sub(random)..).unwrap_or("");
    if host.is_empty()
        || port == 0
        || port == ROUTE_PORT
        || text.len() <= random
        || !random_part.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(internal(format!("The key route of `{key}` is not whole.")));
    }
    Ok(())
}

/// Why a key route did not put the key in. The code stands in the log and in the answer to the
/// yard; nothing of the request or the server's answer does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyRefusal {
    /// The request is no plain HTTP/1.1 request that the route understands.
    Request,
    /// Its `Host` is not the route, or it names another server.
    Host,
    /// The placeholder of this run and this key is missing or another one, or something else is
    /// in the bound header.
    Placeholder,
    /// The placeholder is somewhere else than in the bound header.
    Header,
    /// The method is not bound.
    Method,
    /// The path is not bound.
    Path,
    /// The key is no longer stored.
    Missing,
    /// The project no longer has the grant for the key.
    Grant,
    /// The key is now bound to another server than when the run started.
    Rebound,
    /// The server could not be reached.
    Server,
    /// The server's certificate, its name, or the encryption did not pass the checks.
    Tls,
    /// The server answered with a redirection, which the route never follows or passes on.
    Redirect,
    /// The server's answer cannot be checked for the key (it is compressed) or not understood.
    Answer,
    /// The request went out, wholly or in part, and no answer came that says what the server did
    /// with it: the connection broke, or the server closed or waited too long before its answer.
    Sent,
    /// The route itself failed.
    Internal,
}

impl KeyRefusal {
    fn code(self) -> &'static str {
        match self {
            Self::Request => "key-request",
            Self::Host => "key-host",
            Self::Placeholder => "key-placeholder",
            Self::Header => "key-header",
            Self::Method => "key-method",
            Self::Path => "key-path",
            Self::Missing => "key-missing",
            Self::Grant => "grant-required",
            Self::Rebound => "key-rebound",
            Self::Server => "key-server",
            Self::Tls => "key-tls",
            Self::Redirect => "key-redirect",
            Self::Answer => "key-answer",
            Self::Sent => "key-sent-unknown",
            Self::Internal => "key-internal",
        }
    }

    fn status(self) -> &'static str {
        match self {
            Self::Server | Self::Tls | Self::Redirect | Self::Answer | Self::Sent => {
                "502 Bad Gateway"
            }
            Self::Internal | Self::Missing => "503 Service Unavailable",
            _ => "403 Forbidden",
        }
    }
}

/// One request from the yard, as the route has read and checked its form.
struct KeyRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl KeyRequest {
    fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.headers
            .iter()
            .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Serves one request on a key route: reads it, checks it against the key as it is stored now, opens
/// the verified connection, checks it again and only then puts the key in. Every refusal
/// is answered and logged here; a request is never sent without its event in the log.
fn serve_key(route: &Route, mut connection: UnixStream, events: &Mutex<File>) {
    let RouteKind::Key { key, host, .. } = &route.kind else {
        return;
    };
    let log = |decision, path: &str, reason: Option<KeyRefusal>| {
        write_event(
            events,
            &LogEvent::KeyUsed {
                time: Timestamp::now(),
                decision,
                key: key.clone(),
                host: host.clone(),
                path: path.to_owned(),
                reason: reason.map(|r| r.code().to_owned()),
            },
        )
    };
    let refuse = |connection: &mut UnixStream, path: &str, why: KeyRefusal| {
        // No answer without its event.
        if log(ConnectionDecision::Blocked, path, Some(why)) {
            answer_refusal(connection, why);
        }
    };
    // After the request went out the server may have done it, so nothing is refused any more.
    // Its use is in the log already; this line only says what became of it.
    let unknown = |connection: &mut UnixStream, path: &str, why: KeyRefusal| {
        let event = LogEvent::KeyOutcomeUnknown {
            time: Timestamp::now(),
            key: key.clone(),
            host: host.clone(),
            path: path.to_owned(),
            reason: why.code().to_owned(),
        };
        if write_event(events, &event) {
            answer_unknown(connection, why);
        }
    };
    let request = match read_key_request(&mut connection) {
        Ok(request) => request,
        Err(why) => {
            refuse(&mut connection, NO_PATH, why);
            // The rest of a refused request may still come, a body that is too long for example.
            return drain(&connection, MAX_KEY_DRAIN, KEY_DRAIN_TIME);
        }
    };
    // First without the key: a request that is refused costs no connection.
    let checked = match check_key_request(route, &request, granted_binding) {
        Ok(checked) => checked,
        Err((why, path)) => return refuse(&mut connection, &path, why),
    };
    let mut server = match connect_key_server(route, &checked.binding) {
        Ok(server) => server,
        Err(why) => return refuse(&mut connection, &checked.path, why),
    };
    // The connection can take seconds. Everything is asked once more, now with the key, so that
    // nothing goes out that the owner has taken away or changed meanwhile.
    let prepared = check_key_request(route, &request, keys::load_key_for_project)
        .and_then(|checked| prepare_key_request(&request, checked));
    let prepared = match prepared {
        Ok(prepared) => prepared,
        Err((why, path)) => return refuse(&mut connection, &path, why),
    };
    // No request without its event: if the log cannot be written, nothing is sent.
    if !log(ConnectionDecision::Allowed, &prepared.path, None) {
        return;
    }
    let wire = prepared.wire;
    let sent = server.write_all(&wire.0).and_then(|()| server.flush());
    drop(wire);
    if sent.is_err() {
        return unknown(&mut connection, &prepared.path, KeyRefusal::Sent);
    }
    let masks = Masks::of(prepared.secret.as_bytes());
    drop(prepared.secret);
    if let Err(why) = pass_answer(&mut server, &mut connection, &masks, &request.method) {
        unknown(&mut connection, &prepared.path, why);
    }
    let _ = connection.shutdown(std::net::Shutdown::Both);
}

/// The path of a refused request that the route did not read so far.
const NO_PATH: &str = "-";
/// The path of a request whose path is not bound, or does not decode cleanly.
const NOT_BOUND: &str = "(not bound)";

/// What the route reads and throws away of a refused request whose end it has not read, and for
/// how long at most.
const MAX_KEY_DRAIN: usize = 4 * 1024 * 1024;
const KEY_DRAIN_TIME: Duration = Duration::from_secs(5);

/// After a refusal before the whole request was read: the yard is told that nothing more comes,
/// and what it still sends is read and thrown away, up to a bound. Otherwise the yard's unread
/// bytes would turn the end of the connection into a reset, and the yard would never read the
/// refusal.
pub(crate) fn drain(mut connection: &UnixStream, most: usize, time: Duration) {
    let _ = connection.shutdown(std::net::Shutdown::Write);
    let started = Instant::now();
    let _ = connection.set_read_timeout(Some(Duration::from_secs(1)));
    let mut buffer = vec![0u8; 64 * 1024];
    let mut left = most;
    while left > 0 && started.elapsed() < time {
        let size = left.min(buffer.len());
        match connection.read(&mut buffer[..size]) {
            Ok(0) => break,
            Ok(read) => left -= read,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
}

/// Bytes that hold the key. They are overwritten when they are dropped, on every way out.
pub(crate) struct KeyBytes(pub(crate) Vec<u8>);

impl Drop for KeyBytes {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// A request that has passed every check, and what was read of the key for it.
struct Checked<S> {
    binding: KeyBinding,
    path: String,
    target: String,
    given: Given,
    secret: S,
}

/// The same request with the key in it.
struct Prepared {
    /// The path pattern for the log: the bound beginning that the path matched.
    path: String,
    /// The request as it goes to the server, with the key.
    wire: KeyBytes,
    secret: crate::secrets::SecretBytes,
}

/// The binding of a key that the project may use now. The key itself is not read.
fn granted_binding(
    paths: &SandyardPaths,
    key: &str,
    grant_id: &str,
) -> SandyardResult<(KeyBinding, ())> {
    let stored = keys::load_stored_key(paths, key)?;
    match keys::key_allows_project(&stored, grant_id) {
        true => Ok((stored.binding, ())),
        false => Err(keys::missing_grant_refusal(key)),
    }
}

/// The checks at the moment of insertion. The grant of the project, the key and its binding are
/// read now, together, under the lock of the key store, and every check is made against them: a
/// grant or a key that was taken away, or a key that was bound to another server since the start, is
/// refused, and a changed key is used as it is now. `load` reads it, with the key or without.
fn check_key_request<S>(
    route: &Route,
    request: &KeyRequest,
    load: impl FnOnce(&SandyardPaths, &str, &str) -> SandyardResult<(KeyBinding, S)>,
) -> Result<Checked<S>, (KeyRefusal, String)> {
    let RouteKind::Key {
        key,
        host,
        port,
        placeholder,
        grant_id,
        paths,
        ..
    } = &route.kind
    else {
        return Err((KeyRefusal::Internal, NO_PATH.to_owned()));
    };
    let no_path = |why| (why, NO_PATH.to_owned());
    // The request is for this route, and names no other server.
    let hosts: Vec<&str> = request.values("host").collect();
    let own_host = |value: &str| {
        let value = value.to_ascii_lowercase();
        let value = value.strip_suffix(":80").unwrap_or(&value);
        value.strip_suffix('.').unwrap_or(value) == route.name
    };
    if hosts.len() != 1 || !own_host(hosts[0]) {
        return Err(no_path(KeyRefusal::Host));
    }
    // The key and its binding, as they are stored now. Without the grant the key is not even read.
    let (binding, secret) = match load(paths, key, grant_id) {
        Ok(loaded) => loaded,
        Err(refusal) if refusal.kind == RefusalKind::InternalError => {
            return Err(no_path(KeyRefusal::Internal));
        }
        Err(refusal)
            if matches!(
                refusal.kind,
                RefusalKind::GrantRequired | RefusalKind::KeyUnassigned
            ) =>
        {
            return Err(no_path(KeyRefusal::Grant));
        }
        // The key is there, but it could not be read at this moment. Nothing is missing, and the
        // owner is not told to add the key again.
        Err(refusal) if not_read_at_the_moment(&refusal, paths, key) => {
            return Err(no_path(KeyRefusal::Internal));
        }
        Err(_) => return Err(no_path(KeyRefusal::Missing)),
    };
    // The path as the server reads it, decoded once; the log has the bound beginning it matched.
    let decoded = decoded_path(&request.target);
    let path = decoded
        .as_deref()
        .map_or_else(|| NOT_BOUND.to_owned(), |d| path_pattern(&binding, d));
    let refused = |why| (why, path.clone());
    if binding.name != *key || binding.host != *host || binding.port != *port {
        return Err(refused(KeyRefusal::Rebound));
    }
    // The placeholder of this run and this key, in the bound header and nowhere else.
    let given = find_placeholder(request, placeholder, &binding.header).map_err(refused)?;
    let known = KEY_METHODS.contains(&request.method.as_str());
    if !known || (!binding.methods.is_empty() && !binding.methods.contains(&request.method)) {
        return Err(refused(KeyRefusal::Method));
    }
    if names_a_method(&request.target) {
        return Err(refused(KeyRefusal::Method));
    }
    if decoded.is_none() {
        return Err(refused(KeyRefusal::Path));
    }
    let target = without_credentials(&request.target).ok_or_else(|| refused(KeyRefusal::Path))?;
    let checked = keys::binding_matches_request(
        &binding,
        host,
        *port,
        &request.method,
        &target,
        &binding.header,
    );
    if checked.is_err() {
        return Err(refused(KeyRefusal::Path));
    }
    Ok(Checked {
        binding,
        path,
        target,
        given,
        secret,
    })
}

/// Whether a refusal to load a key is about this moment and not about a key that is gone: another
/// command held the key store for too long, or the key still has its record and its secret, and
/// `systemd-creds` did not decrypt it, as with a busy security chip. Of the refusals of the kind
/// `MissingProtection`, only those about `systemd-creds` or the kernel leave both in their place:
/// a key that was removed, one whose update was interrupted and one without its secret do not.
fn not_read_at_the_moment(refusal: &Refusal, paths: &SandyardPaths, key: &str) -> bool {
    match refusal.kind {
        RefusalKind::YardBusy => true,
        RefusalKind::MissingProtection => {
            use crate::secrets::{SecretScope, secret_exists_scoped};
            match keys::load_stored_key(paths, key) {
                Ok(_) => secret_exists_scoped(paths, SecretScope::ApiKey, key).unwrap_or(false),
                // Another request or command took the key store meanwhile, and it may wait for
                // the same chip: that is no missing key either.
                Err(busy) => busy.kind == RefusalKind::YardBusy,
            }
        }
        _ => false,
    }
}

/// Puts the key into a checked request.
fn prepare_key_request(
    request: &KeyRequest,
    checked: Checked<crate::secrets::SecretBytes>,
) -> Result<Prepared, (KeyRefusal, String)> {
    let Checked {
        binding,
        path,
        target,
        given,
        secret,
    } = checked;
    // `key add` stores no such key. One that an older version stored is still refused here.
    if !keys::is_sendable_key(secret.as_bytes()) {
        return Err((KeyRefusal::Internal, path));
    }
    let wire = upstream_request(request, &binding, &target, given, secret.as_bytes());
    Ok(Prepared { path, wire, secret })
}

/// The methods that a key route can serve at all; a binding may name fewer.
const KEY_METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"];

/// How the yard gave the placeholder in the bound header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Given {
    /// The whole value.
    Plain,
    /// `Bearer PLACEHOLDER`.
    Bearer,
}

/// Finds the placeholder: exactly once, as the whole value of the bound header or after
/// `Bearer `, and in no other header and not in the target.
fn find_placeholder(
    request: &KeyRequest,
    placeholder: &Placeholder,
    bound: &str,
) -> Result<Given, KeyRefusal> {
    let text = placeholder.as_str();
    if request.target.contains(text) {
        return Err(KeyRefusal::Header);
    }
    for (name, value) in &request.headers {
        if !name.eq_ignore_ascii_case(bound) && value.contains(text) {
            return Err(KeyRefusal::Header);
        }
    }
    let values: Vec<&str> = request.values(bound).collect();
    let [value] = values.as_slice() else {
        return Err(KeyRefusal::Placeholder);
    };
    if placeholder.is(value.as_bytes()) {
        return Ok(Given::Plain);
    }
    let bearer = value
        .get(..7)
        .is_some_and(|b| b.eq_ignore_ascii_case("bearer "));
    if bearer && placeholder.is(&value.as_bytes()[7..]) {
        return Ok(Given::Bearer);
    }
    Err(KeyRefusal::Placeholder)
}

/// The pattern of the path for the log: the bound beginning that the decoded path matched, never
/// the path itself, its query or anything the yard put into it.
fn path_pattern(binding: &KeyBinding, path: &str) -> String {
    binding
        .paths
        .iter()
        .find(|prefix| {
            if prefix.ends_with('/') {
                path.starts_with(prefix.as_str())
            } else {
                path == prefix.as_str()
                    || (path.starts_with(prefix.as_str())
                        && path.as_bytes().get(prefix.len()) == Some(&b'/'))
            }
        })
        .map_or_else(
            || NOT_BOUND.to_owned(),
            |prefix| {
                if path.len() > prefix.len() {
                    format!("{}/*", prefix.trim_end_matches('/'))
                } else {
                    prefix.clone()
                }
            },
        )
}

/// The path of an origin-form target with each `%XX` decoded once: what the checks and the log
/// look at. `None` for a path that does not decode cleanly: a broken escape, an escaped byte that
/// is not plain text or is one of `/ % ? # \\ ; *`, and a dot segment or an empty segment before
/// or after decoding. So an encoded path cannot pass the bound beginning in another spelling.
fn decoded_path(target: &str) -> Option<String> {
    let path = target.split_once('?').map_or(target, |(p, _)| p);
    let plain = |b: u8| (0x21..=0x7e).contains(&b) && !matches!(b, b'#' | b'\\' | b';' | b'*');
    if !path.starts_with('/') || !path.bytes().all(plain) || has_bad_segment(path) {
        return None;
    }
    let hex = |b: u8| char::from(b).to_digit(16);
    let bytes = path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'%' {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        let high = hex(*bytes.get(i + 1)?)?;
        let low = hex(*bytes.get(i + 2)?)?;
        let byte = u8::try_from(high * 16 + low).ok()?;
        if !plain(byte) || matches!(byte, b'/' | b'%' | b'?') {
            return None;
        }
        out.push(byte);
        i += 3;
    }
    let decoded = String::from_utf8(out).ok()?;
    (!has_bad_segment(&decoded)).then_some(decoded)
}

/// A `.` or `..` segment, or an empty one but at the end (`/v1/` is fine, `/v1//m` is not).
fn has_bad_segment(path: &str) -> bool {
    let segments: Vec<&str> = path.get(1..).unwrap_or_default().split('/').collect();
    let last = segments.len().saturating_sub(1);
    segments
        .iter()
        .enumerate()
        .any(|(i, s)| *s == "." || *s == ".." || (s.is_empty() && i != last))
}

/// Query parameters that carry a credential with some services. They are taken out, so that the
/// yard cannot add its own credential beside the key.
const CREDENTIAL_PARAMETERS: &[&str] = &[
    "key",
    "api_key",
    "api-key",
    "apikey",
    "access_token",
    "accesstoken",
    "token",
    "auth",
    "authorization",
    "secret",
    "password",
    "session",
    "sig",
    "signature",
    "x-goog-api-key",
    "x-api-key",
];

/// Whether the query of `target` has one of [`keys::METHOD_OVERRIDE_NAMES`], in any case and with
/// its `%XX` decoded once. Parameters end at `&` and at `;`, as in [`without_credentials`].
fn names_a_method(target: &str) -> bool {
    let Some((_, query)) = target.split_once('?') else {
        return false;
    };
    query.split(['&', ';']).any(|part| {
        let name = part.split_once('=').map_or(part, |(n, _)| n);
        percent_decoded(name).is_some_and(|name| {
            keys::METHOD_OVERRIDE_NAMES.contains(&name.to_ascii_lowercase().as_str())
        })
    })
}

/// The target without the credential parameters of its query. `None` for a target that is not
/// origin-form or whose parameter names are not plain.
fn without_credentials(target: &str) -> Option<String> {
    if !target.starts_with('/') {
        return None;
    }
    let Some((path, query)) = target.split_once('?') else {
        return Some(target.to_owned());
    };
    // `;` separates parameters too for some servers, so a part ends at either. Each separator stays
    // as it was, and nothing changes in a query without a credential.
    let mut parts = Vec::new();
    let (mut start, mut before) = (0, None);
    for (i, c) in query.char_indices() {
        if c == '&' || c == ';' {
            parts.push((before, &query[start..i]));
            (start, before) = (i + 1, Some(c));
        }
    }
    parts.push((before, &query[start..]));
    let mut kept = String::new();
    let mut any = false;
    for (separator, part) in parts {
        let name = part.split_once('=').map_or(part, |(n, _)| n);
        let name = percent_decoded(name)?.to_ascii_lowercase();
        if CREDENTIAL_PARAMETERS.contains(&name.as_str()) {
            continue;
        }
        if any {
            kept.push(separator.unwrap_or('&'));
        }
        kept.push_str(part);
        any = true;
    }
    Some(match any {
        false => path.to_owned(),
        true => format!("{path}?{kept}"),
    })
}

/// A parameter name with its `%XX` decoded once, and `+` as a space. `None` for a broken escape
/// or a byte that is not plain text.
fn percent_decoded(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hex = text.get(i + 1..i + 3)?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    let decoded = String::from_utf8(out).ok()?;
    decoded
        .bytes()
        .all(|b| (0x20..=0x7e).contains(&b))
        .then_some(decoded)
}

/// Request headers that never go to the server: those of the connection and its framing, which
/// the route writes itself, those that say where the request came from, and every one that can
/// carry a credential, so that the key is the only credential of the request.
fn dropped_request_header(name: &str, connection_names: &[String]) -> bool {
    const EXACT: &[&str] = &[
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "proxy-connection",
        "te",
        "trailer",
        "upgrade",
        "expect",
        "accept-encoding",
        // A part of an answer can begin inside the key, where the mask of the end does not see it.
        "range",
        "if-range",
        "forwarded",
        "via",
        "x-real-ip",
        "x-client-ip",
        "http2-settings",
        "x-original-url",
        "x-rewrite-url",
    ];
    const PARTS: &[&str] = &[
        "auth",
        "cookie",
        "token",
        "secret",
        "session",
        "credential",
        "passw",
        "key",
        "signature",
        "x-forwarded-",
        "proxy-",
    ];
    let name = name.to_ascii_lowercase();
    EXACT.contains(&name.as_str())
        || keys::METHOD_OVERRIDE_NAMES.contains(&name.as_str())
        || PARTS.iter().any(|part| name.contains(part))
        || connection_names.contains(&name)
}

/// The request for the server: the yard's method, target and body, its headers without every
/// credential, and the key in the bound header in the form the placeholder had.
fn upstream_request(
    request: &KeyRequest,
    binding: &KeyBinding,
    target: &str,
    given: Given,
    secret: &[u8],
) -> KeyBytes {
    let connection_names: Vec<String> = request
        .values("connection")
        .flat_map(|v| v.split(','))
        .map(|n| n.trim().to_ascii_lowercase())
        .filter(|n| !n.is_empty())
        .collect();
    let host = if binding.port == 443 {
        binding.host.clone()
    } else {
        format!("{}:{}", binding.host, binding.port)
    };
    let mut wire = Vec::with_capacity(1024 + request.body.len() + secret.len());
    wire.extend_from_slice(
        format!("{} {target} HTTP/1.1\r\nHost: {host}\r\n", request.method).as_bytes(),
    );
    for (name, value) in &request.headers {
        if !dropped_request_header(name, &connection_names)
            && !name.eq_ignore_ascii_case(&binding.header)
        {
            wire.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
    }
    // Room for everything that follows, so that no copy with the key is left behind by a move of
    // the buffer.
    wire.reserve(binding.header.len() + secret.len() + 256 + request.body.len());
    let mut wire = KeyBytes(wire);
    let bytes = &mut wire.0;
    bytes.extend_from_slice(binding.header.as_bytes());
    bytes.extend_from_slice(b": ");
    if given == Given::Bearer {
        bytes.extend_from_slice(b"Bearer ");
    }
    bytes.extend_from_slice(secret);
    bytes.extend_from_slice(b"\r\nAccept-Encoding: identity\r\n");
    let with_body =
        !request.body.is_empty() || matches!(request.method.as_str(), "POST" | "PUT" | "PATCH");
    if with_body {
        bytes.extend_from_slice(format!("Content-Length: {}\r\n", request.body.len()).as_bytes());
    }
    bytes.extend_from_slice(b"Connection: close\r\n\r\n");
    bytes.extend_from_slice(&request.body);
    wire
}

/// Overwrites a buffer that held the key before it is freed.
fn wipe(buffer: &mut Vec<u8>) {
    buffer.fill(0);
    std::hint::black_box(&buffer);
    buffer.clear();
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Reads and checks the form of one request: a request line `METHOD /path HTTP/1.1`, header lines
/// with plain names and values, and a body of at most [`MAX_KEY_BODY`] bytes, with one length or
/// in chunks, never both. Nothing after the request is read, so a second request on the same
/// connection is never sent.
fn read_key_request(connection: &mut UnixStream) -> Result<KeyRequest, KeyRefusal> {
    let bad = |_| KeyRefusal::Request;
    connection
        .set_read_timeout(Some(KEY_YARD_TIME))
        .map_err(bad)?;
    connection
        .set_write_timeout(Some(KEY_YARD_TIME))
        .map_err(bad)?;
    let mut reader = Buffered::new(connection);
    let head = reader.head(MAX_HEAD).ok_or(KeyRefusal::Request)?;
    let head = std::str::from_utf8(&head).map_err(|_| KeyRefusal::Request)?;
    let mut lines = head.split("\r\n");
    let first = lines.next().ok_or(KeyRefusal::Request)?;
    let mut words = first.split(' ');
    let (Some(method), Some(target), Some("HTTP/1.1"), None) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return Err(KeyRefusal::Request);
    };
    let method_ok = !method.is_empty() && method.bytes().all(|b| b.is_ascii_uppercase());
    let target_ok = target.starts_with('/') && target.bytes().all(|b| (0x21..=0x7e).contains(&b));
    if !method_ok {
        return Err(KeyRefusal::Request);
    }
    if !target_ok {
        // An absolute target names a server of its own.
        return Err(KeyRefusal::Host);
    }
    let mut headers = Vec::new();
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(KeyRefusal::Request)?;
        let value = value.trim_matches(|c| c == ' ' || c == '\t');
        let name_ok = !name.is_empty() && name.bytes().all(is_token_byte);
        let value_ok = value
            .bytes()
            .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b));
        if !name_ok || !value_ok || line.contains('\r') || line.contains('\n') {
            return Err(KeyRefusal::Request);
        }
        headers.push((name.to_owned(), value.to_owned()));
    }
    let mut request = KeyRequest {
        method: method.to_owned(),
        target: target.to_owned(),
        headers,
        body: Vec::new(),
    };
    let lengths: Vec<&str> = request.values("content-length").collect();
    let codings: Vec<&str> = request.values("transfer-encoding").collect();
    let expect: Vec<&str> = request.values("expect").collect();
    match expect.as_slice() {
        [] => {}
        [one] if one.eq_ignore_ascii_case("100-continue") => {
            reader
                .inner
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .map_err(bad)?;
        }
        _ => return Err(KeyRefusal::Request),
    }
    request.body = match (lengths.as_slice(), codings.as_slice()) {
        ([], []) => Vec::new(),
        ([length], []) => {
            let ok = !length.is_empty()
                && length.len() <= 8
                && length.bytes().all(|b| b.is_ascii_digit());
            let length: usize = length
                .parse()
                .ok()
                .filter(|_| ok)
                .ok_or(KeyRefusal::Request)?;
            if length > MAX_KEY_BODY {
                return Err(KeyRefusal::Request);
            }
            reader.exactly(length).ok_or(KeyRefusal::Request)?
        }
        ([], [coding]) if coding.eq_ignore_ascii_case("chunked") => {
            reader.chunked(MAX_KEY_BODY).ok_or(KeyRefusal::Request)?
        }
        _ => return Err(KeyRefusal::Request),
    };
    Ok(request)
}

/// A reader that keeps what it has read past the part that it was asked for.
struct Buffered<R> {
    inner: R,
    held: Vec<u8>,
    /// The other side has ended its stream as it should. After an error it has not.
    ended: bool,
}

impl<R: Read> Buffered<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            held: Vec::new(),
            ended: false,
        }
    }

    /// Reads more. `false` at the end or on an error, and only the end sets `ended`.
    fn more(&mut self) -> bool {
        let mut buffer = [0u8; 16 * 1024];
        loop {
            match self.inner.read(&mut buffer) {
                Ok(0) => {
                    self.ended = true;
                    return false;
                }
                Ok(size) => {
                    self.held.extend_from_slice(&buffer[..size]);
                    return true;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return false,
            }
        }
    }

    /// A head up to its empty line, without the line ends of its last line.
    fn head(&mut self, max: usize) -> Option<Vec<u8>> {
        loop {
            if let Some(end) = self.held.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = self.held[..end].to_vec();
                self.held.drain(..end + 4);
                return Some(head);
            }
            if self.held.len() > max || !self.more() {
                return None;
            }
        }
    }

    /// Exactly `size` bytes.
    fn exactly(&mut self, size: usize) -> Option<Vec<u8>> {
        while self.held.len() < size {
            if !self.more() {
                return None;
            }
        }
        Some(self.held.drain(..size).collect())
    }

    /// One line up to `\r\n`, at most `max` bytes.
    fn line(&mut self, max: usize) -> Option<Vec<u8>> {
        loop {
            if let Some(end) = self.held.windows(2).position(|w| w == b"\r\n") {
                let line = self.held[..end].to_vec();
                self.held.drain(..end + 2);
                return Some(line);
            }
            if self.held.len() > max || !self.more() {
                return None;
            }
        }
    }

    /// The size of the next chunk, from its line. Extensions are ignored.
    fn chunk_size(&mut self) -> Option<usize> {
        let line = self.line(1024)?;
        let line = std::str::from_utf8(&line).ok()?;
        let size = line
            .split(';')
            .next()?
            .trim_matches(|c| c == ' ' || c == '\t');
        if size.is_empty() || size.len() > 8 || !size.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        usize::from_str_radix(size, 16).ok()
    }

    /// The end of a chunked body: its trailer lines, which are dropped, and the empty line.
    fn trailers(&mut self) -> Option<()> {
        for _ in 0..64 {
            if self.line(8 * 1024)?.is_empty() {
                return Some(());
            }
        }
        None
    }

    /// A whole chunked body of at most `max` bytes.
    fn chunked(&mut self, max: usize) -> Option<Vec<u8>> {
        let mut body = Vec::new();
        loop {
            let size = self.chunk_size()?;
            if size == 0 {
                self.trailers()?;
                return Some(body);
            }
            if body.len() + size > max {
                return None;
            }
            body.extend(self.exactly(size)?);
            if !self.exactly(2)?.eq(b"\r\n") {
                return None;
            }
        }
    }
}

/// The verified connection of a key route: TLS 1.2 or 1.3 only, with the certificate and its name
/// checked against the system's certificates, and the address checked as the filter checks it.
type KeyServer = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

/// Where a test build sends the requests of a key route: the fake server of the test file
/// `test-github` (`ADDRESS:PORT CA_FILE`, see [`push::github::api_endpoint`]), on loopback only,
/// trusted only through that certificate. Its name is checked against the key's host as always.
/// A release build never reads this file.
#[cfg(any(test, debug_assertions))]
fn test_server(
    paths: &SandyardPaths,
) -> Result<Option<(SocketAddr, rustls::RootCertStore)>, KeyRefusal> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let file = paths.config_file.with_file_name("test-github");
    let text = match std::fs::read_to_string(&file) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(KeyRefusal::Internal),
    };
    let (addr, ca) = text.trim().split_once(' ').ok_or(KeyRefusal::Internal)?;
    let addr: SocketAddr = addr.parse().map_err(|_| KeyRefusal::Internal)?;
    if !addr.ip().is_loopback() {
        return Err(KeyRefusal::Internal);
    }
    let pem = std::fs::read(ca).map_err(|_| KeyRefusal::Internal)?;
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&pem) {
        let cert = cert.map_err(|_| KeyRefusal::Internal)?;
        roots.add(cert).map_err(|_| KeyRefusal::Internal)?;
    }
    Ok(Some((addr, roots)))
}

/// Opens the verified connection to the server that the key is bound to now (which is the one of
/// the start, see [`check_key_request`]), and completes the handshake before any byte of the
/// request. There is no plain connection, and no other way.
fn connect_key_server(route: &Route, binding: &KeyBinding) -> Result<KeyServer, KeyRefusal> {
    let RouteKind::Key {
        paths,
        own_addresses,
        ..
    } = &route.kind
    else {
        return Err(KeyRefusal::Internal);
    };
    #[cfg(not(any(test, debug_assertions)))]
    let _ = paths;
    #[cfg(any(test, debug_assertions))]
    let test = test_server(paths)?;
    #[cfg(not(any(test, debug_assertions)))]
    let test: Option<(SocketAddr, rustls::RootCertStore)> = None;
    let (addresses, roots, recheck) = match test {
        Some((addr, roots)) => (vec![addr], roots, false),
        None => {
            let addresses = crate::address::resolve_and_check_host(
                &binding.host,
                binding.port,
                own_addresses,
                KEY_SERVER_CONNECT_TIME,
            )
            .map_err(|_| KeyRefusal::Server)?;
            let roots = push::github::load_system_root_certs().map_err(|_| KeyRefusal::Internal)?;
            (addresses, roots, true)
        }
    };
    let mut tcp = None;
    for address in addresses {
        if recheck && crate::address::recheck_before_connect(address, own_addresses).is_err() {
            continue;
        }
        if let Ok(stream) = TcpStream::connect_timeout(&address, KEY_SERVER_CONNECT_TIME) {
            tcp = Some(stream);
            break;
        }
    }
    let tcp = tcp.ok_or(KeyRefusal::Server)?;
    let _ = tcp.set_nodelay(true);
    tcp.set_read_timeout(Some(KEY_SERVER_CONNECT_TIME))
        .and_then(|()| tcp.set_write_timeout(Some(KEY_SERVER_CONNECT_TIME)))
        .map_err(|_| KeyRefusal::Server)?;
    let name = ServerName::try_from(binding.host.clone()).map_err(|_| KeyRefusal::Internal)?;
    let connection = rustls::ClientConnection::new(key_tls_config(roots), name)
        .map_err(|_| KeyRefusal::Internal)?;
    let mut server = rustls::StreamOwned::new(connection, tcp);
    while server.conn.is_handshaking() {
        server
            .conn
            .complete_io(&mut server.sock)
            .map_err(|_| KeyRefusal::Tls)?;
    }
    // Only TLS 1.2 or 1.3, and only HTTP/1.1, whatever the server offered.
    let version_ok = matches!(
        server.conn.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_2 | rustls::ProtocolVersion::TLSv1_3)
    );
    let protocol_ok = matches!(server.conn.alpn_protocol(), None | Some(b"http/1.1"));
    if !version_ok || !protocol_ok {
        return Err(KeyRefusal::Tls);
    }
    server
        .sock
        .set_read_timeout(Some(KEY_SERVER_IDLE_TIME))
        .map_err(|_| KeyRefusal::Server)?;
    Ok(server)
}

// The `ring` provider is the one of every other TLS connection of Sandyard.
#[allow(deprecated)]
fn key_tls_config(roots: rustls::RootCertStore) -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let versions = [&rustls::version::TLS13, &rustls::version::TLS12];
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&versions)
        .expect("ring supports TLS 1.2 and 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

/// Every form in which an answer could carry the key: the key itself, and its base64 and
/// base64url forms at each of the three positions in a longer text. Each is masked with `*` of
/// the same length, so that every length in the answer stays right.
pub(crate) struct Masks {
    forms: Vec<Vec<u8>>,
}

impl Masks {
    pub(crate) fn of(secret: &[u8]) -> Self {
        let mut forms = vec![secret.to_vec()];
        for alphabet in [BASE64, BASE64_URL] {
            for offset in 0..3 {
                let mut padded = vec![0u8; offset];
                padded.extend_from_slice(secret);
                let text = base64_of(&padded, alphabet);
                // The characters that depend on the key alone, at this position.
                let start = (offset * 8).div_ceil(6);
                let end = if padded.len() % 3 == 0 {
                    text.len()
                } else {
                    (padded.len() * 8) / 6
                };
                if let Some(form) = text.get(start..end)
                    && form.len() >= MIN_MASKED_FORM
                    && !forms.iter().any(|f| f == form)
                {
                    forms.push(form.to_vec());
                }
            }
        }
        forms.retain(|form| !form.is_empty());
        Self { forms }
    }

    /// Whether `text` holds a form, in small or capital letters.
    fn held_in_any_case(&self, text: &[u8]) -> bool {
        let text = text.to_ascii_lowercase();
        self.forms.iter().any(|form| {
            let form = form.to_ascii_lowercase();
            text.windows(form.len()).any(|part| part == form)
        })
    }

    /// Masks each whole form in `text`.
    fn mask_whole(&self, text: &mut [u8]) {
        let mut hits = Vec::new();
        for form in &self.forms {
            if form.len() > text.len() {
                continue;
            }
            for start in 0..=text.len() - form.len() {
                if text[start..start + form.len()] == form[..] {
                    hits.push(start..start + form.len());
                }
            }
        }
        for hit in hits {
            text[hit].fill(b'*');
        }
    }

    /// The length of the longest end of `text` that is the beginning of a form, shorter than it.
    fn open_end(&self, text: &[u8]) -> usize {
        let mut longest = 0;
        for form in &self.forms {
            for size in (1..form.len().min(text.len() + 1)).rev() {
                if size > longest && text[text.len() - size..] == form[..size] {
                    longest = size;
                    break;
                }
            }
        }
        longest
    }

    /// A whole text: masks every form, and an end that begins a form.
    fn scrubbed(&self, text: &[u8]) -> Vec<u8> {
        let mut scrubber = Scrubber::new(self);
        let mut out = scrubber.push(text);
        out.extend(scrubber.finish());
        out
    }
}

impl Drop for Masks {
    fn drop(&mut self) {
        for form in &mut self.forms {
            wipe(form);
        }
    }
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64 without the `=` at the end.
fn base64_of(bytes: &[u8], alphabet: &[u8; 64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().fold(0u32, |n, b| (n << 8) | u32::from(*b)) << (8 * (3 - chunk.len()));
        for i in 0..=chunk.len() {
            out.push(alphabet[((n >> (18 - 6 * i)) & 63) as usize]);
        }
    }
    out
}

/// Base64 as most programs write it, with the `=` at the end.
pub(crate) fn base64_std(bytes: &[u8]) -> String {
    let mut text = String::from_utf8_lossy(&base64_of(bytes, BASE64)).into_owned();
    while !text.len().is_multiple_of(4) {
        text.push('=');
    }
    text
}

/// Masks the key in an answer that comes in parts. It holds back only an end that could be the
/// beginning of a form of the key, and masks that end too when the answer ends or is cut there:
/// the key is scrubbed before anything is cut or passed on.
struct Scrubber<'a> {
    masks: &'a Masks,
    held: Vec<u8>,
}

impl<'a> Scrubber<'a> {
    fn new(masks: &'a Masks) -> Self {
        Self {
            masks,
            held: Vec::new(),
        }
    }

    /// What may be passed on of what has come so far.
    fn push(&mut self, data: &[u8]) -> Vec<u8> {
        self.held.extend_from_slice(data);
        self.masks.mask_whole(&mut self.held);
        let open = self.masks.open_end(&self.held);
        let ready = self.held.len() - open;
        self.held.drain(..ready).collect()
    }

    /// The rest, at the end or where the answer is cut.
    fn finish(&mut self) -> Vec<u8> {
        let mut rest = std::mem::take(&mut self.held);
        let open = self.masks.open_end(&rest);
        if open >= MIN_MASKED_PREFIX {
            let at = rest.len() - open;
            rest[at..].fill(b'*');
        }
        rest
    }
}

/// How the body of an answer is framed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    None,
    Length(u64),
    Chunked,
    UntilClose,
}

/// Names of headers that HTTP itself gives an answer (RFC 9110, 9111 and 9112, and those that
/// every server sends), in small letters.
const PROTOCOL_HEADERS: &[&str] = &[
    "accept-ranges",
    "age",
    "allow",
    "alt-svc",
    "cache-control",
    "connection",
    "content-disposition",
    "content-encoding",
    "content-language",
    "content-length",
    "content-location",
    "content-range",
    "content-type",
    "date",
    "etag",
    "expires",
    "keep-alive",
    "last-modified",
    "location",
    "pragma",
    "proxy-authenticate",
    "retry-after",
    "server",
    "set-cookie",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "vary",
    "via",
    "www-authenticate",
];

/// Whether the name of a header in an answer holds the key. A name is passed on in small letters,
/// so it is checked in any case and never masked. A name of HTTP itself, whole, is none that a
/// server made of the key: a very short key would otherwise refuse every answer.
fn name_holds_key(masks: &Masks, name: &str) -> bool {
    let of_http = PROTOCOL_HEADERS
        .iter()
        .any(|n| n.eq_ignore_ascii_case(name));
    !of_http && masks.held_in_any_case(name.as_bytes())
}

/// What became of an answer after its head was passed on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Passed {
    Whole,
    /// The server stopped before the end that it had named.
    Cut,
    /// The yard takes nothing more.
    YardGone,
}

/// Reads the server's answer and passes it on to the yard, scrubbed of the key. A redirection,
/// a change of protocol, or a compressed answer is refused before any of it is passed on.
/// Returns a refusal only while nothing has been written to the yard.
pub(crate) fn pass_answer<Y: Write>(
    server: &mut impl Read,
    yard: &mut Y,
    masks: &Masks,
    method: &str,
) -> Result<Passed, KeyRefusal> {
    let mut reader = Buffered::new(server);
    let mut informational = 0;
    let (status, head) = loop {
        // A head that is too long, or whose first line is no status, is an answer that the route
        // does not understand; a head that never ends is none.
        let head = match reader.head(MAX_HEAD) {
            Some(head) => head,
            None if reader.held.len() > MAX_HEAD => return Err(KeyRefusal::Answer),
            None => return Err(KeyRefusal::Sent),
        };
        let status = answer_status(&head).ok_or(KeyRefusal::Answer)?;
        if status == 101 {
            return Err(KeyRefusal::Answer);
        }
        if (100..200).contains(&status) {
            informational += 1;
            if informational > MAX_INFORMATIONAL {
                return Err(KeyRefusal::Answer);
            }
            continue;
        }
        break (status, head);
    };
    if (300..400).contains(&status) && status != 304 {
        return Err(KeyRefusal::Redirect);
    }
    // A part of an answer can begin inside the key, where the mask of the end does not see it. The
    // route asks for no part, so a server that sends one is not understood.
    if status == 206 {
        return Err(KeyRefusal::Answer);
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut lines = text.split("\r\n");
    let first = lines.next().unwrap_or_default();
    let reason = first.splitn(3, ' ').nth(2).unwrap_or("");
    let mut headers = Vec::new();
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(KeyRefusal::Answer)?;
        if name.is_empty() || !name.bytes().all(is_token_byte) || line.contains(['\r', '\n']) {
            return Err(KeyRefusal::Answer);
        }
        if name_holds_key(masks, name) {
            return Err(KeyRefusal::Answer);
        }
        headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
    }
    let values = |name: &str| -> Vec<&str> {
        headers
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .collect()
    };
    let encodings = values("content-encoding");
    if encodings
        .iter()
        .any(|e| !e.eq_ignore_ascii_case("identity"))
    {
        return Err(KeyRefusal::Answer);
    }
    let codings = values("transfer-encoding");
    let lengths = values("content-length");
    let no_body = method == "HEAD" || status == 204 || status == 304;
    let framing = if no_body {
        Framing::None
    } else if !codings.is_empty() {
        if codings.len() != 1 || !codings[0].eq_ignore_ascii_case("chunked") {
            return Err(KeyRefusal::Answer);
        }
        Framing::Chunked
    } else if let Some(first) = lengths.first() {
        let length: u64 = first.parse().map_err(|_| KeyRefusal::Answer)?;
        if lengths.iter().any(|l| *l != *first) {
            return Err(KeyRefusal::Answer);
        }
        Framing::Length(length)
    } else {
        Framing::UntilClose
    };
    // The head, with every value scrubbed, and the framing of this route.
    let mut out = format!("HTTP/1.1 {status} ").into_bytes();
    out.extend(masks.scrubbed(reason.as_bytes()));
    out.extend_from_slice(b"\r\n");
    const DROPPED: &[&str] = &[
        "connection",
        "keep-alive",
        "transfer-encoding",
        "content-length",
        "trailer",
        "upgrade",
        "set-cookie",
        "set-cookie2",
        "proxy-authenticate",
        "proxy-connection",
        "alt-svc",
    ];
    for (name, value) in &headers {
        if DROPPED.contains(&name.as_str()) {
            continue;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend(masks.scrubbed(value.as_bytes()));
        out.extend_from_slice(b"\r\n");
    }
    match framing {
        Framing::Length(length) => {
            out.extend_from_slice(format!("Content-Length: {length}\r\n").as_bytes())
        }
        // Where only the end of the connection ends the answer, the yard could not tell a broken
        // answer from a whole one. In chunks it can: only a whole one gets the last chunk.
        Framing::Chunked | Framing::UntilClose => {
            out.extend_from_slice(b"Transfer-Encoding: chunked\r\n")
        }
        Framing::None if no_body && method != "HEAD" => {
            out.extend_from_slice(b"Content-Length: 0\r\n")
        }
        _ => {}
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    // From here on the yard has an answer, and nothing more is refused: a cut answer ends.
    if yard.write_all(&out).is_err() {
        return Ok(Passed::YardGone);
    }
    let mut scrubber = Scrubber::new(masks);
    let chunked = matches!(framing, Framing::Chunked | Framing::UntilClose);
    let send = |yard: &mut Y, data: Vec<u8>| -> bool {
        if data.is_empty() {
            return true;
        }
        if chunked {
            let size = format!("{:x}\r\n", data.len());
            yard.write_all(size.as_bytes())
                .and_then(|()| yard.write_all(&data))
                .and_then(|()| yard.write_all(b"\r\n"))
                .is_ok()
        } else {
            yard.write_all(&data).is_ok()
        }
    };
    let whole = match framing {
        Framing::None => true,
        Framing::Length(mut left) => loop {
            if left == 0 {
                break true;
            }
            if reader.held.is_empty() && !reader.more() {
                break false;
            }
            let take = reader
                .held
                .len()
                .min(usize::try_from(left).unwrap_or(usize::MAX));
            let part: Vec<u8> = reader.held.drain(..take).collect();
            left -= take as u64;
            if !send(yard, scrubber.push(&part)) {
                return Ok(Passed::YardGone);
            }
        },
        Framing::Chunked => loop {
            let Some(size) = reader.chunk_size() else {
                break false;
            };
            if size == 0 {
                break reader.trailers().is_some();
            }
            let mut left = size;
            let mut ok = true;
            while left > 0 {
                if reader.held.is_empty() && !reader.more() {
                    ok = false;
                    break;
                }
                let take = reader.held.len().min(left);
                let part: Vec<u8> = reader.held.drain(..take).collect();
                left -= take;
                if !send(yard, scrubber.push(&part)) {
                    return Ok(Passed::YardGone);
                }
            }
            if !ok || reader.exactly(2).as_deref() != Some(b"\r\n") {
                break false;
            }
        },
        Framing::UntilClose => loop {
            if reader.held.is_empty() && !reader.more() {
                break reader.ended;
            }
            let part = std::mem::take(&mut reader.held);
            if !send(yard, scrubber.push(&part)) {
                return Ok(Passed::YardGone);
            }
        },
    };
    // Scrub first, then cut: the held end is masked before the answer ends, whole or not.
    if !send(yard, scrubber.finish()) {
        return Ok(Passed::YardGone);
    }
    if !whole {
        return Ok(Passed::Cut);
    }
    if chunked && yard.write_all(b"0\r\n\r\n").is_err() {
        return Ok(Passed::YardGone);
    }
    Ok(Passed::Whole)
}

/// Limits what the kernel keeps for each direction of this connection. By itself it goes up to some
/// MiB.
pub(crate) fn set_buffers(socket: &TcpStream, bytes: usize) -> io::Result<()> {
    let bytes = bytes as libc::c_int;
    for option in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
        // SAFETY: the socket is open, and `bytes` is the one number that these options take.
        let set = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&raw const bytes).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if set != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Whether this beginning of what a server says has more than informational answers
/// (`100 Continue` and the like), so that [`pass_answer`] can decide about it. While it can still be
/// one of those, it is none. Too much of them counts as an answer, which is refused then.
pub(crate) fn answered(held: &[u8]) -> bool {
    let mut rest = held;
    while let Some(end) = rest.windows(4).position(|w| w == b"\r\n\r\n") {
        match answer_status(&rest[..end]) {
            Some(status) if (100..200).contains(&status) && status != 101 => {
                rest = &rest[end + 4..];
            }
            _ => return true,
        }
    }
    let informational = [b"HTTP/1.1 1", b"HTTP/1.0 1"]
        .iter()
        .any(|start| start.iter().zip(rest).all(|(a, b)| a == b));
    !informational || held.len() > MAX_HEAD
}

/// The status of an answer's first line `HTTP/1.x NNN ...`.
fn answer_status(head: &[u8]) -> Option<u16> {
    let first = head.split(|b| *b == b'\r').next()?;
    let first = std::str::from_utf8(first).ok()?;
    let mut words = first.splitn(3, ' ');
    let version = words.next()?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return None;
    }
    let status = words.next()?;
    if status.len() != 3 || !status.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    status.parse().ok()
}

/// The answer to a refused request: its code, and nothing of the request.
fn answer_refusal(connection: &mut UnixStream, why: KeyRefusal) {
    let body = format!("sandyard: refused: {}\n", why.code());
    let _ = write!(
        connection,
        "HTTP/1.1 {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        why.status(),
        body.len()
    );
    let _ = connection.flush();
}

/// The answer to the yard after its request went out to the server: the route does not know what
/// the server did with it.
fn answer_unknown(connection: &mut UnixStream, why: KeyRefusal) {
    let body = format!("sandyard: sent, outcome not known: {}\n", why.code());
    let _ = write!(
        connection,
        "HTTP/1.1 {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        why.status(),
        body.len()
    );
    let _ = connection.flush();
}

fn internal(message: String) -> Refusal {
    Refusal::new(RefusalKind::InternalError, message)
}

fn io_error(e: io::Error) -> Refusal {
    internal(format!("The route process failed: {e}."))
}

#[cfg(test)]
fn route_test_project(dir: &std::path::Path) -> crate::types::ProjectIdentity {
    std::fs::create_dir_all(dir.join(".git/objects")).unwrap();
    std::fs::create_dir(dir.join(".git/refs")).unwrap();
    std::fs::write(dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    crate::yards::identify_project(dir).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dash_commands_for_an_interrupted_key_route() {
        use std::os::unix::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let keys = keys::keys_dir_path(&paths).unwrap();
        crate::folders::ensure_private_dir(&keys).unwrap();
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(keys.join(".pending.-demo"))
            .unwrap();
        let text = unassigned(&paths, "-demo").hint.unwrap();
        assert!(text.contains("last update was interrupted"), "{text}");
        crate::printed::check_dash_commands(&text, 3);
    }

    #[test]
    fn generated_routes_keep_public_parameters_and_decode_names_once() {
        use crate::generated::{Inputs, refused};

        let mut inputs = Inputs::new();
        for _ in 0..256 {
            let n = inputs.number();
            let key = format!("Box{}a{n}", inputs.pick(&['.', '-', '_']));
            inputs.case(&key);
            assert_eq!(key_label(&key).unwrap(), format!("box-a{n}"));
            assert_eq!(key_variables(&key)[0], format!("SANDYARD_KEY_BOX_A{n}"));
            let bad = format!("{key}.");
            inputs.case(&bad);
            refused(
                key_label(&bad).unwrap_err(),
                RefusalKind::InvalidRules,
                "has no route",
            );

            let byte = inputs.pick(b"ABCxyz019-_~");
            let path = format!("/v1/%{byte:02X}{n}");
            let keep = format!("page={n}");
            let sep = inputs.pick(&[';', '&']);
            let name = inputs.pick(&["KEY", "%61pi_key", "Token", "session"]);
            let target = format!("{path}?{keep}{sep}{name}=made-up{sep}size=2");
            inputs.case(&target);
            assert_eq!(
                decoded_path(&target).unwrap(),
                format!("/v1/{}{n}", char::from(byte))
            );
            assert_eq!(
                without_credentials(&target).unwrap(),
                format!("{path}?{keep}{sep}size=2")
            );
            let request = format!("GET {target} HTTP/1.1");
            let wire = format!("{request}\r\nX-Number: {n}\r\n\r\n");
            inputs.case(&request);
            assert_eq!(head_from(&mut wire.as_bytes()).unwrap(), request);
            let header = format!("X-Number-{n}");
            inputs.case(&header);
            assert!(!dropped_request_header(&header, &[]));
            assert!(dropped_request_header(
                &header,
                &[header.to_ascii_lowercase()]
            ));

            let bad = format!("/v1/{n}/{}", inputs.pick(&["%", "%0", "%zz", "a b", ".."]));
            inputs.case(&bad);
            assert!(decoded_path(&bad).is_none());
        }
    }

    const SECRET: &[u8] = b"sk-made-up-0123456789abcdefghijklmnopqrstuvwxyz-KEY";

    fn holds(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    /// Every form of the key is masked: as it is, and in base64 and base64url at each position in
    /// a longer text, also when it comes in two parts. The lengths stay the same.
    #[test]
    fn the_key_is_masked_in_every_form_and_across_parts() {
        let masks = Masks::of(SECRET);
        let mut texts: Vec<Vec<u8>> = vec![SECRET.to_vec()];
        for before in ["", "a", "ab"] {
            let mut data = before.as_bytes().to_vec();
            data.extend_from_slice(SECRET);
            data.extend_from_slice(b"tail");
            texts.push(base64_std(&data).into_bytes());
            texts.push(base64_of(&data, BASE64_URL));
        }
        for text in &texts {
            let mut whole = b"{\"echo\":\"".to_vec();
            whole.extend_from_slice(text);
            whole.extend_from_slice(b"\"}");
            // In one part, and cut at every place into two.
            for cut in 0..=whole.len() {
                let mut scrubber = Scrubber::new(&masks);
                let mut out = scrubber.push(&whole[..cut]);
                out.extend(scrubber.push(&whole[cut..]));
                out.extend(scrubber.finish());
                assert_eq!(out.len(), whole.len());
                assert!(!holds(&out, SECRET), "{}", String::from_utf8_lossy(&out));
                for form in &masks.forms {
                    assert!(!holds(&out, form), "{}", String::from_utf8_lossy(&out));
                }
                assert!(out.starts_with(b"{\"echo\":\""));
            }
        }
        // The control: a text without the key passes unchanged, and as soon as it can.
        let mut scrubber = Scrubber::new(&masks);
        assert_eq!(
            scrubber.push(b"nothing secret here"),
            b"nothing secret here"
        );
        assert_eq!(scrubber.finish(), b"");
    }

    /// Scrub first, then cut: an answer that ends with the first part of the key has that part
    /// masked, and only a part that is held back waits for more.
    #[test]
    fn an_answer_cut_after_the_beginning_of_the_key_has_it_masked() {
        let masks = Masks::of(SECRET);
        let mut scrubber = Scrubber::new(&masks);
        let mut data = b"data: ".to_vec();
        data.extend_from_slice(&SECRET[..12]);
        let first = scrubber.push(&data);
        assert_eq!(first, b"data: ");
        let rest = scrubber.finish();
        assert_eq!(rest, vec![b'*'; 12]);
        // Three letters that begin the key are too short to be masked.
        let mut scrubber = Scrubber::new(&masks);
        let mut out = scrubber.push(b"ok sk-");
        out.extend(scrubber.finish());
        assert_eq!(out, b"ok sk-");
    }

    #[test]
    fn credential_parameters_are_taken_out_of_the_query() {
        assert_eq!(
            without_credentials("/v1/messages?beta=true&key=x&API_KEY=y&%6Bey=z&token&q=1"),
            Some("/v1/messages?beta=true&q=1".to_owned())
        );
        assert_eq!(
            without_credentials("/v1/messages?key=x"),
            Some("/v1/messages".to_owned())
        );
        assert_eq!(
            without_credentials("/v1/messages"),
            Some("/v1/messages".to_owned())
        );
        assert_eq!(without_credentials("/v1/m?%zz=1"), None);
        assert_eq!(without_credentials("http://evil.example/v1"), None);
        // `;` ends a parameter too, and every separator that stays is kept as it was.
        assert_eq!(
            without_credentials("/v1/m?a=1;key=x;b=2&token=y&c=3"),
            Some("/v1/m?a=1;b=2&c=3".to_owned())
        );
        assert_eq!(
            without_credentials("/v1/m?key=x;a=1"),
            Some("/v1/m?a=1".to_owned())
        );
        assert_eq!(
            without_credentials("/v1/m?a=1;b=2&&c"),
            Some("/v1/m?a=1;b=2&&c".to_owned())
        );
    }

    #[test]
    fn a_path_is_decoded_once_and_only_when_it_decodes_cleanly() {
        for (target, decoded) in [
            ("/v1/messages", "/v1/messages"),
            ("/v1/messages?x=%2F", "/v1/messages"),
            ("/%761/m%65ssages", "/v1/messages"),
            ("/v1/chat/", "/v1/chat/"),
            ("/", "/"),
            ("/v1/%7E", "/v1/~"),
        ] {
            assert_eq!(decoded_path(target).as_deref(), Some(decoded), "{target}");
        }
        for target in [
            "/v1%2Fmessages",
            "/v1/%2e%2e/x",
            "/v1/%2E/x",
            "/v1/./x",
            "/v1/../x",
            "/v1//x",
            "/v1/%",
            "/v1/%4",
            "/v1/%zz",
            "/v1/%+1",
            "/v1/%00",
            "/v1/%20",
            "/v1/%7F",
            "/v1/%C3%A9",
            "/v1/%25",
            "/v1/%3F",
            "/v1/%23",
            "/v1/%5C",
            "/v1/%3B",
            "/v1/a;b",
            "/v1/*",
            "v1/messages",
        ] {
            assert_eq!(decoded_path(target), None, "{target}");
        }
        let binding = KeyBinding {
            name: "model".to_owned(),
            host: "model.example.com".to_owned(),
            port: 443,
            header: "x-api-key".to_owned(),
            methods: vec![],
            paths: vec!["/v1/messages".to_owned(), "/v1/chat/".to_owned()],
        };
        assert_eq!(path_pattern(&binding, "/v1/messages"), "/v1/messages");
        assert_eq!(path_pattern(&binding, "/v1/messages/x"), "/v1/messages/*");
        assert_eq!(path_pattern(&binding, "/v1/chat/x"), "/v1/chat/*");
        assert_eq!(path_pattern(&binding, "/v1/messagesx"), NOT_BOUND);
    }

    #[test]
    fn an_informational_answer_is_no_answer_yet() {
        let go_on = "HTTP/1.1 100 Continue\r\n\r\n";
        let hints = "HTTP/1.0 103 Early Hints\r\nLink: </a>\r\n\r\n";
        let whole = [go_on, hints, go_on].concat();
        for end in 0..=whole.len() {
            assert!(!answered(&whole.as_bytes()[..end]), "{end}");
        }
        for answer in ["HTTP/1.1 2", "HTTP/1.1 413 No\r\n\r\n", "HTTP/2", "no HTTP"] {
            assert!(answered(answer.as_bytes()), "{answer}");
            assert!(answered([&whole, answer].concat().as_bytes()), "{answer}");
        }
        // Another protocol is never spoken here.
        assert!(answered(b"HTTP/1.1 101 Switching Protocols\r\n\r\n"));
        // Neither many of them nor one without an end can go on for ever.
        assert!(answered(go_on.repeat(MAX_HEAD / 20).as_bytes()));
        let endless = [b"HTTP/1.1 100 ", &[b'a'; MAX_HEAD][..]].concat();
        assert!(answered(&endless));
    }

    #[test]
    fn every_header_that_can_carry_a_credential_is_dropped() {
        for name in [
            "Authorization",
            "Proxy-Authorization",
            "Cookie",
            "X-Api-Key",
            "x-goog-api-key",
            "api-key",
            "X-Auth-Token",
            "X-Amz-Security-Token",
            "X-Forwarded-For",
            "Accept-Encoding",
            "Transfer-Encoding",
            "Upgrade",
            "Host",
            "_Method",
            "X-HTTP-Method-Override",
            "Range",
            "If-Range",
        ] {
            assert!(dropped_request_header(name, &[]), "{name}");
        }
        for name in [
            "anthropic-version",
            "content-type",
            "accept",
            "user-agent",
            "x-stainless-os",
        ] {
            assert!(!dropped_request_header(name, &[]), "{name}");
        }
        assert!(dropped_request_header("X-Hop", &["x-hop".to_owned()]));
    }

    #[test]
    fn a_placeholder_has_128_random_bits_and_the_expected_beginning() {
        let a = Placeholder::new("api.anthropic.com").unwrap();
        let b = Placeholder::new("api.anthropic.com").unwrap();
        assert_ne!(a, b);
        assert!(a.as_str().starts_with("sk-ant-api03-"), "{}", a.as_str());
        let other = Placeholder::new("model.example.com").unwrap();
        assert!(other.as_str().starts_with(PLACEHOLDER_PREFIX));
        for p in [&a, &b, &other] {
            let random = &p.as_str()[p.as_str().len() - 32..];
            assert!(random.bytes().all(|c| c.is_ascii_hexdigit()));
            check_planned_key("k", &"a".repeat(64), "model.example.com", 443, p).unwrap();
        }
        assert_eq!(format!("{a:?}"), "Placeholder(..)");
        assert!(a.is(a.as_str().as_bytes()));
        assert!(!a.is(b.as_str().as_bytes()));
        assert!(!a.is(&a.as_str().as_bytes()[1..]));
    }

    /// Names that RFC 9110, 9111 and 9112 do not have count as holding a key, as any other.
    #[test]
    fn old_names_that_http_no_longer_has_are_checked_like_any_other() {
        for name in ["Proxy-Connection", "Set-Cookie2", "Warning"] {
            let masks = Masks::of(name.to_ascii_lowercase().as_bytes());
            assert!(name_holds_key(&masks, name), "{name}");
        }
        // The control: a name of HTTP itself.
        assert!(!name_holds_key(&Masks::of(b"date"), "Date"));
    }

    /// A name of HTTP itself, whole and in any case, does not count as holding a short key.
    /// Every other name still does, also one that holds the name of HTTP with more around it.
    #[test]
    fn a_name_of_http_itself_holds_no_key() {
        for key in [&b"date"[..], b"Connection", b"length", b"a"] {
            let masks = Masks::of(key);
            for name in [
                "Date",
                "DATE",
                "connection",
                "Content-Length",
                "Server",
                "Age",
            ] {
                assert!(!name_holds_key(&masks, name), "{name} {key:?}");
            }
        }
        let masks = Masks::of(b"date");
        for name in ["X-Date", "x-DATE-1", "Datex", "Update", "Dates"] {
            assert!(name_holds_key(&masks, name), "{name}");
        }
        // The control: a long key in a name of its own is found in any case.
        let masks = Masks::of(b"made-up-key-of-a-test-0123456789");
        assert!(name_holds_key(&masks, "X-MADE-UP-KEY-OF-A-TEST-0123456789"));
        assert!(!name_holds_key(&masks, "X-Request-Id"));
    }

    #[test]
    fn a_key_name_gives_one_route_and_two_variables() {
        assert_eq!(key_label("Model_v2.main").unwrap(), "model-v2-main");
        assert_eq!(
            key_variables("model-v2.main"),
            [
                "SANDYARD_KEY_MODEL_V2_MAIN",
                "SANDYARD_KEY_MODEL_V2_MAIN_URL"
            ]
        );
        assert!(key_label("-model").is_err());
        assert!(key_label(&"m".repeat(64)).is_err());
        assert!(is_route_name(&format!("model.{KEY_ROUTE_DOMAIN}")));
    }

    fn request_from(bytes: &[u8]) -> Result<KeyRequest, KeyRefusal> {
        let (mut yard, mut route) = UnixStream::pair().unwrap();
        yard.write_all(bytes).unwrap();
        yard.shutdown(std::net::Shutdown::Write).unwrap();
        read_key_request(&mut route)
    }

    #[test]
    fn a_key_route_reads_one_plain_request_and_refuses_every_other_form() {
        let ok = request_from(
            b"POST /v1/messages HTTP/1.1\r\nHost: m.key.sandyard.internal\r\nContent-Length: 2\r\n\r\n{}GET /second HTTP/1.1\r\n\r\n",
        )
        .unwrap();
        assert_eq!(
            (ok.method.as_str(), ok.target.as_str()),
            ("POST", "/v1/messages")
        );
        assert_eq!(ok.body, b"{}");
        let chunked = request_from(
            b"POST /v1/messages HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n1;x=y\r\n \r\n0\r\nX-Trailer: dropped\r\n\r\n",
        )
        .unwrap();
        assert_eq!(chunked.body, b"{} ");
        let cases: [(&[u8], KeyRefusal); 9] = [
            (
                b"GET http://evil.example/ HTTP/1.1\r\nHost: h\r\n\r\n",
                KeyRefusal::Host,
            ),
            (b"GET / HTTP/1.0\r\nHost: h\r\n\r\n", KeyRefusal::Request),
            (
                b"GET / HTTP/1.1\r\nHost: h\r\n folded\r\n\r\n",
                KeyRefusal::Request,
            ),
            (
                b"GET / HTTP/1.1\r\nHost: h\nX: y\r\n\r\n",
                KeyRefusal::Request,
            ),
            (
                b"POST / HTTP/1.1\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n",
                KeyRefusal::Request,
            ),
            (
                b"POST / HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
                KeyRefusal::Request,
            ),
            (
                b"POST / HTTP/1.1\r\nContent-Length: 2000000\r\n\r\n",
                KeyRefusal::Request,
            ),
            (
                b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
                KeyRefusal::Request,
            ),
            (
                b"GET / HTTP/1.1\r\nExpect: something\r\n\r\n",
                KeyRefusal::Request,
            ),
        ];
        for (bytes, why) in cases {
            assert_eq!(
                request_from(bytes).err(),
                Some(why),
                "{}",
                String::from_utf8_lossy(bytes)
            );
        }
    }

    #[test]
    fn a_route_name_is_sandyard_internal_or_below_it() {
        for name in [
            "sandyard.internal",
            "git.sandyard.internal",
            "pulls.sandyard.internal",
            "anthropic.key.sandyard.internal",
            "GIT.Sandyard.Internal",
            "git.sandyard.internal.",
        ] {
            assert!(is_route_name(name), "{name}");
        }
        for name in [
            "internal",
            "sandyard.internal.example",
            "xsandyard.internal",
            "git-sandyard.internal",
            "sandyard-internal",
            "metadata.google.internal",
            "git.sandyard.internal.example",
            "",
        ] {
            assert!(!is_route_name(name), "{name}");
        }
    }

    #[test]
    fn a_bound_server_is_taken_out_of_every_list() {
        let server = |host: &str, port| AllowedServer {
            host: host.to_owned(),
            port,
        };
        let plan = RoutePlan {
            bound_servers: vec![server("api.anthropic.com", 443)],
            ..RoutePlan::default()
        };
        let listed = [
            server("api.anthropic.com", 443),
            server("api.anthropic.com", 8443),
            server("shop.example", 443),
        ];
        assert_eq!(
            plan.without_bound(&listed),
            [
                server("api.anthropic.com", 8443),
                server("shop.example", 443)
            ]
        );
    }

    /// The log of a run leaves out the same servers as the run itself, by what was told of it.
    #[test]
    fn what_was_told_leaves_out_the_same_servers() {
        let server = |host: &str, port| AllowedServer {
            host: host.to_owned(),
            port,
        };
        let listed = [
            server("api.anthropic.com", 443),
            server("api.anthropic.com", 8443),
            server("github.com", 22),
            server("github.com", 443),
            server("ssh.github.com", 22),
            server("ssh.github.com", 443),
        ];
        let mut told = ToldRoutes::default();
        assert_eq!(told.without_bound(&listed), listed);
        told.keys.push(ToldKey {
            key: "model".to_owned(),
            host: "api.anthropic.com".to_owned(),
            port: 443,
            header: "x-api-key".to_owned(),
        });
        assert_eq!(told.without_bound(&listed), listed[1..]);
        told.push = Some(ToldPush {
            repository: "owner/repository".to_owned(),
            app_id: 1,
            generation: None,
        });
        let direct = [listed[1].clone(), listed[3].clone()];
        assert_eq!(told.without_bound(&listed), direct);
    }

    #[test]
    fn the_rule_check_runs_only_for_a_yard_with_pushing() {
        let paths = SandyardPaths::with_base(Path::new("/nonexistent"));
        let mut plan = RoutePlan::default();
        let asked = std::cell::RefCell::new(Vec::new());
        let check =
            |_: &SandyardPaths, app_id: u64, repository: &str, known: Option<(u64, u64)>| {
                asked
                    .borrow_mut()
                    .push((app_id, repository.to_owned(), known));
                Err(Refusal::new(RefusalKind::InvalidRules, "no rule"))
            };
        assert!(plan.check_pushing(&paths, check).is_ok());
        assert!(asked.borrow().is_empty());
        plan.pushing_target = Some(push::github::PushTarget {
            generation: Some(1),
            grant_id: "1".repeat(64),
            repository: "owner/repo".to_owned(),
            repository_id: 5001,
            installation_id: 91,
            app_id: 777,
        });
        let refused = plan.check_pushing(&paths, check).unwrap_err();
        assert_eq!(refused.message, "no rule");
        assert_eq!(
            *asked.borrow(),
            [(777, "owner/repo".to_owned(), Some((91, 5001)))]
        );
    }

    #[test]
    fn a_changed_permission_to_push_is_not_the_told_one() {
        let target = |repository: &str, app_id, generation| push::github::PushTarget {
            generation,
            grant_id: "1".repeat(64),
            repository: repository.to_owned(),
            repository_id: 5001,
            installation_id: 91,
            app_id,
        };
        let plans = [
            None,
            Some(target("owner/repo", 777, Some(1))),
            Some(target("owner/repo", 777, Some(2))),
            Some(target("owner/repo", 777, None)),
            Some(target("owner/repo", 778, Some(1))),
            Some(target("owner/other", 777, Some(1))),
        ]
        .map(|pushing_target| RoutePlan {
            pushing_target,
            ..Default::default()
        });
        for (i, launcher) in plans.iter().enumerate() {
            for (k, supervisor) in plans.iter().enumerate() {
                let checked = supervisor.check_told(&launcher.told());
                assert_eq!(checked.is_ok(), i == k, "{i} {k}");
                if let Err(refused) = checked {
                    assert_eq!(refused.kind, RefusalKind::YardBusy);
                }
            }
        }
    }

    #[test]
    fn a_plan_has_the_test_routes() {
        let dir = tempfile::tempdir_in("target").unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        std::fs::create_dir_all(paths.config_file.parent().unwrap()).unwrap();
        std::fs::write(
            paths.config_file.with_file_name("test-routes"),
            "local SANDYARD_TEST_LOCAL ok",
        )
        .unwrap();
        let project = route_test_project(dir.path());
        let yard = YardId::new("dev").unwrap();
        let rules = Rules::default();
        let plan = plan_project_routes(&paths, &project, &yard, &rules, None, &[]).unwrap();
        assert_eq!(plan.names(), ["local.sandyard.internal"]);
    }

    /// A refusal of `systemd-creds` is about this moment while the key is still there, also when
    /// the key store is busy at the second look. A key that is gone stays missing.
    #[test]
    fn a_busy_key_store_at_the_second_look_is_no_missing_key() {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(base).unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let binding = KeyBinding {
            name: "model".to_owned(),
            host: "api.example.com".to_owned(),
            port: 443,
            header: "x-api-key".to_owned(),
            methods: vec![],
            paths: vec!["/v1/".to_owned()],
        };
        keys::run_key_add_with(
            &paths,
            &binding,
            false,
            &mut &b"made-up-key\n"[..],
            &mut Vec::new(),
            &mut Vec::new(),
            Some(Path::new("/nonexistent/systemd-creds")),
        )
        .unwrap();
        let not_decrypted = Refusal::new(RefusalKind::MissingProtection, "made up");
        assert!(not_read_at_the_moment(&not_decrypted, &paths, "model"));
        assert!(!not_read_at_the_moment(&not_decrypted, &paths, "gone"));
        // Another request holds the key store for longer than this one waits for it.
        let store = File::open(keys::keys_dir_path(&paths).unwrap()).unwrap();
        store.lock().unwrap();
        assert!(not_read_at_the_moment(&not_decrypted, &paths, "model"));
        drop(store);
        assert!(!not_read_at_the_moment(&not_decrypted, &paths, "gone"));
    }

    #[test]
    fn legacy_route_file_uses_owner_folders_for_the_guard() {
        let dir = tempfile::tempdir_in("target").unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        // The start before a route helper has done this.
        crate::upgrade::require(&paths).unwrap();
        let (git_kind, _) = GIT_ROUTE.split_once('.').unwrap();
        let old = serde_json::json!({"run_id":"run-1","routes":[
          {"name":GIT_ROUTE,"kind":{"kind":git_kind,"repository":"o/r","yard":"dev","project_id":"p","paths":paths,"app_id":42}},
          {"name":PULLS_ROUTE,"kind":{"kind":"pulls","repository":"o/r","yard_id":"dev","project_id":"p","paths":paths,"app_id":42}}
        ]});
        // A route for pushing without the grant that the start found does not start.
        assert!(serde_json::from_value::<RouteSpec>(old.clone()).is_err());
        let mut old = old;
        old["routes"][0]["kind"]["grant_id"] = "g".into();
        assert!(serde_json::from_value::<RouteSpec>(old.clone()).is_err());
        old["routes"][1]["kind"]["grant_id"] = "g".into();
        let mut spec: RouteSpec = serde_json::from_value(old).unwrap();
        assert!(matches!(
            spec.routes[0].kind,
            RouteKind::Git {
                generation: None,
                ..
            }
        ));
        let RouteKind::Pulls(pr) = &spec.routes[1].kind else {
            panic!()
        };
        assert_eq!(pr.generation, None);
        assert!(route_guard(&spec).unwrap().is_some());
        let RouteKind::Git { paths: owner, .. } = &mut spec.routes[0].kind else {
            panic!()
        };
        *owner = SandyardPaths::with_base(Path::new("/nonexistent"));
        assert!(
            matches!(route_guard(&spec),Err(e) if e.message=="The routes have different owner folders.")
        );
    }

    #[test]
    fn a_request_goes_on_after_an_interrupted_read() {
        struct Pieces(Vec<io::Result<&'static [u8]>>);
        impl Read for Pieces {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                let mut piece = self.0.remove(0)?;
                piece.read(buffer)
            }
        }
        let interrupted = || Err(io::ErrorKind::Interrupted.into());
        let mut request = Pieces(vec![
            interrupted(),
            Ok(b"GET / HT"),
            interrupted(),
            Ok(b"TP/1.1\r\n\r\n"),
            Ok(b"never read"),
        ]);
        assert_eq!(head_from(&mut request).unwrap(), "GET / HTTP/1.1");
        assert_eq!(request.0.len(), 1);
        // The control: the end of the time is still an error.
        let mut late = Pieces(vec![Ok(b"GET"), Err(io::ErrorKind::WouldBlock.into())]);
        let error = head_from(&mut late).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn a_plan_takes_each_route_name_once_and_only_below_sandyard_internal() {
        let mut plan = RoutePlan::default();
        let git = || RouteKind::Git {
            generation: None,
            repository: "o/r".to_owned(),
            yard: YardId::new("yard-1").unwrap(),
            project_id: "0".repeat(64),
            grant_id: "0".repeat(64),
            paths: SandyardPaths::with_base(Path::new("/nonexistent")),
            app_id: None,
        };
        plan.add(GIT_ROUTE, git()).unwrap();
        assert!(plan.add(GIT_ROUTE, git()).is_err());
        assert!(plan.add("git.example.com", git()).is_err());
        assert!(plan.add("GIT2.sandyard.internal", git()).is_err());
        assert_eq!(plan.names(), [GIT_ROUTE]);
    }

    /// The route process serves [`MAX_ROUTE_CONNECTIONS`] at once and closes each further one
    /// unanswered. Every one of those has a line with the rule [`ROUTE_BUSY`], and the log of the
    /// run joins them into one line with a count, so asking again and again fills nothing. A
    /// connection that comes when a place is free again is served, without such a line.
    #[test]
    fn a_connection_beyond_the_limit_is_closed_with_one_counted_line_in_the_log() {
        const NAME: &str = "echo.sandyard.internal";
        const BEYOND: usize = 3;
        let wait = Some(Duration::from_secs(10));
        let spec = RouteSpec {
            run_id: RunId::new("run-route-limit-test").unwrap(),
            routes: vec![Route {
                name: NAME.to_owned(),
                kind: RouteKind::Text {
                    text: "the text".to_owned(),
                },
            }],
        };
        let (filter_end, route_end) = route_link().unwrap();
        let (filter_end, route_end) = (UnixStream::from(filter_end), UnixStream::from(route_end));
        let (mut lines, pipe) = UnixStream::pair().unwrap();
        lines.set_read_timeout(wait).unwrap();
        let (log_spec, pipe) = (spec.clone(), File::from(OwnedFd::from(pipe)));
        let serving = thread::spawn(move || serve_link(&log_spec, &route_end, pipe));
        let hand = || {
            let (yard, route) = UnixStream::pair().unwrap();
            yard.set_read_timeout(wait).unwrap();
            hand_over(&filter_end, NAME, &route).unwrap();
            yard
        };
        let answer = |mut yard: UnixStream| {
            let mut said = String::new();
            yard.read_to_string(&mut said).unwrap();
            said
        };

        // These ask nothing yet, so each keeps its place for `HEAD_TIME`.
        let mut held: Vec<UnixStream> = (0..MAX_ROUTE_CONNECTIONS).map(|_| hand()).collect();
        let beyond: Vec<UnixStream> = (0..BEYOND).map(|_| hand()).collect();
        let mut events = Vec::new();
        let mut text = Vec::new();
        while events.len() < BEYOND {
            let mut byte = [0u8; 1];
            lines
                .read_exact(&mut byte)
                .expect("a closed connection without its line");
            text.push(byte[0]);
            if byte[0] == b'\n' {
                events.push(serde_json::from_slice::<LogEvent>(&text).unwrap());
                text.clear();
            }
        }
        for event in &events {
            assert!(
                matches!(event, LogEvent::Connection {
                    source: EventSource::Filter, host, port: ROUTE_PORT,
                    decision: ConnectionDecision::Blocked, rule, count: 1, ..
                } if host == NAME && rule == ROUTE_BUSY),
                "{event:?}"
            );
        }
        // Nothing was said to them. A test beside this one may hold a copy of the closed end for
        // a moment, so the end of the connection itself is not waited for.
        for mut yard in beyond {
            yard.set_nonblocking(true).unwrap();
            let said = yard.read(&mut [0u8; 1]);
            assert!(
                matches!(&said, Ok(0))
                    || matches!(&said, Err(e) if e.kind() == io::ErrorKind::WouldBlock),
                "{said:?}"
            );
        }

        // The control: with a free place the next connection is served, and no line says busy.
        let mut first = held.remove(0);
        first.write_all(b"GET /a HTTP/1.1\r\n\r\n").unwrap();
        assert!(answer(first).contains("the text"));
        let mut next = hand();
        next.write_all(b"GET /b HTTP/1.1\r\n\r\n").unwrap();
        assert!(answer(next).contains("the text"));
        lines
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        assert!(
            lines.read(&mut [0u8; 1]).is_err(),
            "a line for a served one"
        );

        let dir = tempfile::tempdir_in("target").unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let mut log = crate::log::open_run_log(&paths, &spec.run_id).unwrap();
        for event in events {
            crate::log::record_event(&mut log, event).unwrap();
        }
        let written: Vec<LogEvent> = std::fs::read_to_string(&log.path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert!(
            matches!(&written[..], [LogEvent::Connection { rule, count, .. }]
                if rule == ROUTE_BUSY && *count == BEYOND as u64),
            "{written:?}"
        );

        drop(held);
        filter_end.shutdown(std::net::Shutdown::Both).unwrap();
        serving.join().unwrap();
    }

    #[test]
    fn unknown_model_hint_asks_for_a_new_name_for_dash_server() {
        let normal = unknown_model_hint("home");
        assert!(normal.starts_with(MODEL_UNKNOWN_HINT_PREFIX), "{normal}");
        assert!(
            normal.contains("`sandyard model add home ... --model ID`"),
            "{normal}"
        );

        let dash = unknown_model_hint("-demo");
        assert!(dash.starts_with(MODEL_UNKNOWN_HINT_PREFIX), "{dash}");
        assert!(!dash.contains("model add -demo"), "{dash}");
        assert!(dash.contains("Choose a new name."), "{dash}");
        assert!(dash.contains("`sandyard model rm -- -demo`"), "{dash}");
        crate::printed::check_dash_commands(&dash, 2);
    }
}
