//! What the owner and the agent are told about a blocked connection.
//!
//! Both get the same text: the name, the port, the reason, and the one command that allows it.
//! Nothing here asks a question.

use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use crate::escape::escape_untrusted;
use crate::filter::UNCLEAR_REQUEST;
use crate::nono::NO_SIGN_IN_RULE;
use crate::printed::here;
use crate::routes::{PUSHING_CLOSED, is_route_name};
use crate::rules::{is_listed, validate_server_target};
use crate::types::{
    AllowedServer, BlockedHint, ConnectionDecision, DEFAULT_LOG_NAME_MAX_CHARS, EventSource,
    LogEvent, Refusal, RefusalKind, SandyardResult,
};

/// Different blocked names that the owner and the agent are told about. The log has all of them.
pub const MAX_HINTS: usize = 100;
/// An agent reads the whole file.
pub const MAX_BLOCKED_FILE_BYTES: usize = 16 * 1024;

const NOTHING: &str = "Nothing has been blocked in this run so far.\n";
const ABOVE: &str = "\
These connections were blocked. Only the owner of this computer can allow one, outside of this \
yard.\n\n";
const MORE: &str = "There may be more. The owner sees all of them with: sandyard log\n";
/// The agent of a `--live` yard reads this first, also before anything was blocked.
const LIVE: &str = "\
This yard runs with --live: only Sandyard's filter checks the names of servers here, and a name \
that the owner allows opens at once, while the yard runs.\n";

/// When `sandyard allow` lets a name through in the yard that a hint is about.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Moment {
    /// Every yard but a running `--live` one: nono reads its list once, at the start.
    #[default]
    NextStart,
    /// A running `--live` yard, where the filter alone decides and takes the change at once.
    AtOnce,
}

impl Moment {
    pub fn of_run(live: bool) -> Self {
        if live { Self::AtOnce } else { Self::NextStart }
    }
}

/// nono refuses the first two whatever the list says. The others mean this computer, and the
/// filter never connects to it.
const NEVER: [&str; 3] = [
    "metadata.google.internal",
    "metadata.azure.internal",
    "localhost",
];

/// The hint for a blocked connection that names a server, straight from the filter or nono.
/// `servers` is the list of this run.
pub fn blocked_hint(event: &LogEvent, servers: &[AllowedServer]) -> Option<BlockedHint> {
    match event {
        LogEvent::Connection {
            host,
            port,
            rule,
            source,
            decision: ConnectionDecision::Blocked,
            ..
        } if !host.is_empty() && !(*rule == NO_SIGN_IN_RULE && *source == EventSource::Nono) => {
            let host = escape_untrusted(host.as_bytes(), DEFAULT_LOG_NAME_MAX_CHARS);
            Some(hint_for_shown(&host, *port, rule, Some(servers)))
        }
        _ => None,
    }
}

/// The same for a name that is escaped and cut already, as it stands in a log. A damaged log may
/// not say what the list was.
pub(crate) fn hint_for_shown(
    host: &str,
    port: u16,
    rule: &str,
    servers: Option<&[AllowedServer]>,
) -> BlockedHint {
    // The owner may copy the command into a shell. So it is built only from what the check
    // returns: letters, digits, dots and hyphens. An escaped or a cut name never passes it.
    let server = validate_server_target(&format!("{host}:{port}")).ok();
    let never = |name: &str| NEVER.contains(&name) || name.ends_with(".localhost");
    let is_localhost =
        host.eq_ignore_ascii_case("localhost") || host.eq_ignore_ascii_case("localhost.");
    let mut allow_command = String::new();
    let reason = match (rule, server) {
        (NO_SIGN_IN_RULE, _) => {
            "The request came without a valid sign-in for the yard's proxy. Most programs ask again \
             with it."
        }
        // A route is never allowed: a run has the routes of its plan, and no others. nono writes
        // down its own refusal of such a name in a yard without `--live`.
        ("route-unavailable", _) => "This route of the run does not answer now.",
        ("route-busy", _) => {
            "This route of the run serves as many connections as it can, so one more was closed \
             without an answer."
        }
        _ if is_route_name(host) => {
            "No route of this run has this name and port. Routes are not allowed with \
             `sandyard allow`."
        }
        ("route-unknown", _) => "No route of this run has this name and port.",
        // With pushing on, Git over SSH to GitHub is closed for the whole run (F78).
        ("key-route-only", Some(server))
            if PUSHING_CLOSED.contains(&(server.host.as_str(), server.port)) =>
        {
            "Git over SSH to GitHub is closed while pushing is on, also when the rules list it. \
             Git reaches GitHub only over the run's Git route, which `.gitconfig` in the yard \
             already uses."
        }
        ("key-route-only", _) => {
            "This server is reached only through its key route, never directly."
        }
        _ if port == 80 => "Port 80 is not encrypted and is never allowed.",
        ("nono" | "not-on-list", None) if is_localhost => "This name is never allowed.",
        (UNCLEAR_REQUEST, None) if !host.is_empty() => {
            "This is no name of a server that can be allowed."
        }
        ("nono" | "not-on-list", None) => "This is no name of a server that can be allowed.",
        ("nono" | "not-on-list", Some(server)) if never(&server.host) => {
            "This name is never allowed."
        }
        // nono writes down a refusal also when the filter behind it has refused.
        ("nono", Some(_)) if servers.is_none() => "Refused by nono.",
        ("nono", Some(server))
            if servers.is_some_and(|list| is_listed(list, &server.host, server.port)) =>
        {
            "On the list, but refused."
        }
        ("nono" | "not-on-list", Some(server)) => {
            allow_command = match server.port {
                443 => format!("sandyard allow {}", server.host),
                _ => format!("sandyard allow {server}"),
            };
            "Not on the list."
        }
        (rule, _) => &format!(
            "Refused by the filter: {}.",
            escape_untrusted(rule.as_bytes(), 100)
        ),
    };
    BlockedHint {
        host: host.to_owned(),
        port,
        reason: reason.to_owned(),
        allow_command,
    }
}

/// Whether both are about the same server, also when the yard has spelled its name differently.
pub(crate) fn same_server(a: &BlockedHint, b: &BlockedHint) -> bool {
    let name = |hint: &BlockedHint| {
        let server = validate_server_target(&format!("{}:443", hint.host));
        server.map_or_else(|_| hint.host.clone(), |server| server.host)
    };
    a.port == b.port && name(a) == name(b)
}

/// Whether a hint is about `server`, also when the yard has spelled its name differently.
pub(crate) fn is_about(hint: &BlockedHint, server: &AllowedServer) -> bool {
    let named = validate_server_target(&format!("{}:{}", hint.host, hint.port));
    named.is_ok_and(|named| &named == server)
}

/// The lines for the owner. The agent reads the same ones, without the place of the project.
/// `allow` works from the next start, as in every yard that does not run with `--live`.
pub fn format_owner_hint(hint: &BlockedHint) -> String {
    format_owner_hint_at(hint, Moment::NextStart)
}

/// The same for a yard where `allow` works at `moment`.
pub fn format_owner_hint_at(hint: &BlockedHint, moment: Moment) -> String {
    hint_for_owner_at(hint, "", moment)
}

/// `by` says who has refused, for the log, which has the decisions of both.
pub(crate) fn hint_for_owner(hint: &BlockedHint, by: &str, moment: Moment) -> String {
    hint_for_owner_at(hint, by, moment)
}

fn hint_for_owner_at(hint: &BlockedHint, by: &str, moment: Moment) -> String {
    let mut hint = hint.clone();
    if !hint.allow_command.is_empty() {
        hint.allow_command = here(&hint.allow_command);
    }
    hint_lines(&hint, by, moment)
}

fn hint_lines(hint: &BlockedHint, by: &str, moment: Moment) -> String {
    let BlockedHint {
        host,
        port,
        reason,
        allow_command,
    } = hint;
    let mut text = format!("  blocked  {host}, port {port}{by}. {reason}\n");
    if !allow_command.is_empty() {
        let when = match moment {
            Moment::NextStart => "from the next start",
            Moment::AtOnce => "at once, while this --live yard runs",
        };
        text += &format!("           To allow it {when}: {allow_command}\n");
    }
    text
}

/// Writes the list for the agent, which the yard shows as `/run/sandyard/blocked`.
///
/// The file is replaced as a whole, so nobody ever reads half of it. The yard must therefore
/// show the folder of `path`: a mount of the file alone would go on showing the old one.
pub fn write_agent_blocked_file(path: &Path, hints: &[BlockedHint]) -> SandyardResult<()> {
    write_agent_blocked_file_at(path, hints, Moment::NextStart)
}

/// The same for a yard where `allow` works at `moment`.
pub fn write_agent_blocked_file_at(
    path: &Path,
    hints: &[BlockedHint],
    moment: Moment,
) -> SandyardResult<()> {
    let mut text = match moment {
        Moment::AtOnce => LIVE.to_owned(),
        Moment::NextStart => String::new(),
    };
    text += if hints.is_empty() { NOTHING } else { ABOVE };
    let mut more = hints.len() >= MAX_HINTS;
    for hint in hints {
        let lines = hint_lines(hint, "", moment);
        if text.len() + lines.len() + MORE.len() > MAX_BLOCKED_FILE_BYTES {
            more = true;
            break;
        }
        text += &lines;
    }
    if more {
        text += MORE;
    }
    let new = path.with_extension("new");
    let mut file = File::options();
    file.write(true).create(true).truncate(true).mode(0o600);
    file.open(&new)
        .and_then(|mut file| file.write_all(text.as_bytes()))
        .and_then(|()| fs::rename(&new, path))
        .map_err(|e| {
            let reason = format!("Could not write the list of blocked names: {e}.");
            Refusal::new(RefusalKind::InternalError, reason)
        })
}
