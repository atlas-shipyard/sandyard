//! What the owner and the agent are told about a blocked connection.
//!
//! Both get the same text: the name, the port, the reason, and the one command that allows it.
//! Nothing here asks a question.

use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use crate::escape::escape_untrusted;
use crate::printed::here;
use crate::rules::{is_listed, validate_server_target};
use crate::types::{
    AllowedServer, BlockedHint, ConnectionDecision, DEFAULT_LOG_NAME_MAX_CHARS, LogEvent, Refusal,
    RefusalKind, SandyardResult,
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
            decision: ConnectionDecision::Blocked,
            ..
        } if !host.is_empty() => {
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
        _ if port == 80 => "Port 80 is not encrypted and is never allowed.",
        ("nono" | "not-on-list", None) if is_localhost => "This name is never allowed.",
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

/// The lines for the owner. The agent reads the same ones, without the place of the project.
pub fn format_owner_hint(hint: &BlockedHint) -> String {
    hint_for_owner(hint, "")
}

/// `by` says who has refused, for the log, which has the decisions of both.
pub(crate) fn hint_for_owner(hint: &BlockedHint, by: &str) -> String {
    let mut hint = hint.clone();
    if !hint.allow_command.is_empty() {
        hint.allow_command = here(&hint.allow_command);
    }
    hint_lines(&hint, by)
}

fn hint_lines(hint: &BlockedHint, by: &str) -> String {
    let BlockedHint {
        host,
        port,
        reason,
        allow_command,
    } = hint;
    let mut text = format!("  blocked  {host}, port {port}{by}. {reason}\n");
    if !allow_command.is_empty() {
        text += &format!("           To allow it from the next start: {allow_command}\n");
    }
    text
}

/// Writes the list for the agent, which the yard shows as `/run/sandyard/blocked`.
///
/// The file is replaced as a whole, so nobody ever reads half of it. The yard must therefore
/// show the folder of `path`: a mount of the file alone would go on showing the old one.
pub fn write_agent_blocked_file(path: &Path, hints: &[BlockedHint]) -> SandyardResult<()> {
    let mut text = if hints.is_empty() { NOTHING } else { ABOVE }.to_owned();
    let mut more = hints.len() >= MAX_HINTS;
    for hint in hints {
        let lines = hint_lines(hint, "");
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
