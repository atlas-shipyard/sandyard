//! Public yard instructions. The guide describes access and never grants it.

use crate::publish::PublishedPort;
use crate::types::{
    AllowedServer, CheckedHandle, DeliveryStatus, KeyBinding, MountAccess, MountPlan, Rules,
    Timestamp, YardLimits,
};
use serde::Serialize;
use std::io;

const BLOCKED: &str = "/run/sandyard/blocked";
const HANDOVER: &str = "Commit finished work on the current branch. Tell the owner which commits to review and what remains uncommitted.";
const DELIVERY: &str = "The owner can send new commits while you work. They arrive at synced_ref, and nothing else in your copy changes. last_sync_status and last_sync_time are about the last delivery. The status reported is only what the yard itself said, and nobody outside has checked it. Look at the ref, then merge or rebase it yourself.";
/// The longest `yard.txt`.
const TEXT_LIMIT: usize = 1024;

fn visible(value: &str) -> bool {
    crate::types::escape_control_chars(value, false) == value
}

#[derive(Serialize)]
pub struct Variable(String);

impl Variable {
    /// The launcher validates variable names, so `None` indicates a fault and the caller must stop the start.
    pub fn from_pair((name, _): &(String, String)) -> Option<Self> {
        (1..=128).contains(&name.len()).then_some(())?;
        name.bytes()
            .enumerate()
            .all(|(i, b)| b.is_ascii_alphabetic() || b == b'_' || (i > 0 && b.is_ascii_digit()))
            .then(|| Self(name.clone()))
    }

    pub fn name(&self) -> &str {
        &self.0
    }
}

#[derive(Serialize, Clone, PartialEq)]
pub struct Route(String);

impl Route {
    /// The launcher validates route names, so `None` indicates a fault and the caller must stop the start.
    pub fn from_binding(binding: &KeyBinding) -> Option<Self> {
        Self::from_name(&binding.name)
    }

    pub(crate) fn from_name(name: &str) -> Option<Self> {
        crate::keys::validate_key_name(name).ok()?;
        Some(Self(name.into()))
    }
}

#[derive(Serialize)]
pub struct ReadOnlyFolder(String);

impl ReadOnlyFolder {
    /// The launcher assigns these places, so `None` indicates a fault and the caller must stop the start.
    pub fn from_place(place: &std::path::Path) -> Option<Self> {
        let path = place.to_str()?;
        let name = path.strip_prefix("/var/ro/")?;
        (!matches!(name, "" | "." | "..")
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b)))
        .then(|| Self(path.into()))
    }
}

/// Tool folders are the one exception to hiding host paths. The agent needs
/// the full path, which must be identical on both sides of a read-only bind.
#[derive(Serialize)]
pub struct ToolFolder(String);

fn valid_tool_path(path: &std::path::Path) -> bool {
    path.is_absolute() && path.file_name().is_some()
}

#[test]
fn tool_paths_must_be_absolute_and_below_root() {
    use std::path::Path;
    assert!(valid_tool_path(Path::new("/opt/tools")));
    assert!(!valid_tool_path(Path::new("tools")));
    assert!(!valid_tool_path(Path::new("/")));
}

impl ToolFolder {
    /// If a mount differs from the plan or its name cannot be shown, `None` rejects the entire list and the caller must stop the start.
    pub fn from_plan(rules: &Rules, plan: &MountPlan) -> Option<Vec<Self>> {
        rules
            .tool_dirs
            .iter()
            .map(|path| {
                let name = path.to_str()?;
                let mounted = plan.mounts().iter().any(|mount| {
                    mount.access == MountAccess::ReadOnly
                        && mount.target == *path
                        && matches!(&mount.source, CheckedHandle::Dir(dir) if dir.path() == path)
                });
                (mounted && valid_tool_path(path) && visible(name)).then(|| Self(name.into()))
            })
            .collect()
    }
}

#[derive(Serialize)]
pub struct SyncedRef(String);

impl SyncedRef {
    /// Git permits invisible characters even in a successful sync, so on `None` publish `null` and never show the raw ref.
    pub fn new(reference: &str) -> Option<Self> {
        let branch = reference.strip_prefix("refs/sandyard/yours/")?;
        (visible(branch)
            && branch
                .split('/')
                .all(|part| !matches!(part, "" | "." | "..")))
        .then(|| Self(reference.into()))
    }
}

/// Project effective state onto public names and yard-visible destinations only.
/// Keep launch plans, environment pairs, mount sources and diagnostics out of this type.
#[derive(Serialize)]
pub struct Inventory {
    pub servers: Vec<AllowedServer>,
    /// Those of `servers` that end with this run. Empty in every run today.
    pub until_stop_servers: Vec<AllowedServer>,
    pub live: bool,
    pub next_start_pending: bool,
    pub routes: Vec<Route>,
    pub variables: Vec<Variable>,
    pub read_only_folders: Vec<ReadOnlyFolder>,
    pub tool_folders: Vec<ToolFolder>,
    pub ports: Vec<PublishedPort>,
    /// Where the last delivery went, whatever its end. `None` also for a name that cannot be shown.
    pub synced_ref: Option<SyncedRef>,
    /// What the yard itself reported. `None` until a delivery to this run has begun.
    pub last_sync_status: Option<DeliveryStatus>,
    pub last_sync_time: Option<Timestamp>,
    pub push: bool,
    pub pull_requests: bool,
    pub model: bool,
    /// Whether this run lets programs inside the yard use socket files of their own.
    pub socket_files: bool,
    /// True when socket files are blocked specifically because of the agent (OMP), rather than the
    /// host system or kernel.
    #[serde(skip)]
    pub sockets_blocked_by_agent: bool,
    pub limits: YardLimits,
    pub disk_reserve_bytes: u64,
}

#[derive(Serialize)]
struct Guide<'a> {
    schema_version: u32,
    generation: u64,
    #[serde(flatten)]
    inventory: &'a Inventory,
    blocked: &'static str,
    handover: &'static str,
    delivery: &'static str,
    restrictions: &'static str,
    workarounds: &'static str,
    pixi: String,
}

pub struct GuideFiles {
    pub text: String,
    pub json: String,
}

impl Inventory {
    fn last_delivery(&self, named: bool) -> String {
        let (Some(status), Some(time)) = (self.last_sync_status, self.last_sync_time) else {
            return String::new();
        };
        if status == DeliveryStatus::Failed {
            return format!(
                "Last delivery of the owner's commits: failed, {}. It changed nothing in your copy. The owner can send again.\n",
                time.to_rfc3339(),
            );
        }
        let place = match &self.synced_ref {
            Some(SyncedRef(name)) if named => name,
            Some(_) => "the synced_ref of yard.json",
            None => "a ref below refs/sandyard/yours/ whose name cannot be shown",
        };
        if status == DeliveryStatus::Unknown {
            return format!(
                "Last delivery of the owner's commits: unknown, {}, to {place}. It is not \
                 known whether it arrived: the ref can hold the new commits or older ones, or be \
                 missing. If it is there, look at it, then merge or rebase it yourself.\n",
                time.to_rfc3339(),
            );
        }
        let status = match status {
            DeliveryStatus::Failed => "failed",
            DeliveryStatus::Unknown => "unknown",
            DeliveryStatus::Reported => "reported",
        };
        format!(
            "Last delivery of the owner's commits: {status}, {}, to {place}. Only the yard says so, nobody outside has checked it. If the ref is there, look at it, then merge or rebase it yourself.\n",
            time.to_rfc3339(),
        )
    }

    fn until_stop(&self, named: bool) -> String {
        let count = self.until_stop_servers.len();
        let header = match count {
            0 => return String::new(),
            1 => "1 server closes when this run stops.\n".to_owned(),
            _ => format!("{count} servers close when this run stops.\n"),
        };
        if !named {
            return format!("{header}See until_stop_servers in yard.json.\n");
        }
        let list: Vec<_> = self
            .until_stop_servers
            .iter()
            .map(ToString::to_string)
            .collect();
        format!("{header}Closes at stop: {}.\n", list.join(", "))
    }

    /// Render both complete files before publishing either one.
    pub fn render(&self, generation: u64) -> io::Result<GuideFiles> {
        if self
            .servers
            .iter()
            .chain(&self.until_stop_servers)
            .any(|server| !visible(&server.host))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid server name",
            ));
        }
        let restrictions = if self.socket_files {
            "No root access, Docker or writable Git hooks. Socket files work in yards here for \
             programs inside this yard, while sockets made outside the yard stay blocked. An \
             existing .sandyard.toml is read-only. Ask the owner to change it outside the yard."
        } else if self.sockets_blocked_by_agent {
            "No root access, Docker, named Unix sockets (blocked for OMP on every system) or \
             writable Git hooks. An existing .sandyard.toml is read-only. Ask the owner to change \
             it outside the yard."
        } else {
            "No root access, Docker, named Unix sockets or writable Git hooks. An existing \
             .sandyard.toml is read-only. Ask the owner to change it outside the yard."
        };
        let workarounds = if self.socket_files {
            "Gradle does not work in a yard. Stop trying and tell the owner. Socket files work \
             in yards here, so tools that use their own local Unix sockets work without socket \
             workarounds."
        } else if self.sockets_blocked_by_agent {
            concat!(
                "Gradle does not work in a yard. Stop trying and tell the owner. ",
                "They are blocked here because this yard runs OMP, which keeps the strict socket \
                 filter on every system. ",
                "Use single-process or non-daemon mode where available. ",
                "The tsx 4.23.16 command failed in yards. node --import tsx FILE.ts worked for a \
                 single file across Node 18.19.1, 22.22.1, 22.23.5, 24.24.0 and 26.15.1, and for \
                 multiple files with tsconfig.json paths on Node 24.24.0 (Ubuntu 24.04). ",
                "Compiling a single file with tsc 7.1.2 or esbuild 0.28.2 worked in yards; \
                 multiple files and tsconfig.json with tsc or esbuild were tried only outside a \
                 yard. ",
                "Node 22.23.5, 24.24.0 and 26.15.1 ran a single file with erasable types \
                 directly, but plain Node failed on enum. ",
                "On Python 3.14.4, 3.14.10 and 3.14.11, multiprocessing.Pool and \
                 ProcessPoolExecutor failed by default. Calling \
                 multiprocessing.set_start_method(\"spawn\") once under the main guard before \
                 either pool worked, and threads worked; do not commit a yard-only start-method \
                 change without telling the owner. We did not try get_context(\"spawn\") in a \
                 yard. ",
                "Tried on Ubuntu 24.04 with Python 3.14.11 and Node 24.24.0 (other systems not \
                 tried for these tools): ",
                "PostgreSQL over Unix sockets does not work (19.0 fails with could not create any \
                 Unix-domain sockets); for loopback TCP, run postgres -D FOLDER -k '' -h \
                 127.0.0.1 and psql -h 127.0.0.1 -d postgres in the same yard, or set \
                 PGHOST=127.0.0.1 (client host only). ",
                "MariaDB 10.11.14 with --no-defaults aborts when creating a Unix socket and \
                 answers over TCP with --socket= (connect with mariadb --no-defaults \
                 --protocol=tcp -h 127.0.0.1 -P PORT); MariaDB with a project config file and \
                 MySQL were not tried. ",
                "Black 26.12.0 works on multiple files with --workers 1 --check (or --workers 1 \
                 to format) or BLACK_NUM_WORKERS=1, but --diff on multiple files still fails \
                 (single-file --diff works). ",
                "autoflake 2.4.0 defaults to --jobs 0 and fails on recursive or multi-file runs; \
                 use --jobs 1. ",
                "isort 9.0.2 works without --jobs or with --jobs 0, while --jobs 1, --jobs 2 and \
                 bare --jobs failed. ",
                "Django 6.1.4 tests work without --parallel, with --parallel=1, or with \
                 DJANGO_TEST_PROCESSES=1 only with --parallel without a number (--parallel=2 \
                 still fails). ",
                "Use plain mypy 2.5.0 instead of dmypy. No known workaround for tmux 3.4. ",
                "Nx 24.2.1 in a minimal workspace: without agent variables, nx run and \
                 NX_DAEMON=false alone failed on plugin worker sockets, while NX_DAEMON=false \
                 NX_ISOLATE_PLUGINS=false worked together. With only CLAUDECODE=1 or \
                 CODEX_THREAD_ID=t1 set by hand, Nx caught the refused plugin socket, warned \
                 \"Running plugins in the main process instead\", and ran without extra settings \
                 (also with NX_DAEMON=false). Running plugins in the main Nx process shares \
                 plugin state, memory and errors with Nx; leave that choice to the project. Real \
                 Claude Code or Codex sessions, other agents' variables, third-party Nx plugins \
                 and other commands were not tried and can still need sockets. ",
                "Opt-in variables (set on your own command, or ask the owner to pass individually \
                 with -e): -e BLACK_NUM_WORKERS=1, -e DJANGO_TEST_PROCESSES=1, -e \
                 NX_DAEMON=false, -e NX_ISOLATE_PLUGINS=false, -e PGHOST=127.0.0.1.",
            )
        } else {
            concat!(
                "Gradle does not work in a yard. Stop trying and tell the owner. ",
                "They are blocked here: named Unix sockets are refused. ",
                "Use single-process or non-daemon mode where available. ",
                "The tsx 4.23.16 command failed in yards. node --import tsx FILE.ts worked for a \
                 single file across Node 18.19.1, 22.22.1, 22.23.5, 24.24.0 and 26.15.1, and for \
                 multiple files with tsconfig.json paths on Node 24.24.0 (Ubuntu 24.04). ",
                "Compiling a single file with tsc 7.1.2 or esbuild 0.28.2 worked in yards; \
                 multiple files and tsconfig.json with tsc or esbuild were tried only outside a \
                 yard. ",
                "Node 22.23.5, 24.24.0 and 26.15.1 ran a single file with erasable types \
                 directly, but plain Node failed on enum. ",
                "On Python 3.14.4, 3.14.10 and 3.14.11, multiprocessing.Pool and \
                 ProcessPoolExecutor failed by default. Calling \
                 multiprocessing.set_start_method(\"spawn\") once under the main guard before \
                 either pool worked, and threads worked; do not commit a yard-only start-method \
                 change without telling the owner. We did not try get_context(\"spawn\") in a \
                 yard. ",
                "Tried on Ubuntu 24.04 with Python 3.14.11 and Node 24.24.0 (other systems not \
                 tried for these tools): ",
                "PostgreSQL over Unix sockets does not work (19.0 fails with could not create any \
                 Unix-domain sockets); for loopback TCP, run postgres -D FOLDER -k '' -h \
                 127.0.0.1 and psql -h 127.0.0.1 -d postgres in the same yard, or set \
                 PGHOST=127.0.0.1 (client host only). ",
                "MariaDB 10.11.14 with --no-defaults aborts when creating a Unix socket and \
                 answers over TCP with --socket= (connect with mariadb --no-defaults \
                 --protocol=tcp -h 127.0.0.1 -P PORT); MariaDB with a project config file and \
                 MySQL were not tried. ",
                "Black 26.12.0 works on multiple files with --workers 1 --check (or --workers 1 \
                 to format) or BLACK_NUM_WORKERS=1, but --diff on multiple files still fails \
                 (single-file --diff works). ",
                "autoflake 2.4.0 defaults to --jobs 0 and fails on recursive or multi-file runs; \
                 use --jobs 1. ",
                "isort 9.0.2 works without --jobs or with --jobs 0, while --jobs 1, --jobs 2 and \
                 bare --jobs failed. ",
                "Django 6.1.4 tests work without --parallel, with --parallel=1, or with \
                 DJANGO_TEST_PROCESSES=1 only with --parallel without a number (--parallel=2 \
                 still fails). ",
                "Use plain mypy 2.5.0 instead of dmypy. No known workaround for tmux 3.4. ",
                "Nx 24.2.1 in a minimal workspace: without agent variables, nx run and \
                 NX_DAEMON=false alone failed on plugin worker sockets, while NX_DAEMON=false \
                 NX_ISOLATE_PLUGINS=false worked together. With only CLAUDECODE=1 or \
                 CODEX_THREAD_ID=t1 set by hand, Nx caught the refused plugin socket, warned \
                 \"Running plugins in the main process instead\", and ran without extra settings \
                 (also with NX_DAEMON=false). Running plugins in the main Nx process shares \
                 plugin state, memory and errors with Nx; leave that choice to the project. Real \
                 Claude Code or Codex sessions, other agents' variables, third-party Nx plugins \
                 and other commands were not tried and can still need sockets. ",
                "Opt-in variables (set on your own command, or ask the owner to pass individually \
                 with -e): -e BLACK_NUM_WORKERS=1, -e DJANGO_TEST_PROCESSES=1, -e \
                 NX_DAEMON=false, -e NX_ISOLATE_PLUGINS=false, -e PGHOST=127.0.0.1.",
            )
        };
        // Name the yard as in the owner's messages, without the host project path.
        let allow = crate::printed::in_that_folder("sandyard allow conda.anaconda.org");
        let guide = Guide {
            schema_version: 1,
            generation,
            inventory: self,
            blocked: BLOCKED,
            handover: HANDOVER,
            delivery: DELIVERY,
            restrictions,
            workarounds,
            pixi: format!(
                "If conda.anaconda.org is blocked, ask the owner to run `{allow}` in the project \
                 folder. This takes effect at the next start or within two seconds in a --live yard. \
                 With access, run pixi global install jq for a tool from conda-forge."
            ),
        };
        let render_text = |named_until_stop: bool, named_delivery: bool, full_workarounds: bool| {
            let until_stop = self.until_stop(named_until_stop);
            let delivery = self.last_delivery(named_delivery);
            let workarounds = if self.socket_files {
                "Socket files work in yards here (only sockets made inside this yard)."
            } else if self.sockets_blocked_by_agent {
                if full_workarounds {
                    "Socket files: They are blocked here because this yard runs OMP. Use node --import tsx FILE.ts. Python 3.14 pools: set_start_method(\"spawn\") (tell owner). See yard.json for PostgreSQL, Black, Django, Nx and other tools."
                } else {
                    "Socket files: They are blocked here (OMP). See yard.json for workarounds."
                }
            } else if full_workarounds {
                "Socket files: They are blocked here. Use node --import tsx FILE.ts. Python 3.14 pools: set_start_method(\"spawn\") (tell owner). See yard.json for PostgreSQL, Black, Django, Nx and other tools."
            } else {
                "Socket files: They are blocked here. See yard.json for workarounds."
            };
            format!(
                "Generation {generation}\nLive mode: {}. Servers: {}. Published ports: {}. Key routes: {}. Push: {}. Pull requests: {}. Model: {}. Changes pending for next start: {}.\n\
             {until_stop}Read {BLOCKED} for blocked servers. Read /run/sandyard/yard.json for the full inventory.\n\
             {workarounds}\n\
             Reopen yard.txt and yard.json on each use. Retry if generations differ. Trust yard.json for that generation.\n\
             {HANDOVER}\n{delivery}",
                self.live,
                self.servers.len(),
                self.ports.len(),
                self.routes.len(),
                self.push,
                self.pull_requests,
                self.model,
                self.next_start_pending,
            )
        };
        // Long lists of temporary servers or long branch names have their place in yard.json.
        let text = [
            (true, true, true),
            (true, false, true),
            (false, true, true),
            (false, false, true),
            (true, false, false),
            (false, false, false),
        ]
        .into_iter()
        .map(|(until_stop, delivery, workarounds)| render_text(until_stop, delivery, workarounds))
        .find(|text| text.len() <= TEXT_LIMIT)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "yard.txt exceeds 1024 bytes"))?;
        let json = serde_json::to_string(&guide)?;
        Ok(GuideFiles { text, json })
    }
}
