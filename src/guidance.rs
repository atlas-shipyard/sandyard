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
    pixi: &'static str,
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
        let guide = Guide {
            schema_version: 1,
            generation,
            inventory: self,
            blocked: BLOCKED,
            handover: HANDOVER,
            delivery: DELIVERY,
            restrictions: "No root access, Docker, named Unix sockets or writable Git hooks. An existing .sandyard.toml is read-only. Ask the owner to change it outside the yard.",
            workarounds: "Gradle does not work in a yard. Stop trying and tell the owner. Named Unix sockets are blocked, so the tsx command fails: run node --import tsx FILE.ts, or compile with tsc and run the output with node. On Python 3.14, multiprocessing.Pool and ProcessPoolExecutor fail: first call multiprocessing.set_start_method(\"spawn\") under the main guard, or use threads. Use single-process mode where available. tmux and PostgreSQL over Unix sockets do not work.",
            pixi: "If conda.anaconda.org is blocked, ask the owner to run sandyard allow conda.anaconda.org. This takes effect at the next start or within two seconds in a --live yard. With access, run pixi global install jq for a tool from conda-forge.",
        };
        let until_stop = match self.until_stop_servers.len() {
            0 => String::new(),
            1 => "1 server closes when this run stops.\n".to_owned(),
            count => format!("{count} servers close when this run stops.\n"),
        };
        let text = |delivery: &str| {
            format!(
                "Generation {generation}\nLive mode: {}. Servers: {}. Published ports: {}. Key routes: {}. Push: {}. Pull requests: {}. Changes pending for next start: {}.\n\
             {until_stop}Read {BLOCKED} for blocked servers. Read /run/sandyard/yard.json for the full inventory.\n\
             Named Unix sockets are blocked. Run TypeScript with node --import tsx, not tsx. Python 3.14 pools need set_start_method(\"spawn\").\n\
             Reopen yard.txt and yard.json on each use. Retry if generations differ. Trust yard.json for that generation.\n\
             {HANDOVER}\n{delivery}",
                self.live,
                self.servers.len(),
                self.ports.len(),
                self.routes.len(),
                self.push,
                self.pull_requests,
                self.next_start_pending,
            )
        };
        // A long name of a branch has its place in yard.json.
        let text = Some(text(&self.last_delivery(true)))
            .filter(|text| text.len() <= TEXT_LIMIT)
            .unwrap_or_else(|| text(&self.last_delivery(false)));
        if text.len() > TEXT_LIMIT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "yard.txt exceeds 1024 bytes",
            ));
        }
        let json = serde_json::to_string(&guide)?;
        Ok(GuideFiles { text, json })
    }
}
