//! Complete command-line interface for Sandyard and its internal roles.

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use clap::error::ErrorKind;
use clap::{Args, Parser, Subcommand};

use crate::escape::shell_word;
use crate::types::{
    FilterRoleArgs, KeyBinding, NOT_BUILT_EXIT_CODE, PresetKind, PublishSpec, REFUSAL_EXIT_CODE,
    Refusal, RefusalKind, RouteRoleArgs, RunId, RunOutcome, RunOverrides, RunRequest,
    SandyardPaths, SandyardResult, StarterRoleArgs, SupervisorRoleArgs, YardId,
    escape_control_chars,
};
use crate::{
    admit, attach, check, checkpoint, control, delete, filter, follow, keys, land, log, ls, model,
    printed, prove, publish, push, report, routes, run, service, session, setup, starter,
    supervisor,
};

/// Runs a coding agent in a yard: a closed place with its own copy of your project.
#[derive(Debug, Parser)]
#[command(name = "sandyard", version = version())]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// Only archive.sh looks at the files that a build is made from, and supplies the first digits of their
/// checksum. Up to 0.6.0 the version line had the number of the commit here, without the word `source`.
fn version() -> &'static str {
    static VERSION: LazyLock<String> = LazyLock::new(|| version_of(option_env!("SANDYARD_SOURCE")));
    &VERSION
}

fn version_of(source: Option<&str>) -> String {
    let number = env!("CARGO_PKG_VERSION");
    let suffix = if cfg!(feature = "model-trial") {
        ", trial build"
    } else {
        ""
    };
    match source {
        Some(source) if !source.is_empty() => format!("{number} (source {source}{suffix})"),
        _ => format!("{number} (source unknown{suffix})"),
    }
}

/// Which yard a command is about. The same two options everywhere.
#[derive(Debug, Args)]
pub struct Place {
    /// The folder of your project. Without it, the current folder.
    #[arg(long, value_name = "FOLDER")]
    pub(crate) project: Option<PathBuf>,

    /// The name of the yard. Needed when the project has several.
    #[arg(long, value_name = "NAME", value_parser = yard_name)]
    pub(crate) yard: Option<YardId>,
}

pub(crate) fn yard_name(name: &str) -> Result<YardId, String> {
    YardId::new(name).map_err(|e| e.message)
}

fn run_name(name: &str) -> Result<RunId, String> {
    RunId::new(name).map_err(|e| e.message)
}

/// Where the commands that are about a yard find the folder and the name of it.
impl Place {
    fn project(&self) -> Option<&std::path::Path> {
        self.project.as_deref()
    }

    fn yard(&self) -> Option<&YardId> {
        self.yard.as_ref()
    }
}

/// Top-level user-facing commands and hidden internal roles.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run an agent, or any command, in a yard.
    Run {
        /// Show what this run would allow, without starting it or reserving anything.
        #[arg(long)]
        dry_run: bool,

        /// Let the run go on when the terminal or the connection closes. By default your last
        /// logout still stops it, unless linger is on.
        #[arg(long)]
        unattended: bool,

        /// The most memory for this run, at least 256MiB, for example 6G or 512MiB.
        #[arg(long)]
        memory: Option<String>,

        /// The most processes and threads for this run, at least 64.
        #[arg(long)]
        max_processes: Option<u32>,

        /// The most processors for this run, from 0.1 to 1024, for example 1.5.
        #[arg(long, allow_negative_numbers = true)]
        cpus: Option<f64>,

        /// The run ends after this time, for example 12h, 30m or 45s. The start of the yard counts too.
        #[arg(long)]
        time_limit: Option<String>,

        /// The folder of your project. Without it, the current folder.
        #[arg(long, value_name = "FOLDER")]
        project: Option<PathBuf>,

        /// The name of the yard. Selects that yard, or makes it if it is missing, also when the project has none or one. Not with `--rm`.
        #[arg(long, value_name = "NAME", value_parser = yard_name)]
        yard: Option<YardId>,

        /// Start the agent also when your new commits do not fit its work. It gets them as a
        /// branch `yours/BRANCH`, so that you can ask it to merge them.
        #[arg(long)]
        resolve: bool,

        /// Let `sandyard allow` open a server while this yard runs. Only Sandyard's filter then
        /// decides about names.
        #[arg(long)]
        live: bool,

        #[command(flatten)]
        options: Box<crate::types::RunOptions>,

        /// Show this folder in the yard, and let nothing in it change. Can be given again.
        #[arg(long, value_name = "FOLDER")]
        read_only: Vec<PathBuf>,

        /// Give the agent one more variable, with its value written out. Can be given again.
        #[arg(short = 'e', value_name = "NAME=VALUE")]
        env: Vec<String>,

        /// The keys that leave the terminal of this run and let it go on, instead of Ctrl-\ d.
        #[arg(long, value_name = "KEYS")]
        detach_keys: Option<String>,

        /// The agent. Without it, give a command after `--`.
        #[arg(value_name = "AGENT")]
        preset: Option<PresetKind>,

        /// The command to run in the yard, or more words for the agent.
        #[arg(last = true)]
        command: Vec<String>,
    },

    /// Give a yard one task, wait for its end, and say in short how it ended. For programs.
    Task(Box<crate::task::TaskArgs>),

    /// Run one command on the agent's last commit in a closed duplicate of a stopped yard.
    Test(Box<crate::test::TestArgs>),

    /// Check every protection that a yard needs on this computer.
    Check {
        /// Give one report with every check and its advice.
        #[arg(long)]
        json: bool,

        /// Say too whether a new yard can start this agent, and from where. The agent is not started, and its sign-in is not looked at.
        #[arg(long, value_name = "NAME")]
        agent: Option<PresetKind>,
    },

    /// Try which promises of Sandyard hold on this computer today.
    Prove {
        /// Request a JSON report.
        #[arg(long)]
        json: bool,

        /// Connect to this one server too, and try the promises that need one. Without it, no
        /// connection leaves this computer.
        #[arg(long, value_name = "NAME")]
        server: Option<String>,

        /// Then try ten yards at once too, with pretend agents that hold real memory. It first says
        /// how much it takes and how long, and asks. With --json, give --yes. There is no question then.
        #[arg(long)]
        ten: bool,

        /// With --ten, start without the question.
        #[arg(long, requires = "ten")]
        yes: bool,
    },

    /// Review and approve the project settings file (`.sandyard.toml`).
    Approve {
        /// Select the project folder. Defaults to the current folder.
        #[arg(long, value_name = "FOLDER")]
        project: Option<PathBuf>,
        #[command(flatten)]
        action: ApprovalOptions,
    },

    /// Send committed branch history to a running yard.
    Sync {
        #[command(flatten)]
        place: Place,
    },

    /// Let a yard reach one more server, from its next start, or at once in a running live yard. Clears a deny of the same scope. `--until-stop` saves nothing.
    Allow {
        /// The server as NAME or NAME:PORT. Without a port it is 443, and 80 is always refused.
        #[arg(value_name = "SERVER")]
        target: String,

        /// For all yards that have no list of their own. A yard gets one with its first
        /// `sandyard allow NAME`, and with a `sandyard deny NAME` of its project or of it while
        /// NAME is on the global list. Not with `--project` or `--yard`.
        #[arg(long, conflicts_with_all = ["project", "yard"])]
        global: bool,

        #[command(flatten)]
        place: Place,

        /// Open the server, with its port written out, only until the run named by `--run` stops. Asks you first.
        #[arg(long, requires = "run", conflicts_with_all = ["global", "project", "yard"])]
        until_stop: bool,

        /// The whole name of the run that `--until-stop` opens the server for.
        #[arg(long, value_name = "NAME", value_parser = run_name, requires = "until_stop", conflicts_with_all = ["global", "project", "yard"])]
        run: Option<RunId>,
    },

    /// Take a server away: from one yard with `--yard`, from the project without it, or from every project with `--global`. The exclusion stays.
    Deny {
        /// The server as NAME or NAME:PORT. Without a port it is 443, and 80 is always refused.
        #[arg(value_name = "SERVER")]
        target: String,

        /// For all yards, and not only for this project. Not with `--yard` or `--project`.
        #[arg(long, conflicts_with_all = ["project", "yard"])]
        global: bool,

        /// The folder of your project. Without it, the current folder.
        #[arg(long, value_name = "FOLDER")]
        project: Option<PathBuf>,

        /// The name of the yard. Without it, the denial is for the whole project, also when the project has several yards.
        #[arg(long, value_name = "NAME", value_parser = yard_name)]
        yard: Option<YardId>,
    },

    /// Let the agent have one file that is not committed.
    Admit {
        /// The file in your project.
        file: PathBuf,

        #[command(flatten)]
        place: Place,
    },

    /// Show what the agent has committed, with the risks first.
    Diff {
        /// Give one JSON object with shortened lists and without the patch. This counts as the review even for commits left out of the list.
        #[arg(long)]
        json: bool,

        #[command(flatten)]
        place: Place,
    },

    /// Say in numbers what is in a stopped yard's copy now and how its last run ended. This is no review.
    Result {
        /// Give the result as data, one JSON object, with the same content.
        #[arg(long)]
        json: bool,

        #[command(flatten)]
        place: Place,
    },

    /// Show what two stopped yards of this project have done, side by side. It records no review and lands nothing.
    Compare {
        /// The name of the first yard.
        #[arg(value_name = "YARD", value_parser = yard_name)]
        first: YardId,

        /// The name of the second yard.
        #[arg(value_name = "OTHER_YARD", value_parser = yard_name)]
        second: YardId,

        /// The folder of your project. Without it, the current folder.
        #[arg(long, value_name = "FOLDER")]
        project: Option<PathBuf>,
    },

    /// Add all commits up to the one reviewed with `sandyard diff` to your branch.
    Land {
        #[command(flatten)]
        place: Place,
    },

    /// End a run, with everything that it has started.
    Stop {
        #[command(flatten)]
        place: Place,

        /// The name of the run, as its first message says it.
        #[arg(long, value_name = "NAME", value_parser = run_name)]
        run: Option<RunId>,
    },

    /// Show what a run was allowed to do, and what was blocked.
    Log {
        #[command(flatten)]
        place: Place,

        /// The name of the run. Without it, the last run of the yard.
        #[arg(long, value_name = "NAME", value_parser = run_name)]
        run: Option<RunId>,

        /// Go on showing each event as it happens, until the run ends. A repeat within a minute is
        /// shown once.
        #[arg(long)]
        follow: bool,

        /// Give one summary, or one object per event with `--follow`.
        #[arg(long)]
        json: bool,
    },

    /// List every yard on this computer, with what it does and what it holds.
    Ls {
        /// Show stopped work awaiting review or a commit, and what could not be checked.
        #[arg(long)]
        waiting: bool,

        /// Give the list as data, one JSON object.
        #[arg(long)]
        json: bool,
    },

    /// List the yards that could go, and remove only the ones you choose.
    Prune {
        /// Only list the yards, as without it. Cannot be combined with --yes.
        #[arg(long, conflicts_with = "yes")]
        dry_run: bool,

        /// Give the list, or what was removed, as one JSON object.
        #[arg(long)]
        json: bool,

        /// Remove the yards of these review tokens from the list, each only if it is unchanged.
        #[arg(long)]
        yes: bool,

        /// Refused in every form: only reviewed yards are removed.
        #[arg(
            long,
            hide = true,
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = "",
            allow_hyphen_values = true
        )]
        force: Option<String>,

        /// The review tokens of the yards to remove, from the last line of the list.
        #[arg(value_name = "TOKEN")]
        tokens: Vec<String>,
    },

    /// Run one command in a running yard, with the same walls and limits as the agent.
    Exec {
        #[command(flatten)]
        place: Place,

        /// The command to run in the yard.
        #[arg(last = true, required = true, value_name = "COMMAND")]
        command: Vec<String>,
    },

    /// Open a shell in a running yard, with the same walls and limits as the agent.
    Shell {
        #[command(flatten)]
        place: Place,
    },

    /// Come back to the terminal of a run that goes on without you.
    Attach {
        /// The keys that leave the terminal again, instead of Ctrl-\ d.
        #[arg(long, value_name = "KEYS")]
        detach_keys: Option<String>,

        #[command(flatten)]
        place: Place,
    },

    /// Open a server of a running yard on this computer's own loopback address.
    Publish {
        /// The port in the yard, or HOST_PORT:PORT to choose the port on this computer too.
        #[arg(value_name = "[HOST_PORT:]PORT")]
        spec: PublishSpec,

        #[command(flatten)]
        place: Place,
    },

    /// Close a published port again, and cut its open connections.
    Unpublish {
        /// The port in the yard, or HOST_PORT:PORT.
        #[arg(value_name = "[HOST_PORT:]PORT")]
        spec: PublishSpec,

        #[command(flatten)]
        place: Place,
    },

    /// Save the copy of a stopped yard, so that `sandyard undo` can bring it back.
    Checkpoint {
        #[command(flatten)]
        place: Place,
    },

    /// Bring the newest checkpoint of a stopped yard back, exactly, or the one that you name. An old copy from a change of branch counts too, while you are on its branch.
    Undo {
        #[command(flatten)]
        place: Place,
        /// Bring back this saved state instead, by its number, for example `000001`
        #[arg(long, value_name = "ID", value_parser = clap::value_parser!(u64).range(1..))]
        checkpoint: Option<u64>,
    },

    /// Let the agent push its own branches to GitHub, or not.
    Push {
        #[command(subcommand)]
        action: PushAction,
    },

    /// Keep keys outside every yard, each bound to one service.
    Key {
        #[command(subcommand)]
        action: KeyAction,
    },

    /// Name your own model servers, each pinned by its numeric address and TLS certificate.
    Model {
        #[command(subcommand)]
        action: ModelAction,
    },

    /// Choose the folders with programs that every yard can read.
    Tools {
        #[command(subcommand)]
        action: ToolsAction,
    },

    /// Delete a yard, with its copies, checkpoints and sign-ins. The logs stay.
    Delete {
        /// Only this instance of the named yard, or what is left of its removal.
        #[arg(long, value_name = "ID", requires = "yard")]
        instance: Option<String>,
        /// With `--dry-run`, give the preview as one JSON object.
        #[arg(long, requires = "dry_run")]
        json: bool,
        /// Delete it also with work that is nowhere else. A running yard is still refused.
        #[arg(long)]
        force: bool,

        /// Only say what would go, and whether this would refuse. Deletes nothing.
        #[arg(long, conflicts_with = "force")]
        dry_run: bool,

        #[command(flatten)]
        place: Place,
    },

    /// Ubuntu only: install the small rule and the helper that build the walls. Asks for your password. Refused on WSL 2. `--remove` is let through there, and refuses as well where AppArmor is off, as it usually is on WSL 2.
    Setup {
        /// Take the rule and the helper away again.
        #[arg(long)]
        remove: bool,
    },

    #[command(name = "internal-offline", hide = true)]
    InternalOffline,

    /// Internal role: supervisor main process of a yard systemd service.
    #[command(name = "internal-supervisor", hide = true)]
    InternalSupervisor {
        #[arg(long)]
        run_id: String,
        #[arg(long)]
        spec: PathBuf,
    },

    /// Internal role: systemd `ExecStopPost` cleanup command.
    #[command(name = "internal-cleanup", hide = true)]
    InternalCleanup { run_id: String },

    /// Internal role: host-side network allowlist filter process.
    #[command(name = "internal-filter", hide = true)]
    InternalFilter {
        #[arg(long)]
        spec: PathBuf,
        #[arg(long)]
        handoff_fd: i32,
        #[arg(long)]
        event_fd: i32,
    },

    #[command(hide = true)]
    InternalRuleCheck,

    /// Internal role: the harmless attempts of `sandyard prove`, outside and in its own yard.
    #[command(name = "internal-prove", hide = true)]
    InternalProve(prove::attempts::Planted),

    /// Internal role: the process of a run that hands names below `sandyard.internal` to the
    /// services behind them.
    #[command(name = "internal-route", hide = true)]
    InternalRoute {
        #[arg(long)]
        spec: PathBuf,
        #[arg(long)]
        handoff_fd: i32,
        #[arg(long)]
        event_fd: i32,
    },

    /// Internal role: in-yard starter that verifies and closes FDs/env before exec.
    #[command(name = "internal-starter", hide = true)]
    InternalStarter {
        #[arg(long = "expected-env")]
        expected_env: Vec<String>,
        #[arg(long)]
        own_sockets: bool,
        #[arg(last = true)]
        command: Vec<OsString>,
    },
}

/// Mutually exclusive operations on approved settings.
#[derive(Debug, Args)]
#[group(multiple = false)]
pub struct ApprovalOptions {
    /// List approved versions.
    #[arg(long)]
    list: bool,
    /// Remove approval for one SHA-256 digest.
    #[arg(long, value_name = "DIGEST")]
    revoke: Option<String>,
    /// Withdraw all approvals, including approval of absence.
    #[arg(long)]
    revoke_all: bool,
    /// Approve running without a settings file.
    #[arg(long)]
    absent: bool,
}

impl ApprovalOptions {
    fn action(self) -> crate::project_settings::Approval {
        use crate::project_settings::Approval;
        if self.list {
            Approval::List
        } else if let Some(digest) = self.revoke {
            Approval::Revoke(digest)
        } else if self.revoke_all {
            Approval::RevokeAll
        } else if self.absent {
            Approval::Absent
        } else {
            Approval::File
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum PushAction {
    /// Grant project access to a GitHub App.
    Grant {
        /// The ID of the GitHub App.
        #[arg(long, value_name = "ID")]
        app_id: String,
        /// Select the project folder. Defaults to the current folder.
        #[arg(long, value_name = "FOLDER")]
        project: Option<PathBuf>,
    },
    /// Revoke project access to a GitHub App.
    Revoke {
        /// The ID of the GitHub App.
        #[arg(long, value_name = "ID")]
        app_id: String,
        /// Select the project folder. Defaults to the current folder.
        #[arg(long, value_name = "FOLDER")]
        project: Option<PathBuf>,
    },
    /// Switch pushing on: store the key of your GitHub App, check the rule of the branch, and let the yard push and open pull requests. Without `--yard`, for the whole project.
    On {
        /// The ID of your GitHub App. Without it, you are asked.
        #[arg(long, value_name = "ID")]
        app_id: Option<String>,

        /// The file with the private key of the App. Without it, you are asked.
        #[arg(long, value_name = "FILE")]
        key_file: Option<PathBuf>,

        /// With `--app-id` and `--key-file`: replace the stored private key of this App after checking the new key at GitHub.
        #[arg(long)]
        replace_key: bool,

        /// The folder of your project. Without it, the current folder.
        #[arg(long, value_name = "FOLDER")]
        project: Option<PathBuf>,

        /// The name of the yard. Without it, pushing is for the whole project.
        #[arg(long, value_name = "NAME", value_parser = yard_name)]
        yard: Option<YardId>,
    },

    /// Switch pushing off. The key of the GitHub App stays stored.
    Off {
        /// The folder of your project. Without it, the current folder.
        #[arg(long, value_name = "FOLDER")]
        project: Option<PathBuf>,

        /// The name of the yard. Without it, pushing is switched off for the whole project.
        #[arg(long, value_name = "NAME", value_parser = yard_name)]
        yard: Option<YardId>,
    },
}

/// `sandyard tools`.
#[derive(Debug, Subcommand)]
pub enum ToolsAction {
    /// Let every yard read these folders from its next start, for example the one of an agent. Shows
    /// what they hold and asks you, so it needs a terminal. To take a folder out again, delete it from
    /// `tool_dirs` in the settings file.
    Add {
        /// A folder with programs. It is shown read-only, with everything below it.
        #[arg(value_name = "FOLDER", required = true)]
        folders: Vec<PathBuf>,
    },
}

/// `sandyard key`.
#[derive(Debug, Subcommand)]
pub enum KeyAction {
    /// Grant project access to a key.
    Grant {
        /// The name of the key.
        #[arg(value_name = "NAME")]
        name: String,
        /// Select the project folder. Defaults to the current folder.
        #[arg(long, value_name = "FOLDER")]
        project: Option<PathBuf>,
    },
    /// Revoke project access to a key.
    Revoke {
        /// The name of the key.
        #[arg(value_name = "NAME")]
        name: String,
        /// Select the project folder. Defaults to the current folder.
        #[arg(long, value_name = "FOLDER")]
        project: Option<PathBuf>,
    },
    /// Store a key, read from the standard input, and bind it to one service.
    Add {
        /// A project that may use the key. Can be given again. Needed for a new key, an unassigned key, and a key whose secret is gone. Any other key keeps its projects, and these are added.
        #[arg(long = "project", value_name = "FOLDER")]
        projects: Vec<PathBuf>,
        /// The name of the key: up to 63 letters, digits, `.`, `_` and `-`, with a letter or digit at both ends. A new name is refused if another key already gives its variable.
        #[arg(value_name = "NAME")]
        name: String,

        /// The server that the key is for.
        #[arg(long, value_name = "HOST")]
        host: String,

        /// The port of that server. Port 0 and port 80 are refused.
        #[arg(long, value_name = "PORT", default_value_t = 443)]
        port: u16,

        /// The header that carries the key. Framing and proxy headers are refused.
        #[arg(long, value_name = "HEADER")]
        header: String,

        /// An HTTP method that the key may be used for. Can be given again. Without it, any.
        #[arg(long, value_name = "METHOD")]
        method: Vec<String>,

        /// The beginning of a path that the key may be used for. Can be given again. `/` alone is refused.
        #[arg(long, value_name = "PREFIX", required = true)]
        path: Vec<String>,
    },

    /// Take a key away, with its binding.
    Rm {
        /// The name of the key.
        #[arg(value_name = "NAME")]
        name: String,
    },

    /// List the names and bindings of the keys. Never a key.
    Ls {
        /// Give the list as data, one JSON object.
        #[arg(long)]
        json: bool,
    },
}

/// `sandyard model`.
#[derive(Debug, Subcommand)]
pub enum ModelAction {
    /// Add or replace a named model server with its numeric address, pinned certificate, and model IDs.
    Add {
        /// The name of the model server.
        #[arg(value_name = "NAME")]
        name: String,

        /// The program that serves the model. Sandyard takes your word for it and does not check it.
        #[arg(long, value_name = "PROGRAM")]
        server: model::ModelProgram,

        /// Numeric `IP:PORT` (or `[IPv6]:PORT`) on this computer, a private network, or Tailscale.
        #[arg(long, value_name = "IP:PORT")]
        address: String,

        /// PEM file holding the server's own TLS certificate to pin byte-for-byte.
        #[arg(long, value_name = "FILE")]
        certificate: PathBuf,

        /// A model ID that yards may request from this server. Can be given again.
        #[arg(long, value_name = "ID", required = true)]
        model: Vec<String>,

        /// Read a key for this server from standard input and keep it outside every yard.
        #[arg(long)]
        key: bool,
    },

    /// Remove a named model server and any stored key for it.
    Rm {
        /// The name of the model server.
        #[arg(value_name = "NAME")]
        name: String,
    },

    /// List the named model servers. Never a key.
    Ls {
        /// Give the list as data, one JSON object.
        #[arg(long)]
        json: bool,
    },

    /// Switch the model server off in a running yard, cutting open answers within two seconds. There is no `on` for the same run.
    Off {
        #[command(flatten)]
        place: Place,

        /// The name of the run, as its first message says it.
        #[arg(long, value_name = "NAME", value_parser = run_name)]
        run: Option<RunId>,
    },
}

impl Command {
    fn place(&self) -> Option<&Place> {
        match self {
            Self::Sync { place }
            | Self::Allow { place, .. }
            | Self::Admit { place, .. }
            | Self::Diff { place, .. }
            | Self::Result { place, .. }
            | Self::Land { place }
            | Self::Stop { place, .. }
            | Self::Log { place, .. }
            | Self::Exec { place, .. }
            | Self::Shell { place }
            | Self::Attach { place, .. }
            | Self::Publish { place, .. }
            | Self::Unpublish { place, .. }
            | Self::Checkpoint { place }
            | Self::Undo { place, .. }
            | Self::Model {
                action: ModelAction::Off { place, .. },
            }
            | Self::Delete { place, .. } => Some(place),
            _ => None,
        }
    }
}

/// Parses command-line arguments from the process environment and dispatches them.
pub fn parse_and_dispatch() -> i32 {
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    // This role receives its paths on stdin and has no HOME.
    if std::env::args_os().nth(1).as_deref() == Some("internal-rule-check".as_ref()) {
        return run_with_args(
            std::env::args_os(),
            &SandyardPaths::with_base("/".as_ref()),
            &mut stdout,
            &mut stderr,
        );
    }
    let paths = match SandyardPaths::from_env() {
        Ok(p) => p,
        Err(refusal) => {
            if preview_requested(std::env::args_os()) {
                return write_refusal(&run::preview::refusal(refusal), &mut stderr);
            }
            let parsed = Cli::try_parse();
            // Prune also reports a usage error as one object, before it looks at any yard.
            match &parsed {
                Ok(Cli {
                    command:
                        Command::Prune {
                            dry_run,
                            yes,
                            force,
                            tokens,
                            json,
                        },
                    ..
                }) => {
                    if let Err(e) = crate::prune::request(*dry_run, *yes, force.is_some(), tokens) {
                        return refuse_prune(e, *json, &mut stdout, &mut stderr);
                    }
                }
                Err(e)
                    if std::env::args_os().nth(1).as_deref() == Some("prune".as_ref())
                        && !matches!(
                            e.kind(),
                            ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
                        ) =>
                {
                    let args: Vec<_> = std::env::args_os().collect();
                    return prune_parse_error(e, &args, &mut stdout, &mut stderr);
                }
                _ => {}
            }
            // Path discovery can fail before dispatch. Only a valid single-object
            // request has a report channel, never a clap error or a follow stream.
            match Cli::try_parse() {
                Ok(Cli {
                    command:
                        Command::Check { json: true, .. }
                        | Command::Prove { json: true, .. }
                        | Command::Key {
                            action: KeyAction::Ls { json: true },
                        }
                        | Command::Model {
                            action: ModelAction::Ls { json: true },
                        }
                        | Command::Delete { json: true, .. }
                        | Command::Prune { json: true, .. }
                        | Command::Result { json: true, .. }
                        | Command::Log {
                            json: true,
                            follow: false,
                            ..
                        },
                    ..
                }) => {
                    return crate::json_commands::refused(refusal)
                        .unwrap_or_else(|e| write_refusal(&e, &mut stderr));
                }
                Ok(Cli {
                    command: Command::Task(args),
                    ..
                }) => {
                    return args.refuse_early(refusal, &mut stdout, &mut stderr);
                }
                Ok(Cli {
                    command: Command::Test(args),
                    ..
                }) => {
                    if let Err(cli_err) = args.check_cli_only() {
                        crate::test::write_cli_refusal(&cli_err, args.json, &mut stderr);
                        return REFUSAL_EXIT_CODE;
                    }
                    return crate::test::refused_before_start(
                        args.json,
                        &mut stdout,
                        &mut stderr,
                        &refusal,
                    );
                }
                _ => {}
            }
            return write_refusal(&refusal, &mut stderr);
        }
    };
    run_with_args(std::env::args_os(), &paths, &mut stdout, &mut stderr)
}

/// Parses an arbitrary argument iterator (used by tests).
pub fn parse_args<I, T>(itr: I) -> Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    Cli::try_parse_from(itr)
}

/// Whether a command line of `prune` that cannot be read asked for `--json`, as one that it can
/// read would: by the flag, and only before any `--`, after which the same word would be a
/// review token.
fn prune_json_requested(args: &[OsString]) -> bool {
    args.iter()
        .skip(2)
        .take_while(|word| word.as_encoded_bytes() != b"--")
        .any(|word| {
            let word = word.as_encoded_bytes();
            word == b"--json" || word.starts_with(b"--json=")
        })
}

fn prune_parse_error(
    err: &clap::Error,
    args: &[OsString],
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> i32 {
    // Clap's conflict usage shows tokens with --dry-run, which is itself invalid.
    let mut flags = args.iter().skip(2).take_while(|arg| *arg != "--");
    if err.kind() == ErrorKind::ArgumentConflict
        && flags.clone().any(|arg| arg == "--yes")
        && flags.any(|arg| arg == "--dry-run")
        && let Err(refusal) = crate::prune::request(true, true, false, &[])
    {
        return refuse_prune(refusal, prune_json_requested(args), stdout, stderr);
    }
    let text = err.to_string();
    let text = text.strip_prefix("error: ").unwrap_or(&text);
    let detail = escape_control_chars(text.trim_end(), true);
    let refusal = Refusal::new(RefusalKind::InvalidCommand, detail).with_hint(
        "Nothing was looked at or removed. To see the list: `sandyard prune`. To remove \
         the yards that it shows as could go: sandyard prune --yes TOKEN...",
    );
    refuse_prune(refusal, prune_json_requested(args), stdout, stderr)
}

/// A refusal of `sandyard prune` before anything is looked at. It always goes to `stderr`, with
/// `--json` also as one JSON object to `stdout`, and it ends the command with
/// [`crate::prune::USAGE_EXIT_CODE`].
fn refuse_prune(
    refusal: Refusal,
    json: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> i32 {
    let refusal = if json {
        crate::json_commands::refused_to(stdout, refusal).unwrap_err()
    } else {
        refusal
    };
    write_refusal(&refusal, stderr);
    crate::prune::USAGE_EXIT_CODE
}

// Even when clap stops at an earlier bad argument, its diagnostic may contain values.
// After the separator the same word belongs to the command inside the yard.
fn preview_requested(args: impl IntoIterator<Item = impl AsRef<std::ffi::OsStr>>) -> bool {
    let mut words = args.into_iter().skip(1);
    words.next().is_some_and(|w| w.as_ref() == "run")
        && words.take_while(|w| w.as_ref() != "--").any(|w| {
            let word = w.as_ref();
            word == "--dry-run" || word.as_encoded_bytes().starts_with(b"--dry-run=")
        })
}

/// The agent of a `sandyard run` that the parser refused for the `-p` behind its name: then the
/// owner most likely meant the agent's own `-p`. The refused one is the first `-p` or `--publish`
/// before `--` whose value is missing or no port, as the parser reads them in order. Nothing for
/// `--publish` written out, or for a `-p` before the agent.
fn agent_of_refused_p(args: &[OsString], err: &clap::Error) -> Option<PresetKind> {
    use clap::error::{ContextKind, ContextValue};
    use clap::{CommandFactory, ValueEnum};
    if args.get(1).is_none_or(|word| word != "run")
        || !matches!(
            err.kind(),
            ErrorKind::InvalidValue | ErrorKind::ValueValidation
        )
        || !matches!(
            err.get(ContextKind::InvalidArg),
            Some(ContextValue::String(arg)) if arg.starts_with("--publish ")
        )
    {
        return None;
    }
    let words: Vec<&[u8]> = args[2..]
        .iter()
        .map(|word| word.as_encoded_bytes())
        .take_while(|word| *word != b"--")
        .collect();
    // Whether the value of a publish option, joined to it or else the next word, is refused. A
    // word that starts with `-` is no value for the parser. The index moves past a value it takes.
    let refused = |joined: Option<&[u8]>, at: &mut usize| {
        let value = joined.or_else(|| {
            let next = words
                .get(*at + 1)
                .filter(|n| *n == b"-" || !n.starts_with(b"-"))?;
            *at += 1;
            Some(next)
        });
        value
            .and_then(|value| std::str::from_utf8(value).ok())
            .is_none_or(|value| value.parse::<PublishSpec>().is_err())
    };
    // The parser itself says which other options take a value, so a new one cannot be forgotten.
    let cli = Cli::command();
    let run = cli.find_subcommand("run")?;
    let takes_value = |is_it: &dyn Fn(&clap::Arg) -> bool| {
        run.get_arguments()
            .any(|arg| arg.get_action().takes_values() && is_it(arg))
    };
    let mut agent = None;
    let mut positional = false;
    let mut at = 0;
    while let Some(&word) = words.get(at) {
        if let Some(long) = word.strip_prefix(b"--") {
            let mut parts = long.splitn(2, |b| *b == b'=');
            let (name, joined) = (parts.next().unwrap_or_default(), parts.next());
            if name == b"publish" {
                if refused(joined, &mut at) {
                    return None;
                }
            } else if joined.is_none()
                && takes_value(&|arg| arg.get_long().is_some_and(|l| l.as_bytes() == name))
            {
                at += 1;
            }
        } else if let [b'-', short, rest @ ..] = word {
            if *short == b'p' {
                let joined = (!rest.is_empty()).then(|| rest.strip_prefix(b"=").unwrap_or(rest));
                if refused(joined, &mut at) {
                    return agent;
                }
            } else if rest.is_empty()
                && takes_value(&|arg| arg.get_short() == Some(char::from(*short)))
            {
                at += 1;
            }
        } else if !positional {
            positional = true;
            agent = std::str::from_utf8(word)
                .ok()
                .and_then(|word| PresetKind::from_str(word, false).ok());
        }
        at += 1;
    }
    None
}

/// The agent of a `sandyard run` that the parser refused for a word behind the agent's name: an
/// option that Sandyard does not have, a second word, or `--model` without `--model-server`. Then
/// the owner most likely meant a word of the agent's own. Nothing for a word before the agent.
fn agent_of_refused_word(args: &[OsString], err: &clap::Error) -> Option<(PresetKind, String)> {
    use clap::error::{ContextKind, ContextValue};
    use clap::{CommandFactory, ValueEnum};
    if args.get(1).is_none_or(|word| word != "run") {
        return None;
    }
    let words: Vec<&[u8]> = args[2..]
        .iter()
        .map(|word| word.as_encoded_bytes())
        .take_while(|word| *word != b"--")
        .collect();
    // Which word the parser refused.
    let refused = |word: &[u8]| match err.kind() {
        // The parser names an option without the value joined to it with `=`.
        ErrorKind::UnknownArgument => matches!(
            err.get(ContextKind::InvalidArg),
            Some(ContextValue::String(arg))
                if arg.as_bytes() == word
                    || word.strip_prefix(arg.as_bytes()).is_some_and(|v| v.starts_with(b"="))
        ),
        ErrorKind::MissingRequiredArgument => word == b"--model" || word.starts_with(b"--model="),
        _ => false,
    };
    let cli = Cli::command();
    let run = cli.find_subcommand("run")?;
    let takes_value = |is_it: &dyn Fn(&clap::Arg) -> bool| {
        run.get_arguments()
            .any(|arg| arg.get_action().takes_values() && is_it(arg))
    };
    let mut at = 0;
    while let Some(&word) = words.get(at) {
        if let Some(long) = word.strip_prefix(b"--") {
            let has_value = long.contains(&b'=');
            if !has_value
                && takes_value(&|arg| arg.get_long().is_some_and(|l| l.as_bytes() == long))
            {
                at += 1;
            }
        } else if let [b'-', short, rest @ ..] = word {
            if rest.is_empty() && takes_value(&|arg| arg.get_short() == Some(char::from(*short))) {
                at += 1;
            }
        } else {
            // The first word that is no option is the agent, and only words behind it count.
            let agent = std::str::from_utf8(word)
                .ok()
                .and_then(|word| PresetKind::from_str(word, false).ok())?;
            let word = words[at + 1..].iter().find(|w| refused(w))?;
            let word = String::from_utf8_lossy(word);
            let word = word.split_once('=').map_or(&*word, |(name, _)| name);
            return Some((agent, word.to_owned()));
        }
        at += 1;
    }
    None
}

/// Parses and executes `argv`, preserving `--help`/`--version` (exit 0), converting every invalid
/// command into a structured `sandyard: refused:` error, and escaping any control characters before
/// writing to `stderr`.
pub fn run_with_args<I, T>(
    argv: I,
    paths: &SandyardPaths,
    stdout: &mut (impl Write + Send),
    stderr: &mut (impl Write + Send),
) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let raw_args: Vec<OsString> = argv.into_iter().map(Into::into).collect();
    match Cli::try_parse_from(&raw_args) {
        Ok(cli) => match dispatch_with_output(cli, paths, stdout, stderr, None) {
            Ok(code) => code,
            Err(refusal) => write_refusal(&refusal, stderr),
        },
        Err(err) => match err.kind() {
            ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                let result = write!(stdout, "{err}").and_then(|()| stdout.flush());
                match crate::printed::output(result, "help or version information") {
                    Ok(()) => 0,
                    Err(e) => write_refusal(&e, stderr),
                }
            }
            _ if preview_requested(&raw_args) => {
                let refusal = Refusal::new(RefusalKind::InvalidCommand, "");
                write_refusal(&run::preview::refusal(refusal), stderr)
            }
            _ if let Some(agent) = agent_of_refused_p(&raw_args, &err) => {
                let text = err.to_string();
                let text = text.strip_prefix("error: ").unwrap_or(&text);
                let detail = escape_control_chars(text.trim_end(), true);
                let refusal = Refusal::new(RefusalKind::InvalidCommand, detail).with_hint(format!(
                    "Words for the agent itself come after --, as in: sandyard run {agent} -- -p ..."
                ));
                write_refusal(&refusal, stderr)
            }
            _ if let Some((agent, word)) = agent_of_refused_word(&raw_args, &err) => {
                // The parser's own advice, such as a similar option, would point elsewhere.
                let word = escape_control_chars(&word, false);
                let detail = match err.kind() {
                    ErrorKind::MissingRequiredArgument => format!(
                        "`{word}` of `sandyard run` chooses a model of `--model-server`, which is \
                         not given."
                    ),
                    _ if word.starts_with('-') => {
                        format!("`sandyard run` has no option `{word}`.")
                    }
                    _ => format!("`sandyard run {agent}` takes no more words, such as `{word}`."),
                };
                let refusal = Refusal::new(RefusalKind::InvalidCommand, detail).with_hint(format!(
                    "Words for the agent itself come after --, as in: sandyard run {agent} -- ... \
                     (`sandyard run --help` lists the options of Sandyard)."
                ));
                write_refusal(&refusal, stderr)
            }
            // Every command line of `prune` that it cannot read is refused before anything is
            // looked at, as one it can read and refuses.
            _ if raw_args.get(1).is_some_and(|word| word == "prune") => {
                prune_parse_error(&err, &raw_args, stdout, stderr)
            }
            // The bare word `sandyard`.
            ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
                let _ = write!(stderr, "{err}");
                REFUSAL_EXIT_CODE
            }
            _ => {
                let text = err.to_string();
                let text = text.strip_prefix("error: ").unwrap_or(&text);
                let detail = escape_control_chars(text.trim_end(), true);
                write_refusal(
                    &Refusal::new(RefusalKind::InvalidCommand, detail).with_hint(
                        "`sandyard --help` lists the commands. `sandyard COMMAND --help` lists the options of that command.",
                    ),
                    stderr,
                )
            }
        },
    }
}

/// The same command path as [`run_with_args`], looking at made-up kernel files.
#[cfg(test)]
fn run_with_args_on<I, T>(
    argv: I,
    paths: &SandyardPaths,
    stdout: &mut (impl Write + Send),
    stderr: &mut (impl Write + Send),
    signs: WslSigns<'_>,
) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let raw_args: Vec<OsString> = argv.into_iter().map(Into::into).collect();
    match Cli::try_parse_from(&raw_args) {
        Ok(cli) => match dispatch_with_output(cli, paths, stdout, stderr, Some(signs)) {
            Ok(code) => code,
            Err(refusal) => write_refusal(&refusal, stderr),
        },
        Err(err) => match err.kind() {
            ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                let result = write!(stdout, "{err}").and_then(|()| stdout.flush());
                match crate::printed::output(result, "help or version information") {
                    Ok(()) => 0,
                    Err(e) => write_refusal(&e, stderr),
                }
            }
            _ => {
                let text = err.to_string();
                let text = text.strip_prefix("error: ").unwrap_or(&text);
                let detail = escape_control_chars(text.trim_end(), true);
                write_refusal(
                    &Refusal::new(RefusalKind::InvalidCommand, detail).with_hint(
                        "`sandyard --help` lists the commands. `sandyard COMMAND --help` lists the options of that command.",
                    ),
                    stderr,
                )
            }
        },
    }
}

/// Dispatches a parsed CLI command and writes any refusal to `stderr`.
pub fn dispatch_to(cli: Cli, paths: &SandyardPaths, stderr: &mut (impl Write + Send)) -> i32 {
    match dispatch_result(cli, paths, stderr) {
        Ok(code) => code,
        Err(refusal) => write_refusal(&refusal, stderr),
    }
}

/// Writes a structured refusal (`sandyard: refused: ...`) to `stderr` and returns
/// [`REFUSAL_EXIT_CODE`], or [`NOT_BUILT_EXIT_CODE`] for something that is not built yet.
pub fn write_refusal(refusal: &Refusal, stderr: &mut impl Write) -> i32 {
    let _ = writeln!(stderr, "{refusal}");
    match refusal.kind {
        RefusalKind::NotBuilt => NOT_BUILT_EXIT_CODE,
        _ => REFUSAL_EXIT_CODE,
    }
}

/// Translates a [`RunOutcome`] into its exit code, printing `sandyard: refused:` only for
/// pre-start refusals and returning the command's own exit code once started.
pub fn outcome_exit_code(outcome: RunOutcome, stderr: &mut impl Write) -> i32 {
    match outcome {
        RunOutcome::Refused(refusal) => write_refusal(&refusal, stderr),
        RunOutcome::Finished(end) => {
            if let Some(code) = end.exit_code {
                code
            } else if let Some(sig) = end.signal {
                128 + sig
            } else {
                REFUSAL_EXIT_CODE
            }
        }
    }
}

/// What of a `sandyard run` is typed again in a message that offers `--resolve`.
pub(crate) struct Typed<'a> {
    /// The command with `--resolve`.
    pub(crate) start: &'a str,
    pub(crate) run_options: &'a crate::types::RunOptions,
    pub(crate) options: [(&'a str, Option<OsString>); 7],
    pub(crate) unattended: bool,
    pub(crate) live: bool,
    /// The whole paths.
    pub(crate) read_only: Vec<PathBuf>,
    pub(crate) env: &'a [String],
    pub(crate) preset: Option<PresetKind>,
    pub(crate) command: &'a [String],
}

/// The same command with `--resolve`, for a message. A long command, or one with a line break,
/// would not stand there as it was typed, so dots take its place.
pub(crate) fn with_resolve(typed: Typed) -> String {
    let Typed {
        start,
        run_options,
        options,
        unattended,
        live,
        read_only,
        env,
        preset,
        command,
    } = typed;
    let mut words = vec![start.to_owned()];
    words.extend(unattended.then(|| "--unattended".into()));
    if run_options.guarantee_memory {
        words.push("--guarantee-memory".into());
    }
    words.extend(live.then(|| "--live".into()));
    words.extend(run_options.no_live.then(|| "--no-live".into()));
    words.extend(run_options.no_publish.then(|| "--no-publish".into()));
    for key in &run_options.skip_key {
        words.push(crate::printed::name_option("--skip-key", key));
    }
    for spec in &run_options.publish {
        let prefix = spec
            .host_port
            .map(|port| format!("{port}:"))
            .unwrap_or_default();
        words.push(format!("-p {prefix}{}", spec.yard_port));
    }
    if let Some(server) = &run_options.model_server {
        words.push(crate::printed::name_option("--model-server", server));
    }
    if let Some(model) = &run_options.model {
        words.push(crate::printed::name_option("--model", model));
    }
    for (name, value) in options {
        words.extend(value.map(|value| crate::printed::name_option(name, value)));
    }
    for folder in read_only {
        words.push(crate::printed::name_option("--read-only", folder));
    }
    for variable in env {
        words.push(format!("-e {}", shell_word(variable)));
    }
    words.extend(preset.map(|preset| preset.as_str().into()));
    if !command.is_empty() {
        let typed: Vec<_> = command.iter().map(|word| shell_word(word)).collect();
        let typed = typed.join(" ");
        let as_typed = |word: &String| escape_control_chars(word, false) == *word;
        let is_plain = typed.len() <= 300 && command.iter().all(as_typed);
        words.push(format!("-- {}", if is_plain { &typed } else { "..." }));
    }
    words.join(" ")
}

pub(crate) fn check_status(report: &crate::types::CheckReport) -> i32 {
    if report.all_passed() {
        0
    } else {
        REFUSAL_EXIT_CODE
    }
}

/// Dispatches a parsed CLI command and returns either an exit code or a [`Refusal`].
pub fn dispatch_result(
    cli: Cli,
    paths: &SandyardPaths,
    stderr: &mut (impl Write + Send),
) -> SandyardResult<i32> {
    dispatch_with_output(cli, paths, &mut io::stdout(), stderr, None)
}

/// Made-up kernel files for a test. A finished program always reads this computer.
type WslSigns<'a> = (&'a Path, &'a Path);

fn refuse_wsl_from(signs: Option<WslSigns<'_>>) -> SandyardResult<()> {
    match signs {
        Some((osrelease, version)) => check::refuse_wsl_at(osrelease, version),
        None => check::refuse_wsl(),
    }
}

/// Whether the command takes what it finds in the owner's folders for the owner's own. The others help
/// the owner out of a wrong environment, or are a part of a run that has already started. A new
/// command has to be named here.
fn believes(command: &Command) -> bool {
    match command {
        Command::Run { .. }
        | Command::Task(_)
        | Command::Test(_)
        | Command::Check { .. }
        | Command::Prove { .. }
        | Command::Approve { .. }
        | Command::Sync { .. }
        | Command::Allow { .. }
        | Command::Deny { .. }
        | Command::Admit { .. }
        | Command::Diff { .. }
        | Command::Result { .. }
        | Command::Compare { .. }
        | Command::Land { .. }
        | Command::Prune { .. }
        | Command::Exec { .. }
        | Command::Shell { .. }
        | Command::Attach { .. }
        | Command::Publish { .. }
        | Command::Unpublish { .. }
        | Command::Checkpoint { .. }
        | Command::Undo { .. }
        | Command::Push { .. }
        | Command::Key { .. }
        | Command::Model { .. }
        | Command::Tools { .. }
        | Command::Delete { force: false, .. }
        | Command::Setup { remove: false } => true,
        Command::Stop { .. }
        | Command::Delete { force: true, .. }
        | Command::Ls { .. }
        | Command::Log { .. }
        | Command::Setup { remove: true }
        | Command::InternalOffline
        | Command::InternalSupervisor { .. }
        | Command::InternalCleanup { .. }
        | Command::InternalFilter { .. }
        | Command::InternalRuleCheck
        | Command::InternalRoute { .. }
        | Command::InternalStarter { .. }
        | Command::InternalProve(_) => false,
    }
}

fn dispatch_with_output(
    cli: Cli,
    paths: &SandyardPaths,
    stdout: &mut (impl Write + Send),
    stderr: &mut (impl Write + Send),
    signs: Option<WslSigns<'_>>,
) -> SandyardResult<i32> {
    // Before a check, a proof, a setup, a start or a preview asks, changes or starts anything.
    match &cli.command {
        Command::Check { json: true, .. } | Command::Prove { json: true, .. } => {
            if let Err(refusal) = refuse_wsl_from(signs) {
                return crate::json_commands::refused_to(stdout, refusal);
            }
        }
        Command::Task(args) => {
            if let Err(refusal) = refuse_wsl_from(signs) {
                return Ok(args.refuse_early(refusal, stdout, stderr));
            }
        }
        Command::Test(args) => {
            if let Err(refusal) = refuse_wsl_from(signs) {
                if let Err(cli_err) = args.check_cli_only() {
                    crate::test::write_cli_refusal(&cli_err, args.json, stderr);
                    return Ok(REFUSAL_EXIT_CODE);
                }
                return Ok(crate::test::refused_before_start(
                    args.json, stdout, stderr, &refusal,
                ));
            }
        }
        Command::Check { json: false, .. }
        | Command::Prove { json: false, .. }
        | Command::Run { .. }
        | Command::Setup { remove: false } => {
            refuse_wsl_from(signs)?;
        }
        _ => {}
    }
    // The same for the folders that Sandyard believes.
    let is_delete = matches!(cli.command, Command::Delete { .. });
    if believes(&cli.command)
        && let Err(refusal) = crate::yards::refuse_own_folder_in_a_yard(paths, is_delete)
    {
        return match &cli.command {
            Command::Run { dry_run: true, .. } => Err(run::preview::refusal(refusal)),
            Command::Task(args) => Ok(args.refuse_early(refusal, stdout, stderr)),
            Command::Test(args) => {
                if let Err(cli_err) = args.check_cli_only() {
                    crate::test::write_cli_refusal(&cli_err, args.json, stderr);
                    return Ok(REFUSAL_EXIT_CODE);
                }
                Ok(crate::test::refused_before_start(
                    args.json, stdout, stderr, &refusal,
                ))
            }
            Command::Prune { json, .. } => Ok(refuse_prune(refusal, *json, stdout, stderr)),
            Command::Check { json: true, .. }
            | Command::Prove { json: true, .. }
            | Command::Delete { json: true, .. }
            | Command::Result { json: true, .. }
            | Command::Key {
                action: KeyAction::Ls { json: true },
            }
            | Command::Model {
                action: ModelAction::Ls { json: true },
            } => crate::json_commands::refused_to(stdout, refusal),
            _ => Err(refusal),
        };
    }
    // `run` and `delete` do this themselves, at the right place.
    if let Command::Admit { .. } | Command::Diff { json: false, .. } | Command::Land { .. } =
        cli.command
    {
        run::clean_up(paths);
    }
    if let Command::Result { .. } | Command::Compare { .. } | Command::Diff { json: true, .. } =
        cli.command
    {
        run::clean_up_quietly(paths);
    }
    if let Some(place) = cli.command.place() {
        printed::set_project(place.project.as_deref());
    } else if let Command::Task(args) = &cli.command {
        printed::set_project(args.project.as_deref());
    } else if let Command::Test(args) = &cli.command {
        printed::set_project(args.project.as_deref());
    } else if let Command::Run { project, .. }
    | Command::Compare { project, .. }
    | Command::Approve { project, .. }
    | Command::Deny { project, .. }
    | Command::Push {
        action: PushAction::On { project, .. } | PushAction::Off { project, .. },
    } = &cli.command
    {
        printed::set_project(project.as_deref());
    }
    let guard = match &cli.command {
        Command::Key {
            action: KeyAction::Ls { json },
        }
        | Command::Model {
            action: ModelAction::Ls { json },
        } => match crate::upgrade::before(paths, crate::upgrade::Operation::Read) {
            Err(e) if *json => return crate::json_commands::refused(e),
            other => other?,
        },
        Command::Model {
            action: ModelAction::Off { .. },
        } => None,
        Command::Key { .. } | Command::Model { .. } | Command::Push { .. } => {
            crate::upgrade::before(paths, crate::upgrade::Operation::Credentials)?
        }
        _ => None,
    };
    match cli.command {
        Command::Run {
            dry_run,
            unattended,
            memory,
            max_processes,
            cpus,
            time_limit,
            project,
            yard,
            resolve,
            live,
            options: run_options,
            read_only,
            env,
            detach_keys,
            preset,
            command,
        } => {
            let resolve_command = if dry_run {
                String::new()
            } else {
                // The whole path, as in `printed`.
                let whole = |p: &PathBuf| std::path::absolute(p).unwrap_or(p.clone());
                let number = |n: String| OsString::from(n);
                with_resolve(Typed {
                    start: "sandyard run --resolve",
                    run_options: &run_options,
                    options: [
                        ("--memory", memory.clone().map(Into::into)),
                        (
                            "--max-processes",
                            max_processes.map(|n| number(n.to_string())),
                        ),
                        ("--cpus", cpus.map(|n| number(n.to_string()))),
                        ("--time-limit", time_limit.clone().map(Into::into)),
                        ("--project", project.as_ref().map(whole).map(Into::into)),
                        ("--yard", yard.as_ref().map(|y| number(y.to_string()))),
                        ("--detach-keys", detach_keys.clone().map(Into::into)),
                    ],
                    unattended,
                    live,
                    read_only: read_only.iter().map(whole).collect(),
                    env: &env,
                    preset,
                    command: &command,
                })
            };
            let on_error = |e| if dry_run { run::preview::refusal(e) } else { e };
            let project_dir = resolve_project_dir(project).map_err(on_error)?;
            let overrides =
                parse_run_overrides(memory, max_processes, cpus, time_limit).map_err(on_error)?;
            let request = RunRequest {
                project_dir,
                preset,
                command,
                yard,
                unattended_flag: unattended,
                overrides,
                resolve,
                resolve_command,
                live,
                options: *run_options,
                read_only,
                env,
                detach_keys,
            };
            if dry_run {
                printed::set_project(Some(&request.project_dir));
                return run::preview::show(paths, request, stdout).map_err(on_error);
            }
            let outcome = run::run_command(paths, request)?;
            Ok(outcome_exit_code(outcome, stderr))
        }
        Command::Task(args) => crate::task::run_task_command(paths, *args, stdout, stderr),
        Command::Test(args) => crate::test::run_test_command(paths, *args, stdout, stderr),
        Command::Approve { project, action } => {
            crate::project_settings::run_approve(paths, project.as_deref(), action.action())
        }
        Command::Sync { place } => crate::sync::run_sync(paths, place.project(), place.yard()),
        Command::Check { json: true, agent } => crate::json_commands::check(paths, agent),
        Command::Check { json: false, agent } => check::run_check_command(paths, agent),
        Command::Prove {
            json: true,
            server,
            ten,
            yes,
        } => {
            let ten = ten.then_some(yes);
            crate::json_commands::prove(paths, version(), server.as_deref(), ten)
        }
        Command::Prove {
            json: false,
            server,
            ten,
            yes,
        } => {
            let server = server.as_deref();
            let report = match ten {
                true => prove::collect_with_ten(paths, version(), server, yes)?,
                false => prove::collect(paths, version(), server)?,
            };
            prove::say(&report);
            Ok(report.status())
        }
        Command::Allow {
            target,
            global,
            place,
            until_stop,
            run,
        } => {
            if until_stop != run.is_some()
                || (until_stop || run.is_some())
                    && (global || place.project().is_some() || place.yard().is_some())
            {
                return Err(Refusal::new(
                    RefusalKind::InvalidCommand,
                    "`--until-stop` needs `--run NAME`, `--run NAME` needs `--until-stop`, and neither \
                     goes with `--global`, `--project` or `--yard`.",
                ));
            }
            if let Some(run) = run {
                let server = control::run_allow_until_stop_command(
                    paths,
                    &target,
                    &run,
                    &mut std::io::stdin().lock(),
                    stderr,
                )?;
                let confirmation = format!("Open until run {run} stops: {server}.");
                if let Err(e) = writeln!(stdout, "{confirmation}").and_then(|()| stdout.flush()) {
                    let _ = writeln!(
                        stderr,
                        "\nsandyard: warning: {confirmation} Sandyard could not write the confirmation to standard output: {e}."
                    );
                }
            } else {
                control::run_allow_command(paths, &target, global, place.project(), place.yard())?;
            }
            Ok(0)
        }
        Command::Deny {
            target,
            global,
            project,
            yard,
        } => {
            control::run_deny_command(paths, &target, global, project.as_deref(), yard.as_ref())?;
            Ok(0)
        }
        Command::Admit { file, place } => {
            admit::run_admit_command(paths, &file, place.project.as_deref(), place.yard.as_ref())?;
            Ok(0)
        }
        Command::Diff { place, json } => {
            let (project, yard) = (place.project.as_deref(), place.yard.as_ref());
            let _report = report::run_diff_command(paths, project, yard, json)?;
            Ok(0)
        }
        Command::Result { place, json } => {
            let (project, yard) = (place.project(), place.yard());
            if json {
                return crate::json_commands::result(paths, project, yard);
            }
            crate::result::run_result_command(paths, project, yard)?;
            Ok(0)
        }
        Command::Compare {
            first,
            second,
            project,
        } => {
            let yards = [&first, &second];
            crate::result::compare::run_compare_command(paths, project.as_deref(), yards)?;
            Ok(0)
        }
        Command::Land { place } => {
            let _result =
                land::run_land_command(paths, place.project.as_deref(), place.yard.as_ref())?;
            Ok(0)
        }
        Command::Stop { place, run } => {
            supervisor::stop_running_yard(
                paths,
                place.project.as_deref(),
                place.yard.as_ref(),
                run.as_ref(),
            )?;
            say(run::texts::STOPPED);
            Ok(0)
        }
        Command::Log {
            place,
            run,
            follow: true,
            json,
        } => {
            let (project, yard) = (place.project(), place.yard());
            follow::run_follow_command(paths, project, yard, run.as_ref(), json)?;
            Ok(0)
        }
        Command::Log {
            place,
            run,
            json: true,
            follow: false,
        } => crate::json_commands::summary(paths, place.project(), place.yard(), run.as_ref()),
        Command::Log { place, run, .. } => {
            log::run_log_command(
                paths,
                place.project.as_deref(),
                place.yard.as_ref(),
                run.as_ref(),
            )?;
            Ok(0)
        }
        Command::Ls { json, waiting } => {
            if waiting {
                ls::waiting::run(paths, json)?;
            } else {
                ls::run_ls_command(paths, json)?;
            }
            Ok(0)
        }
        Command::Prune {
            dry_run,
            json,
            yes,
            force,
            tokens,
        } => match crate::prune::request(dry_run, yes, force.is_some(), &tokens) {
            Err(refusal) => Ok(refuse_prune(refusal, json, stdout, stderr)),
            Ok(None) => crate::prune::run_prune_command(paths, json).map(|()| 0),
            Ok(Some(tokens)) if json => crate::json_commands::prune_removal(paths, &tokens),
            Ok(Some(tokens)) => crate::prune::run_removal(paths, &tokens),
        },
        Command::Exec { place, command } => {
            session::run_exec_command(paths, &command, place.project(), place.yard())
        }
        Command::Shell { place } => {
            session::run_shell_command(paths, place.project(), place.yard())
        }
        Command::Attach { detach_keys, place } => {
            attach::run_attach_command(paths, detach_keys.as_deref(), place.project(), place.yard())
        }
        Command::Publish { spec, place } => {
            publish::run_publish_command(paths, spec, place.project(), place.yard())?;
            Ok(0)
        }
        Command::Unpublish { spec, place } => {
            publish::run_unpublish_command(paths, spec, place.project(), place.yard())?;
            Ok(0)
        }
        Command::Checkpoint { place } => {
            checkpoint::run_checkpoint_command(paths, place.project(), place.yard())?;
            Ok(0)
        }
        Command::Undo { place, checkpoint } => {
            checkpoint::run_undo_command(paths, place.project(), place.yard(), checkpoint)?;
            Ok(0)
        }
        Command::Push {
            action: PushAction::Grant { app_id, project },
        } => crate::app_commands::change_with_guard(
            paths,
            guard.as_ref(),
            &app_id,
            project.as_deref(),
            crate::types::GrantChange::Grant,
        ),
        Command::Push {
            action: PushAction::Revoke { app_id, project },
        } => crate::app_commands::change_with_guard(
            paths,
            guard.as_ref(),
            &app_id,
            project.as_deref(),
            crate::types::GrantChange::Revoke,
        ),
        Command::Push {
            action:
                PushAction::On {
                    app_id,
                    key_file,
                    replace_key,
                    project,
                    yard,
                },
        } => {
            let (id, file) = (app_id.as_deref(), key_file.as_deref());
            match push::github::run_push_on_command(
                paths,
                guard.as_ref(),
                id,
                file,
                replace_key,
                project.as_deref(),
                yard.as_ref(),
            ) {
                Ok(()) => Ok(0),
                Err(_) if push::github::skip_blocked_cancel_refusal() => Ok(REFUSAL_EXIT_CODE),
                Err(refusal) => Err(refusal),
            }
        }
        Command::Push {
            action: PushAction::Off { project, yard },
        } => {
            push::github::run_push_off_command(
                paths,
                guard.as_ref(),
                project.as_deref(),
                yard.as_ref(),
            )?;
            Ok(0)
        }
        Command::Key { action } => {
            match action {
                KeyAction::Grant { name, project } => crate::key_commands::change(
                    paths,
                    &name,
                    project.as_deref(),
                    crate::types::GrantChange::Grant,
                )?,
                KeyAction::Revoke { name, project } => crate::key_commands::change(
                    paths,
                    &name,
                    project.as_deref(),
                    crate::types::GrantChange::Revoke,
                )?,
                KeyAction::Add {
                    projects,
                    name,
                    host,
                    port,
                    header,
                    method,
                    path,
                } => {
                    let binding = KeyBinding {
                        name,
                        host,
                        port,
                        header,
                        methods: method,
                        paths: path,
                    };
                    crate::key_commands::add(paths, &binding, &projects)?;
                }
                KeyAction::Rm { name } => keys::run_key_rm(paths, &name)?,
                KeyAction::Ls { json: true } => return crate::json_commands::keys(paths),
                KeyAction::Ls { json: false } => keys::run_key_ls(paths)?,
            }
            Ok(0)
        }
        Command::Tools {
            action: ToolsAction::Add { folders },
        } => crate::tools::add::run(paths, &folders),
        Command::Model { action } => {
            match action {
                ModelAction::Add {
                    name,
                    server,
                    address,
                    certificate,
                    model: models,
                    key,
                } => {
                    return model::run_model_add(
                        paths,
                        &name,
                        server,
                        &address,
                        &certificate,
                        &models,
                        key,
                    );
                }
                ModelAction::Rm { name } => return model::run_model_rm(paths, &name),
                ModelAction::Ls { json: true } => return crate::json_commands::models(paths),
                ModelAction::Ls { json: false } => model::run_model_ls(paths)?,
                ModelAction::Off { place, run } => {
                    control::run_model_off_command(
                        paths,
                        place.project(),
                        place.yard(),
                        run.as_ref(),
                    )?;
                }
            }
            Ok(0)
        }
        Command::Delete {
            json: true,
            place,
            instance,
            ..
        } => {
            crate::json_commands::preview(paths, place.project(), place.yard(), instance.as_deref())
        }
        Command::Delete {
            json: false,
            instance,
            force,
            dry_run,
            place,
        } => {
            delete::run_delete_command(
                paths,
                place.project.as_deref(),
                place.yard.as_ref(),
                instance.as_deref(),
                force,
                dry_run,
            )?;
            Ok(0)
        }
        Command::Setup { remove } => {
            // Ubuntu setup asks for a password. A test that only needs to know whether the
            // command went on past the WSL gate holds it here.
            #[cfg(test)]
            if tests::setup_is_held() {
                tests::setup_was_reached(remove);
                return Ok(0);
            }
            setup::run_setup_command(remove)?;
            Ok(0)
        }
        Command::InternalOffline => crate::offline::role().map(|()| 0),
        Command::InternalSupervisor { run_id, spec } => {
            let args = SupervisorRoleArgs {
                run_id: RunId::new(run_id)?,
                spec_path: spec,
            };
            let outcome = supervisor::run_supervisor_role(&args)?;
            Ok(outcome_exit_code(outcome, stderr))
        }
        Command::InternalCleanup { run_id } => {
            let run_id = RunId::new(run_id)?;
            service::run_cleanup_role(&run_id)?;
            Ok(0)
        }
        Command::InternalFilter {
            spec,
            handoff_fd,
            event_fd,
        } => {
            let args = FilterRoleArgs {
                spec_path: spec,
                handoff_fd,
                event_fd,
            };
            filter::run_filter_role(&args)?;
            Ok(0)
        }
        Command::InternalRuleCheck => supervisor::rule_check_role(),
        Command::InternalProve(planted) => Ok(prove::attempts::role(&planted)),
        Command::InternalRoute {
            spec,
            handoff_fd,
            event_fd,
        } => {
            let args = RouteRoleArgs {
                spec_path: spec,
                handoff_fd,
                event_fd,
            };
            routes::run_route_role(&args)?;
            Ok(0)
        }
        Command::InternalStarter {
            expected_env,
            own_sockets,
            command,
        } => {
            let args = StarterRoleArgs {
                expected_env,
                own_sockets,
                command,
            };
            starter::run_starter_role(&args)
        }
    }
}

/// The answer to a command that has worked. The reader may be gone.
fn say(text: &str) {
    let _ = io::stdout().write_all(text.as_bytes());
}

pub(crate) fn resolve_project_dir(project: Option<PathBuf>) -> SandyardResult<PathBuf> {
    match project {
        Some(p) => Ok(p),
        None => std::env::current_dir().map_err(|err| {
            Refusal::new(
                RefusalKind::InternalError,
                format!("Could not determine current working directory: {err}"),
            )
        }),
    }
}

pub fn parse_run_overrides(
    memory: Option<String>,
    max_processes: Option<u32>,
    cpus: Option<f64>,
    time_limit: Option<String>,
) -> SandyardResult<RunOverrides> {
    let memory_bytes = memory.as_deref().map(parse_byte_size).transpose()?;
    if let Some(0) = max_processes {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            "`--max-processes` must be greater than zero.",
        ));
    }
    if let Some(n) = max_processes
        && n < crate::rules::MIN_MAX_PROCESSES
    {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "`--max-processes` must be at least {}.",
                crate::rules::MIN_MAX_PROCESSES
            ),
        ));
    }
    let cpu_quota_percent = cpus.map(parse_cpus).transpose()?;
    let runtime_limit_secs = time_limit.as_deref().map(parse_duration_secs).transpose()?;
    Ok(RunOverrides {
        memory_bytes,
        max_processes,
        cpu_quota_percent,
        runtime_limit_secs,
    })
}

/// Parses a positive byte size such as `96M`, `3G`, or `512MiB`. The unit is required.
pub fn parse_byte_size(raw: &str) -> SandyardResult<u64> {
    parse_with_unit(raw, "A size", "3GB", |unit| match unit {
        "b" => Some(1),
        "k" | "kb" | "kib" => Some(1024),
        "m" | "mb" | "mib" => Some(1024 * 1024),
        "g" | "gb" | "gib" => Some(1024 * 1024 * 1024),
        _ => None,
    })
}

/// Parses a positive duration such as `30s`, `15m`, or `12h`. The unit is required.
pub fn parse_duration_secs(raw: &str) -> SandyardResult<u64> {
    parse_with_unit(raw, "A time", "12h", |unit| match unit {
        "s" | "sec" | "secs" => Some(1),
        "m" | "min" | "mins" => Some(60),
        "h" | "hr" | "hrs" => Some(3600),
        _ => None,
    })
}

fn parse_with_unit(
    raw: &str,
    what: &str,
    example: &str,
    factor: fn(&str) -> Option<u64>,
) -> SandyardResult<u64> {
    let text = raw.trim().to_ascii_lowercase();
    let unit = text.trim_start_matches(|c: char| c.is_ascii_digit());
    let (number, unit) = text.split_at(text.len() - unit.len());
    // Sandyard itself shows a size as `6 GiB`.
    let value = number
        .parse::<u64>()
        .ok()
        .zip(factor(unit.trim_start_matches(' ')));
    match value.and_then(|(n, factor)| n.checked_mul(factor)) {
        Some(n) if n > 0 => Ok(n),
        _ => Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "{what} needs a whole number and a unit, such as \"{example}\". \
                 It must not be zero, negative or too large: {}",
                escape_control_chars(raw, false)
            ),
        )),
    }
}

pub(crate) const CPU_MINIMUM: &str = "Give at least 0.1 processors.";

/// Turns a number of processors into a quota in percent.
pub fn parse_cpus(cpus: f64) -> SandyardResult<u32> {
    // Checked before rounding, so that 0.099 does not become the smallest value.
    if !(0.1..=1024.0).contains(&cpus) {
        if cpus > 0.0 && cpus < 0.1 {
            let why = format!("The smallest number of processors is 0.1, and {cpus} is less.");
            return Err(Refusal::new(RefusalKind::InvalidRules, why).with_hint(CPU_MINIMUM));
        }
        let why =
            format!("The number of processors must be from 0.1 to 1024, and not negative: {cpus}");
        let error = Refusal::new(RefusalKind::InvalidRules, why);
        return Err(if cpus <= 0.0 {
            error.with_hint(CPU_MINIMUM)
        } else {
            error
        });
    }
    Ok((cpus * 100.0).round() as u32)
}

/// Keep the refusal checks beside the code that will implement each command.
#[cfg(test)]
pub(crate) fn assert_not_built(args: &str) {
    let dir = tempfile::tempdir_in("target").unwrap();
    let paths = SandyardPaths::with_base(dir.path());
    // This makes the only folder there, for its lock.
    crate::upgrade::require(&paths).unwrap();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let status = run_with_args(
        std::iter::once("sandyard").chain(args.split_whitespace()),
        &paths,
        &mut out,
        &mut err,
    );
    let text = String::from_utf8(err).unwrap();
    assert_eq!(status, 69, "{args}: {text}");
    assert!(
        text.starts_with("sandyard: refused: not-built\n"),
        "{args}: {text}"
    );
    assert!(!text.contains("private-marker"));
    assert!(out.is_empty(), "{args}");
    assert_eq!(dir.path().read_dir().unwrap().count(), 1, "{args}");
    let data = paths.yards_dir.parent().unwrap();
    assert_eq!(data.read_dir().unwrap().count(), 1, "{args}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{EndReason, NonoAuditStatus, RunEnd};
    use std::cell::Cell;
    use std::fs;

    thread_local! {
        static HOLD_SETUP: Cell<bool> = const { Cell::new(false) };
        static SETUP_REACHED: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) fn setup_is_held() -> bool {
        HOLD_SETUP.get()
    }

    pub(super) fn setup_was_reached(_remove: bool) {
        SETUP_REACHED.set(true);
    }

    /// The owner can copy this command, so it must mean the same as the one that was typed.
    #[test]
    fn the_command_with_resolve_is_the_typed_one() {
        let named = |typed: &[&str]| {
            let words = ["sandyard", "run"].iter().chain(typed);
            let Command::Run {
                unattended,
                yard,
                live,
                options: run_options,
                read_only,
                env,
                detach_keys,
                preset,
                command,
                ..
            } = parse_args(words).unwrap().command
            else {
                panic!("{typed:?}");
            };
            let mut options =
                ["--memory", "", "", "", "--project", "--yard", ""].map(|n| (n, None));
            options[5].1 = yard.map(|yard| yard.to_string().into());
            options[6] = ("--detach-keys", detach_keys.map(Into::into));
            with_resolve(Typed {
                start: "sandyard run --resolve",
                run_options: &run_options,
                options,
                unattended,
                live,
                read_only,
                env: &env,
                preset,
                command: &command,
            })
        };
        assert_eq!(
            named(&[
                "--skip-key",
                "model",
                "--no-live",
                "-p",
                "4000:80",
                "-p",
                "81",
                "claude"
            ]),
            "sandyard run --resolve --no-live --skip-key model -p 4000:80 -p 81 claude"
        );
        assert_eq!(
            named(&["--no-publish", "claude"]),
            "sandyard run --resolve --no-publish claude"
        );
        assert_eq!(named(&["claude"]), "sandyard run --resolve claude");
        let chosen = YardId::new("-demo").unwrap();
        for explicit in [false, true] {
            let retry = if explicit {
                named(&["--yard=-demo", "codex"])
            } else {
                named(&["codex"])
            };
            let retry = run::resolve_in(retry, explicit.then_some(&chosen), &chosen);
            let Command::Run {
                yard,
                resolve,
                preset,
                ..
            } = parse_args(retry.split_whitespace()).unwrap().command
            else {
                panic!("{retry}")
            };
            assert_eq!(yard.as_ref(), Some(&chosen), "{retry}");
            assert_eq!(retry.matches("--yard").count(), 1, "{retry}");
            assert!(resolve);
            assert_eq!(preset, Some(PresetKind::Codex));
        }
        let retry = named(&["--yard=-demo", "--guarantee-memory", "codex"]);
        assert_eq!(
            retry,
            "sandyard run --resolve --guarantee-memory --yard=-demo codex"
        );
        parse_args(retry.split_whitespace()).unwrap();
        let retry = named(&["--skip-key=-demo", "--", "/usr/bin/true"]);
        assert_eq!(
            retry,
            "sandyard run --resolve --skip-key=-demo -- /usr/bin/true"
        );
        parse_args(retry.split_whitespace()).unwrap();
        let retry = named(&[
            "--model-server",
            "home",
            "--model=-small",
            "--",
            "/usr/bin/true",
        ]);
        assert_eq!(
            retry,
            "sandyard run --resolve --model-server home --model=-small -- /usr/bin/true"
        );
        parse_args(retry.split_whitespace()).unwrap();
        let retry = named(&[
            "--model-server=-demo",
            "--model=-small tune",
            "--",
            "/usr/bin/true",
        ]);
        assert_eq!(
            retry,
            "sandyard run --resolve --model-server=-demo --model='-small tune' -- /usr/bin/true"
        );
        let out = std::process::Command::new("/bin/sh")
            .args(["-c", &format!("printf '%s\\0' {retry}")])
            .output()
            .unwrap();
        assert!(out.status.success());
        let argv: Vec<String> = out
            .stdout
            .split(|b| *b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8(s.to_vec()).unwrap())
            .collect();
        let Command::Run { options, .. } = parse_args(argv).unwrap().command else {
            panic!("expected Run");
        };
        assert_eq!(options.model_server.as_deref(), Some("-demo"));
        assert_eq!(options.model.as_deref(), Some("-small tune"));
        assert_eq!(
            named(&["codex", "--yard", "a", "--unattended"]),
            "sandyard run --resolve --unattended --yard a codex"
        );
        assert_eq!(
            named(&["--", "sh", "-c", "echo it's $HOME;x", ""]),
            "sandyard run --resolve -- sh -c 'echo it'\\''s $HOME;x' ''"
        );
        // What was asked for stays in the command, or it would mean something else.
        assert_eq!(
            named(&[
                "--live",
                "--read-only",
                "/a b",
                "-e",
                "A=b c",
                "--read-only",
                "/c",
                "codex"
            ]),
            "sandyard run --resolve --live --read-only '/a b' --read-only /c -e 'A=b c' codex"
        );
        assert_eq!(
            named(&["--detach-keys", "ctrl-p,ctrl-q", "--yard", "a", "codex"]),
            "sandyard run --resolve --yard a --detach-keys 'ctrl-p,ctrl-q' codex"
        );
        assert_eq!(
            named(&["--read-only", "/a\u{202e}b", "codex"]),
            r"sandyard run --resolve --read-only $'/a\xe2\x80\xaeb' codex"
        );
        let long = "x".repeat(400);
        for word in ["a\nb", "a\tb", "\u{1b}[2J", "\u{202e}", &long] {
            assert_eq!(named(&["--", word]), "sandyard run --resolve -- ...");
        }
    }

    /// `setup` asks for a password, so tests/own_folders.rs does not start it.
    #[test]
    fn setup_asks_about_the_folders_and_its_removal_does_not() {
        let asks = |words: &[&str]| believes(&parse_args(words).unwrap().command);
        assert!(asks(&["sandyard", "setup"]));
        assert!(!asks(&["sandyard", "setup", "--remove"]));
    }

    fn test_paths() -> (tempfile::TempDir, SandyardPaths) {
        let dir = tempfile::tempdir().expect("create throwaway dir");
        let paths = SandyardPaths::with_base(dir.path());
        (dir, paths)
    }

    #[test]
    fn every_user_and_internal_command_parses_cleanly() {
        let cases: &[&[&str]] = &[
            &["sandyard", "run", "claude"],
            &["sandyard", "run", "codex"],
            &["sandyard", "run", "--", "echo", "hello"],
            &[
                "sandyard",
                "run",
                "--unattended",
                "--memory",
                "96M",
                "--max-processes",
                "128",
                "--cpus",
                "1.5",
                "--time-limit",
                "30s",
                "--",
                "/bin/true",
            ],
            &["sandyard", "run", "claude", "--", "-p", "hello"],
            &["sandyard", "check"],
            &["sandyard", "check", "--agent", "claude", "--json"],
            &["sandyard", "allow", "registry.npmjs.org"],
            &["sandyard", "tools", "add", "--", "/a", "/b c"],
            &["sandyard", "allow", "--global", "example.com:8443"],
            &["sandyard", "admit", ".env"],
            &["sandyard", "diff"],
            &["sandyard", "land"],
            &["sandyard", "stop"],
            &["sandyard", "log"],
            &["sandyard", "delete"],
            &["sandyard", "delete", "--force"],
            &["sandyard", "delete", "--dry-run", "--yard", "yard-1"],
            &["sandyard", "setup"],
            &["sandyard", "setup", "--remove"],
            &["sandyard", "run", "grok"],
            &["sandyard", "run", "omp"],
            &["sandyard", "run", "--live", "claude"],
            &[
                "sandyard",
                "run",
                "--read-only",
                "/a",
                "--read-only",
                "/b",
                "-e",
                "RUST_LOG=debug",
                "-eA=b",
                "--detach-keys",
                "ctrl-p,ctrl-q",
                "--",
                "true",
            ],
            &["sandyard", "deny", "example.com:8443", "--global"],
            &["sandyard", "diff", "--json"],
            &["sandyard", "result"],
            &["sandyard", "result", "--json", "--yard", "yard-1"],
            &["sandyard", "log", "--follow", "--json"],
            &["sandyard", "log", "--follow", "--run", "run-1"],
            &["sandyard", "ls"],
            &["sandyard", "ls", "--json"],
            &["sandyard", "exec", "--yard", "a", "--", "ls", "-l"],
            &["sandyard", "shell"],
            &["sandyard", "attach", "--detach-keys", "ctrl-p"],
            &["sandyard", "publish", "3000"],
            &["sandyard", "publish", "8080:3000"],
            &["sandyard", "unpublish", "3000"],
            &["sandyard", "checkpoint"],
            &["sandyard", "undo"],
            &[
                "sandyard",
                "push",
                "on",
                "--app-id",
                "7",
                "--key-file",
                "k.pem",
            ],
            &["sandyard", "push", "off"],
            &[
                "sandyard",
                "key",
                "add",
                "model",
                "--host",
                "api.example.com",
                "--header",
                "x-api-key",
                "--path",
                "/v1/",
                "--method",
                "POST",
            ],
            &["sandyard", "key", "rm", "model"],
            &["sandyard", "key", "ls"],
            &[
                "sandyard",
                "model",
                "add",
                "local",
                "--server",
                "llama-server",
                "--address",
                "127.0.0.1:8443",
                "--certificate",
                "/tmp/server.pem",
                "--model",
                "qwen2.5-coder",
                "--key",
            ],
            &["sandyard", "model", "rm", "local"],
            &["sandyard", "model", "ls"],
            &["sandyard", "model", "ls", "--json"],
            &[
                "sandyard",
                "internal-route",
                "--spec",
                "/tmp/route.json",
                "--handoff-fd",
                "3",
                "--event-fd",
                "4",
            ],
            &[
                "sandyard",
                "internal-supervisor",
                "--run-id",
                "run-1",
                "--spec",
                "/tmp/spec.json",
            ],
            &["sandyard", "internal-cleanup", "run-1"],
            &[
                "sandyard",
                "internal-filter",
                "--spec",
                "/tmp/filter.json",
                "--handoff-fd",
                "3",
                "--event-fd",
                "4",
            ],
            &[
                "sandyard",
                "internal-starter",
                "--expected-env",
                "PATH",
                "--expected-env",
                "HOME",
                "--",
                "/bin/sh",
            ],
        ];

        for argv in cases {
            parse_args(*argv).unwrap_or_else(|e| panic!("failed to parse {argv:?}: {e}"));
        }

        assert!(parse_args(["sandyard", "check", "--project", "."]).is_err());
        assert!(parse_args(["sandyard", "check", "--agent", "vim"]).is_err());
        // Each of these is a mistake of the command line, and not a command that is not built.
        for bad in [
            &["sandyard", "delete", "--json"][..],
            &["sandyard", "delete", "--instance", "id"],
            &["sandyard", "exec"],
            &["sandyard", "publish", "0"],
            &["sandyard", "publish", "70000"],
            &["sandyard", "publish", "+80"],
            &["sandyard", "publish", "1:2:3"],
            &[
                "sandyard", "key", "add", "model", "--host", "h", "--header", "x",
            ],
            &["sandyard", "key"],
            &["sandyard", "model"],
            &[
                "sandyard",
                "model",
                "add",
                "local",
                "--server",
                "llama-server",
                "--address",
                "127.0.0.1:8443",
                "--certificate",
                "/tmp/server.pem",
            ],
            // Without `--server`, and with a server that has no tables.
            &[
                "sandyard",
                "model",
                "add",
                "local",
                "--address",
                "127.0.0.1:8443",
                "--certificate",
                "/tmp/server.pem",
                "--model",
                "m",
            ],
            &[
                "sandyard",
                "model",
                "add",
                "local",
                "--server",
                "ollama",
                "--address",
                "127.0.0.1:8443",
                "--certificate",
                "/tmp/server.pem",
                "--model",
                "m",
            ],
            &["sandyard", "push"],
            &["sandyard", "ls", "--yard", "a"],
        ] {
            assert!(parse_args(bad).is_err(), "{bad:?}");
        }
    }

    /// `[HOST_PORT:]PORT`, and nothing else.
    #[test]
    fn a_port_to_publish_is_a_port_or_two() {
        let spec = |text: &str| text.parse::<PublishSpec>();
        assert_eq!(
            spec("3000"),
            Ok(PublishSpec {
                host_port: None,
                yard_port: 3000
            })
        );
        assert_eq!(
            spec("8080:3000"),
            Ok(PublishSpec {
                host_port: Some(8080),
                yard_port: 3000
            })
        );
        for bad in [
            "", ":", "1:", ":1", "0", "65536", "-1", "+1", "a", "1 ", "1:2:3", "\x1b[2J",
        ] {
            let error = spec(bad).unwrap_err();
            assert!(error.contains("is not a port"), "{bad:?}: {error}");
            assert!(!error.contains('\x1b'), "{error:?}");
        }
    }

    #[test]
    fn a_refusal_is_not_a_command_that_is_not_built() {
        // A real refusal is not "not built", and a real mistake of the command line neither.
        assert_ne!(NOT_BUILT_EXIT_CODE, REFUSAL_EXIT_CODE);
        assert_ne!(NOT_BUILT_EXIT_CODE, 0);
        let (code, _, err) = said(&["delete", "--json"]);
        assert_eq!(code, REFUSAL_EXIT_CODE, "{err}");
        assert!(
            err.starts_with("sandyard: refused: invalid-command\n"),
            "{err}"
        );
    }

    /// Every command and option whose help says "not built yet", each with a command line that
    /// uses it. Each command line must answer `not-built` today, and nothing else may say so.
    const NOT_BUILT_HELP: &[(&str, &str)] = &[];

    #[test]
    fn not_built_help_names_exactly_the_commands_that_answer_not_built() {
        use clap::CommandFactory;

        const WORDS: &str = "not built yet";
        // `prefix` is the command path, such as `key add`; empty for the program itself.
        fn walk(command: &clap::Command, prefix: &str, found: &mut Vec<String>) {
            let says = |text: Option<&clap::builder::StyledStr>| {
                text.is_some_and(|t| t.to_string().contains(WORDS))
            };
            let join = |word: &str| {
                if prefix.is_empty() {
                    word.to_string()
                } else {
                    format!("{prefix} {word}")
                }
            };
            if says(command.get_about()) || says(command.get_long_about()) {
                found.push(prefix.to_string());
            }
            for arg in command.get_arguments() {
                if says(arg.get_help()) || says(arg.get_long_help()) {
                    let name = match arg.get_long() {
                        Some(long) => format!("--{long}"),
                        None => arg.get_id().to_string(),
                    };
                    found.push(join(&name));
                }
            }
            for sub in command.get_subcommands() {
                walk(sub, &join(sub.get_name()), found);
            }
        }

        let mut found = Vec::new();
        walk(&Cli::command(), "", &mut found);
        found.sort();
        let mut expected: Vec<String> = NOT_BUILT_HELP.iter().map(|(n, _)| n.to_string()).collect();
        expected.sort();
        assert_eq!(found, expected, "help texts that say `{WORDS}`");

        // The list must also match the program: each command line answers `not-built`.
        for (_, command_line) in NOT_BUILT_HELP {
            assert_not_built(command_line);
        }
    }

    #[test]
    fn write_refusal_prints_prefix_and_returns_nonzero_exit_code() {
        assert_ne!(REFUSAL_EXIT_CODE, 0);
        let refusal = Refusal::new(RefusalKind::MissingProtection, "bubblewrap is missing.");
        let mut stderr = Vec::new();
        let code = write_refusal(&refusal, &mut stderr);
        assert_eq!(code, REFUSAL_EXIT_CODE);
        let text = String::from_utf8(stderr).unwrap();
        assert!(text.starts_with("sandyard: refused: missing-protection\n"));
        assert!(text.contains("bubblewrap is missing."));
    }

    #[test]
    fn outcome_distinguishes_started_exit_1_from_refusal() {
        let mut stderr_started = Vec::new();
        let started_exit_1 = RunOutcome::Finished(RunEnd {
            reason: EndReason::CommandExited,
            memory_cause: None,
            memory_held: None,
            memory_unwritten: None,
            exit_code: Some(1),
            signal: None,
            nono_audit: NonoAuditStatus::Intact,
            log_path: None,
            blocked_hints: Vec::new(),
        });
        assert_eq!(outcome_exit_code(started_exit_1, &mut stderr_started), 1);
        assert!(
            stderr_started.is_empty(),
            "a started command exiting 1 must not print sandyard: refused:"
        );

        let mut stderr_refused = Vec::new();
        let refused = RunOutcome::Refused(Refusal::new(
            RefusalKind::LimitsNotEnforced,
            "MemoryMax was ignored by systemd.",
        ));
        assert_eq!(
            outcome_exit_code(refused, &mut stderr_refused),
            REFUSAL_EXIT_CODE
        );
        let text = String::from_utf8(stderr_refused).unwrap();
        assert!(text.starts_with("sandyard: refused: limits-not-enforced\n"));

        for expected in [0, 42, 125] {
            let mut sink = Vec::new();
            let outcome = RunOutcome::Finished(RunEnd {
                reason: EndReason::CommandExited,
                memory_cause: None,
                memory_held: None,
                memory_unwritten: None,
                exit_code: Some(expected),
                signal: None,
                nono_audit: NonoAuditStatus::Intact,
                log_path: None,
                blocked_hints: Vec::new(),
            });
            assert_eq!(outcome_exit_code(outcome, &mut sink), expected);
            assert!(sink.is_empty());
        }
    }

    /// The exit code, the output and the error output.
    fn said(words: &[&str]) -> (i32, String, String) {
        let (_dir, paths) = test_paths();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let words = ["sandyard"].iter().chain(words);
        let code = run_with_args(words, &paths, &mut out, &mut err);
        let text = |bytes| String::from_utf8(bytes).unwrap();
        (code, text(out), text(err))
    }

    /// Shared run switches can parse in a task but still be refused before any start.
    #[test]
    fn task_help_marks_each_switch_that_task_refuses() {
        use clap::CommandFactory;

        let cli = Cli::command();
        let task = cli.find_subcommand("task").unwrap();
        let mut refused = Vec::new();
        for arg in task.get_arguments() {
            if !matches!(arg.get_action(), clap::ArgAction::SetTrue) {
                continue;
            }
            let name = arg.get_long().unwrap();
            let words = [
                "sandyard",
                "task",
                "--time-limit",
                "60s",
                &format!("--{name}"),
                "claude",
            ];
            let Command::Task(args) = parse_args(words).unwrap().command else {
                unreachable!()
            };
            if let Err(e) = args.check_cli_only() {
                assert_eq!(e.kind, RefusalKind::InvalidCommand);
                refused.push(name);
            }
            let help = arg.get_help().unwrap().to_string();
            assert_eq!(
                help.starts_with("Refused"),
                refused.contains(&name),
                "--{name}: {help}"
            );
        }
        assert_eq!(refused, ["rm"]);
        let (_, run, _) = said(&["run", "--help"]);
        assert!(run.contains("Take a new yard"), "{run}");
    }

    #[test]
    fn every_wrong_command_is_refused_and_help_and_version_are_not() {
        for words in [&["--help"][..], &["run", "--help"], &["--version"]] {
            let (code, out, err) = said(words);
            assert_eq!((code, &*err), (0, ""), "{words:?}");
            assert!(!out.is_empty());
        }
        for (words, code, reason) in [
            (
                &["run", "--max-processes", "x", "claude"][..],
                "invalid-command",
                "invalid value 'x'",
            ),
            (
                &["diff", "--quick"],
                "invalid-command",
                "unexpected argument '--quick'",
            ),
            (
                &["stop", "--yard", "../a"],
                "invalid-command",
                "has only letters, digits",
            ),
            (
                &["run", "--max-processes", "0", "claude"],
                "invalid-rules",
                "greater than zero",
            ),
            // Nothing that was typed can steer the terminal.
            (
                &["run", "--memory", "1\x1b[2J", "claude"],
                "invalid-rules",
                "\\x1b[2J",
            ),
            (
                &["land", "\x1b[2J"],
                "invalid-command",
                "unexpected argument",
            ),
        ] {
            let (exit, out, err) = said(words);
            assert_eq!((exit, &*out), (REFUSAL_EXIT_CODE, ""), "{words:?}");
            let start = format!("sandyard: refused: {code}\n");
            assert!(err.starts_with(&start) && err.contains(reason), "{err:?}");
            assert!(!err.contains('\x1b'), "{err:?}");
            if code == "invalid-command" {
                assert!(
                    err.contains("`sandyard --help` lists the commands. `sandyard COMMAND --help` lists the options of that command."),
                    "{err:?}"
                );
            }
        }
        // The bare word is a question and no mistake.
        let (code, _, err) = said(&[]);
        assert_eq!(code, REFUSAL_EXIT_CODE);
        assert!(err.contains("Usage: sandyard") && !err.contains("refused"));
    }

    /// A `-p` behind the agent that is no port was most likely meant for the agent: the refusal
    /// stays, and one sentence says where such words go, without the words themselves.
    #[test]
    fn a_refused_p_behind_an_agent_says_that_its_words_come_after_the_separator() {
        let hint = |agent: &str| {
            format!(
                "Words for the agent itself come after --, as in: sandyard run {agent} -- -p ..."
            )
        };
        for (words, agent, reason) in [
            (
                &["run", "claude", "-p", "Fix the typo"][..],
                "claude",
                "invalid value",
            ),
            (&["run", "claude", "-p"], "claude", "a value is required"),
            (&["run", "codex", "-p", "Fix it"], "codex", "invalid value"),
            (&["run", "grok", "-pFix"], "grok", "invalid value"),
            (&["run", "omp", "-p=Fix"], "omp", "invalid value"),
            (
                &["run", "claude", "-p", "--memory", "3G"],
                "claude",
                "a value is required",
            ),
            (
                &["run", "-e", "A=1", "claude", "-p", "x"],
                "claude",
                "invalid value",
            ),
            // The `-p` that is refused counts, also when one before it is good.
            (
                &["run", "-p", "3000", "claude", "-p", "x"],
                "claude",
                "invalid value",
            ),
            (
                &["run", "claude", "-p", "3000", "-p", "x"],
                "claude",
                "invalid value",
            ),
            (
                &["run", "claude", "--publish", "3000", "-p", "x"],
                "claude",
                "invalid value",
            ),
        ] {
            let (exit, out, err) = said(words);
            assert_eq!((exit, &*out), (REFUSAL_EXIT_CODE, ""), "{words:?}");
            assert!(
                err.starts_with("sandyard: refused: invalid-command\n") && err.contains(reason),
                "{err:?}"
            );
            assert!(
                err.ends_with(&format!("\n{}\n", hint(agent))),
                "{words:?}: {err:?}"
            );
            assert!(!hint(agent).contains("Fix"));
        }
        // No agent, `--publish` written out, `-p` before the agent or the refused one before it,
        // another command, or the short message of `--dry-run`: no such sentence.
        for words in [
            &["run", "-p", "x", "--", "true"][..],
            &["run", "-p"],
            &["run", "-e", "claude", "-p", "x"],
            &["run", "claude", "--publish", "x"],
            &["run", "claude", "--publish=x"],
            &["run", "claude", "--publish"],
            &["run", "-p", "x", "claude"],
            &["run", "-p", "x", "claude", "-p", "y"],
            &["run", "claude", "--publish", "x", "-p", "y"],
            &["run", "claude", "-p", "3000", "--publish", "x"],
            &["publish", "x"],
            &["publish", "-p", "x"],
            &["run", "--dry-run", "claude", "-p", "x"],
            &["run", "claude", "--dry-run", "-p"],
        ] {
            let (exit, out, err) = said(words);
            assert_eq!((exit, &*out), (REFUSAL_EXIT_CODE, ""), "{words:?}");
            assert!(
                err.starts_with("sandyard: refused: invalid-command\n"),
                "{words:?}: {err:?}"
            );
            assert!(!err.contains("come after"), "{words:?}: {err:?}");
        }
        // Sandyard never guesses: a port is still a port.
        let Command::Run {
            preset, options, ..
        } = parse_args(["sandyard", "run", "claude", "-p", "3000"])
            .unwrap()
            .command
        else {
            panic!("not a run");
        };
        assert_eq!(preset, Some(PresetKind::Claude));
        assert_eq!(options.publish, ["3000".parse::<PublishSpec>().unwrap()]);
    }

    /// The value of another option is no agent, also when it has the name of one.
    #[test]
    fn a_value_with_the_name_of_an_agent_is_no_agent() {
        for option in ["--yard", "--project", "--memory", "--detach-keys", "-e"] {
            let (exit, _, err) = said(&["run", option, "claude", "-p", "x"]);
            assert_eq!(exit, REFUSAL_EXIT_CODE, "{option}: {err}");
            assert!(err.contains("--publish"), "{option}: {err}");
            assert!(!err.contains("come after"), "{option}: {err}");
            // The control: behind that value stands an agent.
            let (_, _, err) = said(&["run", option, "claude", "codex", "-p", "x"]);
            assert!(err.contains("sandyard run codex -- -p"), "{option}: {err}");
        }
    }

    /// `prune.` is no command of Sandyard.
    #[test]
    fn an_unreadable_prune_names_the_list_without_a_stop_behind_it() {
        let (code, _, err) = said(&["prune", "--no-such-option"]);
        assert_eq!(code, crate::prune::USAGE_EXIT_CODE, "{err}");
        assert!(err.contains("To see the list: `sandyard prune`."), "{err}");
    }

    #[test]
    fn dry_run_with_yes_and_global_with_a_place_are_refused_at_parse() {
        for words in [
            &["sandyard", "prune", "--dry-run", "--yes"][..],
            &[
                "sandyard",
                "allow",
                "example.com",
                "--global",
                "--yard",
                "yard-1",
            ],
            &[
                "sandyard",
                "allow",
                "example.com",
                "--global",
                "--project",
                ".",
            ],
            &[
                "sandyard",
                "deny",
                "example.com",
                "--global",
                "--yard",
                "yard-1",
            ],
            &[
                "sandyard",
                "deny",
                "example.com",
                "--global",
                "--project",
                ".",
            ],
        ] {
            assert!(parse_args(words).is_err(), "{words:?}");
        }
        let (code, out, err) = said(&["prune", "--dry-run", "--yes", "abc"]);
        assert_eq!((code, &*out), (crate::prune::USAGE_EXIT_CODE, ""), "{err}");
        assert!(
            err.contains("--dry-run and --yes do not go together") && !err.contains("Usage:"),
            "{err}"
        );
        let (code, out, err) = said(&["prune", "--dry-run", "--yes"]);
        assert_eq!((code, &*out), (crate::prune::USAGE_EXIT_CODE, ""), "{err}");
        assert!(
            err.starts_with("sandyard: refused: invalid-command\n"),
            "{err}"
        );
        assert!(err.contains("--dry-run") && err.contains("--yes"), "{err}");
        for words in [
            &["allow", "example.com", "--global", "--yard", "yard-1"][..],
            &["deny", "example.com", "--global", "--yard", "yard-1"],
        ] {
            let (code, out, err) = said(words);
            assert_eq!((code, &*out), (REFUSAL_EXIT_CODE, ""), "{words:?}: {err}");
            assert!(
                err.starts_with("sandyard: refused: invalid-command\n"),
                "{words:?}: {err}"
            );
            assert!(err.contains("--global") && err.contains("--yard"), "{err}");
        }
    }

    #[test]
    fn the_version_names_the_source_when_the_build_knows_it() {
        let number = env!("CARGO_PKG_VERSION");
        let suffix = if cfg!(feature = "model-trial") {
            ", trial build"
        } else {
            ""
        };
        assert_eq!(
            version_of(None),
            format!("{number} (source unknown{suffix})")
        );
        assert_eq!(
            version_of(Some("")),
            format!("{number} (source unknown{suffix})")
        );
        assert_eq!(
            version_of(Some("0123456789ab, changed")),
            format!("{number} (source 0123456789ab, changed{suffix})")
        );
        assert_eq!(said(&["--version"]).1, format!("sandyard {}\n", version()));
    }

    /// The same two options mean the same everywhere.
    #[test]
    fn every_command_about_a_yard_takes_it_in_the_same_way() {
        let (_, all, _) = said(&["sync", "--help"]);
        let line = |text: &str, name: &str| {
            let line = text.lines().find(|line| line.contains(name)).unwrap();
            let (_, meaning) = line.split_once("> ").unwrap();
            meaning.trim().to_owned()
        };
        for word in [
            "sync",
            "allow",
            "admit",
            "diff",
            "result",
            "land",
            "stop",
            "log",
            "delete",
            "exec",
            "shell",
            "attach",
            "publish",
            "unpublish",
            "checkpoint",
            "undo",
        ] {
            let (_, help, _) = said(&[word, "--help"]);
            for name in ["--project <FOLDER>", "--yard <NAME>"] {
                assert_eq!(line(&help, name), line(&all, name), "{word}");
            }
        }
        let (_, deny, _) = said(&["deny", "--help"]);
        assert_eq!(
            line(&deny, "--project <FOLDER>"),
            line(&all, "--project <FOLDER>")
        );
        assert_eq!(
            line(&deny, "--yard <NAME>"),
            "The name of the yard. Without it, the denial is for the whole project, also when the project has several yards"
        );
        let (_, run, _) = said(&["run", "--help"]);
        assert_eq!(
            line(&run, "--project <FOLDER>"),
            line(&all, "--project <FOLDER>")
        );
        assert_eq!(
            line(&run, "--yard <NAME>"),
            "The name of the yard. Selects that yard, or makes it if it is missing, also when the project has none or one. Not with `--rm`"
        );
        for words in [
            &["approve", "--help"][..],
            &["push", "grant", "--help"],
            &["push", "revoke", "--help"],
            &["key", "grant", "--help"],
            &["key", "revoke", "--help"],
            &["key", "add", "--help"],
        ] {
            let (_, help, _) = said(words);
            assert!(help.contains("--project <FOLDER>"), "{words:?}: {help}");
            assert!(!help.contains("--project <DIR>"), "{words:?}: {help}");
        }
    }

    #[test]
    fn a_mistyped_command_names_help() {
        let (exit, out, err) = said(&["diff", "--quick"]);
        assert_eq!((exit, &*out), (REFUSAL_EXIT_CODE, ""));
        assert_eq!(
            err,
            "sandyard: refused: invalid-command\nunexpected argument '--quick' found\n\nUsage: sandyard diff [OPTIONS]\n\nFor more information, try '--help'.\n`sandyard --help` lists the commands. `sandyard COMMAND --help` lists the options of that command.\n"
        );
    }

    #[test]
    fn byte_size_and_duration_parsers_reject_invalid_values() {
        assert_eq!(parse_byte_size("96M").unwrap(), 96 * 1024 * 1024);
        assert_eq!(parse_byte_size("3G").unwrap(), 3 * 1024 * 1024 * 1024);
        assert_eq!(parse_byte_size("268435456B").unwrap(), 256 * 1024 * 1024);
        for bad in [
            "",
            "M",
            "0",
            "0M",
            "12X",
            "268435456",
            "-1G",
            "+1G",
            "1.5G",
            "17179869184G",
        ] {
            assert!(parse_byte_size(bad).is_err(), "{bad:?} must be refused");
        }

        assert_eq!(parse_duration_secs("30s").unwrap(), 30);
        assert_eq!(parse_duration_secs("12h").unwrap(), 12 * 3600);
        for bad in ["", "h", "0s", "12", "5d", "-1h", "18446744073709551615h"] {
            assert!(parse_duration_secs(bad).is_err(), "{bad:?} must be refused");
        }

        assert_eq!(parse_cpus(0.1).unwrap(), 10);
        assert_eq!(parse_cpus(1.5).unwrap(), 150);
        assert_eq!(parse_cpus(1024.0).unwrap(), 102_400);
        for bad in [0.0, -1.0, 1024.1, f64::NAN, f64::INFINITY] {
            let refusal = parse_cpus(bad).unwrap_err();
            assert!(refusal.message.contains("from 0.1 to 1024"), "{refusal:?}");
        }
        for small in [0.005, 0.01, 0.09, 0.0999] {
            let refusal = parse_cpus(small).unwrap_err();
            let words = format!("The smallest number of processors is 0.1, and {small} is less.");
            assert_eq!(refusal.message, words);
        }
    }

    /// The command line refuses what the rules file refuses, for every limit it can set.
    #[test]
    fn run_limits_need_the_same_units_as_the_rules_file() {
        let (_tmp, paths) = test_paths();
        for (option, value) in [
            ("--memory", "268435456"),
            ("--time-limit", "12"),
            ("--cpus", "0.09"),
        ] {
            let mut stderr = Vec::new();
            let argv = ["sandyard", "run", option, value, "--", "true"];
            let code = run_with_args(argv, &paths, &mut Vec::new(), &mut stderr);
            let text = String::from_utf8(stderr).unwrap();
            assert_eq!(code, REFUSAL_EXIT_CODE);
            assert!(
                text.starts_with("sandyard: refused: invalid-rules\n"),
                "{option} {value}: {text}"
            );
        }
        let good = parse_run_overrides(
            Some("256MB".to_owned()),
            None,
            Some(0.1),
            Some("12h".to_owned()),
        );
        assert_eq!(good.unwrap().memory_bytes, Some(256 * 1024 * 1024));
    }

    #[test]
    fn max_processes_below_sixty_four_is_refused_at_the_option() {
        let zero = parse_run_overrides(None, Some(0), None, None).unwrap_err();
        assert_eq!(zero.kind, RefusalKind::InvalidRules);
        assert!(
            zero.message.contains("greater than zero"),
            "{}",
            zero.message
        );
        for n in [1, 63] {
            let refused = parse_run_overrides(None, Some(n), None, None).unwrap_err();
            assert_eq!(refused.kind, RefusalKind::InvalidRules, "{n}");
            assert!(
                refused.message.contains("at least 64"),
                "{n}: {}",
                refused.message
            );
        }
        let kept = parse_run_overrides(None, Some(64), None, None).unwrap();
        assert_eq!(kept.max_processes, Some(64));
        let (code, out, err) = said(&["run", "--max-processes", "1", "claude"]);
        assert_eq!((code, &*out), (REFUSAL_EXIT_CODE, ""), "{err}");
        assert!(
            err.starts_with("sandyard: refused: invalid-rules\n") && err.contains("at least 64"),
            "{err}"
        );
        let (code, _, err) = said(&["run", "--max-processes", "0", "claude"]);
        assert_eq!(code, REFUSAL_EXIT_CODE);
        assert!(err.contains("greater than zero"), "{err}");
    }

    fn snapshot_files(root: &std::path::Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
        fn walk(
            root: &std::path::Path,
            dir: &std::path::Path,
            out: &mut std::collections::BTreeMap<PathBuf, Vec<u8>>,
        ) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(root, &path, out);
                } else if let Ok(bytes) = std::fs::read(&path) {
                    out.insert(path.strip_prefix(root).unwrap_or(&path).to_owned(), bytes);
                }
            }
        }
        let mut out = std::collections::BTreeMap::new();
        walk(root, root, &mut out);
        out
    }

    #[test]
    fn allow_until_stop_wrong_forms_are_refused_and_write_nothing() {
        // Every wrong form, one at a time: the command line refuses it, and the
        // rules folder is the same byte for byte.
        let (dir, paths) = test_paths();
        let root = dir.path().to_owned();
        let before = snapshot_files(&root);
        let cases: &[(&[&str], &str)] = &[
            // No `--run`.
            (
                &["allow", "--until-stop", "shop.example:443"][..],
                "invalid-command",
            ),
            // No `--until-stop`.
            (
                &["allow", "--run", "run-1", "shop.example:443"][..],
                "invalid-command",
            ),
            // Two servers.
            (
                &[
                    "allow",
                    "--until-stop",
                    "--run",
                    "run-1",
                    "shop.example:443",
                    "other.example:443",
                ][..],
                "invalid-command",
            ),
            // No port: 443 must be written out.
            (
                &["allow", "--until-stop", "--run", "run-1", "shop.example"][..],
                "invalid-rules",
            ),
            // No name.
            (
                &["allow", "--until-stop", "--run", "run-1", ":443"][..],
                "invalid-rules",
            ),
            // `--global`, `--project`, `--yard`.
            (
                &[
                    "allow",
                    "--until-stop",
                    "--run",
                    "run-1",
                    "--global",
                    "shop.example:443",
                ][..],
                "invalid-command",
            ),
            (
                &[
                    "allow",
                    "--until-stop",
                    "--run",
                    "run-1",
                    "--project",
                    ".",
                    "shop.example:443",
                ][..],
                "invalid-command",
            ),
            (
                &[
                    "allow",
                    "--until-stop",
                    "--run",
                    "run-1",
                    "--yard",
                    "a",
                    "shop.example:443",
                ][..],
                "invalid-command",
            ),
            // A bad ID: no shortened ID, no yard name, no "newest".
            (
                &["allow", "--until-stop", "--run", "../a", "shop.example:443"][..],
                "invalid-command",
            ),
            // Two `--run`.
            (
                &[
                    "allow",
                    "--until-stop",
                    "--run",
                    "run-1",
                    "--run",
                    "run-2",
                    "shop.example:443",
                ][..],
                "invalid-command",
            ),
            // The ordinary checks, with the same codes: port 80, a wildcard, an address.
            (
                &["allow", "--until-stop", "--run", "run-1", "shop.example:80"][..],
                "invalid-rules",
            ),
            (
                &[
                    "allow",
                    "--until-stop",
                    "--run",
                    "run-1",
                    "*.shop.example:443",
                ][..],
                "invalid-rules",
            ),
            (
                &["allow", "--until-stop", "--run", "run-1", "127.0.0.1:443"][..],
                "invalid-rules",
            ),
        ];
        for (words, code) in cases {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let argv = ["sandyard"].iter().chain(words.iter());
            let exit = run_with_args(argv, &paths, &mut out, &mut err);
            let text = String::from_utf8(err).unwrap();
            assert_eq!(
                (exit, out.as_slice()),
                (REFUSAL_EXIT_CODE, &[] as &[u8]),
                "{words:?}: {text}"
            );
            assert!(
                text.starts_with(&format!("sandyard: refused: {code}\n")),
                "{words:?}: {text}"
            );
            assert_eq!(
                snapshot_files(&root),
                before,
                "{words:?} changed the rules folder"
            );
        }
        // The no-port refusal says the port must be written out.
        let (_, _, err) = said(&["allow", "--until-stop", "--run", "run-1", "shop.example"]);
        assert!(err.contains("port must be written out"), "{err}");
    }

    #[test]
    fn allow_until_stop_parses_a_well_formed_command_and_is_shown() {
        let cli = parse_args([
            "sandyard",
            "allow",
            "--until-stop",
            "--run",
            "run-1",
            "shop.example:443",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Allow {
                until_stop: true,
                run: Some(_),
                ..
            }
        ));
        let (_, help, _) = said(&["allow", "--help"]);
        assert!(help.contains("--until-stop"), "{help}");
        assert!(help.contains("--run <NAME>"), "{help}");
    }

    #[test]
    fn allow_until_stop_without_a_running_run_names_the_id_and_writes_nothing() {
        let (dir, paths) = test_paths();
        let root = dir.path().to_owned();
        let before = snapshot_files(&root);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let exit = run_with_args(
            [
                "sandyard",
                "allow",
                "--until-stop",
                "--run",
                "run-1",
                "shop.example:443",
            ],
            &paths,
            &mut out,
            &mut err,
        );
        let text = String::from_utf8(err).unwrap();
        assert_eq!((exit, out.as_slice()), (REFUSAL_EXIT_CODE, &[] as &[u8]));
        assert!(
            text.starts_with("sandyard: refused: yard-stopped\n") && text.contains("run-1"),
            "{text}"
        );
        assert!(text.contains("No run with ID run-1 is running"), "{text}");
        assert_eq!(snapshot_files(&root), before);
    }

    const WSL_SENTENCE: &str = "Sandyard does not support Linux inside Windows (WSL 2).";

    fn write_signs(dir: &Path, osrelease: &str, version: &str) -> (PathBuf, PathBuf) {
        let osrelease_path = dir.join("osrelease");
        let version_path = dir.join("version");
        fs::write(&osrelease_path, osrelease).unwrap();
        fs::write(&version_path, version).unwrap();
        (osrelease_path, version_path)
    }

    fn wsl_signs(dir: &Path) -> (PathBuf, PathBuf) {
        write_signs(
            dir,
            "6.6.87.2-microsoft-standard-WSL2\n",
            "Linux version 6.6.87.2-microsoft-standard-WSL2 (oe-user@oe-host)\n",
        )
    }

    fn linux_signs(dir: &Path) -> (PathBuf, PathBuf) {
        write_signs(
            dir,
            "6.8.0-51-generic\n",
            "Linux version 6.8.0-51-generic (buildd@lcy02-amd64-051)\n",
        )
    }

    fn hold_setup<R>(f: impl FnOnce() -> R) -> (R, bool) {
        HOLD_SETUP.set(true);
        SETUP_REACHED.set(false);
        let result = f();
        let reached = SETUP_REACHED.get();
        HOLD_SETUP.set(false);
        SETUP_REACHED.set(false);
        (result, reached)
    }

    fn said_on(
        words: &[&str],
        paths: &SandyardPaths,
        signs: (&Path, &Path),
    ) -> (i32, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let argv = ["sandyard"].iter().chain(words);
        let code = run_with_args_on(argv, paths, &mut out, &mut err, signs);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    fn refused_as_wsl(code: i32, out: &str, err: &str, words: &[&str]) {
        assert_eq!(code, REFUSAL_EXIT_CODE, "{words:?}: {err}");
        assert!(
            err.starts_with("sandyard: refused: unsupported-system\n"),
            "{words:?}: {err}"
        );
        assert!(err.contains(WSL_SENTENCE), "{words:?}: {err}");
        assert!(out.is_empty(), "{words:?}: {out}");
        assert!(!err.contains("password"), "{words:?}: {err}");
        assert!(!err.contains("sudo"), "{words:?}: {err}");
    }

    #[test]
    fn wsl_refuses_check_and_prove_at_once() {
        for words in [["check"], ["prove"]] {
            let (dir, paths) = test_paths();
            let signs_dir = dir.path().join("signs");
            fs::create_dir(&signs_dir).unwrap();
            let (osrelease, version) = wsl_signs(&signs_dir);
            let before = snapshot_files(dir.path());
            let (code, out, err) = said_on(&words, &paths, (&osrelease, &version));
            refused_as_wsl(code, &out, &err, &words);
            // `prove` says each of its steps, and it has not come to the first one.
            assert!(!err.contains("1 of "), "{words:?}: {err}");
            assert_eq!(snapshot_files(dir.path()), before);
            assert!(!paths.logs_dir.exists());
        }
    }

    #[test]
    fn wsl_refuses_check_json_and_prove_json_at_once() {
        for words in [["check", "--json"], ["prove", "--json"]] {
            let (dir, paths) = test_paths();
            let signs_dir = dir.path().join("signs");
            fs::create_dir(&signs_dir).unwrap();
            let (osrelease, version) = wsl_signs(&signs_dir);
            let before = snapshot_files(dir.path());
            let (code, out, err) = said_on(&words, &paths, (&osrelease, &version));
            assert_eq!(code, REFUSAL_EXIT_CODE, "{words:?}: {err}");
            assert!(
                err.starts_with("sandyard: refused: unsupported-system\n"),
                "{words:?}: {err}"
            );
            assert!(err.contains(WSL_SENTENCE), "{words:?}: {err}");
            assert!(!err.contains("1 of "), "{words:?}: {err}");
            let report: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(report["schema_version"], 1);
            assert!(report["data"].is_null(), "{out}");
            assert_eq!(report["error"]["code"], "unsupported-system");
            assert_eq!(report["error"]["message"], WSL_SENTENCE);
            assert_eq!(snapshot_files(dir.path()), before);
            assert!(!paths.logs_dir.exists());
        }
    }

    #[test]
    fn wsl_refuses_valid_task_with_not_started_report_and_keeps_rm_as_cli_error() {
        let (dir, paths) = test_paths();
        let signs_dir = dir.path().join("signs");
        fs::create_dir(&signs_dir).unwrap();
        let (osrelease, version) = wsl_signs(&signs_dir);
        let before = snapshot_files(dir.path());
        let (code, out, err) = said_on(
            &["task", "--time-limit", "60s", "--", "/usr/bin/true"],
            &paths,
            (&osrelease, &version),
        );
        assert_eq!(code, 12, "{out}{err}");
        assert_eq!(
            err,
            "sandyard: refused: unsupported-system\n\
             To see why, use `sandyard run --dry-run` with the same arguments.\n"
        );
        let report: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(report["schema_version"], 1);
        assert_eq!(report["end"], "not-started");
        assert_eq!(snapshot_files(dir.path()), before);

        // Following the hint with the same arguments names WSL as the reason.
        let preview = [
            "run",
            "--dry-run",
            "--time-limit",
            "60s",
            "--",
            "/usr/bin/true",
        ];
        let (code, out, err) = said_on(&preview, &paths, (&osrelease, &version));
        refused_as_wsl(code, &out, &err, &preview);
        assert_eq!(snapshot_files(dir.path()), before);

        let (code, out, err) = said_on(
            &[
                "task",
                "--time-limit",
                "60s",
                "--cpus",
                "0.05",
                "--",
                "/bin/true",
            ],
            &paths,
            (&osrelease, &version),
        );
        assert_eq!(code, 12, "{out}{err}");
        assert!(err.starts_with("sandyard: refused: invalid-rules\n"));
        let report: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(report["end"], "not-started");
        assert_eq!(snapshot_files(dir.path()), before);

        // `--rm` stays an ordinary CLI refusal with no JSON report.
        let (code, out, err) = said_on(
            &["task", "--time-limit", "60s", "--rm", "--", "/usr/bin/true"],
            &paths,
            (&osrelease, &version),
        );
        assert_eq!(code, REFUSAL_EXIT_CODE, "{out}{err}");
        assert!(out.is_empty(), "{out:?}");
        assert!(err.contains("--rm"), "{err:?}");
    }

    #[test]
    fn wsl_refuses_setup_at_once() {
        let (dir, paths) = test_paths();
        let signs_dir = dir.path().join("signs");
        fs::create_dir(&signs_dir).unwrap();
        let (osrelease, version) = wsl_signs(&signs_dir);
        let before = snapshot_files(dir.path());
        let words = ["setup"];
        let ((code, out, err), reached) =
            hold_setup(|| said_on(&words, &paths, (&osrelease, &version)));
        refused_as_wsl(code, &out, &err, &words);
        assert!(!reached, "setup asked or started");
        assert_eq!(snapshot_files(dir.path()), before);
    }

    #[test]
    fn wsl_refuses_run_at_once() {
        let (dir, paths) = test_paths();
        let signs_dir = dir.path().join("signs");
        fs::create_dir(&signs_dir).unwrap();
        let project = dir.path().join("project");
        fs::create_dir(&project).unwrap();
        let (osrelease, version) = wsl_signs(&signs_dir);
        let before = snapshot_files(dir.path());
        let project_word = project.to_str().unwrap();
        let words = ["run", "--project", project_word, "--", "/bin/true"];
        let (code, out, err) = said_on(&words, &paths, (&osrelease, &version));
        refused_as_wsl(code, &out, &err, &words);
        assert_eq!(snapshot_files(dir.path()), before);
        assert!(!paths.yards_dir.exists());
        assert!(!paths.runtime_dir.exists());
    }

    #[test]
    fn wsl_refuses_preview_at_once() {
        let (dir, paths) = test_paths();
        let signs_dir = dir.path().join("signs");
        fs::create_dir(&signs_dir).unwrap();
        let project = dir.path().join("project");
        fs::create_dir(&project).unwrap();
        let (osrelease, version) = wsl_signs(&signs_dir);
        let before = snapshot_files(dir.path());
        let project_word = project.to_str().unwrap();
        let words = [
            "run",
            "--dry-run",
            "--project",
            project_word,
            "--",
            "/bin/true",
        ];
        let (code, out, err) = said_on(&words, &paths, (&osrelease, &version));
        refused_as_wsl(code, &out, &err, &words);
        assert_eq!(snapshot_files(dir.path()), before);
        assert!(!paths.yards_dir.exists());
    }

    #[test]
    fn wsl_lets_setup_remove_and_ls_go_on() {
        let (dir, paths) = test_paths();
        let signs_dir = dir.path().join("signs");
        fs::create_dir(&signs_dir).unwrap();
        let (osrelease, version) = wsl_signs(&signs_dir);
        let signs = (osrelease.as_path(), version.as_path());

        let ((code, out, err), reached) =
            hold_setup(|| said_on(&["setup", "--remove"], &paths, signs));
        assert!(reached, "setup --remove did not go on: {err}");
        assert_ne!(code, REFUSAL_EXIT_CODE, "{err}");
        assert!(!err.contains("unsupported-system"), "{err}");
        assert!(!err.contains(WSL_SENTENCE), "{err}");
        assert!(out.is_empty(), "{out}");

        let (code, _out, err) = said_on(&["ls"], &paths, signs);
        assert_eq!(code, 0, "{err}");
        assert!(!err.contains("unsupported-system"), "{err}");
        assert!(!err.contains(WSL_SENTENCE), "{err}");
    }

    #[test]
    fn ordinary_linux_lets_the_refused_commands_go_on() {
        let (dir, paths) = test_paths();
        let signs_dir = dir.path().join("signs");
        fs::create_dir(&signs_dir).unwrap();
        let project = dir.path().join("project");
        fs::create_dir(&project).unwrap();
        let (osrelease, version) = linux_signs(&signs_dir);
        let signs = (osrelease.as_path(), version.as_path());
        let project_word = project.to_str().unwrap();

        assert!(!paths.logs_dir.exists());
        let (_code, _out, err) = said_on(&["check"], &paths, signs);
        assert!(!err.contains("unsupported-system"), "check: {err}");
        assert!(!err.contains(WSL_SENTENCE), "check: {err}");
        assert!(paths.logs_dir.exists(), "check did not go on: {err}");

        fs::remove_dir_all(&paths.logs_dir).unwrap();
        assert!(!paths.logs_dir.exists());
        let (_code, _out, err) = said_on(&["check", "--json"], &paths, signs);
        assert!(!err.contains("unsupported-system"), "check --json: {err}");
        assert!(!err.contains(WSL_SENTENCE), "check --json: {err}");
        assert!(paths.logs_dir.exists(), "check --json did not go on: {err}");

        for words in [
            &["run", "--project", project_word, "--", "/bin/true"][..],
            &[
                "run",
                "--dry-run",
                "--project",
                project_word,
                "--",
                "/bin/true",
            ],
        ] {
            let (code, _out, err) = said_on(words, &paths, signs);
            assert_eq!(code, REFUSAL_EXIT_CODE, "{words:?}: {err}");
            assert!(
                err.starts_with("sandyard: refused: not-a-git-repository\n"),
                "{words:?}: {err}"
            );
            assert!(!err.contains("unsupported-system"), "{words:?}: {err}");
            assert!(!err.contains(WSL_SENTENCE), "{words:?}: {err}");
        }

        let ((_code, _out, err), reached) = hold_setup(|| said_on(&["setup"], &paths, signs));
        assert!(reached, "setup did not go on: {err}");
        assert!(!err.contains("unsupported-system"), "{err}");
        assert!(!err.contains(WSL_SENTENCE), "{err}");
    }

    /// An option or a word of the agent's own behind its name, without `--`, is refused with the
    /// hint that such words come after `--`. The controls: the same mistakes before the agent, or
    /// with no agent, get the usual hint, and the same words after `--` are no mistake.
    #[test]
    fn words_of_an_agent_behind_its_name_say_that_they_come_after_the_separator() {
        let after = |agent: &str| {
            format!("Words for the agent itself come after --, as in: sandyard run {agent} -- ...")
        };
        for (words, agent) in [
            (&["run", "claude", "--model", "sonnet"][..], "claude"),
            (&["run", "claude", "--continue"], "claude"),
            (&["run", "claude", "Fix the typo"], "claude"),
            (&["run", "--memory", "3G", "codex", "--full-auto"], "codex"),
            (&["run", "-e", "A=1", "grok", "resume"], "grok"),
            (&["run", "claude", "--permission-mode=plan"], "claude"),
            (&["run", "claude", "--model=sonnet"], "claude"),
        ] {
            let (code, _out, err) = said(words);
            assert_eq!(code, REFUSAL_EXIT_CODE, "{words:?}: {err}");
            assert!(err.contains(&after(agent)), "{words:?}: {err}");
            // No other advice of the parser beside it, such as a similar option or its usage.
            for other in ["tip:", "Usage:", "--rm", "--help'"] {
                assert!(!err.contains(other), "{words:?}: {err}");
            }
            let word = words[words.iter().position(|w| *w == agent).unwrap() + 1];
            let word = word.split('=').next().unwrap();
            assert!(err.contains(&format!("`{word}`")), "{words:?}: {err}");
        }
        for words in [
            &["run", "--continue", "claude"][..],
            &["run", "--model", "sonnet", "claude"],
            &["run", "--continue", "--", "/usr/bin/true"],
            &["ls", "--continue"],
        ] {
            let (code, _out, err) = said(words);
            assert_eq!(code, REFUSAL_EXIT_CODE, "{words:?}: {err}");
            assert!(!err.contains("come after --"), "{words:?}: {err}");
            assert!(
                err.contains("`sandyard --help` lists the commands."),
                "{words:?}: {err}"
            );
        }
    }

    #[test]
    fn diff_json_keeps_throwaway_notice_like_result_json() {
        use std::os::unix::fs::PermissionsExt;

        let (dir, paths) = test_paths();
        let signs_dir = dir.path().join("signs");
        fs::create_dir(&signs_dir).unwrap();
        let (osrelease, version) = linux_signs(&signs_dir);
        let signs = (osrelease.as_path(), version.as_path());

        let non_git = dir.path().join("not-a-repo");
        fs::create_dir(&non_git).unwrap();
        let non_git_word = non_git.to_str().unwrap();

        let yard = YardId::new("yard-lost").unwrap();
        let run = RunId::new("run-lost-notice").unwrap();
        let yard_dir = paths.yard_dir(&yard);
        crate::folders::ensure_private_dir(&paths.yards_dir).unwrap();
        crate::folders::ensure_private_dir(&yard_dir).unwrap();
        let lock_path = yard_dir.join(".lock");
        let lock_file = fs::File::create(&lock_path).unwrap();
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).unwrap();
        let lock_id = crate::folders::inode(&lock_file).unwrap();
        drop(lock_file);

        let mut writer = crate::log::open_run_log(&paths, &run).unwrap();
        crate::log::record_event(
            &mut writer,
            crate::types::LogEvent::Start {
                time: crate::types::Timestamp::from_unix_ms(1_000),
                run_id: run.clone(),
                yard: yard.clone(),
                preset: None,
                version: "0.10.0".into(),
                allowed_servers: vec![],
                limits: crate::types::YardLimits::default(),
                worktree_id: None,
                shared_cpu_quota_percent: None,
                rules_checksum: "0".repeat(64),
            },
        )
        .unwrap();
        drop(writer);
        crate::log::finish_run_log(
            &paths,
            &run,
            crate::types::EndReason::CommandExited,
            Some(0),
        )
        .unwrap();

        let throwaway = paths.logs_dir.parent().unwrap().join("throwaway");
        crate::folders::ensure_private_dir(&throwaway).unwrap();
        let note_path = throwaway.join(format!("{run}.json"));
        let note = serde_json::json!({
            "run": run.as_str(),
            "yard": yard.as_str(),
            "lock": [lock_id.0, lock_id.1],
            "project": non_git,
            "place": {"project": null, "yard": null, "agent": null, "json": false},
        });
        fs::write(&note_path, serde_json::to_vec(&note).unwrap()).unwrap();
        fs::set_permissions(&note_path, fs::Permissions::from_mode(0o600)).unwrap();

        // Positive control: `result --json` uses `clean_up_quietly` and preserves the notice.
        let _ = said_on(
            &["result", "--json", "--project", non_git_word],
            &paths,
            signs,
        );
        assert!(
            note_path.exists(),
            "positive control: result --json must preserve throwaway notice"
        );

        // `diff --json` is for a program and must not consume the owner's one-time notice.
        let _ = said_on(
            &["diff", "--json", "--project", non_git_word],
            &paths,
            signs,
        );
        assert!(
            note_path.exists(),
            "diff --json consumed and deleted the owner's one-time throwaway notice"
        );

        // Interactive `diff` (without `--json`) still delivers and removes the one-time notice.
        let _ = said_on(&["diff", "--project", non_git_word], &paths, signs);
        assert!(
            !note_path.exists(),
            "interactive diff must still deliver and clear the one-time throwaway notice"
        );
    }

    #[test]
    fn prune_json_refusal_reports_storage_full_once_and_keeps_exit_code_and_quiet_pipe() {
        struct FailingWriter {
            kind: std::io::ErrorKind,
            limit: usize,
            buf: Vec<u8>,
        }
        impl Write for FailingWriter {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                let room = self.limit.saturating_sub(self.buf.len());
                if room == 0 {
                    return Err(std::io::Error::from(self.kind));
                }
                let n = room.min(data.len());
                self.buf.extend_from_slice(&data[..n]);
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::Error::from(self.kind))
            }
        }

        let (_dir, paths) = test_paths();
        let argv = ["sandyard", "prune", "--json", "--yes", "not-a-token"];

        // 1. StorageFull mid-JSON keeps exit code 2, prints one refusal, and reports the write error.
        let mut full = FailingWriter {
            kind: std::io::ErrorKind::StorageFull,
            limit: 16,
            buf: Vec::new(),
        };
        let mut err = Vec::new();
        let code = run_with_args(argv, &paths, &mut full, &mut err);
        let err_text = String::from_utf8(err).unwrap();
        assert_eq!(code, crate::prune::USAGE_EXIT_CODE, "{err_text}");
        assert_eq!(full.buf.len(), 16);
        assert_eq!(
            err_text.matches("sandyard: refused:").count(),
            1,
            "refusal must not be printed twice: {err_text}"
        );
        assert_eq!(
            err_text.matches("Could not write the data:").count(),
            1,
            "StorageFull must be reported once on stderr: {err_text}"
        );

        // 2. BrokenPipe keeps exit code 2 and stays quiet about the closed pipe.
        let mut pipe = FailingWriter {
            kind: std::io::ErrorKind::BrokenPipe,
            limit: 0,
            buf: Vec::new(),
        };
        let mut err = Vec::new();
        let code = run_with_args(argv, &paths, &mut pipe, &mut err);
        let err_text = String::from_utf8(err).unwrap();
        assert_eq!(code, crate::prune::USAGE_EXIT_CODE, "{err_text}");
        assert_eq!(err_text.matches("sandyard: refused:").count(), 1);
        assert!(
            !err_text.contains("Could not write the data:"),
            "{err_text}"
        );
    }
}
