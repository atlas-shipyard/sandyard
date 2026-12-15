//! Complete command-line interface for Sandyard and its internal roles.

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;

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
    admit, attach, check, checkpoint, control, delete, filter, follow, keys, land, log, ls,
    printed, publish, push, report, routes, rules, run, service, session, setup, starter,
    supervisor,
};

/// Runs a coding agent in a yard: a closed place with its own copy of your project.
#[derive(Debug, Parser)]
#[command(name = "sandyard", version)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// Which yard a command is about. The same two options everywhere.
#[derive(Debug, Args)]
pub struct Place {
    /// The folder of your project. Without it, the current folder.
    #[arg(long, value_name = "FOLDER")]
    project: Option<PathBuf>,

    /// The name of the yard. Needed when the project has several.
    #[arg(long, value_name = "NAME", value_parser = yard_name)]
    yard: Option<YardId>,
}

fn yard_name(name: &str) -> Result<YardId, String> {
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
        /// Let the run go on when the terminal or the connection closes.
        #[arg(long)]
        unattended: bool,

        /// The most memory for this run, for example 3G or 512MiB.
        #[arg(long)]
        memory: Option<String>,

        /// The most processes and threads for this run.
        #[arg(long)]
        max_processes: Option<u32>,

        /// The most processors for this run, for example 1.5.
        #[arg(long)]
        cpus: Option<f64>,

        /// The run ends after this time, for example 12h, 30m or 45s.
        #[arg(long)]
        time_limit: Option<String>,

        #[command(flatten)]
        place: Place,

        /// Start the agent also when your new commits do not fit its work. It gets them as a
        /// branch `yours/BRANCH`, so that you can ask it to merge them.
        #[arg(long)]
        resolve: bool,

        /// Let `sandyard allow` open a server while this yard runs. Only Sandyard's filter then
        /// decides about names.
        #[arg(long)]
        live: bool,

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

    /// Check every protection that a yard needs on this computer.
    Check,

    /// Let a yard reach one more server, from its next start.
    Allow {
        /// The server as NAME or NAME:PORT. Without a port it is 443, and 80 is always refused.
        #[arg(value_name = "SERVER")]
        target: String,

        /// For all yards, and not only for this one.
        #[arg(long)]
        global: bool,

        #[command(flatten)]
        place: Place,
    },

    /// Take a server away from every running yard of the project, and from its rules.
    Deny {
        /// The server as NAME or NAME:PORT. Without a port it is 443.
        #[arg(value_name = "SERVER")]
        target: String,

        /// For all yards, and not only for this project.
        #[arg(long)]
        global: bool,

        #[command(flatten)]
        place: Place,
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
        /// Give the report as data, one JSON object, with the same content.
        #[arg(long)]
        json: bool,

        #[command(flatten)]
        place: Place,
    },

    /// Add exactly the commits that `sandyard diff` has shown to your branch.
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

        /// The name of the run. Without it, the newest run of the yard.
        #[arg(long, value_name = "NAME", value_parser = run_name)]
        run: Option<RunId>,

        /// Go on showing each event of a running yard as it happens, until the run ends.
        #[arg(long)]
        follow: bool,

        /// With `--follow`: one JSON object for each event, on one line.
        #[arg(long, requires = "follow")]
        json: bool,
    },

    /// List every yard on this computer, with what it does and what it holds.
    Ls {
        /// Give the list as data, one JSON object.
        #[arg(long)]
        json: bool,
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

    /// Bring the newest checkpoint of a stopped yard back, exactly.
    Undo {
        #[command(flatten)]
        place: Place,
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

    /// Delete a yard, with its copies and its sign-ins. The logs stay.
    Delete {
        /// Delete it also with work that is nowhere else.
        #[arg(long)]
        force: bool,

        /// Only say what would go, and whether this would refuse. Changes nothing.
        #[arg(long, conflicts_with = "force")]
        dry_run: bool,

        #[command(flatten)]
        place: Place,
    },

    /// Ubuntu only: install the small rule and the helper that build the walls. Asks for your password.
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
        #[arg(last = true)]
        command: Vec<OsString>,
    },
}

/// `sandyard push`.
#[derive(Debug, Subcommand)]
pub enum PushAction {
    /// Switch pushing on: store the key of your GitHub App, and check the rule of the branch.
    On {
        /// The ID of your GitHub App. Without it, you are asked.
        #[arg(long, value_name = "ID")]
        app_id: Option<String>,

        /// The file with the private key of the App. Without it, you are asked.
        #[arg(long, value_name = "FILE")]
        key_file: Option<PathBuf>,

        #[command(flatten)]
        place: Place,
    },

    /// Switch pushing off.
    Off {
        #[command(flatten)]
        place: Place,
    },
}

/// `sandyard key`.
#[derive(Debug, Subcommand)]
pub enum KeyAction {
    /// Store a key, read from the standard input, and bind it to one service.
    Add {
        /// The name of the key.
        #[arg(value_name = "NAME")]
        name: String,

        /// The server that the key is for.
        #[arg(long, value_name = "HOST")]
        host: String,

        /// The port of that server.
        #[arg(long, value_name = "PORT", default_value_t = 443)]
        port: u16,

        /// The header that carries the key.
        #[arg(long, value_name = "HEADER")]
        header: String,

        /// An HTTP method that the key may be used for. Can be given again. Without it, any.
        #[arg(long, value_name = "METHOD")]
        method: Vec<String>,

        /// The beginning of a path that the key may be used for. Can be given again.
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
    Ls,
}

impl Command {
    fn place(&self) -> Option<&Place> {
        match self {
            Self::Run { place, .. }
            | Self::Allow { place, .. }
            | Self::Deny { place, .. }
            | Self::Admit { place, .. }
            | Self::Diff { place, .. }
            | Self::Land { place }
            | Self::Stop { place, .. }
            | Self::Log { place, .. }
            | Self::Exec { place, .. }
            | Self::Shell { place }
            | Self::Attach { place, .. }
            | Self::Publish { place, .. }
            | Self::Unpublish { place, .. }
            | Self::Checkpoint { place }
            | Self::Undo { place }
            | Self::Delete { place, .. } => Some(place),
            Self::Push {
                action: PushAction::On { place, .. } | PushAction::Off { place },
            } => Some(place),
            _ => None,
        }
    }
}

/// The options that the command line has and the program does not have yet. They refuse before
/// anything is done, so that a yard never starts without what the owner asked for. When an option
/// is built, its line goes from here.
fn refuse_unbuilt(command: &Command) -> SandyardResult<()> {
    let unbuilt = |what: &str| Err(Refusal::not_built(what));
    match command {
        Command::Run {
            live,
            read_only,
            env,
            detach_keys,
            ..
        } => {
            if *live {
                return unbuilt("`sandyard run --live`");
            }
            if !read_only.is_empty() {
                return unbuilt("`sandyard run --read-only`");
            }
            if !env.is_empty() {
                return unbuilt("`sandyard run -e`");
            }
            if detach_keys.is_some() {
                return unbuilt("`sandyard run --detach-keys`");
            }
        }
        Command::Diff { json: true, .. } => return unbuilt("`sandyard diff --json`"),
        _ => (),
    }
    Ok(())
}

/// Parses command-line arguments from the process environment and dispatches them.
pub fn parse_and_dispatch() -> i32 {
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    let paths = match SandyardPaths::from_env() {
        Ok(p) => p,
        Err(refusal) => return write_refusal(&refusal, &mut stderr),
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

/// Parses and executes `argv`, preserving `--help`/`--version` (exit 0), converting every invalid
/// command into a structured `sandyard: refused:` error, and escaping any control characters before
/// writing to `stderr`.
pub fn run_with_args<I, T>(
    argv: I,
    paths: &SandyardPaths,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let raw_args: Vec<OsString> = argv.into_iter().map(Into::into).collect();
    match Cli::try_parse_from(&raw_args) {
        Ok(cli) => dispatch_to(cli, paths, stderr),
        Err(err) => match err.kind() {
            ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                let _ = write!(stdout, "{err}");
                0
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
                write_refusal(&Refusal::new(RefusalKind::InvalidCommand, detail), stderr)
            }
        },
    }
}

/// Dispatches a parsed CLI command and writes any refusal to `stderr`.
pub fn dispatch_to(cli: Cli, paths: &SandyardPaths, stderr: &mut impl Write) -> i32 {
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
struct Typed<'a> {
    options: [(&'a str, Option<String>); 7],
    unattended: bool,
    live: bool,
    /// The whole paths.
    read_only: Vec<String>,
    env: &'a [String],
    preset: Option<PresetKind>,
    command: &'a [String],
}

/// The same `sandyard run` with `--resolve`, for a message. A long command, or one with a line break,
/// would not stand there as it was typed, so dots take its place.
fn with_resolve(typed: Typed) -> String {
    let Typed {
        options,
        unattended,
        live,
        read_only,
        env,
        preset,
        command,
    } = typed;
    let mut words = vec!["sandyard run --resolve".to_owned()];
    words.extend(unattended.then(|| "--unattended".into()));
    words.extend(live.then(|| "--live".into()));
    for (name, value) in options {
        words.extend(value.map(|value| format!("{name} {}", shell_word(&value))));
    }
    for folder in read_only {
        words.push(format!("--read-only {}", shell_word(&folder)));
    }
    for variable in env {
        words.push(format!("-e {}", shell_word(variable)));
    }
    words.extend(preset.map(|preset| preset.as_str().into()));
    if !command.is_empty() {
        let typed: Vec<_> = command.iter().map(|word| shell_word(word)).collect();
        let typed = typed.join(" ");
        let is_plain = typed.len() <= 300 && escape_control_chars(&typed, false) == typed;
        words.push(format!("-- {}", if is_plain { &typed } else { "..." }));
    }
    words.join(" ")
}

/// Dispatches a parsed CLI command and returns either an exit code or a [`Refusal`].
pub fn dispatch_result(
    cli: Cli,
    paths: &SandyardPaths,
    stderr: &mut impl Write,
) -> SandyardResult<i32> {
    // Before anything is done, also the clean-up below.
    refuse_unbuilt(&cli.command)?;
    // `run` and `delete` do this themselves, at the right place.
    if let Command::Admit { .. } | Command::Diff { .. } | Command::Land { .. } = cli.command {
        run::clean_up(paths);
    }
    if let Some(place) = cli.command.place() {
        printed::set_project(place.project.as_deref());
    }
    match cli.command {
        Command::Run {
            unattended,
            memory,
            max_processes,
            cpus,
            time_limit,
            place,
            resolve,
            live,
            read_only,
            env,
            detach_keys,
            preset,
            command,
        } => {
            // The whole path, as in `printed`.
            let whole = |p: &PathBuf| {
                let whole = std::path::absolute(p).unwrap_or(p.clone());
                String::from(whole.to_string_lossy())
            };
            let resolve_command = with_resolve(Typed {
                options: [
                    ("--memory", memory.clone()),
                    ("--max-processes", max_processes.map(|n| n.to_string())),
                    ("--cpus", cpus.map(|n| n.to_string())),
                    ("--time-limit", time_limit.clone()),
                    ("--project", place.project.as_ref().map(whole)),
                    ("--yard", place.yard.as_ref().map(ToString::to_string)),
                    ("--detach-keys", detach_keys.clone()),
                ],
                unattended,
                live,
                read_only: read_only.iter().map(whole).collect(),
                env: &env,
                preset,
                command: &command,
            });
            let project_dir = resolve_project_dir(place.project)?;
            let overrides = parse_run_overrides(memory, max_processes, cpus, time_limit)?;
            let request = RunRequest {
                project_dir,
                preset,
                command,
                yard: place.yard,
                unattended_flag: unattended,
                overrides,
                resolve,
                resolve_command,
                live,
                read_only,
                env,
                detach_keys,
            };
            let outcome = run::run_command(paths, request)?;
            Ok(outcome_exit_code(outcome, stderr))
        }
        Command::Check => {
            let report = check::run_check_command(paths)?;
            if report.all_passed() {
                Ok(0)
            } else {
                Ok(REFUSAL_EXIT_CODE)
            }
        }
        Command::Allow {
            target,
            global,
            place,
        } => {
            let (project, yard) = (place.project.as_deref(), place.yard.as_ref());
            let server = rules::run_allow_command(paths, &target, project, yard, global)?;
            say(&run::texts::allowed(&server));
            Ok(0)
        }
        Command::Deny {
            target,
            global,
            place,
        } => {
            control::run_deny_command(paths, &target, global, place.project(), place.yard())?;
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
        Command::Log { place, run, .. } => {
            log::run_log_command(
                paths,
                place.project.as_deref(),
                place.yard.as_ref(),
                run.as_ref(),
            )?;
            Ok(0)
        }
        Command::Ls { json } => {
            ls::run_ls_command(paths, json)?;
            Ok(0)
        }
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
        Command::Undo { place } => {
            checkpoint::run_undo_command(paths, place.project(), place.yard())?;
            Ok(0)
        }
        Command::Push {
            action:
                PushAction::On {
                    app_id,
                    key_file,
                    place,
                },
        } => {
            let (project, yard) = (place.project(), place.yard());
            let (id, file) = (app_id.as_deref(), key_file.as_deref());
            push::github::run_push_on(paths, id, file, project, yard)?;
            Ok(0)
        }
        Command::Push {
            action: PushAction::Off { place },
        } => {
            push::github::run_push_off(paths, place.project(), place.yard())?;
            Ok(0)
        }
        Command::Key { action } => {
            match action {
                KeyAction::Add {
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
                    keys::run_key_add(paths, &binding)?;
                }
                KeyAction::Rm { name } => keys::run_key_rm(paths, &name)?,
                KeyAction::Ls => keys::run_key_ls(paths)?,
            }
            Ok(0)
        }
        Command::Delete {
            force,
            dry_run,
            place,
        } => {
            delete::run_delete_command(
                paths,
                place.project.as_deref(),
                place.yard.as_ref(),
                force,
                dry_run,
            )?;
            Ok(0)
        }
        Command::Setup { remove } => {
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
            command,
        } => {
            let args = StarterRoleArgs {
                expected_env,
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

fn resolve_project_dir(project: Option<PathBuf>) -> SandyardResult<PathBuf> {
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

fn parse_run_overrides(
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
    let value = number.parse::<u64>().ok().zip(factor(unit));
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

/// Turns a number of processors into a quota in percent.
pub fn parse_cpus(cpus: f64) -> SandyardResult<u32> {
    // Checked before rounding, so that 0.005 does not become the smallest value.
    if !(0.01..=1024.0).contains(&cpus) {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!("The number of processors must be from 0.01 to 1024, and not negative: {cpus}"),
        ));
    }
    Ok((cpus * 100.0).round() as u32)
}

/// For the test of a command that is not built yet. It stands in the file of that command, and
/// goes away with the stub there, so that building a command never changes this file. Runs
/// `sandyard WORDS` against throwaway paths, and asserts that it did nothing and said "not built"
/// with [`NOT_BUILT_EXIT_CODE`], and that the message names `what`.
#[cfg(test)]
pub(crate) fn assert_not_built(words: &[&str], what: &str) {
    let dir = tempfile::tempdir().expect("create throwaway dir");
    let paths = SandyardPaths::with_base(dir.path());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let argv = ["sandyard"].into_iter().chain(words.iter().copied());
    let code = run_with_args(argv, &paths, &mut out, &mut err);
    let (out, err) = (
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    );
    assert_eq!(code, NOT_BUILT_EXIT_CODE, "{words:?}: {err}");
    assert!(out.is_empty(), "{words:?}: {out}");
    let start = "sandyard: refused: not-built\n";
    assert!(
        err.starts_with(start) && err.contains("not built yet"),
        "{words:?}: {err}"
    );
    assert!(err.contains(what), "{words:?}: {err}");
    let left: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
    assert!(left.is_empty(), "{words:?} made {left:?}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{EndReason, NonoAuditStatus, RunEnd};

    /// The owner can copy this command, so it must mean the same as the one that was typed.
    #[test]
    fn the_command_with_resolve_is_the_typed_one() {
        let named = |typed: &[&str]| {
            let words = ["sandyard", "run"].iter().chain(typed);
            let Command::Run {
                unattended,
                place,
                live,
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
            options[5].1 = place.yard.map(|yard| yard.to_string());
            options[6] = ("--detach-keys", detach_keys);
            with_resolve(Typed {
                options,
                unattended,
                live,
                read_only: read_only
                    .iter()
                    .map(|p| p.to_string_lossy().into())
                    .collect(),
                env: &env,
                preset,
                command: &command,
            })
        };
        assert_eq!(named(&["claude"]), "sandyard run --resolve claude");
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
        let long = "x".repeat(400);
        for word in ["a\nb", "a\tb", "\u{1b}[2J", "\u{202e}", &long] {
            assert_eq!(named(&["--", word]), "sandyard run --resolve -- ...");
        }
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
            &["sandyard", "allow", "registry.npmjs.org"],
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
        // Each of these is a mistake of the command line, and not a command that is not built.
        for bad in [
            &["sandyard", "log", "--json"][..],
            &["sandyard", "exec"],
            &["sandyard", "publish", "0"],
            &["sandyard", "publish", "70000"],
            &["sandyard", "publish", "+80"],
            &["sandyard", "publish", "1:2:3"],
            &[
                "sandyard", "key", "add", "model", "--host", "h", "--header", "x",
            ],
            &["sandyard", "key"],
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

    /// The options of `run` that are not built yet refuse before anything is done. The commands
    /// and options that belong to another file say it there, with [`assert_not_built`]. When an
    /// option of `run` is built, its line goes from here and from `refuse_unbuilt`.
    #[test]
    fn every_option_that_is_not_built_says_so() {
        for (words, what) in [
            (
                &["run", "--live", "--", "true"][..],
                "`sandyard run --live`",
            ),
            (
                &["run", "--read-only", "/a", "--", "true"],
                "`sandyard run --read-only`",
            ),
            (&["run", "-e", "A=b", "--", "true"], "`sandyard run -e`"),
            (
                &["run", "--detach-keys", "x", "--", "true"],
                "`sandyard run --detach-keys`",
            ),
        ] {
            assert_not_built(words, what);
        }
        // A real refusal is not "not built", and a real mistake of the command line neither.
        assert_ne!(NOT_BUILT_EXIT_CODE, REFUSAL_EXIT_CODE);
        assert_ne!(NOT_BUILT_EXIT_CODE, 0);
        let (code, _, err) = said(&["log", "--json"]);
        assert_eq!(code, REFUSAL_EXIT_CODE, "{err}");
        assert!(
            err.starts_with("sandyard: refused: invalid-command\n"),
            "{err}"
        );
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
        }
        // The bare word is a question and no mistake.
        let (code, _, err) = said(&[]);
        assert_eq!(code, REFUSAL_EXIT_CODE);
        assert!(err.contains("Usage: sandyard") && !err.contains("refused"));
    }

    /// The same two options mean the same everywhere.
    #[test]
    fn every_command_about_a_yard_takes_it_in_the_same_way() {
        let (_, all, _) = said(&["run", "--help"]);
        let line = |text: &str, name: &str| {
            let line = text.lines().find(|line| line.contains(name)).unwrap();
            let (_, meaning) = line.split_once("> ").unwrap();
            meaning.trim().to_owned()
        };
        for word in [
            "allow",
            "deny",
            "admit",
            "diff",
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

        assert_eq!(parse_cpus(0.01).unwrap(), 1);
        assert_eq!(parse_cpus(1.5).unwrap(), 150);
        assert_eq!(parse_cpus(1024.0).unwrap(), 102_400);
        for bad in [0.0, 0.005, 0.009, -1.0, 1024.1, f64::NAN, f64::INFINITY] {
            assert!(parse_cpus(bad).is_err(), "{bad} must be refused");
        }
    }

    /// The command line refuses what the rules file refuses, for every limit it can set.
    #[test]
    fn run_limits_need_the_same_units_as_the_rules_file() {
        let (_tmp, paths) = test_paths();
        for (option, value) in [
            ("--memory", "268435456"),
            ("--time-limit", "12"),
            ("--cpus", "0.005"),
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
            Some(0.01),
            Some("12h".to_owned()),
        );
        assert_eq!(good.unwrap().memory_bytes, Some(256 * 1024 * 1024));
    }
}
