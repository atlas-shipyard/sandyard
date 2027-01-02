//! The commands that Sandyard's messages name. The owner copies them, so each one must mean the yard
//! that the message is about.

use std::cell::RefCell;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::escape::shell_name;
use crate::types::{PresetKind, RunId, YardId};

/// A pipe reader may deliberately stop early. Other failures mean the owner
/// did not get the requested output.
pub(crate) fn output(result: std::io::Result<()>, what: &str) -> crate::types::SandyardResult<()> {
    use crate::types::{Refusal, RefusalKind};
    match result {
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        written => written.map_err(|e| {
            Refusal::new(
                RefusalKind::OutputFailed,
                format!("Could not write {what}: {e}."),
            )
        }),
    }
}

/// What such a command needs apart from its own words.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Place {
    /// The folder that the owner has given with `--project`, as a word for the shell.
    project: Option<String>,
    /// Only when the project has several yards.
    yard: Option<YardId>,
    /// The agent that the yard was made for. Another one would get a yard of its own.
    #[serde(default)]
    agent: Option<PresetKind>,
    /// Whether the caller asked for `--json` output on a delete preview.
    #[serde(default)]
    json: bool,
}

thread_local! {
    static PLACE: RefCell<Place> = RefCell::default();
    /// Why no command can be given that changes the rules of the yard, when its project cannot be
    /// proven: such a command could change another project. [`set`] clears it.
    static WITHHELD: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

/// For another process or thread, which takes it with [`set`].
pub(crate) fn place() -> Place {
    PLACE.with_borrow(Place::clone)
}

pub(crate) fn set(place: Place) {
    PLACE.set(place);
    WITHHELD.set(None);
}

/// The whole path, because the owner may copy the command in another folder.
pub(crate) fn set_project(project: Option<&Path>) {
    let whole = |path: &Path| std::path::absolute(path).unwrap_or(path.to_owned());
    let word = project.map(|path| shell_name(whole(path).as_os_str().as_encoded_bytes()));
    PLACE.with_borrow_mut(|place| place.project = word);
}

/// See `WITHHELD`.
pub(crate) fn withhold(why: Option<&'static str>) {
    WITHHELD.set(why);
}

pub(crate) fn withheld() -> Option<&'static str> {
    WITHHELD.get()
}

pub(crate) fn set_yard(yard: Option<YardId>) {
    PLACE.with_borrow_mut(|place| place.yard = yard);
}

pub(crate) fn set_agent(agent: Option<PresetKind>) {
    PLACE.with_borrow_mut(|place| place.agent = agent);
}

/// Whether the commands of this place name the yard.
pub(crate) fn names_yard() -> bool {
    PLACE.with_borrow(|place| place.yard.is_some())
}

/// The preset chosen after reading the project's settings, without any project or yard name.
pub(crate) fn agent() -> Option<PresetKind> {
    PLACE.with_borrow(|place| place.agent)
}

/// This command for the yard of the message.
pub(crate) fn here(command: &str) -> String {
    for_yard(command, &place())
}

/// This Git command in the worktree of the message. When the owner has named the project, they may stand
/// in another repository, and Git would change that one.
pub(crate) fn git_here(words: &str) -> String {
    let there = place().project.map(|project| format!("-C {project} "));
    let there = there.unwrap_or_default();
    // Git otherwise silently replaces ignored files. Keep the rest of the
    // command intact, including shell quoting and any end of options.
    let words = match words.split_once(' ') {
        Some((verb @ ("switch" | "checkout" | "merge"), args)) => {
            std::borrow::Cow::Owned(format!("{verb} --no-overwrite-ignore {args}"))
        }
        _ => std::borrow::Cow::Borrowed(words),
    };
    format!("git {there}{words}")
}

/// `git switch` to a branch of the owner in the worktree of the message. Git's plumbing can make
/// a branch whose name begins with a dash, and then the name must come after `--`.
pub(crate) fn git_switch(branch: &str) -> String {
    let word = crate::escape::shell_word(branch);
    let end = if branch.starts_with('-') { " --" } else { "" };
    git_here(&format!("switch{end} {word}"))
}

/// The same, always with the name of the yard. For what ends or deletes something: the project can
/// have another yard by the time the owner copies it.
pub(crate) fn here_for(command: &str, yard: &YardId) -> String {
    let yard = Some(yard.clone());
    for_yard(command, &Place { yard, ..place() })
}

/// A line that can be pasted after a new yard has taken this name, even in another project.
pub(crate) fn deletion(command: &str, project: &Path, yard: &YardId, instance: &str) -> String {
    let project = shell_name(project.as_os_str().as_encoded_bytes());
    let line = |folder: &str, id: &YardId| {
        format!(
            "{command} --project {folder} {} --instance {instance}",
            yard_option(id)
        )
    };
    #[cfg(test)]
    parse_printed(&line("FOLDER", &YardId::new("-demo").unwrap()));
    line(&project, yard)
}

pub(crate) const CHOOSE_AGAIN: &str = "Before deleting anything, run `sandyard ls` to inspect \
    your yards, choose the yard again, and run `sandyard delete --dry-run --yard=NAME` for a \
    fresh preview.";

/// A fresh delete preview command keeping `--json` and `--project` where set, without stale
/// `--force` or `--instance` flags, and requiring the owner to supply the chosen `--yard=NAME`.
pub(crate) fn delete_preview() -> String {
    let current = place();
    let base = match current.json {
        true => "sandyard delete --dry-run --json",
        false => "sandyard delete --dry-run",
    };
    format!("{} --yard=NAME", in_project(base))
}

/// The same for a command that chooses the yard itself.
pub(crate) fn in_project(command: &str) -> String {
    #[cfg(test)]
    {
        let project = Place {
            project: Some("FOLDER".into()),
            ..Place::default()
        };
        let mut line = with(command, &project);
        // `deny` appends the key name after the project option.
        if command == "sandyard key revoke" {
            line += " -- -demo";
        }
        parse_command(&line);
    }
    with(
        command,
        &Place {
            yard: None,
            ..place()
        },
    )
}

/// The same for the folder of another worktree, to which the message sends the owner.
pub(crate) fn in_that_folder(command: &str) -> String {
    for_yard(
        command,
        &Place {
            project: None,
            ..place()
        },
    )
}

/// The next step when a yard does not run. `sandyard run` alone starts nothing, and only the owner
/// knows the whole command. A yard without an agent of its own has no example: any other command
/// would make a second yard.
pub(crate) fn start_again() -> String {
    let again = "Start the yard again with the same `sandyard run` command as before";
    match place().agent {
        Some(agent) => {
            let run = here(&format!("sandyard run {}", agent.as_str()));
            format!("{again}, for example `{run}`.")
        }
        None => format!("{again}."),
    }
}

/// No yard has been started in this folder yet, so there is no earlier command to repeat.
pub(crate) fn start_first() -> String {
    format!(
        "Start a yard in this folder first, for example with `{}` or `{} -- COMMAND`. That makes the copy.",
        here("sandyard run claude"),
        here("sandyard run")
    )
}

struct Back(Place);

impl Drop for Back {
    fn drop(&mut self) {
        set(std::mem::take(&mut self.0));
    }
}

/// Use the main checkout for commands that take back a grant. Restore the caller's worktree
/// before a start goes on to print any other commands.
pub(crate) fn for_grant(main: &Path) -> impl Drop {
    let back = Back(place());
    set_project(Some(main));
    back
}

/// Mark `--json` on the current place for delete preview hints and restore on drop.
pub(crate) fn for_json() -> impl Drop {
    let back = Back(place());
    PLACE.with_borrow_mut(|place| place.json = true);
    back
}

/// Runs `text`, whose commands are about this place, and puts the place of the thread back.
pub(crate) fn in_place<T>(other: Place, text: impl FnOnce() -> T) -> T {
    let _back = Back(PLACE.replace(other));
    text()
}

/// Runs `text` with `--project` pointing at `project`, restoring the thread's place afterwards.
pub(crate) fn in_project_path<T>(project: &Path, text: impl FnOnce() -> T) -> T {
    let whole = std::path::absolute(project).unwrap_or_else(|_| project.to_owned());
    let word = shell_name(whole.as_os_str().as_encoded_bytes());
    let other = Place {
        project: Some(word),
        ..place()
    };
    in_place(other, text)
}

/// Runs `text` without `--project`, restoring the thread's place afterwards.
pub(crate) fn without_project<T>(text: impl FnOnce() -> T) -> T {
    let other = Place {
        project: None,
        ..place()
    };
    in_place(other, text)
}

/// Runs `text` with the name of the yard in each command, also when the project has only this one,
/// restoring the thread's place afterwards. For words that stay to be read while the project can get
/// more yards.
pub(crate) fn always_naming<T>(yard: &YardId, text: impl FnOnce() -> T) -> T {
    let other = Place {
        yard: Some(yard.clone()),
        ..place()
    };
    in_place(other, text)
}

fn for_yard(command: &str, place: &Place) -> String {
    // Exercise each command that reaches the printer in a unit test, even if that
    // message has no separate parser test and the owner only has one yard.
    #[cfg(test)]
    {
        let named = Place {
            project: Some("FOLDER".into()),
            yard: Some(YardId::new("-demo").unwrap()),
            ..Place::default()
        };
        // These two messages leave an argument for the owner to supply.
        let words = match command {
            "sandyard admit" => "sandyard admit FILE",
            "sandyard run ..." => "sandyard run codex",
            other => other,
        };
        parse_printed(&with(words, &named));
    }
    with(command, place)
}

fn with(command: &str, place: &Place) -> String {
    let mut text = command.to_owned();
    if let Some(project) = &place.project {
        text += &format!(" --project {project}");
    }
    if let Some(yard) = &place.yard {
        text += &format!(" {}", yard_option(yard));
    }
    text
}

/// Keep a name beginning with a dash attached to its option, deciding from the raw value before
/// shell quoting so values like `-small tune` become `--model='-small tune'`.
pub(crate) fn name_option(option: &str, name: impl AsRef<std::ffi::OsStr>) -> String {
    let raw = name.as_ref().as_encoded_bytes();
    let between = if raw.starts_with(b"-") { '=' } else { ' ' };
    format!("{option}{between}{}", shell_name(raw))
}

pub(crate) fn yard_option(yard: &YardId) -> String {
    name_option("--yard", yard.as_str())
}

/// Old key names can begin with a dash. In that case the project must come before `--`.
pub(crate) fn key_command(action: &str, name: &str, project: Option<&str>) -> String {
    let line = |name: &str, project: Option<&str>| {
        let option = project.map_or_else(String::new, |word| format!(" --project {word}"));
        let name = crate::escape::shell_word(name);
        if name.starts_with('-') {
            format!("sandyard key {action}{option} -- {name}")
        } else {
            format!("sandyard key {action} {name}{option}")
        }
    };
    #[cfg(test)]
    parse_printed(&line("-demo", project.map(|_| "FOLDER")));
    line(name, project)
}

/// `key add` for a stored binding, with every method and path, so that it stays as narrow. With
/// `project` where the key's projects have to be named again.
pub(crate) fn key_add(binding: &crate::types::KeyBinding, project: Option<&Path>) -> String {
    // An old name that begins with a dash comes last, after `--`, as in [`key_command`].
    let name = crate::escape::shell_word(&binding.name);
    let mut line = match name.starts_with('-') {
        true => "sandyard key add".to_owned(),
        false => format!("sandyard key add {name}"),
    };
    let mut option = |name: &str, value: &std::ffi::OsStr| {
        line.push(' ');
        line.push_str(&name_option(name, value));
    };
    if let Some(project) = project {
        option("--project", project.as_os_str());
    }
    option("--host", binding.host.as_ref());
    if binding.port != 443 {
        option("--port", binding.port.to_string().as_ref());
    }
    option("--header", binding.header.as_ref());
    for method in &binding.methods {
        option("--method", method.as_ref());
    }
    for path in &binding.paths {
        option("--path", path.as_ref());
    }
    if name.starts_with('-') {
        line.push_str(" -- ");
        line.push_str(&name);
    }
    #[cfg(test)]
    parse_command(&line);
    line
}

pub(crate) fn key_rm(name: &str) -> String {
    key_command("rm", name, None)
}

/// Command to inspect a stopped waiting copy from any folder.
pub(crate) fn waiting_diff(project: &Path, yard: &YardId) -> String {
    let line =
        |folder: &str, id: &YardId| format!("sandyard diff --project {folder} {}", yard_option(id));
    #[cfg(test)]
    parse_printed(&line("FOLDER", &YardId::new("-demo").unwrap()));
    let folder = shell_name(project.as_os_str().as_encoded_bytes());
    line(&folder, yard)
}

/// Command to resume or resolve a stopped waiting copy from any folder.
pub(crate) fn waiting_run(
    project: &Path,
    yard: &YardId,
    resolve: bool,
    preset: Option<PresetKind>,
) -> String {
    let line = |folder: &str, id: &YardId| {
        let resolve = if resolve { " --resolve" } else { "" };
        let agent = preset.map(PresetKind::as_str).unwrap_or("-- /bin/sh");
        format!(
            "sandyard run{resolve} --project {folder} {} {agent}",
            yard_option(id)
        )
    };
    #[cfg(test)]
    parse_printed(&line("FOLDER", &YardId::new("-demo").unwrap()));
    let folder = shell_name(project.as_os_str().as_encoded_bytes());
    line(&folder, yard)
}

/// Existing model server records on disk can have a name beginning with a dash.
pub(crate) fn model_rm(name: &str) -> String {
    let line = |name: &str| {
        let cmd = "sandyard model rm";
        let name = crate::escape::shell_word(name);
        if name.starts_with('-') {
            format!("{cmd} -- {name}")
        } else {
            format!("{cmd} {name}")
        }
    };
    #[cfg(test)]
    parse_printed(&line("-demo"));
    line(name)
}

/// An existing model server record may have a name that cannot be added anew (such as one
/// beginning with a dash). In that case tell the owner to remove it and pick a new name.
pub(crate) fn model_add_hint(name: &str, usual: String) -> String {
    if crate::model::validate_new_model_name(name).is_ok() {
        return usual;
    }
    format!(
        "Choose a new name. Remove the old record with `{}` and run `sandyard model add NEW_NAME \
         --server llama-server --address IP:PORT --certificate FILE --model ID --key` (or \
         `--server vllm`).",
        model_rm(name)
    )
}

/// Command to switch off the model server of a running yard by its run ID.
pub(crate) fn model_off_run(run: &RunId) -> String {
    let line = format!("sandyard model off --run {run}");
    #[cfg(test)]
    parse_command(&line);
    line
}

/// Command to follow the log of a running yard by its run ID.
pub(crate) fn log_follow_run(run: &RunId) -> String {
    let line = format!("sandyard log --follow --run {run}");
    #[cfg(test)]
    parse_command(&line);
    line
}

/// Command to stop a running yard by its run ID.
pub(crate) fn stop_run(run: &RunId) -> String {
    let line = format!("sandyard stop --run {run}");
    #[cfg(test)]
    parse_command(&line);
    line
}

#[cfg(test)]
fn parse_printed(line: &str) {
    assert!(
        line.contains("-demo") || line.contains("NEW_NAME"),
        "{line}"
    );
    parse_command(line);
}

#[cfg(test)]
fn parse_command(line: &str) {
    crate::cli::parse_args(line.split_whitespace())
        .unwrap_or_else(|err| panic!("printed command refused by the parser: {line}: {err}"));
}

/// Also walk commands assembled outside the printer, including a bare line of advice and the
/// options that a message asks the owner to add to a run. The fixtures use single words
/// for paths, so the test needs neither a shell nor a second command parser.
#[cfg(test)]
pub(crate) fn check_dash_commands(text: &str, expected: usize) {
    let mut seen = 0;
    for part in text.split('`').flat_map(str::lines) {
        let line = if part.starts_with("--skip-key") || part.starts_with("--yard") {
            format!("sandyard run {part} codex")
        } else if let Some((_, words)) = part.split_once("sandyard ") {
            format!("sandyard {words}")
        } else {
            continue;
        };
        if line.contains("-demo") || line.contains("NEW_NAME") {
            assert!(!line.contains("key add -demo"), "{line}");
            parse_printed(&line);
            seen += 1;
        }
    }
    assert_eq!(seen, expected, "{text}");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A message can also bypass the printer entirely, even on a path that no test
    /// visits. Keep interpolated names out of those command literals.
    #[test]
    fn dash_commands_cannot_bypass_the_printer() {
        fn check(dir: &Path) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                let kind = entry.file_type().unwrap();
                if kind.is_dir() {
                    check(&path);
                } else if kind.is_file() && path.extension().is_some_and(|ext| ext == "rs") {
                    let source = std::fs::read_to_string(&path).unwrap();
                    for word in [
                        "--yard",
                        "switch",
                        "--skip-key",
                        "key rm",
                        "key grant",
                        "key revoke",
                        "model rm",
                    ] {
                        let direct = format!("{word} {{");
                        if let Some(line) = source.lines().position(|s| s.contains(&direct)) {
                            panic!(
                                "{}:{}: use the printer for {word}",
                                path.display(),
                                line + 1
                            );
                        }
                    }
                }
            }
        }
        check(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"));
    }

    #[test]
    #[should_panic(expected = "printed command refused by the parser")]
    fn dash_commands_check_a_new_message_without_registering_it() {
        // A new call site that nobody has added to the message fixtures.
        let _ = here("sandyard diff --no-such-option");
    }

    #[test]
    #[should_panic(expected = "printed command refused by the parser")]
    fn project_commands_check_a_new_message_without_registering_it() {
        let _ = in_project("sandyard approve --no-such-option");
    }

    #[test]
    fn dash_commands_in_the_start_and_the_key_route_notice() {
        use crate::rules::{DenialScope, ExcludedServer, start_notice, validate_server_target};
        let yard = YardId::new("-demo").unwrap();
        let preset = crate::presets::get_preset(PresetKind::Codex).unwrap();
        let skipped = [("-demo".into(), crate::routes::SkippedKey::NotUsed)];
        let refusal = crate::run::texts::no_sign_in(&preset, &yard, true, &skipped);
        let hint = refusal.hint.unwrap();
        check_dash_commands(&hint, 1);
        assert!(hint.contains("--yard=-demo --skip-key=-demo"), "{hint}");
        let server = validate_server_target("api.example").unwrap();
        let excluded = [ExcludedServer {
            server: server.clone(),
            scopes: vec![DenialScope::Project],
        }];
        let text = start_notice(&excluded, &[("-demo".into(), server)]).unwrap();
        check_dash_commands(&text, 1);
    }

    #[test]
    fn a_command_names_only_what_it_needs() {
        assert_eq!(here("sandyard diff"), "sandyard diff");
        set_project(Some(Path::new("/my shop/it's")));
        assert_eq!(
            here("sandyard diff"),
            r"sandyard diff --project '/my shop/it'\''s'"
        );
        set_project(Some(Path::new("shop")));
        let here_is = std::env::current_dir().unwrap().join("shop");
        let yard = YardId::new("yard-2").unwrap();
        set_yard(Some(yard.clone()));
        let project = shell_name(here_is.as_os_str().as_encoded_bytes());
        assert_eq!(
            here("sandyard land"),
            format!("sandyard land --project {project} --yard yard-2")
        );
        assert_eq!(
            in_project("sandyard run"),
            format!("sandyard run --project {project}")
        );
        assert_eq!(
            in_that_folder("sandyard diff"),
            "sandyard diff --yard yard-2"
        );
        assert!(start_again().ends_with(" as before."), "{}", start_again());
        set_agent(Some(PresetKind::Codex));
        let again = format!("`sandyard run codex --project {project} --yard yard-2`.");
        assert!(start_again().ends_with(&again), "{}", start_again());
        assert!(
            start_first().ends_with(&format!(
                "`sandyard run claude --project {project} --yard yard-2` or `sandyard run --project {project} --yard yard-2 -- COMMAND`. That makes the copy."
            )),
            "{}",
            start_first()
        );
        let inner = in_place(Place::default(), || here("sandyard diff"));
        assert_eq!(inner, "sandyard diff");
        assert!(
            start_again().ends_with(&again),
            "the place did not come back"
        );
        set(Place::default());
        assert_eq!(
            here_for("sandyard stop", &yard),
            "sandyard stop --yard yard-2"
        );
    }

    /// A switch to a branch whose name begins with a dash is read as an option. The control: a
    /// usual name stays as it was.
    #[test]
    fn a_switch_to_a_branch_beginning_with_a_dash_puts_it_after_the_end_of_options() {
        assert_eq!(
            git_switch("-x").split_whitespace().collect::<Vec<_>>()[1..],
            ["switch", "--no-overwrite-ignore", "--", "-x"]
        );
        assert_eq!(
            git_switch("main").split_whitespace().collect::<Vec<_>>()[1..],
            ["switch", "--no-overwrite-ignore", "main"]
        );
        // Git itself takes the printed line. The control: the old line without `--` is refused.
        // A fork can keep the lock of another test's yard until exec.
        let _guard = crate::yards::FORK_GUARD.read().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let git = |words: &[&str]| {
            let mut command = crate::handover::fixtures::limited_git();
            command.arg("-C").arg(dir.path()).args(words);
            command.output().unwrap()
        };
        let name = ["-c", "user.name=a", "-c", "user.email=a@example.com"];
        assert!(git(&["init", "-q", "-b", "main"]).status.success());
        let first = [&name[..], &["commit", "-q", "--allow-empty", "-m", "a"]].concat();
        assert!(git(&first).status.success());
        let dash = ["update-ref", "refs/heads/-x", "HEAD"];
        assert!(git(&dash).status.success());
        let line = in_project_path(dir.path(), || git_switch("-x"));
        let words: Vec<_> = line.split_whitespace().collect();
        assert_eq!(words[1..3], ["-C", dir.path().to_str().unwrap()], "{line}");
        let old = git(&["switch", "--no-overwrite-ignore", "-x"]);
        assert!(!old.status.success(), "{old:?}");
        let switched = git(&words[3..]);
        assert!(switched.status.success(), "{switched:?}");
        let head = git(&["symbolic-ref", "HEAD"]);
        assert_eq!(String::from_utf8(head.stdout).unwrap(), "refs/heads/-x\n");
    }

    #[test]
    fn dash_commands_for_waiting_and_model_parse_cleanly() {
        let dash = YardId::new("-demo").unwrap();
        let diff = waiting_diff(Path::new("/tmp/my shop"), &dash);
        assert_eq!(diff, "sandyard diff --project '/tmp/my shop' --yard=-demo");
        let run = waiting_run(Path::new("/tmp/my shop"), &dash, true, None);
        assert_eq!(
            run,
            "sandyard run --resolve --project '/tmp/my shop' --yard=-demo -- /bin/sh"
        );
        let run_preset = waiting_run(
            Path::new("/tmp/my shop"),
            &dash,
            false,
            Some(PresetKind::Codex),
        );
        assert_eq!(
            run_preset,
            "sandyard run --project '/tmp/my shop' --yard=-demo codex"
        );
        assert_eq!(model_rm("home"), "sandyard model rm home");
        assert_eq!(model_rm("-demo"), "sandyard model rm -- -demo");
        let hint = model_add_hint("-demo", "usual".into());
        check_dash_commands(&hint, 2);
        let run_id = RunId::new("run-1").unwrap();
        assert_eq!(model_off_run(&run_id), "sandyard model off --run run-1");
        let follow = log_follow_run(&run_id);
        assert_eq!(follow, "sandyard log --follow --run run-1");
        assert_eq!(stop_run(&run_id), "sandyard stop --run run-1");
        assert_eq!(
            name_option("--model", "-small tune"),
            "--model='-small tune'"
        );
        assert_eq!(name_option("--model", "small tune"), "--model 'small tune'");
    }
}
