//! `sandyard tools add`: lets every yard read folders with programs, after one question.
//!
//! The question says what a yes means, because the folders are then in every yard, with everything
//! that lies below them now and later. A pipe, a file and what was typed before the question do not
//! count as an answer. A program that runs outside a yard can still open a terminal and type yes, as it
//! can change the settings themselves.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, ErrorKind, IsTerminal, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use clap::ValueEnum;

use super::{Owner, refuse_tools_in_the_project, unknown, validate_tool_dirs};
use crate::escape::{escape_untrusted, is_plain_name, shell_name};
use crate::folders::refuse;
use crate::presets::{agent_program, find_agent_program, get_preset, way_to};
use crate::project_settings::{PromptIo, confirm_prompt};
use crate::rules::{add_global_tool_dirs, load_rules_of_the_files};
use crate::types::{
    CheckedDir, PresetKind, Refusal, RefusalKind, SandyardPaths, SandyardResult, shown_path,
};
use crate::yards::identify_project_to_use;

/// How many names of a folder the question shows.
const MAX_NAMES: usize = 10;
/// How much of one name.
const MAX_NAME_CHARS: usize = 60;
/// Nothing is counted beyond this, so that the question also comes soon for a whole toolchain.
const MAX_COUNT: usize = 10_000;

/// What Git itself looks for in a folder that could be its own.
const GIT_FOLDER: [&str; 3] = ["HEAD", "objects", "refs"];

const NOTHING: &str = "Nothing was added.";

/// Runs `sandyard tools add`.
pub(crate) fn run(paths: &SandyardPaths, folders: &[PathBuf]) -> SandyardResult<i32> {
    let is_terminal = [
        io::stdin().is_terminal(),
        io::stdout().is_terminal(),
        io::stderr().is_terminal(),
    ];
    if is_terminal.contains(&false) {
        let reason = format!(
            "`sandyard tools add` asks before it changes anything, so its input, its output and its \
             error output must all be a terminal. {NOTHING}"
        );
        return Err(Refusal::new(RefusalKind::InvalidCommand, reason)
            .with_hint("Type the command yourself, in a terminal."));
    }
    let config = shown_path(&paths.config_file);
    let rules = load_rules_of_the_files(paths, None)?;
    let owner = Owner::from_env(paths)?;
    // One bad folder on the list refuses every start, so an answer here would promise too much.
    let listed = validate_tool_dirs(&rules.tool_dirs, &owner).map_err(|e| {
        let reason = format!(
            "{}. It is in `tool_dirs` already, and no yard can start with it. {NOTHING}",
            e.message
        );
        Refusal::new(e.kind, reason).with_hint(format!(
            "Repair this folder, or delete it from `tool_dirs` in {config}. Then run the command again."
        ))
    })?;
    let mut new: Vec<CheckedDir> = Vec::new();
    for folder in folders {
        let dir = open(&owner, folder)?;
        if !listed
            .iter()
            .chain(&new)
            .any(|old| old.path() == dir.path())
        {
            new.push(dir);
        }
    }
    let mut stdout = io::stdout().lock();
    let failed = |e: io::Error| {
        let reason = format!("The question could not be shown: {e}. {NOTHING}");
        Refusal::new(RefusalKind::OutputFailed, reason)
    };
    if new.is_empty() {
        writeln!(
            stdout,
            "`tool_dirs` in {config} has this already. {NOTHING}"
        )
        .map_err(failed)?;
        return Ok(0);
    }
    let question = question(&owner, &listed, &new)?;
    writeln!(stdout, "{question}").map_err(failed)?;
    confirm_prompt(
        &mut PromptIo {
            interactive: true,
            flush_stdin: true,
            stdin: &mut io::stdin().lock(),
            stdout: &mut stdout,
        },
        "Add to `tool_dirs`? Type \"yes\" to confirm: ",
        NOTHING,
        "",
        NOTHING,
    )?;

    let dirs: Vec<_> = new.iter().map(|dir| dir.path().to_owned()).collect();
    add_global_tool_dirs(paths, &dirs, &rules.tool_dirs, || {
        same_as_shown(paths, &new)
    })?;
    // The list is written, so a terminal that is gone changes nothing about the result.
    let _ = writeln!(
        stdout,
        "Added. Yards that start from now on can read this.\nTo take a folder out again, delete it \
         from `tool_dirs` in {config}."
    );
    Ok(0)
}

/// Opens a folder that the owner has typed, if every yard may show it.
fn open(owner: &Owner, typed: &Path) -> SandyardResult<CheckedDir> {
    // Relative to the current folder, and without the `/` at the end that a shell completes.
    let full = std::path::absolute(typed).map_err(|e| refuse(format!("{typed:?}: {e}")))?;
    let full: PathBuf = full.components().collect();
    if !is_plain_name(full.as_os_str().as_bytes()) {
        let reason = format!(
            "The name of the tool folder {full:?} has something in it that nobody can see on a \
             screen. {NOTHING}"
        );
        return Err(refuse(reason).with_hint("Give the folder another name."));
    }
    owner.open(&full)
}

/// The folders that the owner has said yes to are still the same ones, and still allowed. `shown`
/// is open since before the question, so no other folder can have got its number.
fn same_as_shown(paths: &SandyardPaths, shown: &[CheckedDir]) -> SandyardResult<()> {
    let owner = Owner::from_env(paths)?;
    for dir in shown {
        let now = owner.open(dir.path())?;
        if (now.dev(), now.ino()) != (dir.dev(), dir.ino()) {
            let reason = format!(
                "The folder {:?} is no longer the one of the question. {NOTHING}",
                dir.path()
            );
            return Err(refuse(reason).with_hint("Run the command again, and read what it shows."));
        }
    }
    Ok(())
}

/// Everything that the owner should know before the answer.
fn question(owner: &Owner, listed: &[CheckedDir], new: &[CheckedDir]) -> SandyardResult<String> {
    let mut text = String::from("Let every yard read this:\n");
    for dir in new {
        text += &format!("\n  {:?}\n    {}\n", dir.path(), contents(dir)?);
    }
    let mut warnings = String::new();
    for dir in new {
        for project in projects_around(dir.path(), &owner.home) {
            warnings += &format!(
                "\nWARNING: {:?} lies in the Git project {project:?}. No yard of that project starts, \
                 and no `sandyard test` there, as long as `tool_dirs` has this folder: work of an agent \
                 that you land could bring other programs into it.\n",
                dir.path()
            );
        }
    }
    let except = |warnings: &str| match warnings.is_empty() {
        true => "",
        false => ", except in a project that a warning below names",
    };
    // Such a project is refused by `refuse_tools_in_the_project`, and one that only the program leads
    // into by `find_agent_program`.
    let no_yard = except(&warnings);
    let notes = agents(owner, listed, new, &mut warnings)?;
    let no_agent = except(&warnings);
    text += &format!(
        "\nEvery yard of every project can read it from its next start, and `sandyard test` too{no_yard}: \
         everything below it, and also what comes into it later. No yard can change it there. \
         Only a yard with a `tool_dirs` list of its own keeps that one.\n"
    );
    for note in notes {
        text += &format!("\n{note}{no_agent}.\n");
    }
    Ok(text + &warnings)
}

/// How much lies in a folder, and some of the names in it. Links are not followed.
fn contents(dir: &CheckedDir) -> SandyardResult<String> {
    let (mut names, mut count, mut is_all) = (Vec::new(), 0, true);
    let mut folders = vec![dir.fd_path()];
    let mut is_top = true;
    'all: while let Some(folder) = folders.pop() {
        let entries = match fs::read_dir(&folder) {
            Ok(entries) => entries,
            Err(e) if is_top => return Err(unknown(dir.path(), e)),
            Err(_) => {
                is_all = false;
                continue;
            }
        };
        for entry in entries {
            let Ok(entry) = entry else {
                is_all = false;
                break;
            };
            if count == MAX_COUNT {
                is_all = false;
                break 'all;
            }
            count += 1;
            let is_folder = entry.file_type().is_ok_and(|kind| kind.is_dir());
            if is_top {
                names.push((entry.file_name(), is_folder));
            }
            if is_folder {
                folders.push(entry.path());
            }
        }
        is_top = false;
    }
    names.sort();
    let shown: Vec<_> = (names.iter().take(MAX_NAMES))
        .map(|(name, is_folder)| {
            let end = if *is_folder { "/" } else { "" };
            let name = escape_untrusted(name.as_bytes(), MAX_NAME_CHARS);
            format!("\"{name}{end}\"")
        })
        .collect();
    let among = if shown.len() < count || !is_all {
        ", among them"
    } else {
        ""
    };
    Ok(match (count, is_all) {
        (0, true) => "It is empty now.".to_owned(),
        (0, false) => "What it holds cannot be listed.".to_owned(),
        (MAX_COUNT, false) => format!(
            "More than {count} files and folders{among}: {}",
            shown.join(", ")
        ),
        (_, false) => format!(
            "At least {count} files and folders{among}: {}",
            shown.join(", ")
        ),
        (1, true) => format!("One file or folder: {}", shown.join(", ")),
        (_, true) => format!("{count} files and folders{among}: {}", shown.join(", ")),
    })
}

/// Which agents a yard starts from the new folders. One that starts from another place today is a
/// warning, because the owner may have thought of a different program in the same folder. If a program
/// leads into a Git project that none of the new folders lies in, that comes to the `warnings`.
fn agents(
    owner: &Owner,
    listed: &[CheckedDir],
    new: &[CheckedDir],
    warnings: &mut String,
) -> SandyardResult<Vec<String>> {
    let all_paths: Vec<_> = (listed.iter().chain(new))
        .map(|dir| dir.path().to_owned())
        .collect();
    let all = validate_tool_dirs(&all_paths, owner)?;
    let mut notes = Vec::new();
    for &kind in PresetKind::value_variants() {
        let preset = get_preset(kind)?;
        let starts = |dirs: &[CheckedDir]| {
            let found = agent_program(&preset, dirs, owner);
            found.ok().map(|found| found.path)
        };
        let (now, then) = (starts(listed), starts(&all));
        if let Some(then) = then.as_ref().filter(|_| now != then) {
            let way = way_to(then.as_ref());
            let projects: BTreeSet<_> = (way.iter())
                .flat_map(|dir| projects_around(dir, &owner.home))
                .filter(|project| !new.iter().any(|dir| dir.path().starts_with(project)))
                .collect();
            for project in projects {
                // The same steps as a start in this project, so that the words are true.
                let start = identify_project_to_use(&owner.paths, project).and_then(|id| {
                    let there = Owner::from_env(&owner.paths)?.starting_in(&id);
                    refuse_tools_in_the_project(&all, &there)?;
                    let search = std::env::var_os("PATH");
                    find_agent_program(&preset, &all, &there, search.as_deref())
                });
                let does = if start.is_err() { "refuses" } else { "warns" };
                *warnings += &format!(
                    "\nWARNING: {then:?} leads into the Git project {project:?}. `sandyard run {kind}` \
                     {does} there, and work of an agent that you land there could put another program \
                     in its place for the yards of all other projects.\n"
                );
            }
        }
        match (now, then) {
            (None, Some(then)) => {
                notes.push(format!("`sandyard run {kind}` can then start {then:?}"));
            }
            (Some(now), Some(then)) if now != then => notes.push(format!(
                "WARNING: `sandyard run {kind}` starts {now:?} today. It will start {then:?} instead"
            )),
            _ => {}
        }
    }
    Ok(notes)
}

/// The command that a refused start prints for these folders. There is none for a folder that
/// [`run`] would refuse, and none where the owner should think first: a folder in a Git project gets
/// what is landed there, and one with a version in its name is gone with the next update. `way` are
/// all folders on the way to the program, also those in `dirs`.
pub(crate) fn command(dirs: &[PathBuf], way: &[PathBuf], owner: &Owner) -> Option<String> {
    let lies_in_a_project = |dir: &PathBuf| projects_around(dir, &owner.home).next().is_some();
    if dirs.iter().chain(way).any(lies_in_a_project) {
        return None;
    }
    let mut command = String::from("sandyard tools add --");
    for dir in dirs {
        let below = dir.strip_prefix(&owner.home).unwrap_or(dir);
        if open(owner, dir).is_err() || below.iter().any(|part| has_version(part.as_bytes())) {
            return None;
        }
        command += &format!(" {}", shell_name(dir.as_os_str().as_bytes()));
    }
    (!dirs.is_empty()).then_some(command)
}

/// The Git projects that a folder is or lies in: worktrees, and Git folders of another name. The home,
/// and what is above it, does not count: many owners keep their settings in such a one. A place that
/// cannot be looked at counts.
pub(crate) fn projects_around<'a>(dir: &'a Path, home: &'a Path) -> impl Iterator<Item = &'a Path> {
    let has = |dir: &Path, name: &str| {
        let there = dir.join(name).symlink_metadata();
        !there.is_err_and(|e| e.kind() == ErrorKind::NotFound)
    };
    let around = dir
        .ancestors()
        .take_while(move |dir| !home.starts_with(dir));
    around.filter(move |dir| {
        // The one in a worktree is named with that.
        let is_git_folder =
            || !dir.ends_with(".git") && GIT_FOLDER.iter().all(|name| has(dir, name));
        has(dir, ".git") || is_git_folder()
    })
}

/// Whether a name has a version in it: `1.83.0`, `v22`, `python@3`, `node-v22.1.0-linux-x64`.
fn has_version(name: &[u8]) -> bool {
    let is_dotted = |w: &[u8]| w[0].is_ascii_digit() && w[1] == b'.' && w[2].is_ascii_digit();
    let digits = name.iter().rev().take_while(|b| b.is_ascii_digit()).count();
    let head = &name[..name.len() - digits];
    let head = head.strip_suffix(b"v").unwrap_or(head);
    let is_number = digits > 0 && matches!(head.last(), None | Some(b'-' | b'@'));
    is_number || name.windows(3).any(is_dotted)
}
