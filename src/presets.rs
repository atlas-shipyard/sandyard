//! Built-in agent presets (`claude` and `codex`; `grok` and `omp` refuse until they are
//! built) and sign-in presence checks.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::folders::{anchor, child, error, owned, pinned, refuse};
use crate::rules::parse_rules_toml;
use crate::tools::Owner;
use crate::types::{
    CheckedDir, PresetKind, PresetSpec, ProtectedEntryKind, ProtectedPath, ProtectedRoot, Refusal,
    RefusalKind, SandyardResult, escape_control_chars,
};
use crate::wall::{SYSTEM_BIN_DIRS, system_places};

pub mod claude;
pub mod codex;
pub mod grok;
pub mod omp;

#[derive(Clone, Copy)]
pub(crate) enum Setting {
    Locked(&'static str),
    ResetOnStart(&'static str),
    /// A file of the agent that stays writable. The function gives its JSON back without the
    /// settings that an earlier run could have left for this start.
    Cleaned(fn(&str) -> serde_json::Result<String>),
}

impl Setting {
    pub(crate) fn stays_writable(self) -> bool {
        !matches!(self, Setting::Locked(_))
    }
}

/// Settings are restored only in the yard home, never in the project.
pub(crate) fn setting(path: &ProtectedPath) -> Option<Setting> {
    if path.root != ProtectedRoot::YardHome || path.kind != ProtectedEntryKind::File {
        return None;
    }
    let cleaned = claude::STATE.map(|name| (name, Setting::Cleaned(claude::without_switches)));
    let mut all = codex::FILES.into_iter().chain(cleaned);
    all.find_map(|(name, setting)| (path.relative_path == Path::new(name)).then_some(setting))
}

/// Returns the preset specification for `kind`.
pub fn get_preset(kind: PresetKind) -> SandyardResult<PresetSpec> {
    match kind {
        PresetKind::Claude => claude::preset(),
        PresetKind::Codex => codex::preset(),
        // These refuse until they are built, so that no agent starts without its protections.
        PresetKind::Grok => grok::preset(),
        PresetKind::Omp => omp::preset(),
    }
}

/// What the preset accepts in the owner's name. The start message must show this text.
pub fn accepted_for_the_owner(kind: PresetKind) -> Option<&'static str> {
    match kind {
        PresetKind::Claude => Some(claude::ACCEPTED_WARNING),
        // Codex still asks the owner to open the folder in restricted mode.
        // The preset neither trusts the folder nor accepts a warning.
        PresetKind::Codex => None,
        PresetKind::Grok | PresetKind::Omp => None,
    }
}

/// Checks whether the preset's sign-in file already exists inside `yard_home`.
///
/// It asks only for the kind of the file and never opens it. The agent could have put a link
/// there, which would say something about a file outside the yard, so a link is refused.
pub fn has_sign_in(preset: &PresetSpec, yard_home: &Path) -> SandyardResult<bool> {
    let path = &preset.sign_in_rel_path;
    let stop = |reason: &str| {
        refuse(format!("{:?} {reason}", yard_home.join(path)))
            .with_hint("Look at it from outside the yard, delete it, and sign in again.")
    };
    let home = anchor(yard_home)?;
    let folder = Path::new(".").join(path.parent().unwrap_or(Path::new("")));
    let found = child(&home, &folder).and_then(|folder| {
        let name = path.file_name().unwrap_or_default();
        fs::symlink_metadata(pinned(&folder).join(name))
    });
    match found {
        Ok(m) if m.is_file() => owned(&m).map(|()| true),
        Ok(_) => Err(stop("is not an ordinary file")),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) if e.raw_os_error() == Some(libc::ENOSYS) => Err(error(e)),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => Err(stop("lies behind a link")),
        Err(e) => Err(stop(&format!("cannot be checked: {e}"))),
    }
}

/// Linux itself gives up after as many links.
const MAX_LINKS: usize = 40;

/// Version managers whose links and scripts stand in for a program, and the command that names
/// the real one. The yard has neither their settings nor their other programs.
const MANAGERS: [(&str, &str); 8] = [
    ("mise", "mise which"),
    ("asdf", "asdf which"),
    ("volta", "volta which"),
    ("volta-shim", "volta which"),
    ("fnm", "fnm exec --using=default which"),
    ("proto", "proto bin"),
    ("proto-shim", "proto bin"),
    ("pyenv", "pyenv which"),
];

/// Why a yard cannot start a program, and what would help.
struct Problem {
    reason: String,
    help: Help,
}

enum Help {
    /// The owner admits these folders.
    Admit(Vec<PathBuf>),
    /// This command names the real program.
    Ask(String),
    Install,
}

/// Finds the agent's program before a yard starts, and returns the path that starts it there.
///
/// It looks in the tool folders in their order, then in the `bin` of each one, and then where every
/// yard looks. A program counts only if the yard shows everything on the way to it, see [`walk`].
/// `search` is the `PATH` of the owner, which only helps to say what is missing. Nothing is started.
pub fn find_agent_program(
    preset: &PresetSpec,
    tool_dirs: &[CheckedDir],
    owner: &Owner,
    search: Option<&OsStr>,
) -> SandyardResult<PathBuf> {
    let name = preset.command.first().map_or("", String::as_str);
    let agent = &preset.display_name;
    let shown = shown_places(tool_dirs);
    let tools = || tool_dirs.iter().map(CheckedDir::path);
    let mut places: Vec<_> = tools().map(Path::to_owned).collect();
    places.extend(tools().map(|dir| dir.join("bin")));
    places.extend(SYSTEM_BIN_DIRS.map(PathBuf::from));
    places.extend(places_in(search));

    let stop = |reason: String, hint| {
        Refusal::new(RefusalKind::SetupFailed, format!("{reason}.")).with_hint(hint)
    };
    let mut first = None;
    for program in places.iter().map(|place| place.join(name)) {
        let problem = match look(&program, &shown) {
            Ok(false) => continue,
            Ok(true) => return Ok(program),
            Err(problem) => problem,
        };
        let hint = advice(problem.help, agent, tool_dirs, owner);
        let reason = format!(
            "A yard cannot start {agent}, because {program:?} {}",
            problem.reason
        );
        first.get_or_insert(stop(reason, hint));
    }
    Err(first.unwrap_or_else(|| {
        let hint = advice(Help::Install, agent, tool_dirs, owner);
        stop(format!("{agent} ({name}) is not installed"), hint)
    }))
}

/// Says why the agent that the owner's shell starts is not the one in the yard, and what would
/// let it in. `chosen` is the answer of [`find_agent_program`]. If a tool folder has decided, or
/// nothing is certain, there is nothing to say. Nothing is started.
pub fn passed_over(
    preset: &PresetSpec,
    tool_dirs: &[CheckedDir],
    owner: &Owner,
    search: Option<&OsStr>,
    chosen: &Path,
) -> Option<String> {
    if tool_dirs.iter().any(|dir| chosen.starts_with(dir.path())) {
        return None;
    }
    let name = preset.command.first()?;
    // A shell takes the first one that it can start.
    let can_start = |program: &PathBuf| {
        fs::metadata(program).is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0)
    };
    let program = places_in(search)
        .map(|dir| dir.join(name))
        .find(can_start)?;
    if fs::canonicalize(&program).ok()? == fs::canonicalize(chosen).ok()? {
        return None;
    }
    let problem = look(&program, &shown_places(tool_dirs)).err()?;
    Some(format!(
        "The first {name} in your PATH is not the one in the yard, because {program:?} {}.\n{}",
        problem.reason,
        advice(problem.help, &preset.display_name, tool_dirs, owner)
    ))
}

/// Everything that the yard shows of the owner's programs.
fn shown_places(tool_dirs: &[CheckedDir]) -> Vec<PathBuf> {
    let tools = tool_dirs.iter().map(|dir| dir.path().to_owned());
    tools.chain(system_places()).collect()
}

/// The real folders of a `PATH`, because the owner can admit no other ones.
fn places_in(search: Option<&OsStr>) -> impl Iterator<Item = PathBuf> {
    let all = std::env::split_paths(search.unwrap_or_default()).filter(|dir| dir.is_absolute());
    all.filter_map(|dir| fs::canonicalize(dir).ok())
}

fn advice(help: Help, agent: &str, tool_dirs: &[CheckedDir], owner: &Owner) -> String {
    let install = format!(
        "Install {agent} in a folder for tools, such as ~/.local/bin, and list it in tool_dirs."
    );
    match help {
        Help::Admit(dirs) => {
            admit(&dirs, tool_dirs, owner).unwrap_or_else(|e| format!("{}. {install}", e.message))
        }
        Help::Ask(command) => format!(
            "Run `{command}` outside the yard, and list the folder of the program that it names \
             in tool_dirs."
        ),
        Help::Install => install,
    }
}

/// The line of the settings that admits `dirs` beside the folders that are there already.
fn admit(dirs: &[PathBuf], tool_dirs: &[CheckedDir], owner: &Owner) -> SandyardResult<String> {
    let mut all: Vec<_> = tool_dirs.iter().map(CheckedDir::path).collect();
    for dir in dirs {
        owner.open(dir)?;
        all.push(dir);
    }
    all.sort();
    let line = toml::to_string(&BTreeMap::from([("tool_dirs", &all)])).map_err(refuse)?;
    // A message shows some letters in another way, and then the line would name another folder.
    let line = escape_control_chars(line.trim_end(), false);
    if !parse_rules_toml(&line).is_ok_and(|rules| rules.tool_dirs == all) {
        return Err(refuse(format!(
            "A name in {all:?} has letters that cannot be shown"
        )));
    }
    Ok(format!(
        "Write this line at the top of {:?}, in place of an older tool_dirs line. If the rules of \
         this yard have such a line, change that one instead.\n{line}",
        owner.paths.config_file
    ))
}

/// Says whether the yard can start `program`. `false` means that there is none.
fn look(program: &Path, shown: &[PathBuf]) -> Result<bool, Problem> {
    let Some((file, mut hidden)) = walk(program, shown)? else {
        return Ok(false);
    };
    if program.ends_with("codex")
        && !hidden.is_empty()
        && let Some(bin) = codex::npm_bin(&file)
    {
        return Err(problem(
            "is a Node launcher from npm and its package is outside the yard. The native Codex program can run directly",
            Help::Admit(vec![codex::whole_package(bin)]),
        ));
    }
    let mut script = String::new();
    if let Some(interpreter) = interpreter(&file) {
        let what = format!("is a script for {interpreter:?}, which ");
        // A full path replaces the folder in front of it.
        let places = SYSTEM_BIN_DIRS.map(|dir| Path::new(dir).join(&interpreter));
        let found = places.iter().find_map(|path| walk(path, shown).transpose());
        let found = found.unwrap_or_else(|| Err(problem("the yard does not have", Help::Install)));
        let (_, more) = found.map_err(|e| problem(format!("{what}{}", e.reason), e.help))?;
        if !more.is_empty() {
            script = what;
            hidden.extend(more);
        }
    }
    if hidden.is_empty() {
        return Ok(true);
    }
    if program.ends_with("codex") {
        hidden = hidden.into_iter().map(codex::whole_package).collect();
    }
    // A folder brings everything in it along.
    hidden.sort();
    hidden.dedup_by(|dir, outer| dir.starts_with(outer));
    let reason = format!("{script}needs folders that the yard does not show: {hidden:?}");
    Err(problem(reason, Help::Admit(hidden)))
}

fn problem(reason: impl Into<String>, help: Help) -> Problem {
    let reason = reason.into();
    Problem { reason, help }
}

/// Walks to `program` part by part, as Linux does, also through links in the middle and `..`
/// after them. Returns the file at the end, and the folders on the way that the yard would have
/// to show too. `None` means that there is no such program.
fn walk(program: &Path, shown: &[PathBuf]) -> Result<Option<(PathBuf, Vec<PathBuf>)>, Problem> {
    if program.symlink_metadata().is_err() {
        return Ok(None);
    }
    let parts = |path: &Path| -> Vec<_> { path.iter().rev().map(OsStr::to_owned).collect() };
    let mut rest = parts(program);
    let (mut done, mut hidden, mut links) = (PathBuf::from("/"), Vec::new(), 0);
    while let Some(part) = rest.pop() {
        let next = done.join(&part);
        let is_shown = if part == ".." {
            // The folders above a tool folder are in the yard too, but nothing else in them.
            shown
                .iter()
                .any(|s| done.starts_with(s) || s.starts_with(&done))
        } else {
            shown.iter().any(|s| next.starts_with(s))
        };
        let m = match next.symlink_metadata() {
            Ok(m) => m,
            Err(e) => {
                let reason = format!("leads to {next:?}, which cannot be opened: {e}");
                return Err(problem(reason, Help::Install));
            }
        };
        if !is_shown && (m.is_symlink() || part == ".." || rest.is_empty()) {
            hidden.push(done.clone());
        }
        if rest.is_empty()
            && let Some(problem) = manager(program, &part, &done, links > 0)
        {
            return Err(problem);
        }
        if m.is_symlink() {
            links += 1;
            if links > MAX_LINKS {
                return Err(problem("is a circle of links", Help::Install));
            }
            // If the link has vanished, the walk ends at its folder, which is no program.
            rest.extend(parts(&fs::read_link(&next).unwrap_or_default()));
        } else if part == ".." {
            done.pop();
        } else {
            done = next;
        }
    }
    let can_start = |m: fs::Metadata| m.is_file() && m.mode() & 0o111 != 0;
    if !done.symlink_metadata().is_ok_and(can_start) {
        let reason = format!("leads to {done:?}, which is no program that can be started");
        return Err(problem(reason, Help::Install));
    }
    Ok(Some((done, hidden)))
}

/// Refuses a version manager in the place of `program`. Some put a link to themselves there, and
/// others a script in a folder named `shims`.
fn manager(program: &Path, name: &OsStr, dir: &Path, is_target: bool) -> Option<Problem> {
    let is_shim = dir.ends_with("shims");
    // Its folder is `mise`, or `.asdf` in the home.
    let owns = |part: &OsStr, manager| part.to_string_lossy().trim_start_matches('.') == manager;
    let found = MANAGERS.iter().find(|(manager, _)| {
        (is_target && name == *manager) || (is_shim && dir.iter().any(|part| owns(part, *manager)))
    });
    if let Some((manager, command)) = found {
        let program = program.file_name().unwrap_or_default().to_string_lossy();
        let reason = format!("only calls the version manager {manager}");
        return Some(problem(reason, Help::Ask(format!("{command} {program}"))));
    }
    let reason = "is in a folder of shims, which only call a version manager";
    is_shim.then(|| problem(reason, Help::Install))
}

/// The program that a script names in its first line. With `env`, this is the name after it.
fn interpreter(file: &Path) -> Option<String> {
    let mut start = Vec::new();
    // Linux itself reads as much.
    let mut file = File::open(file).ok()?.take(256);
    file.read_to_end(&mut start).ok()?;
    let line = start.strip_prefix(b"#!")?.split(|b| *b == b'\n').next()?;
    let line = String::from_utf8_lossy(line);
    let mut words = line.split_whitespace();
    let program = words.next()?;
    let name = match program.ends_with("/env") {
        true => words.find(|word| !word.starts_with('-') && !word.contains('=')),
        false => None,
    };
    Some(name.unwrap_or(program).to_owned())
}
