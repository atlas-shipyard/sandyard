//! The rule for tool folders: which folders of the owner a yard may show, for reading only.
//!
//! In the home, a short list says what is allowed, because a list of forbidden names always
//! misses some. Every other hidden entry of the home counts as a secret place. Some owners keep
//! such entries as links into a folder of their own, so their real places are refused too.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::folders::{euid, open_checked_dir, refuse, trusted};
use crate::types::{CheckedDir, Refusal, SandyardPaths, SandyardResult};
use crate::wall::check_tool_place;

/// The hidden folders of a home that are allowed, with everything below them. The folders above
/// the last three also hold settings and sign-ins.
const TOOLS: &str = ".local/bin .local/lib .local/opt .nvm .volta .asdf .bun .deno .npm-global \
     .pyenv .proto/tools .cargo/bin .rustup/toolchains";
/// The same below `~/.local/share` or `XDG_DATA_HOME`. uv keeps its sign-ins beside its tools.
const DATA: &str = "claude mise fnm nvm pnpm volta uv/tools uv/python";

/// The device and the inode, which are the same for every name of a folder.
type Id = (u64, u64);

/// A folder or file and all folders above it.
fn ids(real: &Path) -> io::Result<Vec<Id>> {
    let id = |p: &Path| p.metadata().map(|m| (m.dev(), m.ino()));
    real.ancestors().map(id).collect()
}

/// Without this place, nobody can say whether a tool folder holds a secret.
fn unknown(place: &Path, e: io::Error) -> Refusal {
    refuse(format!("{place:?} cannot be looked at: {e}"))
        .with_hint("Give yourself the rights to read it, or repair it.")
}

/// A place by its own name, and the folders that really hold it.
type Place = (PathBuf, Vec<Id>);

/// What each tool folder is compared with, see [`Owner::add`], and Sandyard's own folders.
#[derive(Debug)]
pub struct Owner {
    mixed: Vec<Place>,
    secrets: Vec<Place>,
    pub(crate) paths: SandyardPaths,
}

impl Owner {
    /// The owner who has started this program.
    pub fn from_env(paths: &SandyardPaths) -> SandyardResult<Self> {
        Self::new(&account_home()?, |name| std::env::var_os(name), paths)
    }

    /// `account` is the home that the system knows, and `var` reads a variable. `HOME` can be
    /// another folder, and then both count.
    pub fn new(
        account: &Path,
        var: impl Fn(&str) -> Option<OsString>,
        paths: &SandyardPaths,
    ) -> SandyardResult<Self> {
        let mut owner = Self {
            mixed: Vec::new(),
            secrets: Vec::new(),
            paths: paths.clone(),
        };
        let place = |name: &str| {
            let dir = PathBuf::from(var(name).unwrap_or_default());
            // Every program takes an empty variable as none, but there is always a home.
            let is_none = name != "HOME" && dir.as_os_str().is_empty();
            if !dir.is_absolute() && !is_none {
                let reason = format!("{name} is {dir:?}, which is no full path");
                let hint = format!("Set {name} to the full path of the folder.");
                return Err(refuse(reason).with_hint(hint));
            }
            Ok((!is_none).then_some(dir))
        };
        let mut usual = Vec::new();
        let mut add_usual = |dir: &Path, names: &str| {
            usual.extend(names.split(' ').map(|name| dir.join(name)));
        };
        let mut settings = Vec::from_iter(place("XDG_CONFIG_HOME")?);
        let data = place("XDG_DATA_HOME")?;
        if let Some(data) = &data {
            add_usual(data, DATA);
            // The name that it has below the real home.
            if let Ok(real) = fs::canonicalize(data) {
                add_usual(&real, DATA);
            }
        }
        let mut homes = Vec::new();
        for home in [Some(account.to_owned()), place("HOME")?].iter().flatten() {
            let home = fs::canonicalize(home).map_err(|e| unknown(home, e))?;
            settings.push(home.join(".config"));
            add_usual(&home, TOOLS);
            add_usual(&home.join(".local/share"), DATA);
            homes.push(home);
        }
        for home in homes {
            owner.add(home, &usual, true)?;
        }
        data.map_or(Ok(()), |dir| owner.add(dir, &usual, false))?;
        for dir in settings {
            owner.add(dir.clone(), &[], false)?;
            if dir.is_dir() {
                let mut all = entries(&dir)?.into_iter();
                all.try_for_each(|entry| owner.add(entry, &[], false))?;
            }
        }
        for name in ["XDG_STATE_HOME", "XDG_CACHE_HOME"] {
            place(name)?.map_or(Ok(()), |dir| owner.add(dir, &[], false))?;
        }
        Ok(owner)
    }

    /// Counts a place as a secret one, unless it is a usual place for tools. A folder with a usual
    /// place somewhere below it is mixed, and there each entry counts in the same way. In a home
    /// these are only the hidden ones, and `snap`, where Ubuntu's own Firefox keeps passwords.
    fn add(&mut self, place: PathBuf, usual: &[PathBuf], is_home: bool) -> SandyardResult<()> {
        if usual.contains(&place) {
            return Ok(());
        }
        let real = match fs::canonicalize(&place).and_then(|real| ids(&real)) {
            Ok(real) => real,
            // A broken link or a circle leads to no secret.
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                return Ok(());
            }
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Ok(()),
            Err(e) => return Err(unknown(&place, e)),
        };
        if !place.is_dir() || !usual.iter().any(|usual| usual.starts_with(&place)) {
            self.secrets.push((place, real));
            return Ok(());
        }
        self.mixed.push((place.clone(), real));
        for entry in entries(&place)? {
            let name = entry.file_name().unwrap_or_default();
            if !is_home || name.as_bytes().starts_with(b".") || name == "snap" {
                self.add(entry, usual, false)?;
            }
        }
        Ok(())
    }

    /// Opens a tool folder, if the rule allows it.
    pub(crate) fn open(&self, dir: &Path) -> SandyardResult<CheckedDir> {
        let stop = |reason: String, step: &str| {
            Err(refuse(format!("The tool folder {dir:?} {reason}")).with_hint(step))
        };
        let unfit = |reason: String| {
            const STEP: &str = "Name a folder that exists and belongs to you. Nobody else may \
                 write to it or to a folder above it: chmod go-w takes that right away.";
            refuse(format!("The tool folder {dir:?} cannot be used: {reason}")).with_hint(STEP)
        };
        // All of them come along, also one that holds a vault of the owner.
        if let Some(place) = mount_in(dir).map_err(|e| unfit(e.to_string()))? {
            return stop(
                format!("is a mount, or has one inside: {place}"),
                "Unmount it, or choose a folder without a mount.",
            );
        }
        let real = trusted(dir).map_err(|e| unfit(e.message))?;
        if real != dir {
            return stop(
                format!("lies behind a link or `..`, and is really {real:?}"),
                "Name the real folder, if it holds only tools.",
            );
        }
        let own = ids(dir).map_err(|e| unfit(e.to_string()))?;
        let mut mixed = self.mixed.iter();
        if let Some((place, _)) = mixed.find(|(_, real)| real.contains(&own[0])) {
            return stop(
                format!("is or holds {place:?}, where more than tools can lie"),
                "Name only the folder that holds the tool.",
            );
        }
        let touches = |(_, secret): &&Place| own.contains(&secret[0]) || secret.contains(&own[0]);
        if let Some((place, _)) = self.secrets.iter().find(touches) {
            return stop(
                format!("is, holds or lies in the real place of {place:?}"),
                "Keys and sign-ins can lie there. Use a usual place such as ~/.local/bin, or a \
                 folder of your home that does not begin with a dot, such as ~/tools.",
            );
        }
        check_tool_place(dir, &self.paths)?;
        let above = dir.parent().unwrap_or(dir);
        open_checked_dir(above, dir.file_name().unwrap_or_default().as_ref())
            .map_err(|e| unfit(e.message))
    }
}

fn entries(dir: &Path) -> SandyardResult<Vec<PathBuf>> {
    let all = fs::read_dir(dir).and_then(|all| all.map(|entry| Ok(entry?.path())).collect());
    all.map_err(|e| unknown(dir, e))
}

/// The home of this user in the list of the system, also when `HOME` says something else.
fn account_home() -> SandyardResult<PathBuf> {
    let out = Command::new("/usr/bin/timeout")
        .args(["5", "/usr/bin/getent", "passwd", &euid().to_string()])
        .env_clear()
        .output()
        .map_err(refuse)?;
    let home = out.stdout.split(|&b| b == b':').nth(5);
    let home = home.filter(|home| home.starts_with(b"/"));
    home.map(|home| OsStr::from_bytes(home).into())
        .ok_or_else(|| {
            refuse("The system does not know your home folder")
                .with_hint("Look at the answer of: getent passwd $(id -u)")
        })
}

/// The first mount at this folder or below it.
fn mount_in(dir: &Path) -> io::Result<Option<String>> {
    // The kernel writes these two letters as numbers. The rules allow no tab and no line break.
    let dir = dir.to_string_lossy();
    let dir = dir.replace('\\', "\\134").replace(' ', "\\040");
    let mounts = fs::read("/proc/self/mountinfo")?;
    let mounts = String::from_utf8_lossy(&mounts);
    let mut places = mounts.lines().filter_map(|line| line.split(' ').nth(4));
    let place = places.find(|place| Path::new(place).starts_with(&dir));
    Ok(place.map(str::to_owned))
}

/// Opens each tool folder that the owner has listed, if the rule allows it. The wall compares the
/// open folders with their paths again and shows them for reading only.
pub fn validate_tool_dirs(dirs: &[PathBuf], owner: &Owner) -> SandyardResult<Vec<CheckedDir>> {
    dirs.iter().map(|dir| owner.open(dir)).collect()
}
