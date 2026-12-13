//! Pre-start scan for GitHub credentials in the yard home and copy.
//!
//! The agent could write all of these files during the last run. So nothing is started, also not
//! Git, no link is followed, only ordinary files are read, and there is a limit for their number
//! and size. Whatever cannot be read stops the start, because a login could be in it.
//!
//! This finds a login that somebody left in a usual place. It cannot find one that an agent has
//! hidden on purpose, for example in a file with a name of its own.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::folders::{child, error, pinned, refuse};
use crate::types::{
    CheckedDir, INSIDE_COPY_DIR, INSIDE_YARD_HOME, Refusal, RefusalKind, SandyardResult,
};

/// Files, folders and places together. Each submodule needs about 35.
const MAX_ENTRIES: usize = 10_000;
/// All files together. They are settings and keys, so a few kilobytes are usual.
const MAX_BYTES: usize = 8 << 20;

/// GitHub's own tokens begin like this, so they are found whatever stands around them.
const TOKENS: [&[u8]; 6] = [b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_", b"github_pat_"];
const TOKEN_LENGTH: usize = 20;
/// GitHub and its offers for companies. A company's own server has a name that nobody can know,
/// so there only the tokens are found.
const SERVERS: [&str; 3] = ["github.com", "ghe.com", "githubusercontent.com"];
/// Longer than every name in Git's settings that matters here. A long name before a long list of
/// settings would otherwise cost much time.
const LONGEST_SECTION: usize = 32;

/// The usual places in the home. A copy has only its project, with all its Git folders.
const HOME: [(&str, Look); 9] = [
    (".config/gh/hosts.yml", Look::Tool),
    (".config/gh/config.yml", Look::Tool),
    (".config/hub", Look::Tool),
    (".git-credentials", Look::Text),
    (".config/git/credentials", Look::Text),
    (".netrc", Look::Netrc),
    (".ssh", Look::KeyFolder),
    (".gitconfig", Look::Settings),
    (".config/git/config", Look::Settings),
];
/// Large folders in a Git folder that hold no settings.
const CONTENT: [&str; 6] = ["objects", "refs", "logs", "lfs", "hooks", "info"];

const FOUND: &str = "Remove it from outside the yard, then start again. An agent could already \
     have used it, so revoke it on GitHub too, unless you are sure that this never happened.";
const IN_THE_PROJECT: &str = "This file belongs to your project. Take the login out of the address \
     there and commit that. If only the copy has it, change the copy from outside the yard. A \
     token or a password must be revoked on GitHub too.";
const OUTSIDE: &str = "Remove the line that leads there, from outside the yard.";
const TOO_MANY: &str = "Remove submodules, worktrees and keys that this yard does not need. Also \
     look for a settings file of Git that includes itself.";
const UNREADABLE: &str = "Look at it from outside the yard. Then delete it, or make an ordinary \
     file or folder of it that you can read.";

/// What to look for in a place.
#[derive(Clone, Copy, PartialEq)]
enum Look {
    /// Only for what every file is searched for: a token, or an address with a login.
    Text,
    /// A file of GitHub's command line tool, or of the older `hub`.
    Tool,
    Netrc,
    KeyFolder,
    Key,
    /// Git's settings, with the files that they include.
    Settings,
    /// The list of submodules of a project.
    Submodules,
    /// A project folder: the copy itself or a submodule.
    Project,
    /// A folder like `.git`, or the small file in its place that names such a folder.
    GitFolder,
}

/// The home or the copy.
struct Tree<'a> {
    dir: File,
    host: &'a Path,
    inside: &'static str,
}

#[derive(Clone)]
struct Place<'a> {
    tree: &'a Tree<'a>,
    path: PathBuf,
}

impl Place<'_> {
    fn join(&self, name: impl AsRef<Path>) -> Self {
        Self {
            tree: self.tree,
            path: self.path.join(name),
        }
    }

    /// The path for a message. The agent may have chosen a part of it, and an address with a
    /// login can end up as the name of a submodule. So it stops before anything like that.
    fn name(&self) -> String {
        let mut shown = self.tree.host.to_owned();
        for part in &self.path {
            let bytes = part.as_bytes();
            if bytes.iter().any(|c| b"@:".contains(c)) || login(bytes).is_some() {
                return format!("Something with an unusual name in {shown:?}");
            }
            // There is no link in the path, so this is the folder above.
            if part == ".." {
                shown.pop();
            } else {
                shown.push(part);
            }
        }
        format!("{shown:?}")
    }

    fn unreadable(&self, reason: &str) -> Refusal {
        let name = self.name();
        refuse(format!(
            "{name} {reason}. So Sandyard cannot tell whether a GitHub login is in it."
        ))
        .with_hint(UNREADABLE)
    }

    /// Says what was found and in which line, but never shows it.
    fn found(&self, text: &[u8], at: usize, what: &str) -> Refusal {
        let line = 1 + text[..at].iter().filter(|&&c| c == b'\n').count();
        let message = format!("{} holds {what}, in line {line}.", self.name());
        let in_project = self.path.ends_with(".gitmodules");
        let hint = if in_project { IN_THE_PROJECT } else { FOUND };
        Refusal::new(RefusalKind::GithubLoginFound, message).with_hint(hint)
    }
}

/// Scans usual credential files (`gh`, Git credentials/helpers, `.netrc`, SSH keys)
/// and Git remote URLs as plain text without running any program. Refuses if any login
/// is found or any location cannot be inspected.
pub fn check_no_github_logins(yard_home: &CheckedDir, copy_dir: &CheckedDir) -> SandyardResult<()> {
    let tree = |dir: &'_ CheckedDir| dir.as_fd().try_clone_to_owned().map_err(error);
    let home = Tree {
        dir: tree(yard_home)?.into(),
        host: yard_home.path(),
        inside: INSIDE_YARD_HOME,
    };
    let copy = Tree {
        dir: tree(copy_dir)?.into(),
        host: copy_dir.path(),
        inside: INSIDE_COPY_DIR,
    };
    let mut search = Search {
        home: &home,
        copy: &copy,
        todo: Vec::new(),
        entries: 0,
        bytes: 0,
    };
    let start = |tree, path: &str| Place {
        tree,
        path: path.into(),
    };
    search.add(start(&copy, ""), Look::Project)?;
    for (path, look) in HOME {
        search.add(start(&home, path), look)?;
    }
    // A list and no recursion, so that deep folders cannot use up the stack.
    while let Some((place, look)) = search.todo.pop() {
        search.look(&place, look)?;
    }
    Ok(())
}

struct Search<'a> {
    home: &'a Tree<'a>,
    copy: &'a Tree<'a>,
    todo: Vec<(Place<'a>, Look)>,
    entries: usize,
    bytes: usize,
}

impl<'a> Search<'a> {
    /// Every place and every name in a folder counts, so a circle comes to an end too.
    fn count(&mut self) -> SandyardResult<()> {
        self.entries += 1;
        if self.entries > MAX_ENTRIES {
            let (git, ssh) = (self.copy.host.join(".git"), self.home.host.join(".ssh"));
            return Err(refuse(format!(
                "Sandyard looks for GitHub logins in at most {MAX_ENTRIES} places, and this yard \
                 has more. It counted {git:?} with all submodules and worktrees, {ssh:?}, and \
                 the settings files that Git includes."
            ))
            .with_hint(TOO_MANY));
        }
        Ok(())
    }

    fn add(&mut self, place: Place<'a>, look: Look) -> SandyardResult<()> {
        self.count()?;
        self.todo.push((place, look));
        Ok(())
    }

    fn look(&mut self, place: &Place<'a>, look: Look) -> SandyardResult<()> {
        if look == Look::Project {
            self.add(place.join(".git"), Look::GitFolder)?;
            return self.add(place.join(".gitmodules"), Look::Submodules);
        }
        let Some(file) = open(place)? else {
            return Ok(());
        };
        let kind = file.metadata().map_err(error)?;
        if kind.is_dir() && matches!(look, Look::GitFolder | Look::KeyFolder) {
            return self.folder(place, &file, look);
        }
        if !kind.is_file() || look == Look::KeyFolder {
            return Err(place.unreadable("is of another kind than expected"));
        }
        let text = self.read(place, &file)?;
        if let Some(at) = login(&text) {
            return Err(place.found(&text, at, "a GitHub token or an address with a login"));
        }
        let has = |words: &str| {
            text.windows(words.len())
                .position(|w| w == words.as_bytes())
        };
        let (at, what) = match look {
            Look::Settings | Look::Submodules => return self.settings(place, &text, look),
            Look::GitFolder => {
                let target = text.strip_prefix(b"gitdir:").unwrap_or_default();
                return self.follow(place, target.trim_ascii(), look);
            }
            Look::Tool => (has("oauth_token"), "a login of GitHub's tool"),
            Look::Netrc => (netrc(&text), "a login for GitHub"),
            Look::Key => (
                has("PRIVATE KEY-----").or_else(|| has("PuTTY-User-Key-File")),
                "a private SSH key",
            ),
            _ => return Ok(()),
        };
        at.map_or(Ok(()), |at| Err(place.found(&text, at, what)))
    }

    fn read(&mut self, place: &Place, file: &File) -> SandyardResult<Vec<u8>> {
        let failed = |e: std::io::Error| place.unreadable(&format!("cannot be read: {e}"));
        let left = MAX_BYTES - self.bytes;
        let mut text = Vec::new();
        File::options()
            .read(true)
            // Another program can hold back whoever opens a file. This does not wait for it.
            .custom_flags(libc::O_NONBLOCK)
            .open(pinned(file))
            .and_then(|f| f.take(left as u64 + 1).read_to_end(&mut text))
            .map_err(failed)?;
        if text.len() > left {
            let limit = MAX_BYTES >> 20;
            let reason = format!("is too large: all these files together may have {limit} MiB");
            return Err(place.unreadable(&reason));
        }
        self.bytes += text.len();
        Ok(text)
    }

    fn folder(&mut self, place: &Place<'a>, dir: &File, look: Look) -> SandyardResult<()> {
        let failed = |e: std::io::Error| place.unreadable(&format!("cannot be read: {e}"));
        let mut found = Vec::new();
        for entry in fs::read_dir(pinned(dir)).map_err(failed)? {
            let entry = entry.map_err(failed)?;
            self.count()?;
            found.push((entry.file_name(), entry.file_type().map_err(failed)?));
        }
        // The folders between `modules` and the Git folder of a submodule have no `HEAD`, and a
        // submodule can have any name.
        let in_git = look == Look::GitFolder;
        let is_git = in_git && found.iter().any(|(name, _)| name == "HEAD");
        // Git still reads addresses of remotes from the files in these two.
        let old = place.path.ends_with("remotes") || place.path.ends_with("branches");
        for (name, kind) in found {
            let next = if kind.is_dir() {
                if is_git && CONTENT.iter().any(|c| name == *c) {
                    continue;
                }
                look
            } else if !in_git {
                Look::Key
            } else if name == "config" || name == "config.worktree" {
                Look::Settings
            } else if old || kind.is_symlink() {
                Look::Text
            } else {
                continue;
            };
            self.add(place.join(name), next)?;
        }
        Ok(())
    }

    fn settings(&mut self, place: &Place<'a>, text: &[u8], look: Look) -> SandyardResult<()> {
        each_setting(text, |at, name, for_github, value| {
            let found = |what| Err(place.found(text, at, what));
            if login(value).is_some() {
                return found("an address with a login");
            }
            match name {
                b"credential.helper" if for_github && !value.is_empty() => {
                    found("a helper that gives Git a login")
                }
                b"http.extraheader"
                    if for_github && value.to_ascii_lowercase().starts_with(b"authorization") =>
                {
                    found("a login that Git sends along")
                }
                // Whatever the condition of an `includeIf` is, it can be true later.
                b"include.path" | b"includeif.path" if look == Look::Settings => {
                    self.follow(place, value, look)
                }
                b"submodule.path" if look == Look::Submodules => {
                    let mut folder = place.clone();
                    folder.path.set_file_name(OsStr::from_bytes(value));
                    self.add(folder, Look::Project)
                }
                _ => Ok(()),
            }
        })
    }

    /// Adds the file or folder that `place` names, as the yard sees it.
    fn follow(&mut self, place: &Place<'a>, target: &[u8], look: Look) -> SandyardResult<()> {
        let path = Path::new(OsStr::from_bytes(target));
        let (tree, path) = if let Ok(rest) = path.strip_prefix("~") {
            (self.home, rest.to_owned())
        } else if let Some((tree, rest)) = [self.home, self.copy]
            .into_iter()
            .find_map(|t| Some((t, path.strip_prefix(t.inside).ok()?)))
        {
            (tree, rest.to_owned())
        } else if target.is_empty() || path.is_absolute() || b"~%".contains(&target[0]) {
            return Err(place
                .unreadable("names a place that is not in the yard")
                .with_hint(OUTSIDE));
        } else {
            let folder = place.path.parent().unwrap_or(Path::new(""));
            (place.tree, folder.join(path))
        };
        self.add(Place { tree, path }, look)
    }
}

/// Opens a place without waiting for anybody, whatever it is. The kernel itself refuses links
/// and everything outside the home or the copy.
fn open(place: &Place) -> SandyardResult<Option<File>> {
    child(&place.tree.dir, &place.path)
        .map(Some)
        .or_else(|e| match e.kind() {
            ErrorKind::NotFound | ErrorKind::NotADirectory => Ok(None),
            _ => Err(match e.raw_os_error() {
                Some(libc::ENOSYS) => error(e),
                Some(libc::ELOOP) => place.unreadable("is a link, or lies behind one"),
                Some(libc::EXDEV) => place.unreadable("lies outside the yard").with_hint(OUTSIDE),
                _ => place.unreadable(&format!("cannot be opened: {e}")),
            }),
        })
}

/// Finds a token of GitHub, or an address of GitHub with a login in it.
fn login(text: &[u8]) -> Option<usize> {
    let letter = |c: &u8| c.is_ascii_alphanumeric() || *c == b'_';
    (0..text.len()).find(|&at| {
        let rest = &text[at..];
        // Otherwise a branch with a name like `highs_and_lows` would count.
        let in_word = text[..at].last().is_some_and(letter);
        rest.strip_prefix(b"://")
            .is_some_and(|rest| login_in_address(&text[..at], rest))
            || !in_word
                && TOKENS.iter().any(|token| {
                    let rest = rest
                        .strip_prefix(*token)
                        .and_then(|r| r.get(..TOKEN_LENGTH));
                    rest.is_some_and(|r| r.iter().all(letter))
                })
    })
}

/// A name alone counts too, because a token can stand in its place. Only for SSH it is the usual
/// `git`, and the login is a key.
fn login_in_address(scheme: &[u8], rest: &[u8]) -> bool {
    let (user, host) = server(rest);
    let ssh = scheme.ends_with(b"ssh") || scheme.ends_with(b"ssh+git");
    let has_login = if ssh {
        user.contains(&b':')
    } else {
        !user.is_empty()
    };
    has_login && is_github(host)
}

/// Splits the part of an address after `://` into the login and the name of the server.
fn server(rest: &[u8]) -> (&[u8], &[u8]) {
    let end = |c: &u8| b"/?#".contains(c) || c.is_ascii_whitespace() || c.is_ascii_control();
    let rest = &rest[..rest.iter().position(end).unwrap_or(rest.len())];
    let at = rest.iter().rposition(|&c| c == b'@');
    let (user, host) = at.map_or((&b""[..], rest), |at| (&rest[..at], &rest[at + 1..]));
    let other = |c: &u8| !c.is_ascii_alphanumeric() && !b"-.*%".contains(c);
    let length = host.iter().position(other).unwrap_or(host.len());
    (user, &host[..length])
}

/// Git accepts `*` and `%` in the name of a server, and both can stand for GitHub.
fn is_github(host: &[u8]) -> bool {
    host.iter().any(|c| b"*%".contains(c)) || names_github(host)
}

fn names_github(host: &[u8]) -> bool {
    let host = host.to_ascii_lowercase();
    let host = host.strip_suffix(b".").unwrap_or(&host);
    SERVERS.iter().any(|name| {
        host.strip_suffix(name.as_bytes())
            .is_some_and(|rest| rest.is_empty() || rest.ends_with(b"."))
    })
}

/// Finds a name of GitHub in a `.netrc`, or the entry for every server without its own. A name
/// counts only as a whole word, so `github.company.example` passes. Between quotes, curl reads
/// `git\hub.com` as `github.com`, so a backslash does not count.
fn netrc(text: &[u8]) -> Option<usize> {
    let mut at = 0;
    for word in text.split(|b| b.is_ascii_whitespace() || *b == b'"') {
        let name: Vec<u8> = word.iter().copied().filter(|b| *b != b'\\').collect();
        if name.eq_ignore_ascii_case(b"default") || names_github(&name) {
            return Some(at);
        }
        at += word.len() + 1;
    }
    None
}

/// Reads Git's settings as Git does. A line that Git would refuse is skipped.
///
/// `see` gets the place in the file, a name such as `credential.helper`, whether the section is
/// for every server or for GitHub, and the value. The quoted part of a section can be an address
/// too, so it comes as a value of its own, with a name that ends with a dot.
fn each_setting(
    text: &[u8],
    mut see: impl FnMut(usize, &[u8], bool, &[u8]) -> SandyardResult<()>,
) -> SandyardResult<()> {
    let (mut section, mut for_github) = (Vec::new(), true);
    let mut at = 0;
    while let Some(&c) = text.get(at) {
        let start = at;
        if c == b'[' {
            let name = words(text, start + 1, b"]", &mut at);
            at += 1;
            let end = name.iter().position(|c| b" \t.".contains(c));
            let end = end.unwrap_or(name.len());
            section = name[..end].to_ascii_lowercase();
            section.truncate(LONGEST_SECTION);
            section.push(b'.');
            let part = name.get(end + 1..).unwrap_or_default().trim_ascii();
            let address = part
                .windows(3)
                .position(|w| w == b"://")
                .map_or(0, |n| n + 3);
            let host = server(&part[address..]).1;
            for_github = host.is_empty() || is_github(host);
            see(start, &section, for_github, part)?;
        } else if c == b'#' || c == b';' {
            at += text[at..].iter().take_while(|&&c| c != b'\n').count();
        } else if c.is_ascii_alphanumeric() {
            let letter = |c: &&u8| c.is_ascii_alphanumeric() || **c == b'-';
            at += text[at..].iter().take_while(letter).count();
            let name = [&section, &text[start..at]].concat().to_ascii_lowercase();
            at += text[at..].iter().take_while(|c| b" \t".contains(c)).count();
            if text.get(at) == Some(&b'=') {
                let value = words(text, at + 1, b"#;", &mut at);
                see(start, &name, for_github, value.trim_ascii())?;
            }
        } else {
            at += 1;
        }
    }
    Ok(())
}

/// Reads up to the end of the line or one of the `last` signs, and leaves `end` there. Resolves
/// quotes and backslashes. One of them at the end of a line joins it with the next. In the name of
/// a section, which ends with `]`, `\t` is only a `t`.
fn words(text: &[u8], from: usize, last: &[u8], end: &mut usize) -> Vec<u8> {
    let (mut value, mut quoted, mut at) = (Vec::new(), false, from);
    let in_name = last == b"]";
    while let Some(&c) = text.get(at) {
        if c == b'\n' || (!quoted && last.contains(&c)) {
            break;
        }
        at += 1;
        match c {
            b'"' => quoted = !quoted,
            b'\\' => {
                at += usize::from(text[at..].starts_with(b"\r\n"));
                match text.get(at) {
                    Some(b'\n') | None => (),
                    Some(b'n') if !in_name => value.push(b'\n'),
                    Some(b't') if !in_name => value.push(b'\t'),
                    Some(&c) => value.push(c),
                }
                at += 1;
            }
            _ => value.push(c),
        }
    }
    *end = at;
    value
}
