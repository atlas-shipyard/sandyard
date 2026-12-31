//! The agent's own copy of the committed project, and the list of what stays outside.

use std::collections::{BTreeSet, HashMap};
use std::ffi::{OsStr, OsString};
use std::fmt::Write;
use std::fs;
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::escape::escape_untrusted;
use crate::folders::{ensure_private_dir, remove_dir_no_follow};
use crate::printed::{git_here, here};
use crate::safe_git::{Input, SafeGit, failed, record_place};
use crate::types::{
    CopyMetadata, OwnerRepoSummary, ProjectIdentity, RecordedPlace, Refusal, RefusalKind,
    SandyardResult,
};
use crate::yards::write_copy_metadata;

/// The clone and the search through the history take longer than other commands.
const LONG: Duration = Duration::from_secs(30 * 60);
/// After this many lines of files without a secret name, one line says how many more there are.
const MAX_LINES: usize = 200;
/// With more files of one kind than this, a folder becomes one line.
const MAX_IN_FOLDER: usize = 10;
const MAX_NAME: usize = 300;
/// What a longer path keeps of its folders. The file name has at most 255 bytes on a disk, and
/// stays complete even when each of them becomes `\xff`.
const MAX_FOLDERS: usize = 150;
const MAX_FILE_NAME: usize = 255 * 4;
/// Git knows the tree without files, also when it is not stored.
const EMPTY_TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

const NEUTRAL_NAME: &str = "Sandyard";
const NEUTRAL_ADDRESS: &str = "sandyard@localhost";

/// Typical names of files with a secret, in any folder, in small or capital letters.
const SECRET_NAMES: &[&str] = &[
    ".env",
    ".env.*",
    "*.env",
    ".envrc", // settings of a program
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "*.pem",
    "*.key",
    "*.ppk", // keys
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "*.kdbx", // stores of keys and passwords
    ".netrc",
    "_netrc",
    ".npmrc",
    ".pypirc",
    ".pgpass",
    ".htpasswd",
    ".git-credentials",
    "credentials",
    "credentials.json",
    "credentials.y*ml",
    "client_secret*.json",
    "service-account*.json",
    "service_account*.json",
    "secret.*",
    "secrets.*",
    "*.tfstate",
    "*.tfvars", // settings of servers
];
/// Examples that projects commit on purpose.
const NOT_SECRET: &[&str] = &[".env.example", ".env.sample", ".env.template", ".env.dist"];

/// The first line of the list of committed files whose names look like secrets.
pub(crate) const COMMITTED_SECRETS_TITLE: &str =
    "Committed, so the agent can read these files. Their names look like secrets:";

/// Inspects the owner's repository using the safe Git command to collect current branch,
/// HEAD commit, uncommitted/ignored exclusions, committed secret warnings, submodules, and LFS.
pub fn inspect_owner_repo(project: &ProjectIdentity) -> SandyardResult<OwnerRepoSummary> {
    let place = record_place(project)?;
    let (branch, head_commit) = branch_and_commit(&place)?;
    Ok(OwnerRepoSummary {
        uncommitted_excluded: left_out(&place)?,
        secret_warnings: secrets(&place, &head_commit)?,
        has_submodules: has_submodules(&place, &head_commit)?,
        has_git_lfs: has_git_lfs(&place, &head_commit)?,
        neutral_author: author(&place)?.2,
        place,
        branch,
        head_commit,
    })
}

/// Clones the owner's current branch with `--no-local` and no template directory into
/// `target_copy_dir`, removes the host remote, configures commit identity, and records metadata.
///
/// The copy grows beside its final name, as `NAME.new-…`. The rename comes last, after the
/// metadata. So a copy with its final name is complete, and only unfinished ones, which no agent
/// has seen, are ever deleted: at a failure, and the leftovers of a killed start at the next one.
/// Each has a name of its own, because the `git clone` of a killed start can go on for a while, and
/// removes its folder when it fails. The caller holds the lock of the yard.
pub fn create_initial_copy(
    project: &ProjectIdentity,
    target_copy_dir: &Path,
    meta_file: &Path,
) -> SandyardResult<CopyMetadata> {
    let wrong = |e: io::Error| {
        let path = escape_untrusted(target_copy_dir.as_os_str().as_encoded_bytes(), MAX_NAME);
        Refusal::new(
            RefusalKind::UnsafeFolder,
            format!("The copy \"{path}\": {e}."),
        )
        .with_hint("Check the folder and the space on its disk. Nothing was deleted from it.")
    };
    if fs::symlink_metadata(target_copy_dir).is_ok() {
        let path = escape_untrusted(target_copy_dir.as_os_str().as_encoded_bytes(), MAX_NAME);
        return Err(Refusal::new(
            RefusalKind::UnsafeFolder,
            format!("The copy \"{path}\" already exists."),
        )
        .with_hint(format!(
            "Sandyard never replaces a copy, because it can hold work of the agent. Look at that \
             work first. {}",
            crate::printed::CHOOSE_AGAIN
        )));
    }
    let mut prefix = target_copy_dir.file_name().unwrap_or_default().to_owned();
    prefix.push(".new");
    remove_leftovers(target_copy_dir, &prefix);
    crate::supervisor::check_start()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let now = now.map_or(0, |n| n.as_nanos());
    prefix.push(format!("-{}-{now}", std::process::id()));
    let unfinished = target_copy_dir.with_file_name(prefix);
    let build = || {
        let found = inspect_owner_repo(project)?;
        ensure_private_dir(&unfinished)?;
        clone(&found, &unfinished)?;
        let meta = CopyMetadata {
            offers: Vec::new(),
            review: None,
            branch: found.branch,
            base_commit: found.head_commit,
            place: found.place,
            reviewed_commit: None,
            reviewed_base: None,
            reviewed_branch: None,
            places_left_behind: 0,
            landing_started: None,
            landing_unsure: None,
            landed: None,
            given: vec![],
            taken_over: vec![],
            told: vec![],
            finished_review: None,
            uncommitted_excluded: found.uncommitted_excluded,
            secret_warnings: found.secret_warnings,
            has_submodules: found.has_submodules,
            has_git_lfs: found.has_git_lfs,
            neutral_author: found.neutral_author,
            last_run: None,
            last_landing: None,
        };
        crate::supervisor::check_start()?;
        write_copy_metadata(meta_file, &meta)?;
        fs::rename(&unfinished, target_copy_dir).map_err(wrong)?;
        Ok(meta)
    };
    build().inspect_err(|_| {
        // The reason of the failure is more important than that of a failed cleanup. The next
        // start tries the cleanup again.
        let _ = crate::supervisor::finish_cleanup(|| remove_dir_no_follow(&unfinished));
    })
}

/// A leftover that cannot be removed, for example because an old clone still writes into it, is in
/// nobody's way. The next start tries again.
pub(crate) fn remove_leftovers(target_copy_dir: &Path, prefix: &OsStr) {
    let entries = target_copy_dir.parent().map(fs::read_dir);
    for entry in entries.into_iter().flatten().flatten().flatten() {
        let name = entry.file_name();
        if name.as_bytes().starts_with(prefix.as_bytes()) {
            // This also removes a single file, and a link instead of its target.
            let _ = remove_dir_no_follow(&entry.path());
        }
    }
}

fn clone(found: &OwnerRepoSummary, copy: &Path) -> SandyardResult<()> {
    SafeGit::clone_of(&found.place)
        .args(["clone", "-q", "--no-local", "--template=", "--no-tags"])
        .args([
            "--single-branch",
            &format!("--branch={}", found.branch),
            "--",
        ])
        .args([&found.place.common_dir, copy])
        // Only for this command: its entry in the log of the branch would hold the owner's path.
        .setting("core.logAllRefUpdates", "false")
        .time_limit(LONG)
        .read()?;
    let git_dir = copy.join(".git");
    let own = |args: &[OsString]| SafeGit::own(&git_dir).args(args).read();
    let head = own(&["rev-parse", "--verify", "HEAD^{commit}"].map(Into::into))?;
    if head.trim_ascii() != found.head_commit.as_bytes() {
        return Err(Refusal::new(
            RefusalKind::BranchMoved,
            "Your branch got a new commit while the copy was made.",
        )
        .with_hint("Start again."));
    }
    own(&["remote", "remove", "origin"].map(Into::into))?;
    // Git 2.43 leaves this name behind, pointing at nothing, and `git fsck` calls that damage. Other
    // versions do not have it, which is no error here.
    let name = ["update-ref", "--no-deref", "-d", "refs/remotes/origin/HEAD"];
    own(&name.map(Into::into))?;
    let (name, address, _) = author(&found.place)?;
    own(&["config".into(), "user.name".into(), name])?;
    own(&["config".into(), "user.email".into(), address])?;
    Ok(())
}

// ------------------------------------------------------------------ what Git knows

pub(crate) fn branch_and_commit(place: &RecordedPlace) -> SandyardResult<(String, String)> {
    let unsupported = |message: String, hint: String| {
        Err(Refusal::new(RefusalKind::UnsupportedProject, message).with_hint(hint))
    };
    let head = SafeGit::owner(place)
        .args(["symbolic-ref", "-q", "HEAD"])
        .run()?;
    let Some(branch) = head.stdout.trim_ascii_end().strip_prefix(b"refs/heads/") else {
        // Git keeps its notes about a rebase in one of these folders.
        let notes = ["rebase-merge", "rebase-apply"];
        if notes.iter().any(|n| place.git_dir.join(n).is_dir()) {
            return unsupported(
                "The project is in the middle of a rebase.".into(),
                format!(
                    "Finish it with `{}`, or go back with `{}`. Then start again.",
                    git_here("rebase --continue"),
                    git_here("rebase --abort")
                ),
            );
        }
        return unsupported(
            "The project is not on a branch, so there is nothing to land the work on later.".into(),
            format!(
                "Change to a branch with `{}`, or make one with `{}`.",
                git_here("switch NAME"),
                git_here("switch -c NAME")
            ),
        );
    };
    let shown = escape_untrusted(branch, MAX_NAME);
    let Ok(branch) = String::from_utf8(branch.to_vec()) else {
        return unsupported(
            format!("The name of the branch \"{shown}\" is not UTF-8."),
            format!("Rename the branch with `{}`.", git_here("branch -m NAME")),
        );
    };
    let commit = SafeGit::owner(place)
        .args(["rev-parse", "-q", "--verify", "HEAD^{commit}"])
        .run()?;
    if commit.status_code != 0 {
        return unsupported(
            format!("The branch \"{shown}\" has no commit that Git can read."),
            "The agent gets committed files only. Make a first commit, and start again.".into(),
        );
    }
    let commit = String::from_utf8_lossy(commit.stdout.trim_ascii()).into_owned();
    Ok((branch, commit))
}

/// The owner's name and address for commits, and whether one of them is missing in the settings.
fn author(place: &RecordedPlace) -> SandyardResult<(OsString, OsString, bool)> {
    let read = |key| {
        let git = SafeGit::owner(place).args(["config", "--includes", "-z", "--get", key]);
        let output = git.run()?;
        if !matches!(output.status_code, 0 | 1) {
            return Err(failed("config", &output));
        }
        let value = output
            .stdout
            .strip_suffix(b"\0")
            .unwrap_or_default()
            .to_vec();
        // Git refuses to commit with a name that has only signs in it.
        let usable = String::from_utf8_lossy(&value)
            .chars()
            .any(char::is_alphanumeric);
        Ok(usable.then(|| OsString::from_vec(value)))
    };
    let (name, address) = (read("user.name")?, read("user.email")?);
    let neutral = name.is_none() || address.is_none();
    Ok((
        name.unwrap_or_else(|| NEUTRAL_NAME.into()),
        address.unwrap_or_else(|| NEUTRAL_ADDRESS.into()),
        neutral,
    ))
}

/// Entries of a submodule have this mode. A project can have one without a `.gitmodules` file.
fn has_submodules(place: &RecordedPlace, commit: &str) -> SandyardResult<bool> {
    let git = SafeGit::owner(place).args(["ls-tree", "-r", "-z", "--full-tree", commit]);
    Ok(git
        .read()?
        .split(|b| *b == 0)
        .any(|e| e.starts_with(b"160000 ")))
}

fn has_git_lfs(place: &RecordedPlace, commit: &str) -> SandyardResult<bool> {
    let git = SafeGit::owner(place)
        .args(["grep", "-q", "-G", "--no-textconv"])
        .args(["^[^#].*filter=lfs", commit])
        .args(["--", ":(glob)**/.gitattributes"]);
    let output = git.run()?;
    match output.status_code {
        0 => Ok(true),
        1 => Ok(false),
        _ => Err(failed("grep", &output)),
    }
}

// ------------------------------------------------------------------ what stays outside

pub(crate) fn left_out(place: &RecordedPlace) -> SandyardResult<Vec<String>> {
    let found = SafeGit::owner(place)
        // A submodule has settings of its own, which nobody has switched off. And a setting could
        // leave the new files out of this list.
        .args([
            "status",
            "--porcelain=v1",
            "-z",
            "--no-renames",
            "--ignored",
        ])
        .args(["--ignore-submodules=all", "--untracked-files=normal"])
        .read()?;
    Ok(left_out_lines(&found))
}

/// Turns the output of `git status -z` into lines: first each file with the name of a secret, and
/// then all others. Both parts are in the order of Git: changed, new, ignored.
fn left_out_lines(found: &[u8]) -> Vec<String> {
    // Two letters, a space and the name. Whole folders end with a slash.
    let entries = found.split(|b| *b == 0).filter(|e| e.len() > 3);
    let entries = entries.map(|entry| {
        let kind = match &entry[..2] {
            b"??" => "new",
            b"!!" => "ignored",
            _ => "changed",
        };
        (kind, &entry[3..])
    });
    let (secret, others): (Vec<_>, Vec<_>) = entries.partition(|(_, name)| is_secret(name));

    let mut count = HashMap::new();
    for (kind, name) in &others {
        *count.entry((*kind, split_path(name).0)).or_insert(0) += 1;
    }
    let mut shown = BTreeSet::new();
    let line = |kind: &str, name: &[u8]| format!("{kind} \"{}\"", show_path(name));
    let rest = others.iter().filter_map(|(kind, name)| {
        let folder = split_path(name).0;
        match count[&(*kind, folder)] {
            many if many > MAX_IN_FOLDER && !folder.is_empty() => {
                let first = shown.insert((*kind, folder));
                first.then(|| format!("{} ({many} entries)", line(kind, folder)))
            }
            _ => Some(line(kind, name)),
        }
    });
    let mut rest: Vec<_> = rest.collect();
    shorten(&mut rest);
    let mut lines: Vec<_> = secret.iter().map(|(kind, name)| line(kind, name)).collect();
    lines.append(&mut rest);
    lines
}

fn shorten(lines: &mut Vec<String>) {
    if lines.len() > MAX_LINES {
        let more = lines.len() - (MAX_LINES - 1);
        lines.truncate(MAX_LINES - 1);
        lines.push(format!("and {more} more"));
    }
}

/// The folders with their last slash, which can be empty, and the last name.
fn split_path(path: &[u8]) -> (&[u8], &[u8]) {
    let inner = path.strip_suffix(b"/").unwrap_or(path);
    let folders = inner.iter().rposition(|b| *b == b'/').map_or(0, |n| n + 1);
    path.split_at(folders)
}

fn show(name: &[u8]) -> String {
    escape_untrusted(name, MAX_NAME)
}

/// Like [`show`], but a long path loses some of its folders, and not the name of the file.
fn show_path(path: &[u8]) -> String {
    let whole = escape_untrusted(path, usize::MAX);
    let (folders, name) = split_path(path);
    if whole.chars().count() <= MAX_NAME || folders.is_empty() {
        return escape_untrusted(path, MAX_FILE_NAME);
    }
    let folders = escape_untrusted(&folders[..folders.len() - 1], MAX_FOLDERS);
    format!("{folders}/{}", escape_untrusted(name, MAX_FILE_NAME))
}

// ------------------------------------------------------------------ committed secrets

/// Whether a file has one of the names above. Git answers the same for committed files.
fn is_secret(path: &[u8]) -> bool {
    let name = split_path(path).1;
    let one_of = |names: &[&str]| names.iter().any(|n| matches_name(n.as_bytes(), name));
    one_of(SECRET_NAMES) && !one_of(NOT_SECRET)
}

/// `*` stands for any letters, also for none. Small and capital letters are the same.
fn matches_name(pattern: &[u8], name: &[u8]) -> bool {
    match (pattern.split_first(), name.split_first()) {
        (None, left) => left.is_none(),
        (Some((b'*', rest)), _) => (0..=name.len()).any(|n| matches_name(rest, &name[n..])),
        (Some((wanted, rest)), Some((letter, left))) => {
            wanted.eq_ignore_ascii_case(letter) && matches_name(rest, left)
        }
        (Some(_), None) => false,
    }
}

/// Names of committed files that typically hold a secret, in any commit that the agent receives.
fn secrets(place: &RecordedPlace, commit: &str) -> SandyardResult<Vec<String>> {
    let no_check = || Ok::<(), Refusal>(());
    let commits = SafeGit::owner(place)
        .args(["rev-list", commit])
        .time_limit(LONG)
        .read()?;
    secret_warnings(place, commit, commits, &no_check)
}

/// Names of committed files that typically hold a secret, only among the commits of `tip`
/// that `base` does not have.
pub(crate) fn new_secrets(
    place: &RecordedPlace,
    tip: &str,
    base: &str,
    check: &dyn Fn() -> SandyardResult<()>,
) -> SandyardResult<Vec<String>> {
    // `--ignore-missing` keeps the whole history when the owner's Git has deleted `base`,
    // which is the safe side.
    let commits = SafeGit::owner(place)
        .check(check)
        .args(["rev-list", "--ignore-missing", tip, "--not", base])
        .time_limit(LONG)
        .read()?;
    secret_warnings(place, tip, commits, check)
}

fn secret_warnings(
    place: &RecordedPlace,
    tip: &str,
    commits: Vec<u8>,
    check: &dyn Fn() -> SandyardResult<()>,
) -> SandyardResult<Vec<String>> {
    let in_any_folder = |names: &[&str], magic: &str| -> Vec<String> {
        names
            .iter()
            .map(|n| format!(":({magic},icase)**/{n}"))
            .collect()
    };
    let wanted = [
        in_any_folder(SECRET_NAMES, "glob"),
        in_any_folder(NOT_SECRET, "exclude,glob"),
    ]
    .concat();
    let git = || {
        SafeGit::owner(place)
            .check(check)
            .args([
                "diff-tree",
                "-r",
                "-z",
                "--name-only",
                "--no-renames",
                "--diff-filter=d",
            ])
            .time_limit(LONG)
    };
    let names = |output: Vec<u8>| -> BTreeSet<Vec<u8>> {
        let names = output.split(|b| *b == 0).filter(|n| !n.is_empty());
        names.map(<[u8]>::to_vec).collect()
    };
    let now = names(git().args([EMPTY_TREE, tip, "--"]).args(&wanted).read()?);

    // Every file of the history shows up when it is added or changed, compared with one of the
    // parents of a commit (-m) or in a commit without a parent (--root). One process looks at
    // all commits.
    let history = git()
        .args(["--stdin", "-m", "--root", "--no-commit-id", "--"])
        .args(&wanted)
        .input(Input::Bytes(commits))
        .read()?;
    let before = names(history);

    // Only files added or changed by the commits in `commits` count. Of those, the ones the
    // tree of `tip` still has are plain, and the rest were removed again.
    let lines = before
        .iter()
        .filter(|name| now.contains(*name))
        .map(|name| format!("\"{}\"", show_path(name)));
    let older = before.difference(&now);
    let older = older.map(|name| format!("\"{}\" (only in an older commit)", show_path(name)));
    Ok(lines.chain(older).collect())
}

// ------------------------------------------------------------------ the start message

/// What the owner reads at the start about the copy. The names of admitted files come as they are,
/// and everything else in it is escaped already.
pub fn start_message(
    project: &ProjectIdentity,
    meta: &CopyMetadata,
    admitted: &[String],
) -> String {
    let mut text = format!(
        "The agent works in its own copy of \"{}\", branch \"{}\", commit {:.12}.\n",
        show(project.project_name.as_bytes()),
        show(meta.branch.as_bytes()),
        meta.base_commit,
    );
    if let Some(folder) = &project.invoked_in_subdir {
        let folder = show(folder.as_os_str().as_encoded_bytes());
        let _ = writeln!(
            text,
            "You started in the folder \"{folder}\". The copy has the whole project."
        );
    }
    let list = |text: &mut String, title: &str, lines: &[String]| {
        if !lines.is_empty() {
            let _ = writeln!(text, "{title}\n  {}", lines.join("\n  "));
        }
    };
    let mut admitted: Vec<_> = admitted
        .iter()
        .map(|name| format!("\"{}\"", show_path(name.as_bytes())))
        .collect();
    let mut missing = meta.uncommitted_excluded.clone();
    missing.retain(|line| {
        let name = line.split_once(' ').map_or("", |(_, name)| name);
        !admitted.iter().any(|known| known == name)
    });
    list(
        &mut text,
        "Not committed, so the agent does not get:",
        &missing,
    );
    if !missing.is_empty() {
        let admit = here("sandyard admit FILE");
        let _ = writeln!(
            text,
            "To let one file in when no run uses this yard: {admit}"
        );
    }
    shorten(&mut admitted);
    // Also files of a folder that is only one line above.
    list(
        &mut text,
        "You have admitted, so the agent could read:",
        &admitted,
    );
    list(&mut text, COMMITTED_SECRETS_TITLE, &meta.secret_warnings);
    for (wanted, line) in [
        (
            meta.has_submodules,
            "The project uses submodules. Their folders are empty in the copy.",
        ),
        (
            meta.has_git_lfs,
            "The project uses Git LFS. The copy has only the pointers to those files.",
        ),
        (
            meta.neutral_author,
            "Your Git settings have no name or no address, so the copy uses a neutral one for commits. \
          Set `user.name` and `user.email` to change that for the next copy.",
        ),
    ] {
        if wanted {
            text += line;
            text.push('\n');
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(entries: &[String]) -> Vec<String> {
        left_out_lines(
            entries
                .iter()
                .map(|e| format!("{e}\0"))
                .collect::<String>()
                .as_bytes(),
        )
    }

    #[test]
    fn a_full_folder_becomes_one_line_and_the_list_has_an_end() {
        let logs = (0..10_000).map(|n| format!("!! logs/{n}.log"));
        let few = (0..MAX_IN_FOLDER).map(|n| format!("?? few/{n}"));
        let mut found: Vec<String> = vec![" M src/a b.rs".into()];
        found.extend(few);
        found.extend(["!! .env".into(), "!! build/".into()]);
        found.extend(logs);
        let shown = lines(&found);
        assert_eq!(shown.len(), 1 + 1 + MAX_IN_FOLDER + 2);
        assert_eq!(shown[0], "ignored \".env\"");
        assert_eq!(shown[1], "changed \"src/a b.rs\"");
        assert_eq!(shown[2], "new \"few/0\"");
        assert_eq!(
            shown[12..],
            ["ignored \"build/\"", "ignored \"logs/\" (10000 entries)"]
        );

        // In the project's own folder there is nothing to fold.
        let top: Vec<String> = (0..10_000).map(|n| format!("!! {n:05}")).collect();
        let shown = lines(&top);
        assert_eq!(shown.len(), MAX_LINES);
        assert_eq!(shown[198], "ignored \"00198\"");
        assert_eq!(shown[199], "and 9801 more");
        assert_eq!(
            lines(&top[..MAX_LINES]).last().unwrap(),
            "ignored \"00199\""
        );
    }

    #[test]
    fn a_name_cannot_pretend_to_be_another_line() {
        let shown = lines(&["?? a\nignored \"x\"".into(), "!! b\" (3 entries)".into()]);
        assert_eq!(
            shown,
            [r#"new "a\nignored \"x\"""#, r#"ignored "b\" (3 entries)""#]
        );
    }

    /// Neither many files beside it nor many files before it hide the name of a secret.
    #[test]
    fn a_secret_name_is_never_folded_or_cut() {
        let mut found: Vec<String> = (0..250).map(|n| format!("?? new{n}")).collect();
        found.extend((0..10).map(|n| format!("!! app/{n}.log")));
        found.extend(["!! app/.env", "!! app/.env.example"].map(String::from));
        found.extend((0..250).map(|n| format!("!! certs/{n}.PEM")));
        let shown = lines(&found);
        assert_eq!(shown[0], "ignored \"app/.env\"");
        assert_eq!(shown[1], "ignored \"certs/0.PEM\"");
        assert_eq!(shown[250], "ignored \"certs/249.PEM\"");
        assert_eq!(shown[251], "new \"new0\"");
        assert_eq!(shown.len(), 251 + MAX_LINES);
        // The secret does not count for the folder, and its example is an ordinary file.
        assert_eq!(shown.last().unwrap(), "and 52 more");
        assert_eq!(
            lines(&found[250..262])[1..],
            ["ignored \"app/\" (11 entries)"]
        );
    }

    #[test]
    fn names_of_secrets() {
        for (name, expected) in [
            (".env", true),
            ("a/.ENV.local", true),
            ("a/prod.env", true),
            ("id_rsa", true),
            ("credentials.yaml", true),
            ("credentials.yml", true),
            ("client_secret_1.json", true),
            (".env.example", false),
            ("a/.Env.Dist", false),
            ("id_rsa.pub", false),
            ("environment", false),
            (".env/readme", false),
            ("", false),
        ] {
            assert_eq!(is_secret(name.as_bytes()), expected, "{name}");
        }
    }

    #[test]
    fn a_long_path_keeps_its_file_name() {
        let folder = |letter: &str| letter.repeat(200);
        let path = format!("{}/ü{}/id_rsa", folder("a"), folder("b"));
        let expected = format!("{}\\…(253 more bytes)/id_rsa", "a".repeat(150));
        assert_eq!(show_path(path.as_bytes()), expected);
        assert_eq!(
            show_path(format!("{path}/").as_bytes()),
            format!("{expected}/")
        );
        let short = format!("{}/{}", folder("a"), "b".repeat(99));
        assert_eq!(show_path(short.as_bytes()), short);
        // Every name that a disk can hold stays complete.
        let odd = [b"x/".as_slice(), &[0xff; 250], b".env"].concat();
        assert_eq!(show_path(&odd), format!("x/{}.env", r"\xff".repeat(250)));
    }

    /// The owner commits after Sandyard has looked, and before the clone.
    #[test]
    fn a_branch_that_moves_is_refused() {
        let folder = tempfile::tempdir().unwrap();
        let owner = folder.path().canonicalize().unwrap().join("owner");
        let git_dir = owner.join(".git");
        let own = |args: &[&str]| {
            let output = SafeGit::own(&git_dir).args(args).read().unwrap();
            String::from_utf8(output).unwrap().trim().to_owned()
        };
        let path = owner.to_str().unwrap();
        own(&["init", "-q", "-b", "main", "--template=", path]);
        own(&["config", "user.name", "Owner"]);
        own(&["config", "user.email", "owner@example.invalid"]);
        let tree = own(&["hash-object", "-w", "-t", "tree", "--stdin"]);
        let commit = |message: &str| {
            let new = own(&["commit-tree", "-m", message, &tree]);
            own(&["update-ref", "refs/heads/main", &new]);
        };

        commit("one");
        let project = crate::yards::identify_project(&owner).unwrap();
        let found = inspect_owner_repo(&project).unwrap();
        clone(&found, &folder.path().join("same")).unwrap();
        commit("two");
        let refusal = clone(&found, &folder.path().join("moved")).unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::BranchMoved);
    }

    #[test]
    fn new_secrets_names_only_what_the_new_commits_bring() {
        let folder = tempfile::tempdir().unwrap();
        let owner = folder.path().canonicalize().unwrap().join("owner");
        let git_dir = owner.join(".git");
        let run_git = |args: &[&str], input: Input| -> String {
            let out = SafeGit::own(&git_dir)
                .args(args)
                .input(input)
                .read()
                .unwrap();
            String::from_utf8(out).unwrap().trim().to_owned()
        };
        run_git(
            &[
                "init",
                "-q",
                "-b",
                "main",
                "--template=",
                owner.to_str().unwrap(),
            ],
            Input::Nothing,
        );
        run_git(&["config", "user.name", "Owner"], Input::Nothing);
        run_git(
            &["config", "user.email", "owner@example.invalid"],
            Input::Nothing,
        );
        let blob = run_git(
            &["hash-object", "-w", "--stdin"],
            Input::Bytes(b"secret\n".to_vec()),
        );
        let changed_blob = run_git(
            &["hash-object", "-w", "--stdin"],
            Input::Bytes(b"a real key now\n".to_vec()),
        );
        let tree = |entries: &[&str]| {
            let lines = entries
                .iter()
                .map(|name| format!("100644 blob {blob}\t{name}"))
                .collect::<Vec<_>>()
                .join("\n");
            run_git(&["mktree"], Input::Bytes(format!("{lines}\n").into_bytes()))
        };
        let commit = |entries: &[&str], parent: Option<&str>, message: &str| {
            let tree_oid = tree(entries);
            let mut args = vec!["commit-tree", &tree_oid];
            if let Some(parent) = parent {
                args.extend(["-p", parent]);
            }
            args.extend(["-m", message]);
            run_git(&args, Input::Nothing)
        };
        let changed_tree = |entries: &[(&str, &str)]| {
            let lines = entries
                .iter()
                .map(|(name, oid)| format!("100644 blob {oid}\t{name}"))
                .collect::<Vec<_>>()
                .join("\n");
            run_git(&["mktree"], Input::Bytes(format!("{lines}\n").into_bytes()))
        };
        let changed_commit = |entries: &[(&str, &str)], parent: &str, message: &str| {
            let tree_oid = changed_tree(entries);
            run_git(
                &["commit-tree", &tree_oid, "-p", parent, "-m", message],
                Input::Nothing,
            )
        };
        let base = commit(&["old.env"], None, "base");
        // The next commit only changes `old.env`, to another blob.
        let changed_only = changed_commit(&[("old.env", &changed_blob)], &base, "change old.env");
        let added_env = commit(&["old.env", ".env"], Some(&base), "add .env");
        let added_key = commit(
            &["old.env", ".env", "server.key"],
            Some(&added_env),
            "add the key",
        );
        let removed_key = commit(&["old.env", ".env"], Some(&added_key), "remove the key");
        let tip = commit(
            &["old.env", ".env", ".env.example"],
            Some(&removed_key),
            "add an example",
        );
        run_git(&["update-ref", "refs/heads/main", &tip], Input::Nothing);

        let project = crate::yards::identify_project(&owner).unwrap();
        let place = record_place(&project).unwrap();
        let ok = || Ok::<(), Refusal>(());
        assert_eq!(
            new_secrets(&place, &tip, &base, &ok).unwrap(),
            vec!["\".env\"", "\"server.key\" (only in an older commit)",]
        );
        // A secret file of the base that a new commit only changes is named too.
        assert_eq!(
            new_secrets(&place, &changed_only, &base, &ok).unwrap(),
            vec!["\"old.env\""]
        );
        // A base that the repository does not have counts the whole history.
        assert_eq!(
            new_secrets(&place, &tip, &"0".repeat(40), &ok).unwrap(),
            vec![
                "\".env\"",
                "\"old.env\"",
                "\"server.key\" (only in an older commit)",
            ]
        );
    }
}
