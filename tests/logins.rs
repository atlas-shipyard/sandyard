//! The search for GitHub logins before each start. Every login in here is invented.
use sandyard::{folders::*, logins::check_no_github_logins, types::*};
use std::{
    ffi::{CString, OsStr},
    fs::{self, File, Permissions},
    os::unix::{
        ffi::OsStrExt,
        fs::{PermissionsExt, symlink},
        net::UnixListener,
    },
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

/// Parts of the planted logins. No message may hold one of them.
const USER: &str = "planteduser";
const SECRET: &str = "plantedsecret";
const TOKEN: &str = "ghp_plantedplantedplantedplanted1234";

struct Yard {
    _dir: tempfile::TempDir,
    home: PathBuf,
    copy: PathBuf,
}

impl Yard {
    fn new() -> Self {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let base = dir.path().canonicalize().unwrap();
        let (home, copy) = (base.join("home"), base.join("copy"));
        fs::create_dir_all(&home).unwrap();
        for folder in ["hooks", "info", "objects", "refs"] {
            fs::create_dir_all(copy.join(".git").join(folder)).unwrap();
        }
        fs::write(copy.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(copy.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
        let _dir = dir;
        Self { _dir, home, copy }
    }

    /// `home/…` or `copy/…`.
    fn path(&self, path: impl AsRef<Path>) -> PathBuf {
        self.home.parent().unwrap().join(path)
    }

    fn write(&self, path: &str, text: impl AsRef<[u8]>) {
        let path = self.path(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn check(&self) -> SandyardResult<()> {
        let open = |path: &Path| {
            open_checked_dir(path.parent().unwrap(), path.file_name().unwrap().as_ref())
        };
        let begin = Instant::now();
        let result = check_no_github_logins(&open(&self.home)?, &open(&self.copy)?);
        assert!(
            begin.elapsed() < Duration::from_secs(20),
            "it took too long"
        );
        result
    }

    /// The start is refused, the message names the place and says why, and shows no login.
    /// Returns the hint.
    fn refused(&self, kind: RefusalKind, path: &str, reason: &str) -> String {
        let Err(refusal) = self.check() else {
            panic!("{path} was accepted, expected: {reason}")
        };
        let text = refusal.to_string();
        assert_eq!(refusal.kind, kind, "{text}");
        let place = format!("{:?} ", self.path(path));
        assert!(refusal.message.contains(&place), "{path} is not in: {text}");
        assert!(refusal.message.contains(reason), "{reason}: {text}");
        for secret in [USER, SECRET, "planted"] {
            assert!(!text.contains(secret), "{path}: the login is shown: {text}");
        }
        refusal.hint.unwrap()
    }

    fn found(&self, path: &str, reason: &str) -> String {
        self.refused(RefusalKind::GithubLoginFound, path, reason)
    }

    fn unreadable(&self, path: &str, reason: &str) -> String {
        self.refused(RefusalKind::UnsafeFolder, path, reason)
    }

    /// The limit is reached, and the message says what was counted.
    fn too_many(&self) {
        let text = self.check().unwrap_err().to_string();
        assert!(text.contains("at most 10000 places"), "{text}");
        for place in ["copy/.git", "home/.ssh"] {
            assert!(text.contains(&format!("{:?}", self.path(place))), "{text}");
        }
        assert!(text.contains("Remove submodules, worktrees and keys"));
    }
}

/// Each line: the file, what it holds, and the reason of the refusal.
#[test]
fn a_login_in_each_usual_place_stops_the_start() {
    let address = "a GitHub token or an address with a login, in line";
    let remote = format!("[remote \"origin\"]\n\turl = https://{USER}:{SECRET}@github.com/o/p\n");
    let tool = format!("github.com:\n    user: {USER}\n    oauth_token: {SECRET}\n");
    let key = format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{SECRET}\n");
    let old_key = format!("-----BEGIN RSA PRIVATE KEY-----\n{SECRET}\n");
    let putty = format!("PuTTY-User-Key-File-3: ssh-ed25519\n{SECRET}\n");
    let stored = format!("https://x.test\nhttps://{USER}:{SECRET}@github.com\n");
    let netrc = format!("machine x.test login a password b\nmachine github.com\nlogin {SECRET}\n");
    let quoted = format!("machine \"API.github.com\" login {USER} password {SECRET}\n");
    let escaped = format!("machine \"git\\hub.com\" login {USER} password {SECRET}\n");
    let default = format!("default login {USER} password {SECRET}\n");
    let helper = "[credential]\n\thelper = store --file ~/planted\n";
    let for_github = "[credential \"https://github.com\"]\n\thelper = !planted\n";
    let header = format!("[http \"https://github.com/\"]\nextraheader = Authorization: {SECRET}\n");
    let instead = format!("[url \"https://{SECRET}@github.com/\"]\n\tinsteadOf = gh:\n");
    let push =
        format!("[remote \"a\"]\n\turl = /a\n\tpushurl = http://{SECRET}@www.GitHub.com/a\n");
    let ssh = format!("[remote \"a\"]\n\turl = ssh://git:{SECRET}@github.com/o/p\n");
    let module = format!("[submodule \"a\"]\n\tpath = a\n\turl = https://{SECRET}@github.com/a\n");
    let branch = format!("https://{USER}:{SECRET}@github.com/o/p#main\n");
    let other = format!("[remote \"a\"]\n\turl = https://oauth2:{TOKEN}@git.test/o/p\n");
    let comment = format!("# GitHub login\nmachine github.com login a password {SECRET}\n");
    let capitals = format!("MACHINE GitHub.com LOGIN a PASSWORD {SECRET}\n");
    let capital = format!("Default login a password {SECRET}\n");
    let company = format!("[remote \"a\"]\n\turl = https://{SECRET}@a.ghe.com/o/p\n");
    let raw = format!("[remote \"a\"]\n\turl = https://{SECRET}@raw.githubusercontent.com/o\n");
    let dot = format!("[remote \"a\"]\n\turl = https://{SECRET}@github.com./o/p\n");
    let cases: [(&str, &str, &str); 38] = [
        ("home/.netrc", &comment, "a login for GitHub, in line 2."),
        ("home/.netrc", &capitals, "a login for GitHub, in line 1."),
        ("home/.netrc", &capital, "a login for GitHub, in line 1."),
        ("copy/.git/config", &company, address),
        ("copy/.git/config", &raw, address),
        ("copy/.git/config", &dot, address),
        // Folders with the names of those that are left out in a Git folder.
        ("copy/.git/modules/objects/config", &remote, address),
        ("copy/.git/modules/info/hooks/config", &remote, address),
        ("home/.ssh/info/key", &key, "a private SSH key"),
        (
            "home/.config/gh/hosts.yml",
            &tool,
            "GitHub's tool, in line 3.",
        ),
        ("home/.config/hub", &tool, "GitHub's tool, in line 3."),
        ("home/.config/gh/config.yml", TOKEN, address),
        ("home/.git-credentials", &stored, "with a login, in line 2."),
        ("home/.config/git/credentials", &stored, address),
        ("home/.netrc", &netrc, "a login for GitHub, in line 2."),
        ("home/.netrc", &quoted, "a login for GitHub, in line 1."),
        ("home/.netrc", &escaped, "a login for GitHub, in line 1."),
        ("home/.netrc", &default, "a login for GitHub, in line 1."),
        ("home/.ssh/id_ed25519", &key, "a private SSH key"),
        ("home/.ssh/work/any name", &old_key, "a private SSH key"),
        ("home/.ssh/key.ppk", &putty, "a private SSH key"),
        (
            "home/.gitconfig",
            helper,
            "a helper that gives Git a login, in line 2.",
        ),
        (
            "home/.config/git/config",
            for_github,
            "a helper that gives Git",
        ),
        ("home/.gitconfig", &header, "a login that Git sends along"),
        ("home/.gitconfig", &instead, address),
        (
            "copy/.git/config",
            helper,
            "a helper that gives Git a login",
        ),
        ("copy/.git/config", &remote, "with a login, in line 2."),
        ("copy/.git/config", &push, address),
        ("copy/.git/config", &ssh, address),
        ("copy/.git/config", &other, address),
        ("copy/.git/config.worktree", &remote, address),
        ("copy/.git/worktrees/a/config.worktree", &remote, address),
        ("copy/.git/modules/a/config", &remote, address),
        (
            "copy/.git/modules/deep/name/modules/b/config",
            &remote,
            address,
        ),
        (
            "copy/.git/modules/a/worktrees/b/config.worktree",
            &remote,
            address,
        ),
        ("copy/.git/remotes/a", &branch, address),
        ("copy/.git/branches/a", &branch, address),
        ("copy/.gitmodules", &module, address),
    ];
    for (path, text, reason) in cases {
        let yard = Yard::new();
        yard.write("copy/.git/modules/a/HEAD", "ref: refs/heads/main\n");
        // The control: the same yard without the login.
        yard.check().unwrap();
        yard.write(path, text);
        let hint = yard.found(path, reason);
        let in_project = hint.starts_with("This file belongs to your project.");
        assert_eq!(in_project, path.ends_with(".gitmodules"), "{path}: {hint}");
    }
}

#[test]
fn each_form_of_a_token_is_found() {
    for begin in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"] {
        let yard = Yard::new();
        yard.write("home/.gitconfig", format!("# {begin}too_short\n"));
        yard.check().unwrap();
        yard.write(
            "home/.gitconfig",
            format!("\n# {begin}plantedplantedplanted\n"),
        );
        yard.found("home/.gitconfig", "in line 2.");
    }
}

#[test]
fn ordinary_files_do_not_stop_the_start() {
    let remotes = "\
        [remote \"a\"]\n\turl = https://github.com/owner/project\n\
        [remote \"b\"]\n\turl = git@github.com:owner/project.git\n\
        [remote \"c\"]\n\turl = ssh://git@github.com/owner/project\n\
        [remote \"d\"]\n\turl = https://github.com/@scope/project?a=b@c\n\
        [remote \"e\"]\n\turl = https://planted:login@git.test/owner/project\n\
        [remote \"f\"]\n\turl = https://planted:login@notgithub.com/owner/project\n";
    let others = "\
        [credential]\n\thelper =\n\
        [credential \"https://git.test\"]\n\thelper = store\n\
        [http \"https://git.test/\"]\n\textraheader = Authorization: planted\n\
        [http]\n\textraheader = X-Trace: 1\n\
        [include]\n\tpath = missing\n\
        # [credential] helper = store\n\
        [branch \"highs_and_lows_over_time_chart\"]\n\tremote = a\n\
        [branch \"fix/weighs_are_rounded_in_the_export\"]\n\tremote = a\n";
    let netrc = "# a comment\nmachine git.test login a password machine\n\
        machine github.company.example login a password 100%*\n";
    for (path, text) in [
        (
            "home/.config/gh/hosts.yml",
            "github.com:\n    user: a\n    git_protocol: https\n",
        ),
        (
            "home/.config/gh/config.yml",
            "version: 1\ngit_protocol: https\n",
        ),
        ("home/.git-credentials", "https://planted:login@git.test\n"),
        ("home/.netrc", netrc),
        ("home/.ssh/id_ed25519.pub", "ssh-ed25519 AAAAplanted a@b\n"),
        (
            "home/.ssh/known_hosts",
            "github.com ssh-ed25519 AAAAplanted\n",
        ),
        ("home/.ssh/config", "Host github.com\n  User git\n"),
        ("home/.gitconfig", others),
        ("home/.config/git/config", remotes),
        ("copy/.git/config", remotes),
        ("copy/.git/modules/a/config", remotes),
        (
            "copy/.gitmodules",
            "[submodule \"a\"]\n\tpath = a\n\turl = https://github.com/o/a\n",
        ),
        // Not one of the usual places, and the content of Git is not searched.
        ("copy/notes.txt", TOKEN),
        ("copy/.git/objects/aa/config", TOKEN),
        ("copy/.git/logs/HEAD", TOKEN),
    ] {
        let yard = Yard::new();
        yard.write(path, text);
        if let Err(refusal) = yard.check() {
            panic!("{path}: {refusal}");
        }
    }
    // Empty files, as Sandyard puts them in the place of missing ones.
    let yard = Yard::new();
    for path in ["home/.gitconfig", "copy/.git/config.worktree"] {
        yard.write(path, "");
    }
    fs::create_dir_all(yard.path("home/.config/git")).unwrap();
    yard.check().unwrap();
}

/// Runs Git for the tests without any settings of the owner.
fn git(dir: &Path, args: &[&str]) -> String {
    let mut git = Command::new("/usr/bin/git");
    git.env_clear().env("GIT_CONFIG_NOSYSTEM", "1");
    git.env("GIT_CONFIG_GLOBAL", "/dev/null").current_dir(dir);
    for setting in [
        "user.name=Test",
        "user.email=test@example.invalid",
        "protocol.file.allow=always",
    ] {
        git.args(["-c", setting]);
    }
    let out = git.args(args).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "git {args:?}: {err}");
    String::from_utf8(out.stdout).unwrap()
}

/// The names of sections follow rules of their own, and Git says here what they mean.
#[test]
fn unusual_names_of_a_section_still_count_as_github() {
    let matches = |yard: &Yard, key: &str| {
        let file = yard.path("home/.gitconfig");
        let file = file.to_str().unwrap();
        let url = "https://github.com/o/p";
        git(
            &yard.home,
            &["config", "--file", file, "--get-urlmatch", key, url],
        )
    };
    for name in ["https://gi\\thub.com", "https://github.*", "https://*.com/"] {
        let yard = Yard::new();
        yard.write(
            "home/.gitconfig",
            format!("[credential \"{name}\"]\nhelper = store\n"),
        );
        // Git compares the patterns of `credential` as those of `http`.
        assert_eq!(matches(&yard, "credential.helper"), "store\n", "{name}");
        yard.found("home/.gitconfig", "a helper that gives Git a login");
        yard.write(
            "home/.gitconfig",
            format!("[http \"{name}\"]\nextraheader = Authorization: {SECRET}\n"),
        );
        assert!(
            matches(&yard, "http.extraheader").contains(SECRET),
            "{name}"
        );
        yard.found("home/.gitconfig", "a login that Git sends along");
    }
    let yard = Yard::new();
    let name = "[credential \"gi%74hub.com\"]\nhelper = store\n";
    yard.write("home/.gitconfig", name);
    yard.found("home/.gitconfig", "a helper that gives Git a login");
    let name = format!("[url \"https://{SECRET}@gi\\thub.com/\"]\ninsteadOf = gh:\n");
    yard.write("home/.gitconfig", name);
    let file = yard.path("home/.gitconfig");
    let seen = git(
        &yard.home,
        &["config", "--file", file.to_str().unwrap(), "--list"],
    );
    assert!(seen.contains("@github.com/"), "the control failed: {seen}");
    yard.found("home/.gitconfig", "an address with a login");
}

/// Git must see the planted address, so that the test does not plant it in a place that nobody
/// reads. And our reader must understand the settings in the same way.
#[test]
fn unusual_ways_to_write_a_setting_do_not_hide_a_login() {
    let want = format!("https://{USER}:{SECRET}@github.com/o/p\n");
    for text in [
        format!("[remote \"a\"] url = https://{USER}:{SECRET}@github.com/o/p"),
        format!("[REMOTE \"a\"]\r\nURL=https://{USER}:{SECRET}@github.com/o/p\r\n"),
        format!("\u{feff}[remote \"a\"]\nurl = https://{USER}:\\\n{SECRET}@git\\\nhub.com/o/p"),
        format!("[remote \"a\"]\nurl = https://{USER}:{SECRET}@git\\\r\nhub.com/o/p"),
        format!("[remote.a]\nurl = \"https://{USER}:\"{SECRET}\"@github\".com/o/p ; a comment"),
        format!(
            "[a \"]\\\"\"]\nb\n# c \\\n[remote \"a\"]\nurl = ht\"tps://{USER}:{SECRET}@gi\"thub.com/o/p"
        ),
    ] {
        let yard = Yard::new();
        yard.write("copy/.git/config", &text);
        let file = yard.path("copy/.git/config");
        let seen = git(
            &yard.home,
            &["config", "--file", file.to_str().unwrap(), "remote.a.url"],
        );
        assert_eq!(seen, want, "the control failed: {text}");
        yard.found("copy/.git/config", "an address with a login, in line");
    }
}

#[test]
fn included_files_are_searched_too() {
    let login = format!("[remote \"a\"]\n\turl = https://{SECRET}@github.com/o/p\n");
    for (first, path, second) in [
        ("home/.gitconfig", "~/extra/one", "home/extra/one"),
        ("home/.gitconfig", "extra/one", "home/extra/one"),
        ("home/.gitconfig", "/home/yard/extra/one", "home/extra/one"),
        ("home/.gitconfig", "/work/shop/one", "copy/one"),
        ("home/.config/git/config", "../one", "home/.config/one"),
        ("copy/.git/config", "../one", "copy/one"),
        ("copy/.git/config", "\\\"a b\\\"", "copy/.git/\"a b\""),
        ("copy/.git/modules/a/config", "~/one", "home/one"),
    ] {
        for section in ["[include]", "[IncludeIf \"gitdir:/nowhere\"]"] {
            let yard = Yard::new();
            yard.write(first, format!("{section}\n\tPath = {path}\n"));
            yard.check().unwrap();
            yard.write(second, &login);
            yard.found(second, "an address with a login");
        }
    }
    for path in ["/etc/gitconfig", "~root/x", "%(prefix)/x"] {
        let yard = Yard::new();
        yard.write("home/.gitconfig", format!("[include]\npath = {path}\n"));
        let hint = yard.unreadable("home/.gitconfig", "names a place that is not in the yard");
        assert!(hint.starts_with("Remove the line"), "{hint}");
    }
    let yard = Yard::new();
    yard.write("home/.gitconfig", "[include]\npath = ../../x\n");
    let refusal = yard.check().unwrap_err();
    assert!(
        refusal.message.contains("lies outside the yard"),
        "{refusal}"
    );
    assert!(refusal.hint.unwrap().starts_with("Remove the line"));
}

/// Git itself makes the folders here, so that the test does not only know our idea of them.
#[test]
fn submodules_and_worktrees_made_by_git_are_searched() {
    let yard = Yard::new();
    let copy = yard.path("real");
    let part = yard.path("part");
    for dir in [&copy, &part] {
        fs::create_dir(dir).unwrap();
        git(dir, &["init", "-q", "--template="]);
        git(dir, &["commit", "-q", "--allow-empty", "-m", "first"]);
    }
    let add = |dir: &Path, args: &[&str]| {
        git(dir, &[&["submodule", "--quiet", "add"], args].concat());
    };
    add(&part, &[copy.to_str().unwrap(), "inner"]);
    git(&part, &["commit", "-q", "-m", "inner"]);
    add(
        &copy,
        &["--name", "long/name", part.to_str().unwrap(), "libs/part"],
    );
    git(
        &copy,
        &["submodule", "--quiet", "update", "--init", "--recursive"],
    );
    // A clone that became a submodule keeps its own `.git` folder.
    let own = copy.join("own");
    git(&copy, &["clone", "-q", part.to_str().unwrap(), "own"]);
    add(&copy, &["./own"]);
    let tree = yard.path("home/tree");
    git(&copy, &["worktree", "add", "-q", tree.to_str().unwrap()]);
    git(&copy, &["config", "extensions.worktreeConfig", "true"]);

    let yard = Yard { copy, ..yard };
    yard.check().unwrap();
    let address = format!("https://{USER}:{SECRET}@github.com/o/p");
    let part = yard.copy.join("libs/part");
    for (dir, options, place) in [
        (&yard.copy, &[][..], "real/.git/config"),
        (&part, &[], "real/.git/modules/long/name/config"),
        (
            &part.join("inner"),
            &[],
            "real/.git/modules/long/name/modules/inner/config",
        ),
        (&own, &[], "real/own/.git/config"),
        (
            &tree,
            &["--worktree"],
            "real/.git/worktrees/tree/config.worktree",
        ),
    ] {
        let config = |args: &[&str]| git(dir, &[&["config"], options, args].concat());
        config(&["remote.planted.url", &address]);
        let seen = git(dir, &["remote", "get-url", "planted"]);
        assert_eq!(seen.trim(), address, "the control failed");
        yard.found(place, "an address with a login");
        config(&["--unset", "remote.planted.url"]);
        yard.check().unwrap();
    }

    // A submodule whose small `.git` file leads to another place.
    let file = "real/libs/part/.git";
    yard.write("home/elsewhere/HEAD", "ref: refs/heads/main\n");
    yard.write("home/elsewhere/config", format!("[a]\nb = {address}\n"));
    yard.write(file, "gitdir: /home/yard/elsewhere\n");
    yard.found("home/elsewhere/config", "an address with a login");
    yard.write(file, "gitdir: /var/elsewhere\n");
    yard.unreadable(file, "names a place that is not in the yard");
    yard.write(file, "something else\n");
    yard.unreadable(file, "names a place that is not in the yard");
}

/// What an agent can put in the place of a file. Nothing of it is opened.
#[test]
fn links_pipes_and_other_things_stop_the_start_at_once() {
    let places = [
        "home/.netrc",
        "home/.ssh",
        "home/.ssh/a",
        "home/.ssh/a/b",
        "home/.config",
        "home/.config/gh",
        "home/.gitconfig",
        "copy/.git",
        "copy/.git/config",
        "copy/.git/modules",
        "copy/.git/modules/a",
        "copy/.git/worktrees/a/config.worktree",
        "copy/.gitmodules",
    ];
    for path in places {
        let yard = Yard::new();
        let target = yard.path(path);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        yard.write("outside", format!("https://{SECRET}@github.com\n"));
        let clear = || {
            if target.is_dir() && !target.is_symlink() {
                fs::remove_dir_all(&target).unwrap();
            } else if target.is_symlink() || target.exists() {
                fs::remove_file(&target).unwrap();
            }
        };
        // The refusal of `.config` names the first file that would be in it.
        let shown = match path {
            "home/.config" => "home/.config/git/config",
            "home/.config/gh" => "home/.config/gh/config.yml",
            _ => path,
        };
        for to in [yard.path("outside"), yard.home.clone(), "nowhere".into()] {
            clear();
            symlink(to, &target).unwrap();
            yard.unreadable(shown, "is a link, or lies behind one");
        }
        if shown != path || path == "copy/.git/modules" || path == "copy/.git/modules/a" {
            continue;
        }
        clear();
        let name = CString::new(target.as_os_str().as_bytes()).unwrap();
        // SAFETY: the name is live and ends with a zero.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        yard.unreadable(path, "is of another kind than expected");
        clear();
        // A short way to the folder, because the address of a socket may not be long.
        let folder = File::open(target.parent().unwrap()).unwrap();
        let short = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&folder));
        let name = target.file_name().unwrap();
        let _socket = UnixListener::bind(Path::new(&short).join(name)).unwrap();
        yard.unreadable(path, "is of another kind than expected");
    }
    let yard = Yard::new();
    yard.write("home/.ssh", "");
    yard.unreadable("home/.ssh", "is of another kind than expected");
    fs::create_dir(yard.path("home/.netrc")).unwrap();
    fs::remove_file(yard.path("home/.ssh")).unwrap();
    yard.unreadable("home/.netrc", "is of another kind than expected");
}

#[test]
fn places_without_rights_stop_the_start() {
    for (place, shown, reason) in [
        (
            "home/.netrc",
            "home/.netrc",
            "cannot be read: Permission denied",
        ),
        (
            "home/.ssh",
            "home/.ssh",
            "cannot be read: Permission denied",
        ),
        (
            "home/.config",
            "home/.config/git/config",
            "cannot be opened: Permission denied",
        ),
        (
            "copy/.git/modules/a",
            "copy/.git/modules/a",
            "cannot be read: Permission denied",
        ),
        (
            "copy/.git/config",
            "copy/.git/config",
            "cannot be read: Permission denied",
        ),
    ] {
        let yard = Yard::new();
        let path = yard.path(place);
        if place == "home/.netrc" {
            yard.write(place, "");
        } else if !path.exists() {
            fs::create_dir_all(&path).unwrap();
        }
        yard.check().unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o0)).unwrap();
        yard.unreadable(shown, reason);
        fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
    }
}

#[test]
fn large_files_long_lists_and_circles_come_to_an_end() {
    let yard = Yard::new();
    // It needs no space on the disk.
    yard.write("home/.netrc", "");
    let file = File::options().write(true).open(yard.path("home/.netrc"));
    file.unwrap().set_len(1 << 40).unwrap();
    yard.unreadable("home/.netrc", "is too large");
    // Several files share one limit.
    for (size, fine) in [(4 << 20, true), ((4 << 20) + 1, false)] {
        for path in ["home/.netrc", "home/.git-credentials"] {
            yard.write(path, vec![b'\n'; size]);
        }
        // The settings of the copy have 22 bytes.
        fs::write(yard.path("copy/.git/config"), "").unwrap();
        let result = yard.check();
        assert_eq!(result.is_ok(), fine, "{size}: {result:?}");
    }

    let yard = Yard::new();
    yard.write("home/.gitconfig", "[include]\npath = .gitconfig\n");
    yard.too_many();
    yard.write(
        "home/.gitconfig",
        "[include]\n".to_owned() + &"path=a\n".repeat(20_000),
    );
    yard.too_many();

    let yard = Yard::new();
    yard.write("copy/.gitmodules", "[submodule \"a\"]\n\tpath = .\n");
    yard.too_many();

    // Each file counts twice: once in the list and once when it is read.
    let yard = Yard::new();
    yard.write("home/.ssh/0", "");
    for n in 1..5_100 {
        File::create(yard.path(format!("home/.ssh/{n}"))).unwrap();
    }
    yard.too_many();
}

/// Files that cost much time with a reader that looks at some parts again and again.
#[test]
fn files_made_to_be_slow_are_not() {
    let long = 3 << 20;
    for text in [
        "://".repeat(long / 3),
        "x://".to_owned() + &"@".repeat(long),
        "[".repeat(long),
        "\"".repeat(long),
        "\\".repeat(long),
        format!("[{}]\n{}", "a".repeat(long), "b=c\n".repeat(long / 4)),
        format!(
            "[credential \"https://git.test{}\"]\n{}",
            "a".repeat(long),
            "helper=c\n".repeat(long / 9)
        ),
        "ghp_".repeat(long / 4),
    ] {
        let yard = Yard::new();
        yard.write("home/.gitconfig", text);
        // Only the time counts, and `check` measures it.
        let _ = yard.check();
    }
}

#[test]
fn a_deep_tree_comes_to_an_end() {
    let yard = Yard::new();
    let mut dir = File::open(yard.path("copy/.git")).unwrap();
    fs::create_dir(yard.path("copy/.git/modules")).unwrap();
    let mut name = "modules".to_owned();
    // Longer than a path may be, so each folder is made from the one above it.
    for _ in 0..30 {
        let below = format!(
            "/proc/self/fd/{}/{name}",
            std::os::fd::AsRawFd::as_raw_fd(&dir)
        );
        dir = File::open(&below).unwrap();
        name = "d".repeat(200);
        let here = format!(
            "/proc/self/fd/{}/{name}",
            std::os::fd::AsRawFd::as_raw_fd(&dir)
        );
        fs::create_dir(here).unwrap();
    }
    let refusal = yard.check().unwrap_err();
    assert!(refusal.message.contains("File name too long"), "{refusal}");
    remove_dir_no_follow(&yard.path("copy/.git/modules")).unwrap();
}

/// An address with a login can become a name, and a message names places.
#[test]
fn a_login_in_a_name_is_not_shown() {
    let yard = Yard::new();
    let bad = format!("https:/{USER}:{SECRET}@github.com/o/p");
    for path in [
        format!("copy/.git/modules/{bad}/config"),
        format!("copy/.git/modules/{TOKEN}/config"),
        format!("home/.ssh/{USER}@{SECRET}"),
    ] {
        yard.write(
            &path,
            format!("-----BEGIN PRIVATE KEY-----\n[a]\nb = https://{SECRET}@github.com"),
        );
        let shown = if path.starts_with("home") {
            "home/.ssh"
        } else {
            "copy/.git/modules"
        };
        yard.found(shown, "holds");
        fs::remove_file(yard.path(&path)).unwrap();
    }
    yard.write(
        "home/.gitconfig",
        format!("[include]\npath = {bad}\npath = /{bad}\n"),
    );
    yard.unreadable("home/.gitconfig", "names a place");
    // Names need not be text, and control characters do not reach the terminal.
    let yard = Yard::new();
    fs::create_dir(yard.path("home/.ssh")).unwrap();
    let odd = yard
        .path("home/.ssh")
        .join(OsStr::from_bytes(b"a\xff\x1b[31m\n"));
    fs::write(odd, "-----BEGIN PRIVATE KEY-----").unwrap();
    let text = yard.check().unwrap_err().to_string();
    assert!(text.contains("a private SSH key"), "{text}");
    assert!(!text.contains('\x1b'), "{text}");
}

/// Another program exchanges the file all the time. The far end of the link is never read, and
/// the search always comes back.
#[test]
fn files_that_change_meanwhile_are_safe() {
    let yard = Yard::new();
    yard.write("outside", format!("https://{USER}:{SECRET}@github.com\n"));
    let (netrc, new) = (yard.path("home/.netrc"), yard.path("home/new"));
    let done = AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                symlink("../outside", &new).unwrap();
                fs::rename(&new, &netrc).unwrap();
                fs::write(&new, "machine git.test\n").unwrap();
                fs::rename(&new, &netrc).unwrap();
                fs::remove_file(&netrc).unwrap();
            }
        });
        let results: Vec<_> = (0..300).map(|_| yard.check()).collect();
        done.store(true, Ordering::Relaxed);
        for refusal in results.into_iter().filter_map(Result::err) {
            assert!(refusal.message.contains("is a link"), "{refusal}");
        }
    });
}
