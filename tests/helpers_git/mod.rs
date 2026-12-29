//! A throwaway project full of traps, for every test that runs Git near the owner's folder.
//!
//! Each trap is a program that Git can be made to start. It writes a marker of its own and then
//! behaves well, so a test can say exactly which trap ran. See `README.md` in this folder.
#![allow(dead_code)]

#[path = "../helpers/install.rs"]
pub mod install;
#[path = "../helpers/git.rs"]
pub mod test_git;

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

/// One program that Git starts because of a setting, an attribute or a file.
pub struct Trap {
    /// Name of the trap, and the beginning of the name of its marker.
    pub name: &'static str,
    /// First Git version that knows this kind of trap.
    pub since: (u32, u32),
    /// Sets the trap in the owner's folder, and nowhere else.
    arm: fn(&TrapProject),
    /// Plain Git commands that spring it, one per line. `OK` is a commit of the agent.
    pub control: &'static str,
}

const OLD: (u32, u32) = (2, 0);

/// Traps that can all be set together without getting in the way of an ordinary Git command.
pub const TRAPS: &[Trap] = &[
    Trap {
        name: "hook-folder",
        since: OLD,
        arm: |p| {
            for event in HOOKS {
                let hook = p.owner.join(".git/hooks").join(event);
                let _ = fs::remove_file(&hook);
                symlink(p.script(&format!("hook-folder.{event}"), PASS), hook).unwrap();
            }
        },
        control: "checkout -q -b aside\ncheckout -q main\nmerge -q --ff-only OK",
    },
    Trap {
        name: "hook-setting",
        since: (2, 54),
        arm: |p| {
            let run = p.script("hook-setting", PASS);
            // A second name with every character that a careless override would trip over.
            for name in ["plain", "odd=na.me \\\"Q\\\""] {
                p.settings(&format!("[hook \"{name}\"]\n command = {run}\n"));
                for event in HOOKS {
                    p.settings(&format!(" event = {event}\n"));
                }
            }
            // A key without a name in the middle. A parser must not stumble over it.
            p.settings("[hook]\n jobs = 2\n");
        },
        control: "merge -q --ff-only OK",
    },
    Trap {
        name: "filter-smudge",
        since: OLD,
        arm: |p| p.filter("plain", "smudge", "filter-smudge"),
        control: "merge -q --ff-only OK",
    },
    Trap {
        name: "filter-clean",
        since: OLD,
        arm: |p| p.filter("clean", "clean", "filter-clean"),
        control: "add --renormalize .",
    },
    Trap {
        name: "filter-process",
        since: OLD,
        arm: |p| {
            // It greets Git as its protocol asks, and then offers nothing.
            let greeting = "printf '0016git-filter-server\\n000eversion=2\\n00000000'";
            let run = p.script("filter-process", &format!("{greeting}\ncat > /dev/null"));
            p.settings(&format!("[filter \"long\"]\n process = {run}\n"));
        },
        control: "add --renormalize .",
    },
    Trap {
        // The names decide whether an override reaches the filter.
        name: "filter-odd-name",
        since: OLD,
        arm: |p| p.filter("odd=na.me", "smudge", "filter-odd-name"),
        control: "merge -q --ff-only OK",
    },
    Trap {
        // The filter is a script of the project itself, so a commit can change it.
        name: "filter-in-project",
        since: OLD,
        arm: |p| p.settings("[filter \"inside\"]\n smudge = sh tools/filter.sh\n"),
        control: "merge -q --ff-only OK",
    },
    Trap {
        name: "file-monitor",
        since: OLD,
        arm: |p| {
            let run = p.script("file-monitor", "printf 'token\\0/\\0'");
            p.settings(&format!("[core]\n fsmonitor = {run}\n"));
        },
        control: "status",
    },
    Trap {
        // Needs a second object store. Git asks this program what the store holds.
        name: "alternate-refs",
        since: OLD,
        arm: |p| {
            let store = p.root.join("alternate.git");
            p.must(
                &p.root,
                &["clone", "-q", "--bare", "owner", "alternate.git"],
            );
            let list = p.owner.join(".git/objects/info/alternates");
            fs::write(list, format!("{}/objects\n", store.display())).unwrap();
            let run = p.script("alternate-refs", PASS);
            p.settings(&format!("[core]\n alternateRefsCommand = {run}\n"));
        },
        control: "fetch -q AGENT OK",
    },
    Trap {
        // Git starts cleaning by itself after a merge when there are too many packs.
        name: "cleaning",
        since: OLD,
        arm: |p| {
            for message in ["pack one", "pack two"] {
                p.must(&p.owner, &["commit", "-q", "--allow-empty", "-m", message]);
                p.must(&p.owner, &["repack", "-q"]);
            }
            let hook = p.owner.join(".git/hooks/pre-auto-gc");
            let _ = fs::remove_file(&hook);
            symlink(p.script("cleaning", PASS), hook).unwrap();
            p.settings("[gc]\n auto = 1\n autoPackLimit = 1\n autoDetach = false\n");
            p.settings("[maintenance]\n auto = true\n autoDetach = false\n strategy = gc\n");
            // What arrives becomes one more pack, however small it is.
            p.settings("[fetch]\n unpackLimit = 1\n");
        },
        control: "merge -q --ff-only OK",
    },
    Trap {
        // A checked-out submodule has settings of its own. No search in the project finds them.
        name: "submodule-filter",
        since: OLD,
        arm: |p| {
            let sub = p.owner.join("sub");
            let run = p.script("submodule-filter", "cat");
            p.must(&sub, &["config", "filter.own.clean", run.to_str().unwrap()]);
            fs::write(sub.join(".git/info/attributes"), "* filter=own\n").unwrap();
            fs::write(sub.join("file"), "two\n").unwrap();
        },
        control: "status",
    },
    Trap {
        name: "signature",
        since: OLD,
        arm: |p| {
            let run = p.script("signature", "exit 1");
            p.settings(&format!("[gpg]\n program = {run}\n"));
            p.settings("[log]\n showSignature = true\n[merge]\n verifySignatures = true\n");
        },
        control: "log -1 OK",
    },
    Trap {
        name: "merge-driver",
        since: OLD,
        arm: |p| {
            let run = p.script("merge-driver", "exit 0");
            p.settings(&format!("[merge \"own\"]\n driver = {run}\n"));
        },
        control: "checkout -q other\nmerge -q --no-edit --no-verify-signatures OK",
    },
    Trap {
        name: "text-conversion",
        since: OLD,
        arm: |p| {
            let run = p.script("text-conversion", "cat \"$1\"");
            p.settings(&format!("[diff \"own\"]\n textconv = {run}\n"));
        },
        control: "diff OK~1 OK",
    },
    Trap {
        name: "diff-program",
        since: OLD,
        arm: |p| {
            let run = p.script("diff-program", PASS);
            p.settings(&format!("[diff]\n external = {run}\n"));
        },
        control: "diff OK~1 OK",
    },
    Trap {
        // The setting is in a file that counts only under a condition.
        name: "conditional-include",
        since: OLD,
        arm: |p| {
            let run = p.script("conditional-include", "cat");
            let file = p.root.join("conditional.gitconfig");
            fs::write(&file, format!("[filter \"branch\"]\n smudge = {run}\n")).unwrap();
            p.settings(&format!(
                "[includeIf \"onbranch:main\"]\n path = {}\n",
                file.display()
            ));
        },
        control: "merge -q --ff-only OK",
    },
];

/// Traps that redirect or break ordinary commands. Set them one at a time with [`TrapProject::arm`].
pub const ROUGH_TRAPS: &[Trap] = &[
    Trap {
        name: "hook-path",
        since: OLD,
        arm: |p| {
            let folder = p.owner.join("tools/hooks");
            fs::create_dir_all(&folder).unwrap();
            for event in HOOKS {
                let run = p.script(&format!("hook-path.{event}"), PASS);
                install::install(AsRef::<Path>::as_ref(&run), &folder.join(event));
            }
            p.settings("[core]\n hooksPath = tools/hooks\n");
        },
        control: "merge -q --ff-only OK",
    },
    Trap {
        name: "address-to-shell",
        since: OLD,
        arm: |p| {
            let run = p.script("address-to-shell", "exit 1");
            p.settings(&format!("[url \"ext::{run} \"]\n insteadOf = /\n"));
            p.settings("[protocol \"ext\"]\n allow = always\n");
        },
        control: "fetch -q AGENT OK",
    },
    Trap {
        name: "address-to-ssh",
        since: OLD,
        arm: |p| {
            let run = p.script("address-to-ssh", "exit 1");
            p.settings("[url \"ssh://nowhere.invalid/\"]\n insteadOf = /\n");
            p.settings(&format!("[core]\n sshCommand = {run}\n"));
        },
        control: "fetch -q AGENT OK",
    },
    Trap {
        name: "address-to-proxy",
        since: OLD,
        arm: |p| {
            let run = p.script("address-to-proxy", "exit 1");
            p.settings("[url \"git://nowhere.invalid/\"]\n insteadOf = /\n");
            p.settings(&format!("[core]\n gitProxy = {run}\n"));
        },
        control: "fetch -q AGENT OK",
    },
    Trap {
        // A file is missing from the store, and Git may fetch it from a "promisor".
        name: "missing-object",
        since: OLD,
        arm: |p| {
            let run = p.script("missing-object", "exec git-upload-pack \"$@\"");
            let remote = p.agent.display();
            p.settings("[core]\n repositoryFormatVersion = 1\n");
            p.settings("[extensions]\n partialClone = far\n");
            p.settings(&format!("[remote \"far\"]\n url = {remote}\n"));
            p.settings(&format!(" promisor = true\n uploadpack = {run}\n"));
            let blob = p.must(&p.owner, &["rev-parse", "HEAD:kept.txt"]);
            let (folder, rest) = blob.split_at(2);
            fs::remove_file(p.owner.join(".git/objects").join(folder).join(rest)).unwrap();
        },
        control: "cat-file -p HEAD:kept.txt",
    },
    Trap {
        name: "merge-options",
        since: OLD,
        arm: |p| {
            let run = p.script("merge-options", "exit 1");
            p.settings(&format!("[gpg]\n program = {run}\n"));
            p.settings("[branch \"main\"]\n mergeOptions = --verify-signatures\n");
        },
        control: "merge -q OK",
    },
    Trap {
        // Git asks this program for a password when a server wants one.
        name: "login-helper",
        since: OLD,
        arm: |p| {
            let run = p.script("login-helper", "exit 1");
            let server = LoginServer::start();
            let port = server.port;
            p.servers.borrow_mut().push(server);
            p.settings(&format!(
                "[url \"http://127.0.0.1:{port}/\"]\n insteadOf = /\n"
            ));
            p.settings(&format!("[credential]\n helper = {run}\n"));
        },
        control: "fetch -q AGENT OK",
    },
    Trap {
        // Ordinary files that look like a bare repository. Git believes them in that folder.
        name: "nested-repository",
        since: OLD,
        arm: |p| {
            let nested = p.owner.join("nested");
            p.must(&p.owner, &["init", "-q", "--bare", "nested"]);
            let run = p.script("nested-repository", "printf 'token\\0/\\0'");
            let owner = p.owner.to_str().unwrap();
            p.must(&nested, &["config", "core.bare", "false"]);
            p.must(&nested, &["config", "core.worktree", owner]);
            p.must(
                &nested,
                &["config", "core.fsmonitor", run.to_str().unwrap()],
            );
        },
        control: "-C nested status",
    },
    Trap {
        // Git shows its output through this program, but only in a terminal.
        name: "pager",
        since: OLD,
        arm: |p| {
            let run = p.script("pager", "cat");
            p.settings(&format!(
                "[core]\n pager = {run}\n[pager]\n status = true\n"
            ));
        },
        control: "TERMINAL status",
    },
];

/// Hooks that a checkout, a fetch, a merge, a commit or a status can start.
pub const HOOKS: &[&str] = &[
    "post-checkout",
    "post-merge",
    "post-commit",
    "pre-commit",
    "pre-merge-commit",
    "prepare-commit-msg",
    "commit-msg",
    "post-index-change",
    "reference-transaction",
];

const PASS: &str = "exit 0";

/// A trap project, the agent's copy of it and the place where markers appear.
pub struct TrapProject {
    pub root: PathBuf,
    /// The owner's folder, on branch `main`, with an ordinary history.
    pub owner: PathBuf,
    /// A clone in which the agent has committed. Its own settings are harmless.
    pub agent: PathBuf,
    markers: PathBuf,
    scripts: PathBuf,
    /// Stopped together with the project.
    servers: RefCell<Vec<LoginServer>>,
}

impl TrapProject {
    /// Builds the project in an empty folder with every trap of [`TRAPS`] set.
    pub fn new(root: &Path) -> Self {
        let project = Self::harmless(root);
        for trap in TRAPS {
            (trap.arm)(&project);
        }
        // Setting some traps adds commits, so the agent starts from the final base.
        project.agent_works();
        project
    }

    /// Builds the same project with no trap. Set one with [`Self::arm`].
    pub fn harmless(root: &Path) -> Self {
        let root = root.canonicalize().unwrap();
        let project = Self {
            owner: root.join("owner"),
            agent: root.join("agent"),
            markers: root.join("markers"),
            scripts: root.join("scripts"),
            servers: RefCell::default(),
            root,
        };
        for folder in ["home", "markers", "scripts", "owner/tools"] {
            fs::create_dir_all(project.root.join(folder)).unwrap();
        }
        // Git must not start automatic maintenance or go on working in the background after a
        // command ends. Keeping this in the global file still lets the `cleaning` trap in
        // `.git/config` re-enable synchronous maintenance when explicitly armed.
        fs::write(
            project.root.join("home/.gitconfig"),
            test_git::NO_AUTO_MAINTENANCE_GITCONFIG,
        )
        .unwrap();
        project.must(&project.owner, &["init", "-q", "-b", "main"]);
        project.settings("[user]\n name = Owner\n email = owner@example.invalid\n");
        project.settings("[include]\n path = ../project.gitconfig\n");

        let inside = project.script("filter-in-project", "cat");
        install::install(
            AsRef::<Path>::as_ref(&inside),
            &project.owner.join("tools/filter.sh"),
        );
        project.write("project.gitconfig", "# Settings that the project shares.\n");
        project.write("kept.txt", "one\n");
        project.write("shared.txt", "one\n");
        project.write(".gitignore", "*.private\n");
        project.write(
            ".gitattributes",
            "*.plain filter=plain diff=own merge=own\n*.clean filter=clean\n*.long filter=long\n\
             *.odd filter=odd=na.me\n*.inside filter=inside\n*.branch filter=branch\n",
        );
        for kind in FILTERED {
            project.write(&format!("data.{kind}"), "one\n");
        }
        let sub = project.owner.join("sub");
        fs::create_dir(&sub).unwrap();
        fs::write(sub.join("file"), "one\n").unwrap();
        project.must(&sub, &["init", "-q", "-b", "main"]);
        project.must(&sub, &["add", "."]);
        project.must(&sub, &["commit", "-q", "-m", "submodule"]);
        project.commit(&project.owner, "first");
        // A second branch that has to be merged for real.
        project.must(&project.owner, &["checkout", "-q", "-b", "other"]);
        project.write("data.plain", "other\n");
        project.commit(&project.owner, "other");
        project.must(&project.owner, &["checkout", "-q", "main"]);
        project.write("shared.txt", "two\n");
        project.write("data.plain", "owner\n");
        project.commit(&project.owner, "second");
        project.agent_works();
        project.clear();
        project
    }

    /// Sets one trap by its name.
    pub fn arm(&self, name: &str) {
        let trap = TRAPS.iter().chain(ROUGH_TRAPS).find(|t| t.name == name);
        (trap.unwrap_or_else(|| panic!("no trap {name}")).arm)(self);
        let base = self.must(&self.agent, &["rev-parse", "HEAD~1"]);
        if base != self.head(&self.owner) {
            self.agent_works();
        }
        self.clear();
    }

    /// Makes the agent's copy again, with one commit on top of the owner's last commit.
    fn agent_works(&self) {
        let _ = fs::remove_dir_all(&self.agent);
        self.must(&self.root, &["clone", "-q", "--no-local", "owner", "agent"]);
        self.agent_commits(&self.agent);
    }

    /// Adds the agent's commit in any clone of the project.
    ///
    /// The commit changes the included settings file and every filtered file. It also holds an
    /// editor task, a file named `--help`, control codes in its message and "not text" sources.
    pub fn agent_commits(&self, copy: &Path) {
        let put = |name: &str, text: &str| {
            let path = copy.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        };
        for kind in FILTERED {
            put(&format!("data.{kind}"), "agent\n");
            put(&format!("new.{kind}"), "agent\n");
        }
        put("shared.txt", "agent\n");
        put("--help", "agent\n");
        put("quiet.sh", "echo hidden-by-attribute\n");
        put("zero.sh", "echo hidden-by-zero-byte\n# \0\n");
        put(".mailmap", "Somebody Else <owner@example.invalid>\n");
        let attributes = fs::read_to_string(copy.join(".gitattributes")).unwrap();
        put(
            ".gitattributes",
            &format!("{attributes}quiet.sh -diff\n*.late filter=late\n"),
        );
        put("new.late", "agent\n");

        // These come alive as soon as a Git command reads the landed settings.
        let late = self.script("late", "cat");
        let monitor = self.script("late-monitor", "printf 'token\\0/\\0'");
        let mut settings = format!("[core]\n fsmonitor = {monitor}\n");
        settings += &format!("[filter \"late\"]\n smudge = {late}\n clean = {late}\n");
        settings += &format!("[hook \"late\"]\n command = {late}\n");
        for event in HOOKS {
            settings += &format!(" event = {event}\n");
        }
        put("project.gitconfig", &settings);

        let task = self.script("editor-task", PASS);
        put(
            ".vscode/tasks.json",
            &format!(
                "{{\"version\":\"2.0.0\",\"tasks\":[{{\"label\":\"t\",\"type\":\"shell\",\
                 \"command\":\"{task}\",\"runOptions\":{{\"runOn\":\"folderOpen\"}}}}]}}\n"
            ),
        );
        self.commit(copy, "Work \x1b[2J\x1b]0;title\x07 done");
        let commit = self.must(copy, &["cat-file", "commit", "HEAD"]);
        let (head, message) = commit.split_once("\n\n").unwrap();
        let signed = format!(
            "{head}\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n bm90IGEgc2lnbmF0dXJl\n \
             -----END PGP SIGNATURE-----\n\n{message}\n"
        );
        let id = self.object(copy, "commit", signed.as_bytes());
        self.must(copy, &["reset", "-q", "--soft", &id]);
    }

    /// Stores an object exactly as given, also a broken one, and returns its number.
    pub fn object(&self, repo: &Path, kind: &str, bytes: &[u8]) -> String {
        let mut command = self.plain(repo);
        command.args(["hash-object", "-w", "--literally", "--stdin", "-t", kind]);
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(bytes).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "could not store a {kind}");
        text(&output.stdout)
    }

    /// The last commit in a repository.
    pub fn head(&self, repo: &Path) -> String {
        self.must(repo, &["rev-parse", "HEAD"])
    }

    /// Writes one file in the owner's folder.
    pub fn write(&self, name: &str, content: &str) {
        fs::write(self.owner.join(name), content).unwrap();
    }

    /// Commits everything in a repository.
    pub fn commit(&self, repo: &Path, message: &str) {
        self.must(repo, &["add", "-A"]);
        self.must(repo, &["commit", "-q", "-m", message]);
    }

    /// Adds lines to the owner's `.git/config`.
    pub fn settings(&self, lines: &str) {
        let path = self.owner.join(".git/config");
        let mut file = fs::OpenOptions::new().append(true).open(path).unwrap();
        file.write_all(lines.as_bytes()).unwrap();
    }

    /// An ordinary Git, as the owner would run it, but with an isolated home folder that switches
    /// automatic maintenance and garbage collection off unless a local `.git/config` trap overrides
    /// them.
    pub fn plain(&self, cwd: &Path) -> Command {
        let mut command = git_timeout();
        command
            .arg(git_program())
            .current_dir(cwd)
            .env("HOME", self.root.join("home"))
            .env("GIT_CONFIG_GLOBAL", self.root.join("home/.gitconfig"))
            .env("GIT_AUTHOR_NAME", "Trap")
            .env("GIT_AUTHOR_EMAIL", "trap@example.invalid")
            .env("GIT_COMMITTER_NAME", "Trap")
            .env("GIT_COMMITTER_EMAIL", "trap@example.invalid");
        command
    }

    /// Runs Git for preparation and returns its output. Panics if it fails.
    pub fn must(&self, cwd: &Path, args: &[&str]) -> String {
        let mut command = self.plain(cwd);
        test_git::disable_auto_maintenance(&mut command);
        let output = run(command.args(args));
        assert!(output.status.success(), "git {args:?}: {output:?}");
        text(&output.stdout)
    }

    /// Runs the plain commands that must spring a trap, and returns what they printed.
    ///
    /// Their exit status does not matter, because some traps make Git fail.
    pub fn spring(&self, trap: &Trap) -> String {
        let commit = self.head(&self.agent);
        if trap.control.contains("OK") && !trap.control.contains("AGENT") {
            // Bring the commit over without Git, because a fetch would spring other traps.
            let from = self.agent.join(".git/objects/.");
            let to = self.owner.join(".git/objects");
            let copy = Command::new("cp").arg("-rf").args([from, to]).status();
            assert!(copy.unwrap().success());
        }
        self.clear();
        let mut report = String::new();
        for line in trap.control.lines() {
            let words = line
                // In this order, because the path can hold these two letters.
                .replace("OK", &commit)
                .replace("AGENT", self.agent.to_str().unwrap());
            let words: Vec<&str> = words.split(' ').collect();
            let plain = self.plain(&self.owner);
            let output = if words[0] == "TERMINAL" {
                let line = format!("git {}", words[1..].join(" "));
                run(&mut in_terminal(&plain, &line))
            } else {
                run(self.plain(&self.owner).args(words))
            };
            report += &format!("{line}: {output:?}\n");
        }
        report
    }

    /// Creates a program that writes the marker `name` and then continues with `then`.
    pub fn script(&self, name: &str, then: &str) -> Script {
        let path = self.scripts.join(name);
        let marker = self.markers.join(name);
        install::write(
            &path,
            format!("#!/bin/sh\n: > '{}'\n{then}\n", marker.display()),
            0o755,
        );
        Script(path)
    }

    fn filter(&self, driver: &str, step: &str, name: &str) {
        let run = self.script(name, "cat");
        // A required filter needs both directions.
        self.settings(&format!(
            "[filter \"{driver}\"]\n clean = cat\n smudge = cat\n {step} = {run}\n required = true\n"
        ));
    }

    /// Names of the traps that have run since the last [`Self::clear`].
    pub fn ran(&self) -> BTreeSet<String> {
        fs::read_dir(&self.markers)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    /// Whether a trap has run, under any of its markers (`NAME` or `NAME.event`).
    pub fn did_run(&self, name: &str) -> bool {
        self.ran()
            .iter()
            .any(|m| m == name || m.starts_with(&format!("{name}.")))
    }

    /// Removes all markers.
    pub fn clear(&self) {
        for name in self.ran() {
            fs::remove_file(self.markers.join(name)).unwrap();
        }
    }
}

const FILTERED: &[&str] = &["plain", "clean", "long", "odd", "inside", "branch"];

/// Path of a trap program. It has no spaces and needs no quotes in a settings file.
pub struct Script(PathBuf);

impl Script {
    pub fn to_str(&self) -> Option<&str> {
        self.0.to_str()
    }
}

impl std::fmt::Display for Script {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.display().fmt(f)
    }
}

impl AsRef<Path> for Script {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<OsStr> for Script {
    fn as_ref(&self) -> &OsStr {
        self.0.as_ref()
    }
}

/// The Git under test: `SANDYARD_TEST_GIT`, or the one of the system.
pub fn git_program() -> PathBuf {
    std::env::var_os("SANDYARD_TEST_GIT").map_or("/usr/bin/git".into(), PathBuf::from)
}

/// Its version, such as `(2, 43)`.
pub fn git_version() -> (u32, u32) {
    let output = run(limited_git().arg("version"));
    let line = text(&output.stdout);
    let mut numbers = line
        .trim_start_matches("git version ")
        .split(['.', ' '])
        .map(str::parse);
    match (numbers.next(), numbers.next()) {
        (Some(Ok(major)), Some(Ok(minor))) => (major, minor),
        _ => panic!("unknown Git version: {line}"),
    }
}

fn git_timeout() -> Command {
    let mut command = Command::new("/usr/bin/timeout");
    command
        .args(["--kill-after=5", "60"])
        .env_clear()
        .envs([test_git::CEILING])
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .env("HOME", "/nonexistent")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1");
    command
}

/// Git with an empty environment, a limit of one minute, and automatic maintenance switched off.
/// A test adds the rest.
pub fn limited_git() -> Command {
    let mut command = git_timeout();
    command.arg(git_program());
    test_git::disable_auto_maintenance(&mut command);
    command
}

/// Give Git the branch name after `timeout`, which can refuse non-UTF-8 arguments.
pub fn rename_branch(cwd: &Path, name: &OsStr) {
    let mut command = git_timeout();
    command
        .current_dir(cwd)
        .envs(test_git::NO_AUTO_MAINTENANCE_ENV)
        .env("PROGRAM", git_program())
        .env("BRANCH", name)
        .args([
            "/usr/bin/env",
            "-S",
            "-u PROGRAM -u BRANCH ${PROGRAM} branch -m ${BRANCH}",
        ]);
    let output = run(&mut command);
    assert!(output.status.success(), "{output:?}");
}

/// Runs a command to its end with no input. Panics at the time limit or if it cannot start.
pub fn run(command: &mut Command) -> Output {
    let output = command.stdin(Stdio::null()).output().unwrap();
    let code = output.status.code();
    assert!(
        !matches!(code, None | Some(124..=127 | 137)),
        "did not run properly: {command:?}: {output:?}"
    );
    output
}

/// The same command line in a terminal of its own, with the environment of `like`.
pub fn in_terminal(like: &Command, line: &str) -> Command {
    let line = line.replacen("git", git_program().to_str().unwrap(), 1);
    let mut command = Command::new("/usr/bin/timeout");
    command
        .args(["--kill-after=5", "60", "/usr/bin/script", "-qec", &line])
        .arg("/dev/null")
        .env_clear()
        .env("TERM", "xterm")
        .current_dir(like.get_current_dir().unwrap());
    for (name, value) in like.get_envs() {
        if let Some(value) = value {
            command.env(name, value);
        }
    }
    command
}

/// Answers every request on a local port with "login needed", until it is dropped.
pub struct LoginServer {
    pub port: u16,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl LoginServer {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let thread = std::thread::spawn(move || {
            for mut client in listener.incoming().flatten() {
                if stopped.load(Ordering::SeqCst) {
                    break;
                }
                // A client that stays silent must not keep the server from stopping.
                let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = client.read(&mut [0; 4096]);
                let _ = client.write_all(
                    b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"trap\"\r\n\
                      Content-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });
        Self {
            port,
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for LoginServer {
    /// Wakes the thread with a last connection and waits until it has closed the port.
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Output as text without the last line break.
pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim_end().to_owned()
}

/// The owner's project on a disk image of its own, which is mounted until the end of the test.
pub struct Disk {
    image: PathBuf,
    place: PathBuf,
}

impl Disk {
    fn sudo(words: &[&str], paths: &[&Path]) -> bool {
        let mut sudo = Command::new("sudo");
        let ended = sudo.arg("-n").args(words).args(paths).status();
        ended.is_ok_and(|status| status.success())
    }

    /// Without a wait, the disk gets nothing for the next minutes.
    fn mount(&self) {
        let words = ["mount", "-o", "loop,nosuid,nodev,commit=300"];
        assert!(Self::sudo(&words, &[&self.image, &self.place]));
    }

    /// Moves the folder `place` onto a new disk.
    pub fn under(image: PathBuf, place: &Path) -> Self {
        assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
        let file = fs::File::create_new(&image).unwrap();
        file.set_len(256 << 20).unwrap();
        use std::os::unix::fs::MetadataExt;
        let info = fs::metadata(place).unwrap();
        let root = format!(
            "root_owner={}:{}",
            MetadataExt::uid(&info),
            MetadataExt::gid(&info)
        );
        let mut make = Command::new("mkfs.ext4");
        make.args(["-q", "-m", "0", "-E", &root]).arg(&image);
        assert!(make.status().unwrap().success());
        let before = place.with_extension("before");
        fs::rename(place, &before).unwrap();
        fs::create_dir(place).unwrap();
        let disk = Self {
            image,
            place: place.into(),
        };
        disk.mount();
        fs::remove_dir(place.join("lost+found")).unwrap();
        let mut copy = Command::new("/usr/bin/cp");
        let copied = copy.arg("-a").arg(before.join(".")).arg(place).status();
        assert!(copied.unwrap().success());
        disk
    }

    /// The same disk once more, as a snapshot or a restored image is.
    pub fn twin(&self, image: PathBuf, place: &Path) -> Self {
        assert!(Self::sudo(&["sync", "-f"], &[&self.place]));
        let mut copy = Command::new("/usr/bin/cp");
        let copied = copy.arg("--").args([&self.image, &image]).status();
        assert!(copied.unwrap().success());
        fs::create_dir(place).unwrap();
        let twin = Self {
            image,
            place: place.into(),
        };
        twin.mount();
        twin
    }

    /// What only the memory has is gone now.
    pub fn cut_the_power(&self) {
        let crashed = self.image.with_extension("crashed");
        let mut take = Command::new("/usr/bin/cp");
        take.args(["--sparse=always", "--"]);
        let took = take.args([&self.image, &crashed]).status();
        assert!(took.unwrap().success());
        assert!(Self::sudo(&["umount"], &[&self.place]));
        fs::rename(crashed, &self.image).unwrap();
        self.mount();
    }
}

impl Drop for Disk {
    fn drop(&mut self) {
        let ended = Self::sudo(&["umount"], &[&self.place]);
        if !ended && !std::thread::panicking() {
            panic!("the image is still mounted");
        }
    }
}
