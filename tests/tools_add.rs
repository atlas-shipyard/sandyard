//! `sandyard tools add` as the owner types it, in a terminal of its own, and the refusal of a start
//! that names it. All homes, sign-ins and programs here are false and lie in a throwaway folder. No
//! yard starts here: tests/run.rs has the whole way with one.

mod helpers;

use helpers::{
    git::git_command,
    owner::end,
    terminal::{Window, until},
};
use sandyard::{
    folders::ensure_private_dir,
    rules::parse_rules_toml,
    types::{PresetKind, REFUSAL_EXIT_CODE, SandyardPaths, YardId},
    yards,
};
use std::{
    ffi::OsStr,
    fs::{self, Permissions},
    io::{Seek, SeekFrom, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{PermissionsExt, symlink},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const QUESTION: &str = "Add to `tool_dirs`? Type \"yes\" to confirm: ";
const NO_TERMINAL: &str = "must all be a terminal. Nothing was added.";
const PROGRAM: &str = "#!/bin/sh\nexit 0\n";

struct Home {
    _dir: tempfile::TempDir,
    home: PathBuf,
    runtime: PathBuf,
}

impl Home {
    fn new() -> Self {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let base = dir.path().canonicalize().unwrap();
        let (home, runtime) = (base.join("home"), base.join("runtime"));
        fs::create_dir(&home).unwrap();
        ensure_private_dir(&runtime).unwrap();
        Self {
            _dir: dir,
            home,
            runtime,
        }
    }

    fn dir(&self, name: impl AsRef<Path>) -> PathBuf {
        let dir = self.home.join(name);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn program(&self, name: impl AsRef<Path>) -> PathBuf {
        let program = self.home.join(name);
        fs::create_dir_all(program.parent().unwrap()).unwrap();
        helpers::write(&program, PROGRAM, 0o755);
        program
    }

    fn config(&self) -> PathBuf {
        self.home.join(".config/sandyard/config.toml")
    }

    fn rules(&self, text: &str) {
        fs::create_dir_all(self.config().parent().unwrap()).unwrap();
        helpers::write(&self.config(), text, 0o600);
    }

    /// The settings, and everything beside them. `None` stands for a missing folder.
    fn settings(&self) -> Option<Vec<(PathBuf, Vec<u8>)>> {
        let entries = fs::read_dir(self.config().parent().unwrap()).ok()?;
        let mut all: Vec<_> = entries
            .map(|entry| entry.unwrap().path())
            .map(|path| (path.clone(), fs::read(path).unwrap()))
            .collect();
        all.sort();
        Some(all)
    }

    fn listed(&self) -> Vec<PathBuf> {
        let text = fs::read_to_string(self.config()).unwrap();
        parse_rules_toml(&text).unwrap().tool_dirs
    }

    /// Nothing of the real environment goes along.
    fn command(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.home)
            .env("XDG_RUNTIME_DIR", &self.runtime)
            .current_dir(&self.home);
        command
    }

    fn sandyard(&self, words: &[&str]) -> Command {
        let mut command = self.command(env!("CARGO_BIN_EXE_sandyard"));
        command.args(words);
        command
    }

    fn add(&self, folders: &[&Path]) -> Command {
        let mut command = self.sandyard(&["tools", "add", "--"]);
        command.args(folders);
        command
    }

    /// Reads the question, does `meanwhile`, and types `reply`. Returns the exit code, the text before
    /// the question and the one after it.
    fn answer(
        &self,
        command: &mut Command,
        meanwhile: impl FnOnce(),
        reply: &str,
    ) -> (Option<i32>, String, String) {
        let mut window = Window::new(60, 400);
        let mut asks = window.start(command);
        let shown = window.read_to(QUESTION);
        meanwhile();
        window.type_in(reply);
        let code = asks.end().code();
        while window.look(0) {}
        (code, shown, window.shown())
    }

    /// The same for a command that ends without a question.
    fn no_question(&self, command: &mut Command) -> (Option<i32>, String) {
        let mut window = Window::new(60, 400);
        let mut asks = window.start(command);
        until("the command ends or asks", || {
            window.look(20);
            assert!(!window.shown().contains(QUESTION), "{}", window.shown());
            asks.0.try_wait().unwrap().is_some()
        });
        let code = asks.end().code();
        while window.look(0) {}
        (code, window.shown())
    }

    fn project(&self, name: &str) -> PathBuf {
        let project = self.dir(name);
        let identity = [
            "-c",
            "user.name=Owner",
            "-c",
            "user.email=owner@example.invalid",
        ];
        for words in [
            &["init", "-q", "-b", "main"][..],
            &["commit", "-q", "--allow-empty", "-m", "first"],
        ] {
            let mut git = git_command(&project);
            assert!(git.args(identity).args(words).status().unwrap().success());
        }
        project
    }

    /// A Codex of its own installer, which a yard starts without any setting.
    fn codex_release(&self) -> PathBuf {
        let standalone = self.home.join(".codex/packages/standalone");
        let release = standalone.join("releases/1");
        let program = self.program(release.join("bin/codex"));
        self.program(release.join("codex-path/rg"));
        helpers::write(&release.join("codex-package.json"), "{}", 0o644);
        symlink(&release, standalone.join("current")).unwrap();
        program
    }

    /// Asks for a start of Claude Code that the owner's shell finds in `bin`. Returns what the refusal
    /// says after its first line.
    fn refused_start(&self, project: &Path, yard: &str, bin: &Path) -> String {
        self.refused_start_on(project, yard, &[bin])
    }

    /// The same with several folders in the `PATH`.
    fn refused_start_on(&self, project: &Path, yard: &str, bins: &[&Path]) -> String {
        let mut command = self.sandyard(&["run", "--yard", yard, "claude"]);
        let path = std::env::join_paths(bins.iter().chain(&[Path::new("/usr/bin")])).unwrap();
        command.current_dir(project).env("PATH", path);
        let (code, _, err) = end(command.stdin(Stdio::null()));
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
        let (_, said) = err.split_once("sandyard: refused: ").expect(&err);
        said.to_owned()
    }
}

/// Nothing but a yes that is typed after the question counts, and only with a terminal on all sides.
#[test]
fn only_a_yes_typed_after_the_question_adds_a_folder() {
    let home = Home::new();
    let tools = home.dir("tools");
    let add = || home.add(&[&tools]);
    let untouched = |what: &str| assert_eq!(home.settings(), None, "{what}");

    // A program in the place of the owner, with a yes that it has written before.
    let (code, _, err) = {
        let mut child = add();
        let child = child.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut child = child.stderr(Stdio::piped()).spawn().unwrap();
        let _ = child.stdin.take().unwrap().write_all(b"yes\n");
        helpers::owner::words(helpers::owner::wait(child))
    };
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(err.contains(NO_TERMINAL), "{err}");
    untouched("no terminal at all");
    // One of the three goes somewhere else.
    for part in 0..3 {
        let mut window = Window::new(60, 400);
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(b"yes\n").unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        let mut others = [None, None, None];
        others[part] = Some(Stdio::from(file));
        let mut asks = window.start_with(&mut add(), others);
        // For a command that asks all the same. It would throw away what comes before its question.
        until("the command ends", || {
            window.look(20);
            window.type_in("yes\r");
            asks.0.try_wait().unwrap().is_some()
        });
        assert_eq!(asks.end().code(), Some(REFUSAL_EXIT_CODE), "{part}");
        while window.look(0) {}
        // The error output of the last one is a file.
        let said = window.shown().contains(NO_TERMINAL);
        assert_eq!(said, part != 2, "{part}: {}", window.shown());
        untouched("a part of a terminal");
    }

    for reply in [
        "\x04",
        "\r",
        "y\r",
        "YES\r",
        " yes\r",
        "yes \r",
        "yes please\r",
        "no\r",
    ] {
        let (code, _, after) = home.answer(&mut add(), || (), reply);
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{reply:?}: {after}");
        assert!(after.contains("approval-required"), "{reply:?}: {after}");
        assert!(after.contains("Nothing was added."), "{reply:?}: {after}");
        untouched(reply);
    }

    // What waits before the question is no answer to it.
    let mut window = Window::new(60, 400);
    window.type_in("yes\ryes\r");
    let mut asks = window.start(&mut add());
    window.read_to(QUESTION);
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert!(asks.0.try_wait().unwrap().is_none());
    untouched("typed before the question");
    window.type_in("no\r");
    assert_eq!(asks.end().code(), Some(REFUSAL_EXIT_CODE));
    untouched("typed before the question, and no after it");

    // The control: the same command with a yes.
    let (code, _, after) = home.answer(&mut add(), || (), "yes\r");
    assert_eq!(code, Some(0), "{after}");
    assert!(after.contains("Added."), "{after}");
    assert!(
        after.contains("To take a folder out again, delete it from `tool_dirs` in "),
        "{after}"
    );
    assert_eq!(home.listed(), std::slice::from_ref(&tools));
    let mode = fs::metadata(home.config()).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    // And once more there is nothing to ask.
    let before = home.settings();
    let (code, said) = home.no_question(&mut add());
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("has this already"), "{said}");
    assert_eq!(home.settings(), before);
}

/// Every reason comes before the question, and nothing is written.
#[test]
fn a_folder_that_no_yard_may_show_is_refused_before_the_question() {
    let home = Home::new();
    let good = home.dir("tools");
    let link = home.home.join("link");
    symlink(&good, &link).unwrap();
    let open = home.dir("open/bin");
    fs::set_permissions(home.home.join("open"), Permissions::from_mode(0o777)).unwrap();
    let own = home.runtime.join("sandyard");
    ensure_private_dir(&own).unwrap();
    let unseen = "has something in it that nobody can see on a screen";
    let strange = |name: &[u8]| (home.dir(OsStr::from_bytes(name)), unseen);
    let cases = [
        (link, "lies behind a link or `..`"),
        (good.join("../tools"), "lies behind a link or `..`"),
        (home.dir(".ssh"), "is, holds or lies in the real place of"),
        (home.home.clone(), "where more than tools can lie"),
        (open, "others can write to the folder"),
        ("/dev/shm".into(), "is a mount, or has one inside"),
        (own, "touches the yard or Sandyard's own folders"),
        (home.home.join("gone"), "cannot be used: No such file"),
        (home.program("tools/file"), "cannot be used"),
        strange(b"a\nb"),
        strange(b"a\x1b[2Jb"),
        strange("a\u{202e}b".as_bytes()),
        strange("a\u{200b}b".as_bytes()),
        strange("a\u{a0}b".as_bytes()),
        strange(b"a\xffb"),
    ];
    home.rules("# mine\n");
    let before = home.settings();
    for (folder, reason) in &cases {
        // The good one beside it is not added alone.
        for folders in [&[folder.as_path()][..], &[&good, folder]] {
            let (code, said) = home.no_question(&mut home.add(folders));
            assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{folder:?}: {said}");
            assert!(
                said.contains("refused: unsafe-folder"),
                "{folder:?}: {said}"
            );
            assert!(said.contains(reason), "{folder:?}: {said}");
            assert_eq!(home.settings(), before, "{folder:?}");
        }
    }
    // The control, with a path that a shell completes, from the folder where the owner stands. A
    // space, a quote and letters of other languages can be seen.
    let named = home.dir("it's \"mine\" \\ 漢字");
    let mut add = home.add(&["tools/".as_ref(), "./tools".as_ref(), &named]);
    let (code, shown, after) = home.answer(&mut add, || (), "yes\r");
    assert_eq!(code, Some(0), "{shown}{after}");
    assert_eq!(
        shown.matches(&format!("  {good:?}\r\n")).count(),
        1,
        "{shown}"
    );
    assert_eq!(home.listed(), [good, named]);

    // A folder on the list that stops every start is named, and nothing comes behind it.
    home.rules("tool_dirs = [\"/nowhere/gone\"]\n");
    let before = home.settings();
    let (code, said) = home.no_question(&mut home.add(&[&home.home.join("tools")]));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{said}");
    assert!(
        said.contains("It is in `tool_dirs` already, and no yard can start with it."),
        "{said}"
    );
    assert_eq!(home.settings(), before);
}

/// The yes is about the folder that was shown. While the question stands, another one can take its
/// place, and the settings can change.
#[test]
fn a_yes_is_only_for_the_folder_and_the_list_of_the_question() {
    let home = Home::new();
    let secret = home.dir(".ssh");
    let first = "# mine\nallowed_servers = [\"a.example\"]\n";
    let tools = home.home.join("tools");
    let away = home.home.join("away");
    let put = || {
        let _ = fs::remove_file(&tools);
        let _ = fs::remove_dir_all(&tools);
        let _ = fs::remove_dir_all(&away);
        home.program("tools/claude");
        home.rules(first);
    };
    type Change<'a> = (&'a str, &'a dyn Fn(), &'a str);
    let changes: [Change; 4] = [
        (
            "a link into a secret place",
            &|| {
                fs::rename(&tools, &away).unwrap();
                symlink(&secret, &tools).unwrap();
            },
            "lies behind a link or `..`",
        ),
        (
            "another folder of that name",
            &|| {
                fs::rename(&tools, &away).unwrap();
                fs::create_dir(&tools).unwrap();
            },
            "is no longer the one of the question. Nothing was added.",
        ),
        (
            "others may write to it",
            &|| fs::set_permissions(&tools, Permissions::from_mode(0o777)).unwrap(),
            "others can write to the folder",
        ),
        (
            "gone",
            &|| fs::rename(&tools, &away).unwrap(),
            "cannot be used: No such file",
        ),
    ];
    for (what, change, reason) in changes {
        put();
        let before = home.settings();
        let (code, _, after) = home.answer(&mut home.add(&[&tools]), change, "yes\r");
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{what}: {after}");
        assert!(after.contains("refused: unsafe-folder"), "{what}: {after}");
        assert!(after.contains(reason), "{what}: {after}");
        assert_eq!(home.settings(), before, "{what}");
    }

    // The owner changes the list by hand meanwhile. The question has shown something else.
    put();
    let edited = format!("tool_dirs = [{:?}]\n{first}", home.dir("other"));
    let edit = || home.rules(&edited);
    let (code, _, after) = home.answer(&mut home.add(&[&tools]), edit, "yes\r");
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{after}");
    assert!(after.contains("refused: yard-busy"), "{after}");
    assert!(after.contains("has changed since the question"), "{after}");
    assert_eq!(fs::read_to_string(home.config()).unwrap(), edited);

    // The control: another setting changes, and both stay.
    put();
    let edit = || home.rules(&format!("{first}[limits]\ncpus = 2\n"));
    let (code, _, after) = home.answer(&mut home.add(&[&tools]), edit, "yes\r");
    assert_eq!(code, Some(0), "{after}");
    assert_eq!(
        fs::read_to_string(home.config()).unwrap(),
        format!("tool_dirs = [{tools:?}]\n{first}[limits]\ncpus = 2\n")
    );
}

/// The question tells what a yes gives away, and no name in the folder can change what it says.
#[test]
fn the_question_says_what_every_yard_will_read() {
    let home = Home::new();
    let bin = home.dir(".local/bin");
    for name in ["claude", "codex", ".hidden", "lib/deep/er"] {
        home.program(bin.join(name));
    }
    symlink("/", bin.join("all")).unwrap();
    let ask = |folders: &[&Path]| {
        let (code, shown, _) = home.answer(&mut home.add(folders), || (), "no\r");
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{shown}");
        assert_eq!(home.settings(), None);
        shown
    };
    let shown = ask(&[&bin]);
    println!("{shown}");
    // Three programs, a link that is not followed, and two folders with one program.
    let names = r#"".hidden", "all", "claude", "codex", "lib/""#;
    for part in [
        &format!("  {bin:?}\r\n    7 files and folders, among them: {names}\r\n"),
        "Every yard of every project can read it from its next start, and `sandyard test` too: \
         everything below it, and also what comes into it later.",
        "No yard can change it there.",
        "Only a yard with a `tool_dirs` list of its own keeps that one.",
        &format!(
            "`sandyard run claude` can then start {:?}.",
            bin.join("claude")
        ),
        &format!(
            "`sandyard run codex` can then start {:?}.",
            bin.join("codex")
        ),
    ] {
        assert!(shown.contains(part), "{part}\n{shown}");
    }
    assert!(!shown.contains("WARNING"), "{shown}");

    // A Codex of its own installer starts today, and the one beside Claude Code would take its place.
    let today = home.codex_release();
    let shown = ask(&[&bin]);
    let warning = format!(
        "WARNING: `sandyard run codex` starts {today:?} today. It will start {:?} instead.",
        bin.join("codex")
    );
    assert!(shown.contains(&warning), "{shown}");
    assert_eq!(shown.matches("WARNING").count(), 1, "{shown}");

    // Names that would steer the terminal or hide the end of the list, and more of them than fit.
    let odd = home.dir("odd");
    for name in [
        &b"0\x1b[2J"[..],
        b"1\rnothing",
        "2\u{202e}x".as_bytes(),
        b"3\xff",
        b"4\n5",
    ] {
        fs::write(odd.join(OsStr::from_bytes(name)), "").unwrap();
    }
    for number in 0..8 {
        fs::write(odd.join(format!("z{number}")), "").unwrap();
    }
    let empty = home.dir("empty");
    let shown = ask(&[&odd, &empty]);
    let names =
        r#""0\x1b[2J", "1\rnothing", "2\u{202e}x", "3\xff", "4\n5", "z0", "z1", "z2", "z3", "z4""#;
    let line = format!("13 files and folders, among them: {names}\r\n");
    assert!(shown.contains(&line), "{shown}");
    assert!(shown.contains("It is empty now."), "{shown}");
    let steers = |c: char| c.is_control() && c != '\r' && c != '\n' || c == '\u{202e}';
    assert!(!shown.contains(steers), "{shown:?}");

    // The count ends somewhere, so that the question comes soon.
    let many = home.dir("many/below");
    for number in 0..10_001 {
        fs::write(many.join(number.to_string()), "").unwrap();
    }
    let shown = ask(&[many.parent().unwrap()]);
    let line = "More than 10000 files and folders, among them: \"below/\"\r\n";
    assert!(shown.contains(line), "{shown}");

    // Work of an agent can change what lies in a project, so nothing starts there any more. All that
    // the question promises says so. A Git folder without a worktree is no better.
    let project = home.project("shop");
    let inside = home.program("shop/bin/grok");
    let bare = home.home.join("bare");
    let mut git = git_command(&project);
    git.args(["clone", "-q", "--bare", "."]).arg(&bare);
    assert!(git.status().unwrap().success());
    let except = "except in a project that a warning below names";
    for (dir, project) in [
        (inside.parent().unwrap(), &project),
        (&*home.dir("bare/tools"), &bare),
    ] {
        let shown = ask(&[dir]);
        for part in [
            format!(
                "WARNING: {dir:?} lies in the Git project {project:?}. No yard of that project \
                 starts, and no `sandyard test` there, as long as `tool_dirs` has this folder"
            ),
            format!(
                "Every yard of every project can read it from its next start, and `sandyard test` \
                 too, {except}: everything below it"
            ),
        ] {
            assert!(shown.contains(&part), "{part}\n{shown}");
        }
        assert_eq!(shown.matches("WARNING").count(), 1, "{shown}");
        let starts = format!("`sandyard run grok` can then start {inside:?}, {except}.");
        assert_eq!(shown.contains(&starts), project != &bare, "{shown}");
    }
    // Only the agent leads into this one. All its yards can read the folder, but not start the agent.
    let outer = home.dir("outer");
    let inner = home.project("outer/inner");
    home.program(inner.join("grok"));
    let agent = outer.join("grok");
    symlink("inner/grok", &agent).unwrap();
    let shown = ask(&[&outer]);
    for part in [
        format!("`sandyard run grok` can then start {agent:?}, {except}."),
        format!(
            "WARNING: {agent:?} leads into the Git project {inner:?}. `sandyard run grok` refuses \
             there, and work of an agent that you land there could put another program in its place"
        ),
        "and `sandyard test` too: everything below it".to_owned(),
    ] {
        assert!(shown.contains(&part), "{part}\n{shown}");
    }
    assert_eq!(shown.matches("WARNING").count(), 1, "{shown}");
    // It is true: with that folder in the list, a start there is refused, and one elsewhere is not.
    let other = home.project("other");
    let grok = |project: &Path, yard: &str| {
        let mut command = home.sandyard(&["run", "--yard", yard, "grok"]);
        end(command.current_dir(project).stdin(Stdio::null())).2
    };
    home.rules(&format!("tool_dirs = [{:?}]\n", inside.parent().unwrap()));
    let said = grok(&project, "one");
    assert!(said.contains("may not lie in the project"), "{said}");
    let said = grok(&other, "two");
    assert!(said.contains("refused: sign-in-required"), "{said}");
}

/// A refused start prints the whole command, ready for the shell, but only when it would help and the
/// owner need not think about the folder first. Everywhere else the line for the settings stays.
#[test]
fn a_refused_start_names_the_command_only_where_it_helps() {
    let home = Home::new();
    let project = home.project("shop");
    // The folder of the home does not count as a worktree, also with a `.git` in it.
    home.project("");
    let last = |said: &str| said.trim_end().lines().last().unwrap().to_owned();
    let by_hand = |said: &str, dirs: &[&Path]| {
        assert!(said.contains("Write this line at the top of "), "{said}");
        assert!(!said.contains("tools add"), "{said}");
        assert_eq!(
            parse_rules_toml(&last(said)).unwrap().tool_dirs,
            dirs,
            "{said}"
        );
    };

    // The start that was refused goes on once the owner has pasted the last line and said yes. A
    // shell reads that line, whatever is in the name.
    for name in ["plain", "it's $(touch ran) \"mine\"; `x` \\ 漢字", "-dash"] {
        let bin = home.dir(name);
        let agent = home.program(bin.join("claude"));
        let said = home.refused_start(&project, "one", &bin);
        assert!(said.starts_with("setup-failed\n"), "{said}");
        assert!(!said.contains("tool_dirs"), "{said}");
        let line = last(&said);
        assert!(line.starts_with("sandyard tools add -- "), "{said}");
        let mut shell = home.command("/bin/bash");
        let program = Path::new(env!("CARGO_BIN_EXE_sandyard"));
        let path = [program.parent().unwrap(), Path::new("/usr/bin")];
        shell.env("PATH", std::env::join_paths(path).unwrap());
        shell.args(["-c", &line]);
        let (code, _, after) = home.answer(&mut shell, || (), "yes\r");
        assert_eq!(code, Some(0), "{after}");
        assert_eq!(home.listed(), std::slice::from_ref(&bin));
        // Nobody has signed in here, so a start that has found the program ends there.
        let said = home.refused_start(&project, "one", &bin);
        assert!(said.starts_with("sign-in-required\n"), "{agent:?}: {said}");
        fs::remove_file(home.config()).unwrap();
    }
    assert!(!home.home.join("ran").exists());

    // Work of an agent lands in a project, also in another one, and in its Git folder.
    let other = home.project("other");
    let bare = home.home.join("bare");
    let mut git = git_command(&other);
    git.args(["clone", "-q", "--bare", "."]).arg(&bare);
    assert!(git.status().unwrap().success());
    for bin in [other.join("bin"), bare.join("tools")] {
        home.program(bin.join("claude"));
        by_hand(&home.refused_start(&project, "one", &bin), &[&bin]);
    }
    // The folder that is left when those in it are taken together can hide that. The control: the same
    // link to a folder without Git.
    for (name, is_project) in [("kept", false), ("landed", true)] {
        let outer = home.dir(name);
        let inner = outer.join("inner");
        if is_project {
            home.project(&format!("{name}/inner"));
        }
        home.program(inner.join("claude"));
        symlink("inner/claude", outer.join("claude")).unwrap();
        let said = home.refused_start(&project, "one", &outer);
        if is_project {
            by_hand(&said, &[&outer]);
        } else {
            let command = format!("sandyard tools add -- {}", outer.display());
            assert_eq!(last(&said), command, "{said}");
        }
    }
    // `tools add` would refuse this name, and no line for the settings can show it.
    let bin = home.dir("un\u{202e}seen");
    home.program(bin.join("claude"));
    let said = home.refused_start(&project, "one", &bin);
    assert!(said.contains("has letters that cannot be shown"), "{said}");
    assert!(!said.contains("tools add"), "{said}");
    // The next update would leave nothing behind in these.
    for name in [
        ".nvm/versions/node/v22.1.0/bin",
        "node-v22.1.0-linux-x64/bin",
        "tools/1.2/bin",
        "tools/v22/bin",
        "tools/22",
        "tools/node@22/bin",
    ] {
        let bin = home.dir(name);
        home.program(bin.join("claude"));
        by_hand(&home.refused_start(&project, "one", &bin), &[&bin]);
    }
    // Digits alone are no version, and neither is the folder of the versions.
    for name in ["x86_64-unknown-linux", ".local/share/claude/versions"] {
        let bin = home.dir(name);
        home.program(bin.join("claude"));
        let said = home.refused_start(&project, "one", &bin);
        assert_eq!(
            last(&said),
            format!("sandyard tools add -- {}", bin.display())
        );
    }

    // A yard with a list of its own takes nothing from the global one.
    let bin = home.home.join("plain");
    let paths = SandyardPaths {
        config_file: home.config(),
        yards_dir: home.home.join(".local/share/sandyard/yards"),
        reviews_dir: home.home.join(".local/share/sandyard/reviews"),
        logs_dir: home.home.join(".local/state/sandyard/logs"),
        runtime_dir: home.runtime.join("sandyard"),
    };
    let identity = yards::identify_project(&project).unwrap();
    let claude = Some(PresetKind::Claude);
    let name = YardId::new("own").unwrap();
    let (yard, lock) = yards::acquire_yard(&paths, &identity, claude, Some(&name)).unwrap();
    let yard = yards::finalize_staging_yard(&yard).unwrap();
    drop(lock);
    let command = format!("sandyard tools add -- {}", bin.display());
    let said = home.refused_start(&project, "own", &bin);
    assert_eq!(last(&said), command, "no list of its own: {said}");
    helpers::write(&yard.yard_rules_file, "allowed_servers = []\n", 0o600);
    let said = home.refused_start(&project, "own", &bin);
    assert_eq!(last(&said), command, "another list of its own: {said}");
    helpers::write(&yard.yard_rules_file, "tool_dirs = []\n", 0o600);
    by_hand(&home.refused_start(&project, "own", &bin), &[&bin]);
}

/// Landed work can become the program that the next yard starts. A tool folder in the project is
/// refused for that, so no refusal may ask for one. A tool folder that only holds the project is
/// fine, until the program that would start leads into the project.
#[test]
fn an_agent_that_leads_into_the_project_is_refused_with_the_reason() {
    let home = Home::new();
    let project = home.project("work/shop");
    let other = home.project("work/other");
    let refused = |said: &str, program: &Path, place: &Path| {
        let expected = format!(
            "setup-failed\nA yard cannot start Claude Code, because {program:?} leads into \
             {place:?}, which belongs to this project.\nAn agent could commit another program \
             there, and after `sandyard land` the next yard would start it. Install the program in \
             a folder outside the project.\n"
        );
        assert_eq!(said, expected);
    };
    let starts = |said: &str| assert!(said.starts_with("sign-in-required\n"), "{said}");

    // No line for the settings and no command, because the next start would refuse the folder.
    let bin = project.join("node_modules/.bin");
    let inside = home.program(bin.join("claude"));
    refused(
        &home.refused_start(&project, "one", &bin),
        &inside,
        &project,
    );
    // One outside is the better advice, also when the shell finds it later.
    let tools = home.dir("tools");
    home.program(tools.join("claude"));
    let said = home.refused_start_on(&project, "one", &[&bin, &tools]);
    let command = format!("sandyard tools add -- {}", tools.display());
    assert_eq!(said.trim_end().lines().last(), Some(&command[..]), "{said}");

    // A start that works today gets no such advice either. This note is about the first Codex of the
    // shell, and the yard takes the one of Codex's own installer.
    let release = home.codex_release();
    let passed = home.program(bin.join("codex"));
    let mut check = home.sandyard(&["check", "--agent", "codex"]);
    let path = std::env::join_paths([bin.as_path(), Path::new("/usr/bin")]).unwrap();
    let (_, out, err) = end(check.current_dir(&project).env("PATH", path));
    let expected = format!(
        "\nagent codex: passed (a new yard starts {release:?}; it was not started here)\n  The first \
         codex in your PATH is not the one in the yard, because {passed:?} leads into {project:?}, \
         which belongs to this project.\n  An agent could commit another program there, and after \
         `sandyard land` the next yard would start it. Install the program in a folder outside the \
         project.\n"
    );
    assert!(out.ends_with(&expected), "{expected}\n{out}{err}");

    // The folder with the link holds the project, and only that folder would be in the advice.
    let agent = home.home.join("work/claude");
    symlink("shop/node_modules/.bin/claude", &agent).unwrap();
    let said = home.refused_start(&project, "one", agent.parent().unwrap());
    refused(&said, &agent, &project);
    fs::remove_file(&agent).unwrap();

    // This folder holds the project. The second one has a good program, but a yard takes the first.
    let work = home.home.join("work");
    home.rules(&format!("tool_dirs = {:?}\n", [&work, &tools]));
    let start = |project: &Path, yard: &str| home.refused_start(project, yard, &tools);
    starts(&start(&project, "one"));
    let agent = work.join("claude");
    let (in_shop, in_other) = (project.join("tool"), other.join("tool"));
    for program in [&in_shop, &in_other] {
        home.program(program);
    }
    symlink("../other", project.join("way")).unwrap();
    let point_to = |target: &Path| {
        let _ = fs::remove_file(&agent);
        symlink(target, &agent).unwrap();
    };
    let run_by = |program: &Path| {
        let _ = fs::remove_file(&agent);
        helpers::write(&agent, format!("#!{}\n", program.display()), 0o755);
    };
    // The control for each: the same program in another project of that folder.
    point_to(&in_other);
    starts(&start(&project, "one"));
    point_to(&in_shop);
    refused(&start(&project, "one"), &agent, &project);
    starts(&start(&other, "two"));
    // The link in the project can point to another place after the next landing.
    point_to(&project.join("way/tool"));
    refused(&start(&project, "one"), &agent, &project);
    run_by(&in_other);
    starts(&start(&project, "one"));
    run_by(&in_shop);
    refused(&start(&project, "one"), &agent, &project);
    // What is landed in the main worktree counts for a start in a linked one.
    let linked = home.home.join("linked");
    let mut git = git_command(&project);
    git.args(["worktree", "add", "-q", "--detach"]).arg(&linked);
    assert!(git.status().unwrap().success());
    refused(&start(&linked, "three"), &agent, &project);

    // The `bin` folder of a tool folder can be a project itself.
    fs::remove_file(&agent).unwrap();
    let scripts = home.project("work/bin");
    let agent = home.program(scripts.join("claude"));
    starts(&start(&project, "one"));
    refused(&start(&scripts, "four"), &agent, &scripts);
    // Outside of all this, nothing was wrong with the second folder.
    home.rules(&format!("tool_dirs = {:?}\n", [&tools]));
    starts(&start(&scripts, "four"));
}
