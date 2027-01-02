//! `sandyard tools add` as the owner types it, in a terminal of its own, and the refusal of a start
//! that names it. All homes, sign-ins and programs here are false and lie in a throwaway folder. No
//! yard starts here: tests/run.rs has the whole way with one.

mod helpers;

use helpers::{
    failpoints::skipped,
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

/// An agent program that leads into another Git project with a yard warns in `check --agent`
/// (plain text and JSON) and still passes. The warning names `tool_dirs` only when a listed
/// folder lies in that project. Linked worktrees, submodules, and programs placed into a listed
/// folder after `tools add` all warn; the control outside every project does not.
#[test]
fn check_agent_warns_when_program_leads_into_another_project_with_a_yard() {
    let home = Home::new();
    let paths = SandyardPaths {
        config_file: home.config(),
        yards_dir: home.home.join(".local/share/sandyard/yards"),
        reviews_dir: home.home.join(".local/share/sandyard/reviews"),
        logs_dir: home.home.join(".local/state/sandyard/logs"),
        runtime_dir: home.runtime.join("sandyard"),
    };
    let make_yard = |project: &Path, name: &str| {
        let identity = yards::identify_project(project).unwrap();
        let id = YardId::new(name).unwrap();
        let (yard, lock) =
            yards::acquire_yard(&paths, &identity, Some(PresetKind::Claude), Some(&id)).unwrap();
        yards::finalize_staging_yard(&yard).unwrap();
        drop(lock);
    };

    let shop = home.project("shop");
    let work = home.dir("work");
    let other = home.project("work/other");
    make_yard(&other, "other-yard");

    // A linked worktree of `other` shares its project identity.
    let linked = home.home.join("linked");
    let mut git = git_command(&other);
    git.args(["worktree", "add", "-q", "--detach"]).arg(&linked);
    assert!(git.status().unwrap().success());

    // A project with a yard that holds both a real Git submodule and a nested Git repo.
    let outer = home.project("outer");
    let sub_origin = home.project("sub-origin");
    let identity = [
        "-c",
        "user.name=Owner",
        "-c",
        "user.email=owner@example.invalid",
    ];
    let mut git = git_command(&outer);
    git.args(identity)
        .args(["-c", "protocol.file.allow=always", "submodule", "-q", "add"])
        .arg(&sub_origin)
        .arg("sub");
    assert!(git.status().unwrap().success());
    let mut git = git_command(&outer);
    git.args(identity).args(["commit", "-q", "-m", "sub"]);
    assert!(git.status().unwrap().success());
    let sub = outer.join("sub");
    let nested = home.project("outer/nested");
    make_yard(&outer, "outer-yard");

    let schema: serde_json::Value =
        serde_json::from_str(include_str!("../docs/schema/check.json")).unwrap();
    let check = |cwd: &Path| {
        let (_, plain_out, plain_err) = end(home
            .sandyard(&["check", "--agent", "claude"])
            .current_dir(cwd));
        let (_, json_out, json_err) = end(home
            .sandyard(&["check", "--agent", "claude", "--json"])
            .current_dir(cwd));
        let parsed: serde_json::Value = serde_json::from_str(&json_out)
            .unwrap_or_else(|e| panic!("invalid JSON: {e}: {json_out}{json_err}"));
        assert!(jsonschema::is_valid(&schema, &parsed), "{parsed}");
        (plain_out, plain_err, parsed)
    };
    let expected_warning = |program: &Path, project: &Path, listed: Option<&Path>| {
        let mut text = format!(
            "sandyard: warning: Claude Code starts from {program:?}, which leads into your \
             project {project:?}. Agents work there too, and what you land there can change this \
             program for your yards.\nTo avoid that, install Claude Code outside your projects."
        );
        if let Some(dir) = listed {
            text += &format!(" If {dir:?} is in tool_dirs, take it out.");
        }
        text
    };
    let assert_warns = |what: &str, program: &Path, project: &Path, listed: Option<&Path>| {
        let want = expected_warning(program, project, listed);
        let (plain_out, plain_err, parsed) = check(&shop);
        let agent = &parsed["data"]["agent"];
        assert_eq!(agent["passed"], true, "{what}: {parsed}");
        assert_eq!(agent["program"], program.to_str().unwrap(), "{what}");
        assert_eq!(agent["note"], want, "{what}: {parsed}");
        let indented = want.replace('\n', "\n  ");
        assert!(
            plain_out.contains("agent claude: passed (") && plain_out.contains(&indented),
            "{what}:\nwant:\n{indented}\ngot:\n{plain_out}{plain_err}"
        );
    };

    // Control: a program outside every project passes with no warning.
    let tools = home.dir("tools");
    let clean = home.program("tools/claude");
    home.rules(&format!("tool_dirs = [{tools:?}]\n"));
    let (plain_out, _, parsed) = check(&shop);
    assert_eq!(parsed["data"]["agent"]["passed"], true, "{parsed}");
    assert_eq!(parsed["data"]["agent"]["program"], clean.to_str().unwrap());
    assert!(parsed["data"]["agent"]["note"].is_null(), "{parsed}");
    assert!(!plain_out.contains("warning"), "{plain_out}");

    // 1. Direct program in another project with a yard, with its folder listed in `tool_dirs`.
    let other_bin = other.join("bin");
    let direct = home.program(other_bin.join("claude"));
    home.rules(&format!("tool_dirs = [{other_bin:?}]\n"));
    assert_warns("direct", &direct, &other, Some(&other_bin));

    // 2. Symlink from a holding folder (`~/work`) into `other`: `~/work` does not lie in `other`,
    //    so the `tool_dirs` removal sentence is omitted.
    let link = work.join("claude");
    symlink("other/bin/claude", &link).unwrap();
    home.rules(&format!("tool_dirs = [{work:?}]\n"));
    assert_warns("symlink", &link, &other, None);
    fs::remove_file(&link).unwrap();

    // 3. One script whose interpreter lies in `other`, with `other/bin` listed in `tool_dirs`.
    let runner = home.program(other_bin.join("run"));
    let script = work.join("claude");
    helpers::write(&script, format!("#!{}\n", runner.display()), 0o755);
    home.rules(&format!("tool_dirs = [{work:?}, {other_bin:?}]\n"));
    assert_warns("first script", &script, &other, Some(&other_bin));
    fs::remove_file(&script).unwrap();

    // 4. Linked worktree of `other`.
    let linked_bin = linked.join("bin");
    let in_linked = home.program(linked_bin.join("claude"));
    home.rules(&format!("tool_dirs = [{linked_bin:?}]\n"));
    assert_warns("linked worktree", &in_linked, &linked, Some(&linked_bin));

    // 5. Git submodule and nested repo inside `outer`, which has a yard.
    let sub_bin = sub.join("bin");
    let in_sub = home.program(sub_bin.join("claude"));
    home.rules(&format!("tool_dirs = [{sub_bin:?}]\n"));
    assert_warns("submodule", &in_sub, &outer, Some(&sub_bin));

    let nested_bin = nested.join("bin");
    let in_nested = home.program(nested_bin.join("claude"));
    home.rules(&format!("tool_dirs = [{nested_bin:?}]\n"));
    assert_warns("nested repo", &in_nested, &outer, Some(&nested_bin));

    // 6. A folder added cleanly with `tools add`, into which a link to `other` arrives later.
    let late = home.dir("late");
    let late_other = home.project("late/proj");
    make_yard(&late_other, "late-yard");
    let target = home.program(late_other.join("bin/claude"));
    fs::remove_file(home.config()).unwrap();
    let (code, shown, after) = home.answer(&mut home.add(&[&late]), || (), "yes\r");
    assert_eq!(code, Some(0), "{shown}{after}");
    assert!(!shown.contains("WARNING"), "{shown}");
    let arrived = late.join("claude");
    symlink(&target, &arrived).unwrap();
    assert_warns("arrived after tools add", &arrived, &late_other, None);

    // 7. Own project direct, link and first script remain refused, not merely warned.
    let shop_bin = shop.join("bin");
    home.program(shop_bin.join("claude"));
    home.rules(&format!("tool_dirs = [{shop_bin:?}]\n"));
    let (_, _, parsed) = check(&shop);
    assert_eq!(parsed["data"]["agent"]["passed"], false, "{parsed}");
}

/// Up to five chained scripts and full paths on `#!` lines (including after `env -S` and through
/// symlinks in the middle) warn without refusing — including in the own project before its first
/// yard. First-script own-project refusals stay refused, a second script whose interpreter lives
/// only in the yard's `~/env` is not refused, and `tools add` sees the same ways.
#[test]
fn scripts_up_to_five_and_shebang_paths_warn_without_refusing() {
    let home = Home::new();
    let paths = SandyardPaths {
        config_file: home.config(),
        yards_dir: home.home.join(".local/share/sandyard/yards"),
        reviews_dir: home.home.join(".local/share/sandyard/reviews"),
        logs_dir: home.home.join(".local/state/sandyard/logs"),
        runtime_dir: home.runtime.join("sandyard"),
    };

    let work = home.dir("work");
    // `shop` has NO yards at all: own project must still warn before its first yard.
    let shop = home.project("work/shop");
    let other = home.project("work/other");
    {
        let identity = yards::identify_project(&other).unwrap();
        let id = YardId::new("other-yard").unwrap();
        let (yard, lock) =
            yards::acquire_yard(&paths, &identity, Some(PresetKind::Claude), Some(&id)).unwrap();
        yards::finalize_staging_yard(&yard).unwrap();
        drop(lock);
    }

    let schema: serde_json::Value =
        serde_json::from_str(include_str!("../docs/schema/check.json")).unwrap();
    let check_json = |cwd: &Path| -> serde_json::Value {
        let (_, out, err) = end(home
            .sandyard(&["check", "--agent", "claude", "--json"])
            .current_dir(cwd));
        let parsed: serde_json::Value =
            serde_json::from_str(&out).unwrap_or_else(|e| panic!("invalid JSON: {e}: {out}{err}"));
        assert!(jsonschema::is_valid(&schema, &parsed), "{parsed}");
        parsed
    };
    let expected_warning = |program: &Path, project: &Path| {
        format!(
            "sandyard: warning: Claude Code starts from {program:?}, which leads into your \
             project {project:?}. Agents work there too, and what you land there can change this \
             program for your yards.\nTo avoid that, install Claude Code outside your projects."
        )
    };
    let write_exec = |path: &Path, text: &str| {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        helpers::write(path, text, 0o755);
    };

    home.rules(&format!("tool_dirs = [{work:?}]\n"));
    let agent = work.join("claude");

    // Control: five chained scripts all outside every project -> passes with no warning.
    let clean = home.dir("work/clean");
    let c5 = clean.join("s5");
    write_exec(&c5, "#!/bin/sh\nexit 0\n");
    let c4 = clean.join("s4");
    write_exec(&c4, &format!("#!{}\n", c5.display()));
    let c3 = clean.join("s3");
    write_exec(&c3, &format!("#!{}\n", c4.display()));
    let c2 = clean.join("s2");
    write_exec(&c2, &format!("#!{}\n", c3.display()));
    write_exec(&agent, &format!("#!{}\n", c2.display()));
    let parsed = check_json(&shop);
    assert_eq!(parsed["data"]["agent"]["passed"], true, "{parsed}");
    assert!(parsed["data"]["agent"]["note"].is_null(), "{parsed}");

    // Chains of 2, 3, 4 and 5 scripts ending in `shop` (own project, zero yards) and in `other`.
    for (target_name, project) in [("own project (no yard)", &shop), ("other project", &other)] {
        for depth in 2..=5 {
            let mut prev = project.join(format!("end-{depth}"));
            write_exec(&prev, "#!/bin/sh\nexit 0\n");
            for step in (2..depth).rev() {
                let next = clean.join(format!("step-{depth}-{step}"));
                write_exec(&next, &format!("#!{}\n", prev.display()));
                prev = next;
            }
            let first = clean.join(format!("first-{depth}"));
            write_exec(&first, &format!("#!{}\n", prev.display()));
            write_exec(&agent, &format!("#!{}\n", first.display()));

            let parsed = check_json(&shop);
            let want = expected_warning(&agent, project);
            assert_eq!(
                parsed["data"]["agent"]["passed"], true,
                "{target_name} depth {depth}: {parsed}"
            );
            assert_eq!(
                parsed["data"]["agent"]["note"], want,
                "{target_name} depth {depth}: {parsed}"
            );
        }
    }

    // Symlink in the middle of a script chain into `shop`.
    let mid_link = work.join("mid-link");
    symlink(&shop, &mid_link).unwrap();
    let in_shop = shop.join("leaf");
    write_exec(&in_shop, "#!/bin/sh\nexit 0\n");
    let step2 = clean.join("via-link");
    write_exec(&step2, &format!("#!{}/leaf\n", mid_link.display()));
    write_exec(&agent, &format!("#!{}\n", step2.display()));
    let parsed = check_json(&shop);
    assert_eq!(parsed["data"]["agent"]["passed"], true, "{parsed}");
    assert_eq!(
        parsed["data"]["agent"]["note"],
        expected_warning(&agent, &shop),
        "{parsed}"
    );
    fs::remove_file(&mid_link).unwrap();

    // Full path on the first line (non-executable data/script file), direct and after `env -S`.
    let shop_py = shop.join("x.py");
    helpers::write(&shop_py, "print('ok')\n", 0o644);
    let other_py = other.join("x.py");
    helpers::write(&other_py, "print('ok')\n", 0o644);
    for (what, header, project) in [
        (
            "direct interpreter with full path in own project",
            format!("#!/bin/sh {}\n", shop_py.display()),
            &shop,
        ),
        (
            "env -S with full path in own project",
            format!("#!/usr/bin/env -S sh {}\n", shop_py.display()),
            &shop,
        ),
        (
            "env -S with full path in other project",
            format!("#!/usr/bin/env -S sh {}\n", other_py.display()),
            &other,
        ),
        (
            "env -S and the program in one word",
            format!("#!/usr/bin/env -S{}\n", other.join("end-2").display()),
            &other,
        ),
        (
            "env --split-string and the program in one word",
            format!(
                "#!/usr/bin/env --split-string={}\n",
                other.join("end-2").display()
            ),
            &other,
        ),
    ] {
        write_exec(&agent, &header);
        let parsed = check_json(&shop);
        assert_eq!(parsed["data"]["agent"]["passed"], true, "{what}: {parsed}");
        assert_eq!(
            parsed["data"]["agent"]["note"],
            expected_warning(&agent, project),
            "{what}: {parsed}"
        );
    }

    // A second script whose interpreter lives only in the agent's own `~/env` is not refused.
    let env_step = clean.join("yard-env-step");
    write_exec(&env_step, "#!/usr/bin/env sandyard-only-in-yard-env\n");
    write_exec(&agent, &format!("#!{}\n", env_step.display()));
    let parsed = check_json(&shop);
    assert_eq!(parsed["data"]["agent"]["passed"], true, "{parsed}");
    assert!(parsed["data"]["agent"]["note"].is_null(), "{parsed}");

    // And if that second script also names a full path in `shop`, it warns without refusing.
    write_exec(
        &env_step,
        &format!(
            "#!/usr/bin/env -S sandyard-only-in-yard-env {}\n",
            shop_py.display()
        ),
    );
    let parsed = check_json(&shop);
    assert_eq!(parsed["data"]["agent"]["passed"], true, "{parsed}");
    assert_eq!(
        parsed["data"]["agent"]["note"],
        expected_warning(&agent, &shop),
        "{parsed}"
    );

    // First-script refusal in own project stays refused.
    write_exec(&agent, &format!("#!{}\n", in_shop.display()));
    let parsed = check_json(&shop);
    assert_eq!(parsed["data"]["agent"]["passed"], false, "{parsed}");

    // `sandyard tools add` sees the same multi-script and shebang-path ways.
    fs::remove_file(home.config()).unwrap();
    let box_dir = home.dir("add-box");
    let inner = home.project("add-box/inner");
    let ask = || {
        let (code, shown, _) = home.answer(&mut home.add(&[&box_dir]), || (), "no\r");
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{shown}");
        shown
    };
    let box_grok = box_dir.join("grok");

    // Control: plain script in `add-box` does not warn.
    write_exec(&box_grok, "#!/bin/sh\nexit 0\n");
    let shown = ask();
    assert!(!shown.contains("WARNING"), "{shown}");

    // What `tools add` says of a start in that project is what such a start does.
    let says = |does: &str| {
        format!(
            "WARNING: {box_grok:?} leads into the Git project {inner:?}. `sandyard run grok` \
             {does} there, and work of an agent"
        )
    };

    // 2-script chain into `add-box/inner` warns in `tools add`. A start there only warns.
    let inner_end = inner.join("end");
    write_exec(&inner_end, "#!/bin/sh\nexit 0\n");
    let box_s2 = box_dir.join("s2");
    write_exec(&box_s2, &format!("#!{}\n", inner_end.display()));
    write_exec(&box_grok, &format!("#!{}\n", box_s2.display()));
    let shown = ask();
    assert!(shown.contains(&says("warns")), "{shown}");

    // `env -S` full path into `add-box/inner` warns in `tools add`.
    let inner_py = inner.join("x.py");
    helpers::write(&inner_py, "print('ok')\n", 0o644);
    write_exec(
        &box_grok,
        &format!("#!/usr/bin/env -S sh {}\n", inner_py.display()),
    );
    let shown = ask();
    assert!(shown.contains(&says("warns")), "{shown}");

    // Control: with the program of the first script in that project, a start there is refused.
    write_exec(&box_grok, &format!("#!{}\n", inner_end.display()));
    let shown = ask();
    assert!(shown.contains(&says("refuses")), "{shown}");
}

impl Home {
    /// A yard for `project`, made as a first start makes it.
    fn yard_for(&self, project: &Path, name: &str) {
        let paths = SandyardPaths {
            config_file: self.config(),
            yards_dir: self.yards(),
            reviews_dir: self.home.join(".local/share/sandyard/reviews"),
            logs_dir: self.home.join(".local/state/sandyard/logs"),
            runtime_dir: self.runtime.join("sandyard"),
        };
        let identity = yards::identify_project(project).unwrap();
        let id = YardId::new(name).unwrap();
        let (yard, lock) =
            yards::acquire_yard(&paths, &identity, Some(PresetKind::Claude), Some(&id)).unwrap();
        yards::finalize_staging_yard(&yard).unwrap();
        drop(lock);
    }

    fn yards(&self) -> PathBuf {
        self.home.join(".local/share/sandyard/yards")
    }

    /// What `check --agent claude` in `project` says of the program besides that it passes.
    fn note(&self, project: &Path) -> Option<String> {
        let (_, out, err) = end(self
            .sandyard(&["check", "--agent", "claude", "--json"])
            .current_dir(project));
        let parsed: serde_json::Value =
            serde_json::from_str(&out).unwrap_or_else(|e| panic!("invalid JSON: {e}: {out}{err}"));
        let agent = &parsed["data"]["agent"];
        assert_eq!(agent["passed"], true, "{parsed}");
        agent["note"].as_str().map(str::to_owned)
    }
}

/// The warning about a program that leads into a project where agents work.
fn agents_work_there(program: &Path, project: &Path) -> String {
    format!(
        "sandyard: warning: Claude Code starts from {program:?}, which leads into your project \
         {project:?}. Agents work there too, and what you land there can change this program for \
         your yards.\nTo avoid that, install Claude Code outside your projects."
    )
}

/// No start makes a yard for a Git folder that Sandyard cannot use: a `.git` or an `objects` that
/// is a link, a worktree that is left over from a deleted project. So no agent works there, unless
/// a yard was made for it before, or unless the yards cannot be read.
#[test]
fn a_git_folder_that_sandyard_cannot_use_warns_only_if_agents_can_work_there() {
    let home = Home::new();
    let shop = home.project("shop");
    home.yard_for(&home.project("other"), "other-yard");
    let claude_in = |project: &Path| {
        let program = project.join("bin/claude");
        home.program(&program);
        home.rules(&format!("tool_dirs = [{:?}]\n", project.join("bin")));
        program
    };
    // Moves a folder away and leaves a link in its place.
    let link_away = |folder: PathBuf, name: &str| {
        let aside = home.home.join(name);
        fs::rename(&folder, &aside).unwrap();
        symlink(&aside, &folder).unwrap();
    };

    let linked_git = home.project("linked-git");
    link_away(linked_git.join(".git"), "git-aside");

    let linked_objects = home.project("linked-objects");
    link_away(linked_objects.join(".git/objects"), "objects-aside");

    let gone = home.project("gone");
    let left_over = home.home.join("left-over");
    let mut git = git_command(&gone);
    git.args(["worktree", "add", "-q", "--detach"])
        .arg(&left_over);
    assert!(git.status().unwrap().success());
    fs::remove_dir_all(&gone).unwrap();

    for project in [&linked_git, &linked_objects, &left_over] {
        assert!(yards::identify_project(project).is_err(), "{project:?}");
        claude_in(project);
        assert_eq!(home.note(&shop), None, "{project:?}");
    }

    // A yard that was made while Sandyard could still use the folder names it.
    let had_a_yard = home.project("had-a-yard");
    home.yard_for(&had_a_yard, "old-yard");
    link_away(had_a_yard.join(".git"), "old-git-aside");
    let program = claude_in(&had_a_yard);
    let note = home.note(&shop).unwrap();
    assert!(
        note.starts_with(&agents_work_there(&program, &had_a_yard)),
        "{note}"
    );

    fs::set_permissions(home.yards(), Permissions::from_mode(0o000)).unwrap();
    claude_in(&linked_git);
    let note = home.note(&shop);
    fs::set_permissions(home.yards(), Permissions::from_mode(0o700)).unwrap();
    let note = note.unwrap();
    let says = format!(
        "leads into the Git project {linked_git:?}. Sandyard cannot read all yards, so agents may \
         work there"
    );
    assert!(note.contains(&says), "{note}");
}

/// A damaged yard makes every Git project on the way a possible place of work. If another project on
/// the way surely has a yard, the warning is about that one, whichever of them comes first.
#[test]
fn a_damaged_yard_does_not_hide_a_project_where_agents_surely_work() {
    let home = Home::new();
    let shop = home.project("shop");
    let other = home.project("other");
    let quiet = home.project("quiet");
    home.yard_for(&other, "other-yard");
    fs::create_dir(home.yards().join("damaged")).unwrap();
    let in_other = home.program(other.join("end"));
    let in_quiet = home.program(quiet.join("end"));
    let tools = home.dir("tools");
    home.rules(&format!("tool_dirs = [{tools:?}]\n"));
    let claude = tools.join("claude");
    let second = tools.join("second");
    helpers::write(&claude, format!("#!{}\n", second.display()), 0o755);
    let through = |line: String| {
        helpers::write(&second, line, 0o755);
        home.note(&shop).unwrap()
    };

    // Control: with `quiet` alone on the way, agents only may work there.
    let note = through(format!("#!{}\n", in_quiet.display()));
    let may = format!(
        "leads into the Git project {quiet:?}. Sandyard cannot read all yards, so agents may work \
         there"
    );
    assert!(note.contains(&may), "{note}");

    for (first, last) in [(&in_other, &in_quiet), (&in_quiet, &in_other)] {
        let note = through(format!("#!{} {}\n", first.display(), last.display()));
        assert_eq!(note, agents_work_there(&claude, &other), "{first:?} first");
    }
}

/// For `#!/usr/bin/env sh` a yard starts the `sh` of the system. Another one in a tool folder is
/// not on the `PATH` of a yard, so neither a start nor `tools add` warns about its project.
#[test]
fn a_name_after_env_in_a_tool_folder_alone_does_not_warn() {
    let home = Home::new();
    let shop = home.project("shop");
    let other = home.project("other");
    home.yard_for(&other, "other-yard");
    let other_bin = other.join("bin");
    home.program(other_bin.join("sh"));
    let script = "#!/usr/bin/env sh\nexit 0\n";

    let tools = home.dir("tools");
    helpers::write(&tools.join("claude"), script, 0o755);
    home.rules(&format!("tool_dirs = [{tools:?}, {other_bin:?}]\n"));
    assert_eq!(home.note(&shop), None);

    home.rules(&format!("tool_dirs = [{other_bin:?}]\n"));
    let added = home.dir("added");
    helpers::write(&added.join("grok"), script, 0o755);
    let (code, shown, _) = home.answer(&mut home.add(&[&added]), || (), "no\r");
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{shown}");
    assert!(!shown.contains("WARNING"), "{shown}");
}

/// The other way round: the system folders have a link into a project, and a tool folder has a
/// clean program of the same name. The yard starts the one of the project.
#[test]
fn a_name_after_env_that_the_system_folders_take_from_a_project_warns() {
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        return skipped("it writes to /usr/local/bin, on the machine of GitHub only");
    }
    let home = Home::new();
    let shop = home.project("shop");
    let other = home.project("other");
    home.yard_for(&other, "other-yard");
    let name = format!("sandyard-test-env-{}", std::process::id());
    let tools = home.dir("tools");
    home.program(tools.join(&name));
    let script = tools.join("claude");
    helpers::write(&script, format!("#!/usr/bin/env {name}\n"), 0o755);
    let clean = home.program(Path::new("outside").join(&name));
    let other_bin = other.join("bin");
    let target = home.program(other_bin.join(&name));
    // The yard must be able to see where the link leads.
    let outside = home.home.join("outside");
    home.rules(&format!(
        "tool_dirs = [{tools:?}, {outside:?}, {other_bin:?}]\n"
    ));
    let link = Path::new("/usr/local/bin").join(&name);
    let sudo = |words: &[&OsStr]| {
        let status = Command::new("sudo").arg("-n").args(words).status();
        assert!(status.unwrap().success(), "sudo {words:?}");
    };
    let note_with_link_to = |target: &Path| {
        sudo(&[
            "ln".as_ref(),
            "-sfn".as_ref(),
            target.as_ref(),
            link.as_ref(),
        ]);
        let note = home.note(&shop);
        sudo(&["rm".as_ref(), link.as_ref()]);
        note
    };
    assert_eq!(note_with_link_to(&clean), None, "outside every project");
    let take_out = format!(" If {other_bin:?} is in tool_dirs, take it out.");
    assert_eq!(
        note_with_link_to(&target),
        Some(agents_work_there(&script, &other) + &take_out)
    );
}
