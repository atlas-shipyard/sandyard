//! `sandyard run -e NAME=VALUE` (F88): the owner gives the agent a plain setting, and the yard
//! has nothing else of the owner's environment. All values, keys and tokens here are false.
//!
//! Three groups:
//! - what is refused: the real program, which ends before it needs any protection or a yard;
//! - whole yards through the real program: the step "All tests of the supervisor";
//! - a start file that was edited after the launcher had checked it.

mod helpers;

use helpers::{
    failpoints::*,
    owner::{LET_END, Owner, end, wait, words},
    terminal::Window,
};
use sandyard::{starter::expected_env_names, types::*};
use std::{
    fs::{self, Permissions},
    io::{BufRead, BufReader},
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Command, Stdio},
};

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        roles();
    }
    role
};

const INVALID: &str = "sandyard: refused: invalid-command\n";
/// A value that is false, and that every refusal must leave out.
const VALUE: &str = "planted-value-4711";

// ---------------------------------------------------------------------------
// What is refused
// ---------------------------------------------------------------------------

/// The computer of an owner who has run nothing yet.
struct Computer {
    _dir: tempfile::TempDir,
    home: PathBuf,
}

impl Computer {
    fn new() -> Self {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let base = dir.path().canonicalize().unwrap();
        fs::create_dir_all(base.join("home")).unwrap();
        fs::create_dir_all(base.join("run/sandyard")).unwrap();
        for private in ["run", "run/sandyard"] {
            fs::set_permissions(base.join(private), Permissions::from_mode(0o700)).unwrap();
        }
        Self {
            home: base.join("home"),
            _dir: dir,
        }
    }

    /// `sandyard run` with these words, and with the variables of the owner that a test plants.
    /// The project is the root, which no check of `-e` can mistake for a yard: what is not
    /// refused for its variable ends at the project.
    fn run(&self, words: &[&str], planted: &[(&str, &str)]) -> (Option<i32>, String, String) {
        let mut start = Command::new(env!("CARGO_BIN_EXE_sandyard"));
        start
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.home)
            .env("XDG_RUNTIME_DIR", self.home.join("../run"))
            .envs(planted.iter().copied())
            .current_dir(&self.home)
            .stdin(Stdio::null());
        start.args(["run", "--project", "/"]).args(words);
        start.args(["--", "/bin/true"]);
        start.stdout(Stdio::piped()).stderr(Stdio::piped());
        words_of(start)
    }

    /// The owner reads this refusal, and nothing has started: no yard, no run, no value shown.
    #[track_caller]
    fn refused(&self, typed: &[&str], planted: &[(&str, &str)], message: &str) {
        let (code, out, err) = self.run(typed, planted);
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{typed:?}: {err}");
        assert_eq!(out, "", "{typed:?}: {err}");
        assert!(err.starts_with(INVALID), "{typed:?}: {err}");
        let secret = message.ends_with("its name says that it holds a key, a token or a password.")
            || message.ends_with("its value looks like a key, a token or a password.");
        assert_eq!(err.contains("sandyard key add"), secret, "{typed:?}: {err}");
        let message = message.replace("{VALUE}", VALUE);
        assert!(
            err.contains(&message),
            "{typed:?}: wanted {message:?} in\n{err}"
        );
        for planted in planted.iter().map(|(_, value)| value) {
            assert!(!err.contains(planted), "{typed:?}: {err}");
        }
        assert!(!err.contains(VALUE), "{typed:?}: the value is shown\n{err}");
        let yards = self.home.join(".local/share/sandyard/yards");
        assert_eq!(names(&yards), [""; 0], "{typed:?}: a yard is left");
    }
}

fn words_of(mut command: Command) -> (Option<i32>, String, String) {
    words(wait(command.spawn().unwrap()))
}

/// The sentence for a variable and why it is refused.
fn cannot(name: &str, why: &str) -> String {
    format!("The variable {name} cannot be given with -e: {why}.")
}

/// F88: each kind of variable that a yard must not be given. Each line has its own variable that
/// no other kind refuses, and a harmless value, so that the name alone is the reason.
#[test]
fn every_kind_of_variable_that_must_not_be_given_is_refused() {
    let computer = Computer::new();
    let loader = "it changes how programs are loaded and started (the dynamic loader, plugins \
                  and modules of libraries, locale, name lookup and memory allocator settings)";
    let shell = "it changes how a shell starts or what a shell runs";
    let other = "it names or changes a program that other programs start (editor, pager, \
                 browser, git, ssh, rsync)";
    let interpreter = "it changes how an interpreter, a runtime or a build tool loads code or \
                       starts (Node, Python, Perl, Ruby, Java, Lua, PHP, Go, Rust, .NET, Erlang, \
                       R and the package managers)";
    let reach =
        "it points a program at a server, a socket or sign-ins that the yard does not give it";
    let proxy = "it is about the proxy that Sandyard sets for the yard";
    let certificates = "it is about the certificates that Sandyard sets for the yard";
    let tls = "it changes the proxy, the certificates or the encryption settings that Sandyard \
               sets for the yard";
    let agent = "it is a setting of an agent that Sandyard manages (sign-in, address, telemetry, \
                 updates), and a change could send the agent's traffic elsewhere";
    let own = "Sandyard or nono sets it itself, and the yard's own value always stays";
    let prefix = "the names that start with SANDYARD_ or NONO_ belong to Sandyard and nono";
    let secret_name = "its name says that it holds a key, a token or a password";
    let secret_value = "its value looks like a key, a token or a password";
    let dropped = "nono, which starts every yard, drops it from the environment of the yard, so \
                   the agent would never get it";
    let cases = [
        ("LD_PRELOAD", "/x/evil.so", loader),
        ("GLIBC_TUNABLES", "glibc.malloc.check=3", loader),
        ("BASH_ENV", "/x/rc", shell),
        ("PROMPT_COMMAND", "id", shell),
        ("ZDOTDIR", "/x", shell),
        ("GIT_SSH_COMMAND", "/x/ssh", other),
        ("EDITOR", "/x/editor", other),
        ("NODE_OPTIONS", "--require /x/a.js", interpreter),
        ("PYTHONPATH", "/x", interpreter),
        ("PERL5OPT", "-Mx", interpreter),
        ("RUBYOPT", "-rx", interpreter),
        ("JAVA_TOOL_OPTIONS", "-javaagent:/x/a.jar", interpreter),
        ("npm_config_registry", "http://x.example/", interpreter),
        ("ALL_PROXY", "http://x.example:3128", proxy),
        ("REQUESTS_CA_BUNDLE", "/x/ca.pem", certificates),
        ("NODE_EXTRA_CA_CERTS", "/x/ca.pem", certificates),
        ("SSLKEYLOGFILE", "/x/keys", tls),
        ("OPENSSL_CONF", "/x/conf", tls),
        ("ANTHROPIC_BASE_URL", "http://x.example/", agent),
        ("CLAUDE_CONFIG_DIR", "/x", agent),
        ("XDG_CONFIG_HOME", "/x", agent),
        ("PATH", "/x/bin", own),
        ("HOME", "/x", own),
        ("USER", "root", own),
        ("TERM", "dumb", own),
        ("TMPDIR", "/x", own),
        ("https_proxy", "http://x.example", own),
        ("NONO_CAP_FILE", "/x", own),
        ("BROWSER", "/x/b", own),
        ("SANDYARD_ANY", "1", prefix),
        ("nono_any", "1", prefix),
        ("API_KEY", "1", secret_name),
        ("DEPLOY_TOKEN", "1", secret_name),
        ("DB_PASSWORD", "1", secret_name),
        ("clientSecret", "1", secret_name),
        (
            "SETTING",
            "ghp_0123456789abcdefghijklmnopqrstuvwxyz",
            secret_value,
        ),
        (
            "SETTING",
            "https://user:{VALUE}@example.com/x",
            secret_value,
        ),
        ("SETTING", "-----BEGIN PRIVATE KEY-----", secret_value),
        ("SETTING", "key=ghp_0123456789abcdefghij", secret_value),
        (
            "SETTING",
            "https://a.example/ https://user:{VALUE}@b.example/",
            secret_value,
        ),
        ("LUA_INIT_5_4", "os.execute()", interpreter),
        ("NODE_COMPILE_CACHE", "/x", interpreter),
        ("GTK_MODULES", "/x/m.so", loader),
        ("VIMINIT", "!id", other),
        ("GH_HOST", "x.example", reach),
        ("GNUPGHOME", "/x", reach),
        ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/x", reach),
        ("KUBECONFIG", "/x", reach),
        ("PGSSLROOTCERT", "/x", tls),
        ("AZURE_OPENAI_ENDPOINT", "http://x.example/", agent),
        ("MYSQL_PWD", "1", secret_name),
        ("SSHKey", "1", secret_name),
        ("OP_CONNECT_HOST", "x.example", dropped),
        ("OP_SESSION_owner", "1", dropped),
    ];
    for (name, value, why) in cases {
        let value = value.replace("{VALUE}", VALUE);
        let typed = format!("{name}={value}");
        computer.refused(&["-e", &typed], &[], &cannot(name, why));
    }
}

/// Names and values that are wrong in themselves.
#[test]
fn a_name_or_a_value_that_is_wrong_in_itself_is_refused() {
    let computer = Computer::new();
    let plain = "its name is not a plain one (up to 128 letters, digits and `_`, not starting \
                 with a digit)";
    computer.refused(&["-e", "=x"], &[], &cannot("", "its name is empty"));
    for name in ["1A", "A-B", "A B", "A.B"] {
        computer.refused(&["-e", &format!("{name}=x")], &[], &cannot(name, plain));
    }
    // The command line cannot hold a NUL, so the name that has a control character has a newline.
    computer.refused(&["-e", "A\nB=x"], &[], &cannot("A\\nB", plain));
    let control = "its value has a control character, such as a newline";
    for value in ["line one\nline two", "tab\there", "esc\x1b[31m"] {
        computer.refused(
            &["-e", &format!("OK_NAME={value}")],
            &[],
            &cannot("OK_NAME", control),
        );
    }
    let long = format!("OK_NAME={}", "v".repeat(4097));
    computer.refused(
        &["-e", &long],
        &[],
        &cannot("OK_NAME", "its value is longer than 4096 bytes"),
    );
    computer.refused(
        &["-e", "OK_NAME=1", "-e", "ok_name=2"],
        &[],
        &cannot("ok_name", "it is given twice"),
    );
    let many: Vec<String> = (0..33).map(|n| format!("V{n}=1")).collect();
    let many: Vec<&str> = many.iter().flat_map(|v| ["-e", v.as_str()]).collect();
    computer.refused(&many, &[], "`-e` was given 33 times. At most 32 variables.");
}

/// The trap: `-e NAME` would take the variable of the owner. It is refused, also when the owner
/// has it, and nothing says what it is.
#[test]
fn a_name_without_a_value_never_takes_the_variable_of_the_owner() {
    let computer = Computer::new();
    let host = [("PLANTED_HOST_VAR", VALUE), ("HOME_MADE_FLAG", "1")];
    let said = "The variable PLANTED_HOST_VAR was given without a value. Nothing is copied from \
                your environment into a yard.";
    computer.refused(&["-e", "PLANTED_HOST_VAR"], &host, said);
    computer.refused(
        &["-e", "NOT_SET_ANYWHERE"],
        &[],
        "The variable NOT_SET_ANYWHERE was given",
    );
    // A variable that Sandyard sets is not copied either.
    computer.refused(
        &["-e", "PATH"],
        &host,
        "The variable PATH was given without a value.",
    );
    // A word that is no name may be a secret, so it is not repeated.
    let (code, _, err) = computer.run(&["-e", "ghp_0123456789abcdefghij-key"], &[]);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(
        err.contains("An argument of `-e` has no `=` and no value."),
        "{err}"
    );
    assert!(!err.contains("ghp_"), "{err}");
    assert!(err.contains("Give the value: `-e NAME=VALUE`."), "{err}");

    // The control: with its value, the same name is not refused by `-e`. The run goes on to the
    // next check, which is the project, and that one refuses.
    let (code, _, err) = computer.run(&["-e", "PLANTED_HOST_VAR=a-value"], &host);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(
        err.starts_with("sandyard: refused: not-a-git-repository\n"),
        "{err}"
    );
}

// ---------------------------------------------------------------------------
// Whole yards
// ---------------------------------------------------------------------------

/// Reads the message of the start until the line of the variables and the lines below it, and
/// returns the lines of the message so far. The rest of the output goes on in the background.
struct Started {
    child: std::process::Child,
    message: Vec<String>,
    out: BufReader<std::process::ChildStdout>,
}

impl Started {
    fn new(mut command: Command) -> Self {
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let mut said = BufReader::new(child.stderr.take().unwrap());
        let mut message = Vec::new();
        let mut line = String::new();
        loop {
            line.clear();
            assert!(said.read_line(&mut line).unwrap() > 0, "{message:?}");
            message.push(line.trim_end().to_owned());
            if line.starts_with("Variables inside: ") {
                break;
            }
        }
        // The next line is the one of `-e`, or the next of the message. Both are short and come
        // together with the first.
        line.clear();
        said.read_line(&mut line).unwrap();
        message.push(line.trim_end().to_owned());
        std::thread::spawn(move || std::io::copy(&mut said, &mut std::io::sink()));
        let out = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            message,
            out,
        }
    }

    /// The names of the line "Variables inside:", sorted.
    fn names(&self) -> Vec<String> {
        let line = self
            .message
            .iter()
            .find_map(|l| l.strip_prefix("Variables inside: "));
        let mut names: Vec<_> = line.unwrap().trim_end_matches('.').split(", ").collect();
        names.sort();
        names.into_iter().map(str::to_owned).collect()
    }

    fn line(&mut self) -> String {
        let mut line = String::new();
        self.out.read_line(&mut line).unwrap();
        line.trim_end().to_owned()
    }
}

/// Prints the variables of the program as `NAME=VALUE` lines, without those that Python itself
/// adds, and then says it is ready and waits for the end of the command `LET_END`.
const PROBE: &str = "
import os, sys, time
skip = {'LC_CTYPE'}
for name in sorted(os.environ):
    if name not in skip:
        print(name + '=' + os.environ[name], flush=True)
print('ready', flush=True)
while not os.path.exists('done'):
    time.sleep(0.05)
writer = '/proc/' + str(int(open('done').read()))
while os.path.exists(writer):
    time.sleep(0.05)
";

/// F88 and F6: what `-e` gives is in the yard, in the message with its value, and it is all that
/// changes. The variables of the owner that are not given are not there.
#[test]
fn a_harmless_variable_reaches_the_agent_and_is_the_only_change() {
    let Some(owner) = Owner::new() else { return };
    let mut command = owner.run(&[
        "-e",
        "RUST_LOG=debug",
        "-e",
        "GREETING=hello there, you = fine",
        "--",
        "/usr/bin/python3",
        "-c",
        PROBE,
    ]);
    command.env("PLANTED_HOST_VAR", VALUE);
    let mut started = Started::new(command);

    // The message names the variables, and then writes each given one with its value.
    let mut wanted = expected_env_names(None, false).unwrap();
    wanted.extend(["RUST_LOG", "GREETING"].map(str::to_owned));
    wanted.sort();
    assert_eq!(started.names(), wanted, "{:?}", started.message);
    assert_eq!(
        started.message.last().unwrap(),
        "Given with -e: RUST_LOG=debug, GREETING=hello there, you = fine."
    );

    // The agent has exactly those, with the values that were typed.
    let mut inside = Vec::new();
    loop {
        let line = started.line();
        if line == "ready" {
            break;
        }
        assert!(!line.is_empty(), "{inside:?}");
        inside.push(line);
    }
    let found: Vec<_> = inside
        .iter()
        .map(|l| l.split('=').next().unwrap().to_owned())
        .collect();
    assert_eq!(found, wanted, "{inside:?}");
    assert!(inside.contains(&"RUST_LOG=debug".to_owned()), "{inside:?}");
    assert!(
        inside.contains(&"GREETING=hello there, you = fine".to_owned()),
        "{inside:?}"
    );
    assert!(!inside.iter().any(|l| l.contains(VALUE)), "{inside:?}");
    // The variables of the yard are still its own.
    assert!(inside.contains(&"USER=yard".to_owned()), "{inside:?}");
    assert!(inside.contains(&"HOME=/home/yard".to_owned()), "{inside:?}");

    // A second program in the same yard has the same: the same names and the same values.
    let mut second = owner.sandyard();
    second.args(["exec", "--", "/usr/bin/env"]);
    let (code, out, err) = end(&mut second);
    assert_eq!(code, Some(0), "{err}");
    let lines: Vec<_> = out.lines().collect();
    assert!(lines.contains(&"RUST_LOG=debug"), "{out}");
    assert!(lines.contains(&"GREETING=hello there, you = fine"), "{out}");
    assert!(!out.contains(VALUE), "{out}");
    let mut names: Vec<_> = lines.iter().map(|l| l.split('=').next().unwrap()).collect();
    names.sort();
    // `env` itself adds `_`, and the shell of nobody adds anything else.
    names.retain(|name| *name != "_");
    assert_eq!(names, wanted, "{out}");

    let mut done = owner.sandyard();
    done.args(["exec", "--"]).args(LET_END);
    let (code, _, err) = end(&mut done);
    assert_eq!(code, Some(0), "{err}");
    let out = wait(started.child);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    owner.nothing_is_left();
}

/// The guide says how a program of a tool folder is started: `sandyard tools add` for the folder, then
/// its `bin` in the `PATH` of the command. The page that it leads to has both as an example, which must
/// work as it stands there. Only the home of the reader is another one.
#[test]
fn the_example_of_the_guide_finds_a_program_in_a_tool_folder() {
    let guide = include_str!("../docs/guide.md");
    for words in [
        "Add the folder with [`sandyard tools add`](commands.md#sandyard-tools) and prepend its `bin` to `PATH`",
        "(tools.md#node-python-rust-and-go)",
    ] {
        assert!(guide.contains(words), "the guide does not say {words:?}");
    }
    let page = include_str!("../docs/tools.md");
    let line = |start: &str| {
        let mut lines = page.lines().filter(|line| line.starts_with(start));
        let line = lines.next().unwrap_or_else(|| panic!("no line {start:?}"));
        assert_eq!(lines.next(), None);
        line
    };
    let add = line("sandyard tools add -- /home/you/");
    let script = line("sandyard run -- sh -c 'export PATH=");
    let script = script.split('\'').nth(1).unwrap();
    let Some(owner) = Owner::new() else { return };
    let here = |text: &str| text.replace("/home/you", owner.base.to_str().unwrap());
    let add = here(add);
    let folder = add.strip_prefix("sandyard tools add -- ").unwrap();
    let program = PathBuf::from(folder).join("bin/cargo");
    let name = program.strip_prefix(&owner.base).unwrap().to_str().unwrap();
    owner.program(name, "#!/bin/sh\necho \"planted $1\"\n");
    let said = |script: &str| end(&mut owner.script(script));

    // The control: before the command of the guide, the yard does not have the folder.
    let whole = format!("{} full", program.display());
    let (code, out, err) = said(&whole);
    assert!(code != Some(0) && !out.contains("planted"), "{out}{err}");

    let mut command = owner.sandyard();
    command.args(["tools", "add", "--", folder]);
    let mut window = Window::new(60, 400);
    let mut asks = window.start(&mut command);
    window.read_to("Type \"yes\" to confirm: ");
    window.type_in("yes\r");
    assert_eq!(asks.end().code(), Some(0), "{}", window.shown());

    // The control: the folder is there, but the name alone does not lead to it.
    let (_, out, err) = said("command -v cargo; echo \"$PATH\"");
    assert!(!out.contains(owner.base.to_str().unwrap()), "{out}{err}");
    let (code, out, err) = said(&whole);
    assert_eq!((code, &*out), (Some(0), "planted full\n"), "{err}");

    let (code, out, err) = said(&here(script));
    assert_eq!((code, &*out), (Some(0), "planted --version\n"), "{err}");
    owner.nothing_is_left();
}

/// A value is in the run that was given it, and nowhere afterwards: not in the log of the run,
/// and not in a later run of the same yard. An empty value is a value.
#[test]
fn a_value_does_not_stay_behind_and_an_empty_one_is_given() {
    let Some(owner) = Owner::new() else { return };
    let show = ["--", "/usr/bin/env"];
    let mut first = owner.run(&["-e", &format!("ONCE={VALUE}"), "-e", "EMPTY_ONE="]);
    let (code, out, err) = end(first.args(show));
    assert_eq!(code, Some(0), "{err}");
    assert!(out.lines().any(|l| l == format!("ONCE={VALUE}")), "{out}");
    assert!(out.lines().any(|l| l == "EMPTY_ONE="), "{out}");
    let given = format!("Given with -e: ONCE={VALUE}, EMPTY_ONE=.");
    assert!(err.lines().any(|l| l == given), "{err}");

    let logs = names(&owner.paths().logs_dir);
    assert_eq!(logs.len(), 1, "{logs:?}");
    let log = fs::read_to_string(owner.paths().logs_dir.join(&logs[0])).unwrap();
    // The control: the log is the one of this run, and it has its lines.
    assert!(log.contains("\"end\"") && log.lines().count() > 1, "{log}");
    assert!(!log.contains(VALUE), "{log}");

    let yards = owner.yards();
    let (code, out, err) = end(owner.run(&[]).args(show));
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(owner.yards(), yards, "the same yard");
    assert!(out.lines().any(|l| l == "USER=yard"), "{out}");
    assert!(!out.contains(VALUE) && !err.contains(VALUE), "{out}{err}");
    assert!(!out.lines().any(|l| l.starts_with("ONCE=")), "{out}");
    owner.nothing_is_left();
}

/// Without `-e` the message has no line of it, and the list is the same as before.
#[test]
fn without_e_the_list_and_the_message_stay_as_they_were() {
    let Some(owner) = Owner::new() else { return };
    let mut command = owner.script("exit 0");
    command.env("PLANTED_HOST_VAR", VALUE);
    let (code, _, err) = end(&mut command);
    assert_eq!(code, Some(0), "{err}");
    assert!(!err.contains("Given with -e"), "{err}");
    let line = err
        .lines()
        .find_map(|l| l.strip_prefix("Variables inside: "));
    let mut names: Vec<_> = line.unwrap().trim_end_matches('.').split(", ").collect();
    names.sort();
    let mut wanted = expected_env_names(None, false).unwrap();
    wanted.sort();
    assert_eq!(names, wanted);
    owner.nothing_is_left();
}

// ---------------------------------------------------------------------------
// A start file that was edited
// ---------------------------------------------------------------------------

/// The launcher of these tests does not check `-e`, as an edited start file does not either. The
/// supervisor does, with the same function, before it uses one pair. The same pair that the
/// launcher would refuse is refused there, and no command starts.
#[test]
fn the_supervisor_refuses_a_pair_that_an_edited_start_file_brings_in() {
    let Some(lab) = Lab::new() else { return };
    let script = "echo \"ran:$HARMLESS_VAR\"";
    // The control: a harmless pair reaches the command, in the same kind of run.
    let mut plan = lab.plan(script);
    plan.env = vec![("HARMLESS_VAR".to_owned(), "from-the-file".to_owned())];
    let mut run = lab.start(&plan);
    let end = run.finished();
    assert_eq!(end.exit_code, Some(0), "{}", run.err());
    assert!(run.out().contains("ran:from-the-file"), "{}", run.out());

    let secret = format!("ghp_{}", "0123456789abcdefghijklmnopqrstuvwxyz");
    let bad = [
        (
            "LD_PRELOAD",
            "/x/evil.so",
            "it changes how programs are loaded and started",
        ),
        ("PATH", "/x/bin", "Sandyard or nono sets it itself"),
        (
            "HTTPS_PROXY",
            "http://x.example",
            "Sandyard or nono sets it itself",
        ),
        ("MY_TOKEN", "1", "its name says that it holds a key"),
        ("SETTING", &secret, "its value looks like a key"),
        ("OK_NAME", "a\nb", "its value has a control character"),
        ("", "x", "its name is empty"),
        ("A=B", "x", "its name is not a plain one"),
    ];
    for (name, value, why) in bad {
        let mut plan = lab.plan(script);
        plan.env = vec![
            ("HARMLESS_VAR".to_owned(), "1".to_owned()),
            (name.to_owned(), value.to_owned()),
        ];
        let mut run = lab.start(&plan);
        let refusal = run.refused();
        assert!(!run.out().contains("ran:"), "{name}: the command started");
        assert_eq!(refusal.kind, RefusalKind::InvalidCommand, "{name}");
        assert!(refusal.message.contains(why), "{name}: {}", refusal.message);
        assert!(
            !refusal.message.contains(value) || value.len() < 3,
            "{name}"
        );
    }
    // The same name twice.
    let mut plan = lab.plan(script);
    let pair = |name: &str| (name.to_owned(), "1".to_owned());
    plan.env = vec![pair("A_VAR"), pair("A_VAR")];
    let mut run = lab.start(&plan);
    let refusal = run.refused();
    assert!(
        refusal.message.contains("it is given twice"),
        "{}",
        refusal.message
    );
    assert!(!run.out().contains("ran:"));
    // Also two names that differ only in case.
    let mut plan = lab.plan(script);
    plan.env = vec![pair("A_VAR"), pair("a_var")];
    let mut run = lab.start(&plan);
    let refusal = run.refused();
    assert!(
        refusal.message.contains("it is given twice"),
        "{}",
        refusal.message
    );
    assert!(!run.out().contains("ran:"));
    assert_eq!(lab.run_files(), [""; 0]);
}
