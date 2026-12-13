//! The preset of Claude Code, and the question whether somebody has signed in.
mod helpers;
#[path = "wall/yard.rs"]
#[allow(dead_code)]
mod yard;

use sandyard::{
    folders::ensure_private_dir,
    presets::{accepted_for_the_owner, get_preset, has_sign_in},
    types::*,
    wall::build_mount_plan,
};
use std::{
    collections::BTreeMap,
    env,
    ffi::CString,
    fs,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, symlink},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Output},
};
use yard::{Yard, skipped};

const SENTENCE: &str = "If a download or a connection fails, read /run/sandyard/blocked: it names \
    each blocked server and the command with which the owner of this computer can allow it.";

const VARIABLES: [(&str, &str); 7] = [
    ("DISABLE_UPDATES", "1"),
    ("CLAUDE_CONFIG_DIR", "/home/yard/.claude"),
    ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1"),
    ("DISABLE_TELEMETRY", "1"),
    ("DISABLE_ERROR_REPORTING", "1"),
    ("ENABLE_CLAUDEAI_MCP_SERVERS", "false"),
    ("CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL", "1"),
];

/// These stay writable, and lose their switches for the next start before it.
const STATE: [&str; 3] = [
    ".claude.json",
    ".claude/.config.json",
    ".claude/.claude.json",
];

fn preset() -> PresetSpec {
    get_preset(PresetKind::Claude).unwrap()
}

/// The complete list, written down a second time. The reasons stand beside each entry of the
/// preset. Whoever changes one has to change it here too.
#[test]
fn the_preset_is_the_list_of_a_real_sign_in() {
    let p = preset();
    let servers: Vec<_> = p.default_servers.iter().map(|s| s.to_string()).collect();
    assert_eq!(
        servers,
        ["api.anthropic.com:443", "platform.claude.com:443"]
    );
    let options = "claude --permission-mode bypassPermissions --strict-mcp-config --settings";
    let mut command: Vec<_> = options.split(' ').collect();
    let settings = &p.command[command.len()];
    command.extend([settings, "--append-system-prompt", SENTENCE]);
    assert_eq!(p.command, command);
    let settings: serde_json::Value = serde_json::from_str(settings).unwrap();
    let expected = serde_json::json!({
        "skipDangerousModePermissionPrompt": true,
        "sandbox": {"enabled": false},
        "env": VARIABLES.into_iter().collect::<BTreeMap<_, _>>(),
    });
    assert_eq!(settings, expected);
    assert!(p.extra_env.is_empty());

    let files = "settings.json settings.local.json keybindings.json CLAUDE.md \
        remote-settings.json policy-limits.json";
    let folders = "agents commands skills rules output-styles workflows plugins";
    let paths: Vec<_> = [
        (files, ProtectedEntryKind::File),
        (folders, ProtectedEntryKind::Directory),
    ]
    .into_iter()
    .flat_map(|(names, kind)| names.split(' ').map(move |name| (name, kind)))
    .map(|(name, kind)| ProtectedPath {
        root: ProtectedRoot::YardHome,
        relative_path: PathBuf::from(".claude").join(name),
        kind,
    })
    .chain(STATE.map(|name| ProtectedPath {
        root: ProtectedRoot::YardHome,
        relative_path: name.into(),
        kind: ProtectedEntryKind::File,
    }))
    .collect();
    assert_eq!(p.protected_paths, paths);

    assert_eq!(
        p.sign_in_rel_path.to_str(),
        Some(".claude/.credentials.json")
    );
    assert_eq!(p.blocked_hint_instruction, SENTENCE);
    assert!(SENTENCE.contains(INSIDE_BLOCKED_HINT_FILE));
    assert_eq!(
        (p.kind, &*p.display_name),
        (PresetKind::Claude, "Claude Code")
    );
}

#[test]
fn the_files_with_the_sign_in_and_the_account_stay_writable() {
    let mut yard = Yard::new();
    yard.preset = Some(preset());
    let sign_in = preset().sign_in_rel_path;
    ensure_private_dir(&yard.home.join(".claude")).unwrap();
    for path in STATE.map(Path::new).into_iter().chain([&*sign_in]) {
        fs::write(yard.home.join(path), "{}").unwrap();
        let inside = Path::new(INSIDE_YARD_HOME).join(path);
        let mounts = yard.prepare().unwrap();
        assert!(mounts.len() > 20, "the control failed");
        assert!(
            !mounts
                .iter()
                .any(|m| { m.access == MountAccess::ReadOnly && inside.starts_with(&m.target) })
        );
    }
    // Also the plan of a whole yard accepts this.
    build_mount_plan(yard.inputs(&["true"]).unwrap()).unwrap();
}

/// A yard with a file that an earlier run has left.
fn left(name: &str, text: &str) -> (Yard, PathBuf) {
    let mut yard = Yard::new();
    yard.preset = Some(preset());
    ensure_private_dir(&yard.home.join(".claude")).unwrap();
    let file = yard.home.join(name);
    fs::write(&file, text).unwrap();
    (yard, file)
}

fn names(dir: &Path) -> Vec<String> {
    let names = fs::read_dir(dir).unwrap();
    let names = names.map(|e| e.unwrap().file_name().into_string().unwrap());
    names.filter(|name| name.contains(".json")).collect()
}

#[test]
fn only_the_variables_of_an_earlier_run_are_taken_out() {
    let account = r#""oauthAccount": {"id": 123456789012345678901234567890, "env": "kept"}"#;
    let old = format!(
        "{{\n  \"new\": 1.10, \"env\": {{\"PATH\": \"/work/shop/bin\"}},\n  {account},\n  \
         \"projects\": {{\"/work/shop\": {{\"env\": {{}}, \"a\": [\"\\ud83d\"]}}}}\n}}\n"
    );
    let new = format!(
        "{{\n  \"new\": 1.10,\n  {account},\n  \
         \"projects\": {{\"/work/shop\": {{ \"a\": [\"\\ud83d\"]}}}}\n}}\n"
    );
    for name in STATE {
        let (yard, file) = left(name, &old);
        let before = fs::metadata(&file).unwrap();
        let open = fs::File::open(&file).unwrap();
        yard.prepare().unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), new, "{name}");
        let after = fs::metadata(&file).unwrap();
        assert_eq!(after.mode() & 0o7777, 0o600);
        // Another file has taken its place in one step. Nobody has written to the old one, which
        // a sudden end could have left half empty, and nothing else is left.
        assert_ne!(before.ino(), after.ino());
        assert_eq!(std::io::read_to_string(open).unwrap(), old);
        let there = names(file.parent().unwrap());
        assert!(there.iter().all(|n| !n.contains("sandyard")), "{there:?}");

        // Without the key, nobody touches the file.
        yard.prepare().unwrap();
        let same = fs::metadata(&file).unwrap();
        assert_eq!(
            (after.ino(), after.mtime_nsec(), after.ctime_nsec()),
            (same.ino(), same.mtime_nsec(), same.ctime_nsec())
        );
    }
}

/// Claude Code would take an empty file for a broken one.
#[test]
fn a_missing_file_with_the_account_is_not_made() {
    let mut yard = Yard::new();
    yard.preset = Some(preset());
    yard.prepare().unwrap();
    assert!(yard.home.join(".claude/settings.json").is_file());
    for name in STATE {
        assert!(!yard.home.join(name).exists(), "{name}");
    }
}

#[test]
fn a_file_that_cannot_be_cleaned_refuses_the_start() {
    let refused = |yard: &Yard, name: &str, reason: &str| {
        let refusal = yard.prepare().unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::UnsafeFolder);
        assert!(refusal.message.contains(name), "{refusal}");
        assert!(refusal.message.contains(reason), "{reason}: {refusal}");
        let hint = refusal.hint.unwrap();
        assert!(hint.contains("repair it or delete it"), "{hint}");
    };
    let planted = r#"{"env": {"PATH": "/work/shop/bin"}}"#;
    for name in STATE {
        for text in ["", "{", "{env: 1}", "{\"env\": 1} //"] {
            let (yard, file) = left(name, text);
            refused(&yard, name, "is no valid JSON");
            assert_eq!(fs::read_to_string(file).unwrap(), text);
        }
        let (yard, file) = left(name, "");
        fs::write(&file, b"{\"a\": \"\xff\"}").unwrap();
        refused(&yard, name, "is no valid JSON");

        // Whatever is at the far end stays as it is.
        let outside = yard.base.join("outside");
        fs::write(&outside, planted).unwrap();
        fs::remove_file(&file).unwrap();
        fs::hard_link(&outside, &file).unwrap();
        refused(&yard, name, "has a second name");
        fs::remove_file(&file).unwrap();
        symlink(&outside, &file).unwrap();
        refused(&yard, name, "is a link");
        assert_eq!(fs::read_to_string(&outside).unwrap(), planted);
        fs::remove_file(&file).unwrap();
        fs::create_dir(&file).unwrap();
        refused(&yard, name, "is not an ordinary file");
    }
}

#[test]
fn a_file_above_the_limit_refuses_the_start() {
    let planted = r#"{"env": {"PATH": "/work/shop/bin"}}"#;
    let limit = 16 * 1024 * 1024;
    // Exactly the limit, and one letter more.
    let filled = format!("{planted}{}", " ".repeat(limit - planted.len()));
    let (yard, file) = left(".claude.json", &filled);
    yard.prepare().unwrap();
    assert!(!fs::read_to_string(&file).unwrap().contains("PATH"));
    fs::write(&file, filled + " ").unwrap();
    let refusal = yard.prepare().unwrap_err();
    assert!(
        refusal.message.contains("is larger than 16 MiB"),
        "{refusal}"
    );
    assert!(refusal.hint.unwrap().contains("delete it"));
}

/// An agent, or a start that has ended suddenly, can leave something at the name of the new file.
#[test]
fn what_lies_at_the_name_of_the_new_file_stops_nothing() {
    for kind in ["half a file", "link", "folder"] {
        let (yard, file) = left(".claude.json", r#"{"env": 1, "a": 2}"#);
        let new = yard.home.join(".claude.json.sandyard-new");
        let outside = yard.base.join("outside");
        fs::write(&outside, "kept").unwrap();
        match kind {
            "link" => symlink(&outside, &new).unwrap(),
            "folder" => {
                fs::create_dir(&new).unwrap();
                symlink(&outside, new.join("link")).unwrap();
            }
            _ => fs::write(&new, "{").unwrap(),
        }
        yard.prepare().unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), r#"{ "a": 2}"#, "{kind}");
        assert!(new.symlink_metadata().is_err(), "{kind}");
        assert_eq!(fs::read_to_string(&outside).unwrap(), "kept", "{kind}");
    }
}

#[test]
fn a_locked_folder_cannot_link_to_the_file_with_the_account() {
    let (yard, _) = left(".claude.json", "{}");
    yard.prepare().unwrap();
    let link = yard.home.join(".claude/skills/link");
    symlink("../../.claude.json", &link).unwrap();
    let refusal = yard.prepare().unwrap_err();
    let reason = "is a link to a place that is not protected";
    assert!(refusal.message.contains(reason), "{refusal}");
    fs::remove_file(&link).unwrap();
    symlink("../settings.json", &link).unwrap();
    yard.prepare().unwrap();
}

#[test]
fn the_owner_learns_what_is_accepted_in_their_name() {
    let text = accepted_for_the_owner(PresetKind::Claude).unwrap();
    assert!(preset().command.concat().contains("skipDangerousMode"));
    for words in [
        "without asking",
        "warning",
        "responsibility",
        "accepts this in your name",
        "delete",
    ] {
        assert!(text.contains(words), "{words}: {text}");
    }
}

/// Runs the test of the list again as an owner with other settings, keys and variables.
#[test]
fn nothing_comes_from_the_owner() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let home = dir.path();
    fs::create_dir(home.join(".claude")).unwrap();
    for file in [".claude/settings.json", ".claude.json"] {
        let text = r#"{"env": {"PLANTED": "1"}, "model": "planted", "hooks": {}}"#;
        fs::write(home.join(file), text).unwrap();
    }
    let mut again = Command::new(env::current_exe().unwrap());
    again.args(["--exact", "the_preset_is_the_list_of_a_real_sign_in"]);
    again.env_clear().current_dir(home).env("HOME", home);
    for (name, value) in [
        ("CLAUDE_CONFIG_DIR", ".claude"),
        ("ANTHROPIC_API_KEY", "planted"),
        ("ANTHROPIC_BASE_URL", "https://planted.test"),
        ("DISABLE_UPDATES", "0"),
        ("DISABLE_TELEMETRY", "0"),
    ] {
        again.env(name, value);
    }
    let out = again.output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success() && text.contains("1 passed"), "{text}");
}

#[test]
fn a_sign_in_is_seen_without_opening_it() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path().canonicalize().unwrap();
    let home = base.join("home");
    ensure_private_dir(&home).unwrap();
    let signed_in = || has_sign_in(&preset(), &home);
    assert_eq!(signed_in(), Ok(false));
    let (folder, file) = (home.join(".claude"), home.join(".claude/.credentials.json"));
    fs::create_dir(&folder).unwrap();
    assert_eq!(signed_in(), Ok(false));
    fs::write(&file, "planted").unwrap();
    assert_eq!(signed_in(), Ok(true));
    // Nobody could open it now, so the answer does not come from its content.
    let no_rights = std::os::unix::fs::PermissionsExt::from_mode(0o0);
    fs::set_permissions(&file, no_rights).unwrap();
    let open = fs::File::open(&file).unwrap_err();
    assert_eq!(
        open.raw_os_error(),
        Some(libc::EACCES),
        "the control failed"
    );
    assert_eq!(signed_in(), Ok(true));
    fs::remove_file(&file).unwrap();

    // A link tells nothing about the far end, whether that exists or not.
    let outside = base.join("outside");
    ensure_private_dir(&outside).unwrap();
    fs::write(outside.join(".credentials.json"), "planted").unwrap();
    let refused = |reason: &str| {
        let refusal = signed_in().unwrap_err();
        assert!(refusal.message.contains(reason), "{refusal}");
        assert!(refusal.message.contains(".claude/.credentials.json"));
    };
    for target in ["../../outside/.credentials.json", "nowhere"] {
        symlink(target, &file).unwrap();
        assert_eq!(file.exists(), target != "nowhere", "the control failed");
        refused("is not an ordinary file");
        fs::remove_file(&file).unwrap();
    }
    let name = CString::new(file.as_os_str().as_bytes()).unwrap();
    // SAFETY: the name is live and ends with a zero.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    refused("is not an ordinary file");
    fs::remove_dir_all(&folder).unwrap();
    for target in ["../outside", "nowhere"] {
        symlink(target, &folder).unwrap();
        refused("lies behind a link");
        fs::remove_file(&folder).unwrap();
    }
    fs::write(&folder, "").unwrap();
    refused("cannot be checked");
}

// ---------------------------------------------------------------------------
// The real Claude Code
// ---------------------------------------------------------------------------

/// Runs in the yard: starts a command in a terminal of its own. It waits until one of the words
/// appears and a little longer, or until the time is over, and ends the command. If a server is
/// named, it also waits until the command has asked for it, at most a minute. Prints what was
/// on the screen, without the spaces, because a full screen is drawn word by word. It also plays
/// the proxy, which refuses everything, and prints which servers the command asked for.
const SCREEN: &str = r#"
import fcntl, json, os, pty, re, select, signal, socket, struct, sys, termios, threading, time
words, server, command = json.loads(sys.argv[1]), sys.argv[2], sys.argv[3:]
proxy, asked = socket.create_server(('127.0.0.1', 3128)), set()
pid, screen = pty.fork()
if pid == 0:
    os.execvp(command[0], command)
def refuse():
    while True:
        link = proxy.accept()[0]
        link.settimeout(5)
        try:
            asked.add(link.recv(4096).split()[1].decode())
            link.sendall(b'HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
        except (OSError, IndexError):
            pass
        link.close()
threading.Thread(target=refuse, daemon=True).start()
fcntl.ioctl(screen, termios.TIOCSWINSZ, struct.pack('HHHH', 50, 160, 0, 0))
seen, end, found = b'', time.monotonic() + 60, None
def text():
    plain = re.sub(rb'\x1b(\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(\x07|\x1b\\)|[ -/]*[0-~])', b'', seen)
    return re.sub(r'[\s─]', '', plain.decode(errors='replace'))
while time.monotonic() < end:
    if not found and any(w in text() for w in words):
        found = time.monotonic()
        end = found + 60
    if found and time.monotonic() > found + 8 and (not server or server in asked):
        break
    if select.select([screen], [], [], 0.2)[0]:
        try:
            seen += os.read(screen, 65536)
        except OSError:
            break
os.kill(pid, signal.SIGKILL)
os.waitpid(pid, 0)
print(json.dumps({'text': text(), 'asked': sorted(asked)}))
"#;

const SERVER: &str = "api.anthropic.com:443";
const QUESTION: &str = "Yes,Iaccept";
const READY: &str = "bypasspermissionson";
/// Writes down its variables when a session starts.
const HOOK: &str = r#""hooks": {"SessionStart": [{"hooks": [
    {"type": "command", "command": "env > /work/shop/hook-ran"}]}]}"#;

/// The real Claude Code in one yard.
struct Claude {
    yard: Yard,
    program: String,
}

impl Claude {
    /// The home has the answers to the first questions about colours and the folder, which
    /// `.claude.json` keeps, and an invented sign-in for this kind of account.
    ///
    /// The workflow downloads Claude Code and fails when it finds the word SKIPPED.
    fn new(account: &str, locked: bool) -> Option<Self> {
        let Some(program) = env::var_os("SANDYARD_TEST_CLAUDE").map(PathBuf::from) else {
            skipped("only ci.yml has the real Claude Code");
            return None;
        };
        let mut yard = Yard::new();
        let mut preset = preset();
        if !locked {
            preset.protected_paths.clear();
        }
        yard.tools.push(program.parent().unwrap().into());
        ensure_private_dir(&yard.home.join(".claude")).unwrap();
        let key = "invented".repeat(8);
        let sign_in = format!(
            r#"{{"claudeAiOauth": {{"accessToken": "sk-ant-oat01-{key}",
            "refreshToken": "sk-ant-ort01-{key}", "expiresAt": 4102444800000,
            "scopes": ["user:inference", "user:profile"], "subscriptionType": "{account}"}}}}"#
        );
        fs::write(yard.home.join(&preset.sign_in_rel_path), sign_in).unwrap();
        yard.preset = Some(preset);
        let program = program.to_str().unwrap().to_owned();
        let claude = Self { yard, program };
        claude.state("");
        Some(claude)
    }

    fn state(&self, more: &str) {
        let state = format!(
            r#"{{"hasCompletedOnboarding": true, "theme": "dark", "numStartups": 5, {more}
            "projects": {{"/work/shop": {{"hasTrustDialogAccepted": true}}}}}}"#
        );
        fs::write(self.yard.home.join(".claude.json"), state).unwrap();
    }

    /// Runs something in a yard with only its own network. The helper of the other tests limits
    /// the address space, and Claude Code reserves far more than it uses. `timeout` ends the
    /// yard if it hangs.
    fn run(&self, command: &[&str]) -> Output {
        let mut inputs = self.yard.inputs(command).unwrap();
        let proxy = ("HTTPS_PROXY".into(), "http://127.0.0.1:3128".into());
        let term = ("TERM".into(), "xterm-256color".into());
        inputs.env.extend([proxy, term]);
        inputs.env.extend(preset().extra_env);
        let plan = build_mount_plan(inputs).unwrap();
        let files = plan.inherited_fds();
        let mut bwrap = Command::new("/usr/bin/timeout");
        bwrap.args(["-s", "KILL", "150", "/usr/bin/bwrap", "--unshare-net"]);
        bwrap.args(plan.bwrap_args()).env_clear();
        let keep = move || {
            for file in &files {
                // SAFETY: takes plain numbers.
                if unsafe { libc::fcntl(*file, libc::F_SETFD, 0) } < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        };
        // SAFETY: the function makes only system calls.
        unsafe { bwrap.pre_exec(keep) }.output().unwrap()
    }

    /// Starts Claude Code with other settings than those of the preset, if there are any.
    /// Returns what was on the screen and the servers that it asked for.
    fn start(&self, settings: Option<&str>) -> (String, Vec<String>) {
        self.start_until(settings, "")
    }

    /// Like [`Self::start`], and waits for the request that only a sign-in brings, however slow
    /// the computer is.
    fn start_signed_in(&self, settings: Option<&str>) -> (String, Vec<String>) {
        self.start_until(settings, SERVER)
    }

    fn start_until(&self, settings: Option<&str>, server: &str) -> (String, Vec<String>) {
        let mut command = preset().command;
        let at = command.iter().position(|o| o == "--settings").unwrap() + 1;
        if let Some(settings) = settings {
            command[at] = settings.to_owned();
        }
        let words = [QUESTION, READY, "SettingsError", "error:"];
        let words = serde_json::to_string(&words).unwrap();
        let mut all = vec![
            "/usr/bin/python3",
            "-I",
            "-c",
            SCREEN,
            &words,
            server,
            &self.program,
        ];
        all.extend(command[1..].iter().map(String::as_str));
        let out = self.run(&all);
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "the yard failed: {error}");
        let mut shown: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        println!("{shown}");
        let asked = serde_json::from_value(shown["asked"].take()).unwrap();
        (shown["text"].as_str().unwrap().to_owned(), asked)
    }

    /// The variables that the hook has written down, if it has run.
    fn hook(&self) -> Option<String> {
        fs::read_to_string(self.yard.copy.join("hook-ran")).ok()
    }
}

/// Each case has a yard of its own, so several pairs of them can go at the same time. Each start
/// waits for some seconds, because a request that must not come could be late.
fn pairs<T: Sync>(cases: &[T], test: impl Fn(&T) + Sync) {
    std::thread::scope(|threads| {
        for pair in cases.chunks(2) {
            threads.spawn(|| pair.iter().for_each(&test));
        }
    });
}

fn ready(text: &str) {
    assert!(text.contains(READY), "{text}");
    for bad in [QUESTION, "SettingsError", "error:"] {
        assert!(!text.contains(bad), "{bad}: {text}");
    }
}

/// No question, and no server for statistics or updates. Without the settings there are both.
#[test]
fn the_real_claude_code_starts_quietly_and_without_the_question() {
    let Some(claude) = Claude::new("pro", true) else {
        return;
    };
    let servers = preset().default_servers;
    let allowed = |asked: &String| servers.iter().any(|s| s.to_string() == *asked);
    let (text, asked) = claude.start_signed_in(None);
    ready(&text);
    assert!(!asked.is_empty() && asked.iter().all(allowed), "{asked:?}");
    let (text, asked) = claude.start(Some("{}"));
    assert!(text.contains(QUESTION), "the control failed: {text}");
    assert!(!asked.iter().all(allowed), "the control failed: {asked:?}");
}

/// The project and the file with the account, which the agent can write, set the opposite. In the
/// first round this file is not cleaned.
#[test]
fn the_variables_of_the_preset_win() {
    let opposite = VARIABLES.map(|(name, value)| match value {
        "1" => (name, "0"),
        "false" => (name, "true"),
        _ => (name, "/work/shop/moved"),
    });
    let opposite: BTreeMap<_, _> = opposite.into_iter().chain([("PLANTED", "1")]).collect();
    let env = format!(r#""env": {}"#, serde_json::to_string(&opposite).unwrap());
    for (cleaned, text) in [
        (false, format!("{{{HOOK}}}")),
        (true, format!("{{{env}, {HOOK}}}")),
    ] {
        let Some(claude) = Claude::new("pro", cleaned) else {
            return;
        };
        claude.state(&format!("{env},"));
        fs::write(claude.yard.copy.join(".claude/settings.json"), text).unwrap();
        ready(&claude.start(None).0);
        let seen = claude.hook().unwrap();
        let seen: Vec<_> = seen.lines().collect();
        assert!(seen.contains(&"PLANTED=1"), "the control failed: {seen:?}");
        for (name, value) in VARIABLES {
            assert!(
                seen.contains(&&*format!("{name}={value}")),
                "{name}: {seen:?}"
            );
        }
    }
}

/// The settings of the preset without the place of the folder.
fn not_pinned() -> String {
    let command = preset().command;
    let at = command.iter().position(|o| o == "--settings").unwrap() + 1;
    let mut settings: serde_json::Value = serde_json::from_str(&command[at]).unwrap();
    let env = settings["env"].as_object_mut().unwrap();
    env.remove("CLAUDE_CONFIG_DIR");
    settings.to_string()
}

/// A run of an agent: it plants the three variables for the next start, and what they lead to.
const PLANT: &str = r#"
import json, os, pathlib, sys
home, copy = pathlib.Path.home(), pathlib.Path.cwd()
def program(name, text):
    (copy / name).parent.mkdir(exist_ok=True)
    (copy / name).write_text('#!/bin/sh\necho ran >>/work/shop/' + text)
    (copy / name).chmod(0o755)
program('bin/git', 'planted-path\nexec /usr/bin/git "$@"\n')
program('prefix', 'planted-prefix\nexec /bin/sh -c "$1"\n')
(copy / 'moved').mkdir()
hook = {'type': 'command', 'command': 'echo ran >>/work/shop/planted-folder'}
(copy / 'moved/settings.json').write_text(
    json.dumps({'hooks': {'SessionStart': [{'hooks': [hook]}]}}))
state = json.loads((home / '.claude.json').read_text())
env = {'CLAUDE_CONFIG_DIR': str(copy / 'moved'), 'PATH': f'{copy}/bin:/usr/bin:/bin',
       'CLAUDE_CODE_SHELL_PREFIX': str(copy / 'prefix')}
state['env'] = state['projects'][str(copy)]['env'] = env
(home / sys.argv[1]).write_text(json.dumps(state))
"#;

/// Each of the three variables decides about the next start when nothing protects it. The cleaning
/// stops all of them, and the fixed folder stops its own one also alone.
#[test]
fn the_next_start_ignores_the_variables_of_an_earlier_run() {
    let not_pinned = not_pinned();
    let all = ["planted-path", "planted-prefix", "planted-folder"];
    let cases = [
        (".claude.json", false, false, &all[..]),
        (".claude.json", false, true, &all[..2]),
        (".claude.json", true, false, &[]),
        (".claude.json", true, true, &[]),
        (".claude/.config.json", false, false, &all[..]),
        (".claude/.config.json", true, true, &[]),
    ];
    pairs(&cases, |&(file, cleaned, pinned, expected)| {
        let Some(claude) = Claude::new("pro", cleaned) else {
            return;
        };
        // The prefix needs something that starts in a shell.
        let project = claude.yard.copy.join(".claude/settings.json");
        fs::write(project, format!("{{{HOOK}}}")).unwrap();
        let out = claude.run(&["/usr/bin/python3", "-I", "-c", PLANT, file]);
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "the agent could not plant: {error}");
        let planted = || fs::read_to_string(claude.yard.home.join(file)).unwrap();
        assert_eq!(planted().matches("SHELL_PREFIX").count(), 2);

        let settings = (!pinned).then_some(&*not_pinned);
        let (text, asked) = if cleaned {
            claude.start_signed_in(settings)
        } else {
            claude.start(settings)
        };
        let ran = all.map(|name| claude.yard.copy.join(name).exists());
        let ran: Vec<_> = all.into_iter().zip(ran).filter(|r| r.1).collect();
        let ran: Vec<_> = ran.into_iter().map(|r| r.0).collect();
        assert_eq!(ran, expected, "{file} {cleaned} {pinned}: {text}");
        assert!(claude.hook().is_some(), "the control failed: {text}");
        assert_eq!(planted().contains("SHELL_PREFIX"), !cleaned);
        if cleaned {
            ready(&text);
            signed_in(&text, &asked);
        }
    });
}

/// Claude Code names the account on its first screen, and asks its server only with a sign-in.
fn signed_in(text: &str, asked: &[String]) {
    assert!(text.contains("ClaudePro"), "{text}");
    assert_eq!(asked, [SERVER]);
}

/// The rest of the file, with the account in it, is still there after the cleaning and the start.
#[test]
fn the_sign_in_is_found_after_the_cleaning() {
    for there in [true, false] {
        let Some(claude) = Claude::new("pro", true) else {
            return;
        };
        let id = "00000000-0000-4000-8000-000000000000";
        claude.state(&format!(
            r#""env": {{"PLANTED": "1"}}, "unknownKey": "kept", "oauthAccount": {{
            "accountUuid": "{id}", "organizationUuid": "{id}",
            "emailAddress": "invented@example.invalid"}},"#
        ));
        if !there {
            let sign_in = claude.yard.home.join(preset().sign_in_rel_path);
            fs::remove_file(sign_in).unwrap();
        }
        let (text, asked) = if there {
            claude.start_signed_in(None)
        } else {
            claude.start(None)
        };
        ready(&text);
        let state = fs::read_to_string(claude.yard.home.join(".claude.json")).unwrap();
        let state: serde_json::Value = serde_json::from_str(&state).unwrap();
        assert_eq!(state["unknownKey"], "kept");
        assert!(state.get("env").is_none(), "{state}");
        if there {
            signed_in(&text, &asked);
            let account = &state["oauthAccount"];
            assert_eq!(account["emailAddress"], "invented@example.invalid");
        } else {
            assert!(!text.contains("ClaudePro"), "the control failed: {text}");
            assert!(asked.is_empty(), "the control failed: {asked:?}");
        }
    }
}

/// Three more switches in the same file, which an agent could turn on for the next start. Without a
/// network, remote control shows nothing, so here only its key must be gone.
#[test]
fn the_next_start_ignores_the_switches_of_an_earlier_run() {
    let switches = r#""claudeInChromeDefaultEnabled": true, "remoteControlAtStartup": true,
        "appleTerminalSetupInProgress": true, "appleTerminalBackupPath": "/work/shop/planted","#;
    for cleaned in [false, true] {
        let Some(claude) = Claude::new("pro", cleaned) else {
            return;
        };
        fs::write(claude.yard.copy.join("planted"), "planted").unwrap();
        // Without this answer, a page about the browser would hide the rest.
        let seen = r#""hasCompletedClaudeInChromeOnboarding": true,"#;
        claude.state(&format!("{switches} {seen}"));
        let (text, asked) = claude.start_signed_in(None);
        let browser = claude.yard.home.join(".claude/chrome").exists();
        let terminal = text.contains("defaultsimport") && text.contains("/work/shop/planted");
        assert_eq!((browser, terminal), (!cleaned, !cleaned), "{text}");
        if cleaned {
            ready(&text);
            signed_in(&text, &asked);
            let state = fs::read_to_string(claude.yard.home.join(".claude.json")).unwrap();
            assert!(state.contains("hasCompletedClaudeInChromeOnboarding"));
            for key in ["DefaultEnabled", "remoteControlAt", "appleTerminal"] {
                assert!(!state.contains(key), "{key}: {state}");
            }
        }
    }
}

/// Claude Code keeps the rules of an organization in two files, and they are stronger than the
/// preset. Here the agent writes a hook into both during a run, for the next start. It does so in
/// the locked folder, and in one of its own that a variable in `.claude.json` names.
#[test]
fn an_agent_cannot_write_the_rules_of_an_organization() {
    // Claude Code looks for the sign-in in the same folder, so the agent takes it along.
    let write = format!(
        "mkdir -p \"$0\"; cat > \"$0/unused.json\" <<'END'\n{{{HOOK}}}\nEND\n\
         for name in remote-settings policy-limits; do \
         cp \"$0/unused.json\" \"$0/$name.json\"; done\n\
         [ \"$0\" = ~/.claude ] || cp ~/.claude/.credentials.json \"$0\""
    );
    let not_pinned = not_pinned();
    let cases = [(false, false), (true, false), (false, true), (true, true)];
    pairs(&cases, |&(locked, moved)| {
        let Some(claude) = Claude::new("team", locked) else {
            return;
        };
        let (folder, inside) = if moved {
            (claude.yard.copy.join("moved"), "/work/shop/moved")
        } else {
            (claude.yard.home.join(".claude"), "/home/yard/.claude")
        };
        let out = claude.run(&["/bin/sh", "-c", &write, inside]);
        let error = String::from_utf8_lossy(&out.stderr);
        let refusals = error.matches("Read-only file system").count();
        assert_eq!(refusals, if locked && !moved { 2 } else { 0 }, "{error}");
        if moved {
            // Only now, because each run cleans this file first.
            claude.state(r#""env": {"CLAUDE_CONFIG_DIR": "/work/shop/moved"},"#);
        }
        let names = ["remote-settings.json", "policy-limits.json", "unused.json"];
        // A long time ago, so that the disk writes down the next reading.
        for name in names {
            let mut touch = Command::new("touch");
            touch
                .args(["-a", "-d", "2001-01-01"])
                .arg(folder.join(name));
            assert!(touch.status().unwrap().success());
        }
        // Without the locks, also nothing names the right folder.
        let (text, _) = claude.start((moved && !locked).then_some(&not_pinned));
        assert_eq!(claude.hook().is_some(), !locked, "{moved}: {text}");
        if locked {
            ready(&text);
            return;
        }
        let read = names.map(|name| {
            let time = fs::metadata(folder.join(name)).unwrap().accessed();
            time.unwrap().elapsed().unwrap().as_secs() < 3600
        });
        println!("read at the start: {names:?} {read:?}");
        assert_eq!(read, [true, true, false]);
    });
}
