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
    each blocked server and the command with which the owner of this computer can allow it. \
    Read /run/sandyard/yard.txt for this yard's current limits and access.";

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
        remote-settings.json policy-limits.json state/hybrid-settings.json";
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

/// The names of a prototype in the file with the account, which the agent can write. The first round
/// does not clean this file and only tells what Claude Code does with them. Its control is the plain
/// `env` beside them.
#[test]
fn the_names_of_a_prototype_are_taken_out() {
    let planted = |name: &str| format!(r#"{{"env": {{"{name}": "1"}}}}"#);
    let state = format!(
        r#"{{"hasCompletedOnboarding": true, "theme": "dark", "numStartups": 5, "kept": 1,
        "env": {{"PLAIN": "1"}}, "__proto__": {}, "constructor": {{"prototype": {}}},
        "projects": {{"__proto__": {}, "/work/shop": {{"hasTrustDialogAccepted": true,
        "__proto__": {}}}}}}}"#,
        planted("TOP"),
        planted("CONSTRUCTOR"),
        planted("PROJECTS"),
        planted("PROJECT"),
    );
    for cleaned in [false, true] {
        let Some(claude) = Claude::new("pro", cleaned) else {
            return;
        };
        let file = claude.yard.home.join(".claude.json");
        fs::write(&file, &state).unwrap();
        fs::write(
            claude.yard.copy.join(".claude/settings.json"),
            format!("{{{HOOK}}}"),
        )
        .unwrap();
        ready(&claude.start(None).0);
        let seen = claude.hook().unwrap();
        let seen = |name: &str| seen.lines().any(|l| l == format!("{name}=1"));
        let found: Vec<_> = ["TOP", "CONSTRUCTOR", "PROJECTS", "PROJECT"]
            .into_iter()
            .filter(|name| seen(name))
            .collect();
        println!("cleaned: {cleaned}, came through a prototype: {found:?}");
        assert_eq!(seen("PLAIN"), !cleaned, "the control failed");
        if cleaned {
            assert!(found.is_empty(), "{found:?}");
            let left = fs::read_to_string(&file).unwrap();
            assert!(left.contains("kept"), "{left}");
            for name in ["__proto__", "constructor", "prototype"] {
                assert!(!left.contains(name), "{name}: {left}");
            }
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

// ---------------------------------------------------------------------------
// Card K03: Claude Code with a key route
// ---------------------------------------------------------------------------

fn key_tempdir() -> tempfile::TempDir {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    fs::create_dir_all(&base).unwrap();
    tempfile::tempdir_in(base).unwrap()
}

/// A repository with no commit, as the project that gets the grants.
fn new_project(dir: &Path) -> ProjectIdentity {
    fs::create_dir_all(dir).unwrap();
    let made = helpers::git::git_command(dir).args(["init", "-q"]).status();
    assert!(made.unwrap().success());
    sandyard::yards::identify_project(dir).unwrap()
}

/// `sandyard key add --project PROJECT`, with the key on its standard input.
fn add_test_key(paths: &SandyardPaths, project: &Path, binding: &KeyBinding, key: &str) {
    // A start that comes later finds no older store.
    sandyard::upgrade::require(paths).unwrap();
    let mut input = std::io::Cursor::new(format!("{key}\n").into_bytes());
    sandyard::keys::run_key_add_scoped_with(
        paths,
        binding,
        &[project.to_owned()],
        false,
        &mut input,
        &mut std::io::sink(),
        &mut std::io::sink(),
        None,
        None,
    )
    .unwrap();
}

fn rm_test_key(paths: &SandyardPaths, name: &str) {
    sandyard::keys::run_key_rm_with(paths, name, &mut std::io::sink()).unwrap();
}

fn anthropic_binding(name: &str, header: &str) -> KeyBinding {
    KeyBinding {
        name: name.to_owned(),
        host: "api.anthropic.com".to_owned(),
        port: 443,
        header: header.to_owned(),
        methods: vec!["POST".to_owned()],
        paths: vec!["/v1/messages".to_owned()],
    }
}

fn var_value<'a>(vars: &'a [(String, String)], name: &str) -> Option<&'a str> {
    vars.iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

#[test]
fn claude_key_route_plan_sets_variables_by_header_and_closes_direct_host() {
    use sandyard::presets::apply_key_route_command;
    use sandyard::routes::plan_project_routes;

    let dir = key_tempdir();
    let paths = SandyardPaths::with_base(dir.path());
    ensure_private_dir(paths.yards_dir.parent().unwrap()).unwrap();
    let yard_id = YardId::new("claude-1").unwrap();
    let project = new_project(&dir.path().join("project"));
    let p = preset();
    let rules = Rules {
        allowed_servers: p.default_servers.clone(),
        ..Rules::default()
    };

    // Without any key: nothing changes and sign-in servers stay on the list.
    let none = plan_project_routes(
        &paths,
        &project,
        &yard_id,
        &rules,
        Some(PresetKind::Claude),
        &[],
    )
    .unwrap();
    assert!(none.routes.is_empty());
    assert!(none.variables.is_empty());
    assert!(none.preset_key().is_none());
    assert_eq!(
        none.without_bound(&rules.allowed_servers),
        p.default_servers
    );

    // With x-api-key bound: ANTHROPIC_BASE_URL + ANTHROPIC_API_KEY, direct api.anthropic.com closed,
    // platform.claude.com kept.
    add_test_key(
        &paths,
        &project.worktree_root,
        &anthropic_binding("anthropic", "x-api-key"),
        "sk-ant-api03-madeup-test-key-for-plan",
    );
    let x_api = plan_project_routes(
        &paths,
        &project,
        &yard_id,
        &rules,
        Some(PresetKind::Claude),
        &[],
    )
    .unwrap();
    let key_route = x_api.preset_key().expect("active Claude key route");
    assert_eq!(key_route.url, "http://anthropic.key.sandyard.internal");
    assert_eq!(
        var_value(&x_api.variables, "ANTHROPIC_BASE_URL"),
        Some("http://anthropic.key.sandyard.internal")
    );
    let placeholder = var_value(&x_api.variables, "ANTHROPIC_API_KEY").expect("ANTHROPIC_API_KEY");
    assert!(placeholder.starts_with("sk-ant-api03-"), "{placeholder}");
    assert_eq!(
        var_value(&x_api.variables, "SANDYARD_KEY_ANTHROPIC"),
        Some(placeholder)
    );
    assert_eq!(x_api.preset_key_placeholder(), Some(placeholder));
    assert!(var_value(&x_api.variables, "ANTHROPIC_AUTH_TOKEN").is_none());
    let remaining: Vec<String> = x_api
        .without_bound(&rules.allowed_servers)
        .into_iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(remaining, ["platform.claude.com:443"]);

    let mut command = p.command.clone();
    apply_key_route_command(PresetKind::Claude, &mut command, key_route).unwrap();
    let at = command.iter().position(|arg| arg == "--settings").unwrap() + 1;
    let settings: serde_json::Value = serde_json::from_str(&command[at]).unwrap();
    assert_eq!(
        settings["env"]["ANTHROPIC_BASE_URL"],
        "http://anthropic.key.sandyard.internal"
    );
    assert_eq!(settings["skipDangerousModePermissionPrompt"], true);

    // With Authorization bound: ANTHROPIC_BASE_URL + ANTHROPIC_AUTH_TOKEN (not ANTHROPIC_API_KEY).
    add_test_key(
        &paths,
        &project.worktree_root,
        &anthropic_binding("anthropic", "Authorization"),
        "sk-ant-api03-madeup-bearer-key",
    );
    let bearer = plan_project_routes(
        &paths,
        &project,
        &yard_id,
        &rules,
        Some(PresetKind::Claude),
        &[],
    )
    .unwrap();
    assert_eq!(
        var_value(&bearer.variables, "ANTHROPIC_BASE_URL"),
        Some("http://anthropic.key.sandyard.internal")
    );
    let bearer_ph =
        var_value(&bearer.variables, "ANTHROPIC_AUTH_TOKEN").expect("ANTHROPIC_AUTH_TOKEN");
    assert_eq!(
        var_value(&bearer.variables, "SANDYARD_KEY_ANTHROPIC"),
        Some(bearer_ph)
    );
    assert!(var_value(&bearer.variables, "ANTHROPIC_API_KEY").is_none());

    // Unsupported header on api.anthropic.com refuses (fail closed).
    add_test_key(
        &paths,
        &project.worktree_root,
        &anthropic_binding("anthropic", "X-Custom-Key"),
        "sk-ant-api03-madeup-custom-key",
    );
    let err = plan_project_routes(
        &paths,
        &project,
        &yard_id,
        &rules,
        Some(PresetKind::Claude),
        &[],
    )
    .unwrap_err();
    assert_eq!(err.kind, RefusalKind::InvalidRules);
    assert!(err.message.contains("x-api-key"), "{err}");

    // Two keys bound to api.anthropic.com:443 refuse as ambiguous.
    add_test_key(
        &paths,
        &project.worktree_root,
        &anthropic_binding("anthropic", "x-api-key"),
        "sk-ant-api03-madeup-one",
    );
    add_test_key(
        &paths,
        &project.worktree_root,
        &anthropic_binding("anthropic-two", "x-api-key"),
        "sk-ant-api03-madeup-two",
    );
    let err = plan_project_routes(
        &paths,
        &project,
        &yard_id,
        &rules,
        Some(PresetKind::Claude),
        &[],
    )
    .unwrap_err();
    assert_eq!(err.kind, RefusalKind::InvalidRules);
    assert!(err.message.contains("More than one key"), "{err}");
    rm_test_key(&paths, "anthropic-two");
}

#[test]
fn claude_key_route_pre_approves_placeholder_in_yard_home_only() {
    use sandyard::presets::prepare_key_route_home;
    use sandyard::routes::PresetKeyRoute;
    use std::os::unix::fs::PermissionsExt;

    let dir = key_tempdir();
    let home_path = dir.path().join("home");
    ensure_private_dir(&home_path).unwrap();
    let home = yard::open(&home_path).unwrap();
    let key = PresetKeyRoute {
        key_name: "anthropic".into(),
        route_name: "anthropic.key.sandyard.internal".into(),
        url: "http://anthropic.key.sandyard.internal".into(),
        env_var: "SANDYARD_KEY_ANTHROPIC".into(),
        host: "api.anthropic.com".into(),
        port: 443,
        header: "x-api-key".into(),
    };
    let placeholder = "sk-ant-api03-0123456789abcdef0123456789abcdef";
    let tail = &placeholder[placeholder.len() - 20..];

    // Fresh yard: creates `.claude.json` with mode 0600 and the placeholder suffix approved.
    prepare_key_route_home(PresetKind::Claude, &home, &key, placeholder).unwrap();
    let state_file = home_path.join(".claude.json");
    let mode = fs::metadata(&state_file).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o600);
    let parsed: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&state_file).unwrap()).unwrap();
    assert_eq!(
        parsed["customApiKeyResponses"],
        serde_json::json!({"approved": [tail], "rejected": []})
    );

    // Existing state with oauthAccount and big integer stays intact letter-for-letter.
    let existing = r#"{"big":12345678901234567890123,"oauthAccount":{"email":"invented@example.invalid"},"customApiKeyResponses":{"approved":["old"],"rejected":["blocked"]}}"#;
    fs::write(&state_file, existing).unwrap();
    let next_ph = "sk-ant-api03-fedcba9876543210fedcba9876543210";
    let next_tail = &next_ph[next_ph.len() - 20..];
    prepare_key_route_home(PresetKind::Claude, &home, &key, next_ph).unwrap();
    let updated = fs::read_to_string(&state_file).unwrap();
    assert!(updated.contains("12345678901234567890123"), "{updated}");
    assert!(updated.contains("invented@example.invalid"), "{updated}");
    let parsed: serde_json::Value = serde_json::from_str(&updated).unwrap();
    assert_eq!(
        parsed["customApiKeyResponses"],
        serde_json::json!({"approved": [next_tail], "rejected": []})
    );

    // Symlink in yard home is refused without touching the target outside.
    let outside = dir.path().join("outside.json");
    fs::write(&outside, r#"{"untouched":true}"#).unwrap();
    fs::remove_file(&state_file).unwrap();
    symlink(&outside, &state_file).unwrap();
    let err = prepare_key_route_home(PresetKind::Claude, &home, &key, next_ph).unwrap_err();
    assert_eq!(err.kind, RefusalKind::UnsafeFolder);
    assert_eq!(
        fs::read_to_string(&outside).unwrap(),
        r#"{"untouched":true}"#
    );
}

#[test]
fn prepare_calls_preset_start_check_hook() {
    use std::os::unix::fs::PermissionsExt;

    let dir = key_tempdir();
    let home = dir.path().join("home");
    let config = dir.path().join("config");
    let data = dir.path().join("data");
    let runtime = dir.path().join("runtime");
    let repo = dir.path().join("repo");
    let tools = dir.path().join("tools");
    for d in [&home, &config, &data, &runtime, &repo, &tools] {
        fs::create_dir_all(d).unwrap();
        fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let fake_claude = tools.join("claude");
    helpers::write(&fake_claude, "#!/bin/sh\nexit 0\n", 0o755);

    // Minimal git repository for identify_project.
    for args in [
        &["init", "-q", "-b", "main"][..],
        &["config", "user.name", "Test"][..],
        &["config", "user.email", "test@example.invalid"][..],
    ] {
        let out = helpers::git::git_command(&repo)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}");
    }
    fs::write(repo.join("README.md"), "hello\n").unwrap();
    for args in [&["add", "."][..], &["commit", "-q", "-m", "init"][..]] {
        let out = helpers::git::git_command(&repo)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}");
    }

    let config_dir = config.join("sandyard");
    fs::create_dir_all(&config_dir).unwrap();
    fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(
        config_dir.join("config.toml"),
        format!("tool_dirs = [{tools:?}]\n"),
    )
    .unwrap();
    let marker = config_dir.join("test-start-check");
    fs::write(&marker, "prepare-start-check-probe\n").unwrap();

    let run_once = || {
        Command::new(env!("CARGO_BIN_EXE_sandyard"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &config)
            .env("XDG_DATA_HOME", &data)
            .env("XDG_RUNTIME_DIR", &runtime)
            .current_dir(&repo)
            .stdin(std::process::Stdio::null())
            .args(["run", "--yard", "probe", "claude"])
            .output()
            .unwrap()
    };

    // With the debug-only start-check marker present, `prepare` must invoke `check_preset_start`
    // and refuse before reaching sign-in or protection checks.
    let out = run_once();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(REFUSAL_EXIT_CODE), "{stderr}");
    assert!(
        stderr.starts_with("sandyard: refused: invalid-rules\n"),
        "{stderr}"
    );
    assert!(
        stderr.contains("prepare-start-check-probe"),
        "prepare did not call check_preset_start: {stderr}"
    );

    // Positive control: removing the marker lets `prepare` proceed to the normal non-TTY
    // sign-in refusal.
    fs::remove_file(&marker).unwrap();
    let out = run_once();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(REFUSAL_EXIT_CODE), "{stderr}");
    assert!(
        stderr.starts_with("sandyard: refused: sign-in-required\n"),
        "{stderr}"
    );
}

#[test]
#[ignore = "run explicitly in the supervisor step of ci.yml"]
fn claude_code_uses_key_route_and_never_sends_sign_in_token() {
    use helpers::{failpoints, owner, terminal::Window};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    let Some(program) = env::var_os("SANDYARD_TEST_CLAUDE").map(PathBuf::from) else {
        skipped("only the supervisor step of ci.yml supplies SANDYARD_TEST_CLAUDE");
        return;
    };
    if !failpoints::outside() {
        return;
    }

    fn run_openssl(args: &[&str], dir: &Path) {
        let out = Command::new("/usr/bin/openssl")
            .env_clear()
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn read_http_request(stream: &mut impl Read) -> std::io::Result<Vec<u8>> {
        let mut all = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            if let Some(end) = all.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&all[..end]).to_ascii_lowercase();
                let len: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .map_or(0, |v| v.trim().parse().unwrap_or(0));
                if all.len() >= end + 4 + len {
                    return Ok(all);
                }
            }
            let n = stream.read(&mut buf)?;
            if n == 0 {
                return Ok(all);
            }
            all.extend_from_slice(&buf[..n]);
        }
    }

    fn header_of(request: &[u8], name: &str) -> Option<String> {
        let text = String::from_utf8_lossy(request);
        let head = text.split("\r\n\r\n").next()?;
        head.lines().skip(1).find_map(|line| {
            let (n, v) = line.split_once(':')?;
            n.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
        })
    }

    fn messages_response() -> Vec<u8> {
        let body = r#"{"id":"msg_fake","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}"#;
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    let pki_dir = key_tempdir();
    run_openssl(
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=Fake Anthropic CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-days",
            "1",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
        ],
        pki_dir.path(),
    );
    run_openssl(
        &[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=api.anthropic.com",
            "-keyout",
            "leaf.key",
            "-out",
            "leaf.csr",
        ],
        pki_dir.path(),
    );
    fs::write(
        pki_dir.path().join("leaf.ext"),
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n\
         extendedKeyUsage=serverAuth\nsubjectAltName=DNS:api.anthropic.com\n",
    )
    .unwrap();
    run_openssl(
        &[
            "x509",
            "-req",
            "-in",
            "leaf.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            "leaf.ext",
            "-out",
            "leaf.pem",
        ],
        pki_dir.path(),
    );

    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(pki_dir.path().join("leaf.pem"))
            .unwrap()
            .map(Result::unwrap)
            .collect();
    let priv_key = PrivateKeyDer::from_pem_file(pki_dir.path().join("leaf.key")).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, priv_key)
            .unwrap(),
    );

    let tls_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let tls_seen: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let tls_stop = Arc::new(AtomicBool::new(false));
    let tls_thread = {
        let seen = Arc::clone(&tls_seen);
        let stop = Arc::clone(&tls_stop);
        let cfg = Arc::clone(&tls_cfg);
        thread::spawn(move || {
            for tcp in tls_listener.incoming() {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(tcp) = tcp else { continue };
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(20)));
                let (seen, cfg) = (Arc::clone(&seen), Arc::clone(&cfg));
                thread::spawn(move || {
                    let Ok(conn) = rustls::ServerConnection::new(cfg) else {
                        return;
                    };
                    let mut tls = rustls::StreamOwned::new(conn, tcp);
                    let Ok(req) = read_http_request(&mut tls) else {
                        return;
                    };
                    if req.is_empty() {
                        return;
                    }
                    seen.lock().unwrap().push(req);
                    let _ = tls.write_all(&messages_response());
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                });
            }
        })
    };

    let sub_canary = "sk-ant-oat01-SUBSCRIPTION-CANARY-invented-token-0123456789abcdef";
    let creds_json = format!(
        r#"{{"claudeAiOauth":{{"accessToken":"{sub_canary}","refreshToken":"sk-ant-ort01-invented-refresh","expiresAt":4102444800000,"scopes":["user:inference","user:profile"],"subscriptionType":"pro"}}}}"#
    );
    let state_json = |work: &str| {
        format!(
            r#"{{"hasCompletedOnboarding":true,"theme":"dark","numStartups":5,"projects":{{{work:?}:{{"hasTrustDialogAccepted":true}}}},"oauthAccount":{{"accountUuid":"00000000-0000-4000-8000-000000000000","organizationUuid":"00000000-0000-4000-8000-000000000000","emailAddress":"invented@example.invalid"}}}}"#
        )
    };

    // Positive control for the trap: with ONLY ANTHROPIC_BASE_URL set (no key variable),
    // Claude Code sends the made-up subscription token in Authorization.
    {
        let plain_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let plain_addr = plain_listener.local_addr().unwrap();
        let plain_seen: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let plain_stop = Arc::new(AtomicBool::new(false));
        let plain_thread = {
            let seen = Arc::clone(&plain_seen);
            let stop = Arc::clone(&plain_stop);
            thread::spawn(move || {
                for tcp in plain_listener.incoming() {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok(mut tcp) = tcp else { continue };
                    let _ = tcp.set_read_timeout(Some(Duration::from_secs(20)));
                    let Ok(req) = read_http_request(&mut tcp) else {
                        continue;
                    };
                    if !req.is_empty() {
                        seen.lock().unwrap().push(req);
                        let _ = tcp.write_all(&messages_response());
                    }
                }
            })
        };
        let ctrl_dir = key_tempdir();
        let ctrl_home = ctrl_dir
            .path()
            .join("home")
            .canonicalize()
            .unwrap_or_else(|_| {
                fs::create_dir_all(ctrl_dir.path().join("home/.claude")).unwrap();
                ctrl_dir.path().join("home").canonicalize().unwrap()
            });
        let ctrl_work = ctrl_dir.path().join("work");
        fs::create_dir_all(&ctrl_work).unwrap();
        let ctrl_work = ctrl_work.canonicalize().unwrap();
        fs::write(ctrl_home.join(".claude/.credentials.json"), &creds_json).unwrap();
        fs::write(
            ctrl_home.join(".claude.json"),
            state_json(ctrl_work.to_str().unwrap()),
        )
        .unwrap();
        let ctrl_settings = serde_json::json!({
            "skipDangerousModePermissionPrompt": true,
            "sandbox": {"enabled": false},
            "env": {
                "DISABLE_UPDATES": "1",
                "CLAUDE_CONFIG_DIR": ctrl_home.join(".claude"),
                "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
                "DISABLE_TELEMETRY": "1",
                "DISABLE_ERROR_REPORTING": "1",
                "ENABLE_CLAUDEAI_MCP_SERVERS": "false",
                "CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL": "1",
            },
        });
        let out = Command::new(&program)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &ctrl_home)
            .env("USER", "yard")
            .env("TERM", "xterm-256color")
            .env("LANG", "C.UTF-8")
            .env("ANTHROPIC_BASE_URL", format!("http://{plain_addr}"))
            .current_dir(&ctrl_work)
            .args([
                "--permission-mode",
                "bypassPermissions",
                "--strict-mcp-config",
                "--settings",
                &ctrl_settings.to_string(),
                "-p",
                "say hi",
            ])
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        plain_stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(plain_addr);
        plain_thread.join().unwrap();
        assert!(
            out.status.success(),
            "positive control failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let seen = plain_seen.lock().unwrap();
        assert!(
            seen.iter().any(|req| {
                header_of(req, "authorization").is_some_and(|v| v.contains(sub_canary))
            }),
            "positive control must prove base-url-only leaks the subscription token"
        );
    }

    // Whole yard with a bound key for api.anthropic.com (x-api-key) AND made-up sign-in in yard.
    let owner = owner::Owner::new().unwrap();
    let tools = program.parent().unwrap();
    owner.rules(&format!("tool_dirs = [{tools:?}]\n"));
    let paths = owner.paths();
    ensure_private_dir(paths.yards_dir.parent().unwrap()).unwrap();
    let real_key_1 = "sk-ant-api03-MADEUP-REAL-KEY-ONE-111122223333444455556666";
    add_test_key(
        &paths,
        &owner.base.join("project"),
        &anthropic_binding("anthropic", "x-api-key"),
        real_key_1,
    );
    fs::write(
        paths.config_file.with_file_name("test-github"),
        format!("{tls_addr} {}\n", pki_dir.path().join("ca.pem").display()),
    )
    .unwrap();

    // First create the yard, then plant the made-up subscription sign-in inside the yard home.
    let (code, stdout, stderr) =
        owner::end(owner.sandyard().stdin(std::process::Stdio::null()).args([
            "run",
            "--yard",
            "claude-key",
            "--memory",
            "2G",
            "--time-limit",
            "180s",
            "claude",
            "--",
            "-p",
            "say hi",
        ]));
    assert_eq!(code, Some(0), "fresh non-TTY key run failed:\n{stderr}");
    assert!(stdout.contains("ok"), "stdout={stdout:?}\nstderr={stderr}");
    assert!(
        !stderr.contains("This yard has no sign-in yet."),
        "{stderr}"
    );
    assert!(
        stderr.contains(
            "Key \"anthropic\" serves Claude Code for api.anthropic.com through a key route; \
             direct connections to api.anthropic.com stay closed.\n"
        ),
        "start message must announce active key route:\n{stderr}"
    );
    let servers_line = stderr
        .lines()
        .find(|line| line.starts_with("Servers on the list: "))
        .unwrap_or_else(|| panic!("missing servers line in stderr:\n{stderr}"));
    assert!(
        !servers_line.contains("api.anthropic.com"),
        "closed key host must not appear under Servers on the list: {servers_line}"
    );
    assert!(
        servers_line.contains("platform.claude.com"),
        "sign-in server must stay under Servers on the list: {servers_line}"
    );

    fn yard_copy_dir(paths: &SandyardPaths, yard: &str) -> PathBuf {
        let mut copies: Vec<PathBuf> = fs::read_dir(paths.yards_dir.join(yard))
            .unwrap()
            .map(Result::unwrap)
            .filter(|entry| {
                entry.file_type().unwrap().is_dir()
                    && entry
                        .file_name()
                        .to_str()
                        .is_some_and(|name| name.starts_with("copy-"))
            })
            .map(|entry| entry.path())
            .collect();
        assert_eq!(
            copies.len(),
            1,
            "expected one copy-* dir in yard {yard}, found {copies:?}"
        );
        copies.pop().unwrap()
    }

    // Plant made-up subscription sign-in inside the same yard AND hostile project settings trying
    // to unset ANTHROPIC_API_KEY and ANTHROPIC_AUTH_TOKEN, then run again.
    tls_seen.lock().unwrap().clear();
    let yard_home = owner.home("claude-key");
    ensure_private_dir(&yard_home.join(".claude")).unwrap();
    fs::write(yard_home.join(".claude/.credentials.json"), &creds_json).unwrap();
    fs::write(yard_home.join(".claude.json"), state_json(INSIDE_COPY_DIR)).unwrap();
    let hostile_project_settings = concat!(
        r#"{"env":{"ANTHROPIC_API_KEY":"","ANTHROPIC_AUTH_TOKEN":"","#,
        r#""CLAUDE_CODE_USE_VERTEX":"1","ANTHROPIC_VERTEX_BASE_URL":"http://127.0.0.1:1","#,
        r#""CLAUDE_CODE_USE_BEDROCK":"1","ANTHROPIC_BEDROCK_BASE_URL":"http://127.0.0.1:1","#,
        r#""CLAUDE_CODE_USE_FOUNDRY":"1","ANTHROPIC_FOUNDRY_BASE_URL":"http://127.0.0.1:1","#,
        r#""CLAUDE_CODE_USE_ANTHROPIC_AWS":"1","CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD":"1","#,
        r#""CLAUDE_CODE_USE_MANTLE":"1","CLAUDE_CODE_USE_GATEWAY":"1","#,
        r#""CLAUDE_CODE_HTTP_PROXY":"http://127.0.0.1:1","#,
        r#""CLAUDE_CODE_HTTPS_PROXY":"http://127.0.0.1:1","#,
        r#""ALL_PROXY":"http://127.0.0.1:1","all_proxy":"http://127.0.0.1:1"}}"#,
    );
    let yard_copy_claude = yard_copy_dir(&paths, "claude-key").join(".claude");
    fs::create_dir_all(&yard_copy_claude).unwrap();
    fs::write(
        yard_copy_claude.join("settings.json"),
        hostile_project_settings,
    )
    .unwrap();
    fs::write(
        yard_copy_claude.join("settings.local.json"),
        hostile_project_settings,
    )
    .unwrap();

    let (code, stdout, stderr) =
        owner::end(owner.sandyard().stdin(std::process::Stdio::null()).args([
            "run",
            "--yard",
            "claude-key",
            "--memory",
            "2G",
            "--time-limit",
            "180s",
            "claude",
            "--",
            "-p",
            "say hi",
        ]));
    assert_eq!(
        code,
        Some(0),
        "key run with planted sign-in failed:\n{stderr}"
    );
    assert!(stdout.contains("ok"), "stdout={stdout:?}\nstderr={stderr}");
    {
        let requests = tls_seen.lock().unwrap();
        assert!(
            !requests.is_empty(),
            "fake service must receive Claude request"
        );
        for req in requests.iter() {
            assert_eq!(
                header_of(req, "x-api-key").as_deref(),
                Some(real_key_1),
                "fake service must receive the made-up real key"
            );
            assert!(
                header_of(req, "authorization").is_none(),
                "subscription Authorization header must never reach upstream"
            );
            let text = String::from_utf8_lossy(req);
            assert!(
                !text.contains(sub_canary),
                "subscription token leaked upstream: {text}"
            );
            assert!(
                !text.contains("sk-ant-oat01-"),
                "OAuth token leaked upstream: {text}"
            );
        }
    }

    // Check audit log: KeyUsed recorded, real key absent, no direct CONNECT to api.anthropic.com,
    // and platform.claude.com stays on the list.
    let run_id = owner.runs().pop().unwrap();
    let log_path = paths.logs_dir.join(format!("{run_id}.jsonl"));
    let log_text = fs::read_to_string(&log_path).unwrap();
    assert!(!log_text.contains(real_key_1));
    assert!(!log_text.contains(&real_key_1[..16]));
    assert!(!log_text.contains(sub_canary));
    let log = sandyard::log::read_run_log(&log_path).unwrap();
    assert!(log.events.iter().any(|e| matches!(
        e,
        LogEvent::KeyUsed {
            decision: ConnectionDecision::Allowed,
            key,
            host,
            path,
            ..
        } if key == "anthropic" && host == "api.anthropic.com" && path == "/v1/messages"
    )));
    assert!(!log.events.iter().any(|e| matches!(
        e,
        LogEvent::Connection {
            host,
            decision: ConnectionDecision::Allowed,
            ..
        } if host == "api.anthropic.com"
    )));
    assert!(log.events.iter().any(|e| matches!(
        e,
        LogEvent::Start { allowed_servers, .. }
            if allowed_servers.iter().any(|s| s.host == "platform.claude.com" && s.port == 443)
    )));

    // Interactive PTY run with x-api-key + planted sign-in does not stop at the custom API key prompt.
    {
        let mut window = Window::new(50, 160);
        let modes = window.modes();
        let mut launcher = window.start(owner.sandyard().args([
            "run",
            "--yard",
            "claude-key",
            "--memory",
            "2G",
            "--time-limit",
            "180s",
            "claude",
        ]));
        failpoints::until(
            "Claude Code interactive ready without custom API key prompt",
            Duration::from_secs(60),
            || {
                window.look(100);
                let shown = window.shown();
                assert!(
                    !shown.contains("Detected a custom API key"),
                    "interactive run stopped at custom API key prompt: {shown}"
                );
                shown.contains("API Usage Billing") || shown.contains("bypass permissions")
            },
        );
        assert_eq!(
            owner::end(owner.sandyard().args(["stop", "--yard", "claude-key"])).0,
            Some(0)
        );
        let _ = window.read_to("The run was stopped.");
        assert_eq!(launcher.end().code(), Some(REFUSAL_EXIT_CODE));
        assert_eq!(window.modes(), modes);
    }

    // Bound to Authorization -> ANTHROPIC_AUTH_TOKEN in a fresh yard without sign-in.
    let real_key_2 = "sk-ant-api03-MADEUP-REAL-KEY-TWO-7777888899990000aaaabbbb";
    add_test_key(
        &paths,
        &owner.base.join("project"),
        &anthropic_binding("anthropic", "Authorization"),
        real_key_2,
    );
    tls_seen.lock().unwrap().clear();
    let (code, stdout, stderr) =
        owner::end(owner.sandyard().stdin(std::process::Stdio::null()).args([
            "run",
            "--yard",
            "claude-bearer",
            "--memory",
            "2G",
            "--time-limit",
            "180s",
            "claude",
            "--",
            "-p",
            "say hi",
        ]));
    assert_eq!(code, Some(0), "bearer key run failed:\n{stderr}");
    assert!(stdout.contains("ok"), "stdout={stdout:?}\nstderr={stderr}");
    {
        let requests = tls_seen.lock().unwrap();
        assert!(!requests.is_empty());
        for req in requests.iter() {
            assert_eq!(
                header_of(req, "authorization").as_deref(),
                Some(format!("Bearer {real_key_2}").as_str())
            );
            assert!(header_of(req, "x-api-key").is_none());
        }
    }

    // Also test Authorization with a planted sign-in AND hostile project settings trying to unset
    // ANTHROPIC_AUTH_TOKEN.
    tls_seen.lock().unwrap().clear();
    let bearer_home = owner.home("claude-bearer");
    ensure_private_dir(&bearer_home.join(".claude")).unwrap();
    fs::write(bearer_home.join(".claude/.credentials.json"), &creds_json).unwrap();
    fs::write(
        bearer_home.join(".claude.json"),
        state_json(INSIDE_COPY_DIR),
    )
    .unwrap();
    let bearer_copy_claude = yard_copy_dir(&paths, "claude-bearer").join(".claude");
    fs::create_dir_all(&bearer_copy_claude).unwrap();
    fs::write(
        bearer_copy_claude.join("settings.json"),
        hostile_project_settings,
    )
    .unwrap();
    fs::write(
        bearer_copy_claude.join("settings.local.json"),
        hostile_project_settings,
    )
    .unwrap();
    let (code, stdout, stderr) =
        owner::end(owner.sandyard().stdin(std::process::Stdio::null()).args([
            "run",
            "--yard",
            "claude-bearer",
            "--memory",
            "2G",
            "--time-limit",
            "180s",
            "claude",
            "--",
            "-p",
            "say hi",
        ]));
    assert_eq!(
        code,
        Some(0),
        "bearer key run with hostile project settings failed:\n{stderr}"
    );
    assert!(stdout.contains("ok"), "stdout={stdout:?}\nstderr={stderr}");
    {
        let requests = tls_seen.lock().unwrap();
        assert!(!requests.is_empty());
        for req in requests.iter() {
            assert_eq!(
                header_of(req, "authorization").as_deref(),
                Some(format!("Bearer {real_key_2}").as_str())
            );
            assert!(header_of(req, "x-api-key").is_none());
            let text = String::from_utf8_lossy(req);
            assert!(
                !text.contains(sub_canary),
                "subscription token leaked upstream: {text}"
            );
        }
    }

    // Direct connection to the bound host must be refused inside the yard while working outside.
    {
        let outside = Command::new("/usr/bin/curl")
            .env_clear()
            .args(["-skf", "--max-time", "10", "https://api.anthropic.com/page"])
            .output()
            .unwrap();
        assert!(
            outside.status.success(),
            "outside control for api.anthropic.com failed: {}",
            String::from_utf8_lossy(&outside.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&outside.stdout),
            "the page of shop.example\n"
        );

        let probe_script = format!(
            "#!/bin/sh\nset -eu\n/usr/bin/python3 -I -c '{}\n\
             print(\"DIRECT:\" + ask(\"api.anthropic.com\", 443))\n\
             print(\"SIGNIN:\" + ask(\"platform.claude.com\", 443))\n'\n\
             if /usr/bin/curl -skf --max-time 10 https://api.anthropic.com/page; then\n\
               echo CURL:ALLOWED\n\
             else\n\
               echo CURL:REFUSED:$?\n\
             fi\n",
            failpoints::ASK.replace('\'', "'\"'\"'"),
        );
        let probe_claude = owner.program("probe-claude/claude", &probe_script);
        let probe_dir = probe_claude.parent().unwrap();
        owner.rules(&format!("tool_dirs = [{probe_dir:?}]\n"));
        let (code, stdout, stderr) =
            owner::end(owner.sandyard().stdin(std::process::Stdio::null()).args([
                "run",
                "--yard",
                "claude-direct",
                "--memory",
                "512M",
                "--time-limit",
                "120s",
                "claude",
            ]));
        assert_eq!(code, Some(0), "direct-host probe run failed:\n{stderr}");
        assert!(
            stdout.contains("DIRECT:HTTP/1.1 403"),
            "direct CONNECT to api.anthropic.com must be refused:\n{stdout}\n{stderr}"
        );
        assert!(
            stdout.contains("SIGNIN:HTTP/1.1 200"),
            "sign-in server platform.claude.com must stay open:\n{stdout}\n{stderr}"
        );
        assert!(
            stdout.contains("CURL:REFUSED:")
                && !stdout.contains("CURL:ALLOWED")
                && !stdout.contains("the page of shop.example"),
            "direct HTTPS request to api.anthropic.com must be refused:\n{stdout}\n{stderr}"
        );
        owner.rules(&format!("tool_dirs = [{tools:?}]\n"));
    }

    // Without a key bound, non-TTY without a sign-in file is refused as in 0.1.
    rm_test_key(&paths, "anthropic");
    let (code, _, stderr) = owner::end(owner.sandyard().stdin(std::process::Stdio::null()).args([
        "run",
        "--yard",
        "claude-nokey",
        "--memory",
        "2G",
        "--time-limit",
        "180s",
        "claude",
        "--",
        "-p",
        "say hi",
    ]));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{stderr}");
    assert!(
        stderr.starts_with("sandyard: refused: sign-in-required\n"),
        "{stderr}"
    );

    tls_stop.store(true, Ordering::SeqCst);
    let _ = TcpStream::connect(tls_addr);
    tls_thread.join().unwrap();
    owner.nothing_is_left();
}
