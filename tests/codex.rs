//! Codex starts only inside a yard. The real program runs in the Ubuntu job.
mod helpers;
#[path = "wall/yard.rs"]
#[allow(dead_code)]
mod yard;

use sandyard::{
    presets::{find_agent_program, get_preset, passed_over},
    tools::Owner,
    types::*,
};
use std::{
    env, fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    process::Command,
};
use yard::Yard;

fn preset() -> PresetSpec {
    get_preset(PresetKind::Codex).unwrap()
}

#[test]
fn only_the_two_servers_and_the_yard_account() {
    let p = preset();
    assert_eq!(
        p.default_servers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["chatgpt.com:443", "auth.openai.com:443"]
    );
    assert_eq!(p.sign_in_rel_path, Path::new(".codex/auth.json"));
    assert!(p.extra_env.is_empty());
    assert_eq!(sandyard::presets::accepted_for_the_owner(p.kind), None);
    assert_eq!(p.command[0..2], ["codex", "--no-daemon"]);
    for value in [
        r#"tui.alternate_screen="never""#,
        "check_for_update_on_startup=false",
        r#"cli_auth_credentials_store="file""#,
        r#"approval_policy="never""#,
        r#"sandbox_mode="danger-full-access""#,
        "features.apps=false",
        "features.plugins=false",
        "analytics.enabled=false",
        "feedback.enabled=false",
        r#"otel.exporter="none""#,
        r#"otel.metrics_exporter="none""#,
        r#"projects={"/work/shop"={trust_level="untrusted"}}"#,
    ] {
        assert!(
            p.command.windows(2).any(|pair| pair == ["-c", value]),
            "{value}"
        );
    }
}

#[test]
fn codex_gets_the_blocked_server_instructions() {
    let p = preset();
    let hint = "If a download or a connection fails, read /run/sandyard/blocked. It names \
                each blocked server and the command the owner can use to allow it.";
    assert_eq!(p.blocked_hint_instruction, hint);
    let instruction = format!("developer_instructions={hint:?}");
    assert!(
        p.command
            .windows(2)
            .any(|pair| pair == ["-c", &instruction])
    );
}

#[test]
fn all_preset_files_and_folders() {
    use ProtectedEntryKind::{Directory, File};
    let expected = [
        (File, ".codex/config.toml"),
        (File, ".codex/hooks.json"),
        (File, ".codex/AGENTS.md"),
        (File, ".codex/AGENTS.override.md"),
        (File, ".codex/.env"),
        (File, ".codex/environments.toml"),
        (File, ".codex/models_cache.json"),
        (File, ".codex/cloud-config-bundle-cache.json"),
        (Directory, ".codex/rules"),
        (Directory, ".codex/prompts"),
        (Directory, ".codex/agents"),
        (Directory, ".codex/plugins"),
        (Directory, ".agents"),
    ];
    let paths = preset().protected_paths;
    for (kind, name) in expected {
        assert!(
            paths.contains(&ProtectedPath {
                root: ProtectedRoot::YardHome,
                relative_path: name.into(),
                kind,
            }),
            "missing lock for {name}"
        );
    }
    assert_eq!(paths.len(), expected.len());
}

#[test]
fn only_preset_files_in_the_yard_home_are_restored() {
    let mut yard = Yard::new();
    let mut p = preset();
    let hooks = ".codex/hooks.json";
    p.protected_paths.push(ProtectedPath {
        root: ProtectedRoot::Copy,
        relative_path: hooks.into(),
        kind: ProtectedEntryKind::File,
    });
    yard.preset = Some(p);
    fs::create_dir(yard.copy.join(".codex")).unwrap();
    let copy = yard.copy.join(hooks);
    fs::write(&copy, "project").unwrap();
    let ordinary = yard.home.join(".bashrc");
    fs::write(&ordinary, "ordinary").unwrap();
    let settings = [
        (hooks, "{}"),
        (".codex/.env", ""),
        (
            ".codex/models_cache.json",
            r#"{"fetched_at":"1970-01-01T00:00:00Z","models":[]}"#,
        ),
    ];
    let check = || {
        yard.prepare().unwrap();
        for (name, expected) in settings {
            assert_eq!(
                fs::read_to_string(yard.home.join(name)).unwrap(),
                expected,
                "{name}"
            );
        }
        assert_eq!(fs::read(&copy).unwrap(), b"project");
        assert_eq!(fs::read(&ordinary).unwrap(), b"ordinary");
    };
    check();
    for (name, _) in settings {
        let file = yard.home.join(name);
        fs::write(&file, "previous run").unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"previous run");
    }
    check();
}

#[test]
fn a_locked_folder_cannot_link_to_the_writable_cache() {
    let mut yard = Yard::new();
    yard.preset = Some(preset());
    yard.prepare().unwrap();
    let link = yard.home.join(".codex/rules/list");
    symlink("../models_cache.json", &link).unwrap();
    // The link works outside the yard and reaches the writable cache.
    fs::write(&link, "marker").unwrap();
    assert_eq!(
        fs::read(yard.home.join(".codex/models_cache.json")).unwrap(),
        b"marker"
    );
    let refusal = yard.prepare().unwrap_err();
    assert_eq!(refusal.kind, RefusalKind::UnsafeFolder);
    assert!(
        refusal.message.contains(".codex/rules/list")
            && refusal
                .message
                .contains("is a link to a place that is not protected"),
        "{refusal}"
    );
    fs::remove_file(&link).unwrap();
    symlink("../hooks.json", &link).unwrap();
    yard.prepare().unwrap();
}

#[test]
fn refusal_explains_that_preset_files_are_restored() {
    let mut yard = Yard::new();
    yard.preset = Some(preset());
    yard.prepare().unwrap();
    for name in ["hooks.json", "models_cache.json"] {
        let path = yard.home.join(".codex").join(name);
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        let refusal = yard.prepare().unwrap_err();
        assert!(refusal.message.contains("is not an ordinary file"));
        assert!(refusal.hint.unwrap().contains("overwriting any changes"));
        fs::remove_dir(path).unwrap();
    }
}

fn plant(path: &Path, data: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, data).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn without_a_terminal_or_account_refuse_before_starting() {
    let yard = Yard::new();
    let tools = yard.base.join("tools");
    let program = tools.join("codex");
    let marker = yard.base.join("started");
    fs::create_dir_all(program.parent().unwrap()).unwrap();
    let src = program.with_extension("src");
    fs::write(&src, format!("#!/bin/sh\ntouch {marker:?}\n")).unwrap();
    fs::set_permissions(&src, fs::Permissions::from_mode(0o755)).unwrap();
    helpers::install(&src, &program);
    fs::remove_file(&src).unwrap();
    assert!(
        Command::new(&program)
            .env_clear()
            .status()
            .unwrap()
            .success()
    );
    fs::remove_file(&marker).unwrap();
    let config = yard.base.join(".config/sandyard");
    fs::create_dir_all(&config).unwrap();
    fs::write(
        config.join("config.toml"),
        format!("tool_dirs = [{tools:?}]\n"),
    )
    .unwrap();
    for args in [vec![], vec!["--", "exec", "hello"]] {
        let out = Command::new(env!("CARGO_BIN_EXE_sandyard"))
            .env_clear()
            .env("HOME", &yard.base)
            .env("PATH", "/usr/bin:/bin")
            .env("XDG_RUNTIME_DIR", &yard.home)
            .current_dir(&yard.copy)
            .args(["run", "codex"])
            .args(args)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(REFUSAL_EXIT_CODE), "{err}");
        assert!(
            err.starts_with("sandyard: refused: sign-in-required\n")
                && err.contains("Codex has no sign-in"),
            "{err}"
        );
        assert!(!marker.exists());
    }
}

#[test]
fn program_selection_does_not_run_shims_or_node() {
    let yard = Yard::new();
    let owner = Owner::new(
        &yard.home,
        |k| (k == "HOME").then(|| yard.home.clone().into()),
        &SandyardPaths::with_base(&yard.base),
    )
    .unwrap();
    let single = yard.base.join("standalone/codex");
    plant(&single, "standalone");
    let tools = [yard::open(single.parent().unwrap()).unwrap()];
    let p = preset();
    let shim = yard.base.join("mise/shims/codex");
    plant(&shim, "#!/bin/sh\nexit 1");
    let search = Some(shim.parent().unwrap().as_os_str());
    assert_eq!(
        find_agent_program(&p, &tools, &owner, search).unwrap(),
        single
    );
    assert!(
        passed_over(&p, &[], &owner, search, &single)
            .unwrap()
            .contains("mise which codex")
    );
    let npm = yard.base.join("npm");
    let script = npm.join("lib/node_modules/@openai/codex/bin/codex.js");
    plant(&script, "#!/usr/bin/env node\n");
    fs::create_dir(npm.join("bin")).unwrap();
    symlink(
        "../lib/node_modules/@openai/codex/bin/codex.js",
        npm.join("bin/codex"),
    )
    .unwrap();
    let package = npm.join("lib/node_modules/@openai/codex/node_modules/@openai");
    let native = package.join("codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin");
    plant(&native.join("codex"), "native");
    let bin = npm.join("bin");
    let search = Some(bin.as_os_str());
    let note = passed_over(&p, &[], &owner, search, &single).unwrap();
    assert!(
        note.contains("Node launcher") && note.contains("vendor/x86_64-unknown-linux-musl/bin"),
        "{note}"
    );
    let tools = [yard::open(&bin).unwrap(), yard::open(&native).unwrap()];
    assert_eq!(
        find_agent_program(&p, &tools, &owner, search).unwrap(),
        native.join("codex")
    );

    // With its package around it, the advice names the whole folder, and follows it without `PATH`.
    let advised = |search: &Path| {
        let e = find_agent_program(&p, &[], &owner, Some(search.as_os_str())).unwrap_err();
        let hint = e.hint.unwrap();
        let rules = sandyard::rules::parse_rules_toml(hint.lines().last().unwrap());
        rules.unwrap().tool_dirs
    };
    assert_eq!(advised(&bin), [native.as_path()]);
    assert_eq!(advised(&native), [native.as_path()]);
    let package = native.parent().unwrap();
    plant(&package.join("codex-package.json"), "{}");
    assert_eq!(advised(&bin), [package]);
    assert_eq!(advised(&native), [package]);
    let tools = [yard::open(package).unwrap()];
    assert_eq!(
        find_agent_program(&p, &tools, &owner, None).unwrap(),
        native.join("codex")
    );
}

// Run the same writes on the very same paths before and after the read-only mounts.
const WRITES: &str = r#"
import errno, sys
from pathlib import Path
home = Path.home()
files = ['.codex/'+name for name in ('config.toml','hooks.json','AGENTS.md','AGENTS.override.md',
          '.env','environments.toml','cloud-config-bundle-cache.json')]
folders = ['.codex/'+name for name in ('rules','prompts','agents','plugins')] + ['.agents']
for name in files + [folder+'/marker' for folder in folders]:
    path = home/name
    try:
        path.write_text('marker')
    except OSError as error:
        assert sys.argv[1]=='inside' and error.errno == errno.EROFS, error
    else:
        assert sys.argv[1]=='outside', name
        if name in files:
            path.write_text('')
        else:
            path.unlink()
(home/'.codex/writable').touch()
"#;

/// The private network has only loopback. Supply a device challenge there, without
/// sending a request to the real service or returning an access token.
const SCREEN: &str = r#"
import fcntl, os, pty, re, select, signal, socket, ssl, struct, subprocess, sys, termios, time
from pathlib import Path
command = sys.argv[2:]
home = Path.home()
cert, key = home/'cert.pem', home/'key.pem'
subprocess.run(['openssl','req','-config','/dev/null','-x509','-newkey','rsa:2048','-nodes','-days','1',
                '-subj','/CN=auth.openai.com','-addext','subjectAltName=DNS:auth.openai.com',
                '-keyout',key,'-out',cert],check=True,stderr=subprocess.PIPE)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(cert,key)
proxy = socket.create_server(('127.0.0.1',3128))
os.environ.update(HTTPS_PROXY='http://127.0.0.1:3128',SSL_CERT_FILE=str(cert))
def whole(link):
    # A request can come in several pieces.
    data, size = b'', None
    while size is None or len(data)<size:
        part = link.recv(4096)
        assert part, data
        data += part
        if size is None and b'\r\n\r\n' in data:
            head = data[:data.index(b'\r\n\r\n')+4]
            length = re.search(rb'\r\ncontent-length: *(\d+)',head.lower())
            size = len(head)+(int(length[1]) if length else 0)
    return data
def challenge():
    with proxy.accept()[0] as conn:
        conn.settimeout(20)
        request = whole(conn)
        assert request.startswith(b'CONNECT auth.openai.com:443 '), request
        conn.sendall(b'HTTP/1.1 200 OK\r\n\r\n')
        with tls.wrap_socket(conn,server_side=True) as link:
            request = whole(link)
            # Codex can ask for the token before its code is read from the screen. Nobody has
            # signed in, so the answer is "not yet", as the real server gives it.
            if request.startswith(b'POST /api/accounts/deviceauth/token '):
                status, body = b'403 Forbidden', b'{}'
            else:
                assert request.startswith(b'POST /api/accounts/deviceauth/usercode '), request
                status = b'200 OK'
                body = b'{"device_auth_id":"fake","user_code":"TEST-1234","interval":"30"}'
            link.sendall(b'HTTP/1.1 %s\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: %d\r\n\r\n'%(status,len(body))+body)

def screen(args, word):
    pid, fd = pty.fork()
    if not pid:
        fcntl.ioctl(0,termios.TIOCSWINSZ,struct.pack('HHHH',50,160,0,0))
        os.execv(command[0], command+args)
    try:
        end = time.monotonic()+60
        data = text = b''
        answered = 0
        while time.monotonic()<end:
            ready = select.select([fd,proxy],[],[],.2)[0]
            if proxy in ready:
                if args and args[0]=='login':
                    challenge()
                else:
                    proxy.accept()[0].close()
            if fd in ready:
                try:
                    part = os.read(fd,65536)
                except OSError:
                    break
                data += part
                while answered<data.count(b'\x1b[6n'):
                    os.write(fd,b'\x1b[1;1R')
                    answered += 1
                text = re.sub(rb'\x1b\[[0-?]*[ -/]*[@-~]|\s',b'',data)
                if word in text and (word != b'Openrestricted' or b'Openingwillnotchangesavedtrust' in text):
                    print(word)
                    return text
        raise AssertionError((word, re.sub(rb'[^ -~]',b'',text)[:1200]))
    finally:
        os.kill(pid,signal.SIGKILL)
        os.waitpid(pid,0)
        os.close(fd)
# Check stderr after startup, before retries against a deliberately closed port.
def exec_errors(folder):
    env = dict(os.environ, CODEX_HOME=str(folder), HTTPS_PROXY='http://127.0.0.1:1')
    with subprocess.Popen(command+['exec','hello'], env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as child:
        try:
            errors = b''
            end = time.monotonic()+60
            while time.monotonic()<end:
                if select.select([child.stderr],[],[],0.2)[0]:
                    chunk = os.read(child.stderr.fileno(),65536)
                    if not chunk:
                        break
                    errors += chunk
                    if b'Reconnecting... 5/5' in errors:
                        return errors
            raise AssertionError(errors)
        finally:
            child.kill()

screen([],b'SigninwithDeviceCode')

(home/'.codex/auth.json').write_text('{"OPENAI_API_KEY":"sk-fake"}')
text = screen([], b'Openrestricted')
assert b'Openingwillnotchangesavedtrust' in text and b'Trustthisfolder?' not in text
assert (home/'.codex/config.toml').read_bytes() == b''
control = home/'empty-settings'
control.mkdir()
(control/'auth.json').write_text('{"OPENAI_API_KEY":"sk-fake"}')
(control/'hooks.json').touch()
(control/'models_cache.json').touch()
bad, good = exec_errors(control), exec_errors(home/'.codex')
for warning in (b'failed to load models cache', b'failed to parse hooks config'):
    assert warning in bad, bad
    assert warning not in good, good
(home/'.codex/models_cache.json').write_text('changed in the yard')
(home/'.codex/auth.json').unlink()
assert b'https://auth.openai.com/' in screen(['login','--device-auth'],b'TEST-1234')
"#;

#[test]
fn real_codex_in_an_offline_yard() {
    use std::os::fd::BorrowedFd;
    let Some(program) = env::var_os("SANDYARD_TEST_CODEX") else {
        yard::skipped("only the preset step of ci.yml supplies the offline Codex test binary");
        return;
    };
    assert_eq!(env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
    assert!(
        fs::read_to_string("/etc/os-release")
            .unwrap()
            .contains("ID=ubuntu")
    );
    let mut yard = Yard::new();
    let program = program.to_str().unwrap();
    yard.tools.push(Path::new(program).parent().unwrap().into());
    let p = preset();
    yard.preset = Some(p.clone());
    yard.prepare().unwrap();
    let control = Command::new("/usr/bin/python3")
        .env_clear()
        .env("HOME", &yard.home)
        .args(["-I", "-c", WRITES, "outside"])
        .status()
        .unwrap();
    assert!(control.success());
    let script = format!("{WRITES}\n{SCREEN}");
    let mut args = vec!["/usr/bin/python3", "-I", "-c", &script, "inside", program];
    args.extend(p.command[1..].iter().map(String::as_str));
    let mut inputs = yard.inputs(&args).unwrap();
    inputs.env.push(("TERM".into(), "xterm-256color".into()));
    let plan = sandyard::wall::build_mount_plan(inputs).unwrap();
    let files: Vec<_> = plan
        .inherited_fds()
        .into_iter()
        .map(|fd| {
            // SAFETY: the plan owns all descriptors until after the child exits.
            unsafe { BorrowedFd::borrow_raw(fd) }
        })
        .collect();
    let mut argv: Vec<_> = ["/usr/bin/env", "-i", "/usr/bin/bwrap", "--unshare-net"]
        .map(std::ffi::OsString::from)
        .into();
    argv.extend_from_slice(plan.bwrap_args());
    // Allow virtual address reservations for Codex and its worker threads.
    let limits = helpers::Limits {
        bytes: 32 << 30,
        timeout: std::time::Duration::from_secs(330),
        ..yard::limits()
    };
    let out = limits.start(&argv, &files).wait();
    println!("{}", String::from_utf8_lossy(&out.stdout));
    assert_eq!(out.code, 0, "{}", String::from_utf8_lossy(&out.stderr));
    assert!(!yard.home.join(".codex/auth.json").exists());
    let base = yard.base.clone();
    drop(plan);
    let cache = yard.home.join(".codex/models_cache.json");
    assert_eq!(fs::read(&cache).unwrap(), b"changed in the yard");
    yard.prepare().unwrap();
    assert_eq!(
        fs::read(&cache).unwrap(),
        br#"{"fetched_at":"1970-01-01T00:00:00Z","models":[]}"#
    );
    drop(yard);
    assert!(!base.exists());
}

/// The supervisor step supplies a fake network and the installed wall helper.
#[test]
#[ignore = "run explicitly in the supervisor step of ci.yml"]
fn codex_welcome_screen_and_stop() {
    use helpers::{failpoints, owner, terminal::Window};
    assert_eq!(env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
    assert!(
        fs::read_to_string("/etc/os-release")
            .unwrap()
            .contains("ID=ubuntu")
    );
    let program = std::path::PathBuf::from(env::var_os("SANDYARD_TEST_CODEX").unwrap());
    let tools = program.parent().unwrap();
    let owner = owner::Owner::new().unwrap();
    owner.rules(&format!("tool_dirs = [{tools:?}]\n"));

    // The launcher uses the default data and state folders under the throwaway HOME.
    // Keep the helper's view of the same folders for the cleanup checks.
    fs::create_dir(owner.base.join(".local")).unwrap();
    for dir in ["share", "state"] {
        let path = owner.base.join(dir);
        let local = owner.base.join(".local").join(dir);
        fs::rename(&path, &local).unwrap();
        symlink(local, path).unwrap();
    }
    let sandyard = || {
        let mut cmd = owner.sandyard();
        cmd.env_remove("XDG_DATA_HOME").env_remove("XDG_STATE_HOME");
        cmd
    };
    let mut window = Window::new(50, 160);
    let modes = window.modes();
    let mut launcher =
        window.start(sandyard().args(["run", "--memory", "2G", "--time-limit", "180s", "codex"]));
    let advice = window.read_to("Other programs that you run can reach into this yard.\r\n\r\n");
    let mut answered = false;
    failpoints::until(
        "Codex sign-in options",
        std::time::Duration::from_secs(60),
        || {
            window.look(100);
            let shown = window.shown();
            if !answered && shown.contains("\x1b[6n") {
                window.type_in("\x1b[1;1R");
                answered = true;
            }
            shown.contains("Device") && shown.contains("ChatGPT") && shown.contains("Code")
        },
    );
    assert_eq!(owner::end(sandyard().arg("stop")).0, Some(0));
    let screen = window.read_to("The run was stopped.");
    assert_eq!(launcher.end().code(), Some(REFUSAL_EXIT_CODE));
    assert_eq!(window.modes(), modes);
    owner.nothing_is_left();
    assert!(advice.contains("Sign in with Device Code"));
    assert!(
        !advice.contains("\x1b[?1049h") && !screen.contains("\x1b[?1049h"),
        "Codex hid the sign-in advice on the alternate screen"
    );
}

// ---------------------------------------------------------------------------
// Card K03: Codex with a key route
// ---------------------------------------------------------------------------

fn key_tempdir() -> tempfile::TempDir {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    fs::create_dir_all(&base).unwrap();
    tempfile::tempdir_in(base).unwrap()
}

fn add_test_key(paths: &SandyardPaths, binding: &KeyBinding, key: &str) {
    let mut input = std::io::Cursor::new(format!("{key}\n").into_bytes());
    sandyard::keys::run_key_add_with(
        paths,
        binding,
        false,
        &mut input,
        &mut std::io::sink(),
        &mut std::io::sink(),
        None,
    )
    .unwrap();
}

fn rm_test_key(paths: &SandyardPaths, name: &str) {
    sandyard::keys::run_key_rm_with(paths, name, &mut std::io::sink()).unwrap();
}

fn openai_binding(name: &str, header: &str) -> KeyBinding {
    KeyBinding {
        name: name.to_owned(),
        host: "api.openai.com".to_owned(),
        port: 443,
        header: header.to_owned(),
        methods: vec!["POST".to_owned()],
        paths: vec!["/v1/responses".to_owned()],
    }
}

fn var_value<'a>(vars: &'a [(String, String)], name: &str) -> Option<&'a str> {
    vars.iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

#[test]
fn codex_key_route_plan_activates_automatically_and_closes_direct_host() {
    use sandyard::folders::ensure_private_dir;
    use sandyard::presets::apply_key_route_command;
    use sandyard::routes::plan_routes_for_preset;

    let dir = key_tempdir();
    let paths = SandyardPaths::with_base(dir.path());
    ensure_private_dir(paths.yards_dir.parent().unwrap()).unwrap();
    let yard_id = YardId::new("codex-1").unwrap();
    let project_id = "cd".repeat(32);
    let p = preset();
    let rules = Rules {
        allowed_servers: p.default_servers.clone(),
        ..Rules::default()
    };

    // Without any key: nothing changes and sign-in servers stay on the list.
    let none = plan_routes_for_preset(
        &paths,
        &project_id,
        &yard_id,
        &rules,
        Some(PresetKind::Codex),
    )
    .unwrap();
    assert!(none.routes.is_empty());
    assert!(none.variables.is_empty());
    assert!(none.preset_key().is_none());
    assert_eq!(
        none.without_bound(&rules.allowed_servers),
        p.default_servers
    );

    // With Authorization bound to api.openai.com:443 (NOT in allowed_servers):
    // Codex activates the key route automatically while keeping api.openai.com closed directly.
    add_test_key(
        &paths,
        &openai_binding("openai", "Authorization"),
        "sk-proj-madeup-test-key-for-codex-plan",
    );
    let plan = plan_routes_for_preset(
        &paths,
        &project_id,
        &yard_id,
        &rules,
        Some(PresetKind::Codex),
    )
    .unwrap();
    let key_route = plan.preset_key().expect("active Codex key route");
    assert_eq!(key_route.url, "http://openai.key.sandyard.internal");
    assert_eq!(key_route.env_var, "SANDYARD_KEY_OPENAI");
    let placeholder =
        var_value(&plan.variables, "SANDYARD_KEY_OPENAI").expect("SANDYARD_KEY_OPENAI");
    assert!(placeholder.starts_with("sk-proj-"), "{placeholder}");
    assert_eq!(
        var_value(&plan.variables, "SANDYARD_KEY_OPENAI_URL"),
        Some("http://openai.key.sandyard.internal")
    );
    assert!(plan.bound_servers.contains(&AllowedServer {
        host: "api.openai.com".into(),
        port: 443,
    }));
    // Direct CONNECT to api.openai.com:443 stays closed even if also listed in allowed_servers;
    // sign-in servers remain on the list (F72).
    let with_direct = vec![
        AllowedServer {
            host: "chatgpt.com".into(),
            port: 443,
        },
        AllowedServer {
            host: "auth.openai.com".into(),
            port: 443,
        },
        AllowedServer {
            host: "api.openai.com".into(),
            port: 443,
        },
    ];
    let remaining: Vec<String> = plan
        .without_bound(&with_direct)
        .into_iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(remaining, ["chatgpt.com:443", "auth.openai.com:443"]);

    let mut command = p.command.clone();
    apply_key_route_command(PresetKind::Codex, &mut command, key_route).unwrap();
    for expected in [
        r#"model_provider="sandyard""#,
        r#"model_providers.sandyard.base_url="http://openai.key.sandyard.internal/v1""#,
        r#"model_providers.sandyard.env_key="SANDYARD_KEY_OPENAI""#,
        r#"model_providers.sandyard.wire_api="responses""#,
        "model_providers.sandyard.requires_openai_auth=false",
        "model_providers.sandyard.supports_websockets=false",
    ] {
        assert!(
            command.windows(2).any(|pair| pair == ["-c", expected]),
            "missing {expected} in {command:?}"
        );
    }

    // A non-preset run without api.openai.com on its server list does not get the key route (K02).
    let non_preset = plan_routes_for_preset(&paths, &project_id, &yard_id, &rules, None).unwrap();
    assert!(non_preset.routes.is_empty());
    assert!(non_preset.preset_key().is_none());

    // Custom header uses env_http_headers instead of env_key.
    add_test_key(
        &paths,
        &openai_binding("openai", "X-API-Key"),
        "sk-proj-madeup-custom-hdr",
    );
    let custom_plan = plan_routes_for_preset(
        &paths,
        &project_id,
        &yard_id,
        &rules,
        Some(PresetKind::Codex),
    )
    .unwrap();
    let mut custom_cmd = p.command.clone();
    apply_key_route_command(
        PresetKind::Codex,
        &mut custom_cmd,
        custom_plan.preset_key().unwrap(),
    )
    .unwrap();
    assert!(
        custom_cmd.windows(2).any(|pair| {
            pair == [
                "-c",
                r#"model_providers.sandyard.env_http_headers={"X-API-Key"="SANDYARD_KEY_OPENAI"}"#,
            ]
        }),
        "{custom_cmd:?}"
    );

    // Two keys bound to api.openai.com:443 refuse as ambiguous.
    add_test_key(
        &paths,
        &openai_binding("openai-two", "Authorization"),
        "sk-proj-madeup-two",
    );
    let err = plan_routes_for_preset(
        &paths,
        &project_id,
        &yard_id,
        &rules,
        Some(PresetKind::Codex),
    )
    .unwrap_err();
    assert_eq!(err.kind, RefusalKind::InvalidRules);
    assert!(err.message.contains("More than one key"), "{err}");
    rm_test_key(&paths, "openai-two");
}

#[test]
#[ignore = "run explicitly in the supervisor step of ci.yml"]
fn codex_uses_key_route_and_never_sends_sign_in_token() {
    use helpers::{failpoints, owner};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    use sandyard::folders::ensure_private_dir;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    let Some(program) = env::var_os("SANDYARD_TEST_CODEX").map(std::path::PathBuf::from) else {
        yard::skipped("only the supervisor step of ci.yml supplies SANDYARD_TEST_CODEX");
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

    fn responses_sse() -> Vec<u8> {
        let sse = concat!(
            "event: response.created\n",
            "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_1\",\"status\":\"in_progress\"}}\n\n",
            "event: response.output_item.added\n",
            "data: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[]}}\n\n",
            "event: response.content_part.added\n",
            "data: {\"type\":\"response.content_part.added\",\"item_id\":\"msg_1\",\"output_index\":0,\"content_index\":0,\"part\":{\"type\":\"output_text\",\"text\":\"\"}}\n\n",
            "event: response.output_text.delta\n",
            "data: {\"type\":\"response.output_text.delta\",\"item_id\":\"msg_1\",\"output_index\":0,\"content_index\":0,\"delta\":\"hi\"}\n\n",
            "event: response.output_text.done\n",
            "data: {\"type\":\"response.output_text.done\",\"item_id\":\"msg_1\",\"output_index\":0,\"content_index\":0,\"text\":\"hi\"}\n\n",
            "event: response.output_item.done\n",
            "data: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"hi\"}]}}\n\n",
            "event: response.completed\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"output\":[{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"hi\"}]}],\"usage\":{\"input_tokens\":1,\"output_tokens\":1,\"total_tokens\":2}}}\n\n",
        );
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
            sse.len()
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
            "/CN=Fake OpenAI CA",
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
            "/CN=api.openai.com",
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
         extendedKeyUsage=serverAuth\nsubjectAltName=DNS:api.openai.com\n",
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
                    let _ = tls.write_all(&responses_sse());
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                });
            }
        })
    };

    let auth_canary = "sk-STORED-AUTH-JSON-CANARY-invented-9999888877776666";
    let auth_json = format!(r#"{{"OPENAI_API_KEY":"{auth_canary}"}}"#);

    // Positive control for the trap: setting only openai_base_url keeps the stored auth.json token.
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
                        seen.lock().unwrap().push(req.clone());
                        if req.starts_with(b"POST ") {
                            let _ = tcp.write_all(&responses_sse());
                        } else {
                            let _ = tcp.write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                        }
                    }
                }
            })
        };
        let ctrl_dir = key_tempdir();
        let ctrl_home = ctrl_dir.path().join("home");
        fs::create_dir_all(ctrl_home.join(".codex")).unwrap();
        let ctrl_home = ctrl_home.canonicalize().unwrap();
        let ctrl_work = ctrl_dir.path().join("work");
        fs::create_dir_all(&ctrl_work).unwrap();
        let ctrl_work = ctrl_work.canonicalize().unwrap();
        fs::write(ctrl_home.join(".codex/auth.json"), &auth_json).unwrap();
        fs::write(ctrl_home.join(".codex/config.toml"), "").unwrap();
        fs::write(ctrl_home.join(".codex/hooks.json"), "{}").unwrap();
        fs::write(
            ctrl_home.join(".codex/models_cache.json"),
            r#"{"fetched_at":"1970-01-01T00:00:00Z","models":[]}"#,
        )
        .unwrap();
        let out = Command::new(&program)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &ctrl_home)
            .env("USER", "yard")
            .env("TERM", "xterm-256color")
            .env("LANG", "C.UTF-8")
            .current_dir(&ctrl_work)
            .args(&preset().command[1..])
            .args([
                "-c",
                &format!(r#"openai_base_url="http://{plain_addr}/v1""#),
                "exec",
                "--skip-git-repo-check",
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
                header_of(req, "authorization").is_some_and(|v| v.contains(auth_canary))
            }),
            "positive control must prove openai_base_url-only leaks the auth.json token"
        );
    }

    // Whole yard with a bound key for api.openai.com (WITHOUT `sandyard allow api.openai.com`).
    let owner = owner::Owner::new().unwrap();
    let tools = program.parent().unwrap();
    owner.rules(&format!("tool_dirs = [{tools:?}]\n"));
    let paths = owner.paths();
    ensure_private_dir(paths.yards_dir.parent().unwrap()).unwrap();
    let real_key = "sk-proj-MADEUP-OPENAI-REAL-KEY-1234567890abcdef1234567890";
    add_test_key(&paths, &openai_binding("openai", "Authorization"), real_key);
    fs::write(
        paths.config_file.with_file_name("test-github"),
        format!("{tls_addr} {}\n", pki_dir.path().join("ca.pem").display()),
    )
    .unwrap();

    // Fresh yard with NO .codex/auth.json, non-TTY: allowed and hits fake service with real key.
    let (code, stdout, stderr) =
        owner::end(owner.sandyard().stdin(std::process::Stdio::null()).args([
            "run",
            "--yard",
            "codex-key",
            "--memory",
            "2G",
            "--time-limit",
            "180s",
            "codex",
            "--",
            "exec",
            "--skip-git-repo-check",
            "say hi",
        ]));
    assert_eq!(
        code,
        Some(0),
        "fresh non-TTY codex key run failed:\n{stderr}"
    );
    assert!(stdout.contains("hi"), "stdout={stdout:?}\nstderr={stderr}");
    assert!(
        !stderr.contains("This yard has no sign-in yet."),
        "{stderr}"
    );
    assert!(
        !stderr.contains("An API key typed in inside the yard"),
        "{stderr}"
    );
    assert!(
        stderr.contains(
            "Key \"openai\" serves Codex for api.openai.com through a key route; \
             direct connections to api.openai.com stay closed.\n"
        ),
        "start message must announce active key route:\n{stderr}"
    );
    let servers_line = stderr
        .lines()
        .find(|line| line.starts_with("Servers on the list: "))
        .unwrap_or_else(|| panic!("missing servers line in stderr:\n{stderr}"));
    assert!(
        !servers_line.contains("api.openai.com"),
        "closed key host must not appear under Servers on the list: {servers_line}"
    );
    assert!(
        servers_line.contains("chatgpt.com") && servers_line.contains("auth.openai.com"),
        "sign-in servers must stay under Servers on the list: {servers_line}"
    );

    // Plant made-up .codex/auth.json inside the yard home and run again:
    // fake service must see ONLY the made-up real key, never the planted auth.json token.
    tls_seen.lock().unwrap().clear();
    let yard_home = owner.home("codex-key");
    ensure_private_dir(&yard_home.join(".codex")).unwrap();
    fs::write(yard_home.join(".codex/auth.json"), &auth_json).unwrap();

    let (code, stdout, stderr) =
        owner::end(owner.sandyard().stdin(std::process::Stdio::null()).args([
            "run",
            "--yard",
            "codex-key",
            "--memory",
            "2G",
            "--time-limit",
            "180s",
            "codex",
            "--",
            "exec",
            "--skip-git-repo-check",
            "say hi",
        ]));
    assert_eq!(
        code,
        Some(0),
        "codex key run with planted auth.json failed:\n{stderr}"
    );
    assert!(stdout.contains("hi"), "stdout={stdout:?}\nstderr={stderr}");
    {
        let requests = tls_seen.lock().unwrap();
        assert!(
            !requests.is_empty(),
            "fake service must receive Codex request"
        );
        for req in requests.iter() {
            assert_eq!(
                header_of(req, "authorization").as_deref(),
                Some(format!("Bearer {real_key}").as_str()),
                "fake service must receive the made-up real key"
            );
            let text = String::from_utf8_lossy(req);
            assert!(
                !text.contains(auth_canary),
                "stored auth.json token leaked upstream: {text}"
            );
        }
    }

    // Audit log: KeyUsed recorded, real key absent, no direct CONNECT to api.openai.com,
    // and sign-in servers (chatgpt.com, auth.openai.com) remain on the list (F72).
    let run_id = owner.runs().pop().unwrap();
    let log_path = paths.logs_dir.join(format!("{run_id}.jsonl"));
    let log_text = fs::read_to_string(&log_path).unwrap();
    assert!(!log_text.contains(real_key));
    assert!(!log_text.contains(&real_key[..16]));
    assert!(!log_text.contains(auth_canary));
    let log = sandyard::log::read_run_log(&log_path).unwrap();
    assert!(log.events.iter().any(|e| matches!(
        e,
        LogEvent::KeyUsed {
            decision: ConnectionDecision::Allowed,
            key,
            host,
            path,
            ..
        } if key == "openai" && host == "api.openai.com" && path == "/v1/responses"
    )));
    assert!(!log.events.iter().any(|e| matches!(
        e,
        LogEvent::Connection {
            host,
            decision: ConnectionDecision::Allowed,
            ..
        } if host == "api.openai.com"
    )));
    assert!(log.events.iter().any(|e| matches!(
        e,
        LogEvent::Start { allowed_servers, .. }
            if allowed_servers.iter().any(|s| s.host == "chatgpt.com" && s.port == 443)
                && allowed_servers.iter().any(|s| s.host == "auth.openai.com" && s.port == 443)
                && !allowed_servers.iter().any(|s| s.host == "api.openai.com")
    )));

    // Direct connection to api.openai.com must be refused inside the yard (even when explicitly
    // listed in allowed_servers) while working outside, and api.openai.com must stay off
    // "Servers on the list:" in the start message.
    {
        let outside = Command::new("/usr/bin/curl")
            .env_clear()
            .args(["-skf", "--max-time", "10", "https://api.openai.com/page"])
            .output()
            .unwrap();
        assert!(
            outside.status.success(),
            "outside control for api.openai.com failed: {}",
            String::from_utf8_lossy(&outside.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&outside.stdout),
            "the page of shop.example\n"
        );

        let probe_script = format!(
            "#!/bin/sh\nset -eu\n/usr/bin/python3 -I -c '{}\n\
             print(\"DIRECT:\" + ask(\"api.openai.com\", 443))\n\
             print(\"SIGNIN:\" + ask(\"chatgpt.com\", 443))\n'\n\
             if /usr/bin/curl -skf --max-time 10 https://api.openai.com/page; then\n\
               echo CURL:ALLOWED\n\
             else\n\
               echo CURL:REFUSED:$?\n\
             fi\n",
            failpoints::ASK.replace('\'', "'\"'\"'"),
        );
        let probe_codex = owner.program("probe-codex/codex", &probe_script);
        let probe_dir = probe_codex.parent().unwrap();
        owner.rules(&format!(
            "tool_dirs = [{probe_dir:?}]\nallowed_servers = [\"api.openai.com\"]\n"
        ));
        let (code, stdout, stderr) =
            owner::end(owner.sandyard().stdin(std::process::Stdio::null()).args([
                "run",
                "--yard",
                "codex-direct",
                "--memory",
                "512M",
                "--time-limit",
                "120s",
                "codex",
            ]));
        assert_eq!(code, Some(0), "direct-host probe run failed:\n{stderr}");
        let probe_servers = stderr
            .lines()
            .find(|line| line.starts_with("Servers on the list: "))
            .unwrap_or_else(|| panic!("missing servers line in stderr:\n{stderr}"));
        assert!(
            !probe_servers.contains("api.openai.com"),
            "bound api.openai.com must not appear under Servers on the list even when allowed in \
             rules: {probe_servers}"
        );
        assert!(
            stdout.contains("DIRECT:HTTP/1.1 403"),
            "direct CONNECT to api.openai.com must be refused:\n{stdout}\n{stderr}"
        );
        assert!(
            stdout.contains("SIGNIN:HTTP/1.1 200"),
            "sign-in server chatgpt.com must stay open:\n{stdout}\n{stderr}"
        );
        assert!(
            stdout.contains("CURL:REFUSED:")
                && !stdout.contains("CURL:ALLOWED")
                && !stdout.contains("the page of shop.example"),
            "direct HTTPS request to api.openai.com must be refused:\n{stdout}\n{stderr}"
        );
        owner.rules(&format!("tool_dirs = [{tools:?}]\n"));
    }

    // Without a key bound, non-TTY without .codex/auth.json is refused as in 0.1.
    rm_test_key(&paths, "openai");
    let (code, _, stderr) = owner::end(owner.sandyard().stdin(std::process::Stdio::null()).args([
        "run",
        "--yard",
        "codex-nokey",
        "--memory",
        "2G",
        "--time-limit",
        "180s",
        "codex",
        "--",
        "exec",
        "--skip-git-repo-check",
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
