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
    plant(&program, &format!("#!/bin/sh\ntouch {marker:?}\n"));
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
