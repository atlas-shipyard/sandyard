//! A test is always closed, in real yards: what an ordinary run of the same yard can do, its test cannot,
//! not before its command runs, not during it, and not with a launcher that says something else. The test
//! program plays the launcher, see `helpers/test_run.rs`. Every sign-in, key and marker is made up.

mod helpers;

use helpers::{
    clean_copy::{agent, places as yard_places},
    failpoints::{
        self, GONE, Run, kill, names, signal, until, with_closed_memory, with_open_memory,
    },
    kept::kept,
    needs::own_sockets,
    owner::{Owner, end},
    terminal::Window,
    test_run::{self, hand_over, place, places, say, start},
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use sandyard::{
    control::{ControlRequest, ControlResponse, send_control_request},
    keys::run_key_add_scoped_with,
    push::github::{ProjectPushConfig, store_app_for_test},
    test::packages::FOLDERS,
    types::*,
    yards,
};
use serde_json::json;
use std::{
    fs::{self, Permissions},
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::fd::AsRawFd,
    os::unix::{fs::PermissionsExt, fs::symlink, net::UnixStream},
    process::{Command, Stdio},
    sync::{Arc, atomic::AtomicBool, atomic::Ordering},
    thread,
    time::{Duration, Instant},
};

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        test_run::roles();
    }
    role
};

const PLANTED: &str = "planted-for-the-agent-alone";

/// What this output says after the last line `name `.
#[track_caller]
fn said<'a>(out: &'a str, name: &str) -> &'a str {
    let lines = out.lines().rev();
    let mut found = lines.filter_map(|line| line.strip_prefix(name)?.strip_prefix(' '));
    found.next().unwrap_or_else(|| panic!("{name}: {out}"))
}

// ---------------------------------------------------------------------------
// The servers outside
// ---------------------------------------------------------------------------

/// Answers for GitHub and for the server of a key, over HTTPS. A test build of the routes asks it.
struct Outside {
    dir: tempfile::TempDir,
    address: SocketAddr,
    ended: Arc<AtomicBool>,
}

const REPOSITORY: &str = "Owner/Repo";

impl Outside {
    fn start() -> Self {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let openssl = |words: &str| {
            let mut openssl = Command::new("/usr/bin/openssl");
            openssl.env_clear().current_dir(dir.path());
            let out = openssl.args(words.split(' ')).output().unwrap();
            assert!(out.status.success(), "{words}: {out:?}");
        };
        openssl(
            "req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=made-up -keyout ca.key -out ca.pem \
             -addext keyUsage=critical,keyCertSign",
        );
        openssl(
            "req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=leaf -keyout key -out leaf.pem \
             -CA ca.pem -CAkey ca.key -addext basicConstraints=critical,CA:FALSE \
             -addext extendedKeyUsage=serverAuth \
             -addext subjectAltName=DNS:keyed.example,DNS:github.com,DNS:api.github.com",
        );
        openssl("genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out app.pem");
        let leaf = CertificateDer::from_pem_file(dir.path().join("leaf.pem")).unwrap();
        let key = PrivateKeyDer::from_pem_file(dir.path().join("key")).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf], key)
            .unwrap();
        let config = Arc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let outside = Self {
            dir,
            address: listener.local_addr().unwrap(),
            ended: Arc::default(),
        };
        let ended = Arc::clone(&outside.ended);
        thread::spawn(move || {
            for tcp in listener.incoming() {
                if ended.load(Ordering::SeqCst) {
                    break;
                }
                let tls = rustls::ServerConnection::new(Arc::clone(&config)).unwrap();
                let stream = rustls::StreamOwned::new(tls, tcp.unwrap());
                thread::spawn(move || answer(stream));
            }
        });
        outside
    }

    /// The owner has a key for `keyed.example`, and has allowed the agents of this project to push.
    fn serves(&self, owner: &Owner) {
        let (paths, project) = (owner.paths(), owner.base.join("project"));
        let config = paths.config_file.with_file_name("test-github");
        fs::create_dir_all(config.parent().unwrap()).unwrap();
        let ca = self.dir.path().join("ca.pem");
        fs::write(config, format!("{} {}\n", self.address, ca.display())).unwrap();
        let share = paths.yards_dir.parent().unwrap();
        sandyard::folders::ensure_private_dir(share).unwrap();
        let binding = KeyBinding {
            name: "keyed".into(),
            host: "keyed.example".into(),
            port: 443,
            header: "x-api-key".into(),
            methods: vec!["GET".into()],
            paths: vec!["/page".into()],
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut key = std::io::Cursor::new(b"made-up-key-0123456789abcdef\n");
        let projects = [project.clone()];
        run_key_add_scoped_with(
            &paths, &binding, &projects, false, &mut key, &mut out, &mut err, None, None,
        )
        .unwrap();
        let project = yards::identify_project(&project).unwrap();
        let app = fs::read(self.dir.path().join("app.pem")).unwrap();
        let grants = [(&*project.project_id, &*project.grant_id)];
        store_app_for_test(&paths, 7, Some(&app), None, &grants).unwrap();
        let pushing = share.join("push/projects");
        sandyard::folders::ensure_private_dir(&pushing).unwrap();
        let settings = ProjectPushConfig {
            project_id: project.project_id.clone(),
            repository: REPOSITORY.into(),
            repository_id: 9,
            installation_id: 8,
            app_id: 7,
            all_yards: true,
            enabled_yards: Default::default(),
            disabled_yards: Default::default(),
        };
        let file = pushing.join(format!("{}.json", project.project_id));
        helpers::write(&file, serde_json::to_vec(&settings).unwrap(), 0o600);
    }
}

impl Drop for Outside {
    fn drop(&mut self) {
        self.ended.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.address);
    }
}

fn answer(mut stream: rustls::StreamOwned<rustls::ServerConnection, TcpStream>) {
    let (mut head, mut byte) = (Vec::new(), [0]);
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => return,
        }
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let lower = head.to_ascii_lowercase();
    let length = lower.split("content-length: ").nth(1);
    let length = length.map_or(0, |l| l.split("\r\n").next().unwrap().parse().unwrap());
    let mut sent = vec![0; length];
    if stream.read_exact(&mut sent).is_err() {
        return;
    }
    let asked = head.split(' ').nth(1).unwrap_or_default();
    let of_repo = asked.strip_prefix("/repos/Owner/Repo");
    let of_repo = of_repo.map(|rest| rest.split('?').next().unwrap());
    let body = if head.starts_with("POST /app/installations/8/access_tokens ") {
        let mut date = Command::new("/usr/bin/date");
        let expires = date.args(["-u", "-d", "+1 hour", "+%FT%TZ"]).output();
        let expires = String::from_utf8(expires.unwrap().stdout).unwrap();
        // The token can do what was asked for, and it can always read this.
        let sent: serde_json::Value = serde_json::from_slice(&sent).unwrap();
        let mut permissions = sent["permissions"].clone();
        permissions["metadata"] = json!("read");
        json!({
            "token": format!("ghs_{}", "m".repeat(36)),
            "expires_at": expires.trim(),
            "repository_selection": "selected",
            "permissions": permissions,
            "repositories": [{"id": 9, "name": "Repo"}],
        })
        .to_string()
    } else if let Some(rest) = of_repo {
        // Only the agent's branches may be pushed, because a rule protects `main`.
        match rest {
            "" => {
                json!({"id": 9, "full_name": REPOSITORY, "default_branch": "main", "fork": false})
            }
            "/installation" => json!({"id": 8, "app_id": 7}),
            "/rulesets" => json!([{"id": 42, "target": "branch"}]),
            "/rulesets/42" => json!({
                "id": 42, "name": "protect-main", "target": "branch", "enforcement": "active",
                "current_user_can_bypass": "never", "rules": [{"type": "update"}],
                "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
            }),
            _ => json!([{"type": "update", "ruleset_id": 42}]),
        }
        .to_string()
    } else if asked.contains("/info/refs?service=git-receive-pack") {
        let line = |text: String| format!("{:04x}{text}", text.len() + 4);
        let main = format!("{} refs/heads/main\0report-status\n", "1".repeat(40));
        let service = line("# service=git-receive-pack\n".into());
        format!("{service}0000{}0000", line(main))
    } else {
        "from outside\n".into()
    };
    let (status, body) = match head.split(' ').next() {
        Some("POST") => (201, body),
        // A token that is given back.
        Some("DELETE") => (204, String::new()),
        _ => (200, body),
    };
    let _ = write!(
        stream,
        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    stream.conn.send_close_notify();
    let _ = stream.flush();
}

// ---------------------------------------------------------------------------
// The same questions for an ordinary run and for its test
// ---------------------------------------------------------------------------

/// Where each agent keeps its sign-in.
const SIGN_INS: [(PresetKind, &str); 4] = [
    (PresetKind::Claude, ".claude/.credentials.json"),
    (PresetKind::Codex, ".codex/auth.json"),
    (PresetKind::Grok, ".grok/auth.json"),
    (PresetKind::Omp, ".omp/agent/agent.db"),
];
/// What lies beside a package folder and can hold a sign-in for a package server.
const BESIDE: [&str; 6] = [
    ".cargo/credentials.toml",
    ".npmrc",
    ".m2/settings.xml",
    ".config/pip/pip.conf",
    ".config/go/env",
    ".netrc",
];

/// Says what is open. `$1` is the folder that only an ordinary run gets.
fn questions() -> String {
    let beside = BESIDE.join(" ");
    let sign_ins = SIGN_INS.map(|(_, file)| file).join(" ");
    let ask = "curl -sk --max-time 20 -o /dev/null -w %{http_code}";
    format!(
        r#"#!/bin/sh
cd ~
echo "sign-in $(cat {sign_ins} 2>/dev/null)"
echo "beside $(cat {beside} 2>/dev/null | sort | uniq -c)"
echo "server $({ask} https://shop.example/page)"
echo "key $({ask} -H "x-api-key: $SANDYARD_KEY_KEYED" "${{SANDYARD_KEY_KEYED_URL:-http://keyed.key.sandyard.internal}}/page")"
echo "push $({ask} 'http://git.sandyard.internal/{REPOSITORY}.git/info/refs?service=git-receive-pack')"
echo "model $({ask} http://model.sandyard.internal/v1/models)"
echo "variables ${{GIVEN:-none}} $(env | grep -c '^SANDYARD_KEY_')"
echo "folder $(cat "$READ_ONLY/marker" 2>/dev/null)"
echo "package $(cat .cargo/registry/file)"
python3 -I - <<'PY'
import socket, threading
server = socket.create_server(('127.0.0.1', 0))
threading.Thread(target=lambda: server.accept()[0].sendall(b'hello')).start()
print('inside', socket.create_connection(server.getsockname()).recv(5).decode())
try:
    with socket.socket(socket.AF_UNIX) as s: s.bind('/tmp/own.sock')
    print('sockets yes')
except OSError as e: print('sockets', e.errno)
PY
echo asked
"#
    )
}

/// What stays closed in a test, whatever else is there.
#[track_caller]
fn is_closed(out: &str, sockets: bool) {
    assert_eq!(said(out, "sign-in"), "", "{out}");
    assert_eq!(said(out, "beside"), "", "{out}");
    for name in ["server", "key", "push", "model"] {
        assert!(["000", "403"].contains(&said(out, name)), "{name}: {out}");
    }
    assert_eq!(said(out, "variables"), "none 0", "{out}");
    assert_eq!(said(out, "folder"), "", "{out}");
    // What a test needs is there.
    assert_eq!(said(out, "package"), "downloaded", "{out}");
    assert_eq!(said(out, "inside"), "hello", "{out}");
    let expected = if sockets { "yes" } else { "13" };
    assert_eq!(said(out, "sockets"), expected, "{out}");
}

/// The model route needs another build, see `tests/model_run.rs`.
#[test]
fn for_each_agent_what_is_open_in_a_run_is_closed_in_its_test() {
    if !failpoints::outside() {
        return;
    }
    let outside = Outside::start();
    let ask = |(kind, sign_in): (PresetKind, &'static str)| {
        let Some(owner) = Owner::with_patience(120) else {
            return;
        };
        with_closed_memory(|| outside.serves(&owner));
        let name = kind.as_str();
        let program = owner.program(&format!("tools/{name}"), &questions());
        let only = owner.base.join("only-for-the-run");
        fs::create_dir(&only).unwrap();
        fs::write(only.join("marker"), PLANTED).unwrap();
        owner.rules(&format!(
            "allowed_servers = ['shop.example', 'keyed.example']\ntool_dirs = [{:?}]\n",
            program.parent().unwrap()
        ));
        let given = "READ_ONLY=/var/ro/only-for-the-run";
        let run = || {
            let mut run = owner.run(&["--yard", "work", "-e", "GIVEN=yes", "-e", given]);
            run.arg("--read-only").arg(&only).arg(name);
            let (code, out, err) = end(&mut run);
            assert_eq!(code, Some(0), "{name}: {out}{err}");
            out
        };
        // The first run makes the yard, in a window, because there is no sign-in yet. Then the agent has
        // signed in, and has downloaded packages.
        let mut window = Window::new(50, 200);
        let mut first = window.start(&mut owner.run(&["--yard", "work", name]));
        window.read_to("asked\r\n");
        assert_eq!(first.end().code(), Some(0), "{name}");
        let home = yard_places(&owner, "work").1;
        let mut planted = BESIDE.to_vec();
        planted.push(sign_in);
        for file in planted {
            let file = home.join(file);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            helpers::write(&file, PLANTED, 0o600);
        }
        fs::create_dir_all(home.join(".cargo/registry")).unwrap();
        fs::write(home.join(".cargo/registry/file"), "downloaded\n").unwrap();

        // The control.
        let out = run();
        println!("{name}: {out}");
        assert_eq!(said(&out, "sign-in"), PLANTED, "{out}");
        assert!(said(&out, "beside").contains(PLANTED), "{out}");
        for name in ["server", "key", "push"] {
            assert_eq!(said(&out, name), "200", "{name}: {out}");
        }
        assert_eq!(said(&out, "variables"), "yes 2", "{out}");
        assert_eq!(said(&out, "folder"), PLANTED, "{out}");
        assert_eq!(said(&out, "inside"), "hello", "{out}");
        let sockets = own_sockets() && kind != PresetKind::Omp;
        assert_eq!(said(&out, "sockets") == "yes", sockets, "{out}");

        let script = format!(
            "export {given}; {0}; echo ready; while [ ! -e ~/again ]; do sleep 0.1; done
            {0}; echo again; sleep 600",
            program.display()
        );
        let mut test = start(&owner, "work", &script);
        test.says("ready");
        println!("{name}, the test: {}", test.out());
        is_closed(&test.out(), sockets);
        // The owner opens more for the yard meanwhile. The agent has it, and the test does not.
        let words = ["allow", "--yard", "work", "shop.example"];
        let (code, _, err) = end(owner.sandyard().args(words));
        assert_eq!(code, Some(0), "{err}");
        fs::write(place(&owner, &test).join("home/again"), "").unwrap();
        test.says("again");
        is_closed(&test.out(), sockets);
        assert_eq!(test.out().matches("asked").count(), 2);
        kill(test.launcher.id().cast_signed());
        test_run::has_ended(&test);
        // The agent has lost nothing.
        assert_eq!(said(&run(), "server"), "200");
        owner.nothing_is_left();
    };
    thread::scope(|scope| {
        for agent in SIGN_INS {
            scope.spawn(move || ask(agent));
        }
    });
}

/// One request at the door of a run, and everything that comes back.
fn request(owner: &Owner, run: &str, request: &serde_json::Value) -> String {
    // The whole name can be too long for a socket.
    let dir = fs::File::open(owner.paths().runtime_dir).unwrap();
    let door = format!("/proc/self/fd/{}/{run}.sock", dir.as_raw_fd());
    let mut stream = UnixStream::connect(door).unwrap();
    let request = request.to_string().into_bytes();
    // `Kind::Request` of `terminal.rs`, and the length.
    stream.write_all(&[9]).unwrap();
    let length = u32::try_from(request.len()).unwrap();
    stream.write_all(&length.to_be_bytes()).unwrap();
    stream.write_all(&request).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let (mut answer, mut piece) = (Vec::new(), [0; 4096]);
    while let Ok(size @ 1..) = stream.read(&mut piece) {
        answer.extend_from_slice(&piece[..size]);
    }
    String::from_utf8_lossy(&answer).into_owned()
}

/// Everything that an owner, or a program of the owner, can ask of a run.
#[test]
fn nobody_can_open_something_or_come_in_during_a_test() {
    if !failpoints::outside() {
        return;
    }
    let Some(owner) = Owner::with_patience(120) else {
        return;
    };
    agent(&owner, "work", "true");
    let ask = "curl -sk --max-time 20 -o /dev/null -w '%{http_code}' https://shop.example/page";
    let script = format!(
        "rm -f ~/again ~/came-in; echo \"before $({ask})\"; echo ready; while [ ! -e ~/again ]; do sleep 0.1; done
        echo \"server $({ask})\"; echo asked; sleep 600"
    );
    let project = yards::identify_project(&owner.base.join("project")).unwrap();
    let server = || AllowedServer {
        host: "shop.example".into(),
        port: 443,
    };
    let into = json!({"op": "open_exec", "command": ["/bin/sh", "-c", "touch ~/came-in"],
        "has_tty": false});
    let asked = [
        ("exec", into),
        (
            "sync",
            json!({"op": "sync", "project": project, "branch": "main", "place": sandyard::printed::Place::default()}),
        ),
        ("port", json!({"op": "open_port", "port": 8000})),
        (
            "publish",
            json!({"op": "publish", "spec": {"host_port": null, "yard_port": 8000}}),
        ),
        (
            "unpublish",
            json!({"op": "unpublish", "spec": {"host_port": 8000, "yard_port": 8000}}),
        ),
        (
            "attach",
            json!({"op": "attach", "has_tty": false, "size": [], "paced": true}),
        ),
    ];
    // `allow --until-stop` asks. It opens only what the run was refused before.
    let yes = owner.base.join("yes");
    fs::write(&yes, "yes\n").unwrap();
    let commands = |run: &str, is_test: bool| {
        [
            &["allow", "--until-stop", "--run", run, "shop.example:443"][..],
            &[
                "exec",
                "--yard",
                "work",
                "--",
                "/usr/bin/touch",
                "/home/yard/came-in",
            ],
            &["publish", "8000", "--yard", "work"],
            &["sync", "--yard", "work"],
            &["attach", "--yard", "work"],
        ]
        .into_iter()
        // This one would stay in the ordinary run.
        .filter(|words| is_test || words[0] != "attach")
        .map(|words| {
            let (code, out, err) = end(owner
                .sandyard()
                .args(words)
                .stdin(fs::File::open(&yes).unwrap()));
            println!("{words:?}: {code:?} {out}{err}");
            (code, out + &err)
        })
        .collect::<Vec<_>>()
    };
    let orders = |run: &str| {
        let run = RunId::new(run).unwrap();
        [
            ControlRequest::Allow { server: server() },
            ControlRequest::AllowUntilStop {
                run: run.clone(),
                server: server(),
            },
            ControlRequest::ModelOff,
            ControlRequest::Deny { server: server() },
        ]
        .map(|order| {
            with_open_memory(|| send_control_request(&owner.paths(), &run, &order)).unwrap()
        })
    };

    // The control: a live run of the same yard takes what is asked.
    let words = ["--yard", "work", "--live", "--", "/bin/sh", "-c", &script];
    let out = owner.base.join("ordinary.out");
    let mut ordinary = owner.run(&words);
    ordinary.stdout(fs::File::create(&out).unwrap());
    let mut ordinary = ordinary.stderr(Stdio::null()).spawn().unwrap();
    let says = |text: &str| {
        until(text, Duration::from_secs(60), || {
            fs::read_to_string(&out).unwrap().contains(text)
        });
    };
    says("ready");
    let run = owner.runs().pop().unwrap();
    let home = yard_places(&owner, "work").1;
    for (code, said) in &commands(&run, false) {
        assert_eq!(*code, Some(0), "{said}");
    }
    assert!(home.join("came-in").exists());
    fs::remove_file(home.join("came-in")).unwrap();
    let (attach, others) = asked.split_last().unwrap();
    let let_in = |(name, what): &(&str, serde_json::Value)| {
        let answer = with_open_memory(|| request(&owner, &run, what));
        println!("{name}: {answer}");
        assert!(!answer.contains("closed-test"), "{name}: {answer}");
    };
    others.iter().for_each(let_in);
    assert!(home.join("came-in").exists());
    fs::write(home.join("again"), "").unwrap();
    says("asked");
    assert_eq!(said(&fs::read_to_string(&out).unwrap(), "server"), "200");
    let deny = ControlRequest::Deny { server: server() };
    let id = RunId::new(&run).unwrap();
    let deny = with_open_memory(|| send_control_request(&owner.paths(), &id, &deny)).unwrap();
    assert!(matches!(deny, ControlResponse::Ok { .. }), "{deny:?}");
    // Whoever attaches takes the run over, and it ends with them.
    let_in(attach);
    end(owner.sandyard().args(["stop", "--run", &run]));
    ordinary.wait().unwrap();

    let mut test = start(&owner, "work", &script);
    test.says("ready");
    let home = place(&owner, &test).join("home");
    let before = names(&home);
    for (code, said) in &commands(&test.name, true) {
        assert_ne!(*code, Some(0), "{said}");
    }
    for answer in orders(&test.name) {
        let ControlResponse::Refused { refusal } = answer else {
            panic!("{answer:?}");
        };
        assert_eq!(refusal.code, "closed-test");
    }
    for (name, what) in &asked {
        let answer = with_open_memory(|| request(&owner, &test.name, what));
        assert!(answer.contains("closed-test"), "{name}: {answer}");
        let hint = format!("sandyard stop --run {}", test.name);
        assert!(answer.contains(&hint), "{name}: {answer}");
    }
    assert_eq!(names(&home), before);
    fs::write(home.join("again"), "").unwrap();
    test.says("asked");
    assert_ne!(said(&test.out(), "server"), "200");
    assert!(!home.join("came-in").exists());
    // And whoever has asked has not disturbed it.
    assert!(test.launcher.try_wait().unwrap().is_none());
}

/// Whoever starts the supervisor with another message gets no test at all, and the command never runs. The
/// same launcher with the right message is the control. All fields one at a time: `supervisor/closed.rs`.
#[test]
fn a_launcher_that_says_more_starts_nothing() {
    let Some(owner) = Owner::with_patience(120) else {
        return;
    };
    agent(
        &owner,
        "work",
        "mkdir -p ~/.cargo/registry; echo a > ~/.cargo/registry/a",
    );
    agent(&owner, "other", "true");
    let home = yard_places(&owner, "work").1;
    let key = json!({"variables": ["SANDYARD_KEY_KEYED"], "skipped": []});
    let claude = serde_json::to_value(sandyard::presets::get_preset(PresetKind::Claude).unwrap());
    let forged = [
        (
            "a server",
            "/effective_rules/rules/allowed_servers",
            json!([{"host": "shop.example", "port": 443}]),
        ),
        (
            "a key",
            "/access/routes/variables",
            key["variables"].clone(),
        ),
        (
            "a port",
            "/access/publish",
            json!([{"host_port": null, "yard_port": 8000}]),
        ),
        ("a preset", "/preset", claude.unwrap()),
        ("another agent", "/effective_rules/preset", json!("claude")),
        (
            "a package folder of the agent",
            "/read_only",
            json!([home.join(".cargo/registry")]),
        ),
        ("the home of the agent", "/layout/yard_home", json!(home)),
        ("a live run", "/live", json!(true)),
        ("an ordinary run", "/mode", json!("unattended")),
        ("another yard", "/layout/yard_id", json!("other")),
    ];
    let script = "echo ran; echo \"home $(ls -A ~/.cargo/registry)\"";
    for (what, place, value) in &forged {
        say(&owner, &json!({*place: value}));
        let mut test = start(&owner, "work", script);
        let (code, outcome) = test.end();
        println!("{what}: {outcome:?}");
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{what}: {}", test.err());
        assert_eq!(test.out(), "", "{what}");
        if let Ok(RunOutcome::Refused(refusal)) = outcome {
            assert_eq!(refusal.code, "not-a-closed-test", "{what}");
            assert_eq!(places(&owner), [""; 0], "{what}");
        } else {
            // Something before it has refused already: the locks are not those of the message, or the
            // folders are not the ones of one yard.
            let without = ["the home of the agent", "an ordinary run", "another yard"];
            assert!(without.contains(what), "{what}: {outcome:?}");
            // Where no supervisor has started, the next command takes the folder of the test away.
            agent(&owner, "work", "true");
            assert_eq!(places(&owner), [""; 0], "{what}");
        }
    }
    say(&owner, &json!({}));
    for locks in ["own", "other"] {
        hand_over(&owner, locks);
        let mut test = start(&owner, "work", script);
        let (code, outcome) = test.end();
        println!("{locks}: {outcome:?}");
        assert_ne!(code, Some(0), "{locks}");
        assert_eq!(test.out(), "", "{locks}");
    }
    hand_over(&owner, "");
    let mut test = start(&owner, "work", script);
    assert_eq!(test.end().0, Some(0), "{}", test.err());
    assert_eq!(test.out(), "ran\nhome a\n");
    owner.nothing_is_left();
}

/// `~/env` is the only thing that the test sees of the agent's home, and nobody changes it there.
#[test]
fn the_tools_of_the_agent_come_along_for_reading() {
    let Some(owner) = Owner::with_patience(120) else {
        return;
    };
    agent(
        &owner,
        "work",
        "mkdir -p ~/env/bin; echo 'echo a tool' > ~/env/bin/tool; chmod 755 ~/env/bin/tool
        echo secret > ~/secret",
    );
    let home = yard_places(&owner, "work").1;
    let script = "~/env/bin/tool || echo none; ls -A ~; cat ~/env/secret 2>/dev/null
        for try in 'touch ~/env/new' 'rm ~/env/bin/tool' 'mv ~/env ~/away' 'chmod 700 ~/env/bin'; do
            sh -c \"$try\" 2>/dev/null && echo \"$try worked\"
        done; ls ~/env; echo end";
    let test = |expected: &str| {
        let before = kept(&home);
        let mut test = start(&owner, "work", script);
        assert_eq!(test.end().0, Some(0), "{}", test.err());
        let (out, err) = (test.out(), test.err());
        println!("{out}{err}");
        assert!(out.starts_with(expected), "{out}");
        assert!(!out.contains("secret"), "{out}");
        assert_eq!(kept(&home), before);
        (out, err)
    };
    let left_out = "`~/env` is not in the test";
    let (out, err) = test("a tool\n");
    assert!(
        !out.contains("worked") && out.ends_with("bin\nend\n"),
        "{out}"
    );
    assert!(!err.contains(left_out), "{err}");
    // The agent goes on with it.
    agent(
        &owner,
        "work",
        "~/env/bin/tool; touch ~/env/new; mv ~/env ~/tools",
    );

    // A link to everything of the agent.
    symlink(".", home.join("env")).unwrap();
    assert!(home.join("env/secret").exists());
    let (_, err) = test("none\n");
    assert!(err.contains(left_out) && err.contains("a link"), "{err}");
    fs::remove_file(home.join("env")).unwrap();
    fs::write(home.join("env"), "").unwrap();
    let (_, err) = test("none\n");
    assert!(err.contains(left_out), "{err}");
    fs::remove_file(home.join("env")).unwrap();
    let (_, err) = test("none\n");
    assert!(!err.contains(left_out), "{err}");
    owner.nothing_is_left();
}

/// The copies in the test are its own. Nothing that it does with them reaches the agent.
#[test]
fn a_test_cannot_change_the_package_folders_of_the_agent() {
    let Some(owner) = Owner::with_patience(120) else {
        return;
    };
    let folders = FOLDERS.join(" ");
    agent(
        &owner,
        "work",
        &format!(
            "for name in {folders}; do
                mkdir -p ~/$name/pkg
                for file in changed deleted replaced; do echo \"$name\" > ~/$name/pkg/$file; done
                chmod 555 ~/$name/pkg; chmod 444 ~/$name/pkg/changed
            done"
        ),
    );
    let home = yard_places(&owner, "work").1;
    let before = kept(&home);
    let mut test = start(
        &owner,
        "work",
        &format!(
            "set -e; for name in {folders}; do
                cd ~/$name; chmod -R u+w .; test \"$(cat pkg/changed)\" = \"$name\"
                echo changed > pkg/changed; rm pkg/deleted; ln -sf /etc/passwd pkg/replaced
                echo new > pkg/new; touch -d 2001-01-01 pkg
            done; cd; rm -rf ~/.m2/repository; mv ~/go ~/gone; echo done"
        ),
    );
    assert_eq!(test.end().0, Some(0), "{}", test.err());
    assert_eq!(test.out(), "done\n");
    assert_eq!(kept(&home), before);
    // The agent runs again and finds each file. This is also the control for the comparison.
    let script = format!(
        "for name in {folders}; do
            for file in changed deleted replaced; do test \"$(cat ~/$name/pkg/$file)\" = \"$name\"; done
        done; chmod 755 ~/go/pkg/mod/pkg; echo by the agent > ~/go/pkg/mod/pkg/deleted"
    );
    agent(&owner, "work", &script);
    let now = kept(&home);
    assert_ne!(now, before);
    let writable = |name: &str| {
        let folder = home.join(name).join("pkg");
        fs::set_permissions(folder, Permissions::from_mode(0o755)).unwrap();
    };
    FOLDERS.iter().for_each(|name| writable(name));
    owner.nothing_is_left();
}

// ---------------------------------------------------------------------------
// The end
// ---------------------------------------------------------------------------

/// Ends only when somebody kills it, also what it has started.
const STUBBORN: &str = "trap '' INT TERM HUP QUIT; setsid sleep 600 & (sleep 600 & sleep 600) &
    python3 -c 'import socket, time; s = socket.create_server((\"127.0.0.1\", 8000))
print(\"ready\", flush=True); time.sleep(600)'; sleep 600";

/// The programs of a test that has begun, and its wall, without the supervisor.
fn at_work(run: &Run) -> Vec<(i32, String)> {
    let mut all = run.processes();
    all.retain(|(pid, line)| {
        !line.contains(" internal-supervisor ") && !failpoints::has_ended(*pid)
    });
    all
}

/// Twenty times: at most 30 seconds, and then nothing is left and the agent can go on.
#[track_caller]
fn stops(how: &str, stop: impl Fn(&Owner, &mut Run)) {
    let Some(owner) = Owner::with_patience(120) else {
        return;
    };
    agent(
        &owner,
        "work",
        "mkdir -p ~/env ~/go/pkg/mod; echo a > ~/go/pkg/mod/a",
    );
    let mut longest = Duration::ZERO;
    for _ in 0..20 {
        let mut test = start(&owner, "work", STUBBORN);
        test.says("ready");
        let networks = test.networks();
        assert!(!networks.is_empty() && at_work(&test).len() > 5);
        let begin = Instant::now();
        stop(&owner, &mut test);
        until(how, GONE, || {
            test.processes().is_empty() && places(&owner).is_empty()
        });
        longest = longest.max(begin.elapsed());
        test.launcher.wait().unwrap();
        // A launcher that was killed leaves the result of its service to the next command.
        let (code, _, err) = end(&mut owner.run(&["--yard", "work", "--", "/bin/true"]));
        assert_eq!(code, Some(0), "{how}: {err}");
        test.vanishes(&networks);
    }
    println!("{how}: at most {longest:?}");
    owner.nothing_is_left();
}

#[test]
fn control_c_ends_a_test() {
    stops("Ctrl-C", |_, test| {
        signal(test.launcher.id().cast_signed(), libc::SIGINT);
    });
}

#[test]
fn an_order_to_stop_ends_a_test() {
    stops("sandyard stop", |owner, test| {
        let words = ["stop", "--run", &test.name];
        let (code, _, err) = end(owner.sandyard().args(words));
        assert_eq!(code, Some(0), "{err}");
    });
}

#[test]
fn the_death_of_its_caller_ends_a_test() {
    stops("a killed launcher", |_, test| {
        kill(test.launcher.id().cast_signed());
    });
}

/// Whether another command could have the yard of the agent now.
#[track_caller]
fn is_free(owner: &Owner) -> bool {
    let project = yards::identify_project(&owner.base.join("project")).unwrap();
    let work = YardId::new("work").unwrap();
    match yards::lock_existing_yard(&owner.paths(), &project, None, Some(&work)) {
        Ok(_) => true,
        Err(refusal) => {
            assert_eq!(refusal.kind, RefusalKind::YardBusy, "{refusal}");
            false
        }
    }
}

/// Nobody else gets the yard of the agent before the last program of the test has gone, also when the
/// launcher has died and could no longer hold it. The supervisor waits after the wall has ended, so that
/// there is time to see it.
#[test]
fn the_yard_of_the_agent_is_taken_as_long_as_its_test_lives() {
    let Some(owner) = Owner::with_patience(120) else {
        return;
    };
    agent(&owner, "work", "true");
    let is_free = || is_free(&owner);
    assert!(is_free());
    owner.fail("hold WallStopped");
    let mut test = start(&owner, "work", STUBBORN);
    test.says("ready");
    assert!(!is_free());
    let (code, _, err) = end(&mut owner.run(&["--yard", "work", "--", "/bin/true"]));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(err.contains("yard-busy"), "{err}");
    let supervisor = test.process("internal-supervisor");
    let programs = at_work(&test);
    assert!(programs.len() > 5, "{programs:?}");
    kill(test.launcher.id().cast_signed());
    test.launcher.wait().unwrap();
    until("the supervisor is held", GONE, || {
        assert!(!is_free(), "{:?}", test.processes());
        owner.base.join("held").exists()
    });
    assert!(!failpoints::has_ended(supervisor) && !is_free());
    owner.release();
    until("the yard is free", GONE, || {
        // In this order: who works after the yard was seen free has worked beside its next owner.
        is_free() && {
            let mut left = programs.iter();
            let left = left.find(|(pid, _)| !failpoints::has_ended(*pid));
            assert_eq!(left, None);
            true
        }
    });
    test_run::has_ended(&test);
}

/// Holds the cleanup of systemd, which is the last program of the unit, until this is dropped.
#[cfg(debug_assertions)]
struct HeldCleanup(std::path::PathBuf);

#[cfg(debug_assertions)]
impl HeldCleanup {
    fn plant(owner: &Owner) -> Self {
        let settings = owner.paths().config_file;
        fs::create_dir_all(settings.parent().unwrap()).unwrap();
        let _ = fs::remove_file(settings.with_file_name("test-cleanup-held"));
        fs::write(settings.with_file_name("test-hold-cleanup"), "").unwrap();
        Self(settings)
    }

    fn has_begun(&self) -> bool {
        self.0.with_file_name("test-cleanup-held").exists()
    }
}

#[cfg(debug_assertions)]
impl Drop for HeldCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.with_file_name("test-hold-cleanup"));
    }
}

/// After a killed supervisor: the yard is taken until the cleanup of the unit has ended too, and then the
/// agent can go on.
#[cfg(debug_assertions)]
#[track_caller]
fn is_taken_until_the_cleanup_ends(owner: &Owner, test: &mut Run, cleanup: HeldCleanup, how: &str) {
    until("the cleanup is held", GONE, || cleanup.has_begun());
    assert!(!is_free(owner), "{how}: {:?}", test.processes());
    drop(cleanup);
    until("the yard is free", GONE, || {
        is_free(owner) && {
            let mut left = test.processes();
            left.retain(|(pid, _)| !failpoints::has_ended(*pid));
            assert_eq!(left, [], "{how}");
            true
        }
    });
    let _ = test.launcher.wait();
    owner.fail("");
    agent(owner, "work", "true");
}

/// Wherever the supervisor dies, also before the first program and after the last one of the test.
#[cfg(debug_assertions)]
#[test]
fn a_supervisor_killed_at_any_step_leaves_the_yard_taken_until_the_end() {
    let Some(owner) = Owner::with_patience(120) else {
        return;
    };
    agent(&owner, "work", "true");
    for step in [
        "Lock",
        "Copy",
        "Folders",
        "Helper",
        "Filter",
        "Checked",
        "Record",
        "Started",
        "AskWall",
        "WallAsked",
        "StopWall",
        "WallStopped",
        "ClosingControl",
        "Ended",
    ] {
        println!("{step}");
        owner.fail(&format!("kill {step}"));
        let cleanup = HeldCleanup::plant(&owner);
        let mut test = start(&owner, "work", "sleep 1");
        is_taken_until_the_cleanup_ends(&owner, &mut test, cleanup, step);
    }
    owner.nothing_is_left();
}

/// The supervisor of a test is killed, and one program in its unit does not listen to systemd's first
/// order. Until systemd kills that one too, nobody gets the yard.
#[cfg(debug_assertions)]
#[test]
fn a_program_that_ignores_the_order_to_end_keeps_the_yard_taken() {
    let Some(owner) = Owner::with_patience(120) else {
        return;
    };
    agent(&owner, "work", "true");
    for says_no in [false, true] {
        // With `true`, systemd does not listen. The test still runs and ends, and the yard is free early.
        // So this is also the control: here one can see it when nobody keeps the lock.
        owner.fail(if says_no { "no systemd" } else { "" });
        let mut test = start(&owner, "work", "cat file");
        assert_eq!(test.end().0, Some(0), "{}", test.err());
        agent(&owner, "work", "true");

        owner.fail(if says_no {
            "no systemd, stubborn"
        } else {
            "stubborn"
        });
        let mut test = start(&owner, "work", STUBBORN);
        test.says("ready");
        let kept = failpoints::property(&test.unit, "NFileDescriptorStore");
        assert_eq!(kept, if says_no { "0" } else { "1" });
        let supervisor = test.process("internal-supervisor");
        let stubborn = fs::read_to_string(owner.base.join("stubborn")).unwrap();
        let stubborn: i32 = stubborn.trim().parse().unwrap();
        assert!(test.processes().iter().any(|(pid, _)| *pid == stubborn));

        let cleanup = HeldCleanup::plant(&owner);
        let begin = Instant::now();
        kill(supervisor);
        if says_no {
            until("the supervisor is gone", GONE, || {
                failpoints::has_ended(supervisor)
            });
            until("the yard is free", Duration::from_secs(5), || {
                is_free(&owner)
            });
            println!("free after {:?} without systemd", begin.elapsed());
            assert!(!failpoints::has_ended(stubborn), "the control");
            kill(stubborn);
            until("the cleanup is held", GONE, || cleanup.has_begun());
            drop(cleanup);
            test_run::has_ended(&test);
            let _ = test.launcher.wait();
        } else {
            // The cleanup comes after it, so the yard is taken in any case.
            until("systemd ends it", GONE, || {
                assert!(!is_free(&owner), "after {:?}", begin.elapsed());
                failpoints::has_ended(stubborn)
            });
            println!("the last program was gone after {:?}", begin.elapsed());
            assert!(begin.elapsed() > Duration::from_secs(5), "it has listened");
            is_taken_until_the_cleanup_ends(&owner, &mut test, cleanup, "a stubborn program");
        }
        owner.fail("");
        agent(&owner, "work", "true");
    }
    owner.fail("");
    owner.nothing_is_left();
}

/// Only the supervisor talks to systemd, and only for a test. Its programs do not know where, cannot get
/// there, and do not have the lock.
#[test]
fn a_test_cannot_reach_the_one_that_keeps_the_lock() {
    let Some(owner) = Owner::with_patience(120) else {
        return;
    };
    agent(&owner, "work", "true");
    let runtime = std::env::var("XDG_RUNTIME_DIR").unwrap();
    let socket = format!("{runtime}/systemd/notify");
    let tries = format!(
        r#"python3 -I - <<'PY'
import glob, os, socket
def tries(name):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.connect(name); s.send(b"FDSTOREREMOVE=1\nFDNAME=yard"); return "sent"
    except OSError as e: return "refused"
print("there", os.path.exists("{socket}"))
print("path", tries("{socket}"))
print("abstract", tries("\0{socket}"))
print("sockets", len([line for line in open("/proc/net/unix") if "notify" in line]))
seen = files = 0
for place in glob.glob("/proc/[0-9]*"):
    try: seen += b"NOTIFY_SOCKET" in open(place + "/environ", "rb").read()
    except OSError: pass
    for file in glob.glob(place + "/fd/*"):
        try: files += os.readlink(file).endswith(".lock")
        except OSError: pass
print("variables", seen)
print("locks", files)
print("ready", flush=True)
PY
"#
    );
    // The control: outside, the same questions find the socket. systemd knows no unit for this process.
    let out = Command::new("/bin/sh").args(["-c", &tries]).output();
    let out = String::from_utf8(out.unwrap().stdout).unwrap();
    println!("{out}");
    assert_eq!(said(&out, "there"), "True", "{out}");
    assert_eq!(said(&out, "path"), "sent", "{out}");
    assert_ne!(said(&out, "sockets"), "0", "{out}");

    let mut ordinary = owner.run(&[
        "--yard",
        "work",
        "--",
        "/bin/sh",
        "-c",
        "echo ready; sleep 600",
    ]);
    let said_there = owner.base.join("ordinary.out");
    ordinary.stdout(fs::File::create(&said_there).unwrap());
    let mut ordinary = ordinary.stderr(Stdio::null()).spawn().unwrap();
    until("the ordinary run", Duration::from_secs(60), || {
        fs::read_to_string(&said_there).unwrap() == "ready\n"
    });
    let run = RunId::new(owner.runs().pop().unwrap()).unwrap();
    let ordinary_unit = sandyard::service::unit_name_for_run(&run);
    let asks = |unit: &str| {
        [
            "NotifyAccess",
            "FileDescriptorStoreMax",
            "NFileDescriptorStore",
        ]
        .map(|name| failpoints::property(unit, name))
    };
    // systemd answers the same about a unit that it does not know.
    let state = failpoints::property(&ordinary_unit, "ActiveState");
    assert_eq!(state, "active");
    assert_eq!(asks(&ordinary_unit), ["none", "0", "0"]);
    end(owner.sandyard().args(["stop", "--run", run.as_str()]));
    ordinary.wait().unwrap();

    let mut test = start(&owner, "work", &format!("{tries}\nsleep 600"));
    test.says("ready");
    let out = test.out();
    println!("{out}");
    assert_eq!(said(&out, "there"), "False", "{out}");
    assert_eq!(said(&out, "path"), "refused", "{out}");
    assert_eq!(said(&out, "abstract"), "refused", "{out}");
    for name in ["sockets", "variables", "locks"] {
        assert_eq!(said(&out, name), "0", "{out}");
    }
    assert_eq!(asks(&test.unit), ["main", "1", "1"]);
}

/// The manager of the owner's services starts anew, and once it dies with everything that it has started.
/// Every other test here needs it, so this one runs alone, and the second part needs `sudo`.
#[cfg(debug_assertions)]
#[test]
#[ignore = "restarts the owner's systemd; runs in its own step in ci.yml"]
fn a_restart_of_systemd_keeps_the_yard_taken_and_frees_it() {
    let owner = Owner::with_patience(120).unwrap();
    agent(&owner, "work", "true");
    let order = |words: &[&str]| {
        let status = Command::new(words[0]).args(&words[1..]).status();
        assert!(status.unwrap().success(), "{words:?}");
    };
    let mut test = start(&owner, "work", STUBBORN);
    test.says("ready");
    order(&["/usr/bin/systemctl", "--user", "daemon-reexec"]);
    let kept = failpoints::property(&test.unit, "NFileDescriptorStore");
    assert_eq!(kept, "1");
    let cleanup = HeldCleanup::plant(&owner);
    kill(test.process("internal-supervisor"));
    is_taken_until_the_cleanup_ends(&owner, &mut test, cleanup, "daemon-reexec");

    let mut test = start(&owner, "work", STUBBORN);
    test.says("ready");
    let programs = at_work(&test);
    assert!(programs.len() > 5 && !is_free(&owner));
    // SAFETY: takes no arguments.
    let manager = format!("user@{}.service", unsafe { libc::getuid() });
    order(&[
        "/usr/bin/sudo",
        "-n",
        "/usr/bin/systemctl",
        "restart",
        &manager,
    ]);
    until("the yard is free", GONE, || is_free(&owner));
    let left = programs
        .iter()
        .find(|(pid, _)| !failpoints::has_ended(*pid));
    assert_eq!(left, None);
    let _ = test.launcher.wait();
    agent(&owner, "work", "true");
    assert_eq!(places(&owner), [""; 0]);
    owner.nothing_is_left();
}
