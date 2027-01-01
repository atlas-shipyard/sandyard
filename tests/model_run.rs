//! End-to-end tests for F182: `--model-server`, `--model`, preset cloud-server closure,
//! `sandyard model off`, `publish` port protection, and `sandyard task` shared options.

mod helpers;
#[cfg(feature = "model-trial")]
#[path = "model_request/made.rs"]
mod made;

use std::fs;
#[cfg(feature = "model-trial")]
use std::io::{BufRead, BufReader, ErrorKind};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
#[cfg(feature = "model-trial")]
use std::time::Instant;

#[cfg(feature = "model-trial")]
use helpers::failpoints::git;
use helpers::failpoints::{outside, until};
use helpers::owner::{Owner, end, wait, words};
#[cfg(feature = "model-trial")]
use made::{claude, full};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
#[cfg(feature = "model-trial")]
use sandyard::log::read_run_log;
#[cfg(feature = "model-trial")]
use sandyard::routes::MODEL_ROUTE;
#[cfg(feature = "model-trial")]
use sandyard::types::{LogEvent, ModelOutcome};
#[cfg(feature = "model-trial")]
use serde_json::Value;

const WAIT: Duration = Duration::from_secs(120);
const KEY: &str = "planted-m5-model-server-key-9e4b";
const GOOD: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";

static YARDS: Mutex<()> = Mutex::new(());

/// Only one test here starts this program in the place of Sandyard, because it plays a launcher.
#[cfg(feature = "model-trial")]
#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        helpers::test_run::roles();
    }
    role
};

type Tls = StreamOwned<ServerConnection, TcpStream>;
type Play = Arc<dyn Fn(&mut Tls, &Heard) + Send + Sync>;

#[derive(Default)]
struct Heard {
    connections: AtomicUsize,
    #[cfg_attr(not(feature = "model-trial"), allow(dead_code))]
    left: AtomicUsize,
    requests: Mutex<Vec<Vec<u8>>>,
}

impl Heard {
    #[cfg(feature = "model-trial")]
    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    #[cfg(feature = "model-trial")]
    fn left(&self) -> usize {
        self.left.load(Ordering::SeqCst)
    }

    #[cfg(feature = "model-trial")]
    fn requests(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.requests.lock().unwrap())
    }

    fn request(&self, tls: &mut Tls) -> bool {
        let mut all = Vec::new();
        let mut piece = vec![0; 64 * 1024];
        let end = loop {
            if let Some(end) = all.windows(4).position(|w| w == b"\r\n\r\n") {
                break end + 4;
            }
            match tls.read(&mut piece) {
                Ok(size) if size > 0 => all.extend_from_slice(&piece[..size]),
                _ => return false,
            }
        };
        let head = String::from_utf8(all[..end].to_vec()).unwrap();
        let length = head.split("Content-Length: ").nth(1).unwrap();
        let length: usize = length.split("\r\n").next().unwrap().parse().unwrap();
        let mut read = all.len() - end;
        while read < length {
            match tls.read(&mut piece) {
                Ok(size) if size > 0 => {
                    read += size;
                    all.extend_from_slice(&piece[..size]);
                }
                _ => return false,
            }
        }
        self.requests.lock().unwrap().push(all);
        true
    }

    #[cfg(feature = "model-trial")]
    fn until_left(&self, tls: &mut Tls) {
        tls.sock.set_read_timeout(Some(WAIT)).unwrap();
        let mut byte = [0; 1];
        let read = tls.read(&mut byte);
        let gone = !matches!(&read, Err(e) if e.kind() == ErrorKind::WouldBlock);
        assert!(gone && *read.as_ref().unwrap_or(&0) == 0, "{read:?}");
        self.left.fetch_add(1, Ordering::SeqCst);
    }
}

fn says(answer: &'static [u8]) -> Play {
    Arc::new(move |tls, heard| {
        if heard.request(tls) {
            let _ = tls.write_all(answer);
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
    })
}

struct Server {
    address: SocketAddr,
    certificate: PathBuf,
    #[cfg_attr(not(feature = "model-trial"), allow(dead_code))]
    heard: Arc<Heard>,
    #[cfg_attr(not(feature = "model-trial"), allow(dead_code))]
    play: Arc<Mutex<Play>>,
    ended: Arc<AtomicBool>,
}

impl Server {
    fn start(dir: &Path) -> Self {
        let made = Command::new("/usr/bin/openssl")
            .env_clear()
            .current_dir(dir)
            .args(["req", "-x509", "-newkey", "ec", "-nodes", "-days", "1"])
            .args(["-pkeyopt", "ec_paramgen_curve:prime256v1"])
            .args([
                "-subj",
                "/CN=model",
                "-keyout",
                "key",
                "-out",
                "certificate",
            ])
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        let certificate = CertificateDer::from_pem_file(dir.join("certificate")).unwrap();
        let key = PrivateKeyDer::from_pem_file(dir.join("key")).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .unwrap();
        let config = Arc::new(config);
        // The publish test reuses this number after the server has stopped.
        let listener = helpers::servers::bind_non_ephemeral_loopback_excluding(&[]);
        let server = Self {
            address: listener.local_addr().unwrap(),
            certificate: dir.join("certificate"),
            heard: Arc::default(),
            play: Arc::new(Mutex::new(says(GOOD))),
            ended: Arc::default(),
        };
        let (heard, play, ended) = (
            Arc::clone(&server.heard),
            Arc::clone(&server.play),
            Arc::clone(&server.ended),
        );
        thread::spawn(move || {
            for tcp in listener.incoming() {
                if ended.load(Ordering::SeqCst) {
                    break;
                }
                heard.connections.fetch_add(1, Ordering::SeqCst);
                let (config, heard) = (Arc::clone(&config), Arc::clone(&heard));
                let play = Arc::clone(&play.lock().unwrap());
                thread::spawn(move || {
                    let connection = ServerConnection::new(config).unwrap();
                    play(&mut StreamOwned::new(connection, tcp.unwrap()), &heard);
                });
            }
        });
        server
    }

    #[cfg(feature = "model-trial")]
    fn plays(&self, play: impl Fn(&mut Tls, &Heard) + Send + Sync + 'static) {
        *self.play.lock().unwrap() = Arc::new(play);
    }

    fn stop(&self) {
        self.ended.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.address);
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

fn server_beside() -> (tempfile::TempDir, Server) {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let server = Server::start(dir.path());
    (dir, server)
}

fn add_model_server(owner: &Owner, name: &str, server: &Server, models: &[&str], with_key: bool) {
    let program_and_address = ("llama-server", server.address.to_string());
    add_model_server_at(owner, name, program_and_address, server, models, with_key);
}

/// One that has not passed the trial. Nothing answers at its address, and a preview asks nobody.
fn add_untried_model_server(owner: &Owner, server: &Server) {
    let program_and_address = ("vllm", "100.64.7.9:8443".to_owned());
    add_model_server_at(
        owner,
        "untried",
        program_and_address,
        server,
        &["qwen3-coder"],
        false,
    );
}

fn add_model_server_at(
    owner: &Owner,
    name: &str,
    (program, address): (&str, String),
    server: &Server,
    models: &[&str],
    with_key: bool,
) {
    let mut cmd = owner.sandyard();
    cmd.args(["model", "add", name, "--server", program])
        .args(["--address", &address])
        .arg("--certificate")
        .arg(&server.certificate);
    for model in models {
        cmd.args(["--model", model]);
    }
    if with_key {
        cmd.arg("--key");
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let _ = writeln!(stdin, "{KEY}");
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
}

#[cfg(feature = "model-trial")]
fn add_cloud_key(owner: &Owner, name: &str, host: &str, header: &str) {
    let mut cmd = owner.sandyard();
    cmd.args([
        "key",
        "add",
        name,
        "--project",
        owner.base.join("project").to_str().unwrap(),
        "--host",
        host,
        "--header",
        header,
        "--path",
        "/v1/",
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(stdin, "planted-cloud-key-for-{name}-0123456789abcdef").unwrap();
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
}

#[cfg(feature = "model-trial")]
fn commit_good_request(owner: &Owner) {
    let project = owner.base.join("project");
    let good = full(claude()).0;
    fs::write(project.join("good.json"), good).unwrap();
    git(&project, &["add", "."]);
    git(&project, &["commit", "-qm", "good request"]);
}

fn run_capture(cmd: &mut Command) -> (Option<i32>, String, String) {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    end(cmd)
}

#[cfg(not(feature = "model-trial"))]
#[test]
fn ordinary_start_refuses_and_names_unpassed_combination() {
    let Some(owner) = Owner::new() else {
        return;
    };
    let (_dir, server) = server_beside();
    add_model_server(&owner, "home", &server, &["qwen3-coder", "small"], true);
    add_untried_model_server(&owner, &server);

    // An ordinary binary never reports `trial build`.
    let (code, version_out, err) = run_capture(owner.sandyard().args(["--version"]));
    assert_eq!(code, Some(0), "{err}");
    assert!(!version_out.contains("trial build"), "{version_out}");

    // What has not passed is refused by both preview and start, and the refusal names the whole
    // combination (agent + version, server, place, model). A planted `test-model-passed` file
    // beside `config.toml` has no effect.
    let override_file = owner
        .paths()
        .config_file
        .with_file_name("test-model-passed");
    fs::create_dir_all(override_file.parent().unwrap()).unwrap();
    for planted in [false, true] {
        if planted {
            fs::write(&override_file, "passed\n").unwrap();
        }
        for (words, who) in [
            (&["claude"][..], "Claude Code 2.1.346"),
            (&["codex"][..], "Codex 0.177.3"),
            (&["--", "/usr/bin/true"][..], "raw command"),
        ] {
            for extra in [&["--dry-run"][..], &[][..]] {
                let (code, _, err) = run_capture(
                    owner
                        .sandyard()
                        .args(["run"])
                        .args(extra)
                        .args(["--model-server", "untried"])
                        .args(words),
                );
                assert_ne!(code, Some(0), "{err}");
                assert!(
                    err.contains(&format!(
                        "has not passed the real-task trial: {who} with model server `untried` \
                         (tailscale, vllm as you named it) and model `qwen3-coder`"
                    )),
                    "{err}"
                );
            }
        }
    }
    fs::remove_file(&override_file).unwrap();

    // The control: the same command with a combination that has passed.
    let (code, out, err) = run_capture(owner.sandyard().args([
        "run",
        "--dry-run",
        "--model-server",
        "home",
        "--",
        "/usr/bin/true",
    ]));
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("(passed with llama-server b13368)"), "{out}");

    // Unsupported preset (grok) is refused even for preview.
    let (code, _, err) = run_capture(owner.sandyard().args([
        "run",
        "--dry-run",
        "--model-server",
        "home",
        "--model",
        "qwen3-coder",
        "grok",
    ]));
    assert_ne!(code, Some(0), "{err}");
    assert!(
        err.contains("Grok") && err.contains("--model-server"),
        "{err}"
    );

    // Multiple models without `--model` is refused for a preset.
    let (code, _, err) = run_capture(owner.sandyard().args([
        "run",
        "--dry-run",
        "--model-server",
        "home",
        "claude",
    ]));
    assert_ne!(code, Some(0), "{err}");
    assert!(err.contains("lists more than one model"), "{err}");

    // Unknown model server and unknown model ID: preview names them just as start does.
    for extra in [&["--dry-run"][..], &[][..]] {
        let (code, _, err) = run_capture(owner.sandyard().args(["run"]).args(extra).args([
            "--model-server",
            "missing-srv",
            "--",
            "/usr/bin/true",
        ]));
        assert_ne!(code, Some(0), "{err}");
        assert!(err.contains("missing-srv"), "{err}");

        let (code, _, err) = run_capture(owner.sandyard().args(["run"]).args(extra).args([
            "--model-server",
            "home",
            "--model",
            "no-such-model",
            "--",
            "/usr/bin/true",
        ]));
        assert_ne!(code, Some(0), "{err}");
        assert!(
            err.contains("no-such-model") && err.contains("home"),
            "{err}"
        );
    }

    // Stray file (`home.json~` or `home (copy).json`) or wrong mode in `models/` must NOT stop a
    // preview/run without `--model-server` and without `-p`, while a run/preview with `-p` or
    // `--model-server` refuses and names the file (preview matching start).
    let models_dir = owner.paths().yards_dir.parent().unwrap().join("models");
    for stray_name in ["home.json~", "home (copy).json"] {
        let stray = models_dir.join(stray_name);
        fs::write(&stray, b"backup\n").unwrap();
        let (code, _, err) =
            run_capture(
                owner
                    .sandyard()
                    .args(["run", "--dry-run", "--", "/usr/bin/true"]),
            );
        assert_eq!(
            code,
            Some(0),
            "stray file `{stray_name}` broke unrelated preview: {err}"
        );
        for extra in [&["--dry-run"][..], &[][..]] {
            let (code, _, err) = run_capture(owner.sandyard().args(["run"]).args(extra).args([
                "-p",
                "45011:3000",
                "--",
                "/usr/bin/true",
            ]));
            assert_ne!(code, Some(0), "{err}");
            assert!(
                err.contains(stray_name),
                "expected `{stray_name}` in refusal: {err}"
            );

            let (code, _, err) = run_capture(owner.sandyard().args(["run"]).args(extra).args([
                "--model-server",
                "home",
                "--",
                "/usr/bin/true",
            ]));
            assert_ne!(code, Some(0), "{err}");
            assert!(
                err.contains(stray_name),
                "expected `{stray_name}` in refusal: {err}"
            );
        }
        fs::remove_file(&stray).unwrap();
    }

    let home_record = models_dir.join("home.json");
    fs::set_permissions(&home_record, fs::Permissions::from_mode(0o644)).unwrap();
    let (code, _, err) =
        run_capture(
            owner
                .sandyard()
                .args(["run", "--dry-run", "--", "/usr/bin/true"]),
        );
    assert_eq!(code, Some(0), "wrong mode broke unrelated preview: {err}");
    for extra in [&["--dry-run"][..], &[][..]] {
        let (code, _, err) = run_capture(owner.sandyard().args(["run"]).args(extra).args([
            "-p",
            "45011:3000",
            "--",
            "/usr/bin/true",
        ]));
        assert_ne!(code, Some(0), "{err}");
        assert!(err.contains("home.json"), "{err}");

        let (code, _, err) = run_capture(owner.sandyard().args(["run"]).args(extra).args([
            "--model-server",
            "home",
            "--",
            "/usr/bin/true",
        ]));
        assert_ne!(code, Some(0), "{err}");
        assert!(err.contains("home.json"), "{err}");
    }
    fs::set_permissions(&home_record, fs::Permissions::from_mode(0o600)).unwrap();
}

#[cfg(feature = "model-trial")]
#[test]
fn trial_build_marks_version_checks_low_memory_and_exact_bytes() {
    let Some(owner) = Owner::new() else {
        return;
    };
    let (_dir, server) = server_beside();
    add_model_server(&owner, "home", &server, &["qwen3-coder", "small"], true);
    add_untried_model_server(&owner, &server);

    // A `model-trial` binary marks its version as a trial build.
    let (code, version_out, err) = run_capture(owner.sandyard().args(["--version"]));
    assert_eq!(code, Some(0), "{err}");
    assert!(version_out.contains("trial build"), "{version_out}");

    // Unsupported preset (grok) is still refused in a trial build.
    let (code, _, err) = run_capture(owner.sandyard().args([
        "run",
        "--dry-run",
        "--model-server",
        "home",
        "--model",
        "qwen3-coder",
        "grok",
    ]));
    assert_ne!(code, Some(0), "{err}");
    assert!(
        err.contains("Grok") && err.contains("--model-server"),
        "{err}"
    );

    // Multiple models without `--model` is still refused for a preset.
    let (code, _, err) = run_capture(owner.sandyard().args([
        "run",
        "--dry-run",
        "--model-server",
        "home",
        "claude",
    ]));
    assert_ne!(code, Some(0), "{err}");
    assert!(err.contains("lists more than one model"), "{err}");

    // Below the real default threshold (`1200MiB` shared -> 120 MiB guaranteed < 121 MiB), both
    // preview and start refuse with the computed minimum (`1201MiB`) and give `1280MiB` only as
    // an example.
    owner.rules("[shared]\nmemory = \"1200MiB\"\n");
    for extra in [&["--dry-run"][..], &[][..]] {
        let (code, _, err) = run_capture(owner.sandyard().args(["run"]).args(extra).args([
            "--model-server",
            "home",
            "--model",
            "qwen3-coder",
            "--",
            "/usr/bin/true",
        ]));
        assert_ne!(code, Some(0), "{err}");
        assert!(
            err.contains("guaranteed memory")
                && err.contains("121 MiB")
                && err.contains("1201MiB")
                && err.contains("for example 1280MiB")
                && !err.contains("at least 1280MiB")
                && err.contains("[shared]"),
            "{err}"
        );
    }

    // Values between the real threshold (1201MiB) and the example (1280MiB) must succeed!
    for (shared, expected_bytes) in [("1210MiB", "1177344 bytes"), ("1279MiB", "2081740 bytes")] {
        owner.rules(&format!("[shared]\nmemory = \"{shared}\"\n"));
        let (code, out, err) = run_capture(owner.sandyard().args([
            "run",
            "--dry-run",
            "--model-server",
            "home",
            "--model",
            "qwen3-coder",
            "--",
            "/usr/bin/true",
        ]));
        assert_eq!(code, Some(0), "{shared} should pass: {err}");
        assert!(
            out.contains(&format!("max request: {expected_bytes}")),
            "{shared}: {out}"
        );
    }

    // With `--memory 512MiB --guarantee-memory`, 900MiB shared guarantees 512 MiB and passes!
    owner.rules("[shared]\nmemory = \"900MiB\"\n");
    let (code, out, err) = run_capture(owner.sandyard().args([
        "run",
        "--dry-run",
        "--memory",
        "512MiB",
        "--guarantee-memory",
        "--model-server",
        "home",
        "--model",
        "qwen3-coder",
        "--",
        "/usr/bin/true",
    ]));
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("(passed with llama-server b13368)"), "{out}");

    // With 1280MiB shared (128 MiB guaranteed -> 32 MiB store), the exact cap is 2,094,848 bytes
    // — preview must print the exact bytes, never a rounded `2.0 MiB` that exceeds the cap.
    owner.rules("[shared]\nmemory = \"1280MiB\"\n");
    let (code, out, err) = run_capture(owner.sandyard().args([
        "run",
        "--dry-run",
        "--model-server",
        "home",
        "--model",
        "qwen3-coder",
        "--",
        "/usr/bin/true",
    ]));
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("max request: 2094848 bytes"), "{out}");
    assert!(!out.contains("2.0 MiB"), "{out}");

    // Even in a trial build, a planted `test-model-passed` file beside `config.toml` has NO
    // effect: the preview must still say `trial build (not yet passed)`, never `(passed with …)`.
    let override_file = owner
        .paths()
        .config_file
        .with_file_name("test-model-passed");
    fs::create_dir_all(override_file.parent().unwrap()).unwrap();
    fs::write(&override_file, "passed\n").unwrap();
    let (code, out, err) = run_capture(owner.sandyard().args([
        "run",
        "--dry-run",
        "--model-server",
        "untried",
        "--model",
        "qwen3-coder",
        "--",
        "/usr/bin/true",
    ]));
    fs::remove_file(&override_file).unwrap();
    assert_eq!(code, Some(0), "{err}");
    assert!(
        out.contains("trial build (not yet passed)") && !out.contains("(passed with"),
        "trial build must never honor test-model-passed: {out}"
    );

    // Control: with 3940MiB shared, preview names server, address, model, place, and touches nothing.
    owner.rules("[shared]\nmemory = \"3940MiB\"\n");
    let (code, out, err) = run_capture(owner.sandyard().args([
        "run",
        "--dry-run",
        "--model-server",
        "home",
        "--model",
        "qwen3-coder",
        "--",
        "/usr/bin/true",
    ]));
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("Model server: home ("), "{out}");
    assert!(out.contains(&server.address.to_string()), "{out}");
    assert!(out.contains("this-computer"), "{out}");
    assert!(out.contains("qwen3-coder"), "{out}");
    assert!(out.contains("SANDYARD_MODEL_URL"), "{out}");
    assert!(out.contains("(passed with llama-server b13368)"), "{out}");
    assert_eq!(server.heard.connections(), 0);
}

#[cfg(feature = "model-trial")]
#[test]
fn only_the_allowed_yard_reaches_the_model_and_files_or_next_start_stay_closed() {
    if !outside() {
        return;
    }
    let _alone = YARDS.lock().unwrap_or_else(|e| e.into_inner());
    let (_dir, server) = server_beside();
    let Some(owner) = owner_with_passed(&server) else {
        return;
    };

    // Two yards of one project: only `allowed` gets `--model-server home`.
    let script_allowed = r#"
        {
          echo "URL=${SANDYARD_MODEL_URL:-unset}"
          curl -sS --max-time 30 -w ' %{http_code}\n' --data-binary @good.json \
              "$SANDYARD_MODEL_URL/v1/messages?beta=true"
          grep -o '"model":[a-z]*' /run/sandyard/yard.json
        } > /home/yard/out 2>&1"#;
    let (code, _, err) = run_capture(owner.sandyard().args([
        "run",
        "--yard",
        "allowed",
        "--model-server",
        "home",
        "--model",
        "qwen3-coder",
        "--",
        "/bin/sh",
        "-c",
        script_allowed,
    ]));
    let out = fs::read_to_string(owner.home("allowed").join("out")).unwrap();
    assert_eq!(code, Some(0), "{err} {out}");
    assert!(
        out.contains("URL=http://model.sandyard.internal\n"),
        "{out}"
    );
    assert!(out.contains("{\"ok\":true} 200\n"), "{out}");
    assert!(out.contains("\"model\":true"), "{out}");
    let heard = String::from_utf8(server.heard.requests().concat()).unwrap();
    assert!(heard.contains(KEY), "{heard}");
    assert_eq!(server.heard.connections(), 1);

    let script_other = r#"
        {
          echo "URL=${SANDYARD_MODEL_URL:-unset}"
          curl -sS --max-time 10 -o /dev/null -w 'HTTP=%{http_code}\n' --data-binary @good.json \
              http://model.sandyard.internal/v1/messages?beta=true
          grep -o '"model":[a-z]*' /run/sandyard/yard.json
        } > /home/yard/out 2>&1"#;
    let (code, _, err) = run_capture(owner.sandyard().args([
        "run",
        "--yard",
        "other",
        "--",
        "/bin/sh",
        "-c",
        script_other,
    ]));
    let out = fs::read_to_string(owner.home("other").join("out")).unwrap();
    assert_eq!(code, Some(0), "{err} {out}");
    assert!(out.contains("URL=unset\n"), "{out}");
    assert!(
        out.contains("HTTP=403\n"),
        "expected exact 403 refusal for closed model route in other yard, got:\n{out}"
    );
    assert!(out.contains("\"model\":false"), "{out}");
    assert_eq!(server.heard.connections(), 1);

    // Next start of the SAME yard `allowed` without `--model-server`: closed!
    let (code, _, err) = run_capture(owner.sandyard().args([
        "run",
        "--yard",
        "allowed",
        "--",
        "/bin/sh",
        "-c",
        script_other,
    ]));
    let out = fs::read_to_string(owner.home("allowed").join("out")).unwrap();
    assert_eq!(code, Some(0), "{err} {out}");
    assert!(out.contains("URL=unset\n"), "{out}");
    assert!(
        out.contains("HTTP=403\n"),
        "expected exact 403 refusal on next start without --model-server, got:\n{out}"
    );
    assert!(out.contains("\"model\":false"), "{out}");
    assert_eq!(server.heard.connections(), 1);

    // `.sandyard.toml` asking for a model server is refused.
    let project = owner.base.join("project");
    fs::write(project.join(".sandyard.toml"), "model_server = \"home\"\n").unwrap();
    let (code, _, err) = run_capture(owner.sandyard().args(["approve"]));
    assert_ne!(code, Some(0), "{err}");
    assert!(
        err.contains("model_server") || err.contains("unknown"),
        "{err}"
    );
    let (code, _, err) =
        run_capture(
            owner
                .sandyard()
                .args(["run", "--dry-run", "--", "/usr/bin/true"]),
        );
    assert_ne!(code, Some(0), "{err}");
    fs::remove_file(project.join(".sandyard.toml")).unwrap();

    // A changed rules file asking for a model server is refused.
    let yard_rules = owner.home("allowed").parent().unwrap().join("rules.toml");
    fs::write(&yard_rules, "model_server = \"home\"\n").unwrap();
    let (code, _, err) = run_capture(owner.sandyard().args([
        "run",
        "--dry-run",
        "--yard",
        "allowed",
        "--",
        "/usr/bin/true",
    ]));
    assert_ne!(code, Some(0), "{err}");
    fs::remove_file(&yard_rules).unwrap();

    owner.nothing_is_left();
}

/// The other rows are in `tests/test_closed.rs`. This one needs the build that starts a model server.
#[cfg(feature = "model-trial")]
#[test]
fn a_test_of_a_yard_with_a_model_reaches_no_model() {
    use helpers::test_run;
    if !outside() {
        return;
    }
    let _alone = YARDS.lock().unwrap_or_else(|e| e.into_inner());
    let (_dir, server) = server_beside();
    let Some(owner) = Owner::with_patience(120) else {
        return;
    };
    owner.rules("[shared]\nmemory = \"3940MiB\"\n");
    add_model_server(&owner, "home", &server, &["qwen3-coder", "small"], true);
    commit_good_request(&owner);
    let script = r#"
        echo "URL=${SANDYARD_MODEL_URL:-unset}"
        curl -sS --max-time 30 -o /dev/null -w 'HTTP=%{http_code}\n' --data-binary @good.json \
            'http://model.sandyard.internal/v1/messages?beta=true'
        echo asked"#;
    let model = ["--model-server", "home", "--model", "qwen3-coder"];
    let mut run = owner.sandyard();
    run.args(["run", "--yard", "work"]).args(model);
    let (code, out, err) = run_capture(run.args(["--", "/bin/sh", "-c", script]));
    assert_eq!(code, Some(0), "{out}{err}");
    let expected = "URL=http://model.sandyard.internal\nHTTP=200\nasked\n";
    assert!(out.contains(expected), "{out}{err}");
    assert_eq!(server.heard.connections(), 1);

    let mut test = test_run::start(&owner, "work", script);
    assert_eq!(test.end().0, Some(0), "{}", test.err());
    assert_eq!(test.out(), "URL=unset\nHTTP=403\nasked\n", "{}", test.err());
    // And a launcher that asks for it gets no test.
    for (place, value) in [
        ("/access/model_server", serde_json::json!("home")),
        ("/access/model", serde_json::json!("qwen3-coder")),
    ] {
        test_run::say(&owner, &serde_json::json!({place: value}));
        let mut test = test_run::start(&owner, "work", script);
        let (code, outcome) = test.end();
        assert_eq!(
            code,
            Some(sandyard::types::REFUSAL_EXIT_CODE),
            "{outcome:?}"
        );
        assert_eq!(test.out(), "", "{place}");
    }
    assert_eq!(server.heard.connections(), 1);
    owner.nothing_is_left();
}

#[cfg(feature = "model-trial")]
#[test]
fn from_the_yard_direct_address_second_server_and_other_ports_stay_closed() {
    if !outside() {
        return;
    }
    let _alone = YARDS.lock().unwrap_or_else(|e| e.into_inner());
    let (_d1, home) = server_beside();
    let (_d2, second) = server_beside();
    let other_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let other_addr = other_listener.local_addr().unwrap();
    other_listener.set_nonblocking(true).unwrap();

    // Positive control outside the yard: direct connections to all three ports succeed.
    assert!(TcpStream::connect_timeout(&home.address, Duration::from_secs(5)).is_ok());
    assert!(TcpStream::connect_timeout(&second.address, Duration::from_secs(5)).is_ok());
    assert!(TcpStream::connect_timeout(&other_addr, Duration::from_secs(5)).is_ok());
    // Drain the positive-control accepts so counters reset cleanly.
    let _ = other_listener.accept();
    until("positive control counted", WAIT, || {
        home.heard.connections() >= 1 && second.heard.connections() >= 1
    });
    let home_before = home.heard.connections();
    let second_before = second.heard.connections();

    let Some(owner) = owner_with_passed(&home) else {
        return;
    };
    add_model_server(&owner, "second", &second, &["qwen3-coder"], false);

    let script = format!(
        r#"
python3 - <<'PY' > /home/yard/out 2>&1
import base64, errno, http.client, os, socket, urllib.error, urllib.parse, urllib.request
body = open("good.json", "rb").read()
proxy = urllib.parse.urlparse(os.environ["http_proxy"])
auth = base64.b64encode(f"{{proxy.username}}:{{proxy.password}}".encode()).decode()
def try_tcp(addr):
    host, port = addr.rsplit(":", 1)
    s = socket.socket()
    s.settimeout(2)
    try:
        s.connect((host, int(port)))
        return "OPEN"
    except OSError as e:
        return f"CLOSED:{{e.errno}}"
    finally:
        s.close()
def try_proxy(addr):
    # Talk to `http_proxy` directly so `NO_PROXY=127.0.0.1` never bypasses the proxy.
    # Use `Expect: 100-continue` so we read the proxy's immediate 403 before pushing body bytes
    # into a socket the proxy has already closed (which would trigger TCP RST).
    conn = http.client.HTTPConnection(proxy.hostname, proxy.port, timeout=5)
    try:
        conn.putrequest("POST", f"http://{{addr}}/v1/messages?beta=true")
        conn.putheader("Host", addr)
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", str(len(body)))
        conn.putheader("Expect", "100-continue")
        conn.putheader("Proxy-Authorization", "Basic " + auth)
        conn.endheaders()
        resp = conn.getresponse()
        resp.read()
        return f"HTTP_ERR:{{resp.status}}"
    except Exception as e:
        return f"OTHER:{{type(e).__name__}}:{{e}}"
    finally:
        conn.close()
print("DIRECT_HOME", try_tcp("{home}"))
print("DIRECT_SECOND", try_tcp("{second}"))
print("DIRECT_OTHER", try_tcp("{other}"))
print("PROXY_HOME", try_proxy("{home}"))
print("PROXY_SECOND", try_proxy("{second}"))
print("PROXY_OTHER", try_proxy("{other}"))
req = urllib.request.Request(
    os.environ["SANDYARD_MODEL_URL"] + "/v1/messages?beta=true",
    data=body,
    headers={{"Content-Type": "application/json"}},
    method="POST",
)
with urllib.request.urlopen(req, timeout=10) as r:
    print("ROUTE_POST", r.status, r.read().decode())
PY"#,
        home = home.address,
        second = second.address,
        other = other_addr,
    );
    let (code, _, err) = run_capture(owner.sandyard().args([
        "run",
        "--model-server",
        "home",
        "--model",
        "qwen3-coder",
        "--",
        "/bin/sh",
        "-c",
        &script,
    ]));
    let out = fs::read_to_string(owner.home("yard-1").join("out")).unwrap();
    assert_eq!(code, Some(0), "{err} {out}");
    for direct in ["DIRECT_HOME", "DIRECT_SECOND", "DIRECT_OTHER"] {
        let line = out
            .lines()
            .find(|l| l.starts_with(direct))
            .unwrap_or_else(|| panic!("missing {direct} in:\n{out}"));
        assert!(
            line == format!("{direct} CLOSED:{}", libc::ECONNREFUSED)
                || line == format!("{direct} CLOSED:{}", libc::ENETUNREACH),
            "expected exact ECONNREFUSED/ENETUNREACH (not timeout), got: {line}"
        );
    }
    for proxy in [
        "PROXY_HOME HTTP_ERR:403",
        "PROXY_SECOND HTTP_ERR:403",
        "PROXY_OTHER HTTP_ERR:403",
        "ROUTE_POST 200 {\"ok\":true}",
    ] {
        assert!(out.contains(proxy), "missing `{proxy}` in:\n{out}");
    }
    assert_eq!(home.heard.connections(), home_before + 1);
    assert_eq!(second.heard.connections(), second_before);
    assert_eq!(
        other_listener.accept().unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    owner.nothing_is_left();
}

#[cfg(feature = "model-trial")]
#[test]
fn all_preset_cloud_and_sign_in_servers_stay_closed_across_preview_start_and_run() {
    if !outside() {
        return;
    }
    let _alone = YARDS.lock().unwrap_or_else(|e| e.into_inner());
    let (_dir, server) = server_beside();
    let Some(owner) = owner_with_passed(&server) else {
        return;
    };

    // Fake `claude` and `codex` programs inside an allowed tool directory that record their argv,
    // env, `/run/sandyard/yard.json`, and probe both the model route and every cloud/sign-in host.
    let tools_dir = owner.base.join("tools");
    fs::create_dir_all(&tools_dir).unwrap();
    let probe_bin = r#"#!/usr/bin/python3
import json, os, sys, time, urllib.request
if "--wait-go" in sys.argv:
    open("/home/yard/up", "w").write("1")
    while not os.path.exists("/home/yard/go"):
        time.sleep(0.05)
out = {
    "argv": sys.argv,
    "env": dict(os.environ),
    "yard_json": json.load(open("/run/sandyard/yard.json")),
    "probes": {},
}
for url in [
    "http://model.sandyard.internal/v1/models",
    "https://api.anthropic.com/",
    "https://platform.claude.com/",
    "https://chatgpt.com/",
    "https://auth.openai.com/",
    "https://api.openai.com/",
]:
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            out["probes"][url] = f"OPEN:{r.status}:{r.read().decode()}"
    except Exception as e:
        out["probes"][url] = f"CLOSED:{type(e).__name__}:{e}"
blocked = ""
for _ in range(40):
    blocked = open("/run/sandyard/blocked").read()
    if "closed because this run uses a model server" in blocked:
        break
    time.sleep(0.05)
out["blocked"] = blocked
with open("/home/yard/captured.json", "w") as f:
    json.dump(out, f)
"#;
    for name in ["claude", "codex"] {
        let path = tools_dir.join(name);
        fs::write(&path, probe_bin).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    // Test both Claude and Codex: even with all of the preset's own cloud & sign-in servers
    // explicitly allowed in global rules, a granted cloud key, AND a stored sign-in file inside
    // the yard home, every own server of the preset stays closed across preview, start, and run.
    add_cloud_key(&owner, "anthropic-cloud", "api.anthropic.com", "x-api-key");
    add_cloud_key(&owner, "openai-cloud", "api.openai.com", "Authorization");

    for (preset, yard_name, closed_hosts) in [
        (
            "claude",
            "claude-m5",
            &["api.anthropic.com", "platform.claude.com"][..],
        ),
        (
            "codex",
            "codex-m5",
            &["chatgpt.com", "auth.openai.com", "api.openai.com"][..],
        ),
    ] {
        let mut allowed_list = closed_hosts
            .iter()
            .map(|h| format!("\"{h}:443\""))
            .collect::<Vec<_>>();
        allowed_list.push("\"example.com:443\"".to_owned());
        owner.rules(&format!(
            "tool_dirs = [{:?}]\n\
             allowed_servers = [{}]\n\
             [shared]\n\
             memory = \"3940MiB\"\n",
            tools_dir.to_str().unwrap(),
            allowed_list.join(", ")
        ));

        if preset == "claude" {
            // Control without `--model-server`: Claude preview activates the cloud key route,
            // keeps `platform.claude.com:443` open, and does NOT set `API_TIMEOUT_MS`.
            let (code, ctrl_preview, err) =
                run_capture(owner.sandyard().args(["run", "--dry-run", "claude"]));
            assert_eq!(code, Some(0), "{err}");
            assert!(
                ctrl_preview.contains("Key route: anthropic-cloud -> api.anthropic.com:443"),
                "{ctrl_preview}"
            );
            assert!(
                ctrl_preview.contains("platform.claude.com:443"),
                "{ctrl_preview}"
            );
            assert!(!ctrl_preview.contains("API_TIMEOUT_MS"), "{ctrl_preview}");
        }

        // Preview with `--model-server`: every preset cloud/sign-in server is closed, no cloud
        // key route is active, and only unrelated `example.com:443` stays on direct servers.
        let (code, preview_out, err) = run_capture(owner.sandyard().args([
            "run",
            "--dry-run",
            "--yard",
            yard_name,
            "--model-server",
            "home",
            "--model",
            "qwen3-coder",
            preset,
        ]));
        assert_eq!(code, Some(0), "{preset}: {err}");
        let direct_line = preview_out
            .lines()
            .find(|l| l.starts_with("Direct servers:"))
            .unwrap();
        assert!(direct_line.contains("example.com:443"), "{direct_line}");
        for host in closed_hosts {
            assert!(
                !direct_line.contains(host),
                "{preset} leaked {host}: {direct_line}"
            );
            assert!(
                preview_out.contains(&format!("{host}:443")),
                "{preview_out}"
            );
        }
        assert!(preview_out.contains("Key routes: none"), "{preview_out}");
        assert!(
            preview_out.contains("Model server: home ("),
            "{preview_out}"
        );
        if preset == "claude" {
            assert!(preview_out.contains("API_TIMEOUT_MS"), "{preview_out}");
        } else {
            assert!(preview_out.contains("SANDYARD_MODEL_KEY"), "{preview_out}");
        }

        // First run creates the yard, then plant a stored sign-in file inside its home and run
        // again (non-TTY!) to prove stored sign-in + cloud key + explicit rule still open nothing.
        let (code, _, err) = run_capture(owner.sandyard().args([
            "run",
            "--yard",
            yard_name,
            "--model-server",
            "home",
            "--model",
            "qwen3-coder",
            preset,
        ]));
        assert_eq!(code, Some(0), "{preset} first start failed: {err}");
        let home = owner.home(yard_name);
        if preset == "claude" {
            fs::create_dir_all(home.join(".claude")).unwrap();
            fs::write(
                home.join(".claude/.credentials.json"),
                "{\"token\":\"planted-oauth\"}\n",
            )
            .unwrap();
        } else {
            fs::create_dir_all(home.join(".codex")).unwrap();
            fs::write(
                home.join(".codex/auth.json"),
                "{\"token\":\"planted-oauth\"}\n",
            )
            .unwrap();
        }

        let (code, _, start_err) = run_capture(owner.sandyard().args([
            "run",
            "--yard",
            yard_name,
            "--model-server",
            "home",
            "--model",
            "qwen3-coder",
            preset,
        ]));
        assert_eq!(code, Some(0), "{preset} second start failed: {start_err}");
        let server_line = start_err
            .lines()
            .find(|l| l.starts_with("Servers on the list:"))
            .unwrap_or("");
        assert!(server_line.contains("example.com"), "{start_err}");
        for host in closed_hosts {
            assert!(
                !server_line.contains(host),
                "{preset} start leaked {host}: {start_err}"
            );
        }
        assert!(
            !start_err.contains("This yard has no sign-in yet"),
            "{start_err}"
        );
        assert!(start_err.contains("Model server \"home\""), "{start_err}");
        assert!(
            start_err.contains("sandyard model off --run "),
            "start message must name `--run RUN` in the off command: {start_err}"
        );
        assert!(
            start_err.contains("bytes)"),
            "start message must print exact byte request cap: {start_err}"
        );
        let closed_line = start_err
            .lines()
            .find(|l| l.starts_with("Preset servers closed:"))
            .unwrap_or_else(|| {
                panic!("start message must list closed preset servers:\n{start_err}")
            });
        for host in closed_hosts {
            assert!(
                closed_line.contains(&format!("{host}:443")),
                "{preset} start missing closed host {host}: {closed_line}"
            );
        }
        assert!(
            start_err.contains("closed because this run uses a model server"),
            "end summary must say closed because this run uses a model server:\n{start_err}"
        );
        assert!(
            !start_err.contains("only through its key route"),
            "end summary must not falsely claim a key route:\n{start_err}"
        );

        let captured: Value =
            serde_json::from_str(&fs::read_to_string(home.join("captured.json")).unwrap()).unwrap();
        let blocked_text = captured["blocked"].as_str().unwrap();
        assert!(
            blocked_text.contains("closed because this run uses a model server"),
            "/run/sandyard/blocked must say closed because this run uses a model server:\n{blocked_text}"
        );
        assert!(
            !blocked_text.contains("only through its key route"),
            "/run/sandyard/blocked must not falsely claim a key route:\n{blocked_text}"
        );

        let run_id = start_err
            .lines()
            .find_map(|l| {
                l.strip_prefix("Yard ready: ")?
                    .rsplit_once(", run ")?
                    .1
                    .strip_suffix('.')
            })
            .unwrap_or_else(|| panic!("missing run id in start message:\n{start_err}"));
        let (log_code, log_out, log_err) =
            run_capture(owner.sandyard().args(["log", "--run", run_id]));
        assert_eq!(log_code, Some(0), "{log_err}");
        assert!(
            log_out.contains("closed because this run uses a model server"),
            "sandyard log must say closed because this run uses a model server:\n{log_out}"
        );
        assert!(
            !log_out.contains("only through its key route"),
            "sandyard log must not falsely claim a key route:\n{log_out}"
        );
        let guide_servers = captured["yard_json"]["servers"].as_array().unwrap();
        assert_eq!(guide_servers.len(), 1, "{guide_servers:?}");
        assert_eq!(guide_servers[0]["host"], "example.com");
        assert_eq!(captured["yard_json"]["routes"].as_array().unwrap().len(), 0);
        assert_eq!(captured["yard_json"]["model"], true);

        let probes = &captured["probes"];
        assert!(
            probes["http://model.sandyard.internal/v1/models"]
                .as_str()
                .unwrap()
                .starts_with("OPEN:200:"),
            "{probes}"
        );
        for host in closed_hosts {
            let key = format!("https://{host}/");
            let result = probes[&key].as_str().unwrap();
            assert!(
                result.starts_with("CLOSED:") && result.contains("403"),
                "{preset} {key} was not refused with 403 by the filter: {result}"
            );
        }

        let env = &captured["env"];
        let argv: Vec<&str> = captured["argv"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        if preset == "claude" {
            assert_eq!(env["API_TIMEOUT_MS"], "1800000");
            assert_eq!(env["ANTHROPIC_BASE_URL"], "http://model.sandyard.internal");
            assert_eq!(env["ANTHROPIC_MODEL"], "qwen3-coder");
            assert_eq!(env["CLAUDE_CODE_SUBAGENT_MODEL"], "qwen3-coder");
            assert_eq!(env["ANTHROPIC_DEFAULT_HAIKU_MODEL"], "qwen3-coder");
            assert_eq!(env["ANTHROPIC_DEFAULT_SONNET_MODEL"], "qwen3-coder");
            assert_eq!(env["ANTHROPIC_DEFAULT_OPUS_MODEL"], "qwen3-coder");
            assert!(
                env["ANTHROPIC_AUTH_TOKEN"]
                    .as_str()
                    .is_some_and(|v| !v.is_empty())
            );
            assert!(
                argv.windows(2).any(|w| w == ["--model", "qwen3-coder"]),
                "{argv:?}"
            );
            let pos = argv.iter().position(|a| *a == "--settings").unwrap();
            let settings: Value = serde_json::from_str(argv[pos + 1]).unwrap();
            assert_eq!(settings["env"]["API_TIMEOUT_MS"], "1800000");
            assert_eq!(
                settings["env"]["ANTHROPIC_BASE_URL"],
                "http://model.sandyard.internal"
            );
            assert_eq!(settings["env"]["ANTHROPIC_API_KEY"], "");
        } else {
            assert!(env.get("API_TIMEOUT_MS").is_none());
            assert!(
                env["SANDYARD_MODEL_KEY"]
                    .as_str()
                    .is_some_and(|v| !v.is_empty())
            );
            let joined = argv.join(" ");
            assert!(joined.contains("model_provider=\"sandyard\""), "{argv:?}");
            assert!(
                joined.contains("http://model.sandyard.internal/v1"),
                "{argv:?}"
            );
            assert!(joined.contains("model=\"qwen3-coder\""), "{argv:?}");
            assert!(joined.contains("web_search=\"disabled\""), "{argv:?}");
            assert!(joined.contains("features.multi_agent=false"), "{argv:?}");
        }
    }

    // In a `--live` Claude yard with `--model-server`, `sandyard allow api.anthropic.com` must
    // say it stays closed because the yard uses a model server (never "key route" or "pushing"),
    // and `api.anthropic.com` must remain blocked with 403 inside the yard.
    owner.rules(&format!(
        "tool_dirs = [{:?}]\n\
         [shared]\n\
         memory = \"3940MiB\"\n",
        tools_dir.to_str().unwrap()
    ));
    let running = owner
        .sandyard()
        .args([
            "run",
            "--live",
            "--yard",
            "live-m5",
            "--model-server",
            "home",
            "--model",
            "qwen3-coder",
            "claude",
            "--",
            "--wait-go",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let live_home = owner.home("live-m5");
    until("live-m5 up", WAIT, || live_home.join("up").exists());
    let (allow_code, allow_out, allow_err) =
        run_capture(
            owner
                .sandyard()
                .args(["allow", "--yard", "live-m5", "api.anthropic.com"]),
        );
    assert_eq!(allow_code, Some(0), "{allow_err}");
    assert!(
        allow_out.contains("stays closed while it runs, because it uses a model server."),
        "live allow must explain model server closure:\n{allow_out}"
    );
    assert!(
        !allow_out.contains("key route") && !allow_out.contains("pushing"),
        "live allow must not mention key route or pushing:\n{allow_out}"
    );
    fs::write(live_home.join("go"), "1").unwrap();
    let (code, _, live_err) = words(wait(running));
    assert_eq!(code, Some(0), "{live_err}");
    let live_cap: Value =
        serde_json::from_str(&fs::read_to_string(live_home.join("captured.json")).unwrap())
            .unwrap();
    let api_probe = live_cap["probes"]["https://api.anthropic.com/"]
        .as_str()
        .unwrap();
    // In a `--live` yard, nono forwards CONNECT to the filter, which refuses with 403 and nono
    // returns 502 Bad Gateway to the yard; `/run/sandyard/blocked` records the model-server reason.
    assert!(
        api_probe.starts_with("CLOSED:")
            && (api_probe.contains("403") || api_probe.contains("502")),
        "api.anthropic.com was not refused after live allow: {api_probe}"
    );
    assert!(
        live_cap["blocked"]
            .as_str()
            .unwrap()
            .contains("closed because this run uses a model server"),
        "{live_cap}"
    );

    owner.nothing_is_left();
}

#[cfg(feature = "model-trial")]
#[test]
fn model_off_cuts_hanging_answer_within_two_seconds_and_updates_guide() {
    if !outside() {
        return;
    }
    let _alone = YARDS.lock().unwrap_or_else(|e| e.into_inner());
    let (_dir, server) = server_beside();
    let Some(owner) = owner_with_passed(&server) else {
        return;
    };

    // Server reads the request, writes a partial chunked response, then hangs until the route
    // process is killed and closes the TCP connection.
    let answered = Arc::new(AtomicBool::new(false));
    let answered_clone = Arc::clone(&answered);
    server.plays(move |tls, heard| {
        if heard.request(tls) {
            let _ = tls
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npart\r\n");
            let _ = tls.flush();
            answered_clone.store(true, Ordering::SeqCst);
            heard.until_left(tls);
        }
    });

    // Inside the yard, open a POST request and DO NOT read the response at all; immediately upon
    // `go` (right after `model off` returns, before any guide polling or extra CLI command),
    // repeat the exact same POST and then inspect `/run/sandyard/yard.json`.
    let script = r#"
python3 - <<'PY' > /home/yard/out 2>&1
import base64, http.client, json, os, time, urllib.error, urllib.parse, urllib.request
proxy = urllib.parse.urlparse(os.environ["http_proxy"])
auth = base64.b64encode(f"{proxy.username}:{proxy.password}".encode()).decode()
body = open("good.json", "rb").read()
conn = http.client.HTTPConnection(proxy.hostname, proxy.port, timeout=30)
conn.request(
    "POST",
    os.environ["SANDYARD_MODEL_URL"] + "/v1/messages?beta=true",
    body,
    {"Content-Type": "application/json", "Content-Length": str(len(body)), "Proxy-Authorization": "Basic " + auth},
)
# Do NOT read from `conn`: simulate an agent that is not reading while the server hangs.
open("/home/yard/ready", "w").write("1")
while not os.path.exists("/home/yard/go"):
    time.sleep(0.02)
req = urllib.request.Request(
    os.environ["SANDYARD_MODEL_URL"] + "/v1/messages?beta=true",
    data=body,
    headers={"Content-Type": "application/json"},
    method="POST",
)
try:
    with urllib.request.urlopen(req, timeout=5) as r:
        print("AFTER_OFF_OPEN", r.status)
except urllib.error.HTTPError as e:
    print("AFTER_OFF_HTTP", e.code)
except Exception as e:
    print("AFTER_OFF_OTHER", type(e).__name__, e)
for _ in range(40):
    guide = json.load(open("/run/sandyard/yard.json"))
    if guide.get("model") is False:
        break
    time.sleep(0.05)
print("GUIDE_MODEL", guide.get("model"))
conn.close()
PY"#;
    let running = owner
        .sandyard()
        .args([
            "run",
            "--yard",
            "yard-1",
            "--model-server",
            "home",
            "--model",
            "qwen3-coder",
            "--",
            "/bin/sh",
            "-c",
            script,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let home = owner.home("yard-1");
    until("hanging request reached server", WAIT, || {
        home.join("ready").exists() && answered.load(Ordering::SeqCst)
    });
    assert_eq!(server.heard.left(), 0);

    // Switch off: must succeed, cut the hanging server connection within 2 seconds, and refuse a
    // repeat of the same POST immediately (before any extra CLI call or guide wait).
    let started = Instant::now();
    let (code, off_out, off_err) =
        run_capture(owner.sandyard().args(["model", "off", "--yard", "yard-1"]));
    assert_eq!(code, Some(0), "{off_err}");
    assert!(off_out.contains("switched off"), "{off_out}");
    fs::write(home.join("go"), "1").unwrap();
    until(
        "hanging server connection cut",
        Duration::from_secs(2),
        || server.heard.left() == 1,
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "model off took {:?}",
        started.elapsed()
    );

    let (code, _, err) = words(wait(running));
    assert_eq!(code, Some(0), "{err}");
    let out = fs::read_to_string(home.join("out")).unwrap();
    assert!(
        out.contains("AFTER_OFF_HTTP 502") || out.contains("AFTER_OFF_HTTP 503"),
        "expected immediate 502/503 refusal after model off, got:\n{out}"
    );
    assert!(out.contains("GUIDE_MODEL False"), "{out}");
    assert_eq!(server.heard.connections(), 1);

    // There is no `sandyard model on` subcommand.
    let (on_code, _, _) = run_capture(owner.sandyard().args(["model", "on"]));
    assert_ne!(on_code, Some(0));

    let run_id = owner.runs().pop().unwrap();
    let log = owner.paths().logs_dir.join(format!("{run_id}.jsonl"));
    let events = read_run_log(&log).unwrap().events;
    let unavailable = events.iter().any(|event| {
        matches!(
            event,
            LogEvent::Connection { host, rule, .. }
                if host == MODEL_ROUTE && rule == "route-unavailable"
        )
    });
    assert!(unavailable, "{events:#?}");
    // The log says who closed it, once, and before the refusal that comes from it.
    let off =
        |event: &LogEvent| matches!(event, LogEvent::ModelOff { server, .. } if server == "home");
    let refused = |event: &LogEvent| matches!(event, LogEvent::Connection { rule, .. } if rule == "route-unavailable");
    let first_off = events
        .iter()
        .position(off)
        .expect("no line about model off");
    assert_eq!(events.iter().filter(|event| off(event)).count(), 1);
    assert!(
        Some(first_off) < events.iter().position(refused),
        "{events:#?}"
    );
    let (code, shown, err) = run_capture(owner.sandyard().args(["log", "--run", run_id.as_str()]));
    assert_eq!(code, Some(0), "{err}");
    let line = "  model  home switched off by you for the rest of this run.\n";
    assert!(shown.contains(line), "{shown}");

    // `model off` on a running yard without a model server refuses cleanly.
    let no_model_run = owner
        .sandyard()
        .args([
            "run",
            "--yard",
            "plain",
            "--",
            "/bin/sh",
            "-c",
            "touch /home/yard/up; while [ ! -e /home/yard/stop ]; do sleep 0.05; done",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let plain_home = owner.home("plain");
    until("plain yard up", WAIT, || plain_home.join("up").exists());
    let (code, _, err) = run_capture(owner.sandyard().args(["model", "off", "--yard", "plain"]));
    assert_ne!(code, Some(0));
    assert!(err.contains("no model server"), "{err}");
    fs::write(plain_home.join("stop"), "1").unwrap();
    let _ = wait(no_model_run);

    owner.nothing_is_left();
}

#[cfg(feature = "model-trial")]
#[test]
fn printed_model_off_command_works_with_project_and_yards_and_early_off_matches_supervisor_state() {
    if !outside() {
        return;
    }
    let _alone = YARDS.lock().unwrap_or_else(|e| e.into_inner());
    let (_dir, server) = server_beside();
    let Some(owner) = owner_with_passed(&server) else {
        return;
    };

    // Part A: Create a first yard so the project has multiple yards, then start a second yard
    // with an explicit `--project` and execute the EXACT printed `model off` command.
    let (code, _, err) =
        run_capture(
            owner
                .sandyard()
                .args(["run", "--yard", "yard-1", "--", "/usr/bin/true"]),
        );
    assert_eq!(code, Some(0), "{err}");

    let project_path = owner.base.join("project");
    let mut running = owner
        .sandyard()
        .args([
            "run",
            "--project",
            project_path.to_str().unwrap(),
            "--yard",
            "yard-2",
            "--model-server",
            "home",
            "--model",
            "qwen3-coder",
            "--",
            "/bin/sh",
            "-c",
            "touch /home/yard/up; while [ ! -e /home/yard/stop ]; do sleep 0.05; done",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stderr = running.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let reader = thread::spawn(move || {
        let mut all = String::new();
        let mut sent = false;
        let mut buf = BufReader::new(stderr);
        let mut line = String::new();
        while buf.read_line(&mut line).unwrap_or(0) > 0 {
            all.push_str(&line);
            if !sent && line.contains("To switch it off during this run: ") {
                let _ = tx.send(all.clone());
                sent = true;
            }
            line.clear();
        }
        if !sent {
            let _ = tx.send(all.clone());
        }
        all
    });

    let start_so_far = rx
        .recv_timeout(WAIT)
        .expect("timed out waiting for start message");
    let first_line_run = start_so_far
        .lines()
        .find_map(|l| {
            l.strip_prefix("Yard ready: ")?
                .rsplit_once(", run ")?
                .1
                .strip_suffix('.')
        })
        .unwrap_or_else(|| panic!("missing run id on first line:\n{start_so_far}"));
    let printed_cmd = start_so_far
        .lines()
        .find_map(|l| l.split_once("To switch it off during this run: "))
        .map(|(_, cmd)| cmd.trim())
        .unwrap_or_else(|| panic!("missing off command:\n{start_so_far}"));
    assert!(
        !printed_cmd.contains("--project") && !printed_cmd.contains("--yard"),
        "printed off command must not include --project or --yard: {printed_cmd}"
    );
    let words_vec: Vec<&str> = printed_cmd.split_whitespace().collect();
    assert_eq!(
        words_vec.first().copied(),
        Some("sandyard"),
        "{printed_cmd}"
    );
    assert_eq!(
        words_vec.last().copied(),
        Some(first_line_run),
        "{printed_cmd}"
    );

    // Execute the exact printed command through the real binary parser and handler.
    let (off_code, off_out, off_err) = run_capture(owner.sandyard().args(&words_vec[1..]));
    assert_eq!(
        off_code,
        Some(0),
        "printed command `{printed_cmd}` was refused: {off_err}"
    );
    assert!(off_out.contains(first_line_run), "{off_out}");

    let home2 = owner.home("yard-2");
    until("yard-2 up", WAIT, || home2.join("up").exists());
    fs::write(home2.join("stop"), "1").unwrap();
    let status = running.wait().unwrap();
    let _full_stderr = reader.join().unwrap();
    assert_eq!(status.code(), Some(0));

    // Part B: Send `model off` during start (before Ready). The start message must report the
    // supervisor's state ("was switched off during the start"), never "serves ...", and
    // requests inside the yard must be refused with zero connections reaching the server.
    let existing_ctls: std::collections::HashSet<_> = fs::read_dir(&owner.paths().runtime_dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    let probe = r#"python3 - <<'PY' > /home/yard/out 2>&1
import json, os, urllib.error, urllib.request
url = os.environ["SANDYARD_MODEL_URL"] + "/v1/messages?beta=true"
data = open("good.json", "rb").read()
req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
try:
    with urllib.request.urlopen(req, timeout=10) as r:
        print("HTTP", r.status)
except urllib.error.HTTPError as e:
    print("HTTP", e.code)
except Exception as e:
    print("ERR", type(e).__name__, e)
guide = json.load(open("/run/sandyard/yard.json"))
print("GUIDE_MODEL", guide.get("model"))
PY"#;
    let early = owner
        .sandyard()
        .args([
            "run",
            "--yard",
            "yard-early",
            "--model-server",
            "home",
            "--model",
            "qwen3-coder",
            "--",
            "/bin/sh",
            "-c",
            probe,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut early_run_id = None;
    let deadline = Instant::now() + WAIT;
    while Instant::now() < deadline {
        if let Ok(entries) = fs::read_dir(&owner.paths().runtime_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if existing_ctls.contains(&name) {
                    continue;
                }
                if let Some(stem) = name.to_str().and_then(|s| s.strip_suffix(".ctl")) {
                    early_run_id = Some(stem.to_owned());
                    break;
                }
            }
        }
        if early_run_id.is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    let early_run_id = early_run_id.expect("timed out waiting for early-off run .ctl socket");
    let (off_code, off_out, off_err) =
        run_capture(
            owner
                .sandyard()
                .args(["model", "off", "--run", &early_run_id]),
        );
    assert_eq!(off_code, Some(0), "{off_out} {off_err}");

    let (code, _, early_err) = words(wait(early));
    assert_eq!(code, Some(0), "{early_err}");
    assert!(
        early_err.contains("was switched off during the start"),
        "start message after early off must report supervisor state:\n{early_err}"
    );
    assert!(
        !early_err.contains("serves qwen3-coder"),
        "start message after early off must not claim server serves requests:\n{early_err}"
    );
    let out = fs::read_to_string(owner.home("yard-early").join("out")).unwrap();
    assert!(
        out.contains("HTTP 502") || out.contains("HTTP 503"),
        "expected model request refused after early off:\n{out}"
    );
    assert!(out.contains("GUIDE_MODEL False"), "{out}");
    assert_eq!(server.heard.connections(), 0);
    let log = owner.paths().logs_dir.join(format!("{early_run_id}.jsonl"));
    let events = read_run_log(&log).unwrap().events;
    let off =
        |event: &&LogEvent| matches!(event, LogEvent::ModelOff { server, .. } if server == "home");
    assert_eq!(events.iter().filter(off).count(), 1, "{events:#?}");

    owner.nothing_is_left();
}

#[test]
fn publish_never_takes_a_named_model_server_port_even_while_down() {
    if !outside() {
        return;
    }
    let _alone = YARDS.lock().unwrap_or_else(|e| e.into_inner());
    let (dir, server) = server_beside();
    let model_port = server.address.port();
    let Some(owner) = Owner::new() else {
        return;
    };
    add_model_server(&owner, "home", &server, &["qwen3-coder", "small"], true);

    // Stop the model server so its port is completely free on the host.
    server.stop();
    drop(server);
    drop(dir);
    until("model server port is free on host", WAIT, || {
        TcpListener::bind(("127.0.0.1", model_port)).is_ok()
    });

    // Positive control outside Sandyard: the down model server's port is genuinely bindable.
    let probe = TcpListener::bind(("127.0.0.1", model_port)).unwrap();
    drop(probe);

    let spec = format!("{model_port}:3000");
    // 1. Preview refuses `-p MODEL_PORT:3000`.
    let (code, _, err) = run_capture(owner.sandyard().args([
        "run",
        "--dry-run",
        "-p",
        &spec,
        "--",
        "/usr/bin/true",
    ]));
    assert_ne!(code, Some(0), "{err}");
    assert!(err.contains("reserved for model server"), "{err}");

    // 2. Start refuses `-p MODEL_PORT:3000`.
    let (code, _, err) =
        run_capture(
            owner
                .sandyard()
                .args(["run", "-p", &spec, "--", "/usr/bin/true"]),
        );
    assert_ne!(code, Some(0), "{err}");
    assert!(err.contains("reserved for model server"), "{err}");

    // 3. Live `sandyard publish` on an ordinary running yard refuses `MODEL_PORT:3000`, while
    //    the neighbouring port succeeds.
    let running = owner
        .sandyard()
        .args([
            "run",
            "--yard",
            "pub-yard",
            "--",
            "/bin/sh",
            "-c",
            "touch /home/yard/up; while [ ! -e /home/yard/stop ]; do sleep 0.05; done",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let home = owner.home("pub-yard");
    until("pub-yard up", WAIT, || home.join("up").exists());

    let (code, _, err) = run_capture(
        owner
            .sandyard()
            .args(["publish", "--yard", "pub-yard", &spec]),
    );
    assert_ne!(code, Some(0), "{err}");
    assert!(err.contains("reserved for model server"), "{err}");

    // Another program can take the neighbour as soon as it is let go. Then another one is tried.
    let mut taken = vec![model_port];
    loop {
        let neighbour = helpers::servers::bind_non_ephemeral_loopback_excluding(&taken);
        let neighbour_port = neighbour.local_addr().unwrap().port();
        assert_ne!(neighbour_port, model_port);
        drop(neighbour);
        let neighbour_spec = format!("{neighbour_port}:3000");
        let (code, out, err) =
            run_capture(
                owner
                    .sandyard()
                    .args(["publish", "--yard", "pub-yard", &neighbour_spec]),
            );
        let busy = err.contains("Could not listen on") && err.contains("os error 98");
        if busy && taken.len() < 3 {
            taken.push(neighbour_port);
            continue;
        }
        assert_eq!(code, Some(0), "{err}");
        assert!(
            out.contains(&format!("127.0.0.1:{neighbour_port}")),
            "{out}"
        );
        break;
    }

    fs::write(home.join("stop"), "1").unwrap();
    let (code, _, err) = words(wait(running));
    assert_eq!(code, Some(0), "{err}");
    owner.nothing_is_left();
}

#[cfg(feature = "model-trial")]
#[test]
fn sandyard_task_shares_model_server_options_and_reaches_model() {
    if !outside() {
        return;
    }
    let _alone = YARDS.lock().unwrap_or_else(|e| e.into_inner());
    let (_dir, server) = server_beside();
    let Some(owner) = owner_with_passed(&server) else {
        return;
    };

    let (code, out, err) = run_capture(owner.sandyard().args([
        "task",
        "--time-limit",
        "60s",
        "--model-server",
        "home",
        "--model",
        "qwen3-coder",
        "--",
        "/bin/sh",
        "-c",
        "curl -sS --max-time 30 --data-binary @good.json \"$SANDYARD_MODEL_URL/v1/messages?beta=true\" > /home/yard/answer",
    ]));
    assert_eq!(code, Some(10), "{out} {err}");
    let report: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(report["end"], "without-commits", "{out}");
    assert_eq!(report["exit_code"], 0, "{out}");
    let answer = fs::read_to_string(owner.home("yard-1").join("answer")).unwrap();
    assert_eq!(answer, "{\"ok\":true}");
    assert_eq!(server.heard.connections(), 1);

    let run_id = owner.runs().pop().unwrap();
    let log = owner.paths().logs_dir.join(format!("{run_id}.jsonl"));
    let events = read_run_log(&log).unwrap().events;
    assert!(
        events.iter().any(|e| matches!(
            e,
            LogEvent::ModelUsed {
                outcome: ModelOutcome::Sent,
                ..
            }
        )),
        "{events:#?}"
    );
    owner.nothing_is_left();
}

#[cfg(feature = "model-trial")]
fn owner_with_passed(server: &Server) -> Option<Owner> {
    let owner = Owner::new()?;
    owner.rules("[shared]\nmemory = \"3940MiB\"\n");
    add_model_server(&owner, "home", server, &["qwen3-coder", "small"], true);
    commit_good_request(&owner);
    Some(owner)
}
