//! Owner model server list (`sandyard model`) and pinned TLS 1.3 verification.
//!
//! Proves:
//! 1. `sandyard model add/ls/rm` CLI, JSON schema, golden file, secret storage isolation under
//!    `SecretScope::ModelServer`, and expired-certificate display.
//! 2. Zero application bytes leave to a server with no certificate, another certificate (even with
//!    the same IP SAN/CN), the right certificate paired with another private key, another
//!    certificate signed by a pinned CA issuer, plain HTTP, TLS 1.2, or a server changed between
//!    two connections (including when the changed server keeps the same TLS 1.3 session ticket
//!    key). Controls pass before and after each case on `127.0.0.1` and in a second network
//!    namespace, with self-signed, CA-signed, and CA-marked (`CA:TRUE`) certificates.
//! 3. Zero TCP connections are opened to hostnames, `0.0.0.0`, `169.254.169.254`, `::ffff:...`,
//!    `fe80::`, public addresses, broadcast/network addresses, a tampered or changed list, a
//!    second named server, another port on the same address, or a neighbouring address.
//! 4. `src/address.rs` is byte-for-byte unchanged, and both the network filter and key routes
//!    still refuse this computer and private networks while accepting an allowed public server.

mod helpers;

use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use helpers::servers::{PUBLIC, private_network};
use rustls::crypto::ring::sign::any_supported_type;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::server::{ClientHello, ProducesTickets, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{HandshakeKind, ServerConfig, ServerConnection, StreamOwned};
use sandyard::address::{check_address, check_answer};
use sandyard::keys::run_key_add_scoped_with;
use sandyard::model::connect::{ModelConnector, connect_checked, connect_without_store_check};
use sandyard::model::{
    ModelPlace, ModelProgram, load_model_server, load_model_servers, models_dir_path,
    parse_model_address, read_model_server_key, read_model_server_key_for_server_with,
    run_model_add_with, run_model_add_with_hooks, run_model_ls_with,
    run_model_ls_with_missing_dir_hook, run_model_rm_with, run_model_rm_with_hook,
};
use sandyard::routes::{
    RouteSpec, hand_over, plan_project_routes, route_link, spawn_route_process,
};
use sandyard::secrets::{
    SecretScope, list_scoped, read_scoped, read_scoped_with_pin_hooks, remove_scoped,
    secret_exists_scoped, secrets_dir_path, store_scoped, store_scoped_with_creds_bin,
};
use sandyard::types::{
    AllowedServer, KeyBinding, Refusal, RefusalKind, Rules, RunId, SandyardPaths, YardId,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const PROGRAM: &str = env!("CARGO_BIN_EXE_sandyard");
const TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_MARKER: &[u8] =
    b"POST /v1/messages HTTP/1.1\r\nHost: model\r\nContent-Length: 14\r\n\r\nSANDYARD_PROBE";
const EXPECTED_ADDRESS_RS_SHA256: &str =
    "d10c76f68879ea10cea08645c404f5d9fd955ad6e3c9b5a7c037289cae5820d0";

// ---------------------------------------------------------------------------
// Certificate generation helpers (using /usr/bin/openssl, no external crates)
// ---------------------------------------------------------------------------

fn openssl(args: &[&str], dir: &Path) {
    let out = Command::new("/usr/bin/openssl")
        .env_clear()
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "openssl {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[derive(Clone)]
struct CertPair {
    pem_path: PathBuf,
    key_path: PathBuf,
}

/// Self-signed end-entity certificate (`CA:FALSE`) with `IP:<ip>` SAN.
fn make_self_signed_leaf(dir: &Path, name: &str, ip: &str) -> CertPair {
    let pem = format!("{name}.pem");
    let key = format!("{name}.key");
    openssl(
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            &format!("/CN={ip}"),
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-addext",
            "keyUsage=critical,digitalSignature,keyEncipherment",
            "-addext",
            "extendedKeyUsage=serverAuth",
            "-addext",
            &format!("subjectAltName=IP:{ip}"),
            "-days",
            "1",
            "-keyout",
            &key,
            "-out",
            &pem,
        ],
        dir,
    );
    CertPair {
        pem_path: dir.join(pem),
        key_path: dir.join(key),
    }
}

/// Self-signed certificate marked as a CA (`CA:TRUE`) that can both serve TLS and sign leaf certs.
fn make_ca_cert(dir: &Path, name: &str, ip: &str) -> CertPair {
    let pem = format!("{name}.pem");
    let key = format!("{name}.key");
    openssl(
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            &format!("/CN={ip}"),
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign,cRLSign",
            "-addext",
            "extendedKeyUsage=serverAuth",
            "-addext",
            &format!("subjectAltName=IP:{ip}"),
            "-days",
            "1",
            "-keyout",
            &key,
            "-out",
            &pem,
        ],
        dir,
    );
    CertPair {
        pem_path: dir.join(pem),
        key_path: dir.join(key),
    }
}

/// Leaf certificate (`CA:FALSE`) signed by `ca` with `IP:<ip>` SAN.
fn make_signed_leaf(dir: &Path, ca: &CertPair, name: &str, ip: &str) -> CertPair {
    let pem = format!("{name}.pem");
    let key = format!("{name}.key");
    let csr = format!("{name}.csr");
    let ext = format!("{name}.ext");
    openssl(
        &[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            &format!("/CN={ip}"),
            "-keyout",
            &key,
            "-out",
            &csr,
        ],
        dir,
    );
    fs::write(
        dir.join(&ext),
        format!(
            "basicConstraints=critical,CA:FALSE\n\
             keyUsage=critical,digitalSignature,keyEncipherment\n\
             extendedKeyUsage=serverAuth\n\
             subjectAltName=IP:{ip}\n"
        ),
    )
    .unwrap();
    openssl(
        &[
            "x509",
            "-req",
            "-in",
            &csr,
            "-CA",
            ca.pem_path.to_str().unwrap(),
            "-CAkey",
            ca.key_path.to_str().unwrap(),
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            &ext,
            "-out",
            &pem,
        ],
        dir,
    );
    CertPair {
        pem_path: dir.join(pem),
        key_path: dir.join(key),
    }
}

/// Expired certificate (`notAfter` in 2020) issued via a tiny local OpenSSL CA in `dir`.
fn make_expired_cert(dir: &Path, name: &str, ip: &str) -> CertPair {
    let ca_dir = dir.join(format!("{name}-ca-work"));
    fs::create_dir_all(ca_dir.join("newcerts")).unwrap();
    fs::write(ca_dir.join("index.txt"), "").unwrap();
    fs::write(ca_dir.join("serial"), "1000\n").unwrap();
    let ca = make_ca_cert(&ca_dir, "expca", ip);
    let key = format!("{name}.key");
    let csr = format!("{name}.csr");
    let pem = format!("{name}.pem");
    openssl(
        &[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            &format!("/CN={ip}"),
            "-keyout",
            &key,
            "-out",
            &csr,
        ],
        dir,
    );
    let conf = ca_dir.join("ca.cnf");
    fs::write(
        &conf,
        format!(
            "[ca]\ndefault_ca = CA_default\n\
             [CA_default]\n\
             dir = {}\n\
             database = $dir/index.txt\n\
             new_certs_dir = $dir/newcerts\n\
             serial = $dir/serial\n\
             certificate = {}\n\
             private_key = {}\n\
             default_md = sha256\n\
             policy = policy_any\n\
             x509_extensions = v3_leaf\n\
             [policy_any]\n\
             commonName = supplied\n\
             [v3_leaf]\n\
             basicConstraints = critical,CA:FALSE\n\
             keyUsage = critical,digitalSignature,keyEncipherment\n\
             extendedKeyUsage = serverAuth\n\
             subjectAltName = IP:{ip}\n",
            ca_dir.display(),
            ca.pem_path.display(),
            ca.key_path.display(),
        ),
    )
    .unwrap();
    openssl(
        &[
            "ca",
            "-batch",
            "-config",
            conf.to_str().unwrap(),
            "-startdate",
            "20200101000000Z",
            "-enddate",
            "20200102000000Z",
            "-in",
            &csr,
            "-out",
            &pem,
        ],
        dir,
    );
    CertPair {
        pem_path: dir.join(pem),
        key_path: dir.join(key),
    }
}

fn load_cert_der(path: &Path) -> CertificateDer<'static> {
    let bytes = fs::read(path).unwrap();
    CertificateDer::pem_slice_iter(&bytes)
        .next()
        .unwrap()
        .unwrap()
}

fn load_private_key(path: &Path) -> PrivateKeyDer<'static> {
    let bytes = fs::read(path).unwrap();
    PrivateKeyDer::from_pem_slice(&bytes).unwrap()
}

// ---------------------------------------------------------------------------
// Recording stand-in servers
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct FixedCertResolver(Arc<CertifiedKey>);

impl ResolvesServerCert for FixedCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

#[derive(Clone)]
enum ServerBehavior {
    /// Real TLS 1.3 server with optional shared session ticketer.
    Tls13 {
        cert: CertPair,
        ticketer: Option<Arc<dyn ProducesTickets>>,
    },
    /// Real TLS 1.3 server that presents `cert`'s certificate but signs `CertificateVerify` with
    /// `wrong_key`'s private key!
    Tls13RightCertWrongKey { cert: CertPair, wrong_key: CertPair },
    /// Real TLS 1.2-only server with the exact pinned certificate and its matching key.
    Tls12Only { cert: CertPair },
    /// Plain HTTP server (no TLS). Records whether any application request bytes arrived.
    PlainHttp,
    /// Accepts TCP and closes immediately without sending any certificate.
    NoCertClose,
    /// Replies to ClientHello with a TLS 1.3 ServerHello record and closes without sending a
    /// Certificate message.
    ServerHelloNoCert,
    /// Real TLS 1.3 server restricted to P-256 so the client must perform a HelloRetryRequest.
    Tls13P256Only { cert: CertPair },
}

#[derive(Debug, Clone)]
struct ConnLog {
    request_bytes_after_greeting: usize,
    handshake_kind: Option<HandshakeKind>,
    saw_psk_extension: bool,
    saw_early_data_extension: bool,
}

/// Inspects a TLS record containing a ClientHello for `pre_shared_key` (0x0029) and `early_data`
/// (0x002a) extensions. Returns `(saw_psk, saw_early_data)`.
fn inspect_client_hello_extensions(record: &[u8]) -> (bool, bool) {
    // TLS record header: type(1)=0x16, ver(2), len(2)
    if record.len() < 9 || record[0] != 0x16 {
        return (false, false);
    }
    let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    let body = &record[5..record.len().min(5 + rec_len)];
    // Handshake header: type(1)=0x01 (ClientHello), len(3)
    if body.len() < 4 || body[0] != 0x01 {
        return (false, false);
    }
    let mut i = 4 + 2 + 32; // version(2) + random(32)
    if i >= body.len() {
        return (false, false);
    }
    // session_id
    let sid_len = body[i] as usize;
    i += 1 + sid_len;
    if i + 2 > body.len() {
        return (false, false);
    }
    // cipher_suites
    let cs_len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
    i += 2 + cs_len;
    if i >= body.len() {
        return (false, false);
    }
    // compression_methods
    let comp_len = body[i] as usize;
    i += 1 + comp_len;
    if i + 2 > body.len() {
        return (false, false);
    }
    // extensions
    let ext_total = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
    i += 2;
    let end = (i + ext_total).min(body.len());
    let mut saw_psk = false;
    let mut saw_early_data = false;
    while i + 4 <= end {
        let ext_type = u16::from_be_bytes([body[i], body[i + 1]]);
        let ext_len = u16::from_be_bytes([body[i + 2], body[i + 3]]) as usize;
        i += 4;
        if ext_type == 0x0029 {
            saw_psk = true;
        } else if ext_type == 0x002a {
            saw_early_data = true;
        }
        i = i.saturating_add(ext_len);
    }
    (saw_psk, saw_early_data)
}

#[allow(deprecated)]
fn build_server_config(behavior: &ServerBehavior) -> Option<Arc<ServerConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    match behavior {
        ServerBehavior::Tls13 { cert, ticketer } => {
            let certs = vec![load_cert_der(&cert.pem_path)];
            let key = load_private_key(&cert.key_path);
            let mut cfg = ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap();
            cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            if let Some(t) = ticketer {
                cfg.ticketer = Arc::clone(t);
            }
            Some(Arc::new(cfg))
        }
        ServerBehavior::Tls13RightCertWrongKey { cert, wrong_key } => {
            let right_cert = load_cert_der(&cert.pem_path);
            let wrong_signing_key = any_supported_type(&load_private_key(&wrong_key.key_path))
                .expect("load wrong signing key");
            let mismatched = Arc::new(CertifiedKey::new(vec![right_cert], wrong_signing_key));
            let mut cfg = ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(FixedCertResolver(mismatched)));
            cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            Some(Arc::new(cfg))
        }
        ServerBehavior::Tls12Only { cert } => {
            let certs = vec![load_cert_der(&cert.pem_path)];
            let key = load_private_key(&cert.key_path);
            let mut cfg = ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS12])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap();
            cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            Some(Arc::new(cfg))
        }
        ServerBehavior::Tls13P256Only { cert } => {
            let mut p256_provider = rustls::crypto::ring::default_provider();
            p256_provider.kx_groups = vec![rustls::crypto::ring::kx_group::SECP256R1];
            let certs = vec![load_cert_der(&cert.pem_path)];
            let key = load_private_key(&cert.key_path);
            let mut cfg = ServerConfig::builder_with_provider(Arc::new(p256_provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap();
            cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            Some(Arc::new(cfg))
        }
        ServerBehavior::PlainHttp
        | ServerBehavior::NoCertClose
        | ServerBehavior::ServerHelloNoCert => None,
    }
}

struct RecordingServer {
    addr: SocketAddr,
    behavior: Arc<Mutex<ServerBehavior>>,
    logs: Arc<Mutex<Vec<ConnLog>>>,
    accepted: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl RecordingServer {
    fn from_listener(listener: TcpListener, initial: ServerBehavior) -> Self {
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let behavior = Arc::new(Mutex::new(initial));
        let logs = Arc::new(Mutex::new(Vec::new()));
        let accepted = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let b = Arc::clone(&behavior);
        let l = Arc::clone(&logs);
        let a = Arc::clone(&accepted);
        let s = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        a.fetch_add(1, Ordering::SeqCst);
                        let mode = b.lock().unwrap().clone();
                        let log = handle_recording_connection(stream, mode);
                        l.lock().unwrap().push(log);
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            behavior,
            logs,
            accepted,
            stop,
            handle: Some(handle),
        }
    }

    fn loopback(initial: ServerBehavior) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        Self::from_listener(listener, initial)
    }

    fn set_behavior(&self, next: ServerBehavior) {
        *self.behavior.lock().unwrap() = next;
    }

    fn take_logs(&self) -> Vec<ConnLog> {
        std::mem::take(&mut *self.logs.lock().unwrap())
    }

    fn wait_for_log(&self) -> ConnLog {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            let mut guard = self.logs.lock().unwrap();
            if !guard.is_empty() {
                return guard.remove(0);
            }
            drop(guard);
            assert!(
                Instant::now() < deadline,
                "timed out waiting for server log"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
}

impl Drop for RecordingServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_recording_connection(mut tcp: TcpStream, behavior: ServerBehavior) -> ConnLog {
    let _ = tcp.set_nonblocking(false);
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(2)));

    match behavior {
        ServerBehavior::NoCertClose => {
            let mut peek = [0u8; 4096];
            let n = tcp.read(&mut peek).unwrap_or(0);
            let contains_marker = peek[..n]
                .windows(b"SANDYARD_PROBE".len())
                .any(|w| w == b"SANDYARD_PROBE");
            drop(tcp);
            ConnLog {
                request_bytes_after_greeting: if contains_marker { n } else { 0 },
                handshake_kind: None,
                saw_psk_extension: false,
                saw_early_data_extension: false,
            }
        }
        ServerBehavior::ServerHelloNoCert => {
            // Read the ClientHello, send a syntactically malformed/unauthenticated ServerHello
            // followed by an empty EncryptedExtensions without any Certificate, and count any
            // subsequent bytes that arrive.
            let mut hello = [0u8; 4096];
            let n = tcp.read(&mut hello).unwrap_or(0);
            let (saw_psk, saw_early) = inspect_client_hello_extensions(&hello[..n]);
            // Minimal TLS 1.2 legacy-version record carrying an unexpected ServerHelloDone (0x0e)
            // handshake message — never presents a Certificate.
            let _ = tcp.write_all(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x0e, 0x00, 0x00, 0x00]);
            let _ = tcp.flush();
            let _ = tcp.set_read_timeout(Some(Duration::from_millis(150)));
            let mut trailing = Vec::new();
            let mut buf = [0u8; 4096];
            while let Ok(k) = tcp.read(&mut buf) {
                if k == 0 {
                    break;
                }
                trailing.extend_from_slice(&buf[..k]);
            }
            let leaked = trailing
                .windows(b"SANDYARD_PROBE".len())
                .any(|w| w == b"SANDYARD_PROBE");
            ConnLog {
                request_bytes_after_greeting: if leaked { trailing.len() } else { 0 },
                handshake_kind: None,
                saw_psk_extension: saw_psk,
                saw_early_data_extension: saw_early,
            }
        }
        ServerBehavior::PlainHttp => {
            // Read initial client bytes (a TLS client sends ClientHello, never plain HTTP).
            let mut buf = [0u8; 4096];
            let n = tcp.read(&mut buf).unwrap_or(0);
            // Send a plain HTTP response to provoke any broken plain-HTTP fallback.
            let _ = tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            let _ = tcp.flush();
            // Read any follow-up bytes.
            let mut extra = [0u8; 4096];
            let n2 = tcp.read(&mut extra).unwrap_or(0);
            let mut all = Vec::with_capacity(n + n2);
            all.extend_from_slice(&buf[..n]);
            all.extend_from_slice(&extra[..n2]);
            let leaked = all
                .windows(b"SANDYARD_PROBE".len())
                .any(|w| w == b"SANDYARD_PROBE")
                || all.windows(b"POST /v1/".len()).any(|w| w == b"POST /v1/");
            ConnLog {
                request_bytes_after_greeting: if leaked { all.len() } else { 0 },
                handshake_kind: None,
                saw_psk_extension: false,
                saw_early_data_extension: false,
            }
        }
        ref tls_behavior => {
            // Peek the ClientHello record so we can inspect extensions directly on the wire.
            let mut peek = [0u8; 4096];
            let peeked = tcp.peek(&mut peek).unwrap_or(0);
            let (saw_psk, saw_early) = inspect_client_hello_extensions(&peek[..peeked]);

            let cfg = build_server_config(tls_behavior).unwrap();
            let conn = ServerConnection::new(cfg).unwrap();
            let mut tls = StreamOwned::new(conn, tcp);
            while tls.conn.is_handshaking() {
                if tls.conn.complete_io(&mut tls.sock).is_err() {
                    // Drain any trailing bytes still sent by the client after the failed greeting
                    // so we prove empirically on the wire that zero request bytes arrived.
                    let _ = tls.sock.set_read_timeout(Some(Duration::from_millis(100)));
                    let mut trailing = Vec::new();
                    let mut buf = [0u8; 4096];
                    while let Ok(k) = tls.sock.read(&mut buf) {
                        if k == 0 {
                            break;
                        }
                        trailing.extend_from_slice(&buf[..k]);
                    }
                    let leaked = trailing
                        .windows(b"SANDYARD_PROBE".len())
                        .any(|w| w == b"SANDYARD_PROBE")
                        || trailing
                            .windows(b"POST /v1/".len())
                            .any(|w| w == b"POST /v1/");
                    return ConnLog {
                        request_bytes_after_greeting: if leaked { trailing.len() } else { 0 },
                        handshake_kind: tls.conn.handshake_kind(),
                        saw_psk_extension: saw_psk,
                        saw_early_data_extension: saw_early,
                    };
                }
            }
            let kind = tls.conn.handshake_kind();
            let mut req = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                match tls.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        req.extend_from_slice(&chunk[..n]);
                        if req.ends_with(b"SANDYARD_PROBE") || req.len() >= REQUEST_MARKER.len() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            if !req.is_empty() {
                let _ = tls.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
                let _ = tls.flush();
                tls.conn.send_close_notify();
                let _ = tls.conn.complete_io(&mut tls.sock);
            }
            ConnLog {
                request_bytes_after_greeting: req.len(),
                handshake_kind: kind,
                saw_psk_extension: saw_psk,
                saw_early_data_extension: saw_early,
            }
        }
    }
}

/// Counts TCP connections accepted on a socket where ZERO connections are permitted.
struct SilentListener {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl SilentListener {
    fn from_listener(listener: TcpListener) -> Self {
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let a = Arc::clone(&accepted);
        let s = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        a.fetch_add(1, Ordering::SeqCst);
                        drop(stream);
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            accepted,
            stop,
            handle: Some(handle),
        }
    }

    fn bind(addr: &str) -> Self {
        Self::from_listener(TcpListener::bind(addr).unwrap())
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
}

impl Drop for SilentListener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn add_model(paths: &SandyardPaths, name: &str, addr: SocketAddr, cert: &Path) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    run_model_add_with(
        paths,
        name,
        ModelProgram::LlamaServer,
        &addr.to_string(),
        cert,
        &["test-model".to_owned()],
        false,
        false,
        &mut io::empty(),
        &mut out,
        &mut err,
        Some(Path::new("/nonexistent/systemd-creds")),
    )
    .unwrap_or_else(|e| panic!("model add {name} failed: {}", e.message));
}

/// Connects via `connector`, writes `REQUEST_MARKER`, and returns the full response.
fn send_probe_via(connector: &ModelConnector) -> sandyard::types::SandyardResult<Vec<u8>> {
    let mut stream = connector.connect(TIMEOUT)?;
    stream.write_all(REQUEST_MARKER).unwrap();
    stream.flush().unwrap();
    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    Ok(resp)
}

fn invoke_cli(base: &Path, args: &[&str], stdin_bytes: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(PROGRAM);
    cmd.env_clear()
        .env("HOME", base)
        .env("XDG_CONFIG_HOME", base.join("config"))
        .env("XDG_DATA_HOME", base.join("share"))
        .env("XDG_STATE_HOME", base.join("state"))
        .env("XDG_RUNTIME_DIR", base.join("runtime"))
        .current_dir(base)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().unwrap();
    if let Some(bytes) = stdin_bytes {
        child.stdin.take().unwrap().write_all(bytes).unwrap();
    }
    child.wait_with_output().unwrap()
}

fn model_schema() -> jsonschema::Validator {
    let raw = fs::read("docs/schema/model.json").unwrap();
    jsonschema::validator_for(&serde_json::from_slice(&raw).unwrap()).unwrap()
}

fn check_schema_fields(schema: &jsonschema::Validator, root: &Value, path: &str) {
    let node = root.pointer(path).unwrap();
    if let Some(fields) = node.as_object() {
        for key in fields.keys() {
            let mut changed = root.clone();
            let map = changed.pointer_mut(path).unwrap().as_object_mut().unwrap();
            let old = map.remove(key).unwrap();
            assert!(!schema.is_valid(&changed), "removed {path}/{key}");
            changed.pointer_mut(path).unwrap()["renamed"] = old;
            assert!(!schema.is_valid(&changed), "renamed {path}/{key}");
            let mut changed = root.clone();
            changed.pointer_mut(path).unwrap()[key] = json!(1.5);
            assert!(!schema.is_valid(&changed), "retyped {path}/{key}");
            check_schema_fields(schema, root, &format!("{path}/{key}"));
        }
    } else if let Some(items) = node.as_array() {
        for i in 0..items.len() {
            check_schema_fields(schema, root, &format!("{path}/{i}"));
        }
    }
}

// ---------------------------------------------------------------------------
// Test 1: CLI add/ls/rm, JSON schema + golden, SecretScope::ModelServer, expiry
// ---------------------------------------------------------------------------

#[test]
fn model_cli_add_ls_rm_json_schema_and_golden() {
    // 1. Golden fixture matches docs/schema/model.json and rejects any field drift.
    let schema = model_schema();
    let golden = fs::read_to_string("docs/schema/model.golden.json").unwrap();
    let mut root: Value = serde_json::from_str(&golden).unwrap();
    assert!(schema.is_valid(&root), "golden fixture failed schema");
    check_schema_fields(&schema, &root, "");
    assert_eq!(
        root.as_object_mut().unwrap().remove("schema_version"),
        Some(json!(1))
    );
    assert_eq!(sandyard::json::to_line(&root).unwrap(), golden);

    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = tmp.path();
    let certs = base.join("certs");
    fs::create_dir_all(&certs).unwrap();
    let leaf = make_self_signed_leaf(&certs, "local", "127.0.0.1");
    let expired = make_expired_cert(&certs, "expired", "127.0.0.1");

    // 2. Empty listing (text + JSON).
    let ls_empty = invoke_cli(base, &["model", "ls"], None);
    assert!(ls_empty.status.success(), "{ls_empty:?}");
    assert_eq!(
        String::from_utf8_lossy(&ls_empty.stdout),
        "No model servers.\n"
    );
    let ls_empty_json = invoke_cli(base, &["model", "ls", "--json"], None);
    assert!(ls_empty_json.status.success());
    let empty_val: Value = serde_json::from_slice(&ls_empty_json.stdout).unwrap();
    assert!(schema.is_valid(&empty_val));
    assert_eq!(empty_val["data"]["servers"], json!([]));
    assert!(empty_val["error"].is_null());

    // 3. Add a server with --key over stdin and two --model IDs.
    let secret_marker = "model-secret-left-941-model-secret-right";
    let add = invoke_cli(
        base,
        &[
            "model",
            "add",
            "local",
            "--server",
            "llama-server",
            "--address",
            "127.0.0.1:8443",
            "--certificate",
            leaf.pem_path.to_str().unwrap(),
            "--model",
            "qwen2.5-coder",
            "--model",
            "Qwen/Qwen2.5-7B",
            "--key",
        ],
        Some(format!("{secret_marker}\n").as_bytes()),
    );
    assert!(
        add.status.success(),
        "add failed: {}",
        String::from_utf8_lossy(&add.stderr)
    );
    let add_out = String::from_utf8_lossy(&add.stdout);
    assert!(add_out.contains("Model server local saved."), "{add_out}");
    assert!(!add_out.contains(secret_marker));
    assert!(
        add_out.contains("Program:     llama-server (as you named it)"),
        "{add_out}"
    );

    // Secret lives in SecretScope::ModelServer, isolated from ApiKey and GitHubApp.
    let paths = SandyardPaths::with_base(base);
    let loaded = load_model_server(&paths, "local").unwrap();
    assert_eq!(loaded.name(), "local");
    assert_eq!(
        loaded.address(),
        "127.0.0.1:8443".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(loaded.place(), ModelPlace::ThisComputer);
    assert!(loaded.has_key());
    assert!(!loaded.certificate_expired());
    let local_slot = format!("local.{}", loaded.key_id().unwrap());
    assert!(secret_exists_scoped(&paths, SecretScope::ModelServer, &local_slot).unwrap());
    assert!(!secret_exists_scoped(&paths, SecretScope::ApiKey, "local").unwrap());
    assert!(!secret_exists_scoped(&paths, SecretScope::GitHubApp, "local").unwrap());
    // Store an ApiKey with the same name and verify no collision (works with both systemd-creds
    // on Ubuntu 26.04 and private 0600 files on Ubuntu 24.04).
    store_scoped(&paths, SecretScope::ApiKey, "local", b"api-side-key").unwrap();
    let model_key = read_model_server_key_for_server_with(&paths, &loaded, None)
        .unwrap()
        .unwrap();
    assert_eq!(model_key.as_bytes(), secret_marker.as_bytes());
    assert_eq!(
        read_scoped(&paths, SecretScope::ApiKey, "local")
            .unwrap()
            .as_bytes(),
        b"api-side-key"
    );

    // 4. Add a second server with an expired certificate: allowed, and expiry is shown!
    let add_exp = invoke_cli(
        base,
        &[
            "model",
            "add",
            "old-cert",
            "--server",
            "llama-server",
            "--address",
            "10.0.0.5:8443",
            "--certificate",
            expired.pem_path.to_str().unwrap(),
            "--model",
            "llama-3",
        ],
        None,
    );
    assert!(
        add_exp.status.success(),
        "expired cert should be accepted and shown: {}",
        String::from_utf8_lossy(&add_exp.stderr)
    );
    let exp_out = String::from_utf8_lossy(&add_exp.stdout);
    assert!(exp_out.contains("(expired)"), "{exp_out}");
    assert!(exp_out.contains("2020-01-02T00:00:00Z"), "{exp_out}");

    // 5. `model ls` and `model ls --json` agree, validate against schema, and never leak the key.
    let ls_text = invoke_cli(base, &["model", "ls"], None);
    let ls_json = invoke_cli(base, &["model", "ls", "--json"], None);
    assert!(ls_text.status.success() && ls_json.status.success());
    let text_str = String::from_utf8_lossy(&ls_text.stdout);
    let json_str = String::from_utf8_lossy(&ls_json.stdout);
    assert!(!text_str.contains(secret_marker) && !json_str.contains(secret_marker));
    assert!(text_str.contains("(expired)"), "{text_str}");
    assert!(
        text_str.contains("Program:     llama-server (as you named it)"),
        "{text_str}"
    );
    let val: Value = serde_json::from_str(&json_str).unwrap();
    assert!(schema.is_valid(&val), "{val}");
    assert_eq!(val["data"]["servers"][0]["name"], "local");
    assert_eq!(val["data"]["servers"][0]["state"], "ready");
    assert_eq!(val["data"]["servers"][0]["program"], "llama-server");
    assert_eq!(val["data"]["servers"][0]["has_key"], true);
    assert_eq!(val["data"]["servers"][0]["place"], "this-computer");
    assert_eq!(
        val["data"]["servers"][0]["models"],
        json!(["qwen2.5-coder", "Qwen/Qwen2.5-7B"])
    );
    assert_eq!(val["data"]["servers"][0]["certificate_expired"], false);
    assert_eq!(val["data"]["servers"][1]["name"], "old-cert");
    assert_eq!(val["data"]["servers"][1]["place"], "private-network");
    assert_eq!(val["data"]["servers"][1]["certificate_expired"], true);
    assert_eq!(val["data"]["servers"][1]["has_key"], false);

    // 6. Reject a PEM chain (>1 cert), garbage PEM, bad names, duplicate models.
    let chain_path = certs.join("chain.pem");
    let mut chain_bytes = fs::read(&leaf.pem_path).unwrap();
    chain_bytes.extend_from_slice(&fs::read(&expired.pem_path).unwrap());
    fs::write(&chain_path, chain_bytes).unwrap();
    let bad_chain = invoke_cli(
        base,
        &[
            "model",
            "add",
            "chain",
            "--server",
            "llama-server",
            "--address",
            "127.0.0.1:8443",
            "--certificate",
            chain_path.to_str().unwrap(),
            "--model",
            "m1",
        ],
        None,
    );
    assert!(!bad_chain.status.success());
    assert!(
        String::from_utf8_lossy(&bad_chain.stderr).contains("more than one certificate"),
        "{}",
        String::from_utf8_lossy(&bad_chain.stderr)
    );

    let bad_dup = invoke_cli(
        base,
        &[
            "model",
            "add",
            "dup",
            "--server",
            "llama-server",
            "--address",
            "127.0.0.1:8443",
            "--certificate",
            leaf.pem_path.to_str().unwrap(),
            "--model",
            "m1",
            "--model",
            "m1",
        ],
        None,
    );
    assert!(!bad_dup.status.success());

    // 7. Missing-key and orphan-key states are surfaced cleanly in `model ls --json`.
    remove_scoped(&paths, SecretScope::ModelServer, &local_slot).unwrap();
    store_scoped(&paths, SecretScope::ModelServer, "orphan", b"orphan-secret").unwrap();
    let ls_states = invoke_cli(base, &["model", "ls", "--json"], None);
    assert!(ls_states.status.success());
    let st_val: Value = serde_json::from_slice(&ls_states.stdout).unwrap();
    assert!(schema.is_valid(&st_val), "{st_val}");
    assert_eq!(st_val["data"]["servers"][0]["name"], "local");
    assert_eq!(st_val["data"]["servers"][0]["state"], "missing-key");
    assert_eq!(st_val["data"]["servers"][2]["name"], "orphan");
    assert_eq!(st_val["data"]["servers"][2]["state"], "orphan-key");
    assert!(
        invoke_cli(base, &["model", "rm", "orphan"], None)
            .status
            .success()
    );
    assert!(!secret_exists_scoped(&paths, SecretScope::ModelServer, "orphan").unwrap());

    // Re-add key for `local`, then replace without `--key` to verify old model-server secret is
    // removed while `ApiKey` "local" stays intact.
    assert!(
        invoke_cli(
            base,
            &[
                "model",
                "add",
                "local",
                "--server",
                "llama-server",
                "--address",
                "127.0.0.1:8443",
                "--certificate",
                leaf.pem_path.to_str().unwrap(),
                "--model",
                "qwen2.5-coder",
                "--key",
            ],
            Some(b"second-secret\n"),
        )
        .status
        .success()
    );
    let replace = invoke_cli(
        base,
        &[
            "model",
            "add",
            "local",
            "--server",
            "llama-server",
            "--address",
            "127.0.0.1:8444",
            "--certificate",
            leaf.pem_path.to_str().unwrap(),
            "--model",
            "qwen2.5-coder",
        ],
        None,
    );
    assert!(replace.status.success());
    assert!(
        list_scoped(&paths, SecretScope::ModelServer)
            .unwrap()
            .is_empty()
    );
    assert!(secret_exists_scoped(&paths, SecretScope::ApiKey, "local").unwrap());

    // 8. Ordinary `model rm` starting with BOTH record and key together removes both, leaving
    //    `ApiKey` "local" intact; removing a missing server refuses.
    assert!(
        invoke_cli(
            base,
            &[
                "model",
                "add",
                "local",
                "--server",
                "llama-server",
                "--address",
                "127.0.0.1:8444",
                "--certificate",
                leaf.pem_path.to_str().unwrap(),
                "--model",
                "qwen2.5-coder",
                "--key",
            ],
            Some(b"third-secret\n"),
        )
        .status
        .success()
    );
    let loaded_third = load_model_server(&paths, "local").unwrap();
    let third_slot = format!("local.{}", loaded_third.key_id().unwrap());
    assert!(secret_exists_scoped(&paths, SecretScope::ModelServer, &third_slot).unwrap());
    let rm = invoke_cli(base, &["model", "rm", "local"], None);
    assert!(rm.status.success());
    assert!(load_model_server(&paths, "local").is_err());
    assert!(
        list_scoped(&paths, SecretScope::ModelServer)
            .unwrap()
            .is_empty()
    );
    let rm_again = invoke_cli(base, &["model", "rm", "local"], None);
    assert!(!rm_again.status.success());
    assert!(secret_exists_scoped(&paths, SecretScope::ApiKey, "local").unwrap());

    // 9. Missing HOME reports refusal in JSON envelope matching plain text.
    let plain_no_home = Command::new(PROGRAM)
        .env_clear()
        .args(["model", "ls"])
        .output()
        .unwrap();
    let json_no_home = Command::new(PROGRAM)
        .env_clear()
        .args(["model", "ls", "--json"])
        .output()
        .unwrap();
    assert_eq!(plain_no_home.status, json_no_home.status);
    assert_eq!(plain_no_home.stderr, json_no_home.stderr);
    let err_val: Value = serde_json::from_slice(&json_no_home.stdout).unwrap();
    assert!(schema.is_valid(&err_val), "{err_val}");
    assert!(!err_val["error"].is_null());

    // 10. Expired pinned certificate still works over TLS 1.3 (end date is only shown).
    let exp_server = RecordingServer::loopback(ServerBehavior::Tls13 {
        cert: expired.clone(),
        ticketer: None,
    });
    add_model(&paths, "exp-live", exp_server.addr, &expired.pem_path);
    let loaded_exp = load_model_server(&paths, "exp-live").unwrap();
    assert!(loaded_exp.certificate_expired());
    let conn = ModelConnector::new(loaded_exp).unwrap();
    let resp = send_probe_via(&conn).expect("expired pinned cert must still connect");
    assert!(resp.ends_with(b"ok"));
    let log = exp_server.wait_for_log();
    assert_eq!(log.request_bytes_after_greeting, REQUEST_MARKER.len());
}

// ---------------------------------------------------------------------------
// Test 2: No byte of a request goes to any unverified server
// ---------------------------------------------------------------------------

#[test]
fn no_byte_of_a_request_goes_to_an_unverified_server() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let paths = SandyardPaths::with_base(tmp.path());
    let certs = tmp.path().join("certs");
    fs::create_dir_all(&certs).unwrap();

    // Three control cert kinds (all for 127.0.0.1):
    //   1. Self-signed leaf (CA:FALSE)
    //   2. Marked as an issuer (CA:TRUE)
    //   3. Leaf signed by that issuer CA
    let self_signed = make_self_signed_leaf(&certs, "self", "127.0.0.1");
    let issuer_ca = make_ca_cert(&certs, "issuer", "127.0.0.1");
    let issued_leaf = make_signed_leaf(&certs, &issuer_ca, "issued", "127.0.0.1");
    let other_same_ip = make_self_signed_leaf(&certs, "other-same-ip", "127.0.0.1");
    let second_issued_leaf = make_signed_leaf(&certs, &issuer_ca, "issued2", "127.0.0.1");

    // Reusable TLS 1.3 session ticketer shared across server swaps to prove session resumption is
    // strictly disabled (if resumption were allowed, Connection 2 to a switched server with the
    // same ticketer would skip CertificateVerify and send request bytes!).
    let shared_ticketer = rustls::crypto::ring::Ticketer::new().unwrap();

    let server = RecordingServer::loopback(ServerBehavior::Tls13 {
        cert: self_signed.clone(),
        ticketer: Some(Arc::clone(&shared_ticketer)),
    });

    // Helper: run positive control on `127.0.0.1` for all three certificate kinds.
    let assert_all_three_controls = |label: &str| {
        for (name, pair) in [
            ("ctrl-self", &self_signed),
            ("ctrl-issued", &issued_leaf),
            ("ctrl-ca", &issuer_ca),
        ] {
            server.set_behavior(ServerBehavior::Tls13 {
                cert: pair.clone(),
                ticketer: Some(Arc::clone(&shared_ticketer)),
            });
            server.take_logs();
            add_model(&paths, name, server.addr, &pair.pem_path);
            let model = load_model_server(&paths, name).unwrap();
            let connector = ModelConnector::new(model).unwrap();
            let resp = send_probe_via(&connector)
                .unwrap_or_else(|e| panic!("control {label}/{name} failed: {}", e.message));
            assert!(resp.ends_with(b"ok"), "control {label}/{name}: {resp:?}");
            let log = server.wait_for_log();
            assert_eq!(
                log.request_bytes_after_greeting,
                REQUEST_MARKER.len(),
                "control {label}/{name}"
            );
            assert_eq!(log.handshake_kind, Some(HandshakeKind::Full));
            assert!(!log.saw_psk_extension);
            assert!(!log.saw_early_data_extension);
        }
    };

    // Positive controls BEFORE every failure case.
    assert_all_three_controls("before");

    // Pin `self_signed` for the main attack matrix.
    add_model(&paths, "pinned-self", server.addr, &self_signed.pem_path);
    let pinned_self = load_model_server(&paths, "pinned-self").unwrap();
    let connector = ModelConnector::new(pinned_self).unwrap();

    // Helper: prove the SAME loopback endpoint works with the pinned cert before and after EACH
    // wrong-server case.
    let assert_same_endpoint_control = |label: &str, conn: &ModelConnector, pair: &CertPair| {
        server.set_behavior(ServerBehavior::Tls13 {
            cert: pair.clone(),
            ticketer: Some(Arc::clone(&shared_ticketer)),
        });
        server.take_logs();
        let resp = send_probe_via(conn)
            .unwrap_or_else(|e| panic!("control {label} failed: {}", e.message));
        assert!(resp.ends_with(b"ok"), "control {label}: {resp:?}");
        let log = server.wait_for_log();
        assert_eq!(
            log.request_bytes_after_greeting,
            REQUEST_MARKER.len(),
            "control {label}"
        );
        assert_eq!(log.handshake_kind, Some(HandshakeKind::Full));
        assert!(!log.saw_psk_extension);
        assert!(!log.saw_early_data_extension);
    };

    // Case 1a: No certificate (server closes immediately), with before/after control on same server.
    assert_same_endpoint_control("before-case1a", &connector, &self_signed);
    server.set_behavior(ServerBehavior::NoCertClose);
    server.take_logs();
    let err = send_probe_via(&connector).unwrap_err();
    assert_eq!(err.kind, RefusalKind::NetworkBlocked);
    assert!(
        err.message.contains("TLS 1.3 greeting") && err.message.contains("no request bytes"),
        "unexpected no-cert-close error: {}",
        err.message
    );
    let log = server.wait_for_log();
    assert_eq!(
        log.request_bytes_after_greeting, 0,
        "bytes leaked to server with no certificate"
    );
    assert_same_endpoint_control("after-case1a", &connector, &self_signed);

    // Case 1b: Server greets without presenting any certificate.
    server.set_behavior(ServerBehavior::ServerHelloNoCert);
    server.take_logs();
    let err = send_probe_via(&connector).unwrap_err();
    assert_eq!(err.kind, RefusalKind::NetworkBlocked);
    assert!(
        err.message.contains("no valid TLS 1.3 certificate")
            || err.message.contains("did not speak TLS 1.3"),
        "unexpected server-hello-no-cert error: {}",
        err.message
    );
    let log = server.wait_for_log();
    assert_eq!(
        log.request_bytes_after_greeting, 0,
        "bytes leaked to server that greeted without a certificate"
    );
    assert_same_endpoint_control("after-case1b", &connector, &self_signed);

    // Case 2: Another certificate (even with the exact same CN and IP SAN 127.0.0.1!).
    server.set_behavior(ServerBehavior::Tls13 {
        cert: other_same_ip.clone(),
        ticketer: None,
    });
    server.take_logs();
    let err = send_probe_via(&connector).unwrap_err();
    assert_eq!(err.kind, RefusalKind::NetworkBlocked);
    assert!(
        err.message
            .contains("shows another certificate than the pinned one"),
        "expected pinned-cert mismatch message, got: {}",
        err.message
    );
    let hint = err.hint.as_deref().unwrap_or("");
    assert!(
        hint.contains("openssl x509") && hint.contains("sandyard model add pinned-self"),
        "expected fingerprint/update hint, got: {hint}"
    );
    let log = server.wait_for_log();
    assert_eq!(
        log.request_bytes_after_greeting, 0,
        "bytes leaked to server with another certificate"
    );
    assert_same_endpoint_control("after-case2", &connector, &self_signed);

    // Case 3: THE RIGHT CERTIFICATE WITH ANOTHER PRIVATE KEY!
    server.set_behavior(ServerBehavior::Tls13RightCertWrongKey {
        cert: self_signed.clone(),
        wrong_key: other_same_ip.clone(),
    });
    server.take_logs();
    let err = send_probe_via(&connector).unwrap_err();
    assert_eq!(err.kind, RefusalKind::NetworkBlocked);
    assert!(
        err.message.contains("failed the TLS 1.3 signature check")
            && err.message.contains("wrong private key"),
        "expected BadSignature failure (proving the pinned cert was presented and failed on signature), got: {}",
        err.message
    );
    let log = server.wait_for_log();
    assert_eq!(
        log.request_bytes_after_greeting, 0,
        "bytes leaked to server presenting the right cert with a wrong private key"
    );
    assert_same_endpoint_control("after-case3", &connector, &self_signed);

    // Case 4: Another certificate that the pinned issuer CA has signed!
    // Pin `issuer_ca` (CA:TRUE), prove control before, then present `second_issued_leaf` (validly
    // signed by `issuer_ca`, same IP SAN `127.0.0.1`), then prove control after on the same server.
    add_model(&paths, "pinned-ca", server.addr, &issuer_ca.pem_path);
    let pinned_ca = load_model_server(&paths, "pinned-ca").unwrap();
    let ca_connector = ModelConnector::new(pinned_ca).unwrap();
    assert_same_endpoint_control("before-case4", &ca_connector, &issuer_ca);
    server.set_behavior(ServerBehavior::Tls13 {
        cert: second_issued_leaf.clone(),
        ticketer: None,
    });
    server.take_logs();
    let err = send_probe_via(&ca_connector).unwrap_err();
    assert_eq!(err.kind, RefusalKind::NetworkBlocked);
    assert!(
        err.message
            .contains("shows another certificate than the pinned one"),
        "expected pinned-cert mismatch for CA-signed leaf, got: {}",
        err.message
    );
    let log = server.wait_for_log();
    assert_eq!(
        log.request_bytes_after_greeting, 0,
        "bytes leaked to a leaf certificate signed by the pinned issuer"
    );
    assert_same_endpoint_control("after-case4", &ca_connector, &issuer_ca);

    // Case 5: Plain HTTP server (no TLS).
    assert_same_endpoint_control("before-case5", &connector, &self_signed);
    server.set_behavior(ServerBehavior::PlainHttp);
    server.take_logs();
    let err = send_probe_via(&connector).unwrap_err();
    assert_eq!(err.kind, RefusalKind::NetworkBlocked);
    assert!(
        err.message.contains("did not speak TLS 1.3"),
        "expected plain-HTTP protocol refusal, got: {}",
        err.message
    );
    let log = server.wait_for_log();
    assert_eq!(
        log.request_bytes_after_greeting, 0,
        "request bytes leaked to plain HTTP server"
    );
    assert_same_endpoint_control("after-case5", &connector, &self_signed);

    // Case 6: TLS 1.2-only server (even with the EXACT pinned certificate and its real key!).
    server.set_behavior(ServerBehavior::Tls12Only {
        cert: self_signed.clone(),
    });
    server.take_logs();
    let err = send_probe_via(&connector).unwrap_err();
    assert_eq!(err.kind, RefusalKind::NetworkBlocked);
    assert!(
        err.message.contains("does not speak TLS 1.3"),
        "expected TLS 1.2 PeerIncompatible refusal, got: {}",
        err.message
    );
    let log = server.wait_for_log();
    assert_eq!(
        log.request_bytes_after_greeting, 0,
        "request bytes leaked to TLS 1.2-only server"
    );
    assert_same_endpoint_control("after-case6", &connector, &self_signed);

    // Case 7: Server changed between two connections on the SAME ModelConnector, INCLUDING when
    // the second server shares the exact same TLS 1.3 session ticket key (proving no session
    // resumption!).
    server.set_behavior(ServerBehavior::Tls13 {
        cert: self_signed.clone(),
        ticketer: Some(Arc::clone(&shared_ticketer)),
    });
    server.take_logs();
    // Connection 1 succeeds and reads until EOF (receiving any NewSessionTicket from server).
    let resp1 = send_probe_via(&connector).expect("connection 1 to right server");
    assert!(resp1.ends_with(b"ok"));
    let log1 = server.wait_for_log();
    assert_eq!(log1.request_bytes_after_greeting, REQUEST_MARKER.len());
    assert_eq!(log1.handshake_kind, Some(HandshakeKind::Full));

    // Connection 2 to the SAME right server must ALSO be a full handshake with no PSK extension.
    let resp2 = send_probe_via(&connector).expect("connection 2 to right server");
    assert!(resp2.ends_with(b"ok"));
    let log2 = server.wait_for_log();
    assert_eq!(log2.request_bytes_after_greeting, REQUEST_MARKER.len());
    assert_eq!(
        log2.handshake_kind,
        Some(HandshakeKind::Full),
        "connection 2 must not resume a TLS 1.3 session"
    );
    assert!(
        !log2.saw_psk_extension && !log2.saw_early_data_extension,
        "client sent PSK or early_data extension on connection 2"
    );

    // Now swap the server to a DIFFERENT cert+key while keeping the SAME session ticketer!
    server.set_behavior(ServerBehavior::Tls13 {
        cert: other_same_ip.clone(),
        ticketer: Some(Arc::clone(&shared_ticketer)),
    });
    let err = send_probe_via(&connector).unwrap_err();
    assert_eq!(err.kind, RefusalKind::NetworkBlocked);
    assert!(
        err.message
            .contains("shows another certificate than the pinned one"),
        "expected pinned-cert mismatch on switched server, got: {}",
        err.message
    );
    let log3 = server.wait_for_log();
    assert_eq!(
        log3.request_bytes_after_greeting, 0,
        "bytes leaked to changed server between two connections"
    );
    assert!(
        !log3.saw_psk_extension && !log3.saw_early_data_extension,
        "client offered session resumption to changed server"
    );

    // Also swap to right-cert + wrong-key immediately after a good connection.
    server.set_behavior(ServerBehavior::Tls13 {
        cert: self_signed.clone(),
        ticketer: Some(Arc::clone(&shared_ticketer)),
    });
    assert!(send_probe_via(&connector).unwrap().ends_with(b"ok"));
    let _ = server.wait_for_log();
    server.set_behavior(ServerBehavior::Tls13RightCertWrongKey {
        cert: self_signed.clone(),
        wrong_key: other_same_ip.clone(),
    });
    let err = send_probe_via(&connector).unwrap_err();
    assert!(
        err.message.contains("failed the TLS 1.3 signature check"),
        "{}",
        err.message
    );
    let log4 = server.wait_for_log();
    assert_eq!(log4.request_bytes_after_greeting, 0);

    // Positive control: a right server supporting only P-256 (requiring HelloRetryRequest) works!
    server.set_behavior(ServerBehavior::Tls13P256Only {
        cert: self_signed.clone(),
    });
    server.take_logs();
    let resp_hrr = send_probe_via(&connector).expect("HelloRetryRequest (P-256-only) must succeed");
    assert!(resp_hrr.ends_with(b"ok"));
    let log_hrr = server.wait_for_log();
    assert_eq!(log_hrr.request_bytes_after_greeting, REQUEST_MARKER.len());
    assert_eq!(
        log_hrr.handshake_kind,
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );

    // Positive controls AFTER every failure case.
    assert_all_three_controls("after");
}

// ---------------------------------------------------------------------------
// Test 3: No connection at all to forbidden addresses, changed list, or other ports/hosts
// ---------------------------------------------------------------------------

#[test]
fn no_connection_at_all_to_forbidden_or_other_addresses() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let paths = SandyardPaths::with_base(tmp.path());
    let certs = tmp.path().join("certs");
    fs::create_dir_all(&certs).unwrap();
    let cert_a = make_self_signed_leaf(&certs, "a", "127.0.0.1");
    let cert_b = make_self_signed_leaf(&certs, "b", "127.0.0.1");

    // 1. Forbidden addresses are refused before any connection can ever be attempted.
    for bad in [
        "localhost:8443",
        "model.local:8443",
        "example.com:443",
        "127.0.0.1.nip.io:8443",
        "https://127.0.0.1:8443",
        "0.0.0.0:8443",
        "[::]:8443",
        "169.254.169.254:443",
        "[::ffff:169.254.169.254]:443",
        "[::ffff:127.0.0.1]:8443",
        "[::ffff:10.0.0.1]:8443",
        "[fe80::1]:8443",
        "[fe80::]:8443",
        "1.1.1.1:443",
        "8.8.8.8:443",
        "51.15.20.30:443",
        "[2606:4700:4700::1111]:443",
        "100.100.100.200:443",
        "[fd00:ec2::254]:443",
        "255.255.255.255:8443",
        "127.255.255.255:8443",
        "10.255.255.255:8443",
        "172.31.255.255:8443",
        "192.168.255.255:8443",
        "100.127.255.255:8443",
        "127.0.0.1:0",
    ] {
        let err = parse_model_address(bad).unwrap_err();
        assert_eq!(
            err.kind,
            RefusalKind::InvalidRules,
            "expected refusal for {bad}"
        );
        let mut out = Vec::new();
        let mut err_buf = Vec::new();
        let add_err = run_model_add_with(
            &paths,
            "bad",
            ModelProgram::LlamaServer,
            bad,
            &cert_a.pem_path,
            &["m".to_owned()],
            false,
            false,
            &mut io::empty(),
            &mut out,
            &mut err_buf,
            None,
        )
        .unwrap_err();
        assert_eq!(
            add_err.kind,
            RefusalKind::InvalidRules,
            "add accepted {bad}"
        );
    }

    // 2. Primary server + second named server + other port on same IP + neighbouring IP 127.0.0.2.
    let primary = RecordingServer::loopback(ServerBehavior::Tls13 {
        cert: cert_a.clone(),
        ticketer: None,
    });
    let second_named = SilentListener::bind("127.0.0.1:0");
    let other_port = SilentListener::bind("127.0.0.1:0");
    let neighbour_ip = SilentListener::bind(&format!("127.0.0.2:{}", primary.addr.port()));

    add_model(&paths, "first", primary.addr, &cert_a.pem_path);
    add_model(&paths, "second", second_named.addr, &cert_b.pem_path);

    // Connect using `first` — only `primary` receives a connection; all others receive ZERO.
    let first = load_model_server(&paths, "first").unwrap();
    let connector = ModelConnector::new(first.clone()).unwrap();
    let resp = send_probe_via(&connector).unwrap();
    assert!(resp.ends_with(b"ok"));
    assert_eq!(primary.accepted(), 1);
    assert_eq!(
        second_named.accepted(),
        0,
        "connected to second named server"
    );
    assert_eq!(
        other_port.accepted(),
        0,
        "connected to another port on 127.0.0.1"
    );
    assert_eq!(
        neighbour_ip.accepted(),
        0,
        "connected to neighbouring address 127.0.0.2"
    );

    // 3. A changed / tampered list opens ZERO connections.
    let models_dir = models_dir_path(&paths).unwrap();
    let first_file = models_dir.join("first.json");
    let original_bytes = fs::read(&first_file).unwrap();

    // 3a. Tamper the stored JSON to point to a forbidden address, hostname, wrong digest, or
    //     unknown field -> `load_model_server` refuses before any connection can happen.
    for mutate in [
        Box::new(|v: &mut Value| v["address"] = json!("1.1.1.1:443")) as Box<dyn Fn(&mut Value)>,
        Box::new(|v: &mut Value| v["address"] = json!("169.254.169.254:443")),
        Box::new(|v: &mut Value| {
            v["address"] = json!(format!("localhost:{}", other_port.addr.port()))
        }),
        Box::new(|v: &mut Value| v["address"] = json!("[::ffff:127.0.0.1]:8443")),
        Box::new(|v: &mut Value| v["address"] = json!("0.0.0.0:8443")),
        Box::new(|v: &mut Value| v["address"] = json!("255.255.255.255:8443")),
        Box::new(|v: &mut Value| v["certificate_sha256"] = json!("0".repeat(64))),
        Box::new(|v: &mut Value| v["name"] = json!("second")),
        Box::new(|v: &mut Value| v["extra_field"] = json!(true)),
    ] {
        let mut v: Value = serde_json::from_slice(&original_bytes).unwrap();
        mutate(&mut v);
        fs::write(&first_file, serde_json::to_vec(&v).unwrap()).unwrap();
        fs::set_permissions(&first_file, fs::Permissions::from_mode(0o600)).unwrap();
        let err = load_model_server(&paths, "first").unwrap_err();
        assert_eq!(
            err.kind,
            RefusalKind::InvalidRules,
            "tampered record loaded: {v}"
        );
    }

    // 3b. Tamper permissions (0644) or replace with a symlink -> refused!
    fs::write(&first_file, &original_bytes).unwrap();
    fs::set_permissions(&first_file, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(load_model_server(&paths, "first").is_err());

    let decoy = tmp.path().join("decoy.json");
    fs::write(&decoy, &original_bytes).unwrap();
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o600)).unwrap();
    fs::remove_file(&first_file).unwrap();
    symlink(&decoy, &first_file).unwrap();
    assert!(load_model_server(&paths, "first").is_err());

    // Restore valid record.
    fs::remove_file(&first_file).unwrap();
    fs::write(&first_file, &original_bytes).unwrap();
    fs::set_permissions(&first_file, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(load_model_server(&paths, "first").is_ok());

    // 3c. Change the owner's list via `model add` to point `first` at `other_port` after `first`
    //     was already loaded: `connect_checked` refuses BEFORE opening any TCP socket (0 new
    //     connections on both `primary` and `other_port`), and `connector.connect` never touches
    //     `other_port`.
    let primary_before = primary.accepted();
    add_model(&paths, "first", other_port.addr, &cert_a.pem_path);
    let err = connect_checked(&paths, &first, TIMEOUT).unwrap_err();
    assert_eq!(err.kind, RefusalKind::InvalidRules);
    assert_eq!(primary.accepted(), primary_before);
    assert_eq!(
        other_port.accepted(),
        0,
        "connect_checked opened other_port"
    );

    // Remove `first` from the list -> `connect_checked` also refuses with 0 connections.
    run_model_rm_with(&paths, "first", &mut Vec::new()).unwrap();
    assert!(connect_checked(&paths, &first, TIMEOUT).is_err());
    assert_eq!(primary.accepted(), primary_before);
    assert_eq!(second_named.accepted(), 0);
    assert_eq!(other_port.accepted(), 0);
    assert_eq!(neighbour_ip.accepted(), 0);
}

// ---------------------------------------------------------------------------
// Test 4: Second-machine control (second network namespace) + src/address.rs unchanged +
//         filter and key route still refuse local/private and accept allowed public server
// ---------------------------------------------------------------------------

#[test]
fn control_on_second_machine_and_filter_and_key_route_unchanged() {
    // 1. Prove src/address.rs is byte-for-byte unchanged.
    let actual_sha = format!("{:x}", Sha256::digest(include_bytes!("../src/address.rs")));
    assert_eq!(
        actual_sha, EXPECTED_ADDRESS_RS_SHA256,
        "src/address.rs must not be changed"
    );

    // 2. General address check still refuses this computer and private/Tailscale/metadata ranges
    //    and accepts public addresses.
    for refused_ip in [
        "127.0.0.1",
        "::1",
        "10.77.0.2",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.77.2",
        "fd77::2",
        "169.254.169.254",
    ] {
        let ip: IpAddr = refused_ip.parse().unwrap();
        assert_eq!(
            check_address(ip, &[], &[]).unwrap_err().kind,
            RefusalKind::AddressRefused,
            "address::check_address unexpectedly accepted {refused_ip}"
        );
    }
    for public_ip in [PUBLIC, "1.1.1.1", "2606:4700:4700::1111"] {
        let ip: IpAddr = public_ip.parse().unwrap();
        check_address(ip, &[], &[]).unwrap();
        let out = check_answer("shop.example", 443, &[ip], &[], &[]).unwrap();
        assert_eq!(out, vec![SocketAddr::new(ip, 443)]);
    }

    // 3. Second network namespace ("second machine") control + live filter & key route check.
    private_network(|net| {
        // Add Tailscale (100.64.77.2), neighbouring private (10.77.0.3), and metadata
        // (169.254.169.254) addresses in the second network namespace (`outside`).
        net.outside(|| {
            for args in [
                ["addr", "add", "100.64.77.2/32", "dev", "lo"].as_slice(),
                ["addr", "add", "10.77.0.3/24", "dev", "v1"].as_slice(),
                ["addr", "add", "169.254.169.254/32", "dev", "lo"].as_slice(),
            ] {
                let status = Command::new("ip").args(args).status().unwrap();
                assert!(status.success(), "ip {args:?}");
            }
        });

        // Inside `private_network`'s private mount namespace (running as UID 0), mount a private
        // tmpfs on `/mnt` so ancestor ownership checks see UID 0 without touching host `/mnt`.
        helpers::servers::checked(Command::new("mount").args([
            "-t",
            "tmpfs",
            "-o",
            "size=16M,mode=0755",
            "tmpfs",
            "/mnt",
        ]));
        let priv_tmp = tempfile::tempdir_in("/mnt").expect("tempdir in private tmpfs");
        let paths = SandyardPaths::with_base(priv_tmp.path());
        let certs = priv_tmp.path().join("certs");
        fs::create_dir_all(&certs).unwrap();

        // Certificates for second-machine private IPv4 (10.77.0.2), ULA IPv6 (fd77::2),
        // and Tailscale (100.64.77.2).
        let remote_self = make_self_signed_leaf(&certs, "rem-self", "10.77.0.2");
        let remote_ca = make_ca_cert(&certs, "rem-ca", "10.77.0.2");
        let remote_issued = make_signed_leaf(&certs, &remote_ca, "rem-issued", "10.77.0.2");
        let remote_other = make_self_signed_leaf(&certs, "rem-other", "10.77.0.2");
        let remote_v6 = make_self_signed_leaf(&certs, "rem-v6", "fd77::2");
        let remote_ts = make_self_signed_leaf(&certs, "rem-ts", "100.64.77.2");

        // Start recording servers inside the second network namespace (`outside`).
        let remote_v4_server = RecordingServer::from_listener(
            net.outside(|| TcpListener::bind("10.77.0.2:8443").unwrap()),
            ServerBehavior::Tls13 {
                cert: remote_self.clone(),
                ticketer: None,
            },
        );
        let remote_v6_server = RecordingServer::from_listener(
            net.outside(|| TcpListener::bind("[fd77::2]:8443").unwrap()),
            ServerBehavior::Tls13 {
                cert: remote_v6.clone(),
                ticketer: None,
            },
        );
        let remote_ts_server = RecordingServer::from_listener(
            net.outside(|| TcpListener::bind("100.64.77.2:8443").unwrap()),
            ServerBehavior::Tls13 {
                cert: remote_ts.clone(),
                ticketer: None,
            },
        );

        // Silent listeners in `outside` that MUST NEVER receive any model-connector connection:
        // neighbouring private IP, another port on 10.77.0.2, public IP, and cloud metadata IP.
        let silent_neighbour = SilentListener::from_listener(
            net.outside(|| TcpListener::bind("10.77.0.3:8443").unwrap()),
        );
        let silent_other_port = SilentListener::from_listener(
            net.outside(|| TcpListener::bind("10.77.0.2:8444").unwrap()),
        );
        let silent_public = SilentListener::from_listener(
            net.outside(|| TcpListener::bind(format!("{PUBLIC}:8443")).unwrap()),
        );
        let silent_metadata = SilentListener::from_listener(
            net.outside(|| TcpListener::bind("169.254.169.254:8443").unwrap()),
        );

        // Control on second machine: self-signed, issuer-signed, and issuer-marked certs all pass!
        for (name, pair) in [
            ("rem-self", &remote_self),
            ("rem-issued", &remote_issued),
            ("rem-ca", &remote_ca),
        ] {
            remote_v4_server.set_behavior(ServerBehavior::Tls13 {
                cert: pair.clone(),
                ticketer: None,
            });
            remote_v4_server.take_logs();
            add_model(&paths, name, remote_v4_server.addr, &pair.pem_path);
            let m = load_model_server(&paths, name).unwrap();
            assert_eq!(m.place(), ModelPlace::PrivateNetwork);
            let c = ModelConnector::new(m).unwrap();
            let resp = send_probe_via(&c).unwrap_or_else(|e| panic!("{name}: {}", e.message));
            assert!(resp.ends_with(b"ok"));
            assert_eq!(
                remote_v4_server.wait_for_log().request_bytes_after_greeting,
                REQUEST_MARKER.len()
            );
        }

        // On the SAME second-machine IPv4 endpoint (`10.77.0.2:8443`), run a working control
        // BEFORE and AFTER each wrong-server case (no cert, wrong cert, right cert + wrong key,
        // plain HTTP, TLS 1.2).
        let rem_self_model = load_model_server(&paths, "rem-self").unwrap();
        let rem_self_conn = ModelConnector::new(rem_self_model).unwrap();
        let assert_remote_v4_control = |label: &str| {
            remote_v4_server.set_behavior(ServerBehavior::Tls13 {
                cert: remote_self.clone(),
                ticketer: None,
            });
            remote_v4_server.take_logs();
            let resp = send_probe_via(&rem_self_conn)
                .unwrap_or_else(|e| panic!("remote control {label}: {}", e.message));
            assert!(resp.ends_with(b"ok"), "remote control {label}: {resp:?}");
            assert_eq!(
                remote_v4_server.wait_for_log().request_bytes_after_greeting,
                REQUEST_MARKER.len(),
                "remote control {label}"
            );
        };
        assert_remote_v4_control("before-wrong-cases");
        for (label, behavior, expected_msg) in [
            (
                "no-cert",
                ServerBehavior::ServerHelloNoCert,
                "no valid TLS 1.3 certificate",
            ),
            (
                "other-cert",
                ServerBehavior::Tls13 {
                    cert: remote_other.clone(),
                    ticketer: None,
                },
                "shows another certificate than the pinned one",
            ),
            (
                "wrong-key",
                ServerBehavior::Tls13RightCertWrongKey {
                    cert: remote_self.clone(),
                    wrong_key: remote_other.clone(),
                },
                "failed the TLS 1.3 signature check",
            ),
            (
                "plain-http",
                ServerBehavior::PlainHttp,
                "did not speak TLS 1.3",
            ),
            (
                "tls12-only",
                ServerBehavior::Tls12Only {
                    cert: remote_self.clone(),
                },
                "does not speak TLS 1.3",
            ),
        ] {
            remote_v4_server.set_behavior(behavior);
            remote_v4_server.take_logs();
            let err = send_probe_via(&rem_self_conn).unwrap_err();
            assert_eq!(err.kind, RefusalKind::NetworkBlocked, "remote {label}");
            assert!(
                err.message.contains(expected_msg),
                "remote {label}: expected `{expected_msg}`, got `{}`",
                err.message
            );
            assert_eq!(
                remote_v4_server.wait_for_log().request_bytes_after_greeting,
                0,
                "remote {label} leaked request bytes"
            );
            assert_remote_v4_control(&format!("after-{label}"));
        }

        // Control on second machine over IPv6 ULA (`fc00::/7`) and Tailscale (`100.64/10`), each
        // with before/after working controls around a wrong-key refusal on the SAME endpoint.
        add_model(&paths, "rem-v6", remote_v6_server.addr, &remote_v6.pem_path);
        let m_v6 = load_model_server(&paths, "rem-v6").unwrap();
        assert_eq!(m_v6.place(), ModelPlace::PrivateNetwork);
        let c_v6 = ModelConnector::new(m_v6).unwrap();
        assert!(send_probe_via(&c_v6).unwrap().ends_with(b"ok"));
        assert_eq!(
            remote_v6_server.wait_for_log().request_bytes_after_greeting,
            REQUEST_MARKER.len()
        );
        remote_v6_server.set_behavior(ServerBehavior::Tls13RightCertWrongKey {
            cert: remote_v6.clone(),
            wrong_key: remote_other.clone(),
        });
        remote_v6_server.take_logs();
        let err_v6 = send_probe_via(&c_v6).unwrap_err();
        assert!(
            err_v6
                .message
                .contains("failed the TLS 1.3 signature check")
        );
        assert_eq!(
            remote_v6_server.wait_for_log().request_bytes_after_greeting,
            0
        );
        remote_v6_server.set_behavior(ServerBehavior::Tls13 {
            cert: remote_v6.clone(),
            ticketer: None,
        });
        remote_v6_server.take_logs();
        assert!(send_probe_via(&c_v6).unwrap().ends_with(b"ok"));
        assert_eq!(
            remote_v6_server.wait_for_log().request_bytes_after_greeting,
            REQUEST_MARKER.len()
        );

        add_model(&paths, "rem-ts", remote_ts_server.addr, &remote_ts.pem_path);
        let m_ts = load_model_server(&paths, "rem-ts").unwrap();
        assert_eq!(m_ts.place(), ModelPlace::Tailscale);
        let c_ts = ModelConnector::new(m_ts).unwrap();
        assert!(send_probe_via(&c_ts).unwrap().ends_with(b"ok"));
        assert_eq!(
            remote_ts_server.wait_for_log().request_bytes_after_greeting,
            REQUEST_MARKER.len()
        );
        remote_ts_server.set_behavior(ServerBehavior::Tls13RightCertWrongKey {
            cert: remote_ts.clone(),
            wrong_key: remote_other.clone(),
        });
        remote_ts_server.take_logs();
        let err_ts = send_probe_via(&c_ts).unwrap_err();
        assert!(
            err_ts
                .message
                .contains("failed the TLS 1.3 signature check")
        );
        assert_eq!(
            remote_ts_server.wait_for_log().request_bytes_after_greeting,
            0
        );
        remote_ts_server.set_behavior(ServerBehavior::Tls13 {
            cert: remote_ts.clone(),
            ticketer: None,
        });
        remote_ts_server.take_logs();
        assert!(send_probe_via(&c_ts).unwrap().ends_with(b"ok"));
        assert_eq!(
            remote_ts_server.wait_for_log().request_bytes_after_greeting,
            REQUEST_MARKER.len()
        );

        // Verify none of the forbidden / neighbouring listeners received a single connection.
        assert_eq!(silent_neighbour.accepted(), 0);
        assert_eq!(silent_other_port.accepted(), 0);
        assert_eq!(silent_public.accepted(), 0);
        assert_eq!(silent_metadata.accepted(), 0);

        // 4. Filter still refuses this computer and private/Tailscale networks, and accepts an
        //    allowed public server (`shop.example` -> `51.15.20.30:443`).
        net.name("local.example", &["127.0.0.1"]);
        net.name("private.example", &["10.77.0.2"]);
        net.name("tailscale.example", &["100.64.77.2"]);
        net.name("shop.example", &[PUBLIC]);

        let local_443 = SilentListener::bind("127.0.0.1:443");
        let priv_443 = SilentListener::from_listener(
            net.outside(|| TcpListener::bind("10.77.0.2:443").unwrap()),
        );
        let ts_443 = SilentListener::from_listener(
            net.outside(|| TcpListener::bind("100.64.77.2:443").unwrap()),
        );
        let (shop_ca, shop_key) = helpers::servers::certificate(net.files.path(), "shop.example");
        let mut tls_cmd = Command::new("openssl");
        tls_cmd
            .args([
                "s_server",
                "-www",
                "-accept",
                &format!("{PUBLIC}:443"),
                "-cert",
            ])
            .arg(&shop_key);
        let _shop_tls = net.program_outside(tls_cmd, PUBLIC, 443);

        let filter = net.filter(&[
            ("local.example", 443),
            ("private.example", 443),
            ("tailscale.example", 443),
            ("shop.example", 443),
        ]);

        // Allowed public server succeeds through the filter.
        let ok_page = filter.yard.output(
            Command::new("curl")
                .args(["-sS", "--max-time", "10", "https://shop.example/", "-x"])
                .arg(format!("http://{}", filter.door))
                .args(["--proxy-header", "User-Agent:"])
                .args(["--proxy-header", "Proxy-Connection:", "--cacert"])
                .arg(&shop_ca),
        );
        assert!(ok_page.status.success(), "{ok_page:?}");

        // Loopback, private, and Tailscale names are refused by the filter with 0 TCP connections.
        for host in ["local.example", "private.example", "tailscale.example"] {
            let blocked = filter.yard.output(
                Command::new("curl")
                    .args(["-sS", "--max-time", "5", &format!("https://{host}/"), "-x"])
                    .arg(format!("http://{}", filter.door))
                    .args(["--proxy-header", "User-Agent:"])
                    .args(["--proxy-header", "Proxy-Connection:"]),
            );
            assert!(!blocked.status.success(), "filter allowed {host}");
        }
        assert_eq!(local_443.accepted(), 0, "filter reached 127.0.0.1:443");
        assert_eq!(priv_443.accepted(), 0, "filter reached 10.77.0.2:443");
        assert_eq!(ts_443.accepted(), 0, "filter reached 100.64.77.2:443");
        drop(filter);

        // 5. Key routes still refuse this computer and private networks and still connect to an
        //    allowed public server!
        let repo = priv_tmp.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        let git = |args: &[&str]| {
            let st = helpers::git::git_command(&repo)
                .args([
                    "-c",
                    "user.name=Tester",
                    "-c",
                    "user.email=test@example.invalid",
                ])
                .args(args)
                .status()
                .unwrap();
            assert!(st.success(), "git {args:?}");
        };
        git(&["init", "-q", "--template=", "-b", "main"]);
        git(&["commit", "--allow-empty", "-qm", "init"]);

        let kr_paths = SandyardPaths::with_base(&priv_tmp.path().join("kr-home"));
        drop(
            sandyard::upgrade::before(&kr_paths, sandyard::upgrade::Operation::Credentials)
                .unwrap(),
        );
        let nowhere = Path::new("/nonexistent/systemd-creds");

        // Adding a key directly bound to an IP literal is refused.
        let ip_binding = KeyBinding {
            name: "badip".into(),
            host: "127.0.0.1".into(),
            port: 443,
            header: "x-api-key".into(),
            methods: vec!["POST".into()],
            paths: vec!["/v1/".into()],
        };
        assert!(
            run_key_add_scoped_with(
                &kr_paths,
                &ip_binding,
                std::slice::from_ref(&repo),
                false,
                &mut &b"key-val\n"[..],
                &mut Vec::new(),
                &mut Vec::new(),
                Some(nowhere),
                None,
            )
            .is_err()
        );

        // Bind keys to `local.example` (127.0.0.1), `private.example` (10.77.0.2), and
        // `shop.example` (51.15.20.30).
        for (name, host) in [
            ("klocal", "local.example"),
            ("kpriv", "private.example"),
            ("kpub", "shop.example"),
        ] {
            let binding = KeyBinding {
                name: name.into(),
                host: host.into(),
                port: 443,
                header: "x-api-key".into(),
                methods: vec!["POST".into()],
                paths: vec!["/v1/".into()],
            };
            run_key_add_scoped_with(
                &kr_paths,
                &binding,
                std::slice::from_ref(&repo),
                false,
                &mut &b"test-secret-key\n"[..],
                &mut Vec::new(),
                &mut Vec::new(),
                Some(nowhere),
                None,
            )
            .unwrap();
        }

        let project = sandyard::yards::identify_project(&repo).unwrap();
        let rules = Rules {
            allowed_servers: vec![
                AllowedServer {
                    host: "local.example".into(),
                    port: 443,
                },
                AllowedServer {
                    host: "private.example".into(),
                    port: 443,
                },
                AllowedServer {
                    host: "shop.example".into(),
                    port: 443,
                },
            ],
            ..Rules::default()
        };
        let plan = plan_project_routes(
            &kr_paths,
            &project,
            &YardId::new("yard-1").unwrap(),
            &rules,
            None,
            &[],
        )
        .unwrap();
        assert_eq!(plan.routes.len(), 3);

        // Start a fresh counting TLS listener on PUBLIC:8444? No, `kpub` is bound to port 443,
        // and `_shop_tls` is already listening on PUBLIC:443! Better: swap `_shop_tls` for a
        // SilentListener-like counter on PUBLIC:443 (or keep `_shop_tls` and observe `key-tls`
        // proving it connected to PUBLIC:443!). Even stronger: drop `_shop_tls` and put a
        // counter on PUBLIC:443 so we assert BOTH `key-tls` AND `accepted == 1`!
        drop(_shop_tls);
        let pub_443 = RecordingServer::from_listener(
            net.outside(|| TcpListener::bind(format!("{PUBLIC}:443")).unwrap()),
            ServerBehavior::Tls13 {
                cert: remote_self.clone(),
                ticketer: None,
            },
        );

        let (filters_end, routes_end) = route_link().unwrap();
        let (_event_reader, event_writer) = io::pipe().unwrap();
        let spec = RouteSpec {
            run_id: RunId::new("20261225-000000-m201").unwrap(),
            routes: plan.routes.clone(),
        };
        let _route_proc =
            spawn_route_process(Path::new(PROGRAM), &spec, routes_end, event_writer.into())
                .unwrap();
        let link = UnixStream::from(filters_end);

        let send_key_route = |route_name: &str, placeholder: &str| -> String {
            let (mut yard_end, filter_end) = UnixStream::pair().unwrap();
            yard_end.set_read_timeout(Some(TIMEOUT)).unwrap();
            hand_over(&link, route_name, &filter_end).unwrap();
            drop(filter_end);
            let req = format!(
                "POST /v1/messages HTTP/1.1\r\nHost: {route_name}\r\n\
                 x-api-key: {placeholder}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            );
            yard_end.write_all(req.as_bytes()).unwrap();
            yard_end.flush().unwrap();
            let mut resp = String::new();
            let _ = yard_end.read_to_string(&mut resp);
            resp
        };

        for route in &plan.routes {
            let sandyard::routes::RouteKind::Key { placeholder, .. } = &route.kind else {
                continue;
            };
            let resp = send_key_route(&route.name, placeholder.as_str());
            if route.name.starts_with("kpub.") {
                // Public address PASSED address check and reached PUBLIC:443 (failing only CA
                // trust against system roots -> `key-tls`, NOT `key-server`).
                assert!(
                    resp.contains("key-tls"),
                    "key route to allowed public server should pass address check: {resp}"
                );
            } else {
                // Loopback and private addresses are REFUSED by address check (`key-server`)
                // before any TCP connection is opened!
                assert!(
                    resp.contains("key-server"),
                    "key route to {} must be refused with key-server: {resp}",
                    route.name
                );
            }
        }
        assert_eq!(
            local_443.accepted(),
            0,
            "key route connected to 127.0.0.1:443"
        );
        assert_eq!(
            priv_443.accepted(),
            0,
            "key route connected to 10.77.0.2:443"
        );
        assert!(
            pub_443.accepted() >= 1,
            "key route did not reach allowed public server {PUBLIC}:443"
        );
    });
}

// ---------------------------------------------------------------------------
// Test 5: Bound key envelope, rollback on failed write, kill safety, proved-stream key read
// ---------------------------------------------------------------------------

fn add_model_with_key(
    paths: &SandyardPaths,
    name: &str,
    addr: &str,
    cert: &Path,
    models: &[&str],
    key: Option<&str>,
) -> sandyard::types::SandyardResult<()> {
    let input = key.map(|k| format!("{k}\n")).unwrap_or_default();
    let models: Vec<String> = models.iter().map(|s| (*s).to_owned()).collect();
    run_model_add_with(
        paths,
        name,
        ModelProgram::LlamaServer,
        addr,
        cert,
        &models,
        key.is_some(),
        false,
        &mut input.as_bytes(),
        &mut Vec::new(),
        &mut Vec::new(),
        None,
    )
}

#[test]
fn key_binding_rollback_and_proved_stream_read() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let paths = SandyardPaths::with_base(tmp.path());
    let certs = tmp.path().join("certs");
    fs::create_dir_all(&certs).unwrap();
    let cert_a = make_self_signed_leaf(&certs, "a", "127.0.0.1");
    let cert_b = make_self_signed_leaf(&certs, "b", "10.0.0.9");

    let server_a = RecordingServer::loopback(ServerBehavior::Tls13 {
        cert: cert_a.clone(),
        ticketer: None,
    });
    let addr_a = server_a.addr.to_string();

    // 1. Add server A with `key-of-a` via CLI (initializing the store), prove connection, and read
    //    key via the proved stream.
    let add_a = invoke_cli(
        tmp.path(),
        &[
            "model",
            "add",
            "s",
            "--server",
            "llama-server",
            "--address",
            &addr_a,
            "--certificate",
            cert_a.pem_path.to_str().unwrap(),
            "--model",
            "m1",
            "--key",
        ],
        Some(b"key-of-a\n"),
    );
    assert!(
        add_a.status.success(),
        "{}",
        String::from_utf8_lossy(&add_a.stderr)
    );
    let old = load_model_server(&paths, "s").unwrap();
    let proved_a = connect_checked(&paths, &old, TIMEOUT).unwrap();
    let got_a = read_model_server_key(&paths, &proved_a).unwrap().unwrap();
    assert_eq!(got_a.as_bytes(), b"key-of-a");
    assert_eq!(
        proved_a.read_key(&paths).unwrap().unwrap().as_bytes(),
        b"key-of-a"
    );

    // 2. Replace `s` with server B (`10.0.0.9:8443`, cert B, `key-of-b`).
    //    The earlier loaded/proved server A must NEVER receive `key-of-b`, and old slot is cleaned!
    let old_slot = format!("s.{}", old.key_id().unwrap());
    add_model_with_key(
        &paths,
        "s",
        "10.0.0.9:8443",
        &cert_b.pem_path,
        &["m1"],
        Some("key-of-b"),
    )
    .unwrap();
    assert!(!secret_exists_scoped(&paths, SecretScope::ModelServer, &old_slot).unwrap());
    let err = proved_a.read_key(&paths).unwrap_err();
    assert_eq!(err.kind, RefusalKind::InvalidRules);
    assert!(
        err.message
            .contains("changed in the owner's list after the greeting")
            && err.message.contains("stored key was withheld"),
        "{}",
        err.message
    );
    let conn_err = connect_checked(&paths, &old, TIMEOUT).unwrap_err();
    assert!(
        conn_err.message.contains("no connection was allowed"),
        "{}",
        conn_err.message
    );

    // 3. Defense-in-depth envelope check: even if someone overwrites `s`'s active secret slot
    //    with another server's bound envelope, `decode_bound_key` STILL refuses!
    let server_b = load_model_server(&paths, "s").unwrap();
    let b_slot = format!("s.{}", server_b.key_id().unwrap());
    let b_envelope = read_scoped(&paths, SecretScope::ModelServer, &b_slot).unwrap();
    add_model_with_key(
        &paths,
        "s",
        &addr_a,
        &cert_a.pem_path,
        &["m1"],
        Some("key-of-a"),
    )
    .unwrap();
    let server_a_loaded = load_model_server(&paths, "s").unwrap();
    let a_slot = format!("s.{}", server_a_loaded.key_id().unwrap());
    store_scoped(
        &paths,
        SecretScope::ModelServer,
        &a_slot,
        b_envelope.as_bytes(),
    )
    .unwrap();
    let env_err =
        read_model_server_key_for_server_with(&paths, &server_a_loaded, None).unwrap_err();
    assert_eq!(env_err.kind, RefusalKind::InvalidRules);
    assert!(
        env_err.message.contains("does not match the saved record"),
        "{}",
        env_err.message
    );
    assert!(
        env_err
            .hint
            .as_deref()
            .unwrap_or("")
            .contains("Repeat `sandyard model add s"),
        "{:?}",
        env_err.hint
    );

    // 4. Every step of a save (stopped there or disk full there) leaves EITHER the old complete
    //    pair OR the new complete pair — never half — and the next command works!
    add_model_with_key(
        &paths,
        "s",
        &addr_a,
        &cert_a.pem_path,
        &["m1"],
        Some("key-of-a"),
    )
    .unwrap();
    let base_srv = load_model_server(&paths, "s").unwrap();
    let base_slot = format!("s.{}", base_srv.key_id().unwrap());

    // 4a. Failure / disk full BEFORE secret rename (after staging secret `.tmp`, before rename)
    //     AND stopped leaving a `.model-server.s.<mark>.tmp`: old `m1` + `key-of-a` stays whole
    //     and `ready`, staging `.tmp` is cleaned, and no stray secret slot remains.
    let pre_secret_err = run_model_add_with_hooks(
        &paths,
        "s",
        ModelProgram::LlamaServer,
        &addr_a,
        &cert_a.pem_path,
        &["m2".to_owned()],
        true,
        &mut b"key-before-rename\n".as_slice(),
        &mut Vec::new(),
        &mut Vec::new(),
        None,
        Some(Box::new(|| {
            Err(io::Error::other("simulated ENOSPC before secret rename"))
        })),
        None,
        None,
    )
    .unwrap_err();
    assert!(
        pre_secret_err
            .message
            .contains("simulated ENOSPC before secret rename"),
        "{}",
        pre_secret_err.message
    );
    let stopped_tmp = secrets_dir_path(&paths)
        .unwrap()
        .join(".model-server.s.11111111111111111111111111111111.tmp");
    fs::write(&stopped_tmp, b"partial-secret").unwrap();
    fs::set_permissions(&stopped_tmp, fs::Permissions::from_mode(0o600)).unwrap();
    let after_pre = load_model_server(&paths, "s").unwrap();
    assert_eq!(after_pre.models(), &["m1"]);
    assert_eq!(after_pre.key_id(), base_srv.key_id());
    assert_eq!(
        read_model_server_key_for_server_with(&paths, &after_pre, None)
            .unwrap()
            .unwrap()
            .as_bytes(),
        b"key-of-a"
    );

    // 4b. Failure / disk full BEFORE record rename (blocked `.s.json.tmp`):
    //     old `m1` + `key-of-a` stays untouched, new uncommitted slot is cleaned, `ls` is `ready`.
    let blocker = models_dir_path(&paths).unwrap().join(".s.json.tmp");
    fs::create_dir(&blocker).unwrap();
    assert!(
        add_model_with_key(
            &paths,
            "s",
            "10.0.0.9:8443",
            &cert_b.pem_path,
            &["m2"],
            Some("key-of-b"),
        )
        .is_err()
    );
    fs::remove_dir(&blocker).unwrap();

    let after_fail = load_model_server(&paths, "s").unwrap();
    assert_eq!(after_fail.address(), server_a.addr);
    assert_eq!(after_fail.models(), &["m1"]);
    assert_eq!(after_fail.key_id(), base_srv.key_id());
    assert_eq!(
        list_scoped(&paths, SecretScope::ModelServer).unwrap(),
        vec![base_slot.clone()]
    );
    let proved_after = connect_checked(&paths, &after_fail, TIMEOUT).unwrap();
    assert_eq!(
        proved_after.read_key(&paths).unwrap().unwrap().as_bytes(),
        b"key-of-a"
    );

    // 4c. Failure INSIDE secret commit AFTER secret rename on the SAME endpoint (simulating full
    //     disk writing `.backend` or syncing `secrets/`): old `m1` + `key-of-a` was NEVER touched
    //     and remains whole and `ready`, even without any rollback of the old key!
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let post_secret_err = run_model_add_with_hooks(
        &paths,
        "s",
        ModelProgram::LlamaServer,
        &addr_a,
        &cert_a.pem_path,
        &["m2".to_owned()],
        true,
        &mut b"key-of-a-v2\n".as_slice(),
        &mut out_buf,
        &mut err_buf,
        None,
        None,
        Some(Box::new(|| {
            Err(Refusal::new(
                RefusalKind::InternalError,
                "simulated post-rename secret sync failure",
            ))
        })),
        None,
    )
    .unwrap_err();
    assert!(
        post_secret_err
            .message
            .contains("simulated post-rename secret sync failure"),
        "{}",
        post_secret_err.message
    );
    let after_same_ep_fail = load_model_server(&paths, "s").unwrap();
    assert_eq!(after_same_ep_fail.models(), &["m1"]);
    assert_eq!(after_same_ep_fail.key_id(), base_srv.key_id());
    assert_eq!(
        read_model_server_key_for_server_with(&paths, &after_same_ep_fail, None)
            .unwrap()
            .unwrap()
            .as_bytes(),
        b"key-of-a"
    );

    // 4d. STOP right after secret rename (before record rename) leaves an unused new key slot
    //     alongside the old pair: the old `m1` + `key-of-a` pair STILL works (`ready`!), `ls`
    //     names the leftover, and the next `add` cleans both leftovers and `.tmp` automatically.
    let leftover_slot = "s.0123456789abcdef0123456789abcdef";
    store_scoped(&paths, SecretScope::ModelServer, leftover_slot, b"unused").unwrap();
    let ls_left = invoke_cli(tmp.path(), &["model", "ls"], None);
    assert!(ls_left.status.success());
    let left_text = String::from_utf8_lossy(&ls_left.stdout);
    assert!(left_text.contains("s  [ready]"), "{left_text}");
    assert!(left_text.contains("Leftover:"), "{left_text}");
    assert_eq!(
        read_model_server_key_for_server_with(&paths, &after_same_ep_fail, None)
            .unwrap()
            .unwrap()
            .as_bytes(),
        b"key-of-a"
    );

    // 4e. STOP / failure AFTER record rename (before directory sync / old-key cleanup):
    //     the NEW `m2` + `key-of-a-v3` pair is already whole and `ready`, old keys are harmless
    //     leftovers, and the next `add` cleans every leftover and `.tmp`!
    let mut out_buf2 = Vec::new();
    let mut err_buf2 = Vec::new();
    let post_rec_err = run_model_add_with_hooks(
        &paths,
        "s",
        ModelProgram::LlamaServer,
        &addr_a,
        &cert_a.pem_path,
        &["m2".to_owned()],
        true,
        &mut b"key-of-a-v3\n".as_slice(),
        &mut out_buf2,
        &mut err_buf2,
        None,
        None,
        None,
        Some(Box::new(|| {
            Err(Refusal::new(
                RefusalKind::InternalError,
                "simulated post-record-rename sync error",
            ))
        })),
    )
    .unwrap_err();
    assert!(
        post_rec_err
            .message
            .contains("simulated post-record-rename sync error"),
        "{}",
        post_rec_err.message
    );
    assert!(
        post_rec_err.message.contains("already visible"),
        "post-rename sync failure must state change is visible: {}",
        post_rec_err.message
    );
    assert!(
        post_rec_err.message.contains("may be lost at a power cut"),
        "post-rename sync failure must warn about power cut: {}",
        post_rec_err.message
    );
    assert!(
        post_rec_err
            .hint
            .as_deref()
            .unwrap_or("")
            .contains("sandyard model ls"),
        "{:?}",
        post_rec_err.hint
    );
    let loaded_v3 = load_model_server(&paths, "s").unwrap();
    assert_eq!(loaded_v3.models(), &["m2"]);
    assert_eq!(
        read_model_server_key_for_server_with(&paths, &loaded_v3, None)
            .unwrap()
            .unwrap()
            .as_bytes(),
        b"key-of-a-v3"
    );
    // Next `add` succeeds and cleans every earlier leftover slot and `.tmp`.
    add_model_with_key(
        &paths,
        "s",
        &addr_a,
        &cert_a.pem_path,
        &["m2"],
        Some("key-of-a-v4"),
    )
    .unwrap();
    assert!(!stopped_tmp.exists());
    let loaded_v4 = load_model_server(&paths, "s").unwrap();
    let v4_slot = format!("s.{}", loaded_v4.key_id().unwrap());
    assert_eq!(
        list_scoped(&paths, SecretScope::ModelServer).unwrap(),
        vec![v4_slot.clone()]
    );

    // 4e. Missing secret refusal on `read_key` hides internal filename and gives repeat-add hint.
    remove_scoped(&paths, SecretScope::ModelServer, &v4_slot).unwrap();
    let miss_err = read_model_server_key_for_server_with(&paths, &loaded_v4, None).unwrap_err();
    assert_eq!(miss_err.kind, RefusalKind::MissingProtection);
    assert!(
        !miss_err.message.contains("model-server."),
        "internal secret name leaked: {}",
        miss_err.message
    );
    assert!(
        miss_err
            .hint
            .as_deref()
            .unwrap_or("")
            .contains("sandyard model add s"),
        "{:?}",
        miss_err.hint
    );

    // 4f. Legal names ending in `.tmp` (like `local.tmp` and `local.json.tmp`) work cleanly.
    for dotted in ["local.tmp", "local.json.tmp"] {
        add_model_with_key(
            &paths,
            dotted,
            &addr_a,
            &cert_a.pem_path,
            &["m1"],
            Some("dot-key"),
        )
        .unwrap();
        let d_srv = load_model_server(&paths, dotted).unwrap();
        assert_eq!(
            read_model_server_key_for_server_with(&paths, &d_srv, None)
                .unwrap()
                .unwrap()
                .as_bytes(),
            b"dot-key"
        );
        run_model_rm_with(&paths, dotted, &mut Vec::new()).unwrap();
        assert!(load_model_server(&paths, dotted).is_err());
    }

    // Restore `s` (`m1`, `key-of-a`) before step 5.
    add_model_with_key(
        &paths,
        "s",
        &addr_a,
        &cert_a.pem_path,
        &["m1"],
        Some("key-of-a"),
    )
    .unwrap();
    let after_fail = load_model_server(&paths, "s").unwrap();

    // 5. `connect_checked` also detects changes to `models` and `has_key` with 0 new connections.
    let before_accepts = server_a.accepted();
    add_model_with_key(
        &paths,
        "s",
        &addr_a,
        &cert_a.pem_path,
        &["m1", "m2"],
        Some("key-of-a"),
    )
    .unwrap();
    assert!(connect_checked(&paths, &after_fail, TIMEOUT).is_err());
    assert_eq!(server_a.accepted(), before_accepts);

    let with_two_models = load_model_server(&paths, "s").unwrap();
    add_model_with_key(&paths, "s", &addr_a, &cert_a.pem_path, &["m1", "m2"], None).unwrap();
    assert!(connect_checked(&paths, &with_two_models, TIMEOUT).is_err());
    assert_eq!(server_a.accepted(), before_accepts);

    // 6. Leftover key beside a keyless record never disables the good record: `model ls` reports
    //    `ready` (`has_key: false`) while noting the leftover in human output, and the next `add`
    //    cleans it.
    store_scoped(
        &paths,
        SecretScope::ModelServer,
        "s.00000000000000000000000000000002",
        b"leftover",
    )
    .unwrap();
    let ls = invoke_cli(tmp.path(), &["model", "ls", "--json"], None);
    assert!(
        ls.status.success(),
        "model ls --json failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ls.stdout),
        String::from_utf8_lossy(&ls.stderr)
    );
    let val: Value = serde_json::from_slice(&ls.stdout).unwrap();
    assert!(model_schema().is_valid(&val), "{val}");
    assert_eq!(val["data"]["servers"][0]["name"], "s");
    assert_eq!(val["data"]["servers"][0]["state"], "ready");
    assert_eq!(val["data"]["servers"][0]["has_key"], false);
    let ls_human = invoke_cli(tmp.path(), &["model", "ls"], None);
    assert!(ls_human.status.success());
    let ls_human_str = String::from_utf8_lossy(&ls_human.stdout);
    assert!(
        ls_human_str.contains("Leftover:    1 unused key file(s)"),
        "{ls_human_str}"
    );
    add_model_with_key(&paths, "s", &addr_a, &cert_a.pem_path, &["m1", "m2"], None).unwrap();
    assert!(
        list_scoped(&paths, SecretScope::ModelServer)
            .unwrap()
            .is_empty()
    );
}

// ---------------------------------------------------------------------------
// Test 6: One overall deadline for TCP + entire TLS 1.3 greeting (silent & dripping servers)
// ---------------------------------------------------------------------------

#[test]
fn greeting_deadline_caps_silent_and_dripping_servers() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let paths = SandyardPaths::with_base(tmp.path());
    let certs = tmp.path().join("certs");
    fs::create_dir_all(&certs).unwrap();
    let cert = make_self_signed_leaf(&certs, "a", "127.0.0.1");

    // 1. Silent server: accepts TCP and never writes a byte.
    let stop_silent = Arc::new(AtomicBool::new(false));
    let silent_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let silent_addr = silent_listener.local_addr().unwrap();
    let stop_s = Arc::clone(&stop_silent);
    let silent_thread = thread::spawn(move || {
        if let Ok((tcp, _)) = silent_listener.accept() {
            while !stop_s.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(20));
            }
            drop(tcp);
        }
    });
    add_model(&paths, "silent", silent_addr, &cert.pem_path);
    let silent_model = load_model_server(&paths, "silent").unwrap();
    let start = Instant::now();
    let err = connect_without_store_check(&silent_model, Duration::from_secs(1)).unwrap_err();
    let elapsed = start.elapsed();
    stop_silent.store(true, Ordering::SeqCst);
    let _ = silent_thread.join();
    assert_eq!(err.kind, RefusalKind::NetworkBlocked);
    assert!(
        err.message.contains("Timed out"),
        "expected timeout message, got: {}",
        err.message
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "silent server took {elapsed:?} for 1s deadline"
    );

    // 2. Dripping server: sends a TLS record header and then 1 byte every 200 ms forever.
    //    Without a single overall deadline, per-read 1s timeouts would never expire!
    let stop_drip = Arc::new(AtomicBool::new(false));
    let drip_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let drip_addr = drip_listener.local_addr().unwrap();
    let stop_d = Arc::clone(&stop_drip);
    let drip_thread = thread::spawn(move || {
        if let Ok((mut tcp, _)) = drip_listener.accept() {
            let mut hello = [0u8; 4096];
            let _ = tcp.read(&mut hello);
            if tcp
                .write_all(&[0x16, 0x03, 0x03, 0x40, 0x00, 0x02, 0x00, 0x3f, 0xfc])
                .is_err()
            {
                return;
            }
            // Drip up to 25 bytes (5s total) so a broken per-read timeout fails loudly in ~5s
            // rather than hanging for the full 16 KiB TLS record.
            for _ in 0..25 {
                if stop_d.load(Ordering::Relaxed) || tcp.write_all(&[0]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(200));
            }
        }
    });
    add_model(&paths, "drip", drip_addr, &cert.pem_path);
    let drip_model = load_model_server(&paths, "drip").unwrap();
    let start = Instant::now();
    let err = connect_without_store_check(&drip_model, Duration::from_secs(1)).unwrap_err();
    let elapsed = start.elapsed();
    stop_drip.store(true, Ordering::SeqCst);
    let _ = drip_thread.join();
    assert_eq!(err.kind, RefusalKind::NetworkBlocked);
    assert!(
        err.message.contains("Timed out"),
        "expected timeout message for dripping server, got: {}",
        err.message
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "dripping server took {elapsed:?} for 1s deadline"
    );

    // 3. After a successful greeting with a short 500ms deadline, the greeting timeout is cleared
    //    so a slow model response (pausing 800ms before answering) is NOT cut off.
    let slow_resp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let slow_resp_addr = slow_resp_listener.local_addr().unwrap();
    let cert_for_slow = cert.clone();
    let slow_thread = thread::spawn(move || {
        let cfg = build_server_config(&ServerBehavior::Tls13 {
            cert: cert_for_slow,
            ticketer: None,
        })
        .unwrap();
        let (tcp, _) = slow_resp_listener.accept().unwrap();
        let mut tls = StreamOwned::new(ServerConnection::new(cfg).unwrap(), tcp);
        while tls.conn.is_handshaking() {
            tls.conn.complete_io(&mut tls.sock).unwrap();
        }
        let mut buf = [0u8; 256];
        let _ = tls.read(&mut buf);
        thread::sleep(Duration::from_millis(800));
        let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone");
        let _ = tls.flush();
        tls.conn.send_close_notify();
        let _ = tls.conn.complete_io(&mut tls.sock);
    });
    add_model(&paths, "slow-think", slow_resp_addr, &cert.pem_path);
    let slow_model = load_model_server(&paths, "slow-think").unwrap();
    let mut stream = connect_without_store_check(&slow_model, Duration::from_millis(500)).unwrap();
    stream.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
    stream.flush().unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).unwrap();
    slow_thread.join().unwrap();
    assert!(reply.ends_with(b"done"), "{reply:?}");
}

// ---------------------------------------------------------------------------
// Test 7: Killed `model add` leftovers and damaged records never hide healthy servers
// ---------------------------------------------------------------------------

#[test]
fn killed_add_leftovers_and_damaged_records_do_not_hide_other_servers() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let paths = SandyardPaths::with_base(tmp.path());
    let certs = tmp.path().join("certs");
    fs::create_dir_all(&certs).unwrap();
    let cert = make_self_signed_leaf(&certs, "a", "127.0.0.1");

    add_model_with_key(&paths, "s", "127.0.0.1:8443", &cert.pem_path, &["m"], None).unwrap();

    // 1. Leftover `.t.json.tmp` from a killed `model add t`: must not break `ls` or
    //    `load_model_servers`, and `model rm t` must clean it up!
    let leftover = models_dir_path(&paths).unwrap().join(".t.json.tmp");
    fs::write(&leftover, b"{").unwrap();
    fs::set_permissions(&leftover, fs::Permissions::from_mode(0o600)).unwrap();

    let ls = invoke_cli(tmp.path(), &["model", "ls"], None);
    assert!(
        ls.status.success(),
        "{}",
        String::from_utf8_lossy(&ls.stderr)
    );
    assert!(String::from_utf8_lossy(&ls.stdout).contains("s  [ready]"));
    let loaded_all = load_model_servers(&paths).unwrap();
    assert_eq!(loaded_all.len(), 1);
    assert_eq!(loaded_all[0].name(), "s");

    let rm_t = invoke_cli(tmp.path(), &["model", "rm", "t"], None);
    assert!(
        rm_t.status.success(),
        "rm t should clean leftover: {}",
        String::from_utf8_lossy(&rm_t.stderr)
    );
    assert!(!leftover.exists());

    // 2. One damaged record `t.json`: `model ls` and `model ls --json` still show `s` AND report
    //    `t` as `damaged` with advice naming `sandyard model rm t`.
    add_model_with_key(&paths, "t", "127.0.0.1:8444", &cert.pem_path, &["m"], None).unwrap();
    let t_file = models_dir_path(&paths).unwrap().join("t.json");
    fs::write(&t_file, b"{").unwrap();
    fs::set_permissions(&t_file, fs::Permissions::from_mode(0o600)).unwrap();

    let ls_text = invoke_cli(tmp.path(), &["model", "ls"], None);
    assert!(
        ls_text.status.success(),
        "{}",
        String::from_utf8_lossy(&ls_text.stderr)
    );
    let text = String::from_utf8_lossy(&ls_text.stdout);
    assert!(text.contains("s  [ready]"), "{text}");
    assert!(text.contains("t  [damaged]"), "{text}");
    assert!(text.contains("Reason:"), "{text}");
    assert!(text.contains("sandyard model rm t"), "{text}");

    let ls_json = invoke_cli(tmp.path(), &["model", "ls", "--json"], None);
    assert!(ls_json.status.success());
    let val: Value = serde_json::from_slice(&ls_json.stdout).unwrap();
    assert!(model_schema().is_valid(&val), "{val}");
    assert_eq!(val["data"]["servers"][0]["name"], "s");
    assert_eq!(val["data"]["servers"][0]["state"], "ready");
    assert_eq!(val["data"]["servers"][1]["name"], "t");
    assert_eq!(val["data"]["servers"][1]["state"], "damaged");

    // Loading `s` still works; loading `t` fails closed with `sandyard model rm t` advice.
    assert_eq!(load_model_server(&paths, "s").unwrap().name(), "s");
    let err = load_model_server(&paths, "t").unwrap_err();
    assert!(
        err.hint
            .as_deref()
            .unwrap_or("")
            .contains("sandyard model rm t"),
        "{:?}",
        err.hint
    );

    // A whole record that does not name its server program, or names one without request tables,
    // is refused in words of its own. With the word back it loads, so only the word was missing.
    let whole: Value =
        serde_json::from_slice(&fs::read(models_dir_path(&paths).unwrap().join("s.json")).unwrap())
            .unwrap();
    assert_eq!(whole["program"], "llama-server");
    let write_t = |program: Option<&str>| {
        let mut record = whole.clone();
        record["name"] = json!("t");
        match program {
            Some(word) => record["program"] = json!(word),
            None => drop(record.as_object_mut().unwrap().remove("program")),
        }
        fs::write(&t_file, serde_json::to_vec(&record).unwrap()).unwrap();
        load_model_server(&paths, "t")
    };
    for (program, said) in [
        (None, "does not say which program the server is"),
        (Some("ollama"), "names the program `ollama`"),
    ] {
        let err = write_t(program).unwrap_err();
        assert!(err.message.contains(said), "{}", err.message);
        assert!(
            err.message.contains("`llama-server`, `vllm`"),
            "{}",
            err.message
        );
        assert!(err.hint.unwrap().contains("sandyard model rm t"));
    }
    assert_eq!(write_t(Some("vllm")).unwrap().program(), ModelProgram::Vllm);

    // `model rm t` removes the damaged record cleanly.
    assert!(
        invoke_cli(tmp.path(), &["model", "rm", "t"], None)
            .status
            .success()
    );
    assert_eq!(load_model_servers(&paths).unwrap().len(), 1);

    // 3. Half-written secret temp file (`secrets/.model-server.half.tmp`) is cleaned by
    //    `model rm half` even when no record or final secret exists!
    let add_init = invoke_cli(
        tmp.path(),
        &[
            "model",
            "add",
            "kseed",
            "--server",
            "llama-server",
            "--address",
            "127.0.0.1:8445",
            "--certificate",
            cert.pem_path.to_str().unwrap(),
            "--model",
            "m",
            "--key",
        ],
        Some(b"seed-key\n"),
    );
    assert!(add_init.status.success());
    let sdir = secrets_dir_path(&paths).unwrap();
    let half_tmp = sdir.join(".model-server.half.tmp");
    fs::write(&half_tmp, b"partial-key").unwrap();
    fs::set_permissions(&half_tmp, fs::Permissions::from_mode(0o600)).unwrap();
    let rm_half = invoke_cli(tmp.path(), &["model", "rm", "half"], None);
    assert!(
        rm_half.status.success(),
        "rm half should clean .model-server.half.tmp: {}",
        String::from_utf8_lossy(&rm_half.stderr)
    );
    assert!(!half_tmp.exists());

    // 4. Strange editor/note files in `models/` (`s.json~`, `notes.txt`) and one wrong-mode secret
    //    (`0644`) in `secrets/` do NOT hide healthy servers in `model ls` / `model ls --json`.
    let mdir = models_dir_path(&paths).unwrap();
    fs::write(mdir.join("s.json~"), b"backup").unwrap();
    fs::write(mdir.join("notes.txt"), b"notes").unwrap();
    let bad_sec = sdir.join("model-server.badsec");
    fs::write(&bad_sec, b"not-private").unwrap();
    fs::set_permissions(&bad_sec, fs::Permissions::from_mode(0o644)).unwrap();

    let ls_strange = invoke_cli(tmp.path(), &["model", "ls"], None);
    assert!(
        ls_strange.status.success(),
        "strange files broke ls: {}",
        String::from_utf8_lossy(&ls_strange.stderr)
    );
    let strange_out = String::from_utf8_lossy(&ls_strange.stdout);
    assert!(strange_out.contains("s  [ready]"), "{strange_out}");
    assert!(strange_out.contains("kseed  [ready]"), "{strange_out}");
    assert!(strange_out.contains("badsec  [damaged]"), "{strange_out}");
    assert!(
        strange_out.contains("skipped unexpected entry in models directory: s.json~"),
        "{strange_out}"
    );
    assert!(
        strange_out.contains("skipped unexpected entry in models directory: notes.txt"),
        "{strange_out}"
    );
    let ls_strange_json = invoke_cli(tmp.path(), &["model", "ls", "--json"], None);
    assert!(ls_strange_json.status.success());
    let sj: Value = serde_json::from_slice(&ls_strange_json.stdout).unwrap();
    assert!(model_schema().is_valid(&sj), "{sj}");
    assert!(
        invoke_cli(tmp.path(), &["model", "rm", "badsec"], None)
            .status
            .success()
    );
    assert!(!bad_sec.exists());
    fs::remove_file(mdir.join("s.json~")).unwrap();
    fs::remove_file(mdir.join("notes.txt")).unwrap();

    // 4b. A `0644` secret sorting BEFORE an encrypted secret (without `.backend`) does NOT hide
    //     the encrypted secret from `model ls`: a plain-file server still shows `[not-encrypted]`.
    let snap_base = tmp.path().join("pinned-snap");
    fs::create_dir_all(&snap_base).unwrap();
    let snap_paths = SandyardPaths::with_base(&snap_base);
    run_model_add_with(
        &snap_paths,
        "plain-srv",
        ModelProgram::LlamaServer,
        "127.0.0.1:8445",
        &cert.pem_path,
        &["m".to_owned()],
        true,
        false,
        &mut b"plain-key\n".as_slice(),
        &mut Vec::new(),
        &mut Vec::new(),
        Some(Path::new("/nonexistent/systemd-creds")),
    )
    .unwrap();
    let snap_sdir = secrets_dir_path(&snap_paths).unwrap();
    let first_bad = snap_sdir.join("model-server.aaaa-bad");
    fs::write(&first_bad, b"wrong-mode").unwrap();
    fs::set_permissions(&first_bad, fs::Permissions::from_mode(0o644)).unwrap();
    let enc_after = snap_sdir.join("zzz-encrypted");
    fs::write(&enc_after, b"sandyard-secret-v1:systemd-creds\nfake-ct").unwrap();
    fs::set_permissions(&enc_after, fs::Permissions::from_mode(0o600)).unwrap();
    let mut snap_ls = Vec::new();
    run_model_ls_with(&snap_paths, &mut snap_ls).unwrap();
    let snap_ls_str = String::from_utf8_lossy(&snap_ls);
    assert!(
        snap_ls_str.contains("plain-srv  [not-encrypted]"),
        "0644 secret hid encrypted entry in model ls: {snap_ls_str}"
    );
    assert!(snap_ls_str.contains("aaaa-bad  [damaged]"), "{snap_ls_str}");

    // 5. Full stdout (`/dev/full`) on `model add` and `model rm`: the change finishes on disk,
    //    stderr warns what succeeded and suggests `sandyard model ls`, and NEVER says `refused:`.
    if let Ok(full_add) = fs::OpenOptions::new().write(true).open("/dev/full") {
        let out_add = Command::new(PROGRAM)
            .env_clear()
            .env("HOME", tmp.path())
            .env("XDG_CONFIG_HOME", tmp.path().join("config"))
            .env("XDG_DATA_HOME", tmp.path().join("share"))
            .env("XDG_STATE_HOME", tmp.path().join("state"))
            .env("XDG_RUNTIME_DIR", tmp.path().join("runtime"))
            .args([
                "model",
                "add",
                "full-out",
                "--server",
                "llama-server",
                "--address",
                "127.0.0.1:8446",
                "--certificate",
                cert.pem_path.to_str().unwrap(),
                "--model",
                "m",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::from(full_add))
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert!(!out_add.status.success());
        let err_add = String::from_utf8_lossy(&out_add.stderr);
        assert!(
            !err_add.contains("sandyard: refused:"),
            "completed add must not read as refused: {err_add}"
        );
        assert!(
            err_add.contains("was saved") && err_add.contains("sandyard model ls"),
            "{err_add}"
        );
        assert!(load_model_server(&paths, "full-out").is_ok());

        let full_rm = fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .unwrap();
        let out_rm = Command::new(PROGRAM)
            .env_clear()
            .env("HOME", tmp.path())
            .env("XDG_CONFIG_HOME", tmp.path().join("config"))
            .env("XDG_DATA_HOME", tmp.path().join("share"))
            .env("XDG_STATE_HOME", tmp.path().join("state"))
            .env("XDG_RUNTIME_DIR", tmp.path().join("runtime"))
            .args(["model", "rm", "full-out"])
            .stdin(Stdio::null())
            .stdout(Stdio::from(full_rm))
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert!(!out_rm.status.success());
        let err_rm = String::from_utf8_lossy(&out_rm.stderr);
        assert!(
            !err_rm.contains("sandyard: refused:"),
            "completed rm must not read as refused: {err_rm}"
        );
        assert!(
            err_rm.contains("was removed") && err_rm.contains("sandyard model ls"),
            "{err_rm}"
        );
        assert!(load_model_server(&paths, "full-out").is_err());
    }
}

// ---------------------------------------------------------------------------
// Test 8: Shared key reader matches `key add` (non-interactive & real PTY backspace/Ctrl-C)
// ---------------------------------------------------------------------------

#[test]
fn key_input_matches_key_add_and_restores_tty_echo() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let paths = SandyardPaths::with_base(tmp.path());
    let certs = tmp.path().join("certs");
    fs::create_dir_all(&certs).unwrap();
    let cert = make_self_signed_leaf(&certs, "a", "127.0.0.1");

    // 1. Non-interactive invalid keys are refused, just like `sandyard key add`.
    for bad in [
        "ab\u{7f}c",
        "ab\u{4}c",
        "Bearer x",
        "schl\u{00fc}ssel",
        "a\tb",
    ] {
        let err = add_model_with_key(
            &paths,
            "s",
            "127.0.0.1:8443",
            &cert.pem_path,
            &["m"],
            Some(bad),
        )
        .unwrap_err();
        assert_eq!(err.kind, RefusalKind::InvalidRules, "key {bad:?} accepted");
    }

    // Surrounding whitespace is trimmed, just like `sandyard key add`.
    add_model_with_key(
        &paths,
        "s",
        "127.0.0.1:8443",
        &cert.pem_path,
        &["m"],
        Some(" padded "),
    )
    .unwrap();
    let loaded = load_model_server(&paths, "s").unwrap();
    let key = read_model_server_key_for_server_with(&paths, &loaded, None)
        .unwrap()
        .unwrap();
    assert_eq!(key.as_bytes(), b"padded");

    // 2. Real PTY: echo is hidden while typing, backspace edits the key
    //    (`ptyK9X\x7fZz-token\r` -> `ptyK9Zz-token`, outside the lowercase-hex fingerprint
    //    alphabet), and Ctrl-C (`ptyK9\x03`) restores terminal echo cleanly!
    let pty_script = r#"
import fcntl, os, pty, signal, sys, termios, time

prog, cert, base, mode = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
m, s = pty.openpty()
env = {
    "HOME": base,
    "XDG_CONFIG_HOME": base + "/config",
    "XDG_DATA_HOME": base + "/share",
    "XDG_STATE_HOME": base + "/state",
    "XDG_RUNTIME_DIR": base + "/runtime",
    "PATH": "/usr/bin:/bin",
}
args = [prog, "model", "add", "tty-srv", "--server", "llama-server", "--address", "127.0.0.1:8443", "--certificate", cert, "--model", "m", "--key"]
pid = os.fork()
if pid == 0:
    os.setsid()
    fcntl.ioctl(s, termios.TIOCSCTTY, 0)
    for fd in (0, 1, 2):
        os.dup2(s, fd)
    os.chdir(base)
    os.closerange(3, 100)
    os.execve(prog, args, env)

echo = lambda: bool(termios.tcgetattr(s)[3] & termios.ECHO)
assert echo(), "echo should start on"
deadline = time.time() + 10
while echo() and time.time() < deadline:
    time.sleep(0.02)
assert not echo(), "echo was not disabled at prompt"
time.sleep(0.1)

if mode == "backspace":
    os.write(m, b"ptyK9X\x7fZz-token\r")
else:
    os.write(m, b"ptyK9\x03")

deadline = time.time() + 10
status = None
while time.time() < deadline:
    done, st = os.waitpid(pid, os.WNOHANG)
    if done:
        status = st
        break
    time.sleep(0.02)
assert status is not None, "child did not exit"
assert echo(), f"echo was not restored after {mode}"

os.set_blocking(m, False)
screen = b""
try:
    while True:
        chunk = os.read(m, 4096)
        if not chunk:
            break
        screen += chunk
except BlockingIOError:
    pass
assert b"ptyK9" not in screen and b"Zz-token" not in screen, f"key leaked to PTY screen: {screen!r}"
if mode == "backspace":
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, f"bad status: {status}"
else:
    assert not (os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0), f"ctrl-c succeeded: {status}"
"#;

    let bs_dir = tmp.path().join("pty-bs");
    fs::create_dir_all(&bs_dir).unwrap();
    let out = Command::new("/usr/bin/python3")
        .args(["-I", "-c", pty_script, PROGRAM])
        .arg(&cert.pem_path)
        .arg(&bs_dir)
        .arg("backspace")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "PTY backspace failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bs_paths = SandyardPaths::with_base(&bs_dir);
    let bs_server = load_model_server(&bs_paths, "tty-srv").unwrap();
    let bs_key = read_model_server_key_for_server_with(&bs_paths, &bs_server, None)
        .unwrap()
        .unwrap();
    assert_eq!(bs_key.as_bytes(), b"ptyK9Zz-token");

    let sig_dir = tmp.path().join("pty-ctrlc");
    fs::create_dir_all(&sig_dir).unwrap();
    let out = Command::new("/usr/bin/python3")
        .args(["-I", "-c", pty_script, PROGRAM])
        .arg(&cert.pem_path)
        .arg(&sig_dir)
        .arg("ctrlc")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "PTY Ctrl-C echo restoration failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sig_paths = SandyardPaths::with_base(&sig_dir);
    assert!(load_model_server(&sig_paths, "tty-srv").is_err());
}

/// `model ls` reads no key, and still never calls a server ready whose key file holds none.
#[test]
fn an_empty_or_missing_key_file_is_no_stored_key() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let paths = SandyardPaths::with_base(tmp.path());
    let cert = make_self_signed_leaf(tmp.path(), "a", "127.0.0.1");
    let add = || {
        let file = cert.pem_path.to_str().unwrap();
        let words = "model add s --server llama-server --address 127.0.0.1:8443 --model m --key";
        let words: Vec<&str> = words.split(' ').chain(["--certificate", file]).collect();
        let out = invoke_cli(tmp.path(), &words, Some(b"some-key\n"));
        assert!(out.status.success(), "{out:?}");
    };
    add();
    let slot = list_scoped(&paths, SecretScope::ModelServer)
        .unwrap()
        .remove(0);
    let file = secrets_dir_path(&paths)
        .unwrap()
        .join(format!("model-server.{slot}"));
    let kept = fs::read(&file).unwrap();
    let listed = |state: &str, has_key: bool, words: &str| {
        let ls = invoke_cli(tmp.path(), &["model", "ls", "--json"], None);
        assert!(ls.status.success(), "{ls:?}");
        let val: Value = serde_json::from_slice(&ls.stdout).unwrap();
        assert!(model_schema().is_valid(&val), "{val}");
        let row = &val["data"]["servers"][0];
        assert_eq!(
            (&row["state"], &row["has_key"]),
            (&json!(state), &json!(has_key))
        );
        let ls = invoke_cli(tmp.path(), &["model", "ls"], None);
        let text = String::from_utf8(ls.stdout).unwrap();
        assert!(text.contains(&format!("s  [{state}]\n")), "{text}");
        assert!(text.contains(words), "{text}");
    };
    listed("ready", true, "  Key:         stored\n");
    // Written in place, so its owner and its mode stay.
    let plain = "sandyard-secret-v1:raw\n";
    let encrypted = "sandyard-secret-v1:systemd-creds\n";
    let no_key = || {
        let cut = [plain.len(), plain.len() + 1, encrypted.len() - 1].map(|end| &encrypted[..end]);
        let whole = ["", &plain[..plain.len() - 1], plain, encrypted];
        let unknown = "some other text that is longer than each of the two headers";
        for left in cut.into_iter().chain(whole).chain([unknown]) {
            fs::write(&file, left).unwrap();
            let said = "the file is empty, cut off or not a key file of Sandyard";
            listed("damaged", false, said);
        }
    };
    no_key();
    // The control: one byte after the header is enough here, since nothing is decrypted.
    fs::write(&file, format!("{encrypted}x")).unwrap();
    listed("ready", true, "  Key:         stored\n");
    // The reader limits the whole file, including the Sandyard header.
    let key = fs::File::options().write(true).open(&file).unwrap();
    key.set_len(192 * 1024).unwrap();
    listed("ready", true, "  Key:         stored\n");
    key.set_len(192 * 1024 + 1).unwrap();
    listed("damaged", false, "secret file exceeds size limit");
    let err = read_scoped(&paths, SecretScope::ModelServer, &slot)
        .expect_err("an oversized key must not be read");
    assert!(
        err.message.contains("secret file exceeds size limit"),
        "{err:?}"
    );
    // Beside an encrypted secret of any other use, a plain one is not lost but has to be saved again.
    let beside = file.with_file_name("another");
    fs::write(&beside, format!("{encrypted}x")).unwrap();
    fs::set_permissions(&beside, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&file, format!("{plain}x")).unwrap();
    listed("not-encrypted", true, "  Key:         not encrypted\n");
    // A plain file has a separate limit on the bytes after the header.
    key.set_len(plain.len() as u64 + 64 * 1024).unwrap();
    listed("not-encrypted", true, "  Key:         not encrypted\n");
    key.set_len(plain.len() as u64 + 64 * 1024 + 1).unwrap();
    listed("damaged", false, "secret file exceeds size limit");
    drop(key);
    no_key();
    fs::remove_file(&beside).unwrap();
    fs::write(&file, &kept).unwrap();
    listed("ready", true, "  Key:         stored\n");
    fs::remove_file(&file).unwrap();
    listed("missing-key", false, "  Key:         missing\n");
    // `--key` again repairs it.
    add();
    listed("ready", true, "  Key:         stored\n");
}

/// Nobody writes into the pipe, so an open that waits would wait for ever.
#[test]
fn a_named_pipe_as_certificate_is_refused_at_once() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let cert = make_self_signed_leaf(tmp.path(), "a", "127.0.0.1");
    let pipe = tmp.path().join("server.pem");
    let made = Command::new("mkfifo").arg(&pipe).status().unwrap();
    assert!(made.success());
    let add = |certificate: &Path| {
        let mut child = Command::new(PROGRAM)
            .env_clear()
            .env("HOME", tmp.path())
            .args(["model", "add", "home", "--server", "llama-server"])
            .args(["--address", "127.0.0.1:8443", "--model", "small"])
            .arg("--certificate")
            .arg(certificate)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let until = Instant::now() + Duration::from_secs(20);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() > until {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("it still waits for {certificate:?}");
            }
            thread::sleep(Duration::from_millis(20));
        }
        child.wait_with_output().unwrap()
    };
    // The control: the same command takes a file.
    let out = add(&cert.pem_path);
    assert!(out.status.success(), "{out:?}");
    let out = add(&pipe);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let said = String::from_utf8(out.stderr).unwrap();
    assert!(said.contains("is not a regular file"), "{said}");
}

// ---------------------------------------------------------------------------
// Test 9: Unusable/malformed certificates (v1, P-521, RSA-1024, non-ASCII date) and IPv6 zones
// ---------------------------------------------------------------------------

#[test]
fn unusable_and_malformed_certificates_are_refused_at_add() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let paths = SandyardPaths::with_base(tmp.path());
    let certs = tmp.path().join("certs");
    fs::create_dir_all(&certs).unwrap();

    // 1. X.509 v1 certificate (strip any OpenSSL 3.2+ default v3 version/extensions to DER v1 so
    //    the fixture is genuinely X.509 v1 on both OpenSSL 3.0 / Ubuntu 24.04 and OpenSSL 3.5 /
    //    Ubuntu 26.04).
    let v1_seed = make_self_signed_leaf(&certs, "v1-seed", "127.0.0.1");
    let v1_der = strip_cert_to_x509_v1(load_cert_der(&v1_seed.pem_path).as_ref());
    fs::write(certs.join("v1.der"), &v1_der).unwrap();
    openssl(&["base64", "-in", "v1.der", "-out", "v1.b64"], &certs);
    let v1_body = fs::read_to_string(certs.join("v1.b64")).unwrap();
    fs::write(
        certs.join("v1.pem"),
        format!("-----BEGIN CERTIFICATE-----\n{v1_body}-----END CERTIFICATE-----\n"),
    )
    .unwrap();

    // 2. ECDSA P-521 certificate (not supported by `ring`).
    openssl(
        &[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:secp521r1",
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
            "-days",
            "1",
            "-keyout",
            "p521.key",
            "-out",
            "p521.pem",
        ],
        &certs,
    );

    // 3. RSA-1024 certificate (below `ring`'s 2048-bit floor).
    openssl(
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:1024",
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
            "-days",
            "1",
            "-keyout",
            "rsa1024.key",
            "-out",
            "rsa1024.pem",
        ],
        &certs,
    );

    for bad_name in ["v1", "p521", "rsa1024"] {
        let pem = certs.join(format!("{bad_name}.pem"));
        let err =
            add_model_with_key(&paths, bad_name, "127.0.0.1:8443", &pem, &["m"], None).unwrap_err();
        assert_eq!(err.kind, RefusalKind::InvalidRules, "{bad_name}");
        let hint = err.hint.as_deref().unwrap_or("");
        assert!(
            hint.contains("openssl req")
                && hint.contains("2048 to 8192")
                && hint.contains("new empty folder"),
            "{bad_name} missing expected cert hint: {hint}"
        );
    }

    // 4. Positive controls: ECDSA P-256, ECDSA P-384, and Ed25519 v3 certificates are accepted
    //    by `model add` AND succeed over TLS 1.3!
    for (name, key_args) in [
        (
            "p256",
            &[
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-subj",
                "/CN=127.0.0.1",
                "-days",
                "1",
                "-keyout",
                "p256.key",
                "-out",
                "p256.pem",
            ][..],
        ),
        (
            "p384",
            &[
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:secp384r1",
                "-nodes",
                "-subj",
                "/CN=127.0.0.1",
                "-days",
                "1",
                "-keyout",
                "p384.key",
                "-out",
                "p384.pem",
            ][..],
        ),
        (
            "ed25519",
            &[
                "req",
                "-x509",
                "-newkey",
                "ed25519",
                "-nodes",
                "-subj",
                "/CN=127.0.0.1",
                "-days",
                "1",
                "-keyout",
                "ed25519.key",
                "-out",
                "ed25519.pem",
            ][..],
        ),
    ] {
        openssl(key_args, &certs);
        let pair = CertPair {
            pem_path: certs.join(format!("{name}.pem")),
            key_path: certs.join(format!("{name}.key")),
        };
        let srv = RecordingServer::loopback(ServerBehavior::Tls13 {
            cert: pair.clone(),
            ticketer: None,
        });
        add_model(&paths, name, srv.addr, &pair.pem_path);
        let m = load_model_server(&paths, name).unwrap();
        let resp = send_probe_via(&ModelConnector::new(m).unwrap())
            .unwrap_or_else(|e| panic!("{name} failed: {}", e.message));
        assert!(resp.ends_with(b"ok"));
    }

    // 5. Non-ASCII UTF-8 bytes in certificate UTCTime must refuse cleanly without panicking.
    //    Walk the X.509 DER structure to locate the exact `notBefore` UTCTime value bytes.
    let good = make_self_signed_leaf(&certs, "good-for-corrupt", "127.0.0.1");
    let mut der = load_cert_der(&good.pem_path).as_ref().to_vec();
    let time_val_offset = find_not_before_value_offset(&der);
    der[time_val_offset + 1..time_val_offset + 3].copy_from_slice("é".as_bytes());
    fs::write(certs.join("nonascii.der"), &der).unwrap();
    openssl(
        &["base64", "-in", "nonascii.der", "-out", "nonascii.b64"],
        &certs,
    );
    let body = fs::read_to_string(certs.join("nonascii.b64")).unwrap();
    let bad_pem = certs.join("nonascii.pem");
    fs::write(
        &bad_pem,
        format!("-----BEGIN CERTIFICATE-----\n{body}-----END CERTIFICATE-----\n"),
    )
    .unwrap();
    let out = invoke_cli(
        tmp.path(),
        &[
            "model",
            "add",
            "bad-time",
            "--server",
            "llama-server",
            "--address",
            "127.0.0.1:8443",
            "--certificate",
            bad_pem.to_str().unwrap(),
            "--model",
            "m",
        ],
        None,
    );
    assert!(!out.status.success());
    let err_str = String::from_utf8_lossy(&out.stderr);
    assert!(!err_str.contains("panicked"), "{err_str}");

    // 6. IPv6 zone IDs and extra IPv6 cloud metadata addresses are refused.
    for bad in [
        "[fd00::1%3]:8443",
        "[::1%1]:8443",
        "[fd00::1%eth0]:8443",
        "127.1:80",
        "0127.0.0.1:80",
        "2130706433:80",
        "[::127.0.0.1]:80",
        "[64:ff9b::a00:1]:80",
        "[fec0::1]:80",
        "[fd20:ce::254]:80",
        "[fd00:42::42]:80",
        "[fd00:ec2::23]:80",
    ] {
        assert_eq!(
            parse_model_address(bad).unwrap_err().kind,
            RefusalKind::InvalidRules,
            "expected refusal for {bad}"
        );
    }
}

fn read_der_tlv(buf: &[u8], pos: usize) -> (u8, usize, usize) {
    let tag = buf[pos];
    let b = buf[pos + 1];
    let (hdr, len) = if b & 0x80 == 0 {
        (2, b as usize)
    } else {
        let n = (b & 0x7f) as usize;
        let mut v = 0usize;
        for i in 0..n {
            v = (v << 8) | (buf[pos + 2 + i] as usize);
        }
        (2 + n, v)
    };
    (tag, pos + hdr, pos + hdr + len)
}

fn wrap_der_sequence(body: &[u8]) -> Vec<u8> {
    let mut out = vec![0x30];
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.extend_from_slice(&[0x81, len as u8]);
    } else {
        out.extend_from_slice(&[0x82, (len >> 8) as u8, (len & 0xff) as u8]);
    }
    out.extend_from_slice(body);
    out
}

/// Converts a DER-encoded X.509 v3 certificate into X.509 v1 by omitting the `[0]` version field
/// and trailing `[3]` extensions.
fn strip_cert_to_x509_v1(der: &[u8]) -> Vec<u8> {
    let (tag, cert_val, cert_end) = read_der_tlv(der, 0);
    assert_eq!(tag, 0x30);
    let (tag, tbs_val, tbs_end) = read_der_tlv(der, cert_val);
    assert_eq!(tag, 0x30);
    let mut p = tbs_val;
    if der[p] == 0xa0 {
        let (_, _, next) = read_der_tlv(der, p);
        p = next;
    }
    let fields_start = p;
    for _ in 0..6 {
        let (_, _, next) = read_der_tlv(der, p);
        p = next;
    }
    let mut outer_body = wrap_der_sequence(&der[fields_start..p]);
    outer_body.extend_from_slice(&der[tbs_end..cert_end]);
    wrap_der_sequence(&outer_body)
}

/// Walks an X.509 v3 DER certificate to return the byte offset of the `notBefore` UTCTime value.
fn find_not_before_value_offset(der: &[u8]) -> usize {
    let (tag, cert_val, _) = read_der_tlv(der, 0);
    assert_eq!(tag, 0x30);
    let (tag, mut p, _) = read_der_tlv(der, cert_val);
    assert_eq!(tag, 0x30);
    if der[p] == 0xa0 {
        let (_, _, next) = read_der_tlv(der, p);
        p = next;
    }
    for _ in 0..3 {
        let (_, _, next) = read_der_tlv(der, p);
        p = next;
    }
    let (tag, val_start, _) = read_der_tlv(der, p);
    assert_eq!(tag, 0x30);
    let (tag, time_val, _) = read_der_tlv(der, val_start);
    assert_eq!(tag, 0x17);
    time_val
}

// ---------------------------------------------------------------------------
// Test 10: First-use add/rm/ls barrier serialization & concurrent unrelated key removal
// ---------------------------------------------------------------------------

#[test]
fn first_add_rm_ls_barrier_and_concurrent_unrelated_key_rm() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let certs = tmp.path().join("certs");
    fs::create_dir_all(&certs).unwrap();
    let cert = make_self_signed_leaf(&certs, "a", "127.0.0.1");

    // 1. Exact first-use barrier: `model rm local` starts on an initial store with NO `models/`
    //    folder yet, pauses right after inspecting `models/`, and releases the first-ever
    //    `model add local ... --key`. Because both writers create and lock `models/` exclusively
    //    before looking in either store, `add` waits until `rm` finishes (refusing missing
    //    server), then `add` succeeds cleanly with BOTH record and key intact!
    let base1 = tmp.path().join("race-rm-add");
    fs::create_dir_all(&base1).unwrap();
    let paths1 = SandyardPaths::with_base(&base1);
    let barrier = Arc::new(Barrier::new(2));

    let p_add = paths1.clone();
    let cert_add = cert.pem_path.clone();
    let b_add = Arc::clone(&barrier);
    let add_thread = thread::spawn(move || {
        b_add.wait();
        add_model_with_key(
            &p_add,
            "local",
            "127.0.0.1:8443",
            &cert_add,
            &["m1"],
            Some("first-key"),
        )
    });

    let b_rm = Arc::clone(&barrier);
    let mut rm_out = Vec::new();
    let mut rm_err = Vec::new();
    let rm_res = run_model_rm_with_hook(&paths1, "local", &mut rm_out, &mut rm_err, move || {
        b_rm.wait();
        thread::sleep(Duration::from_millis(250));
    });
    let add_res = add_thread.join().unwrap();

    assert!(
        rm_res.is_err(),
        "rm on initial empty store must not succeed alongside first add: {rm_res:?}"
    );
    assert!(add_res.is_ok(), "first add should succeed: {add_res:?}");
    let loaded = load_model_server(&paths1, "local").unwrap();
    assert_eq!(
        read_model_server_key_for_server_with(&paths1, &loaded, None)
            .unwrap()
            .unwrap()
            .as_bytes(),
        b"first-key"
    );
    let mut ls_out = Vec::new();
    run_model_ls_with(&paths1, &mut ls_out).unwrap();
    let ls_str = String::from_utf8_lossy(&ls_out);
    assert!(ls_str.contains("local  [ready]"), "{ls_str}");
    assert!(!ls_str.contains("missing-key"), "{ls_str}");

    // 2. First-use `model ls` beside first-ever `model add local --key`: when `models/` appears
    //    while `ls` is reading secrets, `ls` retries under the shared `models/` lock and reports
    //    `local  [ready]` instead of a spurious `orphan-key`.
    let base2 = tmp.path().join("race-ls-add");
    fs::create_dir_all(&base2).unwrap();
    let paths2 = SandyardPaths::with_base(&base2);
    let p2_hook = paths2.clone();
    let cert2 = cert.pem_path.clone();
    let mut ls2_out = Vec::new();
    run_model_ls_with_missing_dir_hook(&paths2, &mut ls2_out, move || {
        add_model_with_key(
            &p2_hook,
            "local",
            "127.0.0.1:8443",
            &cert2,
            &["m1"],
            Some("first-key"),
        )
        .unwrap();
    })
    .unwrap();
    let ls2_str = String::from_utf8_lossy(&ls2_out);
    assert!(ls2_str.contains("local  [ready]"), "{ls2_str}");
    assert!(!ls2_str.contains("orphan-key"), "{ls2_str}");

    // 3. Concurrent `model ls` alongside repeated add/remove of unrelated `SecretScope::ApiKey`
    //    entries never fails due to a disappearing unrelated secret file. Both writers use the
    //    same controlled helper so the test behaves identically on Ubuntu 24.04 and 26.04.
    let base3 = tmp.path().join("race-ls-keyrm");
    fs::create_dir_all(&base3).unwrap();
    let paths3 = SandyardPaths::with_base(&base3);
    let no_creds = Path::new("/nonexistent/systemd-creds");
    run_model_add_with(
        &paths3,
        "srv",
        ModelProgram::LlamaServer,
        "127.0.0.1:8443",
        &cert.pem_path,
        &["m1".to_owned()],
        true,
        false,
        &mut b"srv-key\n".as_slice(),
        &mut Vec::new(),
        &mut Vec::new(),
        Some(no_creds),
    )
    .unwrap();
    let stop_churn = Arc::new(AtomicBool::new(false));
    let churn_adds = Arc::new(AtomicUsize::new(0));
    let churn_removes = Arc::new(AtomicUsize::new(0));
    let first_churn_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let stop_c = Arc::clone(&stop_churn);
    let adds_c = Arc::clone(&churn_adds);
    let removes_c = Arc::clone(&churn_removes);
    let err_c = Arc::clone(&first_churn_err);
    let p3_churn = paths3.clone();
    let churn_thread = thread::spawn(move || {
        let mut i = 0u32;
        let no_creds = Path::new("/nonexistent/systemd-creds");
        while !stop_c.load(Ordering::Relaxed) {
            let kname = format!("k{}", i % 4);
            match store_scoped_with_creds_bin(
                &p3_churn,
                SecretScope::ApiKey,
                &kname,
                b"api-secret",
                no_creds,
            ) {
                Ok(_) => {
                    adds_c.fetch_add(1, Ordering::Relaxed);
                }
                Err(e) => {
                    let mut slot = err_c.lock().unwrap();
                    if slot.is_none() {
                        *slot = Some(format!("store {kname}: {e}"));
                    }
                }
            }
            thread::sleep(Duration::from_millis(5));
            match remove_scoped(&p3_churn, SecretScope::ApiKey, &kname) {
                Ok(true) => {
                    removes_c.fetch_add(1, Ordering::Relaxed);
                }
                Ok(false) => {}
                Err(e) => {
                    let mut slot = err_c.lock().unwrap();
                    if slot.is_none() {
                        *slot = Some(format!("remove {kname}: {e}"));
                    }
                }
            }
            thread::sleep(Duration::from_millis(5));
            i = i.wrapping_add(1);
        }
    });
    for _ in 0..40 {
        let mut buf = Vec::new();
        run_model_ls_with(&paths3, &mut buf).expect("model ls failed during unrelated key churn");
        let text = String::from_utf8_lossy(&buf);
        assert!(text.contains("srv  [ready]"), "{text}");
    }
    let churn_wait = Instant::now();
    while (churn_adds.load(Ordering::Relaxed) == 0 || churn_removes.load(Ordering::Relaxed) == 0)
        && churn_wait.elapsed() < Duration::from_secs(5)
    {
        let mut buf = Vec::new();
        run_model_ls_with(&paths3, &mut buf).expect("model ls failed during unrelated key churn");
        thread::sleep(Duration::from_millis(10));
    }
    stop_churn.store(true, Ordering::SeqCst);
    churn_thread.join().unwrap();
    let recorded_err = first_churn_err.lock().unwrap().clone();
    assert!(
        churn_adds.load(Ordering::Relaxed) >= 1,
        "expected >= 1 ApiKey add during churn (first error: {recorded_err:?})"
    );
    assert!(
        churn_removes.load(Ordering::Relaxed) >= 1,
        "expected >= 1 ApiKey remove during churn (first error: {recorded_err:?})"
    );
    assert!(
        recorded_err.is_none(),
        "unexpected ApiKey churn error: {recorded_err:?}"
    );

    // 4. Slow model-key encryption (2.5s > 2s `secrets/` lock timeout) happens OUTSIDE all locks,
    //    so concurrent `ApiKey` list/write operations (as in `key revoke`, `key grant`, `key ls`)
    //    complete immediately without waiting for model encryption!
    let base4 = tmp.path().join("slow-enc");
    fs::create_dir_all(&base4).unwrap();
    let paths4 = SandyardPaths::with_base(&base4);
    let fast_creds = base4.join("fake-fast-creds");
    fs::write(
        &fast_creds,
        "#!/bin/sh\n\
         for a in \"$@\"; do\n\
           case \"$a\" in\n\
             --version) echo 'systemd 257 (257)'; exit 0 ;;\n\
             encrypt|decrypt) cat; exit 0 ;;\n\
           esac\n\
         done\n\
         exit 1\n",
    )
    .unwrap();
    fs::set_permissions(&fast_creds, fs::Permissions::from_mode(0o700)).unwrap();
    store_scoped_with_creds_bin(
        &paths4,
        SecretScope::ApiKey,
        "existing-api",
        b"api-val",
        &fast_creds,
    )
    .unwrap();
    let started_marker = base4.join("enc-started");
    let slow_creds = base4.join("fake-slow-creds");
    fs::write(
        &slow_creds,
        format!(
            "#!/bin/sh\n\
             mode=''\n\
             for a in \"$@\"; do\n\
               case \"$a\" in\n\
                 --version) echo 'systemd 257 (257)'; exit 0 ;;\n\
                 encrypt|decrypt) mode=\"$a\" ;;\n\
               esac\n\
             done\n\
             if [ \"$mode\" = \"encrypt\" ]; then : > '{}'; sleep 2.5; cat; exit 0; fi\n\
             if [ \"$mode\" = \"decrypt\" ]; then cat; exit 0; fi\n\
             exit 1\n",
            started_marker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&slow_creds, fs::Permissions::from_mode(0o700)).unwrap();

    let p4_add = paths4.clone();
    let cert4 = cert.pem_path.clone();
    let creds4 = slow_creds.clone();
    let enc_thread = thread::spawn(move || {
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_model_add_with(
            &p4_add,
            "slow-srv",
            ModelProgram::LlamaServer,
            "127.0.0.1:8443",
            &cert4,
            &["m1".to_owned()],
            true,
            false,
            &mut b"slow-secret\n".as_slice(),
            &mut out,
            &mut err,
            Some(&creds4),
        )
    });
    let wait_start = Instant::now();
    while !started_marker.exists() && wait_start.elapsed() < Duration::from_secs(5) {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(started_marker.exists(), "slow creds helper did not start");

    let api_start = Instant::now();
    let api_list = list_scoped(&paths4, SecretScope::ApiKey).unwrap();
    assert_eq!(api_list, vec!["existing-api".to_owned()]);
    store_scoped_with_creds_bin(
        &paths4,
        SecretScope::ApiKey,
        "second-api",
        b"api-val-2",
        &fast_creds,
    )
    .unwrap();
    let mut ls_during_enc = Vec::new();
    run_model_ls_with(&paths4, &mut ls_during_enc).unwrap();
    assert!(
        api_start.elapsed() < Duration::from_secs(1),
        "ApiKey/model ls ops blocked on slow model encryption: {:?}",
        api_start.elapsed()
    );
    enc_thread.join().unwrap().unwrap();
    let slow_loaded = load_model_server(&paths4, "slow-srv").unwrap();
    assert_eq!(
        read_model_server_key_for_server_with(&paths4, &slow_loaded, Some(&slow_creds))
            .unwrap()
            .unwrap()
            .as_bytes(),
        b"slow-secret"
    );

    // 5. Keyless `model add` while `secrets/` exclusive lock is held:
    //    (a) brand-new keyless server never waits for `secrets/` lock and succeeds immediately;
    //    (b) replacing a keyed server without `--key` still commits the keyless record and warns
    //        on stderr instead of returning "refused" when leftover cleanup cannot lock `secrets/`.
    let base5 = tmp.path().join("keyless-locked-secrets");
    fs::create_dir_all(&base5).unwrap();
    let paths5 = SandyardPaths::with_base(&base5);
    add_model_with_key(
        &paths5,
        "had-key",
        "127.0.0.1:8443",
        &cert.pem_path,
        &["m1"],
        Some("old-key"),
    )
    .unwrap();
    let sdir5 = secrets_dir_path(&paths5).unwrap();
    let sec_lock = fs::File::open(&sdir5).unwrap();
    sec_lock.lock().unwrap();

    let t_new = Instant::now();
    add_model_with_key(
        &paths5,
        "brand-new-keyless",
        "127.0.0.1:8444",
        &cert.pem_path,
        &["m1"],
        None,
    )
    .unwrap();
    assert!(
        t_new.elapsed() < Duration::from_secs(1),
        "brand-new keyless add waited on secrets/ lock: {:?}",
        t_new.elapsed()
    );
    assert!(load_model_server(&paths5, "brand-new-keyless").is_ok());

    let mut out5 = Vec::new();
    let mut err5 = Vec::new();
    run_model_add_with(
        &paths5,
        "had-key",
        ModelProgram::LlamaServer,
        "127.0.0.1:8445",
        &cert.pem_path,
        &["m1".to_owned()],
        false,
        false,
        &mut io::empty(),
        &mut out5,
        &mut err5,
        None,
    )
    .unwrap();
    let err5_str = String::from_utf8_lossy(&err5);
    assert!(
        err5_str.contains("sandyard: warning:") && !err5_str.contains("sandyard: refused:"),
        "{err5_str}"
    );
    let replaced_keyless = load_model_server(&paths5, "had-key").unwrap();
    assert!(!replaced_keyless.has_key());
    assert!(
        read_model_server_key_for_server_with(&paths5, &replaced_keyless, None)
            .unwrap()
            .is_none()
    );
    drop(sec_lock);

    let mut ls5 = Vec::new();
    run_model_ls_with(&paths5, &mut ls5).unwrap();
    let ls5_str = String::from_utf8_lossy(&ls5);
    assert!(ls5_str.contains("had-key  [ready]"), "{ls5_str}");
    assert!(
        ls5_str.contains("Leftover:    1 unused key file(s)"),
        "{ls5_str}"
    );
    let mut rm5_out = Vec::new();
    run_model_rm_with(&paths5, "had-key", &mut rm5_out).unwrap();
    assert!(
        list_scoped(&paths5, SecretScope::ModelServer)
            .unwrap()
            .is_empty()
    );

    // 6. Barrier tests for unlocked pin check: in a private-file store without `.backend`, an
    //    unrelated `ApiKey` reader survives a concurrent model-key replacement (unlinking the old
    //    `model-server.rot.<mark>` slot) BOTH (a) after listing and before opening (`ENOENT`), and
    //    (b) after opening and before `regular()` checks link count (`st_nlink == 0`), while (c) a
    //    genuinely bad `0644` file is still refused on the authoritative shared-lock second look.
    let base6 = tmp.path().join("pin-vanished-barrier");
    fs::create_dir_all(&base6).unwrap();
    let paths6 = SandyardPaths::with_base(&base6);
    store_scoped_with_creds_bin(
        &paths6,
        SecretScope::ApiKey,
        "my-api",
        b"unchanged-api-secret",
        no_creds,
    )
    .unwrap();
    run_model_add_with(
        &paths6,
        "rot",
        ModelProgram::LlamaServer,
        "127.0.0.1:8443",
        &cert.pem_path,
        &["m1".to_owned()],
        true,
        false,
        &mut b"model-key-1\n".as_slice(),
        &mut Vec::new(),
        &mut Vec::new(),
        Some(no_creds),
    )
    .unwrap();

    // 6a. Old model slot unlinked after listing, BEFORE opening (`ENOENT`).
    let b_listed = Arc::new(Barrier::new(2));
    let b_replaced = Arc::new(Barrier::new(2));
    let b_listed_r = Arc::clone(&b_listed);
    let b_replaced_r = Arc::clone(&b_replaced);
    let p6_reader = paths6.clone();
    let reader_before_open = thread::spawn(move || {
        read_scoped_with_pin_hooks(
            &p6_reader,
            SecretScope::ApiKey,
            "my-api",
            Path::new("/nonexistent/systemd-creds"),
            move || {
                b_listed_r.wait();
                b_replaced_r.wait();
            },
            |_| (),
        )
    });
    b_listed.wait();
    run_model_add_with(
        &paths6,
        "rot",
        ModelProgram::LlamaServer,
        "127.0.0.1:8443",
        &cert.pem_path,
        &["m1".to_owned()],
        true,
        false,
        &mut b"model-key-2\n".as_slice(),
        &mut Vec::new(),
        &mut Vec::new(),
        Some(no_creds),
    )
    .unwrap();
    b_replaced.wait();
    let read_api_a = reader_before_open
        .join()
        .unwrap()
        .expect("API key read must survive model-slot unlink before open");
    assert_eq!(read_api_a.as_bytes(), b"unchanged-api-secret");

    // 6b. Old model slot unlinked AFTER opening and BEFORE `regular()` (`st_nlink == 0`).
    let b_opened = Arc::new(Barrier::new(2));
    let b_unlinked = Arc::new(Barrier::new(2));
    let b_opened_r = Arc::clone(&b_opened);
    let b_unlinked_r = Arc::clone(&b_unlinked);
    let p6_reader2 = paths6.clone();
    let mut paused_once = false;
    let reader_after_open = thread::spawn(move || {
        read_scoped_with_pin_hooks(
            &p6_reader2,
            SecretScope::ApiKey,
            "my-api",
            Path::new("/nonexistent/systemd-creds"),
            || (),
            move |entry| {
                if !paused_once && entry.starts_with("model-server.rot.") {
                    paused_once = true;
                    b_opened_r.wait();
                    b_unlinked_r.wait();
                }
            },
        )
    });
    b_opened.wait();
    run_model_add_with(
        &paths6,
        "rot",
        ModelProgram::LlamaServer,
        "127.0.0.1:8443",
        &cert.pem_path,
        &["m1".to_owned()],
        true,
        false,
        &mut b"model-key-3\n".as_slice(),
        &mut Vec::new(),
        &mut Vec::new(),
        Some(no_creds),
    )
    .unwrap();
    b_unlinked.wait();
    let read_api_b = reader_after_open
        .join()
        .unwrap()
        .expect("API key read must survive model-slot unlink after open (nlink == 0)");
    assert_eq!(read_api_b.as_bytes(), b"unchanged-api-secret");

    // 6c. A genuinely wrong-mode `0644` file is STILL refused on the locked second look.
    let bad_file = secrets_dir_path(&paths6)
        .unwrap()
        .join("model-server.badmode");
    fs::write(&bad_file, b"too-open").unwrap();
    fs::set_permissions(&bad_file, fs::Permissions::from_mode(0o644)).unwrap();
    let bad_err = read_scoped_with_pin_hooks(
        &paths6,
        SecretScope::ApiKey,
        "my-api",
        no_creds,
        || (),
        |_| (),
    )
    .unwrap_err();
    assert_eq!(bad_err.kind, RefusalKind::UnsafeFolder, "{bad_err}");
}
