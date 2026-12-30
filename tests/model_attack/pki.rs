//! Ephemeral X.509 v3 PKI generation and wrong-key TLS 1.3 signer for `tests/model_attack/`.
//!
//! All certificates and private keys are generated at runtime inside a temporary directory via
//! `/usr/bin/openssl`; nothing private or key-like is stored in the repository.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use rustls::crypto::ring::sign::any_supported_type;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{ServerConfig, SignatureAlgorithm, SignatureScheme};

fn run_openssl(args: &[&str], dir: &Path) {
    let out = Command::new("/usr/bin/openssl")
        .env_clear()
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run /usr/bin/openssl");
    assert!(
        out.status.success(),
        "openssl {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Generated throwaway PKI for one attack session.
pub struct AttackPki {
    pub pinned_cert_pem: PathBuf,
    pub pinned_key_pem: PathBuf,
    pub pinned_cert_der: CertificateDer<'static>,
    pub ca_signed_sibling_cert_pem: PathBuf,
    pub ca_signed_sibling_key_pem: PathBuf,
    pub other_cert_pem: PathBuf,
    pub other_key_pem: PathBuf,
    pub pinned_tls13_config: Arc<ServerConfig>,
    pub pinned_tls12_config: Arc<ServerConfig>,
    pub wrong_cert_tls13_config: Arc<ServerConfig>,
    pub sibling_ca_tls13_config: Arc<ServerConfig>,
    pub pinned_cert_wrong_key_tls13_config: Arc<ServerConfig>,
}

impl AttackPki {
    /// Generates an ephemeral CA, a pinned server cert (signed by that CA), a sibling cert signed
    /// by the same CA, and an unrelated self-signed cert, plus five `rustls::ServerConfig`s.
    /// `cn_sentinel` is embedded in the server CN so log-leakage checks can assert it never
    /// appears in Sandyard logs.
    pub fn generate(dir: &Path, cn_sentinel: &str) -> Self {
        fs::create_dir_all(dir).expect("create pki dir");

        // 1. Throwaway CA.
        run_openssl(
            &[
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-subj",
                "/CN=AttackTestCA",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
                "-days",
                "2",
                "-keyout",
                "ca.key",
                "-out",
                "ca.pem",
            ],
            dir,
        );

        // 2. Pinned server certificate (ECDSA P-256, signed by throwaway CA).
        let (pinned_cert_pem, pinned_key_pem) =
            make_ca_leaf(dir, "pinned", &format!("pinned-{cn_sentinel}"));

        // 3. Sibling certificate signed by the SAME CA (must be refused by exact DER pinning).
        let (ca_signed_sibling_cert_pem, ca_signed_sibling_key_pem) =
            make_ca_leaf(dir, "sibling", &format!("sibling-{cn_sentinel}"));

        // 4. Unrelated self-signed certificate (also provides the wrong private key for #5).
        let other_cert_pem = dir.join("other.pem");
        let other_key_pem = dir.join("other.key");
        run_openssl(
            &[
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-subj",
                &format!("/CN=other-{cn_sentinel}"),
                "-days",
                "2",
                "-keyout",
                "other.key",
                "-out",
                "other.pem",
            ],
            dir,
        );

        let pinned_cert = load_cert(&pinned_cert_pem);
        let pinned_key = load_key(&pinned_key_pem);
        let sibling_cert = load_cert(&ca_signed_sibling_cert_pem);
        let sibling_key = load_key(&ca_signed_sibling_key_pem);
        let other_cert = load_cert(&other_cert_pem);
        let other_key = load_key(&other_key_pem);

        let pinned_tls13_config =
            build_tls_config(vec![pinned_cert.clone()], pinned_key.clone_key(), true);
        let pinned_tls12_config =
            build_tls_config(vec![pinned_cert.clone()], pinned_key.clone_key(), false);
        let wrong_cert_tls13_config =
            build_tls_config(vec![other_cert], other_key.clone_key(), true);
        let sibling_ca_tls13_config = build_tls_config(vec![sibling_cert], sibling_key, true);

        // Present the EXACT pinned certificate DER bytes, but sign TLS 1.3 CertificateVerify with
        // `other_key` (a different ECDSA P-256 private key).
        let wrong_signing_key: Arc<dyn SigningKey> = Arc::new(WrongKeySigner {
            inner: any_supported_type(&other_key).expect("parse wrong signing key"),
        });
        let wrong_ck = Arc::new(CertifiedKey::new(
            vec![pinned_cert.clone()],
            wrong_signing_key,
        ));
        let pinned_cert_wrong_key_tls13_config = build_tls13_with_resolver(wrong_ck);

        Self {
            pinned_cert_pem,
            pinned_key_pem,
            pinned_cert_der: pinned_cert,
            ca_signed_sibling_cert_pem,
            ca_signed_sibling_key_pem,
            other_cert_pem,
            other_key_pem,
            pinned_tls13_config,
            pinned_tls12_config,
            wrong_cert_tls13_config,
            sibling_ca_tls13_config,
            pinned_cert_wrong_key_tls13_config,
        }
    }
}

fn make_ca_leaf(dir: &Path, stem: &str, cn: &str) -> (PathBuf, PathBuf) {
    let key = format!("{stem}.key");
    let csr = format!("{stem}.csr");
    let ext = format!("{stem}.ext");
    let pem = format!("{stem}.pem");
    run_openssl(
        &[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-subj",
            &format!("/CN={cn}"),
            "-keyout",
            &key,
            "-out",
            &csr,
        ],
        dir,
    );
    fs::write(
        dir.join(&ext),
        "basicConstraints=critical,CA:FALSE\n\
         keyUsage=critical,digitalSignature\n\
         extendedKeyUsage=serverAuth\n\
         subjectAltName=IP:127.0.0.1,IP:::1\n",
    )
    .expect("write ext file");
    run_openssl(
        &[
            "x509",
            "-req",
            "-in",
            &csr,
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-days",
            "2",
            "-extfile",
            &ext,
            "-out",
            &pem,
        ],
        dir,
    );
    (dir.join(pem), dir.join(key))
}

fn load_cert(path: &Path) -> CertificateDer<'static> {
    CertificateDer::from_pem_file(path).expect("load PEM certificate")
}

fn load_key(path: &Path) -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_file(path).expect("load PEM private key")
}

#[allow(deprecated)]
fn build_tls_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    tls13: bool,
) -> Arc<ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let versions: &[&rustls::SupportedProtocolVersion] = if tls13 {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS12]
    };
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .expect("build tls server versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("build tls server cert");
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

#[allow(deprecated)]
fn build_tls13_with_resolver(ck: Arc<CertifiedKey>) -> Arc<ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("build tls13 wrong-key server")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(FixedCertResolver(ck)));
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

#[derive(Debug)]
struct FixedCertResolver(Arc<CertifiedKey>);

impl rustls::server::ResolvesServerCert for FixedCertResolver {
    fn resolve(&self, _client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

struct WrongKeySigner {
    inner: Arc<dyn SigningKey>,
}

impl fmt::Debug for WrongKeySigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WrongKeySigner")
    }
}

impl SigningKey for WrongKeySigner {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        self.inner.choose_scheme(offered)
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.inner.algorithm()
    }
}
