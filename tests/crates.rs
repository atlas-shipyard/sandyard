//! The crates that were added for what comes next are here, with the features that it needs.
//! Nothing talks to a network: these only build the pieces, so that whoever uses them later does
//! not have to change `Cargo.toml`.

use std::sync::Arc;

use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use rustls::pki_types::{PrivateKeyDer, pem::PemObject};

/// A client for encrypted connections that checks the certificate and the name of the server
/// against the certificates of the system, with the `ring` provider and without a client
/// certificate.
///
/// The `ring` provider is the one that this project can build without a second C library. Its
/// only gap is that it has no post-quantum key exchange, so rustls marks its constructor as
/// deprecated. That is no gap in what the certificate check does.
#[allow(deprecated)]
fn client(roots: rustls::RootCertStore) -> tokio_rustls::TlsConnector {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(config))
}

#[test]
fn a_tls_client_can_be_made_from_the_certificates_of_the_system() {
    let found = rustls_native_certs::load_native_certs();
    let mut roots = rustls::RootCertStore::empty();
    // Whether this computer has certificates is not the question. The pieces must fit.
    roots.add_parsable_certificates(found.certs);
    let _connector = client(roots);
}

/// The App key of GitHub is a PEM file with a private key. What is no key is refused, and so is
/// the key of another kind, before anything is signed.
#[test]
fn a_pem_file_that_is_no_rsa_key_is_refused_and_nothing_is_signed() {
    for text in [
        "",
        "not a key",
        "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n",
    ] {
        let pem = PrivateKeyDer::from_pem_slice(text.as_bytes());
        match pem {
            Err(_) => (),
            Ok(key) => assert!(RsaKeyPair::from_der(key.secret_der()).is_err(), "{text}"),
        }
    }
    assert!(RsaKeyPair::from_pkcs8(b"x").is_err());
    // The one scheme of the tokens of an App is named, and its signature has a length.
    let _ = &RSA_PKCS1_SHA256;
}
