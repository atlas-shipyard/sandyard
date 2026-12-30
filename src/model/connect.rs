//! Pinned TLS 1.3 connection to one owner-named [`ModelServer`].
//!
//! This module takes only a validated [`ModelServer`] (never a raw address or hostname), connects
//! strictly to its single numeric `IP:PORT` after re-checking [`check_model_ip`], and completes a
//! fresh TLS 1.3 handshake within one overall deadline before returning [`ModelTlsStream`], so
//! zero application bytes can leave to an unverified peer and a slow/dripping peer cannot hold
//! the connection past the deadline.
//!
//! Verification compares the server's presented end-entity certificate DER bytes byte-for-byte
//! against the pinned certificate (ignoring issuer chains and subject names) and delegates TLS 1.3
//! `CertificateVerify` signature checking to `rustls::crypto::verify_tls13_signature`, proving the
//! peer holds the pinned certificate's private key on every connection. Session resumption and
//! early data are disabled so every connection proves the key anew (accepting both
//! [`HandshakeKind::Full`] and [`HandshakeKind::FullWithHelloRetryRequest`], while refusing
//! [`HandshakeKind::Resumed`]).

use std::fmt;
use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    AlertDescription, CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct,
    Error as TlsError, HandshakeKind, OtherError, PeerIncompatible, ProtocolVersion,
    SignatureScheme, StreamOwned,
};

use crate::model::{ModelServer, check_model_ip, ct_bytes_eq, verify_server_unchanged};
use crate::secrets::SecretBytes;
use crate::types::{Refusal, RefusalKind, SandyardPaths, SandyardResult};

/// Default overall deadline for TCP connection and TLS 1.3 greeting to a model server.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// A verified TLS 1.3 connection to one owner-named [`ModelServer`].
///
/// Can only be constructed after a full TLS 1.3 handshake proves the peer holds the private key of
/// the pinned certificate. Once constructed, the greeting timeout is cleared so long-running model
/// responses are not cut off by the handshake deadline; callers may set their own I/O timeouts.
pub struct ModelTlsStream {
    stream: StreamOwned<ClientConnection, TcpStream>,
    server: ModelServer,
}

impl fmt::Debug for ModelTlsStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModelTlsStream")
            .field("name", &self.server.name())
            .field("address", &self.server.address())
            .field("certificate_sha256", &self.server.certificate_sha256())
            .finish()
    }
}

impl ModelTlsStream {
    /// Returns the verified [`ModelServer`] this connection proved.
    pub fn server(&self) -> &ModelServer {
        &self.server
    }

    /// Sets the read timeout on the underlying TCP socket for application traffic.
    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.stream.sock.set_read_timeout(timeout)
    }

    /// Sets the write timeout on the underlying TCP socket for application traffic.
    pub fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.stream.sock.set_write_timeout(timeout)
    }

    /// The socket itself, to wait for it and to limit what the kernel keeps for it.
    pub(crate) fn socket(&self) -> &TcpStream {
        &self.stream.sock
    }

    /// Whether a part of what was written still waits here.
    pub(crate) fn unsent(&self) -> bool {
        self.stream.conn.wants_write()
    }

    /// Sends what it can without waiting: first what waits here, or, if nothing does, the beginning
    /// of `from`. Returns how much of `from` it took, and how many bytes the socket took. Unlike
    /// [`Write::write`] it never reads, so that nothing the server says looks like progress.
    pub(crate) fn write_now(&mut self, from: &[u8]) -> io::Result<(usize, usize)> {
        let taken = match self.unsent() {
            true => 0,
            false => self.stream.conn.writer().write(from)?,
        };
        let StreamOwned { conn, sock } = &mut self.stream;
        let mut gone = 0;
        while conn.wants_write() {
            match conn.write_tls(sock) {
                Ok(0) => return Err(ErrorKind::WriteZero.into()),
                Ok(size) => gone += size,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
        Ok((taken, gone))
    }

    /// Reads what has come of the answer, also while the server takes nothing more from us, where
    /// [`Read::read`] would first send the rest. On a socket that does not wait, it ends with
    /// [`ErrorKind::WouldBlock`] when nothing is there.
    pub(crate) fn read_now(&mut self, into: &mut [u8]) -> io::Result<usize> {
        let StreamOwned { conn, sock } = &mut self.stream;
        loop {
            match conn.reader().read(into) {
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                read => return read,
            }
            conn.read_tls(sock)?;
            conn.process_new_packets().map_err(io::Error::other)?;
        }
    }

    /// Reads the optional stored key/password bound to this proved server under the models lock.
    pub fn read_key(&self, paths: &SandyardPaths) -> SandyardResult<Option<SecretBytes>> {
        crate::model::read_model_server_key(paths, self)
    }
}

impl Read for ModelTlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.read(buf)
    }
}

impl Write for ModelTlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Reusable TLS 1.3 connector bound to exactly one [`ModelServer`].
///
/// Shares the immutable [`ClientConfig`] across connections while keeping session resumption and
/// early data disabled, so every connection performs a full TLS 1.3 handshake proving possession
/// of the pinned certificate's private key.
pub struct ModelConnector {
    server: ModelServer,
    tls_config: Arc<ClientConfig>,
}

impl fmt::Debug for ModelConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModelConnector")
            .field("name", &self.server.name())
            .field("address", &self.server.address())
            .field("certificate_sha256", &self.server.certificate_sha256())
            .finish()
    }
}

impl ModelConnector {
    /// Builds a connector for `server`, re-checking its address range and pinning its exact
    /// certificate DER bytes for TLS 1.3 without session resumption.
    pub fn new(server: ModelServer) -> SandyardResult<Self> {
        recheck_server_address(&server)?;
        let tls_config = pinned_tls13_config(server.certificate_der())?;
        Ok(Self { server, tls_config })
    }

    pub fn server(&self) -> &ModelServer {
        &self.server
    }

    /// Opens one fresh TCP + TLS 1.3 connection to `self.server`, completing the full greeting
    /// within one overall deadline `timeout` and proving the pinned certificate and key before
    /// returning. Does not re-read the owner's list on disk (use [`Self::connect_checked`] when
    /// the store is reachable).
    pub fn connect(&self, timeout: Duration) -> SandyardResult<ModelTlsStream> {
        recheck_server_address(&self.server)?;
        let addr = self.server.address();
        let name = self.server.name();
        let deadline = Instant::now() + timeout;

        let tcp_wait = remaining_before(deadline, name, addr)?;
        let tcp = TcpStream::connect_timeout(&addr, tcp_wait).map_err(|e| {
            if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) {
                timeout_refusal(name, addr)
            } else {
                Refusal::new(
                    RefusalKind::NetworkBlocked,
                    format!("Could not connect to model server `{name}` at {addr}: {e}."),
                )
                .with_hint("Check that the model server is running at the pinned address and port.")
            }
        })?;
        let _ = tcp.set_nodelay(true);

        let server_name = ServerName::IpAddress(addr.ip().into());
        let connection =
            ClientConnection::new(Arc::clone(&self.tls_config), server_name).map_err(|e| {
                Refusal::new(
                    RefusalKind::InternalError,
                    format!("Could not start TLS 1.3 client for model server: {e}."),
                )
            })?;
        let mut stream = StreamOwned::new(connection, tcp);

        // Enforce one single deadline across TCP connect and the entire TLS 1.3 greeting.
        // We drive one `write_tls` / `read_tls` syscall per iteration (rather than `complete_io`,
        // which loops internally with the initial timeout) and tighten the socket timeout to the
        // remaining time before every syscall, so even a server dripping 1 byte every 200 ms
        // cannot hold the connection past `timeout`.
        while stream.conn.is_handshaking() {
            while stream.conn.wants_write() {
                let left = remaining_before(deadline, name, addr)?;
                stream.sock.set_write_timeout(Some(left)).map_err(|e| {
                    Refusal::new(
                        RefusalKind::NetworkBlocked,
                        format!("Could not configure socket timeouts for model server: {e}."),
                    )
                })?;
                match stream.conn.write_tls(&mut stream.sock) {
                    Ok(0) => {
                        return Err(classify_handshake_error(
                            name,
                            addr,
                            &io::Error::new(
                                ErrorKind::WriteZero,
                                "peer closed during TLS 1.3 greeting",
                            ),
                        ));
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => {
                        if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock)
                            || Instant::now() >= deadline
                        {
                            return Err(timeout_refusal(name, addr));
                        }
                        return Err(classify_handshake_error(name, addr, &e));
                    }
                }
            }
            if !stream.conn.is_handshaking() {
                break;
            }
            if stream.conn.wants_read() {
                let left = remaining_before(deadline, name, addr)?;
                stream.sock.set_read_timeout(Some(left)).map_err(|e| {
                    Refusal::new(
                        RefusalKind::NetworkBlocked,
                        format!("Could not configure socket timeouts for model server: {e}."),
                    )
                })?;
                match stream.conn.read_tls(&mut stream.sock) {
                    Ok(0) => {
                        return Err(classify_handshake_error(
                            name,
                            addr,
                            &io::Error::new(
                                ErrorKind::UnexpectedEof,
                                "peer closed before completing TLS 1.3 greeting",
                            ),
                        ));
                    }
                    Ok(_) => {
                        if let Err(tls_err) = stream.conn.process_new_packets() {
                            if let Ok(alert_left) = remaining_before(deadline, name, addr) {
                                let _ = stream.sock.set_write_timeout(Some(alert_left));
                                let _ = stream.conn.write_tls(&mut stream.sock);
                            }
                            return Err(classify_tls_error(name, addr, &tls_err));
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => {
                        if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock)
                            || Instant::now() >= deadline
                        {
                            return Err(timeout_refusal(name, addr));
                        }
                        return Err(classify_handshake_error(name, addr, &e));
                    }
                }
            }
        }
        // Flush any remaining handshake flight (such as ClientFinished) under the same deadline.
        while stream.conn.wants_write() {
            let left = remaining_before(deadline, name, addr)?;
            stream.sock.set_write_timeout(Some(left)).map_err(|e| {
                Refusal::new(
                    RefusalKind::NetworkBlocked,
                    format!("Could not configure socket timeouts for model server: {e}."),
                )
            })?;
            match stream.conn.write_tls(&mut stream.sock) {
                Ok(0) => {
                    return Err(classify_handshake_error(
                        name,
                        addr,
                        &io::Error::new(
                            ErrorKind::WriteZero,
                            "peer closed while finishing TLS 1.3 greeting",
                        ),
                    ));
                }
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => {
                    if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock)
                        || Instant::now() >= deadline
                    {
                        return Err(timeout_refusal(name, addr));
                    }
                    return Err(classify_handshake_error(name, addr, &e));
                }
            }
        }

        // Verify the overall greeting deadline has not expired after the final handshake write.
        let _ = remaining_before(deadline, name, addr)?;

        // Defense in depth after the handshake finishes, before any application byte can be sent.
        if stream.conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
            return Err(tls_refusal(name, "did not negotiate TLS 1.3"));
        }
        match stream.conn.handshake_kind() {
            Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest) => {}
            _ => {
                return Err(tls_refusal(
                    name,
                    "did not complete a full TLS 1.3 handshake",
                ));
            }
        }
        if !matches!(stream.conn.alpn_protocol(), None | Some(b"http/1.1")) {
            return Err(tls_refusal(
                name,
                "negotiated an unsupported application protocol",
            ));
        }
        let peer_ok = stream
            .conn
            .peer_certificates()
            .and_then(|certs| certs.first())
            .is_some_and(|cert| ct_bytes_eq(cert.as_ref(), self.server.certificate_der()));
        if !peer_ok {
            return Err(tls_refusal(name, "did not present the pinned certificate"));
        }

        // Clear the greeting timeout so callers can set their own application I/O timeouts without
        // being cut off by the handshake deadline.
        let _ = stream.sock.set_read_timeout(None);
        let _ = stream.sock.set_write_timeout(None);

        Ok(ModelTlsStream {
            stream,
            server: self.server.clone(),
        })
    }

    /// Re-verifies that `self.server` is still present and unchanged in the owner's store before
    /// opening any TCP connection, then connects with [`Self::connect`]. `timeout` bounds the TCP
    /// connection and TLS 1.3 greeting after the store check completes.
    pub fn connect_checked(
        &self,
        paths: &SandyardPaths,
        timeout: Duration,
    ) -> SandyardResult<ModelTlsStream> {
        verify_server_unchanged(paths, &self.server)?;
        self.connect(timeout)
    }
}

/// Re-verifies that `server` is still present and unchanged in the owner's store before opening
/// any TCP connection, then opens one verified TLS 1.3 connection. `timeout` bounds the TCP
/// connection and TLS 1.3 greeting after the store check completes.
pub fn connect_checked(
    paths: &SandyardPaths,
    server: &ModelServer,
    timeout: Duration,
) -> SandyardResult<ModelTlsStream> {
    verify_server_unchanged(paths, server)?;
    connect_without_store_check(server, timeout)
}

/// Opens one verified TLS 1.3 connection to `server` without re-reading the owner's store on disk.
/// Prefer [`connect_checked`] whenever the owner's store is accessible.
pub fn connect_without_store_check(
    server: &ModelServer,
    timeout: Duration,
) -> SandyardResult<ModelTlsStream> {
    ModelConnector::new(server.clone())?.connect(timeout)
}

fn remaining_before(
    deadline: Instant,
    name: &str,
    addr: std::net::SocketAddr,
) -> SandyardResult<Duration> {
    match deadline.checked_duration_since(Instant::now()) {
        Some(left) if !left.is_zero() => Ok(left),
        _ => Err(timeout_refusal(name, addr)),
    }
}

fn timeout_refusal(name: &str, addr: std::net::SocketAddr) -> Refusal {
    Refusal::new(
        RefusalKind::NetworkBlocked,
        format!(
            "Timed out waiting for the TLS 1.3 greeting from model server `{name}` at {addr}; no \
             request bytes were sent."
        ),
    )
    .with_hint("Check that the model server is responsive and speaks TLS 1.3.")
}

fn classify_tls_error(name: &str, addr: std::net::SocketAddr, tls_err: &TlsError) -> Refusal {
    match tls_err {
        TlsError::InvalidCertificate(CertificateError::Other(other))
            if other.0.is::<PinnedCertMismatch>() =>
        {
            return Refusal::new(
                RefusalKind::NetworkBlocked,
                format!(
                    "Model server `{name}` at {addr} shows another certificate than the \
                     pinned one; no request bytes were sent."
                ),
            )
            .with_hint(crate::printed::model_add_hint(
                name,
                format!(
                    "Check the server's certificate with `openssl x509 -in FILE -noout \
                     -fingerprint -sha256` and update it with `sandyard model add {name} ...` if \
                     it changed on purpose."
                ),
            ));
        }
        TlsError::InvalidCertificate(CertificateError::BadSignature) => {
            return Refusal::new(
                RefusalKind::NetworkBlocked,
                format!(
                    "Model server `{name}` at {addr} presented the pinned certificate but \
                     failed the TLS 1.3 signature check (wrong private key); no request bytes \
                     were sent."
                ),
            )
            .with_hint(
                "Verify that the server holds the private key matching the pinned certificate.",
            );
        }
        TlsError::PeerIncompatible(_)
        | TlsError::AlertReceived(AlertDescription::ProtocolVersion) => {
            return Refusal::new(
                RefusalKind::NetworkBlocked,
                format!(
                    "Model server `{name}` at {addr} does not speak TLS 1.3 ({tls_err}); no \
                     request bytes were sent."
                ),
            )
            .with_hint("Enable TLS 1.3 on the model server; TLS 1.2 and plain HTTP are refused.");
        }
        TlsError::NoCertificatesPresented | TlsError::InappropriateHandshakeMessage { .. } => {
            return Refusal::new(
                RefusalKind::NetworkBlocked,
                format!(
                    "Model server `{name}` at {addr} sent no valid TLS 1.3 certificate \
                     ({tls_err}); no request bytes were sent."
                ),
            )
            .with_hint("Configure the model server to serve its pinned TLS 1.3 certificate.");
        }
        TlsError::InvalidMessage(_) | TlsError::InappropriateMessage { .. } => {
            return Refusal::new(
                RefusalKind::NetworkBlocked,
                format!(
                    "Model server `{name}` at {addr} did not speak TLS 1.3 ({tls_err}); no \
                     request bytes were sent."
                ),
            )
            .with_hint("Plain HTTP is refused; configure the model server with TLS 1.3.");
        }
        _ => {}
    }
    Refusal::new(
        RefusalKind::NetworkBlocked,
        format!(
            "TLS 1.3 greeting with model server `{name}` at {addr} failed ({tls_err}); no request \
             bytes were sent."
        ),
    )
    .with_hint("Check that the model server speaks TLS 1.3 with the pinned certificate and key.")
}

fn classify_handshake_error(name: &str, addr: std::net::SocketAddr, err: &io::Error) -> Refusal {
    if let Some(tls_err) = err.get_ref().and_then(|e| e.downcast_ref::<TlsError>()) {
        return classify_tls_error(name, addr, tls_err);
    }
    Refusal::new(
        RefusalKind::NetworkBlocked,
        format!(
            "TLS 1.3 greeting with model server `{name}` at {addr} failed ({err}); no request \
             bytes were sent."
        ),
    )
    .with_hint("Check that the model server speaks TLS 1.3 with the pinned certificate and key.")
}

fn recheck_server_address(server: &ModelServer) -> SandyardResult<()> {
    let addr = server.address();
    if addr.port() == 0 {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            "Model server port must not be 0.",
        ));
    }
    let _ = check_model_ip(addr.ip())?;
    Ok(())
}

fn tls_refusal(name: &str, detail: &str) -> Refusal {
    Refusal::new(
        RefusalKind::NetworkBlocked,
        format!("Model server `{name}` {detail}; no request bytes were sent."),
    )
}

#[derive(Debug)]
struct PinnedCertMismatch;

impl fmt::Display for PinnedCertMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("server certificate does not match the pinned certificate")
    }
}

impl std::error::Error for PinnedCertMismatch {}

// The `ring` provider is the one of every other TLS connection of Sandyard.
#[allow(deprecated)]
fn pinned_tls13_config(pinned_der: &[u8]) -> SandyardResult<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PinnedCertVerifier {
        pinned_der: pinned_der.to_vec(),
        provider: Arc::clone(&provider),
    });
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| {
            Refusal::new(
                RefusalKind::InternalError,
                format!("Could not configure TLS 1.3 for model server: {e}."),
            )
        })?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

struct PinnedCertVerifier {
    pinned_der: Vec<u8>,
    provider: Arc<CryptoProvider>,
}

impl fmt::Debug for PinnedCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedCertVerifier")
            .field("pinned_der_len", &self.pinned_der.len())
            .finish()
    }
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if ct_bytes_eq(end_entity.as_ref(), &self.pinned_der) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::InvalidCertificate(CertificateError::Other(
                OtherError(Arc::new(PinnedCertMismatch)),
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        // Model servers are strictly TLS 1.3; TLS 1.2 is never accepted.
        Err(TlsError::PeerIncompatible(
            PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        if !ct_bytes_eq(cert.as_ref(), &self.pinned_der) {
            return Err(TlsError::InvalidCertificate(CertificateError::Other(
                OtherError(Arc::new(PinnedCertMismatch)),
            )));
        }
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
