//! Proc macros that fetch a server's certificate chains at compile time,
//! verify them against the host's native trust store, and embed the trusted
//! root CA certificates as PEM or DER literals.
//!
//! **Warning:** The author is not a cryptography expert, and this crate was
//! created with the assistance of AI. Review the code and assess whether it
//! meets your security requirements before using it in production.

use base64::Engine;
use proc_macro::{Delimiter, Group, Ident, Literal, Punct, Spacing, Span, TokenStream, TokenTree};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, TrustAnchor, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::ffi::CString;
use std::sync::{Arc, Mutex, OnceLock};

/// Returns the root certificates that the given server's chains lead to, as a
/// `&'static core::ffi::CStr` containing PEM.
///
/// Accepts `"host"` (port 443) or `"host:port"`.
///
/// ```ignore
/// const ROOTS: &core::ffi::CStr = pinned_roots::pem_cstr!("example.com");
/// ```
#[proc_macro]
pub fn pem_cstr(input: TokenStream) -> TokenStream {
    let (host, port) = parse_server(input);
    let pem = CString::new(encode_pem(&fetch_roots(&host, port))).expect("PEM contains no NUL");
    TokenTree::Literal(Literal::c_string(&pem)).into()
}

/// Returns the root certificates that the given server's chains lead to, as a
/// `&'static str` containing PEM.
///
/// Accepts `"host"` (port 443) or `"host:port"`.
///
/// ```ignore
/// const ROOTS: &str = pinned_roots::pem!("example.com");
/// ```
#[proc_macro]
pub fn pem(input: TokenStream) -> TokenStream {
    let (host, port) = parse_server(input);
    let pem = encode_pem(&fetch_roots(&host, port));
    TokenTree::Literal(Literal::string(&pem)).into()
}

/// Returns the root certificates that the given server's chains lead to, as a
/// `&'static [&'static [u8]]` of DER-encoded certificates.
///
/// Accepts `"host"` (port 443) or `"host:port"`.
///
/// ```ignore
/// const ROOTS: &[&[u8]] = pinned_roots::der!("example.com");
/// ```
#[proc_macro]
pub fn der(input: TokenStream) -> TokenStream {
    let (host, port) = parse_server(input);
    let roots = fetch_roots(&host, port);

    let mut elements = TokenStream::new();
    for (i, der) in roots.iter().enumerate() {
        if i > 0 {
            elements.extend([TokenTree::Punct(Punct::new(',', Spacing::Alone))]);
        }
        // `b"..." as &[u8]` coerces each fixed-size byte array to a slice so
        // certificates of different lengths share a single array element type.
        elements.extend([
            TokenTree::Literal(Literal::byte_string(der)),
            TokenTree::Ident(Ident::new("as", Span::call_site())),
            TokenTree::Punct(Punct::new('&', Spacing::Alone)),
            TokenTree::Group(Group::new(
                Delimiter::Bracket,
                TokenStream::from(TokenTree::Ident(Ident::new("u8", Span::call_site()))),
            )),
        ]);
    }

    TokenStream::from_iter([
        TokenTree::Punct(Punct::new('&', Spacing::Alone)),
        TokenTree::Group(Group::new(Delimiter::Bracket, elements)),
    ])
}

fn parse_server(input: TokenStream) -> (String, u16) {
    let mut tokens = input.into_iter();
    let Some(TokenTree::Literal(literal)) = tokens.next() else {
        panic!("expected a server hostname string literal");
    };
    assert!(tokens.next().is_none(), "expected a single string literal");
    let s = literal.to_string();
    let Some(server) = s.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        panic!("expected a string literal");
    };
    assert!(
        !server.contains(['\\', '"']),
        "expected a plain hostname string literal"
    );
    match server.split_once(':') {
        Some((host, port)) => (
            host.to_owned(),
            port.parse()
                .unwrap_or_else(|e| panic!("invalid port in {server}: {e}")),
        ),
        None => (server.to_owned(), 443),
    }
}

/// The roots that `server`'s chains lead to, as sorted, deduplicated DER.
fn fetch_roots(server: &str, port: u16) -> Vec<Vec<u8>> {
    let mut roots = Vec::<Vec<u8>>::new();
    // Servers can have both an ECDSA and an RSA certificate, and choose between
    // them by the signature algorithms the client offers.
    for rsa in [false, true] {
        let Some((end_entity, intermediates)) = chain(server, port, rsa) else {
            continue;
        };
        let root = verify(server, &end_entity, &intermediates);
        roots.push(root.as_ref().to_vec());
    }
    assert!(!roots.is_empty(), "{server} presented no certificates");
    roots.sort();
    roots.dedup();
    roots
}

fn encode_pem(roots: &[Vec<u8>]) -> String {
    let mut pem = String::new();
    for der in roots {
        pem.push_str("-----BEGIN CERTIFICATE-----\n");
        let base64 = base64::engine::general_purpose::STANDARD.encode(der);
        for line in base64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(line).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
    }
    pem
}

struct NativeRoots {
    ders: Vec<CertificateDer<'static>>,
    anchors: Vec<TrustAnchor<'static>>,
}

fn native_roots() -> &'static NativeRoots {
    static ROOTS: OnceLock<NativeRoots> = OnceLock::new();
    ROOTS.get_or_init(|| {
        let result = rustls_native_certs::load_native_certs();
        assert!(
            !result.certs.is_empty(),
            "failed to load native root certificates: {:?}",
            result.errors
        );
        let mut ders = Vec::with_capacity(result.certs.len());
        let mut anchors = Vec::with_capacity(result.certs.len());
        for cert in result.certs {
            if let Ok(anchor) = webpki::anchor_from_trusted_cert(&cert) {
                anchors.push(anchor.to_owned());
                ders.push(cert);
            }
        }
        NativeRoots { ders, anchors }
    })
}

/// Verifies the chain against the host's native root store (signatures,
/// validity, hostname, and only the intermediates the server sent — matching
/// what the target device receives), and returns the matched root certificate.
fn verify(
    server: &str,
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
) -> &'static CertificateDer<'static> {
    let native = native_roots();
    let cert = webpki::EndEntityCert::try_from(end_entity)
        .unwrap_or_else(|e| panic!("{server} sent an invalid certificate: {e}"));
    let path = cert
        .verify_for_usage(
            provider().signature_verification_algorithms.all,
            &native.anchors,
            intermediates,
            UnixTime::now(),
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )
        .unwrap_or_else(|e| panic!("failed to verify {server}'s certificate chain: {e}"));
    let server_name = ServerName::try_from(server)
        .unwrap_or_else(|e| panic!("invalid server name {server}: {e}"));
    cert.verify_is_valid_for_subject_name(&server_name)
        .unwrap_or_else(|e| panic!("{server}'s certificate is not valid for {server}: {e}"));
    let idx = native
        .anchors
        .iter()
        .position(|a| std::ptr::eq(a, path.anchor()))
        .expect("verified path anchor came from native_roots");
    &native.ders[idx]
}

/// *ring*'s crypto, which rustls deprecated for lacking post-quantum key
/// exchange (and offers no other way to construct). That protects recorded
/// traffic from future decryption, but these handshakes stop at the
/// certificates, before anything is sent.
#[allow(deprecated)]
fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// The end-entity and intermediate certificates that `server` presents to a
/// client that only supports RSA signatures, or only others. `None` if it has
/// no such certificate.
fn chain(
    server: &str,
    port: u16,
    rsa: bool,
) -> Option<(CertificateDer<'static>, Vec<CertificateDer<'static>>)> {
    let capture = Arc::new(CaptureChain {
        rsa,
        chain: Mutex::new(None),
    });
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(capture.clone())
        .with_no_client_auth();
    let mut connection =
        rustls::ClientConnection::new(Arc::new(config), server.to_owned().try_into().unwrap())
            .unwrap();
    let mut socket = std::net::TcpStream::connect((server, port))
        .unwrap_or_else(|e| panic!("connecting to {server}:{port}: {e}"));
    // Ends with the error that `CaptureChain` returns once it has the chain.
    while connection.complete_io(&mut socket).is_ok() && connection.is_handshaking() {}
    capture.chain.lock().unwrap().take()
}

/// Takes the server's certificates and ends the handshake.
#[derive(Debug)]
struct CaptureChain {
    /// Whether to offer only RSA signatures, or only others.
    rsa: bool,
    chain: Mutex<Option<(CertificateDer<'static>, Vec<CertificateDer<'static>>)>>,
}

impl ServerCertVerifier for CaptureChain {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        *self.chain.lock().unwrap() = Some((
            end_entity.clone().into_owned(),
            intermediates
                .iter()
                .map(|c| c.clone().into_owned())
                .collect(),
        ));
        Err(rustls::Error::General("got the chain".into()))
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        unreachable!("the handshake ends at the certificates")
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        unreachable!("the handshake ends at the certificates")
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        use SignatureScheme::*;
        provider()
            .signature_verification_algorithms
            .supported_schemes()
            .into_iter()
            .filter(|scheme| {
                matches!(
                    scheme,
                    RSA_PKCS1_SHA256
                        | RSA_PKCS1_SHA384
                        | RSA_PKCS1_SHA512
                        | RSA_PSS_SHA256
                        | RSA_PSS_SHA384
                        | RSA_PSS_SHA512
                ) == self.rsa
            })
            .collect()
    }
}
