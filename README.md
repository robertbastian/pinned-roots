# pinned-roots

> **Warning:** The author is not a cryptography expert, and this crate was created with the assistance of AI. Review the code and assess whether it meets your security requirements before using it in production.

Proc macros that connect to a TLS server at compile time, verify its certificate chains against the host's native trust store, and embed the trusted root CA certificate(s) as static literals.

Useful on embedded / `no_std` targets where embedding a full root CA bundle is too large, and per-server root pinning also allows unused servers' certificates to be dead-code-eliminated.

## Usage

```rust
use core::ffi::CStr;

const ROOTS_CSTR: &CStr = pinned_roots::pem_cstr!("example.com");
const ROOTS_PEM: &str = pinned_roots::pem!("example.com");
const ROOTS_DER: &[&[u8]] = pinned_roots::der!("example.com");
```

An optional port can be appended (default `443`), e.g. `pinned_roots::pem!("example.com:8443")`.

Each macro performs two TLS handshakes (one offering RSA signature schemes and one offering non-RSA schemes) to discover both ECDSA and RSA chains when a server serves both, verifies each chain with `rustls-webpki` against the platform's native root store (`rustls-native-certs`, respecting `SSL_CERT_FILE` / `SSL_CERT_DIR`) using only the intermediates the server sent, and deduplicates the resulting root certificates.

## Caveats

- **Non-hermetic builds**: expanding a macro makes live TCP/TLS connections to the given host at compile time.
- **Root rotation**: if a server switches to a different root CA, the binary must be rebuilt to pick up the new root.

## License

MIT
