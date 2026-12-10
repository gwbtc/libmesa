//! Browser Urbit-Mesa peer compiled to wasm32. See doc/26-browser-client.md.
//!
//! All logic lives in pure Rust (`identity`, `peer`) and is tested natively.
//! `bindings` holds the thin `wasm-bindgen` wrappers. The host (JavaScript)
//! owns the WebSocket, the clock, entropy and persistence.
pub mod bindings;
pub mod config;
pub mod effect;
pub mod identity;
pub mod peer;
pub mod script;

pub use config::{PeerConfig, RemoteConfig};
pub use effect::Effect;
pub use identity::Identity;
pub use peer::{Options, Peer};

/// API misuse and configuration errors. Protocol trouble is never an error;
/// it becomes a `log` or `stalled` effect. Messages never contain key bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Config(String),
    Identity(String),
    Misuse(String),
    Internal(String),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Config(s) => write!(f, "config: {s}"),
            Error::Identity(s) => write!(f, "identity: {s}"),
            Error::Misuse(s) => write!(f, "misuse: {s}"),
            Error::Internal(s) => write!(f, "internal: {s}"),
        }
    }
}
impl std::error::Error for Error {}

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Parse 64 hex characters into 32 bytes.
pub fn parse_key(s: &str) -> Result<[u8; 32], Error> {
    let bad = || Error::Config("key must be 64 hex characters".into());
    if s.len() != 64 || !s.is_ascii() {
        return Err(bad());
    }
    let mut out = [0; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
    }
    Ok(out)
}
