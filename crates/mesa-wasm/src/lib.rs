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

/// The largest public page [`decode_public_bytes`] takes, in bytes.
pub const MAX_PUBLIC_PAGE: usize = 1024 * 1024;

/// The bytes inside a public page that an Urbit agent published as
/// `noun+[%octs width dat]`.
///
/// A public read of such a `%grow` returns the page, `jam([%noun %octs width
/// dat])`, not the bytes themselves (doc/26 §9 Gate D). This cues it with
/// `mesa_urbit::gage::decode_bytes`, which bounds the cue, and returns exactly
/// `width` bytes, so high zero bytes survive. A page of any other shape (a
/// different mark, not `%octs`, a `dat` wider than `width`, bytes that are not
/// one jam) is an error. `mesa-peer` publications are raw bytes and need no
/// decoding.
pub fn decode_public_bytes(page: &[u8]) -> Result<Vec<u8>, Error> {
    let bad = |what: &str| Error::Misuse(format!("public page: {what}"));
    if page.len() > MAX_PUBLIC_PAGE {
        return Err(bad("larger than 1 MiB"));
    }
    if page.last() == Some(&0) {
        return Err(bad("not a minimal atom"));
    }
    let page = mesa_urbit::Buffer::from(page.to_vec());
    let bytes = mesa_urbit::gage::decode_bytes(&page, MAX_PUBLIC_PAGE).map_err(|e| {
        bad(match e {
            mesa_urbit::Error::Limit => "over a size limit",
            mesa_urbit::Error::Encoding => "not a jam",
            _ => "not a [%noun %octs width dat] page",
        })
    })?;
    Ok(bytes.with_bytes(<[u8]>::to_vec))
}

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
