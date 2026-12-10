//! Peer configuration (doc/26 §5.3). Identifiers are `@p` strings or hex, so
//! the JSON never carries u128 numbers.
use crate::Error;
use serde::Deserialize;

fn one() -> u32 {
    1
}
fn agent() -> String {
    "mesa-bytes".into()
}
fn bone() -> u64 {
    4
}
fn max_attempts() -> u32 {
    30
}
fn retry_ms() -> u64 {
    100
}
fn retry_max_ms() -> u64 {
    1000
}
fn timeout_ms() -> u64 {
    6000
}
fn window_max() -> usize {
    16
}
fn reader_window() -> usize {
    4
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RemoteConfig {
    pub ship: String,
    #[serde(default = "one")]
    pub life: u32,
    #[serde(default)]
    pub rift: u32,
    /// 64 hex characters: the remote's live public key.
    pub key: String,
    pub domain: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    pub domain: String,
    #[serde(default = "one")]
    pub local_life: u32,
    pub remote: RemoteConfig,
    #[serde(default = "agent")]
    pub agent: String,
    #[serde(default = "bone")]
    pub bone: u64,
    #[serde(default = "max_attempts")]
    pub max_attempts: u32,
    #[serde(default = "retry_ms")]
    pub retry_ms: u64,
    #[serde(default = "retry_max_ms")]
    pub retry_max_ms: u64,
    #[serde(default = "timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "window_max")]
    pub window_max: usize,
    #[serde(default = "reader_window")]
    pub reader_window: usize,
}

impl PeerConfig {
    pub fn parse(json: &str) -> Result<Self, Error> {
        let c: Self =
            serde_json::from_str(json).map_err(|e| Error::Config(format!("config JSON: {e}")))?;
        c.validate()?;
        Ok(c)
    }

    /// A config for `remote` with every tuning field at its default.
    pub fn new(domain: &str, ship: &str, key: &[u8; 32], remote_domain: &str) -> Self {
        Self {
            domain: domain.into(),
            local_life: 1,
            remote: RemoteConfig {
                ship: ship.into(),
                life: 1,
                rift: 0,
                key: crate::hex(key),
                domain: remote_domain.into(),
            },
            agent: agent(),
            bone: bone(),
            max_attempts: max_attempts(),
            retry_ms: retry_ms(),
            retry_max_ms: retry_max_ms(),
            timeout_ms: timeout_ms(),
            window_max: window_max(),
            reader_window: reader_window(),
        }
    }

    pub fn validate(&self) -> Result<(), Error> {
        let bad = |s: &str| Err(Error::Config(s.into()));
        if self.local_life != 1 {
            return bad("local_life must be 1 (life-1 guests only)");
        }
        if self.remote.life == 0 {
            return bad("remote.life must be at least 1");
        }
        if self.bone == 0 {
            return bad("bone must be nonzero");
        }
        if self.max_attempts == 0 || self.retry_ms == 0 || self.timeout_ms == 0 {
            return bad("max_attempts, retry_ms and timeout_ms must be nonzero");
        }
        if self.retry_max_ms < self.retry_ms {
            return bad("retry_max_ms must be at least retry_ms");
        }
        if !(2..=16).contains(&self.window_max) {
            return bad("window_max must be in 2..=16");
        }
        if !(1..=16).contains(&self.reader_window) {
            return bad("reader_window must be in 1..=16");
        }
        if self.agent.is_empty() || self.agent.len() > 64 {
            return bad("agent must be 1..=64 bytes");
        }
        crate::parse_key(&self.remote.key)?;
        Ok(())
    }
}
