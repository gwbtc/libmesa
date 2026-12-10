//! WebSocket-to-UDP relay for browser Mesa peers. See doc/26-browser-client.md §3 and §6.
//!
//! This is a per-session lane adapter, not a Mesa-layer relay. Each WebSocket
//! session owns one UDP socket that is `connect()`ed to one allowlisted target,
//! and each binary WebSocket message is exactly one UDP payload, forwarded
//! unchanged. The relay never acknowledges, retries or reorders anything: every
//! drop is ordinary loss that the browser endpoint recovers end to end.
//!
//! The pure pieces live in their own modules so they can be unit tested:
//! [`Config::parse`], [`Allow`], [`shape_ok`], [`TokenBucket`], [`PortPool`] and
//! [`client_addr`]. [`run`] is the async server.

mod bucket;
mod config;
mod gate;
mod log;
mod pool;
mod server;

pub use bucket::TokenBucket;
pub use config::{
    allows, client_addr, default_target, parse_allow_file, Allow, Config, PortRange,
    MAX_ALLOW_FILE_BYTES, MAX_ALLOW_FILE_ENTRIES, USAGE,
};
pub use gate::{shape_ok, size_ok, Drop, MAX_PACT, MIN_PACT};
pub use log::Log;
pub use pool::PortPool;
pub use server::{run, Relay, Reload};

/// The only WebSocket subprotocol the relay speaks.
pub const SUBPROTOCOL: &str = "mesa-pact.v1";

/// The only request path the relay serves.
pub const PATH: &str = "/mesa";
