//! Effects returned to the host by every `Peer` call (doc/26 §5.2).
//!
//! The host handles each batch in two passes: every `Send` first, in order and
//! synchronously, then everything else in order.

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    /// One pact for the WebSocket. `attachment` is the generation the packet
    /// was fenced under; hosts ignore it, tests check it.
    Send { bytes: Vec<u8>, attachment: u64 },
    /// Persist atomically (CAS on `base_revision`), then call `confirm(token)`.
    Commit {
        checkpoint: Vec<u8>,
        payload: Option<Vec<u8>>,
        token: String,
        revision: u64,
        base_revision: u64,
        record: String,
    },
    /// An offered message. Answer with exactly one `decide`. `kind` is
    /// `"plea"` or `"boon"`; only a plea can be rejected.
    Deliver {
        id: String,
        kind: String,
        bytes: Vec<u8>,
    },
    /// A plea or boon we sent has an outcome. `tag` is set only for a plea
    /// dropped unsent because its flow closed (then `id` is `None`).
    Settled {
        id: Option<String>,
        ok: bool,
        text: Option<String>,
        tag: Option<String>,
    },
    /// A public read finished.
    Read {
        id: u64,
        ok: bool,
        bytes: Option<Vec<u8>>,
        text: Option<String>,
    },
    /// A flow read failed; stall recovery is scheduled.
    Stalled { text: String },
    /// Diagnostics: drops, malformed packets, protocol errors.
    Log { text: String },
}

impl Effect {
    pub fn kind(&self) -> &'static str {
        match self {
            Effect::Send { .. } => "send",
            Effect::Commit { .. } => "commit",
            Effect::Deliver { .. } => "deliver",
            Effect::Settled { .. } => "settled",
            Effect::Read { .. } => "read",
            Effect::Stalled { .. } => "stalled",
            Effect::Log { .. } => "log",
        }
    }
}
