//! `wasm-bindgen` wrappers only; no logic (doc/26 §5.2). JavaScript sees
//! `generateIdentity`, `identityFromRing`, `decodePublicBytes`, `Identity`,
//! `MesaPeer`, `Effect` and `runScript`.
use crate::{config::PeerConfig, effect, identity, peer::Peer, Error};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = console, js_name = error)]
    fn console_error(message: &str);
}

/// Report Rust panics through `console.error`, once per instance.
fn install_panic_hook() {
    #[cfg(target_arch = "wasm32")]
    {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            std::panic::set_hook(Box::new(|info| {
                console_error(&format!("mesa-wasm panic: {info}"));
            }));
        });
    }
}

fn js(e: Error) -> JsError {
    JsError::new(&e.to_string())
}

/// Milliseconds as a JS number, floored. Negative or NaN reads as 0; the
/// peer clamps any regression to its last time.
fn ms(now: f64) -> u64 {
    if now.is_finite() && now > 0.0 {
        now.floor().min(u64::MAX as f64) as u64
    } else {
        0
    }
}

fn ship(id: u128) -> String {
    mesa_urbit::path::ship(id).unwrap_or_default()
}

#[wasm_bindgen(js_name = Identity)]
pub struct JsIdentity {
    inner: identity::Identity,
}

#[wasm_bindgen(js_class = Identity)]
impl JsIdentity {
    /// `@p` of the identity.
    #[wasm_bindgen(getter)]
    pub fn ship(&self) -> String {
        ship(self.inner.ship)
    }
    /// SECRET: persist inside the envelope, never log.
    #[wasm_bindgen(getter)]
    pub fn ring(&self) -> Vec<u8> {
        self.inner.ring.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn pass(&self) -> Vec<u8> {
        self.inner.pass.clone()
    }
    /// 64 hex characters.
    #[wasm_bindgen(getter, js_name = liveKey)]
    pub fn live_key(&self) -> String {
        crate::hex(&self.inner.live)
    }
    #[wasm_bindgen(getter)]
    pub fn domain(&self) -> String {
        self.inner.domain.clone()
    }
}

/// Mint a life-1 guest identity from 32 bytes of host entropy.
#[wasm_bindgen(js_name = generateIdentity)]
pub fn generate_identity(seed: &[u8], domain: &str) -> Result<JsIdentity, JsError> {
    install_panic_hook();
    let seed: [u8; 32] = seed
        .try_into()
        .map_err(|_| js(Error::Misuse("seed must be 32 bytes".into())))?;
    Ok(JsIdentity {
        inner: identity::generate(&seed, domain).map_err(js)?,
    })
}

/// Import a gw/final life-1 ring. gw/release rings are refused.
#[wasm_bindgen(js_name = identityFromRing)]
pub fn identity_from_ring(ring: &[u8], domain: &str) -> Result<JsIdentity, JsError> {
    install_panic_hook();
    Ok(JsIdentity {
        inner: identity::from_ring(ring, domain).map_err(js)?,
    })
}

/// The bytes inside a public page published as `noun+[%octs width dat]`: a
/// public read of an Urbit `%grow` returns `jam([%noun %octs width dat])`.
/// Throws on any other page. Raw `mesa-peer` publications need no decoding.
#[wasm_bindgen(js_name = decodePublicBytes)]
pub fn decode_public_bytes(page: &[u8]) -> Result<Vec<u8>, JsError> {
    install_panic_hook();
    crate::decode_public_bytes(page).map_err(js)
}

/// The fixed determinism exchange (doc/26 §9 test 14), one line per pact.
#[wasm_bindgen(js_name = runScript)]
pub fn run_script() -> String {
    install_panic_hook();
    crate::script::run().join("\n")
}

#[wasm_bindgen(js_name = Effect)]
pub struct JsEffect {
    inner: effect::Effect,
}

#[wasm_bindgen(js_class = Effect)]
impl JsEffect {
    #[wasm_bindgen(
        getter,
        unchecked_return_type = "\"send\" | \"commit\" | \"deliver\" | \"settled\" | \"read\" | \"stalled\" | \"log\""
    )]
    pub fn kind(&self) -> String {
        self.inner.kind().into()
    }
    /// send: pact; commit: checkpoint; deliver: message; read: value.
    #[wasm_bindgen(getter)]
    pub fn bytes(&self) -> Option<Vec<u8>> {
        use effect::Effect::*;
        match &self.inner {
            Send { bytes, .. } | Deliver { bytes, .. } => Some(bytes.clone()),
            Commit { checkpoint, .. } => Some(checkpoint.clone()),
            Read { bytes, .. } => bytes.clone(),
            _ => None,
        }
    }
    #[wasm_bindgen(getter)]
    pub fn payload(&self) -> Option<Vec<u8>> {
        match &self.inner {
            effect::Effect::Commit { payload, .. } => payload.clone(),
            _ => None,
        }
    }
    #[wasm_bindgen(getter)]
    pub fn id(&self) -> Option<String> {
        use effect::Effect::*;
        match &self.inner {
            Deliver { id, .. } => Some(id.clone()),
            Settled { id, .. } => id.clone(),
            Read { id, .. } => Some(id.to_string()),
            _ => None,
        }
    }
    /// deliver: `"plea"` or `"boon"`. A boon cannot be rejected; `decide`
    /// accepts it whatever `accept` says.
    #[wasm_bindgen(getter, js_name = messageKind)]
    pub fn message_kind(&self) -> Option<String> {
        match &self.inner {
            effect::Effect::Deliver { kind, .. } => Some(kind.clone()),
            _ => None,
        }
    }
    #[wasm_bindgen(getter)]
    pub fn tag(&self) -> Option<String> {
        match &self.inner {
            effect::Effect::Settled { tag, .. } => tag.clone(),
            _ => None,
        }
    }
    #[wasm_bindgen(getter)]
    pub fn token(&self) -> Option<String> {
        match &self.inner {
            effect::Effect::Commit { token, .. } => Some(token.clone()),
            _ => None,
        }
    }
    #[wasm_bindgen(getter)]
    pub fn revision(&self) -> Option<f64> {
        match &self.inner {
            effect::Effect::Commit { revision, .. } => Some(*revision as f64),
            _ => None,
        }
    }
    #[wasm_bindgen(getter, js_name = baseRevision)]
    pub fn base_revision(&self) -> Option<f64> {
        match &self.inner {
            effect::Effect::Commit { base_revision, .. } => Some(*base_revision as f64),
            _ => None,
        }
    }
    #[wasm_bindgen(getter)]
    pub fn record(&self) -> Option<String> {
        match &self.inner {
            effect::Effect::Commit { record, .. } => Some(record.clone()),
            _ => None,
        }
    }
    #[wasm_bindgen(getter)]
    pub fn ok(&self) -> Option<bool> {
        match &self.inner {
            effect::Effect::Settled { ok, .. } | effect::Effect::Read { ok, .. } => Some(*ok),
            _ => None,
        }
    }
    #[wasm_bindgen(getter)]
    pub fn text(&self) -> Option<String> {
        use effect::Effect::*;
        match &self.inner {
            Settled { text, .. } | Read { text, .. } => text.clone(),
            Stalled { text } | Log { text } => Some(text.clone()),
            _ => None,
        }
    }
}

fn wrap(effects: Vec<effect::Effect>) -> Vec<JsEffect> {
    effects
        .into_iter()
        .map(|inner| JsEffect { inner })
        .collect()
}

#[wasm_bindgen]
pub struct MesaPeer {
    inner: Peer,
}

#[wasm_bindgen]
impl MesaPeer {
    /// Fresh start (`checkpoint` undefined) or restore from the last committed
    /// checkpoint bytes. `incarnation` is 16 fresh random bytes, not all zero.
    /// Call `tick(now)` right after construction.
    #[wasm_bindgen(constructor)]
    pub fn new(
        config: &str,
        ring: &[u8],
        checkpoint: Option<Vec<u8>>,
        incarnation: &[u8],
        now: f64,
    ) -> Result<MesaPeer, JsError> {
        install_panic_hook();
        let config = PeerConfig::parse(config).map_err(js)?;
        let incarnation: [u8; 16] = incarnation
            .try_into()
            .map_err(|_| js(Error::Misuse("incarnation must be 16 bytes".into())))?;
        let inner = Peer::new(
            &config,
            ring,
            checkpoint.as_deref(),
            u128::from_le_bytes(incarnation),
            ms(now),
        )
        .map_err(js)?;
        Ok(MesaPeer { inner })
    }
    #[wasm_bindgen(getter)]
    pub fn ship(&self) -> String {
        ship(self.inner.ship())
    }
    #[wasm_bindgen(getter)]
    pub fn remote(&self) -> String {
        ship(self.inner.remote())
    }
    pub fn tick(&mut self, now: f64) -> Vec<JsEffect> {
        wrap(self.inner.tick(ms(now)))
    }
    pub fn receive(&mut self, bytes: &[u8], now: f64) -> Vec<JsEffect> {
        wrap(self.inner.receive(bytes, ms(now)))
    }
    #[wasm_bindgen(js_name = sendPlea)]
    pub fn send_plea(
        &mut self,
        bytes: &[u8],
        tag: &str,
        now: f64,
    ) -> Result<Vec<JsEffect>, JsError> {
        self.inner
            .send_plea(bytes, tag, ms(now))
            .map(wrap)
            .map_err(js)
    }
    pub fn decide(&mut self, id: &str, accept: bool, now: f64) -> Result<Vec<JsEffect>, JsError> {
        self.inner.decide(id, accept, ms(now)).map(wrap).map_err(js)
    }
    pub fn confirm(&mut self, token: &str, now: f64) -> Result<Vec<JsEffect>, JsError> {
        self.inner.confirm(token, ms(now)).map(wrap).map_err(js)
    }
    #[wasm_bindgen(js_name = readPublic)]
    pub fn read_public(&mut self, id: f64, path: &str, now: f64) -> Result<Vec<JsEffect>, JsError> {
        if !(id.is_finite() && id >= 0.0 && id.fract() == 0.0 && id <= 9007199254740991.0) {
            return Err(js(Error::Misuse("read id must be a safe integer".into())));
        }
        self.inner
            .read_public(id as u64, path, ms(now))
            .map(wrap)
            .map_err(js)
    }
    pub fn reconnected(&mut self, now: f64) -> Vec<JsEffect> {
        wrap(self.inner.reconnected(ms(now)))
    }
    pub fn deadline(&self) -> Option<f64> {
        self.inner.deadline().map(|t| t as f64)
    }
    pub fn checkpoint(&self) -> Vec<u8> {
        self.inner.checkpoint()
    }
    pub fn status(&self) -> String {
        self.inner.status().to_string()
    }
}
