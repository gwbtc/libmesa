//! Suite-C life-1 guest identities in the gw/final `mat` layout (doc/26 §4).
//!
//! Pass: `'c' | genesis[32] | live[32] | mat(dat) | xtr`.
//! Ring: `'C' | seed[32] | genesis[32] | mat(dat) | xtr`.
//!
//! Rust never draws entropy: the host supplies the 32-byte seed. Error text
//! never contains key or seed bytes.
use crate::Error;
use mesa_crypto::KeyPair;
use mesa_identity::suite_c::{self, crypto::BoundPass, Limits};
use mesa_noun::{atom::Atom, mat};
use mesa_wire::DomainTag;

/// The bit budget for one `mat` field. Matches `suite_c::Limits::default()`.
const MAX_FIELD_BITS: usize = 32 * 1024 * 8;

/// A minted or imported identity. `ring` is the only secret.
pub struct Identity {
    pub ring: Vec<u8>,
    pub pass: Vec<u8>,
    pub ship: u128,
    pub live: [u8; 32],
    pub domain: String,
}

impl std::fmt::Debug for Identity {
    // Never print the ring.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("ship", &self.ship)
            .field("domain", &self.domain)
            .finish_non_exhaustive()
    }
}

impl Identity {
    pub fn seed(&self) -> [u8; 32] {
        self.ring[1..33]
            .try_into()
            .expect("ring checked at construction")
    }
}

/// Little-endian bit writer for atom layouts.
struct BitWriter {
    bytes: Vec<u8>,
    len: usize,
}
impl BitWriter {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            len: 0,
        }
    }
    fn push(&mut self, bytes: &[u8], bits: usize) {
        for i in 0..bits {
            if self.len.is_multiple_of(8) {
                self.bytes.push(0);
            }
            if bytes[i / 8] & (1 << (i % 8)) != 0 {
                *self.bytes.last_mut().expect("pushed above") |= 1 << (self.len % 8);
            }
            self.len += 1;
        }
    }
    /// Minimal little-endian atom bytes.
    fn finish(self) -> Vec<u8> {
        Atom::from_le_bytes(self.bytes).as_le_bytes().to_vec()
    }
}

fn atom_bits(bytes: &[u8]) -> Result<usize, Error> {
    match bytes.last() {
        None => Ok(0),
        Some(0) => Err(Error::Identity("atom bytes are not minimal".into())),
        Some(last) => Ok((bytes.len() - 1) * 8 + 8 - last.leading_zeros() as usize),
    }
}

fn domain_tag(domain: &str) -> Result<DomainTag<'_>, Error> {
    DomainTag::new(domain).map_err(|_| Error::Identity("invalid domain".into()))
}

/// The atom bytes of `mat(cord(domain))`, Hoon `q:(mat %domain)`.
pub fn domain_dat(domain: &str) -> Result<Vec<u8>, Error> {
    domain_tag(domain)?;
    let cord = Atom::from_le_bytes(domain.as_bytes().to_vec());
    let field = mat::mat(&cord, 63 * 8).map_err(|_| Error::Identity("domain too long".into()))?;
    let mut w = BitWriter::new();
    w.push(&field.bytes, field.bit_len);
    Ok(w.finish())
}

fn layout(
    tag: u8,
    first: &[u8; 32],
    second: &[u8; 32],
    dat: &[u8],
    xtr: &[u8],
) -> Result<Vec<u8>, Error> {
    atom_bits(dat)?;
    let xtr_bits = atom_bits(xtr)?;
    let field = mat::mat(&Atom::from_le_bytes(dat.to_vec()), MAX_FIELD_BITS)
        .map_err(|_| Error::Identity("dat too long".into()))?;
    if xtr_bits > MAX_FIELD_BITS {
        return Err(Error::Identity("evidence too long".into()));
    }
    let mut w = BitWriter::new();
    w.push(&[tag], 8);
    w.push(first, 256);
    w.push(second, 256);
    w.push(&field.bytes, field.bit_len);
    w.push(xtr, xtr_bits);
    Ok(w.finish())
}

/// `'c' | genesis | live | mat(dat) | xtr` as a minimal atom.
pub fn build_pass(
    genesis: &[u8; 32],
    live: &[u8; 32],
    dat: &[u8],
    xtr: &[u8],
) -> Result<Vec<u8>, Error> {
    layout(b'c', genesis, live, dat, xtr)
}

/// `'C' | seed | genesis | mat(dat) | xtr` as a minimal atom (gw/final layout).
pub fn build_ring(
    seed: &[u8; 32],
    genesis: &[u8; 32],
    dat: &[u8],
    xtr: &[u8],
) -> Result<Vec<u8>, Error> {
    layout(b'C', seed, genesis, dat, xtr)
}

/// Parse and bind a pass, check the ring against it, and return the comet name.
fn bind(ring: &[u8], pass: &[u8], domain: &str) -> Result<u128, Error> {
    let tag = domain_tag(domain)?;
    let parsed = suite_c::parse_pass(pass, tag, Limits::default())
        .map_err(|e| Error::Identity(format!("pass does not parse: {e}")))?;
    let bound =
        BoundPass::new(parsed).map_err(|e| Error::Identity(format!("pass keys invalid: {e}")))?;
    let name = bound.name().0;
    if name <= u64::MAX as u128 {
        return Err(Error::Identity(
            "derived name is not comet-width; use another seed".into(),
        ));
    }
    let r = suite_c::parse_current_ring(ring, tag, Limits::default())
        .map_err(|e| Error::Identity(format!("ring does not parse: {e}")))?;
    bound
        .check_ring(&r)
        .map_err(|_| Error::Identity("ring does not match pass".into()))?;
    Ok(name)
}

/// Mint a life-1 identity: `genesis = live = public(seed)`, empty evidence.
pub fn generate(seed: &[u8; 32], domain: &str) -> Result<Identity, Error> {
    let key = *KeyPair::from_seed(seed).public_key().as_bytes();
    let dat = domain_dat(domain)?;
    let pass = build_pass(&key, &key, &dat, &[])?;
    let ring = build_ring(seed, &key, &dat, &[])?;
    let ship = bind(&ring, &pass, domain)?;
    Ok(Identity {
        ring,
        pass,
        ship,
        live: key,
        domain: domain.into(),
    })
}

/// Import a gw/final life-1 ring. The ring's genesis field must equal the
/// seed's public key (doc/26 §4.6) before any pass is built, so a gw/release
/// ring (whose second field is a secret channel seed) can never leak that
/// seed into a public pass.
pub fn from_ring(ring: &[u8], domain: &str) -> Result<Identity, Error> {
    let tag = domain_tag(domain)?;
    let parsed = suite_c::parse_current_ring(ring, tag, Limits::default())
        .map_err(|e| Error::Identity(format!("ring does not parse: {e}")))?;
    let seed = *parsed.live_seed();
    let live = *KeyPair::from_seed(&seed).public_key().as_bytes();
    if parsed.genesis_key() != &live {
        return Err(Error::Identity(
            "ring genesis is not the seed's public key: not a life-1 gw/final ring \
             (gw/release rings are refused)"
                .into(),
        ));
    }
    let claims = parsed.claims();
    let dat = claims
        .dat()
        .to_atom(MAX_FIELD_BITS / 8)
        .map_err(|_| Error::Identity("dat too long".into()))?;
    let xtr = claims
        .evidence()
        .to_atom(MAX_FIELD_BITS / 8)
        .map_err(|_| Error::Identity("evidence too long".into()))?;
    let genesis = *parsed.genesis_key();
    let canonical = build_ring(&seed, &genesis, dat.as_le_bytes(), xtr.as_le_bytes())?;
    if canonical != ring {
        return Err(Error::Identity("ring is not canonical".into()));
    }
    // Pass = ring genesis + live key derived from the seed + the ring's own
    // dat and xtr. The check above makes genesis == live for every ring
    // that reaches this line.
    let pass = build_pass(&genesis, &live, dat.as_le_bytes(), xtr.as_le_bytes())?;
    let ship = bind(ring, &pass, domain)?;
    Ok(Identity {
        ring: ring.to_vec(),
        pass,
        ship,
        live,
        domain: domain.into(),
    })
}
