//! Explicit current suite-C layouts:
//!
//! - Urbit `mat` framing (pinned in spec/05-identity.md):
//!   Pass: 'c' | genesis-public[32] | live-public[32] | mat(dat) | evidence.
//!   Ring: 'C' | live-seed[32] | genesis-public[32] | mat(dat) | evidence.
//! - Kelvin-8 `csize` framing (Bitcoin CompactSize + fixed 5-byte `[a-z][a-z0-9]{4}` domain):
//!   Pass: 'c' | genesis-public[32] | live-public[32] | csize(dat) | dat | csize(xtr) | xtr.
//!   Ring: 'C' | live-seed[32] | genesis-public[32] | csize(dat) | dat | csize(xtr) | xtr.
//!   where `dat = domain[5] | domain_tail`.
//!
//! Domain evidence is opaque here. A registered domain owns its format and
//! authority checks; successful parsing cannot create an accepted identity.
use mesa_noun::{bits::Bits, mat};
use mesa_wire::DomainTag;

pub mod crypto;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Framing {
    /// Urbit bit-level `mat(dat) || xtr` with `mat(domain)` prefix.
    #[default]
    Mat,
    /// Canonical Bitcoin CompactSize `csize(dat) || dat || csize(xtr) || xtr`
    /// with a fixed 5-byte lowercase `[a-z][a-z0-9]{4}` domain prefix in `dat`.
    Csize,
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_blob_bytes: usize,
    pub max_dat_bits: usize,
    pub max_evidence_bits: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_blob_bytes: 64 * 1024,
            max_dat_bits: 32 * 1024 * 8,
            max_evidence_bits: 32 * 1024 * 8,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Limit,
    Truncated,
    NonCanonical,
    WrongSuite,
    InvalidDomain,
    DomainMismatch,
}
impl From<mat::Error> for Error {
    fn from(error: mat::Error) -> Self {
        match error {
            mat::Error::Limit => Self::Limit,
            mat::Error::Truncated => Self::Truncated,
            mat::Error::NonCanonical | mat::Error::TrailingBits => Self::NonCanonical,
        }
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}

/// Domain-committed data and mutable evidence, still entirely unverified.
#[derive(Debug)]
pub struct Claims<'a> {
    framing: Framing,
    domain: [u8; 63],
    domain_len: usize,
    /// Complete immutable dat payload (including domain prefix).
    dat: Bits<'a>,
    /// Opaque remainder after domain prefix, with its exact bit length.
    domain_tail: Bits<'a>,
    /// Mutable xtr payload, without padding.
    evidence: Bits<'a>,
}
impl<'a> Claims<'a> {
    pub fn framing(&self) -> Framing {
        self.framing
    }
    pub fn dat(&self) -> Bits<'a> {
        self.dat
    }
    pub fn domain_tail(&self) -> Bits<'a> {
        self.domain_tail
    }
    pub fn evidence(&self) -> Bits<'a> {
        self.evidence
    }
    pub fn domain(&self) -> DomainTag<'_> {
        // The parser alone constructs Claims and validates these immutable bytes.
        DomainTag::new(std::str::from_utf8(&self.domain[..self.domain_len]).unwrap()).unwrap()
    }
}
#[derive(Debug)]
pub struct UnverifiedPass<'a> {
    genesis_key: &'a [u8; 32],
    live_key: &'a [u8; 32],
    claims: Claims<'a>,
}

impl<'a> UnverifiedPass<'a> {
    pub fn genesis_key(&self) -> &'a [u8; 32] {
        self.genesis_key
    }
    pub fn live_key(&self) -> &'a [u8; 32] {
        self.live_key
    }
    pub fn claims(&self) -> &Claims<'a> {
        &self.claims
    }
}

/// Borrowed secret material. Deliberately has no Debug/Clone implementation and
/// never copies the seed. The caller owns and clears the original storage.
pub struct UnverifiedRing<'a> {
    live_seed: &'a [u8; 32],
    genesis_key: &'a [u8; 32],
    claims: Claims<'a>,
}
impl<'a> UnverifiedRing<'a> {
    pub fn genesis_key(&self) -> &'a [u8; 32] {
        self.genesis_key
    }
    pub fn claims(&self) -> &Claims<'a> {
        &self.claims
    }
    pub fn live_seed(&self) -> &'a [u8; 32] {
        self.live_seed
    }
}

fn claims<'a>(
    bytes: &'a [u8],
    tag: u8,
    expected_domain: DomainTag<'_>,
    limits: Limits,
) -> Result<Claims<'a>, Error> {
    if bytes.len() > limits.max_blob_bytes {
        return Err(Error::Limit);
    }
    if bytes.len() < 66 {
        return Err(Error::Truncated);
    }
    if bytes[0] != tag {
        return Err(Error::WrongSuite);
    }
    let all = Bits::from_atom_bytes(bytes)?;
    let field = mat::rub(all.slice(520, all.len() - 520)?, limits.max_dat_bits)?;
    let evidence_start = 520 + field.consumed;
    let evidence = all.slice(evidence_start, all.len() - evidence_start)?;
    if evidence.len() > limits.max_evidence_bits {
        return Err(Error::Limit);
    }
    let domain_field = mat::rub(field.atom, 63 * 8)?;
    let domain_len = domain_field.atom.len().div_ceil(8);
    let mut domain = [0; 63];
    for index in 0..domain_field.atom.len() {
        if domain_field.atom.bit(index) == Some(true) {
            domain[index / 8] |= 1 << (index % 8);
        }
    }
    let text = std::str::from_utf8(&domain[..domain_len]).map_err(|_| Error::InvalidDomain)?;
    let parsed = DomainTag::new(text).map_err(|_| Error::InvalidDomain)?;
    if parsed != expected_domain {
        return Err(Error::DomainMismatch);
    }
    Ok(Claims {
        framing: Framing::Mat,
        domain,
        domain_len,
        dat: field.atom,
        domain_tail: field.atom.slice(
            domain_field.consumed,
            field.atom.len() - domain_field.consumed,
        )?,
        evidence,
    })
}

/// Encode a canonical Bitcoin CompactSize integer.
pub fn encode_csize(len: usize, out: &mut Vec<u8>) {
    let v = len as u64;
    if v < 0xfd {
        out.push(v as u8);
    } else if v <= 0xffff {
        out.push(0xfd);
        out.extend_from_slice(&(v as u16).to_le_bytes());
    } else if v <= 0xffff_ffff {
        out.push(0xfe);
        out.extend_from_slice(&(v as u32).to_le_bytes());
    } else {
        out.push(0xff);
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn read_csize(bytes: &[u8]) -> Result<(usize, usize), Error> {
    let &first = bytes.first().ok_or(Error::Truncated)?;
    let (val, consumed) = match first {
        0..=0xfc => (u64::from(first), 1),
        0xfd => {
            if bytes.len() < 3 {
                return Err(Error::Truncated);
            }
            let v = u64::from(u16::from_le_bytes([bytes[1], bytes[2]]));
            if v < 0xfd {
                return Err(Error::NonCanonical);
            }
            (v, 3)
        }
        0xfe => {
            if bytes.len() < 5 {
                return Err(Error::Truncated);
            }
            let v = u64::from(u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]));
            if v <= 0xffff {
                return Err(Error::NonCanonical);
            }
            (v, 5)
        }
        0xff => {
            if bytes.len() < 9 {
                return Err(Error::Truncated);
            }
            let v = u64::from_le_bytes(bytes[1..9].try_into().unwrap());
            if v <= 0xffff_ffff {
                return Err(Error::NonCanonical);
            }
            (v, 9)
        }
    };
    let len = usize::try_from(val).map_err(|_| Error::Limit)?;
    Ok((len, consumed))
}

fn read_csize_padded(bytes: &[u8], pos: usize) -> Result<(usize, usize), Error> {
    let b = |i: usize| bytes.get(i).copied().unwrap_or(0);
    let first = b(pos);
    let (val, consumed) = match first {
        0..=0xfc => (u64::from(first), 1),
        0xfd => {
            let v = u64::from(u16::from_le_bytes([b(pos + 1), b(pos + 2)]));
            if v < 0xfd {
                return Err(Error::NonCanonical);
            }
            (v, 3)
        }
        0xfe => {
            let v = u64::from(u32::from_le_bytes([
                b(pos + 1),
                b(pos + 2),
                b(pos + 3),
                b(pos + 4),
            ]));
            if v <= 0xffff {
                return Err(Error::NonCanonical);
            }
            (v, 5)
        }
        0xff => {
            let v = u64::from_le_bytes([
                b(pos + 1),
                b(pos + 2),
                b(pos + 3),
                b(pos + 4),
                b(pos + 5),
                b(pos + 6),
                b(pos + 7),
                b(pos + 8),
            ]);
            if v <= 0xffff_ffff {
                return Err(Error::NonCanonical);
            }
            (v, 9)
        }
    };
    let len = usize::try_from(val).map_err(|_| Error::Limit)?;
    Ok((len, consumed))
}

/// Validate a fixed 5-byte Kelvin-8 domain tag (`[a-z][a-z0-9]{4}`).
///
/// Matches `DomainTag`'s lowercase ASCII grammar (without hyphens) so every
/// valid Kelvin-8 domain is representable as a `DomainTag` without
/// normalization.
fn check_csize_domain(slice: &[u8], expected_domain: DomainTag<'_>) -> Result<[u8; 63], Error> {
    if slice.len() != 5
        || !slice[0].is_ascii_lowercase()
        || !slice[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(Error::InvalidDomain);
    }
    let text = std::str::from_utf8(slice).map_err(|_| Error::InvalidDomain)?;
    let parsed = DomainTag::new(text).map_err(|_| Error::InvalidDomain)?;
    if parsed != expected_domain {
        return Err(Error::DomainMismatch);
    }
    let mut domain = [0u8; 63];
    domain[..5].copy_from_slice(slice);
    Ok(domain)
}

fn claims_csize<'a>(
    bytes: &'a [u8],
    tag: u8,
    expected_domain: DomainTag<'_>,
    limits: Limits,
) -> Result<Claims<'a>, Error> {
    if bytes.len() > limits.max_blob_bytes {
        return Err(Error::Limit);
    }
    if bytes.len() < 66 {
        return Err(Error::Truncated);
    }
    if bytes[0] != tag {
        return Err(Error::WrongSuite);
    }
    let (dat_len, dat_hdr) = read_csize(&bytes[65..])?;
    if dat_len > limits.max_dat_bits / 8 {
        return Err(Error::Limit);
    }
    if dat_len < 5 {
        return Err(Error::InvalidDomain);
    }
    let dat_start = 65 + dat_hdr;
    let dat_end = dat_start.checked_add(dat_len).ok_or(Error::Limit)?;
    if dat_end > bytes.len() {
        return Err(Error::Truncated);
    }
    let dat_bytes = &bytes[dat_start..dat_end];
    let domain = check_csize_domain(&dat_bytes[..5], expected_domain)?;

    let (xtr_len, xtr_hdr) = read_csize(&bytes[dat_end..])?;
    if xtr_len > limits.max_evidence_bits / 8 {
        return Err(Error::Limit);
    }
    let xtr_start = dat_end.checked_add(xtr_hdr).ok_or(Error::Limit)?;
    let xtr_end = xtr_start.checked_add(xtr_len).ok_or(Error::Limit)?;
    if xtr_end > bytes.len() {
        return Err(Error::Truncated);
    }
    if xtr_end != bytes.len() {
        return Err(Error::NonCanonical);
    }
    let xtr_bytes = &bytes[xtr_start..xtr_end];
    let tail_bytes = &dat_bytes[5..];
    Ok(Claims {
        framing: Framing::Csize,
        domain,
        domain_len: 5,
        dat: Bits::new(
            dat_bytes,
            dat_bytes.len().checked_mul(8).ok_or(Error::Limit)?,
        )?,
        domain_tail: Bits::new(
            tail_bytes,
            tail_bytes.len().checked_mul(8).ok_or(Error::Limit)?,
        )?,
        evidence: Bits::new(
            xtr_bytes,
            xtr_bytes.len().checked_mul(8).ok_or(Error::Limit)?,
        )?,
    })
}

/// Parse canonical `mat`-framed atom bytes and require the committed domain to match the
/// expected wire/configuration selector. Unknown canonical domains are allowed;
/// no registry lookup or fallback takes place. Keys are not curve-validated.
pub fn parse_pass<'a>(
    bytes: &'a [u8],
    expected_domain: DomainTag<'_>,
    limits: Limits,
) -> Result<UnverifiedPass<'a>, Error> {
    let claims = claims(bytes, b'c', expected_domain, limits)?;
    Ok(UnverifiedPass {
        genesis_key: bytes[1..33].try_into().unwrap(),
        live_key: bytes[33..65].try_into().unwrap(),
        claims,
    })
}

/// Parse canonical Kelvin-8 `csize`-framed bytes with a fixed 5-byte lowercase
/// `[a-z][a-z0-9]{4}` domain prefix inside `dat`. Keys are not curve-validated.
pub fn parse_pass_csize<'a>(
    bytes: &'a [u8],
    expected_domain: DomainTag<'_>,
    limits: Limits,
) -> Result<UnverifiedPass<'a>, Error> {
    let claims = claims_csize(bytes, b'c', expected_domain, limits)?;
    Ok(UnverifiedPass {
        genesis_key: bytes[1..33].try_into().unwrap(),
        live_key: bytes[33..65].try_into().unwrap(),
        claims,
    })
}

/// Parse a pass using the explicitly selected framing.
pub fn parse_pass_with_framing<'a>(
    bytes: &'a [u8],
    expected_domain: DomainTag<'_>,
    limits: Limits,
    framing: Framing,
) -> Result<UnverifiedPass<'a>, Error> {
    match framing {
        Framing::Mat => parse_pass(bytes, expected_domain, limits),
        Framing::Csize => parse_pass_csize(bytes, expected_domain, limits),
    }
}

/// Reconstruct a canonical Kelvin-8 `csize`-framed pass from bytes that may have
/// had trailing zero bytes stripped by Nock/Urbit atom encoding (e.g. `open-packet`).
/// If `bytes` is already a complete canonical `csize` pass, returns it verbatim.
pub fn reconstruct_csize_pass_from_atom(
    bytes: &[u8],
    expected_domain: DomainTag<'_>,
    limits: Limits,
) -> Result<Vec<u8>, Error> {
    if parse_pass_csize(bytes, expected_domain, limits).is_ok() {
        return Ok(bytes.to_vec());
    }
    if bytes.len() > limits.max_blob_bytes {
        return Err(Error::Limit);
    }
    if bytes.len() < 66 {
        return Err(Error::Truncated);
    }
    if bytes[0] != b'c' {
        return Err(Error::WrongSuite);
    }
    if bytes.last() == Some(&0) {
        return Err(Error::NonCanonical);
    }
    let (dat_len, dat_hdr) = read_csize(&bytes[65..])?;
    if dat_len > limits.max_dat_bits / 8 {
        return Err(Error::Limit);
    }
    if dat_len < 5 {
        return Err(Error::InvalidDomain);
    }
    let dat_start = 65 + dat_hdr;
    if dat_start + 5 > bytes.len() {
        return Err(Error::Truncated);
    }
    check_csize_domain(&bytes[dat_start..dat_start + 5], expected_domain)?;
    let xtr_csize_pos = dat_start.checked_add(dat_len).ok_or(Error::Limit)?;
    let total_len = if bytes.len() <= xtr_csize_pos {
        xtr_csize_pos.checked_add(1).ok_or(Error::Limit)?
    } else {
        let (xtr_len, xtr_hdr) = read_csize_padded(bytes, xtr_csize_pos)?;
        if xtr_len > limits.max_evidence_bits / 8 {
            return Err(Error::Limit);
        }
        xtr_csize_pos
            .checked_add(xtr_hdr)
            .and_then(|s| s.checked_add(xtr_len))
            .ok_or(Error::Limit)?
    };
    if total_len > limits.max_blob_bytes {
        return Err(Error::Limit);
    }
    if bytes.len() > total_len {
        return Err(Error::NonCanonical);
    }
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(bytes);
    out.resize(total_len, 0);
    parse_pass_csize(&out, expected_domain, limits)?;
    Ok(out)
}

/// Parse only the current live-seed/genesis-public `mat`-framed layout. The caller must
/// select this layout from trusted provenance. Historical two-secret-seed
/// rings use the SAME 'C' tag, so bytes alone cannot establish migration safety.
/// This function neither imports a legacy ring nor activates a key.
pub fn parse_current_ring<'a>(
    bytes: &'a [u8],
    expected_domain: DomainTag<'_>,
    limits: Limits,
) -> Result<UnverifiedRing<'a>, Error> {
    let claims = claims(bytes, b'C', expected_domain, limits)?;
    Ok(UnverifiedRing {
        live_seed: bytes[1..33].try_into().unwrap(),
        genesis_key: bytes[33..65].try_into().unwrap(),
        claims,
    })
}

/// Parse only the current live-seed/genesis-public Kelvin-8 `csize`-framed layout.
pub fn parse_current_ring_csize<'a>(
    bytes: &'a [u8],
    expected_domain: DomainTag<'_>,
    limits: Limits,
) -> Result<UnverifiedRing<'a>, Error> {
    let claims = claims_csize(bytes, b'C', expected_domain, limits)?;
    Ok(UnverifiedRing {
        live_seed: bytes[1..33].try_into().unwrap(),
        genesis_key: bytes[33..65].try_into().unwrap(),
        claims,
    })
}

/// Parse a current ring using the explicitly selected framing.
pub fn parse_current_ring_with_framing<'a>(
    bytes: &'a [u8],
    expected_domain: DomainTag<'_>,
    limits: Limits,
    framing: Framing,
) -> Result<UnverifiedRing<'a>, Error> {
    match framing {
        Framing::Mat => parse_current_ring(bytes, expected_domain, limits),
        Framing::Csize => parse_current_ring_csize(bytes, expected_domain, limits),
    }
}
