//! doc/26 §9 Gate A, mesa-wasm native tests 1-4: identity layout.
use mesa_identity::suite_c::{self, crypto::BoundPass, Limits};
use mesa_wasm::identity::{self, build_pass, build_ring, domain_dat, from_ring, generate};
use mesa_wire::DomainTag;
use serde_json::Value;

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn key(v: &Value) -> [u8; 32] {
    unhex(v.as_str().unwrap()).try_into().unwrap()
}
fn bytes(v: &Value) -> Vec<u8> {
    unhex(v.as_str().unwrap())
}

#[test]
fn builds_every_suite_c_vector_byte_for_byte() {
    let file: Value =
        serde_json::from_str(include_str!("../../../vectors/crypto/suite-c.json")).unwrap();
    let rows = file["vectors"].as_array().unwrap();
    assert!(!rows.is_empty());
    for row in rows {
        let (genesis, live, seed) = (key(&row["genesis"]), key(&row["live"]), key(&row["seed"]));
        let (dat, xtr) = (bytes(&row["dat"]), bytes(&row["evidence"]));
        let pass = build_pass(&genesis, &live, &dat, &xtr).unwrap();
        let ring = build_ring(&seed, &genesis, &dat, &xtr).unwrap();
        assert_eq!(pass, bytes(&row["pass"]));
        assert_eq!(ring, bytes(&row["ring"]));
        let tag = DomainTag::new("gw-btc").unwrap();
        let name = BoundPass::new(suite_c::parse_pass(&pass, tag, Limits::default()).unwrap())
            .unwrap()
            .name()
            .0;
        let expected = u128::from_le_bytes(bytes(&row["name128"]).try_into().unwrap());
        assert_eq!(name, expected);
        // Life-1 rows (genesis == live) import; rekeyed rows are refused.
        let imported = from_ring(&ring, "gw-btc");
        if genesis == live {
            let id = imported.unwrap();
            assert_eq!(id.pass, pass);
            assert_eq!(id.ship, expected);
        } else {
            assert!(imported.is_err());
        }
    }
}

/// `0x747.3657...` (Hoon @ux, most significant first) as little-endian bytes.
fn ux(text: &str) -> Vec<u8> {
    let digits: String = text.trim_start_matches("0x").replace('.', "");
    let digits = if digits.len() % 2 == 1 {
        format!("0{digits}")
    } else {
        digits
    };
    let mut out = unhex(&digits);
    out.reverse();
    out
}

#[test]
fn rebuilds_the_phase6_mesa_test_fixture_passes() {
    let source = include_str!("../../../investigation/phase6/fixtures/mesa-test.hoon");
    let mut seen = 0;
    for line in source.lines() {
        let line = line.trim();
        let Some(row) = line.strip_prefix("[~") else {
            continue;
        };
        let fields: Vec<&str> = row.trim_end_matches(']').split_whitespace().collect();
        if fields.len() != 4 || !fields[2].starts_with("0x") {
            continue;
        }
        let (who, pass) = (format!("~{}", fields[0]), ux(fields[2]));
        let genesis: [u8; 32] = pass[1..33].try_into().unwrap();
        let live: [u8; 32] = pass[33..65].try_into().unwrap();
        let rebuilt = build_pass(&genesis, &live, &domain_dat("mesa-test").unwrap(), &[]).unwrap();
        assert_eq!(rebuilt, pass, "{who}");
        let tag = DomainTag::new("mesa-test").unwrap();
        let name = BoundPass::new(suite_c::parse_pass(&pass, tag, Limits::default()).unwrap())
            .unwrap()
            .name()
            .0;
        assert_eq!(mesa_urbit::path::ship(name).unwrap(), who);
        seen += 1;
    }
    assert_eq!(seen, 3);
}

#[test]
fn domain_dat_is_hoon_mat_of_the_cord() {
    let dat = domain_dat("mesa-test").unwrap();
    let field =
        mesa_noun::mat::rub(mesa_noun::bits::Bits::from_atom_bytes(&dat).unwrap(), 512).unwrap();
    assert_eq!(
        field.consumed,
        mesa_noun::bits::Bits::from_atom_bytes(&dat).unwrap().len()
    );
    assert_eq!(field.atom.to_atom(64).unwrap().as_le_bytes(), b"mesa-test");
    assert!(domain_dat("Not A Domain").is_err());
}

#[test]
fn generate_is_deterministic_comet_width_and_round_trips() {
    for seed in [[1u8; 32], [0x5a; 32], [0xff; 32]] {
        let a = generate(&seed, "mesa-test").unwrap();
        let b = generate(&seed, "mesa-test").unwrap();
        assert_eq!(a.ring, b.ring);
        assert_eq!(a.pass, b.pass);
        assert!(a.ship > u64::MAX as u128);
        assert_eq!(a.seed(), seed);
        let tag = DomainTag::new("mesa-test").unwrap();
        let bound =
            BoundPass::new(suite_c::parse_pass(&a.pass, tag, Limits::default()).unwrap()).unwrap();
        let ring = suite_c::parse_current_ring(&a.ring, tag, Limits::default()).unwrap();
        bound.check_ring(&ring).unwrap();
        assert_eq!(bound.name().0, a.ship);
        let back = from_ring(&a.ring, "mesa-test").unwrap();
        // The domain is committed: a different domain is a different ring.
        assert!(from_ring(&a.ring, "gw-btc").is_err());
        assert_eq!(
            (back.ring, back.pass, back.ship, back.live),
            (a.ring, a.pass, a.ship, a.live)
        );
    }
    assert_ne!(
        generate(&[1; 32], "mesa-test").unwrap().ship,
        generate(&[2; 32], "mesa-test").unwrap().ship
    );
}

#[test]
fn gw_release_layout_ring_is_refused_without_echoing_its_channel_seed() {
    // 'C' | s[32] | c[32] | mat(dat) | xtr: a signing seed and a secret
    // channel seed, as the gw/release kernel lays a ring out (doc/26 §1.12).
    let s = mesa_crypto::sha256(b"gw-release signing seed");
    // Pick a channel seed that also decodes as a curve point (about half of
    // random strings do), so only the §4.6 rule, not key validation, stops it.
    let c = (0u8..)
        .map(|i| mesa_crypto::sha256(&[b"gw-release channel seed ".as_slice(), &[i]].concat()))
        .find(|c| mesa_crypto::PublicKey::from_bytes(*c).is_ok())
        .unwrap();
    let dat = domain_dat("gw-btc").unwrap();
    let ring = build_ring(&s, &c, &dat, &[]).unwrap();
    // It parses as a current ring: bytes alone cannot tell the layouts apart.
    let tag = DomainTag::new("gw-btc").unwrap();
    assert!(suite_c::parse_current_ring(&ring, tag, Limits::default()).is_ok());
    let error = from_ring(&ring, "gw-btc").unwrap_err().to_string();
    for secret in [&c, &s] {
        let hex = mesa_wasm::hex(secret);
        assert!(!error.contains(&hex));
        assert!(!error.contains(&hex[..16]));
    }
    // The pass this ring would have produced carries `c` in public.
    let leaked = build_pass(
        &c,
        mesa_crypto::KeyPair::from_seed(&s).public_key().as_bytes(),
        &dat,
        &[],
    )
    .unwrap();
    assert!(leaked.windows(32).any(|w| w == c));
}

#[test]
fn identity_debug_never_prints_the_ring() {
    let id: identity::Identity = generate(&[9; 32], "mesa-test").unwrap();
    let text = format!("{id:?}");
    assert!(!text.contains(&mesa_wasm::hex(&id.ring[1..33])));
    assert!(!text.contains("ring"));
}
