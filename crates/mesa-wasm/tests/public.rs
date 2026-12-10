//! `decode_public_bytes`: the page a public read of an Urbit `%grow` of
//! `noun+[%octs width dat]` returns (doc/26 §9 Gate D).
//!
//! The pages below are fixed bytes, not this crate's own encoding. The second
//! one is `(jam [%noun %octs 4 0x201])` as vere e8986f4 prints it; the others
//! come from the independent jam in `tools/browser-e2e/urbit-live.mjs`.
use mesa_wasm::{decode_public_bytes, MAX_PUBLIC_PAGE};

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// `tools/browser-e2e/lib.mjs` pattern(n, salt), `+pattern` in browser-probe.hoon.
fn pattern(n: usize, salt: usize) -> Vec<u8> {
    (0..n)
        .map(|i| ((i * 31 + 7 + salt * 13) & 255) as u8)
        .collect()
}

/// browser-probe's `/small`: `jam([%noun %octs 24 (pattern 24 5)])`.
const SMALL: &str =
    "01dfedadce1df0dfc6e8e6c130803da433c352e2718110a02fbf4ede6dfd0c9c2bbb4ada69f908";

#[test]
fn decodes_fixed_pages() {
    assert_eq!(decode_public_bytes(&unhex(SMALL)).unwrap(), pattern(24, 5));
    // Width 4 over the atom 0x201: the two high zero bytes come back.
    assert_eq!(
        decode_public_bytes(&unhex("01dfedadce1df0dfc6e8e661820a10")).unwrap(),
        vec![1, 2, 0, 0]
    );
    // Width 0.
    assert_eq!(
        decode_public_bytes(&unhex("01dfedadce1df0dfc6e8e629")).unwrap(),
        Vec::<u8>::new()
    );
}

#[test]
fn round_trips_the_native_encoder() {
    for (n, salt) in [(1, 0), (24, 5), (4115, 6), (60_000, 7)] {
        let bytes = pattern(n, salt);
        let page = mesa_urbit::gage::encode_bytes(&bytes.clone().into(), MAX_PUBLIC_PAGE).unwrap();
        assert_eq!(decode_public_bytes(&page.to_vec()).unwrap(), bytes);
    }
}

#[test]
fn refuses_every_other_page() {
    let refused = |hex: &str, needle: &str| {
        let e = decode_public_bytes(&unhex(hex)).unwrap_err().to_string();
        assert!(e.contains(needle), "{hex}: {e:?} lacks {needle:?}");
    };
    // [%json %octs 4 ..]: another mark.
    refused("015f6deecd1df0dfc6e8e661029f62462a0e", "not a [%noun %octs");
    // [%noun %blob 4 ..]: not %octs.
    refused("01dfedadce1df0c5d8dec461029f62462a0e", "not a [%noun %octs");
    // [%noun %octs 3 <four bytes>]: dat wider than its width.
    refused("01dfedadce1df0dfc6e8e6a1814f31231507", "over a size limit");
    // A bare atom, raw bytes that are not a jam, an empty page, a trailing zero byte.
    refused("c0777bab7303", "not a [%noun %octs");
    refused("ffffffff", "not a jam");
    refused("", "not a jam");
    refused(&format!("{SMALL}00"), "not a minimal atom");
    // A truncated page.
    refused(&SMALL[..SMALL.len() - 2], "not a jam");
    // Raw bytes, as a mesa-peer publication returns them, are not a page.
    let raw: String = pattern(24, 5).iter().map(|b| format!("{b:02x}")).collect();
    assert!(decode_public_bytes(&unhex(&raw)).is_err());
    // The size cap.
    let e = decode_public_bytes(&vec![1; MAX_PUBLIC_PAGE + 1]).unwrap_err();
    assert!(e.to_string().contains("larger than 1 MiB"), "{e}");
}
