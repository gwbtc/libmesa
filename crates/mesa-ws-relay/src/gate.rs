//! Size and shape gates for browser-to-UDP datagrams (doc/26 §3.2, §6.2.4).
//!
//! The shape gate keeps junk away from the ship. It is not the security
//! boundary: any well-formed Mesa-v1 packet passes. The `--allow` list is the
//! boundary.

use mesa_bytes::Buffer;
use mesa_urbit::identity_control;
use mesa_wire::mesa_v1::{self, Checksum, Limits};

/// Smallest pact the relay forwards (the Mesa header is 8 bytes).
pub const MIN_PACT: usize = 8;
/// Largest pact the relay forwards: an IPv4 UDP payload under a 1500-byte MTU.
pub const MAX_PACT: usize = 1472;

/// Why a datagram was dropped. Each variant is one `drops` counter in the
/// relay's `close` line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Drop {
    /// Outside 8..=1472 bytes.
    Size,
    /// Neither a Mesa-v1 packet nor an old-Ames identity control.
    Shape,
    /// The per-session token bucket was empty.
    Rate,
    /// The relay-wide token bucket was empty.
    GlobalRate,
    /// The outbound WebSocket queue was full.
    Queue,
    /// The UDP socket would block, or failed to send.
    UdpSend,
    /// The connected UDP socket reported ICMP port-unreachable.
    UdpRefused,
    /// `--test-drop-every` dropped it.
    Test,
}

/// Size gate: 8..=1472 bytes.
pub fn size_ok(bytes: &[u8]) -> Result<(), Drop> {
    if (MIN_PACT..=MAX_PACT).contains(&bytes.len()) {
        Ok(())
    } else {
        Err(Drop::Size)
    }
}

/// Size gate, then shape gate. Accepts a Mesa-v1 packet that passes the full
/// `mesa_v1::decode` (header, 20-bit mug, bounded structure), or an old-Ames
/// identity control that passes `identity_control::decode` (header bits, mug,
/// no trailing zero byte, comet-width sender and receiver).
pub fn shape_ok(bytes: &[u8]) -> Result<(), Drop> {
    size_ok(bytes)?;
    if mesa_v1::decode(bytes, Checksum::VereBytes, Limits::DATAGRAM).is_ok() {
        return Ok(());
    }
    let buffer: Buffer = bytes.to_vec().into();
    if identity_control::decode(&buffer).is_ok() {
        return Ok(());
    }
    Err(Drop::Shape)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesa_crypto::KeyPair;
    use mesa_urbit::admission::Open;
    use mesa_wire::mesa_v1::{Auth, Body, Data, Fragment, Name, Packet};

    const COMET_A: u128 = (1 << 100) + 12345;
    const COMET_B: u128 = (1 << 101) + 678;

    fn name(path: &[u8]) -> Name<'_> {
        Name {
            ship: COMET_A,
            rift: 0,
            bloq: 13,
            fragment: Fragment::Init,
            path,
        }
    }

    fn peek() -> Vec<u8> {
        let packet = Packet {
            hop: 0,
            body: Body::Peek(name(b"publ/1/g/x/1/mesa-bytes//1/a")),
        };
        mesa_v1::encode(&packet, Checksum::VereBytes, Limits::DATAGRAM).unwrap()
    }

    fn poke() -> Vec<u8> {
        let sig = [7u8; 64];
        let fragment = vec![0xab; 300];
        let packet = Packet {
            hop: 0,
            body: Body::Poke {
                ack: name(b"pact/4/f/1/ack"),
                payload: Name {
                    ship: COMET_B,
                    ..name(b"pact/4/f/1/plea")
                },
                data: Data {
                    total_bytes: 300,
                    auth: Auth::Signature(&sig),
                    fragment: &fragment,
                },
            },
        };
        mesa_v1::encode(&packet, Checksum::VereBytes, Limits::DATAGRAM).unwrap()
    }

    fn keys_control() -> Vec<u8> {
        identity_control::keys(COMET_A, COMET_B, 1)
            .unwrap()
            .to_vec()
    }

    fn open_control() -> Vec<u8> {
        let key = KeyPair::from_seed(&[9; 32]);
        let open = Open {
            pass: vec![0x63, 1, 2, 3, 4, 5].into(),
            sender: COMET_A,
            sender_life: 1,
            receiver: COMET_B,
            receiver_life: 1,
        };
        identity_control::encode(&open, &key).unwrap().to_vec()
    }

    fn v2_peek() -> Vec<u8> {
        let packet = mesa_wire::Packet {
            hop: 0,
            body: mesa_wire::Body::Peek(mesa_wire::Name {
                publisher: mesa_wire::PeerId(COMET_A),
                domain: mesa_wire::DomainTag::new("gw-btc").unwrap(),
                rift: 1,
                bloq: 13,
                fragment: mesa_wire::Fragment::Init,
                path: b"publ/1/a",
            }),
        };
        mesa_wire::encode(&packet, mesa_wire::Limits::DATAGRAM).unwrap()
    }

    #[test]
    fn accepts_real_mesa_v1_and_identity_controls() {
        for bytes in [peek(), poke(), keys_control(), open_control()] {
            assert_eq!(shape_ok(&bytes), Ok(()), "len {}", bytes.len());
        }
    }

    #[test]
    fn size_gate_bounds() {
        assert_eq!(size_ok(&[0; 7]), Err(Drop::Size));
        assert_eq!(size_ok(&[0; 8]), Ok(()));
        assert_eq!(size_ok(&[0; 1472]), Ok(()));
        assert_eq!(size_ok(&[0; 1473]), Err(Drop::Size));
        assert_eq!(shape_ok(&[0; 7]), Err(Drop::Size));
        assert_eq!(shape_ok(&[0; 1473]), Err(Drop::Size));
    }

    #[test]
    fn rejects_random_bytes() {
        // Deterministic xorshift so the test is reproducible.
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        for len in [8usize, 37, 64, 115, 313, 1000, 1472] {
            for _ in 0..50 {
                let bytes: Vec<u8> = (0..len)
                    .map(|_| {
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        x as u8
                    })
                    .collect();
                assert_eq!(shape_ok(&bytes), Err(Drop::Shape));
            }
        }
    }

    #[test]
    fn rejects_libmesa_exp_v2() {
        let bytes = v2_peek();
        assert!(mesa_wire::is_mesa(&bytes), "v2 bytes carry the Mesa cookie");
        assert_eq!(shape_ok(&bytes), Err(Drop::Shape));
    }

    /// A prefix-only check (cookie or control header bits) would accept these.
    #[test]
    fn rejects_flipped_checksum_bit_and_bad_mug() {
        for good in [peek(), poke()] {
            assert_eq!(shape_ok(&good), Ok(()));
            let mut bad = good.clone();
            bad[2] ^= 0x10; // inside the 20-bit gum (bits 12..32 of word 0)
            assert!(
                mesa_wire::legacy_v1::sift_head(&bad).is_some(),
                "header still sifts"
            );
            assert_eq!(shape_ok(&bad), Err(Drop::Shape));
        }
        for good in [keys_control(), open_control()] {
            assert_eq!(shape_ok(&good), Ok(()));
            let mut bad = good.clone();
            bad[3] ^= 0x01; // inside the control mug (bits 11..31)
            let h = u32::from_le_bytes(bad[..4].try_into().unwrap());
            assert_eq!(h & 0x8000_07ff, 0x8000_0780, "4-byte prefix still valid");
            assert_eq!(shape_ok(&bad), Err(Drop::Shape));
        }
    }

    #[test]
    fn rejects_non_comet_identity_control() {
        // Same header and mug rules, but a planet-width sender.
        let mut body = vec![0x11u8];
        body.extend(77u128.to_le_bytes());
        body.extend(COMET_B.to_le_bytes());
        body.extend(b"keys");
        let checksum = mesa_bytes::mug::mug_bytes(&body) & 0xfffff;
        let mut bytes = (0x8000_0780u32 | (checksum << 11)).to_le_bytes().to_vec();
        bytes.extend(body);
        assert_eq!(shape_ok(&bytes), Err(Drop::Shape));
    }
}
