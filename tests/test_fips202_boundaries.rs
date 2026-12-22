//! Independent byte-aligned FIPS 202 fixtures at the sponge rate boundary.

mod common;

use common::parse_kat;
use lattice_stark::hash::{sha3_256, sha3_512, Shake128, Shake256};

const FIXTURES: &str = include_str!("data/fips202_boundary.kat");

fn message(length: usize) -> Vec<u8> {
    (0..length).map(|i| (17 * i + 3) as u8).collect()
}

#[test]
fn sha3_rate_boundary_vectors() {
    let mut count = 0;
    for vector in parse_kat(FIXTURES) {
        let hash: fn(&[&[u8]]) -> Vec<u8> = match vector.kind.as_str() {
            "sha3_256" => |parts| sha3_256(parts).to_vec(),
            "sha3_512" => |parts| sha3_512(parts).to_vec(),
            "shake_128" | "shake_256" => continue,
            other => panic!("unknown vector kind {other}"),
        };
        let input = message(vector.get("length").parse().unwrap());
        let expected = vector.bytes("output");
        assert_eq!(hash(&[&input]), expected, "{} length {}", vector.kind, input.len());
        // Every possible two-part split includes empty fragments and unaligned lanes.
        for split in 0..=input.len() {
            assert_eq!(hash(&[&input[..split], &input[split..]]), expected, "{} split {split}", vector.kind);
        }
        count += 1;
    }
    assert_eq!(count, 6);
}

macro_rules! check_xof {
    ($ty:ty, $input:expr, $expected:expr) => {{
        let input = $input;
        let expected = $expected;
        let rate = <$ty>::RATE;
        assert_eq!(expected.len(), 2 * rate + 1);
        let mut actual: Vec<u8> = expected.iter().map(|b| !b).collect();
        <$ty>::digest_into(&[input], &mut actual);
        assert_eq!(actual, expected);
        for split in 0..=input.len() {
            for (byte, want) in actual.iter_mut().zip(&expected) {
                *byte = !want;
            }
            let mut xof = <$ty>::new();
            xof.absorb(&input[..split]).absorb(&input[split..]);
            // Cross two squeeze boundaries, including exact-rate and zero-length reads.
            xof.squeeze(&mut actual[..0]);
            xof.squeeze(&mut actual[..rate - 1]);
            xof.squeeze(&mut actual[rate - 1..rate]);
            xof.squeeze(&mut actual[rate..2 * rate]);
            xof.squeeze(&mut actual[2 * rate..]);
            assert_eq!(actual, expected, "SHAKE rate {rate} split {split}");
        }
    }};
}

#[test]
fn shake_rate_boundary_vectors() {
    let mut count = 0;
    for vector in parse_kat(FIXTURES) {
        let input = message(vector.get("length").parse().unwrap());
        let expected = vector.bytes("output");
        match vector.kind.as_str() {
            "shake_128" => check_xof!(Shake128, &input, expected),
            "shake_256" => check_xof!(Shake256, &input, expected),
            "sha3_256" | "sha3_512" => continue,
            other => panic!("unknown vector kind {other}"),
        }
        count += 1;
    }
    assert_eq!(count, 6);
}
