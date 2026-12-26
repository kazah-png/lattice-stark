//! Long, public synthetic messages and extended outputs against hashlib known answers.

mod common;

use common::parse_kat;
use lattice_stark::hash::{sha3_256, sha3_512, Shake128, Shake256};

const FIXTURES: &str = include_str!("data/fips202_long_stream.kat");
const LENGTHS: [usize; 2] = [65_537, 1_000_000];
const XOF_BYTES: usize = 4097;
const SCHEDULES: usize = 4;
type HashFixture = fn(&[&[u8]]) -> Vec<u8>;

fn message(length: usize) -> Vec<u8> {
    (0..length).map(|i| (17 * (i ^ (i >> 8) ^ (i >> 16)) + 3) as u8).collect()
}

// Include full blocks, irregular boundaries, aligned and unaligned chunk starts,
// and large fragments spanning many complete rate blocks.
fn parts(input: &[u8], rate: usize, layout: usize) -> Vec<&[u8]> {
    let chunks = [rate - 1, 4096, 65_536, 3 * rate + 5];
    let mut result = vec![&input[..0]];
    let mut cursor = 0;
    let mut step = 0;
    while cursor < input.len() {
        let amount = if layout == 3 { [chunks[layout], 7, 8191, rate + 1][step % 4] } else { chunks[layout] };
        let end = (cursor + amount).min(input.len());
        result.push(&input[cursor..end]);
        result.push(&input[end..end]);
        cursor = end;
        step += 1;
    }
    assert_eq!(result.iter().map(|p| p.len()).sum::<usize>(), input.len());
    result
}

#[test]
fn sha3_long_messages_with_distinct_fragment_layouts() {
    let mut inventory = Vec::new();
    let mut compared = 0;
    for vector in parse_kat(FIXTURES) {
        let (rate, hash): (usize, HashFixture) = match vector.kind.as_str() {
            "sha3_256" => (136, |fragments| sha3_256(fragments).to_vec()),
            "sha3_512" => (72, |fragments| sha3_512(fragments).to_vec()),
            "shake_128" | "shake_256" => continue,
            other => panic!("unknown vector kind {other}"),
        };
        let length = vector.get("length").parse().unwrap();
        let input = message(length);
        let expected = vector.bytes("output");
        assert_eq!(hash(&[&input]), expected);
        for layout in 0..SCHEDULES {
            assert_eq!(hash(&parts(&input, rate, layout)), expected, "{} length {length} layout {layout}", vector.kind);
            compared += 1;
        }
        inventory.push((vector.kind, length));
    }
    inventory.sort_unstable();
    assert_eq!(
        inventory,
        ["sha3_256", "sha3_512"].into_iter().flat_map(|name| LENGTHS.map(|n| (name.to_owned(), n))).collect::<Vec<_>>()
    );
    assert_eq!(compared, 4 * SCHEDULES);
}

macro_rules! check_long_xof {
    ($ty:ty,$input:expr,$expected:expr) => {{
        let input = $input;
        let expected = $expected;
        let rate = <$ty>::RATE;
        assert_eq!(expected.len(), XOF_BYTES);
        let mut full: Vec<_> = expected.iter().map(|b| !b).collect();
        <$ty>::digest_into(&[input], &mut full);
        assert_eq!(full, expected);
        for layout in 0..SCHEDULES {
            let fragments = parts(input, rate, layout);
            let mut xof = <$ty>::new();
            for fragment in &fragments {
                xof.absorb(fragment);
            }
            // Reuse a single guarded scratch allocation, with offsets and
            // lengths varying independently of the input partition.
            let mut scratch = vec![0x6d; XOF_BYTES + 16];
            let mut cursor = 0;
            let mut step = 0;
            let sizes = [rate - 1, rate, rate + 1, 7, 8, 4096];
            while cursor < expected.len() {
                let length = sizes[(step + layout * 2) % sizes.len()].min(expected.len() - cursor);
                let start = 1 + (layout + step) % 8;
                let end = start + length;
                scratch.fill(0x6d);
                let want = &expected[cursor..cursor + length];
                for (byte, reference) in scratch[start..end].iter_mut().zip(want) {
                    *byte = !reference;
                }
                xof.squeeze(&mut scratch[start..start]);
                xof.squeeze(&mut scratch[start..end]);
                assert_eq!(&scratch[start..end], want, "rate {rate} input {} layout {layout} step {step}", input.len());
                assert!(scratch[..start].iter().chain(&scratch[end..]).all(|&b| b == 0x6d));
                cursor += length;
                step += 1;
            }
            assert_eq!(cursor, XOF_BYTES);
            full.iter_mut().zip(&expected).for_each(|(byte, want)| *byte = !want);
            <$ty>::digest_into(&fragments, &mut full);
            assert_eq!(full, expected);
        }
    }};
}

#[test]
fn shake_long_messages_and_extended_incremental_output() {
    let mut compared = 0;
    let mut inventory = Vec::new();
    for vector in parse_kat(FIXTURES) {
        let length = vector.get("length").parse().unwrap();
        let input = message(length);
        let expected = vector.bytes("output");
        match vector.kind.as_str() {
            "shake_128" => check_long_xof!(Shake128, &input, expected),
            "shake_256" => check_long_xof!(Shake256, &input, expected),
            "sha3_256" | "sha3_512" => continue,
            other => panic!("unknown vector kind {other}"),
        }
        compared += SCHEDULES;
        inventory.push((vector.kind, length));
    }
    inventory.sort_unstable();
    assert_eq!(
        inventory,
        ["shake_128", "shake_256"]
            .into_iter()
            .flat_map(|name| LENGTHS.map(|n| (name.to_owned(), n)))
            .collect::<Vec<_>>()
    );
    assert_eq!(compared, 4 * SCHEDULES);
}
