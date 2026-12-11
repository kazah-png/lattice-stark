//! Rescue-Prime: an arithmetization-oriented sponge over the Goldilocks field.
//!
//! Parameters (128-bit security target, same shape as Rescue-Prime Optimized):
//!
//! | parameter | value |
//! |-----------|-------|
//! | state width `m` | 12 (capacity 4, rate 8) |
//! | rounds `N` | 7 |
//! | S-box | `x^α` with `α = 7` (`gcd(7, p-1) = 1`), inverse `x^{α^{-1}}` |
//! | MDS | 12×12 Cauchy matrix `M[i][j] = 1/(i - (12 + j))` |
//! | round constants | SHAKE256(`"LATTICE-STARK/Rescue-Prime/Goldilocks/m=12/c=4/N=7/alpha=7"`), 8-byte LE words, rejection-sampled `< p` |
//!
//! One round is `S → M → +C_{2r} → S^{-1} → M → +C_{2r+1}`. Because the inverse
//! S-box half-round is checked "backwards" in the AIR
//! (`(M^{-1}(next - C_{2r+1}))^7 = M·cur^7 + C_{2r}`), each round is a single
//! degree-7 transition constraint — this is why the hash is cheap to prove.
//!
//! The constants are hard-coded for `no_std`/`const` use; the unit tests re-derive
//! them from SHAKE256 and the Cauchy formula so their provenance is auditable.
//!
//! Note: the parameter *shape* matches RPO, but the constants are this crate's own,
//! so digests are not interchangeable with other RPO implementations.

use crate::stark::field::{reduce128, FieldElement, Fp};

/// State width `m`.
pub const STATE_WIDTH: usize = 12;
/// Capacity `c` (first 4 lanes).
pub const CAPACITY: usize = 4;
/// Rate `r` (last 8 lanes).
pub const RATE: usize = 8;
/// Number of rounds `N`.
pub const NUM_ROUNDS: usize = 7;
/// Digest size in field elements (256 bits).
pub const DIGEST_SIZE: usize = 4;
/// S-box exponent.
pub const ALPHA: u64 = 7;
/// `α^{-1} mod (p - 1)`.
pub const ALPHA_INV: u64 = 10_540_996_611_094_048_183;
/// Domain-separation tag written into capacity lane 1 by the 2-to-1 compression.
const MERGE_TAG: u64 = 1;

/// A Rescue-Prime digest: four Goldilocks elements.
pub type Digest = [Fp; DIGEST_SIZE];

pub(crate) const ROUND_CONSTANTS: [[u64; STATE_WIDTH]; 2 * NUM_ROUNDS] = [
    [
        0x2f9235620c9e1230,
        0xb023a56bb3d68ff4,
        0x6cceacd30ee60586,
        0x200ad89e605cbcba,
        0xfa0ef5f2a2066ae5,
        0x6201d3a84729229f,
        0x3788d85da19393f9,
        0xf668547da7066977,
        0x3421ae5ea86b2277,
        0xcb5cff05446932f6,
        0x1a0ac79dce14899d,
        0x8bd56a3fe90a7a7f,
    ],
    [
        0xa3086f4a1727e8fb,
        0x6c9a9c59c6c5181b,
        0xd2041f46102771f3,
        0x7404063a11659ca3,
        0x8e9362e4832415b7,
        0xfce07f60ea0a3d0c,
        0x789a5a6254b11e79,
        0x0a5b63b6f2ac06cd,
        0xbb5ce91302059388,
        0x6e7da292aeaef7fa,
        0xd4955fcd6c91b547,
        0xa6dfe358a4434d42,
    ],
    [
        0x57857b4ccc41f2a0,
        0x9cb63e8406512d03,
        0xe771253a04dce306,
        0x8d71c473a053fa75,
        0x7f55af26d6792641,
        0x10990af07b41815a,
        0x8e5ed7270f977d2e,
        0xa96f2c6753c8e6a0,
        0x8a4fe5be530db594,
        0x754d62f8036863cd,
        0xc14704daea331b5b,
        0x2e38c7fa9b088116,
    ],
    [
        0x85e5e113aaf334c8,
        0x4c9eb52a55111c84,
        0xdb1c8392da564448,
        0x6e57ed285dab3712,
        0xd50a417e86f76165,
        0xf374465d7dea3367,
        0x66c3e2d7f3817805,
        0xbcffb1467ed5f720,
        0x63a4a7c85811493d,
        0xdf906bd906bfed94,
        0xa577c4197fabefc5,
        0xdd31e61dd33b4ee7,
    ],
    [
        0x92dab446e3fd1eaa,
        0x944dff597b8c9113,
        0x551a030e51912b01,
        0xffe789388d1f9b4f,
        0x0d3b038ceb82e2ab,
        0x768193ad4f93cdc3,
        0xac3e995d5289b86c,
        0x725d1af826316bdc,
        0xda40134f48ea0b21,
        0x0c7aeb6b24e3ae9f,
        0xc810e4a1b0607030,
        0xe0854463f5767b7c,
    ],
    [
        0x6b9657c28789a438,
        0x104d5059137481d0,
        0xdd03aec7f36d9aa7,
        0xd783ad13a1eb2932,
        0x3fecc348258145a6,
        0xe24e6357c6e1fccc,
        0x33aa3edb701138e5,
        0xd5366ebf55b174a2,
        0x5ba206ca397e5c3c,
        0x38fee037fadce800,
        0xf9c01236130a7df0,
        0x58fae9eb3cbc8dce,
    ],
    [
        0x7d71eaf12963f507,
        0xd5f4b6a60014dc39,
        0x4f13164c0238fea4,
        0xd8555800ecdc2d5c,
        0xe52e48c11651d00f,
        0xe8ceaae48bf7148b,
        0x4fcf2453d61180d8,
        0xdd92481f7100d90b,
        0x61e5c3721757b299,
        0x2fef3557dfaaeff8,
        0xf1a8dcce26dac09e,
        0x8f169e19a3068d50,
    ],
    [
        0xd4b9823b5cbf32bd,
        0xdec4f8a2c2d87f7c,
        0x700c0854d612a298,
        0xfd2fbcefdda685a8,
        0xc11e19567c70d461,
        0x8c34906bcba5321d,
        0xa840b55cc901764f,
        0xb2ad773512213244,
        0xa38cdd9ac09ee404,
        0x9b8ad49738f8fb26,
        0x7290b81dd5588d95,
        0x85134d2cc4caeb1b,
    ],
    [
        0xf973dac52b1a3c90,
        0x0c73a1e6d3dd4b78,
        0xafa36789fedd8dc6,
        0x3a4725245272ae3d,
        0x1dc6cdd0c74cf06b,
        0xcab1a75ffc48c9ef,
        0xc046d10a692870f3,
        0x111d2cc621fbb93c,
        0xabcd7464694325bc,
        0xf0e1fbc06c6c9f98,
        0x59ddc4039c382874,
        0x30c5e54fea553515,
    ],
    [
        0xa26872d841805c73,
        0x3cec72138f316f6d,
        0xad5ceaf8b3e591f1,
        0xdae44a78f4b4a52b,
        0x215fe6eefe850903,
        0x330b227e3f31cf7a,
        0x0bc552996d7efb2f,
        0xffd5da3469e59e86,
        0xd2f914b49e91dd0f,
        0xf66a9c5457f92477,
        0x005fd657ff00527c,
        0x6e90ea19dc78d0d6,
    ],
    [
        0x59b7dfc7afd27579,
        0xc1beb2b31a055729,
        0xbb413f3e68771302,
        0xcf48bea41f1cd7c4,
        0xa5525c452f2565a3,
        0xcc601dc3ddd184da,
        0xc20e0b8282190cd8,
        0x2b6a13dbc17ac315,
        0xc4f5cf0c9328678b,
        0x298f43ce3f86781e,
        0x1f3b026df1ab880f,
        0xb9428c4d3941708e,
    ],
    [
        0x57beebfae63a4554,
        0x5c05ea3468dd5ebb,
        0x73d8ac825bf4bb07,
        0x8df31f063c34f281,
        0x2f4b343c353266c4,
        0xbd71e08ee7183e4e,
        0xc34924ca0feaa167,
        0x9b51e9811d3cb087,
        0x5c2e2a05814ea828,
        0xbc7df9151cc5442d,
        0x50796063bddbeeaa,
        0x9ee508bf3cc8d990,
    ],
    [
        0x4daf4d53f9ef615d,
        0xd2b23dd9ba5ed7bb,
        0x54ce806d33642962,
        0xf739d08e78dc627f,
        0x1f5920939ca9eabf,
        0x272c30bb251b679e,
        0x92c6b5af0e4d0b40,
        0x8108c55dd7c0b2d7,
        0x28121409913310a2,
        0xb9f55fb7e74edf18,
        0xeaaa12e2f068df99,
        0x9e3a5dca13656807,
    ],
    [
        0xd40d53c4b0cb1417,
        0x032e479dc0480a78,
        0xdce26e3a19a7dfd1,
        0xd5c7f6fa61aa5d77,
        0x5f503b5403a8a4fb,
        0xbc6396ba1e6a09a7,
        0x6ba5348341328959,
        0x1ef84e5683d953d0,
        0x9a1f2278a917b0c5,
        0x69e837ffa5333d5f,
        0x70b9d0c9fb062bc7,
        0x50d5ea23491bd13d,
    ],
];
pub(crate) const MDS: [[u64; STATE_WIDTH]; STATE_WIDTH] = [
    [
        0x1555555540000000,
        0x6276276213b13b14,
        0xedb6db6cc924924a,
        0x1111111100000000,
        0x0ffffffff0000000,
        0x0f0f0f0f00000000,
        0x638e38e32aaaaaab,
        0x6bca1af21af286bd,
        0x0cccccccc0000000,
        0x9e79e79ddb6db6dc,
        0xc5d1745c51745d18,
        0x642c85904de9bd38,
    ],
    [
        0x8ba2e8b9a2e8ba2f,
        0x1555555540000000,
        0x6276276213b13b14,
        0xedb6db6cc924924a,
        0x1111111100000000,
        0x0ffffffff0000000,
        0x0f0f0f0f00000000,
        0x638e38e32aaaaaab,
        0x6bca1af21af286bd,
        0x0cccccccc0000000,
        0x9e79e79ddb6db6dc,
        0xc5d1745c51745d18,
    ],
    [
        0x1999999980000000,
        0x8ba2e8b9a2e8ba2f,
        0x1555555540000000,
        0x6276276213b13b14,
        0xedb6db6cc924924a,
        0x1111111100000000,
        0x0ffffffff0000000,
        0x0f0f0f0f00000000,
        0x638e38e32aaaaaab,
        0x6bca1af21af286bd,
        0x0cccccccc0000000,
        0x9e79e79ddb6db6dc,
    ],
    [
        0xc71c71c655555556,
        0x1999999980000000,
        0x8ba2e8b9a2e8ba2f,
        0x1555555540000000,
        0x6276276213b13b14,
        0xedb6db6cc924924a,
        0x1111111100000000,
        0x0ffffffff0000000,
        0x0f0f0f0f00000000,
        0x638e38e32aaaaaab,
        0x6bca1af21af286bd,
        0x0cccccccc0000000,
    ],
    [
        0x1fffffffe0000000,
        0xc71c71c655555556,
        0x1999999980000000,
        0x8ba2e8b9a2e8ba2f,
        0x1555555540000000,
        0x6276276213b13b14,
        0xedb6db6cc924924a,
        0x1111111100000000,
        0x0ffffffff0000000,
        0x0f0f0f0f00000000,
        0x638e38e32aaaaaab,
        0x6bca1af21af286bd,
    ],
    [
        0xdb6db6da92492493,
        0x1fffffffe0000000,
        0xc71c71c655555556,
        0x1999999980000000,
        0x8ba2e8b9a2e8ba2f,
        0x1555555540000000,
        0x6276276213b13b14,
        0xedb6db6cc924924a,
        0x1111111100000000,
        0x0ffffffff0000000,
        0x0f0f0f0f00000000,
        0x638e38e32aaaaaab,
    ],
    [
        0x2aaaaaaa80000000,
        0xdb6db6da92492493,
        0x1fffffffe0000000,
        0xc71c71c655555556,
        0x1999999980000000,
        0x8ba2e8b9a2e8ba2f,
        0x1555555540000000,
        0x6276276213b13b14,
        0xedb6db6cc924924a,
        0x1111111100000000,
        0x0ffffffff0000000,
        0x0f0f0f0f00000000,
    ],
    [
        0x3333333300000000,
        0x2aaaaaaa80000000,
        0xdb6db6da92492493,
        0x1fffffffe0000000,
        0xc71c71c655555556,
        0x1999999980000000,
        0x8ba2e8b9a2e8ba2f,
        0x1555555540000000,
        0x6276276213b13b14,
        0xedb6db6cc924924a,
        0x1111111100000000,
        0x0ffffffff0000000,
    ],
    [
        0x3fffffffc0000000,
        0x3333333300000000,
        0x2aaaaaaa80000000,
        0xdb6db6da92492493,
        0x1fffffffe0000000,
        0xc71c71c655555556,
        0x1999999980000000,
        0x8ba2e8b9a2e8ba2f,
        0x1555555540000000,
        0x6276276213b13b14,
        0xedb6db6cc924924a,
        0x1111111100000000,
    ],
    [
        0x5555555500000000,
        0x3fffffffc0000000,
        0x3333333300000000,
        0x2aaaaaaa80000000,
        0xdb6db6da92492493,
        0x1fffffffe0000000,
        0xc71c71c655555556,
        0x1999999980000000,
        0x8ba2e8b9a2e8ba2f,
        0x1555555540000000,
        0x6276276213b13b14,
        0xedb6db6cc924924a,
    ],
    [
        0x7fffffff80000000,
        0x5555555500000000,
        0x3fffffffc0000000,
        0x3333333300000000,
        0x2aaaaaaa80000000,
        0xdb6db6da92492493,
        0x1fffffffe0000000,
        0xc71c71c655555556,
        0x1999999980000000,
        0x8ba2e8b9a2e8ba2f,
        0x1555555540000000,
        0x6276276213b13b14,
    ],
    [
        0xffffffff00000000,
        0x7fffffff80000000,
        0x5555555500000000,
        0x3fffffffc0000000,
        0x3333333300000000,
        0x2aaaaaaa80000000,
        0xdb6db6da92492493,
        0x1fffffffe0000000,
        0xc71c71c655555556,
        0x1999999980000000,
        0x8ba2e8b9a2e8ba2f,
        0x1555555540000000,
    ],
];
pub(crate) const MDS_INV: [[u64; STATE_WIDTH]; STATE_WIDTH] = [
    [
        0x0000000000f792a8,
        0xfffffffefa7325a1,
        0x000000000de021f0,
        0xfffffffeec2d8661,
        0x0000000011d70710,
        0xfffffffef57bdb81,
        0x000000000416f1c0,
        0xfffffffefef81081,
        0x0000000000293d6c,
        0xfffffffefffc5591,
        0x0000000000002838,
        0xfffffffeffffff71,
    ],
    [
        0xfffffffe80586161,
        0x00000002d78a26a8,
        0xfffffff7f42ec421,
        0x00000009f71cf1f0,
        0xfffffff624580c81,
        0x0000000523d65710,
        0xfffffffd0aba8981,
        0x000000007adc51c0,
        0xfffffffeed9226f1,
        0x000000000189276c,
        0xfffffffefff105d1,
        0x0000000000002838,
    ],
    [
        0x0000001034c7a350,
        0xffffffa32edf6de1,
        0x000000e21078eba8,
        0xfffffec1ec3879a1,
        0x00000117072a7640,
        0xffffff5f16d73281,
        0x0000003bf76f4d10,
        0xfffffff09a2e6b81,
        0x000000021983e5a8,
        0xfffffffed4ffb031,
        0x000000000189276c,
        0xfffffffefffc5591,
    ],
    [
        0xffffff1c1d1511a1,
        0x000004fee0d7f350,
        0xfffff3c4e0d82d61,
        0x00001107cff777a8,
        0xfffff12212a5b381,
        0x0000086ecba6d640,
        0xfffffcdf7233fc81,
        0x000000bcf85ebd10,
        0xffffffe401170991,
        0x000000021983e5a8,
        0xfffffffeed9226f1,
        0x0000000000293d6c,
    ],
    [
        0x000006a5a5e1fbd0,
        0xffffdab20ac4a301,
        0x00005ad45527d380,
        0xffff823b76666501,
        0x00006cfecc963100,
        0xffffc2aaab42a401,
        0x0000167cc9bce600,
        0xfffffabf3641dc01,
        0x000000bcf85ebd10,
        0xfffffff09a2e6b81,
        0x000000007adc51c0,
        0xfffffffefef81081,
    ],
    [
        0xffffe2379df71d01,
        0x0000a674398c1bd0,
        0xfffe6c78a3096f01,
        0x00022be046979380,
        0xfffe211664a8bc01,
        0x00010b99c714b100,
        0xffff9eafcee13401,
        0x0000167cc9bce600,
        0xfffffcdf7233fc81,
        0x0000003bf76f4d10,
        0xfffffffd0aba8981,
        0x000000000416f1c0,
    ],
    [
        0x0000545f95c3d880,
        0xfffe2a0221473901,
        0x00046ee9e57577d0,
        0xfff9eb8b07246301,
        0x0005361a43056200,
        0xfffd1af2b1508c01,
        0x00010b99c714b100,
        0xffffc2aaab42a401,
        0x0000086ecba6d640,
        0xffffff5f16d73281,
        0x0000000523d65710,
        0xfffffffef57bdb81,
    ],
    [
        0xffff65064af65301,
        0x00035c9419d99880,
        0xfff7e915d0da5d01,
        0x000b0d031e1ed7d0,
        0xfff691e7dc0ea401,
        0x0005361a43056200,
        0xfffe211664a8bc01,
        0x00006cfecc963100,
        0xfffff12212a5b381,
        0x00000117072a7640,
        0xfffffff624580c81,
        0x0000000011d70710,
    ],
    [
        0x0000b80756fb7d70,
        0xfffc04e3d3ea1c41,
        0x00098cd3496ffce0,
        0xfff2ffbf18cca7c1,
        0x000b0d031e1ed7d0,
        0xfff9eb8b07246301,
        0x00022be046979380,
        0xffff823b76666501,
        0x00001107cff777a8,
        0xfffffec1ec3879a1,
        0x00000009f71cf1f0,
        0xfffffffeec2d8661,
    ],
    [
        0xffff77adb6164dc1,
        0x0002f101969e6570,
        0xfff8f68bbc6a1d41,
        0x00098cd3496ffce0,
        0xfff7e915d0da5d01,
        0x00046ee9e57577d0,
        0xfffe6c78a3096f01,
        0x00005ad45527d380,
        0xfffff3c4e0d82d61,
        0x000000e21078eba8,
        0xfffffff7f42ec421,
        0x000000000de021f0,
    ],
    [
        0x00003940dc7bc0a0,
        0xfffec4735cebf2c1,
        0x0002f101969e6570,
        0xfffc04e3d3ea1c41,
        0x00035c9419d99880,
        0xfffe2a0221473901,
        0x0000a674398c1bd0,
        0xffffdab20ac4a301,
        0x000004fee0d7f350,
        0xffffffa32edf6de1,
        0x00000002d78a26a8,
        0xfffffffefa7325a1,
    ],
    [
        0xfffff5961dbaf441,
        0x00003940dc7bc0a0,
        0xffff77adb6164dc1,
        0x0000b80756fb7d70,
        0xffff65064af65301,
        0x0000545f95c3d880,
        0xffffe2379df71d01,
        0x000006a5a5e1fbd0,
        0xffffff1c1d1511a1,
        0x0000001034c7a350,
        0xfffffffe80586161,
        0x0000000000f792a8,
    ],
];

/// Round constant `C_k[i]` as a field element.
#[inline]
pub fn round_constant(k: usize, i: usize) -> Fp {
    Fp::from_canonical(ROUND_CONSTANTS[k][i])
}

/// `x^7` (3 multiplications).
#[inline(always)]
pub fn sbox(x: Fp) -> Fp {
    let x2 = x.square();
    let x4 = x2.square();
    x4 * x2 * x
}

#[inline(always)]
fn exp_acc<const M: usize>(base: [Fp; STATE_WIDTH], tail: [Fp; STATE_WIDTH]) -> [Fp; STATE_WIDTH] {
    let mut r = base;
    for _ in 0..M {
        for x in r.iter_mut() {
            *x = x.square();
        }
    }
    for (x, t) in r.iter_mut().zip(tail.iter()) {
        *x *= *t;
    }
    r
}

/// Inverse S-box `x^{α^{-1}}` on the whole state using a fixed 72-multiplication
/// addition chain for `α^{-1} = 0b1001001001001001001001001001000110110110110110110110110110110111`.
pub fn inv_sbox_state(state: &mut [Fp; STATE_WIDTH]) {
    let mut t1 = *state;
    for x in t1.iter_mut() {
        *x = x.square(); // x^0b10
    }
    let mut t2 = t1;
    for x in t2.iter_mut() {
        *x = x.square(); // x^0b100
    }
    let t3 = exp_acc::<3>(t2, t2); // x^0b100100
    let t4 = exp_acc::<6>(t3, t3); // x^0b100100100100
    let t5 = exp_acc::<12>(t4, t4); // 24 bits of the 100-pattern
    let t6 = exp_acc::<6>(t5, t3); // 30 bits
    let t7 = exp_acc::<31>(t6, t6); // 61 bits
    for i in 0..STATE_WIDTH {
        let a = (t7[i].square() * t6[i]).square().square();
        let b = t1[i] * t2[i] * state[i];
        state[i] = a * b;
    }
}

/// `y = M · x`.
#[inline]
pub fn mds_mul(x: &[Fp; STATE_WIDTH]) -> [Fp; STATE_WIDTH] {
    mat_mul(&MDS, x)
}

/// `y = M^{-1} · x`.
#[inline]
pub fn mds_inv_mul(x: &[Fp; STATE_WIDTH]) -> [Fp; STATE_WIDTH] {
    mat_mul(&MDS_INV, x)
}

/// `x^7` over any field implementing [`FieldElement`] (used by the AIR at
/// out-of-domain points in `F_{p²}`).
#[inline(always)]
pub fn sbox_generic<E: FieldElement>(x: E) -> E {
    let x2 = x * x;
    let x4 = x2 * x2;
    x4 * x2 * x
}

/// `M · x` over any [`FieldElement`].
pub fn mds_mul_generic<E: FieldElement>(x: &[E; STATE_WIDTH]) -> [E; STATE_WIDTH] {
    mat_mul_generic(&MDS, x)
}

/// `M^{-1} · x` over any [`FieldElement`].
pub fn mds_inv_mul_generic<E: FieldElement>(x: &[E; STATE_WIDTH]) -> [E; STATE_WIDTH] {
    mat_mul_generic(&MDS_INV, x)
}

fn mat_mul_generic<E: FieldElement>(m: &[[u64; STATE_WIDTH]; STATE_WIDTH], x: &[E; STATE_WIDTH]) -> [E; STATE_WIDTH] {
    let mut out = [E::ZERO; STATE_WIDTH];
    for i in 0..STATE_WIDTH {
        let mut acc = E::ZERO;
        for j in 0..STATE_WIDTH {
            acc += x[j].mul_base(Fp::from_canonical(m[i][j]));
        }
        out[i] = acc;
    }
    out
}

/// `2^128 mod p = p - 2^32` (since `2^64 ≡ 2^32 - 1` and `(2^32 - 1)^2 ≡ -2^32`).
const TWO_POW_128_MOD_P: u64 = crate::stark::field::P - (1 << 32);

/// Matrix-vector product with *lazy* reduction: the 12 raw 128-bit products of a row
/// are summed in a `u128` while counting wrap-arounds, and reduced once at the end
/// (`value = acc + carries·2^128`). 24 reductions instead of 144 per product.
#[inline(always)]
fn mat_mul(m: &[[u64; STATE_WIDTH]; STATE_WIDTH], x: &[Fp; STATE_WIDTH]) -> [Fp; STATE_WIDTH] {
    let mut out = [Fp::ZERO; STATE_WIDTH];
    for i in 0..STATE_WIDTH {
        let mut acc: u128 = 0;
        let mut carries: u64 = 0;
        for j in 0..STATE_WIDTH {
            let (s, c) = acc.overflowing_add((m[i][j] as u128) * (x[j].as_u64() as u128));
            acc = s;
            carries += c as u64;
        }
        let wrap = reduce128((carries as u128) * (TWO_POW_128_MOD_P as u128));
        out[i] = Fp::from_canonical(reduce128(acc)) + Fp::from_canonical(wrap);
    }
    out
}

/// Apply round `r` (`0 ≤ r < NUM_ROUNDS`) in place.
pub fn apply_round(state: &mut [Fp; STATE_WIDTH], r: usize) {
    for x in state.iter_mut() {
        *x = sbox(*x);
    }
    *state = mds_mul(state);
    for i in 0..STATE_WIDTH {
        state[i] += round_constant(2 * r, i);
    }
    inv_sbox_state(state);
    *state = mds_mul(state);
    for i in 0..STATE_WIDTH {
        state[i] += round_constant(2 * r + 1, i);
    }
}

/// The Rescue-Prime hash (permutation + sponge modes).
#[derive(Clone, Copy, Debug, Default)]
pub struct RescuePrime;

impl RescuePrime {
    /// The full 7-round permutation.
    pub fn permute(state: &mut [Fp; STATE_WIDTH]) {
        for r in 0..NUM_ROUNDS {
            apply_round(state, r);
        }
    }

    /// Initial sponge state for hashing a message of `len` elements:
    /// capacity lane 0 holds the length (domain separation between lengths).
    pub fn initial_state(len: usize) -> [Fp; STATE_WIDTH] {
        let mut s = [Fp::ZERO; STATE_WIDTH];
        s[0] = Fp::new(len as u64);
        s
    }

    /// Sponge hash of a sequence of field elements. Padding: append `1`, then zeros
    /// up to a multiple of the rate (always applied, so it is injective).
    pub fn hash_elements(input: &[Fp]) -> Digest {
        let mut state = Self::initial_state(input.len());
        let mut i = 0;
        let total = (input.len() / RATE + 1) * RATE;
        while i < total {
            for j in 0..RATE {
                let k = i + j;
                let v = if k < input.len() {
                    input[k]
                } else if k == input.len() {
                    Fp::ONE
                } else {
                    Fp::ZERO
                };
                state[CAPACITY + j] += v;
            }
            Self::permute(&mut state);
            i += RATE;
        }
        [state[4], state[5], state[6], state[7]]
    }

    /// 2-to-1 compression used for Merkle tree internal nodes.
    pub fn merge(left: &Digest, right: &Digest) -> Digest {
        let mut state = [Fp::ZERO; STATE_WIDTH];
        state[1] = Fp::new(MERGE_TAG);
        state[CAPACITY..CAPACITY + DIGEST_SIZE].copy_from_slice(left);
        state[CAPACITY + DIGEST_SIZE..].copy_from_slice(right);
        Self::permute(&mut state);
        [state[4], state[5], state[6], state[7]]
    }

    /// Hash arbitrary bytes (7 bytes per element so every chunk is canonical).
    pub fn hash_bytes(bytes: &[u8]) -> Digest {
        let mut elems = alloc::vec::Vec::with_capacity(bytes.len() / 7 + 2);
        elems.push(Fp::new(bytes.len() as u64));
        for chunk in bytes.chunks(7) {
            let mut b = [0u8; 8];
            b[..chunk.len()].copy_from_slice(chunk);
            elems.push(Fp::new(u64::from_le_bytes(b)));
        }
        Self::hash_elements(&elems)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::keccak::Shake256;
    use crate::stark::field::P;

    #[test]
    fn constants_rederive_from_shake256() {
        let mut x = Shake256::new();
        x.absorb(b"LATTICE-STARK/Rescue-Prime/Goldilocks/m=12/c=4/N=7/alpha=7");
        let mut k = 0;
        while k < 2 * NUM_ROUNDS * STATE_WIDTH {
            let mut b = [0u8; 8];
            x.squeeze(&mut b);
            let v = u64::from_le_bytes(b);
            if v < P {
                assert_eq!(ROUND_CONSTANTS[k / STATE_WIDTH][k % STATE_WIDTH], v);
                k += 1;
            }
        }
    }

    #[test]
    fn mds_is_cauchy_and_inverse_is_correct() {
        for i in 0..STATE_WIDTH {
            for j in 0..STATE_WIDTH {
                let d = Fp::new(i as u64) - Fp::new((STATE_WIDTH + j) as u64);
                assert_eq!(Fp::from_canonical(MDS[i][j]), d.inverse());
                let mut acc = Fp::ZERO;
                for t in 0..STATE_WIDTH {
                    acc += Fp::from_canonical(MDS[i][t]) * Fp::from_canonical(MDS_INV[t][j]);
                }
                assert_eq!(acc, if i == j { Fp::ONE } else { Fp::ZERO });
            }
        }
    }

    #[test]
    fn inverse_sbox_inverts() {
        let mut s = [Fp::ZERO; STATE_WIDTH];
        for i in 0..STATE_WIDTH {
            s[i] = Fp::new(0x1234_5678_9abc_def0u64.wrapping_mul(i as u64 + 3));
        }
        let mut t = s;
        inv_sbox_state(&mut t);
        for i in 0..STATE_WIDTH {
            assert_eq!(t[i], s[i].pow(ALPHA_INV));
            assert_eq!(sbox(t[i]), s[i]);
        }
    }

    #[test]
    fn matches_independent_python_reference() {
        // Computed with a straightforward Python model of the same permutation.
        let d = RescuePrime::hash_elements(&[Fp::new(1), Fp::new(2), Fp::new(3), Fp::new(4)]);
        assert_eq!(
            d.map(|x| x.as_u64()),
            [0x0ad14057ebdb0fd6, 0xc986370ec7e604f8, 0x477492129ee65c4f, 0xb884cb8c60f4c1cf]
        );
        let a = [Fp::new(1), Fp::new(2), Fp::new(3), Fp::new(4)];
        let b = [Fp::new(5), Fp::new(6), Fp::new(7), Fp::new(8)];
        assert_eq!(
            RescuePrime::merge(&a, &b).map(|x| x.as_u64()),
            [0xa9721ef9b07752ce, 0x5ae4063a0b0038d9, 0x98d4e264084ad58f, 0x327f5da3821655d7]
        );
    }
}
