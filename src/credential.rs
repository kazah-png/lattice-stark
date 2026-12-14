//! Post-quantum anonymous credentials: ML-DSA-65 signed group roots + zk-STARK
//! membership proofs with nullifiers.
//!
//! ## Roles
//!
//! * **Issuer** — maintains a Merkle tree of identity commitments `H(w)` and signs its
//!   root with ML-DSA-65 ([`sign_root`]), producing a [`SignedRoot`] for an epoch.
//! * **Member** — holds a secret `w`; to signal `message` on `topic` it produces a
//!   [`Presentation`] = (nullifier, zk-STARK) with [`present`]. The proof reveals
//!   neither `w` nor the leaf index.
//! * **Verifier** — checks the issuer signature, the STARK and that the nullifier was
//!   not seen before for this topic ([`verify_presentation`] + [`NullifierRegistry`]).
//!
//! Both building blocks are plausibly post-quantum: ML-DSA-65 relies on Module-LWE/SIS
//! and the STARK only on the collision resistance of Rescue-Prime (no trusted setup,
//! no discrete logarithms or pairings).
//!
//! ## Example
//!
//! ```
//! use lattice_stark::credential::{present, sign_root, verify_presentation, CredentialError, NullifierRegistry};
//! use lattice_stark::hash::ShakeDrbg;
//! use lattice_stark::lattice::ml_dsa;
//! use lattice_stark::stark::{identity_commitment, merkle::MerkleTree, Fp, MembershipWitness, StarkParams};
//!
//! let mut rng = ShakeDrbg::from_seed(&[1u8; 32]);
//! let params = StarkParams::default();
//! let members: Vec<[Fp; 4]> = (0..8u64).map(|i| [Fp::new(i + 100); 4]).collect(); // secrets
//! let tree = MerkleTree::new(members.iter().map(identity_commitment).collect());
//! let (issuer_pk, issuer_sk) = ml_dsa::keygen(&mut rng);
//! let signed = sign_root(&issuer_sk, &tree.root(), tree.depth(), 1, &mut rng).unwrap();
//!
//! let me = MembershipWitness::from_tree(members[5], &tree, 5);
//! let vote = present(&signed, &me, b"poll-42", b"YES", &params, &[1u8; 32]).unwrap();
//! let mut seen = NullifierRegistry::new();
//! verify_presentation(&issuer_pk, &signed, b"poll-42", b"YES", &vote, &params, &mut seen).unwrap();
//!
//! let again = present(&signed, &me, b"poll-42", b"NO", &params, &[2u8; 32]).unwrap();
//! let r = verify_presentation(&issuer_pk, &signed, b"poll-42", b"NO", &again, &params, &mut seen);
//! assert_eq!(r, Err(CredentialError::DoubleSignal));
//! ```

use crate::hash::rescue_prime::{Digest, DIGEST_SIZE};
use crate::lattice::ml_dsa::{self, PublicKey, Signature, SigningKey};
use crate::stark::field::Fp;
use crate::stark::membership::{
    message_digest, nullifier, prove_membership, topic_digest, verify_membership, MembershipStatement,
    MembershipWitness, MAX_DEPTH,
};
use crate::stark::prover::{StarkParams, StarkProof};
use crate::stark::VerifyError;
use crate::{CryptoRng, Error};
use alloc::collections::BTreeSet;
use alloc::vec::Vec;

/// ML-DSA context string for group-root signatures.
pub const ROOT_CONTEXT: &[u8] = b"lattice-stark-group";
const ROOT_DOMAIN: &[u8] = b"LATTICE-STARK/group-root/v1";

/// A group root certified by the issuer for an epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedRoot {
    /// Merkle root of the identity commitments.
    pub root: Digest,
    /// Tree depth.
    pub depth: usize,
    /// Issuer-defined epoch (version of the group).
    pub epoch: u64,
    /// ML-DSA-65 signature over [`root_message`].
    pub signature: Signature,
}

/// The byte string signed by the issuer:
/// `"LATTICE-STARK/group-root/v1" ‖ root (4 × u64 LE) ‖ depth (u32 LE) ‖ epoch (u64 LE)`.
pub fn root_message(root: &Digest, depth: usize, epoch: u64) -> Vec<u8> {
    let mut m = Vec::with_capacity(ROOT_DOMAIN.len() + 8 * DIGEST_SIZE + 12);
    m.extend_from_slice(ROOT_DOMAIN);
    for x in root {
        m.extend_from_slice(&x.as_u64().to_le_bytes());
    }
    m.extend_from_slice(&(depth as u32).to_le_bytes());
    m.extend_from_slice(&epoch.to_le_bytes());
    m
}

/// Issuer: sign a group root (hedged ML-DSA-65).
pub fn sign_root<R: CryptoRng + ?Sized>(
    sk: &SigningKey,
    root: &Digest,
    depth: usize,
    epoch: u64,
    rng: &mut R,
) -> Result<SignedRoot, Error> {
    if !(1..=MAX_DEPTH).contains(&depth) {
        return Err(Error::InvalidLength);
    }
    let signature = ml_dsa::sign(sk, &root_message(root, depth, epoch), ROOT_CONTEXT, rng)?;
    Ok(SignedRoot { root: *root, depth, epoch, signature })
}

/// Check the issuer signature on a group root.
pub fn verify_root(pk: &PublicKey, signed: &SignedRoot) -> bool {
    (1..=MAX_DEPTH).contains(&signed.depth)
        && ml_dsa::verify(pk, &root_message(&signed.root, signed.depth, signed.epoch), ROOT_CONTEXT, &signed.signature)
}

/// An anonymous signal: the nullifier and the zk-STARK binding it to the group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Presentation {
    /// `merge(w, topic)` — identical for every signal of the same member on a topic.
    pub nullifier: Digest,
    /// Membership proof (signature of knowledge on the message).
    pub proof: StarkProof,
}

impl Presentation {
    /// Canonical encoding: nullifier (4 × u64 LE) ‖ proof.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for x in &self.nullifier {
            out.extend_from_slice(&x.as_u64().to_le_bytes());
        }
        out.extend_from_slice(&self.proof.to_bytes());
        out
    }

    /// Decode, rejecting non-canonical field elements.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VerifyError> {
        if bytes.len() < 8 * DIGEST_SIZE {
            return Err(VerifyError::MalformedProof);
        }
        let mut nul = [Fp::ZERO; DIGEST_SIZE];
        for (k, chunk) in bytes[..8 * DIGEST_SIZE].chunks_exact(8).enumerate() {
            let mut b = [0u8; 8];
            b.copy_from_slice(chunk);
            nul[k] = Fp::from_canonical_checked(u64::from_le_bytes(b)).ok_or(VerifyError::MalformedProof)?;
        }
        let proof = StarkProof::from_bytes(&bytes[8 * DIGEST_SIZE..])?;
        Ok(Presentation { nullifier: nul, proof })
    }
}

/// Member: produce an anonymous signal of `message` on `topic`.
pub fn present(
    signed: &SignedRoot,
    witness: &MembershipWitness,
    topic: &[u8],
    message: &[u8],
    params: &StarkParams,
    seed: &[u8; 32],
) -> Result<Presentation, Error> {
    let statement = statement_for(signed, topic, message, &nullifier(&witness.secret, &topic_digest(topic)));
    let proof = prove_membership(&statement, witness, params, seed)?;
    Ok(Presentation { nullifier: statement.nullifier, proof })
}

fn statement_for(signed: &SignedRoot, topic: &[u8], message: &[u8], nul: &Digest) -> MembershipStatement {
    MembershipStatement {
        depth: signed.depth,
        root: signed.root,
        topic: topic_digest(topic),
        nullifier: *nul,
        message: message_digest(message),
    }
}

/// Reasons a presentation is rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialError {
    /// The group root is not signed by the expected issuer.
    BadRootSignature,
    /// The membership proof is invalid.
    Proof(VerifyError),
    /// The nullifier was already used: the member signalled twice on this topic.
    DoubleSignal,
}

impl core::fmt::Display for CredentialError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CredentialError::BadRootSignature => f.write_str("group root signature is invalid"),
            CredentialError::Proof(e) => write!(f, "membership proof rejected: {e:?}"),
            CredentialError::DoubleSignal => f.write_str("nullifier already used (double signal)"),
        }
    }
}

/// Set of nullifiers already accepted by a verifier.
#[derive(Clone, Debug, Default)]
pub struct NullifierRegistry {
    seen: BTreeSet<[u64; DIGEST_SIZE]>,
}

impl NullifierRegistry {
    /// Empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    fn key(n: &Digest) -> [u64; DIGEST_SIZE] {
        [n[0].as_u64(), n[1].as_u64(), n[2].as_u64(), n[3].as_u64()]
    }

    /// `true` iff the nullifier was already recorded.
    pub fn contains(&self, n: &Digest) -> bool {
        self.seen.contains(&Self::key(n))
    }

    /// Record a nullifier; returns `false` if it was already present.
    pub fn insert(&mut self, n: &Digest) -> bool {
        self.seen.insert(Self::key(n))
    }

    /// Number of recorded nullifiers.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// `true` iff empty.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// Verify a presentation without touching any registry (signature + proof only).
pub fn check_presentation(
    issuer: &PublicKey,
    signed: &SignedRoot,
    topic: &[u8],
    message: &[u8],
    presentation: &Presentation,
    params: &StarkParams,
) -> Result<(), CredentialError> {
    if !verify_root(issuer, signed) {
        return Err(CredentialError::BadRootSignature);
    }
    let statement = statement_for(signed, topic, message, &presentation.nullifier);
    verify_membership(&statement, &presentation.proof, params).map_err(CredentialError::Proof)
}

/// Full verification: issuer signature, membership proof, then nullifier freshness.
/// On success the nullifier is recorded in `registry`. Use one registry per topic
/// (nullifiers of different topics never collide, so a shared registry also works).
pub fn verify_presentation(
    issuer: &PublicKey,
    signed: &SignedRoot,
    topic: &[u8],
    message: &[u8],
    presentation: &Presentation,
    params: &StarkParams,
    registry: &mut NullifierRegistry,
) -> Result<(), CredentialError> {
    check_presentation(issuer, signed, topic, message, presentation, params)?;
    if !registry.insert(&presentation.nullifier) {
        return Err(CredentialError::DoubleSignal);
    }
    Ok(())
}
