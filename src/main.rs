//! LATTICE-STARK command-line demo and micro-benchmarks.
//!
//! ```text
//! lattice-stark --demo     post-quantum handshake + signature + zero-knowledge proof
//! lattice-stark --bench    timing of every primitive
//! ```

use lattice_stark::credential;
use lattice_stark::hash::sha3_256;
use lattice_stark::lattice::{ml_dsa, ml_kem};
use lattice_stark::stark::merkle::MerkleTree;
use lattice_stark::stark::{self, Fp, StarkParams};
use lattice_stark::CryptoRng;
use std::time::{Duration, Instant};

/// Operating-system CSPRNG (no external crates).
struct OsRng;

#[cfg(windows)]
mod os {
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(alg: *mut core::ffi::c_void, buf: *mut u8, len: u32, flags: u32) -> i32;
    }
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

    pub fn fill(dest: &mut [u8]) {
        for chunk in dest.chunks_mut(1 << 20) {
            // SAFETY: `chunk` is a valid writable buffer of the given length and a null
            // algorithm handle is allowed with BCRYPT_USE_SYSTEM_PREFERRED_RNG.
            let status = unsafe {
                BCryptGenRandom(
                    core::ptr::null_mut(),
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            };
            assert!(status >= 0, "BCryptGenRandom failed: {status:#x}");
        }
    }
}

#[cfg(unix)]
mod os {
    use std::io::Read;
    pub fn fill(dest: &mut [u8]) {
        std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(dest)).expect("/dev/urandom unavailable");
    }
}

impl CryptoRng for OsRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        os::fill(dest)
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn short(b: &[u8]) -> String {
    let h = hex(b);
    if h.len() > 32 {
        format!("{}…{} ({} B)", &h[..16], &h[h.len() - 16..], b.len())
    } else {
        h
    }
}

fn ms(d: Duration) -> String {
    format!("{:.3} ms", d.as_secs_f64() * 1e3)
}

fn section(t: &str) {
    println!("\n\x1b[1;36m━━ {t} {}\x1b[0m", "━".repeat(72usize.saturating_sub(t.chars().count())));
}

fn demo() -> Result<(), lattice_stark::Error> {
    let mut rng = OsRng;
    println!(
        "\x1b[1mLATTICE-STARK v{}\x1b[0m — post-quantum lattices × transparent zero knowledge",
        lattice_stark::VERSION
    );

    // ------------------------------------------------------------------ ML-KEM
    section("1. ML-KEM-768 key exchange (FIPS 203)");
    let t = Instant::now();
    let (ek, dk) = ml_kem::keygen(&mut rng);
    println!("  Alice  KeyGen      {:>12}   ek = {}", ms(t.elapsed()), short(&ek.0));
    let t = Instant::now();
    let (ss_bob, ct) = ml_kem::encaps(&ek, &mut rng)?;
    println!("  Bob    Encaps      {:>12}   ct = {}", ms(t.elapsed()), short(&ct.0));
    let t = Instant::now();
    let ss_alice = ml_kem::decaps(&dk, &ct);
    println!("  Alice  Decaps      {:>12}", ms(t.elapsed()));
    let agree = ss_alice.as_bytes() == ss_bob.as_bytes();
    println!(
        "  shared secret      {}  → {}",
        short(ss_alice.as_bytes()),
        if agree { "\x1b[32mMATCH\x1b[0m" } else { "\x1b[31mMISMATCH\x1b[0m" }
    );
    let mut bad = ct.clone();
    bad.0[17] ^= 0x01;
    let ss_rej = ml_kem::decaps(&dk, &bad);
    println!(
        "  tampered ct        implicit rejection → K = {} ({})",
        short(ss_rej.as_bytes()),
        if ss_rej.as_bytes() != ss_bob.as_bytes() { "\x1b[32mrejected\x1b[0m" } else { "\x1b[31mACCEPTED\x1b[0m" }
    );

    // ------------------------------------------------------------------ ML-DSA
    section("2. ML-DSA-65 signature over the handshake transcript (FIPS 204)");
    let t = Instant::now();
    let (pk, sk) = ml_dsa::keygen(&mut rng);
    println!("  KeyGen             {:>12}   pk = {}", ms(t.elapsed()), short(&pk.0));
    let transcript = sha3_256(&[&ek.0, &ct.0]);
    let ctx = b"lattice-stark-demo";
    let t = Instant::now();
    let sig = ml_dsa::sign(&sk, &transcript, ctx, &mut rng)?;
    println!("  Sign (hedged)      {:>12}   σ  = {}", ms(t.elapsed()), short(&sig.0));
    let t = Instant::now();
    let ok = ml_dsa::verify(&pk, &transcript, ctx, &sig);
    println!(
        "  Verify             {:>12}   → {}",
        ms(t.elapsed()),
        if ok { "\x1b[32mVALID\x1b[0m" } else { "\x1b[31mINVALID\x1b[0m" }
    );
    let mut forged = sig.clone();
    forged.0[100] ^= 0x04;
    let forged_ok = ml_dsa::verify(&pk, &transcript, ctx, &forged);
    println!(
        "  bit-flipped σ      → {}",
        if forged_ok { "\x1b[31mACCEPTED\x1b[0m" } else { "\x1b[32mrejected\x1b[0m" }
    );

    // ------------------------------------------------------------------ zk-STARK
    section("3. zk-STARK: knowledge of a secret Rescue-Prime preimage");
    // Derive the secret witness from the ML-KEM shared secret (never revealed).
    let mut w = [Fp::ZERO; 4];
    for (i, chunk) in ss_alice.as_bytes().chunks(8).enumerate() {
        let mut b = [0u8; 8];
        b.copy_from_slice(chunk);
        w[i] = Fp::new(u64::from_le_bytes(b));
    }
    let params = StarkParams::default();
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    let t = Instant::now();
    let (digest, proof) = stark::prove_rescue_preimage(&w, &params, &seed)?;
    let tp = t.elapsed();
    let digest_bytes: Vec<u8> = digest.iter().flat_map(|x| x.as_u64().to_le_bytes()).collect();
    println!("  statement          ∃ w ∈ F_p⁴ : RescuePrime(w) = {}", short(&digest_bytes));
    println!(
        "  parameters         blowup ρ⁻¹ = {}, queries = {}, zero-knowledge = {}",
        params.blowup, params.num_queries, params.zero_knowledge
    );
    println!(
        "  soundness          ≈ {} bits conjectured (Q·log₂ρ⁻¹ + {} grinding bits; challenges in F_p²)",
        stark::estimated_security_bits(&stark::RescuePreimageAir::new(digest), &params),
        params.grinding_bits
    );
    println!("  Prove              {:>12}   proof = {} bytes (no trusted setup)", ms(tp), proof.size_in_bytes());
    let t = Instant::now();
    let res = stark::verify_rescue_preimage(&digest, &proof, &params);
    println!(
        "  Verify             {:>12}   → {}",
        ms(t.elapsed()),
        match res {
            Ok(()) => "\x1b[32mACCEPT\x1b[0m".to_string(),
            Err(e) => format!("\x1b[31mREJECT {e:?}\x1b[0m"),
        }
    );
    let mut wrong = digest;
    wrong[0] += Fp::ONE;
    let res = stark::verify_rescue_preimage(&wrong, &proof, &params);
    println!(
        "  wrong digest       → {}",
        match res {
            Ok(()) => "\x1b[31mACCEPTED\x1b[0m".to_string(),
            Err(e) => format!("\x1b[32mrejected\x1b[0m ({e:?})"),
        }
    );
    let mut tampered = proof.clone();
    tampered.queries[0].trace_values[3] += Fp::ONE;
    let res = stark::verify_rescue_preimage(&digest, &tampered, &params);
    println!(
        "  tampered opening   → {}",
        match res {
            Ok(()) => "\x1b[31mACCEPTED\x1b[0m".to_string(),
            Err(e) => format!("\x1b[32mrejected\x1b[0m ({e:?})"),
        }
    );

    let bytes = proof.to_bytes();
    let reparsed = stark::StarkProof::from_bytes(&bytes).map_err(lattice_stark::Error::Verification)?;
    println!(
        "  serialization      {} bytes, canonical round-trip: {}",
        bytes.len(),
        if reparsed == proof && reparsed.to_bytes() == bytes { "\x1b[32mOK\x1b[0m" } else { "\x1b[31mFAIL\x1b[0m" }
    );

    // ------------------------------------------------------------------ hash chain
    section("4. zk-STARK: secret hash chain  H¹⁶(w) = y");
    let k = 16;
    let t = Instant::now();
    let (chain_digest, chain_proof) = stark::prove_hash_chain(&w, k, &params, &seed)?;
    let tp = t.elapsed();
    println!("  trace              {} rows × 12 columns ({k} chained permutations)", 8 * k);
    println!("  Prove              {:>12}   proof = {} bytes", ms(tp), chain_proof.size_in_bytes());
    let t = Instant::now();
    let chain_ok = stark::verify_hash_chain(k, &chain_digest, &chain_proof, &params).is_ok();
    println!(
        "  Verify             {:>12}   → {}",
        ms(t.elapsed()),
        if chain_ok { "\x1b[32mACCEPT\x1b[0m" } else { "\x1b[31mREJECT\x1b[0m" }
    );

    // ------------------------------------------------------------------ credentials
    let cred_ok = demo_credentials(&mut rng, &params)?;

    section("summary");
    println!(
        "  ML-KEM-768 agreement: {agree}   ML-DSA-65 valid: {ok}   STARK preimage: {}   STARK hash chain: {chain_ok}",
        stark::verify_rescue_preimage(&digest, &proof, &params).is_ok()
    );
    println!("  anonymous credential: {cred_ok}");
    Ok(())
}

fn verdict<E: std::fmt::Debug>(r: &Result<(), E>, expect_ok: bool) -> String {
    match (r, expect_ok) {
        (Ok(()), true) => "\x1b[32mACCEPT\x1b[0m".into(),
        (Ok(()), false) => "\x1b[31mACCEPTED\x1b[0m".into(),
        (Err(e), true) => format!("\x1b[31mREJECT {e:?}\x1b[0m"),
        (Err(e), false) => format!("\x1b[32mrejected\x1b[0m ({e:?})"),
    }
}

/// Section 5: an ML-DSA-signed group of 64 members, an anonymous vote and a detected
/// double vote.
fn demo_credentials(rng: &mut OsRng, params: &StarkParams) -> Result<bool, lattice_stark::Error> {
    section("5. Post-quantum anonymous credential (ML-DSA root + STARK membership)");
    let members: Vec<[Fp; 4]> = (0..64)
        .map(|_| {
            let mut b = [0u8; 32];
            rng.fill_bytes(&mut b);
            bytes_to_elems(&b)
        })
        .collect();
    let tree = MerkleTree::new(members.iter().map(stark::identity_commitment).collect());
    let (issuer_pk, issuer_sk) = ml_dsa::keygen(rng);
    let signed = credential::sign_root(&issuer_sk, &tree.root(), tree.depth(), 1, rng)?;
    println!(
        "  issuer             64 identity commitments, depth {}, root signed with ML-DSA-65 (epoch {})",
        tree.depth(),
        signed.epoch
    );
    let voter = 37;
    let witness = stark::MembershipWitness::from_tree(members[voter], &tree, voter);
    let (topic, vote) = (b"referendum-2026".as_slice(), b"YES".as_slice());
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    let t = Instant::now();
    let pres = credential::present(&signed, &witness, topic, vote, params, &seed)?;
    println!(
        "  member (secret)    Prove {:>12}   presentation = {} bytes (index and secret hidden)",
        ms(t.elapsed()),
        pres.to_bytes().len()
    );
    println!("  nullifier          {}", digest_hex(&pres.nullifier));
    let mut registry = credential::NullifierRegistry::new();
    let t = Instant::now();
    let r1 = credential::verify_presentation(&issuer_pk, &signed, topic, vote, &pres, params, &mut registry);
    println!("  verifier           Verify {:>11}   vote \"YES\" → {}", ms(t.elapsed()), verdict(&r1, true));
    rng.fill_bytes(&mut seed);
    let again = credential::present(&signed, &witness, topic, b"NO", params, &seed)?;
    let r2 = credential::verify_presentation(&issuer_pk, &signed, topic, b"NO", &again, params, &mut registry);
    println!("  same member votes  \"NO\" (fresh proof)  → {}", verdict(&r2, false));
    let r3 = credential::check_presentation(&issuer_pk, &signed, topic, b"NO", &pres, params);
    println!("  replayed proof     on another message → {}", verdict(&r3, false));
    let (mallory_pk, _) = ml_dsa::keygen(rng);
    let r4 = credential::check_presentation(&mallory_pk, &signed, topic, vote, &pres, params);
    println!("  wrong issuer key   → {}", verdict(&r4, false));
    Ok(r1.is_ok() && r2 == Err(credential::CredentialError::DoubleSignal) && r3.is_err() && r4.is_err())
}

// ------------------------------------------------------------------ file commands

fn parse_hex32(s: &str) -> Result<[u8; 32], String> {
    let s = s.trim().trim_start_matches("0x");
    if s.len() != 64 {
        return Err(format!("expected 64 hex characters, got {}", s.len()));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|e| format!("bad hex: {e}"))?;
    }
    Ok(out)
}

/// 32 bytes → 4 field elements (little-endian u64 limbs, reduced mod p).
fn bytes_to_elems(b: &[u8; 32]) -> [Fp; 4] {
    let mut w = [Fp::ZERO; 4];
    for (i, c) in b.chunks(8).enumerate() {
        w[i] = Fp::new(u64::from_le_bytes(c.try_into().unwrap_or([0; 8])));
    }
    w
}

fn digest_hex(d: &lattice_stark::hash::Digest) -> String {
    d.iter().map(|x| hex(&x.as_u64().to_le_bytes())).collect()
}

fn parse_digest(s: &str) -> Result<lattice_stark::hash::Digest, String> {
    let b = parse_hex32(s)?;
    let mut d = [Fp::ZERO; 4];
    for (i, c) in b.chunks(8).enumerate() {
        let v = u64::from_le_bytes(c.try_into().unwrap_or([0; 8]));
        d[i] = Fp::from_canonical_checked(v).ok_or("digest limb is not a canonical field element")?;
    }
    Ok(d)
}

/// Parse `[--chain K]` from the remaining arguments (default 1 = plain preimage).
fn parse_chain(args: &[String]) -> Result<usize, String> {
    match args {
        [] => Ok(1),
        [flag, k] if flag == "--chain" => {
            let k: usize = k.parse().map_err(|_| "--chain expects an integer".to_string())?;
            if k.is_power_of_two() && k <= 1024 {
                Ok(k)
            } else {
                Err("--chain must be a power of two ≤ 1024".into())
            }
        }
        _ => Err("unexpected arguments".into()),
    }
}

fn cmd_prove(args: &[String]) -> Result<(), String> {
    let [secret, out, rest @ ..] = args else {
        return Err("usage: prove <secret: 64 hex chars> <proof-file> [--chain K]".into());
    };
    let k = parse_chain(rest)?;
    let w = bytes_to_elems(&parse_hex32(secret)?);
    let params = StarkParams::default();
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let t = Instant::now();
    let (digest, proof) = if k == 1 {
        stark::prove_rescue_preimage(&w, &params, &seed)
    } else {
        stark::prove_hash_chain(&w, k, &params, &seed)
    }
    .map_err(|e| e.to_string())?;
    let bytes = proof.to_bytes();
    std::fs::write(out, &bytes).map_err(|e| format!("cannot write {out}: {e}"))?;
    println!("statement : H^{k}(w) = digest");
    println!("digest    : {}", digest_hex(&digest));
    println!("proof     : {out} ({} bytes, {})", bytes.len(), ms(t.elapsed()));
    Ok(())
}

fn cmd_verify(args: &[String]) -> Result<(), String> {
    let [digest, file, rest @ ..] = args else {
        return Err("usage: verify <digest: 64 hex chars> <proof-file> [--chain K]".into());
    };
    let k = parse_chain(rest)?;
    let digest = parse_digest(digest)?;
    let bytes = std::fs::read(file).map_err(|e| format!("cannot read {file}: {e}"))?;
    let params = StarkParams::default();
    let t = Instant::now();
    let res = stark::StarkProof::from_bytes(&bytes).and_then(|p| {
        if k == 1 {
            stark::verify_rescue_preimage(&digest, &p, &params)
        } else {
            stark::verify_hash_chain(k, &digest, &p, &params)
        }
    });
    match res {
        Ok(()) => {
            println!("\x1b[32mACCEPT\x1b[0m  H^{k}(w) = {} ({})", digest_hex(&digest), ms(t.elapsed()));
            Ok(())
        }
        Err(e) => Err(format!("REJECT: {e:?}")),
    }
}

fn bench<F: FnMut()>(name: &str, iters: u32, mut f: F) {
    f(); // warm-up
    let t = Instant::now();
    for _ in 0..iters {
        f();
    }
    let per = t.elapsed() / iters;
    println!("  {name:<34} {:>12} /op   ({iters} iters)", format!("{:.1} µs", per.as_secs_f64() * 1e6));
}

fn run_bench() {
    let mut rng = OsRng;
    println!("LATTICE-STARK v{} micro-benchmarks (release build recommended)", lattice_stark::VERSION);
    macro_rules! bench_kem {
        ($name:literal, $m:path) => {{
            use $m as kem;
            section($name);
            let (ek, dk) = kem::keygen(&mut rng);
            let (_, ct) = kem::encaps(&ek, &mut rng).unwrap();
            bench("keygen", 500, || {
                let _ = kem::keygen_internal(&[1; 32], &[2; 32]);
            });
            bench("encaps", 500, || {
                let _ = kem::encaps_internal(&ek, &[3; 32]);
            });
            bench("decaps", 500, || {
                let _ = kem::decaps(&dk, &ct);
            });
        }};
    }
    macro_rules! bench_dsa {
        ($name:literal, $m:path) => {{
            use $m as dsa;
            section($name);
            let (pk, sk) = dsa::keygen(&mut rng);
            let sig = dsa::sign_deterministic(&sk, b"bench", b"").unwrap();
            bench("keygen", 200, || {
                let _ = dsa::keygen_internal(&[4; 32]);
            });
            let mut msg = 0u64;
            bench("sign (deterministic, varying msg)", 200, || {
                msg += 1;
                let _ = dsa::sign_deterministic(&sk, &msg.to_le_bytes(), b"");
            });
            bench("verify", 200, || {
                let _ = dsa::verify(&pk, b"bench", b"", &sig);
            });
        }};
    }
    bench_kem!("ML-KEM-512", lattice_stark::lattice::ml_kem_512);
    bench_kem!("ML-KEM-768", lattice_stark::lattice::ml_kem_768);
    bench_kem!("ML-KEM-1024", lattice_stark::lattice::ml_kem_1024);
    bench_dsa!("ML-DSA-44", lattice_stark::lattice::ml_dsa_44);
    bench_dsa!("ML-DSA-65", lattice_stark::lattice::ml_dsa_65);
    bench_dsa!("ML-DSA-87", lattice_stark::lattice::ml_dsa_87);
    section("Rescue-Prime / zk-STARK");
    let a = [Fp::new(1), Fp::new(2), Fp::new(3), Fp::new(4)];
    bench("Rescue-Prime 2-to-1 merge", 20_000, || {
        let _ = lattice_stark::hash::RescuePrime::merge(&a, &a);
    });
    let params = StarkParams::default();
    let (digest, proof) = stark::prove_rescue_preimage(&a, &params, &[9; 32]).unwrap();
    bench("STARK prove (Rescue preimage)", 10, || {
        let _ = stark::prove_rescue_preimage(&a, &params, &[9; 32]);
    });
    bench("STARK verify (Rescue preimage)", 50, || {
        stark::verify_rescue_preimage(&digest, &proof, &params).unwrap();
    });
    let (cd, cp) = stark::prove_hash_chain(&a, 16, &params, &[9; 32]).unwrap();
    bench("STARK prove (hash chain, k = 16)", 3, || {
        let _ = stark::prove_hash_chain(&a, 16, &params, &[9; 32]);
    });
    bench("STARK verify (hash chain, k = 16)", 20, || {
        stark::verify_hash_chain(16, &cd, &cp, &params).unwrap();
    });
    section("Anonymous membership (zk-STARK)");
    for depth in [10usize, 20] {
        // Synthetic authentication path of the requested depth (only the shape matters).
        let siblings: Vec<_> = (0..depth as u64).map(|i| [Fp::new(i + 7); 4]).collect();
        let secret = [Fp::new(1); 4];
        let witness = stark::MembershipWitness { secret, index: 1, siblings };
        let root = stark::merkle::compute_root(1, &stark::identity_commitment(&secret), &witness.siblings);
        let topic = stark::topic_digest(b"bench");
        let st = stark::MembershipStatement {
            depth,
            root,
            topic,
            nullifier: stark::nullifier(&secret, &topic),
            message: stark::message_digest(b"m"),
        };
        let proof = stark::prove_membership(&st, &witness, &params, &[9; 32]).unwrap();
        bench(&format!("prove membership (depth {depth})"), 3, || {
            let _ = stark::prove_membership(&st, &witness, &params, &[9; 32]);
        });
        bench(&format!("verify membership (depth {depth})"), 20, || {
            stark::verify_membership(&st, &proof, &params).unwrap();
        });
    }
}

fn usage() {
    println!(
        "LATTICE-STARK v{}\n\nUSAGE:\n  lattice-stark --demo                                   PQC handshake + signature + ZK proofs\n  lattice-stark --bench                                  micro-benchmarks\n  lattice-stark prove  <secret-hex64> <file> [--chain K] prove H^K(w) = digest (K = 1: preimage)\n  lattice-stark verify <digest-hex64> <file> [--chain K] verify a proof file\n  lattice-stark --help                                   show this message",
        lattice_stark::VERSION
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str).unwrap_or_default() {
        "--demo" | "demo" => demo().map_err(|e| format!("demo failed: {e}")),
        "--bench" | "bench" => {
            run_bench();
            Ok(())
        }
        "prove" => cmd_prove(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        _ => {
            usage();
            Ok(())
        }
    };
    if let Err(e) = result {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
