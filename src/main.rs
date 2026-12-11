//! LATTICE-STARK command-line demo and micro-benchmarks.
//!
//! ```text
//! lattice-stark --demo     post-quantum handshake + signature + zero-knowledge proof
//! lattice-stark --bench    timing of every primitive
//! ```

use lattice_stark::hash::sha3_256;
use lattice_stark::lattice::{ml_dsa, ml_kem};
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
    println!("\n\x1b[1;36m━━ {t} {}\x1b[0m", "━".repeat(70usize.saturating_sub(t.len())));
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
        "  tampered ct        implicit rejection → pseudorandom key {} ({})",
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
    println!("  statement          ∃ w ∈ F_p⁴ : RescuePrime(w) = {:?}", digest.map(|x| x.as_u64()));
    println!(
        "  parameters         blowup ρ⁻¹ = {}, queries = {}, zero-knowledge = {}",
        params.blowup, params.num_queries, params.zero_knowledge
    );
    println!(
        "  soundness          FRI query phase ≈ {} bits (conjectured); end-to-end ≈ {} bits (64-bit field bound)",
        params.conjectured_security_bits(),
        stark::estimated_security_bits(&stark::RescuePreimageAir::new(digest), &params)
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

    section("summary");
    println!(
        "  ML-KEM-768 agreement: {agree}   ML-DSA-65 valid: {ok}   STARK verified: {}",
        stark::verify_rescue_preimage(&digest, &proof, &params).is_ok()
    );
    Ok(())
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
    section("ML-KEM-768");
    let (ek, dk) = ml_kem::keygen(&mut rng);
    let (_, ct) = ml_kem::encaps(&ek, &mut rng).unwrap();
    bench("keygen", 500, || {
        let _ = ml_kem::keygen_internal(&[1; 32], &[2; 32]);
    });
    bench("encaps", 500, || {
        let _ = ml_kem::encaps_internal(&ek, &[3; 32]);
    });
    bench("decaps", 500, || {
        let _ = ml_kem::decaps(&dk, &ct);
    });
    section("ML-DSA-65");
    let (pk, sk) = ml_dsa::keygen(&mut rng);
    let sig = ml_dsa::sign_deterministic(&sk, b"bench", b"").unwrap();
    bench("keygen", 200, || {
        let _ = ml_dsa::keygen_internal(&[4; 32]);
    });
    bench("sign (deterministic)", 200, || {
        let _ = ml_dsa::sign_deterministic(&sk, b"bench", b"");
    });
    bench("verify", 200, || {
        let _ = ml_dsa::verify(&pk, b"bench", b"", &sig);
    });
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
}

fn usage() {
    println!(
        "LATTICE-STARK v{}\n\nUSAGE:\n  lattice-stark --demo    run the PQC handshake + signature + ZK proof demo\n  lattice-stark --bench   run micro-benchmarks\n  lattice-stark --help    show this message",
        lattice_stark::VERSION
    );
}

fn main() {
    let arg = std::env::args().nth(1).unwrap_or_default();
    match arg.as_str() {
        "--demo" | "demo" => {
            if let Err(e) = demo() {
                eprintln!("demo failed: {e}");
                std::process::exit(1);
            }
        }
        "--bench" | "bench" => run_bench(),
        _ => usage(),
    }
}
