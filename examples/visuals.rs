//! Generate the data-driven SVG figures of the README from the library itself
//! (no dependencies, no plotting tools).
//!
//! ```text
//! cargo run --release -- --demo > target/demo.txt            # optional: terminal recording
//! cargo run --release --example visuals -- assets target/demo.txt
//! ```
//!
//! Writes into the output directory (default `assets`):
//!
//! * `membership-trace.svg` — the real execution trace of a depth-3 `MembershipAir`
//!   (17 columns × 64 rows) with its public selector columns and boundary cells;
//! * `benchmarks.svg` — timings measured on this machine (log scale);
//! * `soundness.svg` — `estimated_security_bits` versus number of FRI queries;
//! * `demo.svg` — an animated terminal replay of `--demo` (only if a capture is given).

// A plotting script: explicit grid indices and many layout parameters read better here.
#![allow(clippy::too_many_arguments, clippy::needless_range_loop)]

use lattice_stark::lattice::{ml_dsa, ml_kem};
use lattice_stark::stark::merkle::{compute_root, MerkleTree};
use lattice_stark::stark::{
    self, Air, Fp, MembershipAir, MembershipStatement, MembershipWitness, RescuePreimageAir, StarkParams,
};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;
use std::time::Instant;

const BG0: &str = "#0f172a";
const BG1: &str = "#1e1b4b";
const CYAN: &str = "#22d3ee";
const VIOLET: &str = "#a78bfa";
const AMBER: &str = "#fbbf24";
const GREEN: &str = "#34d399";
const RED: &str = "#f87171";
const TEXT: &str = "#e2e8f0";
const MUTED: &str = "#94a3b8";
const GRID: &str = "#334155";
const EMPTY: &str = "#1e293b";
const MONO: &str = "ui-monospace,SFMono-Regular,Menlo,Consolas,'Liberation Mono',monospace";
const SANS: &str = "-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif";

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// SVG prologue with the project background and accent gradient.
fn open(w: f64, h: f64, label: &str) -> String {
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" aria-label="{label}">
<defs>
  <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="{BG0}"/><stop offset="1" stop-color="{BG1}"/></linearGradient>
  <linearGradient id="accent" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="{CYAN}"/><stop offset="1" stop-color="{VIOLET}"/></linearGradient>
</defs>
<rect width="{w}" height="{h}" rx="14" fill="url(#bg)"/>
"##,
        label = esc(label)
    )
}

fn text(svg: &mut String, x: f64, y: f64, size: f64, fill: &str, anchor: &str, weight: &str, s: &str) {
    let _ = writeln!(
        svg,
        r#"<text x="{x:.1}" y="{y:.1}" font-family="{SANS}" font-size="{size}" fill="{fill}" text-anchor="{anchor}" font-weight="{weight}">{}</text>"#,
        esc(s)
    );
}

fn mono(svg: &mut String, x: f64, y: f64, size: f64, fill: &str, anchor: &str, s: &str) {
    let _ = writeln!(
        svg,
        r#"<text x="{x:.1}" y="{y:.1}" font-family="{MONO}" font-size="{size}" fill="{fill}" text-anchor="{anchor}">{}</text>"#,
        esc(s)
    );
}

fn hex_to_rgb(c: &str) -> (f64, f64, f64) {
    let v = u32::from_str_radix(&c[1..], 16).unwrap();
    (((v >> 16) & 255) as f64, ((v >> 8) & 255) as f64, (v & 255) as f64)
}

fn mix(a: &str, b: &str, t: f64) -> String {
    let (a, b) = (hex_to_rgb(a), hex_to_rgb(b));
    let l = |x: f64, y: f64| (x + (y - x) * t).round() as u8;
    format!("#{:02x}{:02x}{:02x}", l(a.0, b.0), l(a.1, b.1), l(a.2, b.2))
}

fn save(dir: &Path, name: &str, svg: String) {
    let path = dir.join(name);
    std::fs::write(&path, svg + "</svg>\n").unwrap_or_else(|e| panic!("cannot write {}: {e}", path.display()));
    println!("wrote {}", path.display());
}

// ---------------------------------------------------------------------------------
// 1. Membership trace
// ---------------------------------------------------------------------------------

fn membership_trace(dir: &Path) {
    let depth = 3;
    let secrets: Vec<[Fp; 4]> = (1..=8u64)
        .map(|i| {
            let x = i.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            [Fp::new(x), Fp::new(x.rotate_left(17)), Fp::new(x.rotate_left(31)), Fp::new(x.rotate_left(47))]
        })
        .collect();
    let tree = MerkleTree::new(secrets.iter().map(stark::identity_commitment).collect());
    let idx = 5;
    let wit = MembershipWitness::from_tree(secrets[idx], &tree, idx);
    let topic = stark::topic_digest(b"poll-42");
    let st = MembershipStatement {
        depth,
        root: tree.root(),
        topic,
        nullifier: stark::nullifier(&wit.secret, &topic),
        message: stark::message_digest(b"YES"),
    };
    let air = MembershipAir::new(st);
    let trace = MembershipAir::build_trace(&wit, &topic);
    assert!(air.check_trace(&trace), "honest trace must satisfy the AIR");
    let periodic = air.periodic_columns();
    let selectors = &periodic[24..29];
    let boundary: BTreeSet<(usize, usize)> = air.boundary_constraints().iter().map(|b| (b.column, b.row)).collect();
    let n = trace[0].len();
    let secret_vals: BTreeSet<u64> = wit.secret.iter().map(|x| x.as_u64()).collect();
    let link_rows: BTreeSet<usize> = (1..=depth).map(|b| 8 * b + 7).collect();

    let (cw, ch) = (12.0, 14.0);
    let x0 = 120.0;
    let y0 = 116.0;
    let width = x0 + n as f64 * cw + 24.0;
    let col_y = |j: usize| y0 + j as f64 * ch + if j >= 12 { 6.0 } else { 0.0 } + if j >= 16 { 6.0 } else { 0.0 };
    let sel_y0 = col_y(16) + ch + 26.0;
    let legend_y = sel_y0 + 5.0 * ch + 40.0;
    let height = legend_y + 58.0;
    let mut svg = open(width, height, "MembershipAir execution trace");
    // One reusable cell shape keeps the file small (~1,500 cells).
    let _ = writeln!(svg, r#"<defs><rect id="c" width="{:.1}" height="{:.1}" rx="2"/></defs>"#, cw - 1.5, ch - 1.5);
    text(&mut svg, 24.0, 36.0, 19.0, TEXT, "start", "600", "Anonymous membership — the real execution trace");
    text(
        &mut svg,
        24.0,
        58.0,
        12.5,
        MUTED,
        "start",
        "400",
        &format!(
            "MembershipAir, depth {depth} (8 members, prover = leaf {idx}): {n} rows × 17 columns + 5 public selectors · 21 constraints of degree 8 · checked with Air::check_trace"
        ),
    );

    // Block labels.
    let labels = ["ν = merge(w, τ)", "leaf = H(w)", "level 1", "level 2", "level 3 = root"];
    for (b, l) in labels.iter().enumerate() {
        let xa = x0 + (8 * b) as f64 * cw;
        let xb = xa + 8.0 * cw - 3.0;
        let _ = writeln!(
            svg,
            r#"<path d="M{xa:.1} 100 V95 H{xb:.1} V100" stroke="{MUTED}" fill="none" stroke-width="1"/>"#
        );
        text(&mut svg, (xa + xb) / 2.0, 88.0, 10.5, if b == 0 { AMBER } else { TEXT }, "middle", "500", l);
    }
    let pad_a = x0 + (8 * (depth + 2)) as f64 * cw;
    let pad_b = x0 + n as f64 * cw - 3.0;
    let _ = writeln!(
        svg,
        r#"<path d="M{pad_a:.1} 100 V95 H{pad_b:.1} V100" stroke="{GRID}" fill="none" stroke-width="1" stroke-dasharray="3 3"/>"#
    );
    text(
        &mut svg,
        (pad_a + pad_b) / 2.0,
        88.0,
        10.5,
        MUTED,
        "middle",
        "400",
        "padding (all selectors 0, unconstrained)",
    );

    // Row labels.
    for j in 0..17 {
        let name = match j {
            0..=3 => format!("s{j}  cap"),
            4..=11 => format!("s{j}  rate"),
            12..=15 => format!("a{}  aux", j - 12),
            _ => "b   bit".to_string(),
        };
        mono(&mut svg, x0 - 10.0, col_y(j) + 10.5, 10.0, MUTED, "end", &name);
    }
    let sel_names = ["s_round", "s_first", "s_b0", "s_link0", "s_linkm"];
    let sel_colors = [CYAN, AMBER, AMBER, GREEN, GREEN];
    for (k, name) in sel_names.iter().enumerate() {
        mono(&mut svg, x0 - 10.0, sel_y0 + k as f64 * ch + 10.5, 10.0, MUTED, "end", name);
    }
    text(
        &mut svg,
        x0,
        sel_y0 - 9.0,
        11.0,
        MUTED,
        "start",
        "500",
        "public selector columns (periodic, known to the verifier)",
    );

    // Trace cells.
    for j in 0..17 {
        for i in 0..n {
            let v = trace[j][i].as_u64();
            let fill = if v == 0 {
                EMPTY.to_string()
            } else if (12..16).contains(&j) {
                if i < 8 {
                    AMBER.to_string()
                } else {
                    GREEN.to_string()
                }
            } else if j == 16 {
                "#f8fafc".to_string()
            } else if (4..8).contains(&j) && (i == 0 || i == 8) && secret_vals.contains(&v) {
                AMBER.to_string()
            } else if v < 1 << 16 {
                "#64748b".to_string()
            } else {
                mix(CYAN, VIOLET, (v >> 56) as f64 / 255.0)
            };
            let opacity =
                if v == 0 || v < 1 << 16 || j >= 12 { 1.0 } else { 0.45 + 0.55 * ((v >> 40) & 255) as f64 / 255.0 };
            let (x, y) = (x0 + i as f64 * cw, col_y(j));
            let _ = write!(svg, r##"<use href="#c" x="{x:.0}" y="{y:.0}" fill="{fill}""##);
            if opacity < 1.0 {
                let _ = write!(svg, r#" fill-opacity="{opacity:.2}""#);
            }
            if boundary.contains(&(j, i)) {
                let _ = write!(svg, r##" stroke="#ffffff" stroke-width="1.6""##);
            } else if j == 16 && link_rows.contains(&i) && v == 0 {
                let _ = write!(svg, r#" stroke="{GREEN}" stroke-width="1""#);
            }
            svg.push_str("/>\n");
        }
    }
    // Selector cells.
    for (k, col) in selectors.iter().enumerate() {
        for (i, v) in col.iter().enumerate() {
            let on = !v.is_zero();
            let (x, y) = (x0 + i as f64 * cw, sel_y0 + k as f64 * ch);
            let fill = if on { sel_colors[k] } else { EMPTY };
            let _ = writeln!(svg, r##"<use href="#c" x="{x:.0}" y="{y:.0}" fill="{fill}"/>"##);
        }
    }
    // Row index ticks.
    for i in (0..=n).step_by(8) {
        let x = x0 + i as f64 * cw - 0.75;
        mono(&mut svg, x, sel_y0 + 5.0 * ch + 14.0, 9.5, MUTED, "middle", &i.to_string());
    }

    // Legend.
    let items: [(&str, &str, bool); 7] = [
        (AMBER, "secret w (never revealed)", false),
        (GREEN, "Merkle sibling on link row", false),
        ("#f8fafc", "path bit = 1", false),
        ("#64748b", "public tag / padding constant", false),
        (VIOLET, "Rescue-Prime state", false),
        (EMPTY, "boundary constraint", true),
        (EMPTY, "zero", false),
    ];
    let mut lx = 24.0;
    let mut ly = legend_y;
    for (color, label, outlined) in items {
        let w_item = 30.0 + label.chars().count() as f64 * 6.4;
        if lx + w_item > width - 16.0 {
            lx = 24.0;
            ly += 22.0;
        }
        let stroke = if outlined { r##" stroke="#ffffff" stroke-width="1.6""## } else { "" };
        let _ = writeln!(
            svg,
            r#"<rect x="{lx:.1}" y="{:.1}" width="12" height="12" rx="2" fill="{color}"{stroke}/>"#,
            ly - 10.0
        );
        text(&mut svg, lx + 18.0, ly, 11.5, TEXT, "start", "400", label);
        lx += w_item;
    }
    save(dir, "membership-trace.svg", svg);
}

// ---------------------------------------------------------------------------------
// 2. Benchmarks
// ---------------------------------------------------------------------------------

/// Keep a benchmark result alive so the optimiser cannot remove the computation.
fn sink<T>(x: T) {
    let _ = std::hint::black_box(x);
}

/// Median wall-clock time in µs over `iters` runs (after one warm-up run).
fn median_us<F: FnMut()>(iters: usize, mut f: F) -> f64 {
    f();
    let mut v: Vec<f64> = (0..iters)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn fmt_time(us: f64) -> String {
    if us >= 1000.0 {
        format!("{:.1} ms", us / 1000.0)
    } else {
        format!("{us:.0} µs")
    }
}

fn benchmarks(dir: &Path) {
    println!("measuring benchmarks (≈ 20 s)…");
    let (ek, dk) = ml_kem::keygen_internal(&[1; 32], &[2; 32]);
    let (_, ct) = ml_kem::encaps_internal(&ek, &[3; 32]);
    let (pk, sk) = ml_dsa::keygen_internal(&[4; 32]);
    let sig = ml_dsa::sign_deterministic(&sk, b"bench", b"").unwrap();
    let w = [Fp::new(1), Fp::new(2), Fp::new(3), Fp::new(4)];
    let params = StarkParams::default();
    let (pd, pp) = stark::prove_rescue_preimage(&w, &params, &[9; 32]).unwrap();
    let (cd, cp) = stark::prove_hash_chain(&w, 16, &params, &[9; 32]).unwrap();
    let depth = 20;
    let siblings: Vec<_> = (0..depth as u64).map(|i| [Fp::new(i + 7); 4]).collect();
    let mwit = MembershipWitness { secret: w, index: 0xA_BCDE, siblings };
    let topic = stark::topic_digest(b"bench");
    let mst = MembershipStatement {
        depth,
        root: compute_root(mwit.index, &stark::identity_commitment(&w), &mwit.siblings),
        topic,
        nullifier: stark::nullifier(&w, &topic),
        message: stark::message_digest(b"m"),
    };
    let mp = stark::prove_membership(&mst, &mwit, &params, &[9; 32]).unwrap();
    let mut msg = 0u64;

    let groups: Vec<(&str, Vec<(&str, f64)>)> = vec![
        (
            "ML-KEM-768 (FIPS 203)",
            vec![
                ("KeyGen", median_us(301, || sink(ml_kem::keygen_internal(&[1; 32], &[2; 32])))),
                ("Encaps", median_us(301, || sink(ml_kem::encaps_internal(&ek, &[3; 32])))),
                ("Decaps", median_us(301, || sink(ml_kem::decaps(&dk, &ct)))),
            ],
        ),
        (
            "ML-DSA-65 (FIPS 204)",
            vec![
                ("KeyGen", median_us(151, || sink(ml_dsa::keygen_internal(&[4; 32])))),
                (
                    "Sign (median over messages)",
                    median_us(151, || {
                        msg += 1;
                        sink(ml_dsa::sign_deterministic(&sk, &msg.to_le_bytes(), b""));
                    }),
                ),
                ("Verify", median_us(151, || assert!(ml_dsa::verify(&pk, b"bench", b"", &sig)))),
            ],
        ),
        (
            "Rescue-Prime",
            vec![("2-to-1 merge", median_us(5001, || sink(lattice_stark::hash::RescuePrime::merge(&w, &w))))],
        ),
        (
            "zk-STARK prove",
            vec![
                ("Rescue preimage", median_us(5, || sink(stark::prove_rescue_preimage(&w, &params, &[9; 32])))),
                ("hash chain H¹⁶", median_us(3, || sink(stark::prove_hash_chain(&w, 16, &params, &[9; 32])))),
                (
                    "membership, 2²⁰ members",
                    median_us(3, || sink(stark::prove_membership(&mst, &mwit, &params, &[9; 32]))),
                ),
            ],
        ),
        (
            "zk-STARK verify",
            vec![
                ("Rescue preimage", median_us(21, || stark::verify_rescue_preimage(&pd, &pp, &params).unwrap())),
                ("hash chain H¹⁶", median_us(21, || stark::verify_hash_chain(16, &cd, &cp, &params).unwrap())),
                ("membership, 2²⁰ members", median_us(21, || stark::verify_membership(&mst, &mp, &params).unwrap())),
            ],
        ),
    ];

    let rows: usize = groups.iter().map(|g| g.1.len()).sum();
    let (row_h, group_h) = (24.0, 30.0);
    let (x0, bar_w) = (250.0, 520.0);
    let top = 96.0;
    let height = top + rows as f64 * row_h + groups.len() as f64 * group_h + 56.0;
    let width = x0 + bar_w + 120.0;
    let mut svg = open(width, height, "LATTICE-STARK benchmarks");
    text(&mut svg, 24.0, 36.0, 19.0, TEXT, "start", "600", "Benchmarks — measured, single thread, --release");
    text(
        &mut svg,
        24.0,
        58.0,
        12.5,
        MUTED,
        "start",
        "400",
        &format!(
            "median wall-clock time · {}-{} · ZK on, blowup 8, 32 queries, 8 grinding bits (≈ 104-bit conjectured soundness)",
            std::env::consts::ARCH,
            std::env::consts::OS
        ),
    );
    // Log axis: 1 µs .. 1 s.
    let decades = 6.0;
    let xs = |us: f64| x0 + bar_w * (us.max(1.0).log10() / decades);
    let axis_bottom = height - 40.0;
    for (k, lab) in ["1 µs", "10 µs", "100 µs", "1 ms", "10 ms", "100 ms", "1 s"].iter().enumerate() {
        let x = x0 + bar_w * k as f64 / decades;
        let _ = writeln!(
            svg,
            r#"<line x1="{x:.1}" y1="{:.1}" x2="{x:.1}" y2="{axis_bottom:.1}" stroke="{GRID}" stroke-width="1" stroke-dasharray="2 4"/>"#,
            top - 14.0
        );
        mono(&mut svg, x, axis_bottom + 16.0, 10.0, MUTED, "middle", lab);
    }
    let mut y = top;
    for (gname, items) in &groups {
        text(&mut svg, 24.0, y + 4.0, 12.5, CYAN, "start", "600", gname);
        y += group_h - 12.0;
        for (name, us) in items {
            text(&mut svg, x0 - 12.0, y + 12.0, 12.0, TEXT, "end", "400", name);
            let xe = xs(*us);
            let _ = writeln!(
                svg,
                r#"<rect x="{x0}" y="{:.1}" width="{:.1}" height="14" rx="3" fill="url(#accent)"/>"#,
                y + 1.0,
                (xe - x0).max(2.0)
            );
            mono(&mut svg, xe + 8.0, y + 12.0, 11.0, TEXT, "start", &fmt_time(*us));
            y += row_h;
        }
        y += 12.0;
    }
    save(dir, "benchmarks.svg", svg);
}

// ---------------------------------------------------------------------------------
// 3. Soundness vs. queries
// ---------------------------------------------------------------------------------

fn soundness(dir: &Path) {
    let air = RescuePreimageAir::new([Fp::ZERO; 4]);
    let (width, height) = (900.0, 440.0);
    let (x0, y0, pw, ph) = (70.0, 80.0, 620.0, 300.0);
    let (qmax, bmax) = (64.0, 140.0);
    let px = |q: f64| x0 + pw * q / qmax;
    let py = |b: f64| y0 + ph * (1.0 - b / bmax);
    let mut svg = open(width, height, "Conjectured and proven STARK soundness versus number of queries");
    text(&mut svg, 24.0, 36.0, 19.0, TEXT, "start", "600", "Soundness vs. FRI queries");
    text(
        &mut svg,
        24.0,
        58.0,
        12.5,
        MUTED,
        "start",
        "400",
        "stark::estimated_security_bits for the Rescue-Prime preimage AIR (degree 7, 8 grinding bits, challenges in F_p²)",
    );
    for b in (0..=140).step_by(20) {
        let y = py(b as f64);
        let _ = writeln!(
            svg,
            r#"<line x1="{x0}" y1="{y:.1}" x2="{:.1}" y2="{y:.1}" stroke="{GRID}" stroke-width="1" stroke-dasharray="2 4"/>"#,
            x0 + pw
        );
        mono(&mut svg, x0 - 8.0, y + 4.0, 10.0, MUTED, "end", &b.to_string());
    }
    for q in (0..=64).step_by(8) {
        mono(&mut svg, px(q as f64), y0 + ph + 18.0, 10.0, MUTED, "middle", &q.to_string());
    }
    text(&mut svg, x0 + pw / 2.0, y0 + ph + 40.0, 12.0, MUTED, "middle", "400", "number of queries Q");
    let _ = writeln!(
        svg,
        r#"<text transform="translate(22 {:.1}) rotate(-90)" font-family="{SANS}" font-size="12" fill="{MUTED}" text-anchor="middle">security (bits)</text>"#,
        y0 + ph / 2.0
    );
    // 128-bit reference.
    let _ = writeln!(
        svg,
        r#"<line x1="{x0}" y1="{y:.1}" x2="{:.1}" y2="{y:.1}" stroke="{RED}" stroke-width="1" stroke-dasharray="6 4" opacity="0.7"/>"#,
        x0 + pw,
        y = py(128.0)
    );
    mono(&mut svg, x0 + 6.0, py(128.0) - 6.0, 10.0, RED, "start", "128-bit target");

    let series = [(8usize, CYAN), (16, VIOLET), (32, GREEN)];
    for (blowup, color) in series {
        let lg = blowup.trailing_zeros() as f64;
        let mut conj = String::new();
        let mut prov = String::new();
        for q in 1..=64usize {
            let p = StarkParams { blowup, num_queries: q, zero_knowledge: true, grinding_bits: 8 };
            let c = stark::estimated_security_bits(&air, &p) as f64;
            let proven = c.min(q as f64 * lg / 2.0 + 8.0);
            let cmd = if q == 1 { 'M' } else { 'L' };
            let _ = write!(conj, "{cmd}{:.1} {:.1} ", px(q as f64), py(c));
            let _ = write!(prov, "{cmd}{:.1} {:.1} ", px(q as f64), py(proven));
        }
        let _ = writeln!(svg, r#"<path d="{conj}" stroke="{color}" stroke-width="2.4" fill="none"/>"#);
        let _ = writeln!(
            svg,
            r#"<path d="{prov}" stroke="{color}" stroke-width="1.6" fill="none" stroke-dasharray="5 4" opacity="0.8"/>"#
        );
    }
    // Default parameters.
    let def = StarkParams::default();
    let bits = stark::estimated_security_bits(&air, &def) as f64;
    let (dx, dy) = (px(def.num_queries as f64), py(bits));
    let _ = writeln!(
        svg,
        r##"<circle cx="{dx:.1}" cy="{dy:.1}" r="5.5" fill="#ffffff" stroke="{BG0}" stroke-width="2"/>"##
    );

    // Legend.
    let lx = x0 + pw + 30.0;
    let mut ly = y0 + 10.0;
    for (blowup, color) in series {
        let _ = writeln!(
            svg,
            r#"<line x1="{lx}" y1="{ly}" x2="{}" y2="{ly}" stroke="{color}" stroke-width="2.4"/>"#,
            lx + 26.0
        );
        text(&mut svg, lx + 34.0, ly + 4.0, 12.0, TEXT, "start", "400", &format!("ρ⁻¹ = {blowup}"));
        ly += 22.0;
    }
    ly += 14.0;
    let _ =
        writeln!(svg, r#"<line x1="{lx}" y1="{ly}" x2="{}" y2="{ly}" stroke="{TEXT}" stroke-width="2.4"/>"#, lx + 26.0);
    text(&mut svg, lx + 34.0, ly + 4.0, 11.5, TEXT, "start", "400", "conjectured");
    text(&mut svg, lx + 34.0, ly + 19.0, 10.5, MUTED, "start", "400", "(ethSTARK, ε ≈ ρ^Q)");
    ly += 40.0;
    let _ = writeln!(
        svg,
        r#"<line x1="{lx}" y1="{ly}" x2="{}" y2="{ly}" stroke="{TEXT}" stroke-width="1.6" stroke-dasharray="5 4"/>"#,
        lx + 26.0
    );
    text(&mut svg, lx + 34.0, ly + 4.0, 11.5, TEXT, "start", "400", "proven");
    text(&mut svg, lx + 34.0, ly + 19.0, 10.5, MUTED, "start", "400", "(Johnson, ε ≈ ρ^(Q/2))");
    ly += 44.0;
    let _ = writeln!(
        svg,
        r##"<circle cx="{:.1}" cy="{:.1}" r="5.5" fill="#ffffff" stroke="{BG0}" stroke-width="2"/>"##,
        lx + 13.0,
        ly - 4.0
    );
    text(&mut svg, lx + 34.0, ly, 11.5, TEXT, "start", "600", &format!("default → {bits} bits"));
    text(
        &mut svg,
        lx + 34.0,
        ly + 15.0,
        10.5,
        MUTED,
        "start",
        "400",
        &format!("Q = {}, ρ⁻¹ = {}", def.num_queries, def.blowup),
    );
    ly += 42.0;
    for line in ["plateau = field term", "128 − ⌈log₂(dN + M)⌉", "of DEEP-ALI and FRI"] {
        text(&mut svg, lx, ly, 10.5, MUTED, "start", "400", line);
        ly += 15.0;
    }
    save(dir, "soundness.svg", svg);
}

// ---------------------------------------------------------------------------------
// 4. Animated terminal replay of `--demo`
// ---------------------------------------------------------------------------------

#[derive(Clone)]
struct Seg {
    text: String,
    color: &'static str,
    bold: bool,
}

/// Split a line with ANSI SGR escapes into styled segments.
fn parse_ansi(line: &str) -> Vec<Seg> {
    let mut segs = Vec::new();
    let (mut color, mut bold) = (TEXT, false);
    let mut cur = String::new();
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            let mut code = String::new();
            for d in chars.by_ref() {
                if d == 'm' {
                    break;
                }
                code.push(d);
            }
            if !cur.is_empty() {
                segs.push(Seg { text: std::mem::take(&mut cur), color, bold });
            }
            for part in code.split(';') {
                match part {
                    "0" | "" => (color, bold) = (TEXT, false),
                    "1" => bold = true,
                    "31" => color = RED,
                    "32" => color = GREEN,
                    "36" => color = CYAN,
                    _ => {}
                }
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        segs.push(Seg { text: cur, color, bold });
    }
    segs
}

fn truncate(segs: Vec<Seg>, max: usize) -> Vec<Seg> {
    let mut out = Vec::new();
    let mut used = 0;
    for mut s in segs {
        let len = s.text.chars().count();
        if used + len > max {
            s.text = s.text.chars().take(max.saturating_sub(used + 1)).collect::<String>() + "…";
            out.push(s);
            break;
        }
        used += len;
        out.push(s);
    }
    out
}

fn demo_terminal(dir: &Path, capture: &Path) {
    let raw = std::fs::read_to_string(capture).unwrap_or_else(|e| panic!("cannot read {}: {e}", capture.display()));
    let max_cols = 104;
    // `━` is missing from common monospace fonts (the fallback glyph is wider), so
    // section rules are redrawn with `─` at a fixed width.
    let rule = |l: &str| -> String {
        let plain: String = parse_ansi(l).iter().map(|s| s.text.as_str()).collect();
        if !plain.starts_with('━') {
            return l.to_string();
        }
        let title = plain.trim_matches(|c| c == '━' || c == ' ');
        let head = format!("── {title} ");
        let fill = "─".repeat(78usize.saturating_sub(head.chars().count()));
        format!("\x1b[1;36m{head}{fill}\x1b[0m")
    };
    let lines: Vec<Vec<Seg>> = raw.lines().map(|l| truncate(parse_ansi(&rule(l.trim_end())), max_cols)).collect();
    let cols = lines.iter().map(|l| l.iter().map(|s| s.text.chars().count()).sum::<usize>()).max().unwrap_or(80);
    let (char_w, line_h, top) = (7.8, 18.0, 58.0);
    let width = (cols as f64 * char_w + 48.0).max(640.0).round();
    let height = top + lines.len() as f64 * line_h + 24.0;

    // Reveal schedule: one line every 0.11 s, a pause before each section, then hold.
    let mut t = 0.4;
    let mut starts = Vec::with_capacity(lines.len());
    for l in &lines {
        let txt: String = l.iter().map(|s| s.text.as_str()).collect();
        if txt.starts_with("──") {
            t += 0.6;
        }
        starts.push(t);
        if !txt.trim().is_empty() {
            t += 0.11;
        }
    }
    let total = t + 6.0;

    let mut svg = open(width, height, "Animated replay of lattice-stark --demo");
    svg.push_str("<style>\n");
    for (i, s) in starts.iter().enumerate() {
        let p = 100.0 * s / total;
        let _ = writeln!(
            svg,
            ".l{i}{{animation:k{i} {total:.2}s linear infinite}}@keyframes k{i}{{0%,{p:.2}%{{opacity:0}}{:.2}%,97%{{opacity:1}}100%{{opacity:0}}}}",
            p + 0.4
        );
    }
    svg.push_str("@media (prefers-reduced-motion: reduce){text{animation:none!important}}\n</style>\n");
    // Window chrome.
    let _ = writeln!(
        svg,
        r##"<rect x="0.5" y="0.5" width="{:.1}" height="{:.1}" rx="14" fill="none" stroke="{GRID}"/>"##,
        width - 1.0,
        height - 1.0
    );
    for (k, c) in ["#ff5f57", "#febc2e", "#28c840"].iter().enumerate() {
        let _ = writeln!(svg, r#"<circle cx="{}" cy="20" r="6" fill="{c}"/>"#, 22 + 20 * k);
    }
    mono(&mut svg, width / 2.0, 24.0, 12.0, MUTED, "middle", "$ cargo run --release -- --demo");
    let _ = writeln!(svg, r#"<line x1="0" y1="38" x2="{width}" y2="38" stroke="{GRID}"/>"#);
    for (i, l) in lines.iter().enumerate() {
        if l.is_empty() {
            continue;
        }
        let y = top + i as f64 * line_h;
        let _ = write!(
            svg,
            r#"<text class="l{i}" x="24" y="{y:.1}" font-family="{MONO}" font-size="13" xml:space="preserve" style="white-space:pre">"#
        );
        for s in l {
            let _ = write!(
                svg,
                r#"<tspan fill="{}"{}>{}</tspan>"#,
                s.color,
                if s.bold { r#" font-weight="700""# } else { "" },
                esc(&s.text)
            );
        }
        svg.push_str("</text>\n");
    }
    save(dir, "demo.svg", svg);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let positional: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    let dir = Path::new(positional.first().map(|s| s.as_str()).unwrap_or("assets"));
    std::fs::create_dir_all(dir).expect("cannot create output directory");
    membership_trace(dir);
    soundness(dir);
    if let Some(capture) = positional.get(1) {
        demo_terminal(dir, Path::new(capture));
    }
    if !args.iter().any(|a| a == "--no-bench") {
        benchmarks(dir);
    }
}
