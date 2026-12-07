//! Prove/verify timings and proof sizes for every proof kind.
//!   cargo run --release --example bench [-- 12]     (largest card tree depth, default 10)

use std::time::Instant;

use stark_reserves_core::{prove_reserves, prove_tree, sample, tree, verify_file};

fn time<T>(f: impl FnOnce() -> T) -> (T, f64) {
    let t = Instant::now();
    let v = f();
    (v, t.elapsed().as_secs_f64())
}

fn main() {
    let max_depth: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(10);
    println!("| proof | size of input | trace | prove | verify (native) | proof bytes |");
    println!("|---|---|---|---|---|---|");
    for spokes in [1usize, 10] {
        let st = sample::reserves_statement(spokes, 1, 0);
        let (pf, tp) = time(|| prove_reserves(&st).unwrap());
        let (ok, tv) = time(|| verify_file(&pf, &st).ok);
        assert!(ok);
        println!(
            "| reserves | {spokes} spokes | {}x{} | {:.3} s | {:.1} ms | {} |",
            pf.trace.width, pf.trace.length, tp, tv * 1e3, pf.proof_bytes
        );
    }
    let mut rng = sample::Rng::new(5);
    for depth in (4..=max_depth).step_by(2) {
        let users = (1usize << depth) - 1;
        let b = sample::card_balances(users, depth as u64);
        let tf = tree::card_tree(&b, 0, &mut || rng.salt()).unwrap();
        let total = sample::card_total(&b);
        let st = tree::card_statement(&tf, sample::float_wallet(total), "USD", "2026-12-07T12:00:00Z", true, None)
            .unwrap();
        let (pf, tp) = time(|| prove_tree(&tf, &st).unwrap());
        let (ok, tv) = time(|| verify_file(&pf, &st).ok);
        assert!(ok);
        println!(
            "| card-float | {users} users (depth {depth}) | {}x{} | {:.2} s | {:.1} ms | {} |",
            pf.trace.width, pf.trace.length, tp, tv * 1e3, pf.proof_bytes
        );
    }
    for per_chain in [6usize, 25] {
        let vb = sample::vault_balances(per_chain, 3);
        let tf = tree::vault_tree(&vb, 0, &mut || rng.salt()).unwrap();
        let st = tree::vault_statement(&tf, "2026-12-07T12:00:00Z", true, None).unwrap();
        let (pf, tp) = time(|| prove_tree(&tf, &st).unwrap());
        let (ok, tv) = time(|| verify_file(&pf, &st).ok);
        assert!(ok);
        println!(
            "| vault-totals | {} vaults on 10 chains (depth {}) | {}x{} | {:.2} s | {:.1} ms | {} |",
            vb.vaults.len(), tf.depth, pf.trace.width, pf.trace.length, tp, tv * 1e3, pf.proof_bytes
        );
    }
}
