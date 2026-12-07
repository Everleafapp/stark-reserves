use stark_reserves_core::{
    check_inclusion_json, prove_tree, prove_tree_unchecked, rescue, sample, tree, verify_file,
    verify_json,
};

fn card(n: usize, seed: u64, extra: u64) -> (tree::TreeFile, serde_json::Value) {
    let b = sample::card_balances(n, seed);
    let mut rng = sample::Rng::new(seed + 100);
    let tf = tree::card_tree(&b, 0, &mut || rng.salt()).unwrap();
    let total = sample::card_total(&b);
    let st = tree::card_statement(
        &tf,
        sample::float_wallet(total + extra),
        "USD",
        "2026-12-07T12:00:00Z",
        true,
        Some(sample::SAMPLE_NOTE.into()),
    )
    .unwrap();
    (tf, st)
}

#[test]
fn card_float_proof_verifies_and_every_user_finds_their_leaf() {
    let (tf, st) = card(20, 1, 1_000_000);
    assert_eq!(tf.depth, 5);
    let pf = prove_tree(&tf, &st).expect("prove");
    assert!(pf.security.proven_bits >= 100, "proven bits {}", pf.security.proven_bits);
    let js = serde_json::to_string(&pf).unwrap();
    let r = verify_json(&js, None);
    assert!(r.ok, "{}", r.reason);
    assert_eq!(r.sample, Some(true));
    for i in 1..=20 {
        let inc = tf.inclusion(i).unwrap();
        let rep = check_inclusion_json(&js, &serde_json::to_string(&inc).unwrap());
        assert!(rep.ok, "{}", rep.reason);
    }
}

#[test]
fn float_exactly_equal_to_the_cards_is_allowed() {
    let (tf, st) = card(5, 2, 0);
    let pf = prove_tree(&tf, &st).unwrap();
    assert!(verify_file(&pf, &st).ok);
}

#[test]
fn inclusion_with_a_changed_balance_or_salt_fails() {
    let (tf, st) = card(6, 3, 0);
    let inc = tf.inclusion(2).unwrap();
    let mut bad = inc.clone();
    bad.value_units = (inc.value_units.parse::<u64>().unwrap() + 1).to_string();
    assert!(tree::check_inclusion(&bad, &st).is_err());
    let mut bad = inc.clone();
    bad.salt = rescue::words_hex(&[1, 2]);
    assert!(tree::check_inclusion(&bad, &st).is_err());
    let mut bad = inc.clone();
    bad.id = "someone-else".into();
    assert!(tree::check_inclusion(&bad, &st).is_err());
    let mut bad = inc;
    bad.index = 3;
    assert!(tree::check_inclusion(&bad, &st).is_err());
}

#[test]
fn short_float_cannot_be_proven() {
    let (tf, mut st) = card(8, 4, 0);
    let total = tf.totals().unwrap()[0];
    st["float"]["amount_raw"] = (total - 1).to_string().into();
    assert!(prove_tree(&tf, &st).is_err(), "honest prover must refuse");
    let pf = prove_tree_unchecked(&tf.leaves().unwrap(), &st).expect("bytes");
    let r = verify_file(&pf, &st);
    assert!(!r.ok && r.reason.contains("STARK verification failed"), "{}", r.reason);
}

#[test]
fn a_negative_balance_cannot_hide_a_large_one() {
    // A cheating operator puts p - 1,000 USD ("minus 1,000") in one leaf to cancel 1,000 USD
    // of real liabilities. The tree commits to it honestly, but the range check fails.
    let (mut tf, _) = card(4, 5, 0);
    let mut leaves = tf.leaves().unwrap();
    leaves[1].value = 1_000_000_000;
    leaves[2].value = rescue::P - 1_000_000_000;
    let t = rescue::Tree::new(leaves.iter().map(|l| l.hash(rescue::TAG_CARD_LEAF)).collect());
    tf.root = rescue::digest_hex(&t.root());
    let st = tree::card_statement(&tf, sample::float_wallet(10), "USD", "2026-12-07T12:00:00Z", true, None)
        .unwrap();
    let pf = prove_tree_unchecked(&leaves, &st).expect("bytes");
    assert!(!verify_file(&pf, &st).ok);
}

#[test]
fn skipping_or_repeating_a_leaf_fails() {
    // The prover opens leaf 1 twice and never opens leaf 3 (which holds a big balance).
    let (tf, st) = card(3, 6, 0);
    let mut leaves = tf.leaves().unwrap();
    leaves[3].value = 0; // pretend leaf 3 is empty: the tree root in the statement disagrees
    let pf = prove_tree_unchecked(&leaves, &st).expect("bytes");
    assert!(!verify_file(&pf, &st).ok);
}

#[test]
fn proof_is_bound_to_its_statement() {
    let (tf, st) = card(4, 7, 5);
    let pf = prove_tree(&tf, &st).unwrap();
    let mut other = st.clone();
    other["float"]["block"] = 1.into();
    assert!(!verify_json(&serde_json::to_string(&pf).unwrap(), Some(&other.to_string())).ok);
    let mut pf2 = pf.clone();
    pf2.statement_hash = hex::encode(stark_reserves_core::common::statement_hash(&other).unwrap());
    pf2.statement = other.clone();
    assert!(!verify_file(&pf2, &other).ok);
}

#[test]
fn vault_totals_verify_and_wrong_totals_fail() {
    let b = sample::vault_balances(4, 9);
    let mut rng = sample::Rng::new(9);
    let tf = tree::vault_tree(&b, 0, &mut || rng.salt()).unwrap();
    let st = tree::vault_statement(&tf, "2026-12-07T12:00:00Z", true, None).unwrap();
    let pf = prove_tree(&tf, &st).expect("prove");
    assert!(verify_file(&pf, &st).ok);
    let inc = tf.inclusion(1).unwrap();
    assert!(tree::check_inclusion(&inc, &st).is_ok());
    // claim one chain holds 1 unit more than it does
    let mut lie = st.clone();
    let t: u64 = lie["chains"][0]["total_units"].as_str().unwrap().parse().unwrap();
    lie["chains"][0]["total_units"] = (t + 1).to_string().into();
    assert!(prove_tree(&tf, &lie).is_err());
    let pf = prove_tree_unchecked(&tf.leaves().unwrap(), &lie).expect("bytes");
    assert!(!verify_file(&pf, &lie).ok);
}

#[test]
fn moving_a_vault_to_another_chain_fails() {
    let b = sample::vault_balances(2, 10);
    let mut rng = sample::Rng::new(10);
    let tf = tree::vault_tree(&b, 0, &mut || rng.salt()).unwrap();
    let st = tree::vault_statement(&tf, "2026-12-07T12:00:00Z", true, None).unwrap();
    let mut leaves = tf.leaves().unwrap();
    leaves[1].slot = (leaves[1].slot + 1) % 10;
    let pf = prove_tree_unchecked(&leaves, &st).expect("bytes");
    assert!(!verify_file(&pf, &st).ok);
}

#[test]
fn tampered_proof_bytes_fail() {
    use base64::Engine;
    let (tf, st) = card(3, 11, 0);
    let mut pf = prove_tree(&tf, &st).unwrap();
    let mut b = base64::engine::general_purpose::STANDARD.decode(&pf.proof).unwrap();
    let i = b.len() / 3;
    b[i] ^= 4;
    pf.proof = base64::engine::general_purpose::STANDARD.encode(&b);
    assert!(!verify_file(&pf, &st).ok);
}

#[test]
fn block_hashes_anchor_the_vault_statement() {
    let mut vb = sample::vault_balances(3, 9);
    for (i, c) in vb.chains.iter_mut().enumerate() {
        c.block_hash = Some(format!("0x{:064x}", i + 1));
    }
    let mut rng = sample::Rng::new(11);
    let tf = tree::vault_tree(&vb, 0, &mut || rng.salt()).unwrap();
    let st = tree::vault_statement(&tf, "2026-12-07T12:00:00Z", true, None).unwrap();
    assert_eq!(st["chains"][0]["block_hash"], format!("0x{:064x}", 1));
    let pf = prove_tree(&tf, &st).expect("prove");
    assert!(verify_file(&pf, &st).ok);
    // the same numbers at another block hash: the statement hash changes and the proof no longer fits
    let mut moved = st.clone();
    moved["chains"][0]["block_hash"] = format!("0x{:064x}", 99).into();
    let r = verify_json(&serde_json::to_string(&pf).unwrap(), Some(&moved.to_string()));
    assert!(!r.ok, "{}", r.reason);
    // a malformed block hash is refused before any proving
    let mut bad = st.clone();
    bad["chains"][1]["block_hash"] = "0x1234".into();
    assert!(prove_tree(&tf, &bad).is_err());
}
