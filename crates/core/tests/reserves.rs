use stark_reserves_core::{sample, prove_reserves, prove_reserves_unchecked, verify_file, verify_json, verify_stark_only};

#[test]
fn honest_reserves_proof_verifies() {
    let st = sample::reserves_statement(14, 1, 0);
    let pf = prove_reserves(&st).expect("prove");
    assert!(pf.security.conjectured_bits >= 100, "bits {}", pf.security.conjectured_bits);
    let js = serde_json::to_string(&pf).unwrap();
    let r = verify_json(&js, None);
    assert!(r.ok, "{}", r.reason);
    let r = verify_json(&js, Some(&serde_json::to_string(&st).unwrap()));
    assert!(r.ok, "{}", r.reason);
}

#[test]
fn exact_equality_is_allowed() {
    // spokes total == hub exactly
    let mut st = sample::reserves_statement(3, 2, 0);
    let hub: u128 = st["hub"]["amount_raw"].as_str().unwrap().parse().unwrap();
    let total = hub * 1_000_000_000_000;
    let a = total / 3;
    st["spokes"][0]["total_supply_raw"] = a.to_string().into();
    st["spokes"][1]["total_supply_raw"] = a.to_string().into();
    st["spokes"][2]["total_supply_raw"] = (total - 2 * a).to_string().into();
    let pf = prove_reserves(&st).expect("prove");
    assert!(verify_file(&pf, &st).ok);
}

#[test]
fn short_reserves_cannot_be_proven() {
    let st = sample::reserves_statement(14, 3, 1); // spokes exceed hub by 1 LEAF
    assert!(prove_reserves(&st).is_err(), "honest prover must refuse");
    // a cheating prover that skips the check still produces bytes, but they do not verify
    let pf = prove_reserves_unchecked(&st).expect("bytes");
    let r = verify_stark_only(&pf, &st);
    let err = r.expect_err("STARK accepted short reserves");
    assert!(err.contains("STARK verification failed"), "{err}");
    assert!(!verify_file(&pf, &st).ok);
}

#[test]
fn proof_is_bound_to_its_statement() {
    let st = sample::reserves_statement(5, 4, 0);
    let pf = prove_reserves(&st).unwrap();
    // change a value that is not even used in the arithmetic (the block number)
    let mut other = st.clone();
    other["spokes"][0]["block"] = (st["spokes"][0]["block"].as_u64().unwrap() + 1).into();
    let r = verify_json(&serde_json::to_string(&pf).unwrap(), Some(&other.to_string()));
    assert!(!r.ok);
    // and even with the hash field patched to the new statement, the STARK fails
    let mut pf2 = pf.clone();
    pf2.statement_hash = hex::encode(stark_reserves_core::common::statement_hash(&other).unwrap());
    pf2.statement = other.clone();
    let r = verify_file(&pf2, &other);
    assert!(!r.ok, "{}", r.reason);
    // lowering a spoke supply (which would still be <= hub) must also fail
    let mut lower = st.clone();
    lower["spokes"][1]["total_supply_raw"] = "1".into();
    let mut pf3 = pf.clone();
    pf3.statement_hash = hex::encode(stark_reserves_core::common::statement_hash(&lower).unwrap());
    assert!(!verify_file(&pf3, &lower).ok);
}

#[test]
fn tampered_proof_bytes_fail() {
    use base64::Engine;
    let st = sample::reserves_statement(4, 5, 0);
    let mut pf = prove_reserves(&st).unwrap();
    let mut b = base64::engine::general_purpose::STANDARD.decode(&pf.proof).unwrap();
    let i = b.len() / 2;
    b[i] ^= 1;
    pf.proof = base64::engine::general_purpose::STANDARD.encode(&b);
    assert!(!verify_file(&pf, &st).ok);
}
