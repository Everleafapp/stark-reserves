//! Proven-security floor and legacy (version-1) proofs.

use stark_reserves_core::{
    common::MIN_PROVEN_SECURITY, format::ProofFile, prove_reserves, sample, verify_file,
    verify_json, verify_json_with, VerifyOptions,
};

const V1_RESERVES: &str = include_str!("fixtures/v1/reserves.sample.proof.json");
const V1_CARD: &str = include_str!("fixtures/v1/card-float.sample.proof.json");
const V1_VAULTS: &str = include_str!("fixtures/v1/vault-totals.sample.proof.json");

const LEGACY: VerifyOptions = VerifyOptions {
    allow_legacy_v1: true,
};

#[test]
fn new_proofs_meet_the_proven_floor() {
    let st = sample::reserves_statement(10, 7, 0);
    let pf = prove_reserves(&st).unwrap();
    assert_eq!(pf.version, 2);
    assert!(
        pf.security.proven_bits >= MIN_PROVEN_SECURITY,
        "{:?}",
        pf.security
    );
    assert_eq!(
        pf.security.proven_bits,
        pf.security.proven_ldr_bits.max(pf.security.proven_udr_bits)
    );
    let r = verify_file(&pf, &st);
    assert!(r.ok, "{}", r.reason);
    assert_eq!(r.legacy, Some(false));
    assert_eq!(r.security_bits, Some(pf.security.proven_bits));
    assert_eq!(r.proven_bits, Some(pf.security.proven_bits));
}

#[test]
fn legacy_v1_proofs_are_refused_by_default() {
    for js in [V1_RESERVES, V1_CARD, V1_VAULTS] {
        let r = verify_json(js, None);
        assert!(!r.ok);
        assert!(r.reason.contains("legacy version-1"), "{}", r.reason);
        assert_eq!(r.format_version, Some(1));
    }
}

#[test]
fn legacy_v1_proofs_verify_on_request_and_say_they_are_below_the_floor() {
    for js in [V1_RESERVES, V1_CARD, V1_VAULTS] {
        let r = verify_json_with(js, None, LEGACY);
        assert!(r.ok, "{}", r.reason);
        assert_eq!(r.legacy, Some(true));
        let proven = r.proven_bits.unwrap();
        assert!(proven < MIN_PROVEN_SECURITY, "v1 proven bits {proven}");
        assert!(
            r.reason.contains("below the 100 proven-bit floor"),
            "{}",
            r.reason
        );
    }
}

#[test]
fn a_weak_proof_relabelled_as_version_2_is_refused() {
    // A 32-query tree proof with its version field changed to 2: the verifier recomputes the
    // proven level from the proof bytes and refuses it, whatever the descriptive block says.
    let mut pf: ProofFile = serde_json::from_str(V1_CARD).unwrap();
    pf.version = 2;
    pf.security.proven_bits = 128;
    let r = verify_file(&pf, &pf.statement.clone());
    assert!(!r.ok);
    assert!(
        r.reason.to_lowercase().contains("proven security"),
        "{}",
        r.reason
    );
}

#[test]
fn a_legacy_reserves_proof_relabelled_as_version_2_is_refused() {
    let mut pf: ProofFile = serde_json::from_str(V1_RESERVES).unwrap();
    pf.version = 2;
    let r = verify_file(&pf, &pf.statement.clone());
    assert!(!r.ok, "{}", r.reason);
}
