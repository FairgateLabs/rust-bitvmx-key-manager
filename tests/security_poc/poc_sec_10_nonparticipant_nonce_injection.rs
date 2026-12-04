//! SEC-10: `aggregate_nonces` stores nonces under keys that are not session
//! participants; the prefix-scan count in `get_aggregated_signature` then
//! disagrees with the participant list. This test runs:
//!
//! A. control: full 2-party ceremony, no injection -> aggregate signature Ok;
//! B. a two-call sequence (stranger nonce first, real nonce in
//!    a second `aggregate_nonces` call), completed through
//!    `save_partial_signatures` -> the injected node is wedged, the
//!    counterparty is not;
//! C. the flow `rust-bitvmx-client` actually uses (nonces_step.rs:297, ONE
//!    `aggregate_nonces` call per aggregated key with exactly n-1 entries): the
//!    attacker's stranger entry displaces its own, and the honest node fails
//!    closed at partial-signing time, before any partial signature exists.
//!
//! Expected: PASSES. The mechanism is real, but in the client's flow it is a
//! visible setup abort, which any n-of-n co-signer can already cause.

use std::collections::HashMap;

use key_manager::bitcoin::secp256k1::{Message, Secp256k1};
use key_manager::bitcoin::PublicKey;
use key_manager::key_manager::KeyManager;
use key_manager::key_type::BitcoinKeyType;
use key_manager::musig2::PartialSignature;

use crate::harness::{key_manager_at, Scratch};

const SESSION: &str = "session_1";
const MSG_ID: &str = "msg_1";
const MSG: [u8; 32] = [0x42; 32];

struct Party {
    km: KeyManager,
    pubkey: PublicKey,
}

fn parties(scratch: &Scratch, names: &[&str]) -> (Vec<Party>, PublicKey) {
    let mut parties: Vec<Party> = names
        .iter()
        .map(|name| {
            let km = key_manager_at(&scratch.db(name));
            let pubkey = km.next_keypair(BitcoinKeyType::P2tr).unwrap();
            Party { km, pubkey }
        })
        .collect();
    let keys: Vec<PublicKey> = parties.iter().map(|p| p.pubkey).collect();
    let mut agg = None;
    for p in parties.iter_mut() {
        agg = Some(p.km.new_musig2_session(keys.clone(), p.pubkey).unwrap());
        p.km.generate_nonce(MSG_ID, MSG.to_vec(), agg.as_ref().unwrap(), SESSION, None)
            .unwrap();
    }
    (parties, agg.unwrap())
}

fn nonces_of(p: &Party, agg: &PublicKey) -> Vec<(String, key_manager::musig2::PubNonce)> {
    p.km.get_my_pub_nonces(agg, SESSION).unwrap()
}

fn sigs_of(p: &Party, agg: &PublicKey) -> Vec<(String, PartialSignature)> {
    p.km.get_my_partial_signatures(agg, SESSION).unwrap()
}

fn verifies(agg: &PublicKey, sig: &key_manager::bitcoin::secp256k1::schnorr::Signature) -> bool {
    Secp256k1::new()
        .verify_schnorr(
            sig,
            &Message::from_digest(MSG),
            &agg.inner.x_only_public_key().0,
        )
        .is_ok()
}

#[test]
fn poc_sec_10_control_two_call_wedge_and_single_batch_client_flow() {
    // ---- A: control ----
    let scratch = Scratch::new("sec10a");
    let (p, agg) = parties(&scratch, &["me", "peer"]);
    p[0].km
        .aggregate_nonces(
            &agg,
            SESSION,
            HashMap::from([(p[1].pubkey, nonces_of(&p[1], &agg))]),
        )
        .unwrap();
    p[1].km
        .aggregate_nonces(
            &agg,
            SESSION,
            HashMap::from([(p[0].pubkey, nonces_of(&p[0], &agg))]),
        )
        .unwrap();
    let all = HashMap::from([
        (p[0].pubkey, sigs_of(&p[0], &agg)),
        (p[1].pubkey, sigs_of(&p[1], &agg)),
    ]);
    p[0].km.save_partial_signatures(&agg, SESSION, all).unwrap();
    let control = p[0].km.get_aggregated_signature(&agg, SESSION, MSG_ID);
    eprintln!(
        "SEC-10 A (no injection): get_aggregated_signature -> {}; verifies: {}",
        if control.is_ok() { "Ok" } else { "Err" },
        control.as_ref().map(|s| verifies(&agg, s)).unwrap_or(false)
    );
    assert!(control.is_ok());

    // ---- B: two-call sequence (stranger nonce first, real nonce second), completed ----
    let scratch = Scratch::new("sec10b");
    let (p, agg) = parties(&scratch, &["me", "peer"]);
    let stranger = p[1].km.next_keypair(BitcoinKeyType::P2tr).unwrap();
    p[0].km
        .aggregate_nonces(
            &agg,
            SESSION,
            HashMap::from([(stranger, nonces_of(&p[1], &agg))]),
        )
        .unwrap();
    p[0].km
        .aggregate_nonces(
            &agg,
            SESSION,
            HashMap::from([(p[1].pubkey, nonces_of(&p[1], &agg))]),
        )
        .unwrap();
    p[1].km
        .aggregate_nonces(
            &agg,
            SESSION,
            HashMap::from([(p[0].pubkey, nonces_of(&p[0], &agg))]),
        )
        .unwrap();
    let all = HashMap::from([
        (p[0].pubkey, sigs_of(&p[0], &agg)),
        (p[1].pubkey, sigs_of(&p[1], &agg)),
    ]);
    p[0].km
        .save_partial_signatures(&agg, SESSION, all.clone())
        .unwrap();
    p[1].km.save_partial_signatures(&agg, SESSION, all).unwrap();
    let injected = p[0].km.get_aggregated_signature(&agg, SESSION, MSG_ID);
    let counterparty = p[1].km.get_aggregated_signature(&agg, SESSION, MSG_ID);
    eprintln!(
        "SEC-10 B (two calls): injected node -> {:?}; counterparty -> {} (verifies: {})",
        injected.as_ref().map(|_| "Ok").map_err(|e| e.to_string()),
        if counterparty.is_ok() { "Ok" } else { "Err" },
        counterparty
            .as_ref()
            .map(|s| verifies(&agg, s))
            .unwrap_or(false)
    );
    assert!(
        injected.is_err(),
        "the wedge mechanism reproduces when completed"
    );
    assert!(counterparty.is_ok(), "only the injected node is wedged");

    // ---- C: single batch per aggregated key, as rust-bitvmx-client does ----
    let scratch = Scratch::new("sec10c");
    let (p, agg) = parties(&scratch, &["me", "honest", "attacker"]);
    let stranger = p[2].km.next_keypair(BitcoinKeyType::P2tr).unwrap();
    let batch = HashMap::from([
        (p[1].pubkey, nonces_of(&p[1], &agg)),
        (stranger, nonces_of(&p[2], &agg)), // attacker claims a non-participant key
    ]);
    let stored = p[0].km.aggregate_nonces(&agg, SESSION, batch);
    let partial = p[0].km.get_my_partial_signatures(&agg, SESSION);
    eprintln!(
        "SEC-10 C (client flow, n=3): aggregate_nonces -> {:?}; get_my_partial_signatures -> {:?}",
        stored.as_ref().map(|_| "Ok").map_err(|e| e.to_string()),
        partial.as_ref().map(|_| "Ok").map_err(|e| e.to_string())
    );
    assert!(
        partial.is_err(),
        "in the client's single-batch flow the honest node fails closed before signing"
    );
}
