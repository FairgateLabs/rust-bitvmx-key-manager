//! SEC-12: `get_aggregated_signature` builds its `KeyAggContext` *with* the
//! stored tweak (src/musig2/musig.rs:620), so the aggregated signature is
//! valid under the tweaked aggregate key. `verify_final_signature` ignores the
//! tweak entirely and calls `verify_single` with the untweaked session key
//! (src/musig2/musig.rs:707-735), so it rejects its own correct signature.
//!
//! Secure behaviour: a signature produced by `get_aggregated_signature` verifies
//! with `verify_final_signature`.

use std::collections::HashMap;

use key_manager::key_type::BitcoinKeyType;
use key_manager::musig2::secp256k1::Scalar;

use crate::harness::{digest, key_manager_at, Scratch};

const SESSION: &str = "session_1";
const MSG_ID: &str = "msg_1";

#[test]
fn poc_sec_12_tweaked_session_final_signature_must_verify() {
    let scratch = Scratch::new("sec12");
    let me = key_manager_at(&scratch.db("me"));
    let peer = key_manager_at(&scratch.db("peer"));

    let my_pubkey = me.derive_keypair(BitcoinKeyType::P2tr, 0).unwrap();
    let peer_pubkey = peer.derive_keypair(BitcoinKeyType::P2tr, 0).unwrap();
    let participants = vec![my_pubkey, peer_pubkey];

    let agg = me
        .new_musig2_session(participants.clone(), my_pubkey)
        .unwrap();
    peer.new_musig2_session(participants, peer_pubkey).unwrap();

    let message = b"taproot sighash".to_vec();
    let tweak = Some(Scalar::from_be_bytes(digest(0x55)).unwrap());

    me.generate_nonce(MSG_ID, message.clone(), &agg, SESSION, tweak)
        .unwrap();
    peer.generate_nonce(MSG_ID, message.clone(), &agg, SESSION, tweak)
        .unwrap();

    let my_nonces = me.get_my_pub_nonces(&agg, SESSION).unwrap();
    let peer_nonces = peer.get_my_pub_nonces(&agg, SESSION).unwrap();

    let mut m = HashMap::new();
    m.insert(peer_pubkey, peer_nonces);
    me.aggregate_nonces(&agg, SESSION, m).unwrap();
    let mut m = HashMap::new();
    m.insert(my_pubkey, my_nonces);
    peer.aggregate_nonces(&agg, SESSION, m).unwrap();

    let mine = me.get_my_partial_signatures(&agg, SESSION).unwrap();
    let theirs = peer.get_my_partial_signatures(&agg, SESSION).unwrap();

    let mut sigs = HashMap::new();
    sigs.insert(my_pubkey, mine);
    sigs.insert(peer_pubkey, theirs);
    me.save_partial_signatures(&agg, SESSION, sigs).unwrap();

    let final_sig = me
        .get_aggregated_signature(&agg, SESSION, MSG_ID)
        .expect("aggregated signature over a tweaked session");

    let verified = me.verify_final_signature(MSG_ID, final_sig, agg, SESSION);
    eprintln!("SEC-12: verify_final_signature on a tweaked session -> {verified:?}");

    assert!(
        matches!(verified, Ok(true)),
        "SECURE BEHAVIOUR: the signature produced by get_aggregated_signature must \
         verify; verify_final_signature ignores the session tweak and rejects it"
    );
}
