//! SEC-14: the key-type separation rules that AGENTS.md states as invariants
//! ("ECDSA must not sign with P2tr keys", "Schnorr/Taproot signing should use
//! P2tr keys") are compiled out unless the non-default `strict` feature is on
//! (src/key_manager.rs:1488, 1517, 1578, 1612, 1651).
//! `KeyManagerError::EcdsaWithTaprootKey` / `SchnorrWithNonTaprootKey` are
//! therefore unreachable in a default build, and one key can be used under both
//! ECDSA and BIP-340 Schnorr.
//!
//! Secure behaviour: the documented rule holds in a default build.

use key_manager::bitcoin::secp256k1::Message;
use key_manager::key_type::BitcoinKeyType;
use key_manager::verifier::SignatureVerifier;

use crate::harness::{digest, key_manager_at, Scratch};

#[test]
fn poc_sec_14_ecdsa_must_refuse_a_taproot_key() {
    let scratch = Scratch::new("sec14");
    let km = key_manager_at(&scratch.db("signer"));
    let verifier = SignatureVerifier::new();

    let taproot_key = km.next_keypair(BitcoinKeyType::P2tr).unwrap();
    let message = Message::from_digest(digest(0x33));

    let ecdsa = km.sign_ecdsa_message(&message, &taproot_key);
    if let Ok(sig) = &ecdsa {
        assert!(
            verifier.verify_ecdsa_signature(sig, &message, taproot_key),
            "the ECDSA signature over the taproot key is valid"
        );
        // ... and the same key also produces a BIP-340 Schnorr signature.
        let schnorr = km.sign_schnorr_message(&message, &taproot_key).unwrap();
        assert!(verifier.verify_schnorr_signature(&schnorr, &message, taproot_key));
        eprintln!(
            "SEC-14: key {taproot_key} produced BOTH a valid ECDSA and a valid \
             Schnorr signature over the same digest in a default build"
        );
    }

    assert!(
        ecdsa.is_err(),
        "SECURE BEHAVIOUR: AGENTS.md says ECDSA must not sign with P2tr keys; the \
         check exists but is behind the non-default `strict` feature"
    );
}

#[test]
fn poc_sec_14_schnorr_must_refuse_a_non_taproot_key() {
    let scratch = Scratch::new("sec14b");
    let km = key_manager_at(&scratch.db("signer"));

    let legacy_key = km.next_keypair(BitcoinKeyType::P2pkh).unwrap();
    let message = Message::from_digest(digest(0x44));

    let schnorr = km.sign_schnorr_message(&message, &legacy_key);
    eprintln!(
        "SEC-14: sign_schnorr_message with a P2pkh key -> {}",
        if schnorr.is_ok() { "Ok" } else { "Err" }
    );

    assert!(
        schnorr.is_err(),
        "SECURE BEHAVIOUR: Schnorr signing must refuse non-taproot key types in a \
         default build"
    );
}
