//! SEC-13: `sign_schnorr_message_with_tweak` signs with the *tweaked* keypair but
//! returns the *untweaked* public key (src/key_manager.rs:1661-1666), unlike its
//! sibling `sign_schnorr_message_with_tap_tweak`, which returns the tweaked one.
//!
//! Secure behaviour: the returned public key must be the one the returned
//! signature verifies under.

use key_manager::bitcoin::secp256k1::{Message, Scalar};
use key_manager::key_type::BitcoinKeyType;
use key_manager::verifier::SignatureVerifier;

use crate::harness::{digest, key_manager_at, Scratch};

#[test]
fn poc_sec_13_tweaked_signature_does_not_match_returned_pubkey() {
    let scratch = Scratch::new("sec13");
    let km = key_manager_at(&scratch.db("signer"));
    let verifier = SignatureVerifier::new();

    let internal = km.next_keypair_adjusted(BitcoinKeyType::P2tr).unwrap();
    let message = Message::from_digest(digest(0x11));
    let tweak = Scalar::from_be_bytes(digest(0x22)).unwrap();

    let (sig, returned_pubkey) = km
        .sign_schnorr_message_with_tweak(&message, &internal, &tweak)
        .unwrap();

    let ok = verifier.verify_schnorr_signature(&sig, &message, returned_pubkey);
    eprintln!(
        "SEC-13: with_tweak      -> returned pubkey {} ; signature verifies: {}",
        returned_pubkey, ok
    );
    eprintln!(
        "SEC-13: internal pubkey  = {} (returned key is the untweaked one)",
        internal
    );

    // Reference: the tap-tweak sibling returns the key that does verify.
    let (sig2, returned2) = km
        .sign_schnorr_message_with_tap_tweak(&message, &internal, None)
        .unwrap();
    assert!(
        verifier.verify_schnorr_signature(&sig2, &message, returned2),
        "with_tap_tweak returns a matching pubkey (reference behaviour)"
    );

    assert!(
        ok,
        "SECURE BEHAVIOUR: sign_schnorr_message_with_tweak must return the public \
         key its signature verifies under; it returned the untweaked internal key"
    );
}
