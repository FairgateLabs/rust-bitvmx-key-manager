//! SEC-06: Winternitz signing checks a request against the key issued at its index;
//! Lamport derived-key signing does not.
//! `sign_lamport_message_by_pubkey` reads `derivation_index`, `hash_type` and
//! `message_bit_length` out of the caller-supplied `LamportPublicKey` and signs
//! at that index without ever checking the key material matches
//! (src/key_manager.rs:1865-1893). Contrast `expand_lamport`, which *does*
//! verify a BLAKE3 fingerprint.

use bincode::config::standard;
use bincode::serde::{decode_from_slice, encode_to_vec};

use key_manager::lamport::{Lamport, LamportPublicKey, LamportType};

use crate::harness::{key_manager_at, Scratch};

#[test]
fn poc_sec_06_lamport_signs_at_attacker_chosen_index() {
    let scratch = Scratch::new("sec06");
    let km = key_manager_at(&scratch.db("victim"));

    let reserved = km.next_lamport(8, LamportType::SHA256).unwrap();
    let attacker_visible = km.next_lamport(8, LamportType::SHA256).unwrap();
    assert_eq!(reserved.derivation_index(), Some(0));
    assert_eq!(attacker_visible.derivation_index(), Some(1));

    let b_reserved = encode_to_vec(&reserved, standard()).unwrap();
    let mut forged_bytes = encode_to_vec(&attacker_visible, standard()).unwrap();
    assert_eq!(b_reserved.len(), forged_bytes.len(), "identical layout");
    let last = forged_bytes.len() - 1;
    assert_eq!(forged_bytes[last], 1, "precondition: last byte is index==1");
    assert_eq!(b_reserved[last], 0, "precondition: last byte is index==0");
    forged_bytes[last] = b_reserved[last];

    let (forged, _): (LamportPublicKey, usize) =
        decode_from_slice(&forged_bytes, standard()).unwrap();
    assert_eq!(forged.derivation_index(), Some(0));
    assert_eq!(
        forged.to_bytes(),
        attacker_visible.to_bytes(),
        "forged key carries index 1's material but claims index 0"
    );

    let evil: [u8; 1] = [0b1010_1010];
    let result = km.sign_lamport_message_by_pubkey(&evil, &forged);

    if let Ok(sig) = &result {
        let lamport = Lamport::new();
        let (valid_under_reserved, _) = lamport
            .verify_signature(Some(&evil), sig, &reserved)
            .unwrap();
        let (valid_under_forged, _) = lamport.verify_signature(Some(&evil), sig, &forged).unwrap();
        eprintln!(
            "SEC-06: signature produced.\n  valid under the victim's REAL index-0 key: {}\n  \
             valid under the key that was handed in:    {}",
            valid_under_reserved, valid_under_forged
        );
        assert!(
            valid_under_reserved,
            "signature is a valid one-time Lamport signature under the reserved key"
        );
    }

    assert!(
        result.is_err(),
        "SECURE BEHAVIOUR: signing must be refused when the supplied Lamport public \
         key does not match the key derived at the index it claims"
    );
}
