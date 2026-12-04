//! SEC-20: the batch signers silently truncate on length mismatch.
//!
//! `sign_ecdsa_messages`, `sign_ecdsa_recoverable_messages` and
//! `sign_schnorr_messages` pair inputs with `itertools::izip!`, which stops at
//! the shorter iterator (src/key_manager.rs:1536, 1551, 1677). A caller that
//! passes N messages and fewer keys gets fewer than N signatures and no error.
//!
//! Asserts the SECURE behaviour (mismatched lengths are an error), so a FAILING
//! test reproduces the finding.

use key_manager::bitcoin::secp256k1::Message;
use key_manager::key_type::BitcoinKeyType;

use crate::harness::{key_manager_at, Scratch};

#[test]
fn poc_sec_20_batch_signing_rejects_mismatched_lengths() {
    let scratch = Scratch::new("sec20");
    let km = key_manager_at(&scratch.db("signer"));
    let key = km.next_keypair(BitcoinKeyType::P2wpkh).unwrap();

    let messages: Vec<Message> = (1u8..=3).map(|i| Message::from_digest([i; 32])).collect();
    let result = km.sign_ecdsa_messages(messages, vec![key]);
    eprintln!(
        "SEC-20: sign_ecdsa_messages(3 messages, 1 key) -> {:?}",
        result
            .as_ref()
            .map(|sigs| format!("Ok({} signatures)", sigs.len()))
    );
    assert!(
        result.is_err(),
        "SECURE BEHAVIOUR: a batch with 3 messages and 1 key must be rejected, not truncated"
    );
}
