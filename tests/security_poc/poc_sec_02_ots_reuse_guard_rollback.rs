//! SEC-02: the only thing standing between the key manager and Winternitz /
//! Lamport one-time-key reuse is a usage record per index stored in the keystore
//! (src/key_store.rs:404-426, 642-664). Stored values carry no version, counter
//! or AEAD associated data binding them to their key, so restoring an older copy
//! of the keystore directory silently forgets the "already used" records and the
//! index counters. The threat model here includes a malicious or stale disk
//! (backup restore, VM snapshot rollback, container volume reset).
//!
//! Secure behaviour: a one-time index used once must stay unusable.

use key_manager::verifier::SignatureVerifier;
use key_manager::winternitz::WinternitzType;

use crate::harness::{digest, key_manager_at, Scratch};

#[test]
fn poc_sec_02_wots_reuse_survives_a_keystore_rollback() {
    let scratch = Scratch::new("sec02");
    let live = scratch.db("live");
    let snapshot = scratch.root.join("snapshot");

    // Issue one WOTS key, then snapshot the keystore *before* it is used.
    let pubkey = {
        let km = key_manager_at(&live);
        km.next_winternitz(32, WinternitzType::SHA256).unwrap()
    };
    assert_eq!(pubkey.derivation_index().unwrap(), 0);
    copy_dir(std::path::Path::new(&live), &snapshot);

    // Use it once.
    let msg_a = digest(0x01);
    let sig_a = {
        let km = key_manager_at(&live);
        let sig = km
            .sign_winternitz_message_by_index(&msg_a, WinternitzType::SHA256, 0)
            .expect("first signature");
        // the guard works while the keystore is intact
        assert!(
            km.sign_winternitz_message_by_index(&digest(0x02), WinternitzType::SHA256, 0)
                .is_err(),
            "in-place reuse is correctly refused"
        );
        sig
    };

    // Roll the keystore back to the snapshot.
    std::fs::remove_dir_all(&live).unwrap();
    copy_dir(&snapshot, std::path::Path::new(&live));

    let msg_b = digest(0x02);
    let sig_b = {
        let km = key_manager_at(&live);
        km.sign_winternitz_message_by_index(&msg_b, WinternitzType::SHA256, 0)
    };

    if let Ok(sig_b) = &sig_b {
        let verifier = SignatureVerifier::new();
        let a_ok = verifier.verify_winternitz_signature(&sig_a, &msg_a, &pubkey);
        let b_ok = verifier.verify_winternitz_signature(sig_b, &msg_b, &pubkey);
        eprintln!(
            "SEC-02: two signatures over different messages under ONE one-time key.\n  \
             signature A valid: {a_ok}\n  signature B valid: {b_ok}"
        );
        assert!(a_ok && b_ok, "both one-time signatures are valid");
    }

    assert!(
        sig_b.is_err(),
        "SECURE BEHAVIOUR: a Winternitz index used once must stay unusable even if \
         the keystore is restored from an earlier copy; no anti-rollback or \
         integrity binding exists on the usage records"
    );
}

fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap().flatten() {
        let src = entry.path();
        let dst = to.join(entry.file_name());
        if src.is_dir() {
            copy_dir(&src, &dst);
        } else {
            std::fs::copy(&src, &dst).unwrap();
        }
    }
}
