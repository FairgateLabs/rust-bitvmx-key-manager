//! SEC-08: `next_multiple_winternitz` stores `initial_index + number_of_keys`
//! with an unchecked `+` (src/key_manager.rs:1263); `next_multiple_lamport` does
//! the same (src/key_manager.rs:1407). Their single-key siblings use
//! `checked_add`. In a release build (the configuration the README prescribes)
//! the add wraps, the stored "next index" moves *backwards*, and already-issued
//! one-time-signature indices are handed out again.
//!
//! Secure behaviour: the one-time index counter must never go backwards; an
//! over-large request must be refused.

use key_manager::winternitz::WinternitzType;

use crate::harness::{key_manager_at, Scratch};

#[test]
fn poc_sec_08_wots_index_counter_must_not_roll_back() {
    let scratch = Scratch::new("sec08");
    let km = key_manager_at(&scratch.db("victim"));

    // Hand out indices 0..10.
    let first = km
        .next_multiple_winternitz(32, WinternitzType::SHA256, 10)
        .unwrap();
    assert_eq!(first.len(), 10);
    assert_eq!(first[0].derivation_index().unwrap(), 0);
    assert_eq!(first[9].derivation_index().unwrap(), 9);

    // A request whose size makes `initial_index + number_of_keys` wrap.
    let overflowing = km.next_multiple_winternitz(32, WinternitzType::SHA256, u32::MAX - 5);
    eprintln!(
        "SEC-08: next_multiple_winternitz(.., u32::MAX - 5) -> {:?}",
        overflowing.as_ref().map(Vec::len)
    );

    if overflowing.is_err() {
        // Secure behaviour already in place.
        return;
    }

    // The counter has now wrapped; check whether an index we already issued is
    // handed out again.
    let reissued = km.next_winternitz(32, WinternitzType::SHA256).unwrap();
    let idx = reissued.derivation_index().unwrap();
    eprintln!("SEC-08: next_winternitz now returns index {idx} (10 was already issued)");

    assert!(
        idx >= 10,
        "SECURE BEHAVIOUR: the Winternitz index counter must not go backwards; it \
         reissued index {idx}, which was already handed out"
    );
}

#[test]
fn poc_sec_08_lamport_index_counter_must_not_roll_back() {
    use key_manager::lamport::LamportType;

    let scratch = Scratch::new("sec08l");
    let km = key_manager_at(&scratch.db("victim"));

    let first = km
        .next_multiple_lamport(8, LamportType::SHA256, 10)
        .unwrap();
    assert_eq!(first.len(), 10);

    let overflowing = km.next_multiple_lamport(8, LamportType::SHA256, u32::MAX - 5);
    eprintln!(
        "SEC-08: next_multiple_lamport(.., u32::MAX - 5) -> {:?}",
        overflowing.as_ref().map(Vec::len)
    );
    if overflowing.is_err() {
        return;
    }

    let reissued = km.next_lamport(8, LamportType::SHA256).unwrap();
    let idx = reissued.derivation_index().unwrap();
    eprintln!("SEC-08: next_lamport now returns index {idx} (10 was already issued)");

    assert!(
        idx >= 10,
        "SECURE BEHAVIOUR: the Lamport index counter must not go backwards; it \
         reissued index {idx}"
    );
}
