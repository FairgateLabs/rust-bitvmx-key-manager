//! SEC-17: `LamportPublicKey::from_bytes` (src/lamport.rs:386) and
//! `LamportPrivateKey::from_bytes` (src/lamport.rs:735) compute
//! `2 * message_bit_length * hash_size` *before* `validate_message_bit_length`
//! runs, so an attacker-chosen length overflows. Release builds wrap and the
//! later validation catches it; debug builds panic.
//!
//! Secure behaviour: the length is range-checked before it is multiplied.
//! Debug builds only (the test is compiled out under `--release`).

#[cfg(debug_assertions)]
#[test]
fn poc_sec_17_lamport_from_bytes_must_validate_before_multiplying() {
    use key_manager::lamport::{LamportPublicKey, LamportType};

    let result = std::panic::catch_unwind(|| {
        LamportPublicKey::from_bytes(&[], usize::MAX, LamportType::SHA256, false, None)
    });
    eprintln!(
        "SEC-17: from_bytes(.., usize::MAX, ..) in a debug build -> {}",
        if result.is_err() { "PANIC" } else { "returned" }
    );
    assert!(
        result.is_ok(),
        "SECURE BEHAVIOUR: a caller-supplied message_bit_length must be range \
         checked before it is multiplied; the multiply overflows and panics"
    );
}
