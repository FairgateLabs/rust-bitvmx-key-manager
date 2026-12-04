//! SEC-15: secret-bearing types derive `Debug` and print their secret material.
//! AGENTS.md says "Do not introduce debug prints of secret material. Prefer
//! `tracing` with redacted values", but `RSAKeyPair` (src/rsa.rs:32) and
//! `LamportPrivateKey` (src/lamport.rs:647) both `#[derive(Debug)]`, and
//! `rsa::RsaPrivateKey` itself is a plain `#[derive(Debug, Clone)]` with no
//! redaction, so `{:?}` dumps `d` and the primes.
//!
//! Secure behaviour: formatting these types must not reveal secret components.

use key_manager::lamport::{LamportPrivateKey, LamportType};
use key_manager::rsa::{OsRng, RSAKeyPair};

#[test]
fn poc_sec_15_rsa_keypair_debug_must_not_print_private_components() {
    let keypair = RSAKeyPair::new(&mut OsRng, 2048).unwrap();
    let rendered = format!("{keypair:?}");

    eprintln!(
        "SEC-15: Debug of an RSAKeyPair is {} chars; head:\n{}",
        rendered.len(),
        &rendered[..rendered.len().min(200)]
    );

    assert!(
        !rendered.contains("primes"),
        "SECURE BEHAVIOUR: the Debug representation of an RSA keypair must not \
         expose the private primes / exponent"
    );
}

#[test]
fn poc_sec_15_lamport_private_key_debug_must_not_print_secrets() {
    // One bit-position key pair, secrets chosen so they are easy to spot.
    let secret_0 = [0xAAu8; 32];
    let secret_1 = [0xBBu8; 32];
    let private_key = LamportPrivateKey::from_bytes_splitted(
        &secret_0,
        &secret_1,
        1,
        LamportType::SHA256,
        Some(0),
        false,
    )
    .unwrap();

    let rendered = format!("{private_key:?}");
    let leaks_0 = rendered.contains("170, 170, 170");
    let leaks_1 = rendered.contains("187, 187, 187");
    eprintln!("SEC-15: Debug of a LamportPrivateKey leaks the 0-secret: {leaks_0}, the 1-secret: {leaks_1}");

    assert!(
        !leaks_0 && !leaks_1,
        "SECURE BEHAVIOUR: the Debug representation of a Lamport private key must \
         not expose the revealed-on-signing secrets"
    );
}
