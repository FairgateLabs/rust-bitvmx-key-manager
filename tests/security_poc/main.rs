//! Security proof-of-concept tests for SECURITY_FINDINGS.md.
//!
//! One module per finding, named `poc_sec_NN_<slug>`. Two kinds of test:
//!
//! - Reproduction tests assert the SECURE behaviour, so a FAILING test means
//!   the finding reproduces on the current code.
//! - Control/bound tests (documented as "Expected: PASSES" in their module)
//!   demonstrate a control case or the condition that bounds a finding.
//!
//! Nothing in here is meant to be merged; it is audit scaffolding only.
//!
//! Run with:
//!   cargo test --release --test security_poc -- --test-threads=1 --nocapture
//!   cargo test           --test security_poc -- --test-threads=1 --nocapture  # adds SEC-17

mod harness;

mod poc_sec_01_plaintext_keystore;
mod poc_sec_02_ots_reuse_guard_rollback;
mod poc_sec_03_xpub_plus_one_child_key;
mod poc_sec_04_export_keys_file_permissions;
mod poc_sec_06_lamport_pubkey_index_confusion;
mod poc_sec_07_musig2_secnonce_reuse;
mod poc_sec_08_index_counter_rollback;
mod poc_sec_10_nonparticipant_nonce_injection;
mod poc_sec_12_verify_final_signature_tweak;
mod poc_sec_13_schnorr_tweak_wrong_pubkey;
mod poc_sec_14_key_type_separation_not_enforced;
mod poc_sec_15_secrets_in_debug;
mod poc_sec_16_test_code_in_production;
mod poc_sec_17_lamport_from_bytes_overflow;
mod poc_sec_20_batch_sign_truncation;
