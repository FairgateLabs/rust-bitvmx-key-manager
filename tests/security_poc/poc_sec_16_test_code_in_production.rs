//! SEC-16: `src/lib.rs:18` declares `pub mod tests;` unconditionally, and
//! `src/tests/mod.rs` / `src/tests/utils/mod.rs` / `src/tests/utils/helper.rs`
//! carry no `#[cfg(test)]` (every other file under `src/tests/` does). The test
//! helpers - including the hardcoded keystore password in
//! `mock_data()` (src/tests/utils/helper.rs:48) and `clear_output()`, which
//! does `remove_dir_all("test_output")` - are therefore part of the library's
//! public API in release builds.
//!
//! Secure behaviour: test scaffolding is not reachable from a release build of
//! the library.
//!
//! This file demonstrates reachability by *compiling* against those items from
//! outside the crate. If the finding is fixed, this file stops compiling.

#[test]
fn poc_sec_16_test_helpers_are_part_of_the_public_api() {
    // Taking function pointers proves the items are public and linked in; the
    // helpers are not executed (clear_output() deletes ./test_output).
    let _create: fn(&str, Option<_>) -> _ = key_manager::tests::utils::helper::create_key_manager;
    let _mock: fn() -> _ = key_manager::tests::utils::helper::mock_data;
    let _clear: fn() = key_manager::tests::utils::helper::clear_output;
    let _rand: fn() -> [u8; 32] = key_manager::tests::utils::helper::random_bytes;
    let _str: fn() -> String = key_manager::tests::utils::helper::generate_random_string;

    panic!(
        "SECURE BEHAVIOUR: key_manager::tests::* must not be reachable from a \
         release build; create_key_manager/mock_data/clear_output/random_bytes/\
         generate_random_string all resolved from outside the crate"
    );
}
