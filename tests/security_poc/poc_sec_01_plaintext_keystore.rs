//! SEC-01: with `password: None` the storage backend creates no DEK and writes
//! every value in cleartext, and `KeyManager::new` accepts that config silently.
//!
//! 1. Without a password the WIF private key is found verbatim in the keystore
//!    files (asserted).
//! 2. Control: the same flow with a password; the WIF must not appear.
//! 3. Prints the permission bits RocksDB gives the keystore files. With the
//!    default umask they are group/world readable, so on a multi-user host an
//!    unencrypted keystore is exposed to every local user, like the export
//!    files of SEC-04.
//!
//! Expected: PASSES (the cleartext WIF and the encrypted control are both
//! asserted); the modes are printed.

use key_manager::key_type::BitcoinKeyType;

use crate::harness::{encrypted_key_manager_at, key_manager_at, Scratch};

const PASSWORD: &str = "Audit!Pw#Str0ng$ABC12";

fn files_under(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                files_under(&path, out);
            } else {
                out.push(path);
            }
        }
    }
}

fn wif_hits(dir: &str, wif: &str) -> usize {
    let mut files = Vec::new();
    files_under(std::path::Path::new(dir), &mut files);
    files
        .iter()
        .filter(|f| {
            std::fs::read(f)
                .map(|bytes| bytes.windows(wif.len()).any(|w| w == wif.as_bytes()))
                .unwrap_or(false)
        })
        .count()
}

#[test]
fn poc_sec_01_password_encrypts_values_and_files_are_world_readable_by_default() {
    let scratch = Scratch::new("sec01");

    let encrypted_path = scratch.db("withpass");
    let encrypted_wif = {
        let km = encrypted_key_manager_at(&encrypted_path, PASSWORD);
        let pubkey = km.next_keypair(BitcoinKeyType::P2wpkh).unwrap();
        km.export_secret(&pubkey).unwrap().to_string()
    };

    let plain_path = scratch.db("nopass");
    let plain_wif = {
        let km = key_manager_at(&plain_path);
        let pubkey = km.next_keypair(BitcoinKeyType::P2wpkh).unwrap();
        km.export_secret(&pubkey).unwrap().to_string()
    };

    let encrypted_hits = wif_hits(&encrypted_path, &encrypted_wif);
    let plain_hits = wif_hits(&plain_path, &plain_wif);
    eprintln!("SEC-01: WIF found verbatim - with password: {encrypted_hits} file(s), without: {plain_hits} file(s)");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut files = Vec::new();
        files_under(std::path::Path::new(&plain_path), &mut files);
        let dir_mode = std::fs::metadata(&plain_path).unwrap().permissions().mode() & 0o777;
        eprintln!("SEC-01: keystore dir mode {dir_mode:o}");
        for file in files.iter().filter(|f| {
            let name = f.file_name().unwrap().to_string_lossy();
            name.ends_with(".log") || name.ends_with(".sst") || name.starts_with("MANIFEST")
        }) {
            let mode = std::fs::metadata(file).unwrap().permissions().mode() & 0o777;
            eprintln!(
                "SEC-01:   {} mode {mode:o}",
                file.file_name().unwrap().to_string_lossy()
            );
        }
    }

    assert!(
        plain_hits >= 1,
        "precondition: without a password the WIF is stored in cleartext"
    );
    assert_eq!(
        encrypted_hits, 0,
        "with a password the WIF must not be stored in cleartext"
    );
}
