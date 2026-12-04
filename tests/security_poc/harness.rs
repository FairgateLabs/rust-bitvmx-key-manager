//! Shared scaffolding for the security PoCs.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use key_manager::bitcoin::Network;
use key_manager::key_manager::KeyManager;
use key_manager::storage_backend::storage_config::StorageConfig;

pub const REGTEST: Network = Network::Regtest;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// A unique, self-cleaning directory under the OS temp dir.
pub struct Scratch {
    pub root: PathBuf,
}

impl Scratch {
    pub fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let root =
            std::env::temp_dir().join(format!("km-sec-{}-{}-{}", tag, std::process::id(), n));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("create scratch dir");
        Scratch { root }
    }

    pub fn db(&self, name: &str) -> String {
        self.root
            .join(format!("{name}.db"))
            .to_string_lossy()
            .into_owned()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// A key manager over a fresh, unencrypted keystore with an auto-generated
/// mnemonic. None of the PoCs except SEC-01 depend on at-rest encryption.
pub fn key_manager_at(path: &str) -> KeyManager {
    let config = StorageConfig::new(path.to_string(), None);
    KeyManager::new(REGTEST, None, None, &config).expect("KeyManager::new")
}

/// A key manager over a fresh, ENCRYPTED keystore. `redact` is a normal
/// dependency of this package, so an integration test can name it directly.
pub fn encrypted_key_manager_at(path: &str, password: &str) -> KeyManager {
    let config = StorageConfig::new(
        path.to_string(),
        Some(redact::Secret::new(password.to_string())),
    );
    KeyManager::new(REGTEST, None, None, &config).expect("KeyManager::new (encrypted)")
}

/// 32-byte deterministic "digest"-shaped message.
pub fn digest(seed: u8) -> [u8; 32] {
    let mut d = [0u8; 32];
    for (i, b) in d.iter_mut().enumerate() {
        *b = seed.wrapping_add(i as u8).wrapping_mul(7).wrapping_add(1);
    }
    d
}

pub fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
