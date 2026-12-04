// Space POC for the purge proposal. Measures real RocksDB bytes per OTS key:
//  - logical: raw key bytes + raw (encrypted) value bytes, grouped by key prefix
//  - physical: total .sst size after flush + full compaction, and after a forced
//    bottommost compaction (drops delete tombstones)
//
// Ignored by default. Run one scenario per process, e.g.:
//   POC_DB_DIR=/tmp/poc POC_SCENARIO=wots_purged POC_N=10000 POC_SIZE=4 \
//     cargo test --release --test space_poc -- --ignored --nocapture
// Scenarios: empty, wots_issued, wots_signed, wots_purged, lamport_signed, lamport_purged
// (for lamport_*, POC_N is the number of imported keys and POC_SIZE the message bits).
use key_manager::{
    bitcoin::Network,
    key_manager::KeyManager,
    lamport::{Lamport, LamportType},
    storage_backend::storage_config::StorageConfig,
    winternitz::WinternitzType,
};
use redact::Secret;
use rocksdb::{IteratorMode, DB};
use std::{collections::BTreeMap, env, fs};

fn db_path(name: &str) -> String {
    let base = env::var("POC_DB_DIR").expect("POC_DB_DIR");
    let path = format!("{base}/{name}");
    let _ = fs::remove_dir_all(&path);
    path
}

fn config(path: &str) -> StorageConfig {
    StorageConfig::new(
        path.to_string(),
        Some(Secret::new("secret password_123__ABC".to_string())),
    )
}

struct Rng(u64);
impl Rng {
    fn byte(&mut self) -> u8 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 33) as u8
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
}

fn measure(label: &str, path: &str) {
    let db = DB::open_default(path).unwrap();
    let mut groups: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();
    for item in db.iterator(IteratorMode::Start) {
        let (k, v) = item.unwrap();
        let key = String::from_utf8_lossy(&k);
        let group = key.split('/').take(2).collect::<Vec<_>>().join("/");
        let entry = groups.entry(group).or_default();
        entry.0 += 1;
        entry.1 += k.len() as u64;
        entry.2 += v.len() as u64;
    }
    let sst_size = || -> u64 {
        fs::read_dir(path)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.path().extension().is_some_and(|x| x == "sst"))
            .map(|e| e.metadata().unwrap().len())
            .sum()
    };
    db.flush().unwrap();
    db.compact_range::<&[u8], &[u8]>(None, None);
    let sst = sst_size();
    let mut opts = rocksdb::CompactOptions::default();
    opts.set_bottommost_level_compaction(rocksdb::BottommostLevelCompaction::Force);
    db.compact_range_opt::<&[u8], &[u8]>(None, None, &opts);
    let sst_forced = sst_size();
    drop(db);

    println!("RESULT {label} physical_sst_bytes={sst} after_forced_compaction={sst_forced}");
    for (group, (count, kb, vb)) in groups {
        println!(
            "RESULT {label}   {group:<34} entries={count:>6} key_bytes={kb:>8} value_bytes={vb:>9}"
        );
    }
}

fn wots(n: u32, size: usize, purge: bool, sign: bool) {
    let name = format!(
        "wots_n{n}_s{size}_{}",
        if purge {
            "purged"
        } else if sign {
            "signed"
        } else {
            "issued"
        }
    );
    let path = db_path(&name);
    {
        let km = KeyManager::new(Network::Regtest, None, None, &config(&path)).unwrap();
        let mut rng = Rng(42);
        let keys = km
            .next_multiple_winternitz(size, WinternitzType::HASH160, n)
            .unwrap();
        if sign {
            for pk in &keys {
                km.sign_winternitz_message_by_pubkey(&rng.bytes(size), pk)
                    .unwrap();
            }
        }
        if purge {
            for pk in &keys {
                km.purge_winternitz_signed_value(pk.derivation_index().unwrap())
                    .unwrap();
            }
        }
    }
    measure(&name, &path);
}

fn lamport_imported(k: u32, bits: usize, purge: bool) {
    let name = format!(
        "lamport_imp_k{k}_b{bits}_{}",
        if purge { "purged" } else { "signed" }
    );
    let path = db_path(&name);
    {
        let km = KeyManager::new(Network::Regtest, None, None, &config(&path)).unwrap();
        for i in 0..k {
            let sk = Lamport::new()
                .generate_private_key(&[7u8; 32], LamportType::SHA256, bits, i)
                .unwrap();
            let (zeros, ones) = sk.to_bytes_splitted();
            let pk = km
                .import_lamport_private_key(&zeros, &ones, bits, LamportType::SHA256)
                .unwrap();
            let message: Vec<bool> = (0..bits).map(|j| (j + i as usize) % 3 == 0).collect();
            km.sign_lamport_message_by_pubkey(&message, &pk).unwrap();
            if purge {
                km.purge_imported_lamport_signed_value(&pk).unwrap();
            }
        }
    }
    measure(&name, &path);
}

#[test]
#[ignore = "storage measurement; needs POC_* env vars"]
fn space_poc() {
    let scenario = env::var("POC_SCENARIO").expect("POC_SCENARIO");
    let n: u32 = env::var("POC_N")
        .map(|v| v.parse().unwrap())
        .unwrap_or(10_000);
    let size: usize = env::var("POC_SIZE")
        .map(|v| v.parse().unwrap())
        .unwrap_or(4);
    match scenario.as_str() {
        "empty" => {
            let path = db_path("empty");
            drop(KeyManager::new(Network::Regtest, None, None, &config(&path)).unwrap());
            measure("empty", &path);
        }
        "wots_issued" => wots(n, size, false, false),
        "wots_signed" => wots(n, size, false, true),
        "wots_purged" => wots(n, size, true, true),
        "lamport_signed" => lamport_imported(n, size, false),
        "lamport_purged" => lamport_imported(n, size, true),
        other => panic!("unknown scenario {other}"),
    }
}
