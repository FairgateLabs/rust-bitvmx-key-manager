# BitVMX Key Manager

BitVMX Key Manager is a comprehensive Rust library designed for managing cryptographic keys used in BitVMX protocol transactions. It offers robust methods for generating, importing, and deriving keys, as well as signing messages using ECDSA, Schnorr, Winternitz, and MuSig2 algorithms. The library ensures secure storage of keys, making it a reliable choice for blockchain and cryptographic applications.

## ⚠️ Disclaimer

This library is currently under development and may not be fully stable.
It is not production-ready, has not been audited, and future updates may introduce breaking changes without preserving backward compatibility.

A random mnemonic will be auto generated and stored, is no one is provided by configuration, and if it's not already found at the keystore. Make sure to back it up securely!

## Features

- 🔑 **Key Generation and Storage**: Generate new keys and store them securely.
- 📥 **Key Importing**: Import existing private keys into the keystore.
- 🌐 **Key Derivation**: Derive keys using BIP39, BIP44 hierarchical deterministic wallets.
- ✍️ **Message Signing**: Sign messages using ECDSA, Schnorr, Winternitz, and MuSig2 algorithms.
- ✅ **Signature Verification**: Verify signatures for ECDSA, Schnorr, Winternitz, and MuSig2.

## DESIGN

### Key Derivation and Storage Strategy

The BitVMX Key Manager implements different strategies for key derivation and storage based on the cryptographic algorithm and practical considerations:

#### Bitcoin Keys (ECDSA/Schnorr)

- **HD Derivation**: Bitcoin keys are derived using hierarchical deterministic (HD) derivation following BIP39/BIP44 standards from a master seed/mnemonic
- **Storage**: Both private and public keys are stored in the encrypted keystore for persistent access
- **Rationale**: Standard Bitcoin practice enabling deterministic key generation and wallet recovery

#### Winternitz One-Time Signature Keys

- **HD Derivation**: Winternitz keys are HD derived from the same master seed for consistency
- **Storage**: Keys are **not stored** in the keystore - they are regenerated on-demand each time they're needed
- **Rationale**: Storage scalability - Winternitz signatures require large key sets that would significantly bloat storage requirements. Since they can be deterministically regenerated from the HD seed, we prioritize storage efficiency

#### Lamport One-Time Signature Keys

- **HD Derivation**: Lamport keys are HD derived from the same master seed for consistency, adn are also able to be imported
- **Storage**: Derived keys are **not stored** in the keystore - they are regenerated on-demand each time they're needed, Imported keys are stored
- **Rationale**: Storage scalability - Lamport signatures require large key sets that would significantly bloat storage requirements. Since they can be deterministically regenerated from the HD seed, we prioritize storage efficiency. Imported keys are stores, as there is no way to re generate them from the seed. The storage key is the public key compressed using blake3, private materials are fully stored

#### RSA Keys

- **Fresh Entropy**: RSA keys are generated using fresh entropy provided by the user, with **no correlation** to the HD mnemonic
- **Storage**: Private and public keys are stored in the encrypted keystore
- **Rationale**: While HD derivation of RSA keys is theoretically possible (as explored in [research](https://ethresear.ch/t/an-rsa-deterministic-key-generation-scheme-algorithm-and-security-analysis/19745)), we deliberately choose fresh entropy generation to:
  - Align with RSA industry standards and best practices
  - Provide stronger security guarantees independent of the HD seed
  - Acknowledge that users must backup the keystore anyway due to key importing features

#### Imported Keys

- **No HD Correlation**: Imported keys have no relationship to the master HD mnemonic by design
- **Storage**: Stored in the encrypted keystore alongside generated keys
- **Rationale**: Preserves the original entropy and properties of externally generated keys

**Important**: Since the key manager supports importing external keys and uses fresh entropy for RSA keys, users must backup the entire encrypted keystore in addition to the HD mnemonic. The mnemonic alone is insufficient for complete wallet recovery.

## Usage

### [Creating a KeyManager](examples/create.rs)

### [Key Importing](examples/key_import.rs)

### [Key Generation & Derivation](examples/key_gen.rs)

*Internally the key manager generates a key pair, stores the private key and the corresponding public key in the encrypted keystore. The public key is later used to select the corresponding private key for signing.*

*`next_keypair` is always the preferred way to get a new keypair, as it manages the derivation index automatically.*

### [Signing and verifying a message using ECDSA](examples/sign_verify_ecdsa.rs)

### [Signing and verifying a message using Schnorr & Taproot Signatures](examples/sign_verify_schnorr_taproot.rs)

*The `KeyManager` supports both Taproot **script path spends** and **key path spends** (with or without tweaking). These methods use Schnorr signatures and are compatible with BIP-340/341 Taproot usage in Bitcoin.*

### [Deriving Winternitz OTS keys](examples/deriving_winternitz.rs)

*The key manager supports Winternitz one-time keys. Winternitz keys can be generated using SHA-256 or RIPEMD-160 hash functions. As with the ECDSA keys, a key pair is generated and only the public key is returned. The public key can later be used to select the corresponding private key for signing.*

### [Signing and verifying a message using Winternitz](examples/sign_verify_winternitz.rs)

### [Deriving Lamport OTS keys](examples/deriving_lamport.rs)

*The key manager also supports Lamport one-time signature keys. Lamport keys are derived and managed similarly to Winternitz keys, with the key pair being generated and only the public key returned for later use in signing operations.*

### [Importing Lamport keys](examples/import_lamport.rs)

### [Signing and verifying a message using Lamport](examples/sign_verify_lamport.rs)

### [Generating keys, Signing and verifying a message using RSA](examples/rsa.rs)

### [Signing and verifying Multi-Signatures with MuSig2](examples/sign_verify_musig2.rs)

The `KeyManager` supports MuSig2 multi-signature schemes, allowing multiple parties to jointly produce a single Schnorr signature. See more details on [MuSig2 for Rust](https://docs.rs/musig2/latest/musig2/).



## Development Setup

1. Clone the repository
2. Install dependencies: `cargo build`
3. Run tests: `cargo test --release -- --test-threads=1`

## Examples

- **[create:](examples/create.rs)**
run with `cargo run --example create`
- **[key_gen:](examples/key_gen.rs)**
run with `cargo run --example key_gen`
- **[key_import:](examples/key_import.rs)**
run with `cargo run --example key_import`
- **[deriving_winternitz:](examples/deriving_winternitz.rs)**
run with `cargo run --example deriving_winternitz`
- **[deriving_lamport:](examples/deriving_lamport.rs)**
run with `cargo run --example deriving_lamport`
- **[import_lamport:](examples/import_lamport.rs)**
run with `cargo run --example import_lamport`
- **[sign_verify_ecdsa:](examples/sign_verify_ecdsa.rs)**
run with `cargo run --example sign_verify_ecdsa`
- **[sign_verify_schnorr_taproot:](examples/sign_verify_schnorr_taproot.rs)**
run with `cargo run --example sign_verify_schnorr_taproot`
- **[sign_verify_winternitz:](examples/sign_verify_winternitz.rs)**
run with `cargo run --example sign_verify_winternitz`
- **[sign_verify_lamport:](examples/sign_verify_lamport.rs)**
run with `cargo run --example sign_verify_lamport`
- **[rsa:](examples/rsa.rs)**
run with `cargo run --example rsa`

## Feature Flags

The library provides several compile-time feature flags to customize behavior:

- **`transactional`** (disabled by default): Enables transactional database operations for atomicity guarantees when storing keys. When enabled, all database operations are wrapped in transactions to ensure consistency. Disable this feature if you need to use the library without transactional support.

- **`wots_idx_check`** (enabled by default): Enables index validation checks for Winternitz One-Time Signature (WOTS) keys. This ensures that each WOTS key index is only used once, preventing security vulnerabilities from key reuse. It's highly recommended to keep this enabled for production use.

- **`lamport_idx_check`** (enabled by default): Enables index validation checks for Lamport One-Time Signature  keys. This ensures that each lamport key index is only used once, preventing security vulnerabilities from key reuse. It's highly recommended to keep this enabled for production use.

> **OTS replay lifecycle:** with the default checks enabled, the keystore retains the canonical value signed by each one-time key. While retained, retrying the same value is idempotent and signing a different value is rejected. Clients may remove the retained value with `purge_winternitz_signed_value`, `purge_lamport_signed_value`, or `purge_imported_lamport_signed_value`. Purging a Winternitz key removes everything stored for it (signing needs its issue-time record, and indices are never reissued); purging a Lamport key keeps a small spent tombstone and, for imported keys, deletes the private key. Every later signing attempt is rejected—including the original value and attempts after reopening the keystore. Purging an already-purged key is safe and idempotent. This is a logical database overwrite, not guaranteed secure erasure from underlying storage files, backups, or snapshots.

- **`strict`** (disabled by default): Enables strict validation and additional safety checks throughout the library. When enabled, operations perform extra validation steps that may impact performance but provide stronger guarantees. Useful for development and testing environments.

To use without default features:
```toml
bitvmx-key-manager = { version = "0.5.0", default-features = false }
```

To enable specific features:
```toml
bitvmx-key-manager = { version = "0.5.0", features = ["strict"] }
```

## Contributing

Contributions are welcome! Please open an issue or submit a pull request on GitHub.

## License

This project is licensed under the MIT License - see [LICENSE](LICENSE) file for details.

---

## 🧩 Part of the BitVMX Ecosystem

This repository is a component of the **BitVMX Ecosystem**, an open platform for disputable computation secured by Bitcoin.
You can find the index of all BitVMX open-source components at [**FairgateLabs/BitVMX**](https://github.com/FairgateLabs/BitVMX).

---
