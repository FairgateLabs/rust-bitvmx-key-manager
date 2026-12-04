# Security findings — `bitvmx-key-manager`

> **Handling.** This report and `tests/security_poc/` contain a working private-key recovery (SEC-07)
> and one-time-key reuse after a keystore rollback (SEC-02). Keep both out of any public branch until
> the fixes land.

---

## 1. Scope

| Item | Value |
|---|---|
| Repository | `rust-bitvmx-key-manager` (package `bitvmx-key-manager` 0.8.11, lib `key_manager`) |
| Commit | `deebc9a` (`dev`) |
| Build | Every BitVMX repository at its `dev` head, linked through the workspace `paths` overrides |
| Date | 2026-12-04 |

**Security assumption.** L2 is trusted. In `rust-bitvmx-client`, L2 authenticates to the broker as
`components.l2`, and a request from L2 is assumed to be correct. The "Impact on bitvmx-client" notes
follow that assumption; "client SEC-NN" refers to `rust-bitvmx-client/SECURITY_FINDINGS.md`, and
client paths are relative to `rust-bitvmx-client/` (or to its `src/program/` when a path starts with a
step or protocol file).

---

## 2. Summary

| ID | Severity | Title |
|---|---|---|
| SEC-01 | Medium | Keystore is silently unencrypted when `password` is omitted |
| SEC-02 | Medium | Stored state has no integrity binding and no anti-rollback; restoring a keystore copy re-arms used one-time keys |
| SEC-03 | Medium | Account xpub plus any one child private key reveals every key in the account |
| SEC-04 | Medium | `export-keys` and `merge` write cleartext private keys with mode `0644` |
| SEC-05 | Medium | The Marvin RSA timing advisory is suppressed with a rationale that is wrong for this crate |
| SEC-06 | Medium | Lamport derived-key signing takes index, type and length from a caller-supplied public key |
| SEC-07 | Low | `sign_partial_message` takes the MuSig2 secret nonce as a parameter; misuse yields the private key |
| SEC-08 | Low | Unchecked `+` rolls the WOTS/Lamport one-time index counters backwards |
| SEC-09 | Low | RSA private-key operations run without blinding |
| SEC-10 | Low | `aggregate_nonces` accepts nonces for non-participant keys |
| SEC-11 | Low | `new_session` accepts duplicate participant keys; validations are count-based |
| SEC-12 | Low | `verify_final_signature` ignores the session tweak and rejects its own valid signature |
| SEC-13 | Low | `sign_schnorr_message_with_tweak` returns the untweaked public key |
| SEC-14 | Low | Documented ECDSA/Schnorr key-type separation is compiled out in default builds |
| SEC-15 | Low | Secret-bearing types derive `Debug` and print their secrets |
| SEC-16 | Low | `pub mod tests;` ships test helpers (and a hardcoded keystore password) in release builds |
| SEC-17 | Low | `Lamport{Public,Private}Key::from_bytes` multiply before validating; debug builds panic |
| SEC-18 | Low | Bitcoin keypairs are stored at the un-namespaced storage root and `export_keys` scans the whole root |
| SEC-19 | Info | No authorization on what may be signed |
| SEC-20 | Info | Batch signers silently truncate on length mismatch |
| SEC-21 | Info | RSA signatures omit the PKCS#1 v1.5 DigestInfo prefix |
| SEC-22 | Info | The BIP-39 passphrase is stored next to the mnemonic and adds no protection against keystore compromise |
| SEC-23 | Info | Winternitz deserializers have no length caps |
| SEC-24 | Info | `aggregate_private_key` lacks its own empty-input guard |
| SEC-25 | Info | Dead / tautological validation in the MuSig2 verifier |
| SEC-26 | Info | `Lamport::verify_signature` accepts degenerate public keys |
| SEC-27 | Info | Storage keys are not encrypted, only values |
| SEC-28 | Info | Unused `xyzpub` dependency drags in a second, stale Bitcoin + libsecp256k1 stack |
| SEC-29 | Info | Multiple versions of cryptographic crates in the build graph |
| SEC-30 | Info | Test-coverage gaps on the most sensitive paths |
| SEC-31 | Info | `config/development.yaml` ships a public test mnemonic, a hardcoded password and a `/tmp` path |
| SEC-32 | Info | Workspace `paths` override bypasses the tag pins for git dependencies |

Totals: Critical 0, High 0, Medium 6, Low 12, Info 14.

---

## 3. Findings

### SEC-01 — Medium — Keystore is silently unencrypted when `password` is omitted

**Status:** CONFIRMED
**Location:** `src/config.rs:43-47`; `src/key_manager.rs:136-296` (`KeyManager::new` never checks);
root cause `rust-bitvmx-storage-backend` `src/storage_config.rs:12-16`, `src/storage.rs:118-154`
(`open_db` creates no DEK) and `src/storage.rs:397-400` (`write` stores raw bytes)

**Description.** `StorageConfig.password` is `Option<Secret<String>>`. Serde treats a missing
`Option` field as `None`, so a config file that omits `password:` yields `dek = None`, and
`Storage::write` stores every value as raw bytes. `KeyManager::new` accepts such a config without a
warning, while the README advertises "secure storage" and "the encrypted keystore" and `AGENTS.md`
says "Bitcoin keys are stored in the encrypted storage backend". With a password configured, the
WIF does not appear in the keystore files (control case below).

RocksDB creates the keystore files `0644` in a `0755` directory under the default umask, so an
unencrypted keystore is readable by every local user on a shared host.

**Preconditions.**
1. An operator must omit `key_storage.password`. Every config shipped in the workspace sets it
   (`rust-bitvmx-client/config/development.yaml`, `op_1`–`op_10`, `testnet_op_*`, `testnet4_op_*`,
   `user_1`, `wallet_*`, and this repo's `config/development.yaml`).
2. The attacker needs read access to the keystore directory.

In shipped deployments the password sits in plaintext in the same YAML that names the DB path, so
encryption at rest mainly protects against DB-only exposure (backups, data-directory snapshots).
`bitvmx-settings` supports `(env:NAME)` substitution and age-encrypted configs
(`settings.rs:68-108`), so deployments can close that gap.

**Attack scenario / impact.** With no password configured, read access to the keystore directory —
a stolen disk, a snapshot, a container volume, a misconfigured backup, or any local user on a shared
host — yields every secret the node holds: the BIP-32 master seed (all HD Bitcoin keys), the
Winternitz and Lamport master seeds (every one-time key that will ever be derived), and all stored
WIF keys. The failure is silent while the docs promise encryption.

Confirmed end to end through the shipped CLI with a config that has no `password` field (throwaway
keystore; values truncated):

```
$ cat nopass.yaml
key_manager:
  network: "regtest"
  mnemonic_passphrase: ""
key_storage:
  path: ".../store.db"

$ ./target/release/key-manager --configuration nopass.yaml next-keypair -t p2wpkh
 WARN Random mnemonic generated, make sure to back it up securely!
 INFO Next Keypair created. Public key is: 024627db47498b29578811083409055cca4e357e392fdc15cc904c3eb3b2c4c5dd

$ strings store.db/*.log | grep key_manager/seed
key_manager/seed/bip39_mnemonic
key_manager/seed/bip39_mnemonic_passphrase
key_manager/seed/bip32Z"cbq9/XY8ElgfIjbMByaPFFkRP41tgD...Q=="        <- base64 BIP-32 master seed
key_manager/seed/winternitz o[0,141,226,152,1,106,43,100,...]        <- WOTS master seed
key_manager/seed/lamport v[13,180,213,170,254,45,119,66,...]         <- Lamport master seed
```

The only warning emitted concerns mnemonic backup.

**PoC.** `tests/security_poc/poc_sec_01_plaintext_keystore.rs` —
`poc_sec_01_password_encrypts_values_and_files_are_world_readable_by_default` (expected: passes; it
asserts the WIF is in cleartext without a password and absent with one, and prints the file modes).

```
$ cargo test --release --test security_poc -- --test-threads=1 --nocapture poc_sec_01
SEC-01: WIF found verbatim - with password: 0 file(s), without: 1 file(s)
SEC-01: keystore dir mode 755
SEC-01:   000004.log mode 644
SEC-01:   MANIFEST-000005 mode 644
ok
```

**Impact on bitvmx-client.** The client does not check for a missing `key_storage.password` (client
SEC-04). An existing encrypted keys.db opened without a password makes the node fail at startup
(`KeyManager::new` reads the mnemonic first), so only a brand-new keys.db ends up in cleartext.

**Recommended fix.**
1. In `create_key_manager_from_config` / `KeyManager::new`, reject a `StorageConfig` with
   `password: None` unless the caller passes an explicit, loudly named opt-out
   (`allow_unencrypted_keystore: true`); at minimum emit `tracing::error!` on every open.
2. Make `password` a required field in the key manager's own `Config` (`src/config.rs`), so the
   deserializer fails fast rather than defaulting to no encryption.
3. Upstream: change `StorageConfig.password` to a non-`Option` type with a separate explicit
   `Storage::open_unencrypted` constructor, so "no encryption" can never result from a missing YAML
   key.
4. Correct the README/AGENTS wording to describe conditional, not unconditional, encryption.

---

### SEC-02 — Medium — Stored state has no integrity binding and no anti-rollback; restoring a keystore copy re-arms used one-time keys

**Status:** CONFIRMED (rollback reproduced; the missing AAD confirmed by reading)
**Location:** `src/key_store.rs:404-426`, `642-664` (the one-time usage records), `291-350` (the
index counters), `209-235` (key type stored unauthenticated next to the private key); root cause
`rust-bitvmx-storage-backend` `src/dek.rs:7-20`

**Description.** The guarantee that a Winternitz or Lamport key is used once is a usage record per
index in the keystore. The record holds the signed value, so the same value can be signed again and
any other value is refused. That state carries:

- **no freshness/version marker**: restoring any earlier copy of the keystore directory drops the
  usage records written since, and rewinds `key_manager/index/winternitz` and `.../lamport`;
- **no key binding**: `Dek::encrypt` is `MiniCocoon::wrap(data)` with no associated data, so a
  ciphertext is portable between storage keys. Anyone with write access to the DB files can move
  the value stored under one key to another and it decrypts cleanly. That includes swapping private
  keys between public keys and deleting the usage record of an index.

The realistic trigger needs no attacker: a backup restore, a VM or container snapshot rollback, or a
volume reset. The MuSig2 nonce counter (`src/musig2/musig.rs:923`) is stored in the same place
and is rewound too.

**Attack scenario / impact.** Restore an older keystore backup after a crash → the reuse guard
forgets which one-time indices were spent → the node signs a second message under a key it already
used → the WOTS/Lamport private key is disclosed and arbitrary forgery becomes possible against the
commitment that key protects. The value-swap variant additionally lets a disk-level attacker make
`load_keypair(A)` return B's private key, or flip the stored `key_type` prefix to bypass the
key-type checks of SEC-14. (The value-swap variant was confirmed by reading; only the rollback has
a PoC.)

**PoC.** `tests/security_poc/poc_sec_02_ots_reuse_guard_rollback.rs` —
`poc_sec_02_wots_reuse_survives_a_keystore_rollback`. The test copies the closed keystore before
use, signs, restores the copy and signs again. Before rolling back it asserts that in-place reuse is
refused (`WinternitzIndexAlreadyUsed`), so the guard works; it is the storage that is rewindable.

```
$ cargo test --release --test security_poc -- --test-threads=1 --nocapture poc_sec_02
SEC-02: two signatures over different messages under ONE one-time key.
  signature A valid: true
  signature B valid: true
FAILED
```

**Impact on bitvmx-client.** Applies; restoring an older keys.db re-arms used WOTS indices (client
SEC-01). Writes are fsynced by default (storage-backend `sync_writes`), so a power cut does not
cause it.

**Recommended fix.**
1. Upstream (storage backend): pass the storage key as AEAD associated data. `MiniCocoon` does not
   expose AAD, so this likely means `chacha20poly1305`/`aes-gcm` directly, or `cocoon`'s full
   `Cocoon` with the key in the header. This alone stops value swapping.
2. Add a monotonic epoch counter to the keystore, written on every one-time-index mark, and refuse to
   open a keystore whose epoch is lower than the highest this node has seen (persisted outside the
   DB, e.g. a sidecar file, or a hardware monotonic counter where available).
3. Document prominently that the keystore must never be restored from a backup once one-time keys
   have been used, and that a restore requires rotating every unspent WOTS/Lamport commitment.
4. Store the `key_type` metadata in an authenticated form rather than as a `:`-prefixed string inside
   the private-key value (`src/key_store.rs:209-235`).

---

### SEC-03 — Medium — Account xpub plus any one child private key reveals every key in the account

**Status:** CONFIRMED
**Location:** `src/key_manager.rs:653-667` (non-hardened `change`/`index`, `664-665`), `832-870`
(`get_account_xpub`, `get_account_xpub_string`), comment at `1081`, `2018-2026`
(`export_secret`), `2067-2080` (`get_key_pair_for_too_insecure`), `314-407` (`export_keys`)

**Description.** `build_bip44_derivation_path` hardens `purpose'/coin'/account'` and leaves `change`
and `address_index` non-hardened (`ChildNumber::from_normal_idx`), which is standard BIP-44. BIP-32
non-hardened derivation is invertible: `child_priv = parent_priv + I_L` where
`I_L = HMAC-SHA512(parent_chaincode, serP(parent_pub) ‖ ser32(i))[..32]`, and the chain code and
parent public key both come from the xpub. So `parent_priv = child_priv − I_L`.

The crate exposes both halves of that equation:

- `get_account_xpub` / `get_account_xpub_string` are public and documented as safe to share — the
  comment at `src/key_manager.rs:1081` reads *"Security: Only exposes account-level xpub, not master
  xpub"*, and `examples/key_gen.rs:50-56` demonstrates handing it to
  `derive_public_key_from_account_xpub`;
- `export_secret`, `get_key_pair_for_too_insecure` and `export_keys` all hand out child private keys.

Nothing in the code or docs connects the two.

**Workspace reachability.**
- **A child private key leaves the keystore in production.** `rust-bitvmx-client`'s
  `IncomingBitVMXApiMessages::GetKeyPair` (`src/bitvmx/api.rs:1094`, `:329`) replies to the API caller (L2, which is
  trusted) with `get_key_pair_for_too_insecure`. That is the node's MuSig2 participant key: a P2tr child at
  `m/86'/c'/0'/0/i` (`GetPubKey`, `src/bitvmx/api.rs:1095`). `rust-bitvmx-wallet` also places
  `export_secret` WIFs into descriptors.
- **The account xpub does not leave the keystore today.** No workspace code calls
  `get_account_xpub(_string)`; only the CLI dev command `new-account-xpub` does, and it logs the xpub
  at `info!` (`src/cli.rs:196-199`).

**Attack scenario / impact.** If the P2tr account xpub is ever shared — which the `Security:` comment
and `examples/key_gen.rs` invite — any recipient of a `GetKeyPair` reply can invert two HMAC steps,
obtain the account extended private key, and derive every P2tr key the node will ever use,
including all its MuSig2 participant keys and keys for transactions not yet created. One leaked child
key becomes account-wide compromise.

**PoC.** `tests/security_poc/poc_sec_03_xpub_plus_one_child_key.rs` —
`poc_sec_03_account_xpub_plus_one_child_key_recovers_the_account`. It assumes the xpub disclosure.
The intermediate assertion `account_priv.public_key(&secp) == account_xpub.public_key` confirms the
account-level extended private key itself is recovered.

```
$ cargo test --release --test security_poc -- --test-threads=1 --nocapture poc_sec_03
SEC-03: account xpub = tpubDDmbZS2C4VXi…xn9wxPRVg
SEC-03: recovered the account-level private key from the xpub + one child key
SEC-03: sibling keys recovered (index, matches victim): [(1, true), (2, true), (3, true), (4, true)]
FAILED
```

**Impact on bitvmx-client.** No component publishes the xpub. The child key is returned to L2 through
`GetKeyPair`; another identity gets it only if the broker allow list admits it (client SEC-03).

**Recommended fix.** This is inherent to BIP-44, so the fix is a design and documentation decision:

1. Treat the account xpub as secret. Rename/annotate `get_account_xpub_string` and the `Security:`
   comment to state that it must not be shared if any child private key can ever leave the
   keystore, and remove the `examples/key_gen.rs` pattern that encourages sharing it.
2. If an xpub must be published, harden the address level too (e.g.
   `m/86'/coin'/account'/0'/index'`), so children are not invertible. This breaks BIP-44 descriptor
   compatibility — an explicit trade-off for a crate whose child keys are handed out.
3. Move the key used by the TOO protocol (`get_key_pair_for_too_insecure`) to its own hardened
   branch so it cannot compromise anything else, and resolve its `TODO`.

---

### SEC-04 — Medium — `export-keys` and `merge` write cleartext private keys with mode `0644`

**Status:** CONFIRMED
**Location:** `src/cli.rs:308-315` (`export_keys`), `src/cli.rs:317-331` (`merge`); the `fs::write`
calls are at `src/cli.rs:312` and `:328`

**Description.** Both commands serialise private key material to JSON and write it with
`std::fs::write(output, json)`, which creates the file with mode `0666 & ~umask` — `0644` under the
default umask. The content includes `private_key_wif` for every stored Bitcoin key, `private_key_pem`
for every RSA key, base64 Lamport private keys, and (for `merge`) reconstructed MuSig2 aggregate
private keys. `AGENTS.md` already flags these outputs as "highly sensitive"; the code does not act on
it.

**Attack scenario / impact.** After an operator runs an export, any other local user, any process in
the same container, or any backup agent or file sync can read the node's entire private key set from
the export file. On a shared or multi-tenant host this is straightforward key theft. Same exposure
class as SEC-01.

**PoC.** `tests/security_poc/poc_sec_04_export_keys_file_permissions.rs` —
`poc_sec_04_exported_private_keys_are_world_readable` (drives the real `key-manager` binary; unix
only).

```
$ cargo test --release --test security_poc -- --test-threads=1 --nocapture poc_sec_04
SEC-04: …/export.json created with mode 0o644
SEC-04: first 240 bytes of the export:
{
  "bitcoin_keypairs": [
    {
      "public_key": "…",
      "private_key_wif": "…",          (cleartext WIF; truncated here)
panicked: assertion `left == right` failed: SECURE BEHAVIOUR: a file holding cleartext private keys
must be created 0600; export-keys created it 0o644
  left: 36
 right: 0
FAILED
```

**Impact on bitvmx-client.** Operator CLI only; the client does not use it.

**Recommended fix.** Create the file with restrictive permissions before writing:

```rust
#[cfg(unix)]
let mut f = std::fs::OpenOptions::new()
    .write(true).create_new(true).mode(0o600).open(output)?;
```

Use `create_new` so an existing (possibly pre-created or symlinked) path is not followed, and apply
the same to `merge`. Consider requiring an explicit `--i-understand-this-writes-private-keys` flag,
and offer age/GPG encryption of the export (the workspace already depends on `age` via
`bitvmx-settings`).

---

### SEC-05 — Medium — The Marvin RSA timing advisory is suppressed with a rationale that is wrong for this crate

**Status:** CONFIRMED (tool output)
**Location:** `.cargo/audit.toml:3-8`; `Cargo.toml:40` (`rsa` is a direct dependency);
`src/key_manager.rs:2049-2065` (`decrypt_rsa_message`); `src/rsa.rs:69-72` (signing),
`src/rsa.rs:98-102` (decryption)

**Description.** `.cargo/audit.toml` suppresses `RUSTSEC-2023-0071` with this justification:

> No upstream fix available since 2023-11. The `rsa` crate is pulled in transitively via
> `bitvmx-broker` and we have no path off it short of an upstream migration.

In this repository `rsa` is not transitive: it is a direct dependency, and the crate performs real
RSA private-key operations with it — `decrypt_rsa_message` → `RSAKeyPair::decrypt` → OAEP
decryption, which is the operation the Marvin attack targets, plus PKCS#1 v1.5 signing. The stated
rationale is wrong for this crate, and the suppression hides a directly applicable advisory. The
operations also run without blinding (SEC-09), which makes the exposure worse.

The same file also ignores `RUSTSEC-2026-0387` (`crypto-bigint 0.5.5`, via `age → p256 →
elliptic-curve`), with an accurate rationale. A freshly resolved lockfile also reports
`RUSTSEC-2026-0620` (`curve25519-dalek 4.1.3`, via `age → x25519-dalek`), which is not listed. Neither
is in the RSA path: `rsa 0.9.10` uses `num-bigint-dig`.

**Attack scenario / impact.** A party that can submit ciphertexts for decryption and observe response
timing can mount a Marvin-style attack against the RSA private key. In the workspace,
`rust-bitvmx-client`'s `Decrypt` API (`src/bitvmx/api.rs:1128`, `:493`) is a decryption oracle for its caller
(L2, which is trusted; others only if the broker allow list admits them, client SEC-03), and RSA signatures authenticate comms (`src/comms_helper.rs:105`).

**PoC.** Tool output (no test):

```
$ cargo audit                                         -> error: 1 vulnerability found! (RUSTSEC-2026-0620; 2 allowed warnings)
$ (cd <scratch dir> && cargo audit -f <repo>/Cargo.lock) -> error: 3 vulnerabilities found! (adds RUSTSEC-2023-0071 rsa 0.9.10 and RUSTSEC-2026-0387)
```

**Impact on bitvmx-client.** Not reachable by comms peers. `Decrypt` is available to L2; another
identity reaches it only if the broker allow list admits it (client SEC-03).

**Recommended fix.**
1. Correct or remove the `audit.toml` entry so the advisory is visible in this repo, and record the
   real decision (accepted risk, with the reason).
2. Plan the migration to a fixed `rsa` release when available. Track `RUSTSEC-2026-0387` and
   `RUSTSEC-2026-0620` against their actual dependent (`age`).
3. Use blinding now (SEC-09). Do not expose `decrypt_rsa_message` to attacker-supplied ciphertexts
   without mitigation (reject malformed input before decryption, response-time smoothing, or moving
   the operation off the request path).
4. Replace `basic-toml` and (dev-only) `bincode`, or accept the unmaintained warnings explicitly.

---

### SEC-06 — Medium — Lamport derived-key signing takes index, type and length from a caller-supplied public key

**Status:** CONFIRMED
**Location:** `src/key_manager.rs:1865-1893` (`sign_lamport_message_by_pubkey`), `1929-1980`
(`sign_lamport_message_by_index`); the fingerprint check it lacks is in `expand_lamport`
(`src/key_manager.rs:1981-2016`)

**Description.** For derived keys, `sign_lamport_message_by_pubkey` reads `imported()`,
`derivation_index()`, `hash_type()` and `message_bit_length()` from the caller-supplied
`LamportPublicKey` and signs at that index. There is a message-bit-length check (`1878`), but unlike Winternitz
signing, nothing verifies that the key material matches the index. `LamportPublicKey`, `LamportCompressedPubKey` and `ExtraData` all derive `Deserialize` (and
`blake3::Hash` is `Deserialize` because the `serde` feature is on), so every field is settable in a
value decoded from the wire.

The derivation also lacks domain separation: `LamportType::{SHA256, HASH256, HASH160}` all use
HMAC-SHA256 (`src/lamport.rs:69-98`) over `derivation_index ‖ bit_index ‖ bit_value`
(`src/lamport.rs:1301-1311`) with no hash-type component, so SHA256 and HASH256 secrets at one index
are identical and HASH160's are a 20-byte prefix.

**Bound.**
- **No forgery with default features.** Lamport has no checksum, so one signature reveals one secret
  per position whatever the claimed length. The usage record (`src/key_store.rs:642-664`) is keyed
  by index alone and stores the hash type, so a second, different signature at that index is refused
  for any hash type. The cross-type
  amplifier only matters once a second signature is possible, i.e. with `--no-default-features`.
- **The client never uses derived Lamport keys.** It imports them (`garbler_step.rs:597-610`); there
  is no `next_lamport` or derived Lamport key in client `src/`. Imported-key lookup is bound to a
  BLAKE3 fingerprint (`src/key_store.rs:519-524`, `565-640`). A peer object claiming `imported = false`
  would get a signature under a derived key the node never published.

**Attack scenario / impact.** For any consumer that signs derived Lamport keys with received
public-key objects: a signature over an attacker-chosen message under a reserved one-time key, plus
a burnt index (a commitment that can no longer be signed). With `--no-default-features`,
cross-hash-type signing at one index reveals both secrets at every differing bit, which is arbitrary
forgery.

**PoC.** `tests/security_poc/poc_sec_06_lamport_pubkey_index_confusion.rs` —
`poc_sec_06_lamport_signs_at_attacker_chosen_index` (a forged public-key object that claims index 0).

```
$ cargo test --release --test security_poc -- --test-threads=1 --nocapture poc_sec_06
SEC-06: signature produced.
  valid under the victim's REAL index-0 key: true
  valid under the key that was handed in:    false
FAILED
```

**Impact on bitvmx-client.** No impact; the client signs Lamport only with imported keys bound by
fingerprint (`garbler_step.rs:232, 931`, `protocol_handler.rs:405`).

**Recommended fix.**
1. Re-derive the key at the claimed index and compare it with the supplied public key before signing,
   as Winternitz signing does. `expand_lamport` already contains the code; call it from
   `sign_lamport_message_by_pubkey`.
2. Add the hash type (and ideally the message bit length) to the HMAC input in
   `generate_priv_keys_randoms_using_hmac_hashing`, so different `LamportType`s at one index are
   independent and the usage record stops being load-bearing. This is a keystore-format change for
   existing derived keys; gate it behind a stored version marker.

---

### SEC-07 — Low — `sign_partial_message` takes the MuSig2 secret nonce as a parameter; misuse yields the private key

**Status:** CONFIRMED
**Location:** `src/key_manager.rs:2082-2124`; nonce handed out by
`MuSig2SignerApi::get_data_for_partial_signature` at `src/musig2/musig.rs:478-509`;
`MuSig2Signer::generate_nonce` takes the seed as a parameter at `src/musig2/musig.rs:774-805`

**Description.** `KeyManager::sign_partial_message` is `pub` and signs a caller-supplied
`(secnonce, aggregated_nonce, tweak, message)`. It keeps no record of which `(secnonce, message)`
pairs it has signed, and `get_data_for_partial_signature`, also `pub`, returns the stored `SecNonce`.
Reusing one `SecNonce` across different messages is the textbook MuSig2 failure: with
`s_i = (k₁ + b_i·k₂)·(-1)^{parity(R_i)} + e_i·a·d`, three partial signatures over one nonce with
distinct `b` give three linear equations in `(k₁, k₂, a·d)`, and `d` falls out.

musig2 itself still rejects non-participant keys (`UnknownKey`, musig2-0.4.1 `signing.rs:66-70`)
and nonces built for another key (`SecNoncePubkeyMismatch`, `:72-74`). This is also the upstream API
shape: `musig2::sign_partial` takes `SecNonce` by value and `SecNonce` is `Clone`.

A second primitive has the same shape: `MuSig2Signer::generate_nonce` is `pub` and takes
`nonce_seed`. `SecNonceBuilder` mixes in the message and aggregate key but not the tweak, so the
same seed + message with a different tweak yields an identical `SecNonce` under a different
effective key.

**Bound.**
1. **Nothing calls the primitive.** There are zero calls to `sign_partial_message`,
   `get_data_for_partial_signature(s)` or `MuSig2Signer::generate_nonce` in `rust-bitvmx-client`,
   `-protocol-builder` or `-wallet`; the only `MuSig2SignerApi` import is in a test module
   (`signatures_step.rs:287`, inside the `#[cfg(test)]` module that starts at line 277). All
   production MuSig2 signing goes through `get_my_partial_signature(s)` (`signatures_step.rs:104`,
   `user_take.rs:315`, `accept_pegin.rs:499`), and all production nonce generation through the
   counter-based `KeyManager::generate_nonce` (protocol-builder `output.rs:636,681`).
2. **The stored-state path cannot be steered into reuse.** Every input to it is write-once:
   - message: `message_nonce_already_stored`, `src/musig2/musig.rs:743-772` → `InvalidMessage`;
   - secret nonce and tweak: written only by `save_musig_message_data` (`musig.rs:806-878`), reached
     only when no message is stored yet;
   - peer nonces: a stored nonce can only be replayed with the identical value; a different one is
     `ConflictingParticipantNonce` (`musig.rs:410-428`);
   - aggregate nonce: summed over the stored participant list only (`musig.rs:898-919`).
3. **The caller the misuse needs is already trusted.** Passing a chosen `SecNonce` means running code
   in the node process with a `&KeyManager`; that code can call `export_secret`
   (`key_manager.rs:2018`) or `get_key_pair_for_too_insecure` (`:2067`) directly.

**Attack scenario / impact.** Misuse resistance. A future caller that wires peer-influenced data
(message, aggregate nonce or tweak) into the raw primitive would hand the node's MuSig2 participant
private key to the co-signers who receive the partial signatures. With it they can complete
signatures the node never authorised on any output guarded by that aggregate key.

**PoC.** `tests/security_poc/poc_sec_07_musig2_secnonce_reuse.rs`:
- `poc_sec_07_secnonce_reuse_is_refused` — the raw primitive signs a second message under one nonce;
- `poc_sec_07_secnonce_reuse_recovers_private_key` — recovers the private key from three partial
  signatures (it reaches its final `panic!` only after
  `assert_eq!(recovered_bytes, km.export_secret(&my_pubkey)?.to_bytes())` passes);
- `poc_sec_07_stored_state_path_never_signs_new_inputs_under_one_nonce` (expected: passes) — drives
  only the stored-state path and tries every co-signer lever (replacing its nonce, rebinding the
  message, a new tweak, an uncompressed-key alias of the peer's key); the partial signature stays
  bit-for-bit identical.

```
$ cargo test --release --test security_poc -- --test-threads=1 --nocapture poc_sec_07
SEC-07: second partial signature produced under the SAME secnonce.
honest s = 50039c158b33d949…9da1ea4edf2bdae0
  evil s = 8970a3a73d9736bd…9b6044c25f43c0a7
FAILED                                                       (poc_sec_07_secnonce_reuse_is_refused)
SEC-07: recovered secret key = 020897d8ab4a36fb…925d3fb66db4b787   (asserted equal to export_secret)
SEC-07 CONFIRMED: MuSig2 participant private key recovered from three partial signatures produced
over one reused secret nonce
FAILED                                                       (poc_sec_07_secnonce_reuse_recovers_private_key)
SEC-07: replace peer nonce            -> Err(Musig2SignerError(ConflictingParticipantNonce))
SEC-07: rebind message to MSG_ID      -> Err(Musig2SignerError(InvalidMessage))
SEC-07: re-generate with a new tweak  -> Ok(()) (no-op)
SEC-07: inject under uncompressed alias -> Ok(())
SEC-07: every co-signer lever was refused or left the signature unchanged; the same in-process
        caller can call export_secret -> true
ok                                                           (poc_sec_07_stored_state_path_never_signs_new_inputs_under_one_nonce)
test result: FAILED. 1 passed; 2 failed
```

**Impact on bitvmx-client.** No caller in the workspace.

**Recommended fix.**
1. Make `sign_partial_message` private, or change its signature to
   `sign_partial(&self, aggregated_pubkey, session_id, message_id)` so the secret nonce, aggregate
   nonce, tweak and message are all read from storage.
2. Remove `SecNonce` from `get_data_for_partial_signature`'s return type, and make the stored secret
   nonce single-use: delete it, or set a `used` flag under the same transaction, the first time it
   produces a partial signature (the pattern of `check_and_mark_lamport_used_imported`).
3. Make `MuSig2Signer::generate_nonce` private, or derive the seed internally. Bind the tweak into
   `SecNonceBuilder` (`with_extra_input(&tweak_bytes)`).
4. Verify in `sign_partial_message` that `my_public_key == musig2.my_public_key(aggregated_pubkey)`.

---

### SEC-08 — Low — Unchecked `+` rolls the WOTS/Lamport one-time index counters backwards

**Status:** CONFIRMED
**Location:** `src/key_manager.rs:1263` (`next_multiple_winternitz`), `1407`
(`next_multiple_lamport`); the loop bounds at `1230` and `1375` share the overflow

**Description.** `next_winternitz` and `next_lamport` use
`index.checked_add(1).ok_or(KeyManagerError::IndexOverflow)?` (lines `1166`, `1335`). Their
multi-key siblings do not:

```rust
self.keystore.store_next_winternitz_index(initial_index + number_of_keys, tx_id)?;
```

No workspace `Cargo.toml` enables `overflow-checks`, so release builds wrap. The stored "next index"
then points below indices already handed out, and `derive_multiple_*` iterates an empty range, so
the overflow is silent. Debug builds panic. There is also no upper bound on `number_of_keys`: a
request for 100 million keys attempts to materialise ~100M × 68 × 32 bytes of hashes.

**Trigger.** `number_of_keys > 2³² − next_index`. No workspace code calls `next_multiple_*`; the
client uses `next_winternitz` only.

**Attack scenario / impact.** The counter moves backwards, so `next_winternitz`/`next_lamport`
re-issue indices already distributed. With default features the usage record refuses a second, different
signature at a re-issued index, and a key re-issued with another hash type or message size derives
independent secrets, so this is a DoS on the affected indices. With `--no-default-features` the
rollback is direct one-time key reuse.

**PoC.** `tests/security_poc/poc_sec_08_index_counter_rollback.rs` —
`poc_sec_08_wots_index_counter_must_not_roll_back`,
`poc_sec_08_lamport_index_counter_must_not_roll_back`. Indices 0–9 are issued first; after the
overflowing call the counter reads 4.

```
$ cargo test --release --test security_poc -- --test-threads=1 --nocapture poc_sec_08
SEC-08: next_multiple_lamport(.., u32::MAX - 5) -> Ok(0)
SEC-08: next_lamport now returns index 4 (10 was already issued)
FAILED
SEC-08: next_multiple_winternitz(.., u32::MAX - 5) -> Ok(0)
SEC-08: next_winternitz now returns index 4 (10 was already issued)
FAILED
test result: FAILED. 0 passed; 2 failed
```

**Impact on bitvmx-client.** No caller of `next_multiple_*` in the client.

**Recommended fix.** Use `checked_add` in both multi-key functions and both `derive_multiple_*` loop
bounds, returning `KeyManagerError::IndexOverflow`. Cap `number_of_keys` (e.g. 10,000, in the spirit
of `MAX_MESSAGE_BIT_LENGTH`). Add a regression test that the counter is monotonic across
`next_multiple_* → next_*` sequences.

---

### SEC-09 — Low — RSA private-key operations run without blinding

**Status:** CONFIRMED (by reading)
**Location:**
- `src/rsa.rs:69-72`: `SigningKey::try_sign` → `sign::<DummyRng>(None, …)` (rsa-0.9.10
  `pkcs1v15/signing_key.rs:160-164`);
- `src/rsa.rs:98-102`: `RsaPrivateKey::decrypt` → `padding.decrypt(None::<&mut DummyRng>, …)`
  (rsa-0.9.10 `key.rs:421-423`).

`rsa_decrypt` blinds only when given an RNG (rsa-0.9.10 `algorithms/rsa.rs:34-52`).

**Description / impact.** The non-constant-time modular exponentiation in `num-bigint-dig` runs on
the raw private exponent. This compounds SEC-05 and is reachable through the client's `Decrypt` API
(`src/bitvmx/api.rs:1128`) and comms signing (`src/comms_helper.rs:105`).

**PoC.** None (confirmed by reading the cited code).

**Impact on bitvmx-client.** Not reachable by comms peers. `Decrypt` is available to L2; another
identity reaches it only if the broker allow list admits it (client SEC-03).

**Recommended fix.** Use `decrypt_blinded(&mut OsRng, …)` and
`RandomizedSigner::try_sign_with_rng(&mut OsRng, …)`. This does not close `RUSTSEC-2023-0071`, but it
removes the unblinded timing leak.

---

### SEC-10 — Low — `aggregate_nonces` accepts nonces for non-participant keys

**Status:** CONFIRMED
**Location:** `src/musig2/musig.rs:382-430` (membership never checked at `399-409`); interacts with
`898-919` (`get_aggregated_nonce`), `1080-1098` (`quantity_of_pub_nonces`) and the count comparison
in `get_aggregated_signature` at `601`

**Description.** `aggregate_nonces` validates only that `pub_nonces_map.len() ==
participant_pubkeys.len() - 1` (a count) and that none of the supplied keys is our own. It never
checks that each key is a session participant, so nonces get stored under arbitrary public keys.
Downstream:

- `get_aggregated_nonce` iterates the real participant list and silently skips anyone missing;
- `quantity_of_pub_nonces` is a RocksDB prefix-scan count over `.../pub_nonces/`, so injected
  entries inflate it;
- `validate_partial_nonces` checks per-participant presence, so partial signing fails closed;
  `get_aggregated_signature` does not call it and compares the inflated count instead.

**Attack scenario / impact.**
- If a stranger nonce is stored and the real peer's nonce arrives in a second `aggregate_nonces`
  call, the ceremony completes, but the injected node's prefix count reads 3 of 2 and
  `get_aggregated_signature` returns `IncompleteParticipantNonces` permanently for that `message_id`
  (there is no API to delete the entry). The counterparty is unaffected.
- `rust-bitvmx-client` makes **one** `aggregate_nonces` call per aggregated key with exactly n−1
  entries built from each peer's self-claimed key (`setup/steps/mod.rs:58-95`, `nonces_step.rs:187-215`). There, the attacker's
  stranger entry displaces its own, and the honest node fails closed at partial-signing time, before
  any partial signature exists. That is a visible setup abort — the same outcome any n-of-n
  co-signer can cause by withholding a nonce — and funds are not committed until setup completes.

**PoC.** `tests/security_poc/poc_sec_10_nonparticipant_nonce_injection.rs` —
`poc_sec_10_control_two_call_wedge_and_single_batch_client_flow` (expected: passes). Case A is the
control (no injection, aggregate signature OK); case B is the two-call sequence completed through
`save_partial_signatures` (only the injected node is wedged); case C is the client's single-batch
flow (honest node fails closed before signing).

```
$ cargo test --release --test security_poc -- --test-threads=1 --nocapture poc_sec_10
SEC-10 A (no injection): get_aggregated_signature -> Ok; verifies: true
SEC-10 B (two calls): injected node -> Err("Failed MuSig2 Operation: Incomplete participant nonces"); counterparty -> Ok (verifies: true)
SEC-10 C (client flow, n=3): aggregate_nonces -> Ok("Ok"); get_my_partial_signatures -> Err("Failed MuSig2 Operation: Incomplete participant nonces")
ok
```

**Impact on bitvmx-client.** The client does not bind `participant_pub_key` to the sender (client
SEC-05); effect limited to setup aborts.

**Recommended fix.**
1. In `aggregate_nonces`, reject any key not in `participant_pubkeys` (the check already exists in
   `verify_partial_signatures` and needs mirroring here).
2. Replace count-based checks with set-based ones: have `get_aggregated_signature` call
   `validate_partial_nonces` instead of `quantity_of_pub_nonces`.
3. Make `get_aggregated_nonce` return `IncompleteParticipantNonces` when a participant's nonce is
   absent, rather than summing fewer points.
4. Client: check that the key a peer claims matches that peer's index (client SEC-05).

---

### SEC-11 — Low — `new_session` accepts duplicate participant keys; validations are count-based

**Status:** CONFIRMED
**Location:** `src/musig2/musig.rs:301-334`, `399`, `601`, `616`

**Description / impact.** `new_session` does not reject duplicate participant public keys, and
`musig2::KeyAggContext::new` accepts them too. Today the flow fails closed at
`get_aggregated_signature` (the partial-signature `HashMap` collapses duplicates so the count check
fails), but every validation on the path is count-based, which is exactly the pattern SEC-10
abuses.

**PoC.** None.

**Recommended fix.** Reject duplicates in `new_session`; replace count comparisons with set
comparisons.

---

### SEC-12 — Low — `verify_final_signature` ignores the session tweak and rejects its own valid signature

**Status:** CONFIRMED
**Location:** `src/musig2/musig.rs:707-735`; contrast `586-645` (`get_aggregated_signature`, tweak
applied at `620`)

**Description.** `get_aggregated_signature` builds its `KeyAggContext` with the stored tweak, so the
signature it returns is valid under the tweaked aggregate key. `verify_final_signature` reads the
message but not the tweak and verifies against the untweaked `aggregated_pubkey`. For any tweaked
session verification always fails.

**Attack scenario / impact.** Fails closed; a correctness bug on the taproot key-path flow. A node
using `verify_final_signature` as a pre-broadcast check would refuse to broadcast a valid signature.
The only workspace callers are test code (`rust-bitvmx-client` `signatures_step.rs:556` and
`src/bitvmx/steps.rs:546`, inside `#[cfg(test)]` modules); the protocol-builder uses only
`get_aggregated_signature` (`output.rs:817,871`).

**PoC.** `tests/security_poc/poc_sec_12_verify_final_signature_tweak.rs` —
`poc_sec_12_tweaked_session_final_signature_must_verify`. `get_aggregated_signature` succeeds in the
same test, so the signature itself is correct.

```
$ cargo test --release --test security_poc -- --test-threads=1 --nocapture poc_sec_12
SEC-12: verify_final_signature on a tweaked session -> Err(Musig2SignerError(InvalidFinalSignature))
FAILED
```

**Impact on bitvmx-client.** Only a test calls it.

**Recommended fix.** Load the tweak and verify against the tweaked key:

```rust
let tweak = self.get_tweak(&aggregated_pubkey, id, message_id)?;
let key_agg_ctx = self.get_key_agg_context(&aggregated_pubkey, tweak)?;
let q: musig2::secp256k1::PublicKey = key_agg_ctx.aggregated_pubkey();
let result = verify_single(q, signature, message);
```

Add an end-to-end tweaked-session test (see also SEC-25).

---

### SEC-13 — Low — `sign_schnorr_message_with_tweak` returns the untweaked public key

**Status:** CONFIRMED
**Location:** `src/key_manager.rs:1632-1668`; the untweaked return is at line `1665`, the signature
is made with `tweaked_keypair` at `1661-1664`

```rust
let keypair = Keypair::from_secret_key(&self.secp, &sk.inner);
let tweaked_keypair = keypair.add_xonly_tweak(&self.secp, tweak)?;

Ok((
    self.secp.sign_schnorr(message, &tweaked_keypair),
    PublicKey::new(keypair.public_key()),   // <- UNTWEAKED
))
```

**Description.** The returned public key is the untweaked internal key, not the key the signature
verifies under. The sibling `sign_schnorr_message_with_tap_tweak` (`1593-1630`) rebinds
`let keypair = tweaked_keypair.into();` at line 1624 and returns the tweaked key, so two functions
with near-identical signatures and the same return type behave differently.

**Attack scenario / impact.** Liveness, not theft. A caller that builds a script from the returned
key gets a (signature, key) pair that does not verify, and the spend fails until re-signed. An output
built from the returned key is still spendable by the node through `sign_schnorr_message`. No code
in the client, protocol-builder or wallet calls this function; its only use is
`examples/sign_verify_schnorr_taproot.rs:61`, with `Scalar::ZERO` (for which tweaked and untweaked
keys coincide), and the example prints rather than verifies. No test covers it.

**PoC.** `tests/security_poc/poc_sec_13_schnorr_tweak_wrong_pubkey.rs` —
`poc_sec_13_tweaked_signature_does_not_match_returned_pubkey`. The test also asserts that
`sign_schnorr_message_with_tap_tweak` returns a verifying key, isolating the difference to this one
function.

```
$ cargo test --release --test security_poc -- --test-threads=1 --nocapture poc_sec_13
SEC-13: with_tweak      -> returned pubkey 02825c40…6848b2e2 ; signature verifies: false
SEC-13: internal pubkey  = 02825c40…6848b2e2 (returned key is the untweaked one)
FAILED
```

**Impact on bitvmx-client.** No caller.

**Recommended fix.** Return `PublicKey::new(tweaked_keypair.public_key())`. Add a regression test
mirroring `test_sign_schnorr_message_with_tap_tweak` (`src/key_manager.rs:2543`) with a
non-zero tweak, and make the example verify rather than print.

---

### SEC-14 — Low — Documented ECDSA/Schnorr key-type separation is compiled out in default builds

**Status:** CONFIRMED
**Location:** `src/key_manager.rs:1488`, `1517`, `1578`, `1612`, `1651`

**Description.** `AGENTS.md` states as an invariant: *"ECDSA must not sign with `P2tr` keys.
Schnorr/Taproot signing should use `P2tr` keys."* All five checks are wrapped in
`#[cfg(feature = "strict")]`, and `strict` is not a default feature, so
`KeyManagerError::EcdsaWithTaprootKey` and `SchnorrWithNonTaprootKey` are unreachable in a default
build. The one test that covers the rule, `test_key_type_signature_validation`
(`src/key_manager.rs:3150`), is itself `#[cfg(feature = "strict")]`, so the documented test
command never runs it. Even with `strict`, keys with `key_type == None` (every imported key, every
private-key-aggregated key, every legacy key) are exempt.

**Attack scenario / impact.** One secp256k1 key can produce both a valid ECDSA and a valid BIP-340
signature over the same digest. There is no known practical attack from that; this is an unenforced
documented policy and a defence-in-depth gap — a key-type confusion bug introduced elsewhere would
not be caught in the build that ships.

**PoC.** `tests/security_poc/poc_sec_14_key_type_separation_not_enforced.rs` —
`poc_sec_14_ecdsa_must_refuse_a_taproot_key`, `poc_sec_14_schnorr_must_refuse_a_non_taproot_key`.

```
$ cargo test --release --test security_poc -- --test-threads=1 --nocapture poc_sec_14
SEC-14: key 02fc85c0…a3fcb94215 produced BOTH a valid ECDSA and a valid Schnorr signature over the
        same digest in a default build
FAILED
SEC-14: sign_schnorr_message with a P2pkh key -> Ok
FAILED
test result: FAILED. 0 passed; 2 failed
```

**Impact on bitvmx-client.** Reachable by L2 through the client's `SignMessage` API. The
client PoC obtained an ECDSA signature from a P2tr key from a non-L2 identity under the repo's
`allow_all` configs (client SEC-03).

**Recommended fix.** Remove the `#[cfg(feature = "strict")]` gates (five enum comparisons on a path
that already does a DB read and an EC multiplication), or make `strict` a default feature. Decide
and document what happens for `key_type == None`. Make the key-type test unconditional.

---

### SEC-15 — Low — Secret-bearing types derive `Debug` and print their secrets

**Status:** CONFIRMED
**Location:** `src/rsa.rs:32` (`#[derive(Debug, Clone)] pub struct RSAKeyPair`), `src/lamport.rs:647`
(`LamportPrivateKey`), `src/winternitz.rs:432` (`WinternitzPrivateKey`)

**Description.** `AGENTS.md` says *"Do not introduce debug prints of secret material."* Three secret
types derive `Debug`, and `rsa::RsaPrivateKey` is a plain `#[derive(Debug, Clone)]`, so `{:?}` on an
`RSAKeyPair` dumps the private exponent and primes. No call site in this crate currently formats
these types; the existing `debug!` calls in `src/musig2/musig.rs` print only public values. (musig2's derived `Debug` on `SecNonce` does not leak: `secp::Scalar`'s `Debug`
prints a keyed hash, not the value — secp-0.7.0 `scalars.rs:581-593`.)

**Attack scenario / impact.** Latent: any downstream `debug!("{:?}", keypair)`, `anyhow` context or
panic message containing one of these values writes private keys to the log.

**PoC.** `tests/security_poc/poc_sec_15_secrets_in_debug.rs` —
`poc_sec_15_rsa_keypair_debug_must_not_print_private_components`,
`poc_sec_15_lamport_private_key_debug_must_not_print_secrets`.

```
$ cargo test --release --test security_poc -- --test-threads=1 --nocapture poc_sec_15
SEC-15: Debug of a LamportPrivateKey leaks the 0-secret: true, the 1-secret: true
FAILED
SEC-15: Debug of an RSAKeyPair is 4210 chars; head:
RSAKeyPair { private_key: RsaPrivateKey { pubkey_components: RsaPublicKey { n: BigUint { data: [1547272903568363439, ...
FAILED
test result: FAILED. 0 passed; 2 failed
```

**Impact on bitvmx-client.** The client never formats these types.

**Recommended fix.** Replace the derives with manual `Debug` impls that print only non-secret
metadata (or wrap secret fields in `redact::Secret`, already a dependency), e.g.

```rust
impl fmt::Debug for LamportPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LamportPrivateKey")
            .field("hash_type", &self.hash_type)
            .field("message_bit_length", &self.message_bit_length)
            .field("imported", &self.imported)
            .field("derivation_index", &self.derivation_index)
            .field("spent", &self.spent)
            .field("secrets", &"<redacted>")
            .finish()
    }
}
```

Also consider zeroizing the `Vec<u8>` returned by `LamportPrivateKey::to_bytes()`;
`format_lamport_storage_value` (`src/key_store.rs:526-533`) base64-encodes it into a non-zeroizing
buffer.

---

### SEC-16 — Low — `pub mod tests;` ships test helpers (and a hardcoded keystore password) in release builds

**Status:** CONFIRMED
**Location:** `src/lib.rs:18` (`pub mod tests;`), `src/tests/mod.rs`, `src/tests/utils/mod.rs`,
`src/tests/utils/helper.rs` (password at line 48, `remove_dir_all` at line 38)

**Description / impact.** `lib.rs` declares `pub mod tests;` unconditionally. The eight
`src/tests/*_test.rs` files are internally `#[cfg(test)]`-gated, but `src/tests/mod.rs`,
`src/tests/utils/mod.rs` and `src/tests/utils/helper.rs` are not, so these are part of the
library's public API in release builds:

- `mock_data()`, which contains the hardcoded keystore password `"secret password_123__ABC"`;
- `clear_output()`, which runs `std::fs::remove_dir_all("test_output")` relative to the process CWD —
  a destructive operation reachable from any dependent crate;
- `create_key_manager()`, `random_bytes()`, `generate_random_string()`.

**PoC.** `tests/security_poc/poc_sec_16_test_code_in_production.rs` —
`poc_sec_16_test_helpers_are_part_of_the_public_api`. It compiles against all five items from
outside the crate and takes function pointers; it does not call `clear_output`. If the finding is
fixed, the file stops compiling.

```
$ cargo test --release --test security_poc -- --test-threads=1 --nocapture poc_sec_16
panicked: SECURE BEHAVIOUR: key_manager::tests::* must not be reachable from a release build;
create_key_manager/mock_data/clear_output/random_bytes/generate_random_string all resolved from
outside the crate
FAILED
```

**Recommended fix.** Change `src/lib.rs:18` to `#[cfg(test)] mod tests;`. If downstream crates need
the helpers, move them to a `test-support` crate or behind a `test-utils` feature, and take the
password as a parameter.

---

### SEC-17 — Low — `Lamport{Public,Private}Key::from_bytes` multiply before validating; debug builds panic

**Status:** CONFIRMED
**Location:** `src/lamport.rs:386` (`LamportPublicKey::from_bytes`), `src/lamport.rs:735`
(`LamportPrivateKey::from_bytes`)

**Description / impact.** Both compute `let expected_length = 2 * message_bit_length * hash_size;`
before delegating to `from_bytes_splitted`, where `validate_message_bit_length` (cap 10,000) runs.
`message_bit_length` is a caller-supplied `usize`. Debug builds panic on overflow; release builds
wrap and the later validation returns `Err` (via `:418`, `:768`).

**PoC.** `tests/security_poc/poc_sec_17_lamport_from_bytes_overflow.rs` —
`poc_sec_17_lamport_from_bytes_must_validate_before_multiplying` (debug build only; compiled out
under `--release`).

```
$ cargo test --test security_poc -- --test-threads=1 --nocapture poc_sec_17
panicked at src/lamport.rs:386:31:
attempt to multiply with overflow
SEC-17: from_bytes(.., usize::MAX, ..) in a debug build -> PANIC
FAILED
```

**Impact on bitvmx-client.** Release builds return `Err`; nothing in the client deserializes
untrusted Lamport keys.

**Recommended fix.** Call `validate_message_bit_length(message_bit_length)?` as the first statement of
both `from_bytes` functions, and use `checked_mul`. Mirror the Lamport bounds in the Winternitz
deserializers (SEC-23).

---

### SEC-18 — Low — Bitcoin keypairs are stored at the un-namespaced storage root and `export_keys` scans the whole root

**Status:** CONFIRMED
**Location:** `src/key_store.rs:215`, `240`; `src/key_manager.rs:314-330`

**Description / impact.** Bitcoin keypairs are stored under `StorageKey::try_from(public_key.to_string())`
while everything else uses the `key_manager/` prefix, breaking the `<component>/<entity>/<id>`
convention introduced in commit `c159610`. `export_keys` therefore enumerates every key in the
database and treats anything that parses as a compressed pubkey as one of its keypairs. If the
keystore path is ever shared with another BitVMX component, that is prefix confusion in both
directions.

**PoC.** None.

**Impact on bitvmx-client.** No shared path. Every client config uses a separate keys.db, and
RocksDB's LOCK prevents sharing.

**Recommended fix.** Namespace keypairs as `key_manager/keypair/<pubkey>`, with a migration for
existing stores, and scope `export_keys` to that prefix.

---

### SEC-19 — Info — No authorization on what may be signed

**Status:** CONFIRMED (by design)
**Location:** every `sign_*` entry point in `src/key_manager.rs` (`1471-2124`)

**Description.** Every signing entry point takes an opaque `&Message`/`&[u8]`/`Vec<u8>` plus a key
selector and signs. There is no policy hook, allow-list, sighash-type inspection or transaction
parsing; no record of what was signed; and no distinction between "sign this sighash I built" and
"sign these bytes a peer sent me". For imported Lamport keys the public key is public, so anyone who
can call `sign_lamport_message_by_pubkey` can burn an imported one-time key on a message of their
choice. A signing library trusts its in-process caller by construction; the exploitable instance
of a request not being bound to the key's intended use is SEC-06.

**Recommended fix.**
1. Document the trust contract at the top of `KeyManager`: every `sign_*` argument is trusted, and
   the caller must ensure no peer-controlled bytes reach it.
2. Introduce a signing-request type that carries provenance (e.g. a sighash the key manager
   recomputes from a transaction + input index + sighash type), at least for Bitcoin signing.
3. Add an append-only signing log (key id, message digest, timestamp) so coerced signatures are
   detectable.

---

### SEC-20 — Info — Batch signers silently truncate on length mismatch

**Status:** CONFIRMED
**Location:** `src/key_manager.rs:1536`, `1551`, `1677` (`sign_ecdsa_messages`,
`sign_ecdsa_recoverable_messages`, `sign_schnorr_messages`)

**Description / impact.** The batch signers pair inputs with `itertools::izip!`, which stops at the
shorter iterator. A caller passing N messages and fewer keys gets fewer than N signatures and no
error. No workspace caller.

**PoC.** `tests/security_poc/poc_sec_20_batch_sign_truncation.rs` —
`poc_sec_20_batch_signing_rejects_mismatched_lengths`.

```
$ cargo test --release --test security_poc -- --test-threads=1 --nocapture poc_sec_20
SEC-20: sign_ecdsa_messages(3 messages, 1 key) -> Ok("Ok(1 signatures)")
FAILED
```

**Recommended fix.** Return an error when `messages.len() != public_keys.len()`.

---

### SEC-21 — Info — RSA signatures omit the PKCS#1 v1.5 DigestInfo prefix

**Status:** CONFIRMED (by inspection)
**Location:** `src/rsa.rs:68-72` (`SigningKey::<Sha256>::new_unprefixed`, used at `:70`),
`src/rsa.rs:75-83` (`VerifyingKey::new_unprefixed`, used at `:80`)

**Description / impact.** `new_unprefixed` produces `0x00 0x01 0xFF…0xFF 0x00 ‖ H(m)` instead of the
standard `… ‖ DigestInfo(H(m))`. It is used consistently for signing and verification, so it works
within the system and there is no attack today. However, standards-conforming verifiers (OpenSSL,
Java, Go, WebCrypto) reject these signatures, and the signature does not bind the hash algorithm,
which removes a safety margin for any future algorithm change.

**Recommended fix.** Use `SigningKey::<Sha256>::new(...)` / `VerifyingKey::<Sha256>::new(...)`
unless an external component requires the unprefixed form; if it is deliberate, say so in a comment
at `src/rsa.rs:70`. This is a wire-format change for already-issued signatures.

---

### SEC-22 — Info — The BIP-39 passphrase is stored next to the mnemonic and adds no protection against keystore compromise

**Status:** CONFIRMED
**Location:** `src/key_store.rs:367-378`; `src/key_manager.rs:190-215`

**Description / impact.** The passphrase is persisted in the same keystore as the mnemonic, so it
adds no protection against keystore compromise, which is the only thing a BIP-39 passphrase is for.
Not persisting the passphrase alone would not change that: the BIP-32 seed
(`src/key_store.rs:447-457`), the OTS seeds and all derived keys are stored in the same place.

**Recommended fix.** Document that the stored passphrase is not a security boundary. If the
passphrase is meant to protect against keystore compromise, the seed and derived material must not
be persisted in the same store either.

---

### SEC-23 — Info — Winternitz deserializers have no length caps

**Status:** CONFIRMED
**Location:** `src/winternitz.rs:328-348`, `133-157`, `159-195`

**Description / impact.** Unlike Lamport's `MAX_KEY_SIGNATURE_BYTE_LENGTH`,
`WinternitzPublicKey::from_bytes`, `WinternitzSignature::from_bytes` and `from_hashes_and_digits`
have no cap. Allocation is proportional to input already in memory, so there is no amplification,
and hash/digit count mismatches fail closed (`src/winternitz.rs:621-624`). Hygiene. `next_multiple_*`
also has no cap on `number_of_keys` (SEC-08).

**Recommended fix.** Add `MAX_*` caps mirroring `src/lamport.rs:13-20`, and check
`hashes.len() / hash_size == checksummed_digits.len()` at construction.

---

### SEC-24 — Info — `aggregate_private_key` lacks its own empty-input guard

**Status:** CONFIRMED
**Location:** `src/musig2/musig.rs:1341-1368`, `399`

**Description / impact.** `aggregate_private_key` calls `KeyAggContext::new(partial_public_keys)?`
with no empty-input guard, while `get_key_agg_context_aux` has one and notes that
`KeyAggContext::new` panics on an empty list. Unreachable today: all three callers guard against
empty input. Likewise `participant_pubkeys.len() - 1` at `src/musig2/musig.rs:399` would underflow
on an empty list, but the stored participant list is never empty (`musig.rs:306`).

**Recommended fix.** Move the empty check into `aggregate_private_key`; use `checked_sub` at line 399.

---

### SEC-25 — Info — Dead / tautological validation in the MuSig2 verifier

**Status:** CONFIRMED
**Location:** `src/musig2/musig.rs:718-720`, `647-705`, `562-564`

**Description / impact.** `verify_final_signature`'s `final_signature.serialize().len() != 64` check
is tautological (`Signature::serialize()` returns `[u8; 64]`). `verify_partial_signatures` returns
`Result<bool>` but never returns `Ok(false)`, so the `if !valid` branch at `562-564` is unreachable.
Both fail closed; clarity issues.

**Recommended fix.** Drop the length check; make `verify_partial_signatures` return `Result<()>`.

---

### SEC-26 — Info — `Lamport::verify_signature` accepts degenerate public keys

**Status:** CONFIRMED (by reading `src/lamport.rs:1266-1279`)
**Location:** `src/lamport.rs:1266-1279`

**Description / impact.** Public keys with `public_key_0s[i] == public_key_1s[i]` are not rejected.
With `message: None` (message-recovery mode) the 0-branch is tested first, so such a bit silently
reconstructs as `0`, and a caller using it to learn what a peer committed to can be given an
ambiguous key. `LamportPublicKey` derives `Deserialize`, so a peer-supplied key can be degenerate.

**Recommended fix.** Reject `pk0[i] == pk1[i]` at construction/verification.

---

### SEC-27 — Info — Storage keys are not encrypted, only values

**Status:** CONFIRMED
**Location:** `rust-bitvmx-storage-backend` `src/storage.rs:389-400` (`Storage::write`)

**Description / impact.** Even with a password configured, the keystore directory reveals the full
set of Bitcoin public keys, every RSA key fingerprint, every Lamport key id, and the full MuSig2
session graph (aggregate keys, participant keys, session ids, message ids). A targeting and privacy
leak, not key material.

**Impact on bitvmx-client.** No shared path. Every client config uses a separate keys.db, and
RocksDB's LOCK prevents sharing.

**Recommended fix.** Upstream: encrypt or keyed-hash storage keys, or document the exposure.

---

### SEC-28 — Info — Unused `xyzpub` dependency drags in a second, stale Bitcoin + libsecp256k1 stack

**Status:** CONFIRMED
**Location:** `Cargo.toml:50` (`xyzpub = "0.3.0"`)

**Description / impact.** `xyzpub` is never referenced (`grep -rn "xyzpub" src/ examples/ benches/
tests/` → no matches) and is the sole source of `bitcoin 0.29.2`, `secp256k1 0.24.3` and
`secp256k1-sys 0.6.1` — an extra statically linked libsecp256k1 in every binary:

```
$ cargo tree -i secp256k1@0.24.3
secp256k1 v0.24.3
└── bitcoin v0.29.2
    └── xyzpub v0.3.0
        └── bitvmx-key-manager v0.8.11
```

Its functionality (xpub/ypub/zpub version bytes) is hand-rolled at `src/key_manager.rs:716-740`. The
code is never reached; this is hygiene and audit surface.

**Recommended fix.** Delete the `xyzpub` line and run `cargo update`. Consider `cargo-machete` or
`cargo-udeps` in CI.

---

### SEC-29 — Info — Multiple versions of cryptographic crates in the build graph

**Status:** CONFIRMED
**Location:** the resolved dependency graph (`cargo tree -d`); `src/musig2/helper.rs:14-35`

**Description / impact.** `cargo tree -d` shows three `secp256k1` (0.24.3, 0.29.100, 0.31.1) and three
`secp256k1-sys` (0.6.1, 0.10.1, 0.11.0), i.e. three libsecp256k1 builds, plus two `bitcoin`, three
`rand`, three `sha2`, three `hmac` and two each of `hkdf` and `pbkdf2`. One `secp256k1` copy is removable for free (SEC-28). The split between `bitcoin`'s
`secp256k1 0.29` and `musig2`'s `secp256k1 0.31` is structural, which is why
`src/musig2/helper.rs:14-35` converts public keys by hex-string round-trip. That is correct today
but is the seam where a validation difference between libsecp256k1 versions would surface.

**Recommended fix.** Consolidate when `musig2` and `bitcoin` share a `secp256k1` version.

---

### SEC-30 — Info — Test-coverage gaps on the most sensitive paths

**Status:** CONFIRMED

**Description / impact.**
- `export_keys` and `merge_exported_keys`, which write all private keys to disk and reconstruct
  aggregate private keys, have no tests.
- `sign_schnorr_message_with_tweak` appears only in an example (SEC-13).
- No end-to-end tweaked MuSig2 session test (SEC-12).
- The `strict` key-type rules are tested only under `strict` (SEC-14). The documented command
  `cargo test --release -- --test-threads=1` exercises neither `strict` nor `--no-default-features`,
  so the index-reuse guards are only tested in the configuration where they are on.

**Recommended fix.** Add tests for each, and run `--no-default-features`, `--features strict` and
`--all-features` in CI.

---

### SEC-31 — Info — `config/development.yaml` ships a public test mnemonic, a hardcoded password and a `/tmp` path

**Status:** CONFIRMED
**Location:** `config/development.yaml`; `rust-bitvmx-settings` `src/settings.rs:48-57`

**Description / impact.** The file ships the canonical BIP-39 test vector (`abandon abandon …
about`, whose keys are public), a hardcoded keystore password, and `path: /tmp/storage.db`.
`bitvmx_settings` falls back to `config/development.yaml` when neither `--configuration` nor
`BITVMX_ENV` is given, emitting a `warn!`, so a bare `key-manager` invocation in the repo root uses
it. A world-writable `/tmp` path is prone to pre-creation and symlink attacks.

**Recommended fix.** Rename it `development.example.yaml`, replace the mnemonic with an obvious
placeholder, and move the path out of `/tmp`.

---

### SEC-32 — Info — Workspace `paths` override bypasses the tag pins for git dependencies

**Status:** CONFIRMED
**Location:** `rust-bitvmx-workspace/.cargo/config.toml`

**Description / impact.** `paths = [...]` points at local sibling checkouts and overrides the
`tag = "v0.8.11"` pins of every BitVMX dependency. The repository does not commit a `Cargo.lock`, and
the `dev` heads of the BitVMX repositories depend on each other's unreleased changes (for example,
protocol-builder `74a3dc3` does not compile against its own `v0.8.11` pins). Builds in this workspace
are therefore not reproducible from `Cargo.toml` alone, and the code that runs is whatever the local
checkouts hold.

**Recommended fix.** Document the override, commit lockfiles for the binaries, and verify release
builds outside the workspace against the pinned tags.

---

## 4. PoC tests

All PoCs are in one integration-test target, `tests/security_poc/` (`harness.rs` holds shared
scaffolding), one module per finding named `poc_sec_NN_<slug>`. Reproduction tests assert the secure
behaviour, so a failing test means the finding reproduces. The control/bound tests for SEC-01, SEC-07
and SEC-10 are expected to pass.

```
cargo test --release --test security_poc -- --test-threads=1 --nocapture   # all release-build PoCs
cargo test           --test security_poc -- --test-threads=1 --nocapture   # adds SEC-17 (debug only)
```

Result at `deebc9a`: release `3 passed; 16 failed`; the debug-only SEC-17 test fails. Every
reproduction test fails, i.e. reproduces. SEC-05 and SEC-09 are evidenced by tool output and code
reading; the other findings without a test are confirmed by reading.
